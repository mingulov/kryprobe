// SPDX-License-Identifier: GPL-3.0-or-later
//! Live kernel-crypto capture sessions.
//!
//! Aggregate sessions configure one backend-owned sensor and collector. Running
//! ticks decode cumulative rows with latest-per-key retention. On stop, the
//! backend closes its owned links, joins the collector, keeps its forwarded
//! tail and measured queue losses, then takes one terminal map sample with cold
//! who joins. The driver replaces running cumulative rows with that sample,
//! decodes the tail once, and finalizes the generation-bound receipt.
//!
//! The close path enforces a drain fence with two outcomes: `Quiescent`
//! proves no in-flight kernel writer remained when the terminal reads ran,
//! while `Pending` (drain deadline exhausted) leaves a non-atomic sample.
//! KTOT minus summed KAGG is an unreconciled diagnostic, never an
//! insertion-loss count. Ring loss belongs to the backend, queue loss to
//! the shared transport feed. Counts, detailed events and completion cannot
//! become exact from zero measured loss counters.
//!
//! Cleanup begins immediately after configure and covers setup, initial state
//! transition and runtime failures. Original and secondary cleanup failures
//! survive, including known drain statistics. Duration, EOF and SIGINT share
//! the same checked close/join path; SIGINT also marks the outcome interrupted.
//!
//! Profile twin (T06 item 4): `request-lifecycle` sessions drive the
//! same machine through [`drive_lifecycle_session`] — per-tick ring
//! drains into the terminal ledger, completed records decoded through
//! the lifecycle envelope plus `decode`, stop-time `finish`
//! reconciliation, `finalize` ONCE, and coverage from the terminal
//! ledger. Registry and live entry points both select through
//! [`register_kcrypto_profile`], so they can never choose different
//! profiles/decoders.

use crate::obstacles;
use crate::workload::{
    LenJoin, ParsedNative, TerminalWorkload, WorkloadCapture, execution_kind_for_ctx, join_capture,
    mint_session_id,
};
use kryprobe_abi::kcrypto_agg::{KFAM_AHASH, kh_of};
use kryprobe_core::backend::{
    Backend, BackendPlan, BackendRegistry, BackendSummary, ConfigureContext, DecodeContext,
    DetectContext, DriverReport, FinalizeContext, PlanContext, RawEvent,
};
use kryprobe_core::budget::BudgetManager;
use kryprobe_core::capability::RuntimeCapabilities;
use kryprobe_core::enums::{BackendId, CaptureMode, CoverageStatus};
use kryprobe_core::error::BackendError;
use kryprobe_core::evidence::{
    CoverageSummary, DimensionCounter, DimensionCoverage, IntegritySummary, NativeObservation,
    SharedLosses, ValidityInterval,
};
use kryprobe_core::ids::{IdIssuer, PlanGeneration, SessionId};
use kryprobe_core::kcrypto::RequestRecord;
use kryprobe_core::plan::{CapabilityRequirements, PlanBudget};
use kryprobe_core::session::{SessionController, SessionState};
use kryprobe_core::workload::SnapshotConsistency;
use kryprobe_privilege::bpfloader::ContextCapacity;
use kryprobe_privilege::btf_resolve::{
    AttachGaps, ConfiguredPoint, HookCoverage, drift_reason_for_program,
    expected_attach_points_for, resolve_hook_coverage,
};
use kryprobe_privilege::host::{SIGINT_SEEN, monotonic_ns, stop_waiting_for_readers};
use kryprobe_privilege::kallsyms::{SymTable, read_kallsyms};
use kryprobe_privilege::kcrypto_backend::{
    AggregateTerminalSample, CtxSnapshot, KCryptoBackend, KDROP_DESTROY, KDROP_SITES, MissTerminal,
    ProfileBackend, WhoSnapshot, observation_for_who, register_kcrypto_profile,
};
use kryprobe_privilege::kcrypto_fence::CloseOutcome;
use kryprobe_privilege::kcrypto_lifecycle::backend::{
    LifecycleBackend, lifecycle_event_paired, pairing_context_for_record,
};
use kryprobe_privilege::kcrypto_lifecycle::profile::{LifecycleProfile, expected_points, manifest};
use kryprobe_privilege::kcrypto_lifecycle::sensor::{
    DrainOutcome, EnrichmentStatus, LifecycleLedger, QuietOutcome,
};
use kryprobe_privilege::kcrypto_lifecycle::view::prog_miss_delta_sum;
use kryprobe_privilege::kcrypto_snapshot::{
    ParsedRow, SnapshotRows, parse_snapshot_row, raw_event_stamped, shared_losses_from_drain,
};
use kryprobe_privilege::workload_launch::{WorkloadPreflight, preflight_helper};
use kryprobe_report::api_session::{
    ApiSessionAssembly, SessionBoundaryRow, SessionTerminalRow, assemble_api_session,
};
use kryprobe_report::live_render::{CALLS_WITHOUT_ROW, MISSED_IN};
use kryprobe_report::workload::NativeIdentity;
use kryprobe_report::{
    ApiReturnSession, ApiSessionTerminal, ApiTerminalState, AttachCoverage, ReadinessReceipt,
};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

pub mod canary;
pub mod telemetry;
use self::telemetry::{
    audit_attach_line, audit_attach_line_hooks, audit_attach_line_unavailable, audit_object_line,
};
pub use self::telemetry::{
    render_enrichment_line, telemetry_ctx_line, telemetry_detail_occupancy_line,
    telemetry_miss_line, telemetry_occupancy_line, telemetry_stop_line, telemetry_tick_line,
};
#[cfg(test)]
use kryprobe_privilege::kcrypto_snapshot::{AggOccupancy, CtxTerminal};

/// The only source captured live in v0.1.
pub const LIVE_SOURCE: &str = "kernel-crypto";

/// Default tick cadence (brief-exact).
pub const DEFAULT_TICK_MS: u64 = 1000;

/// Stop-flag poll slice: the tick sleep wakes this often so SIGINT /
/// closed-stdin stops a session promptly.
const STOP_POLL_MS: u64 = 50;

/// Progress hook (4B-M5): `(tick_1_based, rows, activity)`.
/// Aggregate sessions report drops as activity; lifecycle sessions
/// report consumed raw records. Callers label the counter accordingly.
/// Production prints a stderr liveness line; tests pass `None`.
/// Stderr progress is human-only/unstable (4B-M4): never script on it.
pub type TickProgress = dyn Fn(u64, u64, u64);

/// Emits one audit line to stderr in JSON mode, silent otherwise
/// (4B-M4: stderr stays human-only outside JSON mode).
fn emit_audit(json_audit: bool, line: &str) {
    if json_audit {
        kryprobe_privilege::note!("{line}");
    }
}

/// Expected api-returns attach points plus the hook coverage from
/// a single BTF parse (D4.1/D4.2): validated core + route hooks
/// post layout-darken (attach-if-validated; missing, incompatible,
/// and darkened skip, always named) plus the v0.5.0 P3 AEAD
/// lengths twins whose mains validated (L3 Y1: attach counts
/// programs — one link per program, twins included — so the
/// expected counts programs too), minus the AF gate-attach
/// mask-withheld programs for the active field config (via
/// [`expected_attach_points_for`] — same rule as the loader entry
/// filter, so an isolated session still reads Full, never
/// systematic Partial). A BTF failure degrades to
/// empty — bring-up already failed closed by then, so this only
/// feeds counters, never a gate. Session start calls this once
/// and passes the pieces down; the end-of-session note re-reads
/// deliberately — freshness after capture costs one parse
/// against a minutes-long session.
pub(crate) fn hook_coverage() -> (usize, HookCoverage) {
    let coverage = resolve_hook_coverage().unwrap_or_default();
    let expected =
        expected_attach_points_for(&coverage, kryprobe_privilege::perf_fields::active_config());
    (expected, coverage)
}

/// One audit point word: the doctor vocabulary, except a skipped
/// (`Missing`) point whose symbol drifted reads
/// `program=incompatible:reason` (mapped back through the
/// coverage — a drifted hook is never "missing").
pub(crate) fn audit_point_word(point: &ConfiguredPoint, coverage: &HookCoverage) -> String {
    if matches!(
        point.load,
        kryprobe_privilege::bpfloader::PointStatus::Missing { .. }
    ) && let Some(reason) = drift_reason_for_program(coverage, &point.name)
    {
        return format!("{}=incompatible:{reason}", point.name);
    }
    crate::cmd_doctor::point_word(point)
}

/// Attach-audit hook words (D4.2): the retained per-point
/// outcomes ([`audit_point_word`] each) followed by the
/// unvalidated symbols with no retained point
/// (`symbol=missing` / `symbol=incompatible:reason`, kernel
/// symbol names, core list order then route list order). A
/// symbol already named by a point word (tier-1 round-9
/// MINOR: the point word carries the same fate — a skipped
/// point reads `program=missing`, a drifted one
/// `program=incompatible:reason`) is not listed twice.
fn audit_hook_words(points: &[ConfiguredPoint], coverage: &HookCoverage) -> Vec<String> {
    use kryprobe_privilege::btf_resolve::{core_symbol_for_program, route_symbol_for_program};
    let mut words: Vec<String> = points
        .iter()
        .map(|point| audit_point_word(point, coverage))
        .collect();
    let pointed: std::collections::HashSet<&str> = points
        .iter()
        .filter_map(|point| {
            core_symbol_for_program(&point.name).or_else(|| route_symbol_for_program(&point.name))
        })
        .collect();
    for name in coverage
        .core
        .missing
        .iter()
        .chain(coverage.route.missing.iter())
    {
        if !pointed.contains(name.as_str()) {
            words.push(format!("{name}=missing"));
        }
    }
    for (symbol, reason) in coverage
        .core
        .incompatible
        .iter()
        .map(|drift| (drift.symbol.as_str(), drift.reason.as_str()))
        .chain(
            coverage
                .route
                .incompatible
                .iter()
                .map(|drift| (drift.symbol.as_str(), drift.reason.as_str())),
        )
    {
        if !pointed.contains(symbol) {
            words.push(format!("{symbol}=incompatible:{reason}"));
        }
    }
    words
}

/// Warns (stderr, human channel) when transform setup was captured
/// but zero operation rows completed: either idle transforms, or
/// traffic on paths kryprobe cannot hook here (e.g. the
/// `crypto_ahash_update` leg or the akcipher sync legs on 5.14,
/// where the functions are inline/absent — each hooked wherever
/// out-of-line since the D3 route-hook batch).
/// The route-hook names missing here ride along so a silent zero
/// always names its coverage.
/// Pure predicate behind the setup-without-ops note: transform
/// allocation present with zero operation rows. Setup means alloc
/// rows (`Initialization` + `KeyManagement`) — per-request init is
/// `Digest` work setup, not a transform — and `Discovered` identity
/// markers never count as operation rows.
fn setup_without_ops(observations: &[NativeObservation]) -> bool {
    use kryprobe_core::enums::{CallKind, EvidencePhase, OperationClass};
    let mut setup = false;
    let mut ops = false;
    for obs in observations {
        if obs.phase == EvidencePhase::Discovered {
            continue;
        }
        match obs.call_kind {
            CallKind::Initialization if obs.operation_class == OperationClass::KeyManagement => {
                setup = true;
            }
            CallKind::Operation | CallKind::Finalization => ops = true,
            _ => {}
        }
    }
    setup && !ops
}

fn note_setup_without_ops(observations: &[NativeObservation]) {
    if setup_without_ops(observations) {
        let coverage = hook_coverage().1;
        let missing: Vec<&str> = coverage
            .core
            .missing
            .iter()
            .chain(coverage.route.missing.iter())
            .map(String::as_str)
            .collect();
        let missing = if missing.is_empty() {
            String::from("none")
        } else {
            missing.join(", ")
        };
        let drift: Vec<String> = coverage
            .core
            .incompatible
            .iter()
            .map(|drift| (drift.symbol.as_str(), drift.reason.as_str()))
            .chain(
                coverage
                    .route
                    .incompatible
                    .iter()
                    .map(|drift| (drift.symbol.as_str(), drift.reason.as_str())),
            )
            .map(|(symbol, reason)| format!("{symbol} ({reason})"))
            .collect();
        let drift = if drift.is_empty() {
            String::from("none")
        } else {
            drift.join(", ")
        };
        kryprobe_privilege::note!(
            "kryprobe: note: transform setup captured but zero operation rows — \
             idle transforms, or traffic on unhookable paths \
             (hooks missing here: {missing}; incompatible here: {drift})"
        );
    }
}

/// Live capture configuration (brief-exact shape + the K5 token path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveConfig {
    /// Capture source; only [`LIVE_SOURCE`] is supported.
    pub source: String,
    /// Window length; `None` runs until SIGINT, SIGTERM or closed stdin.
    /// The signals are caught (4B-M5): the session finalizes, renders the
    /// partial window, and exits 3. Closed stdin stops gracefully through a
    /// watcher thread sharing the session stop flag. A finite window
    /// must be nonzero and representable by the monotonic clock.
    pub duration_secs: Option<u64>,
    /// Tick cadence in milliseconds.
    pub tick_ms: u64,
    /// Explicit token pin path. This choice is authoritative, but
    /// pinned-token capture is currently unqualified and fails closed.
    pub token: Option<PathBuf>,
    /// JSON-mode audit trail (4B-M4): one structured stderr line per
    /// privileged operation (object load, attach). Human mode stays
    /// silent (stderr is human-only/unstable there).
    pub json_audit: bool,
    /// Capture profile (T06 F8a): registry + live entry points both
    /// select this (never diverge); default keeps api-returns.
    pub profile: LifecycleProfile,
    /// M1 workload capture: attest the fixed helper before capture
    /// threads own authority fds, then collect the terminal natives
    /// plus per-context `KCTX` rows for the common typed report.
    /// Historical (non-workload) sessions leave this false and never
    /// spawn the helper.
    pub workload: bool,
}

impl Default for LiveConfig {
    /// `kernel-crypto`, unbounded, 1000ms ticks, no explicit token,
    /// no audit trail, `api-returns` profile, no workload capture.
    fn default() -> Self {
        Self {
            source: LIVE_SOURCE.to_owned(),
            duration_secs: None,
            tick_ms: DEFAULT_TICK_MS,
            token: None,
            json_audit: false,
            profile: LifecycleProfile::default(),
            workload: false,
        }
    }
}

/// Session-stop spans (R1 stop-cost gap): teardown telemetry,
/// never validity input. Measured inside the session tail
/// (quiesce → outcome assembly); the render span + wall total
/// join in `cmd_report`, which emits the single stop line.
/// `finish_us` is profile-shaped: agg = `sensor.finish()` (drain
/// stop); lifecycle = the P7-N5 stop-phase reconcile
/// (fence → bounded drain → close → quiet → finish).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStop {
    /// Stop-phase reconcile + drain stop in µs (profile-shaped,
    /// see above).
    pub finish_us: u64,
    /// `backend.finalize()` in µs.
    pub finalize_us: u64,
    /// Report assembly (feed + integrity + coverage) in µs.
    pub assemble_us: u64,
    /// Session end (tick loop break) — the stop wall starts here.
    pub ended: Instant,
}

/// Whole microseconds elapsed since `t` (saturating at `u64::MAX`
/// seconds — stop spans never approach it).
fn us_since(t: Instant) -> u64 {
    let elapsed = t.elapsed();
    elapsed
        .as_secs()
        .saturating_mul(1_000_000)
        .saturating_add(u64::from(elapsed.subsec_micros()))
}

/// R1 stop telemetry (machine-readable): one line joining the
/// session spans (`LiveOutcome.stop`) with the render + write span
/// measured from `t_render`. `total_us` spans session end → output
/// written; it is a SUPERSET of the sub-spans (residual =
/// uninstrumented teardown: map/drain close, detach, the
/// post-session agg occupancy walk, scheduling).
/// Without session spans the total covers render + write only and
/// the sub-spans read `null` — honest, never silent zero. Shared
/// by the `watch` and `report` finish paths: every clean session
/// ends with exactly one stop line.
pub fn emit_stop_line(outcome: &LiveOutcome, t_render: std::time::Instant, stderr: &mut dyn Write) {
    let render_us = us_since(t_render);
    let total_us = outcome
        .stop
        .map_or(render_us, |spans| us_since(spans.ended).max(render_us));
    let _ = writeln!(
        stderr,
        "{}",
        telemetry_stop_line(total_us, outcome.stop.as_ref(), render_us)
    );
}

/// Human `FENCE ...` line body (D4.3): `quiescent
/// fence_ns=<completion>` proves no admitted writer remained
/// when the terminal reads ran; `pending ...` says the drain
/// deadline exhausted and the snapshot stays non-atomic.
pub fn fence_line(fence: FenceState) -> String {
    match fence {
        FenceState::Quiescent { fence_ns } => {
            format!("quiescent fence_ns={fence_ns}")
        }
        FenceState::Pending => {
            String::from("pending (drain deadline exhausted; terminal sample non-atomic)")
        }
    }
}

/// Terminal kernel-fence outcome, render-side copy (D4.3: maps
/// from the backend's `CloseOutcome` at finalize — the report
/// crate never imports the fence type).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceState {
    /// Drained cleanly: no admitted writer remained on any lane.
    Quiescent {
        /// Completion timestamp (monotonic ns) recorded after
        /// the drain.
        fence_ns: u64,
    },
    /// Writers still inside when the drain deadline exhausted:
    /// no receipt, no exact accounting — the terminal sample
    /// stays non-atomic.
    Pending,
}

/// As-of-`live_since` split boundary (v0.5.0 P2B): the deciding
/// gate sample's cumulative rows, carried on the outcome so the
/// session/v1 producer and the measured workload split subtract the
/// same pre-live calls. `Some` exactly on gated sessions whose gate
/// declared live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveBoundary {
    /// The split point (monotonic ns): calls at/after it are
    /// measured, calls before it are pre-live.
    pub live_since_ns: u64,
    /// When the read of `who` and `totals_calls` ended.
    pub read_end_ns: u64,
    /// Pre-live row stamp (strictly below `live_since_ns`).
    pub pre_stamp_ns: u64,
    /// Cumulative who calls per `(kh, tgid)` at `live_since_ns`.
    pub who: Vec<canary::BoundaryWho>,
    /// Cumulative KTOT calls at `live_since_ns` (the
    /// measured-ledger subtrahend).
    pub totals_calls: u64,
}

impl LiveOutcome {
    /// Why the live-checked session failed, if it did. Every surface that
    /// names the window asks this, so none calls a failed capture complete.
    #[must_use]
    pub fn closing_failure(&self) -> Option<&str> {
        self.api_session
            .as_ref()
            .filter(|session| session.terminal.state == ApiTerminalState::Failed)
            .and_then(|session| session.terminal.stop_reason.as_deref())
    }
}

/// Live capture-window facts (v0.5.0 P2D): the configured and
/// measured window lengths plus the stop reason, mirroring the
/// workload-report v4 window fields on the live JSON (`capture_window`)
/// and human (`WINDOW` line) surfaces. `Some` on governed live
/// captures; `None` on hand-fed fixtures (rendered `unknown`/null —
/// never fabricated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveCaptureWindow {
    /// Configured window length in ns (`None` when unbounded).
    pub requested_duration_ns: Option<u64>,
    /// Measured window length in ns — the gated measurement
    /// interval when a session/v1 rode along, else the capture
    /// walls (`None` only where no walls exist).
    pub actual_duration_ns: Option<u64>,
    /// Why the window stopped early: the R4 reason when the gate
    /// itself was cut, `sigint` when the window was cut post-live,
    /// the v1 terminal reason when a terminal reconcile failed the
    /// session closed (finding-1 join — a failed session never
    /// renders a bare `complete`), `observation_cap` when the
    /// lifecycle observation cap ended capture early, else `None`
    /// on full-length runs.
    pub stop_reason: Option<String>,
}

/// One stashed terminal who row: the `(kh, tgid)` identity plus
/// the cumulative calls and the folded caller identity behind one
/// session/v1 row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StashedWhoRow {
    /// Row identity hash.
    pub kh: u64,
    /// Attributed thread-group id.
    pub tgid: u32,
    /// Terminal cumulative calls.
    pub calls: u64,
    /// Calling uid (low 32).
    pub uid: u32,
    /// Calling cgroup id.
    pub cgroup: u64,
}

/// Stashed terminal rows (v0.5.0 P2B): the parsed terminal natives
/// plus the projected who rows behind the session/v1 producer.
/// Built once in the tick driver (which owns the terminal sample);
/// the orchestrator consumes it without re-parsing snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StashedTerminal {
    /// Parsed terminal natives (identity-less rows skipped — see
    /// [`api_session_natives`]).
    pub natives: Vec<ParsedNative>,
    /// Projected terminal who rows.
    pub who: Vec<StashedWhoRow>,
    /// Session start lower bound (interval start when no live).
    pub started_ns: u64,
    /// Terminal sample time (interval end).
    pub end_ns: u64,
    /// The terminal fence proved quiescence.
    pub fence_quiescent: bool,
}

/// Terminal reconcile inputs (v0.5.0 P2B, spike §7 C2/F1/F3): the
/// post-detach fenced reads evaluated EXACTLY ONCE at quiescence.
/// A live declaration opens the measurement window but never
/// validates a session — gap > 0, a §5(e) counted-set who/agg
/// mismatch, drain-stop residue, a pending fence, or any nonzero
/// terminal loss counter fails the session closed
/// (session/v1 `terminal.state = failed`). Computed in the tick
/// driver (which owns the terminal sample + the cumulative
/// overflow sums); the orchestrator maps it to the terminal
/// receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalReconcile {
    /// Post-quiescent KTOT-vs-sum gap (`None` on skew — a skew at
    /// quiescence with no writers is itself a mismatch).
    pub gap: Option<u64>,
    /// Terminal counted-set agg calls (all tgids).
    pub counted_agg_calls: u64,
    /// Terminal counted-set who calls (all tgids).
    pub counted_who_calls: u64,
    /// Drain-stop queue drops (F3: read only at drain stop).
    pub queue_drops: u64,
    /// Drain-stop backlog bytes (F3).
    pub backlog_bytes: u64,
    /// Drain-stop busy flag (F3).
    pub busy: bool,
    /// The terminal fence never proved quiescence.
    pub fence_pending: bool,
    /// Cumulative terminal loss counters (ring/who/qskip are map
    /// counters; overflows are drain-window sums).
    pub ring_drops: u64,
    /// Cumulative `KATTRLOSS` insert-loss indicator.
    pub who_drops: u64,
    /// Cumulative `KQSKIP` queued-omission count.
    pub queued_omissions: u64,
    /// Cumulative `OVERFLOW` identities drained.
    pub overflow_identities: u64,
    /// Cumulative `CTX_OVERFLOW` identities drained.
    pub ctx_overflow_identities: u64,
    /// BPF program runs the kernel skipped during the session (`None`
    /// when that could not be measured). The maps reconcile perfectly
    /// without them, so only this counter can show the loss.
    pub kernel_misses: Option<u64>,
    /// Calls a hook saw but left uncounted, per `KDROP_SITES` site.
    /// They reach no map either.
    pub drops: [u64; 8],
}

/// Uncounted calls across the sites that mean loss: every site below the
/// expected destroy skip.
fn unexpected_drops(drops: &[u64; 8]) -> u64 {
    drops[..KDROP_DESTROY]
        .iter()
        .fold(0, |acc, count| acc.saturating_add(*count))
}

/// The longest `stop_reason` a session may carry.
const STOP_REASON_MAX: usize = 256;

impl TerminalReconcile {
    /// Fails the session closed when any terminal evidence shows
    /// loss or an unproven read: [`Self::reasons`] joined, `None`
    /// when the terminal is clean.
    #[must_use]
    pub fn failed_reasons(&self) -> Option<String> {
        join_reasons(&self.reasons())
    }

    /// One fragment per kind of loss. Every fragment names measured
    /// values (complete evidence, zeros shown where a family fires).
    fn reasons(&self) -> Vec<String> {
        let mut reasons = Vec::new();
        match self.gap {
            Some(0) => {}
            Some(gap) => reasons.push(format!("terminal_gap:gap={gap}")),
            None => reasons.push("terminal_gap:unproven".to_owned()),
        }
        if self.counted_agg_calls != self.counted_who_calls {
            reasons.push(format!(
                "terminal_reconcile:agg={},who={}",
                self.counted_agg_calls, self.counted_who_calls
            ));
        }
        if self.queue_drops > 0 || self.backlog_bytes > 0 || self.busy {
            reasons.push(format!(
                "terminal_drain:queue_drops={},backlog_bytes={},busy={}",
                self.queue_drops, self.backlog_bytes, self.busy
            ));
        }
        if self.fence_pending {
            reasons.push("terminal_fence_pending".to_owned());
        }
        if self.ring_drops > 0
            || self.who_drops > 0
            || self.queued_omissions > 0
            || self.overflow_identities > 0
            || self.ctx_overflow_identities > 0
        {
            reasons.push(format!(
                "terminal_loss:ring_drops={},who_drops={},qskip={},overflow={},ctx_overflow={}",
                self.ring_drops,
                self.who_drops,
                self.queued_omissions,
                self.overflow_identities,
                self.ctx_overflow_identities,
            ));
        }
        match self.kernel_misses {
            Some(0) => {}
            Some(misses) => reasons.push(format!("terminal_misses:kernel={misses}")),
            None => reasons.push("terminal_misses:unmeasured".to_owned()),
        }
        if unexpected_drops(&self.drops) > 0 {
            let sites: Vec<String> = KDROP_SITES[..KDROP_DESTROY]
                .iter()
                .zip(self.drops)
                .filter(|(_, count)| *count > 0)
                .map(|(site, count)| format!("{site}={count}"))
                .collect();
            reasons.push(format!("terminal_drops:{}", sites.join(",")));
        }
        reasons
    }
}

/// Joins stop reasons with `;`. A session with too long a reason would be
/// refused, and the evidence lost with it, so what does not fit becomes
/// `;more`. Only whole reasons are dropped: a cut number would be wrong.
fn join_reasons(reasons: &[String]) -> Option<String> {
    let mut joined = reasons.first()?.clone();
    for reason in &reasons[1..] {
        if joined.len() + reason.len() + ";more".len() >= STOP_REASON_MAX {
            joined.push_str(";more");
            break;
        }
        joined.push(';');
        joined.push_str(reason);
    }
    Some(joined)
}

/// Live capture outcome (brief-exact shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveOutcome {
    /// Latest-per-row-key survivors (agg/totals/who upsert, idents
    /// appended disjoint per tick): ids unique-positive but sparse —
    /// evicted ticks leave gaps, never renumbering.
    pub observations: Vec<NativeObservation>,
    /// The backend's once-only end-of-session facts.
    pub summary: BackendSummary,
    /// Session coverage assembled from measurements only.
    pub coverage: CoverageSummary,
    /// Reconciled session integrity (rollup + the once-only shared feed).
    pub integrity: IntegritySummary,
    /// Terminal ARCH §4.1 machine state (1B-H4): `Finalized` on every
    /// `Ok` return — the machine's observable proof it governed this
    /// session end to end.
    pub terminal_state: SessionState,
    /// SIGINT ended the window early (4B-M5): the outcome is final
    /// evidence for a cut-short window — callers render and exit 3.
    pub interrupted: bool,
    /// Registry-enrichment outcome (T07-R2-09: `Some` on the
    /// lifecycle profile — the ledger's available/unavailable
    /// verdict reaches the user report; `None` where the profile
    /// never snapshots the registry, rendered as not-attempted,
    /// never silent).
    pub enrichment: Option<EnrichmentStatus>,
    /// Lifecycle request totals + per-stage loss (T11/P6: `Some` on
    /// the request-lifecycle profile — feeds the session-envelope
    /// coverage record and receipt; `None` where the profile runs no
    /// lifecycle reducer).
    pub lifecycle_totals: Option<LifecycleTotals>,
    /// Terminal kernel-fence outcome (D4.3: `Some` on the
    /// api-returns profile — `Quiescent` proves no admitted
    /// writer remained when the terminal reads ran, `Pending`
    /// means the drain deadline exhausted and the snapshot stays
    /// a non-atomic sample; `None` where no kcrypto fence
    /// closed, e.g. the lifecycle profile). Rendered evidence: a
    /// receipt removes the disproven `not_quiescent` reason
    /// counters but upgrades no dimension status (delivery still
    /// unproven — `Unknown` on a clean capture, `Partial` on
    /// measured loss, never `Complete`).
    pub fence: Option<FenceState>,
    /// Kernel FIPS mode read at finalize (D4.6: `Some` on live
    /// captures of either profile — enabled/disabled/unreadable,
    /// independently of lockdown and policy; `None` where the mode
    /// was never read, e.g. hand-fed fixtures). Rendered, never a
    /// coverage input.
    pub fips: Option<crate::runtime_facts::FipsState>,
    /// Session-stop spans (R1 telemetry): `Some` on governed
    /// sessions that time their tail; never rendered into the
    /// report (the renderer field-picks — this rides the stderr
    /// telemetry line via `cmd_report` instead).
    pub stop: Option<SessionStop>,
    /// M1 workload helper preflight (`Some` exactly when
    /// `LiveConfig.workload` is set): the verified launch target or
    /// the typed reason metadata is unavailable. Established before
    /// capture; consumed by the post-capture serve.
    pub workload_preflight: Option<WorkloadPreflight>,
    /// M1 terminal workload essentials (`Some` exactly when
    /// `LiveConfig.workload` is set): parsed terminal natives plus
    /// the system ledger and capture interval. Intermediate: the
    /// orchestrator joins it with the `KCTX` rows below.
    pub workload_terminal: Option<TerminalWorkload>,
    /// M1 joined workload capture (`Some` exactly when
    /// `LiveConfig.workload` is set and the post-finish `KCTX` walk
    /// succeeded): per-context rows plus ledger operands, ready for
    /// the common typed report.
    pub workload_capture: Option<WorkloadCapture>,
    /// M1 terminal program-miss account (`Some` exactly when
    /// `LiveConfig.workload` is set): consumed from
    /// `session_miss_terminal` before backend cleanup, rendered by
    /// the workload report section. Global/per-program telemetry
    /// only — never distributed across context rows.
    pub workload_misses: Option<MissTerminal>,
    /// Workload attribution failure (tier-2 P2W finding 2,
    /// narrowed by M10): `Some` exactly when a decided gated
    /// session's post-finish `KCTX` walk refused FENCE-SHAPED
    /// (pending/unproven fence — the join is the sole `Some`
    /// producer, so `Some` always means fence-shaped) — the
    /// ATTRIBUTION fails while the session survives (the v1 still
    /// assembles and persists; the gated finish exits 3 with a
    /// diagnostic when the retained terminal is non-Complete). The
    /// fence restriction stands: the walk is never read through.
    /// `None` everywhere else (joined captures, ungated sessions,
    /// and decided sessions whose walk failed NON-fence-shaped —
    /// those stay `Unusable` at exit 4, with no attribution
    /// diagnostic).
    pub workload_attribution_error: Option<String>,
    /// Decided canary receipt (`Some` exactly on gated sessions
    /// whose gate reached the measurement tail — live or interrupted
    /// during the canary; `None` ungated or stopped-undecided.
    /// Decided refusals return `Err` and carry their receipt on the
    /// error instead).
    pub canary_receipt: Option<canary::CanaryReceipt>,
    /// As-of-`live_since` split boundary (`Some` exactly when the
    /// gate declared live).
    pub live_boundary: Option<LiveBoundary>,
    /// Stashed terminal rows (aggregate profile only): the parsed
    /// terminal natives plus projected who rows behind the
    /// session/v1 producer.
    pub stashed_terminal: Option<StashedTerminal>,
    /// Terminal reconcile inputs (aggregate profile only): gap,
    /// counted-set reconcile, drain-stop residue, fence, and loss
    /// counters evaluated once at quiescence.
    pub terminal_reconcile: Option<TerminalReconcile>,
    /// Assembled api-return-session/v1 (`Some` exactly on gated
    /// sessions whose gate reached the measurement tail, carrying
    /// the phased rows plus readiness and terminal receipts;
    /// decided refusals carry theirs on the error instead).
    pub api_session: Option<ApiReturnSession>,
    /// Live capture-window facts (P2D): `Some` on governed live
    /// captures (set at finalize — the aggregate orchestrator
    /// joins the session/v1 interval and terminal here, the
    /// lifecycle driver sets its own walls); `None` on hand-fed
    /// fixtures.
    pub capture_window: Option<LiveCaptureWindow>,
}

/// Request-lifecycle terminal totals: the reducer equation plus every
/// per-stage loss counter, copied out of the [`LifecycleLedger`] at
/// session end. Feeds the session-envelope `coverage` record and the
/// terminal receipt — the envelope's global loss evidence.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LifecycleTotals {
    /// Reducer admits (submit lifecycles opened — the equation owner:
    /// `admitted == emitted + live`, `unfinished ⊆ emitted`).
    pub admitted: u64,
    /// Reducer emits (records produced via apply/finish).
    pub emitted: u64,
    /// Emitted records drained truthless by finish (subset of emitted).
    pub unfinished: u64,
    /// Reducer orphans/duplicates/ambiguity/admission failures.
    pub orphan: u64,
    /// Reducer duplicate edges.
    pub duplicate: u64,
    /// Reducer ambiguous edges.
    pub ambiguous: u64,
    /// Reducer fresh submits refused (live set full).
    pub admission_failed: u64,
    /// Decode submits refused (table full, id exhaustion, BPF taint).
    pub submit_refused: u64,
    /// Returns for invocations with no outstanding submit.
    pub unknown_invoc_returns: u64,
    /// Records failing twin validation.
    pub bad_records: u64,
    /// Gaps synthesized for same-invocation resubmits.
    pub gaps_synthesized: u64,
    /// Returns refused against an outstanding submit.
    pub stale_returns: u64,
    /// Adapter submits admitted without relation cover.
    pub cover_refused: u64,
    /// Callbacks naming no live or tombstoned token.
    pub callback_orphans: u64,
    /// Callbacks naming an ambiguous key.
    pub ambiguous_keys: u64,
    /// Tombstone FIFO evictions past capacity.
    pub tombstone_evictions: u64,
    /// Callbacks predating their submit.
    pub stale_callbacks: u64,
    /// Kernel `LLOSS` per-class deltas
    /// (reserve/disabled/badkey/fret/noslot).
    pub kernel_loss: [u64; 5],
    /// `LSETKLOSS` setkey-map pressure totals
    /// `[presence_full, token_full]` (P4; the map is created empty
    /// and only armed runs bump it, so the ledger absolute is the
    /// session total — no baseline subtraction).
    pub setkey_drops: [u64; 2],
    /// Completions dropped from retention past the ledger bound.
    pub retained_dropped: u64,
    /// Transform-lifetime loss, one counter per loss field the
    /// coverage path counts (P6-N5: no folding — each rides its own
    /// `tfm.*` stage so the export names the cause). Verdict-neutral
    /// inventory (`unknown_releases`) and truth accounting
    /// (admissions, completions, joined configs) stay out, exactly
    /// as in `count_loss`.
    pub tfm_submit_refused: u64,
    /// Tainted transform edges refused quietly.
    pub tfm_tainted_refused: u64,
    /// Transform entries refused past the pending table bound.
    pub tfm_table_full: u64,
    /// Success completions/admissions refused past the live bound.
    pub tfm_live_full: u64,
    /// Transform records failing twin validation.
    pub tfm_bad_records: u64,
    /// First-seen attempts with a zero transform word.
    pub tfm_unlinked_ops: u64,
    /// Transform returns for no outstanding attempt.
    pub tfm_unknown_returns: u64,
    /// Transform returns predating their entry.
    pub tfm_stale_returns: u64,
    /// Twin-valid returns for a parked entry of the other site.
    pub tfm_mismatched_returns: u64,
    /// Pending transform attempts finalized without return.
    pub tfm_unfinished: u64,
    /// Releases that proved nothing (generation stays live).
    pub tfm_ambiguous_releases: u64,
    /// Generations forced-retired by a new alloc at their base.
    pub tfm_forced_retires: u64,
    /// Destroy returns whose generation no longer holds the base.
    pub tfm_stale_releases: u64,
    /// Unbound destroys colliding with a live occupant.
    pub tfm_colliding_releases: u64,
    /// Joined configs with no attributable generation.
    pub tfm_config_unlinked: u64,
    /// First-seen admissions (creation boundary never observed).
    pub tfm_unobserved_boundary: u64,
    /// Retired transform tombstones evicted past the history bound.
    pub tfm_tombstone_evictions: u64,
    /// Session per-program recursion-miss delta sum (H2: the kernel
    /// skipped whole runs — the miss counter is the only witness).
    pub prog_miss_delta: u64,
    /// Accepted-but-unconsumed aggregate residual (accepted minus
    /// consumed, reserve, and noslot — the accounting equation
    /// broke). UNEXPLAINED unconditionally: backlog bytes can never
    /// exonerate edge counts (byte and edge units do not convert,
    /// and ring framing is unobservable from userspace) — so no
    /// backlog value zeroes this field.
    pub transport_residual: u64,
    /// Close-ring backlog in BYTES at quiet verdict (the measured
    /// close backlog, not an edge count — honestly labeled as bytes
    /// everywhere it rides). Nonzero voids clean exactly like any
    /// counted stage loss: backlog is unmeasured-at-close evidence,
    /// never an exoneration.
    pub close_backlog_bytes: u64,
    /// Driver-side observation-cap omissions (decoded records the
    /// session kept no observation for — counted, never silent).
    pub omitted: u64,
    /// Records whose terminal is `Unknown` (counted from the records
    /// themselves — the ambiguous branch emits `Unknown` without
    /// touching `unfinished`).
    pub unknown_terminals: u64,
}

impl LifecycleTotals {
    /// Copies terminal totals out of the session ledger plus the
    /// driver's own close stats. `kernel_loss` takes session DELTAS
    /// (post minus pre-arm baseline), never absolutes. Every loss
    /// counter the coverage path counts rides along (P6-N5):
    /// program-miss deltas, all transform loss fields, the
    /// transport residual, and the close-backlog byte measurement
    /// (P6r2-N1: its own honestly-labeled stage) — the envelope's
    /// global loss evidence.
    #[must_use]
    pub fn from_ledger(
        ledger: &LifecycleLedger,
        kernel_loss_delta: [u64; 5],
        omitted: u64,
        unknown_terminals: u64,
        backlog_bytes: u64,
    ) -> Self {
        // The transport residual, exactly as the coverage path
        // computes it (accepted minus consumed, reserve, and noslot —
        // the accounting equation broke) — UNEXPLAINED under ANY
        // backlog (P6r2-N1: bytes can never exonerate edge counts).
        // The backlog measurement rides alongside as its own
        // honestly-labeled bytes stage, never folded into the
        // residual and never zeroing it.
        let agg_sum: u64 = ledger
            .agg_accepted
            .iter()
            .fold(0, |sum, accepted| sum.saturating_add(*accepted));
        let hits_sum: u64 = ledger
            .edge_hits
            .iter()
            .fold(0, |sum, hits| sum.saturating_add(*hits));
        let residual = agg_sum
            .saturating_sub(hits_sum)
            .saturating_sub(ledger.kernel_loss[0])
            .saturating_sub(ledger.kernel_loss[4]);
        Self {
            admitted: ledger.reducer.admitted,
            emitted: ledger.reducer.emitted,
            unfinished: ledger.reducer.unfinished,
            orphan: ledger.reducer.orphan,
            duplicate: ledger.reducer.duplicate,
            ambiguous: ledger.reducer.ambiguous,
            admission_failed: ledger.reducer.admission_failed,
            submit_refused: ledger.decode.submit_refused,
            unknown_invoc_returns: ledger.decode.unknown_invoc_returns,
            bad_records: ledger.decode.bad_records,
            gaps_synthesized: ledger.decode.gaps_synthesized,
            stale_returns: ledger.decode.stale_returns,
            cover_refused: ledger.adapter.cover_refused,
            callback_orphans: ledger.adapter.callback_orphans,
            ambiguous_keys: ledger.adapter.ambiguous_keys,
            tombstone_evictions: ledger.adapter.tombstone_evictions,
            stale_callbacks: ledger.adapter.stale_callbacks,
            kernel_loss: kernel_loss_delta,
            setkey_drops: ledger.setkey_drops,
            retained_dropped: ledger.retained_dropped,
            tfm_submit_refused: ledger.tfm_stats.submit_refused,
            tfm_tainted_refused: ledger.tfm_stats.tainted_refused,
            tfm_table_full: ledger.tfm_stats.table_full,
            tfm_live_full: ledger.tfm_stats.live_full,
            tfm_bad_records: ledger.tfm_stats.bad_records,
            tfm_unlinked_ops: ledger.tfm_stats.unlinked_ops,
            tfm_unknown_returns: ledger.tfm_stats.unknown_returns,
            tfm_stale_returns: ledger.tfm_stats.stale_returns,
            tfm_mismatched_returns: ledger.tfm_stats.mismatched_returns,
            tfm_unfinished: ledger.tfm_stats.unfinished,
            tfm_ambiguous_releases: ledger.tfm_stats.ambiguous_releases,
            tfm_forced_retires: ledger.tfm_stats.forced_retires,
            tfm_stale_releases: ledger.tfm_stats.stale_releases,
            tfm_colliding_releases: ledger.tfm_stats.colliding_releases,
            tfm_config_unlinked: ledger.tfm_stats.config_unlinked,
            tfm_unobserved_boundary: ledger.tfm_stats.unobserved_boundary,
            tfm_tombstone_evictions: ledger.tfm_stats.tombstone_evictions,
            prog_miss_delta: prog_miss_delta_sum(&ledger.prog_misses),
            transport_residual: residual,
            close_backlog_bytes: backlog_bytes,
            omitted,
            unknown_terminals,
        }
    }

    /// Nonzero loss stages in fixed order (stage name + count) for the
    /// envelope loss map. Zero stages are ABSENT (empty map = no
    /// counted stage loss); every counter above that can witness loss
    /// appears here when nonzero — none are folded away silently.
    #[must_use]
    pub fn loss_stages(&self) -> Vec<(&'static str, u64)> {
        [
            ("reducer.orphan", self.orphan),
            ("reducer.duplicate", self.duplicate),
            ("reducer.ambiguous", self.ambiguous),
            ("reducer.admission_failed", self.admission_failed),
            ("decode.submit_refused", self.submit_refused),
            ("decode.unknown_invoc_returns", self.unknown_invoc_returns),
            ("decode.bad_records", self.bad_records),
            ("decode.gaps_synthesized", self.gaps_synthesized),
            ("decode.stale_returns", self.stale_returns),
            ("adapter.cover_refused", self.cover_refused),
            ("adapter.callback_orphans", self.callback_orphans),
            ("adapter.ambiguous_keys", self.ambiguous_keys),
            ("adapter.tombstone_evictions", self.tombstone_evictions),
            ("adapter.stale_callbacks", self.stale_callbacks),
            ("kernel.reserve", self.kernel_loss[0]),
            ("kernel.disabled", self.kernel_loss[1]),
            ("kernel.badkey", self.kernel_loss[2]),
            ("kernel.fret", self.kernel_loss[3]),
            ("kernel.noslot", self.kernel_loss[4]),
            ("setkey.presence_full", self.setkey_drops[0]),
            ("setkey.token_full", self.setkey_drops[1]),
            ("kernel.prog_miss_delta", self.prog_miss_delta),
            ("retained_dropped", self.retained_dropped),
            ("tfm.submit_refused", self.tfm_submit_refused),
            ("tfm.tainted_refused", self.tfm_tainted_refused),
            ("tfm.table_full", self.tfm_table_full),
            ("tfm.live_full", self.tfm_live_full),
            ("tfm.bad_records", self.tfm_bad_records),
            ("tfm.unlinked_ops", self.tfm_unlinked_ops),
            ("tfm.unknown_returns", self.tfm_unknown_returns),
            ("tfm.stale_returns", self.tfm_stale_returns),
            ("tfm.mismatched_returns", self.tfm_mismatched_returns),
            ("tfm.unfinished", self.tfm_unfinished),
            ("tfm.ambiguous_releases", self.tfm_ambiguous_releases),
            ("tfm.forced_retires", self.tfm_forced_retires),
            ("tfm.stale_releases", self.tfm_stale_releases),
            ("tfm.colliding_releases", self.tfm_colliding_releases),
            ("tfm.config_unlinked", self.tfm_config_unlinked),
            ("tfm.unobserved_boundary", self.tfm_unobserved_boundary),
            ("tfm.tombstone_evictions", self.tfm_tombstone_evictions),
            (
                "transport.agg_residual_unexplained",
                self.transport_residual,
            ),
            ("transport.close_backlog_bytes", self.close_backlog_bytes),
            ("driver.omitted", self.omitted),
        ]
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .collect()
    }

    /// Total counted stage loss (saturating — an overflowed total reads
    /// huge, never wraps to a clean-looking zero).
    #[must_use]
    pub fn loss_total(&self) -> u64 {
        self.loss_stages()
            .iter()
            .fold(0u64, |sum, (_, count)| sum.saturating_add(*count))
    }
}

/// Live failure: unusable environment (→ exit 4) or internal defect
/// (→ exit 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveError {
    /// Environmental: gate, detect, object, or denied bring-up. Names the
    /// reason; the caller exits 4.
    Unusable(String),
    /// Decided canary refusal (P2A-fix2 I3b): exit 4 like [`Self::Unusable`]
    /// with identical rendering, but threads the refusal receipt to
    /// P2B/P2C (session/v1 readiness needs it, and refusals carry no
    /// `LiveOutcome`). P2B matches this variant for the receipt.
    CanaryRefused {
        /// The spike R-vocabulary reason. The error path may append a
        /// `; known drain statistics: …` or `; cleanup also failed: …`
        /// suffix (like every variant) — `receipt.failure_reason`
        /// stays pristine R-vocabulary.
        reason: String,
        /// The decided refusal receipt (`live_since_ns=None`; boxed —
        /// the error travels every `Result` in the session).
        receipt: Box<canary::CanaryReceipt>,
        /// Secondary cleanup failure, if the session teardown that
        /// followed this decided refusal also failed. Structural (P2B
        /// matches it; never parse `reason`). `None` on the direct
        /// refusal path — only `finish_capture` sets it.
        cleanup_error: Option<String>,
        /// Assembled api-return-session/v1 for the refused session
        /// (all rows `pre_live`, terminal `failed`; boxed with the
        /// receipt). `None` when the refusal predates any sample
        /// (the terminal read itself failed).
        api_session: Option<Box<ApiReturnSession>>,
    },
    /// Defect marker: post-attach read failure, decode failure, or any
    /// unexpected error. The caller exits 1.
    Internal(String),
}

impl std::fmt::Display for LiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unusable(reason) => write!(f, "live session unusable: {reason}"),
            Self::CanaryRefused { reason, .. } => write!(f, "live session unusable: {reason}"),
            Self::Internal(reason) => write!(f, "live session internal error: {reason}"),
        }
    }
}

impl std::error::Error for LiveError {}

impl LiveError {
    /// kp2 exit for this failure (Task 2 maps through here).
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::Unusable(_) | Self::CanaryRefused { .. } => 4,
            Self::Internal(_) => 1,
        }
    }
}

/// Validate a finite capture window without panicking on clock overflow.
fn capture_deadline(start: Instant, seconds: Option<u64>) -> Result<Option<Instant>, LiveError> {
    match seconds {
        None => Ok(None),
        Some(0) => Err(LiveError::Internal(
            "capture duration must be at least one second".to_owned(),
        )),
        Some(seconds) => start
            .checked_add(Duration::from_secs(seconds))
            .map(Some)
            .ok_or_else(|| LiveError::Internal("capture duration overflows clock".to_owned())),
    }
}

/// Emit chunk: 8 KiB bounds one blocking write's worst case
/// against a slow sink (~0.8 s at the E04 1 KiB/100 ms stimulus),
/// so a fresh SIGINT aborts promptly instead of hanging teardown.
const EMIT_CHUNK_BYTES: usize = 8 * 1024;

/// Finalizes one stdout report (P7/T12 terminal-output seam): the
/// full text lands in bounded chunks with a stop check between AND
/// inside chunks (a fresh SIGINT aborts promptly instead of blocking
/// a slow sink forever), then a checked flush. Any write or flush
/// failure — or an interrupt mid-emit — reports the explicit
/// terminal output status on stderr and exits 1: a torn stream is
/// never a silent `code`. Healthy emits pass `code` through
/// untouched (success stays success, partial stays partial).
///
/// The SIGINT witness re-arms FIRST: the capture's own
/// interruption already latched into the outcome (`interrupted`,
/// exit 3) — a stale set must never abort the partial-window
/// render. Only a FRESH arrival after the re-arm aborts (a second
/// Ctrl-C during a slow emit). But after such a stop the output is
/// given up when nobody reads it.
///
/// P7-N1: the chunk body is a manual `write` loop, never `write_all`
/// (which retries `Interrupted` — exactly the hang: a blocked write
/// into a full pipe under `SA_RESTART` never surfaces the fresh
/// SIGINT). A witness-set `Interrupted` aborts with the torn-stream
/// status; a spurious `Interrupted` (foreign signal, witness clear)
/// retries; `WouldBlock` (a nonblocking sink momentarily full)
/// waits one poll slice and retries, so a stalled sink stays
/// interruptible rather than spinning. Production stdout is the
/// privilege [`InterruptibleWriter`](kryprobe_privilege::host::InterruptibleWriter)
/// (it waits in poll slices), so a fresh SIGINT aborts a
/// stalled emit within ~50 ms.
pub fn emit_stdout_text(
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    tool: &str,
    text: &str,
    code: i32,
) -> i32 {
    if SIGINT_SEEN.swap(false, Ordering::Relaxed) {
        stop_waiting_for_readers();
    }
    let bytes = text.as_bytes();
    let mut written = 0usize;
    for chunk in bytes.chunks(EMIT_CHUNK_BYTES) {
        // Capture already ended: only a FRESH SIGINT can arrive
        // during emit (a second Ctrl-C) — abort promptly with the
        // torn-stream status instead of blocking a slow sink.
        if SIGINT_SEEN.load(Ordering::Relaxed) {
            let _ = writeln!(
                stderr,
                "{tool}: stdout emit interrupted ({written}/{} bytes)",
                bytes.len()
            );
            return 1;
        }
        let mut off = 0usize;
        while off < chunk.len() {
            // Inside-chunk stop check (P7-N1): a slow sink paces a
            // single chunk over many paced writes — each one stays
            // interruptible, not just the chunk boundary.
            if SIGINT_SEEN.load(Ordering::Relaxed) {
                let _ = writeln!(
                    stderr,
                    "{tool}: stdout emit interrupted ({written}/{} bytes)",
                    bytes.len()
                );
                return 1;
            }
            match stdout.write(&chunk[off..]) {
                Ok(0) => {
                    // No progress without an error (`write_all`
                    // maps this to WriteZero): fail closed — a
                    // zero-write sink never completes the chunk.
                    let _ = writeln!(
                        stderr,
                        "{tool}: cannot write stdout: failed to write whole buffer"
                    );
                    return 1;
                }
                Ok(n) => {
                    off += n;
                    written += n;
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                    if SIGINT_SEEN.load(Ordering::Relaxed) {
                        let _ = writeln!(
                            stderr,
                            "{tool}: stdout emit interrupted ({written}/{} bytes)",
                            bytes.len()
                        );
                        return 1;
                    }
                    // Spurious (a foreign signal cut the write, the
                    // witness is clear): retry — never abort on a
                    // signal that is not ours.
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    // A nonblocking sink momentarily full: wait one
                    // slice and retry (the witness check above keeps
                    // the stall interruptible — a blocked-forever
                    // stall reads exactly like the old blocking
                    // write, except a fresh SIGINT aborts it).
                    std::thread::sleep(Duration::from_millis(STOP_POLL_MS));
                }
                Err(err) => {
                    let _ = writeln!(stderr, "{tool}: cannot write stdout: {err}");
                    return 1;
                }
            }
        }
    }
    if let Err(err) = stdout.flush() {
        let _ = writeln!(stderr, "{tool}: cannot flush stdout: {err}");
        return 1;
    }
    code
}

/// Gate check: every required capability must have probed present, else
/// `Unusable` naming each missing gate (1B-H1: the gate vocabulary is
/// core's [`RuntimeCapabilities::missing_gates`] — no CLI copy).
pub(crate) fn gate_check(
    stage: &str,
    required: &CapabilityRequirements,
    runtime: &RuntimeCapabilities,
) -> Result<(), LiveError> {
    let missing = runtime.missing_gates(required);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(LiveError::Unusable(format!(
            "{stage} capability gate unsatisfied for kcrypto: missing {}",
            missing.join(", ")
        )))
    }
}

/// Finds the kernel crypto instance and plans its capture.
pub(crate) fn plan_capture(
    backend: &dyn Backend,
    session: SessionId,
    runtime: &RuntimeCapabilities,
) -> Result<BackendPlan, LiveError> {
    let instances = backend
        .detect(&DetectContext { session, runtime })
        .map_err(|err| backend_err("kcrypto detect", err))?;
    let Some(instance) = instances.into_iter().next() else {
        return Err(LiveError::Unusable(
            "kcrypto detect found no instances".to_owned(),
        ));
    };
    let plan = backend
        .plan(
            &PlanContext { session, runtime },
            &instance,
            CaptureMode::Trace,
        )
        .map_err(|err| backend_err("kcrypto plan", err))?;
    gate_check("plan", &plan.required, runtime)?;
    Ok(plan)
}

/// The BPF object of the profile and the authority to load it.
pub(crate) fn load_inputs(cfg: &LiveConfig) -> Result<(Vec<u8>, Option<std::fs::File>), LiveError> {
    let (object_path, object_bytes) = match cfg.profile {
        LifecycleProfile::ApiReturns => kryprobe_privilege::resolve_kcrypto_object()
            .map_err(|err| LiveError::Unusable(format!("kcrypto object: {err}"))),
        LifecycleProfile::RequestLifecycle => kryprobe_privilege::resolve_lifecycle_object()
            .map_err(|err| LiveError::Unusable(format!("lifecycle object: {err}"))),
    }?;
    // 4B-M4: the object load is a privileged operation — in JSON mode
    // it leaves one structured stderr line (path + sha256). The hash
    // runs only when the line will print.
    if cfg.json_audit {
        let digest = kryprobe_privilege::sha256_hex(&object_bytes);
        emit_audit(true, &audit_object_line(&object_path, &digest));
    }
    if let Some(obstacle) = obstacles::find() {
        return Err(LiveError::Unusable(obstacle));
    }
    // Resolve authority after the object, before `configure` loads
    // anything. An explicit unqualified token never falls back to caps;
    // without one, a usable file-capability grant may supply authority.
    let token = capture_token_authority(
        cfg.token.as_deref(),
        crate::runtime_facts::process_has_bpf_caps(),
    )?;
    Ok((object_bytes, token))
}

/// Writes the attach audit line and one note for each hook that is not
/// observed on this kernel.
pub(crate) fn report_attach(
    json_audit: bool,
    points: Result<&[ConfiguredPoint], &BackendError>,
    attached_points: usize,
    expected_points: usize,
    coverage: &HookCoverage,
) {
    let audit = match points {
        Ok(points) => audit_attach_line_hooks(
            attached_points,
            expected_points,
            &audit_hook_words(points, coverage),
        ),
        Err(err) => {
            audit_attach_line_unavailable(attached_points, expected_points, &err.to_string())
        }
    };
    emit_audit(json_audit, &audit);
    // A kernel without some functions is ordinary, but a silent zero is not.
    let (core, route) = (&coverage.core, &coverage.route);
    let missing: Vec<&str> = core
        .missing
        .iter()
        .chain(&route.missing)
        .map(AsRef::as_ref)
        .collect();
    if !missing.is_empty() {
        kryprobe_privilege::note!("kryprobe: note: not in this kernel: {}", missing.join(", "));
    }
    let unclear = core.incompatible.iter().map(|drift| drift.symbol.as_str());
    let unclear: Vec<&str> = unclear
        .chain(route.incompatible.iter().map(|drift| drift.symbol.as_str()))
        .collect();
    if !unclear.is_empty() {
        kryprobe_privilege::note!(
            "kryprobe: note: not observed, because the type data of this kernel is unclear or \
             unknown to KryProbe: {}; 'kryprobe doctor' has the reasons",
            unclear.join(", ")
        );
    }
    for darken in &coverage.darkened {
        kryprobe_privilege::note!(
            "kryprobe: note: {} family darkened by layout (hooks validated, not attached): {}",
            darken.family.display(),
            darken.reason
        );
    }
}

/// Kernel functions that KryProbe knows and cannot observe on this kernel.
pub(crate) fn unavailable_hooks(coverage: &HookCoverage) -> Vec<String> {
    let (core, route) = (&coverage.core, &coverage.route);
    let mut names: Vec<String> = Vec::new();
    names.extend(
        core.missing
            .iter()
            .chain(&route.missing)
            .map(ToString::to_string),
    );
    names.extend(
        core.incompatible
            .iter()
            .map(|drift| drift.symbol.to_string()),
    );
    names.extend(
        route
            .incompatible
            .iter()
            .map(|drift| drift.symbol.to_string()),
    );
    names
}

fn capture_token_authority(
    explicit: Option<&std::path::Path>,
    has_caps: bool,
) -> Result<Option<std::fs::File>, LiveError> {
    crate::token::resolve_token_authority(explicit, has_caps).map_err(LiveError::Unusable)
}

/// Backend errors to live errors (1B-M2): every world condition —
/// refused/unsupported bring-up, budget exhaustion, target
/// instability, fired safety rules, ambiguous identity, corrupt input
/// — stays `Unusable` (exit 4: retry/fix env). Only
/// `BackendError::Internal` is a kryprobe defect (`Internal`, exit 1).
pub(crate) fn backend_err(stage: &str, err: BackendError) -> LiveError {
    match err {
        BackendError::Internal(_) => LiveError::Internal(format!("{stage}: {err}")),
        _ => LiveError::Unusable(format!("{stage}: {err}")),
    }
}

/// 1A-L9: one decode→map tail for the tick row blocks (agg, totals,
/// ident). Each block keeps its own parse, stamp, and key handling —
/// only the shared `decode` + `Internal` wrap folds here.
fn decode_tick_row(
    backend: &dyn Backend,
    decode_ctx: &DecodeContext,
    event: RawEvent<'_>,
    what: &str,
) -> Result<NativeObservation, LiveError> {
    backend
        .decode(decode_ctx, event)
        .map_err(|err| LiveError::Internal(format!("live decode {what}: {err}")))
}

/// Nonnegative sample difference, unavailable on missing totals, reverse skew,
/// or sum overflow. This value cannot establish insertion loss or quiescence.
fn ktot_gap_from_calls(agg_calls: &[u64], totals_calls: Option<u64>) -> Option<u64> {
    let sum = agg_calls
        .iter()
        .try_fold(0u64, |sum, calls| sum.checked_add(*calls))?;
    totals_calls?.checked_sub(sum)
}

/// Session measurements feeding the coverage assembly (all observed live,
/// never defaulted).
struct SessionMeasurements {
    attached_points: usize,
    expected_points: usize,
    /// Core hooks and families that this kernel does not offer.
    gaps: AttachGaps,
    totals_present: bool,
    ktot_gap: Option<u64>,
    agg_calls: Option<u64>,
    totals_calls: Option<u64>,
    ring_drops: u64,
    queue_drops: u64,
    backlog_bytes: u64,
    busy: bool,
    who_drops: u64,
    queued_omissions: u64,
    overflow_identities: u64,
    ctx_overflow_identities: u64,
    drops: [u64; 8],
    /// Folded kernel trampoline-guard skips (`None` when the miss
    /// terminal was unreadable — ADR-0013 surfaces it in every
    /// report format instead of only workload mode).
    kernel_misses: Option<u64>,
    /// The terminal fence closed `Quiescent`: no admitted writer
    /// remained when the terminal reads ran (D4.3). Removes the
    /// `not_quiescent` reason counters — the dimensions stay
    /// `Unknown` on a clean capture and `Partial` on measured
    /// loss, never `Complete`.
    snapshot_quiescent: bool,
    observations_decoded: u64,
    interval: ValidityInterval,
}

fn counter(name: &str, value: u64) -> DimensionCounter {
    DimensionCounter {
        name: name.to_owned(),
        value,
    }
}

/// Coverage from measurements only: `Complete` iff measured-clean,
/// `Partial` on measured loss, `Unknown` + reason counter when the
/// measurement is absent (never `Complete` on a missing input — the
/// no-silent-zeros rule). The interval stamps the session wall.
///
/// T02 (api-returns): terminal completion and kernel hook
/// delivery are unproven — so a zero-difference session still
/// reports `aggregate_counts`, `detailed_events`, and `completion`
/// as `Unknown` (S04). Snapshot quiescence IS proven since D4.3:
/// a `Quiescent` fence receipt removes the `not_quiescent` reason
/// counters (a `Pending` close keeps them). Kernel hook delivery
/// is measured since ADR-0013 (the `kernel_misses` counter
/// replaces the `unmeasured` reason when the miss terminal
/// reads); nonzero misses flip `aggregate_counts` to `Partial`.
/// Exact-count claims still require a clean misses read —
/// absence claims stay inconclusive.
fn session_coverage(m: &SessionMeasurements) -> CoverageSummary {
    let dim = |status| DimensionCoverage::new(status, m.interval);
    // Attach: counted at bring-up (always measured). A family or
    // core hook that this kernel does not offer is not in
    // `expected`, but forces Partial: no rows of its algorithms
    // must not read as "not used". Missing route hooks do not:
    // they differ between kernels, and stderr, the audit and
    // doctor name them.
    let mut attachment = dim(
        if m.attached_points == m.expected_points && m.gaps.is_empty() {
            CoverageStatus::CompleteForDeclaredBoundary
        } else {
            CoverageStatus::Partial
        },
    );
    attachment
        .counters
        .push(counter("probes_attached", m.attached_points as u64));
    attachment
        .counters
        .push(counter("probes_expected", m.expected_points as u64));
    for (name, value) in [
        ("uncovered:families_darkened", m.gaps.families_darkened),
        ("uncovered:core_hooks_unavailable", m.gaps.core_unavailable),
    ] {
        if value > 0 {
            attachment.counters.push(counter(name, value));
        }
    }
    // Only measured pre-KTOT skips or identity overflows establish loss.
    // Non-atomic map skew remains Unknown even when the difference is zero.
    // After a quiescent close there is no skew: calls in the totals but in
    // no row, other than the counted queued ones, found the table full.
    let measured_misses = m.kernel_misses.unwrap_or(0);
    let table_full = m.snapshot_quiescent && m.ktot_gap.unwrap_or(0) > m.queued_omissions;
    let mut aggregate_counts = dim(
        if unexpected_drops(&m.drops) > 0
            || m.overflow_identities > 0
            || m.ctx_overflow_identities > 0
            || measured_misses > 0
            || table_full
        {
            CoverageStatus::Partial
        } else {
            CoverageStatus::Unknown
        },
    );
    if table_full {
        aggregate_counts.counters.push(counter(
            CALLS_WITHOUT_ROW,
            m.ktot_gap.unwrap_or(0) - m.queued_omissions,
        ));
    }
    if !m.snapshot_quiescent {
        aggregate_counts
            .counters
            .push(counter("uncovered:aggregate_snapshot_not_quiescent", 1));
    }
    match m.kernel_misses {
        Some(misses) => aggregate_counts
            .counters
            .push(counter("kernel_misses", misses)),
        // Delivery unproven AND unmeasured: keep the reason counter
        // (never a silent zero).
        None => aggregate_counts
            .counters
            .push(counter("uncovered:kernel_delivery_unmeasured", 1)),
    }
    if let Some(calls) = m.agg_calls {
        aggregate_counts
            .counters
            .push(counter("snapshot_agg_calls", calls));
    } else {
        aggregate_counts
            .counters
            .push(counter("snapshot_agg_sum_overflow", 1));
    }
    if let Some(calls) = m.totals_calls {
        aggregate_counts
            .counters
            .push(counter("snapshot_totals_calls", calls));
    }
    match (m.totals_present, m.ktot_gap) {
        (true, Some(gap)) => {
            aggregate_counts.counters.push(counter("ktot_gap", gap));
            aggregate_counts
                .counters
                .push(counter("snapshot_gap_unreconciled", gap));
        }
        (false, _) => aggregate_counts
            .counters
            .push(counter("uncovered:ktot_baseline_missing", 1)),
        _ => aggregate_counts
            .counters
            .push(counter("snapshot_gap_unavailable", 1)),
    }
    for (site, name) in KDROP_SITES.iter().enumerate() {
        aggregate_counts
            .counters
            .push(counter(&format!("predrop_{name}"), m.drops[site]));
    }
    // Detailed events: measured ring drops + accumulated overflow. A
    // clean ring is still `Unknown`: transport health cannot prove the
    // kernel invoked the sensor for every operation (S04) — kernel-side
    // skips are invisible to the ring.
    let transport_partial = m.ring_drops != 0
        || m.overflow_identities != 0
        || m.ctx_overflow_identities != 0
        || m.queue_drops != 0
        || m.backlog_bytes != 0
        || m.busy;
    let mut detailed_events = dim(if !transport_partial {
        CoverageStatus::Unknown
    } else {
        CoverageStatus::Partial
    });
    if !transport_partial {
        detailed_events
            .counters
            .push(counter("uncovered:kernel_delivery_unmeasured", 1));
    }
    detailed_events
        .counters
        .push(counter("ring_drops", m.ring_drops));
    detailed_events
        .counters
        .push(counter("overflow_identities", m.overflow_identities));
    // F8 (M1 review): the ctx identity-overflow magnitude rides the
    // sealed report next to its KIDN twin — the M1 judge pins it
    // (0 below capacity, >= 1 on churn_full).
    detailed_events.counters.push(counter(
        "ctx_overflow_identities",
        m.ctx_overflow_identities,
    ));
    detailed_events.counters.extend([
        counter("user_queue_drops", m.queue_drops),
        counter("terminal_backlog_bytes", m.backlog_bytes),
        counter("terminal_busy", u64::from(m.busy)),
    ]);
    if !m.snapshot_quiescent {
        detailed_events
            .counters
            .push(counter("uncovered:aggregate_snapshot_not_quiescent", 1));
    }
    // Tier-2 C6: EITHER attribution-loss signal weakens the
    // dimension — insert failures (`who_drops`) or deliberate
    // queued omissions (`queued_omissions`). Checking only
    // `who_drops` claimed complete attribution while omissions
    // went uncovered (the report gap emission keys off this
    // status, so `Partial` surfaces the gap).
    let mut attribution = dim(if m.who_drops > 0 || m.queued_omissions > 0 {
        CoverageStatus::Partial
    } else {
        CoverageStatus::CompleteForDeclaredBoundary
    });
    attribution.counters.push(counter("who_drops", m.who_drops));
    attribution
        .counters
        .push(counter("queued_omissions", m.queued_omissions));
    // Completion: the api-returns sensor observes returns, never
    // terminal request completion — always `Unknown`, with the
    // decoded count kept as a magnitude, not a completeness proof.
    let mut completion = dim(CoverageStatus::Unknown);
    completion
        .counters
        .push(counter("observations_decoded", m.observations_decoded));
    completion
        .counters
        .push(counter("uncovered:completion_unobserved", 1));
    // Declared-boundary vacuous dimensions: the kcrypto-v0.1 contract
    // observes the whole machine (no target selection), kernel symbols
    // (detect resolved them — reaching here proves it), ctx-class-only
    // attribution (C10: every row carries a context class), and no
    // cross-backend correlation (single-backend session). Nothing in the
    // declared boundary is omitted, so these are `Complete`.
    CoverageSummary {
        target_population: dim(CoverageStatus::CompleteForDeclaredBoundary),
        object_discovery: dim(CoverageStatus::CompleteForDeclaredBoundary),
        attachment,
        aggregate_counts,
        detailed_events,
        attribution,
        correlation: dim(CoverageStatus::CompleteForDeclaredBoundary),
        completion,
    }
}

/// Lifecycle coverage from the terminal ledger (T06 item 4 twin of
/// [`session_coverage`]): same no-silent-zeros rule — `Complete` iff
/// measured-clean, `Partial` on measured loss, `Unknown` + reason
/// counter when the measurement is absent.
///
/// The one dimension that differs structurally is `completion`: the
/// aggregate sensor observes returns, never terminal request
/// completion (always `Unknown`), while the lifecycle sensor pairs
/// submit with terminal truth per request — so a session whose every
/// decoded record grounded (`unfinished == 0` AND zero
/// `Unknown`-terminal records — the ambiguous branch emits `Unknown`
/// without touching `unfinished`, so the driver counts terminals
/// from the records themselves) completes
/// `CompleteForDeclaredBoundary` over the admitted requests. The
/// S04 kernel-delivery caveat (requests with zero delivered edges
/// are invisible) rides `aggregate_counts`/`detailed_events` as
/// `Unknown`, never silently inside `completion`.
/// Driver-measured close stats (beyond the terminal ledger): the
/// driver sees every record and the quiet verdict, so it counts
/// `Unknown` terminals, truncation, and close backlog itself.
struct LifecycleCloseStats {
    /// Records with `Terminal::Unknown` (ambiguous or truthless).
    unknown_terminals: u64,
    /// Decoded records dropped by the observation cap (COUNTED, not
    /// a flag — feeds `observations_truncated` and integrity).
    omitted: u64,
    /// Quiet-verdict close backlog in ring bytes.
    backlog_bytes: u64,
}

fn lifecycle_coverage(
    ledger: &LifecycleLedger,
    attached_points: usize,
    expected_points: usize,
    observations_decoded: u64,
    close: &LifecycleCloseStats,
    interval: ValidityInterval,
) -> CoverageSummary {
    let dim = |status| DimensionCoverage::new(status, interval);
    // Attach: counted at bring-up (always measured).
    let mut attachment = dim(if attached_points == expected_points {
        CoverageStatus::CompleteForDeclaredBoundary
    } else {
        CoverageStatus::Partial
    });
    attachment
        .counters
        .push(counter("probes_attached", attached_points as u64));
    attachment
        .counters
        .push(counter("probes_expected", expected_points as u64));
    // Count-corrupting loss: any kernel loss class (reserve failures
    // drop edges; disabled/badkey/fret mean the sensor skipped work),
    // any per-program recursion-miss session delta (H2: the kernel
    // skipped whole runs — no edge, no LLOSS, only the miss counter
    // sees it), any refused/corrupt/synthesized/stale decode
    // evidence, any reducer evidence that never became a
    // trustworthy record (orphans, ambiguous, admission failures),
    // any callback-adapter loss (P4-N1: refused cover, orphans,
    // ambiguity gaps, tombstone evictions, stale callbacks — all
    // five vote, same as the backend buckets),
    // and any transform-lifetime loss (T07-05/R3: refused,
    // unadmitted, unjoined, or uncertain-identity transform
    // evidence corrupts the generations the report counts —
    // normal transform accounting stays unmapped, same as the
    // backend buckets; unbound destroys ride the inventory
    // counter below, never the loss vote — T07-R2-05).
    // Duplicates repeat known state — no information lost, never
    // flipping. A loss-clean ledger is still `Unknown`: internal
    // pairing cannot prove kernel hook-delivery (S04/G9 twin).
    // (T07-R3-02: an unbound destroy colliding with a live occupant
    // votes here — indeterminate identity, never inventory.)
    let count_loss = ledger
        .kernel_loss
        .iter()
        .fold(0u64, |sum, loss| sum.saturating_add(*loss));
    let count_loss = count_loss
        // P4: setkey-map insert refusals are counted stage loss,
        // like every other kernel-side refusal above.
        .saturating_add(ledger.setkey_drops[0])
        .saturating_add(ledger.setkey_drops[1])
        .saturating_add(prog_miss_delta_sum(&ledger.prog_misses))
        .saturating_add(ledger.decode.submit_refused)
        .saturating_add(ledger.decode.unknown_invoc_returns)
        .saturating_add(ledger.decode.bad_records)
        .saturating_add(ledger.decode.gaps_synthesized)
        .saturating_add(ledger.decode.stale_returns)
        .saturating_add(ledger.reducer.orphan)
        .saturating_add(ledger.reducer.ambiguous)
        .saturating_add(ledger.reducer.admission_failed)
        .saturating_add(ledger.adapter.cover_refused)
        .saturating_add(ledger.adapter.callback_orphans)
        .saturating_add(ledger.adapter.ambiguous_keys)
        .saturating_add(ledger.adapter.tombstone_evictions)
        .saturating_add(ledger.adapter.stale_callbacks)
        .saturating_add(ledger.tfm_stats.submit_refused)
        .saturating_add(ledger.tfm_stats.tainted_refused)
        .saturating_add(ledger.tfm_stats.table_full)
        .saturating_add(ledger.tfm_stats.live_full)
        .saturating_add(ledger.tfm_stats.bad_records)
        .saturating_add(ledger.tfm_stats.unlinked_ops)
        .saturating_add(ledger.tfm_stats.unknown_returns)
        .saturating_add(ledger.tfm_stats.stale_returns)
        .saturating_add(ledger.tfm_stats.mismatched_returns)
        .saturating_add(ledger.tfm_stats.unfinished)
        .saturating_add(ledger.tfm_stats.ambiguous_releases)
        .saturating_add(ledger.tfm_stats.forced_retires)
        .saturating_add(ledger.tfm_stats.stale_releases)
        .saturating_add(ledger.tfm_stats.colliding_releases)
        .saturating_add(ledger.tfm_stats.config_unlinked)
        .saturating_add(ledger.tfm_stats.unobserved_boundary)
        .saturating_add(ledger.tfm_stats.tombstone_evictions);
    let mut aggregate_counts = dim(if count_loss > 0 {
        CoverageStatus::Partial
    } else {
        CoverageStatus::Unknown
    });
    if count_loss == 0 {
        aggregate_counts
            .counters
            .push(counter("uncovered:kernel_delivery_unmeasured", 1));
    }
    for (hook, hits) in ledger.edge_hits.iter().enumerate() {
        aggregate_counts
            .counters
            .push(counter(&format!("edge_hits_hook{hook}"), *hits));
    }
    aggregate_counts
        .counters
        .push(counter("count_loss", count_loss));
    // T07-R2-05, narrowed T07-R3-02: unbound destroys at
    // UNOCCUPIED bases stay VISIBLE as inventory (expected
    // digest/shash releases share the counter with destroy-only
    // missed identities that never touched in-boundary state) —
    // verdict-neutral, never silent, never a loss vote. Unbound
    // destroys colliding with a live occupant vote loss via
    // `colliding_releases` in the sums above, never here.
    aggregate_counts.counters.push(counter(
        "unbound_destroy_inventory",
        ledger.tfm_stats.unknown_releases,
    ));
    aggregate_counts.counters.push(counter(
        "prog_miss_delta",
        prog_miss_delta_sum(&ledger.prog_misses),
    ));
    aggregate_counts
        .counters
        .push(counter("submits_admitted", ledger.reducer.admitted));
    // Detailed events: measured ring reserve failures + retention
    // drops + close-time ring backlog + unexplained aggregate
    // residual (accepted minus consumed, reserve, and noslot with an
    // empty close ring — the accounting equation broke). A clean
    // transport is still `Unknown` (S04 twin: transport health
    // cannot prove the kernel invoked the sensor for every
    // operation).
    let ring_drops = ledger.kernel_loss[0];
    let agg_sum: u64 = ledger
        .agg_accepted
        .iter()
        .fold(0, |s, a| s.saturating_add(*a));
    let hits_sum: u64 = ledger.edge_hits.iter().fold(0, |s, h| s.saturating_add(*h));
    let residual = agg_sum
        .saturating_sub(hits_sum)
        .saturating_sub(ledger.kernel_loss[0])
        .saturating_sub(ledger.kernel_loss[4]);
    // A clean transport needs BOTH a zero residual and an empty
    // close ring (P6r2-N1: backlog bytes never explain edge counts —
    // the two ride as separate honest counters below, and either
    // nonzero flips `Partial`).
    let transport_clean = ring_drops == 0
        && ledger.retained_dropped == 0
        && close.backlog_bytes == 0
        && residual == 0;
    let mut detailed_events = dim(if transport_clean {
        CoverageStatus::Unknown
    } else {
        CoverageStatus::Partial
    });
    if transport_clean {
        detailed_events
            .counters
            .push(counter("uncovered:kernel_delivery_unmeasured", 1));
    }
    detailed_events
        .counters
        .push(counter("ring_drops", ring_drops));
    detailed_events
        .counters
        .push(counter("retained_dropped", ledger.retained_dropped));
    detailed_events
        .counters
        .push(counter("close_backlog_bytes", close.backlog_bytes));
    detailed_events
        .counters
        .push(counter("agg_accepted", agg_sum));
    detailed_events
        .counters
        .push(counter("agg_consumed", hits_sum));
    detailed_events
        .counters
        .push(counter("agg_residual_unexplained", residual));
    // Completion: every decoded record grounded in observed terminal
    // truth (no unfinished, no `Unknown` terminals, no truncation)
    // completes over the admitted requests — PROVISIONALLY (M2
    // provisional-hold: the commit ALSO requires a loss-clean ledger,
    // a clean transport, and a verified sensor identity, since any
    // miss voids the exact counts the completion claim rests on).
    // Truthless-drained, ambiguous, truncated, lossy, or
    // identity-void records flip `Partial` (their terminals are
    // explicit unknowns — or unattributed evidence — never trusted
    // results). Commit-before-report: nothing downstream reads a
    // completion verdict until this gate commits it.
    let commit_clean = count_loss == 0 && transport_clean && ledger.view_valid;
    let mut completion = dim(
        if ledger.reducer.unfinished == 0
            && close.unknown_terminals == 0
            && close.omitted == 0
            && commit_clean
        {
            CoverageStatus::CompleteForDeclaredBoundary
        } else {
            CoverageStatus::Partial
        },
    );
    completion
        .counters
        .push(counter("identity_verified", u64::from(ledger.view_valid)));
    completion
        .counters
        .push(counter("observations_decoded", observations_decoded));
    completion.counters.push(counter(
        "terminals_grounded",
        observations_decoded.saturating_sub(close.unknown_terminals),
    ));
    completion
        .counters
        .push(counter("unfinished_truthless", ledger.reducer.unfinished));
    completion
        .counters
        .push(counter("unknown_terminals", close.unknown_terminals));
    completion
        .counters
        .push(counter("observations_truncated", close.omitted));
    // Attribution: lifecycle rows carry no context class (the
    // aggregate ctx-class rationale does not transfer) — always
    // `Unknown` with the reason counter.
    let mut attribution = dim(CoverageStatus::Unknown);
    attribution
        .counters
        .push(counter("uncovered:attribution_unobserved", 1));
    // Correlation: transport-loss gaps, stale joins, unjoined
    // returns, refused submits, ambiguous evidence, and reducer
    // orphans are ALL correlation events — any flips `Partial`; a
    // single backend with zero such events completes the declared
    // boundary. (Round-3 minor: omitting `unknown_invoc_returns` /
    // `submit_refused` let a lone tainted return claim Complete.)
    // Transform join-health (T07-05/R3) joins the same count:
    // unjoined/dangling/misjoined transform attempts and
    // uncertain-identity releases are correlation events too.
    // (T07-R2-08: D4 bound refusals, tainted/unlinked edges, and
    // twin-validation refusals join as well — a refused identity
    // or unjoinable edge breaks the join claim exactly like a
    // stale return. Only the TRANSFORM `tombstone_evictions` stays
    // out: eviction drops retired tombstones whose records already
    // emitted; any late edge for one surfaces via unknown/stale.
    // The ADAPTER's five counters all JOIN (P4-N1): refused cover,
    // orphan/stale callbacks, and ambiguity gaps are unjoinable
    // completion evidence, and adapter tombstone eviction voids
    // the retention the join claim rests on. Unbound
    // destroys at UNOCCUPIED bases stay out too (T07-R2-05,
    // narrowed T07-R3-02: expected digest/shash releases are
    // unjoinable BY DESIGN — no identity exists to join — so they
    // ride inventory, never the join claim); an unbound destroy
    // colliding with a live occupant JOINS (indeterminate identity
    // AT an identity — the join claim cannot stand).
    let correlation_events = ledger
        .decode
        .gaps_synthesized
        .saturating_add(ledger.decode.stale_returns)
        .saturating_add(ledger.decode.unknown_invoc_returns)
        .saturating_add(ledger.decode.submit_refused)
        .saturating_add(ledger.decode.bad_records)
        .saturating_add(ledger.reducer.ambiguous)
        .saturating_add(ledger.reducer.orphan)
        .saturating_add(ledger.adapter.cover_refused)
        .saturating_add(ledger.adapter.callback_orphans)
        .saturating_add(ledger.adapter.ambiguous_keys)
        .saturating_add(ledger.adapter.tombstone_evictions)
        .saturating_add(ledger.adapter.stale_callbacks)
        .saturating_add(ledger.tfm_stats.unknown_returns)
        .saturating_add(ledger.tfm_stats.stale_returns)
        .saturating_add(ledger.tfm_stats.mismatched_returns)
        .saturating_add(ledger.tfm_stats.submit_refused)
        .saturating_add(ledger.tfm_stats.tainted_refused)
        .saturating_add(ledger.tfm_stats.table_full)
        .saturating_add(ledger.tfm_stats.live_full)
        .saturating_add(ledger.tfm_stats.bad_records)
        .saturating_add(ledger.tfm_stats.unlinked_ops)
        .saturating_add(ledger.tfm_stats.unfinished)
        .saturating_add(ledger.tfm_stats.ambiguous_releases)
        .saturating_add(ledger.tfm_stats.forced_retires)
        .saturating_add(ledger.tfm_stats.stale_releases)
        .saturating_add(ledger.tfm_stats.colliding_releases)
        .saturating_add(ledger.tfm_stats.config_unlinked)
        .saturating_add(ledger.tfm_stats.unobserved_boundary);
    let mut correlation = dim(if correlation_events == 0 {
        CoverageStatus::CompleteForDeclaredBoundary
    } else {
        CoverageStatus::Partial
    });
    correlation
        .counters
        .push(counter("correlation_events", correlation_events));
    // Declared-boundary vacuous dimensions (the session_coverage
    // rationale, unchanged: whole-machine, resolved symbols).
    CoverageSummary {
        target_population: dim(CoverageStatus::CompleteForDeclaredBoundary),
        object_discovery: dim(CoverageStatus::CompleteForDeclaredBoundary),
        attachment,
        aggregate_counts,
        detailed_events,
        attribution,
        correlation,
        completion,
    }
}

/// Spawn the closed-stdin watcher: EOF (or a stdin error, read as closed)
/// sets the stop flag. Input bytes are not a stop signal, and neither is
/// "nothing typed yet". Generic over
/// the reader so tests feed a cursor; production passes `stdin()`. The
/// handle is detached (never joined — a blocked stdin read has no
/// timeout; process exit reaps it).
///
/// 1A-M2: spawn failure (thread limit, memory pressure) is a genuine
/// OS error, so it returns `LiveError::Internal` — never a panic.
fn spawn_stdin_watcher<R: std::io::Read + Send + 'static>(
    reader: R,
    stop: Arc<AtomicBool>,
) -> Result<std::thread::JoinHandle<()>, LiveError> {
    std::thread::Builder::new()
        .name("kryprobe-stdin-watch".to_owned())
        .spawn(move || {
            let mut reader = reader;
            let mut buf = [0u8; 64];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    Ok(_) => {}
                    // Somebody made the terminal non-blocking, and nothing was
                    // typed.
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        std::thread::sleep(Duration::from_millis(STOP_POLL_MS));
                    }
                    Err(_) => {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
        })
        .map_err(|err| LiveError::Internal(format!("live stdin watcher spawn: {err}")))
}

/// Sleep one tick in stop-poll slices (early-out on the stop flag
/// or a recorded SIGINT).
fn sleep_tick(tick_ms: u64, stop: &AtomicBool) {
    let mut remaining = tick_ms;
    while remaining > 0 && !stop.load(Ordering::Relaxed) && !SIGINT_SEEN.load(Ordering::Relaxed) {
        let slice = remaining.min(STOP_POLL_MS);
        std::thread::sleep(Duration::from_millis(slice));
        remaining = remaining.saturating_sub(slice);
    }
}

/// Session sensor seam (P0-4 / 3A-C-T2): everything the tick driver
/// reads from the live sensor. Production serves [`RealSensor`]
/// (session-owned sensor + session drain); tests serve scripted ticks
/// with no privilege. `snapshot_tick` receives the shared stop flag
/// so a script can end the session after its Nth tick; the
/// production impl ignores it (deadline/stdin still stop the loop).
pub trait SessionSensor {
    /// One snapshot pass (`barrier_id` counts 1, 2, … per session).
    fn snapshot_tick(
        &mut self,
        barrier_id: u64,
        stop: &AtomicBool,
    ) -> Result<SnapshotRows, LiveError>;
    /// Fresh symbol table text for terminal caller rows with captured frames.
    fn kallsyms_text(&mut self) -> String;
    /// Who attribution rows for this tick (drops merge at finalize).
    fn snapshot_who(&mut self) -> Result<(Vec<WhoSnapshot>, u64), LiveError>;
    /// Running `KQSKIP` queued-omission count (v0.5.0 P2A: the canary
    /// judge's §5(d) input — the exact folded counter while Active).
    fn snapshot_qskip(&mut self) -> Result<u64, LiveError>;
    /// Close links, join the collector, and return one checked terminal sample.
    fn finish(&mut self) -> Result<AggregateTerminalSample, LiveError>;
    /// Error-path cleanup, including failures before the first tick. Idempotent;
    /// never read a new sample or turn an earlier failure into success.
    fn cleanup(&mut self) -> Result<Option<kryprobe_privilege::drain::DrainStats>, LiveError>;
}

/// Borrows the backend's sole sensor/collector owner; contains no link clones.
#[derive(Debug)]
pub struct RealSensor<'a> {
    backend: &'a KCryptoBackend,
    generation: PlanGeneration,
}

impl<'a> RealSensor<'a> {
    /// Construct the error-cleanup scope immediately after configure.
    pub fn new(backend: &'a KCryptoBackend, generation: PlanGeneration) -> Self {
        Self {
            backend,
            generation,
        }
    }

    /// Open the owned collector and return the original attachment count.
    pub fn open(&mut self) -> Result<usize, LiveError> {
        self.backend
            .open_session(self.generation)
            .map_err(|err| backend_err("live session drain", err))
    }
}

impl SessionSensor for RealSensor<'_> {
    fn snapshot_tick(
        &mut self,
        barrier_id: u64,
        _stop: &AtomicBool,
    ) -> Result<SnapshotRows, LiveError> {
        self.backend
            .session_tick(self.generation, barrier_id)
            .map_err(|err| backend_err("live snapshot", err))
    }

    fn kallsyms_text(&mut self) -> String {
        read_kallsyms()
    }

    fn snapshot_who(&mut self) -> Result<(Vec<WhoSnapshot>, u64), LiveError> {
        self.backend
            .session_who(self.generation)
            .map_err(|err| backend_err("live snapshot who", err))
    }

    fn snapshot_qskip(&mut self) -> Result<u64, LiveError> {
        self.backend
            .session_queued_omissions(self.generation)
            .map_err(|err| backend_err("live snapshot qskip", err))
    }

    fn finish(&mut self) -> Result<AggregateTerminalSample, LiveError> {
        self.backend
            .finish_session(self.generation)
            .map_err(|err| backend_err("live terminal sample", err))
    }

    fn cleanup(&mut self) -> Result<Option<kryprobe_privilege::drain::DrainStats>, LiveError> {
        self.backend
            .abort_session(self.generation)
            .map_err(|err| backend_err("live cleanup", err))
    }
}

/// Lifecycle session sensor seam (T06 item 4 twin of [`SessionSensor`]):
/// everything the lifecycle tick driver reads from the live backend.
/// Production serves [`RealLifecycleSensor`] (the shared backend's own
/// sensor, locked in place — no handle duplication); tests serve
/// scripted drains with no privilege. The seam owns the ring-clock
/// domain: [`now_ns`](LifecycleSessionSensor::now_ns) stamps the
/// coverage interval and the stop-time `finish` in `CLOCK_MONOTONIC`.
pub trait LifecycleSessionSensor {
    /// Drain newly produced ring records into the terminal ledger (at
    /// most `max_records` visits).
    fn drain_tick(&mut self, max_records: usize) -> Result<DrainOutcome, LiveError>;
    /// Wait for transport activity, returning by `max_wait` so the
    /// driver can service cancellation and its deadline. Readiness is
    /// only a hint; the next bounded drain remains authoritative. A
    /// `pending_writer` needs a bounded retry yield: reserved ring bytes
    /// can be readable to poll before their record is committed.
    fn wait_for_activity(
        &mut self,
        max_wait: Duration,
        pending_writer: bool,
    ) -> Result<(), LiveError>;
    /// Drain retained completions (each record surfaces once).
    fn take_completed(&mut self) -> Result<Vec<RequestRecord>, LiveError>;
    /// M2 read-after-ingest: re-verify sensor identity while attached
    /// (the ledger re-verifies post-detach; both feed the same sticky
    /// bit, and coverage consults it — a void verdict never aborts
    /// teardown, it flips the report).
    fn verify_identity(&self) -> Result<(), LiveError>;
    /// Stop phase 1 (P7-N5): raise the admission fence — fresh
    /// submits refuse counted from here on, while the sensor stays
    /// attached + ARMED so in-flight returns/callbacks keep joining.
    fn fence_admissions(&mut self) -> Result<(), LiveError>;
    /// Stop-phase in-flight (decoder outstanding + reducer pending):
    /// the bounded in-flight drain exits early at zero; anything
    /// left when the budget exhausts drains `Unknown` via
    /// [`Self::finish_stop`] (counted, never silent).
    fn in_flight(&self) -> Result<u64, LiveError>;
    /// Stop phase 4 (P7-N5): disarm + drop the attach links (no hook
    /// fires after; the closing drain converges). Runs AFTER the
    /// bounded in-flight drain + attached snapshot.
    fn close_input(&mut self) -> Result<(), LiveError>;
    /// Stop phase 5 (P7-N5): bounded quiet loop over the detached
    /// ring; the exact close backlog reaches the ledger (coverage
    /// flips on it).
    fn drain_quiet(&mut self) -> Result<QuietOutcome, LiveError>;
    /// Drain pending truthless into retention (stop-the-world): the
    /// final reconciliation at `stop_ns` (ring-clock domain).
    /// Returns nothing — read via [`Self::take_completed`].
    fn finish_stop(&mut self, stop_ns: u64) -> Result<(), LiveError>;
    /// Snapshot the terminal ledger (finalize + coverage read this).
    fn ledger(&self) -> Result<LifecycleLedger, LiveError>;
    /// Ring-clock now (`CLOCK_MONOTONIC` ns): the coverage interval
    /// walls and the `finish` stamp come from here (measured, never a
    /// separate wall clock the ring cannot share).
    fn now_ns(&self) -> Result<u64, LiveError>;
}

/// Production lifecycle sensor: the shared backend, whose mutex is the
/// single sensor owner (ticks lock it in place — the sensor is
/// `!Clone` by design, so no H1(b) handle duplication exists here).
#[derive(Debug)]
pub struct RealLifecycleSensor<'a> {
    backend: &'a LifecycleBackend,
}

impl<'a> RealLifecycleSensor<'a> {
    /// Borrows the shared backend's sensor owner for the session.
    #[must_use]
    pub fn new(backend: &'a LifecycleBackend) -> Self {
        Self { backend }
    }
}

impl LifecycleSessionSensor for RealLifecycleSensor<'_> {
    fn drain_tick(&mut self, max_records: usize) -> Result<DrainOutcome, LiveError> {
        self.backend
            .drain_tick(max_records)
            .map_err(|err| backend_err("live lifecycle drain", err))
    }

    fn take_completed(&mut self) -> Result<Vec<RequestRecord>, LiveError> {
        self.backend
            .take_completed()
            .map_err(|err| backend_err("live lifecycle take", err))
    }

    fn wait_for_activity(
        &mut self,
        max_wait: Duration,
        pending_writer: bool,
    ) -> Result<(), LiveError> {
        self.backend
            .wait_for_activity(max_wait, pending_writer)
            .map_err(|err| backend_err("live lifecycle wait", err))
    }

    fn verify_identity(&self) -> Result<(), LiveError> {
        self.backend
            .verify_identity()
            .map_err(|err| backend_err("live lifecycle identity", err))
    }

    fn fence_admissions(&mut self) -> Result<(), LiveError> {
        self.backend
            .fence_admissions()
            .map_err(|err| backend_err("live lifecycle fence", err))
    }

    fn in_flight(&self) -> Result<u64, LiveError> {
        self.backend
            .in_flight()
            .map_err(|err| backend_err("live lifecycle in-flight", err))
    }

    fn close_input(&mut self) -> Result<(), LiveError> {
        self.backend
            .close_input()
            .map_err(|err| backend_err("live lifecycle close", err))
    }

    fn drain_quiet(&mut self) -> Result<QuietOutcome, LiveError> {
        self.backend
            .drain_quiet()
            .map_err(|err| backend_err("live lifecycle quiet", err))
    }

    fn finish_stop(&mut self, stop_ns: u64) -> Result<(), LiveError> {
        self.backend
            .finish_stop(stop_ns)
            .map_err(|err| backend_err("live lifecycle finish", err))
    }

    fn ledger(&self) -> Result<LifecycleLedger, LiveError> {
        self.backend
            .lifecycle_ledger()
            .map_err(|err| backend_err("live lifecycle ledger", err))
    }

    fn now_ns(&self) -> Result<u64, LiveError> {
        monotonic_ns().map_err(|err| LiveError::Internal(format!("live lifecycle clock: {err}")))
    }
}

/// Latest-per-key identity (H2): mirrors the render's downstream
/// keys exactly — agg `(family, op, result, algorithm, driver,
/// context)` collapses to the shared `kh_of` identity hash (it covers
/// all six render fields); who matches `(key_hash, tgid)`; totals is
/// a singleton. Idents are disjoint across ticks and bypass the map
/// (every ident is kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ObsKey {
    Agg(u64),
    Totals,
    Who(u64, u32),
}

/// Latest-wins insert at first-seen position (H2): repeats overwrite
/// in place (cumulative counters supersede), new keys append in tick
/// order. Memory is O(keys + idents), never O(ticks × rows).
fn upsert_latest(
    index: &mut HashMap<ObsKey, usize>,
    observations: &mut Vec<NativeObservation>,
    key: ObsKey,
    observation: NativeObservation,
) {
    match index.entry(key) {
        Entry::Occupied(slot) => observations[*slot.get()] = observation,
        Entry::Vacant(slot) => {
            slot.insert(observations.len());
            observations.push(observation);
        }
    }
}

/// P2B terminal reconcile inputs, evaluated EXACTLY ONCE per
/// session from the terminal sample: the KTOT-vs-sum gap plus the
/// §5(e) counted-set who/agg sums for the **same native operation** as the gate
/// (which parse the terminal rows
/// directly — the ingested observations decode through the backend
/// into words; the reconcile needs raw numerics plus the
/// exact-alg match), the drain-stop residue, the fence fact, and
/// every terminal loss counter. A corrupt terminal row here is as
/// structural as one in ingestion (loud). The tick driver calls
/// this at quiescence; the Q3 lane-substitution pins drive it with
/// scripted terminal samples (production reconcile, not a
/// pre-selected terminal state).
pub(crate) fn reconcile_terminal_sample(
    terminal: &AggregateTerminalSample,
    closing_agg_calls: &[u64],
    closing_totals_calls: Option<u64>,
    overflow_identities: u64,
    ctx_overflow_identities: u64,
    kernel_misses: Option<u64>,
    route: canary::CompletionRoute,
) -> Result<TerminalReconcile, LiveError> {
    let gap = ktot_gap_from_calls(closing_agg_calls, closing_totals_calls);
    let mut counted_khs = std::collections::HashSet::new();
    let mut counted_agg_calls = 0u64;
    for row in &terminal.snapshot.rows {
        let parsed = parse_snapshot_row(row.as_bytes())
            .map_err(|err| LiveError::Internal(format!("live reconcile agg: {err}")))?;
        let ParsedRow::Agg { kagg, vagg } = parsed else {
            return Err(LiveError::Internal(
                "live reconcile agg: unexpected row kind".to_owned(),
            ));
        };
        if kagg.fam() == KFAM_AHASH && kagg.op() == route.op() && canary::alg_is_canary(&kagg.alg())
        {
            counted_khs.insert(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
            counted_agg_calls = counted_agg_calls.saturating_add(vagg.calls);
        }
    }
    let mut counted_who_calls = 0u64;
    for who in &terminal.who {
        if counted_khs.contains(&who.key.kh) {
            counted_who_calls = counted_who_calls.saturating_add(who.val.calls);
        }
    }
    Ok(TerminalReconcile {
        gap,
        counted_agg_calls,
        counted_who_calls,
        queue_drops: terminal.drain.queue_drops,
        backlog_bytes: terminal.drain.backlog_bytes,
        busy: terminal.drain.busy,
        fence_pending: !matches!(terminal.fence, CloseOutcome::Quiescent(_)),
        ring_drops: u64::from(terminal.snapshot.drops),
        who_drops: terminal.who_drops,
        queued_omissions: terminal.queued_omissions,
        overflow_identities,
        ctx_overflow_identities,
        kernel_misses,
        drops: terminal.drops,
    })
}

/// Total skipped program runs, when the kernel counters were readable.
fn measured_misses(misses: &MissTerminal) -> Option<u64> {
    match misses {
        MissTerminal::Available(deltas) => Some(
            deltas
                .iter()
                .fold(0u64, |acc, d| acc.saturating_add(d.miss_delta)),
        ),
        MissTerminal::Unavailable { .. } => None,
    }
}

/// The kernel functions whose probes were skipped, as counters of the report.
fn missed_functions(misses: &MissTerminal) -> Vec<DimensionCounter> {
    let MissTerminal::Available(deltas) = misses else {
        return Vec::new();
    };
    let skipped = deltas.iter().filter(|delta| delta.miss_delta > 0);
    let name = |section: &str| section.rsplit('/').next().unwrap_or_default().to_owned();
    skipped
        .map(|delta| {
            let function = name(&delta.section);
            counter(&format!("{MISSED_IN}{function}"), delta.miss_delta)
        })
        .collect()
}

/// Governed tick driver over a caller-supplied sensor (P0-4 +
/// 1B-H4): the ARCH §4.1 machine walks `Attaching -> Observing ->
/// Quiescing -> Draining -> Finalized` on the success path; any
/// failure after `Observing` parks it in `FailedPartial` (best-effort
/// — the original error always wins, fail-closed preserved).
///
/// Callers bring the controller to `Attaching` first (production via
/// `run_live_session` bring-up); a refused entry hop is a loud
/// `Internal`, never a silent skip. The legacy concrete argument is retained
/// for caller compatibility; the sensor owns terminal receipt staging.
#[allow(clippy::too_many_arguments)]
pub fn drive_session(
    cfg: &LiveConfig,
    backend: &dyn Backend,
    sensor: &mut dyn SessionSensor,
    stop: &AtomicBool,
    attached_points: usize,
    expected_points: usize,
    families_darkened: u64,
    session: SessionId,
    generation: PlanGeneration,
    issuer: &IdIssuer,
    concrete: Option<&KCryptoBackend>,
    controller: &mut SessionController,
    progress: Option<&TickProgress>,
) -> Result<LiveOutcome, LiveError> {
    drive_session_after_gate(
        cfg,
        backend,
        sensor,
        stop,
        attached_points,
        expected_points,
        AttachGaps {
            families_darkened,
            core_unavailable: 0,
        },
        session,
        generation,
        issuer,
        concrete,
        controller,
        progress,
        canary::CompletionRoute::Digest,
    )
}

#[allow(clippy::too_many_arguments)]
fn drive_session_after_gate(
    cfg: &LiveConfig,
    backend: &dyn Backend,
    sensor: &mut dyn SessionSensor,
    stop: &AtomicBool,
    attached_points: usize,
    expected_points: usize,
    gaps: AttachGaps,
    session: SessionId,
    generation: PlanGeneration,
    issuer: &IdIssuer,
    concrete: Option<&KCryptoBackend>,
    controller: &mut SessionController,
    progress: Option<&TickProgress>,
    route: canary::CompletionRoute,
) -> Result<LiveOutcome, LiveError> {
    let result = (|| {
        hop(controller, SessionState::Observing, "session start")?;
        drive_session_inner(
            cfg,
            backend,
            sensor,
            stop,
            attached_points,
            expected_points,
            gaps,
            session,
            generation,
            issuer,
            controller,
            progress,
            concrete,
            route,
        )
    })();
    if result.is_err() {
        let _ = controller.transition(SessionState::FailedPartial);
    }
    finish_capture(result, sensor)
}

fn finish_capture(
    result: Result<LiveOutcome, LiveError>,
    sensor: &mut dyn SessionSensor,
) -> Result<LiveOutcome, LiveError> {
    match result {
        Ok(outcome) => Ok(outcome),
        Err(primary) => match sensor.cleanup() {
            Ok(None) => Err(primary),
            Ok(Some(stats)) => Err(match primary {
                LiveError::Internal(message) => {
                    LiveError::Internal(format!("{message}; known drain statistics: {stats:?}"))
                }
                LiveError::Unusable(message) => {
                    LiveError::Unusable(format!("{message}; known drain statistics: {stats:?}"))
                }
                LiveError::CanaryRefused {
                    reason,
                    receipt,
                    cleanup_error,
                    api_session,
                } => LiveError::CanaryRefused {
                    reason: format!("{reason}; known drain statistics: {stats:?}"),
                    receipt,
                    cleanup_error,
                    api_session,
                },
            }),
            // A decided refusal keeps its receipt (P2B needs it for the
            // session/v1 readiness receipt) even when teardown also fails:
            // the cleanup error rides structurally, never by replacing
            // the variant (which would also flip exit 4 to exit 1).
            Err(cleanup) => Err(match primary {
                LiveError::CanaryRefused {
                    reason,
                    receipt,
                    api_session,
                    ..
                } => LiveError::CanaryRefused {
                    reason: format!("{reason}; cleanup also failed: {cleanup}"),
                    receipt,
                    cleanup_error: Some(cleanup.to_string()),
                    api_session,
                },
                _ => LiveError::Internal(format!("{primary}; cleanup also failed: {cleanup}")),
            }),
        },
    }
}

/// One governed session hop (1B-H4): a refused hop is a loud
/// `Internal` naming the stage — phase reorderings fail here, not
/// silently.
fn hop(controller: &mut SessionController, to: SessionState, stage: &str) -> Result<(), LiveError> {
    controller
        .transition(to)
        .map_err(|err| LiveError::Internal(format!("live session machine refused {stage}: {err}")))
}

fn ingest_aggregate_rows(
    backend: &dyn Backend,
    decode_ctx: &DecodeContext<'_>,
    snap: &SnapshotRows,
    observations: &mut Vec<NativeObservation>,
    latest: &mut HashMap<ObsKey, usize>,
) -> Result<(Vec<u64>, Option<u64>), LiveError> {
    let mut tick_agg_calls = Vec::with_capacity(snap.rows.len());
    let mut tick_totals_calls = None;
    for row in &snap.rows {
        let parsed = parse_snapshot_row(row.as_bytes())
            .map_err(|err| LiveError::Internal(format!("live parse agg: {err}")))?;
        let ParsedRow::Agg { kagg, vagg } = parsed else {
            return Err(LiveError::Internal(
                "live parse agg: unexpected row kind".to_owned(),
            ));
        };
        tick_agg_calls.push(vagg.calls);
        let key = ObsKey::Agg(kh_of(
            kagg.fam(),
            kagg.op(),
            kagg.res(),
            kagg.ctx(),
            &kagg.alg(),
            &kagg.drv(),
        ));
        let observation = decode_tick_row(
            backend,
            decode_ctx,
            raw_event_stamped(row.as_bytes(), vagg.last_ns),
            "agg",
        )?;
        upsert_latest(latest, observations, key, observation);
    }
    if let Some(totals) = &snap.totals {
        let parsed = parse_snapshot_row(totals.as_bytes())
            .map_err(|err| LiveError::Internal(format!("live parse totals: {err}")))?;
        let ParsedRow::Totals { vagg } = parsed else {
            return Err(LiveError::Internal(
                "live parse totals: unexpected row kind".to_owned(),
            ));
        };
        tick_totals_calls = Some(vagg.calls);
        let observation = decode_tick_row(
            backend,
            decode_ctx,
            raw_event_stamped(totals.as_bytes(), vagg.last_ns),
            "totals",
        )?;
        upsert_latest(latest, observations, ObsKey::Totals, observation);
    }
    for ident in &snap.idents {
        let parsed = parse_snapshot_row(ident.as_bytes())
            .map_err(|err| LiveError::Internal(format!("live parse ident: {err}")))?;
        let ParsedRow::Ident { kctl } = parsed else {
            return Err(LiveError::Internal(
                "live parse ident: unexpected row kind".to_owned(),
            ));
        };
        let observation = decode_tick_row(
            backend,
            decode_ctx,
            raw_event_stamped(ident.as_bytes(), kctl.val2),
            "ident",
        )?;
        // Idents are disjoint across ticks: every one is kept.
        observations.push(observation);
    }
    Ok((tick_agg_calls, tick_totals_calls))
}

fn ingest_who_rows(
    whos: &[WhoSnapshot],
    issuer: &IdIssuer,
    table: &SymTable<'_>,
    observations: &mut Vec<NativeObservation>,
    latest: &mut HashMap<ObsKey, usize>,
) -> Result<(), LiveError> {
    for who in whos {
        let id = issuer
            .issue()
            .map_err(|_| LiveError::Internal("live who id exhausted".to_owned()))?;
        upsert_latest(
            latest,
            observations,
            ObsKey::Who(who.key.kh, who.key.tgid),
            observation_for_who(who, id, table),
        );
    }
    Ok(())
}

/// Tick driver over a caller-supplied sensor (P0-4): the tick loop
/// (snapshot → parse each row once → decode each → who attribution
/// with latest-per-key accumulation), then finalize ONCE and the
/// shared feed ONCE, then coverage from the session measurements.
/// NEVER finalizes per tick (D1/M1).
#[allow(clippy::too_many_arguments)]
/// Context-table sizes for one capture. A workload report holds at
/// most 1,024 rows and is refused above that, so workload captures keep
/// the object's sizes: there the excess is counted as unknown instead.
pub(crate) fn context_capacity(workload: bool, cpus: Option<u32>) -> ContextCapacity {
    match cpus {
        Some(cpus) if !workload => ContextCapacity::for_cpus(cpus),
        _ => ContextCapacity::OBJECT,
    }
}

/// Parse the terminal sample into workload essentials: every
/// terminal `KAGG` row becomes one native identity (verbatim
/// algorithm/driver names via the shared decoder — an all-zero
/// driver is the explicit absent-driver allocation record, never an
/// empty string), keyed by the same `kh` the `KCTX` rows carry, plus
/// the terminal `KTOT` system ledger and the capture interval.
/// Corrupt rows refuse [`LiveError::Internal`]; a missing terminal
/// totals row is [`LiveError::Unusable`] (no system operand, no
/// ledger).
fn terminal_workload(sample: &AggregateTerminalSample) -> Result<TerminalWorkload, LiveError> {
    use crate::workload::ParsedNative;
    let mut natives = Vec::with_capacity(sample.snapshot.rows.len());
    for row in &sample.snapshot.rows {
        let parsed = parse_snapshot_row(row.as_bytes())
            .map_err(|err| LiveError::Internal(format!("live workload native: {err}")))?;
        let ParsedRow::Agg { kagg, .. } = parsed else {
            return Err(LiveError::Internal(
                "live workload native: unexpected row kind".to_owned(),
            ));
        };
        let (algorithm, driver_words) = kryprobe_privilege::workload_launch::kagg_names(&kagg);
        if algorithm.is_empty() {
            return Err(LiveError::Internal(
                "live workload native: empty algorithm name".to_owned(),
            ));
        }
        natives.push(ParsedNative {
            kh: kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ),
            native: NativeIdentity::new(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &algorithm,
                if driver_words.is_empty() {
                    None
                } else {
                    Some(driver_words.as_str())
                },
            ),
            kind: execution_kind_for_ctx(kagg.ctx()),
        });
    }
    let Some(totals) = &sample.snapshot.totals else {
        return Err(LiveError::Unusable(
            "live workload ledger: terminal totals unreadable".to_owned(),
        ));
    };
    let parsed = parse_snapshot_row(totals.as_bytes())
        .map_err(|err| LiveError::Internal(format!("live workload ledger: {err}")))?;
    let ParsedRow::Totals { vagg } = parsed else {
        return Err(LiveError::Internal(
            "live workload ledger: unexpected row kind".to_owned(),
        ));
    };
    Ok(TerminalWorkload {
        natives,
        system_total: vagg.calls,
        system_saturated: vagg.calls == u64::MAX,
        interval_start_ns: sample.started_ns,
        interval_end_ns: sample.snapshot.monotonic_ns,
    })
}

/// Outcome of the post-finish workload join: a joined capture (plus
/// the walked rows, for the length bundle), or — on a decided
/// gated session whose `KCTX` walk refused — attribution
/// unavailability the session survives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorkloadJoinOutcome {
    /// Joined capture plus the walked context rows (the length
    /// bundle folds the same walk — no second read).
    Joined {
        /// The joined capture (rows + ledger + interval).
        capture: WorkloadCapture,
        /// The walked context rows behind the join.
        ctx_rows: Vec<CtxSnapshot>,
    },
    /// The walk refused FENCE-SHAPED but the session stands
    /// (decided gated sessions only — M10: non-fence walk errors
    /// never take this arm): the v1 still assembles and persists,
    /// and the gated finish exits 3 with a diagnostic carrying
    /// this detail. The fence restriction stands — the walk is
    /// never read through a pending/unproven fence.
    AttributionUnavailable(String),
}

/// Whether a refused `KCTX` walk is fence-shaped (tier-2 P2W
/// M10): the backend refuses through a pending/unproven fence with
/// exactly these two static reasons. Every other walk failure (a
/// structural map-read failure, an unconfigured sensor, …) is NOT
/// fence-shaped — it keeps the pre-fix1 `Unusable` (exit 4) path,
/// never the exit-3 attribution path.
fn is_fence_shaped_ctx_refusal(err: &BackendError) -> bool {
    matches!(
        err,
        BackendError::Internal(reason)
            if reason.reason == "kcrypto_ctx_pending_fence"
                || reason.reason == "kcrypto_ctx_unfenced"
    )
}

/// Joins the post-finish `KCTX` walk against the terminal workload
/// (tier-2 P2W finding 2, narrowed by M10): a FENCE-SHAPED refused
/// walk on a DECIDED gated session (`retain_session` — the gate
/// reached the measurement tail, so a v1 will persist) fails the
/// ATTRIBUTION, not the session. Every other refusal fails the
/// session exactly as before: ungated or stopped-undecided walks
/// stay `Unusable` (exit 4 — nothing declared to preserve), and so
/// does every NON-fence walk error on a decided session (M10: a
/// quiescent structural read failure is unusable capture, never a
/// partial-with-complete attribution diagnostic); structural
/// failures (missing terminal, inconsistent join) stay `Internal`
/// (exit 1). The walk error arrives TYPED (the fence kind is
/// decided here, before any string rendering) so the kind can
/// never be lost at a format boundary.
pub(crate) fn join_workload_capture(
    terminal: Option<&TerminalWorkload>,
    ctx_rows: Result<(Vec<CtxSnapshot>, u64), BackendError>,
    retain_session: bool,
) -> Result<WorkloadJoinOutcome, LiveError> {
    let (rows, refused) = match ctx_rows {
        Ok(walk) => walk,
        Err(err) if retain_session && is_fence_shaped_ctx_refusal(&err) => {
            return Ok(WorkloadJoinOutcome::AttributionUnavailable(format!(
                "workload ctx rows: {err}"
            )));
        }
        Err(err) => return Err(LiveError::Unusable(format!("workload ctx rows: {err}"))),
    };
    let terminal =
        terminal.ok_or_else(|| LiveError::Internal("workload terminal missing".to_owned()))?;
    let capture = join_capture(terminal, &rows, refused)
        .map_err(|err| LiveError::Internal(format!("workload join: {err}")))?;
    Ok(WorkloadJoinOutcome::Joined {
        capture,
        ctx_rows: rows,
    })
}

#[allow(clippy::too_many_arguments)]
fn drive_session_inner(
    cfg: &LiveConfig,
    backend: &dyn Backend,
    sensor: &mut dyn SessionSensor,
    stop: &AtomicBool,
    attached_points: usize,
    expected_points: usize,
    gaps: AttachGaps,
    session: SessionId,
    generation: PlanGeneration,
    issuer: &IdIssuer,
    controller: &mut SessionController,
    progress: Option<&TickProgress>,
    concrete: Option<&KCryptoBackend>,
    route: canary::CompletionRoute,
) -> Result<LiveOutcome, LiveError> {
    let baseline = IntegritySummary::default();
    let decode_ctx = DecodeContext {
        session,
        generation,
        integrity: &baseline,
        id_issuer: issuer,
    };
    let tick_ms = cfg.tick_ms.max(1);
    let start_wall = Instant::now();
    let deadline = capture_deadline(start_wall, cfg.duration_secs)?;
    let mut observations = Vec::new();
    let mut latest = HashMap::new();
    let mut overflow_identities = 0u64;
    let mut ctx_overflow_identities = 0u64;
    let mut barrier_id = 0u64;
    let mut interrupted = false;
    let mut tracing_off = false;
    // Cancellation is checked before admitting another full running tick.
    // Even a pre-stopped session receives the terminal sample.
    loop {
        if !tracing_off && obstacles::tracing_is_off() {
            tracing_off = true;
            obstacles::note_tracing_off();
        }
        interrupted |= SIGINT_SEEN.load(Ordering::Relaxed);
        if stop.load(Ordering::Relaxed)
            || interrupted
            || deadline.is_some_and(|end| Instant::now() >= end)
        {
            break;
        }
        barrier_id += 1;
        let snap = sensor.snapshot_tick(barrier_id, stop)?;
        ingest_aggregate_rows(backend, &decode_ctx, &snap, &mut observations, &mut latest)?;
        let (whos, _) = sensor.snapshot_who()?;
        // A running caller projection is never emitted: the terminal sample
        // replaces it. Still walk and validate the maps above and reserve
        // its IDs so later observations keep exactly the same identity.
        for _ in &whos {
            issuer
                .issue()
                .map_err(|_| LiveError::Internal("live who id exhausted".to_owned()))?;
        }
        overflow_identities = overflow_identities.saturating_add(snap.overflow_identities);
        ctx_overflow_identities =
            ctx_overflow_identities.saturating_add(snap.ctx_overflow_identities);
        if let Some(report) = progress {
            report(
                barrier_id,
                (snap.rows.len() + snap.idents.len()) as u64,
                u64::from(snap.drops),
            );
        }
        kryprobe_privilege::note!(
            "{}",
            telemetry_tick_line(barrier_id, snap.lagmax_ns.map(|ns| ns / 1000))
        );
        sleep_tick(tick_ms, stop);
    }
    let t_stop = Instant::now();
    hop(controller, SessionState::Quiescing, "session quiesce")?;
    let t_finish = Instant::now();
    let terminal = sensor.finish()?;
    let finish_us = us_since(t_finish);
    terminal
        .validate_interval()
        .map_err(|err| backend_err("live terminal interval", err))?;
    // M1 workload essentials: parsed terminal natives plus the system
    // ledger and capture interval (`None` unless workload mode — the
    // historical path pays no parse cost and changes no bytes).
    let workload_terminal = if cfg.workload {
        Some(terminal_workload(&terminal)?)
    } else {
        None
    };
    hop(controller, SessionState::Draining, "session drain")?;
    // Replace all running cumulative rows, including keys absent from the final
    // sample. Identity records are disjoint stream evidence and stay retained.
    let replaced: std::collections::HashSet<usize> = latest.values().copied().collect();
    observations = observations
        .into_iter()
        .enumerate()
        .filter_map(|(i, row)| (!replaced.contains(&i)).then_some(row))
        .collect();
    latest.clear();
    let (closing_agg_calls, closing_totals_calls) = ingest_aggregate_rows(
        backend,
        &decode_ctx,
        &terminal.snapshot,
        &mut observations,
        &mut latest,
    )?;
    // Reading and sorting the whole symbol table only helps a caller with
    // real stack frames. Use one fresh table for all terminal callers.
    let kallsyms = terminal
        .who
        .iter()
        .any(|who| !who.stack_ips.is_empty())
        .then(|| sensor.kallsyms_text());
    let table = kallsyms.as_deref().map(SymTable::parse).unwrap_or_default();
    ingest_who_rows(
        &terminal.who,
        issuer,
        &table,
        &mut observations,
        &mut latest,
    )?;
    overflow_identities = overflow_identities.saturating_add(terminal.snapshot.overflow_identities);
    ctx_overflow_identities =
        ctx_overflow_identities.saturating_add(terminal.snapshot.ctx_overflow_identities);
    // Also cover identities retained from running ticks, not only the tail.
    for row in &observations {
        for stamp in [row.started_ns, row.ended_ns]
            .into_iter()
            .flatten()
            .filter(|stamp| *stamp != 0)
        {
            if stamp < terminal.started_ns || stamp > terminal.snapshot.monotonic_ns {
                return Err(LiveError::Internal(
                    "live terminal interval: retained observation outside measured bounds"
                        .to_owned(),
                ));
            }
        }
    }
    // Finalize ONCE, then the shared feed ONCE.
    // All-`NotRun` baseline is core's (1B-H1): the backend ignores its
    // context — it assesses its own sensor.
    let notrun = CoverageSummary::not_run();
    let t_finalize = Instant::now();
    let summary = backend
        .finalize(&FinalizeContext {
            session,
            coverage: &notrun,
            integrity: &baseline,
        })
        .map_err(|err| backend_err("live finalize", err))?;
    let finalize_us = us_since(t_finalize);
    let t_assemble = Instant::now();
    // Each retained terminal measurement contributes once: backend ring/who
    // indicators and shared queue refusal are disjoint owners.
    let drops = terminal.snapshot.drops;
    let mut report = DriverReport::default();
    // 1B-L4: checked transitions only — no field assignment.
    report.extend_observations(observations);
    report.push_summary(summary);
    report
        .feed_shared_losses(shared_losses_from_drain(&terminal.drain))
        .map_err(|err| LiveError::Internal(format!("live shared feed: {err}")))?;
    let integrity = report
        .session_integrity_checked()
        .map_err(|err| LiveError::Internal(format!("live session integrity: {err}")))?;
    // P2B terminal reconcile inputs (evaluated exactly once at
    // quiescence — the shared helper below, which the Q3
    // lane-substitution pins drive with scripted terminal
    // samples). The overflow sums already include the terminal
    // drain's identities (folded above).
    let kdrop_sites = terminal.drops;
    // ADR-0013: api-returns reports surface the kernel miss terminal
    // (workload mode keeps its own read + telemetry below — no
    // double-read). Fail-soft: an unreadable terminal stays `None`
    // and the coverage keeps its `unmeasured` reason counter.
    let api_misses = if cfg.workload {
        None
    } else {
        concrete.and_then(|c| c.session_miss_terminal(generation).ok())
    };
    if let Some(misses) = &api_misses {
        kryprobe_privilege::note!("{}", telemetry_miss_line(misses));
    }
    let kernel_misses = api_misses.as_ref().and_then(measured_misses);
    let reconcile = reconcile_terminal_sample(
        &terminal,
        &closing_agg_calls,
        closing_totals_calls,
        overflow_identities,
        ctx_overflow_identities,
        kernel_misses,
        route,
    )?;
    let gap = reconcile.gap;
    let mut coverage = session_coverage(&SessionMeasurements {
        attached_points,
        expected_points,
        // Taken at the start and passed down (tier-1 MN-2): a new BTF
        // read at the end could fail soft to no gaps, and so upgrade
        // the attachment to Complete.
        gaps,
        totals_present: terminal.snapshot.totals.is_some(),
        ktot_gap: gap,
        agg_calls: closing_agg_calls
            .iter()
            .try_fold(0u64, |sum, calls| sum.checked_add(*calls)),
        totals_calls: closing_totals_calls,
        queue_drops: terminal.drain.queue_drops,
        backlog_bytes: terminal.drain.backlog_bytes,
        busy: terminal.drain.busy,
        who_drops: terminal.who_drops,
        queued_omissions: terminal.queued_omissions,
        ring_drops: u64::from(drops),
        overflow_identities,
        ctx_overflow_identities,
        drops: kdrop_sites,
        kernel_misses,
        snapshot_quiescent: matches!(terminal.fence, CloseOutcome::Quiescent(_)),
        observations_decoded: report.observations().len() as u64,
        interval: ValidityInterval {
            start_ns: terminal.started_ns,
            end_ns: Some(terminal.snapshot.monotonic_ns),
        },
    });
    let missed = api_misses.iter().flat_map(missed_functions);
    coverage.aggregate_counts.counters.extend(missed);
    if tracing_off {
        let off = counter("function_tracing_switched_off", 1);
        coverage.attachment.status = CoverageStatus::Partial;
        coverage.attachment.counters.push(off);
    }
    // Unhooked-route diagnostic (human stderr only): setup rows
    // without operation rows mean idle transforms or unhookable
    // traffic — either way the zero must not stand unexplained.
    note_setup_without_ops(report.observations());
    hop(controller, SessionState::Finalized, "session finalize")?;
    let assemble_us = us_since(t_assemble);
    Ok(LiveOutcome {
        observations: report.take_observations(),
        summary,
        coverage,
        integrity,
        terminal_state: controller.state(),
        interrupted: interrupted || SIGINT_SEEN.load(Ordering::Relaxed),
        // The aggregate profile never snapshots the registry.
        enrichment: None,
        // The aggregate profile runs no lifecycle reducer.
        lifecycle_totals: None,
        // The terminal fence outcome rides the outcome to the
        // report (D4.3: rendered evidence — removes the disproven
        // reason counters, upgrades no dimension status).
        fence: Some(match terminal.fence {
            CloseOutcome::Quiescent(receipt) => FenceState::Quiescent {
                fence_ns: receipt.fence_ns,
            },
            CloseOutcome::Pending => FenceState::Pending,
        }),
        // D4.6: the host FIPS mode rides the outcome to the saved
        // report (read once at finalize, either profile).
        fips: Some(crate::runtime_facts::kernel_fips_state()),
        stop: Some(SessionStop {
            finish_us,
            finalize_us,
            assemble_us,
            ended: t_stop,
        }),
        // The helper preflight rides in at the orchestrator (it is
        // established before capture, outside the tick driver).
        workload_preflight: None,
        workload_terminal,
        // The post-finish `KCTX` walk joins at the orchestrator (the
        // driver owns ticks, never the terminal map walk).
        workload_capture: None,
        workload_misses: None,
        workload_attribution_error: None,
        // The gate receipt, boundary, and session/v1 assemble at the
        // orchestrator (which owns the gate); the driver stashes the
        // terminal rows + reconcile every session carries.
        canary_receipt: None,
        live_boundary: None,
        stashed_terminal: Some(stash_terminal(&terminal)?),
        terminal_reconcile: Some(reconcile),
        api_session: None,
        // The orchestrator fills the capture window after the
        // session/v1 join (which sets the gated actual + stop).
        capture_window: None,
    })
}

/// Per-round ring-drain visit cap, from actual wire sizes (P2/K05,
/// 2026-09-26: the old "48 B per frame" note belonged to the
/// aggregate `KCtl` control shape, never to lifecycle edges).
/// `LRING` is 262,144 bytes; one `LEdge` v5 (or `LTfm` v1
/// transform) record costs 112 payload bytes + the 8-byte ring
/// header = 120 bytes/frame (already 8-aligned), so a ringful
/// holds ≈2184 mixed records ≈ 1092 two-edge calls before other
/// traffic — fewer while a busy (reserved-uncommitted) record
/// holds space. 8192 visits cover ≈3.75 ringfuls plus margin,
/// still bounded; the sustained loop re-polls while records flow.
/// In-flight bounds behind the drain: decode 4096 / reducer 4096 /
/// completed-retention 4096 (the sensor arm; the transform tracker
/// shares the decode scale) — overflows are counted
/// (`admission_failed`, `retained_dropped`, `LLOSS`), never silent.
/// Rate/burst/interval/cap relation (P2r/C3: headroom, not just
/// rate, decides): with ring capacity C ≈ 2184 records and burst-start
/// occupancy O, a burst of B records arriving at rate A over a
/// consumer draining at rate D survives iff O + B·(1 − D/A) ≤ C
/// when D < A (the unconsumed remainder fits the C − O headroom;
/// e.g. B=3000 at A=1000/s over D=500/s peaks ≈1500, below C —
/// a slower consumer still survives); D ≥ A always survives.
/// Past the headroom, reservation fails loud. The display tick
/// (default 1000 ms) paces human progress only, never transport;
/// past 100,000 kept observations the session stops early with
/// counted omissions — detail duration ≤ 100000/R s at R
/// completions/s.
/// Long-running aggregates must not silently depend on unlimited
/// per-request retention: continuous summaries need the P6
/// versioned output contract (open gate — see the P2 report).
const LIFECYCLE_DRAIN_BUDGET: usize = 8192;

/// Sustained-drain rounds per tick (T07-R3-05): a tick re-polls
/// while records flow (or the writer holds one open) instead of
/// napping between single drains — a 1,000-lifetime burst emits
/// past one ringful in a few ms, and one drain per second drops
/// it. Each window is bounded to 8 rounds × 8192 visits;
/// past the cap the driver still services progress, omission cap,
/// and deadline stay live under endless flood — the session's own
/// guards, not the producer, bound the loop).
const LIFECYCLE_DRAIN_ROUNDS_PER_TICK: u32 = 8;

/// Session observation cap (design C12: configured bound, counted
/// admission, deterministic stop): past 100K decoded records the
/// session stops early with an explicit truncation counter and
/// `Partial` completion — memory stays ≈tens of MB, never
/// O(flood).
const LIFECYCLE_OBSERVATION_CAP: usize = 100_000;

/// Window stop reason recorded when the observation cap ends the
/// lifecycle loop early (P2D fix1, tier-2 finding 3): teardown-only
/// omissions (records dropped by the stop-phase drains after the
/// loop already broke) never wear this label.
const LIFECYCLE_CAP_STOP_REASON: &str = "observation_cap";

/// Stop-phase in-flight drain budget (P7-N5 phase 2): at most 8
/// immediate rounds × 8192 visits over the still-attached ring —
/// the same scale as one tick window and the detached quiet drain
/// (one round plays any backlog the ring can hold). Exits early
/// when in-flight hits zero; anything left when the budget
/// exhausts drains `Unknown` via `finish` (counted, never silent).
/// Immediate rounds only (no readiness wait — the loop must
/// converge to detach, not nap on an idle ring).
const STOP_IN_FLIGHT_ROUNDS: u32 = 8;
const STOP_IN_FLIGHT_BUDGET: usize = 8192;

/// Governed lifecycle tick driver (T06 item 4 twin of [`drive_session`]):
/// the same ARCH §4.1 tail — `Observing -> Quiescing -> Draining ->
/// Finalized` on success, `FailedPartial` on any failure after
/// `Observing` (best-effort; the original error always wins).
#[allow(clippy::too_many_arguments)]
pub fn drive_lifecycle_session(
    cfg: &LiveConfig,
    backend: &dyn Backend,
    sensor: &mut dyn LifecycleSessionSensor,
    stop: &AtomicBool,
    attached_points: usize,
    session: SessionId,
    generation: PlanGeneration,
    issuer: &IdIssuer,
    controller: &mut SessionController,
    progress: Option<&TickProgress>,
) -> Result<LiveOutcome, LiveError> {
    hop(controller, SessionState::Observing, "lifecycle start")?;
    match drive_lifecycle_session_inner(
        cfg,
        backend,
        sensor,
        stop,
        attached_points,
        session,
        generation,
        issuer,
        controller,
        progress,
    ) {
        Ok(outcome) => Ok(outcome),
        Err(err) => {
            let _ = controller.transition(SessionState::FailedPartial);
            Err(err)
        }
    }
}

/// Lifecycle tick driver (T06 item 4 twin of [`drive_session_inner`]):
/// per-window SUSTAINED ring drain (rounds to quiet, capped —
/// T07-R3-05) → completed records → `decode` each (first error
/// aborts `Internal`), then stop-time `finish` reconciliation,
/// then `finalize` ONCE and the shared feed ONCE, then coverage from
/// the terminal ledger. NEVER finalizes per tick (D1/M1). Windows
/// wait on readiness when quiet; a busy record with no progress gets
/// a bounded retry delay. Display cadence never sets transport cadence.
///
/// Completed records are disjoint across ticks (each surfaces once
/// from retention), so every decoded record is kept — memory is
/// O(completions), the ident precedent, never O(ticks × rows).
#[allow(clippy::too_many_arguments)]
fn drive_lifecycle_session_inner(
    cfg: &LiveConfig,
    backend: &dyn Backend,
    sensor: &mut dyn LifecycleSessionSensor,
    stop: &AtomicBool,
    attached_points: usize,
    session: SessionId,
    generation: PlanGeneration,
    issuer: &IdIssuer,
    controller: &mut SessionController,
    progress: Option<&TickProgress>,
) -> Result<LiveOutcome, LiveError> {
    let baseline = IntegritySummary::default();
    let tick_ms = cfg.tick_ms.max(1);
    let start_wall = Instant::now();
    let deadline = match capture_deadline(start_wall, cfg.duration_secs) {
        Ok(deadline) => deadline,
        Err(primary) => {
            // Direct callers may already own an attached sensor. Refuse
            // the bad window only after attempting to disarm and detach.
            return match sensor.close_input() {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(LiveError::Internal(format!(
                    "{primary}; lifecycle close also failed: {cleanup}"
                ))),
            };
        }
    };
    let mut observations: Vec<NativeObservation> = Vec::new();
    let mut first_wall = 0u64;
    let mut first_tick = true;
    let mut barrier_id = 0u64;
    let mut interrupted = false;
    let mut last_display: Option<Instant> = None;
    let mut display_completed = 0u64;
    let mut display_records = 0u64;
    // R1 drain-lag telemetry: window maxima fold into the display
    // accumulator (same cadence as the human progress line).
    let mut display_lagmax_ns: Option<u64> = None;
    // `Unknown`-terminal records counted from the records
    // themselves: the ambiguous reducer branch emits `Unknown`
    // without touching `unfinished`, so the ledger alone cannot
    // prove grounding — the driver (which sees every record) can.
    // The observation cap truncates deterministically: at capacity
    // the session stops early (flag below) instead of growing
    // unbounded — kept observations stay valid evidence.
    let mut unknown_terminals = 0u64;
    // Shared with the decode closure across loop iterations (the
    // closure mutably borrows the terminal counter; the omission
    // COUNT rides a `Cell` so the loop can read it while the closure
    // is alive). The cap drops are COUNTED (remaining batch length
    // at each break), never a bare flag: the count feeds coverage
    // AND backend integrity (`budget_omissions`).
    let omitted = std::cell::Cell::new(0u64);
    let mut decode_records = |records: Vec<RequestRecord>,
                              observations: &mut Vec<NativeObservation>|
     -> Result<(), LiveError> {
        for (idx, record) in records.iter().enumerate() {
            if observations.len() >= LIFECYCLE_OBSERVATION_CAP {
                let remaining = records.len().saturating_sub(idx) as u64;
                omitted.set(omitted.get().saturating_add(remaining));
                break;
            }
            let decode_ctx = DecodeContext {
                session,
                generation,
                integrity: &baseline,
                id_issuer: issuer,
            };
            // G2 production pairing: complete submit facts compute
            // the aggregate accounting key at completion (honest
            // None — never a guessed join — on any incomplete fact
            // set, truncations included).
            let pairing = pairing_context_for_record(record);
            let (header, payload) = lifecycle_event_paired(record, pairing.as_ref());
            let observation = decode_tick_row(
                backend,
                &decode_ctx,
                RawEvent {
                    header,
                    payload: &payload,
                },
                "lifecycle",
            )?;
            if record.terminal == kryprobe_core::kcrypto::Terminal::Unknown {
                unknown_terminals += 1;
            }
            observations.push(observation);
        }
        Ok(())
    };
    loop {
        let now = sensor.now_ns()?;
        // Coverage interval walls come from the ring clock itself
        // (the snapshot precedent: measured `CLOCK_MONOTONIC`, no
        // separate clock read the ring cannot share).
        if first_tick {
            first_wall = now;
            first_tick = false;
        }
        // Sustained drain (T07-R3-05, the canary pattern ported
        // to production): re-poll IMMEDIATELY while records flow —
        // a burst past one ringful must meet a draining consumer,
        // not a napping one. Rounds stop at the first quiet round
        // (nothing consumed, no busy writer), at the round cap (the
        // window still elapses under endless flood), or promptly on
        // stop/omission/deadline/SIGINT (same guards as the window
        // edge below).
        let mut window_completed = 0u64;
        let mut window_records = 0u64;
        let mut window_quiet = false;
        for _ in 0..LIFECYCLE_DRAIN_ROUNDS_PER_TICK {
            let drained = sensor.drain_tick(LIFECYCLE_DRAIN_BUDGET)?;
            let completed = sensor.take_completed()?;
            window_completed += completed.len() as u64;
            window_records += drained.records as u64;
            if let Some(lag) = drained.lagmax_ns {
                display_lagmax_ns = Some(display_lagmax_ns.map_or(lag, |prev| prev.max(lag)));
            }
            decode_records(completed, &mut observations)?;
            interrupted |= SIGINT_SEEN.load(Ordering::Relaxed);
            if drained.records == 0 && !drained.busy {
                window_quiet = true;
                break;
            }
            if stop.load(Ordering::Relaxed)
                || interrupted
                || omitted.get() > 0
                || deadline.is_some_and(|end| Instant::now() >= end)
            {
                break;
            }
        }
        display_completed = display_completed.saturating_add(window_completed);
        display_records = display_records.saturating_add(window_records);
        let stopped = stop.load(Ordering::Relaxed)
            || interrupted
            || omitted.get() > 0
            || deadline.is_some_and(|end| Instant::now() >= end);
        let display_now = Instant::now();
        if stopped
            || last_display.is_none_or(|last| {
                display_now.duration_since(last) >= Duration::from_millis(tick_ms)
            })
        {
            barrier_id += 1;
            if let Some(report) = progress {
                // Human-only progress aggregates service windows between
                // display updates; stopping flushes the pending totals.
                report(barrier_id, display_completed, display_records);
            }
            // R1 drain-lag telemetry (machine-readable; the progress
            // line above stays human-only by contract).
            kryprobe_privilege::note!(
                "{}",
                telemetry_tick_line(barrier_id, display_lagmax_ns.map(|ns| ns / 1000))
            );
            display_completed = 0;
            display_records = 0;
            display_lagmax_ns = None;
            last_display = Some(display_now);
        }
        if stopped {
            break;
        }
        // A quiet snapshot is not a promise of an idle display interval.
        // Wait on the owned ring so newly committed data wakes collection.
        // Short bounded waits preserve cancellation/deadline service.
        if window_quiet || window_records == 0 {
            let max_wait = Duration::from_millis(STOP_POLL_MS.min(tick_ms));
            let max_wait = deadline.map_or(max_wait, |end| {
                max_wait.min(end.saturating_duration_since(Instant::now()))
            });
            sensor.wait_for_activity(max_wait, !window_quiet)?;
        }
    }
    // P2D fix1 (tier-2 finding 3): the observation cap ends the
    // loop above (via `stopped`) — record that HERE, before the
    // teardown drains below can add their own omissions (those are
    // teardown-only and must not wear the cap label).
    let cap_stopped = omitted.get() > 0;
    // R1 stop wall starts at the loop break (session end).
    let t_stop = Instant::now();
    // Observing -> Quiescing: the loop stopped taking new work.
    hop(controller, SessionState::Quiescing, "lifecycle quiesce")?;
    // Stop-time reconciliation, P7-N5 contracted phase order
    // (fence FIRST, detach LAST — never detach-first):
    // 1. admission fence: no NEW request admits from here on (fresh
    //    submits refuse counted); links stay attached + ARMED so
    //    in-flight returns/callbacks keep firing and joining;
    // 2. bounded in-flight drain: immediate rounds until in-flight
    //    empties OR the budget exhausts (no readiness wait — the
    //    loop converges to detach, never naps; already-stopped, so
    //    no stop re-check — the round cap alone bounds it);
    // 3. attached snapshot (identity re-verified while links are up);
    // 4. disarm + detach (no hook fires after, so the close
    //    converges);
    // 5. remaining detached drain + truthless `finish` at the
    //    closing wall (every pending request becomes a record —
    //    grounded or explicit-unknown) + terminal ledger.
    // A ring-resident-but-unread submit at fence time refuses
    // post-fence (the fence sits in the INGEST stream — downstream
    // is post-fence, counted `submit_refused`, never admitted);
    // its return then counts `unknown_invoc_returns` (counted,
    // never admitted as a new request). The equation holds
    // exactly: refused never admits, unfinished ⊆ emitted.
    sensor.fence_admissions()?;
    for _ in 0..STOP_IN_FLIGHT_ROUNDS {
        if sensor.in_flight()? == 0 {
            break;
        }
        let _drained = sensor.drain_tick(STOP_IN_FLIGHT_BUDGET)?;
        let completed = sensor.take_completed()?;
        decode_records(completed, &mut observations)?;
    }
    let end_ns = sensor.now_ns()?;
    // M2 read-after-ingest (full, while attached): a void verdict
    // must NOT abort teardown — the sticky bit carries it into the
    // ledger, where coverage flips Partial and integrity counts it.
    let _ = sensor.verify_identity();
    sensor.close_input()?;
    // The quiet verdict feeds coverage below (backlog bytes flip
    // `detailed_events`) — consumed, never ignored, never asserted
    // (a corrupt ring reports Partial, it does not panic).
    let quiet = sensor.drain_quiet()?;
    let completed = sensor.take_completed()?;
    decode_records(completed, &mut observations)?;
    sensor.finish_stop(end_ns)?;
    let reconciled = sensor.take_completed()?;
    decode_records(reconciled, &mut observations)?;
    // Cap omissions attest BEFORE finalize reads them: the driver
    // dropped decoded records the sensor counted, so the backend
    // surfaces the count via `budget_omissions` (never silent).
    backend.note_output_omissions(omitted.get());
    // Quiescing -> Draining: queued events become evidence now.
    hop(controller, SessionState::Draining, "lifecycle drain")?;
    // R1: the P7-N5 stop phase ends here; its wall is `finish_us`.
    let finish_us = us_since(t_stop);
    // Finalize ONCE, then the shared feed ONCE.
    let notrun = CoverageSummary::not_run();
    let t_finalize = Instant::now();
    let summary = backend
        .finalize(&FinalizeContext {
            session,
            coverage: &notrun,
            integrity: &baseline,
        })
        .map_err(|err| backend_err("live lifecycle finalize", err))?;
    let finalize_us = us_since(t_finalize);
    let t_assemble = Instant::now();
    let ledger = sensor.ledger()?;
    let mut report = DriverReport::default();
    report.extend_observations(std::mem::take(&mut observations));
    report.push_summary(summary);
    // Empty shared feed (required, but zero): the lifecycle drain
    // lives INSIDE the backend, so its ring reserve failures and
    // retention drops already ride the summary integrity above —
    // feeding the same counters here would double-count through
    // `session_integrity` (which adds the shared feed on top of the
    // per-backend sums). Nothing outside any backend observed loss.
    report
        .feed_shared_losses(SharedLosses::new(0, 0))
        .map_err(|err| LiveError::Internal(format!("live lifecycle shared feed: {err}")))?;
    let integrity = report
        .session_integrity_checked()
        .map_err(|err| LiveError::Internal(format!("live lifecycle session integrity: {err}")))?;
    let close = LifecycleCloseStats {
        unknown_terminals,
        omitted: omitted.get(),
        backlog_bytes: quiet.backlog_bytes,
    };
    let coverage = lifecycle_coverage(
        &ledger,
        attached_points,
        expected_points(
            &manifest(LifecycleProfile::RequestLifecycle),
            &read_kallsyms(),
        ),
        report.observations().len() as u64,
        &close,
        ValidityInterval {
            start_ns: first_wall,
            end_ns: Some(end_ns),
        },
    );
    hop(controller, SessionState::Finalized, "lifecycle finalize")?;
    // T11/P6: session-attributable kernel loss is the post-session
    // absolute minus the pre-arm baseline (saturating — a backwards
    // counter reads zero here AND voids coverage through the miss
    // join; the envelope carries this session's loss, not the
    // machine's lifetime totals).
    let mut kernel_loss_delta = [0u64; 5];
    for (slot, (post, pre)) in kernel_loss_delta
        .iter_mut()
        .zip(ledger.kernel_loss.iter().zip(ledger.loss_baseline.iter()))
    {
        *slot = post.saturating_sub(*pre);
    }
    let lifecycle_totals = LifecycleTotals::from_ledger(
        &ledger,
        kernel_loss_delta,
        omitted.get(),
        unknown_terminals,
        close.backlog_bytes,
    );
    let assemble_us = us_since(t_assemble);
    // R1 occupancy telemetry (machine-readable): the ledger
    // equation + close backlog. Emitted after the span closes
    // (telemetry never measures itself).
    kryprobe_privilege::note!(
        "{}",
        telemetry_detail_occupancy_line(
            lifecycle_totals.admitted,
            lifecycle_totals.emitted,
            lifecycle_totals.unfinished,
            close.backlog_bytes,
        )
    );
    // P2D capture window: requested from the config, actual from
    // the coverage walls (the ring-clock interval every dimension
    // shares — read before `coverage` moves into the outcome).
    // Stop names a SIGINT cut first, else the observation cap when
    // it ended the loop (no gate and no session/v1 on this
    // profile, so no R4 or reconcile reason can ride here).
    let lifecycle_window_actual = coverage
        .aggregate_counts
        .interval
        .end_ns
        .map(|end| end.saturating_sub(coverage.aggregate_counts.interval.start_ns));
    let lifecycle_stop_reason = if interrupted {
        Some(kryprobe_privilege::host::stop_signal_reason().to_owned())
    } else if cap_stopped {
        Some(LIFECYCLE_CAP_STOP_REASON.to_owned())
    } else {
        None
    };
    let lifecycle_window = LiveCaptureWindow {
        requested_duration_ns: cfg
            .duration_secs
            .map(|secs| secs.saturating_mul(1_000_000_000)),
        actual_duration_ns: lifecycle_window_actual,
        stop_reason: lifecycle_stop_reason,
    };
    Ok(LiveOutcome {
        observations: report.take_observations(),
        summary,
        coverage,
        integrity,
        terminal_state: controller.state(),
        interrupted,
        // T07-R2-09: the ledger's enrichment verdict rides the
        // outcome to the user report (available/unavailable —
        // never dropped between sensor and render).
        enrichment: Some(ledger.enrichment.clone()),
        lifecycle_totals: Some(lifecycle_totals),
        // The lifecycle profile closes no kcrypto fence.
        fence: None,
        // D4.6: FIPS mode is host state, profile-independent.
        fips: Some(crate::runtime_facts::kernel_fips_state()),
        stop: Some(SessionStop {
            finish_us,
            finalize_us,
            assemble_us,
            ended: t_stop,
        }),
        // The lifecycle profile carries no `KCTX` maps: workload
        // views refuse it before capture (argument layer), so these
        // stay `None` here by construction.
        workload_preflight: None,
        workload_terminal: None,
        workload_capture: None,
        workload_misses: None,
        workload_attribution_error: None,
        // The canary gate is api-returns-only: no receipt, boundary,
        // stashed terminal, reconcile, or session/v1 here.
        canary_receipt: None,
        live_boundary: None,
        stashed_terminal: None,
        terminal_reconcile: None,
        api_session: None,
        capture_window: Some(lifecycle_window),
    })
}

/// Live kcrypto capture: shared registry + the concrete backend
/// handle, then the injectable session below. See the module docs for
/// the flow.
///
/// Profile dispatch (T06 item 4): registry and live entry points both
/// select through [`register_kcrypto_profile`] — `api-returns` drives
/// the aggregate session, `request-lifecycle` the lifecycle session —
/// so the two can never choose different profiles/decoders.
pub fn run_live_capture(
    cfg: &LiveConfig,
    runtime: &RuntimeCapabilities,
) -> Result<LiveOutcome, LiveError> {
    capture_deadline(Instant::now(), cfg.duration_secs)?;
    let mut registry = BackendRegistry::new();
    let profiled = register_kcrypto_profile(&mut registry, cfg.profile)
        .map_err(|err| LiveError::Internal(format!("kcrypto registration: {err}")))?;
    match profiled {
        ProfileBackend::ApiReturns(shared) => {
            run_live_session(cfg, runtime, &registry, Some(shared.backend()), false, None)
                .map(|(outcome, _)| outcome)
        }
        ProfileBackend::RequestLifecycle(shared) => {
            run_lifecycle_session(cfg, runtime, &registry, &shared)
        }
    }
}

/// Live capture with the counted 32-canary readiness gate (v0.5.0 P2A):
/// same session as [`run_live_capture`], but the measurement window opens
/// only after the canary declares live. Returns the outcome plus the
/// canary receipt (`Some` on live and on interruption — a stop before any
/// decision leaves `None`; decided refusals return
/// `Err(LiveError::CanaryRefused)` carrying the spike R-vocabulary reason
/// plus the refusal receipt, exit 4). The gate needs the api-returns
/// profile — a request-lifecycle config refuses typed, never silently runs
/// ungated.
pub fn run_live_capture_with_canary(
    cfg: &LiveConfig,
    runtime: &RuntimeCapabilities,
) -> Result<(LiveOutcome, Option<canary::CanaryReceipt>), LiveError> {
    run_live_capture_with_canary_and_hook(cfg, runtime, None)
}

/// Terminal gate verdict delivered to the readiness hook (v0.5.0):
/// the canary declared live, or reached a terminal non-live verdict
/// (decided refusal, or interruption during the canary — which can
/// never become live afterwards). A stop before any decision emits
/// no signal (no verdict exists yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateSignal {
    /// The gate declared live (`live_since` carried for the notifier).
    Live {
        /// Monotonic `live_since` in ns.
        live_since_ns: u64,
    },
    /// The gate reached a terminal non-live verdict (the spike
    /// R-vocabulary reason, or the interruption marker).
    TerminalFailure {
        /// Terminal reason (R-vocabulary on refusals).
        reason: String,
    },
}

/// Maps one gate outcome to its readiness-hook signal: live carries
/// `live_since` (a live receipt without one stays silent — nothing to
/// notify), refusals and canary-interruption carry the terminal reason, and a
/// pre-decision stop carries nothing (no verdict exists yet).
fn gate_signal_for(outcome: &canary::CanaryOutcome) -> Option<GateSignal> {
    match outcome {
        canary::CanaryOutcome::Live { receipt, .. } => receipt
            .live_since_ns
            .map(|live_since_ns| GateSignal::Live { live_since_ns }),
        canary::CanaryOutcome::Refused { receipt } => Some(GateSignal::TerminalFailure {
            reason: receipt
                .failure_reason
                .clone()
                .unwrap_or_else(|| "canary refused without a reason".to_owned()),
        }),
        canary::CanaryOutcome::Interrupted { receipt } => {
            // The R4 arm always records `canary_interrupted:seen=N`;
            // the fallback is totality-only (a notifier note, never
            // receipt vocabulary).
            Some(GateSignal::TerminalFailure {
                reason: receipt
                    .failure_reason
                    .clone()
                    .unwrap_or_else(|| "interrupted during canary (no reason recorded)".to_owned()),
            })
        }
        canary::CanaryOutcome::Stopped => None,
    }
}

/// Gated capture with a readiness hook (v0.5.0): exactly
/// [`run_live_capture_with_canary`], plus an optional callback fired
/// once when the canary gate reaches its terminal verdict — at the
/// `Live` decision, the `Refused` decision (before retention
/// sampling), or the `Interrupted` park. The hook runs on the
/// capture thread: it must be short, infallible, and never panic
/// (a panicking hook would unwind through the capture). Boot
/// capture uses it for the `Type=notify` `READY` point; every other
/// caller passes `None` (byte-identical behavior — the hook is a
/// pure addition at the gate's terminal verdict).
pub fn run_live_capture_with_canary_and_hook(
    cfg: &LiveConfig,
    runtime: &RuntimeCapabilities,
    hook: Option<&dyn Fn(GateSignal)>,
) -> Result<(LiveOutcome, Option<canary::CanaryReceipt>), LiveError> {
    capture_deadline(Instant::now(), cfg.duration_secs)?;
    let mut registry = BackendRegistry::new();
    let profiled = register_kcrypto_profile(&mut registry, cfg.profile)
        .map_err(|err| LiveError::Internal(format!("kcrypto registration: {err}")))?;
    match profiled {
        ProfileBackend::ApiReturns(shared) => {
            run_live_session(cfg, runtime, &registry, Some(shared.backend()), true, hook)
        }
        ProfileBackend::RequestLifecycle(_) => Err(LiveError::Unusable(
            "canary readiness needs the api-returns profile".to_owned(),
        )),
    }
}

/// Live capture over a caller-supplied registry (the injection seam:
/// tests pass scripted fakes that stop before any attach — no
/// concrete backend, so a session that reaches the sensor errors
/// typed instead of loading). Dispatches on `cfg.profile` exactly
/// like [`run_live_capture`]: a request-lifecycle config over an
/// injected registry refuses typed (the lifecycle session needs its
/// concrete backend handle, which injection cannot supply) — it must
/// never silently run the aggregate session instead.
pub fn run_live_capture_with_registry(
    cfg: &LiveConfig,
    runtime: &RuntimeCapabilities,
    registry: &BackendRegistry,
) -> Result<LiveOutcome, LiveError> {
    capture_deadline(Instant::now(), cfg.duration_secs)?;
    match cfg.profile {
        LifecycleProfile::ApiReturns => {
            run_live_session(cfg, runtime, registry, None, false, None).map(|(outcome, _)| outcome)
        }
        LifecycleProfile::RequestLifecycle => Err(LiveError::Unusable(
            "request-lifecycle capture needs a concrete backend; registry injection carries none"
                .to_owned(),
        )),
    }
}

/// Loading and attaching takes seconds on some hosts, and nothing else is
/// printed until it is done: silence reads as a program that hangs.
pub(crate) fn note_attaching() {
    kryprobe_privilege::note!("kryprobe: attaching to the kernel, this can take several seconds");
}

/// Makes Ctrl-C and, with `sigterm`, a plain `kill`, `timeout` or
/// `systemctl stop` end the window with its evidence. Without this the
/// signal kills the process and everything captured so far is lost.
fn arm_stop_signals(sigterm: bool) -> Result<(), LiveError> {
    use kryprobe_privilege::host::{install_sigint_flag, install_sigterm_flag};
    install_sigint_flag()
        .and_then(|()| {
            if sigterm {
                install_sigterm_flag()
            } else {
                Ok(())
            }
        })
        .map_err(|err| LiveError::Internal(format!("live stop-signal handler: {err}")))
}

/// Lifecycle orchestrator (T06 item 4 twin of [`run_live_session`]):
/// the same bring-up machine (`Created -> Qualified -> Discovering
/// -> Attaching`) over the lifecycle object + concrete backend, then
/// [`drive_lifecycle_session`] for the governed tail. Same parking
/// rule: a started session that fails parks in `FailedPartial`; a
/// refused session never started and stays `Created`.
fn run_lifecycle_session(
    cfg: &LiveConfig,
    runtime: &RuntimeCapabilities,
    registry: &BackendRegistry,
    concrete: &LifecycleBackend,
) -> Result<LiveOutcome, LiveError> {
    let mut controller = SessionController::new();
    let outcome = run_lifecycle_session_inner(cfg, runtime, registry, concrete, &mut controller);
    if outcome.is_err() && controller.state() != SessionState::Created {
        let _ = controller.transition(SessionState::FailedPartial);
    }
    outcome
}

fn run_lifecycle_session_inner(
    cfg: &LiveConfig,
    runtime: &RuntimeCapabilities,
    registry: &BackendRegistry,
    concrete: &LifecycleBackend,
    controller: &mut SessionController,
) -> Result<LiveOutcome, LiveError> {
    if cfg.source != LIVE_SOURCE {
        return Err(LiveError::Unusable(format!(
            "unsupported live source '{}': only '{}' is captured live",
            cfg.source, LIVE_SOURCE
        )));
    }
    // M1 workload views need the api-returns `KCTX` maps: the
    // argument layer refuses this combination (exit 2), so reaching
    // here is a programming error, never a user path.
    if cfg.workload {
        return Err(LiveError::Internal(
            "workload capture needs the api-returns profile".to_owned(),
        ));
    }
    let backend = registry
        .get(BackendId::KCrypto)
        .ok_or_else(|| LiveError::Unusable("kcrypto backend not registered".to_owned()))?;
    gate_check("session", &backend.capabilities().required, runtime)?;
    // Created -> Qualified: capabilities probed present.
    hop(controller, SessionState::Qualified, "session qualify")?;
    // Harness-style session state (fresh ids, open budgets; the
    // driver owns the zero integrity baseline).
    let session = SessionId::new(1);
    let generation = PlanGeneration::new(1);
    // Wide-open session budget is core's (1B-H1): the session gates
    // on privilege/BTF, not on budgets.
    let mut budget = BudgetManager::new(PlanBudget::open());
    let issuer = IdIssuer::default();
    // Qualified -> Discovering: targets and objects resolve now.
    hop(controller, SessionState::Discovering, "session discover")?;
    let plan = plan_capture(backend, session, runtime)?;
    // Object bytes resolve once here (H1(b)/M2 twin): staged into the
    // backend below so `configure` loads the single sensor from them
    // instead of locating + reading a second time. The lifecycle
    // object (`kcrypto-lifecycle.bpf.o`), never the aggregate one —
    // the profile selects the object exactly as it selects the
    // decoder.
    let (object_bytes, token) = load_inputs(cfg)?;
    concrete.stage_session_inputs(object_bytes, token);
    // Discovering -> Attaching: the plan is validated and inputs are
    // staged; `configure` loads and attaches the single sensor.
    hop(controller, SessionState::Attaching, "session attach")?;
    note_attaching();
    backend
        .configure(
            &mut ConfigureContext {
                session,
                generation,
                budget: &mut budget,
            },
            &plan,
        )
        .map_err(|err| backend_err("kcrypto configure", err))?;
    // Single sensor, single owner (the H1(b) twin): the tick loop
    // drains the backend's own sensor in place (no handle
    // duplication — the sensor is `!Clone` by design), and `finalize`
    // assesses that same sensor. Attached points count the live links
    // (links exist only for attached points); expected points are the
    // hooks of the lifecycle manifest that this kernel has now.
    let attached_points = concrete
        .attached_points()
        .map_err(|err| backend_err("lifecycle attach count", err))?;
    let expected_points = expected_points(
        &manifest(LifecycleProfile::RequestLifecycle),
        &read_kallsyms(),
    );
    // 4B-M4: the attach outcome is the second audit line.
    emit_audit(
        cfg.json_audit,
        &audit_attach_line(attached_points, expected_points),
    );
    // Stop machinery: a session-local flag; the stdin watcher feeds it
    // for unbounded runs, and a stop signal (4B-M5) ends any run with
    // finalize + partial render + exit 3 instead of dying.
    arm_stop_signals(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    if cfg.duration_secs.is_none() {
        let _watcher = spawn_stdin_watcher(std::io::stdin(), Arc::clone(&stop))?;
    }
    // No session drain spawn: the lifecycle drain lives inside the
    // backend (`drain_tick` per tick) — one owner, one drain, no
    // thread to stop after the closing tick.
    let mut production = RealLifecycleSensor::new(concrete);
    // 4B-M5 liveness line (stderr, human-only/unstable — never script on it).
    let progress = |tick: u64, rows: u64, records: u64| {
        kryprobe_privilege::note!("kryprobe: progress tick={tick} rows={rows} records={records}");
    };
    drive_lifecycle_session(
        cfg,
        backend,
        &mut production,
        &stop,
        attached_points,
        session,
        generation,
        &issuer,
        controller,
        Some(&progress),
    )
}

/// P2B session/v1 assembly inputs: the orchestrator owns the gate +
/// terminal + KCTX reads and maps them here; the report producer owns
/// the split + validation. Crate-visible for the Q3
/// lane-substitution pins.
pub(crate) struct ApiSessionInputs<'a> {
    pub(crate) receipt: &'a canary::CanaryReceipt,
    pub(crate) boundary: Option<&'a canary::BoundarySample>,
    pub(crate) stashed: &'a StashedTerminal,
    pub(crate) contexts: &'a SessionContexts,
    /// Why caller identities are missing from `contexts`, if they are.
    pub(crate) context_failure: Option<String>,
    /// Terminal reconcile (`None` on the refusal path, where the
    /// refusal itself is the terminal verdict and its reason already
    /// names any window loss).
    pub(crate) reconcile: Option<&'a TerminalReconcile>,
    pub(crate) interrupted: bool,
    pub(crate) coverage: AttachCoverage,
}

/// One process identity the context map saw, with its calls.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SeenContext {
    pub(crate) cgroup: u64,
    pub(crate) uid: u32,
    pub(crate) start_ns: u64,
    pub(crate) calls: u64,
}

/// Every identity the context map saw per `(kh, tgid)`.
pub(crate) type SessionContexts = HashMap<(u64, u32), Vec<SeenContext>>;

/// Collects the identities of one terminal `KCTX` read. The second value
/// says why some are missing: the read failed, or the table refused calls.
pub(crate) fn session_contexts<E: std::fmt::Display>(
    walk: Result<(Vec<kryprobe_privilege::kcrypto_backend::CtxSnapshot>, u64), E>,
) -> (SessionContexts, Option<String>) {
    let mut contexts = SessionContexts::new();
    let (rows, refused) = match walk {
        Ok(read) => read,
        Err(err) => {
            return (
                contexts,
                Some(format!("terminal_contexts:unreadable ({err})")),
            );
        }
    };
    for row in &rows {
        contexts
            .entry((row.key.kh, row.key.tgid))
            .or_default()
            .push(SeenContext {
                cgroup: row.key.cgroup,
                uid: row.key.uid,
                start_ns: row.key.start_ns,
                calls: row.val.calls,
            });
    }
    let failure = (refused > 0).then(|| format!("terminal_contexts:refused={refused}"));
    (contexts, failure)
}

/// The uid the kernel itself uses for "no uid" (`(uid_t)-1`). With cgroup
/// id 0 it marks a session row whose calls came from several identities.
pub(crate) const UID_UNAVAILABLE: u32 = u32::MAX;

/// Kernel identity for session/v1: the release string truncated to
/// the schema's 128-byte bound (at a char boundary; `unknown` when
/// unreadable — same fail-soft as every context read). Crate-shared
/// (v0.5.0 boot synthesis stamps the same identity — one seam,
/// not a copy).
pub(crate) fn api_session_kernel_identity() -> String {
    let release = crate::runtime_facts::os_release();
    if release.len() <= 128 {
        return release;
    }
    let mut end = 128;
    while !release.is_char_boundary(end) {
        end -= 1;
    }
    release[..end].to_owned()
}

/// Joins terminal who rows to their native identities plus the KCTX
/// lifetime enrichment: one [`SessionTerminalRow`] per `(kh, tgid)`.
/// Who rows without a named identity are skipped, because no v1 row can
/// form; [`unnamed_calls`] counts them and fails the session. `start_ns` enriches only on a UNIQUE KCTX match —
/// ambiguous or unenriched rows read explicit 0, never a guessed
/// lifetime. `KWHO` keeps the identity of a process's first call, so when
/// the process changed cgroup or uid in between, or the context map does
/// not account for every call, the row keeps its count
/// and reads cgroup 0 and [`UID_UNAVAILABLE`]: nothing shows that the
/// first identity made all of those calls.
fn api_session_terminal_rows(
    stashed: &StashedTerminal,
    contexts: &SessionContexts,
) -> Vec<SessionTerminalRow> {
    let mut by_kh: HashMap<u64, &ParsedNative> = HashMap::with_capacity(stashed.natives.len());
    for native in &stashed.natives {
        by_kh.entry(native.kh).or_insert(native);
    }
    let mut rows = Vec::with_capacity(stashed.who.len());
    for who in &stashed.who {
        let Some(native) = by_kh.get(&who.kh) else {
            continue;
        };
        if who.calls == 0 {
            continue;
        }
        // A context with no counted call says nothing about these calls.
        let seen: Vec<SeenContext> = contexts
            .get(&(who.kh, who.tgid))
            .into_iter()
            .flatten()
            .filter(|ctx| ctx.calls > 0)
            .copied()
            .collect();
        // Every counted call must belong to the identity shown. A context
        // map that filled up can hold one identity and miss the next.
        let confirmed = seen
            .iter()
            .all(|ctx| (ctx.cgroup, ctx.uid) == (who.cgroup, who.uid))
            && seen
                .iter()
                .try_fold(0u64, |sum, ctx| sum.checked_add(ctx.calls))
                == Some(who.calls);
        let (cgroup_id, uid, start_ns) = match seen.as_slice() {
            _ if !confirmed => (0, UID_UNAVAILABLE, 0),
            [only] => (who.cgroup, who.uid, only.start_ns),
            _ => (who.cgroup, who.uid, 0),
        };
        rows.push(SessionTerminalRow {
            kh: who.kh,
            family: native.native.family,
            op: native.native.op,
            result: native.native.result,
            context: native.native.context,
            algorithm: native.native.algorithm.clone(),
            driver: native.native.driver.clone(),
            cgroup_id,
            tgid: who.tgid,
            uid,
            start_ns,
            execution_kind: native.kind,
            calls: who.calls,
        });
    }
    rows
}

/// Stashes one terminal sample's producer inputs: parsed natives
/// plus projected who rows plus the interval walls and fence fact.
/// Counted calls that get no session row because their algorithm has no
/// name.
fn unnamed_calls(stashed: &StashedTerminal) -> u64 {
    let named: std::collections::HashSet<u64> = stashed.natives.iter().map(|n| n.kh).collect();
    stashed
        .who
        .iter()
        .filter(|who| !named.contains(&who.kh))
        .fold(0, |sum, who| sum.saturating_add(who.calls))
}

/// Crate-visible for the Q3 lane-substitution pins (scripted
/// terminal sample → production stash → production v1 assembly).
pub(crate) fn stash_terminal(
    sample: &AggregateTerminalSample,
) -> Result<StashedTerminal, LiveError> {
    Ok(StashedTerminal {
        natives: api_session_natives(sample)?,
        who: sample
            .who
            .iter()
            .map(|row| StashedWhoRow {
                kh: row.key.kh,
                tgid: row.key.tgid,
                calls: row.val.calls,
                uid: row.val.uid,
                cgroup: row.val.cgroup,
            })
            .collect(),
        started_ns: sample.started_ns,
        end_ns: sample.snapshot.monotonic_ns,
        fence_quiescent: matches!(sample.fence, CloseOutcome::Quiescent(_)),
    })
}

/// Parses terminal natives for session/v1 retention: the same
/// verbatim names as [`terminal_workload`], but retention skips
/// identity-less (empty-algorithm) rows — their who rows dangle and
/// skip too — where the workload join refuses the session on them.
/// Corrupt rows stay loud (the terminal sample validated, so a
/// parse failure here is structural).
fn api_session_natives(sample: &AggregateTerminalSample) -> Result<Vec<ParsedNative>, LiveError> {
    let mut natives = Vec::with_capacity(sample.snapshot.rows.len());
    for row in &sample.snapshot.rows {
        let parsed = parse_snapshot_row(row.as_bytes())
            .map_err(|err| LiveError::Internal(format!("live api session native: {err}")))?;
        let ParsedRow::Agg { kagg, .. } = parsed else {
            return Err(LiveError::Internal(
                "live api session native: unexpected row kind".to_owned(),
            ));
        };
        let (algorithm, driver_words) = kryprobe_privilege::workload_launch::kagg_names(&kagg);
        if algorithm.is_empty() {
            continue;
        }
        natives.push(ParsedNative {
            kh: kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ),
            native: NativeIdentity::new(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &algorithm,
                if driver_words.is_empty() {
                    None
                } else {
                    Some(driver_words.as_str())
                },
            ),
            kind: execution_kind_for_ctx(kagg.ctx()),
        });
    }
    Ok(natives)
}

/// Truncates a stop reason to the schema's 256-byte bound (at a char
/// boundary). Realistic reasons run under 120 bytes; the truncation
/// is a last-resort schema guard, never the common path.
fn truncate_stop_reason(mut reason: String) -> String {
    if reason.len() <= 256 {
        return reason;
    }
    let mut end = 256;
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.truncate(end);
    reason
}

/// Assembles one api-return-session/v1 from live inputs. Terminal
/// precedence: the terminal reconcile fails the session closed on
/// any loss/unproven evidence (a failed session validates nothing
/// no matter what `live_since` was emitted); otherwise an
/// interrupted window is `interrupted` (the R4 reason when the gate
/// itself was cut, `sigint` when the window was cut post-live);
/// otherwise a decided non-interrupted refusal is `failed` carrying
/// the readiness reason; otherwise `complete`. Crate-visible for
/// the Q3 lane-substitution pins.
pub(crate) fn assemble_outcome_api_session(
    inputs: ApiSessionInputs<'_>,
) -> Result<ApiReturnSession, LiveError> {
    let terminal_rows = api_session_terminal_rows(inputs.stashed, inputs.contexts);
    let refused = inputs.receipt.live_since_ns.is_none();
    // What this join itself lost; the reconcile cannot see it.
    let unnamed = unnamed_calls(inputs.stashed);
    let join_losses = [
        inputs.context_failure.clone(),
        (unnamed > 0).then(|| format!("terminal_unnamed:calls={unnamed}")),
    ]
    .into_iter()
    .flatten();
    // Without a reconcile the gate refused, and that reason comes first.
    let mut reasons = match inputs.reconcile {
        Some(reconcile) => reconcile.reasons(),
        None => inputs.receipt.failure_reason.iter().cloned().collect(),
    };
    reasons.extend(join_losses);
    let reconciled = join_reasons(&reasons);
    let (state, stop_reason) = if let Some(reasons) = reconciled {
        (ApiTerminalState::Failed, Some(reasons))
    } else if inputs.interrupted {
        let reason = inputs
            .receipt
            .failure_reason
            .clone()
            .unwrap_or_else(|| kryprobe_privilege::host::stop_signal_reason().to_owned());
        (ApiTerminalState::Interrupted, Some(reason))
    } else if refused {
        let reason = inputs.receipt.failure_reason.clone().ok_or_else(|| {
            LiveError::Internal("api session: refusal without a failure reason".to_owned())
        })?;
        (ApiTerminalState::Failed, Some(reason))
    } else {
        (ApiTerminalState::Complete, None)
    };
    let readiness = ReadinessReceipt {
        canary_seen: inputs.receipt.seen,
        canary_expected: u32::try_from(inputs.receipt.expected).map_err(|_| {
            LiveError::Internal("api session: canary_expected exceeds u32".to_owned())
        })?,
        counted_family: inputs.receipt.family.to_owned(),
        counted_op: inputs.receipt.op.to_owned(),
        counted_algorithm: inputs.receipt.alg.to_owned(),
        attach_coverage: inputs.coverage,
        live_since_ns: inputs.receipt.live_since_ns,
        failure_reason: inputs.receipt.failure_reason.clone(),
        foreign_error_rows: inputs.receipt.foreign_error_rows,
        driven_agg_calls: inputs.receipt.driven_agg_calls,
        driven_who_calls: inputs.receipt.driven_who_calls,
        ktot_gap: inputs.receipt.ktot_gap,
        capture_tgid: inputs.receipt.own_tgid,
    };
    let boundary: Vec<SessionBoundaryRow> = inputs
        .boundary
        .map(|sample| {
            sample
                .who
                .iter()
                .map(|row| SessionBoundaryRow {
                    kh: row.kh,
                    tgid: row.tgid,
                    calls: row.calls,
                })
                .collect()
        })
        .unwrap_or_default();
    let pre_stamp_ns = inputs
        .boundary
        .map(|sample| sample.pre_stamp_ns)
        .unwrap_or(inputs.stashed.end_ns);
    let session_id =
        mint_session_id().map_err(|err| LiveError::Internal(format!("api session id: {err}")))?;
    let terminal_ns = inputs.stashed.end_ns;
    assemble_api_session(ApiSessionAssembly {
        session_id,
        kernel_identity: api_session_kernel_identity(),
        readiness,
        boundary,
        pre_stamp_ns,
        terminal_rows,
        terminal_ns,
        started_ns: inputs.stashed.started_ns,
        consistency: if inputs.stashed.fence_quiescent {
            SnapshotConsistency::Quiescent
        } else {
            SnapshotConsistency::Unproven
        },
        terminal: ApiSessionTerminal {
            state,
            stop_reason: stop_reason.map(truncate_stop_reason),
            ended_ns: terminal_ns,
        },
    })
    .map_err(|err| LiveError::Internal(format!("api session: {err}")))
}

/// P2D live capture-window facts for one aggregate outcome:
/// requested from the capture config, actual from the session/v1
/// measurement interval when one rode along (else the stashed
/// capture walls), stop from the interruption (the R4 reason when
/// the gate itself was cut, `sigint` when the window was cut
/// post-live) — or, finding-1 join, the v1 terminal reason when a
/// reconcile failed the session closed without interruption, so a
/// failed session never renders a bare `complete`. Crate-visible
/// for the Q3 lane-substitution pins.
pub(crate) fn aggregate_capture_window(
    cfg: &LiveConfig,
    outcome: &LiveOutcome,
) -> LiveCaptureWindow {
    let requested_duration_ns = cfg
        .duration_secs
        .map(|secs| secs.saturating_mul(1_000_000_000));
    let actual_duration_ns = outcome.api_session.as_ref().map_or_else(
        || {
            outcome
                .stashed_terminal
                .as_ref()
                .map(|stashed| stashed.end_ns.saturating_sub(stashed.started_ns))
        },
        |session| {
            Some(
                session
                    .interval_end_ns
                    .saturating_sub(session.interval_start_ns),
            )
        },
    );
    let stop_reason = if let Some(reason) = outcome.closing_failure() {
        Some(reason.to_owned())
    } else if outcome.interrupted {
        Some(
            outcome
                .canary_receipt
                .as_ref()
                .and_then(|receipt| receipt.failure_reason.clone())
                .unwrap_or_else(|| kryprobe_privilege::host::stop_signal_reason().to_owned()),
        )
    } else {
        outcome
            .api_session
            .as_ref()
            .filter(|session| session.terminal.state != ApiTerminalState::Complete)
            .and_then(|session| session.terminal.stop_reason.clone())
    };
    LiveCaptureWindow {
        requested_duration_ns,
        actual_duration_ns,
        stop_reason,
    }
}

/// Shared orchestrator: frozen-trait lifecycle through `registry`
/// plus the concrete sensor handle (H1(b)). Production passes `Some`
/// (one sensor for ticks and finalize); the fake-registry test path
/// passes `None` and stops at `configure` before any sensor access.
///
/// 1B-H4: the orchestrator owns the ARCH §4.1 machine for bring-up
/// (`Created -> Qualified -> Discovering -> Attaching`) and hands it
/// to `drive_session` for the governed tail. A started session that
/// fails parks in `FailedPartial`; a refused session (bad source,
/// missing backend, failed gate) never started and stays `Created` —
/// refusal is not partial.
fn run_live_session(
    cfg: &LiveConfig,
    runtime: &RuntimeCapabilities,
    registry: &BackendRegistry,
    concrete: Option<&KCryptoBackend>,
    gated: bool,
    hook: Option<&dyn Fn(GateSignal)>,
) -> Result<(LiveOutcome, Option<canary::CanaryReceipt>), LiveError> {
    let mut controller = SessionController::new();
    let outcome = run_live_session_inner(
        cfg,
        runtime,
        registry,
        concrete,
        &mut controller,
        gated,
        hook,
    );
    if outcome.is_err() && controller.state() != SessionState::Created {
        let _ = controller.transition(SessionState::FailedPartial);
    }
    outcome
}

fn run_live_session_inner(
    cfg: &LiveConfig,
    runtime: &RuntimeCapabilities,
    registry: &BackendRegistry,
    concrete: Option<&KCryptoBackend>,
    controller: &mut SessionController,
    gated: bool,
    hook: Option<&dyn Fn(GateSignal)>,
) -> Result<(LiveOutcome, Option<canary::CanaryReceipt>), LiveError> {
    // P2A readiness clock: execution t0 at session entry (the earliest point
    // the library owns — main-to-here is sub-ms; Phase 3 stamps true exec).
    // M6 (P2A-fix2): the gate-off path performs ZERO clock reads — the
    // spans below are consumed only with the canary receipt, which needs
    // `gated`, so every stamp (t0 included) is skipped ungated.
    let exec_t0_ns = if gated {
        monotonic_ns().map_err(|err| LiveError::Internal(format!("readiness clock: {err}")))?
    } else {
        0
    };
    let stamp =
        || monotonic_ns().map_err(|err| LiveError::Internal(format!("readiness clock: {err}")));
    let mut readiness = canary::ReadinessProgress::start(exec_t0_ns, gated);
    if cfg.source != LIVE_SOURCE {
        return Err(LiveError::Unusable(format!(
            "unsupported live source '{}': only '{}' is captured live",
            cfg.source, LIVE_SOURCE
        )));
    }
    // M1 workload preflight: attest the fixed helper BEFORE capture
    // threads own authority fds (the boundary verifies here; the
    // post-capture serve re-verifies before consuming metadata).
    // Failure is data (raw-ID capture + typed unavailability), never
    // a session error — enrichment cannot stall capture.
    let workload_preflight = if cfg.workload {
        Some(preflight_helper(None))
    } else {
        None
    };
    let backend = registry
        .get(BackendId::KCrypto)
        .ok_or_else(|| LiveError::Unusable("kcrypto backend not registered".to_owned()))?;
    gate_check("session", &backend.capabilities().required, runtime)?;
    // Created -> Qualified: capabilities probed present.
    hop(controller, SessionState::Qualified, "session qualify")?;
    // Harness-style session state (fresh ids, open budgets; the
    // driver owns the zero integrity baseline).
    let session = SessionId::new(1);
    let generation = PlanGeneration::new(1);
    // Wide-open session budget is core's (1B-H1): the session gates
    // on privilege/BTF, not on budgets.
    let mut budget = BudgetManager::new(PlanBudget::open());
    let issuer = IdIssuer::default();
    // Qualified -> Discovering: targets and objects resolve now.
    hop(controller, SessionState::Discovering, "session discover")?;
    if gated {
        readiness.enter(canary::STAGE_RESOLVING, stamp()?);
    }
    let plan = plan_capture(backend, session, runtime)?;
    // Object bytes resolve once here (H1(b)/M2): staged into the
    // backend below so `configure` loads the single sensor from them
    // instead of locating + reading a second time.
    if gated {
        readiness.enter(canary::STAGE_LOADING, stamp()?);
    }
    let (object_bytes, token) = load_inputs(cfg)?;
    if let Some(concrete) = concrete {
        concrete.stage_session_inputs(object_bytes, token);
        concrete.stage_context_capacity(context_capacity(
            cfg.workload,
            kryprobe_privilege::mapops::possible_cpus().ok(),
        ));
    }
    let concrete = concrete.ok_or_else(|| {
        LiveError::Internal("live session needs a concrete kcrypto backend".to_owned())
    })?;
    // Discovering -> Attaching: the plan is validated and inputs are
    // staged; `configure` loads and attaches the single sensor.
    hop(controller, SessionState::Attaching, "session attach")?;
    let attach_start_ns = if gated { stamp()? } else { 0 };
    if gated {
        readiness.enter(canary::STAGE_ATTACHING, attach_start_ns);
    }
    note_attaching();
    backend
        .configure(
            &mut ConfigureContext {
                session,
                generation,
                budget: &mut budget,
            },
            &plan,
        )
        .map_err(|err| backend_err("kcrypto configure", err))?;
    let mut production = RealSensor::new(concrete, generation);
    // P2A canary receipt (Some exactly when the gate ran to a decision —
    // refusals return Err before this is read; a stop leaves None).
    let mut canary_receipt: Option<canary::CanaryReceipt> = None;
    // P2B split boundary (Some exactly on the live path — the
    // first-seen deciding sample plus the pre-live stamp).
    let mut gate_boundary: Option<canary::BoundarySample> = None;
    let result = (|| {
        let attached_points = production.open()?;
        // One BTF parse feeds all start-of-session counters.
        let (expected_points, coverage) = hook_coverage();
        // D4.2: the attach audit carries the retained per-point
        // outcomes (load + attach verdicts); a session that cannot
        // report them degrades to the counts line with the
        // unavailability reason (never a failed session — the audit
        // is evidence, not a gate — and never silently the
        // lifecycle shape, which omits `hooks` by design).
        // Retained once: the audit renders it, and the P2A gate (below)
        // reuses the same verdicts for its R7 link check (no second fetch).
        let points = concrete.session_points(generation);
        report_attach(
            cfg.json_audit,
            points.as_deref(),
            attached_points,
            expected_points,
            &coverage,
        );
        if let Ok(points) = &points {
            obstacles::check_attached(points)?;
        }
        // A readiness hook arms SIGTERM itself once the capture is live
        // (see `boot::production_capture`).
        arm_stop_signals(hook.is_none())?;
        if !gated {
            kryprobe_privilege::note!(
                "kryprobe: attached; Ctrl-C ends the capture and keeps its result"
            );
        }
        let stop = Arc::new(AtomicBool::new(false));
        if cfg.duration_secs.is_none() {
            let _watcher = spawn_stdin_watcher(std::io::stdin(), Arc::clone(&stop))?;
        }
        // P2A attach budget (recorded, never tripped — see
        // `canary::ATTACH_WAIT_SECS`): an excess is a stderr note.
        if gated {
            let attach_ms = stamp()?.saturating_sub(attach_start_ns) / 1_000_000;
            if attach_ms > canary::ATTACH_WAIT_SECS * 1000 {
                kryprobe_privilege::note!(
                    "kryprobe: note: attach took {attach_ms}ms (budget {}s)",
                    canary::ATTACH_WAIT_SECS
                );
            }
        }
        // P2B attach coverage for the readiness receipt (the
        // session assembly's own completeness rule, verbatim):
        // complete iff every expected point attached with no
        // darkened family; unavailable when the point verdicts
        // themselves are missing (which always refuses R7 — live
        // implies complete).
        let attach_coverage = match &points {
            Err(_) => AttachCoverage::Unavailable,
            Ok(_) if coverage.gaps().is_empty() && attached_points == expected_points => {
                AttachCoverage::Complete
            }
            Ok(_) => AttachCoverage::Partial,
        };
        // P2A counted canary gate (api-returns only): live proceeds to the
        // measurement window; refusal returns through the checked close
        // path; interruption parks the stop flag so the normal tail still
        // renders a partial window (exit 3); a stop leaves no receipt.
        if gated {
            let gate_points: &[kryprobe_privilege::btf_resolve::ConfiguredPoint] = match &points {
                Ok(points) => points,
                Err(_) => &[],
            };
            let mut gate_inputs = canary::CanaryInputs {
                sensor: &mut production,
                stop: &stop,
                points: gate_points,
                coverage: &coverage,
                issuer: &canary::ProductionIssuer,
                own_tgid: std::process::id(),
                budgets: canary::CanaryBudgets::default(),
                progress: &mut readiness,
                attached_points,
                expected_points,
            };
            let gate_outcome = canary::run_canary_phase(&mut gate_inputs)?;
            // The boot `Type=notify` point fires at the gate's
            // terminal verdict — before retention sampling and the
            // measurement window (evidence gathering must not hold
            // boot ordering; the window runs after `READY`).
            if let Some(hook) = hook
                && let Some(signal) = gate_signal_for(&gate_outcome)
            {
                hook(signal);
            }
            match gate_outcome {
                canary::CanaryOutcome::Live { receipt, boundary } => {
                    canary::emit_live(&receipt);
                    canary_receipt = Some(receipt);
                    gate_boundary = Some(boundary);
                }
                canary::CanaryOutcome::Refused { receipt } => {
                    canary::emit_not_live(&receipt);
                    let reason = receipt
                        .failure_reason
                        .clone()
                        .unwrap_or_else(|| "canary refused without a reason".to_owned());
                    // P2B refusal retention: the terminal sample
                    // (detach + fenced reads) retains the observed
                    // rows pre_live with a failed terminal — a
                    // refusal without retention would leave the
                    // verdict's evidence behind. The checked close
                    // path still runs (cleanup after finish is
                    // idempotent). Retention is best-effort behind
                    // the decided verdict: the receipt always rides
                    // the error (exit 4 either way), and a failed
                    // retention names itself on stderr.
                    let sample = match production.finish() {
                        Ok(sample) => sample,
                        Err(finish_err) => {
                            return Err(LiveError::CanaryRefused {
                                reason: format!("{reason}; retention sample failed: {finish_err}"),
                                receipt: Box::new(receipt),
                                cleanup_error: None,
                                api_session: None,
                            });
                        }
                    };
                    let stashed = stash_terminal(&sample)?;
                    let (contexts, context_failure) =
                        session_contexts(concrete.session_ctx_rows(generation));
                    let api_session = match assemble_outcome_api_session(ApiSessionInputs {
                        receipt: &receipt,
                        boundary: None,
                        stashed: &stashed,
                        contexts: &contexts,
                        context_failure,
                        reconcile: None,
                        interrupted: false,
                        coverage: attach_coverage,
                    }) {
                        Ok(session) => Some(Box::new(session)),
                        Err(assembly_err) => {
                            kryprobe_privilege::note!(
                                "kryprobe: note: refused-session retention failed ({assembly_err}); receipt rides the error"
                            );
                            None
                        }
                    };
                    return Err(LiveError::CanaryRefused {
                        reason,
                        receipt: Box::new(receipt),
                        cleanup_error: None,
                        api_session,
                    });
                }
                canary::CanaryOutcome::Interrupted { receipt } => {
                    canary::emit_not_live(&receipt);
                    stop.store(true, Ordering::Relaxed);
                    canary_receipt = Some(receipt);
                }
                canary::CanaryOutcome::Stopped => {
                    canary::emit_stopped();
                    stop.store(true, Ordering::Relaxed);
                }
            }
        }
        let progress = |tick: u64, rows: u64, drops: u64| {
            kryprobe_privilege::note!("kryprobe: progress tick={tick} rows={rows} drops={drops}");
        };
        let mut outcome = drive_session_after_gate(
            cfg,
            backend,
            &mut production,
            &stop,
            attached_points,
            expected_points,
            coverage.gaps(),
            session,
            generation,
            &issuer,
            Some(concrete),
            controller,
            Some(&progress),
            canary::CompletionRoute::for_receipt(canary_receipt.as_ref())?,
        )?;
        if let Ok(occupancy) = concrete.session_occupancy(generation) {
            kryprobe_privilege::note!("{}", telemetry_occupancy_line(&occupancy));
        }
        // M1 terminal ctx account (same frozen maps, next line): a
        // session-state failure omits the line and the M1 judge fails
        // the leg closed (no attribution evidence, no validity).
        if let Ok(ctx) = concrete.session_ctx_terminal(generation) {
            kryprobe_privilege::note!("{}", telemetry_ctx_line(&ctx));
        }
        outcome.workload_preflight = workload_preflight;
        // M1 workload join: the post-finish `KCTX` walk (same frozen
        // maps as the telemetry account above) meets the terminal
        // natives. A refused walk on a decided gated session fails
        // the attribution while the session survives (tier-2 P2W
        // finding 2); any other unreadable walk is unusable capture
        // (no rows, no report — zero rows would fabricate); an
        // inconsistent join is internal. Bounded and separate from
        // BPF drain/stop (the drain stopped inside the session
        // above).
        if cfg.workload {
            // M1 terminal miss account (finding C4): consumed BEFORE
            // the backend cleanup below (`finish_capture` drops the
            // sensor). Fail-soft both ways — an `Err` (fence
            // unproven, which fails `ctx_rows` below anyway) records
            // explicit unavailability, and `Unavailable` telemetry
            // never fails the session on its own account.
            let misses = match concrete.session_miss_terminal(generation) {
                Ok(misses) => misses,
                Err(_) => MissTerminal::Unavailable {
                    reason: "miss terminal read refused (fence unproven)".to_owned(),
                },
            };
            kryprobe_privilege::note!("{}", telemetry_miss_line(&misses));
            if let Some(reconcile) = outcome.terminal_reconcile.as_mut() {
                reconcile.kernel_misses = measured_misses(&misses);
            }
            outcome.workload_misses = Some(misses);
            // Tier-2 P2W finding 2 (narrowed by M10): the walk
            // result joins through the shared helper — a
            // FENCE-SHAPED refused walk on a DECIDED gated
            // session (the gate reached the measurement tail, so
            // a v1 will persist below) fails the attribution
            // while the session survives; the gated finish exits
            // 3 with a diagnostic. The error stays TYPED into
            // the join (the fence kind is decided there, before
            // any string rendering); the fence restriction
            // stands: never read through a pending/unproven
            // fence — fail the attribution, not the session.
            let walk = concrete.session_ctx_rows(generation);
            let retain_session = gated && canary_receipt.is_some();
            match join_workload_capture(outcome.workload_terminal.as_ref(), walk, retain_session)? {
                WorkloadJoinOutcome::AttributionUnavailable(detail) => {
                    kryprobe_privilege::note!(
                        "kryprobe: note: workload attribution unavailable ({detail}); session retained"
                    );
                    outcome.workload_attribution_error = Some(detail);
                }
                WorkloadJoinOutcome::Joined {
                    mut capture,
                    ctx_rows,
                } => {
                    // v0.5.0 P2/P3 length bundle (same frozen maps, next
                    // read): tails from the walk above plus the auxiliary
                    // snapshot — the v4 join inputs. An unreadable bundle
                    // is unavailable evidence (legacy v2/v3 bytes carry no
                    // evidence claim), never a failed capture.
                    match concrete.session_len_join(generation) {
                        Ok(snap) => {
                            capture.len_join = Some(LenJoin::from_snapshots(&ctx_rows, snap));
                        }
                        Err(err) => {
                            kryprobe_privilege::note!(
                                "kryprobe: note: length evidence unavailable ({err}); workload report omits P2/P3 fields"
                            );
                        }
                    }
                    outcome.workload_capture = Some(capture);
                }
            }
        }
        // P2B session/v1 retention (gated sessions whose gate reached
        // the measurement tail — live or canary-interrupted): the
        // phased rows plus readiness and terminal receipts ride the
        // outcome for legs and the v4 carry-over. Assembly failure is
        // loud — the session cannot deliver its P2B evidence without
        // it. (Decided refusals retain on the error path above; a
        // stop leaves no receipt and no session.)
        if let Some(receipt) = canary_receipt.clone() {
            let boundary = gate_boundary.clone();
            let session = {
                let stashed = outcome.stashed_terminal.as_ref().ok_or_else(|| {
                    LiveError::Internal("api session: stashed terminal missing".to_owned())
                })?;
                let reconcile = outcome.terminal_reconcile.as_ref().ok_or_else(|| {
                    LiveError::Internal("api session: terminal reconcile missing".to_owned())
                })?;
                // KCTX lifetime enrichment: the workload capture rows
                // when present (no second walk), else one terminal
                // walk. A failed walk fails the session: its rows would
                // read "identity unavailable" with nothing to say why.
                let mut contexts = SessionContexts::new();
                let mut context_failure = None;
                if let Some(capture) = outcome.workload_capture.as_ref() {
                    for row in &capture.rows {
                        contexts
                            .entry((row.context.kh, row.context.tgid))
                            .or_default()
                            .push(SeenContext {
                                cgroup: row.context.cgroup,
                                uid: row.context.uid,
                                start_ns: row.context.start_ns,
                                calls: row.calls,
                            });
                    }
                } else {
                    (contexts, context_failure) =
                        session_contexts(concrete.session_ctx_rows(generation));
                }
                assemble_outcome_api_session(ApiSessionInputs {
                    receipt: &receipt,
                    boundary: boundary.as_ref(),
                    stashed,
                    contexts: &contexts,
                    context_failure,
                    reconcile: Some(reconcile),
                    interrupted: outcome.interrupted,
                    coverage: attach_coverage,
                })?
            };
            if let (Some(sample), Some(live_since)) = (boundary, receipt.live_since_ns) {
                outcome.live_boundary = Some(LiveBoundary {
                    live_since_ns: live_since,
                    read_end_ns: sample.read_end_ns,
                    pre_stamp_ns: sample.pre_stamp_ns,
                    who: sample.who,
                    totals_calls: sample.totals_calls,
                });
            }
            outcome.canary_receipt = Some(receipt);
            outcome.api_session = Some(session);
        }
        // P2D capture window (ungated outcomes keep the stashed
        // walls; gated ones join the session/v1 interval above).
        outcome.capture_window = Some(aggregate_capture_window(cfg, &outcome));
        Ok(outcome)
    })();
    finish_capture(result, &mut production).map(|outcome| (outcome, canary_receipt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note_obs(
        phase: kryprobe_core::enums::EvidencePhase,
        kind: kryprobe_core::enums::CallKind,
        class: kryprobe_core::enums::OperationClass,
    ) -> NativeObservation {
        NativeObservation {
            id: kryprobe_core::ids::ObservationId::new(1),
            backend: BackendId::KCrypto,
            target: None,
            object: None,
            implementation: None,
            phase,
            call_kind: kind,
            operation_class: class,
            native_name: None,
            native_code: None,
            native_result: kryprobe_core::evidence::NativeResult::KCrypto { status: 0 },
            started_ns: None,
            ended_ns: None,
            correlation: None,
            integrity: kryprobe_core::evidence::IntegrityRef::new(0),
            backend_payload: serde_json::json!({}),
        }
    }

    #[test]
    fn setup_note_counts_alloc_setup_and_real_ops_only() {
        use kryprobe_core::enums::{CallKind, EvidencePhase, OperationClass};
        let alloc = || {
            note_obs(
                EvidencePhase::Completed,
                CallKind::Initialization,
                OperationClass::KeyManagement,
            )
        };
        let op = || {
            note_obs(
                EvidencePhase::Completed,
                CallKind::Operation,
                OperationClass::Encrypt,
            )
        };
        // Alloc alone: setup without ops -> note fires.
        assert!(setup_without_ops(&[alloc()]));
        // Alloc + real op: no note.
        assert!(!setup_without_ops(&[alloc(), op()]));
        // Per-request init alone is not transform setup: no note.
        let init = note_obs(
            EvidencePhase::Completed,
            CallKind::Initialization,
            OperationClass::Digest,
        );
        assert!(!setup_without_ops(&[init]));
        // Identity markers (Discovered) are not operation rows.
        let marker = note_obs(
            EvidencePhase::Discovered,
            CallKind::Operation,
            OperationClass::Encrypt,
        );
        assert!(setup_without_ops(&[alloc(), marker]));
        // Finalization counts as ops: no note.
        let fin = note_obs(
            EvidencePhase::Completed,
            CallKind::Finalization,
            OperationClass::Digest,
        );
        assert!(!setup_without_ops(&[alloc(), fin]));
    }

    #[test]
    fn telemetry_tick_line_vectors() {
        // Twinned with the Python `parse_telemetry` consumer (v1).
        assert_eq!(
            telemetry_tick_line(3, Some(310)),
            "kryprobe: telemetry {\"v\":1,\"tick\":3,\"lagmax_us\":310}"
        );
        assert_eq!(
            telemetry_tick_line(1, None),
            "kryprobe: telemetry {\"v\":1,\"tick\":1,\"lagmax_us\":null}"
        );
    }

    #[test]
    fn telemetry_occupancy_line_vector() {
        let occ = AggOccupancy {
            kagg: Some(4),
            ktot: Some(1),
            kidn: Some(4),
            kring_pending: None,
            kwho: Some(2),
            kstack: Some(1),
            kerr: Some(0),
            kparams: Some(1),
            // `kkeylen` rides the struct for snapshot consumers; the
            // v1 telemetry line stays frozen (twinned consumer).
            kkeylen: None,
            kdrops_slots: Some(8),
            kctx: Some(3),
        };
        assert_eq!(
            telemetry_occupancy_line(&occ),
            "kryprobe: telemetry {\"v\":1,\"occupancy\":{".to_owned()
                + "\"kagg\":4,\"ktot\":1,\"kidn\":4,\"kring_pending\":null,"
                + "\"kwho\":2,\"kstack\":1,\"kerr\":0,\"kparams\":1,\"kdrops_slots\":8,\"kctx\":3}}"
        );
    }

    #[test]
    fn telemetry_ctx_line_vector() {
        // Twinned with the M1 `parse_ctx_telemetry` consumer: exact
        // key order + null rendering; the frozen `parse_telemetry`
        // ignores the `ctx` object (covered in test_parsers.py).
        let ctx = CtxTerminal {
            rows: Some(1024),
            present_calls: Some(5000),
            system_calls: Some(5026),
            unknown_calls: Some(26),
            drops: Some(26),
        };
        assert_eq!(
            telemetry_ctx_line(&ctx),
            "kryprobe: telemetry {\"v\":1,\"ctx\":{".to_owned()
                + "\"rows\":1024,\"present_calls\":5000,\"system_calls\":5026,"
                + "\"unknown_calls\":26,\"drops\":26}}"
        );
        let ctx_none = CtxTerminal::default();
        assert_eq!(
            telemetry_ctx_line(&ctx_none),
            "kryprobe: telemetry {\"v\":1,\"ctx\":{".to_owned()
                + "\"rows\":null,\"present_calls\":null,\"system_calls\":null,"
                + "\"unknown_calls\":null,\"drops\":null}}"
        );
    }

    #[test]
    fn telemetry_miss_line_vectors() {
        use kryprobe_privilege::kcrypto_backend::AggProgMissDelta;
        // Twinned with the `parse_telemetry` consumer (v1): exact key
        // order; the `misses` object is counted-as-a-line, never
        // malformed.
        let qualified = MissTerminal::Available(vec![
            AggProgMissDelta {
                section: "fexit/kcrypto_recvmsg".to_owned(),
                program_id: 11,
                miss_baseline: 100,
                miss_current: 115,
                miss_delta: 15,
                run_delta: Some(12),
            },
            AggProgMissDelta {
                section: "fexit/kcrypto_sendmsg".to_owned(),
                program_id: 12,
                miss_baseline: 50,
                miss_current: 60,
                miss_delta: 10,
                run_delta: Some(9),
            },
        ]);
        assert_eq!(
            telemetry_miss_line(&qualified),
            "kryprobe: telemetry {\"v\":1,\"misses\":{".to_owned()
                + "\"programs\":2,\"miss_delta\":25,\"run_delta\":21}}"
        );
        // Any stats-gated program nulls the run aggregate (never
        // zero-filled); the miss aggregate still sums.
        let gated = MissTerminal::Available(vec![AggProgMissDelta {
            section: "fexit/kcrypto_recvmsg".to_owned(),
            program_id: 11,
            miss_baseline: 100,
            miss_current: 115,
            miss_delta: 15,
            run_delta: None,
        }]);
        assert_eq!(
            telemetry_miss_line(&gated),
            "kryprobe: telemetry {\"v\":1,\"misses\":{".to_owned()
                + "\"programs\":1,\"miss_delta\":15,\"run_delta\":null}}"
        );
        let unavailable = MissTerminal::Unavailable {
            reason: "miss join refused: redeploy".to_owned(),
        };
        assert_eq!(
            telemetry_miss_line(&unavailable),
            "kryprobe: telemetry {\"v\":1,\"misses\":{\"unavailable\":true}}"
        );
    }

    #[test]
    fn telemetry_detail_occupancy_line_vector() {
        assert_eq!(
            telemetry_detail_occupancy_line(30000, 30000, 0, 128),
            "kryprobe: telemetry {\"v\":1,\"occupancy\":{".to_owned()
                + "\"admitted\":30000,\"emitted\":30000,\"unfinished\":0,"
                + "\"backlog_bytes\":128}}"
        );
    }

    #[test]
    fn telemetry_stop_line_vectors() {
        let spans = SessionStop {
            finish_us: 3000,
            finalize_us: 9000,
            assemble_us: 2000,
            ended: Instant::now(),
        };
        assert_eq!(
            telemetry_stop_line(42000, Some(&spans), 28000),
            "kryprobe: telemetry {\"v\":1,\"stop\":{".to_owned()
                + "\"total_us\":42000,\"finish_us\":3000,\"finalize_us\":9000,"
                + "\"assemble_us\":2000,\"render_us\":28000}}"
        );
        assert_eq!(
            telemetry_stop_line(28000, None, 28000),
            "kryprobe: telemetry {\"v\":1,\"stop\":{".to_owned()
                + "\"total_us\":28000,\"finish_us\":null,\"finalize_us\":null,"
                + "\"assemble_us\":null,\"render_us\":28000}}"
        );
    }

    #[test]
    fn emit_stop_line_joins_spans_with_clamped_total() {
        // R1 followup minor 3: characterization for the `us_since`
        // refactor — spans join verbatim, the total never reads
        // below the render span, absent spans read null with the
        // total equal to the render span.
        use crate::cmd_watch::fixtures::{healthy_coverage, outcome_with};
        let mut outcome = outcome_with(Vec::new(), healthy_coverage(0));
        outcome.stop = Some(SessionStop {
            finish_us: 3000,
            finalize_us: 9000,
            assemble_us: 2000,
            ended: Instant::now(),
        });
        let mut stderr = Vec::new();
        emit_stop_line(&outcome, Instant::now(), &mut stderr);
        let text = String::from_utf8(stderr).expect("utf-8");
        assert_eq!(text.lines().count(), 1, "exactly one line: {text:?}");
        let body = text
            .strip_prefix("kryprobe: telemetry ")
            .expect("telemetry prefix");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("stop line parses");
        assert_eq!(parsed["v"].as_u64(), Some(1));
        assert_eq!(parsed["stop"]["finish_us"].as_u64(), Some(3000));
        assert_eq!(parsed["stop"]["finalize_us"].as_u64(), Some(9000));
        assert_eq!(parsed["stop"]["assemble_us"].as_u64(), Some(2000));
        let total_us = parsed["stop"]["total_us"].as_u64().expect("total number");
        let render_us = parsed["stop"]["render_us"].as_u64().expect("render number");
        assert!(
            total_us >= render_us,
            "total {total_us} >= render {render_us}"
        );

        // No session spans: the total covers render + write only
        // (equal here — one shared clock read) with null sub-spans.
        let bare = outcome_with(Vec::new(), healthy_coverage(0));
        let mut stderr = Vec::new();
        emit_stop_line(&bare, Instant::now(), &mut stderr);
        let text = String::from_utf8(stderr).expect("utf-8");
        let body = text
            .strip_prefix("kryprobe: telemetry ")
            .expect("telemetry prefix");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("stop line parses");
        assert!(parsed["stop"]["finish_us"].is_null());
        assert!(parsed["stop"]["finalize_us"].is_null());
        assert!(parsed["stop"]["assemble_us"].is_null());
        assert_eq!(
            parsed["stop"]["total_us"], parsed["stop"]["render_us"],
            "spanless total equals render"
        );
    }

    fn runtime_with(btf: bool) -> RuntimeCapabilities {
        RuntimeCapabilities {
            kernel_release: "test".to_owned(),
            uprobe_multi: true,
            cookies: true,
            ringbuf: true,
            btf_present: btf,
            userns: true,
            yama_scope: 0,
            caps: Vec::new(),
        }
    }

    // (The gate-vocabulary test moved to core with `missing_gates`
    // itself — 1B-H1/1B-L2; `gate_check` below still pins the CLI's
    // error attribution over the shared vocabulary.)

    #[test]
    fn enrichment_line_renders_all_three_arms() {
        // T07-R2-09: the public report surfaces the enrichment
        // verdict — available (with the entry-aware truncation
        // flag), unavailable (with the reason, never silent), or
        // not attempted (never a fabricated inventory).
        assert_eq!(
            render_enrichment_line(&Some(EnrichmentStatus::Available {
                entries: 3,
                truncated: false,
            })),
            "enrichment: available (entries=3, truncated=false)\n"
        );
        assert_eq!(
            render_enrichment_line(&Some(EnrichmentStatus::Available {
                entries: 1,
                truncated: true,
            })),
            "enrichment: available (entries=1, truncated=true)\n"
        );
        assert_eq!(
            render_enrichment_line(&Some(EnrichmentStatus::Unavailable {
                reason: "os error 2".to_owned(),
            })),
            "enrichment: unavailable (reason: os error 2)\n"
        );
        assert_eq!(
            render_enrichment_line(&None),
            "enrichment: not attempted (profile snapshots no registry)\n"
        );
    }

    #[test]
    fn audit_lines_pin_json_shapes() {
        // 4B-M4: one structured stderr line per privileged operation
        // in JSON mode — object load carries path + sha256, attach
        // carries the attached/expected counts.
        let object: serde_json::Value = serde_json::from_str(&audit_object_line(
            &kryprobe_privilege::ObjectOrigin::File("/prefix/kcrypto.bpf.o".into()),
            "aa",
        ))
        .expect("object line parses");
        assert_eq!(
            object,
            serde_json::json!({
                "audit": "object-load",
                "path": "/prefix/kcrypto.bpf.o",
                "sha256": "aa",
            })
        );
        let attach: serde_json::Value =
            serde_json::from_str(&audit_attach_line(9, 9)).expect("attach line parses");
        assert_eq!(
            attach,
            serde_json::json!({"audit": "attach", "attached": 9, "expected": 9})
        );
        // Tier-1 MINOR: the failure fallback carries its reason —
        // distinguishable from the lifecycle shape (no `hooks` key
        // by design) and from the hook-words line.
        let unavailable: serde_json::Value =
            serde_json::from_str(&audit_attach_line_unavailable(9, 9, "generation mismatch"))
                .expect("unavailable line parses");
        assert_eq!(
            unavailable,
            serde_json::json!({
                "audit": "attach",
                "attached": 9,
                "expected": 9,
                "hooks_unavailable": "generation mismatch",
            })
        );
        // D4.2: hook words list per-point outcomes first
        // (program names, doctor vocabulary), then unvalidated
        // symbols (kernel names with reasons).
        let words = audit_hook_words(
            &[ConfiguredPoint {
                name: "kcrypto_skenc".to_owned(),
                load: kryprobe_privilege::bpfloader::PointStatus::Loaded {
                    name: "kcrypto_skenc".to_owned(),
                },
                attach: Some(kryprobe_privilege::btf_resolve::AttachOutcome::Attached),
            }],
            &HookCoverage {
                core: kryprobe_privilege::btf_resolve::CoreResolution {
                    ids: std::collections::HashMap::new(),
                    missing: Vec::new(),
                    incompatible: vec![kryprobe_privilege::btf_resolve::CoreDrift {
                        symbol: "crypto_aead_decrypt".to_owned(),
                        reason: "arity drift".to_owned(),
                    }],
                },
                route: kryprobe_privilege::btf_resolve::RouteResolution {
                    ids: std::collections::HashMap::new(),
                    missing: vec!["crypto_ahash_update".to_owned()],
                    incompatible: Vec::new(),
                },
                darkened: Vec::new(),
            },
        );
        assert_eq!(
            words,
            vec![
                "kcrypto_skenc=loaded+attached".to_owned(),
                "crypto_ahash_update=missing".to_owned(),
                "crypto_aead_decrypt=incompatible:arity drift".to_owned(),
            ]
        );
        // D4.2: the api-returns attach audit gains the `hooks`
        // word list (per-point outcomes, then unvalidated
        // symbols) — the counts shape stays byte-identical.
        let hooks = vec![
            "kcrypto_skenc=loaded+attached".to_owned(),
            "crypto_ahash_update=missing".to_owned(),
        ];
        let full: serde_json::Value = serde_json::from_str(&audit_attach_line_hooks(9, 9, &hooks))
            .expect("hooks line parses");
        assert_eq!(
            full,
            serde_json::json!({
                "audit": "attach",
                "attached": 9,
                "expected": 9,
                "hooks": hooks,
            })
        );
    }

    #[test]
    fn audit_words_map_drifted_points_via_coverage() {
        // Tier-1 MINOR: a skipped point whose symbol drifted reads
        // `program=incompatible:reason` (mapped back through the
        // coverage, mirroring the doctor detail) — never the
        // `program=missing` mislabel. Tier-1 round-9 MINOR: the
        // symbol word is then redundant, so the audit lists the
        // hook once (point word only).
        let words = audit_hook_words(
            &[ConfiguredPoint {
                name: "kcrypto_aeaddec".to_owned(),
                load: kryprobe_privilege::bpfloader::PointStatus::Missing {
                    name: "kcrypto_aeaddec".to_owned(),
                },
                attach: None,
            }],
            &HookCoverage {
                core: kryprobe_privilege::btf_resolve::CoreResolution {
                    ids: std::collections::HashMap::new(),
                    missing: Vec::new(),
                    incompatible: vec![kryprobe_privilege::btf_resolve::CoreDrift {
                        symbol: "crypto_aead_decrypt".to_owned(),
                        reason: "arity drift".to_owned(),
                    }],
                },
                route: kryprobe_privilege::btf_resolve::RouteResolution {
                    ids: std::collections::HashMap::new(),
                    missing: Vec::new(),
                    incompatible: Vec::new(),
                },
                darkened: Vec::new(),
            },
        );
        assert_eq!(
            words,
            vec!["kcrypto_aeaddec=incompatible:arity drift".to_owned(),]
        );
    }

    #[test]
    fn gate_check_error_names_gates() {
        let need_btf = CapabilityRequirements {
            btf: true,
            ..CapabilityRequirements::default()
        };
        let err = gate_check("session", &need_btf, &runtime_with(false)).expect_err("must fail");
        match err {
            LiveError::Unusable(reason) => assert!(reason.contains("btf"), "{reason}"),
            other => panic!("expected Unusable, got {other:?}"),
        }
        assert!(gate_check("session", &need_btf, &runtime_with(true)).is_ok());
        assert_eq!(LiveError::Unusable("x".to_owned()).exit_code(), 4);
        assert_eq!(LiveError::Internal("x".to_owned()).exit_code(), 1);
    }

    fn bare_outcome() -> LiveOutcome {
        LiveOutcome {
            observations: Vec::new(),
            summary: kryprobe_core::backend::BackendSummary {
                backend: kryprobe_core::enums::BackendId::KCrypto,
                observations: 0,
                integrity: kryprobe_core::evidence::IntegritySummary::default(),
            },
            coverage: kryprobe_core::evidence::CoverageSummary::not_run(),
            integrity: kryprobe_core::evidence::IntegritySummary::default(),
            terminal_state: kryprobe_core::session::SessionState::Finalized,
            interrupted: false,
            enrichment: None,
            lifecycle_totals: None,
            fence: None,
            fips: None,
            stop: None,
            workload_preflight: None,
            workload_terminal: None,
            workload_capture: None,
            workload_misses: None,
            workload_attribution_error: None,
            canary_receipt: None,
            live_boundary: None,
            stashed_terminal: None,
            terminal_reconcile: None,
            api_session: None,
            capture_window: None,
        }
    }

    fn bare_config(duration_secs: Option<u64>) -> LiveConfig {
        LiveConfig {
            source: LIVE_SOURCE.to_owned(),
            duration_secs,
            tick_ms: DEFAULT_TICK_MS,
            token: None,
            json_audit: false,
            profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::default(),
            workload: false,
        }
    }

    fn stashed_walls(started_ns: u64, end_ns: u64) -> StashedTerminal {
        StashedTerminal {
            natives: Vec::new(),
            who: Vec::new(),
            started_ns,
            end_ns,
            fence_quiescent: true,
        }
    }

    /// One measured row through the real v1 producer (self-validating
    /// — the mapping tests below consume true stored bytes, never
    /// hand-rolled structs).
    fn produced_session(
        live_since_ns: Option<u64>,
        state: ApiTerminalState,
        stop_reason: Option<String>,
    ) -> ApiReturnSession {
        use kryprobe_core::workload::{ExecutionKind, SnapshotConsistency};
        assemble_api_session(ApiSessionAssembly {
            session_id: "0123456789abcdef0123456789abcdef".to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: ReadinessReceipt {
                canary_seen: 32,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: AttachCoverage::Complete,
                live_since_ns,
                failure_reason: None,
                foreign_error_rows: 0,
                driven_agg_calls: 40,
                driven_who_calls: 40,
                ktot_gap: Some(0),
                capture_tgid: 4242,
            },
            boundary: vec![SessionBoundaryRow {
                kh: 3,
                tgid: 4242,
                calls: 32,
            }],
            pre_stamp_ns: 4_000,
            terminal_rows: vec![
                SessionTerminalRow {
                    kh: 3,
                    family: 3,
                    op: 5,
                    result: 0,
                    context: 0,
                    algorithm: "sha256".to_string(),
                    driver: None,
                    cgroup_id: 41,
                    tgid: 4242,
                    uid: 0,
                    start_ns: 444,
                    execution_kind: ExecutionKind::Proc,
                    calls: 32,
                },
                SessionTerminalRow {
                    kh: 7,
                    family: 3,
                    op: 5,
                    result: 0,
                    context: 0,
                    algorithm: "sha256".to_string(),
                    driver: None,
                    cgroup_id: 42,
                    tgid: 100,
                    uid: 1000,
                    start_ns: 555,
                    execution_kind: ExecutionKind::Proc,
                    calls: 30,
                },
            ],
            terminal_ns: 9_000,
            started_ns: 1_000,
            consistency: SnapshotConsistency::Quiescent,
            terminal: ApiSessionTerminal {
                state,
                stop_reason,
                ended_ns: 9_000,
            },
        })
        .expect("test session assembles")
    }

    fn r4_receipt() -> canary::CanaryReceipt {
        canary::CanaryReceipt {
            seen: 12,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 18,
            expected_points: 18,
            digest_link: true,
            gaps: AttachGaps::default(),
            foreign_error_rows: 0,
            driven_agg_calls: 0,
            driven_who_calls: 0,
            ktot_gap: None,
            own_tgid: 4242,
            live_since_ns: None,
            failure_reason: Some("canary_interrupted:seen=12".to_owned()),
            progress: Vec::new(),
            exec_to_live_ms: None,
        }
    }

    /// P2D capture-window mapping: requested from the config (null
    /// unbounded), actual from the session/v1 measurement interval on
    /// gated captures else the stashed walls, stop from the cut (R4
    /// reason, post-live `sigint`, or the v1 terminal reason on a
    /// failed-but-uninterrupted session — the finding-1 join).
    #[test]
    fn aggregate_capture_window_mapping() {
        // Ungated clean: stashed walls, no stop.
        let mut outcome = bare_outcome();
        outcome.stashed_terminal = Some(stashed_walls(1_000, 61_000));
        let window = aggregate_capture_window(&bare_config(Some(60)), &outcome);
        assert_eq!(window.requested_duration_ns, Some(60_000_000_000));
        assert_eq!(window.actual_duration_ns, Some(60_000));
        assert_eq!(window.stop_reason, None);
        // Unbounded: requested stays null (never zero-fabricated).
        let window = aggregate_capture_window(&bare_config(None), &outcome);
        assert_eq!(window.requested_duration_ns, None);
        // Ungated SIGINT: post-live `sigint` stop.
        outcome.interrupted = true;
        let window = aggregate_capture_window(&bare_config(Some(60)), &outcome);
        assert_eq!(window.stop_reason, Some("sigint".to_string()));
        outcome.interrupted = false;
        // Gated live: the v1 measurement interval wins over the
        // stashed walls (live_since..terminal, not session walls).
        outcome.api_session = Some(produced_session(
            Some(5_000),
            ApiTerminalState::Complete,
            None,
        ));
        let window = aggregate_capture_window(&bare_config(Some(60)), &outcome);
        assert_eq!(window.actual_duration_ns, Some(4_000));
        assert_eq!(window.stop_reason, None);
        // Gated failed-but-uninterrupted: the v1 terminal reason
        // rides stop (finding-1 — no bare `complete`).
        outcome.api_session = Some(produced_session(
            Some(5_000),
            ApiTerminalState::Failed,
            Some("terminal_reconcile:agg=100,who=99".to_string()),
        ));
        let window = aggregate_capture_window(&bare_config(Some(60)), &outcome);
        assert_eq!(
            window.stop_reason,
            Some("terminal_reconcile:agg=100,who=99".to_string())
        );
        // A signal does not hide that failure.
        outcome.interrupted = true;
        let window = aggregate_capture_window(&bare_config(Some(60)), &outcome);
        assert_eq!(
            window.stop_reason,
            Some("terminal_reconcile:agg=100,who=99".to_string())
        );
        // R4 (gate cut): the receipt reason rides stop.
        outcome.api_session = None;
        outcome.canary_receipt = Some(r4_receipt());
        let window = aggregate_capture_window(&bare_config(Some(60)), &outcome);
        assert_eq!(
            window.stop_reason,
            Some("canary_interrupted:seen=12".to_string())
        );
    }

    #[test]
    fn canary_refused_threads_the_receipt_at_exit_4() {
        // P2A-fix2 I3b: the refusal variant renders exactly like
        // `Unusable` (same prefix, same exit) while carrying the
        // receipt P2B needs for session/v1 readiness.
        let receipt = canary::CanaryReceipt {
            seen: 31,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 18,
            expected_points: 18,
            digest_link: true,
            gaps: AttachGaps::default(),
            foreign_error_rows: 0,
            driven_agg_calls: 31,
            driven_who_calls: 31,
            ktot_gap: Some(0),
            own_tgid: 4242,
            live_since_ns: None,
            failure_reason: Some("canary_undercount:seen=31,expected=32".to_owned()),
            progress: Vec::new(),
            exec_to_live_ms: None,
        };
        let err = LiveError::CanaryRefused {
            reason: "canary_undercount:seen=31,expected=32".to_owned(),
            receipt: Box::new(receipt.clone()),
            cleanup_error: None,
            api_session: None,
        };
        assert_eq!(err.exit_code(), 4);
        assert_eq!(
            err.to_string(),
            "live session unusable: canary_undercount:seen=31,expected=32"
        );
        match err {
            LiveError::CanaryRefused {
                reason,
                receipt: back,
                cleanup_error,
                api_session,
            } => {
                assert_eq!(reason, "canary_undercount:seen=31,expected=32");
                assert_eq!(*back, receipt);
                assert_eq!(back.live_since_ns, None);
                assert_eq!(cleanup_error, None);
                assert_eq!(api_session, None);
            }
            other => panic!("expected CanaryRefused, got {other:?}"),
        }
    }

    #[test]
    fn canary_refused_survives_cleanup_failure_with_receipt() {
        // P2A tier-2 re-review I3b: a failing teardown must not replace
        // the decided refusal with `Internal` (which would drop the
        // P2B receipt AND flip exit 4 to exit 1).
        struct FailingCleanup;
        impl SessionSensor for FailingCleanup {
            fn snapshot_tick(&mut self, _: u64, _: &AtomicBool) -> Result<SnapshotRows, LiveError> {
                panic!("no tick after refusal")
            }
            fn kallsyms_text(&mut self) -> String {
                panic!("no projection after refusal")
            }
            fn snapshot_who(&mut self) -> Result<(Vec<WhoSnapshot>, u64), LiveError> {
                panic!("no map reads after refusal")
            }
            fn snapshot_qskip(&mut self) -> Result<u64, LiveError> {
                panic!("no map reads after refusal")
            }
            fn finish(&mut self) -> Result<AggregateTerminalSample, LiveError> {
                panic!("no terminal sample after refusal")
            }
            fn cleanup(
                &mut self,
            ) -> Result<Option<kryprobe_privilege::drain::DrainStats>, LiveError> {
                Err(LiveError::Internal("close link: EBADF".to_owned()))
            }
        }
        let receipt = canary::CanaryReceipt {
            seen: 0,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 18,
            expected_points: 18,
            digest_link: true,
            gaps: AttachGaps::default(),
            foreign_error_rows: 0,
            driven_agg_calls: 0,
            driven_who_calls: 0,
            ktot_gap: None,
            own_tgid: 4242,
            live_since_ns: None,
            failure_reason: Some("canary_silent".to_owned()),
            progress: Vec::new(),
            exec_to_live_ms: None,
        };
        let err = finish_capture(
            Err(LiveError::CanaryRefused {
                reason: "canary_silent".to_owned(),
                receipt: Box::new(receipt),
                cleanup_error: None,
                api_session: None,
            }),
            &mut FailingCleanup,
        )
        .expect_err("refusal stays an error");
        assert_eq!(err.exit_code(), 4);
        match err {
            LiveError::CanaryRefused {
                reason,
                receipt,
                cleanup_error,
                api_session,
            } => {
                assert!(api_session.is_none());
                assert!(reason.contains("canary_silent"), "{reason}");
                assert!(reason.contains("cleanup also failed"), "{reason}");
                assert_eq!(receipt.failure_reason.as_deref(), Some("canary_silent"));
                assert_eq!(receipt.live_since_ns, None);
                let cleanup = cleanup_error.expect("cleanup error rides structurally");
                assert!(cleanup.contains("EBADF"), "{cleanup}");
            }
            other => panic!("refusal must survive cleanup failure, got {other:?}"),
        }
        // Non-refusal primaries keep the old behavior: cleanup failure
        // still wraps them into `Internal` at exit 1.
        let err = finish_capture(
            Err(LiveError::Unusable("no BTF".to_owned())),
            &mut FailingCleanup,
        )
        .expect_err("unusable stays an error");
        assert_eq!(err.exit_code(), 1);
        match err {
            LiveError::Internal(message) => {
                assert!(message.contains("no BTF"), "{message}");
                assert!(message.contains("cleanup also failed"), "{message}");
            }
            other => panic!("expected Internal wrap, got {other:?}"),
        }
    }

    #[test]
    fn missing_explicit_token_refuses_even_with_process_capabilities() {
        let path = std::path::Path::new("/nonexistent-kryprobe-explicit-token");
        let err = capture_token_authority(Some(path), true).expect_err("must not use caps");
        match err {
            LiveError::Unusable(reason) => {
                assert!(
                    reason.contains("/nonexistent-kryprobe-explicit-token"),
                    "{reason}"
                );
                assert!(!reason.contains("no BPF capability"), "{reason}");
            }
            other => panic!("expected explicit-token refusal, got {other:?}"),
        }
    }

    /// Minimal gate receipt for the signal-mapping table.
    fn signal_receipt(
        live_since_ns: Option<u64>,
        failure_reason: Option<String>,
    ) -> canary::CanaryReceipt {
        canary::CanaryReceipt {
            seen: 32,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 9,
            expected_points: 9,
            digest_link: true,
            gaps: AttachGaps::default(),
            live_since_ns,
            failure_reason,
            foreign_error_rows: 0,
            driven_agg_calls: 32,
            driven_who_calls: 32,
            ktot_gap: Some(0),
            own_tgid: 4242,
            progress: Vec::new(),
            exec_to_live_ms: Some(120),
        }
    }

    #[test]
    fn gate_signal_mapping_table() {
        // Live carries live_since; refusals and R4 carry the
        // terminal reason; a pre-decision stop stays silent.
        let live = canary::CanaryOutcome::Live {
            receipt: signal_receipt(Some(5_000), None),
            boundary: canary::BoundarySample {
                who: Vec::new(),
                totals_calls: 0,
                read_end_ns: 5_000,
                pre_stamp_ns: 4_000,
            },
        };
        assert_eq!(
            gate_signal_for(&live),
            Some(GateSignal::Live {
                live_since_ns: 5_000
            })
        );
        let live_no_stamp = canary::CanaryOutcome::Live {
            receipt: signal_receipt(None, None),
            boundary: canary::BoundarySample {
                who: Vec::new(),
                totals_calls: 0,
                read_end_ns: 5_000,
                pre_stamp_ns: 4_000,
            },
        };
        assert_eq!(gate_signal_for(&live_no_stamp), None);
        let refused = canary::CanaryOutcome::Refused {
            receipt: signal_receipt(
                None,
                Some("canary_undercount:seen=31,expected=32".to_owned()),
            ),
        };
        assert_eq!(
            gate_signal_for(&refused),
            Some(GateSignal::TerminalFailure {
                reason: "canary_undercount:seen=31,expected=32".to_owned(),
            })
        );
        let interrupted = canary::CanaryOutcome::Interrupted {
            receipt: signal_receipt(None, Some("canary_interrupted:seen=12".to_owned())),
        };
        assert_eq!(
            gate_signal_for(&interrupted),
            Some(GateSignal::TerminalFailure {
                reason: "canary_interrupted:seen=12".to_owned(),
            })
        );
        assert_eq!(gate_signal_for(&canary::CanaryOutcome::Stopped), None);
    }

    #[test]
    fn backend_error_map_is_environmental_vs_defect() {
        use kryprobe_core::error::{
            AmbiguityReason, BackendError, BudgetReason, DeniedReason, InputReason, InternalError,
            SafetyReason, UnstableReason, UnsupportedReason,
        };
        // World conditions stay `Unusable` (exit 4: retry/fix env),
        // naming stage + reason. Only a kryprobe defect is `Internal`
        // (exit 1). 1B-M2: budget exhaustion, target instability, and
        // corrupt input are environmental/usage — not defects — and
        // neither is a fired safety rule (`Unsafe`, a protection like
        // `Denied`) nor an unclear identity (`Ambiguous`, a data
        // condition).
        for err in [
            BackendError::Unsupported(UnsupportedReason::with_detail("r", "d")),
            BackendError::Denied(DeniedReason::with_detail("r", "d")),
            BackendError::Unstable(UnstableReason::with_detail("r", "d")),
            BackendError::Exhausted(BudgetReason::with_detail("r", "d")),
            BackendError::Unsafe(SafetyReason::with_detail("r", "d")),
            BackendError::Ambiguous(AmbiguityReason::with_detail("r", "d")),
            BackendError::CorruptInput(InputReason::with_detail("r", "d")),
        ] {
            match backend_err("kcrypto configure", err) {
                LiveError::Unusable(reason) => {
                    assert!(reason.contains("kcrypto configure"), "{reason}");
                }
                other => panic!("expected Unusable, got {other:?}"),
            }
        }
        assert!(
            matches!(
                backend_err(
                    "kcrypto plan",
                    BackendError::Internal(InternalError::with_detail("r", "d"))
                ),
                LiveError::Internal(_)
            ),
            "only Internal maps Internal"
        );
    }

    fn measurements() -> SessionMeasurements {
        SessionMeasurements {
            attached_points: 9,
            expected_points: 9,
            gaps: AttachGaps::default(),
            totals_present: true,
            ktot_gap: Some(0),
            agg_calls: Some(30),
            totals_calls: Some(30),
            queue_drops: 0,
            backlog_bytes: 0,
            busy: false,
            who_drops: 0,
            queued_omissions: 0,
            ring_drops: 0,
            overflow_identities: 0,
            ctx_overflow_identities: 0,
            drops: [0; 8],
            kernel_misses: None,
            // Pending close: the not_quiescent counters fire.
            snapshot_quiescent: false,
            observations_decoded: 12,
            interval: ValidityInterval {
                start_ns: 100,
                end_ns: Some(200),
            },
        }
    }

    #[test]
    fn coverage_quiescent_fence_removes_not_quiescent_counters() {
        // D4.3: a Quiescent receipt proves the snapshot quiescent,
        // so the reason counters named after the disproven claim
        // vanish — but delivery stays unproven, so both dimensions
        // stay Unknown on the delivery reason.
        let mut m = measurements();
        m.snapshot_quiescent = true;
        let coverage = session_coverage(&m);
        for (name, dim) in [
            ("aggregate_counts", &coverage.aggregate_counts),
            ("detailed_events", &coverage.detailed_events),
        ] {
            assert_eq!(dim.status, CoverageStatus::Unknown);
            assert!(
                !dim.counters
                    .iter()
                    .any(|c| c.name == "uncovered:aggregate_snapshot_not_quiescent"),
                "{name} keeps a disproven reason counter",
            );
        }
        // And the Pending twin keeps both counters.
        let coverage = session_coverage(&measurements());
        for (name, dim) in [
            ("aggregate_counts", &coverage.aggregate_counts),
            ("detailed_events", &coverage.detailed_events),
        ] {
            assert!(
                dim.counters
                    .iter()
                    .any(|c| c.name
                        == "uncovered:aggregate_snapshot_not_quiescent"
                        && c.value == 1),
                "{name} drops the Pending reason counter",
            );
        }
    }

    #[test]
    fn coverage_healthy_session_leaves_delivery_unknown() {
        // T02 (S04): a reconciled twin with a clean ring proves
        // internal health, not kernel delivery or completion — those
        // three dimensions stay `Unknown` with reason counters, so no
        // exact-count or absence claim can go clean.
        let coverage = session_coverage(&measurements());
        assert_eq!(coverage.overall(), CoverageStatus::Unknown);
        assert_eq!(
            coverage.weaker_dimensions(),
            vec!["aggregate_counts", "detailed_events", "completion"]
        );
        assert_eq!(coverage.aggregate_counts.interval.start_ns, 100);
        assert_eq!(coverage.aggregate_counts.interval.end_ns, Some(200));
        for (dim, reason) in [
            (
                &coverage.aggregate_counts,
                "uncovered:kernel_delivery_unmeasured",
            ),
            (
                &coverage.detailed_events,
                "uncovered:kernel_delivery_unmeasured",
            ),
            (&coverage.completion, "uncovered:completion_unobserved"),
        ] {
            assert!(
                dim.counters
                    .iter()
                    .any(|c| c.name == reason && c.value == 1),
                "reason counter {reason} present: {:?}",
                dim.counters
            );
        }
        // Internal reconciliation magnitudes are kept, not dropped.
        assert!(
            coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "ktot_gap" && c.value == 0),
            "ktot_gap kept: {:?}",
            coverage.aggregate_counts.counters
        );
    }

    #[test]
    fn fence_line_spells_both_outcomes() {
        // D4.3: quiescent carries its completion stamp; pending
        // says the snapshot stays non-atomic (never silent).
        assert_eq!(
            fence_line(FenceState::Quiescent { fence_ns: 7 }),
            "quiescent fence_ns=7"
        );
        assert_eq!(
            fence_line(FenceState::Pending),
            "pending (drain deadline exhausted; terminal sample non-atomic)"
        );
    }

    #[test]
    fn coverage_darkened_family_marks_attach_partial() {
        // D4.2: validated hooks the session could not attach
        // (layout-darkened families) force Partial attach with
        // the count kept — even when every attempted point
        // attached (9 == 9 here); zero darkened stays Complete
        // per the healthy test.
        let mut m = measurements();
        m.gaps.families_darkened = 2;
        let coverage = session_coverage(&m);
        let attach = &coverage.attachment;
        assert_eq!(attach.status, CoverageStatus::Partial);
        let darkened = attach
            .counters
            .iter()
            .find(|c| c.name == "uncovered:families_darkened")
            .expect("darkened counter kept");
        assert_eq!(darkened.value, 2);
    }

    #[test]
    fn coverage_missing_core_hooks_mark_attach_partial() {
        // RHEL 8 has no function to hook for ciphers. All hooks that it
        // has are attached, but a report without cipher rows must not
        // look as if there had been no such calls.
        let mut m = measurements();
        m.gaps.core_unavailable = 5;
        let attach = session_coverage(&m).attachment;
        assert_eq!(attach.status, CoverageStatus::Partial);
        let gap = |c: &&DimensionCounter| c.name == "uncovered:core_hooks_unavailable";
        assert_eq!(attach.counters.iter().find(gap).expect("counter").value, 5);
        let healthy = session_coverage(&measurements()).attachment;
        assert!(!healthy.counters.iter().any(|c| gap(&c)));
    }

    #[test]
    fn coverage_either_attribution_loss_marks_partial() {
        // Tier-2 C6: insert failures AND queued omissions each
        // weaken attribution to `Partial` with their magnitude
        // kept (either alone suffices; both zero stays
        // `CompleteForDeclaredBoundary` per the healthy test).
        for (who_drops, queued_omissions) in [(1, 0), (0, 3), (2, 4)] {
            let mut m = measurements();
            m.who_drops = who_drops;
            m.queued_omissions = queued_omissions;
            let coverage = session_coverage(&m);
            assert_eq!(
                coverage.attribution.status,
                CoverageStatus::Partial,
                "who {who_drops} qskip {queued_omissions}"
            );
            for (name, want) in [
                ("who_drops", who_drops),
                ("queued_omissions", queued_omissions),
            ] {
                assert!(
                    coverage
                        .attribution
                        .counters
                        .iter()
                        .any(|c| c.name == name && c.value == want),
                    "{name}=={want}: {:?}",
                    coverage.attribution.counters
                );
            }
        }
    }

    #[test]
    fn coverage_kernel_misses_zero_marks_delivery_measured() {
        // ADR-0013: a measured zero-miss terminal replaces the
        // `kernel_delivery_unmeasured` reason with an exact
        // `kernel_misses` counter (the dimension stays `Unknown` —
        // completion is still unobserved).
        let mut m = measurements();
        m.kernel_misses = Some(0);
        let coverage = session_coverage(&m);
        assert!(
            coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "kernel_misses" && c.value == 0),
            "kernel_misses kept: {:?}",
            coverage.aggregate_counts.counters
        );
        assert!(
            !coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "uncovered:kernel_delivery_unmeasured"),
            "unmeasured reason gone: {:?}",
            coverage.aggregate_counts.counters
        );
    }

    #[test]
    fn coverage_kernel_misses_nonzero_is_partial() {
        // Measured guard skips are measured loss: the dimension goes
        // `Partial` with the exact miss count attached.
        let mut m = measurements();
        m.kernel_misses = Some(7);
        let coverage = session_coverage(&m);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert!(
            coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "kernel_misses" && c.value == 7),
            "kernel_misses kept: {:?}",
            coverage.aggregate_counts.counters
        );
    }

    #[test]
    fn skipped_probes_are_named_by_their_function() {
        use kryprobe_privilege::kcrypto_backend::AggProgMissDelta;
        let delta = |section: &str, miss_delta| AggProgMissDelta {
            section: section.to_owned(),
            program_id: 1,
            miss_baseline: 5,
            miss_current: 5 + miss_delta,
            miss_delta,
            run_delta: None,
        };
        let misses = MissTerminal::Available(vec![
            delta("fexit/crypto_skcipher_encrypt", 40),
            delta("fexit/crypto_ahash_digest", 0),
        ]);
        let expected = counter("kernel_misses:crypto_skcipher_encrypt", 40);
        assert_eq!(missed_functions(&misses), [expected]);
    }

    #[test]
    fn coverage_measured_loss_flips_its_dimension() {
        // Measured loss still flips its own dimension to `Partial`;
        // overall stays `Unknown` (delivery/completion outrank loss).
        let mut m = measurements();
        m.drops[0] = 7;
        let coverage = session_coverage(&m);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(coverage.overall(), CoverageStatus::Unknown);
        assert_eq!(
            coverage.weaker_dimensions(),
            vec!["aggregate_counts", "detailed_events", "completion"]
        );

        let mut m = measurements();
        m.attached_points = 8;
        let coverage = session_coverage(&m);
        assert_eq!(coverage.attachment.status, CoverageStatus::Partial);
        assert_eq!(
            coverage.weaker_dimensions(),
            vec![
                "attachment",
                "aggregate_counts",
                "detailed_events",
                "completion"
            ]
        );

        let mut m = measurements();
        m.ring_drops = 2;
        m.overflow_identities = 1;
        let coverage = session_coverage(&m);
        assert_eq!(coverage.detailed_events.status, CoverageStatus::Partial);
        assert_eq!(
            coverage.weaker_dimensions(),
            vec!["aggregate_counts", "detailed_events", "completion"]
        );
    }

    #[test]
    fn sample_skew_alone_is_unknown_and_never_an_omission() {
        let mut m = measurements();
        m.agg_calls = Some(100);
        m.totals_calls = Some(125);
        m.ktot_gap = Some(25);
        let coverage = session_coverage(&m);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Unknown);
        assert!(coverage.aggregate_counts.omissions.is_empty());
        assert!(
            coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "snapshot_gap_unreconciled" && c.value == 25)
        );
        assert_eq!(
            ktot_gap_from_calls(&[125], Some(100)),
            None,
            "reverse sample cannot become a clean zero"
        );
    }

    #[test]
    fn calls_without_a_row_after_a_quiescent_close_are_measured_loss() {
        // The kernel side sends no event for an algorithm that finds the
        // table full, so only the totals show those calls.
        let status = |quiescent, queued_omissions| {
            let mut m = measurements();
            m.agg_calls = Some(1408);
            m.totals_calls = Some(4400);
            m.ktot_gap = Some(2992);
            m.snapshot_quiescent = quiescent;
            m.queued_omissions = queued_omissions;
            session_coverage(&m).aggregate_counts.status
        };
        assert_eq!(status(true, 0), CoverageStatus::Partial);
        assert_eq!(status(true, 2991), CoverageStatus::Partial);
        // Queued calls without a name have their own counter, and a write
        // still in flight can explain any difference.
        assert_eq!(status(true, 2992), CoverageStatus::Unknown);
        assert_eq!(status(false, 0), CoverageStatus::Unknown);
    }

    #[test]
    fn zero_loss_non_atomic_sample_remains_conservative_in_jsonl_and_policy() {
        let coverage = session_coverage(&measurements());
        let text = kryprobe_report::live_render::render_live_jsonl(&[], &coverage, false).unwrap();
        let (findings, replay) = kryprobe_report::validate_and_render_reader(
            std::io::Cursor::new(text.as_bytes()),
            include_bytes!("../../../schemas/event-v0.schema.json"),
        );
        assert!(findings.is_empty(), "{findings:?}");
        let replay = replay.unwrap();
        assert!(
            replay.contains("aggregate_counts") && replay.contains("unknown"),
            "{replay}"
        );
        assert!(!replay.contains("qualified"), "{replay}");
        assert!(!text.contains("missing_final_barrier"));
        assert!(
            !text.contains("aggregate_snapshot"),
            "no zero-integrity qualified snapshot shortcut"
        );
        let end: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert_eq!(end["kind"], "session_end");
        assert_eq!(end["payload"]["verdict"], "PARTIAL");
        let policy = kryprobe_policy::parse_policy("version: 1\nrules:\n  - id: no-kernel-md5\n    source: kernel-crypto\n    match:\n      stage: executed\n      algorithm: md5\n    decision: deny\n").unwrap();
        assert!(matches!(
            kryprobe_policy::evaluate(&policy, &[], &coverage),
            kryprobe_policy::PolicyVerdict::Inconclusive { .. }
        ));
    }

    #[test]
    fn post_configure_setup_error_retains_cleanup_statistics_without_sampling() {
        struct SetupSensor(bool);
        impl SessionSensor for SetupSensor {
            fn snapshot_tick(&mut self, _: u64, _: &AtomicBool) -> Result<SnapshotRows, LiveError> {
                panic!("no tick after setup failure")
            }
            fn kallsyms_text(&mut self) -> String {
                panic!("no projection after setup failure")
            }
            fn snapshot_who(&mut self) -> Result<(Vec<WhoSnapshot>, u64), LiveError> {
                panic!("no map reads after setup failure")
            }
            fn snapshot_qskip(&mut self) -> Result<u64, LiveError> {
                panic!("no map reads after setup failure")
            }
            fn finish(&mut self) -> Result<AggregateTerminalSample, LiveError> {
                panic!("no terminal sample after setup failure")
            }
            fn cleanup(
                &mut self,
            ) -> Result<Option<kryprobe_privilege::drain::DrainStats>, LiveError> {
                self.0 = true;
                Ok(Some(kryprobe_privilege::drain::DrainStats {
                    records: 7,
                    queue_drops: 3,
                    ..Default::default()
                }))
            }
        }
        let mut sensor = SetupSensor(false);
        let error = finish_capture(
            Err(LiveError::Internal("SIGINT installation failed".to_owned())),
            &mut sensor,
        )
        .unwrap_err();
        assert!(sensor.0);
        let detail = error.to_string();
        assert!(
            detail.contains("SIGINT installation failed") && detail.contains("queue_drops: 3"),
            "{detail}"
        );
    }

    #[test]
    fn coverage_unmeasured_gap_stays_uncovered_not_zero() {
        // Totals absent: no baseline, so no gap claim — `Unknown` with a
        // reason counter, never `Complete`, never a zero gap.
        let mut m = measurements();
        m.totals_present = false;
        m.ktot_gap = None;
        let coverage = session_coverage(&m);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Unknown);
        assert!(
            coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "uncovered:ktot_baseline_missing" && c.value == 1),
            "reason counter present: {:?}",
            coverage.aggregate_counts.counters
        );
        assert!(
            !coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "ktot_gap"),
            "no gap claim without a baseline: {:?}",
            coverage.aggregate_counts.counters
        );
        assert_eq!(coverage.overall(), CoverageStatus::Unknown);
        // Surprise shape (totals present, gap missing) fails closed too.
        let mut m = measurements();
        m.ktot_gap = None;
        assert_eq!(
            session_coverage(&m).aggregate_counts.status,
            CoverageStatus::Unknown
        );
    }

    fn lifecycle_ledger_clean() -> LifecycleLedger {
        use kryprobe_core::kcrypto::ReducerStats;
        use kryprobe_privilege::kcrypto_lifecycle::decode::DecodeStats;
        LifecycleLedger {
            completed: Vec::new(),
            edge_hits: [
                4, 4, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            adapter: kryprobe_privilege::kcrypto_lifecycle::async_adapter::AdapterStats::default(),
            decode: DecodeStats {
                admitted: 6,
                ..DecodeStats::default()
            },
            reducer: ReducerStats {
                admitted: 6,
                emitted: 6,
                ..ReducerStats::default()
            },
            kernel_loss: [0; 5],
            setkey_drops: [0; 2],
            agg_accepted: [
                4, 4, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            retained_dropped: 0,
            view_valid: true,
            loss_baseline: [0; 5],
            agg_baseline: [0; 22],
            prog_misses: Vec::new(),
            miss_current: Vec::new(),
            tfm_stats: kryprobe_privilege::kcrypto_lifecycle::tfm::TfmStats::default(),
            generations: Vec::new(),
            enrichment: EnrichmentStatus::Available {
                entries: 0,
                truncated: false,
            },
        }
    }

    fn close_clean() -> LifecycleCloseStats {
        LifecycleCloseStats {
            unknown_terminals: 0,
            omitted: 0,
            backlog_bytes: 0,
        }
    }

    #[test]
    fn from_ledger_carries_prog_miss_deltas() {
        // P6-N5 RED: per-program recursion-miss deltas vote in
        // count_loss — the envelope must carry them (reviewer loss
        // probe: delta 7 exported 0).
        let mut ledger = lifecycle_ledger_clean();
        ledger.prog_misses = vec![kryprobe_privilege::kcrypto_lifecycle::view::ProgMissDelta {
            section: "fsession/crypto_skcipher_encrypt".to_owned(),
            baseline: 0,
            current: 7,
        }];
        let totals = LifecycleTotals::from_ledger(&ledger, [0; 5], 0, 0, 0);
        assert_eq!(totals.loss_total(), 7, "prog-miss delta rides the export");
    }

    #[test]
    fn from_ledger_carries_every_tfm_loss_field() {
        // P6-N5 RED: every tfm loss field the coverage path counts
        // rides its own stage (reviewer probe: config_unlinked=3
        // exported 0; only 3 of 17 fields folded before).
        let mut ledger = lifecycle_ledger_clean();
        let tfm = &mut ledger.tfm_stats;
        tfm.submit_refused = 1;
        tfm.tainted_refused = 2;
        tfm.table_full = 3;
        tfm.live_full = 4;
        tfm.bad_records = 5;
        tfm.unlinked_ops = 6;
        tfm.unknown_returns = 7;
        tfm.stale_returns = 8;
        tfm.mismatched_returns = 9;
        tfm.unfinished = 10;
        tfm.ambiguous_releases = 11;
        tfm.forced_retires = 12;
        tfm.stale_releases = 13;
        tfm.colliding_releases = 14;
        tfm.config_unlinked = 15;
        tfm.unobserved_boundary = 16;
        tfm.tombstone_evictions = 17;
        let totals = LifecycleTotals::from_ledger(&ledger, [0; 5], 0, 0, 0);
        let stages = totals.loss_stages();
        for (stage, want) in [
            ("tfm.submit_refused", 1),
            ("tfm.tainted_refused", 2),
            ("tfm.table_full", 3),
            ("tfm.live_full", 4),
            ("tfm.bad_records", 5),
            ("tfm.unlinked_ops", 6),
            ("tfm.unknown_returns", 7),
            ("tfm.stale_returns", 8),
            ("tfm.mismatched_returns", 9),
            ("tfm.unfinished", 10),
            ("tfm.ambiguous_releases", 11),
            ("tfm.forced_retires", 12),
            ("tfm.stale_releases", 13),
            ("tfm.colliding_releases", 14),
            ("tfm.config_unlinked", 15),
            ("tfm.unobserved_boundary", 16),
            ("tfm.tombstone_evictions", 17),
        ] {
            assert!(
                stages.contains(&(stage, want)),
                "stage {stage}={want} rides: {stages:?}"
            );
        }
        assert_eq!(totals.loss_total(), 153, "every field sums");
    }

    #[test]
    fn from_ledger_carries_setkey_drops() {
        // P4 (I2): both LSETKLOSS slots ride their own stages beside
        // kernel_loss — counted kernel-side pressure must reach the
        // live render, never vanish between ledger and outcome.
        let mut ledger = lifecycle_ledger_clean();
        ledger.setkey_drops = [5, 7];
        let totals = LifecycleTotals::from_ledger(&ledger, [0; 5], 0, 0, 0);
        assert_eq!(totals.setkey_drops, [5, 7]);
        let stages = totals.loss_stages();
        assert!(
            stages.contains(&("setkey.presence_full", 5)),
            "presence stage rides: {stages:?}"
        );
        assert!(
            stages.contains(&("setkey.token_full", 7)),
            "token stage rides: {stages:?}"
        );
        assert_eq!(totals.loss_total(), 12, "both slots sum");
    }

    #[test]
    fn from_ledger_carries_unexplained_transport_residual() {
        // P6-N5 RED: accepted-but-unconsumed edges with an empty
        // close ring are unexplained loss (reviewer probe: residual
        // 9 exported 0).
        let mut ledger = lifecycle_ledger_clean();
        ledger.agg_accepted[0] = ledger.agg_accepted[0].saturating_add(9);
        let totals = LifecycleTotals::from_ledger(&ledger, [0; 5], 0, 0, 0);
        assert!(
            totals
                .loss_stages()
                .contains(&("transport.agg_residual_unexplained", 9)),
            "residual rides: {:?}",
            totals.loss_stages()
        );
    }

    #[test]
    fn from_ledger_backlog_never_exonerates_residual() {
        // P6r2-N1 (coordinator-authorized pin update): backlog bytes
        // can never exonerate edge counts (128 bytes cannot explain
        // 73 112-byte edges, and framing is unobservable from
        // userspace) — the residual rides UNEXPLAINED under ANY
        // backlog, and the backlog measurement rides alongside as
        // its own honestly-labeled stage (both count toward the
        // clean rule, keeping `loss_total() == 0` honest).
        let mut ledger = lifecycle_ledger_clean();
        ledger.agg_accepted[0] = ledger.agg_accepted[0].saturating_add(9);
        let totals = LifecycleTotals::from_ledger(&ledger, [0; 5], 0, 0, 128);
        assert_eq!(totals.transport_residual, 9, "residual never suppressed");
        assert_eq!(totals.close_backlog_bytes, 128, "backlog rides");
        assert!(
            totals
                .loss_stages()
                .contains(&("transport.agg_residual_unexplained", 9)),
            "residual exports under backlog: {:?}",
            totals.loss_stages()
        );
        assert!(
            totals
                .loss_stages()
                .contains(&("transport.close_backlog_bytes", 128)),
            "backlog exports honestly labeled: {:?}",
            totals.loss_stages()
        );
        assert_eq!(totals.loss_total(), 137, "both stages count");
    }

    #[test]
    fn from_ledger_backlog_zero_branch_carries_residual_only() {
        // P6r2-N1: the empty-ring branch — the residual rides alone
        // and no backlog stage appears (zero stages stay absent).
        let mut ledger = lifecycle_ledger_clean();
        ledger.agg_accepted[0] = ledger.agg_accepted[0].saturating_add(9);
        let totals = LifecycleTotals::from_ledger(&ledger, [0; 5], 0, 0, 0);
        assert_eq!(totals.transport_residual, 9);
        assert_eq!(totals.close_backlog_bytes, 0);
        assert!(
            !totals
                .loss_stages()
                .iter()
                .any(|(stage, _)| *stage == "transport.close_backlog_bytes"),
            "zero backlog stays absent: {:?}",
            totals.loss_stages()
        );
        assert_eq!(totals.loss_total(), 9, "residual only");
    }

    #[test]
    fn from_ledger_lone_backlog_voids_clean() {
        // P6r2-N1: backlog WITHOUT residual is still counted loss
        // evidence (unmeasured-at-close bytes) — a lone nonzero
        // backlog voids `loss_total() == 0`, matching the coverage
        // flip (either nonzero flips `Partial`).
        let ledger = lifecycle_ledger_clean();
        let totals = LifecycleTotals::from_ledger(&ledger, [0; 5], 0, 0, 128);
        assert_eq!(totals.transport_residual, 0);
        assert_eq!(totals.close_backlog_bytes, 128);
        assert_eq!(totals.loss_total(), 128, "lone backlog counts");
    }

    #[test]
    fn from_ledger_bad_records_positive_control() {
        // Pins the already-working path the reviewer used as the
        // positive control (bad_records=4 exports 4).
        let mut ledger = lifecycle_ledger_clean();
        ledger.decode.bad_records = 4;
        let totals = LifecycleTotals::from_ledger(&ledger, [0; 5], 0, 0, 0);
        assert_eq!(totals.loss_total(), 4);
        assert!(totals.loss_stages().contains(&("decode.bad_records", 4)));
    }

    #[test]
    fn lifecycle_coverage_clean_session_completes_completion() {
        // The structural twin difference: the lifecycle sensor pairs
        // submit with terminal truth per request, so a session whose
        // every emitted record grounded completes `completion` — while
        // delivery-sensitive dimensions stay `Unknown` (S04 twin).
        let coverage = lifecycle_coverage(
            &lifecycle_ledger_clean(),
            2,
            2,
            6,
            &close_clean(),
            ValidityInterval {
                start_ns: 100,
                end_ns: Some(200),
            },
        );
        assert_eq!(
            coverage.attachment.status,
            CoverageStatus::CompleteForDeclaredBoundary
        );
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Unknown);
        assert_eq!(coverage.detailed_events.status, CoverageStatus::Unknown);
        assert_eq!(
            coverage.completion.status,
            CoverageStatus::CompleteForDeclaredBoundary
        );
        // Lifecycle rows carry no context class: attribution can never
        // complete (the aggregate rationale does not transfer).
        assert_eq!(coverage.attribution.status, CoverageStatus::Unknown);
        // Zero correlation events across one backend: complete.
        assert_eq!(
            coverage.correlation.status,
            CoverageStatus::CompleteForDeclaredBoundary
        );
        assert_eq!(coverage.overall(), CoverageStatus::Unknown);
        assert_eq!(
            coverage.weaker_dimensions(),
            vec!["aggregate_counts", "detailed_events", "attribution"]
        );
        for dim in [&coverage.aggregate_counts, &coverage.detailed_events] {
            assert!(
                dim.counters
                    .iter()
                    .any(|c| c.name == "uncovered:kernel_delivery_unmeasured" && c.value == 1),
                "reason counter present: {:?}",
                dim.counters
            );
        }
        // Per-hook edge hits ride as counters (the VM gate's post-GO
        // evidence), plus grounded-terminal magnitudes.
        assert!(
            coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "edge_hits_hook0" && c.value == 4),
            "edge hits kept: {:?}",
            coverage.aggregate_counts.counters
        );
        assert!(
            coverage
                .completion
                .counters
                .iter()
                .any(|c| c.name == "terminals_grounded" && c.value == 6),
            "grounded terminals kept: {:?}",
            coverage.completion.counters
        );
    }

    #[test]
    fn p4r2_adapter_orphan_flips_count_correlation_and_commit() {
        // P4-N1: an observed-but-unjoinable callback is measured
        // loss — the count aggregate, the correlation join claim,
        // and (via commit_clean) the completion verdict all flip
        // Partial. Delivery-unmeasured is no longer the story.
        let mut ledger = lifecycle_ledger_clean();
        ledger.adapter.callback_orphans = 1;
        let interval = ValidityInterval {
            start_ns: 100,
            end_ns: Some(200),
        };
        let got = lifecycle_coverage(&ledger, 9, 9, 6, &close_clean(), interval);
        assert_eq!(got.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(got.correlation.status, CoverageStatus::Partial);
        assert_eq!(got.completion.status, CoverageStatus::Partial);
    }

    #[test]
    fn p4r2_every_adapter_counter_votes_count_loss() {
        // P4-N1: each of the five adapter counters alone voids the
        // loss-clean count (unknown→Partial), exactly like every
        // other decode/reducer/tfm loss input.
        use kryprobe_privilege::kcrypto_lifecycle::async_adapter::AdapterStats;
        let names = [
            "cover_refused",
            "callback_orphans",
            "ambiguous_keys",
            "tombstone_evictions",
            "stale_callbacks",
        ];
        let sets: [fn(&mut AdapterStats); 5] = [
            |a| a.cover_refused = 1,
            |a| a.callback_orphans = 1,
            |a| a.ambiguous_keys = 1,
            |a| a.tombstone_evictions = 1,
            |a| a.stale_callbacks = 1,
        ];
        for (i, set) in sets.into_iter().enumerate() {
            let mut ledger = lifecycle_ledger_clean();
            set(&mut ledger.adapter);
            let interval = ValidityInterval {
                start_ns: 100,
                end_ns: Some(200),
            };
            let got = lifecycle_coverage(&ledger, 9, 9, 6, &close_clean(), interval);
            assert_eq!(
                got.aggregate_counts.status,
                CoverageStatus::Partial,
                "{} must vote count loss",
                names[i]
            );
            assert_eq!(
                got.correlation.status,
                CoverageStatus::Partial,
                "{} must vote correlation events",
                names[i]
            );
        }
    }

    #[test]
    fn lifecycle_coverage_measured_loss_flips_its_dimension() {
        let interval = ValidityInterval {
            start_ns: 100,
            end_ns: Some(200),
        };
        // Kernel reserve failure: counts AND transport flip — and
        // completion holds provisional (M2: any miss voids the exact
        // counts the completion claim rests on).
        let mut ledger = lifecycle_ledger_clean();
        ledger.kernel_loss[0] = 2;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(coverage.detailed_events.status, CoverageStatus::Partial);
        assert_eq!(
            coverage.completion.status,
            CoverageStatus::Partial,
            "misses void exact completion claims"
        );
        // Refused decode evidence corrupts counts only.
        let mut ledger = lifecycle_ledger_clean();
        ledger.decode.submit_refused = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(coverage.detailed_events.status, CoverageStatus::Unknown);
        // A per-program recursion-miss delta corrupts counts AND voids
        // completion (H2: wholly skipped runs leave no edge and no
        // LLOSS — the miss counter is the only witness).
        let mut ledger = lifecycle_ledger_clean();
        ledger.prog_misses = vec![kryprobe_privilege::kcrypto_lifecycle::view::ProgMissDelta {
            section: "fsession/a".to_owned(),
            baseline: 0,
            current: 1,
        }];
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(
            coverage.completion.status,
            CoverageStatus::Partial,
            "miss deltas void exact completion claims"
        );
        // Truthless-drained records flip completion only.
        let mut ledger = lifecycle_ledger_clean();
        ledger.reducer.unfinished = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.completion.status, CoverageStatus::Partial);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Unknown);
        // Attach shortfall flips attachment only.
        let coverage =
            lifecycle_coverage(&lifecycle_ledger_clean(), 1, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.attachment.status, CoverageStatus::Partial);
        // Duplicates repeat known state: no information lost, no flip.
        let mut ledger = lifecycle_ledger_clean();
        ledger.reducer.duplicate = 9;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Unknown);
        assert_eq!(
            coverage.completion.status,
            CoverageStatus::CompleteForDeclaredBoundary
        );
        // Ambiguous-Unknown terminals (emitted, never unfinished) flip
        // completion: grounded means observed terminal truth.
        let close = LifecycleCloseStats {
            unknown_terminals: 1,
            ..close_clean()
        };
        let coverage = lifecycle_coverage(&lifecycle_ledger_clean(), 2, 2, 6, &close, interval);
        assert_eq!(coverage.completion.status, CoverageStatus::Partial);
        // Truncation flips completion only.
        let close = LifecycleCloseStats {
            omitted: 7,
            ..close_clean()
        };
        let coverage = lifecycle_coverage(&lifecycle_ledger_clean(), 2, 2, 6, &close, interval);
        assert_eq!(coverage.completion.status, CoverageStatus::Partial);
        assert_eq!(coverage.detailed_events.status, CoverageStatus::Unknown);
        // Close-time ring backlog flips transport only.
        let close = LifecycleCloseStats {
            backlog_bytes: 128,
            ..close_clean()
        };
        let coverage = lifecycle_coverage(&lifecycle_ledger_clean(), 2, 2, 6, &close, interval);
        assert_eq!(coverage.detailed_events.status, CoverageStatus::Partial);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Unknown);
        // Correlation gaps (resubmit transport loss) flip correlation
        // — and completion holds provisional (M2: count loss voids
        // exact completion claims).
        let mut ledger = lifecycle_ledger_clean();
        ledger.decode.gaps_synthesized = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
        assert_eq!(
            coverage.completion.status,
            CoverageStatus::Partial,
            "misses void exact completion claims"
        );
        // Unexplained aggregate residual (accepted minus consumed,
        // reserve, and noslot, with an empty close ring) flips
        // transport: the accounting equation broke.
        let mut ledger = lifecycle_ledger_clean();
        ledger.agg_accepted = [
            5, 4, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.detailed_events.status, CoverageStatus::Partial);
    }

    #[test]
    fn t0705_transform_loss_flips_counts_and_correlation() {
        // T07-05/R3: transform-lifetime loss reaches the public
        // report — D4 exhaustion flips counts to Partial (never a
        // clean verdict over missing identities), uncertain
        // identity flips correlation, and truth-only transform
        // traffic flips nothing. (T07-R2-08: every refusal flips
        // BOTH counts and correlation — a refused identity breaks
        // the join claim, never just the count.)
        let interval = ValidityInterval {
            start_ns: 100,
            end_ns: Some(200),
        };
        // D4 live-table exhaustion: one refused identity.
        let mut ledger = lifecycle_ledger_clean();
        ledger.tfm_stats.live_full = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
        // D4 pending-table exhaustion: same, both dimensions.
        let mut ledger = lifecycle_ledger_clean();
        ledger.tfm_stats.table_full = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
        // Every other refusal/unjoinable class flips both too.
        let mut ledger = lifecycle_ledger_clean();
        ledger.tfm_stats.tainted_refused = 1;
        ledger.tfm_stats.bad_records = 1;
        ledger.tfm_stats.unlinked_ops = 1;
        ledger.decode.bad_records = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
        assert!(
            coverage
                .correlation
                .counters
                .iter()
                .any(|c| c.name == "correlation_events" && c.value == 4),
            "all four refusals counted: {:?}",
            coverage.correlation.counters
        );
        // Uncertain identity: an ambiguous release corrupts the
        // generations the report counts AND the correlation claim.
        let mut ledger = lifecycle_ledger_clean();
        ledger.tfm_stats.ambiguous_releases = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
        // Dangling-at-close: unmatched entry, correlation flips.
        let mut ledger = lifecycle_ledger_clean();
        ledger.tfm_stats.unfinished = 2;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
        // Truth-only transform traffic (proved retires, joined
        // configs incl. errno verdicts, classified failures) flips
        // nothing: a busy-but-clean session reports clean.
        let mut ledger = lifecycle_ledger_clean();
        ledger.tfm_stats.admitted = 50;
        ledger.tfm_stats.completed = 50;
        ledger.tfm_stats.releases = 10;
        ledger.tfm_stats.retired = 10;
        ledger.tfm_stats.configs_joined = 20;
        ledger.tfm_stats.configs_failed = 2;
        ledger.tfm_stats.failed_allocs = 1;
        ledger.tfm_stats.noop_releases = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Unknown);
        assert_eq!(
            coverage.correlation.status,
            CoverageStatus::CompleteForDeclaredBoundary
        );
    }

    #[test]
    fn t07r205_unbound_destroys_are_inventory_not_loss() {
        // T07-R2-05 mixed traffic: routine digest/shash releases
        // (unbound destroys) during an otherwise clean capture
        // flip NOTHING — counts stay Unknown, correlation stays
        // Complete — while the magnitude stays visible on the
        // inventory counter. A missed identity that is USED still
        // flips both dimensions via its unobserved admission.
        let interval = ValidityInterval {
            start_ns: 100,
            end_ns: Some(200),
        };
        let mut ledger = lifecycle_ledger_clean();
        ledger.tfm_stats.unknown_releases = 7;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Unknown);
        assert_eq!(
            coverage.correlation.status,
            CoverageStatus::CompleteForDeclaredBoundary
        );
        assert!(
            coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "unbound_destroy_inventory" && c.value == 7),
            "inventory magnitude visible: {:?}",
            coverage.aggregate_counts.counters
        );
        assert!(
            coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "count_loss" && c.value == 0),
            "no loss vote: {:?}",
            coverage.aggregate_counts.counters
        );
        // Preserved loss: the same session where the missed
        // identity was USED (op admission) flips both.
        let mut ledger = lifecycle_ledger_clean();
        ledger.tfm_stats.unknown_releases = 7;
        ledger.tfm_stats.unobserved_boundary = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
    }

    #[test]
    fn t07r302_colliding_destroys_vote_loss() {
        // T07-R3-02 public coverage: an unbound destroy at a base
        // WITH a live occupant is indeterminate identity evidence
        // (never digest inventory) — it votes loss on both
        // dimensions, exactly like the other uncertain-identity
        // release classes.
        let interval = ValidityInterval {
            start_ns: 100,
            end_ns: Some(200),
        };
        let mut ledger = lifecycle_ledger_clean();
        ledger.tfm_stats.colliding_releases = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
        assert!(
            coverage
                .aggregate_counts
                .counters
                .iter()
                .any(|c| c.name == "count_loss" && c.value == 1),
            "colliding votes loss: {:?}",
            coverage.aggregate_counts.counters
        );
        assert!(
            coverage
                .correlation
                .counters
                .iter()
                .any(|c| c.name == "correlation_events" && c.value == 1),
            "colliding is a correlation event: {:?}",
            coverage.correlation.counters
        );
    }

    #[test]
    fn w8_completion_holds_provisional_without_identity() {
        // M2 provisional-hold: a void sensor identity voids the
        // completion claim (unattributed evidence never grounds a
        // Complete), attested by the `identity_verified` counter; a
        // verified session commits.
        let interval = ValidityInterval {
            start_ns: 100,
            end_ns: Some(200),
        };
        let mut ledger = lifecycle_ledger_clean();
        ledger.view_valid = false;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.completion.status, CoverageStatus::Partial);
        assert!(
            coverage
                .completion
                .counters
                .iter()
                .any(|c| c.name == "identity_verified" && c.value == 0),
            "void verdict attested: {:?}",
            coverage.completion.counters
        );
        let coverage =
            lifecycle_coverage(&lifecycle_ledger_clean(), 2, 2, 6, &close_clean(), interval);
        assert_eq!(
            coverage.completion.status,
            CoverageStatus::CompleteForDeclaredBoundary
        );
        assert!(
            coverage
                .completion
                .counters
                .iter()
                .any(|c| c.name == "identity_verified" && c.value == 1),
            "verified verdict attested: {:?}",
            coverage.completion.counters
        );
    }

    #[test]
    fn lifecycle_coverage_unjoined_returns_flip_correlation() {
        // Round-3 minor: a lone tainted return (`unknown_invoc_returns`)
        // or refused submit (`submit_refused`) is a failed join, so
        // correlation must read `Partial` — never Complete.
        let interval = ValidityInterval {
            start_ns: 100,
            end_ns: Some(200),
        };
        let mut ledger = lifecycle_ledger_clean();
        ledger.decode.unknown_invoc_returns = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
        assert!(
            coverage
                .correlation
                .counters
                .iter()
                .any(|c| c.name == "correlation_events" && c.value == 1),
            "unjoined return counted: {:?}",
            coverage.correlation.counters
        );
        let mut ledger = lifecycle_ledger_clean();
        ledger.decode.submit_refused = 1;
        let coverage = lifecycle_coverage(&ledger, 2, 2, 6, &close_clean(), interval);
        assert_eq!(coverage.correlation.status, CoverageStatus::Partial);
    }

    #[test]
    fn upsert_latest_overwrites_in_place_at_first_seen_position() {
        // H2: repeats overwrite (latest counters win) without moving
        // the first-seen slot; new keys append in tick order.
        let issuer = IdIssuer::default();
        let table = SymTable::parse("");
        let who = WhoSnapshot {
            key: Default::default(),
            val: Default::default(),
            stack_ips: Vec::new(),
            first_errno: None,
            params: None,
        };
        let obs = || observation_for_who(&who, issuer.issue().expect("id"), &table);
        let (a1, b1, a2) = (obs(), obs(), obs());
        let mut index = HashMap::new();
        let mut out = Vec::new();
        upsert_latest(&mut index, &mut out, ObsKey::Agg(7), a1);
        upsert_latest(&mut index, &mut out, ObsKey::Totals, b1.clone());
        upsert_latest(&mut index, &mut out, ObsKey::Agg(7), a2.clone());
        assert_eq!(out.len(), 2, "repeat reuses its slot");
        assert_eq!(out[0], a2, "latest wins at the first-seen position");
        assert_eq!(out[1], b1, "unrelated key untouched");
    }

    #[test]
    fn gap_recompute_conserves_and_detects_pressure() {
        // Gap math over the tick loop's parsed call counts (H3: the
        // closing snapshot's rows are never re-parsed for the gap).
        assert_eq!(ktot_gap_from_calls(&[10, 20], Some(30)), Some(0));
        assert_eq!(ktot_gap_from_calls(&[10, 20], Some(40)), Some(10));
        assert_eq!(ktot_gap_from_calls(&[10], None), None);
        // Saturation, never wrap.
        assert_eq!(ktot_gap_from_calls(&[u64::MAX, 1], Some(5)), None);
        assert_eq!(ktot_gap_from_calls(&[], Some(7)), Some(7));
    }

    #[test]
    fn coverage_predrop_counters_ride_aggregate_counts() {
        // Fix wave (G-C1): all 8 KDROPS sites surface as counters on
        // aggregate_counts (always present — a missing counter would be
        // silent), in KDROP_SITES order.
        let mut m = measurements();
        m.drops = [1, 0, 0, 7, 0, 3, 0, 0];
        let counters = session_coverage(&m).aggregate_counts.counters;
        let site_counters: Vec<(&str, u64)> = counters
            .iter()
            .filter(|c| c.name.starts_with("predrop_"))
            .map(|c| (c.name.as_str(), c.value))
            .collect();
        assert_eq!(
            site_counters,
            vec![
                ("predrop_cfg_fail", 1),
                ("predrop_fret_fail", 0),
                ("predrop_arg_null", 0),
                ("predrop_chase_fail", 7),
                ("predrop_name_fail", 0),
                ("predrop_destroy_skip", 3),
                ("predrop_spare_6", 0),
                ("predrop_spare_7", 0),
            ]
        );
    }

    #[test]
    fn coverage_unexpected_predrop_flips_aggregate_counts() {
        // Any unexpected pre-KTOT site (0–4) is measured loss → Partial.
        let mut m = measurements();
        m.drops[3] = 7;
        let coverage = session_coverage(&m);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Partial);
        assert_eq!(
            coverage.weaker_dimensions(),
            vec!["aggregate_counts", "detailed_events", "completion"]
        );
        // Destroy-only skips never flip to Partial (C7-expected,
        // separately keyed) — but the dimension still cannot go
        // `Complete`: delivery is unmeasured (S04).
        let mut m = measurements();
        m.drops[KDROP_DESTROY] = 50;
        let coverage = session_coverage(&m);
        assert_eq!(coverage.aggregate_counts.status, CoverageStatus::Unknown);
        assert_eq!(
            coverage.weaker_dimensions(),
            vec!["aggregate_counts", "detailed_events", "completion"]
        );
    }

    #[test]
    fn stdin_watcher_stops_on_eof_only() {
        use std::io::Cursor;
        let eof_stop = Arc::new(AtomicBool::new(false));
        let handle =
            spawn_stdin_watcher(Cursor::new(Vec::new()), Arc::clone(&eof_stop)).expect("spawns");
        handle.join().expect("watcher joins");
        assert!(eof_stop.load(Ordering::Relaxed), "EOF stops");
        // Input bytes do not stop; EOF after input does.
        let input_stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_stdin_watcher(Cursor::new(b"hello".to_vec()), Arc::clone(&input_stop))
            .expect("spawns");
        handle.join().expect("watcher joins");
        assert!(input_stop.load(Ordering::Relaxed), "EOF-after-input stops");
    }

    /// In a terminal that somebody made non-blocking, a read without input
    /// fails. That is not the end of standard input.
    #[test]
    fn stdin_watcher_goes_on_when_nothing_was_typed() {
        struct Quiet {
            asked: u32,
            quiet_reads_done: std::sync::mpsc::Sender<()>,
            end: std::sync::mpsc::Receiver<()>,
        }
        impl std::io::Read for Quiet {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                self.asked += 1;
                match self.asked {
                    1 => Err(std::io::ErrorKind::WouldBlock.into()),
                    2 => Err(std::io::ErrorKind::Interrupted.into()),
                    _ => {
                        let _ = self.quiet_reads_done.send(());
                        let _ = self.end.recv();
                        Ok(0)
                    }
                }
            }
        }
        let (quiet_reads_done, seen) = std::sync::mpsc::channel();
        let (finish, end) = std::sync::mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let reader = Quiet {
            asked: 0,
            quiet_reads_done,
            end,
        };
        let handle = spawn_stdin_watcher(reader, Arc::clone(&stop)).expect("spawns");
        seen.recv_timeout(Duration::from_secs(10))
            .expect("the watcher reads again");
        assert!(!stop.load(Ordering::Relaxed), "nothing typed is no stop");
        finish.send(()).expect("reader waits");
        handle.join().expect("watcher joins");
        assert!(stop.load(Ordering::Relaxed), "the end is a stop");
    }

    fn clean_reconcile() -> TerminalReconcile {
        TerminalReconcile {
            gap: Some(0),
            counted_agg_calls: 100,
            counted_who_calls: 100,
            queue_drops: 0,
            backlog_bytes: 0,
            busy: false,
            fence_pending: false,
            ring_drops: 0,
            who_drops: 0,
            queued_omissions: 0,
            overflow_identities: 0,
            ctx_overflow_identities: 0,
            kernel_misses: Some(0),
            drops: [0, 0, 0, 0, 0, 9, 0, 0],
        }
    }

    /// A hook that gave up on a call left no trace in the maps; the
    /// expected destroy skips in the clean fixture are no loss.
    #[test]
    fn uncounted_calls_fail_an_otherwise_clean_terminal() {
        let reconcile = TerminalReconcile {
            drops: [0, 0, 1, 4, 0, 9, 0, 0],
            ..clean_reconcile()
        };
        assert_eq!(
            reconcile.failed_reasons().as_deref(),
            Some("terminal_drops:arg_null=1,chase_fail=4")
        );
    }

    /// Everything wrong at once still gives a reason a session accepts.
    #[test]
    fn the_worst_terminal_reason_fits_a_session() {
        let worst = TerminalReconcile {
            gap: Some(u64::MAX),
            counted_agg_calls: u64::MAX,
            counted_who_calls: 0,
            queue_drops: u64::MAX,
            backlog_bytes: u64::MAX,
            busy: true,
            fence_pending: true,
            ring_drops: u64::MAX,
            who_drops: u64::MAX,
            queued_omissions: u64::MAX,
            overflow_identities: u64::MAX,
            ctx_overflow_identities: u64::MAX,
            kernel_misses: Some(u64::MAX),
            drops: [u64::MAX; 8],
        };
        let reason = worst.failed_reasons().expect("failed");
        assert!(reason.len() <= STOP_REASON_MAX, "{}", reason.len());
        assert!(reason.starts_with("terminal_gap:") && reason.ends_with(";more"));
    }

    /// Skipped program runs leave no trace in the maps, so a session
    /// whose maps reconcile must still fail on them — and on a counter
    /// nobody could read.
    #[test]
    fn kernel_misses_fail_an_otherwise_clean_terminal() {
        assert_eq!(clean_reconcile().failed_reasons(), None);
        for (misses, want) in [
            (Some(7), "terminal_misses:kernel=7"),
            (None, "terminal_misses:unmeasured"),
        ] {
            let reconcile = TerminalReconcile {
                kernel_misses: misses,
                ..clean_reconcile()
            };
            assert_eq!(reconcile.failed_reasons().as_deref(), Some(want));
        }
    }

    /// A process that changed cgroup or uid between two calls keeps its
    /// count but not the identity of its first call.
    #[test]
    fn session_rows_never_credit_one_identity_with_anothers_calls() {
        let stashed = StashedTerminal {
            natives: vec![ParsedNative {
                kh: 7,
                native: NativeIdentity::new(1, 3, 0, 0, "cbc(aes)", Some("aesni")),
                kind: kryprobe_core::workload::ExecutionKind::Proc,
            }],
            who: vec![StashedWhoRow {
                kh: 7,
                tgid: 1200,
                calls: 100,
                uid: 1000,
                cgroup: 42,
            }],
            started_ns: 1,
            end_ns: 9,
            fence_quiescent: true,
        };
        let row = |seen: &[(u64, u32, u64, u64)]| {
            let seen = seen
                .iter()
                .map(|&(cgroup, uid, start_ns, calls)| SeenContext {
                    cgroup,
                    uid,
                    start_ns,
                    calls,
                })
                .collect();
            let contexts = SessionContexts::from([((7, 1200), seen)]);
            let rows = api_session_terminal_rows(&stashed, &contexts);
            (
                rows[0].cgroup_id,
                rows[0].uid,
                rows[0].start_ns,
                rows[0].calls,
            )
        };
        assert_eq!(row(&[(42, 1000, 555, 100)]), (42, 1000, 555, 100));
        assert_eq!(
            row(&[(42, 1000, 555, 60), (42, 1000, 777, 40)]),
            (42, 1000, 0, 100),
            "two lifetimes, one identity"
        );
        assert_eq!(
            row(&[(42, 1000, 555, 100), (43, 0, 555, 0)]),
            (42, 1000, 555, 100),
            "a context without calls"
        );
        let unavailable = (0, UID_UNAVAILABLE, 0, 100);
        for (what, seen) in [
            ("no context", &[][..]),
            ("moved cgroup", &[(42, 1000, 555, 10), (43, 1000, 555, 90)]),
            ("changed uid", &[(42, 1000, 555, 10), (42, 0, 555, 90)]),
            ("the move found the map full", &[(42, 1000, 555, 10)]),
            ("more calls than counted", &[(42, 1000, 555, 101)]),
        ] {
            assert_eq!(row(seen), unavailable, "{what}");
        }
    }

    /// Tier-2 P2W finding 2 (narrowed by M10): the post-finish
    /// join fails the ATTRIBUTION (not the session) on a decided
    /// gated session whose `KCTX` walk refused FENCE-SHAPED
    /// (pending or unfenced — both tokens); a NON-fence walk
    /// error (a structural map-read failure) on a decided session
    /// keeps the pre-fix1 `Unusable` (exit 4) path, as do
    /// ungated/stopped walks; missing terminal and inconsistent
    /// join stay `Internal` (exit 1).
    #[test]
    fn workload_join_fails_attribution_not_session_when_decided() {
        use crate::workload::ParsedNative;
        use kryprobe_abi::kcrypto_ctx::{KCtxKey, VCtx};
        use kryprobe_core::error::{BackendError, InternalError};
        use kryprobe_core::workload::ExecutionKind;
        fn terminal() -> TerminalWorkload {
            TerminalWorkload {
                natives: vec![ParsedNative {
                    kh: 7,
                    native: NativeIdentity::new(1, 2, 0, 0, "cbc(aes)", Some("aesni")),
                    kind: ExecutionKind::Proc,
                }],
                system_total: 5,
                system_saturated: false,
                interval_start_ns: 100,
                interval_end_ns: 900,
            }
        }
        fn walk(kh: u64) -> (Vec<CtxSnapshot>, u64) {
            (
                vec![CtxSnapshot {
                    key: KCtxKey {
                        kh,
                        cgroup: 42,
                        tgid: 100,
                        uid: 1000,
                        start_ns: 555,
                    },
                    val: VCtx {
                        calls: 5,
                        ..VCtx::default()
                    },
                }],
                0,
            )
        }
        // The production fence tokens (pending + unfenced) and
        // one structural map-read failure (the `kcrypto_ctx_rows`
        // reason `session_ctx_rows` wraps loud walk failures in).
        fn fence_pending() -> BackendError {
            BackendError::Internal(InternalError::with_detail(
                "kcrypto_ctx_pending_fence",
                "fence close pending: terminal ctx unproven",
            ))
        }
        fn unfenced() -> BackendError {
            BackendError::Internal(InternalError::with_detail(
                "kcrypto_ctx_unfenced",
                "terminal ctx read before fence close",
            ))
        }
        fn map_read() -> BackendError {
            BackendError::Internal(InternalError::with_detail(
                "kcrypto_ctx_rows",
                "snapshot/ctx-val: lookup failed",
            ))
        }
        // Decided gated session + fence-shaped refused walk:
        // attribution unavailability (the session survives) —
        // both fence tokens.
        for fence in [fence_pending(), unfenced()] {
            let refused = join_workload_capture(Some(&terminal()), Err(fence.clone()), true)
                .expect("attribution failure is not a session error");
            assert_eq!(
                refused,
                WorkloadJoinOutcome::AttributionUnavailable(format!("workload ctx rows: {fence}"))
            );
        }
        // M10: a NON-fence walk error on a decided session keeps
        // the pre-fix1 path — `Unusable` (exit 4), with the same
        // detail shape as before (never the attribution arm, so no
        // attribution diagnostic downstream).
        let err = join_workload_capture(Some(&terminal()), Err(map_read()), true)
            .expect_err("structural walk failure fails the session");
        assert_eq!(err.exit_code(), 4);
        assert!(
            matches!(&err, LiveError::Unusable(detail) if detail.starts_with("workload ctx rows: ")),
            "pre-fix1 unusable shape: {err:?}"
        );
        // Anything else refused: unusable capture (exit 4).
        for (walk, retain) in [
            (fence_pending(), false),
            (unfenced(), false),
            (map_read(), false),
        ] {
            let err = join_workload_capture(Some(&terminal()), Err(walk), retain)
                .expect_err("undecided refusal fails the session");
            assert_eq!(err.exit_code(), 4);
            assert!(matches!(err, LiveError::Unusable(_)));
        }
        // Structural failures stay `Internal` either way.
        let err = join_workload_capture(None, Ok(walk(7)), true)
            .expect_err("missing terminal fails the session");
        assert_eq!(err.exit_code(), 1);
        let err = join_workload_capture(Some(&terminal()), Ok(walk(8)), true)
            .expect_err("inconsistent join fails the session");
        assert_eq!(err.exit_code(), 1);
        // Positive control: a consistent walk joins.
        let joined = join_workload_capture(Some(&terminal()), Ok(walk(7)), true)
            .expect("consistent walk joins");
        match joined {
            WorkloadJoinOutcome::Joined { capture, ctx_rows } => {
                assert_eq!(capture.rows.len(), 1);
                assert_eq!(capture.rows[0].calls, 5);
                assert_eq!(capture.system_total, 5);
                assert_eq!(ctx_rows.len(), 1);
            }
            WorkloadJoinOutcome::AttributionUnavailable(detail) => {
                panic!("a good walk joins, got attribution failure: {detail}")
            }
        }
    }

    /// P2B terminal reconcile: a clean quiescent terminal passes
    /// (`None`); any loss or unproven evidence fails the session
    /// closed with the residual named.
    #[test]
    fn terminal_reconcile_fails_closed_on_any_loss() {
        assert_eq!(clean_reconcile().failed_reasons(), None);
        let mut gap = clean_reconcile();
        gap.gap = Some(3);
        assert_eq!(gap.failed_reasons().as_deref(), Some("terminal_gap:gap=3"));
        let mut skew = clean_reconcile();
        skew.gap = None;
        assert_eq!(
            skew.failed_reasons().as_deref(),
            Some("terminal_gap:unproven")
        );
        let mut mismatch = clean_reconcile();
        mismatch.counted_who_calls = 99;
        assert_eq!(
            mismatch.failed_reasons().as_deref(),
            Some("terminal_reconcile:agg=100,who=99")
        );
        let mut drain = clean_reconcile();
        drain.queue_drops = 2;
        drain.backlog_bytes = 512;
        drain.busy = true;
        assert_eq!(
            drain.failed_reasons().as_deref(),
            Some("terminal_drain:queue_drops=2,backlog_bytes=512,busy=true")
        );
        let mut pending = clean_reconcile();
        pending.fence_pending = true;
        assert_eq!(
            pending.failed_reasons().as_deref(),
            Some("terminal_fence_pending")
        );
        let mut loss = clean_reconcile();
        loss.who_drops = 1;
        loss.queued_omissions = 4;
        let reasons = loss.failed_reasons().expect("loss fails");
        assert!(reasons.contains("terminal_loss:"), "{reasons}");
        assert!(reasons.contains("who_drops=1"), "{reasons}");
        assert!(reasons.contains("qskip=4"), "{reasons}");
    }
}

#[cfg(test)]
mod context_capacity_tests {
    use super::*;
    use kryprobe_core::workload::MAX_V2_CONTEXT_ROWS;

    #[test]
    fn workload_captures_never_outgrow_the_report() {
        for cpus in [Some(1), Some(12), Some(4096), None] {
            let size = context_capacity(true, cpus);
            assert!(size.ctx as usize <= MAX_V2_CONTEXT_ROWS, "{cpus:?}");
        }
    }

    #[test]
    fn other_captures_get_the_larger_tables() {
        assert_eq!(context_capacity(false, Some(4)).ctx, 16_384);
        assert_eq!(context_capacity(false, None), ContextCapacity::OBJECT);
    }
}
