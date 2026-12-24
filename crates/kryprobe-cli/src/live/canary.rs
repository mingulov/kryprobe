// SPDX-License-Identifier: GPL-3.0-or-later
//! Counted native ahash readiness gate (digest, or qualified final).
//!
//! Production pin of the M7 spike contract
//! (`evidence/kcrypto-v050-p2spike/truth-table.md` — no re-derivation): after
//! the required hooks attach, the gate issues exactly 32 local SHA-256
//! single-shot digests through the api-returns ahash route, then withholds
//! `live_since` until ingestion observes exactly 32 rows with
//! `family=ahash`, one exclusive credited `op=digest|final`, `algorithm=sha256`, with no overcount or
//! unexplained loss. (`ktot_gap` + the §5(e) reconcile stay evidence-only:
//! non-atomic walks tear under any concurrent writer, so they gate nothing
//! mid-session — see the full judge for the leg-backed rationale — and at
//! terminal they ride the coverage counters with no P2A verdict/status
//! consumer; P2B reconcile must consume the gap.) Progress states run
//! `resolving → loading → attaching → canary → live`, each with a duration;
//! the total execution-to-live interval is recorded on the receipt.
//!
//! Layering (spike B2): the ARCH [`SessionState`](kryprobe_core::session::SessionState)
//! machine is untouched — readiness is a layered [`ReadinessProgress`], never
//! a rename. The gate reuses the live attach sequence plus the
//! [`SessionSensor`] tick/who reads and the checked
//! close path; no BPF changes, no new frameworks.
//!
//! Receipt SHAPE for P2B+P2C (schema moves are theirs — this module defines
//! the struct + `live_since` semantics only, no v4/window edits, no
//! session/v1 writer):
//!
//! ```text
//! CanaryReceipt {
//!   seen: u64,                    // canary_seen (own-tgid Σwho.calls)
//!   expected: u64,                // canary_expected = 32
//!   family: "ahash", op: "digest" | "final", alg: "sha256",
//!   attached_points, expected_points, digest_link,  // attach coverage
//!   gaps: AttachGaps,             // what this kernel lacks (I3a:
//!                                 // attached/expected/gaps are the
//!                                 // COMPLETE session-assembly inputs —
//!                                 // P2B recomputes attach_coverage
//!                                 // verbatim, incl. on refusals)
//!   live_since_ns: Option<u64>,   // Some ⟺ live; None ⟺ refusal
//!   failure_reason: Option<String>, // None ⟺ live; R-vocabulary ⟺ refusal
//!   foreign_error_rows: u64,      // F2 evidence, always present
//!   driven_agg_calls: u64,        // F10 window evidence
//!   driven_who_calls: u64,        // F10 window evidence
//!   ktot_gap: Option<u64>,        // F10 window evidence (None on skew)
//!   own_tgid: u32,                // verdict scope (P2D provenance)
//!   progress: Vec<ProgressSpan>,  // per-state entered_ms + duration_ms
//!   exec_to_live_ms: Option<u64>, // total execution-to-live (live only)
//! }
//! BoundarySample {               // P2B split input (live only)
//!   who: Vec<BoundaryWho>,        // as-of-live_since (kh, tgid, calls)
//!   totals_calls: u64,            // as-of-live_since KTOT
//!   read_end_ns: u64,             // end of the boundary read
//!   pre_stamp_ns: u64,            // pre-live row stamp (< live_since)
//! }
//! ```
//!
//! `live_since` semantics: `monotonic_ns()` read at the poll that first
//! observes the 32nd own-tgid successful native completion with the full §5 judge passing
//! (tick-batched evaluation, spike §5.5). A first-seen 32 never declares
//! alone: one immediate confirming re-read must pass too (torn-join guard),
//! and `live_since` stays the first-seen stamp. Both the first-seen stamp
//! and the confirming read must precede the 30 s deadline (P2A-fix2 C1):
//! a confirm landing at/after it refuses R3, and the terminal sample
//! never declares live (a post-deadline 32 is R3, never live). Canary
//! rows precede it (`pre_live`: retained in session/v1, excluded from
//! measured totals — P2B). Refusals carry `live_since_ns=None` and exit 4
//! via [`LiveError::CanaryRefused`](super::LiveError) (which threads the
//! receipt to P2B/P2C); interruption (R4) keeps exit 3 through the
//! existing interrupted outcome.
//!
//! Counted-set loss-freedom without the gap (P2A-fix2 C2 — the silent
//! `KAGG`-full + `KIDN`-full (C9) spill is observable mid-session ONLY
//! via the `KTOT`-vs-sum gap, and every mid-session gap read tears
//! under concurrent writers, so NO sound mid-session gap rule exists
//! that also decides live under ambient traffic — quiescence-gating
//! included, since quiescence never obtains under continuous writers
//! (see the `judge_full` docs for the proof). The gate does not need
//! one: counted data is proven intact WITHOUT the gap, because spills
//! happen only on absent-key insert while `KAGG` occupancy is
//! monotonic within a session (no BPF eviction/deletes, no userspace
//! map deletes — both verified, cited at `judge_full`), so a spilled
//! first op means every op spilled means `own == 0` (safe R3/R1),
//! while a joined 32 means every op's update landed. `KWHO` insert
//! loss is flagged directly (`who_drops` → R6 — never silent). The one
//! thing the gate cannot prove mid-session is FOREIGN silent spills
//! (tear-indistinguishable); those stay terminally visible and must
//! fail the session closed in the P2B reconcile — the fix2 report
//! proposes the exact spike §5(d) amendment text (gap + reconcile
//! evaluated at terminal quiescence). No false-valid session: counted
//! data is proven intact mid-session, foreign loss is caught
//! terminally, and a failed session validates nothing no matter what
//! `live_since` was emitted.
//!
//! Live needs proven-complete attachment (P2A-fix2 I3a — session/v1
//! refuses live with partial/unavailable coverage): beyond the R7
//! digest link, the gate requires that the kernel offers every core hook
//! and family, and `attached_points == expected_points` (the session
//! assembly's own completeness rule, verbatim), refusing R7 pre-issuance
//! otherwise. Missing or drifted route hooks stay out of `expected`
//! without forcing a refusal, like in the assembly.
//!
//! P2B-NOTES (xreview round 1 — F2/F10 resolved in P2B, F1/F3 in the
//! terminal reconcile):
//! - F1: `ktot_gap` + the §5(e) reconcile have no verdict/status consumer in
//!   P2A (terminal coverage reports the gap as counters only) — P2B
//!   reconcile must consume the gap. P2A-fix2 C2 extends this split:
//!   the gate proves COUNTED-set loss-freedom mid-session (warm-up
//!   key-pre-existence); P2B must fail the session closed on terminal
//!   gap > 0 / reconcile mismatch (foreign silent spills — see the
//!   `judge_full` docs + the fix2 report's §5(d) amendment proposal).
//! - F2 (RESOLVED — spike §7 F2 ruling governs): R10 fires ONLY on
//!   own-tgid-joined bad counted rows (N = distinct hashes);
//!   foreign-only bad rows are evidence-only (`foreign_error_rows`,
//!   always on the receipt) and leave `failure_reason` null. P2A's
//!   foreign veto is SUPERSEDED (see `judge_full` + `tally_canary`).
//! - F3: `drain.rs:279` reads user/queue DrainStats (queue_drops,
//!   backlog, busy) only at drain stop, so a pressured deciding window
//!   could theoretically declare live over userspace-dropped OVERFLOW
//!   records (terminal-visible as transport Partial; legs measured
//!   user_queue_drops=0). P2B: consume drain-stop stats in the terminal
//!   reconcile and record the residual.
//! - F10 (RESOLVED — window-evidence, P2B decision): the receipt gains
//!   `driven_agg_calls`/`driven_who_calls`/`ktot_gap`-at-decision (plus
//!   F2's `foreign_error_rows`). Whole-session sticky counters alone
//!   cannot reconstruct the window (counts grow post-live; the gap
//!   varies), and a live receipt carries `failure_reason` null —
//!   without decision evidence a live verdict is a bare assertion.

use super::{LiveError, SessionSensor};
use kryprobe_abi::kcrypto_agg::{
    KFAM_AHASH, KFAM_ANY, KFAM_SHASH, KOP_ALLOC, KOP_DESTROY, KOP_DIGEST, KOP_FINAL, KRES_OK, kh_of,
};
use kryprobe_privilege::btf_resolve::{
    AttachGaps, AttachOutcome, ConfiguredPoint, CoreFamily, HookCoverage, core_symbol_for_program,
};
use kryprobe_privilege::canary::{CANARY_ALG, CANARY_OPS, CanaryError, CanaryTruth};
use kryprobe_privilege::host::{SIGINT_SEEN, monotonic_ns};
use kryprobe_privilege::kcrypto_backend::WhoSnapshot;
use kryprobe_privilege::kcrypto_snapshot::{ParsedRow, parse_snapshot_row};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Post-issuance canary completion budget (spike §3: separate from attach).
pub const CANARY_WAIT_SECS: u64 = 30;

/// Attach-wait budget (spike §3: 3x max observed 35 s). Recorded, not
/// tripped: production attach is synchronous `configure` + `open` (no poll
/// point — a watchdog thread could not cancel it and would leak links), so
/// an excess lands as a stderr note, never a refusal. Phase 3's
/// `TimeoutStartSec` bounds the whole unit.
pub const ATTACH_WAIT_SECS: u64 = 120;

/// Canary poll cadence (the session stop-poll slice — prompt R4/stop exit).
pub const CANARY_POLL_MS: u64 = 50;

/// Max own-tgid calls on one exempt shash-dispatch row (P2A-fix2 I5):
/// one single-shot op enters the sync dispatch once, and the observed
/// entries expand to ≤2 traceable calls (`digest` ×1/op, `finup` ×2/op
/// run-dependently — both lane-measured), so 2 × 32 bounds every
/// dispatch row by construction. A kernel expanding an entry to 3+
/// refuses R5b (fail-closed; the bound rises only with new evidence).
pub const CANARY_DISPATCH_ROW_MAX_CALLS: u64 = 2 * CANARY_OPS;

/// Max own-tgid calls on one exempt setup/teardown row (P2A-fix2 I5):
/// one issuance performs exactly 5 fd-lifecycle syscalls (`socket`,
/// `bind`, `accept`, two `close`s), each traced ≤once per row — 5 by
/// construction, plus 3 of kernel-attribution-variance margin (setup
/// rows measured: `any`/`alloc` ×1; `ahash` setup rows absent on
/// 7.3.8). A second in-process issuer binding at scale trips R5b while
/// the count-moving threat still trips R2.
pub const CANARY_SETUP_ROW_MAX_CALLS: u64 = 8;

/// The digest hook the R7 gate requires (spike: gate on its link pre-issuance).
const DIGEST_HOOK: &str = "crypto_ahash_digest";

/// Progress stage names (R4 Phase 2 attach UX, verbatim).
pub const STAGE_RESOLVING: &str = "resolving";
/// Progress stage names (R4 Phase 2 attach UX, verbatim).
pub const STAGE_LOADING: &str = "loading";
/// Progress stage names (R4 Phase 2 attach UX, verbatim).
pub const STAGE_ATTACHING: &str = "attaching";
/// Progress stage names (R4 Phase 2 attach UX, verbatim).
pub const STAGE_CANARY: &str = "canary";
/// Progress stage names (R4 Phase 2 attach UX, verbatim).
pub const STAGE_LIVE: &str = "live";

/// First canary drain barrier id. Tick windows count up from 1; canary polls
/// count DOWN from here, so the two never share a barrier id within the drain's
/// life (the drain requires distinct nonzero ids per call).
const CANARY_BARRIER_TOP: u64 = u64::MAX;

/// One progress stage span: entry offset + time spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressSpan {
    /// Stage name ([`STAGE_RESOLVING`] … [`STAGE_LIVE`]).
    pub state: &'static str,
    /// Entry offset in ms from execution `t0`.
    pub entered_ms: u64,
    /// Time in ms until the next stage (the `live` span reads 0 — just
    /// entered, the session continues; a refusal closes `canary` instead).
    pub duration_ms: u64,
}

/// Layered readiness progress (spike B2: the ARCH machine is untouched).
/// Timestamps are `CLOCK_MONOTONIC` ns (the receipt clock domain).
#[derive(Debug, Clone)]
pub struct ReadinessProgress {
    t0_ns: u64,
    spans: Vec<ProgressSpan>,
    open: Option<(&'static str, u64)>,
    emit: bool,
}

impl ReadinessProgress {
    /// Starts progress at execution `t0` (monotonic ns). `emit` gates the
    /// human stderr lines (silent unless the canary gate runs).
    #[must_use]
    pub fn start(t0_ns: u64, emit: bool) -> Self {
        Self {
            t0_ns,
            spans: Vec::new(),
            open: None,
            emit,
        }
    }

    /// Enters `state` at `now_ns`, closing the previous span. Emits one
    /// human stderr line when armed.
    pub fn enter(&mut self, state: &'static str, now_ns: u64) {
        if let Some((open, entered_ns)) = self.open.take() {
            self.spans.push(ProgressSpan {
                state: open,
                entered_ms: entered_ns.saturating_sub(self.t0_ns) / 1_000_000,
                duration_ms: now_ns.saturating_sub(entered_ns) / 1_000_000,
            });
        }
        self.open = Some((state, now_ns));
        if self.emit {
            kryprobe_privilege::note!("kryprobe: readiness state={state}");
        }
    }

    /// Closes the open span at `now_ns` (terminal: live entry or refusal).
    pub fn close(&mut self, now_ns: u64) {
        if let Some((open, entered_ns)) = self.open.take() {
            self.spans.push(ProgressSpan {
                state: open,
                entered_ms: entered_ns.saturating_sub(self.t0_ns) / 1_000_000,
                duration_ms: now_ns.saturating_sub(entered_ns) / 1_000_000,
            });
        }
    }

    /// Recorded spans, in stage order.
    #[must_use]
    pub fn spans(&self) -> &[ProgressSpan] {
        &self.spans
    }

    /// Offset of `now_ns` from `t0` in ms.
    #[must_use]
    pub fn elapsed_ms(&self, now_ns: u64) -> u64 {
        now_ns.saturating_sub(self.t0_ns) / 1_000_000
    }
}

/// P2A receipt SHAPE (P2B+P2C own the schema moves — see module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryReceipt {
    /// `canary_seen`: own-tgid Σwho.calls over the counted set at decision.
    pub seen: u64,
    /// `canary_expected`: always [`CANARY_OPS`] (32).
    pub expected: u64,
    /// Counted family: `"ahash"`.
    pub family: &'static str,
    /// Native counted operation: `"digest"` or `"final"`.
    pub op: &'static str,
    /// Counted algorithm key: [`CANARY_ALG`] (`"sha256"`, exact).
    pub alg: &'static str,
    /// Attach coverage: live links at gate time.
    pub attached_points: usize,
    /// Attach coverage: expected attach points.
    pub expected_points: usize,
    /// Attach coverage: the R7 digest-link gate passed.
    pub digest_link: bool,
    /// Attach coverage: what this kernel does not offer (I3a — with
    /// `attached_points`/`expected_points` these are the COMPLETE
    /// session-assembly inputs, so P2B recomputes `attach_coverage`
    /// verbatim, including on refusals, which carry no `LiveOutcome`).
    pub gaps: AttachGaps,
    /// Monotonic ns at the first full-judge pass (tick-batched §5.5
    /// evaluation); `None` on every refusal (no live declaration).
    pub live_since_ns: Option<u64>,
    /// `None` on live; the spike R-vocabulary string on refusal.
    pub failure_reason: Option<String>,
    /// F2 evidence (always present): distinct foreign-attributed
    /// non-ok counted-set hashes at the deciding tally.
    pub foreign_error_rows: u64,
    /// F10 window evidence: summed counted-set agg calls at the
    /// deciding tally (0 on pre-issuance refusals, which saw no
    /// traffic).
    pub driven_agg_calls: u64,
    /// F10 window evidence: summed counted-set who calls at the
    /// deciding tally (0 on pre-issuance refusals).
    pub driven_who_calls: u64,
    /// F10 window evidence: the KTOT-vs-sum gap at the deciding
    /// tally (`None` when the walks skewed, or on pre-issuance
    /// refusals — evidence only, never a verdict input).
    pub ktot_gap: Option<u64>,
    /// Capture-process tgid the verdict scoped to (P2B provenance:
    /// canary rows match own-tgid + pre-live window).
    pub own_tgid: u32,
    /// Per-stage spans, `resolving` first.
    pub progress: Vec<ProgressSpan>,
    /// Total execution-to-live in ms (live only).
    pub exec_to_live_ms: Option<u64>,
}

/// Decision-tally evidence carried by every receipt (F2 + F10).
/// Pre-issuance refusals (R7/R9/R8) and R4 interruption carry the
/// zero evidence (no traffic was ever observed / interruption
/// decides nothing); every other outcome carries its deciding
/// tally's evidence (the refusing tally, the terminal tally, or
/// the first-seen live tally).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CanaryEvidence {
    route: CompletionRoute,
    /// Distinct foreign-attributed non-ok counted hashes.
    pub foreign_error_rows: u64,
    /// Summed counted-set agg calls.
    pub driven_agg_calls: u64,
    /// Summed counted-set who calls.
    pub driven_who_calls: u64,
    /// KTOT-vs-sum gap (`None` on skew).
    pub ktot_gap: Option<u64>,
}

impl CanaryEvidence {
    /// Projects one tally's decision evidence.
    #[must_use]
    pub fn from_tally(tally: &CanaryTally) -> Self {
        Self {
            route: tally.route,
            foreign_error_rows: tally.foreign_error_rows,
            driven_agg_calls: tally.driven_agg_calls,
            driven_who_calls: tally.driven_who_calls,
            ktot_gap: tally.ktot_gap,
        }
    }
}

/// One boundary who row: the as-of-`live_since` cumulative calls
/// for one `(kh, tgid)`. The P2B split subtracts these from the
/// terminal cumulative rows, so measured rows exclude pre-live
/// calls exactly for settled rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryWho {
    /// Row identity hash.
    pub kh: u64,
    /// Attributed thread-group id.
    pub tgid: u32,
    /// Cumulative calls at the deciding poll.
    pub calls: u64,
}

/// The as-of-`live_since` boundary sample (P2B split input): the
/// FIRST-seen deciding poll's who rows plus the totals and the
/// pre-live stamp. The confirming re-read is verdict-only — the
/// boundary stays the first-seen sample, since `live_since` is its
/// stamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundarySample {
    /// Cumulative who calls per `(kh, tgid)` at `live_since`.
    pub who: Vec<BoundaryWho>,
    /// Cumulative KTOT calls at `live_since` (the measured-ledger
    /// subtrahend).
    pub totals_calls: u64,
    /// When the read of these counts ended: calls up to here may be in
    /// them.
    pub read_end_ns: u64,
    /// Pre-live row stamp: the post-issuance clock read, clamped
    /// strictly below `live_since` (a 1 ns clock-granularity
    /// collision clamps, never equals — pre-live rows must
    /// predate the declaration).
    pub pre_stamp_ns: u64,
}

/// Renders the live terminal line (pure shape behind [`emit_live`],
/// so the wording pins without capturing stderr).
///
/// The total renders QUALIFIED (`canary_exec_to_live_ms`): it is
/// measured from the library's later session-entry clock, while the
/// boot `timing.json` owns the bare `exec_to_live_ms` name for the
/// leg-entry origin (the bound metric) — one name must never print
/// two origins into the same journal.
fn live_line(receipt: &CanaryReceipt) -> Option<String> {
    receipt
        .live_since_ns
        .zip(receipt.exec_to_live_ms)
        .map(|(live_since, total)| {
            format!(
                "kryprobe: live canary={}/{} live_since_ns={live_since} canary_exec_to_live_ms={total}",
                receipt.seen, receipt.expected,
            )
        })
}

/// Emits the live terminal line (human stderr, P2D owns render).
pub fn emit_live(receipt: &CanaryReceipt) {
    if let Some(line) = live_line(receipt) {
        kryprobe_privilege::note!("{line}");
    }
}

/// Emits the refusal terminal line (spike UX: stderr `not live: …`).
pub fn emit_not_live(receipt: &CanaryReceipt) {
    if let Some(reason) = &receipt.failure_reason {
        kryprobe_privilege::note!("kryprobe: not live: {reason}");
    }
}

/// Emits the stopped-before-decision line (not a refusal — the gate never
/// decided, so no `failure_reason` vocabulary applies).
pub fn emit_stopped() {
    kryprobe_privilege::note!(
        "kryprobe: stopped before the own test calls were counted; the measurement did not begin"
    );
}

/// R7 shortfall bucket (spike vocabulary, verbatim).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachBucket {
    /// No BTF FUNC on this kernel.
    Missing,
    /// Present but prototype-drifted (never attached).
    Incompatible,
    /// Family layout-darkened (validated, not attached).
    Darkened,
    /// Validated but no retained successful attach (or coverage inconsistent).
    Unobserved,
}

impl AttachBucket {
    fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Incompatible => "incompatible",
            Self::Darkened => "darkened",
            Self::Unobserved => "unobserved",
        }
    }
}

/// Pre-issuance attach-coverage gate (P2A-fix2 I3a): live requires the
/// session assembly's own completeness rule — no [`AttachGaps`]
/// and `attached == expected` — because session/v1 (and its
/// validator) refuses live with partial/unavailable coverage. Runs
/// AFTER the digest-link check (digest causes keep `hook=digest`);
/// returns the R7 reason when short, `None` when complete. Pure over
/// the bring-up verdicts (unit-tested per cause).
///
/// The R7 shape is kept (`canary_attach_shortfall:hook=<H>,bucket=<B>`)
/// with generalized values: a darkened NON-digest family (the digest
/// family's darkening is already caught above) names the family in the
/// hook slot — darkening is per-family, so no single hook symbol is
/// truthful — while a validated-but-unlinked point names its symbol
/// with `unobserved` (validated, no retained successful attach).
/// `Missing`-load points are skipped, never named: they never
/// contribute to `expected` (masked-out twins/legs, or hooks that never
/// validated — ordinary variation, like the assembly). Counts that
/// disagree with every retained verdict refuse as `unknown/unobserved`
/// (incoherent coverage — refuse, never live on it). A retained program
/// name (unbounded in principle — object-derived) is truncated to 128
/// chars so the reason always fits the 256-char vocabulary cap.
fn coverage_shortfall_reason(
    points: &[ConfiguredPoint],
    coverage: &HookCoverage,
    attached_points: usize,
    expected_points: usize,
) -> Option<String> {
    use kryprobe_privilege::bpfloader::PointStatus;
    if let Some(darken) = coverage.darkened.first() {
        return Some(format!(
            "canary_attach_shortfall:hook={},bucket=darkened",
            darken.family.display()
        ));
    }
    // `doctor` calls such a kernel degraded too. Route hooks may differ.
    let core = &coverage.core;
    let unavailable = core.missing.first().map(|hook| (hook, "missing"));
    let drifted = || {
        core.incompatible
            .first()
            .map(|d| (&d.symbol, "incompatible"))
    };
    if let Some((hook, bucket)) = unavailable.or_else(drifted) {
        return Some(format!(
            "canary_attach_shortfall:hook={hook},bucket={bucket}"
        ));
    }
    if attached_points == expected_points {
        return None;
    }
    if let Some(point) = points.iter().find(|point| {
        !matches!(point.load, PointStatus::Missing { .. })
            && !matches!(
                (&point.load, &point.attach),
                (PointStatus::Loaded { .. }, Some(AttachOutcome::Attached))
            )
    }) {
        let hook: &str = match core_symbol_for_program(&point.name) {
            Some(symbol) => symbol,
            None => point.name.as_str(),
        };
        let hook: String = hook.chars().take(128).collect();
        return Some(format!(
            "canary_attach_shortfall:hook={hook},bucket=unobserved"
        ));
    }
    Some("canary_attach_shortfall:hook=unknown,bucket=unobserved".to_owned())
}

/// R7 pre-issuance gate: the digest link must exist before any traffic fires.
/// `Ok` ⟺ the retained outcomes show the digest program loaded + attached.
/// Pure over the bring-up verdicts (unit-tested per bucket).
pub fn digest_link_bucket(
    points: &[ConfiguredPoint],
    coverage: &HookCoverage,
) -> Result<(), AttachBucket> {
    use kryprobe_privilege::bpfloader::PointStatus;
    // Family darkenings move hooks to `incompatible` with a layout reason AND
    // record the family — check the family first so the bucket names the cause.
    if coverage
        .darkened
        .iter()
        .any(|darken| darken.family == CoreFamily::Ahash)
    {
        return Err(AttachBucket::Darkened);
    }
    if coverage
        .core
        .missing
        .iter()
        .any(|missing| missing == DIGEST_HOOK)
    {
        return Err(AttachBucket::Missing);
    }
    if coverage
        .core
        .incompatible
        .iter()
        .any(|drift| drift.symbol == DIGEST_HOOK)
    {
        return Err(AttachBucket::Incompatible);
    }
    // One-bucket invariant: validated ⟺ present in `ids`.
    if !coverage.core.ids.contains_key(DIGEST_HOOK) {
        return Err(AttachBucket::Unobserved);
    }
    let attached = points.iter().any(|point| {
        core_symbol_for_program(&point.name) == Some(DIGEST_HOOK)
            && matches!(point.load, PointStatus::Loaded { .. })
            && matches!(point.attach, Some(AttachOutcome::Attached))
    });
    if attached {
        Ok(())
    } else {
        Err(AttachBucket::Unobserved)
    }
}

/// Exact canary-alg match on raw words: `cra_name` starts with `sha256`
/// followed by NUL. This is exactly `name_from_words(words) == "sha256"`
/// (NUL-truncated lossy ASCII — `sha256` is pure ASCII, so no other byte
/// shape decodes to it, and trailing garbage past the NUL is ignored on both
/// sides). Any other spelling is R5b, never fuzzy-matched.
#[must_use]
pub fn alg_is_canary(alg: &[u64; 16]) -> bool {
    let word0 = alg[0].to_le_bytes();
    let want = CANARY_ALG.as_bytes();
    word0[..want.len()] == want[..] && word0[want.len()] == 0
}

/// The canary's own legitimate traffic shape (measured 7.3.8: every AF_ALG
/// single-shot digest fires `crypto_ahash_digest` in-process, and the same
/// op ALSO surfaces through the sync-shash dispatch — run-dependently as
/// `shash`/`digest` (×32) or `shash`/`finup` (×64, two calls per op) — while
/// the bind lands on the `any` inventory family; own rows on these shapes
/// are the canary itself, never R5b):
/// counted set + `shash`/{`digest`,`finup`,`update`,`final`,`init`}/`sha256`
/// (the whole single-shot shash dispatch family — the kernel picks the leg
/// per run) + `any`/`alloc`/`sha256` (the bind) + `ahash`/`any`
/// alloc/destroy (setup/teardown attribution varies by kernel — neither op
/// can inflate the digest count).
/// Everything else own-tgid is R5b scope: non-hash families, non-`sha256`
/// digest spellings (§5.1 watchdog — never fuzzy-matched, never R3
/// silence), and `ahash` non-digest ops (a second in-process multipart
/// issuer trips R5b via its ahash legs, not R2). Concurrent multipart HASH
/// traffic surfacing only on exempt shash shapes is correctly silent: §5.6
/// constrains ahash digests, and such traffic cannot move the count.
///
/// Narrowing (P2A-fix2 I5 — no wrong own row hides): every exemption but
/// the counted shape requires the row's result ok AND its own-tgid calls
/// within the constructional bound ([`CANARY_DISPATCH_ROW_MAX_CALLS`] for
/// shash dispatch, [`CANARY_SETUP_ROW_MAX_CALLS`] for setup/teardown
/// incl. the `any` bind). A healthy 32 plus an own wrong-alg (or
/// error-shaped, or over-bound) setup row refuses R5b — `own_calls` is
/// the joining who row's calls for our tgid, so foreign floods never
/// trip it. The counted shape stays exempt on alg alone: its error rows
/// belong to R10, its miscounts to R1/R2/R3 — never R5b.
fn canary_own_shape_exempt(fam: u8, op: u8, res: u8, alg: &[u64; 16], own_calls: u64) -> bool {
    use kryprobe_abi::kcrypto_agg::{KOP_FINUP, KOP_INIT, KOP_UPDATE};
    let sha256 = alg_is_canary(alg);
    let ok = res == KRES_OK;
    match (fam, op) {
        (KFAM_AHASH, KOP_DIGEST) => sha256,
        (KFAM_SHASH, KOP_DIGEST)
        | (KFAM_SHASH, KOP_FINUP)
        | (KFAM_SHASH, KOP_UPDATE)
        | (KFAM_SHASH, KOP_FINAL)
        | (KFAM_SHASH, KOP_INIT) => sha256 && ok && own_calls <= CANARY_DISPATCH_ROW_MAX_CALLS,
        (KFAM_ANY, KOP_ALLOC)
        | (KFAM_AHASH, KOP_ALLOC)
        | (KFAM_AHASH, KOP_DESTROY)
        | (KFAM_ANY, KOP_DESTROY) => sha256 && ok && own_calls <= CANARY_SETUP_ROW_MAX_CALLS,
        _ => false,
    }
}

/// Legacy shash dispatch/setup rules remain unchanged. For a final-shaped
/// request the kernel may separately expose its single init/update; they are
/// bounded, successful own SHA-256 side calls and never count as completions.
fn own_side_row_exempt(route: CompletionRoute, agg: &AggRowView, calls: u64) -> bool {
    use kryprobe_abi::kcrypto_agg::{KOP_INIT, KOP_UPDATE};
    if route == CompletionRoute::Final && agg.fam == KFAM_AHASH {
        if agg.op == KOP_DIGEST {
            return false;
        }
        if matches!(agg.op, KOP_INIT | KOP_UPDATE) {
            return alg_is_canary(&agg.alg)
                && agg.res == KRES_OK
                && agg.errors == 0
                && agg.queued == 0
                && calls <= CANARY_OPS;
        }
    }
    canary_own_shape_exempt(agg.fam, agg.op, agg.res, &agg.alg, calls)
}

/// P2A-local family vocabulary for refusal reasons. Mirrors the
/// `observe.rs` D8 spellings exactly (a P2B unification may widen that
/// visibility; until then this table + its pinning test keep reasons
/// consistent with decoded observations).
fn canary_family_name(fam: u8) -> &'static str {
    use kryprobe_abi::kcrypto_agg::{
        KFAM_AEAD, KFAM_AKCIPHER, KFAM_ANY, KFAM_RNG, KFAM_SHASH, KFAM_SK,
    };
    match fam {
        KFAM_ANY => "any",
        KFAM_SK => "skcipher",
        KFAM_AEAD => "aead",
        KFAM_AHASH => "ahash",
        KFAM_SHASH => "shash",
        KFAM_AKCIPHER => "akcipher",
        KFAM_RNG => "rng",
        _ => "unknown",
    }
}

/// P2A-local op vocabulary for refusal reasons (same D8 mirror, including
/// the `setkey → unknown` rendering the decoder applies).
fn canary_op_name(op: u8) -> &'static str {
    use kryprobe_abi::kcrypto_agg::{KOP_DEC, KOP_ENC, KOP_FINUP, KOP_INIT, KOP_RESET, KOP_UPDATE};
    match op {
        KOP_ALLOC => "alloc",
        KOP_DESTROY => "destroy",
        KOP_ENC => "encrypt",
        KOP_DEC => "decrypt",
        KOP_DIGEST => "digest",
        KOP_FINUP => "finup",
        KOP_UPDATE => "update",
        KOP_FINAL => "final",
        KOP_INIT => "init",
        KOP_RESET => "reset",
        _ => "unknown",
    }
}

/// One parsed agg row, projected to the judge's fields.
#[derive(Debug, Clone)]
pub struct AggRowView {
    /// Family byte.
    pub fam: u8,
    /// Op byte.
    pub op: u8,
    /// Result byte.
    pub res: u8,
    /// Context byte (joins the identity hash).
    pub ctx: u8,
    /// Raw `cra_name` words (exact alg match, never decoded lossy here).
    pub alg: [u64; 16],
    /// Shared identity hash (joins who rows).
    pub kh: u64,
    /// Folded calls.
    pub calls: u64,
    /// Folded ok.
    pub ok: u64,
    /// Folded errors.
    pub errors: u64,
    /// Folded queued.
    pub queued: u64,
}

/// One canary poll's parsed sample (seam reads + row parses).
#[derive(Debug, Clone)]
pub struct CanarySample {
    /// Parsed agg rows (map order).
    pub rows: Vec<AggRowView>,
    /// Parsed totals calls (`None` ⟺ KTOT slot 0 ENOENT — structural, loud).
    pub totals_calls: Option<u64>,
    /// Who attribution rows.
    pub who: Vec<WhoSnapshot>,
    /// `KATTRLOSS` insert-loss flag.
    pub who_drops: u64,
    /// `KQSKIP` exact queued-omission count.
    pub qskip: u64,
    /// `KIDN_DROPS` ring drops.
    pub ring_drops: u64,
    /// `OVERFLOW` identities drained this window.
    pub overflow_identities: u64,
    /// `CTX_OVERFLOW` identities drained this window.
    pub ctx_overflow_identities: u64,
}

/// The §5 tally over one sample: pure verdict inputs.
#[derive(Debug, Clone, Default)]
pub struct CanaryTally {
    route: CompletionRoute,
    /// Counted native ahash/SHA-256 rows, any result/context/driver.
    pub driven_rows: usize,
    /// Every driven row `ok` (evidence-only: spans foreign rows too,
    /// so the verdict never reads it — see `own_bad_rows`).
    pub driven_all_ok: bool,
    /// Σ driven errors (evidence-only, same foreign span).
    pub driven_errors: u64,
    /// Σ driven queued (evidence-only, same foreign span).
    pub driven_queued: u64,
    /// R10 N (F2): DISTINCT counted-set row hashes that are bad
    /// (res≠ok or errors/queued nonzero) AND join a `KWHO` entry
    /// with tgid == capture tgid and calls > 0. Each aggregate row
    /// is one map key, so bad rows already are distinct hashes.
    pub own_bad_rows: u64,
    /// F2 evidence (always present on the receipt): DISTINCT
    /// counted-set row hashes that are bad and join ONLY foreign
    /// tgids (calls > 0, no own join). Foreign-only errors never
    /// veto — they leave `failure_reason` null. Bad rows joining NO
    /// who row (torn sample) count NEITHER way: a torn read is not
    /// verdict evidence (the C2 proof's phantom pin), and
    /// persistent cases surface as R1/R3 via the count or fail the
    /// terminal reconcile.
    pub foreign_error_rows: u64,
    /// Σ driven agg calls (reconcile RHS, §5(e) — tallied as evidence;
    /// terminal-confirmed, not gated mid-session).
    pub driven_agg_calls: u64,
    /// Σ who.calls joining driven rows, all tgids (reconcile LHS, §5(e) —
    /// same evidence-only treatment).
    pub driven_who_calls: u64,
    /// §5(a) verdict count: own-tgid Σwho.calls over the counted set.
    pub own_digest: u64,
    /// R5a signal: own-tgid Σwho.calls over ahash/final/sha256 rows.
    pub own_final: u64,
    /// R5b scope: `(fam, op, own calls)` on rows outside the canary's own
    /// legitimate shape (counted set + sync shash dispatch + bind +
    /// setup/teardown attribution), sorted by `(fam, op)` for deterministic
    /// reasons.
    pub wrong_family: Vec<(u8, u8, u64)>,
    /// KTOT − ΣKAGG (`None` ⟺ reverse skew/overflow tear). Tallied as
    /// evidence only — terminal-confirmed, not gated mid-session.
    pub ktot_gap: Option<u64>,
    /// Totals row present (`false` ⟺ structural breakage — loud).
    pub totals_present: bool,
    /// Loss counters (§5(d)).
    pub ring_drops: u64,
    /// Loss counters (§5(d)).
    pub who_drops: u64,
    /// Loss counters (§5(d)).
    pub qskip: u64,
    /// Loss counters (§5(d)).
    pub overflow_identities: u64,
    /// Loss counters (§5(d)).
    pub ctx_overflow_identities: u64,
}

/// Native operation actually credited, not the AF_ALG request type.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompletionRoute {
    #[default]
    Digest,
    Final,
}

impl CompletionRoute {
    pub(crate) fn op(self) -> u8 {
        match self {
            Self::Digest => KOP_DIGEST,
            Self::Final => KOP_FINAL,
        }
    }
    /// The terminal join must audit the very same counted set as readiness.
    pub(super) fn for_receipt(receipt: Option<&CanaryReceipt>) -> Result<Self, LiveError> {
        match receipt.map(|r| r.op) {
            None | Some("digest") => Ok(Self::Digest),
            Some("final") => Ok(Self::Final),
            _ => Err(LiveError::Internal(
                "unknown native canary completion".to_owned(),
            )),
        }
    }
    fn opposite(self) -> Self {
        match self {
            Self::Digest => Self::Final,
            Self::Final => Self::Digest,
        }
    }
}

impl CanaryTally {
    fn counted(&self) -> u64 {
        match self.route {
            CompletionRoute::Digest => self.own_digest,
            CompletionRoute::Final => self.own_final,
        }
    }
}

fn final_link_retained(points: &[ConfiguredPoint], coverage: &HookCoverage) -> bool {
    use kryprobe_privilege::bpfloader::PointStatus;
    use kryprobe_privilege::btf_resolve::route_symbol_for_program;
    const HOOK: &str = "crypto_ahash_final";
    coverage.route.ids.contains_key(HOOK)
        && !coverage.route.missing.iter().any(|s| s == HOOK)
        && !coverage.route.incompatible.iter().any(|d| d.symbol == HOOK)
        && !coverage
            .darkened
            .iter()
            .any(|d| d.family == CoreFamily::Ahash)
        && points.iter().any(|p| {
            route_symbol_for_program(&p.name) == Some(HOOK)
                && matches!(p.load, PointStatus::Loaded { .. })
                && matches!(p.attach, Some(AttachOutcome::Attached))
        })
}

/// With no join, foreign traffic or a missing link can never select an alternate
/// completion. When both routes are visible, keep Digest: its opposite appears
/// in wrong_family and the gate refuses rather than summing or cherry-picking.
fn observed_route(sample: &CanarySample, tgid: u32, final_link: bool) -> CompletionRoute {
    use kryprobe_abi::kcrypto_agg::{KOP_INIT, KOP_UPDATE};
    if !final_link {
        return CompletionRoute::Digest;
    }
    let own: std::collections::HashSet<_> = sample
        .who
        .iter()
        .filter(|r| r.key.tgid == tgid && r.val.calls > 0)
        .map(|r| r.key.kh)
        .collect();
    let mut has_final_or_prefix = false;
    for r in &sample.rows {
        if r.fam != KFAM_AHASH || !alg_is_canary(&r.alg) || !own.contains(&r.kh) {
            continue;
        }
        match r.op {
            KOP_DIGEST => return CompletionRoute::Digest,
            KOP_FINAL | KOP_INIT | KOP_UPDATE => has_final_or_prefix = true,
            _ => {}
        }
    }
    if has_final_or_prefix {
        CompletionRoute::Final
    } else {
        CompletionRoute::Digest
    }
}

/// Pure §5 tally (spike contract, verbatim): counted set family=ahash,
/// op=digest, alg exactly `sha256`; who scopes ingestion-side (own-tgid);
/// ambient rows attribute foreign and cannot move the verdict count.
#[must_use]
pub fn tally_canary(sample: &CanarySample, own_tgid: u32) -> CanaryTally {
    tally_for_route(sample, own_tgid, CompletionRoute::Digest)
}

fn tally_for_route(sample: &CanarySample, own_tgid: u32, route: CompletionRoute) -> CanaryTally {
    let mut tally = CanaryTally {
        route,
        driven_all_ok: true,
        totals_present: sample.totals_calls.is_some(),
        ring_drops: sample.ring_drops,
        who_drops: sample.who_drops,
        qskip: sample.qskip,
        overflow_identities: sample.overflow_identities,
        ctx_overflow_identities: sample.ctx_overflow_identities,
        ..CanaryTally::default()
    };
    let mut driven_khs: Vec<u64> = Vec::new();
    let mut driven_bad_khs: Vec<u64> = Vec::new();
    let mut opposite_khs: Vec<u64> = Vec::new();
    let mut agg_calls: Vec<u64> = Vec::new();
    for row in &sample.rows {
        agg_calls.push(row.calls);
        if row.fam == KFAM_AHASH && row.op == route.op() && alg_is_canary(&row.alg) {
            driven_khs.push(row.kh);
            tally.driven_rows += 1;
            if row.res != KRES_OK {
                tally.driven_all_ok = false;
            }
            tally.driven_errors = tally.driven_errors.saturating_add(row.errors);
            tally.driven_queued = tally.driven_queued.saturating_add(row.queued);
            tally.driven_agg_calls = tally.driven_agg_calls.saturating_add(row.calls);
            if row.res != KRES_OK || row.errors > 0 || row.queued > 0 {
                driven_bad_khs.push(row.kh);
            }
        }
        if row.fam == KFAM_AHASH && row.op == route.opposite().op() && alg_is_canary(&row.alg) {
            opposite_khs.push(row.kh);
        }
    }
    tally.ktot_gap = super::ktot_gap_from_calls(&agg_calls, sample.totals_calls);
    // F2 attribution: which driven hashes join own vs foreign who
    // rows (calls > 0 — zero-call joins are not evidence).
    let mut own_joined: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut foreign_joined: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for row in &sample.who {
        let calls = row.val.calls;
        if driven_khs.contains(&row.key.kh) {
            tally.driven_who_calls = tally.driven_who_calls.saturating_add(calls);
            if row.key.tgid == own_tgid {
                let counted = match route {
                    CompletionRoute::Digest => &mut tally.own_digest,
                    CompletionRoute::Final => &mut tally.own_final,
                };
                *counted = counted.saturating_add(calls);
                if calls > 0 {
                    own_joined.insert(row.key.kh);
                }
            } else if calls > 0 {
                foreign_joined.insert(row.key.kh);
            }
            continue;
        }
        // Final rows stay R5b-visible below (R5a preempts only the pure
        // digest==0 shape; mixed digest+final own traffic is wrong-route).
        if opposite_khs.contains(&row.key.kh) && row.key.tgid == own_tgid {
            let other = match route {
                CompletionRoute::Final => &mut tally.own_digest,
                CompletionRoute::Digest => &mut tally.own_final,
            };
            *other = other.saturating_add(calls);
        }
        if row.key.tgid != own_tgid || calls == 0 {
            continue;
        }
        // Own row outside the counted set: join its shape, tolerating a
        // torn sample (who walked past a brand-new row agg has not seen —
        // unjoinable this poll, re-read next poll). Shapes in the canary's
        // own set are the canary itself, never R5b.
        if let Some(agg) = sample.rows.iter().find(|agg| agg.kh == row.key.kh)
            && !own_side_row_exempt(route, agg, calls)
        {
            tally.wrong_family.push((agg.fam, agg.op, calls));
        }
    }
    tally.wrong_family.sort();
    // F2 split: own-joined bad hashes veto (R10), foreign-only bad
    // hashes are evidence-only, unjoined bad hashes (torn sample)
    // are neither. Both counts are DISTINCT hashes (a snapshot
    // holds one row per map key, but the distinctness is by
    // construction here, never by assumption).
    let bad: std::collections::HashSet<u64> = driven_bad_khs.into_iter().collect();
    for kh in &bad {
        if own_joined.contains(kh) {
            tally.own_bad_rows += 1;
        } else if foreign_joined.contains(kh) {
            tally.foreign_error_rows += 1;
        }
    }
    tally
}

/// Full-judge decision (spike §5(b)/(c) AS AMENDED by the §7 F2 ruling
/// — own-tgid-joined rows only — + §5(f) + the mid-session-provable
/// §5(d) counters — every input decides NOW, so the verdict is total:
/// pass or sticky-refuse, never retry). Decides at own==32 on the live
/// path; the timeout path also invokes it for short/zero counts so sticky
/// loss/error evidence (R6/R10) wins over R1/R3:
/// - `Pass`: every condition holds — declare live.
/// - `Sticky`: cumulative evidence fails (never heals) — refuse now.
///
/// Deliberately NOT consulted mid-session: `ktot_gap` and the §5(e)
/// who/agg reconcile. Both derive from NON-ATOMIC map walks (KTOT vs KAGG,
/// KWHO vs KAGG read by separate syscalls), so under ANY concurrent writer
/// they can tear on any poll under load — the round-1 strict-judge
/// experiment showed torn reads at `seen=32` under AF_ALG noise
/// (uncommitted artifact; the committed afalg leg instead tallies the
/// gap as evidence-only and passes 32/32). Exactness needs quiescence
/// (no writers), which exists only post-detach — the spike's own read
/// point. Requiring them mid-session would make the brief's own ambient
/// acceptance (`AF_ALG-noise leg stays 32/32`) impassable, contradicting
/// §5.4 (ambient rows verdict-immune). They stay evidence-only instead:
/// terminal coverage reports `ktot_gap` as counters only — no verdict/status
/// consumer reads them in P2A (see P2B-NOTES) — and P2B's session/v1 (full
/// agg + who rows) must carry the terminal reconcile check.
///
/// Why no mid-session gap rule can close tier-2 C2, and why none is
/// needed for counted data (P2A-fix2 — proof, premises cited, all
/// verified at base `816d1a6` + this diff):
///
/// 1. The silent `KAGG`-full + `KIDN`-full (C9) spill is observable
///    mid-session ONLY via the `KTOT`-vs-sum gap, and a mid-session gap
///    observation is tear-or-loss indistinguishable under concurrent
///    writers (any op landing between the KAGG walk and the KTOT fold
///    inflates it — the userspace order is walk-then-fold in
///    `kcrypto_snapshot.rs: snapshot_rows_with_drain`, so tear only
///    ever inflates, never hides: a zero gap proves clean, but a
///    nonzero gap proves nothing). Hence every candidate gap rule
///    breaks under ambient: refuse-on-nonzero false-refuses on tear
///    (the afalg leg dies R6); live-only-on-zero starves for a clean
///    poll under heavy ambient (the leg dies R3); quiescence-gating
///    (`KTOT` stable across reads) never observes quiescence under
///    continuous writers (same R3 death — and the afalg leg hammers
///    foreign traffic across the whole capture by design). No sound
///    mid-session gap rule exists that also decides live under ambient
///    traffic (spike §5.4); the fix2 report proposes the exact spike
///    §5(d) amendment text instead (gap + reconcile evaluated at
///    terminal quiescence, P2B failing the session closed).
/// 2. Counted data needs no gap. Spills happen ONLY on absent-key
///    insert (`crates/bpf-kcrypto/src/bin/kcrypto.rs: observe` —
///    totals first, then update-or-insert, `overflow_path` only when
///    the re-lookup finds no row), while `KAGG` occupancy is monotonic
///    within a session: the map is a plain `PerCpuHashMap` (no LRU —
///    `kcrypto.rs:449`), BPF never deletes or evicts (zero
///    delete/evict matches in the BPF crate), userspace snapshot reads
///    are lookup-only (`kcrypto_snapshot.rs` exposes no map delete),
///    and maps are created fresh per load (`bpfloader/instantiate.rs:
///    load_kcrypto` via `map_create_raw`; pinning is test-only).
///    Therefore a spilled first canary op means the map was full means
///    it stays full means every op spilled means no counted row exists
///    means every own who row dangles unjoinable means the tally
///    counts `own == 0` (this file: unjoinable who rows are skipped,
///    never counted — pinned by `confirming_reread_catches_a_torn_…`
///    and `persistent_unjoinable_who_never_counts`) means a safe
///    R3/R1 refusal — never live. Contrapositively, a joined 32 with
///    clean direct counters means every op's update landed: silent
///    loss of COUNTED data cannot coexist with a live declaration.
///    (`KWHO` insert loss is flagged directly — `who_drops` → R6 —
///    never silent; pre-`KTOT` skips remove the row from who as well,
///    so they surface as undercount, never false live.)
/// 3. The residual is FOREIGN silent spills (more distinct identities
///    than rows, filling both maps while ours stays intact): live is then emitted
///    over a nonzero true gap, violating §5(d)-as-written. That is the
///    amended evaluation point, not a shipped hole: the loss is
///    terminally visible (sticky counters + gap) and fails the session
///    closed in P2B — a failed session validates nothing no matter
///    what `live_since` was emitted. No false-valid session, ever;
///    and the afalg leg passes because tear only ever delays polls
///    that were going to refuse-or-wait anyway — the live path takes
///    no gap input at all.
#[derive(Debug, Clone, PartialEq, Eq)]
enum JudgeDecision {
    Pass,
    Sticky(String),
}

fn judge_full(tally: &CanaryTally) -> JudgeDecision {
    // Lowest-R-wins precedence (deterministic when several fail).
    if tally.ring_drops > 0
        || tally.who_drops > 0
        || tally.qskip > 0
        || tally.overflow_identities > 0
        || tally.ctx_overflow_identities > 0
    {
        return JudgeDecision::Sticky(reason_loss(tally));
    }
    // F2 (P2B — supersedes P2A's foreign veto): R10 fires ONLY on
    // own-tgid-joined bad counted rows (`canary_error_rows:count=N`
    // with N = distinct hashes). Foreign-only bad rows are
    // evidence-only (`tally.foreign_error_rows`, always on the
    // receipt) and leave a live verdict's `failure_reason` null.
    if tally.own_bad_rows > 0 {
        return JudgeDecision::Sticky(format!("canary_error_rows:count={}", tally.own_bad_rows));
    }
    JudgeDecision::Pass
}

/// R6 uniform reason: every mid-session-provable §5(d) counter, zeros shown
/// (complete evidence). No `ktot_gap` slot: the gap cannot be sampled
/// meaningfully mid-session (see [`judge_full`]), and reporting tear noise
/// in a refusal reason would mislead — the gap rides the terminal coverage
/// counters with no P2A consumer (see P2B-NOTES).
fn reason_loss(tally: &CanaryTally) -> String {
    format!(
        "canary_loss:ring_drops={},who_drops={},qskip={},overflow={},ctx_overflow={}",
        tally.ring_drops,
        tally.who_drops,
        tally.qskip,
        tally.overflow_identities,
        tally.ctx_overflow_identities,
    )
}

/// Canary issuance seam: production serves [`ProductionIssuer`] (the single
/// B7 site); tests serve scripted truths/failures.
pub trait CanaryIssuer {
    /// Issues the canary traffic; reports issuer-side truth (§5(f)).
    fn issue(&self) -> Result<CanaryTruth, CanaryError>;
}

/// Production issuer: exactly 32 local SHA-256 single-shot digests.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProductionIssuer;

impl CanaryIssuer for ProductionIssuer {
    fn issue(&self) -> Result<CanaryTruth, CanaryError> {
        kryprobe_privilege::canary::issue_canary_digests()
    }
}

/// Canary time budgets (production defaults pinned; tests inject short ones).
#[derive(Debug, Clone, Copy)]
pub struct CanaryBudgets {
    /// Post-issuance completion wait.
    pub wait: Duration,
    /// Poll cadence.
    pub poll: Duration,
}

impl Default for CanaryBudgets {
    fn default() -> Self {
        Self {
            wait: Duration::from_secs(CANARY_WAIT_SECS),
            poll: Duration::from_millis(CANARY_POLL_MS),
        }
    }
}

/// Gate inputs (the caller owns attach + session lifetime).
pub struct CanaryInputs<'a> {
    /// Live sensor (tick/who/qskip reads; the gate consumes drain barriers
    /// from its reserved range — ticks keep counting from 1).
    pub sensor: &'a mut dyn SessionSensor,
    /// Session stop flag (closed stdin ends the gate undecided).
    pub stop: &'a AtomicBool,
    /// Retained attach outcomes (R7).
    pub points: &'a [ConfiguredPoint],
    /// Hook coverage (R7 buckets).
    pub coverage: &'a HookCoverage,
    /// Issuance seam.
    pub issuer: &'a dyn CanaryIssuer,
    /// Capture process tgid (judge scope).
    pub own_tgid: u32,
    /// Time budgets.
    pub budgets: CanaryBudgets,
    /// Layered progress (the gate closes it at every exit).
    pub progress: &'a mut ReadinessProgress,
    /// Attach coverage for the receipt.
    pub attached_points: usize,
    /// Attach coverage for the receipt.
    pub expected_points: usize,
}

impl std::fmt::Debug for CanaryInputs<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CanaryInputs")
            .field("stop", &self.stop.load(Ordering::Relaxed))
            .field("own_tgid", &self.own_tgid)
            .field("budgets", &self.budgets)
            .field("attached_points", &self.attached_points)
            .field("expected_points", &self.expected_points)
            .finish_non_exhaustive()
    }
}

/// Gate outcome: live, refused (typed R reason), interrupted (R4), or
/// stopped before any decision (no receipt — nothing was declared).
#[derive(Debug, Clone)]
pub enum CanaryOutcome {
    /// 32/32 with the full §5 judge passing.
    Live {
        /// Receipt with `live_since_ns` set.
        receipt: CanaryReceipt,
        /// As-of-`live_since` boundary sample (P2B split input).
        boundary: BoundarySample,
    },
    /// Decided refusal (exit 4 via `LiveError::Unusable`).
    Refused {
        /// Receipt with `failure_reason` set, `live_since_ns=None`.
        receipt: CanaryReceipt,
    },
    /// SIGINT during the canary (R4 — the caller runs the normal
    /// interrupted tail so the session still renders + exits 3).
    Interrupted {
        /// Receipt with the R4 reason, `live_since_ns=None`.
        receipt: CanaryReceipt,
    },
    /// Stop flag before any decision (no receipt, no declaration).
    Stopped,
}

fn clock_now() -> Result<u64, LiveError> {
    monotonic_ns().map_err(|err| LiveError::Internal(format!("canary clock: {err}")))
}

fn build_receipt(
    inputs: &CanaryInputs<'_>,
    seen: u64,
    digest_link: bool,
    live_since_ns: Option<u64>,
    failure_reason: Option<String>,
    evidence: CanaryEvidence,
) -> CanaryReceipt {
    let progress: &ReadinessProgress = inputs.progress;
    let exec_to_live_ms = live_since_ns.map(|live| progress.elapsed_ms(live));
    CanaryReceipt {
        seen,
        expected: CANARY_OPS,
        family: "ahash",
        op: canary_op_name(evidence.route.op()),
        alg: CANARY_ALG,
        attached_points: inputs.attached_points,
        expected_points: inputs.expected_points,
        digest_link,
        gaps: inputs.coverage.gaps(),
        live_since_ns,
        failure_reason,
        foreign_error_rows: evidence.foreign_error_rows,
        driven_agg_calls: evidence.driven_agg_calls,
        driven_who_calls: evidence.driven_who_calls,
        ktot_gap: evidence.ktot_gap,
        own_tgid: inputs.own_tgid,
        progress: progress.spans().to_vec(),
        exec_to_live_ms,
    }
}

fn refuse(
    inputs: &mut CanaryInputs<'_>,
    seen: u64,
    digest_link: bool,
    reason: String,
    evidence: CanaryEvidence,
) -> Result<CanaryOutcome, LiveError> {
    let now = clock_now()?;
    inputs.progress.close(now);
    Ok(CanaryOutcome::Refused {
        receipt: build_receipt(inputs, seen, digest_link, None, Some(reason), evidence),
    })
}

/// One parsed sample pass over the seam (barrier from the canary range).
fn read_sample(
    sensor: &mut dyn SessionSensor,
    barrier: u64,
    stop: &AtomicBool,
) -> Result<CanarySample, LiveError> {
    let snap = sensor.snapshot_tick(barrier, stop)?;
    let (who, who_drops) = sensor.snapshot_who()?;
    let qskip = sensor.snapshot_qskip()?;
    let mut rows = Vec::with_capacity(snap.rows.len());
    for row in &snap.rows {
        let parsed = parse_snapshot_row(row.as_bytes())
            .map_err(|err| LiveError::Internal(format!("canary parse agg: {err}")))?;
        let ParsedRow::Agg { kagg, vagg } = parsed else {
            return Err(LiveError::Internal(
                "canary parse agg: unexpected row kind".to_owned(),
            ));
        };
        rows.push(AggRowView {
            fam: kagg.fam(),
            op: kagg.op(),
            res: kagg.res(),
            ctx: kagg.ctx(),
            alg: kagg.alg(),
            kh: kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ),
            calls: vagg.calls,
            ok: vagg.ok,
            errors: vagg.errors,
            queued: vagg.queued,
        });
    }
    let totals_calls = match &snap.totals {
        None => None,
        Some(totals) => {
            let parsed = parse_snapshot_row(totals.as_bytes())
                .map_err(|err| LiveError::Internal(format!("canary parse totals: {err}")))?;
            let ParsedRow::Totals { vagg } = parsed else {
                return Err(LiveError::Internal(
                    "canary parse totals: unexpected row kind".to_owned(),
                ));
            };
            Some(vagg.calls)
        }
    };
    Ok(CanarySample {
        rows,
        totals_calls,
        who,
        who_drops,
        qskip,
        ring_drops: u64::from(snap.drops),
        overflow_identities: snap.overflow_identities,
        ctx_overflow_identities: snap.ctx_overflow_identities,
    })
}

/// Canary poll state: the drain barrier cursor (canary range) plus the
/// window-cumulative overflow sums.
struct PollState {
    final_link: bool,
    barrier: u64,
    acc_overflow: u64,
    acc_ctx_overflow: u64,
}

impl PollState {
    fn new(final_link: bool) -> Self {
        Self {
            final_link,
            barrier: CANARY_BARRIER_TOP,
            acc_overflow: 0,
            acc_ctx_overflow: 0,
        }
    }

    /// One poll sample: barrier read + cumulative overflow fold + §5
    /// tally. Returns the sample alongside the tally: the first-seen
    /// live poll's sample becomes the P2B boundary (as-of-`live_since`
    /// cumulative rows).
    fn next(
        &mut self,
        sensor: &mut dyn SessionSensor,
        stop: &AtomicBool,
        own_tgid: u32,
    ) -> Result<(CanarySample, CanaryTally), LiveError> {
        let mut sample = read_sample(sensor, self.barrier, stop)?;
        self.barrier = self.barrier.saturating_sub(1);
        self.acc_overflow = self.acc_overflow.saturating_add(sample.overflow_identities);
        self.acc_ctx_overflow = self
            .acc_ctx_overflow
            .saturating_add(sample.ctx_overflow_identities);
        sample.overflow_identities = self.acc_overflow;
        sample.ctx_overflow_identities = self.acc_ctx_overflow;
        let route = observed_route(&sample, own_tgid, self.final_link);
        let tally = tally_for_route(&sample, own_tgid, route);
        Ok((sample, tally))
    }
}

/// One-tally verdict, shared by the poll loop, the F5 confirming re-read,
/// and the timeout end.
enum TallyVerdict {
    /// Full judge passed at exactly 32 — live (the caller stamps it).
    Live,
    /// Decided refusal with the spike R-vocabulary reason.
    Refuse(String),
    /// No decision on this tally — the loop keeps polling; the timeout end
    /// maps it through the sticky counters first (F6), then R1/R3.
    Incomplete,
    /// KTOT slot 0 missing post-attach — structural, loud.
    TotalsMissing,
}

/// Pure verdict over one tally (spike §4: R2/R5a/R5b are cumulative — never
/// heal — so they fire the poll they appear; at own==32 the full judge is
/// total — pass or sticky-refuse, never retry).
fn verdict_on_tally(tally: &CanaryTally) -> TallyVerdict {
    if tally.counted() > CANARY_OPS {
        return TallyVerdict::Refuse(format!(
            "canary_overcount:seen={},expected={CANARY_OPS}",
            tally.counted()
        ));
    }
    if tally.route == CompletionRoute::Digest && tally.own_digest == 0 && tally.own_final > 0 {
        return TallyVerdict::Refuse(format!(
            "canary_shape_final:digest=0,final={}",
            tally.own_final
        ));
    }
    if let Some((fam, op, _)) = tally.wrong_family.first() {
        let calls: u64 = tally
            .wrong_family
            .iter()
            .map(|(_, _, calls)| *calls)
            .fold(0u64, |sum, calls| sum.saturating_add(calls));
        return TallyVerdict::Refuse(format!(
            "canary_wrong_family:family={},op={},n={calls}",
            canary_family_name(*fam),
            canary_op_name(*op),
        ));
    }
    if !tally.totals_present {
        return TallyVerdict::TotalsMissing;
    }
    if tally.counted() == CANARY_OPS {
        match judge_full(tally) {
            JudgeDecision::Pass => TallyVerdict::Live,
            JudgeDecision::Sticky(reason) => TallyVerdict::Refuse(reason),
        }
    } else {
        TallyVerdict::Incomplete
    }
}

fn totals_missing() -> LiveError {
    LiveError::Internal("canary totals unreadable: KTOT slot 0 missing post-attach".to_owned())
}

/// Runs the counted canary gate: R7 pre-issuance link check → exact-32
/// issuance → bounded ingestion wait with the §5 judge → live/refusal.
///
/// Decision map (spike §4 + P2A boundaries, documented here):
/// - R7/R9/R8 pre-issuance refusals (digest link + attach-coverage
///   shortfalls, alg refused, issuance failed); R4 interruption and
///   stop-flag checks every poll.
/// - Immediate mid-poll refusals (cumulative — never heal): R2 overcount,
///   R5a unqualified final-shape short-circuit (no full wait), R5b wrong-family.
/// - At own==32 the full judge runs: sticky failure → R6/R10 now; a first
///   pass needs one immediate confirming re-read (F5) that must pass too —
///   live keeps the first-seen stamp, a refusing confirm decides, an
///   undecided one keeps polling. Both the first-seen stamp and the
///   confirming read must precede the deadline (C1): a confirm landing
///   at/after it refuses R3 — the decision completes only when the
///   confirm passes, so a post-deadline completion is a timeout even
///   when the first-seen stamp is old.
/// - Timeout end: a fresh terminal sample only ever refuses (C1 — it may
///   refuse outright, or map counts, but it never declares live): the
///   immediate verdicts rechecked, then sticky loss/error evidence (F6:
///   R6/R10 over R1/R3), then 1..31 → R1 undercount, 0 → R3 timeout,
///   and a terminal 32 → R3 timeout (its stamp is post-deadline —
///   R3/R12, exit 4, never live).
/// - A missing totals row is `Internal` at any poll (KTOT slot 0 always
///   exists post-attach — absence is structural, never a tear).
/// - `ktot_gap` + §5(e) reconcile are evidence-only (see `judge_full` —
///   non-atomic walks tear under any concurrent writer; the afalg leg
///   proved it): never gated mid-session, and at terminal reported as
///   counters with no P2A verdict/status consumer (P2B must consume them).
/// - R11 stays codeless (impossible by construction — now truthfully):
///   the poll loop is deadline-bounded (→ R3), issuance is internally
///   bounded (→ R8/`ETIMEDOUT`, never a wedged pre-deadline hang), and
///   Phase 3's `TimeoutStartSec` bounds boot.
pub fn run_canary_phase(inputs: &mut CanaryInputs<'_>) -> Result<CanaryOutcome, LiveError> {
    let now = clock_now()?;
    inputs.progress.enter(STAGE_CANARY, now);
    // R7: gate on the digest link BEFORE any traffic fires.
    if let Err(bucket) = digest_link_bucket(inputs.points, inputs.coverage) {
        return refuse(
            inputs,
            0,
            false,
            format!(
                "canary_attach_shortfall:hook={DIGEST_HOOK},bucket={}",
                bucket.as_str()
            ),
            CanaryEvidence::default(),
        );
    }
    // I3a: gate on the full attach coverage next (digest proven above):
    // live with a darkened family or a failed validated link would hand
    // P2B a partial-coverage live receipt, which session/v1 refuses.
    if let Some(reason) = coverage_shortfall_reason(
        inputs.points,
        inputs.coverage,
        inputs.attached_points,
        inputs.expected_points,
    ) {
        return refuse(inputs, 0, true, reason, CanaryEvidence::default());
    }
    // Issuance: exactly 32, single B7 site behind the seam.
    // Mapping truth (F8, corrected in P2A-fix2 I4): the old comment
    // claimed a SIGINT landing mid-issuance surfaces as EINTR from
    // send/read — false under SA_RESTART (`host::install_sigint_flag`),
    // which resumes blocking slow syscalls instead of reporting EINTR.
    // Issuance now sends/recvs with `MSG_DONTWAIT` (`EAGAIN`/`EINTR`
    // retried internally against one total bound — `poll` readiness
    // waits were measured unusable on AF_ALG op sockets, which report
    // neither `POLLOUT` nor `POLLIN` even when syscalls complete in
    // µs), so a SIGINT mid-issuance either resolves (issuance
    // completes; the witness fires at the next poll top as R4/exit-3)
    // or the bound expires first (R8/`ETIMEDOUT`/exit-4, a decided
    // issuance failure with unknown traffic truth — never R4, never a
    // hang). `socket`/`bind`/`accept` cannot wait on crypto progress,
    // so they need no bound of their own.
    let truth = match inputs.issuer.issue() {
        Ok(truth) => truth,
        Err(CanaryError::AlgRefused { .. }) => {
            return refuse(
                inputs,
                0,
                true,
                format!("canary_alg_refused:alg={CANARY_ALG}"),
                CanaryEvidence::default(),
            );
        }
        Err(CanaryError::Syscall { stage, errno }) => {
            return refuse(
                inputs,
                0,
                true,
                format!("canary_issuance_failed:stage={stage},errno={errno}"),
                CanaryEvidence::default(),
            );
        }
    };
    // §5(f): the issuer loop yields 32 or errors — anything else is our
    // defect (loud), never a canary verdict.
    if truth.digests != CANARY_OPS {
        return Err(LiveError::Internal(format!(
            "canary fixture truth: issued {} digests, need {CANARY_OPS}",
            truth.digests
        )));
    }
    if truth.digest_len != 32 {
        return Err(LiveError::Internal(format!(
            "canary SHA-256 digest has {} bytes, expected 32",
            truth.digest_len
        )));
    }
    // P2B pre-live stamp: read once post-issuance, before any poll —
    // every poll stamp (and therefore `live_since`) follows it.
    let pre_stamp = clock_now()?;
    let deadline = Instant::now() + inputs.budgets.wait;
    let wait_start = Instant::now();
    let mut polls = PollState::new(final_link_retained(inputs.points, inputs.coverage));
    let mut last_route = CompletionRoute::Digest;
    let mut last_seen = 0u64;
    loop {
        if SIGINT_SEEN.load(Ordering::Relaxed) {
            let now = clock_now()?;
            inputs.progress.close(now);
            return Ok(CanaryOutcome::Interrupted {
                receipt: build_receipt(
                    inputs,
                    last_seen,
                    true,
                    None,
                    Some(format!("canary_interrupted:seen={last_seen}")),
                    CanaryEvidence {
                        route: last_route,
                        ..CanaryEvidence::default()
                    },
                ),
            });
        }
        if inputs.stop.load(Ordering::Relaxed) {
            let now = clock_now()?;
            inputs.progress.close(now);
            return Ok(CanaryOutcome::Stopped);
        }
        // Stamped before the read: whatever the read does not count yet
        // happened after the stamp, so a measured call never predates
        // `live_since`. The canary's own calls all precede `pre_stamp`.
        let stamp = clock_now()?;
        let (sample, tally) = polls.next(inputs.sensor, inputs.stop, inputs.own_tgid)?;
        let read_end = clock_now()?;
        last_seen = tally.counted();
        last_route = tally.route;
        match verdict_on_tally(&tally) {
            TallyVerdict::Refuse(reason) => {
                return refuse(
                    inputs,
                    tally.counted(),
                    true,
                    reason,
                    CanaryEvidence::from_tally(&tally),
                );
            }
            TallyVerdict::TotalsMissing => return Err(totals_missing()),
            TallyVerdict::Live => {
                // F5: a torn first poll can skip an unjoinable who row (the
                // tally tolerates it — re-read next poll), so a first-seen
                // 32 never declares alone: one immediate confirming re-read
                // must pass too. `live_since` stays the FIRST-seen stamp
                // (the 32nd call already happened — cumulative counts never
                // un-occur); a refusing confirm decides, an undecided one
                // keeps polling.
                let (_, confirm) = polls.next(inputs.sensor, inputs.stop, inputs.own_tgid)?;
                last_seen = confirm.counted();
                last_route = confirm.route;
                match verdict_on_tally(&confirm) {
                    TallyVerdict::Live if confirm.route != tally.route => {
                        return refuse(
                            inputs,
                            confirm.counted(),
                            true,
                            "canary_inconsistent_native_completion".to_owned(),
                            CanaryEvidence::from_tally(&confirm),
                        );
                    }
                    TallyVerdict::Live => {
                        // C1: the decision completes HERE, not at
                        // first-seen — a confirm landing at/after the
                        // deadline refuses R3 (post-deadline completion
                        // is a timeout even with an older stamp).
                        if Instant::now() >= deadline {
                            let elapsed_ms =
                                wait_start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                            return refuse(
                                inputs,
                                tally.counted(),
                                true,
                                format!(
                                    "canary_timeout:seen={},elapsed_ms={elapsed_ms}",
                                    tally.counted()
                                ),
                                CanaryEvidence::from_tally(&tally),
                            );
                        }
                        inputs.progress.enter(STAGE_LIVE, stamp);
                        inputs.progress.close(stamp);
                        return Ok(CanaryOutcome::Live {
                            receipt: build_receipt(
                                inputs,
                                tally.counted(),
                                true,
                                Some(stamp),
                                None,
                                CanaryEvidence::from_tally(&tally),
                            ),
                            boundary: boundary_from_sample(&sample, pre_stamp, stamp, read_end)?,
                        });
                    }
                    TallyVerdict::Refuse(reason) => {
                        return refuse(
                            inputs,
                            confirm.counted(),
                            true,
                            reason,
                            CanaryEvidence::from_tally(&confirm),
                        );
                    }
                    TallyVerdict::TotalsMissing => return Err(totals_missing()),
                    TallyVerdict::Incomplete => {}
                }
            }
            TallyVerdict::Incomplete => {}
        }
        if Instant::now() >= deadline {
            // Timeout end: a fresh terminal sample only ever refuses (C1).
            let elapsed_ms = wait_start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            let (_, terminal) = polls.next(inputs.sensor, inputs.stop, inputs.own_tgid)?;
            return timeout_end_verdict(inputs, &terminal, elapsed_ms);
        }
        let poll_ms = inputs.budgets.poll.as_millis().min(u128::from(u64::MAX)) as u64;
        super::sleep_tick(poll_ms.max(1), inputs.stop);
    }
}

/// Projects the first-seen live sample into the P2B boundary:
/// every who row's cumulative calls plus the totals. A live verdict
/// implies the totals row was present (the verdict checks it), so a
/// missing totals here is structural (loud), never a tear. The
/// pre-live stamp clamps strictly below `live_since`: normally the
/// post-issuance read already precedes every poll, and only a 1 ns
/// clock-granularity collision clamps.
fn boundary_from_sample(
    sample: &CanarySample,
    pre_stamp: u64,
    live_since: u64,
    read_end_ns: u64,
) -> Result<BoundarySample, LiveError> {
    let Some(totals_calls) = sample.totals_calls else {
        return Err(totals_missing());
    };
    Ok(BoundarySample {
        who: sample
            .who
            .iter()
            .map(|row| BoundaryWho {
                kh: row.key.kh,
                tgid: row.key.tgid,
                calls: row.val.calls,
            })
            .collect(),
        totals_calls,
        read_end_ns,
        pre_stamp_ns: pre_stamp.min(live_since.saturating_sub(1)),
    })
}

/// Timeout-end verdict on the window's terminal tally (C1): the terminal
/// sample may refuse outright (the immediate verdicts rechecked —
/// unreachable in practice, since they fire mid-loop, but the function
/// stays total) or map counts, but it NEVER declares live — its stamp
/// is post-deadline by construction. A terminal 32 is therefore R3
/// (`canary_timeout:seen=32,…` — R3/R12, exit 4), and no confirming
/// re-read runs here at all (a confirm is itself a declaration input,
/// and the terminal path takes none). Otherwise: sticky loss/error
/// evidence first (F6), then the count map.
fn timeout_end_verdict(
    inputs: &mut CanaryInputs<'_>,
    tally: &CanaryTally,
    elapsed_ms: u64,
) -> Result<CanaryOutcome, LiveError> {
    let evidence = CanaryEvidence::from_tally(tally);
    match verdict_on_tally(tally) {
        TallyVerdict::Refuse(reason) => refuse(inputs, tally.counted(), true, reason, evidence),
        TallyVerdict::TotalsMissing => Err(totals_missing()),
        TallyVerdict::Live => refuse(
            inputs,
            tally.counted(),
            true,
            format!(
                "canary_timeout:seen={},elapsed_ms={elapsed_ms}",
                tally.counted()
            ),
            evidence,
        ),
        TallyVerdict::Incomplete => timeout_count_verdict(inputs, tally, elapsed_ms),
    }
}

/// Terminal count mapping (F6): the loss/error counters are
/// cumulative/sticky — they never heal — so sticky evidence at timeout
/// decides R6/R10, never R1/R3. Only a clean short count maps to undercount
/// (1..31 → R1) or silence (0 → R3).
fn timeout_count_verdict(
    inputs: &mut CanaryInputs<'_>,
    tally: &CanaryTally,
    elapsed_ms: u64,
) -> Result<CanaryOutcome, LiveError> {
    let evidence = CanaryEvidence::from_tally(tally);
    if let JudgeDecision::Sticky(reason) = judge_full(tally) {
        return refuse(inputs, tally.counted(), true, reason, evidence);
    }
    if tally.counted() > 0 {
        refuse(
            inputs,
            tally.counted(),
            true,
            format!(
                "canary_undercount:seen={},expected={CANARY_OPS}",
                tally.counted()
            ),
            evidence,
        )
    } else {
        refuse(
            inputs,
            0,
            true,
            format!("canary_timeout:seen=0,elapsed_ms={elapsed_ms}"),
            evidence,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kryprobe_abi::kcrypto_agg::{
        KCTX_PROC, KFAM_SHASH, KFAM_SK, KOP_DEC, KOP_ENC, KRES_ERR, KWhoKey, VWho,
    };
    use kryprobe_privilege::bpfloader::PointStatus;
    use kryprobe_privilege::btf_resolve::{BtfError, CoreDrift, FamilyDarken, RouteDrift};
    use kryprobe_privilege::kcrypto_snapshot::{RowBytes, SnapshotRows, TotalsBytes};

    const OWN: u32 = 4242;
    const FOREIGN: u32 = 777;

    #[test]
    fn live_line_qualifies_the_library_origin_total() {
        // The journal total is measured from the library's later
        // session-entry clock, while boot `timing.json` owns the bare
        // `exec_to_live_ms` for the leg-entry origin — the line must
        // qualify its key (exact-name assert: a bare-key mutant fails)
        // while keeping the `kryprobe: live canary=` prefix the boot
        // distinguisher greps.
        let receipt = CanaryReceipt {
            seen: 32,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 9,
            expected_points: 9,
            digest_link: true,
            gaps: AttachGaps::default(),
            live_since_ns: Some(5_000),
            failure_reason: None,
            foreign_error_rows: 0,
            driven_agg_calls: 32,
            driven_who_calls: 32,
            ktot_gap: Some(0),
            own_tgid: OWN,
            progress: Vec::new(),
            exec_to_live_ms: Some(120),
        };
        assert_eq!(
            live_line(&receipt).as_deref(),
            Some("kryprobe: live canary=32/32 live_since_ns=5000 canary_exec_to_live_ms=120"),
        );
        // Refusals (no total) render nothing — `emit_live` stays silent.
        let mut refused = receipt;
        refused.live_since_ns = None;
        refused.exec_to_live_ms = None;
        assert_eq!(live_line(&refused), None);
    }

    fn alg_words(name: &[u8]) -> [u64; 16] {
        let mut bytes = [0u8; 128];
        let len = name.len().min(128);
        bytes[..len].copy_from_slice(&name[..len]);
        let mut words = [0u64; 16];
        for (i, word) in words.iter_mut().enumerate() {
            *word = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
        }
        words
    }

    fn sha256_words() -> [u64; 16] {
        alg_words(b"sha256")
    }

    fn view(
        fam: u8,
        op: u8,
        res: u8,
        alg: &[u64; 16],
        calls: u64,
        errors: u64,
        queued: u64,
    ) -> AggRowView {
        let drv = [0u64; 16];
        AggRowView {
            fam,
            op,
            res,
            ctx: KCTX_PROC,
            alg: *alg,
            kh: kh_of(fam, op, res, KCTX_PROC, alg, &drv),
            calls,
            ok: calls.saturating_sub(errors + queued),
            errors,
            queued,
        }
    }

    fn digest_view(calls: u64) -> AggRowView {
        view(
            KFAM_AHASH,
            KOP_DIGEST,
            KRES_OK,
            &sha256_words(),
            calls,
            0,
            0,
        )
    }

    fn who_row(kh: u64, tgid: u32, calls: u64) -> WhoSnapshot {
        WhoSnapshot {
            key: KWhoKey { kh, tgid, _pad: 0 },
            val: VWho {
                calls,
                ..VWho::default()
            },
            stack_ips: Vec::new(),
            first_errno: None,
            params: None,
        }
    }

    fn sample_of(
        rows: Vec<AggRowView>,
        totals_calls: Option<u64>,
        who: Vec<WhoSnapshot>,
    ) -> CanarySample {
        CanarySample {
            rows,
            totals_calls,
            who,
            who_drops: 0,
            qskip: 0,
            ring_drops: 0,
            overflow_identities: 0,
            ctx_overflow_identities: 0,
        }
    }

    fn clean_tally(own: u64, foreign: u64) -> (Vec<AggRowView>, Vec<WhoSnapshot>, CanaryTally) {
        let row = digest_view(own + foreign);
        let who = vec![who_row(row.kh, OWN, own), who_row(row.kh, FOREIGN, foreign)];
        let sample = sample_of(vec![row.clone()], Some(own + foreign), who.clone());
        let tally = tally_canary(&sample, OWN);
        (vec![row], who, tally)
    }

    // --- scripted seams -----------------------------------------------------

    fn script_row(
        fam: u8,
        op: u8,
        res: u8,
        name: &[u8],
        calls: u64,
        errors: u64,
        queued: u64,
    ) -> RowBytes {
        let out = kryprobe_testkit::kcrypto_rows::agg_row_bytes(
            kryprobe_testkit::kcrypto_rows::AggSpec {
                family: fam,
                op,
                result: res,
                ctx: KCTX_PROC,
                name,
                drv: b"",
                calls,
                bytes: 0,
                ok: calls.saturating_sub(errors + queued),
                errors,
                queued,
            },
        );
        RowBytes::new(out).expect("hand row")
    }

    fn script_totals(calls: u64) -> TotalsBytes {
        let out = kryprobe_testkit::kcrypto_rows::totals_row_bytes(calls, 0, 0);
        TotalsBytes::new(out).expect("hand totals")
    }

    fn script_snap(rows: Vec<RowBytes>, totals: Option<TotalsBytes>) -> SnapshotRows {
        SnapshotRows {
            rows,
            totals,
            idents: Vec::new(),
            overflow_identities: 0,
            ctx_overflow_identities: 0,
            drops: 0,
            monotonic_ns: 100,
            lagmax_ns: None,
        }
    }

    struct ScriptSensor {
        snaps: Vec<SnapshotRows>,
        whos: Vec<(Vec<WhoSnapshot>, u64)>,
        qskip: u64,
        polls: usize,
        barriers: Vec<u64>,
        /// Per-poll read stall (C1 tests land a confirm past the deadline).
        tick_stall: Vec<Duration>,
    }

    impl ScriptSensor {
        fn steady(snap: SnapshotRows, who: Vec<WhoSnapshot>) -> Self {
            Self {
                snaps: vec![snap],
                whos: vec![(who, 0)],
                qskip: 0,
                polls: 0,
                barriers: Vec::new(),
                tick_stall: Vec::new(),
            }
        }
    }

    impl SessionSensor for ScriptSensor {
        fn snapshot_tick(
            &mut self,
            barrier_id: u64,
            _stop: &AtomicBool,
        ) -> Result<SnapshotRows, LiveError> {
            self.barriers.push(barrier_id);
            if let Some(delay) = self.tick_stall.get(self.polls).copied() {
                std::thread::sleep(delay);
            }
            let snap = self.snaps[self.polls.min(self.snaps.len() - 1)].clone();
            self.polls += 1;
            Ok(snap)
        }

        fn kallsyms_text(&mut self) -> String {
            String::new()
        }

        fn snapshot_who(&mut self) -> Result<(Vec<WhoSnapshot>, u64), LiveError> {
            let idx = self.polls.saturating_sub(1).min(self.whos.len() - 1);
            Ok(self.whos[idx].clone())
        }

        fn snapshot_qskip(&mut self) -> Result<u64, LiveError> {
            Ok(self.qskip)
        }

        fn finish(
            &mut self,
        ) -> Result<kryprobe_privilege::kcrypto_backend::AggregateTerminalSample, LiveError>
        {
            panic!("canary gate never finishes the session")
        }

        fn cleanup(&mut self) -> Result<Option<kryprobe_privilege::drain::DrainStats>, LiveError> {
            Ok(None)
        }
    }

    struct ScriptIssuer(Result<CanaryTruth, CanaryError>);

    impl CanaryIssuer for ScriptIssuer {
        fn issue(&self) -> Result<CanaryTruth, CanaryError> {
            match &self.0 {
                Ok(truth) => Ok(*truth),
                Err(CanaryError::AlgRefused { alg }) => Err(CanaryError::AlgRefused { alg }),
                Err(CanaryError::Syscall { stage, errno }) => Err(CanaryError::Syscall {
                    stage,
                    errno: *errno,
                }),
            }
        }
    }

    fn ok_issuer() -> ScriptIssuer {
        ScriptIssuer(Ok(CanaryTruth {
            digests: CANARY_OPS,
            digest_len: 32,
        }))
    }

    fn coverage_validated() -> HookCoverage {
        let mut coverage = HookCoverage::default();
        coverage.core.ids.insert(DIGEST_HOOK.to_owned(), 424242);
        coverage
    }

    fn digest_point_attached() -> ConfiguredPoint {
        ConfiguredPoint {
            name: "kcrypto_ahash".to_owned(),
            load: PointStatus::Loaded {
                name: "kcrypto_ahash".to_owned(),
            },
            attach: Some(AttachOutcome::Attached),
        }
    }

    struct GateHarness {
        sensor: ScriptSensor,
        issuer: ScriptIssuer,
        points: Vec<ConfiguredPoint>,
        coverage: HookCoverage,
        stop: AtomicBool,
        progress: ReadinessProgress,
        budgets: CanaryBudgets,
        attached: usize,
        expected: usize,
    }

    impl GateHarness {
        fn new(sensor: ScriptSensor, issuer: ScriptIssuer) -> Self {
            Self {
                sensor,
                issuer,
                points: vec![digest_point_attached()],
                coverage: coverage_validated(),
                stop: AtomicBool::new(false),
                progress: ReadinessProgress::start(1_000_000, false),
                budgets: CanaryBudgets {
                    wait: Duration::from_millis(300),
                    poll: Duration::from_millis(5),
                },
                attached: 18,
                expected: 18,
            }
        }

        fn run(&mut self) -> Result<CanaryOutcome, LiveError> {
            // P2A3-1: serialize against SigintGuard's forced-flag window.
            let _held = SIGINT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            self.run_locked()
        }

        /// Gate run for callers already holding [`SIGINT_TEST_LOCK`]
        /// (the r4 test via [`SigintGuard`]).
        fn run_locked(&mut self) -> Result<CanaryOutcome, LiveError> {
            let mut inputs = CanaryInputs {
                sensor: &mut self.sensor,
                stop: &self.stop,
                points: &self.points,
                coverage: &self.coverage,
                issuer: &self.issuer,
                own_tgid: OWN,
                budgets: self.budgets,
                progress: &mut self.progress,
                attached_points: self.attached,
                expected_points: self.expected,
            };
            run_canary_phase(&mut inputs)
        }
    }

    /// Serializes gate runs against the process-global SIGINT witness
    /// (P2A3-1: without this, the r4 test's flag window races parallel
    /// gate tests that check the witness at loop top / sleep_tick).
    static SIGINT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Panic-safe SIGINT flag reset (the witness is process-global).
    /// Holds [`SIGINT_TEST_LOCK`] from set to drop, so no other gate
    /// test can observe the forced flag — callers must use
    /// [`GateHarness::run_locked`] (plain `run` would deadlock).
    struct SigintGuard {
        _held: std::sync::MutexGuard<'static, ()>,
    }

    impl SigintGuard {
        fn set() -> Self {
            let held = SIGINT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            SIGINT_SEEN.store(true, Ordering::Relaxed);
            Self { _held: held }
        }
    }

    impl Drop for SigintGuard {
        fn drop(&mut self) {
            SIGINT_SEEN.store(false, Ordering::Relaxed);
        }
    }

    fn live_script(own: u64, foreign: u64) -> (SnapshotRows, Vec<WhoSnapshot>) {
        let total = own + foreign;
        let snap = script_snap(
            vec![script_row(
                KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", total, 0, 0,
            )],
            Some(script_totals(total)),
        );
        let parsed = parse_snapshot_row(snap.rows[0].as_bytes()).expect("parse");
        let ParsedRow::Agg { kagg, .. } = parsed else {
            panic!("agg row");
        };
        let kh = kh_of(
            kagg.fam(),
            kagg.op(),
            kagg.res(),
            kagg.ctx(),
            &kagg.alg(),
            &kagg.drv(),
        );
        let who = vec![who_row(kh, OWN, own), who_row(kh, FOREIGN, foreign)];
        (snap, who)
    }

    fn refusal_reason(outcome: CanaryOutcome) -> String {
        match outcome {
            CanaryOutcome::Refused { receipt } => {
                assert_eq!(receipt.live_since_ns, None);
                receipt.failure_reason.expect("refusal reason")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    // --- alg matcher ----------------------------------------------------------

    #[test]
    fn alg_match_is_exact_sha256() {
        assert!(alg_is_canary(&sha256_words()));
        assert!(!alg_is_canary(&alg_words(b"sha256-generic")));
        assert!(!alg_is_canary(&alg_words(b"sha512")));
        assert!(!alg_is_canary(&alg_words(b"")));
        assert!(!alg_is_canary(&alg_words(b"sha25")));
        assert!(!alg_is_canary(&alg_words(b"SHA256")));
        assert!(!alg_is_canary(&alg_words(b"sha256 ")));
    }

    #[test]
    fn alg_match_ignores_bytes_past_nul_like_the_decoder() {
        // `cra_name` is NUL-terminated: bytes past the NUL never decode, so
        // they never count here either (same verdict as `name_from_words`).
        let mut words = sha256_words();
        words[0] |= 0x42 << 56;
        words[3] = 0xdead_beef;
        assert!(alg_is_canary(&words));
    }

    // --- R7 buckets -----------------------------------------------------------

    #[test]
    fn r7_attached_link_passes() {
        let coverage = coverage_validated();
        assert_eq!(
            digest_link_bucket(&[digest_point_attached()], &coverage),
            Ok(())
        );
    }

    #[test]
    fn r7_missing_bucket() {
        let mut coverage = HookCoverage::default();
        coverage.core.missing.push(DIGEST_HOOK.to_owned());
        assert_eq!(
            digest_link_bucket(&[digest_point_attached()], &coverage),
            Err(AttachBucket::Missing)
        );
    }

    #[test]
    fn r7_incompatible_bucket() {
        let mut coverage = HookCoverage::default();
        coverage.core.incompatible.push(CoreDrift {
            symbol: DIGEST_HOOK.to_owned(),
            reason: "prototype drift".to_owned(),
        });
        assert_eq!(
            digest_link_bucket(&[digest_point_attached()], &coverage),
            Err(AttachBucket::Incompatible)
        );
    }

    #[test]
    fn r7_darkened_wins_over_incompatible() {
        // Bring-up moves darkened hooks to `incompatible` AND records the
        // family — the bucket must name the family cause.
        let mut coverage = HookCoverage::default();
        coverage.core.incompatible.push(CoreDrift {
            symbol: DIGEST_HOOK.to_owned(),
            reason: "layout unproven: ahash".to_owned(),
        });
        coverage.darkened.push(FamilyDarken {
            family: CoreFamily::Ahash,
            reason: "ahash offsets unproven".to_owned(),
            error: BtfError::Io {
                detail: "test".to_owned(),
            },
        });
        assert_eq!(
            digest_link_bucket(&[digest_point_attached()], &coverage),
            Err(AttachBucket::Darkened)
        );
    }

    #[test]
    fn r7_validated_without_a_link_is_unobserved() {
        let coverage = coverage_validated();
        // Point absent entirely.
        assert_eq!(
            digest_link_bucket(&[], &coverage),
            Err(AttachBucket::Unobserved)
        );
        // Loaded but the link failed.
        let failed = ConfiguredPoint {
            name: "kcrypto_ahash".to_owned(),
            load: PointStatus::Loaded {
                name: "kcrypto_ahash".to_owned(),
            },
            attach: Some(AttachOutcome::Failed {
                detail: "link refused".to_owned(),
            }),
        };
        assert_eq!(
            digest_link_bucket(&[failed], &coverage),
            Err(AttachBucket::Unobserved)
        );
        // Skipped at load.
        let skipped = ConfiguredPoint {
            name: "kcrypto_ahash".to_owned(),
            load: PointStatus::Missing {
                name: "kcrypto_ahash".to_owned(),
            },
            attach: None,
        };
        assert_eq!(
            digest_link_bucket(&[skipped], &coverage),
            Err(AttachBucket::Unobserved)
        );
        // Inconsistent coverage (no bucket at all): unprovable, not missing.
        assert_eq!(
            digest_link_bucket(&[digest_point_attached()], &HookCoverage::default()),
            Err(AttachBucket::Unobserved)
        );
    }

    // --- tally ------------------------------------------------------------------

    #[test]
    fn tally_counts_only_the_exact_set() {
        let sha256 = sha256_words();
        let rows = vec![
            view(KFAM_AHASH, KOP_DIGEST, KRES_OK, &sha256, 32, 0, 0),
            // Same op/family, other spelling: not counted.
            view(
                KFAM_AHASH,
                KOP_DIGEST,
                KRES_OK,
                &alg_words(b"sha512"),
                7,
                0,
                0,
            ),
            // Same family/alg, other op: not counted.
            view(KFAM_AHASH, KOP_FINAL, KRES_OK, &sha256, 5, 0, 0),
            // Same op/alg, other family: not counted.
            view(KFAM_SHASH, KOP_DIGEST, KRES_OK, &sha256, 9, 0, 0),
        ];
        let total: u64 = rows.iter().map(|row| row.calls).sum();
        let who: Vec<WhoSnapshot> = rows
            .iter()
            .map(|row| who_row(row.kh, OWN, row.calls))
            .collect();
        let sample = sample_of(rows.clone(), Some(total), who);
        let tally = tally_canary(&sample, OWN);
        assert_eq!(tally.driven_rows, 1);
        assert_eq!(tally.own_digest, 32);
        assert_eq!(tally.driven_agg_calls, 32);
        assert_eq!(tally.driven_who_calls, 32);
        assert!(tally.driven_all_ok);
        // The shash row is the canary's own sync dispatch (exempt); the
        // wrong-spelling digest row and the final row are R5b scope (final
        // preempts as R5a only in the pure digest==0 shape).
        assert_eq!(tally.own_final, 5);
        assert_eq!(
            tally.wrong_family,
            vec![(KFAM_AHASH, KOP_DIGEST, 7), (KFAM_AHASH, KOP_FINAL, 5)]
        );
    }

    #[test]
    fn tally_ambient_rows_are_verdict_immune() {
        // 674K foreign calls on the counted row: the verdict count stays
        // own-scoped while reconcile still spans every tgid.
        let (_rows, _who, tally) = clean_tally(32, 674_000);
        assert_eq!(tally.own_digest, 32);
        assert_eq!(tally.driven_agg_calls, 674_032);
        assert_eq!(tally.driven_who_calls, 674_032);
        assert!(tally.driven_all_ok);
        assert_eq!(tally.ktot_gap, Some(0));
        assert!(tally.wrong_family.is_empty());
    }

    #[test]
    fn tally_gap_none_on_skew() {
        let (rows, who, _) = clean_tally(32, 0);
        // Reverse skew (totals < sum — torn non-atomic walks): no gap value
        // (tallied as evidence; terminal-confirmed, not verdict input).
        let sample = sample_of(rows.clone(), Some(31), who.clone());
        let tally = tally_canary(&sample, OWN);
        assert_eq!(tally.ktot_gap, None);
        assert!(tally.totals_present);
    }

    #[test]
    fn r6_overflow_accumulates_across_polls() {
        // Overflow records are consumed per drain window: a poll-1 loss
        // must still refuse at poll 2 even though poll 2 reads clean.
        let (mut snap1, who1) = live_script(31, 0);
        snap1.overflow_identities = 1;
        let (snap2, who2) = live_script(32, 0);
        let mut sensor = ScriptSensor::steady(snap1.clone(), who1.clone());
        sensor.snaps = vec![snap1, snap2];
        sensor.whos = vec![(who1, 0), (who2, 0)];
        let mut harness = GateHarness::new(sensor, ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_loss:ring_drops=0,who_drops=0,qskip=0,overflow=1,ctx_overflow=0"
        );
    }

    #[test]
    fn tally_r5b_scope_excludes_setup_teardown() {
        let sha256 = sha256_words();
        let digest = digest_view(32);
        let alloc = view(KFAM_AHASH, KOP_ALLOC, KRES_OK, &sha256, 2, 0, 0);
        let destroy = view(KFAM_AHASH, KOP_DESTROY, KRES_OK, &sha256, 2, 0, 0);
        let rows = vec![digest.clone(), alloc.clone(), destroy.clone()];
        let total: u64 = rows.iter().map(|row| row.calls).sum();
        let who = vec![
            who_row(digest.kh, OWN, 32),
            who_row(alloc.kh, OWN, 2),
            who_row(destroy.kh, OWN, 2),
        ];
        let sample = sample_of(rows, Some(total), who);
        let tally = tally_canary(&sample, OWN);
        assert_eq!(tally.own_digest, 32);
        assert!(tally.wrong_family.is_empty());
    }

    #[test]
    fn tally_measured_own_shape_is_r5b_exempt() {
        // Regression pin for the lane-measured shape (7.3.8): every AF_ALG
        // single-shot digest fires ahash in-process, the same op surfaces
        // through the sync-shash dispatch (run-dependently digest×32 or
        // finup×64), and the bind lands on `any` — all own rows are the
        // canary itself. The whole shash dispatch family is exempt.
        use kryprobe_abi::kcrypto_agg::{KFAM_ANY, KOP_FINUP, KOP_INIT, KOP_UPDATE};
        let sha256 = sha256_words();
        let digest = digest_view(32);
        let shash_digest = view(KFAM_SHASH, KOP_DIGEST, KRES_OK, &sha256, 32, 0, 0);
        let shash_finup = view(KFAM_SHASH, KOP_FINUP, KRES_OK, &sha256, 64, 0, 0);
        let shash_update = view(KFAM_SHASH, KOP_UPDATE, KRES_OK, &sha256, 3, 0, 0);
        let shash_final = view(KFAM_SHASH, KOP_FINAL, KRES_OK, &sha256, 3, 0, 0);
        let shash_init = view(KFAM_SHASH, KOP_INIT, KRES_OK, &sha256, 3, 0, 0);
        let alloc = view(KFAM_ANY, KOP_ALLOC, KRES_OK, &sha256, 1, 0, 0);
        let rows = vec![
            digest.clone(),
            shash_digest.clone(),
            shash_finup.clone(),
            shash_update.clone(),
            shash_final.clone(),
            shash_init.clone(),
            alloc.clone(),
        ];
        let total: u64 = rows.iter().map(|row| row.calls).sum();
        let who = vec![
            who_row(digest.kh, OWN, 32),
            who_row(shash_digest.kh, OWN, 32),
            who_row(shash_finup.kh, OWN, 64),
            who_row(shash_update.kh, OWN, 3),
            who_row(shash_final.kh, OWN, 3),
            who_row(shash_init.kh, OWN, 3),
            who_row(alloc.kh, OWN, 1),
        ];
        let sample = sample_of(rows, Some(total), who);
        let tally = tally_canary(&sample, OWN);
        assert_eq!(tally.own_digest, 32);
        assert!(tally.wrong_family.is_empty());
    }

    #[test]
    fn tally_r5b_scope_flags_wrong_route_rows() {
        let digest = digest_view(32);
        let sk = view(KFAM_SK, KOP_ENC, KRES_OK, &alg_words(b"cbc(aes)"), 4, 0, 0);
        let rows = vec![digest.clone(), sk.clone()];
        let total: u64 = rows.iter().map(|row| row.calls).sum();
        let who = vec![who_row(digest.kh, OWN, 32), who_row(sk.kh, OWN, 4)];
        let sample = sample_of(rows, Some(total), who);
        let tally = tally_canary(&sample, OWN);
        assert_eq!(tally.wrong_family, vec![(KFAM_SK, KOP_ENC, 4)]);
    }

    #[test]
    fn exemption_matrix_pins_alg_result_and_count() {
        // I5: the full fam × op × alg × result × calls matrix over the
        // exemption predicate — no wrong own row hides. The expected
        // exempt shapes are hardcoded below (independent of the
        // implementation's match arms); everything else refuses R5b.
        use kryprobe_abi::kcrypto_agg::{
            KFAM_AEAD, KFAM_AKCIPHER, KFAM_ANY, KFAM_RNG, KOP_ALLOC, KOP_DEC, KOP_DESTROY, KOP_ENC,
            KOP_FINUP, KOP_INIT, KOP_RESET, KOP_UPDATE,
        };
        let sha256 = sha256_words();
        let sha512 = alg_words(b"sha512");
        let fams = [
            KFAM_ANY,
            KFAM_SK,
            KFAM_AEAD,
            KFAM_AHASH,
            KFAM_SHASH,
            KFAM_AKCIPHER,
            KFAM_RNG,
            99,
        ];
        let ops = [
            KOP_ALLOC,
            KOP_DESTROY,
            KOP_ENC,
            KOP_DEC,
            KOP_DIGEST,
            KOP_FINUP,
            KOP_UPDATE,
            KOP_FINAL,
            KOP_INIT,
            KOP_RESET,
        ];
        // Hardcoded exempt (fam, op) shapes: the counted set + the whole
        // shash dispatch family + setup/teardown rows.
        let dispatch = [KOP_DIGEST, KOP_FINUP, KOP_UPDATE, KOP_FINAL, KOP_INIT];
        let setup = [
            (KFAM_ANY, KOP_ALLOC),
            (KFAM_AHASH, KOP_ALLOC),
            (KFAM_AHASH, KOP_DESTROY),
            (KFAM_ANY, KOP_DESTROY),
        ];
        for fam in fams {
            for op in ops {
                let shape_exempt = (fam, op) == (KFAM_AHASH, KOP_DIGEST)
                    || (fam == KFAM_SHASH && dispatch.contains(&op))
                    || setup.contains(&(fam, op));
                // Baseline: sha256/ok/1 call — exempt exactly on shape.
                assert_eq!(
                    canary_own_shape_exempt(fam, op, KRES_OK, &sha256, 1),
                    shape_exempt,
                    "fam={fam} op={op} baseline"
                );
                if !shape_exempt {
                    continue;
                }
                let counted = (fam, op) == (KFAM_AHASH, KOP_DIGEST);
                let bound = if counted {
                    u64::MAX
                } else if setup.contains(&(fam, op)) {
                    CANARY_SETUP_ROW_MAX_CALLS
                } else {
                    CANARY_DISPATCH_ROW_MAX_CALLS
                };
                // Wrong alg never exempts (the I5 hole: a healthy 32 plus
                // an own wrong-alg setup row used to pass).
                assert!(
                    !canary_own_shape_exempt(fam, op, KRES_OK, &sha512, 1),
                    "fam={fam} op={op} wrong-alg"
                );
                // Non-ok results exempt only the counted shape (R10 owns
                // counted errors; setup/dispatch errors are R5b scope).
                assert_eq!(
                    canary_own_shape_exempt(fam, op, KRES_ERR, &sha256, 1),
                    counted,
                    "fam={fam} op={op} err-result"
                );
                // Count bounds (counted shape unbounded — R1/R2/R3 own it).
                if !counted {
                    assert!(
                        canary_own_shape_exempt(fam, op, KRES_OK, &sha256, bound),
                        "fam={fam} op={op} at bound={bound}"
                    );
                    assert!(
                        !canary_own_shape_exempt(fam, op, KRES_OK, &sha256, bound + 1),
                        "fam={fam} op={op} over bound={bound}"
                    );
                }
            }
        }
        // Adversarial pins (exact-threat shapes, readable in failures).
        assert!(!canary_own_shape_exempt(
            KFAM_AHASH, KOP_ALLOC, KRES_OK, &sha512, 1
        ));
        assert!(!canary_own_shape_exempt(
            KFAM_AHASH,
            KOP_DESTROY,
            KRES_OK,
            &sha256,
            CANARY_SETUP_ROW_MAX_CALLS + 1
        ));
        assert!(!canary_own_shape_exempt(
            KFAM_SHASH,
            KOP_FINUP,
            KRES_OK,
            &sha256,
            CANARY_DISPATCH_ROW_MAX_CALLS + 1
        ));
        assert!(canary_own_shape_exempt(
            KFAM_SHASH,
            KOP_FINUP,
            KRES_OK,
            &sha256,
            CANARY_DISPATCH_ROW_MAX_CALLS
        ));
        // The counted shape stays exempt on alg alone (R10/R1/R2/R3 own
        // its verdicts — never R5b).
        assert!(canary_own_shape_exempt(
            KFAM_AHASH,
            KOP_DIGEST,
            KRES_ERR,
            &sha256,
            u64::MAX
        ));
    }

    // --- gate: live ---------------------------------------------------------------

    #[test]
    fn live_32_with_ambient_receipt_shape() {
        let (snap, who) = live_script(32, 674_000);
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        let CanaryOutcome::Live { receipt, boundary } = outcome else {
            panic!("expected live, got {outcome:?}");
        };
        assert_eq!(receipt.seen, 32);
        assert_eq!(receipt.expected, 32);
        assert_eq!(receipt.family, "ahash");
        assert_eq!(receipt.op, "digest");
        assert_eq!(receipt.alg, "sha256");
        assert!(receipt.digest_link);
        assert_eq!(receipt.attached_points, 18);
        assert_eq!(receipt.expected_points, 18);
        assert_eq!(receipt.gaps.families_darkened, 0);
        let live_since = receipt.live_since_ns.expect("live_since set");
        assert!(live_since > 0);
        assert_eq!(receipt.failure_reason, None);
        assert!(receipt.exec_to_live_ms.is_some());
        let states: Vec<&str> = receipt.progress.iter().map(|span| span.state).collect();
        assert_eq!(states, vec![STAGE_CANARY, STAGE_LIVE]);
        // Canary barriers live in the reserved top range (ticks count up
        // from 1 — the two never share an id within the drain's life).
        assert!(!harness.sensor.barriers.is_empty());
        assert!(
            harness
                .sensor
                .barriers
                .iter()
                .all(|id| *id > u64::MAX - 10_000),
            "barriers: {:?}",
            harness.sensor.barriers
        );
        // F2 + F10 decision evidence rides the receipt (always
        // present, even at zero — a live verdict's failure_reason is
        // null, so the evidence is the receipt's verdict proof).
        assert_eq!(receipt.foreign_error_rows, 0);
        assert_eq!(receipt.driven_agg_calls, 674_032);
        assert_eq!(receipt.driven_who_calls, 674_032);
        assert_eq!(receipt.ktot_gap, Some(0));
        // The boundary is the first-seen sample: own + foreign who
        // rows plus the totals, stamped strictly pre-live.
        assert_eq!(boundary.totals_calls, 674_032);
        let mut pairs: Vec<(u32, u64)> = boundary
            .who
            .iter()
            .map(|row| (row.tgid, row.calls))
            .collect();
        pairs.sort();
        assert_eq!(pairs, vec![(FOREIGN, 674_000), (OWN, 32)]);
        assert!(
            boundary.pre_stamp_ns < live_since,
            "pre-live stamp precedes live_since"
        );
    }

    #[test]
    fn live_ignores_torn_gap_and_reconcile() {
        // Non-atomic walks can tear on any poll under load (round-1
        // strict-judge experiment, uncommitted artifact): a skewed gap
        // AND a who/agg mismatch with own==32 and clean direct counters
        // still declares live — gap + reconcile stay evidence-only
        // (P2B-NOTES), never verdict inputs.
        let snap = script_snap(
            vec![script_row(
                KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 40, 0, 0,
            )],
            Some(script_totals(39)),
        );
        let parsed = parse_snapshot_row(snap.rows[0].as_bytes()).expect("parse");
        let ParsedRow::Agg { kagg, .. } = parsed else {
            panic!("agg row");
        };
        let kh = kh_of(
            kagg.fam(),
            kagg.op(),
            kagg.res(),
            kagg.ctx(),
            &kagg.alg(),
            &kagg.drv(),
        );
        let mut harness = GateHarness::new(
            ScriptSensor::steady(snap, vec![who_row(kh, OWN, 32)]),
            ok_issuer(),
        );
        let outcome = harness.run().expect("gate runs");
        assert!(
            matches!(outcome, CanaryOutcome::Live { .. }),
            "torn derived reads must not veto, got {outcome:?}"
        );
        // First-seen 32 + the F5 confirming re-read (no full wait).
        assert_eq!(harness.sensor.polls, 2);
    }

    #[test]
    fn confirming_reread_catches_a_torn_first_poll() {
        // F5: poll 1 shows a clean 32 while its who walk tore past a
        // brand-new row (the unjoinable who row is skipped, not
        // verdict-visible); the confirming re-read joins it and refuses R5b
        // instead of declaring live.
        let snap2 = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 32, 0, 0),
                script_row(KFAM_SK, KOP_ENC, KRES_OK, b"cbc(aes)", 5, 0, 0),
            ],
            Some(script_totals(37)),
        );
        let mut khs = Vec::new();
        for row in &snap2.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        // Poll 1: agg has not seen the sk row yet — its who row dangles.
        let snap1 = script_snap(
            vec![script_row(
                KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 32, 0, 0,
            )],
            Some(script_totals(32)),
        );
        let who1 = vec![who_row(khs[0], OWN, 32), who_row(khs[1], OWN, 5)];
        let who2 = vec![who_row(khs[0], OWN, 32), who_row(khs[1], OWN, 5)];
        let mut sensor = ScriptSensor::steady(snap1.clone(), who1.clone());
        sensor.snaps = vec![snap1, snap2];
        sensor.whos = vec![(who1, 0), (who2, 0)];
        let mut harness = GateHarness::new(sensor, ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_wrong_family:family=skcipher,op=encrypt,n=5"
        );
        assert_eq!(harness.sensor.polls, 2, "first poll + confirming re-read");
    }

    #[test]
    fn persistent_unjoinable_who_never_counts() {
        // C2 proof pin (P3/P5): phantom own-who rows that join NO agg
        // row — the shape a silently-spilled canary op would take —
        // never count toward the verdict: the gate burns the wait at
        // own==0 and refuses R3, never live. (Persistent absence is
        // loss-or-nothing, never a tear that heals into live.)
        let drv = [0u64; 16];
        let phantom_kh = kh_of(
            KFAM_AHASH,
            KOP_DIGEST,
            KRES_OK,
            KCTX_PROC,
            &sha256_words(),
            &drv,
        );
        let snap = script_snap(Vec::new(), Some(script_totals(0)));
        let who = vec![who_row(phantom_kh, OWN, CANARY_OPS)];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        let reason = refusal_reason(outcome);
        assert!(
            reason.starts_with("canary_timeout:seen=0,elapsed_ms="),
            "unjoinable phantoms must not count, got: {reason}"
        );
        assert!(
            harness.sensor.polls > 2,
            "the gate waits (never declares) on phantoms"
        );
    }

    #[test]
    fn undecided_confirm_keeps_polling_and_keeps_pass_stamp() {
        // P2A2-2: poll 1 sees a clean 32 (first-seen), the confirming
        // re-read sees a torn 31 (Incomplete — undecided, not a
        // refusal), polling continues; a later 32 + clean confirm
        // declares live. live_since stays the declaring pass's stamp
        // (never the confirm's, never the future).
        let (snap32a, who32a) = live_script(32, 0);
        let (snap31, who31) = live_script(31, 0);
        let (snap32b, who32b) = live_script(32, 0);
        let mut sensor = ScriptSensor::steady(snap32a.clone(), who32a.clone());
        sensor.snaps = vec![snap32a, snap31, snap32b];
        sensor.whos = vec![(who32a, 0), (who31, 0), (who32b, 0)];
        let mut harness = GateHarness::new(sensor, ok_issuer());
        let outcome = harness.run().expect("gate runs");
        let receipt = match outcome {
            CanaryOutcome::Live { receipt, .. } => receipt,
            other => panic!("torn confirm must keep polling to live, got {other:?}"),
        };
        assert_eq!(
            harness.sensor.polls, 4,
            "first + torn confirm + re-seen + confirm"
        );
        let live_since = receipt.live_since_ns.expect("live pins live_since");
        let live_span = receipt
            .progress
            .iter()
            .find(|span| span.state == STAGE_LIVE)
            .expect("live span");
        // Same t0/clock domain as the spans (harness t0_ns = 1_000_000):
        // the stamp precedes live-span entry — no future stamp, no
        // confirm stamp leaking in.
        assert!(
            live_since.saturating_sub(1_000_000) / 1_000_000 <= live_span.entered_ms,
            "live_since {live_since} vs live entered {}",
            live_span.entered_ms
        );
    }

    // --- gate: refusals ---------------------------------------------------------------

    #[test]
    fn r1_partial_count_is_undercount() {
        let (snap, who) = live_script(31, 0);
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_undercount:seen=31,expected=32"
        );
    }

    #[test]
    fn r2_overcount_refuses_without_waiting() {
        let (snap, who) = live_script(33, 0);
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        harness.budgets.wait = Duration::from_secs(30);
        let start = Instant::now();
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_overcount:seen=33,expected=32"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "overcount is cumulative — no full wait"
        );
    }

    #[test]
    fn r2_overcount_after_partial_progress() {
        let (snap31, who31) = live_script(31, 0);
        let (snap33, who33) = live_script(33, 0);
        let mut sensor = ScriptSensor::steady(snap31, who31.clone());
        sensor.snaps = vec![sensor.snaps[0].clone(), snap33];
        sensor.whos = vec![(who31, 0), (who33, 0)];
        let mut harness = GateHarness::new(sensor, ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_overcount:seen=33,expected=32"
        );
    }

    #[test]
    fn r3_silence_is_timeout() {
        let snap = script_snap(Vec::new(), Some(script_totals(0)));
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, Vec::new()), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        let reason = refusal_reason(outcome);
        assert!(
            reason.starts_with("canary_timeout:seen=0,elapsed_ms="),
            "reason: {reason}"
        );
    }

    #[test]
    fn terminal_32_is_r3_never_live() {
        // C1 (direct): the timeout-end verdict on a clean terminal 32
        // refuses R3 — the terminal sample may refuse or map counts,
        // never declare live. No confirming re-read runs (the sensor
        // stays untouched).
        let (_rows, _who, tally) = clean_tally(CANARY_OPS, 0);
        assert_eq!(tally.own_digest, CANARY_OPS);
        assert!(matches!(verdict_on_tally(&tally), TallyVerdict::Live));
        let (snap, who) = live_script(CANARY_OPS, 0);
        let mut sensor = ScriptSensor::steady(snap, who);
        let issuer = ok_issuer();
        let points = vec![digest_point_attached()];
        let coverage = coverage_validated();
        let stop = AtomicBool::new(false);
        let mut progress = ReadinessProgress::start(1_000_000, false);
        progress.enter(STAGE_CANARY, 2_000_000);
        let mut inputs = CanaryInputs {
            sensor: &mut sensor,
            stop: &stop,
            points: &points,
            coverage: &coverage,
            issuer: &issuer,
            own_tgid: OWN,
            budgets: CanaryBudgets {
                wait: Duration::from_millis(300),
                poll: Duration::from_millis(5),
            },
            progress: &mut progress,
            attached_points: 18,
            expected_points: 18,
        };
        let outcome = timeout_end_verdict(&mut inputs, &tally, 30_000).expect("terminal refuses");
        assert_eq!(
            refusal_reason(outcome),
            "canary_timeout:seen=32,elapsed_ms=30000"
        );
        assert_eq!(sensor.polls, 0, "terminal takes no confirming read");
    }

    #[test]
    fn post_deadline_32_end_to_end_is_r3() {
        // C1 (end to end): a zero budget means the very first poll is
        // already past the deadline — the terminal sample's 32 refuses
        // R3 with seen=32, never declares live.
        let empty = script_snap(Vec::new(), Some(script_totals(0)));
        let (snap32, who32) = live_script(CANARY_OPS, 0);
        let mut sensor = ScriptSensor::steady(empty, Vec::new());
        sensor.snaps = vec![sensor.snaps[0].clone(), snap32];
        sensor.whos = vec![(Vec::new(), 0), (who32, 0)];
        let mut harness = GateHarness::new(sensor, ok_issuer());
        harness.budgets.wait = Duration::ZERO;
        let outcome = harness.run().expect("gate runs");
        let reason = refusal_reason(outcome);
        assert!(
            reason.starts_with("canary_timeout:seen=32,elapsed_ms="),
            "post-deadline 32 is R3, got: {reason}"
        );
        assert_eq!(harness.sensor.polls, 2, "one poll + terminal sample");
    }

    #[test]
    fn confirm_after_deadline_is_r3() {
        // C1 (mid-loop audit): the first poll sees a clean 32 instantly
        // (first-seen stamp pre-deadline), but the confirming re-read
        // stalls past the deadline — the decision completes post-deadline
        // and refuses R3, even though the stamp itself is old.
        let (snap32, who32) = live_script(CANARY_OPS, 0);
        let mut sensor = ScriptSensor::steady(snap32, who32);
        sensor.tick_stall = vec![Duration::ZERO, Duration::from_millis(150)];
        let mut harness = GateHarness::new(sensor, ok_issuer());
        harness.budgets.wait = Duration::from_millis(50);
        let outcome = harness.run().expect("gate runs");
        let reason = refusal_reason(outcome);
        assert!(
            reason.starts_with("canary_timeout:seen=32,elapsed_ms="),
            "confirm-after-deadline is R3, got: {reason}"
        );
        assert_eq!(harness.sensor.polls, 2, "first-seen + stalled confirm");
    }

    #[test]
    fn r6_loss_at_timeout_beats_undercount_and_silence() {
        // F6: sticky loss with a short (or zero) count refuses R6 at
        // timeout — never R1/R3 over loss evidence.
        for own in [31u64, 0] {
            let (mut snap, who) = live_script(own, 0);
            snap.drops = 2;
            let sensor = ScriptSensor::steady(snap, who);
            let mut harness = GateHarness::new(sensor, ok_issuer());
            let outcome = harness.run().expect("gate runs");
            assert_eq!(
                refusal_reason(outcome),
                "canary_loss:ring_drops=2,who_drops=0,qskip=0,overflow=0,ctx_overflow=0",
                "own={own}"
            );
        }
    }

    #[test]
    fn r10_own_error_rows_at_timeout_beat_undercount() {
        // F6: an OWN-joined driven err row with a short count (30 ok
        // + 1 err = 31 own calls) refuses R10 at timeout — sticky
        // own-error evidence, not R1.
        let total = 31u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 30, 0, 0),
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_ERR, b"sha256", 1, 1, 0),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        let who = vec![who_row(khs[0], OWN, 30), who_row(khs[1], OWN, 1)];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert_eq!(refusal_reason(outcome), "canary_error_rows:count=1");
    }

    #[test]
    fn r10_foreign_error_rows_at_timeout_yield_r1_with_evidence() {
        // F2: a FOREIGN-attributed driven err row (the count stays
        // short) refuses R1 undercount at timeout — foreign errors
        // are evidence-only, never R10. The refusal receipt keeps
        // the foreign evidence count.
        let total = 36u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 31, 0, 0),
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_ERR, b"sha256", 5, 5, 0),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        let who = vec![who_row(khs[0], OWN, 31), who_row(khs[1], FOREIGN, 5)];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        match outcome {
            CanaryOutcome::Refused { receipt } => {
                assert_eq!(
                    receipt.failure_reason.as_deref(),
                    Some("canary_undercount:seen=31,expected=32")
                );
                assert_eq!(receipt.foreign_error_rows, 1);
                assert_eq!(receipt.driven_agg_calls, 36);
                assert_eq!(receipt.driven_who_calls, 36);
            }
            other => panic!("short count with foreign errors is R1, got {other:?}"),
        }
    }

    #[test]
    fn r4_sigint_is_interrupted_with_seen() {
        let (snap, who) = live_script(31, 0);
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let _guard = SigintGuard::set();
        // run_locked: the guard already holds SIGINT_TEST_LOCK (run would deadlock).
        let outcome = harness.run_locked().expect("gate runs");
        match outcome {
            CanaryOutcome::Interrupted { receipt } => {
                assert_eq!(receipt.live_since_ns, None);
                assert_eq!(
                    receipt.failure_reason.as_deref(),
                    Some("canary_interrupted:seen=0")
                );
            }
            other => panic!("expected interruption, got {other:?}"),
        }
    }

    #[test]
    fn r5a_final_shape_short_circuits() {
        // el9 5.14 shape (faithful simulation of the measured evidence:
        // digest 0/32, final 32/32 own): immediate refuse, no full wait.
        let total = 32u64;
        let snap = script_snap(
            vec![script_row(
                KFAM_AHASH, KOP_FINAL, KRES_OK, b"sha256", total, 0, 0,
            )],
            Some(script_totals(total)),
        );
        let parsed = parse_snapshot_row(snap.rows[0].as_bytes()).expect("parse");
        let ParsedRow::Agg { kagg, .. } = parsed else {
            panic!("agg row");
        };
        let kh = kh_of(
            kagg.fam(),
            kagg.op(),
            kagg.res(),
            kagg.ctx(),
            &kagg.alg(),
            &kagg.drv(),
        );
        let mut harness = GateHarness::new(
            ScriptSensor::steady(snap, vec![who_row(kh, OWN, 32)]),
            ok_issuer(),
        );
        harness.budgets.wait = Duration::from_secs(30);
        let start = Instant::now();
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_shape_final:digest=0,final=32"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "R5a short-circuits the wait"
        );
    }

    /// One synthetic per-CPU-merged runtime read. A row carries one
    /// process and native operation; keys use the actual ABI hasher.
    fn native_script(rows: &[(u8, u8, u64, u32)]) -> (SnapshotRows, Vec<WhoSnapshot>) {
        let mut agg = Vec::new();
        let mut who = Vec::new();
        let mut total = 0;
        for &(op, result, calls, tgid) in rows {
            let r = script_row(
                KFAM_AHASH,
                op,
                result,
                b"sha256",
                calls,
                if result == KRES_ERR { calls } else { 0 },
                0,
            );
            let ParsedRow::Agg { kagg, .. } = parse_snapshot_row(r.as_bytes()).unwrap() else {
                panic!("aggregate fixture")
            };
            let kh = kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            );
            agg.push(r);
            who.push(who_row(kh, tgid, calls));
            total += calls;
        }
        (script_snap(agg, Some(script_totals(total))), who)
    }

    fn final_harness(rows: &[(u8, u8, u64, u32)]) -> GateHarness {
        let (sample, who) = native_script(rows);
        let mut h = GateHarness::new(ScriptSensor::steady(sample, who), ok_issuer());
        h.budgets.wait = Duration::from_millis(30);
        h.coverage
            .route
            .ids
            .insert("crypto_ahash_final".into(), 203);
        h.points.push(ConfiguredPoint {
            name: "kcrypto_ahashfinal".into(),
            load: PointStatus::Loaded {
                name: "kcrypto_ahashfinal".into(),
            },
            attach: Some(AttachOutcome::Attached),
        });
        h
    }

    #[test]
    fn exact_verified_final_route_gates_and_names_the_observed_operation() {
        use kryprobe_abi::kcrypto_agg::{KOP_INIT, KOP_UPDATE};
        for prefix in [false, true] {
            let mut rows = vec![(KOP_FINAL, KRES_OK, 32, OWN)];
            if prefix {
                rows.extend([(KOP_INIT, KRES_OK, 32, OWN), (KOP_UPDATE, KRES_OK, 32, OWN)]);
            }
            // A distinct foreign-only digest must neither disqualify nor count.
            rows.push((KOP_DIGEST, KRES_OK, 210, FOREIGN));
            let mut h = final_harness(&rows);
            match h.run().unwrap() {
                CanaryOutcome::Live { receipt, .. } => {
                    assert_eq!(receipt.op, "final");
                    assert_eq!(receipt.seen, 32);
                    assert_eq!(receipt.driven_agg_calls, 32);
                    assert_eq!(receipt.driven_who_calls, 32);
                    assert_eq!(h.sensor.polls, 2);
                }
                _ => panic!("an exclusive fully qualified final route must gate"),
            }
        }
    }

    #[test]
    fn final_route_short_loss_mixed_and_foreign_are_not_live() {
        use kryprobe_abi::kcrypto_agg::KOP_UPDATE;
        for (rows, reason) in [
            (
                vec![(KOP_FINAL, KRES_OK, 31, OWN)],
                "canary_undercount:seen=31",
            ),
            (
                vec![(KOP_FINAL, KRES_OK, 33, OWN)],
                "canary_overcount:seen=33",
            ),
            (
                vec![(KOP_FINAL, KRES_OK, 32, FOREIGN)],
                "canary_timeout:seen=0",
            ),
            (
                vec![
                    (KOP_FINAL, KRES_OK, 16, OWN),
                    (KOP_DIGEST, KRES_OK, 16, OWN),
                ],
                "canary_wrong_family:",
            ),
            (
                vec![(KOP_FINAL, KRES_ERR, 32, OWN)],
                "canary_error_rows:count=1",
            ),
            (
                vec![
                    (KOP_FINAL, KRES_OK, 32, OWN),
                    (KOP_UPDATE, KRES_OK, 33, OWN),
                ],
                "canary_wrong_family:",
            ),
            (
                vec![
                    (KOP_FINAL, KRES_OK, 32, OWN),
                    (KOP_UPDATE, KRES_ERR, 1, OWN),
                ],
                "canary_wrong_family:",
            ),
        ] {
            let mut h = final_harness(&rows);
            let observed = refusal_reason(h.run().unwrap());
            assert!(observed.starts_with(reason), "{rows:?}: {observed}");
        }
        let mut loss = final_harness(&[(KOP_FINAL, KRES_OK, 32, OWN)]);
        loss.sensor.whos[0].1 = 1;
        assert!(refusal_reason(loss.run().unwrap()).starts_with("canary_loss:"));
    }

    #[test]
    fn final_route_requires_btf_and_a_retained_attachment_and_stable_confirmation() {
        let rows = &[(KOP_FINAL, KRES_OK, 32, OWN)];
        let mut no_link = final_harness(rows);
        no_link.points.pop();
        assert!(refusal_reason(no_link.run().unwrap()).starts_with("canary_shape_final:"));
        let mut no_btf = final_harness(rows);
        no_btf.coverage.route.ids.clear();
        assert!(refusal_reason(no_btf.run().unwrap()).starts_with("canary_shape_final:"));
        let mut h = final_harness(rows);
        let (snap, who) = native_script(&[(KOP_DIGEST, KRES_OK, 32, OWN)]);
        h.sensor.snaps.push(snap);
        h.sensor.whos.push((who, 0));
        assert_eq!(
            refusal_reason(h.run().unwrap()),
            "canary_inconsistent_native_completion"
        );
    }

    #[test]
    fn r5b_wrong_family_names_first_row_and_total() {
        let total = 36u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 32, 0, 0),
                script_row(KFAM_SK, KOP_ENC, KRES_OK, b"cbc(aes)", 3, 0, 0),
                script_row(KFAM_SK, KOP_DEC, KRES_OK, b"cbc(aes)", 1, 0, 0),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        let who = vec![
            who_row(khs[0], OWN, 32),
            who_row(khs[1], OWN, 3),
            who_row(khs[2], OWN, 1),
        ];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_wrong_family:family=skcipher,op=encrypt,n=4"
        );
    }

    #[test]
    fn r5b_wrong_alg_spelling_is_never_fuzzy_matched() {
        let total = 32u64;
        let snap = script_snap(
            vec![script_row(
                KFAM_AHASH,
                KOP_DIGEST,
                KRES_OK,
                b"sha256-generic",
                total,
                0,
                0,
            )],
            Some(script_totals(total)),
        );
        let parsed = parse_snapshot_row(snap.rows[0].as_bytes()).expect("parse");
        let ParsedRow::Agg { kagg, .. } = parsed else {
            panic!("agg row");
        };
        let kh = kh_of(
            kagg.fam(),
            kagg.op(),
            kagg.res(),
            kagg.ctx(),
            &kagg.alg(),
            &kagg.drv(),
        );
        let mut harness = GateHarness::new(
            ScriptSensor::steady(snap, vec![who_row(kh, OWN, 32)]),
            ok_issuer(),
        );
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_wrong_family:family=ahash,op=digest,n=32"
        );
    }

    #[test]
    fn r5b_wrong_alg_setup_row_with_healthy_32_refuses() {
        // I5 (the exact hole): a healthy 32 plus an own-tgid wrong-alg
        // setup row — the setup exemption is alg-scoped now, so the row
        // refuses R5b instead of hiding.
        let total = 35u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 32, 0, 0),
                script_row(KFAM_AHASH, KOP_ALLOC, KRES_OK, b"sha512", 3, 0, 0),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        let who = vec![who_row(khs[0], OWN, 32), who_row(khs[1], OWN, 3)];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_wrong_family:family=ahash,op=alloc,n=3"
        );
    }

    #[test]
    fn r5b_over_bound_dispatch_row_refuses() {
        // I5: a healthy 32 plus an own shash row over the dispatch bound
        // (second-issuer-shaped traffic on an exempt shape) refuses R5b.
        use kryprobe_abi::kcrypto_agg::KOP_FINUP;
        let over = CANARY_DISPATCH_ROW_MAX_CALLS + 1;
        let total = 32 + over;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 32, 0, 0),
                script_row(KFAM_SHASH, KOP_FINUP, KRES_OK, b"sha256", over, 0, 0),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        let who = vec![who_row(khs[0], OWN, 32), who_row(khs[1], OWN, over)];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            format!("canary_wrong_family:family=shash,op=finup,n={over}")
        );
    }

    #[test]
    fn live_measured_own_shape_with_shash_and_bind() {
        // End-to-end pin of the lane-measured shape: the gate sees the
        // shash dispatch legs (digest×32 AND finup×64 across runs) + the
        // `any` bind rows and still declares live.
        use kryprobe_abi::kcrypto_agg::{KFAM_ANY, KOP_FINUP};
        let total = 129u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 32, 0, 0),
                script_row(KFAM_SHASH, KOP_DIGEST, KRES_OK, b"sha256", 32, 0, 0),
                script_row(KFAM_SHASH, KOP_FINUP, KRES_OK, b"sha256", 64, 0, 0),
                script_row(KFAM_ANY, KOP_ALLOC, KRES_OK, b"sha256", 1, 0, 0),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        let who = vec![
            who_row(khs[0], OWN, 32),
            who_row(khs[1], OWN, 32),
            who_row(khs[2], OWN, 64),
            who_row(khs[3], OWN, 1),
        ];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert!(
            matches!(outcome, CanaryOutcome::Live { .. }),
            "measured own shape stays live, got {outcome:?}"
        );
    }

    #[test]
    fn r5b_setup_teardown_rows_stay_live() {
        // The canary's own bind/close rows never veto readiness.
        let total = 36u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 32, 0, 0),
                script_row(KFAM_AHASH, KOP_ALLOC, KRES_OK, b"sha256", 2, 0, 0),
                script_row(KFAM_AHASH, KOP_DESTROY, KRES_OK, b"sha256", 2, 0, 0),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        let who = vec![
            who_row(khs[0], OWN, 32),
            who_row(khs[1], OWN, 2),
            who_row(khs[2], OWN, 2),
        ];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert!(
            matches!(outcome, CanaryOutcome::Live { .. }),
            "setup/teardown rows stay live, got {outcome:?}"
        );
    }

    #[test]
    fn r6_each_loss_counter_refuses() {
        for (who_drops, qskip, ring, overflow, ctx) in [
            (1, 0, 0, 0, 0),
            (0, 7, 0, 0, 0),
            (0, 0, 3, 0, 0),
            (0, 0, 0, 2, 0),
            (0, 0, 0, 0, 9),
        ] {
            let (mut snap, who) = live_script(32, 0);
            snap.drops = ring as u8;
            snap.overflow_identities = overflow;
            snap.ctx_overflow_identities = ctx;
            let mut sensor = ScriptSensor::steady(snap, who);
            sensor.whos = vec![(sensor.whos[0].0.clone(), who_drops)];
            sensor.qskip = qskip;
            let mut harness = GateHarness::new(sensor, ok_issuer());
            let outcome = harness.run().expect("gate runs");
            assert_eq!(
                refusal_reason(outcome),
                format!(
                    "canary_loss:ring_drops={ring},who_drops={who_drops},\
                     qskip={qskip},overflow={overflow},ctx_overflow={ctx}"
                ),
                "counter set {who_drops}/{qskip}/{ring}/{overflow}/{ctx}"
            );
        }
    }

    #[test]
    fn r7_shortfall_fires_pre_issuance() {
        struct CountingIssuer(std::cell::Cell<bool>);
        impl CanaryIssuer for CountingIssuer {
            fn issue(&self) -> Result<CanaryTruth, CanaryError> {
                self.0.set(true);
                Ok(CanaryTruth {
                    digests: CANARY_OPS,
                    digest_len: 32,
                })
            }
        }
        let (snap, who) = live_script(32, 0);
        let issuer = CountingIssuer(std::cell::Cell::new(false));
        let mut coverage = HookCoverage::default();
        coverage.core.missing.push(DIGEST_HOOK.to_owned());
        let mut sensor = ScriptSensor::steady(snap, who);
        let mut progress = ReadinessProgress::start(1_000_000, false);
        let stop = AtomicBool::new(false);
        let mut inputs = CanaryInputs {
            sensor: &mut sensor,
            stop: &stop,
            points: &[],
            coverage: &coverage,
            issuer: &issuer,
            own_tgid: OWN,
            budgets: CanaryBudgets {
                wait: Duration::from_millis(50),
                poll: Duration::from_millis(5),
            },
            progress: &mut progress,
            attached_points: 17,
            expected_points: 18,
        };
        let outcome = run_canary_phase(&mut inputs).expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_attach_shortfall:hook=crypto_ahash_digest,bucket=missing"
        );
        assert!(!issuer.0.get(), "no traffic fires before the R7 gate");
        assert_eq!(sensor.polls, 0, "no ingestion wait before the R7 gate");
    }

    #[test]
    fn a_missing_core_hook_is_a_coverage_shortfall() {
        // `doctor` calls such a kernel degraded (RHEL 8: no function to
        // hook for ciphers), and a live session needs complete coverage.
        let points = [digest_point_attached()];
        let mut coverage = coverage_validated();
        assert_eq!(coverage_shortfall_reason(&points, &coverage, 1, 1), None);
        coverage.core.incompatible.push(CoreDrift {
            symbol: "crypto_aead_encrypt".to_owned(),
            reason: "test".to_owned(),
        });
        assert_eq!(
            coverage_shortfall_reason(&points, &coverage, 1, 1).as_deref(),
            Some("canary_attach_shortfall:hook=crypto_aead_encrypt,bucket=incompatible")
        );
        coverage
            .core
            .missing
            .push("crypto_skcipher_encrypt".to_owned());
        assert_eq!(
            coverage_shortfall_reason(&points, &coverage, 1, 1).as_deref(),
            Some("canary_attach_shortfall:hook=crypto_skcipher_encrypt,bucket=missing")
        );
        // Route hooks differ between kernels; that is no shortfall.
        let mut coverage = coverage_validated();
        coverage.route.missing.push("crypto_ahash_init".to_owned());
        assert_eq!(coverage_shortfall_reason(&points, &coverage, 1, 1), None);
    }

    #[test]
    fn coverage_darkened_family_refuses_pre_issuance() {
        // I3a: digest link fine, but a non-digest family darkened — live
        // would hand P2B a partial-coverage receipt, so the gate refuses
        // R7 pre-issuance, naming the family. The refusal receipt keeps
        // the darkened count (P2B recomputes coverage without an outcome).
        struct CountingIssuer(std::cell::Cell<bool>);
        impl CanaryIssuer for CountingIssuer {
            fn issue(&self) -> Result<CanaryTruth, CanaryError> {
                self.0.set(true);
                Ok(CanaryTruth {
                    digests: CANARY_OPS,
                    digest_len: 32,
                })
            }
        }
        let (snap, who) = live_script(CANARY_OPS, 0);
        let issuer = CountingIssuer(std::cell::Cell::new(false));
        let mut coverage = coverage_validated();
        coverage.darkened.push(FamilyDarken {
            family: CoreFamily::Shash,
            reason: "shash offsets unproven".to_owned(),
            error: BtfError::Io {
                detail: "test".to_owned(),
            },
        });
        let mut sensor = ScriptSensor::steady(snap, who);
        let mut progress = ReadinessProgress::start(1_000_000, false);
        let stop = AtomicBool::new(false);
        let points = vec![digest_point_attached()];
        let mut inputs = CanaryInputs {
            sensor: &mut sensor,
            stop: &stop,
            points: &points,
            coverage: &coverage,
            issuer: &issuer,
            own_tgid: OWN,
            budgets: CanaryBudgets {
                wait: Duration::from_millis(50),
                poll: Duration::from_millis(5),
            },
            progress: &mut progress,
            attached_points: 18,
            expected_points: 18,
        };
        let outcome = run_canary_phase(&mut inputs).expect("gate runs");
        match outcome {
            CanaryOutcome::Refused { receipt } => {
                assert_eq!(
                    receipt.failure_reason.as_deref(),
                    Some("canary_attach_shortfall:hook=shash,bucket=darkened")
                );
                assert_eq!(receipt.gaps.families_darkened, 1);
                assert_eq!(receipt.attached_points, 18);
                assert_eq!(receipt.expected_points, 18);
                assert!(receipt.digest_link);
            }
            other => panic!("darkened coverage must refuse, got {other:?}"),
        }
        assert!(!issuer.0.get(), "no traffic fires before the R7 gate");
        assert_eq!(sensor.polls, 0, "no ingestion wait before the R7 gate");
    }

    #[test]
    fn coverage_failed_link_refuses_pre_issuance() {
        // I3a: digest link fine, but a validated sibling link failed —
        // attached != expected refuses R7 pre-issuance, naming the
        // symbol with `unobserved` (validated, never linked).
        let (snap, who) = live_script(CANARY_OPS, 0);
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        harness.points.push(ConfiguredPoint {
            name: "kcrypto_skenc".to_owned(),
            load: PointStatus::Loaded {
                name: "kcrypto_skenc".to_owned(),
            },
            attach: Some(AttachOutcome::Failed {
                detail: "link refused".to_owned(),
            }),
        });
        harness.attached = 17;
        harness.expected = 18;
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_attach_shortfall:hook=crypto_skcipher_encrypt,bucket=unobserved"
        );
        assert_eq!(
            harness.sensor.polls, 0,
            "no ingestion wait before the R7 gate"
        );
    }

    #[test]
    fn coverage_counts_agree_with_missing_route_hooks_stays_live() {
        // I3a guard against over-strictness: route hooks that never
        // validated (missing/drifted — ordinary per-kernel variation) stay
        // out of `expected` without forcing a refusal — like the assembly.
        let (snap, who) = live_script(CANARY_OPS, 0);
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let route = &mut harness.coverage.route;
        route.missing.push("crypto_ahash_init".to_owned());
        route.incompatible.push(RouteDrift {
            symbol: "crypto_shash_update".to_owned(),
            reason: "prototype drift".to_owned(),
        });
        let outcome = harness.run().expect("gate runs");
        assert!(
            matches!(outcome, CanaryOutcome::Live { .. }),
            "ordinary variation stays live, got {outcome:?}"
        );
    }

    #[test]
    fn coverage_incoherent_counts_refuse_unknown() {
        // I3a: counts disagree with every retained verdict (no darkened
        // family, no failed point) — incoherent coverage refuses, never
        // lives on it.
        let (snap, who) = live_script(CANARY_OPS, 0);
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        harness.attached = 17;
        harness.expected = 18;
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_attach_shortfall:hook=unknown,bucket=unobserved"
        );
    }

    #[test]
    fn coverage_long_program_name_stays_within_256_chars() {
        // I3a: an unbounded retained program name is truncated — the R7
        // reason always fits the vocabulary cap.
        let reason = coverage_shortfall_reason(
            &[ConfiguredPoint {
                name: "k".repeat(300),
                load: PointStatus::Loaded {
                    name: "k".repeat(300),
                },
                attach: Some(AttachOutcome::Failed {
                    detail: "link refused".to_owned(),
                }),
            }],
            &coverage_validated(),
            17,
            18,
        )
        .expect("shortfall");
        assert!(reason.len() <= 256, "reason too long: {reason}");
        assert!(
            reason.starts_with("canary_attach_shortfall:hook=kkkk"),
            "reason: {reason}"
        );
        assert!(reason.ends_with(",bucket=unobserved"), "reason: {reason}");
    }

    #[test]
    fn r8_issuance_failure_carries_stage_and_errno() {
        let (snap, who) = live_script(32, 0);
        let issuer = ScriptIssuer(Err(CanaryError::Syscall {
            stage: "accept",
            errno: 24,
        }));
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), issuer);
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            "canary_issuance_failed:stage=accept,errno=24"
        );
    }

    #[test]
    fn r8_issuance_bound_expiry_names_stage_and_etimedout() {
        // I4: a wedged issuance (internal bound expired) refuses R8 with
        // the wedged stage + ETIMEDOUT — typed, never a hang, never R11.
        let (snap, who) = live_script(32, 0);
        let issuer = ScriptIssuer(Err(CanaryError::Syscall {
            stage: "hash read",
            errno: libc::ETIMEDOUT,
        }));
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), issuer);
        let outcome = harness.run().expect("gate runs");
        assert_eq!(
            refusal_reason(outcome),
            format!(
                "canary_issuance_failed:stage=hash read,errno={}",
                libc::ETIMEDOUT
            )
        );
        assert_eq!(harness.sensor.polls, 0, "no ingestion wait on R8");
    }

    #[test]
    fn r9_alg_refusal_names_the_alg() {
        let (snap, who) = live_script(32, 0);
        let issuer = ScriptIssuer(Err(CanaryError::AlgRefused { alg: CANARY_ALG }));
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), issuer);
        let outcome = harness.run().expect("gate runs");
        assert_eq!(refusal_reason(outcome), "canary_alg_refused:alg=sha256");
    }

    #[test]
    fn r10_error_rows_count_rows_not_calls() {
        // One err row (30 calls) + one queued row (2 calls): count=2 rows.
        let total = 32u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_ERR, b"sha256", 30, 30, 0),
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 2, 0, 2),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        let who = vec![who_row(khs[0], OWN, 30), who_row(khs[1], OWN, 2)];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        assert_eq!(refusal_reason(outcome), "canary_error_rows:count=2");
    }

    #[test]
    fn r10_foreign_error_rows_do_not_veto_live() {
        // F2 (P2A's foreign veto is SUPERSEDED): a foreign-only err
        // row on the counted set never vetoes — own==32 ok declares
        // live with `failure_reason` null and the foreign evidence
        // count on the receipt.
        let total = 42u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 32, 0, 0),
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_ERR, b"sha256", 10, 10, 0),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        let who = vec![who_row(khs[0], OWN, 32), who_row(khs[1], FOREIGN, 10)];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        match outcome {
            CanaryOutcome::Live { receipt, .. } => {
                assert_eq!(receipt.failure_reason, None);
                assert_eq!(receipt.foreign_error_rows, 1);
                assert!(receipt.live_since_ns.is_some());
            }
            other => panic!("foreign-only errors must not veto live, got {other:?}"),
        }
    }

    #[test]
    fn r10_mixed_errors_count_own_hashes_only() {
        // F2: one own-joined err row plus one foreign-only err row —
        // R10 fires with N = 1 (own distinct hashes only) while the
        // receipt keeps the foreign evidence count.
        let total = 43u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 31, 0, 0),
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_ERR, b"sha256", 1, 1, 0),
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_ERR, b"sha256", 11, 11, 0),
            ],
            Some(script_totals(total)),
        );
        // The two err rows share (fam, op, res, ctx, alg) — and an
        // empty driver — so they share one `kh`: N counts DISTINCT
        // hashes, and the shared hash joins own (1 call), so the
        // foreign 11 ride an own-joined hash, not foreign evidence.
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        assert_eq!(khs[1], khs[2], "err rows share one kh by construction");
        let who = vec![
            who_row(khs[0], OWN, 31),
            who_row(khs[1], OWN, 1),
            who_row(khs[2], FOREIGN, 11),
        ];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        match outcome {
            CanaryOutcome::Refused { receipt } => {
                assert_eq!(
                    receipt.failure_reason.as_deref(),
                    Some("canary_error_rows:count=1")
                );
                assert_eq!(receipt.foreign_error_rows, 0);
            }
            other => panic!("own-joined errors must veto R10, got {other:?}"),
        }
    }

    #[test]
    fn r10_unjoinable_bad_rows_are_neither_veto_nor_evidence() {
        // F2: a bad counted row joining NO who row (torn sample) is
        // neither R10 nor foreign evidence — own==32 ok still
        // declares live (the C2 phantom tolerance, extended to the
        // error split).
        let total = 32u64;
        let snap = script_snap(
            vec![
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, b"sha256", 31, 0, 0),
                script_row(KFAM_AHASH, KOP_DIGEST, KRES_ERR, b"sha256", 1, 1, 0),
            ],
            Some(script_totals(total)),
        );
        let mut khs = Vec::new();
        for row in &snap.rows {
            let parsed = parse_snapshot_row(row.as_bytes()).expect("parse");
            let ParsedRow::Agg { kagg, .. } = parsed else {
                panic!("agg row");
            };
            khs.push(kh_of(
                kagg.fam(),
                kagg.op(),
                kagg.res(),
                kagg.ctx(),
                &kagg.alg(),
                &kagg.drv(),
            ));
        }
        // Only the ok row joins who (the err row's who update tore
        // past the walk); the count needs one more own call, so run
        // at 31 ok + unjoinable err and expect R1 — no R10, no veto.
        let who = vec![who_row(khs[0], OWN, 31)];
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let outcome = harness.run().expect("gate runs");
        match outcome {
            CanaryOutcome::Refused { receipt } => {
                assert_eq!(
                    receipt.failure_reason.as_deref(),
                    Some("canary_undercount:seen=31,expected=32")
                );
                assert_eq!(receipt.foreign_error_rows, 0);
            }
            other => panic!("unjoinable errors must not veto, got {other:?}"),
        }
    }

    // --- gate: edges -------------------------------------------------------------------

    #[test]
    fn stop_flag_leaves_no_receipt() {
        let (snap, who) = live_script(32, 0);
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        harness.stop.store(true, Ordering::Relaxed);
        let outcome = harness.run().expect("gate runs");
        assert!(
            matches!(outcome, CanaryOutcome::Stopped),
            "stop is undecided, got {outcome:?}"
        );
    }

    #[test]
    fn short_fixture_truth_is_internal_not_a_refusal() {
        let (snap, who) = live_script(32, 0);
        let issuer = ScriptIssuer(Ok(CanaryTruth {
            digests: 31,
            digest_len: 32,
        }));
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), issuer);
        let err = harness.run().expect_err("short truth is our defect");
        assert!(
            matches!(err, LiveError::Internal(_)),
            "issuer contract violation is loud, got {err:?}"
        );
    }

    #[test]
    fn missing_totals_are_internal_not_a_tear() {
        let (mut snap, who) = live_script(32, 0);
        snap.totals = None;
        let mut harness = GateHarness::new(ScriptSensor::steady(snap, who), ok_issuer());
        let err = harness.run().expect_err("missing totals are structural");
        assert!(
            matches!(err, LiveError::Internal(_)),
            "KTOT slot 0 always exists post-attach, got {err:?}"
        );
    }

    #[test]
    fn refusals_exit_4_through_canary_refused() {
        // The caller maps every `Refused` receipt to
        // `LiveError::CanaryRefused` (exit 4, decided — never 0, never
        // interruption's 3), threading the receipt to P2B (I3b).
        let receipt = CanaryReceipt {
            seen: 31,
            expected: CANARY_OPS,
            family: "ahash",
            op: "digest",
            alg: CANARY_ALG,
            attached_points: 18,
            expected_points: 18,
            digest_link: true,
            gaps: AttachGaps::default(),
            live_since_ns: None,
            failure_reason: Some("canary_undercount:seen=31,expected=32".to_owned()),
            foreign_error_rows: 0,
            driven_agg_calls: 31,
            driven_who_calls: 31,
            ktot_gap: Some(0),
            own_tgid: OWN,
            progress: Vec::new(),
            exec_to_live_ms: None,
        };
        let err = LiveError::CanaryRefused {
            reason: "canary_undercount:seen=31,expected=32".to_owned(),
            receipt: Box::new(receipt),
            cleanup_error: None,
            api_session: None,
        };
        assert_eq!(err.exit_code(), 4);
        assert_eq!(
            LiveError::Unusable("canary_undercount:seen=31,expected=32".to_owned()).exit_code(),
            4
        );
    }

    #[test]
    fn refusal_reasons_fit_256_chars_at_max_values() {
        let tally = CanaryTally {
            ktot_gap: Some(u64::MAX),
            ring_drops: u64::MAX,
            who_drops: u64::MAX,
            qskip: u64::MAX,
            overflow_identities: u64::MAX,
            ctx_overflow_identities: u64::MAX,
            ..CanaryTally::default()
        };
        let reasons = [
            reason_loss(&tally),
            format!("canary_overcount:seen={},expected={CANARY_OPS}", u64::MAX),
            format!("canary_undercount:seen={},expected={CANARY_OPS}", u64::MAX),
            format!("canary_timeout:seen={},elapsed_ms={}", u64::MAX, u64::MAX),
            format!("canary_interrupted:seen={}", u64::MAX),
            format!("canary_shape_final:digest=0,final={}", u64::MAX),
            format!(
                "canary_wrong_family:family={},op={},n={}",
                canary_family_name(u8::MAX),
                canary_op_name(u8::MAX),
                u64::MAX
            ),
            format!("canary_error_rows:count={}", u64::MAX),
            "canary_attach_shortfall:hook=crypto_ahash_digest,bucket=incompatible".to_owned(),
            "canary_attach_shortfall:hook=skcipher,bucket=darkened".to_owned(),
            "canary_attach_shortfall:hook=unknown,bucket=unobserved".to_owned(),
            format!(
                "canary_attach_shortfall:hook={},bucket=unobserved",
                "k".repeat(128)
            ),
            format!("canary_issuance_failed:stage=hash send,errno={}", i32::MIN),
            format!(
                "canary_issuance_failed:stage=hash read,errno={}",
                libc::ETIMEDOUT
            ),
        ];
        for reason in &reasons {
            assert!(reason.len() <= 256, "reason too long: {reason}");
        }
    }

    #[test]
    fn refusal_vocab_names_match_the_decoder() {
        use kryprobe_abi::kcrypto_agg::{
            KFAM_AEAD, KFAM_AKCIPHER, KFAM_ANY, KFAM_RNG, KOP_FINUP, KOP_INIT, KOP_RESET,
            KOP_UPDATE,
        };
        assert_eq!(canary_family_name(KFAM_ANY), "any");
        assert_eq!(canary_family_name(KFAM_SK), "skcipher");
        assert_eq!(canary_family_name(KFAM_AEAD), "aead");
        assert_eq!(canary_family_name(KFAM_AHASH), "ahash");
        assert_eq!(canary_family_name(KFAM_SHASH), "shash");
        assert_eq!(canary_family_name(KFAM_AKCIPHER), "akcipher");
        assert_eq!(canary_family_name(KFAM_RNG), "rng");
        assert_eq!(canary_family_name(99), "unknown");
        assert_eq!(canary_op_name(KOP_ALLOC), "alloc");
        assert_eq!(canary_op_name(KOP_DESTROY), "destroy");
        assert_eq!(canary_op_name(KOP_ENC), "encrypt");
        assert_eq!(canary_op_name(KOP_DEC), "decrypt");
        assert_eq!(canary_op_name(KOP_DIGEST), "digest");
        assert_eq!(canary_op_name(KOP_FINUP), "finup");
        assert_eq!(canary_op_name(KOP_UPDATE), "update");
        assert_eq!(canary_op_name(KOP_FINAL), "final");
        assert_eq!(canary_op_name(KOP_INIT), "init");
        assert_eq!(canary_op_name(KOP_RESET), "reset");
        // Decoder parity: setkey renders `unknown` in observations too.
        assert_eq!(
            canary_op_name(kryprobe_abi::kcrypto_agg::KOP_SETKEY),
            "unknown"
        );
        assert_eq!(canary_op_name(99), "unknown");
    }
}
