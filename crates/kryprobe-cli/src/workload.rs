// SPDX-License-Identifier: GPL-3.0-or-later
//! M1 Stage 3 workload export glue: captured `KCTX` rows plus helper
//! resolutions through the common typed report.
//!
//! - [`join_ctx_rows`] joins each captured context key against its
//!   native identity (`kh` → parsed `KAgg` row). First-seen `KWHO`
//!   labels never enter: identity comes only from the typed helper
//!   response, and rows without a resolution stay explicitly
//!   unresolved in their own context rows.
//! - [`assemble_live`] builds the [`WorkloadReport`] with the frozen
//!   assembly entry point. Consistency is ALWAYS unproven (Stage 1
//!   disposition: the fence F1/F3 soundness proof is pending, so
//!   snapshots export `gap_unreconciled`, never an exact unknown).
//! - [`scope_for_filter`] computes the exact partition behind a
//!   `--filter-cgroup-id` view over row-scoped projected observations
//!   (native tuple from the aggregate dictionary, quantities and
//!   event context from each row, system tallies omitted).
//! - [`workload_exit_code`] maps a rendered report to 0/3: complete
//!   evidence is 0, named gaps are 3.
//!
//! [`WorkloadReport`]: kryprobe_report::workload::WorkloadReport

use crate::live::LiveOutcome;
use kryprobe_abi::kcrypto_agg::{KFAM_AEAD, setkey_ident_hash, setkey_ident_words};
use kryprobe_abi::kcrypto_ctx::{KCtxKey, VCtx};
use kryprobe_core::evidence::NativeObservation;
use kryprobe_core::ids::ObservationId;
use kryprobe_core::kcrypto::{
    AeadRowEvidence, KeyLenState, KeyLenUnknownReason, LenState, LenUnknownReason, SetkeyPresence,
    TfmFlagsState, aead_evidence_from_fold, keylen_state_from_tallies,
};
use kryprobe_core::workload::{
    AttributionEvidence, AttributionStatus, ContextIdentity, CountOperand, DisplayNames,
    ExecutionKind, MAX_SNAPSHOT_ASSOCIATIONS, MetadataUnavailable, Relationship, ScopePartition,
    SnapshotConsistency, SnapshotInterval, SnapshotKey, SnapshotRequest, SnapshotResponse,
    WorkloadIdentity, encode_request,
};
use kryprobe_privilege::kcrypto_backend::{
    CtxSnapshot, KeyLenSnapshot, LenJoinSnapshot, MissTerminal,
};
use kryprobe_privilege::workload_launch::{
    HELPER_ATTEMPT_TIMEOUT, HelperDiagnostics, PinnedHelper, serve_pinned_snapshot_with_diagnostics,
};
use kryprobe_report::sanitize_cell;
use kryprobe_report::workload::{
    AssemblyInput, CoverageLevel, GroupBy, LifecycleEvidenceError, LifecycleEvidenceKey,
    MetadataAvailability, NativeIdentity, ReportCoverage, ReportRowInput, ReportVersion,
    WindowState, WorkloadBuildError, WorkloadReport, WorkloadSelector as ReportSelector,
    WorkloadWindow, assemble, attach_proven_lifecycle_evidence, proven_lifecycle_evidence,
};
use kryprobe_report::{AttachCoverage, ReadinessReceipt};
use std::collections::HashMap;

/// One parsed native row: the `kh` join key, the full native identity
/// (never hash-only), and the observed execution kind. Built in the
/// live driver from the terminal `KAGG` walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNative {
    /// Row hash joining `KCTX` rows to this native identity.
    pub kh: u64,
    /// Full native operation identity.
    pub native: NativeIdentity,
    /// Observed execution kind decoded from the native context code.
    pub kind: ExecutionKind,
}

/// One joined capture row: captured context + folded calls + native
/// identity. Resolutions attach later (report assembly), never here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedRow {
    /// The captured kernel/session context.
    pub context: ContextIdentity,
    /// Folded call count for this context.
    pub calls: u64,
    /// Full native operation identity.
    pub native: NativeIdentity,
    /// First-seen call time, boot-time ns (min-folded over lanes;
    /// the P2B split classifies fully-pre rows by it).
    pub first_ns: u64,
    /// Last-seen call time, boot-time ns (max-folded over lanes;
    /// the P2B split classifies fully-pre rows by it).
    pub last_ns: u64,
}

/// Terminal capture essentials stashed by the live driver (parsed
/// `KAGG` natives, system ledger, capture interval).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalWorkload {
    /// Parsed native rows from the terminal `KAGG` walk.
    pub natives: Vec<ParsedNative>,
    /// Terminal `KTOT` system-ledger calls.
    pub system_total: u64,
    /// Whether the system ledger saturated.
    pub system_saturated: bool,
    /// Capture interval start (monotonic boot-time ns, inclusive).
    pub interval_start_ns: u64,
    /// Capture interval end (monotonic boot-time ns, inclusive).
    pub interval_end_ns: u64,
}

/// Joined workload capture: per-context rows plus the ledger operands
/// and capture interval behind one typed report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadCapture {
    /// Joined per-context rows (accounting-key order at assembly).
    pub rows: Vec<JoinedRow>,
    /// Terminal `KTOT` system-ledger calls.
    pub system_total: u64,
    /// Whether the system ledger saturated.
    pub system_saturated: bool,
    /// Exact `KCTX_DROPS` refused-insert count.
    pub refused_inserts: u64,
    /// Capture interval start (monotonic boot-time ns, inclusive).
    pub interval_start_ns: u64,
    /// Capture interval end (monotonic boot-time ns, inclusive).
    pub interval_end_ns: u64,
    /// Length-join inputs (v0.5.0 P2/P3): folded `VCtx` tails plus
    /// the auxiliary bundle behind one live v4 report. `None`
    /// keeps the legacy path (absent-default rows, frozen v2/v3
    /// bytes — no evidence claim).
    pub len_join: Option<LenJoin>,
}

/// Length-join inputs (v0.5.0 P2/P3, I-3): folded `VCtx` tails
/// keyed by context row plus the auxiliary
/// [`LenJoinSnapshot`] bundle (key-length rows, resolution gates,
/// attach verdicts, twin-skip floor). The live driver builds one
/// from the terminal post-fence reads; [`input_rows_joined`]
/// derives per-row evidence from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LenJoin {
    /// Folded `KCTX` values by context key (tails + head words).
    pub tails: HashMap<KCtxKey, VCtx>,
    /// Resident `KKEYLEN` rows (identity hash → key-length state).
    pub keylen: Vec<KeyLenSnapshot>,
    /// The `KCFG` P3 gate: the AEAD-LEN layout resolved.
    pub aead_len_ok: bool,
    /// The `KCFG` P2 gate: both frontend bases resolved.
    pub setkey_ok: bool,
    /// Both AEAD lengths twins attached.
    pub twins_ok: bool,
    /// Both setkey-length legs attached.
    pub hooks_ok: bool,
    /// Capture-wide twin chase/name skip count (the
    /// unknown-events floor for every row's derivation).
    pub twin_drops: u64,
}

impl LenJoin {
    /// Bundle one terminal `KCTX` walk with its auxiliary
    /// snapshot: tails keyed by context key, everything else
    /// passed through.
    #[must_use]
    pub fn from_snapshots(ctx: &[CtxSnapshot], snap: LenJoinSnapshot) -> Self {
        Self {
            tails: ctx.iter().map(|row| (row.key, row.val)).collect(),
            keylen: snap.keylen,
            aead_len_ok: snap.aead_len_ok,
            setkey_ok: snap.setkey_ok,
            twins_ok: snap.twins_ok,
            hooks_ok: snap.hooks_ok,
            twin_drops: snap.twin_drops,
        }
    }

    /// Derive one joined row's length evidence: the folded tail
    /// through [`aead_evidence_from_fold`] (AEAD-family rows only —
    /// every other family reads explicit `NotAead`), and the
    /// `KKEYLEN` row at this row's [`setkey_ident_hash`] (family +
    /// native names) through [`keylen_state_from_tallies`]. A row
    /// with no tail (only a hand-built capture can do this — live
    /// bundles tails from the same walk as the rows) falls back to
    /// the absent defaults.
    #[must_use]
    pub fn evidence_for(&self, row: &JoinedRow) -> (AeadRowEvidence, KeyLenState) {
        let key = KCtxKey {
            kh: row.context.kh,
            cgroup: row.context.cgroup,
            tgid: row.context.tgid,
            uid: row.context.uid,
            start_ns: row.context.start_ns,
        };
        let Some(tail) = self.tails.get(&key) else {
            return (
                AeadRowEvidence::absent_default(),
                KeyLenState::unknown_default(),
            );
        };
        let aead_lengths = aead_evidence_from_fold(
            tail.assoclen_bytes,
            tail.assoclen_unknown,
            tail.cryptlen_bytes,
            tail.cryptlen_unknown,
            tail.authsize_value,
            tail.authsize_mixed,
            tail.authsize_known,
            tail.authsize_unknown,
            tail.calls,
            tail.queued,
            self.aead_len_ok,
            self.twins_ok,
            row.native.family == KFAM_AEAD,
            self.twin_drops,
        );
        // An omitted driver hashes the zero lane — exactly what the
        // BPF hashed for zero driver bytes (allocation captures
        // carry no driver name).
        let ident = setkey_ident_hash(
            row.native.family,
            &setkey_ident_words(&row.native.algorithm),
            &setkey_ident_words(row.native.driver.as_deref().unwrap_or("")),
        );
        let key_length = match self.keylen.iter().find(|snap| snap.ident == ident) {
            Some(snap) => {
                let state = snap.state;
                keylen_state_from_tallies(
                    true,
                    state.success_obs,
                    state.failed_obs,
                    state.first_len,
                    state.last_len,
                    state.mixed,
                    state.last_status,
                    self.setkey_ok,
                    self.hooks_ok,
                )
            }
            None => {
                keylen_state_from_tallies(false, 0, 0, 0, 0, 0, 0, self.setkey_ok, self.hooks_ok)
            }
        };
        (aead_lengths, key_length)
    }
}

/// Typed workload-assembly failure. Every variant is an internal
/// inconsistency (exit 1 at integration): caller input was validated
/// earlier (usage errors exit 2 at the argument layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadError {
    /// Two different native identities share one `kh` (the join cannot
    /// establish identity — ambiguity never resolves by position).
    AmbiguousNative(u64),
    /// A captured context row has no native identity (`kh` joins no
    /// terminal `KAGG` row — the snapshot is inconsistent).
    NativeUnknown(u64),
    /// A report row has no aggregate observation (`kh` joins no live
    /// observation — the outcome is inconsistent).
    ObservationMissing(u64),
    /// The session id could not be minted (no randomness source).
    SessionMintFailed,
    /// The typed report assembly refused.
    Build(WorkloadBuildError),
    /// Scoped partition computation failed.
    Scope(String),
    /// Proven lifecycle pairing refused (incoherent evidence, a
    /// partial/mistyped carried tuple, or a duplicated claim).
    /// Diagnostics are static: they name the rule, never input bytes.
    LifecycleEvidence(LifecycleEvidenceError),
    /// Two KCTX rows share one `(kh, tgid)` and both reach into the
    /// `live_since` split or its read: the boundary calls cannot attribute to
    /// either row (cgroup migration or tgid reuse across the
    /// millisecond-scale live instant). The split refuses rather
    /// than misattribute.
    AmbiguousLiveBoundary {
        /// Shared row hash.
        kh: u64,
        /// Shared thread-group id.
        tgid: u32,
    },
}

impl std::fmt::Display for WorkloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AmbiguousNative(kh) => {
                write!(f, "two native identities share row hash {kh}")
            }
            Self::NativeUnknown(kh) => {
                write!(f, "captured context row {kh} has no native identity")
            }
            Self::ObservationMissing(kh) => {
                write!(f, "report row {kh} has no aggregate observation")
            }
            Self::SessionMintFailed => write!(f, "cannot mint a workload session id"),
            Self::Build(err) => write!(f, "workload report refused: {err}"),
            Self::Scope(detail) => write!(f, "scoped partition failed: {detail}"),
            Self::LifecycleEvidence(err) => write!(f, "proven lifecycle pairing refused: {err}"),
            Self::AmbiguousLiveBoundary { kh, tgid } => write!(
                f,
                "two context rows share row hash {kh} and tgid {tgid} across the live boundary"
            ),
        }
    }
}

impl std::error::Error for WorkloadError {}

/// Decode the observed execution kind from a native context code
/// (`KCTX_*`: proc 0, kthread 1, reserved softirq 2, unknown codes —
/// including `KCTX_UNKNOWN` 3 — map to [`ExecutionKind::Unknown`]).
#[must_use]
pub fn execution_kind_for_ctx(ctx: u8) -> ExecutionKind {
    use kryprobe_abi::kcrypto_agg::{KCTX_KTHREAD, KCTX_PROC, KCTX_SOFTIRQ};
    if ctx == KCTX_PROC {
        ExecutionKind::Proc
    } else if ctx == KCTX_KTHREAD {
        ExecutionKind::Kthread
    } else if ctx == KCTX_SOFTIRQ {
        ExecutionKind::Softirq
    } else {
        ExecutionKind::Unknown
    }
}

/// Join captured context rows against parsed natives: each `KCTX` key
/// meets exactly one native identity by `kh`. A `kh` with zero or two
/// different natives refuses ([`WorkloadError::NativeUnknown`] /
/// [`WorkloadError::AmbiguousNative`]) — `kh` alone is an index, never
/// identity, so joins retain ambiguity instead of guessing.
///
/// A context without a counted call is no row. The AEAD length program
/// leaves one behind when the closing fence turns its main program away,
/// and then no native may exist for it either.
pub fn join_ctx_rows(
    ctx: &[CtxSnapshot],
    natives: &[ParsedNative],
) -> Result<Vec<JoinedRow>, WorkloadError> {
    let mut by_kh: HashMap<u64, &ParsedNative> = HashMap::with_capacity(natives.len());
    for native in natives {
        match by_kh.get(&native.kh) {
            None => {
                by_kh.insert(native.kh, native);
            }
            Some(first) if *first == native => {}
            Some(_) => return Err(WorkloadError::AmbiguousNative(native.kh)),
        }
    }
    let mut rows = Vec::with_capacity(ctx.len());
    for row in ctx.iter().filter(|row| row.val.calls > 0) {
        let key = &row.key;
        let Some(native) = by_kh.get(&key.kh) else {
            return Err(WorkloadError::NativeUnknown(key.kh));
        };
        rows.push(JoinedRow {
            context: ContextIdentity::new(
                key.kh,
                key.cgroup,
                key.tgid,
                key.uid,
                key.start_ns,
                native.kind,
            ),
            calls: row.val.calls,
            native: native.native.clone(),
            first_ns: row.val.first_ns,
            last_ns: row.val.last_ns,
        });
    }
    Ok(rows)
}

/// Join the terminal capture into report-ready rows: `KCTX` rows meet
/// terminal natives, and the ledger operands + interval ride along.
pub fn join_capture(
    terminal: &TerminalWorkload,
    ctx: &[CtxSnapshot],
    refused_inserts: u64,
) -> Result<WorkloadCapture, WorkloadError> {
    Ok(WorkloadCapture {
        rows: join_ctx_rows(ctx, &terminal.natives)?,
        system_total: terminal.system_total,
        system_saturated: terminal.system_saturated,
        refused_inserts,
        interval_start_ns: terminal.interval_start_ns,
        interval_end_ns: terminal.interval_end_ns,
        // The length bundle attaches separately (the live driver
        // snapshots it next to this walk); the bare join carries
        // no evidence inputs.
        len_join: None,
    })
}

/// As-of-`live_since` split boundary (v0.5.0 P2B): the cumulative
/// calls to subtract from the terminal capture so measured rows
/// exclude pre-live calls. Projected from the live outcome's
/// [`LiveBoundary`](crate::live::LiveBoundary) at finish time
/// (this module owns the split; the live module owns the capture).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSplit {
    /// The split point (monotonic ns): rows ending before it are
    /// fully pre-live, rows starting at/after it are fully
    /// measured, rows spanning it subtract their boundary share.
    pub live_since_ns: u64,
    /// When the boundary read ended (not before `live_since_ns`).
    pub read_end_ns: u64,
    /// Cumulative boundary calls per `(kh, tgid)`.
    pub who_calls: Vec<(u64, u32, u64)>,
    /// Cumulative KTOT calls at the split (the measured-ledger
    /// subtrahend).
    pub totals_calls: u64,
}

/// Splits one terminal capture at the `live_since` boundary: fully
/// pre-live rows drop, fully measured rows keep their terminal
/// counts, spanning rows subtract their boundary share, the
/// measured ledger subtracts the boundary totals, and the
/// measurement interval starts at `live_since`. Refused inserts
/// stay session-cumulative (a loss counter, not a measured
/// magnitude — there is no boundary loss reading to subtract).
///
/// Exact for settled rows; the boundary is a mid-session
/// (non-atomic) read, so a torn overcount clamps via `min` (the
/// quiescent terminal stays truth) and a torn undercount may leak
/// in-flight foreign calls into measured (documented, idle-exact).
/// Rows whose terminal calls split to zero drop (no zero-call
/// rows). Two KCTX rows sharing one `(kh, tgid)` that BOTH span
/// the split refuse ([`WorkloadError::AmbiguousLiveBoundary`]) —
/// the boundary cannot attribute between them. The same holds when one
/// spans it and another began while the boundary was being read.
///
/// The totals and the callers are read one after the other, so calls
/// made meanwhile can be in one and not in the other: the row sum can
/// differ from `system_total` either way. The live ledger is unproven
/// and says `gap_unreconciled`.
pub fn split_capture_at_live(
    capture: &WorkloadCapture,
    split: &LiveSplit,
) -> Result<WorkloadCapture, WorkloadError> {
    let live = split.live_since_ns;
    let boundary: HashMap<(u64, u32), u64> = split
        .who_calls
        .iter()
        .map(|(kh, tgid, calls)| ((*kh, *tgid), *calls))
        .collect();
    // Group row indices by (kh, tgid): fully-pre groups drop, and
    // spanning attribution needs the group's fully-pre terminal
    // sum (those rows stopped growing before the split, so their
    // terminal counts are entirely pre-live).
    let mut groups: HashMap<(u64, u32), Vec<usize>> = HashMap::new();
    for (index, row) in capture.rows.iter().enumerate() {
        groups
            .entry((row.context.kh, row.context.tgid))
            .or_default()
            .push(index);
    }
    let mut rows = Vec::with_capacity(capture.rows.len());
    for ((kh, tgid), indices) in &groups {
        let mut pre_sum = 0u64;
        let mut spanning = 0usize;
        let mut during_read = false;
        for index in indices {
            let row = &capture.rows[*index];
            if row.last_ns < live {
                pre_sum = pre_sum.saturating_add(row.calls);
            } else if row.first_ns < live {
                spanning += 1;
            } else {
                // Fully measured rows keep their terminal counts.
                during_read |= row.first_ns <= split.read_end_ns;
            }
        }
        if spanning > 1 || (spanning == 1 && during_read) {
            return Err(WorkloadError::AmbiguousLiveBoundary {
                kh: *kh,
                tgid: *tgid,
            });
        }
        let boundary_calls = boundary.get(&(*kh, *tgid)).copied().unwrap_or(0);
        for index in indices {
            let row = &capture.rows[*index];
            if row.last_ns < live {
                continue;
            }
            let mut measured = row.calls;
            if row.first_ns < live {
                // The single spanning row: its pre-live share is
                // the group boundary minus the fully-pre rows'
                // terminal counts, clamped to the terminal truth.
                let share = boundary_calls.saturating_sub(pre_sum).min(row.calls);
                measured = row.calls - share;
            }
            if measured == 0 {
                continue;
            }
            rows.push(JoinedRow {
                calls: measured,
                ..row.clone()
            });
        }
    }
    Ok(WorkloadCapture {
        rows,
        system_total: capture.system_total.saturating_sub(split.totals_calls),
        system_saturated: capture.system_saturated,
        refused_inserts: capture.refused_inserts,
        interval_start_ns: live,
        interval_end_ns: capture.interval_end_ns,
        len_join: capture.len_join.clone(),
    })
}

/// One helper-request identity: the (cgroup, tgid, lifetime) triple
/// the resolver corroborates. Rows sharing a triple share one key.
pub type KeyTriple = (u64, u32, u64);

/// Build helper request keys from joined rows: deduplicated triples
/// in deterministic (sorted) order, capped at
/// [`MAX_SNAPSHOT_ASSOCIATIONS`]. The flag reports truncation:
/// capped-out rows stay unresolved and metadata coverage reads
/// partial — keys are never silently dropped.
pub fn request_keys(
    rows: &[JoinedRow],
    kernel_scope: &str,
    session_id: &str,
) -> (SnapshotKeyBatch, bool) {
    let mut triples: Vec<KeyTriple> = rows
        .iter()
        .map(|row| (row.context.cgroup, row.context.tgid, row.context.start_ns))
        .collect();
    triples.sort_unstable();
    triples.dedup();
    let truncated = triples.len() > MAX_SNAPSHOT_ASSOCIATIONS;
    triples.truncate(MAX_SNAPSHOT_ASSOCIATIONS);
    let keys = triples
        .into_iter()
        .map(|(cgroup, tgid, start_ns)| SnapshotKey {
            kernel_scope: kernel_scope.to_string(),
            cgroup,
            tgid,
            start_ns,
        })
        .collect();
    (
        SnapshotKeyBatch {
            session_id: session_id.to_string(),
            keys,
        },
        truncated,
    )
}

/// Split keys into request batches that each fit the frozen 4 KiB
/// encoder budget (finding C3): greedy pack using `encode_request`
/// itself as the measure, so the split tracks the contract exactly
/// (byte budget, not just the 256-association count). Batches keep
/// the input order; every emitted batch encodes within budget. A
/// lone key always fits (bounded key + envelope ≪ budget); if one
/// ever did not, it ships alone and the serve refuses it typed —
/// the split never invents a refusal of its own.
fn split_request_batches(
    session_id: &str,
    keys: Vec<SnapshotKey>,
    interval: SnapshotInterval,
) -> Vec<SnapshotRequest> {
    let mut batches = Vec::new();
    let mut current: Vec<SnapshotKey> = Vec::new();
    for key in keys {
        current.push(key);
        let probe = SnapshotRequest {
            session_id: session_id.to_string(),
            keys: current.clone(),
            capture_interval: Some(interval),
        };
        if encode_request(&probe).is_err() {
            let overflow = current.pop().expect("probed non-empty");
            if current.is_empty() {
                batches.push(SnapshotRequest {
                    session_id: session_id.to_string(),
                    keys: vec![overflow],
                    capture_interval: Some(interval),
                });
            } else {
                batches.push(SnapshotRequest {
                    session_id: session_id.to_string(),
                    keys: std::mem::take(&mut current),
                    capture_interval: Some(interval),
                });
                current.push(overflow);
            }
        }
    }
    if !current.is_empty() {
        batches.push(SnapshotRequest {
            session_id: session_id.to_string(),
            keys: current,
            capture_interval: Some(interval),
        });
    }
    batches
}

/// Report-wide helper-launch budget (I02, PRIV03 option b): at most
/// this many chunk serves per report. Derivation: request keys are
/// capped at [`MAX_SNAPSHOT_ASSOCIATIONS`] and every batch carries
/// at least one key, so legitimate reports never exceed the key
/// count in chunks — a breach means the key-cap backstop failed and
/// the finish degrades typed instead of launching unbounded
/// helpers. Per-chunk attempts stay separately bounded (one initial
/// attempt plus the frozen retry bound), so report-wide launches
/// stay under `MAX_REPORT_CHUNKS * (1 + retries)` and unthrottled
/// scans under `MAX_REPORT_CHUNKS` (one per chunk at most).
pub const MAX_REPORT_CHUNKS: usize = MAX_SNAPSHOT_ASSOCIATIONS;

/// Check one report's chunk count against [`MAX_REPORT_CHUNKS`]:
/// within budget is `Ok`, past it is the frozen typed refusal —
/// the finish folds that into unavailable metadata with zero
/// launches, never a silent skip and never an error.
pub fn check_report_chunk_budget(chunk_count: usize) -> Result<(), MetadataUnavailable> {
    if chunk_count > MAX_REPORT_CHUNKS {
        return Err(MetadataUnavailable::BudgetExceeded);
    }
    Ok(())
}

/// Helper request keys plus their session binding (the caller adds the
/// counted capture interval when established).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotKeyBatch {
    /// Session id shared with the report (binds request ↔ response).
    pub session_id: String,
    /// Deduplicated, bounded request keys.
    pub keys: Vec<SnapshotKey>,
}

/// Mint a workload session id: 16 random bytes as 32 lowercase hex
/// chars. Failure (no randomness source) is an internal error — the
/// report cannot exist without its session binding.
pub fn mint_session_id() -> Result<String, WorkloadError> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| WorkloadError::SessionMintFailed)?;
    let mut id = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write;
        write!(id, "{byte:02x}").expect("hex push");
    }
    Ok(id)
}

/// Index a bound helper response by request triple: association
/// identity + evidence per answered key. Per-key errors and missing
/// keys are simply absent — those rows resolve unresolved.
pub fn resolutions_from_response(
    response: &SnapshotResponse,
) -> HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)> {
    response
        .associations
        .iter()
        .map(|assoc| {
            (
                (assoc.key.cgroup, assoc.key.tgid, assoc.key.start_ns),
                (assoc.identity.clone(), assoc.evidence.clone()),
            )
        })
        .collect()
}

/// The bare unresolved row: no identity, unresolved hook-context
/// evidence — matching the frozen raw-id fixture shape (stays
/// implicit on the wire, renders explicit `unknown`).
fn unresolved_row() -> (WorkloadIdentity, AttributionEvidence) {
    (
        WorkloadIdentity::none(),
        AttributionEvidence::unresolved(Relationship::HookContext),
    )
}

/// Whether an attribution status establishes workload identity for
/// coverage purposes: verified/asserted count as attributed;
/// unresolved/ambiguous/unsupported do not — and neither does stale
/// (finding C2): a stale binding keeps its identity on the row but
/// never qualifies as complete attribution, so the report reads
/// PARTIAL and the row stays counted-unresolved per ADR-0012.
fn status_is_attributed(status: AttributionStatus) -> bool {
    matches!(
        status,
        AttributionStatus::Verified | AttributionStatus::Asserted
    )
}

/// Fold joined rows plus resolutions into typed assembly input rows.
/// Rows without a resolution stay explicitly unresolved in their own
/// context rows — never promoted, never merged, never host rows.
/// Without a length bundle every row carries the absent default
/// (frozen v2/v3 bytes — never a guessed sum).
pub fn input_rows(
    rows: &[JoinedRow],
    resolutions: &HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)>,
) -> Vec<ReportRowInput> {
    input_rows_joined(rows, resolutions, None)
}

/// Fold joined rows plus resolutions into typed assembly input rows
/// with P2/P3 evidence: `Some` join derives per-row AEAD lengths
/// and key length through [`LenJoin::evidence_for`] (the live v4
/// wiring); `None` stamps the absent defaults (frozen v2/v3 bytes).
pub fn input_rows_joined(
    rows: &[JoinedRow],
    resolutions: &HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)>,
    join: Option<&LenJoin>,
) -> Vec<ReportRowInput> {
    rows.iter()
        .map(|row| {
            let triple = (row.context.cgroup, row.context.tgid, row.context.start_ns);
            let (identity, evidence) = resolutions
                .get(&triple)
                .cloned()
                .unwrap_or_else(unresolved_row);
            let (aead_lengths, key_length) = match join {
                Some(join) => join.evidence_for(row),
                None => (
                    AeadRowEvidence::absent_default(),
                    KeyLenState::unknown_default(),
                ),
            };
            ReportRowInput {
                context: row.context,
                calls: row.calls,
                native: row.native.clone(),
                identity,
                evidence,
                // P1/P4: the api-returns aggregate path carries
                // no per-transform pointer, so no association is
                // proven per row — absent-default evidence (never
                // a guessed word). Proven evidence enters typed
                // assembly only through a bound generation.
                tfm_flags: TfmFlagsState::unknown_default(),
                setkey_presence: SetkeyPresence::UnknownLifetime,
                aead_lengths,
                key_length,
            }
        })
        .collect()
}

/// Whether the capture observed a length or a setkey result for this row.
/// Differing lengths count: their reason says that they differed.
fn has_length_evidence(row: &ReportRowInput) -> bool {
    let lens = &row.aead_lengths;
    [&lens.assoclen, &lens.cryptlen, &lens.authsize]
        .iter()
        .any(|lens| {
            !matches!(lens, LenState::Unknown(reason) if *reason != LenUnknownReason::MixedAuthsize)
        })
        || !matches!(
            row.key_length,
            KeyLenState::Unknown(reason) if reason != KeyLenUnknownReason::RekeyMixed
        )
}

/// Attach PROVED lifecycle transform evidence onto assembly rows
/// (round-3 I1 new caller): `lifecycle_obs` are decoded lifecycle
/// observations; only observations whose capture record carried the
/// full accounting tuple pair, by exact accounting-key equality
/// (mechanism `capture_accounting_key` in the report layer).
/// Observations without a carried tuple join nothing — their rows
/// keep the explicit unknown defaults. Coverage rule (tier-2 V1, in
/// the report layer): one observation proves exactly one call, so
/// only single-call rows gain evidence; multi-call rows keep their
/// explicit unknown defaults. Returns the accounting keys that
/// gained evidence, in row order.
pub fn attach_proven_tfm_evidence(
    rows: &mut [ReportRowInput],
    lifecycle_obs: &[NativeObservation],
) -> Result<Vec<LifecycleEvidenceKey>, WorkloadError> {
    let evidence =
        proven_lifecycle_evidence(lifecycle_obs).map_err(WorkloadError::LifecycleEvidence)?;
    Ok(attach_proven_lifecycle_evidence(rows, &evidence))
}

/// Fold joined rows plus resolutions into typed assembly rows with
/// length evidence AND proved lifecycle evidence: the
/// [`input_rows_joined`] fold, then [`attach_proven_tfm_evidence`].
/// An empty `lifecycle_obs` slice is the honest no-capture shape
/// (every row keeps its absent-default unknowns).
pub fn input_rows_paired(
    rows: &[JoinedRow],
    resolutions: &HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)>,
    join: Option<&LenJoin>,
    lifecycle_obs: &[NativeObservation],
) -> Result<Vec<ReportRowInput>, WorkloadError> {
    let mut out = input_rows_joined(rows, resolutions, join);
    attach_proven_tfm_evidence(&mut out, lifecycle_obs)?;
    Ok(out)
}

/// Metadata coverage for one session: unavailable availability
/// reads unavailable; answered clean (no per-key errors across any
/// chunk, no key truncation) is complete; answered with per-key
/// errors, key truncation, or no answer at all is partial.
#[must_use]
pub fn metadata_coverage(
    availability: &MetadataAvailability,
    answered: bool,
    response_errors: bool,
    keys_truncated: bool,
) -> CoverageLevel {
    match availability {
        MetadataAvailability::Unavailable(_) => CoverageLevel::Unavailable,
        MetadataAvailability::Available => {
            if answered && !response_errors && !keys_truncated {
                CoverageLevel::Complete
            } else {
                CoverageLevel::Partial
            }
        }
    }
}

/// Attribution coverage over assembly input rows: complete when every
/// row carries an attributed status, partial otherwise (vacuously
/// complete for empty reports — nothing to attribute).
#[must_use]
pub fn attribution_coverage(rows: &[ReportRowInput]) -> CoverageLevel {
    if rows
        .iter()
        .all(|row| status_is_attributed(row.evidence.status))
    {
        CoverageLevel::Complete
    } else {
        CoverageLevel::Partial
    }
}

/// Live assembly input: joined capture, helper outcome, and the
/// view the report carries (selector + partition + grouping).
#[derive(Debug, Clone)]
pub struct LiveAssembly {
    /// Session id shared with the helper request (binds the report).
    pub session_id: String,
    /// Execution-kernel scope tag (`osrelease/boot_id`).
    pub kernel_scope: String,
    /// Capture profile name (`api-returns` — workload views refuse
    /// any other profile at the argument layer).
    pub profile: String,
    /// Joined capture rows + ledger operands + interval.
    pub capture: WorkloadCapture,
    /// Typed assembly input rows (joined rows + resolutions folded).
    pub rows: Vec<ReportRowInput>,
    /// Applied workload selector (a view, never confinement).
    pub selector: ReportSelector,
    /// Selector partition over the observed population.
    pub partition: ScopePartition,
    /// Declared row grouping (a rendering axis, never a recount).
    pub group_by: GroupBy,
    /// Metadata availability + coverage (one helper outcome).
    pub metadata: MetadataAvailability,
    /// Independent coverage.
    pub coverage: ReportCoverage,
    /// Capture window (`None` = v2 bytes; `Some` = v3/v4 bytes —
    /// set from the outcome at live finish: ungated captures carry
    /// one only when interrupted, gated captures always).
    pub window: Option<WorkloadWindow>,
    /// Counted-canary readiness receipt (`Some` exactly on gated
    /// captures — receipts force the v4 version-pick).
    pub readiness: Option<ReadinessReceipt>,
    /// Retained pre-live row count (paired with `readiness`).
    pub pre_live_count: Option<u64>,
}

/// Assemble one live typed report through the frozen entry point.
/// Consistency is ALWAYS [`SnapshotConsistency::Unproven`] (Stage 1
/// disposition: no fence soundness proof, so the ledger exports
/// `gap_unreconciled` with unknown 0 — never an exact unknown).
pub fn assemble_live(input: LiveAssembly) -> Result<WorkloadReport, WorkloadError> {
    // Live bytes stay frozen-shape unless row evidence joined or a
    // canary receipt carried: receipts force complete→v4 (P2C B1 —
    // the gated path never emits v2); otherwise complete captures
    // emit v2, interrupted captures without an evidence bundle emit
    // v3, and interrupted captures with joined evidence emit v4
    // (BadVersion-coherent: v4 requires the window, v2/v3 require
    // absent-default rows and no receipt).
    let version = if input
        .readiness
        .as_ref()
        .is_some_and(|r| r.counted_op == "final")
    {
        ReportVersion::V5
    } else if input.readiness.is_some() {
        ReportVersion::V4
    } else if input.window.is_none() {
        ReportVersion::V2
    } else if input.rows.iter().any(|row| {
        row.aead_lengths != AeadRowEvidence::absent_default()
            || row.key_length != KeyLenState::unknown_default()
            || row.tfm_flags != TfmFlagsState::unknown_default()
            || row.setkey_presence != SetkeyPresence::UnknownLifetime
    }) {
        ReportVersion::V4
    } else {
        ReportVersion::V3
    };
    // v3 is state-only: the version-pick thins the window before
    // assembly (the picker's documented shape rule — assembly
    // itself refuses details on v3, never drops them silently).
    let window = if version == ReportVersion::V3 {
        input.window.map(|w| WorkloadWindow::state_only(w.state))
    } else {
        input.window
    };
    assemble(AssemblyInput {
        session_id: input.session_id,
        kernel_identity: input.kernel_scope,
        interval_start_ns: input.capture.interval_start_ns,
        interval_end_ns: input.capture.interval_end_ns,
        consistency: SnapshotConsistency::Unproven,
        profile: input.profile,
        system_total: CountOperand {
            value: input.capture.system_total,
            saturated: input.capture.system_saturated,
            population: "global".to_string(),
        },
        per_context_saturated: false,
        refused_inserts: input.capture.refused_inserts,
        rows: input.rows,
        partition: input.partition,
        selector: input.selector,
        group_by: input.group_by,
        metadata: input.metadata,
        coverage: input.coverage,
        window,
        readiness: input.readiness,
        pre_live_count: input.pre_live_count,
        version,
        // The live aggregate path is an api-returns capture; the
        // lifecycle boundary enters only through lifecycle-backed
        // assembly (report crate producer), never here.
        boundary: kryprobe_core::workload::ObservationBoundary::ApiReturn,
    })
    .map_err(WorkloadError::Build)
}

/// Compute the exact partition behind a `--filter-cgroup-id` view:
/// each report row decides exactly once (match/non-match/unknown)
/// over per-row observations projected from the live aggregate rows
/// (native tuple from the aggregate dictionary, quantities and event
/// context from the row — `KCTX` carries no comm, so comm-constrained
/// rules stay honestly unevaluable downstream).
pub fn scope_for_filter(
    rows: &[ReportRowInput],
    agg_obs: &[NativeObservation],
    cgroup_id: u64,
) -> Result<ScopePartition, WorkloadError> {
    use kryprobe_policy::workload::{ScopedRow, WorkloadSelector, scope_rows};
    let selector =
        WorkloadSelector::cgroup(cgroup_id).map_err(|err| WorkloadError::Scope(err.to_string()))?;
    let observations = observations_for_rows(rows, agg_obs)?;
    let scoped: Vec<ScopedRow<'_>> = rows
        .iter()
        .zip(observations.iter())
        .map(|(row, observation)| ScopedRow {
            calls: row.calls,
            context: row.context,
            identity: row.identity.clone(),
            evidence: row.evidence.clone(),
            observation,
        })
        .collect();
    scope_rows(&selector, &scoped)
        .map(|outcome| outcome.partition)
        .map_err(|err| WorkloadError::Scope(err.to_string()))
}

/// Scoped-evidence marker key (SEM04): this payload describes one
/// report row's population, never the system aggregate.
pub const SCOPED_SCOPE_KEY: &str = "evidence_scope";
/// Scoped-evidence marker value: row-scoped evidence.
pub const SCOPED_SCOPE_ROW: &str = "row";
/// Captured event context block of one scoped row.
pub const SCOPED_EVENT_KEY: &str = "event";
/// Separately labeled back-reference to the system template
/// observation one scoped row was projected from.
pub const SCOPED_AGGREGATE_KEY: &str = "aggregate_obs";

/// Project one scoped observation per report row (matched by the
/// `key_hash` payload both paths derive from the same `kh`). The
/// native tuple (row discriminator, hash, family/op/result,
/// algorithm/driver/context) and the capture labels come from the
/// aggregate template dictionary; quantities (`counts.calls`) and
/// the event context (cgroup/tgid/start/uid) come from the row.
/// System-only tallies (`bytes`, latency, window, `ok`/`errors`/
/// `queued`) and the system window timestamps are omitted, never
/// restamped under the row's uid — and the template survives only as
/// the separately labeled [`SCOPED_AGGREGATE_KEY`] back-reference.
/// Fresh positional session-scoped ids number the projection in row
/// order.
pub fn observations_for_rows(
    rows: &[ReportRowInput],
    agg_obs: &[NativeObservation],
) -> Result<Vec<NativeObservation>, WorkloadError> {
    use kryprobe_core::evidence::payload_keys as K;
    let mut by_kh: HashMap<u64, &NativeObservation> = HashMap::with_capacity(agg_obs.len());
    for obs in agg_obs {
        // Identity and caller rows carry the same `key_hash`, but neither
        // names the algorithm: only an aggregate row is a template.
        let payload = &obs.backend_payload;
        if payload.get(K::ROW).and_then(|v| v.as_str()) == Some("agg")
            && let Some(kh) = payload.get(K::KEY_HASH).and_then(|v| v.as_u64())
        {
            by_kh.entry(kh).or_insert(obs);
        }
    }
    let mut out = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        let Some(template) = by_kh.get(&row.context.kh) else {
            return Err(WorkloadError::ObservationMissing(row.context.kh));
        };
        let mut obs = (*template).clone();
        obs.id = ObservationId::new(index as u64 + 1);
        let dictionary = &template.backend_payload;
        let mut scoped = serde_json::Map::new();
        // Native tuple, status annotation, and capture labels: the
        // template dictionary's allowed facts (copied only when the
        // template carries them — never invented).
        for key in [
            K::ROW,
            K::KEY_HASH,
            K::FAMILY,
            K::OP,
            K::RESULT,
            K::ALGORITHM,
            K::DRIVER,
            K::CONTEXT,
            K::STATUS_CANONICAL,
            K::CAPTURE_PROFILE,
            K::COUNT_UNIT,
            K::COMPLETION_COVERAGE,
            K::EXECUTION,
            K::RESULT_NOTE,
        ] {
            if let Some(value) = dictionary.get(key) {
                scoped.insert(key.to_owned(), value.clone());
            }
        }
        // Quantities and event context: the row's own facts. Every
        // other template key (system tallies, latency, window, flat
        // legacy quantities) stays out.
        scoped.insert(
            K::COUNTS.to_owned(),
            serde_json::json!({"calls": row.calls}),
        );
        scoped.insert(K::UID.to_owned(), serde_json::json!(row.context.uid));
        scoped.insert(
            SCOPED_SCOPE_KEY.to_owned(),
            serde_json::json!(SCOPED_SCOPE_ROW),
        );
        scoped.insert(
            SCOPED_EVENT_KEY.to_owned(),
            serde_json::json!({
                "cgroup": row.context.cgroup,
                "tgid": row.context.tgid,
                "start_ns": row.context.start_ns,
                "uid": row.context.uid,
            }),
        );
        scoped.insert(
            SCOPED_AGGREGATE_KEY.to_owned(),
            serde_json::json!(template.id.to_string()),
        );
        obs.backend_payload = serde_json::Value::Object(scoped);
        // The system window timestamps are not row facts.
        obs.started_ns = None;
        obs.ended_ns = None;
        out.push(obs);
    }
    Ok(out)
}

/// One command's post-capture workload view: grouping, optional
/// cgroup filter, optional metadata file, and the capture profile
/// name the report declares.
#[derive(Debug, Clone)]
pub struct WorkloadFinishOpts {
    /// Declared row grouping (a rendering axis, never a recount).
    pub group_by: GroupBy,
    /// Exact cgroup-id view (`None` reports the whole population).
    pub filter_cgroup_id: Option<u64>,
    /// Optional metadata file feeding the helper serve.
    pub metadata_file: Option<std::path::PathBuf>,
    /// Capture profile name (`api-returns`).
    pub profile: String,
    /// Configured capture length in seconds (`None` = unbounded):
    /// the v4 `window.requested_duration_ns` operand.
    pub requested_duration_secs: Option<u64>,
}

/// Finished workload evidence: the typed report plus the exact
/// assembly input rows behind it (scoped checks evaluate the same
/// rows the report renders — one population, two views).
#[derive(Debug, Clone)]
pub struct WorkloadFinish {
    /// The assembled typed report.
    pub report: WorkloadReport,
    /// The assembly input rows (for scoped evaluation).
    pub rows: Vec<ReportRowInput>,
    /// Typed helper diagnostics aggregated across every served
    /// chunk (`None` means unavailable — unlaunchable helper,
    /// failed serve, or any chunk without a well-formed record —
    /// never all-zero measured). Rendered on the human completion
    /// only; the frozen report bytes never carry it.
    pub diagnostics: Option<HelperDiagnostics>,
    /// Resolved display names merged across every served chunk
    /// (`None` means unavailable — unlaunchable helper, failed
    /// serve, or no chunk with a well-formed record — never an
    /// error). Rendered on the human completion only (rows without
    /// a name keep numeric identity); the frozen report bytes never
    /// carry it.
    pub display_names: Option<DisplayNames>,
}

/// Serve metadata and assemble one typed report (post-capture only):
/// the helper serve is bounded and separate from BPF drain/stop (the
/// drain stopped inside the session before this runs). Missing
/// capture, an unmintable session, or an inconsistent join refuses
/// [`WorkloadError`] (exit 1 at integration); helper failure is data
/// (raw-ID rows + typed unavailability), never an error here.
pub fn finish_workload_report(
    outcome: &LiveOutcome,
    opts: &WorkloadFinishOpts,
) -> Result<WorkloadFinish, WorkloadError> {
    let Some(capture) = outcome.workload_capture.as_ref() else {
        return Err(WorkloadError::Scope("workload capture missing".to_string()));
    };
    // P2B measured split: on gated captures the terminal capture
    // still folds pre-live calls — split at `live_since` BEFORE the
    // helper requests, so every downstream population (helper keys,
    // resolutions, rows, partition, ledger) is measured-only.
    // Ungated captures pass through untouched (frozen behavior).
    // Tier-2 P2W finding 1: a GATED finish with no live boundary
    // (R4 — the gate was cut before declaring live) yields NO
    // measured rows or totals — the measurement window never
    // opened, so the measured set is EMPTY (no rows, zeroed
    // ledger), never the terminal population. The retained v1,
    // the readiness carry-over, and exit 3 ride below unchanged.
    let owned;
    let capture = match (
        outcome.canary_receipt.is_some(),
        outcome.live_boundary.as_ref(),
    ) {
        (true, None) => {
            owned = WorkloadCapture {
                rows: Vec::new(),
                system_total: 0,
                system_saturated: false,
                // A loss counter, not a measured magnitude (the
                // split keeps it session-cumulative too).
                refused_inserts: capture.refused_inserts,
                interval_start_ns: capture.interval_start_ns,
                interval_end_ns: capture.interval_end_ns,
                len_join: None,
            };
            &owned
        }
        (_, None) => capture,
        (_, Some(boundary)) => {
            owned = split_capture_at_live(
                capture,
                &LiveSplit {
                    live_since_ns: boundary.live_since_ns,
                    read_end_ns: boundary.read_end_ns,
                    who_calls: boundary
                        .who
                        .iter()
                        .map(|row| (row.kh, row.tgid, row.calls))
                        .collect(),
                    totals_calls: boundary.totals_calls,
                },
            )?;
            &owned
        }
    };
    // The preflight pins helper + principal + kernel scope (or names
    // why metadata is unavailable); a missing preflight fails closed
    // to an unavailable helper (raw-ID rows, never a guess). The
    // kernel scope tag is required either way: the report cannot
    // exist without its execution-kernel binding.
    let preflight = outcome.workload_preflight.as_ref();
    let launchable = preflight.is_some_and(|p| p.launchable());
    let kernel_scope = preflight
        .and_then(|p| p.kernel_scope.clone())
        .unwrap_or_default();
    if kernel_scope.is_empty() {
        return Err(WorkloadError::Scope("kernel scope unreadable".to_string()));
    }
    // The gated session/v1 and workload report share one session id
    // (binds the pair); ungated finishes mint fresh (frozen).
    let session_id = match outcome.api_session.as_ref() {
        Some(session) => session.session_id.clone(),
        None => mint_session_id()?,
    };
    let (batch, keys_truncated) = request_keys(&capture.rows, &kernel_scope, &session_id);
    let mut availability = match preflight {
        Some(p) => p
            .unavailable
            .map(MetadataAvailability::Unavailable)
            .unwrap_or(MetadataAvailability::Available),
        None => MetadataAvailability::Unavailable(MetadataUnavailable::HelperRefused),
    };
    let mut resolutions: HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)> =
        HashMap::new();
    let mut answered = false;
    let mut response_errors = false;
    let mut diagnostics: Option<HelperDiagnostics> = None;
    let mut display_names: Option<DisplayNames> = None;
    if launchable {
        let preflight = preflight.expect("launchable preflight");
        let helper = preflight.helper.as_ref().expect("launchable helper");
        let identity = preflight
            .helper_identity
            .as_ref()
            .expect("launchable identity");
        // The serve re-verifies the preflight pin and fd-execs the
        // same image (C1 A1): a post-preflight replacement refuses.
        let pinned = PinnedHelper {
            path: helper.clone(),
            identity: *identity,
        };
        let principal = preflight.principal.as_ref().expect("launchable principal");
        // Byte-budget batches (finding C3): every chunk encodes
        // within budget, binds to its own request inside the serve,
        // and merges here (keys disjoint across chunks, total bounded
        // by the input keys). Any chunk failure degrades the whole
        // serve, exactly as the old single request did.
        let interval = SnapshotInterval {
            start_ns: capture.interval_start_ns,
            end_ns: capture.interval_end_ns,
        };
        let batches = split_request_batches(&batch.session_id, batch.keys, interval);
        let mut merged: HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)> =
            HashMap::new();
        let mut merged_names: Option<DisplayNames> = None;
        // Zero captured keys split into zero requests: preserve the
        // frozen empty-request refusal (C2 C5) — an empty key set is
        // what `SnapshotRequest::validate` refuses with `ParseFailed`
        // (snapshot.rs), so the finish degrades exactly as if that
        // single empty request had been encoded: typed refusal, no
        // answer, never `Available`.
        let mut failed: Option<MetadataUnavailable> = None;
        if batches.is_empty() {
            failed = Some(MetadataUnavailable::ParseFailed);
        } else if let Err(breach) = check_report_chunk_budget(batches.len()) {
            // Report-wide launch budget (I02, PRIV03 option b): past
            // the bound the whole serve degrades typed with ZERO
            // launches (the loop below is skipped) — raw-ID rows
            // plus unavailable metadata, exactly as any other chunk
            // failure. All-or-nothing preserved: partial chunk
            // answers never reach the rows.
            failed = Some(breach);
        }
        // Chunk diagnostics fold checked (overflow saturates with
        // the explicit marker); any chunk without a well-formed
        // record voids the aggregate — a partial sum would mislabel.
        let mut folded: Option<HelperDiagnostics> = Some(HelperDiagnostics::new());
        for request in &batches {
            // A pre-set failure (empty request or budget breach)
            // serves nothing: the breach path launches zero
            // helpers, then folds the typed refusal below.
            if failed.is_some() {
                break;
            }
            match serve_pinned_snapshot_with_diagnostics(
                &pinned,
                principal,
                opts.metadata_file.as_deref(),
                request,
                HELPER_ATTEMPT_TIMEOUT,
            ) {
                Ok(served) => {
                    response_errors |= !served.response.errors.is_empty();
                    merged.extend(resolutions_from_response(&served.response));
                    match (&mut folded, served.diagnostics) {
                        (Some(acc), Some(chunk)) => acc.accumulate(&chunk),
                        _ => folded = None,
                    }
                    // Display names merge across chunks; a chunk
                    // without a record contributes nothing (names are
                    // sparse by design — unlike diagnostics, absence
                    // never voids the aggregate). A failed serve drops
                    // every partial name below, exactly like the
                    // resolutions (all-or-nothing preserved).
                    if let Some(record) = served.display_names {
                        match &mut merged_names {
                            Some(acc) => acc.merge(record),
                            None => merged_names = Some(record),
                        }
                    }
                }
                Err(kind) => {
                    failed = Some(kind);
                    break;
                }
            }
        }
        match failed {
            None => {
                // All-or-nothing: partial chunk answers never reach
                // the rows (a failed serve folds raw-ID rows, as
                // before — enrichment degrades, never half-applies).
                resolutions = merged;
                answered = true;
                availability = MetadataAvailability::Available;
                diagnostics = folded;
                display_names = merged_names;
            }
            Some(kind) => {
                availability = MetadataAvailability::Unavailable(kind);
            }
        }
    }
    finish_with_response(
        capture,
        opts,
        batch.session_id,
        &kernel_scope,
        &resolutions,
        &availability,
        answered,
        response_errors,
        keys_truncated,
        diagnostics,
        display_names,
        outcome,
    )
}

/// Fold one helper outcome (merged chunk resolutions or typed
/// unavailability) into the typed report: resolutions attach to
/// rows, coverage reads the outcome, the selector partitions the
/// observed population.
#[allow(clippy::too_many_arguments)]
fn finish_with_response(
    capture: &WorkloadCapture,
    opts: &WorkloadFinishOpts,
    session_id: String,
    kernel_scope: &str,
    resolutions: &HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)>,
    availability: &MetadataAvailability,
    answered: bool,
    response_errors: bool,
    keys_truncated: bool,
    diagnostics: Option<HelperDiagnostics>,
    display_names: Option<DisplayNames>,
    outcome: &LiveOutcome,
) -> Result<WorkloadFinish, WorkloadError> {
    // Ungated length evidence: gated rows stay absent-default because
    // their tails are terminal-cumulative and unsplittable at
    // `live_since` (no boundary tails exist to subtract — the receipt
    // carries the v4-ness instead).
    let join = if outcome.live_boundary.is_none() {
        capture.len_join.as_ref()
    } else {
        None
    };
    let mut rows = input_rows_joined(&capture.rows, resolutions, join);
    let evidence = rows.iter().any(has_length_evidence);
    // P2C window: gated captures always carry a window (Complete
    // on full-length runs — receipts force v4); ungated captures
    // carry one when they were cut short (v3 bytes) or observed a
    // length (v4 — older formats cannot carry it).
    // Requested comes from the caller config (`None` = unbounded);
    // actual is the report interval length; stop names the cut (the
    // R4 reason when the gate itself was cut, `sigint` when the
    // window was cut post-live).
    let gated = outcome.canary_receipt.is_some();
    // A capture that ran its full length but failed its closing loss
    // check is not complete: say so, with the reason the session gives.
    let failed = outcome.closing_failure().map(str::to_owned);
    let cut = outcome.interrupted || failed.is_some();
    let window = if gated || cut || evidence {
        let stop_reason = if failed.is_some() {
            failed
        } else if outcome.interrupted {
            Some(
                outcome
                    .canary_receipt
                    .as_ref()
                    .and_then(|receipt| receipt.failure_reason.clone())
                    .unwrap_or_else(|| kryprobe_privilege::host::stop_signal_reason().to_owned()),
            )
        } else {
            None
        };
        Some(WorkloadWindow {
            state: if cut {
                WindowState::Interrupted
            } else {
                WindowState::Complete
            },
            requested_duration_ns: opts
                .requested_duration_secs
                .map(|secs| secs.saturating_mul(1_000_000_000)),
            actual_duration_ns: Some(
                capture
                    .interval_end_ns
                    .saturating_sub(capture.interval_start_ns),
            ),
            stop_reason,
        })
    } else {
        None
    };
    if window.is_none() {
        // v2 carries no length evidence, not even a reason it is unknown.
        rows = input_rows_joined(&capture.rows, resolutions, None);
    }
    // P2C readiness carry-over: the gated receipt plus the retained
    // pre-live row count (both or neither — ungated captures carry
    // no receipt, and assembly refuses a half-present pair).
    let readiness = outcome.canary_receipt.as_ref().map(|receipt| {
        let coverage =
            if receipt.gaps.is_empty() && receipt.attached_points == receipt.expected_points {
                AttachCoverage::Complete
            } else {
                AttachCoverage::Partial
            };
        ReadinessReceipt {
            canary_seen: receipt.seen,
            canary_expected: u32::try_from(receipt.expected).expect("canary_expected is 32"),
            counted_family: receipt.family.to_owned(),
            counted_op: receipt.op.to_owned(),
            counted_algorithm: receipt.alg.to_owned(),
            attach_coverage: coverage,
            live_since_ns: receipt.live_since_ns,
            failure_reason: receipt.failure_reason.clone(),
            foreign_error_rows: receipt.foreign_error_rows,
            driven_agg_calls: receipt.driven_agg_calls,
            driven_who_calls: receipt.driven_who_calls,
            ktot_gap: receipt.ktot_gap,
            capture_tgid: receipt.own_tgid,
        }
    });
    let pre_live_count = outcome
        .api_session
        .as_ref()
        .map(|session| session.pre_live_count() as u64);
    // Capture coverage is partial by construction while the ledger
    // is unproven (Stage 1 disposition: the exact unknown is
    // unavailable, so the capture account is incomplete); correlation
    // is complete for the declared M1 boundary (one observation
    // boundary — nothing to correlate across).
    let coverage = kryprobe_report::workload::ReportCoverage {
        capture: CoverageLevel::Partial,
        attribution: attribution_coverage(&rows),
        metadata: metadata_coverage(availability, answered, response_errors, keys_truncated),
        correlation: CoverageLevel::Complete,
    };
    let (selector, partition) = match opts.filter_cgroup_id {
        None => {
            let sum: u64 = rows.iter().map(|row| row.calls).sum();
            (
                ReportSelector::None,
                ScopePartition::from_counts(sum, 0, 0).map_err(WorkloadError::Scope)?,
            )
        }
        Some(id) => (
            ReportSelector::CgroupId(id),
            scope_for_filter(&rows, &outcome.observations, id)?,
        ),
    };
    let report = assemble_live(LiveAssembly {
        session_id,
        kernel_scope: kernel_scope.to_string(),
        profile: opts.profile.clone(),
        capture: capture.clone(),
        rows: rows.clone(),
        selector,
        partition,
        group_by: opts.group_by,
        metadata: *availability,
        coverage,
        window,
        readiness,
        pre_live_count,
    })?;
    Ok(WorkloadFinish {
        report,
        rows,
        diagnostics,
        display_names,
    })
}

/// Pre-capture metadata gate: the file must exist, be a regular
/// file, and fit the metadata byte budget. Stats only — content is
/// NEVER read here (the helper reads and validates it; the
/// privileged CLI never parses metadata bytes). Failure is a usage
/// error (exit 2), reported before capture starts.
pub fn precheck_metadata_file(
    tool: &str,
    path: &std::path::Path,
    stderr: &mut dyn std::io::Write,
) -> Result<(), i32> {
    use kryprobe_core::workload::MAX_METADATA_BYTES;
    let meta = std::fs::symlink_metadata(path);
    let usable = meta.as_ref().is_ok_and(|m| m.file_type().is_file())
        && meta
            .as_ref()
            .is_ok_and(|m| m.len() <= MAX_METADATA_BYTES as u64);
    if usable {
        Ok(())
    } else {
        let _ = writeln!(
            stderr,
            "{tool}: cannot use workload metadata '{}' (missing, not a regular file, or over the size budget)",
            path.display()
        );
        Err(2)
    }
}

/// Exit intent for one rendered workload report: 0 when the evidence
/// is complete, 3 when the window was cut short or the report names
/// gaps (unreconciled ledger gap or any non-complete coverage
/// dimension). Reports never violate (no policy evaluated here).
#[must_use]
pub fn workload_exit_code(report: &WorkloadReport, interrupted: bool) -> i32 {
    if interrupted
        || report.ledger.gap_unreconciled
        || report.coverage.capture != CoverageLevel::Complete
        || report.coverage.attribution != CoverageLevel::Complete
        || report.coverage.metadata != CoverageLevel::Complete
        || report.coverage.correlation != CoverageLevel::Complete
    {
        3
    } else {
        0
    }
}

/// Terminal miss section for the human workload report (finding
/// C4): per-program guard skips with the stable (section,
/// program-ID) join keys, per-operation run qualification, and
/// unavailable reasons verbatim. Sorted by (section, program ID)
/// for determinism. Global telemetry only — never distributed
/// across context rows (rows render from the frozen report, which
/// this section does not touch).
pub fn render_miss_section(misses: Option<&MissTerminal>) -> String {
    let Some(misses) = misses else {
        return "misses: unavailable (not collected)\n".to_owned();
    };
    match misses {
        MissTerminal::Available(deltas) => {
            let mut deltas: Vec<_> = deltas.iter().collect();
            deltas.sort_by(|a, b| (&a.section, a.program_id).cmp(&(&b.section, b.program_id)));
            let mut text = format!("misses: {} program(s)\n", deltas.len());
            for delta in deltas {
                let run = delta
                    .run_delta
                    .map_or("unavailable".to_owned(), |run| run.to_string());
                text.push_str(&format!(
                    "  {} id={} baseline={} current={} delta={} run={}\n",
                    sanitize_cell(&delta.section),
                    delta.program_id,
                    delta.miss_baseline,
                    delta.miss_current,
                    delta.miss_delta,
                    run,
                ));
            }
            text
        }
        MissTerminal::Unavailable { reason } => {
            format!("misses: unavailable ({})\n", sanitize_cell(reason))
        }
    }
}

/// Helper-diagnostics section for the human workload report
/// (finding PRIV04): the approved fixed counters in declaration
/// order plus the saturation marker, or an explicit unavailable
/// marker — never all-zero for missing. Numeric-only rendering
/// (no helper strings, paths, or payload bytes can reach it — the
/// typed boundary carries numbers alone).
pub fn render_diagnostics_section(diagnostics: Option<&HelperDiagnostics>) -> String {
    let Some(diagnostics) = diagnostics else {
        return "helper-diagnostics: unavailable\n".to_owned();
    };
    format!(
        "helper-diagnostics: positive_hits={} positive_misses={} negative_hits={} \
         inserts={} insert_refused_full={} negative_inserts={} negative_refused_full={} \
         tombstone_inserts={} tombstone_refused_full={} expired_evictions={} \
         reuse_detected={} refresh_throttled={} deadline_trips={} scan_budget_trips={} \
         symlink_refused={} denied={} not_host_path={} gone_during_scan={} \
         migration_skipped={} pid_lifetime_refused_full={} saturated={}\n",
        diagnostics.positive_hits,
        diagnostics.positive_misses,
        diagnostics.negative_hits,
        diagnostics.inserts,
        diagnostics.insert_refused_full,
        diagnostics.negative_inserts,
        diagnostics.negative_refused_full,
        diagnostics.tombstone_inserts,
        diagnostics.tombstone_refused_full,
        diagnostics.expired_evictions,
        diagnostics.reuse_detected,
        diagnostics.refresh_throttled,
        diagnostics.deadline_trips,
        diagnostics.scan_budget_trips,
        diagnostics.symlink_refused,
        diagnostics.denied,
        diagnostics.not_host_path,
        diagnostics.gone_during_scan,
        diagnostics.migration_skipped,
        diagnostics.pid_lifetime_refused_full,
        diagnostics.saturated,
    )
}

/// Human workload report text: the frozen report rendering (with
/// resolved display names, v0.5.0 P2E) plus the terminal miss
/// section (finding C4), the helper-diagnostics section (finding
/// PRIV04), and the names marker line. The JSON format stays pure
/// (frozen schema — misses, diagnostics, and names ride text only).
pub fn render_workload_text(outcome: &LiveOutcome, finished: &WorkloadFinish) -> String {
    let empty = DisplayNames::empty();
    let names = finished.display_names.as_ref().unwrap_or(&empty);
    let mut text = finished.report.render_text_with_names(names);
    text.push_str(&render_miss_section(outcome.workload_misses.as_ref()));
    text.push_str(&render_diagnostics_section(finished.diagnostics.as_ref()));
    text.push_str(&render_names_section(
        &finished.report,
        finished.display_names.as_ref(),
    ));
    text
}

/// Display-names marker line (v0.5.0 P2E): how many eligible names
/// the table above SHOWS, and — when the transport record hit its
/// byte budget — how many were honestly withheld (those rows keep
/// numeric identity). Retained-but-capped names (past the 64-row
/// display limit) are covered by the rows trailer, never counted
/// here. Absent entirely when no names were served, so nameless
/// finishes render byte-identically with no trailer.
pub fn render_names_section(report: &WorkloadReport, names: Option<&DisplayNames>) -> String {
    let Some(names) = names else {
        return String::new();
    };
    if names.is_empty() && names.omitted() == 0 {
        return String::new();
    }
    let shown = report.count_shown_names(names);
    if names.omitted() == 0 {
        format!("names: {shown} shown\n")
    } else {
        format!(
            "names: {shown} shown, {} omitted (truncated)\n",
            names.omitted()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_watch::fixtures::agg_obs;
    use kryprobe_abi::kcrypto_ctx::{KCtxKey, VCtx};
    use kryprobe_core::workload::METHOD_METADATA_FILE;
    use kryprobe_core::workload::{
        BindingProvenance, ContainerRef, KernelIdentity, MetadataEntry, MetadataSnapshot,
        Relationship, SnapshotInterval, SnapshotKey, SnapshotRequest, ValidityInterval,
        WorkloadOrigin, validate_session_id,
    };
    use kryprobe_report::workload::{ReportLedger, ReportScope, ReportSession, report_from_bytes};

    const SESSION: &str = "0123456789abcdef0123456789abcdef";
    const SCOPE: &str = "test-release/test-boot-id";

    fn native(family: u8, algorithm: &str, driver: Option<&str>) -> NativeIdentity {
        NativeIdentity::new(family, 2, 0, 0, algorithm, driver)
    }

    fn parsed(kh: u64, native: NativeIdentity) -> ParsedNative {
        ParsedNative {
            kh,
            native,
            kind: ExecutionKind::Proc,
        }
    }

    fn ctx_row(kh: u64, cgroup: u64, tgid: u32, calls: u64) -> CtxSnapshot {
        CtxSnapshot {
            key: KCtxKey {
                kh,
                cgroup,
                tgid,
                uid: 1000,
                start_ns: 555,
            },
            val: VCtx {
                calls,
                ..VCtx::default()
            },
        }
    }

    #[test]
    fn join_matches_each_context_to_its_native() {
        let natives = vec![
            parsed(7, native(1, "cbc(aes)", Some("aesni"))),
            parsed(9, native(2, "sha256", None)),
        ];
        let ctx = vec![ctx_row(7, 42, 100, 5), ctx_row(9, 43, 101, 8)];
        let rows = join_ctx_rows(&ctx, &natives).expect("joins");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].calls, 5);
        assert_eq!(rows[0].native.algorithm, "cbc(aes)");
        assert_eq!(rows[0].context.cgroup, 42);
        assert_eq!(rows[1].native.driver, None);
        // Identical re-inserts (same kh, same native) are idempotent.
        let mut doubled = natives.clone();
        doubled.extend(natives.clone());
        assert_eq!(join_ctx_rows(&ctx, &doubled).expect("joins").len(), 2);
    }

    #[test]
    fn join_refuses_missing_and_ambiguous_natives() {
        let natives = vec![parsed(7, native(1, "cbc(aes)", Some("aesni")))];
        assert_eq!(
            join_ctx_rows(&[ctx_row(8, 42, 100, 5)], &natives),
            Err(WorkloadError::NativeUnknown(8))
        );
        // Only a length was read for kh 8: the counted row survives.
        let mut length_only = ctx_row(8, 42, 100, 0);
        length_only.val.authsize_known = 1;
        let rows = join_ctx_rows(&[ctx_row(7, 42, 100, 5), length_only], &natives).expect("joins");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].calls, 5);
        let colliding = vec![
            parsed(7, native(1, "cbc(aes)", Some("aesni"))),
            parsed(7, native(1, "ecb(aes)", Some("aesni"))),
        ];
        assert_eq!(
            join_ctx_rows(&[ctx_row(7, 42, 100, 5)], &colliding),
            Err(WorkloadError::AmbiguousNative(7))
        );
    }

    #[test]
    fn execution_kind_decodes_native_context_codes() {
        assert_eq!(execution_kind_for_ctx(0), ExecutionKind::Proc);
        assert_eq!(execution_kind_for_ctx(1), ExecutionKind::Kthread);
        assert_eq!(execution_kind_for_ctx(2), ExecutionKind::Softirq);
        assert_eq!(execution_kind_for_ctx(3), ExecutionKind::Unknown);
        assert_eq!(execution_kind_for_ctx(9), ExecutionKind::Unknown);
    }

    #[test]
    fn request_keys_dedupe_sort_and_cap() {
        let natives = vec![parsed(7, native(1, "a", None))];
        let rows = join_ctx_rows(
            &[
                ctx_row(7, 9, 3, 1),
                ctx_row(7, 9, 3, 2),
                ctx_row(7, 5, 1, 3),
            ],
            &natives,
        )
        .expect("joins");
        let (batch, truncated) = request_keys(&rows, SCOPE, SESSION);
        assert!(!truncated);
        assert_eq!(batch.session_id, SESSION);
        // Sorted ((5,1,555) before (9,3,555)), deduplicated.
        assert_eq!(batch.keys.len(), 2);
        assert_eq!(batch.keys[0].cgroup, 5);
        assert_eq!(batch.keys[1].cgroup, 9);
        // 300 distinct triples cap at the frozen association bound.
        let many: Vec<CtxSnapshot> = (0..300)
            .map(|i| ctx_row(7, 1000 + i, i as u32, 1))
            .collect();
        let rows = join_ctx_rows(&many, &natives).expect("joins");
        let (batch, truncated) = request_keys(&rows, SCOPE, SESSION);
        assert!(truncated);
        assert_eq!(batch.keys.len(), MAX_SNAPSHOT_ASSOCIATIONS);
    }

    #[test]
    fn session_ids_mint_32_hex() {
        let first = mint_session_id().expect("mints");
        let second = mint_session_id().expect("mints");
        for id in [&first, &second] {
            validate_session_id(id).expect("32 lowercase hex");
        }
        assert_ne!(first, second, "mints are unique");
    }

    fn capture_two_rows() -> (WorkloadCapture, Vec<ParsedNative>) {
        let natives = vec![
            parsed(7, native(1, "cbc(aes)", Some("aesni"))),
            parsed(9, native(4, "md5", Some("md5-generic"))),
        ];
        let terminal = TerminalWorkload {
            natives: natives.clone(),
            system_total: 30,
            system_saturated: false,
            interval_start_ns: 100,
            interval_end_ns: 1000,
        };
        let capture = join_capture(
            &terminal,
            &[ctx_row(7, 42, 100, 20), ctx_row(9, 43, 101, 10)],
            0,
        )
        .expect("joins");
        (capture, natives)
    }

    fn assemble_two_rows(capture: &WorkloadCapture, rows: Vec<ReportRowInput>) -> WorkloadReport {
        let sum: u64 = rows.iter().map(|row| row.calls).sum();
        assemble_live(LiveAssembly {
            session_id: SESSION.to_string(),
            kernel_scope: SCOPE.to_string(),
            profile: "api-returns".to_string(),
            capture: capture.clone(),
            rows,
            selector: ReportSelector::None,
            partition: ScopePartition::from_counts(sum, 0, 0).expect("partition"),
            group_by: GroupBy::Cgroup,
            metadata: MetadataAvailability::Unavailable(MetadataUnavailable::NoPrincipal),
            coverage: ReportCoverage {
                capture: CoverageLevel::Partial,
                attribution: CoverageLevel::Partial,
                metadata: CoverageLevel::Unavailable,
                correlation: CoverageLevel::Complete,
            },
            window: None,
            readiness: None,
            pre_live_count: None,
        })
        .expect("assembles")
    }

    #[test]
    fn live_report_exports_gap_never_exact_unknown() {
        // Raw-ID capture (no helper): rows stay unresolved, the ledger
        // exports the gap with unknown 0, the exit names partial.
        let (capture, _) = capture_two_rows();
        let rows = input_rows(&capture.rows, &HashMap::new());
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(row.identity, WorkloadIdentity::none());
            assert_eq!(
                row.evidence,
                AttributionEvidence::unresolved(Relationship::HookContext)
            );
        }
        let report = assemble_two_rows(&capture, rows);
        assert!(report.ledger.gap_unreconciled);
        assert_eq!(report.ledger.unknown, 0);
        assert_eq!(report.ledger.per_context_sum, 30);
        assert_eq!(report.ledger.system_total, 30);
        // Bare unresolved rows stay implicit on the wire (frozen
        // raw-id fixture shape) and render explicit unknown.
        for row in &report.rows {
            assert!(row.workload.is_none());
            assert!(row.evidence.is_none());
        }
        assert_eq!(workload_exit_code(&report, false), 3);
        let text = report.render_text();
        assert!(text.contains("gap unreconciled"), "{text}");
        assert!(text.contains("unavailable (no_principal)"), "{text}");
    }

    fn paired_lifecycle_obs(pair: Option<(u64, u64, u32, u32, u64)>) -> NativeObservation {
        use kryprobe_core::enums::{BackendId, CallKind, EvidencePhase, OperationClass};
        use kryprobe_core::evidence::{IntegrityRef, NativeResult};
        use kryprobe_core::ids::ObservationId;
        let (kh, cgroup, tgid, uid, start_ns) = match pair {
            Some((kh, cgroup, tgid, uid, start_ns)) => (
                serde_json::json!(kh),
                serde_json::json!(cgroup),
                serde_json::json!(tgid),
                serde_json::json!(uid),
                serde_json::json!(start_ns),
            ),
            None => (
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
            ),
        };
        NativeObservation {
            id: ObservationId::new(1),
            backend: BackendId::KCrypto,
            target: None,
            object: None,
            implementation: None,
            phase: EvidencePhase::Completed,
            call_kind: CallKind::Operation,
            operation_class: OperationClass::Unknown,
            native_name: None,
            native_code: None,
            native_result: NativeResult::KCrypto { status: 0 },
            started_ns: None,
            ended_ns: None,
            correlation: None,
            integrity: IntegrityRef::new(0),
            backend_payload: serde_json::json!({
                "row": "lifecycle",
                "tfm_flags": 0,
                "tfm_flags_state": "known_fips_false",
                "setkey_presence": "successful",
                "pair_kh": kh,
                "pair_cgroup": cgroup,
                "pair_tgid": tgid,
                "pair_uid": uid,
                "pair_start_ns": start_ns,
            }),
        }
    }

    #[test]
    fn proven_pairing_attaches_only_carried_tuple_rows() {
        let (capture, _) = capture_two_rows();
        let plain = input_rows(&capture.rows, &HashMap::new());
        let key0 = plain[0].context.accounting_key();
        let paired = paired_lifecycle_obs(Some(key0));
        let unprovable = paired_lifecycle_obs(None);
        // Tier-2 V1: the capture rows hold 20 and 10 calls, so one
        // observation proves neither row's population — both stay
        // explicitly unknown and no key attaches.
        let mut uncovered = input_rows(&capture.rows, &HashMap::new());
        let attached = attach_proven_tfm_evidence(&mut uncovered, &[paired.clone(), unprovable])
            .expect("proven pairing folds");
        assert!(
            attached.is_empty(),
            "multi-call rows gain no evidence: {attached:?}"
        );
        for row in &uncovered {
            assert_eq!(row.tfm_flags, TfmFlagsState::unknown_default());
            assert_eq!(row.setkey_presence, SetkeyPresence::UnknownLifetime);
        }
        // Positive control: the same observation fully covers a
        // single-call row, so measured zero arrives via the caller.
        let mut single = capture.rows.clone();
        single[0].calls = 1;
        let out = input_rows_paired(
            &single,
            &HashMap::new(),
            None,
            std::slice::from_ref(&paired),
        )
        .expect("proven pairing folds");
        assert_eq!(
            out[0].tfm_flags,
            TfmFlagsState::Known {
                flags: 0,
                fips_compliance: Some(false),
            },
            "measured zero arrives via the new caller"
        );
        assert_eq!(out[0].setkey_presence, SetkeyPresence::Successful);
        assert_eq!(out[1].tfm_flags, TfmFlagsState::unknown_default());
        assert_eq!(out[1].setkey_presence, SetkeyPresence::UnknownLifetime);

        let mut bad = paired;
        bad.backend_payload["pair_kh"] = serde_json::json!("sekrit-pairing-canary-91c2");
        let err = input_rows_paired(&capture.rows, &HashMap::new(), None, &[bad])
            .expect_err("mistyped pairing tuple refuses");
        assert_eq!(
            err,
            WorkloadError::LifecycleEvidence(LifecycleEvidenceError::BadPairingKey)
        );
        assert!(
            !format!("{err}").contains("sekrit-pairing-canary-91c2"),
            "refusal leaves no input bytes: {err}"
        );
    }

    fn asserted_response() -> SnapshotResponse {
        // One Asserted association via the frozen pure resolver: the
        // file claims cgroup 42 with a validity covering the counted
        // interval; cgroup 43 has no entry (stays unresolved).
        let request = SnapshotRequest {
            session_id: SESSION.to_string(),
            keys: vec![
                kryprobe_core::workload::SnapshotKey {
                    kernel_scope: SCOPE.to_string(),
                    cgroup: 42,
                    tgid: 100,
                    start_ns: 555,
                },
                kryprobe_core::workload::SnapshotKey {
                    kernel_scope: SCOPE.to_string(),
                    cgroup: 43,
                    tgid: 101,
                    start_ns: 555,
                },
            ],
            capture_interval: Some(SnapshotInterval {
                start_ns: 100,
                end_ns: 1000,
            }),
        };
        let snapshot = MetadataSnapshot {
            collector: "workload-test".to_string(),
            snapshot_interval: SnapshotInterval {
                start_ns: 100,
                end_ns: 1000,
            },
            kernel_identity: KernelIdentity::Known(SCOPE.to_string()),
            entries: vec![MetadataEntry {
                container: Some(ContainerRef {
                    runtime: "docker://host-a".to_string(),
                    id: "70f16eb35cd4991d07a1545beb8522e7f3f59b6642aa2f2afecff68f2be2eb57"
                        .to_string(),
                    lifetime: None,
                }),
                pod: None,
                cluster: None,
                node: None,
                ancestor_container: None,
                display_name: None,
                cgroup_id: Some(42),
                binding: kryprobe_core::workload::BindingProvenance {
                    method: kryprobe_core::workload::METHOD_METADATA_FILE.to_string(),
                    source: kryprobe_core::workload::WorkloadOrigin::OperatorMetadataFile,
                    status: AttributionStatus::Asserted,
                    validity: Some(ValidityInterval::monotonic(100, 1000)),
                },
            }],
        };
        kryprobe_core::workload::resolve(&request, &snapshot).expect("resolves")
    }

    #[test]
    fn attributed_rows_carry_identity_and_evidence() {
        let (capture, _) = capture_two_rows();
        let response = asserted_response();
        assert!(response.errors.is_empty());
        let resolutions = resolutions_from_response(&response);
        assert_eq!(resolutions.len(), 2);
        let rows = input_rows(&capture.rows, &resolutions);
        // Cgroup 42 asserted; cgroup 43 explicitly unresolved.
        assert!(rows[0].identity.is_resolved());
        assert_eq!(rows[0].evidence.status, AttributionStatus::Asserted);
        assert_eq!(rows[1].identity, WorkloadIdentity::none());
        assert_eq!(rows[1].evidence.status, AttributionStatus::Unresolved);
        assert_eq!(attribution_coverage(&rows), CoverageLevel::Partial);
        let all = vec![rows[0].clone()];
        assert_eq!(attribution_coverage(&all), CoverageLevel::Complete);
        assert_eq!(attribution_coverage(&[]), CoverageLevel::Complete);
        // Metadata coverage follows the helper outcome, never the rows.
        assert!(response.errors.is_empty());
        assert_eq!(
            metadata_coverage(&MetadataAvailability::Available, true, false, false),
            CoverageLevel::Complete
        );
        assert_eq!(
            metadata_coverage(&MetadataAvailability::Available, true, false, true),
            CoverageLevel::Partial
        );
        assert_eq!(
            metadata_coverage(&MetadataAvailability::Available, true, true, false),
            CoverageLevel::Partial
        );
        assert_eq!(
            metadata_coverage(&MetadataAvailability::Available, false, false, false),
            CoverageLevel::Partial
        );
        assert_eq!(
            metadata_coverage(
                &MetadataAvailability::Unavailable(MetadataUnavailable::NoPrincipal),
                false,
                false,
                false
            ),
            CoverageLevel::Unavailable
        );
    }

    #[test]
    fn splitter_packs_by_byte_budget() {
        // 256 max-scope keys: every emitted batch fits the budget,
        // their union covers the input exactly once, in order.
        let keys: Vec<SnapshotKey> = (0..256u64)
            .map(|i| SnapshotKey {
                kernel_scope: "s".repeat(128),
                cgroup: i,
                tgid: i as u32,
                start_ns: i,
            })
            .collect();
        let batches = split_request_batches(
            "0123456789abcdef0123456789abcdef",
            keys,
            SnapshotInterval {
                start_ns: 100,
                end_ns: 1000,
            },
        );
        assert!(batches.len() > 1, "max-scope keys split: {}", batches.len());
        let mut seen = Vec::new();
        for batch in &batches {
            encode_request(batch).expect("batch fits the budget");
            assert_eq!(batch.session_id, "0123456789abcdef0123456789abcdef");
            seen.extend(batch.keys.iter().map(|key| key.cgroup));
        }
        seen.sort_unstable();
        assert_eq!(seen, (0..256u64).collect::<Vec<_>>());
        // A small batch stays whole.
        let small: Vec<SnapshotKey> = (0..3u64)
            .map(|i| SnapshotKey {
                kernel_scope: "test-scope".to_string(),
                cgroup: i,
                tgid: i as u32,
                start_ns: i,
            })
            .collect();
        let single = split_request_batches(
            "0123456789abcdef0123456789abcdef",
            small,
            SnapshotInterval {
                start_ns: 100,
                end_ns: 1000,
            },
        );
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].keys.len(), 3);
    }

    /// I02 (PRIV03) report-wide launch budget: at most
    /// [`MAX_REPORT_CHUNKS`] chunk serves per report; the check
    /// accepts the boundary exactly.
    #[test]
    fn report_chunk_budget_accepts_within_max() {
        assert_eq!(check_report_chunk_budget(0), Ok(()));
        assert_eq!(check_report_chunk_budget(1), Ok(()));
        assert_eq!(check_report_chunk_budget(MAX_REPORT_CHUNKS), Ok(()));
    }

    /// I02 (PRIV03): past the budget the check degrades typed
    /// ([`MetadataUnavailable::BudgetExceeded`]) — the finish folds
    /// that into unavailable metadata with zero launches, never a
    /// silent skip and never an error.
    #[test]
    fn report_chunk_budget_refuses_beyond_max() {
        assert_eq!(
            check_report_chunk_budget(MAX_REPORT_CHUNKS + 1),
            Err(MetadataUnavailable::BudgetExceeded)
        );
        assert_eq!(
            check_report_chunk_budget(usize::MAX),
            Err(MetadataUnavailable::BudgetExceeded)
        );
    }

    /// I02 (PRIV03) margin pin: 256 max-size keys (the key-cap worst
    /// case) split within the report budget — the bound is a
    /// backstop behind the key cap, never a trip on legitimate
    /// reports. If key encoding ever grows past this, the pin fails
    /// loudly here instead of degrading production reports.
    #[test]
    fn splitter_256_max_keys_within_report_budget() {
        let keys: Vec<SnapshotKey> = (0..256u64)
            .map(|i| SnapshotKey {
                kernel_scope: "s".repeat(128),
                cgroup: i,
                tgid: i as u32,
                start_ns: i,
            })
            .collect();
        let batches = split_request_batches(
            "0123456789abcdef0123456789abcdef",
            keys,
            SnapshotInterval {
                start_ns: 100,
                end_ns: 1000,
            },
        );
        assert!(
            batches.len() <= MAX_REPORT_CHUNKS,
            "256 max-size keys split within budget: {}",
            batches.len()
        );
        check_report_chunk_budget(batches.len()).expect("within budget");
    }

    #[test]
    fn filter_partition_is_exact_per_row() {
        let natives = vec![parsed(7, native(1, "a", None))];
        let capture = join_capture(
            &TerminalWorkload {
                natives,
                system_total: 100,
                system_saturated: false,
                interval_start_ns: 100,
                interval_end_ns: 1000,
            },
            &[
                ctx_row(7, 5, 1, 20),
                ctx_row(7, 5, 2, 30),
                ctx_row(7, 7, 3, 10),
                ctx_row(7, 0, 4, 5),
            ],
            0,
        )
        .expect("joins");
        let rows = input_rows(&capture.rows, &HashMap::new());
        let mut obs = agg_obs(1, "sk", "encrypt", "ok", "a", "d", "process", 1, 1, 1, 0, 0);
        obs.backend_payload["key_hash"] = serde_json::json!(7u64);
        let partition = scope_for_filter(&rows, &[obs], 5).expect("scopes");
        assert_eq!(partition.matched(), 50);
        assert_eq!(partition.nonmatched(), 10);
        assert_eq!(partition.unknown_match(), 5);
        assert_eq!(partition.observed(), 65);
        // The unreadable marker is not selectable, even as a view.
        assert!(scope_for_filter(&rows, &[], 0).is_err());
    }

    #[test]
    fn observations_for_rows_projects_scoped_row_evidence() {
        // SEM04 unit pin: a flat legacy template (top-level
        // quantities, the review-probe shape) projects exactly like a
        // nested one — row calls in, system tallies out, marker +
        // event context on, absent template keys never invented.
        let row = ReportRowInput {
            context: ContextIdentity::new(7, 42, 1000, 1234, 555, ExecutionKind::Proc),
            calls: 5,
            native: native(1, "cbc(aes)", Some("aesni")),
            identity: WorkloadIdentity::none(),
            evidence: AttributionEvidence::unresolved(Relationship::HookContext),
            tfm_flags: TfmFlagsState::unknown_default(),
            setkey_presence: SetkeyPresence::UnknownLifetime,
            aead_lengths: AeadRowEvidence::absent_default(),
            key_length: KeyLenState::unknown_default(),
        };
        let mut template = agg_obs(
            1, "skcipher", "encrypt", "ok", "cbc(aes)", "aesni", "process", 100, 409600, 100, 0, 2,
        );
        template.backend_payload = serde_json::json!({
            "row": "agg",
            "key_hash": 7,
            "family": "skcipher",
            "op": "encrypt",
            "result": "ok",
            "algorithm": "cbc(aes)",
            "driver": "aesni",
            "context": "process",
            "calls": 100,
            "bytes": 409600,
            "ok": 100,
            "errors": 0,
            "queued": 2,
            "capture_profile": "api-returns",
        });
        let projected =
            observations_for_rows(std::slice::from_ref(&row), &[template]).expect("projects");
        assert_eq!(projected.len(), 1);
        let payload = &projected[0].backend_payload;
        assert_eq!(
            payload["counts"]["calls"],
            serde_json::json!(5),
            "{payload}"
        );
        assert_eq!(
            payload["counts"].as_object().expect("counts block").len(),
            1,
            "counts carries the row's calls only: {payload}"
        );
        for key in ["calls", "bytes", "ok", "errors", "queued", "lat", "window"] {
            assert!(
                payload.get(key).is_none(),
                "system-only `{key}` omitted: {payload}"
            );
        }
        assert_eq!(
            payload["evidence_scope"],
            serde_json::json!("row"),
            "{payload}"
        );
        assert_eq!(
            payload["event"]["cgroup"],
            serde_json::json!(42),
            "{payload}"
        );
        assert_eq!(
            payload["aggregate_obs"],
            serde_json::json!("observation:1"),
            "{payload}"
        );
        assert_eq!(
            payload["algorithm"],
            serde_json::json!("cbc(aes)"),
            "{payload}"
        );
        assert!(
            payload.get("status_canonical").is_none(),
            "absent template keys stay absent: {payload}"
        );
        assert_eq!(projected[0].started_ns, None);
        assert_eq!(projected[0].ended_ns, None);
        // A row without a template still refuses typed.
        assert_eq!(
            observations_for_rows(std::slice::from_ref(&row), &[]),
            Err(WorkloadError::ObservationMissing(7))
        );
    }

    #[test]
    fn scope_without_observation_refuses() {
        let natives = vec![parsed(7, native(1, "a", None))];
        let capture = join_capture(
            &TerminalWorkload {
                natives,
                system_total: 1,
                system_saturated: false,
                interval_start_ns: 100,
                interval_end_ns: 1000,
            },
            &[ctx_row(7, 5, 1, 1)],
            0,
        )
        .expect("joins");
        let rows = input_rows(&capture.rows, &HashMap::new());
        assert_eq!(
            scope_for_filter(&rows, &[], 5),
            Err(WorkloadError::ObservationMissing(7))
        );
    }

    #[test]
    fn exit_intent_names_gaps() {
        let complete = WorkloadReport {
            session: ReportSession {
                session_id: SESSION.to_string(),
                kernel_identity: SCOPE.to_string(),
            },
            interval: kryprobe_report::workload::ReportInterval {
                start_ns: 100,
                end_ns: 1000,
                consistency: SnapshotConsistency::Quiescent,
            },
            profile: "api-returns".to_string(),
            boundary: kryprobe_core::workload::ObservationBoundary::ApiReturn,
            rows: Vec::new(),
            ledger: ReportLedger {
                system_total: 0,
                per_context_sum: 0,
                unknown: 0,
                consistency: SnapshotConsistency::Quiescent,
                gap_unreconciled: false,
                system_saturated: false,
                per_context_saturated: false,
                refused_inserts: 0,
            },
            partition: ScopePartition::from_counts(0, 0, 0).expect("partition"),
            selector: ReportSelector::None,
            scope: ReportScope::Unscoped,
            group_by: GroupBy::None,
            metadata: MetadataAvailability::Available,
            coverage: ReportCoverage {
                capture: CoverageLevel::Complete,
                attribution: CoverageLevel::Complete,
                metadata: CoverageLevel::Complete,
                correlation: CoverageLevel::Complete,
            },
            window: None,
            readiness: None,
            pre_live_count: None,
            version: ReportVersion::V2,
        };
        assert_eq!(workload_exit_code(&complete, false), 0);
        assert_eq!(workload_exit_code(&complete, true), 3);
        let mut gapped = complete.clone();
        gapped.ledger.gap_unreconciled = true;
        assert_eq!(workload_exit_code(&gapped, false), 3);
        let mut partial = complete.clone();
        partial.coverage.metadata = CoverageLevel::Partial;
        assert_eq!(workload_exit_code(&partial, false), 3);
    }

    #[test]
    fn integers_beyond_2pow53_survive_json_exactly() {
        // Spec §5.4 integer convention: u64 magnitudes ride digit
        // strings, so values past the float exact range lose nothing.
        let big: u64 = (1 << 53) + 1;
        assert_eq!(big, 9_007_199_254_740_993);
        let natives = vec![parsed(7, native(1, "a", None))];
        let capture = join_capture(
            &TerminalWorkload {
                natives,
                system_total: big,
                system_saturated: false,
                interval_start_ns: 100,
                interval_end_ns: 1000,
            },
            &[ctx_row(7, 5, 1, big)],
            0,
        )
        .expect("joins");
        let rows = input_rows(&capture.rows, &HashMap::new());
        let report = assemble_two_rows(&capture, rows);
        let bytes = report.to_json_bytes().expect("encodes");
        let text = String::from_utf8(bytes).expect("utf-8");
        assert!(
            text.contains("\"9007199254740993\""),
            "calls ride a digit string: {text}"
        );
        let replay = report_from_bytes(text.as_bytes()).expect("replays");
        assert_eq!(replay.rows[0].calls, big);
        assert_eq!(replay.ledger.system_total, big);
    }

    fn ctx_row_span(
        kh: u64,
        cgroup: u64,
        tgid: u32,
        calls: u64,
        first_ns: u64,
        last_ns: u64,
    ) -> CtxSnapshot {
        CtxSnapshot {
            key: KCtxKey {
                kh,
                cgroup,
                tgid,
                uid: 1000,
                start_ns: 555,
            },
            val: VCtx {
                calls,
                first_ns,
                last_ns,
                ..VCtx::default()
            },
        }
    }

    fn split_fixture() -> (WorkloadCapture, Vec<ParsedNative>) {
        let natives = vec![
            parsed(7, native(1, "cbc(aes)", Some("aesni"))),
            parsed(9, native(4, "md5", Some("md5-generic"))),
            parsed(11, native(1, "cbc(aes)", Some("aesni"))),
        ];
        let terminal = TerminalWorkload {
            natives: natives.clone(),
            system_total: 130,
            system_saturated: false,
            interval_start_ns: 100,
            interval_end_ns: 1000,
        };
        // Independently counted traffic around live_since = 500:
        // kh 7 fully pre-live (30), kh 9 spanning (10 pre + 25
        // post), kh 11 fully measured (65).
        let capture = join_capture(
            &terminal,
            &[
                ctx_row_span(7, 42, 100, 30, 150, 400),
                ctx_row_span(9, 43, 101, 35, 300, 800),
                ctx_row_span(11, 44, 102, 65, 600, 900),
            ],
            0,
        )
        .expect("joins");
        (capture, natives)
    }

    /// P2B oracle split: before/across/after traffic around
    /// `live_since` — fully-pre rows drop, spanning rows subtract
    /// exactly, measured rows stand, and the ledger + interval
    /// follow the split.
    #[test]
    fn split_before_across_after_is_oracle_exact() {
        let (capture, _) = split_fixture();
        let split = split_capture_at_live(
            &capture,
            &LiveSplit {
                live_since_ns: 500,
                read_end_ns: 500,
                who_calls: vec![(7, 100, 30), (9, 101, 10)],
                totals_calls: 40,
            },
        )
        .expect("splits");
        let calls: Vec<u64> = split.rows.iter().map(|row| row.calls).collect();
        assert_eq!(split.rows.len(), 2);
        assert!(calls.contains(&25) && calls.contains(&65));
        assert_eq!(split.system_total, 90);
        assert_eq!(split.interval_start_ns, 500);
        assert_eq!(split.interval_end_ns, 1000);
        // Pre-live calls (30 + 10) never enter a measured row or
        // the measured ledger.
        let measured: u64 = split.rows.iter().map(|row| row.calls).sum();
        assert_eq!(measured, 90);
    }

    /// Callers are read after the totals. Calls between the two reads
    /// never change the ledger: rows and totals stay as they were read.
    #[test]
    fn split_never_adds_calls_to_the_total() {
        let (capture, _) = split_fixture();
        for (totals_calls, system_total) in [(40, 90), (44, 86)] {
            let split = split_capture_at_live(
                &capture,
                &LiveSplit {
                    live_since_ns: 500,
                    read_end_ns: 610,
                    who_calls: vec![(7, 100, 30), (9, 101, 10), (11, 102, 4)],
                    totals_calls,
                },
            )
            .expect("splits");
            let measured: u64 = split.rows.iter().map(|row| row.calls).sum();
            assert_eq!((measured, split.system_total), (90, system_total));
        }
    }

    /// One caller with a spanning row and a second row: exact when the
    /// second began after the boundary read, ambiguous when it began
    /// during it.
    #[test]
    fn split_refuses_a_second_row_begun_during_the_read() {
        let terminal = TerminalWorkload {
            natives: vec![parsed(7, native(1, "cbc(aes)", Some("aesni")))],
            system_total: 24,
            system_saturated: false,
            interval_start_ns: 100,
            interval_end_ns: 1000,
        };
        let capture = join_capture(
            &terminal,
            &[
                ctx_row_span(7, 42, 100, 20, 300, 800),
                ctx_row_span(7, 43, 100, 4, 505, 506),
            ],
            0,
        )
        .expect("joins");
        let split = |read_end_ns, calls| {
            split_capture_at_live(
                &capture,
                &LiveSplit {
                    live_since_ns: 500,
                    read_end_ns,
                    who_calls: vec![(7, 100, calls)],
                    totals_calls: calls,
                },
            )
        };
        assert!(matches!(
            split(510, 14),
            Err(WorkloadError::AmbiguousLiveBoundary { kh: 7, tgid: 100 })
        ));
        let mut calls: Vec<u64> = split(504, 10)
            .expect("splits")
            .rows
            .iter()
            .map(|row| row.calls)
            .collect();
        calls.sort_unstable();
        assert_eq!(calls, [4, 10]);
    }

    /// A fully-pre group whose boundary overcounts (torn read)
    /// still drops — the terminal truth (last < live) decides, not
    /// the boundary magnitude.
    #[test]
    fn split_torn_boundary_overcount_still_drops_pre_rows() {
        let (capture, _) = split_fixture();
        let split = split_capture_at_live(
            &capture,
            &LiveSplit {
                live_since_ns: 500,
                read_end_ns: 500,
                who_calls: vec![(7, 100, 999), (9, 101, 10)],
                totals_calls: 40,
            },
        )
        .expect("splits");
        assert!(split.rows.iter().all(|row| row.context.kh != 7));
        assert_eq!(split.rows.len(), 2);
    }

    /// Two KCTX rows sharing one `(kh, tgid)` that both span the
    /// split refuse typed — the boundary cannot attribute between
    /// them (cgroup migration or tgid reuse across the live
    /// instant).
    #[test]
    fn split_ambiguous_span_refuses_typed() {
        let natives = vec![parsed(7, native(1, "cbc(aes)", Some("aesni")))];
        let terminal = TerminalWorkload {
            natives: natives.clone(),
            system_total: 40,
            system_saturated: false,
            interval_start_ns: 100,
            interval_end_ns: 1000,
        };
        let capture = join_capture(
            &terminal,
            &[
                ctx_row_span(7, 42, 100, 20, 300, 800),
                ctx_row_span(7, 43, 100, 20, 400, 900),
            ],
            0,
        )
        .expect("joins");
        let err = split_capture_at_live(
            &capture,
            &LiveSplit {
                live_since_ns: 500,
                read_end_ns: 500,
                who_calls: vec![(7, 100, 15)],
                totals_calls: 15,
            },
        )
        .expect_err("ambiguous span refuses");
        assert_eq!(
            err.to_string(),
            "two context rows share row hash 7 and tgid 100 across the live boundary"
        );
    }

    /// P2C B1: a carried receipt forces complete→v4 even with
    /// absent-default rows (the gated path never emits v2).
    #[test]
    fn receipts_force_complete_to_v4() {
        let (capture, _) = split_fixture();
        let rows = input_rows(&capture.rows, &HashMap::new());
        let sum: u64 = rows.iter().map(|row| row.calls).sum();
        let report = assemble_live(LiveAssembly {
            session_id: SESSION.to_string(),
            kernel_scope: SCOPE.to_string(),
            profile: "api-returns".to_string(),
            capture: capture.clone(),
            rows,
            selector: ReportSelector::None,
            partition: ScopePartition::from_counts(sum, 0, 0).expect("partition"),
            group_by: GroupBy::Cgroup,
            metadata: MetadataAvailability::Unavailable(MetadataUnavailable::NoPrincipal),
            coverage: ReportCoverage {
                capture: CoverageLevel::Partial,
                attribution: CoverageLevel::Partial,
                metadata: CoverageLevel::Unavailable,
                correlation: CoverageLevel::Complete,
            },
            window: Some(WorkloadWindow {
                state: WindowState::Complete,
                requested_duration_ns: Some(60_000_000_000),
                actual_duration_ns: Some(900),
                stop_reason: None,
            }),
            readiness: Some(ReadinessReceipt {
                canary_seen: 32,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: AttachCoverage::Complete,
                live_since_ns: Some(500),
                failure_reason: None,
                foreign_error_rows: 0,
                driven_agg_calls: 40,
                driven_who_calls: 40,
                ktot_gap: Some(0),
                capture_tgid: 4242,
            }),
            pre_live_count: Some(1),
        })
        .expect("assembles");
        assert_eq!(report.version, ReportVersion::V4);
        assert!(report.readiness.is_some());
        assert_eq!(report.pre_live_count, Some(1));
    }

    /// Gated live finish without the lane: a gated outcome (live
    /// receipt + boundary + session/v1) finishes to v4 with the
    /// full window, the carried receipt, the bound session id, and
    /// measured-only rows — the exact finish wiring legs assert.
    #[test]
    fn gated_finish_emits_v4_with_window_and_readiness() {
        use crate::cmd_watch::fixtures::workload_outcome;
        use crate::live::{LiveBoundary, canary};
        use kryprobe_report::api_session::{
            ApiSessionAssembly, SessionTerminalRow, assemble_api_session,
        };
        let mut outcome = workload_outcome();
        // Both fixture rows span live_since 500 (300..900); the
        // boundary subtracts their pre-live shares (kh 7: 20 - 5,
        // kh 9: 10 - 10 → dropped).
        for row in outcome
            .workload_capture
            .as_mut()
            .expect("capture")
            .rows
            .iter_mut()
        {
            row.first_ns = 300;
            row.last_ns = 900;
        }
        outcome.live_boundary = Some(LiveBoundary {
            live_since_ns: 500,
            read_end_ns: 500,
            pre_stamp_ns: 400,
            who: vec![
                canary::BoundaryWho {
                    kh: 7,
                    tgid: 100,
                    calls: 5,
                },
                canary::BoundaryWho {
                    kh: 9,
                    tgid: 101,
                    calls: 10,
                },
            ],
            totals_calls: 15,
        });
        outcome.canary_receipt = Some(canary::CanaryReceipt {
            seen: 32,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 18,
            expected_points: 18,
            digest_link: true,
            gaps: Default::default(),
            live_since_ns: Some(500),
            failure_reason: None,
            foreign_error_rows: 0,
            driven_agg_calls: 40,
            driven_who_calls: 40,
            ktot_gap: Some(0),
            own_tgid: 4242,
            progress: Vec::new(),
            exec_to_live_ms: Some(3),
        });
        let readiness = kryprobe_report::ReadinessReceipt {
            canary_seen: 32,
            canary_expected: 32,
            counted_family: "ahash".to_string(),
            counted_op: "digest".to_string(),
            counted_algorithm: "sha256".to_string(),
            attach_coverage: kryprobe_report::AttachCoverage::Complete,
            live_since_ns: Some(500),
            failure_reason: None,
            foreign_error_rows: 0,
            driven_agg_calls: 40,
            driven_who_calls: 40,
            ktot_gap: Some(0),
            capture_tgid: 4242,
        };
        let session = assemble_api_session(ApiSessionAssembly {
            session_id: SESSION.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: readiness.clone(),
            boundary: vec![
                kryprobe_report::api_session::SessionBoundaryRow {
                    kh: 7,
                    tgid: 100,
                    calls: 5,
                },
                kryprobe_report::api_session::SessionBoundaryRow {
                    kh: 3,
                    tgid: 4242,
                    calls: 32,
                },
            ],
            pre_stamp_ns: 400,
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
                    execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
                    calls: 32,
                },
                SessionTerminalRow {
                    kh: 7,
                    family: 1,
                    op: 2,
                    result: 0,
                    context: 0,
                    algorithm: "cbc(aes)".to_string(),
                    driver: Some("aesni".to_string()),
                    cgroup_id: 42,
                    tgid: 100,
                    uid: 1000,
                    start_ns: 555,
                    execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
                    calls: 20,
                },
                SessionTerminalRow {
                    kh: 9,
                    family: 1,
                    op: 2,
                    result: 0,
                    context: 0,
                    algorithm: "md5".to_string(),
                    driver: Some("md5-generic".to_string()),
                    cgroup_id: 43,
                    tgid: 101,
                    uid: 1000,
                    start_ns: 556,
                    execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
                    calls: 10,
                },
            ],
            terminal_ns: 1000,
            started_ns: 100,
            // Quiescent: a live `Complete` session requires the
            // proven fence (P2BC fix1 correlation — the producer
            // fails an unproven terminal closed instead).
            consistency: kryprobe_core::workload::SnapshotConsistency::Quiescent,
            terminal: kryprobe_report::ApiSessionTerminal {
                state: kryprobe_report::ApiTerminalState::Complete,
                stop_reason: None,
                ended_ns: 1000,
            },
        })
        .expect("v1 assembles");
        assert_eq!(session.pre_live_count(), 2);
        outcome.api_session = Some(session);
        let opts = WorkloadFinishOpts {
            group_by: GroupBy::Cgroup,
            filter_cgroup_id: None,
            metadata_file: None,
            profile: "api-returns".to_string(),
            requested_duration_secs: Some(60),
        };
        let finished = finish_workload_report(&outcome, &opts).expect("finishes");
        let report = &finished.report;
        assert_eq!(report.version, ReportVersion::V4);
        let window = report.window.as_ref().expect("window");
        assert_eq!(window.state, WindowState::Complete);
        assert_eq!(window.requested_duration_ns, Some(60_000_000_000));
        assert_eq!(window.actual_duration_ns, Some(500));
        assert_eq!(window.stop_reason, None);
        assert_eq!(report.readiness, Some(readiness));
        assert_eq!(report.pre_live_count, Some(2));
        assert_eq!(report.session.session_id, SESSION);
        assert_eq!(report.interval.start_ns, 500);
        // Measured-only rows: kh 7 keeps 15, kh 9 (fully pre-live
        // share) drops, ledger follows.
        assert_eq!(report.rows.len(), 1);
        assert_eq!(report.rows[0].calls, 15);
        assert_eq!(report.ledger.system_total, 15);

        // The same full-length window, but its closing check found loss.
        let session = outcome.api_session.as_mut().expect("session");
        session.terminal.state = kryprobe_report::ApiTerminalState::Failed;
        session.terminal.stop_reason = Some("terminal_misses:kernel=7".to_string());
        let finished = finish_workload_report(&outcome, &opts).expect("finishes");
        let window = finished.report.window.as_ref().expect("window");
        assert_eq!(window.state, WindowState::Interrupted);
        assert_eq!(
            window.stop_reason.as_deref(),
            Some("terminal_misses:kernel=7")
        );
        let bytes = finished.report.to_json_bytes().expect("encodes");
        assert_eq!(
            kryprobe_report::report_from_bytes(&bytes).expect("replays"),
            finished.report
        );
    }

    /// A full-length capture without the gate keeps what it observed
    /// about lengths, and stays v2 when it observed nothing.
    #[test]
    fn completed_capture_keeps_observed_lengths() {
        use crate::cmd_watch::fixtures::workload_outcome;
        use kryprobe_abi::kcrypto_agg::VKeyLen;
        let opts = WorkloadFinishOpts {
            group_by: GroupBy::Cgroup,
            filter_cgroup_id: None,
            metadata_file: None,
            profile: "api-returns".to_string(),
            requested_duration_secs: None,
        };
        let mut outcome = workload_outcome();
        let capture = outcome.workload_capture.as_mut().expect("capture");
        let cbc = capture.rows[0].clone();
        let key = KCtxKey {
            kh: cbc.context.kh,
            cgroup: cbc.context.cgroup,
            tgid: cbc.context.tgid,
            uid: cbc.context.uid,
            start_ns: cbc.context.start_ns,
        };
        let join = |keylen| LenJoin {
            tails: HashMap::from([(
                key,
                VCtx {
                    calls: cbc.calls,
                    ..VCtx::default()
                },
            )]),
            keylen,
            aead_len_ok: true,
            setkey_ok: true,
            twins_ok: true,
            hooks_ok: true,
            twin_drops: 0,
        };
        capture.len_join = Some(join(Vec::new()));
        let finished = finish_workload_report(&outcome, &opts).expect("finishes");
        assert_eq!(finished.report.version, ReportVersion::V2);

        let observed = KeyLenSnapshot {
            ident: setkey_ident_hash(
                cbc.native.family,
                &setkey_ident_words(&cbc.native.algorithm),
                &setkey_ident_words(cbc.native.driver.as_deref().unwrap_or("")),
            ),
            state: VKeyLen {
                success_obs: 2,
                first_len: 32,
                last_len: 32,
                ..VKeyLen::default()
            },
        };
        outcome.workload_capture.as_mut().expect("capture").len_join = Some(join(vec![observed]));
        let finished = finish_workload_report(&outcome, &opts).expect("finishes");
        let report = &finished.report;
        assert_eq!(report.version, ReportVersion::V4);
        let window = report.window.as_ref().expect("window");
        assert_eq!(window.state, WindowState::Complete);
        assert_eq!(report.readiness, None);
        let row = report
            .rows
            .iter()
            .find(|row| row.context.kh == key.kh)
            .expect("cbc row");
        assert_eq!(
            row.key_length,
            KeyLenState::Known {
                length: 32,
                successes: 2,
                failures: 0
            }
        );
        let bytes = report.to_json_bytes().expect("encodes");
        assert_eq!(
            kryprobe_report::report_from_bytes(&bytes).expect("replays"),
            *report
        );

        // Two different lengths are an observation too: the reader must
        // learn that the key size changed.
        let mut mixed = observed;
        mixed.state.mixed = 1;
        mixed.state.last_len = 16;
        outcome.workload_capture.as_mut().expect("capture").len_join = Some(join(vec![mixed]));
        let finished = finish_workload_report(&outcome, &opts).expect("finishes");
        assert_eq!(finished.report.version, ReportVersion::V4);
        assert!(
            finished
                .report
                .rows
                .iter()
                .any(|row| row.key_length == KeyLenState::Unknown(KeyLenUnknownReason::RekeyMixed))
        );
    }

    /// R4→v4 mapping (tier-1 finding 4; tier-2 P2W finding 1):
    /// an interrupted gated outcome carries
    /// `window.state=Interrupted` with the R4 reason as
    /// `stop_reason` — distinguishable from Complete and from
    /// post-live `sigint` cuts in v4 bytes. The measured set is
    /// EMPTY (the gate never declared live): NONZERO pre-live
    /// input rows yield zero measured rows and zeroed totals —
    /// never the terminal population — while the retained v1,
    /// the bound session id, and exit 3 survive.
    #[test]
    fn interrupted_gated_finish_maps_r4_stop_reason_to_v4() {
        use crate::cmd_watch::fixtures::workload_outcome;
        use crate::live::canary;
        use kryprobe_report::api_session::{ApiSessionAssembly, assemble_api_session};
        let mut outcome = workload_outcome();
        // NONZERO pre-live input: the fixture capture carries 30
        // terminal calls — the empty-measured assertions below are
        // vacuous without this (the finding's R4 v1 held 65).
        let input_calls: u64 = outcome
            .workload_capture
            .as_ref()
            .expect("capture")
            .rows
            .iter()
            .map(|row| row.calls)
            .sum();
        assert_eq!(input_calls, 30, "nonzero pre-live input");
        outcome.interrupted = true;
        // No live declaration: interruption during the canary
        // decides nothing (zero evidence, R4 reason only).
        outcome.live_boundary = None;
        outcome.canary_receipt = Some(canary::CanaryReceipt {
            seen: 0,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 18,
            expected_points: 18,
            digest_link: true,
            gaps: Default::default(),
            live_since_ns: None,
            failure_reason: Some("canary_interrupted:seen=0".to_owned()),
            foreign_error_rows: 0,
            driven_agg_calls: 0,
            driven_who_calls: 0,
            ktot_gap: None,
            own_tgid: 4242,
            progress: Vec::new(),
            exec_to_live_ms: None,
        });
        let readiness = kryprobe_report::ReadinessReceipt {
            canary_seen: 0,
            canary_expected: 32,
            counted_family: "ahash".to_string(),
            counted_op: "digest".to_string(),
            counted_algorithm: "sha256".to_string(),
            attach_coverage: kryprobe_report::AttachCoverage::Complete,
            live_since_ns: None,
            failure_reason: Some("canary_interrupted:seen=0".to_string()),
            foreign_error_rows: 0,
            driven_agg_calls: 0,
            driven_who_calls: 0,
            ktot_gap: None,
            capture_tgid: 4242,
        };
        let session = assemble_api_session(ApiSessionAssembly {
            session_id: SESSION.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness,
            boundary: Vec::new(),
            pre_stamp_ns: 400,
            terminal_rows: Vec::new(),
            terminal_ns: 1000,
            started_ns: 100,
            consistency: kryprobe_core::workload::SnapshotConsistency::Unproven,
            terminal: kryprobe_report::ApiSessionTerminal {
                state: kryprobe_report::ApiTerminalState::Interrupted,
                stop_reason: Some("canary_interrupted:seen=0".to_string()),
                ended_ns: 1000,
            },
        })
        .expect("interrupted v1 assembles");
        outcome.api_session = Some(session);
        let opts = WorkloadFinishOpts {
            group_by: GroupBy::Cgroup,
            filter_cgroup_id: None,
            metadata_file: None,
            profile: "api-returns".to_string(),
            requested_duration_secs: Some(60),
        };
        let finished = finish_workload_report(&outcome, &opts).expect("finishes");
        let report = &finished.report;
        assert_eq!(report.version, ReportVersion::V4);
        // Tier-2 P2W finding 1: the 30 pre-live input calls yield
        // NO measured rows or totals (empty measured set).
        assert!(
            finished.rows.is_empty(),
            "no measured assembly rows: {:?}",
            finished
                .rows
                .iter()
                .map(|row| row.calls)
                .collect::<Vec<_>>()
        );
        assert!(report.rows.is_empty(), "no measured report rows");
        assert_eq!(report.ledger.system_total, 0, "zeroed measured ledger");
        assert_eq!(
            (
                report.partition.matched(),
                report.partition.nonmatched(),
                report.partition.unknown_match()
            ),
            (0, 0, 0),
            "zeroed measured partition"
        );
        assert_eq!(workload_exit_code(report, outcome.interrupted), 3);
        // The retained v1, the bound session id, and the readiness
        // carry-over survive the empty measured set.
        assert!(outcome.api_session.is_some(), "retained v1 kept");
        assert_eq!(report.session.session_id, SESSION);
        let window = report.window.as_ref().expect("window");
        assert_eq!(window.state, WindowState::Interrupted);
        assert_eq!(window.requested_duration_ns, Some(60_000_000_000));
        assert_eq!(
            window.stop_reason.as_deref(),
            Some("canary_interrupted:seen=0")
        );
        assert_eq!(
            report
                .readiness
                .as_ref()
                .and_then(|r| r.failure_reason.clone()),
            Some("canary_interrupted:seen=0".to_string())
        );
        // The v4 text render carries the WINDOW line (never the v3
        // state-only suffix — that stays in the replay path).
        let text = report.render_text();
        assert!(
            text.contains("WINDOW state=interrupted"),
            "v4 interrupted WINDOW line:\n{text}"
        );
        assert!(
            !text.contains("window: interrupted (partial window)"),
            "no v3 suffix alongside the WINDOW line:\n{text}"
        );
        // P2BC fix1: contradictory stored bytes built FROM this
        // correct producer output refuse — the correlation holds
        // on stored evidence, not just on producer inputs. The
        // no-live receipt with a flipped-to-`complete` window
        // refuses at validation and typed decode (never a 0
        // replay), and the R4 session/v1 with a flipped terminal
        // refuses on its own surface too.
        let bytes = report.to_json_bytes().expect("v4 encodes");
        let mut hostile: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        hostile["window"]["state"] = serde_json::json!("complete");
        hostile["window"]["stop_reason"] = serde_json::Value::Null;
        let hostile_bytes = serde_json::to_vec(&hostile).expect("serializes");
        assert!(
            !kryprobe_report::validate::workload_v4::validate_workload_v4(&hostile).is_empty(),
            "flipped v4 window refuses at validation"
        );
        assert!(
            kryprobe_report::workload::report_from_bytes(&hostile_bytes).is_err(),
            "flipped v4 window refuses at typed decode"
        );
        let session_bytes = outcome
            .api_session
            .as_ref()
            .expect("session")
            .to_json_bytes()
            .expect("v1 encodes");
        let mut hostile_v1: serde_json::Value =
            serde_json::from_slice(&session_bytes).expect("json");
        hostile_v1["terminal"]["state"] = serde_json::json!("complete");
        hostile_v1["terminal"]["stop_reason"] = serde_json::Value::Null;
        let hostile_v1_bytes = serde_json::to_vec(&hostile_v1).expect("serializes");
        assert!(
            kryprobe_report::validate::api_return_session_v1::validate_bytes(&hostile_v1_bytes)
                .is_err(),
            "flipped v1 terminal refuses at validation"
        );
        assert!(
            kryprobe_report::ApiReturnSession::from_bytes(&hostile_v1_bytes).is_err(),
            "flipped v1 terminal refuses at typed decode"
        );
    }

    /// Policy proof (test-only, per brief): the populations policy
    /// evaluates — scoped partitions and projected observations —
    /// derive from the SPLIT (measured-only) rows, so pre-live
    /// calls never enter a policy absence claim.
    #[test]
    fn policy_populations_derive_from_split_rows() {
        let (capture, _) = split_fixture();
        let split = split_capture_at_live(
            &capture,
            &LiveSplit {
                live_since_ns: 500,
                read_end_ns: 500,
                who_calls: vec![(7, 100, 30), (9, 101, 10)],
                totals_calls: 40,
            },
        )
        .expect("splits");
        let rows = input_rows(&split.rows, &HashMap::new());
        // Unscoped partition over split rows: measured only.
        let sum: u64 = rows.iter().map(|row| row.calls).sum();
        assert_eq!(sum, 90);
        let mut obs9 = agg_obs(1, "sk", "encrypt", "ok", "a", "d", "process", 1, 1, 1, 0, 0);
        obs9.backend_payload["key_hash"] = serde_json::json!(9u64);
        let mut obs11 = agg_obs(2, "sk", "encrypt", "ok", "a", "d", "process", 1, 1, 1, 0, 0);
        obs11.backend_payload["key_hash"] = serde_json::json!(11u64);
        let templates = vec![obs9, obs11];
        // Scoped partition over split rows excludes the pre-live
        // cgroup-42 population entirely (0 matched there).
        let partition = scope_for_filter(&rows, &templates, 42).expect("scopes");
        assert_eq!(partition.matched(), 0);
        assert_eq!(partition.observed(), 90);
        // Projected observations: one per measured row, measured
        // quantities only.
        let projected = observations_for_rows(&rows, &templates).expect("projects");
        assert_eq!(projected.len(), 2);
        let projected_calls: u64 = projected
            .iter()
            .map(|obs| {
                obs.backend_payload
                    .get("counts")
                    .and_then(|v| v.get("calls"))
                    .and_then(serde_json::Value::as_u64)
                    .expect("calls")
            })
            .sum();
        assert_eq!(projected_calls, 90);
    }

    const P2E_RUNTIME: &str = "docker://host-a";
    const P2E_CID: &str = "70f16eb35cd4991d07a1545beb8522e7f3f59b6642aa2f2afecff68f2be2eb57";
    const P2E_CID_B: &str = "9c4d2f7a8b1e4a6c9d0f3b5a7c8e1d2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b1c3d";

    /// Two-row capture with the cgroup-42 row resolved asserted (the
    /// cgroup-43 row stays unresolved): the CLI names fixture.
    fn resolved_two_rows() -> (WorkloadCapture, Vec<ReportRowInput>) {
        let (capture, _) = capture_two_rows();
        let mut resolutions: HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)> =
            HashMap::new();
        resolutions.insert(
            (42, 100, 555),
            (
                WorkloadIdentity::container(P2E_RUNTIME, P2E_CID, Some("life-a")),
                AttributionEvidence::asserted_metadata(
                    Relationship::HookContext,
                    METHOD_METADATA_FILE,
                    Some(ValidityInterval::monotonic(100, 1000)),
                ),
            ),
        );
        let rows = input_rows(&capture.rows, &resolutions);
        (capture, rows)
    }

    fn p2e_names() -> DisplayNames {
        let mut names =
            DisplayNames::from_entries([(42u64, "web-0".to_string())].into_iter().collect(), 0)
                .expect("valid names");
        // Bound to the asserted row's triple (cgroup 42, tgid 100,
        // start 555): names render only beside establishing rows.
        names.bind_triple(42, 100, 555);
        names
    }

    #[test]
    fn names_render_on_human_completion_with_marker() {
        let (capture, rows) = resolved_two_rows();
        let report = assemble_two_rows(&capture, rows.clone());
        let finished = WorkloadFinish {
            report,
            rows,
            diagnostics: None,
            display_names: Some(p2e_names()),
        };
        let outcome = crate::cmd_watch::fixtures::workload_outcome();
        let text = render_workload_text(&outcome, &finished);
        // The asserted row names; the unresolved row keeps numeric
        // identity; the marker line closes the completion.
        assert!(
            text.contains(&format!(
                "container:{P2E_RUNTIME}:{P2E_CID}:\"life-a\",name:\"web-0\" asserted"
            )),
            "named asserted row:\n{text}"
        );
        assert!(
            text.contains("9 43 101 1000 555 proc 10 shash destroy ok process md5 md5-generic unknown unresolved -"),
            "unresolved row stays numeric:\n{text}"
        );
        assert!(
            text.ends_with("names: 1 shown\n"),
            "marker closes the completion:\n{text}"
        );
    }

    #[test]
    fn same_cgroup_cross_chunk_name_stays_with_establishing_association() {
        // Tier-2 P2E finding 1: the 4 KiB split serves chunks with
        // independent snapshots — chunk 1 resolves container A
        // (`web-0`) for cgroup C, chunk 2 resolves container B (no
        // name) for the same cgroup C. The name renders ONLY beside
        // A's row; B's usable row stays numeric. (Pre-fix the
        // cgroup-wide lookup printed `web-0` beside both rows, and
        // the sticky check missed it — no second name was offered.)
        use kryprobe_core::workload::{display_names_for, resolve};
        use kryprobe_privilege::workload_launch::{
            MAX_DISPLAY_NAMES_LINE_BYTES, parse_display_names,
        };
        const CGROUP: u64 = 4242;
        let interval = SnapshotInterval {
            start_ns: 100,
            end_ns: 1000,
        };
        let chunk = |tgid: u32, container_id: &str, name: Option<&str>| {
            let key = SnapshotKey {
                kernel_scope: SCOPE.to_string(),
                cgroup: CGROUP,
                tgid,
                start_ns: 555,
            };
            let request = SnapshotRequest {
                session_id: SESSION.to_string(),
                keys: vec![key],
                capture_interval: Some(interval),
            };
            let snapshot = MetadataSnapshot {
                collector: "chunk-fixture".to_string(),
                snapshot_interval: interval,
                kernel_identity: KernelIdentity::Known(SCOPE.to_string()),
                entries: vec![MetadataEntry {
                    container: Some(ContainerRef {
                        runtime: P2E_RUNTIME.to_string(),
                        id: container_id.to_string(),
                        lifetime: Some("life-a".to_string()),
                    }),
                    pod: None,
                    cluster: None,
                    node: None,
                    ancestor_container: None,
                    display_name: name.map(str::to_string),
                    cgroup_id: Some(CGROUP),
                    binding: BindingProvenance {
                        method: METHOD_METADATA_FILE.to_string(),
                        source: WorkloadOrigin::OperatorMetadataFile,
                        status: AttributionStatus::Asserted,
                        validity: Some(ValidityInterval::monotonic(50, 2000)),
                    },
                }],
            };
            let response = resolve(&request, &snapshot).expect("chunk resolves");
            assert_eq!(
                response.associations[0].evidence.status,
                AttributionStatus::Asserted,
                "chunk tgid {tgid} asserts"
            );
            // The helper derivation → transport → launcher receipt
            // chain, exactly as served (chunk B's empty derivation
            // emits no record at all).
            let derived = display_names_for(&request, &snapshot, &response).expect("derives");
            let line = derived.to_record_line(MAX_DISPLAY_NAMES_LINE_BYTES);
            let mut names =
                line.map(|line| parse_display_names(&line).expect("record parses on receipt"));
            if let Some(names) = names.as_mut() {
                names.bind_to_response(&response);
            }
            (response, names)
        };
        let (response_a, names_a) = chunk(100, P2E_CID, Some("web-0"));
        let (response_b, names_b) = chunk(200, P2E_CID_B, None);
        assert!(names_a.is_some(), "chunk A carries its name");
        assert!(names_b.is_none(), "chunk B emits no record");
        // The CLI chunk fold: triple-keyed resolutions extend,
        // cgroup-keyed names merge with their bindings.
        let mut resolutions: HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)> =
            HashMap::new();
        resolutions.extend(resolutions_from_response(&response_a));
        resolutions.extend(resolutions_from_response(&response_b));
        let mut merged: Option<DisplayNames> = None;
        for record in [names_a, names_b].into_iter().flatten() {
            match &mut merged {
                Some(acc) => acc.merge(record),
                None => merged = Some(record),
            }
        }
        let merged = merged.expect("chunk A names survive the fold");
        let rows = [
            crate::cmd_watch::fixtures::workload_row(
                7,
                CGROUP,
                100,
                20,
                crate::cmd_watch::fixtures::workload_native("cbc(aes)", Some("aesni")),
            ),
            crate::cmd_watch::fixtures::workload_row(
                9,
                CGROUP,
                200,
                10,
                crate::cmd_watch::fixtures::workload_native("md5", Some("md5-generic")),
            ),
        ];
        let capture = crate::cmd_watch::fixtures::workload_capture(rows.to_vec(), 30);
        let report = assemble_two_rows(&capture, input_rows(&capture.rows, &resolutions));
        let text = report.render_text_with_names(&merged);
        let row_a = text
            .lines()
            .find(|line| line.starts_with("7 4242 100 "))
            .expect("A row renders");
        assert!(
            row_a.contains(&format!(
                "container:{P2E_RUNTIME}:{P2E_CID}:\"life-a\",name:\"web-0\""
            )),
            "A row named:\n{text}"
        );
        let row_b = text
            .lines()
            .find(|line| line.starts_with("9 4242 200 "))
            .expect("B row renders");
        assert!(
            row_b.contains(&format!("container:{P2E_RUNTIME}:{P2E_CID_B}:\"life-a\"")),
            "B row keeps its own identity:\n{text}"
        );
        assert!(!row_b.contains("name:"), "B row stays numeric:\n{text}");
    }

    #[test]
    fn exit_with_names_present_follows_report_only() {
        // Tier-1 P2E finding 4: names ride on the finish, never in
        // the report — the exit follows the report alone whether or
        // not names are present.
        let (capture, rows) = resolved_two_rows();
        let report = assemble_two_rows(&capture, rows.clone());
        let named = WorkloadFinish {
            report,
            rows,
            diagnostics: None,
            display_names: Some(p2e_names()),
        };
        // Partial coverage stays exit 3 with names present (names
        // rescue nothing).
        assert_eq!(workload_exit_code(&named.report, false), 3);
        // Complete coverage stays exit 0 with names present (names
        // disturb nothing) — and identical without them.
        let mut complete = named.report.clone();
        complete.ledger.gap_unreconciled = false;
        complete.coverage.capture = CoverageLevel::Complete;
        complete.coverage.attribution = CoverageLevel::Complete;
        complete.coverage.metadata = CoverageLevel::Complete;
        complete.coverage.correlation = CoverageLevel::Complete;
        let unnamed = WorkloadFinish {
            report: complete.clone(),
            rows: named.rows.clone(),
            diagnostics: None,
            display_names: None,
        };
        assert_eq!(workload_exit_code(&complete, false), 0);
        assert_eq!(
            workload_exit_code(&complete, false),
            workload_exit_code(&unnamed.report, false),
            "names present or not, the exit follows the report"
        );
    }

    #[test]
    fn names_marker_names_truncation() {
        let (capture, rows) = resolved_two_rows();
        let report = assemble_two_rows(&capture, rows);
        assert_eq!(render_names_section(&report, None), "");
        assert_eq!(
            render_names_section(&report, Some(&DisplayNames::empty())),
            "",
            "served-but-empty emits no trailer"
        );
        assert_eq!(
            render_names_section(&report, Some(&p2e_names())),
            "names: 1 shown\n"
        );
        let mut truncated = p2e_names();
        truncated.merge(
            DisplayNames::from_entries(std::collections::BTreeMap::new(), 2).expect("valid"),
        );
        assert_eq!(
            render_names_section(&report, Some(&truncated)),
            "names: 1 shown, 2 omitted (truncated)\n"
        );
    }

    #[test]
    fn names_trailer_silent_when_binding_establishes_nothing() {
        // Tier-2 P2E fix2 finding 3' (trailer half): a record
        // offering names with a positive omitted count, bound to a
        // response with zero usable associations, reads unavailable
        // — the trailer stays silent instead of claiming `0 shown, 1
        // omitted (truncated)` for names never established.
        // (Pre-fix the trailer claimed truncation.)
        use kryprobe_core::workload::resolve;
        let (capture, rows) = resolved_two_rows();
        let report = assemble_two_rows(&capture, rows);
        let request = SnapshotRequest {
            session_id: SESSION.to_string(),
            keys: vec![SnapshotKey {
                kernel_scope: SCOPE.to_string(),
                cgroup: 42,
                tgid: 100,
                start_ns: 555,
            }],
            capture_interval: None,
        };
        let snapshot = MetadataSnapshot {
            collector: "test".to_string(),
            snapshot_interval: SnapshotInterval {
                start_ns: 1,
                end_ns: 2,
            },
            kernel_identity: KernelIdentity::Known(SCOPE.to_string()),
            entries: Vec::new(),
        };
        let response = resolve(&request, &snapshot).expect("resolves");
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(42u64, "web-0".to_string());
        let mut names = DisplayNames::from_entries(entries, 1).expect("valid");
        names.bind_to_response(&response);
        // The serve-boundary rule: empty + zero-omitted reads
        // unavailable.
        let served = if names.is_empty() && names.omitted() == 0 {
            None
        } else {
            Some(names)
        };
        assert_eq!(render_names_section(&report, served.as_ref()), "");
    }

    #[test]
    fn names_trailer_counts_shown_rows_not_retained() {
        // Tier-2 P2E finding 4: 65 named cgroups over 65 usable rows —
        // the table prints 64, so the trailer reads 64 shown.
        // (Pre-fix it counted retained names: 65 shown.)
        let mut resolutions: HashMap<KeyTriple, (WorkloadIdentity, AttributionEvidence)> =
            HashMap::new();
        let mut entries = std::collections::BTreeMap::new();
        let mut rows = Vec::new();
        for i in 0..65u64 {
            let (cgroup, tgid) = (1000 + i, 2000 + i as u32);
            resolutions.insert(
                (cgroup, tgid, 555),
                (
                    WorkloadIdentity::container(P2E_RUNTIME, P2E_CID, Some("life-a")),
                    AttributionEvidence::asserted_metadata(
                        Relationship::HookContext,
                        METHOD_METADATA_FILE,
                        Some(ValidityInterval::monotonic(100, 1000)),
                    ),
                ),
            );
            entries.insert(cgroup, format!("web-{i}"));
            rows.push(crate::cmd_watch::fixtures::workload_row(
                100 + i,
                cgroup,
                tgid,
                1,
                crate::cmd_watch::fixtures::workload_native("cbc(aes)", Some("aesni")),
            ));
        }
        let mut names = DisplayNames::from_entries(entries, 0).expect("valid names");
        for i in 0..65u64 {
            names.bind_triple(1000 + i, 2000 + i as u32, 555);
        }
        let capture = crate::cmd_watch::fixtures::workload_capture(rows, 65);
        let report = assemble_two_rows(&capture, input_rows(&capture.rows, &resolutions));
        assert_eq!(report.rows.len(), 65);
        let finished = WorkloadFinish {
            report,
            rows: input_rows(&capture.rows, &resolutions),
            diagnostics: None,
            display_names: Some(names),
        };
        let outcome = crate::cmd_watch::fixtures::workload_outcome();
        let text = render_workload_text(&outcome, &finished);
        assert!(
            text.contains("+1 more rows omitted"),
            "capped row covered by the rows trailer:\n{text}"
        );
        assert!(
            text.ends_with("names: 64 shown\n"),
            "trailer counts shown names:\n{text}"
        );
    }

    /// Launch-fixture binary built by `cargo test -p
    /// kryprobe-privilege` (any all-target build, including `xtask
    /// check`): `<profile>/examples/kryprobe_launch_fixture` next to
    /// this test executable's `deps` dir.
    fn fixture_binary_path() -> std::path::PathBuf {
        let test_exe = std::env::current_exe().expect("test exe");
        let bin = test_exe
            .parent()
            .expect("deps dir")
            .parent()
            .expect("profile dir")
            .join("examples")
            .join("kryprobe_launch_fixture");
        assert!(
            bin.is_file(),
            "fixture binary built at {} (run all-target `cargo test -p kryprobe-privilege`)",
            bin.display()
        );
        bin
    }

    /// Stage the fixture binary at `dir/name` with its stem sidecar.
    fn stage_fixture(
        dir: &std::path::Path,
        name: &str,
        sidecar: serde_json::Value,
    ) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dst = dir.join(name);
        std::fs::copy(fixture_binary_path(), &dst).expect("fixture staged");
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let stem = std::path::Path::new(name)
            .file_stem()
            .expect("stem")
            .to_string_lossy()
            .into_owned();
        std::fs::write(
            dir.join(format!("{stem}.fixture.json")),
            serde_json::to_string(&sidecar).expect("sidecar"),
        )
        .expect("sidecar written");
        dst
    }

    /// A launchable preflight pinning `helper` under the test
    /// principal with the fixture kernel scope.
    fn launchable_preflight(
        helper: &std::path::Path,
    ) -> kryprobe_privilege::workload_launch::WorkloadPreflight {
        let pinned = kryprobe_privilege::workload_launch::pin_helper(helper).expect("pins");
        kryprobe_privilege::workload_launch::WorkloadPreflight {
            helper: Some(pinned.path.clone()),
            helper_identity: Some(pinned.identity),
            principal: Some(
                kryprobe_privilege::workload_launch::current_principal().expect("principal"),
            ),
            kernel_scope: Some(SCOPE.to_string()),
            unavailable: None,
        }
    }

    /// Usable canned response bytes for `keys`: resolved by the frozen
    /// pure resolver over covering entries for exactly those keys
    /// (every association Asserted), with the fixture session
    /// placeholder (the fixture swaps in each serve's real session).
    /// Binds ONLY to a request over exactly `keys` — any other chunk
    /// refuses on bind.
    fn usable_canned_for_keys(keys: &[SnapshotKey]) -> Vec<u8> {
        let request = SnapshotRequest {
            session_id: "00000000000000000000000000000000".to_string(),
            keys: keys.to_vec(),
            capture_interval: Some(SnapshotInterval {
                start_ns: 100,
                end_ns: 1000,
            }),
        };
        let snapshot = MetadataSnapshot {
            collector: "cli-launch-test".to_string(),
            snapshot_interval: SnapshotInterval {
                start_ns: 100,
                end_ns: 1000,
            },
            kernel_identity: KernelIdentity::Known(SCOPE.to_string()),
            entries: keys
                .iter()
                .map(|key| MetadataEntry {
                    container: Some(ContainerRef {
                        runtime: P2E_RUNTIME.to_string(),
                        id: P2E_CID.to_string(),
                        lifetime: Some("life-a".to_string()),
                    }),
                    pod: None,
                    cluster: None,
                    node: None,
                    ancestor_container: None,
                    display_name: Some("web-0".to_string()),
                    cgroup_id: Some(key.cgroup),
                    binding: BindingProvenance {
                        method: METHOD_METADATA_FILE.to_string(),
                        source: WorkloadOrigin::OperatorMetadataFile,
                        status: AttributionStatus::Asserted,
                        validity: Some(ValidityInterval::monotonic(50, 2000)),
                    },
                })
                .collect(),
        };
        let response = kryprobe_core::workload::resolve(&request, &snapshot).expect("resolves");
        assert_eq!(
            response.associations.len(),
            keys.len(),
            "every canned key asserts"
        );
        assert!(response.errors.is_empty(), "canned answer is clean");
        kryprobe_core::workload::encode_response(&response).expect("encodes")
    }

    #[test]
    fn helper_refusal_renders_numeric_with_evidence_exit() {
        // Resolver failure is data: an unavailable helper (refused —
        // never launched here) finishes fine with no names, numeric
        // rows, and the evidence-driven exit (3: the raw-ID gaps).
        let mut outcome = crate::cmd_watch::fixtures::workload_outcome();
        outcome.workload_preflight =
            Some(crate::cmd_watch::fixtures::workload_preflight_unavailable(
                MetadataUnavailable::HelperRefused,
            ));
        let opts = WorkloadFinishOpts {
            group_by: GroupBy::Cgroup,
            filter_cgroup_id: None,
            metadata_file: None,
            profile: "api-returns".to_owned(),
            requested_duration_secs: None,
        };
        let finished = finish_workload_report(&outcome, &opts).expect("renders");
        assert_eq!(finished.display_names, None);
        let text = render_workload_text(&outcome, &finished);
        assert!(
            text.contains("metadata: unavailable (helper_refused)"),
            "typed unavailability renders:\n{text}"
        );
        assert!(!text.contains("name:"), "no name cell:\n{text}");
        assert!(!text.contains("names:"), "no marker line:\n{text}");
        assert_eq!(workload_exit_code(&finished.report, false), 3);
    }

    #[test]
    fn launched_helper_refusal_renders_numeric_with_evidence_exit() {
        // Tier-2 P2E finding 5 (refusal half): a REAL launched-helper
        // refusal — a scripted fixture through real confinement —
        // degrades to numeric rows with the evidence-driven exit:
        // names absent, never guessed. The serve count proves a
        // helper actually launched (a seeded preflight serves
        // nothing — the negative control for "observed").
        let scratch = kryprobe_testkit::TempDir::named("cli-launch-refuse").expect("scratch");
        let helper = stage_fixture(
            scratch.path(),
            "helper",
            serde_json::json!({"refuse": "helper_refused", "count": "count.log"}),
        );
        let mut outcome = crate::cmd_watch::fixtures::workload_outcome();
        outcome.workload_preflight = Some(launchable_preflight(&helper));
        let opts = WorkloadFinishOpts {
            group_by: GroupBy::Cgroup,
            filter_cgroup_id: None,
            metadata_file: None,
            profile: "api-returns".to_owned(),
            requested_duration_secs: None,
        };
        let finished = finish_workload_report(&outcome, &opts).expect("renders");
        assert_eq!(finished.display_names, None);
        assert_eq!(
            std::fs::read_to_string(scratch.path().join("count.log"))
                .expect("count")
                .lines()
                .count(),
            1,
            "one helper serve launched"
        );
        let text = render_workload_text(&outcome, &finished);
        assert!(
            text.contains("metadata: unavailable (helper_refused)"),
            "typed unavailability renders:\n{text}"
        );
        assert!(
            text.contains("7 42 100 1000 555 proc 20 skcipher destroy ok process cbc(aes) aesni unknown unresolved -"),
            "cgroup-42 row numeric:\n{text}"
        );
        assert!(
            text.contains("9 43 101 1000 555 proc 10 skcipher destroy ok process md5 md5-generic unknown unresolved -"),
            "cgroup-43 row numeric:\n{text}"
        );
        assert!(!text.contains("name:"), "no name cell:\n{text}");
        assert!(!text.contains("names:"), "no marker line:\n{text}");
        assert_eq!(workload_exit_code(&finished.report, false), 3);
    }

    #[test]
    fn launched_helper_names_surface_on_rows() {
        // Control for the discard pin below: launched names DO
        // surface — a chunk answering usable associations plus a
        // names record renders the named row, the numeric sibling,
        // and the marker.
        let scratch = kryprobe_testkit::TempDir::named("cli-launch-names").expect("scratch");
        let keys = vec![
            SnapshotKey {
                kernel_scope: SCOPE.to_string(),
                cgroup: 42,
                tgid: 100,
                start_ns: 555,
            },
            SnapshotKey {
                kernel_scope: SCOPE.to_string(),
                cgroup: 43,
                tgid: 101,
                start_ns: 555,
            },
        ];
        std::fs::write(
            scratch.path().join("canned.json"),
            usable_canned_for_keys(&keys),
        )
        .expect("canned");
        let helper = stage_fixture(
            scratch.path(),
            "helper",
            serde_json::json!({
                "canned": "canned.json",
                "names_line": r#"{"display_names":{"42":"web-0"},"omitted":0}"#,
                "count": "count.log",
            }),
        );
        let mut outcome = crate::cmd_watch::fixtures::workload_outcome();
        outcome.workload_preflight = Some(launchable_preflight(&helper));
        let opts = WorkloadFinishOpts {
            group_by: GroupBy::Cgroup,
            filter_cgroup_id: None,
            metadata_file: None,
            profile: "api-returns".to_owned(),
            requested_duration_secs: None,
        };
        let finished = finish_workload_report(&outcome, &opts).expect("renders");
        let names = finished.display_names.as_ref().expect("names surface");
        assert_eq!(names.get_for_binding(42, 100, 555), Some("web-0"));
        assert_eq!(
            std::fs::read_to_string(scratch.path().join("count.log"))
                .expect("count")
                .lines()
                .count(),
            1,
            "one helper serve launched"
        );
        let text = render_workload_text(&outcome, &finished);
        assert!(
            text.contains(&format!(
                "container:{P2E_RUNTIME}:{P2E_CID}:\"life-a\",name:\"web-0\" asserted"
            )),
            "asserted row named:\n{text}"
        );
        let sibling = text
            .lines()
            .find(|line| line.starts_with("9 43 101 "))
            .expect("sibling row renders");
        assert!(
            sibling.contains(&format!(
                "container:{P2E_RUNTIME}:{P2E_CID}:\"life-a\" asserted"
            )),
            "sibling keeps numeric identity:\n{text}"
        );
        assert!(!sibling.contains("name:"), "sibling unnamed:\n{text}");
        assert!(
            text.ends_with("names: 1 shown\n"),
            "marker closes the completion:\n{text}"
        );
    }

    #[test]
    fn later_chunk_refusal_discards_earlier_names() {
        // Tier-2 P2E finding 5 (refusal half): chunk 1 answers with
        // names, chunk 2 refuses — the whole finish degrades
        // (names discarded, rows numeric, evidence exit). The canned
        // answer binds only to chunk 1's keys; later chunks refuse
        // on bind. (Negative control: a finish that kept merged
        // names across the failure would surface Some here.)
        let scratch = kryprobe_testkit::TempDir::named("cli-launch-discard").expect("scratch");
        let mut rows = Vec::new();
        for i in 0..100u64 {
            rows.push(crate::cmd_watch::fixtures::workload_row(
                1000 + i,
                5000 + i,
                3000 + i as u32,
                1,
                crate::cmd_watch::fixtures::workload_native("cbc(aes)", Some("aesni")),
            ));
        }
        let mut outcome = crate::cmd_watch::fixtures::workload_outcome();
        outcome.workload_capture = Some(crate::cmd_watch::fixtures::workload_capture(rows, 100));
        // The split exactly as the finish computes it (same fns, same
        // inputs — session ids are fixed-length, so the shape
        // matches): chunk 1's keys feed the canned answer.
        let capture = outcome.workload_capture.as_ref().expect("capture");
        let (batch, truncated) = request_keys(&capture.rows, SCOPE, SESSION);
        assert!(!truncated, "100 keys fit the association bound");
        let batches = split_request_batches(
            &batch.session_id,
            batch.keys,
            SnapshotInterval {
                start_ns: capture.interval_start_ns,
                end_ns: capture.interval_end_ns,
            },
        );
        assert!(
            batches.len() >= 2,
            "fixture forces chunking: {} chunk(s)",
            batches.len()
        );
        std::fs::write(
            scratch.path().join("canned.json"),
            usable_canned_for_keys(&batches[0].keys),
        )
        .expect("canned");
        let first = &batches[0].keys[0];
        let helper = stage_fixture(
            scratch.path(),
            "helper",
            serde_json::json!({
                "canned": "canned.json",
                "names_line": format!(
                    "{{\"display_names\":{{\"{}\":\"web-0\"}},\"omitted\":0}}",
                    first.cgroup
                ),
                "count": "count.log",
            }),
        );
        outcome.workload_preflight = Some(launchable_preflight(&helper));
        let opts = WorkloadFinishOpts {
            group_by: GroupBy::Cgroup,
            filter_cgroup_id: None,
            metadata_file: None,
            profile: "api-returns".to_owned(),
            requested_duration_secs: None,
        };
        let finished = finish_workload_report(&outcome, &opts).expect("renders");
        assert_eq!(
            finished.display_names, None,
            "the later refusal discards chunk 1 names"
        );
        assert_eq!(
            std::fs::read_to_string(scratch.path().join("count.log"))
                .expect("count")
                .lines()
                .count(),
            2,
            "chunk 1 answered, chunk 2 refused, then the fold stops"
        );
        let text = render_workload_text(&outcome, &finished);
        assert!(
            text.contains("metadata: unavailable (helper_refused)"),
            "typed unavailability renders:\n{text}"
        );
        assert!(!text.contains("name:"), "no name cell:\n{text}");
        assert!(!text.contains("names:"), "no marker line:\n{text}");
        assert_eq!(workload_exit_code(&finished.report, false), 3);
        // The row chunk 1 WOULD have named renders numeric bytes
        // (the cgroup+tgid pair is unique to its row line).
        let would_name = text
            .lines()
            .find(|line| line.contains(&format!(" {} {} ", first.cgroup, first.tgid)))
            .expect("chunk-1 row renders");
        assert!(
            would_name.contains("unknown unresolved -"),
            "chunk-1 row numeric:\n{text}"
        );
        assert!(
            !would_name.contains("name:"),
            "chunk-1 row unnamed:\n{text}"
        );
    }

    #[test]
    fn workload_json_bytes_carry_no_names() {
        // Frozen bytes stay frozen: served names never leak into the
        // workload-json document (human text only).
        let (capture, rows) = resolved_two_rows();
        let report = assemble_two_rows(&capture, rows);
        let bytes = report.to_json_bytes().expect("encodes");
        assert!(
            !bytes.windows(5).any(|w| w == b"web-0"),
            "no name leaks into frozen bytes"
        );
        let replay = kryprobe_report::workload::report_from_bytes(&bytes).expect("replays");
        assert_eq!(replay.rows.len(), 2);
        assert_eq!(
            replay.render_text(),
            report.render_text(),
            "replay renders the stored bytes, numeric"
        );
    }
}
