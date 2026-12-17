// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed workload report model (M1 Stage 2C): the in-memory form of
//! `workload-report-v2` shared by live assembly and offline replay.
//!
//! The model mirrors the frozen v2 wire shape field-for-field (see the
//! Stage 2A contract, ADR-0012 §(e)) while reusing the frozen core types
//! for every shared concept: [`ContextIdentity`], [`WorkloadIdentity`],
//! [`AttributionEvidence`], [`ScopePartition`], [`SnapshotConsistency`],
//! [`CountOperand`], and [`MetadataUnavailable`]. Only the report-level
//! envelope (native tuples, ledger, selectors, scope, coverage) is new,
//! and it encodes/decodes through the frozen v2 validator — never around
//! it.

use kryprobe_core::kcrypto::{AeadRowEvidence, KeyLenState, SetkeyPresence, TfmFlagsState};
use kryprobe_core::workload::{
    AttributionEvidence, ContextIdentity, CountOperand, DifferenceError, MetadataUnavailable,
    ObservationBoundary, ScopePartition, SnapshotConsistency, WorkloadIdentity,
};

/// One captured context row with its native operation identity, call
/// count, and optional workload association — the typed assembly input
/// row (live capture folds `KCTX` rows into these; replay rebuilds them
/// from stored bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRowInput {
    /// The captured kernel/session context (accounting key).
    pub context: ContextIdentity,
    /// Folded call count for this context.
    pub calls: u64,
    /// Full native operation identity (never hash-only).
    pub native: NativeIdentity,
    /// Established workload identity ([`WorkloadIdentity::none`] when
    /// unresolved — unresolved rows stay in their context rows and never
    /// promote into a resolved row).
    pub identity: WorkloadIdentity,
    /// Evidence for the association.
    pub evidence: AttributionEvidence,
    /// Allocation-time transform-flags evidence for this row
    /// (v0.5.0 P1; v4 only — v2/v3 assembly requires the absent
    /// default, [`TfmFlagsState::unknown_default`]).
    pub tfm_flags: TfmFlagsState,
    /// Per-transform setkey-presence evidence for this row
    /// (v0.5.0 P4; v4 only — same absent-default rule).
    pub setkey_presence: SetkeyPresence,
    /// Per-row AEAD length evidence (v0.5.0 P3; v4 only — v2/v3
    /// assembly requires the absent default,
    /// [`AeadRowEvidence::absent_default`]).
    pub aead_lengths: AeadRowEvidence,
    /// Per-row scalar key-length evidence (v0.5.0 P2; v4 only —
    /// same absent-default rule).
    pub key_length: KeyLenState,
}

/// Full native operation identity: the `(family, op, result, context)`
/// numerics plus the verbatim algorithm name and the optional driver
/// name. This is what the v2 `native` object (inline or dictionary entry)
/// carries; `kh` alone is an index, never identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NativeIdentity {
    /// Algorithm family (`KAgg.fam`).
    pub family: u8,
    /// Operation (`KAgg.op`).
    pub op: u8,
    /// Result class (`KAgg.res`).
    pub result: u8,
    /// Execution context (`KAgg.ctx`).
    pub context: u8,
    /// Verbatim algorithm name (`cra_name`).
    pub algorithm: String,
    /// Verbatim driver name (`cra_driver_name`), or `None` when the
    /// driver is explicitly unavailable: allocation captures carry zero
    /// driver bytes, so the v2 `driver` key is omitted — never empty.
    pub driver: Option<String>,
}

impl NativeIdentity {
    /// One native tuple; `driver: None` marks an allocation record whose
    /// driver is explicitly unavailable. Unvalidated; call
    /// [`Self::validate`] before assembly or encoding.
    #[must_use]
    pub fn new(
        family: u8,
        op: u8,
        result: u8,
        context: u8,
        algorithm: &str,
        driver: Option<&str>,
    ) -> Self {
        Self {
            family,
            op,
            result,
            context,
            algorithm: algorithm.to_string(),
            driver: driver.map(str::to_string),
        }
    }

    /// Wire rules: the algorithm is non-empty and within the frozen string
    /// bound; the driver is absent (explicitly unavailable) or non-empty
    /// and within the bound — present-but-empty refuses. Diagnostics are
    /// static (never echo input bytes).
    pub fn validate(&self) -> Result<(), WorkloadBuildError> {
        if self.algorithm.is_empty()
            || self.algorithm.len() > kryprobe_core::workload::MAX_STRING_FIELD_BYTES
        {
            return Err(WorkloadBuildError::BadNativeIdentity);
        }
        if let Some(driver) = &self.driver
            && (driver.is_empty() || driver.len() > kryprobe_core::workload::MAX_STRING_FIELD_BYTES)
        {
            return Err(WorkloadBuildError::BadNativeIdentity);
        }
        Ok(())
    }
}

/// One resolved report row: captured context, calls, native identity,
/// and the optional workload association. `workload` is `Some` when the
/// identity carries any association (keyed or pendant — pendant tags are
/// preserved, only keyed identities resolve); `evidence` is `Some` when
/// an association claim rides the row (usable statuses with an identity,
/// or unusable statuses explicitly marking the unknown population).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRow {
    /// The captured kernel/session context.
    pub context: ContextIdentity,
    /// Folded call count for this context.
    pub calls: u64,
    /// Full native operation identity (resolved from inline or `ref`).
    pub native: NativeIdentity,
    /// Established workload identity, if any.
    pub workload: Option<WorkloadIdentity>,
    /// Association evidence, if any claim rides the row.
    pub evidence: Option<AttributionEvidence>,
    /// Allocation-time transform-flags evidence (absent default
    /// on v2/v3 rows; explicit on v4 rows — a measured zero word
    /// stays distinguishable from unknown in every surface).
    pub tfm_flags: TfmFlagsState,
    /// Per-transform setkey-presence evidence (absent default
    /// `UnknownLifetime` on v2/v3 rows; explicit on v4 rows).
    pub setkey_presence: SetkeyPresence,
    /// Per-row AEAD length evidence (absent default on v2/v3
    /// rows; explicit on v4 rows — a measured zero sum stays
    /// distinguishable from unknown in every surface).
    pub aead_lengths: AeadRowEvidence,
    /// Per-row scalar key-length evidence (absent default on
    /// v2/v3 rows; explicit on v4 rows).
    pub key_length: KeyLenState,
}

/// Report session envelope: session id plus execution-kernel identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportSession {
    /// Session id (32 lowercase hex chars).
    pub session_id: String,
    /// Execution-kernel identity (non-empty, within 128 bytes).
    pub kernel_identity: String,
}

/// Report interval: monotonic-boot nanosecond bounds plus the fence
/// consistency qualifying every ledger magnitude.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportInterval {
    /// Interval start, inclusive (monotonic boot-time ns).
    pub start_ns: u64,
    /// Interval end, inclusive (monotonic boot-time ns).
    pub end_ns: u64,
    /// Fence consistency (shared with the ledger).
    pub consistency: SnapshotConsistency,
}

/// Authoritative ledger: the exact operands behind the unknown
/// population, with saturation and gap flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportLedger {
    /// System total (`KTOT`).
    pub system_total: u64,
    /// Summed per-context calls (`ΣKCTX`).
    pub per_context_sum: u64,
    /// Unknown magnitude (`system − per_context` when quiescent, else 0).
    pub unknown: u64,
    /// Fence consistency (agrees with the interval).
    pub consistency: SnapshotConsistency,
    /// True exactly when unproven: the gap is exported, never an exact
    /// unknown.
    pub gap_unreconciled: bool,
    /// Whether the system operand saturated (refuses quiescence).
    pub system_saturated: bool,
    /// Whether the per-context operand saturated (refuses quiescence).
    pub per_context_saturated: bool,
    /// Exact refused-insert count (bounded above by `unknown`).
    pub refused_inserts: u64,
}

/// Workload selector carried by the report: `None` is the whole observed
/// population; the other kinds are exact post-ingestion views (Stage 2D
/// evaluates them; this crate only carries and renders them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadSelector {
    /// No selector: the report covers its whole observed population.
    None,
    /// Exact cgroup-id view.
    CgroupId(u64),
    /// Exact full-container-identity view.
    ContainerId {
        /// Runtime instance identity.
        runtime: String,
        /// Full container id (64 lowercase hex chars).
        id: String,
        /// Runtime lifetime metadata, when captured.
        lifetime: Option<String>,
    },
}

impl WorkloadSelector {
    /// Whether any workload selector is applied (drives `report_scope`).
    #[must_use]
    pub fn is_scoped(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Report scope: unscoped reports match their whole observed population;
/// scoped reports carry an applied selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportScope {
    /// Whole observed population, no selector applied.
    Unscoped,
    /// A workload selector view is applied.
    Scoped,
}

/// Row grouping declared by the report (a rendering/view axis, never a
/// second counting: every row belongs to exactly one group).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    /// No grouping.
    None,
    /// Group by captured cgroup id.
    Cgroup,
    /// Group by lifetime-qualified container identity (runtime + full
    /// id + observed lifetime, mirroring
    /// [`kryprobe_core::workload::IdentityKey::Container`];
    /// unobserved lifetimes group — and render — apart from every
    /// known lifetime). Selection is unaffected: the container
    /// selector still matches across lifetimes (D10).
    Container,
}

/// Typed metadata availability: present, or absent with the frozen
/// unavailability reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataAvailability {
    /// Captured metadata rode the report.
    Available,
    /// No metadata, with the typed reason.
    Unavailable(MetadataUnavailable),
}

/// One coverage dimension value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageLevel {
    /// Dimension is complete.
    Complete,
    /// Dimension is partially covered.
    Partial,
    /// Dimension is unavailable.
    Unavailable,
}

/// Workload-report wire version (v0.5.0): v2 (frozen, no window,
/// no row evidence), v3 (frozen shape + `window.state`), v4
/// (v3 shape + explicit per-row P1/P4 transform evidence and
/// P2/P3 length evidence). The
/// version is explicit typed state — decode preserves it, encode
/// never silently downgrades evidence-bearing rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportVersion {
    /// Frozen v2 bytes.
    V2,
    /// Frozen v3 bytes (`window.state` required).
    V3,
    /// v4 bytes (window required + per-row transform and length evidence).
    V4,
    /// Same measurement fields as v4, with a required ahash/final receipt.
    V5,
}

impl ReportVersion {
    /// Formats that carry the full window, receipt and per-row evidence.
    pub fn carries_evidence(self) -> bool {
        matches!(self, Self::V4 | Self::V5)
    }
}

/// Capture-window state word (v0.4.0 B3): whether the capture window ran
/// to its full length or was cut short by SIGINT. v2 reports carry
/// no claim (`None`); v3/v4 reports always carry one (`Some`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowState {
    /// The window completed its full length.
    Complete,
    /// SIGINT cut the window short (partial window).
    Interrupted,
}

/// Capture window (v3+; `None` on v2, never reconstructed): the
/// state word plus — v4 only — the measured window evidence.
/// Durations and stop reason are absent from v3 and are never
/// fabricated: a v3 decode leaves them `None`, and v3 assembly
/// refuses them set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadWindow {
    /// Window state word.
    pub state: WindowState,
    /// Configured window length in ns (`None` when the capture ran
    /// unbounded; v4-only).
    pub requested_duration_ns: Option<u64>,
    /// Measured window length in ns — the report interval length,
    /// teardown included (`None` only on v3 replays; v4-only).
    pub actual_duration_ns: Option<u64>,
    /// Why the window stopped early (`None` on full-length complete
    /// windows; v4-only).
    pub stop_reason: Option<String>,
}

impl WorkloadWindow {
    /// Builds a state-only window (the v3 shape).
    #[must_use]
    pub fn state_only(state: WindowState) -> Self {
        Self {
            state,
            requested_duration_ns: None,
            actual_duration_ns: None,
            stop_reason: None,
        }
    }

    /// Whether this window carries any v4-only detail.
    #[must_use]
    pub fn has_details(&self) -> bool {
        self.requested_duration_ns.is_some()
            || self.actual_duration_ns.is_some()
            || self.stop_reason.is_some()
    }
}

/// Four independent coverage dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportCoverage {
    /// Capture completeness.
    pub capture: CoverageLevel,
    /// Attribution completeness.
    pub attribution: CoverageLevel,
    /// Metadata completeness.
    pub metadata: CoverageLevel,
    /// Correlation completeness.
    pub correlation: CoverageLevel,
}

/// The typed workload report: session, interval, profile, boundary,
/// deterministically ordered rows, ledger, partition, selectors, scope,
/// metadata availability, and coverage. Built by [`assemble`](crate::workload::assemble)
/// from captured rows (live) or [`report_from_bytes`](crate::workload::report_from_bytes)
/// from stored bytes (replay); both paths render through the same
/// renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadReport {
    /// Session envelope.
    pub session: ReportSession,
    /// Capture interval.
    pub interval: ReportInterval,
    /// Capture profile name.
    pub profile: String,
    /// Observed boundary (M1: `ApiReturn`).
    pub boundary: ObservationBoundary,
    /// Context rows in accounting-key order.
    pub rows: Vec<ReportRow>,
    /// Authoritative ledger.
    pub ledger: ReportLedger,
    /// Selector partition over the observed population.
    pub partition: ScopePartition,
    /// Applied workload selector.
    pub selector: WorkloadSelector,
    /// Report scope (derived from the selector).
    pub scope: ReportScope,
    /// Declared row grouping.
    pub group_by: GroupBy,
    /// Metadata availability.
    pub metadata: MetadataAvailability,
    /// Independent coverage.
    pub coverage: ReportCoverage,
    /// Capture-window state: `None` encodes v2 bytes (identical to
    /// today), `Some` encodes v3 bytes with `window.state`.
    pub window: Option<WorkloadWindow>,
    /// Counted-canary readiness receipt (v4-only; the same receipt
    /// api-return-session/v1 carries — `Some` exactly on gated
    /// captures, paired with `pre_live_count`).
    pub readiness: Option<crate::validate::api_return_session_v1::ReadinessReceipt>,
    /// Retained pre-live row count (v4-only; paired with
    /// `readiness`).
    pub pre_live_count: Option<u64>,
    /// Wire version (`V2`/`V3` frozen shapes; `V4` carries the
    /// per-row transform and length evidence).
    pub version: ReportVersion,
}

/// Assembly/encode input for one report: captured rows plus the session,
/// ledger-operand, partition, selector, metadata, coverage, and
/// window-state inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssemblyInput {
    /// Session id (32 lowercase hex chars).
    pub session_id: String,
    /// Execution-kernel identity (non-empty, within 128 bytes).
    pub kernel_identity: String,
    /// Interval start, inclusive (monotonic boot-time ns).
    pub interval_start_ns: u64,
    /// Interval end, inclusive (monotonic boot-time ns).
    pub interval_end_ns: u64,
    /// Fence consistency qualifying the ledger.
    pub consistency: SnapshotConsistency,
    /// Capture profile name (non-empty, within 256 bytes).
    pub profile: String,
    /// System-total operand with its saturation qualification, tagged
    /// with the counted population (`global` for whole-report ledgers;
    /// the derived per-context operand agrees, else refusal).
    pub system_total: CountOperand,
    /// Whether the per-context fold saturated.
    pub per_context_saturated: bool,
    /// Exact refused-insert count.
    pub refused_inserts: u64,
    /// Captured rows (sorted at assembly; at most 1024).
    pub rows: Vec<ReportRowInput>,
    /// Selector partition (observed must equal summed calls).
    pub partition: ScopePartition,
    /// Applied workload selector.
    pub selector: WorkloadSelector,
    /// Declared row grouping.
    pub group_by: GroupBy,
    /// Metadata availability.
    pub metadata: MetadataAvailability,
    /// Independent coverage.
    pub coverage: ReportCoverage,
    /// Capture-window state (`None` = v2 bytes, `Some` = v3 bytes).
    pub window: Option<WorkloadWindow>,
    /// Counted-canary readiness receipt (v4-only; paired with
    /// `pre_live_count` — receipts force the v4 version-pick).
    pub readiness: Option<crate::validate::api_return_session_v1::ReadinessReceipt>,
    /// Retained pre-live row count (v4-only; paired with
    /// `readiness`).
    pub pre_live_count: Option<u64>,
    /// Wire version to encode (coherence-checked at assembly:
    /// v2 = no window + absent-default evidence rows; v3 = window
    /// + absent-default rows; v4 = window + explicit evidence).
    pub version: ReportVersion,
    /// Observed boundary the rows were captured at
    /// (coherence-checked at assembly: frozen v2/v3 require
    /// `ApiReturn`; v4 pairs `ApiReturn` with the `api-returns`
    /// profile and `Lifecycle` with `request-lifecycle`, and
    /// lifecycle rows carry skcipher/AEAD requests only — tier-2 U1).
    pub boundary: ObservationBoundary,
}

/// Typed assembly/encode refusal. Diagnostics are static: they name the
/// rule, never input bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadBuildError {
    /// Session id is not 32 lowercase hex chars.
    BadSession,
    /// Kernel identity is empty or over 128 bytes.
    BadKernelIdentity,
    /// Profile is empty or over 256 bytes.
    BadProfile,
    /// Interval start exceeds interval end.
    InvertedInterval,
    /// More than 1024 context rows.
    TooManyRows,
    /// More than 1024 dictionary entries (unreachable: entries are
    /// bounded by rows — kept as a defensive encode check).
    TooManyDictionaryEntries,
    /// Two rows share one accounting key (merging would corrupt rows).
    DuplicateContext,
    /// Summed calls overflow `u64`.
    CallsOverflow,
    /// A row's identity/evidence coherence refuses (frozen observation
    /// rule), or an identity/evidence value breaks its wire shape.
    IncoherentRow,
    /// A native tuple breaks its wire shape (empty/oversized algorithm,
    /// or a present-but-empty/oversized driver).
    BadNativeIdentity,
    /// A workload identity breaks its wire shape (non-hex id, empty
    /// components, cluster contradiction, oversized strings).
    BadIdentity,
    /// Association evidence breaks its wire shape (method outside the
    /// frozen vocabulary).
    BadEvidence,
    /// A selector breaks its wire shape.
    BadSelector,
    /// The qualified ledger difference refuses (unproven, saturated, or
    /// contradictory operands).
    LedgerRefused(DifferenceError),
    /// Refused inserts exceed the ledger unknown.
    RefusedExceedsUnknown,
    /// Partition observed disagrees with summed context calls.
    PartitionMismatch,
    /// Encoded bytes exceed the 1 MiB report budget.
    ReportTooLarge,
    /// Version/window/evidence/boundary coherence refuses (known
    /// evidence in a v2/v3 report, a window claim missing where the
    /// version requires one, a window present under v2, a
    /// lifecycle boundary under a frozen version, or a v4
    /// no-live failure receipt paired with a `complete` window).
    BadVersion,
}

/// Whether an identity carries any association at all — keyed or
/// pendant (e.g. a cluster tag without a keyed identity). Assembly and
/// decode emit a `workload` object exactly in this case: pendant
/// associations are preserved, never silently dropped, while promotion
/// rules are unaffected (only keyed associations resolve).
#[must_use]
pub(crate) fn identity_has_association(identity: &WorkloadIdentity) -> bool {
    identity.container.is_some()
        || identity.pod.is_some()
        || identity.cluster.is_some()
        || identity.node.is_some()
        || identity.ancestor_container.is_some()
}

impl std::fmt::Display for WorkloadBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadSession => write!(f, "session id is not 32 lowercase hex chars"),
            Self::BadKernelIdentity => write!(f, "kernel identity is empty or over 128 bytes"),
            Self::BadProfile => write!(f, "profile is empty or over 256 bytes"),
            Self::InvertedInterval => write!(f, "report interval is inverted"),
            Self::TooManyRows => write!(f, "report carries more than 1024 context rows"),
            Self::TooManyDictionaryEntries => {
                write!(f, "report carries more than 1024 dictionary entries")
            }
            Self::DuplicateContext => write!(f, "two rows share one accounting key"),
            Self::CallsOverflow => write!(f, "summed context calls overflow u64"),
            Self::IncoherentRow => write!(f, "row identity contradicts its evidence"),
            Self::BadNativeIdentity => write!(f, "native identity breaks its wire shape"),
            Self::BadIdentity => write!(f, "workload identity breaks its wire shape"),
            Self::BadEvidence => write!(f, "association evidence breaks its wire shape"),
            Self::BadSelector => write!(f, "workload selector breaks its wire shape"),
            Self::LedgerRefused(err) => write!(f, "ledger difference refuses: {err}"),
            Self::RefusedExceedsUnknown => {
                write!(f, "refused inserts exceed ledger unknown")
            }
            Self::PartitionMismatch => {
                write!(f, "partition observed disagrees with summed context calls")
            }
            Self::ReportTooLarge => write!(f, "encoded report exceeds 1048576 bytes"),
            Self::BadVersion => {
                write!(f, "report version contradicts window or row evidence")
            }
        }
    }
}

impl std::error::Error for WorkloadBuildError {}
