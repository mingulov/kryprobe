// SPDX-License-Identifier: GPL-3.0-or-later
//! kryprobe-report: JSONL writer, validator, and summary renderer (T9).
//!
//! The writer maps core evidence types onto the frozen `event-v0` wire
//! records; the validator checks streams structurally and pins the schema
//! bytes; the renderer prints counts that always qualify zeros (R-024).

pub mod adapters;
pub mod api_session;
pub mod checker;
pub mod cover;
pub mod intervals;
pub mod live_render;
pub mod observe;
pub mod rel;
pub mod render;
pub mod session;
pub mod snapshot;
pub mod strict_json;
pub mod validate;
pub mod workload;
pub mod writer;

pub use checker::{
    DEFAULT_MAX_FINDINGS, StreamChecker, StreamFinding, check_stream,
    check_stream_with_max_findings,
};
pub use cover::{CoverageGap, GapCtx};
pub use observe::ObservationExtra;
pub use render::{render_summary, render_summary_reader, sanitize_cell};
pub use session::{FinalBarrier, SessionEnd, SessionStart, SessionVerdict};
pub use snapshot::{SnapshotBarrier, SnapshotParams, SnapshotUnit};
pub use validate::api_return_session_v1::{
    ApiReturnRow, ApiReturnSession, ApiSessionTerminal, ApiTerminalState, AttachCoverage,
    ReadinessReceipt, RowPhase, check_api_return_session_schema_drift,
};
pub use validate::{
    LifecycleFinding, LifecycleReplay, LifecycleVerdict, MAX_COVERAGE_LOSS_STAGES,
    MAX_VALIDATE_LINE_BYTES, ResolvedSchema, SessionFinding, SessionValidator, ValidationFinding,
    lifecycle_payload, resolve_schema, resolve_schema_at, schema_fnv1a_hex,
    validate_and_render_file, validate_and_render_file_with_max_findings,
    validate_and_render_reader, validate_and_render_reader_resolved,
    validate_and_render_reader_with_max_findings, validate_file, validate_file_with_max_findings,
    validate_lifecycle_payload, validate_lifecycle_session, validate_lifecycle_session_reader,
    validate_lifecycle_v1, validate_lifecycle_v2, validate_reader,
    validate_reader_with_max_findings, validate_str, validate_str_with_max_findings,
};
pub use workload::{
    AssemblyInput, CoverageLevel, GroupBy, GroupKey, LegacyV1Error, LifecycleEvidenceError,
    LifecycleEvidenceKey, MetadataAvailability, NativeIdentity, ReportCoverage, ReportInterval,
    ReportLedger, ReportRow, ReportRowInput, ReportScope, ReportSession, ReportVersion,
    WORKLOAD_RENDER_MAX_GROUPS, WORKLOAD_RENDER_MAX_ROWS, WindowState, WorkloadBuildError,
    WorkloadDecodeError, WorkloadReport, WorkloadSelector, WorkloadWriteError, assemble,
    attach_lifecycle_evidence, lifecycle_evidence_by_key, lifecycle_tfm_meta,
    lifecycle_tfm_meta_for_observation, render_legacy_v1, report_from_bytes, report_from_reader,
};
pub use writer::{
    JsonlWriter, ReportError, SessionWriteError, SessionWriter, check_atomic_write,
    write_generated_unit_atomic, write_str_atomic,
};

/// Frozen event-envelope schema const; every record must carry exactly this.
pub const EVENT_SCHEMA_V0: &str = "kryprobe.event/v0";

/// Frozen contract version carried in `session_start` payloads (1B-M5:
/// one shared const, not a literal per emitter; see `docs/versioning.md`
/// for what each version marker versions and the reader-tolerance rules).
pub const CONTRACT_VERSION_V0: &str = "v0-proposed";

/// kcrypto lifecycle payload version for the standalone payload-v1
/// `schema` field (no v0 envelope carriage; see ADR-0005).
/// The six-key contract released at v0.4.0 (tier-2 U2: the v0.5.0
/// submit-pinned evidence words ride payload-v2, never v1).
/// Draft: bytes freeze only after review (see T05).
pub const KCRYPTO_LIFECYCLE_V1: &str = "kryprobe.kcrypto.lifecycle/v1";

/// Enriched kcrypto lifecycle payload version (tier-2 U2): the v1
/// six keys plus the optional submit-pinned transform-evidence
/// words (`tfm_flags`, `tfm_flags_state`, `setkey_presence`).
pub const KCRYPTO_LIFECYCLE_V2: &str = "kryprobe.kcrypto.lifecycle/v2";

/// kcrypto lifecycle session-envelope version (T11/P6 ADR: the distinct
/// versioned envelope carrying start/config, validated observations,
/// coverage updates, and the terminal receipt — never event-v0).
/// Envelope v1 pins payload-v1 (the released pairing).
/// Draft: bytes freeze only after review (no compiled-in pin yet).
pub const KCRYPTO_LIFECYCLE_SESSION_V1: &str = "kryprobe.kcrypto.lifecycle-session/v1";

/// Envelope v2 (tier-2 U2): same record shapes, pinning payload-v2.
pub const KCRYPTO_LIFECYCLE_SESSION_V2: &str = "kryprobe.kcrypto.lifecycle-session/v2";

/// Raw API-return session stream version (v0.5.0 Task G1): rows
/// classified `pre_live`/`measured` against the counted-canary
/// readiness boundary, with readiness + terminal receipts.
/// Distinct from workload-report dispatch; historical v2/v3 and
/// event-v0 routing are unchanged.
pub const API_RETURN_SESSION_V1: &str = "kryprobe.api-return-session/v1";

/// kcrypto context record-profile version (P6r2/N2 ADR amendment:
/// the closed wire shapes of one request's submitter, execution,
/// and completion contexts — every `context` record pins this).
/// Draft: bytes freeze only after review (no compiled-in pin yet).
pub const KCRYPTO_CONTEXT_V1: &str = "kryprobe.kcrypto.context/v1";
