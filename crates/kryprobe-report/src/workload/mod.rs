// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed workload report assembly, rendering, and offline replay (M1
//! Stage 2C): the ONE report API consumed by both live output and replay.
//!
//! - [`assemble`] builds a [`WorkloadReport`] from captured rows (live).
//! - [`report_from_bytes`] / [`report_from_reader`] rebuild the identical
//!   typed report from stored bytes (replay) with no host queries.
//! - [`WorkloadReport::render_text`] renders both paths identically:
//!   bounded, deterministically ordered, with unknown attribution kept as
//!   explicit unknown rows/groups (never host rows) and parent/child
//!   totals never added.
//! - [`render_legacy_v1`] is the minimal frozen-v1 behavior: stored
//!   partition plus limitations, or refusal.
//!
//! Every direction routes through the frozen Stage 2A contract (core
//! workload types, the v2/v1 validators) — never around it.

mod assemble;
mod codec;
mod legacy;
mod lifecycle;
mod model;
mod render;

pub use assemble::assemble;
pub use codec::{WorkloadDecodeError, WorkloadWriteError, report_from_bytes, report_from_reader};
pub(crate) use codec::{decode_evidence, decode_execution_kind, decode_identity};
pub use legacy::{LegacyV1Error, render_legacy_v1};
pub use lifecycle::{
    LifecycleEvidenceError, LifecycleEvidenceKey, ProvenAssociation, ProvenLifecycleEvidence,
    attach_lifecycle_evidence, attach_proven_lifecycle_evidence, lifecycle_evidence_by_key,
    lifecycle_pairing_key, lifecycle_tfm_meta, lifecycle_tfm_meta_for_observation,
    proven_lifecycle_evidence,
};
pub use model::{
    AssemblyInput, CoverageLevel, GroupBy, MetadataAvailability, NativeIdentity, ReportCoverage,
    ReportInterval, ReportLedger, ReportRow, ReportRowInput, ReportScope, ReportSession,
    ReportVersion, WindowState, WorkloadBuildError, WorkloadReport, WorkloadSelector,
    WorkloadWindow,
};
pub use render::{
    GroupKey, WORKLOAD_RENDER_MAX_GROUPS, WORKLOAD_RENDER_MAX_ROWS, render_window_line,
};
