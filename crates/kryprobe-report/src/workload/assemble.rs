// SPDX-License-Identifier: GPL-3.0-or-later
//! Report assembly (M1 Stage 2C): captured rows plus session,
//! ledger-operand, partition, selector, metadata, and coverage inputs in;
//! one validated [`WorkloadReport`] out.
//!
//! Pure by construction: no OS reads, no I/O, no ambient clocks, no host
//! queries. Deterministic: rows sort by accounting key, so shuffled
//! inputs encode byte-identically.

use super::model::{
    AssemblyInput, ReportInterval, ReportLedger, ReportRow, ReportScope, ReportSession,
    ReportVersion, WindowState, WorkloadBuildError, WorkloadReport, WorkloadSelector,
};
use kryprobe_core::kcrypto::{AeadRowEvidence, KeyLenState, SetkeyPresence, TfmFlagsState};
use kryprobe_core::workload::{
    AttributionEvidence, MAX_KERNEL_IDENTITY_BYTES, MAX_STRING_FIELD_BYTES, MAX_V2_CONTEXT_ROWS,
    METHOD_CAPTURED_CGROUP, METHOD_CGROUP_INODE_BIND, METHOD_METADATA_FILE, METHOD_METADATA_LABEL,
    METHOD_RUNTIME_ADAPTER, METHOD_UNRESOLVED, ObservationBoundary, Relationship,
    SnapshotConsistency, WorkloadIdentity, WorkloadObservation, compute_qualified,
    validate_session_id,
};

/// Assemble one typed report from captured inputs.
///
/// Rules (frozen-adjacent: every refusal keeps an invalid or skewed
/// report from existing):
///
/// - Session, kernel, profile, and interval shapes refuse typed.
/// - At most [`MAX_V2_CONTEXT_ROWS`] rows; rows sort by accounting key;
///   duplicate accounting keys refuse (merging would corrupt rows).
/// - Every row's identity/evidence must satisfy the frozen observation
///   coherence rule, and every native tuple, identity, evidence, and the
///   selector must satisfy its v2 wire shape — assembly emits only bytes
///   the frozen validator accepts.
/// - Summed calls use checked arithmetic (overflow refuses); the
///   quiescent ledger derives via the frozen qualified difference and
///   refused inserts stay within unknown; unproven exports a gap with
///   unknown 0, never an exact unknown.
/// - The partition's observed population must equal the summed calls,
///   and the report scope derives from the selector (never mismatched).
/// - The stored partition buckets must equal the selector-weighted
///   recompute over the rows (shared core classifier): conservation
///   alone cannot establish selection (SEM01).
/// - A positive-call row with an established (nonzero) process start
///   refuses when that start follows the capture interval end
///   (temporal coherence, SEM05): within one monotonic_boot domain a
///   counted context cannot begin after the capture. start == end
///   accepts (boundary), start 0 (unreadable) accepts, a pre-capture
///   (long-lived) start accepts, and zero-call rows carry no counted
///   context. Refuses as [`WorkloadBuildError::IncoherentRow`]: the
///   row contradicts the capture it claims.
pub fn assemble(input: AssemblyInput) -> Result<WorkloadReport, WorkloadBuildError> {
    validate_session_id(&input.session_id).map_err(|_| WorkloadBuildError::BadSession)?;
    if input.kernel_identity.is_empty() || input.kernel_identity.len() > MAX_KERNEL_IDENTITY_BYTES {
        return Err(WorkloadBuildError::BadKernelIdentity);
    }
    if input.profile.is_empty() || input.profile.len() > MAX_STRING_FIELD_BYTES {
        return Err(WorkloadBuildError::BadProfile);
    }
    if input.interval_start_ns > input.interval_end_ns {
        return Err(WorkloadBuildError::InvertedInterval);
    }
    if input.rows.len() > MAX_V2_CONTEXT_ROWS {
        return Err(WorkloadBuildError::TooManyRows);
    }
    check_selector(&input.selector)?;

    let AssemblyInput {
        session_id,
        kernel_identity,
        interval_start_ns,
        interval_end_ns,
        consistency,
        profile,
        system_total,
        per_context_saturated,
        refused_inserts,
        mut rows,
        partition,
        selector,
        group_by,
        metadata,
        coverage,
        window,
        readiness,
        pre_live_count,
        version,
        boundary,
    } = input;
    // Version coherence (v0.5.0): v2 carries no window and only
    // absent-default evidence rows; v3 requires the window and
    // absent-default rows; v4 requires the window and carries
    // explicit evidence. Known evidence under v2/v3 refuses —
    // never silently dropped from stored bytes. The lifecycle
    // boundary is declared by v4 only: frozen v2/v3 bytes keep
    // their api-return boundary exactly.
    let evidence_absent = |row: &super::model::ReportRowInput| {
        row.tfm_flags == TfmFlagsState::unknown_default()
            && row.setkey_presence == SetkeyPresence::UnknownLifetime
            && row.aead_lengths == AeadRowEvidence::absent_default()
            && row.key_length == KeyLenState::unknown_default()
    };
    match version {
        ReportVersion::V2 => {
            if window.is_some()
                || readiness.is_some()
                || pre_live_count.is_some()
                || boundary != ObservationBoundary::ApiReturn
                || rows.iter().any(|row| !evidence_absent(row))
            {
                return Err(WorkloadBuildError::BadVersion);
            }
        }
        ReportVersion::V3 => {
            // v3 is state-only: any v4-only window detail or any
            // readiness carry-over refuses (never silently dropped).
            let details = window.as_ref().is_some_and(|w| w.has_details());
            if window.is_none()
                || details
                || readiness.is_some()
                || pre_live_count.is_some()
                || boundary != ObservationBoundary::ApiReturn
                || rows.iter().any(|row| !evidence_absent(row))
            {
                return Err(WorkloadBuildError::BadVersion);
            }
        }
        ReportVersion::V4 | ReportVersion::V5 => {
            if version == ReportVersion::V5
                && (boundary != ObservationBoundary::ApiReturn
                    || readiness.as_ref().is_none_or(|r| r.counted_op != "final"))
                || version == ReportVersion::V4
                    && readiness.as_ref().is_some_and(|r| r.counted_op != "digest")
            {
                return Err(WorkloadBuildError::BadVersion);
            }
            // Tier-2 U1 coherence: the profile pairs with the
            // boundary exactly (`api-returns`↔`api_return`,
            // `request-lifecycle`↔`lifecycle`), and lifecycle rows
            // carry only lifecycle-capable operations (the
            // request-lifecycle sensor produces skcipher/AEAD
            // request records only — API-return-only operations
            // such as RNG reset refuse here, never relabeled).
            let coherent = match boundary {
                ObservationBoundary::ApiReturn => profile == "api-returns",
                ObservationBoundary::Lifecycle => {
                    profile == "request-lifecycle"
                        && rows
                            .iter()
                            .all(|row| lifecycle_capable(row.native.family, row.native.op))
                }
            };
            // P2C: v4 requires the full window (state + measured
            // actual; requested is config and may be absent on
            // unbounded captures) with stop⟺state coherence, plus
            // the readiness/pre-live pairing. The actual duration
            // equals the report interval length by construction.
            // P2BC fix1 adds the readiness↔window correlation: a
            // no-live failure receipt refuses `Complete` (each
            // refusal signal independently — the R4 leg assembles
            // `Interrupted` with the failure stop reason instead).
            let window_ok = window.as_ref().is_some_and(|w| {
                let stop_ok = matches!(
                    (&w.state, &w.stop_reason),
                    (WindowState::Interrupted, Some(_)) | (WindowState::Complete, None)
                );
                stop_ok
                    && w.actual_duration_ns.is_some_and(|actual| {
                        interval_end_ns >= interval_start_ns
                            && actual == interval_end_ns - interval_start_ns
                    })
            });
            let pair_ok = readiness.is_some() == pre_live_count.is_some();
            let correlation_ok = match (&window, &readiness) {
                (Some(w), Some(receipt)) if w.state == WindowState::Complete => {
                    receipt.live_since_ns.is_some() && receipt.failure_reason.is_none()
                }
                _ => true,
            };
            if !window_ok || !pair_ok || !coherent || !correlation_ok {
                return Err(WorkloadBuildError::BadVersion);
            }
        }
    }
    for row in &rows {
        row.native.validate()?;
        check_identity(&row.identity)?;
        check_evidence(&row.evidence)?;
        WorkloadObservation {
            context: row.context,
            identity: row.identity.clone(),
            evidence: row.evidence.clone(),
        }
        .validate()
        .map_err(|_| WorkloadBuildError::IncoherentRow)?;
        // SEM05 (I05): temporal context coherence — a positive-call
        // row with an established (nonzero) process start refuses when
        // that start follows the capture end (monotonic_boot domain:
        // interval bounds and task starts are both boot-time ns).
        if row.calls > 0 && row.context.start_ns != 0 && row.context.start_ns > interval_end_ns {
            return Err(WorkloadBuildError::IncoherentRow);
        }
    }
    rows.sort_by_key(|row| row.context.accounting_key());
    for pair in rows.windows(2) {
        if pair[0].context.accounting_key() == pair[1].context.accounting_key() {
            return Err(WorkloadBuildError::DuplicateContext);
        }
    }

    let mut per_context_sum: u64 = 0;
    for row in &rows {
        per_context_sum = per_context_sum
            .checked_add(row.calls)
            .ok_or(WorkloadBuildError::CallsOverflow)?;
    }
    if partition.observed() != per_context_sum {
        return Err(WorkloadBuildError::PartitionMismatch);
    }
    // SEM01: the stored buckets must equal the selector-weighted
    // recompute over the validated rows (shared core classifier,
    // checked row weights) — conservation alone cannot establish
    // selection. A contradiction refuses; claimed input is never
    // silently repaired.
    if derive_partition(&selector, &rows)? != partition {
        return Err(WorkloadBuildError::PartitionMismatch);
    }

    let ledger = build_ledger(
        consistency,
        system_total,
        per_context_saturated,
        refused_inserts,
        per_context_sum,
    )?;
    let typed_rows = rows.into_iter().map(split_row).collect();
    Ok(WorkloadReport {
        session: ReportSession {
            session_id,
            kernel_identity,
        },
        interval: ReportInterval {
            start_ns: interval_start_ns,
            end_ns: interval_end_ns,
            consistency,
        },
        profile,
        boundary,
        rows: typed_rows,
        ledger,
        partition,
        scope: if selector.is_scoped() {
            ReportScope::Scoped
        } else {
            ReportScope::Unscoped
        },
        selector,
        group_by,
        metadata,
        coverage,
        window,
        readiness,
        pre_live_count,
        version,
    })
}

/// Recompute the selector-weighted partition over validated assembly
/// rows with the shared core classifier: unscoped reports match
/// their whole observed population; cgroup/container selectors map
/// to the shared selector (an unmappable selector — cgroup 0, a
/// malformed container key — refuses as [`WorkloadBuildError::BadSelector`])
/// and every row decides exactly once with checked call weights.
/// Container matching spans observed lifetimes (D10): the report
/// lifetime, when present, never narrows the selection.
fn derive_partition(
    selector: &WorkloadSelector,
    rows: &[super::model::ReportRowInput],
) -> Result<kryprobe_core::workload::ScopePartition, WorkloadBuildError> {
    use kryprobe_core::workload::ScopePartition;
    match selector {
        WorkloadSelector::None => {
            let mut sum: u64 = 0;
            for row in rows {
                sum = sum
                    .checked_add(row.calls)
                    .ok_or(WorkloadBuildError::CallsOverflow)?;
            }
            ScopePartition::from_counts(sum, 0, 0).map_err(|_| WorkloadBuildError::CallsOverflow)
        }
        WorkloadSelector::CgroupId(id) => {
            let shared = kryprobe_core::workload::WorkloadSelector::cgroup(*id)
                .map_err(|_| WorkloadBuildError::BadSelector)?;
            fold_partition(&shared, rows)
        }
        WorkloadSelector::ContainerId { runtime, id, .. } => {
            let shared = kryprobe_core::workload::WorkloadSelector::container(runtime, id, None)
                .map_err(|_| WorkloadBuildError::BadSelector)?;
            fold_partition(&shared, rows)
        }
    }
}

/// Fold row call weights into the checked partition under one shared
/// selector: each row decides exactly once (no double count).
fn fold_partition(
    selector: &kryprobe_core::workload::WorkloadSelector,
    rows: &[super::model::ReportRowInput],
) -> Result<kryprobe_core::workload::ScopePartition, WorkloadBuildError> {
    use kryprobe_core::workload::{ScopeDecision, ScopePartition, decide_workload_scope};
    let (mut matched, mut nonmatched, mut unknown_match) = (0u64, 0u64, 0u64);
    for row in rows {
        let bucket =
            match decide_workload_scope(selector, &row.context, &row.identity, &row.evidence) {
                ScopeDecision::Match => &mut matched,
                ScopeDecision::NonMatch => &mut nonmatched,
                ScopeDecision::Unknown => &mut unknown_match,
            };
        *bucket = bucket
            .checked_add(row.calls)
            .ok_or(WorkloadBuildError::CallsOverflow)?;
    }
    ScopePartition::from_counts(matched, nonmatched, unknown_match)
        .map_err(|_| WorkloadBuildError::CallsOverflow)
}

/// Split one validated input row into its typed resolved/unknown form:
/// the workload rides iff the identity carries any association (keyed
/// or pendant — pendant tags are preserved, never dropped); the
/// evidence rides iff any association claim rides the row (a bare
/// unresolved default with no identity stays implicit, matching the
/// frozen raw-id fixtures).
fn split_row(row: super::model::ReportRowInput) -> ReportRow {
    let resolved = row.identity.is_resolved();
    let carries = super::model::identity_has_association(&row.identity);
    let bare_default =
        !resolved && row.evidence == AttributionEvidence::unresolved(Relationship::HookContext);
    ReportRow {
        context: row.context,
        calls: row.calls,
        native: row.native,
        tfm_flags: row.tfm_flags,
        setkey_presence: row.setkey_presence,
        aead_lengths: row.aead_lengths,
        key_length: row.key_length,
        workload: carries.then(|| row.identity.clone()),
        evidence: (!bare_default).then(|| row.evidence.clone()),
    }
}

/// Build the authoritative ledger: quiescent derives the exact unknown
/// via the frozen qualified difference; unproven exports a gap.
fn build_ledger(
    consistency: SnapshotConsistency,
    system_total: kryprobe_core::workload::CountOperand,
    per_context_saturated: bool,
    refused_inserts: u64,
    per_context_sum: u64,
) -> Result<ReportLedger, WorkloadBuildError> {
    match consistency {
        SnapshotConsistency::Quiescent => {
            let system_value = system_total.value;
            let system_saturated = system_total.saturated;
            let qualified = compute_qualified(
                SnapshotConsistency::Quiescent,
                system_total,
                kryprobe_core::workload::CountOperand {
                    value: per_context_sum,
                    saturated: per_context_saturated,
                    population: "global".to_string(),
                },
            )
            .map_err(WorkloadBuildError::LedgerRefused)?;
            if refused_inserts > qualified.difference.unknown {
                return Err(WorkloadBuildError::RefusedExceedsUnknown);
            }
            Ok(ReportLedger {
                system_total: system_value,
                per_context_sum,
                unknown: qualified.difference.unknown,
                consistency: SnapshotConsistency::Quiescent,
                gap_unreconciled: false,
                system_saturated,
                per_context_saturated,
                refused_inserts,
            })
        }
        SnapshotConsistency::Unproven => Ok(ReportLedger {
            system_total: system_total.value,
            per_context_sum,
            unknown: 0,
            consistency: SnapshotConsistency::Unproven,
            gap_unreconciled: true,
            system_saturated: system_total.saturated,
            per_context_saturated,
            refused_inserts,
        }),
    }
}

/// Lowercase-hex string of exactly `len` chars.
fn is_hex_string(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Identity wire-shape check: every present association must encode to
/// valid v2 (non-empty bounded components, full 64-hex container ids,
/// consistent cluster sources). Static diagnostics only.
fn check_identity(identity: &WorkloadIdentity) -> Result<(), WorkloadBuildError> {
    if !identity.check_consistency() {
        return Err(WorkloadBuildError::BadIdentity);
    }
    for container in [&identity.container, &identity.ancestor_container]
        .into_iter()
        .flatten()
    {
        if container.runtime.is_empty()
            || container.runtime.len() > MAX_STRING_FIELD_BYTES
            || !is_hex_string(&container.id, 64)
        {
            return Err(WorkloadBuildError::BadIdentity);
        }
        if container
            .lifetime
            .as_deref()
            .is_some_and(|lifetime| lifetime.len() > MAX_STRING_FIELD_BYTES)
        {
            return Err(WorkloadBuildError::BadIdentity);
        }
    }
    if let Some(pod) = &identity.pod {
        for field in [&pod.cluster, &pod.uid] {
            if field.is_empty() || field.len() > MAX_STRING_FIELD_BYTES {
                return Err(WorkloadBuildError::BadIdentity);
            }
        }
        for field in [&pod.name, &pod.namespace] {
            if field.len() > MAX_STRING_FIELD_BYTES {
                return Err(WorkloadBuildError::BadIdentity);
            }
        }
    }
    for field in [&identity.cluster, &identity.node].into_iter().flatten() {
        if field.len() > MAX_STRING_FIELD_BYTES {
            return Err(WorkloadBuildError::BadIdentity);
        }
    }
    Ok(())
}

/// Evidence wire-shape check: the method must be one of the six frozen
/// vocabulary strings (relationship/source/status are typed enums whose
/// every variant is v2-valid; ordering/coherence is the observation
/// rule's job).
fn check_evidence(evidence: &AttributionEvidence) -> Result<(), WorkloadBuildError> {
    if ![
        METHOD_CAPTURED_CGROUP,
        METHOD_CGROUP_INODE_BIND,
        METHOD_METADATA_FILE,
        METHOD_METADATA_LABEL,
        METHOD_RUNTIME_ADAPTER,
        METHOD_UNRESOLVED,
    ]
    .contains(&evidence.method.as_str())
    {
        return Err(WorkloadBuildError::BadEvidence);
    }
    Ok(())
}

/// KAGG family words (twinned with `kryprobe-abi` `kcrypto_agg`):
/// skcipher / AEAD — the only families the request-lifecycle
/// sensor produces records for.
const KFAM_SK: u8 = 1;
const KFAM_AEAD: u8 = 2;
/// KAGG operation words: encrypt / decrypt requests.
const KOP_ENC: u8 = 3;
const KOP_DEC: u8 = 4;

/// Whether one native `(family, op)` can appear in a
/// lifecycle-boundary row: skcipher/AEAD encrypt/decrypt requests
/// only (tier-2 U1). API-return-only operations (alloc/destroy,
/// the hash digest chain, akcipher, RNG reset) refuse under the
/// lifecycle boundary; they still assemble under `api_return`.
fn lifecycle_capable(family: u8, op: u8) -> bool {
    matches!(family, KFAM_SK | KFAM_AEAD) && matches!(op, KOP_ENC | KOP_DEC)
}

/// Selector wire-shape check: container selectors carry full identities.
fn check_selector(selector: &WorkloadSelector) -> Result<(), WorkloadBuildError> {
    if let WorkloadSelector::ContainerId {
        runtime,
        id,
        lifetime,
    } = selector
        && (runtime.is_empty()
            || runtime.len() > MAX_STRING_FIELD_BYTES
            || !is_hex_string(id, 64)
            || lifetime
                .as_deref()
                .is_some_and(|lifetime| lifetime.len() > MAX_STRING_FIELD_BYTES))
    {
        return Err(WorkloadBuildError::BadSelector);
    }
    Ok(())
}
