// SPDX-License-Identifier: GPL-3.0-or-later
//! Proven-pairing suite for the lifecycle→v4 stored leg (v0.5.0
//! Phase 1 round 3, task-C review finding I1): a decoded lifecycle
//! observation whose capture record carries the full accounting
//! 5-tuple (`pair_*` words) pairs ONLY by exact accounting-key
//! equality with a report row. Every joined row names its
//! association mechanism; observations without a complete carried
//! tuple never join (rows stay explicitly unknown, never guessed).

use kryprobe_core::enums::{BackendId, CallKind, EvidencePhase, OperationClass};
use kryprobe_core::evidence::{IntegrityRef, NativeObservation, NativeResult};
use kryprobe_core::ids::ObservationId;
use kryprobe_core::kcrypto::{SetkeyPresence, TfmFlagsState, TfmMeta};
use kryprobe_core::workload::{
    AttributionEvidence, ContextIdentity, CountOperand, ExecutionKind, ObservationBoundary,
    Relationship, ScopePartition, SnapshotConsistency, WorkloadIdentity,
};
use kryprobe_report::validate::workload_v4;
use kryprobe_report::workload::{
    AssemblyInput, CoverageLevel, LifecycleEvidenceError, LifecycleEvidenceKey,
    MetadataAvailability, NativeIdentity, ProvenAssociation, ReportCoverage, ReportRowInput,
    ReportVersion, WindowState, WorkloadWindow, assemble, attach_lifecycle_evidence,
    attach_proven_lifecycle_evidence, lifecycle_evidence_by_key, proven_lifecycle_evidence,
    report_from_bytes,
};

const SESSION: &str = "0123456789abcdef0123456789abcdef";
const SECRET: &str = "sekrit-pairing-canary-91c2";

fn scaffold_row(kh: u64, cgroup: u64, tgid: u32) -> ReportRowInput {
    ReportRowInput {
        context: ContextIdentity::new(kh, cgroup, tgid, 1000, 150, ExecutionKind::Proc),
        calls: 10,
        native: NativeIdentity::new(2, 3, 0, 0, "gcm(aes)", Some("gcm-aes-aesni")),
        identity: WorkloadIdentity::none(),
        evidence: AttributionEvidence::unresolved(Relationship::HookContext),
        tfm_flags: TfmFlagsState::unknown_default(),
        setkey_presence: SetkeyPresence::UnknownLifetime,
        aead_lengths: kryprobe_core::kcrypto::AeadRowEvidence::absent_default(),
        key_length: kryprobe_core::kcrypto::KeyLenState::unknown_default(),
    }
}

/// One decoded lifecycle observation. `pairing` is the carried
/// accounting tuple `(kh, cgroup, tgid, uid, start_ns)`; `None`
/// writes the all-null unclaimed shape.
fn lifecycle_obs(
    id: u64,
    flags: serde_json::Value,
    state: serde_json::Value,
    setkey: serde_json::Value,
    pairing: Option<LifecycleEvidenceKey>,
) -> NativeObservation {
    let (pair_kh, pair_cgroup, pair_tgid, pair_uid, pair_start_ns) = match pairing {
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
        id: ObservationId::new(id),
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
            "capture_profile": "request-lifecycle",
            "id": format!("lc:{id}"),
            "tfm_id": 7,
            "terminal": "sync",
            "status": 0,
            "duration_ns": "50",
            "evidence": true,
            "count_unit": "request_lifecycle",
            "completion_coverage": "observed",
            "family": null,
            "cryptlen": null,
            "assoclen": null,
            "authsize": null,
            "tfm_flags": flags,
            "tfm_flags_state": state,
            "setkey_presence": setkey,
            "pair_kh": pair_kh,
            "pair_cgroup": pair_cgroup,
            "pair_tgid": pair_tgid,
            "pair_uid": pair_uid,
            "pair_start_ns": pair_start_ns,
            "note": SECRET,
        }),
    }
}

fn bound_obs(id: u64, pairing: Option<LifecycleEvidenceKey>) -> NativeObservation {
    lifecycle_obs(
        id,
        serde_json::json!(0),
        serde_json::json!("known_fips_false"),
        serde_json::json!("successful"),
        pairing,
    )
}

fn input(
    rows: Vec<ReportRowInput>,
    version: ReportVersion,
    boundary: ObservationBoundary,
) -> AssemblyInput {
    let observed: u64 = rows.iter().map(|r| r.calls).sum();
    AssemblyInput {
        session_id: SESSION.to_string(),
        kernel_identity: "7.0.0-38-generic/boot-A".to_string(),
        interval_start_ns: 100,
        interval_end_ns: 200,
        consistency: SnapshotConsistency::Quiescent,
        profile: "request-lifecycle".to_string(),
        system_total: CountOperand {
            value: observed,
            saturated: false,
            population: "global".to_string(),
        },
        per_context_saturated: false,
        refused_inserts: 0,
        rows,
        partition: ScopePartition::from_counts(observed, 0, 0).expect("valid partition"),
        selector: kryprobe_report::workload::WorkloadSelector::None,
        group_by: kryprobe_report::workload::GroupBy::None,
        metadata: MetadataAvailability::Available,
        coverage: ReportCoverage {
            capture: CoverageLevel::Complete,
            attribution: CoverageLevel::Complete,
            metadata: CoverageLevel::Complete,
            correlation: CoverageLevel::Complete,
        },
        window: Some(if version == ReportVersion::V4 {
            WorkloadWindow {
                state: WindowState::Complete,
                requested_duration_ns: None,
                actual_duration_ns: Some(100),
                stop_reason: None,
            }
        } else {
            WorkloadWindow::state_only(WindowState::Complete)
        }),
        readiness: None,
        pre_live_count: None,
        version,
        boundary,
    }
}

#[test]
fn proven_pairing_round_trips_identically_to_staged_path() {
    let mut rows = vec![scaffold_row(7, 43812, 1000), scaffold_row(9, 43813, 1001)];
    // Tier-2 V1: one observation proves exactly one call, so the
    // known-attach positive path needs single-call rows — the only
    // fully-covered shape. Multi-call rows stay unknown (pinned by
    // `single_observation_never_marks_multi_call_row_known` below).
    for row in &mut rows {
        row.calls = 1;
    }
    let key0 = rows[0].context.accounting_key();
    let key1 = rows[1].context.accounting_key();
    let bound = bound_obs(1, Some(key0));
    let unbound = lifecycle_obs(
        2,
        serde_json::json!(null),
        serde_json::json!(null),
        serde_json::json!(null),
        Some(key1),
    );

    // Proven path: pairing comes from the carried capture tuple.
    let evidence = proven_lifecycle_evidence(&[bound.clone(), unbound.clone()])
        .expect("proven pairing extracts");
    assert_eq!(evidence.len(), 2);
    for key in [key0, key1] {
        let entry = &evidence[&key];
        assert_eq!(
            entry.association,
            ProvenAssociation::CaptureAccountingKey,
            "every joined row names its mechanism"
        );
        assert_eq!(entry.association.as_str(), "capture_accounting_key");
    }
    assert_eq!(
        entry_meta(&evidence[&key0]),
        TfmMeta {
            flags: TfmFlagsState::Known {
                flags: 0,
                fips_compliance: Some(false),
            },
            setkey: SetkeyPresence::Successful,
        }
    );
    let attached = attach_proven_lifecycle_evidence(&mut rows, &evidence);
    assert_eq!(attached, vec![key0, key1], "attached rows named by key");

    let report = assemble(input(
        rows.clone(),
        ReportVersion::V4,
        ObservationBoundary::Lifecycle,
    ))
    .expect("proven-pairing v4 assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let text = String::from_utf8(bytes.clone()).expect("utf8");
    assert!(!text.contains(SECRET), "canary never stored: {text}");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(value["contexts"][0]["tfm_flags"]["flags"], 0);
    assert_eq!(
        value["contexts"][0]["setkey_presence"]["state"],
        "successful"
    );
    assert_eq!(
        value["contexts"][1]["tfm_flags"]["reason"],
        "unproven_association"
    );
    assert!(
        workload_v4::validate_workload_v4(&value).is_empty(),
        "v4 wrapper accepts proven-pairing bytes"
    );
    let replay = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replay, report);
    assert_eq!(
        replay.to_json_bytes().expect("re-encodes"),
        bytes,
        "v4 re-encode is byte-identical"
    );

    // Staged path with the same caller-established keys must yield
    // byte-identical stored evidence and identical rendering.
    let mut staged_rows = vec![scaffold_row(7, 43812, 1000), scaffold_row(9, 43813, 1001)];
    for row in &mut staged_rows {
        row.calls = 1;
    }
    let staged = lifecycle_evidence_by_key(&[
        (&bound, staged_rows[0].context.accounting_key()),
        (&unbound, staged_rows[1].context.accounting_key()),
    ])
    .expect("staged evidence extracts");
    assert_eq!(attach_lifecycle_evidence(&mut staged_rows, &staged), 2);
    let staged_report = assemble(input(
        staged_rows,
        ReportVersion::V4,
        ObservationBoundary::Lifecycle,
    ))
    .expect("staged v4 assembles");
    assert_eq!(
        staged_report.to_json_bytes().expect("encodes"),
        bytes,
        "proven pairing is byte-identical to the staged path"
    );
    assert_eq!(staged_report.render_text(), report.render_text());
    let rendered = report.render_text();
    assert!(
        rendered.contains("0/fips=false"),
        "measured zero: {rendered}"
    );
    assert!(rendered.contains("successful"), "setkey: {rendered}");
    assert!(
        rendered.contains("unknown(unproven_association)"),
        "unbound named unknown: {rendered}"
    );
    assert!(
        !rendered.contains(SECRET),
        "canary never rendered: {rendered}"
    );
}

#[test]
fn single_observation_never_marks_multi_call_row_known() {
    // Tier-2 V1 mixed-transform / partial-coverage negative control:
    // the accounting key buckets calls that may span transforms and
    // setkey states, so one bound observation — however strong —
    // proves nothing about a multi-call row's full population. Both
    // rows carry bound known evidence for their own keys, with
    // different flags words (the mixed-transform shape); the
    // ten-call row and the two-call row (one sample, two calls —
    // partial coverage) must both stay explicitly unknown.
    let mut rows = vec![scaffold_row(7, 43812, 1000), scaffold_row(9, 43813, 1001)];
    rows[1].calls = 2;
    let key0 = rows[0].context.accounting_key();
    let key1 = rows[1].context.accounting_key();
    let obs0 = bound_obs(1, Some(key0));
    let obs1 = lifecycle_obs(
        2,
        serde_json::json!(5),
        serde_json::json!("known_fips_true"),
        serde_json::json!("successful"),
        Some(key1),
    );

    let evidence = proven_lifecycle_evidence(&[obs0.clone(), obs1.clone()])
        .expect("bound multi-call evidence extracts");
    assert_eq!(evidence.len(), 2);
    let attached = attach_proven_lifecycle_evidence(&mut rows, &evidence);
    assert!(
        attached.is_empty(),
        "one observation marks no multi-call row: {attached:?}"
    );
    for row in &rows {
        assert_eq!(row.tfm_flags, TfmFlagsState::unknown_default());
        assert_eq!(row.setkey_presence, SetkeyPresence::UnknownLifetime);
    }

    // The staged path agrees (proven/staged coverage cannot drift).
    let mut staged_rows = vec![scaffold_row(7, 43812, 1000), scaffold_row(9, 43813, 1001)];
    staged_rows[1].calls = 2;
    let staged = lifecycle_evidence_by_key(&[(&obs0, key0), (&obs1, key1)])
        .expect("staged evidence extracts");
    assert_eq!(attach_lifecycle_evidence(&mut staged_rows, &staged), 0);
    for row in &staged_rows {
        assert_eq!(row.tfm_flags, TfmFlagsState::unknown_default());
        assert_eq!(row.setkey_presence, SetkeyPresence::UnknownLifetime);
    }

    // Positive control in the same test, so the negative cannot pass
    // vacuously: the identical evidence attaches onto single-call
    // rows — the only fully-covered shape.
    let mut covered = vec![scaffold_row(7, 43812, 1000), scaffold_row(9, 43813, 1001)];
    for row in &mut covered {
        row.calls = 1;
    }
    let attached = attach_proven_lifecycle_evidence(&mut covered, &evidence);
    assert_eq!(attached, vec![key0, key1], "single-call rows attach");
    assert_eq!(
        covered[0].tfm_flags,
        TfmFlagsState::Known {
            flags: 0,
            fips_compliance: Some(false),
        }
    );
    assert_eq!(covered[0].setkey_presence, SetkeyPresence::Successful);
    assert_eq!(
        covered[1].tfm_flags,
        TfmFlagsState::Known {
            flags: 5,
            fips_compliance: Some(true),
        }
    );
    assert_eq!(covered[1].setkey_presence, SetkeyPresence::Successful);

    // Assembled output agrees: multi-call rows render their caller
    // defaults with no guessed evidence and no canary.
    let report = assemble(input(
        rows,
        ReportVersion::V4,
        ObservationBoundary::Lifecycle,
    ))
    .expect("uncovered v4 assembles with explicit unknowns");
    let rendered = report.render_text();
    assert!(
        rendered.contains("unknown(missing_lifetime)"),
        "multi-call rows stay named unknown: {rendered}"
    );
    assert!(
        !rendered.contains("0/fips=false")
            && !rendered.contains("5/fips=true")
            && !rendered.contains("successful"),
        "no single-sample evidence renders onto multi-call rows: {rendered}"
    );
    assert!(
        !rendered.contains(SECRET),
        "canary never rendered: {rendered}"
    );
}

fn entry_meta(entry: &kryprobe_report::workload::ProvenLifecycleEvidence) -> TfmMeta {
    entry.meta
}

#[test]
fn unprovable_observations_never_join() {
    let mut rows = vec![scaffold_row(7, 43812, 1000), scaffold_row(9, 43813, 1001)];
    let key0 = rows[0].context.accounting_key();
    // Bound evidence but NO carried tuple: unprovable, never joins.
    let unprovable = bound_obs(1, None);
    // Carried tuple naming no row: joins nothing.
    let orphan = bound_obs(2, Some((999, 1, 2, 3, 4)));
    // Non-lifecycle row carrying a tuple: skipped (never lifecycle
    // evidence, whatever it carries).
    let mut aggregate = bound_obs(3, Some(key0));
    aggregate.backend_payload["row"] = serde_json::json!("aggregate");

    let evidence = proven_lifecycle_evidence(&[unprovable, orphan, aggregate])
        .expect("unprovable observations extract to an empty proof set");
    assert!(
        evidence.contains_key(&(999, 1, 2, 3, 4)),
        "orphan kept as proof, joins no row"
    );
    let attached = attach_proven_lifecycle_evidence(&mut rows, &evidence);
    assert!(
        attached.is_empty(),
        "no row joined without a proved key match: {attached:?}"
    );
    for row in &rows {
        assert_eq!(row.tfm_flags, TfmFlagsState::unknown_default());
        assert_eq!(row.setkey_presence, SetkeyPresence::UnknownLifetime);
    }
    let report = assemble(input(
        rows,
        ReportVersion::V4,
        ObservationBoundary::Lifecycle,
    ))
    .expect("unpaired v4 assembles with explicit unknowns");
    let rendered = report.render_text();
    assert!(
        rendered.contains("unknown(missing_lifetime)"),
        "unpaired rows stay named unknown: {rendered}"
    );
    assert!(
        !rendered.contains("0/fips=false") && !rendered.contains("successful"),
        "no guessed evidence renders: {rendered}"
    );
}

#[test]
fn pairing_refusals_are_fail_closed_and_input_free() {
    let key = (7u64, 43812u64, 1000u32, 1000u32, 150u64);
    let mut partial = bound_obs(1, Some(key));
    partial.backend_payload["pair_uid"] = serde_json::Value::Null;
    let mut missing = bound_obs(2, Some(key));
    missing
        .backend_payload
        .as_object_mut()
        .expect("payload object")
        .remove("pair_start_ns");
    let mut bad_type = bound_obs(3, Some(key));
    bad_type.backend_payload["pair_kh"] = serde_json::json!(SECRET);
    let mut overflow = bound_obs(4, Some(key));
    overflow.backend_payload["pair_tgid"] = serde_json::json!(4294967296u64);

    for obs in [&partial, &missing, &bad_type, &overflow] {
        let err = proven_lifecycle_evidence(std::slice::from_ref(obs))
            .expect_err("bad pairing tuple refuses");
        assert_eq!(err, LifecycleEvidenceError::BadPairingKey);
        let rendered = format!("{err} {err:?}");
        assert!(
            !rendered.contains(SECRET),
            "refusal leaks no input bytes: {rendered}"
        );
    }

    // Two observations claiming one proved key: whole-collection
    // refusal — never a silent winner.
    let first = bound_obs(5, Some(key));
    let second = bound_obs(6, Some(key));
    let err = proven_lifecycle_evidence(&[first, second]).expect_err("duplicate claim refuses");
    assert_eq!(err, LifecycleEvidenceError::DuplicateKey);
    let rendered = format!("{err} {err:?}");
    assert!(
        !rendered.contains(SECRET),
        "refusal leaks no input bytes: {rendered}"
    );
}
