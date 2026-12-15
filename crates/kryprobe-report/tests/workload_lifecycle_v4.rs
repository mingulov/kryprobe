// SPDX-License-Identifier: GPL-3.0-or-later
//! Lifecycle-backed workload-report-v4 suite (v0.5.0 Phase 1 round 2,
//! tier-2 finding T2): the submit-pinned `TfmMeta` carried by a decoded
//! lifecycle observation reaches versioned v4 output — stored bytes,
//! replay, and human render — with the lifecycle boundary declared in
//! the v4 schema/validator/codec. Measured zero stays known, a
//! successful setkey stays successful, and an unbound row renders
//! unknown with a named reason (never fabricated). Aggregate rows
//! without a proven transform association stay explicitly unknown.

use kryprobe_core::enums::{BackendId, CallKind, EvidencePhase, OperationClass};
use kryprobe_core::evidence::{IntegrityRef, NativeObservation, NativeResult};
use kryprobe_core::ids::ObservationId;
use kryprobe_core::kcrypto::{SetkeyPresence, TfmFlagsState, TfmMeta, TfmUnknownReason};
use kryprobe_core::workload::{
    AttributionEvidence, ContextIdentity, CountOperand, ExecutionKind, ObservationBoundary,
    Relationship, ScopePartition, SnapshotConsistency, WorkloadIdentity,
};
use kryprobe_report::validate::workload_v4;
use kryprobe_report::workload::{
    AssemblyInput, CoverageLevel, GroupBy, LifecycleEvidenceError, MetadataAvailability,
    NativeIdentity, ReportCoverage, ReportRowInput, ReportVersion, WindowState, WorkloadBuildError,
    WorkloadWindow, assemble, attach_lifecycle_evidence, lifecycle_evidence_by_key,
    lifecycle_tfm_meta, report_from_bytes,
};

const SESSION: &str = "0123456789abcdef0123456789abcdef";
const SECRET: &str = "sekrit-lifecycle-canary-7f3a";

/// One decoded lifecycle observation with the backend payload shape
/// (`observation_for_lifecycle`): tfm evidence rides submit-pinned.
fn lifecycle_obs(
    id: u64,
    flags: serde_json::Value,
    state: serde_json::Value,
    setkey: serde_json::Value,
) -> NativeObservation {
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
            // Canary smuggled beside the evidence: the v4 path must
            // never carry it into stored bytes or renders.
            "note": SECRET,
        }),
    }
}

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
        group_by: GroupBy::None,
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
fn capture_to_replay_lifecycle_evidence_round_trips() {
    // Bound generation: measured-zero flags word (known, FIPS bit
    // validated false) + successful setkey, submit-pinned.
    let bound = lifecycle_obs(
        1,
        serde_json::json!(0),
        serde_json::json!("known_fips_false"),
        serde_json::json!("successful"),
    );
    // Unbound control: no generation bound the submit (all null) —
    // unknown with a named reason, never a fabricated word.
    let unbound = lifecycle_obs(
        2,
        serde_json::json!(null),
        serde_json::json!(null),
        serde_json::json!(null),
    );
    let mut rows = vec![scaffold_row(7, 43812, 1000), scaffold_row(9, 43813, 1001)];
    // Tier-2 V1: one observation proves exactly one call, so the
    // known-attach positive path needs single-call rows — the only
    // fully-covered shape. Multi-call rows stay unknown (the
    // pairing suite pins the negative control).
    for row in &mut rows {
        row.calls = 1;
    }
    let evidence = lifecycle_evidence_by_key(&[
        (&bound, rows[0].context.accounting_key()),
        (&unbound, rows[1].context.accounting_key()),
    ])
    .expect("lifecycle evidence extracts");
    assert_eq!(attach_lifecycle_evidence(&mut rows, &evidence), 2);

    let report = assemble(input(
        rows,
        ReportVersion::V4,
        ObservationBoundary::Lifecycle,
    ))
    .expect("lifecycle-backed v4 assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let text = String::from_utf8(bytes.clone()).expect("utf8");
    assert!(!text.contains(SECRET), "canary never stored: {text}");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(value["schema"], workload_v4::SCHEMA_ID);
    assert_eq!(value["boundary"], "lifecycle", "boundary declared");
    assert_eq!(value["contexts"][0]["tfm_flags"]["state"], "known");
    assert_eq!(
        value["contexts"][0]["tfm_flags"]["flags"], 0,
        "measured zero stored as data"
    );
    assert_eq!(
        value["contexts"][0]["setkey_presence"]["state"],
        "successful"
    );
    assert_eq!(value["contexts"][1]["tfm_flags"]["state"], "unknown");
    assert_eq!(
        value["contexts"][1]["tfm_flags"]["reason"], "unproven_association",
        "unbound rows name their reason"
    );
    assert!(
        workload_v4::validate_workload_v4(&value).is_empty(),
        "v4 wrapper accepts lifecycle-sourced bytes"
    );

    let replay = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replay, report, "typed report survives the round trip");
    assert_eq!(replay.boundary, ObservationBoundary::Lifecycle);
    assert_eq!(
        replay.rows[0].tfm_flags,
        TfmFlagsState::Known {
            flags: 0,
            fips_compliance: Some(false),
        }
    );
    assert_eq!(replay.rows[0].setkey_presence, SetkeyPresence::Successful);
    assert_eq!(
        replay.rows[1].tfm_flags,
        TfmFlagsState::Unknown(TfmUnknownReason::UnprovenAssociation)
    );
    assert_eq!(
        replay.to_json_bytes().expect("re-encodes"),
        bytes,
        "v4 re-encode is byte-identical"
    );

    let rendered = replay.render_text();
    assert!(
        !rendered.contains(SECRET),
        "canary never rendered: {rendered}"
    );
    assert!(
        rendered.contains("0/fips=false"),
        "measured zero renders known: {rendered}"
    );
    assert!(
        rendered.contains("successful"),
        "successful setkey renders: {rendered}"
    );
    assert!(
        rendered.contains("unknown(unproven_association)"),
        "unbound renders named unknown: {rendered}"
    );
    assert!(
        rendered.contains("boundary=lifecycle"),
        "render declares the boundary: {rendered}"
    );
}

#[test]
fn extraction_refusals_are_fail_closed_and_input_free() {
    // Incoherent payloads refuse typed; diagnostics name the rule,
    // never the offered bytes (SECRET rides the refused words).
    let cases: Vec<serde_json::Value> = vec![
        // Known state without its measured word.
        serde_json::json!({"tfm_flags": null, "tfm_flags_state": "known", "setkey_presence": "successful"}),
        // Unknown reason carrying a guessed word.
        serde_json::json!({"tfm_flags": 0, "tfm_flags_state": "stale_association", "setkey_presence": null}),
        // Setkey word with no flags state at all.
        serde_json::json!({"tfm_flags": null, "tfm_flags_state": null, "setkey_presence": "successful"}),
        // Bad words / types (canary smuggled as the offered value).
        serde_json::json!({"tfm_flags": 0, "tfm_flags_state": SECRET, "setkey_presence": null}),
        serde_json::json!({"tfm_flags": SECRET, "tfm_flags_state": "known", "setkey_presence": null}),
        serde_json::json!({"tfm_flags": 0, "tfm_flags_state": "known", "setkey_presence": SECRET}),
        // Word beyond u32.
        serde_json::json!({"tfm_flags": 4294967296u64, "tfm_flags_state": "known", "setkey_presence": null}),
    ];
    for payload in &cases {
        let err = lifecycle_tfm_meta(payload).expect_err("incoherent payload refuses");
        let rendered = format!("{err} {err:?}");
        assert!(
            !rendered.contains(SECRET),
            "refusal leaks no input bytes: {payload} -> {rendered}"
        );
        assert!(
            matches!(
                err,
                LifecycleEvidenceError::Incoherent
                    | LifecycleEvidenceError::BadFlagsWord
                    | LifecycleEvidenceError::BadStateWord
                    | LifecycleEvidenceError::BadSetkeyWord
            ),
            "typed refusal: {err:?}"
        );
    }
    // The honest shapes extract exactly.
    let bound = lifecycle_tfm_meta(&serde_json::json!({
        "tfm_flags": 0, "tfm_flags_state": "known_fips_false", "setkey_presence": "successful",
    }))
    .expect("bound extracts");
    assert_eq!(
        bound,
        TfmMeta {
            flags: TfmFlagsState::Known {
                flags: 0,
                fips_compliance: Some(false),
            },
            setkey: SetkeyPresence::Successful,
        }
    );
    let unknown = lifecycle_tfm_meta(&serde_json::json!({
        "tfm_flags": null, "tfm_flags_state": "pre_attach_allocation", "setkey_presence": "pre_attach",
    }))
    .expect("explicit unknown extracts");
    assert_eq!(
        unknown.flags,
        TfmFlagsState::Unknown(TfmUnknownReason::PreAttachAllocation)
    );
    assert_eq!(unknown.setkey, SetkeyPresence::PreAttach);
    // Absent keys read as the unbound (null) shape.
    let unbound = lifecycle_tfm_meta(&serde_json::json!({})).expect("absent reads unbound");
    assert_eq!(
        unbound.flags,
        TfmFlagsState::Unknown(TfmUnknownReason::UnprovenAssociation)
    );
    assert_eq!(unbound.setkey, SetkeyPresence::UnknownLifetime);
}

#[test]
fn lifecycle_boundary_refuses_under_frozen_versions() {
    for version in [ReportVersion::V2, ReportVersion::V3] {
        let err = assemble(input(
            vec![scaffold_row(7, 43812, 1000)],
            version,
            ObservationBoundary::Lifecycle,
        ))
        .expect_err("lifecycle boundary under a frozen version refuses");
        assert_eq!(err, WorkloadBuildError::BadVersion, "{version:?}");
    }
    // The v4 validator rejects any boundary outside its declared set.
    let report = assemble(input(
        vec![scaffold_row(7, 43812, 1000)],
        ReportVersion::V4,
        ObservationBoundary::Lifecycle,
    ))
    .expect("v4 lifecycle assembles");
    let mut value = report.to_json_value();
    value["boundary"] = serde_json::json!("banana");
    // M1 (round-3): exactly one finding — the string-only check must
    // not fall through to the v3 subset and double-report.
    assert_eq!(
        workload_v4::validate_workload_v4(&value).len(),
        1,
        "undeclared boundary refuses with a single finding"
    );
    let mut missing = report.to_json_value();
    missing
        .as_object_mut()
        .expect("report object")
        .remove("boundary");
    assert_eq!(
        workload_v4::validate_workload_v4(&missing).len(),
        1,
        "missing boundary refuses with a single (subset) finding"
    );
    let rendered = format!("{:?}", workload_v4::validate_workload_v4(&value));
    assert!(!rendered.contains("banana"), "findings name no input bytes");
}

#[test]
fn v3_bytes_with_lifecycle_boundary_refuse_on_replay() {
    // Frozen v3 bytes decode under v3 rules only: a lifecycle
    // boundary word under the v3 const is not a v3 report.
    let report = assemble(input(
        vec![scaffold_row(7, 43812, 1000)],
        ReportVersion::V3,
        ObservationBoundary::ApiReturn,
    ))
    .expect("v3 assembles");
    let mut value = report.to_json_value();
    value["boundary"] = serde_json::json!("lifecycle");
    let bytes = serde_json::to_vec(&value).expect("serializes");
    assert!(
        report_from_bytes(&bytes).is_err(),
        "lifecycle boundary under v3 const refuses"
    );
}

#[test]
fn aggregate_rows_without_lifecycle_evidence_stay_explicitly_unknown() {
    // No attach: the aggregate row keeps its absent-default unknown
    // (named missing-lifetime reason) — distinguishable from the
    // lifecycle unbound reason and from measured zero.
    // Tier-2 U1: the api-return boundary pairs with the
    // api-returns profile (the helper's request-lifecycle default
    // would now refuse as incoherent).
    let mut aggregate_input = input(
        vec![scaffold_row(7, 43812, 1000)],
        ReportVersion::V4,
        ObservationBoundary::ApiReturn,
    );
    aggregate_input.profile = "api-returns".to_string();
    let report = assemble(aggregate_input).expect("v4 aggregate assembles");
    let rendered = report.render_text();
    assert!(
        rendered.contains("unknown(missing_lifetime)"),
        "aggregate unknown stays named: {rendered}"
    );
    assert!(
        !rendered.contains("boundary=lifecycle"),
        "api-return render unchanged: {rendered}"
    );
}

/// RNG reset row (KAGG family 6 / op 11 — an API-return-only
/// operation the request-lifecycle sensor never produces).
fn rng_reset_row() -> ReportRowInput {
    let mut row = scaffold_row(7, 43812, 1000);
    row.calls = 50;
    row.native = NativeIdentity::new(6, 11, 0, 0, "rng-reseed", None);
    row
}

#[test]
fn rng_reset_replays_under_api_return() {
    // Tier-2 U1 named coverage: RNG reset is honest api-return
    // evidence and replays clean under its own boundary/profile.
    let mut api_input = input(
        vec![rng_reset_row()],
        ReportVersion::V4,
        ObservationBoundary::ApiReturn,
    );
    api_input.profile = "api-returns".to_string();
    let report = assemble(api_input).expect("RNG reset assembles under api_return");
    let bytes = report.to_json_bytes().expect("encodes");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(value["profile"], "api-returns");
    assert_eq!(value["boundary"], "api_return");
    assert!(
        workload_v4::validate_workload_v4(&value).is_empty(),
        "RNG reset validates under api_return"
    );
    let replay = report_from_bytes(&bytes).expect("RNG reset replays under api_return");
    assert_eq!(replay.rows[0].native.family, 6);
    assert_eq!(replay.rows[0].native.op, 11);
    assert_eq!(replay.rows[0].calls, 50);
}

#[test]
fn rng_reset_relabeled_as_lifecycle_refuses_everywhere() {
    // The tier-2 U1 reproduction: relabeling the boundary (the
    // profile kept, or the profile changed to match) must refuse
    // at validation/replay — the encoder emits dictionary refs,
    // so this also pins dictionary-resolved operation checks.
    let mut api_input = input(
        vec![rng_reset_row()],
        ReportVersion::V4,
        ObservationBoundary::ApiReturn,
    );
    api_input.profile = "api-returns".to_string();
    let report = assemble(api_input).expect("api-return original assembles");
    let value = report.to_json_value();

    let mut relabeled = value.clone();
    relabeled["boundary"] = serde_json::json!("lifecycle");
    let findings = workload_v4::validate_workload_v4(&relabeled);
    assert!(!findings.is_empty(), "api-returns + lifecycle refuses");
    assert!(
        findings
            .iter()
            .any(|f| format!("{f:?}").contains("profile")),
        "profile incoherence named: {findings:?}"
    );
    let bytes = serde_json::to_vec(&relabeled).expect("serializes");
    assert!(
        report_from_bytes(&bytes).is_err(),
        "relabeled boundary refuses on replay"
    );

    // Coherent pair (request-lifecycle + lifecycle) still refuses:
    // RNG reset is not a lifecycle-sensor operation.
    let mut coherent_relabel = relabeled.clone();
    coherent_relabel["profile"] = serde_json::json!("request-lifecycle");
    let findings = workload_v4::validate_workload_v4(&coherent_relabel);
    assert!(
        findings
            .iter()
            .any(|f| format!("{f:?}").contains("contexts[0].native")),
        "dictionary-resolved RNG op refused under lifecycle: {findings:?}"
    );
    let bytes = serde_json::to_vec(&coherent_relabel).expect("serializes");
    assert!(
        report_from_bytes(&bytes).is_err(),
        "coherent relabel still refuses on replay (operation)"
    );

    // Inline-native spelling of the same row refuses identically.
    let mut inline_relabel = coherent_relabel.clone();
    let dict_entry = inline_relabel["dictionary"][0].clone();
    let row_obj = inline_relabel["contexts"][0]
        .as_object_mut()
        .expect("row object");
    let native_ref = row_obj
        .remove("native_ref")
        .expect("encoder emits native_ref");
    assert_eq!(native_ref, dict_entry["dict_id"]);
    let mut native = serde_json::Map::new();
    for key in ["family", "op", "result", "context", "algorithm", "driver"] {
        if let Some(field) = dict_entry.get(key) {
            native.insert(key.to_string(), field.clone());
        }
    }
    row_obj.insert("native".to_string(), serde_json::Value::Object(native));
    assert!(
        !workload_v4::validate_workload_v4(&inline_relabel).is_empty(),
        "inline RNG native refused under lifecycle"
    );
}

#[test]
fn profile_boundary_coherence_refuses_at_assembly() {
    // Tier-2 U1: mismatched pairs and lifecycle rows carrying
    // API-return-only operations refuse typed at assembly.
    let cases: Vec<(String, ObservationBoundary, Vec<ReportRowInput>)> = vec![
        // api-returns profile under the lifecycle boundary.
        (
            "api-returns".to_string(),
            ObservationBoundary::Lifecycle,
            vec![scaffold_row(7, 43812, 1000)],
        ),
        // request-lifecycle profile under the api-return boundary.
        (
            "request-lifecycle".to_string(),
            ObservationBoundary::ApiReturn,
            vec![scaffold_row(7, 43812, 1000)],
        ),
        // Coherent lifecycle pair carrying an RNG reset row.
        (
            "request-lifecycle".to_string(),
            ObservationBoundary::Lifecycle,
            vec![rng_reset_row()],
        ),
        // Unknown profiles pair with neither boundary.
        (
            "custom-profile".to_string(),
            ObservationBoundary::ApiReturn,
            vec![scaffold_row(7, 43812, 1000)],
        ),
        (
            "custom-profile".to_string(),
            ObservationBoundary::Lifecycle,
            vec![scaffold_row(7, 43812, 1000)],
        ),
    ];
    for (profile, boundary, rows) in cases {
        let mut incoherent = input(rows, ReportVersion::V4, boundary);
        incoherent.profile = profile;
        let err = assemble(incoherent).expect_err("incoherent v4 assembly refuses");
        assert_eq!(
            err,
            WorkloadBuildError::BadVersion,
            "profile/boundary coherence refuses as BadVersion"
        );
    }
}

#[test]
fn producer_skip_duplicate_and_partial_attach_branches() {
    // M2 (round-3): the three fail-closed producer branches —
    // non-lifecycle skip, duplicate whole-collection refusal, and
    // partial-map attach leaving unmapped rows untouched.
    let mut aggregate = lifecycle_obs(
        1,
        serde_json::json!(0),
        serde_json::json!("known_fips_false"),
        serde_json::json!("successful"),
    );
    aggregate.backend_payload["row"] = serde_json::json!("aggregate");
    let lifecycle = lifecycle_obs(
        2,
        serde_json::json!(0),
        serde_json::json!("known_fips_false"),
        serde_json::json!("successful"),
    );
    let mut rows = vec![scaffold_row(7, 43812, 1000), scaffold_row(9, 43813, 1001)];
    // Tier-2 V1: the attached row is single-call (fully covered);
    // the unmapped row stays ten-call, proving unmapped multi-call
    // rows are untouched too.
    rows[0].calls = 1;
    let key0 = rows[0].context.accounting_key();
    let evidence = lifecycle_evidence_by_key(&[(&aggregate, key0), (&lifecycle, key0)])
        .expect("non-lifecycle observation skips");
    assert_eq!(evidence.len(), 1, "only the lifecycle observation pairs");
    let err = lifecycle_evidence_by_key(&[(&lifecycle, key0), (&lifecycle, key0)])
        .expect_err("duplicate key refuses the whole collection");
    assert_eq!(err, LifecycleEvidenceError::DuplicateKey);
    assert_eq!(attach_lifecycle_evidence(&mut rows, &evidence), 1);
    assert_eq!(
        rows[0].tfm_flags,
        TfmFlagsState::Known {
            flags: 0,
            fips_compliance: Some(false),
        }
    );
    assert_eq!(rows[0].setkey_presence, SetkeyPresence::Successful);
    assert_eq!(rows[1].tfm_flags, TfmFlagsState::unknown_default());
    assert_eq!(rows[1].setkey_presence, SetkeyPresence::UnknownLifetime);
}
