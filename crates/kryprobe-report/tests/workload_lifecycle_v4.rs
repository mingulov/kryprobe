// SPDX-License-Identifier: GPL-3.0-or-later
//! Lifecycle-backed workload-report-v4 suite (v0.5.0 Phase 1 round 2,
//! tier-2 finding T2): the submit-pinned `TfmMeta` carried by a decoded
//! lifecycle observation reaches versioned v4 output — stored bytes,
//! replay, and human render — with the lifecycle boundary declared in
//! the v4 schema/validator/codec. Measured zero stays known, a
//! successful setkey stays successful, and an unbound row renders
//! unknown with a named reason (never fabricated). Aggregate rows
//! without a proven transform association stay explicitly unknown.

use kryprobe_core::kcrypto::{SetkeyPresence, TfmFlagsState};
use kryprobe_core::workload::{
    AttributionEvidence, ContextIdentity, CountOperand, ExecutionKind, ObservationBoundary,
    Relationship, ScopePartition, SnapshotConsistency, WorkloadIdentity,
};
use kryprobe_report::validate::workload_v4;
use kryprobe_report::workload::{
    AssemblyInput, CoverageLevel, GroupBy, MetadataAvailability, NativeIdentity, ReportCoverage,
    ReportRowInput, ReportVersion, WindowState, WorkloadBuildError, WorkloadWindow, assemble,
    report_from_bytes,
};

const SESSION: &str = "0123456789abcdef0123456789abcdef";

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
