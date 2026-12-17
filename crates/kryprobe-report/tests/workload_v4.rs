// SPDX-License-Identifier: GPL-3.0-or-later
//! v0.5.0 workload-report-v4 evidence suite (Phase 1, round-1 merge):
//! explicit known/partial/unknown transform (P1/P4) and length (P2/P3)
//! evidence in stored bytes and human render, version coherence
//! (v2/v3 frozen shapes refuse joined evidence), validator
//! mutations, privacy canaries, and v2/v3 decode preservation.

use kryprobe_core::kcrypto::{
    AeadRowEvidence, KeyLenState, KeyLenUnknownReason, LenState, LenUnknownReason, SetkeyPresence,
    TfmFlagsState, TfmUnknownReason,
};
use kryprobe_core::workload::{
    AttributionEvidence, ContextIdentity, CountOperand, ExecutionKind, Relationship,
    ScopePartition, SnapshotConsistency, WorkloadIdentity,
};
use kryprobe_report::validate::{workload_v2, workload_v3, workload_v4};
use kryprobe_report::workload::{
    AssemblyInput, CoverageLevel, GroupBy, MetadataAvailability, NativeIdentity, ReportCoverage,
    ReportRowInput, ReportVersion, WindowState, WorkloadBuildError, WorkloadWindow, assemble,
    report_from_bytes,
};

const SESSION: &str = "0123456789abcdef0123456789abcdef";

fn known_lens(assoc: u64, crypt: u64, auth: u64) -> AeadRowEvidence {
    AeadRowEvidence {
        assoclen: LenState::Known { bytes: assoc },
        cryptlen: LenState::Known { bytes: crypt },
        authsize: LenState::Known { bytes: auth },
    }
}

fn known(word: u32, fips: Option<bool>) -> TfmFlagsState {
    TfmFlagsState::Known {
        flags: word,
        fips_compliance: fips,
    }
}

fn row(
    flags: TfmFlagsState,
    setkey: SetkeyPresence,
    aead: AeadRowEvidence,
    key_length: KeyLenState,
) -> ReportRowInput {
    ReportRowInput {
        context: ContextIdentity::new(7, 43812, 1000, 1000, 150, ExecutionKind::Proc),
        calls: 50,
        native: NativeIdentity::new(2, 3, 0, 0, "gcm(aes)", Some("gcm-aes-aesni")),
        identity: WorkloadIdentity::none(),
        evidence: AttributionEvidence::unresolved(Relationship::HookContext),
        tfm_flags: flags,
        setkey_presence: setkey,
        aead_lengths: aead,
        key_length,
    }
}

fn full_complete_window() -> WorkloadWindow {
    WorkloadWindow {
        state: WindowState::Complete,
        requested_duration_ns: None,
        actual_duration_ns: Some(100),
        stop_reason: None,
    }
}

fn full_interrupted_window() -> WorkloadWindow {
    WorkloadWindow {
        state: WindowState::Interrupted,
        requested_duration_ns: None,
        actual_duration_ns: Some(100),
        stop_reason: Some("sigint".to_string()),
    }
}

fn input(
    rows: Vec<ReportRowInput>,
    version: ReportVersion,
    window: Option<WorkloadWindow>,
) -> AssemblyInput {
    let observed: u64 = rows.iter().map(|r| r.calls).sum();
    AssemblyInput {
        session_id: SESSION.to_string(),
        kernel_identity: "7.0.0-38-generic/boot-A".to_string(),
        interval_start_ns: 100,
        interval_end_ns: 200,
        consistency: SnapshotConsistency::Quiescent,
        profile: "api-returns".to_string(),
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
        window,
        readiness: None,
        pre_live_count: None,
        version,
        boundary: kryprobe_core::workload::ObservationBoundary::ApiReturn,
    }
}

#[test]
fn v4_round_trip_preserves_evidence_and_version() {
    let report = assemble(input(
        vec![row(
            known(0x21, Some(true)),
            SetkeyPresence::Successful,
            known_lens(100, 1120, 16),
            KeyLenState::Known {
                length: 32,
                successes: 2,
                failures: 0,
            },
        )],
        ReportVersion::V4,
        Some(full_complete_window()),
    ))
    .expect("v4 assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(value["schema"], workload_v4::SCHEMA_ID);
    assert_eq!(value["contexts"][0]["tfm_flags"]["state"], "known");
    assert_eq!(value["contexts"][0]["tfm_flags"]["flags"], 0x21);
    assert_eq!(
        value["contexts"][0]["tfm_flags"]["fips_compliance"]["value"],
        true
    );
    assert_eq!(
        value["contexts"][0]["setkey_presence"]["state"],
        "successful"
    );
    assert_eq!(
        value["contexts"][0]["aead_lengths"]["cryptlen"]["state"],
        "known"
    );
    assert_eq!(
        value["contexts"][0]["aead_lengths"]["cryptlen"]["bytes"],
        "1120"
    );
    assert_eq!(
        value["contexts"][0]["aead_lengths"]["authsize"]["bytes"],
        "16"
    );
    assert_eq!(value["contexts"][0]["key_length"]["state"], "known");
    assert_eq!(value["contexts"][0]["key_length"]["length"], 32);
    assert!(
        workload_v4::validate_workload_v4(&value).is_empty(),
        "v4 wrapper accepts v4 bytes"
    );
    let replay = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replay.version, ReportVersion::V4);
    assert_eq!(replay, report, "typed report survives the round trip");
    assert_eq!(
        replay.to_json_bytes().expect("re-encodes"),
        bytes,
        "v4 re-encode is byte-identical"
    );
}

#[test]
fn v4_measured_zero_is_known_and_distinct_from_unknown() {
    let zero = assemble(input(
        vec![row(
            known(0, Some(false)),
            SetkeyPresence::Failed,
            known_lens(0, 0, 0),
            KeyLenState::Failed {
                errno: -22,
                attempts: 1,
            },
        )],
        ReportVersion::V4,
        Some(full_interrupted_window()),
    ))
    .expect("assembles");
    let bytes = zero.to_json_bytes().expect("encodes");
    let text = String::from_utf8(bytes.clone()).expect("utf8");
    assert!(
        text.contains("\"flags\":0"),
        "measured zero encodes as data: {text}"
    );
    assert!(
        text.contains("\"bytes\":\"0\""),
        "measured zero encodes as data: {text}"
    );
    let replay = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replay.rows[0].tfm_flags, known(0, Some(false)));
    assert_ne!(replay.rows[0].tfm_flags, TfmFlagsState::unknown_default());
    assert_eq!(replay.rows[0].aead_lengths, known_lens(0, 0, 0));
    assert_ne!(
        replay.rows[0].aead_lengths,
        AeadRowEvidence::absent_default()
    );
    let rendered = replay.render_text();
    assert!(
        rendered.contains("0/fips=false"),
        "render shows measured zero, not unknown: {rendered}"
    );
    assert!(
        rendered.contains("failed"),
        "setkey cell renders: {rendered}"
    );
    assert!(
        rendered.contains("assoc=0,crypt=0,auth=0"),
        "render shows measured zeros, not unknown: {rendered}"
    );
    assert!(
        rendered.contains("failed(errno=-22,attempts=1)"),
        "failed key renders: {rendered}"
    );
}

#[test]
fn v4_unknown_reasons_and_unvalidated_fips_stay_explicit() {
    let mut second = row(
        TfmFlagsState::Unknown(TfmUnknownReason::StaleAssociation),
        SetkeyPresence::PreAttach,
        AeadRowEvidence::absent_default(),
        KeyLenState::unknown_default(),
    );
    second.context = ContextIdentity::new(9, 43813, 1001, 1000, 150, ExecutionKind::Proc);
    let report = assemble(input(
        vec![
            row(
                known(32, None),
                SetkeyPresence::NoObservedSetkey,
                AeadRowEvidence::absent_default(),
                KeyLenState::unknown_default(),
            ),
            second,
        ],
        ReportVersion::V4,
        Some(full_complete_window()),
    ))
    .expect("assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let replay = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replay.rows[0].tfm_flags, known(32, None));
    assert_eq!(
        replay.rows[1].tfm_flags,
        TfmFlagsState::Unknown(TfmUnknownReason::StaleAssociation)
    );
    assert_eq!(replay.rows[1].setkey_presence, SetkeyPresence::PreAttach);
    let rendered = replay.render_text();
    assert!(
        rendered.starts_with("workload-report v4 "),
        "v4 header: {rendered}"
    );
    assert!(
        rendered.contains("TFM_FLAGS SETKEY AEAD_LENGTHS ALG_KEY_LENGTH"),
        "v4 columns: {rendered}"
    );
    assert!(
        rendered.contains("32/fips=unknown"),
        "raw word known, FIPS open: {rendered}"
    );
    assert!(
        rendered.contains("unknown(stale_association)"),
        "stale renders unknown: {rendered}"
    );
    assert!(
        rendered.contains("no_observed_setkey"),
        "setkey cell: {rendered}"
    );
    assert!(
        rendered.contains("pre_attach"),
        "pre-attach cell: {rendered}"
    );
}

#[test]
fn v4_partial_unknown_and_not_aead_stay_explicit() {
    let mut second = row(
        TfmFlagsState::unknown_default(),
        SetkeyPresence::UnknownLifetime,
        AeadRowEvidence {
            assoclen: LenState::Unknown(LenUnknownReason::NotAead),
            cryptlen: LenState::Unknown(LenUnknownReason::NotAead),
            authsize: LenState::Unknown(LenUnknownReason::NotAead),
        },
        KeyLenState::Unknown(KeyLenUnknownReason::NoSetkey),
    );
    second.context = ContextIdentity::new(9, 43813, 1001, 1000, 150, ExecutionKind::Proc);
    second.native = NativeIdentity::new(1, 3, 0, 0, "cbc(aes)", Some("cbc-aes-aesni"));
    let report = assemble(input(
        vec![
            row(
                TfmFlagsState::unknown_default(),
                SetkeyPresence::UnknownLifetime,
                AeadRowEvidence {
                    assoclen: LenState::Known { bytes: 100 },
                    cryptlen: LenState::Partial {
                        bytes: 1120,
                        unknown_events: 2,
                        reason: LenUnknownReason::ChaseUnreadable,
                    },
                    authsize: LenState::Unknown(LenUnknownReason::MixedAuthsize),
                },
                KeyLenState::Known {
                    length: 16,
                    successes: 1,
                    failures: 3,
                },
            ),
            second,
        ],
        ReportVersion::V4,
        Some(full_complete_window()),
    ))
    .expect("assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let replay = report_from_bytes(&bytes).expect("replays");
    assert_eq!(
        replay.rows[0].aead_lengths.cryptlen,
        LenState::Partial {
            bytes: 1120,
            unknown_events: 2,
            reason: LenUnknownReason::ChaseUnreadable,
        }
    );
    assert_eq!(
        replay.rows[0].aead_lengths.authsize,
        LenState::Unknown(LenUnknownReason::MixedAuthsize)
    );
    assert_eq!(
        replay.rows[1].key_length,
        KeyLenState::Unknown(KeyLenUnknownReason::NoSetkey)
    );
    let rendered = replay.render_text();
    assert!(
        rendered.starts_with("workload-report v4 "),
        "v4 header: {rendered}"
    );
    assert!(
        rendered.contains("TFM_FLAGS SETKEY AEAD_LENGTHS ALG_KEY_LENGTH"),
        "v4 columns: {rendered}"
    );
    assert!(
        rendered.contains("1120+2?(chase_unreadable)"),
        "partial renders sum plus unknown count: {rendered}"
    );
    assert!(
        rendered.contains("unknown(mixed_authsize)"),
        "mixed width renders unknown: {rendered}"
    );
    assert!(
        rendered.contains("16B(1ok,3failed)"),
        "key length renders with tallies: {rendered}"
    );
    assert!(
        rendered.contains("unknown(not_aead)"),
        "non-AEAD row renders inapplicable: {rendered}"
    );
    assert!(
        rendered.contains("unknown(no_setkey)"),
        "missing setkey renders: {rendered}"
    );
}

#[test]
fn v4_all_unknown_rows_still_encode_v4() {
    // Explicit unknowns are evidence too: version is typed state,
    // never inferred away on re-encode.
    let report = assemble(input(
        vec![row(
            TfmFlagsState::unknown_default(),
            SetkeyPresence::UnknownLifetime,
            AeadRowEvidence::absent_default(),
            KeyLenState::unknown_default(),
        )],
        ReportVersion::V4,
        Some(full_complete_window()),
    ))
    .expect("assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let replay = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replay.version, ReportVersion::V4);
    assert_eq!(replay.to_json_bytes().expect("re-encodes"), bytes);
}

#[test]
fn version_coherence_refuses_evidence_misplacement() {
    let ev = vec![row(
        known(0x20, Some(true)),
        SetkeyPresence::Successful,
        known_lens(100, 1120, 16),
        KeyLenState::Known {
            length: 32,
            successes: 2,
            failures: 0,
        },
    )];
    // Known evidence under frozen v2 refuses (never dropped).
    let err = assemble(input(ev.clone(), ReportVersion::V2, None)).expect_err("v2 refuses");
    assert_eq!(err, WorkloadBuildError::BadVersion);
    // Known evidence under v3 refuses.
    let err = assemble(input(
        ev.clone(),
        ReportVersion::V3,
        Some(full_complete_window()),
    ))
    .expect_err("v3 refuses");
    assert_eq!(err, WorkloadBuildError::BadVersion);
    // Single-family evidence under frozen shapes refuses too.
    let tfm_only = vec![row(
        known(0x20, Some(true)),
        SetkeyPresence::Successful,
        AeadRowEvidence::absent_default(),
        KeyLenState::unknown_default(),
    )];
    let err = assemble(input(tfm_only, ReportVersion::V2, None)).expect_err("v2 refuses tfm");
    assert_eq!(err, WorkloadBuildError::BadVersion);
    let len_only = vec![row(
        TfmFlagsState::unknown_default(),
        SetkeyPresence::UnknownLifetime,
        known_lens(100, 1120, 16),
        KeyLenState::Known {
            length: 32,
            successes: 2,
            failures: 0,
        },
    )];
    let err = assemble(input(
        len_only,
        ReportVersion::V3,
        Some(full_complete_window()),
    ))
    .expect_err("v3 refuses lengths");
    assert_eq!(err, WorkloadBuildError::BadVersion);
    // v4 without a window refuses.
    let err = assemble(input(ev.clone(), ReportVersion::V4, None)).expect_err("v4 needs window");
    assert_eq!(err, WorkloadBuildError::BadVersion);
    // v2 with a window refuses.
    let plain = vec![row(
        TfmFlagsState::unknown_default(),
        SetkeyPresence::UnknownLifetime,
        AeadRowEvidence::absent_default(),
        KeyLenState::unknown_default(),
    )];
    let err = assemble(input(
        plain,
        ReportVersion::V2,
        Some(full_complete_window()),
    ))
    .expect_err("v2 window refuses");
    assert_eq!(err, WorkloadBuildError::BadVersion);
}

#[test]
fn v2_and_v3_decode_unchanged_with_default_evidence() {
    // v2: frozen bytes decode to version V2 + absent-default rows,
    // re-encode byte-identical, render without evidence columns.
    let v2 = assemble(input(
        vec![row(
            TfmFlagsState::unknown_default(),
            SetkeyPresence::UnknownLifetime,
            AeadRowEvidence::absent_default(),
            KeyLenState::unknown_default(),
        )],
        ReportVersion::V2,
        None,
    ))
    .expect("v2 assembles");
    let v2_bytes = v2.to_json_bytes().expect("encodes");
    let v2_value: serde_json::Value = serde_json::from_slice(&v2_bytes).expect("json");
    assert_eq!(v2_value["schema"], workload_v2::SCHEMA_ID);
    assert!(workload_v2::validate_workload_v2(&v2_value).is_empty());
    let v2_replay = report_from_bytes(&v2_bytes).expect("v2 replays");
    assert_eq!(v2_replay.version, ReportVersion::V2);
    assert_eq!(v2_replay, v2);
    assert_eq!(v2_replay.to_json_bytes().expect("re-encodes"), v2_bytes);
    let v2_text = v2_replay.render_text();
    assert!(
        v2_text.starts_with("workload-report v2 "),
        "v2 header kept: {v2_text}"
    );
    assert!(
        !v2_text.contains("TFM_FLAGS"),
        "v2 render unchanged: {v2_text}"
    );
    assert!(
        !v2_text.contains("AEAD_LENGTHS"),
        "v2 render unchanged: {v2_text}"
    );

    // v3: same preservation with the window claim (state-only —
    // v3 refuses v4-only window details).
    let v3 = assemble(input(
        vec![row(
            TfmFlagsState::unknown_default(),
            SetkeyPresence::UnknownLifetime,
            AeadRowEvidence::absent_default(),
            KeyLenState::unknown_default(),
        )],
        ReportVersion::V3,
        Some(WorkloadWindow::state_only(WindowState::Interrupted)),
    ))
    .expect("v3 assembles");
    let v3_bytes = v3.to_json_bytes().expect("encodes");
    let v3_value: serde_json::Value = serde_json::from_slice(&v3_bytes).expect("json");
    assert_eq!(v3_value["schema"], workload_v3::SCHEMA_ID);
    let v3_replay = report_from_bytes(&v3_bytes).expect("v3 replays");
    assert_eq!(v3_replay.version, ReportVersion::V3);
    assert_eq!(v3_replay, v3);
    assert_eq!(v3_replay.to_json_bytes().expect("re-encodes"), v3_bytes);
}

#[test]
fn v4_mutations_refuse_at_decode() {
    let report = assemble(input(
        vec![row(
            known(0x20, Some(true)),
            SetkeyPresence::Successful,
            known_lens(100, 1120, 16),
            KeyLenState::Known {
                length: 32,
                successes: 2,
                failures: 0,
            },
        )],
        ReportVersion::V4,
        Some(full_complete_window()),
    ))
    .expect("assembles");
    let good: serde_json::Value =
        serde_json::from_slice(&report.to_json_bytes().expect("encodes")).expect("json");
    let refuse = |mutate: &dyn Fn(&mut serde_json::Value), what: &str| {
        let mut value = good.clone();
        mutate(&mut value);
        let bytes = serde_json::to_vec(&value).expect("serializes");
        assert!(
            report_from_bytes(&bytes).is_err(),
            "{what} must refuse decode"
        );
        assert!(
            !workload_v4::validate_workload_v4(&value).is_empty(),
            "{what} must produce validator findings"
        );
    };
    refuse(
        &|v| {
            v["contexts"][0]
                .as_object_mut()
                .expect("row")
                .remove("tfm_flags");
        },
        "missing tfm_flags",
    );
    refuse(
        &|v| {
            v["contexts"][0]["tfm_flags"]["reason"] =
                serde_json::Value::String("bogus_reason".to_string());
            v["contexts"][0]["tfm_flags"]["state"] = serde_json::json!("unknown");
        },
        "bogus unknown reason",
    );
    refuse(
        &|v| {
            v["contexts"][0]["tfm_flags"]["flags"] = serde_json::json!(-1);
        },
        "negative flags word",
    );
    refuse(
        &|v| {
            v["contexts"][0]["setkey_presence"]["extra"] = serde_json::json!(1);
        },
        "extra setkey key",
    );
    refuse(
        &|v| {
            v["contexts"][0]["tfm_flags"]["fips_compliance"]["value"] =
                serde_json::Value::String("yes".to_string());
        },
        "string fips value",
    );
    refuse(
        &|v| {
            v["contexts"][0]["setkey_presence"]["state"] =
                serde_json::Value::String("key_bytes_present".to_string());
        },
        "bogus setkey state",
    );
    refuse(
        &|v| {
            v["contexts"][0]
                .as_object_mut()
                .expect("row")
                .remove("aead_lengths");
        },
        "missing aead_lengths",
    );
    refuse(
        &|v| {
            v["contexts"][0]["key_length"]["reason"] =
                serde_json::Value::String("bogus_reason".to_string());
            v["contexts"][0]["key_length"]["state"] = serde_json::json!("unknown");
        },
        "bogus unknown reason",
    );
    refuse(
        &|v| {
            v["contexts"][0]["aead_lengths"]["cryptlen"]["bytes"] = serde_json::json!(-1);
        },
        "negative lens bytes",
    );
    refuse(
        &|v| {
            v["contexts"][0]["key_length"]["extra"] = serde_json::json!(1);
        },
        "extra key_length key",
    );
    refuse(
        &|v| {
            v["contexts"][0]["aead_lengths"]["assoclen"]["unknown_events"] =
                serde_json::Value::String("two".to_string());
            v["contexts"][0]["aead_lengths"]["assoclen"]["state"] = serde_json::json!("partial");
            v["contexts"][0]["aead_lengths"]["assoclen"]["reason"] =
                serde_json::Value::String("chase_unreadable".to_string());
        },
        "string unknown_events",
    );
    refuse(
        &|v| {
            v["contexts"][0]["key_length"]["state"] =
                serde_json::Value::String("key_bytes_present".to_string());
        },
        "bogus key_length state",
    );
    // P2C window/readiness mutations: both the validator and the
    // typed decode refuse, with input-free diagnostics.
    refuse(
        &|v| {
            v["window"]
                .as_object_mut()
                .expect("window")
                .remove("actual_duration_ns");
        },
        "missing actual_duration_ns",
    );
    refuse(
        &|v| {
            v["window"]["actual_duration_ns"] = serde_json::json!("99");
        },
        "actual duration differs from interval length",
    );
    refuse(
        &|v| {
            v["window"]["state"] = serde_json::json!("interrupted");
        },
        "interrupted window without a stop reason",
    );
    refuse(
        &|v| {
            v["window"]["stop_reason"] = serde_json::json!("sigint");
        },
        "complete window with a stop reason",
    );
    refuse(
        &|v| {
            v["window"]["requested_duration_ns"] = serde_json::json!("-1");
        },
        "malformed requested duration",
    );
    refuse(
        &|v| {
            v["pre_live_count"] = serde_json::json!("3");
        },
        "pre_live_count without readiness",
    );
    refuse(
        &|v| {
            v["window"]["requested_duration_ns"] = serde_json::json!("101");
        },
        "complete window shorter than requested",
    );
    refuse(
        &|v| {
            v["contexts"][0]["key_length"]["successes"] = serde_json::json!("0");
        },
        "known key length without a successful setkey",
    );
    refuse(
        &|v| {
            v["contexts"][0]["key_length"] =
                serde_json::json!({"state": "failed", "errno": -22, "attempts": "0"});
        },
        "failed key length without an attempt",
    );
    refuse(
        &|v| {
            v["contexts"][0]["key_length"] =
                serde_json::json!({"state": "failed", "errno": 0, "attempts": "1"});
        },
        "failed key length with a success code",
    );
    let mut failed = good.clone();
    failed["contexts"][0]["key_length"] =
        serde_json::json!({"state": "failed", "errno": -22, "attempts": "1"});
    assert_eq!(workload_v4::validate_workload_v4(&failed), Vec::new());
    refuse(
        &|v| {
            v["contexts"][0]["native"]["family"] = serde_json::json!(3);
        },
        "AEAD lengths on a hash row",
    );
    // A legacy state-only v4 window refuses (v4 is not frozen —
    // only v2/v3 bytes are).
    refuse(
        &|v| {
            v["window"] = serde_json::json!({"state": "complete"});
        },
        "legacy state-only v4 window",
    );
}

fn gated_readiness() -> kryprobe_report::ReadinessReceipt {
    kryprobe_report::ReadinessReceipt {
        canary_seen: 32,
        canary_expected: 32,
        counted_family: "ahash".to_string(),
        counted_op: "digest".to_string(),
        counted_algorithm: "sha256".to_string(),
        attach_coverage: kryprobe_report::AttachCoverage::Complete,
        live_since_ns: Some(100),
        failure_reason: None,
        foreign_error_rows: 0,
        driven_agg_calls: 32,
        driven_who_calls: 32,
        ktot_gap: Some(0),
        capture_tgid: 4242,
    }
}

/// P2C gated v4 round-trip: the full window plus the paired
/// readiness carry-over assemble, encode, validate, decode, and
/// re-encode byte-identically; the human render carries the WINDOW
/// line (and only it — no readiness/pre-live human lines).
#[test]
fn v4_gated_round_trip_preserves_window_and_readiness() {
    let mut full = input(
        vec![row(
            known(0x21, Some(true)),
            SetkeyPresence::Successful,
            known_lens(100, 1120, 16),
            KeyLenState::Known {
                length: 32,
                successes: 2,
                failures: 0,
            },
        )],
        ReportVersion::V4,
        Some(full_complete_window()),
    );
    full.readiness = Some(gated_readiness());
    full.pre_live_count = Some(2);
    let report = assemble(full).expect("gated v4 assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(value["window"]["state"], "complete");
    assert_eq!(value["window"]["actual_duration_ns"], "100");
    assert!(value["window"]["requested_duration_ns"].is_null());
    assert!(value["window"]["stop_reason"].is_null());
    assert_eq!(value["readiness"]["canary_seen"], "32");
    assert_eq!(value["pre_live_count"], "2");
    assert!(
        workload_v4::validate_workload_v4(&value).is_empty(),
        "v4 wrapper accepts gated v4 bytes"
    );
    let mut no_canary = value.clone();
    no_canary["pre_live_count"] = serde_json::json!("0");
    assert!(
        report_from_bytes(&serde_json::to_vec(&no_canary).expect("json")).is_err(),
        "a live receipt needs pre-live canary rows"
    );
    let replay = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replay, report);
    assert_eq!(
        replay.to_json_bytes().expect("re-encodes"),
        bytes,
        "v4 re-encode is byte-identical"
    );
    let text = report.render_text();
    assert!(
        text.contains("WINDOW state=complete requested_duration_ns=unknown actual_duration_ns=100 stop_reason=none"),
        "v4 WINDOW line renders:\n{text}"
    );
}

fn failed_readiness() -> kryprobe_report::ReadinessReceipt {
    kryprobe_report::ReadinessReceipt {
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
    }
}

fn r4_window() -> WorkloadWindow {
    WorkloadWindow {
        state: WindowState::Interrupted,
        requested_duration_ns: None,
        actual_duration_ns: Some(100),
        stop_reason: Some("canary_interrupted:seen=0".to_string()),
    }
}

/// P2BC fix1: readiness↔window correlation — a no-live failure
/// receipt refuses `window.state=complete` at schema validation,
/// typed decoding, and assembly alike, with the R4 pair
/// (`interrupted` + the failure stop reason) and every legitimate
/// pair green.
#[test]
fn v4_readiness_window_correlation_refuses_complete_contradictions() {
    let v4row = || {
        row(
            known(0x21, Some(true)),
            SetkeyPresence::Successful,
            known_lens(100, 1120, 16),
            KeyLenState::Known {
                length: 32,
                successes: 2,
                failures: 0,
            },
        )
    };
    // R4 control: the interrupted window plus the failure receipt
    // assembles, encodes, validates, decodes, and re-encodes
    // byte-identically.
    let mut r4 = input(vec![v4row()], ReportVersion::V4, Some(r4_window()));
    r4.readiness = Some(failed_readiness());
    r4.pre_live_count = Some(2);
    let report = assemble(r4).expect("R4 v4 assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert!(
        workload_v4::validate_workload_v4(&value).is_empty(),
        "R4 v4 validates"
    );
    let replay = report_from_bytes(&bytes).expect("R4 v4 replays");
    assert_eq!(replay, report);
    assert_eq!(
        replay.to_json_bytes().expect("re-encodes"),
        bytes,
        "R4 v4 re-encode is byte-identical"
    );

    // The mirror defect: the same stored bytes with the window
    // flipped to `complete` refuse at validation and typed
    // decode, naming the correlation rules (never input bytes).
    let mut hostile = value.clone();
    hostile["window"]["state"] = serde_json::json!("complete");
    hostile["window"]["stop_reason"] = serde_json::Value::Null;
    let hostile_bytes = serde_json::to_vec(&hostile).expect("serializes");
    let findings = workload_v4::validate_workload_v4(&hostile);
    assert!(
        !findings.is_empty(),
        "complete + failure receipt refuses at validation"
    );
    let shown = format!("{findings:?}");
    for rule in [
        "complete window without a live declaration",
        "complete window with a failure reason",
    ] {
        assert!(shown.contains(rule), "missing rule {rule}: {shown}");
    }
    assert!(
        workload_v4::validate_bytes(&hostile_bytes).is_err(),
        "complete + failure receipt refuses at validate_bytes"
    );
    assert!(
        report_from_bytes(&hostile_bytes).is_err(),
        "complete + failure receipt refuses at typed decode"
    );

    // Assembly refuses the contradictory typed input with the
    // version/window coherence error — each refusal signal
    // independently (a live declaration carrying a failure
    // reason refuses too).
    let mut bad = input(
        vec![v4row()],
        ReportVersion::V4,
        Some(full_complete_window()),
    );
    bad.readiness = Some(failed_readiness());
    bad.pre_live_count = Some(2);
    assert_eq!(
        assemble(bad).expect_err("complete + failure receipt refuses at assembly"),
        WorkloadBuildError::BadVersion
    );
    let mut both = failed_readiness();
    both.live_since_ns = Some(100);
    let mut bad_both = input(
        vec![v4row()],
        ReportVersion::V4,
        Some(full_complete_window()),
    );
    bad_both.readiness = Some(both);
    bad_both.pre_live_count = Some(2);
    assert_eq!(
        assemble(bad_both).expect_err("live + failure + complete refuses at assembly"),
        WorkloadBuildError::BadVersion
    );

    // Legitimate pairs stay green: live + interrupted (a post-live
    // cut keeps its receipt), live + complete, ungated + complete.
    let mut cut = input(
        vec![v4row()],
        ReportVersion::V4,
        Some(full_interrupted_window()),
    );
    cut.readiness = Some(gated_readiness());
    cut.pre_live_count = Some(2);
    let cut_report = assemble(cut).expect("live + interrupted assembles");
    let cut_bytes = cut_report.to_json_bytes().expect("encodes");
    let cut_value: serde_json::Value = serde_json::from_slice(&cut_bytes).expect("json");
    assert!(
        workload_v4::validate_workload_v4(&cut_value).is_empty(),
        "live + interrupted validates"
    );
    assert_eq!(
        report_from_bytes(&cut_bytes).expect("live + interrupted replays"),
        cut_report
    );
    let mut live = input(
        vec![v4row()],
        ReportVersion::V4,
        Some(full_complete_window()),
    );
    live.readiness = Some(gated_readiness());
    live.pre_live_count = Some(2);
    assert!(assemble(live).is_ok(), "live + complete assembles");
    assert!(
        assemble(input(
            vec![v4row()],
            ReportVersion::V4,
            Some(full_complete_window())
        ))
        .is_ok(),
        "ungated + complete assembles"
    );
}

/// P2C: readiness without its pre-live count (and vice versa)
/// refuses at assembly — the pair is both or neither.
#[test]
fn v4_readiness_pair_refuses_half_present() {
    let mut half = input(
        vec![row(
            TfmFlagsState::unknown_default(),
            SetkeyPresence::UnknownLifetime,
            AeadRowEvidence::absent_default(),
            KeyLenState::unknown_default(),
        )],
        ReportVersion::V4,
        Some(full_complete_window()),
    );
    half.readiness = Some(gated_readiness());
    assert_eq!(
        assemble(half).expect_err("readiness without count refuses"),
        WorkloadBuildError::BadVersion
    );
}

#[test]
fn v4_surfaces_carry_no_canary_material() {
    // Privacy canaries (brief): key/IV/plaintext/AAD/tag/digest/
    // signature/RNG markers must appear in NO touched surface —
    // encoded bytes, human render, or refusal diagnostics.
    let canaries = [
        "KPROBE-CANARY-KEY-00112233",
        "KPROBE-CANARY-IV-44556677",
        "KPROBE-CANARY-PLAINTEXT-8899AABB",
        "KPROBE-CANARY-AAD-CCDD",
        "KPROBE-CANARY-TAG-EEFF0011",
        "KPROBE-CANARY-DIGEST-22334455",
        "KPROBE-CANARY-SIGNATURE-66778899",
        "KPROBE-CANARY-RNG-AABBCCDD",
    ];
    let report = assemble(input(
        vec![row(
            known(0x20, Some(true)),
            SetkeyPresence::Successful,
            known_lens(100, 1120, 16),
            KeyLenState::Known {
                length: 32,
                successes: 2,
                failures: 0,
            },
        )],
        ReportVersion::V4,
        Some(full_complete_window()),
    ))
    .expect("assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let text = String::from_utf8(bytes.clone()).expect("utf8");
    let rendered = report.render_text();
    for canary in canaries {
        assert!(!text.contains(canary), "canary in stored bytes: {canary}");
        assert!(!rendered.contains(canary), "canary in render: {canary}");
    }
    // Hostile evidence objects smuggling a canary: decode refuses
    // and the diagnostic never echoes it — one leg per family.
    for (key, what) in [("tfm_flags", "tfm"), ("key_length", "keylen")] {
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        value["contexts"][0][key]["reason"] = serde_json::Value::String(canaries[0].to_string());
        value["contexts"][0][key]["state"] = serde_json::json!("unknown");
        // (known-word keys remain -> closed-shape refusal)
        let hostile = serde_json::to_vec(&value).expect("serializes");
        let err = report_from_bytes(&hostile).expect_err("hostile evidence refuses");
        let shown = format!("{err}");
        for canary in canaries {
            assert!(
                !shown.contains(canary),
                "canary in {what} diagnostic: {canary}"
            );
        }
    }
}

#[test]
fn v4_canary_scan_trips_on_marked_stored_bytes() {
    // G4c non-vacuous leg: the scan above asserts clean bytes are
    // clean (necessary, not sufficient — a scan that can never
    // fire proves nothing). Mark the stored v4 bytes with canary
    // material in a data field that replays as data (the verbatim
    // algorithm name), then require the same scan to TRIP on the
    // stored bytes and on the replay render.
    let marker = "KPROBE-CANARY-PLAINTEXT-8899AABB";
    let report = assemble(input(
        vec![row(
            known(0x20, Some(true)),
            SetkeyPresence::Successful,
            known_lens(100, 1120, 16),
            KeyLenState::Known {
                length: 32,
                successes: 2,
                failures: 0,
            },
        )],
        ReportVersion::V4,
        Some(full_complete_window()),
    ))
    .expect("assembles");
    let clean = report.to_json_bytes().expect("encodes");
    let clean_text = String::from_utf8(clean.clone()).expect("utf8");
    assert!(
        !clean_text.contains(marker),
        "positive control failed: clean bytes already carry the marker"
    );
    assert!(
        !report.render_text().contains(marker),
        "positive control failed: clean render already carries the marker"
    );
    // Mark in the stored-bytes surface (dictionary or inline
    // native — whichever the encoder chose), never via assemble.
    let mut value: serde_json::Value = serde_json::from_slice(&clean).expect("json");
    fn mark_algorithm(value: &mut serde_json::Value, marker: &str) -> bool {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(serde_json::Value::String(name)) = map.get_mut("algorithm") {
                    *name = marker.to_string();
                    return true;
                }
                map.values_mut().any(|v| mark_algorithm(v, marker))
            }
            serde_json::Value::Array(items) => items.iter_mut().any(|v| mark_algorithm(v, marker)),
            _ => false,
        }
    }
    assert!(
        mark_algorithm(&mut value, marker),
        "no algorithm field to mark"
    );
    let marked = serde_json::to_vec(&value).expect("serializes");
    let marked_text = String::from_utf8(marked.clone()).expect("utf8");
    assert!(
        marked_text.contains(marker),
        "canary scan did not trip on marked stored bytes"
    );
    // Replay accepts the marked name as data (shape-valid) and the
    // replay render trips the same scan — the leg is not vacuous.
    let replayed = report_from_bytes(&marked).expect("marked bytes replay as data");
    assert!(
        replayed.render_text().contains(marker),
        "canary scan did not trip on replay render"
    );
}

#[test]
fn final_route_workload_roundtrips_without_impersonating_v4() {
    let mut receipt = gated_readiness();
    receipt.counted_op = "final".to_owned();
    let mut full = input(Vec::new(), ReportVersion::V5, Some(full_complete_window()));
    full.readiness = Some(receipt);
    full.pre_live_count = Some(1);
    let report = assemble(full).unwrap();
    let bytes = report.to_json_bytes().unwrap();
    let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["schema"], workload_v4::FINAL_SCHEMA_ID);
    assert_eq!(wire["readiness"]["counted_op"], "final");
    assert_eq!(
        report_from_bytes(&bytes).unwrap().to_json_bytes().unwrap(),
        bytes
    );
    for (key, replacement) in [("schema", workload_v4::SCHEMA_ID), ("counted_op", "digest")] {
        let mut bad = wire.clone();
        if key == "schema" {
            bad["schema"] = serde_json::json!(replacement);
        } else {
            bad["readiness"]["counted_op"] = serde_json::json!(replacement);
        }
        assert!(report_from_bytes(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    let mut lifecycle = wire.clone();
    lifecycle["profile"] = serde_json::json!("request-lifecycle");
    lifecycle["boundary"] = serde_json::json!("lifecycle");
    assert!(report_from_bytes(&serde_json::to_vec(&lifecycle).unwrap()).is_err());
    let mut absent = wire;
    absent.as_object_mut().unwrap().remove("readiness");
    absent.as_object_mut().unwrap().remove("pre_live_count");
    assert!(report_from_bytes(&serde_json::to_vec(&absent).unwrap()).is_err());
}
