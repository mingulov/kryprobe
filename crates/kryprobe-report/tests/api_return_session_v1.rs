// SPDX-License-Identifier: GPL-3.0-or-later
//! `kryprobe.api-return-session/v1` stream tests (Task G1): schema
//! round-trip, pre-live exclusion from measurement aggregates,
//! readiness/phase coherence refusals (input-free diagnostics), and
//! frozen-routing isolation (workload dispatch never routes here).

use kryprobe_report::{ApiReturnRow, ApiReturnSession, RowPhase};

fn row(phase: RowPhase, ts_ns: u64, calls: u64) -> ApiReturnRow {
    ApiReturnRow {
        phase,
        ts_ns,
        kh: 424242,
        family: 3,
        op: 5,
        result: 0,
        context: 0,
        algorithm: "sha256".to_string(),
        driver: Some("sha256_generic".to_string()),
        cgroup_id: 1234,
        tgid: 777,
        uid: 1000,
        start_ns: 555_000,
        execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
        calls,
    }
}

fn session(rows: Vec<ApiReturnRow>, seen: u64, live_since: Option<u64>) -> ApiReturnSession {
    let failure_reason = live_since
        .is_none()
        .then(|| "canary_incomplete".to_string());
    ApiReturnSession {
        session_id: "0123456789abcdef0123456789abcdef".to_string(),
        kernel_identity: "6.12.0-test".to_string(),
        interval_start_ns: live_since.unwrap_or(2_000),
        interval_end_ns: 9_000,
        consistency: kryprobe_core::workload::SnapshotConsistency::Quiescent,
        readiness: kryprobe_report::ReadinessReceipt {
            canary_seen: seen,
            canary_expected: 32,
            counted_family: "ahash".to_string(),
            counted_op: "digest".to_string(),
            counted_algorithm: "sha256".to_string(),
            attach_coverage: kryprobe_report::AttachCoverage::Complete,
            live_since_ns: live_since,
            failure_reason,
        },
        rows,
        terminal: kryprobe_report::ApiSessionTerminal {
            state: kryprobe_report::ApiTerminalState::Complete,
            stop_reason: None,
            ended_ns: 9_000,
        },
    }
}

#[test]
fn round_trip_preserves_pre_live_rows_and_excludes_them_from_aggregates() {
    let doc = session(
        vec![
            row(RowPhase::PreLive, 500, 7),
            row(RowPhase::PreLive, 1_500, 3),
            row(RowPhase::Measured, 2_000, 32),
            row(RowPhase::Measured, 8_000, 1),
        ],
        32,
        Some(2_000),
    );
    let bytes = doc.to_json_bytes().expect("encodes");
    let back = ApiReturnSession::from_bytes(&bytes).expect("decodes");
    assert_eq!(back, doc);
    assert_eq!(back.pre_live_count(), 2);
    assert_eq!(back.measured_rows().len(), 2);
    // Pre-live calls (7 + 3) never enter the measured aggregate.
    assert_eq!(back.measured_calls(), 33);
    // Byte-stable re-encode.
    assert_eq!(back.to_json_bytes().expect("re-encodes"), bytes);
}

#[test]
fn phase_and_readiness_coherence_refuses_loudly_without_input_bytes() {
    let good = session(vec![row(RowPhase::Measured, 2_000, 1)], 32, Some(2_000));
    let bytes = good.to_json_bytes().expect("encodes");
    let mutate = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        f(&mut v);
        serde_json::to_vec(&v).expect("serializes")
    };
    let canary = "KPROBE-CANARY-KEY-00112233";
    let cases: Vec<(Vec<u8>, &str)> = vec![
        // Measured row before live_since: misclassified.
        (
            mutate(&|v| v["rows"][0]["ts_ns"] = serde_json::json!("1999")),
            "measured before live_since",
        ),
        // Pre-live row at/after live_since: misclassified.
        (
            mutate(&|v| {
                v["rows"][0]["phase"] = serde_json::json!("pre_live");
            }),
            "pre_live at live_since",
        ),
        // Measured row with no live declaration.
        (
            mutate(&|v| {
                v["readiness"]["live_since_ns"] = serde_json::Value::Null;
                v["readiness"]["failure_reason"] = serde_json::json!("timeout");
            }),
            "measured without live",
        ),
        // Live declaration with a 31/32 canary: incoherent.
        (
            mutate(&|v| v["readiness"]["canary_seen"] = serde_json::json!("31")),
            "live with 31 seen",
        ),
        // Live declaration carrying a failure reason.
        (
            mutate(&|v| v["readiness"]["failure_reason"] = serde_json::json!("late_loss")),
            "live with failure",
        ),
        // Wrong canary expectation.
        (
            mutate(&|v| v["readiness"]["canary_expected"] = serde_json::json!(31)),
            "expected 31",
        ),
        // Bogus phase word echoes nothing.
        (
            mutate(&|v| {
                v["rows"][0]["phase"] = serde_json::Value::String(canary.to_string());
            }),
            "bogus phase",
        ),
        // Unknown top-level key named by canary material.
        (mutate(&|v| v[canary] = serde_json::json!(1)), "unknown key"),
        // Zero calls is not a raw observation row.
        (
            mutate(&|v| v["rows"][0]["calls"] = serde_json::json!("0")),
            "zero calls",
        ),
    ];
    for (hostile, what) in cases {
        let err = ApiReturnSession::from_bytes(&hostile).expect_err("hostile refuses");
        let shown = err.to_string();
        assert!(
            !shown.contains(canary),
            "canary echoed in {what} diagnostic: {shown}"
        );
        assert!(
            kryprobe_report::validate::api_return_session_v1::validate_bytes(&hostile).is_err(),
            "{what} must fail validate_bytes"
        );
    }
    // The untouched document still validates clean.
    assert!(kryprobe_report::validate::api_return_session_v1::validate_bytes(&bytes).is_ok());
}

#[test]
fn api_return_session_never_routes_through_workload_dispatch() {
    let doc = session(vec![row(RowPhase::PreLive, 500, 1)], 31, None);
    let bytes = doc.to_json_bytes().expect("encodes");
    // Workload replay refuses the foreign schema (routing frozen).
    assert!(kryprobe_report::report_from_bytes(&bytes).is_err());
    // And the session validator refuses workload bytes.
    let workload = serde_json::json!({"schema": "kryprobe.workload-report.v4"});
    assert!(
        kryprobe_report::validate::api_return_session_v1::validate_bytes(
            serde_json::to_vec(&workload)
                .expect("serializes")
                .as_slice()
        )
        .is_err()
    );
}
