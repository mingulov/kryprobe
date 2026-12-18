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
    // The terminal follows the receipt (P2BC fix1): a live
    // declaration completes, while refusal evidence fails with the
    // readiness reason (mirroring the producer's refused mapping) —
    // never a no-live `Complete`.
    let (terminal_state, terminal_stop) = match &failure_reason {
        None => (kryprobe_report::ApiTerminalState::Complete, None),
        Some(reason) => (
            kryprobe_report::ApiTerminalState::Failed,
            Some(reason.clone()),
        ),
    };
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
            foreign_error_rows: 0,
            driven_agg_calls: seen,
            driven_who_calls: seen,
            ktot_gap: Some(0),
            capture_tgid: 777,
        },
        rows,
        terminal: kryprobe_report::ApiSessionTerminal {
            state: terminal_state,
            stop_reason: terminal_stop,
            ended_ns: 9_000,
        },
    }
}

/// One measured call after the 32 canary calls.
fn live_session() -> ApiReturnSession {
    session(
        vec![
            row(RowPhase::Measured, 2_000, 1),
            row(RowPhase::PreLive, 500, 32),
        ],
        32,
        Some(2_000),
    )
}

#[test]
fn round_trip_preserves_pre_live_rows_and_excludes_them_from_aggregates() {
    let doc = session(
        vec![
            row(RowPhase::PreLive, 500, 32),
            ApiReturnRow {
                tgid: 778,
                ..row(RowPhase::PreLive, 1_500, 3)
            },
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
    // Pre-live calls (32 + 3) never enter the measured aggregate.
    assert_eq!(back.measured_calls(), 33);
    // Byte-stable re-encode.
    assert_eq!(back.to_json_bytes().expect("re-encodes"), bytes);
}

#[test]
fn phase_and_readiness_coherence_refuses_loudly_without_input_bytes() {
    let good = live_session();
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

fn mutated(base: &ApiReturnSession, f: &dyn Fn(&mut serde_json::Value)) -> Vec<u8> {
    let bytes = base.to_json_bytes().expect("base encodes");
    let mut v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    f(&mut v);
    serde_json::to_vec(&v).expect("serializes")
}

/// Validator and typed model must agree on every input: both accept
/// or both refuse (tier-2 round-4 I-3 conformance pin).
fn assert_agreement(bytes: &[u8], expect_ok: bool, what: &str) {
    let validated = kryprobe_report::validate::api_return_session_v1::validate_bytes(bytes);
    let decoded = ApiReturnSession::from_bytes(bytes);
    assert_eq!(
        validated.is_ok(),
        expect_ok,
        "{what}: validate_bytes outcome mismatch"
    );
    assert_eq!(
        decoded.is_ok(),
        expect_ok,
        "{what}: from_bytes outcome mismatch"
    );
    assert_eq!(
        validated.is_ok(),
        decoded.is_ok(),
        "{what}: validator and typed model disagree"
    );
}

#[test]
fn codex_null_interval_refuses_in_validator_and_typed_decode() {
    let live = live_session();
    let bytes = mutated(&live, &|v| v["interval"] = serde_json::Value::Null);
    assert_agreement(&bytes, false, "interval=null");
}

#[test]
fn codex_partial_coverage_live_receipt_refuses_in_validator_and_typed_decode() {
    let live = live_session();
    // Partial coverage with a live declaration: hooks are missing,
    // so the receipt cannot claim live. Refuses on both entry
    // points, including the typed encoder.
    let bytes = mutated(&live, &|v| {
        v["readiness"]["attach_coverage"] = serde_json::json!("partial");
    });
    assert_agreement(&bytes, false, "partial coverage + live");
    let mut doc = live.clone();
    doc.readiness.attach_coverage = kryprobe_report::AttachCoverage::Partial;
    assert!(doc.to_json_bytes().is_err(), "partial+live must not encode");
    // Unavailable coverage is held to the same rule.
    let bytes = mutated(&live, &|v| {
        v["readiness"]["attach_coverage"] = serde_json::json!("unavailable");
    });
    assert_agreement(&bytes, false, "unavailable coverage + live");
    let mut doc = live;
    doc.readiness.attach_coverage = kryprobe_report::AttachCoverage::Unavailable;
    assert!(
        doc.to_json_bytes().is_err(),
        "unavailable+live must not encode"
    );
}

#[test]
fn validator_and_typed_model_agree_on_null_missing_malformed_shapes() {
    let live = live_session();
    let nonlive = session(vec![row(RowPhase::PreLive, 500, 1)], 31, None);
    assert_agreement(
        &live.to_json_bytes().expect("encodes"),
        true,
        "live complete control",
    );
    assert_agreement(
        &nonlive.to_json_bytes().expect("encodes"),
        true,
        "nonlive failed control",
    );
    let remove = |key: &'static str| {
        move |v: &mut serde_json::Value| {
            v.as_object_mut().expect("object").remove(key);
        }
    };
    let refuse_live: Vec<(&str, Vec<u8>)> = vec![
        ("interval missing", mutated(&live, &remove("interval"))),
        (
            "interval string",
            mutated(&live, &|v| v["interval"] = serde_json::json!("x")),
        ),
        (
            "interval array",
            mutated(&live, &|v| v["interval"] = serde_json::json!([])),
        ),
        (
            "interval number",
            mutated(&live, &|v| v["interval"] = serde_json::json!(42)),
        ),
        (
            "interval.start_ns null",
            mutated(&live, &|v| {
                v["interval"]["start_ns"] = serde_json::Value::Null
            }),
        ),
        (
            "interval.start_ns missing",
            mutated(&live, &|v| {
                v["interval"]
                    .as_object_mut()
                    .expect("object")
                    .remove("start_ns");
            }),
        ),
        (
            "interval.start_ns leading zero",
            mutated(&live, &|v| {
                v["interval"]["start_ns"] = serde_json::json!("007")
            }),
        ),
        (
            "interval.consistency null",
            mutated(&live, &|v| {
                v["interval"]["consistency"] = serde_json::Value::Null;
            }),
        ),
        (
            "interval.clock null",
            mutated(&live, &|v| v["interval"]["clock"] = serde_json::Value::Null),
        ),
        (
            "interval.clock wrong",
            mutated(&live, &|v| {
                v["interval"]["clock"] = serde_json::json!("wallclock")
            }),
        ),
        (
            "session null",
            mutated(&live, &|v| v["session"] = serde_json::Value::Null),
        ),
        ("session missing", mutated(&live, &remove("session"))),
        (
            "session string",
            mutated(&live, &|v| v["session"] = serde_json::json!("x")),
        ),
        (
            "session.session_id null",
            mutated(&live, &|v| {
                v["session"]["session_id"] = serde_json::Value::Null
            }),
        ),
        (
            "session.kernel_identity null",
            mutated(&live, &|v| {
                v["session"]["kernel_identity"] = serde_json::Value::Null;
            }),
        ),
        (
            "live_since_ns missing",
            mutated(&live, &|v| {
                v["readiness"]
                    .as_object_mut()
                    .expect("object")
                    .remove("live_since_ns");
            }),
        ),
        (
            "live_since_ns number",
            mutated(&live, &|v| {
                v["readiness"]["live_since_ns"] = serde_json::json!(2_000)
            }),
        ),
        (
            "live_since_ns malformed",
            mutated(&live, &|v| {
                v["readiness"]["live_since_ns"] = serde_json::json!("abc")
            }),
        ),
        (
            "failure_reason missing",
            mutated(&live, &|v| {
                v["readiness"]
                    .as_object_mut()
                    .expect("object")
                    .remove("failure_reason");
            }),
        ),
        (
            "attach_coverage null",
            mutated(&live, &|v| {
                v["readiness"]["attach_coverage"] = serde_json::Value::Null;
            }),
        ),
        (
            "attach_coverage bogus",
            mutated(&live, &|v| {
                v["readiness"]["attach_coverage"] = serde_json::json!("bogus");
            }),
        ),
        (
            "attach_coverage missing",
            mutated(&live, &|v| {
                v["readiness"]
                    .as_object_mut()
                    .expect("object")
                    .remove("attach_coverage");
            }),
        ),
        (
            "rows null",
            mutated(&live, &|v| v["rows"] = serde_json::Value::Null),
        ),
        ("rows missing", mutated(&live, &remove("rows"))),
        (
            "row driver null",
            mutated(&live, &|v| v["rows"][0]["driver"] = serde_json::Value::Null),
        ),
        (
            "row driver empty",
            mutated(&live, &|v| v["rows"][0]["driver"] = serde_json::json!("")),
        ),
        (
            "row driver number",
            mutated(&live, &|v| v["rows"][0]["driver"] = serde_json::json!(42)),
        ),
        (
            "row phase null",
            mutated(&live, &|v| v["rows"][0]["phase"] = serde_json::Value::Null),
        ),
        (
            "row ts_ns null",
            mutated(&live, &|v| v["rows"][0]["ts_ns"] = serde_json::Value::Null),
        ),
        (
            "terminal null",
            mutated(&live, &|v| v["terminal"] = serde_json::Value::Null),
        ),
        ("terminal missing", mutated(&live, &remove("terminal"))),
        (
            "terminal.stop_reason missing",
            mutated(&live, &|v| {
                v["terminal"]
                    .as_object_mut()
                    .expect("object")
                    .remove("stop_reason");
            }),
        ),
        (
            "terminal.stop_reason number",
            mutated(&live, &|v| {
                v["terminal"]["stop_reason"] = serde_json::json!(42)
            }),
        ),
        (
            "terminal.state null",
            mutated(&live, &|v| v["terminal"]["state"] = serde_json::Value::Null),
        ),
        (
            "terminal.ended_ns null",
            mutated(&live, &|v| {
                v["terminal"]["ended_ns"] = serde_json::Value::Null
            }),
        ),
    ];
    for (what, bytes) in &refuse_live {
        assert_agreement(bytes, false, what);
    }
    let refuse_nonlive: Vec<(&str, Vec<u8>)> = vec![
        (
            "readiness null",
            mutated(&nonlive, &|v| v["readiness"] = serde_json::Value::Null),
        ),
        ("readiness missing", mutated(&nonlive, &remove("readiness"))),
        (
            "readiness array",
            mutated(&nonlive, &|v| v["readiness"] = serde_json::json!([])),
        ),
        (
            "failure_reason empty",
            mutated(&nonlive, &|v| {
                v["readiness"]["failure_reason"] = serde_json::json!("")
            }),
        ),
        (
            "failure_reason number",
            mutated(&nonlive, &|v| {
                v["readiness"]["failure_reason"] = serde_json::json!(42)
            }),
        ),
        (
            "live_since_ns number nonlive",
            mutated(&nonlive, &|v| {
                v["readiness"]["live_since_ns"] = serde_json::json!(2_000);
            }),
        ),
    ];
    for (what, bytes) in &refuse_nonlive {
        assert_agreement(bytes, false, what);
    }
    // No-over-fix controls: incomplete coverage with a failure
    // receipt (no live declaration) still validates and decodes,
    // and the optional driver key may be absent.
    let accept: Vec<(&str, Vec<u8>)> = vec![
        (
            "partial coverage + failure",
            mutated(&nonlive, &|v| {
                v["readiness"]["attach_coverage"] = serde_json::json!("partial");
            }),
        ),
        (
            "unavailable coverage + failure",
            mutated(&nonlive, &|v| {
                v["readiness"]["attach_coverage"] = serde_json::json!("unavailable");
            }),
        ),
        (
            "driver missing",
            mutated(&live, &|v| {
                v["rows"][0]
                    .as_object_mut()
                    .expect("object")
                    .remove("driver");
            }),
        ),
    ];
    for (what, bytes) in &accept {
        assert_agreement(bytes, true, what);
    }
}

/// P2BC fix1: readiness↔terminal correlation — refusal evidence
/// (`live_since_ns` absent and/or `failure_reason` present) and
/// the pending fence (`consistency=unproven`) each independently
/// refuse a `complete` terminal, at schema validation and typed
/// decoding alike, with every legitimate pair still green.
#[test]
fn readiness_terminal_correlation_refuses_complete_contradictions() {
    use kryprobe_report::ApiTerminalState;
    use kryprobe_report::validate::api_return_session_v1::validate_api_return_session;
    let live = live_session();
    let nonlive = session(vec![row(RowPhase::PreLive, 500, 1)], 31, None);

    // The exact reported defect: no-live failure evidence paired
    // with `terminal.state=complete` refuses on both layers, and
    // the findings name the correlation rules (never input bytes).
    let no_live_complete = mutated(&nonlive, &|v| {
        v["terminal"]["state"] = serde_json::json!("complete");
        v["terminal"]["stop_reason"] = serde_json::Value::Null;
    });
    assert_agreement(&no_live_complete, false, "no-live + complete");
    let value: serde_json::Value = serde_json::from_slice(&no_live_complete).expect("json");
    let shown = format!("{:?}", validate_api_return_session(&value));
    for rule in [
        "complete terminal without a live declaration",
        "complete terminal with a failure reason",
    ] {
        assert!(shown.contains(rule), "missing rule {rule}: {shown}");
    }

    // The pending-fence mirror: a live receipt over an unproven
    // interval cannot complete (replay would otherwise exit 0 on
    // never-validated evidence).
    let live_unproven_complete = mutated(&live, &|v| {
        v["interval"]["consistency"] = serde_json::json!("unproven");
    });
    assert_agreement(&live_unproven_complete, false, "live + unproven + complete");
    let value: serde_json::Value = serde_json::from_slice(&live_unproven_complete).expect("json");
    let shown = format!("{:?}", validate_api_return_session(&value));
    assert!(
        shown.contains("complete terminal with unproven consistency"),
        "missing fence rule: {shown}"
    );

    // A live declaration carrying a failure reason refuses too
    // (the XOR break reports alongside the correlation finding).
    let live_failure_complete = mutated(&live, &|v| {
        v["readiness"]["failure_reason"] = serde_json::json!("late_loss");
    });
    assert_agreement(&live_failure_complete, false, "live + failure + complete");

    // Hostile reason material paired with complete: refuses, and
    // the diagnostic never echoes it.
    let canary = "KPROBE-CANARY-KEY-00112233";
    let hostile = mutated(&nonlive, &|v| {
        v["readiness"]["failure_reason"] = serde_json::Value::String(canary.to_string());
        v["terminal"]["state"] = serde_json::json!("complete");
        v["terminal"]["stop_reason"] = serde_json::Value::Null;
    });
    let err = ApiReturnSession::from_bytes(&hostile).expect_err("hostile refuses");
    assert!(!err.to_string().contains(canary), "canary echoed: {err}");

    // Legitimate pairs stay green on both layers.
    let accept: Vec<(&str, Vec<u8>)> = vec![
        ("live + complete", live.to_json_bytes().expect("encodes")),
        (
            "refused + failed",
            nonlive.to_json_bytes().expect("encodes"),
        ),
        (
            "live + interrupted (post-live cut)",
            mutated(&live, &|v| {
                v["terminal"]["state"] = serde_json::json!("interrupted");
                v["terminal"]["stop_reason"] = serde_json::json!("sigint");
            }),
        ),
        (
            "live + failed (terminal reconcile)",
            mutated(&live, &|v| {
                v["terminal"]["state"] = serde_json::json!("failed");
                v["terminal"]["stop_reason"] = serde_json::json!("terminal_gap:gap=3");
            }),
        ),
        (
            "live + unproven + failed (fence fails closed)",
            mutated(&live, &|v| {
                v["interval"]["consistency"] = serde_json::json!("unproven");
                v["terminal"]["state"] = serde_json::json!("failed");
                v["terminal"]["stop_reason"] = serde_json::json!("terminal_fence_pending");
            }),
        ),
        (
            "R4 + interrupted",
            mutated(&nonlive, &|v| {
                v["readiness"]["failure_reason"] = serde_json::json!("canary_interrupted:seen=0");
                v["terminal"]["state"] = serde_json::json!("interrupted");
                v["terminal"]["stop_reason"] = serde_json::json!("canary_interrupted:seen=0");
            }),
        ),
    ];
    for (what, bytes) in &accept {
        assert_agreement(bytes, true, what);
    }

    // The typed encoder refuses a contradictory in-memory doc —
    // contradictions cannot be built, not just not parsed.
    let mut contradictory = nonlive.clone();
    contradictory.terminal.state = ApiTerminalState::Complete;
    contradictory.terminal.stop_reason = None;
    assert!(
        contradictory.to_json_bytes().is_err(),
        "no-live + complete must not encode"
    );
    let mut fenced = live.clone();
    fenced.consistency = kryprobe_core::workload::SnapshotConsistency::Unproven;
    assert!(
        fenced.to_json_bytes().is_err(),
        "live + unproven + complete must not encode"
    );
}

/// P2BC fix1 at the v1 assembly layer: `assemble_api_session`
/// self-validates, so contradictory producer inputs (refusal
/// evidence or the pending fence paired with `complete`) refuse
/// instead of building — with the legitimate terminals assembling.
#[test]
fn assembly_refuses_complete_contradictions() {
    use kryprobe_core::workload::SnapshotConsistency;
    use kryprobe_report::api_session::{
        ApiSessionAssembly, SessionBoundaryRow, SessionTerminalRow, assemble_api_session,
    };
    use kryprobe_report::{ApiSessionTerminal, ApiTerminalState, AttachCoverage, ReadinessReceipt};
    fn receipt(live_since: Option<u64>, reason: &str) -> ReadinessReceipt {
        let seen = if live_since.is_some() { 32 } else { 31 };
        ReadinessReceipt {
            canary_seen: seen,
            canary_expected: 32,
            counted_family: "ahash".to_string(),
            counted_op: "digest".to_string(),
            counted_algorithm: "sha256".to_string(),
            attach_coverage: AttachCoverage::Complete,
            live_since_ns: live_since,
            failure_reason: live_since.is_none().then(|| reason.to_string()),
            foreign_error_rows: 0,
            driven_agg_calls: seen,
            driven_who_calls: seen,
            ktot_gap: Some(0),
            capture_tgid: 4242,
        }
    }
    fn assemble_with(
        readiness: ReadinessReceipt,
        consistency: SnapshotConsistency,
        state: ApiTerminalState,
        stop: Option<&str>,
    ) -> Result<ApiReturnSession, String> {
        assemble_api_session(ApiSessionAssembly {
            session_id: "0123456789abcdef0123456789abcdef".to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness,
            boundary: vec![SessionBoundaryRow {
                kh: 7,
                tgid: 4242,
                calls: 32,
            }],
            pre_stamp_ns: 1_000,
            terminal_rows: vec![SessionTerminalRow {
                kh: 7,
                family: 3,
                op: 5,
                result: 0,
                context: 0,
                algorithm: "sha256".to_string(),
                driver: None,
                cgroup_id: 42,
                tgid: 4242,
                uid: 0,
                start_ns: 5,
                execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
                calls: 32,
            }],
            terminal_ns: 9_000,
            started_ns: 500,
            consistency,
            terminal: ApiSessionTerminal {
                state,
                stop_reason: stop.map(str::to_owned),
                ended_ns: 9_000,
            },
        })
        .map_err(|err| err.to_string())
    }
    // Contradictions refuse at assembly.
    assert!(
        assemble_with(
            receipt(None, "canary_incomplete"),
            SnapshotConsistency::Quiescent,
            ApiTerminalState::Complete,
            None,
        )
        .is_err(),
        "no-live + complete must not assemble"
    );
    assert!(
        assemble_with(
            receipt(Some(2_000), "canary_incomplete"),
            SnapshotConsistency::Unproven,
            ApiTerminalState::Complete,
            None,
        )
        .is_err(),
        "live + unproven + complete must not assemble"
    );
    // Legitimate terminals assemble.
    for (what, readiness, consistency, state, stop) in [
        (
            "live + complete",
            receipt(Some(2_000), "canary_incomplete"),
            SnapshotConsistency::Quiescent,
            ApiTerminalState::Complete,
            None,
        ),
        (
            "refused + failed",
            receipt(None, "canary_incomplete"),
            SnapshotConsistency::Quiescent,
            ApiTerminalState::Failed,
            Some("canary_incomplete"),
        ),
        (
            "R4 + interrupted",
            receipt(None, "canary_interrupted:seen=0"),
            SnapshotConsistency::Unproven,
            ApiTerminalState::Interrupted,
            Some("canary_interrupted:seen=0"),
        ),
        (
            "live + unproven + failed",
            receipt(Some(2_000), "canary_incomplete"),
            SnapshotConsistency::Unproven,
            ApiTerminalState::Failed,
            Some("terminal_fence_pending"),
        ),
    ] {
        assert!(
            assemble_with(readiness, consistency, state, stop).is_ok(),
            "{what} must assemble"
        );
    }
}

/// F2/F10 decision evidence (P2B): `foreign_error_rows` is always
/// present, the driven sums are well-shaped, `ktot_gap` admits
/// null (skewed walks), and `capture_tgid` is a bounded uint.
/// Validator and typed model agree on every mutation.
#[test]
fn decision_evidence_shapes_refuse_loudly() {
    let live = live_session();
    let refuse: Vec<(&str, Vec<u8>)> = vec![
        (
            "foreign_error_rows missing",
            mutated(&live, &|v| {
                v["readiness"]
                    .as_object_mut()
                    .expect("object")
                    .remove("foreign_error_rows");
            }),
        ),
        (
            "foreign_error_rows malformed",
            mutated(&live, &|v| {
                v["readiness"]["foreign_error_rows"] = serde_json::json!("-1");
            }),
        ),
        (
            "driven_agg_calls missing",
            mutated(&live, &|v| {
                v["readiness"]
                    .as_object_mut()
                    .expect("object")
                    .remove("driven_agg_calls");
            }),
        ),
        (
            "driven_who_calls malformed",
            mutated(&live, &|v| {
                v["readiness"]["driven_who_calls"] = serde_json::json!(40);
            }),
        ),
        (
            "ktot_gap mistyped",
            mutated(&live, &|v| {
                v["readiness"]["ktot_gap"] = serde_json::json!(0);
            }),
        ),
        (
            "capture_tgid missing",
            mutated(&live, &|v| {
                v["readiness"]
                    .as_object_mut()
                    .expect("object")
                    .remove("capture_tgid");
            }),
        ),
        (
            "capture_tgid over u32",
            mutated(&live, &|v| {
                v["readiness"]["capture_tgid"] = serde_json::json!(4_294_967_296u64);
            }),
        ),
    ];
    for (what, bytes) in &refuse {
        assert_agreement(bytes, false, what);
    }
    // No-over-fix controls: null gap (skewed walks), zero foreign
    // errors, and tgid extremes still validate and decode.
    let accept: Vec<(&str, Vec<u8>)> = vec![
        (
            "ktot_gap null",
            mutated(&live, &|v| {
                v["readiness"]["ktot_gap"] = serde_json::Value::Null;
            }),
        ),
        (
            "foreign_error_rows zero",
            mutated(&live, &|v| {
                v["readiness"]["foreign_error_rows"] = serde_json::json!("0");
            }),
        ),
        (
            "capture_tgid u32::MAX",
            mutated(&live, &|v| {
                v["readiness"]["capture_tgid"] = serde_json::json!(4_294_967_295u64);
                v["rows"][1]["tgid"] = serde_json::json!(4_294_967_295u64);
            }),
        ),
    ];
    for (what, bytes) in &accept {
        assert_agreement(bytes, true, what);
    }
}

/// A complete live session has to carry what its receipt claims: the
/// canary calls, caller counts that include them, and a terminal stamp
/// that closes the interval.
#[test]
fn a_complete_session_must_back_its_receipt() {
    let live = live_session();
    let control = live.to_json_bytes().expect("encodes");
    assert_agreement(&control, true, "control");
    type Mutation<'a> = &'a dyn Fn(&mut serde_json::Value);
    let cases: [(&str, Mutation); 12] = [
        ("no rows at all", &|v| v["rows"] = serde_json::json!([])),
        ("canary rows dropped", &|v| {
            v["rows"].as_array_mut().expect("rows").pop();
        }),
        ("canary undercounted", &|v| {
            v["rows"][1]["calls"] = serde_json::json!("31");
        }),
        ("canary overcounted", &|v| {
            v["rows"][1]["calls"] = serde_json::json!("33");
        }),
        ("canary failed", &|v| {
            v["rows"][1]["result"] = serde_json::json!(1);
        }),
        ("no driven aggregate calls", &|v| {
            v["readiness"]["driven_agg_calls"] = serde_json::json!("0");
        }),
        ("capture by no process", &|v| {
            v["readiness"]["capture_tgid"] = serde_json::json!(0);
            v["rows"][1]["tgid"] = serde_json::json!(0);
        }),
        ("canary of another process", &|v| {
            v["rows"][1]["tgid"] = serde_json::json!(778);
        }),
        ("canary of another algorithm", &|v| {
            v["rows"][1]["algorithm"] = serde_json::json!("sha512");
        }),
        ("no driven caller calls", &|v| {
            v["readiness"]["driven_who_calls"] = serde_json::json!("0");
        }),
        ("driven caller calls below seen", &|v| {
            v["readiness"]["driven_who_calls"] = serde_json::json!("31");
        }),
        ("ended inside the interval", &|v| {
            v["terminal"]["ended_ns"] = serde_json::json!("8999");
        }),
    ];
    for (what, mutate) in cases {
        assert_agreement(&mutated(&live, mutate), false, what);
    }
    // A failed session is evidence of a problem; it may lack rows.
    let failed = mutated(&live, &|v| {
        v["rows"] = serde_json::json!([]);
        v["terminal"]["state"] = serde_json::json!("failed");
        v["terminal"]["stop_reason"] = serde_json::json!("terminal_misses:kernel=7");
    });
    assert_agreement(&failed, true, "failed session without rows");
}

#[test]
fn final_route_uses_new_schema_and_retains_native_evidence() {
    let mut doc = live_session();
    doc.readiness.counted_op = "final".into();
    doc.rows[1].op = 8; // native ahash/final; the post-live digest is unchanged
    let bytes = doc
        .to_json_bytes()
        .expect("a genuine final route has a truthful wire format");
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["schema"], "kryprobe.api-return-session/v2");
    assert_eq!(ApiReturnSession::from_bytes(&bytes).unwrap(), doc);
    assert!(kryprobe_report::validate::api_return_session_v1::validate_bytes(&bytes).is_err());
    value["schema"] = "kryprobe.api-return-session/v1".into();
    assert!(ApiReturnSession::from_bytes(&serde_json::to_vec(&value).unwrap()).is_err());
    value["schema"] = "kryprobe.api-return-session/v2".into();
    value["rows"][1]["op"] = 5.into();
    assert!(ApiReturnSession::from_bytes(&serde_json::to_vec(&value).unwrap()).is_err());
}

/// The typed writer has no license to sort, omit or rewrite a caller row.
/// Compare its actual bytes with an independently assembled value, rather
/// than just round-tripping a value through the same writer twice.
#[test]
fn many_distinct_callers_keep_canonical_bytes_and_order() {
    let mut expected: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../tests/fixtures/p2g/p2g-integrity.json"
    ))
    .unwrap();
    let rows = expected["rows"].as_array_mut().unwrap();
    let measured = rows[1].clone();
    rows.truncate(1);
    for tgid in (10_000..11_024).rev() {
        let mut caller = measured.clone();
        caller["tgid"] = tgid.into();
        rows.push(caller);
    }
    let bytes = serde_json::to_vec(&expected).unwrap();
    let session = ApiReturnSession::from_bytes(&bytes).unwrap();
    assert_eq!(session.rows.len(), 1_025);
    assert_eq!(session.to_json_bytes().unwrap(), bytes);
}
