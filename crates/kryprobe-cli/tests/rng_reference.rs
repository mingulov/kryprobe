// SPDX-License-Identifier: GPL-3.0-or-later
//! The reference comparison consumes an ordinary validated saved session; no kernel.
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
const BASE: &[u8] = include_bytes!("../../../tests/fixtures/p2g/p2g-integrity.json");
static NEXT: AtomicUsize = AtomicUsize::new(0);
fn session() -> Value {
    serde_json::from_slice(BASE).unwrap()
}
fn row(s: &Value, op: u8, calls: u64) -> Value {
    let mut r = s["rows"][1].clone();
    r["family"] = json!(4);
    r["op"] = json!(op);
    r["algorithm"] = json!("sha3-256");
    r["kh"] = json!((40200 + u32::from(op)).to_string());
    r["calls"] = json!(calls.to_string());
    r
}
fn run(s: &Value) -> (Output, PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "kryprobe-rng-reference-{}-{}.json",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let bytes = serde_json::to_vec(s).unwrap();
    fs::write(&path, &bytes).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_kryprobe"))
        .args(["report", "--compare-rng-reference"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(bytes, fs::read(&path).unwrap());
    (output, path)
}
fn compare(s: &Value, code: i32) -> Value {
    let (got, p) = run(s);
    fs::remove_file(p).unwrap();
    assert_eq!(
        got.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&got.stderr)
    );
    serde_json::from_slice(&got.stdout).unwrap()
}
fn seeded() -> Value {
    let mut s = session();
    let rows = vec![
        s["rows"][0].clone(),
        row(&s, 6, 7688),
        row(&s, 7, 9611),
        row(&s, 8, 1),
    ];
    s["rows"] = json!(rows);
    s
}
#[test]
fn exact_counts_do_not_prove_one_reseed_and_the_source_remains_unchanged() {
    let s = seeded();
    let v = compare(&s, 0);
    assert_eq!(v["origin"], "not_identifiable_from_counts");
    assert_eq!(
        v["groups"][0]["reference_shapes_in_observed_rows"],
        json!({"min":"0","max":"1"})
    );
    assert_eq!(v["groups"][0]["exact_positive_multiple"], true);
    assert!(v.get("reseed_count").is_none());
}
#[test]
fn do_not_pool_missing_phase_identity_driver_or_half_signatures() {
    let mut s = seeded();
    s["rows"][3]["driver"] = json!("other-driver");
    let v = compare(&s, 0);
    assert!(
        v["groups"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["reference_shapes_in_observed_rows"]["max"] == "0")
    );
    let mut s = seeded();
    s["rows"][2]["start_ns"] = json!("0");
    let v = compare(&s, 0);
    assert_eq!(v["unknown_identity_calls"], "9611");
    assert_eq!(
        v["groups"][0]["reference_shapes_in_observed_rows"]["max"],
        "0"
    );
    let mut s = seeded();
    s["rows"][1]["phase"] = json!("pre_live");
    s["rows"][1]["ts_ns"] = json!("1500000000");
    let v = compare(&s, 0);
    assert_eq!(
        v["groups"][0]["reference_shapes_in_observed_rows"]["max"],
        "0"
    );
}
#[test]
fn transcribed_hmac_finals_are_returns_not_output_bytes() {
    let s: Value = serde_json::from_slice(include_bytes!(
        "../../../tests/fixtures/p2g/p2g-crng-ratio.json"
    ))
    .unwrap();
    let v = compare(&s, 0);
    assert_eq!(
        v["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["hmac_sha512_finals"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap())
            .sum::<u64>(),
        985177
    );
    assert!(v.get("generated_bytes").is_none());
}
#[test]
fn refuse_wrong_schema_without_input_echo() {
    let (res, path) = run(&json!({"schema":"secret-test-token"}));
    fs::remove_file(path).unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert!(res.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&res.stderr).contains("secret-test-token"));
}

#[test]
fn partial_session_withholds_bounds_and_mixed_or_near_vector_is_not_a_reseed_count() {
    let mut partial = seeded();
    partial["terminal"]["state"] = json!("interrupted");
    partial["terminal"]["stop_reason"] = json!("sigint");
    let held = compare(&partial, 3);
    assert_eq!(held["status"], "withheld_incomplete_session");
    assert!(held.get("groups").is_none());
    let mut near = seeded();
    near["rows"][2]["calls"] = json!("19000");
    let got = compare(&near, 0);
    assert_eq!(got["groups"][0]["exact_positive_multiple"], false);
    assert_eq!(
        got["groups"][0]["reference_shapes_in_observed_rows"]["max"],
        "1"
    );
}
#[test]
fn final_route_sessions_are_read_without_a_digest_only_fallback() {
    let mut s = seeded();
    s["schema"] = json!("kryprobe.api-return-session/v2");
    s["readiness"]["counted_op"] = json!("final");
    s["rows"][0]["op"] = json!(8);
    assert_eq!(compare(&s, 0)["groups"][0]["exact_positive_multiple"], true);
}

#[test]
fn unknown_or_unassigned_numeric_context_cannot_form_a_reference_shape() {
    for opaque in [3_u8, 250] {
        let mut s = seeded();
        for row in &mut s["rows"].as_array_mut().unwrap()[1..] {
            row["context"] = json!(opaque);
        }
        let got = compare(&s, 0);
        assert_eq!(got["unknown_identity_calls"], "17300");
        assert!(got["groups"].as_array().unwrap().is_empty());
    }
}

#[test]
fn archived_context_and_kind_must_agree_with_the_native_producer() {
    let labels = ["proc", "kthread", "softirq"];
    for (context, expected_kind) in labels.iter().enumerate() {
        for kind in labels {
            let mut s = seeded();
            for row in &mut s["rows"].as_array_mut().unwrap()[1..] {
                row["context"] = json!(context);
                row["execution_kind"] = json!(kind);
            }
            let got = compare(&s, 0);
            if kind == *expected_kind {
                assert_eq!(
                    got["groups"][0]["reference_shapes_in_observed_rows"]["max"],
                    "1"
                );
                assert_eq!(got["unknown_identity_calls"], "0");
            } else {
                assert!(got["groups"].as_array().unwrap().is_empty());
                assert_eq!(got["unknown_identity_calls"], "17300");
            }
        }
    }
}
