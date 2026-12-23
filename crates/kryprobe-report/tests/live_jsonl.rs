// SPDX-License-Identifier: GPL-3.0-or-later
//! M1: live JSONL export renders validated event-v0 streams, and the
//! scripted + live emitters share one clock cadence (`STEP_NS`).

use kryprobe_core::enums::{BackendId, CallKind, CoverageStatus, EvidencePhase, OperationClass};
use kryprobe_core::evidence::{
    CoverageSummary, DimensionCoverage, IntegrityRef, NativeObservation, NativeResult,
    ValidityInterval,
};
use kryprobe_core::ids::{IdIssuer, ImplementationId, ObservationId, SessionId, TargetId};
use kryprobe_core::synthetic::{STEP_NS, SyntheticBackend, canonical_script};
use kryprobe_report::live_render::{LIVE_QUALIFICATION_ID, LIVE_SESSION_ID, render_live_jsonl};
use kryprobe_report::{ReportError, check_stream};

const LIVE_KINDS: &[(&str, &[&str])] = &[
    (
        "session_start",
        &[
            "target_selector",
            "capture_mode",
            "requested_backends",
            "qualification_id",
        ],
    ),
    (
        "operation_observation",
        &["observation_id", "backend", "native_operation"],
    ),
    ("session_end", &["verdict", "final_barrier"]),
];

fn kcrypto_obs(
    id: u64,
    op: Option<&str>,
    algorithm: Option<&str>,
    result: NativeResult,
) -> NativeObservation {
    let mut payload = serde_json::Map::new();
    if let Some(op) = op {
        payload.insert("op".to_owned(), serde_json::Value::String(op.to_owned()));
        // Op-bearing fixtures are agg rows (only agg rows take an
        // outcome); who-shaped fixtures stay marker-like.
        payload.insert(
            "row".to_owned(),
            serde_json::Value::String("agg".to_owned()),
        );
    }
    if let Some(algorithm) = algorithm {
        payload.insert(
            "algorithm".to_owned(),
            serde_json::Value::String(algorithm.to_owned()),
        );
    }
    // Live export requires a supported capture profile (F01).
    payload.insert(
        "capture_profile".to_owned(),
        serde_json::Value::String("api-returns".to_owned()),
    );
    NativeObservation {
        id: ObservationId::new(id),
        backend: BackendId::KCrypto,
        target: Some(TargetId::new(7)),
        object: None,
        implementation: Some(ImplementationId::new(3)),
        phase: EvidencePhase::Completed,
        call_kind: CallKind::Operation,
        operation_class: OperationClass::Encrypt,
        native_name: None,
        native_code: None,
        native_result: result,
        started_ns: Some(1_000),
        ended_ns: Some(2_000),
        correlation: None,
        integrity: IntegrityRef::new(1),
        backend_payload: serde_json::Value::Object(payload),
    }
}

fn complete_dim() -> DimensionCoverage {
    DimensionCoverage::new(
        CoverageStatus::CompleteForDeclaredBoundary,
        ValidityInterval {
            start_ns: 100,
            end_ns: Some(200),
        },
    )
}

fn healthy_coverage() -> CoverageSummary {
    CoverageSummary {
        target_population: complete_dim(),
        object_discovery: complete_dim(),
        attachment: complete_dim(),
        aggregate_counts: complete_dim(),
        detailed_events: complete_dim(),
        attribution: complete_dim(),
        correlation: complete_dim(),
        completion: complete_dim(),
    }
}

fn stamps(text: &str) -> Vec<u64> {
    text.lines()
        .map(|line| {
            let record: serde_json::Value = serde_json::from_str(line).expect("valid JSON line");
            record
                .get("monotonic_ns")
                .and_then(serde_json::Value::as_str)
                .and_then(|text| text.parse::<u64>().ok())
                .expect("numeric monotonic_ns string")
        })
        .collect()
}

#[test]
fn live_jsonl_renders_validated_stream() {
    let observations = vec![
        kcrypto_obs(
            1,
            Some("encrypt"),
            Some("cbc(aes)"),
            NativeResult::KCrypto { status: 0 },
        ),
        // Who-shaped payloads carry no op/algorithm: the exporter must
        // report `unknown`, never invent names.
        kcrypto_obs(2, None, None, NativeResult::KCrypto { status: 0 }),
    ];
    let text = render_live_jsonl(&observations, &healthy_coverage(), false).expect("renders");
    assert_eq!(check_stream(&text, LIVE_KINDS), Vec::new());
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "start + 2 obs + end");
    assert!(lines[0].contains(LIVE_SESSION_ID));
    assert!(lines[0].contains(LIVE_QUALIFICATION_ID));
    assert!(lines[0].contains("\"kcrypto\""));
    assert!(lines[1].contains("\"encrypt\""));
    assert!(lines[1].contains("\"cbc(aes)\""));
    assert!(lines[2].contains("\"unknown\""));
    assert!(lines[3].contains("\"OBSERVED\""));
}

#[test]
fn live_jsonl_stamps_advance_by_shared_step() {
    let observations = vec![kcrypto_obs(
        1,
        Some("encrypt"),
        None,
        NativeResult::KCrypto { status: 0 },
    )];
    let text = render_live_jsonl(&observations, &healthy_coverage(), false).expect("renders");
    let stamps = stamps(&text);
    assert_eq!(stamps.len(), 3);
    for pair in stamps.windows(2) {
        assert_eq!(pair[1] - pair[0], STEP_NS);
    }
}

#[test]
fn canonical_script_stamps_advance_by_shared_step() {
    let backend = SyntheticBackend::new(canonical_script());
    let issuer = IdIssuer::default();
    let run = backend
        .run_script(SessionId::new(1), &issuer)
        .expect("script runs");
    let stamps = stamps(&run.to_jsonl());
    assert!(stamps.len() > 2, "script emits several records");
    for pair in stamps.windows(2) {
        assert_eq!(pair[1] - pair[0], STEP_NS);
    }
}

#[test]
fn live_jsonl_rejects_synthetic_result() {
    let observations = vec![kcrypto_obs(
        1,
        Some("encrypt"),
        None,
        NativeResult::Synthetic { code: 0 },
    )];
    assert_eq!(
        render_live_jsonl(&observations, &healthy_coverage(), false),
        Err(ReportError::SyntheticResult)
    );
}

#[test]
fn live_jsonl_marks_partial_verdict_when_interrupted() {
    // 4B-M5: a SIGINT-cut window forces PARTIAL even when every
    // measured dimension held.
    let text = render_live_jsonl(&[], &healthy_coverage(), true).expect("renders");
    assert_eq!(check_stream(&text, LIVE_KINDS), Vec::new());
    assert!(
        text.lines()
            .last()
            .expect("end line")
            .contains("\"PARTIAL\"")
    );
}

#[test]
fn live_jsonl_marks_partial_verdict_on_gap() {
    let mut coverage = healthy_coverage();
    coverage.attachment.status = CoverageStatus::Partial;
    let text = render_live_jsonl(&[], &coverage, false).expect("renders");
    assert_eq!(check_stream(&text, LIVE_KINDS), Vec::new());
    assert!(
        text.lines()
            .last()
            .expect("end line")
            .contains("\"PARTIAL\"")
    );
}

/// Checks one value against the string rules the event-v0 schema uses:
/// `const`, `enum`, length bounds and the prefixed-id pattern, through
/// `anyOf` and nested objects. Panics on the first broken rule.
fn assert_schema_value(schema: &serde_json::Value, value: &serde_json::Value, path: &str) {
    if let Some(options) = schema["anyOf"].as_array() {
        let wanted = if value.is_null() { "null" } else { "string" };
        if let Some(option) = options.iter().find(|option| option["type"] == wanted) {
            assert_schema_value(option, value, path);
        }
        return;
    }
    if let Some(expected) = schema.get("const") {
        assert_eq!(value, expected, "{path}");
    }
    if let Some(words) = schema["enum"].as_array() {
        assert!(words.contains(value), "{path}: {value} not in {words:?}");
    }
    if let Some(text) = value.as_str() {
        let len = text.chars().count() as u64;
        assert!(
            len >= schema["minLength"].as_u64().unwrap_or(0),
            "{path}: empty"
        );
        assert!(
            len <= schema["maxLength"].as_u64().unwrap_or(u64::MAX),
            "{path}: {len} characters"
        );
        if schema["pattern"]
            .as_str()
            .is_some_and(|pattern| pattern.starts_with("^[a-z]"))
        {
            let (scope, name) = text.split_once(':').unwrap_or_default();
            assert!(
                scope.starts_with(|c: char| c.is_ascii_lowercase()) && !name.is_empty(),
                "{path}: '{text}' is not a prefixed id"
            );
        }
    }
    if let Some(properties) = schema["properties"].as_object() {
        let object = value.as_object().expect("object");
        for (key, member) in object {
            let rule = properties
                .get(key)
                .unwrap_or_else(|| panic!("{path}.{key} is not in the schema"));
            assert_schema_value(rule, member, &format!("{path}.{key}"));
        }
        for key in schema["required"].as_array().into_iter().flatten() {
            let key = key.as_str().expect("key name");
            assert!(object.contains_key(key), "{path}.{key} is missing");
        }
    }
}

/// Every record of `text` obeys the published event-v0 schema.
fn assert_matches_schema(text: &str) {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../../../schemas/event-v0.schema.json"))
            .expect("schema parses");
    for line in text.lines() {
        let record: serde_json::Value = serde_json::from_str(line).expect("valid JSON line");
        let branch = schema["oneOf"]
            .as_array()
            .expect("kinds")
            .iter()
            .find(|branch| branch["properties"]["kind"]["const"] == record["kind"])
            .unwrap_or_else(|| panic!("kind {} is not in the schema", record["kind"]));
        for (key, value) in record.as_object().expect("record") {
            assert_schema_value(&schema["properties"][key], value, key);
        }
        let payload = &branch["properties"]["payload"];
        assert_schema_value(payload, &record["payload"], "payload");
    }
}

#[test]
fn live_jsonl_matches_the_published_schema() {
    let ok = NativeResult::KCrypto { status: 0 };
    let rows = [
        kcrypto_obs(1, Some("encrypt"), Some("cbc(aes)"), ok),
        kcrypto_obs(2, None, None, ok),
    ];
    for status in [
        CoverageStatus::CompleteForDeclaredBoundary,
        CoverageStatus::Partial,
        CoverageStatus::Unknown,
        CoverageStatus::NotRun,
        CoverageStatus::Unsupported,
    ] {
        let mut dim = complete_dim();
        dim.status = status;
        let coverage = CoverageSummary {
            target_population: dim.clone(),
            object_discovery: dim.clone(),
            attachment: dim.clone(),
            aggregate_counts: dim.clone(),
            detailed_events: dim.clone(),
            attribution: dim.clone(),
            correlation: dim.clone(),
            completion: dim,
        };
        assert_matches_schema(&render_live_jsonl(&rows, &coverage, true).expect("renders"));
    }
}

#[test]
fn live_jsonl_nulls_an_algorithm_name_the_schema_cannot_carry() {
    let ok = NativeResult::KCrypto { status: 0 };
    // Kernel names reach 127 bytes, the frozen field holds 96 characters.
    // A shortened name would be a different algorithm.
    let long = format!("authenc({})", "x".repeat(110));
    for name in ["", long.as_str()] {
        let text = render_live_jsonl(
            &[kcrypto_obs(1, Some("encrypt"), Some(name), ok)],
            &healthy_coverage(),
            false,
        )
        .expect("renders");
        assert_matches_schema(&text);
        let row: serde_json::Value =
            serde_json::from_str(text.lines().nth(1).expect("row")).expect("JSON");
        assert!(row["payload"]["algorithm"]["safe_native_name"].is_null());
    }
}
