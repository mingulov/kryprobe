// SPDX-License-Identifier: GPL-3.0-or-later
//! What `report FILE` says about a stored event-v0 stream: the summary
//! must never read as more complete than the stream it describes.

use kryprobe_report::{render_summary, validate_str};
use serde_json::{Value, json};

const SCHEMA: &[u8] = include_bytes!("../../../schemas/event-v0.schema.json");

/// One event-v0 line; `record_id` and `monotonic_ns` follow `seq`.
fn line(seq: u64, kind: &str, payload: Value) -> String {
    let mut text = json!({
        "schema": "kryprobe.event/v0",
        "kind": kind,
        "session_id": "session:replay",
        "record_id": format!("record:{seq}"),
        "monotonic_ns": (seq * 1000).to_string(),
        "payload": payload,
    })
    .to_string();
    text.push('\n');
    text
}

fn start(seq: u64) -> String {
    line(
        seq,
        "session_start",
        json!({
            "target_selector": "system",
            "capture_mode": "trace",
            "requested_backends": ["kcrypto"],
            "contract_version": "v0-proposed",
            "qualification_id": "qualification:replay",
        }),
    )
}

fn end(seq: u64, verdict: &str, barrier: &str, gaps: &[&str]) -> String {
    line(
        seq,
        "session_end",
        json!({
            "verdict": verdict,
            "final_barrier": barrier,
            "unresolved_gap_ids": gaps,
            "child_exit_code": null,
            "child_signal": null,
        }),
    )
}

/// Summary of a stream the validator accepts.
fn summary_of(stream: &str) -> String {
    assert_eq!(validate_str(stream, SCHEMA), Vec::new(), "{stream}");
    render_summary(stream)
}

fn row<'a>(summary: &'a str, prefix: &str) -> &'a str {
    summary
        .lines()
        .find(|line| line.starts_with(prefix))
        .unwrap_or_else(|| panic!("no '{prefix}' line in:\n{summary}"))
}

#[test]
fn summary_names_the_stored_verdict() {
    let stream = start(1) + &end(2, "FAILED", "missing", &["record:9"]);
    let summary = summary_of(&stream);
    assert_eq!(
        row(&summary, "verdict"),
        "verdict: FAILED; final barrier: missing; unresolved gaps: 1"
    );
    // A failed session proves nothing about a dimension without gaps.
    assert!(
        !summary.contains(": complete"),
        "a failed session must not read as complete:\n{summary}"
    );
}

#[test]
fn summary_of_a_cut_off_stream_is_not_complete() {
    // The first record of a real stream alone: a crash or a partial copy.
    let summary = summary_of(&start(1));
    assert_eq!(
        row(&summary, "verdict"),
        "verdict: missing; the stream has no session_end record and may be cut off"
    );
    assert!(
        !summary.contains(": complete"),
        "a cut-off stream must not read as complete:\n{summary}"
    );
    assert!(row(&summary, "  attachment").starts_with("  attachment: unknown;"));
}

#[test]
fn summary_of_a_closed_stream_keeps_complete_dimensions() {
    let summary = summary_of(&(start(1) + &end(2, "OBSERVED", "validated", &[])));
    assert_eq!(
        row(&summary, "verdict"),
        "verdict: OBSERVED; final barrier: validated; unresolved gaps: none"
    );
    assert!(row(&summary, "  attachment").starts_with("  attachment: complete;"));
}

fn gap(seq: u64, dimension: &str, begin: &str, end: Value, impact: &str) -> String {
    line(
        seq,
        "coverage_gap",
        json!({
            "target_id": null,
            "backend": "kcrypto",
            "dimension": dimension,
            "reason": "loader_state_unknown",
            "begin_ns": begin,
            "end_ns": end,
            "impact": impact,
            "omitted_count": null,
        }),
    )
}

#[test]
fn summary_of_a_stream_missing_a_named_gap_is_not_complete() {
    // The gap record itself was lost; only the end record still names it.
    let summary = summary_of(&(start(1) + &end(2, "PARTIAL", "validated", &["record:9"])));
    assert_eq!(
        row(&summary, "damaged"),
        "damaged: session_end names more unresolved gaps than the stream carries"
    );
    assert!(!summary.contains(": complete"), "{summary}");
}

#[test]
fn summary_of_lost_or_repeated_lines_is_not_complete() {
    let observed = |seq| gap(seq, "attribution", "1", json!("2"), "partial");
    let last = end(4, "PARTIAL", "validated", &["record:2", "record:3"]);
    let whole = start(1) + &observed(2) + &observed(3) + &last;
    assert!(!summary_of(&whole).contains("damaged"));
    let repeated = start(1) + &observed(2) + &observed(2) + &observed(3) + &last;
    let lost = start(1) + &observed(3) + &last;
    for stream in [lost, repeated] {
        let summary = summary_of(&stream);
        assert_eq!(
            row(&summary, "damaged"),
            "damaged: record numbers are not consecutive; lines were lost or repeated"
        );
        assert!(!summary.contains(": complete"), "{summary}");
    }
}

#[test]
fn summary_of_a_stream_without_its_beginning_is_not_complete() {
    let summary = summary_of(&end(2, "OBSERVED", "validated", &[]));
    assert_eq!(
        row(&summary, "damaged"),
        "damaged: the stream does not begin with session_start"
    );
    assert!(!summary.contains(": complete"), "{summary}");
}

#[test]
fn summary_of_records_after_session_end_is_not_complete() {
    let summary = summary_of(&(start(1) + &end(2, "OBSERVED", "validated", &[]) + &start(3)));
    assert_eq!(
        row(&summary, "damaged"),
        "damaged: records follow session_end"
    );
    assert!(!summary.contains(": complete"), "{summary}");
}

#[test]
fn summary_shows_an_open_gap_as_open() {
    let stream = start(1)
        + &gap(2, "attachment", "700", Value::Null, "partial")
        + &gap(3, "attribution", "100", json!("200"), "unknown")
        + &gap(4, "attribution", "300", Value::Null, "unknown")
        + &end(
            5,
            "PARTIAL",
            "validated",
            &["record:2", "record:3", "record:4"],
        );
    let summary = summary_of(&stream);
    assert_eq!(
        row(&summary, "  attachment"),
        "  attachment: partial; 1 gap from 700ns, no recorded end"
    );
    // One closed gap must not put an end on the other.
    assert_eq!(
        row(&summary, "  attribution"),
        "  attribution: unknown; 2 gaps from 100ns, no recorded end"
    );
}

#[test]
fn summary_counts_records_it_cannot_classify() {
    let odd_phase = json!({
        "observation_id": "observation:1", "target_id": null, "implementation_id": null,
        "backend": "kcrypto", "boundary": "api", "phase": "Returned",
        "call_kind": "operation", "operation_class": "encrypt", "outcome": "success",
        "native_namespace": "kcrypto", "native_operation": "encrypt",
        "native_result": "0", "duration_ns": null,
        "algorithm": {"safe_native_name": null, "canonical_id": null, "resolution": "unknown"},
    });
    let stream = start(1)
        + &line(2, "operation_observation", odd_phase)
        + &line(3, "operation_observed", json!({}))
        + &end(4, "OBSERVED", "validated", &[]);
    let summary = summary_of(&stream);
    assert_eq!(
        row(&summary, "not shown"),
        "not shown: 2 records with a kind or phase this summary does not cover"
    );
    let known = summary_of(&(start(1) + &end(2, "OBSERVED", "validated", &[])));
    assert!(!known.contains("not shown"), "{known}");
}

/// Escape, bidi override, isolate, line separator and zero-width space.
const HOSTILE: &str = "a\u{1b}[2Jb\u{202e}c\u{2066}d\u{2028}e\u{200b}f";

fn assert_printable(text: &str) {
    for c in ['\u{1b}', '\u{202e}', '\u{2066}', '\u{2028}', '\u{200b}'] {
        assert!(!text.contains(c), "{:?} reached {text:?}", c);
    }
}

#[test]
fn summary_never_prints_control_or_bidi_characters_from_the_file() {
    let mut snapshot = json!({
        "target_id": null, "backend": "kcrypto", "implementation_id": null, "unit": "calls",
        "count": "1", "count_integrity": HOSTILE, "begin_ns": "0", "end_ns": "1",
        "final": true, "barrier_status": "validated", "event_integrity": HOSTILE,
    });
    snapshot["unit"] = json!("operations");
    let stream = start(1)
        + &gap(2, "attachment", "0", json!("1"), HOSTILE)
        + &gap(3, HOSTILE, "0", json!("1"), "partial")
        + &line(4, "aggregate_snapshot", snapshot)
        + &end(5, HOSTILE, HOSTILE, &["record:2", "record:3"]);
    assert_printable(&summary_of(&stream));
}

#[test]
fn findings_never_print_control_or_bidi_characters_from_the_file() {
    let mut wrong_schema: Value = serde_json::from_str(&start(1)).expect("record");
    wrong_schema["schema"] = json!(HOSTILE);
    wrong_schema["session_id"] = json!(HOSTILE);
    let stream = format!("{HOSTILE}\n{{\"kind\": \"{HOSTILE}\n{wrong_schema}\n");
    let findings = validate_str(&stream, SCHEMA);
    assert!(findings.len() >= 4, "{findings:?}");
    for finding in findings {
        assert_printable(&finding.to_string());
    }
}

#[test]
fn a_wrong_schema_finding_stays_short() {
    let mut record: Value = serde_json::from_str(&start(1)).expect("record");
    record["schema"] = json!("x".repeat(100_000));
    let findings = validate_str(&format!("{record}\n"), SCHEMA);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].to_string().len() < 400);
}
