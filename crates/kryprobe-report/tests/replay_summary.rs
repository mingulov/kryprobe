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
    let summary = summary_of(&(start(1) + &end(3, "PARTIAL", "validated", &["record:2"])));
    assert_eq!(
        row(&summary, "damaged"),
        "damaged: session_end names more unresolved gaps than the stream carries"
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
