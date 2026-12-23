// SPDX-License-Identifier: GPL-3.0-or-later
//! A JSON object that names one key twice has no single meaning: readers
//! keep the first value, the last, or both. KryProbe never writes one, so
//! no stored format may be accepted with one.

use kryprobe_report::validate::{
    api_return_session_v1, validate_lifecycle_session, workload_v1, workload_v2,
};
use kryprobe_report::{report_from_bytes, validate_str};

/// `text` with `"key":value,` inserted before the key's last occurrence.
/// A last-wins parser still sees the original document.
fn repeat_key(text: &str, key: &str, value: &str) -> String {
    let at = text
        .rfind(&format!("\"{key}\""))
        .unwrap_or_else(|| panic!("no key {key}"));
    format!("{}\"{key}\":{value},{}", &text[..at], &text[at..])
}

#[test]
fn event_stream_refuses_a_repeated_key() {
    let schema = include_bytes!("../../../schemas/event-v0.schema.json");
    let stream = include_str!("goldens/writer_v0.jsonl");
    assert!(validate_str(stream, schema).is_empty());
    // The other verdict is what a first-wins reader would report.
    let repeated = repeat_key(stream, "verdict", "\"OBSERVED\"");
    let findings = validate_str(&repeated, schema);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].to_string().contains("names one key twice"),
        "{}",
        findings[0]
    );
}

#[test]
fn lifecycle_session_refuses_a_repeated_key() {
    let stream = include_str!("../../kryprobe-cli/tests/goldens/lifecycle_session.jsonl");
    assert!(validate_lifecycle_session(stream).is_empty());
    let repeated = repeat_key(stream, "verdict", "\"clean\"");
    assert!(!validate_lifecycle_session(&repeated).is_empty());
}

#[test]
fn workload_reports_refuse_a_repeated_key() {
    let v2 = include_str!("fixtures/workload-v2/partial-capture.json");
    assert!(report_from_bytes(v2.as_bytes()).is_ok());
    let repeated = repeat_key(v2, "calls", "\"0\"");
    assert!(report_from_bytes(repeated.as_bytes()).is_err());
    assert!(workload_v2::validate_bytes(repeated.as_bytes()).is_err());

    let v1 = include_str!("../../../tests/fixtures/workload_report_v1_sample.json");
    assert!(workload_v1::validate_bytes(v1.as_bytes()).is_ok());
    let repeated = repeat_key(v1, "calls", "\"0\"");
    assert!(workload_v1::validate_bytes(repeated.as_bytes()).is_err());
}

#[test]
fn api_return_session_refuses_a_repeated_key() {
    let session = include_str!("../../../tests/fixtures/p2g/p2g-integrity.json");
    assert_eq!(
        api_return_session_v1::validate_bytes(session.as_bytes()),
        Ok(())
    );
    let repeated = repeat_key(session, "state", "\"failed\"");
    assert!(api_return_session_v1::validate_bytes(repeated.as_bytes()).is_err());
}
