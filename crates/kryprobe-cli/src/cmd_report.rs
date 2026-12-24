// SPDX-License-Identifier: GPL-3.0-or-later
//! `report`: validate a stream, then render its summary (exit 0, 2, or
//! 3 when the stored session is partial or cut short);
//! plus `report --system`: one live capture rendered human or JSON
//! (exit 0 complete, 3 partial, 4 unusable, 1 internal).
//!
//! M1 adds the typed workload report on both sides: live workload
//! mode renders it from capture, and `report FILE` replays stored
//! `workload-report-v2` bytes identically (no host queries) or
//! renders legacy v1 reports with their limitations.

use crate::args::{FilterArgs, ReportFormat};
use crate::args_sub::{output_paths_dependent, same_output_file};
use crate::live::{
    DEFAULT_TICK_MS, LIVE_SOURCE, LiveConfig, LiveError, LiveOutcome, emit_stdout_text,
    run_live_capture, run_live_capture_with_canary,
};
use crate::request_filter::{
    EVIDENCE_VERSION, apply_request_filter, context_filter, push_filter_counters,
};
use crate::selftest_filter::{self, SelftestExclusion};
use crate::workload::{
    WorkloadFinishOpts, finish_workload_report, precheck_metadata_file, render_workload_text,
    workload_exit_code,
};
use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;
use kryprobe_privilege::kcrypto_lifecycle::sensor::EnrichmentStatus;
use kryprobe_report::workload::{
    GroupBy, WindowState, WorkloadWindow, render_legacy_v1, render_window_line, report_from_bytes,
};
use kryprobe_report::{
    ApiReturnSession, ApiTerminalState, KCRYPTO_LIFECYCLE_SESSION_V1, KCRYPTO_LIFECYCLE_V1,
    KCRYPTO_LIFECYCLE_V2, ReportError, SessionWriteError, SessionWriter, lifecycle_payload,
    write_str_atomic,
};
use std::io::{BufRead, Read, Write};
use std::path::Path;

/// Default live window when `--duration` is absent (brief-exact).
const DEFAULT_REPORT_SECS: u64 = 60;

/// `report FILE` sniff budget: the first-non-blank-line prefix
/// (leading blanks replayed verbatim + first line with terminator)
/// never exceeds the streaming line cap plus the newline probe.
/// Exhaustion before a non-blank line completes routes Legacy — the
/// reader replays the prefix and fails closed on the overlong line
/// itself (`line too large`, exit 2, empty stdout).
const SNIFF_BUDGET: usize = kryprobe_report::MAX_VALIDATE_LINE_BYTES + 2;

/// Saved-human interruption marker (v0.4.0 B3): a cmd_report-owned
/// suffix for saved human surfaces (live `--out` human text and
/// replayed interrupted reports) — never in the shared workload
/// renderers, whose bytes do not depend on the interruption.
const INTERRUPTED_WINDOW_LINE: &str = "window: interrupted (partial window)\n";

/// `report FILE` dispatch: the first non-blank line's exact
/// `schema` marker routes to its typed reader; anything else defers
/// to the whole-doc probe, then the legacy streaming path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SniffClass {
    /// `kryprobe.kcrypto.lifecycle-session/v1`: lifecycle replay.
    Lifecycle,
    /// `kryprobe.event/v0`: legacy streaming reader.
    EventV0,
    /// `kryprobe.workload-report.v1`: declared workload doc.
    WorkloadV1,
    /// `kryprobe.workload-report.v2`: declared workload doc.
    WorkloadV2,
    /// `kryprobe.workload-report.v3`: declared workload doc.
    WorkloadV3,
    /// `kryprobe.workload-report.v4`: declared workload doc.
    WorkloadV4,
    /// Native final-route readiness workload.
    WorkloadV5,
    /// `kryprobe.intervals/v1`: interval capture.
    Intervals,
    /// `kryprobe.api-return-session/v1`: declared session doc.
    ApiSession(&'static str),
    /// No marker (unparsable line, missing schema, unknown id, EOF
    /// with only blanks, or sniff-budget exhaustion): the whole-doc
    /// probe decides, else the legacy stream.
    Other,
}

/// Short version tag for workload diagnostics (`v1`/`v2`/`v3`/`v4`).
fn workload_version_tag(class: SniffClass) -> &'static str {
    match class {
        SniffClass::WorkloadV1 => "v1",
        SniffClass::WorkloadV2 => "v2",
        SniffClass::WorkloadV3 => "v3",
        SniffClass::WorkloadV4 => "v4",
        SniffClass::WorkloadV5 => "v5",
        _ => "v2",
    }
}

/// Per-version workload-document budget (v1 shares the v2 budget —
/// it has no codec const of its own; the old whole-file peek used
/// the same bound for every version).
fn workload_doc_budget(class: SniffClass) -> usize {
    match class {
        SniffClass::WorkloadV3 => kryprobe_core::workload::MAX_REPORT_V3_BYTES,
        SniffClass::WorkloadV4 | SniffClass::WorkloadV5 => {
            kryprobe_core::workload::MAX_REPORT_V4_BYTES
        }
        _ => kryprobe_core::workload::MAX_REPORT_V2_BYTES,
    }
}

/// Whole-doc probe budget for UNDECLARED streams: the largest codec
/// budget, so no doc version is cut early (equal today; the
/// routed codec re-checks its own bound before parsing).
fn undecided_doc_budget() -> usize {
    kryprobe_core::workload::MAX_REPORT_V2_BYTES
        .max(kryprobe_core::workload::MAX_REPORT_V3_BYTES)
        .max(kryprobe_core::workload::MAX_REPORT_V4_BYTES)
}

/// The whole-doc `schema` marker, when the buffered doc carries a
/// workload id (the authoritative route — the first line only
/// declares; the doc decides).
fn workload_schema_of(value: &serde_json::Value) -> Option<SniffClass> {
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(schema) if schema == kryprobe_report::validate::workload_v1::SCHEMA_ID => {
            Some(SniffClass::WorkloadV1)
        }
        Some(schema) if schema == kryprobe_report::validate::workload_v2::SCHEMA_ID => {
            Some(SniffClass::WorkloadV2)
        }
        Some(schema) if schema == kryprobe_report::validate::workload_v3::SCHEMA_ID => {
            Some(SniffClass::WorkloadV3)
        }
        Some(kryprobe_report::validate::workload_v4::SCHEMA_ID) => Some(SniffClass::WorkloadV4),
        Some(kryprobe_report::validate::workload_v4::FINAL_SCHEMA_ID) => {
            Some(SniffClass::WorkloadV5)
        }
        _ => None,
    }
}

/// Classifies one raw first-non-blank line (terminator included or
/// not): an exact schema-id match routes, anything else defers.
fn classify_first_line(line: &[u8]) -> SniffClass {
    if kryprobe_report::intervals::starts_stream(line) {
        return SniffClass::Intervals;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
        return SniffClass::Other;
    };
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(
            kryprobe_report::KCRYPTO_LIFECYCLE_SESSION_V1
            | kryprobe_report::KCRYPTO_LIFECYCLE_SESSION_V2,
        ) => SniffClass::Lifecycle,
        Some(schema) if schema == kryprobe_report::EVENT_SCHEMA_V0 => SniffClass::EventV0,
        Some(schema) if schema == kryprobe_report::validate::workload_v1::SCHEMA_ID => {
            SniffClass::WorkloadV1
        }
        Some(schema) if schema == kryprobe_report::validate::workload_v2::SCHEMA_ID => {
            SniffClass::WorkloadV2
        }
        Some(schema) if schema == kryprobe_report::validate::workload_v3::SCHEMA_ID => {
            SniffClass::WorkloadV3
        }
        Some(kryprobe_report::validate::workload_v4::SCHEMA_ID) => SniffClass::WorkloadV4,
        Some(kryprobe_report::validate::workload_v4::FINAL_SCHEMA_ID) => SniffClass::WorkloadV5,
        Some(kryprobe_report::validate::api_return_session_v1::SCHEMA_ID) => {
            SniffClass::ApiSession("v1")
        }
        Some(kryprobe_report::validate::api_return_session_v1::FINAL_SCHEMA_ID) => {
            SniffClass::ApiSession("v2")
        }
        _ => SniffClass::Other,
    }
}

/// ASCII blank probe over one raw sniff line (terminator included):
/// spaces, tabs, and carriage returns around the newline carry no
/// record.
fn is_blank_line(line: &[u8]) -> bool {
    line.iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
}

/// Single-open prefix sniff: consumes leading blank lines verbatim
/// plus the first non-blank line (terminator retained) up to
/// [`SNIFF_BUDGET`] bytes, then classifies. Returns the retained
/// prefix — every downstream route replays it first, so no byte is
/// ever lost or re-read. I/O failure refuses with its detail.
fn sniff_report_stream(reader: &mut impl BufRead) -> Result<(Vec<u8>, SniffClass), String> {
    let mut prefix = Vec::new();
    loop {
        if prefix.len() >= SNIFF_BUDGET {
            return Ok((prefix, SniffClass::Other));
        }
        let mut line = Vec::new();
        let allowance = (SNIFF_BUDGET - prefix.len()) as u64 + 1;
        match reader.by_ref().take(allowance).read_until(b'\n', &mut line) {
            Ok(0) => return Ok((prefix, SniffClass::Other)),
            Ok(_) => {}
            Err(err) => return Err(err.to_string()),
        }
        // Complete when the newline landed or EOF cut the read short
        // (unterminated last line); a full allowance without a
        // newline means the line continues past budget.
        let complete = line.ends_with(b"\n") || (line.len() as u64) < allowance;
        prefix.extend_from_slice(&line);
        if !complete {
            return Ok((prefix, SniffClass::Other));
        }
        if is_blank_line(&line) {
            continue;
        }
        let class = classify_first_line(&line);
        return Ok((prefix, class));
    }
}

/// Drains `prefix + rest` up to `cap + 1` bytes: the buffered bytes
/// plus whether the stream exceeded the cap (rest pending) or hit
/// EOF (rest exhausted). I/O failure refuses with its detail.
fn buffer_report_prefix(
    prefix: Vec<u8>,
    reader: &mut impl BufRead,
    cap: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut buf = prefix;
    if buf.len() > cap {
        return Ok((buf, true));
    }
    let allowance = (cap - buf.len()) as u64 + 1;
    if let Err(err) = reader.by_ref().take(allowance).read_to_end(&mut buf) {
        return Err(err.to_string());
    }
    let over_budget = buf.len() > cap;
    Ok((buf, over_budget))
}

/// Fail-closed unreadable listing (exit 2, empty stdout): the exact
/// historical shape, used for open/sniff/buffer I/O failures alike.
fn unreadable_report(file: &Path, detail: impl std::fmt::Display, stderr: &mut dyn Write) -> i32 {
    let _ = writeln!(stderr, "report: 1 finding(s) in {}:", file.display());
    let _ = writeln!(stderr, "  unreadable stream: {detail}");
    2
}

/// Runs `report`: findings (or an unreadable file) exit 2 with detail.
///
/// Single-open: the handle below serves the sniff AND the routed
/// reader (the consumed prefix replays via `Chain`) — never
/// reopened, so pipes (`/dev/stdin`) replay exactly like files and
/// the peek-then-reread TOCTOU window is closed by construction.
/// There is no `-` stdin spelling; `/dev/stdin` is the pipe path.
///
/// Ordered sniff on the first non-blank line: (1) lifecycle-session
/// → lifecycle replay over the chain (total size irrelevant);
/// (2) event-v0 → legacy streaming reader; (3) workload v1/v2/v3/v4
/// marker → declared workload doc over the chain (past 1 MiB the
/// codec's `TooLarge` refuses, exit 2); (4) anything else buffers
/// prefix+rest up to 1 MiB+1 — EOF in budget with a single JSON
/// value carrying a workload marker replays, everything else
/// streams legacy over the chain.
///
/// Stored workload reports replay through the common typed report
/// (render + 0/3 on the stored evidence — complete is 0, named gaps
/// are 3), v1 docs render their stored partition plus limitations
/// (3) or refuse (2).
pub fn run(file: &Path, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let handle = match std::fs::File::open(file) {
        Ok(handle) => handle,
        Err(err) => return unreadable_report(file, err, stderr),
    };
    let mut reader = std::io::BufReader::new(handle);
    let (prefix, class) = match sniff_report_stream(&mut reader) {
        Ok(sniffed) => sniffed,
        Err(detail) => return unreadable_report(file, detail, stderr),
    };
    match class {
        SniffClass::Lifecycle => run_report_file_lifecycle(
            std::io::Cursor::new(prefix).chain(reader),
            file,
            stdout,
            stderr,
        ),
        SniffClass::EventV0 => run_report_file_legacy(
            std::io::Cursor::new(prefix).chain(reader),
            file,
            stdout,
            stderr,
        ),
        SniffClass::WorkloadV1
        | SniffClass::WorkloadV2
        | SniffClass::WorkloadV3
        | SniffClass::WorkloadV4
        | SniffClass::WorkloadV5 => {
            run_report_file_declared_workload(prefix, reader, class, file, stdout, stderr)
        }
        SniffClass::ApiSession(tag) => {
            run_report_file_declared_session(prefix, reader, Some(tag), file, stdout, stderr)
        }
        SniffClass::Intervals => run_report_file_intervals(
            std::io::Cursor::new(prefix).chain(reader),
            file,
            stdout,
            stderr,
        ),
        SniffClass::Other => run_report_file_undecided(prefix, reader, file, stdout, stderr),
    }
}

/// Checks an interval capture and adds up its finished intervals. Exit 3
/// when something is known to be missing or the capture has no end.
fn run_report_file_intervals(
    reader: impl BufRead,
    file: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let summary = match kryprobe_report::intervals::IntervalSummary::read(reader) {
        Ok(summary) => summary,
        Err(invalid) => {
            let _ = writeln!(stderr, "report: 1 finding(s) in {}:", file.display());
            let _ = writeln!(stderr, "  {invalid}");
            return 2;
        }
    };
    let written = stdout
        .write_all(summary.render().as_bytes())
        .and_then(|()| stdout.flush());
    if let Err(err) = written {
        let _ = writeln!(stderr, "report: cannot write standard output: {err}");
        return 1;
    }
    if summary.is_complete() { 0 } else { 3 }
}

/// Replays a declared workload doc (first-line marker): past its
/// budget the codec's `TooLarge` refuses (exit 2, never Legacy);
/// EOF in budget parses as one JSON value — a workload marker
/// replays, anything else (trailing bytes after the first-line
/// object, broken syntax, a doc without a workload marker)
/// refuses with the workload `Malformed` diagnostic on the
/// declared route (exit 2, empty stdout — never Legacy).
fn run_report_file_declared_workload(
    prefix: Vec<u8>,
    mut reader: impl BufRead,
    class: SniffClass,
    file: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let cap = workload_doc_budget(class);
    let (buf, over_budget) = match buffer_report_prefix(prefix, &mut reader, cap) {
        Ok(buffered) => buffered,
        Err(detail) => return unreadable_report(file, detail, stderr),
    };
    if over_budget {
        let detail = kryprobe_report::WorkloadDecodeError::TooLarge;
        let tag = workload_version_tag(class);
        if class == SniffClass::WorkloadV1 {
            let _ = writeln!(stderr, "report: workload-report-v1 refused: {detail}");
        } else {
            let _ = writeln!(stderr, "report: workload-report-{tag} invalid: {detail}");
        }
        return 2;
    }
    match kryprobe_report::strict_json::from_slice(&buf) {
        Ok(value) => match workload_schema_of(&value) {
            Some(SniffClass::WorkloadV1) => run_report_file_v1(&value, stdout, stderr),
            Some(found) => {
                run_report_file_workload(&buf, workload_version_tag(found), stdout, stderr)
            }
            // Unreachable in practice (the first line already
            // parsed as a workload object, so a single-value
            // buffer carries its marker) — but a marker-less doc
            // still refuses on the declared route, never Legacy.
            None => declared_workload_malformed(class, stderr),
        },
        Err(_) => declared_workload_malformed(class, stderr),
    }
}

/// Declared-route `Malformed` refusal (§5 ordered sniff (3) +
/// tie-break (c)): the first line declared a workload schema but
/// the buffered bytes are not a single JSON workload value —
/// refuse on the declared route (exit 2, empty stdout) with the
/// workload decoder's input-free diagnostic. Never Legacy.
fn declared_workload_malformed(class: SniffClass, stderr: &mut dyn Write) -> i32 {
    let detail = kryprobe_report::WorkloadDecodeError::Malformed;
    if class == SniffClass::WorkloadV1 {
        let _ = writeln!(stderr, "report: workload-report-v1 refused: {detail}");
    } else {
        let tag = workload_version_tag(class);
        let _ = writeln!(stderr, "report: workload-report-{tag} invalid: {detail}");
    }
    2
}

/// Read one session, bounded even when the sniff recognized a canonical
/// producer preamble but has not yet seen the top-level version after rows.
/// A prefix only selects the allocation budget. It never validates a document.
fn run_report_file_declared_session(
    prefix: Vec<u8>,
    mut reader: impl BufRead,
    declared: Option<&str>,
    file: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let (buf, over_budget) = match buffer_report_prefix(
        prefix,
        &mut reader,
        kryprobe_report::validate::api_return_session_v1::MAX_API_RETURN_SESSION_BYTES,
    ) {
        Ok(buffered) => buffered,
        Err(detail) => return unreadable_report(file, detail, stderr),
    };
    let label = match declared {
        Some("v1") => "api-return-session-v1",
        Some("v2") => "api-return-session-v2",
        _ => "api-return-session",
    };
    if over_budget {
        let _ = writeln!(
            stderr,
            "report: {label} invalid: session exceeds 67108864 bytes"
        );
        return 2;
    }
    // Drop the sniff value before the typed codec re-validates the document.
    let version = kryprobe_report::strict_json::from_slice(&buf)
        .ok()
        .and_then(|value| api_session_schema_of(&value));
    match version {
        Some(tag) if declared.is_none_or(|expected| expected == tag) => {
            run_report_file_api_session(&buf, tag, stdout, stderr)
        }
        _ => {
            let _ = writeln!(
                stderr,
                "report: {label} invalid: not a single JSON session value"
            );
            2
        }
    }
}

/// The whole-doc session marker, when the buffered doc carries the
/// api-return-session/v1 id (the authoritative route — the first
/// line only declares; the doc decides).
fn api_session_schema_of(value: &serde_json::Value) -> Option<&'static str> {
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(kryprobe_report::validate::api_return_session_v1::SCHEMA_ID) => Some("v1"),
        Some(kryprobe_report::validate::api_return_session_v1::FINAL_SCHEMA_ID) => Some("v2"),
        _ => None,
    }
}

/// Replays stored session/v1 bytes: validates, then emits the
/// canonical stored JSON (replay preserves rows and receipts —
/// byte replay, not a human render, which P2D owns). Exit 0 on a
/// complete terminal, 3 on interrupted/failed evidence (mirrors
/// the workload gaps convention), 2 when the bytes are invalid.
fn run_report_file_api_session(
    bytes: &[u8],
    tag: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let session = match kryprobe_report::ApiReturnSession::from_bytes(bytes) {
        Ok(session) => session,
        Err(detail) => {
            let _ = writeln!(stderr, "report: api-return-session-{tag} invalid: {detail}");
            return 2;
        }
    };
    let canonical = match session.to_json_bytes() {
        Ok(canonical) => canonical,
        Err(detail) => {
            let _ = writeln!(stderr, "report: api-return-session-{tag} invalid: {detail}");
            return 2;
        }
    };
    let mut text = String::from_utf8(canonical).unwrap_or_default();
    text.push('\n');
    let code = match session.terminal.state {
        ApiTerminalState::Complete => 0,
        ApiTerminalState::Interrupted | ApiTerminalState::Failed => 3,
    };
    emit_stdout_text(stdout, stderr, "report", &text, code)
}

/// Whether one live outcome validates as `complete` (P2D finding-1
/// join): uninterrupted, no missing coverage dimensions, AND no
/// failed/interrupted session/v1 terminal. A terminally-failed
/// session never validates no matter what `live_since` was emitted —
/// the v1 terminal joins the verdict explicitly (a counted-set
/// who/agg mismatch fails v1 without poisoning coverage, so the
/// coverage gate alone cannot carry this). Shared by the JSON
/// `verdict.status` and the live exit code below.
fn live_validated(outcome: &LiveOutcome) -> bool {
    if outcome.interrupted
        || !kryprobe_report::live_render::trailer_dims(&outcome.coverage).is_empty()
    {
        return false;
    }
    outcome
        .api_session
        .as_ref()
        .is_none_or(|session| session.terminal.state == ApiTerminalState::Complete)
}

/// One live outcome's human `WINDOW` window: `interrupted` when a signal
/// cut it or the live-checked session failed (a full-length window reads
/// `complete` even when coverage is partial — validation rides the
/// verdict/exit, not the state), durations and stop reason ride the capture facts (an
/// absent window renders `unknown`/`none` — never fabricated).
pub(crate) fn live_window_of(outcome: &LiveOutcome) -> WorkloadWindow {
    let window = outcome.capture_window.as_ref();
    WorkloadWindow {
        state: if outcome.interrupted || outcome.closing_failure().is_some() {
            WindowState::Interrupted
        } else {
            WindowState::Complete
        },
        requested_duration_ns: window.and_then(|w| w.requested_duration_ns),
        actual_duration_ns: window.and_then(|w| w.actual_duration_ns),
        stop_reason: window.and_then(|w| w.stop_reason.clone()),
    }
}

/// Renders the `--exclude-selftest` totals line: excluded rows/calls
/// plus the `raw = visible + excluded` identity over the keyed who
/// population. The totals are pre-submitter-selection (a later PID,
/// UID, or comm selector can hide more rows — P2D fix1, tier-2
/// finding 4). P2W: the flag requires the gate, so an ungated
/// render never reaches this line (the finish refuses first —
/// nothing proven means nothing hid, loudly).
fn render_excluded_line(totals: &SelftestExclusion) -> String {
    format!(
        "excluded selftest: rows={} calls={} (raw {} = visible {} + excluded {}; pre-submitter-selection)\n",
        totals.excluded_rows,
        totals.excluded_calls,
        totals.raw_who_calls,
        totals.visible_who_calls,
        totals.excluded_calls,
    )
}

/// Resolves an undeclared stream: buffers prefix+rest up to 1 MiB+1
/// — EOF in budget with a single JSON value carrying a workload or
/// session marker replays, everything else streams legacy over the
/// chain (bounded line reads, no size cap on streams). A pretty
/// workload doc past 1 MiB lands here: its diagnostic is the legacy
/// one, which differs from `TooLarge` (documented in
/// `commands.md`). Compact API sessions with an explicit version-first
/// marker or the actual producer preamble get the separate session budget.
fn run_report_file_undecided(
    prefix: Vec<u8>,
    mut reader: impl BufRead,
    file: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let (buf, over_budget) = match buffer_report_prefix(prefix, &mut reader, undecided_doc_budget())
    {
        Ok(buffered) => buffered,
        Err(detail) => return unreadable_report(file, detail, stderr),
    };
    if over_budget {
        let declared = session_prefix_tag(&buf);
        if declared.is_some() || canonical_session_preamble(&buf) {
            return run_report_file_declared_session(buf, reader, declared, file, stdout, stderr);
        }
        return run_report_file_legacy(
            std::io::Cursor::new(buf).chain(reader),
            file,
            stdout,
            stderr,
        );
    }
    let first_line = buf
        .split_inclusive(|byte| *byte == b'\n')
        .find(|line| !is_blank_line(line))
        .unwrap_or_default();
    if let Some(schema) = unknown_format(first_line).or_else(|| unknown_format(&buf)) {
        let _ = writeln!(
            stderr,
            "report: {} has the format {}, which KryProbe {} does not know. It may come from \
             a newer version",
            file.display(),
            kryprobe_report::sanitize_cell(&schema),
            env!("CARGO_PKG_VERSION"),
        );
        return 2;
    }
    match kryprobe_report::strict_json::from_slice(&buf) {
        Ok(value) => match workload_schema_of(&value) {
            Some(SniffClass::WorkloadV1) => run_report_file_v1(&value, stdout, stderr),
            Some(found) => {
                run_report_file_workload(&buf, workload_version_tag(found), stdout, stderr)
            }
            None => match api_session_schema_of(&value) {
                Some(tag) => run_report_file_api_session(&buf, tag, stdout, stderr),
                None => match finished_output(&value) {
                    Some(what) => {
                        let _ = writeln!(
                            stderr,
                            "report: {} is the output of {what}. It is already a finished \
                             report and cannot be read back; use a JSON tool such as jq",
                            file.display()
                        );
                        2
                    }
                    None => run_report_file_legacy(std::io::Cursor::new(buf), file, stdout, stderr),
                },
            },
        },
        Err(_) => run_report_file_legacy(std::io::Cursor::new(buf), file, stdout, stderr),
    }
}

/// The name of a KryProbe format that this version cannot read. Without this,
/// a file of a newer version looks damaged.
fn unknown_format(json: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(json).ok()?;
    let schema = value.get("schema")?.as_str()?;
    let known = schema == kryprobe_report::EVENT_SCHEMA_V0
        || workload_schema_of(&value).is_some()
        || api_session_schema_of(&value).is_some()
        || finished_output(&value).is_some();
    (schema.starts_with("kryprobe") && !known).then(|| schema.to_owned())
}

/// KryProbe's own JSON documents that are results, not captures. Without
/// this, the reader is told that keys of an unrelated format are missing.
fn finished_output(value: &serde_json::Value) -> Option<&'static str> {
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(schema) if schema.starts_with("kryprobe/library-entry-counts/") => {
            Some("library-counts")
        }
        Some(schema) if schema.starts_with("kryprobe.rng-reference/") => {
            Some("report --compare-rng-reference")
        }
        None if value.get("observations").is_some() && value.get("capture_window").is_some() => {
            Some("report --format json")
        }
        _ => None,
    }
}

/// Also recognize explicit schema-first compact API-session documents.
fn session_prefix_tag(buf: &[u8]) -> Option<&'static str> {
    if buf.starts_with(br#"{"schema":"kryprobe.api-return-session/v1""#) {
        Some("v1")
    } else if buf.starts_with(br#"{"schema":"kryprobe.api-return-session/v2""#) {
        Some("v2")
    } else {
        None
    }
}

/// The compact writer sorts object keys: `interval`, `readiness`, `rows`,
/// *then* `schema`. Its validated metadata has fixed-size fields and at
/// most a 256-byte failure reason (at most 1,536 JSON-escaped bytes).
/// Parse just the first two values, never scan rows or search nested text.
/// A lookalike still must pass the whole-document schema and typed codec.
fn canonical_session_preamble(bytes: &[u8]) -> bool {
    fn member<'a>(bytes: &'a [u8], marker: &[u8]) -> Option<(serde_json::Value, &'a [u8])> {
        let rest = bytes.strip_prefix(marker)?;
        let mut values =
            serde_json::Deserializer::from_slice(rest).into_iter::<serde_json::Value>();
        let value = values.next()?.ok()?;
        Some((value, &rest[values.byte_offset()..]))
    }
    let prefix = &bytes[..bytes.len().min(4096)];
    let Some((interval, tail)) = member(prefix, br#"{"interval":"#) else {
        return false;
    };
    if interval.get("clock").and_then(serde_json::Value::as_str) != Some("monotonic_boot") {
        return false;
    }
    let Some((readiness, rows)) = member(tail, br#","readiness":"#) else {
        return false;
    };
    rows.starts_with(br#","rows":["#)
        && readiness
            .get("counted_family")
            .and_then(serde_json::Value::as_str)
            == Some("ahash")
        && readiness
            .get("counted_algorithm")
            .and_then(serde_json::Value::as_str)
            == Some("sha256")
}

/// Replays stored v2/v3/v4 bytes: invalid bytes exit 2 (nothing renders),
/// valid reports render exactly as live and exit on the stored
/// evidence. A stored interrupted window (v3) renders the
/// cmd_report-owned suffix and exits 3 even with otherwise-complete
/// coverage — replay describes stored coverage while the original
/// command's exit/stderr carried the stop reason. No host queries —
/// replay works after workloads exit.
fn run_report_file_workload(
    bytes: &[u8],
    version: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let report = match report_from_bytes(bytes) {
        Ok(report) => report,
        Err(err) => {
            let _ = writeln!(stderr, "report: workload-report-{version} invalid: {err}");
            return 2;
        }
    };
    let interrupted = report
        .window
        .as_ref()
        .is_some_and(|window| window.state == WindowState::Interrupted);
    let mut text = report.render_text();
    // The state-only suffix stays v3-only: v4 replays carry the
    // renderer's WINDOW line instead (never both suffixes).
    if interrupted && !report.version.carries_evidence() {
        text.push_str(INTERRUPTED_WINDOW_LINE);
    }
    emit_stdout_text(
        stdout,
        stderr,
        "report",
        &text,
        workload_exit_code(&report, interrupted),
    )
}

/// Renders a stored v1 doc: limitations always ride along (3), and
/// scoped v1 docs refuse (2 — the v1 evidence cannot answer a scope).
fn run_report_file_v1(
    value: &serde_json::Value,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match render_legacy_v1(value) {
        Ok(text) => emit_stdout_text(stdout, stderr, "report", &text, 3),
        Err(err) => {
            let _ = writeln!(stderr, "report: workload-report-v1 refused: {err}");
            2
        }
    }
}

/// Replays a lifecycle session over the single-open chain:
/// validates the whole stream, then renders the stored receipt +
/// coverage iff findings are empty (findings beat verdict). No
/// workload cap — lifecycle streams are bounded per line only.
/// Taxonomy: clean → stdout + exit 0, stderr silent; partial →
/// stdout + exit 3, stderr silent; truncated-verdict → stdout +
/// exit 2 + the truncation diagnostic; invalid (any finding,
/// including a missing receipt) → empty stdout + the findings
/// listing + exit 2.
fn run_report_file_lifecycle(
    reader: impl BufRead,
    file: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let (findings, replay) = kryprobe_report::validate_lifecycle_session_reader(reader);
    if !findings.is_empty() {
        let _ = writeln!(
            stderr,
            "report: {} finding(s) in {}:",
            findings.len(),
            file.display()
        );
        for finding in &findings {
            let _ = writeln!(stderr, "  {finding}");
        }
        return 2;
    }
    let Some(replay) = replay else {
        // Unreachable in practice (an empty finding list implies a
        // well-shaped receipt); fail closed without rendering.
        let _ = writeln!(
            stderr,
            "report: cannot render {}: incomplete pass",
            file.display()
        );
        return 2;
    };
    match replay.verdict() {
        kryprobe_report::LifecycleVerdict::Clean => {
            emit_stdout_text(stdout, stderr, "report", &replay.render_text(), 0)
        }
        kryprobe_report::LifecycleVerdict::Partial => {
            emit_stdout_text(stdout, stderr, "report", &replay.render_text(), 3)
        }
        kryprobe_report::LifecycleVerdict::Truncated => {
            let code = emit_stdout_text(stdout, stderr, "report", &replay.render_text(), 2);
            // The stored-truncation diagnostic rides only a
            // successful stdout emit — after a write failure
            // (exit 1) the render never landed, so claiming it
            // did would lie.
            if code != 1 {
                let _ = writeln!(
                    stderr,
                    "report: lifecycle-session truncated verdict: stored receipt reports truncation (stream validated; receipt rendered above)"
                );
            }
            code
        }
    }
}

/// The streaming JSONL path over an open reader: findings refuse (2), a
/// session that ended weaker than `OBSERVED` or never ended is partial
/// (3), like the live command that wrote it.
fn run_report_file_legacy(
    reader: impl BufRead,
    file: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let (findings, summary) = kryprobe_report::validate_and_render_reader_resolved(reader);
    if !findings.is_empty() {
        let _ = writeln!(
            stderr,
            "report: {} finding(s) in {}:",
            findings.len(),
            file.display()
        );
        for finding in &findings {
            let _ = writeln!(stderr, "  {finding}");
        }
        return 2;
    }
    match summary {
        Some(summary) => {
            let code = match summary.shortfall {
                Some(shortfall) => {
                    let _ = writeln!(stderr, "report: partial evidence: {shortfall}");
                    3
                }
                None => 0,
            };
            emit_stdout_text(stdout, stderr, "report", &summary.text, code)
        }
        // Unreachable in practice (`None` always rides an `Unreadable`
        // finding, handled above); fail closed without rendering.
        None => {
            let _ = writeln!(
                stderr,
                "report: cannot render {}: incomplete pass",
                file.display()
            );
            2
        }
    }
}

/// Renders one outcome as a single JSON doc plus a trailing newline:
/// brief-exact keys in brief order (`observations`, `coverage`,
/// `integrity`, `fence`, `fips`, `enrichment`, `verdict`,
/// `capture_window`, plus `excluded_selftest` under
/// `--exclude-selftest`), with the `doctor`-shaped verdict
/// `{status, missing}` plus the P2D `interrupted` word. Serialized
/// straight into one growing buffer
/// (M7: a `json!` map would sort the keys, and four `to_string`s plus
/// `format!` would peak at ~2× the doc size); byte-identical to the
/// piece-assembled form.
///
/// 1A-L15: the hand-placed braces stay by design — a `preserve_order`
/// `Map` would need the same 2× peak the streaming form avoids. The
/// `report_live.json` byte-exact golden plus the parse/key-order
/// tests fail on any unbalanced edit, so the braces are pinned
/// without a serializer.
///
/// 1A-M4: serialization failure is a defect `Err` (the caller exits
/// 1), never a panic — a future unserializable graph shape must not
/// turn a clean report (exit 0) into exit 101. Unreachable today
/// (the graph holds no floats or exotic map keys and `Vec` writes
/// never fail); the branches exist so the contract holds tomorrow.
/// Public calls redact sampled kernel stack IPs; only the private
/// explicit-opt-in path can render them.
pub fn render_report_json(outcome: &LiveOutcome) -> Result<String, String> {
    render_report_json_with_privacy(outcome, false, None)
}

fn render_report_json_with_privacy(
    outcome: &LiveOutcome,
    expose_stack_ips: bool,
    excluded: Option<SelftestExclusion>,
) -> Result<String, String> {
    let missing = kryprobe_report::live_render::trailer_dims(&outcome.coverage);
    let status = if live_validated(outcome) {
        "complete"
    } else {
        "partial"
    };
    // Lifecycle rows project to the standalone payload object
    // (validated, fail-closed): the report carries exactly the
    // schema keys (the six required under payload-v1, plus
    // submit-pinned evidence words under payload-v2 when
    // projected — tier-2 U2), never the live dispatch envelope.
    let mut observations = outcome.observations.clone();
    if !expose_stack_ips {
        crate::privacy::redact_stack_ips(&mut observations);
    }
    for obs in &mut observations {
        if let Some(projected) = kryprobe_report::lifecycle_payload(obs) {
            obs.backend_payload = projected?;
        }
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(b"{\"observations\":");
    serde_json::to_writer(&mut buf, &observations)
        .map_err(|err| format!("defect: observations do not serialize: {err}"))?;
    buf.extend_from_slice(b",\"coverage\":");
    serde_json::to_writer(&mut buf, &outcome.coverage)
        .map_err(|err| format!("defect: coverage does not serialize: {err}"))?;
    buf.extend_from_slice(b",\"integrity\":");
    serde_json::to_writer(&mut buf, &outcome.integrity)
        .map_err(|err| format!("defect: integrity does not serialize: {err}"))?;
    // D4.3: the terminal fence outcome rides the JSON report —
    // quiescent (with its completion stamp) / pending / null
    // (no kcrypto fence closed) — rendered evidence: removes the
    // disproven reason counters, upgrades no dimension status.
    buf.extend_from_slice(b",\"fence\":");
    match &outcome.fence {
        None => buf.extend_from_slice(b"null"),
        Some(crate::live::FenceState::Quiescent { fence_ns }) => {
            buf.extend_from_slice(b"{\"state\":\"quiescent\",\"fence_ns\":\"");
            buf.extend_from_slice(fence_ns.to_string().as_bytes());
            buf.extend_from_slice(b"\"}");
        }
        Some(crate::live::FenceState::Pending) => {
            buf.extend_from_slice(b"{\"state\":\"pending\"}");
        }
    }
    // D4.6: the host FIPS mode read at finalize rides the saved
    // report — enabled/disabled/unreadable, null where never read
    // (hand-fed outcomes). Evidence, never a coverage input.
    buf.extend_from_slice(b",\"fips\":");
    match &outcome.fips {
        None => buf.extend_from_slice(b"null"),
        Some(state) => {
            buf.extend_from_slice(b"\"");
            buf.extend_from_slice(state.as_str().as_bytes());
            buf.extend_from_slice(b"\"");
        }
    }
    // T07-R2-09: the ledger's enrichment verdict rides the JSON
    // report — available/unavailable/not-attempted, never dropped.
    buf.extend_from_slice(b",\"enrichment\":");
    match &outcome.enrichment {
        None => buf.extend_from_slice(b"null"),
        Some(EnrichmentStatus::Available { entries, truncated }) => {
            buf.extend_from_slice(b"{\"status\":\"available\",\"entries\":");
            buf.extend_from_slice(entries.to_string().as_bytes());
            buf.extend_from_slice(b",\"truncated\":");
            buf.extend_from_slice(truncated.to_string().as_bytes());
            buf.extend_from_slice(b"}");
        }
        Some(EnrichmentStatus::Unavailable { reason }) => {
            buf.extend_from_slice(b"{\"status\":\"unavailable\",\"reason\":");
            serde_json::to_writer(&mut buf, reason)
                .map_err(|err| format!("defect: enrichment does not serialize: {err}"))?;
            buf.extend_from_slice(b"}");
        }
    }
    buf.extend_from_slice(b",\"verdict\":{\"status\":\"");
    buf.extend_from_slice(status.as_bytes());
    buf.extend_from_slice(b"\",\"missing\":");
    serde_json::to_writer(&mut buf, &missing)
        .map_err(|err| format!("defect: verdict dims do not serialize: {err}"))?;
    // P2D: SIGINT is a verdict word (a clean partial and an
    // interrupted window both read `partial` + exit 3 — the
    // `interrupted` word plus `capture_window.stop_reason` tell
    // them apart).
    buf.extend_from_slice(b",\"interrupted\":");
    buf.extend_from_slice(outcome.interrupted.to_string().as_bytes());
    buf.extend_from_slice(b"}");
    // P2D capture window: mirrors the v4 window fields
    // (`requested_duration_ns`, `actual_duration_ns`, `stop_reason`;
    // u64-as-string like the v4 codec, null where never captured —
    // hand-fed fixtures render null, never zeros).
    buf.extend_from_slice(b",\"capture_window\":");
    match outcome.capture_window.as_ref() {
        None => buf.extend_from_slice(b"null"),
        Some(window) => {
            buf.extend_from_slice(b"{\"requested_duration_ns\":");
            match window.requested_duration_ns {
                None => buf.extend_from_slice(b"null"),
                Some(ns) => {
                    buf.extend_from_slice(b"\"");
                    buf.extend_from_slice(ns.to_string().as_bytes());
                    buf.extend_from_slice(b"\"");
                }
            }
            buf.extend_from_slice(b",\"actual_duration_ns\":");
            match window.actual_duration_ns {
                None => buf.extend_from_slice(b"null"),
                Some(ns) => {
                    buf.extend_from_slice(b"\"");
                    buf.extend_from_slice(ns.to_string().as_bytes());
                    buf.extend_from_slice(b"\"");
                }
            }
            buf.extend_from_slice(b",\"stop_reason\":");
            match window.stop_reason.as_deref() {
                None => buf.extend_from_slice(b"null"),
                Some(reason) => serde_json::to_writer(&mut buf, reason)
                    .map_err(|err| format!("defect: stop reason does not serialize: {err}"))?,
            }
            buf.extend_from_slice(b"}");
        }
    }
    // P2D: `--exclude-selftest` totals ride the doc they filter
    // (absent without the flag): excluded rows/calls plus the
    // `raw = visible + excluded` identity over the keyed who
    // population, so a filtered render stays auditable.
    // P2W: gated renders bind the doc to its raw session/v1 (the
    // `--session-out` bytes share the session id) and label the
    // observations all-session (terminal cumulatives — pre-live
    // included; measured claims live in the v1 measured rows, never
    // here). Absent without a gated session — ungated docs keep
    // their exact keys.
    if let Some(session) = outcome.api_session.as_ref() {
        buf.extend_from_slice(b",\"readiness\":{\"live_since_ns\":");
        match session.readiness.live_since_ns {
            None => buf.extend_from_slice(b"null"),
            Some(ns) => {
                buf.extend_from_slice(b"\"");
                buf.extend_from_slice(ns.to_string().as_bytes());
                buf.extend_from_slice(b"\"");
            }
        }
        buf.extend_from_slice(b",\"session_id\":");
        serde_json::to_writer(&mut buf, &session.session_id)
            .map_err(|err| format!("defect: session id does not serialize: {err}"))?;
        buf.extend_from_slice(b",\"scope\":\"all-session\"}");
    }
    if let Some(totals) = excluded {
        buf.extend_from_slice(b",\"excluded_selftest\":{");
        buf.extend_from_slice(b"\"excluded_rows\":");
        buf.extend_from_slice(totals.excluded_rows.to_string().as_bytes());
        buf.extend_from_slice(b",\"excluded_calls\":");
        buf.extend_from_slice(totals.excluded_calls.to_string().as_bytes());
        buf.extend_from_slice(b",\"raw_who_calls\":");
        buf.extend_from_slice(totals.raw_who_calls.to_string().as_bytes());
        buf.extend_from_slice(b",\"visible_who_calls\":");
        buf.extend_from_slice(totals.visible_who_calls.to_string().as_bytes());
        buf.extend_from_slice(b"}");
    }
    buf.extend_from_slice(b"}\n");
    String::from_utf8(buf).map_err(|err| format!("defect: report JSON is not UTF-8: {err}"))
}

/// Live window: explicit `--duration` or the 60s default.
fn report_window_secs(duration: Option<u64>) -> u64 {
    duration.unwrap_or(DEFAULT_REPORT_SECS)
}

/// Envelope filter populations (P6-N3): the session-envelope
/// coverage record's `unknown`/`filtered` under an active filter
/// (the CLI computes them from the filtered view; the exporter
/// stamps them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeFilter {
    /// Unknown population: lifecycle rows with an unknown terminal
    /// OR an unknown filter verdict (exact union — a row in both
    /// counts once).
    pub unknown: u64,
    /// Filtered population: requests failing a constraint on a
    /// known field (hidden from the rendered rows).
    pub filtered: u64,
}

/// Renders one lifecycle outcome as a versioned session-envelope
/// stream (T11/P6: start/config, validated observations, coverage,
/// terminal receipt — the validated replacement for the refused
/// lifecycle JSONL). Every row MUST project to payload-v1 (a
/// non-lifecycle row or an invalid projection refuses LOUD, never a
/// silent skip); the coverage record carries the outcome's exact
/// populations plus per-stage loss; the receipt is `clean` only when
/// the window was uninterrupted, the coverage contract held, and no
/// loss or unfinished work was counted. Without a filter the
/// coverage `unknown` is the driver's unknown-terminal count and
/// `filtered` is 0; under a filter both ride the envelope tallies.
///
/// Serialization failure is a defect `Err` (the caller exits 1),
/// never a panic — same contract as [`render_report_json`].
pub fn render_lifecycle_session(
    outcome: &LiveOutcome,
    profile: LifecycleProfile,
) -> Result<String, ReportError> {
    render_lifecycle_session_with_id(
        outcome,
        profile,
        &kryprobe_report::live_render::mint_live_session_id(),
        None,
    )
}

/// Session-envelope export under a caller-chosen session id: the
/// production path ([`render_lifecycle_session`]) mints a run-unique
/// id per export (P6-N4); tests and goldens pin a fixed id here so
/// the golden bytes stay deterministic while production never
/// repeats an identity. `envelope_filter` carries the filter
/// tallies when a CLI filter is active (`None` keeps the unfiltered
/// populations).
pub fn render_lifecycle_session_with_id(
    outcome: &LiveOutcome,
    profile: LifecycleProfile,
    session_id: &str,
    envelope_filter: Option<EnvelopeFilter>,
) -> Result<String, ReportError> {
    let totals = outcome
        .lifecycle_totals
        .as_ref()
        .ok_or(ReportError::MissingLifecycleTotals)?;
    let session = |err: SessionWriteError| match err {
        SessionWriteError::SerializeFailed { kind, detail } => {
            ReportError::SerializeFailed { kind, detail }
        }
        // Unreachable by construction: the call sequence below is
        // fixed (one start, observations, one coverage, one
        // receipt) and every projection pre-validates — but a
        // corrupt future must fail LOUD, never emit a torn stream.
        other => ReportError::SerializeFailed {
            kind: "session",
            detail: other.to_string(),
        },
    };
    // Project first (tier-2 U2): the stream pin versions the
    // envelope, so the payload version must be chosen before
    // session_start. Any enriched record pins the stream to
    // payload-v2 (envelope v2); bare six-key records upgrade by
    // const alone (still valid v2 — evidence words stay absent).
    let mut projected_records = Vec::new();
    for obs in &outcome.observations {
        let projected = match lifecycle_payload(obs) {
            Some(Ok(record)) => record,
            Some(Err(defect)) => {
                return Err(ReportError::UnprojectableRow { detail: defect });
            }
            None => {
                return Err(ReportError::UnprojectableRow {
                    detail: "not a lifecycle row".to_owned(),
                });
            }
        };
        projected_records.push(projected);
    }
    let payload_schema = if projected_records.iter().any(|record| {
        record.get("schema").and_then(serde_json::Value::as_str) == Some(KCRYPTO_LIFECYCLE_V2)
    }) {
        KCRYPTO_LIFECYCLE_V2
    } else {
        KCRYPTO_LIFECYCLE_V1
    };
    if payload_schema == KCRYPTO_LIFECYCLE_V2 {
        for record in &mut projected_records {
            if record.get("schema").and_then(serde_json::Value::as_str)
                == Some(KCRYPTO_LIFECYCLE_V1)
            {
                record["schema"] = serde_json::json!(KCRYPTO_LIFECYCLE_V2);
            }
        }
    }
    let mut writer = SessionWriter::new(session_id);
    writer
        .session_start(
            profile.as_str(),
            EVIDENCE_VERSION,
            KCRYPTO_LIFECYCLE_SESSION_V1,
            payload_schema,
        )
        .map_err(session)?;
    for record in &projected_records {
        writer.observation(record).map_err(session)?;
    }
    // P6-N3: without a filter the unknown population is the
    // driver's own unknown-terminal count and `filtered` is honestly
    // 0; under a filter both ride the envelope tallies (exact union
    // + exact filtered-out count from the filtered view).
    let (unknown, filtered) = match envelope_filter {
        Some(counts) => (counts.unknown, counts.filtered),
        None => (totals.unknown_terminals, 0),
    };
    writer
        .coverage(
            totals.admitted,
            totals.emitted,
            totals.unfinished,
            totals.loss_stages(),
            unknown,
            filtered,
        )
        .map_err(session)?;
    let clean = !outcome.interrupted
        && kryprobe_report::live_render::trailer_dims(&outcome.coverage).is_empty()
        && totals.loss_total() == 0
        && totals.unfinished == 0;
    if clean {
        writer
            .receipt(true, totals.admitted, totals.emitted, totals.unfinished)
            .map_err(session)?;
    } else {
        writer
            .receipt_partial(
                totals.admitted,
                totals.emitted,
                totals.unfinished,
                totals.loss_stages(),
            )
            .map_err(session)?;
    }
    Ok(writer.into_string())
}

/// Finishes a workload-mode live capture: serve metadata (bounded,
/// post-capture), assemble the typed report, render its text (human)
/// or bytes (`workload-json`) to `--out` (atomic) or stdout. Exit
/// follows the report evidence (0 complete, 3 named gaps); assembly
/// or render failures exit 1.
fn finish_report_workload(
    outcome: &LiveOutcome,
    opts: &WorkloadFinishOpts,
    format: ReportFormat,
    out: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    // Tier-2 P2W finding 2 (narrowed by M10): attribution
    // unavailable on a decided gated session (the post-finish
    // `KCTX` walk refused behind a pending/unproven fence — the
    // join only records fence-shaped refusals here). The failed v1
    // already persisted (the gated finish persists before
    // rendering), so this is an exit-3 diagnostic naming the
    // retained session and its historical `live_since` — never a
    // fabricated report, never the generic exit-4 path. The arm
    // additionally requires a NON-Complete retained terminal: a
    // Complete v1 beside a walk error never renders the
    // partial-with-complete shape — it falls through to the loud
    // missing-capture error below (exit 1), like a capture missing
    // with no attribution recorded at all. (Unreachable in
    // production — a pending fence fails the reconcile, so a
    // Complete terminal never pairs with a fence-shaped refusal —
    // but the gate holds regardless.) Without a retained session
    // the missing capture still errors below (exit 1).
    if outcome.workload_capture.is_none()
        && let (Some(session), Some(detail)) = (
            outcome.api_session.as_ref(),
            outcome.workload_attribution_error.as_ref(),
        )
        && session.terminal.state != ApiTerminalState::Complete
    {
        let _ = writeln!(
            stderr,
            "report: workload attribution unavailable ({detail}); session {} retained (live_since_ns={})",
            kryprobe_report::sanitize_cell(&session.session_id),
            session
                .readiness
                .live_since_ns
                .map_or_else(|| "none".to_owned(), |ns| ns.to_string()),
        );
        return 3;
    }
    let t_render = std::time::Instant::now();
    let finished = match finish_workload_report(outcome, opts) {
        Ok(finished) => finished,
        Err(err) => {
            let _ = writeln!(stderr, "report: {err}");
            return 1;
        }
    };
    let text = match format {
        ReportFormat::WorkloadJson => match finished.report.to_json_bytes() {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => {
                    let _ = writeln!(stderr, "report: workload report is not valid UTF-8");
                    return 1;
                }
            },
            Err(err) => {
                let _ = writeln!(stderr, "report: cannot encode workload report: {err}");
                return 1;
            }
        },
        // Human renders workload text in workload mode (the argument
        // layer refused json/jsonl pairings, so no other format
        // reaches here).
        _ => {
            let mut text = render_workload_text(outcome, &finished);
            // v0.4.0 B3: a saved workload-human report marks an
            // interrupted window — a cmd_report-owned suffix, never in
            // the shared renderer (`watch` stays byte-identical).
            // The suffix stays v3-only (tier-1 finding 5): v4 reports
            // already carry the renderer's WINDOW line.
            if outcome.interrupted && out.is_some() && !finished.report.version.carries_evidence() {
                text.push_str(INTERRUPTED_WINDOW_LINE);
            }
            text
        }
    };
    let code = workload_exit_code(&finished.report, outcome.interrupted);
    let code = emit_captured_text(out, &text, code, stdout, stderr);
    crate::live::emit_stop_line(outcome, t_render, stderr);
    code
}

/// Finishes a live capture: human tables, the JSON doc, or the
/// validated JSONL stream to `--out` (atomic) or stdout — the frozen
/// event-v0 envelope for aggregate outcomes, the versioned
/// lifecycle session envelope for lifecycle outcomes (the outcome
/// selects the envelope, never the caller); 0 when the coverage
/// contract held, 3 on gaps, 4/1 on [`LiveError`] via
/// [`LiveError::exit_code`], 1 when a JSONL export refuses a
/// non-wire-spellable row. An active CLI filter applies
/// post-ingestion first (P6-N3): filtered-out rows hide from every
/// format, tallies ride coverage + the FILTER line + the envelope.
/// `workload` carries the M1 view when workload mode is on (typed
/// report instead of the historical formats).
fn finish_report_live(
    result: Result<LiveOutcome, LiveError>,
    format: ReportFormat,
    out: Option<&Path>,
    filter: &FilterArgs,
    workload: Option<&WorkloadFinishOpts>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    finish_report_live_with_privacy(
        result, format, out, filter, workload, false, false, stdout, stderr,
    )
}

/// Crate-shared live finish (v0.5.0 boot capture renders the same
/// human/JSON/JSONL bytes to its boot directory — one renderer, not a
/// forked copy).
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_report_live_with_privacy(
    result: Result<LiveOutcome, LiveError>,
    format: ReportFormat,
    out: Option<&Path>,
    filter: &FilterArgs,
    workload: Option<&WorkloadFinishOpts>,
    expose_stack_ips: bool,
    exclude_selftest: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    // Defensive (tier-1 finding 2): the args layer refuses
    // `--exclude-selftest` with workload mode and jsonl, but an
    // in-process caller bypassing it must not silently ignore the
    // flag (workload dispatch precedes the cut) or filter a raw
    // jsonl export. Mirrors the workload-json defensive arm below.
    if exclude_selftest && (workload.is_some() || format == ReportFormat::Jsonl) {
        let _ = writeln!(
            stderr,
            "report: --exclude-selftest needs human/json live mode"
        );
        return 1;
    }
    let mut outcome = match result {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = writeln!(stderr, "report: {err}");
            return err.exit_code();
        }
    };
    // P2W (tier-1 finding 2, continued): the cut needs a gated
    // session — provenance truth comes from the v1 join, so an
    // in-process caller handing an ungated outcome with the flag
    // refuses loudly instead of filtering zero rows in silence.
    if exclude_selftest && outcome.api_session.is_none() {
        let _ = writeln!(
            stderr,
            "report: --exclude-selftest needs the readiness gate (--require-ready --session-out FILE)"
        );
        return 1;
    }
    // v0.4.0 A5: the interruption notice is hoisted above the workload
    // dispatch (one site, every format): both workload formats name the
    // signal that cut it. Output failure still controls the final exit below.
    note_interrupted(&outcome, stderr);
    if let Some(opts) = workload {
        return finish_report_workload(&outcome, opts, format, out, stdout, stderr);
    }
    // P2D: `--exclude-selftest` cuts first (provenance is
    // capture truth; the submitter view below filters the visible
    // remainder, so its tallies stay coherent with the render).
    // Without the flag the totals stay `None` and every surface
    // keeps its unfiltered shape.
    let mut excluded = None;
    if exclude_selftest {
        let (visible, totals) = selftest_filter::exclude_selftest_rows(
            std::mem::take(&mut outcome.observations),
            outcome.api_session.as_ref(),
        );
        outcome.observations = visible;
        excluded = Some(totals);
    }
    // P6-N3: post-ingestion filter (inactive filters skip entirely —
    // unfiltered sessions keep their exact existing bytes).
    let mut filter_counts = None;
    let mut envelope_filter = None;
    if filter.is_active() {
        let view = apply_request_filter(
            &outcome.observations,
            &context_filter(filter),
            EVIDENCE_VERSION,
            KCRYPTO_LIFECYCLE_SESSION_V1,
        );
        outcome.observations = view.observations;
        push_filter_counters(&mut outcome.coverage, &view.tally);
        filter_counts = Some(kryprobe_report::live_render::FilterCounts {
            admitted: view.tally.admitted,
            filtered: view.tally.filtered_out,
            unknown: view.tally.unknown,
        });
        envelope_filter = Some(EnvelopeFilter {
            unknown: view.unknown_union,
            filtered: view.tally.filtered_out,
        });
    }
    write_live_report(
        &outcome,
        format,
        out,
        expose_stack_ips,
        excluded,
        filter_counts,
        envelope_filter,
        stdout,
        stderr,
    )
}

/// Names the signal that cut an interrupted capture.
fn note_interrupted(outcome: &LiveOutcome, stderr: &mut dyn Write) {
    if outcome.interrupted {
        let signal = kryprobe_privilege::host::stop_signal_name();
        let _ = writeln!(stderr, "report: interrupted by {signal} — partial window");
    }
}

/// Writes the plain report of a borrowed outcome: no filter, no workload
/// view. Boot capture renders three formats of one capture this way; a
/// copy of a long capture takes hundreds of megabytes.
pub(crate) fn write_plain_report(
    outcome: &LiveOutcome,
    format: ReportFormat,
    out: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    note_interrupted(outcome, stderr);
    write_live_report(
        outcome,
        format,
        Some(out),
        false,
        None,
        None,
        None,
        stdout,
        stderr,
    )
}

/// Whether the governed session, when there is one, reached a clean end.
fn session_completed(outcome: &LiveOutcome) -> bool {
    outcome
        .api_session
        .as_ref()
        .is_none_or(|session| session.terminal.state == ApiTerminalState::Complete)
}

/// Renders an outcome that is already filtered, and writes it.
#[allow(clippy::too_many_arguments)]
fn write_live_report(
    outcome: &LiveOutcome,
    format: ReportFormat,
    out: Option<&Path>,
    expose_stack_ips: bool,
    excluded: Option<selftest_filter::SelftestExclusion>,
    filter_counts: Option<kryprobe_report::live_render::FilterCounts>,
    envelope_filter: Option<EnvelopeFilter>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    // 4B-M5: an interrupted window is partial evidence even when
    // every measured dimension held (the notice itself moved above the
    // workload dispatch — v0.4.0 A5). P2D: the exit joins the v1
    // terminal too (finding-1 — a failed session exits 3 even with
    // otherwise-clean coverage).
    let code = if live_validated(outcome) { 0 } else { 3 };
    // R1 stop wall: render + write join the session spans below.
    let t_render = std::time::Instant::now();
    let text = match format {
        ReportFormat::Human => {
            let fence = outcome.fence.map(crate::live::fence_line);
            // P2D fix1 (tier-2 finding 2): the human trailer joins
            // the v1 terminal (and interruption) — the same
            // `live_validated` verdict the JSON status and exit code
            // share — so a failed session never prints COMPLETE
            // above a WINDOW carrying the reconcile failure.
            let mut extra_trailer = Vec::new();
            if outcome.interrupted {
                extra_trailer.push("interrupted");
            }
            if !session_completed(outcome) {
                extra_trailer.push("session");
            }
            let mut text = kryprobe_report::live_render::render_watch_tables_filtered_trailer_extra(
                &outcome.observations,
                &outcome.coverage,
                filter_counts,
                fence.as_deref(),
                // Codex T1 MAJOR: the session profile drives the
                // lifecycle render — never inferred from rows.
                outcome.lifecycle_totals.is_some(),
                &extra_trailer,
            );
            // T07-R2-09: the enrichment verdict trailers the human
            // report (same line as `watch` — one shared renderer).
            text.push_str(&crate::live::render_enrichment_line(&outcome.enrichment));
            // P2D: every live human render carries the full WINDOW
            // line (stdout and saved bytes alike — the v0.4.0 B3
            // saved-only suffix is gone from this path, which
            // resolves the tier-1 finding-5 P2D obligation: the
            // state-only suffix stays v3-only — v3 replay plus the
            // v3 live-workload save — so a gated live save can never
            // carry both lines).
            text.push_str(&render_window_line(&live_window_of(outcome)));
            // P2W: gated renders name their scope and session (the
            // verdict/exit join above already drove validation): the
            // aggregates are all-session terminal cumulatives —
            // pre-live canary traffic included, measured claims
            // excluded — and the readiness line binds this render to
            // its raw session/v1 (the `--session-out` bytes share
            // the session id). Ungated renders carry neither line.
            if let Some(session) = outcome.api_session.as_ref() {
                text.push_str(
                    "scope: aggregate rows and TOTAL are all-session (pre-live included)\n",
                );
                text.push_str(&format!(
                    "readiness: live_since_ns={} session={}\n",
                    session
                        .readiness
                        .live_since_ns
                        .map_or_else(|| "none".to_owned(), |ns| ns.to_string()),
                    kryprobe_report::sanitize_cell(&session.session_id),
                ));
            }
            if let Some(totals) = excluded {
                text.push_str(&render_excluded_line(&totals));
            }
            text
        }
        ReportFormat::Json => {
            match render_report_json_with_privacy(outcome, expose_stack_ips, excluded) {
                Ok(text) => text,
                Err(err) => {
                    let _ = writeln!(stderr, "report: cannot render JSON: {err}");
                    return 1;
                }
            }
        }
        ReportFormat::WorkloadJson => {
            // Defensive: `run_report_live` always pairs
            // workload-json with workload mode (the branch above),
            // so the historical path never renders this format.
            let _ = writeln!(stderr, "report: workload-json needs workload mode");
            return 1;
        }
        ReportFormat::Jsonl => {
            // T11/P6: lifecycle outcomes export the versioned
            // session envelope (validated observations + coverage
            // + receipt); aggregate outcomes keep the frozen
            // event-v0 stream, byte-untouched.
            let text = if outcome.lifecycle_totals.is_some() {
                render_lifecycle_session_with_id(
                    outcome,
                    LifecycleProfile::RequestLifecycle,
                    &kryprobe_report::live_render::mint_live_session_id(),
                    envelope_filter,
                )
            } else {
                // The same terminal the exit code and the other formats
                // join: a failed session is never exported as OBSERVED.
                kryprobe_report::live_render::render_live_jsonl(
                    &outcome.observations,
                    &outcome.coverage,
                    outcome.interrupted || !session_completed(outcome),
                )
            };
            match text {
                Ok(text) => text,
                Err(err) => {
                    let _ = writeln!(stderr, "report: cannot export JSONL: {err}");
                    return 1;
                }
            }
        }
    };
    let code = emit_captured_text(out, &text, code, stdout, stderr);
    crate::live::emit_stop_line(outcome, t_render, stderr);
    code
}

/// Writes the result of a capture to its file, or to standard output. When the
/// file cannot be written, the result still goes to standard output: nobody
/// can repeat the capture. Returns the exit code.
fn emit_captured_text(
    out: Option<&Path>,
    text: &str,
    code: i32,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let Some(path) = out else {
        return emit_stdout_text(stdout, stderr, "report", text, code);
    };
    match write_str_atomic(path, text) {
        Ok(()) => {
            let _ = writeln!(stderr, "wrote {}", path.display());
            code
        }
        Err(err) => {
            let _ = writeln!(
                stderr,
                "report: cannot write {}: {err:#}; the report follows on standard output",
                path.display()
            );
            emit_stdout_text(stdout, stderr, "report", text, 1);
            1
        }
    }
}

/// Pre-flight `--out` check (P6-N8, hardened v0.4.0 A6): the
/// destination must name a non-empty file that is not an actual
/// directory, and the parent directory must exist and be a
/// directory — all BEFORE any capture. A write that is certain to
/// fail refuses here (exit 1, the write seam's own message family),
/// deterministically on every host, instead of burning a capture
/// first. Bare filenames (no parent) and existing parents pass
/// through to the write seam, which reports real failures
/// (TOCTOU-safe: the seam still owns the write). The last check makes the
/// seam's temporary file and removes it. A symbolic link refuses, like with
/// `--interval`: the rename would replace the link, not its target. A FIFO,
/// socket or device refuses too, also
/// through a link or as `/dev/stdout`: the rename would replace the
/// node and its reader would get nothing. So does the file of an interval
/// capture that runs now. Parent links resolve: a
/// parent symlinking to a directory passes (the seam would succeed),
/// anything else refuses. Returns the refusal detail, if any.
pub(crate) fn preflight_out_writable(out: &Path) -> Option<String> {
    match out.file_name() {
        Some(name) if !name.is_empty() => {}
        _ => {
            return Some(format!(
                "cannot write {}: destination has no file name",
                out.display()
            ));
        }
    }
    match std::fs::symlink_metadata(out) {
        Ok(meta) if meta.is_dir() => {
            return Some(format!(
                "cannot write {}: destination is a directory",
                out.display()
            ));
        }
        Ok(_) | Err(_) => {}
    }
    let special = std::fs::metadata(out).is_ok_and(|meta| !meta.is_file() && !meta.is_dir());
    if special || std::fs::read_link(out).is_ok_and(|target| target.starts_with("/proc")) {
        return Some(format!(
            "cannot write {}: destination is not a regular file",
            out.display()
        ));
    }
    if std::fs::symlink_metadata(out).is_ok_and(|meta| meta.is_symlink()) {
        return Some(format!(
            "cannot write {}: it is a symbolic link",
            out.display()
        ));
    }
    let taken = std::fs::File::open(out)
        .is_ok_and(|file| matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
    if taken {
        return Some(format!(
            "cannot write {}: another capture uses it",
            out.display()
        ));
    }
    if let Some(parent) = out.parent().filter(|path| !path.as_os_str().is_empty()) {
        match std::fs::metadata(parent) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Some(format!(
                    "cannot write {}: parent {} is not a directory",
                    out.display(),
                    parent.display()
                ));
            }
            Err(_) => {
                return Some(format!(
                    "cannot write {}: no such parent directory {}",
                    out.display(),
                    parent.display()
                ));
            }
        }
    }
    kryprobe_report::check_atomic_write(out)
        .err()
        .map(|err| format!("cannot write {}: {err:#}", out.display()))
}

/// Persists one raw session/v1 to `--session-out` (canonical
/// producer bytes, atomic + private like `--out` — see
/// [`write_str_atomic`]). Reports the `wrote session` line on
/// success; on failure reports `report: cannot write session ...`
/// (or the encode defect) and returns false — the caller owns the
/// exit, which stays 4 on the refusal path and turns 1 when a
/// successful capture cannot land its evidence.
/// Crate-shared session/v1 persistence (v0.5.0 boot capture lands
/// the same canonical bytes — one seam, not a copy).
pub(crate) fn persist_gated_session(
    session: &ApiReturnSession,
    path: &Path,
    stderr: &mut dyn Write,
) -> bool {
    let bytes = match session.to_json_bytes() {
        Ok(bytes) => bytes,
        Err(detail) => {
            let _ = writeln!(
                stderr,
                "report: cannot encode session for {}: {detail}",
                path.display()
            );
            return false;
        }
    };
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            let _ = writeln!(
                stderr,
                "report: session for {} is not valid UTF-8",
                path.display()
            );
            return false;
        }
    };
    match write_str_atomic(path, &text) {
        Ok(()) => {
            let _ = writeln!(stderr, "wrote session {}", path.display());
            true
        }
        Err(err) => {
            let _ = writeln!(
                stderr,
                "report: cannot write session {}: {err:#}",
                path.display()
            );
            false
        }
    }
}

/// Finishes one gated capture (v0.5.0 P2W): the raw session/v1
/// persists to `session_path` BEFORE any render filtering (the
/// stored bytes are the pre-filter truth — the cut inside the
/// finish below only touches the rendered observations), then the
/// normal finish renders. Decided refusals omit the normal report
/// entirely: typed reason to stderr, exit 4, `live_since`
/// withheld, retained refusal evidence persisted when available;
/// retention or cleanup failure surfaces on stderr with exit 4
/// preserved. R4, post-live SIGINT, and terminal reconcile
/// failure stay on the `Ok` path and exit 3 through the finish.
#[allow(clippy::too_many_arguments)]
fn finish_gated_capture(
    result: Result<LiveOutcome, LiveError>,
    session_path: &Path,
    format: ReportFormat,
    out: Option<&Path>,
    filter: &FilterArgs,
    workload: Option<&WorkloadFinishOpts>,
    expose_stack_ips: bool,
    exclude_selftest: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match result {
        Ok(outcome) => {
            match outcome.api_session.as_ref() {
                Some(session) => {
                    if !persist_gated_session(session, session_path, stderr) {
                        return 1;
                    }
                }
                None => {
                    // The gate stopped before any decision (no
                    // receipt, no declaration): nothing was proven,
                    // so nothing persists — the outcome renders
                    // as-is below, with no gated lines (no
                    // session means no scope/readiness words).
                    let _ = writeln!(
                        stderr,
                        "report: gate stopped before decision; no session persisted to {}",
                        session_path.display()
                    );
                }
            }
            finish_report_live_with_privacy(
                Ok(outcome),
                format,
                out,
                filter,
                workload,
                expose_stack_ips,
                exclude_selftest,
                stdout,
                stderr,
            )
        }
        Err(LiveError::CanaryRefused {
            reason,
            receipt,
            cleanup_error,
            api_session,
        }) => {
            debug_assert!(
                receipt.live_since_ns.is_none(),
                "a decided refusal withholds live_since"
            );
            let _ = writeln!(stderr, "report: live session unusable: {reason}");
            if reason.starts_with("canary_alg_refused") {
                let _ = writeln!(
                    stderr,
                    "report: the kernel refused the test digests. Since Linux 7.3 SHA-256 \
                     through AF_ALG needs privileges (/proc/sys/crypto/af_alg_restrict): \
                     run this command as root"
                );
            }
            if let Some(cleanup) = cleanup_error.as_deref() {
                let _ = writeln!(stderr, "report: cleanup also failed: {cleanup}");
            }
            match api_session.as_deref() {
                Some(session) => {
                    persist_gated_session(session, session_path, stderr);
                }
                None => {
                    let _ = writeln!(
                        stderr,
                        "report: refused-session retention unavailable; no session persisted to {}",
                        session_path.display()
                    );
                }
            }
            4
        }
        Err(err) => {
            let _ = writeln!(stderr, "report: {err}");
            err.exit_code()
        }
    }
}

/// Runs `report --system`: one bounded capture (default 60s), rendered
/// human (same tables as `watch`, plus the verdict exit) or JSON —
/// or the typed workload report when any workload flag selects
/// workload mode. With `require_ready` (v0.5.0 P2W) the capture
/// runs behind the counted-canary gate and its raw session/v1
/// persists to `session_out` before rendering.
#[allow(clippy::too_many_arguments)]
pub fn run_report_live(
    source: &str,
    duration: Option<u64>,
    format: ReportFormat,
    out: Option<&Path>,
    token: Option<&Path>,
    profile: LifecycleProfile,
    expose_stack_ips: bool,
    exclude_selftest: bool,
    require_ready: bool,
    session_out: Option<&Path>,
    filter: &FilterArgs,
    group_by: GroupBy,
    filter_cgroup_id: Option<u64>,
    workload_metadata: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    // P6-N8: the source spelling refuses FIRST (hoisted ahead of the
    // --out precheck and the capture — a live failure precedes any
    // write attempt, and direct-handler probes keep their exact
    // typed verdict).
    if source != LIVE_SOURCE {
        return finish_report_live(
            Err(LiveError::Unusable(format!(
                "unsupported live source '{source}': only '{LIVE_SOURCE}' is captured live"
            ))),
            format,
            out,
            filter,
            None,
            stdout,
            stderr,
        );
    }
    // P2W defensive: the args layer guarantees the gate contract
    // for CLI callers (exit 2 there); an in-process caller
    // bypassing it refuses here instead (exit 1, the defect
    // family) — a requested gate never silently runs ungated.
    if require_ready && session_out.is_none() {
        let _ = writeln!(stderr, "report: --require-ready needs --session-out FILE");
        return 1;
    }
    if !require_ready && session_out.is_some() {
        let _ = writeln!(stderr, "report: --session-out needs --require-ready");
        return 1;
    }
    if require_ready && profile != LifecycleProfile::ApiReturns {
        let _ = writeln!(
            stderr,
            "report: --require-ready needs the api-returns profile"
        );
        return 1;
    }
    if require_ready && format == ReportFormat::Jsonl {
        let _ = writeln!(stderr, "report: --require-ready refuses legacy jsonl");
        return 1;
    }
    if require_ready
        && let (Some(o), Some(s)) = (out, session_out)
        && same_output_file(o, s)
    {
        let _ = writeln!(stderr, "report: --session-out and --out must differ");
        return 1;
    }
    // Tier-2 P2W finding 5 (defensive arm of the argv refusal
    // above it): an in-process caller bypassing the args layer
    // refuses nested destinations here instead (exit 1).
    if require_ready
        && let (Some(o), Some(s)) = (out, session_out)
        && output_paths_dependent(o, s)
    {
        let _ = writeln!(
            stderr,
            "report: --session-out and --out must be independent"
        );
        return 1;
    }
    // Usage errors (exit 2) precede the --out precheck (exit 1): the
    // metadata gate stats the file (never reads it) before capture.
    if let Some(path) = workload_metadata
        && let Err(code) = precheck_metadata_file("report", path, stderr)
    {
        return code;
    }
    // P6-N8: the --out precheck refuses BEFORE any capture (exit 1,
    // handler verdict — deterministic on every host).
    if let Some(path) = out
        && let Some(detail) = preflight_out_writable(path)
    {
        let _ = writeln!(stderr, "report: {detail}");
        return 1;
    }
    // P2W: the session destination preflights exactly like --out
    // (exit 1, before any capture — a write that is certain to
    // fail refuses before burning a capture).
    if let Some(path) = session_out
        && let Some(detail) = preflight_out_writable(path)
    {
        let _ = writeln!(stderr, "report: {detail}");
        return 1;
    }
    // T11/P6: the versioned-envelope ADR decided — lifecycle
    // outcomes export the session envelope (validated observations
    // + coverage + receipt), so jsonl + request-lifecycle runs the
    // capture instead of refusing. The frozen event-v0 envelope
    // still carries no lifecycle payload and stays byte-untouched;
    // the outcome selects the envelope at render time.
    // Any workload flag selects workload mode (the argument layer
    // already refused unsupported combinations, including json/jsonl
    // pairings); historical sessions keep exact bytes and never
    // spawn the helper.
    let workload_mode = group_by != GroupBy::None
        || filter_cgroup_id.is_some()
        || workload_metadata.is_some()
        || format == ReportFormat::WorkloadJson;
    // 4B-M5: SIGINT finalizes and renders the partial window (exit 3),
    // with a per-tick stderr progress line while the capture runs.
    let cfg = LiveConfig {
        source: source.to_owned(),
        duration_secs: Some(report_window_secs(duration)),
        tick_ms: DEFAULT_TICK_MS,
        token: token.map(Path::to_owned),
        // 4B-M4: machine formats get the structured stderr audit
        // trail (object load + attach); human mode stays silent.
        json_audit: !matches!(format, ReportFormat::Human),
        profile,
        workload: workload_mode,
    };
    let opts = WorkloadFinishOpts {
        group_by,
        filter_cgroup_id,
        metadata_file: workload_metadata.map(Path::to_owned),
        profile: profile.as_str().to_owned(),
        requested_duration_secs: Some(report_window_secs(duration)),
    };
    // P2W: the gated entry point runs the counted canary before
    // measuring (no ungated fallback — a requested gate that
    // cannot run refuses typed); ordinary capture keeps the
    // ungated entry point byte-identically.
    if require_ready {
        let session_path = session_out.expect("gate pair checked above");
        let result = run_live_capture_with_canary(&cfg, &crate::runtime_facts::live_runtime())
            .map(|(outcome, _receipt)| outcome);
        finish_gated_capture(
            result,
            session_path,
            format,
            out,
            filter,
            workload_mode.then_some(&opts),
            expose_stack_ips,
            exclude_selftest,
            stdout,
            stderr,
        )
    } else {
        finish_report_live_with_privacy(
            run_live_capture(&cfg, &crate::runtime_facts::live_runtime()),
            format,
            out,
            filter,
            workload_mode.then_some(&opts),
            expose_stack_ips,
            exclude_selftest,
            stdout,
            stderr,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_jsonl_report_is_invalid_input() {
        let scratch = kryprobe_testkit::TempDir::named("empty-jsonl-report").expect("temp dir");
        for (name, content) in [("zero.jsonl", ""), ("blank.jsonl", " \n\t\r\n")] {
            let file = scratch.path().join(name);
            std::fs::write(&file, content).expect("write empty report");
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = run(&file, &mut stdout, &mut stderr);
            assert_eq!(code, 2, "{name} is invalid input");
            assert!(stdout.is_empty(), "invalid input must not render a report");
            assert!(String::from_utf8(stderr).unwrap().contains("empty"));
        }
    }

    #[test]
    fn saved_interval_captures_are_replayed() {
        let scratch = kryprobe_testkit::TempDir::named("report-intervals").expect("temp dir");
        let file = scratch.path().join("crypto.jsonl");
        let start = concat!(
            r#"{"record":"start","schema":"kryprobe.intervals/v1","session":"s","part":1,"#,
            r#""next_seq":1,"version":"0.7.0","kernel":"6.12","boot_id":"b","time":"T0","#,
            r#""monotonic_ns":1,"interval_seconds":60,"duration_seconds":null,"#,
            r#""hooks_expected":1,"hooks_attached":1,"hooks_unavailable":[],"#,
            r#""caller_rows_max":1024,"removes_ended_processes":true,"calls_before_start":0}"#,
            "\n"
        );
        let end = concat!(
            r#"{"record":"end","schema":"kryprobe.intervals/v1","session":"s","reason":"sigint","#,
            r#""time":"T1","intervals":0,"incomplete_intervals":0,"calls":0,"#,
            r#""unexplained_calls":0}"#,
            "\n"
        );
        let cases = [
            (format!("{start}{end}"), 0),
            (start.to_owned(), 3),
            (format!("{start}{end}{end}"), 2),
            // The capture before this one died in its very first write.
            (format!("{}\n{start}{end}", &start[..40]), 3),
        ];
        for (text, expected) in cases {
            std::fs::write(&file, &text).expect("write");
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            assert_eq!(run(&file, &mut stdout, &mut stderr), expected, "{text}");
            assert_eq!(stdout.is_empty(), expected == 2);
            assert_eq!(stderr.is_empty(), expected != 2);
        }
    }

    #[test]
    fn sniff_classification_table() {
        // First-non-blank-line marker → route class. Exact schema ids
        // route; every misshapen or foreign marker defers (Other).
        let cases = [
            (
                "{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\"}\n",
                SniffClass::Lifecycle,
            ),
            ("{\"schema\":\"kryprobe.event/v0\"}\n", SniffClass::EventV0),
            (
                "{\"schema\":\"kryprobe.workload-report.v1\"}",
                SniffClass::WorkloadV1,
            ),
            (
                "{\"schema\":\"kryprobe.workload-report.v2\"}\r\n",
                SniffClass::WorkloadV2,
            ),
            (
                "  {\"schema\" : \"kryprobe.workload-report.v3\"}  \n",
                SniffClass::WorkloadV3,
            ),
            (
                "{\"schema\":\"kryprobe.workload-report.v4\"}\n",
                SniffClass::WorkloadV4,
            ),
            (
                "{\"schema\":\"kryprobe.workload-report.v9\"}\n",
                SniffClass::Other,
            ),
            ("{\"schema\":\"KRYPROBE.EVENT/V0\"}\n", SniffClass::Other),
            (
                "{\"record\":\"start\",\"schema\":\"kryprobe.intervals/v1\"}\n",
                SniffClass::Intervals,
            ),
            ("{\"kind\":\"session_start\"}\n", SniffClass::Other),
            ("{\"schema\":42}\n", SniffClass::Other),
            ("{\"schema\":null}\n", SniffClass::Other),
            ("{not json}\n", SniffClass::Other),
            ("{\n", SniffClass::Other),
            ("", SniffClass::Other),
            ("\n", SniffClass::Other),
        ];
        for (line, want) in cases {
            assert_eq!(classify_first_line(line.as_bytes()), want, "{line:?}");
        }
    }

    #[test]
    fn sniff_skips_blanks_and_retains_prefix_verbatim() {
        // Leading blanks replay verbatim ahead of the first line; the
        // sniff consumes nothing past its terminator.
        let input = b"\n  \n\t\n{\"schema\":\"kryprobe.event/v0\"}\n{\"tail\":true}\n";
        let mut reader = std::io::BufReader::new(&input[..]);
        let (prefix, class) = sniff_report_stream(&mut reader).expect("sniff reads");
        assert_eq!(class, SniffClass::EventV0);
        assert_eq!(
            prefix, b"\n  \n\t\n{\"schema\":\"kryprobe.event/v0\"}\n",
            "blanks + first line, terminator retained"
        );
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).expect("rest reads");
        assert_eq!(rest, b"{\"tail\":true}\n", "sniff stops at the terminator");
    }

    #[test]
    fn sniff_exhaustion_defers_to_other() {
        // No newline within budget: the prefix defers (the legacy
        // reader replays it and fails closed on the overlong line).
        let input = vec![b'x'; SNIFF_BUDGET + 64];
        let mut reader = std::io::BufReader::new(&input[..]);
        let (prefix, class) = sniff_report_stream(&mut reader).expect("sniff reads");
        assert_eq!(class, SniffClass::Other);
        assert_eq!(prefix.len(), SNIFF_BUDGET + 1, "capped prefix retained");
        // Clean EOF with only blanks defers with the blanks retained.
        let mut reader = std::io::BufReader::new(&b" \n\n"[..]);
        let (prefix, class) = sniff_report_stream(&mut reader).expect("sniff reads");
        assert_eq!((prefix, class), (b" \n\n".to_vec(), SniffClass::Other));
    }

    #[test]
    fn sniff_at_cap_classifies_per_ordered_sniff() {
        // Post-MINOR-3 pin: a marked first line completing EXACTLY
        // at the sniff cap (content + terminator == SNIFF_BUDGET)
        // is fittable and classifies per the ordered sniff — never
        // Legacy. LF: MAX+1 content + LF; CRLF: MAX content + CRLF.
        // A marked line past the cap still defers (the routed
        // reader then fails closed on the overlong line itself).
        fn padded_marker(content_len: usize) -> Vec<u8> {
            let shell = "{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"pad\":\"\"}";
            assert!(content_len >= shell.len(), "content fits the shell");
            let mut line = shell.as_bytes().to_vec();
            let at = line.len() - 2;
            line.splice(at..at, std::iter::repeat_n(b'x', content_len - shell.len()));
            assert_eq!(line.len(), content_len);
            line
        }
        let max = kryprobe_report::MAX_VALIDATE_LINE_BYTES;
        for (content_len, terminator) in [(max + 1, b"\n".as_slice()), (max, b"\r\n".as_slice())] {
            let mut input = padded_marker(content_len);
            input.extend_from_slice(terminator);
            assert_eq!(input.len(), SNIFF_BUDGET, "row completes at the cap");
            let mut reader = std::io::BufReader::new(&input[..]);
            let (prefix, class) = sniff_report_stream(&mut reader).expect("sniff reads");
            assert_eq!(
                class,
                SniffClass::Lifecycle,
                "at-cap classifies: {content_len}"
            );
            assert_eq!(prefix, input, "whole at-cap line retained");
        }
        // Marked but past the cap: no newline within budget, so the
        // prefix defers (the legacy reader replays it and fails
        // closed with `line too large`).
        let mut over = padded_marker(max + 3);
        over.extend_from_slice(b"\n");
        let mut reader = std::io::BufReader::new(&over[..]);
        let (prefix, class) = sniff_report_stream(&mut reader).expect("sniff reads");
        assert_eq!(class, SniffClass::Other, "past-cap marked line defers");
        assert_eq!(prefix.len(), SNIFF_BUDGET + 1, "capped prefix retained");
    }

    #[test]
    fn missing_report_file_keeps_unreadable_shape() {
        let scratch = kryprobe_testkit::TempDir::named("missing-report").expect("temp dir");
        let file = scratch.path().join("absent.jsonl");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(&file, &mut stdout, &mut stderr);
        assert_eq!(code, 2);
        assert!(stdout.is_empty(), "unreadable input renders nothing");
        let stderr = String::from_utf8(stderr).expect("stderr is UTF-8");
        assert!(
            stderr.contains("1 finding(s)") && stderr.contains("unreadable stream:"),
            "historical shape: {stderr}"
        );
    }
    use crate::cmd_watch::fixtures::*;
    use kryprobe_testkit::assert_golden;
    use std::path::PathBuf;

    fn golden(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/goldens")
            .join(name)
    }

    #[test]
    fn json_golden_pins_doc() {
        assert_golden(
            &golden("report_live.json"),
            render_report_json(&json_fixture())
                .expect("fixture renders")
                .as_bytes(),
        );
    }

    #[test]
    fn public_json_renderer_redacts_stack_ip_by_default() {
        let text = render_report_json(&json_fixture()).expect("JSON report");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("JSON document");
        let who = doc["observations"]
            .as_array()
            .expect("observations")
            .iter()
            .find(|obs| obs["backend_payload"]["row"] == "who")
            .expect("who row");
        assert!(who["backend_payload"]["stack"]["frames"][0]["ip"].is_null());
        assert_eq!(
            who["backend_payload"]["stack"]["frames"][0]["sym"],
            "hash_sendmsg"
        );
        assert_eq!(who["backend_payload"]["calls"], 7);
    }

    #[test]
    fn live_json_redacts_stack_ip_but_keeps_frame_and_symbol() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let doc: serde_json::Value = serde_json::from_slice(&stdout).expect("JSON report");
        let who = doc["observations"]
            .as_array()
            .expect("observations")
            .iter()
            .find(|obs| obs["backend_payload"]["row"] == "who")
            .expect("who row");
        let stack = &who["backend_payload"]["stack"];
        assert_eq!(stack["id"], 3);
        assert_eq!(stack["frames"].as_array().expect("frames").len(), 1);
        assert!(
            stack["frames"][0]["ip"].is_null(),
            "raw address must not leave by default"
        );
        assert_eq!(stack["frames"][0]["sym"], "hash_sendmsg");
    }

    #[test]
    fn live_json_explicit_opt_in_keeps_numeric_stack_ip() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live_with_privacy(
            Ok(json_fixture()),
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            true,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let doc: serde_json::Value = serde_json::from_slice(&stdout).expect("JSON report");
        let who = doc["observations"]
            .as_array()
            .expect("observations")
            .iter()
            .find(|obs| obs["backend_payload"]["row"] == "who")
            .expect("who row");
        assert_eq!(
            who["backend_payload"]["stack"]["frames"][0]["ip"],
            0xffffffff81001500u64
        );
    }

    #[test]
    fn json_hostile_payload_renders_without_panic() {
        // 1A-M4/3A-L-T2: hostile-but-valid payloads render through
        // the Result shapes (the Err branches exist so a future
        // unserializable graph shape degrades to exit 1, never a
        // panic-shaped exit 101).
        let mut outcome = json_fixture();
        let first = outcome
            .observations
            .first_mut()
            .expect("fixture carries an observation");
        first.backend_payload = serde_json::json!({
            "deep": {"a": [1, {"b": "x".repeat(4096)}]},
            "many": (0..512).map(|i| format!("k{i}")).collect::<Vec<_>>(),
        });
        let text = render_report_json(&outcome).expect("hostile payload renders");
        let doc: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("hostile json parses");
        assert_eq!(doc["verdict"]["status"], "complete");
    }

    #[test]
    fn json_keys_exact_and_verdict_tracks_gaps() {
        let text = render_report_json(&json_fixture()).expect("fixture renders");
        let doc: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("report json parses");
        let mut keys: Vec<&str> = doc
            .as_object()
            .expect("top-level object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "capture_window",
                "coverage",
                "enrichment",
                "fence",
                "fips",
                "integrity",
                "observations",
                "verdict"
            ]
        );
        assert!(text.starts_with("{\"observations\":"), "brief key order");
        // P2D: the capture window closes the doc (mirrors the v4
        // window fields; the hand-fed fixture renders null, and no
        // `excluded_selftest` rides without the flag).
        assert!(
            text.ends_with(",\"capture_window\":null}\n"),
            "capture_window placement: {text}"
        );
        assert!(!text.contains("excluded_selftest"), "no cut, no totals");
        assert_eq!(doc["capture_window"], serde_json::Value::Null);
        assert_eq!(doc["verdict"]["interrupted"], false);
        // D4.3: the fence outcome rides between integrity and
        // enrichment; the aggregate fixture closes no fence (null).
        assert!(
            text.contains(",\"fence\":null,\"fips\":null,\"enrichment\":"),
            "fence key placement: {text}"
        );
        // T07-R2-09: enrichment rides between integrity and
        // verdict; the aggregate fixture never snapshots (null).
        assert!(
            text.contains(",\"enrichment\":null,\"verdict\":"),
            "enrichment key placement: {text}"
        );
        assert_eq!(doc["verdict"]["status"], "complete");
        assert_eq!(doc["verdict"]["missing"], serde_json::json!([]));

        let partial = render_report_json(&partial_fixture()).expect("fixture renders");
        let doc: serde_json::Value =
            serde_json::from_str(partial.trim_end()).expect("partial json parses");
        assert_eq!(doc["verdict"]["status"], "partial");
        assert_eq!(
            doc["verdict"]["missing"],
            serde_json::json!(["attach", "capture-integrity"])
        );
    }

    #[test]
    fn json_and_human_carry_enrichment_verdict() {
        // T07-R2-09: every enrichment arm reaches BOTH user
        // surfaces — the JSON key and the human trailer line — so
        // an unreadable `/proc/crypto` never looks like available
        // enrichment.
        let mut outcome = json_fixture();
        outcome.enrichment = Some(EnrichmentStatus::Available {
            entries: 41,
            truncated: true,
        });
        let text = render_report_json(&outcome).expect("available renders");
        let doc: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("available json parses");
        assert_eq!(
            doc["enrichment"],
            serde_json::json!({"status": "available", "entries": 41, "truncated": true})
        );
        assert_eq!(
            crate::live::render_enrichment_line(&outcome.enrichment),
            "enrichment: available (entries=41, truncated=true)\n"
        );
        outcome.enrichment = Some(EnrichmentStatus::Unavailable {
            reason: "os error 2".to_owned(),
        });
        let text = render_report_json(&outcome).expect("unavailable renders");
        let doc: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("unavailable json parses");
        assert_eq!(
            doc["enrichment"],
            serde_json::json!({"status": "unavailable", "reason": "os error 2"})
        );
        assert_eq!(
            crate::live::render_enrichment_line(&outcome.enrichment),
            "enrichment: unavailable (reason: os error 2)\n"
        );
        outcome.enrichment = None;
        let text = render_report_json(&outcome).expect("none renders");
        let doc: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("none json parses");
        assert!(doc["enrichment"].is_null(), "not-attempted is null");
        assert_eq!(
            crate::live::render_enrichment_line(&outcome.enrichment),
            "enrichment: not attempted (profile snapshots no registry)\n"
        );
    }

    #[test]
    fn json_fence_and_fips_shapes_render() {
        // Tier-1 MINOR: every fence/fips arm reaches the saved JSON
        // with its documented shape (null placement alone pins
        // nothing about the Some arms).
        let mut outcome = json_fixture();
        outcome.fence = Some(crate::live::FenceState::Quiescent { fence_ns: 7 });
        outcome.fips = Some(crate::runtime_facts::FipsState::Enabled);
        let text = render_report_json(&outcome).expect("some arms render");
        let doc: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("some json parses");
        assert_eq!(
            doc["fence"],
            serde_json::json!({"state": "quiescent", "fence_ns": "7"})
        );
        assert_eq!(doc["fips"], serde_json::json!("enabled"));
        outcome.fence = Some(crate::live::FenceState::Pending);
        outcome.fips = Some(crate::runtime_facts::FipsState::Unreadable);
        let text = render_report_json(&outcome).expect("pending renders");
        let doc: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("pending json parses");
        assert_eq!(doc["fence"], serde_json::json!({"state": "pending"}));
        assert_eq!(doc["fips"], serde_json::json!("unreadable"));
        outcome.fips = Some(crate::runtime_facts::FipsState::Disabled);
        let text = render_report_json(&outcome).expect("disabled renders");
        let doc: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("disabled json parses");
        assert_eq!(doc["fips"], serde_json::json!("disabled"));
    }

    #[test]
    fn window_defaults_to_60s() {
        assert_eq!(report_window_secs(None), 60);
        assert_eq!(report_window_secs(Some(2)), 2);
    }

    #[test]
    fn json_lifecycle_rows_carry_v1_payloads() {
        // Report JSON projects lifecycle rows to the standalone
        // payload-v1 object: `schema` present, exactly six keys, and
        // the validator accepts every projected payload.
        use kryprobe_core::enums::{BackendId, CallKind, EvidencePhase, OperationClass};
        use kryprobe_core::evidence::{IntegrityRef, NativeObservation, NativeResult};
        use kryprobe_core::ids::ObservationId;
        let obs = NativeObservation {
            id: ObservationId::new(1),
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
                "id": "lc:1",
                "tfm_id": null,
                "terminal": "sync",
                "status": 0,
                "duration_ns": "50",
                "evidence": true,
                "count_unit": "request_lifecycle",
                "completion_coverage": "observed",
            }),
        };
        let mut outcome = json_fixture();
        outcome.observations.push(obs);
        let text = render_report_json(&outcome).expect("fixture renders");
        let doc: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("report json parses");
        let rows = doc["observations"].as_array().expect("observations array");
        let payload = &rows[rows.len() - 1]["backend_payload"];
        let mut keys: Vec<&str> = payload
            .as_object()
            .expect("payload object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "duration_ns",
                "request_id",
                "schema",
                "status",
                "terminal",
                "tfm_id"
            ]
        );
        assert_eq!(payload["schema"], "kryprobe.kcrypto.lifecycle/v1");
        assert!(
            kryprobe_report::validate_lifecycle_payload(payload).is_empty(),
            "projected payload validates"
        );
    }

    /// Lifecycle outcome fixture: one sync + one unknown row, exact
    /// reducer totals, healthy coverage (mirrors
    /// `tests/goldens/lifecycle_session.jsonl`).
    fn lifecycle_fixture() -> LiveOutcome {
        use kryprobe_core::enums::{BackendId, CallKind, EvidencePhase, OperationClass};
        use kryprobe_core::evidence::{IntegrityRef, NativeObservation, NativeResult};
        use kryprobe_core::ids::ObservationId;
        let row = |id: u64,
                   terminal: &str,
                   status: serde_json::Value,
                   duration: serde_json::Value| {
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
                    "tfm_id": null,
                    "terminal": terminal,
                    "status": status,
                    "duration_ns": duration,
                    "evidence": terminal != "unknown",
                    "count_unit": "request_lifecycle",
                    "completion_coverage": if terminal == "unknown" { "unobserved" } else { "observed" },
                }),
            }
        };
        let mut outcome = outcome_with(
            vec![
                row(1, "sync", serde_json::json!(0), serde_json::json!("50")),
                row(
                    2,
                    "unknown",
                    serde_json::json!(null),
                    serde_json::json!(null),
                ),
            ],
            healthy_coverage(2),
        );
        outcome.lifecycle_totals = Some(crate::live::LifecycleTotals {
            admitted: 2,
            emitted: 2,
            unfinished: 1,
            unknown_terminals: 1,
            ..Default::default()
        });
        outcome
    }

    #[test]
    fn jsonl_lifecycle_runs_capture_and_exports_session() {
        // T11/P6 contract flip (approved): jsonl + request-lifecycle
        // runs the capture (no pre-capture refusal) and exports the
        // versioned session envelope. The bogus source proves the
        // capture runs (exit 4 naming the source, like human).
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_report_live(
            "bogus-source",
            Some(0),
            ReportFormat::Jsonl,
            None,
            None,
            LifecycleProfile::RequestLifecycle,
            false,
            false,
            false,
            None,
            &FilterArgs::default(),
            kryprobe_report::workload::GroupBy::None,
            None,
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 4);
        let detail = String::from_utf8(stderr).expect("stderr is UTF-8");
        assert!(
            detail.contains("bogus-source"),
            "capture names the source: {detail}"
        );
    }

    #[test]
    fn jsonl_lifecycle_session_validates_clean() {
        // The exported session stream validates clean under the
        // session validator: start, both observations, coverage,
        // receipt — with the unfinished row forcing a partial
        // receipt (never a clean claim over unfinished work).
        let text =
            render_lifecycle_session(&lifecycle_fixture(), LifecycleProfile::RequestLifecycle)
                .expect("fixture exports");
        assert!(
            kryprobe_report::validate_lifecycle_session(&text).is_empty(),
            "session validates clean:\n{text}"
        );
        assert!(
            text.contains("\"verdict\":\"partial\""),
            "unfinished work forces partial:\n{text}"
        );
        assert!(
            text.contains("\"unfinished\":1"),
            "unfinished population rides the receipt:\n{text}"
        );
        // A non-lifecycle row in a lifecycle export refuses LOUD
        // (exit 1 at the CLI), never a silent skip.
        let mut mixed = lifecycle_fixture();
        mixed
            .observations
            .push(json_fixture().observations[0].clone());
        let err = render_lifecycle_session(&mixed, LifecycleProfile::RequestLifecycle)
            .expect_err("mixed rows must refuse");
        assert!(
            matches!(err, kryprobe_report::ReportError::UnprojectableRow { .. }),
            "typed refusal: {err}"
        );
    }

    #[test]
    fn session_golden_pins_stream() {
        // P6-N4: the golden keeps its fixed `live:run` id via direct
        // writer-path construction (fixed id passed in) while the
        // production exporter mints run-unique ids.
        assert_golden(
            &golden("lifecycle_session.jsonl"),
            render_lifecycle_session_with_id(
                &lifecycle_fixture(),
                LifecycleProfile::RequestLifecycle,
                kryprobe_report::live_render::LIVE_SESSION_ID,
                None,
            )
            .expect("fixture exports")
            .as_bytes(),
        );
    }

    fn export_session_id(text: &str) -> String {
        let start: serde_json::Value =
            serde_json::from_str(text.lines().next().expect("export opens with start"))
                .expect("start parses");
        start
            .get("session")
            .and_then(serde_json::Value::as_str)
            .expect("start carries session")
            .to_owned()
    }

    #[test]
    fn live_exports_mint_run_unique_sessions() {
        // P6-N4 RED: every live export mints its own session id
        // (constant `live:run` let a cross-kernel observation splice
        // validate). Two exports must differ.
        let first =
            render_lifecycle_session(&lifecycle_fixture(), LifecycleProfile::RequestLifecycle)
                .expect("first exports");
        let second =
            render_lifecycle_session(&lifecycle_fixture(), LifecycleProfile::RequestLifecycle)
                .expect("second exports");
        assert_ne!(
            export_session_id(&first),
            export_session_id(&second),
            "live exports must not share a session id"
        );
    }

    #[test]
    fn cross_run_observation_splice_refuses() {
        // P6-N4 RED: an observation spliced from another run's
        // export (same seq, foreign session) refuses on the session
        // constancy check — run identity defeats the splice.
        let first =
            render_lifecycle_session(&lifecycle_fixture(), LifecycleProfile::RequestLifecycle)
                .expect("first exports");
        let second =
            render_lifecycle_session(&lifecycle_fixture(), LifecycleProfile::RequestLifecycle)
                .expect("second exports");
        let mut first_lines: Vec<&str> = first.lines().collect();
        let second_lines: Vec<&str> = second.lines().collect();
        assert!(first_lines.len() > 2 && second_lines.len() > 2);
        first_lines[1] = second_lines[1];
        let spliced = first_lines.join("\n") + "\n";
        assert!(
            !kryprobe_report::validate_lifecycle_session(&spliced).is_empty(),
            "cross-run splice must refuse"
        );
    }

    /// P7/T12: the emit seam owns stdout finalization — a writer
    /// failing after 10 bytes reports 1 with the explicit status,
    /// never the capture code over a torn stream.
    #[test]
    fn finish_partial_stdout_reports_terminal_failure() {
        struct FailAfterTen {
            buf: Vec<u8>,
        }
        impl std::io::Write for FailAfterTen {
            fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
                let room = 10usize.saturating_sub(self.buf.len());
                if room == 0 {
                    return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "EPIPE"));
                }
                let take = room.min(chunk.len());
                self.buf.extend_from_slice(&chunk[..take]);
                Ok(take)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut stdout = FailAfterTen { buf: Vec::new() };
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(stdout.buf.len(), 10, "exactly the accepted prefix lands");
        assert_eq!(code, 1, "torn stream never reports the capture code");
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains("report: cannot write stdout"),
            "explicit terminal output status"
        );
    }

    #[test]
    fn finish_exits_complete_partial_and_errors() {
        // Complete → 0 with the trailer on stdout.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let human = String::from_utf8(stdout).expect("utf-8");
        assert!(human.contains("COMPLETE\n"), "human trailer kept");
        // T07-R2-09: the enrichment verdict trailers the tables
        // (aggregate fixture: honestly not attempted).
        assert!(
            human.contains("enrichment: not attempted (profile snapshots no registry)\n"),
            "enrichment trailer: {human}"
        );
        // P2D: the WINDOW line closes the live human render (the
        // hand-fed fixture carries no capture facts — unknown, never
        // zeros).
        assert!(
            human.ends_with(
                "WINDOW state=complete requested_duration_ns=unknown actual_duration_ns=unknown stop_reason=none\n"
            ),
            "window trailer: {human}"
        );
        // Gaps → 3 (findings stand: the tables still render).
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(partial_fixture()),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        assert!(
            String::from_utf8(stdout)
                .expect("utf-8")
                .contains("PARTIAL: attach,capture-integrity")
        );
        // JSON to stdout → 0 with the doc.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert!(
            String::from_utf8(stdout)
                .expect("utf-8")
                .starts_with("{\"observations\":")
        );
        // Failures name themselves: Unusable → 4, Internal → 1.
        for (err, code) in [
            (LiveError::Unusable("gate".to_owned()), 4),
            (LiveError::Internal("boom".to_owned()), 1),
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                finish_report_live(
                    Err(err),
                    ReportFormat::Human,
                    None,
                    &FilterArgs::default(),
                    None,
                    &mut stdout,
                    &mut stderr
                ),
                code
            );
            assert!(stdout.is_empty());
            assert!(
                String::from_utf8(stderr)
                    .expect("utf-8")
                    .contains("report:")
            );
        }
    }

    #[test]
    fn finish_out_writes_atomically_and_reports_failure() {
        let scratch = kryprobe_testkit::TempDir::named("k3-2-out").expect("scratch dir");
        let file = scratch.path().join("report.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Json,
            Some(&file),
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert!(stdout.is_empty(), "file mode prints no stdout");
        let err_text = String::from_utf8(stderr).expect("utf-8");
        assert!(err_text.contains("wrote "), "write receipt");
        // R1 stop telemetry rides stderr beside the receipt.
        assert!(
            err_text.contains("kryprobe: telemetry {\"v\":1,\"stop\":{"),
            "stop line present: {err_text}"
        );
        assert_eq!(
            std::fs::read(&file).expect("read out file"),
            render_report_json(&json_fixture())
                .expect("fixture renders")
                .as_bytes()
        );
        // Human honors `--out` through the same branch.
        let human = scratch.path().join("report.txt");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Human,
            Some(&human),
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert!(stdout.is_empty(), "file mode prints no stdout");
        let mut human_text = kryprobe_report::live_render::render_watch_tables(
            &json_fixture().observations,
            &json_fixture().coverage,
            None,
            false,
        );
        human_text.push_str(&crate::live::render_enrichment_line(
            &json_fixture().enrichment,
        ));
        // P2D: the live human render closes with the WINDOW line.
        human_text.push_str(&render_window_line(&live_window_of(&json_fixture())));
        assert_eq!(
            std::fs::read(&human).expect("read human out file"),
            human_text.as_bytes()
        );
        // Nobody can repeat the capture: what cannot be written is printed.
        let missing = scratch.path().join("no-such-dir").join("report.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Json,
            Some(&missing),
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert_eq!(stdout, std::fs::read(&file).expect("the same report"));
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains("cannot write")
        );
    }

    #[test]
    fn finish_interrupted_forces_partial_everywhere() {
        // 4B-M5: a SIGINT-cut window exits 3 with partial status in
        // every format, even when every measured dimension held.
        let mut outcome = json_fixture();
        outcome.interrupted = true;
        for format in [ReportFormat::Human, ReportFormat::Json, ReportFormat::Jsonl] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = finish_report_live(
                Ok(outcome.clone()),
                format,
                None,
                &FilterArgs::default(),
                None,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(code, 3, "interrupted exits 3 in {format:?}");
            assert!(
                String::from_utf8(stderr)
                    .expect("utf-8")
                    .contains("interrupted by SIGINT"),
                "interruption named in {format:?}"
            );
        }
        assert!(
            render_report_json(&outcome)
                .expect("fixture renders")
                .contains("\"status\":\"partial\""),
            "JSON status flips to partial"
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        finish_report_live(
            Ok(outcome),
            ReportFormat::Jsonl,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert!(
            String::from_utf8(stdout)
                .expect("utf-8")
                .contains("\"PARTIAL\""),
            "JSONL verdict flips to PARTIAL"
        );
    }

    /// Boot capture stores the event stream of a session that failed while
    /// closing: it must not read as fully observed.
    #[test]
    fn a_failed_session_is_never_exported_as_observed() {
        let mut outcome = json_fixture();
        outcome.api_session = Some(gated_session(
            ApiTerminalState::Failed,
            Some("terminal reconcile failed"),
        ));
        let mut stdout = Vec::new();
        let code = write_live_report(
            &outcome,
            ReportFormat::Jsonl,
            None,
            false,
            None,
            None,
            None,
            &mut stdout,
            &mut Vec::new(),
        );
        assert_eq!(code, 3);
        let text = String::from_utf8(stdout).expect("utf-8");
        assert!(text.contains("\"verdict\":\"PARTIAL\""), "{text}");
        assert!(
            text.contains("\"reason\":\"observer_interrupted\""),
            "{text}"
        );
        assert!(!text.contains("OBSERVED"), "{text}");
    }

    #[test]
    fn finish_jsonl_emits_validated_stream() {
        const KINDS: &[(&str, &[&str])] = &[
            ("session_start", &["target_selector", "capture_mode"]),
            ("operation_observation", &["observation_id", "backend"]),
            ("session_end", &["verdict"]),
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Jsonl,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let text = String::from_utf8(stdout).expect("utf-8");
        assert_eq!(kryprobe_report::check_stream(&text, KINDS), Vec::new());
        assert!(text.contains("\"session_start\""));
        assert!(text.contains("\"session_end\""));
    }

    #[test]
    fn live_jsonl_out_contains_no_stack_ip_and_replays() {
        let scratch = kryprobe_testkit::TempDir::named("report-stack-privacy").expect("temp dir");
        let path = scratch.path().join("report.jsonl");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Jsonl,
            Some(&path),
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&stderr));
        assert!(stdout.is_empty());
        let bytes = std::fs::read(&path).expect("stored JSONL");
        let text = String::from_utf8(bytes).expect("utf-8 JSONL");
        for line in text.lines() {
            let record: serde_json::Value = serde_json::from_str(line).expect("JSONL record");
            assert!(
                record.get("backend_payload").is_none(),
                "JSONL exports summary rows without stack frames"
            );
        }
        assert!(
            !text.contains("18446744071578850560"),
            "sampled kernel address must not appear in stored stream"
        );

        let mut replay_stdout = Vec::new();
        let mut replay_stderr = Vec::new();
        assert_eq!(
            run(&path, &mut replay_stdout, &mut replay_stderr),
            0,
            "{}",
            String::from_utf8_lossy(&replay_stderr)
        );
        assert!(!replay_stdout.is_empty());
        assert_eq!(
            std::fs::read_to_string(&path).expect("sealed input"),
            text,
            "replay must not rewrite evidence"
        );
    }

    #[test]
    fn live_json_out_stores_redacted_frame() {
        let scratch = kryprobe_testkit::TempDir::named("report-stack-json").expect("temp dir");
        let path = scratch.path().join("report.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Json,
            Some(&path),
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&stderr));
        assert!(stdout.is_empty());
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("stored JSON report"))
                .expect("JSON document");
        let who = doc["observations"]
            .as_array()
            .expect("observations")
            .iter()
            .find(|obs| obs["backend_payload"]["row"] == "who")
            .expect("who row");
        assert!(who["backend_payload"]["stack"]["frames"][0]["ip"].is_null());
        assert_eq!(
            who["backend_payload"]["stack"]["frames"][0]["sym"],
            "hash_sendmsg"
        );
    }

    #[test]
    fn finish_json_with_filter_carries_tallies_and_hides() {
        // P6-N3: the JSON report carries the filtered view — the
        // mismatched who row hides from observations, exact tallies
        // ride the attribution counters. Fixture: 1 agg + 1 who (tid
        // 4243); the stranger pid filters the who row out.
        let filter = FilterArgs {
            pid: Some(999),
            uid: None,
            comm: None,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Json,
            None,
            &filter,
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let doc: serde_json::Value =
            serde_json::from_str(String::from_utf8(stdout).expect("utf-8").trim_end())
                .expect("json parses");
        let rows = doc["observations"].as_array().expect("observations");
        assert_eq!(rows.len(), 1, "agg passes, who hides: {doc}");
        assert_eq!(rows[0]["backend_payload"]["row"], "agg");
        let counters = doc["coverage"]["attribution"]["counters"]
            .as_array()
            .expect("attribution counters");
        let value = |name: &str| {
            counters
                .iter()
                .find(|c| c["name"] == name)
                .unwrap_or_else(|| panic!("counter {name}: {counters:?}"))["value"]
                .clone()
        };
        assert_eq!(value("filter_admitted"), serde_json::json!("0"));
        assert_eq!(value("filter_filtered"), serde_json::json!("1"));
        assert_eq!(value("filter_unknown"), serde_json::json!("0"));
    }

    #[test]
    fn lifecycle_export_with_filter_carries_envelope_tallies() {
        // P6-N3: under a filter the envelope coverage record rides
        // the exact tallies (union unknown + filtered-out) instead
        // of the unfiltered populations.
        let text = render_lifecycle_session_with_id(
            &lifecycle_fixture(),
            LifecycleProfile::RequestLifecycle,
            "session:filtered",
            Some(EnvelopeFilter {
                unknown: 2,
                filtered: 1,
            }),
        )
        .expect("filtered export");
        let coverage = text
            .lines()
            .find(|line| line.contains("\"kind\":\"coverage\""))
            .expect("coverage record");
        let record: serde_json::Value = serde_json::from_str(coverage).expect("coverage parses");
        assert_eq!(record["unknown"], 2);
        assert_eq!(record["filtered"], 1);
        assert!(
            kryprobe_report::validate_lifecycle_session(&text).is_empty(),
            "filtered export validates:\n{text}"
        );
    }

    #[test]
    fn lifecycle_finish_with_filter_unions_unknown() {
        // P6-N3 end to end: the lifecycle fixture (one sync + one
        // unknown row) under a pid filter exports unknown=2 (both
        // verdict-unknown, one also terminal-unknown — counted once)
        // and filtered=0, and every row still renders.
        let filter = FilterArgs {
            pid: Some(101),
            uid: None,
            comm: None,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(lifecycle_fixture()),
            ReportFormat::Jsonl,
            None,
            &filter,
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let text = String::from_utf8(stdout).expect("utf-8");
        let observations = text
            .lines()
            .filter(|line| line.contains("\"kind\":\"observation\""))
            .count();
        assert_eq!(observations, 2, "lifecycle never gates rows:\n{text}");
        let coverage = text
            .lines()
            .find(|line| line.contains("\"kind\":\"coverage\""))
            .expect("coverage record");
        let record: serde_json::Value = serde_json::from_str(coverage).expect("coverage parses");
        assert_eq!(record["unknown"], 2, "exact union:\n{text}");
        assert_eq!(record["filtered"], 0, "nothing known-mismatched:\n{text}");
    }

    #[test]
    fn preflight_out_refuses_before_capture() {
        // P6-N8: a valid source + an --out under a missing parent
        // refuses exit 1 with the handler verdict (deterministic on
        // every host — no capture runs, no file appears).
        let scratch = kryprobe_testkit::TempDir::named("k3-2-preflight").expect("scratch dir");
        let missing = scratch.path().join("no-such-dir").join("report.jsonl");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_report_live(
            "kernel-crypto",
            Some(60),
            ReportFormat::Jsonl,
            Some(&missing),
            None,
            LifecycleProfile::RequestLifecycle,
            false,
            false,
            false,
            None,
            &FilterArgs::default(),
            kryprobe_report::workload::GroupBy::None,
            None,
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        let detail = String::from_utf8(stderr).expect("utf-8");
        assert!(
            detail.contains("report: cannot write"),
            "handler verdict: {detail}"
        );
        assert!(detail.contains("no-such-dir"), "names the path: {detail}");
        assert!(!missing.exists());
    }

    // Offline tests: compare preflight to the same writer and scripted CLI
    // output path. Never invoke a capture to exercise a destination.
    #[test]
    fn review_output_absent_parent_control() {
        let tmp = kryprobe_testkit::TempDir::named("output-parent").unwrap();
        let file = tmp.path().join("missing/report.jsonl");
        assert!(preflight_out_writable(&file).is_some());
        assert!(write_str_atomic(&file, "sample").is_err());
    }

    #[test]
    fn review_output_existing_directory_is_a_known_failure() {
        let tmp = kryprobe_testkit::TempDir::named("output-dir").unwrap();
        let folder = tmp.path().join("reports");
        std::fs::create_dir(&folder).unwrap();
        let before = preflight_out_writable(&folder);
        assert!(write_str_atomic(&folder, "sample").is_err());
        assert!(folder.is_dir());
        assert!(before.is_some(), "directory is not a report destination");
    }

    #[test]
    fn review_output_missing_basename_is_a_known_failure() {
        let file = Path::new("");
        let before = preflight_out_writable(file);
        assert!(write_str_atomic(file, "sample").is_err());
        assert!(before.is_some(), "empty path has no file name");
    }

    fn assert_synthetic_replaces_existing_file(len: usize) {
        let tmp = kryprobe_testkit::TempDir::named("output-name").unwrap();
        let name = "a".repeat(len - 6) + ".jsonl";
        let file = tmp.path().join(name);
        // Verify the exact target is a legal, writable name on this filesystem.
        std::fs::write(&file, b"old").expect("test requires legal target basename");
        assert!(preflight_out_writable(&file).is_none());
        let mut reference = Vec::new();
        assert_eq!(
            crate::selftest_synth::run(None, &mut reference, &mut Vec::new()),
            0
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = crate::selftest_synth::run(Some(&file), &mut stdout, &mut stderr);
        let after = std::fs::read(&file).unwrap();
        if code != 0 {
            assert_eq!(
                after, b"old",
                "old artifact must survive a failed replacement"
            );
        }
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
        assert!(stdout.is_empty());
        assert_eq!(code, 0, "valid {len}-byte filename should work for --out");
        assert_eq!(after, reference);
    }

    #[test]
    fn review_output_ordinary_file_control() {
        assert_synthetic_replaces_existing_file(64);
    }

    #[test]
    fn review_output_long_legal_basename() {
        assert_synthetic_replaces_existing_file(250);
    }

    #[test]
    #[cfg(unix)]
    fn a_symbolic_link_is_neither_replaced_nor_followed() {
        let tmp = kryprobe_testkit::TempDir::named("output-symlink").unwrap();
        let (folder, file) = (tmp.path().join("folder"), tmp.path().join("file"));
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(&file, "old").unwrap();
        for target in [folder, file, tmp.path().join("absent")] {
            let link = target.with_extension("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let refusal = preflight_out_writable(&link).expect("refused");
            assert!(refusal.ends_with("it is a symbolic link"), "{refusal}");
        }
    }

    #[test]
    fn the_file_of_a_running_capture_is_not_replaced() {
        let tmp = kryprobe_testkit::TempDir::named("output-in-use").unwrap();
        let path = tmp.path().join("intervals.jsonl");
        let capture = std::fs::File::create(&path).unwrap();
        capture.try_lock().unwrap();
        let refusal = preflight_out_writable(&path).expect("refused");
        assert!(refusal.ends_with("another capture uses it"), "{refusal}");
        drop(capture);
        assert_eq!(preflight_out_writable(&path), None);
    }

    /// The atomic rename would replace a FIFO, socket or device node
    /// (as root even `/dev/null`) and its reader would get nothing,
    /// yet the command would say `wrote`. Links to such a node, and
    /// procfs links like `/dev/stdout`, are the same request.
    #[test]
    #[cfg(unix)]
    fn special_file_destinations_refuse_and_stay_in_place() {
        use std::os::unix::fs::{FileTypeExt, symlink};
        let tmp = kryprobe_testkit::TempDir::named("output-special").unwrap();
        let socket = tmp.path().join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let to_socket = tmp.path().join("to-socket");
        symlink(&socket, &to_socket).unwrap();
        // `/dev/stdout` with stdout redirected to a regular file.
        let regular = std::fs::File::create(tmp.path().join("redirected")).unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&regular);
        let to_fd = tmp.path().join("to-fd");
        symlink(format!("/proc/self/fd/{fd}"), &to_fd).unwrap();
        assert!(std::fs::metadata(&to_fd).unwrap().is_file());
        for out in [&socket, &to_socket, &to_fd, Path::new("/dev/null")] {
            assert!(
                preflight_out_writable(out)
                    .is_some_and(|detail| detail.contains("not a regular file")),
                "{} refuses",
                out.display()
            );
        }
        let mut stderr = Vec::new();
        let code = crate::selftest_synth::run(Some(&socket), &mut Vec::new(), &mut stderr);
        assert_eq!(code, 1, "{}", String::from_utf8_lossy(&stderr));
        assert!(
            std::fs::symlink_metadata(&socket)
                .unwrap()
                .file_type()
                .is_socket(),
            "the node survives"
        );
    }

    #[test]
    fn review_output_mint_receipt_long_basename_control() {
        // A7(e): the mint receipt commit shares `write_str_atomic`
        // (the cmd_token receipt closure), so a legal long receipt
        // basename must commit through the same seam — no capture
        // and no privileged mint involved.
        let tmp = kryprobe_testkit::TempDir::named("output-receipt").unwrap();
        let name = "r".repeat(250 - ".receipt.json".len()) + ".receipt.json";
        assert_eq!(name.len(), 250);
        let file = tmp.path().join(&name);
        std::fs::write(&file, b"old").expect("test requires legal target basename");
        assert!(preflight_out_writable(&file).is_none());
        let receipt = "{\"kind\":\"mint-receipt\"}\n";
        write_str_atomic(&file, receipt).expect("long receipt basename must commit");
        assert_eq!(std::fs::read(&file).unwrap(), receipt.as_bytes());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[test]
    fn preflight_out_passes_writable_shapes() {
        // P6-N8: bare filenames and existing parents pass the
        // precheck (the write seam owns real failures); a
        // parent-that-is-a-file refuses (a write certain to fail).
        assert_eq!(preflight_out_writable(Path::new("report.jsonl")), None);
        let scratch = kryprobe_testkit::TempDir::named("k3-2-preflight-ok").expect("scratch dir");
        assert_eq!(
            preflight_out_writable(&scratch.path().join("report.jsonl")),
            None
        );
        let file = scratch.path().join("plain");
        std::fs::write(&file, b"x").expect("seed file");
        assert!(
            preflight_out_writable(&file.join("report.jsonl"))
                .is_some_and(|detail| detail.contains("not a directory")),
            "parent file refuses"
        );
        assert!(
            preflight_out_writable(&scratch.path().join("absent").join("r.jsonl"))
                .is_some_and(|detail| detail.contains("no such parent directory")),
            "missing parent refuses"
        );
        // A parent symlinking to a directory passes (the write seam
        // would succeed); a dangling link refuses like a missing
        // parent.
        #[cfg(unix)]
        {
            let target = scratch.path().join("real");
            std::fs::create_dir(&target).expect("seed dir");
            let link = scratch.path().join("link");
            std::os::unix::fs::symlink(&target, &link).expect("seed link");
            assert_eq!(
                preflight_out_writable(&link.join("report.jsonl")),
                None,
                "symlink-to-dir parent passes"
            );
            let dangling = scratch.path().join("dangling");
            std::os::unix::fs::symlink(scratch.path().join("absent"), &dangling)
                .expect("seed dangling link");
            assert!(
                preflight_out_writable(&dangling.join("r.jsonl"))
                    .is_some_and(|detail| detail.contains("no such parent directory")),
                "dangling parent refuses"
            );
        }
    }

    #[test]
    fn hoisted_source_check_keeps_typed_verdict() {
        // P6-N8: the hoisted source check keeps the exact typed
        // verdict (good --out + bogus source -> exit 4, no write
        // seam, no file) — failure precedes the write attempt.
        let scratch = kryprobe_testkit::TempDir::named("k3-2-source").expect("scratch dir");
        let good = scratch.path().join("should-not-exist.jsonl");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_report_live(
            "bogus-source",
            Some(0),
            ReportFormat::Jsonl,
            Some(&good),
            None,
            LifecycleProfile::RequestLifecycle,
            false,
            false,
            false,
            None,
            &FilterArgs::default(),
            kryprobe_report::workload::GroupBy::None,
            None,
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 4);
        assert!(stdout.is_empty());
        let detail = String::from_utf8(stderr).expect("utf-8");
        assert_eq!(
            detail,
            "report: live session unusable: unsupported live source 'bogus-source': only 'kernel-crypto' is captured live\n"
        );
        assert!(!good.exists());
    }

    fn report_workload_opts() -> WorkloadFinishOpts {
        WorkloadFinishOpts {
            group_by: GroupBy::Cgroup,
            filter_cgroup_id: None,
            metadata_file: None,
            profile: "api-returns".to_owned(),
            requested_duration_secs: Some(60),
        }
    }

    // Offline finalization contract: existing scripted outcomes only.
    // The workload fixture has NoPrincipal and never launches a helper.
    fn report_stop_case(
        outcome: LiveOutcome,
        format: ReportFormat,
        workload: bool,
        save: bool,
        expected: i32,
    ) -> (String, String) {
        let temp = kryprobe_testkit::TempDir::named("stop-fidelity").expect("temporary output");
        let file = temp.path().join("saved");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let opts = report_workload_opts();
        let code = finish_report_live(
            Ok(outcome),
            format,
            save.then_some(file.as_path()),
            &FilterArgs::default(),
            workload.then_some(&opts),
            &mut stdout,
            &mut stderr,
        );
        let diagnostic = String::from_utf8(stderr).expect("diagnostic text");
        assert_eq!(code, expected, "{diagnostic}");
        let text = if save {
            assert!(stdout.is_empty());
            std::fs::read_to_string(&file).expect("saved report")
        } else {
            String::from_utf8(stdout).expect("report text")
        };
        assert!(!text.is_empty());
        (text, diagnostic)
    }

    fn mentions_stop(text: &str) -> bool {
        text.contains("SIGINT") || text.to_lowercase().contains("interrupt")
    }

    #[test]
    fn review_stop_regular_human_control() {
        let (body, diag) = report_stop_case(json_fixture(), ReportFormat::Human, false, true, 0);
        assert!(body.contains("COMPLETE"));
        assert!(!mentions_stop(&body) && !mentions_stop(&diag));
    }

    #[test]
    fn review_stop_workload_not_interrupted_control() {
        for format in [ReportFormat::Human, ReportFormat::WorkloadJson] {
            let (_, diag) = report_stop_case(workload_outcome(), format, true, false, 3);
            assert!(!mentions_stop(&diag));
        }
    }

    #[test]
    fn review_stop_ordinary_partial_control() {
        let mut outcome = partial_fixture();
        outcome.interrupted = true;
        let (_, diag) = report_stop_case(outcome, ReportFormat::Human, false, false, 3);
        assert!(mentions_stop(&diag));
    }

    #[test]
    fn review_stop_workload_human_names_interruption() {
        let mut outcome = workload_outcome();
        outcome.interrupted = true;
        let (_, diag) = report_stop_case(outcome, ReportFormat::Human, true, false, 3);
        assert!(
            mentions_stop(&diag),
            "workload text mode: no interruption notice"
        );
    }

    #[test]
    fn review_stop_workload_json_names_interruption() {
        let mut outcome = workload_outcome();
        outcome.interrupted = true;
        let (_, diag) = report_stop_case(outcome, ReportFormat::WorkloadJson, true, true, 3);
        assert!(
            mentions_stop(&diag),
            "saved workload JSON: no interruption notice"
        );
    }

    #[test]
    fn review_stop_saved_human_preserves_interruption() {
        let normal = partial_fixture();
        let mut cut = normal.clone();
        cut.interrupted = true;
        let (original, _) = report_stop_case(normal, ReportFormat::Human, false, true, 3);
        let (saved, diag) = report_stop_case(cut, ReportFormat::Human, false, true, 3);
        assert!(mentions_stop(&diag));
        assert!(
            saved != original && mentions_stop(&saved),
            "saved text loses interruption when stderr is not retained"
        );
    }

    #[test]
    fn review_stop_saved_human_distinguishes_complete_dimensions_and_short_window() {
        let mut outcome = json_fixture();
        outcome.interrupted = true;
        let (saved, diag) = report_stop_case(outcome, ReportFormat::Human, false, true, 3);
        assert!(mentions_stop(&diag));
        assert!(
            mentions_stop(&saved) || saved.contains("PARTIAL"),
            "synthetic fully measured cut window has no partial marker: {saved}"
        );
        // P2D fix1 (tier-2 finding 2): the joined human trailer
        // names the cut even with clean coverage dimensions.
        assert!(
            saved.contains("PARTIAL: interrupted\n"),
            "trailer joins the interruption: {saved}"
        );
    }

    #[test]
    fn live_interrupted_workload_emits_v3_with_window_state() {
        // v0.4.0 B3: an interrupted live workload finish emits v3 bytes
        // (v3 const + window.state = interrupted), and the saved human
        // text carries the cmd_report-owned suffix.
        let mut outcome = workload_outcome();
        outcome.interrupted = true;
        let finished = crate::workload::finish_workload_report(&outcome, &report_workload_opts())
            .expect("assembles");
        assert_eq!(
            finished.report.window.as_ref().map(|w| w.state),
            Some(WindowState::Interrupted)
        );
        let bytes = finished.report.to_json_bytes().expect("encodes");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            value["schema"],
            kryprobe_report::validate::workload_v3::SCHEMA_ID
        );
        assert_eq!(value["window"]["state"], "interrupted");
        let (saved, diag) = report_stop_case(outcome, ReportFormat::Human, true, true, 3);
        assert!(mentions_stop(&diag));
        assert!(
            saved.contains("window: interrupted (partial window)"),
            "saved workload-human marks the cut window:\n{saved}"
        );
    }

    #[test]
    fn producer_emits_v2_when_clean() {
        // v0.4.0 B3: an uninterrupted live workload finish emits v2
        // bytes with no window claim — identical to today.
        let finished =
            crate::workload::finish_workload_report(&workload_outcome(), &report_workload_opts())
                .expect("assembles");
        assert_eq!(finished.report.window, None);
        let bytes = finished.report.to_json_bytes().expect("encodes");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            value["schema"],
            kryprobe_report::validate::workload_v2::SCHEMA_ID
        );
        assert!(value.get("window").is_none());
        assert!(
            !String::from_utf8(bytes).expect("utf-8").contains("window"),
            "clean v2 bytes carry no window wording at all"
        );
    }

    #[test]
    fn replay_interrupted_v3_suffix_and_exit() {
        // v0.4.0 B3: replay of an interrupted doc renders the window
        // suffix and exits 3 even with otherwise-complete coverage —
        // replay describes stored coverage while the original command's
        // exit/stderr carried the stop reason (replay stderr silent).
        use kryprobe_core::workload::{ScopePartition, SnapshotConsistency};
        use kryprobe_report::workload::{
            CoverageLevel, MetadataAvailability, ReportCoverage, ReportInterval, ReportLedger,
            ReportScope, ReportSession, WorkloadReport, WorkloadSelector,
        };
        let report = WorkloadReport {
            session: ReportSession {
                session_id: "0123456789abcdef0123456789abcdef".to_string(),
                kernel_identity: "test-release/test-boot-id".to_string(),
            },
            interval: ReportInterval {
                start_ns: 100,
                end_ns: 1000,
                consistency: SnapshotConsistency::Quiescent,
            },
            profile: "api-returns".to_string(),
            boundary: kryprobe_core::workload::ObservationBoundary::ApiReturn,
            rows: Vec::new(),
            ledger: ReportLedger {
                system_total: 0,
                per_context_sum: 0,
                unknown: 0,
                consistency: SnapshotConsistency::Quiescent,
                gap_unreconciled: false,
                system_saturated: false,
                per_context_saturated: false,
                refused_inserts: 0,
            },
            partition: ScopePartition::from_counts(0, 0, 0).expect("partition"),
            selector: WorkloadSelector::None,
            scope: ReportScope::Unscoped,
            group_by: GroupBy::None,
            metadata: MetadataAvailability::Available,
            coverage: ReportCoverage {
                capture: CoverageLevel::Complete,
                attribution: CoverageLevel::Complete,
                metadata: CoverageLevel::Complete,
                correlation: CoverageLevel::Complete,
            },
            window: Some(kryprobe_report::workload::WorkloadWindow::state_only(
                kryprobe_report::workload::WindowState::Interrupted,
            )),
            readiness: None,
            pre_live_count: None,
            version: kryprobe_report::workload::ReportVersion::V3,
        };
        let bytes = report.to_json_bytes().expect("encodes");
        let scratch = kryprobe_testkit::TempDir::named("k3-file-v3").expect("scratch");
        let path = write_file(scratch.path(), "interrupted.json", &bytes);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 3);
        let text = String::from_utf8(stdout).expect("utf-8");
        assert!(
            text.contains("window: interrupted (partial window)"),
            "replay marks the stored cut window:\n{text}"
        );
        // P2D: the v3 line stays byte-identical and state-only — no
        // full WINDOW line, no durations, no stop reason ever.
        assert!(
            text.ends_with("window: interrupted (partial window)\n"),
            "v3 suffix is the exact closing line:\n{text}"
        );
        assert!(
            !text.contains("WINDOW ")
                && !text.contains("duration_ns")
                && !text.contains("stop_reason"),
            "v3 never gains v4 window words:\n{text}"
        );
        assert!(
            stderr.is_empty(),
            "replay stderr stays silent: {}",
            String::from_utf8_lossy(&stderr)
        );
    }

    #[test]
    fn shared_workload_renderer_ignores_window_state() {
        // v0.4.0 B3: the window line never enters the shared renderer —
        // `watch` output is byte-identical with or without interruption.
        let finished =
            crate::workload::finish_workload_report(&workload_outcome(), &report_workload_opts())
                .expect("assembles");
        let plain = workload_outcome();
        let mut cut = plain.clone();
        cut.interrupted = true;
        assert_eq!(
            render_workload_text(&plain, &finished),
            render_workload_text(&cut, &finished),
            "shared renderer ignores outcome.interrupted"
        );
        assert!(
            !render_workload_text(&cut, &finished).contains("window:"),
            "no window line in the shared renderer"
        );
        let finished_cut = crate::workload::finish_workload_report(&cut, &report_workload_opts())
            .expect("assembles");
        let mut unmarked = finished_cut.report.clone();
        unmarked.window = None;
        assert_eq!(
            finished_cut.report.render_text(),
            unmarked.render_text(),
            "typed render ignores the window claim"
        );
    }

    #[test]
    fn workload_report_finish_exits_on_evidence() {
        // M1: live workload finishes render text (human) or bytes
        // (workload-json) and exit on the report evidence (0
        // complete, 3 named gaps — the raw-ID fixture gaps).
        for format in [ReportFormat::Human, ReportFormat::WorkloadJson] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = finish_report_live(
                Ok(workload_outcome()),
                format,
                None,
                &FilterArgs::default(),
                Some(&report_workload_opts()),
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(code, 3, "raw-ID fixture gaps name exit 3");
            let text = String::from_utf8(stdout).expect("utf-8");
            if format == ReportFormat::Human {
                assert!(text.contains("workload-report v2 session"), "{text}");
                assert!(text.contains("gap unreconciled"), "{text}");
            } else {
                // Stored bytes replay identically (the FILE path
                // below consumes this same shape).
                let replay =
                    kryprobe_report::workload::report_from_bytes(text.as_bytes()).expect("replays");
                assert_eq!(replay.rows.len(), 2);
                assert!(replay.ledger.gap_unreconciled);
            }
        }
    }

    #[test]
    fn workload_report_out_writes_atomically() {
        let scratch = kryprobe_testkit::TempDir::named("k3-report-out").expect("scratch");
        let out = scratch.path().join("report.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(workload_outcome()),
            ReportFormat::WorkloadJson,
            Some(&out),
            &FilterArgs::default(),
            Some(&report_workload_opts()),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        assert!(stdout.is_empty());
        let bytes = std::fs::read(&out).expect("written");
        kryprobe_report::workload::report_from_bytes(&bytes).expect("stored bytes replay");
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains(&format!("wrote {}", out.display()))
        );
    }

    #[test]
    fn workload_report_without_capture_is_internal() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            Some(&report_workload_opts()),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        // The defensive historical arm (unreachable via the CLI —
        // workload-json always pairs with workload mode there).
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::WorkloadJson,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
    }

    fn write_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("fixture written");
        path
    }

    #[test]
    fn report_file_replays_v2_identically() {
        // M1: stored v2 bytes render exactly as live and exit on the
        // stored evidence (3 here — the fixture gaps) with no host
        // queries (replay works after workloads disappear).
        let finished =
            crate::workload::finish_workload_report(&workload_outcome(), &report_workload_opts())
                .expect("assembles");
        let bytes = finished.report.to_json_bytes().expect("encodes");
        let live_text = finished.report.render_text();
        let scratch = kryprobe_testkit::TempDir::named("k3-file-v2").expect("scratch");
        let path = write_file(scratch.path(), "stored.json", &bytes);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(&path, &mut stdout, &mut stderr);
        assert_eq!(code, 3);
        assert_eq!(String::from_utf8(stdout).expect("utf-8"), live_text);
    }

    #[test]
    fn report_file_complete_v2_exits_zero() {
        // A stored COMPLETE report (quiescent, all coverage
        // complete) replays to 0 — the exit reads the stored
        // evidence, and replay honors bytes the live path cannot
        // currently produce (fence proof pending).
        use kryprobe_core::workload::{ScopePartition, SnapshotConsistency};
        use kryprobe_report::workload::{
            CoverageLevel, MetadataAvailability, ReportCoverage, ReportInterval, ReportLedger,
            ReportScope, ReportSession, WorkloadReport, WorkloadSelector,
        };
        let report = WorkloadReport {
            session: ReportSession {
                session_id: "0123456789abcdef0123456789abcdef".to_string(),
                kernel_identity: "test-release/test-boot-id".to_string(),
            },
            interval: ReportInterval {
                start_ns: 100,
                end_ns: 1000,
                consistency: SnapshotConsistency::Quiescent,
            },
            profile: "api-returns".to_string(),
            boundary: kryprobe_core::workload::ObservationBoundary::ApiReturn,
            rows: Vec::new(),
            ledger: ReportLedger {
                system_total: 0,
                per_context_sum: 0,
                unknown: 0,
                consistency: SnapshotConsistency::Quiescent,
                gap_unreconciled: false,
                system_saturated: false,
                per_context_saturated: false,
                refused_inserts: 0,
            },
            partition: ScopePartition::from_counts(0, 0, 0).expect("partition"),
            selector: WorkloadSelector::None,
            scope: ReportScope::Unscoped,
            group_by: GroupBy::None,
            metadata: MetadataAvailability::Available,
            coverage: ReportCoverage {
                capture: CoverageLevel::Complete,
                attribution: CoverageLevel::Complete,
                metadata: CoverageLevel::Complete,
                correlation: CoverageLevel::Complete,
            },
            window: None,
            readiness: None,
            pre_live_count: None,
            version: kryprobe_report::workload::ReportVersion::V2,
        };
        let bytes = report.to_json_bytes().expect("encodes");
        let scratch = kryprobe_testkit::TempDir::named("k3-file-v2c").expect("scratch");
        let path = write_file(scratch.path(), "complete.json", &bytes);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 0);
        assert!(
            String::from_utf8(stdout)
                .expect("utf-8")
                .contains("workload-report v2 session")
        );
    }

    #[test]
    fn report_file_v1_renders_limitations_or_refuses() {
        // Legacy v1 docs render their stored partition plus four
        // limitations (3); scoped v1 docs refuse (2).
        let scratch = kryprobe_testkit::TempDir::named("k3-file-v1").expect("scratch");
        let unscoped = serde_json::json!({
            "schema": kryprobe_report::validate::workload_v1::SCHEMA_ID,
            "session": {"session_id": "0123456789abcdef0123456789abcdef", "kernel_identity": "7.0.14"},
            "interval": {"start_ns": "100", "end_ns": "200", "consistency": "quiescent"},
            "profile": "api-returns",
            "boundary": "api_return",
            "contexts": [],
            "partition": {"matched": "10", "nonmatched": "0", "unknown_match": "0"},
            "selectors": {},
            "coverage": {"capture": "complete", "attribution": "complete", "metadata": "unavailable", "correlation": "complete"},
        });
        let path = write_file(
            scratch.path(),
            "legacy.json",
            serde_json::to_string(&unscoped).expect("json").as_bytes(),
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 3);
        let text = String::from_utf8(stdout).expect("utf-8");
        assert!(text.contains("workload-report v1 (legacy)"), "{text}");
        assert!(text.contains("limitations"), "{text}");

        // A repeated key has no single meaning, also in this old format.
        let twice = serde_json::to_string(&unscoped).expect("json").replacen(
            "\"matched\":\"10\"",
            "\"matched\":\"10\",\"matched\":\"0\"",
            1,
        );
        let path = write_file(scratch.path(), "twice.json", twice.as_bytes());
        assert_eq!(run(&path, &mut Vec::new(), &mut Vec::new()), 2);

        let mut scoped = unscoped.clone();
        scoped["selectors"] = serde_json::json!({"kind": "cgroup-id"});
        let path = write_file(
            scratch.path(),
            "scoped.json",
            serde_json::to_string(&scoped).expect("json").as_bytes(),
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 2);
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains("workload-report-v1 refused")
        );
    }

    #[test]
    fn report_file_invalid_v2_is_usage_not_render() {
        // The v2 marker with a broken body exits 2 and renders
        // nothing (never a partial render).
        let scratch = kryprobe_testkit::TempDir::named("k3-file-v2x").expect("scratch");
        let broken = serde_json::json!({
            "schema": kryprobe_report::validate::workload_v2::SCHEMA_ID,
            "session": {"session_id": "short", "kernel_identity": "k"},
        });
        let path = write_file(
            scratch.path(),
            "broken.json",
            serde_json::to_string(&broken).expect("json").as_bytes(),
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 2);
        assert!(stdout.is_empty());
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains("workload-report-v2 invalid")
        );
        // A small non-schema JSON doc keeps the legacy path (findings,
        // not a workload refusal).
        let path = write_file(scratch.path(), "other.json", b"{\"hello\": 1}");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(&path, &mut stdout, &mut stderr);
        assert_eq!(code, 2);
        assert!(
            !String::from_utf8(stderr)
                .expect("utf-8")
                .contains("workload-report-v2")
        );
    }

    fn session_fixture(state: kryprobe_report::ApiTerminalState, stop: Option<&str>) -> Vec<u8> {
        use kryprobe_report::api_session::{
            ApiSessionAssembly, SessionBoundaryRow, SessionTerminalRow, assemble_api_session,
        };
        let terminal_rows = vec![SessionTerminalRow {
            kh: 7,
            family: 3,
            op: 5,
            result: 0,
            context: 0,
            algorithm: "sha256".to_string(),
            driver: None,
            cgroup_id: 42,
            tgid: 4242,
            uid: 1000,
            start_ns: 555,
            execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
            calls: 40,
        }];
        let session = assemble_api_session(ApiSessionAssembly {
            session_id: "0123456789abcdef0123456789abcdef".to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: kryprobe_report::ReadinessReceipt {
                canary_seen: 32,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: kryprobe_report::AttachCoverage::Complete,
                live_since_ns: Some(2_000),
                failure_reason: None,
                foreign_error_rows: 0,
                driven_agg_calls: 40,
                driven_who_calls: 40,
                ktot_gap: Some(0),
                capture_tgid: 4242,
            },
            boundary: vec![SessionBoundaryRow {
                kh: 7,
                tgid: 4242,
                calls: 32,
            }],
            pre_stamp_ns: 1_000,
            terminal_rows,
            terminal_ns: 9_000,
            started_ns: 500,
            consistency: kryprobe_core::workload::SnapshotConsistency::Quiescent,
            terminal: kryprobe_report::ApiSessionTerminal {
                state,
                stop_reason: stop.map(str::to_owned),
                ended_ns: 9_000,
            },
        })
        .expect("v1 assembles");
        session.to_json_bytes().expect("encodes")
    }

    /// P2B: stored session/v1 bytes replay through the report route —
    /// canonical JSON on stdout, exit by the stored terminal (0
    /// complete, 3 interrupted/failed evidence, 2 invalid).
    #[test]
    fn report_file_replays_session_v1() {
        let scratch = kryprobe_testkit::TempDir::named("p2b-file-v1").expect("scratch");
        let complete = session_fixture(kryprobe_report::ApiTerminalState::Complete, None);
        let path = write_file(scratch.path(), "session.json", &complete);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 0);
        let mut expected = String::from_utf8(complete).expect("utf-8");
        expected.push('\n');
        assert_eq!(String::from_utf8(stdout).expect("utf-8"), expected);
        assert!(stderr.is_empty());

        let interrupted = session_fixture(
            kryprobe_report::ApiTerminalState::Interrupted,
            Some("sigint"),
        );
        let path = write_file(scratch.path(), "cut.json", &interrupted);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 3);

        let failed = session_fixture(
            kryprobe_report::ApiTerminalState::Failed,
            Some("terminal_gap:gap=3"),
        );
        let path = write_file(scratch.path(), "failed.json", &failed);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 3);

        let text = String::from_utf8(session_fixture(
            kryprobe_report::ApiTerminalState::Complete,
            None,
        ))
        .expect("utf-8");
        let broken = text.replacen("\"canary_seen\":\"32\"", "\"canary_seen\":\"xx\"", 1);
        let path = write_file(scratch.path(), "broken.json", broken.as_bytes());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 2);
        assert!(stdout.is_empty());
    }

    /// P2BC fix1: contradictory session/v1 stored bytes replay
    /// exit 2 (never 0) — a no-live failure receipt paired with a
    /// `complete` terminal, and a live `complete` over an unproven
    /// interval — each with every OTHER rule clean so only the
    /// correlation refuses.
    #[test]
    fn report_file_refuses_contradictory_session_v1() {
        let scratch = kryprobe_testkit::TempDir::named("p2b-fix1-v1").expect("scratch");
        let complete = session_fixture(kryprobe_report::ApiTerminalState::Complete, None);
        // No-live + complete: drop the measured row (phase
        // coherence would otherwise refuse first), null the
        // declaration, keep the `complete` terminal.
        let mut value: serde_json::Value = serde_json::from_slice(&complete).expect("json");
        value["readiness"]["live_since_ns"] = serde_json::Value::Null;
        value["readiness"]["failure_reason"] = serde_json::json!("canary_incomplete");
        value["rows"] = serde_json::json!([value["rows"][0].clone()]);
        let hostile = serde_json::to_vec(&value).expect("serializes");
        let path = write_file(scratch.path(), "nolive-complete.json", &hostile);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 2);
        assert!(stdout.is_empty());
        // Pending fence: the live `complete` over an unproven
        // interval refuses the same way.
        let mut fenced: serde_json::Value = serde_json::from_slice(&complete).expect("json");
        fenced["interval"]["consistency"] = serde_json::json!("unproven");
        let hostile = serde_json::to_vec(&fenced).expect("serializes");
        let path = write_file(scratch.path(), "fenced-complete.json", &hostile);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 2);
        assert!(stdout.is_empty());
    }

    /// P2C: a stored v4 replay carries the renderer's WINDOW line —
    /// and never the v3 state-only suffix alongside it.
    #[test]
    fn report_file_v4_replay_carries_window_line_only() {
        let finished =
            crate::workload::finish_workload_report(&workload_outcome(), &report_workload_opts())
                .expect("assembles");
        let mut report = finished.report;
        report.version = kryprobe_report::workload::ReportVersion::V4;
        report.window = Some(kryprobe_report::workload::WorkloadWindow {
            state: kryprobe_report::workload::WindowState::Interrupted,
            requested_duration_ns: Some(60_000_000_000),
            actual_duration_ns: Some(report.interval.end_ns - report.interval.start_ns),
            stop_reason: Some("sigint".to_string()),
        });
        let bytes = report.to_json_bytes().expect("encodes");
        let scratch = kryprobe_testkit::TempDir::named("p2c-file-v4").expect("scratch");
        let path = write_file(scratch.path(), "stored.json", &bytes);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(&path, &mut stdout, &mut stderr);
        assert_eq!(code, 3);
        let text = String::from_utf8(stdout).expect("utf-8");
        assert!(
            text.contains("WINDOW state=interrupted"),
            "v4 replay carries the WINDOW line:\n{text}"
        );
        assert!(
            !text.contains("window: interrupted (partial window)"),
            "no v3 suffix alongside the WINDOW line:\n{text}"
        );
    }

    /// P2BC fix1: a no-live failure receipt paired with
    /// `window.state=complete` replays exit 2 (never 0) — with
    /// every other rule clean — while the legitimate R4 pair
    /// (`interrupted` + the failure stop reason) replays exit 3
    /// with the WINDOW line.
    #[test]
    fn report_file_v4_replay_refuses_contradictory_window() {
        let finished =
            crate::workload::finish_workload_report(&workload_outcome(), &report_workload_opts())
                .expect("assembles");
        let mut report = finished.report;
        report.version = kryprobe_report::workload::ReportVersion::V4;
        report.window = Some(kryprobe_report::workload::WorkloadWindow {
            state: kryprobe_report::workload::WindowState::Interrupted,
            requested_duration_ns: Some(60_000_000_000),
            actual_duration_ns: Some(report.interval.end_ns - report.interval.start_ns),
            stop_reason: Some("canary_interrupted:seen=0".to_string()),
        });
        report.readiness = Some(kryprobe_report::ReadinessReceipt {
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
        });
        report.pre_live_count = Some(2);
        let bytes = report.to_json_bytes().expect("encodes");
        let scratch = kryprobe_testkit::TempDir::named("p2c-fix1-v4").expect("scratch");
        // Legitimate R4 pair replays as before: exit 3 + WINDOW line.
        let path = write_file(scratch.path(), "r4.json", &bytes);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 3);
        let text = String::from_utf8(stdout).expect("utf-8");
        assert!(
            text.contains("WINDOW state=interrupted"),
            "R4 replay carries the WINDOW line:\n{text}"
        );
        // The same bytes with the window flipped to `complete`
        // refuse: exit 2, empty stdout.
        let mut hostile: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        hostile["window"]["state"] = serde_json::json!("complete");
        hostile["window"]["stop_reason"] = serde_json::Value::Null;
        let hostile_bytes = serde_json::to_vec(&hostile).expect("serializes");
        let path = write_file(scratch.path(), "nolive-complete.json", &hostile_bytes);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(run(&path, &mut stdout, &mut stderr), 2);
        assert!(stdout.is_empty());
    }

    /// P2D gated outcome: healthy coverage, a canary key fully
    /// pre-live at the capture tgid (two cumulative ticks), a
    /// same-algorithm user key fully measured at a foreign tgid, the
    /// v1 session from the real producer, and populated capture
    /// facts. `terminal` selects the v1 terminal state.
    fn gated_session(
        terminal: kryprobe_report::ApiTerminalState,
        stop: Option<&str>,
    ) -> kryprobe_report::ApiReturnSession {
        use kryprobe_report::api_session::{
            ApiSessionAssembly, SessionBoundaryRow, SessionTerminalRow, assemble_api_session,
        };
        let row = |kh: u64, tgid: u32, calls: u64| SessionTerminalRow {
            kh,
            family: 3,
            op: 5,
            result: 0,
            context: 0,
            algorithm: "sha256".to_string(),
            driver: None,
            cgroup_id: 42,
            tgid,
            uid: 1000,
            start_ns: 555,
            execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
            calls,
        };
        assemble_api_session(ApiSessionAssembly {
            session_id: "0123456789abcdef0123456789abcdef".to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: kryprobe_report::ReadinessReceipt {
                canary_seen: 32,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: kryprobe_report::AttachCoverage::Complete,
                live_since_ns: Some(2_000),
                failure_reason: None,
                foreign_error_rows: 0,
                driven_agg_calls: 40,
                driven_who_calls: 40,
                ktot_gap: Some(0),
                capture_tgid: 4242,
            },
            boundary: vec![SessionBoundaryRow {
                kh: 0xc1,
                tgid: 4242,
                calls: 32,
            }],
            pre_stamp_ns: 1_000,
            terminal_rows: vec![row(0xc1, 4242, 32), row(0xc2, 7777, 100)],
            terminal_ns: 9_000,
            started_ns: 500,
            consistency: kryprobe_core::workload::SnapshotConsistency::Quiescent,
            terminal: kryprobe_report::ApiSessionTerminal {
                state: terminal,
                stop_reason: stop.map(str::to_owned),
                ended_ns: 9_000,
            },
        })
        .expect("gated v1 assembles")
    }

    fn gated_outcome() -> LiveOutcome {
        let mut outcome = json_fixture();
        outcome.observations = vec![
            who_obs(1, 0xc1, 4242, "canaryx", 0, 20),
            who_obs(2, 0xc2, 7777, "userx", 1000, 100),
            who_obs(3, 0xc1, 4242, "canaryx", 0, 32),
        ];
        outcome.api_session = Some(gated_session(ApiTerminalState::Complete, None));
        outcome.capture_window = Some(crate::live::LiveCaptureWindow {
            requested_duration_ns: Some(8_000_000_000),
            actual_duration_ns: Some(7_000),
            stop_reason: None,
        });
        outcome
    }

    /// P2D: clean partial completion and SIGINT both exit 3 but stay
    /// distinguishable in live JSON (`interrupted` + `stop_reason`).
    #[test]
    fn live_json_distinguishes_clean_partial_vs_sigint() {
        // Clean complete: status complete, uninterrupted, no stop.
        let text = render_report_json(&gated_outcome()).expect("renders");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parses");
        assert_eq!(doc["verdict"]["status"], "complete");
        assert_eq!(doc["verdict"]["interrupted"], false);
        assert_eq!(
            doc["capture_window"]["stop_reason"],
            serde_json::Value::Null
        );
        // Clean partial (gaps, no SIGINT): partial + uninterrupted +
        // null stop — exit 3 without an interruption word.
        let text = render_report_json(&partial_fixture()).expect("renders");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parses");
        assert_eq!(doc["verdict"]["status"], "partial");
        assert_eq!(doc["verdict"]["interrupted"], false);
        assert_eq!(doc["capture_window"], serde_json::Value::Null);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(partial_fixture()),
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        // SIGINT: partial + interrupted + named stop — exit 3 WITH
        // the interruption word.
        let mut outcome = gated_outcome();
        outcome.interrupted = true;
        outcome.capture_window.as_mut().expect("window").stop_reason = Some("sigint".to_string());
        let text = render_report_json(&outcome).expect("renders");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parses");
        assert_eq!(doc["verdict"]["status"], "partial");
        assert_eq!(doc["verdict"]["interrupted"], true);
        assert_eq!(doc["capture_window"]["stop_reason"], "sigint");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(outcome),
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
    }

    /// P2D: the live `capture_window` mirrors the v4 window fields —
    /// u64-as-string durations like the v4 codec, nullable stop.
    #[test]
    fn live_json_capture_window_values() {
        let text = render_report_json(&gated_outcome()).expect("renders");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parses");
        assert_eq!(
            doc["capture_window"],
            serde_json::json!({
                "requested_duration_ns": "8000000000",
                "actual_duration_ns": "7000",
                "stop_reason": null,
            })
        );
    }

    /// P2D finding-1 honor: a terminally-failed v1 never validates
    /// the live surfaces — JSON status reads partial and the exit is
    /// 3 even with otherwise-clean coverage, and the stop reason
    /// names the v1 failure on both JSON and human. P2D fix1
    /// (tier-2 finding 2): the human coverage trailer joins the v1
    /// terminal too — PARTIAL above the WINDOW, never COMPLETE.
    #[test]
    fn failed_v1_session_never_validates_live() {
        let mut outcome = gated_outcome();
        outcome.api_session = Some(gated_session(
            ApiTerminalState::Failed,
            Some("terminal_reconcile:agg=100,who=99"),
        ));
        outcome.capture_window.as_mut().expect("window").stop_reason =
            Some("terminal_reconcile:agg=100,who=99".to_string());
        assert!(!live_validated(&outcome));
        let text = render_report_json(&outcome).expect("renders");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parses");
        assert_eq!(doc["verdict"]["status"], "partial");
        assert_eq!(doc["verdict"]["interrupted"], false);
        assert_eq!(
            doc["capture_window"]["stop_reason"],
            "terminal_reconcile:agg=100,who=99"
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(outcome.clone()),
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3, "failed v1 exits 3 on clean coverage");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(outcome),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        let human = String::from_utf8(stdout).expect("utf-8");
        assert!(
            human.contains("WINDOW state=interrupted")
                && human.contains("stop_reason=terminal_reconcile:agg=100,who=99"),
            "human names the v1 failure: {human}"
        );
        assert!(
            human.contains("PARTIAL: session\n"),
            "trailer joins the failed v1: {human}"
        );
        assert!(
            !human.contains("COMPLETE\n"),
            "no COMPLETE above the failed-v1 WINDOW: {human}"
        );
    }

    /// P2D finding-5 resolution: the live-tables path renders exactly
    /// one full WINDOW line and never the v3-only suffix — gated or
    /// ungated, stdout or saved file (stdout and file carry the same
    /// window bytes).
    #[test]
    fn live_tables_window_line_never_doubles_suffix() {
        for gated in [false, true] {
            let mut outcome = if gated {
                let mut outcome = gated_outcome();
                outcome.api_session =
                    Some(gated_session(ApiTerminalState::Interrupted, Some("sigint")));
                outcome
            } else {
                json_fixture()
            };
            outcome.interrupted = true;
            outcome.capture_window = Some(crate::live::LiveCaptureWindow {
                requested_duration_ns: Some(8_000_000_000),
                actual_duration_ns: Some(1_500),
                stop_reason: Some("sigint".to_string()),
            });
            let scratch = kryprobe_testkit::TempDir::named("p2d-window").expect("scratch dir");
            let file = scratch.path().join(format!("live-{gated}.txt"));
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = finish_report_live(
                Ok(outcome),
                ReportFormat::Human,
                Some(&file),
                &FilterArgs::default(),
                None,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(code, 3);
            assert!(stdout.is_empty(), "file mode prints no stdout");
            let saved = std::fs::read_to_string(&file).expect("saved bytes");
            assert_eq!(
                saved.matches("WINDOW ").count(),
                1,
                "exactly one WINDOW line (gated={gated}):\n{saved}"
            );
            assert!(
                !saved.contains("window: interrupted"),
                "no v3 suffix on the live path (gated={gated}):\n{saved}"
            );
            assert!(
                saved.contains(
                    "WINDOW state=interrupted requested_duration_ns=8000000000 actual_duration_ns=1500 stop_reason=sigint\n"
                ),
                "full window values (gated={gated}):\n{saved}"
            );
            // Stdout carries the same window bytes as the file.
            let mut outcome = if gated {
                let mut outcome = gated_outcome();
                outcome.api_session =
                    Some(gated_session(ApiTerminalState::Interrupted, Some("sigint")));
                outcome
            } else {
                json_fixture()
            };
            outcome.interrupted = true;
            outcome.capture_window = Some(crate::live::LiveCaptureWindow {
                requested_duration_ns: Some(8_000_000_000),
                actual_duration_ns: Some(1_500),
                stop_reason: Some("sigint".to_string()),
            });
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = finish_report_live(
                Ok(outcome),
                ReportFormat::Human,
                None,
                &FilterArgs::default(),
                None,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(code, 3);
            let text = String::from_utf8(stdout).expect("utf-8");
            assert_eq!(text, saved, "stdout and file agree (gated={gated})");
        }
    }

    /// P2D: `--exclude-selftest` end to end through the live finish —
    /// the canary key hides on both surfaces, the same-algorithm user
    /// workload stays visible, and the rendered totals satisfy
    /// `raw = visible + excluded`.
    #[test]
    fn exclude_selftest_finish_end_to_end() {
        // Human: canary hidden, user visible, totals line rendered.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live_with_privacy(
            Ok(gated_outcome()),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            false,
            true,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let human = String::from_utf8(stdout).expect("utf-8");
        assert!(!human.contains("canaryx"), "canary hidden:\n{human}");
        assert!(human.contains("userx"), "user visible:\n{human}");
        assert!(
            human.contains(
                "excluded selftest: rows=1 calls=32 (raw 132 = visible 100 + excluded 32; pre-submitter-selection)\n"
            ),
            "totals line:\n{human}"
        );
        // JSON: canary observations gone, totals object present, the
        // identity holds, and the agg row (system-wide) is untouched.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live_with_privacy(
            Ok(gated_outcome()),
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            false,
            true,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let doc: serde_json::Value = serde_json::from_slice(&stdout).expect("parses");
        let observations = doc["observations"].as_array().expect("array");
        assert!(
            observations
                .iter()
                .all(|obs| obs["backend_payload"]["tgid"] != 4242),
            "no canary tgid in filtered JSON"
        );
        assert!(
            observations
                .iter()
                .any(|obs| obs["backend_payload"]["tgid"] == 7777),
            "user tgid stays in filtered JSON"
        );
        assert_eq!(
            doc["excluded_selftest"],
            serde_json::json!({
                "excluded_rows": 1,
                "excluded_calls": 32,
                "raw_who_calls": 132,
                "visible_who_calls": 100,
            })
        );
    }

    /// Tier-1 finding 2 pin: an in-process caller bypassing the
    /// args layer must not silently ignore the flag in workload
    /// mode or filter a raw jsonl export — both refuse loudly.
    #[test]
    fn exclude_selftest_in_process_misuse_refuses() {
        for (format, workload) in [
            (ReportFormat::Human, Some(report_workload_opts())),
            (ReportFormat::Jsonl, None),
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = finish_report_live_with_privacy(
                Ok(gated_outcome()),
                format,
                None,
                &FilterArgs::default(),
                workload.as_ref(),
                false,
                true,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(code, 1, "misuse refuses: {format:?}");
            assert!(
                String::from_utf8(stderr)
                    .expect("utf-8")
                    .contains("--exclude-selftest needs human/json live mode"),
                "loud refusal: {format:?}"
            );
            assert!(stdout.is_empty(), "nothing rendered: {format:?}");
        }
    }

    /// P2W: without a gated session the flag refuses loudly (no
    /// silent zero-row filtering) — an in-process caller handing an
    /// ungated outcome exits 1 with the gate named and renders
    /// nothing, on both surfaces.
    #[test]
    fn exclude_selftest_ungated_refuses_loudly() {
        for format in [ReportFormat::Human, ReportFormat::Json] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = finish_report_live_with_privacy(
                Ok(json_fixture()),
                format,
                None,
                &FilterArgs::default(),
                None,
                false,
                true,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(code, 1, "ungated cut refuses: {format:?}");
            assert!(
                String::from_utf8(stderr)
                    .expect("utf-8")
                    .contains("--exclude-selftest needs the readiness gate"),
                "loud gate refusal: {format:?}"
            );
            assert!(stdout.is_empty(), "nothing rendered: {format:?}");
        }
    }

    /// P2D finding-1 note (untouched surface): live workload reports
    /// always carry partial capture coverage, so their exit is 3
    /// regardless of the v4 window state — a v4 `complete` there never
    /// validates on its own either.
    #[test]
    fn workload_live_partial_coverage_never_exits_zero() {
        use kryprobe_report::workload::CoverageLevel;
        let finished =
            crate::workload::finish_workload_report(&workload_outcome(), &report_workload_opts())
                .expect("assembles");
        assert_eq!(finished.report.coverage.capture, CoverageLevel::Partial);
        assert_eq!(workload_exit_code(&finished.report, false), 3);
    }

    /// P2W: a refused session/v1 from the real producer — every row
    /// retained `pre_live`, readiness carrying the R-vocabulary
    /// reason with no `live_since`, terminal failed. The refusal
    /// finish persists exactly these bytes.
    fn refused_session(reason: &str) -> kryprobe_report::ApiReturnSession {
        use kryprobe_report::api_session::{
            ApiSessionAssembly, SessionTerminalRow, assemble_api_session,
        };
        assemble_api_session(ApiSessionAssembly {
            session_id: "abcdef0123456789abcdef0123456789".to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: kryprobe_report::ReadinessReceipt {
                canary_seen: 31,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: kryprobe_report::AttachCoverage::Complete,
                live_since_ns: None,
                failure_reason: Some(reason.to_owned()),
                foreign_error_rows: 0,
                driven_agg_calls: 31,
                driven_who_calls: 31,
                ktot_gap: Some(0),
                capture_tgid: 4242,
            },
            boundary: Vec::new(),
            pre_stamp_ns: 9_000,
            terminal_rows: vec![SessionTerminalRow {
                kh: 0xc1,
                family: 3,
                op: 5,
                result: 0,
                context: 0,
                algorithm: "sha256".to_string(),
                driver: None,
                cgroup_id: 42,
                tgid: 4242,
                uid: 1000,
                start_ns: 555,
                execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
                calls: 31,
            }],
            terminal_ns: 9_000,
            started_ns: 500,
            consistency: kryprobe_core::workload::SnapshotConsistency::Quiescent,
            terminal: kryprobe_report::ApiSessionTerminal {
                state: ApiTerminalState::Failed,
                stop_reason: Some(reason.to_owned()),
                ended_ns: 9_000,
            },
        })
        .expect("refused v1 assembles")
    }

    /// P2W: a decided-refusal gate receipt (R-vocabulary reason, no
    /// `live_since`) — the error-side input to the refusal finish.
    fn refused_receipt(reason: &str) -> crate::live::canary::CanaryReceipt {
        crate::live::canary::CanaryReceipt {
            seen: 31,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 12,
            expected_points: 12,
            digest_link: true,
            gaps: Default::default(),
            live_since_ns: None,
            failure_reason: Some(reason.to_owned()),
            foreign_error_rows: 0,
            driven_agg_calls: 31,
            driven_who_calls: 31,
            ktot_gap: Some(0),
            own_tgid: 4242,
            progress: Vec::new(),
            exec_to_live_ms: None,
        }
    }

    /// Linux 7.3 keeps SHA-256 over `AF_ALG` for privileged processes, so
    /// the test digests fail for a user who relies on file capabilities.
    #[test]
    fn a_refused_test_algorithm_says_what_to_do() {
        let reason = "canary_alg_refused:alg=sha256";
        let scratch = kryprobe_testkit::TempDir::named("alg-refused").expect("scratch dir");
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = finish_gated_capture(
            Err(LiveError::CanaryRefused {
                reason: reason.to_owned(),
                receipt: Box::new(refused_receipt(reason)),
                cleanup_error: None,
                api_session: Some(Box::new(refused_session(reason))),
            }),
            &scratch.path().join("raw.json"),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 4);
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(errors.contains("af_alg_restrict"), "{errors}");
        assert!(errors.contains("as root"), "{errors}");
    }

    /// P2W: a decided refusal through the gated finish — typed
    /// reason to stderr, exit 4, empty stdout (no normal report, no
    /// `live_since` on either stream), and the retained refusal
    /// evidence persisted to `--session-out` (all rows pre_live,
    /// terminal failed, byte-identical to the producer bytes).
    #[test]
    fn gated_refusal_reports_typed_and_persists_evidence() {
        let reason = "canary_undercount:seen=31,expected=32";
        let session = refused_session(reason);
        let expected = session.to_json_bytes().expect("encodes");
        let scratch = kryprobe_testkit::TempDir::named("p2w-refusal").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Err(LiveError::CanaryRefused {
                reason: reason.to_owned(),
                receipt: Box::new(refused_receipt(reason)),
                cleanup_error: None,
                api_session: Some(Box::new(session)),
            }),
            &session_path,
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 4);
        assert!(stdout.is_empty(), "refusals omit the normal report");
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(
            errors.contains(&format!("report: live session unusable: {reason}")),
            "typed reason: {errors}"
        );
        assert!(
            !errors.contains("live_since"),
            "live_since withheld: {errors}"
        );
        let persisted = std::fs::read(&session_path).expect("session persisted");
        assert_eq!(persisted, expected, "canonical producer bytes");
        let replay = kryprobe_report::ApiReturnSession::from_bytes(&persisted).expect("replays");
        assert_eq!(replay.readiness.live_since_ns, None);
        assert_eq!(replay.readiness.failure_reason.as_deref(), Some(reason));
        assert!(
            replay
                .rows
                .iter()
                .all(|row| row.phase == kryprobe_report::RowPhase::PreLive),
            "refusal retains all rows pre_live"
        );
        assert_eq!(replay.terminal.state, ApiTerminalState::Failed);
    }

    /// P2W: retention or cleanup failure on the refusal path
    /// surfaces on stderr while exit 4 is preserved — a missing
    /// retention sample, a secondary cleanup error, and an
    /// unwritable session destination all keep the decided exit.
    #[test]
    fn gated_refusal_surfaces_retention_and_cleanup_failure_at_exit_4() {
        let reason = "canary_undercount:seen=31,expected=32";
        // No retained session: the unavailable-retention note names
        // the destination, and nothing is created there.
        let scratch = kryprobe_testkit::TempDir::named("p2w-refusal-bare").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Err(LiveError::CanaryRefused {
                reason: reason.to_owned(),
                receipt: Box::new(refused_receipt(reason)),
                cleanup_error: None,
                api_session: None,
            }),
            &session_path,
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 4);
        assert!(stdout.is_empty());
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(
            errors.contains("refused-session retention unavailable"),
            "retention note: {errors}"
        );
        assert!(
            !session_path.exists(),
            "nothing persisted without retention"
        );
        // Secondary cleanup failure rides structurally (never parsed
        // out of the reason) and stays visible at exit 4.
        let scratch = kryprobe_testkit::TempDir::named("p2w-refusal-cleanup").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Err(LiveError::CanaryRefused {
                reason: format!("{reason}; cleanup also failed: live cleanup: drain refused"),
                receipt: Box::new(refused_receipt(reason)),
                cleanup_error: Some("live cleanup: drain refused".to_owned()),
                api_session: Some(Box::new(refused_session(reason))),
            }),
            &session_path,
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 4);
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(
            errors.contains("report: cleanup also failed: live cleanup: drain refused"),
            "cleanup surfaces: {errors}"
        );
        assert!(session_path.is_file(), "evidence still persists");
        // An unwritable session destination fails the persist but
        // never the decided exit.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Err(LiveError::CanaryRefused {
                reason: reason.to_owned(),
                receipt: Box::new(refused_receipt(reason)),
                cleanup_error: None,
                api_session: Some(Box::new(refused_session(reason))),
            }),
            scratch.path(),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 4);
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(
            errors.contains("report: cannot write session"),
            "write failure surfaces: {errors}"
        );
    }

    /// P2W: the raw session persists BEFORE filtering — with
    /// `--exclude-selftest` the `--session-out` bytes still carry
    /// every raw row (the canary's pre-live key included) while the
    /// rendered JSON hides the proven rows and reports the totals.
    #[test]
    fn gated_session_persists_before_filtering() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-prefilter").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Ok(gated_outcome()),
            &session_path,
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            false,
            true,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        // Raw side: the full pre-filter truth — both phases, the
        // canary's 32 pre-live at the capture tgid.
        let persisted = std::fs::read(&session_path).expect("session persisted");
        let raw = kryprobe_report::ApiReturnSession::from_bytes(&persisted).expect("replays");
        assert_eq!(raw.session_id, "0123456789abcdef0123456789abcdef");
        let raw_pre: u64 = raw
            .rows
            .iter()
            .filter(|row| row.phase == kryprobe_report::RowPhase::PreLive && row.tgid == 4242)
            .map(|row| row.calls)
            .sum();
        assert_eq!(raw_pre, 32, "raw keeps the hidden canary rows");
        assert!(
            raw.rows
                .iter()
                .any(|row| row.phase == kryprobe_report::RowPhase::Measured),
            "raw keeps measured rows too"
        );
        // Rendered side: the proven rows hide, the totals ride along.
        let doc: serde_json::Value = serde_json::from_slice(&stdout).expect("parses");
        assert!(
            doc["observations"]
                .as_array()
                .expect("array")
                .iter()
                .all(|obs| obs["backend_payload"]["tgid"] != 4242),
            "render hides the canary tgid"
        );
        assert_eq!(doc["excluded_selftest"]["excluded_calls"], 32);
    }

    /// P2W: gated renders name their scope and session — human
    /// carries the all-session scope line plus the readiness line
    /// (live_since + session id), JSON carries the readiness
    /// object; ungated renders carry none of these (frozen bytes).
    #[test]
    fn gated_renders_name_scope_and_session() {
        // Human, gated: scope + readiness below the WINDOW line.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(gated_outcome()),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let human = String::from_utf8(stdout).expect("utf-8");
        assert!(
            human.contains("scope: aggregate rows and TOTAL are all-session (pre-live included)\n"),
            "scope label: {human}"
        );
        assert!(
            human.contains(
                "readiness: live_since_ns=2000 session=0123456789abcdef0123456789abcdef\n"
            ),
            "readiness line: {human}"
        );
        // Human, ungated: neither line (byte-identical to before).
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(json_fixture()),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        let human = String::from_utf8(stdout).expect("utf-8");
        assert!(
            !human.contains("all-session") && !human.contains("readiness:"),
            "ungated human carries no gated lines: {human}"
        );
        // JSON, gated: the readiness object binds live_since +
        // session id and labels the observations all-session.
        let text = render_report_json(&gated_outcome()).expect("renders");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parses");
        assert_eq!(
            doc["readiness"],
            serde_json::json!({
                "live_since_ns": "2000",
                "session_id": "0123456789abcdef0123456789abcdef",
                "scope": "all-session",
            }),
            "readiness object: {text}"
        );
        // JSON, ungated: no readiness key (exact keys unchanged).
        let text = render_report_json(&json_fixture()).expect("renders");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parses");
        assert!(
            doc.get("readiness").is_none(),
            "ungated JSON carries no readiness key: {text}"
        );
    }

    /// P2W: a successful gated capture that cannot land its session
    /// evidence exits 1 (the `--out` precedent) and renders
    /// nothing; a gate stopped before any decision persists
    /// nothing, says so, and renders the outcome as-is.
    #[test]
    fn gated_success_paths_handle_session_evidence_honestly() {
        // Unwritable session destination on the Ok path: exit 1, no
        // report (the evidence did not land).
        let scratch = kryprobe_testkit::TempDir::named("p2w-unwritable").expect("scratch dir");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Ok(gated_outcome()),
            scratch.path(),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert!(stdout.is_empty(), "no report without its evidence");
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains("report: cannot write session"),
            "loud write failure"
        );
        // Stopped gate (Ok, no session): nothing persists, the note
        // names the destination, the outcome still renders.
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Ok(json_fixture()),
            &session_path,
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert!(!session_path.exists(), "no session without a decision");
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(
            errors.contains("gate stopped before decision"),
            "stopped note: {errors}"
        );
        let doc: serde_json::Value = serde_json::from_slice(&stdout).expect("parses");
        assert!(
            doc.get("readiness").is_none(),
            "no gated lines without a session"
        );
    }

    /// P2W: terminal failure AFTER readiness through the gated
    /// finish — a failed v1 with the live declaration intact
    /// (readiness passed, teardown failed): exit 3 with window
    /// evidence on both renders, `live_since` present (a failure
    /// is not a refusal), and the failed v1 persisted. Faithful
    /// simulation (the `p2w_report.rs` header records why no lane
    /// stimulus induces this shape — the P2BC precedent).
    #[test]
    fn gated_terminal_failure_stays_partial_with_live_since() {
        let stop = "terminal_gap:ktot_gap=3";
        let mut outcome = gated_outcome();
        outcome.api_session = Some(gated_session(ApiTerminalState::Failed, Some(stop)));
        // Production sets the live window's stop from the failed
        // v1 (`aggregate_capture_window`); the fixture mirrors it.
        outcome.capture_window.as_mut().expect("window").stop_reason = Some(stop.to_owned());
        // Human: partial, scope + readiness with live_since set.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(outcome.clone()),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        let human = String::from_utf8(stdout).expect("utf-8");
        assert!(human.contains("PARTIAL"), "partial trailer: {human}");
        assert!(
            human.contains("readiness: live_since_ns=2000 session="),
            "readiness keeps live_since: {human}"
        );
        assert!(human.contains("all-session"), "scope label: {human}");
        // JSON: partial with the reconcile stop, readiness links
        // the session with live_since set.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(outcome.clone()),
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        let doc: serde_json::Value = serde_json::from_slice(&stdout).expect("parses");
        assert_eq!(doc["verdict"]["status"], "partial");
        assert_eq!(doc["capture_window"]["stop_reason"], stop);
        assert_eq!(doc["readiness"]["live_since_ns"], "2000");
        assert_eq!(
            doc["readiness"]["session_id"],
            "0123456789abcdef0123456789abcdef"
        );
        // The gated finish persists the failed v1 (window evidence
        // rides `--session-out`, not just the render).
        let scratch = kryprobe_testkit::TempDir::named("p2w-failed-v1").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Ok(outcome),
            &session_path,
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        let persisted = std::fs::read(&session_path).expect("failed v1 persisted");
        let raw = kryprobe_report::ApiReturnSession::from_bytes(&persisted).expect("replays");
        assert_eq!(raw.terminal.state, ApiTerminalState::Failed);
        assert_eq!(raw.readiness.live_since_ns, Some(2000));
    }

    /// Tier-2 P2W finding 2: attribution unavailable on a
    /// decided gated workload session (the `KCTX` walk refused
    /// behind a pending fence) — the failed v1 persists with its
    /// historical `live_since`, the render is an exit-3
    /// diagnostic naming the retained session (never a
    /// fabricated report, never exit 4). Without the
    /// attribution failure recorded, a missing capture still
    /// errors (exit 1, control).
    #[test]
    fn gated_workload_attribution_failure_stays_exit_3_with_v1() {
        let stop = "terminal_fence_pending";
        let mut outcome = gated_outcome();
        outcome.workload_capture = None;
        outcome.api_session = Some(gated_session(ApiTerminalState::Failed, Some(stop)));
        outcome.workload_attribution_error =
            Some(
                "workload ctx rows: defect: internal: kcrypto_ctx_pending_fence (fence close pending: terminal ctx unproven)"
                    .to_owned(),
            );
        outcome.capture_window.as_mut().expect("window").stop_reason = Some(stop.to_owned());
        let scratch = kryprobe_testkit::TempDir::named("p2w-attrib").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Ok(outcome),
            &session_path,
            ReportFormat::WorkloadJson,
            None,
            &FilterArgs::default(),
            Some(&report_workload_opts()),
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        assert!(stdout.is_empty(), "no report without attribution");
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(
            errors.contains("workload attribution unavailable")
                && errors.contains("0123456789abcdef0123456789abcdef")
                && errors.contains("live_since_ns=2000"),
            "diagnostic names the retained session: {errors}"
        );
        let persisted = std::fs::read(&session_path).expect("failed v1 persisted");
        let raw = kryprobe_report::ApiReturnSession::from_bytes(&persisted).expect("replays");
        assert_eq!(raw.terminal.state, ApiTerminalState::Failed);
        assert_eq!(raw.readiness.live_since_ns, Some(2000));
        assert_eq!(raw.terminal.stop_reason.as_deref(), Some(stop));
        // Control: the same shape without a recorded attribution
        // failure still errors (exit 1 — nothing to diagnose).
        let mut outcome = gated_outcome();
        outcome.workload_capture = None;
        outcome.api_session = Some(gated_session(ApiTerminalState::Failed, Some(stop)));
        outcome.workload_attribution_error = None;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Ok(outcome),
            &scratch.path().join("raw-control.json"),
            ReportFormat::WorkloadJson,
            None,
            &FilterArgs::default(),
            Some(&report_workload_opts()),
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains("workload capture missing"),
            "loud missing capture"
        );
    }

    /// Tier-2 P2W M10 (scripted — no lane needed): a NON-fence
    /// `KCTX` walk error (a structural map-read failure) on a
    /// decided gated session keeps the pre-fix1 finish — the
    /// orchestrator's `Unusable` renders `report: …` at exit 4
    /// with NO attribution diagnostic (the join never takes the
    /// attribution arm for it, so nothing downstream can).
    #[test]
    fn gated_workload_structural_walk_error_stays_exit_4_without_attribution() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-m10-structural").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Err(crate::live::LiveError::Unusable(
                "workload ctx rows: defect: internal: kcrypto_ctx_rows (snapshot/ctx-val: lookup failed)"
                    .to_owned(),
            )),
            &session_path,
            ReportFormat::WorkloadJson,
            None,
            &FilterArgs::default(),
            Some(&report_workload_opts()),
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 4);
        assert!(stdout.is_empty(), "unusable captures render nothing");
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(
            errors.contains("report: live session unusable: workload ctx rows:"),
            "typed unusable reason: {errors}"
        );
        assert!(
            !errors.contains("attribution"),
            "no attribution diagnostic on the unusable path: {errors}"
        );
    }

    /// Tier-2 P2W M10 (scripted — no lane needed): a
    /// terminal-Complete retained v1 beside a recorded walk error
    /// NEVER renders the partial-with-complete shape — the
    /// exit-3 attribution arm requires a non-Complete terminal, so
    /// this shape falls through to the loud missing-capture error
    /// (exit 1, like a capture missing with nothing recorded).
    #[test]
    fn gated_workload_complete_terminal_with_walk_error_never_partial() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-m10-complete").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut outcome = gated_outcome();
        outcome.workload_capture = None;
        outcome.api_session = Some(gated_session(ApiTerminalState::Complete, None));
        outcome.workload_attribution_error = Some(
            "workload ctx rows: defect: internal: kcrypto_ctx_pending_fence (fence close pending: terminal ctx unproven)"
                .to_owned(),
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Ok(outcome),
            &session_path,
            ReportFormat::WorkloadJson,
            None,
            &FilterArgs::default(),
            Some(&report_workload_opts()),
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1, "never the exit-3 partial beside Complete");
        assert!(stdout.is_empty(), "no report without a capture");
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(
            errors.contains("workload capture missing"),
            "loud missing capture: {errors}"
        );
        assert!(
            !errors.contains("attribution unavailable"),
            "no exit-3 attribution diagnostic beside Complete: {errors}"
        );
        let persisted = std::fs::read(&session_path).expect("v1 persisted");
        let raw = kryprobe_report::ApiReturnSession::from_bytes(&persisted).expect("replays");
        assert_eq!(
            raw.terminal.state,
            ApiTerminalState::Complete,
            "the premise: a Complete retained terminal"
        );
    }

    /// Tier-2 P2W Q3 (strengthened terminal-failure
    /// substitution): a scripted POST-READINESS terminal sample
    /// with a POSITIVE ktot gap driven through PRODUCTION
    /// reconciliation, stash, v1 assembly, and capture-window
    /// join — never a pre-selected terminal state. Requires the
    /// failed v1, the preserved `live_since`, the named stop,
    /// and exit 3.
    #[test]
    fn gated_terminal_gap_through_production_reconcile_stays_partial() {
        let scripted = q3_terminal_sample(52, 55, false);
        // Production reconcile (the tick driver's exact
        // function): positive ktot gap, counted set matched,
        // zero loss, quiescent fence.
        let reconcile = crate::live::reconcile_terminal_sample(
            &scripted.sample,
            &scripted.closing_agg_calls,
            scripted.closing_totals_calls,
            0,
            0,
            Some(0),
            crate::live::canary::CompletionRoute::Digest,
        )
        .expect("production reconcile runs");
        assert_eq!(reconcile.gap, Some(3));
        assert_eq!(
            reconcile.failed_reasons().as_deref(),
            Some("terminal_gap:gap=3")
        );
        // Production stash + v1 assembly with the live receipt:
        // failed terminal, named stop, `live_since` intact.
        let stashed = crate::live::stash_terminal(&scripted.sample).expect("production stash");
        let contexts = crate::live::SessionContexts::new();
        let session = crate::live::assemble_outcome_api_session(crate::live::ApiSessionInputs {
            receipt: &scripted.receipt,
            boundary: Some(&scripted.boundary),
            stashed: &stashed,
            contexts: &contexts,
            context_failure: None,
            reconcile: Some(&reconcile),
            interrupted: false,
            coverage: kryprobe_report::AttachCoverage::Complete,
        })
        .expect("production v1 assembly");
        assert_eq!(session.terminal.state, ApiTerminalState::Failed);
        assert_eq!(
            session.terminal.stop_reason.as_deref(),
            Some("terminal_gap:gap=3")
        );
        assert_eq!(session.readiness.live_since_ns, Some(2_000));
        // Production capture-window join: the failed v1 names the
        // stop (never a bare `complete`).
        let mut outcome = gated_outcome();
        outcome.api_session = Some(session);
        outcome.stashed_terminal = Some(stashed);
        outcome.terminal_reconcile = Some(reconcile);
        let cfg = crate::live::LiveConfig {
            duration_secs: Some(8),
            ..Default::default()
        };
        outcome.capture_window = Some(crate::live::aggregate_capture_window(&cfg, &outcome));
        assert_eq!(
            outcome
                .capture_window
                .as_ref()
                .expect("window")
                .stop_reason
                .as_deref(),
            Some("terminal_gap:gap=3")
        );
        // The gated finish: exit 3, partial JSON naming the stop
        // with `live_since` present, and the failed v1 persisted.
        let scratch = kryprobe_testkit::TempDir::named("p2w-q3-gap").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Ok(outcome),
            &session_path,
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        let doc: serde_json::Value = serde_json::from_slice(&stdout).expect("parses");
        assert_eq!(doc["verdict"]["status"], "partial");
        assert_eq!(doc["capture_window"]["stop_reason"], "terminal_gap:gap=3");
        assert_eq!(doc["readiness"]["live_since_ns"], "2000");
        let persisted = std::fs::read(&session_path).expect("failed v1 persisted");
        let raw = kryprobe_report::ApiReturnSession::from_bytes(&persisted).expect("replays");
        assert_eq!(raw.terminal.state, ApiTerminalState::Failed);
        assert_eq!(raw.readiness.live_since_ns, Some(2_000));
    }

    /// Assembles a session from a sample whose totals all balance.
    fn balanced_session(
        rename: impl FnOnce(&mut crate::live::StashedTerminal),
        walk: Result<(Vec<kryprobe_privilege::kcrypto_backend::CtxSnapshot>, u64), &str>,
        interrupted: bool,
    ) -> kryprobe_report::ApiReturnSession {
        let scripted = q3_terminal_sample(52, 52, false);
        let reconcile = crate::live::reconcile_terminal_sample(
            &scripted.sample,
            &scripted.closing_agg_calls,
            scripted.closing_totals_calls,
            0,
            0,
            Some(0),
            crate::live::canary::CompletionRoute::Digest,
        )
        .expect("reconcile runs");
        assert_eq!(reconcile.failed_reasons(), None, "premise: no other loss");
        let mut stashed = crate::live::stash_terminal(&scripted.sample).expect("stash");
        rename(&mut stashed);
        let (contexts, context_failure) = crate::live::session_contexts(walk);
        crate::live::assemble_outcome_api_session(crate::live::ApiSessionInputs {
            receipt: &scripted.receipt,
            boundary: Some(&scripted.boundary),
            stashed: &stashed,
            contexts: &contexts,
            context_failure,
            reconcile: Some(&reconcile),
            interrupted,
            coverage: kryprobe_report::AttachCoverage::Complete,
        })
        .expect("assembles")
    }

    #[test]
    fn lost_identities_fail_the_session_and_keep_its_rows() {
        for interrupted in [false, true] {
            for (walk, reason) in [
                (
                    Err("lookup failed"),
                    "terminal_contexts:unreadable (lookup failed)",
                ),
                (Ok((Vec::new(), 7)), "terminal_contexts:refused=7"),
            ] {
                let session = balanced_session(|_| {}, walk, interrupted);
                assert_eq!(session.terminal.state, ApiTerminalState::Failed);
                assert_eq!(session.terminal.stop_reason.as_deref(), Some(reason));
                assert!(!session.rows.is_empty(), "the counts are kept");
            }
        }
        // A readable table that merely cannot settle one identity is no loss.
        let session = balanced_session(|_| {}, Ok((Vec::new(), 0)), false);
        assert_eq!(session.terminal.state, ApiTerminalState::Complete);
    }

    #[test]
    fn a_long_stop_reason_never_cuts_a_number() {
        let scripted = q3_terminal_sample(52, 52, false);
        let mut reconcile = crate::live::reconcile_terminal_sample(
            &scripted.sample,
            &scripted.closing_agg_calls,
            scripted.closing_totals_calls,
            5,
            5,
            Some(100),
            crate::live::canary::CompletionRoute::Digest,
        )
        .expect("reconcile runs");
        reconcile.gap = Some(100);
        reconcile.counted_agg_calls = 100;
        reconcile.who_drops = 255;
        reconcile.drops[0] = 1;
        reconcile.drops[1] = 4;
        let mut stashed = crate::live::stash_terminal(&scripted.sample).expect("stash");
        stashed.who[0].kh ^= 1;
        stashed.who[0].calls = 12_345;
        // Every length of the middle reason moves the cut by one byte.
        for digits in 1..=19 {
            let refused = 10u64.pow(digits) - 1;
            let session =
                crate::live::assemble_outcome_api_session(crate::live::ApiSessionInputs {
                    receipt: &scripted.receipt,
                    boundary: Some(&scripted.boundary),
                    stashed: &stashed,
                    contexts: &crate::live::SessionContexts::new(),
                    context_failure: Some(format!("terminal_contexts:refused={refused}")),
                    reconcile: Some(&reconcile),
                    interrupted: false,
                    coverage: kryprobe_report::AttachCoverage::Complete,
                })
                .expect("assembles");
            let reason = session.terminal.stop_reason.expect("failed");
            assert!(reason.len() <= 256);
            assert!(
                reason.ends_with(";more") || reason.ends_with("terminal_unnamed:calls=12345"),
                "{reason}"
            );
        }
    }

    #[test]
    fn a_refused_gate_also_names_lost_identities() {
        let scripted = q3_terminal_sample(52, 52, false);
        let mut receipt = scripted.receipt.clone();
        receipt.live_since_ns = None;
        receipt.failure_reason = Some("canary-timeout".to_owned());
        let stashed = crate::live::stash_terminal(&scripted.sample).expect("stash");
        let session = crate::live::assemble_outcome_api_session(crate::live::ApiSessionInputs {
            receipt: &receipt,
            boundary: None,
            stashed: &stashed,
            contexts: &crate::live::SessionContexts::new(),
            context_failure: Some("terminal_contexts:refused=7".to_owned()),
            reconcile: None,
            interrupted: false,
            coverage: kryprobe_report::AttachCoverage::Complete,
        })
        .expect("assembles");
        assert_eq!(
            session.terminal.stop_reason.as_deref(),
            Some("canary-timeout;terminal_contexts:refused=7")
        );
    }

    #[test]
    fn an_interrupted_window_names_the_closing_failure() {
        let mut outcome = gated_outcome();
        outcome.interrupted = true;
        outcome.api_session = Some(balanced_session(|_| {}, Ok((Vec::new(), 7)), true));
        let cfg = crate::live::LiveConfig::default();
        let window = crate::live::aggregate_capture_window(&cfg, &outcome);
        assert_eq!(
            window.stop_reason.as_deref(),
            Some("terminal_contexts:refused=7")
        );
        // A clean capture still names the signal.
        outcome.api_session = Some(balanced_session(|_| {}, Ok((Vec::new(), 0)), true));
        let window = crate::live::aggregate_capture_window(&cfg, &outcome);
        assert_eq!(
            window.stop_reason.as_deref(),
            Some(kryprobe_privilege::host::stop_signal_reason())
        );
    }

    #[test]
    fn calls_without_an_algorithm_name_fail_the_session() {
        let session = balanced_session(
            |stashed| {
                let unnamed = crate::live::StashedWhoRow {
                    kh: 0xdead,
                    calls: 3,
                    ..stashed.who[0].clone()
                };
                stashed.who.push(unnamed);
            },
            Ok((Vec::new(), 0)),
            false,
        );
        assert_eq!(session.terminal.state, ApiTerminalState::Failed);
        assert_eq!(
            session.terminal.stop_reason.as_deref(),
            Some("terminal_unnamed:calls=3")
        );
    }

    /// Tier-2 P2W Q3 (strengthened terminal-failure
    /// substitution): a scripted POST-READINESS terminal sample
    /// with a PENDING fence through GATED WORKLOAD mode —
    /// production reconcile fails it closed
    /// (`terminal_fence_pending`), production v1 assembly keeps
    /// the failed session with its historical `live_since`, and
    /// the refused `KCTX` walk shape (finding 2: capture `None`
    /// plus the recorded attribution failure, exactly what the
    /// fixed orchestrator produces) finishes as an exit-3
    /// diagnostic with the failed v1 persisted.
    #[test]
    fn gated_workload_pending_fence_through_production_reconcile_stays_exit_3() {
        let scripted = q3_terminal_sample(52, 52, true);
        // Production reconcile: zero gap, matched counted set,
        // but the fence never proved quiescence.
        let reconcile = crate::live::reconcile_terminal_sample(
            &scripted.sample,
            &scripted.closing_agg_calls,
            scripted.closing_totals_calls,
            0,
            0,
            Some(0),
            crate::live::canary::CompletionRoute::Digest,
        )
        .expect("production reconcile runs");
        assert_eq!(reconcile.gap, Some(0));
        assert!(reconcile.fence_pending);
        assert_eq!(
            reconcile.failed_reasons().as_deref(),
            Some("terminal_fence_pending")
        );
        let stashed = crate::live::stash_terminal(&scripted.sample).expect("production stash");
        let contexts = crate::live::SessionContexts::new();
        let session = crate::live::assemble_outcome_api_session(crate::live::ApiSessionInputs {
            receipt: &scripted.receipt,
            boundary: Some(&scripted.boundary),
            stashed: &stashed,
            contexts: &contexts,
            context_failure: None,
            reconcile: Some(&reconcile),
            interrupted: false,
            coverage: kryprobe_report::AttachCoverage::Complete,
        })
        .expect("production v1 assembly");
        assert_eq!(session.terminal.state, ApiTerminalState::Failed);
        assert_eq!(
            session.terminal.stop_reason.as_deref(),
            Some("terminal_fence_pending")
        );
        assert_eq!(session.readiness.live_since_ns, Some(2_000));
        // The gated-workload outcome shape the fixed orchestrator
        // produces on a refused `KCTX` walk: no capture, the
        // recorded attribution failure, the failed v1, the live
        // receipt and boundary.
        let mut outcome = gated_outcome();
        outcome.workload_capture = None;
        outcome.workload_attribution_error =
            Some(
                "workload ctx rows: defect: internal: kcrypto_ctx_pending_fence (fence close pending: terminal ctx unproven)"
                    .to_owned(),
            );
        outcome.api_session = Some(session);
        outcome.stashed_terminal = Some(stashed);
        outcome.terminal_reconcile = Some(reconcile);
        outcome.canary_receipt = Some(scripted.receipt.clone());
        outcome.live_boundary = Some(crate::live::LiveBoundary {
            live_since_ns: 2_000,
            read_end_ns: 2_000,
            pre_stamp_ns: 1_000,
            who: vec![crate::live::canary::BoundaryWho {
                kh: scripted.kh,
                tgid: 4242,
                calls: 32,
            }],
            totals_calls: 32,
        });
        let cfg = crate::live::LiveConfig {
            duration_secs: Some(8),
            ..Default::default()
        };
        outcome.capture_window = Some(crate::live::aggregate_capture_window(&cfg, &outcome));
        let scratch = kryprobe_testkit::TempDir::named("p2w-q3-fence").expect("scratch dir");
        let session_path = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_gated_capture(
            Ok(outcome),
            &session_path,
            ReportFormat::WorkloadJson,
            None,
            &FilterArgs::default(),
            Some(&report_workload_opts()),
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3);
        assert!(stdout.is_empty(), "no report without attribution");
        let errors = String::from_utf8(stderr).expect("utf-8");
        assert!(
            errors.contains("workload attribution unavailable")
                && errors.contains("live_since_ns=2000"),
            "exit-3 diagnostic: {errors}"
        );
        let persisted = std::fs::read(&session_path).expect("failed v1 persisted");
        let raw = kryprobe_report::ApiReturnSession::from_bytes(&persisted).expect("replays");
        assert_eq!(raw.terminal.state, ApiTerminalState::Failed);
        assert_eq!(raw.readiness.live_since_ns, Some(2_000));
        assert_eq!(
            raw.terminal.stop_reason.as_deref(),
            Some("terminal_fence_pending")
        );
    }

    /// One scripted post-readiness terminal sample (Q3): a single
    /// counted ahash/digest/sha256 agg row plus its matching who
    /// row, totals chosen for the caller's gap, zero loss
    /// everywhere, and the live gate receipt + boundary behind it.
    struct Q3Scripted {
        sample: kryprobe_privilege::kcrypto_backend::AggregateTerminalSample,
        closing_agg_calls: Vec<u64>,
        closing_totals_calls: Option<u64>,
        receipt: crate::live::canary::CanaryReceipt,
        boundary: crate::live::canary::BoundarySample,
        kh: u64,
    }

    /// Scripts one post-readiness terminal sample: `agg_calls` on
    /// the counted row, `totals_calls` on KTOT (the gap is
    /// `totals - agg`), and a pending fence when asked. The
    /// closing sums derive from the scripted bytes through the
    /// production decoder (the driver's ingest, minus the
    /// backend); the who row's `kh` joins the agg row exactly
    /// (the counted set matches — only the caller's gap/fence
    /// fires).
    fn q3_terminal_sample(agg_calls: u64, totals_calls: u64, pending_fence: bool) -> Q3Scripted {
        q3_terminal_native(
            agg_calls,
            totals_calls,
            pending_fence,
            kryprobe_abi::kcrypto_agg::KOP_DIGEST,
        )
    }

    #[test]
    fn final_route_terminal_reconciles_the_native_hash_and_never_the_empty_digest_set() {
        let mut scripted = q3_terminal_native(32, 32, false, kryprobe_abi::kcrypto_agg::KOP_FINAL);
        let check = |scripted: &Q3Scripted| {
            crate::live::reconcile_terminal_sample(
                &scripted.sample,
                &scripted.closing_agg_calls,
                scripted.closing_totals_calls,
                0,
                0,
                Some(0),
                crate::live::canary::CompletionRoute::Final,
            )
            .unwrap()
        };
        let matching = check(&scripted);
        assert_eq!(
            (matching.counted_agg_calls, matching.counted_who_calls),
            (32, 32)
        );
        scripted.sample.who[0].val.calls -= 1;
        assert!(
            check(&scripted).failed_reasons().is_some(),
            "terminal loss must not disappear into a 0/0 digest join"
        );
    }

    fn q3_terminal_native(
        agg_calls: u64,
        totals_calls: u64,
        pending_fence: bool,
        op: u8,
    ) -> Q3Scripted {
        use kryprobe_abi::kcrypto_agg::{KCTX_PROC, KFAM_AHASH, KRES_OK, KWhoKey, VWho, kh_of};
        // One counted agg row (testkit canonical bytes) + KTOT.
        let agg_bytes = kryprobe_testkit::kcrypto_rows::agg_row_bytes(
            kryprobe_testkit::kcrypto_rows::AggSpec {
                family: KFAM_AHASH,
                op,
                result: KRES_OK,
                ctx: KCTX_PROC,
                name: b"sha256",
                drv: b"sha256-lib",
                calls: agg_calls,
                bytes: 0,
                ok: agg_calls,
                errors: 0,
                queued: 0,
            },
        );
        let totals_bytes =
            kryprobe_testkit::kcrypto_rows::totals_row_bytes(totals_calls, 0, totals_calls);
        // The row's identity through the production decoder (the
        // who row below joins this `kh` exactly).
        let decoded =
            kryprobe_privilege::kcrypto_snapshot::parse_snapshot_row(&agg_bytes).expect("decodes");
        let kryprobe_privilege::kcrypto_snapshot::ParsedRow::Agg { kagg, .. } = decoded else {
            panic!("scripted agg row decodes as agg");
        };
        let kh = kh_of(
            kagg.fam(),
            kagg.op(),
            kagg.res(),
            kagg.ctx(),
            &kagg.alg(),
            &kagg.drv(),
        );
        let who = kryprobe_privilege::kcrypto_backend::WhoSnapshot {
            key: KWhoKey {
                kh,
                tgid: 4242,
                _pad: 0,
            },
            val: VWho {
                // Counted-set match: the who sum equals the agg
                // sum, so only the caller's gap/fence fires.
                calls: agg_calls,
                uid: 1000,
                cgroup: 42,
                first_ns: 600,
                last_ns: 8_000,
                ..Default::default()
            },
            stack_ips: Vec::new(),
            first_errno: None,
            params: None,
        };
        let snapshot = kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
            rows: vec![
                kryprobe_privilege::kcrypto_snapshot::RowBytes::new(agg_bytes).expect("382B"),
            ],
            totals: Some(
                kryprobe_privilege::kcrypto_snapshot::TotalsBytes::new(totals_bytes).expect("122B"),
            ),
            idents: Vec::new(),
            overflow_identities: 0,
            ctx_overflow_identities: 0,
            drops: 0,
            monotonic_ns: 9_000,
            lagmax_ns: None,
        };
        // Closing sums through the production decoder (the
        // driver's ingest shape: per-row calls + totals calls).
        let mut closing_agg_calls = Vec::new();
        for row in &snapshot.rows {
            let decoded = kryprobe_privilege::kcrypto_snapshot::parse_snapshot_row(row.as_bytes())
                .expect("decodes");
            let kryprobe_privilege::kcrypto_snapshot::ParsedRow::Agg { vagg, .. } = decoded else {
                panic!("scripted agg row decodes as agg");
            };
            closing_agg_calls.push(vagg.calls);
        }
        let closing_totals_calls = snapshot.totals.as_ref().map(|totals| {
            let decoded =
                kryprobe_privilege::kcrypto_snapshot::parse_snapshot_row(totals.as_bytes())
                    .expect("decodes");
            let kryprobe_privilege::kcrypto_snapshot::ParsedRow::Totals { vagg } = decoded else {
                panic!("scripted totals row decodes as totals");
            };
            vagg.calls
        });
        let fence = if pending_fence {
            kryprobe_privilege::kcrypto_fence::CloseOutcome::Pending
        } else {
            kryprobe_privilege::kcrypto_fence::CloseOutcome::Quiescent(
                kryprobe_privilege::kcrypto_fence::QuiescentReceipt { fence_ns: 8_500 },
            )
        };
        let sample = kryprobe_privilege::kcrypto_backend::AggregateTerminalSample {
            snapshot,
            who: vec![who],
            who_drops: 0,
            queued_omissions: 0,
            drops: [0; 8],
            drain: kryprobe_privilege::drain::DrainStats::default(),
            started_ns: 500,
            fence,
        };
        // Post-readiness gate: live declared at 2000, boundary
        // strictly inside the terminal (32 ≤ 52 — production
        // terminals never run below their boundary).
        let receipt = crate::live::canary::CanaryReceipt {
            seen: 32,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 18,
            expected_points: 18,
            digest_link: true,
            gaps: Default::default(),
            live_since_ns: Some(2_000),
            failure_reason: None,
            foreign_error_rows: 0,
            driven_agg_calls: 32,
            driven_who_calls: 32,
            ktot_gap: Some(0),
            own_tgid: 4242,
            progress: Vec::new(),
            exec_to_live_ms: Some(3),
        };
        let boundary = crate::live::canary::BoundarySample {
            who: vec![crate::live::canary::BoundaryWho {
                kh,
                tgid: 4242,
                calls: 32,
            }],
            totals_calls: 32,
            read_end_ns: 2_000,
            pre_stamp_ns: 1_000,
        };
        Q3Scripted {
            sample,
            closing_agg_calls,
            closing_totals_calls,
            receipt,
            boundary,
            kh,
        }
    }

    /// P2W: R4 (gate-time SIGINT) through the gated finish — an
    /// interrupted v1 with NO live declaration: exit 3 with the
    /// R4 stop on both renders and `live_since` null (never
    /// declared). The lane leg pins the stimulus; this pins the
    /// render shape.
    #[test]
    fn gated_r4_reports_null_live_since() {
        let stop = "canary_interrupted:seen=0";
        let mut failed = refused_session(stop);
        failed.terminal.state = ApiTerminalState::Interrupted;
        let mut outcome = gated_outcome();
        outcome.api_session = Some(failed);
        outcome.interrupted = true;
        // Production sets the live window's stop from the
        // interrupted v1 (`aggregate_capture_window`).
        outcome.capture_window.as_mut().expect("window").stop_reason = Some(stop.to_owned());
        // Human: the WINDOW line carries the R4 stop (gated
        // interrupts render the session window, not the SIGINT
        // line) plus null live_since.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(outcome.clone()),
            ReportFormat::Human,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3, "R4 stays partial: human");
        let human = String::from_utf8(stdout).expect("utf-8");
        assert!(
            human.contains("WINDOW state=interrupted")
                && human.contains("stop_reason=canary_interrupted:seen=0"),
            "R4 human names the interrupt: {human}"
        );
        assert!(
            human.contains("readiness: live_since_ns=none session="),
            "R4 human nulls live_since: {human}"
        );
        // JSON: the R4 stop rides the window, live_since nulls.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live(
            Ok(outcome.clone()),
            ReportFormat::Json,
            None,
            &FilterArgs::default(),
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 3, "R4 stays partial: json");
        let doc: serde_json::Value = serde_json::from_slice(&stdout).expect("parses");
        assert_eq!(doc["capture_window"]["stop_reason"], stop);
        let text = render_report_json(&outcome).expect("renders");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parses");
        assert_eq!(doc["readiness"]["live_since_ns"], serde_json::Value::Null);
        assert_eq!(doc["verdict"]["interrupted"], true);
    }

    /// P2W defensive: `run_report_live` refuses gate contradictions
    /// before any capture (exit 1 — an in-process caller bypassed
    /// the args layer, which refuses the same shapes at exit 2) —
    /// and the session destination preflights like `--out`
    /// (unwritable refuses before burning a capture).
    #[test]
    fn report_live_gate_misuse_refuses_before_capture() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-misuse").expect("scratch dir");
        let session = scratch.path().join("raw.json");
        let out = scratch.path().join("out.txt");
        // Each misuse returns without capturing (no capture can run
        // unprivileged here — any capture attempt would fail
        // differently, not with the gate verdict).
        for (profile, format, out, session_out, needle) in [
            (
                LifecycleProfile::ApiReturns,
                ReportFormat::Human,
                None,
                None,
                "--require-ready needs --session-out FILE",
            ),
            (
                LifecycleProfile::RequestLifecycle,
                ReportFormat::Human,
                None,
                Some(session.as_path()),
                "--require-ready needs the api-returns profile",
            ),
            (
                LifecycleProfile::ApiReturns,
                ReportFormat::Jsonl,
                None,
                Some(session.as_path()),
                "--require-ready refuses legacy jsonl",
            ),
            (
                LifecycleProfile::ApiReturns,
                ReportFormat::Human,
                Some(out.as_path()),
                Some(out.as_path()),
                "--session-out and --out must differ",
            ),
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = run_report_live(
                "kernel-crypto",
                Some(1),
                format,
                out,
                None,
                profile,
                false,
                false,
                true,
                session_out,
                &FilterArgs::default(),
                GroupBy::None,
                None,
                None,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(code, 1, "misuse refuses: {needle}");
            assert!(
                String::from_utf8(stderr).expect("utf-8").contains(needle),
                "loud misuse: {needle}"
            );
            assert!(stdout.is_empty(), "nothing rendered: {needle}");
        }
        // Session-out preflight: a missing parent refuses before any
        // capture, exactly like --out.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_report_live(
            "kernel-crypto",
            Some(1),
            ReportFormat::Human,
            None,
            None,
            LifecycleProfile::ApiReturns,
            false,
            false,
            true,
            Some(&scratch.path().join("no-such-dir").join("raw.json")),
            &FilterArgs::default(),
            GroupBy::None,
            None,
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains("no such parent directory"),
            "session preflight refuses"
        );
        assert!(stdout.is_empty());
    }

    /// Tier-1 P2W finding 1: no-gate-with-session refuses in-process
    /// too (a preflighted-but-ignored session path would silently
    /// degrade the caller's evidence request).
    #[test]
    fn report_live_session_without_gate_refuses_before_capture() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-misuse").expect("scratch dir");
        let session = scratch.path().join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_report_live(
            "kernel-crypto",
            Some(1),
            ReportFormat::Human,
            None,
            None,
            LifecycleProfile::ApiReturns,
            false,
            false,
            false,
            Some(session.as_path()),
            &FilterArgs::default(),
            GroupBy::None,
            None,
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains("--session-out needs --require-ready"),
            "loud misuse"
        );
        assert!(stdout.is_empty());
    }

    /// Tier-1 P2W finding 2: aliased spellings of one destination
    /// compare equal — existing files via canonicalization,
    /// not-yet-existing files via the canonicalized parent.
    #[test]
    fn same_output_file_resolves_aliases() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-samefile").expect("scratch dir");
        let sub = scratch.path().join("sub");
        std::fs::create_dir(&sub).expect("subdir");
        let a = scratch.path().join("raw.json");
        std::fs::write(&a, b"{}").expect("seed");
        let via_dotdot = sub.join("..").join("raw.json");
        assert_ne!(a, via_dotdot, "spellings differ");
        assert!(same_output_file(&a, &via_dotdot), "existing alias matches");
        let missing = scratch.path().join("nope.json");
        let missing_alias = sub.join("..").join("nope.json");
        assert!(
            same_output_file(&missing, &missing_alias),
            "missing alias matches via parent"
        );
        let link = scratch.path().join("link.json");
        std::os::unix::fs::symlink(&a, &link).expect("symlink");
        assert!(same_output_file(&a, &link), "symlink alias matches");
        assert!(!same_output_file(&a, &missing), "distinct files differ");
        assert!(
            !same_output_file(&a, &scratch.path().join("other.json")),
            "distinct missing files differ"
        );
    }

    /// Tier-2 P2W finding 5: one destination inside/through the
    /// other is a dependency (either direction refuses, before
    /// capture — the finding's symlink-to-dir shape passes both
    /// stat preflights, then the atomic rename orphans the nested
    /// destination). The control — two distinct files inside a
    /// shared symlinked parent — stays independent, as do plain
    /// siblings, equal paths (the equality predicate's job), and
    /// same-inode-different-entry pairs (no traversal involved).
    #[test]
    fn output_paths_dependent_pins_nesting_and_control() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-nesting").expect("scratch dir");
        // The finding, both directions: `view` a symlink-to-dir.
        let target = scratch.path().join("realdir");
        std::fs::create_dir(&target).expect("target dir");
        let view = scratch.path().join("view");
        std::os::unix::fs::symlink(&target, &view).expect("symlink to dir");
        let nested = view.join("raw.json");
        assert!(
            output_paths_dependent(&view, &nested),
            "session nested under out refuses"
        );
        assert!(
            output_paths_dependent(&nested, &view),
            "out nested under session refuses"
        );
        // `..`-aliased spellings of the same nesting refuse too.
        let sub = scratch.path().join("sub");
        std::fs::create_dir(&sub).expect("subdir");
        let aliased = sub.join("..").join("view");
        assert_ne!(view, aliased, "spellings differ");
        assert!(
            output_paths_dependent(&aliased, &nested),
            "aliased ancestor refuses"
        );
        // The control: two distinct files inside a shared symlinked
        // parent pass (neither traverses the other).
        let first = view.join("out.txt");
        let second = view.join("raw.json");
        assert!(
            !output_paths_dependent(&first, &second),
            "shared symlinked parent passes"
        );
        // Plain siblings, equal paths, and same-inode pairs pass.
        let a = scratch.path().join("a.json");
        let b = scratch.path().join("b.json");
        assert!(!output_paths_dependent(&a, &b), "siblings pass");
        assert!(!output_paths_dependent(&a, &a), "equality is not nesting");
        let link = scratch.path().join("link.json");
        std::os::unix::fs::symlink(&a, &link).expect("symlink");
        assert!(
            !output_paths_dependent(&a, &link),
            "same inode via distinct entries passes"
        );
        // A destination reached through the real path while the
        // other names a symlink to the same directory is NOT a
        // traversal (resolving the first never crosses the link).
        let via_real = target.join("report.txt");
        assert!(
            !output_paths_dependent(&via_real, &view),
            "same directory via distinct entries passes"
        );
    }

    /// Tier-2 P2W finding 5' (scripted — no lane needed): the
    /// re-review's aliased counterexample refuses in BOTH
    /// directions — `alias`→`data` with `data/view` a
    /// symlink-to-dir makes `--out data/view --session-out
    /// alias/view/raw.json` traverse the replaced `view` entry
    /// through a different spelling (the old lexical guard passed
    /// this pair: `data/…` vs `alias/…` share no prefix). And the
    /// re-review's over-refusal case passes: `jump`→`elsewhere/sub`
    /// makes `jump/../view` name `elsewhere/view` (the `..`
    /// ascends the PHYSICAL dir), independent of `view/raw.json`
    /// (the old lexical collapse read it as `view`, an ancestor).
    #[test]
    fn output_paths_dependent_fix2_alias_refuses_dotdot_passes() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-fix2-nesting").expect("scratch dir");
        // The alias counterexample: `alias`→dir `data`,
        // `data/view` a symlink-to-dir.
        let data = scratch.path().join("data");
        std::fs::create_dir(&data).expect("data dir");
        let target = scratch.path().join("target");
        std::fs::create_dir(&target).expect("target dir");
        std::os::unix::fs::symlink(&target, data.join("view")).expect("view symlink");
        std::os::unix::fs::symlink(&data, scratch.path().join("alias")).expect("alias symlink");
        let out = data.join("view");
        let session = scratch.path().join("alias").join("view").join("raw.json");
        assert!(
            output_paths_dependent(&out, &session),
            "aliased traversal refuses (out=data/view)"
        );
        assert!(
            output_paths_dependent(&session, &out),
            "aliased traversal refuses, swapped destinations"
        );
        // The over-refusal control: `jump`→`elsewhere/sub`, so
        // `jump/../view` names `elsewhere/view` — independent of
        // `view/raw.json` in both orders.
        let elsewhere = scratch.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("elsewhere dir");
        std::fs::create_dir(elsewhere.join("sub")).expect("sub dir");
        std::os::unix::fs::symlink(elsewhere.join("sub"), scratch.path().join("jump"))
            .expect("jump symlink");
        let jumped = scratch.path().join("jump").join("..").join("view");
        let nested = scratch.path().join("view").join("raw.json");
        assert!(
            !output_paths_dependent(&jumped, &nested),
            "`jump/../view` (elsewhere/view) passes"
        );
        assert!(
            !output_paths_dependent(&nested, &jumped),
            "`jump/../view` (elsewhere/view) passes, swapped"
        );
    }

    /// Tier-2 P2W finding 5' mechanism (scripted — no lane
    /// needed): WITHOUT the guard, the production write order
    /// (session persist first, report second — both atomic
    /// renames) on the aliased shape acks BOTH writes yet leaves
    /// the advertised raw path unusable: the session lands through
    /// `alias/view`, then the report rename replaces the `view`
    /// entry itself. Swapped destinations break the report path
    /// instead (the session rename lands first, the report write
    /// then fails through the replaced entry). This is the
    /// pre-fix shape the guard must refuse — both arms assert the
    /// breakage, never a usable pair.
    #[test]
    fn aliased_nesting_mechanism_breaks_the_traversed_path() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-fix2-mechanism").expect("scratch dir");
        let plant = |tag: &str| {
            let root = scratch.path().join(tag);
            std::fs::create_dir(&root).expect("root dir");
            let data = root.join("data");
            std::fs::create_dir(&data).expect("data dir");
            let target = root.join("target");
            std::fs::create_dir(&target).expect("target dir");
            std::os::unix::fs::symlink(&target, data.join("view")).expect("view symlink");
            std::os::unix::fs::symlink(&data, root.join("alias")).expect("alias symlink");
            (data.join("view"), root.join("alias").join("view"))
        };
        let session = gated_session(ApiTerminalState::Failed, Some("terminal_gap:gap=3"));
        // Primary direction: session through the alias, report onto
        // the entry — both acked, raw path unusable after.
        let (entry, aliased_dir) = plant("primary");
        let raw = aliased_dir.join("raw.json");
        let mut stderr = Vec::new();
        assert!(
            persist_gated_session(&session, &raw, &mut stderr),
            "session persist acks through alias/view"
        );
        assert!(
            std::fs::read(&raw).is_ok(),
            "raw readable before the report rename"
        );
        write_str_atomic(&entry, "report bytes").expect("report rename acks onto data/view");
        assert!(
            entry.is_file() && !entry.is_symlink(),
            "the report rename replaced the `view` entry"
        );
        assert!(
            std::fs::read(&raw).is_err(),
            "both acked, yet the advertised raw path is unusable: {}",
            raw.display()
        );
        // Swapped destinations: the session rename lands first and
        // breaks the report path instead.
        let (entry, aliased_dir) = plant("swapped");
        let mut stderr = Vec::new();
        assert!(
            persist_gated_session(&session, &entry, &mut stderr),
            "session persist acks onto data/view"
        );
        let report = aliased_dir.join("report.txt");
        assert!(
            write_str_atomic(&report, "report bytes").is_err(),
            "the report write fails through the replaced entry: {}",
            report.display()
        );
    }

    /// Tier-2 P2W finding 5'' (scripted — no lane needed): the
    /// re-review-2 chained counterexample refuses in BOTH
    /// directions — `data/view → ../target` with `shortcut →
    /// data/view` makes `--out data/view --session-out
    /// shortcut/raw.json` traverse the replaced `data/view` entry
    /// INSIDE the `shortcut` target (the fix2 per-component
    /// `canonicalize` resolved `shortcut` straight to `target`,
    /// never recording `data/view` — the hole). A symlink-loop
    /// pair refuses too (defined behavior: loops fail closed,
    /// never hang the guard).
    #[test]
    fn output_paths_dependent_fix3_chained_refuses_loop_refuses() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-fix3-chained").expect("scratch dir");
        // The chained counterexample (tier-2 relative spellings).
        let data = scratch.path().join("data");
        std::fs::create_dir(&data).expect("data dir");
        let target = scratch.path().join("target");
        std::fs::create_dir(&target).expect("target dir");
        std::os::unix::fs::symlink("../target", data.join("view")).expect("view symlink");
        std::os::unix::fs::symlink("data/view", scratch.path().join("shortcut"))
            .expect("shortcut symlink");
        let out = data.join("view");
        let session = scratch.path().join("shortcut").join("raw.json");
        assert!(
            output_paths_dependent(&out, &session),
            "chained traversal refuses (out=data/view)"
        );
        assert!(
            output_paths_dependent(&session, &out),
            "chained traversal refuses, swapped destinations"
        );
        // A symlink loop fails closed (bounded hops, never a hang).
        std::os::unix::fs::symlink("flop", scratch.path().join("flip")).expect("flip symlink");
        std::os::unix::fs::symlink("flip", scratch.path().join("flop")).expect("flop symlink");
        let loop_entry = scratch.path().join("flip");
        let loop_nested = scratch.path().join("flip").join("raw.json");
        assert!(
            output_paths_dependent(&loop_entry, &loop_nested),
            "symlink loop refuses (out=flip)"
        );
        assert!(
            output_paths_dependent(&loop_nested, &loop_entry),
            "symlink loop refuses, swapped destinations"
        );
    }

    /// Tier-2 P2W finding 5'' mechanism (scripted — no lane
    /// needed): WITHOUT the guard, the production write order
    /// (session persist first, report second — both atomic
    /// renames) on the CHAINED shape acks BOTH writes yet leaves
    /// the advertised raw path unusable: the session lands through
    /// `shortcut` (inside it, `data/view`), then the report rename
    /// replaces the `data/view` entry itself. Swapped destinations
    /// break the report path instead (the session rename lands
    /// first, the report write then fails through the replaced
    /// entry). This is the pre-fix shape the guard must refuse —
    /// both arms assert the breakage, never a usable pair.
    #[test]
    fn chained_nesting_mechanism_breaks_the_traversed_path() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-fix3-mechanism").expect("scratch dir");
        let plant = |tag: &str| {
            let root = scratch.path().join(tag);
            std::fs::create_dir(&root).expect("root dir");
            let data = root.join("data");
            std::fs::create_dir(&data).expect("data dir");
            let target = root.join("target");
            std::fs::create_dir(&target).expect("target dir");
            std::os::unix::fs::symlink("../target", data.join("view")).expect("view symlink");
            std::os::unix::fs::symlink("data/view", root.join("shortcut"))
                .expect("shortcut symlink");
            (data.join("view"), root.join("shortcut"))
        };
        let session = gated_session(ApiTerminalState::Failed, Some("terminal_gap:gap=3"));
        // Primary direction: session through the shortcut, report
        // onto the traversed entry — both acked, raw path unusable
        // after.
        let (entry, shortcut) = plant("primary");
        let raw = shortcut.join("raw.json");
        let mut stderr = Vec::new();
        assert!(
            persist_gated_session(&session, &raw, &mut stderr),
            "session persist acks through shortcut"
        );
        assert!(
            std::fs::read(&raw).is_ok(),
            "raw readable before the report rename"
        );
        write_str_atomic(&entry, "report bytes").expect("report rename acks onto data/view");
        assert!(
            entry.is_file() && !entry.is_symlink(),
            "the report rename replaced the `data/view` entry"
        );
        assert!(
            std::fs::read(&raw).is_err(),
            "both acked, yet the advertised raw path is unusable: {}",
            raw.display()
        );
        // Swapped destinations: the session rename lands first and
        // breaks the report path instead.
        let (entry, shortcut) = plant("swapped");
        let mut stderr = Vec::new();
        assert!(
            persist_gated_session(&session, &entry, &mut stderr),
            "session persist acks onto data/view"
        );
        let report = shortcut.join("report.txt");
        assert!(
            write_str_atomic(&report, "report bytes").is_err(),
            "the report write fails through the replaced entry: {}",
            report.display()
        );
    }

    /// Tier-2 P2W finding 5 (defensive): `run_report_live` refuses
    /// nested destinations before any capture (exit 1 — an
    /// in-process caller bypassed the args layer, which refuses
    /// the same shape at exit 2).
    #[test]
    fn report_live_nested_destinations_refuse_before_capture() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-nested-live").expect("scratch dir");
        let view = scratch.path().join("view");
        let nested = view.join("raw.json");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_report_live(
            "kernel-crypto",
            Some(1),
            ReportFormat::Human,
            Some(view.as_path()),
            None,
            LifecycleProfile::ApiReturns,
            false,
            false,
            true,
            Some(nested.as_path()),
            &FilterArgs::default(),
            GroupBy::None,
            None,
            None,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert!(
            String::from_utf8(stderr)
                .expect("utf-8")
                .contains("must be independent"),
            "loud nesting refusal"
        );
        assert!(stdout.is_empty());
    }

    /// Tier-2 P2W finding 5' (defensive): `run_report_live` refuses
    /// the ALIASED counterexample before any capture in BOTH
    /// directions (exit 1 with the independence diagnostic — the
    /// args layer refuses the same shapes at exit 2).
    #[test]
    fn report_live_aliased_destinations_refuse_before_capture() {
        let scratch = kryprobe_testkit::TempDir::named("p2w-fix2-aliased").expect("scratch dir");
        let data = scratch.path().join("data");
        std::fs::create_dir(&data).expect("data dir");
        let target = scratch.path().join("target");
        std::fs::create_dir(&target).expect("target dir");
        std::os::unix::fs::symlink(&target, data.join("view")).expect("view symlink");
        std::os::unix::fs::symlink(&data, scratch.path().join("alias")).expect("alias symlink");
        let entry = data.join("view");
        let nested = scratch.path().join("alias").join("view").join("raw.json");
        for (out, session_out) in [(&entry, &nested), (&nested, &entry)] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = run_report_live(
                "kernel-crypto",
                Some(1),
                ReportFormat::Human,
                Some(out.as_path()),
                None,
                LifecycleProfile::ApiReturns,
                false,
                false,
                true,
                Some(session_out.as_path()),
                &FilterArgs::default(),
                GroupBy::None,
                None,
                None,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(code, 1, "out={out:?} session-out={session_out:?}");
            assert!(
                String::from_utf8(stderr)
                    .expect("utf-8")
                    .contains("must be independent"),
                "loud independence refusal for out={out:?} session-out={session_out:?}"
            );
            assert!(stdout.is_empty());
        }
    }

    /// Tier-2 P2W finding 5'' (defensive): `run_report_live`
    /// refuses the CHAINED counterexample before any capture in
    /// BOTH directions (exit 1 with the independence diagnostic —
    /// the args layer refuses the same shapes at exit 2).
    #[test]
    fn report_live_chained_destinations_refuse_before_capture() {
        let scratch =
            kryprobe_testkit::TempDir::named("p2w-fix3-chained-live").expect("scratch dir");
        let data = scratch.path().join("data");
        std::fs::create_dir(&data).expect("data dir");
        let target = scratch.path().join("target");
        std::fs::create_dir(&target).expect("target dir");
        std::os::unix::fs::symlink("../target", data.join("view")).expect("view symlink");
        std::os::unix::fs::symlink("data/view", scratch.path().join("shortcut"))
            .expect("shortcut symlink");
        let entry = data.join("view");
        let nested = scratch.path().join("shortcut").join("raw.json");
        for (out, session_out) in [(&entry, &nested), (&nested, &entry)] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = run_report_live(
                "kernel-crypto",
                Some(1),
                ReportFormat::Human,
                Some(out.as_path()),
                None,
                LifecycleProfile::ApiReturns,
                false,
                false,
                true,
                Some(session_out.as_path()),
                &FilterArgs::default(),
                GroupBy::None,
                None,
                None,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(code, 1, "out={out:?} session-out={session_out:?}");
            assert!(
                String::from_utf8(stderr)
                    .expect("utf-8")
                    .contains("must be independent"),
                "loud independence refusal for out={out:?} session-out={session_out:?}"
            );
            assert!(stdout.is_empty());
        }
    }
}
