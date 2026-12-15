// SPDX-License-Identifier: GPL-3.0-or-later
//! `report`: validate a stream, then render its summary (exit 0 or 2);
//! plus `report --system`: one live capture rendered human or JSON
//! (exit 0 complete, 3 partial, 4 unusable, 1 internal).
//!
//! M1 adds the typed workload report on both sides: live workload
//! mode renders it from capture, and `report FILE` replays stored
//! `workload-report-v2` bytes identically (no host queries) or
//! renders legacy v1 reports with their limitations.

use crate::args::{FilterArgs, ReportFormat};
use crate::live::{
    DEFAULT_TICK_MS, LIVE_SOURCE, LiveConfig, LiveError, LiveOutcome, emit_stdout_text,
    run_live_capture,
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
    GroupBy, ReportVersion, WindowState, WorkloadWindow, render_legacy_v1, render_window_line,
    report_from_bytes,
};
use kryprobe_report::{
    ApiTerminalState, KCRYPTO_LIFECYCLE_SESSION_V1, KCRYPTO_LIFECYCLE_V1, KCRYPTO_LIFECYCLE_V2,
    ReportError, SessionWriteError, SessionWriter, lifecycle_payload, write_str_atomic,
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
/// replayed interrupted reports) — never in the shared renderers, so
/// `watch` and `render_text` stay byte-identical.
const INTERRUPTED_WINDOW_LINE: &str = "window: interrupted by SIGINT (partial window)\n";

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
    /// `kryprobe.api-return-session/v1`: declared session doc.
    ApiSession,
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
        _ => "v2",
    }
}

/// Per-version workload-document budget (v1 shares the v2 budget —
/// it has no codec const of its own; the old whole-file peek used
/// the same bound for every version).
fn workload_doc_budget(class: SniffClass) -> usize {
    match class {
        SniffClass::WorkloadV3 => kryprobe_core::workload::MAX_REPORT_V3_BYTES,
        SniffClass::WorkloadV4 => kryprobe_core::workload::MAX_REPORT_V4_BYTES,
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
        Some(schema) if schema == kryprobe_report::validate::workload_v4::SCHEMA_ID => {
            Some(SniffClass::WorkloadV4)
        }
        _ => None,
    }
}

/// Classifies one raw first-non-blank line (terminator included or
/// not): an exact schema-id match routes, anything else defers.
fn classify_first_line(line: &[u8]) -> SniffClass {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
        return SniffClass::Other;
    };
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(schema) if schema == kryprobe_report::KCRYPTO_LIFECYCLE_SESSION_V1 => {
            SniffClass::Lifecycle
        }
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
        Some(schema) if schema == kryprobe_report::validate::workload_v4::SCHEMA_ID => {
            SniffClass::WorkloadV4
        }
        Some(schema) if schema == kryprobe_report::validate::api_return_session_v1::SCHEMA_ID => {
            SniffClass::ApiSession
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
    let mut rest = Vec::new();
    let allowance = (cap - buf.len()) as u64 + 1;
    if let Err(err) = reader.by_ref().take(allowance).read_to_end(&mut rest) {
        return Err(err.to_string());
    }
    buf.extend_from_slice(&rest);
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
        | SniffClass::WorkloadV4 => {
            run_report_file_declared_workload(prefix, reader, class, file, stdout, stderr)
        }
        SniffClass::ApiSession => {
            run_report_file_declared_session(prefix, reader, file, stdout, stderr)
        }
        SniffClass::Other => run_report_file_undecided(prefix, reader, file, stdout, stderr),
    }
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
    match serde_json::from_slice::<serde_json::Value>(&buf) {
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

/// Replays a declared api-return-session/v1 doc (first-line
/// marker): past the 64 MiB session budget the reader refuses
/// (exit 2, never Legacy); EOF in budget parses as one JSON value
/// — a session marker replays, anything else refuses on the
/// declared route (exit 2, empty stdout — never Legacy).
fn run_report_file_declared_session(
    prefix: Vec<u8>,
    mut reader: impl BufRead,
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
    if over_budget {
        let _ = writeln!(
            stderr,
            "report: api-return-session-v1 invalid: session exceeds 67108864 bytes"
        );
        return 2;
    }
    match serde_json::from_slice::<serde_json::Value>(&buf) {
        Ok(value) => match api_session_schema_of(&value) {
            Some(()) => run_report_file_api_session(&buf, stdout, stderr),
            // Unreachable in practice (the first line already
            // parsed as a session object) — but a marker-less doc
            // still refuses on the declared route, never Legacy.
            None => declared_session_malformed(stderr),
        },
        Err(_) => declared_session_malformed(stderr),
    }
}

/// Declared-route session `Malformed` refusal (mirrors
/// [`declared_workload_malformed`]): exit 2, empty stdout, never
/// Legacy.
fn declared_session_malformed(stderr: &mut dyn Write) -> i32 {
    let _ = writeln!(
        stderr,
        "report: api-return-session-v1 invalid: not a single JSON session value"
    );
    2
}

/// The whole-doc session marker, when the buffered doc carries the
/// api-return-session/v1 id (the authoritative route — the first
/// line only declares; the doc decides).
fn api_session_schema_of(value: &serde_json::Value) -> Option<()> {
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(schema) if schema == kryprobe_report::validate::api_return_session_v1::SCHEMA_ID => {
            Some(())
        }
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
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let session = match kryprobe_report::ApiReturnSession::from_bytes(bytes) {
        Ok(session) => session,
        Err(detail) => {
            let _ = writeln!(stderr, "report: api-return-session-v1 invalid: {detail}");
            return 2;
        }
    };
    let canonical = match session.to_json_bytes() {
        Ok(canonical) => canonical,
        Err(detail) => {
            let _ = writeln!(stderr, "report: api-return-session-v1 invalid: {detail}");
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

/// One live outcome's human `WINDOW` window: the interrupted flag is
/// the state word (a full-length window reads `complete` even when
/// coverage is partial — validation rides the verdict/exit, not the
/// state), durations and stop reason ride the capture facts (an
/// absent window renders `unknown`/`none` — never fabricated).
fn live_window_of(outcome: &LiveOutcome) -> WorkloadWindow {
    let window = outcome.capture_window.as_ref();
    WorkloadWindow {
        state: if outcome.interrupted {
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
/// finding 4). Ungated renders name the missing gate (nothing was
/// proven, so nothing hid).
fn render_excluded_line(totals: &SelftestExclusion, gated: bool) -> String {
    format!(
        "excluded selftest: rows={} calls={} (raw {} = visible {} + excluded {}{}; pre-submitter-selection)\n",
        totals.excluded_rows,
        totals.excluded_calls,
        totals.raw_who_calls,
        totals.visible_who_calls,
        totals.excluded_calls,
        if gated { "" } else { "; no gated session" },
    )
}

/// Resolves an undeclared stream: buffers prefix+rest up to 1 MiB+1
/// — EOF in budget with a single JSON value carrying a workload or
/// session marker replays, everything else streams legacy over the
/// chain (bounded line reads, no size cap on streams). A pretty
/// workload doc past 1 MiB lands here: its diagnostic is the legacy
/// one, which differs from `TooLarge` (documented in
/// `commands.md`). A compact session/v1 doc past 1 MiB is the one
/// exception: its fixed `{"schema":…}` prefix re-budgets the probe
/// to the 64 MiB session bound (legacy streams never match that
/// prefix, so their buffering is unchanged).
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
        if !is_session_prefix(&buf) {
            return run_report_file_legacy(
                std::io::Cursor::new(buf).chain(reader),
                file,
                stdout,
                stderr,
            );
        }
        let (buf, over_budget) = match buffer_report_prefix(
            buf,
            &mut reader,
            kryprobe_report::validate::api_return_session_v1::MAX_API_RETURN_SESSION_BYTES,
        ) {
            Ok(buffered) => buffered,
            Err(detail) => return unreadable_report(file, detail, stderr),
        };
        if over_budget {
            let _ = writeln!(
                stderr,
                "report: api-return-session-v1 invalid: session exceeds 67108864 bytes"
            );
            return 2;
        }
        return match serde_json::from_slice::<serde_json::Value>(&buf) {
            Ok(value) if api_session_schema_of(&value).is_some() => {
                run_report_file_api_session(&buf, stdout, stderr)
            }
            _ => declared_session_malformed(stderr),
        };
    }
    match serde_json::from_slice::<serde_json::Value>(&buf) {
        Ok(value) => match workload_schema_of(&value) {
            Some(SniffClass::WorkloadV1) => run_report_file_v1(&value, stdout, stderr),
            Some(found) => {
                run_report_file_workload(&buf, workload_version_tag(found), stdout, stderr)
            }
            None if api_session_schema_of(&value).is_some() => {
                run_report_file_api_session(&buf, stdout, stderr)
            }
            None => run_report_file_legacy(std::io::Cursor::new(buf), file, stdout, stderr),
        },
        Err(_) => run_report_file_legacy(std::io::Cursor::new(buf), file, stdout, stderr),
    }
}

/// Whether the buffered bytes open a compact session/v1 doc: the
/// producer emits `schema` first, so the prefix is fixed. Only this
/// prefix re-budgets an over-budget undecided probe.
fn is_session_prefix(buf: &[u8]) -> bool {
    buf.starts_with(b"{\"schema\":\"kryprobe.api-return-session/v1\"")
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
    if interrupted && report.version != ReportVersion::V4 {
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

/// The historical streaming JSONL path over an open reader,
/// byte-identical (same findings, same render gate, same drift
/// checks — the file form only ever opened, then read).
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
        Some(summary) => emit_stdout_text(stdout, stderr, "report", &summary, 0),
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
            if outcome.interrupted && out.is_some() && finished.report.version != ReportVersion::V4
            {
                text.push_str(INTERRUPTED_WINDOW_LINE);
            }
            text
        }
    };
    let code = workload_exit_code(&finished.report, outcome.interrupted);
    match out {
        Some(path) => match write_str_atomic(path, &text) {
            Ok(()) => {
                let _ = writeln!(stderr, "wrote {}", path.display());
                crate::live::emit_stop_line(outcome, t_render, stderr);
                code
            }
            Err(err) => {
                let _ = writeln!(stderr, "report: cannot write {}: {err}", path.display());
                1
            }
        },
        None => {
            let code = emit_stdout_text(stdout, stderr, "report", &text, code);
            crate::live::emit_stop_line(outcome, t_render, stderr);
            code
        }
    }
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

#[allow(clippy::too_many_arguments)]
fn finish_report_live_with_privacy(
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
    // v0.4.0 A5: the interruption notice is hoisted above the workload
    // dispatch (one site, every format): both workload formats name the
    // SIGINT cut. Output failure still controls the final exit below.
    if outcome.interrupted {
        let _ = writeln!(stderr, "report: interrupted by SIGINT — partial window");
    }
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
    // 4B-M5: an interrupted window is partial evidence even when
    // every measured dimension held (the notice itself moved above the
    // workload dispatch — v0.4.0 A5). P2D: the exit joins the v1
    // terminal too (finding-1 — a failed session exits 3 even with
    // otherwise-clean coverage).
    let code = if live_validated(&outcome) { 0 } else { 3 };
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
            if outcome
                .api_session
                .as_ref()
                .is_some_and(|session| session.terminal.state != ApiTerminalState::Complete)
            {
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
            text.push_str(&render_window_line(&live_window_of(&outcome)));
            if let Some(totals) = excluded {
                text.push_str(&render_excluded_line(
                    &totals,
                    outcome.api_session.is_some(),
                ));
            }
            text
        }
        ReportFormat::Json => {
            match render_report_json_with_privacy(&outcome, expose_stack_ips, excluded) {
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
                    &outcome,
                    LifecycleProfile::RequestLifecycle,
                    &kryprobe_report::live_render::mint_live_session_id(),
                    envelope_filter,
                )
            } else {
                kryprobe_report::live_render::render_live_jsonl(
                    &outcome.observations,
                    &outcome.coverage,
                    outcome.interrupted,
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
    match out {
        Some(path) => match write_str_atomic(path, &text) {
            Ok(()) => {
                let _ = writeln!(stderr, "wrote {}", path.display());
                crate::live::emit_stop_line(&outcome, t_render, stderr);
                code
            }
            Err(err) => {
                let _ = writeln!(stderr, "report: cannot write {}: {err}", path.display());
                1
            }
        },
        None => {
            let code = emit_stdout_text(stdout, stderr, "report", &text, code);
            crate::live::emit_stop_line(&outcome, t_render, stderr);
            code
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
/// (TOCTOU-safe: the seam still owns the write). No probe-writes:
/// every check is a stat. The destination entry is checked with
/// `symlink_metadata` (never following): a symlink to a directory
/// PASSES (the atomic rename replaces the link itself), as do a
/// missing destination and a broken symlink; only an ACTUAL
/// directory refuses. Parent links resolve: a parent symlinking to
/// a directory passes (the seam would succeed), anything else
/// refuses. Returns the refusal detail, if any.
fn preflight_out_writable(out: &Path) -> Option<String> {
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
    let parent = out
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())?;
    match std::fs::metadata(parent) {
        Ok(meta) if meta.is_dir() => None,
        Ok(_) => Some(format!(
            "cannot write {}: parent {} is not a directory",
            out.display(),
            parent.display()
        )),
        Err(_) => Some(format!(
            "cannot write {}: no such parent directory {}",
            out.display(),
            parent.display()
        )),
    }
}

/// Runs `report --system`: one bounded capture (default 60s), rendered
/// human (same tables as `watch`, plus the verdict exit) or JSON —
/// or the typed workload report when any workload flag selects
/// workload mode.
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
        // Unwritable destination fails closed (exit 1, nothing on stdout).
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
        assert!(stdout.is_empty());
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
    fn review_output_symlink_to_directory_passes_preflight() {
        // A6: a destination symlinking to a directory PASSES preflight
        // (the atomic rename replaces the link itself); only an
        // ACTUAL directory refuses. The writer agrees offline.
        let tmp = kryprobe_testkit::TempDir::named("output-symlink-dir").unwrap();
        let target = tmp.path().join("real");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            preflight_out_writable(&link),
            None,
            "symlink-to-dir destination passes"
        );
        write_str_atomic(&link, "sample").expect("writer replaces the link");
        assert!(target.is_dir(), "link target dir must survive");
        assert_eq!(std::fs::read(&link).unwrap(), b"sample");
        assert!(
            !std::fs::symlink_metadata(&link).unwrap().is_symlink(),
            "the link itself was replaced"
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
            saved.contains("window: interrupted by SIGINT (partial window)"),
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
            text.contains("window: interrupted by SIGINT (partial window)"),
            "replay marks the stored cut window:\n{text}"
        );
        // P2D: the v3 line stays byte-identical and state-only — no
        // full WINDOW line, no durations, no stop reason ever.
        assert!(
            text.ends_with("window: interrupted by SIGINT (partial window)\n"),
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
                calls: 8,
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
            !text.contains("window: interrupted by SIGINT (partial window)"),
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
            human.contains("WINDOW state=complete")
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
                !saved.contains("window: interrupted by SIGINT"),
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

    /// P2D: on an ungated capture the flag excludes nothing and says
    /// so — zeros with the missing gate named, never silence.
    #[test]
    fn exclude_selftest_ungated_names_missing_gate() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live_with_privacy(
            Ok(json_fixture()),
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
        assert!(
            human.contains("excluded selftest: rows=0 calls=0 (raw 7 = visible 7 + excluded 0; no gated session; pre-submitter-selection)\n"),
            "ungated totals line:\n{human}"
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = finish_report_live_with_privacy(
            Ok(json_fixture()),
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
        assert_eq!(
            doc["excluded_selftest"],
            serde_json::json!({
                "excluded_rows": 0,
                "excluded_calls": 0,
                "raw_who_calls": 7,
                "visible_who_calls": 7,
            })
        );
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
}
