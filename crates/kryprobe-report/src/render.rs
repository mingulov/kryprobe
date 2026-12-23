// SPDX-License-Identifier: GPL-3.0-or-later
//! Text summary renderer with R-024 zero qualification.
//!
//! Every standalone `0` in the output rides a line carrying its interval
//! (`during …`) and coverage (`; <dimension>: <status>`) suffix; the
//! zero-wording test scans every rendered line for bare zeros.
//!
//! Both [`render_summary`] and [`render_summary_reader`] run the same
//! single-pass [`Summary`] accumulator; the reader form holds O(1) records
//! so million-event sessions render with bounded memory.

mod table;

use crate::validate::{CappedLine, KIND_TABLE, next_line_capped};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::BufRead;

/// Evidence phases in ladder order.
const PHASES: [&str; 5] = ["discovered", "selected", "entered", "returned", "completed"];

/// One leniently parsed record (transient: never retained across lines).
pub(crate) struct Rec {
    kind: String,
    session: Option<String>,
    /// A `record_id` that ends in a number, split before that number.
    number: Option<(String, u64)>,
    clock: Option<u64>,
    payload: Value,
}

fn parse_line(line: &str) -> Option<Rec> {
    let value = crate::strict_json::from_slice(line.as_bytes()).ok()?;
    let object = value.as_object()?;
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let clock = object
        .get("monotonic_ns")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<u64>().ok());
    Some(Rec {
        kind: kind.to_owned(),
        session: object
            .get("session_id")
            .and_then(Value::as_str)
            .map(sanitize_cell),
        number: object
            .get("record_id")
            .and_then(Value::as_str)
            .and_then(|id| id.split_once(':'))
            .and_then(|(prefix, number)| Some((prefix.to_owned(), number.parse().ok()?))),
        clock,
        payload: object.get("payload").cloned().unwrap_or(Value::Null),
    })
}

/// Running gap statistics for one schema coverage dimension.
#[derive(Default)]
pub(crate) struct DimStat {
    count: u64,
    worst: Option<String>,
    gmin: Option<u64>,
    gmax: Option<u64>,
    /// At least one gap has no recorded end.
    open: bool,
}

/// What the stored `session_end` record says about the whole stream.
struct EndRecord {
    verdict: String,
    barrier: String,
    unresolved_gaps: usize,
}

impl EndRecord {
    /// Whether the session closed in a state where "no gap recorded"
    /// is evidence of coverage. A failed, refused or barrier-less
    /// session recorded no gap because it stopped, not because it held.
    fn closed(&self) -> bool {
        matches!(self.verdict.as_str(), "OBSERVED" | "PARTIAL") && self.barrier == "validated"
    }
}

/// Single-pass summary state: counts, clock bounds, and per-dimension gap
/// statistics. Memory is O(1) in the record count (plus one entry per
/// distinct non-schema dimension name, a fixed backend vocabulary).
#[derive(Default)]
pub(crate) struct Summary {
    records: u64,
    malformed: u64,
    session: Option<String>,
    min_clock: Option<u64>,
    max_clock: Option<u64>,
    phases: [u64; PHASES.len()],
    /// Scripted `synthetic_observation` phase counts (B7): counted
    /// alongside but never merged into the observed-operation counts.
    synthetic: [u64; PHASES.len()],
    gaps: [DimStat; table::SCHEMA_DIMS.len()],
    others: BTreeSet<String>,
    snapshots: u64,
    worst_count: Option<String>,
    worst_event: Option<String>,
    end: Option<EndRecord>,
    /// Records read after the first `session_end`.
    after_end: bool,
    /// The stream opens with something other than `session_start`.
    headless: bool,
    last_number: Option<(String, u64)>,
    /// Two neighbouring records are not numbered one apart.
    renumbered: bool,
    gap_records: usize,
    /// Records outside every line of the summary: unknown kind or phase.
    unlisted: u64,
}

impl Summary {
    pub(crate) fn push_line(&mut self, line: &str) {
        if line.trim().is_empty() {
            return;
        }
        let Some(rec) = parse_line(line) else {
            self.malformed += 1;
            return;
        };
        self.records += 1;
        self.after_end |= self.end.is_some();
        self.headless |= self.records == 1 && rec.kind != "session_start";
        if let (Some((prefix, last)), Some((next_prefix, next))) = (&self.last_number, &rec.number)
        {
            self.renumbered |= prefix == next_prefix && last.checked_add(1) != Some(*next);
        }
        self.last_number = rec.number;
        if self.session.is_none() {
            self.session = rec.session.clone();
        }
        if let Some(clock) = rec.clock {
            self.min_clock = Some(self.min_clock.map_or(clock, |min| min.min(clock)));
            self.max_clock = Some(self.max_clock.map_or(clock, |max| max.max(clock)));
        }
        match rec.kind.as_str() {
            "operation_observation" | "synthetic_observation" => {
                let scripted = rec.kind == "synthetic_observation";
                let phase = payload_str(&rec.payload, "phase");
                match PHASES
                    .iter()
                    .position(|want| Some(*want) == phase.as_deref())
                {
                    Some(slot) if scripted => self.synthetic[slot] += 1,
                    Some(slot) => self.phases[slot] += 1,
                    None => self.unlisted += 1,
                }
            }
            "coverage_gap" => self.push_gap(&rec.payload),
            "session_end" => {
                let word =
                    |key| payload_str(&rec.payload, key).unwrap_or_else(|| "unknown".to_owned());
                self.end = Some(EndRecord {
                    verdict: word("verdict"),
                    barrier: word("final_barrier"),
                    unresolved_gaps: rec
                        .payload
                        .get("unresolved_gap_ids")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len),
                });
            }
            "aggregate_snapshot" => {
                self.snapshots += 1;
                let count = payload_str(&rec.payload, "count_integrity")
                    .unwrap_or_else(|| "unknown".to_owned());
                if self
                    .worst_count
                    .as_ref()
                    .is_none_or(|worst| count_rank(&count) > count_rank(worst))
                {
                    self.worst_count = Some(count);
                }
                let event = payload_str(&rec.payload, "event_integrity")
                    .unwrap_or_else(|| "unknown".to_owned());
                if self
                    .worst_event
                    .as_ref()
                    .is_none_or(|worst| event_rank(&event) > event_rank(worst))
                {
                    self.worst_event = Some(event);
                }
            }
            kind if !KIND_TABLE.iter().any(|(known, _)| *known == kind) => self.unlisted += 1,
            _ => {}
        }
    }

    fn push_gap(&mut self, payload: &Value) {
        self.gap_records += 1;
        // A gap without a string dimension is malformed input, counted
        // like any other malformed line — never silently dropped.
        let Some(dimension) = payload_str(payload, "dimension") else {
            self.malformed += 1;
            return;
        };
        let impact = payload_str(payload, "impact").unwrap_or_else(|| "unknown".to_owned());
        if let Some(slot) = table::SCHEMA_DIMS
            .iter()
            .position(|want| *want == dimension)
        {
            let stat = &mut self.gaps[slot];
            stat.count += 1;
            if stat
                .worst
                .as_ref()
                .is_none_or(|worst| impact_rank(&impact) > impact_rank(worst))
            {
                stat.worst = Some(impact);
            }
            if let Some(begin) = payload_str(payload, "begin_ns").and_then(|text| text.parse().ok())
            {
                stat.gmin = Some(stat.gmin.map_or(begin, |min: u64| min.min(begin)));
            }
            match payload_str(payload, "end_ns").and_then(|text| text.parse().ok()) {
                Some(end) => stat.gmax = Some(stat.gmax.map_or(end, |max: u64| max.max(end))),
                None => stat.open = true,
            }
        } else {
            self.others.insert(dimension);
        }
    }

    fn interval(&self) -> String {
        match (self.min_clock, self.max_clock) {
            (Some(min), Some(max)) => format!("{min}..{max}ns"),
            (None, _) | (_, None) => "an unknown interval".to_owned(),
        }
    }

    /// Why the stream cannot be the one its writer closed, if it cannot.
    fn damage(&self) -> Option<&'static str> {
        let end = self.end.as_ref()?;
        if self.after_end {
            Some("records follow session_end")
        } else if self.headless {
            Some("the stream does not begin with session_start")
        } else if self.renumbered {
            Some("record numbers are not consecutive; lines were lost or repeated")
        } else if end.unresolved_gaps > self.gap_records {
            Some("session_end names more unresolved gaps than the stream carries")
        } else {
            None
        }
    }

    /// Status of a dimension with no recorded gap: `complete` only when
    /// the stream's own end record supports it, else `unknown`.
    fn gapless_status(&self) -> &'static str {
        if self.end.as_ref().is_some_and(EndRecord::closed) && self.damage().is_none() {
            "complete"
        } else {
            "unknown"
        }
    }

    /// The stored verdict, or that the stream has none.
    fn verdict_line(&self) -> String {
        match &self.end {
            None => "verdict: missing; the stream has no session_end record and may be cut off"
                .to_owned(),
            Some(end) => {
                let gaps = match end.unresolved_gaps {
                    0 => "none".to_owned(),
                    count => count.to_string(),
                };
                format!(
                    "verdict: {}; final barrier: {}; unresolved gaps: {gaps}",
                    end.verdict, end.barrier
                )
            }
        }
    }

    /// Why the stream proves less than a session that ran to its end
    /// with full coverage, if it does. Only a stream with a
    /// `session_start` claims to be a session (the import shell does not).
    pub(crate) fn shortfall(&self) -> Option<String> {
        if self.headless && self.end.is_none() {
            return None;
        }
        match (&self.end, self.damage()) {
            (None, _) => Some("session_end missing; the stream was cut short".to_owned()),
            (Some(_), Some(damage)) => Some(format!("damaged: {damage}")),
            (Some(end), None) if end.verdict != "OBSERVED" => {
                Some(format!("the stored session ended {}", end.verdict))
            }
            (Some(_), None) => None,
        }
    }

    /// Weakest gap impact for schema dimension `dim`, or the gapless
    /// status.
    fn dim_status(&self, dim: &str) -> &str {
        self.gaps
            .iter()
            .zip(table::SCHEMA_DIMS)
            .find(|(_, want)| *want == dim)
            .and_then(|(stat, _)| stat.worst.as_deref())
            .unwrap_or_else(|| self.gapless_status())
    }

    pub(crate) fn finish(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        if self.records == 0 {
            lines.push("no records observed during an empty stream; coverage: unknown".to_owned());
        } else {
            let interval = self.interval();
            let session = self.session.as_deref().unwrap_or("unknown");
            lines.push(format!("session {}: {} records", session, self.records));
            lines.push(self.verdict_line());
            if let Some(damage) = self.damage() {
                lines.push(format!("damaged: {damage}"));
            }
            for (phase, count) in PHASES.iter().zip(self.phases) {
                if count == 0 {
                    lines.push(format!(
                        "phase {phase}: no {phase}-phase operations observed during {interval}; event_transport: {}",
                        self.dim_status("event_transport")
                    ));
                } else {
                    lines.push(format!("phase {phase}: {count} observations"));
                }
            }
            // B7: the scripted-phase block renders only when the stream
            // carried synthetic observations, so zero-synthetic streams
            // stay byte-identical (goldens safe). Nonzero phases only:
            // a bare `0` here would violate the R-024 zero wording.
            if self.synthetic.iter().sum::<u64>() > 0 {
                let parts: Vec<String> = PHASES
                    .iter()
                    .zip(self.synthetic)
                    .filter(|(_, count)| *count > 0)
                    .map(|(phase, count)| format!("{phase}: {count}"))
                    .collect();
                lines.push(format!(
                    "synthetic phases: {} (scripted, not observed operations)",
                    parts.join(", ")
                ));
            }
            lines.extend(table::coverage_table(self, &interval));
            if self.snapshots == 0 {
                lines.push(format!(
                    "integrity: no aggregate snapshots observed during {interval}; aggregate_counts: {}",
                    self.dim_status("aggregate_counts")
                ));
            } else {
                let plural = if self.snapshots == 1 { "" } else { "s" };
                lines.push(format!(
                    "integrity: {} snapshot{plural}; counts {}; events {}",
                    self.snapshots,
                    self.worst_count.as_deref().unwrap_or("qualified"),
                    self.worst_event.as_deref().unwrap_or("qualified"),
                ));
            }
        }
        if self.unlisted > 0 {
            let plural = if self.unlisted == 1 { "" } else { "s" };
            lines.push(format!(
                "not shown: {} record{plural} with a kind or phase this summary does not cover",
                self.unlisted
            ));
        }
        if self.malformed > 0 {
            lines.push(format!("skipped {} malformed lines", self.malformed));
        }
        let mut text = lines.join("\n");
        text.push('\n');
        text
    }
}

/// A payload string, safe to print.
fn payload_str(payload: &Value, key: &str) -> Option<String> {
    kryprobe_core::evidence::payload_str_opt(payload, key).map(sanitize_cell)
}

/// Table-driven rank (1A-L5): position in the table, or the table
/// length for unknown spellings (they rank worst so they surface).
fn rank(word: &str, table: &[&str]) -> u8 {
    table
        .iter()
        .position(|entry| *entry == word)
        .map_or(table.len() as u8, |pos| pos as u8)
}

/// Severity rank: unknown spellings rank worst so they surface.
pub(crate) fn impact_rank(impact: &str) -> u8 {
    rank(impact, &["partial", "unsupported", "refused", "unknown"])
}

fn count_rank(word: &str) -> u8 {
    rank(word, &["qualified", "lower_bound", "estimated", "unknown"])
}

fn event_rank(word: &str) -> u8 {
    rank(word, &["qualified", "partial", "not_requested", "unknown"])
}

/// Renders per-phase counts, the coverage table, and the integrity line.
#[must_use]
pub fn render_summary(stream: &str) -> String {
    let mut summary = Summary::default();
    for line in stream.lines() {
        summary.push_line(line);
    }
    summary.finish()
}

/// Characters that move the cursor, reorder text or take no width: control
/// characters, line/paragraph separators and Unicode format characters
/// (bidi overrides and isolates, zero-width marks, tags).
fn is_unprintable(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}')
}

/// Sanitizes one human-table cell (L-SEC-01): kernel-sourced strings
/// (`comm`, algorithm/driver/family names) and stored files can carry
/// bytes that inject terminal escapes, split table rows or reorder the
/// line — every such character renders as `?`. Other Unicode passes
/// through; JSON output is unaffected (`serde_json` escapes by
/// construction).
#[must_use]
pub fn sanitize_cell(cell: &str) -> String {
    cell.chars()
        .map(|c| if is_unprintable(c) { '?' } else { c })
        .collect()
}

/// Streaming [`render_summary`]: same bytes, O(1) records in memory.
/// Stops fail-closed with the I/O error (including invalid UTF-8).
pub fn render_summary_reader(mut reader: impl BufRead) -> std::io::Result<String> {
    let mut summary = Summary::default();
    loop {
        match next_line_capped(&mut reader) {
            CappedLine::Line(line) => summary.push_line(&line),
            CappedLine::Eof => break,
            CappedLine::Unreadable(detail) => {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, detail));
            }
        }
    }
    Ok(summary.finish())
}
