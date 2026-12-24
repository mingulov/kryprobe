// SPDX-License-Identifier: GPL-3.0-or-later
//! Reads captures back, checks them and adds them up.

use super::keys::{keys_that_pass, render_keys};
use super::table::{LIBRARY_HEADING, Totals, aligned};
use super::{
    Calls, Cost, Driver, End, Filter, INTERVALS_V1, INTERVALS_V2, Interval, IntervalRecord, Keys,
    LossReason, Rotated, Start, View, loss_text,
};
use crate::sanitize_cell;
use crate::validate::MAX_VALIDATE_LINE_BYTES;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::{BufRead, Read as _};

/// Why a stream is not a valid interval capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidStream {
    /// Line number, from 1.
    pub line: u64,
    /// What is wrong.
    pub detail: String,
}

impl std::fmt::Display for InvalidStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // It can quote the file.
        write!(f, "line {}: {}", self.line, sanitize_cell(&self.detail))
    }
}

impl std::error::Error for InvalidStream {}

/// What a stream holds, summed over all finished intervals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntervalSummary {
    pub(super) captures: Vec<Capture>,
    /// Lines that are cut off or damaged.
    damaged_lines: u64,
    /// Records after a damaged `start` record.
    lines_without_start: u64,
    /// Record types of a newer KryProbe.
    unknown_records: u64,
    pub(super) totals: Totals,
    /// Calls to the crypto library.
    pub(super) library: Totals,
    filter: Filter,
    view: View,
    /// Facts about drivers, by name.
    drivers: BTreeMap<String, Driver>,
    /// Drivers of the rows in `totals`.
    drivers_shown: BTreeSet<String>,
}

/// One `start` record and what follows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Capture {
    pub(super) start: Start,
    intervals: u64,
    incomplete: u64,
    /// Calls of all rows.
    calls: u64,
    /// Those that pass the filter and were not made inside other calls.
    own_calls: u64,
    /// The same for the crypto library.
    library_calls: u64,
    own_library_calls: u64,
    /// The part before this one is not in the stream.
    alone: bool,
    /// Calls that the filters of the capture left out.
    filtered_calls: u64,
    filtered_library_calls: u64,
    /// Functions of the crypto library that could not be observed, also those of
    /// modules that were loaded later.
    pub(super) library_unavailable: BTreeSet<String>,
    pub(super) last_time: String,
    /// First and last interval between the part before this one and this one.
    skipped: Option<(u64, u64)>,
    /// Intervals of this part that damaged lines belong to.
    unreadable: Option<Unreadable>,
    pub(super) loss: BTreeMap<LossReason, Option<u64>>,
    /// `None` when no interval has it.
    cost: Option<Cost>,
    /// Those of the last interval.
    keys: Option<Vec<Keys>>,
    finish: Finish,
}

/// Some intervals, not always next to each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Unreadable {
    count: u64,
    first: u64,
    last: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Finish {
    /// No `end` or `rotated` record: killed, or still running.
    Open,
    Rotated,
    Ended(End),
}

impl IntervalSummary {
    /// Reads and checks a stream, and adds up the rows that pass `filter`.
    ///
    /// An unfinished interval, a last line that was cut off and a missing
    /// `end` are what a killed capture leaves behind. A crash of the computer
    /// can damage lines. All this makes the summary incomplete, not invalid.
    ///
    /// # Errors
    ///
    /// The first line that contradicts the format or the lines before it.
    pub fn read(reader: impl BufRead, view: View, filter: Filter) -> Result<Self, InvalidStream> {
        let tables = (Totals::new(view), Totals::of_library(view));
        Self::read_into(tables, reader, view, filter)
    }

    /// Reads and checks a stream, and calls `each` for every finished interval
    /// with its rows that pass `filter`. `true` when the stream is complete.
    ///
    /// # Errors
    ///
    /// Like `read`; `each` was called for the intervals before that line.
    pub fn for_each(
        reader: impl BufRead,
        filter: Filter,
        mut each: impl FnMut(&Start, &Interval, &[Calls], &[Calls]) -> bool,
    ) -> Result<bool, InvalidStream> {
        let state = Reader {
            each: Some(&mut each),
            ..Reader::default()
        };
        let none = Totals::outer(&[], View::default());
        let tables = (none.clone(), none);
        let summary = Self::read_with(state, tables, reader, View::default(), filter)?;
        Ok(summary.is_complete())
    }

    /// Like `read`, with other tables: one for the crypto API, one for the
    /// library.
    pub(super) fn read_into(
        tables: (Totals, Totals),
        reader: impl BufRead,
        view: View,
        filter: Filter,
    ) -> Result<Self, InvalidStream> {
        Self::read_with(Reader::default(), tables, reader, view, filter)
    }

    fn read_with(
        mut state: Reader<'_>,
        (totals, library): (Totals, Totals),
        mut reader: impl BufRead,
        view: View,
        filter: Filter,
    ) -> Result<Self, InvalidStream> {
        state.summary.totals = totals;
        state.summary.library = library;
        state.summary.view = view;
        state.summary.filter = filter;
        let mut line_number = 0;
        let mut line = Vec::new();
        loop {
            line_number += 1;
            let invalid = |detail| InvalidStream {
                line: line_number,
                detail,
            };
            let more = read_line(&mut reader, &mut line);
            if !more.map_err(|err| invalid(err.to_string()))? {
                break;
            }
            if !line.trim_ascii().is_empty() {
                state.push(&line).map_err(invalid)?;
                if state.stopped {
                    break;
                }
            }
        }
        if state.summary.captures.is_empty() {
            return Err(InvalidStream {
                line: 1,
                detail: "no start record".to_owned(),
            });
        }
        Ok(state.summary)
    }

    /// `true` when every capture in the stream was finished and nothing is
    /// known to be missing.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.damaged_lines == 0
            && self.unknown_records == 0
            && self.captures.iter().all(Capture::is_whole)
    }

    /// Whether some capture in the stream observed the crypto library.
    pub(super) fn has_library(&self) -> bool {
        (self.captures.iter()).any(|capture| capture.start.library.is_some())
    }

    /// The summary as text.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let clean = self.damaged_lines == 0 && self.unknown_records == 0;
        for capture in &self.captures {
            capture.render(self.view, clean, &mut out);
        }
        if self.damaged_lines > 0 {
            let _ = writeln!(
                out,
                "cut-off or damaged lines (crash, full disk, or still being written): {}",
                self.damaged_lines
            );
        }
        if self.lines_without_start > 0 {
            let _ = writeln!(
                out,
                "lines that belong to a damaged start record, not counted: {}",
                self.lines_without_start
            );
        }
        if self.unknown_records > 0 {
            let _ = writeln!(
                out,
                "records that this version of KryProbe does not know, not shown: {}",
                self.unknown_records
            );
        }
        out.push('\n');
        out.push_str(&self.totals.render());
        if self.has_library() {
            let _ = writeln!(out, "\n{LIBRARY_HEADING}");
            out.push_str(&self.library.render());
        }
        let keys = self
            .captures
            .last()
            .and_then(|capture| capture.keys.clone());
        match keys.map(|keys| keys_that_pass(keys, &self.filter)) {
            Some(Some(keys)) => {
                let _ = write!(out, "\n{}", render_keys(&keys, self.view.all));
            }
            Some(None) => {
                out.push_str("\nkeys are not shown: this filter cannot be used for them\n")
            }
            None => {}
        }
        if self.view.verbose {
            self.render_drivers(&mut out);
        }
        out
    }

    fn render_drivers(&self, out: &mut String) {
        let name = |name: &String| self.drivers.get(name);
        let drivers: Vec<_> = self.drivers_shown.iter().filter_map(name).collect();
        if drivers.is_empty() {
            return;
        }
        // Only Red Hat's kernels say it.
        let fips_known = drivers.iter().any(|driver| driver.fips.is_some());
        let cell = |value: &Option<String>, unknown: &str| {
            sanitize_cell(value.as_deref().unwrap_or(unknown))
        };
        let mut heading = vec!["DRIVER", "ALGORITHM", "MODULE", "SELF-TEST"];
        heading.extend(fips_known.then_some("FIPS MODE"));
        heading.push("PRIORITY");
        let mut table = vec![heading.into_iter().map(str::to_owned).collect::<Vec<_>>()];
        for driver in drivers {
            let mut row = vec![
                sanitize_cell(&driver.driver),
                sanitize_cell(&driver.algorithm),
                cell(&driver.module, "-"),
                cell(&driver.selftest, "?"),
            ];
            if fips_known {
                row.push(match driver.fips {
                    Some(true) => "allowed".to_owned(),
                    Some(false) => "not allowed".to_owned(),
                    None => "?".to_owned(),
                });
            }
            row.push((driver.priority).map_or("?".to_owned(), |number| number.to_string()));
            table.push(row);
        }
        out.push('\n');
        out.push_str(&aligned(&table, 1));
    }
}

/// Reads one line into `line`; `false` at the end. A line that is too long is
/// cut off, and its rest is skipped.
fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> std::io::Result<bool> {
    line.clear();
    let read = reader
        .by_ref()
        .take(MAX_VALIDATE_LINE_BYTES as u64)
        .read_until(b'\n', line)?;
    if read == MAX_VALIDATE_LINE_BYTES && !line.ends_with(b"\n") {
        reader.skip_until(b'\n')?;
    }
    Ok(read > 0)
}

impl Capture {
    /// Whether the capture was finished and nothing is known to be missing.
    fn is_whole(&self) -> bool {
        self.incomplete == 0
            && self.loss.is_empty()
            && self.skipped.is_none()
            && self.unreadable.is_none()
            && match &self.finish {
                Finish::Open => false,
                Finish::Rotated => true,
                Finish::Ended(end) => {
                    end.incomplete_intervals == 0 && end.unexplained_calls == Some(0)
                }
            }
    }

    /// What the capture was limited to.
    pub(super) fn filters(&self) -> Option<String> {
        self.start.filters.as_ref().map(filter_text)
    }

    /// What the words "nothing is missing" are true for.
    fn extent(&self) -> &'static str {
        match &self.finish {
            _ if self.alone => " in this part",
            Finish::Rotated => " in this part",
            Finish::Ended(end) if end.reason != "duration" && end.reason != "command" => {
                " until it was stopped"
            }
            Finish::Ended(_) | Finish::Open => "",
        }
    }

    /// Calls to the crypto API and, when it was observed, to the library. They are
    /// different things and have no sum.
    fn counted(&self, calls: u64, library: u64, name: &str) -> String {
        match self.start.library {
            Some(_) => format!("{calls} {name} to the crypto API and {library} to its library"),
            None => format!("{calls} {name}"),
        }
    }

    /// The number of the interval after those in this part.
    fn next_seq(&self) -> u64 {
        let unreadable = self.unreadable.map_or(0, |some| some.count);
        (self.start.next_seq.saturating_add(self.intervals)).saturating_add(unreadable)
    }

    fn lose(&mut self, first: u64, last: u64) {
        let count = last - first + 1;
        self.unreadable = Some(match self.unreadable {
            Some(earlier) => Unreadable {
                count: earlier.count.saturating_add(count),
                first: earlier.first,
                last,
            },
            None => Unreadable { count, first, last },
        });
    }

    /// `clean`: all lines of the stream could be read.
    fn render(&self, view: View, clean: bool, out: &mut String) {
        let start = &self.start;
        let _ = write!(
            out,
            "{} .. {}",
            sanitize_cell(&start.time),
            sanitize_cell(&self.last_time),
        );
        if let Some(seconds) = start.interval_seconds {
            let plural = if self.intervals == 1 { "" } else { "s" };
            let _ = write!(out, ", {} interval{plural} of {seconds} s", self.intervals);
        }
        out.push('\n');
        let part = |word: &str, value: &Option<String>| match value {
            Some(value) => format!("{word}{}", sanitize_cell(value)),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "  KryProbe {}{}, kernel {}{}{}",
            sanitize_cell(&start.version),
            part(" on ", &start.host),
            sanitize_cell(&start.kernel),
            part(" ", &start.arch),
            part(", FIPS mode ", &start.fips),
        );
        if let Some(filters) = self.filters() {
            let _ = writeln!(
                out,
                "  captured only: {filters}; {} were left out",
                self.counted(
                    self.filtered_calls,
                    self.filtered_library_calls,
                    "other calls"
                )
            );
        }
        let hooks_missing = start.hooks_attached < start.hooks_expected;
        if view.verbose || hooks_missing {
            let _ = writeln!(
                out,
                "  probes {} of {}{}",
                start.hooks_attached,
                start.hooks_expected,
                match &start.probes {
                    Some(kind) => format!(" ({})", sanitize_cell(kind)),
                    None => String::new(),
                }
            );
        }
        if view.verbose {
            let _ = writeln!(
                out,
                "  capture {} part {}",
                sanitize_cell(&start.session),
                start.part
            );
        }
        let calls = self.counted(self.own_calls, self.own_library_calls, "calls");
        let _ = match self.incomplete {
            0 if clean && self.is_whole() => {
                writeln!(out, "  {calls}, nothing is missing{}", self.extent())
            }
            0 => writeln!(out, "  {calls}"),
            some => writeln!(
                out,
                "  {calls}; incomplete intervals: {some} of {}",
                self.intervals
            ),
        };
        for (reason, count) in &self.loss {
            let _ = writeln!(out, "  missing: {}", loss_text(reason, *count));
        }
        match self.skipped {
            Some((first, last)) if first == last => {
                let _ = writeln!(out, "  missing: interval {first}, before this part");
            }
            Some((first, last)) => {
                let _ = writeln!(
                    out,
                    "  missing: intervals {first} to {last}, before this part"
                );
            }
            None => {}
        }
        if let Some(cost) = self.cost {
            out.push_str(&cost.line());
        }
        if self.alone {
            let part = start.part;
            let _ = writeln!(out, "  part {part}; what came before is in another file");
        }
        if let Some(Unreadable { count, first, last }) = self.unreadable {
            let _ = match count {
                1 => writeln!(out, "  missing: interval {first} (damaged lines)"),
                _ => writeln!(
                    out,
                    "  missing: {count} intervals between {first} and {last} (damaged lines)"
                ),
            };
        }
        if !start.removes_ended_processes {
            out.push_str("  captured in a container: process IDs are those of the host\n");
        }
        let hidden_library = &self.library_unavailable;
        if !view.verbose && !hidden_library.is_empty() {
            let _ = writeln!(
                out,
                "  functions of the crypto library that cannot be observed: {} (-v names them)",
                hidden_library.len()
            );
        }
        if view.verbose {
            if let Some(library) = &start.library {
                let observed = library.functions_observed;
                let _ = writeln!(out, "  functions of the crypto library: {observed}");
            }
            let hidden: Vec<_> = (start.hooks_unavailable.iter().chain(hidden_library))
                .map(String::as_str)
                .collect();
            if !hidden.is_empty() {
                let _ = writeln!(
                    out,
                    "  cannot be observed: {}",
                    sanitize_cell(&hidden.join(", "))
                );
            }
        }
        match &self.finish {
            Finish::Open => out.push_str("  no end record: still running, or stopped by force\n"),
            Finish::Rotated => out.push_str("  continues in the next file\n"),
            Finish::Ended(end) => {
                if view.verbose || end.reason != "duration" {
                    let _ = writeln!(out, "  ended: {}", sanitize_cell(&end.reason));
                }
                match end.unexplained_calls {
                    Some(0) => {}
                    Some(calls) => {
                        let _ = writeln!(out, "  unexplained calls in the whole capture: {calls}");
                    }
                    None => out.push_str("  final counters could not be checked\n"),
                }
            }
        }
    }
}

/// What gets each finished interval: its capture, its API rows, its library rows.
/// Filters as words.
pub(super) fn filter_text(filters: &BTreeMap<String, Vec<String>>) -> String {
    let filters = filters.iter();
    let filters = filters.map(|(name, values)| format!("{name} {}", values.join(" or ")));
    sanitize_cell(&filters.collect::<Vec<_>>().join(", "))
}

/// `false` ends the reading.
type Each<'a> = &'a mut dyn FnMut(&Start, &Interval, &[Calls], &[Calls]) -> bool;

#[derive(Default)]
struct Reader<'a> {
    summary: IntervalSummary,
    /// Rows of the interval that is not sealed yet.
    pending: Vec<Calls>,
    /// Those of the crypto library.
    pending_library: Vec<Calls>,
    next_seq: u64,
    /// There were damaged lines after the last finished interval.
    damaged: bool,
    /// The last part of each capture.
    parts: HashMap<String, usize>,
    each: Option<Each<'a>>,
    /// `each` needs no more.
    stopped: bool,
}

impl Reader<'_> {
    fn push(&mut self, line: &[u8]) -> Result<(), String> {
        let record: IntervalRecord = match serde_json::from_slice(line) {
            Ok(record) => record,
            // The end of a record can begin with a value of its own.
            Err(err) if err.is_eof() || err.is_syntax() || !line.trim_ascii().starts_with(b"{") => {
                self.damaged = true;
                self.summary.damaged_lines += 1;
                return Ok(());
            }
            Err(err) => return Err(err.to_string()),
        };
        if record == IntervalRecord::Unknown {
            self.summary.unknown_records += 1;
            return Ok(());
        }
        if self.damaged && !self.has_start(&record) {
            self.summary.lines_without_start += 1;
            return Ok(());
        }
        match record {
            IntervalRecord::Start(start) => self.start(start),
            IntervalRecord::Calls(row) => self.calls(row, false),
            IntervalRecord::LibraryCalls(row) => self.calls(row, true),
            IntervalRecord::Interval(interval) => self.interval(&interval),
            IntervalRecord::Rotated(rotated) => self.rotated(&rotated),
            IntervalRecord::End(end) => self.end(end),
            IntervalRecord::Driver(driver) => {
                self.open(&driver.schema, &driver.session)?;
                (self.summary.drivers).insert(driver.driver.clone(), driver);
                Ok(())
            }
            IntervalRecord::Unknown => Ok(()),
        }
    }

    /// Whether the `start` record of this record was readable.
    fn has_start(&self, record: &IntervalRecord) -> bool {
        let session = match record {
            IntervalRecord::Start(_) | IntervalRecord::Unknown => return true,
            IntervalRecord::Driver(driver) => &driver.session,
            IntervalRecord::Calls(row) | IntervalRecord::LibraryCalls(row) => &row.session,
            IntervalRecord::Interval(interval) => &interval.session,
            IntervalRecord::Rotated(rotated) => &rotated.session,
            IntervalRecord::End(end) => &end.session,
        };
        let last = self.summary.captures.last();
        last.is_some_and(|last| last.finish == Finish::Open && last.start.session == *session)
    }

    /// Whether interval `seq` can come now. The intervals before it can be
    /// among the damaged lines.
    fn reaches(&mut self, seq: u64) -> bool {
        if self.damaged && seq > self.next_seq {
            if let Some(capture) = self.summary.captures.last_mut() {
                capture.lose(self.next_seq, seq - 1);
            }
            self.forget_pending();
            self.next_seq = seq;
        }
        seq == self.next_seq
    }

    /// The capture that the next record belongs to.
    fn open(&mut self, schema: &str, session: &str) -> Result<&mut Capture, String> {
        check_schema(schema)?;
        let capture = self
            .summary
            .captures
            .last_mut()
            .filter(|capture| capture.finish == Finish::Open)
            .ok_or("record outside a capture")?;
        if capture.start.session != session {
            return Err(format!("record of another capture ({session})"));
        }
        if capture.start.schema != schema {
            return Err(format!(
                "schema {schema:?} after {:?}",
                capture.start.schema
            ));
        }
        Ok(capture)
    }

    fn start(&mut self, start: Start) -> Result<(), String> {
        check_schema(&start.schema)?;
        if start.part == 0 || start.next_seq == 0 || (start.part == 1 && start.next_seq != 1) {
            return Err("start: impossible part or interval number".to_owned());
        }
        // Joined files of one capture: nothing may be added up twice.
        let mut skipped = None;
        let alone = start.part > 1 && !self.parts.contains_key(&start.session);
        if let Some(part) = self.parts.get(&start.session) {
            let earlier = &self.summary.captures[*part];
            if self.damaged && earlier.start == start {
                return Ok(()); // Like the intervals: see `is_repeated`.
            }
            let next = earlier.next_seq();
            if matches!(earlier.finish, Finish::Ended(_)) || start.next_seq < next {
                return Err(format!(
                    "part {} of capture {} after part {}: repeated, or not in order",
                    start.part, start.session, earlier.start.part
                ));
            }
            skipped = (start.next_seq > next).then_some((next, start.next_seq - 1));
        }
        // Rows without a seal: their interval was never finished.
        self.forget_pending();
        self.damaged = false;
        self.next_seq = start.next_seq;
        let part = self.summary.captures.len();
        self.parts.insert(start.session.clone(), part);
        self.summary.captures.push(Capture {
            library_unavailable: (start.library.iter())
                .flat_map(|library| library.functions_unavailable.iter().cloned())
                .collect(),
            last_time: start.time.clone(),
            start,
            intervals: 0,
            incomplete: 0,
            calls: 0,
            own_calls: 0,
            library_calls: 0,
            own_library_calls: 0,
            cost: None,
            keys: None,
            alone,
            filtered_calls: 0,
            filtered_library_calls: 0,
            skipped,
            unreadable: None,
            loss: BTreeMap::new(),
            finish: Finish::Open,
        });
        Ok(())
    }

    /// After a failed write that could not be undone, the writer repeats all of
    /// its text behind the damaged line. What was whole before is known already.
    fn is_repeated(&self, seq: u64) -> bool {
        self.damaged && seq < self.next_seq
    }

    fn forget_pending(&mut self) {
        self.pending.clear();
        self.pending_library.clear();
    }

    fn calls(&mut self, row: Calls, of_library: bool) -> Result<(), String> {
        self.open(&row.schema, &row.session)?;
        if self.is_repeated(row.seq) {
            return Ok(());
        }
        if !self.reaches(row.seq) {
            let expected = self.next_seq;
            return Err(format!("calls of interval {}, not {expected}", row.seq));
        }
        match of_library {
            true => self.pending_library.push(row),
            false => self.pending.push(row),
        }
        Ok(())
    }

    fn interval(&mut self, interval: &Interval) -> Result<(), String> {
        self.open(&interval.schema, &interval.session)?;
        if self.is_repeated(interval.seq) {
            return Ok(());
        }
        if !self.reaches(interval.seq) {
            let expected = self.next_seq;
            return Err(format!("interval {}, not {expected}", interval.seq));
        }
        let next_seq = (interval.seq.checked_add(1)).ok_or("the interval number does not fit")?;
        let mut rows = std::mem::take(&mut self.pending);
        let mut library_rows = std::mem::take(&mut self.pending_library);
        let damaged = std::mem::take(&mut self.damaged);
        let library = interval.library.clone().unwrap_or_default();
        let capture = self.open(&interval.schema, &interval.session)?;
        if !add_up(&mut rows, damaged, interval.rows, interval.calls)
            || !add_up(&mut library_rows, damaged, library.rows, library.calls)
        {
            if damaged {
                capture.lose(interval.seq, interval.seq);
                self.next_seq = next_seq;
                return Ok(());
            }
            return Err(format!(
                "interval {}: its totals do not match its rows",
                interval.seq
            ));
        }
        if interval.complete != interval.loss.is_empty() || interval.end_ns < interval.start_ns {
            return Err(format!("interval {}: contradicts itself", interval.seq));
        }
        capture.intervals += 1;
        capture.incomplete += u64::from(!interval.complete);
        capture.calls = capture.calls.saturating_add(interval.calls);
        capture.library_calls = capture.library_calls.saturating_add(library.calls);
        capture.filtered_calls = (capture.filtered_calls).saturating_add(interval.filtered_calls);
        capture.filtered_library_calls =
            (capture.filtered_library_calls).saturating_add(library.filtered_calls);
        (capture.library_unavailable).extend(library.functions_unavailable);
        capture.last_time.clone_from(&interval.end_time);
        if let Some(cost) = interval.cost {
            capture.cost.get_or_insert_default().add(cost);
        }
        capture.keys.clone_from(&interval.keys);
        for loss in &interval.loss {
            capture
                .loss
                .entry(loss.reason.clone())
                .and_modify(|sum| {
                    let both = sum.zip(loss.count);
                    *sum = both.map(|(sum, count)| loss.reason.together(sum, count));
                })
                .or_insert(loss.count);
        }
        let summary = &mut self.summary;
        let (filtered, unknown) = summary.filter.apply(&mut rows);
        summary.totals.leave_out(filtered);
        summary.totals.add(&rows);
        let (filtered, more_unknown) = summary.filter.apply(&mut library_rows);
        summary.library.leave_out(filtered);
        summary.library.add(&library_rows);
        let unknown = unknown.saturating_add(more_unknown);
        // `open` lends the whole reader.
        if let Some(capture) = summary.captures.last_mut() {
            let own = |rows: &[Calls]| {
                let own = rows.iter().filter(|row| row.is_outer());
                own.fold(0, |sum: u64, row| sum.saturating_add(row.calls))
            };
            capture.own_calls = capture.own_calls.saturating_add(own(&rows));
            capture.own_library_calls =
                (capture.own_library_calls).saturating_add(own(&library_rows));
            if unknown > 0 {
                let loss = capture.loss.entry(LossReason::NotKnownToFilter);
                let count = loss.or_insert(Some(0));
                *count = count.map(|sum| sum.saturating_add(unknown));
            }
        }
        if let (Some(each), Some(capture)) = (&mut self.each, self.summary.captures.last()) {
            self.stopped = !each(&capture.start, interval, &rows, &library_rows);
        }
        if self.summary.view.verbose {
            let drivers = rows.iter().filter_map(|row| row.driver.as_ref());
            for driver in drivers {
                if !self.summary.drivers_shown.contains(driver) {
                    self.summary.drivers_shown.insert(driver.clone());
                }
            }
        }
        self.next_seq = next_seq;
        Ok(())
    }

    fn rotated(&mut self, rotated: &Rotated) -> Result<(), String> {
        self.open(&rotated.schema, &rotated.session)?;
        let reached = self.reaches(rotated.next_seq);
        self.sealed("rotated")?;
        let capture = self.open(&rotated.schema, &rotated.session)?;
        if !reached || Some(rotated.next_part) != capture.start.part.checked_add(1) {
            return Err("rotated: does not continue this file".to_owned());
        }
        capture.finish = Finish::Rotated;
        Ok(())
    }

    fn end(&mut self, end: End) -> Result<(), String> {
        self.open(&end.schema, &end.session)?;
        let reached = (end.intervals.checked_add(1)).is_some_and(|next| self.reaches(next));
        self.sealed("end")?;
        let capture = self.open(&end.schema, &end.session)?;
        // Only a capture that is whole in this file can be added up.
        let whole = capture.start.part == 1 && capture.unreadable.is_none();
        let totals = (end.calls, end.library_calls, end.incomplete_intervals);
        let observed = capture.start.library.is_some();
        let library_calls = observed.then_some(capture.library_calls);
        if !reached || (whole && totals != (capture.calls, library_calls, capture.incomplete)) {
            return Err("end: its totals do not match the intervals".to_owned());
        }
        capture.finish = Finish::Ended(end);
        Ok(())
    }

    fn sealed(&self, record: &str) -> Result<(), String> {
        if self.pending.is_empty() && self.pending_library.is_empty() {
            Ok(())
        } else {
            Err(format!("{record}: calls without an interval before it"))
        }
    }
}

/// Whether these are the rows that an interval was sealed with. After damaged
/// lines, those before them can be there twice; only the later ones are kept.
fn add_up(rows: &mut Vec<Calls>, damaged: bool, count: u64, calls: u64) -> bool {
    if damaged {
        let all = usize::try_from(count).unwrap_or(usize::MAX);
        rows.drain(..rows.len().saturating_sub(all));
    }
    let sum = (rows.iter()).try_fold(0u64, |sum, row| sum.checked_add(row.calls));
    rows.len() as u64 == count && sum == Some(calls)
}

fn check_schema(schema: &str) -> Result<(), String> {
    if [INTERVALS_V1, INTERVALS_V2].contains(&schema) {
        Ok(())
    } else {
        Err(format!("schema {schema:?}, not {INTERVALS_V2:?}"))
    }
}

#[cfg(test)]
#[path = "tests.rs"]
pub(super) mod tests;
