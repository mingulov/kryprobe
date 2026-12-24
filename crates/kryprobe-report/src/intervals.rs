// SPDX-License-Identifier: GPL-3.0-or-later
//! Interval captures, `kryprobe.intervals/v1` (ADR-0017).
//!
//! A stream is a sequence of JSON lines: `start`, then for each interval its
//! `calls` rows followed by one `interval` record, then `end`. The `interval`
//! record seals the rows before it. Rows without a seal belong to an interval
//! that was never finished and do not count.

use crate::live_render::SOFTIRQ_CALLER;
use crate::sanitize_cell;
use crate::validate::MAX_VALIDATE_LINE_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{BufRead, Read as _};

/// Schema name on every line.
pub const INTERVALS_V1: &str = "kryprobe.intervals/v1";

/// Whether the first line of a file belongs to an interval capture. That line
/// can be cut off: a crash or a full disk during the very first write.
#[must_use]
pub fn starts_stream(first_line: &[u8]) -> bool {
    // A line break inside a string is another error than its end.
    match serde_json::from_slice::<serde_json::Value>(first_line.trim_ascii_end()) {
        Ok(record) => record["schema"] == INTERVALS_V1,
        Err(err) => err.is_eof() && first_line.starts_with(b"{\"record\":\"start\""),
    }
}

/// One line of the stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "lowercase")]
pub enum IntervalRecord {
    /// A capture, or its continuation in a new file, begins.
    Start(Start),
    /// Calls of one caller with one algorithm in one interval.
    Calls(Calls),
    /// An interval is finished; seals the `calls` records before it.
    Interval(Interval),
    /// The capture continues in a new file.
    Rotated(Rotated),
    /// The capture is finished.
    End(End),
}

/// `start`: what is measured, and how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Start {
    /// [`INTERVALS_V1`].
    pub schema: String,
    /// Identifies the capture across files.
    pub session: String,
    /// 1 for a new capture, one more in each file that continues it.
    pub part: u64,
    /// Number of the next interval.
    pub next_seq: u64,
    /// KryProbe version.
    pub version: String,
    /// Kernel release.
    pub kernel: String,
    /// Boot ID; monotonic times are only comparable within one boot.
    pub boot_id: String,
    /// Wall clock time (UTC).
    pub time: String,
    /// Monotonic time at which the first interval begins, after the first
    /// reading. That interval can include calls made during the reading.
    pub monotonic_ns: u64,
    /// Requested interval length.
    pub interval_seconds: u64,
    /// Requested capture length, `null` when it runs until it is stopped.
    pub duration_seconds: Option<u64>,
    /// Hooks that this kernel offers to KryProbe.
    pub hooks_expected: u64,
    /// Hooks that are attached.
    pub hooks_attached: u64,
    /// Kernel functions that KryProbe knows but cannot observe here.
    pub hooks_unavailable: Vec<String>,
    /// Most caller rows the kernel table can hold.
    pub caller_rows_max: u64,
    /// Whether rows of ended processes are removed to make room.
    pub removes_ended_processes: bool,
    /// Calls counted before the first interval: after the last hook was
    /// attached, until the counters were read for the first time.
    pub calls_before_start: u64,
    /// Kind of probe on the hooks: `fexit` or `kprobe.session`. `null` when
    /// unknown, absent in files before 0.9.
    #[serde(default)]
    pub probes: Option<String>,
    /// Whether KryProbe can find out where calls come from. `false`: every
    /// `origin` is `null`, because the names of kernel functions are hidden
    /// from this user. `null` in files before 0.9.
    #[serde(default)]
    pub origins_known: Option<bool>,
}

/// `calls`: one caller, one algorithm, one kind of call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Calls {
    /// [`INTERVALS_V1`].
    pub schema: String,
    /// Capture this belongs to.
    pub session: String,
    /// Interval number, from 1.
    pub seq: u64,
    /// Algorithm family.
    pub family: String,
    /// Algorithm name as the kernel gives it.
    pub algorithm: String,
    /// Driver; `null` when none was chosen yet (allocation).
    pub driver: Option<String>,
    /// Operation.
    pub operation: String,
    /// Result class.
    pub result: String,
    /// Execution context.
    pub context: String,
    /// Calls in this interval.
    pub calls: u64,
    /// Bytes in this interval.
    pub bytes: u64,
    /// Process ID.
    pub tgid: u32,
    /// Command name, `null` when unknown.
    pub comm: Option<String>,
    /// User ID.
    pub uid: u32,
    /// Cgroup ID, `null` when unreadable.
    pub cgroup_id: Option<u64>,
    /// Start of the process since boot, `null` when unreadable. Together
    /// with `tgid` it identifies a process.
    pub process_start_ns: Option<u64>,
    /// Monotonic time of the last call.
    pub last_ns: u64,
    /// What made the first call of this process with this algorithm:
    /// `self-test`, `random`, `signature`, `dm-crypt`, `ipsec`, `tls`,
    /// `af_alg` or `other`. `null` when unknown, absent in files of 0.7.
    #[serde(default)]
    pub origin: Option<String>,
}

/// `interval`: totals of a finished interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interval {
    /// [`INTERVALS_V1`].
    pub schema: String,
    /// Capture this belongs to.
    pub session: String,
    /// Interval number, from 1, without gaps.
    pub seq: u64,
    /// Wall clock time (UTC) at the beginning.
    pub start_time: String,
    /// Wall clock time (UTC) at the end.
    pub end_time: String,
    /// Monotonic time at the beginning.
    pub start_ns: u64,
    /// Monotonic time at the end. The next interval begins here.
    pub end_ns: u64,
    /// How long reading the counters took. A call in this time after
    /// `end_ns` can be in this interval or in the next one. For the last
    /// interval it includes detaching the hooks, and there is no next one.
    pub read_ns: u64,
    /// `calls` records before this one.
    pub rows: u64,
    /// Sum of their calls.
    pub calls: u64,
    /// `true` when nothing is known to be missing (`loss` is empty).
    pub complete: bool,
    /// What is missing.
    pub loss: Vec<Loss>,
}

/// Something an interval does not show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Loss {
    /// What happened.
    pub reason: LossReason,
    /// How often, `null` when it cannot be counted.
    pub count: Option<u64>,
}

/// Why calls are missing from an interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LossReason {
    /// Calls without a row because the caller table was full.
    CallerTableFull,
    /// The algorithm table is full: calls of new algorithms have no row.
    AlgorithmTableFull,
    /// Queued calls whose algorithm could not be read safely.
    UnnamedQueued,
    /// Calls that could not be counted because kernel data was unreadable.
    UnreadableCalls,
    /// Probe runs that the kernel skipped.
    SkippedProbes,
    /// Hooks that are not attached, or core hooks that the kernel lacks.
    HooksNotAttached,
    /// A probe was still counting when the counters were read last.
    ProbesStillRunning,
}

impl LossReason {
    /// The word used in the stream.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CallerTableFull => "caller_table_full",
            Self::AlgorithmTableFull => "algorithm_table_full",
            Self::UnnamedQueued => "unnamed_queued",
            Self::UnreadableCalls => "unreadable_calls",
            Self::SkippedProbes => "skipped_probes",
            Self::HooksNotAttached => "hooks_not_attached",
            Self::ProbesStillRunning => "probes_still_running",
        }
    }
}

/// `rotated`: the last line of a file whose name now points elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotated {
    /// [`INTERVALS_V1`].
    pub schema: String,
    /// Capture this belongs to.
    pub session: String,
    /// `part` of the `start` record in the new file.
    pub next_part: u64,
    /// First interval in the new file.
    pub next_seq: u64,
    /// Wall clock time (UTC).
    pub time: String,
}

/// `end`: totals of the whole capture, over all files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    /// [`INTERVALS_V1`].
    pub schema: String,
    /// Capture this belongs to.
    pub session: String,
    /// Why it ended: `duration`, `sigint`, `sigterm` or `sighup`.
    pub reason: String,
    /// Wall clock time (UTC).
    pub time: String,
    /// Number of intervals.
    pub intervals: u64,
    /// Intervals that are not complete.
    pub incomplete_intervals: u64,
    /// Calls in all intervals.
    pub calls: u64,
    /// Calls that the kernel counted and that are neither in an interval
    /// nor in a counted loss. `null` when the final counters could still
    /// move.
    pub unexplained_calls: Option<i64>,
}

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
    captures: Vec<Capture>,
    /// Lines that are cut off or damaged.
    damaged_lines: u64,
    /// Records after a damaged `start` record.
    lines_without_start: u64,
    totals: Totals,
}

/// One `start` record and what follows it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Capture {
    start: Start,
    intervals: u64,
    incomplete: u64,
    calls: u64,
    last_time: String,
    /// First and last interval between the part before this one and this one.
    skipped: Option<(u64, u64)>,
    /// Intervals of this part that damaged lines belong to.
    unreadable: Option<Unreadable>,
    loss: BTreeMap<LossReason, Option<u64>>,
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RowKey {
    comm: Option<String>,
    family: String,
    algorithm: String,
    driver: Option<String>,
    operation: String,
    result: String,
    origin: Option<String>,
}

/// Calls and bytes by command and algorithm.
type Totals = BTreeMap<RowKey, (u64, u64)>;

fn add_rows(totals: &mut Totals, rows: &[Calls]) {
    for row in rows {
        let total = totals.entry(RowKey::of(row)).or_default();
        total.0 = total.0.saturating_add(row.calls);
        total.1 = total.1.saturating_add(row.bytes);
    }
}

impl RowKey {
    fn of(row: &Calls) -> Self {
        Self {
            comm: if row.context == "softirq" {
                Some(SOFTIRQ_CALLER.to_owned())
            } else {
                row.comm.clone()
            },
            family: row.family.clone(),
            algorithm: row.algorithm.clone(),
            driver: row.driver.clone(),
            operation: row.operation.clone(),
            result: row.result.clone(),
            origin: row.origin.clone(),
        }
    }
}

impl IntervalSummary {
    /// Reads and checks a stream.
    ///
    /// An unfinished interval, a last line that was cut off and a missing
    /// `end` are what a killed capture leaves behind. A crash of the computer
    /// can damage lines. All this makes the summary incomplete, not invalid.
    ///
    /// # Errors
    ///
    /// The first line that contradicts the format or the lines before it.
    pub fn read(mut reader: impl BufRead) -> Result<Self, InvalidStream> {
        let mut state = Reader::default();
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
            && self.captures.iter().all(|capture| {
                capture.incomplete == 0
                    && capture.skipped.is_none()
                    && match &capture.finish {
                        Finish::Open => false,
                        Finish::Rotated => true,
                        Finish::Ended(end) => {
                            end.incomplete_intervals == 0 && end.unexplained_calls == Some(0)
                        }
                    }
            })
    }

    /// The summary as text.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        for capture in &self.captures {
            capture.render(&mut out);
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
        out.push('\n');
        out.push_str(&render_totals(&self.totals));
        out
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

    fn render(&self, out: &mut String) {
        let start = &self.start;
        let _ = writeln!(
            out,
            "capture {} part {}: {} intervals of {} s, {} .. {}",
            sanitize_cell(&start.session),
            start.part,
            self.intervals,
            start.interval_seconds,
            sanitize_cell(&start.time),
            sanitize_cell(&self.last_time),
        );
        let probes = start.probes.as_deref().map(sanitize_cell);
        let _ = writeln!(
            out,
            "  kryprobe {} on kernel {}, hooks {}/{}{}",
            sanitize_cell(&start.version),
            sanitize_cell(&start.kernel),
            start.hooks_attached,
            start.hooks_expected,
            probes.map_or(String::new(), |kind| format!(" ({kind})"))
        );
        let _ = writeln!(
            out,
            "  calls: {}; incomplete intervals: {}",
            self.calls, self.incomplete
        );
        for (reason, count) in &self.loss {
            let _ = writeln!(out, "  missing: {}", loss_text(*reason, *count));
        }
        if let Some((first, last)) = self.skipped {
            let _ = writeln!(
                out,
                "  missing: intervals {first} to {last}, before this part"
            );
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
        if !start.hooks_unavailable.is_empty() {
            let _ = writeln!(
                out,
                "  not observable on this kernel: {}",
                sanitize_cell(&start.hooks_unavailable.join(", "))
            );
        }
        match &self.finish {
            Finish::Open => out.push_str("  no end record: still running, or stopped by force\n"),
            Finish::Rotated => out.push_str("  continues in the next file\n"),
            Finish::Ended(end) => {
                let _ = writeln!(out, "  ended: {}", sanitize_cell(&end.reason));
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

/// `reason` or `reason (count)`.
#[must_use]
pub fn loss_text(reason: LossReason, count: Option<u64>) -> String {
    match count {
        Some(count) => format!("{} ({count})", reason.as_str()),
        None => format!("{} (not countable)", reason.as_str()),
    }
}

#[derive(Default)]
struct Reader {
    summary: IntervalSummary,
    /// Rows of the interval that is not sealed yet.
    pending: Vec<Calls>,
    next_seq: u64,
    /// There were damaged lines after the last finished interval.
    damaged: bool,
    /// The last part of each capture.
    parts: HashMap<String, usize>,
}

impl Reader {
    fn push(&mut self, line: &[u8]) -> Result<(), String> {
        let record: IntervalRecord = match serde_json::from_slice(line) {
            Ok(record) => record,
            Err(err) if err.is_eof() || err.is_syntax() => {
                self.damaged = true;
                self.summary.damaged_lines += 1;
                return Ok(());
            }
            Err(err) => return Err(err.to_string()),
        };
        if self.damaged && !self.has_start(&record) {
            self.summary.lines_without_start += 1;
            return Ok(());
        }
        match record {
            IntervalRecord::Start(start) => self.start(start),
            IntervalRecord::Calls(row) => self.calls(row),
            IntervalRecord::Interval(interval) => self.interval(&interval),
            IntervalRecord::Rotated(rotated) => self.rotated(&rotated),
            IntervalRecord::End(end) => self.end(end),
        }
    }

    /// Whether the `start` record of this record was readable.
    fn has_start(&self, record: &IntervalRecord) -> bool {
        let session = match record {
            IntervalRecord::Start(_) => return true,
            IntervalRecord::Calls(row) => &row.session,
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
            self.pending.clear();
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
        Ok(capture)
    }

    fn start(&mut self, start: Start) -> Result<(), String> {
        check_schema(&start.schema)?;
        if start.part == 0 || start.next_seq == 0 || (start.part == 1 && start.next_seq != 1) {
            return Err("start: impossible part or interval number".to_owned());
        }
        // Joined files of one capture: nothing may be added up twice.
        let mut skipped = None;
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
        self.pending.clear();
        self.damaged = false;
        self.next_seq = start.next_seq;
        let part = self.summary.captures.len();
        self.parts.insert(start.session.clone(), part);
        self.summary.captures.push(Capture {
            last_time: start.time.clone(),
            start,
            intervals: 0,
            incomplete: 0,
            calls: 0,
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

    fn calls(&mut self, row: Calls) -> Result<(), String> {
        self.open(&row.schema, &row.session)?;
        if self.is_repeated(row.seq) {
            return Ok(());
        }
        if !self.reaches(row.seq) {
            let expected = self.next_seq;
            return Err(format!("calls of interval {}, not {expected}", row.seq));
        }
        self.pending.push(row);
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
        let damaged = std::mem::take(&mut self.damaged);
        if damaged {
            // Rows before the damaged line came again behind it.
            let all = usize::try_from(interval.rows).unwrap_or(usize::MAX);
            rows.drain(..rows.len().saturating_sub(all));
        }
        let capture = self.open(&interval.schema, &interval.session)?;
        let calls = rows
            .iter()
            .try_fold(0u64, |sum, row| sum.checked_add(row.calls));
        if interval.rows != rows.len() as u64 || Some(interval.calls) != calls {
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
        capture.last_time.clone_from(&interval.end_time);
        for loss in &interval.loss {
            capture
                .loss
                .entry(loss.reason)
                .and_modify(|sum| {
                    *sum = sum.zip(loss.count).map(|(sum, count)| match loss.reason {
                        // The same hooks in each interval.
                        LossReason::HooksNotAttached => sum.max(count),
                        _ => sum.saturating_add(count),
                    });
                })
                .or_insert(loss.count);
        }
        add_rows(&mut self.summary.totals, &rows);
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
        if !reached
            || (whole
                && (end.calls != capture.calls || end.incomplete_intervals != capture.incomplete))
        {
            return Err("end: its totals do not match the intervals".to_owned());
        }
        capture.finish = Finish::Ended(end);
        Ok(())
    }

    fn sealed(&self, record: &str) -> Result<(), String> {
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(format!("{record}: calls without an interval before it"))
        }
    }
}

fn check_schema(schema: &str) -> Result<(), String> {
    if schema == INTERVALS_V1 {
        Ok(())
    } else {
        Err(format!("schema {schema:?}, not {INTERVALS_V1:?}"))
    }
}

/// One interval as text: a heading and its rows, busiest first.
#[must_use]
pub fn render_interval(interval: &Interval, rows: &[Calls]) -> String {
    let mut out = format!(
        "{} .. {}  {} calls{}\n",
        interval.start_time,
        interval.end_time,
        interval.calls,
        if interval.complete {
            ""
        } else {
            ", incomplete"
        }
    );
    for loss in &interval.loss {
        let _ = writeln!(out, "  missing: {}", loss_text(loss.reason, loss.count));
    }
    let mut totals = Totals::new();
    add_rows(&mut totals, rows);
    out.push_str(&render_totals(&totals));
    out
}

/// A table with the most frequent calls first.
fn render_totals(totals: &Totals) -> String {
    const HEAD: [&str; 9] = [
        "COMMAND",
        "FAMILY",
        "ALGORITHM",
        "DRIVER",
        "OPERATION",
        "RESULT",
        "ORIGIN",
        "CALLS",
        "BYTES",
    ];
    let mut table: Vec<[String; 9]> = vec![HEAD.map(str::to_owned)];
    let mut rows: Vec<_> = totals.iter().collect();
    rows.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(b.0)));
    for (key, (calls, bytes)) in rows {
        table.push([
            sanitize_cell(key.comm.as_deref().unwrap_or("?")),
            sanitize_cell(&key.family),
            sanitize_cell(&key.algorithm),
            sanitize_cell(key.driver.as_deref().unwrap_or("-")),
            sanitize_cell(&key.operation),
            sanitize_cell(&key.result),
            sanitize_cell(key.origin.as_deref().unwrap_or("unknown")),
            calls.to_string(),
            bytes.to_string(),
        ]);
    }
    if table.len() == 1 {
        return "  no calls\n".to_owned();
    }
    let mut widths = [0usize; 9];
    for row in &table {
        for (width, cell) in widths.iter_mut().zip(row) {
            // The kernel's own limit for names. A longer one in a damaged file
            // only moves the rest of its line.
            *width = (*width).max(cell.chars().count()).min(128);
        }
    }
    let mut out = String::new();
    for row in &table {
        let mut line = String::from("  ");
        for (column, (cell, width)) in row.iter().zip(widths).enumerate() {
            // Numbers are easier to compare when their ends line up.
            if column >= 7 {
                let _ = write!(line, "{cell:>width$}  ");
            } else {
                let _ = write!(line, "{cell:<width$}  ");
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
#[path = "intervals_tests.rs"]
mod tests;
