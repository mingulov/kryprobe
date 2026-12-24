// SPDX-License-Identifier: GPL-3.0-or-later
//! Captures for `report`, `watch` and `run`: one engine that reads the
//! counters again and again, and reports what changed (ADR-0017, ADR-0018).

mod ledger;
mod metrics_file;
mod session;
mod sink;
#[cfg(test)]
mod testing;

pub(crate) use session::{Subject, run, run_with};

use crate::live::LiveError;
use kryprobe_abi::kcrypto_ctx::KCtxKey;
use kryprobe_privilege::kcrypto_backend::{
    CallIdentity, Caller, CumulativeReading, FinalReading, KeyInUse, RetireCandidate,
};
use kryprobe_privilege::kcrypto_lifecycle::proc_crypto::ProcCryptoEntry;
use kryprobe_privilege::places::{container_of, service_of};
use kryprobe_privilege::probe_cost::ProbeCost;
use kryprobe_report::intervals::{
    Calls, Cost, Driver, End, Filter, INTERVALS_V2, Interval, IntervalRecord, Keys, Library,
    LibraryTotals, Loss, LossReason, Missed, Rotated, Start, View, has_key, keys_that_pass,
    render_interval,
};
use ledger::{Change, Ledger};
use metrics_file::MetricsFile;
use sink::{Destination, Sink};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

const NANOS: u64 = 1_000_000_000;

/// [`Setup::read_every_ns`]: the kernel's tables have room only for the callers
/// of a few readings.
const READ_EVERY_NS: u64 = 5 * NANOS;

/// [`Setup::rows_max`]: the callers are kept in memory until the interval ends.
const INTERVAL_ROWS_MAX: usize = 200_000;

/// So much text can wait for a file that cannot be written.
const WAITING_MAX: usize = 64 * 1024 * 1024;

/// The kernel side of a capture.
trait Counters {
    fn read(&mut self) -> Result<CumulativeReading, LiveError>;
    /// Names and origins of these callers, in the same order.
    fn callers(&mut self, rows: &[(KCtxKey, &CallIdentity)]) -> Result<Vec<Caller>, LiveError>;
    /// What the kernel says about a driver.
    fn driver(&mut self, name: &str) -> Option<ProcCryptoEntry>;
    /// Removes rows and returns the removed ones.
    fn retire(&mut self, rows: &[RetireCandidate]) -> Result<Vec<KCtxKey>, LiveError>;
    /// Detaches all hooks and reads the counters for the last time.
    fn finish(&mut self) -> Result<FinalReading, LiveError>;
    /// Whether the kernel runs no probes now, although they are attached.
    fn switched_off(&mut self) -> bool;
    /// What observing cost so far, when somebody asked for it.
    fn cost(&mut self) -> Result<Option<ProbeCost>, LiveError> {
        Ok(None)
    }
    /// The keys in use now, when somebody asked for them, and how many new keys
    /// and calls found no place for them.
    fn keys(&mut self) -> Result<Option<(Vec<KeyInUse>, u64)>, LiveError> {
        Ok(None)
    }
}

/// Time and stop requests.
trait Clock {
    /// Waits for a monotonic time. Returns why the capture must stop now.
    fn wait_until(&mut self, deadline_ns: u64) -> Result<Option<&'static str>, LiveError>;
    /// Monotonic time.
    fn now(&self) -> Result<u64, LiveError>;
    /// Wall clock time (UTC).
    fn utc(&self) -> String;
    /// Called once when the first interval begins: calls count from now on.
    fn begun(&mut self) {}
}

/// What is fixed for the whole capture.
struct Setup<'a> {
    session: String,
    kernel: String,
    boot_id: String,
    host: Option<String>,
    fips: Option<String>,
    /// `None`: the whole capture is one interval.
    interval_seconds: Option<u64>,
    duration_seconds: Option<u64>,
    filter: &'a Filter,
    hooks_expected: u64,
    hooks_attached: u64,
    hooks_unavailable: Vec<String>,
    /// Kind of probe on the hooks.
    probes: Option<String>,
    origins_known: bool,
    softirqs_known: bool,
    /// Observed functions of the crypto library, and those that cannot be
    /// observed. `None`: the library is not observed.
    library: Option<(u64, Vec<String>)>,
    /// Loss that every interval has because hooks are not attached.
    hook_loss: Option<Loss>,
    caller_rows_max: u64,
    /// The longest time between two readings.
    read_every_ns: u64,
    /// An interval with so many callers ends early.
    rows_max: usize,
    /// File with the totals so far.
    metrics_file: Option<&'a Path>,
    /// Tells whether a process is gone; `None` when that cannot be known.
    process_gone: Option<&'a dyn Fn(u32) -> bool>,
}

/// Totals of a finished capture.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    reason: &'static str,
    intervals: u64,
    incomplete: u64,
    unexplained_calls: Option<i64>,
}

/// A failed capture and how much of it is safe.
#[derive(Debug)]
struct Failure {
    error: LiveError,
    finished_intervals: u64,
    /// Records that could not be written.
    unwritten: String,
}

/// Records on their way to a file that could not be written so far.
#[derive(Debug, Default)]
struct Waiting {
    /// The `start` record of a new file or part.
    start: String,
    records: String,
    /// The interval that `records` begins with.
    first_seq: u64,
    /// The `start` record that makes `records` readable without the file.
    detached_start: String,
    /// The user knows that the file cannot be written.
    noted: bool,
}

/// The records of one capture on their way out.
struct Output<'a, 'out> {
    sink: Sink<'out>,
    /// Tables for people instead of records.
    human: Option<View>,
    /// Records of all drivers so far.
    drivers: BTreeMap<String, Driver>,
    setup: &'a Setup<'a>,
    part: u64,
    monotonic_ns: u64,
    calls_before_start: u64,
    library_calls_before_start: u64,
    /// Functions of the crypto library that cannot be observed. More can come
    /// with a module.
    library_unavailable: BTreeSet<String>,
    waiting: &'a mut Waiting,
    /// The user knows that the capture goes on in a file with another name.
    noted_old_file: bool,
}

impl Output<'_, '_> {
    fn start(&self, next_seq: u64, time: &str) -> IntervalRecord {
        let setup = self.setup;
        IntervalRecord::Start(Start {
            schema: INTERVALS_V2.to_owned(),
            session: setup.session.clone(),
            part: self.part,
            next_seq,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            kernel: setup.kernel.clone(),
            boot_id: setup.boot_id.clone(),
            time: time.to_owned(),
            monotonic_ns: self.monotonic_ns,
            interval_seconds: setup.interval_seconds,
            duration_seconds: setup.duration_seconds,
            hooks_expected: setup.hooks_expected,
            hooks_attached: setup.hooks_attached,
            hooks_unavailable: setup.hooks_unavailable.clone(),
            caller_rows_max: setup.caller_rows_max,
            removes_ended_processes: setup.process_gone.is_some(),
            calls_before_start: self.calls_before_start,
            probes: setup.probes.clone(),
            origins_known: Some(setup.origins_known),
            softirqs_known: Some(setup.softirqs_known),
            host: setup.host.clone(),
            arch: Some(std::env::consts::ARCH.to_owned()),
            fips: setup.fips.clone(),
            filters: (!setup.filter.is_empty()).then(|| setup.filter.describe()),
            library: (setup.library.as_ref()).map(|(observed, _)| Library {
                functions_observed: *observed,
                functions_unavailable: self.library_unavailable.iter().cloned().collect(),
                calls_before_start: self.library_calls_before_start,
            }),
        })
    }

    /// Begins a file: the `start` record, and the drivers of earlier files.
    fn head(&self, next_seq: u64, time: &str) -> Result<String, String> {
        let mut head = String::new();
        push_line(&mut head, &self.start(next_seq, time))?;
        for driver in self.drivers.values() {
            push_line(&mut head, &IntervalRecord::Driver(driver.clone()))?;
        }
        Ok(head)
    }

    /// Begins the stream. A file that cannot be written now is an error.
    fn begin(&mut self, time: &str) -> Result<(), String> {
        self.waiting.start = self.head(1, time)?;
        self.waiting.first_seq = 1;
        self.deliver(time)
    }

    /// Writes the records of interval `seq` in one piece. When a file cannot
    /// be written, they wait for the next try.
    fn write(&mut self, records: &[IntervalRecord], seq: u64, time: &str) -> Result<(), String> {
        if self.waiting.records.is_empty() {
            self.waiting.first_seq = seq;
        }
        for record in records {
            push_line(&mut self.waiting.records, record)?;
        }
        match self.deliver(time) {
            Ok(()) => {
                if std::mem::take(&mut self.waiting.noted) {
                    kryprobe_privilege::note!(
                        "report: the file is written again, with all records"
                    );
                }
            }
            Err(detail) => {
                self.part += 1;
                self.waiting.detached_start = self.head(self.waiting.first_seq, time)?;
                self.part -= 1;
                if !self.sink.can_recover() || self.waiting.records.len() > WAITING_MAX {
                    return Err(detail);
                }
                if !std::mem::replace(&mut self.waiting.noted, true) {
                    kryprobe_privilege::note!(
                        "report: {detail}; the capture goes on and tries again after each interval"
                    );
                }
            }
        }
        Ok(())
    }

    /// Writes what waits. Follows a rotated log first.
    fn deliver(&mut self, time: &str) -> Result<(), String> {
        let next_part = self.part + u64::from(self.waiting.start.is_empty());
        let restart = match self.sink.destination()? {
            Destination::Same => false,
            Destination::Emptied => true,
            Destination::Moved => {
                let rotated = IntervalRecord::Rotated(Rotated {
                    schema: INTERVALS_V2.to_owned(),
                    session: self.setup.session.clone(),
                    next_part,
                    next_seq: self.waiting.first_seq,
                    time: time.to_owned(),
                });
                let mut last = String::new();
                push_line(&mut last, &rotated)?;
                let old_file = self.sink.move_on(&last)?;
                if let Some(detail) = &old_file
                    && !std::mem::replace(&mut self.noted_old_file, true)
                {
                    kryprobe_privilege::note!(
                        "report: {detail}; the capture goes on in the file that had this name"
                    );
                }
                old_file.is_none()
            }
        };
        if restart {
            self.part = next_part;
            self.waiting.start = self.head(self.waiting.first_seq, time)?;
        }
        let block = format!("{}{}", self.waiting.start, self.waiting.records);
        self.sink.write(&block)?;
        self.waiting.start.clear();
        self.waiting.records.clear();
        Ok(())
    }
}

fn push_line(block: &mut String, record: &IntervalRecord) -> Result<(), String> {
    let line = serde_json::to_string(record).map_err(|err| format!("cannot encode: {err}"))?;
    block.push_str(&line);
    block.push('\n');
    Ok(())
}

/// Runs a capture until its duration is over or it is told to stop.
fn drive(
    setup: &Setup,
    counters: &mut dyn Counters,
    clock: &mut dyn Clock,
    sink: Sink,
    human: Option<View>,
) -> Result<Outcome, Failure> {
    let mut finished_intervals = 0;
    let mut waiting = Waiting::default();
    let result = capture(
        setup,
        counters,
        clock,
        sink,
        human,
        &mut finished_intervals,
        &mut waiting,
    );
    result.map_err(|error| Failure {
        error,
        finished_intervals,
        unwritten: match waiting.records.is_empty() {
            true => String::new(),
            false => waiting.detached_start + &waiting.records,
        },
    })
}

/// What was counted since the last finished interval.
#[derive(Default)]
struct Collected {
    rows: HashMap<KCtxKey, Row>,
    identities: HashMap<u64, CallIdentity>,
    loss: Vec<Loss>,
    missed: BTreeMap<String, u64>,
    /// What was not known at the start.
    library_unavailable: Vec<String>,
}

#[derive(Default)]
struct Row {
    calls: u64,
    bytes: u64,
    last_ns: u64,
    caller: Caller,
}

impl Collected {
    /// Adds what changed until `reading`, with the names of the callers: their
    /// rows can be gone at the next reading.
    fn add(
        &mut self,
        counters: &mut dyn Counters,
        reading: &CumulativeReading,
        change: &Change,
    ) -> Result<(), LiveError> {
        for moved in &change.rows {
            if let Entry::Vacant(place) = self.identities.entry(moved.key.kh) {
                let identity = reading.identities.get(&moved.key.kh).ok_or_else(|| {
                    LiveError::Internal(format!("row {:#x} has no algorithm", moved.key.kh))
                })?;
                place.insert(identity.clone());
            }
        }
        let named = |row: &ledger::Moved| (row.key, &self.identities[&row.key.kh]);
        let callers = counters.callers(&change.rows.iter().map(named).collect::<Vec<_>>())?;
        if callers.len() != change.rows.len() {
            return Err(LiveError::Internal("callers do not match".to_owned()));
        }
        for (moved, caller) in change.rows.iter().zip(callers) {
            let row = self.rows.entry(moved.key).or_default();
            row.calls = row.calls.saturating_add(moved.calls);
            row.bytes = row.bytes.saturating_add(moved.bytes);
            row.last_ns = row.last_ns.max(moved.last_ns);
            update(&mut row.caller, caller);
        }
        for (function, runs) in &change.missed {
            let sum = self.missed.entry(function.clone()).or_default();
            *sum = sum.saturating_add(*runs);
        }
        for loss in &change.loss {
            self.lose(loss);
        }
        Ok(())
    }

    /// Adds a loss to an earlier one with the same reason.
    fn lose(&mut self, loss: &Loss) {
        match self.loss.iter_mut().find(|sum| sum.reason == loss.reason) {
            Some(sum) => {
                let both = sum.count.zip(loss.count);
                sum.count = both.map(|(sum, more)| sum.saturating_add(more));
            }
            None => self.loss.push(loss.clone()),
        }
    }
}

/// The names are those of the last call. What cannot be found out any more
/// stays as it was.
fn update(known: &mut Caller, latest: Caller) {
    let same_program = latest.process.is_none() || latest.process == known.process;
    let program = known.program.take().filter(|_| same_program);
    known.program = latest.program.or(program);
    known.command = latest.command.or(known.command.take());
    known.process = latest.process.or(known.process.take());
    known.cgroup_path = known.cgroup_path.take().or(latest.cgroup_path);
    known.origin = known.origin.take().or(latest.origin);
    known.tag_bytes = latest.tag_bytes;
}

fn capture(
    setup: &Setup,
    counters: &mut dyn Counters,
    clock: &mut dyn Clock,
    sink: Sink,
    human: Option<View>,
    finished_intervals: &mut u64,
    waiting: &mut Waiting,
) -> Result<Outcome, LiveError> {
    let first = counters.read()?;
    let mut time = clock.utc();
    let mut ledger = Ledger::begin(&first);
    // A call during this reading may already be in `calls_before_start`.
    let begin_ns = first.read_end_ns;
    let mut output = Output {
        sink,
        human,
        drivers: BTreeMap::new(),
        setup,
        part: 1,
        monotonic_ns: begin_ns,
        calls_before_start: first.total_calls,
        library_calls_before_start: first.library_calls,
        library_unavailable: (setup.library.iter())
            .flat_map(|(_, unavailable)| unavailable.iter().cloned())
            .collect(),
        waiting,
        noted_old_file: false,
    };
    if human.is_none() {
        output.begin(&time).map_err(LiveError::Internal)?;
    }
    let mut metrics_file = match (setup.metrics_file, output.start(1, &time)) {
        (Some(path), IntervalRecord::Start(start)) => {
            Some(MetricsFile::begin(path, start).map_err(LiveError::Internal)?)
        }
        _ => None,
    };
    clock.begun();
    let interval_ns = match setup.interval_seconds {
        Some(seconds) => seconds.saturating_mul(NANOS),
        None => u64::MAX,
    };
    let end_ns = setup
        .duration_seconds
        .map(|seconds| begin_ns.saturating_add(seconds.saturating_mul(NANOS)));
    let mut start_ns = begin_ns;
    let mut last_reading_ns = begin_ns;
    let mut collected = Collected::default();
    let (mut calls, mut library_calls) = (0u64, 0u64);
    let mut cost_before = ProbeCost::default();
    let mut incomplete = 0;
    loop {
        // Boundaries stay on a fixed grid, however long a reading takes.
        let passed = start_ns.saturating_sub(begin_ns) / interval_ns;
        let boundary = begin_ns.saturating_add((passed + 1).saturating_mul(interval_ns));
        let deadline = end_ns.map_or(boundary, |end| end.min(boundary));
        let until = deadline.min(last_reading_ns.saturating_add(setup.read_every_ns));
        let stopped = clock.wait_until(until)?;
        let reason = stopped.or((end_ns == Some(until)).then_some("duration"));

        let seq = *finished_intervals + 1;
        let end_time = clock.utc();
        let last = match reason {
            Some(_) => {
                // The hooks stop counting right after this moment.
                let stopped_ns = clock.now()?;
                let mut last = counters.finish()?;
                last.reading.read_start_ns = stopped_ns;
                Some(last)
            }
            None => None,
        };
        // Before the reading, so that this one has the names of all of them.
        let mut keys = match &last {
            None if until >= deadline => counters.keys()?,
            _ => None,
        };
        let running = match last {
            Some(_) => None,
            None => Some(counters.read()?),
        };
        let reading = running
            .as_ref()
            .or(last.as_ref().map(|last| &last.reading))
            .ok_or_else(|| LiveError::Internal("interval without a reading".to_owned()))?;
        let process_gone = if last.is_some() {
            None
        } else {
            setup.process_gone
        };
        let change = ledger
            .advance(reading, process_gone)
            .map_err(LiveError::Internal)?;
        collected.add(counters, reading, &change)?;
        for name in &reading.library_unavailable {
            if output.library_unavailable.insert(name.clone()) {
                collected.library_unavailable.push(name.clone());
            }
        }
        if counters.switched_off() {
            collected.lose(&Loss {
                reason: LossReason::HooksNotAttached,
                count: None,
            });
        }
        last_reading_ns = reading.read_start_ns;
        if reason.is_none() && until < deadline && collected.rows.len() < setup.rows_max {
            retire(counters, &mut ledger, &change)?;
            continue;
        }
        let mut whole = std::mem::take(&mut collected);
        if let Some(loss) = &setup.hook_loss {
            whole.lose(loss);
        }
        if last.as_ref().is_some_and(|last| !last.quiescent) {
            whole.lose(&Loss {
                reason: LossReason::ProbesStillRunning,
                count: None,
            });
        }
        let mut loss = std::mem::take(&mut whole.loss);
        let missed = std::mem::take(&mut whole.missed);
        let library_unavailable = std::mem::take(&mut whole.library_unavailable);
        let (mut library_rows, mut rows): (Vec<_>, Vec<_>) = (rows(setup, seq, whole, counters)?
            .into_iter())
        .partition(|row| row.function.is_some());
        let (filtered_calls, unknown) = setup.filter.apply(&mut rows);
        let (filtered_library_calls, more_unknown) = setup.filter.apply(&mut library_rows);
        let unknown = unknown.saturating_add(more_unknown);
        if unknown > 0 {
            loss.push(Loss {
                reason: LossReason::NotKnownToFilter,
                count: Some(unknown),
            });
        }
        let sum = |rows: &[Calls], inner: bool| {
            let rows = rows.iter().filter(|row| !inner || !row.is_outer());
            rows.fold(0u64, |sum, row| sum.saturating_add(row.calls))
        };
        let library = setup.library.as_ref().map(|_| LibraryTotals {
            rows: library_rows.len() as u64,
            calls: sum(&library_rows, false),
            inner_calls: sum(&library_rows, true),
            filtered_calls: filtered_library_calls,
            functions_unavailable: library_unavailable,
        });
        if keys.is_none() {
            // The interval ends here because its table is full, or the capture ends.
            keys = counters.keys()?;
        }
        let keys = keys.map(|(keys, without_place)| {
            if without_place > 0 {
                loss.push(Loss {
                    reason: LossReason::KeyTableFull,
                    count: Some(without_place),
                });
            }
            keys_in_use(&keys, reading, setup)
        });
        let interval = Interval {
            schema: INTERVALS_V2.to_owned(),
            session: setup.session.clone(),
            seq,
            start_time: time,
            end_time: end_time.clone(),
            start_ns,
            end_ns: reading.read_start_ns,
            read_ns: reading.read_end_ns.saturating_sub(reading.read_start_ns),
            rows: rows.len() as u64,
            calls: sum(&rows, false),
            complete: loss.is_empty(),
            loss,
            missed: missed
                .into_iter()
                .map(|(function, count)| Missed { function, count })
                .collect(),
            inner_calls: sum(&rows, true),
            filtered_calls,
            library,
            cost: counters.cost()?.map(|now| {
                let before = std::mem::replace(&mut cost_before, now);
                Cost {
                    probe_runs: now.runs.saturating_sub(before.runs),
                    probe_ns: now.probe_ns.saturating_sub(before.probe_ns),
                    process_ns: now.process_ns.saturating_sub(before.process_ns),
                }
            }),
            keys,
        };
        calls = calls.saturating_add(interval.calls);
        library_calls = library_calls
            .saturating_add((interval.library.as_ref()).map_or(0, |library| library.calls));
        incomplete += u64::from(!interval.complete);
        time = end_time;
        start_ns = interval.end_ns;
        if let Some(file) = &mut metrics_file {
            file.add(&interval, &rows, &library_rows);
        }
        if let Some(mut view) = output.human {
            if view.screen.is_some() {
                // The window can have another size now.
                view.screen = kryprobe_privilege::host::terminal_size();
            }
            output
                .sink
                .write(&render_interval(&interval, &rows, &library_rows, view))
                .map_err(LiveError::Internal)?;
        } else {
            let mut records = output.new_drivers(&rows, seq, counters);
            records.extend(rows.into_iter().map(IntervalRecord::Calls));
            records.extend(library_rows.into_iter().map(IntervalRecord::LibraryCalls));
            records.push(IntervalRecord::Interval(interval));
            output
                .write(&records, seq, &time)
                .map_err(LiveError::Internal)?;
        }
        *finished_intervals = seq;

        if let (Some(last), Some(reason)) = (last, reason) {
            let outcome = Outcome {
                reason,
                intervals: seq,
                incomplete,
                unexplained_calls: ledger.unexplained_calls(&last),
            };
            if output.human.is_none() {
                let end = IntervalRecord::End(End {
                    schema: INTERVALS_V2.to_owned(),
                    session: setup.session.clone(),
                    reason: reason.to_owned(),
                    time: time.clone(),
                    intervals: seq,
                    incomplete_intervals: incomplete,
                    calls,
                    library_calls: setup.library.is_some().then_some(library_calls),
                    unexplained_calls: outcome.unexplained_calls,
                });
                output
                    .write(&[end], seq + 1, &time)
                    .map_err(LiveError::Internal)?;
                if output.waiting.noted {
                    return Err(LiveError::Internal(
                        "the file could not be written until the end".to_owned(),
                    ));
                }
            }
            if let Some(detail) = metrics_file.as_ref().and_then(MetricsFile::failed) {
                return Err(LiveError::Internal(format!("not up to date: {detail}")));
            }
            return Ok(outcome);
        }
        retire(counters, &mut ledger, &change)?;
    }
}

/// Keys with the same names and length share a row, the most used first.
fn keys_in_use(keys: &[KeyInUse], reading: &CumulativeReading, setup: &Setup) -> Vec<Keys> {
    let mut rows: BTreeMap<_, Keys> = BTreeMap::new();
    for key in keys {
        // Without names the table of names is full, which is a loss of its own.
        let Some(identity) = reading.identities.get(&key.kh) else {
            continue;
        };
        if key.key_bytes.is_none() && !has_key(identity.family, &identity.algorithm) {
            continue;
        }
        let key_bytes = (key.key_bytes).and_then(|given| key_size(&identity.algorithm, given));
        let names = (identity.family, &identity.algorithm, &identity.driver);
        let row = rows.entry((names, key_bytes)).or_insert_with(|| Keys {
            family: identity.family.to_owned(),
            algorithm: identity.algorithm.clone(),
            driver: identity.driver.clone(),
            key_bytes,
            ..Keys::default()
        });
        row.keys += 1;
        row.keys_of_unknown_age += u64::from(key.set_ns.is_none());
        let age = (key.set_ns).map(|set_ns| reading.read_end_ns.saturating_sub(set_ns));
        row.oldest_ns = row.oldest_ns.max(age);
        row.calls_max = row.calls_max.max(key.calls);
        if identity.bytes_known && !hides_steps(setup, identity.family) {
            row.bytes_max = row.bytes_max.max(Some(key.bytes));
        }
    }
    let mut rows: Vec<_> = rows.into_values().collect();
    rows.sort_by_key(|row| std::cmp::Reverse(row.calls_max));
    // The options allow no other filters.
    keys_that_pass(rows, setup.filter).unwrap_or_default()
}

/// Makes room in the kernel's table. Only after the last calls of these rows
/// are kept or written.
fn retire(
    counters: &mut dyn Counters,
    ledger: &mut Ledger,
    change: &Change,
) -> Result<(), LiveError> {
    if !change.retire.is_empty() {
        let removed = counters.retire(&change.retire)?;
        ledger.retired(&removed);
    }
    Ok(())
}

/// "Required key not available", `<asm-generic/errno.h>`.
const ENOKEY: i32 = 126;

/// The `calls` records of one interval. The kernel counts each calling place for
/// itself; those that differ in nothing else share a record.
fn rows(
    setup: &Setup,
    seq: u64,
    collected: Collected,
    counters: &mut dyn Counters,
) -> Result<Vec<Calls>, LiveError> {
    let identities = collected.identities;
    let mut rows: Vec<(KCtxKey, Row)> = collected.rows.into_iter().collect();
    rows.sort_by_key(|(key, _)| {
        let caller = (key.tgid, key.start_ns, key.kh, key.cgroup, key.uid);
        (caller, key.key_bytes, key.errno, key.caller)
    });
    let mut records: Vec<Calls> = Vec::with_capacity(rows.len());
    let mut places = HashMap::new();
    for (mut key, row) in rows {
        // A transform without a key can still have the length of an earlier one.
        if key.errno == ENOKEY {
            key.key_bytes = 0;
        }
        let caller = row.caller;
        let identity = identities
            .get(&key.kh)
            .ok_or_else(|| LiveError::Internal(format!("row {:#x} has no algorithm", key.kh)))?;
        let origin = caller.origin;
        let driver = (identity.driver.as_deref()).and_then(|name| counters.driver(name));
        let is_internal = |name: &str| name.starts_with("__");
        let inner = is_internal(&identity.algorithm)
            || driver.as_ref().is_some_and(|driver| driver.internal)
            || origin.as_ref().is_some_and(|origin| origin.inner);
        let is_cipher = matches!(identity.family, "skcipher" | "aead");
        let cgroup = caller.cgroup_path;
        let record = Calls {
            schema: INTERVALS_V2.to_owned(),
            session: setup.session.clone(),
            seq,
            family: identity.family.to_owned(),
            algorithm: identity.algorithm.clone(),
            driver: identity.driver.clone(),
            operation: identity.operation.to_owned(),
            function: identity.library_function.map(str::to_owned),
            result: identity.result.to_owned(),
            context: identity.context.to_owned(),
            calls: row.calls,
            bytes: (identity.bytes_known && shows_bytes(setup, identity)).then_some(row.bytes),
            tgid: key.tgid,
            comm: caller.command,
            uid: key.uid,
            cgroup_id: (key.cgroup != 0).then_some(key.cgroup),
            process_start_ns: (key.start_ns != 0).then_some(key.start_ns),
            last_ns: row.last_ns,
            // Without a name of a function, nothing is known.
            inner: (inner || origin.is_some()).then_some(inner),
            origin: (origin.as_ref()).map(|origin| origin.kind.as_str().to_owned()),
            origin_function: origin.and_then(|origin| origin.function),
            error: (key.errno != 0).then(|| kryprobe_privilege::errors::name(key.errno)),
            key_bytes: key_size(&identity.algorithm, key.key_bytes)
                .or_else(|| driver.as_ref().filter(|_| is_cipher)?.key_bytes),
            iv_bytes: driver
                .as_ref()
                .filter(|_| is_cipher)
                .and_then(|driver| driver.iv_bytes),
            tag_bytes: caller.tag_bytes,
            process: caller.process,
            program: caller.program,
            service: cgroup.as_deref().and_then(service_of).map(str::to_owned),
            container: cgroup.as_deref().and_then(container_of).map(str::to_owned),
            cgroup_path: cgroup,
        };
        let place = (
            KCtxKey { caller: 0, ..key },
            (record.origin.clone(), record.origin_function.clone()),
            (record.inner, record.tag_bytes),
        );
        match places.entry(place) {
            Entry::Vacant(place) => {
                place.insert(records.len());
                records.push(record);
            }
            Entry::Occupied(place) => add(&mut records[*place.get()], record),
        }
    }
    Ok(records)
}

/// Adds the calls of another place in the same function.
fn add(sum: &mut Calls, more: Calls) {
    let calls = sum.calls.saturating_add(more.calls);
    let bytes = (sum.bytes.zip(more.bytes)).map(|(sum, more)| sum.saturating_add(more));
    if more.last_ns > sum.last_ns {
        // The names of the last call.
        *sum = more;
    }
    (sum.calls, sum.bytes) = (calls, bytes);
}

/// Whether the number of bytes is known. The last step of a hash has none
/// itself: they came with the steps before it, which this kernel may hide.
fn shows_bytes(setup: &Setup, identity: &CallIdentity) -> bool {
    identity.operation != "final" || !hides_steps(setup, identity.family)
}

/// Whether bytes of hashes can come with steps that this kernel hides. Newer
/// kernels have neither of these functions: there each step is a `finup`.
fn hides_steps(setup: &Setup, family: &str) -> bool {
    let hidden = |step| (setup.hooks_unavailable).contains(&format!("crypto_{family}_{step}"));
    hidden("update") && !hidden("final")
}

/// Size of the key itself, from the length that a driver was given.
fn key_size(algorithm: &str, given: u32) -> Option<u32> {
    // `seqiv(rfc4106(gcm(aes)))`: only the IV is made in another way.
    let algorithm = ["seqiv(", "echainiv("]
        .iter()
        .find_map(|template| algorithm.strip_prefix(template))
        .unwrap_or(algorithm);
    // Drivers that only other drivers can use.
    let algorithm = algorithm.strip_prefix("__").unwrap_or(algorithm);
    // Several keys in one piece, with a header; the calls inside have them.
    let several = ["authenc(", "authencesn(", "krb5enc("];
    if several.iter().any(|template| algorithm.contains(template)) {
        return None;
    }
    // IPsec keeps a part of the nonce behind the key.
    let nonces = [
        ("rfc4106(", 4),
        ("rfc4543(", 4),
        ("rfc3686(", 4),
        ("rfc7539esp(", 4),
        ("rfc4309(", 3),
    ];
    let nonce = nonces.iter().find(|(name, _)| algorithm.starts_with(name));
    let size = given.saturating_sub(nonce.map_or(0, |(_, bytes)| *bytes));
    (size > 0).then_some(size)
}

impl Output<'_, '_> {
    /// Records of the drivers in these rows that no file has yet.
    fn new_drivers(
        &mut self,
        rows: &[Calls],
        seq: u64,
        counters: &mut dyn Counters,
    ) -> Vec<IntervalRecord> {
        let mut records = Vec::new();
        for name in rows.iter().filter_map(|row| row.driver.as_ref()) {
            if self.drivers.contains_key(name) {
                continue;
            }
            let Some(facts) = counters.driver(name) else {
                continue;
            };
            let driver = Driver {
                schema: INTERVALS_V2.to_owned(),
                session: self.setup.session.clone(),
                seq,
                driver: name.clone(),
                algorithm: facts.name,
                module: facts.module.filter(|module| module != "kernel"),
                priority: facts.priority.map(i64::from),
                selftest: facts.selftest,
                fips: facts.fips,
                internal: facts.internal,
            };
            self.drivers.insert(name.clone(), driver.clone());
            records.push(IntervalRecord::Driver(driver));
        }
        records
    }
}

#[cfg(test)]
mod tests;
