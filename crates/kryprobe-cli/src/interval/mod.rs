// SPDX-License-Identifier: GPL-3.0-or-later
//! `report --system --interval N`: a capture that reports as it goes
//! (ADR-0017).

mod ledger;
mod session;
mod sink;
#[cfg(test)]
mod testing;

pub(crate) use session::{Request, run};

use crate::live::LiveError;
use kryprobe_abi::kcrypto_ctx::KCtxKey;
use kryprobe_privilege::kcrypto_backend::{
    CallIdentity, Caller, CumulativeReading, FinalReading, RetireCandidate,
};
use kryprobe_report::intervals::{
    Calls, End, INTERVALS_V1, Interval, IntervalRecord, Loss, LossReason, Rotated, Start,
    render_interval,
};
use ledger::{Change, Ledger};
use sink::{Destination, Sink};
use std::collections::HashMap;
use std::collections::hash_map::Entry;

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
    fn callers(&mut self, keys: &[KCtxKey]) -> Result<Vec<Caller>, LiveError>;
    /// Removes rows and returns the removed ones.
    fn retire(&mut self, rows: &[RetireCandidate]) -> Result<Vec<KCtxKey>, LiveError>;
    /// Detaches all hooks and reads the counters for the last time.
    fn finish(&mut self) -> Result<FinalReading, LiveError>;
    /// Whether the kernel runs no probes now, although they are attached.
    fn switched_off(&mut self) -> bool;
}

/// Time and stop requests.
trait Clock {
    /// Waits for a monotonic time. Returns why the capture must stop now.
    fn wait_until(&mut self, deadline_ns: u64) -> Result<Option<&'static str>, LiveError>;
    /// Monotonic time.
    fn now(&self) -> Result<u64, LiveError>;
    /// Wall clock time (UTC).
    fn utc(&self) -> String;
}

/// What is fixed for the whole capture.
struct Setup<'a> {
    session: String,
    kernel: String,
    boot_id: String,
    interval_seconds: u64,
    duration_seconds: Option<u64>,
    hooks_expected: u64,
    hooks_attached: u64,
    hooks_unavailable: Vec<String>,
    /// Kind of probe on the hooks.
    probes: Option<String>,
    origins_known: bool,
    /// Loss that every interval has because hooks are not attached.
    hook_loss: Option<Loss>,
    caller_rows_max: u64,
    /// The longest time between two readings.
    read_every_ns: u64,
    /// An interval with so many callers ends early.
    rows_max: usize,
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
    human: bool,
    setup: &'a Setup<'a>,
    part: u64,
    monotonic_ns: u64,
    calls_before_start: u64,
    waiting: &'a mut Waiting,
    /// The user knows that the capture goes on in a file with another name.
    noted_old_file: bool,
}

impl Output<'_, '_> {
    fn start(&self, next_seq: u64, time: &str) -> IntervalRecord {
        let setup = self.setup;
        IntervalRecord::Start(Start {
            schema: INTERVALS_V1.to_owned(),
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
        })
    }

    /// Begins the stream. A file that cannot be written now is an error.
    fn begin(&mut self, time: &str) -> Result<(), String> {
        let start = self.start(1, time);
        push_line(&mut self.waiting.start, &start)?;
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
                self.waiting.detached_start.clear();
                self.part += 1;
                let start = self.start(self.waiting.first_seq, time);
                self.part -= 1;
                push_line(&mut self.waiting.detached_start, &start)?;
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
                    schema: INTERVALS_V1.to_owned(),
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
            self.waiting.start.clear();
            let start = self.start(self.waiting.first_seq, time);
            push_line(&mut self.waiting.start, &start)?;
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
    human: bool,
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
    calls: u64,
    loss: Vec<Loss>,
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
        let keys: Vec<_> = change.rows.iter().map(|row| row.key).collect();
        let callers = counters.callers(&keys)?;
        if callers.len() != keys.len() {
            return Err(LiveError::Internal("callers do not match".to_owned()));
        }
        for (moved, caller) in change.rows.iter().zip(callers) {
            if let Entry::Vacant(place) = self.identities.entry(moved.key.kh) {
                let identity = reading.identities.get(&moved.key.kh).ok_or_else(|| {
                    LiveError::Internal(format!("row {:#x} has no algorithm", moved.key.kh))
                })?;
                place.insert(identity.clone());
            }
            let row = self.rows.entry(moved.key).or_default();
            row.calls = row.calls.saturating_add(moved.calls);
            row.bytes = row.bytes.saturating_add(moved.bytes);
            row.last_ns = row.last_ns.max(moved.last_ns);
            // The name is that of the last call, the origin that of the first.
            row.caller.command = caller.command.or(row.caller.command.take());
            row.caller.origin = row.caller.origin.or(caller.origin);
        }
        self.calls = self.calls.saturating_add(change.calls);
        for loss in &change.loss {
            self.lose(loss);
        }
        Ok(())
    }

    /// Adds a loss to an earlier one with the same reason.
    fn lose(&mut self, loss: &Loss) {
        match self.loss.iter_mut().find(|sum| sum.reason == loss.reason) {
            Some(sum) => {
                sum.count = sum
                    .count
                    .zip(loss.count)
                    .map(|(sum, more)| match loss.reason {
                        // The same hooks again.
                        LossReason::HooksNotAttached => sum.max(more),
                        _ => sum.saturating_add(more),
                    });
            }
            None => self.loss.push(loss.clone()),
        }
    }
}

fn capture(
    setup: &Setup,
    counters: &mut dyn Counters,
    clock: &mut dyn Clock,
    sink: Sink,
    human: bool,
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
        setup,
        part: 1,
        monotonic_ns: begin_ns,
        calls_before_start: first.total_calls,
        waiting,
        noted_old_file: false,
    };
    if !human {
        output.begin(&time).map_err(LiveError::Internal)?;
    }
    let interval_ns = setup.interval_seconds.saturating_mul(NANOS);
    let end_ns = setup
        .duration_seconds
        .map(|seconds| begin_ns.saturating_add(seconds.saturating_mul(NANOS)));
    let mut start_ns = begin_ns;
    let mut last_reading_ns = begin_ns;
    let mut collected = Collected::default();
    let mut calls = 0u64;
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
        let (interval_calls, loss) = (whole.calls, std::mem::take(&mut whole.loss));
        let rows = rows(setup, seq, whole)?;
        let interval = Interval {
            schema: INTERVALS_V1.to_owned(),
            session: setup.session.clone(),
            seq,
            start_time: time,
            end_time: end_time.clone(),
            start_ns,
            end_ns: reading.read_start_ns,
            read_ns: reading.read_end_ns.saturating_sub(reading.read_start_ns),
            rows: rows.len() as u64,
            calls: interval_calls,
            complete: loss.is_empty(),
            loss,
        };
        calls = calls.saturating_add(interval.calls);
        incomplete += u64::from(!interval.complete);
        time = end_time;
        start_ns = interval.end_ns;
        if output.human {
            output
                .sink
                .write(&render_interval(&interval, &rows))
                .map_err(LiveError::Internal)?;
        } else {
            let mut records: Vec<_> = rows.into_iter().map(IntervalRecord::Calls).collect();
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
            if !output.human {
                let end = IntervalRecord::End(End {
                    schema: INTERVALS_V1.to_owned(),
                    session: setup.session.clone(),
                    reason: reason.to_owned(),
                    time: time.clone(),
                    intervals: seq,
                    incomplete_intervals: incomplete,
                    calls,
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
            return Ok(outcome);
        }
        retire(counters, &mut ledger, &change)?;
    }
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

/// The `calls` records of one interval.
fn rows(setup: &Setup, seq: u64, collected: Collected) -> Result<Vec<Calls>, LiveError> {
    let identities = collected.identities;
    let mut rows: Vec<(KCtxKey, Row)> = collected.rows.into_iter().collect();
    rows.sort_by_key(|(key, _)| (key.tgid, key.start_ns, key.kh, key.cgroup, key.uid));
    // A process that changed its user or cgroup has several rows, and only
    // the one with its last call has the name.
    // The same is true for the origin and its first call.
    let mut same_process: HashMap<_, Caller> = HashMap::new();
    for (key, Row { caller, .. }) in rows.iter().filter(|(key, _)| key.start_ns != 0) {
        let known = same_process
            .entry((key.kh, key.tgid, key.start_ns))
            .or_default();
        known.command = known.command.take().or_else(|| caller.command.clone());
        known.origin = known.origin.or(caller.origin);
    }
    rows.into_iter()
        .map(|(key, row)| {
            let caller = row.caller;
            let process = same_process.get(&(key.kh, key.tgid, key.start_ns));
            let identity = identities.get(&key.kh).ok_or_else(|| {
                LiveError::Internal(format!("row {:#x} has no algorithm", key.kh))
            })?;
            Ok(Calls {
                schema: INTERVALS_V1.to_owned(),
                session: setup.session.clone(),
                seq,
                family: identity.family.to_owned(),
                algorithm: identity.algorithm.clone(),
                driver: identity.driver.clone(),
                operation: identity.operation.to_owned(),
                result: identity.result.to_owned(),
                context: identity.context.to_owned(),
                calls: row.calls,
                bytes: row.bytes,
                tgid: key.tgid,
                comm: caller
                    .command
                    .or_else(|| process.and_then(|process| process.command.clone())),
                uid: key.uid,
                cgroup_id: (key.cgroup != 0).then_some(key.cgroup),
                process_start_ns: (key.start_ns != 0).then_some(key.start_ns),
                last_ns: row.last_ns,
                origin: caller
                    .origin
                    .or_else(|| process.and_then(|process| process.origin))
                    .map(|origin| origin.as_str().to_owned()),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
