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
    Caller, CumulativeReading, FinalReading, RetireCandidate,
};
use kryprobe_report::intervals::{
    Calls, End, INTERVALS_V1, Interval, IntervalRecord, Loss, LossReason, Rotated, Start,
    render_interval,
};
use ledger::{Change, Ledger};
use sink::{Destination, Sink};
use std::collections::HashMap;

const NANOS: u64 = 1_000_000_000;

/// The kernel side of a capture.
trait Counters {
    fn read(&mut self) -> Result<CumulativeReading, LiveError>;
    /// Names and origins of these callers, in the same order.
    fn callers(&mut self, keys: &[KCtxKey]) -> Result<Vec<Caller>, LiveError>;
    /// Removes rows and returns the removed ones.
    fn retire(&mut self, rows: &[RetireCandidate]) -> Result<Vec<KCtxKey>, LiveError>;
    /// Detaches all hooks and reads the counters for the last time.
    fn finish(&mut self) -> Result<FinalReading, LiveError>;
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
    /// Loss that every interval has because hooks are not attached.
    hook_loss: Option<Loss>,
    caller_rows_max: u64,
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
}

/// The records of one capture on their way out.
struct Output<'a, 'out> {
    sink: Sink<'out>,
    human: bool,
    setup: &'a Setup<'a>,
    part: u64,
    monotonic_ns: u64,
    calls_before_start: u64,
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
        })
    }

    /// Writes records in one piece. Follows a rotated log first.
    fn write(
        &mut self,
        records: &[IntervalRecord],
        next_seq: u64,
        time: &str,
    ) -> Result<(), String> {
        let mut block = String::new();
        match self.sink.destination()? {
            Destination::Same => {}
            Destination::Emptied => {
                self.part += 1;
                push_line(&mut block, &self.start(next_seq, time))?;
            }
            Destination::Moved => {
                self.part += 1;
                let mut last = String::new();
                push_line(
                    &mut last,
                    &IntervalRecord::Rotated(Rotated {
                        schema: INTERVALS_V1.to_owned(),
                        session: self.setup.session.clone(),
                        next_part: self.part,
                        next_seq,
                        time: time.to_owned(),
                    }),
                )?;
                self.sink.move_on(&last)?;
                push_line(&mut block, &self.start(next_seq, time))?;
            }
        }
        for record in records {
            push_line(&mut block, record)?;
        }
        self.sink.write(&block)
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
    capture(setup, counters, clock, sink, human, &mut finished_intervals).map_err(|error| Failure {
        error,
        finished_intervals,
    })
}

fn capture(
    setup: &Setup,
    counters: &mut dyn Counters,
    clock: &mut dyn Clock,
    sink: Sink,
    human: bool,
    finished_intervals: &mut u64,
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
    };
    if !human {
        output
            .write(&[output.start(1, &time)], 1, &time)
            .map_err(LiveError::Internal)?;
    }
    let interval_ns = setup.interval_seconds.saturating_mul(NANOS);
    let end_ns = setup
        .duration_seconds
        .map(|seconds| begin_ns.saturating_add(seconds.saturating_mul(NANOS)));
    let mut start_ns = begin_ns;
    let mut calls = 0u64;
    let mut incomplete = 0;
    loop {
        // Boundaries stay on a fixed grid, however long a reading takes.
        let passed = start_ns.saturating_sub(begin_ns) / interval_ns;
        let boundary = begin_ns.saturating_add((passed + 1).saturating_mul(interval_ns));
        let deadline = end_ns.map_or(boundary, |end| end.min(boundary));
        let stopped = clock.wait_until(deadline)?;
        let reason = stopped.or((end_ns == Some(deadline)).then_some("duration"));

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
        let mut change = ledger
            .advance(reading, process_gone)
            .map_err(LiveError::Internal)?;
        change.loss.extend(setup.hook_loss.clone());
        if last.as_ref().is_some_and(|last| !last.quiescent) {
            change.loss.push(Loss {
                reason: LossReason::ProbesStillRunning,
                count: None,
            });
        }
        let rows = rows(setup, counters, seq, reading, &mut change)?;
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
            calls: change.calls,
            complete: change.loss.is_empty(),
            loss: change.loss,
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
            }
            return Ok(outcome);
        }
        // Only after their last calls are safely written.
        if !change.retire.is_empty() {
            let removed = counters.retire(&change.retire)?;
            ledger.retired(&removed);
        }
    }
}

/// The `calls` records of one interval.
fn rows(
    setup: &Setup,
    counters: &mut dyn Counters,
    seq: u64,
    reading: &CumulativeReading,
    change: &mut Change,
) -> Result<Vec<Calls>, LiveError> {
    change.rows.sort_by_key(|row| {
        (
            row.key.tgid,
            row.key.start_ns,
            row.key.kh,
            row.key.cgroup,
            row.key.uid,
        )
    });
    let keys: Vec<_> = change.rows.iter().map(|row| row.key).collect();
    let callers = counters.callers(&keys)?;
    if callers.len() != keys.len() {
        return Err(LiveError::Internal("callers do not match".to_owned()));
    }
    // A process that changed its user or cgroup has several rows, and only
    // the one with its last call has the name.
    // The same is true for the origin and its first call.
    let mut same_process: HashMap<_, Caller> = HashMap::new();
    for (key, caller) in keys
        .iter()
        .zip(&callers)
        .filter(|(key, _)| key.start_ns != 0)
    {
        let known = same_process
            .entry((key.kh, key.tgid, key.start_ns))
            .or_default();
        known.command = known.command.take().or_else(|| caller.command.clone());
        known.origin = known.origin.or(caller.origin);
    }
    change
        .rows
        .iter()
        .zip(callers)
        .map(|(row, caller)| {
            let key = row.key;
            let process = same_process.get(&(key.kh, key.tgid, key.start_ns));
            let identity = reading.identities.get(&key.kh).ok_or_else(|| {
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
