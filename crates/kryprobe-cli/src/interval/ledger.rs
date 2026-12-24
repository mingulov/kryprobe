// SPDX-License-Identifier: GPL-3.0-or-later
//! The arithmetic of interval captures (ADR-0017): what changed between two
//! readings of counters that only grow.

use kryprobe_abi::kcrypto_ctx::KCtxKey;
use kryprobe_privilege::kcrypto_backend::{
    CumulativeReading, FinalReading, LossTotals, RetireCandidate,
};
use kryprobe_report::intervals::{Loss, LossReason};
use std::collections::{BTreeMap, HashMap};

/// The state after the last reading.
#[derive(Debug)]
pub(super) struct Ledger {
    rows: HashMap<KCtxKey, Row>,
    losses: LossTotals,
    skipped_at: BTreeMap<String, u64>,
    /// Calls in rows that were removed from the kernel table.
    retired_calls: u64,
}

#[derive(Debug, Default)]
struct Row {
    calls: u64,
    bytes: u64,
    /// The process was gone at the last reading.
    process_gone: bool,
}

/// What happened between two readings.
#[derive(Debug, Default)]
pub(super) struct Change {
    /// Rows that moved.
    pub(super) rows: Vec<Moved>,
    /// Sum of their calls.
    pub(super) calls: u64,
    /// What is missing.
    pub(super) loss: Vec<Loss>,
    /// Skipped probe runs of each kernel function.
    pub(super) missed: BTreeMap<String, u64>,
    /// Rows that can be removed from the kernel table.
    pub(super) retire: Vec<RetireCandidate>,
}

/// One row that moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Moved {
    pub(super) key: KCtxKey,
    pub(super) calls: u64,
    pub(super) bytes: u64,
    pub(super) last_ns: u64,
}

impl Ledger {
    /// Counting begins at `reading`; what it holds is not measured.
    pub(super) fn begin(reading: &CumulativeReading) -> Self {
        Self {
            rows: reading
                .callers
                .iter()
                .map(|row| {
                    let state = Row {
                        calls: row.val.calls,
                        bytes: row.val.bytes,
                        process_gone: false,
                    };
                    (row.key, state)
                })
                .collect(),
            losses: reading.losses,
            skipped_at: reading.skipped_at.clone(),
            retired_calls: 0,
        }
    }

    /// Moves on to `reading` and returns the difference. `process_gone` is
    /// `None` when rows must not be removed.
    ///
    /// # Errors
    ///
    /// A counter went backwards.
    pub(super) fn advance(
        &mut self,
        reading: &CumulativeReading,
        process_gone: Option<&dyn Fn(u32) -> bool>,
    ) -> Result<Change, String> {
        let mut change = Change::default();
        let mut gone_by_tgid: HashMap<u32, bool> = HashMap::new();
        for row in &reading.callers {
            let state = self.rows.entry(row.key).or_default();
            let (Some(calls), Some(bytes)) = (
                row.val.calls.checked_sub(state.calls),
                row.val.bytes.checked_sub(state.bytes),
            ) else {
                return Err(format!("a counter went backwards: {:?}", row.key));
            };
            state.calls = row.val.calls;
            state.bytes = row.val.bytes;
            let moved = calls > 0 || bytes > 0;
            if moved {
                change.calls = change
                    .calls
                    .checked_add(calls)
                    .ok_or("the number of calls does not fit in 64 bits")?;
                change.rows.push(Moved {
                    key: row.key,
                    calls,
                    bytes,
                    last_ns: row.val.last_ns,
                });
            }
            // Zero means that the kernel side could not read the value.
            let gone = row.key.tgid != 0
                && row.key.start_ns != 0
                && process_gone.is_some_and(|gone| {
                    *gone_by_tgid
                        .entry(row.key.tgid)
                        .or_insert_with(|| gone(row.key.tgid))
                });
            if gone && state.process_gone && !moved {
                change.retire.push(RetireCandidate {
                    key: row.key,
                    calls: state.calls,
                });
            }
            state.process_gone = gone;
        }
        change.loss = self.losses_until(reading)?;
        for (function, runs) in &reading.skipped_at {
            let before = self.skipped_at.insert(function.clone(), *runs);
            let more = runs.saturating_sub(before.unwrap_or(0));
            if more > 0 {
                change.missed.insert(function.clone(), more);
            }
        }
        Ok(change)
    }

    /// Forgets rows that were removed from the kernel table.
    pub(super) fn retired(&mut self, keys: &[KCtxKey]) {
        for key in keys {
            if let Some(row) = self.rows.remove(key) {
                self.retired_calls = self.retired_calls.saturating_add(row.calls);
            }
        }
    }

    /// Calls in the kernel's total that no row and no counted loss explains.
    /// `None` when calls were still running.
    pub(super) fn unexplained_calls(&self, last: &FinalReading) -> Option<i64> {
        let explained = self
            .rows
            .values()
            .map(|row| i128::from(row.calls))
            .sum::<i128>()
            + i128::from(self.retired_calls)
            + i128::from(last.reading.losses.caller_table_full)
            + i128::from(last.reading.losses.library_table_full)
            + i128::from(last.reading.losses.unnamed_queued);
        last.quiescent
            .then(|| {
                let counted =
                    i128::from(last.reading.total_calls) + i128::from(last.reading.library_calls);
                i64::try_from(counted - explained).ok()
            })
            .flatten()
    }

    fn losses_until(&mut self, reading: &CumulativeReading) -> Result<Vec<Loss>, String> {
        let (old, new) = (self.losses, reading.losses);
        let mut loss = Vec::new();
        let mut lost = |reason, count: Option<u64>| {
            if count != Some(0) {
                loss.push(Loss { reason, count });
            }
        };
        let grown = |old: u64, new: u64| {
            new.checked_sub(old)
                .ok_or("a loss counter went backwards")
                .map(Some)
        };
        lost(
            LossReason::CallerTableFull,
            grown(old.caller_table_full, new.caller_table_full)?,
        );
        lost(
            LossReason::LibraryCallerTableFull,
            grown(old.library_table_full, new.library_table_full)?,
        );
        if reading.identity_table_full || reading.identity_overflows > 0 {
            lost(LossReason::AlgorithmTableFull, None);
        }
        lost(
            LossReason::UnnamedQueued,
            grown(old.unnamed_queued, new.unnamed_queued)?,
        );
        lost(
            LossReason::UnreadableCalls,
            grown(old.unreadable_calls, new.unreadable_calls)?,
        );
        lost(
            LossReason::SkippedProbes,
            match (old.skipped_runs, new.skipped_runs) {
                (Some(old), Some(new)) => grown(old, new)?,
                // Never readable before: the total since attach is the best
                // upper bound for this interval.
                (None, Some(new)) => Some(new),
                (_, None) => None,
            },
        );
        lost(
            LossReason::SkippedLibraryProbes,
            match (old.skipped_library_runs, new.skipped_library_runs) {
                (Some(old), Some(new)) => grown(old, new)?,
                (None, Some(new)) => Some(new),
                // Both numbers come from one reading: said above.
                (_, None) => Some(0),
            },
        );
        lost(
            LossReason::HooksNotAttached,
            grown(old.late_hooks, new.late_hooks)?,
        );
        self.losses = LossTotals {
            // Keep the last known value, so that the next readable one
            // covers the time in between.
            skipped_runs: new.skipped_runs.or(old.skipped_runs),
            skipped_library_runs: new.skipped_library_runs.or(old.skipped_library_runs),
            ..new
        };
        Ok(loss)
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{caller, reading};
    use super::*;

    const ALL_GONE: &dyn Fn(u32) -> bool = &|_| true;
    const NONE_GONE: &dyn Fn(u32) -> bool = &|_| false;

    fn moved(change: &Change) -> Vec<(u32, u64, u64)> {
        change
            .rows
            .iter()
            .map(|row| (row.key.tgid, row.calls, row.bytes))
            .collect()
    }

    #[test]
    fn differences_add_up_to_the_last_counter_value() {
        let mut ledger = Ledger::begin(&reading(&[caller(1, 10)]));
        let steps = [
            vec![caller(1, 10)],
            vec![caller(1, 14), caller(2, 3)],
            vec![caller(1, 14), caller(2, 3)],
            vec![caller(1, 15), caller(2, 9), caller(3, 1)],
        ];
        let mut sums = HashMap::new();
        let mut per_step = Vec::new();
        for step in &steps {
            let change = ledger.advance(&reading(step), None).expect("grows");
            assert_eq!(
                change.calls,
                change.rows.iter().map(|row| row.calls).sum::<u64>()
            );
            per_step.push(change.calls);
            for row in change.rows {
                *sums.entry(row.key.tgid).or_insert(0) += row.calls;
            }
        }
        assert_eq!(per_step, [0, 7, 0, 8]);
        assert_eq!(sums, HashMap::from([(1, 5), (2, 9), (3, 1)]));
    }

    #[test]
    fn bytes_that_arrive_after_their_call_are_kept() {
        let mut ledger = Ledger::begin(&reading(&[]));
        let mut late = caller(1, 1);
        late.val.bytes = 0;
        let first = ledger.advance(&reading(&[late]), None).expect("grows");
        assert_eq!(moved(&first), [(1, 1, 0)]);
        let second = ledger
            .advance(&reading(&[caller(1, 1)]), None)
            .expect("grows");
        assert_eq!(moved(&second), [(1, 0, 16)]);
    }

    #[test]
    fn a_counter_that_goes_backwards_is_an_error() {
        let mut ledger = Ledger::begin(&reading(&[caller(1, 10)]));
        assert!(ledger.advance(&reading(&[caller(1, 9)]), None).is_err());
        let mut before = reading(&[]);
        before.losses.unnamed_queued = 2;
        let mut ledger = Ledger::begin(&before);
        assert!(ledger.advance(&reading(&[]), None).is_err());
    }

    #[test]
    fn a_row_is_removable_after_two_readings_without_its_process() {
        let mut ledger = Ledger::begin(&reading(&[]));
        let mut step = |calls, gone| {
            let change = ledger
                .advance(&reading(&[caller(1, calls)]), gone)
                .expect("grows");
            change
                .retire
                .iter()
                .map(|row| row.calls)
                .collect::<Vec<_>>()
        };
        assert!(step(1, Some(NONE_GONE)).is_empty(), "alive");
        assert!(
            step(1, Some(ALL_GONE)).is_empty(),
            "gone for the first time"
        );
        assert!(step(2, Some(ALL_GONE)).is_empty(), "moved since then");
        assert!(step(2, None).is_empty(), "removal is off");
        assert!(step(2, Some(ALL_GONE)).is_empty(), "gone was not confirmed");
        assert!(
            step(2, Some(NONE_GONE)).is_empty(),
            "the ID is in use again"
        );
        assert!(step(2, Some(ALL_GONE)).is_empty());
        assert_eq!(step(2, Some(ALL_GONE)), [2]);
    }

    #[test]
    fn rows_without_a_known_process_are_never_removable() {
        let mut idle_task = caller(0, 1);
        idle_task.key.start_ns = 5;
        let mut unreadable = caller(9, 1);
        unreadable.key.start_ns = 0;
        let rows = reading(&[idle_task, unreadable]);
        let mut ledger = Ledger::begin(&rows);
        for _ in 0..4 {
            let change = ledger.advance(&rows, Some(ALL_GONE)).expect("same");
            assert!(change.retire.is_empty());
        }
    }

    #[test]
    fn a_removed_row_starts_again_from_zero_and_stays_accounted_for() {
        let mut ledger = Ledger::begin(&reading(&[]));
        ledger.advance(&reading(&[caller(1, 5)]), None).expect("5");
        ledger.retired(&[caller(1, 5).key]);
        ledger.advance(&reading(&[]), None).expect("nothing");
        let mut last = reading(&[caller(1, 2)]);
        let change = ledger.advance(&last, None).expect("a new row");
        assert_eq!(moved(&change), [(1, 2, 32)]);
        last.total_calls = 7;
        let mut last = FinalReading {
            reading: last,
            quiescent: true,
        };
        assert_eq!(ledger.unexplained_calls(&last), Some(0));
        last.reading.total_calls = 9;
        assert_eq!(ledger.unexplained_calls(&last), Some(2));
        last.reading.losses.library_table_full = 1;
        last.reading.losses.unnamed_queued = 1;
        assert_eq!(ledger.unexplained_calls(&last), Some(0));
        last.reading.total_calls = 8;
        assert_eq!(ledger.unexplained_calls(&last), Some(-1));
        last.quiescent = false;
        assert_eq!(ledger.unexplained_calls(&last), None);
    }

    #[test]
    fn each_loss_is_reported_in_the_interval_in_which_it_grew() {
        type Set = fn(&mut CumulativeReading);
        let cases: [(LossReason, Set); 6] = [
            (LossReason::CallerTableFull, |r| {
                r.losses.caller_table_full += 3
            }),
            (LossReason::LibraryCallerTableFull, |r| {
                r.losses.library_table_full += 3;
            }),
            (LossReason::UnnamedQueued, |r| r.losses.unnamed_queued += 3),
            (LossReason::UnreadableCalls, |r| {
                r.losses.unreadable_calls += 3
            }),
            (LossReason::SkippedProbes, |r| {
                r.losses.skipped_runs = r.losses.skipped_runs.map(|n| n + 3);
            }),
            (LossReason::SkippedLibraryProbes, |r| {
                r.losses.skipped_library_runs = r.losses.skipped_library_runs.map(|n| n + 3);
            }),
        ];
        for (reason, grow) in cases {
            let mut now = reading(&[]);
            grow(&mut now);
            let mut ledger = Ledger::begin(&now);
            assert!(ledger.advance(&now, None).expect("same").loss.is_empty());
            grow(&mut now);
            let loss = ledger.advance(&now, None).expect("grows").loss;
            assert_eq!(
                loss,
                [Loss {
                    reason,
                    count: Some(3)
                }]
            );
            assert!(ledger.advance(&now, None).expect("same").loss.is_empty());
        }
    }

    #[test]
    fn a_full_algorithm_table_cannot_be_counted() {
        let uncounted = [Loss {
            reason: LossReason::AlgorithmTableFull,
            count: None,
        }];
        let mut ledger = Ledger::begin(&reading(&[]));
        let mut full = reading(&[]);
        full.identity_table_full = true;
        assert_eq!(ledger.advance(&full, None).expect("same").loss, uncounted);
        let mut refused = reading(&[]);
        refused.identity_overflows = 1;
        assert_eq!(
            ledger.advance(&refused, None).expect("same").loss,
            uncounted
        );
    }

    #[test]
    fn skipped_runs_are_told_for_each_function() {
        let with = |runs: &[(&str, u64)]| {
            let mut reading = reading(&[]);
            let runs = runs.iter().map(|(name, runs)| ((*name).to_owned(), *runs));
            reading.skipped_at = runs.collect();
            // The sum is `None` when the kernel does not tell at this moment.
            let sum = reading.skipped_at.values().sum();
            reading.losses.skipped_runs = (!reading.skipped_at.is_empty()).then_some(sum);
            reading
        };
        let mut ledger = Ledger::begin(&with(&[("a", 5)]));
        let mut step = |runs: &[(&str, u64)]| {
            let change = ledger.advance(&with(runs), None).expect("grows");
            change.missed.into_iter().collect::<Vec<_>>()
        };
        assert_eq!(step(&[("a", 5)]), []);
        let expected = [("a".to_owned(), 2), ("b".to_owned(), 1)];
        assert_eq!(step(&[("a", 7), ("b", 1)]), expected);
        assert_eq!(step(&[]), [], "not readable at this moment");
        assert_eq!(step(&[("a", 8), ("b", 1)]), [("a".to_owned(), 1)]);
    }

    #[test]
    fn unreadable_skip_counters_are_never_zero_loss() {
        let with = |skipped_runs| {
            let mut reading = reading(&[]);
            // Both come from one reading. The first says it for both.
            reading.losses.skipped_runs = skipped_runs;
            reading.losses.skipped_library_runs = skipped_runs.map(|_| 0);
            reading
        };
        let skipped = |count| {
            vec![Loss {
                reason: LossReason::SkippedProbes,
                count,
            }]
        };
        let mut ledger = Ledger::begin(&with(Some(5)));
        let mut step = |runs| ledger.advance(&with(runs), None).expect("grows").loss;
        assert_eq!(step(None), skipped(None));
        assert_eq!(step(Some(7)), skipped(Some(2)), "covers both intervals");
        assert_eq!(step(Some(7)), []);
    }
}
