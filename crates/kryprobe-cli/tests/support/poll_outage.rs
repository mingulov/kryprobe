// SPDX-License-Identifier: GPL-3.0-or-later
//! Consecutive-failure outage tracker for the live attach gates.
//!
//! The text/in-process exit-3 skips conjoin session evidence with a
//! window-coverage floor (codex tier-2 T3 finding 1): a blind gate
//! over attached needs plus an unrelated refusal yields exactly the
//! dry + weak-attach shape. The floor must be COVERAGE (timing),
//! not magnitude or recency: any fixed success count and any
//! freshness bound are satisfiable by polls entirely OUTSIDE the
//! capture window (pre-attach successes for the count, a post-detach
//! empty poll for freshness — tier-2 T4 finding 1; the child stays
//! alive after detach through fence-close and render). Links
//! persist from attach to session end, so what matters is that no
//! long blind stretch hides the attached interval — any mid-window
//! success would have seen persistent links. Zero data reads as
//! uncovered (fail closed, tier-1 round-38): a virgin tracker or
//! an all-fail window authorizes nothing.

use std::time::{Duration, Instant};

/// A bpftool blind stretch this long latches the window as uncovered.
const OUTAGE_SECS: u64 = 5;

/// Tracks whether bpftool polling ever went blind for a contiguous
/// stretch of the gate window. Every poll records exactly one call;
/// `now` is caller-supplied so tests drive fake timelines. Fail
/// closed: `blind()` stays true until at least one success proves
/// the window was visible (tier-1 round-38).
#[derive(Debug, Default)]
pub(super) struct PollOutage {
    blind_since: Option<Instant>,
    saw_outage: bool,
    saw_success: bool,
}

impl PollOutage {
    /// Fresh tracker: nothing recorded, reads blind (fail closed).
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Record a successful poll: proves visibility (fail-closed
    /// release) and clears the current blind stretch. A latched
    /// outage stays latched — recovery does not rewrite the gap
    /// (the T4-1 shape recovers on the post-detach sliver).
    pub(super) fn note_success(&mut self) {
        self.saw_success = true;
        self.blind_since = None;
    }

    /// Record a failed poll at `now`: opens (or extends) the current
    /// blind stretch and latches once it reaches `OUTAGE_SECS`.
    /// Boundary calls suffice in tests: only recorded successes
    /// break a stretch, so unrecorded interior polls are failures.
    pub(super) fn note_failure(&mut self, now: Instant) {
        let since = *self.blind_since.get_or_insert(now);
        if now.duration_since(since) >= Duration::from_secs(OUTAGE_SECS) {
            self.saw_outage = true;
        }
    }

    /// True when the window lacks coverage at `now`: no success
    /// ever recorded (virgin tracker or all-fail window — fail
    /// closed: a child exiting before the first poll reaches the
    /// authorizer with zero records), a latched mid-window outage,
    /// or the CURRENT (tail) blind stretch reaching `OUTAGE_SECS`.
    /// The gate evaluates this at exit-3, so head, middle, and tail
    /// stretches share the one predicate (freshness-at-exit is the
    /// tail case of it — no separate recency check). Residual
    /// (documented, narrowed): a blind tail under 5s AFTER a
    /// success, with attach slower than window-minus-5s, could
    /// still hide links — a sick verifier plus a total post-attach
    /// bpftool outage plus an unrelated refusal plus dry ambient.
    pub(super) fn blind(&self, now: Instant) -> bool {
        if !self.saw_success {
            return true;
        }
        if self.saw_outage {
            return true;
        }
        self.blind_since
            .is_some_and(|since| now.duration_since(since) >= Duration::from_secs(OUTAGE_SECS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn healthy_polls_never_blind() {
        let t0 = Instant::now();
        let mut outage = PollOutage::new();
        for secs in [0, 1, 2, 3, 4] {
            outage.note_success();
            outage.note_failure(at(t0, secs));
        }
        outage.note_success();
        assert!(!outage.blind(at(t0, 20)));
    }

    #[test]
    fn contiguous_outage_latches() {
        // Seeded with one success so this pins the ≥5s latch, not
        // the fail-closed rule (virgin/all-fail reads blind via
        // saw_success — pinned below).
        let t0 = Instant::now();
        let mut outage = PollOutage::new();
        outage.note_success();
        outage.note_failure(t0);
        assert!(!outage.blind(at(t0, 4)));
        outage.note_failure(at(t0, 5));
        assert!(outage.blind(at(t0, 5)));
    }

    #[test]
    fn virgin_tracker_is_blind() {
        // Tier-1 round-38: a child exiting before the first poll
        // reaches the authorizer with zero records — no-data must
        // read as uncovered (the authorizer messages promise "or
        // never answered").
        let outage = PollOutage::new();
        assert!(outage.blind(Instant::now()));
    }

    #[test]
    fn all_fail_span_under_threshold_is_blind() {
        // Tier-1 round-38: a sub-5s total-bpftool-outage window
        // never latches the ≥5s stretch, but zero successes means
        // zero visibility — still blind.
        let t0 = Instant::now();
        let mut outage = PollOutage::new();
        outage.note_failure(t0);
        outage.note_failure(at(t0, 4));
        assert!(outage.blind(at(t0, 4)));
    }

    #[test]
    fn latch_sticks_after_recovery() {
        // The T4-1 shape: pre-attach successes, a 16s blind middle,
        // one post-detach sliver success — still blind at exit.
        let t0 = Instant::now();
        let mut outage = PollOutage::new();
        outage.note_success();
        outage.note_success();
        outage.note_success();
        outage.note_failure(at(t0, 2));
        outage.note_failure(at(t0, 18));
        outage.note_success();
        assert!(outage.blind(at(t0, 20)));
    }

    #[test]
    fn short_gap_recovers() {
        let t0 = Instant::now();
        let mut outage = PollOutage::new();
        outage.note_failure(t0);
        outage.note_failure(at(t0, 4));
        outage.note_success();
        assert!(!outage.blind(at(t0, 10)));
    }

    #[test]
    fn tail_stretch_counts_at_exit_without_latch() {
        // No in-window poll lands 5s after the stretch opens, but
        // evaluating at exit still catches the tail.
        let t0 = Instant::now();
        let mut outage = PollOutage::new();
        outage.note_success();
        outage.note_failure(at(t0, 10));
        outage.note_failure(at(t0, 14));
        assert!(outage.blind(at(t0, 16)));
    }

    #[test]
    fn tail_under_threshold_clear() {
        let t0 = Instant::now();
        let mut outage = PollOutage::new();
        outage.note_success();
        outage.note_failure(at(t0, 10));
        outage.note_failure(at(t0, 13));
        assert!(!outage.blind(at(t0, 14)));
    }
}
