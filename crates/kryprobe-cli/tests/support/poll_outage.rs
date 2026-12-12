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
//! an all-fail window authorizes nothing. Every record is
//! timestamped: an inter-record gap reaching `OUTAGE_SECS` latches
//! too — a blocked bpftool call or scheduling pause spans wall
//! time with zero records, and a recovering success must not erase
//! the blackout it ends (codex tier-2 T5 finding 1). The tracker is
//! seeded from a timestamp captured immediately before launching
//! the child or worker, after pre-launch setup (codex tier-2 T7
//! findings 1-2), so the FIRST record measures its head gap
//! too — a first poll that blocks past detach latches instead of
//! releasing fail-closed into covered (codex tier-2 T6 finding 1).

use std::time::{Duration, Instant};

/// A bpftool blind stretch this long latches the window as uncovered.
const OUTAGE_SECS: u64 = 5;

/// Tracks whether bpftool polling ever went blind for a contiguous
/// stretch of the gate window. Every poll records exactly one call;
/// `now` is caller-supplied so tests drive fake timelines (which
/// must be non-decreasing, like the live clock). Fail closed:
/// `blind()` stays true until at least one success proves the
/// window was visible (tier-1 round-38).
#[derive(Debug, Default)]
pub(super) struct PollOutage {
    blind_since: Option<Instant>,
    saw_outage: bool,
    saw_success: bool,
    last_note: Option<Instant>,
}

impl PollOutage {
    /// Fresh tracker seeded at `now`: nothing recorded, reads blind
    /// (fail closed). The seed is the head-gap predecessor, so the
    /// FIRST record measures seed-to-record too — a first poll that
    /// blocks past detach latches the head gap instead of releasing
    /// fail-closed into covered (codex tier-2 T6 finding 1).
    /// Callers pass a timestamp captured immediately before
    /// launching the child or worker, after pre-launch setup
    /// (codex tier-2 T7 findings 1-2): pre-spawn setup is not
    /// window time, while post-spawn time must be measured.
    pub(super) fn new(now: Instant) -> Self {
        Self {
            last_note: Some(now),
            ..Self::default()
        }
    }

    /// Record a poll instant: an inter-record gap reaching
    /// `OUTAGE_SECS` is itself a blind stretch (a blocked bpftool
    /// call or scheduling pause spans wall time with zero records
    /// — codex tier-2 T5 finding 1) and latches. The seed is the
    /// first record's predecessor (no unmeasured head interval).
    fn note_instant(&mut self, now: Instant) {
        if self
            .last_note
            .is_some_and(|prev| now.duration_since(prev) >= Duration::from_secs(OUTAGE_SECS))
        {
            self.saw_outage = true;
        }
        self.last_note = Some(now);
    }

    /// Record a successful poll at `now`: proves visibility
    /// (fail-closed release) and clears the current blind stretch —
    /// but first latches the stretch it hid behind when that gap
    /// reached `OUTAGE_SECS` (a recovering success must not erase
    /// the blackout it ends). A latched outage stays latched —
    /// recovery does not rewrite the gap (the T4-1 shape recovers
    /// on the post-detach sliver).
    pub(super) fn note_success(&mut self, now: Instant) {
        self.note_instant(now);
        if self
            .blind_since
            .is_some_and(|since| now.duration_since(since) >= Duration::from_secs(OUTAGE_SECS))
        {
            self.saw_outage = true;
        }
        self.saw_success = true;
        self.blind_since = None;
    }

    /// Record a failed poll at `now`: opens (or extends) the current
    /// blind stretch and latches once it reaches `OUTAGE_SECS`.
    /// Boundary calls suffice in tests: only recorded successes
    /// break a stretch, so unrecorded interior polls are failures.
    pub(super) fn note_failure(&mut self, now: Instant) {
        self.note_instant(now);
        let since = *self.blind_since.get_or_insert(now);
        if now.duration_since(since) >= Duration::from_secs(OUTAGE_SECS) {
            self.saw_outage = true;
        }
    }

    /// True when the window lacks coverage at `now`: no success
    /// ever recorded (virgin tracker or all-fail window — fail
    /// closed: a child exiting before the first poll reaches the
    /// authorizer with zero records), a latched mid-window outage,
    /// the CURRENT (tail) blind stretch reaching `OUTAGE_SECS`, or
    /// a tail gap after the LAST record reaching `OUTAGE_SECS`
    /// (the gate evaluates this once at exit-3, so a descheduled
    /// stretch between the last poll and the exit check is still
    /// caught — the at-exit case of T5 finding 1; subsumed by the
    /// stretch check while a stretch is open, decisive after a
    /// success). The gate evaluates this once at exit-3, passing
    /// the instant completion was FIRST observed — frozen before
    /// draining output / joining the worker, so a scheduling pause
    /// during result handling cannot flip a covered window to blind
    /// (codex tier-2 T6 finding 2). Head, middle, and tail stretches
    /// share the one predicate (freshness-at-exit is the tail case
    /// of it — no separate recency check). Residual (documented,
    /// narrowed): a
    /// blind tail under 5s AFTER a success, with attach slower than
    /// window-minus-5s, could still hide links — a sick verifier
    /// plus a total post-attach bpftool outage plus an unrelated
    /// refusal plus dry ambient.
    pub(super) fn blind(&self, now: Instant) -> bool {
        if !self.saw_success {
            return true;
        }
        if self.saw_outage {
            return true;
        }
        if self
            .last_note
            .is_some_and(|prev| now.duration_since(prev) >= Duration::from_secs(OUTAGE_SECS))
        {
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
        // Prompt exit eval (1s after the last record): a healthy
        // cadence reads covered. (Evaluating 16s after the last
        // record would be a genuine 16s unobserved tail — see
        // exit_eval_catches_tail_gap_after_success.)
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        for secs in [0, 1, 2, 3, 4] {
            outage.note_success(at(t0, secs));
            outage.note_failure(at(t0, secs));
        }
        outage.note_success(at(t0, 4));
        assert!(!outage.blind(at(t0, 5)));
    }

    #[test]
    fn contiguous_outage_latches() {
        // Seeded with one success so this pins the ≥5s latch, not
        // the fail-closed rule (virgin/all-fail reads blind via
        // saw_success — pinned below).
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_success(t0);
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
        // never answered"). The seed changes nothing here: zero
        // records still fail closed. The +4 eval is the sharp one
        // (tier-1 round-41: +30 alone passes via the tail-gap
        // clause, so only a sub-threshold eval pins the
        // fail-closed !saw_success rule this test names).
        let t0 = Instant::now();
        let outage = PollOutage::new(t0);
        assert!(outage.blind(at(t0, 4)));
        assert!(outage.blind(at(t0, 30)));
    }

    #[test]
    fn all_fail_span_under_threshold_is_blind() {
        // Tier-1 round-38: a sub-5s total-bpftool-outage window
        // never latches the ≥5s stretch, but zero successes means
        // zero visibility — still blind.
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_failure(t0);
        outage.note_failure(at(t0, 4));
        assert!(outage.blind(at(t0, 4)));
    }

    #[test]
    fn latch_sticks_after_recovery() {
        // The T4-1 shape: pre-attach successes, a 16s blind middle,
        // one post-detach sliver success — still blind at exit.
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_success(t0);
        outage.note_success(at(t0, 1));
        outage.note_success(at(t0, 2));
        outage.note_failure(at(t0, 2));
        outage.note_failure(at(t0, 18));
        outage.note_success(at(t0, 18));
        assert!(outage.blind(at(t0, 20)));
    }

    #[test]
    fn short_gap_recovers() {
        // Sub-threshold in every sense: 4s failure span, 4s
        // inter-record gap, prompt exit eval — covered.
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_failure(t0);
        outage.note_failure(at(t0, 4));
        outage.note_success(at(t0, 4));
        assert!(!outage.blind(at(t0, 5)));
    }

    #[test]
    fn tail_stretch_counts_at_exit_without_latch() {
        // No in-window poll lands 5s after the stretch opens, but
        // evaluating at exit still catches the tail. Seeded at the
        // first record (a 9s head gap would latch by design — see
        // first_success_after_detach_latches_head_gap).
        let t0 = Instant::now();
        let mut outage = PollOutage::new(at(t0, 9));
        outage.note_success(at(t0, 9));
        outage.note_failure(at(t0, 10));
        outage.note_failure(at(t0, 14));
        assert!(outage.blind(at(t0, 16)));
    }

    #[test]
    fn tail_under_threshold_clear() {
        // Seeded at the first record (a 9s head gap would latch by
        // design — this pins the sub-threshold tail, not the head).
        let t0 = Instant::now();
        let mut outage = PollOutage::new(at(t0, 9));
        outage.note_success(at(t0, 9));
        outage.note_failure(at(t0, 10));
        outage.note_failure(at(t0, 13));
        assert!(!outage.blind(at(t0, 14)));
    }

    #[test]
    fn single_failure_then_late_success_latches_gap() {
        // Tier-2 T5 finding 1 regression: one failure, then a 16s
        // unrecorded gap (a blocked bpftool call or scheduling
        // pause spanning the window), then a post-detach success —
        // the recovering success must latch the blackout it ends,
        // not clear it. (The old fixtures recorded a second
        // failure, which latched before recovery and missed this.)
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_success(t0);
        outage.note_failure(at(t0, 2));
        outage.note_success(at(t0, 18));
        assert!(outage.blind(at(t0, 20)));
    }

    #[test]
    fn late_success_after_gap_latches() {
        // Tier-2 T5 finding 1 without any recorded failure: a
        // bpftool call blocking 16s then succeeding still hid the
        // window — the inter-record gap latches even though the
        // snapshot itself is fresh.
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_success(t0);
        outage.note_success(at(t0, 16));
        assert!(outage.blind(at(t0, 17)));
    }

    #[test]
    fn gap_exactly_threshold_latches() {
        // Boundary pin for the inter-record gap rule: exactly 5s
        // between records latches with no open stretch involved
        // (sub-5s recovery is pinned by short_gap_recovers).
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_success(t0);
        outage.note_success(at(t0, 5));
        assert!(outage.blind(at(t0, 6)));
    }

    #[test]
    fn first_success_after_detach_latches_head_gap() {
        // Tier-2 T6 finding 1 regression (wiring refined by T7
        // finding 1: the seed IS the pre-spawn instant — live_k5
        // passes it into the gate, live_session seeds just above
        // thread::spawn — so this seed-to-first-record shape is
        // exactly a spawn-to-first-poll delay outlasting detach):
        // a FIRST poll that blocks past detach (empty post-detach
        // snapshot) latches the head gap instead of releasing
        // fail-closed into covered. Unseeded, this exact timeline
        // read covered: the success set saw_success with no
        // predecessor to measure against.
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_success(at(t0, 16));
        assert!(outage.blind(at(t0, 17)));
    }

    #[test]
    fn slow_setup_before_seed_stays_covered() {
        // Tier-2 T7 finding 2 contract: the seed is taken
        // immediately before spawn (after BTF resolve + setup), so
        // pre-launch setup time is OUTSIDE the measured window —
        // however slow it was, healthy polling from the seed reads
        // covered. (The placement itself lives at the live call
        // sites; this pins the tracker side of the contract.)
        let spawn_at = Instant::now();
        let mut outage = PollOutage::new(spawn_at);
        outage.note_success(at(spawn_at, 1));
        outage.note_success(at(spawn_at, 2));
        assert!(!outage.blind(at(spawn_at, 3)));
    }

    #[test]
    fn head_gap_latch_survives_healthy_polling() {
        // Tier-2 T7 finding 2 companion invariant: a ≥5s head gap
        // latches PERMANENTLY — later healthy polling cannot clear
        // it. Hence the seed must sit immediately before spawn: had
        // pre-launch setup been measured, one slow setup would
        // blind an otherwise healthy capture. (Pins pre-existing
        // latch stickiness, relied upon by the placement fix.)
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_success(at(t0, 16));
        outage.note_success(at(t0, 17));
        outage.note_success(at(t0, 18));
        assert!(outage.blind(at(t0, 19)));
    }

    #[test]
    fn frozen_cutoff_survives_delayed_eval() {
        // Tier-2 T6 finding 2 contract: the caller freezes the
        // coverage cutoff when completion is FIRST observed, before
        // draining output / joining the worker. This pins the
        // predicate shape the freeze relies on — covered AT prompt
        // detection, blind only if evaluated after a handling
        // pause — so passing a delayed now() would flip a covered
        // window. (The freeze itself lives at the two live call
        // sites, which pass the detection instant, not now().)
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_success(at(t0, 1));
        outage.note_success(at(t0, 2));
        assert!(!outage.blind(at(t0, 3)));
        assert!(outage.blind(at(t0, 9)));
    }

    #[test]
    fn exit_eval_catches_tail_gap_after_success() {
        // Tier-2 T5 finding 1 at-exit case: the gate evaluates
        // once at exit-3, so a descheduled stretch between the
        // last poll and the exit check is caught here (decisive
        // after a success; subsumed by the stretch check while a
        // stretch is open). Boundary pinned both ways.
        let t0 = Instant::now();
        let mut outage = PollOutage::new(t0);
        outage.note_success(t0);
        assert!(!outage.blind(at(t0, 4)));
        assert!(outage.blind(at(t0, 16)));
    }
}
