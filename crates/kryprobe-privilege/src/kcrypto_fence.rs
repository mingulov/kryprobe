// SPDX-License-Identifier: GPL-3.0-or-later
//! Closes the sensor for the last read (ADR-0009).
//!
//! Each probe adds one to its CPU's counter when it begins, then reads the
//! `CLOSED` flag; if that is set, it takes the one back and does nothing.
//! This side sets the flag and waits until all counters are zero. After that
//! no probe writes, so the totals that are read are final.

use crate::bpfloader::KcryptoMaps;
use crate::mapops::{MapOpsError, map_lookup_bytes, map_update_bytes, percpu_buffer_len};
use kryprobe_abi::kcrypto_ctx::{KCTLCLOSED_CLOSED, KCTLCLOSED_OPEN, KCTLCOUNT_SLOTS};
use std::time::{Duration, Instant};

/// Outcome of one close attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseOutcome {
    /// Drained cleanly: no admitted writer remains on any lane.
    Quiescent(QuiescentReceipt),
    /// Writers still inside (admitted before `CLOSED` landed): no
    /// receipt, no exact accounting from this attempt.
    Pending,
}

/// Proof of a drained fence: the completion bound. Created only by a
/// close that observed every lane at zero after setting `CLOSED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuiescentReceipt {
    /// Completion timestamp (monotonic ns) recorded after the drain.
    pub fence_ns: u64,
}

impl CloseOutcome {
    /// True when writers are still inside: retry or give up, but never
    /// treat the snapshot as exact.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }

    /// True only for a drained fence with its receipt.
    #[must_use]
    pub fn is_quiescent_receipt(&self) -> bool {
        matches!(self, Self::Quiescent(_))
    }

    /// True only for a drained fence.
    #[must_use]
    pub fn quiescent(&self) -> bool {
        self.is_quiescent_receipt()
    }

    /// The receipt, or a panic with the caller's message (test/oracle
    /// use; production matches on the enum).
    #[must_use]
    pub fn expect(self, msg: &str) -> QuiescentReceipt {
        match self {
            Self::Quiescent(receipt) => receipt,
            Self::Pending => panic!("{msg}: fence still pending"),
        }
    }
}

impl QuiescentReceipt {
    /// Receipts always affirm quiescence (they cannot be constructed
    /// without a drained close).
    #[must_use]
    pub fn quiescent(&self) -> bool {
        true
    }
}

/// Hold the kernel fence before the first attach: hooks attach one after
/// another, and none may count before the last one does.
pub fn hold_kernel_fence(maps: &KcryptoMaps) -> Result<(), MapOpsError> {
    map_update_bytes(
        &maps.ctl_closed,
        &0u32.to_le_bytes(),
        &[KCTLCLOSED_CLOSED],
        "fence/hold",
    )
}

/// Open the kernel fence once all hooks are attached: from here on every
/// hook counts.
pub fn open_kernel_fence(maps: &KcryptoMaps) -> Result<(), MapOpsError> {
    map_update_bytes(
        &maps.ctl_closed,
        &0u32.to_le_bytes(),
        &[KCTLCLOSED_OPEN],
        "fence/open",
    )
}

/// Close the kernel fence: write `CLOSED = 1`, then wait (bounded)
/// for every `KCTLCOUNT` lane to drain to zero. At all-zero, sleep a
/// visibility grace and re-scan: only a second all-zero read records
/// the completion bound and returns the `Quiescent` receipt. On
/// deadline exhaustion return `Pending` (timeout never yields
/// `Quiescent`). Map faults fail loud ([`MapOpsError`]) — a broken
/// control read is structural, never a silent zero.
///
/// Why the grace + rescan (F1): a first all-zero read can race a
/// still-invisible admitted increment (BPF store → other-CPU map-read
/// visibility latency). After the grace any such store is visible,
/// and no NEW admission can start past `CLOSED` (refused entrants
/// touch nothing) — so the second all-zero read proves quiescence.
/// Callers detach links BEFORE calling (see `end_counting`): no new
/// invocations can start at all
/// past detach, and the polls drain the stragglers.
pub fn close_kernel_fence(maps: &KcryptoMaps) -> Result<CloseOutcome, MapOpsError> {
    map_update_bytes(
        &maps.ctl_closed,
        &0u32.to_le_bytes(),
        &[KCTLCLOSED_CLOSED],
        "fence/close",
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if kernel_lanes_drained(maps)? {
            // Visibility grace (F1): >100x any store-visibility or
            // detach latency; burns deadline like any other wait.
            std::thread::sleep(Duration::from_millis(5));
            if kernel_lanes_drained(maps)? {
                // N1: the receipt honors the deadline — a drain
                // landing on the boundary is Pending, never
                // Quiescent (timeout never yields a receipt).
                return Ok(close_receipt_decision(Instant::now(), deadline));
            }
        }
        if Instant::now() >= deadline {
            return Ok(CloseOutcome::Pending);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Receipt-vs-Pending decision after the second all-zero read (N1):
/// a drain observed at/past the deadline is `Pending` — timeout
/// never yields `Quiescent`, even on the boundary (a 5 s drain
/// means a sick machine; the leg goes INVALID loudly, never
/// silently exact).
fn close_receipt_decision(now: Instant, deadline: Instant) -> CloseOutcome {
    if now >= deadline {
        return CloseOutcome::Pending;
    }
    CloseOutcome::Quiescent(QuiescentReceipt { fence_ns: now_ns() })
}

/// True when every `KCTLCOUNT` lane of every per-program slot reads
/// zero (ADR-0013: one slot per program; the drain sums all slots —
/// a stuck writer in ANY program blocks quiescence, same as before).
fn kernel_lanes_drained(maps: &KcryptoMaps) -> Result<bool, MapOpsError> {
    let (ncpu, value_len) = percpu_buffer_len(8)?;
    for prog in 0..KCTLCOUNT_SLOTS {
        // SAFETY: KCTLCOUNT is PerCpuArray<u64> with one slot per
        // program (bpf-kcrypto map def); value_len is ncpu * 8.
        let raw = unsafe {
            map_lookup_bytes(
                &maps.ctl_count,
                &prog.to_le_bytes(),
                value_len,
                "fence/drain",
            )
        }?;
        for c in 0..ncpu {
            let lane = raw
                .get(c * 8..(c + 1) * 8)
                .ok_or_else(|| MapOpsError::LookupFailed {
                    stage: "fence/drain-lane".to_owned(),
                    errno: libc::EBADMSG,
                })?;
            let mut word = [0u8; 8];
            word.copy_from_slice(lane);
            if u64::from_le_bytes(word) != 0 {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Monotonic clock for the fence receipt stamp (`QuiescentReceipt.fence_ns`
/// promises monotonic ns): host `CLOCK_MONOTONIC` via
/// [`crate::host::monotonic_ns`] — the same domain as BPF `ktime`.
/// Wall time is unusable here (NTP/adjtime jumps break receipt ordering;
/// wall values also dwarf ktime by orders of magnitude). The close
/// deadline keeps `Instant` (see [`close_kernel_fence`]).
fn now_ns() -> u64 {
    crate::host::monotonic_ns().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_stamp_is_monotonic_not_wall() {
        // M1: `fence_ns` promises monotonic ns. Bracket the receipt
        // with the real monotonic clock: a wall stamp (unix-epoch ns,
        // ~1.7e18) falls light-years outside the bracket and fails;
        // only a CLOCK_MONOTONIC stamp passes. This is the adversarial
        // form — wall jumps backward/forward arbitrarily, monotonic
        // never does.
        let before = crate::host::monotonic_ns().expect("mono reads");
        let deadline = Instant::now() + Duration::from_secs(60);
        let outcome = close_receipt_decision(Instant::now(), deadline);
        let after = crate::host::monotonic_ns().expect("mono reads");
        let CloseOutcome::Quiescent(receipt) = outcome else {
            panic!("expected a receipt, got {outcome:?}");
        };
        assert!(
            receipt.fence_ns >= before && receipt.fence_ns <= after,
            "fence_ns {} outside monotonic bracket [{before}, {after}]",
            receipt.fence_ns
        );
        // Successive receipts never go backwards (wall would flake
        // under NTP/adjtime steps; monotonic cannot).
        let outcome2 = close_receipt_decision(Instant::now(), deadline);
        let CloseOutcome::Quiescent(receipt2) = outcome2 else {
            panic!("expected a receipt, got {outcome2:?}");
        };
        assert!(receipt2.fence_ns >= receipt.fence_ns, "receipts ordered");
    }

    /// Deterministic writer/publication/scan model (T1): a scripted
    /// admitted writer with explicit visibility — the deterministic
    /// interleaving of publication with the closer's polls (no
    /// threads, no timing).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ScriptedWriter {
        /// Admitted (holds +1) but the increment is invisible to the
        /// closer (scans read 0 for it) — the F3 publication window.
        InsideUnpublished,
        /// Admitted and visible (scans read 1).
        InsidePublished,
        /// Decremented (scans read 0, truthfully).
        Released,
    }

    fn scripted_scan(writer: ScriptedWriter) -> u64 {
        match writer {
            ScriptedWriter::InsideUnpublished => 0,
            ScriptedWriter::InsidePublished => 1,
            ScriptedWriter::Released => 0,
        }
    }

    /// Mirror of `close_kernel_fence`'s decision structure over
    /// scripted scans: poll until all-zero (round budget = deadline)
    /// → grace (consume one more scan) → rescan must read all-zero →
    /// receipt round; budget exhaustion → `Pending` (`None`). The
    /// abstraction: script rounds stand in for poll rounds, the grace
    /// for the 5 ms sleep, the budget for the 5 s deadline. Returns
    /// the receipt round (`Some`) or `None` for `Pending`.
    fn twin_new_close(script: &[ScriptedWriter], budget: usize) -> Option<usize> {
        let mut round = 0usize;
        loop {
            let scan = |r: usize| {
                script
                    .get(r)
                    .map(|w| scripted_scan(*w))
                    .expect("script covers the close")
            };
            if scan(round) == 0 {
                // Visibility grace, then rescan (F1).
                round += 1;
                if scan(round) == 0 {
                    // Deadline honored (N1): a receipt landing on the
                    // boundary round is Pending.
                    return if round >= budget { None } else { Some(round) };
                }
            }
            round += 1;
            if round >= budget {
                return None;
            }
        }
    }

    /// Mirror of the OLD order (receipt on the FIRST all-zero read —
    /// no grace, no rescan): the load-bearing difference from the new
    /// close. Returns the receipt round (`Some`) or `None`.
    fn twin_old_close(script: &[ScriptedWriter], budget: usize) -> Option<usize> {
        for (round, writer) in script.iter().enumerate().take(budget) {
            if scripted_scan(*writer) == 0 {
                return Some(round);
            }
        }
        None
    }

    #[test]
    fn deterministic_close_old_receipts_early_new_waits() {
        // T1: the oracle is "no receipt precedes writer release".
        // Adversarial script: the writer is admitted but unpublished
        // at round 0 (scan 0), publishes at round 1 (scan 1), and
        // releases at round 2 (scans 0 thereafter).
        // - OLD (first-zero receipt): receipts at round 0 — while the
        //   writer is still inside. The old implementation FAILS the
        //   oracle (the hole, demonstrated deterministically).
        // - NEW (grace+rescan): round-0 zero leads to a grace scan
        //   (round 1: published 1 — keep polling), round-2 zero leads
        //   to a rescan (round 3: 0 — receipt). Receipt at round 3,
        //   after the round-2 release: CORRECT.
        let script = [
            ScriptedWriter::InsideUnpublished,
            ScriptedWriter::InsidePublished,
            ScriptedWriter::Released,
            ScriptedWriter::Released,
            ScriptedWriter::Released,
        ];
        let release_round = 2usize;
        let old = twin_old_close(&script, 8).expect("old receipts");
        assert_eq!(old, 0, "old receipts on the first zero");
        assert!(
            old < release_round,
            "old receipt (round {old}) precedes release (round {release_round}): hole demonstrated"
        );
        let new = twin_new_close(&script, 8).expect("new receipts");
        assert_eq!(new, 3, "new receipts after grace+rescan");
        assert!(
            new >= release_round,
            "new receipt (round {new}) must not precede release (round {release_round})"
        );
    }

    #[test]
    fn deterministic_close_pending_when_writer_never_releases() {
        // T1: a writer that never releases exhausts the round budget
        // (deadline) — the new close stays Pending, never receipts.
        // (The old close also pends here — one scan reads nonzero
        // every round — so this script pins the deadline, not the
        // hole; the hole is pinned by the test above.)
        let script = [ScriptedWriter::InsidePublished; 12];
        assert_eq!(twin_new_close(&script, 8), None);
        assert_eq!(twin_old_close(&script, 8), None);
    }

    #[test]
    fn boundary_drain_is_pending_not_quiescent() {
        // N1: the receipt path honors the deadline — a drain
        // observed at/past it is Pending, even double-drained.
        let deadline = Instant::now();
        assert!(matches!(
            close_receipt_decision(deadline, deadline),
            CloseOutcome::Pending
        ));
        assert!(matches!(
            close_receipt_decision(deadline + Duration::from_secs(1), deadline),
            CloseOutcome::Pending
        ));
        assert!(matches!(
            close_receipt_decision(deadline, deadline + Duration::from_secs(1)),
            CloseOutcome::Quiescent(_)
        ));
    }
}
