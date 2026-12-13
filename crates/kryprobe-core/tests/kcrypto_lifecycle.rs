// SPDX-License-Identifier: GPL-3.0-or-later
//! kcrypto lifecycle reducer: edge ordering oracle.
//!
//! A terminal callback arriving before its return must complete the
//! request exactly once, with the callback's terminal status and the
//! submit→terminal-edge duration — and a duplicate terminal after
//! completion must emit nothing.

use kryprobe_core::kcrypto::{
    CallbackDisposition, Edge, GapReason, LifecycleFamily, LifecycleReducer, OpDirection,
    RequestMeta, ReturnDisposition, Terminal,
};

/// P3 submit metadata: entry-side scalars pinned at submit (sync skcipher).
fn meta() -> RequestMeta {
    RequestMeta {
        family: LifecycleFamily::Skcipher,
        direction: OpDirection::Encrypt,
        cryptlen: Some(16),
        req_flags: Some(0),
        epoch: Some(0),
        tfm_meta: None,
        aead: None,
        pairing: Default::default(),
    }
}

#[test]
fn callback_before_return_completes_once() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: Some(7),
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 30,
        status: -115,
        disposition: ReturnDisposition::Queued,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].id, 1);
    assert_eq!(out[0].terminal, Terminal::Callback(0));
    assert_eq!(out[0].duration_ns, Some(10));
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 40,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert!(r.finish(50).is_empty());
}

#[test]
fn capacity_refusal_drops_overflow_submit() {
    let mut r = LifecycleReducer::new(1);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    // Live set is full: id 2 must not be admitted.
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: None,
            ts_ns: 11,
            meta: meta()
        })
        .is_empty()
    );
    // A refused id never completes: its terminal return is an orphan.
    assert!(
        r.apply(Edge::Return {
            id: 2,
            ts_ns: 30,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .is_empty()
    );
    // The admitted id is unaffected and completes normally.
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 31,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].id, 1);
    assert_eq!(out[0].terminal, Terminal::Sync(0));
}

#[test]
fn capacity_freed_on_completion() {
    let mut r = LifecycleReducer::new(1);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 20,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    // Live set is empty again: id 2 admits and completes.
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: None,
            ts_ns: 30,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Return {
        id: 2,
        ts_ns: 40,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].id, 2);
}

#[test]
fn stats_count_admitted_and_emitted() {
    let mut r = LifecycleReducer::new(4);
    let fresh = r.stats();
    assert_eq!(fresh.admitted, 0);
    assert_eq!(fresh.emitted, 0);
    assert_eq!(fresh.unfinished, 0);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 20,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    let s = r.stats();
    assert_eq!(s.admitted, 1);
    assert_eq!(s.emitted, 1);
    assert_eq!(s.unfinished, 0);
}

#[test]
fn resubmit_of_completed_id_is_duplicate() {
    // A next-generation submit under a tombstoned id never reopens or
    // completes the old lifecycle (raw-address assignment is T08/T09).
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 30,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 1);
    assert_eq!(r.stats().admitted, 1);
    assert_eq!(r.stats().emitted, 1);
}

#[test]
fn stats_count_rejections() {
    let mut r = LifecycleReducer::new(1);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 11,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: None,
            ts_ns: 12,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Return {
            id: 9,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 21,
            status: -1,
            disposition: ReturnDisposition::Unresolved,
        })
        .is_empty()
    );
    // Routine progress on a live id is observed but uncounted.
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 22,
            status: -115,
            disposition: CallbackDisposition::Progress,
        })
        .is_empty()
    );
    let s = r.stats();
    assert_eq!(s.admitted, 1);
    assert_eq!(s.duplicate, 1);
    assert_eq!(s.admission_failed, 1);
    assert_eq!(s.orphan, 1);
    assert_eq!(s.ambiguous, 1);
    assert_eq!(s.emitted, 0);
}

#[test]
fn gap_completes_live_id_as_unknown() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: Some(7),
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Gap {
        id: 1,
        reason: GapReason::TransportLoss,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].id, 1);
    assert_eq!(out[0].tfm_id, Some(7));
    assert_eq!(out[0].terminal, Terminal::Unknown);
    assert_eq!(out[0].duration_ns, None);
    assert_eq!(r.stats().emitted, 1);
}

#[test]
fn gap_with_retained_terminal_emits_it() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: 5,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    // The return will never arrive, but terminal truth is retained:
    // the gap reconciles to the callback result, not Unknown.
    let out = r.apply(Edge::Gap {
        id: 1,
        reason: GapReason::MissingPhase,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Callback(5));
    assert_eq!(out[0].duration_ns, Some(10));
}

#[test]
fn identity_ambiguous_gap_invalidates() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: 5,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    // Identity cannot be trusted: the retained terminal must not emit
    // as a trusted result.
    let out = r.apply(Edge::Gap {
        id: 1,
        reason: GapReason::IdentityAmbiguous,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Unknown);
    assert_eq!(out[0].duration_ns, None);
    assert!(!out[0].evidence_valid());
    assert_eq!(r.stats().ambiguous, 1);
    assert_eq!(r.stats().emitted, 1);
}

#[test]
fn late_identity_gap_invalidates_emitted_record() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 20,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert!(out[0].evidence_valid());
    assert!(!r.is_invalidated(1));
    // Identity ambiguity discovered after emission cannot retract the
    // record, but it must be loud and queryable — never a silent
    // duplicate.
    assert!(
        r.apply(Edge::Gap {
            id: 1,
            reason: GapReason::IdentityAmbiguous,
        })
        .is_empty()
    );
    assert_eq!(r.stats().ambiguous, 1);
    assert_eq!(r.stats().duplicate, 0);
    assert!(r.is_invalidated(1));
}

#[test]
fn repeat_live_identity_gap_is_duplicate() {
    // A live identity-ambiguity gap invalidates on completion, so
    // repeating it hits an already-invalidated tombstone: the
    // ambiguity is counted once, repeats are duplicates.
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Gap {
        id: 1,
        reason: GapReason::IdentityAmbiguous,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Unknown);
    assert_eq!(r.stats().ambiguous, 1);
    assert!(r.is_invalidated(1));
    assert!(
        r.apply(Edge::Gap {
            id: 1,
            reason: GapReason::IdentityAmbiguous,
        })
        .is_empty()
    );
    assert_eq!(r.stats().ambiguous, 1);
    assert_eq!(r.stats().duplicate, 1);
    assert!(r.is_invalidated(1));
}

#[test]
fn repeat_late_identity_gap_is_duplicate() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    assert!(
        r.apply(Edge::Gap {
            id: 1,
            reason: GapReason::IdentityAmbiguous,
        })
        .is_empty()
    );
    assert_eq!(r.stats().ambiguous, 1);
    assert!(
        r.apply(Edge::Gap {
            id: 1,
            reason: GapReason::IdentityAmbiguous,
        })
        .is_empty()
    );
    // The invalidation fact is already known: a repeat is a duplicate.
    assert_eq!(r.stats().ambiguous, 1);
    assert_eq!(r.stats().duplicate, 1);
    assert!(r.is_invalidated(1));
}

#[test]
fn is_invalidated_false_for_live_and_unknown() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(!r.is_invalidated(1));
    assert!(!r.is_invalidated(999));
}

#[test]
fn eviction_drops_invalidation_fact() {
    let mut r = LifecycleReducer::new(1);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    assert!(
        r.apply(Edge::Gap {
            id: 1,
            reason: GapReason::IdentityAmbiguous,
        })
        .is_empty()
    );
    assert!(r.is_invalidated(1));
    // Completing a second id evicts the first tombstone — and the
    // invalidation fact with it (T08 prerequisite).
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: None,
            ts_ns: 30,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 2,
            ts_ns: 40,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    assert!(!r.is_invalidated(1));
}

#[test]
fn late_edge_after_eviction_is_orphan() {
    // Bounded history cannot tell an evicted id from a
    // never-admitted one: both are orphans.
    let mut r = LifecycleReducer::new(1);
    for (id, base) in [(1u64, 10u64), (2, 30)] {
        assert!(
            r.apply(Edge::Submit {
                id,
                tfm_id: None,
                ts_ns: base,
                meta: meta()
            })
            .is_empty()
        );
        assert_eq!(
            r.apply(Edge::Return {
                id,
                ts_ns: base + 10,
                status: 0,
                disposition: ReturnDisposition::Terminal,
            })
            .len(),
            1
        );
    }
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 50,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert_eq!(r.stats().orphan, 1);
    assert_eq!(r.stats().emitted, 2);
}

#[test]
fn deadline_gap_on_tombstone_does_not_invalidate() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    assert!(
        r.apply(Edge::Gap {
            id: 1,
            reason: GapReason::Deadline,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 1);
    assert_eq!(r.stats().ambiguous, 0);
    assert!(!r.is_invalidated(1));
}

#[test]
fn evidence_valid_iff_terminal_truth() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 20,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert!(out[0].evidence_valid());
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Gap {
        id: 2,
        reason: GapReason::Deadline,
    });
    assert!(!out[0].evidence_valid());
}

#[test]
fn edges_after_gap_completion_are_duplicates() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Gap {
            id: 1,
            reason: GapReason::MissingPhase
        })
        .len(),
        1
    );
    // Late terminal: suppressed, counted duplicate.
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 30,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    // Repeat gap: same treatment.
    assert!(
        r.apply(Edge::Gap {
            id: 1,
            reason: GapReason::Deadline
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 2);
    assert_eq!(r.stats().emitted, 1);
}

#[test]
fn gap_on_unknown_id_is_orphan() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Gap {
            id: 9,
            reason: GapReason::MissingPhase
        })
        .is_empty()
    );
    assert_eq!(r.stats().orphan, 1);
}

#[test]
fn pre_submit_terminal_is_orphan_not_joined() {
    let mut r = LifecycleReducer::new(4);
    // Submit-first delivery is an adapter prerequisite: a terminal
    // arriving before its submit is a counted orphan.
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 5,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert_eq!(r.stats().orphan, 1);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    // The orphaned terminal is never joined retroactively: conservative
    // loss (Unknown), not an invented completion.
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    let drained = r.finish(30);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].terminal, Terminal::Unknown);
    assert!(!drained[0].evidence_valid());
}

#[test]
fn finish_reconciles_pending_deterministically() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 3,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 3,
            ts_ns: 25,
            status: 7,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 12,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.finish(100);
    assert_eq!(out.len(), 2);
    // Deterministic id order regardless of arrival order.
    assert_eq!(out[0].id, 1);
    assert_eq!(out[0].terminal, Terminal::Unknown);
    assert_eq!(out[0].duration_ns, None);
    assert_eq!(out[1].id, 3);
    assert_eq!(out[1].terminal, Terminal::Callback(7));
    assert_eq!(out[1].duration_ns, Some(15));
    let s = r.stats();
    assert_eq!(s.emitted, 2);
    assert_eq!(s.unfinished, 1);
    // Drained ids are tombstoned: late edges are duplicates.
    assert!(
        r.apply(Edge::Callback {
            id: 3,
            ts_ns: 150,
            status: 7,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 1);
    // Second finish is a no-op.
    assert!(r.finish(200).is_empty());
}

#[test]
fn return_before_callback_completes_at_callback() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    // Queued return with no terminal yet: retained, silent.
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    // Terminal callback joins the retained return: emits now with
    // submit-to-callback duration.
    let out = r.apply(Edge::Callback {
        id: 1,
        ts_ns: 30,
        status: 0,
        disposition: CallbackDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Callback(0));
    assert_eq!(out[0].duration_ns, Some(20));
    assert_eq!(r.stats().emitted, 1);
}

#[test]
fn conflicting_sync_return_keeps_first_terminal() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: 5,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    // Sync return contradicts the retained callback terminal: the first
    // terminal wins and the conflict is counted ambiguous.
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 30,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Callback(5));
    assert_eq!(out[0].duration_ns, Some(10));
    assert_eq!(r.stats().ambiguous, 1);
    assert_eq!(r.stats().emitted, 1);
}

#[test]
fn conflicting_terminal_callback_status_counted() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: 5,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    // Same terminal repeated: pure duplicate.
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 21,
            status: 5,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    // Conflicting terminal status: ambiguous, first truth retained.
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 22,
            status: 7,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 1);
    assert_eq!(r.stats().ambiguous, 1);
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 30,
        status: -115,
        disposition: ReturnDisposition::Queued,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Callback(5));
}

#[test]
fn terminal_on_tombstone_compared_to_emitted() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    // Same terminal repeated: duplicate.
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 30,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .is_empty()
    );
    // Conflicting status and kind: ambiguous.
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 31,
            status: 5,
            disposition: ReturnDisposition::Terminal,
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 32,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    // Late terminal after an Unknown completion: suppressed duplicate,
    // not a contradiction (Unknown claims no truth).
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: None,
            ts_ns: 40,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Gap {
            id: 2,
            reason: GapReason::Deadline
        })
        .len(),
        1
    );
    assert!(
        r.apply(Edge::Callback {
            id: 2,
            ts_ns: 50,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 2);
    assert_eq!(r.stats().ambiguous, 2);
    assert_eq!(r.stats().emitted, 2);
}

#[test]
fn repeat_queued_return_is_duplicate() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 0);
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 21,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 1);
}

#[test]
fn terminal_return_after_queued_is_ambiguous() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    // The terminal return completes, but contradicts the earlier Queued
    // classification.
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 30,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Sync(0));
    assert_eq!(r.stats().ambiguous, 1);
}

#[test]
fn counters_balance_after_full_drain() {
    let mut r = LifecycleReducer::new(4);
    // id1: sync completion. id2: explicit gap completion without
    // truth (emitted, but not unfinished). id3: drained truthless.
    for (id, base) in [(1u64, 10u64), (2, 20), (3, 30)] {
        assert!(
            r.apply(Edge::Submit {
                id,
                tfm_id: None,
                ts_ns: base,
                meta: meta()
            })
            .is_empty()
        );
    }
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 15,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    assert_eq!(
        r.apply(Edge::Gap {
            id: 2,
            reason: GapReason::Deadline
        })
        .len(),
        1
    );
    let drained = r.finish(100);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].id, 3);
    // admitted == emitted + live(0); unfinished is the truthless
    // drained subset of emitted, never double-counted.
    let s = r.stats();
    assert_eq!(s.admitted, 3);
    assert_eq!(s.emitted, 3);
    assert_eq!(s.unfinished, 1);
    assert!(s.unfinished <= s.emitted);
}

#[test]
fn queued_return_after_sync_is_ambiguous() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    // A Queued classification after synchronous completion
    // contradicts the emitted truth; it does not repeat known
    // state.
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 30,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    assert_eq!(r.stats().ambiguous, 1);
    assert_eq!(r.stats().duplicate, 0);
}

#[test]
fn queued_return_after_callback_is_duplicate() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 30,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .len(),
        1
    );
    // The async path already joined one Queued return; a repeat
    // agrees with the emitted Callback truth.
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 40,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 1);
    assert_eq!(r.stats().ambiguous, 0);
}

#[test]
fn queued_return_after_unknown_is_duplicate() {
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Gap {
            id: 1,
            reason: GapReason::Deadline
        })
        .len(),
        1
    );
    // Unknown claims no truth, so a late Queued classification
    // contradicts nothing.
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 30,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 1);
    assert_eq!(r.stats().ambiguous, 0);
}

#[test]
fn unresolved_callback_counts_ambiguous_in_both_orders() {
    // Unclassifiable evidence stays loud regardless of arrival
    // order: live or post-completion, each Unresolved callback
    // counts ambiguous.
    let mut live = LifecycleReducer::new(4);
    assert!(
        live.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        live.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: -1,
            disposition: CallbackDisposition::Unresolved,
        })
        .is_empty()
    );
    assert_eq!(live.stats().ambiguous, 1);
    let mut late = LifecycleReducer::new(4);
    assert!(
        late.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        late.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    assert!(
        late.apply(Edge::Callback {
            id: 1,
            ts_ns: 30,
            status: -1,
            disposition: CallbackDisposition::Unresolved,
        })
        .is_empty()
    );
    assert_eq!(late.stats().ambiguous, 1);
    assert_eq!(late.stats().duplicate, 0);
}

#[test]
fn unresolved_return_counts_ambiguous_in_both_orders() {
    let mut live = LifecycleReducer::new(4);
    assert!(
        live.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        live.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: -1,
            disposition: ReturnDisposition::Unresolved,
        })
        .is_empty()
    );
    assert_eq!(live.stats().ambiguous, 1);
    let mut late = LifecycleReducer::new(4);
    assert!(
        late.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        late.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert_eq!(
        late.apply(Edge::Return {
            id: 1,
            ts_ns: 30,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .len(),
        1
    );
    assert!(
        late.apply(Edge::Return {
            id: 1,
            ts_ns: 40,
            status: -1,
            disposition: ReturnDisposition::Unresolved,
        })
        .is_empty()
    );
    assert_eq!(late.stats().ambiguous, 1);
    assert_eq!(late.stats().duplicate, 0);
}

#[test]
fn progress_after_terminal_truth_is_duplicate() {
    // Progress arriving after terminal truth is known is late
    // traffic — diagnosed exactly like post-completion progress —
    // never silently absorbed.
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 25,
            status: -115,
            disposition: CallbackDisposition::Progress,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 1);
    assert_eq!(r.stats().ambiguous, 0);
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 30,
        status: -115,
        disposition: ReturnDisposition::Queued,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Callback(0));
}

#[test]
fn progress_before_terminal_is_uncounted() {
    // Routine progress on the way to terminal truth stays
    // uncounted.
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    for ts in [15, 16] {
        assert!(
            r.apply(Edge::Callback {
                id: 1,
                ts_ns: ts,
                status: -115,
                disposition: CallbackDisposition::Progress,
            })
            .is_empty()
        );
    }
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    let s = r.stats();
    assert_eq!(s.duplicate, 0);
    assert_eq!(s.ambiguous, 0);
    assert_eq!(s.emitted, 1);
}

#[test]
fn reversed_clock_yields_no_duration() {
    // A terminal edge older than its submit cannot span a
    // duration: `checked_sub` yields None instead of inventing
    // one. Terminal truth itself is unaffected.
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 100,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 90,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Sync(0));
    assert_eq!(out[0].duration_ns, None);
    assert!(out[0].evidence_valid());
}

#[test]
fn cross_stream_permutations_reconcile_once() {
    // Plan §T05 (return×callback families): every
    // per-source-order-preserving interleaving of one Queued
    // return against callback orders [T], [P, T], [T, P],
    // [T, T] and [T, T'] (T/T' = terminal callbacks with same /
    // conflicting status, P = progress). Each flow emits exactly
    // one Callback(0) — first terminal truth wins everywhere —
    // and anomaly accounting is order-independent within each
    // family. Companion classes live in focused tests:
    // terminal-return orders (conflict/tombstone tests), gap
    // interleavings (gap + invalidation tests), multi-id
    // interleave (Q04). Edges keep fixed timestamps while
    // delivery order permutes, so the sweep models cross-stream
    // arrival skew rather than re-timestamping the evidence.
    #[derive(Debug, Clone, Copy)]
    enum Slot {
        R,
        T(i32),
        P,
    }
    let orders: &[(&[Slot], u64, u64)] = &[
        (&[Slot::T(0)], 0, 0),
        (&[Slot::P, Slot::T(0)], 0, 0),
        (&[Slot::T(0), Slot::P], 1, 0),
        (&[Slot::T(0), Slot::T(0)], 1, 0),
        (&[Slot::T(0), Slot::T(7)], 0, 1),
    ];
    for (cb_seq, expected_dup, expected_amb) in orders {
        for at in 0..=cb_seq.len() {
            let mut r = LifecycleReducer::new(4);
            assert!(
                r.apply(Edge::Submit {
                    id: 1,
                    tfm_id: None,
                    ts_ns: 10,
                    meta: meta()
                })
                .is_empty()
            );
            let mut seq = cb_seq.to_vec();
            seq.insert(at, Slot::R);
            let mut emitted = 0u32;
            let mut seen_t = 0u32;
            for slot in seq.iter() {
                // Fixed per-edge timestamps: only delivery order
                // permutes (repeat terminals take successive
                // timestamps).
                let edge = match slot {
                    Slot::R => Edge::Return {
                        id: 1,
                        ts_ns: 25,
                        status: -115,
                        disposition: ReturnDisposition::Queued,
                    },
                    Slot::T(status) => {
                        let ts = 30 + 5 * seen_t as u64;
                        seen_t += 1;
                        Edge::Callback {
                            id: 1,
                            ts_ns: ts,
                            status: *status,
                            disposition: CallbackDisposition::Terminal,
                        }
                    }
                    Slot::P => Edge::Callback {
                        id: 1,
                        ts_ns: 20,
                        status: -115,
                        disposition: CallbackDisposition::Progress,
                    },
                };
                for rec in r.apply(edge) {
                    emitted += 1;
                    let label = format!("order {cb_seq:?} R@{at}");
                    assert_eq!(rec.id, 1, "{label}");
                    assert_eq!(rec.terminal, Terminal::Callback(0), "{label}");
                    assert_eq!(rec.duration_ns, Some(20), "{label}");
                }
            }
            let label = format!("order {cb_seq:?} R@{at}");
            assert_eq!(emitted, 1, "{label}");
            // Full counter set: nothing else may move on any flow.
            let s = r.stats();
            assert_eq!(s.admitted, 1, "{label}");
            assert_eq!(s.emitted, 1, "{label}");
            assert_eq!(s.orphan, 0, "{label}");
            assert_eq!(s.duplicate, *expected_dup, "{label}");
            assert_eq!(s.ambiguous, *expected_amb, "{label}");
            assert_eq!(s.admission_failed, 0, "{label}");
            assert_eq!(s.unfinished, 0, "{label}");
            // Nothing left pending on any flow.
            assert!(r.finish(100).is_empty(), "{label}");
        }
    }
}

#[test]
fn tombstones_evict_oldest_beyond_capacity() {
    let mut r = LifecycleReducer::new(2);
    for (id, base) in [(1u64, 10u64), (2, 20), (3, 30)] {
        assert!(
            r.apply(Edge::Submit {
                id,
                tfm_id: None,
                ts_ns: base,
                meta: meta()
            })
            .is_empty()
        );
        let out = r.apply(Edge::Return {
            id,
            ts_ns: base + 10,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        });
        assert_eq!(out.len(), 1);
    }
    // Tombstones hold {2, 3}: id 3's late repeat of the emitted
    // terminal is still a duplicate.
    assert!(
        r.apply(Edge::Return {
            id: 3,
            ts_ns: 45,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .is_empty()
    );
    assert_eq!(r.stats().duplicate, 1);
    // id 1 was evicted: resubmission starts an explicitly new lifecycle.
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 100,
            meta: meta()
        })
        .is_empty()
    );
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 110,
        status: 0,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].duration_ns, Some(10));
    assert_eq!(r.stats().admitted, 4);
    assert_eq!(r.stats().emitted, 4);
}

#[test]
fn q04_fresh_request_independent_of_pending_old() {
    // Q04: terminal callback before return, then callback-triggered
    // request reuse. The reuse arrives as a fresh id (raw-address
    // pairing is T08/T09): the old return must join the old
    // invocation and the new request stays independent.
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: None,
            ts_ns: 25,
            meta: meta()
        })
        .is_empty()
    );
    let fresh = r.apply(Edge::Return {
        id: 2,
        ts_ns: 35,
        status: 5,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].id, 2);
    assert_eq!(fresh[0].terminal, Terminal::Sync(5));
    assert_eq!(fresh[0].duration_ns, Some(10));
    let old = r.apply(Edge::Return {
        id: 1,
        ts_ns: 30,
        status: -115,
        disposition: ReturnDisposition::Queued,
    });
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].id, 1);
    assert_eq!(old[0].terminal, Terminal::Callback(0));
    assert_eq!(old[0].duration_ns, Some(10));
    // No lost terminal, no double count, no cross-join.
    let s = r.stats();
    assert_eq!(s.admitted, 2);
    assert_eq!(s.emitted, 2);
    assert_eq!(s.orphan, 0);
    assert_eq!(s.duplicate, 0);
    assert_eq!(s.ambiguous, 0);
}

#[test]
fn q05_backlog_progress_then_terminal() {
    // Matrix Q05 pin: EBUSY-accepted backlog, EINPROGRESS progress
    // callbacks, then terminal success. Progress never completes;
    // exact terminal status retained; duration ends at terminal.
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 100,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 110,
            status: -16,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    for ts in [120, 130] {
        assert!(
            r.apply(Edge::Callback {
                id: 1,
                ts_ns: ts,
                status: -115,
                disposition: CallbackDisposition::Progress,
            })
            .is_empty()
        );
    }
    let out = r.apply(Edge::Callback {
        id: 1,
        ts_ns: 140,
        status: 0,
        disposition: CallbackDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Callback(0));
    assert_eq!(out[0].duration_ns, Some(40));
    assert_eq!(r.stats().emitted, 1);
    // Error leg: same backlog→progress shape, terminal error status
    // retained exactly.
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: None,
            ts_ns: 200,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Return {
            id: 2,
            ts_ns: 210,
            status: -16,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 2,
            ts_ns: 220,
            status: -115,
            disposition: CallbackDisposition::Progress,
        })
        .is_empty()
    );
    let err = r.apply(Edge::Callback {
        id: 2,
        ts_ns: 240,
        status: -5,
        disposition: CallbackDisposition::Terminal,
    });
    assert_eq!(err.len(), 1);
    assert_eq!(err[0].terminal, Terminal::Callback(-5));
    assert_eq!(err[0].duration_ns, Some(40));
    assert_eq!(r.stats().emitted, 2);
}

#[test]
fn q08_terminal_at_most_once_across_paths() {
    // Matrix Q08 pin: every completion path emits exactly once;
    // repeats after completion are suppressed duplicates.
    let mut r = LifecycleReducer::new(8);
    // Path 1: sync return.
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 1,
            ts_ns: 20,
            status: 0,
            disposition: ReturnDisposition::Terminal,
        })
        .len(),
        1
    );
    // Path 2: callback, then return.
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Callback {
            id: 2,
            ts_ns: 20,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Return {
            id: 2,
            ts_ns: 30,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .len(),
        1
    );
    // Path 3: return, then callback.
    assert!(
        r.apply(Edge::Submit {
            id: 3,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert!(
        r.apply(Edge::Return {
            id: 3,
            ts_ns: 20,
            status: -115,
            disposition: ReturnDisposition::Queued,
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Callback {
            id: 3,
            ts_ns: 30,
            status: 0,
            disposition: CallbackDisposition::Terminal,
        })
        .len(),
        1
    );
    // Path 4: gap.
    assert!(
        r.apply(Edge::Submit {
            id: 4,
            tfm_id: None,
            ts_ns: 10,
            meta: meta()
        })
        .is_empty()
    );
    assert_eq!(
        r.apply(Edge::Gap {
            id: 4,
            reason: GapReason::Deadline
        })
        .len(),
        1
    );
    assert_eq!(r.stats().emitted, 4);
    // Repeats on every path: suppressed. Terminals that repeat the emitted
    // completion are duplicates; ones that contradict it are ambiguous.
    for id in [1u64, 2, 3, 4] {
        assert!(
            r.apply(Edge::Return {
                id,
                ts_ns: 100,
                status: 0,
                disposition: ReturnDisposition::Terminal,
            })
            .is_empty()
        );
        assert!(
            r.apply(Edge::Callback {
                id,
                ts_ns: 101,
                status: 0,
                disposition: CallbackDisposition::Terminal,
            })
            .is_empty()
        );
        assert!(
            r.apply(Edge::Gap {
                id,
                reason: GapReason::Deadline
            })
            .is_empty()
        );
    }
    // duplicate: id1/id4 terminal-return repeats, id2/id3 terminal-callback
    // repeats, id4 callback after Unknown (suppressed late), 4 gap repeats
    // = 9. ambiguous: id2/id3 terminal returns and the id1 terminal
    // callback contradict the emitted completion kind = 3.
    assert_eq!(r.stats().duplicate, 9);
    assert_eq!(r.stats().ambiguous, 3);
    assert_eq!(r.stats().emitted, 4);
}

#[test]
fn p3_submit_metadata_reaches_record_and_survives_gap() {
    // Grounded path: submit metadata lands on the completed record.
    let mut r = LifecycleReducer::new(4);
    assert!(
        r.apply(Edge::Submit {
            id: 1,
            tfm_id: Some(7),
            ts_ns: 10,
            meta: meta(),
        })
        .is_empty()
    );
    let out = r.apply(Edge::Return {
        id: 1,
        ts_ns: 30,
        status: -22,
        disposition: ReturnDisposition::Terminal,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].tfm_id, Some(7));
    assert_eq!(out[0].terminal, Terminal::Sync(-22));
    assert_eq!(out[0].duration_ns, Some(20));
    assert_eq!(out[0].meta, meta());
    // Truthless path: an identity-ambiguous gap emits Unknown but keeps
    // the submit-observed metadata (observed fact, not terminal truth).
    assert!(
        r.apply(Edge::Submit {
            id: 2,
            tfm_id: Some(7),
            ts_ns: 40,
            meta: meta(),
        })
        .is_empty()
    );
    let out = r.apply(Edge::Gap {
        id: 2,
        reason: GapReason::IdentityAmbiguous,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].terminal, Terminal::Unknown);
    assert_eq!(out[0].meta, meta());
    assert!(r.is_invalidated(2));
}
