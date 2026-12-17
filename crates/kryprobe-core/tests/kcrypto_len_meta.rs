// SPDX-License-Identifier: GPL-3.0-or-later
//! v0.5.0 P2/P3 aggregate length-evidence suite (Task B): wire-name
//! tables, absent defaults, measured-zero discipline, and the full
//! fold→evidence derivation tables (known / partial / unknown with
//! named reasons, queued-only rows, mixed tag widths, rekey-mixed
//! key lengths, global layout/hook outages).

use kryprobe_core::kcrypto::{
    AeadRowEvidence, KeyLenState, KeyLenUnknownReason, LenState, LenUnknownReason,
    aead_evidence_from_fold, keylen_state_from_tallies,
};

// Wire tables ---------------------------------------------------------

#[test]
fn len_reason_wire_names_round_trip() {
    for (reason, name) in [
        (LenUnknownReason::LayoutUnavailable, "layout_unavailable"),
        (LenUnknownReason::TwinsMissing, "twins_missing"),
        (LenUnknownReason::ChaseUnreadable, "chase_unreadable"),
        (LenUnknownReason::QueuedUnobserved, "queued_unobserved"),
        (LenUnknownReason::NoObservations, "no_observations"),
        (LenUnknownReason::MixedAuthsize, "mixed_authsize"),
        (LenUnknownReason::NotAead, "not_aead"),
        (LenUnknownReason::NotJoined, "not_joined"),
    ] {
        assert_eq!(reason.wire_name(), name);
        assert_eq!(LenUnknownReason::from_wire_name(name), Some(reason));
    }
    assert_eq!(LenUnknownReason::from_wire_name("bogus"), None);
    assert_eq!(LenUnknownReason::from_wire_name(""), None);
}

#[test]
fn keylen_reason_wire_names_round_trip() {
    for (reason, name) in [
        (KeyLenUnknownReason::LayoutUnavailable, "layout_unavailable"),
        (KeyLenUnknownReason::HookMissing, "hook_missing"),
        (KeyLenUnknownReason::NoSetkey, "no_setkey"),
        (KeyLenUnknownReason::RekeyMixed, "rekey_mixed"),
        (KeyLenUnknownReason::NotJoined, "not_joined"),
    ] {
        assert_eq!(reason.wire_name(), name);
        assert_eq!(KeyLenUnknownReason::from_wire_name(name), Some(reason));
    }
    assert_eq!(KeyLenUnknownReason::from_wire_name("bogus"), None);
}

// Absent defaults ------------------------------------------------------

#[test]
fn absent_defaults_are_explicit_unknowns() {
    let absent = AeadRowEvidence::absent_default();
    assert_eq!(
        absent,
        AeadRowEvidence {
            assoclen: LenState::Unknown(LenUnknownReason::NotJoined),
            cryptlen: LenState::Unknown(LenUnknownReason::NotJoined),
            authsize: LenState::Unknown(LenUnknownReason::NotJoined),
        }
    );
    assert_eq!(
        KeyLenState::unknown_default(),
        KeyLenState::Unknown(KeyLenUnknownReason::NotJoined)
    );
    // Distinct from every measured state (incl. measured zero).
    assert_ne!(absent.assoclen, LenState::Known { bytes: 0 });
    assert_ne!(
        KeyLenState::unknown_default(),
        KeyLenState::Known {
            length: 0,
            successes: 1,
            failures: 0
        }
    );
}

// AEAD fold derivation --------------------------------------------------
//
// `aead_evidence_from_fold` inputs mirror the folded `VCtx` tail +
// head words positionally: (assoc_bytes, assoc_unknown,
// crypt_bytes, crypt_unknown, auth_value, auth_mixed, auth_known,
// auth_unknown, calls, queued, layout_ok, twins_ok, is_aead,
// twin_drops).

#[allow(clippy::too_many_arguments)]
fn derive(
    assoc_bytes: u64,
    assoc_unknown: u64,
    crypt_bytes: u64,
    crypt_unknown: u64,
    auth_value: u32,
    auth_mixed: u32,
    auth_known: u64,
    auth_unknown: u64,
    calls: u64,
    queued: u64,
) -> AeadRowEvidence {
    derive_full(
        assoc_bytes,
        assoc_unknown,
        crypt_bytes,
        crypt_unknown,
        auth_value,
        auth_mixed,
        auth_known,
        auth_unknown,
        calls,
        queued,
        true,
        true,
        true,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn derive_full(
    assoc_bytes: u64,
    assoc_unknown: u64,
    crypt_bytes: u64,
    crypt_unknown: u64,
    auth_value: u32,
    auth_mixed: u32,
    auth_known: u64,
    auth_unknown: u64,
    calls: u64,
    queued: u64,
    layout_ok: bool,
    twins_ok: bool,
    is_aead: bool,
    twin_drops: u64,
) -> AeadRowEvidence {
    aead_evidence_from_fold(
        assoc_bytes,
        assoc_unknown,
        crypt_bytes,
        crypt_unknown,
        auth_value,
        auth_mixed,
        auth_known,
        auth_unknown,
        calls,
        queued,
        layout_ok,
        twins_ok,
        is_aead,
        twin_drops,
    )
}

#[test]
fn full_coverage_fold_is_known() {
    let ev = derive(100, 0, 1120, 0, 16, 0, 5, 0, 5, 0);
    assert_eq!(ev.assoclen, LenState::Known { bytes: 100 });
    assert_eq!(ev.cryptlen, LenState::Known { bytes: 1120 });
    assert_eq!(ev.authsize, LenState::Known { bytes: 16 });
}

#[test]
fn genuine_zero_sums_stay_known_zero() {
    // Zero-length AEAD controls: every chase valid, every length
    // zero — Known(0), never unknown, never partial.
    let ev = derive(0, 0, 0, 0, 0, 0, 3, 0, 3, 0);
    assert_eq!(ev.assoclen, LenState::Known { bytes: 0 });
    assert_eq!(ev.cryptlen, LenState::Known { bytes: 0 });
    assert_eq!(ev.authsize, LenState::Known { bytes: 0 });
}

/// The length program did not run for some or all calls: the sums hold
/// what it did read, and the rest is unknown instead of zero.
#[test]
fn calls_without_a_length_observation_are_unknown_not_zero() {
    let none = derive(0, 0, 0, 0, 0, 0, 0, 0, 1, 0);
    let unread = LenState::Unknown(LenUnknownReason::ChaseUnreadable);
    assert_eq!(
        (none.assoclen, none.cryptlen, none.authsize),
        (unread, unread, unread)
    );
    let one_of_two = derive(16, 0, 4096, 0, 16, 0, 1, 0, 2, 0);
    for (lens, bytes) in [
        (one_of_two.assoclen, 16),
        (one_of_two.cryptlen, 4096),
        (one_of_two.authsize, 16),
    ] {
        assert_eq!(
            lens,
            LenState::Partial {
                bytes,
                unknown_events: 1,
                reason: LenUnknownReason::ChaseUnreadable,
            }
        );
    }
}

#[test]
fn unreadable_chases_degrade_to_partial_then_unknown() {
    // Some valid reads + some chase failures: partial sums with
    // the exact unknown-event count.
    let ev = derive(100, 2, 1120, 0, 16, 0, 7, 0, 7, 0);
    assert_eq!(
        ev.assoclen,
        LenState::Partial {
            bytes: 100,
            unknown_events: 2,
            reason: LenUnknownReason::ChaseUnreadable,
        }
    );
    assert_eq!(ev.cryptlen, LenState::Known { bytes: 1120 });
    // No valid reads at all: full unknown (the sum is absent).
    let ev = derive(0, 4, 0, 4, 0, 0, 0, 4, 4, 0);
    assert_eq!(
        ev.assoclen,
        LenState::Unknown(LenUnknownReason::ChaseUnreadable)
    );
    assert_eq!(
        ev.cryptlen,
        LenState::Unknown(LenUnknownReason::ChaseUnreadable)
    );
    assert_eq!(
        ev.authsize,
        LenState::Unknown(LenUnknownReason::ChaseUnreadable)
    );
}

#[test]
fn queued_observations_carry_no_lengths() {
    // Queued-only row: the twin folds nothing on the queued path
    // (tier-2 C5), so the tail zeros are NOT genuine zeros.
    let ev = derive(0, 0, 0, 0, 0, 0, 0, 0, 3, 3);
    assert_eq!(
        ev.assoclen,
        LenState::Unknown(LenUnknownReason::QueuedUnobserved)
    );
    assert_eq!(
        ev.cryptlen,
        LenState::Unknown(LenUnknownReason::QueuedUnobserved)
    );
    assert_eq!(
        ev.authsize,
        LenState::Unknown(LenUnknownReason::QueuedUnobserved)
    );
    // Mixed ok + queued: partial (queued observations join the
    // unknown count; chase failures take reason precedence).
    let ev = derive(100, 0, 1120, 0, 16, 0, 5, 0, 7, 2);
    assert_eq!(
        ev.assoclen,
        LenState::Partial {
            bytes: 100,
            unknown_events: 2,
            reason: LenUnknownReason::QueuedUnobserved,
        }
    );
    let ev = derive(100, 1, 1120, 0, 16, 0, 5, 0, 7, 2);
    assert_eq!(
        ev.assoclen,
        LenState::Partial {
            bytes: 100,
            unknown_events: 3,
            reason: LenUnknownReason::ChaseUnreadable,
        }
    );
}

#[test]
fn empty_rows_read_no_observations() {
    let ev = derive(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    assert_eq!(
        ev.assoclen,
        LenState::Unknown(LenUnknownReason::NoObservations)
    );
    assert_eq!(
        ev.cryptlen,
        LenState::Unknown(LenUnknownReason::NoObservations)
    );
    assert_eq!(
        ev.authsize,
        LenState::Unknown(LenUnknownReason::NoObservations)
    );
}

#[test]
fn fence_dropped_bytes_stay_known_sums() {
    // calls == 0 with real tail sums (main-leg fence drops while
    // the twin admitted): the bytes were observed — Known claims
    // only the sum, never a count.
    let ev = derive(100, 0, 1120, 0, 16, 0, 2, 0, 0, 0);
    assert_eq!(ev.assoclen, LenState::Known { bytes: 100 });
    assert_eq!(ev.cryptlen, LenState::Known { bytes: 1120 });
    assert_eq!(ev.authsize, LenState::Known { bytes: 16 });
    // The same with lengths that were read and are zero.
    let ev = derive(0, 0, 0, 0, 0, 0, 1, 0, 0, 0);
    assert_eq!(ev.assoclen, LenState::Known { bytes: 0 });
    assert_eq!(ev.cryptlen, LenState::Known { bytes: 0 });
}

#[test]
fn mixed_tag_widths_have_no_single_width() {
    // Two distinct widths folded: no single width is expressible
    // (the folded value word is unusable by construction).
    let ev = derive(100, 0, 1120, 0, 0, 1, 5, 0, 5, 0);
    assert_eq!(
        ev.authsize,
        LenState::Unknown(LenUnknownReason::MixedAuthsize)
    );
    // The byte lenses are unaffected by width mixing.
    assert_eq!(ev.assoclen, LenState::Known { bytes: 100 });
    assert_eq!(ev.cryptlen, LenState::Known { bytes: 1120 });
}

#[test]
fn global_outages_blanket_every_lens() {
    let layout_out = derive_full(100, 0, 1120, 0, 16, 0, 5, 0, 5, 0, false, true, true, 0);
    assert_eq!(
        layout_out.assoclen,
        LenState::Unknown(LenUnknownReason::LayoutUnavailable)
    );
    assert_eq!(
        layout_out.cryptlen,
        LenState::Unknown(LenUnknownReason::LayoutUnavailable)
    );
    assert_eq!(
        layout_out.authsize,
        LenState::Unknown(LenUnknownReason::LayoutUnavailable)
    );
    let twins_out = derive_full(100, 0, 1120, 0, 16, 0, 5, 0, 5, 0, true, false, true, 0);
    assert_eq!(
        twins_out.assoclen,
        LenState::Unknown(LenUnknownReason::TwinsMissing)
    );
    // Layout outage wins when both are out (resolution precedes
    // attachment).
    let both_out = derive_full(100, 0, 1120, 0, 16, 0, 5, 0, 5, 0, false, false, true, 0);
    assert_eq!(
        both_out.assoclen,
        LenState::Unknown(LenUnknownReason::LayoutUnavailable)
    );
}

#[test]
fn twin_skips_forbid_exact_known() {
    // I-2: twin skips are unattributed, so the capture-wide skip
    // count floors every lens's unknown tally — a fully folded
    // zero-sum row with 3 counted calls and 3 twin skips must not
    // read Known (the zeros are unwitnessed).
    let ev = derive_full(0, 0, 0, 0, 0, 0, 0, 0, 3, 0, true, true, true, 3);
    assert_eq!(
        ev.assoclen,
        LenState::Unknown(LenUnknownReason::ChaseUnreadable)
    );
    assert_eq!(
        ev.cryptlen,
        LenState::Unknown(LenUnknownReason::ChaseUnreadable)
    );
    assert_eq!(
        ev.authsize,
        LenState::Unknown(LenUnknownReason::ChaseUnreadable)
    );
    // A partial floor degrades to Partial (the valid subset sum
    // stands, the skips join the unknown count — never queued).
    let ev = derive_full(100, 0, 1120, 0, 16, 0, 6, 0, 7, 0, true, true, true, 1);
    assert_eq!(
        ev.assoclen,
        LenState::Partial {
            bytes: 100,
            unknown_events: 1,
            reason: LenUnknownReason::ChaseUnreadable,
        }
    );
    assert_eq!(
        ev.cryptlen,
        LenState::Partial {
            bytes: 1120,
            unknown_events: 1,
            reason: LenUnknownReason::ChaseUnreadable,
        }
    );
    assert_eq!(
        ev.authsize,
        LenState::Partial {
            bytes: 16,
            unknown_events: 1,
            reason: LenUnknownReason::ChaseUnreadable,
        }
    );
}

#[test]
fn non_aead_rows_read_not_aead_on_all_lenses() {
    // M-3: a non-AEAD row pins Unknown(NotAead) on all three
    // lenses — even over a full-coverage fold, and even under a
    // global outage (inapplicable beats outage: the row never
    // needed the twins).
    let not_aead = LenState::Unknown(LenUnknownReason::NotAead);
    let ev = derive_full(100, 0, 1120, 0, 16, 0, 5, 0, 5, 0, true, true, false, 0);
    assert_eq!(ev.assoclen, not_aead);
    assert_eq!(ev.cryptlen, not_aead);
    assert_eq!(ev.authsize, not_aead);
    let ev = derive_full(100, 0, 1120, 0, 16, 0, 5, 0, 5, 0, false, false, false, 0);
    assert_eq!(ev.assoclen, not_aead);
    assert_eq!(ev.cryptlen, not_aead);
    assert_eq!(ev.authsize, not_aead);
    assert_eq!(AeadRowEvidence::not_aead(), ev);
}

// Key-length tallies derivation ------------------------------------------
//
// `keylen_state_from_tallies` inputs mirror `VKeyLen` positionally:
// (present, success_obs, failed_obs, first_len, last_len, mixed,
// last_status, layout_ok, hooks_ok).

#[allow(clippy::too_many_arguments)]
fn keylen(
    present: bool,
    success_obs: u64,
    failed_obs: u64,
    first_len: u32,
    last_len: u32,
    mixed: u32,
    last_status: i32,
) -> KeyLenState {
    keylen_state_from_tallies(
        present,
        success_obs,
        failed_obs,
        first_len,
        last_len,
        mixed,
        last_status,
        true,
        true,
    )
}

#[test]
fn successful_setkey_is_known() {
    let state = keylen(true, 2, 0, 32, 32, 0, 0);
    assert_eq!(
        state,
        KeyLenState::Known {
            length: 32,
            successes: 2,
            failures: 0,
        }
    );
    // A success establishes the length; historical failures ride
    // along as a count (never erase the proven length).
    let state = keylen(true, 1, 3, 16, 16, 0, -22);
    assert_eq!(
        state,
        KeyLenState::Known {
            length: 16,
            successes: 1,
            failures: 3,
        }
    );
}

#[test]
fn failed_only_setkey_keeps_errno() {
    let state = keylen(true, 0, 2, 0, 0, 0, -22);
    assert_eq!(
        state,
        KeyLenState::Failed {
            errno: -22,
            attempts: 2,
        }
    );
}

#[test]
fn rekey_mixed_lengths_have_no_single_length() {
    // Two distinct successful lengths (rekey): no single length
    // is valid for the identity (the stale state).
    let state = keylen(true, 3, 0, 16, 32, 1, 0);
    assert_eq!(state, KeyLenState::Unknown(KeyLenUnknownReason::RekeyMixed));
}

#[test]
fn absent_or_empty_setkey_is_no_setkey() {
    assert_eq!(
        keylen(false, 0, 0, 0, 0, 0, 0),
        KeyLenState::Unknown(KeyLenUnknownReason::NoSetkey)
    );
    // A resident-but-empty record (insert raced, no observation
    // folded yet) is equally "no setkey observed".
    assert_eq!(
        keylen(true, 0, 0, 0, 0, 0, 0),
        KeyLenState::Unknown(KeyLenUnknownReason::NoSetkey)
    );
}

#[test]
fn keylen_global_outages() {
    let layout_out = keylen_state_from_tallies(true, 2, 0, 32, 32, 0, 0, false, true);
    assert_eq!(
        layout_out,
        KeyLenState::Unknown(KeyLenUnknownReason::LayoutUnavailable)
    );
    let hooks_out = keylen_state_from_tallies(true, 2, 0, 32, 32, 0, 0, true, false);
    assert_eq!(
        hooks_out,
        KeyLenState::Unknown(KeyLenUnknownReason::HookMissing)
    );
    // Layout outage wins when both are out.
    let both_out = keylen_state_from_tallies(true, 2, 0, 32, 32, 0, 0, false, false);
    assert_eq!(
        both_out,
        KeyLenState::Unknown(KeyLenUnknownReason::LayoutUnavailable)
    );
}
