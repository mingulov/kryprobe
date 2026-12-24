// SPDX-License-Identifier: GPL-3.0-or-later
//! P1/P4 transform-evidence decisions (v0.5.0 Phase 1, Task A):
//! the kernel's FIPS mark, setkey-presence transitions, and the
//! known-vs-unknown flags distinction. Pure host decisions — the
//! BPF-side twins are pinned in `kryprobe-bpf-shared`.

use kryprobe_core::kcrypto::{SetkeyPresence, TfmFlagsState, TfmMeta, TfmUnknownReason};

#[test]
fn only_the_mark_of_the_running_kernel_says_fips() {
    let fips = |flags, driver| match TfmFlagsState::known(flags, driver) {
        TfmFlagsState::Known {
            flags: kept,
            fips_compliance,
        } => {
            assert_eq!(kept, flags, "the raw word stays");
            fips_compliance
        }
        other => panic!("{other:?}"),
    };
    // As read on Fedora 45 from an IPsec tunnel.
    assert_eq!(
        fips(0x8000_0001, "seqiv(rfc4106-gcm-aesni-avx)"),
        Some(true)
    );
    // The same tunnel on a kernel that does not mark.
    assert_eq!(fips(0x1, "seqiv(rfc4106-gcm-aesni-avx)"), None);
    // Red Hat marks nothing else, approved or not: no mark says nothing.
    assert_eq!(fips(0x1, "cbc-aes-aesni"), None);
    assert_eq!(fips(0, "sha256-lib"), None);
    // The bit has no known meaning on other transforms.
    assert_eq!(fips(0x8000_0000, "cbc-aes-aesni"), None);
    assert_eq!(fips(0x8000_0000, ""), None);
}

#[test]
fn known_zero_flags_are_distinct_from_unknown() {
    let known_zero = TfmFlagsState::Known {
        flags: 0,
        fips_compliance: Some(false),
    };
    assert_ne!(known_zero, TfmFlagsState::unknown_default());
    assert_eq!(known_zero.flags_value(), Some(0));
    assert_eq!(TfmFlagsState::unknown_default().flags_value(), None);
    assert_eq!(
        TfmFlagsState::unknown_default(),
        TfmFlagsState::Unknown(TfmUnknownReason::MissingLifetime)
    );
}

#[test]
fn unknown_reasons_have_stable_wire_names() {
    let cases = [
        (TfmUnknownReason::StaleAssociation, "stale_association"),
        (
            TfmUnknownReason::UnprovenAssociation,
            "unproven_association",
        ),
        (TfmUnknownReason::MissingLifetime, "missing_lifetime"),
        (TfmUnknownReason::Destroyed, "destroyed"),
        (TfmUnknownReason::Evicted, "evicted"),
        (TfmUnknownReason::LayoutUnavailable, "layout_unavailable"),
        (
            TfmUnknownReason::PreAttachAllocation,
            "pre_attach_allocation",
        ),
    ];
    for (reason, wire) in cases {
        assert_eq!(reason.wire_name(), wire);
        assert_eq!(TfmUnknownReason::from_wire_name(wire), Some(reason));
    }
    assert_eq!(TfmUnknownReason::from_wire_name("bogus"), None);
}

#[test]
fn setkey_presence_wire_names_round_trip() {
    let cases = [
        (SetkeyPresence::NoObservedSetkey, "no_observed_setkey"),
        (SetkeyPresence::Successful, "successful"),
        (SetkeyPresence::Failed, "failed"),
        (SetkeyPresence::PreAttach, "pre_attach"),
        (SetkeyPresence::Evicted, "evicted"),
        (SetkeyPresence::UnknownLifetime, "unknown_lifetime"),
    ];
    for (state, wire) in cases {
        assert_eq!(state.wire_name(), wire);
        assert_eq!(SetkeyPresence::from_wire_name(wire), Some(state));
    }
    assert_eq!(SetkeyPresence::from_wire_name("bogus"), None);
}

#[test]
fn setkey_presence_transitions_pin_rekey_semantics() {
    use SetkeyPresence::*;
    // First setkey success establishes presence; a later failed
    // rekey attempt changes no kernel state, so presence stays
    // Successful (the key from the success still stands).
    assert_eq!(NoObservedSetkey.next(true, true), Successful);
    assert_eq!(Successful.next(true, false), Successful);
    assert_eq!(Successful.next(true, true), Successful);
    // Failure with no prior success is observable failed presence.
    assert_eq!(NoObservedSetkey.next(true, false), Failed);
    assert_eq!(Failed.next(true, false), Failed);
    assert_eq!(Failed.next(true, true), Successful);
    // Pre-attach generations: a post-attach success proves the key;
    // a post-attach failure does NOT disprove a pre-attach key, so
    // the state stays PreAttach (unknown), never Failed.
    assert_eq!(PreAttach.next(true, true), Successful);
    assert_eq!(PreAttach.next(true, false), PreAttach);
    // setauthsize is not a setkey: never moves presence, in any state.
    for state in [
        NoObservedSetkey,
        Successful,
        Failed,
        PreAttach,
        Evicted,
        UnknownLifetime,
    ] {
        assert_eq!(state.next(false, true), state, "setauthsize ok {state:?}");
        assert_eq!(state.next(false, false), state, "setauthsize err {state:?}");
    }
    // Evicted/unknown never fabricated transitions.
    assert_eq!(Evicted.next(true, true), Evicted);
    assert_eq!(UnknownLifetime.next(true, false), UnknownLifetime);
}

#[test]
fn tfm_meta_carries_both_evidence_axes() {
    let meta = TfmMeta {
        flags: TfmFlagsState::Known {
            flags: 0x20,
            fips_compliance: Some(true),
        },
        setkey: SetkeyPresence::Successful,
    };
    assert_eq!(meta.flags.flags_value(), Some(0x20));
    assert_eq!(meta.setkey, SetkeyPresence::Successful);
}
