// SPDX-License-Identifier: GPL-3.0-or-later
//! P1/P4 transform-evidence decisions (v0.5.0 Phase 1, Task A):
//! FIPS-bit validation, setkey-presence transitions, and the
//! known-vs-unknown flags distinction. Pure host decisions — the
//! BPF-side twins are pinned in `kryprobe-bpf-shared`.

use kryprobe_core::kcrypto::{
    FipsComplianceBit, FipsProofError, PINNED_FIPS_BITS, PinnedFipsBit, SetkeyPresence,
    TfmFlagsState, TfmMeta, TfmUnknownReason, kernel_family_of, prove_fips_bit,
};

#[test]
fn fips_bit_refuses_zero_and_multibit_values() {
    assert!(FipsComplianceBit::validate(0).is_err());
    assert!(FipsComplianceBit::validate(0b11).is_err());
    assert!(FipsComplianceBit::validate(0x0000_00f0).is_err());
    assert!(FipsComplianceBit::validate(u32::MAX).is_err());
}

#[test]
fn fips_bit_accepts_single_bits_and_applies() {
    for bit in [1u32, 0x20, 0x8000, 0x8000_0000] {
        let validated = FipsComplianceBit::validate(bit).expect("single bit validates");
        assert_eq!(validated.get(), bit);
        assert!(validated.applies(bit));
        assert!(validated.applies(bit | 0x1));
        assert!(!validated.applies(0));
        assert!(!validated.applies(bit.wrapping_sub(1) & !bit | (bit >> 1)));
    }
}

#[test]
fn fips_proof_accepts_only_the_pinned_bit_for_the_running_family() {
    // G3: env/shape alone never proves — the candidate must equal
    // the pinned bit for the running kernel family.
    let table = [PinnedFipsBit {
        kernel_family: "6.12",
        bit: 0x20,
        source: "test fixture (kernel headers, 6.12)",
    }];
    let proven = prove_fips_bit("6.12.0-243.el10.x86_64", 0x20, &table).expect("pinned match");
    assert!(proven.applies(0x21));
    assert!(!proven.applies(0x01));
    // Second target shape proves independently.
    let table7 = [PinnedFipsBit {
        kernel_family: "7.3",
        bit: 0x40,
        source: "test fixture (kernel headers, 7.3)",
    }];
    assert!(prove_fips_bit("7.3.1", 0x40, &table7).is_ok());
}

#[test]
fn fips_proof_refuses_unproven_candidates_without_echoing_identity() {
    let table = [PinnedFipsBit {
        kernel_family: "6.12",
        bit: 0x20,
        source: "test fixture (kernel headers, 6.12)",
    }];
    // Wrong family: no pin covers the running kernel.
    assert_eq!(
        prove_fips_bit("5.15.0-lts", 0x20, &table),
        Err(FipsProofError::UnprovenKernel)
    );
    // Right family, wrong bit: the pin names a different value.
    assert_eq!(
        prove_fips_bit("6.12.9", 0x40, &table),
        Err(FipsProofError::BitMismatch)
    );
    // Production table proves exactly the qualified pins (U-INT4:
    // CRYPTO_TFM_FIPS_COMPLIANCE 0x80000000 read from each
    // family's own kernel headers) — nothing else.
    assert!(prove_fips_bit(
        "5.14.0-741.22.1.el9_9.x86_64",
        0x80000000,
        PINNED_FIPS_BITS
    )
    .is_ok());
    assert!(prove_fips_bit(
        "6.12.0-264.16.1.el10_3.x86_64",
        0x80000000,
        PINNED_FIPS_BITS
    )
    .is_ok());
    assert!(prove_fips_bit("7.3.8-300.fc45.x86_64", 0x80000000, PINNED_FIPS_BITS).is_ok());
    assert_eq!(
        prove_fips_bit("6.12.0", 0x20, PINNED_FIPS_BITS),
        Err(FipsProofError::BitMismatch)
    );
    assert_eq!(
        prove_fips_bit("5.15.0-lts", 0x80000000, PINNED_FIPS_BITS),
        Err(FipsProofError::UnprovenKernel)
    );
    // Unparseable identity proves nothing.
    assert_eq!(
        prove_fips_bit("custom-kernel", 0x20, &table),
        Err(FipsProofError::UnprovenKernel)
    );
    // Shape refusals precede the table lookup.
    assert_eq!(
        prove_fips_bit("6.12.0", 0, &table),
        Err(FipsProofError::BadShape(
            FipsComplianceBit::validate(0).unwrap_err()
        ))
    );
    assert_eq!(
        prove_fips_bit("6.12.0", 0b11, &table),
        Err(FipsProofError::BadShape(
            FipsComplianceBit::validate(0b11).unwrap_err()
        ))
    );
    // Diagnostics never echo the running kernel identity spelling.
    let shown = FipsProofError::UnprovenKernel.to_string();
    assert!(!shown.contains("5.15"));
}

#[test]
fn kernel_family_extracts_major_minor_only() {
    assert_eq!(kernel_family_of("6.12.0-243.el10.x86_64"), Some("6.12"));
    assert_eq!(kernel_family_of("7.3.1"), Some("7.3"));
    assert_eq!(kernel_family_of("7.0.0-38-generic/boot-A"), Some("7.0"));
    assert_eq!(kernel_family_of("6.12"), Some("6.12"));
    assert_eq!(kernel_family_of("custom-kernel"), None);
    assert_eq!(kernel_family_of("6"), None);
    assert_eq!(kernel_family_of(""), None);
    assert_eq!(kernel_family_of(".12.0"), None);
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
