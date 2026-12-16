// SPDX-License-Identifier: GPL-3.0-or-later
//! Aggregate length evidence (v0.5.0 Phase 1, P2 + P3): the scalar
//! setkey key length and the AEAD `assoclen`/`cryptlen`/`authsize`
//! sums folded at encrypt/decrypt fexit, carried onto workload rows
//! as explicit known/partial/unknown states.
//!
//! Evidence semantics are fail-closed throughout:
//! - A measured length of 0 is KNOWN zero, never unknown (the
//!   zero-length AEAD controls pin this per lens).
//! - Unknown always names its coverage reason; queued observations
//!   (whose lengths the twin never reads) render
//!   [`LenUnknownReason::QueuedUnobserved`], never a guessed zero.
//! - A rekey with a distinct length leaves no single valid length
//!   ([`KeyLenUnknownReason::RekeyMixed`] — the stale state).
//! - Global outages (unresolved layout, unattached hooks/twins)
//!   blanket every row with the outage reason; layout wins when
//!   both are out (resolution precedes attachment).
//!
//! The derivation functions take plain scalars mirroring the
//! folded `VCtx` tail/head and `VKeyLen` words positionally, so
//! this core decision logic stays ABI-free and fully unit-tested;
//! the typed join (a future live-v4 wiring) passes the snapshot
//! words straight through.

/// Why one AEAD length lens reads unknown on a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LenUnknownReason {
    /// The P3 chase offsets never resolved on this kernel (no
    /// twin read ever landed — a global outage, not per-row).
    LayoutUnavailable,
    /// The AEAD `_len` twin programs never attached (global).
    TwinsMissing,
    /// At least one chase failed and no valid read landed (the
    /// sum is absent, not zero).
    ChaseUnreadable,
    /// The row holds only queued observations, whose lengths the
    /// twin never reads (tier-2 C5) — tail zeros are not data.
    QueuedUnobserved,
    /// The row holds no observations at all.
    NoObservations,
    /// Two or more distinct tag widths folded (authsize only):
    /// no single width is expressible.
    MixedAuthsize,
    /// The row is not an AEAD row (lengths do not apply).
    NotAead,
    /// The length join never ran for this row (pre-v4 assembly).
    NotJoined,
}

impl LenUnknownReason {
    /// Stable wire spelling (workload-report v4 + renders).
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::LayoutUnavailable => "layout_unavailable",
            Self::TwinsMissing => "twins_missing",
            Self::ChaseUnreadable => "chase_unreadable",
            Self::QueuedUnobserved => "queued_unobserved",
            Self::NoObservations => "no_observations",
            Self::MixedAuthsize => "mixed_authsize",
            Self::NotAead => "not_aead",
            Self::NotJoined => "not_joined",
        }
    }

    /// Parse a wire spelling; anything else refuses (`None`).
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        Some(match name {
            "layout_unavailable" => Self::LayoutUnavailable,
            "twins_missing" => Self::TwinsMissing,
            "chase_unreadable" => Self::ChaseUnreadable,
            "queued_unobserved" => Self::QueuedUnobserved,
            "no_observations" => Self::NoObservations,
            "mixed_authsize" => Self::MixedAuthsize,
            "not_aead" => Self::NotAead,
            "not_joined" => Self::NotJoined,
            _ => return None,
        })
    }
}

/// One AEAD length lens: a byte sum (or tag width) with its
/// provenance. Genuine zero stays `Known { bytes: 0 }` — unknown
/// is always explicit, never a defaulted zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LenState {
    /// Every observation folded a valid read; `bytes` is the
    /// exact sum (a tag width for authsize).
    Known {
        /// Exact folded sum (tag width for authsize).
        bytes: u64,
    },
    /// Some observations folded valid reads and some did not;
    /// `bytes` covers the valid subset only.
    Partial {
        /// Sum over the valid-read subset.
        bytes: u64,
        /// Observations without a valid read (chase failures
        /// plus queued observations).
        unknown_events: u64,
        /// Why the uncovered subset reads unknown (chase
        /// failures take precedence over queued).
        reason: LenUnknownReason,
    },
    /// No valid read landed; the reason is the coverage fact.
    Unknown(LenUnknownReason),
}

/// Per-row AEAD length evidence (P3): the three fexit-folded
/// lenses. Non-AEAD rows carry explicit
/// [`LenUnknownReason::NotAead`] on all three (inapplicable is a
/// state, never an omission).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AeadRowEvidence {
    /// Associated-data length evidence.
    pub assoclen: LenState,
    /// API input length evidence (decrypt inputs carry the tag
    /// inside — raw observed lengths, never pre-split).
    pub cryptlen: LenState,
    /// Tag-width evidence (a single width, or unknown).
    pub authsize: LenState,
}

impl AeadRowEvidence {
    /// The absent-evidence default (v2/v3 rows): the join never
    /// ran — distinct from every measured state.
    #[must_use]
    pub fn absent_default() -> Self {
        Self {
            assoclen: LenState::Unknown(LenUnknownReason::NotJoined),
            cryptlen: LenState::Unknown(LenUnknownReason::NotJoined),
            authsize: LenState::Unknown(LenUnknownReason::NotJoined),
        }
    }

    /// The non-AEAD row: lengths do not apply to this row, on all
    /// three lenses (inapplicable is a state, never an omission).
    #[must_use]
    pub fn not_aead() -> Self {
        Self {
            assoclen: LenState::Unknown(LenUnknownReason::NotAead),
            cryptlen: LenState::Unknown(LenUnknownReason::NotAead),
            authsize: LenState::Unknown(LenUnknownReason::NotAead),
        }
    }
}

/// Why a key length reads unknown for one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyLenUnknownReason {
    /// The P2 length offsets never resolved on this kernel
    /// (global outage).
    LayoutUnavailable,
    /// The setkey hook programs never attached (global).
    HookMissing,
    /// No setkey was observed for this identity.
    NoSetkey,
    /// Two distinct successful lengths were observed (rekey):
    /// no single length is valid (the stale state).
    RekeyMixed,
    /// The length join never ran for this row (pre-v4 assembly).
    NotJoined,
}

impl KeyLenUnknownReason {
    /// Stable wire spelling (workload-report v4 + renders).
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::LayoutUnavailable => "layout_unavailable",
            Self::HookMissing => "hook_missing",
            Self::NoSetkey => "no_setkey",
            Self::RekeyMixed => "rekey_mixed",
            Self::NotJoined => "not_joined",
        }
    }

    /// Parse a wire spelling; anything else refuses (`None`).
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        Some(match name {
            "layout_unavailable" => Self::LayoutUnavailable,
            "hook_missing" => Self::HookMissing,
            "no_setkey" => Self::NoSetkey,
            "rekey_mixed" => Self::RekeyMixed,
            "not_joined" => Self::NotJoined,
            _ => return None,
        })
    }
}

/// Scalar key-length evidence for one row (P2): the successful
/// (known), failed (errno), unavailable (unknown), and stale
/// (rekey-mixed unknown) states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyLenState {
    /// At least one setkey succeeded; `length` is the last
    /// successful length (the only length when unmixed).
    Known {
        /// Last successful key length.
        length: u32,
        /// Successful setkey observations.
        successes: u64,
        /// Failed setkey observations (history — a failure
        /// never erases the proven length).
        failures: u64,
    },
    /// Setkeys were observed but none ever succeeded.
    Failed {
        /// Native errno of the last failed setkey.
        errno: i32,
        /// Failed setkey observations.
        attempts: u64,
    },
    /// No usable length; the reason is the coverage fact.
    Unknown(KeyLenUnknownReason),
}

impl KeyLenState {
    /// The absent-evidence default (v2/v3 rows): the join never
    /// ran — distinct from every measured state.
    #[must_use]
    pub fn unknown_default() -> Self {
        Self::Unknown(KeyLenUnknownReason::NotJoined)
    }
}

/// Derive one byte-lens state from its folded words: `sum` and
/// `chase_unknown` are the lens's sum/unknown tally, `calls` and
/// `queued` the row head words. Valid reads exist when the sum is
/// positive (fence-dropped bytes still observed) or the counted
/// valid observations (`calls − queued − chase_unknown`) are
/// positive; queued observations join the unknown count (their
/// lengths were never read).
fn byte_lens(sum: u64, chase_unknown: u64, calls: u64, queued: u64) -> LenState {
    let unknown_events = chase_unknown.saturating_add(queued);
    let valid = sum > 0 || calls > queued.saturating_add(chase_unknown);
    let reason = if chase_unknown > 0 {
        LenUnknownReason::ChaseUnreadable
    } else {
        LenUnknownReason::QueuedUnobserved
    };
    match (valid, unknown_events) {
        (true, 0) => LenState::Known { bytes: sum },
        (true, _) => LenState::Partial {
            bytes: sum,
            unknown_events,
            reason,
        },
        (false, 0) => LenState::Unknown(LenUnknownReason::NoObservations),
        (false, _) => LenState::Unknown(reason),
    }
}

/// Derive the tag-width state from its folded words: mixed widths
/// have no single width; otherwise the known count proves valid
/// reads (a chased zero is verbatim data) and unknown chases plus
/// queued observations bound coverage.
fn width_lens(value: u32, mixed: u32, known: u64, chase_unknown: u64, queued: u64) -> LenState {
    if mixed != 0 {
        return LenState::Unknown(LenUnknownReason::MixedAuthsize);
    }
    let unknown_events = chase_unknown.saturating_add(queued);
    let reason = if chase_unknown > 0 {
        LenUnknownReason::ChaseUnreadable
    } else {
        LenUnknownReason::QueuedUnobserved
    };
    match (known > 0, unknown_events) {
        (true, 0) => LenState::Known {
            bytes: u64::from(value),
        },
        (true, _) => LenState::Partial {
            bytes: u64::from(value),
            unknown_events,
            reason,
        },
        (false, 0) => LenState::Unknown(LenUnknownReason::NoObservations),
        (false, _) => LenState::Unknown(reason),
    }
}

/// Derive per-row AEAD evidence from the folded `VCtx` words
/// (positional, same order as the tail + head declarations):
/// sums and unknown tallies per lens, the tag-width triple,
/// head `calls`/`queued`, the global P3 outage flags, the row's
/// AEAD-ness, and the twin-skip floor. Non-AEAD rows read
/// [`LenUnknownReason::NotAead`] on all three lenses (inapplicable
/// beats every outage — the row never needed the twins); global
/// outages blanket AEAD rows (layout first); otherwise each lens
/// derives independently.
///
/// `twin_drops` is the capture-wide twin chase/name skip count
/// (the twins' `KDROPS_CHASE` + `KDROPS_NAME` tallies): skips are
/// unattributed, so they join every lens's unknown count as a
/// floor — no row can claim `Known` over an unwitnessed fold
/// (fail-closed toward `Partial`/`Unknown`, reasoned
/// [`LenUnknownReason::ChaseUnreadable`: a twin skip is a twin-side
/// read failure, never a queued observation).
///
/// The twin adds exactly one `auth_known` or `auth_unknown` per
/// non-queued call. A lower total means its program did not run for
/// some calls (the kernel skipped it, or the closing fence refused it):
/// those join the unknown count the same way, so a length nobody read
/// never shows as a known zero.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn aead_evidence_from_fold(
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
    if !is_aead {
        return AeadRowEvidence::not_aead();
    }
    if !layout_ok {
        let unknown = LenState::Unknown(LenUnknownReason::LayoutUnavailable);
        return AeadRowEvidence {
            assoclen: unknown,
            cryptlen: unknown,
            authsize: unknown,
        };
    }
    if !twins_ok {
        let unknown = LenState::Unknown(LenUnknownReason::TwinsMissing);
        return AeadRowEvidence {
            assoclen: unknown,
            cryptlen: unknown,
            authsize: unknown,
        };
    }
    let observed = auth_known.saturating_add(auth_unknown);
    let unread = calls
        .saturating_sub(queued)
        .saturating_sub(observed)
        .max(twin_drops);
    AeadRowEvidence {
        assoclen: byte_lens(
            assoc_bytes,
            assoc_unknown.saturating_add(unread),
            calls,
            queued,
        ),
        cryptlen: byte_lens(
            crypt_bytes,
            crypt_unknown.saturating_add(unread),
            calls,
            queued,
        ),
        authsize: width_lens(
            auth_value,
            auth_mixed,
            auth_known,
            auth_unknown.saturating_add(unread),
            queued,
        ),
    }
}

/// Derive key-length evidence from the `VKeyLen` words
/// (positional): `present` tells a resident record from a map
/// miss, then the tallies, then the global P2 outage flags. A
/// resident-but-empty record is "no setkey observed" (no
/// observation folded); mixed success lengths have no single
/// valid length; successes establish the length whatever the
/// failure history.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn keylen_state_from_tallies(
    present: bool,
    success_obs: u64,
    failed_obs: u64,
    first_len: u32,
    last_len: u32,
    mixed: u32,
    last_status: i32,
    layout_ok: bool,
    hooks_ok: bool,
) -> KeyLenState {
    if !layout_ok {
        return KeyLenState::Unknown(KeyLenUnknownReason::LayoutUnavailable);
    }
    if !hooks_ok {
        return KeyLenState::Unknown(KeyLenUnknownReason::HookMissing);
    }
    if !present || (success_obs == 0 && failed_obs == 0) {
        return KeyLenState::Unknown(KeyLenUnknownReason::NoSetkey);
    }
    if mixed != 0 || (success_obs > 0 && first_len != last_len) {
        return KeyLenState::Unknown(KeyLenUnknownReason::RekeyMixed);
    }
    if success_obs > 0 {
        return KeyLenState::Known {
            length: last_len,
            successes: success_obs,
            failures: failed_obs,
        };
    }
    KeyLenState::Failed {
        errno: last_status,
        attempts: failed_obs,
    }
}
