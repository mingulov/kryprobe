// SPDX-License-Identifier: GPL-3.0-or-later
//! Transform-evidence metadata (v0.5.0 Phase 1, P1 + P4): the
//! allocation-time `crypto_tfm.crt_flags` word (including the
//! FIPS-compliance interpretation) and per-transform setkey
//! presence, carried onto operation rows ONLY through a proven
//! transform association (tracker generation binding at submit).
//!
//! Evidence semantics are fail-closed throughout:
//! - A measured flags word of 0 is KNOWN zero, never unknown.
//! - Unknown always names its coverage reason; a stale or unproven
//!   association renders unknown, never a guessed word.
//! - The FIPS-compliance bit is validated per target kernel
//!   (single-bit proof); the raw word is captured regardless, and
//!   the compliance interpretation stays unknown until a bit for
//!   the target kernel is validated — never assumed.
//! - Setkey presence distinguishes no-observed / successful /
//!   failed / pre-attach / evicted / unknown-lifetime. A failed
//!   rekey attempt never erases a proven successful keying (the
//!   kernel state is unchanged by the failure), and a failure on a
//!   pre-attach transform never disproves a pre-attach key.

/// Why a flags word is unknown for one operation row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TfmUnknownReason {
    /// The binding generation went ambiguous (its end or identity
    /// is no longer exactly known) before the association was used.
    StaleAssociation,
    /// No generation bound the operation's transform (unreadable
    /// request link, or the admission refused).
    UnprovenAssociation,
    /// No lifetime evidence exists for the transform at all.
    MissingLifetime,
    /// The bound lifetime was destroyed (proved final-free) before
    /// the operation; the association is dead.
    Destroyed,
    /// The lifetime's retained history was evicted past its bound.
    Evicted,
    /// The alloc-time flags read was unavailable on this kernel
    /// (layout/member unproven) for an alloc-observed transform.
    LayoutUnavailable,
    /// The transform was allocated before attachment, so its
    /// allocation-time flags were never observed.
    PreAttachAllocation,
}

impl TfmUnknownReason {
    /// Stable wire spelling (workload-report v4 + renders).
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::StaleAssociation => "stale_association",
            Self::UnprovenAssociation => "unproven_association",
            Self::MissingLifetime => "missing_lifetime",
            Self::Destroyed => "destroyed",
            Self::Evicted => "evicted",
            Self::LayoutUnavailable => "layout_unavailable",
            Self::PreAttachAllocation => "pre_attach_allocation",
        }
    }

    /// Parse a wire spelling; anything else refuses (`None`).
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        Some(match name {
            "stale_association" => Self::StaleAssociation,
            "unproven_association" => Self::UnprovenAssociation,
            "missing_lifetime" => Self::MissingLifetime,
            "destroyed" => Self::Destroyed,
            "evicted" => Self::Evicted,
            "layout_unavailable" => Self::LayoutUnavailable,
            "pre_attach_allocation" => Self::PreAttachAllocation,
            _ => return None,
        })
    }
}

/// Allocation-time `crypto_tfm.crt_flags` evidence for one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TfmFlagsState {
    /// The word was read at allocation return for the bound
    /// generation. `fips_compliance` is `Some` only when a
    /// single-bit FIPS-compliance definition was validated for
    /// the target kernel; `None` keeps the raw word known while
    /// the compliance interpretation stays unknown.
    Known {
        /// Verbatim allocation-time flags word (0 is measured).
        flags: u32,
        /// FIPS-compliance bit interpretation, when validated.
        fips_compliance: Option<bool>,
    },
    /// No proven flags word; the reason is the coverage fact.
    Unknown(TfmUnknownReason),
}

impl TfmFlagsState {
    /// The absent-evidence default (v2/v3 rows, unbound rows):
    /// unknown for missing lifetime evidence — distinct from a
    /// measured zero word.
    #[must_use]
    pub fn unknown_default() -> Self {
        Self::Unknown(TfmUnknownReason::MissingLifetime)
    }

    /// The measured word when known (`Some(0)` is a real zero).
    #[must_use]
    pub fn flags_value(self) -> Option<u32> {
        match self {
            Self::Known { flags, .. } => Some(flags),
            Self::Unknown(_) => None,
        }
    }

    /// Build the known state for a measured word under an optional
    /// target-validated FIPS bit.
    #[must_use]
    pub fn known(flags: u32, fips_bit: Option<FipsComplianceBit>) -> Self {
        Self::Known {
            flags,
            fips_compliance: fips_bit.map(|bit| bit.applies(flags)),
        }
    }
}

/// Per-transform setkey-presence state (P4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetkeyPresence {
    /// Allocation was observed; no setkey has joined yet.
    NoObservedSetkey,
    /// A setkey succeeded on this lifetime (sticky: a later failed
    /// rekey attempt does not unset the key the kernel kept).
    Successful,
    /// Setkey attempts joined; none ever succeeded.
    Failed,
    /// The transform predates attachment (creation unobserved):
    /// whether a key was set before attachment is unknown until a
    /// post-attach success proves one.
    PreAttach,
    /// The lifetime's retained state was evicted past its bound.
    Evicted,
    /// Lifetime evidence is missing or unproven for this row.
    UnknownLifetime,
}

impl SetkeyPresence {
    /// Stable wire spelling (workload-report v4 + renders).
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::NoObservedSetkey => "no_observed_setkey",
            Self::Successful => "successful",
            Self::Failed => "failed",
            Self::PreAttach => "pre_attach",
            Self::Evicted => "evicted",
            Self::UnknownLifetime => "unknown_lifetime",
        }
    }

    /// Parse a wire spelling; anything else refuses (`None`).
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        Some(match name {
            "no_observed_setkey" => Self::NoObservedSetkey,
            "successful" => Self::Successful,
            "failed" => Self::Failed,
            "pre_attach" => Self::PreAttach,
            "evicted" => Self::Evicted,
            "unknown_lifetime" => Self::UnknownLifetime,
            _ => return None,
        })
    }

    /// Next presence state after one joined configuration attempt.
    /// `is_setkey` is false for setauthsize (never moves presence);
    /// `success` is the attempt's errno verdict (0 = success).
    #[must_use]
    pub fn next(self, is_setkey: bool, success: bool) -> Self {
        if !is_setkey {
            return self;
        }
        match self {
            // Sticky: a proven key stands until the lifetime ends.
            Self::Successful => Self::Successful,
            Self::Evicted | Self::UnknownLifetime => self,
            _ if success => Self::Successful,
            // A post-attach failure cannot disprove a pre-attach key.
            Self::PreAttach => Self::PreAttach,
            Self::NoObservedSetkey | Self::Failed => Self::Failed,
        }
    }
}

/// Transform evidence pinned onto one operation at submit: the
/// allocation-time flags state and the setkey-presence state of
/// the generation bound by the submit's transform link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TfmMeta {
    /// Allocation-time flags evidence.
    pub flags: TfmFlagsState,
    /// Setkey-presence state at submit.
    pub setkey: SetkeyPresence,
}

/// A FIPS-compliance bit definition validated for ONE target
/// kernel: exactly one bit set. The bit value itself comes from
/// the target kernel's headers at qualification time — this type
/// proves the shape (nonzero single bit) and nothing more; an
/// unvalidated or assumed bit never reaches here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FipsComplianceBit(u32);

impl FipsComplianceBit {
    /// Validate a candidate bit definition: refuses 0 and any
    /// multi-bit mask.
    pub fn validate(bit: u32) -> Result<Self, FipsBitError> {
        if bit == 0 {
            return Err(FipsBitError::Zero);
        }
        if bit & bit.wrapping_sub(1) != 0 {
            return Err(FipsBitError::MultipleBits);
        }
        Ok(Self(bit))
    }

    /// The validated bit mask.
    #[must_use]
    pub fn get(self) -> u32 {
        self.0
    }

    /// Whether `flags` carries the validated compliance bit.
    #[must_use]
    pub fn applies(self, flags: u32) -> bool {
        flags & self.0 != 0
    }
}

/// Why a FIPS-bit candidate refused validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FipsBitError {
    /// The bit mask was 0 (no bit defined).
    Zero,
    /// More than one bit set (not a single-bit definition).
    MultipleBits,
}

impl std::fmt::Display for FipsBitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Zero => write!(f, "FIPS-compliance bit is zero"),
            Self::MultipleBits => write!(f, "FIPS-compliance bit sets multiple bits"),
        }
    }
}

impl std::error::Error for FipsBitError {}
