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

/// One pinned per-target-kernel FIPS-compliance bit definition
/// (Task G3): the single-bit mask for one kernel family
/// (`"major.minor"`), qualified from that kernel's headers at
/// pinning time. `source` cites the qualification evidence; a pin
/// without a source is a guess and must never land here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PinnedFipsBit {
    /// Kernel family the pin covers (`"major.minor"`).
    pub kernel_family: &'static str,
    /// Proven single-bit mask on that family.
    pub bit: u32,
    /// Qualification citation (kernel headers / BTF survey record).
    pub source: &'static str,
}

/// Production pinned table (Task G3, qualified at U-INT4).
/// One entry per tested target family, each read from that
/// family's own kernel headers (`CRYPTO_TFM_FIPS_COMPLIANCE` in
/// `include/linux/crypto.h`): `#define` flag values never appear
/// in BTF, so no BTF-derived proof exists for the value itself
/// (BTF proves the `crt_flags` member shape at arm; the table
/// proves the value). Families without an entry refuse as
/// unproven — fail-closed. Never guess a pin here: a pin without
/// a header citation must not land.
pub const PINNED_FIPS_BITS: &[PinnedFipsBit] = &[
    PinnedFipsBit {
        kernel_family: "5.14",
        bit: 0x80000000,
        source: "Rocky 9 kernel-devel-5.14.0-741.22.1.el9_9 \
                 include/linux/crypto.h:155",
    },
    PinnedFipsBit {
        kernel_family: "6.12",
        bit: 0x80000000,
        source: "kernel-devel-6.12.0-264.16.1.el10_3 \
                 include/linux/crypto.h:138 (in-guest)",
    },
    PinnedFipsBit {
        kernel_family: "7.3",
        bit: 0x80000000,
        source: "kernel-devel 7.3.8-300.fc45 \
                 include/linux/crypto.h:155",
    },
];

/// Why a FIPS-bit candidate refused per-target proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FipsProofError {
    /// The candidate is not a single-bit mask (shape refusal).
    BadShape(FipsBitError),
    /// No pin covers the running kernel family (or the identity
    /// carries no parseable family).
    UnprovenKernel,
    /// A pin covers the family but names a different bit.
    BitMismatch,
}

impl std::fmt::Display for FipsProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadShape(err) => write!(f, "FIPS-compliance bit unproven: {err}"),
            Self::UnprovenKernel => {
                write!(
                    f,
                    "FIPS-compliance bit unproven for the running kernel family"
                )
            }
            Self::BitMismatch => {
                write!(
                    f,
                    "FIPS-compliance bit differs from the pinned per-kernel bit"
                )
            }
        }
    }
}

impl std::error::Error for FipsProofError {}

/// The `"major.minor"` family of a kernel identity string
/// (`"6.12.0-243.el10.x86_64"` -> `"6.12"`), or `None` when the
/// leading dotted numerics do not parse as two numeric parts.
#[must_use]
pub fn kernel_family_of(kernel_identity: &str) -> Option<&str> {
    let head: String = kernel_identity
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = head.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if major.is_empty() || minor.is_empty() {
        return None;
    }
    if !major.bytes().all(|b| b.is_ascii_digit()) || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // The family is a prefix of the identity (major + '.' + minor).
    let len = major.len() + 1 + minor.len();
    kernel_identity.get(..len)
}

/// Per-target proof (Task G3): a candidate bit proves only when
/// it is a valid single bit AND equals the pinned bit for the
/// running kernel family. Shape-valid but unpinned candidates
/// refuse — env-supplied trust alone never interprets compliance.
pub fn prove_fips_bit(
    kernel_identity: &str,
    candidate: u32,
    table: &[PinnedFipsBit],
) -> Result<FipsComplianceBit, FipsProofError> {
    let validated = FipsComplianceBit::validate(candidate).map_err(FipsProofError::BadShape)?;
    let Some(family) = kernel_family_of(kernel_identity) else {
        return Err(FipsProofError::UnprovenKernel);
    };
    for pin in table {
        if pin.kernel_family == family {
            return if pin.bit == candidate {
                Ok(validated)
            } else {
                Err(FipsProofError::BitMismatch)
            };
        }
    }
    Err(FipsProofError::UnprovenKernel)
}
