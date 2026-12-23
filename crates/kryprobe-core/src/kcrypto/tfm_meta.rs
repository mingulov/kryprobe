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
//! - The FIPS interpretation is "yes" or unknown, never "no": it
//!   repeats a mark that some kernels set on one kind of transform
//!   ([`FIPS_MARK`]), and a missing mark says nothing.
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

/// `CRYPTO_TFM_FIPS_COMPLIANCE`, which only Red Hat's kernels (RHEL,
/// CentOS Stream, Fedora) have. They set it when a `seqiv(...)` AEAD is
/// created: AES-GCM meets the FIPS rules only when the kernel makes the
/// nonce itself, as this template does for IPsec. No other transform is
/// marked, approved or not, and no mainline kernel uses the bit.
pub const FIPS_MARK: u32 = 0x8000_0000;

/// Allocation-time `crypto_tfm.crt_flags` evidence for one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TfmFlagsState {
    /// The word was read at allocation return for the bound
    /// generation. `fips_compliance` is `Some(true)` when the kernel
    /// marked the transform. `Some(false)` comes only from files of
    /// KryProbe 0.6 and earlier, where it means "not marked".
    Known {
        /// Verbatim allocation-time flags word (0 is measured).
        flags: u32,
        /// What the kernel says about FIPS, if anything.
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

    /// The state for a measured word of a transform of `driver`. The
    /// place of the mark identifies it, so that no kernel version or
    /// distribution has to be known.
    #[must_use]
    pub fn known(flags: u32, driver: &str) -> Self {
        let marked = flags & FIPS_MARK != 0 && driver.starts_with("seqiv(");
        Self::Known {
            flags,
            fips_compliance: marked.then_some(true),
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
