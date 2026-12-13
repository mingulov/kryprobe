// SPDX-License-Identifier: GPL-3.0-or-later
//! Lifecycle-backed v4 evidence producer (v0.5.0 Phase 1 round 2,
//! tier-2 finding T2): the submit-pinned [`TfmMeta`] a decoded
//! lifecycle observation carries (allocation-time flags word +
//! setkey-presence state of the generation bound at submit) enters
//! versioned workload-report-v4 output through this path — never
//! guessed onto aggregate rows that lack a proven transform
//! association.
//!
//! Evidence semantics mirror the lifecycle backend projection
//! exactly (the coherence rules in
//! `kryprobe-privilege`'s `parse_lifecycle_envelope`): a known
//! state word carries its measured word (0 included, never
//! unknown); an unknown-reason word carries no word; a null triple
//! is an unbound submit (unknown with the named
//! `unproven_association` reason — never a fabricated word);
//! anything incoherent refuses typed and input-free.

use super::model::ReportRowInput;
use kryprobe_core::evidence::NativeObservation;
use kryprobe_core::evidence::payload_keys as K;
use kryprobe_core::kcrypto::{SetkeyPresence, TfmFlagsState, TfmMeta, TfmUnknownReason};
use std::collections::BTreeMap;

/// Accounting key of one report row (`ContextIdentity::accounting_key`):
/// the caller-established pairing between one lifecycle observation
/// and the assembly row its generation-bound operation belongs to.
/// The producer never guesses this association — pairings the
/// caller cannot prove stay out of the map, and their rows keep the
/// explicit unknown defaults.
pub type LifecycleEvidenceKey = (u64, u64, u32, u32, u64);

/// Typed extraction refusal. Diagnostics are static: they name the
/// rule, never input bytes (offered words are untrusted input).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleEvidenceError {
    /// The three evidence words contradict each other (known state
    /// without its word, a word beside an unknown reason, or a
    /// setkey word with no flags state).
    Incoherent,
    /// `tfm_flags` is present but not a `u32` word (or null).
    BadFlagsWord,
    /// `tfm_flags_state` is present but outside the closed
    /// known/reason vocabulary (or null).
    BadStateWord,
    /// `setkey_presence` is present but outside the closed
    /// presence vocabulary (or null).
    BadSetkeyWord,
    /// Two lifecycle observations claim one row key (the pairing
    /// would silently pick a winner — refused instead).
    DuplicateKey,
}

impl std::fmt::Display for LifecycleEvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Incoherent => {
                write!(f, "lifecycle transform evidence is incoherent")
            }
            Self::BadFlagsWord => write!(f, "lifecycle tfm_flags is not a u32 word or null"),
            Self::BadStateWord => {
                write!(f, "lifecycle tfm_flags_state is not a closed word or null")
            }
            Self::BadSetkeyWord => {
                write!(f, "lifecycle setkey_presence is not a closed word or null")
            }
            Self::DuplicateKey => {
                write!(f, "two lifecycle observations claim one report row")
            }
        }
    }
}

impl std::error::Error for LifecycleEvidenceError {}

/// Whether `word` is a known-state word (vs an unknown reason).
fn is_known_state_word(word: &str) -> bool {
    matches!(word, "known" | "known_fips_true" | "known_fips_false")
}

/// Decode one validated state word into its flags state, given the
/// measured word when the shape carries one.
fn flags_from_word(
    word: &str,
    flags_word: Option<u32>,
) -> Result<TfmFlagsState, LifecycleEvidenceError> {
    match word {
        "known" => flags_word
            .map(|flags| TfmFlagsState::Known {
                flags,
                fips_compliance: None,
            })
            .ok_or(LifecycleEvidenceError::Incoherent),
        "known_fips_true" => flags_word
            .map(|flags| TfmFlagsState::Known {
                flags,
                fips_compliance: Some(true),
            })
            .ok_or(LifecycleEvidenceError::Incoherent),
        "known_fips_false" => flags_word
            .map(|flags| TfmFlagsState::Known {
                flags,
                fips_compliance: Some(false),
            })
            .ok_or(LifecycleEvidenceError::Incoherent),
        other => match TfmUnknownReason::from_wire_name(other) {
            Some(reason) if flags_word.is_none() => Ok(TfmFlagsState::Unknown(reason)),
            Some(_) => Err(LifecycleEvidenceError::Incoherent),
            None => Err(LifecycleEvidenceError::BadStateWord),
        },
    }
}

/// Extract the submit-pinned transform evidence from one decoded
/// lifecycle observation payload (the `tfm_flags` /
/// `tfm_flags_state` / `setkey_presence` keys the lifecycle backend
/// projects). Absent keys read as null (pre-P1 envelopes).
///
/// - Bound generation: the measured word (0 is known, never
///   unknown) or the explicit unknown reason, plus the setkey
///   presence word.
/// - Unbound submit (null triple): flags unknown with
///   [`TfmUnknownReason::UnprovenAssociation`], setkey
///   [`SetkeyPresence::UnknownLifetime`] — named unknowns, never
///   fabricated evidence.
/// - Incoherent or out-of-vocabulary words refuse typed.
pub fn lifecycle_tfm_meta(payload: &serde_json::Value) -> Result<TfmMeta, LifecycleEvidenceError> {
    let flags_word = match payload.get(K::TFM_FLAGS) {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(LifecycleEvidenceError::BadFlagsWord)?,
        ),
    };
    let state_word = match payload.get(K::TFM_FLAGS_STATE) {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(word)) => Some(word.clone()),
        Some(_) => return Err(LifecycleEvidenceError::BadStateWord),
    };
    let setkey_word = match payload.get(K::SETKEY_PRESENCE) {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(word)) => Some(word.clone()),
        Some(_) => return Err(LifecycleEvidenceError::BadSetkeyWord),
    };
    // Vocabulary first (typed refusals name the bad word's rule).
    if let Some(word) = &state_word
        && !is_known_state_word(word)
        && TfmUnknownReason::from_wire_name(word).is_none()
    {
        return Err(LifecycleEvidenceError::BadStateWord);
    }
    let setkey = match &setkey_word {
        None => SetkeyPresence::UnknownLifetime,
        Some(word) => {
            SetkeyPresence::from_wire_name(word).ok_or(LifecycleEvidenceError::BadSetkeyWord)?
        }
    };
    let flags = match &state_word {
        None => {
            // No state: only the fully-null unbound triple is
            // coherent (a bare word or setkey word is not evidence).
            if flags_word.is_some() || setkey_word.is_some() {
                return Err(LifecycleEvidenceError::Incoherent);
            }
            TfmFlagsState::Unknown(TfmUnknownReason::UnprovenAssociation)
        }
        Some(word) => flags_from_word(word, flags_word)?,
    };
    Ok(TfmMeta { flags, setkey })
}

/// Extract submit-pinned evidence from one observation: `Ok(None)`
/// for non-lifecycle rows (aggregate/who/totals rows carry no
/// lifecycle binding and never gain one here), `Ok(Some(meta))` for
/// lifecycle rows, typed refusal for incoherent lifecycle rows.
pub fn lifecycle_tfm_meta_for_observation(
    obs: &NativeObservation,
) -> Result<Option<TfmMeta>, LifecycleEvidenceError> {
    if obs
        .backend_payload
        .get(K::ROW)
        .and_then(serde_json::Value::as_str)
        != Some("lifecycle")
    {
        return Ok(None);
    }
    lifecycle_tfm_meta(&obs.backend_payload).map(Some)
}

/// Collect submit-pinned evidence keyed by the caller-established
/// row pairing. Non-lifecycle observations are skipped (they prove
/// no association); one incoherent lifecycle row or a duplicated
/// row key refuses the whole collection — a partial producer map
/// would silently downgrade the rows it dropped.
pub fn lifecycle_evidence_by_key(
    pairs: &[(&NativeObservation, LifecycleEvidenceKey)],
) -> Result<BTreeMap<LifecycleEvidenceKey, TfmMeta>, LifecycleEvidenceError> {
    let mut evidence = BTreeMap::new();
    for (obs, key) in pairs {
        let Some(meta) = lifecycle_tfm_meta_for_observation(obs)? else {
            continue;
        };
        if evidence.insert(*key, meta).is_some() {
            return Err(LifecycleEvidenceError::DuplicateKey);
        }
    }
    Ok(evidence)
}

/// Attach collected evidence onto assembly rows by accounting key.
/// Rows absent from the map keep their caller defaults (aggregate
/// rows stay explicitly unknown — never guessed). Returns the
/// number of rows that gained lifecycle evidence.
#[must_use]
pub fn attach_lifecycle_evidence(
    rows: &mut [ReportRowInput],
    evidence: &BTreeMap<LifecycleEvidenceKey, TfmMeta>,
) -> usize {
    let mut attached = 0;
    for row in rows {
        if let Some(meta) = evidence.get(&row.context.accounting_key()) {
            row.tfm_flags = meta.flags;
            row.setkey_presence = meta.setkey;
            attached += 1;
        }
    }
    attached
}
