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
//!
//! Row coverage (tier-2 V1): the accounting key buckets calls that
//! may span transforms and setkey states, so one observation proves
//! exactly one call. Both attach helpers copy evidence only onto
//! single-call rows — the only shape whose full population the one
//! observation covers. Multi-call rows keep their caller defaults
//! (explicit unknowns) however strong the single sample looks;
//! observations covering every contributing call is the only way a
//! multi-call row goes known, and the one-observation-per-key
//! collector cannot prove that shape yet (a second claim on one key
//! refuses the whole collection with `DuplicateKey`).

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
    /// A capture-carried pairing tuple is partial or mistyped
    /// (some components present, others absent/null, or a word
    /// outside its integer width) — a half-proved association is
    /// refused typed, never completed by guessing a component.
    BadPairingKey,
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
            Self::BadPairingKey => {
                write!(f, "lifecycle pairing tuple is partial or not integer words")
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
/// rows stay explicitly unknown — never guessed). Coverage rule
/// (tier-2 V1): one observation proves exactly one call, so evidence
/// attaches only to single-call rows — the only shape whose full
/// population the single observation covers. Multi-call rows keep
/// their caller defaults however strong the single sample looks:
/// the accounting key buckets calls across transforms and setkey
/// states, so one sample cannot speak for the whole row. Returns
/// the number of rows that gained lifecycle evidence.
#[must_use]
pub fn attach_lifecycle_evidence(
    rows: &mut [ReportRowInput],
    evidence: &BTreeMap<LifecycleEvidenceKey, TfmMeta>,
) -> usize {
    let mut attached = 0;
    for row in rows {
        if row.calls != 1 {
            continue;
        }
        if let Some(meta) = evidence.get(&row.context.accounting_key()) {
            row.tfm_flags = meta.flags;
            row.setkey_presence = meta.setkey;
            attached += 1;
        }
    }
    attached
}

/// How one lifecycle observation is proved to belong to one report
/// row. Closed vocabulary: every joined row names its mechanism;
/// an association with no named mechanism never joins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenAssociation {
    /// The capture record carried the row's full accounting
    /// 5-tuple (the `pair_*` words) and pairing is exact tuple
    /// equality with the row's accounting key — the key was
    /// captured with the call, never derived from session
    /// correlation, timing, or elimination.
    CaptureAccountingKey,
}

impl ProvenAssociation {
    /// Stable lowercase mechanism name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CaptureAccountingKey => "capture_accounting_key",
        }
    }
}

/// Submit-pinned evidence plus the mechanism proving which row it
/// belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenLifecycleEvidence {
    /// The submit-pinned transform evidence.
    pub meta: TfmMeta,
    /// The association proof for the row keying this evidence.
    pub association: ProvenAssociation,
}

/// Extract the capture-carried accounting tuple from one decoded
/// lifecycle observation payload (`pair_kh` / `pair_cgroup` /
/// `pair_tgid` / `pair_uid` / `pair_start_ns`).
///
/// - All-absent or all-null: `Ok(None)` — capture proved no tuple;
///   the observation is unprovable and joins nothing.
/// - All five integer words: `Ok(Some(key))` — zero components are
///   data (the unreadable-context populations), never absence.
/// - Partial (some words, others absent/null) or mistyped: typed
///   [`LifecycleEvidenceError::BadPairingKey`] refusal — a
///   half-proved association is never completed by guessing the
///   missing components. Diagnostics name the rule, never bytes.
pub fn lifecycle_pairing_key(
    payload: &serde_json::Value,
) -> Result<Option<LifecycleEvidenceKey>, LifecycleEvidenceError> {
    let word = |key: &str| -> Result<Option<u64>, LifecycleEvidenceError> {
        match payload.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => value
                .as_u64()
                .map(Some)
                .ok_or(LifecycleEvidenceError::BadPairingKey),
        }
    };
    let word_u32 = |key: &str| -> Result<Option<u32>, LifecycleEvidenceError> {
        match word(key)? {
            None => Ok(None),
            Some(n) => u32::try_from(n)
                .map(Some)
                .map_err(|_| LifecycleEvidenceError::BadPairingKey),
        }
    };
    let kh = word(K::PAIR_KH)?;
    let cgroup = word(K::PAIR_CGROUP)?;
    let tgid = word_u32(K::PAIR_TGID)?;
    let uid = word_u32(K::PAIR_UID)?;
    let start_ns = word(K::PAIR_START_NS)?;
    match (kh, cgroup, tgid, uid, start_ns) {
        (None, None, None, None, None) => Ok(None),
        (Some(kh), Some(cgroup), Some(tgid), Some(uid), Some(start_ns)) => {
            Ok(Some((kh, cgroup, tgid, uid, start_ns)))
        }
        _ => Err(LifecycleEvidenceError::BadPairingKey),
    }
}

/// Collect PROVED submit-pinned evidence from decoded lifecycle
/// observations: each observation joins only under the accounting
/// tuple its capture record carried (mechanism
/// [`ProvenAssociation::CaptureAccountingKey`]). Observations
/// without a carried tuple are unprovable and excluded (their rows
/// keep explicit unknowns); non-lifecycle observations are skipped.
/// One incoherent lifecycle row, one bad pairing tuple, or two
/// observations claiming one key refuses the whole collection —
/// never a silent winner, never a guessed join.
pub fn proven_lifecycle_evidence(
    observations: &[NativeObservation],
) -> Result<BTreeMap<LifecycleEvidenceKey, ProvenLifecycleEvidence>, LifecycleEvidenceError> {
    // Only capture-carried tuples enter the staged collector: the
    // collector itself (skip/duplicate/coherence semantics) is
    // reused verbatim, so proved and staged evidence cannot drift.
    let mut pairs: Vec<(&NativeObservation, LifecycleEvidenceKey)> = Vec::new();
    for obs in observations {
        if lifecycle_tfm_meta_for_observation(obs)?.is_none() {
            continue;
        }
        if let Some(key) = lifecycle_pairing_key(&obs.backend_payload)? {
            pairs.push((obs, key));
        }
    }
    let staged = lifecycle_evidence_by_key(&pairs)?;
    Ok(staged
        .into_iter()
        .map(|(key, meta)| {
            (
                key,
                ProvenLifecycleEvidence {
                    meta,
                    association: ProvenAssociation::CaptureAccountingKey,
                },
            )
        })
        .collect())
}

/// Attach PROVED evidence onto assembly rows by accounting key and
/// return the keys that gained evidence (row order; each names its
/// mechanism through the evidence map). Rows absent from the map
/// keep their caller defaults — unpaired rows stay explicitly
/// unknown with their named reasons, never guessed. Coverage rule
/// (tier-2 V1, same as the staged path so the two cannot drift):
/// one observation proves exactly one call, so evidence attaches
/// only to single-call rows — the only shape whose full population
/// the single observation covers. Multi-call rows keep their caller
/// defaults however strong the single sample looks: the accounting
/// key buckets calls across transforms and setkey states, so one
/// sample cannot speak for the whole row.
#[must_use]
pub fn attach_proven_lifecycle_evidence(
    rows: &mut [ReportRowInput],
    evidence: &BTreeMap<LifecycleEvidenceKey, ProvenLifecycleEvidence>,
) -> Vec<LifecycleEvidenceKey> {
    let mut attached = Vec::new();
    for row in rows {
        if row.calls != 1 {
            continue;
        }
        let key = row.context.accounting_key();
        if let Some(proven) = evidence.get(&key) {
            row.tfm_flags = proven.meta.flags;
            row.setkey_presence = proven.meta.setkey;
            attached.push(key);
        }
    }
    attached
}
