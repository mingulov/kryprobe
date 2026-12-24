// SPDX-License-Identifier: GPL-3.0-or-later
//! Length-join snapshot (v0.5.0 P2/P3, I-3): the auxiliary inputs
//! behind one live v4 report — the `KKEYLEN` walk, the `KCFG`
//! resolution gates the BPF gated on, the setkey/twin attach
//! verdicts, and the twin-skip floor.
//!
//! The `KCTX` tails ride the primary [`snapshot_ctx`] walk (the
//! same frozen maps, same fence); this module bundles everything
//! else the CLI join needs. Structural failures fail the whole
//! snapshot as [`SnapshotError::Map`] (loud, never a silent zero);
//! the live driver treats an unreadable bundle as unavailable
//! evidence (legacy v2/v3 bytes — no evidence claim), never as a
//! failed capture.

use super::SnapshotError;
use super::snapshot_drops::snapshot_twin_drops;
use super::snapshot_keylen::{KeyLenSnapshot, snapshot_keylen};
use crate::btf_resolve::{
    AttachOutcome, ConfiguredKcrypto, ConfiguredPoint, is_aeadlen_twin, is_setkey_leg,
};
use crate::mapops::{MapOpsError, map_lookup_bytes};
use kryprobe_abi::kcrypto_agg::{KConfig, kconfig_flags_from_bytes};

/// Auxiliary length-join inputs snapshotted from one configured
/// sensor (post-fence, same frozen maps as the `KCTX` walk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LenJoinSnapshot {
    /// Resident `KKEYLEN` rows (identity hash → key-length state).
    pub keylen: Vec<KeyLenSnapshot>,
    /// The `KCFG` P3 gate: the AEAD-LEN layout resolved (the twins
    /// read lengths only behind this).
    pub aead_len_ok: bool,
    /// The `KCFG` P2 gate: both frontend bases resolved (the
    /// setkey legs chased identity only behind this).
    pub setkey_ok: bool,
    /// Both AEAD lengths twins attached.
    pub twins_ok: bool,
    /// Both setkey-length legs attached.
    pub hooks_ok: bool,
    /// Capture-wide twin chase/name skip count (the
    /// unknown-events floor for every row's derivation).
    pub twin_drops: u64,
}

/// True iff the point observed system-wide (loaded + linked —
/// the doctor verdict: only an `Attached` link counts).
fn point_live(point: &ConfiguredPoint) -> bool {
    matches!(point.attach, Some(AttachOutcome::Attached))
}

/// Both recorders of one auxiliary pair attached (exactly two
/// points classify, and both are live — a drifted-out twin/leg
/// fails closed, never 1-for-1).
fn pair_live(points: &[ConfiguredPoint], classify: fn(&str) -> bool) -> bool {
    let pair: Vec<_> = points
        .iter()
        .filter(|point| classify(&point.name))
        .collect();
    pair.len() == 2 && pair.iter().all(|point| point_live(point))
}

/// Snapshot the length-join bundle of a configured sensor: the
/// `KKEYLEN` walk, the `KCFG` resolution gates (read back — the
/// exact flags the BPF gated on), the twin/setkey attach verdicts
/// off the retained per-point outcomes, and the twin-skip floor.
/// Map order for the key rows.
pub fn snapshot_len_join(sensor: &ConfiguredKcrypto) -> Result<LenJoinSnapshot, SnapshotError> {
    let keylen = snapshot_keylen(sensor)?;
    // SAFETY: KCFG is Array<u8; 132> with 1 slot (bpf-kcrypto map
    // def; `KConfig::to_bytes` is the 124B wire).
    let raw = unsafe {
        map_lookup_bytes(
            &sensor.loaded.maps.config,
            &0u32.to_le_bytes(),
            KConfig::WIRE_SIZE,
            "snapshot/lenjoin-kcfg",
        )
    }?;
    let (aead_len_ok, setkey_ok) =
        kconfig_flags_from_bytes(&raw).ok_or_else(|| MapOpsError::LookupFailed {
            stage: "snapshot/lenjoin-kcfg-decode".to_owned(),
            errno: libc::EBADMSG,
        })?;
    let twins_ok = pair_live(&sensor.points, is_aeadlen_twin);
    let hooks_ok = pair_live(&sensor.points, is_setkey_leg);
    let twin_drops = snapshot_twin_drops(sensor)?;
    Ok(LenJoinSnapshot {
        keylen,
        aead_len_ok,
        setkey_ok,
        twins_ok,
        hooks_ok,
        twin_drops,
    })
}
