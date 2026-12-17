// SPDX-License-Identifier: GPL-3.0-or-later
//! `KKEYLEN` snapshot (v0.5.0 P2): full walk of the per-identity
//! setkey-length map (identity hash → `VKeyLen`).
//!
//! The keys are `setkey_ident_hash` identity hashes (family +
//! canonical names under the setkey domain tag — neither row hashes
//! nor op hashes), so the join to report rows happens host-side in
//! the CLI (`kryprobe-cli` recomputes the hash from each row's
//! natives and looks it up here). Absent rows mean "no setkey
//! observed" (unknown, never zero).
//!
//! Structural failures (walk errors, undecodable keys/values) fail
//! the whole snapshot as `SnapshotError::Map` (a broken
//! post-attach read must be loud, never a silent zero).

use kryprobe_abi::kcrypto_agg::{VKeyLen, fold_vkeylen, vkeylen_from_bytes};

use super::SnapshotError;
use crate::btf_resolve::ConfiguredKcrypto;
use crate::mapops::{MapOpsError, map_get_next_key, map_lookup_bytes, percpu_buffer_len};

/// One resident `KKEYLEN` row: the setkey identity hash plus its
/// key-length state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLenSnapshot {
    /// `setkey_ident_hash` identity hash (family + canonical
    /// names, setkey domain).
    pub ident: u64,
    /// Per-identity key-length state (tallies, first/last success
    /// lengths, rekey flag, last failed errno).
    pub state: VKeyLen,
}

/// Snapshot the `KKEYLEN` map of a configured sensor: full key walk
/// with a value lookup per key. Map order.
pub fn snapshot_keylen(maps: &ConfiguredKcrypto) -> Result<Vec<KeyLenSnapshot>, SnapshotError> {
    let lane_size = std::mem::size_of::<VKeyLen>();
    let (_, buffer_len) = percpu_buffer_len(lane_size)?;
    let mut out = Vec::new();
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KKEYLEN key is u64, exactly 8B (bpf-kcrypto map def).
        let next = unsafe {
            map_get_next_key(
                &maps.loaded.maps.keylen,
                key.as_deref(),
                8,
                "snapshot/keylen-iter",
            )
        }?;
        let Some(k) = next else { break };
        key = Some(k.clone());
        let ident =
            u64::from_le_bytes(
                k.as_slice()
                    .try_into()
                    .map_err(|_| MapOpsError::LookupFailed {
                        stage: "snapshot/keylen-key".to_owned(),
                        errno: libc::EBADMSG,
                    })?,
            );
        // SAFETY: KKEYLEN is PerCpuHashMap<u64, VKeyLen>; VKeyLen is 32B
        // (8-aligned, so lanes are unpadded) times the possible CPUs.
        let raw = unsafe {
            map_lookup_bytes(
                &maps.loaded.maps.keylen,
                &k,
                buffer_len,
                "snapshot/keylen-val",
            )
        }?;
        let lanes = raw
            .chunks_exact(lane_size)
            .map(vkeylen_from_bytes)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| MapOpsError::LookupFailed {
                stage: "snapshot/keylen-val".to_owned(),
                errno: libc::EBADMSG,
            })?;
        let state = fold_vkeylen(&lanes);
        out.push(KeyLenSnapshot { ident, state });
    }
    Ok(out)
}
