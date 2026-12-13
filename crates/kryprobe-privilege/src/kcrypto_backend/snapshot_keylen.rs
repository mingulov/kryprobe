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

use kryprobe_abi::kcrypto_agg::{VKeyLen, vkeylen_from_bytes};

use super::SnapshotError;
use crate::btf_resolve::ConfiguredKcrypto;
use crate::mapops::{MapOpsError, map_get_next_key, map_lookup_bytes};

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
        // SAFETY: KKEYLEN is HashMap<u64, VKeyLen>; VKeyLen is 32B
        // (vkeylen_from_bytes).
        let raw =
            unsafe { map_lookup_bytes(&maps.loaded.maps.keylen, &k, 32, "snapshot/keylen-val") }?;
        let state = vkeylen_from_bytes(&raw).ok_or_else(|| MapOpsError::LookupFailed {
            stage: "snapshot/keylen-val".to_owned(),
            errno: libc::EBADMSG,
        })?;
        out.push(KeyLenSnapshot { ident, state });
    }
    Ok(out)
}
