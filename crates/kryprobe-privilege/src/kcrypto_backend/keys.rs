// SPDX-License-Identifier: GPL-3.0-or-later
//! The keys that are in use now: how old they are, and how often they were used.
//! Never the keys themselves.

use super::KCryptoBackend;
use super::session::{configured, protocol};
use super::snapshot_drops::{KDROP_KEY, snapshot_drops};
use crate::fd::OwnedFd;
use crate::mapops::{MapOpsError, map_get_next_key, map_lookup_bytes, percpu_buffer_len};
use kryprobe_abi::kcrypto_agg::{VKeyUse, VTfmKey};
use kryprobe_core::error::BackendError;
use kryprobe_core::ids::PlanGeneration;
use std::collections::BTreeMap;

/// One key of one transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyInUse {
    /// Row hash of its last call: it has the names.
    pub kh: u64,
    /// Length of the key in bytes. `None`: nobody knows it, or this is a hash
    /// without a key.
    pub key_bytes: Option<u32>,
    /// Monotonic time when it was set. `None`: before the capture, or this
    /// transform is a copy of another one.
    pub set_ns: Option<u64>,
    /// Calls with it since then, or since the begin of the capture.
    pub calls: u64,
    /// Their bytes.
    pub bytes: u64,
}

impl KCryptoBackend {
    /// All keys with a call. Then how many new keys and calls with a key found
    /// no place in the tables: these are missing. `max` is the room for keys.
    ///
    /// # Errors
    ///
    /// No session is configured, or a map cannot be read.
    pub fn session_keys(
        &self,
        generation: PlanGeneration,
        max: u32,
    ) -> Result<(Vec<KeyInUse>, u64), BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        let maps = &state.sensor.loaded.maps;
        let (keys, all) = keys(&maps.key_use, &maps.keys, max as usize)
            .map_err(|err| protocol("kcrypto_keys", &err.to_string()))?;
        let drops = snapshot_drops(&state.sensor)
            .map_err(|err| protocol("kcrypto_keys", &err.to_string()))?;
        Ok((keys, drops[KDROP_KEY].saturating_add(u64::from(!all))))
    }
}

/// The keys, and whether these are all.
fn keys(used: &OwnedFd, keys: &OwnedFd, max: usize) -> Result<(Vec<KeyInUse>, bool), MapOpsError> {
    let (_, value_len) = percpu_buffer_len(size_of::<VKeyUse>())?;
    let mut found = BTreeMap::new();
    let mut last: Option<Vec<u8>> = None;
    // Begins again when the last key was removed meanwhile, so there is a limit.
    for _ in 0..max.saturating_mul(4) {
        // SAFETY: the key is a `u64`.
        let next = unsafe { map_get_next_key(used, last.as_deref(), 8, "keys/next") }?;
        let Some(tfm) = next else {
            return Ok((found.into_values().collect(), true));
        };
        // First this one. The sensor removes it last, so a key that goes away now
        // does not look like one of unknown length.
        // SAFETY: `HashMap<u64, VTfmKey>`.
        let key = unsafe { map_lookup_bytes(keys, &tfm, size_of::<VTfmKey>(), "keys/key") };
        let key = present(key)?.and_then(|key| VTfmKey::from_bytes(&key));
        // SAFETY: `PerCpuHashMap<u64, VKeyUse>`, with the length for all CPUs.
        let calls = unsafe { map_lookup_bytes(used, &tfm, value_len, "keys/use") };
        if let Some(calls) = present(calls)? {
            let calls = VKeyUse::sum(&calls);
            let key = KeyInUse {
                kh: calls.kh,
                key_bytes: key.map(|key| key.key_bytes),
                set_ns: key.map(|key| key.set_ns).filter(|set_ns| *set_ns > 0),
                calls: calls.calls,
                bytes: calls.bytes,
            };
            found.insert(tfm.clone(), key);
        }
        last = Some(tfm);
    }
    Ok((found.into_values().collect(), false))
}

fn present(value: Result<Vec<u8>, MapOpsError>) -> Result<Option<Vec<u8>>, MapOpsError> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => Ok(None),
        Err(err) => Err(err),
    }
}
