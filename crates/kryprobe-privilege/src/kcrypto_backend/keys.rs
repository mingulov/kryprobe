// SPDX-License-Identifier: GPL-3.0-or-later
//! The keys that are in use now: how old they are, and how often they were used.
//! Never the keys themselves.

use super::KCryptoBackend;
use super::session::{configured, protocol};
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
    /// Length of the key in bytes.
    pub key_bytes: u32,
    /// Monotonic time when it was set, `None` = before the capture.
    pub set_ns: Option<u64>,
    /// Calls with it since then, or since the begin of the capture.
    pub calls: u64,
    /// Their bytes.
    pub bytes: u64,
}

impl KCryptoBackend {
    /// All keys with a call, and whether the table for `max` of them is full:
    /// then some are missing.
    ///
    /// # Errors
    ///
    /// No session is configured, or a map cannot be read.
    pub fn session_keys(
        &self,
        generation: PlanGeneration,
        max: u32,
    ) -> Result<(Vec<KeyInUse>, bool), BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        let maps = &state.sensor.loaded.maps;
        keys(&maps.key_use, &maps.keys, max as usize)
            .map_err(|err| protocol("kcrypto_keys", &err.to_string()))
    }
}

fn keys(used: &OwnedFd, keys: &OwnedFd, max: usize) -> Result<(Vec<KeyInUse>, bool), MapOpsError> {
    let (_, value_len) = percpu_buffer_len(size_of::<VKeyUse>())?;
    let mut found = BTreeMap::new();
    let mut last: Option<Vec<u8>> = None;
    // Begins again when the last key was removed meanwhile, so there is a limit.
    for _ in 0..max.saturating_mul(4) {
        // SAFETY: the key is a `u64`.
        let next = unsafe { map_get_next_key(used, last.as_deref(), 8, "keys/next") }?;
        let Some(tfm) = next else { break };
        // SAFETY: `PerCpuHashMap<u64, VKeyUse>`, with the length for all CPUs.
        let calls = unsafe { map_lookup_bytes(used, &tfm, value_len, "keys/use") };
        // SAFETY: `HashMap<u64, VTfmKey>`.
        let key = unsafe { map_lookup_bytes(keys, &tfm, size_of::<VTfmKey>(), "keys/key") };
        // Without them, the key was replaced or its owner is gone.
        if let (Some(calls), Some(key)) = (present(calls)?, present(key)?)
            && let Some(key) = VTfmKey::from_bytes(&key)
        {
            let calls = VKeyUse::sum(&calls);
            let key = KeyInUse {
                kh: calls.kh,
                key_bytes: key.key_bytes,
                set_ns: (key.set_ns > 0).then_some(key.set_ns),
                calls: calls.calls,
                bytes: calls.bytes,
            };
            found.insert(tfm.clone(), key);
        }
        last = Some(tfm);
    }
    let full = found.len() >= max;
    Ok((found.into_values().collect(), full))
}

fn present(value: Result<Vec<u8>, MapOpsError>) -> Result<Option<Vec<u8>>, MapOpsError> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => Ok(None),
        Err(err) => Err(err),
    }
}
