// SPDX-License-Identifier: GPL-3.0-or-later
//! Caller-identity snapshot (1A-M10): KWHO walk + joins.

use super::SnapshotError;
use crate::btf_resolve::ConfiguredKcrypto;
use crate::mapops::{MapOpsError, map_get_next_key, map_lookup_bytes, percpu_buffer_len};
use kryprobe_abi::kcrypto_agg::{
    KATTRLOSS_SLOTS, KQSKIP_SLOTS, KWhoKey, VParams, VWho, kattrloss_fold, kqskip_fold,
    try_fold_vwho_bytes, vparams_from_bytes,
};
use kryprobe_abi::kcrypto_ctx::{KCTX_KEY_SIZE, kctx_key_from_bytes};
use std::collections::HashMap;
use std::collections::hash_map::Entry;

// ---------------------------------------------------------------------------
// K5 attribution snapshot (Task 3; who-row DECODE is Task 4).
// ---------------------------------------------------------------------------

/// One snapshotted caller-identity row: the folded `KWHO` value plus its
/// joins (`KSTACK` frames, first errno, crypto params). Task 4 decodes
/// these into `row="who"` observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhoSnapshot {
    /// The caller (row hash + tgid).
    pub key: KWhoKey,
    /// The `KWHO` values of this caller, added up over CPUs and rows (calls
    /// summed, stamps min/maxed, identity from the first insertion, `tid` and
    /// names from the last writer).
    pub val: VWho,
    /// Kernel stack IPs for `val.stack` (truncated at the first zero;
    /// empty when `stack` is negative or the `KSTACK` row is absent).
    pub stack_ips: Vec<u64>,
    /// First nonzero return for `key.kh` (`None` when `KERR` has no row).
    /// Keyed by crypto identity alone: the failure may originate from a
    /// different TGID sharing this `kh` (audit X3, documented trade-off).
    pub first_errno: Option<i32>,
    /// Crypto params for `key.kh` (`None` when `KPARAMS` has no row —
    /// params chase skipped or `alg == 0`).
    pub params: Option<VParams>,
}

/// Fold per-CPU `VWho` lanes into one qualified total (the checked
/// [`try_fold_vwho`](kryprobe_abi::kcrypto_agg::try_fold_vwho)
/// contract for who rows): insertion-frozen identity from the unique
/// marked lane, `tid`/`comm` from the latest writer, `calls` summed
/// checked, stamps min/maxed over busy lanes. `None` refuses missing
/// or conflicting provenance (and saturated `calls`) — callers fail
/// the snapshot loud via `snapshot/who-provenance`, never guess from
/// numeric zeros.
#[cfg(test)]
pub(crate) fn fold_vwho(lanes: &[VWho]) -> Option<VWho> {
    kryprobe_abi::kcrypto_agg::try_fold_vwho(lanes)
}

/// Decode one `KSTACK` value (1016B = 127 LE u64 frames, zero-padded)
/// into the frame prefix: truncated at the FIRST zero (frames fill
/// contiguously from index 0, and 0 is never a valid kernel IP).
pub(crate) fn stack_ips_from_bytes(bytes: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    for i in 0..bytes.len() / 8 {
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
        let ip = u64::from_le_bytes(word);
        if ip == 0 {
            break;
        }
        out.push(ip);
    }
    out
}

/// Read the `KATTRLOSS` WHO-loss flag as part of the terminal
/// sample: CPU lanes x per-program slots folded with saturation at
/// 255 into the `who_drops` diagnostic (F02/BPF2 — a flag, never an
/// exact lost-call count). Insert failures ONLY (tier-2 C5
/// reverted the C4 widening — queued omissions ride the
/// separate exact `KQSKIP` counter, read by
/// [`read_kqskip`]). Unlike the retired lazy `KIDN` marker, the
/// indication survives a full identity gate. Any lookup failure —
/// including a missing map/slot (`ENOENT`) — refuses loud: a
/// `PerCpuArray` slot always exists on a live map, so absence means a
/// wrong map, never healthy-zero (a short lane buffer likewise
/// refuses with `EBADMSG`).
pub(crate) fn read_kwho_drops(maps: &ConfiguredKcrypto) -> Result<u64, SnapshotError> {
    let (ncpu, value_len) = percpu_buffer_len(8)?;
    let mut values = Vec::with_capacity(ncpu * KATTRLOSS_SLOTS as usize);
    for prog in 0..KATTRLOSS_SLOTS {
        // SAFETY: KATTRLOSS is PerCpuArray<u64> with one slot per
        // program (bpf-kcrypto map def); value_len is ncpu * 8.
        let raw = unsafe {
            map_lookup_bytes(
                &maps.loaded.maps.attr_loss,
                &prog.to_le_bytes(),
                value_len,
                "snapshot/who-drops",
            )
        }?;
        for c in 0..ncpu {
            let lane = raw
                .get(c * 8..(c + 1) * 8)
                .ok_or_else(|| MapOpsError::LookupFailed {
                    stage: "snapshot/who-drops-lane".to_owned(),
                    errno: libc::EBADMSG,
                })?;
            let mut word = [0u8; 8];
            word.copy_from_slice(lane);
            values.push(u64::from_le_bytes(word));
        }
    }
    Ok(kattrloss_fold(&values))
}

/// Read the `KQSKIP` queued-omission counter as part of the
/// terminal sample (tier-2 C5): CPU lanes x per-program slots
/// folded EXACTLY (plain saturating `u64` sum — saturates only
/// at `u64::MAX`). Unlike `who_drops`, this is a count, not a
/// flag: the conservation oracle reconciles
/// `KTOT == ΣKAGG + KQSKIP` against it, and the integrity
/// summary reports it separately from insert failures. Same
/// fail-loud lookup discipline as [`read_kwho_drops`].
pub(crate) fn read_kqskip(maps: &ConfiguredKcrypto) -> Result<u64, SnapshotError> {
    let (ncpu, value_len) = percpu_buffer_len(8)?;
    let mut values = Vec::with_capacity(ncpu * KQSKIP_SLOTS as usize);
    for prog in 0..KQSKIP_SLOTS {
        // SAFETY: KQSKIP is PerCpuArray<u64> with one slot per
        // program (bpf-kcrypto map def); value_len is ncpu * 8.
        let raw = unsafe {
            map_lookup_bytes(
                &maps.loaded.maps.qskip,
                &prog.to_le_bytes(),
                value_len,
                "snapshot/qskip",
            )
        }?;
        for c in 0..ncpu {
            let lane = raw
                .get(c * 8..(c + 1) * 8)
                .ok_or_else(|| MapOpsError::LookupFailed {
                    stage: "snapshot/qskip-lane".to_owned(),
                    errno: libc::EBADMSG,
                })?;
            let mut word = [0u8; 8];
            word.copy_from_slice(lane);
            values.push(u64::from_le_bytes(word));
        }
    }
    Ok(kqskip_fold(&values))
}

/// Joined attribution for one who row: the three map joins
/// (`KSTACK`/`KERR`/`KPARAMS`) factored out so quiescent rows reuse
/// them from [`WhoCache`] instead of re-reading the maps (H4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WhoJoins {
    /// Kernel stack IPs for the row's stack id.
    pub stack_ips: Vec<u64>,
    /// First nonzero return for the row hash.
    pub first_errno: Option<i32>,
    /// Crypto params for the row hash.
    pub params: Option<VParams>,
}

/// Cross-tick who-join cache (H4): one entry per live `(kh, tgid)`
/// key, each pinned to the `(last_ns, stack)` it was joined at. A
/// hit reuses the joins (skips 3 map reads); any advance rejoins. The
/// entry count is bounded by the live `KWHO` key set (≤16,384
/// entries); dead keys linger until the session ends (bounded, small:
/// ~100B per entry worst case).
///
/// Correctness: a hit requires the folded `last_ns` (max lane write
/// time) AND the stack id to be unchanged. Any new who-event for the
/// key advances `last_ns` (folded max), so a hit implies an unchanged
/// `KWHO` entry (tgid-recycle safe: recycled tgids with new activity
/// advance the stamp). `KERR`/`KPARAMS` are different: they key on
/// `kh` alone, so another process can insert the row after this one
/// went quiet. Both insert once and never change a row, so a present
/// join stays valid while an absent one must be looked up again.
#[derive(Debug, Default)]
pub struct WhoCache {
    entries: HashMap<(u64, u32), (u64, i32, WhoJoins)>,
}

impl WhoCache {
    /// Empty cache (cold: every row rejoins once).
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Cached joins for a row stamped `(last_ns, stack)` (`None` =
    /// rejoin: cold key, advanced stamp, or changed stack id).
    #[must_use]
    pub fn lookup(&self, kh: u64, tgid: u32, last_ns: u64, stack: i32) -> Option<WhoJoins> {
        match self.entries.get(&(kh, tgid)) {
            Some((cached_ns, cached_stack, joins))
                if *cached_ns == last_ns && *cached_stack == stack =>
            {
                Some(joins.clone())
            }
            _ => None,
        }
    }

    /// Joins for the row `(kh, tgid)` stamped `(last_ns, stack)`,
    /// reading the maps only for what the cache cannot answer: an
    /// unchanged row keeps its stack, but a `KERR`/`KPARAMS` row that
    /// was absent is looked up again (see the struct docs).
    fn joins_for<E>(
        &mut self,
        (kh, tgid): (u64, u32),
        (last_ns, stack): (u64, i32),
        join_stack: impl FnOnce() -> Result<Vec<u64>, E>,
        join_err_params: impl FnOnce() -> Result<(Option<i32>, Option<VParams>), E>,
    ) -> Result<WhoJoins, E> {
        let stack_ips = match self.lookup(kh, tgid, last_ns, stack) {
            Some(joins) if joins.first_errno.is_some() && joins.params.is_some() => {
                return Ok(joins);
            }
            Some(joins) => joins.stack_ips,
            None => join_stack()?,
        };
        let (first_errno, params) = join_err_params()?;
        let joins = WhoJoins {
            stack_ips,
            first_errno,
            params,
        };
        self.store(kh, tgid, last_ns, stack, joins.clone());
        Ok(joins)
    }

    /// Stores joins for a row stamped `(last_ns, stack)` (overwrites
    /// any previous entry for the key).
    pub fn store(&mut self, kh: u64, tgid: u32, last_ns: u64, stack: i32, joins: WhoJoins) {
        self.entries.insert((kh, tgid), (last_ns, stack, joins));
    }
}

/// Snapshot the K5 attribution maps of a configured sensor: full `KWHO`
/// walk (key iteration + percpu fold) with per-row `KSTACK`/`KERR`/
/// `KPARAMS` joins, plus the `KATTRLOSS` insert-loss flag. Map order.
///
/// Join-miss discipline (fail-soft, never fatal): a negative `stack`
/// (raw helper errno — no `KSTACK` row) or an absent `KSTACK` row yields
/// empty `stack_ips`; an absent `KERR`/`KPARAMS` row yields `None`.
/// `KSTACK` join for one stack id: kernel stack IPs, truncated at
/// the first zero; empty when the id is negative or the row is
/// absent. Other map errors fail loud.
pub(super) fn join_stack(maps: &ConfiguredKcrypto, stack: i32) -> Result<Vec<u64>, MapOpsError> {
    if stack < 0 {
        return Ok(Vec::new());
    }
    // SAFETY: KSTACK is an aya StackTrace map: the kernel stack
    // value is 127 × u64 = 1016B, always.
    match unsafe {
        map_lookup_bytes(
            &maps.loaded.maps.stack,
            &(stack as u32).to_le_bytes(),
            1016,
            "snapshot/who-stack",
        )
    } {
        Ok(raw) => Ok(stack_ips_from_bytes(&raw)),
        Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

/// `KERR` + `KPARAMS` joins for one row hash: first errno + crypto
/// params (`None` each when the row is absent). Other map errors, or
/// a present-but-undecodable value, fail loud.
fn join_err_params(
    maps: &ConfiguredKcrypto,
    kh: u64,
) -> Result<(Option<i32>, Option<VParams>), MapOpsError> {
    // SAFETY: KERR is HashMap<u64, i32>; value_len 4 is exact.
    let first_errno = match unsafe {
        map_lookup_bytes(
            &maps.loaded.maps.err,
            &kh.to_le_bytes(),
            4,
            "snapshot/who-err",
        )
    } {
        Ok(raw) => {
            let word: [u8; 4] = raw.try_into().map_err(|_| MapOpsError::LookupFailed {
                stage: "snapshot/who-err".to_owned(),
                errno: libc::EBADMSG,
            })?;
            Some(i32::from_le_bytes(word))
        }
        Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => None,
        Err(err) => return Err(err),
    };
    // SAFETY: KPARAMS is HashMap<u64, VParams>; VParams is 16B
    // (vparams_from_bytes).
    let params = match unsafe {
        map_lookup_bytes(
            &maps.loaded.maps.params,
            &kh.to_le_bytes(),
            16,
            "snapshot/who-params",
        )
    } {
        Ok(raw) => Some(
            vparams_from_bytes(&raw).ok_or_else(|| MapOpsError::LookupFailed {
                stage: "snapshot/who-params".to_owned(),
                errno: libc::EBADMSG,
            })?,
        ),
        Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => None,
        Err(err) => return Err(err),
    };
    Ok((first_errno, params))
}

/// Structural failures (unverified topology, walk errors, undecodable lanes)
/// fail the whole snapshot as [`SnapshotError::Map`] (a broken
/// post-attach read must be loud, never a silent zero).
pub fn snapshot_who(maps: &ConfiguredKcrypto) -> Result<(Vec<WhoSnapshot>, u64), SnapshotError> {
    snapshot_who_cached(maps, &mut WhoCache::new())
}

/// [`snapshot_who`] with a caller-held join cache (H4): quiescent
/// rows skip every join already answered; the rest join through the
/// within-tick `kh` dedup (same crypto identity across tgids looks
/// up `KERR`/`KPARAMS` once per tick, not once per row). Fold the raw per-CPU
/// slice directly without materializing a second array of caller identities.
pub fn snapshot_who_cached(
    maps: &ConfiguredKcrypto,
    cache: &mut WhoCache,
) -> Result<(Vec<WhoSnapshot>, u64), SnapshotError> {
    let (_, value_len) = percpu_buffer_len(size_of::<VWho>())?;
    // `KWHO` has a row for each key size, error and calling place. The reports
    // made from this snapshot have one for each process and algorithm.
    let mut callers: Vec<(KWhoKey, VWho)> = Vec::new();
    let mut places = HashMap::new();
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KWHO key is KCtxKey, KCTX_KEY_SIZE bytes (bpf-kcrypto map def).
        let next = unsafe {
            map_get_next_key(
                &maps.loaded.maps.who,
                key.as_deref(),
                KCTX_KEY_SIZE,
                "snapshot/who-iter",
            )
        }?;
        let Some(k) = next else { break };
        let row_key = kctx_key_from_bytes(&k).ok_or_else(|| MapOpsError::LookupFailed {
            stage: "snapshot/who-key".to_owned(),
            errno: libc::EBADMSG,
        })?;
        // SAFETY: KWHO is PerCpuHashMap<KCtxKey, VWho>; `value_len` is its
        // size for each possible CPU.
        let raw =
            unsafe { map_lookup_bytes(&maps.loaded.maps.who, &k, value_len, "snapshot/who-val") }?;
        if raw.len() != value_len {
            return Err(MapOpsError::LookupFailed {
                stage: "snapshot/who-lane".to_owned(),
                errno: libc::EBADMSG,
            }
            .into());
        }
        // Missing/conflicting insertion provenance (or saturated
        // calls) refuses the whole snapshot: a broken post-attach
        // read must be loud, never a silent zero identity.
        let val = try_fold_vwho_bytes(&raw).ok_or_else(|| MapOpsError::LookupFailed {
            stage: "snapshot/who-provenance".to_owned(),
            errno: libc::EBADMSG,
        })?;
        let who_key = KWhoKey {
            kh: row_key.kh,
            tgid: row_key.tgid,
            _pad: 0,
        };
        match places.entry(who_key) {
            Entry::Vacant(place) => {
                place.insert(callers.len());
                callers.push((who_key, val));
            }
            Entry::Occupied(place) => {
                let sum = &mut callers[*place.get()].1;
                *sum = sum.with(val).ok_or_else(|| MapOpsError::LookupFailed {
                    stage: "snapshot/who-merge-overflow".to_owned(),
                    errno: libc::EOVERFLOW,
                })?;
            }
        }
        key = Some(k);
    }
    let mut out = Vec::with_capacity(callers.len());
    let mut tick_err: HashMap<u64, (Option<i32>, Option<VParams>)> = HashMap::new();
    for (who_key, val) in callers {
        let joins = cache.joins_for(
            (who_key.kh, who_key.tgid),
            (val.last_ns, val.stack),
            || join_stack(maps, val.stack),
            // `KERR`/`KPARAMS` key on `kh` alone: rows sharing one
            // crypto identity across tgids share these joins within
            // the tick.
            || match tick_err.get(&who_key.kh) {
                Some(cached) => Ok(*cached),
                None => {
                    let joined = join_err_params(maps, who_key.kh)?;
                    tick_err.insert(who_key.kh, joined);
                    Ok(joined)
                }
            },
        )?;
        out.push(WhoSnapshot {
            key: who_key,
            val,
            stack_ips: joins.stack_ips,
            first_errno: joins.first_errno,
            params: joins.params,
        });
    }
    let drops = read_kwho_drops(maps)?;
    Ok((out, drops))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_row_picks_up_joins_inserted_after_it_went_quiet() {
        // `KERR`/`KPARAMS` key on the crypto identity alone: another
        // process using the same algorithm can record the first errno
        // (or the params) long after this caller's last event, so an
        // absent join must never be served from the cache.
        let (key, stamp) = ((7, 42), (100, 3));
        let params = VParams::default();
        let mut cache = WhoCache::new();
        let first = cache
            .joins_for::<()>(key, stamp, || Ok(vec![0xfff0]), || Ok((None, None)))
            .unwrap();
        assert_eq!((first.first_errno, first.params), (None, None));

        let no_stack = || -> Result<Vec<u64>, ()> { panic!("a quiet row keeps its stack") };
        let later = cache
            .joins_for(key, stamp, no_stack, || Ok((Some(-22), Some(params))))
            .unwrap();
        assert_eq!(later.stack_ips, vec![0xfff0]);
        assert_eq!((later.first_errno, later.params), (Some(-22), Some(params)));

        // Both maps insert once and never change a row, so a complete
        // join needs no further read.
        let settled = cache
            .joins_for(key, stamp, no_stack, || panic!("complete joins are cached"))
            .unwrap();
        assert_eq!(settled, later);
    }

    #[test]
    fn kattrloss_read_refuses_on_unreadable_map() {
        // F02: a missing/unreadable `KATTRLOSS` map refuses measurement
        // (never healthy-zero): bad-fd lookups fail before any byte is
        // read, and the error surfaces typed (topology first when the
        // host topology itself is unreadable).
        let sensor = crate::mapops::topology_tests::sensor();
        let err = read_kwho_drops(&sensor).expect_err("unreadable KATTRLOSS must refuse");
        match err {
            SnapshotError::Map(MapOpsError::LookupFailed { stage, .. }) => assert!(
                stage == "snapshot/who-drops" || stage.starts_with("percpu/"),
                "typed read refusal, got stage {stage:?}"
            ),
            other => panic!("expected a typed map refusal, got {other:?}"),
        }
    }

    #[test]
    fn kqskip_read_refuses_on_unreadable_map() {
        // Tier-2 C5 mirror of the KATTRLOSS bad-fd pin: a
        // missing/unreadable `KQSKIP` map refuses measurement
        // (never healthy-zero).
        let sensor = crate::mapops::topology_tests::sensor();
        let err = read_kqskip(&sensor).expect_err("unreadable KQSKIP must refuse");
        match err {
            SnapshotError::Map(MapOpsError::LookupFailed { stage, .. }) => assert!(
                stage == "snapshot/qskip" || stage.starts_with("percpu/"),
                "typed read refusal, got stage {stage:?}"
            ),
            other => panic!("expected a typed map refusal, got {other:?}"),
        }
    }
}
