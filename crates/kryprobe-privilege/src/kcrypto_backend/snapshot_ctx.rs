// SPDX-License-Identifier: GPL-3.0-or-later
//! ctx-v1 context snapshot (M1 Task 02): `KCTX` walk + `KCTX_DROPS` fold.
//!
//! Mirrors the [`snapshot_who`](super::snapshot_who) discipline: full
//! map walk, per-CPU lane decode + fold, structural failures loud via
//! [`SnapshotError::Map`](super::SnapshotError). No joins (context
//! rows carry no stack/errno/params references — those stay on the
//! `KWHO` path); the exact refused-insert count folds from
//! `KCTX_DROPS` (absent key reads healthy-zero).

use super::SnapshotError;
use crate::btf_resolve::ConfiguredKcrypto;
use crate::fd::OwnedFd;
use crate::mapops::{MapOpsError, map_get_next_key, map_lookup_bytes, percpu_buffer_len};
use kryprobe_abi::kcrypto_agg::KPROG_LIBRARY;
use kryprobe_abi::kcrypto_ctx::{
    KCTX_DROPS_SLOTS, KCTX_KEY_SIZE, KCtxKey, VCTX_SIZE, VCtx, kctx_key_from_bytes, try_fold_vctx,
    vctx_from_bytes,
};
use std::collections::HashMap;
use std::collections::hash_map::Entry;

/// One snapshotted context row: the folded `KCTX` value for its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtxSnapshot {
    /// The `KCTX` key (row hash + event-time context).
    pub key: KCtxKey,
    /// The percpu-folded `KCTX` value (counters summed, stamps
    /// min/maxed over busy lanes).
    pub val: VCtx,
}

/// [`snapshot_ctx_rows`], with one row per caller and algorithm: key lengths,
/// errors and calling places make no rows of their own. For the reports that
/// had none.
pub fn snapshot_ctx(maps: &ConfiguredKcrypto) -> Result<(Vec<CtxSnapshot>, u64), SnapshotError> {
    let (rows, drops) = snapshot_ctx_rows(maps)?;
    Ok((merge(rows)?, drops))
}

fn merge(rows: Vec<CtxSnapshot>) -> Result<Vec<CtxSnapshot>, MapOpsError> {
    let mut merged: Vec<CtxSnapshot> = Vec::with_capacity(rows.len());
    let mut places = HashMap::new();
    for mut row in rows {
        row.key = KCtxKey {
            key_bytes: 0,
            errno: 0,
            caller: 0,
            ..row.key
        };
        match places.entry(row.key) {
            Entry::Vacant(place) => {
                place.insert(merged.len());
                merged.push(row);
            }
            Entry::Occupied(place) => {
                let sum = &mut merged[*place.get()].val;
                *sum =
                    try_fold_vctx(&[*sum, row.val]).ok_or_else(|| MapOpsError::LookupFailed {
                        stage: "snapshot/ctx-merge-overflow".to_owned(),
                        errno: libc::EOVERFLOW,
                    })?;
            }
        }
    }
    Ok(merged)
}

/// Walk `KCTX` and fold every row, plus the exact `KCTX_DROPS` count.
/// Structural failures (unverified topology, walk errors, undecodable
/// lanes) fail the whole snapshot as [`SnapshotError::Map`].
pub fn snapshot_ctx_rows(
    maps: &ConfiguredKcrypto,
) -> Result<(Vec<CtxSnapshot>, u64), SnapshotError> {
    let rows = caller_rows(&maps.loaded.maps.ctx)?;
    Ok((rows, read_kctx_drops(maps)?))
}

/// Every row of a table of callers: `KCTX`, or `KLIB` for the crypto library.
pub(crate) fn caller_rows(table: &OwnedFd) -> Result<Vec<CtxSnapshot>, SnapshotError> {
    let (ncpu, value_len) = percpu_buffer_len(VCTX_SIZE)?;
    let mut out = Vec::new();
    let mut lanes: Vec<VCtx> = Vec::with_capacity(ncpu);
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: the key of both tables is KCtxKey, KCTX_KEY_SIZE bytes
        // (bpf-kcrypto map defs).
        let next =
            unsafe { map_get_next_key(table, key.as_deref(), KCTX_KEY_SIZE, "snapshot/ctx-iter") }?;
        let Some(k) = next else { break };
        key = Some(k.clone());
        let ctx_key = kctx_key_from_bytes(&k).ok_or_else(|| MapOpsError::LookupFailed {
            stage: "snapshot/ctx-key".to_owned(),
            errno: libc::EBADMSG,
        })?;
        // SAFETY: both are PerCpuHashMap<KCtxKey, VCtx>; VCtx is
        // VCTX_SIZE bytes (vctx_from_bytes); ncpu is possible_cpus.
        let raw = unsafe { map_lookup_bytes(table, &k, value_len, "snapshot/ctx-val") }?;
        lanes.clear();
        for c in 0..ncpu {
            let lane = raw
                .get(c * VCTX_SIZE..(c + 1) * VCTX_SIZE)
                .and_then(vctx_from_bytes)
                .ok_or_else(|| MapOpsError::LookupFailed {
                    stage: "snapshot/ctx-lane".to_owned(),
                    errno: libc::EBADMSG,
                })?;
            lanes.push(lane);
        }
        // F8a: checked lane fold — a saturated per-key row fails
        // the whole snapshot (ADR-0008 §(e): saturation refuses the
        // receipt).
        let val = try_fold_vctx(&lanes).ok_or_else(|| MapOpsError::LookupFailed {
            stage: "snapshot/ctx-lane-overflow".to_owned(),
            errno: libc::EOVERFLOW,
        })?;
        out.push(CtxSnapshot { key: ctx_key, val });
    }
    Ok(out)
}

/// Read the exact `KCTX_DROPS` refused-insert count (folded over
/// lanes × per-program slots, ADR-0013). Any lookup failure fails
/// loud, a missing slot included (same rule as the `snapshot_who`
/// loss counters). Cross-slot accumulation is checked: an overflow
/// refuses with `EOVERFLOW` (ADR-0008 §(e), same contract as
/// [`sum_u64_lanes`]).
pub(crate) fn read_kctx_drops(maps: &ConfiguredKcrypto) -> Result<u64, SnapshotError> {
    sum_kctx_drops(maps, 0..KCTX_DROPS_SLOTS)
}

/// The two parts of [`read_kctx_drops`]: for the crypto API, and for its library.
pub(crate) fn read_drops_by_table(maps: &ConfiguredKcrypto) -> Result<(u64, u64), SnapshotError> {
    let api = sum_kctx_drops(maps, 0..KPROG_LIBRARY)?;
    Ok((api, sum_kctx_drops(maps, KPROG_LIBRARY..KCTX_DROPS_SLOTS)?))
}

fn sum_kctx_drops(
    maps: &ConfiguredKcrypto,
    programs: std::ops::Range<u32>,
) -> Result<u64, SnapshotError> {
    let (ncpu, value_len) = percpu_buffer_len(8)?;
    let mut total = 0u64;
    for prog in programs {
        // SAFETY: KCTX_DROPS is PerCpuArray<u64> with one slot per
        // program (bpf-kcrypto map def); value_len is ncpu * 8.
        let raw = unsafe {
            map_lookup_bytes(
                &maps.loaded.maps.ctx_drops,
                &prog.to_le_bytes(),
                value_len,
                "snapshot/ctx-drops",
            )
        }?;
        let folded = sum_u64_lanes(&raw, ncpu)?;
        total = total.checked_add(folded).ok_or_else(|| {
            SnapshotError::Map(MapOpsError::LookupFailed {
                stage: "snapshot/ctx-drops-fold".to_owned(),
                errno: libc::EOVERFLOW,
            })
        })?;
    }
    Ok(total)
}

/// Checked sum of one `u64`-per-lane array slice (F8a + M1 lone-MAX):
/// a short buffer fails `EBADMSG` (same as before); a lane-sum
/// overflow fails `EOVERFLOW` (ADR-0008 §(e): saturation refuses the
/// receipt — never a silent wrap); and a lone-`MAX` lane refuses
/// with `EOVERFLOW` as well — a `MAX` counter already saturated
/// in-BPF (or in a prior fold), so even `0 + MAX` (which overflows
/// nothing) must not sum (same contract as [`try_fold_vctx`]'s
/// input refusal and [`sum_present_calls`]).
fn sum_u64_lanes(raw: &[u8], ncpu: usize) -> Result<u64, SnapshotError> {
    let mut total = 0u64;
    for c in 0..ncpu {
        let lane = raw
            .get(c * 8..(c + 1) * 8)
            .ok_or_else(|| MapOpsError::LookupFailed {
                stage: "snapshot/ctx-drops-lane".to_owned(),
                errno: libc::EBADMSG,
            })?;
        let mut word = [0u8; 8];
        word.copy_from_slice(lane);
        let val = u64::from_le_bytes(word);
        if val == u64::MAX {
            return Err(MapOpsError::LookupFailed {
                stage: "snapshot/ctx-drops-overflow".to_owned(),
                errno: libc::EOVERFLOW,
            }
            .into());
        }
        total = total
            .checked_add(val)
            .ok_or_else(|| MapOpsError::LookupFailed {
                stage: "snapshot/ctx-drops-overflow".to_owned(),
                errno: libc::EOVERFLOW,
            })?;
    }
    Ok(total)
}

/// Terminal ctx-v1 attribution account from one post-fence read (M1
/// early gate): rows + present sum + exact drops from the `KCTX` walk,
/// the `KTOT` system ledger, and the checked unknown difference. Every
/// field is fail-soft (`None` = unreadable, never a silent zero); the
/// judge recomputes the identity (see [`CtxTerminal`]).
pub fn snapshot_ctx_terminal(maps: &ConfiguredKcrypto) -> crate::kcrypto_snapshot::CtxTerminal {
    use crate::kcrypto_snapshot::{CtxTerminal, ParsedRow, parse_snapshot_row, read_ktot_checked};
    let (rows, present_calls, drops) = match snapshot_ctx(maps) {
        Ok((rows, drops)) => {
            // F8a: checked present sum — saturation refuses the
            // present operand (=> unknown None => the judge INVALIDs
            // the leg), same fail-soft shape as the checked_sub below.
            let present = sum_present_calls(&rows);
            (Some(rows.len() as u64), present, Some(drops))
        }
        Err(_) => (None, None, None),
    };
    // N5: checked KTOT fold — a saturated system ledger refuses the
    // system operand (EOVERFLOW → None, same fail-soft shape).
    let system_calls = read_ktot_checked(maps).ok().flatten().and_then(|totals| {
        match parse_snapshot_row(totals.as_bytes()) {
            Ok(ParsedRow::Totals { vagg }) => Some(vagg.calls),
            _ => None,
        }
    });
    let unknown_calls = match (system_calls, present_calls) {
        (Some(system), Some(present)) => system.checked_sub(present),
        _ => None,
    };
    CtxTerminal {
        rows,
        present_calls,
        system_calls,
        unknown_calls,
        drops,
    }
}

/// Checked sum of folded per-key `calls` (F8a + N5): `None` on
/// overflow or on an already-saturated input row (ADR-0008 §(e):
/// saturation refuses the receipt operand — never a silent wrap).
fn sum_present_calls(rows: &[CtxSnapshot]) -> Option<u64> {
    rows.iter().try_fold(0u64, |acc, row| {
        // N5: a MAX row is saturated in-BPF (or a saturated fold) —
        // refuse even when the running sum would not overflow.
        if row.val.calls == u64::MAX {
            return None;
        }
        acc.checked_add(row.val.calls)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_with_calls(calls: u64) -> CtxSnapshot {
        CtxSnapshot {
            key: KCtxKey::default(),
            val: VCtx {
                calls,
                ..VCtx::default()
            },
        }
    }

    /// Every per-CPU array slot exists while the map does, so a missing
    /// one means the wrong map: none of the loss counters may read it
    /// as "nothing was lost".
    #[test]
    fn missing_loss_counter_slot_refuses_instead_of_reading_zero() {
        use crate::kcrypto_backend::snapshot_who::{read_kqskip, read_kwho_drops};
        use crate::mapops::topology_tests::{sensor, with_failing_bpf, with_topology};
        let sensor = sensor();
        let read = |read: fn(&ConfiguredKcrypto) -> Result<u64, SnapshotError>| {
            with_failing_bpf(libc::ENOENT, || {
                with_topology(Some("0-3"), || read(&sensor)).0
            })
        };
        for (name, result) in [
            ("KATTRLOSS", read(read_kwho_drops)),
            ("KQSKIP", read(read_kqskip)),
            ("KCTX_DROPS", read(read_kctx_drops)),
        ] {
            assert!(
                matches!(
                    result,
                    Err(SnapshotError::Map(MapOpsError::LookupFailed {
                        errno: libc::ENOENT,
                        ..
                    }))
                ),
                "{name}: {result:?}"
            );
        }
    }

    #[test]
    fn present_sum_clean() {
        let rows = vec![snapshot_with_calls(100), snapshot_with_calls(23)];
        assert_eq!(sum_present_calls(&rows), Some(123));
        assert_eq!(sum_present_calls(&[]), Some(0));
    }

    #[test]
    fn present_sum_overflow_refuses() {
        // F8a (M1 review): ADR-0008 §(e) — saturation refuses the
        // receipt operand.
        let rows = vec![snapshot_with_calls(u64::MAX), snapshot_with_calls(1)];
        assert_eq!(sum_present_calls(&rows), None);
    }

    #[test]
    fn present_sum_refuses_already_saturated_row() {
        // N5 (A3 review): a lone MAX row is already saturated —
        // 0+MAX overflowing nothing must still refuse.
        let rows = vec![snapshot_with_calls(u64::MAX)];
        assert_eq!(sum_present_calls(&rows), None);
    }

    #[test]
    fn drops_lanes_clean() {
        let mut raw = vec![0u8; 16];
        raw[0..8].copy_from_slice(&40u64.to_le_bytes());
        raw[8..16].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(sum_u64_lanes(&raw, 2).unwrap(), 42);
    }

    #[test]
    fn drops_lanes_short_buffer_is_ebadmsg() {
        let raw = vec![0u8; 8];
        let err = sum_u64_lanes(&raw, 2).unwrap_err();
        let stage = format!("{err:?}");
        assert!(stage.contains("snapshot/ctx-drops-lane"), "{stage}");
    }

    #[test]
    fn drops_lanes_lone_max_refuses() {
        // M1: a lone MAX lane already saturated in-BPF (or in a prior
        // fold) — 0+MAX overflowing nothing must still refuse with
        // EOVERFLOW, never sum to MAX.
        let mut raw = vec![0u8; 16];
        raw[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        raw[8..16].copy_from_slice(&0u64.to_le_bytes());
        let err = sum_u64_lanes(&raw, 2).unwrap_err();
        let stage = format!("{err:?}");
        assert!(stage.contains("snapshot/ctx-drops-overflow"), "{stage}");
    }

    #[test]
    fn drops_lanes_overflow_is_eoverflow() {
        // F8a (M1 review): ADR-0008 §(e) — saturation refuses the
        // receipt, never a silent wrap.
        let mut raw = vec![0u8; 16];
        raw[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        raw[8..16].copy_from_slice(&1u64.to_le_bytes());
        let err = sum_u64_lanes(&raw, 2).unwrap_err();
        let stage = format!("{err:?}");
        assert!(stage.contains("snapshot/ctx-drops-overflow"), "{stage}");
    }
}
