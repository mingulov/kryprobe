// SPDX-License-Identifier: GPL-2.0-only
//! Verdict decisions shared between the BPF programs and host tests
//! (SINGLE SOURCE, not twinned).
//!
//! These four functions are the exact decision code the `kcrypto`
//! object calls; host truth-table tests below execute the same
//! source. They live in this GPL-2.0-only crate — NOT in
//! `kryprobe-abi` (GPL-3.0-or-later) — because the BPF objects are
//! GPL-2.0-only works and v2-only/v3 are incompatible (tier-2 C3
//! license MAJOR; owner-approved relocation home). The `KRES_*`
//! verdict constants are twinned from `kryprobe-abi` (canonical
//! host defs) and their values pinned literally below.

#![cfg_attr(not(test), no_std)]

/// Result `KAgg.res`: return 0 (or a valid pointer on the alloc path).
/// Twin of `kryprobe_abi::kcrypto_agg::KRES_OK` (value-pinned below).
pub const KRES_OK: u8 = 0;
/// Result: negative return other than the queued pair (alloc: `ERR_PTR`).
/// Twin of `kryprobe_abi::kcrypto_agg::KRES_ERR` (value-pinned below).
pub const KRES_ERR: u8 = 1;
/// Result: `-EINPROGRESS`/`-EBUSY` return (async-queued).
/// Twin of `kryprobe_abi::kcrypto_agg::KRES_QUEUED` (value-pinned below).
pub const KRES_QUEUED: u8 = 2;
/// Result: unobservable — void-return `crypto_destroy_tfm` only. Rows
/// with this `res` carry `calls` but no `ok`/`errors`/`queued` count
/// (there is no return value to classify).
/// Twin of `kryprobe_abi::kcrypto_agg::KRES_UNOBSERVED` (value-pinned below).
pub const KRES_UNOBSERVED: u8 = 3;

/// Classify a SYNC crypto return by sign: the
/// `crypto_akcipher_sync_*` wrappers run the op through
/// `crypto_wait_req` — which waits away BOTH `-EINPROGRESS` and
/// `-EBUSY` (`include/linux/crypto.h`) — and free the request
/// before returning, so NO return is "still queued": any negative
/// (including a terminal `-EBUSY` from the completion callback) is
/// a terminal error, while zero (encrypt ok) and positive
/// (decrypt's output length, `?: data.dlen` in `crypto/akcipher.c`)
/// are ok. `crypto_rng_reset` (v0.5.0 Issue 5) shares the
/// decision: it returns a synchronous errno with no async
/// completion (`include/crypto/rng.h`: 0 ok, negative error),
/// so negatives are terminal errors and zero is ok.
///
/// SINGLE SOURCE (tier-2 C2, relocated tier-2 C3): the BPF sync
/// legs call this function — it is NOT twinned like the identity
/// hash, because twinning is only verifiable when live traffic
/// exercises both sides identically, and the sync/terminal paths
/// lack live triggers (decrypt fails below the wrapper on
/// available hosts). Host truth-table tests below pin these
/// decisions deterministically.
#[inline(always)]
#[must_use]
pub fn classify_sync_ret(ret: i32) -> u8 {
    if ret < 0 { KRES_ERR } else { KRES_OK }
}

/// Byte charge for a classified verdict given the observed length:
/// a QUEUED verdict on a gated raw leg charges 0 — on the queued
/// path the request lifetime at fexit is unproven (a completion
/// can free or reuse the storage), so the field may hold an
/// unrelated value; update/finup additionally return WITHOUT the
/// `*_finish` `nbytes` restore, so the field holds the
/// buffered-adjusted value, not the caller's input length
/// (`crypto/ahash.c`). The call still counts via `res`, but
/// charges no bytes, never a lie. All other verdicts charge the
/// observed length verbatim.
///
/// SINGLE SOURCE (tier-2 C2, relocated tier-2 C3, extended tier-2
/// C5): the BPF gated legs (ahash five + skcipher/AEAD four)
/// call this function (same non-twinning rationale as
/// [`classify_sync_ret`]: no live queued trigger exists).
///
/// LAZY READER (tier-2 C3): the length arrives as a closure, not a
/// value — a by-value argument would evaluate the `req->nbytes`
/// probe read on the queued path too, where the request lifetime
/// at fexit is unproven. The reader runs only for non-queued
/// verdicts (the host test pins never-called on QUEUED).
#[inline(always)]
#[must_use]
pub fn nbytes_for_res(res: u8, read_observed: impl FnOnce() -> u64) -> u64 {
    if res == KRES_QUEUED {
        0
    } else {
        read_observed()
    }
}

/// Identity chase for a classified verdict (tier-2 C4 MAJOR,
/// extended tier-2 C5): a QUEUED verdict on a gated raw leg
/// (ahash five + skcipher/AEAD four) must not run the
/// `req -> base -> tfm -> __crt_alg` chase — on the queued path
/// the crypto engine can run completion independently of the
/// submitter reaching fexit (`crypto/crypto_engine.c`), so the
/// request lifetime at fexit is unproven and the chased
/// identity could come from a freed or reprogrammed request.
/// QUEUED yields 0 WITHOUT running the chase (the caller counts
/// the observation unattributed); every other verdict runs it
/// verbatim.
///
/// SINGLE SOURCE (same non-twinning rationale as
/// [`nbytes_for_res`]: no live queued trigger exists).
///
/// LAZY CHASE: the chase arrives as a closure — a by-value
/// argument would evaluate the probe reads on the queued path
/// too. The host test pins never-called on QUEUED.
#[inline(always)]
#[must_use]
pub fn chase_for_res(res: u8, chase: impl FnOnce() -> u64) -> u64 {
    if res == KRES_QUEUED { 0 } else { chase() }
}

/// `KERR` input for a classified verdict given the raw return: only
/// ERR verdicts record — a positive return (decrypt's output
/// length) or a queued return is not an errno, so recording it
/// would both waste the insert-if-absent slot and disagree with
/// the verdict (which counts it ok or queued, never errors).
///
/// SINGLE SOURCE (tier-2 C2, relocated tier-2 C3): `observe()`
/// calls this function (same non-twinning rationale as
/// [`classify_sync_ret`]).
#[inline(always)]
#[must_use]
pub fn kerr_for_res(res: u8, ret: i32) -> i32 {
    if res == KRES_ERR { ret } else { 0 }
}

/// `LTfm.flags` bit 2: the alloc-return `aux` word carries the
/// allocation-time `crypto_tfm.crt_flags` snapshot (v0.5.0 P1).
/// Twin of `kryprobe_abi::kcrypto_lifecycle::LTFM_TFMFLAGS_OK`
/// (value-pinned below).
pub const LTFM_TFMFLAGS_OK: u16 = 0x0004;

/// `KSETKEY` map value: the transform was allocated (or first
/// observed) with no setkey outcome recorded in the map yet.
pub const KSETKEY_NONE: u8 = 1;
/// `KSETKEY` map value: a setkey succeeded on this transform
/// (sticky — a later failed rekey never downgrades it, mirroring
/// the host tracker's presence semantics).
pub const KSETKEY_SUCCESS: u8 = 2;
/// `KSETKEY` map value: setkey attempts were observed in the map
/// and none succeeded since attachment.
pub const KSETKEY_FAILED: u8 = 3;

/// Next `KSETKEY` map value after one setkey outcome (v0.5.0 P4):
/// success is sticky; any non-success previous value (including
/// absent/zero and unrecognized bytes) resolves by the new
/// outcome alone — success proves presence, failure records that
/// no map-observed success stands. The map is kernel-side
/// observed-since-attach inventory; the host tracker's
/// `PreAttach` overlay (creation boundary) stays authoritative
/// for rendered evidence.
///
/// SINGLE SOURCE (same non-twinning rationale as
/// [`classify_sync_ret`]: the BPF setkey exit legs call this
/// function; host tests pin the shipped code itself).
#[inline(always)]
#[must_use]
pub fn setkey_map_next(prev: u8, success: bool) -> u8 {
    if success || prev == KSETKEY_SUCCESS {
        KSETKEY_SUCCESS
    } else {
        KSETKEY_FAILED
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn kres_twins_match_abi_values() {
        // The verdict constants twin `kryprobe_abi::kcrypto_agg`
        // (canonical host defs — unimportable here, GPL-3.0):
        // pin THIS twin's wire values literally so its own drift
        // fails loudly. (The BPF-side twins pin against abi's
        // values end-to-end via the lane oracles, which decode
        // rows with abi's consts.)
        assert_eq!(
            (KRES_OK, KRES_ERR, KRES_QUEUED, KRES_UNOBSERVED),
            (0, 1, 2, 3)
        );
    }

    #[test]
    fn tfmflags_and_setkey_twins_match_abi_values() {
        // `LTFM_TFMFLAGS_OK` twins
        // `kryprobe_abi::kcrypto_lifecycle::LTFM_TFMFLAGS_OK`;
        // the `KSETKEY_*` values twin the ABI map-value table.
        // Pin literally so drift fails loudly here.
        assert_eq!(LTFM_TFMFLAGS_OK, 0x0004);
        assert_eq!((KSETKEY_NONE, KSETKEY_SUCCESS, KSETKEY_FAILED), (1, 2, 3));
    }

    #[test]
    fn setkey_map_next_is_sticky_on_success() {
        // v0.5.0 P4 deterministic pin (same source the BPF setkey
        // exit legs call): a proven success is sticky across a
        // failed rekey; absence (0) and NONE resolve by outcome;
        // FAILED upgrades on success; unrecognized previous bytes
        // never masquerade as success.
        assert_eq!(setkey_map_next(KSETKEY_NONE, true), KSETKEY_SUCCESS);
        assert_eq!(setkey_map_next(KSETKEY_NONE, false), KSETKEY_FAILED);
        assert_eq!(setkey_map_next(KSETKEY_SUCCESS, false), KSETKEY_SUCCESS);
        assert_eq!(setkey_map_next(KSETKEY_SUCCESS, true), KSETKEY_SUCCESS);
        assert_eq!(setkey_map_next(KSETKEY_FAILED, true), KSETKEY_SUCCESS);
        assert_eq!(setkey_map_next(KSETKEY_FAILED, false), KSETKEY_FAILED);
        assert_eq!(setkey_map_next(0, true), KSETKEY_SUCCESS);
        assert_eq!(setkey_map_next(0, false), KSETKEY_FAILED);
        assert_eq!(setkey_map_next(99, true), KSETKEY_SUCCESS);
        assert_eq!(setkey_map_next(99, false), KSETKEY_FAILED);
    }

    #[test]
    fn sync_classifier_is_by_sign() {
        // Tier-2 C2 deterministic pin of the BPF sync-akcipher
        // decision (same source the object calls): no return is
        // queued — negatives are terminal errors (-16/-115
        // included: the sync wrappers wait those away, so any
        // negative here is terminal), zero and positive
        // (decrypt's output length) are ok. Pre-fix this logic
        // lived only in BPF (a behaviorally-correct but
        // host-untestable twin); the pin locks the shipped code
        // itself against future drift.
        for ret in [0, 1, 250, i32::MAX] {
            assert_eq!(classify_sync_ret(ret), KRES_OK, "ret {ret}");
        }
        for ret in [-1, -5, -16, -38, -115, i32::MIN] {
            assert_eq!(classify_sync_ret(ret), KRES_ERR, "ret {ret}");
        }
    }

    #[test]
    fn queued_verdict_charges_no_bytes() {
        // Tier-2 C2 deterministic pin of the BPF update/finup rule
        // (same source the object calls): QUEUED charges 0 for any
        // observed length (the field holds the buffered-adjusted
        // value then, never the caller's input length); every
        // other verdict charges it verbatim, including a 0
        // observation. Pre-fix this rule lived only in BPF inline
        // legs; the pin locks the shipped code itself. Tier-2 C3:
        // the reader is LAZY — QUEUED never calls it (the queued
        // request lifetime at fexit is unproven, so the probe
        // read must not run there); every other verdict calls it
        // exactly once.
        for observed in [0, 1, 300, u64::from(u32::MAX)] {
            let calls = Cell::new(0u32);
            // (Factory: `FnOnce` takes the reader by value, and
            // one counter serves all five verdicts.)
            let mk_read = || {
                let calls = &calls;
                move || {
                    calls.set(calls.get() + 1);
                    observed
                }
            };
            assert_eq!(nbytes_for_res(KRES_QUEUED, mk_read()), 0);
            assert_eq!(calls.get(), 0, "QUEUED never reads (obs {observed})");
            for res in [KRES_OK, KRES_ERR, KRES_UNOBSERVED, 9] {
                calls.set(0);
                assert_eq!(nbytes_for_res(res, mk_read()), observed, "res {res}");
                assert_eq!(calls.get(), 1, "res {res} reads once");
            }
        }
    }

    #[test]
    fn queued_verdict_skips_identity_chase() {
        // Tier-2 C4 deterministic pin of the BPF ahash rule
        // (same source the object calls): QUEUED yields 0
        // without running the chase (unproven request
        // lifetime — the engine may complete before the
        // submitter reaches fexit); every other verdict runs
        // it exactly once and yields its value.
        for chased in [0, 1, 0xffff_ffff_ffff_0000] {
            let calls = Cell::new(0u32);
            let mk_chase = || {
                let calls = &calls;
                move || {
                    calls.set(calls.get() + 1);
                    chased
                }
            };
            assert_eq!(chase_for_res(KRES_QUEUED, mk_chase()), 0);
            assert_eq!(calls.get(), 0, "QUEUED never chases");
            for res in [KRES_OK, KRES_ERR, KRES_UNOBSERVED, 9] {
                calls.set(0);
                assert_eq!(chase_for_res(res, mk_chase()), chased, "res {res}");
                assert_eq!(calls.get(), 1, "res {res} chases once");
            }
        }
    }

    #[test]
    fn kerr_records_errors_only() {
        // Tier-2 C2 deterministic pin of the BPF KERR gate (same
        // source the object calls): only ERR verdicts record the
        // raw return; ok/queued verdicts record 0 even for nonzero
        // returns (a positive decrypt length must never consume
        // the insert-if-absent slot). Pre-fix this gate lived only
        // in BPF (`observe`); the pin locks the shipped code
        // itself.
        for ret in [0, 1, 250, -5, -16, -115] {
            assert_eq!(kerr_for_res(KRES_ERR, ret), ret, "ret {ret}");
            assert_eq!(kerr_for_res(KRES_OK, ret), 0, "ret {ret}");
            assert_eq!(kerr_for_res(KRES_QUEUED, ret), 0, "ret {ret}");
            assert_eq!(kerr_for_res(KRES_UNOBSERVED, ret), 0, "ret {ret}");
        }
    }
}
