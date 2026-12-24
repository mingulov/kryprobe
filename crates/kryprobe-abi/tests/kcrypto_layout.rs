// SPDX-License-Identifier: GPL-3.0-or-later
//! Frozen kcrypto aggregate-layout pins (userspace side).
//!
//! Every number below is computed BY HAND from the Task-2 brief (struct
//! field lists), not copied from compiler output: a mismatch means the
//! mirror drifted from the spec (or the BPF twin did — the privileged
//! exactness suite is the cross-workspace backstop).

use kryprobe_abi::kcrypto_agg::{
    KAGG_MAX_ENTRIES, KATTRLOSS_CAP, KATTRLOSS_SLOTS, KAgg, KCTL_GAP, KCTL_GENCHANGE, KCTL_HEALTH,
    KCTL_IDENT, KCTL_OVERFLOW, KCTX_KTHREAD, KCTX_PROC, KCTX_SOFTIRQ, KCTX_UNKNOWN, KConfig, KCtl,
    KFAM_AEAD, KFAM_AHASH, KFAM_AKCIPHER, KFAM_ANY, KFAM_RNG, KFAM_SHASH, KFAM_SK, KIDN_DROPS,
    KOP_ALLOC, KOP_DEC, KOP_DESTROY, KOP_DIGEST, KOP_ENC, KOP_FINUP, KOP_RESET, KOP_SETKEY,
    KQSKIP_SLOTS, KRES_ERR, KRES_OK, KRES_QUEUED, KRES_UNOBSERVED, KWHO_IDENTITY_PRESENT, N_KPROGS,
    VAgg, VKeyLen, VWho, fold_vkeylen, kattrloss_fold,
};

#[test]
fn kconfig_size_align_and_offsets_pinned() {
    assert_eq!(std::mem::size_of::<KConfig>(), 112);
    assert_eq!(std::mem::align_of::<KConfig>(), 4);
    assert_eq!(std::mem::offset_of!(KConfig, sk_req_base), 0);
    assert_eq!(std::mem::offset_of!(KConfig, async_tfm), 4);
    assert_eq!(std::mem::offset_of!(KConfig, tfm_alg), 8);
    assert_eq!(std::mem::offset_of!(KConfig, alg_name), 12);
    assert_eq!(std::mem::offset_of!(KConfig, alg_drv), 16);
    assert_eq!(std::mem::offset_of!(KConfig, task_flags), 20);
    assert_eq!(std::mem::offset_of!(KConfig, pf_kthread), 24);
    assert_eq!(std::mem::offset_of!(KConfig, aead_cryptlen_off), 28);
    assert_eq!(std::mem::offset_of!(KConfig, ahash_nbytes_off), 32);
    assert_eq!(std::mem::offset_of!(KConfig, shash_base), 36);
    assert_eq!(std::mem::offset_of!(KConfig, akcipher_base), 40);
    assert_eq!(std::mem::offset_of!(KConfig, task_real_parent), 44);
    assert_eq!(std::mem::offset_of!(KConfig, task_tgid), 48);
    assert_eq!(std::mem::offset_of!(KConfig, task_comm), 52);
    assert_eq!(std::mem::offset_of!(KConfig, parent_ok), 56);
    assert_eq!(std::mem::offset_of!(KConfig, _pad2), 57);
    assert_eq!(std::mem::offset_of!(KConfig, task_start_off), 60);
    assert_eq!(std::mem::offset_of!(KConfig, start_ok), 64);
    assert_eq!(std::mem::offset_of!(KConfig, _pad3), 65);
    assert_eq!(std::mem::offset_of!(KConfig, task_group_leader_off), 68);
    assert_eq!(std::mem::offset_of!(KConfig, gl_ok), 72);
    assert_eq!(std::mem::offset_of!(KConfig, _pad4), 73);
    assert_eq!(std::mem::offset_of!(KConfig, alg_name_len), 76);
    assert_eq!(std::mem::offset_of!(KConfig, alg_drv_len), 80);
    assert_eq!(std::mem::offset_of!(KConfig, aead_assoclen_off), 84);
    assert_eq!(std::mem::offset_of!(KConfig, aead_authsize_off), 88);
    assert_eq!(std::mem::offset_of!(KConfig, aead_base_off), 92);
    assert_eq!(std::mem::offset_of!(KConfig, sk_base_off), 96);
    assert_eq!(std::mem::offset_of!(KConfig, aead_len_ok), 100);
    assert_eq!(std::mem::offset_of!(KConfig, setkey_ok), 101);
    assert_eq!(std::mem::offset_of!(KConfig, ahash_base_ok), 102);
    assert_eq!(std::mem::offset_of!(KConfig, follow_keys), 103);
    assert_eq!(std::mem::offset_of!(KConfig, ahash_base_off), 104);
    assert_eq!(std::mem::offset_of!(KConfig, alg_flags_off), 108);
}

#[test]
fn kagg_size_align_and_offsets_pinned() {
    // 4 head bytes + 16 x u64 + 16 x u64 = 260, packed (align 1): any
    // u64-aligned layout would round to a multiple of 8.
    assert_eq!(std::mem::size_of::<KAgg>(), 260);
    assert_eq!(std::mem::align_of::<KAgg>(), 1);
    assert_eq!(std::mem::offset_of!(KAgg, fam), 0);
    assert_eq!(std::mem::offset_of!(KAgg, op), 1);
    assert_eq!(std::mem::offset_of!(KAgg, res), 2);
    assert_eq!(std::mem::offset_of!(KAgg, ctx), 3);
    assert_eq!(std::mem::offset_of!(KAgg, alg), 4);
    assert_eq!(std::mem::offset_of!(KAgg, drv), 132);
}

#[test]
fn vagg_size_align_and_offsets_pinned() {
    // 7 named scalars + 8 histogram lanes = 15 x u64 = 120. Field order
    // is the brief's verbatim `VAgg { calls, bytes, ok, errors, queued,
    // first_ns, last_ns, lat }` (C8 names the 7th scalar `ok`; the brief
    // literal fixes its position third, with the result counters).
    assert_eq!(std::mem::size_of::<VAgg>(), 120);
    assert_eq!(std::mem::align_of::<VAgg>(), 8);
    assert_eq!(std::mem::offset_of!(VAgg, calls), 0);
    assert_eq!(std::mem::offset_of!(VAgg, bytes), 8);
    assert_eq!(std::mem::offset_of!(VAgg, ok), 16);
    assert_eq!(std::mem::offset_of!(VAgg, errors), 24);
    assert_eq!(std::mem::offset_of!(VAgg, queued), 32);
    assert_eq!(std::mem::offset_of!(VAgg, first_ns), 40);
    assert_eq!(std::mem::offset_of!(VAgg, last_ns), 48);
    assert_eq!(std::mem::offset_of!(VAgg, lat), 56);
}

#[test]
fn kctl_size_align_and_offsets_pinned() {
    // kind u8 + 3 pad + 5 x u64 = 48.
    assert_eq!(std::mem::size_of::<KCtl>(), 48);
    assert_eq!(std::mem::align_of::<KCtl>(), 8);
    assert_eq!(std::mem::offset_of!(KCtl, kind), 0);
    assert_eq!(std::mem::offset_of!(KCtl, key_hash), 8);
    assert_eq!(std::mem::offset_of!(KCtl, val0), 16);
    assert_eq!(std::mem::offset_of!(KCtl, val1), 24);
    assert_eq!(std::mem::offset_of!(KCtl, val2), 32);
    assert_eq!(std::mem::offset_of!(KCtl, val3), 40);
}

#[test]
fn k5_who_mirror_sizes() {
    assert_eq!(std::mem::size_of::<VWho>(), 112);
    assert_eq!(std::mem::offset_of!(VWho, cgroup), 24);
    assert_eq!(std::mem::offset_of!(VWho, stack), 52);
    // Full hand-computed layout (brief verbatim field order + the F01
    // provenance tail): comm[16] @0, tid @16, uid @20, cgroup @24,
    // ppid @32, pcomm[16] @36, stack @52, calls @56, first_ns @64,
    // last_ns @72, identity_present @80, _rsv @84. Append-only: every
    // pre-F01 offset above is unchanged.
    assert_eq!(std::mem::align_of::<VWho>(), 8);
    assert_eq!(std::mem::offset_of!(VWho, comm), 0);
    assert_eq!(std::mem::offset_of!(VWho, tid), 16);
    assert_eq!(std::mem::offset_of!(VWho, uid), 20);
    assert_eq!(std::mem::offset_of!(VWho, ppid), 32);
    assert_eq!(std::mem::offset_of!(VWho, pcomm), 36);
    assert_eq!(std::mem::offset_of!(VWho, calls), 56);
    assert_eq!(std::mem::offset_of!(VWho, first_ns), 64);
    assert_eq!(std::mem::offset_of!(VWho, last_ns), 72);
    assert_eq!(std::mem::offset_of!(VWho, identity_present), 80);
    assert_eq!(std::mem::offset_of!(VWho, _rsv), 84);
    assert_eq!(KWHO_IDENTITY_PRESENT, 1);
}

#[test]
fn p2_keylen_mirror_sizes() {
    // v0.5.0 P2: 2 x u64 tallies + 3 x u32 lengths/flag + 1 x i32
    // errno = 32B, align 8, zero padding (tallies first).
    assert_eq!(std::mem::size_of::<VKeyLen>(), 32);
    assert_eq!(std::mem::align_of::<VKeyLen>(), 8);
    assert_eq!(std::mem::offset_of!(VKeyLen, success_obs), 0);
    assert_eq!(std::mem::offset_of!(VKeyLen, failed_obs), 8);
    assert_eq!(std::mem::offset_of!(VKeyLen, first_len), 16);
    assert_eq!(std::mem::offset_of!(VKeyLen, last_len), 20);
    assert_eq!(std::mem::offset_of!(VKeyLen, mixed), 24);
    assert_eq!(std::mem::offset_of!(VKeyLen, last_status), 28);
    assert_eq!(KAGG_MAX_ENTRIES, 1024);
}

#[test]
fn kattrloss_flag_pins() {
    // F02/BPF2: attribution loss rides its own per-program
    // `PerCpuArray<u64>` (one slot per program ordinal), folded with
    // saturation at 255 into `who_drops` — a flag, never an exact
    // lost-call count. The fold units below pin the cap contract the
    // BPF lane increment and the host reader both mirror.
    assert_eq!(KATTRLOSS_SLOTS, N_KPROGS);
    assert_eq!(KATTRLOSS_SLOTS, 26);
    // Twin: the separate omission counter sizes identically (one slot per
    // program ordinal).
    assert_eq!(KQSKIP_SLOTS, N_KPROGS);
    assert_eq!(KQSKIP_SLOTS, 26);
    assert_eq!(KATTRLOSS_CAP, 255);
    assert_eq!(kattrloss_fold(&[]), 0);
    assert_eq!(kattrloss_fold(&[0, 0, 0]), 0);
    assert_eq!(kattrloss_fold(&[1]), 1);
    assert_eq!(kattrloss_fold(&[1, 2, 3]), 6);
    assert_eq!(kattrloss_fold(&[255, 1]), 255, "fold saturates at the cap");
    assert_eq!(
        kattrloss_fold(&[u64::MAX, u64::MAX]),
        255,
        "fold never wraps, however large the lanes"
    );
}

#[test]
fn kcrypto_enum_values_pinned() {
    // Families: alloc/destroy carry no resolved family (ANY).
    assert_eq!(KFAM_ANY, 0);
    assert_eq!(KFAM_SK, 1);
    assert_eq!(KFAM_AEAD, 2);
    assert_eq!(KFAM_AHASH, 3);
    assert_eq!(KFAM_SHASH, 4);
    assert_eq!(KFAM_AKCIPHER, 5);
    // v0.5.0 Issue 5: RNG reseed rows (the reset hook only).
    assert_eq!(KFAM_RNG, 6);
    // Ops: one per attach point, digest shared by ahash/shash.
    assert_eq!(KOP_ALLOC, 1);
    assert_eq!(KOP_DESTROY, 2);
    assert_eq!(KOP_ENC, 3);
    assert_eq!(KOP_DEC, 4);
    assert_eq!(KOP_DIGEST, 5);
    assert_eq!(KOP_FINUP, 6);
    // v0.5.0 Issue 5: the RNG reseed op (reset rows carry it).
    assert_eq!(KOP_RESET, 11);
    // v0.5.0 P2: the setkey identity-hash domain tag (KKEYLEN keys
    // only — setkey emits no KAGG row, so no row ever carries it).
    assert_eq!(KOP_SETKEY, 10);
    // RES per C7: the fexit sensor classifies every int-returning call;
    // void-return destroy lands in UNOBSERVED (alloc via ERR_PTR).
    assert_eq!(KRES_OK, 0);
    assert_eq!(KRES_ERR, 1);
    assert_eq!(KRES_QUEUED, 2);
    assert_eq!(KRES_UNOBSERVED, 3);
    // CTX order per C7: process, kthread, softirq, unknown (a failed task
    // read).
    assert_eq!(KCTX_PROC, 0);
    assert_eq!(KCTX_KTHREAD, 1);
    assert_eq!(KCTX_SOFTIRQ, 2);
    assert_eq!(KCTX_UNKNOWN, 3);
    // Ring kinds per C6: the BPF emits IDENT + OVERFLOW only; the rest
    // are reserved (zero-pinned by the privileged suite).
    assert_eq!(KCTL_IDENT, 1);
    assert_eq!(KCTL_GENCHANGE, 2);
    assert_eq!(KCTL_GAP, 3);
    assert_eq!(KCTL_OVERFLOW, 4);
    assert_eq!(KCTL_HEALTH, 5);
    // Reserved KIDN key: ring-reserve-failure counter.
    assert_eq!(KIDN_DROPS, u64::MAX);
}

/// Two CPUs each saw one successful setkey with a different length: no
/// lane is mixed on its own, so only the fold can tell.
#[test]
fn keylen_fold_finds_lengths_that_differ_across_cpus() {
    let lane = |len, ok, failed, status| VKeyLen {
        success_obs: ok,
        failed_obs: failed,
        first_len: len,
        last_len: len,
        mixed: 0,
        last_status: status,
    };
    let idle = VKeyLen::default();
    let mixed = fold_vkeylen(&[lane(16, 1, 0, 0), idle, lane(32, 1, 0, 0)]);
    assert_eq!((mixed.success_obs, mixed.mixed), (2, 1));
    let same = fold_vkeylen(&[idle, lane(16, 3, 0, 0), lane(16, 4, 2, -22)]);
    assert_eq!(same, lane(16, 7, 2, -22));
    // A zero length is a length, not an idle lane.
    assert_eq!(
        fold_vkeylen(&[lane(0, 1, 0, 0), lane(16, 1, 0, 0)]).mixed,
        1
    );
    let failed_only = fold_vkeylen(&[idle, lane(0, 0, 5, -22)]);
    assert_eq!((failed_only.success_obs, failed_only.failed_obs), (0, 5));
    assert_eq!((failed_only.mixed, failed_only.last_status), (0, -22));
}

/// The sensor writes these values, so the places of their fields are fixed.
#[test]
fn values_about_keys_are_read_from_their_places() {
    use kryprobe_abi::kcrypto_agg::{VKeyUse, VTfmKey};
    assert_eq!((size_of::<VTfmKey>(), size_of::<VKeyUse>()), (24, 24));
    let words =
        |words: &[u64]| -> Vec<u8> { words.iter().flat_map(|word| word.to_le_bytes()).collect() };
    let key = VTfmKey {
        alg: 7,
        key_bytes: 32,
        _pad: 0,
        set_ns: 9,
    };
    assert_eq!(VTfmKey::from_bytes(&words(&[7, 32, 9])), Some(key));
    assert_eq!(VTfmKey::from_bytes(&words(&[7, 32])), None);
    // Three CPUs, of which the second never used the key.
    let used = VKeyUse::sum(&words(&[2, 32, 5, 0, 0, 0, 3, 48, 5]));
    let expected = VKeyUse {
        calls: 5,
        bytes: 80,
        kh: 5,
    };
    assert_eq!(used, expected);
}
