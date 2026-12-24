// SPDX-License-Identifier: GPL-3.0-or-later
//! K1 Task 2: frozen kcrypto aggregate-layout pins (userspace side).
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
    KQSKIP_SLOTS, KRES_ERR, KRES_OK, KRES_QUEUED, KRES_UNOBSERVED, KWHO_IDENTITY_PRESENT, KWhoKey,
    N_KPROGS, VAgg, VKeyLen, VParams, VWho, fold_vkeylen, kattrloss_fold,
};

#[test]
fn kconfig_size_align_and_offsets_pinned() {
    // 11 x u32 (44B K1 head: the 6 P2/task offsets + pf_kthread + the
    // AEAD/ahash length offsets + shash_base + akcipher_base as 11th
    // word (D3 M4 claims the former zero pad — wire bytes unchanged);
    // brief C2 + the K4-fix3 shash resolution) + 7 x u32 K5 offsets + 2 flag
    // bytes + 2 pad bytes (76B) + ctx-v1 u32 start offset + flag byte +
    // 3 pad bytes (84B) + ctx-v1 u32 group-leader offset + flag byte +
    // 3 pad bytes = 92B + 2 x u32 R4-M1 scan bounds + the D3
    // `type_tfmsize_off` word (alloc-chase fix) = 104B + the v0.5.0
    // P2/P3 tail (4 AEAD/frontend words + 3 gate bytes + 1 pad) = 124B
    // + the words for key lengths and queued requests = 132B.
    // Append-only: every K1/K5/ctx-v1 offset below is unchanged.
    assert_eq!(std::mem::size_of::<KConfig>(), 132);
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
    assert_eq!(std::mem::offset_of!(KConfig, cra_blocksize), 56);
    assert_eq!(std::mem::offset_of!(KConfig, cra_ivsize), 60);
    assert_eq!(std::mem::offset_of!(KConfig, cra_min_keysize), 64);
    assert_eq!(std::mem::offset_of!(KConfig, cra_max_keysize), 68);
    assert_eq!(std::mem::offset_of!(KConfig, parent_ok), 72);
    assert_eq!(std::mem::offset_of!(KConfig, params_ok), 73);
    assert_eq!(std::mem::offset_of!(KConfig, _pad2), 74);
    assert_eq!(std::mem::offset_of!(KConfig, task_start_off), 76);
    assert_eq!(std::mem::offset_of!(KConfig, start_ok), 80);
    assert_eq!(std::mem::offset_of!(KConfig, _pad3), 81);
    assert_eq!(std::mem::offset_of!(KConfig, task_group_leader_off), 84);
    assert_eq!(std::mem::offset_of!(KConfig, gl_ok), 88);
    assert_eq!(std::mem::offset_of!(KConfig, _pad4), 89);
    assert_eq!(std::mem::offset_of!(KConfig, alg_name_len), 92);
    assert_eq!(std::mem::offset_of!(KConfig, alg_drv_len), 96);
    assert_eq!(std::mem::offset_of!(KConfig, type_tfmsize_off), 100);
    assert_eq!(std::mem::offset_of!(KConfig, aead_assoclen_off), 104);
    assert_eq!(std::mem::offset_of!(KConfig, aead_authsize_off), 108);
    assert_eq!(std::mem::offset_of!(KConfig, aead_base_off), 112);
    assert_eq!(std::mem::offset_of!(KConfig, sk_base_off), 116);
    assert_eq!(std::mem::offset_of!(KConfig, aead_len_ok), 120);
    assert_eq!(std::mem::offset_of!(KConfig, setkey_ok), 121);
    assert_eq!(std::mem::offset_of!(KConfig, ahash_base_ok), 122);
    assert_eq!(std::mem::offset_of!(KConfig, _pad5), 123);
    assert_eq!(std::mem::offset_of!(KConfig, ahash_base_off), 124);
    assert_eq!(std::mem::offset_of!(KConfig, alg_flags_off), 128);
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
    assert_eq!(std::mem::size_of::<KWhoKey>(), 16);
    assert_eq!(std::mem::size_of::<VWho>(), 112);
    assert_eq!(std::mem::offset_of!(VWho, cgroup), 24);
    assert_eq!(std::mem::offset_of!(VWho, stack), 52);
    // Full hand-computed layout (brief verbatim field order + the F01
    // provenance tail): comm[16] @0, tid @16, uid @20, cgroup @24,
    // ppid @32, pcomm[16] @36, stack @52, calls @56, first_ns @64,
    // last_ns @72, identity_present @80, _rsv @84. Append-only: every
    // pre-F01 offset above is unchanged.
    assert_eq!(std::mem::align_of::<KWhoKey>(), 8);
    assert_eq!(std::mem::align_of::<VWho>(), 8);
    assert_eq!(std::mem::offset_of!(KWhoKey, kh), 0);
    assert_eq!(std::mem::offset_of!(KWhoKey, tgid), 8);
    assert_eq!(std::mem::offset_of!(KWhoKey, _pad), 12);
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
fn k5_params_mirror_sizes() {
    // 4 x u32, no padding (16B per-kh crypto params).
    assert_eq!(std::mem::size_of::<VParams>(), 16);
    assert_eq!(std::mem::align_of::<VParams>(), 4);
    assert_eq!(std::mem::offset_of!(VParams, blocksize), 0);
    assert_eq!(std::mem::offset_of!(VParams, ivsize), 4);
    assert_eq!(std::mem::offset_of!(VParams, min_keysize), 8);
    assert_eq!(std::mem::offset_of!(VParams, max_keysize), 12);
}

#[test]
fn kattrloss_flag_pins() {
    // F02/BPF2: attribution loss rides its own per-program
    // `PerCpuArray<u64>` (one slot per program ordinal), folded with
    // saturation at 255 into `who_drops` — a flag, never an exact
    // lost-call count. The fold units below pin the cap contract the
    // BPF lane increment and the host reader both mirror.
    assert_eq!(KATTRLOSS_SLOTS, N_KPROGS);
    assert_eq!(KATTRLOSS_SLOTS, 25);
    // Tier-2 C5 twin: the separate omission counter sizes
    // identically (one slot per program ordinal).
    assert_eq!(KQSKIP_SLOTS, N_KPROGS);
    assert_eq!(KQSKIP_SLOTS, 25);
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
