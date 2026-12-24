// SPDX-License-Identifier: GPL-3.0-or-later
//! M1 Task 01: frozen ctx-v1 layout pins (ADR-0008 §§(a)–(c),(f)).
//!
//! Every number below is computed BY HAND from ADR-0008, not copied
//! from compiler output: a mismatch means the mirror drifted from the
//! contract (the Task-02 BPF twin + privileged exactness suite join as
//! the cross-workspace backstop when the BPF side lands).

use kryprobe_abi::kcrypto_ctx::{
    KCTL_CTX_OVERFLOW, KCTLCLOSED_CLOSED, KCTLCLOSED_OPEN, KCTLCOUNT_SLOTS, KCTX_DROPS_SLOTS,
    KCTX_MAX_ENTRIES, KCtxKey, VCtx, kctx_entry_bytes, kctx_map_bytes,
};

#[test]
fn kctx_key_size_align_and_offsets_pinned() {
    // u64 kh @0, u64 cgroup @8, u32 tgid @16, u32 uid @20,
    // u64 start_ns @24, u32 key_bytes @32, i32 errno @36, u64 caller @40:
    // 48B, align 8, zero padding.
    assert_eq!(std::mem::size_of::<KCtxKey>(), 48);
    assert_eq!(std::mem::align_of::<KCtxKey>(), 8);
    assert_eq!(std::mem::offset_of!(KCtxKey, kh), 0);
    assert_eq!(std::mem::offset_of!(KCtxKey, cgroup), 8);
    assert_eq!(std::mem::offset_of!(KCtxKey, tgid), 16);
    assert_eq!(std::mem::offset_of!(KCtxKey, uid), 20);
    assert_eq!(std::mem::offset_of!(KCtxKey, start_ns), 24);
    assert_eq!(std::mem::offset_of!(KCtxKey, key_bytes), 32);
    assert_eq!(std::mem::offset_of!(KCtxKey, errno), 36);
    assert_eq!(std::mem::offset_of!(KCtxKey, caller), 40);
}

#[test]
fn vctx_size_align_and_offsets_pinned() {
    // 7 x u64 head (56B, unchanged) + the v0.5.0 P3 AEAD tail
    // (4 x u64 sums/tallies + u32 value + u32 flag + 2 x u64
    // tallies = 56B) = 112B, align 8, zero padding.
    // Append-only: every pre-P3 offset above is unchanged.
    assert_eq!(std::mem::size_of::<VCtx>(), 112);
    assert_eq!(std::mem::align_of::<VCtx>(), 8);
    assert_eq!(std::mem::offset_of!(VCtx, calls), 0);
    assert_eq!(std::mem::offset_of!(VCtx, bytes), 8);
    assert_eq!(std::mem::offset_of!(VCtx, ok), 16);
    assert_eq!(std::mem::offset_of!(VCtx, errors), 24);
    assert_eq!(std::mem::offset_of!(VCtx, queued), 32);
    assert_eq!(std::mem::offset_of!(VCtx, first_ns), 40);
    assert_eq!(std::mem::offset_of!(VCtx, last_ns), 48);
    assert_eq!(std::mem::offset_of!(VCtx, assoclen_bytes), 56);
    assert_eq!(std::mem::offset_of!(VCtx, assoclen_unknown), 64);
    assert_eq!(std::mem::offset_of!(VCtx, cryptlen_bytes), 72);
    assert_eq!(std::mem::offset_of!(VCtx, cryptlen_unknown), 80);
    assert_eq!(std::mem::offset_of!(VCtx, authsize_value), 88);
    assert_eq!(std::mem::offset_of!(VCtx, authsize_mixed), 92);
    assert_eq!(std::mem::offset_of!(VCtx, authsize_known), 96);
    assert_eq!(std::mem::offset_of!(VCtx, authsize_unknown), 104);
}

#[test]
fn capacity_fence_and_overflow_consts_pinned() {
    assert_eq!(KCTX_MAX_ENTRIES, 1024);
    assert_eq!(KCTX_DROPS_SLOTS, 26);
    // New ring kind value; the 48-byte KCtl layout is unchanged.
    assert_eq!(KCTL_CTX_OVERFLOW, 6);
    // Fence control (ADR-0009): closed flag + per-CPU count + gate.
    assert_eq!(KCTLCLOSED_OPEN, 0);
    assert_eq!(KCTLCLOSED_CLOSED, 1);
    assert_eq!(KCTLCOUNT_SLOTS, 26);
}

#[test]
fn per_cpu_arithmetic_endpoints_pinned() {
    // ADR-0008 §(b) table, recomputed here from the const fns
    // (v0.5.0 P3: 112B lanes).
    assert_eq!(kctx_entry_bytes(1), 160);
    assert_eq!(kctx_map_bytes(1), 163_840);
    assert_eq!(kctx_entry_bytes(12), 1_392);
    assert_eq!(kctx_map_bytes(12), 1_425_408);
    assert_eq!(kctx_entry_bytes(1024), 114_736);
    assert_eq!(kctx_map_bytes(1024), 117_489_664);
    assert_eq!(kctx_entry_bytes(65_536), 7_340_080);
    assert_eq!(kctx_map_bytes(65_536), 7_516_241_920);
}
