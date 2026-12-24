// SPDX-License-Identifier: GPL-2.0-only
//! KryProbe BPF kcrypto sensor (K1 Task 2): 9 fexit programs + aggregate
//! maps + control ring + K5 caller-attribution maps (`KWHO`/`KSTACK`/
//! `KERR`/`KPARAMS`).
//!
//! Each program observes one kernel crypto call at function EXIT: it
//! reads the return value (validated fexit trampoline slot), chases the request/tfm
//! identity with loader-resolved offsets (from `KCFG`, G6 option (a) —
//! aya-ebpf 0.2.1 has no CO-RE), classifies context (`PF_KTHREAD`), and
//! records one observation into the per-CPU aggregates (`KAGG` + `KTOT`,
//! totals always) with first-seen identity events on `KRING` (gated by
//! `KIDN`).
//!
//! Twin: `crates/kryprobe-abi/src/kcrypto_agg.rs` mirrors every struct,
//! enum value, and the identity hash byte-for-byte (deliberate
//! duplication across workspaces; the layout pins + privileged
//! exactness suite fail on drift).
//!
//! Honest limitations (single exit edge only):
//! - `lat` stays 0 (no duration from one edge; C4). `first_ns`/`last_ns`
//!   stamp the first/last SEEN exit edge (C4).
//! - A call in a softirq names no process, user or cgroup.
//! - Identity chase failures (null/exotic inputs) skip the observation
//!   entirely (including `KTOT`): `KTOT` counts attributed observations,
//!   so it equals the `KAGG` sum whenever `KAGG` does not overflow.
//! - A queued verdict on a raw leg (ahash five + skcipher/AEAD
//!   four — tier-2 C4, extended tier-2 C5: the request lifetime
//!   is unproven on the queued path) skips length, chase, and
//!   name reads alike: the return count lands in `KTOT` only
//!   (zero bytes), counted separately in `KQSKIP`, so `KTOT`
//!   exceeds the `KAGG` sum by exactly the queued-omission
//!   count (`KTOT == ΣKAGG + KQSKIP`).
//!
//! Privacy: the sensor reads pointers (for chasing), `cra_name`,
//! `cra_driver_name`, the requested alloc name, length words, the shash
//! `len` argument, and `task_struct.flags`. It never touches keys, IVs,
//! plaintext, ciphertext, digests, or request buffers (kp2 §9 from the
//! first commit).
//!
//! Build constraints (R4: the xtask strip fails the build on ANY call
//! reloc, so this crate must be call-free):
//! - every helper is `#[inline(always)]` (a failure to inline is a loud
//!   compile error, not a silent call); this includes the return-value
//!   reader (a fixed, independently validated trampoline slot);
//! - zeroing uses `volatile` stores (LLVM fuses plain zero chains into
//!   `memset` calls — spine precedent); varying-value stores are plain;
//! - no indexing (raw pointers + bounded `while` loops), no div/mod, no
//!   `panic!`/`unwrap`/`expect`, no `static` data beyond the maps (the
//!   raw loader supports no `.rodata` map), no string literals or const
//!   arrays (only scalar consts, which lower to immediates).
//! - the `KAGG` key keeps the brief's `#[repr(C, packed)]` shape and is
//!   touched through byte pointers only (packed field access would be
//!   unaligned word loads — the exactness suite proves the discipline).

#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, bpf_get_smp_processor_id, bpf_get_stackid, bpf_ktime_get_ns,
        bpf_probe_read_kernel, bpf_probe_read_kernel_buf, bpf_probe_read_kernel_str_bytes,
    },
    macros::map,
    maps::{Array, HashMap, PerCpuArray, PerCpuHashMap, RingBuf, StackTrace},
};
// Raw `bpf_get_current_comm` (the safe wrapper's `Result<[u8; 16]>`
// copies do not fit the 512B frame; `current_comm` below keeps one
// 16B buffer). Reached via `generated` because the safe wrapper
// shadows the raw name in `helpers`.
use aya_ebpf::helpers::generated::{
    bpf_get_attach_cookie, bpf_get_current_comm as bpf_get_current_comm_raw, bpf_this_cpu_ptr,
};
use core::ffi::c_void;
use core::mem::MaybeUninit;
// Shared verdict decisions (single source in kryprobe-bpf-shared,
// the GPL-2.0-only crate — host truth-table-tested, NOT twinned:
// the sync/queued/terminal paths lack live triggers, so a twin's
// userspace copy would be unverifiable).
use kryprobe_bpf_shared::{chase_for_res, classify_sync_ret, kerr_for_res, nbytes_for_res};

// ---------------------------------------------------------------------------
// Twinned enum values (mirror: kryprobe-abi/src/kcrypto_agg.rs)
// ---------------------------------------------------------------------------

const KFAM_ANY: u8 = 0;
const KFAM_SK: u8 = 1;
const KFAM_AEAD: u8 = 2;
const KFAM_AHASH: u8 = 3;
const KFAM_SHASH: u8 = 4;
const KFAM_AKCIPHER: u8 = 5;
const KFAM_RNG: u8 = 6;

const KOP_ALLOC: u8 = 1;
// Op 2 (destroy) stays reserved: its exit cannot establish a live transform.
const KOP_ENC: u8 = 3;
const KOP_DEC: u8 = 4;
const KOP_DIGEST: u8 = 5;
const KOP_FINUP: u8 = 6;
const KOP_UPDATE: u8 = 7;
const KOP_FINAL: u8 = 8;
const KOP_INIT: u8 = 9;
/// Identity-hash domain tag: setkey state (v0.5.0 P2). Never carried
/// by a `KAGG` row (setkey emits none); mixed as the op byte by
/// `setkey_hash` only, twinned with the ABI `setkey_ident_hash`.
const KOP_SETKEY: u8 = 10;
const KOP_RESET: u8 = 11;

const KRES_OK: u8 = 0;
const KRES_ERR: u8 = 1;
const KRES_QUEUED: u8 = 2;
// Result 3 (unobserved) stays reserved for the unobservable destroy boundary.

const KCTX_PROC: u8 = 0;
const KCTX_KTHREAD: u8 = 1;
const KCTX_SOFTIRQ: u8 = 2;
const KCTX_UNKNOWN: u8 = 3;
/// User of a call that belongs to no process: the kernel's own "no user".
const NO_USER: u32 = u32::MAX;

const KCTL_IDENT: u8 = 1;
const KCTL_OVERFLOW: u8 = 4;
/// ctx-v1 (ADR-0008): `KCTX` insert refused (map full), first per `kh`.
/// The 48-byte ring layout is unchanged; only the kind value is new.
const KCTL_CTX_OVERFLOW: u8 = 6;

// ctx-v1 fence control (M1 control ABI v1, ADR-0009): a `CLOSED`
// flag word plus a per-CPU active-writer count. The BPF target has no
// atomic RMW (`target_has_atomic` is unset — `fetch_add` does not
// exist), so admission is increment-then-check with plain per-CPU
// ops, never a fetch: increment this CPU's lane, then read `CLOSED`;
// a closed entrant decrements and refuses without touching data.
// Single-thread program order + cache coherence make the check
// airtight (ADR-0009 carries the argument).

/// Reserved `KIDN` key: ring-reserve-failure counter (saturating `u8`).
const KIDN_DROPS: u64 = u64::MAX;

// (F02/BPF2: the K5 attribution-insert-failure counter left `KIDN`
// for its own `KATTRLOSS` array — a lazily inserted marker went blind
// exactly when the identity gate filled. `KIDN` keeps all its entries
// for identity gating; no silent capacity reduction.)

/// `VWho.identity_present` marker: `who_upsert` writes this into the
/// insert value, so the kernel lands it on exactly the inserting
/// CPU's lane (other lanes stay 0 — never set by `update_who_slot`).
/// Twin: `KWHO_IDENTITY_PRESENT` in `kryprobe-abi/src/kcrypto_agg.rs`.
const KWHO_IDENTITY_PRESENT: u32 = 1;

/// `KDROPS` sites: pre-`KTOT` skip accounting (fix wave, G-C1). Every
/// `return 0` before the `KTOT` update bumps one site (exact per-CPU
/// `u64` — no saturation; per-program lanes, ADR-0013, so no races).
/// Userspace folds lanes × programs and surfaces per-site coverage
/// counters. Order is a BPF/userspace contract (`KDROP_SITES` pins
/// the 8 sites; slot = program × 8 + site).
const KDROPS_CFG: u32 = 0;
// Site 1 remains reserved in the published drop ABI. Direct typed fexit
// context loads have no fallible helper call; an invalid prototype is never attached.
const KDROPS_ARGNULL: u32 = 2;
const KDROPS_CHASE: u32 = 3;
const KDROPS_NAME: u32 = 4;
/// Destroy exclusion, separately keyed: live transform identity is
/// unavailable at the exit edge (C7), so this is expected, never a loss
/// signal. Excluded from loss verdicts, still counted (never silent).
const KDROPS_DESTROY: u32 = 5;
// Sites 6–7 are spare, reserved (BPF never writes them).

/// Per-program lane ordinals (ADR-0013; twin:
/// `kryprobe-abi/src/kcrypto_agg.rs`, pinned by `kprog_lanes.rs`).
/// `KTOT`/`KCTLCOUNT`/`KCTX_DROPS`/`KATTRLOSS`/`KQSKIP` index by
/// ordinal, `KDROPS` by ordinal × 8 + site. FORENSICS-2 proved shared slots
/// lose increments when two programs interleave on one CPU
/// (`KTOT` lag on every 1M n_cgroup leg); disjoint slots restore
/// exactness because the trampoline guard serializes each program
/// against itself per CPU (a reentrant same-program entry skips
/// instead of racing).
const KPROG_ALLOC: u32 = 0;
const KPROG_DESTROY: u32 = 1;
const KPROG_SKENC: u32 = 2;
const KPROG_SKDEC: u32 = 3;
const KPROG_AEADENC: u32 = 4;
const KPROG_AEADDEC: u32 = 5;
const KPROG_AHASH: u32 = 6;
const KPROG_SHASH: u32 = 7;
const KPROG_FINUP: u32 = 8;
const KPROG_AHASHFINAL: u32 = 9;
const KPROG_AHASHFINUP: u32 = 10;
const KPROG_AHASHINIT: u32 = 11;
const KPROG_SHASHUPDATE: u32 = 12;
const KPROG_SHASHFINAL: u32 = 13;
const KPROG_AHASHUPDATE: u32 = 14;
const KPROG_AKCIPHERENC: u32 = 15;
const KPROG_AKCIPHERDEC: u32 = 16;
const KPROG_SETKEY_SK: u32 = 17;
const KPROG_SETKEY_AEAD: u32 = 18;
const KPROG_AEADENC_LEN: u32 = 19;
const KPROG_AEADDEC_LEN: u32 = 20;
const KPROG_RNGRESET: u32 = 21;
const KPROG_TFMDIGEST: u32 = 22;
const KPROG_SETKEY_SHASH: u32 = 23;
const KPROG_SETKEY_AHASH: u32 = 24;
/// All functions of the crypto library share one lane.
const KPROG_LIBRARY: u32 = 25;
const N_KPROGS: u32 = 26;

/// `BPF_NOEXIST` (`enum bpf_map_update_elem_flags`, UAPI `linux/bpf.h`).
const BPF_NOEXIST: u64 = 1;

/// `BPF_F_FAST_STACK_CMP` (`enum bpf_stack_build_id_flags`, UAPI
/// `linux/bpf.h`): compare-and-reuse stack ids instead of allocating a
/// fresh id per call.
const BPF_F_FAST_STACK_CMP: u64 = 512;

/// `EEXIST`: `bpf_get_stackid` found another stack at the same place.
const EEXIST: i64 = 17;

/// FNV-1a 64 offset basis / prime (twinned hash inputs + order).
const FNV_BASIS: u64 = 14695981039346656037;
const FNV_PRIME: u64 = 1099511628211;

/// `EINPROGRESS` / `EBUSY` (UAPI `asm-generic/errno.h`, arch-independent
/// values): the async-queued pair for result classification.
const EINPROGRESS: i32 = 115;
const EBUSY: i32 = 16;

/// `MAX_ERRNO` (UAPI `linux/err.h`): a pointer return `>= -MAX_ERRNO` is
/// an `ERR_PTR`, not a valid `struct crypto_tfm *`.
const MAX_ERRNO: u64 = 4095;

// ---------------------------------------------------------------------------
// Twinned structs (mirror: kryprobe-abi/src/kcrypto_agg.rs)
// ---------------------------------------------------------------------------

/// `KCFG` value: the K1 offsets, kthread flag, and the
/// akcipher base link (44B head, offsets unchanged), the 8 K5
/// attribution offsets with
/// `parent_ok`/`params_ok` and pad (76B), the ctx-v1 lifetime offset
/// with `start_ok` and pad (84B), the ctx-v1 group-leader offset
/// with `gl_ok` and pad (92B), the R4-M1 name-scan bounds, the
/// `crypto_type.tfmsize` member offset (104B), and the v0.5.0 P2/P3
/// AEAD-length + frontend-base offsets with their resolution gates
/// (124B), and two offsets for key lengths and queued requests (132B total).
/// Append-only: every earlier offset is unchanged.
#[repr(C)]
pub struct KConfig {
    pub sk_req_base: u32,
    pub async_tfm: u32,
    pub tfm_alg: u32,
    pub alg_name: u32,
    pub alg_drv: u32,
    pub task_flags: u32,
    pub pf_kthread: u32,
    pub aead_cryptlen_off: u32,
    pub ahash_nbytes_off: u32,
    pub shash_base: u32,
    pub akcipher_base: u32,
    pub task_real_parent: u32,
    pub task_tgid: u32,
    pub task_comm: u32,
    pub cra_blocksize: u32,
    pub cra_ivsize: u32,
    pub cra_min_keysize: u32,
    pub cra_max_keysize: u32,
    pub parent_ok: u8,
    pub params_ok: u8,
    pub _pad2: [u8; 2],
    /// `task_struct.start_time` (bytes; ctx-v1 lifetime discriminator —
    /// read from the group leader, see below).
    pub task_start_off: u32,
    /// Nonzero iff the start offset resolved (BPF emits `start_ns == 0`
    /// — the unknown-lifetime bucket — when false).
    pub start_ok: u8,
    /// Reserved, zero.
    pub _pad3: [u8; 3],
    /// `task_struct.group_leader` (bytes; F5: `ctx_record` chases the
    /// leader before reading `start_time`, so `start_ns` is the
    /// PROCESS-group start, never the current thread's).
    pub task_group_leader_off: u32,
    /// Nonzero iff the group-leader offset resolved (BPF emits
    /// `start_ns == 0` when false — a thread start must never
    /// masquerade as a process start).
    pub gl_ok: u8,
    /// Reserved, zero.
    pub _pad4: [u8; 3],
    /// `crypto_alg.cra_name` extent (bytes, loader-clamped to 128):
    /// the R5-M1 read bound for the alg copy.
    pub alg_name_len: u32,
    /// `crypto_alg.cra_driver_name` extent (bytes, loader-clamped
    /// to 128): the R5-M1 read bound for the driver copy.
    pub alg_drv_len: u32,
    /// `crypto_type.tfmsize` member offset (bytes; the alloc chase
    /// reads the frontend's `tfmsize` here — the returned pointer
    /// is the frontend-tfm start, `tfmsize` bytes before the
    /// `crypto_tfm`).
    pub type_tfmsize_off: u32,
    /// `aead_request.assoclen` (bytes; v0.5.0 P3).
    pub aead_assoclen_off: u32,
    /// `crypto_aead.authsize`, frontend-relative (bytes; v0.5.0 P3).
    /// Zero is legitimate (first member) — resolution rides
    /// `aead_len_ok`.
    pub aead_authsize_off: u32,
    /// `crypto_aead.base` (bytes; v0.5.0 P2/P3 — base→frontend
    /// denormalization).
    pub aead_base_off: u32,
    /// `crypto_skcipher.base` (bytes; v0.5.0 P2 — the skcipher twin).
    pub sk_base_off: u32,
    /// Nonzero iff the three P3 words resolved.
    pub aead_len_ok: u8,
    /// Nonzero iff both frontend-base words resolved.
    pub setkey_ok: u8,
    /// Nonzero iff `ahash_base_off` resolved.
    pub ahash_base_ok: u8,
    /// Reserved, zero.
    pub _pad5: u8,
    /// `crypto_ahash.base` (bytes).
    pub ahash_base_off: u32,
    /// `crypto_alg.cra_flags` (bytes), 0 = not known.
    pub alg_flags_off: u32,
}

/// `KAGG` key: attribution head + 128B alg + 128B drv, 260B packed.
///
/// Same shape as the ABI twin (`fam`/`op`/`res`/`ctx` + `[u64; 16]` +
/// `[u64; 16]`); every access below goes through byte pointers, never
/// through (unaligned) fields.
#[repr(C, packed)]
pub struct KAgg {
    pub fam: u8,
    pub op: u8,
    pub res: u8,
    pub ctx: u8,
    pub alg: [u64; 16],
    pub drv: [u64; 16],
}

/// Aggregate counters + latency histogram (120B): `KAGG`/`KTOT` value.
///
/// Field order is the brief's verbatim `VAgg { calls, bytes, ok, errors,
/// queued, first_ns, last_ns, lat }` (C8).
#[repr(C)]
pub struct VAgg {
    pub calls: u64,
    pub bytes: u64,
    pub ok: u64,
    pub errors: u64,
    pub queued: u64,
    pub first_ns: u64,
    pub last_ns: u64,
    pub lat: [u64; 8],
}

/// Ring control event (48B): hash references, never full identity.
#[repr(C)]
pub struct KCtl {
    pub kind: u8,
    pub _p: [u8; 3],
    pub key_hash: u64,
    pub val0: u64,
    pub val1: u64,
    pub val2: u64,
    pub val3: u64,
}

/// `KWHO` value: caller identity + call tallies (112B). First-seen
/// fields are insert-frozen; the hit path touches only `tid`/`comm`
/// (last-writer), `calls`, `last_ns` — never `identity_present`
/// (only the `BPF_NOEXIST` inserting lane carries the marker; the
/// kernel zeroes every other lane at insert).
#[repr(C)]
pub struct VWho {
    pub comm: [u8; 16],
    pub tid: u32,
    pub uid: u32,
    pub cgroup: u64,
    pub ppid: u32,
    pub pcomm: [u8; 16],
    pub stack: i32,
    pub calls: u64,
    pub first_ns: u64,
    pub last_ns: u64,
    pub identity_present: u32,
    pub _rsv: u32,
    /// The name of the process: that of its first thread.
    pub leader_comm: [u8; 16],
    /// Where the call returns to, or 0.
    pub caller: u64,
}

/// `KPARAMS` value: per-`kh` crypto parameters (16B).
#[repr(C)]
pub struct VParams {
    pub blocksize: u32,
    pub ivsize: u32,
    pub min_keysize: u32,
    pub max_keysize: u32,
}

/// Key of `KCTX` and `KWHO`: accounting identity (48B, `repr(C)`, align 8).
/// Twin: `KCtxKey` in `crates/kryprobe-abi/src/kcrypto_ctx.rs`.
#[repr(C)]
pub struct KCtxKey {
    pub kh: u64,
    pub cgroup: u64,
    pub tgid: u32,
    pub uid: u32,
    pub start_ns: u64,
    /// Length of the key in use, or 0: none, or not known.
    pub key_bytes: u32,
    /// The error that the call returned, negative, or 0.
    pub errno: i32,
    /// Where the call returns to, or 0. One process can use an algorithm at one
    /// place itself, and at another one as a part of a different algorithm.
    pub caller: u64,
}

/// `KTFMKEY` value: the key that a transform has now. The algorithm guards
/// against a new transform at the address of an old one.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VTfmKey {
    pub alg: u64,
    pub key_bytes: u32,
    pub _pad: u32,
}

/// `KKEYAT` value: the way from a transform to the length of its key, which is
/// in the memory of the driver. Userspace knows the structures.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VKeyAt {
    /// Follow these pointers, one after the other: a driver can pass the work
    /// to another transform. `NO_STEP` = there is none.
    pub steps: [u32; 3],
    /// From there to the memory of the driver.
    pub memory: u32,
    /// The driver uses that memory from the next multiple of this.
    pub align: u32,
    /// The length, from there.
    pub length: u32,
    /// The driver keeps so many keys of this length.
    pub keys: u32,
    /// The caller gives so many bytes more to the driver, for its nonces.
    pub salt: u32,
}
const NO_STEP: u32 = u32::MAX;

/// `KQUEUED` value: what the start of a request knows about it. After its end
/// the request can be gone, if a driver has it in its queue.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VQueued {
    pub tfm: u64,
    pub alg: u64,
    pub nbytes: u64,
}

/// Context counters (112B): `KCTX` value. Same fold semantics as
/// `VAgg` minus the always-zero `lat` histogram, plus the v0.5.0 P3
/// AEAD tail (byte sums + unknown-tallies + the tag-width
/// value/mixed/known/unknown words — the AEAD legs are the only tail
/// writers).
/// Twin: `VCtx` in `crates/kryprobe-abi/src/kcrypto_ctx.rs`.
#[repr(C)]
pub struct VCtx {
    pub calls: u64,
    pub bytes: u64,
    pub ok: u64,
    pub errors: u64,
    pub queued: u64,
    pub first_ns: u64,
    pub last_ns: u64,
    pub assoclen_bytes: u64,
    pub assoclen_unknown: u64,
    pub cryptlen_bytes: u64,
    pub cryptlen_unknown: u64,
    pub authsize_value: u32,
    pub authsize_mixed: u32,
    pub authsize_known: u64,
    pub authsize_unknown: u64,
}

/// `KKEYLEN` value: per-identity setkey-length state (32B, v0.5.0
/// P2). Lengths and tallies only — the key buffer is never read.
/// Twin: `VKeyLen` in `crates/kryprobe-abi/src/kcrypto_agg.rs`.
#[repr(C)]
pub struct VKeyLen {
    pub success_obs: u64,
    pub failed_obs: u64,
    pub first_len: u32,
    pub last_len: u32,
    pub mixed: u32,
    pub last_status: i32,
}

// SAME numbers as the ABI mirrors + loader KCRYPTO_MAPS (duplication
// deliberate + cited: a dims drift must fail here AND at load).
/// `KLIBFN` value: where the hook of a library function finds its facts.
/// Positions count from 1; 0 means that there is none. Userspace takes them
/// from the names of the arguments in the kernel's type information.
#[repr(C)]
pub struct LibraryFunction {
    /// Number of arguments: an fexit program finds the result behind them.
    pub arguments: u8,
    /// Position of the length of the data.
    pub data_len: u8,
    /// Position of the length of the key.
    pub key_len: u8,
    /// Position of a pointer to a structure with the length of the key.
    pub key_in: u8,
    /// One of the `RETURNS_…` constants.
    pub returns: u8,
    /// Whose calls they are: 1 of each caller, [`OF_NOBODY`]; 0 when nothing was
    /// filled in.
    pub known: u8,
    /// So many pieces of data with this length.
    pub pieces: u8,
    /// The structure at `key_in` only has a pointer to the one with the length:
    /// 1 + the position of that pointer in 8-byte words, or 0.
    pub key_via: u8,
    /// Where that structure keeps the length of the key.
    pub key_in_offset: u32,
    /// Length of the key when all keys of this function have the same, or 0.
    pub key_bytes: u32,
    /// Where the same structure keeps the length of the tag, or 0.
    pub tag_in_offset: u32,
    /// Length of the tag when it is always the same, or 0.
    pub tag_bytes: u16,
    /// Position of the length of the tag.
    pub tag_len: u8,
    /// The structure at `key_in` has so many keys, with the length of one.
    pub keys: u8,
}

/// The kernel calls this function for itself, whatever process runs.
const OF_NOBODY: u8 = 2;

/// The function returns 0, or a negative error. Without one of these numbers it
/// returns nothing, and cannot fail.
const RETURNS_ERROR: u8 = 1;
/// True, or false when it failed.
const RETURNS_BOOL: u8 = 2;

const _: () = assert!(size_of::<KConfig>() == 132);
const _: () = assert!(size_of::<LibraryFunction>() == 24);
const _: () = assert!(size_of::<KAgg>() == 260);
const _: () = assert!(size_of::<VAgg>() == 120);
const _: () = assert!(size_of::<KCtl>() == 48);
const _: () = assert!(size_of::<VWho>() == 112);
const _: () = assert!(size_of::<VParams>() == 16);
const _: () = assert!(size_of::<KCtxKey>() == 48);
const _: () = assert!(size_of::<VCtx>() == 112);
const _: () = assert!(size_of::<VKeyLen>() == 32);
const _: () = assert!(size_of::<VTfmKey>() == 16);
const _: () = assert!(size_of::<VKeyAt>() == 32);
const _: () = assert!(size_of::<VQueued>() == 24);

#[map]
static KCFG: Array<KConfig> = Array::with_max_entries(1, 0);
/// Twin: `KAGG_MAX_ENTRIES` in `kryprobe-abi/src/kcrypto_agg.rs`.
const KAGG_MAX_ENTRIES: u32 = 1024;
#[map]
static KAGG: PerCpuHashMap<KAgg, VAgg> = PerCpuHashMap::with_max_entries(KAGG_MAX_ENTRIES, 0);
#[map]
static KTOT: PerCpuArray<VAgg> = PerCpuArray::with_max_entries(N_KPROGS, 0);
#[map]
static KIDN: HashMap<u64, u8> = HashMap::with_max_entries(KAGG_MAX_ENTRIES, 0);
#[map]
static KRING: RingBuf = RingBuf::with_byte_size(1 << 20, 0);
#[map]
static KWHO: PerCpuHashMap<KCtxKey, VWho> = PerCpuHashMap::with_max_entries(2048, 0);
/// Callers of the crypto library: `KCTX` and `KWHO` for its functions. The
/// loader makes them larger when somebody asks for them.
#[map]
static KLIB: PerCpuHashMap<KCtxKey, VCtx> = PerCpuHashMap::with_max_entries(1, 0);
#[map]
static KLIBWHO: PerCpuHashMap<KCtxKey, VWho> = PerCpuHashMap::with_max_entries(1, 0);
/// The functions, by the number that their program or link has.
#[map]
static KLIBFN: Array<LibraryFunction> = Array::with_max_entries(192, 0);
#[map]
static KSTACK: StackTrace = StackTrace::with_max_entries(1024, 0);
#[map]
static KERR: HashMap<u64, i32> = HashMap::with_max_entries(KAGG_MAX_ENTRIES, 0);
#[map]
static KPARAMS: HashMap<u64, VParams> = HashMap::with_max_entries(KAGG_MAX_ENTRIES, 0);
// v0.5.0 P2: per-identity setkey-length state, written by the setkey
// fexit legs only. Per-CPU: two CPUs setting different lengths at once
// must not overwrite each other; the host folds the lanes (insert-zero + in-place update; a full map counts
// `KATTRLOSS` like any other caller-map insert failure).
#[map]
static KKEYLEN: PerCpuHashMap<u64, VKeyLen> = PerCpuHashMap::with_max_entries(KAGG_MAX_ENTRIES, 0);
/// Two arguments of a call that runs now, from its start to its end. Only the
/// `kprobe.session` programs use it.
#[map]
static KCALL: HashMap<u64, [u64; 2]> = HashMap::with_max_entries(16_384, 0);
/// The transform of a `crypto_shash_tfm_digest` call that runs now, by task.
#[map]
static KOUTER: HashMap<u64, u64> = HashMap::with_max_entries(4096, 0);
/// The key of each transform whose key was set since the start.
#[map]
static KTFMKEY: HashMap<u64, VTfmKey> = HashMap::with_max_entries(16_384, 0);
/// Where to find the length of a key that was set before, by row. Userspace
/// fills it.
#[map]
static KKEYAT: HashMap<u64, VKeyAt> = HashMap::with_max_entries(4096, 0);
/// Requests to drivers with a queue, from start to end, by task and request.
#[map]
static KQUEUED: HashMap<[u64; 2], VQueued> = HashMap::with_max_entries(4096, 0);
/// The number of names that could not be allocated and have a row of their own.
#[map]
static KFAILED: Array<u64> = Array::with_max_entries(1, 0);
/// The value of a new row: zeros. Nothing writes to this map. On the stack, which
/// has only 512 bytes, the zeros would need a quarter of the room.
#[map]
static KZERO: Array<VAgg> = Array::with_max_entries(1, 0);
const _: () = assert!(size_of::<VCtx>() <= size_of::<VAgg>());
#[map]
static KDROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS * 8, 0);
// ctx-v1 maps (ADR-0008): per-context accounting + fence + overflow gate.
#[map]
static KCTX: PerCpuHashMap<KCtxKey, VCtx> = PerCpuHashMap::with_max_entries(1024, 0);
#[map]
static KCTX_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS, 0);
#[map]
static KCTLCLOSED: Array<u8> = Array::with_max_entries(1, 0);
#[map]
static KCTLCOUNT: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS, 0);
#[map]
static KCTXOVF: HashMap<u64, u8> = HashMap::with_max_entries(KAGG_MAX_ENTRIES, 0);
// F02/BPF2: dedicated WHO-loss flag, one slot per program ordinal
// (a lazy `KIDN` marker went blind exactly when the identity gate
// filled, so caller-map insertion loss rides its own fixed-capacity
// map; host folds lanes × slots saturating at 255).
#[map]
static KATTRLOSS: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS, 0);
// Tier-2 C5: dedicated queued-omission counter, one slot per
// program ordinal — deliberately NOT folded into `KATTRLOSS`
// (an omission attempts no insertion, so sharing the
// insert-failure flag would misreport it). EXACT per-CPU u64
// (plain saturating add — saturates only at u64::MAX), so the
// host reconciles `KTOT == ΣKAGG + KQSKIP` exactly; the
// conservation oracle and the integrity summary read it.
#[map]
static KQSKIP: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS, 0);

// ---------------------------------------------------------------------------
// Helpers (all #[inline(always)]: R4 call-free)
// ---------------------------------------------------------------------------

/// One observation's AEAD lengths (v0.5.0 P3, 16B stack-only):
/// each scalar rides with its own validity bit (`valid`) — an
/// invalid scalar is unknown, never 0-as-data, while a valid zero
/// sums as data. Lives inside the AEAD phase-2 update only (the
/// 512B frame cannot carry it through `observe`, LLVM-proven —
/// phase 2 runs after `observe` returns and reuses its dead frame).
#[derive(Clone, Copy)]
struct AeadLens {
    cryptlen: u32,
    assoclen: u32,
    authsize: u32,
    valid: u8,
}
/// `AeadLens.valid` bits: which scalars carry chased data.
const AEAD_CRYPTLEN_VALID: u8 = 1;
const AEAD_ASSOCLEN_VALID: u8 = 2;
const AEAD_AUTHSIZE_VALID: u8 = 4;

/// Probe-read one word; faults fold to 0 (callers treat 0 as "skip").
#[inline(always)]
fn read_u64(addr: u64) -> u64 {
    // SAFETY: probe-read faults safely into Err -> 0.
    unsafe { bpf_probe_read_kernel(addr as *const u64) }.unwrap_or(0)
}

/// Probe-read one `u32`; faults fold to 0 (callers treat 0 as "skip",
/// except the context classifier, which fail-opens to `PROC`).
#[inline(always)]
fn read_u32(addr: u64) -> u32 {
    // SAFETY: probe-read faults safely into Err -> 0.
    unsafe { bpf_probe_read_kernel(addr as *const u32) }.unwrap_or(0)
}

/// Probe-read one `u32`, distinguishing faults (`None`) from a
/// legitimately-read zero (`Some(0)`) — for reads where 0 is a
/// meaningful value, not a skip sentinel (tier-2 C2: the alloc
/// `tfmsize` read, where `ret + 0` is a valid chase base only when
/// actually read).
#[inline(always)]
fn try_read_u32(addr: u64) -> Option<u32> {
    // SAFETY: probe-read faults safely into Err.
    unsafe { bpf_probe_read_kernel(addr as *const u32) }.ok()
}

/// Probe-read a name into `dst` (a 128B stack range), copying at
/// most `bound` bytes (R5-M1: the copy window never crosses the
/// resolved field extent — bytes past the bound stay unread, not
/// merely zeroed after the fact; the caller pre-zeroed the lane so
/// the uncopied tail stays zero-padded). `bound` clamps to the 128B
/// lane. `false` = unreadable source, fail-closed by the caller.
#[inline(always)]
fn read_name(src: u64, dst: *mut u8, bound: u32) -> bool {
    if src == 0 {
        return false;
    }
    // `black_box` puts the bound in one register. Otherwise LLVM can test
    // one copy and pass another to the helper, which 6.6 refuses.
    let len = core::hint::black_box(bound).min(128) as usize;
    // SAFETY: `dst` spans 128 exclusive stack bytes (caller
    // contract) and `len <= 128` (clamp above).
    let slice = unsafe { core::slice::from_raw_parts_mut(dst, len) };
    // SAFETY: probe-read faults safely into Err.
    unsafe { bpf_probe_read_kernel_buf(src as *const u8, slice) }.is_ok()
}

/// Probe-read a NUL-terminated caller string (the alloc requested
/// name) into `dst` (a 128B stack range), stopping at the first NUL
/// (R6-M1: a fixed-width raw read would over-read past a short
/// string's terminator; the `_str` helper copies only the string
/// itself; the caller pre-zeroed the lane so the tail past the copy
/// stays zero-padded). `false` = unreadable source, fail-closed by
/// the caller.
#[inline(always)]
fn read_cstr(src: u64, dst: *mut u8) -> bool {
    if src == 0 {
        return false;
    }
    // SAFETY: `dst` spans 128 exclusive stack bytes (caller contract).
    let slice = unsafe { core::slice::from_raw_parts_mut(dst, 128) };
    // SAFETY: probe-read faults safely into Err.
    let s = match unsafe { bpf_probe_read_kernel_str_bytes(src as *const u8, slice) } {
        Ok(s) => s,
        Err(_) => return false,
    };
    // R7-m1: the helper NUL-terminates INSIDE the lane, so a
    // 127-plus-char string reports length 127 with `dst[127]`
    // forced NUL — two names differing only at byte 127 would
    // merge. Restore the true 128th byte with a single-byte probe
    // read (the address was just read, so a fault is a genuine
    // race — fail-closed like any unreadable source). A genuinely
    // 127-char string re-reads its own NUL (no-op); a truncated
    // longer one regains its 128th payload byte, matching the
    // historical raw-copy identity exactly.
    if s.len() == 127 {
        match unsafe { bpf_probe_read_kernel(src.wrapping_add(127) as *const u8) } {
            Ok(b) => unsafe {
                *dst.add(127) = b;
            },
            Err(_) => return false,
        }
    }
    true
}

/// Probe-read a 16B `comm` (`TASK_COMM_LEN`) into `dst` (a 16B stack
/// range). `false` = unreadable source, fail-soft zeros by the caller.
#[inline(always)]
fn read_comm(src: u64, dst: *mut u8) -> bool {
    if src == 0 {
        return false;
    }
    // SAFETY: `dst` spans 16 exclusive stack bytes (caller contract).
    let slice = unsafe { core::slice::from_raw_parts_mut(dst, 16) };
    // SAFETY: probe-read faults safely into Err.
    unsafe { bpf_probe_read_kernel_buf(src as *const u8, slice) }.is_ok()
}

/// Current-task `comm` into `dst` (a 16B stack range), fail-soft zeros
/// (pre-zeroed; a nonzero helper status keeps the zeros).
#[inline(always)]
fn current_comm(dst: *mut u8) {
    let mut p = dst;
    let mut i = 0u32;
    while i < 16 {
        unsafe {
            p.write_volatile(0);
        }
        p = unsafe { p.add(1) };
        i += 1;
    }
    // SAFETY: `dst` spans 16 exclusive stack bytes (caller contract);
    // the helper writes at most `size_of_buf` bytes.
    let _ = unsafe { bpf_get_current_comm_raw(dst as *mut _, 16) };
}

/// A call that has just ended: what its hook needs of it.
struct Call {
    /// The program's context. Only for the call stack.
    ctx: *mut c_void,
    /// Where the call returns to, or 0 when unknown or of no use.
    caller: u64,
    /// The object of the call, a pointer: nearly always the first argument.
    first: u64,
    /// The other argument that this hook needs, or 0.
    second: u64,
    /// The result.
    ret: u64,
}

/// Which arguments a hook needs, by position, and where an fexit program finds
/// the result: after the arguments.
struct Shape {
    first: usize,
    second: Option<usize>,
    result: usize,
    /// The hook counts calls in rows, which name the caller.
    has_rows: bool,
}

const fn shape(second: Option<usize>, result: usize) -> Shape {
    Shape {
        first: 0,
        second,
        result,
        has_rows: true,
    }
}

/// Only the request, the descriptor or the transform.
const fn first_of(arguments: usize) -> Shape {
    shape(None, arguments)
}

/// Only the second argument, of a function without a result and without rows.
const fn only_second() -> Shape {
    Shape {
        first: 1,
        second: None,
        result: 1,
        has_rows: false,
    }
}

/// Reads word `index` of the program's context.
#[inline(always)]
fn context_word(ctx: *mut c_void, index: usize) -> u64 {
    // SAFETY: the kernel checks each load at a constant offset. Userspace
    // proves the number and the width of the arguments before it attaches.
    unsafe { ctx.cast::<u64>().add(index).read_volatile() }
}

/// The kernel calls fexit programs from a function of its own, which keeps the
/// result right below its frame. The frame begins with two words: the frame
/// pointer of the caller, and where it returns to, in the hooked function.
/// Then comes where that one returns to. A kernel that follows frame pointers
/// leaves this caller out of its stacks.
const CALLER_WORDS: usize = 3;

/// An fexit program: arguments and result are the words of its context.
#[inline(always)]
fn fexit_call(ctx: *mut c_void, shape: &Shape) -> Call {
    let caller = if shape.has_rows {
        read_u64(unsafe { ctx.cast::<u64>().add(shape.result + CALLER_WORDS) } as u64)
    } else {
        0
    };
    Call {
        ctx,
        caller,
        first: context_word(ctx, shape.first),
        second: match shape.second {
            Some(position) => context_word(ctx, position),
            None => 0,
        },
        ret: context_word(ctx, shape.result),
    }
}

/// `bpf_session_is_return` and `bpf_session_cookie`: the loader replaces these
/// numbers by calls of the kernel functions. Twins:
/// `kryprobe-privilege/src/bpfloader/kfunc.rs`.
const KFUNC_IS_RETURN_SENTINEL: usize = 0x5F4B_0001;
const KFUNC_COOKIE_SENTINEL: usize = 0x5F4B_0002;

/// True at the end of the call, false at its start.
#[inline(always)]
fn session_is_return(ctx: *mut c_void) -> bool {
    // SAFETY: the loader makes it a kernel function that takes the context.
    unsafe {
        let is_return: unsafe extern "C" fn(*mut c_void) -> u8 =
            core::mem::transmute(KFUNC_IS_RETURN_SENTINEL);
        is_return(ctx) != 0
    }
}

/// Eight bytes that belong to this call, from its start to its end.
#[inline(always)]
fn session_cookie(ctx: *mut c_void) -> *mut u64 {
    // SAFETY: as in `session_is_return`.
    unsafe {
        let cookie: unsafe extern "C" fn(*mut c_void) -> *mut u64 =
            core::mem::transmute(KFUNC_COOKIE_SENTINEL);
        cookie(ctx)
    }
}

/// `struct pt_regs` of x86-64 in words: the registers of the first, second and
/// third argument, and of the result. At the end of a call the last one is where
/// it returns to.
const REG_ARGUMENTS: [usize; 3] = [14, 13, 12];
const REG_RESULT: usize = 10;
const REG_INSTRUCTION: usize = 16;

/// A `kprobe.session` program at the start of a call: the registers change
/// until its end, so it keeps the arguments. One fits into the cookie. Two go
/// into a map, under the address of the cookie, which no other running call
/// has.
#[inline(always)]
fn session_start(ctx: *mut c_void, shape: &Shape) {
    let cookie = session_cookie(ctx);
    let first = context_word(ctx, REG_ARGUMENTS[shape.first]);
    match shape.second {
        // SAFETY: the kernel gives every run of the program this word.
        None => unsafe { cookie.write(first) },
        Some(position) => {
            let kept = [first, context_word(ctx, REG_ARGUMENTS[position])];
            // Without a free place the end of the call counts the drop.
            let _ = KCALL.insert(cookie as u64, kept, 0);
        }
    }
}

/// The same program at the end of the call.
#[inline(always)]
fn session_end(ctx: *mut c_void, shape: &Shape) -> Call {
    let cookie = session_cookie(ctx);
    let mut call = Call {
        ctx,
        caller: context_word(ctx, REG_INSTRUCTION),
        first: 0,
        second: 0,
        ret: context_word(ctx, REG_RESULT),
    };
    if shape.second.is_none() {
        // SAFETY: written at the start of this call.
        call.first = unsafe { cookie.read() };
        return call;
    }
    let key = cookie as u64;
    if let Some(kept) = KCALL.get_ptr(key) {
        // SAFETY: a live element of two words; nobody else uses this key.
        unsafe {
            call.first = (*kept)[0];
            call.second = (*kept)[1];
        }
        let _ = KCALL.remove(key);
    }
    call
}

/// One hook in two forms with the same body: fexit, and `kprobe.session` for
/// kernels on which a paused fexit program makes others miss their calls. The
/// loader picks one. Between admit and release of the ctx-v1 fence a body can
/// write; a refused one touches nothing.
///
/// `$start` also runs when the call starts, and gets the first argument. Next to
/// the fexit form it is a program of its own. `$end` runs when the call ends,
/// also when the fence refuses the body: it undoes `$start`.
macro_rules! hook {
    ($(#[doc = $text:literal])* $symbol:literal, $name:ident, $prog:ident, $shape:expr, $body:expr $(, $start:expr, $end:expr)?) => {
        $(#[doc = $text])*
        #[unsafe(no_mangle)]
        #[unsafe(link_section = concat!("fexit/", $symbol))]
        extern "C" fn $name(ctx: *mut c_void) -> i32 {
            const SHAPE: Shape = $shape;
            $($end();)?
            if fence_admit($prog) {
                $body(fexit_call(ctx, &SHAPE));
                fence_release($prog);
            }
            0
        }

        const _: () = {
            #[unsafe(export_name = concat!("session_", $symbol))]
            #[unsafe(link_section = concat!("kprobe.session/", $symbol))]
            extern "C" fn session(ctx: *mut c_void) -> i32 {
                const SHAPE: Shape = $shape;
                if !session_is_return(ctx) {
                    session_start(ctx, &SHAPE);
                    $($start(context_word(ctx, REG_ARGUMENTS[0]));)?
                    return 0;
                }
                let call = session_end(ctx, &SHAPE);
                $($end();)?
                if fence_admit($prog) {
                    $body(call);
                    fence_release($prog);
                }
                0
            }

            $(
                #[unsafe(export_name = concat!(stringify!($name), "_start"))]
                #[unsafe(link_section = concat!("fentry/", $symbol))]
                extern "C" fn start(ctx: *mut c_void) -> i32 {
                    $start(context_word(ctx, 0));
                    0
                }
            )?
        };
    };
}

/// Classify an `int`-returning crypto call: 0 → ok; `-EINPROGRESS`/
/// `-EBUSY` → queued; other `<0` → errors. Positive returns are
/// unexpected from these entry points and count as ok (non-error).
/// Only for calls that can queue; a synchronous call (shash, akcipher,
/// rng) has no later completion and uses [`classify_sync_ret`].
#[inline(always)]
fn classify_ret(ret: i32) -> u8 {
    if ret == 0 {
        KRES_OK
    } else if ret == -EINPROGRESS || ret == -EBUSY {
        KRES_QUEUED
    } else if ret < 0 {
        KRES_ERR
    } else {
        KRES_OK
    }
}

/// Classify the alloc path: `ERR_PTR` (`IS_ERR_VALUE`, `linux/err.h`) →
/// errors, else ok.
#[inline(always)]
fn classify_alloc_ptr(ret: u64) -> u8 {
    if ret >= 0u64.wrapping_sub(MAX_ERRNO) {
        KRES_ERR
    } else {
        KRES_OK
    }
}

/// The per-CPU variable with the preempt counter, and the place of the counter
/// in it: the loader puts in what the running kernel has. Twins:
/// `kryprobe-privilege/src/bpfloader/kfunc.rs`.
const PREEMPT_COUNT_SENTINEL: u64 = 0x5F4B_0003_5F4B_0003;
const PREEMPT_COUNT_AT_SENTINEL: u64 = 0x5F4B_0004;
/// The table with the start of the memory of each CPU, or 0: for kernels whose
/// BTF has no per-CPU variables.
const CPU_OFFSETS_SENTINEL: u64 = 0x5F4B_0005_5F4B_0005;
/// This bit of the counter is set while the CPU works on a softirq.
const SOFTIRQ_OFFSET: u32 = 0x100;

/// True while the CPU works on a softirq, such as received packets. The task
/// that seems to run has only been interrupted.
#[inline(always)]
fn in_softirq() -> bool {
    let mut cpu_offsets = CPU_OFFSETS_SENTINEL;
    // SAFETY: no instruction. It only hides from the compiler that the value,
    // which the loader replaces, is a constant.
    unsafe { core::arch::asm!("/* {0} */", inlateout(reg) cpu_offsets) };
    let start = if cpu_offsets == 0 {
        // SAFETY: the loader makes the argument a per-CPU variable of the
        // kernel, or the result 0.
        unsafe { bpf_this_cpu_ptr(PREEMPT_COUNT_SENTINEL as *const c_void) as u64 }
    } else {
        // SAFETY: helper with no pointer arguments.
        let cpu = unsafe { bpf_get_smp_processor_id() };
        read_u64(cpu_offsets.wrapping_add(u64::from(cpu) * 8))
    };
    read_u32(start.wrapping_add(PREEMPT_COUNT_AT_SENTINEL)) & SOFTIRQ_OFFSET != 0
}

/// Context classifier: softirq, else `PF_KTHREAD` on current task flags ->
/// kthread, else process; a failed task read -> unknown. The flags read
/// fail-opens to `PROC` (a skipped observation would break call
/// exactness; the current task + flags read cannot realistically fail).
#[inline(always)]
fn classify_ctx(task_flags: u32, pf_kthread: u32) -> u8 {
    if in_softirq() {
        return KCTX_SOFTIRQ;
    }
    // SAFETY: helper with no pointer arguments.
    let task = unsafe { bpf_get_current_task() };
    if task == 0 {
        return KCTX_UNKNOWN;
    }
    let flags = read_u32(task.wrapping_add(task_flags as u64));
    if flags & pf_kthread != 0 {
        KCTX_KTHREAD
    } else {
        KCTX_PROC
    }
}

/// Chase a live `tfm -> __crt_alg` (the shash sites add the KCFG `shash_base` to the
/// `shash_desc.tfm` pointer first — `crypto_shash.base` is @ 0 on 7.0
/// but @ 8 on 6.12, so the shash pointer is NOT the `crypto_tfm`
/// numerically on every kernel; the offset is loader-resolved, and
/// `shash_desc.tfm` @ 0 stays a C3 loader-asserted first member). 0 =
/// skip.
#[inline(always)]
fn chase_tfm(tfm: u64, tfm_alg: u32) -> u64 {
    if tfm == 0 {
        return 0;
    }
    read_u64(tfm.wrapping_add(tfm_alg as u64))
}

/// Chase `req -> base -> tfm` (the `crypto_tfm` base pointer) for
/// request-shaped args (v0.5.0 P3: the AEAD legs need the base
/// itself — for the base→frontend authsize denormalization). The loader
/// checks that `base` is the first member of `aead_request` and
/// `ahash_request`. 0 = skip.
#[inline(always)]
fn chase_req_tfm(req: u64, async_tfm: u32) -> u64 {
    read_u64(req.wrapping_add(async_tfm as u64))
}

/// P2 frontend-base words from `KCFG` (own lookup — the per-event
/// `Cfg` stays 56B, same K5-tail precedent as the ctx-v1 lifetime
/// pair): `(sk_base_off, aead_base_off)`. `None` unless `setkey_ok`
/// (unresolved layout chases nothing — the legs record unknown).
#[inline(always)]
fn setkey_base_offs() -> Option<(u32, u32)> {
    match KCFG.get(0) {
        Some(row) if row.setkey_ok != 0 => Some((row.sk_base_off, row.aead_base_off)),
        _ => None,
    }
}

/// P3 lengths-twin gate (v0.5.0 H-fix I-1, gate-without-execution-drop
/// class): `false` when `aead_len_ok` reads 0 — the loader masked it
/// (p2-only) or the layout never proved (unresolved) — in which case
/// the twin must drop BEFORE any chase, hash, read, or KCTX write.
/// The twin's twin of [`setkey_base_offs`]'s `None` arm: masked gates
/// stop the program, not just the data word.
#[inline(always)]
fn aeadlen_gate_ok() -> bool {
    matches!(KCFG.get(0), Some(row) if row.aead_len_ok != 0)
}

/// Read one observation's AEAD lengths (v0.5.0 P3): the API input
/// length off the request, the associated-data length off the
/// request, and the tag width off the submit's frontend (the request
/// chase lands on the `crypto_tfm` base; the frontend sits
/// `aead_base_off` below it). Each scalar is independently
/// validity-gated (`try_read_u32` — a fault clears its bit, never a
/// folded zero); a null frontend skips the authsize chase (unknown,
/// never chased off null). Callers run this only off-QUEUED (same
/// tier-2 C5 lifetime rule as the length/chase pins — the request
/// lifetime at fexit is unproven on the queued path). The `KCFG`
/// tail reads inline here (no intermediate tuple — the AEAD legs
/// sit ~30B under the 512B frame and a tuple spills them over), and
/// lengths land directly in the caller's `into` (no return copy —
/// same budget). The twin's early `aeadlen_gate_ok` return (H-fix
/// I-1) already dropped gate-off observations before this runs; the
/// `aead_len_ok` check below stays as defense-in-depth.
#[inline(always)]
fn read_aead_lens(into: &mut AeadLens, req: u64, tfm: u64, cryptlen_off: u32) {
    if let Some(v) = try_read_u32(req.wrapping_add(cryptlen_off as u64)) {
        into.cryptlen = v;
        into.valid |= AEAD_CRYPTLEN_VALID;
    }
    let row = match KCFG.get(0) {
        Some(row) if row.aead_len_ok != 0 => row,
        _ => return,
    };
    if let Some(v) = try_read_u32(req.wrapping_add(row.aead_assoclen_off as u64)) {
        into.assoclen = v;
        into.valid |= AEAD_ASSOCLEN_VALID;
    }
    // Base→frontend denormalization without underflow: `tfm` is a
    // live kernel pointer (nonzero past the chase gate) and the base
    // offset is small, so `tfm > base` proves the subtraction safe
    // (a zero frontend would skip the chase anyway).
    let base = row.aead_base_off as u64;
    if tfm > base {
        let frontend = tfm - base;
        if let Some(v) = try_read_u32(frontend.wrapping_add(row.aead_authsize_off as u64)) {
            into.authsize = v;
            into.valid |= AEAD_AUTHSIZE_VALID;
        }
    }
}

/// Setkey identity hash (v0.5.0 P2): FNV-1a over `fam`, the
/// [`KOP_SETKEY`] domain tag, then the 128 canonical `alg` bytes +
/// 128 canonical `drv` bytes — twinned byte order with the ABI
/// `setkey_ident_hash`: callers canonicalize both lanes with
/// [`canon_len`] first, so heap padding never splits an identity
/// (same G-I1 discipline as [`ident_hash`]).
#[inline(always)]
fn setkey_hash(fam: u8, alg: *const u8, drv: *const u8) -> u64 {
    let mut hash = FNV_BASIS;
    hash ^= fam as u64;
    hash = hash.wrapping_mul(FNV_PRIME);
    hash ^= KOP_SETKEY as u64;
    hash = hash.wrapping_mul(FNV_PRIME);
    let mut i = 0u32;
    while i < 128 {
        hash ^= unsafe { *alg.add(i as usize) } as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
        i += 1;
    }
    let mut j = 0u32;
    while j < 128 {
        hash ^= unsafe { *drv.add(j as usize) } as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
        j += 1;
    }
    hash
}

/// In-place `KKEYLEN` slot update (v0.5.0 P2): successes bump the
/// tally and refresh the last length (first-ness rides
/// `success_obs == 0`, never the value — a zero length stays
/// expressible; a length differing from the last sets the rekey
/// flag); failures bump the failed tally and refresh the errno.
/// Saturating tallies, never wrap.
///
/// # Safety
///
/// `slot` must be a live per-CPU map value pointer of this CPU.
#[inline(always)]
unsafe fn update_keylen_slot(slot: *mut VKeyLen, keylen: u32, status: i32) {
    unsafe {
        if status == 0 {
            let obs = core::ptr::addr_of_mut!((*slot).success_obs);
            if *obs == 0 {
                core::ptr::addr_of_mut!((*slot).first_len).write(keylen);
            } else if *core::ptr::addr_of_mut!((*slot).last_len) != keylen {
                core::ptr::addr_of_mut!((*slot).mixed).write(1);
            }
            core::ptr::addr_of_mut!((*slot).last_len).write(keylen);
            *obs = (*obs).saturating_add(1);
        } else {
            let failed = core::ptr::addr_of_mut!((*slot).failed_obs);
            *failed = (*failed).saturating_add(1);
            core::ptr::addr_of_mut!((*slot).last_status).write(status);
        }
    }
}

/// Record one setkey observation under its identity hash (v0.5.0 P2):
/// insert-zero + in-place update (the `KAGG` insert discipline — a
/// concurrent winner's row is found by the re-lookup and updated
/// normally). A full map counts `who_drops` (`KATTRLOSS` covers
/// `KKEYLEN` insert failures like any other caller-map loss — never
/// silent, never an exact lost count).
#[inline(always)]
fn record_keylen(prog: u32, key: u64, keylen: u32, status: i32) {
    if let Some(found) = KKEYLEN.get_ptr_mut(key) {
        unsafe {
            update_keylen_slot(found, keylen, status);
        }
        return;
    }
    let mut slot = MaybeUninit::<VKeyLen>::uninit();
    let base = slot.as_mut_ptr();
    unsafe {
        core::ptr::addr_of_mut!((*base).success_obs).write_volatile(0);
        core::ptr::addr_of_mut!((*base).failed_obs).write_volatile(0);
        core::ptr::addr_of_mut!((*base).first_len).write_volatile(0);
        core::ptr::addr_of_mut!((*base).last_len).write_volatile(0);
        core::ptr::addr_of_mut!((*base).mixed).write_volatile(0);
        core::ptr::addr_of_mut!((*base).last_status).write_volatile(0);
    }
    // SAFETY: fully zeroed above.
    let zero_ref: &VKeyLen = unsafe { &*base };
    let _ = KKEYLEN.insert(key, zero_ref, BPF_NOEXIST);
    match KKEYLEN.get_ptr_mut(key) {
        Some(filled) => unsafe {
            update_keylen_slot(filled, keylen, status);
        },
        None => {
            who_drops_inc(prog);
        }
    }
}

/// In-place per-CPU slot update (current CPU's copy, exclusive).
///
/// First-touch stamps `first_ns` when the lane was fresh (`calls == 0`);
/// exactly one of `ok`/`errors`/`queued` increments per classified
/// observation (`UNOBSERVED` increments none — there is no return value
/// to classify); `lat` is never written (stays 0 — C4, no durations from
/// a single edge).
///
/// # Safety
///
/// `slot` must be a live per-CPU map value pointer for this CPU.
#[inline(always)]
unsafe fn update_slot(slot: *mut VAgg, nbytes: u64, now: u64, res: u8) {
    unsafe {
        let calls = core::ptr::addr_of_mut!((*slot).calls);
        let was = *calls;
        *calls = was.saturating_add(1);
        let bytes = core::ptr::addr_of_mut!((*slot).bytes);
        *bytes = (*bytes).saturating_add(nbytes);
        if res == KRES_OK {
            let ok = core::ptr::addr_of_mut!((*slot).ok);
            *ok = (*ok).saturating_add(1);
        } else if res == KRES_ERR {
            let errors = core::ptr::addr_of_mut!((*slot).errors);
            *errors = (*errors).saturating_add(1);
        } else if res == KRES_QUEUED {
            let queued = core::ptr::addr_of_mut!((*slot).queued);
            *queued = (*queued).saturating_add(1);
        }
        if was == 0 {
            core::ptr::addr_of_mut!((*slot).first_ns).write(now);
        }
        core::ptr::addr_of_mut!((*slot).last_ns).write(now);
    }
}

/// The value of `key` in `KAGG` on this CPU. A new row begins with zeros; when
/// another CPU makes it first, that row is used. `None`: the table is full.
#[inline(always)]
fn agg_row(key: &KAgg) -> Option<*mut VAgg> {
    if let Some(row) = KAGG.get_ptr_mut(key) {
        return Some(row);
    }
    let zero = KZERO.get_ptr(0)?;
    // SAFETY: a value of an array map that nothing writes to.
    let _ = KAGG.insert(key, unsafe { &*zero }, BPF_NOEXIST);
    KAGG.get_ptr_mut(key)
}

/// Two tables of callers. A type and no argument: an argument would take room on
/// the stack of each hook.
trait Tables {
    fn rows() -> &'static PerCpuHashMap<KCtxKey, VCtx>;
    fn names() -> &'static PerCpuHashMap<KCtxKey, VWho>;
}

/// Callers of the crypto API.
struct OfApi;

impl Tables for OfApi {
    #[inline(always)]
    fn rows() -> &'static PerCpuHashMap<KCtxKey, VCtx> {
        &KCTX
    }
    #[inline(always)]
    fn names() -> &'static PerCpuHashMap<KCtxKey, VWho> {
        &KWHO
    }
}

/// Callers of the crypto library.
struct OfLibrary;

impl Tables for OfLibrary {
    #[inline(always)]
    fn rows() -> &'static PerCpuHashMap<KCtxKey, VCtx> {
        &KLIB
    }
    #[inline(always)]
    fn names() -> &'static PerCpuHashMap<KCtxKey, VWho> {
        &KLIBWHO
    }
}

/// The same for a table of callers.
#[inline(always)]
fn ctx_row<T: Tables>(key: &KCtxKey) -> Option<*mut VCtx> {
    if let Some(row) = T::rows().get_ptr_mut(key) {
        return Some(row);
    }
    let zero = KZERO.get_ptr(0)?;
    // SAFETY: as above; `VCtx` is not larger than `VAgg`.
    let _ = T::rows().insert(key, unsafe { &*zero.cast::<VCtx>() }, BPF_NOEXIST);
    T::rows().get_ptr_mut(key)
}

/// Identity hash over `(fam, op, alg bytes, drv bytes)` (twinned FNV-1a:
/// same inputs, same byte order as the ABI mirror). `res`/`ctx` are
/// excluded so one gate covers all rows of an identity.
///
/// Hashes the canonical key (fix wave, G-I1): the rewrite lands
/// BEFORE the hashes, so post-NUL bytes are zero here and the plain
/// full-width hash equals the ABI twins' canonical stream on every
/// input. (Rewrite-before-hash is safe only because the scan above
/// yields one range state — with 129 exact-len paths it forks through
/// these loops and blows the 1M budget, observed E2BIG.)
#[inline(always)]
fn ident_hash(key: &KAgg) -> u64 {
    let raw = (key as *const KAgg).cast::<u8>();
    let mut hash = FNV_BASIS;
    hash ^= unsafe { *raw } as u64;
    hash = hash.wrapping_mul(FNV_PRIME);
    hash ^= unsafe { *raw.add(1) } as u64;
    hash = hash.wrapping_mul(FNV_PRIME);
    let mut p = unsafe { raw.add(4) };
    let mut i = 0u32;
    while i < 256 {
        hash ^= unsafe { *p } as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
        p = unsafe { p.add(1) };
        i += 1;
    }
    hash
}

/// Row hash over the FULL `KAgg` key: FNV-1a over `fam`, `op`,
/// `res`, `ctx`, then the 128 `alg` bytes + 128 `drv` bytes (twinned
/// byte order with the ABI `kh_of`; each (result, context) row of an
/// identity hashes distinctly so who-rows join agg rows exactly).
#[inline(always)]
fn kh_of(key: &KAgg) -> u64 {
    let raw = (key as *const KAgg).cast::<u8>();
    let mut hash = FNV_BASIS;
    let mut h = 0u32;
    while h < 4 {
        hash ^= unsafe { *raw.add(h as usize) } as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
        h += 1;
    }
    let mut p = unsafe { raw.add(4) };
    let mut i = 0u32;
    while i < 256 {
        hash ^= unsafe { *p } as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
        p = unsafe { p.add(1) };
        i += 1;
    }
    hash
}

/// Length of a name in its 128 bytes, and zeros from the first NUL on:
/// the bytes are part of map keys and hashes, and the kernel leaves
/// garbage behind the NUL. Bytes past the end of the kernel's field are
/// zero already: the caller zeroes all 128, and [`read_name`] stops there.
///
/// Only arithmetic, no branch on a byte. The verifier follows both sides
/// of a branch, 128 times over: that took 30,000 steps of the budget in
/// 6.6 and more than the allowed million in 6.1. `black_box` keeps LLVM
/// from turning the arithmetic back into branches.
#[inline(always)]
fn canon_len(name: *mut u8) -> u32 {
    let mut len = 0u64;
    let mut inside = 1u64;
    let mut i = 0usize;
    while i < 128 {
        let byte = u64::from(unsafe { *name.add(i) });
        // The top bit of `-byte` is set unless the byte is zero.
        inside &= core::hint::black_box(byte.wrapping_neg()) >> 63;
        len += inside;
        let keep = core::hint::black_box(inside.wrapping_neg());
        unsafe {
            *name.add(i) = (byte & keep) as u8;
        }
        i += 1;
    }
    len as u32
}

/// Emit one control event (`val0` = packed head, `val1` = packed name
/// lengths, `val2` = event `now`, `val3` = reserved zero — C5).
/// Reserve failure feeds the [`KIDN_DROPS`] saturating counter instead
/// (control-event volume is identity-bounded to 2048 per attach lifetime
/// against ~18k ring capacity, so this is defensive-only — but never
/// silent).
#[inline(always)]
fn emit_ctl(kind: u8, key_hash: u64, head: u64, lens: u64, now: u64) {
    let Some(mut entry) = KRING.reserve::<KCtl>(0) else {
        let drops = KIDN_DROPS;
        if let Some(slot) = KIDN.get_ptr_mut(drops) {
            unsafe {
                *slot = (*slot).saturating_add(1);
            }
        } else {
            let one: u8 = 1;
            let _ = KIDN.insert(drops, one, BPF_NOEXIST);
        }
        return;
    };
    // Slot init through the entry deref (spine discipline): every field
    // written before submit; zero fields via volatile stores (plain
    // zero chains fuse into `memset` calls and break R4).
    let slot: &mut MaybeUninit<KCtl> = &mut entry;
    let ptr = slot.as_mut_ptr();
    unsafe {
        core::ptr::addr_of_mut!((*ptr).kind).write(kind);
        let mut pad = core::ptr::addr_of_mut!((*ptr)._p).cast::<u8>();
        let mut i = 0u32;
        while i < 3 {
            pad.write_volatile(0);
            pad = pad.add(1);
            i += 1;
        }
        // The compiler's own padding before `key_hash` is ring memory too.
        ptr.cast::<u32>().add(1).write_volatile(0);
        core::ptr::addr_of_mut!((*ptr).key_hash).write(key_hash);
        core::ptr::addr_of_mut!((*ptr).val0).write(head);
        core::ptr::addr_of_mut!((*ptr).val1).write(lens);
        core::ptr::addr_of_mut!((*ptr).val2).write(now);
        core::ptr::addr_of_mut!((*ptr).val3).write_volatile(0);
    }
    entry.submit(0);
}

/// `KAGG`-full path: totals already updated; count the overflow per
/// identity in `KIDN` (saturating) and emit one `OVERFLOW` event on the
/// first overflow per identity (ring volume stays identity-bounded).
/// A concurrent inserter winning the race just moves the count (benign);
/// a full `KIDN` stays SILENT by design (C9): a per-observation `OVERFLOW`
/// here would flood the ring (kp2 S7: rare control events only).
/// Observable instead via the `KTOT`-vs-sum gap (K2 publishes as
/// `attribution_overflow`) + the `KIDN` dump showing full; totals preserved.
#[inline(always)]
fn overflow_path(key_hash: u64, head: u64, lens: u64, now: u64) {
    if let Some(slot) = KIDN.get_ptr_mut(key_hash) {
        // Benign race: concurrent CPUs may lose an increment on this
        // shared (non-per-CPU) diagnostic counter; magnitude hint only.
        unsafe {
            *slot = (*slot).saturating_add(1);
        }
        return;
    }
    let one: u8 = 1;
    if KIDN.insert(key_hash, one, BPF_NOEXIST).is_ok() {
        emit_ctl(KCTL_OVERFLOW, key_hash, head, lens, now);
    } else if let Some(slot) = KIDN.get_ptr_mut(key_hash) {
        unsafe {
            *slot = (*slot).saturating_add(1);
        }
    }
}

/// Pre-`KTOT` skip accounting: bump this CPU's lane for `site`
/// (exact `u64` per-CPU — no saturation, no races; userspace folds
/// lanes). A missing slot (live-impossible on a `PerCpuArray`) is
/// ignored: the observation is already skipped, and a counter for the
/// counter would recurse.
#[inline(always)]
fn drop_inc(prog: u32, site: u32) {
    if let Some(slot) = KDROPS.get_ptr_mut(prog * 8 + site) {
        unsafe {
            *slot = (*slot).saturating_add(1);
        }
    }
}

/// Attribution-loss flag: `KWHO`/`KERR`/`KPARAMS` insert failed
/// while the key stayed absent. (Queued chase-skips ride the
/// separate `KQSKIP` counter — tier-2 C5: an omission attempts
/// no insertion, so sharing this flag would misreport it.)
/// Bumps this CPU's lane of the `prog`
/// slot in the dedicated `KATTRLOSS` array, each increment saturating
/// at 255 (F02/BPF2: a lazily inserted `KIDN` marker went blind
/// exactly when the identity gate filled, so loss rides its own
/// fixed-capacity map — never silent, distinct from ring drops, and
/// never an exact lost-call count). A missing slot
/// (live-impossible on a `PerCpuArray`) is ignored, same as
/// [`drop_inc`]: the observation is already lost, and a counter for
/// the counter would recurse.
#[inline(always)]
fn who_drops_inc(prog: u32) {
    if let Some(slot) = KATTRLOSS.get_ptr_mut(prog) {
        unsafe {
            // Lane increment saturating at 255 (twin: `KATTRLOSS_CAP`
            // in `kryprobe-abi/src/kcrypto_agg.rs`).
            if *slot < 255 {
                *slot = (*slot).saturating_add(1);
            }
        }
    }
}

/// Queued-omission count (tier-2 C5): a gated raw leg skipped
/// its length/chase/name reads on QUEUED. Bumps this CPU's lane
/// of the `prog` slot in the dedicated `KQSKIP` array — EXACT
/// (plain saturating `u64`, saturates only at `u64::MAX`), so
/// the host reconciles `KTOT == ΣKAGG + KQSKIP` exactly. A
/// missing slot (live-impossible on a `PerCpuArray`) is
/// ignored, same as [`drop_inc`].
#[inline(always)]
fn qskip_inc(prog: u32) {
    if let Some(slot) = KQSKIP.get_ptr_mut(prog) {
        unsafe {
            *slot = (*slot).saturating_add(1);
        }
    }
}

/// ctx-v1 fence admission (ADR-0009): increment-then-check with
/// plain per-CPU ops (no BPF atomic RMW exists on this target).
/// Increment this CPU's `KCTLCOUNT` lane, then read `KCTLCLOSED`; a
/// closed entrant decrements and reports refusal WITHOUT touching any
/// data map or the ring; an admitted entrant must run exactly one
/// [`fence_release`] after its last write. An unreadable control word
/// refuses (fail-closed: same discipline as the `KCFG` miss path).
#[inline(always)]
fn fence_admit(prog: u32) -> bool {
    let Some(slot) = KCTLCOUNT.get_ptr_mut(prog) else {
        return false;
    };
    unsafe {
        *slot = (*slot).saturating_add(1);
    }
    let closed = match KCTLCLOSED.get(0) {
        Some(flag) => *flag != 0,
        None => true,
    };
    if closed {
        if let Some(slot) = KCTLCOUNT.get_ptr_mut(prog) {
            unsafe {
                *slot = (*slot).saturating_sub(1);
            }
        }
        return false;
    }
    true
}

/// ctx-v1 fence release: the single wrapper epilogue decrement after
/// the hook's last write (covers every `KDROPS` early-return path —
/// they all run inside admission).
#[inline(always)]
fn fence_release(prog: u32) {
    if let Some(slot) = KCTLCOUNT.get_ptr_mut(prog) {
        unsafe {
            *slot = (*slot).saturating_sub(1);
        }
    }
}

/// In-place per-CPU ctx-lane update (current CPU's copy, exclusive):
/// same classification/stamp discipline as [`update_slot`] over the
/// 7-word `VCtx` head (no `lat`: C4 admits no durations from one
/// edge). The v0.5.0 P3 AEAD tail folds separately
/// ([`update_aead_tail`], AEAD phase 2 — after `observe` returns,
/// never through its frame).
///
/// # Safety
///
/// `slot` must be a live per-CPU map value pointer for this CPU.
#[inline(always)]
unsafe fn update_ctx_slot(slot: *mut VCtx, nbytes: u64, now: u64, res: u8) {
    unsafe {
        let calls = core::ptr::addr_of_mut!((*slot).calls);
        let was = *calls;
        *calls = was.saturating_add(1);
        let bytes = core::ptr::addr_of_mut!((*slot).bytes);
        *bytes = (*bytes).saturating_add(nbytes);
        if res == KRES_OK {
            let ok = core::ptr::addr_of_mut!((*slot).ok);
            *ok = (*ok).saturating_add(1);
        } else if res == KRES_ERR {
            let errors = core::ptr::addr_of_mut!((*slot).errors);
            *errors = (*errors).saturating_add(1);
        } else if res == KRES_QUEUED {
            let queued = core::ptr::addr_of_mut!((*slot).queued);
            *queued = (*queued).saturating_add(1);
        }
        if was == 0 {
            core::ptr::addr_of_mut!((*slot).first_ns).write(now);
        }
        core::ptr::addr_of_mut!((*slot).last_ns).write(now);
    }
}

/// `KCTX`-full path (ADR-0008 §(d), refuse-new): totals already
/// updated; bump the exact per-CPU `KCTX_DROPS` count and emit one
/// `CTX_OVERFLOW` event on the first refusal per `kh` (gated by
/// `KCTXOVF`; a full gate stays silent under the same C9 rationale as
/// `KIDN`). Refused calls surface via unknown-by-difference.
#[inline(always)]
fn ctx_overflow_path(prog: u32, kh: u64, head: u64, lens: u64, now: u64) {
    if let Some(slot) = KCTX_DROPS.get_ptr_mut(prog) {
        unsafe {
            *slot = (*slot).saturating_add(1);
        }
    }
    if KCTXOVF.get_ptr(kh).is_none() {
        let one: u8 = 1;
        if KCTXOVF.insert(kh, one, BPF_NOEXIST).is_ok() {
            emit_ctl(KCTL_CTX_OVERFLOW, kh, head, lens, now);
        }
    }
}

/// Build the `KCtxKey` for row hash `kh` (event-time cgroup,
/// tgid, uid, kernel lifetime discriminator — zeros when unreadable,
/// each its own bucket). Single definition shared by [`ctx_record`]
/// (phase 1) and the AEAD phase-2 tail update (v0.5.0 P3 —
/// rebuilding the key after `observe` returns is what keeps the
/// 512B frame intact: the task reads re-run instead of crossing
/// `observe`'s frame). F5: the contract wants the PROCESS-group
/// start (`task_struct.group_leader->start_time`), not the current
/// thread's. The lifetime offsets come from `KCFG` here (same lookup
/// shape as `chase_parent`; per-event because `start_ns` is key
/// material, and `Cfg` has no room for them). Flags-off, a 0 leader,
/// or an unreadable row degrades to the unknown-lifetime bucket —
/// never a thread start masquerading as a process start.
///
/// # Safety
///
/// `key_slot` must span 48 exclusive, 8-aligned stack bytes.
#[inline(always)]
fn build_ctx_key(
    kh: u64,
    of_nobody: bool,
    key_bytes: u32,
    errno: i32,
    caller: u64,
    key_slot: *mut KCtxKey,
) {
    unsafe {
        core::ptr::addr_of_mut!((*key_slot).caller).write(caller);
        core::ptr::addr_of_mut!((*key_slot).key_bytes).write(key_bytes);
        core::ptr::addr_of_mut!((*key_slot).errno).write(errno);
    }
    if of_nobody {
        unsafe {
            core::ptr::addr_of_mut!((*key_slot).kh).write(kh);
            core::ptr::addr_of_mut!((*key_slot).cgroup).write_volatile(0);
            core::ptr::addr_of_mut!((*key_slot).tgid).write_volatile(0);
            core::ptr::addr_of_mut!((*key_slot).uid).write_volatile(NO_USER);
            core::ptr::addr_of_mut!((*key_slot).start_ns).write_volatile(0);
        }
        return;
    }
    let pid_tgid = bpf_get_current_pid_tgid();
    // SAFETY: raw helper, no pointer arguments (same call as `who_upsert`).
    let cgroup = unsafe { bpf_get_current_cgroup_id() };
    let uid = bpf_get_current_uid_gid() as u32;
    let start_ns = match KCFG.get(0) {
        Some(row) if row.start_ok != 0 && row.gl_ok != 0 => {
            // SAFETY: helper with no pointer arguments.
            let task = unsafe { bpf_get_current_task() };
            if task == 0 {
                0
            } else {
                let leader = read_u64(task.wrapping_add(row.task_group_leader_off as u64));
                if leader == 0 {
                    0
                } else {
                    read_u64(leader.wrapping_add(row.task_start_off as u64))
                }
            }
        }
        _ => 0,
    };
    unsafe {
        core::ptr::addr_of_mut!((*key_slot).kh).write(kh);
        core::ptr::addr_of_mut!((*key_slot).cgroup).write(cgroup);
        core::ptr::addr_of_mut!((*key_slot).tgid).write((pid_tgid >> 32) as u32);
        core::ptr::addr_of_mut!((*key_slot).uid).write(uid);
        core::ptr::addr_of_mut!((*key_slot).start_ns).write(start_ns);
    }
}

/// Records one call in the table of callers (`KCTX`), after the `KAGG` update.
/// A full table counts in `KCTX_DROPS`.
///
/// # Safety
///
/// `key_slot` must be the start of 48 stack bytes, aligned to 8, that nobody
/// uses any more.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn ctx_record(
    prog: u32,
    kh: u64,
    ctx_class: u8,
    key_bytes: u32,
    errno: i32,
    caller: u64,
    now: u64,
    nbytes: u64,
    res: u8,
    head: u64,
    lens: u64,
    key_slot: *mut KCtxKey,
) {
    let of_nobody = ctx_class == KCTX_SOFTIRQ;
    build_ctx_key(kh, of_nobody, key_bytes, errno, caller, key_slot);
    // SAFETY: fully initialized above.
    match ctx_row::<OfApi>(unsafe { &*key_slot }) {
        Some(row) => unsafe { update_ctx_slot(row, nbytes, now, res) },
        None => ctx_overflow_path(prog, kh, head, lens, now),
    }
}

/// Fold one observation's AEAD lengths into a live `VCtx` lane
/// (v0.5.0 P3 phase 2): each valid length folds its sum/known tally,
/// each invalid one folds its unknown tally (a valid zero sums as
/// data — only the chase failure counts unknown). The tag width
/// rides the first valid width per lane; a later distinct width sets
/// the lane mixed flag (the host fold OR-agrees across lanes, so any
/// disagreement renders unknown downstream).
///
/// # Safety
///
/// `slot` must be a live per-CPU map value pointer for this CPU.
#[inline(always)]
unsafe fn update_aead_tail(slot: *mut VCtx, lens: &AeadLens) {
    unsafe {
        if lens.valid & AEAD_ASSOCLEN_VALID != 0 {
            let sum = core::ptr::addr_of_mut!((*slot).assoclen_bytes);
            *sum = (*sum).saturating_add(lens.assoclen as u64);
        } else {
            let unk = core::ptr::addr_of_mut!((*slot).assoclen_unknown);
            *unk = (*unk).saturating_add(1);
        }
        if lens.valid & AEAD_CRYPTLEN_VALID != 0 {
            let sum = core::ptr::addr_of_mut!((*slot).cryptlen_bytes);
            *sum = (*sum).saturating_add(lens.cryptlen as u64);
        } else {
            let unk = core::ptr::addr_of_mut!((*slot).cryptlen_unknown);
            *unk = (*unk).saturating_add(1);
        }
        if lens.valid & AEAD_AUTHSIZE_VALID != 0 {
            update_tag(slot, lens.authsize);
        } else {
            let unk = core::ptr::addr_of_mut!((*slot).authsize_unknown);
            *unk = (*unk).saturating_add(1);
        }
    }
}

/// Folds the known length of one tag into a row.
///
/// # Safety
///
/// `slot` must be a live per-CPU map value pointer for this CPU.
#[inline(always)]
unsafe fn update_tag(slot: *mut VCtx, bytes: u32) {
    unsafe {
        let known = core::ptr::addr_of_mut!((*slot).authsize_known);
        if *known == 0 {
            core::ptr::addr_of_mut!((*slot).authsize_value).write(bytes);
        } else if *core::ptr::addr_of_mut!((*slot).authsize_value) != bytes {
            core::ptr::addr_of_mut!((*slot).authsize_mixed).write(1);
        }
        *known = (*known).saturating_add(1);
    }
}

/// Copies the name of a task, in words: the compiler makes a call of a copy of
/// bytes.
///
/// # Safety
///
/// `to` must be writable and aligned to 8.
#[inline(always)]
unsafe fn copy_name(name: &[u64; 2], to: *mut [u8; 16]) {
    let to = to.cast::<u64>();
    // SAFETY: 16 bytes.
    unsafe {
        to.write(name[0]);
        to.add(1).write(name[1]);
    }
}

/// In-place per-CPU who-lane update (current CPU's copy, exclusive):
/// first-touch stamps `first_ns` when the lane was fresh (`calls == 0`
/// — the insert value carries `calls == 0`, and the kernel zeroes
/// non-inserting lanes); `tid` and both names refresh last-writer (a
/// process can start another program); identity fields are insert-frozen. MUST NOT touch `identity_present` (or
/// any identity field): a secondary lane — including a losing
/// `BPF_NOEXIST` racer's lane — stays unmarked even after count
/// updates, so the fold keeps sourcing identity from the unique
/// inserting lane.
///
/// # Safety
///
/// `slot` must be a live per-CPU map value pointer for this CPU.
#[inline(always)]
unsafe fn update_who_slot(slot: *mut VWho, pid_tgid: u64, comm: &[u64; 2], now: u64) {
    unsafe {
        let calls = core::ptr::addr_of_mut!((*slot).calls);
        let was = *calls;
        *calls = was.saturating_add(1);
        if was == 0 {
            core::ptr::addr_of_mut!((*slot).first_ns).write(now);
        }
        core::ptr::addr_of_mut!((*slot).last_ns).write(now);
        core::ptr::addr_of_mut!((*slot).tid).write(pid_tgid as u32);
        copy_name(comm, core::ptr::addr_of_mut!((*slot).comm));
        let process = core::ptr::addr_of_mut!((*slot).leader_comm);
        if pid_tgid as u32 == (pid_tgid >> 32) as u32 {
            copy_name(comm, process);
        } else {
            chase_leader(process);
        }
    }
}

/// Parent chase on who-miss (1A-M8): `ppid`/`pcomm` iff
/// `parent_ok`, fail-soft zeros otherwise (`pcomm`/`ppid` are
/// pre-zeroed by the caller, so no zero chain fuses into memset).
///
/// # Safety
///
/// `base` must be a writable `VWho` slot.
#[inline(always)]
unsafe fn chase_parent(base: *mut VWho) {
    // K5 tail of KCFG (miss-only lookup: keeps the per-event
    // `Cfg` at 48B and no borrow live across the populate).
    // `None` (unreadable map — essentially never) degrades to
    // flags-off: identity without parent, never a skip.
    if let Some(row) = KCFG.get(0)
        && row.parent_ok != 0
    {
        // SAFETY: helper with no pointer arguments.
        let task = unsafe { bpf_get_current_task() };
        if task != 0 {
            let parent = read_u64(task.wrapping_add(row.task_real_parent as u64));
            if parent != 0 {
                unsafe {
                    core::ptr::addr_of_mut!((*base).ppid)
                        .write(read_u32(parent.wrapping_add(row.task_tgid as u64)));
                    let psrc = parent.wrapping_add(row.task_comm as u64);
                    let pdst = core::ptr::addr_of_mut!((*base).pcomm).cast::<u8>();
                    let _ = read_comm(psrc, pdst);
                }
            }
        }
    }
}

/// The name of the process, that of its first thread: this one is another.
///
/// # Safety
///
/// `name` must be 16 writable bytes.
#[inline(always)]
unsafe fn chase_leader(name: *mut [u8; 16]) {
    if let Some(row) = KCFG.get(0)
        && row.parent_ok != 0
        && row.gl_ok != 0
    {
        // SAFETY: helper with no pointer arguments.
        let task = unsafe { bpf_get_current_task() };
        let leader = read_u64(task.wrapping_add(row.task_group_leader_off as u64));
        if task != 0 && leader != 0 {
            let _ = read_comm(leader.wrapping_add(row.task_comm as u64), name.cast::<u8>());
        }
    }
}

/// Who-miss upsert (1A-M8): populate the identity value at `base`
/// (comm/tid/uid/cgroup, parent chase, stack id, zero tallies, the
/// `identity_present` marker) and insert with `calls == 0` (the
/// percpu insert lands this value on the inserting CPU's lane ONLY —
/// the kernel zeroes every other lane — so the marker identifies
/// exactly the inserting lane; the re-lookup below updates this
/// CPU's lane in place via `update_who_slot`, which never marks —
/// so a losing `BPF_NOEXIST` racer's lane stays unmarked and the
/// fold stays exact).
///
/// # Safety
///
/// `base` must span a writable `VWho` (the scratch head); `key` and
/// `comm` must be live across the call.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn who_upsert<T: Tables>(
    prog: u32,
    base: *mut VWho,
    ctx: *mut c_void,
    key: &KCtxKey,
    named: bool,
    pid_tgid: u64,
    comm: &[u64; 2],
    now: u64,
) {
    // SAFETY: every field written below before any read/insert
    // (`scratch` contract: `VWho` @ 0 spans 112 bytes).
    unsafe {
        copy_name(comm, core::ptr::addr_of_mut!((*base).comm));
        core::ptr::addr_of_mut!((*base).tid).write(pid_tgid as u32);
        // SAFETY: helpers with no pointer arguments (results used
        // inline: no temporary survives to the frame).
        if named {
            core::ptr::addr_of_mut!((*base).uid).write(bpf_get_current_uid_gid() as u32);
            core::ptr::addr_of_mut!((*base).cgroup).write(bpf_get_current_cgroup_id());
        } else {
            core::ptr::addr_of_mut!((*base).uid).write_volatile(NO_USER);
            core::ptr::addr_of_mut!((*base).cgroup).write_volatile(0);
        }
        // Parent chase iff `parent_ok`, fail-soft zeros (`pcomm`
        // pre-zeroed: volatile, so no zero chain fuses into memset;
        // `ppid` likewise, overwritten on chase success).
        let mut pcomm = core::ptr::addr_of_mut!((*base).pcomm).cast::<u8>();
        let mut j = 0u32;
        while j < 16 {
            pcomm.write_volatile(0);
            pcomm = pcomm.add(1);
            j += 1;
        }
        core::ptr::addr_of_mut!((*base).ppid).write_volatile(0);
        let leader = core::ptr::addr_of_mut!((*base).leader_comm).cast::<u64>();
        leader.write_volatile(0);
        leader.add(1).write_volatile(0);
        if named {
            chase_parent(base);
        }
        // Stack id, first-seen only: the raw helper return (id, or
        // the negative errno when the helper refuses — no row).
        // The `&KSTACK` address is the same map-reference pattern
        // aya's own map methods emit (an `R_BPF_64_64` reloc the
        // raw loader patches by symbol name); `ctx` feeds
        // the `ARG_PTR_TO_CTX` slot (kernel-stack collection needs
        // no regs from it).
        let stack_map = &KSTACK as *const StackTrace as *mut _;
        // SAFETY: (own ctx, stack-trace map, kernel-stack flags).
        let mut stack = bpf_get_stackid(ctx, stack_map, BPF_F_FAST_STACK_CMP);
        if stack == -EEXIST {
            // Another stack has this place in the table. Without its
            // first frame, which is this program, it gets another one.
            stack = bpf_get_stackid(ctx, stack_map, BPF_F_FAST_STACK_CMP | 1);
        }
        core::ptr::addr_of_mut!((*base).stack).write(stack as i32);
        core::ptr::addr_of_mut!((*base).caller).write(key.caller);
        // Zero tallies + stamps: the percpu insert lands this
        // value on the inserting lane only (the kernel zeroes the
        // rest), so idle lanes hold calls == 0 with zero stamps
        // (like a new row of `KAGG`); the re-lookup
        // below stamps the inserting lane via `update_who_slot`
        // (first_ns = last_ns = now, calls = 1).
        core::ptr::addr_of_mut!((*base).calls).write_volatile(0);
        core::ptr::addr_of_mut!((*base).first_ns).write_volatile(0);
        core::ptr::addr_of_mut!((*base).last_ns).write_volatile(0);
        // Insertion provenance: this insert value carries the
        // marker, so exactly the inserting lane is marked (a losing
        // `BPF_NOEXIST` racer never inserts, hence never marks).
        // Reserved padding initialized to zero (volatile, so no
        // zero chain fuses into memset).
        core::ptr::addr_of_mut!((*base).identity_present).write(KWHO_IDENTITY_PRESENT);
        core::ptr::addr_of_mut!((*base)._rsv).write_volatile(0);
    }
    // SAFETY: fully initialized above.
    let who_ref: &VWho = unsafe { &*base };
    let _ = T::names().insert(key, who_ref, BPF_NOEXIST);
    match T::names().get_ptr_mut(key) {
        Some(filled) => unsafe {
            update_who_slot(filled, pid_tgid, comm, now);
        },
        None => {
            who_drops_inc(prog);
        }
    }
}

/// Per-kh crypto params, insert-if-absent (1A-M8): static per alg;
/// no row when `alg == 0` (e.g. a failed alloc — userspace omits
/// the keys then, never zero-fills). Reuses the scratch head: the
/// who value is already copied into the map above.
///
/// # Safety
///
/// `scratch` @ 0 must span 112 writable bytes; the who init value
/// there must be dead (copied into the map by the insert).
#[inline(always)]
unsafe fn record_params(prog: u32, scratch: *mut u8, kh: u64, alg: u64) {
    if alg != 0
        && let Some(row) = KCFG.get(0)
        && row.params_ok != 0
        && KPARAMS.get_ptr(kh).is_none()
    {
        // SAFETY: `scratch` @ 0 spans 112 bytes; the who init
        // value above is dead (copied into the map by the
        // insert).
        unsafe {
            let pslot = scratch as *mut VParams;
            core::ptr::addr_of_mut!((*pslot).blocksize)
                .write(read_u32(alg.wrapping_add(row.cra_blocksize as u64)));
            core::ptr::addr_of_mut!((*pslot).ivsize)
                .write(read_u32(alg.wrapping_add(row.cra_ivsize as u64)));
            core::ptr::addr_of_mut!((*pslot).min_keysize)
                .write(read_u32(alg.wrapping_add(row.cra_min_keysize as u64)));
            core::ptr::addr_of_mut!((*pslot).max_keysize)
                .write(read_u32(alg.wrapping_add(row.cra_max_keysize as u64)));
            // SAFETY: fully initialized above.
            let params_ref: &VParams = &*pslot;
            let _ = KPARAMS.insert(kh, params_ref, BPF_NOEXIST);
        }
        if KPARAMS.get_ptr(kh).is_none() {
            who_drops_inc(prog);
        }
    }
}

/// First error per kh, insert-if-absent only (1A-M8): callers pass
/// the raw return only on ERR verdicts (the `observe` gate — a
/// positive or queued return is not an errno), so every retained
/// value is a terminal negative errno; the `!= 0` check backstops it.
#[inline(always)]
fn record_kerr(prog: u32, kh: u64, kerr: i32) {
    if kerr != 0 && KERR.get_ptr(kh).is_none() {
        let _ = KERR.insert(kh, kerr, BPF_NOEXIST);
        if KERR.get_ptr(kh).is_none() {
            who_drops_inc(prog);
        }
    }
}

/// Places in the slot of `observe()` behind a `VWho`.
const KEY_AT: usize = size_of::<VWho>();
const COMM_AT: usize = KEY_AT + size_of::<KCtxKey>();

/// Record who made one call: first-seen identity insert or hit update in the
/// table of names, under the key of the row that counted the call. True for a
/// new caller; then the first 112 bytes of `scratch` are free again.
///
/// Runs AFTER the agg update + first-seen gate: a who-path failure
/// (map-full insert loss) counts `who_drops` and returns, never
/// disturbing the already-recorded aggregate observation. Identity
/// chases (parent, stack) run on miss only, never per event.
///
/// `scratch` is carved as `VWho` @ 0 (112B miss init: the insert copies it into
/// the map), the key @ [`KEY_AT`], `comm` @ [`COMM_AT`]. No
/// separate allocas: the 512B frame fits no more slots (every
/// `let`-bound pointer/temporary below is one the backend keeps —
/// bind nothing cheaply recomputed).
///
/// # Safety
///
/// `scratch` must span 176 exclusive stack bytes, 8-aligned, with a key at
/// [`KEY_AT`].
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn who_record<T: Tables>(
    prog: u32,
    ctx: *mut c_void,
    ctx_class: u8,
    now: u64,
    scratch: *mut u8,
) -> bool {
    let named = ctx_class != KCTX_SOFTIRQ;
    // SAFETY: helper with no pointer arguments.
    let pid_tgid = if named { bpf_get_current_pid_tgid() } else { 0 };
    // SAFETY: `ctx_record` filled it.
    let key: &KCtxKey = unsafe { &*scratch.add(KEY_AT).cast::<KCtxKey>() };
    // SAFETY: 16 bytes behind the key, aligned to 8.
    let comm = unsafe { scratch.add(COMM_AT) }.cast::<[u64; 2]>();
    if named {
        current_comm(comm.cast::<u8>());
    } else {
        // SAFETY: as above.
        unsafe {
            comm.cast::<u64>().write_volatile(0);
            comm.cast::<u64>().add(1).write_volatile(0);
        }
    }
    // SAFETY: `current_comm` writes all 16 bytes.
    let comm = unsafe { &*comm };
    if let Some(found) = T::names().get_ptr_mut(key) {
        unsafe {
            update_who_slot(found, pid_tgid, comm, now);
        }
    } else {
        // Miss: populate the identity + insert (`who_upsert`), then
        // the per-alg params row; the who value is already copied
        // into the map when the scratch head is reused.
        let base = scratch as *mut VWho;
        // SAFETY: `base` is the scratch head (a writable `VWho`);
        // the `key`/`comm` carves are live across the call.
        unsafe {
            who_upsert::<T>(prog, base, ctx, key, named, pid_tgid, comm, now);
        }
        return true;
    }
    false
}

/// Record one QUEUED observation on a raw leg with the identity
/// chase skipped (tier-2 C4 MAJOR, extended tier-2 C5): on the
/// queued path the crypto engine can run completion
/// independently of the submitter reaching fexit
/// (`crypto/crypto_engine.c`, 7.4 tree) — a completion can even
/// free the request storage — so the request lifetime at fexit
/// is unproven: no chase, no length read, and no name read may
/// run. The return count is preserved in this program's `KTOT`
/// slot (calls + queued, zero bytes); the omission is counted
/// separately in `KQSKIP` ([`qskip_inc`] — tier-2 C5, never
/// folded into the `KATTRLOSS` insert-failure flag). No `KAGG`
/// row (there is no identity to key it by), no
/// `KWHO`/`KERR`/ring event. Excluded: the
/// `crypto_akcipher_sync_*` legs (those wrappers wait in
/// `crypto_wait_req` — `crypto/akcipher.c` — and the BPF reads
/// the caller's transform plus scalar arguments, so QUEUED is
/// impossible there; a terminal `-EBUSY` counts ERR under the
/// by-sign classifier — tier-2 C5 ruling) and the shash legs
/// (fully synchronous — QUEUED unreachable).
#[inline(always)]
fn observe_queued_unattributed(prog: u32, nbytes: u64) -> i32 {
    // SAFETY: helper with no pointer arguments.
    let now = unsafe { bpf_ktime_get_ns() };
    if let Some(tot) = KTOT.get_ptr_mut(prog) {
        unsafe {
            update_slot(tot, nbytes, now, KRES_QUEUED);
        }
    }
    qskip_inc(prog);
    0
}

/// Keeps the length of the key that a transform got, for the rows of its calls.
/// After a failed `setkey` the kernel refuses to use the transform.
#[inline(always)]
fn key_was_set(tfm: u64, alg: u64, key_bytes: u32, ret: i32) {
    if ret == 0 {
        let key = VTfmKey {
            alg,
            key_bytes,
            _pad: 0,
        };
        // Without a free place the length stays unknown.
        let _ = KTFMKEY.insert(tfm, key, 0);
    } else {
        let _ = KTFMKEY.remove(tfm);
    }
}

/// The length of the key that `tfm` uses, 0 if it has none or nobody knows. If
/// the key is older than the capture, only its length is read from the memory
/// of the driver, never the key.
#[inline(always)]
fn key_length(fam: u8, tfm: u64, alg: u64, kh: u64) -> u32 {
    if tfm == 0 {
        return 0;
    }
    if let Some(key) = KTFMKEY.get_ptr(tfm) {
        // SAFETY: a live element of a map.
        let (of, length) = unsafe { ((*key).alg, (*key).key_bytes) };
        if of == alg {
            return length;
        }
    }
    // Only for ciphers. The kernel lets no fexit program calculate like this
    // with a transform that is an argument of the hooked function.
    if fam != KFAM_SK && fam != KFAM_AEAD {
        return 0;
    }
    let Some(at) = KKEYAT.get_ptr(kh) else {
        return 0;
    };
    // SAFETY: a live element of a map; nobody changes it.
    let at = unsafe { &*at };
    let mut place = tfm;
    for step in at.steps {
        if step != NO_STEP {
            place = read_u64(place.wrapping_add(step as u64));
            if place == 0 {
                return 0;
            }
        }
    }
    let mask = (at.align as u64).wrapping_sub(1);
    let memory = place.wrapping_add(at.memory as u64).wrapping_add(mask) & !mask;
    let length = read_u32(memory.wrapping_add(at.length as u64));
    if !matches!(length, 16 | 24 | 32) {
        // No AES key: the memory does not look as expected.
        return 0;
    }
    let length = length.wrapping_mul(at.keys).wrapping_add(at.salt);
    key_was_set(tfm, alg, length, 0);
    length
}

/// Fill the 260B `KAgg` key bytes at `base` (volatile-zeroed,
/// then head + names, then canonicalized): the single key-build
/// discipline shared by `observe` and the AEAD `_len` twins
/// (v0.5.0 P3 — the twins recompute `kh` in their own 512B frames,
/// so the fill, the canonicalization, and the hash inputs stay
/// identical by construction). Returns the canonical
/// `(alg_len, drv_len)` pair (the overflow record's `lens` word
/// inputs); `None` — after counting `KDROPS_NAME` — when a name
/// read fails.
///
/// `drv_src == 0` is the alloc-path signal (see `observe`): the
/// requested name is a caller C string, not a `cra_name` read.
/// `ctx_class` arrives precomputed (classifying before the name
/// reads is value-identical — `PF_KTHREAD` is immutable per task,
/// so the verdict cannot differ from a post-read classification).
///
/// # Safety
///
/// `base` must be the start of 264 stack bytes, aligned to 8, that nobody else
/// uses.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn fill_row_key(
    prog: u32,
    fam: u8,
    op: u8,
    res: u8,
    ctx_class: u8,
    cra_src: u64,
    drv_src: u64,
    cfg: &Cfg,
    base: *mut u8,
) -> Option<(u32, u32)> {
    let words = base.cast::<u64>();
    let mut i = 0usize;
    while i < 33 {
        // SAFETY: inside the slot, see above.
        unsafe { words.add(i).write_volatile(0) };
        i += 1;
    }
    // R5-m1/R6-M1: the alloc path's requested name is NOT a
    // `cra_name` read — clamping it to the `cra_name` extent would
    // merge requests that differ only past the bound, so it keeps
    // the full lane; and as a caller C string it is copied with
    // the NUL-stopping helper (a fixed-width raw copy would
    // over-read past a short string's terminator).
    let alloc = drv_src == 0;
    let alg_bound = if alloc { 128 } else { cfg.alg_name_len };
    let alg_ok = if alloc {
        read_cstr(cra_src, unsafe { base.add(4) })
    } else {
        read_name(cra_src, unsafe { base.add(4) }, alg_bound)
    };
    if !alg_ok {
        drop_inc(prog, KDROPS_NAME);
        return None;
    }
    if drv_src != 0 && !read_name(drv_src, unsafe { base.add(132) }, cfg.alg_drv_len) {
        drop_inc(prog, KDROPS_NAME);
        return None;
    }
    unsafe {
        *base = fam;
        *base.add(1) = op;
        *base.add(2) = res;
        *base.add(3) = ctx_class;
    }
    // G-I1: scan and rewrite BEFORE the hashes. The alloc path's drv bytes
    // are pre-zeroed, so its length is 0 without a wasted scan. Runs before
    // any `key_ref` borrow of the slot (no shared borrow live across
    // the mutation).
    let alg_len = canon_len(unsafe { base.add(4) });
    let drv_len = if drv_src != 0 {
        canon_len(unsafe { base.add(132) })
    } else {
        0
    };
    Some((alg_len, drv_len))
}

/// Any user can ask for names that do not exist, through `AF_ALG` sockets. More
/// than this many share one row, or they would fill the table.
const FAILED_NAMES: u64 = 128;
/// The name of that row, in words: a table of bytes would need a data section.
const OTHER_NAMES: [u32; 4] = [
    u32::from_ne_bytes(*b"(oth"),
    u32::from_ne_bytes(*b"er n"),
    u32::from_ne_bytes(*b"ames"),
    u32::from_ne_bytes(*b")\0\0\0"),
];

/// Whether the name of a failed allocation has a row, or may get one. `base` is
/// a filled row key.
#[inline(always)]
fn may_have_row(base: *const u8) -> bool {
    // SAFETY: `base` spans the 260 initialized bytes of a key; the struct is
    // packed.
    if KAGG.get_ptr(unsafe { &*base.cast::<KAgg>() }).is_some() {
        return true;
    }
    let Some(names) = KFAILED.get_ptr_mut(0) else {
        return false;
    };
    // SAFETY: a value of an array map. Two CPUs can count one name less.
    unsafe {
        let more = *names < FAILED_NAMES;
        *names += u64::from(more);
        more
    }
}

/// Puts [`OTHER_NAMES`] into the row key at `base`; returns its length.
#[inline(always)]
fn forget_name(base: *mut u8) -> u32 {
    let name = unsafe { base.add(4) }.cast::<u32>();
    let mut i = 0usize;
    while i < 32 {
        // SAFETY: the name is 128 bytes long, and the key is aligned to 8.
        unsafe { name.add(i).write_volatile(0) };
        i += 1;
    }
    let [a, b, c, d] = OTHER_NAMES;
    // SAFETY: as above.
    unsafe {
        name.write_volatile(a);
        name.add(1).write_volatile(b);
        name.add(2).write_volatile(c);
        name.add(3).write_volatile(d);
    }
    13
}

/// Record one attributed observation: build the key (volatile-zeroed,
/// then filled), update `KTOT` always, update-or-insert `KAGG` (overflow
/// path on map-full), then the first-seen `KIDN` gate + `IDENT` event.
/// A full `KIDN` stays SILENT by design (C9): a per-observation `OVERFLOW`
/// here would flood the ring (kp2 S7: rare control events only).
/// Observable instead via the `KTOT`-vs-sum gap (K2 publishes as
/// `attribution_overflow`) + the `KIDN` dump showing full; totals preserved.
///
/// `cra_src` = 128B name source (`cra_name`, or the requested alloc
/// name); `drv_src` = `cra_driver_name` source, or 0 on the alloc path
/// (driver unknown yet — the pre-zeroed bytes stay). `drv_src == 0`
/// is the alloc-path signal: the requested name is a caller C
/// string, not a `cra_name` read, so it is copied with the
/// NUL-stopping helper over the full 128B lane (R6-M1; R5-m1 kept
/// the full lane but still raw-copied it) while `cra_name` reads
/// stop at the resolved extent (R5-M1).
///
/// Returns 0 (fexit programs return an ignored status; the row
/// hash stays internal — the AEAD `_len` twins recompute it in
/// their own frames).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn observe(
    prog: u32,
    fam: u8,
    op: u8,
    res: u8,
    nbytes: u64,
    cra_src: u64,
    drv_src: u64,
    cfg: &Cfg,
    tfm: u64,
    alg: u64,
    ret: i32,
    ctx: *mut c_void,
    caller: u64,
) -> i32 {
    // The only large thing on the stack: first the key with both names, 260
    // bytes, later the keys and values of the other tables.
    let mut slot = MaybeUninit::<[u64; 33]>::uninit();
    let base = slot.as_mut_ptr().cast::<u8>();
    let ctx_class = classify_ctx(cfg.task_flags, cfg.pf_kthread);
    let Some((alg_len, drv_len)) =
        fill_row_key(prog, fam, op, res, ctx_class, cra_src, drv_src, cfg, base)
    else {
        return 0;
    };
    let named = op != KOP_ALLOC || res != KRES_ERR || may_have_row(base);
    let alg_len = if named { alg_len } else { forget_name(base) };
    // Borrow the slot directly (no `assume_init` copy: a second 260B
    // key on the 512B frame overflows it).
    //
    // SAFETY: all 260 bytes initialized above (zeroed, then filled head
    // + names, now canonical; the alloc path's drv bytes stay zero by
    // construction). The slot is 8-aligned; `KAgg` is packed
    // (align 1), so the cast-up is sound.
    let key_ref: &KAgg = unsafe { &*slot.as_ptr().cast::<KAgg>() };
    let hash = ident_hash(key_ref);
    let kh = kh_of(key_ref);
    let head =
        (fam as u64) | ((op as u64) << 8) | ((res as u64) << 16) | ((ctx_class as u64) << 24);
    let lens = (alg_len as u64) | ((drv_len as u64) << 32);
    // SAFETY: helper with no pointer arguments.
    let now = unsafe { bpf_ktime_get_ns() };
    // Totals FIRST: always updated, even on attribution overflow.
    if let Some(tot) = KTOT.get_ptr_mut(prog) {
        unsafe {
            update_slot(tot, nbytes, now, res);
        }
    }
    let Some(row) = agg_row(key_ref) else {
        overflow_path(hash, head, lens, now);
        return 0;
    };
    // SAFETY: a live value of this CPU.
    unsafe { update_slot(row, nbytes, now, res) };
    let errno = kerr_for_res(res, ret);
    // The names are in the map now. From here on `slot` is room for other keys
    // and values: the borrow of `key_ref` has ended.
    // SAFETY: 264 stack bytes, aligned to 8.
    unsafe {
        ctx_record(
            prog,
            kh,
            ctx_class,
            key_length(fam, tfm, alg, kh),
            errno,
            caller,
            now,
            nbytes,
            res,
            head,
            lens,
            slot.as_mut_ptr().cast::<u8>().add(KEY_AT).cast::<KCtxKey>(),
        );
    }
    // First-seen gate: exactly one `IDENT` per identity (the `is_ok`
    // resolves the concurrent-inserter race). A full `KIDN` (insert
    // failed AND the key is still absent — not a lost race) stays SILENT
    // by design (C9): an identity beyond the table size gets no ring event,
    // because a per-observation `OVERFLOW` here would flood the ring
    // (kp2 S7: rare control events only). Observable via the
    // `KTOT`-vs-sum gap (K2 `attribution_overflow`) + the `KIDN` dump
    // showing full; the `KAGG` row still carries the full identity.
    if KIDN.get_ptr(hash).is_none() {
        let zero: u8 = 0;
        if KIDN.insert(hash, zero, BPF_NOEXIST).is_ok() {
            emit_ctl(KCTL_IDENT, hash, head, lens, now);
        } else if KIDN.get_ptr(hash).is_none() {
            overflow_path(hash, head, lens, now);
        }
    }
    // Caller attribution, after the agg update + first-seen gate (never
    // disturbs them: who-path loss counts `who_drops` only).
    // SAFETY: `slot` spans 264 stack bytes, aligned to 8, with the key of the
    // caller.
    let scratch = slot.as_mut_ptr().cast::<u8>();
    if who_record::<OfApi>(prog, ctx, ctx_class, now, scratch) {
        // SAFETY: the caller's name is in the map now, so its 112 bytes are
        // free again.
        unsafe { record_params(prog, scratch, kh, alg) };
    }
    record_kerr(prog, kh, errno);
    0
}

/// Loaded `KCFG` row, as stack scalars (K1 head only: the K5 tail is
/// read by a second miss-only `KCFG` lookup in `who_record`, so the
/// per-event `Cfg` stays small and the 512B frame fits; the ctx-v1
/// lifetime pair rides along — every hook needs it per event).
/// Per-event hot config (56B): the K1 offsets + the R4-M1 scan
/// bounds only. The ctx-v1 lifetime offsets are NOT copied here —
/// `ctx_record` reads them from `KCFG` itself (one array lookup per
/// event; the frame budget has no room for a wider `Cfg`).
struct Cfg {
    sk_req_base: u32,
    async_tfm: u32,
    tfm_alg: u32,
    alg_name: u32,
    alg_drv: u32,
    task_flags: u32,
    pf_kthread: u32,
    aead_cryptlen_off: u32,
    ahash_nbytes_off: u32,
    shash_base: u32,
    akcipher_base: u32,
    alg_name_len: u32,
    alg_drv_len: u32,
    type_tfmsize_off: u32,
}

/// Load the `KCFG` row into stack scalars (`None` = skipped observation;
/// all-zero config = unconfigured, fail-closed via the `pf_kthread`
/// gate: zero-init reads would otherwise mis-chase and misclassify).
#[inline(always)]
fn load_cfg() -> Option<Cfg> {
    match KCFG.get(0) {
        Some(cfg) => {
            if cfg.pf_kthread == 0 {
                return None;
            }
            Some(Cfg {
                sk_req_base: cfg.sk_req_base,
                async_tfm: cfg.async_tfm,
                tfm_alg: cfg.tfm_alg,
                alg_name: cfg.alg_name,
                alg_drv: cfg.alg_drv,
                task_flags: cfg.task_flags,
                pf_kthread: cfg.pf_kthread,
                aead_cryptlen_off: cfg.aead_cryptlen_off,
                ahash_nbytes_off: cfg.ahash_nbytes_off,
                shash_base: cfg.shash_base,
                akcipher_base: cfg.akcipher_base,
                alg_name_len: cfg.alg_name_len,
                alg_drv_len: cfg.alg_drv_len,
                type_tfmsize_off: cfg.type_tfmsize_off,
            })
        }
        None => None,
    }
}

// ---------------------------------------------------------------------------
// Programs (25 fexit points: 9 core + 14 route + 2 aeadlen twins;
// section suffix = attach entry; each twin carries its own
// `_len`-suffixed section (same-named sections merge at link time),
// matched to its main leg's validated symbol by the loader)
// ---------------------------------------------------------------------------

hook!(
    /// `crypto_alloc_tfm_node(alg_name, ...)` exit: requested-name identity
    /// (`drv` zeros — the driver is not chosen yet); result via `ERR_PTR`.
    "crypto_alloc_tfm_node",
    kcrypto_alloc,
    KPROG_ALLOC,
    shape(Some(1), 5),
    kcrypto_alloc_inner
);

#[inline(always)]
fn kcrypto_alloc_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_ALLOC, KDROPS_CFG);
        return 0;
    };
    let name: u64 = call.first;
    if name == 0 {
        drop_inc(KPROG_ALLOC, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let res = classify_alloc_ptr(ret);
    // First-errno input: the decoded negative errno of an `ERR_PTR`
    // (else 0 = no record); the params chase runs on the returned tfm
    // (else 0 = no row).
    let kerr = if res == KRES_ERR {
        (ret as i64) as i32
    } else {
        0
    };
    // `crypto_alloc_tfm_node` returns the frontend-tfm start (`mem`
    // in `crypto_create_tfm_node`), NOT the `crypto_tfm`: the tfm
    // sits `frontend->tfmsize` bytes past it (live-proven: destroy
    // receives `(mem, tfm)` 8 apart on skcipher, and the old
    // `chase_tfm(ret)` read 0x0 there).
    // Trust basis: the row identity never depends on this chase
    // (the alloc row keys on the requested arg0 name, `drv_src ==
    // 0`); the chase feeds ONLY the miss-only params row. The
    // chase is pre-gated on `params_ok` (tier-2 C2 BLOCKER): when
    // the alloc-shape proof fails, NO read runs through arg1 or
    // `ret + tfmsize` at all (previously the chase ran and only
    // its consumer was gated). `params_ok` conjoins the proven
    // `crypto_alloc_tfm_node` shape (arg1 at THE `crypto_type`,
    // `void *` mem-base return) with the params members and the
    // exact-unsigned `tfmsize` layout. Drift fails soft
    // (unproven -> no chase, params omitted, the alloc row still
    // emitted). The 4-kernel live sensor rows (5.14/6.12/7.3/7.4,
    // exact alg attribution) are requested-name evidence, NOT
    // chase proof (tier-2 C3: labels key on arg0) — the chase is
    // proven by the constructor layout plus the resolver checks
    // above, and its omission by the KPARAMS contract.
    // The flag comes from a second `KCFG` lookup (the K5-tail
    // pattern `who_record` already uses): the per-event `Cfg`
    // stays 56B and no other leg pays for the alloc gate.
    let params_ok = KCFG.get(0).map(|row| row.params_ok != 0).unwrap_or(false);
    let tfm = if res == KRES_ERR || !params_ok {
        0
    } else {
        let frontend: u64 = call.second;
        // Checked read (tier-2 C2 BLOCKER): a faulted `tfmsize`
        // read skips enrichment (`alg` 0 — `record_params` needs a
        // nonzero alg) instead of degrading to a `ret + 0` chase —
        // 0 is a valid chase base only when actually read.
        match try_read_u32(frontend.wrapping_add(cfg.type_tfmsize_off as u64)) {
            Some(t) => ret.wrapping_add(t as u64),
            None => 0,
        }
    };
    observe(
        KPROG_ALLOC,
        KFAM_ANY,
        KOP_ALLOC,
        res,
        0,
        name,
        0,
        &cfg,
        0,
        chase_tfm(tfm, cfg.tfm_alg),
        kerr,
        call.ctx,
        call.caller,
    )
}

/// Where a request keeps its transform and the length of its data.
struct Request {
    /// `crypto_async_request` in the request.
    base: u32,
    /// The length, if the operation takes data.
    length: Option<u32>,
}

#[inline(always)]
fn skcipher(cfg: &Cfg) -> Request {
    Request {
        base: cfg.sk_req_base,
        // The loader checks that it is the first member.
        length: Some(0),
    }
}

#[inline(always)]
fn aead(cfg: &Cfg) -> Request {
    Request {
        base: 0,
        length: Some(cfg.aead_cryptlen_off),
    }
}

#[inline(always)]
fn ahash(cfg: &Cfg) -> Request {
    Request {
        base: 0,
        length: Some(cfg.ahash_nbytes_off),
    }
}

/// `nbytes` of the request belongs to an earlier or a later call.
#[inline(always)]
fn ahash_without_data(_cfg: &Cfg) -> Request {
    Request {
        base: 0,
        length: None,
    }
}

impl Request {
    #[inline(always)]
    fn length_of(&self, req: u64) -> u64 {
        match self.length {
            Some(offset) => read_u32(req.wrapping_add(offset as u64)) as u64,
            None => 0,
        }
    }

    #[inline(always)]
    fn tfm_of(&self, req: u64, cfg: &Cfg) -> u64 {
        chase_req_tfm(req.wrapping_add(self.base as u64), cfg.async_tfm)
    }
}

/// `CRYPTO_ALG_ASYNC` (`linux/crypto.h`): the driver can queue a request.
const CRYPTO_ALG_ASYNC: u32 = 0x80;

/// Whether the driver of `alg` can queue a request.
#[inline(always)]
fn can_queue(alg: u64) -> bool {
    match KCFG.get(0) {
        Some(row) if row.alg_flags_off != 0 => {
            read_u32(alg.wrapping_add(row.alg_flags_off as u64)) & CRYPTO_ALG_ASYNC != 0
        }
        _ => false,
    }
}

/// Runs when a request starts. When its function returns, a driver with a queue
/// may already have completed it, and its owner may have freed it. So whatever
/// is needed of it is read now.
#[inline(always)]
fn request_starts(req: u64, place: impl Fn(&Cfg) -> Request) {
    let Some(cfg) = load_cfg() else {
        return;
    };
    let place = place(&cfg);
    let tfm = place.tfm_of(req, &cfg);
    let alg = chase_tfm(tfm, cfg.tfm_alg);
    if alg == 0 || !can_queue(alg) {
        return;
    }
    let queued = VQueued {
        tfm,
        alg,
        nbytes: place.length_of(req),
    };
    // Without a free place a queued request counts without its name.
    let _ = KQUEUED.insert([running(), req], queued, 0);
}

/// Counts a call that got a request, in the row of `fam` and `op`.
#[inline(always)]
fn request_ends(prog: u32, fam: u8, op: u8, call: Call, place: impl Fn(&Cfg) -> Request) {
    let Some(cfg) = load_cfg() else {
        drop_inc(prog, KDROPS_CFG);
        return;
    };
    let req = call.first;
    if req == 0 {
        drop_inc(prog, KDROPS_ARGNULL);
        return;
    }
    let res = classify_ret(call.ret as i32);
    let place = place(&cfg);
    let started = [running(), req];
    // Nothing reads a queued request here: see `request_starts`.
    let mut nbytes = nbytes_for_res(res, || place.length_of(req));
    let mut tfm = chase_for_res(res, || place.tfm_of(req, &cfg));
    let mut alg = chase_tfm(tfm, cfg.tfm_alg);
    if res == KRES_QUEUED {
        let Some(queued) = KQUEUED.get_ptr(started) else {
            observe_queued_unattributed(prog, nbytes);
            return;
        };
        // SAFETY: a live element; only this task writes it.
        unsafe {
            tfm = (*queued).tfm;
            alg = (*queued).alg;
            nbytes = (*queued).nbytes;
        }
        let _ = KQUEUED.remove(started);
    } else if alg == 0 {
        drop_inc(prog, KDROPS_CHASE);
        return;
    } else if can_queue(alg) {
        let _ = KQUEUED.remove(started);
    }
    observe(
        prog,
        fam,
        op,
        res,
        nbytes,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        tfm,
        alg,
        call.ret as i32,
        call.ctx,
        call.caller,
    );
}

/// Counts a call that always ends its work before it returns. `tfm` finds the
/// `crypto_tfm`, or 0.
#[inline(always)]
fn transform_ends(prog: u32, fam: u8, op: u8, call: Call, tfm: impl Fn(&Cfg, u64) -> u64) {
    let Some(cfg) = load_cfg() else {
        drop_inc(prog, KDROPS_CFG);
        return;
    };
    if call.first == 0 {
        drop_inc(prog, KDROPS_ARGNULL);
        return;
    }
    let tfm = tfm(&cfg, call.first);
    let alg = chase_tfm(tfm, cfg.tfm_alg);
    if alg == 0 {
        drop_inc(prog, KDROPS_CHASE);
        return;
    }
    observe(
        prog,
        fam,
        op,
        classify_sync_ret(call.ret as i32),
        // The length is an `unsigned int`: the upper half of the register can
        // hold anything. Without a length this is 0.
        call.second & 0xffff_ffff,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        tfm,
        alg,
        call.ret as i32,
        call.ctx,
        call.caller,
    );
}

/// `crypto_shash` to its `crypto_tfm`. The distance differs between kernels.
#[inline(always)]
fn of_shash(cfg: &Cfg, shash: u64) -> u64 {
    shash.wrapping_add(cfg.shash_base as u64)
}

/// `shash_desc` to the `crypto_tfm`: the loader checks that `tfm` is its first
/// member.
#[inline(always)]
fn of_shash_desc(cfg: &Cfg, desc: u64) -> u64 {
    match read_u64(desc) {
        0 => 0,
        shash => of_shash(cfg, shash),
    }
}

/// `crypto_akcipher` to its `crypto_tfm`.
#[inline(always)]
fn of_akcipher(cfg: &Cfg, tfm: u64) -> u64 {
    tfm.wrapping_add(cfg.akcipher_base as u64)
}

/// `crypto_rng` is its `crypto_tfm`: the loader checks it.
#[inline(always)]
fn of_rng(_cfg: &Cfg, tfm: u64) -> u64 {
    tfm
}

hook!(
    /// `crypto_destroy_tfm(mem, tfm)`: the transform is gone, so nothing of it
    /// may be read, and there is no row. Its address, only a number here,
    /// removes the length of its key.
    "crypto_destroy_tfm",
    kcrypto_destroy,
    KPROG_DESTROY,
    only_second(),
    kcrypto_destroy_inner
);

#[inline(always)]
fn kcrypto_destroy_inner(call: Call) {
    let _ = KTFMKEY.remove(call.first);
    // Counted on its own: this is no lost operation.
    let site = match load_cfg() {
        Some(_) => KDROPS_DESTROY,
        None => KDROPS_CFG,
    };
    drop_inc(KPROG_DESTROY, site);
}

hook!(
    /// `crypto_skcipher_encrypt(req)`
    "crypto_skcipher_encrypt",
    kcrypto_skenc,
    KPROG_SKENC,
    first_of(1),
    |call| request_ends(KPROG_SKENC, KFAM_SK, KOP_ENC, call, skcipher),
    |req| request_starts(req, skcipher),
    || ()
);

hook!(
    /// `crypto_skcipher_decrypt(req)`
    "crypto_skcipher_decrypt",
    kcrypto_skdec,
    KPROG_SKDEC,
    first_of(1),
    |call| request_ends(KPROG_SKDEC, KFAM_SK, KOP_DEC, call, skcipher),
    |req| request_starts(req, skcipher),
    || ()
);

hook!(
    /// `crypto_aead_encrypt(req)`
    "crypto_aead_encrypt",
    kcrypto_aeadenc,
    KPROG_AEADENC,
    first_of(1),
    |call| request_ends(KPROG_AEADENC, KFAM_AEAD, KOP_ENC, call, aead),
    |req| request_starts(req, aead),
    || ()
);

hook!(
    /// `crypto_aead_decrypt(req)`
    "crypto_aead_decrypt",
    kcrypto_aeaddec,
    KPROG_AEADDEC,
    first_of(1),
    |call| request_ends(KPROG_AEADDEC, KFAM_AEAD, KOP_DEC, call, aead),
    |req| request_starts(req, aead),
    || ()
);

hook!(
    /// `crypto_ahash_digest(req)`
    "crypto_ahash_digest",
    kcrypto_ahash,
    KPROG_AHASH,
    first_of(1),
    |call| request_ends(KPROG_AHASH, KFAM_AHASH, KOP_DIGEST, call, ahash),
    |req| request_starts(req, ahash),
    || ()
);

hook!(
    /// `crypto_shash_digest(desc, data, len, out)`
    "crypto_shash_digest",
    kcrypto_shash,
    KPROG_SHASH,
    shape(Some(2), 4),
    kcrypto_shash_inner
);

#[inline(always)]
fn kcrypto_shash_inner(call: Call) {
    if part_of_tfm_digest(read_u64(call.first)) {
        return;
    }
    transform_ends(KPROG_SHASH, KFAM_SHASH, KOP_DIGEST, call, of_shash_desc);
}

/// The task that runs now, and apart from it the softirq that interrupted it.
#[inline(always)]
fn running() -> u64 {
    // SAFETY: helper with no arguments; the address is only a key.
    let task = unsafe { bpf_get_current_task() } as u64;
    task | in_softirq() as u64
}

#[inline(always)]
fn tfm_digest_starts(shash: u64) {
    if KOUTER.insert(running(), shash, 0).is_err() {
        // No free place: this digest can count twice.
        drop_inc(KPROG_TFMDIGEST, KDROPS_CHASE);
    }
}

#[inline(always)]
fn tfm_digest_ends() {
    let _ = KOUTER.remove(running());
}

/// True once for the digest that `crypto_shash_tfm_digest` makes itself.
#[inline(always)]
fn part_of_tfm_digest(shash: u64) -> bool {
    let task = running();
    let Some(outer) = KOUTER.get_ptr(task) else {
        return false;
    };
    // SAFETY: a live element; only this task writes it.
    if unsafe { outer.read() } != shash {
        return false;
    }
    let _ = KOUTER.remove(task);
    true
}

hook!(
    /// `crypto_shash_tfm_digest(tfm, data, len, out)` exit: one digest. Up to
    /// 6.1 it calls `crypto_shash_digest`, and newer kernels have the compiler
    /// put that function into this one. Its start leaves a mark, so that the
    /// inner call does not count as well.
    "crypto_shash_tfm_digest",
    kcrypto_tfmdigest,
    KPROG_TFMDIGEST,
    shape(Some(2), 4),
    |call| transform_ends(KPROG_TFMDIGEST, KFAM_SHASH, KOP_DIGEST, call, of_shash),
    tfm_digest_starts,
    tfm_digest_ends
);

hook!(
    /// `crypto_shash_finup(desc, data, len, out)`
    "crypto_shash_finup",
    kcrypto_finup,
    KPROG_FINUP,
    shape(Some(2), 4),
    |call| transform_ends(KPROG_FINUP, KFAM_SHASH, KOP_FINUP, call, of_shash_desc)
);

hook!(
    /// `crypto_ahash_final(req)`: its data was counted by the updates
    "crypto_ahash_final",
    kcrypto_ahashfinal,
    KPROG_AHASHFINAL,
    first_of(1),
    |call| request_ends(
        KPROG_AHASHFINAL,
        KFAM_AHASH,
        KOP_FINAL,
        call,
        ahash_without_data
    ),
    |req| request_starts(req, ahash_without_data),
    || ()
);

hook!(
    /// `crypto_ahash_finup(req)`
    "crypto_ahash_finup",
    kcrypto_ahashfinup,
    KPROG_AHASHFINUP,
    first_of(1),
    |call| request_ends(KPROG_AHASHFINUP, KFAM_AHASH, KOP_FINUP, call, ahash),
    |req| request_starts(req, ahash),
    || ()
);

hook!(
    /// `crypto_ahash_init(req)`
    "crypto_ahash_init",
    kcrypto_ahashinit,
    KPROG_AHASHINIT,
    first_of(1),
    |call| request_ends(
        KPROG_AHASHINIT,
        KFAM_AHASH,
        KOP_INIT,
        call,
        ahash_without_data
    ),
    |req| request_starts(req, ahash_without_data),
    || ()
);

hook!(
    /// `crypto_shash_update(desc, data, len)`
    "crypto_shash_update",
    kcrypto_shashupdate,
    KPROG_SHASHUPDATE,
    shape(Some(2), 3),
    |call| transform_ends(
        KPROG_SHASHUPDATE,
        KFAM_SHASH,
        KOP_UPDATE,
        call,
        of_shash_desc
    )
);

hook!(
    /// `crypto_shash_final(desc, out)`
    "crypto_shash_final",
    kcrypto_shashfinal,
    KPROG_SHASHFINAL,
    first_of(2),
    |call| transform_ends(KPROG_SHASHFINAL, KFAM_SHASH, KOP_FINAL, call, of_shash_desc)
);

hook!(
    /// `crypto_ahash_update(req)`
    "crypto_ahash_update",
    kcrypto_ahashupdate,
    KPROG_AHASHUPDATE,
    first_of(1),
    |call| request_ends(KPROG_AHASHUPDATE, KFAM_AHASH, KOP_UPDATE, call, ahash),
    |req| request_starts(req, ahash),
    || ()
);

hook!(
    /// `crypto_akcipher_sync_encrypt(tfm, src, slen, dst, dlen)`
    "crypto_akcipher_sync_encrypt",
    kcrypto_akcipherenc,
    KPROG_AKCIPHERENC,
    shape(Some(2), 5),
    |call| transform_ends(KPROG_AKCIPHERENC, KFAM_AKCIPHER, KOP_ENC, call, of_akcipher)
);

hook!(
    /// `crypto_akcipher_sync_decrypt(tfm, src, slen, dst, dlen)`
    "crypto_akcipher_sync_decrypt",
    kcrypto_akcipherdec,
    KPROG_AKCIPHERDEC,
    shape(Some(2), 5),
    |call| transform_ends(KPROG_AKCIPHERDEC, KFAM_AKCIPHER, KOP_DEC, call, of_akcipher)
);

hook!(
    /// `crypto_rng_reset(tfm, seed, slen)`: the seed is never read, only its
    /// length.
    "crypto_rng_reset",
    kcrypto_rngreset,
    KPROG_RNGRESET,
    shape(Some(2), 3),
    |call| transform_ends(KPROG_RNGRESET, KFAM_RNG, KOP_RESET, call, of_rng)
);

/// Shared setkey observation (v0.5.0 P2): chase the frontend to
/// its `crypto_alg` (`frontend + base_off -> tfm -> __crt_alg`),
/// read both names into stack lanes, canonicalize, hash the identity,
/// and record the scalar length + status in `KKEYLEN`. Emits no
/// aggregate row and touches no aggregate lane — `KKEYLEN` (+ the
/// program's drop sites on skip paths) is the only record. The key
/// buffer (setkey arg1) is unreachable here by construction: the legs
/// pass scalars only, never the context.
///
/// `base_off` is the family frontend→base offset (`sk_base_off` /
/// `aead_base_off`, pre-gated on `setkey_ok` by the caller).
#[inline(always)]
fn setkey_observe(
    prog: u32,
    fam: u8,
    frontend: u64,
    keylen: u32,
    ret: i32,
    base_off: u32,
    cfg: &Cfg,
) -> i32 {
    let tfm = frontend.wrapping_add(base_off as u64);
    let alg = chase_tfm(tfm, cfg.tfm_alg);
    if alg == 0 {
        drop_inc(prog, KDROPS_CHASE);
        return 0;
    }
    key_was_set(tfm, alg, keylen, ret);
    let mut lanes = MaybeUninit::<[u64; 32]>::uninit();
    let lane = lanes.as_mut_ptr().cast::<u8>();
    let mut p = lane;
    let mut i = 0u32;
    while i < 256 {
        unsafe {
            p.write_volatile(0);
        }
        p = unsafe { p.add(1) };
        i += 1;
    }
    if !read_name(
        alg.wrapping_add(cfg.alg_name as u64),
        lane,
        cfg.alg_name_len,
    ) {
        drop_inc(prog, KDROPS_NAME);
        return 0;
    }
    if !read_name(
        alg.wrapping_add(cfg.alg_drv as u64),
        unsafe { lane.add(128) },
        cfg.alg_drv_len,
    ) {
        drop_inc(prog, KDROPS_NAME);
        return 0;
    }
    canon_len(lane);
    canon_len(unsafe { lane.add(128) });
    let key = setkey_hash(fam, lane as *const u8, unsafe {
        lane.add(128) as *const u8
    });
    record_keylen(prog, key, keylen, ret);
    0
}

hook!(
    /// `crypto_skcipher_setkey(tfm, key, keylen)` exit: capture ONLY the
    /// scalar length (arg2) + the return status, attributed to the
    /// frontend's algorithm identity. The key buffer (arg1) is never
    /// read, stored, or hashed — the leg references arg0 (identity) and
    /// arg2 (length) only (pinned by the `setkey_legs_*` source test).
    "crypto_skcipher_setkey",
    kcrypto_setkey_sk,
    KPROG_SETKEY_SK,
    shape(Some(2), 3),
    kcrypto_setkey_sk_inner
);

#[inline(always)]
fn kcrypto_setkey_sk_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_SETKEY_SK, KDROPS_CFG);
        return 0;
    };
    let Some((sk_base, _)) = setkey_base_offs() else {
        drop_inc(KPROG_SETKEY_SK, KDROPS_CHASE);
        return 0;
    };
    let frontend: u64 = call.first;
    if frontend == 0 {
        drop_inc(KPROG_SETKEY_SK, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let keylen_arg: u64 = call.second;
    let keylen: u32 = keylen_arg as u32;
    setkey_observe(
        KPROG_SETKEY_SK,
        KFAM_SK,
        frontend,
        keylen,
        ret as i32,
        sk_base,
        &cfg,
    )
}

hook!(
    /// `crypto_aead_setkey(tfm, key, keylen)` exit: same discipline as
    /// the skcipher twin (scalar length + status only, never the key
    /// buffer).
    "crypto_aead_setkey",
    kcrypto_setkey_aead,
    KPROG_SETKEY_AEAD,
    shape(Some(2), 3),
    kcrypto_setkey_aead_inner
);

#[inline(always)]
fn kcrypto_setkey_aead_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_SETKEY_AEAD, KDROPS_CFG);
        return 0;
    };
    let Some((_, aead_base)) = setkey_base_offs() else {
        drop_inc(KPROG_SETKEY_AEAD, KDROPS_CHASE);
        return 0;
    };
    let frontend: u64 = call.first;
    if frontend == 0 {
        drop_inc(KPROG_SETKEY_AEAD, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let keylen_arg: u64 = call.second;
    let keylen: u32 = keylen_arg as u32;
    setkey_observe(
        KPROG_SETKEY_AEAD,
        KFAM_AEAD,
        frontend,
        keylen,
        ret as i32,
        aead_base,
        &cfg,
    )
}

/// Keeps the key length of a keyed hash, for the rows of its calls. It has no
/// entry in `KKEYLEN`: the reports made from that table name ciphers only.
#[inline(always)]
fn hash_key_was_set(prog: u32, call: Call, tfm: impl Fn(&Cfg, u64) -> u64) {
    let Some(cfg) = load_cfg() else {
        drop_inc(prog, KDROPS_CFG);
        return;
    };
    if call.first == 0 {
        drop_inc(prog, KDROPS_ARGNULL);
        return;
    }
    let tfm = tfm(&cfg, call.first);
    let alg = chase_tfm(tfm, cfg.tfm_alg);
    if alg == 0 {
        drop_inc(prog, KDROPS_CHASE);
        return;
    }
    key_was_set(tfm, alg, call.second as u32, call.ret as i32);
}

/// `crypto_ahash` to its `crypto_tfm`, 0 if the distance is not known.
#[inline(always)]
fn of_ahash(_cfg: &Cfg, tfm: u64) -> u64 {
    match KCFG.get(0) {
        Some(row) if row.ahash_base_ok != 0 => tfm.wrapping_add(row.ahash_base_off as u64),
        _ => 0,
    }
}

hook!(
    /// `crypto_shash_setkey(tfm, key, keylen)`: never reads the key, only its
    /// length.
    "crypto_shash_setkey",
    kcrypto_setkey_shash,
    KPROG_SETKEY_SHASH,
    shape(Some(2), 3),
    |call| hash_key_was_set(KPROG_SETKEY_SHASH, call, of_shash)
);

hook!(
    /// `crypto_ahash_setkey(tfm, key, keylen)`: as above.
    "crypto_ahash_setkey",
    kcrypto_setkey_ahash,
    KPROG_SETKEY_AHASH,
    shape(Some(2), 3),
    |call| hash_key_was_set(KPROG_SETKEY_AHASH, call, of_ahash)
);

/// Shared AEAD lengths-twin observation (v0.5.0 P3): recompute
/// the row hash in this frame (the main leg's `kh` cannot cross
/// programs — separate 512B frames), read the lengths, and fold them
/// into the SAME `KCTX` row via the twin insert discipline (update,
/// else insert a ZERO-HEAD row, else silent — the main leg counts
/// every refusal exactly, so a twin insert failure is never a new
/// loss; either attach order is exact, see the program docs).
#[inline(always)]
fn aeadlen_observe(prog: u32, op: u8, call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(prog, KDROPS_CFG);
        return 0;
    };
    // P3 isolation gate (H-fix I-1): gate-off drops BEFORE any
    // chase, hash, read, or KCTX write — mirroring the setkey
    // None-arm discipline (`setkey_base_offs`). The skip rides
    // `KDROPS_CHASE` exactly on this twin's own lane (never silent;
    // the main leg counts nothing for a gated twin, so no
    // double-charge). The resolved path below is unchanged.
    if !aeadlen_gate_ok() {
        drop_inc(prog, KDROPS_CHASE);
        return 0;
    }
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(prog, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Classify FIRST (same tier-2 C5 rule as the main legs): the
    // request lifetime at fexit is unproven on the queued path, so
    // the twin chases and reads nothing there. The main leg records
    // the queued observation (`KQSKIP` + the row's `queued` tally —
    // the host derives queued-partial lengths from it); the twin
    // correctly folds nothing.
    let res = classify_ret(ret as i32);
    if res == KRES_QUEUED {
        return 0;
    }
    let tfm = chase_req_tfm(req, cfg.async_tfm);
    let alg = chase_tfm(tfm, cfg.tfm_alg);
    if alg == 0 {
        drop_inc(prog, KDROPS_CHASE);
        return 0;
    }
    let ctx_class = classify_ctx(cfg.task_flags, cfg.pf_kthread);
    let mut slot = MaybeUninit::<[u64; 33]>::uninit();
    let base = slot.as_mut_ptr().cast::<u8>();
    let Some(_) = fill_row_key(
        prog,
        KFAM_AEAD,
        op,
        res,
        ctx_class,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        base,
    ) else {
        return 0;
    };
    // SAFETY: filled + canonical by `fill_row_key` (the drv lane is
    // live — twins never take the alloc path). The slot is
    // 8-aligned; `KAgg` is packed (align 1), so the cast-up is sound.
    // The borrow dies at `kh_of` (no `KAGG` ops here), freeing the
    // slot for the carve below.
    let agg_ref: &KAgg = unsafe { &*slot.as_ptr().cast::<KAgg>() };
    let kh = kh_of(agg_ref);
    let mut lens = AeadLens {
        cryptlen: 0,
        assoclen: 0,
        authsize: 0,
        valid: 0,
    };
    read_aead_lens(&mut lens, req, tfm, cfg.aead_cryptlen_off);
    // The names are hashed, so their place is free for the key of the caller.
    let key_slot = base.cast::<KCtxKey>();
    build_ctx_key(
        kh,
        ctx_class == KCTX_SOFTIRQ,
        key_length(KFAM_AEAD, tfm, alg, kh),
        kerr_for_res(res, ret as i32),
        call.caller,
        key_slot,
    );
    // SAFETY: fully initialized above. A new row has no calls yet: the main
    // program counts them, whichever of the two comes first. It also counts
    // the drop when the table is full.
    if let Some(row) = ctx_row::<OfApi>(unsafe { &*key_slot }) {
        unsafe { update_aead_tail(row, &lens) };
    }
    0
}

hook!(
    /// `crypto_aead_encrypt(req)` exit, lengths twin (v0.5.0 P3): fold
    /// one observation's AEAD lengths into the row the main leg owns.
    /// Separate program because no 512B frame carries the lengths
    /// through `observe` (LLVM-proven), in its own `_len`-suffixed
    /// section (same-named link sections MERGE — the twin code would
    /// land dead after the main leg's exit and trip the loader's
    /// reachability gate — so the loader matches the twin section to
    /// the main leg's validated entry per-program). EITHER attach order is
    /// exact: both ends use update-or-insert, the twin inserts zero-head
    /// rows (head words stay the main leg's exclusive property — no
    /// order double-counts `calls`), and twin insert refusals stay
    /// silent (the main leg counts every refusal exactly in
    /// `KCTX_DROPS` — the twin counting again would double-charge).
    "crypto_aead_encrypt_len",
    kcrypto_aeadenc_len,
    KPROG_AEADENC_LEN,
    first_of(1),
    |call| aeadlen_observe(KPROG_AEADENC_LEN, KOP_ENC, call)
);

hook!(
    /// `crypto_aead_decrypt(req)` exit, lengths twin (v0.5.0 P3): same
    /// discipline as the encrypt twin.
    "crypto_aead_decrypt_len",
    kcrypto_aeaddec_len,
    KPROG_AEADDEC_LEN,
    first_of(1),
    |call| aeadlen_observe(KPROG_AEADDEC_LEN, KOP_DEC, call)
);

// ---------------------------------------------------------------------------
// The crypto library: functions that kernel code calls without the crypto API.
// One program in two forms for all of them. The loader makes an fexit program
// for each function; the session program has one link for each function.
// ---------------------------------------------------------------------------

/// The number of the function in an fexit program: the loader puts it in. Twin:
/// `kryprobe-privilege/src/bpfloader/kfunc.rs`.
const LIBRARY_FUNCTION_SENTINEL: u64 = 0x5F4B_0006_5F4B_0006;

/// A call of a library function.
struct LibraryCall {
    /// The program's context. Only for the call stack.
    ctx: *mut c_void,
    /// Where the function returns to, or 0.
    caller: u64,
    lengths: LibraryLengths,
    ret: u64,
}

/// What a library function works with, in bytes. 0 is unknown.
#[derive(Clone, Copy)]
struct LibraryLengths {
    data: u32,
    key: u32,
    tag: u8,
}

impl LibraryLengths {
    /// In the 8 bytes that the kernel keeps for a call. A longer key than this
    /// has room for is none that a cipher uses.
    #[inline(always)]
    fn pack(self) -> u64 {
        self.data as u64 | ((self.key & 0xff_ffff) as u64) << 32 | (self.tag as u64) << 56
    }

    #[inline(always)]
    fn unpack(kept: u64) -> Self {
        Self {
            data: kept as u32,
            key: (kept >> 32) as u32 & 0xff_ffff,
            tag: (kept >> 56) as u8,
        }
    }
}

#[inline(always)]
fn library_function(number: u64) -> Option<&'static LibraryFunction> {
    match KLIBFN.get(number as u32) {
        Some(function) if function.known != 0 => Some(function),
        _ => None,
    }
}

/// The lengths of data, key and tag. `argument` reads an argument by its
/// position, which counts from 1. No length needs more than 32 bits, and the
/// upper half of a shorter argument can be anything.
#[inline(always)]
fn library_lengths(function: &LibraryFunction, argument: impl Fn(u8) -> u64) -> LibraryLengths {
    let data = match function.data_len {
        0 => 0,
        position => (argument(position) as u32).wrapping_mul(function.pieces as u32),
    };
    let mut key = function.key_bytes;
    let mut tag = function.tag_bytes as u32;
    if function.key_len != 0 {
        key = argument(function.key_len) as u32;
        if function.tag_len != 0 {
            tag = argument(function.tag_len) as u32;
        }
    } else if function.key_in != 0 {
        let mut structure = argument(function.key_in);
        if function.key_via != 0 {
            structure = read_u64(structure.wrapping_add((function.key_via as u64 - 1) * 8));
        }
        // Only these are lengths of AES keys. Nothing else is kept: the kernel
        // can have changed what is at this place.
        key = match read_u32(structure.wrapping_add(function.key_in_offset as u64)) {
            length @ (16 | 24 | 32) => length.wrapping_mul(function.keys as u32),
            _ => 0,
        };
        if function.tag_in_offset != 0 {
            tag = read_u32(structure.wrapping_add(function.tag_in_offset as u64));
        }
    }
    LibraryLengths {
        data,
        key,
        tag: tag as u8,
    }
}

/// Counts one call that has ended. The row hash is no hash here: it says the
/// function, the result and the context itself.
#[inline(always)]
fn library_call(number: u64, function: &LibraryFunction, call: LibraryCall) {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_LIBRARY, KDROPS_CFG);
        return;
    };
    let ctx_class = classify_ctx(cfg.task_flags, cfg.pf_kthread);
    let status = call.ret as i32;
    let errno = if function.returns == RETURNS_ERROR && status < 0 {
        status
    } else {
        0
    };
    let refused = function.returns == RETURNS_BOOL && call.ret as u8 == 0;
    let (res, errno) = match errno {
        // An accelerator goes on with the work.
        EINPROGRESS => (KRES_QUEUED, 0),
        0 if !refused => (KRES_OK, 0),
        _ => (KRES_ERR, errno),
    };
    let kh = (number & 0xffff) | ((res as u64) << 16) | ((ctx_class as u64) << 24);
    // SAFETY: helper with no pointer arguments.
    let now = unsafe { bpf_ktime_get_ns() };
    let nbytes = call.lengths.data as u64;
    if let Some(total) = KTOT.get_ptr_mut(KPROG_LIBRARY) {
        // SAFETY: a live value of this CPU.
        unsafe { update_slot(total, nbytes, now, res) };
    }
    let mut slot = MaybeUninit::<[u64; (COMM_AT + 16) / 8]>::uninit();
    let scratch = slot.as_mut_ptr().cast::<u8>();
    // SAFETY: inside the slot, and aligned to 8.
    let key_slot = unsafe { scratch.add(KEY_AT) }.cast::<KCtxKey>();
    build_ctx_key(
        kh,
        ctx_class == KCTX_SOFTIRQ || function.known == OF_NOBODY,
        call.lengths.key,
        errno,
        call.caller,
        key_slot,
    );
    // SAFETY: the key is initialized; the row is a live value of this CPU.
    let Some(row) = ctx_row::<OfLibrary>(unsafe { &*key_slot }) else {
        if let Some(dropped) = KCTX_DROPS.get_ptr_mut(KPROG_LIBRARY) {
            unsafe { *dropped = (*dropped).saturating_add(1) };
        }
        return;
    };
    unsafe {
        update_ctx_slot(row, nbytes, now, res);
        // Without this, a function without a tag would have one of 0 bytes.
        if call.lengths.tag != 0 {
            update_tag(row, call.lengths.tag as u32);
        }
    }
    who_record::<OfLibrary>(KPROG_LIBRARY, call.ctx, ctx_class, now, scratch);
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "fexit/library")]
extern "C" fn library_fexit(ctx: *mut c_void) -> i32 {
    let mut number = LIBRARY_FUNCTION_SENTINEL;
    // SAFETY: no instruction, as in `in_softirq`.
    unsafe { core::arch::asm!("/* {0} */", inlateout(reg) number) };
    let Some(function) = library_function(number) else {
        return 0;
    };
    if !fence_admit(KPROG_LIBRARY) {
        return 0;
    }
    // The number of arguments differs, so the helper reads the words.
    let word = |index: u64| read_u64((ctx as u64).wrapping_add(index * 8));
    let result = function.arguments as u64;
    let call = LibraryCall {
        ctx,
        caller: word(result + CALLER_WORDS as u64),
        lengths: library_lengths(function, |position| word(position as u64 - 1)),
        ret: word(result),
    };
    library_call(number, function, call);
    fence_release(KPROG_LIBRARY);
    0
}

/// `struct pt_regs` in words: the stack pointer.
const REG_STACK: usize = 19;
/// Arguments in registers; the others are on the stack.
const REGISTER_ARGUMENTS: u64 = 6;

#[unsafe(no_mangle)]
#[unsafe(link_section = "kprobe.session/library")]
extern "C" fn library_session(ctx: *mut c_void) -> i32 {
    // SAFETY: helper of this program type.
    let number = unsafe { bpf_get_attach_cookie(ctx) };
    let Some(function) = library_function(number) else {
        return 0;
    };
    let kept = session_cookie(ctx);
    if !session_is_return(ctx) {
        // The function has just been called: the top of the stack is where it
        // returns to, and then come the arguments that found no register.
        let stack = context_word(ctx, REG_STACK);
        let argument = |position: u8| {
            let position = position as u64;
            if position > REGISTER_ARGUMENTS {
                return read_u64(stack.wrapping_add((position - REGISTER_ARGUMENTS) * 8));
            }
            // Words 14, 13, 12, 11, 9 and 8.
            let word = 15 - position - u64::from(position > 4);
            read_u64((ctx as u64).wrapping_add(word * 8))
        };
        // SAFETY: the 8 bytes that the kernel keeps for this call.
        unsafe { kept.write(library_lengths(function, argument).pack()) };
        return 0;
    }
    if !fence_admit(KPROG_LIBRARY) {
        return 0;
    }
    let call = LibraryCall {
        ctx,
        caller: context_word(ctx, REG_INSTRUCTION),
        // SAFETY: as above.
        lengths: LibraryLengths::unpack(unsafe { kept.read() }),
        ret: context_word(ctx, REG_RESULT),
    };
    library_call(number, function, call);
    fence_release(KPROG_LIBRARY);
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Dead code: the crate is audited panic-free (no panic!/unwrap/
    // expect, no div/mod, no indexing, every helper inlined). Keep it
    // that way: if a panic path is ever introduced, the
    // `unreachable_unchecked` below is live UB.
    unsafe { core::hint::unreachable_unchecked() }
}

/// Kernel license marker: this object is GPL-2.0-only BPF.
#[unsafe(link_section = "license")]
#[used]
static LICENSE: [u8; 4] = *b"GPL\0";
