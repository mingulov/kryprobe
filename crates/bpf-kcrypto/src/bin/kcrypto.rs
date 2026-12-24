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

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, bpf_get_stackid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_buf, bpf_probe_read_kernel_str_bytes,
    },
    macros::map,
    maps::{Array, HashMap, PerCpuArray, PerCpuHashMap, RingBuf, StackTrace},
};
// Raw `bpf_get_current_comm` (the safe wrapper's `Result<[u8; 16]>`
// copies do not fit the 512B frame; `current_comm` below keeps one
// 16B buffer). Reached via `generated` because the safe wrapper
// shadows the raw name in `helpers`.
use aya_ebpf::helpers::generated::{
    bpf_get_current_comm as bpf_get_current_comm_raw, bpf_this_cpu_ptr,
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
const N_KPROGS: u32 = 23;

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
/// (124B total). Append-only: every earlier offset is unchanged.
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
    /// Reserved, zero.
    pub _pad5: [u8; 2],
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

/// `KWHO` key: row hash + thread-group id (16B).
#[repr(C)]
pub struct KWhoKey {
    pub kh: u64,
    pub tgid: u32,
    pub _pad: u32,
}

/// `KWHO` value: caller identity + call tallies (88B). First-seen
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
}

/// `KPARAMS` value: per-`kh` crypto parameters (16B).
#[repr(C)]
pub struct VParams {
    pub blocksize: u32,
    pub ivsize: u32,
    pub min_keysize: u32,
    pub max_keysize: u32,
}

/// `KCTX` key: accounting identity (32B, `repr(C)`, align 8).
/// Twin: `KCtxKey` in `crates/kryprobe-abi/src/kcrypto_ctx.rs`.
#[repr(C)]
pub struct KCtxKey {
    pub kh: u64,
    pub cgroup: u64,
    pub tgid: u32,
    pub uid: u32,
    pub start_ns: u64,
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
const _: () = assert!(size_of::<KConfig>() == 124);
const _: () = assert!(size_of::<KAgg>() == 260);
const _: () = assert!(size_of::<VAgg>() == 120);
const _: () = assert!(size_of::<KCtl>() == 48);
const _: () = assert!(size_of::<KWhoKey>() == 16);
const _: () = assert!(size_of::<VWho>() == 88);
const _: () = assert!(size_of::<VParams>() == 16);
const _: () = assert!(size_of::<KCtxKey>() == 32);
const _: () = assert!(size_of::<VCtx>() == 112);
const _: () = assert!(size_of::<VKeyLen>() == 32);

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
static KWHO: PerCpuHashMap<KWhoKey, VWho> = PerCpuHashMap::with_max_entries(2048, 0);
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
/// The number of names that could not be allocated and have a row of their own.
#[map]
static KFAILED: Array<u64> = Array::with_max_entries(1, 0);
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
    /// The first argument, a pointer.
    first: u64,
    /// The other argument that this hook needs, or 0.
    second: u64,
    /// The result.
    ret: u64,
}

/// Which arguments a hook needs, by position, and where an fexit program finds
/// the result: after the arguments.
struct Shape {
    second: Option<usize>,
    result: usize,
}

const fn shape(second: Option<usize>, result: usize) -> Shape {
    Shape { second, result }
}

/// Only the request, the descriptor or the transform.
const fn first_of(arguments: usize) -> Shape {
    shape(None, arguments)
}

/// Reads word `index` of the program's context.
#[inline(always)]
fn context_word(ctx: *mut c_void, index: usize) -> u64 {
    // SAFETY: the kernel checks each load at a constant offset. Userspace
    // proves the number and the width of the arguments before it attaches.
    unsafe { ctx.cast::<u64>().add(index).read_volatile() }
}

/// An fexit program: arguments and result are the words of its context.
#[inline(always)]
fn fexit_call(ctx: *mut c_void, shape: &Shape) -> Call {
    Call {
        ctx,
        first: context_word(ctx, 0),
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
/// third argument, and of the result.
const REG_ARGUMENTS: [usize; 3] = [14, 13, 12];
const REG_RESULT: usize = 10;

/// A `kprobe.session` program at the start of a call: the registers change
/// until its end, so it keeps the arguments. One fits into the cookie. Two go
/// into a map, under the address of the cookie, which no other running call
/// has.
#[inline(always)]
fn session_start(ctx: *mut c_void, shape: &Shape) {
    let cookie = session_cookie(ctx);
    let first = context_word(ctx, REG_ARGUMENTS[0]);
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
/// the fexit form it is a program of its own.
macro_rules! hook {
    ($(#[doc = $text:literal])* $symbol:literal, $name:ident, $prog:ident, $shape:expr, $body:expr $(, $start:expr)?) => {
        $(#[doc = $text])*
        #[unsafe(no_mangle)]
        #[unsafe(link_section = concat!("fexit/", $symbol))]
        extern "C" fn $name(ctx: *mut c_void) -> i32 {
            const SHAPE: Shape = $shape;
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
/// This bit of the counter is set while the CPU works on a softirq.
const SOFTIRQ_OFFSET: u32 = 0x100;

/// True while the CPU works on a softirq, such as received packets. The task
/// that seems to run has only been interrupted.
#[inline(always)]
fn in_softirq() -> bool {
    // SAFETY: the loader makes the argument a per-CPU variable of the kernel,
    // or the result 0.
    let variable = unsafe { bpf_this_cpu_ptr(PREEMPT_COUNT_SENTINEL as *const c_void) };
    read_u32((variable as u64).wrapping_add(PREEMPT_COUNT_AT_SENTINEL)) & SOFTIRQ_OFFSET != 0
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

/// Chase `req -> base -> tfm -> __crt_alg` for request-shaped args.
/// `base_off` is `sk_req_base` for skcipher; AEAD/ahash pass literal 0
/// for `base` (first member — host-BTF-verified: `aead_request.base` @ 0
/// and `ahash_request.base` @ 0 on `/sys/kernel/btf/vmlinux`; C3: the
/// loader asserts 0-ness from live BTF at resolve time and the suite
/// re-verifies). Returns 0 when the chain breaks (skip).
#[inline(always)]
fn chase_req(req: u64, base_off: u32, async_tfm: u32, tfm_alg: u32) -> u64 {
    let base = req.wrapping_add(base_off as u64);
    let tfm = read_u64(base.wrapping_add(async_tfm as u64));
    if tfm == 0 {
        return 0;
    }
    read_u64(tfm.wrapping_add(tfm_alg as u64))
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
/// itself — for the base→frontend authsize denormalization — not
/// just the `__crt_alg` [`chase_req`] returns). Same link, same
/// first-member `base` @ 0 contract as [`chase_req`]. 0 = skip.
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

/// Zero a `VAgg` init slot in place (volatile stores: plain zero
/// chains fuse into `memset` calls and break R4). The caller borrows
/// the slot directly (`&*slot.as_ptr()`): no `assume_init` copy, so the
/// miss path holds exactly one 120B value next to the 260B key (the BPF
/// frame is 512B and an `assume_init` copy of either slot overflows it).
#[inline(always)]
fn vagg_zero_slot(slot: *mut VAgg) {
    unsafe {
        core::ptr::addr_of_mut!((*slot).calls).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).bytes).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).ok).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).errors).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).queued).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).first_ns).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).last_ns).write_volatile(0);
        let mut lane = core::ptr::addr_of_mut!((*slot).lat).cast::<u64>();
        let mut b = 0u32;
        while b < 8 {
            lane.write_volatile(0);
            lane = lane.add(1);
            b += 1;
        }
    }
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

/// Zero a `VCtx` init slot in place (volatile stores: R4, no memset).
#[inline(always)]
fn vctx_zero_slot(slot: *mut VCtx) {
    unsafe {
        core::ptr::addr_of_mut!((*slot).calls).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).bytes).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).ok).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).errors).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).queued).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).first_ns).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).last_ns).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).assoclen_bytes).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).assoclen_unknown).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).cryptlen_bytes).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).cryptlen_unknown).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).authsize_value).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).authsize_mixed).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).authsize_known).write_volatile(0);
        core::ptr::addr_of_mut!((*slot).authsize_unknown).write_volatile(0);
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

/// Build the 32B `KCtxKey` for row hash `kh` (event-time cgroup,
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
/// `key_slot` must span 32 exclusive, 8-aligned stack bytes.
#[inline(always)]
fn build_ctx_key(kh: u64, ctx_class: u8, key_slot: *mut KCtxKey) {
    if ctx_class == KCTX_SOFTIRQ {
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

/// Record one context-qualified observation (row hash `kh`,
/// precomputed): build the 32B `KCtxKey` and update-or-insert `KCTX`
/// with the KAGG insert-zero/`BPF_NOEXIST` discipline. Runs after
/// the `KAGG` update (never disturbs `KTOT`/`KAGG`); refusal counts
/// `KCTX_DROPS` only.
///
/// The key AND the `VCtx` zero both carve from the caller scratch
/// (`VCtx` @ 0..112, `KCtxKey` @ 112..144): disjoint regions, both
/// 8-aligned. The caller passes its dead 260B key slot (the `KAGG`
/// key bytes are dead once the aggregate update lands — reusing the
/// slot keeps the 112B value frame-neutral instead of growing the
/// 120B init scratch past the 512B frame).
///
/// # Safety
///
/// `scratch` must span at least 144 exclusive, 8-aligned stack bytes
/// with no live borrow anywhere inside (the caller proves deadness:
/// `observe` passes a fresh `slot.as_mut_ptr()`, which cannot
/// compile while its `key_ref` borrow lives).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn ctx_record(
    prog: u32,
    kh: u64,
    ctx_class: u8,
    now: u64,
    nbytes: u64,
    res: u8,
    head: u64,
    lens: u64,
    scratch: *mut u8,
) {
    // SAFETY: `scratch` spans 144+ bytes; the carves below (0..112,
    // 112..144) are inside it, disjoint, and 8-aligned.
    let key_slot = unsafe { scratch.add(112) } as *mut KCtxKey;
    build_ctx_key(kh, ctx_class, key_slot);
    // SAFETY: fully initialized above.
    let key_ref: &KCtxKey = unsafe { &*key_slot };
    if let Some(found) = KCTX.get_ptr_mut(key_ref) {
        unsafe {
            update_ctx_slot(found, nbytes, now, res);
        }
    } else {
        // SAFETY: `scratch` @ 0..112 is the `VCtx` carve (disjoint
        // from the key carve @ 112..144 above).
        vctx_zero_slot(scratch as *mut VCtx);
        // SAFETY: fully zeroed above.
        let zero_ref: &VCtx = unsafe { &*(scratch as *const VCtx) };
        let _ = KCTX.insert(key_ref, zero_ref, BPF_NOEXIST);
        match KCTX.get_ptr_mut(key_ref) {
            Some(filled) => unsafe {
                update_ctx_slot(filled, nbytes, now, res);
            },
            None => {
                ctx_overflow_path(prog, kh, head, lens, now);
            }
        }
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
            let known = core::ptr::addr_of_mut!((*slot).authsize_known);
            if *known == 0 {
                core::ptr::addr_of_mut!((*slot).authsize_value).write(lens.authsize);
            } else if *core::ptr::addr_of_mut!((*slot).authsize_value) != lens.authsize {
                core::ptr::addr_of_mut!((*slot).authsize_mixed).write(1);
            }
            *known = (*known).saturating_add(1);
        } else {
            let unk = core::ptr::addr_of_mut!((*slot).authsize_unknown);
            *unk = (*unk).saturating_add(1);
        }
    }
}

/// In-place per-CPU who-lane update (current CPU's copy, exclusive):
/// first-touch stamps `first_ns` when the lane was fresh (`calls == 0`
/// — the insert value carries `calls == 0`, and the kernel zeroes
/// non-inserting lanes); `tid`/`comm` refresh last-writer; identity
/// fields are insert-frozen. MUST NOT touch `identity_present` (or
/// any identity field): a secondary lane — including a losing
/// `BPF_NOEXIST` racer's lane — stays unmarked even after count
/// updates, so the fold keeps sourcing identity from the unique
/// inserting lane.
///
/// # Safety
///
/// `slot` must be a live per-CPU map value pointer for this CPU.
#[inline(always)]
unsafe fn update_who_slot(slot: *mut VWho, tid: u32, comm: &[u8; 16], now: u64) {
    unsafe {
        let calls = core::ptr::addr_of_mut!((*slot).calls);
        let was = *calls;
        *calls = was.saturating_add(1);
        if was == 0 {
            core::ptr::addr_of_mut!((*slot).first_ns).write(now);
        }
        core::ptr::addr_of_mut!((*slot).last_ns).write(now);
        core::ptr::addr_of_mut!((*slot).tid).write(tid);
        let mut dst = core::ptr::addr_of_mut!((*slot).comm).cast::<u8>();
        let mut src = comm as *const [u8; 16] as *const u8;
        let mut i = 0u32;
        while i < 16 {
            dst.write(*src);
            dst = dst.add(1);
            src = src.add(1);
            i += 1;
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
/// `base` must span a writable `VWho` (the scratch head); `wkey` and
/// `comm` must be live across the call.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn who_upsert(
    prog: u32,
    base: *mut VWho,
    ctx: *mut c_void,
    wkey: &KWhoKey,
    named: bool,
    tid: u32,
    comm: &[u8; 16],
    now: u64,
) {
    // SAFETY: every field written below before any read/insert
    // (`scratch` contract: `VWho` @ 0 spans 88 bytes).
    unsafe {
        let mut dst = core::ptr::addr_of_mut!((*base).comm).cast::<u8>();
        let mut src = comm as *const [u8; 16] as *const u8;
        let mut i = 0u32;
        while i < 16 {
            dst.write(*src);
            dst = dst.add(1);
            src = src.add(1);
            i += 1;
        }
        core::ptr::addr_of_mut!((*base).tid).write(tid);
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
        // Zero tallies + stamps: the percpu insert lands this
        // value on the inserting lane only (the kernel zeroes the
        // rest), so idle lanes hold calls == 0 with zero stamps
        // (the KAGG `vagg_zero_slot` precedent); the re-lookup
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
    let _ = KWHO.insert(wkey, who_ref, BPF_NOEXIST);
    match KWHO.get_ptr_mut(wkey) {
        Some(filled) => unsafe {
            update_who_slot(filled, tid, comm, now);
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
/// `scratch` @ 0 must span 88 writable bytes; the who init value
/// there must be dead (copied into the map by the insert).
#[inline(always)]
unsafe fn record_params(prog: u32, scratch: *mut u8, kh: u64, alg: u64) {
    if alg != 0
        && let Some(row) = KCFG.get(0)
        && row.params_ok != 0
        && KPARAMS.get_ptr(kh).is_none()
    {
        // SAFETY: `scratch` @ 0 spans 88 bytes; the who init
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

/// Record one caller-attribution observation (row hash `kh`,
/// precomputed): per-(`kh`, `tgid`) first-seen identity insert or hit
/// update, plus the per-`kh` first-errno (`KERR`) + crypto-params
/// (`KPARAMS`) rows.
///
/// Runs AFTER the agg update + first-seen gate: a who-path failure
/// (map-full insert loss) counts `who_drops` and returns, never
/// disturbing the already-recorded aggregate observation. Identity
/// chases (parent, stack, params) run on miss only, never per event.
///
/// `scratch` is the caller's 120B init scratch (the shared `aux`
/// slot in `observe()`), carved as `VWho` @ 0 (88B miss init, then
/// `VParams` @ 0 — disjoint: the who insert copies the value into the
/// map first), `KWhoKey` @ 88, `comm` @ 104 (120B used exactly). No
/// separate allocas: the 512B frame fits no more slots (every
/// `let`-bound pointer/temporary below is one the backend keeps —
/// bind nothing cheaply recomputed).
///
/// # Safety
///
/// `scratch` must span 120 exclusive stack bytes, 8-aligned.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn who_record(
    prog: u32,
    ctx: *mut c_void,
    kh: u64,
    ctx_class: u8,
    now: u64,
    alg: u64,
    kerr: i32,
    scratch: *mut u8,
) {
    let named = ctx_class != KCTX_SOFTIRQ;
    // SAFETY: helper with no pointer arguments.
    let pid_tgid = if named { bpf_get_current_pid_tgid() } else { 0 };
    let tgid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    // SAFETY: `scratch` spans 120 bytes; the key/comm carves below are
    // inside it (88..120), disjoint from the `VWho` head.
    let wkey_ptr = unsafe { scratch.add(88) } as *mut KWhoKey;
    unsafe {
        core::ptr::addr_of_mut!((*wkey_ptr).kh).write(kh);
        core::ptr::addr_of_mut!((*wkey_ptr).tgid).write(tgid);
        core::ptr::addr_of_mut!((*wkey_ptr)._pad).write_volatile(0);
    }
    // SAFETY: fully initialized above.
    let wkey: &KWhoKey = unsafe { &*wkey_ptr };
    if named {
        current_comm(unsafe { scratch.add(104) });
    } else {
        // SAFETY: the comm carve, 16 bytes, 8-aligned.
        unsafe {
            scratch.add(104).cast::<u64>().write_volatile(0);
            scratch.add(112).cast::<u64>().write_volatile(0);
        }
    }
    // SAFETY: `current_comm` writes all 16 bytes.
    let comm: &[u8; 16] = unsafe { &*(scratch.add(104) as *const [u8; 16]) };
    if let Some(found) = KWHO.get_ptr_mut(wkey) {
        unsafe {
            update_who_slot(found, tid, comm, now);
        }
    } else {
        // Miss: populate the identity + insert (`who_upsert`), then
        // the per-alg params row; the who value is already copied
        // into the map when the scratch head is reused.
        let base = scratch as *mut VWho;
        // SAFETY: `base` is the scratch head (a writable `VWho`);
        // `wkey`/`comm` carves are live across the call.
        unsafe {
            who_upsert(prog, base, ctx, wkey, named, tid, comm, now);
        }
        // SAFETY: scratch @ 0 spans 88 bytes; the who init value is
        // dead (copied into the map by the insert above).
        unsafe {
            record_params(prog, scratch, kh, alg);
        }
    }
    record_kerr(prog, kh, kerr);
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
/// `base` must span 260 exclusive stack bytes.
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
    let mut p = base;
    let mut i = 0u32;
    while i < 260 {
        unsafe {
            p.write_volatile(0);
        }
        p = unsafe { p.add(1) };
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
    alg: u64,
    kerr: i32,
    ctx: *mut c_void,
) -> i32 {
    // 264B 8-aligned key slot (the 260B `KAgg` bytes + 4 slack):
    // every access below goes through byte pointers (as before),
    // and the 8-alignment lets `ctx_record` carve its `VCtx` zero +
    // `KCtxKey` from the dead slot (frame-neutral — no new stack).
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
    // Shared 120B init scratch (the 512B frame fits no second large
    // slot): the `VAgg` insert-zero below, then the `VWho` (88B) and
    // `VParams` (16B) init values in `who_record` — disjoint lifetimes,
    // raw-pointer-typed at each use (LLVM stack coloring is not
    // trusted to merge separate slots on this backend).
    let mut aux = MaybeUninit::<[u64; 15]>::uninit();
    // Totals FIRST: always updated, even on attribution overflow.
    if let Some(tot) = KTOT.get_ptr_mut(prog) {
        unsafe {
            update_slot(tot, nbytes, now, res);
        }
    }
    if let Some(found) = KAGG.get_ptr_mut(key_ref) {
        unsafe {
            update_slot(found, nbytes, now, res);
        }
    } else {
        // Insert-zero + in-place fill: correct under every percpu
        // broadcast semantic (a fresh key has no events on any CPU yet)
        // and race-safe via `BPF_NOEXIST` (a concurrent winner's row is
        // found by the re-lookup below and updated normally). The zero
        // value lives in the shared init slot (borrowed, never copied).
        // SAFETY: `aux` spans 120 exclusive stack bytes, 8-aligned.
        vagg_zero_slot(aux.as_mut_ptr() as *mut VAgg);
        // SAFETY: fully zeroed by `vagg_zero_slot` above.
        let zero_ref: &VAgg = unsafe { &*(aux.as_ptr() as *const VAgg) };
        let _ = KAGG.insert(key_ref, zero_ref, BPF_NOEXIST);
        match KAGG.get_ptr_mut(key_ref) {
            Some(filled) => unsafe {
                update_slot(filled, nbytes, now, res);
            },
            None => {
                overflow_path(hash, head, lens, now);
                return 0;
            }
        }
    }
    // ctx-v1 context accounting: after the `KAGG` update (never
    // disturbs `KTOT`/`KAGG` — a ctx-path refusal counts `KCTX_DROPS`
    // only and the observation still lands in the aggregates). The
    // scratch is the dead 260B key slot (the `KAGG` update above is
    // `key_ref`'s last use — the fresh `slot.as_mut_ptr()` cannot
    // compile while that borrow lives, so deadness is borrowcked,
    // not merely commented).
    ctx_record(
        prog,
        kh,
        ctx_class,
        now,
        nbytes,
        res,
        head,
        lens,
        slot.as_mut_ptr().cast::<u8>(),
    );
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
    // KERR holds first ERRORS only (tier-2 MAJOR#4 — the shared
    // `kerr_for_res`: only ERR returns reach `record_kerr`, on
    // every leg).
    let kerr = kerr_for_res(res, kerr);
    // SAFETY: `aux` spans 120 exclusive stack bytes, 8-aligned; the
    // `VAgg` zero above is dead (copied into the map by the insert, or
    // never built on the hit path).
    who_record(
        prog,
        ctx,
        kh,
        ctx_class,
        now,
        alg,
        kerr,
        aux.as_mut_ptr() as *mut u8,
    );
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
// Programs (23 fexit points: 9 core + 12 route + 2 aeadlen twins;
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
    let alg = if res == KRES_ERR || !params_ok {
        0
    } else {
        let frontend: u64 = call.second;
        // Checked read (tier-2 C2 BLOCKER): a faulted `tfmsize`
        // read skips enrichment (`alg` 0 — `record_params` needs a
        // nonzero alg) instead of degrading to a `ret + 0` chase —
        // 0 is a valid chase base only when actually read.
        match try_read_u32(frontend.wrapping_add(cfg.type_tfmsize_off as u64)) {
            Some(t) => chase_tfm(ret.wrapping_add(t as u64), cfg.tfm_alg),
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
        alg,
        kerr,
        call.ctx,
    )
}

hook!(
    /// `crypto_destroy_tfm(mem, tfm)` exit cannot establish a live transform.
    /// A final release already freed it; even a successful probe read could
    /// return recycled storage. Zeroing before free does not preserve zeroes
    /// after free (6.12 reproduced a nonzero chase followed by a name fault).
    /// Retain the attached boundary and its explicit skip count, without
    /// reading either argument or target memory. C1 remains fexit-only; C7
    /// supplies no destroy identity or return-value observation.
    "crypto_destroy_tfm",
    kcrypto_destroy,
    KPROG_DESTROY,
    first_of(0),
    kcrypto_destroy_inner
);

#[inline(always)]
fn kcrypto_destroy_inner(_call: Call) -> i32 {
    if load_cfg().is_none() {
        drop_inc(KPROG_DESTROY, KDROPS_CFG);
        return 0;
    }
    // Separately keyed expected exclusion, not a measured operation loss.
    drop_inc(KPROG_DESTROY, KDROPS_DESTROY);
    0
}

hook!(
    /// `crypto_skcipher_encrypt(req)` exit: `cryptlen` @ 0 bytes (first member
    /// — host-BTF-verified: `skcipher_request.cryptlen` @ 0 on
    /// `/sys/kernel/btf/vmlinux`; C3: the loader asserts 0-ness from live BTF
    /// at resolve time and the suite re-verifies).
    "crypto_skcipher_encrypt",
    kcrypto_skenc,
    KPROG_SKENC,
    first_of(1),
    kcrypto_skenc_inner
);

#[inline(always)]
fn kcrypto_skenc_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_SKENC, KDROPS_CFG);
        return 0;
    };
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(KPROG_SKENC, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Classify FIRST (tier-2 C5 MAJOR): these are raw APIs
    // returning the provider status directly (`crypto/skcipher.c`,
    // 7.4 tree) — on QUEUED the request lifetime at fexit is
    // unproven (completion can even free the request storage),
    // so BOTH the length read and the chase are gated behind
    // the shared lazy pins and the queued observation counts
    // unattributed with zero bytes.
    let res = classify_ret(ret as i32);
    let nbytes = nbytes_for_res(res, || read_u32(req) as u64);
    let alg = chase_for_res(res, || {
        chase_req(req, cfg.sk_req_base, cfg.async_tfm, cfg.tfm_alg)
    });
    if alg == 0 {
        if res == KRES_QUEUED {
            return observe_queued_unattributed(KPROG_SKENC, nbytes);
        }
        drop_inc(KPROG_SKENC, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_SKENC,
        KFAM_SK,
        KOP_ENC,
        res,
        nbytes,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_skcipher_decrypt(req)` exit: `cryptlen` @ 0 bytes (first member).
    "crypto_skcipher_decrypt",
    kcrypto_skdec,
    KPROG_SKDEC,
    first_of(1),
    kcrypto_skdec_inner
);

#[inline(always)]
fn kcrypto_skdec_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_SKDEC, KDROPS_CFG);
        return 0;
    };
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(KPROG_SKDEC, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Classify FIRST (tier-2 C5 MAJOR — same raw-API
    // argument as the encrypt leg): length and chase both run
    // only off-QUEUED via the shared lazy pins.
    let res = classify_ret(ret as i32);
    let nbytes = nbytes_for_res(res, || read_u32(req) as u64);
    let alg = chase_for_res(res, || {
        chase_req(req, cfg.sk_req_base, cfg.async_tfm, cfg.tfm_alg)
    });
    if alg == 0 {
        if res == KRES_QUEUED {
            return observe_queued_unattributed(KPROG_SKDEC, nbytes);
        }
        drop_inc(KPROG_SKDEC, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_SKDEC,
        KFAM_SK,
        KOP_DEC,
        res,
        nbytes,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_aead_encrypt(req)` exit: `base` @ 0 (first member); bytes from
    /// the KCFG `aead_cryptlen_off` (C2 — all families fill bytes).
    "crypto_aead_encrypt",
    kcrypto_aeadenc,
    KPROG_AEADENC,
    first_of(1),
    kcrypto_aeadenc_inner
);

#[inline(always)]
fn kcrypto_aeadenc_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_AEADENC, KDROPS_CFG);
        return 0;
    };
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(KPROG_AEADENC, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Classify FIRST (tier-2 C5 MAJOR): raw API returning
    // the provider status directly (`crypto/aead.c`, 7.4 tree)
    // — an AEAD completion can free the allocation containing
    // the request, so length and chase both run only
    // off-QUEUED via the shared lazy pins.
    let res = classify_ret(ret as i32);
    let nbytes = nbytes_for_res(res, || {
        read_u32(req.wrapping_add(cfg.aead_cryptlen_off as u64)) as u64
    });
    let alg = chase_for_res(res, || chase_req(req, 0, cfg.async_tfm, cfg.tfm_alg));
    if alg == 0 {
        if res == KRES_QUEUED {
            return observe_queued_unattributed(KPROG_AEADENC, nbytes);
        }
        drop_inc(KPROG_AEADENC, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_AEADENC,
        KFAM_AEAD,
        KOP_ENC,
        res,
        nbytes,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_aead_decrypt(req)` exit: `base` @ 0 (first member); bytes from
    /// the KCFG `aead_cryptlen_off` (C2).
    "crypto_aead_decrypt",
    kcrypto_aeaddec,
    KPROG_AEADDEC,
    first_of(1),
    kcrypto_aeaddec_inner
);

#[inline(always)]
fn kcrypto_aeaddec_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_AEADDEC, KDROPS_CFG);
        return 0;
    };
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(KPROG_AEADDEC, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Classify FIRST (tier-2 C5 MAJOR — same raw-API
    // argument as the encrypt leg): length and chase both run
    // only off-QUEUED via the shared lazy pins.
    let res = classify_ret(ret as i32);
    let nbytes = nbytes_for_res(res, || {
        read_u32(req.wrapping_add(cfg.aead_cryptlen_off as u64)) as u64
    });
    let alg = chase_for_res(res, || chase_req(req, 0, cfg.async_tfm, cfg.tfm_alg));
    if alg == 0 {
        if res == KRES_QUEUED {
            return observe_queued_unattributed(KPROG_AEADDEC, nbytes);
        }
        drop_inc(KPROG_AEADDEC, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_AEADDEC,
        KFAM_AEAD,
        KOP_DEC,
        res,
        nbytes,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_ahash_digest(req)` exit: `base` @ 0 (first member); bytes from
    /// the KCFG `ahash_nbytes_off` (C2).
    "crypto_ahash_digest",
    kcrypto_ahash,
    KPROG_AHASH,
    first_of(1),
    kcrypto_ahash_inner
);

#[inline(always)]
fn kcrypto_ahash_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_AHASH, KDROPS_CFG);
        return 0;
    };
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(KPROG_AHASH, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let res = classify_ret(ret as i32);
    // Queued length is unavailable (tier-2 C5 MAJOR): a digest
    // completion can free the request storage, and a probe read
    // can succeed on reused storage and charge an unrelated
    // value — so the length runs through the shared lazy
    // `nbytes_for_res` like update/finup (QUEUED charges 0
    // without reading). (The wrapper never adjusts `nbytes`,
    // but that only matters when the storage is the request's.)
    let nbytes = nbytes_for_res(res, || {
        read_u32(req.wrapping_add(cfg.ahash_nbytes_off as u64)) as u64
    });
    // Queued identity is unavailable (tier-2 C4 MAJOR): the
    // shared `chase_for_res` pin skips the chase on QUEUED.
    let alg = chase_for_res(res, || chase_req(req, 0, cfg.async_tfm, cfg.tfm_alg));
    if alg == 0 {
        if res == KRES_QUEUED {
            return observe_queued_unattributed(KPROG_AHASH, nbytes);
        }
        drop_inc(KPROG_AHASH, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_AHASH,
        KFAM_AHASH,
        KOP_DIGEST,
        res,
        nbytes,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_shash_digest(desc, data, len, out)` exit: `tfm` @ 0 in the desc
    /// (first member — C3); the `crypto_shash`→`crypto_tfm` step adds the
    /// KCFG `shash_base` (loader-resolved: @0 on 7.0, @8 on 6.12);
    /// `len` = `arg2`.
    "crypto_shash_digest",
    kcrypto_shash,
    KPROG_SHASH,
    shape(Some(2), 4),
    kcrypto_shash_inner
);

#[inline(always)]
fn kcrypto_shash_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_SHASH, KDROPS_CFG);
        return 0;
    };
    let desc: u64 = call.first;
    if desc == 0 {
        drop_inc(KPROG_SHASH, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Low 32 bits are the `unsigned int` len whatever the caller
    // extension did (R2-M2: the full 64-bit slot would let upper
    // register bits pollute byte totals).
    let len: u64 = call.second & 0xffff_ffff;
    let shash = read_u64(desc);
    if shash == 0 {
        drop_inc(KPROG_SHASH, KDROPS_CHASE);
        return 0;
    }
    if part_of_tfm_digest(shash) {
        return 0;
    }
    let alg = chase_tfm(shash.wrapping_add(cfg.shash_base as u64), cfg.tfm_alg);
    if alg == 0 {
        drop_inc(KPROG_SHASH, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_SHASH,
        KFAM_SHASH,
        KOP_DIGEST,
        classify_sync_ret(ret as i32),
        len,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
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
    // Without a free place this digest can count twice.
    let _ = KOUTER.insert(running(), shash, 0);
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
    kcrypto_tfmdigest_inner,
    tfm_digest_starts
);

#[inline(always)]
fn kcrypto_tfmdigest_inner(call: Call) -> i32 {
    let _ = KOUTER.remove(running());
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_TFMDIGEST, KDROPS_CFG);
        return 0;
    };
    let shash: u64 = call.first;
    if shash == 0 {
        drop_inc(KPROG_TFMDIGEST, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let len: u64 = call.second & 0xffff_ffff;
    let alg = chase_tfm(shash.wrapping_add(cfg.shash_base as u64), cfg.tfm_alg);
    if alg == 0 {
        drop_inc(KPROG_TFMDIGEST, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_TFMDIGEST,
        KFAM_SHASH,
        KOP_DIGEST,
        classify_sync_ret(ret as i32),
        len,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_shash_finup(desc, data, len, out)` exit: same chase as digest.
    "crypto_shash_finup",
    kcrypto_finup,
    KPROG_FINUP,
    shape(Some(2), 4),
    kcrypto_finup_inner
);

#[inline(always)]
fn kcrypto_finup_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_FINUP, KDROPS_CFG);
        return 0;
    };
    let desc: u64 = call.first;
    if desc == 0 {
        drop_inc(KPROG_FINUP, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Low 32 bits are the `unsigned int` len (R2-M2 — see above).
    let len: u64 = call.second & 0xffff_ffff;
    let shash = read_u64(desc);
    if shash == 0 {
        drop_inc(KPROG_FINUP, KDROPS_CHASE);
        return 0;
    }
    let alg = chase_tfm(shash.wrapping_add(cfg.shash_base as u64), cfg.tfm_alg);
    if alg == 0 {
        drop_inc(KPROG_FINUP, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_FINUP,
        KFAM_SHASH,
        KOP_FINUP,
        classify_sync_ret(ret as i32),
        len,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_ahash_final(req)` exit: same chase as digest, but zero
    /// bytes — finalization consumes prior state and ignores
    /// `req->nbytes` (whatever it retains belongs to the last update,
    /// whose leg carries the bytes; charging it here would double-count
    /// once the update hook lands).
    "crypto_ahash_final",
    kcrypto_ahashfinal,
    KPROG_AHASHFINAL,
    first_of(1),
    kcrypto_ahashfinal_inner
);

#[inline(always)]
fn kcrypto_ahashfinal_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_AHASHFINAL, KDROPS_CFG);
        return 0;
    };
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(KPROG_AHASHFINAL, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let res = classify_ret(ret as i32);
    // Queued identity is unavailable (tier-2 C4 MAJOR — the
    // shared `chase_for_res` pin; final is a finup passthrough
    // with documented queued returns).
    let alg = chase_for_res(res, || chase_req(req, 0, cfg.async_tfm, cfg.tfm_alg));
    if alg == 0 {
        if res == KRES_QUEUED {
            return observe_queued_unattributed(KPROG_AHASHFINAL, 0);
        }
        drop_inc(KPROG_AHASHFINAL, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_AHASHFINAL,
        KFAM_AHASH,
        KOP_FINAL,
        res,
        0,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_ahash_finup(req)` exit: same chase as digest.
    "crypto_ahash_finup",
    kcrypto_ahashfinup,
    KPROG_AHASHFINUP,
    first_of(1),
    kcrypto_ahashfinup_inner
);

#[inline(always)]
fn kcrypto_ahashfinup_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_AHASHFINUP, KDROPS_CFG);
        return 0;
    };
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(KPROG_AHASHFINUP, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let res = classify_ret(ret as i32);
    // Queued input length is unavailable (tier-2 MAJOR#3 — same
    // shared `nbytes_for_res` as the update leg):
    // `crypto_ahash_finup` returns WITHOUT the `ahash_finup_finish`
    // restore (`-= blen`) on the queued path
    // (`crypto/ahash.c`, 7.4 tree). The length reader is lazy
    // (tier-2 C3 — see the update leg): no probe read runs on
    // the queued path.
    let nbytes = nbytes_for_res(res, || {
        read_u32(req.wrapping_add(cfg.ahash_nbytes_off as u64)) as u64
    });
    // Queued identity is unavailable (tier-2 C4 MAJOR): the
    // shared `chase_for_res` pin skips the chase on QUEUED, the
    // same unproven-lifetime argument as the lazy length above.
    let alg = chase_for_res(res, || chase_req(req, 0, cfg.async_tfm, cfg.tfm_alg));
    if alg == 0 {
        if res == KRES_QUEUED {
            return observe_queued_unattributed(KPROG_AHASHFINUP, nbytes);
        }
        drop_inc(KPROG_AHASHFINUP, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_AHASHFINUP,
        KFAM_AHASH,
        KOP_FINUP,
        res,
        nbytes,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_ahash_init(req)` exit: per-request setup; no byte count
    /// exists at init, so `nbytes` is 0 (never guessed).
    "crypto_ahash_init",
    kcrypto_ahashinit,
    KPROG_AHASHINIT,
    first_of(1),
    kcrypto_ahashinit_inner
);

#[inline(always)]
fn kcrypto_ahashinit_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_AHASHINIT, KDROPS_CFG);
        return 0;
    };
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(KPROG_AHASHINIT, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let res = classify_ret(ret as i32);
    // Queued identity is unavailable (tier-2 C4 MAJOR — the
    // shared `chase_for_res` pin; init returns the alg verdict
    // directly like the other raw ahash legs).
    let alg = chase_for_res(res, || chase_req(req, 0, cfg.async_tfm, cfg.tfm_alg));
    if alg == 0 {
        if res == KRES_QUEUED {
            return observe_queued_unattributed(KPROG_AHASHINIT, 0);
        }
        drop_inc(KPROG_AHASHINIT, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_AHASHINIT,
        KFAM_AHASH,
        KOP_INIT,
        res,
        0,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_shash_update(desc, data, len)` exit: same chase as digest;
    /// `len` = `arg2`.
    "crypto_shash_update",
    kcrypto_shashupdate,
    KPROG_SHASHUPDATE,
    shape(Some(2), 3),
    kcrypto_shashupdate_inner
);

#[inline(always)]
fn kcrypto_shashupdate_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_SHASHUPDATE, KDROPS_CFG);
        return 0;
    };
    let desc: u64 = call.first;
    if desc == 0 {
        drop_inc(KPROG_SHASHUPDATE, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Low 32 bits are the `unsigned int` len (R2-M2 — see above).
    let len: u64 = call.second & 0xffff_ffff;
    let shash = read_u64(desc);
    if shash == 0 {
        drop_inc(KPROG_SHASHUPDATE, KDROPS_CHASE);
        return 0;
    }
    let alg = chase_tfm(shash.wrapping_add(cfg.shash_base as u64), cfg.tfm_alg);
    if alg == 0 {
        drop_inc(KPROG_SHASHUPDATE, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_SHASHUPDATE,
        KFAM_SHASH,
        KOP_UPDATE,
        classify_sync_ret(ret as i32),
        len,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_shash_final(desc, out)` exit: same chase as digest; no
    /// length argument exists, so `nbytes` is 0 (never guessed).
    "crypto_shash_final",
    kcrypto_shashfinal,
    KPROG_SHASHFINAL,
    first_of(2),
    kcrypto_shashfinal_inner
);

#[inline(always)]
fn kcrypto_shashfinal_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_SHASHFINAL, KDROPS_CFG);
        return 0;
    };
    let desc: u64 = call.first;
    if desc == 0 {
        drop_inc(KPROG_SHASHFINAL, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let shash = read_u64(desc);
    if shash == 0 {
        drop_inc(KPROG_SHASHFINAL, KDROPS_CHASE);
        return 0;
    }
    let alg = chase_tfm(shash.wrapping_add(cfg.shash_base as u64), cfg.tfm_alg);
    if alg == 0 {
        drop_inc(KPROG_SHASHFINAL, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_SHASHFINAL,
        KFAM_SHASH,
        KOP_FINAL,
        classify_sync_ret(ret as i32),
        0,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_ahash_update(req)` exit: same chase as finup; `nbytes`
    /// from the request (the update length lives in `req->nbytes`).
    "crypto_ahash_update",
    kcrypto_ahashupdate,
    KPROG_AHASHUPDATE,
    first_of(1),
    kcrypto_ahashupdate_inner
);

#[inline(always)]
fn kcrypto_ahashupdate_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_AHASHUPDATE, KDROPS_CFG);
        return 0;
    };
    let req: u64 = call.first;
    if req == 0 {
        drop_inc(KPROG_AHASHUPDATE, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    let res = classify_ret(ret as i32);
    // Queued input length is unavailable (tier-2 MAJOR#3): on the
    // `-EINPROGRESS`/`-EBUSY` path `crypto_ahash_update` returns
    // WITHOUT the `ahash_update_finish` restore, so `req->nbytes`
    // holds the buffered-adjusted value (`+= blen`, `-= nonzero`
    // pre-dispatch), not the caller's input length
    // (`crypto/ahash.c`, 7.4 tree). The shared `nbytes_for_res`
    // charges 0 on QUEUED WITHOUT running the probe read (lazy
    // reader — tier-2 C3: the request lifetime at fexit is
    // unproven on the queued path, so the read must not run
    // there at all, however probe-safe it looks). (The digest
    // leg runs the same lazy pin — tier-2 C5: reused storage
    // can charge an unrelated value; final/init charge 0
    // unconditionally.)
    let nbytes = nbytes_for_res(res, || {
        read_u32(req.wrapping_add(cfg.ahash_nbytes_off as u64)) as u64
    });
    // Queued identity is unavailable (tier-2 C4 MAJOR): the
    // shared `chase_for_res` pin skips the chase on QUEUED, the
    // same unproven-lifetime argument as the lazy length above.
    let alg = chase_for_res(res, || chase_req(req, 0, cfg.async_tfm, cfg.tfm_alg));
    if alg == 0 {
        if res == KRES_QUEUED {
            return observe_queued_unattributed(KPROG_AHASHUPDATE, nbytes);
        }
        drop_inc(KPROG_AHASHUPDATE, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_AHASHUPDATE,
        KFAM_AHASH,
        KOP_UPDATE,
        res,
        nbytes,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_akcipher_sync_encrypt(tfm, src, slen, dst, dlen)` exit:
    /// `nbytes` is the `slen` input word (low 32 bits, R2-M2 — same
    /// u32-arg rule as the shash update leg); the alg chase adds the
    /// KCFG `akcipher_base` first (`crypto_akcipher.base` is @ 8 on
    /// 7.3 — `reqsize` + alignment pad lead — NOT a first member;
    /// loader-resolved like `shash_base`).
    "crypto_akcipher_sync_encrypt",
    kcrypto_akcipherenc,
    KPROG_AKCIPHERENC,
    shape(Some(2), 5),
    kcrypto_akcipherenc_inner
);

#[inline(always)]
fn kcrypto_akcipherenc_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_AKCIPHERENC, KDROPS_CFG);
        return 0;
    };
    let tfm: u64 = call.first;
    if tfm == 0 {
        drop_inc(KPROG_AKCIPHERENC, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Low 32 bits are the `unsigned int` slen (R2-M2).
    let slen: u64 = call.second & 0xffff_ffff;
    let alg = chase_tfm(tfm.wrapping_add(cfg.akcipher_base as u64), cfg.tfm_alg);
    if alg == 0 {
        drop_inc(KPROG_AKCIPHERENC, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_AKCIPHERENC,
        KFAM_AKCIPHER,
        KOP_ENC,
        classify_sync_ret(ret as i32),
        slen,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_akcipher_sync_decrypt(tfm, src, slen, dst, dlen)` exit:
    /// same shape as the encrypt twin (`nbytes` = `slen`).
    "crypto_akcipher_sync_decrypt",
    kcrypto_akcipherdec,
    KPROG_AKCIPHERDEC,
    shape(Some(2), 5),
    kcrypto_akcipherdec_inner
);

#[inline(always)]
fn kcrypto_akcipherdec_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_AKCIPHERDEC, KDROPS_CFG);
        return 0;
    };
    let tfm: u64 = call.first;
    if tfm == 0 {
        drop_inc(KPROG_AKCIPHERDEC, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Low 32 bits are the `unsigned int` slen (R2-M2).
    let slen: u64 = call.second & 0xffff_ffff;
    let alg = chase_tfm(tfm.wrapping_add(cfg.akcipher_base as u64), cfg.tfm_alg);
    if alg == 0 {
        drop_inc(KPROG_AKCIPHERDEC, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_AKCIPHERDEC,
        KFAM_AKCIPHER,
        KOP_DEC,
        classify_sync_ret(ret as i32),
        slen,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

hook!(
    /// `crypto_rng_reset(tfm, seed, slen)` exit (v0.5.0 Issue 5):
    /// `nbytes` is the `slen` input word (low 32 bits, R2-M2 — same
    /// u32-arg rule as the akcipher legs); the alg chase reads the
    /// `tfm` argument as a `crypto_tfm` with NO added offset — the
    /// loader's route gate admits this hook only on a proven
    /// `crypto_rng.base` first-member link (@0 on 6.12 and 7.3, where
    /// `crypto_rng` is a bare single-member frontend). The seed
    /// buffer (arg1) is never read: only arg0 (identity) and arg2
    /// (scalar length) enter the observation.
    "crypto_rng_reset",
    kcrypto_rngreset,
    KPROG_RNGRESET,
    shape(Some(2), 3),
    kcrypto_rngreset_inner
);

#[inline(always)]
fn kcrypto_rngreset_inner(call: Call) -> i32 {
    let Some(cfg) = load_cfg() else {
        drop_inc(KPROG_RNGRESET, KDROPS_CFG);
        return 0;
    };
    let tfm: u64 = call.first;
    if tfm == 0 {
        drop_inc(KPROG_RNGRESET, KDROPS_ARGNULL);
        return 0;
    }
    let ret = call.ret;
    // Low 32 bits are the `unsigned int` slen (R2-M2).
    let slen: u64 = call.second & 0xffff_ffff;
    // First-member link, proven by the route gate (a nonzero or
    // unproven `crypto_rng.base` darkens this hook, so the direct
    // chase below cannot misread a moved frontend).
    let alg = chase_tfm(tfm, cfg.tfm_alg);
    if alg == 0 {
        drop_inc(KPROG_RNGRESET, KDROPS_CHASE);
        return 0;
    }
    observe(
        KPROG_RNGRESET,
        KFAM_RNG,
        KOP_RESET,
        classify_sync_ret(ret as i32),
        slen,
        alg.wrapping_add(cfg.alg_name as u64),
        alg.wrapping_add(cfg.alg_drv as u64),
        &cfg,
        alg,
        ret as i32,
        call.ctx,
    )
}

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
    // The key bytes are dead (hashed above), so the `VCtx` zero +
    // `KCtxKey` carve from the dead slot (`VCtx` @ 0..112, `KCtxKey`
    // @ 112..144 — the same frame-neutral carve as `ctx_record`).
    // SAFETY: `base` spans the 264B 8-aligned slot; the carves are
    // inside it, disjoint, and 8-aligned.
    vctx_zero_slot(base as *mut VCtx);
    let key_slot = unsafe { base.add(112) } as *mut KCtxKey;
    build_ctx_key(kh, ctx_class, key_slot);
    // SAFETY: fully initialized above.
    let ctx_ref: &KCtxKey = unsafe { &*key_slot };
    if let Some(found) = KCTX.get_ptr_mut(ctx_ref) {
        unsafe {
            update_aead_tail(found, &lens);
        }
    } else {
        // SAFETY: zeroed above (head zeros — the twin NEVER writes
        // head words, so no attach order double-counts `calls`).
        let zero_ref: &VCtx = unsafe { &*(base as *const VCtx) };
        let _ = KCTX.insert(ctx_ref, zero_ref, BPF_NOEXIST);
        // Insert refused: the main leg counts this observation's
        // refusal exactly (`KCTX_DROPS`) — the twin counting again
        // would double-charge. Silent here is correct, not a loss
        // hiding.
        if let Some(filled) = KCTX.get_ptr_mut(ctx_ref) {
            unsafe {
                update_aead_tail(filled, &lens);
            }
        }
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
