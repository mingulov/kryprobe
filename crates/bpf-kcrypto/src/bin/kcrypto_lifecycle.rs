// SPDX-License-Identifier: GPL-2.0-only
//! KryProbe BPF lifecycle sensor (T06 grown by the T07.2 alloc site,
//! the T07.3 destroy site, the T07.4 config sites, the P4 callback
//! sites, and the P5 AEAD sites): 10 fsession programs + 2 fentry
//! programs + edge ring + per-CPU aggregate/loss counters + config
//! gate.
//!
//! Each program observes one required site through ONE
//! `BPF_TRACE_FSESSION` link (floor 7.0+, attach value 58): the same
//! program runs at function ENTRY (`is_return == false`) and EXIT
//! (`is_return == true`), distinguished at runtime via the
//! `bpf_session_is_return` kfunc. The op programs read the request
//! pointer (`arg0`); the exit runs additionally read the return
//! value (`bpf_get_func_ret`). Every run stamps `bpf_ktime_get_ns`
//! and the op programs emit one 112-byte v7 [`LEdge`] record on
//! `LRING` per observed half — the record names the frontend
//! transform behind the op (`req->base->tfm` chased at the family's
//! `LCFG` request-link words, minus the family frontend-base word to
//! the frontend; 0 when the link was unreadable) plus the entry-side
//! request scalars (`cryptlen`/`req_flags` with validity bits, P3;
//! `assoclen`/`authsize` on AEAD submits, P5), so op-first
//! observations admit their transform (T07.3 first-seen) and
//! attribute to it (P3 submit-lifetime binding).
//!
//! The alloc programs observe `crypto_alloc_skcipher` /
//! `crypto_alloc_aead` (`alg_name, type, mask`): the entry run
//! bounded-copies the requested name (63-byte bound plus NUL,
//! `TRUNCATED` when the bound fills — a null/unreadable name admits
//! as empty/unknown, never dropped, since the attempt token, not the
//! name, is the pairing key) plus the type/mask words, and the exit
//! run classifies the return BEFORE dereference (ERR_PTR = errno
//! failure with a zeroed name, never chased; NULL = unclassifiable,
//! `LLOSS_FRET`-dropped, never a fabricated errno). Success emits the
//! raw frontend pointer plus the resolved driver name chased through
//! `(frontend + family_base)->__crt_alg->cra_driver_name` at the
//! `LCFG`-pinned offsets (an unreadable chase admits as
//! empty/unknown — missing provenance is unknown, never fabricated).
//! Each half emits one 112-byte v2 [`LTfm`] record carrying the
//! attempt token.
//!
//! The destroy program observes `crypto_destroy_tfm(mem, tfm)`: the
//! entry run snapshots the frontend `mem` plus the refcount
//! (value + observed bit, read at `tfm + refcnt_off` when the
//! kernel carries the field) and the exit run emits the bare
//! return (token only — the call returns void, so no status read
//! and no arg re-read). Each half emits one 112-byte v1 [`LTfm`]
//! record at the destroy site carrying the attempt token.
//!
//! Invocation identity (round-8 W8): the kernel owns pairing. The
//! per-call session cookie (`bpf_session_cookie`, zeroed by the
//! kernel before the entry run) carries the invocation id: the entry
//! run issues one id from its CPU's `LCTR` lane FOR ITS OWN PROGRAM
//! (`(seq << 18) | (lane << 14) | (cpu << 1)`, bit 0 reserved +
//! always clear — distinct across CPUs AND site programs without
//! atomics) and stores it into the cookie; the exit run of the SAME
//! call reads the SAME cookie back. There are no slots, no
//! quarantine, no thread checks: a skipped entry leaves the cookie
//! zero, so the exit emits TAINTED with invocation 0 instead of
//! joining another call; nested same-key calls pair exactly by
//! distinct cookies. Userspace joins a return ONLY to the outstanding
//! invocation with the SAME id, so transport loss can strand an id
//! but never misjoin one. The alloc and destroy programs mint
//! attempt tokens from their own `LCTR` lanes with the same layout
//! (the 4-bit lane field keeps every program's ids disjoint — the
//! token namespace can never alias an invocation id).
//!
//! Cookie discipline: the pointer is re-fetched in every run via the
//! kfunc and never stored (the slot belongs to this call's kernel
//! frame only). The entry run must branch on `is_return` BEFORE
//! touching status: the return slot reads zeroed on entry. Cookie
//! values never leave the kernel except as opaque invocation ids on
//! edges (the cookie ADDRESS is never read, stored, or emitted).
//!
//! Counters (unchanged semantics): `LAGG` counts accepted edges per
//! hook (post-gate, pre-reserve — before the ring reserve, so
//! reserve failures count as accepted-but-untransported): after a
//! quiet drain with an empty close ring, `sum(LAGG) == consumed +
//! LLOSS_RESERVE + LLOSS_NOSLOT` exactly. Every counter lane is
//! single-writer by construction: per-CPU AND per-program (each hook
//! id has exactly one writer program-phase, and the kernel
//! per-program recursion guard serializes each program against
//! itself per CPU even across interrupts; an NMI reentry would
//! require the NMI path to call the traced function, which no NMI
//! path does).
//!
//! Twin: `crates/kryprobe-abi/src/kcrypto_lifecycle.rs` mirrors every
//! struct, enum value, and map dim byte-for-byte (deliberate
//! duplication across workspaces; the layout pins + privileged decode
//! suite fail on drift).
//!
//! Honest limitations (P5 profile scope):
//! - skcipher + AEAD op families only (`crypto_skcipher_*`,
//!   `crypto_aead_*`); hash/akcipher op sites stay out of scope.
//! - Callback/completion observation covers the two P4-qualified
//!   sites (`cryptd_skcipher_complete`, `kxc_complete`) —
//!   family-agnostic key joins, no AEAD-specific completion site.
//! - Floor 7.0+: fsession attach refuses typed below it (no 6.x
//!   lifecycle; `api-returns` keeps its own contract).
//!
//! Privacy: the sensor reads argument pointers (pairing keys,
//! entry-side request scalars, and public algorithm/driver names
//! only), the return register, the config word, and the per-call
//! cookie. It never touches keys, IVs, plaintext, ciphertext,
//! digests, request buffers, or cookie addresses.
//!
//! Fail-closed gates: a wrong/missing `LCFG` magic disarms every
//! program (`LLOSS_DISABLED`, never silent); null keys feed
//! `LLOSS_BADKEY` (pre-accept, unagg'd — unreadable input never
//! counts as accepted); ring reserve failures feed `LLOSS_RESERVE`;
//! exhausted invocation ids feed `LLOSS_NOSLOT` (post-accept pure
//! drop, agg'd — the cookie stays zero and nothing emits, so the
//! exit reads a zero cookie and taints by construction: never a
//! wrapped id, never a phantom submit).
//!
//! Build constraints (R4: the xtask strip fails the build on ANY call
//! reloc, so this crate must be call-free):
//! - every helper is `#[inline(always)]` (a failure to inline is a loud
//!   compile error, not a silent call); this includes the return-value
//!   reader (aya's `FExitContext::ret` is NOT `inline(always)`, so the
//!   same logic is re-implemented below rather than trusted to inline);
//! - kfunc calls are sentinel immediates (`KFUNC_IS_RETURN_SENTINEL`,
//!   `KFUNC_COOKIE_SENTINEL`: plain `call imm` insns with NO
//!   relocations — the privileged loader rewrites each to
//!   `BPF_PSEUDO_KFUNC_CALL` with the vmlinux BTF id before load, and
//!   an unrewritten sentinel is refused by the verifier as a helper
//!   id out of range, never silently misbound);
//! - zeroing uses `volatile` stores (LLVM fuses plain zero chains into
//!   `memset` calls — spine precedent); varying-value stores are plain;
//! - no indexing (raw pointers + bounded `while` loops), no div/mod, no
//!   `panic!`/`unwrap!`/`expect`, no `static` data beyond the maps (the
//!   raw loader supports no `.rodata` map), no string literals or const
//!   arrays (only scalar consts, which lower to immediates).
//! - the floor is 7.0+: no pre-7.0 verifier workarounds are carried
//!   (the 5.17–6.7 scalar-link spill is gone; the VM matrix proves
//!   exit reads on 7.0.y and 7.2.y).

#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext as _,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, bpf_get_func_ret, bpf_ktime_get_ns,
    },
    macros::map,
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::FEntryContext,
};
use core::ffi::c_void;
use core::mem::MaybeUninit;
use kryprobe_bpf_shared::{KSETKEY_NONE, setkey_map_next};

// ---------------------------------------------------------------------------
// Twinned enum values (mirror: kryprobe-abi/src/kcrypto_lifecycle.rs)
// ---------------------------------------------------------------------------

const LEDGE_MAGIC: u16 = 0x434c;
const LEDGE_VERSION: u8 = 8;

const LEDGE_SUBMIT: u8 = 1;
const LEDGE_RETURN: u8 = 2;
const LEDGE_CALLBACK: u8 = 3;

const LEDGE_TAINTED: u16 = 0x0001;
const LEDGE_TRUNCATED: u16 = 0x0002;

const LSITE_ENC: u16 = 1;
const LSITE_DEC: u16 = 2;
const LSITE_CB_CRYPTD: u16 = 3;
const LSITE_CB_KXC: u16 = 4;
const LSITE_AEAD_ENC: u16 = 5;
const LSITE_AEAD_DEC: u16 = 6;

const LFAM_SK: u8 = 1;
const LFAM_AEAD: u8 = 2;
const LDIR_ENC: u8 = 1;
const LDIR_DEC: u8 = 2;
const LMETA_CRYPTLEN_OK: u16 = 0x0001;
const LMETA_REQFLAGS_OK: u16 = 0x0002;
const LMETA_ASSOCLEN_OK: u16 = 0x0004;
const LMETA_AUTHSIZE_OK: u16 = 0x0008;
const LMETA_PAIR_OK: u16 = 0x0010;
const LMETA_ALG_OK: u16 = 0x0020;
/// `KCTX` classes (mirror: aggregate sensor) for the v8 pair word.
const KCTX_PROC: u8 = 0;
const KCTX_KTHREAD: u8 = 1;
const KCTX_UNKNOWN: u8 = 3;

const LTFM_MAGIC: u16 = 0x544c;
const LTFM_VERSION: u8 = 2;
const LTFM_SITE_ALLOC_SK: u16 = 1;
const LTFM_SITE_DESTROY: u16 = 2;
const LTFM_SITE_SETKEY_SK: u16 = 3;
const LTFM_SITE_SETAUTHSIZE: u16 = 4;
const LTFM_SITE_ALLOC_AEAD: u16 = 5;
const LTFM_SITE_SETKEY_AEAD: u16 = 6;
const LTFM_TRUNCATED: u16 = 0x0002;
const LTFM_TFMFLAGS_OK: u16 = 0x0004;

const LCONFIG_MAGIC: u32 = 0x3143_4c4b;
const LCONFIG_VERSION: u32 = 8;

const LLOSS_RESERVE: u32 = 0;
const LLOSS_DISABLED: u32 = 1;
const LLOSS_BADKEY: u32 = 2;
const LLOSS_FRET: u32 = 3;
const LLOSS_NOSLOT: u32 = 4;
/// `LLOSS` lanes per class: one per hook (BPF hook order: the 22
/// `LAGG_*` hooks, enc-sub first, the P4 callback hooks at 16–17,
/// the P5 AEAD op hooks last); the lane index doubles as the hook
/// id. Entry `class * LLOSS_LANES + hook`; userspace folds all
/// twenty-two.
const LLOSS_LANES: u32 = 22;

const LAGG_ENC_SUB: u32 = 0;
const LAGG_ENC_RET: u32 = 1;
const LAGG_DEC_SUB: u32 = 2;
const LAGG_DEC_RET: u32 = 3;
const LAGG_ALLOCSK_SUB: u32 = 4;
const LAGG_ALLOCSK_RET: u32 = 5;
const LAGG_DESTROY_SUB: u32 = 6;
const LAGG_DESTROY_RET: u32 = 7;
const LAGG_SETKEYSK_SUB: u32 = 8;
const LAGG_SETKEYSK_RET: u32 = 9;
const LAGG_SETAUTH_SUB: u32 = 10;
const LAGG_SETAUTH_RET: u32 = 11;
const LAGG_ALLOCAEAD_SUB: u32 = 12;
const LAGG_ALLOCAEAD_RET: u32 = 13;
const LAGG_SETKEYAEAD_SUB: u32 = 14;
const LAGG_SETKEYAEAD_RET: u32 = 15;
const LAGG_CB_CRYPTD: u32 = 16;
const LAGG_CB_KXC: u32 = 17;
const LAGG_AEADENC_SUB: u32 = 18;
const LAGG_AEADENC_RET: u32 = 19;
const LAGG_AEADDEC_SUB: u32 = 20;
const LAGG_AEADDEC_RET: u32 = 21;

/// `LCTR` lane per site program: encrypt takes lane zero, decrypt
/// lane one, alloc-sk lane two, destroy lane three, setkey-sk lane
/// four, setauthsize lane five, setkey-aead lane six, alloc-aead
/// lane seven, AEAD-encrypt lane eight, AEAD-decrypt lane nine. The
/// 4-bit lane field rides invocation bits 14–17 (P5: ten programs
/// outgrew the 3-bit field), so the independent sequences can never
/// alias.
const LCTR_ENC: u32 = 0;
const LCTR_DEC: u32 = 1;
const LCTR_ALLOCSK: u32 = 2;
const LCTR_DESTROY: u32 = 3;
const LCTR_SETKEYSK: u32 = 4;
const LCTR_SETAUTH: u32 = 5;
const LCTR_SETKEYAEAD: u32 = 6;
const LCTR_ALLOCAEAD: u32 = 7;
const LCTR_AEADENC: u32 = 8;
const LCTR_AEADDEC: u32 = 9;

/// `ERR_PTR` floor: returns at or above `-4095` are errno failures
/// (`IS_ERR_VALUE` — never dereferenced, never chased).
const ERR_PTR_MIN: u64 = 0xFFFF_FFFF_FFFF_F001;

/// Session-kfunc call sentinels: `call imm` immediates with NO
/// relocations (R4-safe by construction). The privileged loader
/// rewrites each to `BPF_PSEUDO_KFUNC_CALL` + vmlinux BTF id before
/// load; the values collide with no real helper id (helpers are
/// small), so an unrewritten stub fails verifier load loudly.
/// `0x5F4B…` = "_K" marker + kfunc index.
const KFUNC_IS_RETURN_SENTINEL: usize = 0x5F4B_0001;
const KFUNC_COOKIE_SENTINEL: usize = 0x5F4B_0002;

// ---------------------------------------------------------------------------
// Twinned structs (mirror: kryprobe-abi/src/kcrypto_lifecycle.rs)
// ---------------------------------------------------------------------------

/// Raw lifecycle edge (208 bytes; field order pinned by ABI tests).
/// `tfm` is the frontend transform pointer behind the op
/// (`req->base->tfm` chased at the `LCFG` request-link words, minus
/// the family frontend-base word to the frontend — the tracker
/// normalizes every pairing pointer per family), 0 when the link was
/// unreadable. `cryptlen` / `req_flags` are the entry-side request
/// scalars (validity-gated by `mflags`), `assoclen` / `authsize`
/// the AEAD entry-side scalars (AEAD submits only),
/// `fam`/`dir` the wire-pinned family/direction, and `drv`
/// the runtime-selected driver behind the submit's transform (F05).
/// Submit edges only: returns carry `tfm` 0 + zero metadata + empty
/// `drv` (R2 extended: the exit run never chases — the request may be
/// freed already).
#[repr(C)]
struct LEdge {
    magic: u16,
    version: u8,
    edge: u8,
    site: u16,
    flags: u16,
    key: u64,
    ts_ns: u64,
    status: i32,
    cryptlen: u32,
    invoc: u64,
    tfm: u64,
    req_flags: u32,
    fam: u8,
    dir: u8,
    mflags: u16,
    assoclen: u32,
    authsize: u32,
    drv: [u8; DRV_LEN],
    pair_cgroup: u64,
    pair_start_ns: u64,
    pair_tgid: u32,
    pair_uid: u32,
    pair_ctx: u8,
    pair_pad: [u8; 3],
    alg: [u8; NAME_LEN],
    tail_pad: [u8; 4],
}

/// Sensor config (112 bytes, `LCFG` key 0): v8 adds the
/// `alg_name` word + entry-context group; v7 adds the
/// `tfm_flags_off`/`tfm_flags_present` words; v4 adds the op
/// request-metadata words (`req_cryptlen`/`req_flags`) to the v3
/// chase offsets; v5 adds the fixture `op->req` words
/// (`op_req_off`/`op_req_present`); v6 adds the AEAD chase words
/// (`aead_req_base`/`aead_req_cryptlen`/`aead_req_assoclen`/
/// `aead_base`/`aead_authsize`). Word order pinned by ABI tests.
#[repr(C)]
struct LConfig {
    magic: u32,
    version: u32,
    flags: u32,
    tfm_alg: u32,
    alg_drv: u32,
    sk_base: u32,
    refcnt_off: u32,
    refcnt_present: u32,
    req_base: u32,
    req_tfm: u32,
    req_cryptlen: u32,
    req_flags: u32,
    op_req_off: u32,
    op_req_present: u32,
    aead_req_base: u32,
    aead_req_cryptlen: u32,
    aead_req_assoclen: u32,
    aead_base: u32,
    aead_authsize: u32,
    reserved: [u8; 4],
    tfm_flags_off: u32,
    tfm_flags_present: u32,
    alg_name: u32,
    task_flags: u32,
    pf_kthread: u32,
    task_group_leader: u32,
    task_start_time: u32,
    entry_present: u32,
}

/// Raw transform edge (112 bytes; field order pinned by ABI tests).
/// `reserved` names the alignment pad before `token` (bytes 36–39):
/// the emitter zeroes it per record (ring memory is uninitialized —
/// an unnamed gap would carry stale bytes through the transport).
#[repr(C)]
struct LTfm {
    magic: u16,
    version: u8,
    edge: u8,
    site: u16,
    flags: u16,
    key: u64,
    ts_ns: u64,
    status: i32,
    aux: u32,
    aux2: u32,
    reserved: u32,
    token: u64,
    name: [u8; 64],
}
const _: () = assert!(size_of::<LEdge>() == 208);
const _: () = assert!(size_of::<LConfig>() == 112);
const _: () = assert!(size_of::<LTfm>() == 112);

#[map]
static LCFG: Array<LConfig> = Array::with_max_entries(1, 0);
#[map]
static LRING: RingBuf = RingBuf::with_byte_size(262_144, 0);
#[map]
static LLOSS: PerCpuArray<u64> = PerCpuArray::with_max_entries(5 * LLOSS_LANES, 0);
#[map]
static LAGG: PerCpuArray<u64> = PerCpuArray::with_max_entries(22, 0);
#[map]
static LCTR: PerCpuArray<u64> = PerCpuArray::with_max_entries(10, 0);
/// Per-transform setkey-presence state (P4; bounded): frontend
/// pointer → `KSETKEY_*` class. Written at alloc return (NONE),
/// folded at setkey exits (shared `setkey_map_next`), removed at
/// destroy entry. Keys are pairing material — never rendered.
#[map]
static KSETKEY: HashMap<u64, u8> = HashMap::with_max_entries(1024, 0);
/// Transient setkey token → frontend scratch (P4; bounded):
/// entry writes, exit reads + removes (exit arg registers are
/// never re-read — the destroy-run discipline).
#[map]
static KTOK: HashMap<u64, u64> = HashMap::with_max_entries(4096, 0);
/// Setkey-map pressure counters (P4): slot 0 presence-insert
/// refusals, slot 1 token-insert refusals / exit misses.
#[map]
static LSETKLOSS: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

// ---------------------------------------------------------------------------
// Helpers (all #[inline(always)]: R4 call-free)
// ---------------------------------------------------------------------------

/// Session phase: true on the exit run, false on the entry run
/// (`bpf_session_is_return` kfunc via the loader-rewritten stub;
/// the context pointer passes through unchanged — `KF_ARG_PTR_TO_CTX`).
#[inline(always)]
fn session_is_return(ctx: *mut c_void) -> bool {
    // SAFETY: loader-rewritten kfunc stub (sentinel immediate, no
    // relocs); the context outlives the call by kernel contract.
    unsafe {
        let fun: unsafe extern "C" fn(*mut c_void) -> u64 =
            core::mem::transmute(KFUNC_IS_RETURN_SENTINEL);
        fun(ctx) != 0
    }
}

/// Per-call cookie slot (`bpf_session_cookie` kfunc via the
/// loader-rewritten stub). Re-fetched in every run, never stored:
/// the slot belongs to this call's kernel frame only. Zeroed by the
/// kernel before the entry run; a skipped entry leaves it zero.
#[inline(always)]
fn session_cookie(ctx: *mut c_void) -> *mut u64 {
    // SAFETY: loader-rewritten kfunc stub (sentinel immediate, no
    // relocs); the returned slot is this call's exclusive word.
    unsafe {
        let fun: unsafe extern "C" fn(*mut c_void) -> *mut u64 =
            core::mem::transmute(KFUNC_COOKIE_SENTINEL);
        fun(ctx)
    }
}

/// Read the traced function's return register (`bpf_get_func_ret`,
/// helper 184). `None` = helper refused (fail-closed by the caller
/// into `LLOSS_FRET`: an unclassified return is skipped, never
/// misbucketed).
///
/// Same logic as aya's `FExitContext::ret`, re-implemented
/// `#[inline(always)]` because aya's method is not and R4 fails the
/// build on any call reloc. The 5.17–6.7 scalar-link spill is gone:
/// the floor is 7.0+ and the VM matrix proves exit reads there.
#[inline(always)]
fn func_ret(ctx: *mut c_void) -> Option<u64> {
    let mut ret_val = 0u64;
    // SAFETY: helper with (ctx, out-pointer); `ret_val` is a live stack slot.
    let err = unsafe { bpf_get_func_ret(ctx, &raw mut ret_val) };
    if err == 0 { Some(ret_val) } else { None }
}

/// Bounded kernel string copy (`bpf_probe_read_kernel_str`, helper
/// 115). Re-implemented `#[inline(always)]` (same R4 rationale as
/// [`func_ret`]). Returns the helper's length-or-error: bytes copied
/// including the NUL when the string fit, `size` when the bound
/// filled, negative on fault.
#[inline(always)]
fn probe_read_str(dst: *mut u8, size: u32, src: *const c_void) -> i64 {
    // SAFETY: helper with (dst, size, src); `dst` is a live stack
    // buffer of `size` bytes, `src` a kernel string pointer.
    unsafe {
        let fun: unsafe extern "C" fn(*mut c_void, u32, *const c_void) -> i64 =
            core::mem::transmute(115usize);
        fun(dst.cast(), size, src)
    }
}

/// Fixed-width kernel read (`bpf_probe_read_kernel`, helper 113).
/// Re-implemented `#[inline(always)]` (same R4 rationale as
/// [`func_ret`]). `true` = all `size` bytes landed.
#[inline(always)]
fn probe_read(dst: *mut u8, size: u32, src: *const c_void) -> bool {
    // SAFETY: helper with (dst, size, src); `dst` is a live stack
    // slot of `size` bytes.
    unsafe {
        let fun: unsafe extern "C" fn(*mut c_void, u32, *const c_void) -> i64 =
            core::mem::transmute(113usize);
        fun(dst.cast(), size, src) == 0
    }
}

/// Name field width: 63 bytes + NUL (the wire bound).
const NAME_LEN: usize = 64;

/// v7 op driver word width: 47 bytes + NUL (the AEAD words took
/// 8 more bytes off the v6 56-byte word; the `LTfm` name keeps the
/// full 64).
const DRV_LEN: usize = 48;

/// 8-aligned stack name slot: `zero_name` and the emitter's copy
/// loop use `u64` volatile accesses, which require 8-byte alignment
/// a bare `[u8; 64]` does not guarantee (D2: byte-aligned storage +
/// word accesses is instant UB, even when the backend happens to
/// over-align the slot).
#[repr(C, align(8))]
struct NameSlot([u8; NAME_LEN]);

/// Zero a stack name slot through volatile 8-byte stores (plain
/// zero chains fuse into `memset` calls and break R4; volatile
/// stores never fuse). Raw-slot writes only — sound on
/// uninitialized slots (the spine `MaybeUninit` idiom: callers hold
/// an uninit slot, zero it here, and borrow it only after). The
/// `NameSlot` parameter (not a bare array) carries the 8-alignment
/// the word stores need — callers cannot pass a byte-aligned buffer
/// by construction (D2 type-level fix).
#[inline(always)]
fn zero_name(slot: *mut NameSlot) {
    let mut i = 0usize;
    while i < NAME_LEN {
        unsafe {
            (slot.cast::<u8>().add(i) as *mut u64).write_volatile(0);
        }
        i += 8;
    }
}

/// Bounded-copy the kernel string at `src` into `slot` (pre-zeroed
/// by the caller — a fault must leave empty/unknown, never stack
/// garbage), filling at most `bound` bytes. Returns true when the
/// bound filled (`TRUNCATED` — conservatively set even for an
/// exact fit, which is indistinguishable from a longer string; the
/// flag claims less certainty, never more). A null `src` or a fault
/// re-zeroes the slot and reports untruncated: missing provenance
/// is unknown, never fabricated, never dropped.
#[inline(always)]
fn copy_name(slot: *mut NameSlot, src: u64, bound: usize) -> bool {
    // SAFETY: pre-zeroed by contract (fully initialized); exclusive
    // stack slot. `bound` never exceeds the slot (callers pass
    // NAME_LEN or DRV_LEN — both ≤ 64 by construction).
    let buf = unsafe { &mut (*slot).0 };
    if src == 0 {
        zero_name(slot);
        return false;
    }
    let ret = probe_read_str(buf.as_mut_ptr(), bound as u32, src as *const c_void);
    if ret < 0 || ret > bound as i64 {
        zero_name(slot);
        return false;
    }
    if ret == bound as i64 {
        // The bound filled: force the terminator (the copy may not
        // have written one) and flag truncation.
        buf[bound - 1] = 0;
        return true;
    }
    false
}

/// Chase offsets for the driver-name read (`LCFG` words 12/16 —
/// volatile reads, copied once like [`cfg_armed`]).
#[inline(always)]
fn chase_offsets() -> (u32, u32) {
    let Some(cfg) = LCFG.get(0) else {
        return (0, 0);
    };
    let tfm_alg = unsafe { core::ptr::addr_of!(cfg.tfm_alg).read_volatile() };
    let alg_drv = unsafe { core::ptr::addr_of!(cfg.alg_drv).read_volatile() };
    (tfm_alg, alg_drv)
}

/// Family frontend-base word (`sk_base` / `aead_base` — volatile
/// read, copied once): the embedded-`base` offset the driver chase
/// and the op request-link chase add to reach the base from the
/// frontend (and subtract to invert). Only read on armed runs.
#[inline(always)]
fn front_base_word(aead: bool) -> u32 {
    let Some(cfg) = LCFG.get(0) else {
        return 0;
    };
    if aead {
        unsafe { core::ptr::addr_of!(cfg.aead_base).read_volatile() }
    } else {
        unsafe { core::ptr::addr_of!(cfg.sk_base).read_volatile() }
    }
}

/// Resolve the driver name for a freshly allocated frontend `tfm`:
/// `(tfm + base_off)->__crt_alg->cra_driver_name` at the
/// `LCFG`-pinned offsets, bounded-copied into `slot` (at most
/// `bound` bytes — the op word takes `DRV_LEN`, the alloc word
/// `NAME_LEN`). The frontend is a family frontend pointer, NOT a
/// `struct crypto_tfm *` — the embedded base sits at the family's
/// base word (`base_off`: `sk_base` or `aead_base`, BTF-resolved),
/// and `__crt_alg` is relative to THAT (T07.2d: chasing
/// `tfm + tfm_alg` reads the `exit` callback slot and copies kernel
/// code bytes as the "name"). Any unreadable link (null/out-of-range
/// pointer, faulted read) leaves the slot empty/unknown: missing
/// provenance is unknown, never fabricated. Returns the truncation
/// flag for the resolved name.
#[inline(always)]
fn chase_drv_name(slot: *mut NameSlot, tfm: u64, bound: usize, base_off: u32) -> bool {
    // Pre-zero: every early return below must leave empty/unknown.
    zero_name(slot);
    if tfm == 0 {
        return false;
    }
    let (tfm_alg, alg_drv) = chase_offsets();
    let Some(base_at) = tfm.checked_add(u64::from(base_off)) else {
        return false;
    };
    let Some(alg_at) = base_at.checked_add(u64::from(tfm_alg)) else {
        return false;
    };
    let mut alg: u64 = 0;
    if !probe_read(
        core::ptr::addr_of_mut!(alg).cast(),
        8,
        alg_at as *const c_void,
    ) || alg == 0
    {
        return false;
    }
    let Some(name_at) = alg.checked_add(u64::from(alg_drv)) else {
        return false;
    };
    copy_name(slot, name_at, bound)
}

/// Algorithm-name chase offsets (`LCFG` words 12/88: `tfm_alg` +
/// `alg_name` — volatile reads, copied once like [`chase_offsets`]).
#[inline(always)]
fn chase_alg_offsets() -> (u32, u32) {
    let Some(cfg) = LCFG.get(0) else {
        return (0, 0);
    };
    let tfm_alg = unsafe { core::ptr::addr_of!(cfg.tfm_alg).read_volatile() };
    let alg_name = unsafe { core::ptr::addr_of!(cfg.alg_name).read_volatile() };
    (tfm_alg, alg_name)
}

/// Resolve the algorithm name behind a submit's frontend
/// (`(tfm + base_off)->__crt_alg->cra_name`, the [`chase_drv_name`]
/// twin at the `alg_name` word). Same discipline: unreadable links
/// leave the slot empty/unknown. Returns the truncation flag.
#[inline(always)]
fn chase_alg_name(slot: *mut NameSlot, tfm: u64, bound: usize, base_off: u32) -> bool {
    zero_name(slot);
    if tfm == 0 {
        return false;
    }
    let (tfm_alg, alg_name) = chase_alg_offsets();
    let Some(base_at) = tfm.checked_add(u64::from(base_off)) else {
        return false;
    };
    let Some(alg_at) = base_at.checked_add(u64::from(tfm_alg)) else {
        return false;
    };
    let mut alg: u64 = 0;
    if !probe_read(
        core::ptr::addr_of_mut!(alg).cast(),
        8,
        alg_at as *const c_void,
    ) || alg == 0
    {
        return false;
    }
    let Some(name_at) = alg.checked_add(u64::from(alg_name)) else {
        return false;
    };
    copy_name(slot, name_at, bound)
}

/// Entry-context offsets + presence (`LCFG` words 92..112 —
/// volatile reads, copied once). `entry_present` gates the whole
/// chase: a partial group never chases (pairing unknown).
#[inline(always)]
fn entry_words() -> (u32, u32, u32, u32, bool) {
    let Some(cfg) = LCFG.get(0) else {
        return (0, 0, 0, 0, false);
    };
    let task_flags = unsafe { core::ptr::addr_of!(cfg.task_flags).read_volatile() };
    let pf = unsafe { core::ptr::addr_of!(cfg.pf_kthread).read_volatile() };
    let leader = unsafe { core::ptr::addr_of!(cfg.task_group_leader).read_volatile() };
    let start = unsafe { core::ptr::addr_of!(cfg.task_start_time).read_volatile() };
    let present = unsafe { core::ptr::addr_of!(cfg.entry_present).read_volatile() } != 0;
    (task_flags, pf, leader, start, present)
}

/// Chase the submit-time caller context (v8 pairing fill):
/// `(cgroup, start_ns, tgid, uid, ctx, ok)`. `ok` is set exactly
/// when the entry group resolved at arm (`entry_present`) — the
/// helpers then always run (a helper zero is data: the
/// unreadable-context populations the aggregate keeps). The ctx
/// class mirrors the aggregate classifier (task null → UNKNOWN;
/// flags fault fail-opens to PROC — a misread ctx simply never
/// pairs, honest by construction). Submit edges only (R2: never
/// chased at exit).
#[inline(always)]
fn chase_entry_context() -> (u64, u64, u32, u32, u8, bool) {
    let (task_flags_off, pf, leader_off, start_off, present) = entry_words();
    if !present {
        return (0, 0, 0, 0, 0, false);
    }
    // SAFETY: helpers with no pointer arguments.
    let cgroup = unsafe { bpf_get_current_cgroup_id() };
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid = bpf_get_current_uid_gid() as u32;
    let task = unsafe { bpf_get_current_task() };
    if task == 0 {
        return (cgroup, 0, tgid, uid, KCTX_UNKNOWN, true);
    }
    let mut flags: u32 = 0;
    let mut flags_tmp: u32 = 0;
    if probe_read(
        core::ptr::addr_of_mut!(flags_tmp).cast(),
        4,
        task.wrapping_add(u64::from(task_flags_off)) as *const c_void,
    ) {
        flags = flags_tmp;
    }
    let ctx = if flags & pf != 0 {
        KCTX_KTHREAD
    } else {
        KCTX_PROC
    };
    let mut start_ns: u64 = 0;
    let mut leader: u64 = 0;
    let mut leader_tmp: u64 = 0;
    if probe_read(
        core::ptr::addr_of_mut!(leader_tmp).cast(),
        8,
        task.wrapping_add(u64::from(leader_off)) as *const c_void,
    ) {
        leader = leader_tmp;
    }
    if leader != 0 {
        let mut tmp: u64 = 0;
        if probe_read(
            core::ptr::addr_of_mut!(tmp).cast(),
            8,
            leader.wrapping_add(u64::from(start_off)) as *const c_void,
        ) {
            start_ns = tmp;
        }
    }
    (cgroup, start_ns, tgid, uid, ctx, true)
}

/// Request-link offsets (the family request→base word + the
/// family-independent `req_tfm` word + the family frontend-base
/// word — volatile reads, copied once like [`chase_offsets`]).
/// Only read on armed runs (the prologues gate first): on a missing
/// map the zeros would fabricate a chase, so callers never run
/// disarmed.
#[inline(always)]
fn req_link_offsets(aead: bool) -> (u32, u32, u32) {
    let Some(cfg) = LCFG.get(0) else {
        return (0, 0, 0);
    };
    let req_base = if aead {
        unsafe { core::ptr::addr_of!(cfg.aead_req_base).read_volatile() }
    } else {
        unsafe { core::ptr::addr_of!(cfg.req_base).read_volatile() }
    };
    let req_tfm = unsafe { core::ptr::addr_of!(cfg.req_tfm).read_volatile() };
    (req_base, req_tfm, front_base_word(aead))
}

/// Resolve the frontend transform behind an op request: `req` +
/// the family request→base word is the embedded
/// `crypto_async_request`, whose `tfm` member names the BASE (the
/// `__crypto_*_cast` inverts it) — subtract the family frontend-base
/// word to the frontend so EVERY pairing pointer the tracker sees is
/// a frontend (per-family normalization: op-first and alloc-first
/// observations of one transform meet at one identity). Any
/// unreadable link (null request, overflowed arithmetic, faulted
/// read, null tfm, underflowed subtraction) yields 0: unknown, never
/// fabricated — the op still joins by invocation.
#[inline(always)]
fn chase_req_tfm(req: u64, aead: bool) -> u64 {
    if req == 0 {
        return 0;
    }
    let (req_base, req_tfm, front_base) = req_link_offsets(aead);
    let Some(base_at) = req.checked_add(u64::from(req_base)) else {
        return 0;
    };
    let Some(tfm_at) = base_at.checked_add(u64::from(req_tfm)) else {
        return 0;
    };
    let mut base: u64 = 0;
    if !probe_read(
        core::ptr::addr_of_mut!(base).cast(),
        8,
        tfm_at as *const c_void,
    ) || base == 0
    {
        return 0;
    }
    base.saturating_sub(u64::from(front_base))
}

/// Request-metadata offsets (`LCFG` words 32/40/44 — volatile
/// reads, copied once like [`req_link_offsets`]): `req_base` for
/// the request→base link, `req_cryptlen` for the API input length,
/// `req_flags` for the base-relative flags word. Only read on armed
/// runs (the prologues gate first).
#[inline(always)]
fn req_meta_offsets() -> (u32, u32, u32) {
    let Some(cfg) = LCFG.get(0) else {
        return (0, 0, 0);
    };
    let req_base = unsafe { core::ptr::addr_of!(cfg.req_base).read_volatile() };
    let req_cryptlen = unsafe { core::ptr::addr_of!(cfg.req_cryptlen).read_volatile() };
    let req_flags = unsafe { core::ptr::addr_of!(cfg.req_flags).read_volatile() };
    (req_base, req_cryptlen, req_flags)
}

/// Chase the entry-side request scalars for an op submit: the API
/// input length at `req + req_cryptlen` and the request flags at
/// `req + req_base + req_flags`. Returns (cryptlen, req_flags,
/// mflags): each value word is 0 unless its chase fully landed, and
/// the validity bit is set exactly then (a faulted read, null
/// request, or overflowed address yields unknown-with-zero — never
/// stack garbage, never a fabricated scalar). Failed reads assign
/// nothing (the temp may hold a partial word — only a successful
/// read donates its value).
#[inline(always)]
fn chase_req_meta(req: u64) -> (u32, u32, u16) {
    if req == 0 {
        return (0, 0, 0);
    }
    let (req_base, cryptlen_off, flags_off) = req_meta_offsets();
    let mut mflags: u16 = 0;
    let mut cryptlen: u32 = 0;
    if let Some(at) = req.checked_add(u64::from(cryptlen_off)) {
        let mut tmp: u32 = 0;
        if probe_read(core::ptr::addr_of_mut!(tmp).cast(), 4, at as *const c_void) {
            cryptlen = tmp;
            mflags |= LMETA_CRYPTLEN_OK;
        }
    }
    let mut req_flags: u32 = 0;
    if let Some(at) = req
        .checked_add(u64::from(req_base))
        .and_then(|base| base.checked_add(u64::from(flags_off)))
    {
        let mut tmp: u32 = 0;
        if probe_read(core::ptr::addr_of_mut!(tmp).cast(), 4, at as *const c_void) {
            req_flags = tmp;
            mflags |= LMETA_REQFLAGS_OK;
        }
    }
    (cryptlen, req_flags, mflags)
}

/// AEAD request-metadata offsets (the `aead_*` words — volatile
/// reads, copied once like [`req_meta_offsets`]): `aead_req_base`
/// for the request→base link, `aead_req_cryptlen` for the API input
/// length, `aead_req_assoclen` for the associated-data length, the
/// shared `req_flags` word for the base-relative flags, and
/// `aead_authsize` for the frontend-relative tag width. Only read on
/// armed runs (the prologues gate first).
#[inline(always)]
fn aead_meta_offsets() -> (u32, u32, u32, u32, u32) {
    let Some(cfg) = LCFG.get(0) else {
        return (0, 0, 0, 0, 0);
    };
    let req_base = unsafe { core::ptr::addr_of!(cfg.aead_req_base).read_volatile() };
    let cryptlen = unsafe { core::ptr::addr_of!(cfg.aead_req_cryptlen).read_volatile() };
    let assoclen = unsafe { core::ptr::addr_of!(cfg.aead_req_assoclen).read_volatile() };
    let flags = unsafe { core::ptr::addr_of!(cfg.req_flags).read_volatile() };
    let authsize = unsafe { core::ptr::addr_of!(cfg.aead_authsize).read_volatile() };
    (req_base, cryptlen, assoclen, flags, authsize)
}

/// Chase the entry-side request scalars for an AEAD op submit: the
/// API input length, the request flags, the associated-data length,
/// and the tag width (`frontend + aead_authsize` off the submit's
/// chased frontend — the width the op runs under). Returns
/// (cryptlen, req_flags, assoclen, authsize, mflags) under the same
/// validity discipline as [`chase_req_meta`]: each value word is 0
/// unless its chase fully landed, and the validity bit is set
/// exactly then. A null frontend skips the authsize chase (unknown,
/// never chased off null); a faulted tag read is unknown-with-zero
/// (the transform link, not the tag, owns the failure).
#[inline(always)]
fn chase_req_meta_aead(req: u64, frontend: u64) -> (u32, u32, u32, u32, u16) {
    if req == 0 {
        return (0, 0, 0, 0, 0);
    }
    let (req_base, cryptlen_off, assoclen_off, flags_off, authsize_off) = aead_meta_offsets();
    let mut mflags: u16 = 0;
    let mut cryptlen: u32 = 0;
    if let Some(at) = req.checked_add(u64::from(cryptlen_off)) {
        let mut tmp: u32 = 0;
        if probe_read(core::ptr::addr_of_mut!(tmp).cast(), 4, at as *const c_void) {
            cryptlen = tmp;
            mflags |= LMETA_CRYPTLEN_OK;
        }
    }
    let mut req_flags: u32 = 0;
    if let Some(at) = req
        .checked_add(u64::from(req_base))
        .and_then(|base| base.checked_add(u64::from(flags_off)))
    {
        let mut tmp: u32 = 0;
        if probe_read(core::ptr::addr_of_mut!(tmp).cast(), 4, at as *const c_void) {
            req_flags = tmp;
            mflags |= LMETA_REQFLAGS_OK;
        }
    }
    let mut assoclen: u32 = 0;
    if let Some(at) = req.checked_add(u64::from(assoclen_off)) {
        let mut tmp: u32 = 0;
        if probe_read(core::ptr::addr_of_mut!(tmp).cast(), 4, at as *const c_void) {
            assoclen = tmp;
            mflags |= LMETA_ASSOCLEN_OK;
        }
    }
    let mut authsize: u32 = 0;
    if frontend != 0
        && let Some(at) = frontend.checked_add(u64::from(authsize_off))
    {
        let mut tmp: u32 = 0;
        if probe_read(core::ptr::addr_of_mut!(tmp).cast(), 4, at as *const c_void) {
            authsize = tmp;
            mflags |= LMETA_AUTHSIZE_OK;
        }
    }
    (cryptlen, req_flags, assoclen, authsize, mflags)
}

/// Refcount words (`LCFG` 24/28 — volatile reads, copied once).
#[inline(always)]
fn refcnt_words() -> (u32, u32) {
    let Some(cfg) = LCFG.get(0) else {
        return (0, 0);
    };
    let off = unsafe { core::ptr::addr_of!(cfg.refcnt_off).read_volatile() };
    let present = unsafe { core::ptr::addr_of!(cfg.refcnt_present).read_volatile() };
    (off, present)
}

/// Read the destroy-entry refcount: `tfm` (arg1, already the base) +
/// `refcnt_off`, when the kernel carries the field. Returns (value,
/// observed): unobserved on an absent field, a non-1 presence word
/// (corruption reads as absent — the tracker fails closed on
/// unobserved), null tfm, overflowed arithmetic, or faulted read.
#[inline(always)]
fn read_refcnt(tfm: u64) -> (u32, u32) {
    let (off, present) = refcnt_words();
    if present != 1 || tfm == 0 {
        return (0, 0);
    }
    let Some(at) = tfm.checked_add(u64::from(off)) else {
        return (0, 0);
    };
    let mut val: u32 = 0;
    if !probe_read(core::ptr::addr_of_mut!(val).cast(), 4, at as *const c_void) {
        return (0, 0);
    }
    (val, 1)
}

/// Config gate: true only when magic+version match exactly and no
/// unknown flag is set (an unwritten/zeroed `LCFG` disarms the sensor
/// — fail closed).
#[inline(always)]
fn cfg_armed() -> bool {
    let Some(cfg) = LCFG.get(0) else {
        return false;
    };
    // Volatile reads: the map value may change under us; copy once.
    let magic = unsafe { core::ptr::addr_of!(cfg.magic).read_volatile() };
    let version = unsafe { core::ptr::addr_of!(cfg.version).read_volatile() };
    let flags = unsafe { core::ptr::addr_of!(cfg.flags).read_volatile() };
    magic == LCONFIG_MAGIC && version == LCONFIG_VERSION && flags == 0
}

/// Saturating loss bump (current CPU's lane FOR THIS HOOK —
/// `class * LLOSS_LANES + hook` — exclusive: per-CPU plus
/// per-program, since an interrupt can run a different program on
/// this CPU mid-bump. Callers pass their `LAGG_*` hook id).
#[inline(always)]
fn loss_inc(class: u32, hook: u32) {
    if let Some(slot) = LLOSS.get_ptr_mut(class * LLOSS_LANES + hook) {
        unsafe {
            *slot = (*slot).saturating_add(1);
        }
    }
}

/// Saturating setkey-map pressure bump (P4): slot per failure
/// class, per-CPU lane (map operations are not program-exclusive
/// beyond the per-program guard, so plain RMW on the lane is
/// exact — same argument as `loss_inc`).
#[inline(always)]
fn setk_loss_inc(slot: u32) {
    if let Some(cell) = LSETKLOSS.get_ptr_mut(slot) {
        unsafe {
            *cell = (*cell).saturating_add(1);
        }
    }
}

/// Presence-map write (P4): insert-or-overwrite the frontend's
/// class; a refused insert (map full) counts pressure, never
/// silently drops. A null frontend writes nothing (no transform
/// to key — the ring edge still carries the outcome).
#[inline(always)]
fn setkey_put(frontend: u64, value: u8) {
    if frontend != 0 && KSETKEY.insert(frontend, value, 0).is_err() {
        setk_loss_inc(0);
    }
}

/// Allocation-time flags words (`LCFG` tail — volatile reads,
/// copied once like [`chase_offsets`]). Only read on armed runs.
#[inline(always)]
fn tfm_flags_words() -> (u32, u32) {
    let Some(cfg) = LCFG.get(0) else {
        return (0, 0);
    };
    let off = unsafe { core::ptr::addr_of!(cfg.tfm_flags_off).read_volatile() };
    let present = unsafe { core::ptr::addr_of!(cfg.tfm_flags_present).read_volatile() };
    (off, present)
}

/// Snapshot the allocation-time `crypto_tfm.crt_flags` word for a
/// freshly allocated frontend (P1): `(frontend + base_off) +
/// tfm_flags_off` read only when the arm proved the member
/// (`tfm_flags_present`). Returns (word, landed): a faulted read
/// or unproven layout yields `(0, false)` — unknown, never a
/// fabricated zero (a landed `(0, true)` is a measured zero).
#[inline(always)]
fn chase_tfm_flags(frontend: u64, base_off: u32) -> (u32, bool) {
    if frontend == 0 {
        return (0, false);
    }
    let (off, present) = tfm_flags_words();
    if present == 0 {
        return (0, false);
    }
    let Some(base_at) = frontend.checked_add(u64::from(base_off)) else {
        return (0, false);
    };
    let Some(at) = base_at.checked_add(u64::from(off)) else {
        return (0, false);
    };
    let mut word: u32 = 0;
    if probe_read(core::ptr::addr_of_mut!(word).cast(), 4, at as *const c_void) {
        (word, true)
    } else {
        (0, false)
    }
}

/// Saturating per-CPU accepted-edge bump (post-gate, pre-reserve: an
/// accepted edge that the ring cannot take still counts here AND in
/// `LLOSS_RESERVE` — the canary reconciles the two). Already
/// per-program: each hook id has exactly one writer program-phase,
/// so the lane is exclusive (same kernel-guard argument as `LCTR`).
#[inline(always)]
fn agg_inc(idx: u32) {
    if let Some(slot) = LAGG.get_ptr_mut(idx) {
        unsafe {
            *slot = (*slot).saturating_add(1);
        }
    }
}

/// Emit one edge record: reserve 208 bytes, fill every field, submit.
/// Reserve failure feeds `LLOSS_RESERVE` (never silent). `drv` copies
/// the first `DRV_LEN` bytes from the caller's 8-aligned `NameSlot`
/// (entry: the chased driver; exit: a zeroed slot — returns carry
/// no name). Metadata rides the submit's words (`cryptlen` /
/// `req_flags` / `fam` / `dir` / `mflags` / `assoclen` / `authsize`
/// — the AEAD words ride AEAD submits only); the exit run passes all
/// zeros (R2 extended — never chased).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn emit_edge(
    site: u16,
    edge: u8,
    key: u64,
    now: u64,
    status: i32,
    tainted: bool,
    invoc: u64,
    tfm: u64,
    cryptlen: u32,
    req_flags: u32,
    fam: u8,
    dir: u8,
    mflags: u16,
    assoclen: u32,
    authsize: u32,
    drv: &NameSlot,
    truncated: bool,
    pair_cgroup: u64,
    pair_start_ns: u64,
    pair_tgid: u32,
    pair_uid: u32,
    pair_ctx: u8,
    alg: &NameSlot,
    hook: u32,
) {
    let Some(mut entry) = LRING.reserve::<LEdge>(0) else {
        loss_inc(LLOSS_RESERVE, hook);
        return;
    };
    // Slot init through the entry deref (spine discipline): every field
    // written before submit; zero fields via volatile stores (plain
    // zero chains fuse into `memset` calls and break R4).
    let slot: &mut MaybeUninit<LEdge> = &mut entry;
    let ptr = slot.as_mut_ptr();
    let mut flags: u16 = if tainted { LEDGE_TAINTED } else { 0 };
    if truncated {
        flags |= LEDGE_TRUNCATED;
    }
    unsafe {
        core::ptr::addr_of_mut!((*ptr).magic).write(LEDGE_MAGIC);
        core::ptr::addr_of_mut!((*ptr).version).write(LEDGE_VERSION);
        core::ptr::addr_of_mut!((*ptr).edge).write(edge);
        core::ptr::addr_of_mut!((*ptr).site).write(site);
        core::ptr::addr_of_mut!((*ptr).flags).write(flags);
        core::ptr::addr_of_mut!((*ptr).key).write(key);
        core::ptr::addr_of_mut!((*ptr).ts_ns).write(now);
        core::ptr::addr_of_mut!((*ptr).status).write(status);
        // Volatile: the chased scalars are data-dependent but
        // zero-heavy (unreadable links, null requests) — a plain
        // store here fuses into a `memset` call under inlining
        // (T07.2d R4 lesson); volatile never fuses. Same for the
        // small tag words (the exit run passes literal zeros).
        core::ptr::addr_of_mut!((*ptr).cryptlen).write_volatile(cryptlen);
        core::ptr::addr_of_mut!((*ptr).invoc).write(invoc);
        core::ptr::addr_of_mut!((*ptr).tfm).write_volatile(tfm);
        core::ptr::addr_of_mut!((*ptr).req_flags).write_volatile(req_flags);
        core::ptr::addr_of_mut!((*ptr).fam).write_volatile(fam);
        core::ptr::addr_of_mut!((*ptr).dir).write_volatile(dir);
        core::ptr::addr_of_mut!((*ptr).mflags).write_volatile(mflags);
        core::ptr::addr_of_mut!((*ptr).assoclen).write_volatile(assoclen);
        core::ptr::addr_of_mut!((*ptr).authsize).write_volatile(authsize);
        // Volatile loads (same R4 rationale as `emit_tfm_edge`'s
        // name copy: the stack source may be known-zero, and plain
        // loads fuse the copy into a `memset` call).
        let mut i = 0usize;
        while i < DRV_LEN {
            let word = (drv.0.as_ptr().add(i) as *const u64).read_volatile();
            (core::ptr::addr_of_mut!((*ptr).drv).cast::<u8>().add(i) as *mut u64).write(word);
            i += 8;
        }
        // v8 pairing words (submit-only values; returns pass zeros).
        core::ptr::addr_of_mut!((*ptr).pair_cgroup).write_volatile(pair_cgroup);
        core::ptr::addr_of_mut!((*ptr).pair_start_ns).write_volatile(pair_start_ns);
        core::ptr::addr_of_mut!((*ptr).pair_tgid).write_volatile(pair_tgid);
        core::ptr::addr_of_mut!((*ptr).pair_uid).write_volatile(pair_uid);
        core::ptr::addr_of_mut!((*ptr).pair_ctx).write_volatile(pair_ctx);
        (core::ptr::addr_of_mut!((*ptr).pair_pad).cast::<u8>().add(0)).write_volatile(0);
        (core::ptr::addr_of_mut!((*ptr).pair_pad).cast::<u8>().add(1)).write_volatile(0);
        (core::ptr::addr_of_mut!((*ptr).pair_pad).cast::<u8>().add(2)).write_volatile(0);
        let mut j = 0usize;
        while j < NAME_LEN {
            let word = (alg.0.as_ptr().add(j) as *const u64).read_volatile();
            (core::ptr::addr_of_mut!((*ptr).alg).cast::<u8>().add(j) as *mut u64).write(word);
            j += 8;
        }
        (core::ptr::addr_of_mut!((*ptr).tail_pad).cast::<u8>().add(0)).write_volatile(0);
        (core::ptr::addr_of_mut!((*ptr).tail_pad).cast::<u8>().add(1)).write_volatile(0);
        (core::ptr::addr_of_mut!((*ptr).tail_pad).cast::<u8>().add(2)).write_volatile(0);
        (core::ptr::addr_of_mut!((*ptr).tail_pad).cast::<u8>().add(3)).write_volatile(0);
    }
    entry.submit(0);
}

/// Emit one transform edge record: reserve 112 bytes, fill every
/// field, submit. Reserve failure feeds `LLOSS_RESERVE` (never
/// silent). `name` copies from the caller's 8-aligned `NameSlot`
/// through volatile 8-byte loads (the stack source may be
/// known-zero — plain loads would fuse into a `memset` call, an R4
/// break) and plain 8-byte stores into the reserved record.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn emit_tfm_edge(
    site: u16,
    edge: u8,
    key: u64,
    now: u64,
    status: i32,
    aux: u32,
    aux2: u32,
    tainted: bool,
    truncated: bool,
    tfmflags_ok: bool,
    token: u64,
    name: &NameSlot,
    hook: u32,
) {
    let Some(mut entry) = LRING.reserve::<LTfm>(0) else {
        loss_inc(LLOSS_RESERVE, hook);
        return;
    };
    let slot: &mut MaybeUninit<LTfm> = &mut entry;
    let ptr = slot.as_mut_ptr();
    let mut flags: u16 = 0;
    if tainted {
        flags |= LEDGE_TAINTED;
    }
    if truncated {
        flags |= LTFM_TRUNCATED;
    }
    if tfmflags_ok {
        flags |= LTFM_TFMFLAGS_OK;
    }
    unsafe {
        core::ptr::addr_of_mut!((*ptr).magic).write(LTFM_MAGIC);
        core::ptr::addr_of_mut!((*ptr).version).write(LTFM_VERSION);
        core::ptr::addr_of_mut!((*ptr).edge).write(edge);
        core::ptr::addr_of_mut!((*ptr).site).write(site);
        core::ptr::addr_of_mut!((*ptr).flags).write(flags);
        core::ptr::addr_of_mut!((*ptr).key).write(key);
        core::ptr::addr_of_mut!((*ptr).ts_ns).write(now);
        // Volatile: the success path folds status/aux/aux2 to 0, and
        // four adjacent constant-zero stores fuse into a `memset`
        // call — an R4 break (same discipline as `emit_edge`'s aux).
        // Volatile stores never fuse; non-constant values (entry
        // type/mask, failure errno) store identically.
        core::ptr::addr_of_mut!((*ptr).status).write_volatile(status);
        core::ptr::addr_of_mut!((*ptr).aux).write_volatile(aux);
        core::ptr::addr_of_mut!((*ptr).aux2).write_volatile(aux2);
        core::ptr::addr_of_mut!((*ptr).reserved).write_volatile(0);
        core::ptr::addr_of_mut!((*ptr).token).write(token);
        let mut i = 0usize;
        while i < NAME_LEN {
            // Volatile loads: the stack source may be known-zero (the
            // failure path zeroes but never fills it), and plain
            // loads let LLVM fuse the copy into a `memset` call —
            // an R4 break. Volatile loads are opaque, so the copy
            // survives as loads + stores.
            let word = (name.0.as_ptr().add(i) as *const u64).read_volatile();
            (core::ptr::addr_of_mut!((*ptr).name).cast::<u8>().add(i) as *mut u64).write(word);
            i += 8;
        }
    }
    entry.submit(0);
}

/// Current CPU number (`bpf_get_smp_processor_id`, helper 8).
/// Re-implemented `#[inline(always)]` (same R4 rationale as
/// [`func_ret`]: the generated aya binding carries no inline
/// attribute and outlines into a call reloc).
#[inline(always)]
fn cpu_id() -> u32 {
    // SAFETY: helper with no pointer arguments (id 8, all kernels).
    unsafe {
        let fun: unsafe extern "C" fn() -> u32 = core::mem::transmute(8usize);
        fun()
    }
}

/// CPU tag width: 13 bits cover 8192 CPUs (the x86-64 `NR_CPUS`
/// ceiling); ids from higher-numbered CPUs refuse loudly rather
/// than alias.
const INVOC_CPU_BITS: u32 = 13;
/// CPUs covered by the tag (`1 << 13`).
const INVOC_CPU_MAX: u32 = 1 << INVOC_CPU_BITS;
/// Program-lane field width: 4 bits cover the 10 site-program
/// lanes (P5: op lanes 0–1, alloc-sk lane 2, T07.3/T07.4 lanes 3–6,
/// alloc-aead lane 7, AEAD op lanes 8–9).
const INVOC_LANE_BITS: u32 = 4;
/// Highest lane the field covers.
const INVOC_LANE_MAX: u32 = 1 << INVOC_LANE_BITS;
/// Lane-field shift: past the reserved bit 0 + the cpu tag.
const INVOC_LANE_SHIFT: u32 = 1 + INVOC_CPU_BITS;
/// Sequence shift: past reserved bit + cpu tag + lane field.
const INVOC_SEQ_SHIFT: u32 = 1 + INVOC_CPU_BITS + INVOC_LANE_BITS;
/// Per-program per-CPU sequence ceiling: 46 bits (ids stay in 64
/// bits with tag + lane field + reserved bit).
const INVOC_SEQ_MAX: u64 = (1 << (64 - INVOC_SEQ_SHIFT)) - 1;

/// Take the next invocation id: `(per-program per-CPU sequence <<
/// 18) | (lane << 14) | (cpu << 1)` (bit 0 reserved + always
/// clear). The sequence lane is this CPU's cell FOR THIS PROGRAM
/// (non-atomic bump, exclusive: per-CPU via `migrate_disable`,
/// per-program via the kernel per-program recursion guard, which
/// serializes each program against itself per CPU even across
/// interrupts; an NMI reentry would require the NMI path to call
/// the traced function, which no NMI path does). The cpu tag keeps
/// ids distinct across CPUs, the lane field across the site
/// programs. 0 is never issued (it means "no invocation" on
/// slotless edges). `None` = the lane is uncovered, the cpu tag
/// overflowed, the sequence saturated, or the map lookup failed —
/// the caller refuses the submit through the NOSLOT path (never a
/// wrapped/aliased id).
#[inline(always)]
fn invoc_next(lane: u32) -> Option<u64> {
    if lane >= INVOC_LANE_MAX {
        return None;
    }
    let cpu = cpu_id();
    if cpu >= INVOC_CPU_MAX {
        return None;
    }
    let slot = LCTR.get_ptr_mut(lane)?;
    // SAFETY: per-CPU per-program lane pointer from a checked
    // lookup; this program's exclusive cell on this CPU (see
    // above), so plain RMW is exact — no lost update, no reuse.
    let seq = unsafe {
        let prev = *slot;
        if prev >= INVOC_SEQ_MAX {
            return None;
        }
        *slot = prev + 1;
        prev + 1
    };
    Some((seq << INVOC_SEQ_SHIFT) | (u64::from(lane) << INVOC_LANE_SHIFT) | (u64::from(cpu) << 1))
}

/// Shared run prologue: config gate + null-key gate. Returns the
/// timestamp on success; counts the refusal class and returns `None`
/// otherwise.
#[inline(always)]
fn run_prologue(key: u64, hook: u32) -> Option<u64> {
    if !cfg_armed() {
        loss_inc(LLOSS_DISABLED, hook);
        return None;
    }
    if key == 0 {
        loss_inc(LLOSS_BADKEY, hook);
        return None;
    }
    // SAFETY: helper with no pointer arguments.
    Some(unsafe { bpf_ktime_get_ns() })
}

/// One site's session program (shared by the encrypt/decrypt
/// bodies of one family): entry run issues the invocation into the
/// cookie and emits the submit (live entry chase: transform word +
/// driver); exit run reads the cookie back and emits the return (NO
/// chase — R2: the request may be freed already after an async
/// completion, so a return without submit evidence leaves the
/// association unknown). `lane`/`site`/`sub_hook`/`ret_hook` pin the
/// caller's identity; `fam`/`aead` pin its family (the chase words
/// and the emitted family byte follow the family's `LCFG` words —
/// skcipher and AEAD programs never share chase offsets).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn site_run(
    ctx: &FEntryContext,
    lane: u32,
    site: u16,
    sub_hook: u32,
    ret_hook: u32,
    fam: u8,
    aead: bool,
) -> i32 {
    let raw = ctx.as_ptr();
    let key: u64 = ctx.arg(0);
    if session_is_return(raw) {
        // ---- exit run: pair by cookie, never by address ----
        let Some(now) = run_prologue(key, ret_hook) else {
            return 0;
        };
        // Re-fetch the cookie in this run (never stored): a zero
        // cookie means the entry run never executed (guard skip) —
        // emit TAINTED with id 0 instead of joining another call.
        // Either way the transform word is 0 and the name empty
        // (R2: no exit-side chase — taint is about the invocation,
        // and the association comes from the submit alone).
        let invoc = unsafe { *session_cookie(raw) };
        let mut slot = MaybeUninit::<NameSlot>::uninit();
        let raw_slot = slot.as_mut_ptr();
        zero_name(raw_slot);
        // SAFETY: volatile-zeroed above; exclusive stack slot.
        let empty = unsafe { &*raw_slot };
        if invoc == 0 {
            agg_inc(ret_hook);
            emit_edge(
                site,
                LEDGE_RETURN,
                key,
                now,
                0,
                true,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                empty,
                false,
                0,
                0,
                0,
                0,
                0,
                empty,
                ret_hook,
            );
            return 0;
        }
        let Some(ret) = func_ret(raw) else {
            // The call exited without a readable status: a pre-accept
            // drop (unagg'd, like BADKEY — unreadable input never
            // counts as accepted), so the FRET loss counts it and the
            // reconciliation equation is untouched.
            loss_inc(LLOSS_FRET, ret_hook);
            return 0;
        };
        agg_inc(ret_hook);
        emit_edge(
            site,
            LEDGE_RETURN,
            key,
            now,
            ret as i32,
            false,
            invoc,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            empty,
            false,
            0,
            0,
            0,
            0,
            0,
            empty,
            ret_hook,
        );
        return 0;
    }
    // ---- entry run: issue the invocation into the cookie ----
    let Some(now) = run_prologue(key, sub_hook) else {
        return 0;
    };
    agg_inc(sub_hook);
    let Some(invoc) = invoc_next(lane) else {
        // No invocation id (cpu/sequence bound or map failure): a
        // post-accept drop (agg'd — accepted-but-untransported, the
        // equation's NOSLOT term). The cookie stays zero and nothing
        // emits, so the exit run taints by construction (never a
        // wrapped id, never a phantom submit).
        loss_inc(LLOSS_NOSLOT, sub_hook);
        return 0;
    };
    unsafe {
        *session_cookie(raw) = invoc;
    }
    // Live entry chase (the request is ours for the call's duration):
    // the transform word, the request scalars (cryptlen/flags with
    // validity bits — unknown when unreadable, never fabricated;
    // AEAD submits add assoclen/authsize off the family's words),
    // and the runtime-selected driver (F05 — empty when unreadable,
    // never fabricated; clipped names flag TRUNCATED, never read
    // as complete).
    let tfm = chase_req_tfm(key, aead);
    let (cryptlen, req_flags, assoclen, authsize, mflags) = if aead {
        chase_req_meta_aead(key, tfm)
    } else {
        let (cryptlen, req_flags, mflags) = chase_req_meta(key);
        (cryptlen, req_flags, 0, 0, mflags)
    };
    let mut slot = MaybeUninit::<NameSlot>::uninit();
    let raw_slot = slot.as_mut_ptr();
    zero_name(raw_slot);
    let truncated = chase_drv_name(raw_slot, tfm, DRV_LEN, front_base_word(aead));
    // SAFETY: `chase_drv_name` keeps the slot fully initialized on
    // every path (pre-zeroed, then helper-overwritten in part).
    let drv = unsafe { &*raw_slot };
    // v8 pairing fill (entry-only, like the driver chase): the
    // algorithm name + the submit-time caller context. ALG_OK
    // requires a complete non-empty chased name (truncated or
    // empty stays unknown with the word zero); PAIR_OK requires
    // the whole entry group resolved at arm.
    let mut alg_slot = MaybeUninit::<NameSlot>::uninit();
    let raw_alg = alg_slot.as_mut_ptr();
    zero_name(raw_alg);
    let alg_truncated = chase_alg_name(raw_alg, tfm, NAME_LEN, front_base_word(aead));
    // SAFETY: `chase_alg_name` keeps the slot fully initialized.
    let alg_ok = !alg_truncated && unsafe { (*raw_alg).0[0] } != 0;
    if !alg_ok {
        // Unknown names ride zero (the twin refuses nonzero words
        // without ALG_OK) — never a clipped partial.
        zero_name(raw_alg);
    }
    // SAFETY: fully initialized on every path above.
    let alg = unsafe { &*raw_alg };
    let (pair_cgroup, pair_start_ns, pair_tgid, pair_uid, pair_ctx, pair_ok) =
        chase_entry_context();
    let mut mflags = mflags;
    if pair_ok {
        mflags |= LMETA_PAIR_OK;
    }
    if alg_ok {
        mflags |= LMETA_ALG_OK;
    }
    let dir = if site == LSITE_ENC || site == LSITE_AEAD_ENC {
        LDIR_ENC
    } else {
        LDIR_DEC
    };
    emit_edge(
        site,
        LEDGE_SUBMIT,
        key,
        now,
        0,
        false,
        invoc,
        tfm,
        cryptlen,
        req_flags,
        fam,
        dir,
        mflags,
        assoclen,
        authsize,
        drv,
        truncated,
        pair_cgroup,
        pair_start_ns,
        pair_tgid,
        pair_uid,
        pair_ctx,
        alg,
        sub_hook,
    );
    0
}

/// Shared run prologue for the transform programs (alloc AND
/// destroy): the config gate plus the timestamp. Unlike
/// [`run_prologue`] there is no null-key gate: a null/unreadable
/// name admits as empty/unknown (the attempt token, not the name,
/// is the pairing key), and a null/ERR destroy `mem` emits as a
/// classified no-op release (observed, never dropped).
#[inline(always)]
fn alloc_prologue(hook: u32) -> Option<u64> {
    if !cfg_armed() {
        loss_inc(LLOSS_DISABLED, hook);
        return None;
    }
    // SAFETY: helper with no pointer arguments.
    Some(unsafe { bpf_ktime_get_ns() })
}

/// The allocation session program (shared by the skcipher/AEAD
/// alloc bodies): entry run mints the attempt token into the cookie
/// and emits the submit (requested name + type + mask); exit run
/// classifies the return BEFORE dereference and emits the return
/// (frontend pointer + resolved driver name on success, errno +
/// empty name on ERR_PTR failure). A zero cookie (skipped entry)
/// emits TAINTED with token 0 and the real classification —
/// twin-valid shapes the tracker refuses quietly, so an unpaired
/// exit disturbs no outstanding attempt. `site`/`lane`/`sub`/`ret`
/// pin the caller's identity; `aead` selects the family's
/// frontend-base word for the success driver chase.
#[inline(always)]
fn alloc_run(ctx: &FEntryContext, site: u16, lane: u32, sub: u32, ret: u32, aead: bool) -> i32 {
    let raw = ctx.as_ptr();
    if session_is_return(raw) {
        // ---- exit run: classify, then pair by cookie ----
        let Some(now) = alloc_prologue(ret) else {
            return 0;
        };
        let Some(retval) = func_ret(raw) else {
            loss_inc(LLOSS_FRET, ret);
            return 0;
        };
        // Re-fetch the cookie in this run (never stored).
        let token = unsafe { *session_cookie(raw) };
        if retval == 0 {
            // Neither success-ptr nor ERR_PTR: unclassifiable (no
            // honest kernel produces it) — a pre-accept drop
            // (unagg'd, like BADKEY), never a fabricated errno.
            loss_inc(LLOSS_FRET, ret);
            return 0;
        }
        agg_inc(ret);
        if retval >= ERR_PTR_MIN {
            // ERR_PTR failure: errno status, zero key, zeroed name —
            // classified, never dereferenced, never chased.
            let mut slot = MaybeUninit::<NameSlot>::uninit();
            // The pointer stays typed as *mut NameSlot, so word
            // accesses keep their 8-alignment by construction (D2).
            let raw_slot = slot.as_mut_ptr();
            zero_name(raw_slot);
            // SAFETY: volatile-zeroed above; exclusive stack slot.
            let name = unsafe { &*raw_slot };
            emit_tfm_edge(
                site,
                LEDGE_RETURN,
                0,
                now,
                retval as i32,
                0,
                0,
                token == 0,
                false,
                false,
                token,
                name,
                ret,
            );
            return 0;
        }
        // Success: frontend pointer + resolved driver name (an
        // unreadable chase admits as empty/unknown).
        let mut slot = MaybeUninit::<NameSlot>::uninit();
        // The pointer stays typed as *mut NameSlot, so word
        // accesses keep their 8-alignment by construction (D2).
        let raw_slot = slot.as_mut_ptr();
        let base_off = front_base_word(aead);
        let truncated = chase_drv_name(raw_slot, retval, NAME_LEN, base_off);
        // P1: allocation-time flags snapshot (landed read only —
        // `(0, false)` renders unknown host-side, never a
        // fabricated zero). P4: fresh lifetime enters the
        // presence map at NONE (reuse overwrites afresh).
        let (tflags_word, tflags_ok) = chase_tfm_flags(retval, base_off);
        setkey_put(retval, KSETKEY_NONE);
        // SAFETY: `chase_drv_name` leaves the slot fully initialized
        // on every path (zeroed, then helper-overwritten in part).
        let name = unsafe { &*raw_slot };
        emit_tfm_edge(
            site,
            LEDGE_RETURN,
            retval,
            now,
            0,
            tflags_word,
            0,
            token == 0,
            truncated,
            tflags_ok,
            token,
            name,
            ret,
        );
        return 0;
    }
    // ---- entry run: mint the token, copy the request ----
    let Some(now) = alloc_prologue(sub) else {
        return 0;
    };
    agg_inc(sub);
    let Some(token) = invoc_next(lane) else {
        // No attempt token: post-accept drop (agg'd NOSLOT — the
        // cookie stays zero and nothing emits, so the exit taints
        // by construction, exactly like the op path).
        loss_inc(LLOSS_NOSLOT, sub);
        return 0;
    };
    unsafe {
        *session_cookie(raw) = token;
    }
    let mut slot = MaybeUninit::<NameSlot>::uninit();
    // The pointer stays typed as *mut NameSlot, so word
    // accesses keep their 8-alignment by construction (D2).
    let raw_slot = slot.as_mut_ptr();
    zero_name(raw_slot);
    let truncated = copy_name(raw_slot, ctx.arg(0), NAME_LEN);
    // SAFETY: volatile-zeroed above; `copy_name` keeps the slot
    // fully initialized on every path (zeroed, then
    // helper-overwritten in part).
    let name = unsafe { &*raw_slot };
    emit_tfm_edge(
        site,
        LEDGE_SUBMIT,
        0,
        now,
        0,
        ctx.arg::<u64>(1) as u32,
        ctx.arg::<u64>(2) as u32,
        false,
        truncated,
        false,
        token,
        name,
        sub,
    );
    0
}

/// The `crypto_destroy_tfm` session program (T07.3): entry run
/// mints the attempt token into the cookie and emits the submit
/// (frontend `mem` + refcount value/observed); exit run emits the
/// bare return (token only — the call returns void, so NO status
/// read and NO arg re-read: reading either would emit garbage as
/// truth; the token joins to the parked entry, same discipline as
/// alloc returns not repeating names). A zero cookie (skipped
/// entry) emits TAINTED with token 0 and the exit taints by
/// construction, exactly like the alloc path.
#[inline(always)]
fn destroy_run(ctx: &FEntryContext) -> i32 {
    let raw = ctx.as_ptr();
    if session_is_return(raw) {
        // ---- exit run: complete by cookie ----
        let Some(now) = alloc_prologue(LAGG_DESTROY_RET) else {
            return 0;
        };
        let token = unsafe { *session_cookie(raw) };
        agg_inc(LAGG_DESTROY_RET);
        let mut slot = MaybeUninit::<NameSlot>::uninit();
        // The pointer stays typed as *mut NameSlot, so word
        // accesses keep their 8-alignment by construction (D2).
        let raw_slot = slot.as_mut_ptr();
        zero_name(raw_slot);
        // SAFETY: volatile-zeroed above; exclusive stack slot.
        let name = unsafe { &*raw_slot };
        emit_tfm_edge(
            LTFM_SITE_DESTROY,
            LEDGE_RETURN,
            0,
            now,
            0,
            0,
            0,
            token == 0,
            false,
            false,
            token,
            name,
            LAGG_DESTROY_RET,
        );
        return 0;
    }
    // ---- entry run: mint the token, snapshot base + refcount ----
    let Some(now) = alloc_prologue(LAGG_DESTROY_SUB) else {
        return 0;
    };
    agg_inc(LAGG_DESTROY_SUB);
    let Some(token) = invoc_next(LCTR_DESTROY) else {
        // No attempt token: post-accept drop (agg'd NOSLOT — the
        // cookie stays zero and nothing emits, so the exit taints
        // by construction, exactly like the alloc path).
        loss_inc(LLOSS_NOSLOT, LAGG_DESTROY_SUB);
        return 0;
    };
    unsafe {
        *session_cookie(raw) = token;
    }
    let mem: u64 = ctx.arg(0);
    let tfm: u64 = ctx.arg(1);
    // T07-03: the wire key is arg1 — the canonical `crypto_tfm` base
    // for EVERY family (destroy's contract, not the skcipher-only
    // frontend offset — a shash destroy can no longer misjoin
    // through a wrong word). A null/ERR `mem` kernel-returns-early,
    // so it emits as the null key (userspace no-op, exactly as
    // before — the noop verdict keys on `mem`, never on the base).
    let key = if mem == 0 || mem >= ERR_PTR_MIN {
        0
    } else {
        tfm
    };
    let (refcnt, observed) = read_refcnt(tfm);
    // P4: a destroy entry ends the frontend's presence-map
    // lifetime (a miss — pre-attach transform — is inventory,
    // never pressure).
    if mem != 0 && mem < ERR_PTR_MIN {
        let _ = KSETKEY.remove(mem);
    }
    let mut slot = MaybeUninit::<NameSlot>::uninit();
    // The pointer stays typed as *mut NameSlot, so word
    // accesses keep their 8-alignment by construction (D2).
    let raw_slot = slot.as_mut_ptr();
    zero_name(raw_slot);
    // SAFETY: volatile-zeroed above; exclusive stack slot.
    let name = unsafe { &*raw_slot };
    emit_tfm_edge(
        LTFM_SITE_DESTROY,
        LEDGE_SUBMIT,
        key,
        now,
        0,
        refcnt,
        observed,
        false,
        false,
        false,
        token,
        name,
        LAGG_DESTROY_SUB,
    );
    0
}

/// The configuration session program (T07.4), parametrized by
/// site, token lane, agg lanes, and the length-argument index
/// (`len_arg`: 2 for the setkey sites' `keylen`, 1 for
/// setauthsize's `authsize`): entry run mints the attempt token
/// into the cookie and emits the submit (frontend arg0 + scalar
/// length); exit run reads the errno return and emits the return
/// (errno + token; every other word zero). ZERO pointer
/// dereferences on this path — every word is an argument register
/// or the return register; the key buffer (setkey arg1) is not
/// named in any read. A zero cookie (skipped entry) emits TAINTED
/// with token 0 and the real errno — twin-valid shapes the
/// tracker refuses quietly, so an unpaired exit disturbs no
/// outstanding attempt.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn config_run(
    ctx: &FEntryContext,
    site: u16,
    lane: u32,
    sub: u32,
    ret: u32,
    len_arg: usize,
) -> i32 {
    let raw = ctx.as_ptr();
    if session_is_return(raw) {
        // ---- exit run: errno, then pair by cookie ----
        let Some(now) = alloc_prologue(ret) else {
            return 0;
        };
        let token = unsafe { *session_cookie(raw) };
        let Some(errno) = func_ret(raw) else {
            loss_inc(LLOSS_FRET, ret);
            // The parked frontend goes too: nothing else removes it.
            let _ = KTOK.remove(token);
            return 0;
        };
        // The function returns an int; the upper half is not defined.
        let errno = errno as i32;
        agg_inc(ret);
        let mut slot = MaybeUninit::<NameSlot>::uninit();
        // The pointer stays typed as *mut NameSlot, so word
        // accesses keep their 8-alignment by construction (D2).
        let raw_slot = slot.as_mut_ptr();
        zero_name(raw_slot);
        // SAFETY: volatile-zeroed above; exclusive stack slot.
        let name = unsafe { &*raw_slot };
        // P4 presence map (setkey sites only): the frontend rides
        // the entry's KTOK scratch — exit arg registers are never
        // re-read (the destroy-run discipline). A token miss
        // (entry insert refused or never ran) counts pressure;
        // the ring edge still carries the outcome host-side.
        if (site == LTFM_SITE_SETKEY_SK || site == LTFM_SITE_SETKEY_AEAD) && token != 0 {
            // SAFETY: `get_ptr` returns the live element slot or
            // null; the value copies out BEFORE the remove (the
            // copy is the only read of the slot).
            let frontend = KTOK.get_ptr(token).map(|slot| unsafe { *slot });
            let _ = KTOK.remove(token);
            match frontend {
                Some(front) if front != 0 => {
                    // SAFETY: same slot discipline as above —
                    // copy out, then fold + write back.
                    let prev = KSETKEY.get_ptr(front).map_or(0, |slot| unsafe { *slot });
                    setkey_put(front, setkey_map_next(prev, errno == 0));
                }
                _ => setk_loss_inc(1),
            }
        }
        emit_tfm_edge(
            site,
            LEDGE_RETURN,
            0,
            now,
            errno,
            0,
            0,
            token == 0,
            false,
            false,
            token,
            name,
            ret,
        );
        return 0;
    }
    // ---- entry run: mint the token, snapshot frontend + length ----
    let Some(now) = alloc_prologue(sub) else {
        return 0;
    };
    agg_inc(sub);
    let Some(token) = invoc_next(lane) else {
        // No attempt token: post-accept drop (agg'd NOSLOT — the
        // cookie stays zero and nothing emits, so the exit taints
        // by construction, exactly like the alloc path).
        loss_inc(LLOSS_NOSLOT, sub);
        return 0;
    };
    unsafe {
        *session_cookie(raw) = token;
    }
    let tfm: u64 = ctx.arg(0);
    let len: u64 = ctx.arg(len_arg);
    // P4: park the frontend under the attempt token for the exit
    // run's presence fold (setkey sites only — setauthsize never
    // moves presence). A refused insert counts pressure; the
    // exit then misses and counts again — both loud.
    if (site == LTFM_SITE_SETKEY_SK || site == LTFM_SITE_SETKEY_AEAD)
        && KTOK.insert(token, tfm, 0).is_err()
    {
        setk_loss_inc(1);
    }
    let mut slot = MaybeUninit::<NameSlot>::uninit();
    // The pointer stays typed as *mut NameSlot, so word
    // accesses keep their 8-alignment by construction (D2).
    let raw_slot = slot.as_mut_ptr();
    zero_name(raw_slot);
    // SAFETY: volatile-zeroed above; exclusive stack slot.
    let name = unsafe { &*raw_slot };
    emit_tfm_edge(
        site,
        LEDGE_SUBMIT,
        tfm,
        now,
        0,
        len as u32,
        0,
        false,
        false,
        false,
        token,
        name,
        sub,
    );
    0
}

// ---------------------------------------------------------------------------
// Programs (one fsession link per site; section names pinned by the manifest)
// ---------------------------------------------------------------------------

/// `crypto_skcipher_encrypt(req)` session: submit at entry, paired
/// return at exit, joined by the kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_skcipher_encrypt")]
pub fn lc_enc(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    site_run(
        &ctx,
        LCTR_ENC,
        LSITE_ENC,
        LAGG_ENC_SUB,
        LAGG_ENC_RET,
        LFAM_SK,
        false,
    )
}

/// `crypto_skcipher_decrypt(req)` session: submit at entry, paired
/// return at exit, joined by the kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_skcipher_decrypt")]
pub fn lc_dec(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    site_run(
        &ctx,
        LCTR_DEC,
        LSITE_DEC,
        LAGG_DEC_SUB,
        LAGG_DEC_RET,
        LFAM_SK,
        false,
    )
}

/// `crypto_aead_encrypt(req)` session (P5): submit at entry (AEAD
/// chase words + AEAD family byte), paired return at exit, joined by
/// the kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_aead_encrypt")]
pub fn lc_aead_enc(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    site_run(
        &ctx,
        LCTR_AEADENC,
        LSITE_AEAD_ENC,
        LAGG_AEADENC_SUB,
        LAGG_AEADENC_RET,
        LFAM_AEAD,
        true,
    )
}

/// `crypto_aead_decrypt(req)` session (P5): submit at entry (AEAD
/// chase words + AEAD family byte), paired return at exit, joined by
/// the kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_aead_decrypt")]
pub fn lc_aead_dec(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    site_run(
        &ctx,
        LCTR_AEADDEC,
        LSITE_AEAD_DEC,
        LAGG_AEADDEC_SUB,
        LAGG_AEADDEC_RET,
        LFAM_AEAD,
        true,
    )
}

/// `crypto_alloc_skcipher(alg_name, type, mask)` session: submit at
/// entry (requested name + type + mask + fresh attempt token),
/// classified return at exit (frontend pointer + driver name, or
/// errno), joined by the kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_alloc_skcipher")]
pub fn lc_alloc(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    alloc_run(
        &ctx,
        LTFM_SITE_ALLOC_SK,
        LCTR_ALLOCSK,
        LAGG_ALLOCSK_SUB,
        LAGG_ALLOCSK_RET,
        false,
    )
}

/// `crypto_alloc_aead(alg_name, type, mask)` session (P5): submit at
/// entry (requested name + type + mask + fresh attempt token),
/// classified return at exit (AEAD frontend pointer + driver name
/// chased through the AEAD base word, or errno), joined by the
/// kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_alloc_aead")]
pub fn lc_alloc_aead(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    alloc_run(
        &ctx,
        LTFM_SITE_ALLOC_AEAD,
        LCTR_ALLOCAEAD,
        LAGG_ALLOCAEAD_SUB,
        LAGG_ALLOCAEAD_RET,
        true,
    )
}

/// `crypto_destroy_tfm(mem, tfm)` session: submit at entry
/// (frontend + refcount snapshot + fresh attempt token), bare
/// return at exit (token only — void call), joined by the
/// kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_destroy_tfm")]
pub fn lc_destroy(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    destroy_run(&ctx)
}

/// `crypto_skcipher_setkey(tfm, key, keylen)` session: submit at
/// entry (frontend + key LENGTH + fresh attempt token — the key
/// buffer is never read), errno return at exit, joined by the
/// kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_skcipher_setkey")]
pub fn lc_setkey_sk(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    config_run(
        &ctx,
        LTFM_SITE_SETKEY_SK,
        LCTR_SETKEYSK,
        LAGG_SETKEYSK_SUB,
        LAGG_SETKEYSK_RET,
        2,
    )
}

/// `crypto_aead_setauthsize(tfm, authsize)` session: submit at
/// entry (frontend + authsize + fresh attempt token), errno
/// return at exit, joined by the kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_aead_setauthsize")]
pub fn lc_setauthsize(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    config_run(
        &ctx,
        LTFM_SITE_SETAUTHSIZE,
        LCTR_SETAUTH,
        LAGG_SETAUTH_SUB,
        LAGG_SETAUTH_RET,
        1,
    )
}

/// `crypto_aead_setkey(tfm, key, keylen)` session: submit at entry
/// (frontend + key LENGTH + fresh attempt token — the key buffer
/// is never read), errno return at exit, joined by the
/// kernel-zeroed cookie.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fsession/crypto_aead_setkey")]
pub fn lc_setkey_aead(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    config_run(
        &ctx,
        LTFM_SITE_SETKEY_AEAD,
        LCTR_SETKEYAEAD,
        LAGG_SETKEYAEAD_SUB,
        LAGG_SETKEYAEAD_RET,
        2,
    )
}

/// Fixture `op->req` words (`LCFG` words 48/52 — volatile reads,
/// copied once like [`chase_offsets`]): the BTF-resolved member
/// offset plus the T08-`refcnt_present`-style presence word. Only
/// read on armed runs (the fixture prologue gates first).
#[inline(always)]
fn op_words() -> (u32, u32) {
    let Some(cfg) = LCFG.get(0) else {
        return (0, 0);
    };
    let off = unsafe { core::ptr::addr_of!(cfg.op_req_off).read_volatile() };
    let present = unsafe { core::ptr::addr_of!(cfg.op_req_present).read_volatile() };
    (off, present)
}

/// Emit one callback half: prologue-gated (disarmed → DISABLED, null
/// key → BADKEY, both pre-accept), accepted, then the 112-byte
/// record with key + status + ts only (`invoc` 0 — names no fsession
/// invocation; zero metadata/`tfm`/`drv` — the submit owns those
/// facts; `flags` 0 — callbacks never taint). Reserve failure feeds
/// `LLOSS_RESERVE` via the shared emitter (never silent).
#[inline(always)]
fn cb_emit(key: u64, err: i32, site: u16, hook: u32) {
    let Some(now) = run_prologue(key, hook) else {
        return;
    };
    agg_inc(hook);
    let mut slot = MaybeUninit::<NameSlot>::uninit();
    let raw_slot = slot.as_mut_ptr();
    zero_name(raw_slot);
    // SAFETY: volatile-zeroed above; exclusive stack slot.
    let empty = unsafe { &*raw_slot };
    emit_edge(
        site,
        LEDGE_CALLBACK,
        key,
        now,
        err,
        false,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        empty,
        false,
        0,
        0,
        0,
        0,
        0,
        empty,
        hook,
    );
}

/// `cryptd_skcipher_complete(req, err, complete)` (module `cryptd`,
/// P4 real path): arg0 IS the submit-time `struct skcipher_request *`
/// (enqueue sets `req->base.data = req`; the worker's complete call
/// reaches here with the original pointer — audit note §3.1), arg1
/// the native terminal status (`-EINPROGRESS` = backlog progress,
/// re-armed by cryptd itself — never terminal). Plain `fentry`: no
/// session cookie exists for callbacks (the adapter joins by key),
/// no return run (nothing to pair), no LCTR mint. Cross-CPU vs the
/// submitter by construction (cryptd workqueue context).
#[unsafe(no_mangle)]
#[unsafe(link_section = "fentry/cryptd_skcipher_complete")]
pub fn lc_cb_cryptd(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    let req: u64 = ctx.arg(0);
    // Low 32 bits are the `int` whatever the caller extension did
    // (same truncation as the fsession exit run's `ret as i32`).
    let err_raw: u64 = ctx.arg(1);
    let err: i32 = err_raw as i32;
    cb_emit(req, err, LSITE_CB_CRYPTD, LAGG_CB_CRYPTD);
    0
}

/// `kxc_complete(op, err)` (module `kcrypto_fixture`, P4
/// deterministic control): arg0 is the consumer's `struct kxc_op *`,
/// and `op->req` (chased here at the arm-resolved `op_req_off`) is
/// the submit-time request. The presence word gates the chase:
/// fixture absent at arm → every firing drops pre-accept to
/// `LLOSS_DISABLED` (counted, never chased); present-but-stale
/// offsets refuse the arm instead (fail-closed twin drift — the BPF
/// never validates what the arm refused to resolve).
#[unsafe(no_mangle)]
#[unsafe(link_section = "fentry/kxc_complete")]
pub fn lc_cb_kxc(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    if !cfg_armed() {
        loss_inc(LLOSS_DISABLED, LAGG_CB_KXC);
        return 0;
    }
    let op: u64 = ctx.arg(0);
    // Low 32 bits are the `int` (same truncation as above).
    let err_raw: u64 = ctx.arg(1);
    let err: i32 = err_raw as i32;
    let (off, present) = op_words();
    if present != 1 {
        loss_inc(LLOSS_DISABLED, LAGG_CB_KXC);
        return 0;
    }
    if op == 0 {
        loss_inc(LLOSS_BADKEY, LAGG_CB_KXC);
        return 0;
    }
    let Some(at) = op.checked_add(u64::from(off)) else {
        loss_inc(LLOSS_BADKEY, LAGG_CB_KXC);
        return 0;
    };
    let mut req: u64 = 0;
    if !probe_read(core::ptr::addr_of_mut!(req).cast(), 8, at as *const c_void) || req == 0 {
        // Unreadable/null request link: unusable key input
        // (BADKEY extended — pre-accept, unagg'd, like FRET:
        // unreadable input never counts as accepted).
        loss_inc(LLOSS_BADKEY, LAGG_CB_KXC);
        return 0;
    }
    cb_emit(req, err, LSITE_CB_KXC, LAGG_CB_KXC);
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

/// Kernel license marker: this object is GPL-2.0-only BPF (kfunc
/// calls require a GPL-compatible license).
#[unsafe(link_section = "license")]
#[used]
static LICENSE: [u8; 4] = *b"GPL\0";
