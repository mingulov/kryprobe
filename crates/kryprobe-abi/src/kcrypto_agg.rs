// SPDX-License-Identifier: GPL-3.0-or-later
//! kcrypto aggregate wire layouts (K1 Task 2): userspace mirrors of the
//! BPF-side structs.
//!
//! Twin: `crates/bpf-kcrypto/src/bin/kcrypto.rs` (the BPF sensor owns the
//! originals; this module mirrors field order, sizes, enum values, and
//! the identity hash byte-for-byte). The twin direction is deliberate
//! (Task-2 brief): the BPF crate is a separate workspace, so sharing is
//! replaced by duplication + backstops — the layout pins in
//! `crates/kryprobe-abi/tests/kcrypto_layout.rs` and the privileged
//! exactness suite `crates/kryprobe-privilege/tests/kcrypto_agg.rs`
//! (ring→map hash join + fold invariants) fail on any drift.
//!
//! `no_std` (`core`-only): integers are native little-endian on the
//! supported x86-64 target (same assumption as [`crate::SpineEvent`]).

// ---------------------------------------------------------------------------
// Enum values (twinned in kcrypto.rs; pinned by kcrypto_layout.rs)
// ---------------------------------------------------------------------------

/// Algorithm family `KAgg.fam`: alloc/destroy carry no resolved family.
pub const KFAM_ANY: u8 = 0;
/// Algorithm family: skcipher (`crypto_skcipher_*`).
pub const KFAM_SK: u8 = 1;
/// Algorithm family: AEAD (`crypto_aead_*`).
pub const KFAM_AEAD: u8 = 2;
/// Algorithm family: async hash (`crypto_ahash_digest`).
pub const KFAM_AHASH: u8 = 3;
/// Algorithm family: sync hash (`crypto_shash_digest`/`crypto_shash_finup`).
pub const KFAM_SHASH: u8 = 4;
/// Algorithm family: asymmetric cipher (`crypto_akcipher_sync_*`;
/// D3 M4 route hooks, attach-if-present).
pub const KFAM_AKCIPHER: u8 = 5;
/// Algorithm family: RNG reseed (`crypto_rng_reset`; v0.5.0 Issue 5
/// route hook, attach-if-present).
pub const KFAM_RNG: u8 = 6;

/// Operation `KAgg.op`: `crypto_alloc_tfm_node`.
pub const KOP_ALLOC: u8 = 1;
/// Operation: `crypto_destroy_tfm`.
pub const KOP_DESTROY: u8 = 2;
/// Operation: skcipher/AEAD/akcipher encrypt.
pub const KOP_ENC: u8 = 3;
/// Operation: skcipher/AEAD/akcipher decrypt.
pub const KOP_DEC: u8 = 4;
/// Operation: ahash/shash digest.
pub const KOP_DIGEST: u8 = 5;
/// Operation: ahash/shash finup.
pub const KOP_FINUP: u8 = 6;
/// Operation: shash update (`crypto_shash_update`; the ahash
/// counterpart is a static inline and unhookable — its shash-backed
/// leg lands here).
pub const KOP_UPDATE: u8 = 7;
/// Operation: ahash/shash final.
pub const KOP_FINAL: u8 = 8;
/// Operation: ahash init (`crypto_ahash_init`; per-request setup).
pub const KOP_INIT: u8 = 9;
/// Identity-hash domain tag: setkey state (v0.5.0 P2). Never carried
/// by a `KAGG` row (setkey emits none); exists only inside
/// [`setkey_ident_hash`] so `KKEYLEN` keys can neither collide with an
/// op identity nor leak one row's result/context into another's key
/// length.
pub const KOP_SETKEY: u8 = 10;
/// Operation: RNG reseed (`crypto_rng_reset`; v0.5.0 Issue 5 route
/// hook — reset rows carry it, unlike the setkey domain tag).
pub const KOP_RESET: u8 = 11;

/// Result `KAgg.res`: return 0 (or a valid pointer on the alloc path).
pub const KRES_OK: u8 = 0;
/// Result: negative return other than the queued pair (alloc: `ERR_PTR`).
pub const KRES_ERR: u8 = 1;
/// Result: `-EINPROGRESS`/`-EBUSY` return (async-queued).
pub const KRES_QUEUED: u8 = 2;
/// Result: unobservable — void-return `crypto_destroy_tfm` only. Rows
/// with this `res` carry `calls` but no `ok`/`errors`/`queued` count
/// (there is no return value to classify).
pub const KRES_UNOBSERVED: u8 = 3;

// NOTE (tier-2 C3 license MAJOR): the shared verdict decisions
// (`classify_sync_ret`, `nbytes_for_res`, `kerr_for_res`) lived
// here until the C3 round — they now live in the GPL-2.0-only
// `kryprobe-bpf-shared` crate (owner-approved option A), because
// the GPL-2.0-only BPF objects inline them and v2-only/v3 are
// incompatible. This module keeps the canonical `KRES_*` host
// defs (twinned there, value-pinned there).

/// Context `KAgg.ctx`: process context (no `PF_KTHREAD` on current).
pub const KCTX_PROC: u8 = 0;
/// Context: kernel thread (`task_struct.flags & PF_KTHREAD`).
pub const KCTX_KTHREAD: u8 = 1;
/// Context: softirq, for example the work for received packets. The task that
/// seems to run has only been interrupted, so the row names no process
/// (tgid 0), no user ([`NO_USER`]) and no cgroup (0).
pub const KCTX_SOFTIRQ: u8 = 2;
/// User of a call that belongs to no process: the kernel's own "no user".
pub const NO_USER: u32 = u32::MAX;
/// Context: unknown — `bpf_get_current_task` failed (essentially never;
/// the read has no realistic failure mode, so the privileged suite does
/// not zero-pin this bucket, it just folds it into the totals).
pub const KCTX_UNKNOWN: u8 = 3;

// ---------------------------------------------------------------------------
// Per-program lanes (twinned in kcrypto.rs; pinned by kprog_lanes.rs)
// ---------------------------------------------------------------------------

/// fexit program ordinals (ADR-0013): index into the per-program lanes
/// of `KTOT`, `KCTLCOUNT`, `KCTX_DROPS`, `KATTRLOSS`, `KQSKIP`
/// (slot = ordinal) and `KDROPS` (slot = ordinal ×
/// [`KDROPS_SITES_PER_PROG`] + site).
/// Declaration order in `kcrypto.rs`; the trampoline guard serializes
/// each program against itself per CPU, so disjoint slots restore
/// exactness without BPF atomic RMW.
pub const KPROG_ALLOC: u32 = 0;
/// `crypto_destroy_tfm` exit (fence-only: touches no data lane, but
/// keeps its ordinal so slot math stays uniform).
pub const KPROG_DESTROY: u32 = 1;
/// `crypto_skcipher_encrypt` exit.
pub const KPROG_SKENC: u32 = 2;
/// `crypto_skcipher_decrypt` exit.
pub const KPROG_SKDEC: u32 = 3;
/// `crypto_aead_encrypt` exit.
pub const KPROG_AEADENC: u32 = 4;
/// `crypto_aead_decrypt` exit.
pub const KPROG_AEADDEC: u32 = 5;
/// `crypto_ahash_digest` exit.
pub const KPROG_AHASH: u32 = 6;
/// `crypto_shash_digest` exit.
pub const KPROG_SHASH: u32 = 7;
/// `crypto_shash_finup` exit.
pub const KPROG_FINUP: u32 = 8;
/// `crypto_ahash_final` exit (route hook: attach-if-present, since
/// the out-of-line function is absent on some kernels).
pub const KPROG_AHASHFINAL: u32 = 9;
/// `crypto_ahash_finup` exit (route hook).
pub const KPROG_AHASHFINUP: u32 = 10;
/// `crypto_ahash_init` exit (route hook).
pub const KPROG_AHASHINIT: u32 = 11;
/// `crypto_shash_update` exit (route hook).
pub const KPROG_SHASHUPDATE: u32 = 12;
/// `crypto_shash_final` exit (route hook).
pub const KPROG_SHASHFINAL: u32 = 13;
/// `crypto_ahash_update` exit (route hook: out-of-line on 6.12+,
/// static inline on 5.14 where it stays `Missing`).
pub const KPROG_AHASHUPDATE: u32 = 14;
/// `crypto_akcipher_sync_encrypt` exit (route hook: out-of-line on
/// 6.12+, absent on 5.14 where it stays `Missing`).
pub const KPROG_AKCIPHERENC: u32 = 15;
/// `crypto_akcipher_sync_decrypt` exit (route hook: same
/// presence as its encrypt twin).
pub const KPROG_AKCIPHERDEC: u32 = 16;
/// `crypto_skcipher_setkey` exit (v0.5.0 P2: scalar key-length capture;
/// emits no aggregate row — state lands in `KKEYLEN` only).
pub const KPROG_SETKEY_SK: u32 = 17;
/// `crypto_aead_setkey` exit (v0.5.0 P2: same discipline as its
/// skcipher twin).
pub const KPROG_SETKEY_AEAD: u32 = 18;
/// `crypto_aead_encrypt` exit, lengths twin (v0.5.0 P3: folds the
/// observation's AEAD lengths into the row the main leg owns — own
/// 512B frame, own `_len`-suffixed section — same-named link
/// sections merge, so sharing the main leg's section is impossible).
pub const KPROG_AEADENC_LEN: u32 = 19;
/// `crypto_aead_decrypt` exit, lengths twin (v0.5.0 P3: same
/// discipline as its encrypt twin).
pub const KPROG_AEADDEC_LEN: u32 = 20;
/// `crypto_rng_reset` exit (v0.5.0 Issue 5 route hook:
/// attach-if-present, gated on the proven `crypto_rng.base`
/// first-member link).
pub const KPROG_RNGRESET: u32 = 21;
/// `crypto_shash_tfm_digest` exit (route hook).
pub const KPROG_TFMDIGEST: u32 = 22;
/// `crypto_shash_setkey` exit (route hook): the length of the key only.
pub const KPROG_SETKEY_SHASH: u32 = 23;
/// `crypto_ahash_setkey` exit (route hook): the length of the key only.
pub const KPROG_SETKEY_AHASH: u32 = 24;
/// All functions of the crypto library.
pub const KPROG_LIBRARY: u32 = 25;
/// Program count: sizes every per-program lane map.
pub const N_KPROGS: u32 = 26;

/// `KTOT` slots: one [`VAgg`] lane per program (was 1 shared slot —
/// cross-program interleavings on one CPU lost increments).
pub const KTOT_SLOTS: u32 = N_KPROGS;
/// `KDROPS` sites per program (the 8 `KDROP_SITES` positions).
pub const KDROPS_SITES_PER_PROG: u32 = 8;
/// `KDROPS` slots: per-program × per-site (was 8 shared sites).
pub const KDROPS_SLOTS: u32 = N_KPROGS * KDROPS_SITES_PER_PROG;

/// Ring kind `KCtl.kind`: first-seen identity (references `KAGG` by hash).
pub const KCTL_IDENT: u8 = 1;
/// Ring kind: config generation change. RESERVED, never emitted
/// (`KConfig` carries no generation field; a generation would need one).
pub const KCTL_GENCHANGE: u8 = 2;
/// Ring kind: ring-loss gap marker. RESERVED, never emitted (`KCtl`
/// carries no sequence number; reserve failures instead saturate the
/// [`KIDN_DROPS`] counter so no loss is silent).
pub const KCTL_GAP: u8 = 3;
/// Ring kind: `KAGG` insert failed (map full), first per identity
/// (KIDN-gated); a full `KIDN` stays silent per C9 — observe via
/// `KTOT`-gap + `KIDN` dump; totals preserved.
pub const KCTL_OVERFLOW: u8 = 4;
/// Ring kind: periodic health. RESERVED, never emitted from BPF
/// (userspace-synthesized; the fast path stays control-event-only).
pub const KCTL_HEALTH: u8 = 5;

/// Reserved `KIDN` key: ring-reserve-failure counter (saturating `u8`).
/// A real identity hash colliding here (2^-64) would miscount, never
/// corrupt (the value only ever saturates upward).
pub const KIDN_DROPS: u64 = u64::MAX;

/// Rows of the tables with one row for each algorithm, driver, operation,
/// result and context (`KAGG`, `KIDN`, `KERR`, `KPARAMS`, `KCTXOVF`) or for
/// some of these (`KKEYLEN`). A RHEL 10 boot in FIPS mode, with the
/// kernel's self-tests, needs 464.
pub const KAGG_MAX_ENTRIES: u32 = 1024;

/// `KATTRLOSS` slots: one per fexit program ordinal (F02/BPF2 —
/// the K5 attribution-insert-failure flag lives in its own
/// `PerCpuArray<u64>` instead of a lazily inserted `KIDN` marker, so a
/// full identity gate can no longer hide caller-map insertion loss).
/// Insert failures ONLY (tier-2 C5 reverted the C4 widening:
/// queued chase-skips ride the separate exact [`KQSKIP_SLOTS`]
/// counter — an omission attempts no insertion).
/// Disjoint per-program lanes (ADR-0013, same argument as
/// `KCTX_DROPS`): the trampoline guard serializes each program
/// against itself per CPU, so no BPF atomic RMW is needed.
pub const KATTRLOSS_SLOTS: u32 = N_KPROGS;

/// `KATTRLOSS` saturation cap: every BPF lane increment saturates
/// here and the host CPU x program fold saturates here too. The folded
/// `who_drops` diagnostic is a 0..=255 flag (nonzero = caller loss
/// occurred), NEVER an exact lost-call count. Separate from
/// [`KIDN_DROPS`] so ring loss and attribution loss stay distinguishable.
pub const KATTRLOSS_CAP: u64 = 255;

/// Fold `KATTRLOSS` lane values (CPU x program slots, each already
/// BPF-capped at [`KATTRLOSS_CAP`]) into the `who_drops` diagnostic:
/// saturating accumulation capped at [`KATTRLOSS_CAP`]. Pure (the BPF
/// lane increment and the host reader both mirror this cap): unittests
/// drive it directly, live reads decode LE `u64` lanes first.
#[must_use]
pub fn kattrloss_fold(values: &[u64]) -> u64 {
    let mut total = 0u64;
    for &v in values {
        total = total.saturating_add(v).min(KATTRLOSS_CAP);
    }
    total
}

/// `KQSKIP` slots: one per fexit program ordinal (tier-2 C5 —
/// the queued-omission counter lives in its own
/// `PerCpuArray<u64>` instead of sharing the `KATTRLOSS`
/// insert-failure flag, so deliberate omissions and failed
/// insertions stay distinguishable end to end).
/// Disjoint per-program lanes (ADR-0013, same argument as
/// [`KATTRLOSS_SLOTS`]).
pub const KQSKIP_SLOTS: u32 = N_KPROGS;

/// Fold `KQSKIP` lane values (CPU x program slots, plain
/// saturating BPF `u64`s) into the queued-omission count:
/// EXACT saturating sum (saturates only at `u64::MAX`), so the
/// conservation oracle reconciles `KTOT == ΣKAGG + KQSKIP`
/// exactly. Pure: unittests drive it directly, live reads
/// decode LE `u64` lanes first.
#[must_use]
pub fn kqskip_fold(values: &[u64]) -> u64 {
    let mut total = 0u64;
    for &v in values {
        total = total.saturating_add(v);
    }
    total
}

/// `VWho.identity_present` marker: the lane whose `BPF_NOEXIST`
/// insert created the `KWHO` key carries this value; every other lane
/// carries 0 (kernel-zeroed at insert, never marked by the hit path).
/// Twinned in `kcrypto.rs` (`KWHO_IDENTITY_PRESENT`).
pub const KWHO_IDENTITY_PRESENT: u32 = 1;

// ---------------------------------------------------------------------------
// Structs (twinned in kcrypto.rs; sizes pinned by kcrypto_layout.rs)
// ---------------------------------------------------------------------------

/// `KCFG` value: the 10 loader-resolved offsets, kthread flag
/// and akcipher base link (44B, K1); the 7 K5 attribution offsets
/// with `parent_ok`/`params_ok` flags and pad (76B); the ctx-v1
/// lifetime offset with `start_ok` and pad (84B); the ctx-v1
/// group-leader offset with `gl_ok` and pad (92B); the R4-M1
/// name-scan bounds and the `crypto_type.tfmsize` member offset
/// (104B); the v0.5.0 P2/P3 AEAD-length + frontend-base offsets with
/// their resolution gates and pad (124B total).
///
/// Append-only: the K1/K5/ctx-v1 field offsets are unchanged. Twin:
/// `KConfig` in `crates/bpf-kcrypto/src/bin/kcrypto.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct KConfig {
    /// `skcipher_request.base` (bytes).
    pub sk_req_base: u32,
    /// `crypto_async_request.tfm` (bytes).
    pub async_tfm: u32,
    /// `crypto_tfm.__crt_alg` (bytes).
    pub tfm_alg: u32,
    /// `crypto_alg.cra_name` (bytes).
    pub alg_name: u32,
    /// `crypto_alg.cra_driver_name` (bytes).
    pub alg_drv: u32,
    /// `task_struct.flags` (bytes).
    pub task_flags: u32,
    /// `PF_KTHREAD` value (the BPF compares task flags against this).
    pub pf_kthread: u32,
    /// `aead_request.cryptlen` (bytes; the AEAD length read).
    pub aead_cryptlen_off: u32,
    /// `ahash_request.nbytes` (bytes; the ahash length read).
    pub ahash_nbytes_off: u32,
    /// `crypto_shash.base` (bytes; the shash tfm link — @0 on 7.0, @8
    /// on 6.12; resolved, not hardcoded).
    pub shash_base: u32,
    /// `crypto_akcipher.base` (bytes; the akcipher tfm link — @8 on
    /// 7.3 (`reqsize` + alignment pad lead); resolved, not
    /// hardcoded — the shash precedent proves family-base offsets
    /// move across kernels).
    pub akcipher_base: u32,
    /// `task_struct.real_parent` (bytes; K5 parent chase).
    pub task_real_parent: u32,
    /// `task_struct.tgid` (bytes; K5 parent chase).
    pub task_tgid: u32,
    /// `task_struct.comm` (bytes; K5 parent chase).
    pub task_comm: u32,
    /// `crypto_alg.cra_blocksize` (bytes; K5 crypto params).
    pub cra_blocksize: u32,
    /// Per-family ivsize member offset (bytes; K5 crypto params — the
    /// union member exists only for some families, hence fail-soft).
    pub cra_ivsize: u32,
    /// Per-family min-keysize member offset (bytes; K5 crypto params).
    pub cra_min_keysize: u32,
    /// Per-family max-keysize member offset (bytes; K5 crypto params).
    pub cra_max_keysize: u32,
    /// Nonzero iff the parent offsets resolved (BPF gates the parent
    /// chase on this; userspace omits parent keys when false).
    pub parent_ok: u8,
    /// Nonzero iff the params offsets resolved (BPF gates the params
    /// chase on this; userspace omits params keys when false).
    pub params_ok: u8,
    /// Reserved, zero.
    pub _pad2: [u8; 2],
    /// `task_struct.start_time` (bytes; ctx-v1 lifetime discriminator —
    /// read from the group leader, see below).
    pub task_start_off: u32,
    /// Nonzero iff the start offset resolved (BPF emits `start_ns == 0`
    /// — the unknown-lifetime bucket — when false).
    pub start_ok: u8,
    /// Reserved, zero.
    pub _pad3: [u8; 3],
    /// `task_struct.group_leader` (bytes; F5: BPF chases the leader
    /// before reading `start_time`, so `start_ns` is the
    /// PROCESS-group start, never the current thread's).
    pub task_group_leader_off: u32,
    /// Nonzero iff the group-leader offset resolved (BPF emits
    /// `start_ns == 0` when false — a thread start must never
    /// masquerade as a process start).
    pub gl_ok: u8,
    /// Reserved, zero.
    pub _pad4: [u8; 3],
    /// `crypto_alg.cra_name` array extent in bytes, clamped to 128
    /// (R5-M1: the BPF stops its alg probe read at this length).
    pub alg_name_len: u32,
    /// `crypto_alg.cra_driver_name` array extent in bytes, clamped
    /// to 128 (same R5-M1 read bound for the driver copy).
    pub alg_drv_len: u32,
    /// `crypto_type.tfmsize` member offset (bytes; D3 alloc-chase
    /// fix — `crypto_alloc_tfm_node` returns the frontend-tfm
    /// start, and the `crypto_tfm` sits `tfmsize` bytes past it,
    /// so the alloc chase reads the frontend's `tfmsize` at this
    /// offset before the tfm→alg step).
    pub type_tfmsize_off: u32,
    /// `aead_request.assoclen` (bytes; v0.5.0 P3 — the AEAD
    /// associated-data length read at encrypt/decrypt fexit).
    pub aead_assoclen_off: u32,
    /// `crypto_aead.authsize` (bytes, frontend-relative; v0.5.0 P3 —
    /// the tag-width read off the submit's frontend). Zero is a
    /// legitimate offset (`authsize` is the first member), so
    /// resolution rides [`KConfig::aead_len_ok`], never this word.
    pub aead_authsize_off: u32,
    /// `crypto_aead.base` (bytes; v0.5.0 P2/P3 — base→frontend
    /// denormalization: the request chase lands on the `crypto_tfm`
    /// base, and the frontend sits this far below it).
    pub aead_base_off: u32,
    /// `crypto_skcipher.base` (bytes; v0.5.0 P2 — the skcipher
    /// twin of [`KConfig::aead_base_off`], for the setkey
    /// frontend→base chase).
    pub sk_base_off: u32,
    /// Nonzero iff the three P3 words resolved (BPF gates the AEAD
    /// length reads on this; userspace renders lengths unknown with
    /// `layout_unresolved` when false).
    pub aead_len_ok: u8,
    /// Nonzero iff both frontend-base words resolved (BPF gates the
    /// setkey identity chase on this; userspace renders key length
    /// unknown with `layout_unresolved` when false).
    pub setkey_ok: u8,
    /// Nonzero iff [`KConfig::ahash_base_off`] resolved.
    pub ahash_base_ok: u8,
    /// Reserved, zero.
    pub _pad5: u8,
    /// `crypto_ahash.base` (bytes), from the frontend to its transform.
    pub ahash_base_off: u32,
    /// `crypto_alg.cra_flags` (bytes). 0 = not known.
    pub alg_flags_off: u32,
}

impl KConfig {
    /// Manually-maintained field list (K1 Task 3 allowlist tripwire):
    /// declaration order, pins `docs/kcrypto-capture-allowlist.md`
    /// via `allowlist_field_set_matches_docs` (adding a field without
    /// updating this list + the test + the doc fails the build —
    /// deliberate friction, brief Step 2).
    pub const FIELDS: &[&str] = &[
        "sk_req_base",
        "async_tfm",
        "tfm_alg",
        "alg_name",
        "alg_drv",
        "task_flags",
        "pf_kthread",
        "aead_cryptlen_off",
        "ahash_nbytes_off",
        "shash_base",
        "akcipher_base",
        "task_real_parent",
        "task_tgid",
        "task_comm",
        "cra_blocksize",
        "cra_ivsize",
        "cra_min_keysize",
        "cra_max_keysize",
        "parent_ok",
        "params_ok",
        "_pad2",
        "task_start_off",
        "start_ok",
        "_pad3",
        "task_group_leader_off",
        "gl_ok",
        "_pad4",
        "alg_name_len",
        "alg_drv_len",
        "type_tfmsize_off",
        "aead_assoclen_off",
        "aead_authsize_off",
        "aead_base_off",
        "sk_base_off",
        "aead_len_ok",
        "setkey_ok",
        "ahash_base_ok",
        "_pad5",
        "ahash_base_off",
        "alg_flags_off",
    ];

    /// `KCFG` value size in bytes (the [`KConfig::to_bytes`] wire).
    pub const WIRE_SIZE: usize = 132;

    /// Little-endian wire bytes for the `KCFG` map update (x86-64 target).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 132] {
        let mut out = [0u8; 132];
        out[0..4].copy_from_slice(&self.sk_req_base.to_le_bytes());
        out[4..8].copy_from_slice(&self.async_tfm.to_le_bytes());
        out[8..12].copy_from_slice(&self.tfm_alg.to_le_bytes());
        out[12..16].copy_from_slice(&self.alg_name.to_le_bytes());
        out[16..20].copy_from_slice(&self.alg_drv.to_le_bytes());
        out[20..24].copy_from_slice(&self.task_flags.to_le_bytes());
        out[24..28].copy_from_slice(&self.pf_kthread.to_le_bytes());
        out[28..32].copy_from_slice(&self.aead_cryptlen_off.to_le_bytes());
        out[32..36].copy_from_slice(&self.ahash_nbytes_off.to_le_bytes());
        out[36..40].copy_from_slice(&self.shash_base.to_le_bytes());
        out[40..44].copy_from_slice(&self.akcipher_base.to_le_bytes());
        out[44..48].copy_from_slice(&self.task_real_parent.to_le_bytes());
        out[48..52].copy_from_slice(&self.task_tgid.to_le_bytes());
        out[52..56].copy_from_slice(&self.task_comm.to_le_bytes());
        out[56..60].copy_from_slice(&self.cra_blocksize.to_le_bytes());
        out[60..64].copy_from_slice(&self.cra_ivsize.to_le_bytes());
        out[64..68].copy_from_slice(&self.cra_min_keysize.to_le_bytes());
        out[68..72].copy_from_slice(&self.cra_max_keysize.to_le_bytes());
        out[72] = self.parent_ok;
        out[73] = self.params_ok;
        out[74..76].copy_from_slice(&self._pad2);
        out[76..80].copy_from_slice(&self.task_start_off.to_le_bytes());
        out[80] = self.start_ok;
        out[81..84].copy_from_slice(&self._pad3);
        out[84..88].copy_from_slice(&self.task_group_leader_off.to_le_bytes());
        out[88] = self.gl_ok;
        out[89..92].copy_from_slice(&self._pad4);
        out[92..96].copy_from_slice(&self.alg_name_len.to_le_bytes());
        out[96..100].copy_from_slice(&self.alg_drv_len.to_le_bytes());
        out[100..104].copy_from_slice(&self.type_tfmsize_off.to_le_bytes());
        out[104..108].copy_from_slice(&self.aead_assoclen_off.to_le_bytes());
        out[108..112].copy_from_slice(&self.aead_authsize_off.to_le_bytes());
        out[112..116].copy_from_slice(&self.aead_base_off.to_le_bytes());
        out[116..120].copy_from_slice(&self.sk_base_off.to_le_bytes());
        out[120] = self.aead_len_ok;
        out[121] = self.setkey_ok;
        out[122] = self.ahash_base_ok;
        out[123] = self._pad5;
        out[124..128].copy_from_slice(&self.ahash_base_off.to_le_bytes());
        out[128..132].copy_from_slice(&self.alg_flags_off.to_le_bytes());
        out
    }
}

/// Decode the v0.5.0 P2/P3 resolution gates from `KCFG` wire bytes:
/// `(aead_len_ok, setkey_ok)` — the exact flags the BPF gated its
/// length reads and setkey chases on. `None` on any other length
/// (a short/truncated read is corrupt, never a silent false).
#[must_use]
pub fn kconfig_flags_from_bytes(bytes: &[u8]) -> Option<(bool, bool)> {
    if bytes.len() != KConfig::WIRE_SIZE {
        return None;
    }
    Some((bytes[120] != 0, bytes[121] != 0))
}

/// `KAGG` key: attribution head + algorithm identity (260B, packed).
///
/// Head: `fam`/`op`/`res`/`ctx`; identity: `cra_name` (128B) and
/// `cra_driver_name` (128B) as raw little-endian words (NUL-padded C
/// strings copied whole, padding included). `packed`: 4 + 256 admits no
/// alignment padding. Field access goes through the sound accessors
/// below (direct field borrows of packed fields are rejected); `Clone` /
/// `Copy` are manual for the same reason. No `Debug`: the derive would
/// borrow packed fields.
///
/// Twin: `KAgg` in `crates/bpf-kcrypto/src/bin/kcrypto.rs` (same packed
/// shape; the BPF touches it through byte pointers only).
#[repr(C, packed)]
#[derive(Debug)]
pub struct KAgg {
    /// Algorithm family ([`KFAM_ANY`]..).
    pub fam: u8,
    /// Operation ([`KOP_ALLOC`]..).
    pub op: u8,
    /// Result ([`KRES_OK`]..).
    pub res: u8,
    /// Context ([`KCTX_PROC`]..).
    pub ctx: u8,
    /// `cra_name` / requested name, 128 bytes as 16 words.
    pub alg: [u64; 16],
    /// `cra_driver_name`, 128 bytes as 16 words (zeros on the alloc path,
    /// where the driver is not chosen yet).
    pub drv: [u64; 16],
}

// Manual: derive(Clone/Copy) borrows packed fields, which is rejected.
// (`*self` is a whole-value memcpy — sound on packed, no field borrow.)
impl Clone for KAgg {
    fn clone(&self) -> Self {
        *self
    }
}
impl Copy for KAgg {}

impl KAgg {
    /// Manually-maintained field list (K1 Task 3 allowlist tripwire):
    /// declaration order, pins `docs/kcrypto-capture-allowlist.md`
    /// via `allowlist_field_set_matches_docs` (deliberate friction —
    /// see [`KConfig::FIELDS`]).
    pub const FIELDS: &[&str] = &["fam", "op", "res", "ctx", "alg", "drv"];

    /// Sound unaligned field reads (packed: no direct borrows).
    #[must_use]
    pub fn fam(&self) -> u8 {
        // SAFETY: `read_unaligned` on a packed field; always sound.
        unsafe { core::ptr::addr_of!(self.fam).read_unaligned() }
    }
    /// Sound unaligned field reads (packed: no direct borrows).
    #[must_use]
    pub fn op(&self) -> u8 {
        unsafe { core::ptr::addr_of!(self.op).read_unaligned() }
    }
    /// Sound unaligned field reads (packed: no direct borrows).
    #[must_use]
    pub fn res(&self) -> u8 {
        unsafe { core::ptr::addr_of!(self.res).read_unaligned() }
    }
    /// Sound unaligned field reads (packed: no direct borrows).
    #[must_use]
    pub fn ctx(&self) -> u8 {
        unsafe { core::ptr::addr_of!(self.ctx).read_unaligned() }
    }
    /// Sound unaligned field reads (packed: no direct borrows).
    #[must_use]
    pub fn alg(&self) -> [u64; 16] {
        unsafe { core::ptr::addr_of!(self.alg).read_unaligned() }
    }
    /// Sound unaligned field reads (packed: no direct borrows).
    #[must_use]
    pub fn drv(&self) -> [u64; 16] {
        unsafe { core::ptr::addr_of!(self.drv).read_unaligned() }
    }
}

/// Aggregate counters + latency histogram (120B): `KAGG` and `KTOT` value.
///
/// Field order is the brief's verbatim `VAgg { calls, bytes, ok, errors,
/// queued, first_ns, last_ns, lat }` (C8). Counters saturate (never
/// wrap); `first_ns` stamps the first SEEN exit edge per CPU lane (a
/// fresh lane MUST stamp, else the userspace min-fold poisons — osslscope
/// `count.rs` borrow (c), same constraint as the spine) and `last_ns` the
/// last seen one (C4: single-edge stamps, not entry/exit pairs). `lat`
/// stays zero (no durations from a single edge — C4, pinned by the
/// privileged suite).
///
/// Twin: `VAgg` in `crates/bpf-kcrypto/src/bin/kcrypto.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct VAgg {
    /// Observations attributed to this row.
    pub calls: u64,
    /// Attributed bytes (request `cryptlen`/`nbytes`, shash `len` arg).
    pub bytes: u64,
    /// Ok-classified observations (return 0 / valid pointer).
    pub ok: u64,
    /// Error-classified observations (other negative / `ERR_PTR`).
    pub errors: u64,
    /// Queued-classified observations (`-EINPROGRESS`/`-EBUSY`).
    pub queued: u64,
    /// First-observation time per lane (min-folded; 0 when `calls` is 0).
    pub first_ns: u64,
    /// Last-observation time per lane (max-folded).
    pub last_ns: u64,
    /// Latency histogram, 8 buckets (all zero — C4, no durations).
    pub lat: [u64; 8],
}

impl VAgg {
    /// Manually-maintained field list (K1 Task 3 allowlist tripwire):
    /// declaration order, pins `docs/kcrypto-capture-allowlist.md`
    /// via `allowlist_field_set_matches_docs` (deliberate friction —
    /// see [`KConfig::FIELDS`]).
    pub const FIELDS: &[&str] = &[
        "calls", "bytes", "ok", "errors", "queued", "first_ns", "last_ns", "lat",
    ];
}

/// Ring control event (48B): references, never full identity.
///
/// `key_hash` joins [`kcrypto_ident_hash`] over the `KAGG` row's `(fam,
/// op, alg, drv)`; `val0` packs the attribution head (see
/// [`kctl_pack_head`]) for filtering without a map join; `val1` packs the
/// NUL-scanned name lengths (see [`kctl_pack_lens`]); `val2` carries the
/// first-seen `now` (C5); `val3` is reserved zero. First-seen creates the
/// `KAGG` row (full identity lives in the map); the ring carries the hash
/// after. The ring is name-free by construction (kp2 §9 privacy).
///
/// Twin: `KCtl` in `crates/bpf-kcrypto/src/bin/kcrypto.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct KCtl {
    /// Event kind ([`KCTL_IDENT`]..).
    pub kind: u8,
    /// Padding, zero.
    pub _p: [u8; 3],
    /// [`kcrypto_ident_hash`] of the identity this event is about.
    pub key_hash: u64,
    /// Packed attribution head ([`kctl_pack_head`]).
    pub val0: u64,
    /// Packed name lengths ([`kctl_pack_lens`]).
    pub val1: u64,
    /// First-seen monotonic ns (the gating observation's `ktime`).
    pub val2: u64,
    /// Reserved, zero.
    pub val3: u64,
}

impl KCtl {
    /// Manually-maintained field list (K1 Task 3 allowlist tripwire):
    /// declaration order, pins `docs/kcrypto-capture-allowlist.md`
    /// via `allowlist_field_set_matches_docs` (deliberate friction —
    /// see [`KConfig::FIELDS`]).
    pub const FIELDS: &[&str] = &["kind", "_p", "key_hash", "val0", "val1", "val2", "val3"];
}

// ---------------------------------------------------------------------------
// K5 attribution (twinned in kcrypto.rs; sizes pinned by kcrypto_layout.rs)
// ---------------------------------------------------------------------------

/// A caller in the older reports: one thread group and one algorithm row.
///
/// Not a map key: `KWHO` has the key of `KCTX`, and userspace adds up the rows
/// of one caller. `kh` is [`kh_of`] over the full `KAgg` key; `tid` rides the
/// value as a last-writer hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct KWhoKey {
    /// [`kh_of`] of the `KAGG` row this identity belongs to.
    pub kh: u64,
    /// Thread-group id of the calling thread group.
    pub tgid: u32,
    /// Padding, zero.
    pub _pad: u32,
}

impl KWhoKey {
    /// Manually-maintained field list (allowlist tripwire, declaration
    /// order — see [`KConfig::FIELDS`]).
    pub const FIELDS: &[&str] = &["kh", "tgid", "_pad"];
}

/// `KWHO` value: caller identity + call tallies (112B).
///
/// First-seen fields (`uid`, `cgroup`, `ppid`, `pcomm`, `stack`, `caller`)
/// are written once at insert; the hit path updates only `calls`, `last_ns`,
/// and the last-writer `tid`, `comm` and `leader_comm`. Per-CPU lanes
/// (like [`VAgg`]): the kernel initializes ONLY the inserting CPU's
/// lane from the insert value and zeroes every other lane (Linux 6.12
/// `pcpu_init_value` — an insert is NOT a broadcast), so secondary
/// lanes hold zeroed identity until their first hit, and stay
/// unmarked even after count updates.
///
/// Insertion provenance: `identity_present` is
/// [`KWHO_IDENTITY_PRESENT`] on exactly the lane whose
/// `BPF_NOEXIST` insert created the key (a losing racer must never
/// mark its lane). [`try_fold_vwho`] sources insertion-frozen
/// identity from that unique marked lane and folds `tid`/`comm`
/// from the latest writer; missing or conflicting provenance
/// refuses — an unmarked numeric zero is never an observed identity.
///
/// Twin: `VWho` in `crates/bpf-kcrypto/src/bin/kcrypto.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct VWho {
    /// Calling thread `comm` (`TASK_COMM_LEN`, NUL-padded; last-writer).
    pub comm: [u8; 16],
    /// Calling thread id (last-writer; the key carries the tgid).
    pub tid: u32,
    /// Calling uid (low 32 of `bpf_get_current_uid_gid`).
    pub uid: u32,
    /// Calling cgroup id (`bpf_get_current_cgroup_id`).
    pub cgroup: u64,
    /// Parent thread-group id (0 when `parent_ok` is false or the chase
    /// failed).
    pub ppid: u32,
    /// Parent `comm` (zeros when `parent_ok` is false or the chase
    /// failed).
    pub pcomm: [u8; 16],
    /// `KSTACK` id (`bpf_get_stackid`, first-seen only); negative is the
    /// raw helper errno (no `KSTACK` row).
    pub stack: i32,
    /// Observations attributed to this row (per lane; sum over lanes).
    pub calls: u64,
    /// First-observation time per lane (min-folded over busy lanes; 0
    /// when `calls` is 0).
    pub first_ns: u64,
    /// Last-observation time per lane (max-folded).
    pub last_ns: u64,
    /// Insertion provenance: [`KWHO_IDENTITY_PRESENT`] on the lane
    /// whose `BPF_NOEXIST` insert created the key, 0 elsewhere.
    pub identity_present: u32,
    /// Reserved, zero.
    pub _rsv: u32,
    /// Name of the process: `comm` of its first thread (zeros when the
    /// chase failed).
    pub leader_comm: [u8; 16],
    /// Where the hooked function returns to: an address in its caller, which
    /// some kernels leave out of the stack. 0 when the stack has it.
    pub caller: u64,
}

impl VWho {
    /// Manually-maintained field list (allowlist tripwire, declaration
    /// order — see [`KConfig::FIELDS`]).
    pub const FIELDS: &[&str] = &[
        "comm",
        "tid",
        "uid",
        "cgroup",
        "ppid",
        "pcomm",
        "stack",
        "calls",
        "first_ns",
        "last_ns",
        "identity_present",
        "_rsv",
        "leader_comm",
        "caller",
    ];
}

/// `KKEYAT` value: the way from a transform to the length of its key, for
/// keys that were set before the sensor ran.
///
/// Twin: `VKeyAt` in `crates/bpf-kcrypto/src/bin/kcrypto.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct VKeyAt {
    /// Pointers to follow, by their distance (bytes); [`Self::NO_STEP`] =
    /// there is none.
    pub steps: [u32; 3],
    /// From there to the memory of the driver (bytes).
    pub memory: u32,
    /// The driver uses that memory from the next multiple of this.
    pub align: u32,
    /// The length, from there (bytes).
    pub length: u32,
    /// The driver keeps so many keys of this length.
    pub keys: u32,
    /// The caller gives so many bytes more to the driver, for its nonces.
    pub salt: u32,
}

impl VKeyAt {
    /// No pointer to follow.
    pub const NO_STEP: u32 = u32::MAX;

    /// The value as the map holds it.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        let words = [
            self.steps[0],
            self.steps[1],
            self.steps[2],
            self.memory,
            self.align,
            self.length,
            self.keys,
            self.salt,
        ];
        let mut bytes = [0; 32];
        for (place, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *place = word.to_le_bytes();
        }
        bytes
    }
}

/// `KPARAMS` value: per-`kh` crypto parameters (16B).
///
/// Keyed by [`kh_of`] (insert-if-absent): the parameters describe the
/// `crypto_alg`, which is fixed per (alg, drv) identity. A missing row
/// means "unknown" (params chase skipped or `alg == 0`, e.g. a failed
/// alloc); userspace omits the params keys then, and whenever
/// `params_ok` is false — never zero-filled in output.
///
/// Twin: `VParams` in `crates/bpf-kcrypto/src/bin/kcrypto.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct VParams {
    /// `cra_blocksize`.
    pub blocksize: u32,
    /// Per-family ivsize member (0-legit: e.g. ECB has no IV).
    pub ivsize: u32,
    /// Per-family min-keysize member.
    pub min_keysize: u32,
    /// Per-family max-keysize member.
    pub max_keysize: u32,
}

impl VParams {
    /// Manually-maintained field list (allowlist tripwire, declaration
    /// order — see [`KConfig::FIELDS`]).
    pub const FIELDS: &[&str] = &["blocksize", "ivsize", "min_keysize", "max_keysize"];
}

/// `KKEYLEN` value: per-identity setkey-length state (32B, v0.5.0 P2).
///
/// Keyed by [`setkey_ident_hash`] (identity-scoped: family + names,
/// never result/context). Last-writer scalar state over the setkey
/// fexit observations for one algorithm identity: success/failed
/// tallies, the first and last successful lengths, the rekey flag,
/// and the last failed errno. First-ness rides `success_obs == 0`
/// (never `first_len == 0` — a zero length must stay expressible).
/// The key buffer is never read, stored, or hashed: lengths only.
///
/// Twin: `VKeyLen` in `crates/bpf-kcrypto/src/bin/kcrypto.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct VKeyLen {
    /// Successful setkey observations (`status == 0`).
    pub success_obs: u64,
    /// Failed setkey observations (`status != 0`).
    pub failed_obs: u64,
    /// First successful key length (meaningful iff `success_obs > 0`).
    pub first_len: u32,
    /// Last successful key length (meaningful iff `success_obs > 0`).
    pub last_len: u32,
    /// Nonzero iff two distinct successful lengths were observed
    /// (a rekey with a different length — no single length is valid).
    pub mixed: u32,
    /// Native errno of the last failed setkey (meaningful iff
    /// `failed_obs > 0`).
    pub last_status: i32,
}

impl VKeyLen {
    /// Manually-maintained field list (allowlist tripwire, declaration
    /// order — see [`KConfig::FIELDS`]).
    pub const FIELDS: &[&str] = &[
        "success_obs",
        "failed_obs",
        "first_len",
        "last_len",
        "mixed",
        "last_status",
    ];
}

/// Fold one identity's per-CPU setkey lanes: tallies sum, and any two
/// different successful lengths — within a lane or across lanes — read
/// as mixed. Lanes carry no order between CPUs, so `first_len` and
/// `last_len` are lane-order values (equal whenever `mixed` is zero) and
/// `last_status` comes from one of the lanes that saw a failure.
#[must_use]
pub fn fold_vkeylen(lanes: &[VKeyLen]) -> VKeyLen {
    let mut out = VKeyLen::default();
    for lane in lanes {
        if lane.success_obs > 0 {
            if out.success_obs == 0 {
                out.first_len = lane.first_len;
            } else if lane.first_len != out.last_len {
                out.mixed = 1;
            }
            if lane.mixed != 0 || lane.first_len != lane.last_len {
                out.mixed = 1;
            }
            out.last_len = lane.last_len;
            out.success_obs = out.success_obs.saturating_add(lane.success_obs);
        }
        if lane.failed_obs > 0 {
            out.failed_obs = out.failed_obs.saturating_add(lane.failed_obs);
            out.last_status = lane.last_status;
        }
    }
    out
}

/// Pack a `KCtl.val0` attribution head: `fam | op<<8 | res<<16 | ctx<<24`
/// (userspace helper; the BPF inlines the same shifts).
#[must_use]
pub fn kctl_pack_head(fam: u8, op: u8, res: u8, ctx: u8) -> u64 {
    (u64::from(fam)) | (u64::from(op) << 8) | (u64::from(res) << 16) | (u64::from(ctx) << 24)
}

/// Pack a `KCtl.val1` name-length pair: `alg_len | drv_len<<32` (lengths
/// are NUL-scanned over at most 128 bytes each, so both fit in `u32`).
#[must_use]
pub fn kctl_pack_lens(alg_len: u32, drv_len: u32) -> u64 {
    (u64::from(alg_len)) | (u64::from(drv_len) << 32)
}

/// Unpack a `KCtl.val1` name-length pair into `(alg_len, drv_len)`.
#[must_use]
pub fn kctl_unpack_lens(val1: u64) -> (u32, u32) {
    ((val1 & 0xffff_ffff) as u32, (val1 >> 32) as u32)
}

// ---------------------------------------------------------------------------
// Identity hash (twinned in kcrypto.rs: same inputs, same FNV-1a bytes)
// ---------------------------------------------------------------------------

/// FNV-1a 64 offset basis.
const FNV_BASIS: u64 = 14695981039346656037;
/// FNV-1a 64 prime.
const FNV_PRIME: u64 = 1099511628211;

/// Zero the bytes at/after the first NUL in one 128B name (fix wave,
/// G-I1): the userspace twins hash canonical streams, byte-identical
/// to the BPF length-aware twins on every input (BPF mixes `byte &
/// keep` per index with `keep = 0` past the NUL; this zeroes the same
/// bytes, then the plain hash runs over the same stream).
fn canon_words(words: &[u64; 16]) -> [u64; 16] {
    let mut bytes = [0u8; 128];
    for (w, word) in words.iter().enumerate() {
        bytes[w * 8..(w + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    let mut len = 128usize;
    for (i, byte) in bytes.iter().enumerate() {
        if *byte == 0 {
            len = i;
            break;
        }
    }
    bytes[len..].fill(0);
    let mut out = [0u64; 16];
    for (w, word) in out.iter_mut().enumerate() {
        let mut slot = [0u8; 8];
        slot.copy_from_slice(&bytes[w * 8..(w + 1) * 8]);
        *word = u64::from_le_bytes(slot);
    }
    out
}

/// Identity hash: `KIDN` key and `KCtl.key_hash`.
///
/// FNV-1a over, in order: `fam`, `op`, the 128 `alg` bytes, the 128 `drv`
/// bytes (words in little-endian byte order). `res`/`ctx` are excluded:
/// several `KAGG` rows (distinct result/context) share one identity gate,
/// so first-seen fires once per `(fam, op, alg, drv)` (brief's `KIDN`
/// contract; C5's "over KAgg key" names these identity fields).
///
/// Names hash canonical (fix wave, G-I1): bytes past the first NUL mix
/// as zero, so heap padding never splits an identity. Zero-padded
/// inputs hash exactly as before (goldens hold).
#[must_use]
pub fn kcrypto_ident_hash(fam: u8, op: u8, alg: &[u64; 16], drv: &[u64; 16]) -> u64 {
    let mut hash = FNV_BASIS;
    let mut mix = |byte: u8| {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    };
    mix(fam);
    mix(op);
    for words in [&canon_words(alg), &canon_words(drv)] {
        for word in words {
            for byte in word.to_le_bytes() {
                mix(byte);
            }
        }
    }
    hash
}

/// Setkey identity hash: the `KKEYLEN` key (v0.5.0 P2).
///
/// [`kcrypto_ident_hash`] under the dedicated [`KOP_SETKEY`] op tag:
/// identity-scoped (`fam` + canonical names, no result/context), so
/// one key-length record serves every op row of the identity, and
/// domain-separated from every op hash (a setkey key can never alias
/// an op identity, even for identical names).
#[must_use]
pub fn setkey_ident_hash(fam: u8, alg: &[u64; 16], drv: &[u64; 16]) -> u64 {
    kcrypto_ident_hash(fam, KOP_SETKEY, alg, drv)
}

/// Rebuild one 128B NUL-padded name lane from a report-side string
/// (v0.5.0 P2 host join): the first 128 bytes land verbatim, the rest
/// pads zero — exactly the lane content the BPF hashed, so
/// [`setkey_ident_hash`] over these words joins `KKEYLEN` rows to op
/// rows. Overlong input truncates (kernel `cra_name`/`cra_driver_name`
/// are 128B arrays, so real names never trigger this arm).
#[must_use]
pub fn setkey_ident_words(name: &str) -> [u64; 16] {
    let bytes = name.as_bytes();
    let mut lane = [0u8; 128];
    let take = bytes.len().min(128);
    lane[..take].copy_from_slice(&bytes[..take]);
    let mut words = [0u64; 16];
    for (w, word) in words.iter_mut().enumerate() {
        let mut slot = [0u8; 8];
        slot.copy_from_slice(&lane[w * 8..(w + 1) * 8]);
        *word = u64::from_le_bytes(slot);
    }
    words
}

/// Row hash: `KWHO`/`KERR`/`KPARAMS` key (`kh`).
///
/// FNV-1a over, in order: `fam`, `op`, `res`, `ctx`, the 128 `alg`
/// bytes, the 128 `drv` bytes (words in little-endian byte order).
/// Unlike [`kcrypto_ident_hash`] (identity-scoped: `fam`/`op` only),
/// `kh` covers the FULL `KAgg` row: each (result, context) row of an
/// identity hashes distinctly, so who-rows join agg rows exactly.
///
/// Twin: `kh_of` in `crates/bpf-kcrypto/src/bin/kcrypto.rs` (same
/// bytes; the BPF twin reads them through byte pointers because `KAgg`
/// is packed — same twin-shape adaptation as
/// [`kcrypto_ident_hash`]/`ident_hash`).
///
/// Names hash canonical (fix wave, G-I1): bytes past the first NUL mix
/// as zero, so heap padding never splits an identity. Zero-padded
/// inputs hash exactly as before (goldens hold).
#[must_use]
pub fn kh_of(fam: u8, op: u8, res: u8, ctx: u8, alg: &[u64; 16], drv: &[u64; 16]) -> u64 {
    let mut hash = FNV_BASIS;
    let mut mix = |byte: u8| {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    };
    mix(fam);
    mix(op);
    mix(res);
    mix(ctx);
    for words in [&canon_words(alg), &canon_words(drv)] {
        for word in words {
            for byte in word.to_le_bytes() {
                mix(byte);
            }
        }
    }
    hash
}

// ---------------------------------------------------------------------------
// Per-CPU fold (userspace; unit-tested below on synthetic lanes)
// ---------------------------------------------------------------------------

/// Fold per-CPU `VAgg` lanes into one total.
///
/// Counters and histogram lanes sum saturating; `first_ns` is the minimum
/// over stamped lanes with `calls > 0` (a zero-`calls` lane holds
/// `first_ns == 0`, and so does a busy lane that a live read catches
/// between its first count and its stamp; neither may poison the min);
/// `last_ns` is the maximum; both stamps are 0 when no lane holds one. BPF-full-path overflow needs
/// more than [`KAGG_MAX_ENTRIES`] distinct identities, so it is untestable live — the synthetic
/// fold tests + no-overflow gates are the backstop.
#[must_use]
pub fn fold_vagg(lanes: &[VAgg]) -> VAgg {
    let mut out = VAgg::default();
    let mut first = u64::MAX;
    let mut any = false;
    for lane in lanes {
        out.calls = out.calls.saturating_add(lane.calls);
        out.bytes = out.bytes.saturating_add(lane.bytes);
        out.ok = out.ok.saturating_add(lane.ok);
        out.errors = out.errors.saturating_add(lane.errors);
        out.queued = out.queued.saturating_add(lane.queued);
        out.last_ns = out.last_ns.max(lane.last_ns);
        for (slot, add) in out.lat.iter_mut().zip(lane.lat.iter()) {
            *slot = slot.saturating_add(*add);
        }
        if lane.calls > 0 && lane.first_ns != 0 {
            any = true;
            first = first.min(lane.first_ns);
        }
    }
    out.first_ns = if any { first } else { 0 };
    out
}

/// Checked [`fold_vagg`]: `None` when any counter/histogram lane-sum
/// overflows or any input counter is already saturated (N5, same
/// contract as [`crate::kcrypto_ctx::try_fold_vctx`]: BPF lanes
/// saturate at `u64::MAX`, so a MAX input word refuses; stamps stay
/// exempt). The M1 terminal KTOT read uses this; tick/report paths
/// keep the saturating fold (frozen behavior, non-receipt).
pub fn try_fold_vagg(lanes: &[VAgg]) -> Option<VAgg> {
    let mut out = VAgg::default();
    let mut first = u64::MAX;
    let mut any = false;
    for lane in lanes {
        for word in [lane.calls, lane.bytes, lane.ok, lane.errors, lane.queued] {
            if word == u64::MAX {
                return None;
            }
        }
        for slot in lane.lat.iter() {
            if *slot == u64::MAX {
                return None;
            }
        }
        out.calls = out.calls.checked_add(lane.calls)?;
        out.bytes = out.bytes.checked_add(lane.bytes)?;
        out.ok = out.ok.checked_add(lane.ok)?;
        out.errors = out.errors.checked_add(lane.errors)?;
        out.queued = out.queued.checked_add(lane.queued)?;
        out.last_ns = out.last_ns.max(lane.last_ns);
        for (slot, add) in out.lat.iter_mut().zip(lane.lat.iter()) {
            *slot = slot.checked_add(*add)?;
        }
        if lane.calls > 0 && lane.first_ns != 0 {
            any = true;
            first = first.min(lane.first_ns);
        }
    }
    out.first_ns = if any { first } else { 0 };
    Some(out)
}

/// Fold per-CPU `VWho` lanes into one qualified total.
///
/// Insertion-frozen identity (`uid`, `cgroup`, `ppid`, `pcomm`,
/// `stack`) comes from the UNIQUE lane carrying
/// [`KWHO_IDENTITY_PRESENT`] (per-key insertion-time meaning);
/// `tid` and both names fold separately from the latest-writer lane
/// (greatest `last_ns`, first on ties); `calls` sums checked (the
/// [`try_fold_vagg`] N5 contract: a saturated input word or an
/// overflowing sum refuses); `first_ns` is the minimum over stamped
/// lanes with `calls > 0` (0 when there is none); `last_ns`
/// is the maximum. The folded value carries
/// [`KWHO_IDENTITY_PRESENT`] (qualified insertion-observed
/// identity) with zero reserved padding.
///
/// `None` (refuse — callers fail loud, never guess): no lane
/// marked, more than one lane marked, a non-marker nonzero
/// `identity_present` value, or a saturated/overflowing `calls`
/// sum. Stamps stay exempt (min/max-folded, never summed).
pub fn try_fold_vwho(lanes: &[VWho]) -> Option<VWho> {
    let plan = WhoFold::select(
        lanes
            .iter()
            .map(|l| Some((l.calls, l.first_ns, l.last_ns, l.identity_present))),
    )?;
    Some(plan.finish(lanes.get(plan.source)?, lanes.get(plan.winner)?))
}

/// Fold an exact packed KWHO per-CPU value without expanding every lane.
/// All lanes still participate in checked counts, stamps and provenance.
/// Only the unique source and latest writer need the two full identity records.
#[must_use]
pub fn try_fold_vwho_bytes(bytes: &[u8]) -> Option<VWho> {
    let (lanes, tail) = bytes.as_chunks::<{ size_of::<VWho>() }>();
    if !tail.is_empty() {
        return None;
    }
    let plan = WhoFold::select(lanes.iter().map(|l| {
        Some((
            lane_word(l, core::mem::offset_of!(VWho, calls))?,
            lane_word(l, core::mem::offset_of!(VWho, first_ns))?,
            lane_word(l, core::mem::offset_of!(VWho, last_ns))?,
            lane_u32(l, core::mem::offset_of!(VWho, identity_present))?,
        ))
    }))?;
    let source = vwho_from_bytes(lanes.get(plan.source)?)?;
    let winner = if plan.winner == plan.source {
        source
    } else {
        vwho_from_bytes(lanes.get(plan.winner)?)?
    };
    Some(plan.finish(&source, &winner))
}

impl VWho {
    /// The calls of two rows of one caller together: what was seen first comes
    /// from the older row, the names from the newer one. `None` when the
    /// number of calls does not fit.
    #[must_use]
    pub fn with(self, other: Self) -> Option<Self> {
        let first = if other.first_ns < self.first_ns {
            other
        } else {
            self
        };
        let last = if other.last_ns > self.last_ns {
            other
        } else {
            self
        };
        Some(Self {
            calls: self.calls.checked_add(other.calls)?,
            last_ns: last.last_ns,
            comm: last.comm,
            leader_comm: last.leader_comm,
            tid: last.tid,
            ..first
        })
    }
}

struct WhoFold {
    source: usize,
    winner: usize,
    calls: u64,
    first_ns: u64,
    last_ns: u64,
}

impl WhoFold {
    fn select(values: impl Iterator<Item = Option<(u64, u64, u64, u32)>>) -> Option<Self> {
        let mut source = None;
        let (mut calls, mut first_ns, mut last_ns, mut winner) = (0u64, u64::MAX, 0, 0);
        let mut stamped = false;
        for (i, lane) in values.enumerate() {
            let (n, first, last, mark) = lane?;
            match mark {
                0 => {}
                KWHO_IDENTITY_PRESENT if source.is_none() => source = Some(i),
                _ => return None,
            }
            if n == u64::MAX {
                return None;
            }
            calls = calls.checked_add(n)?;
            if n > 0 && first != 0 {
                stamped = true;
                first_ns = first_ns.min(first);
            }
            if last > last_ns {
                last_ns = last;
                winner = i;
            }
        }
        Some(Self {
            source: source?,
            winner,
            calls,
            first_ns: if stamped { first_ns } else { 0 },
            last_ns,
        })
    }
    fn finish(&self, source: &VWho, winner: &VWho) -> VWho {
        VWho {
            calls: self.calls,
            first_ns: self.first_ns,
            last_ns: self.last_ns,
            uid: source.uid,
            cgroup: source.cgroup,
            ppid: source.ppid,
            pcomm: source.pcomm,
            stack: source.stack,
            caller: source.caller,
            comm: winner.comm,
            // A process can start another program.
            leader_comm: winner.leader_comm,
            tid: winner.tid,
            identity_present: KWHO_IDENTITY_PRESENT,
            _rsv: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Wire codecs (little-endian, x86-64 target; alignment-safe by construction)
// ---------------------------------------------------------------------------

/// Decode one `u64` lane word; `None` on a short buffer.
fn lane_word(bytes: &[u8], at: usize) -> Option<u64> {
    bytes
        .get(at..at + 8)
        .map(|w| u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]))
}

/// Decode a `KAgg` map key from exactly 260 bytes (`None` otherwise).
#[must_use]
pub fn kagg_from_bytes(bytes: &[u8]) -> Option<KAgg> {
    if bytes.len() != 260 {
        return None;
    }
    let mut alg = [0u64; 16];
    let mut drv = [0u64; 16];
    for (w, slot) in alg.iter_mut().enumerate() {
        *slot = lane_word(bytes, 4 + w * 8)?;
    }
    for (w, slot) in drv.iter_mut().enumerate() {
        *slot = lane_word(bytes, 132 + w * 8)?;
    }
    // Packed assembly without field borrows: head first, then words.
    let mut key = KAgg {
        fam: bytes[0],
        op: bytes[1],
        res: bytes[2],
        ctx: bytes[3],
        alg: [0; 16],
        drv: [0; 16],
    };
    for (w, word) in alg.iter().enumerate() {
        // SAFETY: `write_unaligned` into packed fields; always sound.
        unsafe {
            core::ptr::addr_of_mut!(key.alg[w]).write_unaligned(*word);
            core::ptr::addr_of_mut!(key.drv[w]).write_unaligned(drv[w]);
        }
    }
    Some(key)
}

/// Decode a `VAgg` value from exactly 120 bytes (`None` otherwise).
#[must_use]
pub fn vagg_from_bytes(bytes: &[u8]) -> Option<VAgg> {
    if bytes.len() != 120 {
        return None;
    }
    let mut lat = [0u64; 8];
    for (b, slot) in lat.iter_mut().enumerate() {
        *slot = lane_word(bytes, 56 + b * 8)?;
    }
    Some(VAgg {
        calls: lane_word(bytes, 0)?,
        bytes: lane_word(bytes, 8)?,
        ok: lane_word(bytes, 16)?,
        errors: lane_word(bytes, 24)?,
        queued: lane_word(bytes, 32)?,
        first_ns: lane_word(bytes, 40)?,
        last_ns: lane_word(bytes, 48)?,
        lat,
    })
}

/// Decode a `KCtl` ring record from exactly 48 bytes (`None` otherwise).
#[must_use]
pub fn kctl_from_bytes(bytes: &[u8]) -> Option<KCtl> {
    if bytes.len() != 48 {
        return None;
    }
    Some(KCtl {
        kind: bytes[0],
        _p: [bytes[1], bytes[2], bytes[3]],
        key_hash: lane_word(bytes, 8)?,
        val0: lane_word(bytes, 16)?,
        val1: lane_word(bytes, 24)?,
        val2: lane_word(bytes, 32)?,
        val3: lane_word(bytes, 40)?,
    })
}

/// Decode one `u32` field; `None` on a short buffer.
fn lane_u32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
}

/// Decode one `i32` field; `None` on a short buffer.
fn lane_i32(bytes: &[u8], at: usize) -> Option<i32> {
    bytes
        .get(at..at + 4)
        .map(|w| i32::from_le_bytes([w[0], w[1], w[2], w[3]]))
}

/// Decode a `VWho` map value from exactly 112 bytes (`None` otherwise).
#[must_use]
pub fn vwho_from_bytes(bytes: &[u8]) -> Option<VWho> {
    if bytes.len() != size_of::<VWho>() {
        return None;
    }
    let mut comm = [0u8; 16];
    comm.copy_from_slice(bytes.get(0..16)?);
    let mut pcomm = [0u8; 16];
    pcomm.copy_from_slice(bytes.get(36..52)?);
    let mut leader_comm = [0u8; 16];
    leader_comm.copy_from_slice(bytes.get(88..104)?);
    Some(VWho {
        comm,
        tid: lane_u32(bytes, 16)?,
        uid: lane_u32(bytes, 20)?,
        cgroup: lane_word(bytes, 24)?,
        ppid: lane_u32(bytes, 32)?,
        pcomm,
        stack: lane_i32(bytes, 52)?,
        calls: lane_word(bytes, 56)?,
        first_ns: lane_word(bytes, 64)?,
        last_ns: lane_word(bytes, 72)?,
        identity_present: lane_u32(bytes, 80)?,
        _rsv: lane_u32(bytes, 84)?,
        leader_comm,
        caller: lane_word(bytes, 104)?,
    })
}

/// Decode a `VKeyLen` map value from exactly 32 bytes (`None` otherwise).
#[must_use]
pub fn vkeylen_from_bytes(bytes: &[u8]) -> Option<VKeyLen> {
    if bytes.len() != 32 {
        return None;
    }
    Some(VKeyLen {
        success_obs: lane_word(bytes, 0)?,
        failed_obs: lane_word(bytes, 8)?,
        first_len: lane_u32(bytes, 16)?,
        last_len: lane_u32(bytes, 20)?,
        mixed: lane_u32(bytes, 24)?,
        last_status: lane_i32(bytes, 28)?,
    })
}

/// Decode a `VParams` map value from exactly 16 bytes (`None` otherwise).
#[must_use]
pub fn vparams_from_bytes(bytes: &[u8]) -> Option<VParams> {
    if bytes.len() != 16 {
        return None;
    }
    Some(VParams {
        blocksize: lane_u32(bytes, 0)?,
        ivsize: lane_u32(bytes, 4)?,
        min_keysize: lane_u32(bytes, 8)?,
        max_keysize: lane_u32(bytes, 12)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kqskip_fold_sums_exactly_and_saturates_only_at_max() {
        // Tier-2 C5: the conservation oracle reconciles
        // `KTOT == ΣKAGG + KQSKIP` against this fold, so it
        // must be exact (no 255 cap, unlike `kattrloss_fold`).
        assert_eq!(kqskip_fold(&[]), 0);
        assert_eq!(kqskip_fold(&[0, 0, 0]), 0);
        assert_eq!(kqskip_fold(&[1, 2, 300]), 303);
        assert_eq!(kqskip_fold(&[u64::MAX, 1]), u64::MAX);
        assert_eq!(kqskip_fold(&[u64::MAX, u64::MAX]), u64::MAX);
    }

    #[test]
    fn fold_sums_counters_and_histogram_saturating() {
        let a = VAgg {
            calls: 2,
            bytes: 100,
            ok: 1,
            errors: 1,
            queued: 0,
            first_ns: 50,
            last_ns: 60,
            lat: [1, 0, 0, 0, 0, 0, 0, 0],
        };
        let b = VAgg {
            calls: 3,
            bytes: 200,
            ok: 3,
            errors: 0,
            queued: 4,
            first_ns: 40,
            last_ns: 90,
            lat: [0, 2, 0, 0, 0, 0, 0, 0],
        };
        let folded = fold_vagg(&[a, b]);
        assert_eq!(folded.calls, 5);
        assert_eq!(folded.bytes, 300);
        assert_eq!(folded.ok, 4);
        assert_eq!(folded.errors, 1);
        assert_eq!(folded.queued, 4);
        assert_eq!(folded.first_ns, 40);
        assert_eq!(folded.last_ns, 90);
        assert_eq!(folded.lat, [1, 2, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn fold_ignores_zero_lanes_for_first_ns_min() {
        // A zero-calls lane holds first_ns == 0 (never stamped): it must
        // not poison the min (the spine/borrow-(c) constraint).
        let idle = VAgg::default();
        let busy = VAgg {
            calls: 1,
            first_ns: 777,
            last_ns: 888,
            ..VAgg::default()
        };
        let folded = fold_vagg(&[idle, busy, idle]);
        assert_eq!(folded.calls, 1);
        assert_eq!(folded.first_ns, 777);
        assert_eq!(folded.last_ns, 888);
        // All idle: stamps stay 0.
        let folded = fold_vagg(&[idle, idle]);
        assert_eq!(folded.first_ns, 0);
        assert_eq!(folded.last_ns, 0);
    }

    #[test]
    fn fold_ignores_a_lane_read_before_its_first_stamp() {
        // BPF counts a lane's first call before it stamps `first_ns`, so
        // a live read can catch calls == 1 with the stamp still 0. That
        // lane's calls count; its missing stamp must not become the min.
        let settled = VAgg {
            calls: 4,
            first_ns: 100,
            last_ns: 200,
            ..VAgg::default()
        };
        let torn = VAgg {
            calls: 1,
            ..VAgg::default()
        };
        for lanes in [[settled, torn], [torn, settled]] {
            let folded = fold_vagg(&lanes);
            assert_eq!((folded.calls, folded.first_ns), (5, 100));
            assert_eq!(try_fold_vagg(&lanes), Some(folded));
        }
        assert_eq!(fold_vagg(&[torn]).first_ns, 0);
        assert_eq!(try_fold_vagg(&[torn]).map(|v| v.first_ns), Some(0));
        let marked = who_lane((1000, 1, 1), 10, (4, 100, 200), true);
        let fresh = who_lane((0, 0, 0), 11, (1, 0, 0), false);
        let folded = try_fold_vwho(&[marked, fresh]).expect("one marked lane");
        assert_eq!((folded.calls, folded.first_ns), (5, 100));
        let only = who_lane((1000, 1, 1), 10, (1, 0, 0), true);
        assert_eq!(try_fold_vwho(&[only]).map(|v| v.first_ns), Some(0));
    }

    #[test]
    fn fold_saturates_at_u64_max() {
        let a = VAgg {
            calls: u64::MAX,
            bytes: u64::MAX,
            ..VAgg::default()
        };
        let b = VAgg {
            calls: 1,
            bytes: 1,
            ok: 1,
            ..VAgg::default()
        };
        let folded = fold_vagg(&[a, b]);
        assert_eq!(folded.calls, u64::MAX);
        assert_eq!(folded.bytes, u64::MAX);
        assert_eq!(folded.ok, 1);
    }

    #[test]
    fn try_fold_vagg_matches_saturating_fold_when_clean() {
        let busy = VAgg {
            calls: 5,
            bytes: 7,
            ok: 1,
            first_ns: 100,
            last_ns: 200,
            lat: [0, 2, 0, 0, 0, 0, 0, 0],
            ..VAgg::default()
        };
        let idle = VAgg::default();
        assert_eq!(
            try_fold_vagg(&[idle, busy, idle]),
            Some(fold_vagg(&[idle, busy, idle]))
        );
    }

    #[test]
    fn try_fold_vagg_refuses_overflow_and_saturated_inputs() {
        // N5 (A3 review): sum overflow refuses, and so does an
        // already-saturated input word (even a lone MAX lane).
        let full = VAgg {
            calls: u64::MAX,
            ..VAgg::default()
        };
        let one = VAgg {
            calls: 1,
            ..VAgg::default()
        };
        assert_eq!(try_fold_vagg(&[full, one]), None);
        assert_eq!(try_fold_vagg(&[full]), None);
        let full_lat = VAgg {
            lat: [0, 0, u64::MAX, 0, 0, 0, 0, 0],
            ..VAgg::default()
        };
        assert_eq!(try_fold_vagg(&[VAgg::default(), full_lat]), None);
    }

    #[test]
    fn try_fold_vagg_exempts_stamps_from_saturation_refusal() {
        // N5 PPV (security check): stamps are min/max-folded, never
        // summed — a MAX stamp word must NOT refuse.
        let stamped = VAgg {
            calls: 3,
            first_ns: u64::MAX,
            last_ns: u64::MAX,
            ..VAgg::default()
        };
        let folded = try_fold_vagg(&[stamped]).expect("stamps exempt");
        assert_eq!(folded.calls, 3);
        assert_eq!(folded.first_ns, u64::MAX);
        assert_eq!(folded.last_ns, u64::MAX);
    }

    /// One `VWho` lane: `(uid, cgroup, stack)` identity, `tid`,
    /// `(calls, first_ns, last_ns)` tallies, and the provenance marker.
    fn who_lane(id: (u32, u64, i32), tid: u32, tally: (u64, u64, u64), marked: bool) -> VWho {
        VWho {
            comm: [b'c'; 16],
            tid,
            uid: id.0,
            cgroup: id.1,
            ppid: 12,
            pcomm: [b'p'; 16],
            stack: id.2,
            calls: tally.0,
            first_ns: tally.1,
            last_ns: tally.2,
            identity_present: if marked { KWHO_IDENTITY_PRESENT } else { 0 },
            _rsv: 0,
            leader_comm: [0; 16],
            caller: 0,
        }
    }

    #[test]
    fn try_fold_vwho_sources_identity_from_unique_marked_lane() {
        // Migration shape: inserting lane marked with identity, the
        // latest-writer secondary lane unmarked with zeroed identity.
        // Identity rides the marked lane; tid/comm ride the latest.
        let inserting = who_lane((1000, 123, 7), 4243, (1, 100, 100), true);
        let mut secondary = who_lane((0, 0, 0), 4244, (1, 200, 200), false);
        secondary.comm = [b'w'; 16];
        let folded = try_fold_vwho(&[inserting, secondary]).expect("unique mark qualifies");
        assert_eq!(folded.calls, 2);
        assert_eq!((folded.uid, folded.cgroup, folded.stack), (1000, 123, 7));
        assert_eq!(folded.ppid, 12);
        assert_eq!(
            (folded.tid, folded.first_ns, folded.last_ns),
            (4244, 100, 200)
        );
        assert_eq!(folded.comm, [b'w'; 16]);
        assert_eq!(folded.identity_present, KWHO_IDENTITY_PRESENT);
        assert_eq!(folded._rsv, 0);
    }

    #[test]
    fn try_fold_vwho_refuses_missing_and_conflicting_provenance() {
        let marked = who_lane((1000, 123, 7), 4243, (1, 100, 100), true);
        let unmarked = who_lane((0, 0, 0), 4244, (1, 200, 200), false);
        // Missing: no lane marked (busy or idle) refuses.
        assert_eq!(try_fold_vwho(&[unmarked, VWho::default()]), None);
        assert_eq!(try_fold_vwho(&[]), None);
        // Conflicting: two marked lanes refuse, even with identical identity.
        assert_eq!(try_fold_vwho(&[marked, marked]), None);
        // Unknown marker values refuse (only 0 and the marker exist).
        let mut odd = marked;
        odd.identity_present = 2;
        assert_eq!(try_fold_vwho(&[odd]), None);
        assert_eq!(try_fold_vwho(&[marked, odd]), None);
    }

    #[test]
    fn try_fold_vwho_accepts_genuine_root_and_stack_zero() {
        // Validity comes from the marker, never from numeric zeros:
        // a MARKED uid 0 / stack 0 is genuine root identity and a
        // genuine stack-id 0 (both legitimate), never a refusal.
        let root = who_lane((0, 5, 0), 1, (3, 100, 300), true);
        let idle = VWho::default();
        let folded = try_fold_vwho(&[idle, root, idle]).expect("marked zeros qualify");
        assert_eq!((folded.uid, folded.cgroup, folded.stack), (0, 5, 0));
        assert_eq!(folded.calls, 3);
        // The same zeros UNMARKED refuse (no observed identity).
        let unmarked_root = who_lane((0, 5, 0), 1, (3, 100, 300), false);
        assert_eq!(try_fold_vwho(&[unmarked_root]), None);
    }

    #[test]
    fn try_fold_vwho_refuses_saturated_calls() {
        // The try_ N5 contract (same as try_fold_vagg): a saturated
        // input word or an overflowing sum refuses; stamps exempt.
        let marked = who_lane((1000, 123, 7), 4243, (1, 100, 100), true);
        let mut full = who_lane((0, 0, 0), 9, (u64::MAX, 0, 0), false);
        full.last_ns = u64::MAX;
        assert_eq!(try_fold_vwho(&[marked, full]), None);
        let mut big = who_lane((1000, 123, 7), 4243, (u64::MAX - 1, 50, 60), true);
        big.last_ns = u64::MAX;
        let small = who_lane((0, 0, 0), 9, (5, 70, 80), false);
        let folded = try_fold_vwho(&[marked, small]).expect("clean lanes qualify");
        assert_eq!(
            (folded.calls, folded.first_ns, folded.last_ns),
            (6, 70, 100)
        );
        assert_eq!(try_fold_vwho(&[big, small]), None);
    }

    #[test]
    fn ident_hash_is_stable_and_identity_scoped() {
        // Golden: FNV-1a over (fam=1, op=3, alg="cbc(aes)"+pad, drv=zeros)
        // computed by hand from the FNV spec (basis ^ bytes, * prime).
        let mut alg = [0u64; 16];
        alg[0] = u64::from_le_bytes(*b"cbc(aes)");
        let drv = [0u64; 16];
        let h1 = kcrypto_ident_hash(KFAM_SK, KOP_ENC, &alg, &drv);
        let h2 = kcrypto_ident_hash(KFAM_SK, KOP_ENC, &alg, &drv);
        assert_eq!(h1, h2);
        // res/ctx excluded by construction (not inputs); op/fam/bytes move it.
        assert_ne!(h1, kcrypto_ident_hash(KFAM_AEAD, KOP_ENC, &alg, &drv));
        assert_ne!(h1, kcrypto_ident_hash(KFAM_SK, KOP_DEC, &alg, &drv));
        let mut alg2 = alg;
        alg2[0] ^= 1;
        assert_ne!(h1, kcrypto_ident_hash(KFAM_SK, KOP_ENC, &alg2, &drv));
    }

    #[test]
    fn codecs_roundtrip_and_reject_short() {
        let mut key_bytes = [0u8; 260];
        key_bytes[0] = KFAM_SK;
        key_bytes[1] = KOP_ENC;
        key_bytes[2] = KRES_OK;
        key_bytes[3] = KCTX_PROC;
        key_bytes[4..12].copy_from_slice(b"cbc(aes)");
        let key = kagg_from_bytes(&key_bytes).expect("260B decodes");
        assert_eq!(key.fam(), KFAM_SK);
        assert_eq!(key.op(), KOP_ENC);
        assert_eq!(key.res(), KRES_OK);
        assert_eq!(key.ctx(), KCTX_PROC);
        assert_eq!(key.alg()[0], u64::from_le_bytes(*b"cbc(aes)"));
        assert!(kagg_from_bytes(&key_bytes[..259]).is_none());
        assert!(kagg_from_bytes(&[0u8; 261]).is_none());

        let mut val_bytes = [0u8; 120];
        val_bytes[0] = 5;
        val_bytes[16] = 5;
        let val = vagg_from_bytes(&val_bytes).expect("120B decodes");
        assert_eq!(val.calls, 5);
        assert_eq!(val.ok, 5);
        assert_eq!(val.lat, [0; 8]);
        assert!(vagg_from_bytes(&val_bytes[..119]).is_none());

        let mut ctl_bytes = [0u8; 48];
        ctl_bytes[0] = KCTL_IDENT;
        let ctl = kctl_from_bytes(&ctl_bytes).expect("48B decodes");
        assert_eq!(ctl.kind, KCTL_IDENT);
        assert!(kctl_from_bytes(&ctl_bytes[..47]).is_none());
    }

    #[test]
    fn twins_ignore_post_nul_padding() {
        // Fix wave (G-I1): heap garbage past the NUL must not move the
        // hashes — padded and garbage-suffixed names hash identically.
        let mut clean = [0u64; 16];
        clean[0] = u64::from_le_bytes(*b"sha256\0\0");
        let mut dirty = clean;
        dirty[1] = 0xDEAD_BEEF_DEAD_BEEF;
        dirty[15] = 0x0102_0304_0506_0708;
        let drv = [0u64; 16];
        assert_eq!(
            kcrypto_ident_hash(KFAM_ANY, KOP_ALLOC, &dirty, &drv),
            kcrypto_ident_hash(KFAM_ANY, KOP_ALLOC, &clean, &drv)
        );
        assert_eq!(
            kh_of(KFAM_ANY, KOP_ALLOC, KRES_OK, KCTX_PROC, &dirty, &drv),
            kh_of(KFAM_ANY, KOP_ALLOC, KRES_OK, KCTX_PROC, &clean, &drv)
        );
        // A full 128B name with no NUL hashes the full width (no
        // truncation): flipping the last byte still moves the hash.
        let full = [0x4141_4141_4141_4141u64; 16];
        let mut full2 = full;
        full2[15] ^= 1;
        assert_ne!(
            kh_of(KFAM_SK, KOP_ENC, KRES_OK, KCTX_PROC, &full, &drv),
            kh_of(KFAM_SK, KOP_ENC, KRES_OK, KCTX_PROC, &full2, &drv)
        );
    }

    #[test]
    fn kh_covers_full_row_with_golden() {
        // Goldens: FNV-1a over (fam, op, res, ctx, alg LE bytes, drv LE
        // bytes) computed by hand from the FNV spec (independent python
        // check, not compiler output) for alg="cbc(aes)"+pad, drv=zeros.
        let mut alg = [0u64; 16];
        alg[0] = u64::from_le_bytes(*b"cbc(aes)");
        let drv = [0u64; 16];
        assert_eq!(
            kh_of(KFAM_SK, KOP_ENC, KRES_OK, KCTX_PROC, &alg, &drv),
            0x8e83_4f55_dbe2_59a5
        );
        // res/ctx move the hash (row-scoped, unlike the identity hash).
        assert_eq!(
            kh_of(KFAM_SK, KOP_ENC, KRES_ERR, KCTX_PROC, &alg, &drv),
            0xd420_b807_aa39_0150
        );
        assert_eq!(
            kh_of(KFAM_SHASH, KOP_DIGEST, KRES_OK, KCTX_KTHREAD, &alg, &drv),
            0x00ea_318f_c071_25a5
        );
    }

    #[test]
    fn names_are_those_of_the_last_call() {
        let name = |text: &str| {
            let mut name = [0u8; 16];
            name[..text.len()].copy_from_slice(text.as_bytes());
            name
        };
        let older = VWho {
            comm: name("bash"),
            leader_comm: name("bash"),
            tid: 7,
            uid: 1000,
            stack: 3,
            caller: 11,
            calls: 1,
            first_ns: 10,
            last_ns: 10,
            identity_present: KWHO_IDENTITY_PRESENT,
            ..VWho::default()
        };
        // The process started another program, and ran on another CPU.
        let newer = VWho {
            comm: name("worker"),
            leader_comm: name("python3"),
            tid: 8,
            calls: 40,
            first_ns: 20,
            last_ns: 60,
            ..VWho::default()
        };
        let sum = try_fold_vwho(&[newer, older]).expect("one insertion");
        assert_eq!((sum.calls, sum.first_ns, sum.last_ns), (41, 10, 60));
        assert_eq!((sum.uid, sum.stack, sum.caller), (1000, 3, 11));
        assert_eq!((sum.tid, sum.comm), (8, name("worker")));
        assert_eq!(sum.leader_comm, name("python3"));
        // Two rows of one caller, in either order.
        let other = VWho {
            uid: 33,
            stack: 4,
            identity_present: KWHO_IDENTITY_PRESENT,
            ..newer
        };
        assert_eq!(older.with(other), Some(sum));
        assert_eq!(other.with(older), Some(sum));
        let full = VWho {
            calls: u64::MAX,
            ..older
        };
        assert_eq!(full.with(other), None);
    }

    #[test]
    fn who_codecs_roundtrip_and_reject_short() {
        let mut who_bytes = [0u8; size_of::<VWho>()];
        who_bytes[0..7].copy_from_slice(b"python3");
        who_bytes[16..20].copy_from_slice(&4243u32.to_le_bytes());
        who_bytes[20..24].copy_from_slice(&1000u32.to_le_bytes());
        who_bytes[24..32].copy_from_slice(&0x9cu64.to_le_bytes());
        who_bytes[32..36].copy_from_slice(&12u32.to_le_bytes());
        who_bytes[36..41].copy_from_slice(b"bash\0");
        who_bytes[52..56].copy_from_slice(&(-115i32).to_le_bytes());
        who_bytes[56..64].copy_from_slice(&7u64.to_le_bytes());
        who_bytes[64..72].copy_from_slice(&111u64.to_le_bytes());
        who_bytes[72..80].copy_from_slice(&222u64.to_le_bytes());
        who_bytes[80..84].copy_from_slice(&KWHO_IDENTITY_PRESENT.to_le_bytes());
        who_bytes[84..88].copy_from_slice(&0u32.to_le_bytes());
        who_bytes[88..95].copy_from_slice(b"python3");
        let who = vwho_from_bytes(&who_bytes).expect("104B decodes");
        assert_eq!(&who.comm[..7], b"python3");
        assert_eq!(who.tid, 4243);
        assert_eq!(who.uid, 1000);
        assert_eq!(who.cgroup, 0x9c);
        assert_eq!(who.ppid, 12);
        assert_eq!(&who.pcomm[..4], b"bash");
        assert_eq!(who.stack, -115);
        assert_eq!(who.calls, 7);
        assert_eq!(who.first_ns, 111);
        assert_eq!(who.last_ns, 222);
        assert_eq!(who.identity_present, KWHO_IDENTITY_PRESENT);
        assert_eq!(who._rsv, 0);
        assert_eq!(&who.leader_comm[..8], b"python3\0");
        assert!(vwho_from_bytes(&who_bytes[..103]).is_none());
        assert!(vwho_from_bytes(&[0u8; 105]).is_none());
        // The pre-F01 80B shape no longer decodes (layout pin moved).
        assert!(vwho_from_bytes(&[0u8; 80]).is_none());

        let mut params_bytes = [0u8; 16];
        params_bytes[0..4].copy_from_slice(&16u32.to_le_bytes());
        params_bytes[4..8].copy_from_slice(&16u32.to_le_bytes());
        params_bytes[8..12].copy_from_slice(&16u32.to_le_bytes());
        params_bytes[12..16].copy_from_slice(&32u32.to_le_bytes());
        let params = vparams_from_bytes(&params_bytes).expect("16B decodes");
        assert_eq!(params.blocksize, 16);
        assert_eq!(params.ivsize, 16);
        assert_eq!(params.min_keysize, 16);
        assert_eq!(params.max_keysize, 32);
        assert!(vparams_from_bytes(&params_bytes[..15]).is_none());
    }

    #[test]
    fn kconfig_wire_is_124_with_p2p3_tail() {
        // K1 head bytes unchanged (append-only extension); the K5 tail
        // carries the new offsets + flags, the ctx-v1 tail carries
        // the start-time offset + flag (ADR-0008 wire §wire), the F5
        // tail carries the group-leader offset + flag, the R4-M1
        // tail carries the name-scan bounds, the D3 tail word
        // carries the `crypto_type.tfmsize` member offset, and the
        // v0.5.0 P2/P3 tail carries the AEAD length + frontend-base
        // offsets with their resolution gates.
        let cfg = KConfig {
            sk_req_base: 32,
            task_real_parent: 1232,
            task_tgid: 1240,
            task_comm: 1808,
            cra_blocksize: 64,
            cra_ivsize: 0,
            cra_min_keysize: 72,
            cra_max_keysize: 76,
            parent_ok: 1,
            params_ok: 0,
            task_start_off: 1664,
            start_ok: 1,
            task_group_leader_off: 1392,
            gl_ok: 1,
            alg_name_len: 128,
            alg_drv_len: 64,
            type_tfmsize_off: 68,
            aead_assoclen_off: 40,
            aead_authsize_off: 0,
            aead_base_off: 8,
            sk_base_off: 24,
            aead_len_ok: 1,
            setkey_ok: 1,
            ..KConfig::default()
        };
        let wire = cfg.to_bytes();
        assert_eq!(wire.len(), KConfig::WIRE_SIZE);
        assert_eq!(u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]), 32);
        assert_eq!(
            u32::from_le_bytes([wire[44], wire[45], wire[46], wire[47]]),
            1232
        );
        assert_eq!(
            u32::from_le_bytes([wire[68], wire[69], wire[70], wire[71]]),
            76
        );
        assert_eq!(wire[72], 1);
        assert_eq!(wire[73], 0);
        assert_eq!(&wire[74..76], &[0, 0]);
        assert_eq!(
            u32::from_le_bytes([wire[76], wire[77], wire[78], wire[79]]),
            1664
        );
        assert_eq!(wire[80], 1);
        assert_eq!(&wire[81..84], &[0, 0, 0]);
        assert_eq!(
            u32::from_le_bytes([wire[84], wire[85], wire[86], wire[87]]),
            1392
        );
        assert_eq!(wire[88], 1);
        assert_eq!(&wire[89..92], &[0, 0, 0]);
        assert_eq!(
            u32::from_le_bytes([wire[92], wire[93], wire[94], wire[95]]),
            128
        );
        assert_eq!(
            u32::from_le_bytes([wire[96], wire[97], wire[98], wire[99]]),
            64
        );
        assert_eq!(
            u32::from_le_bytes([wire[100], wire[101], wire[102], wire[103]]),
            68
        );
        // v0.5.0 P2/P3 tail: the AEAD length + frontend-base offsets
        // with their resolution gates (a zero `aead_authsize_off` is
        // legit — `crypto_aead.authsize` is the first member — so the
        // gates, not the words, carry resolution; same discipline as
        // `start_ok`/`gl_ok`).
        assert_eq!(
            u32::from_le_bytes([wire[104], wire[105], wire[106], wire[107]]),
            40
        );
        assert_eq!(
            u32::from_le_bytes([wire[108], wire[109], wire[110], wire[111]]),
            0
        );
        assert_eq!(
            u32::from_le_bytes([wire[112], wire[113], wire[114], wire[115]]),
            8
        );
        assert_eq!(
            u32::from_le_bytes([wire[116], wire[117], wire[118], wire[119]]),
            24
        );
        assert_eq!(wire[120], 1);
        assert_eq!(wire[121], 1);
        assert_eq!(&wire[122..124], &[0, 0]);
    }

    #[test]
    fn kconfig_flags_decode_round_trips_through_wire() {
        // The live length join reads its outage gates back from the
        // `KCFG` bytes the BPF gated on — the decode must track
        // `to_bytes` exactly (gates, not words, carry resolution).
        let cfg = KConfig {
            aead_len_ok: 1,
            setkey_ok: 0,
            ..KConfig::default()
        };
        let wire = cfg.to_bytes();
        assert_eq!(wire.len(), KConfig::WIRE_SIZE);
        assert_eq!(kconfig_flags_from_bytes(&wire), Some((true, false)));
        let cfg = KConfig {
            aead_len_ok: 0,
            setkey_ok: 1,
            ..KConfig::default()
        };
        assert_eq!(
            kconfig_flags_from_bytes(&cfg.to_bytes()),
            Some((false, true))
        );
        // Any other length refuses (a truncated read is corrupt,
        // never a silent false).
        assert_eq!(kconfig_flags_from_bytes(&wire[..123]), None);
        assert_eq!(kconfig_flags_from_bytes(&[0u8; 125]), None);
    }

    #[test]
    fn head_and_lens_pack_roundtrip() {
        let head = kctl_pack_head(KFAM_AEAD, KOP_DEC, KRES_ERR, KCTX_KTHREAD);
        assert_eq!(head, 0x0000_0000_0101_0402);
        assert_eq!(kctl_pack_lens(8, 13), 0x0000_000d_0000_0008);
        assert_eq!(kctl_unpack_lens(0x0000_000d_0000_0008), (8, 13));
        assert_eq!(kctl_unpack_lens(kctl_pack_lens(0, 128)), (0, 128));
    }

    // NOTE (tier-2 C3 license MAJOR): the verdict truth-table
    // tests moved with their functions to `kryprobe-bpf-shared`
    // (owner-approved option A) — see that crate.

    #[test]
    fn vkeylen_codec_roundtrips_and_rejects_short() {
        // v0.5.0 P2: per-identity setkey-length state (last-writer
        // scalar state, never key bytes): success/failed tallies,
        // first/last success lengths, the rekey flag, and the last
        // failed errno.
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&3u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&1u64.to_le_bytes());
        bytes[16..20].copy_from_slice(&16u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&32u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&1u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&(-22i32).to_le_bytes());
        let state = vkeylen_from_bytes(&bytes).expect("32B decodes");
        assert_eq!(state.success_obs, 3);
        assert_eq!(state.failed_obs, 1);
        assert_eq!(state.first_len, 16);
        assert_eq!(state.last_len, 32);
        assert_eq!(state.mixed, 1);
        assert_eq!(state.last_status, -22);
        assert!(vkeylen_from_bytes(&bytes[..31]).is_none());
        assert!(vkeylen_from_bytes(&[0u8; 33]).is_none());
    }

    #[test]
    fn setkey_ident_hash_is_identity_scoped_and_disjoint() {
        // v0.5.0 P2: the KKEYLEN key is identity-scoped (fam + names,
        // like `kcrypto_ident_hash`) under the dedicated `KOP_SETKEY`
        // op tag — never an op hash, never a row hash — so setkey
        // state can neither collide with an op identity nor leak one
        // row's result/context into another's key length.
        let mut alg = [0u64; 16];
        alg[0] = u64::from_le_bytes(*b"cbc(aes)");
        let drv = [0u64; 16];
        let key = setkey_ident_hash(KFAM_SK, &alg, &drv);
        assert_eq!(key, setkey_ident_hash(KFAM_SK, &alg, &drv));
        assert_ne!(key, kcrypto_ident_hash(KFAM_SK, KOP_ENC, &alg, &drv));
        assert_ne!(key, kcrypto_ident_hash(KFAM_SK, KOP_DEC, &alg, &drv));
        assert_ne!(key, kh_of(KFAM_SK, KOP_ENC, KRES_OK, KCTX_PROC, &alg, &drv));
        assert_ne!(key, setkey_ident_hash(KFAM_AEAD, &alg, &drv));
        let mut alg2 = alg;
        alg2[0] ^= 1;
        assert_ne!(key, setkey_ident_hash(KFAM_SK, &alg2, &drv));
    }

    #[test]
    fn setkey_ident_words_pad_canonical_and_truncate() {
        // v0.5.0 P2 host join: report-side algorithm/driver strings
        // rebuild the exact 128B NUL-padded lanes the BPF hashed
        // (canonical past the NUL, like the BPF twin); overlong
        // input truncates to the lane (kernel names never exceed
        // 127+NUL — the truncation arm is hostile-input-only).
        let words = setkey_ident_words("cbc(aes)");
        assert_eq!(words[0], u64::from_le_bytes(*b"cbc(aes)"));
        assert_eq!(&words[1..], &[0u64; 15]);
        let empty = setkey_ident_words("");
        assert_eq!(empty, [0u64; 16]);
        // A full-width 128B name with no NUL hashes the full width.
        let full = "a".repeat(128);
        assert_eq!(setkey_ident_words(&full), [0x6161_6161_6161_6161u64; 16]);
        // Overlong input truncates (never panics, never over-reads).
        let long = "b".repeat(300);
        assert_eq!(setkey_ident_words(&long), [0x6262_6262_6262_6262u64; 16]);
        // The join agrees with the word-level hash on padded lanes.
        let mut alg = [0u64; 16];
        alg[0] = u64::from_le_bytes(*b"xts(aes)");
        let drv = [0u64; 16];
        assert_eq!(
            setkey_ident_hash(KFAM_SK, &setkey_ident_words("xts(aes)"), &drv),
            setkey_ident_hash(KFAM_SK, &alg, &drv)
        );
    }
}
