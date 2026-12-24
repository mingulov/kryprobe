<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# kcrypto capture allowlist (K1 sensor v0.1 + K5 attribution)

Closed list of everything the kcrypto fexit sensor stores in
`KCFG`/`KAGG`/`KTOT`/`KIDN`/`KRING` (K1) plus
`KWHO`/`KSTACK`/`KERR`/`KPARAMS` (K5 attribution) plus `KDROPS`
(fix-wave pre-`KTOT` site counters). Anything not on
this list is not captured; the [NEVER](#never-list) section names the
categories the sensor must never read. Field order and sizes twin
`crates/bpf-kcrypto/src/bin/kcrypto.rs` (BPF owns the originals) and
`crates/kryprobe-abi/src/kcrypto_agg.rs` (userspace mirrors).

Change discipline (deliberate friction, brief Step 2): each mirror
struct carries a manually-maintained `FIELDS` list; the test
`allowlist_field_set_matches_docs`
(`crates/kryprobe-abi/tests/kcrypto_allowlist.rs`) pins every list
against a hardcoded expectation AND against this doc (each field must
appear backticked below). The privileged `canary_kcrypto` suite
(`crates/kryprobe-privilege/tests/kcrypto_canary.rs`) byte-scans every
map + ring dump for `KPROBE-CANARY` markers planted in key, IV, and
plaintext fixture buffers. A new captured field moves all four —
struct, `FIELDS`, this doc, canary reasoning — or fails the build.

Privacy anchor: kp2 §9 ("Privacy boundary"). kp2 §9 forbids reading or
publishing keys, IV, nonce, plaintext, ciphertext, AAD, digest
outputs, signatures, RNG output, scatterlist contents, arbitrary
buffers, and callback private data; it allows only bounded
algorithm/driver/module names, family and operation, scalar byte
counts, return/error class, timestamps, PID/TGID/comm/cgroup metadata,
and kernel/build metadata. Every field below cites the §9 category it
falls under (plus the sharper kp2 section where one exists).

## `KCFG`: loader-written config, not observations (124B `KConfig`)

Written once by `load_kcrypto_configured` from live-BTF resolution
(`kconfig_from_offsets`); never touched by traffic. WHY: kernel/build
metadata (kp2 §9) — the running kernel's struct layout, without which
the BPF cannot chase request→tfm→algorithm.

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `sk_req_base` | u32 | BTF `skcipher_request.base` | kernel layout metadata |
| `async_tfm` | u32 | BTF `crypto_async_request.tfm` | kernel layout metadata |
| `tfm_alg` | u32 | BTF `crypto_tfm.__crt_alg` | kernel layout metadata |
| `alg_name` | u32 | BTF `crypto_alg.cra_name` | kernel layout metadata |
| `alg_drv` | u32 | BTF `crypto_alg.cra_driver_name` | kernel layout metadata |
| `task_flags` | u32 | BTF `task_struct.flags` | kernel layout metadata |
| `pf_kthread` | u32 | `PF_KTHREAD` (`linux/sched.h`) | kernel constant; doubles as the unconfigured gate (all-zero KCFG skips observations) |
| `aead_cryptlen_off` | u32 | BTF `aead_request.cryptlen` | kernel layout metadata |
| `ahash_nbytes_off` | u32 | BTF `ahash_request.nbytes` | kernel layout metadata |
| `shash_base` | u32 | BTF `crypto_shash.base` | kernel layout metadata (replaces the retired C3 hardcoded-0 link: @0 on 7.0, @8 on 6.12) |
| `akcipher_base` | u32 | BTF `crypto_akcipher.base` | kernel layout metadata (@8 on 7.3 — route-scoped prerequisite proven per akcipher hook (0 when unproven, then unread), never hardcoded) |
| `task_real_parent` | u32 | BTF `task_struct.real_parent` (K5) | kernel layout metadata |
| `task_tgid` | u32 | BTF `task_struct.tgid` (K5) | kernel layout metadata |
| `task_comm` | u32 | BTF `task_struct.comm` (K5) | kernel layout metadata |
| `cra_blocksize` | u32 | BTF `crypto_alg.cra_blocksize` (K5) | kernel layout metadata |
| `cra_ivsize` | u32 | BTF per-family ivsize member (K5) | kernel layout metadata |
| `cra_min_keysize` | u32 | BTF per-family min-keysize member (K5) | kernel layout metadata |
| `cra_max_keysize` | u32 | BTF per-family max-keysize member (K5) | kernel layout metadata |
| `parent_ok` | u8 | nonzero iff the parent offsets resolved (K5) | resolution flag, not an observation |
| `params_ok` | u8 | nonzero iff the params members + `tfmsize` layout resolved AND the `crypto_alloc_tfm_node` shape is proven (arg1 at THE `crypto_type`, `void *` return — K5 alloc provenance) | resolution flag, not an observation; also pre-gates the BPF alloc chase |
| `_pad2` | 2B | zero | reserved, always 0 |
| `task_start_off` | u32 | BTF `task_struct.start_time` (ctx-v1) | kernel layout metadata |
| `start_ok` | u8 | nonzero iff the start offset resolved (ctx-v1) | resolution flag, not an observation |
| `_pad3` | 3B | zero | reserved, always 0 |
| `task_group_leader_off` | u32 | BTF `task_struct.group_leader` (ctx-v1, F5) | kernel layout metadata |
| `gl_ok` | u8 | nonzero iff the group-leader offset resolved (ctx-v1, F5) | resolution flag, not an observation |
| `_pad4` | 3B | zero | reserved, always 0 |
| `alg_name_len` | u32 | BTF `crypto_alg.cra_name` array extent, clamped to 128 (R5-M1) | kernel layout metadata (read bound + scan backstop, not an observation) |
| `alg_drv_len` | u32 | BTF `crypto_alg.cra_driver_name` array extent, clamped to 128 (R5-M1) | kernel layout metadata (read bound + scan backstop, not an observation) |
| `type_tfmsize_off` | u32 | BTF `crypto_type.tfmsize` member offset | kernel layout metadata (alloc-chase fix: the alloc return is `tfmsize` bytes before the `crypto_tfm`) |
| `aead_assoclen_off` | u32 | BTF `aead_request.assoclen` (v0.5.0 P3) | kernel layout metadata |
| `aead_authsize_off` | u32 | BTF `crypto_aead.authsize`, frontend-relative (v0.5.0 P3) | kernel layout metadata (zero is a legitimate offset — resolution rides `aead_len_ok`) |
| `aead_base_off` | u32 | BTF `crypto_aead.base` (v0.5.0 P2/P3) | kernel layout metadata (base→frontend denormalization) |
| `sk_base_off` | u32 | BTF `crypto_skcipher.base` (v0.5.0 P2) | kernel layout metadata (base→frontend denormalization) |
| `aead_len_ok` | u8 | nonzero iff the three P3 words resolved (v0.5.0 P3) | resolution flag, not an observation |
| `setkey_ok` | u8 | nonzero iff both frontend-base words resolved (v0.5.0 P2) | resolution flag, not an observation |
| `ahash_base_ok` | u8 | nonzero iff `ahash_base_off` resolved | resolution flag, not an observation |
| `_pad5` | 1B | zero | reserved, always 0 |
| `ahash_base_off` | u32 | BTF `crypto_ahash.base` | kernel layout metadata |
| `alg_flags_off` | u32 | BTF `crypto_alg.cra_flags` (0 = not known) | kernel layout metadata |

## `KAGG` key: attribution head + identity (260B `KAgg`)

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `fam` | u8 | probe site (skcipher/AEAD/ahash/shash/akcipher/RNG/alloc) | family (kp2 §9: family and operation) |
| `op` | u8 | probe site (alloc/enc/dec/digest/finup/reset; destroy — see below) | operation (kp2 §9: family and operation) |
| `res` | u8 | classified return value (`KRES_OK/ERR/QUEUED/UNOBSERVED`) | return/error class (kp2 §9; semantics kp2 §5) |
| `ctx` | u8 | current-task flags vs `pf_kthread` (proc/kthread/unknown) | coarse process-vs-kthread attribution (kp2 §9 PID/TGID/comm/cgroup category, hardened: no raw IDs — see Attribution) |
| `alg` | 128B | `cra_name` (or requested alloc name), NUL-padded whole; the probe read stops at the resolved extent (R5-M1; the alloc lane copies the caller string with the NUL-stopping helper, R6-M1) | bounded algorithm name (kp2 §9) |
| `drv` | 128B | `cra_driver_name`, NUL-padded whole (zeros on alloc: driver not chosen yet); the probe read stops at the resolved extent (R5-M1) | bounded driver name (kp2 §9) |

Destroy rows never materialize: a final release frees the transform
before `crypto_destroy_tfm` returns. Zeroing before free does not make
an exit-edge read safe or guarantee that freed storage still contains
zeroes. This program reads no target memory or arguments and counts
only `destroy_skip` (or `cfg_fail` when unconfigured). The attached
program and reserved op/result IDs remain; no `op=DESTROY` identity
or final-free proof is supplied by this profile.

## `KAGG`/`KTOT` value: counters + stamps (120B `VAgg`)

Per-CPU lanes, userspace-folded (`fold_vagg`: saturating sums, min
`first_ns` over busy lanes, max `last_ns`).

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `calls` | u64 | observations attributed to this row | return/error class tallies (kp2 §9; kp2 §5 `immediate_results`) |
| `bytes` | u64 | request `cryptlen`/`nbytes`, shash `len` arg, akcipher sync `slen` word, RNG reset `slen` word (sizes only) | scalar byte counts (kp2 §9; kp2 §6 request size) |
| `ok` | u64 | return 0 / valid alloc pointer | return/error class tallies (kp2 §9; kp2 §5) |
| `errors` | u64 | other-negative return / `ERR_PTR` (bad-tag decrypt proven live) | return/error class tallies (kp2 §9; kp2 §5) |
| `queued` | u64 | `-EINPROGRESS`/`-EBUSY` return | return/error class tallies (kp2 §9; kp2 §5). Honest zero on sync hosts (no async source; same gap as K0 P4) |
| `first_ns` | u64 | first seen-edge `ktime` per lane | timestamps (kp2 §9) |
| `last_ns` | u64 | last seen-edge `ktime` per lane | timestamps (kp2 §9) |
| `lat` | 8×u64 | never written | reserved zeros: no durations from a single edge (C4; absent from kp2 §5 schema) |

## `KIDN`: first-seen gate + overflow counters (key u64 → value u8)

- Key: `kcrypto_ident_hash` = FNV-1a over (`fam`, `op`, 128 `alg`
  bytes, 128 `drv` bytes). Name-free derived join key (kp2 §7: the
  ring stays control-event-only; kp2 §8 capture integrity).
- Value: `0` for a first-seen gate entry; saturating per-identity
  `KAGG`-full overflow count on the overflow path (kp2 §8: identity /
  attribution overflows published, never silent loss).
- Reserved key `KIDN_DROPS` (`u64::MAX`): ring-reserve-failure counter,
  saturating (kp2 §8 capture integrity: reserve failures surface here
  instead of vanishing).
- C9 corner: a full `KIDN` (257th+ distinct identity) stays SILENT by
  design — a per-observation `OVERFLOW` there would flood the ring
  (kp2 §7: rare control events only). Observable via the
  `KTOT`-vs-`ΣKAGG` gap (K2 publishes as `attribution_overflow`) + the
  `KIDN` dump showing full; totals preserved.
- Alloc rows' requested-name hashes are cross-run STABLE (the K5
  fix wave NUL-canonicalizes both names in `observe()` before hashing:
  bytes past the first NUL are zeroed, so heap padding no longer
  splits logical identities into phantom keys). Joins hold within and
  across runs; the suite still matches alloc rows by decoded string
  where display equality is the question.

## `KRING`: control events, name-free (48B `KCtl`)

`IDENT` + `OVERFLOW` only; `GENCHANGE`/`GAP`/`HEALTH` reserved, never
emitted (kp2 §7 ring discipline; the privileged suite zero-pins the
reserved kinds). `IDENT` = `key_hash` + packed header: the full
identity lives in the `KAGG` row created on first-seen, userspace
joins by hash; the ring carries no names by construction.

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `kind` | u8 | `KCTL_IDENT` / `KCTL_OVERFLOW` | control-event kind (kp2 §7 ring uses) |
| `_p` | 3B | zero | padding, always 0 |
| `key_hash` | u64 | `kcrypto_ident_hash` of the gated identity | name-free join key (kp2 §7; kp2 §9 boundary) |
| `val0` | u64 | packed head `fam\|op<<8\|res<<16\|ctx<<24` | filter attribution without a map join (kp2 §9 family/operation/class fields, packed) |
| `val1` | u64 | packed NUL-scanned name lengths `alg_len\|drv_len<<32` | scalar length metadata (kp2 §9 scalar counts; lengths, never names) |
| `val2` | u64 | first-seen `ktime` ns | timestamps (kp2 §9) |
| `val3` | u64 | zero | reserved, always 0 |

## `KWHO` rows in the older reports (`KWhoKey`, K5)

`KWHO` is a per-CPU hash with the key of [`KCTX`](#kctx-key-accounting-identity-48b-kctxkey-ctx-v1).
The object declares 2048 entries. The loader creates `KWHO` and `KCTX` with up to
16,384 each ([ADR-0014](decisions/ADR-0014.md)). The older reports add its rows up by:

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `kh` | u64 | FNV-1a over the full `KAgg` row (`fam`/`op`/`res`/`ctx` + `alg`/`drv` words) | name-free join key (same discipline as `KIDN`) |
| `tgid` | u32 | `bpf_get_current_pid_tgid` high 32 | PID/TGID metadata (kp2 §9; raw identity is owner-approved for K5, superseding the v0.1 no-raw-IDs hardening below) |
| `_pad` | u32 | zero | padding, always 0 |

## `KWHO` value: caller identity + tallies (104B `VWho`, K5)

First-seen fields are written once at insert; the hit path updates
only `calls`, `last_ns`, `tid`, `comm`, `leader_comm` (last-writer). The kernel
initializes only the inserting CPU lane from the insert value and
zeroes every other lane, so `identity_present` marks exactly the
lane whose `BPF_NOEXIST` insert created the key (other lanes stay
unmarked even after count updates); userspace folds
insertion-frozen identity from that unique marked lane and refuses
missing/conflicting provenance rather than reading unmarked zeros
as observed identity.

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `comm` | 16B | `bpf_get_current_comm` (last-writer) | comm metadata (kp2 §9) |
| `tid` | u32 | `bpf_get_current_pid_tgid` low 32 (last-writer) | PID/TGID metadata (kp2 §9) |
| `uid` | u32 | `bpf_get_current_uid_gid` low 32 | caller identity metadata (kp2 §9) |
| `cgroup` | u64 | `bpf_get_current_cgroup_id` | cgroup metadata (kp2 §9) |
| `ppid` | u32 | parent `tgid` via `task_struct.real_parent` chase (iff `parent_ok`, else 0) | PID/TGID metadata (kp2 §9) |
| `pcomm` | 16B | parent `comm` via the same chase (iff `parent_ok`, else zeros) | comm metadata (kp2 §9) |
| `stack` | i32 | `bpf_get_stackid` first-seen id (negative = helper errno, no row) | kernel-stack reference (kp2 §9 kernel metadata; IPs, never contents) |
| `calls` | u64 | observations attributed to this row | return/error class tallies (kp2 §9) |
| `first_ns` | u64 | first seen-edge `ktime` per lane | timestamps (kp2 §9) |
| `last_ns` | u64 | last seen-edge `ktime` per lane | timestamps (kp2 §9) |
| `identity_present` | u32 | `1` on the inserting lane only, else `0` | provenance tag (kp2 §9: qualifies which lane carries observed identity) |
| `_rsv` | u32 | zero | reserved, always 0 |
| `leader_comm` | 16B | `comm` of the first thread of the process (last-writer; iff `parent_ok` + `gl_ok`, else zeros) | comm metadata (kp2 §9) |
| `caller` | 8B | return address of the hooked function: an address in the code of its caller, never in its data (fexit only, else 0) | kernel code address, as in the stacks |

## `KSTACK`: kernel stacks by id (K5)

`BPF_MAP_TYPE_STACK_TRACE`, 1024 entries: key u32 stack id → value
127 × u64 kernel IPs. Written implicitly by `bpf_get_stackid`
(first-seen per key only, never per event). Symbolized userspace-side
against `/proc/kallsyms` (best-effort; an IP without a certain name keeps
`sym: null`).

## `KERR`: first ERR return per `kh` (K5)

Plain hash `u64 → i32`, 1024 entries, insert-if-absent only: the raw
`i32` return of the first ERR-verdict event for that `kh` (ERR-only
gate — a positive return such as decrypt's output length, or a
queued return, is not an errno and records 0, never consuming the
slot; alloc path: the decoded negative errno of an `ERR_PTR`; void destroy never
records). Return/error class (kp2 §9; kp2 §5).

## `KPARAMS`: per-`kh` crypto parameters (16B `VParams`, K5)

Plain hash `u64 → VParams`, 1024 entries, insert-if-absent only,
written iff `params_ok` and the `crypto_alg` address is known (failed
allocs have no `alg`: no row, and userspace omits the keys — never
zero-filled). Per-family BTF member reads, fail-soft zeros on probe
faults.

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `blocksize` | u32 | `cra_blocksize` | kernel/build metadata (algorithm properties, not material) |
| `ivsize` | u32 | per-family ivsize member (0-legit: ECB has no IV) | kernel/build metadata (a size, never IV bytes) |
| `min_keysize` | u32 | per-family min-keysize member | kernel/build metadata (a bound, never key bytes) |
| `max_keysize` | u32 | per-family max-keysize member | kernel/build metadata (a bound, never key bytes) |

## `KKEYLEN`: per-identity setkey-length state (32B `VKeyLen`, v0.5.0 P2)

Per-CPU hash `u64 → VKeyLen`, 1024 entries, written by the
skcipher/AEAD setkey fexit legs only. The host folds the CPUs; lengths
that differ between them read as mixed.
The key is the setkey identity hash (family + canonical
`cra_name`/`cra_driver_name` under the dedicated setkey domain tag —
identity-scoped, never result/context). The value is scalar
state: success/failed tallies, first/last successful lengths,
the rekey flag, and the errno of one observed failure. Setkey emits no `KAGG`
row and touches no aggregate lane — this map is its only record.

The legs read arg0 (the frontend transform, for the identity chase)
and arg2 (the scalar key length — the capture) and never arg1 (the
key buffer): no read in the setkey path touches key bytes, so no
key material can land here by construction. A missing row means
"no setkey observed" (userspace renders unknown — never zero).

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `success_obs` | u64 | successful setkey observations (`status == 0`) | return/error class tallies (kp2 §9) |
| `failed_obs` | u64 | failed setkey observations (`status != 0`) | return/error class tallies (kp2 §9) |
| `first_len` | u32 | first successful key length | scalar byte count (kp2 §9; a length, never key bytes) |
| `last_len` | u32 | last successful key length | scalar byte count (kp2 §9; a length, never key bytes) |
| `mixed` | u32 | nonzero iff two distinct successful lengths were observed | coverage flag (kp2 §8: rekeyed lengths render unknown, never a guess) |
| `last_status` | i32 | native errno of one failed setkey: the last on its CPU, with no order between CPUs | return/error class (kp2 §9) |

## `KTFMKEY`: length of the key that a transform has (16B `VTfmKey`)

Hash `u64 → VTfmKey`, 16,384 entries: address of the transform → address of its
algorithm and the length of the key (u32). The four setkey hooks (skcipher,
AEAD, shash and ahash) write it from the length argument, never from the key.
A failed setkey and the end of the transform remove the entry. The addresses are
keys only and never leave the kernel and KryProbe.

## `KKEYAT`: where a driver keeps the length of a key (32B `VKeyAt`)

Hash `u64 → VKeyAt`, 4,096 entries, written by userspace before the capture, from
type data of the kernel: distances only. For a key that was set before the
capture the sensor reads one u32 there, the length, and drops it unless it is
16, 24 or 32. It never reads the key next to it.

## `KQUEUED`: requests to drivers with a queue (24B `VQueued`)

Hash of task and request address → address of the transform, address of the
algorithm, and number of bytes; 4,096 entries. Written when a request to an
asynchronous driver starts, removed when the call returns.

## `KATTRLOSS`: WHO-loss flag (F02; per-CPU `u64` x 25 program slots)

`KWHO`/`KERR`/`KPARAMS`/`KKEYLEN` insert-failure flag: each failure bumps the
failing program's slot on the current CPU, each increment saturating
at 255; the host folds CPU x program slots with saturation at 255
into the `who_drops` diagnostic (kp2 §8: attribution loss surfaces
here instead of vanishing; separate from `KIDN_DROPS` so ring loss
and attribution loss stay distinguishable). The flag is independent
of `KIDN` capacity (a full identity gate no longer hides caller-map
insertion loss), and it is a flag, never an exact lost-call count —
`KIDN` keeps all its entries for identity gating. A missing or
unreadable map refuses measurement (never healthy-zero).
(Insert failures only — queued chase-skips ride `KQSKIP` below.)

## `KQSKIP`: queued-omission counter (tier-2 C5; exact per-CPU `u64` x 25 program slots)

Deliberate-omission counter: each time a gated raw leg skips its
length/chase/name reads on a queued return, it bumps its own
program slot on the current CPU (plain saturating `u64` — exact,
saturates only at `u64::MAX`). The host folds CPU x program
slots exactly: the conservation oracle reconciles
`KTOT == ΣKAGG + KQSKIP` against it, and the integrity summary
reports it as `queued_attribution_omissions`, separately from
the `KATTRLOSS` insert-failure flag (an omission attempts no
insertion, so sharing that flag would misreport it). A missing
or unreadable map refuses measurement (never healthy-zero).

## `KCTX` key: accounting identity (48B `KCtxKey`, ctx-v1)

Per-context accounting key: the `kh` row hash plus the event-time
caller context (cgroup id, tgid, uid, task start-time discriminator,
the calling function of the kernel).
Zeros mean unreadable (own explicit bucket, never merged).

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `kh` | u64 | `kh_of` over the full `KAgg` row | name-free derived join key (kp2 §7/§8) |
| `cgroup` | u64 | `bpf_get_current_cgroup_id` at event time (0 = unreadable) | cgroup metadata (kp2 §9) |
| `tgid` | u32 | event-time thread-group id | PID/TGID metadata (kp2 §9) |
| `uid` | u32 | event-time uid (low 32) | uid metadata (kp2 §9) |
| `start_ns` | u64 | `task_struct.group_leader->start_time` via BTF offsets, iff `start_ok` + `gl_ok` (0 = unreadable) | process-lifetime discriminator (kp2 §9) |
| `key_bytes` | u32 | length of the key in use, from `KTFMKEY` or `KKEYAT` (0 = none, or not known) | scalar byte count (kp2 §9; a length, never key bytes) |
| `errno` | i32 | the return value of a call that failed, else 0 | return/error class (kp2 §9) |
| `caller` | u64 | return address of the hooked function (0 = not readable) | kernel code address, as in the stacks: tells the users of the crypto API in one process apart |

## `KCTX` value: context counters (112B `VCtx`, ctx-v1)

Per-CPU lanes, userspace-folded (`fold_vctx`: saturating sums, min
`first_ns` over busy lanes, max `last_ns`). Same discipline as
`VAgg` minus the always-zero `lat` histogram (C4: no durations from a
single edge). The v0.5.0 P3 AEAD tail folds alongside (sums and
unknown-tallies saturate; the tag width rides the unique agreed
value, any disagreement folds to mixed with a zeroed value). The
AEAD legs are the only tail writers — non-AEAD rows hold zeros.

| Field | Bytes | Source | WHY (kp2 §9) |
|---|---|---|---|
| `calls` | u64 | observations attributed to this row | return/error class tallies (kp2 §9) |
| `bytes` | u64 | request sizes only | scalar byte counts (kp2 §9) |
| `ok` | u64 | return 0 / valid alloc pointer | return/error class tallies (kp2 §9) |
| `errors` | u64 | other-negative return / `ERR_PTR` | return/error class tallies (kp2 §9) |
| `queued` | u64 | `-EINPROGRESS`/`-EBUSY` return | return/error class tallies (kp2 §9) |
| `first_ns` | u64 | first seen-edge `ktime` per lane | timestamps (kp2 §9) |
| `last_ns` | u64 | last seen-edge `ktime` per lane | timestamps (kp2 §9) |
| `assoclen_bytes` | u64 | summed `aead_request.assoclen` over assoclen-valid AEAD observations (v0.5.0 P3) | scalar byte counts (kp2 §9; lengths, never AAD bytes) |
| `assoclen_unknown` | u64 | AEAD observations whose `assoclen` chase failed (v0.5.0 P3) | scalar omission count (kp2 §8 capture integrity) |
| `cryptlen_bytes` | u64 | summed `aead_request.cryptlen` over cryptlen-valid AEAD observations (v0.5.0 P3) | scalar byte counts (kp2 §9; validity-gated, unlike the legacy `bytes` head word) |
| `cryptlen_unknown` | u64 | AEAD observations whose `cryptlen` chase failed (v0.5.0 P3) | scalar omission count (kp2 §8) |
| `authsize_value` | u32 | tag width while unmixed (v0.5.0 P3) | scalar byte count (kp2 §9; a width, never tag bytes) |
| `authsize_mixed` | u32 | nonzero iff distinct tag widths were observed (v0.5.0 P3) | coverage flag (kp2 §8: mixed widths render unknown, never a guess) |
| `authsize_known` | u64 | AEAD observations with a valid `authsize` chase (v0.5.0 P3) | scalar observation count (kp2 §8) |
| `authsize_unknown` | u64 | AEAD observations whose `authsize` chase failed (v0.5.0 P3) | scalar omission count (kp2 §8) |

## `KCTX_DROPS` / `KCTLCLOSED` / `KCTLCOUNT` / `KCTXOVF` (ctx-v1 control)

- `KCTX_DROPS`: per-CPU array, one exact `u64` slot per program (22):
  refused `KCTX` inserts (map full). The host adds all slots and CPUs. Scalar count (kp2 §8/§9).
- `KCTLCLOSED`: array, 1 byte: fence closed flag (0 open, nonzero
  closed). Control flag, not an observation.
- `KCTLCOUNT`: per-CPU array, one `u64` slot per program (22): active-writer
  count for the fence drain-wait. Control count, not an observation.
- `KCTXOVF`: hash map u64 → u8, 1024 entries: first-per-`kh`
  `CTX_OVERFLOW` gate (key = `kh`, value = 1). Name-free gate (kp2 §7).

## `KDROPS`: pre-`KTOT` skip sites (8 per-CPU u64, fix wave)

Per-CPU array, 8 entries: one exact `u64` counter per pre-`KTOT` skip
site (`cfg_fail` / `fret_fail` / `arg_null` / `chase_fail` /
`name_fail` / `destroy_skip` / two spares, reserved). Every BPF
`return 0` before the `KTOT` update bumps its site (`fret_fail` stays 0 since
0.7.0: reading the return value cannot fail any more); userspace folds
lanes and surfaces per-site coverage counters. Scalar skip counts
only — no identities, no names (kp2 §8 capture integrity, kp2 §9
scalar counts). The configured destroy site always counts (C7: live
transform identity is unavailable at the exit edge); it is separately keyed and excluded from loss
verdicts, still counted (never silent).

## Calls the kernel skips: fexit guard-skips (fix wave, G-C1)

The kernel does not run a program on a CPU where a run of the same
program has not ended. A task that is preempted inside a probe leaves
such a run open for as long as it waits, and the calls that other tasks
make through the same function on that CPU meanwhile are not observed.
No path inside the programs can see this, so `KDROPS` stays zero.

The kernel counts these skips for each program. Reports carry the sum as
`kernel_misses` ([ADR-0013](decisions/ADR-0013.md)), and any skip makes
`aggregate_counts` partial. It counts probe
runs, not calls: some calls run two probes. For `cbc(aes)`, which runs one,
calls seen plus `kernel_misses` equalled the calls made in every guest run
below.

How many calls are lost depends on how many busy tasks share a CPU, not
on the call rate alone. On 7.3.9 with 2 CPUs, 200,000 64-byte
`cbc(aes)` encryptions at full speed lost none with one process per CPU,
26 % with two and 40 % with three; 600,000 from six unpinned processes
lost 31 % to 48 %.

It also depends on the preemption mode of the kernel: see [missed calls on busy
CPUs](kcrypto-support.md#missed-calls-on-busy-cpus).

Earlier versions of this page gave 0.2 % as the ceiling and called the
loss uncountable. Neither holds.

## Attribution: `ctx` classifier, no raw IDs (v0.1; K5 supersedes)

K5 (this doc's `KWHO`/`KSTACK`/`KERR`/`KPARAMS` sections above)
supersedes the v0.1 hardening by owner decision: raw tgid/tid, comm,
uid, cgroup id, parent, and kernel-stack references are captured (all
inside the kp2 §9 "PID/TGID/comm/cgroup metadata" allowance — the
v0.1 sensor deliberately captured a subset).

The v0.1 sensor captures NO PID, TGID, comm, or cgroup id — only the
`ctx` classifier (`PROC` / `KTHREAD` / `SOFTIRQ` / `UNKNOWN`) derived from the
current task's flags word and the CPU's `preempt_count`. That is a deliberate privacy-hardened
subset of the kp2 §9 "PID/TGID/comm/cgroup metadata" allowance:
enough for kp2 §8 attribution coverage (process vs kernel-thread
split), nothing that identifies a task. (The brief's "context/cgroup
id" parenthetical is aspirational: no cgroup id exists in any v0.1
struct.) Since 0.9.0 a call in a softirq is `SOFTIRQ`, and its row names no
process, user or cgroup: the interrupted task did not ask for the work. A
realtime kernel (`PREEMPT_RT`) counts softirqs in another place; there such
calls are charged to the task that ran them.

Pointers are never stored either: the current-task pointer feeds only
a null check, and request/tfm pointers feed only the offset chase —
addresses never land in any map or ring record.

## Lifecycle payload: userspace-derived, no new capture (T05)

Payload-v1 (`schemas/kcrypto-lifecycle-v1.schema.json`, a
standalone report-JSON profile — not carried in the v0 event
envelope, which has no `backend_payload`; carriage deferred to an
envelope ADR) is derived in userspace by the pure
`LifecycleReducer` from already-captured edges — it reads no new
kernel state and adds no BPF map/ring field (outside the
`FIELDS`/canary pin; guarded instead by the payload-v1 validator
and its contract vectors).

| Field | Source | WHY (kp2 §9) |
|---|---|---|
| `request_id` | reducer id, rendered per-run opaque | correlation handle, not an address |
| `tfm_id` | submit-carried transform id or null | correlation handle, not an address |
| `terminal` | `sync`/`callback`/`unknown` disposition join | return/error class |
| `status` | exact native errno or null | return/error class |
| `duration_ns` | submit-to-terminal span or null | timestamp difference |

No payload-v1 field carries key material, buffer contents, or
pointers: ids are opaque handles, `status` is a scalar errno, and
`duration_ns` is a timestamp difference. Anything else in a
lifecycle payload is a validator finding, not data. (Producer
obligation: the schema checks ID shape, not provenance — the
future producer must derive ids opaquely, never from addresses;
validation cannot prove that.)

### Enriched payload-v2 fields (tier-2 U2)

Payload-v1 (`kryprobe.kcrypto.lifecycle/v1`) keeps exactly the
six fields above — the contract released at v0.4.0. The three
submit-pinned evidence words below ride payload-v2 only
(`kryprobe.kcrypto.lifecycle/v2`,
`schemas/kcrypto-lifecycle-v2.schema.json`), never v1:

| Field | Source | WHY (kp2 §9) |
|---|---|---|
| `tfm_flags` | allocation-time `crypto_tfm.crt_flags` word pinned at submit (the `tfm_flags_off` chase below), u32 or null | transform flags class |
| `tfm_flags_state` | closed evidence word derived at submit from the flags read (`known`/`known_fips_true`/`known_fips_false`, else the unknown-reason word) or null. `known_fips_true`: the kernel itself marked this transform, which Red Hat kernels do for `seqiv(...)` AEADs only (AES-GCM for IPsec, where the kernel makes the nonce). Every other transform is `known`, also approved ones: a missing mark says nothing. `known_fips_false` was written by 0.6 and earlier when `KRYPROBE_FIPS_COMPLIANCE_BIT` was set, and means "not marked" | evidence-quality class |
| `setkey_presence` | per-transform setkey state pinned at submit (host tracker join over the `KSETKEY` map + ring errno) or null | setkey state class |

Semantics: all three are optional in v2 and absent reads as
null. Null means unknown or unbound (no transform evidence bound
the submit) — never zero-filled: a measured `tfm_flags` of 0
with a known state is data, distinguishable from null/unknown.
The validator enforces coherence (a known flags state carries
its measured word; a word never rides an unknown/absent state; a
setkey word never rides without a flags state). No v2 field
carries key material, buffer contents, or pointers — scalars
and closed-vocabulary words only. Any further field in either
payload version is a validator finding, not data.

## `LRING`/`LCFG` lifecycle transport (T07, R6 pin)

Lifecycle edges ride the `LRING` ring as 208B `LEdge` v8 (op
submit/return — the v7 shape is retired: the API input length
rides at 28..32, the transform word at 40..48, the request flags
at 48..52, family/direction/validity at 52..56, the AEAD words
(`assoclen`/`authsize`) at 56..64, the driver name at 64..112,
and the v8 pairing fill at 112..208: `pair_cgroup` 112..120,
`pair_start_ns` 120..128, `pair_tgid` 128..132, `pair_uid`
132..136, `pair_ctx` at 136 (+ `pair_pad` 137..140), `alg` at
140..204, `tail_pad` at 204..208)
and 112B `LTfm` (transform alloc/destroy/config halves); the 112B
`LCFG` row is loader-written config like `KCFG`. All three carry
`FIELDS` lists pinned by `allowlist_field_set_matches_docs` —
same tripwire as the aggregate structs.

| Struct | Fields | WHY (kp2 §9) |
|---|---|---|
| `LEdge` | `magic`, `version`, `edge`, `site`, `flags`, `key`, `ts_ns`, `status`, `cryptlen`, `invoc`, `tfm`, `req_flags`, `fam`, `dir`, `mflags`, `assoclen`, `authsize`, `drv`, `pair_cgroup`, `pair_start_ns`, `pair_tgid`, `pair_uid`, `pair_ctx`, `pair_pad`, `alg`, `tail_pad` | wire tags + pairing pointers (`key`, `tfm` — kernel pairing material, `<redacted>` at every render) + timestamp + native errno + entry-side scalar request metadata (`cryptlen` API input length, `req_flags` request flags — validity-gated by `mflags`, unknown when the entry chase was unreadable — plus wire-pinned `fam`/`dir`; P5 AEAD submits add `assoclen` associated-data length + `authsize` tag width, same validity discipline, skcipher submits carry zero) + invocation id + submit-side selected driver (`drv` — public inventory, 47+NUL) + v8 submit-side pairing fill (`pair_cgroup` cgroup id, `pair_start_ns` process-lifetime discriminator, `pair_tgid` thread-group id, `pair_uid` uid, `pair_ctx` execution-context class (`KCTX_PROC`/`KCTX_KTHREAD`/`KCTX_UNKNOWN` from the current-task flags chase) — validity-gated by `LMETA_PAIR_OK`, zero components are data; `pair_pad` always zero; `alg` algorithm name (`cra_name`, 63+NUL, public inventory) — validity-gated by `LMETA_ALG_OK`, unreadable/empty/truncated rides zero with the bit clear); returns carry `tfm` 0 + zero metadata + empty `drv` + zero pair/`alg` words (R2 extended: never chased); P4 callback halves (`edge` 3, `site` 3/4) carry `key` + `status` + `ts_ns` only (`invoc` 0 — names no fsession invocation — zero metadata/`tfm`/`drv`/pair words, `flags` 0 — callbacks never taint) |
| `LTfm` | `magic`, `version`, `edge`, `site`, `flags`, `key`, `ts_ns`, `status`, `aux`, `aux2`, `token`, `name` | wire tags + pairing pointer (`key`, redacted) + timestamp + native errno + site scalars (alg type/mask, refcount snapshot, key length/authsize — sizes, not contents) + attempt token + bounded algorithm/driver name (public inventory) |
| `LConfig` | `magic`, `version`, `flags`, `tfm_alg`, `alg_drv`, `sk_base`, `refcnt_off`, `refcnt_present`, `req_base`, `req_tfm`, `req_cryptlen`, `req_flags`, `op_req_off`, `op_req_present`, `aead_req_base`, `aead_req_cryptlen`, `aead_req_assoclen`, `aead_base`, `aead_authsize`, `reserved`, `tfm_flags_off`, `tfm_flags_present`, `alg_name`, `task_flags`, `pf_kthread`, `task_group_leader`, `task_start_time`, `entry_present` | arm tags + BTF-resolved struct offsets (loader-computed, no kernel reads — v4 adds the op metadata reads `req_cryptlen`/`req_flags`; v5 adds the fixture `op->req` chase `op_req_off` + `op_req_present`; v6 adds the AEAD chase words `aead_req_base`/`aead_req_cryptlen`/`aead_req_assoclen`/`aead_base`/`aead_authsize`, each shape-proven like the skcipher words; v7 adds `tfm_flags_off` + `tfm_flags_present` for the allocation-time `crypto_tfm.crt_flags` read — soft presence (0 = layout unavailable, never a zero-chase), exactly like `refcnt_present`; v8 adds `alg_name` (`crypto_alg.cra_name` offset — hard, like `alg_drv`) + the entry-context group `task_flags`/`pf_kthread`/`task_group_leader`/`task_start_time`/`entry_present` for the submit-side pairing fill — soft group: any unproven leg zeroes the group (`entry_present` 0 = pair words never filled), never a partial chase) + disarm gate |
| `KSETKEY` | `key` (frontend pointer), value `1`/`2`/`3` (`KSETKEY_NONE`/`KSETKEY_SUCCESS`/`KSETKEY_FAILED`) | bounded (1024) per-transform setkey-presence map (P4): alloc-return inserts `KSETKEY_NONE`, setkey exits fold the errno via the shared `setkey_map_next` decision (success sticky), destroy entries remove. Keys are kernel pairing pointers — never rendered, never leave the privilege boundary; values are presence classes only (kp2 §9 family/operation/state scalars). Inserts past the bound refuse and count in `LSETKLOSS[0]` (`LSETKLOSS_PRESENCE_FULL`) — explicit eviction accounting, never silent |
| `KTOK` | `key` (attempt token), value (frontend pointer) | bounded (4096) transient setkey-entry scratch (P4): the setkey entry run records its frontend under the attempt token; the exit run reads + removes it to key the `KSETKEY` update (exit arg registers are never re-read). Insert refusals and exit misses count in `LSETKLOSS[1]` (`LSETKLOSS_TOKEN_FULL`). Pairing material only — values never render |
| `LSETKLOSS` | two per-CPU `u64` slots (`LSETKLOSS_PRESENCE_FULL`, `LSETKLOSS_TOKEN_FULL`) | scalar map-pressure counts (kp2 §8 capture integrity): the only host-read output of the two maps above in this round; the rendered per-operation presence comes from the host tracker join (ring errno + frontend), which is strictly more proven |

P1 allocation-time flags (v2 `LTfm`): the alloc-return success
half carries the `crypto_tfm.crt_flags` word in `aux` with
`flags` bit `LTFM_TFMFLAGS_OK` set exactly when the
`LCFG`-pinned read landed (clear = unknown, `aux` 0); every
other half keeps its v1 `aux` meaning with the bit clear. The
word is a transform-flags scalar (kp2 §9 kernel/build metadata
category, like `req_flags`) — sizes and flag bits, never key
material.

P4 callback-site reads (the two `fentry` programs): the cryptd
site reads arg0 (the request pointer — the half's `key`) and arg1
(the native status) and chases nothing; the fixture site reads
arg1 (status) plus ONE `probe_read` at `arg0 + op_req_off` (the
consumer op's `req` member — the half's `key`; the op pointer
itself is never stored, a fault reads `LLOSS_BADKEY`, never a
wild key). Both are pairing material + errno only — no request
contents, no callback private data beyond the qualified `req`
member (BTF-resolved, pointer-to-`skcipher_request`-checked at
arm, or the arm refuses).

Pairing words (userspace-derived envelope/backend payload, no
new capture beyond the v8 `LEdge` entry words above): at
completion the host computes the aggregate row's accounting key
from the submit-pinned entry facts + the terminal result class
(`kh_of` twin — family/op/result/context plus canonical
algorithm/driver words) and stamps it on the observation
envelope as the five `pair_*` words. They are derived ids of the
same class the aggregate context already carries — never kernel
pointers, never payload bytes:

| Field | Source | WHY (kp2 §9) |
|---|---|---|
| `pair_kh` | `kh_of(fam, op, res-class, ctx, alg words, drv words)` computed at completion (sync terminals only; callback/unknown never pair) | name-free derived join key (kp2 §7/§8) |
| `pair_cgroup` | submit-time `pair_cgroup` word (v8 `LEdge`, `LMETA_PAIR_OK`) | cgroup metadata (kp2 §9) |
| `pair_tgid` | submit-time `pair_tgid` word (v8 `LEdge`) | PID/TGID metadata (kp2 §9) |
| `pair_uid` | submit-time `pair_uid` word (v8 `LEdge`) | uid metadata (kp2 §9) |
| `pair_start_ns` | submit-time `pair_start_ns` word (v8 `LEdge`) | process-lifetime discriminator (kp2 §9) |

All five ride together or not at all (all-null when unclaimed):
any incomplete fact set (missing entry context, unreadable or
truncated `alg`/`drv` names, callback/unknown terminal) leaves
the tuple absent and the row's transform evidence honestly
unknown with its named reason — never a guessed join. A
computed `kh` that disagrees with the aggregate sensor's (name
over the v8 bounds, divergent result class) simply never
matches a row; pairing is exact accounting-key equality,
downstream.

No lifecycle field carries key material, IVs, plaintext,
ciphertext, AAD/tag contents, or buffer contents:
`cryptlen`/`assoclen`/`authsize`/`aux`/`aux2`/`len` words are
length/type/flag scalars (sizes, never contents — the NEVER list's
AAD/tag ban covers bytes, while the counts ride the wire),
`name` is a bounded algorithm/driver name, and the two pairing
pointers never render (manual `Debug` redaction, pinned by
`public_views_carry_no_kernel_addresses` in decimal AND hex).
The privileged `lifecycle_canary_no_secret_bytes_in_views` lane
test keys a live transform with a `KPROBE-CANARY-*` marker and
scans every generation/ledger render for zero occurrences.

## v0.5.0 Phase 1 spikes: no new capture (round 3)

The P5 XFRM + P6 async + P6 timestamps spikes add NO capture: no
struct changed, no `FIELDS` list moved, no new map/ring/event field
(the allowlist pin test is untouched and green). The P5/P6-async
verdicts are documented-infeasible, so the surveyed-but-rejected
reads stay out by construction: skb bytes and the skb-extension
walk, `xfrm_state` words, callback `data` pointers, and any
packet↔operation join. The P6 timestamp prototype is userspace-only
(`crates/kryprobe-privilege/src/spike_timestamps.rs` — no BPF, no
probe reads; its render/JSON take integers and emit digits plus
fixed punctuation, pinned by test) and needs zero new BPF reads on
the lifecycle path (both stamps already ride the allowlisted
`LEdge.ts_ns`). Privacy reasoning for the touched surfaces: verdict
tables carry kernel layout FACTS (names, arities, sizes — public
inventory, never contents); the prototype carries integers only;
the el10 survey fixture carries extracted BTF facts, never traffic.
The `canary_kcrypto` byte-scan surface is unchanged (no new dump
bytes exist to scan).

## NEVER list

The sensor NEVER reads, stores, or emits: keys, IVs, nonces,
plaintext, ciphertext, AAD, digest outputs, signatures, RNG output,
scatterlist contents, arbitrary buffers, callback private data, or
request/tfm/task pointers (kp2 §9 never-list + request pointers).
Length scalars (`cryptlen`/`nbytes`/shash `len`/akcipher sync
`slen`/RNG reset `slen`) ARE captured — sizes, not contents (kp2
§9: scalar byte counts). The RNG reset leg reads the `slen` word
only and never the seed buffer (arg1); the akcipher sync legs
likewise never read the src/dst buffers — pinned by the
`sync_and_reset_legs_never_read_payload_buffers` source tripwire,
so no seed/plaintext bytes can land in any map or ring record by
construction. The `canary_kcrypto`
privileged test plants `KPROBE-CANARY-*` markers in key, IV, AND plaintext
fixture buffers and byte-scans every `KAGG`/`KTOT`/`KIDN`/`KRING`/
`KCFG` dump for zero occurrences: any allowlist drift that leaks
buffer bytes fails the build. Canary reasoning for the K5 maps (the
fourth move of a new captured field): `KWHO`/`KSTACK`/`KERR`/
`KPARAMS` hold task/crypto metadata only (IDs, comms, stack IPs,
errno, sizes/bounds) — no read in the who-path touches a request
buffer, key, or IV, so no new scan surface is required; extending the
byte-scan to the who-map dumps is optional hardening for later.
