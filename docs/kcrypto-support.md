<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# kcrypto profile support table (P6)

Profile × family × boundary × provider × kernel, checked against the
hook lists and the test suites below — not against release strings.
"Supported" means hooks attach, rows flow, and the cited suites assert
the boundary on that kernel. Anything else is an explicit refusal or
an explicit unknown, never a silent gap.

Evidence basis: accepted P3–P5 records and coverage at `bee0b6a`
(hook lists verified in-tree; suite names verified in-tree). T11
re-verifies the cited guest cells on 7.0.14 + 7.2.6 with controls
(see the T11 handoff); until then the kernel column carries the
accepted prior verdicts forward, marked as such.

## Kernels tested

One binary for all of them. It has no list of kernels: at each start it looks
at the functions, types and program kinds that the running kernel has, and
uses those. `sudo kryprobe doctor` shows the result for your kernel. Tested with
0.11.0:

| Kernel | Hooks of `report` and `watch` | `request-lifecycle` |
|---|---|---|
| 7.4.0, 7.3.10 and 7.2.6, mainline builds | 20 of 20 | works |
| 7.3.9, Fedora 45 | 20 of 20 | works |
| 7.0.14, mainline build | 20 of 20 | works |
| 6.18.58, mainline build | 20 of 20 | refused, needs 7.0 |
| 6.12.114 and 6.10.14, mainline builds | 23 of 23 | refused, needs 7.0 |
| 6.12.0-264, RHEL 10.3 in FIPS mode | 23 of 23 | refused, needs 7.0 |
| 6.6.160, mainline build | 21 of 21 | refused, needs 7.0 |
| 6.1.196, mainline build | 19 of 19 | refused, needs 7.0 |
| 5.19.17, 5.15.223 and 5.13.19, mainline builds | 19 of 19 | refused, needs 7.0 |
| 5.14.0-741, RHEL 9.9 in FIPS mode | 19 of 19 | refused, needs 7.0 |
| 5.10.276, mainline build | 19 of 19, never `complete` | refused, needs 7.0 |
| 6.0.19, mainline build | **not usable**, type data ambiguous | refused, needs 7.0 |

These were tested with 0.8.0 only: Debian 12 (6.1.0-59), Debian 11 (5.10.0-32), Ubuntu
22.04 (5.15.0-217), and the kernels of RHEL 9.2 and 9.0 (5.14.0-284 and 5.14.0-70), all
with all hooks, and the kernel of RHEL 8.10 (4.18.0-553), **hashes only**.

The number of hooks differs because kernels differ: 7.x has no separate
function for some steps of a hash. In each case with all hooks a load of known
size was counted exactly, in virtual machines with two CPUs.

So KryProbe needs Linux 5.10 or newer. The kernels of RHEL 9.0, 9.2 and 8.10
were tested as AlmaLinux builds. Version 0.6.0 needed Linux 6.10 or a late
RHEL 9. The limits:

- **5.10 and 5.11** do not tell how many probe runs they skipped. Each interval
  is therefore incomplete, with the reason `skipped_probes` and no number. For the
  same reason a session of `--require-ready` or of boot capture ends as `failed`:
  its rows are kept, but the boot unit exits 3.
- **`library-counts`** finds fewer of its 49 functions on older kernels. In these
  tests: 34 to 36 on 6.18 and newer, 19 on RHEL 10.3, 17 on RHEL 9.9, 7 on 6.1 to
  6.12, 5 on 5.15 and RHEL 9.0, 2 on RHEL 8 and none on 5.10. Its output names the
  others with the reason.
- **RHEL 8** compiles the cipher functions into their callers, so there is
  nothing to hook. Only hashes, keys of AEAD ciphers and resets of random number
  generators are seen. A JSON report has `attachment` as `partial` there, each
  interval has the loss `hooks_not_attached` (5), and `--require-ready` refuses with
  the name of the missing hook.
- **6.0.19** has several definitions of the same structures in its type data,
  and KryProbe does not guess which one is right.

In the last two cases `doctor` says `not ready: symbols` and exits 3.

These numbers are functions. `report -v` and the first record of the JSON output count
probes, which can be two more: the functions for AEAD ciphers have a second probe for the
lengths.

## The crypto library

`report`, `watch` and `run` observe about 130 functions of the crypto library, but no kernel has
all of them, and some have functions that KryProbe cannot observe. `report` says how many there
are, and `report -v` names them.

| Kernel | Observed | Not observed |
|---|---|---|
| 7.4.0 | 118 | none |
| 7.2.6 | 96 | none |
| 6.18.58 | 76 | none |
| 6.12.114, 6.6.160 | 31 | none |
| 6.1.196 | 28 | 4: `chacha20poly1305_encrypt`, `chacha20poly1305_decrypt` and the same two with `x` |
| 5.19.17, 5.15.223, 5.13.19 | 27, 25, 26 | 5: these four and `sha1_init` |
| 5.10.276 | 15 | 13: `sha1_init` and 12 in modules |

These are the functions of the kernel itself and of the modules that were loaded in the test. The
kernels up to 6.1 cannot hook a function with more than six arguments, and modules have
type information only since 5.11. Functions that are not observed do not make a report incomplete:
the report names them, and says nothing about their calls.

Without root, KryProbe can read the type information of modules only with the capability `CAP_SYS_ADMIN`.
Without it, the functions of modules are among those that cannot be observed.

`BYTES` is the length that the caller gives to the function. For `chacha20poly1305_decrypt()` it includes
the tag of 16 bytes, for AES-GCM it does not. In JSON it is `null` where a function does not get a length.

A driver of the crypto API can have the same name as a function of the library, for example
`md5_update` on RHEL 9. Its calls are in the first table, so it is not observed again.

## Missed calls on busy CPUs

Up to Linux 7.4 the kernel does not run a probe on a CPU where a run of the same probe
has not ended. When the kernel pauses a task inside a probe, the other tasks on that CPU
are not seen until it goes on. This needs several busy tasks on one CPU and a
preemption mode in which the kernel pauses tasks inside probes: `full` or `lazy`.
Linux 7.0 and later have only these two on x86-64.

KryProbe chooses the kind of probe from what the running kernel can do, not from its
version. `sudo kryprobe doctor -v` shows the choice (`probe_kind`), and the first record of
the JSON output has it as `probes`:

| Kernel can | Probes | Missed on busy CPUs |
|---|---|---|
| pause tasks in probes, and has `kprobe.session` with one run for each call (Linux 6.14 and newer) | `kprobe.session` | no |
| pause tasks in probes, but has no such probes (`full` on 5.12 to 6.13) | `fexit` | yes, counted |
| not pause tasks in probes (`none`, `voluntary`) | `fexit` | no |

Measured with 2 CPUs. Missed calls, for the number of busy processes on each CPU:

| Kernel and mode | KryProbe | 1 | 2 | 3 | 10 |
|---|---|---|---|---|---|
| 7.4, `lazy` | 0.8.0 | 0 % | 1.0 % | 2.1 % | 20.2 % |
| 7.4, `lazy` | 0.9.0 | 0 | 0 | 0 | 0 |
| 6.18.58, `full` | 0.8.0 | 0.8 % | 2.8 % | 3.0 % | 7.5 % |
| 6.18.58, `full` | 0.9.0 | 0 | 0 | 0 | 0 |
| 6.12.114, `full` | 0.9.0 | 0.3 % | 4.1 % | 4.8 % | 11.4 % |
| 6.12.114, `voluntary` | 0.9.0 | 0 | 0 | 0 | 0 |

The loss depends much on the load: another test with 0.8.0 lost up to 59 %. A report then
says `missing: skipped_probes` with a number. It is the number of probe
runs that the kernel skipped, which can be more than the number of calls.

**The crypto library** can miss a few calls where the table above says `kprobe.session`. An interrupt can call the
library while a probe runs on the same CPU, and the kernel then skips the inner probe. The random number generator does that
up to once a second on each CPU. Measured on 7.4, with CPUs that did nothing but crypto calls: 2 missed calls beside 2,500,000
counted ones. The report then says `missing: skipped_library_probes (1)` and ends with exit code 3. The table of the crypto
API is complete all the same. Very rarely the skipped probe is one of the crypto API: on 7.0.14 that was
1 call of 3,600,000, in one of 20 captures. The report then says `missing: skipped_probes (1)`. With `--no-library` there
was no loss in 20 captures.

**What to do on 5.12 to 6.13 with the mode `full`:** start the kernel with the option
`preempt=voluntary`. `doctor` says so when it applies.

**Cost:** while a report runs, one call takes about 1.3 to 1.5 µs longer on 7.4, and 3.5 to
3.9 µs on 6.12.114. That was measured in a virtual machine with two CPUs and a program that
does nothing but short calls: it still made 92,000 to 106,000 calls a second on 7.4, and
46,000 to 52,000 on 6.12.114, instead of 112,000 to 140,000. Other work slows down less.
Compared with 0.9.0 that is the same on 7.4, and about 10 % fewer calls a second on 6.12.114.

While probes of the kind `kprobe.session` are attached, the kernel also keeps 4 KB of memory
for each thread of the system.

## Hook basis (verified)

api-returns (fexit, `KCRYPTO_SYMBOLS` in
`crates/kryprobe-privilege/src/btf_resolve.rs`):

- `crypto_alloc_tfm_node`, `crypto_destroy_tfm`
- `crypto_skcipher_encrypt`, `crypto_skcipher_decrypt`
- `crypto_aead_encrypt`, `crypto_aead_decrypt`
- `crypto_ahash_digest`, `crypto_shash_digest`, `crypto_shash_finup`

api-returns route hooks (fexit, attach-if-present,
`KCRYPTO_ROUTE_SYMBOLS` in the same file — a symbol absent from the
running kernel's BTF skips its program as `Missing`, never gating,
and coverage names it; a present-but-drifted symbol lands
`incompatible` instead — loud, never attached — while the shared
low-level loader status for both is program-`Missing`):

- `crypto_ahash_final`, `crypto_ahash_finup`, `crypto_ahash_init`,
  `crypto_ahash_update`
- `crypto_shash_update`, `crypto_shash_final`
- `crypto_shash_tfm_digest` (one digest of one buffer, used for example by
  fscrypt, fs-verity, NVMe authentication and ESSIV; up to 6.1 it calls
  `crypto_shash_digest`, which then does not count a second time)
- `crypto_akcipher_sync_encrypt`, `crypto_akcipher_sync_decrypt`
- `crypto_rng_reset` (v0.5.0 Issue 5; the v0.5.0 P2
  `crypto_*_setkey` pair rides the same table)

`crypto_ahash_update` is the sixth route hook (D3): out-of-line
on 6.12+ (BTF FUNC) but a static inline on 5.14, where it stays
`Missing` (no fexit can attach there). Earlier notes called
it inline-only everywhere; 6.12 BTF proved otherwise.

The two `crypto_akcipher_sync_*` wrappers are the seventh and
eighth route hooks (D3 M4): out-of-line on 6.12+ (BTF FUNC —
driven live by `keyctl pkey_encrypt`/`pkey_decrypt` via
`software_key_eds_op`), absent on 5.14 where they stay
`Missing`. Their fexit programs read `nbytes` from the `slen`
input word and chase the alg through the `crypto_akcipher.base`
link (`akcipher_base`: @8 on 7.3 — NOT a first member), which
the loader proves per hook as a route prerequisite (an unproven
link darkens exactly these two hooks as `incompatible`, never
the session). Sync returns classify by sign: any negative is a
terminal error (the wrappers wait away `-EINPROGRESS`/`-EBUSY`
via `crypto_wait_req`), zero/positive (decrypt's output length)
is ok.
<!-- anchor: issue5-akcipher-sync -->

`crypto_rng_reset` is the eleventh route hook (v0.5.0 Issue 5):
the out-of-line RNG reseed entry, present on the 6.12 target and
7.3 (BTF FUNC, 3-argument `(tfm, seed, slen)` + `int` errno
return). Its fexit reads `nbytes` from the `slen` scalar word
and chases the alg through the `crypto_rng.base` first-member
link — the BPF adds no offset, so the loader admits the hook
only on a proven offset of exactly 0 (an unproven or moved link
darkens exactly this hook as `incompatible`, never the session).
The seed buffer is never read (pointer-shaped validation only).
Returns classify by sign: 0 ok, any negative a terminal error
(the entry is synchronous — no async completion exists).
<!-- anchor: issue5-rng-reset -->

Issue 5 verdicts (v0.5.0): every other surveyed akcipher/KPP/RNG
route is documented-infeasible — no hook exists, and the
operation stays unknown (never measured-zero) wherever its only
call path is listed below. The typed record is
`ISSUE5_COVERAGE` in
`crates/kryprobe-privilege/src/op_coverage.rs` (reason + BTF
evidence per route, pinned by tests against live BTF and this
doc).

- akcipher verify, as exercised by the owner's `pcspkr` module
  case, has no out-of-line boundary: no
  `crypto_akcipher_verify`/`sync_verify`/`sign`/`sync_sign` FUNC
  on the 6.12 target BTF or 7.3, no verify/sign member in
  `akcipher_alg`, no verify declaration in
  `include/crypto/akcipher.h`. No separate hook can exist. RSA
  verify dispatched through `crypto_akcipher_sync_decrypt`
  (verify-via-decrypt, e.g. `public_key_verify_signature`) IS
  observed by the existing sync-decrypt hook; verify on the
  inline async path is unobservable.
  <!-- anchor: issue5-akcipher-verify -->
- The akcipher async request path (`crypto_akcipher_encrypt`/
  `decrypt`) is static-inline dispatch over the provider
  `akcipher_alg` pointers — no core FUNC on either surveyed BTF.
  Provider entry points are provider-specific by construction,
  so no hook can cover this path.
  <!-- anchor: issue5-akcipher-async -->
- KPP ops (`crypto_kpp_set_secret`,
  `crypto_kpp_generate_public_key`,
  `crypto_kpp_compute_shared_secret`) are all static inline in
  `include/crypto/kpp.h` over the provider `kpp_alg` pointers
  (`set_secret`, `generate_public_key`, `compute_shared_secret`);
  no KPP op FUNC exists on either surveyed BTF. Provider-only
  dispatch admits no stable hook.
  <!-- anchor: issue5-kpp -->
- RNG generate (`crypto_rng_generate`, `crypto_rng_get_bytes`)
  is static inline in `include/crypto/rng.h` over the provider
  `rng_alg->generate` pointer; no generate FUNC exists on either
  surveyed BTF. Provider-entry alternatives are additionally
  barred: RNG-output capture is a v0.5.0 non-goal.
  <!-- anchor: issue5-rng-generate -->

Phase 1 spikes (v0.5.0 round 3): the three P5 XFRM designs and the
general P6 async completion boundary are documented-infeasible — no
hook exists, and SPI/reqid/direction plus unqualified async terminals
stay unknown (never measured-zero) wherever their only routes are
listed below. The typed record is `SPIKE_COVERAGE` in
`crates/kryprobe-privilege/src/spike_verdicts.rs` (reason + BTF
evidence per route, pinned by tests against live BTF on the two
surveyed builds, the el10 survey fixture
`crates/kryprobe-privilege/tests/data/spike-survey-el10.txt`, and
this doc). Surveyed kernels, for every claim: el10
`6.12.0-264.16.1.el10_3.x86_64` (target BTF + kallsyms dumped from
the qualified guest image) and host `7.3.8-300.fc45.x86_64` (live
BTF + kallsyms). Every absence claim below is scoped to that
sampled configuration — vmlinux BTF plus the running kallsyms on
each build, with the module set loaded at survey time (the el10
guest sample surveys 45,534 tagged module symbols across 47 loaded
modules — absences are exact-name absences within the sample
including module tags; the host sample was taken with
`esp4`/`crypto_engine` unloaded) — never "this symbol exists
nowhere". Same-name symbols from installed-but-unloaded
modules are recorded per route with the bar leg that still rejects
them. The accepted spike (P6 timestamps) is a userspace
prototype, not a hook — see the last entry.

- P5 op-side (stamp SPI/reqid/direction onto crypto rows via a
  request→SA chase): no linkage exists in either surveyed vmlinux
  BTF.
  `aead_request` is exactly
  `{base, assoclen, cryptlen, iv, src, dst, __ctx}` (80B),
  `skcipher_request` exactly
  `{cryptlen, iv, src, dst, base, __ctx}` (80B), and
  `crypto_async_request` exactly `{list, complete, data, tfm, flags}`
  (48B) — identical sets on both kernels, no xfrm/secpath/sock
  member anywhere. The reverse hop fails too: `xfrm_state.aead` is
  `struct xfrm_alg_aead` params (not the live transform) and
  `xfrm_state.data` is opaque `void*` with no BTF `esp_data` in
  the sampled configuration. Lookup boundaries exist with stable
  shapes (`xfrm_state_lookup`/`_byaddr` 6-arg, `_byspi` 3-arg) but
  observe lookups, not operations; `esp_output`/`esp_input` and
  canonical `xfrm_policy_lookup` are absent from the sampled
  vmlinux BTF + running kallsyms on both builds. Module route
  analyzed and rejected: the host build's installed `esp4.ko`
  (`CONFIG_INET_ESP=m`) carries `esp_input`/`esp_output` as
  module-static text symbols — but they observe ESP packet
  transforms, unjoinable to crypto API rows (association still
  fails; load-dependence fails the stable-boundary leg too).
  <!-- anchor: spike-p5-xfrm-op -->
- P5 packet-side (read SPI/reqid/direction at XFRM packet hooks):
  shapes are stable (`xfrm_input` 4-arg, `xfrm_output` 2-arg,
  `secpath_set` 1-arg, `xfrm_parse_spi` 4-arg, both
  `xfrm_policy_lookup_*` variants) but the skb→secpath chase has no
  stable BTF offset — `sk_buff` (232B both) carries no `sp`; the
  secpath rides the skb-extension walk (`SKB_EXT_SEC_PATH=1` both),
  an algorithmic offset, not a provable chase. Packet events are
  moreover not crypto operations: joining them is timestamp-based
  correlation (explicit non-goal), and ESP crypto completes
  asynchronously. Layout drift (`xfrm_state` 760B/54 el10 vs
  832B/59 host; `sec_path` 88B len-first vs 72B xvec-first)
  confirms per-kernel resolution would be needed regardless.
  <!-- anchor: spike-p5-xfrm-pkt -->
- P5 SA-lifecycle (track SA→transform bindings via
  `xfrm_state_add`/`xfrm_state_delete`/`xfrm_alloc_spi` and match
  transform pointers across streams): the SA holds no crypto-tfm
  pointer in BTF-validated reach (params + opaque `data`, as
  above), cross-stream pointer matching carries unproven
  lifetime/reuse staleness, and async dispatch breaks timing joins.
  Per-row proof is impossible — the join would be a guess.
  <!-- anchor: spike-p5-xfrm-sa -->
- P6 async (general submit-to-completion boundary): no core
  completion FUNC exists in the sampled configuration (sampled
  vmlinux BTF + running kallsyms on both builds)
  (`crypto_request_complete`, `skcipher_request_complete`,
  `aead_request_complete`, `ahash_request_complete`,
  `crypto_async_request_done`, `crypto_finalize_request`,
  `crypto_engine_finalize_request`, `af_alg_complete` — the
  request_complete family is static inline with no BTF entry, per
  the P4 audit). `crypto_async_request` is exactly
  `{list, complete, data, tfm, flags}` on both: the callback plus
  its submitter-private `void* data` are generic and
  unqualifiable. Completions otherwise exist only as rejected
  provider/template entries (`cryptd_*_complete`,
  `seqiv_aead_encrypt_complete`/`seqiv_aead_encrypt_complete2`,
  `crypto_authenc/ccm/cts_*_done`, `authenc_*_done`,
  `ahash_def_finup_done1/2`, `gcm_encrypt/decrypt_done`,
  `cts_cbc_crypt_done`,
  `pkcs1pad_*_complete`, `xts_*_done` on both — full list in the
  typed record) — provider/template-specific by construction.
  Module route analyzed and rejected: the host build's installed
  `crypto_engine.ko` (`CONFIG_CRYPTO_ENGINE=m`) carries
  `crypto_finalize_request` (module-static) plus the exported typed
  finalizers `crypto_finalize_aead_request`,
  `crypto_finalize_akcipher_request`, `crypto_finalize_hash_request`,
  `crypto_finalize_kpp_request`, `crypto_finalize_skcipher_request`
  — one provider's completion path, same rejected class, so the
  general-completion limitation stands.
  The one core-named completion FUNC, `crypto_req_done` (BTF
  FUNC on both kernels, `(void *data, int err) -> void`), is
  the `crypto_wait_req` sync-wait callback: async submitters
  never install it, so it names no submit. Bounded exception
  already shipped: the two P4
  qualified fentry sites (`cryptd_skcipher_complete` +
  `kxc_complete`); unqualified paths stay `Queued`/`Unknown`.
  <!-- anchor: spike-p6-async -->
- P6 timestamps (per-operation start/end stamps on the
  request-lifecycle detail path): PROTOTYPE ACCEPTED — evidence in
  `crates/kryprobe-privilege/src/spike_timestamps.rs`, no BPF or v4
  bytes touched. Cost: +16B per detail row (two `u64` words), zero
  new BPF reads on the lifecycle path (both stamps already ride
  `LEdge.ts_ns`; only pairing, validation, and the isolated
  benchmark remain). Correctness: ordering (`start <= end`, ties
  join), session-window bounds, refusal (never guess) on reversed
  or out-of-window pairs, unknown-vs-zero via `Option` (`None` is
  unknown; measured `(0, 0)` is data). Clock soundness: the
  `CLOCK_MONOTONIC` domain end to end (`bpf_ktime_get_ns` only —
  no boot/coarse/wall helper in either sensor; userspace compares
  via `host::monotonic_ns` with saturating-sub lag semantics, the
  `lagmax_ns` precedent). Out of scope: api-returns aggregates
  keep first/last (single-edge fexit cannot build pairs). This
  evidence feeds the dated SHIP/LIMITATION decision at the Phase 1
  exit review (no later than 2027-01-16); SHIP additionally
  requires the isolated benchmark below against the frozen
  budgets.
  <!-- anchor: spike-p6-timestamps -->

Timestamp isolated benchmark (NOT_RUN — no privilege lease; frozen
five-pair protocol per field): lifecycle detail with prototype
stamps vs without, alternating A/B pairs (10 s warm-up + 30 s
measurement), at least five valid pairs; pass needs the frozen
disabled-to-observed ≥0.95 and workload-p99 ≤1.10 medians with ≥4
of the first 5 pairs inside both, exact driver-ledger
reconciliation, zero `ktot_gap`, `ring_drops`,
`overflow_identities`, loss-site counts, and spares, and the
frozen tolerant loss rule for detail legs: the receipt loss dict
carries ONLY `adapter.tombstone_evictions` (counts reported per
leg, unbounded); any other loss key invalidates the leg
(`docs/bench-thresholds.md` R1 rule). Workload: 75,000
skcipher encrypt ops per leg (the Phase 1 skcipher gate
population + driver ledger).
Privileged commands for the integrator: `scripts/sudo-lane.sh`
(full lane incl. every `#[ignore]`d suite), the el10 pinned-leg
run below, then the five-pair cells per `docs/bench-thresholds.md`.

El10 pinned-leg run (NOT_RUN here; proves the spike's live-BTF legs
on the target build): from the workspace root,
`cd .artifacts/kcrypto-el10-kernel && ./boot.sh` (boots
`6.12.0-264.16.1.el10_3.x86_64`, ssh on port 2281), copy the
worktree into the guest, then
`ssh -p 2281 rocky@localhost 'cd kryprobe && cargo test -p kryprobe-privilege --test kcrypto_spikes'`
— the six live legs must pass (not skip) there, exactly as on the
pinned host.

request-lifecycle (fsession required + fentry callbacks,
`LIFECYCLE_REQUIRED`/`LIFECYCLE_CALLBACKS` in
`crates/kryprobe-privilege/src/kcrypto_lifecycle/profile.rs`):

- skcipher: `crypto_skcipher_encrypt`, `crypto_skcipher_decrypt`,
  `crypto_alloc_skcipher`, `crypto_destroy_tfm`,
  `crypto_skcipher_setkey`
- AEAD: `crypto_aead_encrypt`, `crypto_aead_decrypt`,
  `crypto_alloc_aead`, `crypto_aead_setauthsize`,
  `crypto_aead_setkey`
- callbacks (attach-if-present, never gating):
  `cryptd_skcipher_complete` (module `cryptd`, or built into the
  kernel),
  `kxc_complete` (module `kcrypto_fixture`)

No hash hooks exist under request-lifecycle. Under api-returns,
hash final/finup/init/update plus shash update are covered by the
route hooks above wherever the running kernel provides them
out-of-line (`ahash/update` stays `Missing` on 5.14, where it is
a static inline).

`report --interval` uses the api-returns hooks and has the same support
([Capture for hours or days](interval-capture.md)). `library-counts` does not
use this table: it counts kernel library functions, and says for each one
whether this kernel has it ([ADR-0016](decisions/ADR-0016.md)).

## api-returns

| Family | Boundary (what rows prove) | Provider / completion | 6.12.111 | 7.0.14 | 7.2.6 | Tests |
|---|---|---|---|---|---|---|
| skcipher | API returns per (op, result, context); caller contexts (who rows); params + first failure | Selected driver observed per row; provider-body entry unproven (F03); `-EINPROGRESS`/`-EBUSY` read `queued`, never completion | supported | supported | supported | `kcrypto_agg` (`skcipher_exactness`), `kcrypto_canary`, `kcrypto_who` |
| AEAD | Same return/context boundary as skcipher | Same provider limits as skcipher; bad-tag decrypt proven live as `errors` | supported | supported | supported | `kcrypto_agg` (`aead_exactness_and_bad_tag_errors`), `kcrypto_canary` |
| akcipher | `sync_encrypt`/`sync_decrypt` returns (D3 M4 route hooks: optional after BTF validation + the `crypto_akcipher.base` link proof; absent on 5.14 where they skip as `Missing`, unproven-link drift lands `incompatible`) | Same provider limits as skcipher; bytes sum the `slen` input word; sync returns classify by sign (any negative terminal-error incl. `-EBUSY`, positive decrypt length ok); live-verify via `keyctl pkey_encrypt`/`pkey_decrypt` (AF_ALG carries no akcipher type, so no fixture traffic exists) | route (attach-if-present) | route (attach-if-present) | route (attach-if-present) | `kcrypto_agg` (partition), `kcrypto_attach`, `kcrypto_canary` |
| ahash | `digest` (core: when missing in BTF or not attachable, the capture runs with partial coverage if another point attaches; `--require-ready` refuses) + `finup` + `final` + `init` + `update` returns (route hooks: optional after BTF validation; absent symbols skip as `Missing`, drifted prototypes land `incompatible` — both load the program as loader-`Missing`, never gating) | Same provider limits; `finup`/`update` bytes sum observed `req->nbytes`, except queued returns charge 0 (input length unavailable — the kernel skips the `*_finish` restore on the queued path); `final`/`init` bytes 0 (no length exists — never guessed) | supported | supported | supported | `kcrypto_agg`, `kcrypto_snapshot`, `kcrypto_driver` |
| shash | `digest` + `finup` (core: same rule as ahash) + `update` + `final` returns (route hooks: optional after BTF validation; absent symbols skip as `Missing`, drifted prototypes land `incompatible` — both load the program as loader-`Missing`, never gating) | Same provider limits; `update` bytes sum `arg2 len`; `final` bytes 0 (no length exists — never guessed) | supported, route note 1 (superseded — see below) | supported | supported, route note 2 (superseded — see below) | `kcrypto_agg`, `kcrypto_driver`, `cli_e2e`, `live_session` |
| alloc | Transform selection + requested names; destroy counted as skip only (no exit-edge read — C7) | Failed setup (incl. early ENOKEY) claims no provider entry, no work | supported | supported | supported | `kcrypto_agg`, `kcrypto_canary` |
| rng | `reset` returns (v0.5.0 Issue 5 route hook: optional after BTF validation + the `crypto_rng.base` first-member link proof; absent-link drift lands `incompatible`) | Same provider limits as skcipher; bytes sum the `slen` scalar word; the seed buffer is never read; sync returns classify by sign (0 ok, any negative terminal-error); live-verify via AF_ALG `rng` `ALG_SET_KEY` reseed traffic | route (attach-if-present) | route (attach-if-present) | route (attach-if-present) | `kcrypto_attach`, `kcrypto_canary`, `op_coverage` |
| KPP / RNG-generate / akcipher-verify,async | NOT OBSERVED (documented-infeasible Issue 5 verdicts — inline-only or provider-only dispatch, no out-of-line boundary; see the verdict list above) | — | — | — | — | `op_coverage` (typed verdicts + live-BTF absence) |

Route note 1 (6.12.111, SUPERSEDED by the route hooks —
multipart update/final/finup now hook where the kernel provides
them; retained for history): multipart messages ending with an
empty send used the then-unhooked update/final APIs — zero finup
proved nothing there. Route note 2 (7.2.6, SUPERSEDED likewise):
shash update/final wrappers route through finup instead. See
`docs/kcrypto-evidence.md`.

Shash bursts need one more reading rule: kernel DRBG reseeds
emit an exact per-unit sha3-256 signature that attributes to
the draining process (observed on RHEL 10.3 / 6.12 FIPS;
match the `finup`/`update`/`final` mix, not the bare total).
See the [DRBG/CRNG field
guide](kcrypto-drbg-field-guide.md) (Issue 7).

## request-lifecycle

| Family | Boundary (what rows prove) | Provider / completion | 6.12.111 | 7.0.14 | 7.2.6 | Tests |
|---|---|---|---|---|---|---|
| skcipher | Per-request submit/terminal/status/latency; transform generations + config epochs; exact native errnos | Selected driver per submit (`drv`); sync terminals exact; async terminals only where a callback site attaches (else `Unknown`) | REFUSED (typed `Unsupported` — predates fsession) | supported | supported, refcount note | `kcrypto_requests`, `kcrypto_async`, `kcrypto_tfm_lifecycle`, `kcrypto_semantics`, `kcrypto_lifecycle_sensor`, `kcrypto_lifecycle_backend` |
| AEAD | skcipher boundary + `assoclen`/`authsize`/tag semantics (P5 wire v7; populations never relabeled) | Same completion rule as skcipher; fabricated creation type/mask/truncation refused | REFUSED (same floor) | supported | supported | `kcrypto_aead_lifecycle`, `kcrypto_lifecycle_*` |
| ahash / shash | NOT OBSERVED (no hooks) | — | — | — | — | — (absence is the contract) |
| transform mgmt | Generations (alloc/destroy pairs), config epochs (setkey/setauthsize), registry enrichment available/unavailable | Failed alloc claims no generation; unbound destroys ride inventory, never loss | REFUSED (same floor) | supported | supported, refcount note | `kcrypto_tfm_lifecycle`, `kcrypto_lifecycle_sensor` |

Refcount note (7.2+): the kernel removed the tfm refcount, so the
retained-vs-final destroy shape differs from 7.0 (`refcnt_present`
gates the read; the sensor lane pins the host ingest shape and
kernel-excludes that in-guest scenario — see
`kcrypto_lifecycle_sensor.rs`).

Floor note: the request-lifecycle discriminator is fsession attach
acceptance (type 58) at load, not the release string and not kfunc
presence (the session kfuncs exist as vmlinux BTF FUNCs even on
6.12). 7.0.14 reports attach type 0 for fsession links — monitored
drift, never pinned. See ADR-0006 and `docs/deployment.md`.

## Contexts, filters, streaming (P6)

| Surface | api-returns | request-lifecycle |
|---|---|---|
| Submitter context | From who rows (tgid/tid/comm/uid/cgroup/ppid/sampled stack) + userspace start-marker lifetime reads; PID reuse is a new lifetime; CLI `--filter-pid`/`--filter-uid`/`--filter-comm` constrain it post-ingestion | Explicitly unavailable (frozen edges carry no task identity; never guessed) |
| Execution context | Process (the observed API ran in the caller's context) | `Unknown` (no proved handoff exists on this path) |
| Completion context | The observed return, in process context | Follows its admitted request; rows never split by filter (landing site unobserved) |
| Filters | After ingestion, per request (`Exclude` policy from the CLI); proved mismatches hide, unevaluable rows stay visible; admitted/filtered/unknown tallied on the FILTER line + `filter_*` coverage counters; `comm` is the decoded display name (lossy UTF-8), so `--filter-comm` matches the rendered identity exactly | Same engine; unobserved contexts land in `Unknown` under `Exclude` and still render; tallies additionally ride the envelope coverage record (exact unknown-union + filtered) |
| Session streaming | Event-v0 JSONL (unchanged, frozen) | Versioned session envelope (`lifecycle-session/v1`) with run-unique `session:live-*` id, start/observations/coverage/receipt; receiptless streams are truncated, never clean |

## P8 real-consumer re-verification (T13)

Head `f1f0fe`, 11/11 sealed cells PASS (campaign PASS;
`docs/kcrypto-matrix.md`). The api-returns rows above are
re-verified on live consumers on all three kernels with
kernel-exact oracles (product == ftrace on every traced
function, or exact attribution equations where no kernel
reference exists):

- skcipher/dm-crypt (R02, 7.0.14 + 7.2.6): 64 MiB bounded I/O
  each direction, checksums match, 131072/131072 exact with
  per-direction byte equality plus integral-average 512 B/call
  consistency (average-only, not a uniformity proof); wrong-key
  mismatch is the in-cell negative control; quiet windows 0/0.
- AEAD/ESP-XFRM (R03, 7.0.14 + 7.2.6): owned netns/veth with
  authenc(hmac(sha256),cbc(aes)) SAs; 1000/1000 delivered both
  directions per kernel; wrong-key leg 100 sent / 0 received
  with kernel-equality on the authfail counts (nesting-aware);
  packet totals stay contextual (state/packet ledgers), never
  equated to API calls.
- ahash/shash fixture + floor (R01): deterministic 10-row
  ledgers identical across legs on 7.x (validate rc 0/0,
  attach 9/9); 6.12 floor proves hash 20 + skcipher 10x2 with
  product == ftrace exactly, and the request-lifecycle floor
  refusal stays typed (`kcrypto_fsession_unavailable`, attach
  type 58 refused, exit 4).
- Negatives (R04, both 7.x kernels): unprivileged capture
  refuses exit 4 (`live session unusable`, control workload
  kernel-proved); foreign-traffic cells prove unique owned
  correspondence (outer ahash 20:6, bind-alloc 1:1, who ==
  agg exactly, zero unattributed rows) — aggregate totals
  cannot absorb the decoy.

Route note 3 (T13, all kernels): the nested hash route below
the outer ahash call is scatterlist/page-layout-shaped PER
BURST, not per kernel or per release: identical fixture bytes
take digest-1x, finup-1x, or finup-2x arms on different runs
(digest-1x on the 6.12 floor seal this wave, sealed 20/20/0
kernel == product, and on both 7.x foreign seals, sealed
26/26/0 product; finup-1x on the superseded 6.12 floor
seals, sealed 20/0/20; finup-2x on a superseded 7.0.14
foreign seal). The T13
oracles admit exactly these arms. Simultaneous product ==
kernel equality on `crypto_ahash_digest`, `crypto_shash_digest`,
and `crypto_shash_finup` is claimed only where an ftrace
reference binds all three functions (the 6.12 floor aggregate
leg); each seal records its arm, so the taken arm never affects
exactness there. R04-foreign cells carry no kernel reference
(attribution proof only, never kernel equality). R04-deny
controls trace the digest functions only: their finup
observations (0 finups for 10 outer calls on both 7.x deny
controls this wave, sealed 10/10/0 product with 10/10
kernel-ref and no finup reference; 20 finups for 10 outer
calls on the superseded 7.2.6 deny seals) are explicitly
unqualified residuals, as is any finup-2x arm taken outside a
kernel-referenced leg. Pinning any single nested shape (e.g.
shash_digest == issued) is unprovable and must not be
reintroduced.

## P9 measured performance and first-release limits (T14)

Wave head `task/kcrypto-t14` (final SHA + tree in
`docs/release-ledger.md` and the T14 HANDOFF), budgets frozen
before sampling (`docs/bench-thresholds.md` P9 section;
manifest `tests/kcrypto_perf/cells.json`). Five workload
classes (64 B,
4 KiB, 1 MiB skcipher; high-rate AEAD; deliberately async) ×
observer modes (disabled baseline, aggregation, full details)
in 5 attempted alternating A/B pairs per set (10 s warm-up +
30 s measurement; 7.x aggregate sets qualified 5/5 and all det
sets 0/5; the corrected floor evaluation gives 5/5 for both
floor sets — see verdicts below), one vng guest per set
on 7.0.14 + 7.2.6 with
6.12.111 floor aggregate sets, plus attached-idle footprint
legs, per-op reference-perturbation controls, and one
many-submitter stack probe. Every observed leg reconciles
exactly with its independent driver ledger (7.x flat 1 call
per op per direction; 6.12 floor nested 1:1 outer+inner;
async EINPROGRESS/queued with per-GO terminal coverage) with
zero unexpected loss, or the pair is invalid with its reason
preserved — never dropped, never averaged away.

Budget verdicts (qualified 4 KiB / 1 MiB aggregate sets only;
median plus ≥80% of pairs inside, else INCONCLUSIVE):

- `perf-P-4K-agg-7014`: FAIL (B1 FAIL median 0.819,
  B2 FAIL median 1.222; 5/5 pairs, all miss both)
- `perf-P-1M-agg-7014`: INCONCLUSIVE (spread 0.84–1.13,
  only 2/5 inside; medians 0.940/1.072)
- `perf-P-4K-agg-726`: FAIL (B1 FAIL median 0.805,
  B2 FAIL median 1.203; 5/5 pairs, all miss both)
- `perf-P-1M-agg-726`: PASS (B1/B2 PASS; medians
  0.967/1.050)

Published envelopes (no budget; measured operating data, see
the campaign report): 64 B + AEAD + async aggregate ratios.
NO detail-mode ratio is published anywhere: every flat det
set truncates at the 100,000-observation bound (offered
28–44x the cap on sync classes), and every below-cap det leg
(1 MiB flat-out both kernels; 64 B / 4 KiB / AEAD paced at
1000 ops/s on 7.0.14) carries counted
`adapter.tombstone_evictions`, failing the frozen `loss ==
{}` detail rule — all 13 det sets INVALID with reasons
preserved. Reported instead: truncation points, below-cap
absolute operating data (never ratioed), async detail
envelope-only (terminals `Unknown`, `unfinished` == offered),
6.12 floor ENVELOPE data (the separately authorized checker correction
removes the erroneous flat `destroy_skip == 1` requirement; the recorded
value 3 is preserved),
attached-idle CPU/RSS per kernel, and first-seen stack
attribution counts from the aggregation who rows. Lifecycle
on the 6.12 floor refuses typed exit 4
(`kcrypto_fsession_unavailable`).

Both corrected floor sets have 5/5 valid pairs and no predefined budget.
Observed/baseline median throughput and workload-p99 ratios are
0.739196 / 1.394026 for 4 KiB and 0.889887 / 1.243607 for 1 MiB.
The original floor INVALIDs remain preserved as history. The 24 other
sets and all four diagnostics are unchanged; the whole campaign remains
INVALID (13 detail sets and one stack diagnostic).
The owner accepts these limits for v0.1.0; full item-2 performance
qualification remains unmet. See [release notes](releases/v0.1.0.md).

Mode resolutions: stack sampling is NOT_RUN as a standalone
mode (no product toggle — R1 stacks are first-seen-only
attribution inside api-returns; the lifecycle object captures
no stacks), with stack observables reported from the
aggregation cells plus the `diag-stack-7014` probe.
Attached-idle is an observer-footprint leg, not a workload
pair. The api-returns `lat[8]` array is unpopulated (zeros);
workload latency comes only from the independent driver
ledger. P7 E08 on 7.2.6 stays NOT_RUN (accepted P7 residual);
X01–X03/D01–D08 remain the separate P10 demo scope.

## Guest matrix D2 (0.3.0)

Three guest cells on the D1-sealed tree (`bc864ec`): each cell
is doctor-ready, then one attach-gated `report --system`
capture driving 300 single-shot sha256 digests + 300 cbc(aes)
encrypts + 300 decrypts (`scripts/afalg-hash.py` /
`scripts/afalg-cipher.py` — same per-op bytes as the testkit
`alg_fixture`; the cipher driver accepts per op and runs the
dec leg as a second process off the first run's ciphertext
(handed over via a private ct dir), so socket lifetimes
differ while kernel-visible ops stay identical). The kernel reference is a separate ftrace
function-tracer window running the identical workload at
N=50 per leg: it counts hooked-function entries only (ftrace
does not attribute algorithms), so the verdict is agreement
on workload-normalized rates — sensor counts equal 300 ×
the ftrace per-op rate on every traced function attributable
to the workload (background traffic, e.g. the shash rows
from other processes on the Rocky guests, is excluded via
the no-workload baseline, not counted) — while the
algorithm labels and outer/inner splits are sensor-side
attribution (grouped per-(family, op, algorithm), the same
grouping the `kcrypto_canary` lane uses in-process). Drops, misses,
and reconcile gaps are zero in all three cells
(`kernel_misses` 0, `ring_drops` 0, `ktot_gap` 0, all-tick
`drops=0`). Route fractions below are against the D2
5-route set; the D3 re-run (8 routes: +`ahash_update` +
both akcipher sync wrappers) validates el9 4/8, el10 8/8,
7.4-rc6 5/8 — see workspace `evidence/kcrypto-v030-d3/SMOKE.md`.

| Build | Doctor route (0 incompatible) | Hash: sensor counts (ftrace rate) | Cipher: sensor counts (ftrace rate) |
|---|---|---|---|
| 5.14.0-741.22.1.el9_9.x86_64 (Rocky 9, QEMU) | 4/5: final, finup, shash-update, shash-final; `ahash_init` has no BTF | Single-shot takes update→final: 300/300 `ahash_final` (ftrace: 1/op; the tested guest has no out-of-line `ahash_update` BTF target, so no fexit can attach to that leg there) | 600/600 per direction: 300 outer `cbc(aes)` + 300 inner `__cbc(aes)` (ftrace: 2/op) |
| 6.12.0-264.16.1.el10_3.x86_64 (Rocky 10, QEMU) | 5/5 | Single-shot digest: 300 `ahash_digest` + nested 300 `shash_digest` (ftrace: 1+1/op) | Same outer/inner split as el9, 600/600 per direction (ftrace: 2/op) |
| 7.4.0-rc6-virtme (vng) | 2/5: finup + init (same shape as host 7.3.8); `ahash_final`, `shash_update`, `shash_final` have no BTF | Same digest nesting as el10, 300+300 (ftrace: 1+1/op) | Flat 300/300 per direction (ftrace: 1/op) |

Cell notes:

- The cipher nesting split matches the standing shapes (P8
  floor / P9: 6.12 nested 1:1 outer+inner, 7.x flat 1/op):
  el9 and el10 nest through `__cbc(aes)`, 7.4 does not.
- The el9 single-shot hash path differs from 6.12+:
  update→final there, `ahash_digest` on el10/7.4 for the
  identical userspace bytes. The taken path is kernel
  behavior; the sensor reports whichever hooked functions
  fire, and the ftrace reference binds the leg.
- 7.4 resolves `-lib` drivers (`sha256-lib`,
  `cbc-aes-lib`); el9/el10 resolve `-avx2`/`-aesni`
  drivers. Names ride the rows; nothing is pinned to them.
- el9 runs the dev-mode binary through a host-libc loader
  shim (its glibc is too old for the host-linked binary) —
  a test-only evidence path. The static musl artifact (D5)
  removes the shim.
- AEAD was not driven in the D2 cells (no AEAD workload);
  alloc attribution (`cbc(aes)` 2 bind-allocs, `sha256` 1,
  plus the nested `cryptd(__cbc-aes-aesni)` 2 on el9/el10)
  and `python3` who rows held in every cell.
  `crypto_ahash_update` was unhooked in the D2 cells (D3 added
  it as the sixth route hook; el9 stays `Missing` — inline there).
- 7.4 final gets its own cell when released; the rc6 pins
  do not admit it (see `PINNED_ROUTE_RELEASES`).

## Packaged 0.6.0 on AlmaLinux 9.6

In a diskless, networkless QEMU/TCG guest running the signed distribution
kernel `5.14.0-570.12.1.el9_6.x86_64` and AlmaLinux **9.6** userspace, the
[0.6.0 CI RPM](https://github.com/mingulov/kryprobe/actions/runs/50266294924/artifacts/17214200057)
installed and passed `rpm -V`. The CI download is retention-limited, not a
release asset. Installed and standalone executable SHA-256:
`b71a6d9e90cc77dfbd94b0984d893e9b913fcfe2b9180dae5cb6da9a7ffa35a7`.

| Check | Observed result |
|---|---|
| Applicable API-return hooks | **18/18** attached; `ahash_init`, `ahash_update` and both synchronous akcipher symbols were absent in this kernel's BTF. |
| Independent SHA-256 workload | The canary counted **32/32** own `ahash/final` returns before declaring live. A second process started on that signal and all **7/7** successful AF_ALG requests were seen on the same native route after the boundary. |
| Terminal accounting and self-test filter | Quiescent terminal; 41 cumulative totals and 41 aggregate calls, with zero reconciliation gap. Exactly two own pre-live rows (32 finals and one allocation) were excluded. The second process's seven finals and allocation remained. |
| Coverage | Zero reported program misses, ring drops or userspace queue drops. Overall live return **3**, with aggregate/detailed delivery still `Unknown`; no general loss-free or absence claim. |
| Saved receipt and standalone | Complete API-return session/v2, replay exit **0**. After uninstalling the RPM, the standalone recognized its embedded sensor hashes and produced byte-identical offline replay. |

Two CI distributions with the same CLI and BPF bytes yielded those end-to-end
results on separate boots. The time to readiness was 137–148 seconds under
software emulation here, not a production latency estimate, and longer than
the default boot start budget. The operator should wait for the counted
readiness signal, not a fixed delay or systemd notification. This is scoped to
the named kernel, stock non-FIPS guest, API-return profile and synthetic SHA-256
workload. It does not certify RHEL, other 5.14 builds, FIPS, the direct-library
or lifecycle profiles, native boot handover, or provider-wide operation counts.
The [earlier Alma 9.0/9.2 kernel runs](https://github.com/mingulov/kryprobe/pull/24)
are separate negative controls. Static packaging and offline replay success
are not evidence of live operation on those earlier kernels.

## M1 workload attribution

Workload views (`--group-by`, `--filter-cgroup-id`,
`--workload-metadata`, `--format workload-json`, scoped
`check`) join api-returns call counts to kernel context rows
(the KCTX maps: event-time cgroup, thread-group, start time)
and, when metadata binds, to operator workload identities.
"Supported" here means the join runs, the rows render, and the
cited suites assert the boundary — anything else is an
explicit refusal or an explicit unknown, never a silent gap.

| Boundary (what rows prove) | Limit | Tests |
|---|---|---|
| Per-workload call counts per (cgroup/container view, family, op, result); raw IDs (numeric cgroup/tgid/start_ns) when no identity binds | Counts are joins of two separately-read maps: the ledger gap always exports `gap_unreconciled` (consistency `Unproven`), so live captures exit 3 with named gaps — never exact-unknown without a `Quiescent` receipt | `workload` (assembly), `workload_cli` (replay exits) |
| Metadata binding via `--workload-metadata` through the confined helper: asserted (covering validity), stale (identity kept, row marked), unresolved (raw IDs kept) | The privileged CLI never parses metadata: binding happens only in a helper that passes attestation (uid/gid, zero caps, no-new-privs, stdio-only fds); a missing/crashed/refused helper degrades to raw IDs, never an error and never a guess | `workload_launch` (attest/serve), `workload_cli` (serve folds) |
| Principal from kernel credentials (`/proc/self/status` of the invoker) | Root captures carry no trusted non-root principal (`NoPrincipal`): the serve never runs, rows stay raw, and `SUDO_UID`/`SUDO_USER` are never consulted | `workload_launch` (principal) |
| One exact cgroup view (`--filter-cgroup-id`, scoped `check` with exact partition) | 0 refuses (unreadable marker, never selectable); pod/runtime selectors refuse until M2; a present `lifetime` on a scoped container selector refuses (D10: selectors match across lifetimes); `--group-by` is not a check axis | `workload_cli` (usage exits), `args` (combination rules), `kryprobe-policy` (`matching-violation` fixture) |
| Stored `kryprobe.workload-report.v2` bytes replay via `report FILE` | Replay reads bytes only — no helper, no host queries; exits on the stored evidence (0 asserted-complete, 3 stored gaps/raw IDs); counts above 2^53 render as digit strings to survive JSON f64 | `workload_cli` (frozen fixtures), `workload` (>2^53) |

M1 does not observe pod, runtime, or cluster identity from the
kernel: any such label in a report came from operator metadata
through the binding above, and rows without it stay numeric.
First-seen kernel who-labels never enter the join. Hash
request lifecycles stay unobserved (no hooks), as under both
profiles above.

## Explicit non-goals (both profiles)

- Keys, IVs, plaintext/ciphertext, AAD/tag bytes, digest outputs, RNG
  output, scatterlist contents, callback private data, raw kernel
  pointers — never read, stored, or emitted (NEVER list in
  `docs/kcrypto-capture-allowlist.md`). Exception: first-seen
  kernel-stack IPs ride the allowlisted api-returns `stack.frames`
  capture path only (`docs/kcrypto-capture-allowlist.md`, `observe.rs`
  `observation_for_who`) — sampled attribution frames, never raw
  pairing pointers. New live JSON reports emit `ip: null` by default;
  only `report --system --format json --expose-stack-ips` presents
  numeric IPs. Internal maps and historical sealed files can retain
  them.
- Softirq attribution on realtime kernels (`PREEMPT_RT`): they count softirqs in
  another place, so such calls are charged to the task that ran them. On all other
  kernels a softirq has a row of its own without a process.
- Per-request caller identity under request-lifecycle (BPF frozen
  without task fields — contexts stay explicit-unknown).
- Hash request lifecycles (no hooks, no plans in this scope).
- D3 M4 asymmetric/kpp/rng verdicts (surveyed 5.14/6.12/7.3/7.4):
  - kpp ops (`generate_public_key`, `compute_shared_secret`,
    `set_secret`): a live vehicle exists (`keyctl dh_compute`
    reaches `dh_compute_value`, 14.3ms on 7.3.8) but every API
    wrapper is a static inline on all four kernels — no stable
    fexit point, and per-alg op pointers are not a stable API
    surface. Not hooked; revisit if out-of-line wrappers appear.
    (`dh_compute` itself fails on FIPS guests: `dh-generic`
    carries `FIPS_INTERNAL`, so normal lookup returns ENOENT —
    correct FIPS behavior, not a sensor gap. Same class:
    `keyctl pkey_encrypt enc=pkcs1` fails on FIPS el10 at the
    tool-internal `KEYCTL_PKEY_QUERY` with ENOENT
    (pkcs1pad instantiation refused) while direct `pkey_query`
    works — crypto-policy matter, sensor hooks attach 8/8;
    the guest akcipher observation proof runs on non-FIPS
    7.4-rc6 instead: `pkey_encrypt` → 256B ct + 1 ok row
    `pkcs1pad(rsa)`/`pkcs1pad(rsa-generic)`.)
  - RNG `generate`/`seed`: static inline on all four kernels.
    `crypto_rng_reset(tfm, seed, slen)` is the out-of-line setup
    boundary (seed pointer + unsigned seed length, both passed to
    the `seed` callback — length metadata exists, but seed bytes
    stay in the never-capture list above). Hooked since v0.5.0, see
    [the hook list](#hook-basis-verified).
  - `givencrypt`: no such symbols on any surveyed kernel (dead
    API). Not hooked.
  - `setkey` (`crypto_skcipher_setkey`, `crypto_aead_setkey`,
    `crypto_shash_setkey`): out-of-line on all surveyed kernels.
    The first two are hooked since v0.5.0, for key-length metadata only;
    `crypto_shash_setkey` is not. Key bytes stay in the
    never-capture list above.
