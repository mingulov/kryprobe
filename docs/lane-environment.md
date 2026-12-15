<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Privileged-lane environment (4B-M6)

Minimal reproducible spec for the lanes that need BPF capability:
`cargo xtask test bpf`, the sudo `#[ignore]`d suites, and `selftest
bpf` / `selftest token-smoke`. Until a container/VM image is built
from this spec, reproduce lanes on any host meeting it — and record
deviations in the lane evidence.

## Host

- Linux x86-64, kernel with BTF (`/sys/kernel/btf/vmlinux`); the sealed
  lane cells run on 6.12+, 7.0+ for the lifecycle sensor lanes
  (fsession attach). (The product itself probes capabilities and sets
  no release floor; this is the lane-host spec, not a support claim.)
- Privilege: root, or `cap_bpf,cap_perfmon+ep` on the kryprobe
  binary (`token mint` + `token status` to verify).
- Exclusive: no concurrent BPF activity (the BPF lane lock
  serializes; ambient map/program churn fails leak comparisons
  honestly rather than silently).
- bpffs mounted where the token flow expects it
  (`docs/deployment.md`).

## Toolchain

- Host `rustc 1.98.0` (pinned `rust-toolchain.toml`; `xtask check`
  fails loud on skew).
- BPF `nightly-2026-09-16` + `rust-src` + `rustfmt` + `clippy`
  (both BPF crates pin it; `build --bpf` fails loud on skew and
  runs fmt + clippy gates per BPF crate before building).
- `bpf-linker 0.10.4` exactly (`build --bpf` gates the version).
- Inspection: `llvm-readelf`/`llvm-strip` (verified set: Ubuntu
  LLVM 21.1.8; record local versions in evidence).

## Kernel surface the lanes need

- `bpf()` syscall family (map create, prog load, link create,
  token create), `BPF_TRACE_FEXIT` attach, and
  `BPF_TRACE_FSESSION` attach for the lifecycle sensor lanes.
- AF_ALG (`algif_skcipher`/`algif_aead`/`algif_hash`) for the
  traffic fixtures; `cbc(aes)`, `ecb(aes)`, `gcm(aes)`,
  `sha256`, `md5` transforms loadable.

## Test-body prerequisites (env-gated, F-C3)

Twenty-seven lane bodies need host prerequisites beyond root +
BTF (three `canary_gate`, four `p2bc_session`, one `p2d_live`,
seven `p2w_report`, two `live_k5`, two `kcrypto_agg`, five
`kcrypto_canary`, one `kcrypto_tfm_lifecycle`, two
`token_plumbing`), plus the `selftest-token-smoke` support body.
When a prerequisite is missing
the body skips LOUDLY — it prints `SKIP (env-gated): <body> requires
<prereq>; see docs/lane-environment.md` and exits 0 with its
1-passed summary (`selftest-token-smoke` exits 4 `unavailable`,
keeping its CLI contract — the runner accepts its marker only at
exit 4). The sudo runner accepts ONLY these bodies' markers, one
exact marker per (body, prereq)
(`scripts/sudo_lane.py::ENV_GATED_BODIES` and
`SELFTEST_ENV_GATED_BODIES`); any other skip text, on any body,
still FAILs. The lane never installs prerequisites (no
shared-machine mutation); operators satisfy them out of band.

- `attribution_golden_python` requires `bpftrace` (the live oracle
  that counts digest returns alongside kryprobe for the EXACT
  equality golden). Debian/Ubuntu: `apt install bpftrace`;
  Fedora: `dnf install bpftrace`.
- `attribution_golden_python` additionally requires
  `digest-emitting-kernel-shape`: a kernel where the burst hash
  traffic fires the digest entry points the oracle counts. Kernels
  routing that traffic around digest ops (el9 5.14 routes
  single-shot hash via final — both observers agree below the
  burst floor) env-skip. Nothing to install; run the lane on a
  digest-emitting host to execute it.
- `setcap_roundtrip_unpriv` requires the `nogroup` group: the
  unprivileged leg drops via
  `setpriv --reuid nobody --regid nogroup --clear-groups`.
  Debian-family systems provide `nogroup` (gid 65533); Fedora has
  no `nogroup` (there `nobody`'s group is `nobody`), so the body
  env-skips there. Do NOT rename the group per-distro in the
  test — the nobody-leg attestation pins `Uid: 65534` and the
  group is part of that pinned identity.
- `akcipher_sync_terminal_error_is_err_with_first_errno` requires
  `keyutils-and-ENOSYS-pkey-decrypt`: the `keyctl`/`openssl` tools on
  a host whose `keyctl pkey_decrypt` fails `ENOSYS` (a kernel without
  asymmetric-decrypt support). Debian/Ubuntu: `apt install keyutils`;
  Fedora: `dnf install keyutils`. The ENOSYS behavior is a kernel
  property, not an installable package: decrypt-capable kernels,
  kernels refusing the pad/encrypt legs, and hosts without the tools
  all env-skip. Garbled tool output still FAILs (broken tooling).
- `unproven_params_yield_rows_without_params` requires
  `unproven-params-host`: a kernel where the K5 params group does not
  resolve, so the alloc chase runs fail-soft. Params-bearing kernels
  (the chase is proven there and this contract is vacuous) env-skip.
  Nothing to install; run the lane on a fail-soft host to execute it.
- `issue5_akcipher_live_encrypt_decrypt`,
  `issue5_akcipher_verify_via_decrypt`,
  `canary_kcrypto_extended_markers`, and
  `lifecycle_canary_extended_markers` require
  `keyutils-working-pkey`: the `keyctl`/`openssl` tools on a host
  whose `keyctl pkey_encrypt`/`pkey_decrypt`/`pkey_sign`/
  `pkey_verify` all succeed with pkcs1pad(rsa) (working asymmetric
  plumbing, including the `pkcs8_key_parser` for the private leg).
  Debian/Ubuntu: `apt install keyutils`; Fedora: `dnf install
  keyutils`. Hosts without the tools, FIPS hosts refusing the
  pkcs1pad instantiation, and kernels without decrypt/verify wiring
  all env-skip. Garbled tool output still FAILs (broken tooling).
- `issue5_rng_reset_live`, `canary_kcrypto_extended_markers`, and
  `lifecycle_canary_extended_markers` require `afalg-rng-std`: a
  kernel where `AF_ALG` `rng/stdrng` binds (the `algif_rng`
  interface for the reseed/generate oracle). Nothing to install;
  run the lane on a host with the interface to execute them.
- `canary_kcrypto_extended_markers` and
  `lifecycle_canary_extended_markers` require `afalg-aead-gcm`: a
  kernel where `AF_ALG` `aead/gcm(aes)` binds, keys, takes a 16B
  authsize, accepts op sockets, and takes `ALG_SET_AEAD_ASSOCLEN`
  (nonzero associated data for the AAD leg). Kernels refusing any
  of these (RHEL 6.12 FIPS answers `EOPNOTSUPP` to `ASSOCLEN` on
  both op and tfm sockets) env-skip. Nothing to install; run the
  lane on a host with the interface to execute them.
- `canary_kcrypto_extended_markers`, the three `canary_gate`
  bodies, the four `p2bc_session` bodies, the one `p2d_live`
  body, and the seven `p2w_report` bodies require
  `afalg-hash-sha256`: a kernel where `AF_ALG` `hash/sha256`
  binds and accepts op sockets (the digest leg). Nothing to
  install; run the lane on a host with the interface to execute
  them.
- The three `canary_gate` bodies, the four `p2bc_session` bodies,
  the one `p2d_live` body, and the seven `p2w_report` bodies
  require `validated-digest-hook`: a kernel where
  `crypto_ahash_digest` validates (present and attachable, not
  missing/incompatible/darkened). Kernels where the resolver
  cannot validate the digest hook env-skip. Nothing to install;
  run the lane on a host with the hook to execute them.
- `issue5_pcspkr_module_case` requires `owner-pcspkr-module`: the
  owner-supplied `pcspkr.ko` object carrying the verify case,
  published at the `KRYPROBE_PCSPKR_KO` path. Optional tuning:
  `KRYPROBE_PCSPKR_MARKER` (dmesg marker substring, default
  `pcspkr`) and `KRYPROBE_PCSPKR_ALG` (restrict the observed
  decrypt delta to one algorithm). Without the object the body
  env-skips. The body refuses to touch a pre-loaded `pcspkr`
  module and removes only what it loaded.
- `smoke` and `token_path_allowlist_denies_unlisted_object`
  (`token_plumbing`) require `kernel-6.9-token`: a kernel with BPF
  token delegation. The gate is a capability probe, NOT a release
  comparison: each body attempts the real mint path and env-skips
  ONLY on its definitive absence signal — the `token-create` step
  failing `EINVAL` on an unknown command (confirmed three ways: an
  invalid-fd retry still draws `EINVAL`, a known-good command
  proves other-command dispatch runs, and a NULL-attr
  `BPF_TOKEN_CREATE` draws `EFAULT`, proving this command's
  dispatch genuinely reached the kernel body rather than a
  command-selective filter). NO `fsconfig` outcome skips: an
  unknown delegation key and unparseable delegation values draw the
  identical `EINVAL`, so the delegation half always reports loud
  stages (`fsconfig-value`, `fsconfig-ambiguous`,
  `fsconfig-unproven`). Value-parse, FD-validation, and
  seccomp-shaped `EINVAL` report loud stages, never skip; the log
  carries the stage and errno as proof.
  Backports count: RHEL 9.6+ ships token delegation on Linux 5.14,
  so those kernels RUN the bodies. Any other mint outcome —
  `ENOSYS` (ambiguous: seccomp can also produce it), userns/mount
  failures, other errnos — fails loud, never skips. The one
  exception is a `token-create EPERM` confirmed by the matched live
  oracle, which env-skips under the separate `token-mint-refused`
  prerequisite below. No gate branches on a release string — the
  refusal proof records it, but an unreadable release renders
  `unknown` and can neither skip nor block: the probes run
  unconditionally. Nothing to install; run the lane on a
  token-capable host to execute them. (The `kernel-6.9-token` token
  name is historic — 6.9 is where upstream gained delegation — and
  stays pinned as the classifier marker.)
  KNOWN LIMITATION (accepted residual per codex ruling R-AC2): on a
  token-capable kernel, a command-selective LSM that returns `EINVAL`
  for both the real `BPF_TOKEN_CREATE` call and its invalid-fd retry
  — while `BPF_MAP_GET_NEXT_ID` remains callable and the NULL probe
  returns pre-hook `EFAULT` — produces a false `ENV_GATED_SKIP`.
  No supported lane has an identified instance of that denial
  (standard LSM denials are `EACCES`/`EPERM` and stay loud), and the
  probes produce the same observations on a genuinely token-less
  kernel, so the shapes cannot be distinguished without audit
  scraping.
- `smoke` and `token_path_allowlist_denies_unlisted_object`
  (`token_plumbing`) require `token-mint-refused` on kernels that
  HAVE delegation but refuse the child-userns mint. The reported
  profile is Rocky 9.9 (kernel 5.14.0-741.22.1.el9_9, FIPS mode,
  SELinux Enforcing): the delegation `fsconfig` half is accepted,
  yet `BPF_TOKEN_CREATE` answers `EPERM` for every minter
  identity. The gate fires ONLY when the product reaches
  `BPF_TOKEN_CREATE` and receives `EPERM`, AND an independent live
  oracle in the SAME run — a separately-implemented raw split-flow
  mint (fresh child userns, same `"0 65534 1"` id maps, same setuid
  drop to in-ns root, same delegated-bpffs configure + mount, same
  mint arguments, same process creds/caps/SELinux context; own
  transport, protocol, and syscall sites, so a shared setup defect
  cannot confirm a skip) — also fails `token-create` + `EPERM`.
  Oracle success, any other oracle errno, or an inconclusive oracle
  leaves the product failure LOUD, as do setup failures (missing
  fixtures) and post-mint failures (worker exit, leaks, axes
  mismatch — the oracle never runs for those). The log carries both
  syscall results plus the guest profile (kernel release, FIPS,
  SELinux mode, caller context), and the classifier accepts the
  marker ONLY with that full refusal receipt on the log — a marker
  without the receipt fails. These legs report `ENV_GATED_SKIP`,
  excluded from the token pass count — never `PASS`. Nothing to
  install; run the lane on a mint-capable host to execute them.
  (The vendor-kernel refusal cause remains open per codex ruling
  R-AC1.)
- `selftest-token-smoke` requires `kernel-6.9-token` (the same
  probe-based property as the `token_plumbing` bodies) and
  `token-mint-refused` (the same oracle rule); exit 4 with the
  marker instead of exit 0, keeping the selftest `unavailable`
  contract.

## What is NOT pinned (ambient, record in evidence)

- Exact kernel release past the applicable floor (6.12 base,
  7.0 lifecycle sensor — behavior gates on runtime probes, not
  the release string).
- CPU count (percpu fold lanes) and distro LLVM past the set above.
- Host crypto load (leak comparisons tolerate ambient-only extras).

## Running the lane (4B-H2)

`scripts/sudo-lane.sh` is the one-command lane: builds, the
unprivileged `cargo xtask test bpf` asserts, the sudo selftests,
and every `#[ignore]`d suite binary under sudo, serialized on
the host-global BPF lane lock (`/tmp/kryprobe-bpf-lane.lock`,
overridable via `KRYPROBE_LANE_LOCK`). It exits 4 with
`NOT_RUN` when root/passwordless sudo is unavailable. Until the
self-hosted privileged runner exists, schedule the script by
hand (nightly at minimum) and file the receipts as lane
evidence; threshold alerts follow `docs/bench-thresholds.md`.
