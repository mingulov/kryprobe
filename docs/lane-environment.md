<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Privileged-lane environment (4B-M6)

Minimal reproducible spec for the lanes that need BPF capability:
`cargo xtask test bpf`, the sudo `#[ignore]`d suites, and `selftest
bpf`. Until a container/VM image is built from this spec, reproduce
lanes on any host meeting it — and record deviations in the lane
evidence.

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

- Host `rustc` of `rust-toolchain.toml` (`xtask check`
  fails loud on skew).
- BPF nightly of `crates/bpf-kcrypto/rust-toolchain.toml`
  (both BPF crates pin it; `build --bpf` fails loud on skew and
  runs fmt + clippy gates per BPF crate before building).
- `bpf-linker` of `docs/dependencies/pins.md` (`build --bpf` gates the version).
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

Twenty-five lane bodies need host prerequisites beyond root +
BTF (three `canary_gate`, four `p2bc_session`, one `p2d_live`,
seven `p2w_report`, two `live_k5`, two `kcrypto_agg`, five
`kcrypto_canary`, one `kcrypto_tfm_lifecycle`).
When a prerequisite is missing
the body skips LOUDLY — it prints `SKIP (env-gated): <body> requires
<prereq>; see docs/lane-environment.md` and exits 0 with its
1-passed summary. The sudo runner accepts ONLY these bodies' markers,
one exact marker per (body, prereq)
(`scripts/sudo_lane.py::ENV_GATED_BODIES`); any other skip text, on any body,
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
