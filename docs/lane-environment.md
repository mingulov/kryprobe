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

## Environment variables for builds and tests

| Variable | Used by | Meaning |
|----------|---------|---------|
| `KRYPROBE_ALLOW_UNPINNED` | debug-assertion builds | `1` explicitly permits elevated or delegated kcrypto-profile dev loads without baked object pins. Release builds ignore this opt-out. |
| `KRYPROBE_UPDATE_GOLDENS` | testkit golden tests | When `=1`, a golden mismatch rewrites the file instead of failing (tests only, never product). |
| `KRYPROBE_PIN_OBJECTS` | `kryprobe-privilege` build | Comma-separated `object-name=sha256` pins, one for each kcrypto profile object (build-time; release packaging sets this). |
| `KRYPROBE_PIN_DIGESTS` | `kryprobe-privilege` build | Older form of the pin set: comma-separated sha256 values not bound to a profile. Setting both forms fails the build. |
| `KRYPROBE_REQUIRE_PINS` | `kryprobe-privilege` build | When `=1`, an empty pin set fails the build instead of baking a silently unpinned binary (release packaging sets this). |

Object-locator try order (D2): `KRYPROBE_BPF_DIR` (or file as-is) →
exe-relative `kryprobe-bpf/kcrypto.bpf.o` (the bundled/install tier)
→ CWD-relative `target/kryprobe-bpf/kcrypto.bpf.o` (dev tier).
Security note: env and CWD tiers exist for unprivileged dev/test
only. An elevated process (euid 0 or effective `CAP_BPF`/
`CAP_SYS_ADMIN`, i.e. any file-cap deployment) loads only the
exe-bundled tier — so a hand-rolled deploy fails closed (exit 4,
`kcrypto_object_unreadable`) instead of loading a stray object — and
pinned builds (a non-empty pin set baked at compile
time) additionally refuse any object whose sha256 is not in the pin
set. Elevated or delegated kcrypto-profile loads with empty pins refuse unless a debug
build explicitly sets `KRYPROBE_ALLOW_UNPINNED=1`; unprivileged dev
loads can proceed with a warning. `doctor --versions` reports
`pins_enforced: false` when the build has no pins;
release packaging must set `KRYPROBE_REQUIRE_PINS=1` so a missing
pin set fails the build instead of shipping unpinned. `doctor`
prints the resolved object path (`kcrypto_object` row) so the
effective configuration is inspectable. The normative trusted path
is `docs/deployment.md`.

## Building and testing: `cargo xtask` lanes

`cargo xtask` is the only supported entry point for builds and tests.

| Lane | Command | Notes |
|------|---------|-------|
| Gate | `cargo xtask check` | Pinned toolchain + fmt + clippy + host tests; exit 0 is `BUILD_DONE`/`CHECK_EXIT=0`. |
| Build | `cargo xtask build` | `cargo build --locked --workspace` (host only). |
| BPF build | `cargo xtask build --bpf` | Nightly build of `spine.bpf.o`, dead-strip, copy to `target/kryprobe-bpf/`. |
| BPF lane | `cargo xtask test bpf` | Builds bins + object, runs privileged suites incl. `--include-ignored`; honest `Denied` without caps. |
| Host tests | `cargo xtask test host` | `cargo test --locked --workspace`. |
| Verify | `cargo xtask verify generated` | Regeneration goldens byte-identical. |
| Bench | `cargo xtask bench` | attach/drain/elf/e2e receipts (or typed denials); needs privilege for attach/drain rows. |

## Privileged runs

One command (4B-H2): `scripts/sudo-lane.sh` runs the full
privileged lane under the BPF lane lock — builds, `cargo xtask
test bpf` (unprivileged honest-denial asserts), the sudo
selftests, and every `#[ignore]`d suite binary under sudo. It
needs root or passwordless sudo, else it exits 4 (`NOT_RUN`).

```sh
scripts/sudo-lane.sh
```

The equivalent manual steps (what the script runs):

```sh
sudo ./target/debug/kryprobe selftest bpf --calls 20000  # expect exit 0, reconcile: clean — or exit 3, reconcile: partial with pressure-only receipted loss, both kinds observed, and session agreement (lane PASS)
```

plus each workspace test binary's `--ignored` set under sudo
(see the thin-spine evidence receipts). Until the self-hosted
privileged runner exists, schedule the script by hand and record
unavailable lanes `NOT_RUN` per `AGENTS.md`.
