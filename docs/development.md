<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Work on KryProbe itself

## Building and testing

`cargo xtask` is the only supported orchestration entry point:

```
cargo xtask build --bpf # prerequisite for release-consumer tests on a fresh checkout
cargo xtask build       # workspace binaries, including host-test fixtures
cargo xtask check       # pinned-toolchain gate + fmt + clippy + doc + host tests
cargo xtask test host   # cargo test --locked --workspace
cargo xtask test bpf    # BPF pipeline lane (object + fixture + suites)
cargo xtask verify generated  # schema-freeze + fixture-validation tests
cargo xtask bench [--json]    # attach/drain/elf/e2e receipts (exit 4 when denied)
```

`xtask check` fails fast when the active `rustc` is not the pinned
toolchain and prints the install command.

## Toolchain prerequisites

- Rust, managed by rustup. `rust-toolchain.toml` names the version;
  `rustup toolchain install` installs it. Crates use edition 2024.
- Linux on x86-64 with BTF, `bpf()`, fentry/fexit tracing and
  ringbuf. Capability probes are authoritative; kernel release
  alone never decides support.
- BPF lane (spine object build, `selftest bpf`): the
  pinned nightly toolchain and `bpf-linker` (no clang needed: there
  are no C BPF sources). Exact pins live in
  `docs/dependencies/pins.md`. Privileged rows need
  `cap_bpf`/`cap_perfmon` or root; without them the probes report
  typed `Denied` rows instead of failing.
- The spine object loads without kernel BTF. Kernel-crypto observation
  needs target BTF (`/sys/kernel/btf/vmlinux`); without it the kcrypto
  rows report `unavailable` and the live commands exit 4.

## Rules for changes

[`commands.md`](commands.md) is the command reference; [`AGENTS.md`](../AGENTS.md) holds the
agent workflow rules. Human contributors need three procedures:

- Gate: `cargo xtask check` (pinned toolchain, fmt, clippy, doc,
  host tests) is the required pre-merge gate; first run both build commands
  on a fresh checkout, using that worktree's own `target/` directory.
  Run the gate, not bare
  `cargo test` (which skips the seam gate, the pins, and `--locked`).
  CI enforces the same gate plus the BPF lane and supply scans.
  Behavior changes land with tests; output-shape changes update the
  goldens below.
- Privileged lanes: `cargo xtask test bpf` builds the BPF objects
  and runs the runnable privileged suites (honest `Denied` without
  caps). The sudo lanes (`#[ignore]`d tests naming "the lane lock"
  or a lease) run under sudo with the workspace lane lock —
  lane-exclusive, never alongside other BPF activity.
- Goldens: byte-exact expectations live under `tests/goldens/` (CLI,
  report) and `tests/fixtures/`. When a change intentionally alters
  output, run once with `KRYPROBE_UPDATE_GOLDENS=1` (rewrites the
  file, prints `GOLDEN-UPDATED`, still fails), inspect the diff, then
  re-run to confirm green. Never update a golden to silence a
  mismatch you do not understand.

## Backends

| Backend     | Status                                |
|-------------|---------------------------------------|
| `synthetic` | active (test-only scripted backend)   |
| `kcrypto`   | live-gated: `available`, `degraded` (names the failing capability gates), or `unavailable` (names the detect error) |

`kryprobe backends` prints the live states. The `synthetic` backend
uses the reserved wire id `0xFF`, which can never collide with a real
backend and is rejected by non-test decoders.
