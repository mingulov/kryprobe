<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# KryProbe

KryProbe is a Linux runtime cryptographic observer. It watches how
the system uses the kernel crypto API — and records what it observes
as structured session evidence: implementation inventories, operation
observations, coverage gaps, and integrity counters.

Design rules: discovered is not selected, selected is not entered,
entered is not returned, returned is not completed, and completed is
not succeeded. Zero observations are always qualified by interval and
coverage. Keys, PINs, passwords, payload bytes, and arbitrary target
memory are never retained. BPF backends never perform privileged
operations directly; they produce plans consumed by authority code.

## Start here

The [quick start](docs/kcrypto-quickstart.md) goes from a download to a first
result. The most useful commands, as root:

```sh
kryprobe doctor                                          # can this host capture?
kryprobe report --system --interval 10 --duration 60     # which program used which algorithm
kryprobe report --system --duration 30                   # one detailed report
kryprobe library-counts --system --duration 10 --all --format text   # direct kernel library calls
```

- [Command reference](docs/commands.md) and [JSON output](docs/json.md)
- [Capture for hours or days](docs/interval-capture.md)
- [Where calls come from](docs/call-origin.md)
- [Kernel support and limits](docs/kcrypto-support.md) and
  [what the numbers prove](docs/kcrypto-evidence.md)
- [Changes](CHANGELOG.md), [release notes](docs/releases/) and
  [downloads](https://github.com/mingulov/kryprobe/releases)

## Backends

| Backend     | Status                                |
|-------------|---------------------------------------|
| `synthetic` | active (test-only scripted backend)   |
| `kcrypto`   | live-gated: `available`, `degraded` (names the failing capability gates), or `unavailable` (names the detect error) |

`kryprobe backends` prints the live states. The `synthetic` backend
uses the reserved wire id `0xFF`, which can never collide with a real
backend and is rejected by non-test decoders.

## Commands

```
kryprobe --version
kryprobe doctor [--json] [--versions]
kryprobe backends [--json]
kryprobe inspect --pid N [--json]
kryprobe report --system --interval N [--duration N] [--format human|jsonl] [--out FILE]
kryprobe report --system [--duration N] [--format human|json|jsonl|workload-json] [--out FILE] [--filter-pid N] [--filter-uid N] [--filter-comm S] [--group-by G] [--filter-cgroup-id ID] [--workload-metadata F] [--require-ready --session-out FILE]
kryprobe report FILE
kryprobe report --compare-rng-reference FILE
kryprobe watch --system [--duration N] [the filters and groups of report]
kryprobe check --system --policy FILE [--duration N] [--filter-cgroup-id ID] [--workload-metadata F]
kryprobe library-counts --system --duration N [--all] [--format json|text]
kryprobe token mint | token status
kryprobe selftest synthetic | bpf | token-smoke
kryprobe boot capture|finalize|persist|units   # opt-in boot capture, see docs/kcrypto-boot-capture.md
kryprobe plan|observe|run ...                  # not implemented: exits 4
kryprobe <command> --help                      # all options, with examples
```

`doctor` prints the capability probe matrix and degrades honestly
without privilege. `backends` lists the table above. `inspect` takes a
bounded snapshot of one process. `selftest synthetic` runs a scripted
session twice and must produce byte-identical JSONL. `selftest bpf`
loads the spine object, attaches to a fixture, and reconciles exact BPF
counters against received events. `selftest token-smoke` exercises the
token-delegated load path (root-only lane). `token mint` is the root
one-shot file-cap grant; `token status` reports cap + pin usability
without privilege. `report FILE` validates a session file against the
frozen schema and renders counts, coverage, and integrity. (The old
`import` command is retired; historical `import_shell` records still
validate structurally — see `docs/commands.md`.)

`plan`, `observe`, and `run` parse their arguments and exit 4 with a
typed `unsupported-in-thin-spine` marker; they never pretend success.

`watch`, `report` and `check` always observe the whole system; `--system`
is required. `report` captures for a fixed time, `watch` until it is stopped,
and `check` compares one capture with a policy file. `report --interval N`
reports every N seconds and can run for days. `--filter-pid`, `--filter-uid`
and `--filter-comm` choose which callers are shown; the capture and the totals
stay system-wide. A live capture needs Linux 5.10 or newer (not 6.0), for
example Debian 11, Ubuntu 22.04 or RHEL 9. The same binary works on all of them.

`--kcrypto-profile` selects `api-returns` (default, needs BTF + fexit +
ringbuf) or `request-lifecycle` (single requests, needs kernel 7.0+). The table
of profiles, families and kernels is in `docs/kcrypto-support.md`.

`--group-by cgroup|container` counts calls for each workload, and
`--filter-cgroup-id ID` reports on one cgroup. `--workload-metadata FILE` adds
container names from a file that you provide; they are marked asserted, stale or
unresolved, never guessed. `--format workload-json` saves such a report, and
`report FILE` shows it later on any host. See the
[quick start](docs/kcrypto-quickstart.md#6-calls-for-each-cgroup-or-container).

`library-counts` counts calls of kernel crypto library functions, which some
kernel code (WireGuard, for example) uses without the crypto API. These counts
have no callers and must not be added to a report. It needs root. See
[its rules](docs/decisions/ADR-0016.md).

## Exit codes

The family below is pinned by test (`readme_pins_usage_exits`): it is
the `USAGE` text verbatim, so README edits cannot drift from the CLI.

| Code | Meaning              |
|------|----------------------|
| 0    | clean/ok             |
| 1    | internal failure     |
| 2    | usage/invalid input  |
| 3    | inconclusive/PARTIAL |
| 4    | environment-unusable |
| 10   | policy violation     |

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

- Rust 1.98.0 stable, managed by rustup. `rust-toolchain.toml` pins
  the exact version; running any `cargo` command installs it
  automatically when missing. Crates use edition 2024.
- Linux on x86-64 with BTF, `bpf()`, fentry/fexit tracing and
  ringbuf. Capability probes are authoritative; kernel release
  alone never decides support.
- BPF lane (spine object build, `selftest bpf`, token smoke): the
  pinned nightly toolchain and `bpf-linker` (no clang needed: there
  are no C BPF sources). Exact pins live in
  `docs/dependencies/pins.md`. Privileged rows need
  `cap_bpf`/`cap_perfmon` or root; without them the probes report
  typed `Denied` rows instead of failing.
- The spine object loads without kernel BTF. Kernel-crypto observation
  needs target BTF (`/sys/kernel/btf/vmlinux`); without it the kcrypto
  rows report `unavailable` and the live commands exit 4.

## Development

`docs/commands.md` is the command reference; `AGENTS.md` holds the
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

## Session schema

`schemas/event-v0.schema.json` is the frozen `kryprobe.event/v0`
envelope. It never changes in place: any change requires an ADR plus a
version bump, additive only.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for open work.

## License

Userspace code is GPL-3.0-or-later: see `LICENSE` and
`LICENSES/GPL-3.0-or-later.txt`. Every new file carries an SPDX header.
BPF program sources are GPL-2.0-only with a kernel-visible `GPL`
license string.
