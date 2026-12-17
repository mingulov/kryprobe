<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Changelog

All notable user-facing changes to the KryProbe thin spine. The
`kryprobe.event/v0` session schema is frozen and never appears here;
any schema change requires an ADR plus a version bump.

## Unreleased

- Long-running API-return captures resolve caller stack symbols at the final
  sample, rather than reading the whole kernel symbol table every tick.
  Captures without caller frames need no symbol table. Output is unchanged.

- A staged x86-64 build can target static musl (`packaging/build-release.sh
  --portable`); the CLI, workload helper and test fixture are each checked
  for a dynamic interpreter and shared-library dependencies. This removes
  a userspace dependency, not BPF kernel or privilege requirements.
- Build a standalone CLI, offline notices and native RPM/DEB candidates
  from that same pinned stage. Neither package starts a service or grants
  capabilities when installed.

- A gated API-return capture can qualify an exclusive native SHA-256
  ahash/final path as well as the original ahash/digest path. Both its
  readiness gate and terminal reconciliation count the observed operation.
  New final-only session/v2 and workload/v5 receipts preserve the native
  evidence. Existing digest receipts and ungated output keep their formats.

- Workload metadata resolution preserves the exact first fitting response while
  avoiding repeated complete JSON encodings under the 64 KiB wire budget.

- The aggregate API-return sensor reads a validated fexit return slot rather
  than requiring helper 184. Unproved argument layouts do not attach.
  The native qualification runs the same stage on two pinned early EL9
  kernels and reports their results separately. Do not infer live support
  from successful old-userland packaging or from kernel version alone.

## 0.5.1

- The package is built from the tag by GitHub Actions and has a build
  attestation. `gh attestation verify <file> --repo mingulov/kryprobe`
  checks it.
- No change to what KryProbe observes or reports.

## 0.5.0

- Request-lifecycle records (Linux 7.x) carry transform flags, including
  the kernel's FIPS indicator, and key-set state. Workload reports carry
  key length per algorithm and summed AEAD sizes, on Linux 6.12 too.
  Unknown values are marked, never shown as zero.
- A live-checked capture ends as failed when the kernel skipped a probe
  run, a hook gave up on a call, or the skip counters cannot be read.
- Captures on FIPS hosts hold up to about 3,200 processes instead of about
  200: the caller tables have up to 16,384 rows. Workload captures keep
  1,024.
- The human report adds up algorithms whose names only look the same. It
  showed the calls of one of them.
- A saved session ends as failed when caller identities cannot be read or
  counted calls have no algorithm name.
- `report --system --require-ready --session-out FILE` counts 32 test digests
  of its own before it calls itself live. A shortfall exits 4 with a typed
  reason.
- JSON reports mark interrupted captures and give the requested and actual
  window. `--exclude-selftest` hides KryProbe's own traffic.
- Workload reports show container names.
- `kryprobe boot capture|finalize|persist|units`, two opt-in systemd units
  and a dracut module capture early boot, including the unlock of an
  encrypted root.
- The stage and installer carry six files, so `selftest bpf` works on an
  installed host. Uninstall still handles older installations.
- New formats: `kryprobe.workload-report.v4` and
  `kryprobe.api-return-session/v1`. Existing formats are unchanged, but
  `report --format workload-json` now writes v4 instead of v2 when it saw
  a key or AEAD length.

## 0.4.0

- PR #27 review batch: thirteen discrepancy fixes (A1–A13) and ten
  contract choices (B1–B10) across report replay, workload rendering,
  packaging, argument handling and synthetic visibility.
- Mixed-session JSONL summaries are refused (exit 2); a single-open
  dispatch probe replays event-v0, workload v2/v3 and lifecycle streams
  identically from file and pipe.
- Lifecycle-session replay renders stored receipts with an exact exit
  taxonomy — clean (0), partial (3), truncated verdict (2), invalid
  input (2) — and turns overlong lines and bad UTF-8 into findings,
  never panics.
- Workload-report v3 carries `window.state`: SIGINT-interrupted captures
  emit v3 bytes while uninterrupted captures stay byte-identical v2;
  saved-human replay preserves the interruption marker.
- Bounded workload rendering reserves the matched row and its group
  within the 64-caps and counts omitted rows, groups and calls in
  trailers; ancestor lifetimes and pod identities render distinctly.
- `--out` preflight plus atomic-writer hardening; exactly-once guards
  for `--pid`, `--out` and token mint operands; the installer selects
  only complete release/debug pairs.
- Synthetic selftest and replay name scripted phase counts and the
  intentional detail drops; zero-synthetic streams are byte-identical.
- Versioned QA verdict rules (`kcrypto-perf-verdicts/v2` measured
  epoch): R19 ledger and R22 summary checks with crash guards; filed
  verdicts are never rewritten.

## 0.3.0

- Absorbs the unreleased 0.2.0 candidate scope; 0.2.0 was never
  published or tagged.
- Workload-level kernel-crypto views group observed API-return counts
  by cgroup or container and can narrow a capture to one exact cgroup.
- Staged installation carries the matching workload helper, records
  four measured payloads, supports bounded receipt-based uninstall and
  reports incomplete live installation with exit 3.
- Scoped policy checks preserve incomplete coverage and unevaluable
  rules as `INCONCLUSIVE` (exit 3) instead of a false `CLEAN`; report
  and watch signal partial coverage with exit 3.
  `--duration` is bounded to 1–86400 seconds.
- Live JSON reports redact sampled kernel stack IPs by default;
  `--expose-stack-ips` explicitly includes them for local diagnosis.
  Historical stored files retain their original bytes.

## 0.2.0 — absorbed into 0.3.0, never released

See 0.3.0 above; the candidate notes are kept at
docs/releases/v0.2.0.md as the absorbed scope record.

## 0.1.0 — first public release

- Kernel-only observation with the default api-returns profile on Linux
  6.12+ and request-lifecycle on capable 7.x kernels, with typed refusals
  and explicit coverage/loss reporting.
- Profile-bound binary/BPF packaging, verified staged installation,
  lifecycle session replay, filtering and kernel-crypto support tables.
- QEMU demonstrations of provider selection, controlled consumers, early
  initramfs capture and explicit observation gaps.
- Initial release scope approved with measured performance limits:
  both 7.x 4 KiB budget FAILs and all 13 detail INVALID sets stand.
  The corrected offline evaluation gives both 6.12 floor sets ENVELOPE
  with 5/5 valid pairs each; no performance budget applies to those sets.
- Boot continuity through `switch_root` is deferred. Original evidence
  from the two completed demo campaigns may retain kernel stack addresses.
  Future demo runs require strict host exclusivity.

See [release notes](docs/releases/v0.1.0.md) for the exact scope, evidence
identities and remaining qualification gaps. The entries below describe
development leading to this first release, not earlier public releases.

## Pre-release development — kcrypto backend (K5)

Live kernel-crypto observation on top of the thin spine: the BPF
sensor, system-wide watch/report/check, policy verdicts, and token
bring-up. KryProbe is kernel-crypto-only now (see ADR-0004): the
`import` surface and the p11/openssl rows are retired. Exit codes
were renumbered — see the migration note below.

### Added

- kcrypto BPF sensor (9 fexit points, percpu aggregates, ident ring)
  plus the configured loader (BTF resolution, offsets snapshot,
  token-fd delegation).
- Live capture session: `watch --system`, `report --system`
  (human/json/validated-JSONL), `check --system` with the YAML
  policy engine (`VIOLATION`/`CLEAN`/`INCONCLUSIVE` verdicts).
- Who attribution: per-identity rows with kallsyms symbolization
  and the K5 surface (`token mint|status`, doctor matrix rows).
- Deployment runbook (`docs/deployment.md`), policy guide
  (`docs/policy.md`), versioning policy (`docs/versioning.md`).

### Removed

- `import` (osslscope/p11scope docs as shell JSONL) and the
  p11/openssl backend rows: kernel-crypto-only scope per ADR-0004.
  Old shell JSONL still replays through `report FILE`.
- Policy `stage: executed` no longer matches bare API returns; use
  `stage: returned` for api-returns rows. Execution requires
  completion evidence.

### Changed — exit-code migration

- The kp2 family is now 0 clean/ok, 1 internal failure, 2
  usage/invalid input, 3 inconclusive/PARTIAL, 4
  environment-unusable, 10 policy violation. Previously 3 meant
  refused/unsupported/denied and 4 meant partial: **every consumer
  script keyed on 3/4 must swap those two branches and add exit 10**.
  Stubs (`plan`/`observe`/`run`) and inspect denials moved from 3
  to 4 with the family.

### Changed — evidence honesty

- `check` absence is `INCONCLUSIVE` (exit 3), never clean, for the
  api-returns profile: unmeasured delivery/completion cannot prove
  absence.
- Live JSONL exports api-returns rows at the `api` boundary with no
  per-request latency and no exact errno: aggregate windows are not
  operation latency, class representatives are not native errnos.
- `install.sh --stage` verifies the versioned manifest, the exact
  payload checksums, and the binary/object pin before copying, and
  re-hashes the installed pair; inconsistent stages are refused.

### Fixed

- Per-tick drain respawns replaced by one session drain; kallsyms
  parses once per tick (not per row); fail-open policy verdicts
  closed (unevaluable rules yield `INCONCLUSIVE`, never `Clean`).

## Pre-release development — thin-spine milestone (historical)

Executable skeleton: frozen contracts plus a working runtime spine
(session/target/authority model, CLI, reporting, synthetic backend,
BPF load/attach/drain pipeline, token plumbing, bench receipts) that
backends plug into without redesign. (Written when p11/openssl rows
were still planned; those rows are retired by ADR-0004 — only
kcrypto observes live.)

### Added

- Core contracts: session-scoped identities, wire enums, backend
  errors, probe plans, session state machine, authority facet traits,
  capability requirements, budget manager, evidence model
  (observations, coverage, integrity, relationships), seven-method
  `Backend` trait with duplicate-safe registry, and a deterministic
  scripted synthetic backend.
- Session-scoped observation ID issuer: backends take IDs from the
  decode context, so two backends can never collide in one session.
- CLI: `doctor`, `backends`, `inspect`, `selftest synthetic`,
  `selftest bpf`, `selftest token-smoke`, `report`, with `--json`
  output, typed exit codes (0/1/2/3/4), and honest stubs for
  `plan`/`observe`/`run`.
- Reporting: JSONL writer, schema validator, and summary renderer
  with per-phase tables, eight-dimension coverage, and integrity
  accounting; zero observations are always qualified.
- BPF spine: raw loader (parse, frozen map dims, relocations,
  reachability gate), uprobe-multi attach with generation guard,
  ring-buffer drain with loss ledger, and a 20k-call selftest that
  reconciles exact kernel counters against received events.
- Token lane: private-bpffs token mint, SCM_RIGHTS passing, nobody
  worker spawn with checked privilege drop, tokenized load path.
- Bench receipts: attach, drain, ELF-access, and end-to-end suites
  with median/p99 over measured runs, or typed denials.
- Command reference: `docs/commands.md`.

### Fixed

- BPF object carried dead compiler builtins the kernel verifier
  rejects; the build now strips unreachable `.text` functions and the
  loader fails closed naming the dead function.
- Drain throughput: ranged ring snapshots, full-ring budgets, and a
  concurrent collector take the 20k selftest from 88% loss to zero.
- Token mint passed the mount fd where the kernel wants a directory
  fd; mint now opens the mount root (this host's kernel still answers
  `EOPNOTSUPP`, honestly reported as `Denied`).
- Worker spawn checked nothing: `setgroups`/`setgid`/`setuid` are now
  all checked (exit 126 on failure), the worker marker travels in a
  private `envp` instead of mutating the parent environment, and the
  worker refuses outer root gid as well as uid.
- BPF selftest now reports the fixture exit code/signal in
  `session_end` instead of `null`.
- TGID guard is fail-closed: an unpinned target matches nothing.

### Security

- Privilege stays in three facets (BPF load, attach, inspection);
  backends perform no privileged syscalls directly.
- Keys, PINs, passwords, payload bytes, and arbitrary target memory
  are never retained; `inspect` takes bounded snapshots only.
