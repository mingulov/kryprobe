<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Command reference

`kryprobe` is the product CLI. New here? Begin with the
[quick start](kcrypto-quickstart.md).

| Exit code | Meaning |
|---|---|
| 0 | clean/ok |
| 1 | internal failure, or output that could not be written |
| 2 | wrong usage or invalid input |
| 3 | inconclusive or `PARTIAL`: it ran, and something is not proven. This is the normal result of a live `report`, `watch` or `check`; `report --interval` can reach 0 |
| 4 | this environment cannot run it: privileges, kernel, or a missing part |
| 5 | `boot capture` only: refused to run twice in one boot |
| 10 | `check` only: a policy violation was seen |

## `kryprobe` commands

```
kryprobe --version
kryprobe doctor [--json] [--versions]
kryprobe backends [--json]
kryprobe inspect --pid N [--json]
kryprobe selftest synthetic [--out FILE]
kryprobe selftest bpf [--calls N] [--out FILE]
kryprobe selftest token-smoke
kryprobe watch --system [--source S] [--duration N] [--token PATH] [--kcrypto-profile P] [--filter-pid N] [--filter-uid N] [--filter-comm S] [--group-by G] [--filter-cgroup-id ID] [--workload-metadata F]
kryprobe report --system [--duration N] [--format human|json|jsonl|workload-json] [--out FILE] [--source S] [--token PATH] [--kcrypto-profile P] [--expose-stack-ips] [--filter-pid N] [--filter-uid N] [--filter-comm S] [--group-by G] [--filter-cgroup-id ID] [--workload-metadata F] [--exclude-selftest] [--require-ready --session-out FILE]
kryprobe report --system --interval N [--duration N] [--format human|jsonl] [--out FILE] [--token PATH]
kryprobe report FILE
kryprobe report --compare-rng-reference FILE
kryprobe library-counts --system --duration N [--all] [--format json|text]    # 1..300 seconds
kryprobe check --system --policy FILE [--duration N] [--source S] [--token PATH] [--kcrypto-profile P] [--filter-cgroup-id ID] [--workload-metadata F]
kryprobe token mint [--bin PATH] [--receipt PATH] [--force]
kryprobe token status [--bin PATH]
kryprobe boot capture [--duration N] [--token PATH] [--run-root DIR] [--store-root DIR] [--boot-id ID]
kryprobe boot finalize [--run-root DIR] [--store-root DIR] [--boot-id ID]
kryprobe boot persist [--run-root DIR] [--store-root DIR] [--boot-id ID]
kryprobe boot units [--prefix P] [--out-dir DIR]
kryprobe plan|observe|run ...   # stub: exit 4, typed marker
```

An option that takes a value may occur only once, and its value never
starts with `--` (exit 2): `--out --format json` is a forgotten file
name, not a file called `--format`. Write `./--name` for such a file.
Arguments must be valid UTF-8 (exit 2). `--help` or `-h` after a command
explains it.

- `report --system --interval N` reports every N seconds until it is
  stopped, for captures of hours or days. See
  [Capture for hours or days](interval-capture.md).
- `library-counts` is an opt-in system-wide entry counter for kernel crypto
  library functions, which callers such as WireGuard use without the Crypto
  API. By default it counts the two ChaCha20-Poly1305 scatterlist functions;
  `--all` counts every function in its fixed list (MD5, SHA-1, SHA-2, HMAC,
  ARC4, DES, Curve25519 and more). It never collects parameters, identifiers
  or traffic and never loads a kernel module. It needs root: the
  capabilities of `token mint` are not enough. A function that was not counted
  has a null count and a reason, not zero.
  See [scope, field meanings and an operator example](decisions/ADR-0016.md).
- `doctor` prints the capability probe matrix (`Pass`/`Denied`/
  `Skipped`, every denial naming stage + errno) plus backend rows;
  it exits 0 when ready and 3 when degraded, and then says what to do next.
  `doctor --versions [--json]` prints artifact versions instead:
  binary + kcrypto/spine object paths + sha256 + the
  `pins_enforced` bit (see `docs/json.md`).
- `backends` lists the registry (`synthetic` active test-only;
  `kcrypto` live-gated: `available`, `degraded`, or `unavailable`).
- `inspect` snapshots one process (bounded maps/exe/ELF reads;
  gone/bad pids are typed errors, never panics).
- `selftest synthetic` runs the scripted session (twice internally)
  and emits byte-identical JSONL (`DETERMINISTIC`); validates and
  renders a summary to stderr.
- `selftest bpf` runs load → attach → drain → reconcile against the
  fixture (default 200 calls): exit 0 prints `reconcile: clean` plus
  `entries=/returns=/received=/ring=/drop=/queue=` counts; exit 3
  prints `reconcile: partial`; exit 4 prints `Denied{stage}`.
  The JSONL carries session start/end only (with the fixture exit
  code); per-event observations would claim backend coverage the
  lane has no backend for.
- `selftest token-smoke` mints a token over a private bpffs mount
  and runs the nobody worker (root-only; exit 4 otherwise, or when
  the kernel answers `EOPNOTSUPP`/`EPERM`). SERIAL LANE: run with no
  concurrent BPF activity on the host — ambient teardown mid-lane is
  tolerated (extras-only leak comparison), but any map/program loaded
  by another process during the roundtrip reports `Leaked` honestly.
- `report --compare-rng-reference FILE` is an opt-in, offline comparison of
  a validated API-return session against one historical count pattern. It
  emits a separate JSON report, not inferred reseed events or generated bytes.
  A valid but unfinished/unfenced session returns 3 without group estimates;
  unsupported or invalid input returns 2. See [the field guide](kcrypto-drbg-field-guide.md).
- `report FILE` opens once and sniffs the first non-blank line
  (leading blanks replay verbatim; there is no `-` spelling —
  `/dev/stdin` is the pipe path, replaying exactly like a file with
  no peek/re-read window). A workload-report marker (`kryprobe.workload-report.v1` through
  `kryprobe.workload-report.v5`) replays the declared doc over the same handle (past 1 MiB
  the codec's `TooLarge` refuses, exit 2, never legacy);
  `kryprobe.event/v0` and anything else without a marker buffer up
  to 1 MiB+1 — a single JSON doc with a workload marker replays,
  everything else streams legacy byte-identically (a pretty
  workload doc past 1 MiB surfaces the legacy diagnostic, which
  differs from `TooLarge`; a first line past 1 MiB fails closed
  with `line too large`, exit 2, empty stdout). Compact API-return session
  v1/v2 files have a separate 64 MiB input limit. Above 1 MiB, use the
  original bytes written by KryProbe or compact JSON with its registered
  schema first. The writer places its schema *after* the rows; replay
  recognizes its bounded metadata preamble and still validates the whole
  session. Large, reformatted documents with arbitrary key order are not
  promised. Neither the workload-document nor the JSONL record limit changes.

  A `kryprobe.kcrypto.lifecycle-session/v1` or `/v2` marker replays the
  stored session over the same handle with no workload cap (bounded
  per line only): the whole stream validates first, then the stored
  receipt + coverage render with findings beating verdict —
  allowlisted counters only, never session/profile/stage names or
  observation bodies (the coverage line drops iff the stream carried
  no coverage record):

  | Stored evidence | Stdout | Stderr | Exit |
  |---|---|---|---|
  | clean receipt | verdict + receipt + coverage | silent | 0 |
  | partial receipt | verdict + receipt + coverage | silent | 3 |
  | truncated verdict | verdict + receipt + coverage | `stored receipt reports truncation` | 2 |
  | any finding (incl. missing receipt) | empty | `N finding(s)` listing | 2 |

  A replayed `kryprobe.event/v0` session also exits on the stored
  evidence: 0 when it ended `OBSERVED`; 3, with the reason on stderr,
  when it ended with a weaker verdict, has a `session_start` but no
  `session_end`, or is damaged (records are missing, repeated or out of
  order). The writer puts the gap records last, so a stream that
  was cut short is not evidence of complete coverage. Streams without a
  `session_start` (`selftest synthetic`, old import shells) exit 0 when
  they validate.

  Replayed workload reports exit on the stored evidence
  (0 asserted-complete, 3 on stored gaps or raw IDs — with no
  helper and no host queries, so replay-after-exit renders
  workloads that are long gone); v1 bytes render the legacy
  workload view. Replay describes stored coverage: a stored
  interrupted window (v3) renders a `window: interrupted
  (partial window)` line and exits 3, while the original command's
  exit/stderr carried the stop reason.

  The output of `--format json`, `--compare-rng-reference` and
  `library-counts` is a finished result and cannot be read back (exit 2).
- `watch --system`, `report --system`, and `check --system` are the
  system-wide kcrypto commands: `--system` is required and the only
  scope, so fork/exec, new containers, and module loads
  need no new probes. `--duration` is a window in seconds (`1..=86400`,
  60s default for `report`/`check`); `--source` accepts only
  `kernel-crypto` (kernel-only scope, ADR-0004); live
  `report` renders `--format human` (default), `json`, or `jsonl`
  (validated event-v0 JSONL: session envelope records, same
  coverage verdict as the human trailer) to stdout or `--out`
  (exit 0 complete, 3 partial); `watch` renders the same
  tables, once, when the capture ends, and uses the same coverage exits. `check` requires
  `--policy` (no default policy; bad policy is exit 2, parsed before
  capture) and evaluates one capture against the explicit-rules
  policy: exit 10 prints `VIOLATION rule=…` plus stderr detail naming
  algorithm/driver/context/evidence, exit 0 prints `CLEAN` (no live
  check reaches it yet, see [policy](policy.md#verdicts)), exit 3
  prints `INCONCLUSIVE missing=…`. Unusable lanes exit 4 in all
  three. The selectors `--pid`, `--tree`, `--cgroup` and `--unit` of
  early plans do not exist and are refused; use the filters below.
- `--filter-pid`/`--filter-uid`/`--filter-comm` are WHO display
  filters: they hide or show WHO attribution rows after capture
  ingestion, per request. `--filter-pid` selects the observed
  submitter's process ID (TGID), not a single thread ID.
  `--filter-comm` compares the whole thread name; the kernel keeps only
  its first 15 bytes, so a longer value is refused (exit 2). Aggregate
  rows and TOTAL remain system-wide under any filter (a filtered
  and an unfiltered capture of the same fixture render identical
  aggregate totals) and are labeled as such in human output. JSON
  and JSONL aggregate observations likewise remain system-wide.
- `--exclude-selftest` (v0.5.0 P2D, gated in P2W) hides WHO rows
  with proven canary provenance from the live `report --system`
  human/JSON render: a gated session that declared `live_since`,
  the row's tgid equal to the capture tgid, and the `(kh, tgid)`
  key fully pre-live. It requires the readiness gate
  (`--require-ready --session-out FILE`) — without a gated
  session nothing is proven, so the bare pairing refuses loudly
  (exit 2) instead of filtering zero rows in silence. Raw rows
  are preserved (stored evidence keeps everything — the cut is
  render-only), excluded totals render with the `raw = visible +
  excluded` identity over the keyed who population
  (pre-submitter-selection, like the rendered line), and
  uncertain rows stay visible — including a same-algorithm user
  workload (foreign tgid) and kernel-selftest traffic, which has
  no proven mark yet. Aggregate rows and TOTAL stay system-wide,
  as under any filter. Human/json only: the flag refuses
  `--format jsonl` (raw evidence export) and workload mode
  (gated workload reports already exclude pre-live canary rows
  via the measured split).
- `--require-ready --session-out FILE` (v0.5.0 P2W) is the opt-in
  readiness gate for `report --system`: the measurement window
  opens only after the counted canary declares live (32/32).
  The program issues 32 single-shot SHA-256 requests and requires exactly
  32 successful returns from its own process on **one** native ahash completion
  hook: `digest`, or `final` when that hook's BTF signature and attached link
  are verified. It never adds mixed routes or counts foreign traffic. The
  measured operation is preserved in `readiness.counted_op`: digest sessions
  retain session/v1 and workload v4; native final uses session/v2 and workload
  v5. Wait for the live declaration, not a fixed attach delay or a kernel
  version string. See [the gate contract](decisions/ADR-0015.md).
  Ordinary capture stays ungated; a requested gate never falls
  back silently. Since Linux 7.3 the test digests need root
  (`/proc/sys/crypto/af_alg_restrict`); file capabilities alone give
  `canary_alg_refused`, exit 4. Supported pairings: api-returns human, json,
  and workload views only — the request-lifecycle profile and
  legacy `--format jsonl` refuse the gate (exit 2). Evidence
  destinations: the canonical raw API-return session persists
  to `--session-out` before any render filtering, independently
  of the rendered report (`--out` or stdout — the two files must
  differ); the rendered report and the raw session share the
  session id (gated human prints it on the `readiness:` line,
  gated JSON carries it in `readiness`, the workload report shares it by
  construction). A decided refusal prints its typed reason to
  stderr, exits 4, withholds `live_since`, and omits the normal
  report; retained refusal evidence persists when available, and
  retention/cleanup failure surfaces on stderr with exit 4
  preserved. SIGINT, SIGTERM or SIGHUP at gate time (R4) or post-live, and
  terminal reconcile failure stay partial at exit 3 with their
  window evidence. Count scopes: gated human/JSON aggregates
  (aggregate rows, TOTAL, JSON observations) are all-session
  terminal cumulatives — pre-live canary traffic included —
  while measured claims (workload rows, the v1 measured rows)
  exclude pre-live traffic; the gated human render labels this
  on its `scope:` line and gated JSON in `readiness.scope`.
- `boot capture|finalize|persist|units` (v0.5.0) are the opt-in
  boot capture legs (see `docs/kcrypto-boot-capture.md`): `capture`
  runs the gated canary capture into `/run/kryprobe/boot/<boot-id>/`
  (session + human/JSON/JSONL renders + timing) and notifies
  `READY` at `live_since` or a terminal failure (exit 0/3/4/5/1 —
  5 is the same-boot retry refusal);
  `finalize` is the unit's owned failure handler (persists the
  systemd service result, synthesizes the boot failure receipt when
  the capture left none, always exits 0 so boot continues);
  `persist` copies the rundir into `/var/lib/kryprobe/boot/<boot-id>/`
  and writes `SHA256SUMS` (exit 0 faithful, 1 persistence failure);
  `units` prints or writes both unit files (the checked-in files
  under `packaging/systemd/` are its goldens). Each
  `--run-root`/`--store-root`/`--boot-id` flag beats its
  `KRYPROBE_BOOT_*` env override.
- Workload views (`watch`/`report --system`, `check --system`):
  `--group-by cgroup|container` renders the common typed workload
  report (per-workload crypto call counts joined to kernel
  context; `none` keeps the historical tables). `container`
  groups are lifetime-qualified (runtime + full id + observed
  lifetime, mirroring the identity contract; observed lifetimes
  render quoted (`"..."`, debug-escaped) while unobserved lifetimes
  render bare `unknown` — apart from every observed value, even one
  observed as `unknown`): restart lifetimes never merge into
  one aggregate group. Selection is unaffected — container views
  still match across lifetimes.
  `--filter-cgroup-id ID` narrows to one exact cgroup (0 refuses —
  the unreadable marker is never selectable). The table and its total leave
  out the other cgroups; the last line also has the total of the whole
  system. Rows with the cgroup 0 stay, because they can belong to any cgroup.
  A saved `workload-json` file keeps all rows and the filter.
  For the metadata binding key, use [the exact capture scope,
  not a bare kernel release](../schemas/workload-metadata-v1.md).
  `--workload-metadata FILE` binds operator metadata after capture
  through the confined helper: asserted (covering validity),
  stale (identity kept, row marked), or unresolved (raw IDs kept,
  never guessed). Resolved container display names render in human
  workload text only: a fresh covering binding shows its bounded
  operator-metadata `display_name` as a `name:"..."` cell after the
  row's identity cells, while missing, stale, rejected, or ambiguous
  bindings keep numeric cgroup/container identity (group lines and
  the `CGROUP` column stay numeric too — names qualify single
  bindings, never aggregates); stored JSON bytes never carry names.
  A trailing `names: N shown[, M omitted (truncated)]` line counts
  the names the table above shows (withheld/conflicting names stay
  numeric, as do rows past the display limit).
  Workload flags need the api-returns profile and
  combine only with `--format human` or `--format workload-json`
  (v5 for count-qualified native final, v4 for a digest gate or key/AEAD
  lengths without the final route; otherwise v2 when the window ran clean, and v3 with
  `window.state = interrupted` when a signal cut it short). With the
  readiness gate, a capture that ran to its end but failed its closing
  loss check also reads `interrupted`, with the failure as
  `window.stop_reason` (for example `terminal_misses:kernel=7`);
  `--format json|jsonl` and
  `--filter-pid/--filter-uid/--filter-comm` refuse with workload
  flags (those render or submitter-filter live observations, which
  carry no workload rows). `check --filter-cgroup-id` scopes one
  cgroup view against a scoped policy (`--group-by` is not a check
  axis — grouping is a report rendering axis; system-wide checks
  take no `--workload-metadata`): exit 10 prints `VIOLATION` plus
  the exact scoped partition on stderr, 0 prints `CLEAN` (not reached yet
  either), 3 prints `INCONCLUSIVE`. Pod and runtime selectors (`--filter-pod`,
  `--filter-runtime`) refuse until M2; `--filter-container` is
  unsupported (container grouping via `--group-by container`).

- Truncated stdout (1A-L11): Rust ignores SIGPIPE, so `kryprobe
  report … | head -1` hits EPIPE mid-stream. Every command's stdout
  runs through one guard: a failed write/flush turns an otherwise-0
  exit into exit 1 with a `kryprobe: stdout write failed (…)` stderr
  note. This covers human tables and JSON/machine output alike —
  truncated evidence never exits 0. Nonzero commands keep their own
  code (still nonzero, still honest). After a stop signal, output that nobody
  reads for 5 seconds is given up. Messages on stderr never block: when nobody
  reads them, they are left out.
- `--out` is checked before the capture starts. It must not be a symbolic link, a
  device or a pipe, or the file of a running `--interval` capture. When the file still cannot be
  written at the end, for example because the disk is full, the report goes to
  standard output and the exit code is 1.

- Live sessions, SIGINT, SIGTERM and SIGHUP (4B-M5): Ctrl-C, `kill` or a closed
  terminal never kills a running capture; with `nohup` it even goes on when the
  terminal closes. The session finalizes, renders the partial window it
  captured, and exits 3 (`check` still exits 10 when the verdict
  fired on the cut-short window). While the probes are still being loaded
  there is no capture yet, and the signal ends the command without a report. The stderr interruption notice
  covers every format including workload human/json. Live human
  tables always close with a full `WINDOW` line (state, requested
  and actual durations, stop reason — stdout and saved files
  alike); live JSON carries the same facts as
  `verdict.interrupted` plus `capture_window.*` (see
  `docs/json.md`). The state-only `window: interrupted
  (partial window)` marker line stays v3-only: workload-report v3
  replay and saved v3 live-workload human text carry it, and
  nothing else does.
  Every tick also prints one stderr progress line (`kryprobe:
  progress tick=N rows=M drops=K`) — human-only, unstable, never
  script on it.
- Session bounds (4B-M5): observations accumulate in memory for
  the whole window (agg rows dedup by key, but idents keep every
  tick), so memory grows with ticks × rows — roughly 1KB per kept
  observation. Prefer bounded `--duration` (minutes, not days; the
  60s default is sized for triage, and hour-long windows stay under
  ~100MB on quiet hosts but grow with crypto activity). Unbounded
  `watch` is for attended use with closed-stdin/SIGINT stops. For
  hours or days use `report --system --interval N`, whose memory does
  not grow with time ([Capture for hours or days](interval-capture.md)).
- `import FILE` is retired (ADR-0004): any `import` argv is an
  unknown subcommand (exit 2) and reads nothing. Historical
  `import_shell` records (`schema: kryprobe/shell/v1`, shape in
  `schemas/shell-v1.schema.json`) still validate structurally via
  `report FILE`; nothing produces new ones.
- `token mint` is the root one-shot file-cap grant (the spec §3.3
  `setcap` fallback): it writes a `security.capability` xattr
  granting `cap_bpf,cap_perfmon+ep` on `--bin` (default: the running
  binary, resolved) plus a JSON receipt
  to stdout or `--receipt`. Exit 0 on success; exit 4 without root;
  exit 2 on a bad `--bin` path, on a target that is not the running
  kryprobe binary without `--force`, or on receipt-overwrite without
  `--force`. The binary must be executable and, along with its directory
  chain, root-owned and not group- or world-writable; `--force` does not
  bypass those checks.
  Receipt paths need the same secure directory chain and cannot alias
  the binary. An interrupted receipt may say `status: pending` and
  must be checked with `token status`. See `docs/deployment.md` for the deploy runbook
  (install → `mint` → verify, re-mint after every binary swap).
- `token status` reports file caps + selected token-pin diagnostics for `--bin`
  (default: the running binary). Never privileged; exit 0 when a
  reported mechanism is available and 3 otherwise. A configured file
  capability is not proof that the kernel will permit attachment.
- `watch`/`report --system`/`check --system` recognize `--token PATH`,
  but pinned-token capture is unqualified: upstream Linux's object-pin
  lookup does not retrieve token FDs. An explicit token therefore fails
  closed instead of silently using file capabilities. Omit the flag and
  use the file-capability deployment for this release. The separate
  `selftest token-smoke` experiment passes an FD within a user namespace.
- Report and selftest files written with `--out` are private (at most
  mode `0600`); replacing a regular file retains stricter owner permissions.
  A FIFO, socket, device or `/dev/stdout` is refused (exit 1) before any
  capture; omit `--out` to write to stdout.

## Environment overrides

| Variable | Used by | Meaning |
|----------|---------|---------|
| `KRYPROBE_BPF_DIR` | kcrypto object locator | Dir (or file, tried as-is) joined with `kcrypto.bpf.o`; tier 1 of the D2 try order. Ignored when elevated. |
| `KRYPROBE_BPF_OBJ` | `selftest bpf`, benches | Spine object path (default: `target/kryprobe-bpf/spine.bpf.o`). Ignored when elevated. |
| `KRYPROBE_FIXTURE` | `selftest bpf`, benches | `spine_fixture` binary path (dev-only override). Ignored when elevated — an elevated selftest never executes an env-steered helper. |
| `KRYPROBE_TOKEN_WORKER` | lane tests | `token_worker` binary path (dev-only override, same elevated rule). |
| `KRYPROBE_TOKEN` | `watch`/`report`/`check`, `doctor`, `token status` | Preferred token-pin diagnostic path; pinned-token capture is unqualified. Without an explicit `--token`, an unusable candidate can fall back to file capabilities. |
| `KRYPROBE_BOOT_RUN_ROOT` | `boot` legs | Active root override (default `/run/kryprobe/boot`); each flag beats its env override. |
| `KRYPROBE_BOOT_STORE_ROOT` | `boot` legs | Persistent root override (default `/var/lib/kryprobe/boot`). |
| `KRYPROBE_BOOT_ID` | `boot` legs | Boot-id override (default `/proc/sys/kernel/random/boot_id`); validated UUID-shaped. |
| `KRYPROBE_ALLOW_UNPINNED` | debug-assertion builds | `1` explicitly permits elevated or delegated kcrypto-profile dev loads without baked object pins. Release builds ignore this opt-out. |
| `KRYPROBE_SMOKE_WORKER` | `token_worker` | Internal spawn marker (`=1` only; set by the spawner, not operators). |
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
sudo ./target/debug/kryprobe selftest token-smoke        # exit 0 (pass) or 4 (Denied, kernel-dependent)
```

plus each workspace test binary's `--ignored` set under sudo
(see the thin-spine evidence receipts). Until the self-hosted
privileged runner exists, schedule the script by hand and record
unavailable lanes `NOT_RUN` per `AGENTS.md`.
