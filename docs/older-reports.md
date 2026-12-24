<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Older reports

`kryprobe report` had other outputs until 0.9. They still exist, with the same form,
for programs that read them. New facts come only to the
[ordinary report](commands.md).

One of these options asks for an older report: `--format json`, `--format
workload-json`, `--group-by cgroup|container`, `--workload-metadata`,
`--kcrypto-profile request-lifecycle`, `--require-ready`, `--session-out`,
`--exclude-selftest`, `--expose-stack-ips`. They

- last at most one day, and show nothing before the end,
- normally end with exit code 3, because they also ask for facts that cannot be
  proven,
- take only the filters `--filter-pid`, `--filter-uid` and `--filter-comm`, which
  hide rows of callers but change no total, and `--filter-cgroup-id`,
- cannot be combined with `--interval`, `--wide` and `--all`.

`watch` takes `--group-by`, `--workload-metadata` and `--kcrypto-profile`, and then
shows one report at the end.

## Options in detail

- `--exclude-selftest` hides WHO rows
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
- `--require-ready --session-out FILE` is the opt-in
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
  either), 3 prints `INCONCLUSIVE`.

## Reading saved files of older versions

- `report FILE` opens once and sniffs the first non-blank line
  (leading blanks replay verbatim; `-` is standard input). A workload-report marker (`kryprobe.workload-report.v2` through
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
  workloads that are long gone). `kryprobe.workload-report.v1` needs
  KryProbe 0.9 or before. Replay describes stored coverage: a stored
  interrupted window (v3) renders a `window: interrupted
  (partial window)` line and exits 3, while the original command's
  exit/stderr carried the stop reason.

  The output of `--format json`, `--compare-rng-reference` and
  `library-counts` is a finished result and cannot be read back (exit 2).

## JSON of older reports

For `api-returns`, ordinary report JSON retains the terminal non-atomic
sample diagnostics: `snapshot_agg_calls`, `snapshot_totals_calls`,
`snapshot_gap_unreconciled` (legacy alias `ktot_gap`), queue drops,
terminal unread bytes/busy state, and the explicit snapshot-consistency
reason. Reverse skew or sum overflow leaves the difference unavailable,
with a diagnostic flag, rather than clamping it to zero. Frozen event-v0
JSONL/replay retain conservative coverage only; they cannot preserve those
new named counters or their magnitudes. A validated final host barrier
does not establish a kernel writer fence. See
[aggregate evidence semantics](kcrypto-evidence.md).

A caller row has the kernel call stack of its first call in `stack.frames`,
innermost first. `sym` is null for a frame without a certain name: KryProbe's
own probes (usually the first two frames), and addresses between known
functions. The names are read at the end of the capture. So a function that the
kernel freed before, such as the start code of a module, can have the name of
newer code at the same address, or newer code the name of the freed function.

`origin` tells what made that first call. Its values and limits are in
[Where calls come from](call-origin.md). It is null when the origin is unknown.

`selftest synthetic`, `selftest bpf`, and `report --format jsonl` until 0.9 write
`kryprobe.event/v0` ([schema](../schemas/event-v0.schema.json)). `report FILE` reads it.
It refuses files in which a JSON object names a key twice.

### `report --format json`

The counter `function_tracing_switched_off` in `coverage.attachment.counters` means that somebody
switched the function tracing of the kernel off during the capture: calls are missing.

Top-level keys (pinned order): `observations`, `coverage`,
`integrity`, `fence`, `fips`, `enrichment`, `verdict`,
`capture_window`, plus `readiness` only on gated captures
(`--require-ready --session-out FILE`) and `excluded_selftest`
only under `--exclude-selftest`. `verdict` is
`{"status": "complete"|"partial", "missing": [str], "interrupted": bool}`
with `missing` naming the uncovered kp2 dimensions in core order
and `interrupted` naming a window cut by SIGINT, SIGTERM or SIGHUP (a clean partial and
an interrupted window both read `partial` + exit 3 — the
`interrupted` word plus `capture_window.stop_reason` tell them
apart). `observations` is the `NativeObservation` serde shape;
`coverage` the `CoverageSummary` serde shape. `fence` is the
terminal kernel-fence outcome (`{"state": "quiescent", "fence_ns":
str}` / `{"state": "pending"}` / `null` where no kcrypto fence
closed); `fips` is the host FIPS mode read at finalize
(`"enabled"|"disabled"|"unreadable"`, `null` where never read);
`enrichment` is the registry-snapshot verdict object or `null`
where the profile never snapshots. `capture_window` mirrors the
workload-report v4 window fields
(`{"requested_duration_ns": str|null, "actual_duration_ns":
str|null, "stop_reason": str|null}` — u64-as-string like the v4
codec; `null` object where no capture ran, e.g. hand-fed
fixtures). `stop_reason` is the R4 reason when the readiness gate
itself was cut, `sigint`, `sigterm` or `sighup` when that signal cut the window post-live, the v1
terminal reason when a terminal reconcile failed the session
closed, `observation_cap` when the lifecycle observation cap ended
capture early, else `null` on full-length runs. When a cut session also
failed, the failure is given; `verdict.interrupted` still says that it was
cut.
`excluded_selftest` is
`{"excluded_rows": n, "excluded_calls": c, "raw_who_calls": r,
"visible_who_calls": v}` with `raw = visible + excluded` over the
keyed who population, measured pre-submitter-selection (a later
PID, UID, or comm selector can hide more rows than `visible`
counts; see above).
`readiness` (gated captures only) is
`{"live_since_ns": str|null, "session_id": str, "scope":
"all-session"}`: the gate's live declaration (u64-as-string like
the v4 codec; `null` when the gate never declared live, e.g.
a signal at gate time), the raw session id shared with the
`--session-out` bytes, and the observation scope. Gated
`observations` are all-session terminal cumulatives — pre-live
canary traffic included — so measured claims must come from the
raw session's measured rows, never from summing this array.
The block is a short form: `canary_seen` and the rest of the receipt
are in the `--session-out` file. A counted native ahash/digest keeps
`kryprobe.api-return-session/v1` (workload v4); an observed native
ahash/final uses session/v2 (workload v5). Neither route is inferred
from a kernel version or by adding digest and final counts.

`live_since_ns` is taken just before the read that showed all 32 native
SHA-256 completions on the chosen route. No measured call is older than it. A call that ran during that
read can fall on either side. Start the workload after the `live canary=32/32`
line to place it on the measured side of this boundary while the collector is still
active. This timing property does not establish that every operation was observed or
attributed. Check terminal reconciliation, loss and hook coverage before using any
count; an unsupported route or a failed session is not evidence of zero operations.

In the session file each row belongs to one process (`tgid`). When that
process changed cgroup or user during the capture, or the capture cannot
account for every call, the row keeps its count and reads `cgroup_id` `"0"`,
`uid` 4294967295 and `start_ns` `"0"`.

A workload row's `key_length` belongs to the row's algorithm and driver.
It does not show that this workload set or used a key of that length.

Values inside `observations[].backend_payload` such as `key_hash`,
`bytes`, `counts.*`, `cgroup` and `window.*_ns` are JSON numbers up to
2^64-1. Read them with a 64-bit integer parser. A reader that turns
numbers into doubles (JavaScript, older `jq`) changes `key_hash`, and
the hash is what joins `agg` rows to `who` rows.

### `report --format jsonl` until 0.9

Event-v0 JSONL is a frozen, small format. What it can and cannot say:

- One `operation_observation` is one **row**, not one operation, and the
  format has no field for the number of calls. Use `--format json` or
  `workload-json` when a count matters.
- Rows other than aggregate rows (totals, first-seen names, callers) are
  exported too. They read `outcome: "not_applicable"` and never carry an
  outcome. Do not count them as operations.
- Under `--filter-pid`, `--filter-uid` or `--filter-comm`, caller rows that do
  not match are left out and nothing in the stream says so. Ordinary JSON
  counts them in `coverage.attribution.counters` (`filter_filtered`).
- `native_result` is null when only the result class is known.
  `duration_ns` is null because API-return rows have no per-call duration.
- `safe_native_name` is null when the row has no algorithm name, or when
  the field cannot hold it (it takes 1 to 96 characters, the kernel allows
  127). A name is never shortened.
- `monotonic_ns` numbers the records in steps of 1000. It is not a capture
  time. `begin_ns` and `end_ns` of a `coverage_gap` are capture times.
- Every live export has the session id `live:run`. It does not identify a run.
- `verdict: "PARTIAL"` with `coverage_gap` records names what was not
  covered. A null `omitted_count` means the loss was not counted, not that
  it was zero. `final_barrier: "validated"` covers the host stream only.
- A stream without a final `session_end`, or whose `record_id` numbers skip
  or repeat, is incomplete. `report FILE` prints `verdict: missing` or a
  `damaged:` line for it and no longer calls any dimension complete.

### `report --format workload-json`

The schemas are `schemas/workload-report-v2.schema.json` to `-v5`. Two
fields are easy to misread:

- `ledger.unknown` is a count only when `ledger.gap_unreconciled` is false.
  With `gap_unreconciled: true` it is `"0"` as a placeholder: the difference
  between the system total and the rows was not measured.
- A `cgroup_id` or `start_ns` of `"0"` means that the value could not be
  read.
- A row's `workload` is established only when `attribution.status` is
  `asserted` or `verified`. A `stale` row still shows the container that the
  metadata named, but nothing shows that this container made the calls.

The `native` object of a row has numbers where the human report has words:

| Field | Values |
|---|---|
| `family` | 0 any (generic allocation), 1 skcipher, 2 aead, 3 ahash, 4 shash, 5 akcipher, 6 rng |
| `op` | 1 alloc, 2 destroy, 3 encrypt, 4 decrypt, 5 digest, 6 finup, 7 update, 8 final, 9 init, 10 setkey, 11 reset |
| `result` | 0 ok, 1 error, 2 queued, 3 unobserved |
| `context` | 0 process, 1 kernel thread, 2 softirq, 3 unknown |
