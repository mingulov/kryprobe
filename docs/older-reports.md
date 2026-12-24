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

### `--require-ready --session-out FILE`

Waits until KryProbe has proven that it sees calls, and only then starts to measure.

- KryProbe makes 32 requests of its own (SHA-256). It must count exactly 32 successful returns from its
  own process on one hook: `digest`, or `final` when that hook's type information and link are verified.
  It never adds up two hooks, and does not count calls of others. See [the rules](decisions/ADR-0015.md).
- Start your workload after the line `live canary=32/32`, not after a fixed time.
- When that fails, KryProbe says why, exits 4 and shows no report. It never goes on without the proof.
- `FILE` gets the raw session, before any filter. It must not be the file of `--out`. The report and the
  session have the same session ID.
- The tables of calls and `TOTAL` contain the 32 calls of the test and everything before them; the line `scope:`
  or `readiness.scope` says so. Workload rows and the measured rows of the session leave them out.
- Ctrl-C, SIGTERM, SIGHUP or a failed comparison at the end give exit code 3 and keep what was seen.
- Since Linux 7.3 the test needs root (`/proc/sys/crypto/af_alg_restrict`). With file capabilities alone the
  reason is `canary_alg_refused`, exit 4. When that value is 2, or the kernel has no
  crypto socket, it fails for root too, with `canary_issuance_failed`. `report --interval` does not need the socket.
- It works with `--format human`, `json` and `workload-json`, not with `jsonl` or `request-lifecycle`.
- `readiness.counted_op` names the hook. Sessions with `digest` have the format session/v1 and workload v4,
  those with `final` session/v2 and workload v5.

### `--exclude-selftest`

Hides the caller rows of these 32 requests, and needs `--require-ready`. It hides only rows of KryProbe's own process that ended
before the measurement began. The output says how much it left out: raw = visible + excluded. The session file keeps
all rows, and totals do not change. It works with `--format human` and `json`.

### `--group-by cgroup|container` and `--workload-metadata FILE`

These show calls for each service or container.

- A container is its runtime, its full ID and the time it started. After a restart it is another
  group. An unknown start is `unknown` without quotes.
- `--filter-cgroup-id ID` shows one cgroup. The table and its total leave out the others; the last line also
  has the total of the whole system. Rows with the cgroup 0 stay, because they can belong to any cgroup. A saved
  `workload-json` file keeps all rows and the filter. The ID 0 is refused.
- `--workload-metadata FILE` adds names from a file of yours after the capture. It must belong to
  [exactly this capture](../schemas/workload-metadata-v1.md). A name is `asserted` when the file covers the
  time, `stale` when it does not any more, and otherwise only the ID is shown. KryProbe never guesses. A
  name appears as `name:"..."` in rows of the human report, and the line `names:` counts them. Names are not written
  into JSON.
- They work with `--format human` and `workload-json`, not with `json`, `jsonl`, `--filter-pid`,
  `--filter-uid`, `--filter-comm` or `request-lifecycle`.
- The version of `workload-json` depends on the capture: v5 with the counted hook `final`; v4 with
  `digest`, or when there are lengths of keys and tags; otherwise v2, or v3 when a signal cut it short. With
  `--require-ready` a failed comparison at the end reads `interrupted` too, and `window.stop_reason` has
  the reason, for example `terminal_misses:kernel=7`.
- `check --filter-cgroup-id` checks one cgroup against a policy: see the [policy guide](policy.md).

## Reading saved files of older versions

`report FILE` finds out the format by itself; `-` is standard input. It reads

| Format | Limit of the file |
|---|---|
| `kryprobe.workload-report.v2` to `.v5` | 1 MiB |
| `kryprobe.api-return-session/v1` and `/v2` | 64 MiB. Above 1 MiB, use the file as KryProbe wrote it: another program may have changed the order |
| `kryprobe.kcrypto.lifecycle-session/v1` and `/v2` | none |
| `kryprobe.event/v0` | none; a line has at most 1 MiB |

`kryprobe.workload-report.v1` needs KryProbe 0.9 or before. The output of `--format json`,
`--compare-rng-reference` and `library-counts` cannot be read back (exit 2).

The exit code is about the stored capture: 0 when nothing was missing, 3 when it was cut short or incomplete, 2 when
the file is damaged or has a wrong form.

- A `kryprobe.event/v0` file without a `session_end`, or with records that are missing, repeated or out of order,
  is incomplete. One without a `session_start` gives 0 when its records are correct: programs before 0.12 wrote such files as tests.
- A lifecycle session is checked as a whole before anything is shown. With any mistake in it, the output is empty and
  the mistakes are on standard error.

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

`selftest` until 0.11 and `report --format jsonl` until 0.9 wrote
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
with `missing` naming the uncovered facts in a fixed order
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
fixtures). `stop_reason` is the reason of the readiness gate when it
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
