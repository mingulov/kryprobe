<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Machine-readable output shapes (3B-L4)

Field tables for the JSON documents. Stability: the `report
--format json` top-level keys and the exit-code family are stable;
`doctor`/`backends`/`inspect` shapes are best-effort diagnostic
output and may gain keys (consumers must ignore unknown keys, never
require exact key sets). Event-v0 JSONL (`report --format jsonl`,
`report FILE`, selftests) is schema-pinned instead — see
`schemas/event-v0.schema.json` — and the import shell has
`schemas/shell-v1.schema.json`.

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

Stderr is human-only and unstable (4B-M4): progress lines
(`kryprobe: progress …`), warnings, and diagnostics may change or
vanish without notice — never script on them. The one exception is
the JSON-mode audit trail below: lines whose object carries an
`"audit"` key follow the documented audit shapes (same
best-effort stability as `doctor`: may gain keys, never silently
change meaning).

## `doctor --json`

```text
{
  "probes": [{"name": str, "outcome": "pass"|"denied"|"skipped"|"failed",
              "detail": str?, "stage": str?, "errno": i32?, "reason": str?}],
  "backends": [{"id": str, "state": str, "note": str|null}],
  "coverage_profile": str,
  "verdict": {"status": "ready"|"degraded", "missing": [str]}
}
```

Outcome payloads: `pass` carries `detail`; `denied` carries
`stage` + `errno`; `skipped` carries `reason`; `failed` carries
`detail` (never an errno — there was none).

## `doctor --versions [--json]`

```text
{"binary": str, "kcrypto": {"path": str, "sha256": str}|null,
 "kcrypto_lifecycle": {"path": str, "sha256": str}|null,
 "spine": {"path": str, "sha256": str}|null, "pins_enforced": bool,
 "profile_pins_enforced": bool}
```

`binary` is the crate version; `kcrypto` is the pin-trusted
api-returns object the locator resolved (null when none is
present); `kcrypto_lifecycle` is the same for the lifecycle
profile object; `spine` is the best-effort exe-bundled/dev-layout
object (null when not built — thin spine loads no spine object);
`pins_enforced` is false exactly when the build baked an empty pin
set (dev build: the pin check is skipped with a stderr warning);
`profile_pins_enforced` is true exactly when both shipped profiles
carry a name-bound digest (a flat allowlist alone cannot stop two
trusted profiles being swapped). Best-effort diagnostic stability:
readers must tolerate new keys.

## `backends --json`

```text
{"backends": [{"id": str, "state": str, "note": str|null,
               "capabilities": {"uprobe_multi": bool, "cookies": bool,
                                "ringbuf": bool, "btf": bool}|null}]}
```

`capabilities` is present for `synthetic` (static gates) and
`kcrypto` (live gates), null for uninstalled backends.

## `inspect --pid N --json`

```text
{"pid": u32, "starttime": u64, "exe_dev": u64, "exe_ino": u64,
 "exe_size": u64, "maps_lines": u64, "maps_first_dev": str,
 "yama_scope": u32, "caps": str}
```

## `report --system --format json`

Top-level keys (pinned order): `observations`, `coverage`,
`integrity`, `fence`, `fips`, `enrichment`, `verdict`,
`capture_window`, plus `readiness` only on gated captures
(`--require-ready --session-out FILE`) and `excluded_selftest`
only under `--exclude-selftest`. `verdict` is
`{"status": "complete"|"partial", "missing": [str], "interrupted": bool}`
with `missing` naming the uncovered kp2 dimensions in core order
and `interrupted` naming a SIGINT-cut window (a clean partial and
an interrupted window both read `partial` + exit 3 — the
`interrupted` word plus `capture_window.stop_reason` tell them
apart). `observations` is the `NativeObservation` serde shape;
`coverage` the `CoverageSummary` serde shape. `fence` is the
terminal kernel-fence outcome (`{"state": "quiescent", "fence_ns":
str} / `{"state": "pending"}` / `null` where no kcrypto fence
closed); `fips` is the host FIPS mode read at finalize
(`"enabled"|"disabled"|"unreadable"`, `null` where never read);
`enrichment` is the registry-snapshot verdict object or `null`
where the profile never snapshots. `capture_window` mirrors the
workload-report v4 window fields
(`{"requested_duration_ns": str|null, "actual_duration_ns":
str|null, "stop_reason": str|null}` — u64-as-string like the v4
codec; `null` object where no capture ran, e.g. hand-fed
fixtures). `stop_reason` is the R4 reason when the readiness gate
itself was cut, `sigint` when the window was cut post-live, the v1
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
counts; see `docs/commands.md`).
`readiness` (gated captures only) is
`{"live_since_ns": str|null, "session_id": str, "scope":
"all-session"}`: the gate's live declaration (u64-as-string like
the v4 codec; `null` when the gate never declared live, e.g.
gate-time SIGINT), the raw session id shared with the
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

## `report --system --interval N --format jsonl`

One `kryprobe.intervals/v1` record per line. See
[Capture for hours or days](interval-capture.md) for the reading rules and
`schemas/intervals-v1.schema.json` for the fields.

## JSON-mode audit trail (stderr, 4B-M4)

`report --system --format json|jsonl` emits one structured stderr
line per privileged operation (human formats stay silent):

```text
{"audit": "object-load", "path": str, "sha256": str}
{"audit": "object-load", "path": null, "source": "embedded", "object": str, "sha256": str}
{"audit": "attach", "attached": u64, "expected": u64, "hooks": [str]?, "hooks_unavailable": str?}
```

`object-load` names the staged BPF object and its digest. Only for an embedded
portable sensor, `path` is null and `source:"embedded"` plus `object` name the
same profile-bound bytes (the `sha256` field is unchanged);
`attach` reports attached vs expected probe points. The
api-returns session adds the `hooks` word list (retained
per-point outcomes as `program=load-word`, then unvalidated
symbols as `symbol=missing` / `symbol=incompatible:reason`);
a symbol with a retained point is named only by its
`program=...` word (the point word carries the same fate), so the
`symbol=...` form appears only for symbols with no retained point.
The lifecycle session omits the list. When an api-returns session
cannot read its point outcomes, the line carries
`hooks_unavailable` with the reason instead — never silently
the lifecycle shape. Filter stderr
for lines parsing as JSON objects with an `"audit"` key; every
other stderr line is human-only/unstable.

## `token mint` receipt JSON

```text
{"mechanism": "setcap", "binary": str, "caps": ["cap_bpf", "cap_perfmon"],
 "effective": true, "kernel": str, "time": str}
```

`time` is UTC (`YYYY-MM-DDTHH:MM:SSZ`); `kernel` is the release
string. The receipt records what was granted where — it is
evidence, not a credential. A receipt file left during an interrupted
mint can instead have `"status": "pending"` and `"effective": null`.
A receipt may also remain visible after a failed mint. Neither form
establishes the current capability state; inspect the target with
`token status` after an error or interruption.
