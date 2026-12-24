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
  (leading blanks replay verbatim; there is no `-` spelling —
  `/dev/stdin` is the pipe path, replaying exactly like a file with
  no peek/re-read window). A workload-report marker (`kryprobe.workload-report.v2` through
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
