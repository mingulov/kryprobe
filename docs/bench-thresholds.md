<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Bench regression gates (4B-L1)

`cargo xtask bench` stays record-never-assert by design: the command
prints receipts (or `DENIED <stage>`) and never fails on values.
The regression gate lives one layer up, on the privileged runner
(4B-H2): it stores one `bench --json` receipt per run and alerts on
threshold drift. This page is the threshold spec the runner
implements. Baselines are per-runner (hardware differs); each
runner seeds them from its first 10 green runs.

## Receipt store

Per run, the runner archives the full `bench --json` document as
`<evidence>/bench/<UTC-date>-<tree-sha>.json` and appends one row
per suite to a `bench-history.ndjson` beside it:

```text
{"date": str, "sha": str, "machine": {...}, "suite": str,
 "status": "ok"|"denied", "stage": str?, "detail": {...}}
```

Denied rows never alert on values (there are none); a suite that
flips ok→denied across runs alerts as an environment regression
(the lane lost its objects, fixtures, or privilege).

## Thresholds

| Suite | Metric (`detail` key) | Alert rule |
|---|---|---|
| `attach` | `p99_ms` | +50% over the rolling median of the last 10 ok runs (C1-class attach regression) |
| `attach` | `median_ms` | informational (recorded, no alert) |
| `drain` | `loss` | `> 0` alerts immediately (C1-class drain loss) |
| `drain` | `median_events_per_s` | −50% under the rolling median of the last 10 ok runs |
| `elf` | `still_fastest` | `false` alerts (loader-path order flip; the parse hot path changed shape) |
| `elf` | `fixtures` medians | informational per-cell medians (ms) for triage |
| `e2e` | `median_ms` | +3x over the rolling median of the last 10 ok runs (full-pipeline drift) |
| `kcrypto-fields` | `configs` | informational (the v0.5.0 perf field-selector receipt: per-config gate masks + isolation verdicts; no alert) |

Rolling medians use ok-status rows only; the first 10 ok runs per
runner seed the baseline and never alert.

## Selftest tripwire

`scripts/sudo-lane.sh` runs `selftest bpf --calls 20000`: the lane
alerts unless the output reads `reconcile: clean` (exit 0).
`reconcile: partial` (exit 3) and `Denied{stage}` (exit 4) are
regressions once the runner is green — the lane's kernel surface
changed or broke. (The privileged lane itself accepts a pressure-only
accounted partial as PASS per P7/T12 — ring/queue receipts only, both
kinds observed, session agreement — but bench baselines still require
clean runs: a partial run's observations are incomplete.)

## Status

Specified, not yet wired: the privileged runner (4B-H2) does not
exist, so no receipts are stored and no alerts fire. The attach
and drain suites read `DENIED` without privilege — their
thresholds activate on the runner's first green privileged run.

## P9 frozen performance budgets (T14 release candidate)

Frozen 2026-09-29, before the first T14 sampling boot (preflight
mapping runs used a throwaway prototype driver and are not
samples). These budgets are the P9 release decision recorded in
advance; they are never moved after results. The campaign
manifest (`tests/kcrypto_perf/cells.json`) carries the frozen
cell list, equivalence relations, and validity rules; this page
carries the budgets and verdict rules.

### Budgets

On every QUALIFIED 4 KiB / 1 MiB aggregate-mode pair-set:

- B1 (throughput): median disabled→aggregation throughput ratio
  ≥ 0.95 (at most 5% median throughput regression).
- B2 (tail latency): median disabled→aggregation workload-p99
  ratio ≤ 1.10 (at most 10% median workload-p99 regression),
  where workload latency is the driver's per-op roundtrip
  (submit→terminal), never the product's unpopulated `lat`
  array and never an unobserved async percentile.

A pair-set is QUALIFIED only if: ≥5 valid alternating pairs;
every observed leg reconciles exactly with its driver ledger
(per the manifest's pinned per-kernel equivalence: 7.x flat
1 call per op per direction, 6.12 floor nested 1:1 outer+inner);
loss sites 0–4 and spares are 0 with `ktot_gap`, `ring_drops`,
and `overflow_identities` all 0; capture rc ∈ {0,3}; driver
rc 0 with no timeout; the boot quiet leg shows 0 calls. Any
measured rate with unexplained loss is outside the qualified
envelope regardless of overhead.

For current aggregate captures, `ktot_gap` is retained as a conservative
qualification diagnostic: it is a difference between non-atomic samples,
not an insertion-loss count. A zero difference still requires the independent
driver ledger above and does not prove kernel writer quiescence. Historical
pair-set receipts remain bound to their recorded source and artifacts.

### Verdict rule (frozen)

Per pair-set, with pair ratios in preserved run order:

- PASS if the median pair ratio is inside the budget AND at
  least 4 of 5 pairs are inside the budget.
- FAIL if the median is outside the budget AND at least 4 of
  5 pairs are outside.
- INCONCLUSIVE otherwise (spread too wide for five samples —
  reported, never upgraded by re-analysis).

Outliers are preserved and reported; they are never dropped to
reach a verdict. Spare pairs (up to 8 attempted per set) continue
the alternating order in the same boot; all legs are sealed.

### Non-budget modes (envelopes, not ratios)

64 B, high-rate AEAD, deliberately-async, full-details
(request-lifecycle), and paced-qualification sets publish
measured operating envelopes and rate limits; no budget applies.
A details-mode leg that truncates at the 100,000-observation
bound is an envelope data point (explicit Partial, counted
loss), never a valid overhead pair leg. Stack sampling has no
standalone product toggle (R1 stacks are first-seen-only
attribution inside api-returns): it is NOT_RUN as a mode, with
stack-attribution observables reported from the aggregation
cells plus one separately-named many-submitter diagnostic probe.
Attached-idle is an observer-footprint leg (session live,
workload idle), not a workload pair.

## v0.5.0 field configs (isolated + combined five-pair receipts)

The v0.5.0 campaign (`tests/kcrypto_perf/cells-v050.json`) reuses
the frozen numbers and verdict rule above unchanged (B1 ≥ 0.95, B2 ≤
1.10, ≥5 valid alternating pairs, 4-of-first-5, exact ledger
reconciliation, zero gaps/drops): a field that fails its isolated or
combined frozen budget stays out of v0.5.0 (the harness must make
that verdict unambiguous). The campaign driver exports
`KRYPROBE_PERF_FIELDS` per observed leg (`p1-only` / `p2-only` /
`p3-only` / `p4-only` / `combined` / `p6-timestamp-focus`); the
loader masks the KCFG/LCFG gate words it resolves and prints the
input-free `kryprobe_perf_fields:` evidence line at bring-up, which
the conformance judge (`scripts/kcrypto_perf/fields.py`) binds back
to each set's `field_config`.

Isolation (proven per config, never assumed): `p2-only` and
`p3-only` genuinely isolate on the aggregate path (own KCFG gate
resolved, the other forced to 0; masked gates stop their BPF legs
before any capture — the setkey None-arm and the AEAD twin early
gate — and P1/P4 are structurally absent from the api-returns
object); `combined` enables every gateable capture by definition.
`p1-only`/`p4-only` have no aggregate-path capture in this tree,
and lifecycle co-capture (P2/P3 edges, P4 KSETKEY/KTOK) is ungated
— their request-lifecycle legs run as honestly-non-isolated
envelopes (never budgeted), and the judge stamps the typed
isolation verdict onto every receipt. Per ruling R-P14, P1/P4 are
lifecycle-only fields with inapplicable isolated aggregate
budgets: their focus receipts carry `budgeted=false`,
`isolated=false`, and a typed `isolation_reason`, and neither a
lifecycle-envelope conformance nor an aggregate combined PASS
grants them budget credit. A leg whose own effective gate reads 0
is judged `UNPROVEN-GATE` (wiring conformant, capture unproven,
budget-ineligible), never `CONFORMANT`. Budgeted v050 sets are
aggregate 4 KiB / 1 MiB / AEAD on 7.0.14 + 7.2.6 for `p2-only`,
`p3-only`, and `combined` (AEAD added by the U-INT4 manifest
amendment, governed by R-BUDGET); floor (6.12) and detail sets
publish envelopes.

## R1 frozen performance budgets (FROZEN 2026-10-01T14:27:42Z — no edits after first R1 sampling boot)

R1 re-tests the observer against the UNCHANGED P9 budgets: B1
(median throughput ratio ≥ 0.95) and B2 (median workload-p99
ratio ≤ 1.10), same verdict rule (median plus ≥80% of pairs
inside), same QUALIFIED pair-set conditions. No budget is
moved; the bar did not move.

Observer delta vs P9: NONE on the probe path. The BPF objects
are bit-identical to the P9-qualified build; the H1
per-alg identity-cache experiment measured neutral on host
A/B (0.807–0.826 vs replicated baseline 0.800–0.846) and was
reverted. R1 product changes are capture-side only:
machine-readable observer telemetry (drain lag, occupancy,
stop spans) on stderr, which cannot perturb the driver
workload. The 4K optimization leg is therefore routed to the
owner per stop conditions with a replicated host floor
(0.80–0.85); the frozen 4K budgets stand and the wave judges
them honestly.

Pre-pinned R1 rule changes (all frozen in advance, never
post-hoc):

- Detail validity is tombstone-tolerant: a detail leg is valid
  iff it does not truncate, obs == expected, emitted ==
  admitted, unfinished == 0 (sync), driver rc 0 with no
  timeout, pace gate held (paced legs), and the receipt loss
  dict carries ONLY `adapter.tombstone_evictions` (counts
  reported per leg via `tolerated`, unbounded). Any other loss
  key invalidates. (P9 invited this rule in advance;
  `scripts/kcrypto_perf/validity.py`
  `TOLERATED_DETAIL_LOSS` implements it.)
- Floor `predrop_destroy_skip == 3` is pinned in the manifest
  (P9 sealed 10/10 + floor-rejudge verified;
  `FLOOR_DESTROY_PIN`). Floor sets stay ENVELOPE (non-budget).
- Bulk reference legs extend to 726/612 agg sets
  (`hosts_bulk`), and the repaired `roundtrip_bulk` fixture
  (no clock reads) finally quantifies timestamping cost,
  unquantified in P9 (P9R1A-N8).

R1 wave scope (targeted; the 26-set manifest stays the frozen
campaign definition): 8 sets — `perf-P-4K-agg-7014`,
`perf-P-4K-agg-726` (budgeted FAIL floor + timestamping cost +
bulk control), `perf-P-1M-agg-7014` (INCONCLUSIVE clean
re-run), `perf-P-1M-det-7014/726` + `perf-P-64-det-paced-7014`
+ `perf-P-4K-det-paced-7014` + `perf-P-AEAD-det-paced-7014`
(below-cap det under the tolerant rule; P9 reconciled them
exactly with tombstone-only loss). The other 18 sets are
NOT_RUN: flat fast-det truncates 5–44x by construction and
async-det sheds/misses the pace gate by construction (P9
INVALIDs stand on unchanged code+shape); `perf-P-1M-agg-726`
PASS stands (observer + ledger fixture unchanged);
64/AEAD/ASYNC-agg reference ratios stand (726 row-cost control
comes from the 4K-726 bulk legs, same kernel + rate regime);
612 floor verdicts stand (re-judge executed); diagnostics
unchanged.

The R1 judge tree (`scripts/` at the freeze commit) is frozen
with the manifest (SHA recorded in the freeze receipt); T14
reproduction keeps its own PINNED judge and is unaffected.

## v0.4.0 versioned verdict rules (v2 epoch)

Versioned QA verdict rules for the v0.4.0 campaign (owner
decision 6: QA #19 + #22 in scope, versioned; #11 out). The P9/R1
sections above stay frozen — filed verdicts are never rewritten
(`verify` judges into an explicit `--out-dir`, never into the
sealed evidence).

Epoch by manifest only (no CLI flag): frozen `manifest_version
2` (`tests/kcrypto_perf/cells-v2.json`) or M1 v4
(`tests/kcrypto_perf/cells-m1-v4.json`) judges under
`kcrypto-perf-verdicts/v2`; everything else (v1, M1 v1/v2/v3,
keyless test manifests) judges legacy under
`kcrypto-perf-verdicts/v1`. Every leg, cell, pair, set, and diag
verdict carries its `verdict_rules` id. The v2 loaders require
`global.verdict_rules == kcrypto-perf-verdicts/v2` (M1 v4 also
carries the `expected_programs` pin forward); `cells.json` and
`cells-m1-v3.json` are byte-frozen.

v2 measurement-ledger rules (#19, per-op legs only; bulk/idle
legs unchanged), in order: ledger rows must all carry phase
`meas` (no warmup in the measurement); no negative `dt_ns`
component; trip count must equal `ops_meas` (the row-count check
stays too); `ops_meas <= ops_total` (strict `>` only); async
legs need unique sequence numbers (order/contiguity-free).

v2 recorded-summary rules (#22, bulk + per-op, after the
type/rc/threads gates; the frozen -1/+5 scheduling gate is
untouched): `class` must equal the derived class (`async` iff
the leg driver is `async`, else the driver; missing invalid);
`size` must be a strict int equal to the leg size
(missing/mismatch invalid); the derived window
`|(t_end - t_meas_start)/1e9 - meas_window_s| > 0.001` invalidates
(`t_end_ns` is strict-int in the measured epoch); `fails > 0`
with clean `rc == 0 and driver_rc == 0 and timeout == 0`
invalidates, as does `fails < 0`.

Crash guards (ALL epochs — these inputs have no verdict today,
they raise, so no historical verdict changes): an empty
measurement is invalid (never `percentile()` on empty); a zero
A-side baseline makes the pair invalid with a naming reason
(never `ZeroDivisionError`, never epsilon).

Out of scope (pinned by negative control, not implemented): QA
#11 (successor-checker boundaries — null ledger, nondecimal
digit, floating expected count) stays exactly as today; no core
(`successorvalidity.py`) or `stats.py` change.
