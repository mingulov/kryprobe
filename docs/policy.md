<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Policy guide

`kryprobe check --policy FILE` evaluates one capture
against a policy with explicit rules, a JSON file (`version` 1 and `rules`;
unknown keys rejected — exit 2 at the CLI, never silently
ignored). There is no default policy: `check` requires `--policy`.

## Example

```json
{"version": 1, "rules": [
  {"id": "no-kernel-md5", "source": "kernel-crypto",
   "match": {"stage": "returned", "algorithm": "md5"}, "decision": "deny"},
  {"id": "watch-external-drivers", "source": "kernel-crypto",
   "match": {"driver_not": "*-generic"}, "decision": "deny"}
]}
```

Until 0.11 policies were YAML. KryProbe 0.12 and newer read only JSON, and older versions
read this JSON too, because it is also YAML. To convert a file:

```sh
python3 -c 'import json, sys, yaml; json.dump(yaml.safe_load(sys.stdin), sys.stdout, indent=2)' < policy.yaml > policy.json
```

Rules evaluate in order; the first matching `deny` wins and the
verdict names its `id`. `source` scopes the rule to a capture
source (`kernel-crypto` for the live capture). Other spellings parse,
but a deny rule for a source that was not captured makes the verdict
inconclusive. Rule IDs must be nonblank and unique. `decision: report`
never raises a violation; a policy containing only report rules cannot
establish a clean deny verdict.

## Match keys

`match` is a conjunction: every present key must hold, absent keys
are wildcards, `{}` matches every *activity-evidence* observation
in the rule's source. Eligibility (codex T2b finding 4): a
zero-call totals carrier is not activity evidence — a dry capture
(dry totals carrier only) reads `Inconclusive` (missing
`evidence-shape`), never a violation, under a vacuous deny;
positive totals still match.

| Key | Matches |
|-----|---------|
| `stage` | `selected` (successful transform selection observed — failed allocations never match), `returned` (API invocation returned, no provider-entry claim), or `executed` (completion evidence observed — refused before capture on the live path, exit 2; api-returns rows never match) |
| `algorithm` | Kernel algorithm name, exact or glob (`md5`, `cbc(*)`) |
| `driver` | Kernel driver name, exact or glob |
| `driver_not` | Matches when the `driver` glob does NOT match |
| `module` | Kernel module — not captured by kernel-crypto; a deny using it is inconclusive (D4). Import-shaped observations can match their payload module. |
| `family` | Crypto family (`skcipher`, `aead`, `ahash`, `shash`, …) |
| `operation` | Operation (`alloc`, `encrypt`, `decrypt`, `digest`, `finup`, …) — reads the payload `op` spelling |
| `result` | Immediate result class (`ok`, `error`, `queued`, …) |
| `context` | Context kind (`process`, `kthread`, `softirq`, …) |
| `comm` | Process comm glob (matches who-row `comm`) |
| `uid` | Exact uid (a number — anything else is a policy parse error, exit 2) |

## Glob dialect

String keys are D5 globs: `*` spans any run (including empty),
`?` spans exactly one byte; everything else is literal —
brackets, backslashes, and braces never carry meaning. Matching
is byte-wise over the whole value. A deny rule is not matched against
an observation missing a constrained key, even if a wildcard would match
an empty string — and a present-but-empty value (`""`, e.g. an alloc
row's driver: no transform chosen yet) is equally unevaluable, never
a match and never a clean miss.

## Verdicts

`check` reports one of three verdicts:

| Verdict | Exit | Meaning |
|---------|------|---------|
| `VIOLATION rule=…` | 10 | A `deny` rule matched. The finding stands even when other coverage is partial — a real observation is evidence. Stderr names algorithm/driver/context/evidence. |
| `CLEAN` | 0 | At least one applicable `deny` was checked, all deny rules can be checked, none matched, and rule-dimension coverage is COMPLETE. |
| `INCONCLUSIVE missing=…` | 3 | No `deny` matched but the capture or policy cannot prove absence. `policy-scope` includes missing sources, unsupported deny fields and policies with no deny rules. |

A live `check` currently never reaches `CLEAN`. The system-wide check
cannot prove that the kernel reported every call, and the per-cgroup check treats its snapshot as
unproven (`missing=capture-gap`). Without a violation both exit 3. The
verdict exists for library callers that supply complete evidence.

## Fail-closed rule (unevaluable rules)

A `deny` rule is evaluated only against observations carrying every
key it constrains, present and non-empty. A `deny` rule with
in-source observations but none fully specified makes the capture
`Inconclusive` (dimension `evidence-shape`) — never `Clean`.
Failing closed here is load-bearing:
a `Clean` verdict must mean "checked and absent", not "could not
evaluate". An unsupported deny or a deny for a source outside the
capture makes the verdict inconclusive even when another deny can be
checked. A confirmed matching violation still takes precedence.

## Live preflight (before attachment)

`check` preflights the parsed policy before any capture: a
kernel-crypto `deny` rule with `stage: executed` refuses with
exit 2 (naming the rule), on every lane — `report` rules skip
the gate (they never affect a verdict). Live capture observes
API returns, never completion, and no live row can satisfy
`executed`: on the scoped lane (no coverage dimensions)
permitting it would certify unprovable absence as `Clean`,
while on the system-wide lane the same rule would read
`Inconclusive` and the refusal keeps the sharper exit-2 usage
error. `selected` and `returned` stages evaluate normally;
carrier rows (totals/ident) never match a staged rule, and
operation-dimension denials are unevaluable against ident
markers (they carry operation spellings but are first-seen
markers, not operation evidence — never a violation on
marker-only evidence, never a clean miss). `lifecycle` rows
are gated the same way: they carry `family`, but lifecycle rows
were never D3 policy evidence, so an unstaged op rule over a
lifecycle-only capture reads `Inconclusive`, not `Violation`.
Empty driver values never satisfy a driver constraint, and failed
allocations never satisfy `selected`. Three decidable rule shapes
are unsatisfiable by construction, so they read `Inconclusive`,
never `Clean` — on both evaluators, including over an empty
capture/selection, where the per-row specifiedness gate has
nothing to bite on: a selection rule whose `result` pattern
cannot match `"ok"`; an empty pattern on a specifiedness-gated
key (specifiedness needs a non-empty value, glob `""` matches
only `""`); and a universal `driver_not` (one that matches every
non-empty driver, so the negated exclusion never fires). An empty
`driver_not` is the vacuous opposite — it passes on every
specified row — and stays evaluable.

An empty workload selection can be clean when the capture source is
known, the applicable deny rules are supported, and coverage is complete.
Library callers evaluating an empty capture must supply the known backend
with `evaluate_for_source` or `evaluate_scoped_for_source`; empty input
alone does not establish which source was captured.
