// SPDX-License-Identifier: GPL-3.0-or-later
//! Evaluation: deny/report rules over one capture into a 3-state
//! verdict (D7 — violation / clean-with-coverage / inconclusive).
//!
//! Fail-closed rule (H-SEC-02): a deny rule is evaluated only against
//! observations carrying every key it constrains; a deny rule with
//! in-source observations but none fully specified makes the capture
//! `Inconclusive` (dimension `evidence-shape`), never `Clean`. A deny
//! rule outside the captured source or requiring an unsupported field
//! also prevents `Clean` (dimension `policy-scope`).

use crate::glob;
use crate::rule::{Decision, Policy, Rule, Stage};
use kryprobe_core::enums::{BackendId, CoverageStatus, EvidencePhase};
use kryprobe_core::evidence::payload_keys as K;
use kryprobe_core::evidence::{CoverageSummary, NativeObservation};
use kryprobe_core::ids::ObservationId;

/// 3-state policy verdict (kp2 §8/`check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict<'a> {
    /// A `deny` rule matched: the finding stands even when other
    /// coverage is partial (kp2 §8 — a real observation is evidence).
    Violation {
        /// Id of the first matching deny rule (policy order).
        rule: String,
        /// Matched observations in capture order.
        obs_ids: Vec<ObservationId>,
        /// Representative algorithm/driver/context from the first
        /// matched observation (raw payload spellings).
        algorithm: String,
        /// Representative driver (see [`PolicyVerdict::Violation::algorithm`]).
        driver: String,
        /// Representative context (see [`PolicyVerdict::Violation::algorithm`]).
        context: String,
        /// The matched observations themselves (borrowed, M6: no
        /// deep clone of the matched set — the capture owns them).
        evidence: Vec<&'a NativeObservation>,
    },
    /// No deny matched and rule-dimension coverage is COMPLETE.
    Clean,
    /// No deny matched but the capture cannot prove absence:
    /// coverage has gaps on rule dimensions, a deny rule's constrained
    /// keys are absent from every in-source observation (`evidence-shape`
    /// — including an unsatisfiable-by-construction deny over an empty
    /// capture, tier-1 round-10), or a deny cannot be checked for the
    /// captured sources (`policy-scope`).
    Inconclusive {
        /// Weaker coverage dimensions in core order.
        missing_dims: Vec<String>,
    },
}

/// Capture-source name for a backend (`kernel-crypto` is the v0.1
/// live source; `p11` is retired/reserved and `openssl` reserved,
/// naming only legacy data — ADR-0004).
///
/// `pub(crate)` for the Stage 2D scoped evaluator, which reuses the
/// matcher, specifiedness predicate, and source gate over its
/// definitely matching rows (no duplicate matching semantics).
pub(crate) fn source_name(backend: BackendId) -> &'static str {
    match backend {
        BackendId::KCrypto => "kernel-crypto",
        BackendId::P11 => "p11",
        BackendId::OpenSsl => "openssl",
        BackendId::Synthetic => "synthetic",
    }
}

/// Whether any deny rule falls outside the sources and fields that can
/// be checked. Report-only and empty policies cannot establish a pass.
pub(crate) fn policy_scope_uncheckable(
    policy: &Policy,
    observed: impl IntoIterator<Item = BackendId>,
    declared: Option<BackendId>,
) -> bool {
    let observed: std::collections::HashSet<BackendId> = observed.into_iter().collect();
    if declared.is_some_and(|source| observed.iter().any(|backend| *backend != source)) {
        return true;
    }
    let mut sources: std::collections::HashSet<&str> =
        observed.into_iter().map(source_name).collect();
    if let Some(source) = declared {
        sources.insert(source_name(source));
    }
    let mut has_deny = false;
    for rule in &policy.rules {
        if rule.decision != Decision::Deny {
            continue;
        }
        has_deny = true;
        if !sources.contains(rule.source.as_str())
            || (rule.source == "kernel-crypto" && rule.match_spec.module.is_some())
        {
            return true;
        }
    }
    !has_deny
}

/// Every payload key policy reads (1B-H3: keep in sync with
/// `rule_matches`/`rule_specified`/finding detail below — the
/// `payload_contract` test proves the producer emits all of these).
pub const POLICY_READ_KEYS: &[&str] = &[
    K::ROW,
    K::ALGORITHM,
    K::DRIVER,
    K::FAMILY,
    K::OP,
    K::RESULT,
    K::CONTEXT,
    K::MODULE,
    K::COMM,
    K::UID,
];

/// Raw payload string (empty when missing or not a string — a glob
/// that must not match simply won't). Shared lookup lives in core.
fn payload_str<'a>(payload: &'a serde_json::Value, key: &str) -> &'a str {
    kryprobe_core::evidence::payload_str_opt(payload, key).unwrap_or("")
}

/// Stage match (D3): only agg rows carry a stage — totals/ident rows
/// are carriers/markers and never match. `Executed` requires proved
/// completion (F03): a bare API return, however selected, is
/// `Returned`, never execution. `Selected` additionally requires a
/// successful result (D4.5): failed allocations present as
/// `Selected` phase but selected nothing, so they must never fire
/// a selection denial.
fn stage_matches(stage: Stage, obs: &NativeObservation) -> bool {
    if payload_str(&obs.backend_payload, K::ROW) != "agg" {
        return false;
    }
    match stage {
        Stage::Selected => {
            obs.phase == EvidencePhase::Selected
                && payload_str(&obs.backend_payload, K::RESULT) == "ok"
        }
        Stage::Returned => obs.phase == EvidencePhase::Returned,
        Stage::Executed => obs.phase == EvidencePhase::Completed,
    }
}

/// Module match (D4): never matches kernel-crypto v0.1 observations
/// (module is not captured — explicit backend gate, not key absence);
/// import-shaped observations match their payload module by glob.
fn module_matches(pattern: &str, obs: &NativeObservation) -> bool {
    if obs.backend == BackendId::KCrypto {
        return false;
    }
    glob::matches(pattern, payload_str(&obs.backend_payload, K::MODULE))
}

/// A rule matches an observation only if the source agrees and ALL
/// present keys match.
pub(crate) fn rule_matches(rule: &Rule, obs: &NativeObservation) -> bool {
    if rule.source != source_name(obs.backend) {
        return false;
    }
    let spec = &rule.match_spec;
    let payload = &obs.backend_payload;
    if let Some(stage) = spec.stage
        && !stage_matches(stage, obs)
    {
        return false;
    }
    // (`operation` reads the payload `op` spelling.)
    for (pattern, key) in [
        (&spec.algorithm, K::ALGORITHM),
        (&spec.driver, K::DRIVER),
        (&spec.family, K::FAMILY),
        (&spec.operation, K::OP),
        (&spec.result, K::RESULT),
        (&spec.context, K::CONTEXT),
    ] {
        if let Some(pattern) = pattern
            && !glob::matches(pattern, payload_str(payload, key))
        {
            return false;
        }
    }
    if let Some(pattern) = &spec.driver_not
        && glob::matches(pattern, payload_str(payload, K::DRIVER))
    {
        return false;
    }
    if let Some(pattern) = &spec.module
        && !module_matches(pattern, obs)
    {
        return false;
    }
    // K5 attribution keys: `comm` is a D5 glob over the payload `comm`
    // (missing reads as `""`, like every other glob key); `uid` is an
    // exact u32 over the payload `uid` number (missing or non-numeric
    // never matches).
    if let Some(pattern) = &spec.comm
        && !glob::matches(pattern, payload_str(payload, K::COMM))
    {
        return false;
    }
    if let Some(uid) = spec.uid
        && payload.get(K::UID).and_then(serde_json::Value::as_u64) != Some(u64::from(uid))
    {
        return false;
    }
    true
}

/// Pattern-level unsatisfiability (tier-1 round-10 MAJOR,
/// extended round-11): a deny that can never fire on any
/// fully-specified row. Unevaluable by construction, even over an
/// empty capture/selection where the per-observation
/// `rule_specified` gate has nothing to bite on. Shared by
/// `rule_specified` and both evaluators' unevaluable arms so the
/// definition cannot drift between them. Three decidable classes:
/// (1) `Selected` with a `result` pattern that cannot match
/// `"ok"`; (2) an empty pattern on a specifiedness-gated positive
/// string key; (3) a universal `driver_not`. General
/// glob-inclusion contradictions (e.g. `driver: abc` plus
/// `driver_not: a*`) stay out of scope.
pub(crate) fn rule_unsatisfiable(rule: &Rule) -> bool {
    let spec = &rule.match_spec;
    // Class 1 (round-10): `stage_matches` requires `result ==
    // "ok"` while `rule_matches` additionally requires the glob
    // to hit the row's result.
    if spec.stage == Some(Stage::Selected)
        && spec
            .result
            .as_deref()
            .is_some_and(|pattern| !glob::matches(pattern, "ok"))
    {
        return true;
    }
    // Class 2 (round-11): specifiedness requires a non-empty value
    // for every constrained string key while glob `""` matches only
    // `""` — an empty positive pattern never fires on a specified
    // row. `driver_not` is excluded: its negated semantics make an
    // empty pattern vacuous (always passes), not unsatisfiable.
    if [
        &spec.algorithm,
        &spec.driver,
        &spec.family,
        &spec.operation,
        &spec.result,
        &spec.context,
        &spec.comm,
        &spec.module,
    ]
    .iter()
    .any(|pattern| pattern.as_deref() == Some(""))
    {
        return true;
    }
    // Class 3 (round-11): the exclusion fires only on glob
    // non-match while specifiedness requires a non-empty driver,
    // so a `driver_not` matching every non-empty string never
    // fires on a specified row.
    if spec
        .driver_not
        .as_deref()
        .is_some_and(glob::matches_all_nonempty)
    {
        return true;
    }
    false
}

/// Whether a deny rule is evaluable against an observation: the
/// source must agree and every constrained evidence key must be
/// present, correctly typed, and non-empty in the payload.
///
/// A missing key is not a non-match — it means the evidence cannot
/// answer the rule (producer skew, shape drift, carrier rows). An
/// empty string is not an answer either (D4.5): an alloc row's
/// driver is `""` (no transform chosen yet), and matching against
/// it fails open toward `Clean` for exact patterns (glob vs `""`
/// misses) and fabricates `Violation`s for exclusions
/// (`driver_not` vs `""` passes) and wildcards (`*` spans empty).
/// So all three directions fail closed here (H-SEC-02): matches
/// count only on fully-specified observations, and a deny rule
/// with no fully-specified in-source observation makes the capture
/// `Inconclusive` instead of `Clean`.
///
/// Out of scope by design: `stage` (row/phase gating is matching
/// semantics, D3) and `module` over kernel-crypto (explicit backend
/// gate that never matches v0.1 data, D4 — other backends must carry
/// the key).
///
/// Row-kind gate (tier-1 MAJOR): operation-dimension keys (`stage`,
/// `family`, `operation`, `algorithm`, `driver`, `driver_not`,
/// `result`, `context`) are specified only against `agg` rows.
/// Ident markers carry those spellings but are first-seen markers,
/// not operation evidence — an operation denial evaluated against
/// a marker alone is unevaluable (never a violation on marker-only
/// evidence, never a clean miss). `lifecycle` rows are gated too
/// (tier-1 MN-10): they carry `family`, but lifecycle rows were
/// never D3 policy evidence, so an unstaged op rule over a
/// lifecycle-only capture reads `Inconclusive`, not `Violation`.
/// Vacuous rules (no constrained keys) match any activity evidence
/// but never a zero-call totals carrier (below); `comm`/`uid`
/// attribution rules are unaffected.
pub(crate) fn rule_specified(rule: &Rule, obs: &NativeObservation) -> bool {
    if rule.source != source_name(obs.backend) {
        return false;
    }
    let spec = &rule.match_spec;
    let payload = &obs.backend_payload;
    // Zero-call totals carriers are not activity evidence (codex T1
    // BLOCKER): a dry capture still emits its totals carrier (KTOT
    // reads, zero calls), and a vacuous deny matches any observation
    // — without this gate a dry capture violates "deny any activity".
    // Positive totals still match (activity happened); non-vacuous
    // rules already fail specifiedness on totals rows (missing keys),
    // so this gate bites only where the hole is. A totals row with a
    // missing/non-numeric call count fails closed (producer skew).
    if payload_str(payload, K::ROW) == "totals"
        && !payload
            .get("counts")
            .and_then(|counts| counts.get("calls"))
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|calls| calls > 0)
    {
        return false;
    }
    let op_constrained = spec.stage.is_some()
        || spec.algorithm.is_some()
        || spec.driver.is_some()
        || spec.driver_not.is_some()
        || spec.family.is_some()
        || spec.operation.is_some()
        || spec.result.is_some()
        || spec.context.is_some();
    if op_constrained && payload_str(payload, K::ROW) != "agg" {
        return false;
    }
    // A constrained string key is specified only when present AND
    // non-empty: `""` carries no evidence (D4.5).
    let specified_str = |key: &str| {
        payload
            .get(key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|value| !value.is_empty())
    };
    for (pattern, key) in [
        (&spec.algorithm, K::ALGORITHM),
        (&spec.driver, K::DRIVER),
        (&spec.family, K::FAMILY),
        (&spec.operation, K::OP),
        (&spec.result, K::RESULT),
        (&spec.context, K::CONTEXT),
        (&spec.comm, K::COMM),
    ] {
        if pattern.is_some() && !specified_str(key) {
            return false;
        }
    }
    // `driver_not` constrains the driver key too: without a driver to
    // exclude on, the rule cannot be evaluated.
    if spec.driver_not.is_some() && !specified_str(K::DRIVER) {
        return false;
    }
    if spec.module.is_some() && obs.backend != BackendId::KCrypto && !specified_str(K::MODULE) {
        return false;
    }
    // `uid` is an exact u32: presence + numeric type is specifiedness;
    // the value comparison itself stays in `rule_matches`.
    if spec.uid.is_some()
        && payload
            .get(K::UID)
            .and_then(serde_json::Value::as_u64)
            .is_none()
    {
        return false;
    }
    // `Selected` matching reads `result` (tier-1 MINOR): a
    // selection rule over a row without the key is unevaluable,
    // never Clean. Producer rows always carry it (pinned
    // `AGG_KEYS`), so this bites only on producer skew.
    if spec.stage == Some(Stage::Selected) && !specified_str(K::RESULT) {
        return false;
    }
    // `Selected` matching additionally requires `result == "ok"`
    // (tier-1 round-9 MINOR, shared predicate since round-10): a
    // selection rule whose `result` pattern cannot match `"ok"`
    // is unsatisfiable by construction — no row can both pass
    // the stage gate and the result glob — so it is unevaluable,
    // never Clean.
    if rule_unsatisfiable(rule) {
        return false;
    }
    true
}

/// Evaluates a policy over one capture: the first matching `deny`
/// rule (policy order) is a violation; `report` matches never
/// violate; with no deny match the coverage contract decides
/// Clean (COMPLETE) vs Inconclusive (gaps on rule dimensions).
///
/// Fail-closed (H-SEC-02): matches count only on fully-specified
/// observations, and a deny rule that has in-source observations but
/// no fully-specified one makes the capture `Inconclusive` (with an
/// `evidence-shape` dimension) instead of `Clean` — absence of
/// evidence is not evidence of absence. If any deny cannot be checked
/// against the captured sources, `policy-scope` prevents a clean verdict.
/// Source is inferred from observations; an empty capture needs
/// [`evaluate_for_source`] to declare which backend was captured.
#[must_use]
pub fn evaluate<'a>(
    policy: &Policy,
    obs: &'a [NativeObservation],
    coverage: &CoverageSummary,
) -> PolicyVerdict<'a> {
    evaluate_inner(policy, obs, coverage, None)
}

/// Evaluate a capture with an explicitly known backend, including when
/// no observations were emitted. An observation from a different backend
/// makes the capture scope inconclusive unless an in-source violation wins.
#[must_use]
pub fn evaluate_for_source<'a>(
    policy: &Policy,
    obs: &'a [NativeObservation],
    coverage: &CoverageSummary,
    source: BackendId,
) -> PolicyVerdict<'a> {
    evaluate_inner(policy, obs, coverage, Some(source))
}

fn evaluate_inner<'a>(
    policy: &Policy,
    obs: &'a [NativeObservation],
    coverage: &CoverageSummary,
    source: Option<BackendId>,
) -> PolicyVerdict<'a> {
    // M6: partition by source once — every rule scans only its own
    // source slice (no per-(rule, obs) source check over foreign
    // observations).
    let mut by_source: std::collections::HashMap<&str, Vec<&'a NativeObservation>> =
        std::collections::HashMap::new();
    for ob in obs {
        by_source
            .entry(source_name(ob.backend))
            .or_default()
            .push(ob);
    }
    for rule in &policy.rules {
        if rule.decision != Decision::Deny {
            continue;
        }
        if source.is_some_and(|backend| rule.source != source_name(backend)) {
            continue;
        }
        let in_source: &[&NativeObservation] = by_source
            .get(rule.source.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let matched: Vec<&NativeObservation> = in_source
            .iter()
            .copied()
            .filter(|obs| rule_matches(rule, obs) && rule_specified(rule, obs))
            .collect();
        if matched.is_empty() {
            continue;
        }
        let first = matched[0];
        return PolicyVerdict::Violation {
            rule: rule.id.clone(),
            obs_ids: matched.iter().map(|obs| obs.id).collect(),
            algorithm: payload_str(&first.backend_payload, K::ALGORITHM).to_owned(),
            driver: payload_str(&first.backend_payload, K::DRIVER).to_owned(),
            context: payload_str(&first.backend_payload, K::CONTEXT).to_owned(),
            evidence: matched,
        };
    }
    let unevaluable = policy.rules.iter().any(|rule| {
        if rule.decision != Decision::Deny {
            return false;
        }
        // Pattern-level unsatisfiability (tier-1 round-10 MAJOR):
        // an unsatisfiable `Selected` deny can never fire on any
        // row, so it is unevaluable even over an empty capture
        // where the per-observation gate below has nothing to bite
        // on. Scoped to in-scope rules (mirroring
        // `policy_scope_uncheckable`): out-of-scope rules already
        // fail closed via `policy-scope`.
        let in_scope = source.is_some_and(|backend| rule.source == source_name(backend))
            || by_source.contains_key(rule.source.as_str());
        if in_scope && rule_unsatisfiable(rule) {
            return true;
        }
        // Inapplicable (no in-source observations) is not unevaluable:
        // only a rule that should have been answerable, but finds no
        // fully-specified observation, fails closed.
        let in_source: &[&NativeObservation] = by_source
            .get(rule.source.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut any_specified = false;
        for ob in in_source {
            if rule_specified(rule, ob) {
                any_specified = true;
                break;
            }
        }
        !in_source.is_empty() && !any_specified
    });
    let scope_gap = policy_scope_uncheckable(policy, obs.iter().map(|ob| ob.backend), source);
    if !unevaluable
        && !scope_gap
        && coverage.overall() == CoverageStatus::CompleteForDeclaredBoundary
    {
        PolicyVerdict::Clean
    } else {
        let mut missing_dims: Vec<String> = coverage
            .weaker_dimensions()
            .into_iter()
            .map(str::to_owned)
            .collect();
        if unevaluable {
            missing_dims.push("evidence-shape".to_owned());
        }
        if scope_gap {
            missing_dims.push("policy-scope".to_owned());
        }
        PolicyVerdict::Inconclusive { missing_dims }
    }
}
