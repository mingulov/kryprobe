// SPDX-License-Identifier: GPL-3.0-or-later
//! Policy engine contract: Shape of the file, match dimensions, 3-state verdicts.

use kryprobe_core::enums::{BackendId, CallKind, CoverageStatus, EvidencePhase, OperationClass};
use kryprobe_core::evidence::{
    CoverageSummary, DimensionCoverage, IntegrityRef, NativeObservation, NativeResult,
    ValidityInterval,
};
use kryprobe_core::ids::ObservationId;
use kryprobe_policy::{PolicyVerdict, evaluate, parse_policy};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn obs(
    id: u64,
    backend: BackendId,
    phase: EvidencePhase,
    payload: serde_json::Value,
) -> NativeObservation {
    NativeObservation {
        id: ObservationId::new(id),
        backend,
        target: None,
        object: None,
        implementation: None,
        phase,
        call_kind: CallKind::Operation,
        operation_class: OperationClass::Encrypt,
        native_name: None,
        native_code: None,
        native_result: NativeResult::KCrypto { status: 0 },
        started_ns: Some(100),
        ended_ns: Some(200),
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: payload,
    }
}

fn agg_payload(
    family: &str,
    op: &str,
    result: &str,
    algorithm: &str,
    driver: &str,
    context: &str,
) -> serde_json::Value {
    serde_json::json!({
        "row": "agg",
        "family": family,
        "op": op,
        "result": result,
        "algorithm": algorithm,
        "driver": driver,
        "context": context,
        "counts": {"calls": 3, "ok": 3, "errors": 0, "queued": 0},
        "bytes": 300,
        "window": {"first_ns": 100, "last_ns": 200},
        "status_canonical": true,
        "capture_profile": "api-returns",
        "count_unit": "api_invocation_return",
        "completion_coverage": "unobserved",
    })
}

#[allow(clippy::too_many_arguments)]
fn agg_obs(
    id: u64,
    phase: EvidencePhase,
    family: &str,
    op: &str,
    result: &str,
    algorithm: &str,
    driver: &str,
    context: &str,
) -> NativeObservation {
    obs(
        id,
        BackendId::KCrypto,
        phase,
        agg_payload(family, op, result, algorithm, driver, context),
    )
}

fn totals_obs(id: u64) -> NativeObservation {
    // Totals carry `Completed` (the D3 exclusion is load-bearing here).
    obs(
        id,
        BackendId::KCrypto,
        EvidencePhase::Completed,
        serde_json::json!({
            "row": "totals",
            "counts": {"calls": 10, "ok": 10, "errors": 0, "queued": 0},
            "bytes": 1000,
            "window": {"first_ns": 100, "last_ns": 200},
            "status_canonical": true,
            "capture_profile": "api-returns",
            "count_unit": "api_invocation_return",
            "completion_coverage": "unobserved",
        }),
    )
}

fn ident_obs(id: u64) -> NativeObservation {
    obs(
        id,
        BackendId::KCrypto,
        EvidencePhase::Discovered,
        serde_json::json!({
            "row": "ident",
            "ident_kind": "ident",
            "key_hash": 1234,
            "family": "skcipher",
            "op": "encrypt",
            "result": "ok",
            "context": "process",
            "name_lens": {"alg": 8, "drv": 5},
            "first_seen_ns": 100,
            "capture_profile": "api-returns",
        }),
    )
}

fn lifecycle_obs(id: u64) -> NativeObservation {
    // Faithful to `kcrypto_lifecycle::backend` observations: row +
    // family, no op (records never guess encrypt-vs-decrypt).
    obs(
        id,
        BackendId::KCrypto,
        EvidencePhase::Completed,
        serde_json::json!({
            "row": "lifecycle",
            "id": "lc:1",
            "tfm_id": 7,
            "terminal": "sync",
            "status": 0,
            "duration_ns": 100,
            "evidence": true,
            "count_unit": "request_lifecycle",
            "completion_coverage": "observed",
            "family": "skcipher",
            "cryptlen": 32,
            "assoclen": null,
            "authsize": null,
            "capture_profile": "request-lifecycle",
        }),
    )
}

fn interval() -> ValidityInterval {
    ValidityInterval {
        start_ns: 100,
        end_ns: Some(200),
    }
}

fn dim(status: CoverageStatus) -> DimensionCoverage {
    DimensionCoverage::new(status, interval())
}

fn complete_coverage() -> CoverageSummary {
    let complete = || dim(CoverageStatus::CompleteForDeclaredBoundary);
    CoverageSummary {
        target_population: complete(),
        object_discovery: complete(),
        attachment: complete(),
        aggregate_counts: complete(),
        detailed_events: complete(),
        attribution: complete(),
        correlation: complete(),
        completion: complete(),
    }
}

fn gapped_coverage() -> CoverageSummary {
    let mut coverage = complete_coverage();
    coverage.attachment = dim(CoverageStatus::Partial);
    coverage.aggregate_counts = dim(CoverageStatus::Unknown);
    coverage
}

fn policy_text(rules: &str) -> String {
    format!(r#"{{"version": 1, "rules": [{rules}]}}"#)
}

fn deny_rule(id: &str, source: &str, matches: &str, decision: &str) -> String {
    format!(
        r#"{{"id": "{id}", "source": "{source}", "match": {{{matches}}}, "decision": "{decision}"}}"#
    )
}

#[test]
fn policy_with_uncheckable_deny_rules_never_reports_clean() {
    let observed = [agg_obs(
        1,
        EvidencePhase::Returned,
        "skcipher",
        "encrypt",
        "ok",
        "cbc(aes)",
        "aesni",
        "process",
    )];
    let applicable = deny_rule(
        "supported",
        "kernel-crypto",
        r#""algorithm": "md5""#,
        "deny",
    );
    let foreign = deny_rule("foreign", "kernl-crypto", r#""algorithm": "md5""#, "deny");
    let module = deny_rule(
        "module",
        "kernel-crypto",
        r#""module": "aesni_intel""#,
        "deny",
    );
    let combined = deny_rule(
        "combined",
        "kernel-crypto",
        r#""module": "aesni_intel", "algorithm": "md5""#,
        "deny",
    );
    let report = deny_rule("report", "kernel-crypto", r#""algorithm": "md5""#, "report");
    let mut failures = Vec::new();
    for (name, text) in [
        ("empty", r#"{"version": 1, "rules": []}"#.to_owned()),
        ("foreign", policy_text(&foreign)),
        ("module", policy_text(&module)),
        ("combined module", policy_text(&combined)),
        ("report only", policy_text(&report)),
        (
            "mixed supported and foreign",
            policy_text(&format!("{applicable}, {foreign}")),
        ),
        (
            "mixed supported and module",
            policy_text(&format!("{applicable}, {module}")),
        ),
    ] {
        let policy = parse_policy(&text).expect("policy parses");
        match evaluate(&policy, &observed, &complete_coverage()) {
            PolicyVerdict::Inconclusive { missing_dims }
                if missing_dims.iter().any(|dim| dim == "policy-scope") => {}
            verdict => failures.push(format!("{name}: {verdict:?}")),
        }
    }
    assert!(
        failures.is_empty(),
        "uncheckable policies must be inconclusive: {failures:?}"
    );
}

#[test]
fn policy_rejects_empty_whitespace_and_duplicate_rule_ids() {
    let mut accepted = Vec::new();
    for id in ["", "   "] {
        let text = policy_text(&deny_rule(
            id,
            "kernel-crypto",
            r#""algorithm": "md5""#,
            "deny",
        ));
        if parse_policy(&text).is_ok() {
            accepted.push(id);
        }
    }
    let repeated = deny_rule("same", "kernel-crypto", r#""algorithm": "md5""#, "deny");
    if parse_policy(&policy_text(&format!("{repeated}, {repeated}"))).is_ok() {
        accepted.push("duplicate");
    }
    assert!(
        accepted.is_empty(),
        "invalid rule IDs must be rejected: {accepted:?}"
    );
    for id in ["", "   "] {
        let single = deny_rule(id, "kernel-crypto", "", "deny");
        assert!(kryprobe_policy::parse_rule(&single).is_err());
    }
}

#[test]
fn confirmed_violation_wins_over_another_uncheckable_rule() {
    let observed = [agg_obs(
        1,
        EvidencePhase::Returned,
        "skcipher",
        "encrypt",
        "ok",
        "cbc(aes)",
        "aesni",
        "process",
    )];
    let matched = deny_rule(
        "matched",
        "kernel-crypto",
        r#""algorithm": "cbc(aes)""#,
        "deny",
    );
    let foreign = deny_rule("typo", "kernl-crypto", r#""algorithm": "md5""#, "deny");
    let policy =
        parse_policy(&policy_text(&format!("{foreign}, {matched}"))).expect("policy parses");
    assert!(matches!(
        evaluate(&policy, &observed, &complete_coverage()),
        PolicyVerdict::Violation { rule, .. } if rule == "matched"
    ));
}

#[test]
fn empty_capture_without_a_declared_source_is_inconclusive() {
    let text = policy_text(&deny_rule(
        "no-md5",
        "kernel-crypto",
        r#""algorithm": "md5""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("policy parses");
    assert!(matches!(
        evaluate(&policy, &[], &complete_coverage()),
        PolicyVerdict::Inconclusive { ref missing_dims }
            if missing_dims.iter().any(|dim| dim == "policy-scope")
    ));
}

#[test]
fn declared_source_allows_a_complete_empty_capture_to_be_clean() {
    let text = policy_text(&deny_rule(
        "no-md5",
        "kernel-crypto",
        r#""algorithm": "md5""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("policy parses");
    assert!(matches!(
        kryprobe_policy::evaluate_for_source(
            &policy,
            &[],
            &complete_coverage(),
            BackendId::KCrypto
        ),
        PolicyVerdict::Clean
    ));
    assert!(matches!(
        kryprobe_policy::evaluate_for_source(
            &policy,
            &[],
            &complete_coverage(),
            BackendId::OpenSsl
        ),
        PolicyVerdict::Inconclusive { .. }
    ));
}

#[test]
fn declared_source_refuses_contradictory_observation_backends() {
    let mut observed = [obs(
        1,
        BackendId::OpenSsl,
        EvidencePhase::Returned,
        agg_payload("skcipher", "encrypt", "ok", "cbc(aes)", "aesni", "process"),
    )];
    observed[0].native_result = NativeResult::OpenSsl { code: 0 };
    let mut failures = Vec::new();
    for (source, algorithm) in [("kernel-crypto", "md5"), ("openssl", "cbc(aes)")] {
        let text = policy_text(&deny_rule(
            "r",
            source,
            &format!(r#""algorithm": "{algorithm}""#),
            "deny",
        ));
        let policy = parse_policy(&text).expect("policy parses");
        let verdict = kryprobe_policy::evaluate_for_source(
            &policy,
            &observed,
            &complete_coverage(),
            BackendId::KCrypto,
        );
        if !matches!(verdict, PolicyVerdict::Inconclusive { ref missing_dims } if missing_dims.iter().any(|dim| dim == "policy-scope"))
        {
            failures.push(format!("{source}: {verdict:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "declared kernel capture must not accept foreign observations: {failures:?}"
    );
}

#[test]
fn declared_source_violation_survives_foreign_observations() {
    let kernel = agg_obs(
        1,
        EvidencePhase::Returned,
        "shash",
        "digest",
        "ok",
        "md5",
        "md5-generic",
        "process",
    );
    let mut foreign = obs(
        2,
        BackendId::OpenSsl,
        EvidencePhase::Returned,
        agg_payload("shash", "digest", "ok", "md5", "other", "process"),
    );
    foreign.native_result = NativeResult::OpenSsl { code: 0 };
    let policy = parse_policy(&policy_text(&deny_rule(
        "no-md5",
        "kernel-crypto",
        r#""algorithm": "md5""#,
        "deny",
    )))
    .expect("policy parses");
    let observations = [foreign, kernel];
    match kryprobe_policy::evaluate_for_source(
        &policy,
        &observations,
        &complete_coverage(),
        BackendId::KCrypto,
    ) {
        PolicyVerdict::Violation {
            rule,
            obs_ids,
            evidence,
            ..
        } => {
            assert_eq!(rule, "no-md5");
            assert_eq!(obs_ids, vec![ObservationId::new(1)]);
            assert_eq!(evidence.len(), 1);
            assert_eq!(evidence[0].backend, BackendId::KCrypto);
        }
        other => panic!("a supported observed violation must stand: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Shape of the file
// ---------------------------------------------------------------------------

#[test]
fn kp2_example_parses_exact() {
    let text = r#"{"version": 1, "rules": [{"id": "no-kernel-md5", "source": "kernel-crypto", "match": {"stage": "executed", "algorithm": "md5"}, "decision": "deny"}, {"id": "only-aesni-for-xts", "source": "kernel-crypto", "match": {"family": "skcipher", "algorithm": "xts(aes)", "driver_not": "xts-aes-aesni"}, "decision": "deny"}, {"id": "no-generic-aes-in-this-baseline", "source": "kernel-crypto", "match": {"driver": "aes-generic"}, "decision": "report"}]}"#;
    let policy = parse_policy(text).expect("kp2 example parses");
    assert_eq!(policy.version, 1);
    assert_eq!(policy.rules.len(), 3);
    assert_eq!(policy.rules[0].id, "no-kernel-md5");
    assert_eq!(policy.rules[0].source, "kernel-crypto");
    assert_eq!(policy.rules[0].match_spec.algorithm.as_deref(), Some("md5"));
    assert_eq!(
        policy.rules[1].match_spec.driver_not.as_deref(),
        Some("xts-aes-aesni")
    );
    assert_eq!(policy.rules[2].decision, kryprobe_policy::Decision::Report);
}

#[test]
fn unknown_keys_and_versions_rejected_never_ignored() {
    let rule = deny_rule("r", "kernel-crypto", r#""algorithm": "md5""#, "deny");
    let cases = [
        // Unknown keys at every level.
        (
            format!(r#"{{"version": 1, "rules": [{rule}], "extra": 1}}"#),
            "top-level unknown key",
        ),
        (
            policy_text(
                r#"{"id": "r", "source": "kernel-crypto", "match": {"algorithm": "md5"}, "decision": "deny", "extra": 1}"#,
            ),
            "rule unknown key",
        ),
        (
            policy_text(&deny_rule(
                "r",
                "kernel-crypto",
                r#""algorithm": "md5", "bogus": "x""#,
                "deny",
            )),
            "match unknown key",
        ),
        // Wrong versions.
        (r#"{"version": 2, "rules": []}"#.to_owned(), "version 2"),
        (r#"{"version": 0, "rules": []}"#.to_owned(), "version 0"),
        (r#"{"rules": []}"#.to_owned(), "missing version"),
        (
            r#"{"version": "one", "rules": []}"#.to_owned(),
            "string version",
        ),
        // Missing required rule keys.
        (
            policy_text(
                r#"{"source": "kernel-crypto", "match": {"algorithm": "md5"}, "decision": "deny"}"#,
            ),
            "missing id",
        ),
        (
            policy_text(r#"{"id": "r", "match": {"algorithm": "md5"}, "decision": "deny"}"#),
            "missing source",
        ),
        (
            policy_text(r#"{"id": "r", "source": "kernel-crypto", "decision": "deny"}"#),
            "missing match",
        ),
        (
            policy_text(r#"{"id": "r", "source": "kernel-crypto", "match": {"algorithm": "md5"}}"#),
            "missing decision",
        ),
        (r#"{"version": 1}"#.to_owned(), "missing rules"),
        // Unknown enum values fail closed (a silently-never-matching
        // rule would be silent non-enforcement).
        (
            policy_text(&deny_rule(
                "r",
                "kernel-crypto",
                r#""algorithm": "md5""#,
                "block",
            )),
            "bad decision",
        ),
        (
            policy_text(&deny_rule(
                "r",
                "kernel-crypto",
                r#""stage": "running""#,
                "deny",
            )),
            "bad stage",
        ),
        // Malformed JSON.
        (r#"{"version": [1"#.to_owned(), "malformed JSON"),
        ("".to_owned(), "empty doc"),
    ];
    for (text, what) in cases {
        assert!(
            parse_policy(&text).is_err(),
            "{what} must be rejected: {text:?}"
        );
    }
}

#[test]
fn empty_rules_and_empty_match_accepted() {
    let policy = parse_policy(r#"{"version": 1, "rules": []}"#).expect("empty rules parse");
    assert!(policy.rules.is_empty());
    let text = policy_text(
        r#"{"id": "deny-all", "source": "kernel-crypto", "match": {}, "decision": "deny"}"#,
    );
    let policy = parse_policy(&text).expect("empty match parses");
    assert!(policy.rules[0].match_spec.is_empty());
}

// ---------------------------------------------------------------------------
// Match dimensions (D3/D4/D5)
// ---------------------------------------------------------------------------

fn eval_deny<'a>(matches: &str, observations: &'a [NativeObservation]) -> PolicyVerdict<'a> {
    let text = policy_text(&deny_rule("r", "kernel-crypto", matches, "deny"));
    let policy = parse_policy(&text).expect("rule parses");
    evaluate(&policy, observations, &complete_coverage())
}

fn is_violation(verdict: &PolicyVerdict) -> bool {
    matches!(verdict, PolicyVerdict::Violation { .. })
}

#[test]
fn algorithm_exact_and_glob() {
    let md5 = || {
        agg_obs(
            1,
            EvidencePhase::Completed,
            "shash",
            "digest",
            "ok",
            "md5",
            "md5-generic",
            "process",
        )
    };
    let cases = [
        (r#""algorithm": "md5""#, true, "exact hit"),
        (r#""algorithm": "sha512""#, false, "exact miss"),
        (r#""algorithm": "*md5*""#, true, "star hit"),
        (r#""algorithm": "m?5""#, true, "question hit"),
        (r#""algorithm": "m?4""#, false, "question miss"),
        (r#""algorithm": "md*""#, true, "prefix star"),
        (r#""algorithm": "*sha*""#, false, "star miss"),
        // No character classes: brackets are literal.
        (r#""algorithm": "[m]d5""#, false, "class is literal"),
    ];
    for (matches, hit, what) in cases {
        assert_eq!(
            is_violation(&eval_deny(matches, &[md5()])),
            hit,
            "{what}: {matches:?}"
        );
    }
}

#[test]
fn driver_and_driver_not() {
    let ob = || {
        agg_obs(
            1,
            EvidencePhase::Completed,
            "skcipher",
            "encrypt",
            "ok",
            "cbc(aes)",
            "xts-aes-aesni",
            "process",
        )
    };
    // `driver`: glob match.
    assert!(is_violation(&eval_deny(
        r#""driver": "xts-aes-aesni""#,
        &[ob()]
    )));
    assert!(is_violation(&eval_deny(r#""driver": "*-aesni""#, &[ob()])));
    assert!(!is_violation(&eval_deny(
        r#""driver": "aes-generic""#,
        &[ob()]
    )));
    // `driver_not`: matches when the glob does NOT match.
    assert!(!is_violation(&eval_deny(
        r#""driver_not": "xts-aes-aesni""#,
        &[ob()]
    )));
    assert!(!is_violation(&eval_deny(
        r#""driver_not": "*-aesni""#,
        &[ob()]
    )));
    assert!(is_violation(&eval_deny(
        r#""driver_not": "aes-generic""#,
        &[ob()]
    )));
}

#[test]
fn family_operation_result_context_match_payload_names() {
    let ob = || {
        agg_obs(
            1,
            EvidencePhase::Completed,
            "aead",
            "decrypt",
            "error",
            "gcm(aes)",
            "aesni",
            "softirq",
        )
    };
    for (matches, what) in [
        (r#""family": "aead""#, "family"),
        (r#""operation": "decrypt""#, "operation reads payload op"),
        (
            r#""result": "error""#,
            "result ok/error/queued/unobserved/unknown",
        ),
        (r#""context": "softirq""#, "context"),
        (r#""family": "ae*""#, "family glob"),
        (r#""operation": "decryp?""#, "operation glob"),
    ] {
        assert!(is_violation(&eval_deny(matches, &[ob()])), "{what}");
    }
    for (matches, what) in [
        (r#""family": "skcipher""#, "family miss"),
        (r#""operation": "encrypt""#, "operation miss"),
        (r#""result": "ok""#, "result miss"),
        (r#""context": "process""#, "context miss"),
    ] {
        assert!(!is_violation(&eval_deny(matches, &[ob()])), "{what}");
    }
}

#[test]
fn result_names_grounded_from_result_name() {
    // Every `result_name()` spelling matches literally.
    for result in ["ok", "error", "queued", "unobserved", "unknown"] {
        let ob = agg_obs(
            1,
            EvidencePhase::Completed,
            "skcipher",
            "encrypt",
            result,
            "cbc(aes)",
            "aesni",
            "process",
        );
        assert!(
            is_violation(&eval_deny(&format!(r#""result": "{result}""#), &[ob])),
            "result {result}"
        );
    }
    // Anything else never matches real payloads.
    let ob = agg_obs(
        1,
        EvidencePhase::Completed,
        "skcipher",
        "encrypt",
        "ok",
        "cbc(aes)",
        "aesni",
        "process",
    );
    assert!(!is_violation(&eval_deny(r#""result": "failed""#, &[ob])));
}

#[test]
fn stage_selected_returned_executed_per_d3() {
    let agg = |phase| {
        agg_obs(
            1, phase, "skcipher", "alloc", "ok", "cbc(aes)", "", "process",
        )
    };
    // selected ⟺ phase == Selected (on agg rows).
    assert!(is_violation(&eval_deny(
        r#""stage": "selected""#,
        &[agg(EvidencePhase::Selected)]
    )));
    for phase in [
        EvidencePhase::Entered,
        EvidencePhase::Returned,
        EvidencePhase::Completed,
    ] {
        assert!(
            !is_violation(&eval_deny(r#""stage": "selected""#, &[agg(phase)])),
            "selected rejects {phase:?}"
        );
    }
    // returned ⟺ row=agg ∧ phase == Returned.
    assert!(is_violation(&eval_deny(
        r#""stage": "returned""#,
        &[agg(EvidencePhase::Returned)]
    )));
    for phase in [
        EvidencePhase::Selected,
        EvidencePhase::Entered,
        EvidencePhase::Completed,
    ] {
        assert!(
            !is_violation(&eval_deny(r#""stage": "returned""#, &[agg(phase)])),
            "returned rejects {phase:?}"
        );
    }
    // executed ⟺ row=agg ∧ phase == Completed: a bare API return
    // never proves execution.
    assert!(is_violation(&eval_deny(
        r#""stage": "executed""#,
        &[agg(EvidencePhase::Completed)]
    )));
    for phase in [
        EvidencePhase::Selected,
        EvidencePhase::Entered,
        EvidencePhase::Returned,
    ] {
        assert!(
            !is_violation(&eval_deny(r#""stage": "executed""#, &[agg(phase)])),
            "executed rejects {phase:?}"
        );
    }
}

#[test]
fn totals_and_ident_rows_never_match_any_stage() {
    // Totals carry Returned: without the explicit row exclusion they
    // would match `returned` — carriers/markers must not.
    for matches in [
        r#""stage": "selected""#,
        r#""stage": "returned""#,
        r#""stage": "executed""#,
    ] {
        assert!(
            !is_violation(&eval_deny(matches, &[totals_obs(1)])),
            "totals vs {matches:?}"
        );
        assert!(
            !is_violation(&eval_deny(matches, &[ident_obs(1)])),
            "ident vs {matches:?}"
        );
    }
}

#[test]
fn module_never_matches_kcrypto() {
    // Even with a module key smuggled into a kcrypto payload, D4
    // holds: module is not captured for kernel-crypto v0.1.
    let mut payload = agg_payload("skcipher", "encrypt", "ok", "cbc(aes)", "aesni", "process");
    payload["module"] = serde_json::json!("aesni_intel");
    let kcrypto = obs(
        1,
        BackendId::KCrypto,
        EvidencePhase::Completed,
        payload.clone(),
    );
    assert!(!is_violation(&eval_deny(
        r#""module": "aesni_intel""#,
        &[kcrypto]
    )));
    assert!(!is_violation(&eval_deny(
        r#""module": "*""#,
        &[obs(
            2,
            BackendId::KCrypto,
            EvidencePhase::Completed,
            payload
        )]
    )));
    // Import-shaped observations (non-kcrypto backend, matching
    // source) match by glob.
    let import = obs(
        3,
        BackendId::OpenSsl,
        EvidencePhase::Completed,
        serde_json::json!({
            "row": "agg",
            "module": "aesni_intel",
        }),
    );
    for (matches, what) in [
        (r#""module": "aesni_intel""#, "exact"),
        (r#""module": "aesni_*""#, "glob"),
    ] {
        let text = policy_text(&deny_rule("r", "openssl", matches, "deny"));
        let policy = parse_policy(&text).expect("parses");
        assert!(
            is_violation(&evaluate(
                &policy,
                std::slice::from_ref(&import),
                &complete_coverage(),
            )),
            "{what}"
        );
    }
}

#[test]
fn rule_matches_only_if_all_present_keys_match() {
    let ob = agg_obs(
        1,
        EvidencePhase::Completed,
        "skcipher",
        "encrypt",
        "ok",
        "cbc(aes)",
        "aesni",
        "process",
    );
    assert!(is_violation(&eval_deny(
        r#""stage": "executed", "family": "skcipher", "operation": "encrypt", "algorithm": "cbc(aes)", "driver": "aesni", "result": "ok", "context": "process""#,
        std::slice::from_ref(&ob),
    )));
    // One miss anywhere vetoes.
    assert!(!is_violation(&eval_deny(
        r#""family": "skcipher", "driver": "aes-generic""#,
        std::slice::from_ref(&ob),
    )));
    assert!(!is_violation(&eval_deny(
        r#""stage": "executed", "algorithm": "sha512""#,
        std::slice::from_ref(&ob),
    )));
    assert!(!is_violation(&eval_deny(
        r#""stage": "selected", "family": "skcipher", "operation": "encrypt""#,
        &[ob],
    )));
}

#[test]
fn rule_source_must_match_observation_source() {
    let ob = agg_obs(
        1,
        EvidencePhase::Completed,
        "shash",
        "digest",
        "ok",
        "md5",
        "md5-generic",
        "process",
    );
    let text = policy_text(&deny_rule("r", "openssl", r#""algorithm": "md5""#, "deny"));
    let policy = parse_policy(&text).expect("parses");
    assert!(
        matches!(
            evaluate(&policy, &[ob], &complete_coverage()),
            PolicyVerdict::Inconclusive { .. }
        ),
        "F-02: a foreign-source deny cannot certify a kcrypto capture"
    );
}

#[test]
fn dry_capture_zero_call_totals_is_not_deny_evidence() {
    // Codex T1 BLOCKER: a dry capture still emits its totals
    // carrier (KTOT reads, zero calls) — a vacuous "deny any
    // activity" rule must not violate on it. Unevaluable (not
    // Clean): no activity evidence answers the rule.
    let mut dry = totals_obs(1);
    dry.backend_payload["counts"]["calls"] = serde_json::json!(0);
    dry.backend_payload["counts"]["ok"] = serde_json::json!(0);
    let text = policy_text(&deny_rule("deny-all", "kernel-crypto", "", "deny"));
    let policy = parse_policy(&text).expect("parses");
    match evaluate(&policy, &[dry], &complete_coverage()) {
        PolicyVerdict::Violation { .. } => {
            panic!("dry capture must not violate a vacuous deny");
        }
        PolicyVerdict::Inconclusive { missing_dims } => {
            assert!(
                missing_dims.iter().any(|dim| dim == "evidence-shape"),
                "dry capture is unevaluable: {missing_dims:?}"
            );
        }
        other => panic!("dry capture reads Inconclusive, got {other:?}"),
    }
}

#[test]
fn nonzero_totals_carrier_still_counts_as_activity() {
    // Positive-traffic control for the dry BLOCKER pin: a totals
    // carrier WITH calls is activity evidence — the vacuous deny
    // still fires on it.
    let text = policy_text(&deny_rule("deny-all", "kernel-crypto", "", "deny"));
    let policy = parse_policy(&text).expect("parses");
    match evaluate(
        &policy,
        std::slice::from_ref(&totals_obs(1)),
        &complete_coverage(),
    ) {
        PolicyVerdict::Violation { rule, obs_ids, .. } => {
            assert_eq!(rule, "deny-all");
            assert_eq!(obs_ids.len(), 1);
        }
        other => panic!("active totals must violate a vacuous deny, got {other:?}"),
    }
}

#[test]
fn empty_match_matches_every_activity_observation_of_source() {
    // (Renamed codex T2b finding 4: zero-call totals carriers are
    // not activity evidence and never match — both fixtures below
    // carry nonzero calls.)
    let observations = vec![
        agg_obs(
            1,
            EvidencePhase::Completed,
            "skcipher",
            "encrypt",
            "ok",
            "cbc(aes)",
            "aesni",
            "process",
        ),
        totals_obs(2),
    ];
    let text = policy_text(&deny_rule("deny-all", "kernel-crypto", "", "deny"));
    let policy = parse_policy(&text).expect("parses");
    match evaluate(&policy, &observations, &complete_coverage()) {
        PolicyVerdict::Violation { rule, obs_ids, .. } => {
            assert_eq!(rule, "deny-all");
            assert_eq!(obs_ids.len(), 2);
        }
        other => panic!("vacuous AND matches all, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 3-state verdicts (D7)
// ---------------------------------------------------------------------------

#[test]
fn violation_carries_rule_ids_names_and_evidence() {
    let observations = vec![
        agg_obs(
            1,
            EvidencePhase::Completed,
            "skcipher",
            "encrypt",
            "ok",
            "cbc(aes)",
            "aesni",
            "process",
        ),
        agg_obs(
            2,
            EvidencePhase::Completed,
            "shash",
            "digest",
            "ok",
            "md5",
            "md5-generic",
            "kthread",
        ),
        agg_obs(
            3,
            EvidencePhase::Completed,
            "shash",
            "digest",
            "ok",
            "md5",
            "md5-generic",
            "process",
        ),
    ];
    let text = policy_text(&deny_rule(
        "no-kernel-md5",
        "kernel-crypto",
        r#""stage": "executed", "algorithm": "md5""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    match evaluate(&policy, &observations, &complete_coverage()) {
        PolicyVerdict::Violation {
            rule,
            obs_ids,
            algorithm,
            driver,
            context,
            evidence,
        } => {
            assert_eq!(rule, "no-kernel-md5");
            assert_eq!(obs_ids, vec![ObservationId::new(2), ObservationId::new(3)]);
            // Representative names come from the first matched observation.
            assert_eq!(algorithm, "md5");
            assert_eq!(driver, "md5-generic");
            assert_eq!(context, "kthread");
            assert_eq!(evidence.len(), 2);
            assert_eq!(evidence[0].id, ObservationId::new(2));
        }
        other => panic!("deny match must violate, got {other:?}"),
    }
}

#[test]
fn first_matching_deny_wins_in_policy_order() {
    let observations = vec![agg_obs(
        1,
        EvidencePhase::Completed,
        "shash",
        "digest",
        "ok",
        "md5",
        "md5-generic",
        "process",
    )];
    let text = policy_text(&format!(
        "{}, {}",
        deny_rule("first", "kernel-crypto", r#""algorithm": "md5""#, "deny"),
        deny_rule("second", "kernel-crypto", r#""family": "shash""#, "deny"),
    ));
    let policy = parse_policy(&text).expect("parses");
    match evaluate(&policy, &observations, &complete_coverage()) {
        PolicyVerdict::Violation { rule, .. } => assert_eq!(rule, "first"),
        other => panic!("must violate, got {other:?}"),
    }
}

#[test]
fn report_match_never_violates() {
    let observations = vec![agg_obs(
        1,
        EvidencePhase::Completed,
        "skcipher",
        "encrypt",
        "ok",
        "cbc(aes)",
        "aes-generic",
        "process",
    )];
    let text = policy_text(&deny_rule(
        "watch-generic",
        "kernel-crypto",
        r#""driver": "aes-generic""#,
        "report",
    ));
    let policy = parse_policy(&text).expect("parses");
    assert!(
        matches!(
            evaluate(&policy, &observations, &complete_coverage()),
            PolicyVerdict::Inconclusive { .. }
        ),
        "F-02: report-only is not a violation or a checked deny"
    );
}

#[test]
fn no_match_with_complete_coverage_is_clean() {
    let observations = vec![agg_obs(
        1,
        EvidencePhase::Completed,
        "skcipher",
        "encrypt",
        "ok",
        "cbc(aes)",
        "aesni",
        "process",
    )];
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""algorithm": "md5""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    assert!(matches!(
        evaluate(&policy, &observations, &complete_coverage()),
        PolicyVerdict::Clean
    ));
    // F-02: an empty policy checks no deny, even over a healthy capture.
    let empty = parse_policy(r#"{"version": 1, "rules": []}"#).expect("parses");
    assert!(matches!(
        evaluate(&empty, &observations, &complete_coverage()),
        PolicyVerdict::Inconclusive { .. }
    ));
}

#[test]
fn no_match_with_gaps_is_inconclusive_naming_dims() {
    let observations = vec![agg_obs(
        1,
        EvidencePhase::Completed,
        "skcipher",
        "encrypt",
        "ok",
        "cbc(aes)",
        "aesni",
        "process",
    )];
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""algorithm": "md5""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    match evaluate(&policy, &observations, &gapped_coverage()) {
        PolicyVerdict::Inconclusive { missing_dims } => {
            assert_eq!(missing_dims, vec!["attachment", "aggregate_counts"]);
        }
        other => panic!("gaps must be inconclusive, got {other:?}"),
    }
}

#[test]
fn returned_row_does_not_prove_execution() {
    // F03/S03: a selected-driver API return (pre-provider rejection,
    // zero successes) must not satisfy `stage: executed`, even with
    // complete coverage — absence of execution evidence is clean of
    // execution, never a violation.
    let observations = vec![agg_obs(
        1,
        EvidencePhase::Returned,
        "skcipher",
        "encrypt",
        "error",
        "cbc(aes)",
        "aesni-intel",
        "process",
    )];
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""stage": "executed", "driver": "aesni-intel""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    assert_eq!(
        evaluate(&policy, &observations, &complete_coverage()),
        PolicyVerdict::Clean,
        "a return is not proved execution"
    );
}

#[test]
fn returned_stage_matches_api_return_positive() {
    // F03 positive control: `stage: returned` fires on the API return.
    let observations = vec![agg_obs(
        1,
        EvidencePhase::Returned,
        "skcipher",
        "encrypt",
        "error",
        "cbc(aes)",
        "aesni-intel",
        "process",
    )];
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""stage": "returned", "driver": "aesni-intel""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    assert!(
        matches!(
            evaluate(&policy, &observations, &complete_coverage()),
            PolicyVerdict::Violation { .. }
        ),
        "returned rule fires on the return"
    );
}

#[test]
fn completed_row_proves_execution_positive() {
    // F03 positive control: separately qualified completion evidence
    // (Completed phase) satisfies `stage: executed`.
    let observations = vec![agg_obs(
        1,
        EvidencePhase::Completed,
        "skcipher",
        "encrypt",
        "error",
        "cbc(aes)",
        "aesni-intel",
        "process",
    )];
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""stage": "executed", "driver": "aesni-intel""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    assert!(
        matches!(
            evaluate(&policy, &observations, &complete_coverage()),
            PolicyVerdict::Violation { .. }
        ),
        "executed rule fires on completion evidence"
    );
}

#[test]
fn unobserved_delivery_and_completion_are_inconclusive_never_clean() {
    // T02: a deny no observation matches, over a reconciled
    // api-returns session (counts internally clean, delivery and
    // completion unmeasured) — absence cannot be proven, so the
    // verdict is inconclusive naming those dims, never clean. (The
    // matrix's O02 is the separate T11 lifecycle case, still future.)
    let observations = vec![agg_obs(
        1,
        EvidencePhase::Completed,
        "skcipher",
        "encrypt",
        "ok",
        "cbc(aes)",
        "aesni",
        "process",
    )];
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""algorithm": "md5""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    let mut coverage = complete_coverage();
    coverage.aggregate_counts = dim(CoverageStatus::Unknown);
    coverage.detailed_events = dim(CoverageStatus::Unknown);
    coverage.completion = dim(CoverageStatus::Unknown);
    match evaluate(&policy, &observations, &coverage) {
        PolicyVerdict::Inconclusive { missing_dims } => {
            assert_eq!(
                missing_dims,
                vec!["aggregate_counts", "detailed_events", "completion"]
            );
        }
        other => panic!("unmeasured delivery must be inconclusive, got {other:?}"),
    }
}

#[test]
fn violation_stands_when_other_dims_partial() {
    // kp2 §8: a real observation is a finding even when other
    // coverage is partial — findings stand.
    let observations = vec![agg_obs(
        1,
        EvidencePhase::Completed,
        "shash",
        "digest",
        "ok",
        "md5",
        "md5-generic",
        "process",
    )];
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""algorithm": "md5""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    assert!(
        matches!(
            evaluate(&policy, &observations, &gapped_coverage()),
            PolicyVerdict::Violation { .. }
        ),
        "violation stands over partial coverage"
    );
}

#[test]
fn missing_keys_never_yield_clean() {
    // H-SEC-02: a deny rule over keys no observation carries is
    // unevaluable — with complete coverage the verdict must be
    // Inconclusive (never Clean: absence of evidence is not evidence
    // of absence).
    let observations = vec![obs(
        1,
        BackendId::KCrypto,
        EvidencePhase::Completed,
        serde_json::json!({"row": "agg"}), // no algorithm/driver keys
    )];
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""algorithm": "md5""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    assert!(
        matches!(
            evaluate(&policy, &observations, &complete_coverage()),
            PolicyVerdict::Inconclusive { .. }
        ),
        "unevaluable deny rules must not be Clean"
    );
}

#[test]
fn driver_not_only_rule_vs_keyless_obs_is_inconclusive() {
    // H-SEC-02 flip side: a `driver_not`-only deny matches keyless
    // observations (glob vs "" misses, exclusion passes) — Violation
    // on empty data. Must be Inconclusive instead.
    let observations = vec![obs(
        1,
        BackendId::KCrypto,
        EvidencePhase::Completed,
        serde_json::json!({"row": "agg"}),
    )];
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""driver_not": "*-aesni""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("parses");
    assert!(
        matches!(
            evaluate(&policy, &observations, &complete_coverage()),
            PolicyVerdict::Inconclusive { .. }
        ),
        "driver_not-only deny vs keyless obs must not be Violation"
    );
}

#[test]
fn empty_driver_rows_are_unevaluable_never_violations() {
    // D4.5 (MUST 5): an alloc row's driver is "" (no transform chosen
    // yet) — an empty string carries no evidence. Exact patterns must
    // not read it as Clean, exclusions and wildcards must not read it
    // as a Violation: all three fail closed to Inconclusive.
    let alloc = || {
        agg_obs(
            1,
            EvidencePhase::Selected,
            "skcipher",
            "alloc",
            "ok",
            "cbc(aes)",
            "",
            "process",
        )
    };
    for matches in [
        r#""driver": "aesni""#,
        r#""driver_not": "aesni""#,
        r#""driver": "*""#,
    ] {
        match eval_deny(matches, &[alloc()]) {
            PolicyVerdict::Inconclusive { missing_dims } => {
                assert!(
                    missing_dims.iter().any(|dim| dim == "evidence-shape"),
                    "empty driver is unevaluable ({matches:?}): {missing_dims:?}"
                );
            }
            other => panic!("empty driver must not decide ({matches:?}): {other:?}"),
        }
    }
}

#[test]
fn failed_alloc_does_not_satisfy_selected() {
    // D4.5 (MUST 5): failed allocations present as Selected phase but
    // selected nothing — a selection denial must not fire on them. A
    // failed-alloc-only capture is honestly Clean of selection.
    let failed = agg_obs(
        1,
        EvidencePhase::Selected,
        "skcipher",
        "alloc",
        "error",
        "cbc(aes)",
        "",
        "process",
    );
    assert_eq!(
        eval_deny(r#""stage": "selected""#, &[failed]),
        PolicyVerdict::Clean,
        "failed alloc is no selection"
    );
    // Positive twin (already pinned per-D3): a successful alloc fires.
    let ok = agg_obs(
        1,
        EvidencePhase::Selected,
        "skcipher",
        "alloc",
        "ok",
        "cbc(aes)",
        "",
        "process",
    );
    assert!(
        is_violation(&eval_deny(r#""stage": "selected""#, &[ok])),
        "successful alloc satisfies selected"
    );
}

#[test]
fn selected_rule_with_unmatchable_result_is_inconclusive() {
    // Tier-1 round-9 MINOR: `Selected` matching requires
    // `result == "ok"`, so a selection rule whose `result`
    // pattern cannot match `"ok"` is unsatisfiable by
    // construction — a failed-alloc-only capture reads
    // `Inconclusive` (unevaluable), never `Clean`.
    let failed = agg_obs(
        1,
        EvidencePhase::Selected,
        "skcipher",
        "alloc",
        "error",
        "cbc(aes)",
        "",
        "process",
    );
    match eval_deny(
        r#""stage": "selected", "result": "error""#,
        std::slice::from_ref(&failed),
    ) {
        PolicyVerdict::Inconclusive { missing_dims } => {
            assert!(
                missing_dims.iter().any(|dim| dim == "evidence-shape"),
                "unmatchable selection rule is unevaluable: {missing_dims:?}"
            );
        }
        other => panic!("unmatchable selection rule must not decide: {other:?}"),
    }
    // Sanity twin: a `result` pattern spanning `"ok"` stays
    // evaluable — failed allocs honestly miss it (Clean).
    assert_eq!(
        eval_deny(
            r#""stage": "selected", "result": "*""#,
            std::slice::from_ref(&failed),
        ),
        PolicyVerdict::Clean,
        "spanning result pattern stays evaluable"
    );
    // Empty-capture twin (tier-1 round-10 MAJOR): unsatisfiability
    // is pattern-level, so an empty capture with a declared source
    // and complete coverage still reads `Inconclusive` — the
    // per-observation gate has nothing to bite on, but the deny
    // could never fire on any row.
    let text = policy_text(&deny_rule(
        "r",
        "kernel-crypto",
        r#""stage": "selected", "result": "error""#,
        "deny",
    ));
    let policy = parse_policy(&text).expect("rule parses");
    match kryprobe_policy::evaluate_for_source(
        &policy,
        &[],
        &complete_coverage(),
        BackendId::KCrypto,
    ) {
        PolicyVerdict::Inconclusive { missing_dims } => {
            assert!(
                missing_dims.iter().any(|dim| dim == "evidence-shape"),
                "empty capture over an unsatisfiable rule is unevaluable: {missing_dims:?}"
            );
        }
        other => panic!("empty capture over an unsatisfiable rule must not decide: {other:?}"),
    }
}

#[test]
fn degenerate_patterns_are_unevaluable_never_clean() {
    // Tier-1 round-11 MAJOR (U1): two more never-fire classes join
    // the shared unsatisfiable predicate — an empty pattern on a
    // specifiedness-gated key (specifiedness needs non-empty, glob
    // `""` matches only `""`) and a universal `driver_not`
    // (negated match over a required non-empty driver). Both read
    // `Inconclusive` over non-empty and empty captures alike.
    let row = agg_obs(
        1,
        EvidencePhase::Returned,
        "skcipher",
        "encrypt",
        "ok",
        "cbc(aes)",
        "aesni",
        "process",
    );
    for matches in [
        r#""driver": """#,
        r#""algorithm": """#,
        r#""driver_not": "*""#,
        r#""driver_not": "*?*""#,
    ] {
        match eval_deny(matches, std::slice::from_ref(&row)) {
            PolicyVerdict::Inconclusive { missing_dims } => {
                assert!(
                    missing_dims.iter().any(|dim| dim == "evidence-shape"),
                    "degenerate pattern is unevaluable over rows ({matches:?}): {missing_dims:?}"
                );
            }
            other => panic!("degenerate pattern must not decide ({matches:?}): {other:?}"),
        }
        let text = policy_text(&deny_rule("r", "kernel-crypto", matches, "deny"));
        let policy = parse_policy(&text).expect("rule parses");
        match kryprobe_policy::evaluate_for_source(
            &policy,
            &[],
            &complete_coverage(),
            BackendId::KCrypto,
        ) {
            PolicyVerdict::Inconclusive { missing_dims } => {
                assert!(
                    missing_dims.iter().any(|dim| dim == "evidence-shape"),
                    "degenerate pattern is unevaluable over empty capture ({matches:?}): {missing_dims:?}"
                );
            }
            other => panic!(
                "degenerate pattern over empty capture must not decide ({matches:?}): {other:?}"
            ),
        }
    }
    // Boundary twins: an empty `driver_not` is vacuous (its negated
    // empty glob passes on every specified row) and `?` is not
    // universal (it misses multi-byte drivers) — both stay
    // evaluable, honestly Clean over an empty capture.
    for matches in [r#""driver_not": """#, r#""driver_not": "?""#] {
        let text = policy_text(&deny_rule("r", "kernel-crypto", matches, "deny"));
        let policy = parse_policy(&text).expect("rule parses");
        assert_eq!(
            kryprobe_policy::evaluate_for_source(
                &policy,
                &[],
                &complete_coverage(),
                BackendId::KCrypto
            ),
            PolicyVerdict::Clean,
            "boundary pattern stays evaluable ({matches:?})"
        );
    }
}

#[test]
fn operation_deny_vs_totals_carrier_is_inconclusive() {
    // D4.5 (MUST 5): the totals carrier rows carry no operation keys,
    // so an operation-constrained deny is unevaluable against them —
    // never a violation, never clean.
    match eval_deny(
        r#""operation": "encrypt""#,
        std::slice::from_ref(&totals_obs(1)),
    ) {
        PolicyVerdict::Inconclusive { missing_dims } => {
            assert!(
                missing_dims.iter().any(|dim| dim == "evidence-shape"),
                "totals carrier is unevaluable: {missing_dims:?}"
            );
        }
        other => panic!("totals carrier must not decide: {other:?}"),
    }
}

#[test]
fn operation_deny_vs_ident_marker_is_inconclusive() {
    // Tier-1 MAJOR (MUST 5): ident markers CARRY operation spellings
    // (family/op/result/context) but are first-seen markers, not
    // operation evidence — an unstaged operation denial over a
    // marker-only capture is unevaluable (never a violation on
    // marker-only evidence, never a clean miss).
    match eval_deny(
        r#""operation": "encrypt""#,
        std::slice::from_ref(&ident_obs(1)),
    ) {
        PolicyVerdict::Inconclusive { missing_dims } => {
            assert!(
                missing_dims.iter().any(|dim| dim == "evidence-shape"),
                "ident marker is unevaluable: {missing_dims:?}"
            );
        }
        other => panic!("ident marker must not decide: {other:?}"),
    }
}

#[test]
fn selection_deny_over_row_without_result_is_inconclusive() {
    // Tier-1 MINOR: `Selected` matching reads `result`, so a stage-only
    // selection rule over an agg row without the key is unevaluable
    // (never Clean). Producer rows always carry it (pinned `AGG_KEYS`);
    // only producer skew reaches this arm.
    let mut row = agg_obs(
        1,
        EvidencePhase::Selected,
        "skcipher",
        "alloc",
        "ok",
        "cbc(aes)",
        "",
        "process",
    );
    row.backend_payload
        .as_object_mut()
        .expect("payload object")
        .remove("result");
    match eval_deny(r#""stage": "selected""#, std::slice::from_ref(&row)) {
        PolicyVerdict::Inconclusive { missing_dims } => {
            assert!(
                missing_dims.iter().any(|dim| dim == "evidence-shape"),
                "result-less row is unevaluable: {missing_dims:?}"
            );
        }
        other => panic!("result-less row must not decide: {other:?}"),
    }
}

#[test]
fn operation_deny_vs_lifecycle_row_is_inconclusive() {
    // Tier-1 MN-10: lifecycle rows CARRY `family` but were never D3
    // policy evidence — an unstaged op rule over a lifecycle-only
    // capture is unevaluable (Inconclusive, never Violation).
    match eval_deny(
        r#""family": "skcipher""#,
        std::slice::from_ref(&lifecycle_obs(1)),
    ) {
        PolicyVerdict::Inconclusive { missing_dims } => {
            assert!(
                missing_dims.iter().any(|dim| dim == "evidence-shape"),
                "lifecycle row is unevaluable: {missing_dims:?}"
            );
        }
        other => panic!("lifecycle row must not decide: {other:?}"),
    }
}

#[test]
fn doc_example_parses_exact() {
    // 3B-M2: the `docs/policy.md` worked example parses — the guide
    // cannot drift from the engine.
    let doc = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/policy.md");
    let text = std::fs::read_to_string(&doc).expect("policy guide reads");
    let start = text.find("```json").expect("JSON block opens") + "```json".len();
    let end = text[start..].find("```").expect("JSON block closes") + start;
    let policy = parse_policy(text[start..end].trim()).expect("doc example parses");
    assert_eq!(policy.version, 1);
    let ids: Vec<&str> = policy.rules.iter().map(|rule| rule.id.as_str()).collect();
    assert_eq!(ids, ["no-kernel-md5", "watch-external-drivers"]);
}

#[test]
fn oversize_policy_rejected_before_parse() {
    // M-SEC-02/M-T1: unbounded policy text is a local memory-exhaustion
    // vector — reject over 64 KiB with a size error, never parse.
    let big = "x".repeat(64 * 1024 + 1);
    let err = parse_policy(&big).expect_err("oversize policy must be rejected");
    assert!(
        err.to_string().contains("too large"),
        "size error, got: {err}"
    );
}
