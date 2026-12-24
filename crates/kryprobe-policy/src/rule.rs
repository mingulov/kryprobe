// SPDX-License-Identifier: GPL-3.0-or-later
//! Policy shapes: JSON with `version` 1 and `rules`, parsed with
//! unknown-key rejection — unknown keys or versions are errors (exit 2
//! at the CLI), never silently ignored.

use serde::Deserialize;

/// Exact JSON shape: `version` 1, `rules` with `id`, `source`, `match`, `decision`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Policy schema version; only 1 exists (anything else is rejected).
    pub version: u32,
    /// Rules in evaluation order (first matching `deny` wins).
    pub rules: Vec<Rule>,
}

/// One explicit rule: source-scoped match with a deny/report decision.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Stable rule identity (named in the violation verdict).
    pub id: String,
    /// Capture source this rule applies to (`kernel-crypto` in v0.1;
    /// any other spelling parses but never matches kcrypto data).
    pub source: String,
    /// Conjunction of present keys (all must match; `{}` matches all).
    #[serde(rename = "match")]
    pub match_spec: MatchSpec,
    /// `deny` raises violations; `report` never does (v0.1 records
    /// nothing — the verdict only distinguishes deny-vs-report).
    pub decision: Decision,
}

/// Rule decision: violation-raising or record-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// A match is a policy violation (exit 10 at the CLI).
    Deny,
    /// A match is not a violation (no verdict effect in v0.1).
    Report,
}

/// Execution stage (D3): created vs returned vs actually executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// Transform/selection observed (`phase == Selected` on agg rows).
    Selected,
    /// API invocation returned (`phase == Returned` on agg rows): the
    /// call came back, with no claim about provider entry.
    Returned,
    /// Real execution proved (`phase == Completed` on agg rows): only
    /// observations carrying completion evidence match.
    Executed,
}

/// Match conjunction: every present key must hold (absent keys are
/// wildcards). String keys are glob patterns (D5: `*`/`?` only);
/// `operation` reads the payload `op` spelling (the one key-name
/// mapping — payload names are grounded in the K2 D8 tables).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchSpec {
    /// Execution stage (D3).
    #[serde(default)]
    pub stage: Option<Stage>,
    /// Kernel algorithm name (exact or glob).
    #[serde(default)]
    pub algorithm: Option<String>,
    /// Kernel driver name (exact or glob).
    #[serde(default)]
    pub driver: Option<String>,
    /// Matches when the driver glob does NOT match.
    #[serde(default)]
    pub driver_not: Option<String>,
    /// Kernel module (D4: never matches kcrypto v0.1 data).
    #[serde(default)]
    pub module: Option<String>,
    /// Crypto family (`skcipher`/`aead`/`ahash`/`shash`/…).
    #[serde(default)]
    pub family: Option<String>,
    /// Operation (`alloc`/`encrypt`/`decrypt`/`digest`/`finup`/…).
    #[serde(default)]
    pub operation: Option<String>,
    /// Immediate result class (`ok`/`error`/`queued`/…).
    #[serde(default)]
    pub result: Option<String>,
    /// Context kind (`process`/`kthread`/`softirq`/…).
    #[serde(default)]
    pub context: Option<String>,
    /// Process comm glob (K5: D5 `*`/`?`; matches who-row `comm`).
    #[serde(default)]
    pub comm: Option<String>,
    /// Exact uid match (a u32; anything else is a policy
    /// parse error, exit 2 at the CLI).
    #[serde(default)]
    pub uid: Option<u32>,
}

impl MatchSpec {
    /// True when no key constrains the match (the vacuous AND over
    /// the rule's source — still eligibility-gated: zero-call
    /// totals carriers are not activity evidence and never match,
    /// see `docs/policy.md` "Match keys").
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stage.is_none()
            && self.algorithm.is_none()
            && self.driver.is_none()
            && self.driver_not.is_none()
            && self.module.is_none()
            && self.family.is_none()
            && self.operation.is_none()
            && self.result.is_none()
            && self.context.is_none()
            && self.comm.is_none()
            && self.uid.is_none()
    }
}

/// Policy rejection: malformed JSON, unknown keys, or a version
/// other than 1 (the CLI exits 2 with this message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    message: String,
}

impl PolicyError {
    fn new(message: String) -> Self {
        Self { message }
    }
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for PolicyError {}

/// The longest text of a policy or rule. Longer texts are not parsed.
const MAX_POLICY_BYTES: usize = 64 * 1024;

/// Rejects oversize text before parsing (M-SEC-02).
fn check_len(text: &str, what: &str) -> Result<(), PolicyError> {
    if text.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::new(format!(
            "{what} too large ({} bytes, max {MAX_POLICY_BYTES})",
            text.len()
        )));
    }
    Ok(())
}

fn parse_json<T: serde::de::DeserializeOwned>(text: &str, what: &str) -> Result<T, PolicyError> {
    // Some editors on Windows write it.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let invalid = |err: serde_json::Error| {
        let is_json = text.trim_start().starts_with('{')
            && !err.to_string().starts_with("key must be a string");
        let hint = if is_json {
            ""
        } else {
            "\nSince KryProbe 0.12 policies are JSON, not YAML. docs/policy.md says how to convert a file."
        };
        PolicyError::new(format!("invalid {what}: {err}{hint}"))
    };
    let parsed = serde_json::from_str(text).map_err(invalid)?;
    let mut value: serde_json::Value = serde_json::from_str(text).map_err(invalid)?;
    // `serde` also takes the fields of an object from a list, without names.
    let rules = value.get_mut("rules").map(serde_json::Value::take);
    let mut objects = match rules {
        Some(serde_json::Value::Array(rules)) => rules,
        _ => Vec::new(),
    };
    objects.push(value);
    if objects.iter().any(has_list) {
        return Err(PolicyError::new(format!(
            "invalid {what}: a list where an object with names is wanted"
        )));
    }
    Ok(parsed)
}

fn has_list(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Array(_) => true,
        serde_json::Value::Object(fields) => fields.values().any(has_list),
        _ => false,
    }
}

/// Parses one rule: exact shape, unknown keys rejected.
pub fn parse_rule(text: &str) -> Result<Rule, PolicyError> {
    check_len(text, "rule")?;
    let rule: Rule = parse_json(text, "rule")?;
    validate_rule_id(&rule)?;
    Ok(rule)
}

fn validate_rule_id(rule: &Rule) -> Result<(), PolicyError> {
    if rule.id.trim().is_empty() {
        return Err(PolicyError::new(
            "invalid policy: rule id is empty".to_owned(),
        ));
    }
    Ok(())
}

/// Parses the JSON of a policy: exact shape, unknown keys rejected, only
/// `version: 1` accepted.
///
/// # Example
///
/// Parse the guide's worked example, then evaluate it over an empty
/// kernel-crypto capture with complete coverage. Explicitly declaring
/// the source makes the supported empty capture `Clean`.
///
/// ```
/// use kryprobe_core::enums::{BackendId, CoverageStatus};
/// use kryprobe_core::evidence::{
///     CoverageSummary, DimensionCoverage, ValidityInterval,
/// };
/// use kryprobe_policy::{PolicyVerdict, evaluate_for_source, parse_policy};
///
/// let policy = parse_policy(
///     r#"{"version": 1, "rules": [{"id": "no-kernel-md5", "source": "kernel-crypto", "match": {"stage": "returned", "algorithm": "md5"}, "decision": "deny"}]}"#,
/// )
/// .expect("example parses");
/// assert_eq!(policy.rules.len(), 1);
/// let dim = DimensionCoverage::new(
///     CoverageStatus::CompleteForDeclaredBoundary,
///     ValidityInterval {
///         start_ns: 0,
///         end_ns: Some(1),
///     },
/// );
/// let coverage = CoverageSummary {
///     target_population: dim.clone(),
///     object_discovery: dim.clone(),
///     attachment: dim.clone(),
///     aggregate_counts: dim.clone(),
///     detailed_events: dim.clone(),
///     attribution: dim.clone(),
///     correlation: dim.clone(),
///     completion: dim,
/// };
/// assert!(matches!(
///     evaluate_for_source(&policy, &[], &coverage, BackendId::KCrypto),
///     PolicyVerdict::Clean
/// ));
/// ```
pub fn parse_policy(text: &str) -> Result<Policy, PolicyError> {
    check_len(text, "policy")?;
    let policy: Policy = parse_json(text, "policy")?;
    if policy.version != 1 {
        return Err(PolicyError::new(format!(
            "unsupported policy version: {} (only 1)",
            policy.version
        )));
    }
    let mut ids = std::collections::HashSet::new();
    for rule in &policy.rules {
        validate_rule_id(rule)?;
        if !ids.insert(rule.id.as_str()) {
            return Err(PolicyError::new(format!(
                "invalid policy: duplicate rule id '{}'",
                rule.id
            )));
        }
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_spec_empty_tracks_keys() {
        assert!(MatchSpec::default().is_empty());
        assert!(
            !MatchSpec {
                algorithm: Some("md5".to_owned()),
                ..MatchSpec::default()
            }
            .is_empty()
        );
        // K5 keys constrain too.
        assert!(
            !MatchSpec {
                comm: Some("py*".to_owned()),
                ..MatchSpec::default()
            }
            .is_empty()
        );
        assert!(
            !MatchSpec {
                uid: Some(1000),
                ..MatchSpec::default()
            }
            .is_empty()
        );
    }

    #[test]
    fn parse_rule_pins_single_rule_shape() {
        let rule = parse_rule(
            r#"{"id": "x", "source": "kernel-crypto", "match": {"uid": 1000, "comm": "py*"}, "decision": "deny"}"#,
        )
        .expect("rule parses");
        assert_eq!(rule.match_spec.uid, Some(1000));
        assert_eq!(rule.match_spec.comm.as_deref(), Some("py*"));
        assert!(parse_rule(r#"{"id": "x", "match": {"bogus": 1}}"#).is_err());
    }

    /// `serde` would take the fields of an object from a list, too.
    #[test]
    fn a_list_is_not_an_object() {
        let rule = r#"{"id": "r", "source": "kernel-crypto", "match": {}, "decision": "deny"}"#;
        let policy = |rule: &str| format!(r#"{{"version": 1, "rules": [{rule}]}}"#);
        parse_policy(&policy(rule)).expect("valid");
        for wrong in [
            "[1, []]".to_owned(),
            policy(r#"["r", "kernel-crypto", {}, "deny"]"#),
            policy(&rule.replace("{}", "[]")),
        ] {
            let err = parse_policy(&wrong).expect_err(&wrong).to_string();
            assert!(err.contains("a list where an object"), "{wrong}: {err}");
        }
        parse_policy(&format!("\u{feff}{}", policy(rule))).expect("a byte order mark");
    }

    #[test]
    fn a_yaml_file_is_told_from_broken_json() {
        let flow = parse_policy("{version: 1, rules: []}").expect_err("YAML in one line");
        assert!(flow.to_string().contains("not YAML"), "{flow}");
        let yaml = parse_policy("version: 1\nrules: []\n").expect_err("YAML");
        assert!(yaml.to_string().contains("not YAML"), "{yaml}");
        let json = parse_policy("{\"version\": 1, \"rules\": [}").expect_err("broken");
        assert!(!json.to_string().contains("YAML"), "{json}");
    }

    #[test]
    fn version_error_names_version() {
        let err = parse_policy(r#"{"version": 2, "rules": []}"#).expect_err("version 2 rejected");
        assert!(err.to_string().contains('2'), "{err}");
    }
}
