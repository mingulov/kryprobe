// SPDX-License-Identifier: GPL-3.0-or-later
//! `kcrypto-fields` bench suite (H1): the v0.5.0 perf field-selector receipt.
//!
//! Record-never-assert, like every bench suite: prints the canonical
//! field-config table (per-config gate masks + isolation verdicts
//! from [`kryprobe_privilege::perf_fields`]) and binds the v050
//! campaign definition via the `cells-v050.json` SHA when the file is
//! present beside the current directory. The privileged five-pair
//! legs run under the campaign driver at integration; this receipt
//! pins which selector the judges ran with.

use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;
use kryprobe_privilege::perf_fields::{FieldConfig, isolation_verdict, mask_for};

use super::{SuiteResult, SuiteStatus};

/// Manifest path relative to the workspace root (bench CWD).
const MANIFEST_REL: &str = "tests/kcrypto_perf/cells-v050.json";

/// One config row of the selector receipt.
fn config_row(config: FieldConfig) -> serde_json::Value {
    let mut profiles = serde_json::Map::new();
    for profile in [
        LifecycleProfile::ApiReturns,
        LifecycleProfile::RequestLifecycle,
    ] {
        let mask = mask_for(config, profile);
        let (isolated, reason) = isolation_verdict(config, profile);
        profiles.insert(
            profile.as_str().to_owned(),
            serde_json::json!({
                "aead_len_ok": mask.aead_len_ok.as_str(),
                "setkey_ok": mask.setkey_ok.as_str(),
                "tfm_flags_present": mask.tfm_flags_present.as_str(),
                "isolated": isolated,
                "isolation_reason": reason,
            }),
        );
    }
    serde_json::json!({"config": config.as_str(), "profiles": profiles})
}

/// Identity tag of the v050 manifest when present (an FNV-1a 64
/// hint, not a freeze binding — the campaign pins the manifest SHA
/// itself at staging). `None` records absence, never fails.
fn manifest_tag() -> Option<String> {
    let bytes = std::fs::read(MANIFEST_REL).ok()?;
    let mut h: u64 = 0xcbf29ce484222325;
    for byte in bytes.iter() {
        h ^= u64::from(*byte);
        h = h.wrapping_mul(0x100000001b3);
    }
    Some(format!("fnv1a64:{h:016x}"))
}

/// Runs the suite (pure: always `Ok`, never denied).
pub(crate) fn run() -> SuiteResult {
    let rows: Vec<serde_json::Value> = FieldConfig::ALL.iter().map(|c| config_row(*c)).collect();
    let tag = manifest_tag();
    let human = match &tag {
        Some(tag) => {
            format!("6 configs (p1-only p2-only p3-only p4-only combined p6-timestamp-focus), manifest {tag}")
        }
        None => "6 configs (p1-only p2-only p3-only p4-only combined p6-timestamp-focus), manifest absent".to_owned(),
    };
    SuiteResult {
        name: "kcrypto-fields",
        status: SuiteStatus::Ok {
            human,
            json: serde_json::json!({
                "env_var": kryprobe_privilege::perf_fields::ENV_VAR,
                "configs": rows,
                "manifest": tag,
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::run;
    use crate::bench::SuiteStatus;

    #[test]
    fn receipt_names_all_configs_with_isolation() {
        let result = run();
        assert_eq!(result.name, "kcrypto-fields");
        let super::SuiteResult { status, .. } = result;
        let json = match status {
            SuiteStatus::Ok { json, .. } => json,
            SuiteStatus::Denied { stage } => panic!("never denied: {stage}"),
        };
        let serde_json::Value::Object(detail) = json else {
            panic!("detail must be an object");
        };
        let configs = detail["configs"].as_array().expect("configs array");
        assert_eq!(configs.len(), 6);
        let names: Vec<&str> = configs
            .iter()
            .map(|row| row["config"].as_str().expect("config name"))
            .collect();
        assert_eq!(
            names,
            [
                "p1-only",
                "p2-only",
                "p3-only",
                "p4-only",
                "combined",
                "p6-timestamp-focus"
            ]
        );
        // The isolation proof rides the receipt: p2/p3 genuinely
        // isolate on aggregate, p1/p4 refuse loudly there.
        let by_name = |want: &str| configs.iter().find(|r| r["config"] == want).expect(want);
        assert_eq!(
            by_name("p2-only")["profiles"]["api-returns"]["isolated"],
            true
        );
        assert_eq!(
            by_name("p3-only")["profiles"]["api-returns"]["isolated"],
            true
        );
        assert_eq!(
            by_name("p1-only")["profiles"]["api-returns"]["isolated"],
            false
        );
        assert_eq!(
            by_name("p4-only")["profiles"]["api-returns"]["isolated"],
            false
        );
        // The H3 timestamp focus never claims isolation (prototype uncalled).
        assert_eq!(
            by_name("p6-timestamp-focus")["profiles"]["request-lifecycle"]["isolated"],
            false
        );
    }
}
