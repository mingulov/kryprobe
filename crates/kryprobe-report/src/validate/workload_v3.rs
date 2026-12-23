// SPDX-License-Identifier: GPL-3.0-or-later
//! workload-report-v3 validator (v0.4.0 B3): a thin wrapper over the
//! frozen v2 core — never a fork of it.
//!
//! v3 is byte-compatible v2 plus one REQUIRED top-level `window`
//! object (`{"state": "complete"|"interrupted"}`, closed). Validation
//! strips `window`, presents the v2 subset (with the v2 schema const
//! restored) to the UNMODIFIED v2 validator, then checks the window
//! shape. Findings reuse [`V2Finding`] (positions and rule names only,
//! never untrusted input bytes).

use super::workload_v2::{self, V2Finding};
use kryprobe_core::workload::MAX_REPORT_V3_BYTES;
use serde_json::Value;

/// The workload-report-v3 schema id: the dispatch const.
pub const SCHEMA_ID: &str = "kryprobe.workload-report.v3";

/// The frozen schema bytes compiled into this crate.
const EMBEDDED_SCHEMA: &str = include_str!("../../../../schemas/workload-report-v3.schema.json");

/// Fixed freeze pin (FNV-1a 64 hex) over the v3 schema bytes: any schema
/// edit must update this pin deliberately (E01).
pub const WORKLOAD_V3_SCHEMA_FNV1A: &str = "4645ea12373b9b3b";

/// FNV-1a 64 over bytes (drift detection, not security).
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Hex hash of the compiled-in frozen schema (the freeze pin).
#[must_use]
pub fn schema_fnv1a_hex() -> String {
    format!("{:016x}", fnv1a64(EMBEDDED_SCHEMA.as_bytes()))
}

/// Drift check of on-disk schema bytes against the fixed freeze pin:
/// `None` when the bytes match, a [`V2Finding::SchemaDrift`] otherwise.
/// Callers pass the dev-tree copy when present (installed binaries
/// validate embed-only); see the event-v0 pattern.
#[must_use]
pub fn check_schema_drift(schema_disk_bytes: &[u8]) -> Option<V2Finding> {
    let actual = format!("{:016x}", fnv1a64(schema_disk_bytes));
    if actual == WORKLOAD_V3_SCHEMA_FNV1A {
        None
    } else {
        Some(V2Finding::SchemaDrift {
            expected: WORKLOAD_V3_SCHEMA_FNV1A.to_string(),
            actual,
        })
    }
}

/// Dispatch on a schema value: only [`SCHEMA_ID`] routes to this
/// validator; every other value (including v2) refuses typed.
pub fn dispatch_schema(schema: &str) -> Result<(), String> {
    if schema == SCHEMA_ID {
        Ok(())
    } else {
        Err(format!(
            "schema mismatch: not '{SCHEMA_ID}' (offered value withheld)"
        ))
    }
}

/// Validate raw report bytes: budget, then parse, then
/// [`validate_workload_v3`]. Returns `Ok(())` only when the report
/// validates clean.
pub fn validate_bytes(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_REPORT_V3_BYTES {
        return Err(format!("report exceeds {MAX_REPORT_V3_BYTES} bytes"));
    }
    let value: Value = crate::strict_json::from_slice(bytes)
        .map_err(|_| format!("report is not valid JSON for schema '{SCHEMA_ID}'"))?;
    let findings = validate_workload_v3(&value);
    if findings.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "workload-report-v3 schema defects: {}",
            findings.len()
        ))
    }
}

/// Validates one workload-report-v3 value: the v3 schema const, the
/// REQUIRED closed `window` object, then the whole v2 subset through
/// the unmodified v2 validator. Fail-closed: any defect means the
/// report must not be evaluated as clean.
#[must_use]
pub fn validate_workload_v3(payload: &Value) -> Vec<V2Finding> {
    let Some(obj) = payload.as_object() else {
        return vec![V2Finding::NotAnObject];
    };
    if obj.get("schema").and_then(Value::as_str) != Some(SCHEMA_ID) {
        return vec![V2Finding::UnknownVersion];
    }
    let mut findings = Vec::new();
    // The v3 addition: a REQUIRED closed `window` object carrying the
    // capture-window state (no ambiguous v3-absent form).
    match obj.get("window") {
        None => findings.push(V2Finding::MissingKey {
            key: "window".to_string(),
        }),
        Some(window) => {
            let closed = window.as_object().is_some_and(|shape| {
                shape.len() == 1
                    && matches!(
                        shape.get("state").and_then(Value::as_str),
                        Some("complete" | "interrupted")
                    )
            });
            if !closed {
                findings.push(V2Finding::BadShape {
                    key: "window".to_string(),
                    expected: "{\"state\": \"complete\"|\"interrupted\"}".to_string(),
                });
            }
        }
    }
    // The v2 subset (window stripped, v2 const restored) goes to the
    // UNMODIFIED v2 validator — v3 adds no second core.
    let mut subset = payload.clone();
    if let Some(map) = subset.as_object_mut() {
        map.remove("window");
        map.insert(
            "schema".to_string(),
            Value::String(workload_v2::SCHEMA_ID.to_string()),
        );
    }
    findings.extend(workload_v2::validate_workload_v2(&subset));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_pin_matches_embedded_schema() {
        assert_eq!(schema_fnv1a_hex(), WORKLOAD_V3_SCHEMA_FNV1A);
        assert!(check_schema_drift(EMBEDDED_SCHEMA.as_bytes()).is_none());
        assert!(check_schema_drift(b"{tampered}").is_some());
    }

    #[test]
    fn dispatch_accepts_only_v3() {
        assert!(dispatch_schema(SCHEMA_ID).is_ok());
        assert!(dispatch_schema(workload_v2::SCHEMA_ID).is_err());
        assert!(dispatch_schema("kryprobe.event/v0").is_err());
    }
}
