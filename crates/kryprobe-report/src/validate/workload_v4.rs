// SPDX-License-Identifier: GPL-3.0-or-later
//! workload-report-v4 validator (v0.5.0 Phase 1, Task A): a thin
//! wrapper over the frozen v3 core — never a fork of it.
//!
//! v4 is the v3 shape plus two REQUIRED closed per-row evidence
//! objects on every context row: `tfm_flags` (allocation-time
//! transform flags: known word — measured zero included — or
//! unknown with a named coverage reason, plus a FIPS-compliance
//! interpretation that is present-known only under a validated
//! bit) and `setkey_presence` (per-transform setkey state).
//! Validation strips both objects, presents the v3 subset (with
//! the v3 schema const restored) to the v3 validator, then checks
//! the evidence shapes. Findings reuse [`V2Finding`] (positions
//! and rule names only, never untrusted input bytes). v2/v3 bytes
//! and decoders are untouched.

use super::workload_v2::V2Finding;
use kryprobe_core::kcrypto::{SetkeyPresence, TfmUnknownReason};
use kryprobe_core::workload::MAX_REPORT_V2_BYTES;
use serde_json::Value;

/// The workload-report-v4 schema id: the dispatch const.
pub const SCHEMA_ID: &str = "kryprobe.workload-report.v4";

/// The v4 schema bytes compiled into this crate.
const EMBEDDED_SCHEMA: &str = include_str!("../../../../schemas/workload-report-v4.schema.json");

/// Freeze pin (FNV-1a 64 hex) over the v4 schema bytes: any schema
/// edit must update this pin deliberately.
pub const WORKLOAD_V4_SCHEMA_FNV1A: &str = "963e05777d9cb7c4";

/// FNV-1a 64 over bytes (drift detection, not security).
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Hex hash of the compiled-in v4 schema (the freeze pin).
#[must_use]
pub fn schema_fnv1a_hex() -> String {
    format!("{:016x}", fnv1a64(EMBEDDED_SCHEMA.as_bytes()))
}

/// Drift check of on-disk schema bytes against the freeze pin.
#[must_use]
pub fn check_schema_drift(schema_disk_bytes: &[u8]) -> Option<V2Finding> {
    let actual = format!("{:016x}", fnv1a64(schema_disk_bytes));
    if actual == WORKLOAD_V4_SCHEMA_FNV1A {
        None
    } else {
        Some(V2Finding::SchemaDrift {
            expected: WORKLOAD_V4_SCHEMA_FNV1A.to_string(),
            actual,
        })
    }
}

/// Dispatch on a schema value: only [`SCHEMA_ID`] routes here.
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
/// [`validate_workload_v4`].
pub fn validate_bytes(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_REPORT_V2_BYTES {
        return Err(format!("report exceeds {MAX_REPORT_V2_BYTES} bytes"));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| format!("report is not valid JSON for schema '{SCHEMA_ID}'"))?;
    let findings = validate_workload_v4(&value);
    if findings.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "workload-report-v4 schema defects: {}",
            findings.len()
        ))
    }
}

fn bad_shape(key: &str, expected: &str) -> V2Finding {
    V2Finding::BadShape {
        key: key.to_string(),
        expected: expected.to_string(),
    }
}

/// One `tfm_flags` evidence object shape (closed; see schema).
fn tfm_flags_shape_ok(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    match obj.get("state").and_then(Value::as_str) {
        Some("known") => {
            if obj.len() != 3 {
                return false;
            }
            let flags_ok = obj
                .get("flags")
                .and_then(Value::as_u64)
                .is_some_and(|n| n <= u64::from(u32::MAX));
            let fips_ok = match obj.get("fips_compliance") {
                Some(fips) => {
                    let Some(fobj) = fips.as_object() else {
                        return false;
                    };
                    match fobj.get("state").and_then(Value::as_str) {
                        Some("known") => {
                            fobj.len() == 2 && fobj.get("value").is_some_and(Value::is_boolean)
                        }
                        Some("unknown") => fobj.len() == 1,
                        _ => false,
                    }
                }
                None => false,
            };
            flags_ok && fips_ok
        }
        Some("unknown") => {
            obj.len() == 2
                && obj
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|r| TfmUnknownReason::from_wire_name(r).is_some())
        }
        _ => false,
    }
}

/// One `setkey_presence` evidence object shape (closed).
fn setkey_shape_ok(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    obj.len() == 1
        && obj
            .get("state")
            .and_then(Value::as_str)
            .is_some_and(|s| SetkeyPresence::from_wire_name(s).is_some())
}

/// Validates one workload-report-v4 value: the v4 schema const,
/// the REQUIRED closed per-row evidence objects, then the whole
/// v3 subset (evidence stripped, v3 const restored) through the
/// v3 validator. Fail-closed.
#[must_use]
pub fn validate_workload_v4(payload: &Value) -> Vec<V2Finding> {
    let Some(obj) = payload.as_object() else {
        return vec![V2Finding::NotAnObject];
    };
    if obj.get("schema").and_then(Value::as_str) != Some(SCHEMA_ID) {
        return vec![V2Finding::UnknownVersion];
    }
    let mut findings = Vec::new();
    if let Some(contexts) = obj.get("contexts").and_then(Value::as_array) {
        for (index, row) in contexts.iter().enumerate() {
            let flags_key = format!("contexts[{index}].tfm_flags");
            let setkey_key = format!("contexts[{index}].setkey_presence");
            match row.get("tfm_flags") {
                None => findings.push(V2Finding::MissingKey { key: flags_key }),
                Some(shape) if !tfm_flags_shape_ok(shape) => {
                    findings.push(bad_shape(
                        &flags_key,
                        "{\"state\":\"known\",\"flags\":uint32,\"fips_compliance\":{known|unknown}}|{\"state\":\"unknown\",\"reason\":enum}",
                    ));
                }
                Some(_) => {}
            }
            match row.get("setkey_presence") {
                None => findings.push(V2Finding::MissingKey { key: setkey_key }),
                Some(shape) if !setkey_shape_ok(shape) => {
                    findings.push(bad_shape(&setkey_key, "{\"state\":enum}"));
                }
                Some(_) => {}
            }
        }
    }
    // The v3 subset (evidence stripped, v3 const restored).
    let mut subset = payload.clone();
    if let Some(map) = subset.as_object_mut() {
        if let Some(contexts) = map.get_mut("contexts").and_then(Value::as_array_mut) {
            for row in contexts {
                if let Some(row_obj) = row.as_object_mut() {
                    row_obj.remove("tfm_flags");
                    row_obj.remove("setkey_presence");
                }
            }
        }
        map.insert(
            "schema".to_string(),
            Value::String(super::workload_v3::SCHEMA_ID.to_string()),
        );
    }
    findings.extend(super::workload_v3::validate_workload_v3(&subset));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_pin_matches_embedded_schema() {
        assert_eq!(schema_fnv1a_hex(), WORKLOAD_V4_SCHEMA_FNV1A);
        assert!(check_schema_drift(EMBEDDED_SCHEMA.as_bytes()).is_none());
        assert!(check_schema_drift(b"{tampered}").is_some());
    }

    #[test]
    fn dispatch_accepts_only_v4() {
        assert!(dispatch_schema(SCHEMA_ID).is_ok());
        assert!(dispatch_schema(super::super::workload_v3::SCHEMA_ID).is_err());
        assert!(dispatch_schema("kryprobe.event/v0").is_err());
    }
}
