// SPDX-License-Identifier: GPL-3.0-or-later
//! workload-report-v4 validator (v0.5.0 Phase 1, round-1 merge; the
//! lifecycle boundary declaration landed in round 2): a thin wrapper
//! over the frozen v3 core — never a fork of it.
//!
//! v4 is the v3 shape plus four REQUIRED closed per-row evidence
//! objects on every context row: `tfm_flags` (allocation-time
//! transform flags: known word — measured zero included — or
//! unknown with a named coverage reason, plus a FIPS-compliance
//! interpretation that is present-known only under a validated
//! bit), `setkey_presence` (per-transform setkey state),
//! `aead_lengths` (the three fexit-folded AEAD lenses — known sums
//! with genuine zero, partial sums with the exact unknown-event
//! count, or unknown with a named coverage reason) and
//! `key_length` (the scalar setkey length: known with tallies,
//! failed with the native errno, or unknown with a named
//! coverage reason). Validation strips all four objects, presents
//! the v3 subset (with the v3 schema const restored) to the v3
//! validator, then checks the evidence shapes. Findings reuse
//! [`V2Finding`] (positions and rule names only, never untrusted
//! input bytes). v2/v3 bytes and decoders are untouched.

use super::api_return_session_v1::{closed_shape, digits_shape, validate_readiness};
use super::workload_v2::V2Finding;
use kryprobe_core::kcrypto::{
    KeyLenUnknownReason, LenUnknownReason, SetkeyPresence, TfmUnknownReason,
};
use kryprobe_core::workload::MAX_REPORT_V2_BYTES;
use serde_json::{Map, Value};
use std::collections::HashMap;

/// The workload-report-v4 schema id: the dispatch const.
pub const SCHEMA_ID: &str = "kryprobe.workload-report.v4";

/// V5 carries a verified native ahash/final readiness receipt explicitly.
pub const FINAL_SCHEMA_ID: &str = "kryprobe.workload-report.v5";

/// The v4 schema bytes compiled into this crate.
const EMBEDDED_SCHEMA: &str = include_str!("../../../../schemas/workload-report-v4.schema.json");

/// Freeze pin (FNV-1a 64 hex) over the v4 schema bytes: any schema
/// edit must update this pin deliberately.
pub const WORKLOAD_V4_SCHEMA_FNV1A: &str = "b3ae8c605f274863";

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
    let value: Value = crate::strict_json::from_slice(bytes)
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

/// Whether one wire `(family, op)` can appear in a
/// lifecycle-boundary row: skcipher (1) / AEAD (2)
/// encrypt (3) / decrypt (4) requests only (tier-2 U1; twinned
/// with the assembly check and the `kryprobe-abi` KAGG words).
fn lifecycle_capable(family: u64, op: u64) -> bool {
    matches!(family, 1 | 2) && matches!(op, 3 | 4)
}

/// Resolved `(family, op)` of one context row: the inline `native`
/// object, or the dictionary entry its `native_ref` names.
/// `None` when unresolvable (the v3 subset reports that below).
fn native_family_op(row: &Value, dictionary: &HashMap<&str, (u64, u64)>) -> Option<(u64, u64)> {
    match (row.get("native"), row.get("native_ref")) {
        (Some(native), None) => Some((
            native.get("family").and_then(Value::as_u64)?,
            native.get("op").and_then(Value::as_u64)?,
        )),
        (None, Some(Value::String(id))) => dictionary.get(id.as_str()).copied(),
        _ => None,
    }
}

fn bad_shape(key: &str, expected: &str) -> V2Finding {
    V2Finding::BadShape {
        key: key.to_string(),
        expected: expected.to_string(),
    }
}

/// Defensive interval wall read for the v4 cross-checks (`None`
/// when malformed — the delegated subset reports that defect, so
/// the cross-check simply skips instead of cascading).
fn interval_digits(obj: &Map<String, Value>, key: &str) -> Option<u64> {
    let text = obj.get("interval")?.get(key)?.as_str()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok()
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

/// Whether a value is a digit string (u64 magnitude spelling).
fn is_digit_string(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Wire family code of AEAD rows (`KFAM_AEAD`).
const KFAM_AEAD: u64 = 2;

/// A digit string above zero: a known key length needs a successful
/// setkey, and a failed state needs an attempt.
fn is_positive_count(value: &Value) -> bool {
    is_digit_string(value) && value.as_str().is_some_and(|s| s.bytes().any(|b| b != b'0'))
}

/// Whether any lens claims an observed length.
fn lens_observed(lengths: &Value) -> bool {
    ["assoclen", "cryptlen", "authsize"]
        .iter()
        .any(|lens| lengths[*lens]["state"] == "known" || lengths[*lens]["state"] == "partial")
}

/// One AEAD lens object shape (closed; see schema).
fn lens_shape_ok(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    match obj.get("state").and_then(Value::as_str) {
        Some("known") => obj.len() == 2 && obj.get("bytes").is_some_and(is_digit_string),
        Some("partial") => {
            obj.len() == 4
                && obj.get("bytes").is_some_and(is_digit_string)
                && obj.get("unknown_events").is_some_and(is_digit_string)
                && obj
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|r| LenUnknownReason::from_wire_name(r).is_some())
        }
        Some("unknown") => {
            obj.len() == 2
                && obj
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|r| LenUnknownReason::from_wire_name(r).is_some())
        }
        _ => false,
    }
}

/// One `aead_lengths` evidence object shape (closed): exactly the
/// three lenses.
fn aead_lengths_shape_ok(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    obj.len() == 3
        && obj.get("assoclen").is_some_and(lens_shape_ok)
        && obj.get("cryptlen").is_some_and(lens_shape_ok)
        && obj.get("authsize").is_some_and(lens_shape_ok)
}

/// One `key_length` evidence object shape (closed; see schema).
fn key_length_shape_ok(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    match obj.get("state").and_then(Value::as_str) {
        Some("known") => {
            obj.len() == 4
                && obj
                    .get("length")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n <= u64::from(u32::MAX))
                && obj.get("successes").is_some_and(is_positive_count)
                && obj.get("failures").is_some_and(is_digit_string)
        }
        Some("failed") => {
            obj.len() == 3
                && obj
                    .get("errno")
                    .and_then(Value::as_i64)
                    .is_some_and(|n| n != 0 && i32::try_from(n).is_ok())
                && obj.get("attempts").is_some_and(is_positive_count)
        }
        Some("unknown") => {
            obj.len() == 2
                && obj
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|r| KeyLenUnknownReason::from_wire_name(r).is_some())
        }
        _ => false,
    }
}

/// Validates one workload-report-v4 value: the v4 schema const,
/// the tier-2 U1 profile/boundary coherence and lifecycle-row
/// operation restriction, the REQUIRED closed per-row evidence
/// objects, the window/readiness shapes plus their correlation (a
/// no-live failure receipt refuses `window.state=complete`), then
/// the whole v3 subset (evidence stripped, v3 const restored)
/// through the v3 validator. Fail-closed.
#[must_use]
pub fn validate_workload_v4(payload: &Value) -> Vec<V2Finding> {
    validate_workload_shape(payload, false)
}

/// Same measurement structure as v4, but a mandatory final-route receipt.
pub fn validate_workload_v5(payload: &Value) -> Vec<V2Finding> {
    validate_workload_shape(payload, true)
}

fn validate_workload_shape(payload: &Value, final_route: bool) -> Vec<V2Finding> {
    let Some(obj) = payload.as_object() else {
        return vec![V2Finding::NotAnObject];
    };
    if obj.get("schema").and_then(Value::as_str)
        != Some(if final_route {
            FINAL_SCHEMA_ID
        } else {
            SCHEMA_ID
        })
    {
        return vec![V2Finding::UnknownVersion];
    }
    let mut findings = Vec::new();
    if final_route && obj.get("boundary").and_then(Value::as_str) != Some("api_return") {
        findings.push(bad_shape("boundary", "api_return on final-route readiness"));
    }
    if final_route && !obj.get("readiness").is_some_and(Value::is_object) {
        findings.push(bad_shape("readiness", "final-route receipt"));
    }
    // Boundary declaration (v0.5.0 round 2): v4 declares exactly
    // `api_return` (the v3 subset boundary) or `lifecycle` (the
    // lifecycle-backed path). A present-but-undeclared string word
    // refuses here; a missing/non-string boundary is the v3
    // subset's finding below (single report).
    if let Some(word) = obj.get("boundary").and_then(Value::as_str)
        && !matches!(word, "api_return" | "lifecycle")
    {
        findings.push(bad_shape("boundary", "\"api_return\"|\"lifecycle\""));
    }
    // Tier-2 U1 coherence: profile pairs with boundary exactly
    // (`api-returns`↔`api_return`, `request-lifecycle`↔
    // `lifecycle`) — API-return counts must never replay as
    // lifecycle evidence under a relabeled boundary. Only a
    // declared boundary word and a string profile participate;
    // missing/mistyped fields stay the v3 subset's finding below.
    let boundary_word = obj.get("boundary").and_then(Value::as_str);
    match (boundary_word, obj.get("profile").and_then(Value::as_str)) {
        (Some("lifecycle"), Some(profile)) if profile != "request-lifecycle" => {
            findings.push(bad_shape("profile", "\"request-lifecycle\""));
        }
        (Some("api_return"), Some(profile)) if profile != "api-returns" => {
            findings.push(bad_shape("profile", "\"api-returns\""));
        }
        _ => {}
    }
    // Tier-2 U1 operation restriction: under the lifecycle
    // boundary every row's resolved native identity must be a
    // skcipher/AEAD request (the only records that sensor
    // produces). API-return-only operations (RNG reset, alloc,
    // hash chain, akcipher) refuse — inline or via dictionary
    // reference alike. Unresolvable rows stay the v3 finding.
    let mut dictionary: HashMap<&str, (u64, u64)> = HashMap::new();
    if let Some(entries) = obj.get("dictionary").and_then(Value::as_array) {
        for entry in entries {
            if let (Some(id), Some(family), Some(op)) = (
                entry.get("dict_id").and_then(Value::as_str),
                entry.get("family").and_then(Value::as_u64),
                entry.get("op").and_then(Value::as_u64),
            ) {
                dictionary.insert(id, (family, op));
            }
        }
    }
    if boundary_word == Some("lifecycle")
        && let Some(contexts) = obj.get("contexts").and_then(Value::as_array)
    {
        for (index, row) in contexts.iter().enumerate() {
            if let Some((family, op)) = native_family_op(row, &dictionary)
                && !lifecycle_capable(family, op)
            {
                findings.push(bad_shape(
                    &format!("contexts[{index}].native"),
                    "lifecycle-capable skcipher/aead request (family,op)",
                ));
            }
        }
    }
    if let Some(contexts) = obj.get("contexts").and_then(Value::as_array) {
        for (index, row) in contexts.iter().enumerate() {
            let flags_key = format!("contexts[{index}].tfm_flags");
            let setkey_key = format!("contexts[{index}].setkey_presence");
            let lens_key = format!("contexts[{index}].aead_lengths");
            let keylen_key = format!("contexts[{index}].key_length");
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
            match row.get("aead_lengths") {
                None => findings.push(V2Finding::MissingKey { key: lens_key }),
                Some(shape) if !aead_lengths_shape_ok(shape) => {
                    findings.push(bad_shape(
                        &lens_key,
                        "{\"assoclen\":lens,\"cryptlen\":lens,\"authsize\":lens}",
                    ));
                }
                Some(lengths)
                    if lens_observed(lengths)
                        && native_family_op(row, &dictionary)
                            .is_some_and(|(family, _)| family != KFAM_AEAD) =>
                {
                    findings.push(V2Finding::InvalidCombination {
                        detail: format!("{lens_key}: AEAD lengths on a row that is not AEAD"),
                    });
                }
                Some(_) => {}
            }
            match row.get("key_length") {
                None => findings.push(V2Finding::MissingKey { key: keylen_key }),
                Some(shape) if !key_length_shape_ok(shape) => {
                    findings.push(bad_shape(
                        &keylen_key,
                        "{\"state\":\"known\",\"length\":uint32,\"successes\":digits,\"failures\":digits}|{\"state\":\"failed\",\"errno\":int32,\"attempts\":digits}|{\"state\":\"unknown\",\"reason\":enum}",
                    ));
                }
                Some(_) => {}
            }
        }
    }
    // P2C window details: v4 requires the full window (state plus
    // requested/actual durations plus stop reason) — a closed shape
    // validated here, then thinned to the state-only v3 shape for
    // the delegated check below. Legacy state-only v4 bytes refuse
    // here (v4 is not frozen — only v2/v3 bytes are). Coherence: an
    // interrupted window needs a stop reason, a complete
    // full-length window needs none, and the actual duration equals
    // the report interval length by construction. The readiness↔
    // window correlation runs after the readiness block below (a
    // no-live failure receipt refuses `window.state=complete`).
    let mut window_complete = false;
    if let Some(window) = obj.get("window").and_then(Value::as_object) {
        closed_shape(
            window,
            &[
                "state",
                "requested_duration_ns",
                "actual_duration_ns",
                "stop_reason",
            ],
            &[],
            "window",
            &mut findings,
        );
        let state = window.get("state").and_then(Value::as_str);
        window_complete = state == Some("complete");
        let requested = match window.get("requested_duration_ns") {
            None | Some(Value::Null) => None,
            Some(_) => digits_shape(
                window.get("requested_duration_ns"),
                "window.requested_duration_ns",
                &mut findings,
            ),
        };
        let actual = digits_shape(
            window.get("actual_duration_ns"),
            "window.actual_duration_ns",
            &mut findings,
        );
        if window_complete
            && let (Some(actual), Some(requested)) = (actual, requested)
            && actual < requested
        {
            findings.push(V2Finding::InvalidCombination {
                detail: "complete window shorter than requested".to_string(),
            });
        }
        let stopped = match window.get("stop_reason") {
            None | Some(Value::Null) => Some(false),
            Some(Value::String(text)) if !text.is_empty() && text.len() <= 256 => Some(true),
            Some(_) => {
                findings.push(bad_shape("window.stop_reason", "bounded string or null"));
                None
            }
        };
        match (state, stopped) {
            (Some("interrupted"), Some(true)) | (Some("complete"), Some(false)) => {}
            (Some("interrupted"), _) => findings.push(V2Finding::InvalidCombination {
                detail: "interrupted window without a stop reason".to_string(),
            }),
            (Some("complete"), _) => findings.push(V2Finding::InvalidCombination {
                detail: "complete window with a stop reason".to_string(),
            }),
            _ => {}
        }
        if let (Some(actual), Some(start), Some(end)) = (
            actual,
            interval_digits(obj, "start_ns"),
            interval_digits(obj, "end_ns"),
        ) && end >= start
            && actual != end - start
        {
            findings.push(V2Finding::InvalidCombination {
                detail: "window actual duration differs from the interval length".to_string(),
            });
        }
    }
    // P2C readiness carry-over: the same receipt session/v1 carries,
    // validated by the shared helper so the two surfaces cannot
    // drift. `readiness` and `pre_live_count` pair — both present
    // (gated) or both absent (ungated legacy v4) — and a live
    // declaration starts the measurement interval.
    let readiness_present = obj.get("readiness").is_some();
    let prelive_present = obj.get("pre_live_count").is_some();
    if readiness_present != prelive_present {
        findings.push(V2Finding::InvalidCombination {
            detail: "readiness and pre_live_count pair: both or neither".to_string(),
        });
    }
    if let Some(readiness) = obj.get("readiness").and_then(Value::as_object) {
        let facts = validate_readiness(
            readiness,
            &mut findings,
            if final_route { "final" } else { "digest" },
        );
        if facts.live_declared
            && let (Some(start), Some(live)) = (interval_digits(obj, "start_ns"), facts.live_since)
            && start != live
        {
            findings.push(V2Finding::InvalidCombination {
                detail: "measurement interval start differs from live_since".to_string(),
            });
        }
        // Readiness↔window correlation (P2BC fix1): a `complete`
        // window claims a full-length run, so a no-live failure
        // receipt refuses it — each refusal signal independently
        // (`live_since_ns` absent and/or `failure_reason` present).
        // The R4 leg pairs the receipt with `interrupted` plus the
        // failure stop reason instead. Ungated v4 (no receipt)
        // keeps `complete`.
        if window_complete {
            if !facts.live_declared {
                findings.push(V2Finding::InvalidCombination {
                    detail: "complete window without a live declaration".to_string(),
                });
            }
            if facts.failure_present {
                findings.push(V2Finding::InvalidCombination {
                    detail: "complete window with a failure reason".to_string(),
                });
            }
        }
    } else if readiness_present {
        findings.push(bad_shape("readiness", "object"));
    }
    if prelive_present {
        let count = digits_shape(obj.get("pre_live_count"), "pre_live_count", &mut findings);
        let live = obj
            .get("readiness")
            .is_some_and(|r| r["live_since_ns"].is_string());
        if live && count == Some(0) {
            findings.push(V2Finding::InvalidCombination {
                detail: "live declaration without pre-live canary rows".to_string(),
            });
        }
    }
    // The v3 subset (evidence stripped, window thinned to state-only,
    // readiness/pre-live stripped, v3 const restored).
    let mut subset = payload.clone();
    if let Some(map) = subset.as_object_mut() {
        if let Some(contexts) = map.get_mut("contexts").and_then(Value::as_array_mut) {
            for row in contexts {
                if let Some(row_obj) = row.as_object_mut() {
                    row_obj.remove("tfm_flags");
                    row_obj.remove("setkey_presence");
                    row_obj.remove("aead_lengths");
                    row_obj.remove("key_length");
                }
            }
        }
        if let Some(window) = map.get_mut("window").and_then(Value::as_object_mut) {
            window.remove("requested_duration_ns");
            window.remove("actual_duration_ns");
            window.remove("stop_reason");
        }
        map.remove("readiness");
        map.remove("pre_live_count");
        map.insert(
            "schema".to_string(),
            Value::String(super::workload_v3::SCHEMA_ID.to_string()),
        );
        // The lifecycle boundary word maps onto the v3 subset's
        // api-return boundary for the delegated check (the word
        // itself was validated above); anything else passes
        // through untouched and fails there or above.
        if map.get("boundary").and_then(Value::as_str) == Some("lifecycle") {
            map.insert(
                "boundary".to_string(),
                Value::String("api_return".to_string()),
            );
        }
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
