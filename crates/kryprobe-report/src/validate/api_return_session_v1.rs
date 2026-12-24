// SPDX-License-Identifier: GPL-3.0-or-later
//! `kryprobe.api-return-session/v1` validator + typed model
//! (v0.5.0 Task G1): the raw API-return session stream carrying
//! `pre_live` rows (before the counted canary declared live)
//! alongside measured rows, the readiness receipt, and the
//! terminal receipt.
//!
//! Pre-live rows are retained verbatim and excluded from every
//! measurement aggregate ([`ApiReturnSession::measured_calls`],
//! [`ApiReturnSession::measured_rows`]): they never enter policy
//! absence claims or completeness totals. Measured rows exist
//! only under a live declaration, and phase is coherent with
//! `live_since_ns` (a measured row before it, or a pre-live row
//! at/after it, refuses). This stream never routes through
//! workload-report or event-v0 dispatch; historical v2/v3/event-v0
//! bytes and decoders are untouched. Findings reuse [`V2Finding`]
//! (positions and rule names only, never untrusted input bytes).

use super::workload_v2::V2Finding;
use kryprobe_core::workload::{ExecutionKind, SnapshotConsistency};
use serde_json::{Map, Value};

/// The api-return-session-v1 schema id: the dispatch const.
pub const SCHEMA_ID: &str = "kryprobe.api-return-session/v1";

/// Final-route receipt. It cannot be encoded as digest-only session/v1.
pub const FINAL_SCHEMA_ID: &str = "kryprobe.api-return-session/v2";

/// The v1 schema bytes compiled into this crate.
const EMBEDDED_SCHEMA: &str = include_str!("../../../../schemas/api-return-session-v1.schema.json");

/// Freeze pin (FNV-1a 64 hex) over the v1 schema bytes: any schema
/// edit must update this pin deliberately.
pub const API_RETURN_SESSION_V1_SCHEMA_FNV1A: &str = "6d9021440dffb790";

/// Maximum accepted document bytes (raw rows are individual
/// observations; the budget stays far above the 1 MiB workload
/// budget without admitting unbounded documents).
pub const MAX_API_RETURN_SESSION_BYTES: usize = 64 << 20;

/// FNV-1a 64 over bytes (drift detection, not security).
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Hex hash of the compiled-in v1 schema (the freeze pin).
#[must_use]
pub fn api_return_session_schema_fnv1a_hex() -> String {
    format!("{:016x}", fnv1a64(EMBEDDED_SCHEMA.as_bytes()))
}

/// Drift check of on-disk schema bytes against the freeze pin.
#[must_use]
pub fn check_api_return_session_schema_drift(schema_disk_bytes: &[u8]) -> Option<V2Finding> {
    let actual = format!("{:016x}", fnv1a64(schema_disk_bytes));
    if actual == API_RETURN_SESSION_V1_SCHEMA_FNV1A {
        None
    } else {
        Some(V2Finding::SchemaDrift {
            expected: API_RETURN_SESSION_V1_SCHEMA_FNV1A.to_string(),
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

/// Validate raw document bytes: budget, then parse, then
/// [`validate_api_return_session`]. Diagnostics carry counts and
/// static rules only, never input bytes.
pub fn validate_bytes(bytes: &[u8]) -> Result<(), String> {
    read_validated(bytes, false).map(|_| ())
}

/// Parse bounded input only once and choose the operation by its version,
/// never from an untrusted readiness claim.
fn read_validated(bytes: &[u8], allow_final: bool) -> Result<Value, String> {
    if bytes.len() > MAX_API_RETURN_SESSION_BYTES {
        return Err(format!(
            "api-return session exceeds {MAX_API_RETURN_SESSION_BYTES} bytes"
        ));
    }
    let value: Value = crate::strict_json::from_slice(bytes)
        .map_err(|_| format!("document is not valid JSON for schema '{SCHEMA_ID}'"))?;
    let final_route =
        allow_final && value.get("schema").and_then(Value::as_str) == Some(FINAL_SCHEMA_ID);
    let findings = validate_session_shape(&value, final_route);
    if findings.is_empty() {
        Ok(value)
    } else {
        let version = if final_route { "v2" } else { "v1" };
        Err(format!(
            "api-return-session-{version} schema defects: {}",
            findings.len()
        ))
    }
}

/// Row classification against the readiness boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RowPhase {
    /// Observed before `live_since` (or with no live declaration):
    /// retained, never aggregated.
    PreLive,
    /// Observed at/after `live_since`: measurement population.
    Measured,
}

impl RowPhase {
    /// Stable wire spelling.
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::PreLive => "pre_live",
            Self::Measured => "measured",
        }
    }

    /// Parse a wire spelling; anything else refuses (`None`).
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        Some(match name {
            "pre_live" => Self::PreLive,
            "measured" => Self::Measured,
            _ => return None,
        })
    }
}

/// Per-hook attach coverage carried by the readiness receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttachCoverage {
    /// Every required hook attached.
    Complete,
    /// Some required hooks missing (named by the failure reason
    /// when no live declaration follows).
    Partial,
    /// Attach coverage itself is unavailable; like partial, it
    /// can only pair with a failure reason, never with live.
    Unavailable,
}

impl AttachCoverage {
    /// Stable wire spelling.
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
        }
    }

    /// Parse a wire spelling; anything else refuses (`None`).
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        Some(match name {
            "complete" => Self::Complete,
            "partial" => Self::Partial,
            "unavailable" => Self::Unavailable,
            _ => return None,
        })
    }
}

/// Terminal receipt state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApiTerminalState {
    /// Window ran to completion (no stop reason).
    Complete,
    /// SIGINT cut the window short.
    Interrupted,
    /// Capture failed terminally.
    Failed,
}

impl ApiTerminalState {
    /// Stable wire spelling.
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Interrupted => "interrupted",
            Self::Failed => "failed",
        }
    }

    /// Parse a wire spelling; anything else refuses (`None`).
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        Some(match name {
            "complete" => Self::Complete,
            "interrupted" => Self::Interrupted,
            "failed" => Self::Failed,
            _ => return None,
        })
    }
}

/// One raw API-return observation row with its phase verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiReturnRow {
    /// Phase against the readiness boundary.
    pub phase: RowPhase,
    /// Observation timestamp (monotonic-boot ns).
    pub ts_ns: u64,
    /// `kh_of` row hash over the full native row.
    pub kh: u64,
    /// Algorithm family numerics (`KAgg.fam`).
    pub family: u8,
    /// Operation numerics (`KAgg.op`).
    pub op: u8,
    /// Result class numerics (`KAgg.res`).
    pub result: u8,
    /// Execution-context numerics (`KAgg.ctx`).
    pub context: u8,
    /// Verbatim algorithm name (`cra_name`).
    pub algorithm: String,
    /// Verbatim driver name, or `None` when explicitly unavailable.
    pub driver: Option<String>,
    /// Event-time cgroup id (0 = unreadable population).
    pub cgroup_id: u64,
    /// Event-time thread-group id.
    pub tgid: u32,
    /// Event-time uid (low 32).
    pub uid: u32,
    /// Process lifetime discriminator (0 = unreadable).
    pub start_ns: u64,
    /// Observed execution kind.
    pub execution_kind: ExecutionKind,
    /// Folded call count for this row (≥ 1).
    pub calls: u64,
}

/// Readiness receipt: the counted-canary verdict (exactly 32
/// `ahash`/`digest`/`sha256` rows gate `live_since_ns`).
///
/// The SAME typed receipt rides workload-report v4 (`readiness`):
/// the v4 validator reuses [`validate_readiness`] and the v4 codec
/// reuses [`readiness_to_value`]/[`readiness_from_value`], so the
/// two surfaces cannot drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessReceipt {
    /// Canary rows observed by ingestion.
    pub canary_seen: u64,
    /// Canary rows required (frozen at 32).
    pub canary_expected: u32,
    /// Counted family word (frozen `"ahash"`).
    pub counted_family: String,
    /// Counted operation word (v1 `"digest"`; v2 `"final"`).
    pub counted_op: String,
    /// Counted algorithm word (frozen `"sha256"`).
    pub counted_algorithm: String,
    /// Per-hook attach coverage.
    pub attach_coverage: AttachCoverage,
    /// Monotonic live declaration; `None` until the canary gates.
    /// `Some` only with complete attach coverage: partial or
    /// unavailable coverage pairs with `failure_reason` instead.
    pub live_since_ns: Option<u64>,
    /// Explicit incomplete reason; present exactly when
    /// `live_since_ns` is absent.
    pub failure_reason: Option<String>,
    /// Distinct foreign-attributed non-ok counted-set row hashes at
    /// the decision (F2 evidence, always present; foreign-only
    /// errors never veto and leave `failure_reason` null).
    pub foreign_error_rows: u64,
    /// Summed counted-set aggregate calls at the decision (F10
    /// window evidence: a live receipt carries `failure_reason`
    /// null, so without the decision tally a live verdict would be
    /// a bare assertion no terminal counter can reconstruct).
    pub driven_agg_calls: u64,
    /// Summed counted-set who calls at the decision (F10).
    pub driven_who_calls: u64,
    /// KTOT-vs-sum gap at the decision (F10; `None` when the
    /// non-atomic walks skewed and no gap value exists).
    pub ktot_gap: Option<u64>,
    /// Capture-process thread-group id the verdict scoped to (P2D
    /// provenance: canary rows match `phase == pre_live` with this
    /// tgid — on a live session those are exactly the canary's own
    /// window traffic, since any other own-tgid shape refuses R5b).
    pub capture_tgid: u32,
}

/// Terminal receipt: how the session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiSessionTerminal {
    /// Terminal state.
    pub state: ApiTerminalState,
    /// Stop reason (`Some` exactly for interrupted/failed).
    pub stop_reason: Option<String>,
    /// Session end timestamp (monotonic-boot ns).
    pub ended_ns: u64,
}

/// The typed api-return session: envelope, measurement interval,
/// readiness receipt, classified rows, terminal receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiReturnSession {
    /// Session id (32 lowercase hex chars).
    pub session_id: String,
    /// Execution-kernel identity (non-empty, within 128 bytes).
    pub kernel_identity: String,
    /// Declared measurement interval start (inclusive,
    /// monotonic-boot ns; equals `live_since_ns` when live).
    pub interval_start_ns: u64,
    /// Declared measurement interval end (inclusive).
    pub interval_end_ns: u64,
    /// Fence consistency qualifying the interval.
    pub consistency: SnapshotConsistency,
    /// Counted-canary readiness receipt.
    pub readiness: ReadinessReceipt,
    /// Individual rows with phase verdicts (pre-live retained).
    pub rows: Vec<ApiReturnRow>,
    /// Terminal receipt.
    pub terminal: ApiSessionTerminal,
}

impl ApiReturnSession {
    /// Pre-live rows (retained, excluded from every aggregate).
    pub fn pre_live_rows(&self) -> impl Iterator<Item = &ApiReturnRow> {
        self.rows.iter().filter(|r| r.phase == RowPhase::PreLive)
    }

    /// Number of retained pre-live rows.
    #[must_use]
    pub fn pre_live_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| r.phase == RowPhase::PreLive)
            .count()
    }

    /// Measured rows (the measurement population only).
    pub fn measured_rows(&self) -> Vec<&ApiReturnRow> {
        self.rows
            .iter()
            .filter(|r| r.phase == RowPhase::Measured)
            .collect()
    }

    /// Summed measured calls. Pre-live calls never enter this
    /// total, policy absence claims, or completeness totals.
    #[must_use]
    pub fn measured_calls(&self) -> u64 {
        self.rows
            .iter()
            .filter(|r| r.phase == RowPhase::Measured)
            .fold(0u64, |acc, r| acc.saturating_add(r.calls))
    }

    /// Encode to stored bytes (validated before encoding; the
    /// encoding validates clean or refuses statically).
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, String> {
        let bytes = serde_json::to_vec(&self.to_value())
            .map_err(|_| format!("session does not encode for schema '{SCHEMA_ID}'"))?;
        read_validated(&bytes, true)?;
        Ok(bytes)
    }

    /// Decode stored bytes (validated first; refusals are static
    /// counts/rules, never input bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let value = read_validated(bytes, true)?;
        Self::from_value(&value)
    }

    fn to_value(&self) -> Value {
        let mut value = serde_json::json!({
            "schema": if self.readiness.counted_op == "final" { FINAL_SCHEMA_ID } else { SCHEMA_ID },
            "session": {
                "session_id": self.session_id,
                "kernel_identity": self.kernel_identity,
            },
            "interval": {
                "start_ns": self.interval_start_ns.to_string(),
                "end_ns": self.interval_end_ns.to_string(),
                "consistency": consistency_word(self.consistency),
                "clock": "monotonic_boot",
            },
            "readiness": readiness_to_value(&self.readiness),
            "rows": [],
            "terminal": {
                "state": self.terminal.state.wire_name(),
                "stop_reason": self.terminal.stop_reason,
                "ended_ns": self.terminal.ended_ns.to_string(),
            },
        });
        // Inserting the completed array moves its row objects. Embedding a
        // Vec<Value> expression inside json! would serialize it into another
        // in-memory tree before the first one can be dropped.
        value["rows"] = Value::Array(self.rows.iter().map(row_to_value).collect());
        value
    }

    fn from_value(value: &Value) -> Result<Self, String> {
        // Precondition: validate_api_return_session was clean.
        let refuse = || format!("document does not decode for schema '{SCHEMA_ID}'");
        let obj = value.as_object().ok_or_else(refuse)?;
        let session = obj
            .get("session")
            .and_then(Value::as_object)
            .ok_or_else(refuse)?;
        let interval = obj
            .get("interval")
            .and_then(Value::as_object)
            .ok_or_else(refuse)?;
        let readiness = obj
            .get("readiness")
            .and_then(Value::as_object)
            .ok_or_else(refuse)?;
        let terminal = obj
            .get("terminal")
            .and_then(Value::as_object)
            .ok_or_else(refuse)?;
        let mut rows = Vec::new();
        for row in obj
            .get("rows")
            .and_then(Value::as_array)
            .ok_or_else(refuse)?
        {
            rows.push(row_from_value(row).ok_or_else(refuse)?);
        }
        let decoded = Self {
            session_id: session
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(refuse)?
                .to_string(),
            kernel_identity: session
                .get("kernel_identity")
                .and_then(Value::as_str)
                .ok_or_else(refuse)?
                .to_string(),
            interval_start_ns: digits_u64(interval.get("start_ns")).ok_or_else(refuse)?,
            interval_end_ns: digits_u64(interval.get("end_ns")).ok_or_else(refuse)?,
            consistency: match interval.get("consistency").and_then(Value::as_str) {
                Some("quiescent") => SnapshotConsistency::Quiescent,
                Some("unproven") => SnapshotConsistency::Unproven,
                _ => return Err(refuse()),
            },
            readiness: readiness_from_value(readiness).ok_or_else(refuse)?,
            rows,
            terminal: ApiSessionTerminal {
                state: ApiTerminalState::from_wire_name(
                    terminal
                        .get("state")
                        .and_then(Value::as_str)
                        .ok_or_else(refuse)?,
                )
                .ok_or_else(refuse)?,
                stop_reason: opt_string(terminal.get("stop_reason")).ok_or_else(refuse)?,
                ended_ns: digits_u64(terminal.get("ended_ns")).ok_or_else(refuse)?,
            },
        };
        // Mirror the validator's clock, coverage, and
        // readiness↔terminal correlation rules so the typed model
        // refuses the same documents even without the validate-first
        // precondition in `from_bytes`.
        if interval.get("clock").and_then(Value::as_str) != Some("monotonic_boot") {
            return Err(refuse());
        }
        if decoded.readiness.live_since_ns.is_some()
            && decoded.readiness.attach_coverage != AttachCoverage::Complete
        {
            return Err(refuse());
        }
        // Correlation mirror: a `complete` terminal requires a live
        // declaration with no failure reason over a quiescent
        // interval (each refusal signal — and the pending fence —
        // independently refuses `complete`).
        if decoded.terminal.state == ApiTerminalState::Complete
            && (decoded.readiness.live_since_ns.is_none()
                || decoded.readiness.failure_reason.is_some()
                || decoded.consistency == SnapshotConsistency::Unproven)
        {
            return Err(refuse());
        }
        Ok(decoded)
    }
}

fn consistency_word(consistency: SnapshotConsistency) -> &'static str {
    match consistency {
        SnapshotConsistency::Quiescent => "quiescent",
        SnapshotConsistency::Unproven => "unproven",
    }
}

fn row_to_value(row: &ApiReturnRow) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "phase".to_string(),
        Value::String(row.phase.wire_name().to_string()),
    );
    obj.insert("ts_ns".to_string(), Value::String(row.ts_ns.to_string()));
    obj.insert("kh".to_string(), Value::String(row.kh.to_string()));
    obj.insert("family".to_string(), serde_json::json!(row.family));
    obj.insert("op".to_string(), serde_json::json!(row.op));
    obj.insert("result".to_string(), serde_json::json!(row.result));
    obj.insert("context".to_string(), serde_json::json!(row.context));
    obj.insert(
        "algorithm".to_string(),
        Value::String(row.algorithm.clone()),
    );
    if let Some(driver) = &row.driver {
        obj.insert("driver".to_string(), Value::String(driver.clone()));
    }
    obj.insert(
        "cgroup_id".to_string(),
        Value::String(row.cgroup_id.to_string()),
    );
    obj.insert("tgid".to_string(), serde_json::json!(row.tgid));
    obj.insert("uid".to_string(), serde_json::json!(row.uid));
    obj.insert(
        "start_ns".to_string(),
        Value::String(row.start_ns.to_string()),
    );
    obj.insert(
        "execution_kind".to_string(),
        serde_json::json!(execution_kind_word(row.execution_kind)),
    );
    obj.insert("calls".to_string(), Value::String(row.calls.to_string()));
    Value::Object(obj)
}

fn execution_kind_word(kind: ExecutionKind) -> &'static str {
    match kind {
        ExecutionKind::Proc => "proc",
        ExecutionKind::Kthread => "kthread",
        ExecutionKind::Softirq => "softirq",
        ExecutionKind::Unknown => "unknown",
    }
}

fn execution_kind_parse(word: &str) -> Option<ExecutionKind> {
    Some(match word {
        "proc" => ExecutionKind::Proc,
        "kthread" => ExecutionKind::Kthread,
        "softirq" => ExecutionKind::Softirq,
        "unknown" => ExecutionKind::Unknown,
        _ => return None,
    })
}

fn row_from_value(value: &Value) -> Option<ApiReturnRow> {
    let obj = value.as_object()?;
    Some(ApiReturnRow {
        phase: RowPhase::from_wire_name(obj.get("phase")?.as_str()?)?,
        ts_ns: digits_u64(obj.get("ts_ns"))?,
        kh: digits_u64(obj.get("kh"))?,
        family: u8::try_from(obj.get("family")?.as_u64()?).ok()?,
        op: u8::try_from(obj.get("op")?.as_u64()?).ok()?,
        result: u8::try_from(obj.get("result")?.as_u64()?).ok()?,
        context: u8::try_from(obj.get("context")?.as_u64()?).ok()?,
        algorithm: obj.get("algorithm")?.as_str()?.to_string(),
        driver: match obj.get("driver") {
            None => None,
            Some(v) => Some(v.as_str()?.to_string()),
        },
        cgroup_id: digits_u64(obj.get("cgroup_id"))?,
        tgid: u32::try_from(obj.get("tgid")?.as_u64()?).ok()?,
        uid: u32::try_from(obj.get("uid")?.as_u64()?).ok()?,
        start_ns: digits_u64(obj.get("start_ns"))?,
        execution_kind: execution_kind_parse(obj.get("execution_kind")?.as_str()?)?,
        calls: digits_u64(obj.get("calls"))?,
    })
}

/// Encode one readiness receipt (shared by the v1 session value
/// and the v4 `readiness` carry-over — one shape, two surfaces).
pub(crate) fn readiness_to_value(receipt: &ReadinessReceipt) -> Value {
    serde_json::json!({
        "canary_seen": receipt.canary_seen.to_string(),
        "canary_expected": i64::from(receipt.canary_expected),
        "counted_family": receipt.counted_family,
        "counted_op": receipt.counted_op,
        "counted_algorithm": receipt.counted_algorithm,
        "attach_coverage": receipt.attach_coverage.wire_name(),
        "live_since_ns": receipt.live_since_ns.map(|n| n.to_string()),
        "failure_reason": receipt.failure_reason,
        "foreign_error_rows": receipt.foreign_error_rows.to_string(),
        "driven_agg_calls": receipt.driven_agg_calls.to_string(),
        "driven_who_calls": receipt.driven_who_calls.to_string(),
        "ktot_gap": receipt.ktot_gap.map(|n| n.to_string()),
        "capture_tgid": receipt.capture_tgid,
    })
}

/// Decode one readiness receipt (`None` on any shape break; the
/// caller validates first, so this stays a defensive backstop).
pub(crate) fn readiness_from_value(readiness: &Map<String, Value>) -> Option<ReadinessReceipt> {
    Some(ReadinessReceipt {
        canary_seen: digits_u64(readiness.get("canary_seen"))?,
        canary_expected: u32::try_from(readiness.get("canary_expected")?.as_i64()?).ok()?,
        counted_family: readiness.get("counted_family")?.as_str()?.to_string(),
        counted_op: readiness.get("counted_op")?.as_str()?.to_string(),
        counted_algorithm: readiness.get("counted_algorithm")?.as_str()?.to_string(),
        attach_coverage: AttachCoverage::from_wire_name(
            readiness.get("attach_coverage")?.as_str()?,
        )?,
        live_since_ns: opt_digits_u64(readiness.get("live_since_ns"))?,
        failure_reason: opt_string(readiness.get("failure_reason"))?,
        foreign_error_rows: digits_u64(readiness.get("foreign_error_rows"))?,
        driven_agg_calls: digits_u64(readiness.get("driven_agg_calls"))?,
        driven_who_calls: digits_u64(readiness.get("driven_who_calls"))?,
        ktot_gap: opt_digits_u64(readiness.get("ktot_gap"))?,
        capture_tgid: u32::try_from(readiness.get("capture_tgid")?.as_u64()?).ok()?,
    })
}

/// Validated readiness facts shared by the v1 and v4 surfaces.
pub(crate) struct ReadinessFacts {
    /// Whether a live declaration is present.
    pub live_declared: bool,
    /// The live declaration, when present.
    pub live_since: Option<u64>,
    /// Whether a failure reason is present (a refusal signal even
    /// when the live declaration is also present — the XOR rule
    /// reports that break separately, but either signal refuses a
    /// success terminal/window on its own).
    pub failure_present: bool,
}

/// Validates one readiness receipt object: closed shape, the
/// exactly-32 gate, live XOR failure, live implies seen ==
/// expected and complete attach coverage, and the F2/F10 evidence
/// shapes. Finding paths are `readiness.*` on both surfaces (v4
/// carries the receipt top-level under the same key). Returns the
/// live facts for the caller's interval cross-check.
pub(crate) fn validate_readiness(
    readiness: &Map<String, Value>,
    findings: &mut Vec<V2Finding>,
    expected_op: &'static str,
) -> ReadinessFacts {
    closed_shape(
        readiness,
        &[
            "canary_seen",
            "canary_expected",
            "counted_family",
            "counted_op",
            "counted_algorithm",
            "attach_coverage",
            "live_since_ns",
            "failure_reason",
            "foreign_error_rows",
            "driven_agg_calls",
            "driven_who_calls",
            "ktot_gap",
            "capture_tgid",
        ],
        &[],
        "readiness",
        findings,
    );
    let seen = digits_shape(
        readiness.get("canary_seen"),
        "readiness.canary_seen",
        findings,
    );
    if readiness.get("canary_expected").and_then(Value::as_i64) != Some(32) {
        findings.push(bad_shape("readiness.canary_expected", "32"));
    }
    for (key, want) in [
        ("counted_family", "ahash"),
        ("counted_op", expected_op),
        ("counted_algorithm", "sha256"),
    ] {
        if readiness.get(key).and_then(Value::as_str) != Some(want) {
            findings.push(bad_shape(
                &format!("readiness.{key}"),
                "frozen counted word",
            ));
        }
    }
    let coverage = readiness
        .get("attach_coverage")
        .and_then(Value::as_str)
        .and_then(AttachCoverage::from_wire_name);
    if coverage.is_none() {
        findings.push(bad_shape(
            "readiness.attach_coverage",
            "closed coverage word",
        ));
    }
    let live_since = match readiness.get("live_since_ns") {
        None => None,
        Some(Value::Null) => None,
        Some(_) => digits_shape(
            readiness.get("live_since_ns"),
            "readiness.live_since_ns",
            findings,
        ),
    };
    let live_declared = matches!(readiness.get("live_since_ns"), Some(Value::String(_)));
    let failure_present = matches!(readiness.get("failure_reason"), Some(Value::String(_)));
    let failure: Option<Option<String>> = match readiness.get("failure_reason") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(text)) if !text.is_empty() && text.len() <= 256 => {
            Some(Some(text.clone()))
        }
        Some(_) => {
            findings.push(bad_shape(
                "readiness.failure_reason",
                "bounded string or null",
            ));
            None
        }
    };
    // Exactly one of live declaration / failure reason.
    match (live_declared, failure) {
        (true, Some(None)) => {
            if seen != Some(32) {
                findings.push(V2Finding::InvalidCombination {
                    detail: "live declaration without exactly-32 canary".to_string(),
                });
            }
        }
        (false, Some(Some(_))) => {}
        _ => findings.push(V2Finding::InvalidCombination {
            detail: "readiness needs exactly one of live_since_ns or failure_reason".to_string(),
        }),
    }
    // A live declaration requires complete attach coverage:
    // partial (required hooks missing) or unavailable coverage
    // can only pair with a failure reason, never with
    // live_since. The typed model mirrors this rule.
    if live_declared
        && matches!(
            coverage,
            Some(AttachCoverage::Partial | AttachCoverage::Unavailable)
        )
    {
        findings.push(V2Finding::InvalidCombination {
            detail: "live declaration with incomplete attach coverage".to_string(),
        });
    }
    // F2/F10 decision evidence shapes (values are evidence, never
    // verdict inputs here — but malformed evidence still refuses).
    digits_shape(
        readiness.get("foreign_error_rows"),
        "readiness.foreign_error_rows",
        findings,
    );
    let driven_agg = digits_shape(
        readiness.get("driven_agg_calls"),
        "readiness.driven_agg_calls",
        findings,
    );
    let driven_who = digits_shape(
        readiness.get("driven_who_calls"),
        "readiness.driven_who_calls",
        findings,
    );
    // Both tallies include the canary's own calls.
    for (tally, driven) in [
        ("driven_agg_calls", driven_agg),
        ("driven_who_calls", driven_who),
    ] {
        if live_declared
            && let (Some(seen), Some(driven)) = (seen, driven)
            && driven < seen
        {
            findings.push(V2Finding::InvalidCombination {
                detail: format!("live declaration with {tally} below canary_seen"),
            });
        }
    }
    if !matches!(
        readiness.get("ktot_gap"),
        None | Some(Value::Null) | Some(Value::String(_))
    ) {
        findings.push(bad_shape("readiness.ktot_gap", "digit string or null"));
    } else if matches!(readiness.get("ktot_gap"), Some(Value::String(_))) {
        digits_shape(readiness.get("ktot_gap"), "readiness.ktot_gap", findings);
    }
    uint_shape(
        readiness.get("capture_tgid"),
        "readiness.capture_tgid",
        u64::from(u32::MAX),
        findings,
    );
    // Zero is the synthesized failure receipt's "no process".
    if live_declared && readiness.get("capture_tgid").and_then(Value::as_u64) == Some(0) {
        findings.push(V2Finding::InvalidCombination {
            detail: "live declaration without a capturing process".to_string(),
        });
    }
    ReadinessFacts {
        live_declared,
        live_since,
        failure_present,
    }
}

/// Canonical digit string -> u64 (`None` on any other shape).
fn digits_u64(value: Option<&Value>) -> Option<u64> {
    let text = value?.as_str()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    text.parse::<u64>().ok()
}

fn opt_digits_u64(value: Option<&Value>) -> Option<Option<u64>> {
    match value {
        Some(Value::Null) | None => Some(None),
        Some(_) => digits_u64(value).map(Some),
    }
}

fn opt_string(value: Option<&Value>) -> Option<Option<String>> {
    match value {
        Some(Value::Null) | None => Some(None),
        Some(Value::String(text)) => Some(Some(text.clone())),
        Some(_) => None,
    }
}

fn bad_shape(key: &str, expected: &str) -> V2Finding {
    V2Finding::BadShape {
        key: key.to_string(),
        expected: expected.to_string(),
    }
}

/// Closed-object check: required keys present, no others. Unknown
/// keys report the valueless [`V2Finding::UnknownKey`] (the name is
/// untrusted input and is never echoed).
pub(crate) fn closed_shape(
    obj: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
    path: &str,
    findings: &mut Vec<V2Finding>,
) {
    for key in required {
        if !obj.contains_key(*key) {
            findings.push(V2Finding::MissingKey {
                key: format!("{path}.{key}"),
            });
        }
    }
    for key in obj.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            findings.push(V2Finding::UnknownKey);
            return;
        }
    }
}

fn bounded_string(value: Option<&Value>, key: &str, max: usize, findings: &mut Vec<V2Finding>) {
    let ok = value
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty() && s.len() <= max);
    if !ok {
        findings.push(bad_shape(key, "bounded non-empty string"));
    }
}

pub(crate) fn digits_shape(
    value: Option<&Value>,
    key: &str,
    findings: &mut Vec<V2Finding>,
) -> Option<u64> {
    let parsed = digits_u64(value);
    if parsed.is_none() {
        findings.push(bad_shape(key, "canonical u64 digit string"));
    }
    parsed
}

pub(crate) fn uint_shape(
    value: Option<&Value>,
    key: &str,
    max: u64,
    findings: &mut Vec<V2Finding>,
) -> Option<u64> {
    let parsed = value.and_then(Value::as_u64).filter(|n| *n <= max);
    if parsed.is_none() {
        findings.push(bad_shape(key, "bounded unsigned integer"));
    }
    parsed
}

/// Validates one api-return-session-v1 value: closed shapes, the
/// readiness receipt (exactly-32 gate, live XOR failure, live
/// implies seen == expected and complete attach coverage, so
/// partial/unavailable coverage pairs with a failure reason
/// instead), phase coherence against `live_since_ns`, and
/// terminal coherence — including the readiness↔terminal
/// correlation (refusal evidence, or an unproven interval,
/// refuses a `complete` terminal). Fail-closed; findings never
/// echo input bytes. Present-but-non-object sections (null
/// included) are shape defects here, matching the typed decoder's
/// refusal.
pub fn validate_api_return_session(payload: &Value) -> Vec<V2Finding> {
    validate_session_shape(payload, false)
}

fn validate_session_shape(payload: &Value, final_route: bool) -> Vec<V2Finding> {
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
    closed_shape(
        obj,
        &[
            "schema",
            "session",
            "interval",
            "readiness",
            "rows",
            "terminal",
        ],
        &[],
        "$",
        &mut findings,
    );
    // Session envelope. A present-but-non-object section (null
    // included) is a defect, never a skip: the typed decoder
    // refuses it, so the validator must refuse it too. A missing
    // section is already recorded by closed_shape above.
    if matches!(obj.get("session"), Some(v) if !v.is_object()) {
        findings.push(bad_shape("session", "object"));
    }
    if let Some(session) = obj.get("session").and_then(Value::as_object) {
        closed_shape(
            session,
            &["session_id", "kernel_identity"],
            &[],
            "session",
            &mut findings,
        );
        let id_ok = session
            .get("session_id")
            .and_then(Value::as_str)
            .is_some_and(|s| {
                s.len() == 32
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
        if !id_ok {
            findings.push(bad_shape("session.session_id", "32 lowercase hex chars"));
        }
        bounded_string(
            session.get("kernel_identity"),
            "session.kernel_identity",
            128,
            &mut findings,
        );
    }
    // Measurement interval.
    if matches!(obj.get("interval"), Some(v) if !v.is_object()) {
        findings.push(bad_shape("interval", "object"));
    }
    let mut interval: Option<(u64, u64)> = None;
    let mut consistency_unproven = false;
    if let Some(iv) = obj.get("interval").and_then(Value::as_object) {
        closed_shape(
            iv,
            &["start_ns", "end_ns", "consistency", "clock"],
            &[],
            "interval",
            &mut findings,
        );
        let start = digits_shape(iv.get("start_ns"), "interval.start_ns", &mut findings);
        let end = digits_shape(iv.get("end_ns"), "interval.end_ns", &mut findings);
        if let (Some(s), Some(e)) = (start, end) {
            if s > e {
                findings.push(V2Finding::InvalidCombination {
                    detail: "interval start exceeds end".to_string(),
                });
            } else {
                interval = Some((s, e));
            }
        }
        let consistency_word = iv.get("consistency").and_then(Value::as_str);
        let consistency_ok =
            consistency_word.is_some_and(|w| matches!(w, "quiescent" | "unproven"));
        consistency_unproven = consistency_word == Some("unproven");
        if !consistency_ok {
            findings.push(bad_shape(
                "interval.consistency",
                "\"quiescent\"|\"unproven\"",
            ));
        }
        if iv.get("clock").and_then(Value::as_str) != Some("monotonic_boot") {
            findings.push(bad_shape("interval.clock", "\"monotonic_boot\""));
        }
    }
    // Readiness receipt.
    if matches!(obj.get("readiness"), Some(v) if !v.is_object()) {
        findings.push(bad_shape("readiness", "object"));
    }
    let mut live_since: Option<u64> = None;
    let mut live_declared = false;
    let mut failure_present = false;
    if let Some(readiness) = obj.get("readiness").and_then(Value::as_object) {
        let facts = validate_readiness(
            readiness,
            &mut findings,
            if final_route { "final" } else { "digest" },
        );
        live_declared = facts.live_declared;
        live_since = facts.live_since;
        failure_present = facts.failure_present;
        // The declared measurement interval starts at live_since.
        if live_declared
            && let (Some((start, _)), Some(live)) = (interval, live_since)
            && start != live
        {
            findings.push(V2Finding::InvalidCombination {
                detail: "measurement interval start differs from live_since".to_string(),
            });
        }
    }
    validate_rows(obj, live_since, live_declared, interval, &mut findings);
    if live_declared && !canary_rows_retained(obj, final_route) {
        findings.push(V2Finding::InvalidCombination {
            detail: "complete session without its 32 pre-live canary calls".to_string(),
        });
    }
    validate_terminal(
        obj,
        interval,
        live_declared,
        failure_present,
        consistency_unproven,
        &mut findings,
    );
    findings
}

/// Whether a complete session still holds the canary calls its receipt
/// counted: exactly 32 pre-live calls of the capturing process (ahash
/// SHA-256 on this schema’s native completion), all successful. The live gate refuses anything else.
/// Failed and interrupted sessions already say their evidence is short.
fn canary_rows_retained(obj: &Map<String, Value>, final_route: bool) -> bool {
    if obj
        .get("terminal")
        .and_then(|t| t.get("state"))
        .and_then(Value::as_str)
        != Some("complete")
    {
        return true;
    }
    let Some(rows) = obj.get("rows").and_then(Value::as_array) else {
        return true; // reported as a shape finding
    };
    let Some(capture_tgid) = obj.get("readiness").and_then(|r| r.get("capture_tgid")) else {
        return true; // reported as a shape finding
    };
    let mut canary = rows.iter().filter(|row| {
        row["phase"] == "pre_live"
            && row["tgid"] == *capture_tgid
            && row["family"] == 3
            && (row["op"] == 5 || (final_route && row["op"] == 8))
            && row["algorithm"] == "sha256"
    });
    let calls = canary.try_fold(0u64, |sum, row| {
        if row["result"] != 0 || (final_route && row["op"] != 8) {
            return None;
        }
        sum.checked_add(digits_u64(row.get("calls"))?)
    });
    calls == Some(32)
}

fn validate_rows(
    obj: &Map<String, Value>,
    live_since: Option<u64>,
    live_declared: bool,
    interval: Option<(u64, u64)>,
    findings: &mut Vec<V2Finding>,
) {
    let Some(rows) = obj.get("rows").and_then(Value::as_array) else {
        findings.push(bad_shape("rows", "array of row objects"));
        return;
    };
    if rows.len() > 250_000 {
        findings.push(bad_shape("rows", "at most 250000 rows"));
        return;
    }
    for (index, row) in rows.iter().enumerate() {
        let path = format!("rows[{index}]");
        let Some(row_obj) = row.as_object() else {
            findings.push(bad_shape(&path, "row object"));
            continue;
        };
        closed_shape(
            row_obj,
            &[
                "phase",
                "ts_ns",
                "kh",
                "family",
                "op",
                "result",
                "context",
                "algorithm",
                "cgroup_id",
                "tgid",
                "uid",
                "start_ns",
                "execution_kind",
                "calls",
            ],
            &["driver"],
            &path,
            findings,
        );
        let phase = row_obj
            .get("phase")
            .and_then(Value::as_str)
            .and_then(RowPhase::from_wire_name);
        if phase.is_none() {
            findings.push(bad_shape(
                &format!("{path}.phase"),
                "\"pre_live\"|\"measured\"",
            ));
        }
        let ts = digits_shape(row_obj.get("ts_ns"), &format!("{path}.ts_ns"), findings);
        digits_shape(row_obj.get("kh"), &format!("{path}.kh"), findings);
        for key in ["family", "op", "result", "context"] {
            uint_shape(row_obj.get(key), &format!("{path}.{key}"), 255, findings);
        }
        bounded_string(
            row_obj.get("algorithm"),
            &format!("{path}.algorithm"),
            256,
            findings,
        );
        if let Some(driver) = row_obj.get("driver") {
            bounded_string(Some(driver), &format!("{path}.driver"), 256, findings);
        }
        digits_shape(
            row_obj.get("cgroup_id"),
            &format!("{path}.cgroup_id"),
            findings,
        );
        uint_shape(
            row_obj.get("tgid"),
            &format!("{path}.tgid"),
            u64::from(u32::MAX),
            findings,
        );
        uint_shape(
            row_obj.get("uid"),
            &format!("{path}.uid"),
            u64::from(u32::MAX),
            findings,
        );
        digits_shape(
            row_obj.get("start_ns"),
            &format!("{path}.start_ns"),
            findings,
        );
        let kind_ok = row_obj
            .get("execution_kind")
            .and_then(Value::as_str)
            .is_some_and(|w| execution_kind_parse(w).is_some());
        if !kind_ok {
            findings.push(bad_shape(
                &format!("{path}.execution_kind"),
                "closed kind word",
            ));
        }
        let calls = digits_shape(row_obj.get("calls"), &format!("{path}.calls"), findings);
        if calls == Some(0) {
            findings.push(bad_shape(&format!("{path}.calls"), "positive digit string"));
        }
        // Phase coherence against the readiness boundary.
        if let (Some(phase), Some(ts)) = (phase, ts) {
            match (phase, live_declared, live_since) {
                (RowPhase::Measured, false, _) => {
                    findings.push(V2Finding::InvalidCombination {
                        detail: "measured row without a live declaration".to_string(),
                    });
                }
                (RowPhase::Measured, true, Some(live)) if ts < live => {
                    findings.push(V2Finding::InvalidCombination {
                        detail: "measured row predates live_since".to_string(),
                    });
                }
                (RowPhase::PreLive, true, Some(live)) if ts >= live => {
                    findings.push(V2Finding::InvalidCombination {
                        detail: "pre-live row at or after live_since".to_string(),
                    });
                }
                _ => {}
            }
            if phase == RowPhase::Measured
                && let Some((_, end)) = interval
                && ts > end
            {
                findings.push(V2Finding::InvalidCombination {
                    detail: "measured row exceeds the measurement interval".to_string(),
                });
            }
        }
    }
}

/// Terminal receipt coherence: closed shape, stop⟺state, the
/// `ended_ns` wall — plus the readiness↔terminal correlation. A
/// `complete` terminal claims a validated session, so it requires
/// a live declaration with no failure reason over a quiescent
/// interval: refusal evidence (`live_since_ns` absent and/or
/// `failure_reason` present — each checked independently, since
/// either alone contradicts success) or an unproven interval
/// (the pending fence) refuses `complete`, which must instead be
/// `interrupted`/`failed` with a stop reason. The typed decoder
/// mirrors this rule (see `from_value`).
fn validate_terminal(
    obj: &Map<String, Value>,
    interval: Option<(u64, u64)>,
    live_declared: bool,
    failure_present: bool,
    consistency_unproven: bool,
    findings: &mut Vec<V2Finding>,
) {
    let Some(terminal) = obj.get("terminal").and_then(Value::as_object) else {
        findings.push(bad_shape("terminal", "terminal receipt object"));
        return;
    };
    closed_shape(
        terminal,
        &["state", "stop_reason", "ended_ns"],
        &[],
        "terminal",
        findings,
    );
    let state = terminal
        .get("state")
        .and_then(Value::as_str)
        .and_then(ApiTerminalState::from_wire_name);
    if state.is_none() {
        findings.push(bad_shape(
            "terminal.state",
            "\"complete\"|\"interrupted\"|\"failed\"",
        ));
    }
    let reason_present = matches!(terminal.get("stop_reason"), Some(Value::String(_)));
    if let Some(Value::String(text)) = terminal.get("stop_reason")
        && (text.is_empty() || text.len() > 256)
    {
        findings.push(bad_shape("terminal.stop_reason", "bounded string or null"));
    }
    if !matches!(
        terminal.get("stop_reason"),
        Some(Value::Null) | Some(Value::String(_)) | None
    ) {
        findings.push(bad_shape("terminal.stop_reason", "bounded string or null"));
    }
    match (state, reason_present) {
        (Some(ApiTerminalState::Complete), false) => {}
        (Some(ApiTerminalState::Complete), true) => {
            findings.push(V2Finding::InvalidCombination {
                detail: "complete terminal carries a stop reason".to_string(),
            });
        }
        (Some(_), true) => {}
        (Some(_), false) => {
            findings.push(V2Finding::InvalidCombination {
                detail: "interrupted/failed terminal lacks a stop reason".to_string(),
            });
        }
        _ => {}
    }
    // Readiness↔terminal correlation: each refusal signal — and
    // the pending fence — independently refuses `complete`.
    if state == Some(ApiTerminalState::Complete) {
        if !live_declared {
            findings.push(V2Finding::InvalidCombination {
                detail: "complete terminal without a live declaration".to_string(),
            });
        }
        if failure_present {
            findings.push(V2Finding::InvalidCombination {
                detail: "complete terminal with a failure reason".to_string(),
            });
        }
        if consistency_unproven {
            findings.push(V2Finding::InvalidCombination {
                detail: "complete terminal with unproven consistency".to_string(),
            });
        }
    }
    let ended = digits_shape(terminal.get("ended_ns"), "terminal.ended_ns", findings);
    if let (Some(ended), Some((_, end))) = (ended, interval)
        && ended < end
    {
        findings.push(V2Finding::InvalidCombination {
            detail: "terminal ended before the measurement interval did".to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_pin_matches_embedded_schema() {
        assert_eq!(
            api_return_session_schema_fnv1a_hex(),
            API_RETURN_SESSION_V1_SCHEMA_FNV1A
        );
        assert!(check_api_return_session_schema_drift(EMBEDDED_SCHEMA.as_bytes()).is_none());
        assert!(check_api_return_session_schema_drift(b"{tampered}").is_some());
    }

    #[test]
    fn dispatch_accepts_only_v1() {
        assert!(dispatch_schema(SCHEMA_ID).is_ok());
        assert!(dispatch_schema("kryprobe.workload-report.v4").is_err());
        assert!(dispatch_schema("kryprobe.event/v0").is_err());
    }
}
