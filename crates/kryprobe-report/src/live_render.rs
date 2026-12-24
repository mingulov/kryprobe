// SPDX-License-Identifier: GPL-3.0-or-later
//! Live human rendering (moved from the CLI, 1B-H2/1B-M8).
//!
//! The aggregated watch tables, the K5 attribution block, and the kp2
//! §8 trailer over session coverage. `watch --system` and human
//! `report --system` render these same tables; only the exit code
//! differs. Pure over core evidence types — no CLI types here (the
//! callers pass observations + coverage, never the outcome struct).

use crate::cover::{CoverageGap, GapCtx};
use crate::observe::ObservationExtra;
use crate::session::{FinalBarrier, SessionEnd, SessionStart, SessionVerdict};
use crate::writer::{JsonlWriter, ReportError};
use kryprobe_core::enums::{BackendId, CaptureMode, CoverageStatus, TargetSelector};
use kryprobe_core::evidence::payload_keys as K;
use kryprobe_core::evidence::{
    CoverageDimension, CoverageSummary, DimensionCoverage, NativeObservation,
};
use std::collections::BTreeMap;

/// Every payload key watch reads, top-level and nested under `counts`
/// (1B-H3: keep in sync with the readers below — the
/// `payload_contract` test proves the producer emits all of these).
pub const WATCH_READ_KEYS: &[&str] = &[
    K::ROW,
    K::FAMILY,
    K::OP,
    K::RESULT,
    K::ALGORITHM,
    K::DRIVER,
    K::CONTEXT,
    K::COUNTS,
    K::CALLS,
    K::OK,
    K::QUEUED,
    K::ERRORS,
    K::BYTES,
    K::KEY_HASH,
    K::TGID,
    K::COMM,
    K::UID,
    K::ORIGIN,
    K::ID,
    K::TERMINAL,
    K::STATUS,
    K::DURATION_NS,
    K::FAMILY,
    K::CRYPTLEN,
    K::ASSOCLEN,
    K::AUTHSIZE,
    K::TFM_FLAGS,
    K::TFM_FLAGS_STATE,
    K::SETKEY_PRESENCE,
];

/// Exact table header (brief-exact column set).
const HEADER: &str = "FAMILY OP ALGORITHM DRIVER CALLS BYTES OK QUEUED ERRORS";

/// WHO block column header.
pub const WHO_HEADER: &str = "KH TGID COMM UID CALLS OP ALGORITHM ORIGIN";

/// Max WHO rows rendered; the rest collapse into the `+N more` trailer.
pub const WHO_MAX_ROWS: usize = 32;

/// Lifecycle block column header.
pub const LIFECYCLE_HEADER: &str = "ID TERMINAL STATUS DURATION_NS TFM_FLAGS SETKEY_PRESENCE";

/// Exact post-ingestion filter tally for display (P6-N3): every
/// evaluated request lands in exactly one population. Defined here
/// (not in the privilege crate) so the report crate renders without
/// a privilege dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FilterCounts {
    /// Admitted requests (rendered).
    pub admitted: u64,
    /// Requests failing a constraint on a known field (hidden).
    pub filtered: u64,
    /// Requests unresolvable under the filter's unknown policy
    /// (rendered — filters hide only proved mismatches).
    pub unknown: u64,
}

/// Max lifecycle request rows rendered; the rest collapse into the
/// `+N more` trailer (the terminal-count TOTAL below always covers
/// every row — the cap bounds text, never the counts).
pub const LIFECYCLE_MAX_ROWS: usize = 64;

/// Accumulated counters for one rendered row.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Acc {
    calls: u64,
    bytes: u64,
    ok: u64,
    queued: u64,
    errors: u64,
}

impl Acc {
    /// Field-wise saturating sum (counters never wrap, never panic).
    fn add(&mut self, other: Acc) {
        self.calls = self.calls.saturating_add(other.calls);
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.ok = self.ok.saturating_add(other.ok);
        self.queued = self.queued.saturating_add(other.queued);
        self.errors = self.errors.saturating_add(other.errors);
    }
}

/// Raw payload string (empty when missing or not a string).
fn raw<'a>(payload: &'a serde_json::Value, key: &str) -> &'a str {
    payload
        .get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
}

/// Rendered cell: missing or empty renders `unknown` (C10 — zeros and
/// unknowns render as unknown, never fabricated).
/// Rendered cell (shared with `check`; C10 rule in one place).
pub fn show(cell: &str) -> String {
    if cell.is_empty() {
        String::from("unknown")
    } else {
        crate::sanitize_cell(cell)
    }
}

/// Counters of the skipped probe runs of one kernel function begin with this.
pub const MISSED_IN: &str = "kernel_misses:";

/// Counter of the calls that are in the total, but in no row.
pub const CALLS_WITHOUT_ROW: &str = "uncovered:calls_without_row";

/// What a table shows as the caller of work that no process asked for.
pub(crate) const SOFTIRQ_CALLER: &str = "(softirq)";

/// One `counts` sub-counter (0 when the shape is absent — real decodes
/// always carry it; only hand-fed shapes can miss it).
fn count(payload: &serde_json::Value, key: &str) -> u64 {
    payload
        .get(K::COUNTS)
        .and_then(|counts| counts.get(key))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

fn acc_of(obs: &NativeObservation) -> Acc {
    let payload = &obs.backend_payload;
    Acc {
        calls: count(payload, K::CALLS),
        bytes: payload
            .get(K::BYTES)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        ok: count(payload, K::OK),
        queued: count(payload, K::QUEUED),
        errors: count(payload, K::ERRORS),
    }
}

/// Full row key (1A-L14): the KAGG identity the payload mirrors.
/// Field order IS the `BTreeMap` order (family, op, result,
/// algorithm, driver, context, key hash) — the derived `Ord` compares top
/// to bottom. The hash covers the kernel's own bytes, which the decoded
/// names may not tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RowKey<'a> {
    family: &'a str,
    op: &'a str,
    result: &'a str,
    algorithm: &'a str,
    driver: &'a str,
    context: &'a str,
    key_hash: u64,
}

/// Table class key: the row key minus result/context (the GROUP BY
/// of the rendered table). Same field-order rule as [`RowKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ClassKey<'a> {
    family: &'a str,
    op: &'a str,
    algorithm: &'a str,
    driver: &'a str,
}

fn row_key(obs: &NativeObservation) -> RowKey<'_> {
    let payload = &obs.backend_payload;
    RowKey {
        family: raw(payload, K::FAMILY),
        op: raw(payload, K::OP),
        result: raw(payload, K::RESULT),
        algorithm: raw(payload, K::ALGORITHM),
        driver: raw(payload, K::DRIVER),
        context: raw(payload, K::CONTEXT),
        key_hash: payload
            .get(K::KEY_HASH)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    }
}

/// kp2 §8 trailer order over the canonical dimensions (1B-M3):
/// merged pairs stay adjacent so the shared token emits once.
const KP2_ORDER: [kryprobe_core::evidence::CoverageDimension; 8] = {
    use kryprobe_core::evidence::CoverageDimension as D;
    [
        D::Attachment,
        D::ObjectDiscovery,
        D::TargetPopulation,
        D::AggregateCounts,
        D::DetailedEvents,
        D::Completion,
        D::Attribution,
        D::Correlation,
    ]
};

/// kp2 §8 trailer dimensions in kp2 order: `attach` (attachment,
/// object_discovery), `operation` (target_population — the observed op
/// surface), `capture-integrity` (aggregate_counts, detailed_events),
/// `completion` (completion — the closed window attests temporal
/// coverage, so `temporal` is never emitted alone), `attribution`
/// (attribution), `correlation` (passthrough — no kp2 §8 counterpart).
/// Empty ⟺ every dimension complete (interval end with the contract held
/// is COMPLETE, never PARTIAL).
#[must_use]
pub fn trailer_dims(coverage: &CoverageSummary) -> Vec<&'static str> {
    let weak = |status: CoverageStatus| status != CoverageStatus::CompleteForDeclaredBoundary;
    let mut dims = Vec::new();
    for dim in KP2_ORDER {
        if weak(coverage.dimension(dim).status) {
            // Adjacent merged pairs share one token — emit once.
            let token = dim.as_kp2_str();
            if dims.last() != Some(&token) {
                dims.push(token);
            }
        }
    }
    dims
}

/// One who-row `calls` tally (0 when the shape is absent — real
/// decodes always carry it; only hand-fed shapes can miss it).
fn who_calls(obs: &NativeObservation) -> u64 {
    obs.backend_payload
        .get(K::CALLS)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

/// Who-row dedup key (1A-L14): (key_hash, tgid), 0 when absent
/// (real decodes always carry both; only hand-fed shapes can miss
/// them). Derived order matches the old pair order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct WhoKey {
    kh: u64,
    tgid: u64,
}

impl WhoKey {
    /// Absent tgid sorts as 0, NOT as `None`-first.
    fn of(kh: u64, tgid: Option<u64>) -> Self {
        WhoKey {
            kh,
            tgid: tgid.unwrap_or(0),
        }
    }
}

fn who_key(obs: &NativeObservation) -> WhoKey {
    let payload = &obs.backend_payload;
    WhoKey {
        kh: payload
            .get(K::KEY_HASH)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        tgid: payload
            .get(K::TGID)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    }
}

/// Projected who row (M4): every JSON walk for the row happens once,
/// at projection time — dedup/sort/render below never touch JSON.
#[derive(Debug, Clone, Copy)]
struct WhoProj<'a> {
    kh: u64,
    tgid: Option<u64>,
    comm: &'a str,
    uid: Option<u64>,
    calls: u64,
    origin: &'a str,
}

/// Projects one who observation (same defaults as the direct
/// readers: 0 key parts, `None` cells, 0 calls when absent).
fn project_who(obs: &NativeObservation) -> WhoProj<'_> {
    let payload = &obs.backend_payload;
    let kh = who_key(obs).kh;
    WhoProj {
        kh,
        tgid: payload.get(K::TGID).and_then(serde_json::Value::as_u64),
        comm: raw(payload, K::COMM),
        uid: payload.get(K::UID).and_then(serde_json::Value::as_u64),
        calls: who_calls(obs),
        origin: raw(payload, K::ORIGIN),
    }
}

/// `ORIGIN of calls: random 90, other 7, unknown 3`. Empty when no origin is
/// known. Counts all callers, also those that the table does not show.
#[must_use]
pub fn render_origins(obs: &[NativeObservation]) -> String {
    let callers: BTreeMap<_, _> = obs
        .iter()
        .filter(|ob| raw(&ob.backend_payload, K::ROW) == "who")
        .map(|ob| (who_key(ob), project_who(ob)))
        .collect();
    let mut origins: BTreeMap<&str, u64> = BTreeMap::new();
    for caller in callers.values() {
        let calls = origins.entry(caller.origin).or_default();
        *calls = calls.saturating_add(caller.calls);
    }
    let unknown = origins.remove("");
    if origins.is_empty() {
        return String::new();
    }
    let mut parts: Vec<_> = origins.into_iter().collect();
    parts.sort_by_key(|(_, calls)| std::cmp::Reverse(*calls));
    parts.extend(unknown.map(|calls| ("", calls)));
    let parts: Vec<_> = parts
        .iter()
        .map(|(origin, calls)| format!("{} {calls}", show(origin)))
        .collect();
    format!("ORIGIN of calls: {}\n", parts.join(", "))
}

/// Renders the K5 attribution block over `obs`: only `row="who"`
/// observations feed it; latest wins per (key_hash, tgid) (cumulative
/// per-tick snapshots, the agg-table idiom); rows sort by calls desc
/// (ties by (kh, tgid) asc, deterministic); the top 32 render as
/// [`WHO_HEADER`] says (`KH` is 16-digit lowercase hex; operation and
/// algorithm come from the call row with the same `KH`, and the origin is
/// that of the first call) and the
/// rest collapse into a `+N more` trailer. Empty renders `WHO: none`.
#[must_use]
pub fn render_who_block(obs: &[NativeObservation]) -> String {
    // M4: one projection pass (each row's JSON walks once), then
    // plain-struct dedup/sort/render — no per-comparison walks.
    let mut latest: BTreeMap<WhoKey, WhoProj<'_>> = BTreeMap::new();
    let mut calls_of: BTreeMap<u64, RowKey<'_>> = BTreeMap::new();
    for ob in obs {
        match raw(&ob.backend_payload, K::ROW) {
            "who" => {
                let proj = project_who(ob);
                latest.insert(WhoKey::of(proj.kh, proj.tgid), proj);
            }
            "agg" => {
                let key = row_key(ob);
                calls_of.insert(key.key_hash, key);
            }
            _ => {}
        }
    }
    if latest.is_empty() {
        return String::from("WHO: none\n");
    }
    let mut rows: Vec<WhoProj<'_>> = latest.into_values().collect();
    rows.sort_by(|a, b| {
        // Tie-break matches `who_key` exactly (absent tgid sorts as
        // 0, NOT as `None`-first).
        b.calls
            .cmp(&a.calls)
            .then_with(|| WhoKey::of(a.kh, a.tgid).cmp(&WhoKey::of(b.kh, b.tgid)))
    });
    let mut text = String::from(WHO_HEADER);
    text.push('\n');
    for row in rows.iter().take(WHO_MAX_ROWS) {
        let (op, algorithm, context) = calls_of
            .get(&row.kh)
            .map_or(("", "", ""), |key| (key.op, key.algorithm, key.context));
        let softirq = context == "softirq";
        let number = |value: Option<String>| match value {
            _ if softirq => String::from("-"),
            Some(value) => value,
            None => String::from("unknown"),
        };
        text.push_str(&format!(
            "{kh:016x} {tgid} {comm} {uid} {calls} {op} {algorithm} {origin}\n",
            kh = row.kh,
            tgid = number(row.tgid.map(|value| value.to_string())),
            comm = if softirq {
                SOFTIRQ_CALLER.to_owned()
            } else {
                show(row.comm)
            },
            uid = number(row.uid.map(|value| value.to_string())),
            calls = row.calls,
            op = show(op),
            algorithm = show(algorithm),
            origin = show(row.origin),
        ));
    }
    if rows.len() > WHO_MAX_ROWS {
        text.push_str(&format!("+{} more\n", rows.len() - WHO_MAX_ROWS));
    }
    text
}

/// Projected lifecycle row (M4 idiom: each row's JSON walks once,
/// at projection time — sort/render below never touch JSON).
#[derive(Debug, Clone)]
struct LifecycleProj<'a> {
    id: &'a str,
    terminal: &'a str,
    status: Option<i64>,
    duration_ns: Option<&'a str>,
    tfm_flags: String,
    setkey_presence: String,
}

/// One lifecycle `TFM_FLAGS` cell, decoded from the submit-pinned
/// evidence words (the same spellings the workload v4 render uses):
/// a known word renders `<word>/fips=<true|false|unknown>` (a
/// measured zero renders `0/fips=...`, never unknown); an unknown
/// state renders `unknown(<reason>)`; an unbound row (null/absent
/// triple) renders `unknown(unproven_association)`; incoherent or
/// out-of-vocabulary words render `unknown(incoherent)` — the
/// display never fabricates a word and never echoes input bytes
/// beyond the validated numeric word.
fn lifecycle_tfm_flags_cell(payload: &serde_json::Value) -> String {
    use kryprobe_core::kcrypto::{TfmFlagsState, TfmUnknownReason};
    let word = payload
        .get(K::TFM_FLAGS)
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    // A present-but-unreadable word is incoherent evidence, never
    // silently indistinguishable from an absent one.
    if word.is_none() && payload.get(K::TFM_FLAGS).is_some_and(|v| !v.is_null()) {
        return String::from("unknown(incoherent)");
    }
    if payload
        .get(K::TFM_FLAGS_STATE)
        .is_some_and(|v| !v.is_null() && !v.is_string())
    {
        return String::from("unknown(incoherent)");
    }
    let state = payload
        .get(K::TFM_FLAGS_STATE)
        .and_then(serde_json::Value::as_str);
    let flags = match state {
        None => {
            if word.is_some()
                || payload
                    .get(K::SETKEY_PRESENCE)
                    .is_some_and(|v| !v.is_null())
            {
                return String::from("unknown(incoherent)");
            }
            TfmFlagsState::Unknown(TfmUnknownReason::UnprovenAssociation)
        }
        Some("known") => match word {
            Some(flags) => TfmFlagsState::Known {
                flags,
                fips_compliance: None,
            },
            None => return String::from("unknown(incoherent)"),
        },
        Some("known_fips_true") => match word {
            Some(flags) => TfmFlagsState::Known {
                flags,
                fips_compliance: Some(true),
            },
            None => return String::from("unknown(incoherent)"),
        },
        Some("known_fips_false") => match word {
            Some(flags) => TfmFlagsState::Known {
                flags,
                fips_compliance: Some(false),
            },
            None => return String::from("unknown(incoherent)"),
        },
        Some(reason) => match TfmUnknownReason::from_wire_name(reason) {
            Some(reason) if word.is_none() => TfmFlagsState::Unknown(reason),
            _ => return String::from("unknown(incoherent)"),
        },
    };
    match flags {
        TfmFlagsState::Known {
            flags,
            fips_compliance,
        } => {
            let fips = match fips_compliance {
                Some(value) => value.to_string(),
                None => String::from("unknown"),
            };
            format!("{flags}/fips={fips}")
        }
        TfmFlagsState::Unknown(reason) => format!("unknown({})", reason.wire_name()),
    }
}

/// One lifecycle `SETKEY_PRESENCE` cell: the validated presence
/// word verbatim (`successful` renders `successful`); an
/// unbound/absent word renders `unknown_lifetime`; anything
/// outside the closed vocabulary renders `unknown(incoherent)`.
fn lifecycle_setkey_cell(payload: &serde_json::Value) -> String {
    use kryprobe_core::kcrypto::SetkeyPresence;
    match payload.get(K::SETKEY_PRESENCE) {
        None | Some(serde_json::Value::Null) => {
            SetkeyPresence::UnknownLifetime.wire_name().to_string()
        }
        Some(serde_json::Value::String(word)) => match SetkeyPresence::from_wire_name(word) {
            Some(presence) => presence.wire_name().to_string(),
            None => String::from("unknown(incoherent)"),
        },
        Some(_) => String::from("unknown(incoherent)"),
    }
}

/// Renders the lifecycle block over `obs`: only `row="lifecycle"`
/// observations feed it; rows sort by id (deterministic) and render
/// as `ID TERMINAL STATUS DURATION_NS TFM_FLAGS SETKEY_PRESENCE`
/// (absent status/duration render `unknown`, never zero-filled; the
/// submit-pinned transform-evidence cells follow the workload v4
/// spellings — measured zero known, never unknown); at most [`LIFECYCLE_MAX_ROWS`] rows
/// render, the rest collapse into a `+N more` trailer. The
/// `LIFECYCLE TOTAL` line always counts every row by terminal, so the
/// row cap bounds text, never the totals. Empty renders nothing (agg
/// sessions keep their exact existing bytes).
#[must_use]
pub fn render_lifecycle_block(obs: &[NativeObservation]) -> String {
    let mut rows: Vec<LifecycleProj<'_>> = Vec::new();
    for ob in obs {
        let payload = &ob.backend_payload;
        if payload.get(K::ROW).and_then(serde_json::Value::as_str) != Some("lifecycle") {
            continue;
        }
        rows.push(LifecycleProj {
            id: raw(payload, K::ID),
            terminal: raw(payload, K::TERMINAL),
            status: payload.get(K::STATUS).and_then(serde_json::Value::as_i64),
            duration_ns: payload
                .get(K::DURATION_NS)
                .and_then(serde_json::Value::as_str),
            tfm_flags: lifecycle_tfm_flags_cell(payload),
            setkey_presence: lifecycle_setkey_cell(payload),
        });
    }
    if rows.is_empty() {
        return String::new();
    }
    rows.sort_by(|a, b| a.id.cmp(b.id));
    let (mut sync, mut callback, mut unknown) = (0u64, 0u64, 0u64);
    for row in &rows {
        match row.terminal {
            "sync" => sync += 1,
            "callback" => callback += 1,
            "unknown" => unknown += 1,
            _ => {}
        }
    }
    let mut text = String::from(LIFECYCLE_HEADER);
    text.push('\n');
    for row in rows.iter().take(LIFECYCLE_MAX_ROWS) {
        text.push_str(&format!(
            "{} {} {} {} {} {}\n",
            show(row.id),
            show(row.terminal),
            row.status
                .map(|status| status.to_string())
                .unwrap_or_else(|| String::from("unknown")),
            row.duration_ns
                .map(show)
                .unwrap_or_else(|| String::from("unknown")),
            row.tfm_flags,
            row.setkey_presence,
        ));
    }
    if rows.len() > LIFECYCLE_MAX_ROWS {
        text.push_str(&format!("+{} more\n", rows.len() - LIFECYCLE_MAX_ROWS));
    }
    text.push_str(&format!(
        "LIFECYCLE TOTAL n={} sync={sync} callback={callback} unknown={unknown}\n",
        rows.len(),
    ));
    text
}

/// Latency histogram bucket bounds in nanoseconds (display buckets:
/// 100ns..10ms, overflow beyond — fixed, documented, never data-fit).
const LATENCY_BOUNDS_NS: &[u64] = &[100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000];

/// Per-request cryptlen bucket bounds in bytes (display buckets:
/// sub-cache-line, sub-page steps, page, huge-page, overflow beyond —
/// fixed, documented, never data-fit).
const CRYPTLEN_BOUNDS_BYTES: &[u64] = &[64, 512, 4096, 65536, 1_048_576];

/// One row's qualified payload length (P6-N9): a skcipher row folds
/// its cryptlen when known; an AEAD row folds its cryptlen only with
/// a KNOWN authsize (without the tag width the cryptlen cannot be
/// interpreted as payload bytes — tag inclusion unknown — so an
/// authsize-less AEAD row contributes nothing); anything else is
/// unknown (counted, never zero). `assoclen` never joins this
/// population (associated data is a separate population — no
/// ambiguous byte totals, P5 AEAD semantics).
fn qualified_cryptlen(payload: &serde_json::Value) -> Option<u64> {
    let cryptlen = payload.get(K::CRYPTLEN)?.as_u64()?;
    match payload.get(K::FAMILY).and_then(serde_json::Value::as_str) {
        Some("skcipher") => Some(cryptlen),
        Some("aead")
            if payload
                .get(K::AUTHSIZE)
                .and_then(serde_json::Value::as_u64)
                .is_some() =>
        {
            Some(cryptlen)
        }
        _ => None,
    }
}

/// Renders the lifecycle histogram block: the exact terminal-latency
/// distribution over EVERY lifecycle row (the aggregate folds all
/// rows, never just the [`LIFECYCLE_MAX_ROWS`] rendered details) plus
/// the exact per-request-cryptlen distribution over the qualified
/// rows (P6-N9: skcipher cryptlen when known, AEAD cryptlen only with
/// known authsize — unqualified rows count `unknown`, never fold).
///
/// Format: `HISTOGRAM population=<name> unit=<unit> samples=<n>
/// bounds=[...] counts=[...]`, with `unparsed=<m>` when duration
/// strings fail to parse, `unknown=<m>` when sizes stay unknown, and
/// `mode=sampled` when the detail rows collapsed under the cap (the
/// mode change is announced, never silent). Empty (no lifecycle
/// rows) renders nothing, so agg sessions keep their exact existing
/// bytes.
#[must_use]
pub fn render_lifecycle_histograms(obs: &[NativeObservation]) -> String {
    let mut any = false;
    let mut samples = 0u64;
    let mut unparsed = 0u64;
    let mut counts = vec![0u64; LATENCY_BOUNDS_NS.len() + 1];
    let mut size_samples = 0u64;
    let mut size_unknown = 0u64;
    let mut size_counts = vec![0u64; CRYPTLEN_BOUNDS_BYTES.len() + 1];
    for ob in obs {
        let payload = &ob.backend_payload;
        if payload.get(K::ROW).and_then(serde_json::Value::as_str) != Some("lifecycle") {
            continue;
        }
        any = true;
        match payload
            .get(K::DURATION_NS)
            .and_then(serde_json::Value::as_str)
            .and_then(|text| text.parse::<u64>().ok())
        {
            Some(value) => {
                let bucket = LATENCY_BOUNDS_NS
                    .iter()
                    .position(|bound| value <= *bound)
                    .unwrap_or(LATENCY_BOUNDS_NS.len());
                if let Some(count) = counts.get_mut(bucket) {
                    *count = count.saturating_add(1);
                }
                samples = samples.saturating_add(1);
            }
            None => {
                // Unknown terminals carry null durations (no latency
                // to fold — NOT extrapolated); anything else
                // unparseable is counted unparsed, never dropped.
                if payload.get(K::TERMINAL).and_then(serde_json::Value::as_str) != Some("unknown") {
                    unparsed = unparsed.saturating_add(1);
                }
            }
        }
        match qualified_cryptlen(payload) {
            Some(value) => {
                let bucket = CRYPTLEN_BOUNDS_BYTES
                    .iter()
                    .position(|bound| value <= *bound)
                    .unwrap_or(CRYPTLEN_BOUNDS_BYTES.len());
                if let Some(count) = size_counts.get_mut(bucket) {
                    *count = count.saturating_add(1);
                }
                size_samples = size_samples.saturating_add(1);
            }
            None => {
                size_unknown = size_unknown.saturating_add(1);
            }
        }
    }
    if !any {
        return String::new();
    }
    let mut text = format!(
        "HISTOGRAM population=terminal_latency_ns unit=ns samples={samples} unparsed={unparsed} bounds={LATENCY_BOUNDS_NS:?} counts={counts:?}"
    );
    let rows = obs
        .iter()
        .filter(|ob| {
            ob.backend_payload
                .get(K::ROW)
                .and_then(serde_json::Value::as_str)
                == Some("lifecycle")
        })
        .count();
    if rows > LIFECYCLE_MAX_ROWS {
        text.push_str(" mode=sampled");
    }
    text.push('\n');
    let mut sizes = format!(
        "HISTOGRAM population=request_cryptlen_bytes unit=bytes samples={size_samples} unknown={size_unknown} bounds={CRYPTLEN_BOUNDS_BYTES:?} counts={size_counts:?}"
    );
    if rows > LIFECYCLE_MAX_ROWS {
        sizes.push_str(" mode=sampled");
    }
    sizes.push('\n');
    text.push_str(&sizes);
    text
}

/// Renders observations + coverage: header + one row per
/// (family, op, algorithm, driver) + `TOTAL(api-returns)` + the WHO
/// attribution block + the lifecycle block (request-lifecycle rows
/// only; empty when the session captured none) + the lifecycle
/// histogram block (latency + size distributions over every row;
/// empty when the session captured none) + the `COMPLETE` /
/// `PARTIAL: <dims>` trailer. Latest wins per full row key
/// (cumulative snapshots), then classes/contexts sum; idents never
/// render as rows; `TOTAL(api-returns)` comes from the latest totals
/// carrier (column sums when totals are absent — the coverage
/// trailer separately attests the gap). A lifecycle render skips
/// the agg section entirely (no header, no `TOTAL(api-returns)` —
/// the LIFECYCLE block is the totals carrier there); idle
/// api-returns keeps its zero table. The caller passes the session
/// profile (`is_lifecycle`) — row presence cannot identify it (a
/// zero-row lifecycle session has no rows to infer from — codex T1
/// MAJOR). No filter line (unfiltered sessions keep their exact
/// bytes — use [`render_watch_tables_filtered`] for filtered views).
#[must_use]
pub fn render_watch_tables(
    observations: &[NativeObservation],
    coverage: &CoverageSummary,
    fence: Option<&str>,
    is_lifecycle: bool,
) -> String {
    render_watch_tables_filtered(observations, coverage, None, fence, is_lifecycle)
}

/// Filtered watch tables (P6-N3): the same tables over the admitted
/// observations, plus the exact `FILTER
/// admitted=N filtered=M unknown=K` line ahead of the trailer when
/// `filter` is `Some` (an active CLI filter). `None` renders the
/// unfiltered tables byte-identically. `fence` renders the exact
/// `FENCE ...` line after TOTAL when `Some` (D4.3: the terminal
/// kernel-fence outcome — `None` where no kcrypto fence closed).
/// A lifecycle render (`is_lifecycle`, passed by the CLI from the
/// session profile — never inferred from rows) skips the agg
/// section entirely (no header, no `TOTAL(api-returns)` — the
/// LIFECYCLE block is the totals carrier there); idle api-returns
/// keeps its zero table.
#[must_use]
pub fn render_watch_tables_filtered(
    observations: &[NativeObservation],
    coverage: &CoverageSummary,
    filter: Option<FilterCounts>,
    fence: Option<&str>,
    is_lifecycle: bool,
) -> String {
    render_watch_tables_filtered_trailer_extra(
        observations,
        coverage,
        filter,
        fence,
        is_lifecycle,
        &[],
    )
}

/// Filtered watch tables with caller-supplied extra trailer tokens
/// (P2D fix1, tier-2 finding 2): `extra_trailer` joins
/// non-coverage verdict inputs into the human trailer — the live
/// report passes `interrupted` and/or `session` so a SIGINT-cut
/// window or a failed session/v1 terminal never prints COMPLETE.
/// [`trailer_dims`] stays the kp2-coverage-only vocabulary the JSON
/// `missing` array shares; these tokens ride the human trailer
/// only. Empty renders byte-identically to
/// [`render_watch_tables_filtered`].
#[must_use]
pub fn render_watch_tables_filtered_trailer_extra(
    observations: &[NativeObservation],
    coverage: &CoverageSummary,
    filter: Option<FilterCounts>,
    fence: Option<&str>,
    is_lifecycle: bool,
    extra_trailer: &[&str],
) -> String {
    // M4: one projection pass builds the agg latest-map AND the
    // totals slot (last totals in vec order wins — the `rev().find`
    // idiom, without the second iteration).
    let mut latest: BTreeMap<RowKey<'_>, Acc> = BTreeMap::new();
    let mut totals_slot: Option<Acc> = None;
    for obs in observations {
        let kind = obs
            .backend_payload
            .get(K::ROW)
            .and_then(serde_json::Value::as_str);
        if kind == Some("agg") {
            latest.insert(row_key(obs), acc_of(obs));
        } else if kind == Some("totals") {
            totals_slot = Some(acc_of(obs));
        }
    }
    let mut rows: BTreeMap<ClassKey<'_>, Acc> = BTreeMap::new();
    for (key, acc) in latest {
        rows.entry(ClassKey {
            family: key.family,
            op: key.op,
            algorithm: key.algorithm,
            driver: key.driver,
        })
        .or_default()
        .add(acc);
    }
    // The session profile (codex T1 MAJOR, replacing the Tier-1
    // MAJOR row inference): a lifecycle render carries no agg
    // evidence, so the agg section (header + TOTAL(api-returns))
    // is skipped — the LIFECYCLE block below is the totals carrier
    // there. Row presence cannot drive this: a zero-row lifecycle
    // session would otherwise print an api-returns total. Idle
    // api-returns (no observations at all) keeps its zero table.
    let mut text = String::new();
    if !is_lifecycle {
        text.push_str(HEADER);
        text.push('\n');
        if filter.is_some() {
            text.push_str("Aggregate rows and TOTAL: system-wide, unfiltered\n");
        }
        for (key, acc) in &rows {
            text.push_str(&format!(
                "{} {} {} {} {} {} {} {} {}\n",
                show(key.family),
                show(key.op),
                show(key.algorithm),
                show(key.driver),
                acc.calls,
                acc.bytes,
                acc.ok,
                acc.queued,
                acc.errors
            ));
        }
        let totals = totals_slot.unwrap_or_else(|| {
            rows.values().fold(Acc::default(), |mut total, acc| {
                total.add(*acc);
                total
            })
        });
        text.push_str(&format!(
            "TOTAL(api-returns) - - - {} {} {} {} {}\n",
            totals.calls, totals.bytes, totals.ok, totals.queued, totals.errors
        ));
    }
    // D4.3: the fence outcome is evidence, not coverage — a
    // `Pending` line never upgrades or degrades any dimension.
    if let Some(fence) = fence {
        text.push_str(&format!("FENCE {fence}\n"));
    }
    text.push_str(&render_who_block(observations));
    text.push_str(&render_origins(observations));
    text.push_str(&render_lifecycle_block(observations));
    text.push_str(&render_lifecycle_histograms(observations));
    if let Some(counts) = filter {
        text.push_str(&format!(
            "FILTER admitted={} filtered={} unknown={}\n",
            counts.admitted, counts.filtered, counts.unknown
        ));
    }
    // The second name is that of the lifecycle profile.
    let is_skipped = |name: &str| matches!(name, "kernel_misses" | "prog_miss_delta");
    let counters = coverage.aggregate_counts.counters.iter();
    for skipped in counters.filter(|c| is_skipped(&c.name) && c.value > 0) {
        text.push_str(&format!(
            "MISSED: the kernel skipped {} probe runs; the counts are too low\n",
            skipped.value
        ));
    }
    let counters = coverage.aggregate_counts.counters.iter();
    for (function, skipped) in counters.filter_map(|c| Some((c.name.strip_prefix(MISSED_IN)?, c))) {
        text.push_str(&format!(
            "  {} {}\n",
            crate::sanitize_cell(function),
            skipped.value
        ));
    }
    let counters = coverage.aggregate_counts.counters.iter();
    for unnamed in counters.filter(|c| c.name == CALLS_WITHOUT_ROW) {
        text.push_str(&format!(
            "MISSED: {} calls have no row above, because the table of algorithms is full\n",
            unnamed.value
        ));
    }
    let mut dims: Vec<&str> = Vec::with_capacity(extra_trailer.len() + 8);
    dims.extend(trailer_dims(coverage));
    dims.extend(extra_trailer.iter().copied());
    if dims.is_empty() {
        text.push_str("COMPLETE\n");
    } else {
        text.push_str(&format!("PARTIAL: {}\n", dims.join(",")));
    }
    text
}

/// Fixed session label for live JSONL export: a live capture is a
/// single unqualified run with no session identity of its own. The
/// `live:run` spelling satisfies the checker's prefixed-id shape.
pub const LIVE_SESSION_ID: &str = "live:run";

/// Mints a run-unique session id for one session-envelope export
/// (P6-N4: `session:live-<pid>-<nanos>-<counter>` — every live run
/// gets its own identity, so a cross-run observation splice refuses
/// on session constancy). Process id + wall nanos separate runs; a
/// process-wide counter separates mints within one run even when the
/// clock repeats. Matches the schema session pattern and stays far
/// under the 96-char cap. The frozen event-v0 export keeps
/// [`LIVE_SESSION_ID`] — v0 bytes never mint.
#[must_use]
pub fn mint_live_session_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static MINTS: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|span| span.as_nanos())
        .unwrap_or(0);
    let seq = MINTS.fetch_add(1, Ordering::Relaxed);
    format!("session:live-{}-{nanos}-{seq}", std::process::id())
}

/// Fixed qualification label for live JSONL export: a live capture
/// carries no qualification stamp — a qualification harness stamps
/// its own id when it adopts the stream. Releases before v0.7.0 wrote
/// a bare `live`, which the schema's prefixed-id pattern rejects.
pub const LIVE_QUALIFICATION_ID: &str = "qualification:live";

/// Honest export boundary for one live observation:
/// api-returns rows crossed the API boundary, never kernel
/// completion. Anything else fails closed — no silent legacy mapping.
fn boundary_for(obs: &NativeObservation) -> Result<&'static str, ReportError> {
    match obs
        .backend_payload
        .get("capture_profile")
        .and_then(serde_json::Value::as_str)
    {
        Some("api-returns") => Ok("api"),
        Some(other) => Err(ReportError::UnsupportedCaptureProfile {
            profile: other.to_owned(),
        }),
        None => Err(ReportError::UnsupportedCaptureProfile {
            profile: String::from("<missing>"),
        }),
    }
}

/// Gap context for one weaker session dimension (F02): explicit
/// fixed-vocabulary mapping, documented here because the frozen gap
/// vocabulary has no direct completion dimension and no
/// counter-reconciliation reason:
///
/// - aggregate counts / event transport, unknown delivery →
///   `loader_state_unknown` (the sensor may never have run);
/// - aggregate counts, measured drops → `counter_map_exhausted`;
/// - non-atomic aggregate samples stay Unknown with the generic reason above;
///   the frozen schema cannot preserve their named diagnostic counters;
/// - event transport, measured loss → `event_transport_loss`;
/// - completion unobserved → `observation_continuity` /
///   `callback_discovery_window` (completion callbacks were never
///   observed — a continuity unknown, not a renamed dimension);
/// - attachment shortfall → `attachment_refused`;
/// - anything else unknown → `loader_state_unknown`, partial →
///   `event_transport_loss`.
///
/// Omitted counts stay null: unmeasured loss is uncounted, never zero.
fn gap_ctx_for(dimension: CoverageDimension, dim: &DimensionCoverage) -> GapCtx {
    let vocab = match dimension {
        CoverageDimension::TargetPopulation => "target_enumeration",
        CoverageDimension::ObjectDiscovery => "executable_discovery",
        CoverageDimension::Attachment => "attachment",
        CoverageDimension::AggregateCounts => "aggregate_counts",
        CoverageDimension::DetailedEvents => "event_transport",
        CoverageDimension::Attribution => "attribution",
        CoverageDimension::Correlation => "correlation",
        CoverageDimension::Completion => "observation_continuity",
    };
    let reason = match dim.status {
        CoverageStatus::Unknown | CoverageStatus::NotRun => match dimension {
            CoverageDimension::Completion => "callback_discovery_window",
            _ => "loader_state_unknown",
        },
        CoverageStatus::Partial => match dimension {
            CoverageDimension::AggregateCounts
                if dim
                    .counters
                    .iter()
                    .any(|c| c.name.starts_with("predrop_") && c.value > 0) =>
            {
                "counter_map_exhausted"
            }
            CoverageDimension::Attachment => "attachment_refused",
            _ => "event_transport_loss",
        },
        CoverageStatus::CompleteForDeclaredBoundary | CoverageStatus::Unsupported => {
            "loader_state_unknown"
        }
    };
    GapCtx {
        dimension: vocab.to_owned(),
        target: None,
        backend: String::from("kcrypto"),
        reason: reason.to_owned(),
        omitted_count: None,
    }
}

/// Renders a finished live session as event-v0 JSONL (M1):
/// `session_start`, one `operation_observation` per aggregated
/// observation, one `coverage_gap` per weaker coverage dimension,
/// `session_end`. Same single source as the human tables —
/// observations + coverage, never the CLI outcome struct.
///
/// Every record is validated-shape: the verdict mirrors the human
/// `COMPLETE`/`PARTIAL` trailer (`trailer_dims` empty ⟺
/// `OBSERVED`), each observation passes through the same fail-closed
/// [`JsonlWriter::observation`] gate as scripted sessions
/// (test-only `Synthetic` results refuse, never stamp), and the end
/// record references exactly the emitted gaps — so replay can only
/// weaken coverage, never strengthen it. Native op/algorithm names
/// come from the payload (`op` / `algorithm` keys); shapes without
/// them (totals, who) report `unknown` rather than inventing names.
/// `cut_short` (4B-M5: a signal ended the window, or the session failed
/// before its end) forces `PARTIAL` and emits a continuity gap even when
/// every measured dimension held.
pub fn render_live_jsonl(
    observations: &[NativeObservation],
    coverage: &CoverageSummary,
    cut_short: bool,
) -> Result<String, ReportError> {
    let mut writer = JsonlWriter::new(LIVE_SESSION_ID);
    writer.session_start(&SessionStart {
        target_selector: TargetSelector::System,
        capture_mode: CaptureMode::Trace,
        requested_backends: vec![BackendId::KCrypto],
        qualification_id: LIVE_QUALIFICATION_ID.to_owned(),
    })?;
    for obs in observations {
        let payload = &obs.backend_payload;
        writer.observation(
            obs,
            &ObservationExtra {
                boundary: boundary_for(obs)?.to_owned(),
                native_operation: payload
                    .get(K::OP)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
                algorithm_native: payload
                    .get(K::ALGORITHM)
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                algorithm_canonical: None,
                algorithm_resolution: "unknown".to_owned(),
            },
        )?;
    }
    // F02: every weaker dimension becomes a gap record so replay can
    // only weaken coverage, never strengthen it. Record ids are
    // deterministic (`record:1` start, then observations, then gaps),
    // so the end record references exactly the emitted gaps.
    let mut gaps = Vec::new();
    for (dimension, dim) in [
        (
            CoverageDimension::TargetPopulation,
            &coverage.target_population,
        ),
        (
            CoverageDimension::ObjectDiscovery,
            &coverage.object_discovery,
        ),
        (CoverageDimension::Attachment, &coverage.attachment),
        (
            CoverageDimension::AggregateCounts,
            &coverage.aggregate_counts,
        ),
        (CoverageDimension::DetailedEvents, &coverage.detailed_events),
        (CoverageDimension::Attribution, &coverage.attribution),
        (CoverageDimension::Correlation, &coverage.correlation),
        (CoverageDimension::Completion, &coverage.completion),
    ] {
        if let Some(gap) = CoverageGap::from_dimension(&gap_ctx_for(dimension, dim), dim) {
            gaps.push(gap);
        }
    }
    if cut_short {
        // A cut window is itself a continuity gap even when every
        // measured dimension held (4B-M5), so replay cannot complete it.
        gaps.push(CoverageGap {
            target: None,
            backend: String::from("kcrypto"),
            dimension: String::from("observation_continuity"),
            reason: String::from("observer_interrupted"),
            begin_ns: coverage.completion.interval.start_ns,
            end_ns: coverage.completion.interval.end_ns,
            impact: String::from("partial"),
            omitted_count: None,
        });
    }
    let first_gap_record = 2 + observations.len() as u64;
    for gap in &gaps {
        writer.coverage(gap)?;
    }
    let unresolved_gap_ids: Vec<String> = (0..gaps.len() as u64)
        .map(|offset| format!("record:{}", first_gap_record + offset))
        .collect();
    let verdict = if !cut_short && trailer_dims(coverage).is_empty() {
        SessionVerdict::Observed
    } else {
        SessionVerdict::Partial
    };
    writer.session_end(&SessionEnd {
        verdict,
        // Checked host stream completion only; never a kernel writer fence.
        final_barrier: FinalBarrier::Validated,
        unresolved_gap_ids,
        child_exit_code: None,
        child_signal: None,
    })?;
    Ok(writer.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1A-L14: derived field order must match the old tuple order —
    /// `result` sorts before `algorithm` (tuple positions 3 < 4),
    /// `kh` before `tgid`.
    #[test]
    fn key_order_matches_tuple_order() {
        let base = RowKey {
            family: "f",
            op: "o",
            result: "r",
            algorithm: "a",
            driver: "d",
            context: "c",
            key_hash: 0,
        };
        let earlier_result = RowKey {
            result: "0",
            algorithm: "zzz",
            ..base
        };
        assert!(earlier_result < base);
        let earlier_family = RowKey {
            family: "0",
            ..base
        };
        assert!(earlier_family < earlier_result);
        assert_eq!(base, base);
        assert!(WhoKey { kh: 1, tgid: 9 } < WhoKey { kh: 2, tgid: 0 });
        assert!(WhoKey { kh: 1, tgid: 1 } < WhoKey { kh: 1, tgid: 2 });
    }

    #[test]
    fn minted_session_ids_are_unique_and_shaped() {
        // P6-N4: every mint differs (counter-separated even when the
        // clock repeats) and matches the schema session shape
        // (`session:` prefix, pattern charset, under the 96 cap).
        let first = super::mint_live_session_id();
        let second = super::mint_live_session_id();
        assert_ne!(first, second, "mints never repeat");
        for minted in [&first, &second] {
            assert!(
                minted.starts_with("session:live-"),
                "run-unique prefix: {minted}"
            );
            assert!(minted.len() <= 96, "under the schema cap: {minted}");
            let rest = minted.split_once(':').expect("colon").1;
            assert!(
                !rest.is_empty()
                    && rest
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')),
                "pattern charset: {minted}"
            );
        }
    }
}
