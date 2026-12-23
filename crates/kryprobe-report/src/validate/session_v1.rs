// SPDX-License-Identifier: GPL-3.0-or-later
//! kcrypto lifecycle session stream validator (envelope v1 + v2).
//!
//! Enforces the T11/P6 session envelope (ADR draft under
//! `evidence/kcrypto-t11/adr-draft.md`) on a JSONL stream: every line
//! carries one constant envelope schema (`lifecycle-session/v1`
//! pinning payload-v1 — the released pairing — or, tier-2 U2,
//! `lifecycle-session/v2` pinning payload-v2), `session`
//! is constant, `seq` is dense 1-based, `session_start` is first, exactly
//! one `session_receipt` is last, and every embedded observation `record`
//! validates against its declared payload version BEFORE the envelope
//! admits it.
//!
//! Fail-closed: any defect means the stream must not be evaluated as
//! clean. A stream without a receipt is TRUNCATED (never clean, never
//! partial). Findings are input-free: line numbers and closed-vocabulary
//! words only — rejected bytes could be key material or buffer contents,
//! so no property value, unknown key name, or embedded payload detail is
//! ever echoed.

use crate::checker::DEFAULT_MAX_FINDINGS;
use crate::validate::MAX_VALIDATE_LINE_BYTES;
use crate::validate::lifecycle_v1::validate_lifecycle_payload;
use crate::{
    KCRYPTO_CONTEXT_V1, KCRYPTO_LIFECYCLE_SESSION_V1, KCRYPTO_LIFECYCLE_SESSION_V2,
    KCRYPTO_LIFECYCLE_V1, KCRYPTO_LIFECYCLE_V2,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, Read};

/// Closed record-kind vocabulary.
const KINDS: &[&str] = &[
    "session_start",
    "observation",
    "context",
    "coverage",
    "session_receipt",
];

/// Closed receipt-verdict vocabulary.
const VERDICTS: &[&str] = &["clean", "partial", "truncated"];

/// Closed execution-kind vocabulary (context-v1).
const EXECUTION_KINDS: &[&str] = &["process", "worker", "softirq", "unknown"];

/// Closed stack-marker vocabulary (context-v1).
const STACK_MARKERS: &[&str] = &["missing", "sampled", "full"];

/// Cap on retained per-stage coverage-loss maxima: the validator
/// keeps the running maximum per loss stage (never the per-record
/// maps), and a 65th distinct stage fails closed (the producer
/// emits 19; 3× headroom).
pub const MAX_COVERAGE_LOSS_STAGES: usize = 64;

/// Closed context-v1 object key sets (extra keys refuse — the
/// shapes are closed; only the ENVELOPE stays open to extra keys).
const SUBMITTER_KEYS: &[&str] = &[
    "pid",
    "tgid",
    "start_marker",
    "comm",
    "uid",
    "cgroup",
    "ppid",
    "stack",
];
const EXECUTION_KEYS: &[&str] = &["kind", "lifetime", "handoff"];
const COMPLETION_KEYS: &[&str] = &["kind", "lifetime", "handoff", "follows_request"];
const LIFETIME_KEYS: &[&str] = &["pid", "tgid", "start_marker"];

/// One session-stream defect; empty means the stream validates clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionFinding {
    /// The stream holds no records at all.
    EmptyStream,
    /// A line exceeds [`MAX_VALIDATE_LINE_BYTES`] (never parsed — no OOM).
    Overlong {
        /// 1-based physical line number.
        line: usize,
    },
    /// A line is not JSON (the bytes are withheld).
    Unparseable {
        /// 1-based physical line number.
        line: usize,
    },
    /// A record's `schema` is missing or not the session-v1 const (the
    /// offered value is withheld: untrusted input).
    UnknownVersion {
        /// 1-based physical line number.
        line: usize,
    },
    /// A record's `kind` is outside the closed vocabulary.
    BadKind {
        /// 1-based physical line number.
        line: usize,
    },
    /// A required key for the record kind is absent (key names are our
    /// own vocabulary, safe to echo).
    MissingKey {
        /// 1-based physical line number.
        line: usize,
        /// Missing key name.
        key: String,
    },
    /// A key is present but malformed (wrong JSON type or shape).
    BadShape {
        /// 1-based physical line number.
        line: usize,
        /// Offending key name.
        key: String,
        /// What the key must hold (static description, no input).
        expected: String,
    },
    /// The record's `session` differs from the stream's (values withheld).
    SessionMismatch {
        /// 1-based physical line number.
        line: usize,
    },
    /// The record's `seq` breaks the dense 1-based run (numbers only).
    SeqGap {
        /// 1-based physical line number.
        line: usize,
        /// Expected sequence number.
        want: u64,
        /// Observed sequence number.
        got: u64,
    },
    /// The first record is not `session_start`.
    FirstNotStart {
        /// 1-based physical line number (always 1).
        line: usize,
    },
    /// An observation's embedded `record` fails payload-v1 (nested
    /// finding COUNT only — no payload detail).
    BadObservation {
        /// 1-based physical line number.
        line: usize,
        /// Nested payload-v1 finding count.
        nested: usize,
    },
    /// The stream carries no terminal receipt: TRUNCATED, never clean.
    MissingReceipt,
    /// A receipt exists but is not the last record.
    ReceiptNotLast {
        /// 1-based physical line number of the stray receipt.
        line: usize,
    },
    /// More than one receipt exists.
    DuplicateReceipt {
        /// 1-based physical line number of the repeat receipt.
        line: usize,
    },
    /// More than one `session_start` exists (honest producers emit
    /// exactly one — a second start is a splice/corruption marker).
    DuplicateStart {
        /// 1-based physical line number of the repeat start.
        line: usize,
    },
    /// Individually well-shaped fields contradict each other (a clean
    /// verdict over loss, unfinished work, or a truncated flag).
    InvalidCombination {
        /// 1-based physical line number.
        line: usize,
        /// What contradicts what (closed vocabulary).
        detail: String,
    },
    /// A coverage record introduced a 65th distinct loss stage: the
    /// validator retains only [`MAX_COVERAGE_LOSS_STAGES`] running
    /// maxima, so the stream fails closed (stage names never echo).
    TooManyLossStages {
        /// 1-based physical line number.
        line: usize,
    },
    /// Retention cap reached: this many further findings were
    /// counted but not retained. At most one, no line number; the
    /// count saturates at `u64::MAX`.
    Truncated {
        /// Findings dropped after the cap (saturating).
        dropped: u64,
    },
}

impl SessionFinding {
    /// True exactly for the missing-terminal-trailer finding.
    #[must_use]
    pub fn is_missing_receipt(&self) -> bool {
        matches!(self, Self::MissingReceipt)
    }
}

impl std::fmt::Display for SessionFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyStream => write!(f, "session stream is empty"),
            Self::Overlong { line } => write!(f, "line {line}: overlong (refused unparsed)"),
            Self::Unparseable { line } => write!(f, "line {line}: not JSON"),
            Self::UnknownVersion { line } => write!(
                f,
                "line {line}: unknown or inconsistent lifecycle-session envelope version"
            ),
            Self::BadKind { line } => write!(f, "line {line}: kind outside the closed vocabulary"),
            Self::MissingKey { line, key } => write!(f, "line {line}: missing key '{key}'"),
            Self::BadShape {
                line,
                key,
                expected,
            } => {
                write!(f, "line {line}: key '{key}' must hold {expected}")
            }
            Self::SessionMismatch { line } => {
                write!(f, "line {line}: session differs from the stream")
            }
            Self::SeqGap { line, want, got } => {
                write!(
                    f,
                    "line {line}: seq {got} breaks the dense run (want {want})"
                )
            }
            Self::FirstNotStart { line } => {
                write!(f, "line {line}: first record is not session_start")
            }
            Self::BadObservation { line, nested } => write!(
                f,
                "line {line}: embedded record fails its payload schema ({nested} findings)"
            ),
            Self::MissingReceipt => write!(f, "stream has no terminal receipt (truncated)"),
            Self::ReceiptNotLast { line } => {
                write!(f, "line {line}: receipt is not the last record")
            }
            Self::DuplicateReceipt { line } => write!(f, "line {line}: duplicate receipt"),
            Self::DuplicateStart { line } => write!(f, "line {line}: duplicate session_start"),
            Self::InvalidCombination { line, detail } => {
                write!(f, "line {line}: invalid combination ({detail})")
            }
            Self::TooManyLossStages { line } => {
                write!(
                    f,
                    "line {line}: coverage loss exceeds {MAX_COVERAGE_LOSS_STAGES} retained stages (fail-closed)"
                )
            }
            Self::Truncated { dropped } => {
                write!(f, "+{dropped} further finding(s) truncated")
            }
        }
    }
}

impl std::error::Error for SessionFinding {}

/// Required keys per record kind (beyond the universal
/// `schema`/`kind`/`session`/`seq` header, which every record carries).
fn required_for(kind: &str) -> &'static [&'static str] {
    match kind {
        "session_start" => &[
            "profile",
            "source",
            "evidence_version",
            "rule_version",
            "payload_schema",
        ],
        "observation" => &["record"],
        "context" => &[
            "context_schema",
            "request_id",
            "submitter",
            "execution",
            "completion",
        ],
        "coverage" => &[
            "admitted",
            "emitted",
            "unfinished",
            "loss",
            "unknown",
            "filtered",
        ],
        "session_receipt" => &[
            "verdict",
            "admitted",
            "emitted",
            "unfinished",
            "loss",
            "truncated",
        ],
        _ => &[],
    }
}

/// Validated receipt verdict: the closed vocabulary the receipt
/// shape check enforces (a misshapen verdict never becomes one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleVerdict {
    /// Stored receipt claims a clean window.
    Clean,
    /// Stored receipt claims a partial window.
    Partial,
    /// Stored receipt claims truncation.
    Truncated,
}

impl LifecycleVerdict {
    /// Wire spelling (`clean`/`partial`/`truncated`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Partial => "partial",
            Self::Truncated => "truncated",
        }
    }
}

impl std::fmt::Display for LifecycleVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stored receipt counters for replay: allowlisted numeric fields
/// only (`loss` is the saturating total — stage names never echo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReceiptCounters {
    admitted: u64,
    emitted: u64,
    unfinished: u64,
    loss: u64,
    truncated: bool,
}

/// Last stored coverage counters for replay: allowlisted numeric
/// fields only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CoverageCounters {
    admitted: u64,
    emitted: u64,
    unfinished: u64,
    loss: u64,
    unknown: u64,
    filtered: u64,
}

/// Validated lifecycle replay: the stored receipt plus the last
/// stored coverage, populated only when the whole stream validated
/// with zero findings. Renders allowlisted fields and numeric
/// counters only — never session/profile/source/stage names or
/// observation bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleReplay {
    /// Set only from the two explicitly recognized schemas; never raw archive input.
    version_label: &'static str,
    verdict: LifecycleVerdict,
    receipt: ReceiptCounters,
    coverage: Option<CoverageCounters>,
}

impl LifecycleReplay {
    /// The stored receipt verdict (drives the replay exit code).
    #[must_use]
    pub fn verdict(&self) -> LifecycleVerdict {
        self.verdict
    }

    /// Renders the replay exactly: the verdict line, the receipt
    /// line, and the coverage line (omitted iff the stream carried
    /// no coverage record).
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut text = format!(
            "lifecycle-session {} verdict={}\n",
            self.version_label, self.verdict
        );
        let receipt = self.receipt;
        text.push_str(&format!(
            "receipt: admitted={} emitted={} unfinished={} loss={} truncated={}\n",
            receipt.admitted, receipt.emitted, receipt.unfinished, receipt.loss, receipt.truncated
        ));
        if let Some(coverage) = self.coverage {
            text.push_str(&format!(
                "coverage: admitted={} emitted={} unfinished={} loss={} unknown={} filtered={}\n",
                coverage.admitted,
                coverage.emitted,
                coverage.unfinished,
                coverage.loss,
                coverage.unknown,
                coverage.filtered
            ));
        }
        text
    }
}

/// Incremental lifecycle session-v1 validator: push every physical
/// line exactly once in 1-based order ([`push_line`](Self::push_line)
/// for decoded lines; the reader entry reports overlong, bad-UTF-8,
/// and I/O edges itself), then [`finish`](Self::finish) for the
/// whole-stream rules. Retention is bounded: findings cap at
/// [`DEFAULT_MAX_FINDINGS`] plus one
/// [`Truncated`](SessionFinding::Truncated) marker, coverage loss
/// keeps running per-stage maxima only
/// ([`MAX_COVERAGE_LOSS_STAGES`]), and `finish` consumes the
/// validator (retention dropped).
#[derive(Debug)]
pub struct SessionValidator {
    findings: Vec<SessionFinding>,
    dropped: u64,
    max_findings: usize,
    lines_seen: usize,
    session: Option<String>,
    want_seq: u64,
    receipt_line: Option<usize>,
    receipt_count: usize,
    start_count: usize,
    coverage_loss_max: BTreeMap<String, u64>,
    loss_stages_overflow: bool,
    last_coverage: Option<CoverageCounters>,
    receipt_loss: Option<BTreeMap<String, u64>>,
    replay_receipt: Option<(LifecycleVerdict, ReceiptCounters)>,
    envelope_schema: Option<&'static str>,
    pinned_payload: Option<&'static str>,
}

impl SessionValidator {
    /// New validator with the default retained-findings cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_findings(DEFAULT_MAX_FINDINGS)
    }

    /// New validator with an explicit retained-findings cap.
    #[must_use]
    pub fn with_max_findings(max_findings: usize) -> Self {
        Self {
            findings: Vec::new(),
            dropped: 0,
            max_findings,
            lines_seen: 0,
            session: None,
            want_seq: 1,
            receipt_line: None,
            receipt_count: 0,
            start_count: 0,
            coverage_loss_max: BTreeMap::new(),
            loss_stages_overflow: false,
            last_coverage: None,
            receipt_loss: None,
            replay_receipt: None,
            envelope_schema: None,
            pinned_payload: None,
        }
    }

    /// Cap-before-alloc sink: counts without retaining past the cap.
    fn push_finding(&mut self, finding: SessionFinding) {
        if self.findings.len() >= self.max_findings {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.findings.push(finding);
    }

    /// Pushes one decoded line (`line_no` is 1-based physical).
    /// Overlong lines refuse unparsed here too (the reader entry
    /// reports them before decoding, with identical numbering).
    pub fn push_line(&mut self, line_no: usize, line: &str) {
        self.lines_seen = self.lines_seen.max(line_no);
        let mut scratch = Vec::new();
        self.check_line(line_no, line, &mut scratch);
        for finding in scratch {
            self.push_finding(finding);
        }
    }

    /// Reports an overlong physical line (the reader discards the
    /// remainder in bounded chunks and continues).
    fn push_overlong(&mut self, line_no: usize) {
        self.lines_seen = self.lines_seen.max(line_no);
        self.push_finding(SessionFinding::Overlong { line: line_no });
    }

    /// Reports an undecodable physical line (bad UTF-8 continues,
    /// I/O error aborts — the reader decides).
    fn push_unparseable(&mut self, line_no: usize) {
        self.lines_seen = self.lines_seen.max(line_no);
        self.push_finding(SessionFinding::Unparseable { line: line_no });
    }

    /// One record through the check layers — parse, then header
    /// (version/kind/session/seq), then kind shape — into the
    /// scratch sink (the capped sink drains it after).
    fn check_line(&mut self, line_no: usize, line: &str, out: &mut Vec<SessionFinding>) {
        let no = line_no;
        if line.len() > MAX_VALIDATE_LINE_BYTES {
            out.push(SessionFinding::Overlong { line: no });
            return;
        }
        let parsed: Value = match crate::strict_json::from_slice(line.as_bytes()) {
            Ok(value) => value,
            Err(_) => {
                out.push(SessionFinding::Unparseable { line: no });
                return;
            }
        };
        let Some(obj) = parsed.as_object() else {
            out.push(SessionFinding::BadShape {
                line: no,
                key: "record".to_owned(),
                expected: "object".to_owned(),
            });
            return;
        };
        // Header layer: version, kind, session, seq. Tier-2 U2:
        // one constant envelope version per stream — v1 (pinning
        // payload-v1) or v2 (pinning payload-v2); mixing refuses.
        match obj.get("schema") {
            Some(Value::String(found))
                if found == KCRYPTO_LIFECYCLE_SESSION_V1
                    || found == KCRYPTO_LIFECYCLE_SESSION_V2 =>
            {
                let env: &'static str = if found == KCRYPTO_LIFECYCLE_SESSION_V2 {
                    KCRYPTO_LIFECYCLE_SESSION_V2
                } else {
                    KCRYPTO_LIFECYCLE_SESSION_V1
                };
                match self.envelope_schema {
                    None => self.envelope_schema = Some(env),
                    Some(seen) if seen == env => {}
                    Some(_) => {
                        out.push(SessionFinding::UnknownVersion { line: no });
                        return;
                    }
                }
            }
            _ => {
                out.push(SessionFinding::UnknownVersion { line: no });
                return;
            }
        }
        let kind = match obj.get("kind").and_then(Value::as_str) {
            Some(kind) if KINDS.contains(&kind) => kind,
            _ => {
                out.push(SessionFinding::BadKind { line: no });
                return;
            }
        };
        match obj.get("session").and_then(Value::as_str) {
            Some(got) => {
                // P6-N2: the header session is non-empty and matches
                // the schema pattern on EVERY record (a malformed id
                // is a stream defect even when constant).
                if !session_shape_ok(got) {
                    out.push(SessionFinding::BadShape {
                        line: no,
                        key: "session".to_owned(),
                        expected: "prefixed session id".to_owned(),
                    });
                }
                match self.session.as_deref() {
                    None => self.session = Some(got.to_owned()),
                    Some(first) if first == got => {}
                    Some(_) => {
                        out.push(SessionFinding::SessionMismatch { line: no });
                        return;
                    }
                }
            }
            None => {
                out.push(SessionFinding::MissingKey {
                    line: no,
                    key: "session".to_owned(),
                });
                return;
            }
        }
        match obj.get("seq").and_then(Value::as_u64) {
            Some(got) if got == self.want_seq => self.want_seq += 1,
            Some(got) => {
                out.push(SessionFinding::SeqGap {
                    line: no,
                    want: self.want_seq,
                    got,
                });
                return;
            }
            None => {
                out.push(SessionFinding::BadShape {
                    line: no,
                    key: "seq".to_owned(),
                    expected: "u64".to_owned(),
                });
                return;
            }
        }
        if no == 1 && kind != "session_start" {
            out.push(SessionFinding::FirstNotStart { line: no });
            return;
        }
        // Kind layer: required keys, then kind-specific shapes.
        let mut missing = false;
        for key in required_for(kind) {
            if !obj.contains_key(*key) {
                out.push(SessionFinding::MissingKey {
                    line: no,
                    key: key.to_string(),
                });
                missing = true;
            }
        }
        if missing {
            return;
        }
        match kind {
            "session_start" => {
                // P6-N1: honest producers emit exactly one start.
                self.start_count += 1;
                if self.start_count > 1 {
                    out.push(SessionFinding::DuplicateStart { line: no });
                    return;
                }
                // The envelope validates observations against its
                // pinned payload version and nothing else: a start
                // record declaring any other payload schema
                // contradicts the envelope's own check (tier-2 U2:
                // envelope v1 pins payload-v1, envelope v2 pins
                // payload-v2).
                let (want, want_str) = if self.envelope_schema == Some(KCRYPTO_LIFECYCLE_SESSION_V2)
                {
                    (KCRYPTO_LIFECYCLE_V2, "kryprobe.kcrypto.lifecycle/v2")
                } else {
                    (KCRYPTO_LIFECYCLE_V1, "kryprobe.kcrypto.lifecycle/v1")
                };
                let pinned = obj
                    .get("payload_schema")
                    .and_then(Value::as_str)
                    .is_some_and(|schema| schema == want);
                if pinned {
                    self.pinned_payload = Some(want);
                } else {
                    out.push(SessionFinding::BadShape {
                        line: no,
                        key: "payload_schema".to_owned(),
                        expected: want_str.to_owned(),
                    });
                }
                // P6-N2: start identity/config fields are typed
                // strings (never numbers, nulls, or arrays).
                for key in ["profile", "source", "evidence_version", "rule_version"] {
                    if !obj.get(key).is_some_and(Value::is_string) {
                        out.push(SessionFinding::BadShape {
                            line: no,
                            key: key.to_owned(),
                            expected: "string".to_owned(),
                        });
                    }
                }
            }
            "context" => {
                check_context(obj, no, out);
            }
            "observation" => {
                let record = &obj["record"];
                let nested = validate_lifecycle_payload(record);
                // The record's declared version must be the
                // stream's pin (tier-2 U2 homogeneity): a v2 record
                // in a v1-pinned stream (or vice versa) refuses
                // even when individually well-shaped.
                let mismatch = self
                    .pinned_payload
                    .is_some_and(|pin| record.get("schema").and_then(Value::as_str) != Some(pin));
                if !nested.is_empty() || mismatch {
                    out.push(SessionFinding::BadObservation {
                        line: no,
                        nested: nested.len().max(usize::from(mismatch)),
                    });
                }
            }
            "session_receipt" => {
                self.receipt_count += 1;
                if self.receipt_count > 1 {
                    out.push(SessionFinding::DuplicateReceipt { line: no });
                    return;
                }
                self.receipt_line = Some(no);
                self.note_receipt(obj, no, out);
            }
            "coverage" => {
                check_counts(obj, no, out);
                self.note_coverage(obj, no, out);
            }
            _ => {}
        }
    }

    /// Folds one coverage record into the running per-stage loss
    /// maxima (capped — a 65th distinct stage fails closed) and
    /// retains the last coverage counters for replay. Well-shaped
    /// maps only (misshapen maps already reported above — never
    /// double-counted, never retained).
    fn note_coverage(
        &mut self,
        obj: &serde_json::Map<String, Value>,
        line_no: usize,
        out: &mut Vec<SessionFinding>,
    ) {
        let Some(map) = loss_map_of(obj) else {
            return;
        };
        for (stage, count) in &map {
            let held = self.coverage_loss_max.get(stage).copied();
            match held {
                Some(held) if held >= *count => {}
                Some(_) => {
                    self.coverage_loss_max.insert(stage.clone(), *count);
                }
                None if self.coverage_loss_max.len() >= MAX_COVERAGE_LOSS_STAGES => {
                    if !self.loss_stages_overflow {
                        self.loss_stages_overflow = true;
                        out.push(SessionFinding::TooManyLossStages { line: line_no });
                    }
                }
                None => {
                    self.coverage_loss_max.insert(stage.clone(), *count);
                }
            }
        }
        // Last-coverage counters for replay (populated only when the
        // whole stream validates — misshapen counters already
        // refused above, so partial retention is unobservable).
        let counters = (|| {
            Some(CoverageCounters {
                admitted: obj.get("admitted")?.as_u64()?,
                emitted: obj.get("emitted")?.as_u64()?,
                unfinished: obj.get("unfinished")?.as_u64()?,
                loss: map
                    .values()
                    .fold(0u64, |total, count| total.saturating_add(*count)),
                unknown: obj.get("unknown")?.as_u64()?,
                filtered: obj.get("filtered")?.as_u64()?,
            })
        })();
        if let Some(counters) = counters {
            self.last_coverage = Some(counters);
        }
    }

    /// Validates one receipt, retaining its loss map (for the
    /// receipt-covers-coverage check at finish) and its replay
    /// counters. Runs once per stream (repeats refuse above).
    fn note_receipt(
        &mut self,
        obj: &serde_json::Map<String, Value>,
        line_no: usize,
        out: &mut Vec<SessionFinding>,
    ) {
        let Some(map) = check_receipt(obj, line_no, out) else {
            return;
        };
        self.receipt_loss = Some(map.clone());
        // A `Some` map means every field parsed (the checker
        // returns `None` on any shape failure), so the closure
        // below only re-reads validated values.
        self.replay_receipt = (|| {
            let verdict = match obj.get("verdict")?.as_str()? {
                "clean" => LifecycleVerdict::Clean,
                "partial" => LifecycleVerdict::Partial,
                "truncated" => LifecycleVerdict::Truncated,
                _ => return None,
            };
            Some((
                verdict,
                ReceiptCounters {
                    admitted: obj.get("admitted")?.as_u64()?,
                    emitted: obj.get("emitted")?.as_u64()?,
                    unfinished: obj.get("unfinished")?.as_u64()?,
                    loss: map
                        .values()
                        .fold(0u64, |total, count| total.saturating_add(*count)),
                    truncated: obj.get("truncated")?.as_bool()?,
                },
            ))
        })();
    }

    /// Whole-stream rules (receipt presence/placement plus
    /// receipt-covers-coverage) and the truncation marker, with the
    /// replay alongside (populated only when findings are empty).
    /// Consumes the validator: retention dropped.
    pub fn finish(mut self) -> (Vec<SessionFinding>, Option<LifecycleReplay>) {
        if self.lines_seen == 0 {
            self.push_finding(SessionFinding::EmptyStream);
        } else {
            match self.receipt_line {
                None => self.push_finding(SessionFinding::MissingReceipt),
                Some(line) if line != self.lines_seen => {
                    self.push_finding(SessionFinding::ReceiptNotLast { line });
                }
                Some(_) => {}
            }
            // P6-N1: receipt per-stage loss covers EVERY coverage
            // per-stage loss (the honest producer emits identical
            // maps from the same totals — a receipt below any
            // coverage stage contradicts it). Checked against the
            // running maxima as one finding per stream (retention
            // keeps maxima, never per-record maps). Input-free:
            // stage names and counts never echo.
            if let (Some(line), Some(receipt)) = (self.receipt_line, self.receipt_loss.as_ref()) {
                let covered = self
                    .coverage_loss_max
                    .iter()
                    .all(|(stage, count)| receipt.get(stage).unwrap_or(&0) >= count);
                if !covered {
                    self.push_finding(SessionFinding::InvalidCombination {
                        line,
                        detail: "receipt loss below coverage loss".to_owned(),
                    });
                }
            }
        }
        if self.dropped > 0 {
            self.findings.push(SessionFinding::Truncated {
                dropped: self.dropped,
            });
        }
        let replay = if self.findings.is_empty() {
            // Header and payload matching were checked on every physical record.
            let version_label = match self.envelope_schema {
                Some(KCRYPTO_LIFECYCLE_SESSION_V1) => Some("v1"),
                Some(KCRYPTO_LIFECYCLE_SESSION_V2) => Some("v2"),
                _ => None,
            };
            self.replay_receipt
                .zip(version_label)
                .map(|((verdict, receipt), version_label)| LifecycleReplay {
                    version_label,
                    verdict,
                    receipt,
                    coverage: self.last_coverage,
                })
        } else {
            None
        };
        (self.findings, replay)
    }
}

impl Default for SessionValidator {
    fn default() -> Self {
        Self::new()
    }
}

/// Validates one lifecycle session-v1 JSONL stream from a reader:
/// same findings as [`validate_lifecycle_session`], O(1) records in
/// memory, no workload cap (lifecycle streams are bounded per line
/// only). Reader edges: overlong line → `Overlong` (remainder
/// discarded in bounded chunks, continue); bad UTF-8 →
/// `Unparseable` (continue); I/O error → `Unparseable` (abort).
/// Returns the replay alongside (populated only when findings are
/// empty — render only after EOF with zero findings).
pub fn validate_lifecycle_session_reader(
    reader: impl BufRead,
) -> (Vec<SessionFinding>, Option<LifecycleReplay>) {
    let mut reader = reader;
    let mut validator = SessionValidator::new();
    let allowance = MAX_VALIDATE_LINE_BYTES as u64 + 2;
    let mut line_no = 0usize;
    loop {
        let mut buf = Vec::new();
        let n = match reader.by_ref().take(allowance).read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                validator.push_unparseable(line_no + 1);
                break;
            }
        };
        line_no += 1;
        // Complete when the newline landed or EOF cut the read short
        // (unterminated last line); a full allowance without a
        // newline means the line continues past the cap.
        if buf.ends_with(b"\n") || (n as u64) < allowance {
            if buf.ends_with(b"\n") {
                buf.pop();
                if buf.ends_with(b"\r") {
                    buf.pop();
                }
            }
            if buf.len() > MAX_VALIDATE_LINE_BYTES {
                validator.push_overlong(line_no);
                continue;
            }
            match String::from_utf8(buf) {
                Ok(line) => validator.push_line(line_no, &line),
                Err(_) => validator.push_unparseable(line_no),
            }
        } else {
            validator.push_overlong(line_no);
            if !discard_session_line_rest(&mut reader) {
                validator.push_unparseable(line_no);
                break;
            }
        }
    }
    validator.finish()
}

/// Discards bytes through the next newline (or EOF) in bounded
/// chunks, stopping AT the newline (a plain `read` would overshoot
/// into the next line). Returns false on I/O error.
fn discard_session_line_rest(reader: &mut impl BufRead) -> bool {
    loop {
        let mut chunk = Vec::new();
        match reader.by_ref().take(8192).read_until(b'\n', &mut chunk) {
            Ok(0) => return true,
            Ok(_) if chunk.ends_with(b"\n") || chunk.len() < 8192 => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

/// Validates one lifecycle session-v1 JSONL stream. Fail-closed: any
/// defect means the stream must not be evaluated as clean. Checks run
/// in layers per record — parse, then header (version/kind/session/seq),
/// then kind shape — plus whole-stream rules (first-is-start,
/// receipt-last-and-unique, receipt combinations). Delegates to
/// [`SessionValidator`] (same findings as
/// [`validate_lifecycle_session_reader`]); findings only (replay
/// arrives with the reader entry).
pub fn validate_lifecycle_session(text: &str) -> Vec<SessionFinding> {
    let mut validator = SessionValidator::new();
    for (index, line) in text.lines().enumerate() {
        validator.push_line(index + 1, line);
    }
    validator.finish().0
}

/// Header `session` shape (P6-N2): non-empty and matching the
/// schema pattern `^[a-z][a-z0-9_-]*:[A-Za-z0-9_.-]+$` (hand-rolled —
/// the report crate takes no regex dependency).
fn session_shape_ok(session: &str) -> bool {
    let Some((prefix, rest)) = session.split_once(':') else {
        return false;
    };
    let mut prefix_chars = prefix.chars();
    if !prefix_chars.next().is_some_and(|c| c.is_ascii_lowercase()) {
        return false;
    }
    if !prefix_chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return false;
    }
    !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Pushes a [`SessionFinding::BadShape`] (closed key + static
/// expectation — input-free by construction).
fn bad_shape(out: &mut Vec<SessionFinding>, line: usize, key: &str, expected: &str) {
    out.push(SessionFinding::BadShape {
        line,
        key: key.to_owned(),
        expected: expected.to_owned(),
    });
}

/// Requires the closed key set of a context-v1 object: every
/// required key present, no extras. Returns false when any defect
/// was pushed (callers skip field checks then — one defect per
/// object, never a cascade over untrusted shapes).
fn require_closed_keys(
    obj: &serde_json::Map<String, Value>,
    line: usize,
    key: &str,
    required: &[&str],
    out: &mut Vec<SessionFinding>,
) -> bool {
    let mut ok = true;
    for want in required {
        if !obj.contains_key(*want) {
            out.push(SessionFinding::MissingKey {
                line,
                key: (*want).to_owned(),
            });
            ok = false;
        }
    }
    if obj.keys().any(|got| !required.contains(&got.as_str())) {
        // Input-free: the foreign key NAME is untrusted input and
        // could smuggle key material — name our key, never theirs.
        bad_shape(out, line, key, "closed context-v1 object");
        ok = false;
    }
    ok
}

/// JSON u32 (a u64 that fits — pid/tgid/uid/ppid words).
fn as_u32(value: &Value) -> Option<u32> {
    value.as_u64().and_then(|n| u32::try_from(n).ok())
}

/// One task-lifetime shape: closed keys, u32 pid/tgid, nullable
/// u64 start marker. `key` is OUR vocabulary word for findings.
fn check_lifetime(value: &Value, line: usize, key: &str, out: &mut Vec<SessionFinding>) {
    let Some(obj) = value.as_object() else {
        bad_shape(out, line, key, "lifetime object|null");
        return;
    };
    if !require_closed_keys(obj, line, key, LIFETIME_KEYS, out) {
        return;
    }
    for word in ["pid", "tgid"] {
        if obj.get(word).and_then(as_u32).is_none() {
            bad_shape(out, line, word, "u32");
        }
    }
    if !matches!(obj.get("start_marker"), Some(Value::Null) | None)
        && obj.get("start_marker").and_then(Value::as_u64).is_none()
    {
        bad_shape(out, line, "start_marker", "u64|null");
    }
}

/// Nullable lifetime (explicit-unavailable is null, never guessed).
fn check_lifetime_or_null(value: &Value, line: usize, key: &str, out: &mut Vec<SessionFinding>) {
    if value.is_null() {
        return;
    }
    check_lifetime(value, line, key, out);
}

/// One execution/completion site shape: closed keys, closed kind,
/// nullable proving lifetimes. `completion` additionally requires
/// `follows_request: true`.
fn check_site(
    value: &Value,
    line: usize,
    key: &str,
    completion: bool,
    out: &mut Vec<SessionFinding>,
) {
    let Some(obj) = value.as_object() else {
        bad_shape(
            out,
            line,
            key,
            if completion {
                "completion object|null"
            } else {
                "execution object"
            },
        );
        return;
    };
    let required: &[&str] = if completion {
        COMPLETION_KEYS
    } else {
        EXECUTION_KEYS
    };
    if !require_closed_keys(obj, line, key, required, out) {
        return;
    }
    let kind = obj.get("kind").and_then(Value::as_str);
    if kind.is_none_or(|k| !EXECUTION_KINDS.contains(&k)) {
        bad_shape(out, line, "kind", "process|worker|softirq|unknown");
        return;
    }
    check_lifetime_or_null(&obj["lifetime"], line, "lifetime", out);
    check_lifetime_or_null(&obj["handoff"], line, "handoff", out);
    // An unknown site names NOTHING: a lifetime beside `unknown`
    // contradicts the kind (closed detail — input-free).
    if kind == Some("unknown") && (!obj["lifetime"].is_null() || !obj["handoff"].is_null()) {
        out.push(SessionFinding::InvalidCombination {
            line,
            detail: "unknown execution names a lifetime".to_owned(),
        });
    }
    if completion && obj.get("follows_request") != Some(&Value::Bool(true)) {
        bad_shape(out, line, "follows_request", "true");
    }
}

/// Context-record shapes (P6-N2, replacing the accept-all fallthrough):
/// pinned context-v1 marker, string request id, and the three closed
/// context shapes (submitter nullable, execution required, completion
/// nullable — each independently unavailable, never guessed).
fn check_context(obj: &serde_json::Map<String, Value>, line: usize, out: &mut Vec<SessionFinding>) {
    if obj
        .get("context_schema")
        .and_then(Value::as_str)
        .is_none_or(|schema| schema != KCRYPTO_CONTEXT_V1)
    {
        bad_shape(out, line, "context_schema", "kryprobe.kcrypto.context/v1");
    }
    if !obj.get("request_id").is_some_and(Value::is_string) {
        bad_shape(out, line, "request_id", "string");
    }
    if let Some(value) = obj.get("submitter") {
        check_submitter(value, line, out);
    }
    match obj.get("execution") {
        Some(value) => check_site(value, line, "execution", false, out),
        None => bad_shape(out, line, "execution", "execution object"),
    }
    // A null completion means the terminal edge has not landed
    // yet — valid, never a guess at a landing site.
    if let Some(value) = obj.get("completion")
        && !value.is_null()
    {
        check_site(value, line, "completion", true, out);
    }
}

/// One submitter shape: null (explicitly unavailable) or the closed
/// 8-key object with typed words (nullable scalars stay null, never
/// zero-filled).
fn check_submitter(value: &Value, line: usize, out: &mut Vec<SessionFinding>) {
    if value.is_null() {
        return;
    }
    let Some(sub) = value.as_object() else {
        bad_shape(out, line, "submitter", "submitter object|null");
        return;
    };
    if !require_closed_keys(sub, line, "submitter", SUBMITTER_KEYS, out) {
        return;
    }
    for word in ["pid", "tgid"] {
        if sub.get(word).and_then(as_u32).is_none() {
            bad_shape(out, line, word, "u32");
        }
    }
    if !matches!(sub.get("start_marker"), Some(Value::Null) | None)
        && sub.get("start_marker").and_then(Value::as_u64).is_none()
    {
        bad_shape(out, line, "start_marker", "u64|null");
    }
    if !matches!(sub.get("comm"), Some(Value::Null) | None)
        && !sub.get("comm").is_some_and(Value::is_string)
    {
        bad_shape(out, line, "comm", "string|null");
    }
    for word in ["uid", "ppid"] {
        if !matches!(sub.get(word), Some(Value::Null) | None)
            && sub.get(word).and_then(as_u32).is_none()
        {
            bad_shape(out, line, word, "u32|null");
        }
    }
    if !matches!(sub.get("cgroup"), Some(Value::Null) | None)
        && sub.get("cgroup").and_then(Value::as_u64).is_none()
    {
        bad_shape(out, line, "cgroup", "u64|null");
    }
    if !matches!(sub.get("stack"), Some(Value::Null) | None)
        && sub
            .get("stack")
            .and_then(Value::as_str)
            .is_none_or(|marker| !STACK_MARKERS.contains(&marker))
    {
        bad_shape(out, line, "stack", "missing|sampled|full|null");
    }
}

/// Coverage-record counter shapes: u64 counts, `loss` a stage→u64 map.
fn check_counts(obj: &serde_json::Map<String, Value>, line: usize, out: &mut Vec<SessionFinding>) {
    for key in ["admitted", "emitted", "unfinished", "unknown", "filtered"] {
        if obj.get(key).and_then(Value::as_u64).is_none() {
            out.push(SessionFinding::BadShape {
                line,
                key: key.to_owned(),
                expected: "u64".to_owned(),
            });
        }
    }
    if check_loss_map(obj).is_none() {
        out.push(SessionFinding::BadShape {
            line,
            key: "loss".to_owned(),
            expected: "stage->u64 map".to_owned(),
        });
    }
}

/// `loss` must be an object with u64 values (stage names are producer
/// vocabulary — validated for shape, never echoed). Returns the map
/// itself (P6-N1 monotonicity compares per-stage counts).
fn loss_map_of(obj: &serde_json::Map<String, Value>) -> Option<BTreeMap<String, u64>> {
    let loss = obj.get("loss")?;
    let map = loss.as_object()?;
    let mut stages = BTreeMap::new();
    for (stage, value) in map {
        stages.insert(stage.clone(), value.as_u64()?);
    }
    Some(stages)
}

/// `loss` total (saturating — an overflowed total reads huge, never
/// wraps to a clean-looking zero).
fn check_loss_map(obj: &serde_json::Map<String, Value>) -> Option<u64> {
    loss_map_of(obj).map(|map| {
        map.values()
            .fold(0u64, |total, count| total.saturating_add(*count))
    })
}

/// Receipt shapes + combinations: closed verdict, u64 counters, bool
/// truncated flag, the reducer equation (P6-N1: post-finish
/// `admitted == emitted` exactly and `unfinished <= emitted` — the
/// reducer drains all pending at finish and the live path runs
/// `finish_stop` before `from_ledger`), and the clean-verdict rules
/// (no truncation, zero loss, no unfinished work). Returns the loss
/// map when the receipt is well-shaped (for monotonicity).
fn check_receipt(
    obj: &serde_json::Map<String, Value>,
    line: usize,
    out: &mut Vec<SessionFinding>,
) -> Option<BTreeMap<String, u64>> {
    let verdict = match obj.get("verdict").and_then(Value::as_str) {
        Some(verdict) if VERDICTS.contains(&verdict) => verdict,
        _ => {
            out.push(SessionFinding::BadShape {
                line,
                key: "verdict".to_owned(),
                expected: "clean|partial|truncated".to_owned(),
            });
            return None;
        }
    };
    for key in ["admitted", "emitted", "unfinished"] {
        if obj.get(key).and_then(Value::as_u64).is_none() {
            out.push(SessionFinding::BadShape {
                line,
                key: key.to_owned(),
                expected: "u64".to_owned(),
            });
            return None;
        }
    }
    let admitted = obj.get("admitted").and_then(Value::as_u64).unwrap_or(0);
    let emitted = obj.get("emitted").and_then(Value::as_u64).unwrap_or(0);
    let unfinished = obj.get("unfinished").and_then(Value::as_u64).unwrap_or(0);
    // The equation holds on EVERY verdict (it is reducer math, not a
    // cleanliness claim): post-finish admitted == emitted exactly,
    // and unfinished (finish-drained truthless) stays within emitted.
    if admitted != emitted {
        out.push(SessionFinding::InvalidCombination {
            line,
            detail: "receipt admitted != emitted".to_owned(),
        });
    }
    if unfinished > emitted {
        out.push(SessionFinding::InvalidCombination {
            line,
            detail: "receipt unfinished above emitted".to_owned(),
        });
    }
    let loss_map = match loss_map_of(obj) {
        Some(map) => map,
        None => {
            out.push(SessionFinding::BadShape {
                line,
                key: "loss".to_owned(),
                expected: "stage->u64 map".to_owned(),
            });
            return None;
        }
    };
    let loss_total: u64 = loss_map
        .values()
        .fold(0u64, |total, count| total.saturating_add(*count));
    let truncated = match obj.get("truncated").and_then(Value::as_bool) {
        Some(flag) => flag,
        None => {
            out.push(SessionFinding::BadShape {
                line,
                key: "truncated".to_owned(),
                expected: "bool".to_owned(),
            });
            return None;
        }
    };
    if verdict == "clean" {
        if truncated {
            out.push(SessionFinding::InvalidCombination {
                line,
                detail: "clean verdict over truncated=true".to_owned(),
            });
        }
        if loss_total > 0 {
            out.push(SessionFinding::InvalidCombination {
                line,
                detail: "clean verdict over nonzero loss".to_owned(),
            });
        }
        if obj.get("unfinished").and_then(Value::as_u64).unwrap_or(1) > 0 {
            out.push(SessionFinding::InvalidCombination {
                line,
                detail: "clean verdict over unfinished work".to_owned(),
            });
        }
    }
    if verdict == "truncated" && !truncated {
        out.push(SessionFinding::InvalidCombination {
            line,
            detail: "truncated verdict over truncated=false".to_owned(),
        });
    }
    Some(loss_map)
}

#[cfg(test)]
mod tests {
    use super::{SessionFinding, validate_lifecycle_session};
    use crate::SessionWriter;
    use serde_json::{Value, json};

    fn observation_record() -> Value {
        json!({
            "schema": "kryprobe.kcrypto.lifecycle/v1",
            "request_id": "fixture:req-1",
            "tfm_id": null,
            "terminal": "sync",
            "status": 0,
            "duration_ns": "120",
        })
    }

    fn clean_stream() -> String {
        let mut writer = SessionWriter::new("session:unit");
        writer
            .session_start(
                "request-lifecycle",
                "evidence:v1",
                "rule:v1",
                crate::KCRYPTO_LIFECYCLE_V1,
            )
            .expect("start emits");
        writer
            .coverage(2, 2, 0, vec![], 0, 0)
            .expect("coverage emits");
        writer
            .observation(&observation_record())
            .expect("observation emits");
        writer.receipt(true, 2, 2, 0).expect("receipt emits");
        writer.into_string()
    }

    #[test]
    fn schema_file_pins_envelope_contract() {
        // The standalone contract doc stays parseable and keeps the
        // header keys, kind/verdict vocabularies, and version consts
        // the validator enforces (bytes freeze only after review;
        // this pins the doc against rot).
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/kcrypto-lifecycle-session-v1.schema.json");
        let text = std::fs::read_to_string(&path).expect("schema file readable");
        let schema: Value = serde_json::from_str(&text).expect("schema file parses");
        let required = schema
            .get("required")
            .and_then(Value::as_array)
            .expect("required array");
        for key in ["schema", "kind", "session", "seq"] {
            assert!(
                required.iter().any(|k| k.as_str() == Some(key)),
                "header key {key}"
            );
        }
        let properties = schema.get("properties").expect("properties");
        assert_eq!(
            properties.get("schema").and_then(|s| s.get("const")),
            Some(&json!("kryprobe.kcrypto.lifecycle-session/v1")),
            "envelope version const"
        );
        assert_eq!(
            properties
                .get("payload_schema")
                .and_then(|s| s.get("const")),
            Some(&json!("kryprobe.kcrypto.lifecycle/v1")),
            "payload version pin"
        );
        let kinds = properties
            .get("kind")
            .and_then(|k| k.get("enum"))
            .and_then(Value::as_array)
            .expect("kind enum");
        for kind in [
            "session_start",
            "observation",
            "context",
            "coverage",
            "session_receipt",
        ] {
            assert!(
                kinds.iter().any(|k| k.as_str() == Some(kind)),
                "kind {kind}"
            );
        }
        let verdicts = properties
            .get("verdict")
            .and_then(|v| v.get("enum"))
            .and_then(Value::as_array)
            .expect("verdict enum");
        for verdict in ["clean", "partial", "truncated"] {
            assert!(
                verdicts.iter().any(|v| v.as_str() == Some(verdict)),
                "verdict {verdict}"
            );
        }
        // P6-N2: the context-v1 wire pin — marker const, closed
        // submitter/execution/completion shapes (additionalProperties
        // false INSIDE the context objects; the envelope itself
        // stays open), and the lifetime def.
        assert_eq!(
            properties
                .get("context_schema")
                .and_then(|s| s.get("const")),
            Some(&json!("kryprobe.kcrypto.context/v1")),
            "context-v1 marker const"
        );
        for key in ["submitter", "execution", "completion"] {
            let shape = properties.get(key).expect("context shape");
            assert_eq!(
                shape.get("additionalProperties"),
                Some(&json!(false)),
                "{key} is closed"
            );
            assert!(
                shape
                    .get("required")
                    .and_then(Value::as_array)
                    .is_some_and(|required| !required.is_empty()),
                "{key} pins required keys"
            );
        }
        let stacks = properties
            .get("submitter")
            .and_then(|s| s.get("properties"))
            .and_then(|p| p.get("stack"))
            .and_then(|s| s.get("enum"))
            .and_then(Value::as_array)
            .expect("stack enum");
        for marker in ["missing", "sampled", "full"] {
            assert!(
                stacks.iter().any(|m| m.as_str() == Some(marker)),
                "stack marker {marker}"
            );
        }
        let kinds = properties
            .get("execution")
            .and_then(|e| e.get("properties"))
            .and_then(|p| p.get("kind"))
            .and_then(|k| k.get("enum"))
            .and_then(Value::as_array)
            .expect("execution kind enum");
        for kind in ["process", "worker", "softirq", "unknown"] {
            assert!(
                kinds.iter().any(|k| k.as_str() == Some(kind)),
                "execution kind {kind}"
            );
        }
        assert_eq!(
            properties
                .get("completion")
                .and_then(|c| c.get("properties"))
                .and_then(|p| p.get("follows_request"))
                .and_then(|f| f.get("const")),
            Some(&json!(true)),
            "completion follows its request"
        );
        assert!(
            schema
                .get("$defs")
                .and_then(|defs| defs.get("lifetime"))
                .is_some(),
            "lifetime def"
        );
    }

    #[test]
    fn writer_round_trip_validates_clean() {
        assert!(validate_lifecycle_session(&clean_stream()).is_empty());
    }

    #[test]
    fn writer_is_byte_deterministic() {
        assert_eq!(clean_stream(), clean_stream());
    }

    /// Enriched payload-v2 twin of `observation_record()` (tier-2 U2).
    fn observation_record_v2() -> Value {
        let mut record = observation_record();
        let obj = record.as_object_mut().expect("object");
        obj.insert("schema".to_string(), json!("kryprobe.kcrypto.lifecycle/v2"));
        obj.insert("tfm_flags".to_string(), json!(0));
        obj.insert("tfm_flags_state".to_string(), json!("known_fips_false"));
        obj.insert("setkey_presence".to_string(), json!("successful"));
        record
    }

    #[test]
    fn envelope_v2_stream_validates_and_v1_stream_stays_clean() {
        // Dual replay coverage (tier-2 U2): the released v1 pairing
        // and the enriched v2 pairing both validate clean.
        assert!(
            validate_lifecycle_session(&clean_stream()).is_empty(),
            "v1 envelope + v1 record stays clean"
        );
        let mut writer = SessionWriter::new("session:unit-v2");
        writer
            .session_start(
                "request-lifecycle",
                "evidence:v1",
                "rule:v1",
                crate::KCRYPTO_LIFECYCLE_V2,
            )
            .expect("v2 start emits");
        writer
            .observation(&observation_record_v2())
            .expect("v2 observation emits");
        writer
            .coverage(1, 1, 0, vec![], 0, 0)
            .expect("coverage emits");
        writer.receipt(true, 1, 1, 0).expect("receipt emits");
        let text = writer.into_string();
        assert!(
            text.contains("\"schema\":\"kryprobe.kcrypto.lifecycle-session/v2\""),
            "v2 envelope const rides every record:\n{text}"
        );
        assert!(
            text.contains("\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v2\""),
            "v2 pin declared at start:\n{text}"
        );
        assert!(
            validate_lifecycle_session(&text).is_empty(),
            "v2 envelope + v2 record validates clean:\n{text}"
        );
    }

    #[test]
    fn cross_version_pins_and_records_refuse() {
        // Writer layer: a record whose version contradicts the
        // stream pin refuses, in both directions; bogus pins
        // refuse before the stream opens.
        let mut writer_v2 = SessionWriter::new("session:cross-v2");
        writer_v2
            .session_start(
                "request-lifecycle",
                "evidence:v1",
                "rule:v1",
                crate::KCRYPTO_LIFECYCLE_V2,
            )
            .expect("v2 start emits");
        assert!(matches!(
            writer_v2.observation(&observation_record()),
            Err(crate::SessionWriteError::InvalidObservation { .. })
        ));
        let mut writer_v1 = SessionWriter::new("session:cross-v1");
        writer_v1
            .session_start(
                "request-lifecycle",
                "evidence:v1",
                "rule:v1",
                crate::KCRYPTO_LIFECYCLE_V1,
            )
            .expect("v1 start emits");
        assert!(matches!(
            writer_v1.observation(&observation_record_v2()),
            Err(crate::SessionWriteError::InvalidObservation { .. })
        ));
        let mut writer_bogus = SessionWriter::new("session:cross-bogus");
        assert!(matches!(
            writer_bogus.session_start(
                "request-lifecycle",
                "evidence:v1",
                "rule:v1",
                "kryprobe.kcrypto.lifecycle/v9",
            ),
            Err(crate::SessionWriteError::UnsupportedPayloadSchema)
        ));
        // Validator layer (stored-stream replay): a v2 envelope
        // pinning payload-v1 refuses at the start record.
        let mut writer = SessionWriter::new("session:cross-text-v2");
        writer
            .session_start(
                "request-lifecycle",
                "evidence:v1",
                "rule:v1",
                crate::KCRYPTO_LIFECYCLE_V2,
            )
            .expect("v2 start emits");
        writer
            .observation(&observation_record_v2())
            .expect("v2 observation emits");
        writer
            .coverage(1, 1, 0, vec![], 0, 0)
            .expect("coverage emits");
        writer.receipt(true, 1, 1, 0).expect("receipt emits");
        let v2_text = writer.into_string();
        let lied_pin = v2_text.replace(
            "\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v2\"",
            "\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\"",
        );
        assert!(
            !validate_lifecycle_session(&lied_pin).is_empty(),
            "v2 envelope pinning payload-v1 refuses"
        );
        // A v1 record inside the v2 stream refuses (pin mismatch).
        let lied_record = v2_text.replace(
            "\"schema\":\"kryprobe.kcrypto.lifecycle/v2\"",
            "\"schema\":\"kryprobe.kcrypto.lifecycle/v1\"",
        );
        assert!(
            !validate_lifecycle_session(&lied_record).is_empty(),
            "v1 record in a v2 stream refuses"
        );
        // An enriched record under the v1 const inside a v1 stream
        // refuses (the released six-key contract, tier-2 U2).
        let enriched_v1 = clean_stream().replacen(
            "\"duration_ns\":\"120\"",
            "\"duration_ns\":\"120\",\"tfm_flags\":0,\"tfm_flags_state\":\"known\",\"setkey_presence\":\"successful\"",
            1,
        );
        assert!(
            !validate_lifecycle_session(&enriched_v1).is_empty(),
            "enriched keys under the v1 const refuse"
        );
    }

    #[test]
    fn invalid_observation_refuses_at_writer() {
        let mut writer = SessionWriter::new("session:refuse");
        writer
            .session_start(
                "request-lifecycle",
                "evidence:v1",
                "rule:v1",
                crate::KCRYPTO_LIFECYCLE_V1,
            )
            .expect("start emits");
        let before = writer.finish().to_owned();
        let mut bad = observation_record();
        bad.as_object_mut().expect("object").remove("status");
        let err = writer
            .observation(&bad)
            .expect_err("invalid record must refuse");
        assert!(
            matches!(
                err,
                crate::SessionWriteError::InvalidObservation { nested } if nested > 0
            ),
            "typed refusal: {err}"
        );
        assert_eq!(writer.finish(), before, "failed emit appends nothing");
    }

    #[test]
    fn seq_gap_and_session_change_refuse() {
        let gapped = clean_stream().replacen("\"seq\":2", "\"seq\":3", 1);
        assert!(
            validate_lifecycle_session(&gapped)
                .iter()
                .any(|f| matches!(f, SessionFinding::SeqGap { .. })),
            "seq gap: {gapped}"
        );
        let moved = clean_stream().replacen("session:unit", "session:other", 1);
        assert!(
            validate_lifecycle_session(&moved)
                .iter()
                .any(|f| matches!(f, SessionFinding::SessionMismatch { .. })),
            "session change must refuse"
        );
    }

    fn start_line(seq: u64) -> String {
        format!(
            "{{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"session_start\",\
             \"session\":\"session:place\",\"seq\":{seq},\"profile\":\"request-lifecycle\",\
             \"source\":\"kernel-crypto\",\"evidence_version\":\"evidence:v1\",\
             \"rule_version\":\"rule:v1\",\
             \"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\"}}"
        )
    }

    fn receipt_line(seq: u64) -> String {
        format!(
            "{{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"session_receipt\",\
             \"session\":\"session:place\",\"seq\":{seq},\"verdict\":\"clean\",\
             \"admitted\":0,\"emitted\":0,\"unfinished\":0,\"loss\":{{}},\"truncated\":false}}"
        )
    }

    fn coverage_line(seq: u64) -> String {
        format!(
            "{{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"coverage\",\
             \"session\":\"session:place\",\"seq\":{seq},\"admitted\":0,\"emitted\":0,\
             \"unfinished\":0,\"loss\":{{}},\"unknown\":0,\"filtered\":0}}"
        )
    }

    #[test]
    fn receipt_placement_is_unique_and_last() {
        // Control: start + receipt validates clean.
        let clean = format!("{}\n{}\n", start_line(1), receipt_line(2));
        assert!(validate_lifecycle_session(&clean).is_empty());
        // A record after the receipt: receipt is not last.
        let stray = format!(
            "{}\n{}\n{}\n",
            start_line(1),
            receipt_line(2),
            coverage_line(3)
        );
        assert!(
            validate_lifecycle_session(&stray)
                .iter()
                .any(|f| matches!(f, SessionFinding::ReceiptNotLast { line: 2 })),
            "receipt must be last"
        );
        // Two receipts: the repeat is named.
        let dupla = format!(
            "{}\n{}\n{}\n",
            start_line(1),
            receipt_line(2),
            receipt_line(3)
        );
        assert!(
            validate_lifecycle_session(&dupla)
                .iter()
                .any(|f| matches!(f, SessionFinding::DuplicateReceipt { line: 3 })),
            "duplicate receipt must refuse"
        );
    }

    #[test]
    fn clean_verdict_requires_zero_loss_and_no_unfinished() {
        let mut writer = SessionWriter::new("session:lossy");
        writer
            .session_start(
                "request-lifecycle",
                "evidence:v1",
                "rule:v1",
                crate::KCRYPTO_LIFECYCLE_V1,
            )
            .expect("start emits");
        writer
            .receipt_partial(2, 2, 1, vec![("reserve", 3)])
            .expect("partial receipt emits");
        let text = writer.into_string();
        assert!(
            validate_lifecycle_session(&text).is_empty(),
            "honest partial receipt validates: {text}"
        );
        // Rewrite the verdict to clean: the validator must refuse a
        // clean claim over loss + unfinished work.
        let lied = text.replacen("\"partial\"", "\"clean\"", 1);
        let findings = validate_lifecycle_session(&lied);
        assert!(
            findings
                .iter()
                .any(|f| matches!(f, SessionFinding::InvalidCombination { .. })),
            "clean over loss/unfinished must refuse: {findings:?}"
        );
    }

    /// Reviewer round-1 bad-context probe, byte-exact: numeric
    /// request_id, v99 context marker, sentinel keys in submitter,
    /// string execution, array completion. Must refuse (P6-N2).
    const BAD_CONTEXT_PROBE: &str = "{\"evidence_version\":\"evidence:v1\",\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":\"request-lifecycle\",\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":1,\"session\":\"session:review\",\"source\":\"kernel-crypto\"}\n{\"kind\":\"observation\",\"record\":{\"duration_ns\":\"10\",\"request_id\":\"req:1\",\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"status\":0,\"terminal\":\"sync\",\"tfm_id\":null},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":2,\"session\":\"session:review\"}\n{\"completion\":[1,2,3],\"context_schema\":\"kryprobe.kcrypto.context/v99\",\"execution\":\"unversioned-garbage\",\"kind\":\"context\",\"request_id\":42,\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":3,\"session\":\"session:review\",\"submitter\":{\"arbitrary_buffer\":\"REVIEW_SENTINEL\",\"raw_kernel_pointer\":\"REVIEW_SENTINEL\"}}\n{\"admitted\":1,\"emitted\":1,\"filtered\":0,\"kind\":\"coverage\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":4,\"session\":\"session:review\",\"unfinished\":0,\"unknown\":0}\n{\"admitted\":1,\"emitted\":1,\"kind\":\"session_receipt\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":5,\"session\":\"session:review\",\"truncated\":false,\"unfinished\":0,\"verdict\":\"clean\"}\n";

    #[test]
    fn reviewer_bad_context_profile_refuses() {
        let findings = validate_lifecycle_session(BAD_CONTEXT_PROBE);
        assert!(
            !findings.is_empty(),
            "garbage context profile must refuse (P6-N2)"
        );
        // Input-free: the sentinel bytes never echo.
        for finding in &findings {
            assert!(
                !finding.to_string().contains("REVIEW_SENTINEL"),
                "input-free: {finding}"
            );
        }
    }

    #[test]
    fn bad_start_field_types_refuse() {
        // Reviewer probe: numeric profile, null source, array
        // evidence_version. Start fields are typed strings (P6-N2).
        let probe = "{\"evidence_version\":[],\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":42,\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":1,\"session\":\"session:review\",\"source\":null}\n{\"kind\":\"observation\",\"record\":{\"duration_ns\":\"10\",\"request_id\":\"req:1\",\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"status\":0,\"terminal\":\"sync\",\"tfm_id\":null},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":2,\"session\":\"session:review\"}\n{\"admitted\":1,\"emitted\":1,\"filtered\":0,\"kind\":\"coverage\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":3,\"session\":\"session:review\",\"unfinished\":0,\"unknown\":0}\n{\"admitted\":1,\"emitted\":1,\"kind\":\"session_receipt\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":4,\"session\":\"session:review\",\"truncated\":false,\"unfinished\":0,\"verdict\":\"clean\"}\n";
        assert!(
            !validate_lifecycle_session(probe).is_empty(),
            "mistyped start fields must refuse (P6-N2)"
        );
    }

    #[test]
    fn empty_session_refuses() {
        // Reviewer probe: constant-but-empty session. The header
        // session is non-empty and matches the schema pattern (P6-N2).
        let probe = "{\"evidence_version\":\"evidence:v1\",\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":\"request-lifecycle\",\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":1,\"session\":\"\",\"source\":\"kernel-crypto\"}\n{\"kind\":\"observation\",\"record\":{\"duration_ns\":\"10\",\"request_id\":\"req:1\",\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"status\":0,\"terminal\":\"sync\",\"tfm_id\":null},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":2,\"session\":\"\"}\n{\"admitted\":1,\"emitted\":1,\"filtered\":0,\"kind\":\"coverage\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":3,\"session\":\"\",\"unfinished\":0,\"unknown\":0}\n{\"admitted\":1,\"emitted\":1,\"kind\":\"session_receipt\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":4,\"session\":\"\",\"truncated\":false,\"unfinished\":0,\"verdict\":\"clean\"}\n";
        assert!(
            !validate_lifecycle_session(probe).is_empty(),
            "empty session must refuse (P6-N2)"
        );
    }

    #[test]
    fn session_shape_matches_schema_pattern() {
        // The header session matches the schema pattern
        // `^[a-z][a-z0-9_-]*:[A-Za-z0-9_.-]+$` (P6-N2): prefixed ids
        // pass, unprefixed/empty/malformed refuse.
        let stream_with = |session: &str| {
            format!(
                "{{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"session_start\",\"session\":\"{session}\",\"seq\":1,\"profile\":\"request-lifecycle\",\"source\":\"kernel-crypto\",\"evidence_version\":\"evidence:v1\",\"rule_version\":\"rule:v1\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\"}}\n{}",
                receipt_line(2).replace("session:place", session)
            )
        };
        for good in ["session:review", "live:run", "a:b", "s9:x-y_z.0"] {
            assert!(
                validate_lifecycle_session(&stream_with(good)).is_empty(),
                "session {good} validates"
            );
        }
        for bad in [
            "",
            "nosuchcolon",
            "SESSION:x",
            "1x:y",
            "a:",
            "a:b c",
            "a:b/c",
        ] {
            assert!(
                !validate_lifecycle_session(&stream_with(bad)).is_empty(),
                "session {bad:?} must refuse"
            );
        }
    }

    #[test]
    fn unknown_extra_envelope_keys_stay_permitted() {
        // Coordinator-rejected sub-leg, pinned PERMITTED (P6-N2):
        // unknown EXTRA envelope keys refuse nothing — the schema
        // sets no additionalProperties at the envelope level.
        let probe = "{\"arbitrary_buffer\":\"REVIEW_SENTINEL\",\"evidence_version\":\"evidence:v1\",\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":\"request-lifecycle\",\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":1,\"session\":\"session:review\",\"source\":\"kernel-crypto\"}\n{\"kind\":\"observation\",\"record\":{\"duration_ns\":\"10\",\"request_id\":\"req:1\",\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"status\":0,\"terminal\":\"sync\",\"tfm_id\":null},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":2,\"session\":\"session:review\"}\n{\"admitted\":1,\"emitted\":1,\"filtered\":0,\"kind\":\"coverage\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":3,\"session\":\"session:review\",\"unfinished\":0,\"unknown\":0}\n{\"admitted\":1,\"emitted\":1,\"kind\":\"session_receipt\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":4,\"session\":\"session:review\",\"truncated\":false,\"unfinished\":0,\"verdict\":\"clean\"}\n";
        assert!(
            validate_lifecycle_session(probe).is_empty(),
            "extra envelope keys stay permitted (rejected sub-leg, pinned)"
        );
    }

    fn honest_context_line() -> String {
        "{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"context\",\"session\":\"session:ctx\",\"seq\":3,\"context_schema\":\"kryprobe.kcrypto.context/v1\",\"request_id\":\"req:ctx-1\",\"submitter\":{\"pid\":101,\"tgid\":100,\"start_marker\":50000,\"comm\":\"bash\",\"uid\":1000,\"cgroup\":7,\"ppid\":1,\"stack\":\"sampled\"},\"execution\":{\"kind\":\"process\",\"lifetime\":{\"pid\":101,\"tgid\":100,\"start_marker\":50000},\"handoff\":null},\"completion\":{\"kind\":\"process\",\"lifetime\":{\"pid\":101,\"tgid\":100,\"start_marker\":50000},\"handoff\":null,\"follows_request\":true}}".to_owned()
    }

    #[test]
    fn honest_context_record_validates() {
        // Positive control (P6-N2): a fully-shaped context-v1 record
        // rides a clean stream.
        let stream = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            start_line(1).replace("session:place", "session:ctx"),
            "{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"observation\",\"session\":\"session:ctx\",\"seq\":2,\"record\":{\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"request_id\":\"req:ctx-1\",\"tfm_id\":null,\"terminal\":\"sync\",\"status\":0,\"duration_ns\":\"10\"}}",
            honest_context_line(),
            coverage_line(4).replace("session:place", "session:ctx"),
            receipt_line(5).replace("session:place", "session:ctx"),
        );
        assert!(
            validate_lifecycle_session(&stream).is_empty(),
            "honest context validates: {}",
            validate_lifecycle_session(&stream)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        );
    }

    fn unobserved_context_line() -> String {
        "{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"context\",\"session\":\"session:ctx\",\"seq\":3,\"context_schema\":\"kryprobe.kcrypto.context/v1\",\"request_id\":\"req:ctx-9\",\"submitter\":null,\"execution\":{\"kind\":\"unknown\",\"lifetime\":null,\"handoff\":null},\"completion\":null}".to_owned()
    }

    #[test]
    fn unobserved_contexts_validate_explicitly() {
        // Positive control (P6-N2): null submitter, unknown
        // execution, null completion — the explicit-unavailable
        // wire shape validates.
        let stream = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            start_line(1).replace("session:place", "session:ctx"),
            "{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"observation\",\"session\":\"session:ctx\",\"seq\":2,\"record\":{\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"request_id\":\"req:ctx-9\",\"tfm_id\":null,\"terminal\":\"unknown\",\"status\":null,\"duration_ns\":null}}",
            unobserved_context_line(),
            coverage_line(4).replace("session:place", "session:ctx"),
            receipt_line(5).replace("session:place", "session:ctx"),
        );
        assert!(
            validate_lifecycle_session(&stream).is_empty(),
            "unobserved context validates"
        );
    }

    #[test]
    fn unknown_execution_naming_a_lifetime_refuses() {
        // An `unknown` site beside a non-null lifetime contradicts
        // the kind (P6-N2).
        let line = unobserved_context_line().replace(
            "\"execution\":{\"kind\":\"unknown\",\"lifetime\":null,\"handoff\":null}",
            "\"execution\":{\"kind\":\"unknown\",\"lifetime\":{\"pid\":1,\"tgid\":1,\"start_marker\":null},\"handoff\":null}",
        );
        let stream = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            start_line(1).replace("session:place", "session:ctx"),
            "{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"observation\",\"session\":\"session:ctx\",\"seq\":2,\"record\":{\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"request_id\":\"req:ctx-9\",\"tfm_id\":null,\"terminal\":\"unknown\",\"status\":null,\"duration_ns\":null}}",
            line,
            coverage_line(4).replace("session:place", "session:ctx"),
            receipt_line(5).replace("session:place", "session:ctx"),
        );
        assert!(
            validate_lifecycle_session(&stream)
                .iter()
                .any(|f| matches!(f, SessionFinding::InvalidCombination { .. })),
            "unknown site naming a lifetime must refuse"
        );
    }

    /// Reviewer round-1 broken-equation probe, byte-exact: receipt
    /// admitted/emitted 500/0 over a clean claim. Must refuse (P6-N1).
    const BROKEN_EQUATION_PROBE: &str = "{\"evidence_version\":\"evidence:v1\",\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":\"request-lifecycle\",\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":1,\"session\":\"session:review\",\"source\":\"kernel-crypto\"}\n{\"kind\":\"observation\",\"record\":{\"duration_ns\":\"10\",\"request_id\":\"req:1\",\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"status\":0,\"terminal\":\"sync\",\"tfm_id\":null},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":2,\"session\":\"session:review\"}\n{\"admitted\":1,\"emitted\":1,\"filtered\":0,\"kind\":\"coverage\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":3,\"session\":\"session:review\",\"unfinished\":0,\"unknown\":0}\n{\"admitted\":500,\"emitted\":0,\"kind\":\"session_receipt\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":4,\"session\":\"session:review\",\"truncated\":false,\"unfinished\":0,\"verdict\":\"clean\"}\n";

    #[test]
    fn broken_receipt_equation_refuses() {
        let findings = validate_lifecycle_session(BROKEN_EQUATION_PROBE);
        assert!(
            findings
                .iter()
                .any(|f| matches!(f, SessionFinding::InvalidCombination { .. })),
            "500/0 receipt must refuse the equation (P6-N1): {findings:?}"
        );
    }

    #[test]
    fn duplicate_session_start_refuses() {
        // Reviewer probe: honest producers emit exactly one start —
        // a second start is a splice/corruption marker (P6-N1).
        let probe = "{\"evidence_version\":\"evidence:v1\",\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":\"request-lifecycle\",\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":1,\"session\":\"session:review\",\"source\":\"kernel-crypto\"}\n{\"evidence_version\":\"evidence:v1\",\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":\"request-lifecycle\",\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":2,\"session\":\"session:review\",\"source\":\"kernel-crypto\"}\n{\"kind\":\"observation\",\"record\":{\"duration_ns\":\"10\",\"request_id\":\"req:1\",\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"status\":0,\"terminal\":\"sync\",\"tfm_id\":null},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":3,\"session\":\"session:review\"}\n{\"admitted\":1,\"emitted\":1,\"filtered\":0,\"kind\":\"coverage\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":4,\"session\":\"session:review\",\"unfinished\":0,\"unknown\":0}\n{\"admitted\":1,\"emitted\":1,\"kind\":\"session_receipt\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":5,\"session\":\"session:review\",\"truncated\":false,\"unfinished\":0,\"verdict\":\"clean\"}\n";
        assert!(
            !validate_lifecycle_session(probe).is_empty(),
            "duplicate session_start must refuse (P6-N1)"
        );
    }

    #[test]
    fn receipt_loss_below_coverage_refuses() {
        // Reviewer probe: coverage counts kernel.reserve=9 while the
        // receipt claims empty loss — the receipt per-stage loss must
        // cover every coverage per-stage loss (P6-N1).
        let probe = "{\"evidence_version\":\"evidence:v1\",\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":\"request-lifecycle\",\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":1,\"session\":\"session:review\",\"source\":\"kernel-crypto\"}\n{\"kind\":\"observation\",\"record\":{\"duration_ns\":\"10\",\"request_id\":\"req:1\",\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"status\":0,\"terminal\":\"sync\",\"tfm_id\":null},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":2,\"session\":\"session:review\"}\n{\"admitted\":1,\"emitted\":1,\"filtered\":0,\"kind\":\"coverage\",\"loss\":{\"kernel.reserve\":9},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":3,\"session\":\"session:review\",\"unfinished\":0,\"unknown\":0}\n{\"admitted\":1,\"emitted\":1,\"kind\":\"session_receipt\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":4,\"session\":\"session:review\",\"truncated\":false,\"unfinished\":0,\"verdict\":\"clean\"}\n";
        let findings = validate_lifecycle_session(probe);
        assert!(
            findings
                .iter()
                .any(|f| matches!(f, SessionFinding::InvalidCombination { .. })),
            "loss below coverage must refuse (P6-N1): {findings:?}"
        );
        for finding in &findings {
            assert!(
                !finding.to_string().contains("kernel.reserve"),
                "stage names never echo: {finding}"
            );
        }
    }

    #[test]
    fn unfinished_above_emitted_refuses() {
        // `unfinished` is a subset of `emitted` (drained truthless by
        // finish): unfinished > emitted contradicts the equation.
        let stream = format!(
            "{}\n{}\n",
            start_line(1),
            receipt_line(2)
                .replacen("\"emitted\":0", "\"emitted\":1", 1)
                .replacen("\"unfinished\":0", "\"unfinished\":2", 1)
                .replacen("\"clean\"", "\"partial\"", 1),
        );
        assert!(
            validate_lifecycle_session(&stream)
                .iter()
                .any(|f| matches!(f, SessionFinding::InvalidCombination { .. })),
            "unfinished above emitted must refuse (P6-N1)"
        );
    }

    #[test]
    fn honest_partial_receipt_with_loss_superset_validates() {
        // Positive control (P6-N1): honest 4/4/0 guest-shaped receipt
        // over a coverage record with a per-stage loss the receipt
        // covers validates.
        let stream = format!(
            "{}\n{}\n{}\n",
            start_line(1),
            "{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"coverage\",\"session\":\"session:place\",\"seq\":2,\"admitted\":4,\"emitted\":4,\"unfinished\":0,\"loss\":{\"decode.bad_records\":2},\"unknown\":0,\"filtered\":0}",
            "{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"session_receipt\",\"session\":\"session:place\",\"seq\":3,\"verdict\":\"partial\",\"admitted\":4,\"emitted\":4,\"unfinished\":0,\"loss\":{\"decode.bad_records\":2},\"truncated\":false}",
        );
        assert!(
            validate_lifecycle_session(&stream).is_empty(),
            "honest loss-carrying partial validates"
        );
    }

    #[test]
    fn removed_observation_stays_permitted() {
        // Coordinator-REJECTED leg, pinned PERMITTED (P6-N1): the
        // equation is receipt-side (admitted == emitted); the
        // observation COUNT is not reconciled against emitted (the
        // pinned clean control itself emits 2 with one observation,
        // and the omitted-counter design counts driver-side drops).
        let probe = "{\"evidence_version\":\"evidence:v1\",\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":\"request-lifecycle\",\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":1,\"session\":\"session:review\",\"source\":\"kernel-crypto\"}\n{\"admitted\":1,\"emitted\":1,\"filtered\":0,\"kind\":\"coverage\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":2,\"session\":\"session:review\",\"unfinished\":0,\"unknown\":0}\n{\"admitted\":1,\"emitted\":1,\"kind\":\"session_receipt\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":3,\"session\":\"session:review\",\"truncated\":false,\"unfinished\":0,\"verdict\":\"clean\"}\n";
        assert!(
            validate_lifecycle_session(probe).is_empty(),
            "observation-count reconciliation stays out (rejected leg, pinned)"
        );
    }

    #[test]
    fn unknown_terminal_clean_receipt_stays_permitted() {
        // Coordinator-REJECTED leg, pinned PERMITTED (P6-N1): the ADR
        // clean rule omits unknown — Unknown terminals are honest
        // P4/P5 accounting and the receipt carries no unknown field.
        let probe = "{\"evidence_version\":\"evidence:v1\",\"kind\":\"session_start\",\"payload_schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"profile\":\"request-lifecycle\",\"rule_version\":\"rule:v1\",\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":1,\"session\":\"session:review\",\"source\":\"kernel-crypto\"}\n{\"kind\":\"observation\",\"record\":{\"duration_ns\":null,\"request_id\":\"req:1\",\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"status\":null,\"terminal\":\"unknown\",\"tfm_id\":null},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":2,\"session\":\"session:review\"}\n{\"admitted\":1,\"emitted\":1,\"filtered\":0,\"kind\":\"coverage\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":3,\"session\":\"session:review\",\"unfinished\":0,\"unknown\":1}\n{\"admitted\":1,\"emitted\":1,\"kind\":\"session_receipt\",\"loss\":{},\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"seq\":4,\"session\":\"session:review\",\"truncated\":false,\"unfinished\":0,\"verdict\":\"clean\"}\n";
        assert!(
            validate_lifecycle_session(probe).is_empty(),
            "unknown-terminal clean stays permitted (rejected leg, pinned)"
        );
    }

    #[test]
    fn malformed_lines_refuse_input_free() {
        assert_eq!(
            validate_lifecycle_session(""),
            vec![SessionFinding::EmptyStream]
        );
        let garbage = "{not json}\n";
        assert!(
            validate_lifecycle_session(garbage)
                .iter()
                .any(|f| matches!(f, SessionFinding::Unparseable { line: 1 })),
            "unparseable line refuses"
        );
        // Findings never echo rejected bytes.
        for finding in validate_lifecycle_session(garbage) {
            assert!(
                !finding.to_string().contains("not json"),
                "input-free: {finding}"
            );
        }
    }

    use super::{
        LifecycleVerdict, MAX_COVERAGE_LOSS_STAGES, SessionValidator,
        validate_lifecycle_session_reader,
    };
    use crate::MAX_VALIDATE_LINE_BYTES;
    use std::io::Cursor;

    /// Drives the `&str` entry through the incremental validator so
    /// both findings and replay compare against the reader entry.
    fn validate_incremental(text: &str) -> (Vec<SessionFinding>, Option<super::LifecycleReplay>) {
        let mut validator = SessionValidator::new();
        for (index, line) in text.lines().enumerate() {
            validator.push_line(index + 1, line);
        }
        validator.finish()
    }

    #[test]
    fn reader_matches_str_on_findings_and_replay() {
        let clean = clean_stream();
        let unterminated = clean.trim_end().to_owned();
        for text in [
            clean.as_str(),
            unterminated.as_str(),
            BAD_CONTEXT_PROBE,
            BROKEN_EQUATION_PROBE,
            "{not json}\n",
            "",
        ] {
            let (str_findings, str_replay) = validate_incremental(text);
            let (reader_findings, reader_replay) =
                validate_lifecycle_session_reader(Cursor::new(text.as_bytes()));
            assert_eq!(
                validate_lifecycle_session(text),
                str_findings,
                "delegation matches: {text:?}"
            );
            assert_eq!(reader_findings, str_findings, "findings match: {text:?}");
            assert_eq!(reader_replay, str_replay, "replay matches: {text:?}");
        }
        // The clean stream replays; the broken ones do not.
        assert!(validate_incremental(&clean).1.is_some());
        assert!(validate_incremental(BROKEN_EQUATION_PROBE).1.is_none());
    }

    #[test]
    fn findings_cap_appends_truncation_marker() {
        // 20 garbage lines + the missing receipt = 21 findings;
        // cap 5 retains the first five and counts the rest.
        let mut validator = SessionValidator::with_max_findings(5);
        for line_no in 1..=20 {
            validator.push_line(line_no, "{not json}");
        }
        let (findings, replay) = validator.finish();
        assert!(replay.is_none(), "findings beat replay");
        assert_eq!(findings.len(), 6, "five retained plus the marker");
        assert!(
            findings[..5]
                .iter()
                .enumerate()
                .all(|(index, finding)| matches!(
                    finding,
                    SessionFinding::Unparseable { line } if *line == index + 1
                )),
            "first five retained in order: {findings:?}"
        );
        assert_eq!(
            findings[5],
            SessionFinding::Truncated { dropped: 16 },
            "marker counts the rest"
        );
        assert_eq!(findings[5].to_string(), "+16 further finding(s) truncated");
    }

    fn loss_stream(coverage_losses: &[&str], receipt_loss: &str) -> String {
        // start(1) + one coverage per entry + one partial receipt,
        // dense seqs, 4/4/0 equation throughout.
        let mut lines = vec![start_line(1)];
        for (index, loss) in coverage_losses.iter().enumerate() {
            lines.push(format!(
                "{{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"coverage\",\
                 \"session\":\"session:place\",\"seq\":{},\"admitted\":4,\"emitted\":4,\
                 \"unfinished\":0,\"loss\":{{{}}},\"unknown\":0,\"filtered\":0}}",
                index + 2,
                loss
            ));
        }
        lines.push(format!(
            "{{\"schema\":\"kryprobe.kcrypto.lifecycle-session/v1\",\"kind\":\"session_receipt\",\
             \"session\":\"session:place\",\"seq\":{},\"verdict\":\"partial\",\
             \"admitted\":4,\"emitted\":4,\"unfinished\":0,\"loss\":{{{}}},\"truncated\":false}}",
            coverage_losses.len() + 2,
            receipt_loss
        ));
        lines.join("\n") + "\n"
    }

    #[test]
    fn receipt_covers_running_loss_maxima() {
        // Maxima across records (a:5, b:1): a covering receipt
        // validates, a receipt below any maximum refuses.
        let covered = loss_stream(&["\"a\":2", "\"a\":5,\"b\":1"], "\"a\":5,\"b\":1");
        assert!(
            validate_lifecycle_session(&covered).is_empty(),
            "maxima covered: {covered}"
        );
        let below = loss_stream(&["\"a\":2", "\"a\":5,\"b\":1"], "\"a\":4,\"b\":1");
        let findings = validate_lifecycle_session(&below);
        assert!(
            findings.iter().any(
                |finding| matches!(finding, SessionFinding::InvalidCombination { detail, .. } if detail == "receipt loss below coverage loss")
            ),
            "below-maximum refuses: {findings:?}"
        );
        for finding in &findings {
            let rendered = finding.to_string();
            assert!(
                !rendered.contains("\"a\"") && !rendered.contains("\"b\""),
                "stage names never echo: {rendered}"
            );
        }
    }

    #[test]
    fn receipt_below_early_maximum_refuses() {
        // Decreasing maxima (a:5, then a:1): the receipt must cover
        // the RUNNING maximum — a receipt matching only the last
        // record refuses (last-record-only accounting would pass
        // it, and a receipt covering the early maximum validates).
        let covered = loss_stream(&["\"a\":5", "\"a\":1"], "\"a\":5");
        assert!(
            validate_lifecycle_session(&covered).is_empty(),
            "early maximum covered: {covered}"
        );
        let below = loss_stream(&["\"a\":5", "\"a\":1"], "\"a\":1");
        let findings = validate_lifecycle_session(&below);
        assert!(
            findings.iter().any(
                |finding| matches!(finding, SessionFinding::InvalidCombination { detail, .. } if detail == "receipt loss below coverage loss")
            ),
            "receipt below the early maximum refuses: {findings:?}"
        );
    }

    #[test]
    fn sixty_fifth_loss_stage_fails_closed() {
        // 64 distinct stages validate (boundary); the 65th fails
        // closed even when the receipt covers every stage.
        let stages: Vec<String> = (0..65).map(|n| format!("\"s{n:02}\":1")).collect();
        let full = stages.join(",");
        let sixty_four_map = stages[..64].join(",");
        let ok = loss_stream(&[&sixty_four_map], &sixty_four_map);
        assert!(
            validate_lifecycle_session(&ok).is_empty(),
            "64 stages validate"
        );
        let over = loss_stream(&[&full], &full);
        let findings = validate_lifecycle_session(&over);
        assert!(
            findings
                .iter()
                .any(|finding| matches!(finding, SessionFinding::TooManyLossStages { line: 2 })),
            "65th stage fails closed: {findings:?}"
        );
        for finding in &findings {
            assert!(
                !finding.to_string().contains("s0"),
                "stage names never echo: {finding}"
            );
        }
        assert_eq!(MAX_COVERAGE_LOSS_STAGES, 64, "cap pins at 64");
    }

    #[test]
    fn sixty_fifth_loss_stage_on_later_line_fails_closed() {
        // The 64-stage cap is stream-global (running maxima), not
        // per-record: 64 stages on one coverage line plus a 65th on
        // a LATER line fails closed (a per-record cap would pass
        // both lines), even when the receipt covers every stage.
        let stages: Vec<String> = (0..65).map(|n| format!("\"s{n:02}\":1")).collect();
        let first = stages[..64].join(",");
        let receipt = stages.join(",");
        let stream = loss_stream(&[&first, &stages[64]], &receipt);
        let findings = validate_lifecycle_session(&stream);
        assert!(
            findings
                .iter()
                .any(|finding| matches!(finding, SessionFinding::TooManyLossStages { line: 3 })),
            "65th stage on a later line fails closed: {findings:?}"
        );
        for finding in &findings {
            assert!(
                !finding.to_string().contains("s64"),
                "stage names never echo: {finding}"
            );
        }
    }

    #[test]
    fn replay_renders_exact_allowlisted_text() {
        // Verbatim render over the writer-clean stream.
        let (findings, replay) =
            validate_lifecycle_session_reader(Cursor::new(clean_stream().as_bytes()));
        assert!(findings.is_empty(), "clean stream: {findings:?}");
        let replay = replay.expect("populated when findings empty");
        assert_eq!(replay.verdict(), LifecycleVerdict::Clean);
        assert_eq!(
            replay.render_text(),
            "lifecycle-session v1 verdict=clean\n\
             receipt: admitted=2 emitted=2 unfinished=0 loss=0 truncated=false\n\
             coverage: admitted=2 emitted=2 unfinished=0 loss=0 unknown=0 filtered=0\n"
        );
        // Coverage omitted iff no coverage record.
        let bare = format!("{}\n{}\n", start_line(1), receipt_line(2));
        let (findings, replay) = validate_lifecycle_session_reader(Cursor::new(bare.as_bytes()));
        assert!(findings.is_empty(), "bare stream: {findings:?}");
        assert_eq!(
            replay.expect("replay").render_text(),
            "lifecycle-session v1 verdict=clean\n\
             receipt: admitted=0 emitted=0 unfinished=0 loss=0 truncated=false\n"
        );
        // Truncated verdict renders (exit selection is the caller's).
        let truncated = bare.replacen("\"clean\"", "\"truncated\"", 1).replacen(
            "\"truncated\":false",
            "\"truncated\":true",
            1,
        );
        let (findings, replay) =
            validate_lifecycle_session_reader(Cursor::new(truncated.as_bytes()));
        assert!(findings.is_empty(), "truncated verdict: {findings:?}");
        let replay = replay.expect("replay");
        assert_eq!(replay.verdict(), LifecycleVerdict::Truncated);
        assert!(
            replay
                .render_text()
                .starts_with("lifecycle-session v1 verdict=truncated\n"),
            "verdict renders"
        );
    }

    #[test]
    fn reader_overlong_lines_discard_and_continue() {
        // A mid-stream overlong line (no newline within the
        // allowance): Overlong at its line, then the stream
        // continues (the receipt lands — with its own SeqGap, since
        // the skipped line consumed no seq).
        let fat = "x".repeat(MAX_VALIDATE_LINE_BYTES + 100);
        let stream = format!("{}\n{fat}\n{}\n", start_line(1), receipt_line(3));
        let (findings, replay) = validate_lifecycle_session_reader(Cursor::new(stream.as_bytes()));
        assert!(replay.is_none());
        assert!(
            findings.contains(&SessionFinding::Overlong { line: 2 }),
            "overlong named: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|finding| matches!(finding, SessionFinding::SeqGap { line: 3, .. })),
            "stream continues past the discard: {findings:?}"
        );
        // Complete-but-fat line (newline inside the allowance):
        // identical finding, no discard needed.
        let edge = "x".repeat(MAX_VALIDATE_LINE_BYTES + 1);
        let stream = format!("{}\n{edge}\n{}\n", start_line(1), receipt_line(3));
        let (findings, _) = validate_lifecycle_session_reader(Cursor::new(stream.as_bytes()));
        assert!(
            findings.contains(&SessionFinding::Overlong { line: 2 }),
            "complete overlong named: {findings:?}"
        );
        // The `&str` entry refuses the same line identically.
        assert_eq!(
            validate_lifecycle_session(&edge),
            vec![
                SessionFinding::Overlong { line: 1 },
                SessionFinding::MissingReceipt
            ]
        );
    }

    #[test]
    fn reader_bad_utf8_continues_and_io_error_aborts() {
        // Bad UTF-8 mid-stream: Unparseable at its line, then the
        // stream continues.
        let mut bytes = format!("{}\n", start_line(1)).into_bytes();
        bytes.extend_from_slice(b"\xff\xfe\n");
        bytes.extend_from_slice(format!("{}\n", receipt_line(3)).as_bytes());
        let (findings, replay) = validate_lifecycle_session_reader(Cursor::new(&bytes));
        assert!(replay.is_none());
        assert!(
            findings.contains(&SessionFinding::Unparseable { line: 2 }),
            "bad UTF-8 named: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|finding| matches!(finding, SessionFinding::SeqGap { line: 3, .. })),
            "stream continues past bad UTF-8: {findings:?}"
        );
        // I/O error mid-stream: Unparseable at the line in progress,
        // then abort (nothing past the error is examined).
        struct FailingRead {
            bytes: Vec<u8>,
            fail_after: usize,
            read_total: usize,
        }
        impl std::io::Read for FailingRead {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.read_total >= self.fail_after {
                    return Err(std::io::Error::other("scripted read failure"));
                }
                let end = (self.read_total + buf.len()).min(self.fail_after);
                let n = end - self.read_total;
                buf[..n].copy_from_slice(&self.bytes[self.read_total..end]);
                self.read_total = end;
                Ok(n)
            }
        }
        let line_one = format!("{}\n", start_line(1)).into_bytes();
        let mut full = line_one.clone();
        full.extend_from_slice(format!("{}\n", receipt_line(2)).as_bytes());
        let failing = FailingRead {
            bytes: full,
            fail_after: line_one.len() + 5,
            read_total: 0,
        };
        let (findings, replay) =
            validate_lifecycle_session_reader(std::io::BufReader::new(failing));
        assert!(replay.is_none());
        assert!(
            findings.contains(&SessionFinding::Unparseable { line: 2 }),
            "I/O error named at the line in progress: {findings:?}"
        );
        assert!(
            findings.iter().all(|finding| !matches!(
                finding,
                SessionFinding::Unparseable { line } if *line > 2
            )),
            "abort examines nothing past the error: {findings:?}"
        );
    }
}
