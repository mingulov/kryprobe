// SPDX-License-Identifier: GPL-3.0-or-later
//! api-return-session/v1 producer (v0.5.0 P2B): the raw API-return
//! session stream carrying `pre_live` rows (before the counted canary
//! declared live) alongside measured rows, the readiness receipt, and
//! the terminal receipt.
//!
//! The split point is the P2A receipt's `live_since`: the live ingestor
//! retains the as-of-`live_since` boundary (per-`(kh, tgid)` cumulative
//! calls from the deciding gate sample) and [`assemble_api_session`]
//! subtracts it from the terminal cumulative rows. Measured rows
//! therefore exclude pre-live calls exactly for settled rows; the
//! boundary is a mid-session (non-atomic) read, so in-flight foreign
//! rows may mis-split by their in-flight counts, and a torn boundary
//! overcount clamps via `min` (the quiescent terminal stays truth).
//! Rows are never fabricated: zero-call sides emit no row, and a
//! session without a live declaration retains every row `pre_live`.
//!
//! Sibling of [`session`](crate::session) (which owns lifecycle
//! sessions); the typed model + validator live in
//! [`api_return_session_v1`](crate::validate::api_return_session_v1).
//!
//! A failed session also marks the v4 workload report beside it: its
//! window reads `interrupted` and its stop reason is the one given in
//! the session. A v4 `complete` with a readiness receipt therefore
//! means that the closing loss check passed. The shared `session_id`
//! binds the two files. A capture without the readiness gate has no
//! session file and no such check; its v4 report carries no receipt.
//! Ledger and coverage stay partial in every live report.

use crate::intervals::aligned;
use crate::sanitize_cell;
use crate::validate::api_return_session_v1::{
    ApiReturnRow, ApiReturnSession, ApiSessionTerminal, ReadinessReceipt, RowPhase,
};
use crate::workload::{OP_WORDS, RESULT_WORDS, code_word};
use kryprobe_core::workload::{ExecutionKind, SnapshotConsistency};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

/// One terminal `(kh, tgid)` row: native identity plus the terminal
/// cumulative calls and the who identity. Built by the live ingestor
/// (which owns the snapshot parses and the KCTX `start_ns`
/// enrichment); the split is pure over these inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTerminalRow {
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
    /// Process lifetime discriminator (0 = unenriched/unreadable).
    pub start_ns: u64,
    /// Observed execution kind.
    pub execution_kind: ExecutionKind,
    /// Terminal cumulative calls for this `(kh, tgid)`.
    pub calls: u64,
}

/// One boundary row: cumulative calls per `(kh, tgid)` as of
/// `live_since` (from the deciding gate sample).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionBoundaryRow {
    /// Row identity hash.
    pub kh: u64,
    /// Attributed thread-group id.
    pub tgid: u32,
    /// Cumulative calls at the deciding poll.
    pub calls: u64,
}

/// Producer input: the readiness receipt, the boundary, the terminal
/// rows, and the terminal receipt. Pure data — no host reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiSessionAssembly {
    /// Session id (32 lowercase hex chars).
    pub session_id: String,
    /// Execution-kernel identity (non-empty, within 128 bytes).
    pub kernel_identity: String,
    /// Counted-canary readiness receipt (live XOR failure).
    pub readiness: ReadinessReceipt,
    /// As-of-`live_since` boundary rows (empty when no live
    /// declaration — every terminal row then retains `pre_live`).
    pub boundary: Vec<SessionBoundaryRow>,
    /// Pre-live row stamp (strictly below `live_since`; ignored
    /// when no live declaration, where rows stamp terminal time).
    pub pre_stamp_ns: u64,
    /// Terminal cumulative rows, one per `(kh, tgid)`.
    pub terminal_rows: Vec<SessionTerminalRow>,
    /// Terminal sample time (interval end, monotonic-boot ns).
    pub terminal_ns: u64,
    /// Session start lower bound (interval start when no live
    /// declaration; otherwise the interval starts at `live_since`).
    pub started_ns: u64,
    /// Fence consistency qualifying the interval.
    pub consistency: SnapshotConsistency,
    /// Terminal receipt (complete/interrupted/failed + reason).
    pub terminal: ApiSessionTerminal,
}

/// Typed producer refusal. Diagnostics are static: they name the
/// rule, never input bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiSessionBuildError {
    /// The assembled session fails its own validation (the
    /// validator's static defect count).
    Refused(String),
}

impl std::fmt::Display for ApiSessionBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(detail) => write!(f, "api-return session refused: {detail}"),
        }
    }
}

impl std::error::Error for ApiSessionBuildError {}

/// Assemble one api-return session: split every terminal row at the
/// `live_since` boundary, stamp phases, sort deterministically by
/// `(phase, kh, tgid)`, then validate through the crate validator
/// (an assembly that fails its own schema refuses — never a
/// half-built session).
pub fn assemble_api_session(
    input: ApiSessionAssembly,
) -> Result<ApiReturnSession, ApiSessionBuildError> {
    let live_since = input.readiness.live_since_ns;
    let boundary: HashMap<(u64, u32), u64> = input
        .boundary
        .iter()
        .map(|row| ((row.kh, row.tgid), row.calls))
        .collect();
    let mut rows = Vec::new();
    for terminal in &input.terminal_rows {
        if terminal.calls == 0 {
            continue;
        }
        let base = ApiReturnRow {
            phase: RowPhase::PreLive,
            ts_ns: input.terminal_ns,
            kh: terminal.kh,
            family: terminal.family,
            op: terminal.op,
            result: terminal.result,
            context: terminal.context,
            algorithm: terminal.algorithm.clone(),
            driver: terminal.driver.clone(),
            cgroup_id: terminal.cgroup_id,
            tgid: terminal.tgid,
            uid: terminal.uid,
            start_ns: terminal.start_ns,
            execution_kind: terminal.execution_kind,
            calls: terminal.calls,
        };
        if live_since.is_none() {
            // No live declaration: every row retains pre_live at
            // terminal time (phase coherence needs no boundary).
            rows.push(base);
            continue;
        }
        // Torn-boundary clamp: the mid-session boundary read may
        // overcount an in-flight row (per-CPU fold race), but the
        // quiescent terminal is truth — pre-live never exceeds it.
        // Cross-surface note (tier-1 finding 2): under such a tear
        // v1 clamps the whole (kh,tgid) group to pre-live while the
        // workload split keeps fully-measured rows measured — the
        // two surfaces can diverge by the torn delta. Bounded by the
        // documented race; legs are idle-exact.
        let pre = boundary
            .get(&(terminal.kh, terminal.tgid))
            .copied()
            .unwrap_or(0)
            .min(terminal.calls);
        if pre > 0 {
            rows.push(ApiReturnRow {
                phase: RowPhase::PreLive,
                ts_ns: input.pre_stamp_ns,
                calls: pre,
                ..base.clone()
            });
        }
        if terminal.calls > pre {
            rows.push(ApiReturnRow {
                phase: RowPhase::Measured,
                ts_ns: input.terminal_ns,
                calls: terminal.calls - pre,
                ..base
            });
        }
    }
    rows.sort_by_key(|row| {
        (
            match row.phase {
                RowPhase::PreLive => 0u8,
                RowPhase::Measured => 1u8,
            },
            row.kh,
            row.tgid,
        )
    });
    let session = ApiReturnSession {
        session_id: input.session_id,
        kernel_identity: input.kernel_identity,
        interval_start_ns: live_since.unwrap_or(input.started_ns),
        interval_end_ns: input.terminal_ns,
        consistency: input.consistency,
        readiness: input.readiness,
        rows,
        terminal: input.terminal,
    };
    // The assembly proves itself: encode validates through the same
    // validator replay uses (defects refuse with static counts).
    session
        .to_json_bytes()
        .map_err(ApiSessionBuildError::Refused)?;
    Ok(session)
}

impl ApiReturnSession {
    /// The calls of the measurement as a table, busiest first.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut calls: BTreeMap<_, u64> = BTreeMap::new();
        for row in self.measured_rows() {
            let driver = row.driver.as_deref().unwrap_or("-");
            let key = (
                row.tgid,
                row.uid,
                &row.algorithm,
                driver,
                row.op,
                row.result,
            );
            let sum = calls.entry(key).or_default();
            *sum = sum.saturating_add(row.calls);
        }
        let mut calls: Vec<_> = calls.into_iter().collect();
        calls.sort_by_key(|(_, calls)| std::cmp::Reverse(*calls));
        let heading = [
            "PID",
            "UID",
            "ALGORITHM",
            "DRIVER",
            "OPERATION",
            "RESULT",
            "CALLS",
        ];
        let mut table = vec![heading.map(str::to_owned).to_vec()];
        table.extend(calls.into_iter().map(|(key, calls)| {
            let (pid, uid, algorithm, driver, operation, result) = key;
            vec![
                pid.to_string(),
                uid.to_string(),
                sanitize_cell(algorithm),
                sanitize_cell(driver),
                code_word(&OP_WORDS, operation),
                code_word(&RESULT_WORDS, result),
                calls.to_string(),
            ]
        }));
        let seconds = self.interval_end_ns.saturating_sub(self.interval_start_ns) / 1_000_000_000;
        let mut out = format!(
            "{seconds} s, kernel {}\n  {} calls, {}",
            sanitize_cell(&self.kernel_identity),
            self.measured_calls(),
            self.terminal.state.wire_name(),
        );
        if let Some(reason) = &self.terminal.stop_reason {
            let _ = write!(out, ": {}", sanitize_cell(reason));
        }
        out.push_str("\n  calls inside other calls count too, such as ctr(aes) for gcm(aes)");
        let before = (self.pre_live_rows()).fold(0u64, |sum, row| sum.saturating_add(row.calls));
        if before > 0 {
            let _ = write!(
                out,
                "\n  before the measurement, not in the table: {before} calls"
            );
        }
        out.push_str("\n\n");
        out.push_str(&aligned(&table, 1));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::api_return_session_v1::{
        ApiSessionTerminal, ApiTerminalState, AttachCoverage,
    };

    const SESSION: &str = "0123456789abcdef0123456789abcdef";
    const LIVE: u64 = 5_000;
    const PRE_STAMP: u64 = 4_000;
    const TERMINAL: u64 = 9_000;
    const STARTED: u64 = 1_000;

    fn live_readiness() -> ReadinessReceipt {
        ReadinessReceipt {
            canary_seen: 32,
            canary_expected: 32,
            counted_family: "ahash".to_string(),
            counted_op: "digest".to_string(),
            counted_algorithm: "sha256".to_string(),
            attach_coverage: AttachCoverage::Complete,
            live_since_ns: Some(LIVE),
            failure_reason: None,
            foreign_error_rows: 1,
            driven_agg_calls: 40,
            driven_who_calls: 40,
            ktot_gap: Some(0),
            capture_tgid: 100,
        }
    }

    fn terminal_row(kh: u64, tgid: u32, calls: u64) -> SessionTerminalRow {
        SessionTerminalRow {
            kh,
            family: 3,
            op: 5,
            result: 0,
            context: 0,
            algorithm: "sha256".to_string(),
            driver: None,
            cgroup_id: 42,
            tgid,
            uid: 1000,
            start_ns: 555,
            execution_kind: ExecutionKind::Proc,
            calls,
        }
    }

    fn complete_terminal() -> ApiSessionTerminal {
        ApiSessionTerminal {
            state: ApiTerminalState::Complete,
            stop_reason: None,
            ended_ns: TERMINAL,
        }
    }

    /// Oracle split: independently counted traffic before (32),
    /// across (10 pre + 25 post on one identity), and after (40 on
    /// a fresh identity) `live_since` — measured rows carry exactly
    /// the post-live counts and pre-live rows never enter a
    /// measured total.
    #[test]
    fn split_before_across_after_is_oracle_exact() {
        let session = assemble_api_session(ApiSessionAssembly {
            session_id: SESSION.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: live_readiness(),
            boundary: vec![
                SessionBoundaryRow {
                    kh: 7,
                    tgid: 100,
                    calls: 32,
                },
                SessionBoundaryRow {
                    kh: 8,
                    tgid: 101,
                    calls: 10,
                },
            ],
            pre_stamp_ns: PRE_STAMP,
            terminal_rows: vec![
                terminal_row(7, 100, 32),
                terminal_row(8, 101, 35),
                terminal_row(9, 200, 40),
            ],
            terminal_ns: TERMINAL,
            started_ns: STARTED,
            consistency: SnapshotConsistency::Quiescent,
            terminal: complete_terminal(),
        })
        .expect("assembles");
        assert_eq!(session.interval_start_ns, LIVE);
        assert_eq!(session.pre_live_count(), 2);
        assert_eq!(session.measured_calls(), 65);
        let measured: Vec<u64> = session
            .measured_rows()
            .iter()
            .map(|row| row.calls)
            .collect();
        assert_eq!(measured, vec![25, 40]);
        for row in session.measured_rows() {
            assert!(row.ts_ns >= LIVE && row.ts_ns <= TERMINAL);
        }
        for row in &session.rows {
            if row.phase == RowPhase::PreLive {
                assert!(row.ts_ns < LIVE);
                assert!(row.calls > 0);
            }
        }
        // Rows sort deterministically by (phase, kh, tgid).
        let order: Vec<(u8, u64, u32)> = session
            .rows
            .iter()
            .map(|row| {
                (
                    match row.phase {
                        RowPhase::PreLive => 0,
                        RowPhase::Measured => 1,
                    },
                    row.kh,
                    row.tgid,
                )
            })
            .collect();
        let mut sorted = order.clone();
        sorted.sort();
        assert_eq!(order, sorted);
    }

    #[test]
    fn no_live_declaration_retains_every_row_pre_live() {
        let mut readiness = live_readiness();
        readiness.live_since_ns = None;
        readiness.failure_reason = Some("canary_undercount:seen=31,expected=32".to_string());
        readiness.canary_seen = 31;
        let session = assemble_api_session(ApiSessionAssembly {
            session_id: SESSION.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness,
            boundary: Vec::new(),
            pre_stamp_ns: PRE_STAMP,
            terminal_rows: vec![terminal_row(7, 100, 30), terminal_row(9, 200, 40)],
            terminal_ns: TERMINAL,
            started_ns: STARTED,
            consistency: SnapshotConsistency::Unproven,
            terminal: ApiSessionTerminal {
                state: ApiTerminalState::Failed,
                stop_reason: Some("canary_undercount:seen=31,expected=32".to_string()),
                ended_ns: TERMINAL,
            },
        })
        .expect("assembles");
        assert_eq!(session.interval_start_ns, STARTED);
        assert_eq!(session.pre_live_count(), 2);
        assert_eq!(session.measured_calls(), 0);
        assert!(session.measured_rows().is_empty());
    }

    #[test]
    fn torn_boundary_overcount_clamps_to_terminal_truth() {
        // The mid-session boundary read claims more calls than the
        // quiescent terminal holds (per-CPU fold race): pre-live
        // clamps to the terminal count, no measured row emits.
        let session = assemble_api_session(ApiSessionAssembly {
            session_id: SESSION.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: live_readiness(),
            boundary: vec![SessionBoundaryRow {
                kh: 7,
                tgid: 100,
                calls: 999,
            }],
            pre_stamp_ns: PRE_STAMP,
            terminal_rows: vec![terminal_row(7, 100, 32)],
            terminal_ns: TERMINAL,
            started_ns: STARTED,
            consistency: SnapshotConsistency::Quiescent,
            terminal: complete_terminal(),
        })
        .expect("assembles");
        assert_eq!(session.pre_live_count(), 1);
        assert_eq!(session.rows[0].calls, 32);
        assert_eq!(session.measured_calls(), 0);
    }

    #[test]
    fn zero_call_sides_emit_no_row() {
        let session = assemble_api_session(ApiSessionAssembly {
            session_id: SESSION.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: live_readiness(),
            boundary: vec![SessionBoundaryRow {
                kh: 8,
                tgid: 100,
                calls: 32,
            }],
            pre_stamp_ns: PRE_STAMP,
            terminal_rows: vec![
                terminal_row(7, 100, 0),
                terminal_row(8, 100, 32),
                terminal_row(9, 200, 40),
            ],
            terminal_ns: TERMINAL,
            started_ns: STARTED,
            consistency: SnapshotConsistency::Quiescent,
            terminal: complete_terminal(),
        })
        .expect("assembles");
        // kh 7 (zero terminal) emits nothing; kh 8 (fully pre-live)
        // emits one pre row; kh 9 (fully measured) one measured row.
        assert_eq!(session.rows.len(), 2);
        assert_eq!(session.pre_live_count(), 1);
        assert_eq!(session.measured_calls(), 40);
    }

    #[test]
    fn round_trip_preserves_rows_and_receipts() {
        let session = assemble_api_session(ApiSessionAssembly {
            session_id: SESSION.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: live_readiness(),
            boundary: vec![SessionBoundaryRow {
                kh: 7,
                tgid: 100,
                calls: 32,
            }],
            pre_stamp_ns: PRE_STAMP,
            terminal_rows: vec![terminal_row(7, 100, 45)],
            terminal_ns: TERMINAL,
            started_ns: STARTED,
            consistency: SnapshotConsistency::Quiescent,
            terminal: complete_terminal(),
        })
        .expect("assembles");
        let bytes = session.to_json_bytes().expect("encodes");
        let replay = ApiReturnSession::from_bytes(&bytes).expect("replays");
        assert_eq!(replay, session);
        assert_eq!(
            replay.to_json_bytes().expect("re-encodes"),
            bytes,
            "v1 re-encode is byte-identical"
        );
    }
}
