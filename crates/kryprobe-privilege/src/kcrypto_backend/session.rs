// SPDX-License-Identifier: GPL-3.0-or-later
//! Aggregate session ownership and the checked, fenced terminal sample.

use super::*;
use crate::drain::{DrainStats, DrainThread};
use crate::kcrypto_snapshot::{
    AggOccupancy, CtxTerminal, SnapshotRows, session_drain, snapshot_occupancy,
    snapshot_rows_with_drain, terminal_rows,
};
use std::collections::HashMap;

/// One checked terminal sample. The drain fence closes before the map
/// reads: `Quiescent` proves no admitted writer remained, while `Pending`
/// (deadline exhausted) leaves the reads non-atomic with respect to
/// in-flight writers.
#[derive(Debug, Clone)]
pub struct AggregateTerminalSample {
    /// Final aggregate/totals rows and the joined drain's identity tail.
    pub snapshot: SnapshotRows,
    /// Fresh who rows, with cold stack/error/parameter joins.
    pub who: Vec<WhoSnapshot>,
    /// Measured attribution insertion-loss indicator.
    pub who_drops: u64,
    /// Measured queued-omission count (tier-2 C5): exact, NOT a
    /// flag — observations counted in `KTOT` but unattributed
    /// because a gated leg skipped its reads on QUEUED.
    pub queued_omissions: u64,
    /// Measured pre-KTOT drop-site counters.
    pub drops: [u64; 8],
    /// Joined transport statistics, including bounded-sweep residue.
    pub drain: DrainStats,
    /// Monotonic time at which all hooks were attached and began to count.
    pub started_ns: u64,
    /// ctx-v1 writer-fence outcome: `Quiescent` (with the completion
    /// bound) proves no admitted writer remained when the terminal
    /// reads ran; `Pending` means the drain deadline exhausted and
    /// the snapshot stays a non-atomic sample.
    pub fence: crate::kcrypto_fence::CloseOutcome,
}

impl AggregateTerminalSample {
    /// A call that was inside a probe when the counting ended is still
    /// counted, so the interval lasts until the last of them. A stamp
    /// after `now` is not such a call; [`Self::validate_interval`]
    /// refuses it.
    fn include_last_calls(&mut self, now: u64) -> Result<(), BackendError> {
        let mut last = self.snapshot.monotonic_ns;
        let rows = self.snapshot.rows.iter().map(|row| row.as_bytes());
        let totals = self.snapshot.totals.iter().map(|row| row.as_bytes());
        for row in rows.chain(totals) {
            if let ParsedRow::Agg { vagg, .. } | ParsedRow::Totals { vagg } =
                parse_snapshot_row(row)?
            {
                last = last.max(vagg.last_ns);
            }
        }
        for who in &self.who {
            last = last.max(who.val.last_ns);
        }
        if last <= now {
            self.snapshot.monotonic_ns = last;
        }
        Ok(())
    }

    /// Reject contradictory clocks rather than clamping them into the interval.
    pub fn validate_interval(&self) -> Result<(), BackendError> {
        let end = self.snapshot.monotonic_ns;
        if end < self.started_ns {
            return Err(protocol(
                "kcrypto_terminal_interval",
                "end precedes attach bound",
            ));
        }
        let stamps = |first: u64, last: u64| {
            if (first != 0 && (first < self.started_ns || first > end))
                || (last != 0 && (last < self.started_ns || last > end))
                || (first != 0 && last != 0 && first > last)
            {
                Err(protocol(
                    "kcrypto_terminal_interval",
                    "nonzero row stamp contradicts interval",
                ))
            } else {
                Ok(())
            }
        };
        for row in &self.snapshot.rows {
            match parse_snapshot_row(row.as_bytes())? {
                ParsedRow::Agg { vagg, .. } => stamps(vagg.first_ns, vagg.last_ns)?,
                _ => return Err(protocol("kcrypto_finalize_row_kind", "expected aggregate")),
            }
        }
        if let Some(row) = &self.snapshot.totals {
            match parse_snapshot_row(row.as_bytes())? {
                ParsedRow::Totals { vagg } => stamps(vagg.first_ns, vagg.last_ns)?,
                _ => return Err(protocol("kcrypto_finalize_row_kind", "expected totals")),
            }
        }
        for row in &self.snapshot.idents {
            match parse_snapshot_row(row.as_bytes())? {
                ParsedRow::Ident { kctl } => stamps(kctl.val2, kctl.val2)?,
                _ => return Err(protocol("kcrypto_finalize_row_kind", "expected identity")),
            }
        }
        for who in &self.who {
            stamps(who.val.first_ns, who.val.last_ns)?;
        }
        Ok(())
    }
}

pub(super) enum SessionPhase {
    Active,
    Sampled(IntegritySummary),
    Finalized(BackendSummary),
    Failed(BackendError),
}

pub(super) struct ConfiguredSession {
    pub(super) generation: PlanGeneration,
    pub(super) sensor: ConfiguredKcrypto,
    pub(super) started_ns: u64,
    pub(super) attached_points: usize,
    pub(super) drain: Option<DrainThread>,
    pub(super) drain_stats: Option<DrainStats>,
    pub(super) fence_outcome: Option<crate::kcrypto_fence::CloseOutcome>,
    pub(super) who_cache: WhoCache,
    pub(super) phase: SessionPhase,
    /// Retained-name → ELF-section table parsed from the loaded object
    /// bytes at configure time (miss-telemetry labels; empty when the
    /// table was unbuildable — telemetry then reads unavailable).
    pub(super) miss_sections: HashMap<String, String>,
    /// Miss absolutes read just before the counting began (`None` when
    /// the baseline read failed — fail-soft: the capture still runs,
    /// telemetry reads unavailable rather than failing the session).
    pub(super) miss_baseline: Option<Vec<AggProgMissAbs>>,
    /// The same absolutes, read when the counting ended.
    pub(super) misses_at_end: Option<Result<Vec<AggProgMissAbs>, String>>,
}

impl ConfiguredSession {
    pub(super) fn new(
        generation: PlanGeneration,
        sensor: ConfiguredKcrypto,
        started_ns: u64,
        miss_sections: HashMap<String, String>,
        miss_baseline: Option<Vec<AggProgMissAbs>>,
    ) -> Self {
        let attached_points = sensor.links.len();
        Self {
            generation,
            sensor,
            started_ns,
            attached_points,
            miss_sections,
            miss_baseline,
            misses_at_end: None,
            drain: None,
            drain_stats: None,
            fence_outcome: None,
            who_cache: WhoCache::new(),
            phase: SessionPhase::Active,
        }
    }

    pub(super) fn active(&self) -> Result<(), BackendError> {
        match &self.phase {
            SessionPhase::Active => Ok(()),
            _ => Err(protocol(
                "kcrypto_session_closed",
                "session no longer admits reads",
            )),
        }
    }
}

pub(super) fn protocol(reason: &'static str, detail: &str) -> BackendError {
    BackendError::Internal(InternalError::with_detail(reason, detail))
}

pub(super) fn configured(
    state: &mut Option<ConfiguredSession>,
    generation: PlanGeneration,
) -> Result<&mut ConfiguredSession, BackendError> {
    let state = state
        .as_mut()
        .ok_or_else(|| protocol("kcrypto_sensor_unconfigured", "configure first"))?;
    if state.generation != generation {
        return Err(protocol(
            "kcrypto_session_generation",
            "foreign generation refused",
        ));
    }
    Ok(state)
}

impl KCryptoBackend {
    /// Open this generation's one session drain. No link or sensor handle is
    /// duplicated; all map access remains under the backend mutex.
    pub fn open_session(&self, generation: PlanGeneration) -> Result<usize, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        state.active()?;
        if state.drain.is_some() {
            return Err(protocol(
                "kcrypto_drain_already_open",
                "one collector per session",
            ));
        }
        let drain = session_drain(&state.sensor)
            .map_err(|err| protocol("kcrypto_session_drain", &err.to_string()));
        if let Err(err) = &drain {
            state.phase = SessionPhase::Failed(err.clone());
        }
        state.drain = Some(drain?);
        Ok(state.attached_points)
    }

    /// Read a running tick through the owned drain.
    pub fn session_tick(
        &self,
        generation: PlanGeneration,
        barrier: u64,
    ) -> Result<SnapshotRows, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        state.active()?;
        let drain = state
            .drain
            .as_ref()
            .ok_or_else(|| protocol("kcrypto_drain_missing", "open session first"))?;
        let result = snapshot_rows_with_drain(&state.sensor, drain, barrier)
            .map_err(|err| protocol("kcrypto_session_tick", &err.to_string()));
        if let Err(err) = &result {
            state.phase = SessionPhase::Failed(err.clone());
        }
        result
    }

    /// Running who snapshots may reuse unchanged joins. Terminal reads below
    /// deliberately start cold, including joins whose value did not advance.
    pub fn session_who(
        &self,
        generation: PlanGeneration,
    ) -> Result<(Vec<WhoSnapshot>, u64), BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        state.active()?;
        let result = snapshot_who_cached(&state.sensor, &mut state.who_cache)
            .map_err(|err| protocol("kcrypto_session_who", &err.to_string()));
        if let Err(err) = &result {
            state.phase = SessionPhase::Failed(err.clone());
        }
        result
    }

    /// End the counting of all hooks at one moment, then detach them and
    /// wait for the last writer (ADR-0009). Returns that moment too.
    ///
    /// Detaching takes about 0.1 s for each hook, so the fence is held
    /// first: otherwise the last hook counts seconds longer than the
    /// first one. The receipt still comes from the close after the
    /// detach: no run can start then, the polls drain those inside, and
    /// the grace with its second scan makes a late increment visible.
    /// Map faults fail loud; an exhausted deadline yields `Pending`,
    /// never a receipt.
    fn end_counting(
        state: &mut ConfiguredSession,
    ) -> Result<(u64, crate::kcrypto_fence::CloseOutcome), BackendError> {
        let fence =
            |err: crate::mapops::MapOpsError| protocol("kcrypto_fence_close", &err.to_string());
        crate::kcrypto_fence::hold_kernel_fence(&state.sensor.loaded.maps).map_err(fence)?;
        let ended_ns = crate::host::monotonic_ns()
            .map_err(|err| protocol("kcrypto_terminal_clock", &err.to_string()))?;
        // Runs skipped from here on are not missing from any count.
        state.misses_at_end = Some(
            snapshot_agg_misses(
                &state.sensor.loaded.progs,
                &state.sensor.loaded.starts,
                &state.sensor.links,
                &state.miss_sections,
            )
            .map_err(|err| err.to_string()),
        );
        if let Some(library) = &mut state.sensor.library {
            library.end_counting();
        }
        state.sensor.links.clear();
        let close = crate::kcrypto_fence::close_kernel_fence(&state.sensor.loaded.maps);
        Ok((ended_ns, close.map_err(fence)?))
    }

    /// Close owned links once, join and check the drain, then read one terminal
    /// non-atomic sample. Any failure makes finalization sticky-refused.
    pub fn finish_session(
        &self,
        generation: PlanGeneration,
    ) -> Result<AggregateTerminalSample, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        state.active()?;
        let result = (|| {
            // A `Quiescent` receipt proves that the terminal reads below
            // saw no admitted writer. A `Pending` close keeps the sample
            // a non-atomic sample (never exact).
            let (ended_ns, fence) = Self::end_counting(state)?;
            // F-01: the receipt gates the terminal ctx read below — a
            // `Pending` close must omit the line, never print a sample as
            // terminal. Recorded before the drain stop so it survives a
            // later drain failure (the fence fact stays factual).
            state.fence_outcome = Some(fence);
            let drain = state
                .drain
                .take()
                .ok_or_else(|| protocol("kcrypto_drain_missing", "no checked collector"))?;
            let (stats, tail) = drain.stop_and_drain();
            let stats = stats.map_err(|err| {
                protocol(
                    "kcrypto_drain_failed",
                    &format!("{err}; forwarded tail events: {}", tail.len()),
                )
            })?;
            state.drain_stats = Some(stats);
            let sample = (|| {
                let mut snapshot = terminal_rows(&state.sensor, tail)
                    .map_err(|err| protocol("kcrypto_terminal_maps", &err.to_string()))?;
                let (who, who_drops) = snapshot_who(&state.sensor)
                    .map_err(|err| protocol("kcrypto_terminal_who", &err.to_string()))?;
                let queued_omissions = read_kqskip(&state.sensor)
                    .map_err(|err| protocol("kcrypto_terminal_qskip", &err.to_string()))?;
                let drops = snapshot_drops(&state.sensor)
                    .map_err(|err| protocol("kcrypto_terminal_drops", &err.to_string()))?;
                snapshot.monotonic_ns = ended_ns;
                let mut sample = AggregateTerminalSample {
                    snapshot,
                    who,
                    who_drops,
                    queued_omissions,
                    drops,
                    drain: stats,
                    started_ns: state.started_ns,
                    fence,
                };
                let now = crate::host::monotonic_ns()
                    .map_err(|err| protocol("kcrypto_terminal_clock", &err.to_string()))?;
                sample.include_last_calls(now)?;
                sample.validate_interval()?;
                let integrity = integrity_for_snapshot(
                    &sample.snapshot,
                    sample.snapshot.drops,
                    sample.who_drops,
                    sample.queued_omissions,
                )?;
                Ok((sample, integrity))
            })();
            sample.map_err(|err: BackendError| {
                protocol("kcrypto_terminal_sample", &format!("{err}; {stats}"))
            })
        })();
        match result {
            Ok((sample, integrity)) => {
                state.phase = SessionPhase::Sampled(integrity);
                Ok(sample)
            }
            Err(err) => {
                state.phase = SessionPhase::Failed(err.clone());
                Err(err)
            }
        }
    }

    /// Error-path cleanup, valid immediately after configure (before drain
    /// creation). Repeated cleanup is harmless; it never samples or finalizes.
    pub fn abort_session(
        &self,
        generation: PlanGeneration,
    ) -> Result<Option<DrainStats>, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        state.sensor.links.clear();
        let result = match state.drain.take() {
            Some(drain) => {
                let (stats, tail) = drain.stop_and_drain();
                stats
                    .map(|stats| {
                        state.drain_stats = Some(stats);
                    })
                    .map_err(|err| {
                        protocol(
                            "kcrypto_cleanup_drain",
                            &format!("{err}; forwarded tail events: {}", tail.len()),
                        )
                    })
            }
            None => Ok(()),
        };
        if !matches!(state.phase, SessionPhase::Failed(_)) {
            state.phase = SessionPhase::Failed(result.clone().err().unwrap_or_else(|| {
                protocol("kcrypto_session_aborted", "capture did not complete")
            }));
        }
        result.map(|()| state.drain_stats.take())
    }

    /// Best-effort occupancy after link close; metadata is retained, and no
    /// occupied map count is a completeness or quiescence assertion.
    pub fn session_occupancy(
        &self,
        generation: PlanGeneration,
    ) -> Result<AggOccupancy, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        Ok(snapshot_occupancy(
            &configured(&mut guard, generation)?.sensor,
        ))
    }

    /// Retained per-point load + attach outcomes (D4.2: the
    /// bring-up verdicts the live attach audit renders — load
    /// verdicts for every parsed program, attach verdicts for
    /// loaded ones, in parsed-program order).
    pub fn session_points(
        &self,
        generation: PlanGeneration,
    ) -> Result<Vec<crate::btf_resolve::ConfiguredPoint>, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        Ok(configured(&mut guard, generation)?.sensor.points.clone())
    }

    /// The kind of probe that all hooks of this capture use.
    pub fn session_probe_kind(
        &self,
        generation: PlanGeneration,
    ) -> Result<crate::probe_kind::ProbeKind, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        Ok(configured(&mut guard, generation)?.sensor.loaded.kind)
    }

    /// Terminal ctx-v1 attribution account from one post-finish read
    /// (M1 early gate): links are closed and the fence is shut, so the
    /// maps are frozen and the walk is a consistent terminal read. The
    /// walk itself is fail-soft per field (see [`CtxTerminal`]).
    /// Fail-closed on the fence receipt (F-01): `Pending` (or no
    /// fence attempt yet) refuses here, and the caller omits the
    /// line — an unproven snapshot never renders as terminal.
    pub fn session_ctx_terminal(
        &self,
        generation: PlanGeneration,
    ) -> Result<CtxTerminal, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        match state.fence_outcome {
            Some(outcome) if !outcome.is_pending() => Ok(snapshot_ctx_terminal(&state.sensor)),
            Some(_) => Err(protocol(
                "kcrypto_ctx_pending_fence",
                "fence close pending: terminal ctx unproven",
            )),
            None => Err(protocol(
                "kcrypto_ctx_unfenced",
                "terminal ctx read before fence close",
            )),
        }
    }

    /// Terminal per-row `KCTX` dump plus the exact `KCTX_DROPS` count
    /// (M1 Stage 3 export glue): the same post-finish frozen maps the
    /// [`session_ctx_terminal`](Self::session_ctx_terminal) aggregates
    /// walk, but row-preserving so the CLI can join each context key
    /// against its native identity and feed the common typed report.
    /// Same F-01 gate (refuses before a non-pending fence outcome);
    /// structural walk failures fail loud via [`SnapshotError::Map`].
    pub fn session_ctx_rows(
        &self,
        generation: PlanGeneration,
    ) -> Result<(Vec<CtxSnapshot>, u64), BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        match state.fence_outcome {
            Some(outcome) if !outcome.is_pending() => snapshot_ctx(&state.sensor)
                .map_err(|err| protocol("kcrypto_ctx_rows", &err.to_string())),
            Some(_) => Err(protocol(
                "kcrypto_ctx_pending_fence",
                "fence close pending: terminal ctx unproven",
            )),
            None => Err(protocol(
                "kcrypto_ctx_unfenced",
                "terminal ctx read before fence close",
            )),
        }
    }

    /// Terminal length-join bundle (v0.5.0 P2/P3, I-3): the
    /// `KKEYLEN` walk, the `KCFG` resolution gates, the
    /// twin/setkey attach verdicts, and the twin-skip floor — the
    /// auxiliary inputs the CLI joins against the
    /// [`session_ctx_rows`](Self::session_ctx_rows) tails for one
    /// live v4 report. Same F-01 gate and loud structural
    /// failures; the CLI treats an unreadable bundle as
    /// unavailable evidence (legacy bytes), never a failed
    /// capture.
    pub fn session_len_join(
        &self,
        generation: PlanGeneration,
    ) -> Result<LenJoinSnapshot, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        match state.fence_outcome {
            Some(outcome) if !outcome.is_pending() => snapshot_len_join(&state.sensor)
                .map_err(|err| protocol("kcrypto_len_join", &err.to_string())),
            Some(_) => Err(protocol(
                "kcrypto_lenjoin_pending_fence",
                "fence close pending: terminal length join unproven",
            )),
            None => Err(protocol(
                "kcrypto_lenjoin_unfenced",
                "terminal length join read before fence close",
            )),
        }
    }

    /// Terminal program-miss account from one post-finish read (M1
    /// Stage 1): per-program guard-skip deltas joined by (`section`,
    /// `program_id`) bijection against the baseline.
    /// Fail-closed on the fence receipt (same F-01 rule as ctx):
    /// `Pending` (or no fence attempt yet) is a protocol error, never
    /// a terminal read. Fail-SOFT on the telemetry itself: an
    /// unreadable baseline/current or a refused join yields
    /// [`MissTerminal::Unavailable`] (the capture keeps its partial
    /// verdict path — an unreadable miss counter never fails the
    /// session and never reads as zero).
    pub fn session_miss_terminal(
        &self,
        generation: PlanGeneration,
    ) -> Result<MissTerminal, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        match state.fence_outcome {
            Some(outcome) if outcome.is_pending() => Err(protocol(
                "kcrypto_miss_pending_fence",
                "fence close pending: terminal misses unproven",
            )),
            None => Err(protocol(
                "kcrypto_miss_unfenced",
                "terminal miss read before fence close",
            )),
            Some(_) => {
                let Some(baseline) = state.miss_baseline.as_ref() else {
                    return Ok(miss_terminal_no_baseline());
                };
                Ok(match state.misses_at_end.as_ref() {
                    Some(Ok(end)) => miss_terminal_from_join(join_agg_miss_deltas(baseline, end)),
                    Some(Err(err)) => MissTerminal::Unavailable {
                        reason: format!("miss current unreadable: {err}"),
                    },
                    None => MissTerminal::Unavailable {
                        reason: "miss current unreadable: no reading at the end".to_owned(),
                    },
                })
            }
        }
    }

    /// Running `KQSKIP` queued-omission count (v0.5.0 P2A: the canary
    /// judge's §5(d) input — the exact folded counter, same read as the
    /// terminal sample, while the session stays Active). No fence gate:
    /// a single exact counter read needs no quiescence proof, and the
    /// judge treats any nonzero as a refusal, never a measurement.
    pub fn session_queued_omissions(
        &self,
        generation: PlanGeneration,
    ) -> Result<u64, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        state.active()?;
        read_kqskip(&state.sensor)
            .map_err(|err| protocol("kcrypto_session_qskip", &err.to_string()))
    }
}
