// SPDX-License-Identifier: GPL-3.0-or-later
//! `--exclude-selftest`: proven-provenance render filter (v0.5.0 P2D).
//!
//! Live-only, render-time: the stored evidence (session/v1 bytes,
//! workload reports) keeps every raw row — this cut hides proven
//! selftest rows from the live human tables and live JSON only, and
//! renders the excluded totals with the `raw = visible + excluded`
//! identity over the keyed who population. Aggregate rows and TOTAL stay
//! system-wide under any filter (the `--filter-*` precedent —
//! aggregates carry no tgid, so no per-row provenance can attach).
//!
//! Provenance is typed ([`SelftestProvenance`]): a who row is
//! [`ProvenCanary`](SelftestProvenance::ProvenCanary) exactly when
//! the P2BC predicate holds against the gated session/v1 —
//! `live_since` present (the gate declared live), `tgid ==
//! capture_tgid`, and the `(kh, tgid)` key fully pre-live (pre-live
//! calls present, measured calls absent). Every other row —
//! non-who rows, who rows with a missing key/tgid, spanning keys,
//! foreign-tgid traffic (including a same-algorithm user workload),
//! and every row of an ungated or refused session — is
//! [`Uncertain`](SelftestProvenance::Uncertain) and stays visible.
//!
//! [`ProvenKernelSelftest`](SelftestProvenance::ProvenKernelSelftest)
//! is currently unreachable by design: no current row field proves
//! kernel-selftest provenance (boot KATs arrive as ordinary rows in
//! whatever context triggered registration — no BPF changes are
//! allowed in P2D to add a caller-stack or phase mark). The variant
//! reserves the future BPF/stack-based source; until one lands,
//! kernel-selftest traffic stays honestly `Uncertain` (visible).
//! See the P2D report for the full design rationale.

use kryprobe_core::evidence::{NativeObservation, payload_keys as K};
use kryprobe_report::{ApiReturnSession, RowPhase};
use std::collections::{BTreeMap, BTreeSet};

/// Provenance of one rendered row under `--exclude-selftest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelftestProvenance {
    /// The P2BC canary predicate holds: gated live session, own
    /// capture tgid, fully pre-live key. Excluded from the render.
    ProvenCanary,
    /// Kernel-selftest traffic proven by a future BPF/stack source.
    /// No current classifier yields this variant (see module docs).
    ProvenKernelSelftest,
    /// Anything else — stays visible, untouched.
    Uncertain,
}

impl SelftestProvenance {
    /// Whether `--exclude-selftest` hides this row. Exhaustive by
    /// construction (tier-1 finding 1): a future proven variant
    /// added here fails to compile until it is classified, instead
    /// of silently staying visible.
    #[must_use]
    pub const fn should_exclude(self) -> bool {
        match self {
            Self::ProvenCanary | Self::ProvenKernelSelftest => true,
            Self::Uncertain => false,
        }
    }
}

/// Classifies one who `(kh, tgid)` key against the gated session:
/// [`ProvenCanary`](SelftestProvenance::ProvenCanary) iff
/// `live_since` is present (on refused/R4 sessions the tgid
/// predicate also matches non-canary own-tgid traffic, so those
/// sessions prove nothing), `tgid == capture_tgid`, and the key is
/// fully pre-live (pre-live calls present, zero measured calls).
/// Pure over the stored rows.
#[must_use]
pub fn classify_who_row(kh: u64, tgid: u32, session: &ApiReturnSession) -> SelftestProvenance {
    let receipt = &session.readiness;
    if receipt.live_since_ns.is_none() || tgid != receipt.capture_tgid {
        return SelftestProvenance::Uncertain;
    }
    let mut pre_live = 0u64;
    let mut measured = 0u64;
    for row in &session.rows {
        if row.kh == kh && row.tgid == tgid {
            match row.phase {
                RowPhase::PreLive => pre_live = pre_live.saturating_add(row.calls),
                RowPhase::Measured => measured = measured.saturating_add(row.calls),
            }
        }
    }
    if pre_live > 0 && measured == 0 {
        SelftestProvenance::ProvenCanary
    } else {
        SelftestProvenance::Uncertain
    }
}

/// Exclusion totals over the keyed who population (latest-wins per
/// `(key_hash, tgid)`, the `render_who_block` idiom — see
/// CHANGE-TOGETHER below). The identity `raw == visible + excluded`
/// holds exactly: one source, one partition. Rows missing `key_hash`
/// or `tgid` render but never count (real decodes always carry both
/// words — only hand-fed shapes can miss them); they are always
/// visible, never excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SelftestExclusion {
    /// Distinct excluded who keys.
    pub excluded_rows: usize,
    /// Latest-wins calls over the excluded keys.
    pub excluded_calls: u64,
    /// Latest-wins calls over every who key (the raw population).
    pub raw_who_calls: u64,
    /// Latest-wins calls over the visible who keys.
    pub visible_who_calls: u64,
}

/// Projects one live who observation's `(key_hash, tgid)` key.
/// `None` when the row is not a who row or either word is absent —
/// those rows are [`Uncertain`](SelftestProvenance::Uncertain) and
/// stay visible.
fn who_key(obs: &NativeObservation) -> Option<(u64, u32)> {
    let payload = obs.backend_payload.as_object()?;
    if payload.get(K::ROW).and_then(serde_json::Value::as_str) != Some("who") {
        return None;
    }
    let kh = payload.get(K::KEY_HASH)?.as_u64()?;
    let tgid = payload.get(K::TGID)?.as_u64()?;
    Some((kh, u32::try_from(tgid).ok()?))
}

/// Latest-wins who calls per `(key_hash, tgid)` in vec order.
///
/// CHANGE-TOGETHER with `render_who_block` (kryprobe-report
/// `live_render`): the same cumulative-snapshot idiom — later
/// observations overwrite earlier ones per key. The
/// `counts_agree_with_rendered_who_block` test pins the agreement
/// (summed rendered rows equal [`SelftestExclusion`] magnitudes).
fn latest_who_calls(observations: &[NativeObservation]) -> BTreeMap<(u64, u32), u64> {
    let mut latest = BTreeMap::new();
    for obs in observations {
        let Some(key) = who_key(obs) else {
            continue;
        };
        let calls = obs
            .backend_payload
            .get(K::CALLS)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        latest.insert(key, calls);
    }
    latest
}

/// Excludes proven-selftest who rows from a live render: returns the
/// visible observations plus the exclusion totals. `session` is the
/// gated session/v1 (`None` on ungated captures — nothing is proven
/// then, so every row stays visible and the totals read zero).
/// Stored bytes are untouched — the caller renders `visible` and the
/// totals side by side.
#[must_use]
pub fn exclude_selftest_rows(
    observations: Vec<NativeObservation>,
    session: Option<&ApiReturnSession>,
) -> (Vec<NativeObservation>, SelftestExclusion) {
    let latest = latest_who_calls(&observations);
    let raw_who_calls: u64 = latest
        .values()
        .fold(0, |acc, calls| acc.saturating_add(*calls));
    let Some(session) = session else {
        return (
            observations,
            SelftestExclusion {
                raw_who_calls,
                visible_who_calls: raw_who_calls,
                ..SelftestExclusion::default()
            },
        );
    };
    let excluded: BTreeSet<(u64, u32)> = latest
        .keys()
        .filter(|(kh, tgid)| classify_who_row(*kh, *tgid, session).should_exclude())
        .copied()
        .collect();
    let excluded_calls: u64 = excluded
        .iter()
        .filter_map(|key| latest.get(key))
        .fold(0, |acc, calls| acc.saturating_add(*calls));
    let visible: Vec<NativeObservation> = observations
        .into_iter()
        .filter(|obs| who_key(obs).is_none_or(|key| !excluded.contains(&key)))
        .collect();
    let visible_latest = latest_who_calls(&visible);
    let visible_who_calls: u64 = visible_latest
        .values()
        .fold(0, |acc, calls| acc.saturating_add(*calls));
    (
        visible,
        SelftestExclusion {
            excluded_rows: excluded.len(),
            excluded_calls,
            raw_who_calls,
            visible_who_calls,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_watch::fixtures::{agg_obs, who_obs};
    use kryprobe_core::workload::ExecutionKind;
    use kryprobe_report::{ApiReturnRow, ApiSessionTerminal, ApiTerminalState, AttachCoverage};

    const OWN_TGID: u32 = 4242;
    const USER_TGID: u32 = 7777;
    const CANARY_KH: u64 = 0xc1;
    const USER_KH: u64 = 0xc2;
    const LIVE_SINCE: u64 = 5_000;

    fn session_row(kh: u64, tgid: u32, phase: RowPhase, calls: u64) -> ApiReturnRow {
        ApiReturnRow {
            phase,
            ts_ns: LIVE_SINCE,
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

    fn live_session(rows: Vec<ApiReturnRow>) -> ApiReturnSession {
        ApiReturnSession {
            session_id: "0123456789abcdef0123456789abcdef".to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            interval_start_ns: LIVE_SINCE,
            interval_end_ns: 9_000,
            consistency: kryprobe_core::workload::SnapshotConsistency::Quiescent,
            readiness: kryprobe_report::ReadinessReceipt {
                canary_seen: 32,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: AttachCoverage::Complete,
                live_since_ns: Some(LIVE_SINCE),
                failure_reason: None,
                foreign_error_rows: 0,
                driven_agg_calls: 40,
                driven_who_calls: 40,
                ktot_gap: Some(0),
                capture_tgid: OWN_TGID,
            },
            rows,
            terminal: ApiSessionTerminal {
                state: ApiTerminalState::Complete,
                stop_reason: None,
                ended_ns: 9_000,
            },
        }
    }

    /// Two cumulative ticks for the canary key plus one same-algorithm
    /// user tick (foreign tgid): only the canary key hides, the user
    /// workload stays visible, and the identity holds exactly.
    #[test]
    fn canary_excluded_user_workload_visible() {
        let session = live_session(vec![
            session_row(CANARY_KH, OWN_TGID, RowPhase::PreLive, 32),
            session_row(USER_KH, USER_TGID, RowPhase::Measured, 100),
        ]);
        let observations = vec![
            who_obs(1, CANARY_KH, u64::from(OWN_TGID), "kryprobe", 0, 20),
            who_obs(2, USER_KH, u64::from(USER_TGID), "user", 1000, 100),
            who_obs(3, CANARY_KH, u64::from(OWN_TGID), "kryprobe", 0, 32),
            agg_obs(
                4, "ahash", "digest", "ok", "sha256", "generic", "process", 132, 0, 132, 0, 0,
            ),
        ];
        assert_eq!(
            classify_who_row(CANARY_KH, OWN_TGID, &session),
            SelftestProvenance::ProvenCanary
        );
        assert_eq!(
            classify_who_row(USER_KH, USER_TGID, &session),
            SelftestProvenance::Uncertain
        );
        let (visible, totals) = exclude_selftest_rows(observations, Some(&session));
        assert_eq!(totals.excluded_rows, 1);
        assert_eq!(totals.excluded_calls, 32);
        assert_eq!(totals.raw_who_calls, 132);
        assert_eq!(totals.visible_who_calls, 100);
        assert_eq!(
            totals.raw_who_calls,
            totals.visible_who_calls + totals.excluded_calls,
            "raw = visible + excluded"
        );
        // Both canary ticks hide; the user who row and the agg row stay.
        assert_eq!(visible.len(), 2);
        assert!(
            visible
                .iter()
                .all(|obs| who_key(obs).is_none_or(|(kh, _)| kh != CANARY_KH))
        );
        assert!(
            visible
                .iter()
                .any(|obs| who_key(obs) == Some((USER_KH, USER_TGID)))
        );
    }

    /// Refused sessions prove nothing: on refused/R4 sessions the
    /// tgid predicate also matches non-canary own-tgid traffic, so
    /// every row stays visible even at the capture tgid.
    #[test]
    fn refused_session_proves_nothing() {
        let mut session = live_session(vec![session_row(
            CANARY_KH,
            OWN_TGID,
            RowPhase::PreLive,
            31,
        )]);
        session.readiness.live_since_ns = None;
        session.readiness.failure_reason =
            Some("canary_undercount:seen=31,expected=32".to_string());
        assert_eq!(
            classify_who_row(CANARY_KH, OWN_TGID, &session),
            SelftestProvenance::Uncertain
        );
        let observations = vec![who_obs(
            1,
            CANARY_KH,
            u64::from(OWN_TGID),
            "kryprobe",
            0,
            31,
        )];
        let (visible, totals) = exclude_selftest_rows(observations, Some(&session));
        assert_eq!(visible.len(), 1);
        assert_eq!(totals.excluded_rows, 0);
        assert_eq!(totals.excluded_calls, 0);
        assert_eq!(totals.raw_who_calls, 31);
        assert_eq!(totals.visible_who_calls, 31);
    }

    /// A spanning key (pre-live canary share plus post-live own
    /// traffic) stays visible: the row is not purely proven.
    #[test]
    fn spanning_key_stays_visible() {
        let session = live_session(vec![
            session_row(CANARY_KH, OWN_TGID, RowPhase::PreLive, 32),
            session_row(CANARY_KH, OWN_TGID, RowPhase::Measured, 5),
        ]);
        assert_eq!(
            classify_who_row(CANARY_KH, OWN_TGID, &session),
            SelftestProvenance::Uncertain
        );
        let observations = vec![who_obs(
            1,
            CANARY_KH,
            u64::from(OWN_TGID),
            "kryprobe",
            0,
            37,
        )];
        let (visible, totals) = exclude_selftest_rows(observations, Some(&session));
        assert_eq!(visible.len(), 1);
        assert_eq!(totals.excluded_calls, 0);
        assert_eq!(totals.visible_who_calls, 37);
    }

    /// Ungated captures carry no session: nothing is proven, every
    /// row stays visible, totals read zero-but-honest.
    #[test]
    fn ungated_session_excludes_nothing() {
        let observations = vec![
            who_obs(1, CANARY_KH, u64::from(OWN_TGID), "kryprobe", 0, 32),
            who_obs(2, USER_KH, u64::from(USER_TGID), "user", 1000, 100),
        ];
        let (visible, totals) = exclude_selftest_rows(observations, None);
        assert_eq!(visible.len(), 2);
        assert_eq!(totals.excluded_rows, 0);
        assert_eq!(totals.excluded_calls, 0);
        assert_eq!(totals.raw_who_calls, 132);
        assert_eq!(totals.visible_who_calls, 132);
    }

    /// Rows missing `key_hash` or `tgid` stay visible and never
    /// count; non-who rows pass through untouched either way.
    #[test]
    fn unkeyed_and_non_who_rows_untouched() {
        let session = live_session(vec![session_row(
            CANARY_KH,
            OWN_TGID,
            RowPhase::PreLive,
            32,
        )]);
        let mut missing_kh = who_obs(1, CANARY_KH, u64::from(OWN_TGID), "kryprobe", 0, 32);
        missing_kh
            .backend_payload
            .as_object_mut()
            .expect("object")
            .remove(K::KEY_HASH);
        let mut missing_tgid = who_obs(2, CANARY_KH, u64::from(OWN_TGID), "kryprobe", 0, 32);
        missing_tgid
            .backend_payload
            .as_object_mut()
            .expect("object")
            .remove(K::TGID);
        let agg = agg_obs(
            3, "ahash", "digest", "ok", "sha256", "generic", "process", 64, 0, 64, 0, 0,
        );
        let (visible, totals) =
            exclude_selftest_rows(vec![missing_kh, missing_tgid, agg], Some(&session));
        assert_eq!(visible.len(), 3, "unkeyed + agg rows all stay");
        assert_eq!(totals.excluded_rows, 0);
        assert_eq!(totals.raw_who_calls, 0, "unkeyed rows never count");
        assert_eq!(totals.visible_who_calls, 0);
    }

    /// The totals agree with the rendered WHO block: summed rendered
    /// CALLS equal the exclusion magnitudes (CHANGE-TOGETHER pin
    /// against `render_who_block`).
    #[test]
    fn counts_agree_with_rendered_who_block() {
        fn rendered_calls(text: &str) -> u64 {
            text.lines()
                .filter(|line| {
                    !line.starts_with("KH ") && !line.starts_with('+') && *line != "WHO: none"
                })
                .map(|line| {
                    line.split_whitespace()
                        .nth(4)
                        .expect("calls cell")
                        .parse::<u64>()
                        .expect("numeric")
                })
                .sum()
        }
        let session = live_session(vec![
            session_row(CANARY_KH, OWN_TGID, RowPhase::PreLive, 32),
            session_row(USER_KH, USER_TGID, RowPhase::Measured, 100),
        ]);
        let observations = vec![
            who_obs(1, CANARY_KH, u64::from(OWN_TGID), "kryprobe", 0, 20),
            who_obs(2, USER_KH, u64::from(USER_TGID), "user", 1000, 100),
            who_obs(3, CANARY_KH, u64::from(OWN_TGID), "kryprobe", 0, 32),
        ];
        let (visible, totals) = exclude_selftest_rows(observations.clone(), Some(&session));
        assert_eq!(
            rendered_calls(&kryprobe_report::live_render::render_who_block(
                &observations
            )),
            totals.raw_who_calls
        );
        assert_eq!(
            rendered_calls(&kryprobe_report::live_render::render_who_block(&visible)),
            totals.visible_who_calls
        );
        assert_eq!(
            totals.raw_who_calls - totals.visible_who_calls,
            totals.excluded_calls
        );
    }

    /// Tier-1 finding 1 pin: every non-`Uncertain` variant excludes
    /// (a future proven variant is forced through the exhaustive
    /// `should_exclude` match at compile time; extend this list
    /// with it).
    #[test]
    fn every_proven_variant_excludes() {
        for provenance in [
            SelftestProvenance::ProvenCanary,
            SelftestProvenance::ProvenKernelSelftest,
        ] {
            assert!(provenance.should_exclude(), "{provenance:?} must exclude");
        }
        assert!(!SelftestProvenance::Uncertain.should_exclude());
    }
}
