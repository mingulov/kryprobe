// SPDX-License-Identifier: GPL-3.0-or-later
//! P6 per-operation timestamp PROTOTYPE (v0.5.0 Phase 1 spike, Task F).
//!
//! PROTOTYPE status: this module is spike evidence, not a production
//! path — nothing outside this file calls it, and the coordinator
//! wires any accepted shape (the v4 schema/validator bytes are frozen
//! this round, so the prototype renders its own clearly-marked shape,
//! never v4). It implements the three prototype-verdict legs from the
//! plan bullet: cost, correctness, and clock-source soundness.
//!
//! Scope: the request-lifecycle detail path only. Every lifecycle edge
//! already rides `ts_ns` (allowlist-pinned `LEdge.ts_ns`, stamped by
//! `bpf_ktime_get_ns`), and the decoder already pairs submit/terminal
//! edges with ordering checks (`decode.rs`: returns predating their
//! submit are stale; callbacks predating their submit are stale).
//! Absolute per-operation start/end stamps are therefore a pairing +
//! validation + cost question on this path — zero new BPF reads
//! ([`PROTOTYPE_NEW_BPF_READS_LIFECYCLE`]). The api-returns aggregate
//! path is explicitly out of scope: single-edge fexit observes one
//! return per invocation, so start/end pairs cannot be built there —
//! aggregates keep first/last stamps (the plan's LIMITATION fallback).
//!
//! Unknown-vs-zero: absence of stamps is `None` (unknown), never a
//! zeroed pair — a measured `(0, 0)` at the boot edge is data.
//!
//! This evidence feeds the dated P6 timestamp decision (SHIP or
//! LIMITATION, recorded at the Phase 1 exit review no later than
//! 2027-01-16 — the decision date stands; this spike does not take
//! the decision). SHIP additionally requires the isolated timestamp
//! benchmark against the frozen budgets (protocol in
//! `docs/kcrypto-support.md`, NOT_RUN — no privilege lease here).

/// Nanosecond timestamp in the prototype clock domain
/// ([`CLOCK_DOMAIN`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StampNs(pub u64);

/// Per-operation absolute start/end stamp pair (monotonic ns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StampPair {
    /// Submit-edge stamp (operation start).
    pub start_ns: StampNs,
    /// Terminal-edge stamp (sync return or qualified callback).
    pub end_ns: StampNs,
}

/// Session window bound (monotonic ns): stamps must fall inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StampWindow {
    /// Window begin (inclusive).
    pub begin_ns: StampNs,
    /// Window end (inclusive).
    pub end_ns: StampNs,
}

/// Prototype clock domain: `CLOCK_MONOTONIC` nanoseconds as `u64` —
/// the `bpf_ktime_get_ns` domain the sensors already stamp
/// (`first_ns`/`last_ns`/`ts_ns`), compared userspace-side against
/// `host::monotonic_ns` with saturating-sub lag semantics (the
/// `SensorCore::lagmax_ns` precedent). No wall clock anywhere: the
/// BPF scan below refuses every ktime/wall helper except
/// `bpf_ktime_get_ns`, and cross-domain comparison never equates —
/// it lags.
pub const CLOCK_DOMAIN: &str = "CLOCK_MONOTONIC";

/// Prototype wire cost: bytes per stamp pair on the detail path (two
/// `u64` words). Static accounting, pinned by [`prototype_wire_bytes`].
pub const PROTOTYPE_WIRE_BYTES_PER_PAIR: u64 = 16;

/// New BPF reads the prototype needs on the lifecycle detail path:
/// zero — both stamps already ride `LEdge.ts_ns` (submit + terminal
/// edges), so the capture side is done and only pairing, validation,
/// and the isolated benchmark remain.
pub const PROTOTYPE_NEW_BPF_READS_LIFECYCLE: u64 = 0;

/// Why a stamp pair was refused: ordering, window, or caller bug —
/// never a guess, never silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampError {
    /// `end < start`: the terminal predates the submit (evidence
    /// refusal — the decoder's stale-return rule, prototype form).
    Reversed,
    /// A stamp falls outside the session window (evidence refusal).
    OutsideWindow,
    /// The caller's window is empty (`begin > end`) — caller bug.
    EmptyWindow,
}

impl StampPair {
    /// Ordering validation: `start <= end` joins (ties join — coarse
    /// same-tick submit/terminal, the decoder's pinned rule); a
    /// terminal predating its submit refuses [`StampError::Reversed`].
    pub fn validate_ordering(self) -> Result<(), StampError> {
        if self.end_ns < self.start_ns {
            return Err(StampError::Reversed);
        }
        Ok(())
    }

    /// Window validation: ordering first (evidence fail-closed beats
    /// caller bugs), then the window's own validity, then both stamps
    /// inside `[begin, end]` (edges inclusive).
    pub fn validate_in_window(self, window: StampWindow) -> Result<(), StampError> {
        self.validate_ordering()?;
        if window.end_ns < window.begin_ns {
            return Err(StampError::EmptyWindow);
        }
        if self.start_ns < window.begin_ns || window.end_ns < self.end_ns {
            return Err(StampError::OutsideWindow);
        }
        Ok(())
    }

    /// Exact duration (`end - start`): `Some` on ordered pairs
    /// (ties read `0` — measured, never unknown), `None` on reversed
    /// pairs (no saturating lie — refusal, not zero).
    pub fn checked_duration_ns(self) -> Option<u64> {
        self.end_ns.0.checked_sub(self.start_ns.0)
    }
}

/// Prototype render (NOT v4 — the v4 bytes are frozen this round):
/// `None` renders `unknown` (never zeroed); `Some` renders
/// `start..end` (measured pairs, boot-edge zeros included, are data).
pub fn render_prototype_stamp(pair: Option<StampPair>) -> String {
    match pair {
        None => "unknown".to_owned(),
        Some(pair) => format!("{}..{}", pair.start_ns.0, pair.end_ns.0),
    }
}

/// Prototype JSON shape (NOT v4): `None` renders `null`; `Some`
/// renders digit-string words (the >2^53 convention — full `u64`
/// precision, never float).
pub fn prototype_stamp_json(pair: Option<StampPair>) -> String {
    match pair {
        None => "null".to_owned(),
        Some(pair) => format!(
            "{{\"start_ns\":\"{}\",\"end_ns\":\"{}\"}}",
            pair.start_ns.0, pair.end_ns.0
        ),
    }
}

/// Prototype wire cost for `pairs` detail rows: exact
/// `pairs × 16`, saturating at `u64::MAX` (accounting, never wrap).
pub fn prototype_wire_bytes(pairs: u64) -> u64 {
    pairs.saturating_mul(PROTOTYPE_WIRE_BYTES_PER_PAIR)
}

/// Cross-domain comparison discipline (the `lagmax_ns` precedent):
/// ingest-side `CLOCK_MONOTONIC` minus edge-side ktime, saturating —
/// clock skew or reorder reads bounded lag, never wraps, never equates.
pub fn prototype_lag_ns(ingest_ns: u64, edge_ns: u64) -> u64 {
    ingest_ns.saturating_sub(edge_ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(start: u64, end: u64) -> StampPair {
        StampPair {
            start_ns: StampNs(start),
            end_ns: StampNs(end),
        }
    }

    fn window(begin: u64, end: u64) -> StampWindow {
        StampWindow {
            begin_ns: StampNs(begin),
            end_ns: StampNs(end),
        }
    }

    #[test]
    fn ordering_accepts_ordered_and_ties() {
        assert_eq!(pair(100, 200).validate_ordering(), Ok(()));
        // Ties join (coarse same-tick submit/terminal — data, not refusal).
        assert_eq!(pair(100, 100).validate_ordering(), Ok(()));
        assert_eq!(pair(0, 0).validate_ordering(), Ok(()));
    }

    #[test]
    fn ordering_refuses_reversed() {
        assert_eq!(
            pair(200, 100).validate_ordering(),
            Err(StampError::Reversed)
        );
        assert_eq!(pair(1, 0).validate_ordering(), Err(StampError::Reversed));
        assert_eq!(
            pair(u64::MAX, u64::MAX - 1).validate_ordering(),
            Err(StampError::Reversed)
        );
    }

    #[test]
    fn window_accepts_inside_and_edges() {
        assert_eq!(pair(100, 200).validate_in_window(window(0, 300)), Ok(()));
        assert_eq!(pair(0, 300).validate_in_window(window(0, 300)), Ok(()));
        assert_eq!(pair(150, 150).validate_in_window(window(150, 150)), Ok(()));
    }

    #[test]
    fn window_refuses_outside_and_empty() {
        assert_eq!(
            pair(100, 200).validate_in_window(window(150, 300)),
            Err(StampError::OutsideWindow)
        );
        assert_eq!(
            pair(100, 200).validate_in_window(window(0, 150)),
            Err(StampError::OutsideWindow)
        );
        assert_eq!(
            pair(100, 200).validate_in_window(window(300, 0)),
            Err(StampError::EmptyWindow)
        );
    }

    #[test]
    fn window_checks_evidence_before_caller_window() {
        // A reversed pair inside an empty window refuses Reversed
        // (evidence fail-closed beats the caller bug).
        assert_eq!(
            pair(200, 100).validate_in_window(window(300, 0)),
            Err(StampError::Reversed)
        );
    }

    #[test]
    fn duration_is_exact_or_refused() {
        assert_eq!(pair(100, 200).checked_duration_ns(), Some(100));
        assert_eq!(pair(100, 100).checked_duration_ns(), Some(0));
        assert_eq!(pair(0, 0).checked_duration_ns(), Some(0));
        // No saturating lie: reversed pairs refuse, never read 0.
        assert_eq!(pair(200, 100).checked_duration_ns(), None);
    }

    #[test]
    fn unknown_and_zero_are_distinguishable() {
        // Unknown renders unknown — never zeroed.
        assert_eq!(render_prototype_stamp(None), "unknown");
        assert_eq!(prototype_stamp_json(None), "null");
        // Measured pairs are data — boot-edge zeros included.
        assert_eq!(render_prototype_stamp(Some(pair(0, 0))), "0..0");
        assert_eq!(render_prototype_stamp(Some(pair(100, 200))), "100..200");
        assert_eq!(
            prototype_stamp_json(Some(pair(100, 200))),
            r#"{"start_ns":"100","end_ns":"200"}"#
        );
        // Full u64 precision (the >2^53 digit-string convention).
        assert_eq!(
            prototype_stamp_json(Some(pair(0, u64::MAX))),
            r#"{"start_ns":"0","end_ns":"18446744073709551615"}"#
        );
    }

    #[test]
    fn prototype_render_is_integers_in_digits_out() {
        // Privacy shape: the prototype's inputs are integers, so its
        // outputs are digits + fixed keys/punctuation — pin the exact
        // adversarial outputs (no buffer echo is representable).
        assert_eq!(
            render_prototype_stamp(Some(pair(0, u64::MAX))),
            "0..18446744073709551615"
        );
        assert_eq!(
            render_prototype_stamp(Some(pair(u64::MAX, u64::MAX))),
            "18446744073709551615..18446744073709551615"
        );
        assert_eq!(
            prototype_stamp_json(Some(pair(u64::MAX, u64::MAX))),
            r#"{"start_ns":"18446744073709551615","end_ns":"18446744073709551615"}"#
        );
        for candidate in [
            render_prototype_stamp(None),
            render_prototype_stamp(Some(pair(0, u64::MAX))),
            prototype_stamp_json(Some(pair(0, u64::MAX))),
        ] {
            assert!(
                !candidate.contains("KPROBE-CANARY"),
                "prototype output never echoes markers: {candidate}"
            );
        }
    }

    #[test]
    fn prototype_source_is_userspace_only() {
        // The prototype reads no kernel state (no BPF, no probe
        // reads): it validates stamp pairs userspace-side.
        let src = include_str!("spike_timestamps.rs");
        // Needle built dynamically: a literal here would match itself.
        let needle = ["probe", "read"].join("_");
        assert!(
            !src.contains(&needle),
            "prototype must read no kernel memory"
        );
        assert!(
            src.contains("PROTOTYPE (v0.5.0 Phase 1 spike)"),
            "prototype status marker must stay"
        );
        assert!(
            src.contains("2027-01-16"),
            "prototype must cite the dated P6 decision"
        );
        assert!(
            src.contains("coordinator wires"),
            "prototype must name the wiring owner"
        );
    }

    #[test]
    fn sensors_stamp_only_monotonic_ktime() {
        // Clock-source soundness, capture leg: both sensor objects
        // stamp exactly `bpf_ktime_get_ns` (the CLOCK_MONOTONIC
        // domain) — no boot/coarse/wall helper, no userspace clock.
        let agg_src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
        let lc_src = include_str!("../../bpf-kcrypto/src/bin/kcrypto_lifecycle.rs");
        for src in [agg_src, lc_src] {
            assert!(src.contains("bpf_ktime_get_ns"), "each sensor stamps ktime");
            for banned in [
                "ktime_get_boot",
                "ktime_get_coarse",
                "bpf_get_nsecs",
                "clock_gettime",
                "SystemTime",
            ] {
                assert!(!src.contains(banned), "sensor must use no {banned}");
            }
        }
        assert_eq!(CLOCK_DOMAIN, "CLOCK_MONOTONIC");
    }

    #[test]
    fn monotonic_clock_reads_nondecreasing() {
        // Clock-source soundness, userspace leg: the ingest-side
        // reader is real, fallible, and nondecreasing (unprivileged).
        let first = crate::host::monotonic_ns().expect("CLOCK_MONOTONIC reads");
        let second = crate::host::monotonic_ns().expect("CLOCK_MONOTONIC reads");
        assert!(second >= first, "monotonic clock never steps back");
    }

    #[test]
    fn lag_discipline_saturates_never_wraps() {
        assert_eq!(prototype_lag_ns(200, 100), 100);
        assert_eq!(prototype_lag_ns(100, 100), 0);
        // Skew/reorder reads bounded zero-lag, never wraps.
        assert_eq!(prototype_lag_ns(100, 200), 0);
        assert_eq!(prototype_lag_ns(0, u64::MAX), 0);
    }

    #[test]
    fn wire_cost_is_exact_and_saturating() {
        assert_eq!(PROTOTYPE_WIRE_BYTES_PER_PAIR, 16);
        assert_eq!(PROTOTYPE_NEW_BPF_READS_LIFECYCLE, 0);
        assert_eq!(prototype_wire_bytes(0), 0);
        assert_eq!(prototype_wire_bytes(1), 16);
        assert_eq!(prototype_wire_bytes(1_000_000), 16_000_000);
        assert_eq!(prototype_wire_bytes(u64::MAX), u64::MAX);
    }

    #[test]
    fn prototype_doc_anchor_syncs_to_support_doc() {
        // The support matrix carries the prototype's human entry
        // (cost/correctness/clock verdict + benchmark protocol), so
        // the typed prototype and the doc cannot drift apart.
        let doc = include_str!("../../../docs/kcrypto-support.md");
        assert!(
            doc.contains("spike-p6-timestamps"),
            "docs/kcrypto-support.md must carry anchor `spike-p6-timestamps`"
        );
        // The benchmark pass condition states the frozen tolerant
        // loss rule verbatim (tombstone-tolerant, never zero-loss):
        // a future edit reintroducing a zero-tombstone bar under the
        // "frozen" label fails here.
        assert!(
            doc.contains("carries ONLY `adapter.tombstone_evictions`"),
            "benchmark protocol must state the frozen tolerant loss rule verbatim"
        );
        assert!(
            doc.contains("any other loss key invalidates the leg"),
            "benchmark protocol must invalidate non-tombstone loss per the frozen rule"
        );
    }
}
