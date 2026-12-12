// SPDX-License-Identifier: GPL-3.0-or-later
//! Strict acceptance for a quiet fixture's non-atomic API-return report.
//! Unknown consistency/delivery/completion is expected; measured loss is not waived.

use kryprobe_core::enums::CoverageStatus;
use kryprobe_core::evidence::{CoverageDimension, CoverageSummary, IntegritySummary};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Full strict acceptance: attachment-shape pins plus measured-loss
/// pins. Degraded-attach sessions run `assert_report_shape_degraded`
/// instead of the full shape half (same unconditional core, relaxed
/// attachment/traffic pins — codex T1 finding 4) — measured loss is
/// never waived (tier-1 round-22 U3).
pub(super) fn assert_report(doc: &Value) {
    assert_report_shape(doc);
    assert_report_loss_free(doc);
}

/// Summed `counts.calls` over one row kind (single counting source
/// for both halves and the U2 dry check).
fn row_calls(observations: &[Value], row: &str) -> u64 {
    observations
        .iter()
        .filter(|o| o["backend_payload"]["row"] == row)
        .try_fold(0u64, |sum, o| {
            sum.checked_add(
                o["backend_payload"]["counts"]["calls"]
                    .as_u64()
                    .expect("calls"),
            )
        })
        .expect("fixture call sum does not overflow")
}

/// Summed `calls` over agg+totals rows — test-3's degraded-dry
/// check uses the exact counting `assert_report` uses (tier-1
/// round-22 U2; no divergent reimplementation).
// Shared support module: only some including test targets use
// every helper (cli_e2e uses just `assert_report`).
#[allow(dead_code)]
pub(super) fn total_calls(observations: &[Value]) -> u64 {
    row_calls(observations, "agg")
        .checked_add(row_calls(observations, "totals"))
        .expect("fixture call sum does not overflow")
}

/// Attachment + traffic values the shape wrappers pin (codex T1
/// finding 4): everything else in the shape core is unconditional.
struct ShapeCore {
    attached: Option<u64>,
    expected: Option<u64>,
    darkened: u64,
    attachment_status: CoverageStatus,
    operations: u64,
}

/// Unconditional shape core (codex T1 finding 4): verdict, fence +
/// quiescence markers, per-row shape, coverage mechanics — every pin
/// that must hold on degraded sessions too. Attachment expectations
/// and traffic presence are pinned by the full/degraded wrappers
/// (attachment status/counts and `operations > 0` vary by attach
/// state). Loss counters are SKIPPED here (asserted in the loss
/// half) so a loss defect fires there (tier-1 round-23 U9:
/// via its `_` arm for arm-less counters, required-list
/// otherwise), never here as an "unexpected counter".
/// The quiescence marker tracks the report's own fence state
/// (tier-1 round-24 U-B1): production emits
/// `uncovered:aggregate_snapshot_not_quiescent` ONLY on Pending
/// close and removes it on Quiescent — an unconditional ==1 pin
/// reds healthy quiescent sessions.
fn assert_report_shape_core(doc: &Value) -> ShapeCore {
    let observations = doc["observations"].as_array().expect("observations");
    assert_eq!(
        observations
            .iter()
            .filter(|o| o["backend_payload"]["row"] == "totals")
            .count(),
        1,
        "one terminal totals sample"
    );
    let coverage: CoverageSummary =
        serde_json::from_value(doc["coverage"].clone()).expect("typed coverage");
    assert_eq!(doc["verdict"]["status"], "partial", "{doc}");
    // The verdict's missing list tracks attachment (codex T2b
    // finding 1): production renders it via `trailer_dims` —
    // Attachment first in KP2 order — so a degraded session
    // carries "attach" ahead of the always-weak
    // capture/completion tokens. The status value itself is pinned
    // by the wrappers; every fabrication fails somewhere (wrong
    // list here, wrong status there).
    let expected_missing =
        if coverage.attachment.status == CoverageStatus::CompleteForDeclaredBoundary {
            json!(["capture-integrity", "completion"])
        } else {
            json!(["attach", "capture-integrity", "completion"])
        };
    assert_eq!(
        doc["verdict"]["missing"], expected_missing,
        "missing tracks attachment: {doc}"
    );
    // Fence outcome drives the quiescence-marker expectation
    // (tier-1 round-24 U-B1). `null`/other is malformed here:
    // api-returns sessions always close a real fence (the
    // `fence: null` shape belongs to lifecycle-profile
    // aggregates, never asserted by this function).
    // The stamp is rendered evidence too (tier-1 round-25 U-B2):
    // quiescent always carries canonical-decimal `fence_ns`
    // (`u64::to_string`, never leading zeros — tier-1 round-26
    // U-B2), pending never does (`cmd_report.rs` render).
    let fence_pending = match doc["fence"]["state"].as_str() {
        Some("pending") => {
            assert!(
                doc["fence"].get("fence_ns").is_none(),
                "pending fence must not carry fence_ns"
            );
            true
        }
        Some("quiescent") => {
            let stamp = doc["fence"]
                .get("fence_ns")
                .expect("quiescent fence carries fence_ns");
            assert!(
                stamp
                    .as_str()
                    .is_some_and(|s| s.parse::<u64>().is_ok_and(|value| value.to_string() == s)),
                "quiescent fence_ns is a canonical u64 stamp, got {stamp}"
            );
            false
        }
        other => panic!("report fence state must be pending or quiescent, got {other:?}"),
    };
    let mut core = ShapeCore {
        attached: None,
        expected: None,
        darkened: 0,
        attachment_status: CoverageStatus::Unknown,
        operations: 0,
    };
    for kind in CoverageDimension::ALL {
        let dim = coverage.dimension(kind);
        // Attachment status is pinned by the wrappers (it varies by
        // attach state); every other status is unconditional.
        if kind != CoverageDimension::Attachment {
            let expected = match kind {
                CoverageDimension::AggregateCounts
                | CoverageDimension::DetailedEvents
                | CoverageDimension::Completion => CoverageStatus::Unknown,
                _ => CoverageStatus::CompleteForDeclaredBoundary,
            };
            assert_eq!(dim.status, expected, "{kind:?}: {dim:?}");
        }
        assert!(dim.omissions.is_empty(), "{kind:?}: {dim:?}");
        assert!(dim.interval.end_ns.is_some(), "closed interval: {dim:?}");
        let counters: BTreeMap<_, _> = dim
            .counters
            .iter()
            .map(|counter| (counter.name.as_str(), counter.value))
            .collect();
        assert_eq!(counters.len(), dim.counters.len(), "unique counters");
        // Attachment counts vary by kernel (9 core + the route hooks
        // that resolve here) and by attach state: collected here,
        // pinned by the wrappers — never an exact total.
        let mut attached = None;
        let mut expected = None;
        let mut darkened = None;
        for (&name, &value) in &counters {
            match name {
                "probes_attached" => attached = Some(value),
                "probes_expected" => expected = Some(value),
                // Collected, not skipped (codex T1 finding 4): the
                // wrappers pin darkened-vs-status consistency — but
                // only the Attachment dim emits it (tier-1 round-30
                // U-M1, mirroring the quiescence guard below):
                // presence anywhere else is a defect.
                "uncovered:families_darkened" => {
                    assert!(
                        kind == CoverageDimension::Attachment,
                        "darkened marker outside attachment: {kind:?}"
                    );
                    darkened = Some(value);
                }
                "uncovered:kernel_delivery_unmeasured" | "uncovered:completion_unobserved" => {
                    assert_eq!(value, 1);
                }
                // Fence-checked below (U-B1) — but only the two
                // dims production emits it in (tier-1 round-25
                // U-B1): presence anywhere else is a defect.
                "uncovered:aggregate_snapshot_not_quiescent" => assert!(
                    matches!(
                        kind,
                        CoverageDimension::AggregateCounts | CoverageDimension::DetailedEvents
                    ),
                    "quiescence marker outside aggregate/detailed: {kind:?}"
                ),
                "observations_decoded" => assert!(value > 0),
                // Loss-owned (asserted in the loss half — see its
                // docstring for the ownership rule).
                "kernel_misses"
                | "snapshot_agg_calls"
                | "snapshot_totals_calls"
                | "ktot_gap"
                | "snapshot_gap_unreconciled"
                | "ring_drops"
                | "overflow_identities"
                | "user_queue_drops"
                | "terminal_backlog_bytes"
                | "terminal_busy"
                | "who_drops"
                | "predrop_cfg_fail"
                | "predrop_fret_fail"
                | "predrop_arg_null"
                | "predrop_chase_fail"
                | "predrop_name_fail"
                | "predrop_spare_6"
                | "predrop_spare_7"
                // Always-emitted loss signals (tier-1 round-24 U-M1):
                // either >0 forces Partial.
                | "ctx_overflow_identities"
                | "queued_omissions"
                // Conditional absent-measurement markers (present on
                // defect paths): loss-owned too, not shape.
                | "snapshot_agg_sum_overflow"
                | "snapshot_gap_unavailable"
                | "uncovered:ktot_baseline_missing" => {}
                "predrop_destroy_skip" => {} // documented destroy-only inventory
                _ => assert_eq!(value, 0, "unexpected counter {name} in {kind:?}"),
            }
        }
        if kind == CoverageDimension::Attachment {
            core.attached = attached;
            core.expected = expected;
            // Absent darkened counter means zero (production omits
            // it unless > 0).
            core.darkened = darkened.unwrap_or(0);
            core.attachment_status = dim.status;
        }
        let required: &[(&str, u64)] = match kind {
            CoverageDimension::Attachment => &[],
            CoverageDimension::AggregateCounts => &[],
            CoverageDimension::DetailedEvents => &[("uncovered:kernel_delivery_unmeasured", 1)],
            CoverageDimension::Attribution => &[],
            CoverageDimension::Completion => &[("uncovered:completion_unobserved", 1)],
            _ => &[],
        };
        for (name, value) in required {
            assert_eq!(counters.get(name), Some(value), "required {kind:?}/{name}");
        }
        // Quiescence marker tracks the fence (tier-1 round-24
        // U-B1): pending ⇒ present-and-1 in both dims; quiescent
        // ⇒ absent in both (production removes it on Quiescent
        // close — an unconditional pin reds healthy sessions).
        if matches!(
            kind,
            CoverageDimension::AggregateCounts | CoverageDimension::DetailedEvents
        ) {
            let marker = counters.get("uncovered:aggregate_snapshot_not_quiescent");
            if fence_pending {
                assert_eq!(
                    marker,
                    Some(&1),
                    "pending close must carry the not_quiescent marker in {kind:?}"
                );
            } else {
                assert!(
                    marker.is_none(),
                    "quiescent close must remove the not_quiescent marker in {kind:?}"
                );
            }
        }
    }
    for row in observations {
        let payload = &row["backend_payload"];
        if matches!(payload["row"].as_str(), Some("agg" | "totals")) {
            assert_eq!(payload["capture_profile"], "api-returns");
            assert_eq!(payload["count_unit"], "api_invocation_return");
            assert_eq!(payload["completion_coverage"], "unobserved");
            let calls = payload["counts"]["calls"].as_u64().expect("calls");
            if payload["row"] == "totals" {
                assert_eq!(row["phase"], "returned", "totals are not completion");
            } else if payload["family"] == "any" {
                // The sensor's family-agnostic allocation/destroy inventory
                // has Selected phase, even when the allocation result is known.
                assert_eq!(row["phase"], "selected");
                assert_eq!(payload["execution"], "unsupported");
                match payload["op"].as_str() {
                    Some("alloc") => {
                        assert!(matches!(payload["result"].as_str(), Some("ok" | "error")))
                    }
                    Some("destroy") => assert_eq!(payload["result"], "unobserved"),
                    _ => panic!("unexpected inventory: {row}"),
                }
            } else {
                assert_eq!(row["phase"], "returned", "API return is not completion");
                let op = payload["op"].as_str();
                assert!(
                    matches!(
                        // Codex T1 finding 5: the D3 hooks extend the
                        // emitted universe — `crypto_ahash_update`
                        // emits `ahash/update`, the akcipher sync
                        // hooks emit `akcipher/encrypt|decrypt`.
                        (payload["family"].as_str(), op),
                        (
                            Some("skcipher" | "aead" | "akcipher"),
                            Some("encrypt" | "decrypt")
                        ) | (Some("ahash" | "shash"), Some("digest" | "finup" | "final"))
                            | (Some("shash" | "ahash"), Some("update"))
                            | (Some("ahash"), Some("init"))
                    ),
                    "supported operation: {row}"
                );
                assert!(matches!(
                    payload["result"].as_str(),
                    Some("ok" | "error" | "queued")
                ));
                assert!(
                    payload.get("execution").is_none(),
                    "operation is not unsupported inventory"
                );
                // Per-request init is admitted (it is a real hooked
                // call) but carries no crypto work, so it must not
                // satisfy the positive-evidence count alone.
                if op != Some("init") {
                    core.operations += calls;
                }
            }
        }
    }
    core
}

/// Full-attach + traffic-presence pins: the unconditional core
/// plus attachment equality + the core floor, no darkened marker,
/// and positive operation evidence.
// Shared support module: only some including test targets use
// every helper (cli_e2e uses just `assert_report`).
#[allow(dead_code)]
pub(super) fn assert_report_shape(doc: &Value) {
    let core = assert_report_shape_core(doc);
    assert_eq!(
        core.attachment_status,
        CoverageStatus::CompleteForDeclaredBoundary,
        "full attach status"
    );
    assert_eq!(
        core.attached, core.expected,
        "quiet fixture attaches everything it expects"
    );
    assert!(
        core.expected.is_some_and(|n| n >= 9),
        "attachment covers the 9 core hooks"
    );
    assert_eq!(core.darkened, 0, "full attach carries no darkened marker");
    assert!(core.operations > 0, "positive API-return evidence");
}

/// Degraded-attach shape pins (codex T1 finding 4): the
/// unconditional core (verdict, fence, row shapes — a degraded
/// report with `fence: null`, a contradictory status, or a
/// fabricated `complete` verdict stays loud) plus
/// attachment-vs-status consistency and separately parameterized
/// traffic presence (`ops_required`: test-2's premise proves
/// traffic; test-3's dry leg legitimately has none). Admission
/// (the waiver disjunction) is the caller's job — this wrapper
/// only guards malformed counter shapes, so weakening stays sound.
#[allow(dead_code)]
pub(super) fn assert_report_shape_degraded(doc: &Value, ops_required: bool) {
    let core = assert_report_shape_core(doc);
    let (Some(attached), Some(expected)) = (core.attached, core.expected) else {
        panic!("degraded attach needs present counters: {doc}");
    };
    // Malformed counter shapes stay loud even here (same class as
    // the waiver's conjunction — tier-1 round-24 U-M5).
    assert!(
        expected >= 1 && attached <= expected,
        "degraded counters sane: attached={attached} expected={expected}"
    );
    // Production sets Partial on any shortfall/darkening and
    // Complete only on exact full attach (`live.rs` attachment
    // dim): below-floor-full (attached == expected < 9) is the
    // only degraded shape with Complete status.
    if attached < expected || core.darkened > 0 {
        assert_eq!(
            core.attachment_status,
            CoverageStatus::Partial,
            "shortfall/darkened status"
        );
    } else {
        assert_eq!(
            core.attachment_status,
            CoverageStatus::CompleteForDeclaredBoundary,
            "full-count degraded status"
        );
    }
    if ops_required {
        assert!(core.operations > 0, "positive API-return evidence");
    }
}

/// Measured-loss pins (run on EVERY path, degraded or not —
/// tier-1 round-22 U3): integrity, skew gaps, miss/drop/overflow
/// counters, predrop failures, operand agreement. Ownership rule:
/// a pin lives here iff it must hold on a healthy-but-degraded
/// session, including fully-dry (zero rows). Shape-owned
/// counters are skipped (asserted in the shape half);
/// `uncovered:families_darkened` is the one waived marker (the
/// degradation being skipped around, not a loss — in Attachment
/// only, tier-1 round-30 U-M1) — every other
/// unexpected counter (including present `queued_omissions`)
/// must be zero.
#[allow(dead_code)]
pub(super) fn assert_report_loss_free(doc: &Value) {
    let observations = doc["observations"].as_array().expect("observations");
    let (agg_calls, totals_calls) = (
        row_calls(observations, "agg"),
        row_calls(observations, "totals"),
    );
    let coverage: CoverageSummary =
        serde_json::from_value(doc["coverage"].clone()).expect("typed coverage");
    let integrity: IntegritySummary =
        serde_json::from_value(doc["integrity"].clone()).expect("typed integrity");
    assert_eq!(integrity, IntegritySummary::default(), "no measured loss");
    for kind in CoverageDimension::ALL {
        let dim = coverage.dimension(kind);
        let counters: BTreeMap<_, _> = dim
            .counters
            .iter()
            .map(|counter| (counter.name.as_str(), counter.value))
            .collect();
        assert_eq!(counters.len(), dim.counters.len(), "unique counters");
        for (&name, &value) in &counters {
            match name {
                // F-C2: post-ADR-0013 the miss terminal reads, so the
                // measured `kernel_misses` counter replaces the
                // `unmeasured` reason in `aggregate_counts`. Exact zero
                // is a quiet-fixture acceptance condition (same class
                // as `ktot_gap` 0 — never an insertion-loss claim).
                "kernel_misses" => assert_eq!(value, 0, "quiet fixture measures zero misses"),
                "snapshot_agg_calls" => assert_eq!(value, agg_calls),
                "snapshot_totals_calls" => assert_eq!(value, totals_calls),
                // Shape-owned (asserted in the shape half).
                "probes_attached"
                | "probes_expected"
                | "uncovered:kernel_delivery_unmeasured"
                | "uncovered:completion_unobserved"
                | "observations_decoded" => {}
                // Shape-owned in the two emitting dims only
                // (tier-1 round-25 U-B1); presence elsewhere is a
                // defect, not shape.
                "uncovered:aggregate_snapshot_not_quiescent" => assert!(
                    matches!(
                        kind,
                        CoverageDimension::AggregateCounts | CoverageDimension::DetailedEvents
                    ),
                    "quiescence marker outside aggregate/detailed: {kind:?}"
                ),
                // The waived degradation marker (not a loss) — but
                // only Attachment emits it (tier-1 round-30 U-M1,
                // mirroring the shape guard): presence elsewhere
                // is a defect, not a waived degradation.
                "uncovered:families_darkened" => assert!(
                    kind == CoverageDimension::Attachment,
                    "darkened marker outside attachment: {kind:?}"
                ),
                "predrop_destroy_skip" => {} // documented destroy-only inventory
                _ => assert_eq!(value, 0, "unexpected counter {name} in {kind:?}"),
            }
        }
        let required: &[(&str, u64)] = match kind {
            CoverageDimension::AggregateCounts => &[
                ("snapshot_agg_calls", agg_calls),
                ("snapshot_totals_calls", totals_calls),
                // Zero skew is a quiet-fixture acceptance condition only;
                // it is never an insertion-loss or exactness assertion.
                ("ktot_gap", 0),
                ("snapshot_gap_unreconciled", 0),
                ("kernel_misses", 0),
                ("predrop_cfg_fail", 0),
                ("predrop_fret_fail", 0),
                ("predrop_arg_null", 0),
                ("predrop_chase_fail", 0),
                ("predrop_name_fail", 0),
                ("predrop_spare_6", 0),
                ("predrop_spare_7", 0),
            ],
            CoverageDimension::DetailedEvents => &[
                ("ring_drops", 0),
                ("overflow_identities", 0),
                // Always emitted (tier-1 round-24 U-M7).
                ("ctx_overflow_identities", 0),
                ("user_queue_drops", 0),
                ("terminal_backlog_bytes", 0),
                ("terminal_busy", 0),
            ],
            // Both always emitted (U-M7): absence is a defect shape.
            CoverageDimension::Attribution => &[("who_drops", 0), ("queued_omissions", 0)],
            _ => &[],
        };
        for (name, value) in required {
            assert_eq!(counters.get(name), Some(value), "required {kind:?}/{name}");
        }
    }
    assert_eq!(agg_calls, totals_calls, "quiet fixture operands agree");
}

#[test]
fn loss_free_half_pins_loss_not_shape() {
    use kryprobe_core::evidence::{DimensionCounter, DimensionCoverage, ValidityInterval};
    // Degraded-shaped fixture: Partial statuses (ignored by the
    // loss half), refused-leg + darkened markers, zero loss, zero
    // rows (the U2 dry shape). Counters serialize typed (wire
    // strings, like production).
    let dim = DimensionCoverage::new(
        CoverageStatus::Partial,
        ValidityInterval {
            start_ns: 1,
            end_ns: Some(2),
        },
    );
    let mut coverage = serde_json::Map::new();
    for kind in CoverageDimension::ALL {
        coverage.insert(
            kind.as_core_str().to_owned(),
            serde_json::to_value(&dim).unwrap(),
        );
    }
    let counters = |pairs: &[(&str, u64)]| {
        serde_json::to_value(
            pairs
                .iter()
                .map(|(name, value)| DimensionCounter {
                    name: (*name).to_owned(),
                    value: *value,
                })
                .collect::<Vec<_>>(),
        )
        .unwrap()
    };
    coverage["attachment"]["counters"] = counters(&[
        ("probes_attached", 11),
        ("probes_expected", 12),
        ("uncovered:families_darkened", 1),
    ]);
    coverage["aggregate_counts"]["counters"] = counters(&[
        ("snapshot_agg_calls", 0),
        ("snapshot_totals_calls", 0),
        ("ktot_gap", 0),
        ("snapshot_gap_unreconciled", 0),
        ("kernel_misses", 0),
        ("predrop_cfg_fail", 0),
        ("predrop_fret_fail", 0),
        ("predrop_arg_null", 0),
        ("predrop_chase_fail", 0),
        ("predrop_name_fail", 0),
        ("predrop_spare_6", 0),
        ("predrop_spare_7", 0),
    ]);
    coverage["detailed_events"]["counters"] = counters(&[
        ("ring_drops", 0),
        ("overflow_identities", 0),
        ("ctx_overflow_identities", 0),
        ("user_queue_drops", 0),
        ("terminal_backlog_bytes", 0),
        ("terminal_busy", 0),
    ]);
    coverage["attribution"]["counters"] = counters(&[("who_drops", 0), ("queued_omissions", 0)]);
    let doc = json!({
        "coverage": coverage,
        "integrity": IntegritySummary::default(),
        "verdict": {"status": "partial", "missing": ["capture-integrity", "completion"]},
        "observations": [],
    });
    // Loss-free degraded-dry passes the loss half...
    assert_report_loss_free(&doc);
    // ...but fails the full report (shape pins fire).
    assert!(
        std::panic::catch_unwind(|| assert_report(&doc)).is_err(),
        "degraded shape fails full acceptance"
    );
    // Genuine loss fails the loss half.
    for (pointer, value) in [
        ("/coverage/attribution/counters/0/value", json!("1")),
        ("/coverage/detailed_events/counters/0/value", json!("1")),
        ("/coverage/aggregate_counts/counters/4/value", json!("1")),
        ("/integrity/user_queue_drops", json!("1")),
        // Representative pins for the remaining required names
        // (tier-1 round-24 U-M7): predrop, skew, terminal, ctx.
        ("/coverage/aggregate_counts/counters/5/value", json!("1")),
        ("/coverage/aggregate_counts/counters/3/value", json!("1")),
        ("/coverage/detailed_events/counters/5/value", json!("1")),
        ("/coverage/detailed_events/counters/2/value", json!("1")),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(pointer).expect("mutation target") = value;
        assert!(
            std::panic::catch_unwind(|| assert_report_loss_free(&bad)).is_err(),
            "loss accepted at {pointer}"
        );
    }
    // Present-but-nonzero unexpected counter fails the loss half.
    let mut queued = doc.clone();
    queued["coverage"]["attribution"]["counters"] =
        counters(&[("who_drops", 0), ("queued_omissions", 1)]);
    assert!(
        std::panic::catch_unwind(|| assert_report_loss_free(&queued)).is_err(),
        "queued omissions accepted"
    );
}

/// Healthy Pending-close fixture shared by the acceptance tests
/// (tier-1 round-24 U-B1): realistic Pending shape (quiescence
/// markers present-and-1, fence pending) with rows (ops>0).
fn pending_base_doc() -> Value {
    use kryprobe_core::evidence::{DimensionCounter, DimensionCoverage, ValidityInterval};
    let dim = DimensionCoverage::new(
        CoverageStatus::CompleteForDeclaredBoundary,
        ValidityInterval {
            start_ns: 1,
            end_ns: Some(2),
        },
    );
    let mut coverage = serde_json::Map::new();
    for kind in CoverageDimension::ALL {
        coverage.insert(
            kind.as_core_str().to_owned(),
            serde_json::to_value(&dim).unwrap(),
        );
    }
    let lists: &[(&str, &[(&str, u64)])] = &[
        (
            "attachment",
            &[("probes_attached", 9), ("probes_expected", 9)],
        ),
        (
            "aggregate_counts",
            &[
                ("ktot_gap", 0),
                ("snapshot_agg_calls", 2),
                ("snapshot_totals_calls", 2),
                ("snapshot_gap_unreconciled", 0),
                ("uncovered:aggregate_snapshot_not_quiescent", 1),
                ("kernel_misses", 0),
                ("predrop_cfg_fail", 0),
                ("predrop_fret_fail", 0),
                ("predrop_arg_null", 0),
                ("predrop_chase_fail", 0),
                ("predrop_name_fail", 0),
                ("predrop_spare_6", 0),
                ("predrop_spare_7", 0),
            ],
        ),
        (
            "detailed_events",
            &[
                ("ring_drops", 0),
                ("overflow_identities", 0),
                ("user_queue_drops", 0),
                ("terminal_backlog_bytes", 0),
                ("terminal_busy", 0),
                ("uncovered:aggregate_snapshot_not_quiescent", 1),
                ("uncovered:kernel_delivery_unmeasured", 1),
                // Always emitted (tier-1 round-24 U-M7); appended
                // last so the partial test's index pins keep meaning.
                ("ctx_overflow_identities", 0),
            ],
        ),
        ("attribution", &[("who_drops", 0), ("queued_omissions", 0)]),
        (
            "completion",
            &[
                ("observations_decoded", 1),
                ("uncovered:completion_unobserved", 1),
            ],
        ),
    ];
    for (name, counters) in lists {
        if !matches!(*name, "attachment" | "attribution") {
            coverage[*name]["status"] = json!("unknown");
        }
        coverage[*name]["counters"] = serde_json::to_value(
            counters
                .iter()
                .map(|(name, value)| DimensionCounter {
                    name: (*name).to_owned(),
                    value: *value,
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
    }
    json!({
        "coverage": coverage,
        "fence": {"state": "pending"},
        "integrity": IntegritySummary::default(),
        "verdict": {"status": "partial", "missing": ["capture-integrity", "completion"]},
        "observations": [{"phase": "returned", "backend_payload": {
            "row": "agg", "capture_profile": "api-returns", "count_unit": "api_invocation_return",
            "family": "skcipher", "op": "encrypt", "result": "ok",
            "completion_coverage": "unobserved", "counts": {"calls": 1},
        }}, {"phase": "selected", "backend_payload": {
            "row": "agg", "capture_profile": "api-returns", "count_unit": "api_invocation_return",
            "family": "any", "op": "alloc", "result": "ok", "execution": "unsupported",
            "completion_coverage": "unobserved", "counts": {"calls": 1},
        }}, {"phase": "returned", "backend_payload": {
            "row": "totals", "capture_profile": "api-returns", "count_unit": "api_invocation_return",
            "completion_coverage": "unobserved", "counts": {"calls": 2},
        }}],
    })
}

#[test]
fn partial_acceptance_rejects_loss_and_fabricated_completeness() {
    let doc = pending_base_doc();
    assert_report(&doc);
    for (pointer, value) in [
        ("/integrity/user_queue_drops", json!("1")),
        ("/coverage/detailed_events/counters/0/value", json!("1")),
        ("/coverage/aggregate_counts/counters/0/value", json!("1")),
        ("/coverage/aggregate_counts/counters/1/value", json!("1")),
        ("/coverage/aggregate_counts/counters/2/value", json!("1")),
        ("/coverage/aggregate_counts/counters/4/value", json!("0")),
        ("/coverage/aggregate_counts/counters/5/value", json!("1")),
        ("/coverage/detailed_events/counters/2/value", json!("1")),
        ("/coverage/detailed_events/counters/3/value", json!("1")),
        ("/coverage/detailed_events/counters/4/value", json!("1")),
        (
            "/coverage/completion/status",
            json!("complete_for_declared_boundary"),
        ),
        ("/verdict/status", json!("complete")),
        ("/observations/0/phase", json!("completed")),
        ("/observations/0/backend_payload/op", json!("alloc")),
        (
            "/observations/0/backend_payload/result",
            json!("unobserved"),
        ),
        ("/observations/1/phase", json!("returned")),
        (
            "/observations/1/backend_payload/execution",
            json!("supported"),
        ),
        ("/observations/1/backend_payload/op", json!("encrypt")),
        ("/observations/2/phase", json!("completed")),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(pointer).expect("mutation target") = value;
        assert!(
            std::panic::catch_unwind(|| assert_report(&bad)).is_err(),
            "accepted {pointer}"
        );
    }
    // F-C2: the pre-surfacing shape (unmeasured reason instead of
    // the measured counter) is refused — the fedora RED case.
    let mut stale = doc.clone();
    stale["coverage"]["aggregate_counts"]["counters"][5]["name"] =
        json!("uncovered:kernel_delivery_unmeasured");
    stale["coverage"]["aggregate_counts"]["counters"][5]["value"] = json!("1");
    assert!(
        std::panic::catch_unwind(|| assert_report(&stale)).is_err(),
        "stale unmeasured shape refused"
    );
    let mut inventory_only = doc.clone();
    inventory_only["observations"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    // Keep the diagnostic operands consistent so this control reaches the
    // positive-operation requirement instead of failing on sample mismatch.
    inventory_only["observations"][1]["backend_payload"]["counts"]["calls"] = json!(1);
    inventory_only["coverage"]["aggregate_counts"]["counters"][1]["value"] = json!("1");
    inventory_only["coverage"]["aggregate_counts"]["counters"][2]["value"] = json!("1");
    assert!(
        std::panic::catch_unwind(|| assert_report(&inventory_only)).is_err(),
        "inventory and totals alone cannot prove positive operation evidence"
    );
}

#[test]
fn quiescent_fence_drops_not_quiescent_pins() {
    // Healthy quiescent close: markers absent in both dims, fence
    // quiescent with its decimal stamp → full acceptance passes
    // (tier-1 round-24 U-B1, stamp tier-1 round-25 U-B2).
    let mut doc = pending_base_doc();
    doc["fence"]["state"] = json!("quiescent");
    doc["fence"]["fence_ns"] = json!("123456789");
    for dim in ["aggregate_counts", "detailed_events"] {
        doc["coverage"][dim]["counters"]
            .as_array_mut()
            .expect("counters")
            .retain(|entry| entry["name"] != "uncovered:aggregate_snapshot_not_quiescent");
    }
    assert_report(&doc);
    // Quiescent close WITH the markers present → fails.
    let mut present = pending_base_doc();
    present["fence"]["state"] = json!("quiescent");
    present["fence"]["fence_ns"] = json!("123456789");
    assert!(
        std::panic::catch_unwind(|| assert_report(&present)).is_err(),
        "quiescent close carrying markers accepted"
    );
    // Pending close with the markers absent → fails.
    let mut absent = pending_base_doc();
    for dim in ["aggregate_counts", "detailed_events"] {
        absent["coverage"][dim]["counters"]
            .as_array_mut()
            .expect("counters")
            .retain(|entry| entry["name"] != "uncovered:aggregate_snapshot_not_quiescent");
    }
    assert!(
        std::panic::catch_unwind(|| assert_report(&absent)).is_err(),
        "pending close missing markers accepted"
    );
    // Malformed fence state → fails loud.
    let mut malformed = pending_base_doc();
    malformed["fence"] = Value::Null;
    assert!(
        std::panic::catch_unwind(|| assert_report(&malformed)).is_err(),
        "null fence accepted"
    );
    // Quiescent without the stamp → fails (tier-1 round-25 U-B2).
    let mut unstamped = pending_base_doc();
    unstamped["fence"]["state"] = json!("quiescent");
    for dim in ["aggregate_counts", "detailed_events"] {
        unstamped["coverage"][dim]["counters"]
            .as_array_mut()
            .expect("counters")
            .retain(|entry| entry["name"] != "uncovered:aggregate_snapshot_not_quiescent");
    }
    assert!(
        std::panic::catch_unwind(|| assert_report(&unstamped)).is_err(),
        "unstamped quiescent accepted"
    );
    // Pending WITH a stamp → fails (U-B2).
    let mut stamped_pending = pending_base_doc();
    stamped_pending["fence"]["fence_ns"] = json!("7");
    assert!(
        std::panic::catch_unwind(|| assert_report(&stamped_pending)).is_err(),
        "stamped pending accepted"
    );
    // Marker injected into a non-emitting dim → fails in BOTH
    // halves (tier-1 round-25 U-B1), each pinned standalone
    // (tier-1 round-26 U-B1: the full report proves only the
    // disjunction). Value 0 (tier-1 round-27 U-M1): value-neutral
    // injection — the dedicated arms intercept by name before
    // the defaults (tier-1 round-28 U-M1), so the injected value
    // never reaches a default arm here; 0 records that the
    // rejection is placement-driven, not value-driven.
    let mut wrong_dim = pending_base_doc();
    wrong_dim["coverage"]["completion"]["counters"]
        .as_array_mut()
        .expect("counters")
        .push(json!({"name": "uncovered:aggregate_snapshot_not_quiescent", "value": "0"}));
    assert!(
        std::panic::catch_unwind(|| assert_report(&wrong_dim)).is_err(),
        "wrong-dim marker accepted by full report"
    );
    assert!(
        std::panic::catch_unwind(|| assert_report_loss_free(&wrong_dim)).is_err(),
        "wrong-dim marker accepted by loss half"
    );
    assert!(
        std::panic::catch_unwind(|| assert_report_shape(&wrong_dim)).is_err(),
        "wrong-dim marker accepted by shape half"
    );
    // Non-canonical stamp → fails (tier-1 round-26 U-B2): the
    // render emits `u64::to_string`, never leading zeros.
    let mut padded = pending_base_doc();
    padded["fence"]["state"] = json!("quiescent");
    padded["fence"]["fence_ns"] = json!("007");
    for dim in ["aggregate_counts", "detailed_events"] {
        padded["coverage"][dim]["counters"]
            .as_array_mut()
            .expect("counters")
            .retain(|entry| entry["name"] != "uncovered:aggregate_snapshot_not_quiescent");
    }
    assert!(
        std::panic::catch_unwind(|| assert_report(&padded)).is_err(),
        "padded stamp accepted"
    );
}

#[test]
fn supported_op_match_admits_d3_hook_rows() {
    // Codex T1 finding 5: the D3 hooks emit `ahash/update` and
    // `akcipher/encrypt|decrypt` rows — the supported-op match must
    // admit them (positive control: full acceptance passes).
    let mut doc = pending_base_doc();
    let rows = doc["observations"].as_array_mut().expect("observations");
    for (family, op) in [
        ("ahash", "update"),
        ("akcipher", "encrypt"),
        ("akcipher", "decrypt"),
    ] {
        rows.push(json!({"phase": "returned", "backend_payload": {
            "row": "agg", "capture_profile": "api-returns", "count_unit": "api_invocation_return",
            "family": family, "op": op, "result": "ok",
            "completion_coverage": "unobserved", "counts": {"calls": 1},
        }}));
    }
    // Keep the diagnostic operands consistent (3 new agg calls):
    // totals row + snapshot counters move 2 → 5.
    doc["observations"][2]["backend_payload"]["counts"]["calls"] = json!(5);
    for entry in doc["coverage"]["aggregate_counts"]["counters"]
        .as_array_mut()
        .expect("counters")
    {
        if entry["name"] == "snapshot_agg_calls" || entry["name"] == "snapshot_totals_calls" {
            entry["value"] = json!("5");
        }
    }
    assert_report(&doc);
}

/// Degraded-shape fixtures share the healthy pending base with a
/// rewritten attachment section (codex T1 finding 4). A weak
/// attachment status carries "attach" in the verdict's missing
/// list (codex T2b finding 1: `trailer_dims` order); exact-full
/// counts keep the base list.
fn degraded_base_doc(attached: u64, expected: u64, darkened: u64, status: &str) -> Value {
    let mut doc = pending_base_doc();
    let mut counters = vec![
        json!({"name": "probes_attached", "value": attached.to_string()}),
        json!({"name": "probes_expected", "value": expected.to_string()}),
    ];
    if darkened > 0 {
        counters
            .push(json!({"name": "uncovered:families_darkened", "value": darkened.to_string()}));
    }
    doc["coverage"]["attachment"]["counters"] = Value::Array(counters);
    doc["coverage"]["attachment"]["status"] = json!(status);
    if status != "complete_for_declared_boundary" {
        doc["verdict"]["missing"] = json!(["attach", "capture-integrity", "completion"]);
    }
    doc
}

#[test]
fn degraded_shape_pins_core_and_consistency() {
    // Refused-leg shape (11/12, Partial): degraded-shape passes
    // with traffic, full shape refuses.
    let doc = degraded_base_doc(11, 12, 0, "partial");
    assert_report_shape_degraded(&doc, true);
    assert!(
        std::panic::catch_unwind(|| assert_report_shape(&doc)).is_err(),
        "refused legs accepted by full shape"
    );
    // Below-floor-full shape (8/8, Complete): degraded-shape passes.
    let floor = degraded_base_doc(8, 8, 0, "complete_for_declared_boundary");
    assert_report_shape_degraded(&floor, true);
    // Darkened shape (12/12 + darkened, Partial): passes.
    let dark = degraded_base_doc(12, 12, 1, "partial");
    assert_report_shape_degraded(&dark, true);
    // Contradictory status (shortfall + Complete): fails.
    let contra = degraded_base_doc(11, 12, 0, "complete_for_declared_boundary");
    assert!(
        std::panic::catch_unwind(|| assert_report_shape_degraded(&contra, true)).is_err(),
        "contradictory status accepted"
    );
    // Over-attached (counting bug): fails even here.
    let over = degraded_base_doc(13, 12, 0, "partial");
    assert!(
        std::panic::catch_unwind(|| assert_report_shape_degraded(&over, true)).is_err(),
        "over-attached accepted"
    );
    // Fence null: fails (core is unconditional).
    let mut unfenced = degraded_base_doc(11, 12, 0, "partial");
    unfenced["fence"] = Value::Null;
    assert!(
        std::panic::catch_unwind(|| assert_report_shape_degraded(&unfenced, true)).is_err(),
        "null fence accepted"
    );
    // Fabricated complete verdict: fails.
    let mut complete = degraded_base_doc(11, 12, 0, "partial");
    complete["verdict"]["status"] = json!("complete");
    assert!(
        std::panic::catch_unwind(|| assert_report_shape_degraded(&complete, true)).is_err(),
        "fabricated verdict accepted"
    );
    // Wrong-dim darkened marker (tier-1 round-30 U-M1): only
    // Attachment emits it — injected into aggregate_counts of an
    // otherwise healthy full base it must panic in the full
    // report, the degraded wrapper, and the loss half alike.
    // Value 0 (tier-1 round-31 U-M1, mirroring the quiescence
    // trigger): value-neutral injection — the dedicated arms
    // intercept by name first, so the value never reaches a
    // default in unmutated code; 0 additionally discriminates
    // arm-deletion (with the dedicated arms removed, 0 would
    // pass via the catch-alls while a nonzero value would still
    // panic), proving the guards do the rejecting.
    let mut wrong_dim = pending_base_doc();
    wrong_dim["coverage"]["aggregate_counts"]["counters"]
        .as_array_mut()
        .expect("counters")
        .push(json!({"name": "uncovered:families_darkened", "value": "0"}));
    assert!(
        std::panic::catch_unwind(|| assert_report(&wrong_dim)).is_err(),
        "wrong-dim darkened accepted by full report"
    );
    assert!(
        std::panic::catch_unwind(|| assert_report_shape_degraded(&wrong_dim, true)).is_err(),
        "wrong-dim darkened accepted by degraded shape"
    );
    assert!(
        std::panic::catch_unwind(|| assert_report_loss_free(&wrong_dim)).is_err(),
        "wrong-dim darkened accepted by loss half"
    );
}

#[test]
fn degraded_shape_dry_needs_no_traffic() {
    // Dry degraded (zero rows, zero-call totals): degraded-shape
    // without traffic passes (and the loss half agrees — full
    // degraded acceptance), while traffic-required refuses.
    let mut doc = degraded_base_doc(11, 12, 0, "partial");
    doc["observations"]
        .as_array_mut()
        .expect("observations")
        .drain(..2);
    doc["observations"][0]["backend_payload"]["counts"]["calls"] = json!(0);
    for entry in doc["coverage"]["aggregate_counts"]["counters"]
        .as_array_mut()
        .expect("counters")
    {
        if entry["name"] == "snapshot_agg_calls" || entry["name"] == "snapshot_totals_calls" {
            entry["value"] = json!("0");
        }
    }
    assert_report_loss_free(&doc);
    assert_report_shape_degraded(&doc, false);
    assert!(
        std::panic::catch_unwind(|| assert_report_shape_degraded(&doc, true)).is_err(),
        "dry degraded accepted with traffic required"
    );
}

#[test]
fn degraded_verdict_missing_comes_from_renderer() {
    // Codex T2b finding 1: the degraded missing list is
    // renderer-produced — deserialize the degraded coverage,
    // run production `trailer_dims`, use its output as the
    // verdict's missing list (proves the "attach"-first spelling
    // instead of hand-writing it).
    let mut doc = degraded_base_doc(11, 12, 0, "partial");
    let coverage: CoverageSummary =
        serde_json::from_value(doc["coverage"].clone()).expect("typed coverage");
    let missing = kryprobe_report::live_render::trailer_dims(&coverage);
    assert_eq!(missing, vec!["attach", "capture-integrity", "completion"]);
    doc["verdict"]["missing"] = serde_json::to_value(&missing).unwrap();
    assert_report_shape_degraded(&doc, true);
    // Negative control: dropping "attach" fails.
    let mut dropped = doc.clone();
    dropped["verdict"]["missing"] = json!(["capture-integrity", "completion"]);
    assert!(
        std::panic::catch_unwind(|| assert_report_shape_degraded(&dropped, true)).is_err(),
        "attach-less degraded verdict accepted"
    );
}
