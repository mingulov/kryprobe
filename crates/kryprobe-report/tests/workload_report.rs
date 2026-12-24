// SPDX-License-Identifier: GPL-3.0-or-later
//! M1 Stage 2C: typed workload report assembly/rendering + offline replay.
//!
//! One API serves both live output and replay: [`assemble`] builds a
//! [`WorkloadReport`] from captured rows, [`report_from_bytes`] /
//! [`report_from_reader`] rebuild the identical typed report from stored
//! bytes with no host queries, and the same renderer serves both paths.

use kryprobe_core::kcrypto::{AeadRowEvidence, KeyLenState, SetkeyPresence, TfmFlagsState};
use kryprobe_core::workload::{
    AttributionEvidence, AttributionStatus, ContextIdentity, CountOperand, ExecutionKind,
    MAX_REPORT_V2_BYTES, MAX_V2_CONTEXT_ROWS, METHOD_METADATA_FILE, Relationship, ScopePartition,
    SnapshotConsistency, ValidityInterval, WorkloadIdentity,
};
use kryprobe_report::validate::{workload_v2, workload_v3};
use kryprobe_report::workload::{
    AssemblyInput, CoverageLevel, GroupBy, GroupKey, MetadataAvailability, NativeIdentity,
    ReportCoverage, ReportRowInput, ReportVersion, WindowState, WorkloadBuildError,
    WorkloadDecodeError, WorkloadSelector, WorkloadWindow, WorkloadWriteError, assemble,
    render_legacy_v1, report_from_bytes, report_from_reader,
};
use std::io::{Read, Write};
use std::path::PathBuf;

const SESSION: &str = "0123456789abcdef0123456789abcdef";
const KERNEL: &str = "7.0.0-38-generic/boot-A";
const CID_A: &str = "70f16eb35cd4991d07a1545beb8522e7f3f59b6642aa2f2afecff68f2be2eb57";
const CID_B: &str = "9c4d2f7a8b1e4a6c9d0f3b5a7c8e1d2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b1c3d";
const RUNTIME: &str = "docker://host-a";

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/workload-v2")
        .join(name)
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(fixture_path(name)).expect("frozen fixture present")
}

fn native() -> NativeIdentity {
    NativeIdentity::new(1, 2, 0, 1, "cbc(aes)", Some("cbc-aes-aesni"))
}

fn context(kh: u64, cgroup: u64, tgid: u32, start_ns: u64) -> ContextIdentity {
    ContextIdentity::new(kh, cgroup, tgid, 1000, start_ns, ExecutionKind::Proc)
}

fn asserted(container_id: &str) -> (WorkloadIdentity, AttributionEvidence) {
    (
        WorkloadIdentity::container(RUNTIME, container_id, Some("lifetime-a")),
        AttributionEvidence::asserted_metadata(
            Relationship::HookContext,
            METHOD_METADATA_FILE,
            Some(ValidityInterval::monotonic(100, 200)),
        ),
    )
}

fn unresolved() -> (WorkloadIdentity, AttributionEvidence) {
    (
        WorkloadIdentity::none(),
        AttributionEvidence::unresolved(Relationship::HookContext),
    )
}

#[allow(clippy::too_many_arguments)]
fn row(
    kh: u64,
    cgroup: u64,
    tgid: u32,
    start_ns: u64,
    calls: u64,
    native: NativeIdentity,
    identity: WorkloadIdentity,
    evidence: AttributionEvidence,
) -> ReportRowInput {
    ReportRowInput {
        context: context(kh, cgroup, tgid, start_ns),
        calls,
        native,
        identity,
        evidence,
        tfm_flags: TfmFlagsState::unknown_default(),
        setkey_presence: SetkeyPresence::UnknownLifetime,
        aead_lengths: AeadRowEvidence::absent_default(),
        key_length: KeyLenState::unknown_default(),
    }
}

fn coverage_complete() -> ReportCoverage {
    ReportCoverage {
        capture: CoverageLevel::Complete,
        attribution: CoverageLevel::Complete,
        metadata: CoverageLevel::Complete,
        correlation: CoverageLevel::Complete,
    }
}

// I05: row starts in this file sit inside the 100..200 capture.
// They were 555/556/557 (future starts) before the SEM05
// temporal-coherence invariant; normalized deliberately, not silently.
// The v1 JSON below keeps its stored start (legacy render path).
fn base_input(rows: Vec<ReportRowInput>, observed: u64) -> AssemblyInput {
    AssemblyInput {
        session_id: SESSION.to_string(),
        kernel_identity: KERNEL.to_string(),
        interval_start_ns: 100,
        interval_end_ns: 200,
        consistency: SnapshotConsistency::Quiescent,
        profile: "api-returns".to_string(),
        system_total: CountOperand {
            value: observed,
            saturated: false,
            population: "global".to_string(),
        },
        per_context_saturated: false,
        refused_inserts: 0,
        rows,
        partition: ScopePartition::from_counts(observed, 0, 0).expect("valid partition"),
        selector: WorkloadSelector::None,
        group_by: GroupBy::None,
        metadata: MetadataAvailability::Available,
        coverage: coverage_complete(),
        window: None,
        readiness: None,
        pre_live_count: None,
        version: ReportVersion::V2,
        boundary: kryprobe_core::workload::ObservationBoundary::ApiReturn,
    }
}

/// Roundtrip preserves every native-identity field, including two distinct
/// native tuples sharing one `kh` (hash collision stays qualified, never
/// merged), and re-encoding decoded bytes is byte-identical.
#[test]
fn workload_roundtrip_retains_native_identity() {
    let (no_id, no_ev) = unresolved();
    let (no_id2, no_ev2) = unresolved();
    let rows = vec![
        row(7, 43812, 1000, 150, 20, native(), no_id, no_ev),
        // Same kh, different native tuple: a collision the dictionary
        // must qualify with two entries, not merge.
        row(
            7,
            43813,
            1001,
            151,
            30,
            NativeIdentity::new(2, 4, 0, 1, "gcm(aes)", Some("gcm-aes-aesni")),
            no_id2,
            no_ev2,
        ),
    ];
    let report = assemble(base_input(rows, 50)).expect("assembles");
    let bytes = report.to_json_bytes().expect("encodes");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("is JSON");
    assert_eq!(value["dictionary"].as_array().expect("dict").len(), 2);
    let replayed = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replayed.rows.len(), 2);
    assert_eq!(replayed.rows[0].native.algorithm, "cbc(aes)");
    assert_eq!(
        replayed.rows[0].native.driver.as_deref(),
        Some("cbc-aes-aesni")
    );
    assert_eq!(replayed.rows[0].context.kh, 7);
    assert_eq!(replayed.rows[1].native.algorithm, "gcm(aes)");
    assert_eq!(replayed.rows[1].context.kh, 7);
    assert_ne!(replayed.rows[0].native, replayed.rows[1].native);
    // Deterministic re-encode: decoded bytes encode byte-identically.
    assert_eq!(replayed.to_json_bytes().expect("re-encodes"), bytes);
    // And the frozen validator accepts our encoded bytes.
    kryprobe_report::validate::workload_v2::validate_bytes(&bytes).expect("valid v2");
}

/// Replay decodes captured bytes only: identities, statuses, and validity
/// intervals come from the capture, with no current host/runtime queries
/// (the decode surface takes bytes alone — no paths, no env, no clocks).
#[test]
fn replay_uses_captured_metadata_only() {
    let bytes = fixture_bytes("asserted-metadata.json");
    let first = report_from_bytes(&bytes).expect("replays frozen fixture");
    // Deterministic: no clock or host state leaks into the typed report.
    let second = report_from_bytes(&bytes).expect("replays again");
    assert_eq!(first.rows, second.rows);
    assert_eq!(first.ledger.system_total, 100);
    // Captured bindings survive even though these fixture containers do
    // not exist on this host: nothing re-resolves them.
    let ids: Vec<&str> = first
        .rows
        .iter()
        .map(|row| {
            row.workload
                .as_ref()
                .expect("asserted row keeps identity")
                .container
                .as_ref()
                .expect("container")
                .id
                .as_str()
        })
        .collect();
    assert_eq!(ids, vec![CID_A, CID_B]);
    for row in &first.rows {
        let evidence = row.evidence.as_ref().expect("asserted row keeps evidence");
        assert_eq!(evidence.status, AttributionStatus::Asserted);
        // Repaired R3 window: the captured validity covers the whole
        // counted report interval (coverage semantics, not a bare number).
        let validity = evidence
            .validity
            .as_ref()
            .expect("asserted binding carries a validity window");
        assert_eq!(*validity, ValidityInterval::monotonic(100, 1000));
        assert!(
            validity.start_ns <= first.interval.start_ns
                && first.interval.end_ns <= validity.end_ns,
            "validity {validity:?} must cover report interval {}..{}",
            first.interval.start_ns,
            first.interval.end_ns
        );
    }
    // The offline render carries the captured identities verbatim.
    let text = first.render_text();
    assert!(text.contains(CID_A), "render keeps captured id A");
    assert!(text.contains(CID_B), "render keeps captured id B");
}

/// Nested/ancestor associations are context, not second memberships: each
/// row counts exactly once, group totals sum to the per-context sum, and no
/// ancestor key appears as a group.
#[test]
fn parent_child_totals_are_not_additive() {
    let mut child_identity = WorkloadIdentity::container(RUNTIME, CID_A, Some("lifetime-a"));
    child_identity.ancestor_container = Some(kryprobe_core::workload::ContainerRef {
        runtime: RUNTIME.to_string(),
        id: CID_B.to_string(),
        lifetime: Some("lifetime-parent".to_string()),
    });
    let child_evidence = AttributionEvidence::asserted_metadata(
        Relationship::HookContext,
        METHOD_METADATA_FILE,
        Some(ValidityInterval::monotonic(100, 200)),
    );
    let (parent_id, parent_ev) = asserted(CID_B);
    let rows = vec![
        ReportRowInput {
            context: context(7, 100, 1000, 150),
            calls: 20,
            native: native(),
            identity: child_identity,
            evidence: child_evidence,
            tfm_flags: TfmFlagsState::unknown_default(),
            setkey_presence: SetkeyPresence::UnknownLifetime,
            aead_lengths: AeadRowEvidence::absent_default(),
            key_length: KeyLenState::unknown_default(),
        },
        row(7, 200, 1001, 151, 30, native(), parent_id, parent_ev),
    ];
    let mut input = base_input(rows, 50);
    input.group_by = GroupBy::Container;
    let report = assemble(input).expect("assembles");
    let groups = report.grouped_totals();
    // Exactly two groups: each row under its OWN container. The ancestor
    // association contributes no group and no second count.
    assert_eq!(groups.len(), 2);
    let total: u64 = groups.iter().map(|(_, calls)| calls).sum();
    assert_eq!(total, 50);
    assert_eq!(total, report.ledger.per_context_sum);
    for (key, _) in &groups {
        assert!(
            !matches!(key, GroupKey::Unknown),
            "no unknown group expected here: {key:?}"
        );
    }
    // Group-by-cgroup likewise counts each row once under its own cgroup:
    // the "parent" cgroup total excludes the child cgroup row.
    let mut input = base_input(
        vec![
            row(
                7,
                100,
                1000,
                150,
                20,
                native(),
                {
                    let (id, _) = asserted(CID_A);
                    id
                },
                {
                    let (_, ev) = asserted(CID_A);
                    ev
                },
            ),
            row(
                7,
                200,
                1001,
                151,
                30,
                native(),
                {
                    let (id, _) = asserted(CID_B);
                    id
                },
                {
                    let (_, ev) = asserted(CID_B);
                    ev
                },
            ),
        ],
        50,
    );
    input.group_by = GroupBy::Cgroup;
    let report = assemble(input).expect("assembles");
    let groups = report.grouped_totals();
    assert_eq!(
        groups,
        vec![(GroupKey::Cgroup(100), 20), (GroupKey::Cgroup(200), 30)]
    );
}

/// Unresolved/ambiguous/unsupported rows keep explicit unknown workload
/// cells and an explicit unknown group — never a host row, never blank.
#[test]
fn unknown_rows_survive_rendering() {
    let ambiguous = AttributionEvidence::new(
        Relationship::HookContext,
        METHOD_METADATA_FILE,
        kryprobe_core::workload::WorkloadOrigin::OperatorMetadataFile,
        AttributionStatus::Ambiguous,
        None,
    );
    let unsupported = AttributionEvidence::new(
        Relationship::HookContext,
        kryprobe_core::workload::METHOD_UNRESOLVED,
        kryprobe_core::workload::WorkloadOrigin::Unknown,
        AttributionStatus::Unsupported,
        None,
    );
    let (u1, e1) = unresolved();
    let rows = vec![
        row(7, 0, 1000, 0, 10, native(), u1, e1),
        row(
            7,
            43813,
            1001,
            151,
            20,
            native(),
            WorkloadIdentity::none(),
            ambiguous,
        ),
        row(
            7,
            43814,
            1002,
            152,
            30,
            native(),
            WorkloadIdentity::none(),
            unsupported,
        ),
    ];
    let mut input = base_input(rows, 60);
    input.group_by = GroupBy::Container;
    let report = assemble(input).expect("assembles");
    assert!(report.rows.iter().all(|row| row.workload.is_none()));
    let text = report.render_text();
    // Every unknown row renders an explicit unknown workload cell.
    assert!(text.matches("unknown").count() >= 3);
    assert!(
        !text
            .lines()
            .any(|line| line.contains("WORKLOAD") && line.contains("host"))
    );
    for line in text.lines().filter(|line| line.starts_with('7')) {
        assert!(line.contains("unknown"), "row keeps unknown cell: {line}");
        assert!(!line.contains("host "), "row never becomes host: {line}");
    }
    // Grouped totals carry one explicit unknown group with every call.
    assert_eq!(report.grouped_totals(), vec![(GroupKey::Unknown, 60)]);
    // The unknown group survives a replay roundtrip too.
    let bytes = report.to_json_bytes().expect("encodes");
    let replayed = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replayed.grouped_totals(), vec![(GroupKey::Unknown, 60)]);
    assert_eq!(replayed.render_text(), text);
}

/// Replay normalizes file row order to accounting-key order (so live
/// and replay renders agree), and refuses duplicate accounting keys
/// symmetric with assembly.
#[test]
fn replay_normalizes_row_order_and_refuses_duplicates() {
    let bytes = fixture_bytes("matching-violation.json");
    let straight = report_from_bytes(&bytes).expect("replays");
    // matching-violation stores kh=9 first: decode sorts kh=7 first.
    assert_eq!(straight.rows[0].context.kh, 7);
    assert_eq!(straight.rows[1].context.kh, 9);
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).expect("parses");
    value["contexts"].as_array_mut().expect("rows").reverse();
    let reversed_bytes = serde_json::to_vec(&value).expect("serializes");
    kryprobe_report::validate::workload_v2::validate_bytes(&reversed_bytes)
        .expect("reordered bytes stay valid v2");
    let reversed = report_from_bytes(&reversed_bytes).expect("replays");
    assert_eq!(reversed.rows, straight.rows);
    assert_eq!(reversed.render_text(), straight.render_text());
    // A duplicated row with otherwise consistent sums refuses typed
    // (merging would corrupt rows).
    let mut duped: serde_json::Value = serde_json::from_slice(&bytes).expect("parses");
    let first = duped["contexts"][0].clone();
    duped["contexts"].as_array_mut().expect("rows").push(first);
    duped["ledger"]["system_total"] = serde_json::json!("70");
    duped["ledger"]["per_context_sum"] = serde_json::json!("70");
    duped["partition"]["matched"] = serde_json::json!("40");
    let duped_bytes = serde_json::to_vec(&duped).expect("serializes");
    kryprobe_report::validate::workload_v2::validate_bytes(&duped_bytes)
        .expect("duped sums stay valid v2");
    assert!(matches!(
        report_from_bytes(&duped_bytes),
        Err(WorkloadDecodeError::DuplicateContext)
    ));
}

/// Malformed bytes (non-JSON, wrong schema, schema defects) refuse typed.
#[test]
fn replay_rejects_malformed_input() {
    assert!(matches!(
        report_from_bytes(b"not json at all"),
        Err(WorkloadDecodeError::Malformed)
    ));
    assert!(matches!(
        report_from_bytes(b"[1,2,3]"),
        Err(WorkloadDecodeError::SchemaDefects { .. })
    ));
    let mut value: serde_json::Value =
        serde_json::from_slice(&fixture_bytes("complete-raw-ids.json")).expect("fixture parses");
    value["schema"] = serde_json::json!("kryprobe.workload-report.v1");
    let bytes = serde_json::to_vec(&value).expect("serializes");
    assert!(matches!(
        report_from_bytes(&bytes),
        Err(WorkloadDecodeError::SchemaDefects { .. })
    ));
    // Findings never echo input bytes: the error carries a count only.
    let err = report_from_bytes(&bytes).expect_err("v1 bytes are not v2");
    assert!(!format!("{err:?}").contains("workload-report.v1"));
}

/// Truncated bytes refuse — via both the bytes and the reader entry points.
#[test]
fn replay_rejects_truncated_input() {
    let bytes = fixture_bytes("asserted-metadata.json");
    let cut = bytes.len() / 2;
    let truncated = &bytes[..cut];
    assert!(matches!(
        report_from_bytes(truncated),
        Err(WorkloadDecodeError::Malformed)
    ));
    assert!(matches!(
        report_from_reader(truncated),
        Err(WorkloadDecodeError::Malformed)
    ));
    // A truncation that stays valid JSON but drops required keys is a
    // schema defect, never a partial report.
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).expect("parses");
    value.as_object_mut().expect("object").remove("ledger");
    let bytes = serde_json::to_vec(&value).expect("serializes");
    assert!(matches!(
        report_from_reader(bytes.as_slice()),
        Err(WorkloadDecodeError::SchemaDefects { .. })
    ));
}

/// Oversized input refuses before parsing/allocation.
#[test]
fn replay_rejects_oversized_input() {
    let big = vec![b'x'; MAX_REPORT_V2_BYTES + 1];
    assert!(matches!(
        report_from_bytes(&big),
        Err(WorkloadDecodeError::TooLarge)
    ));
    assert!(matches!(
        report_from_reader(big.as_slice()),
        Err(WorkloadDecodeError::TooLarge)
    ));
    // Exactly at the budget, the byte gate passes (JSON shape still
    // decides — here malformed, proving the size gate passed first).
    let edge = vec![b'x'; MAX_REPORT_V2_BYTES];
    assert!(matches!(
        report_from_bytes(&edge),
        Err(WorkloadDecodeError::Malformed)
    ));
}

/// Every frozen v2 fixture replays and renders identically before and
/// after a re-encode roundtrip: same fixture, identical live/offline bytes.
#[test]
fn same_fixture_renders_identically_live_and_offline() {
    for name in [
        "complete-raw-ids.json",
        "asserted-metadata.json",
        "unknown-context.json",
        "unknown-match.json",
        "full-map.json",
        "stale-metadata.json",
        "partial-capture.json",
        "matching-violation.json",
    ] {
        let bytes = fixture_bytes(name);
        let live = report_from_bytes(&bytes).expect("fixture replays");
        let live_text = live.render_text();
        let re_encoded = live.to_json_bytes().expect("re-encodes");
        kryprobe_report::validate::workload_v2::validate_bytes(&re_encoded)
            .expect("re-encoded bytes stay valid v2");
        let offline = report_from_bytes(&re_encoded).expect("re-encoded replays");
        assert_eq!(
            offline.render_text(),
            live_text,
            "{name} renders identically live/offline"
        );
        assert_eq!(offline.rows, live.rows, "{name} rows survive roundtrip");
    }
}

/// A live-assembled report renders byte-identically to the same decoded
/// fixture: one renderer serves both paths.
#[test]
fn live_assembly_matches_decoded_fixture_render() {
    let bytes = fixture_bytes("complete-raw-ids.json");
    let decoded = report_from_bytes(&bytes).expect("replays");
    let (u1, e1) = unresolved();
    let (u2, e2) = unresolved();
    // Mirror the corrected fixture (R2: proc native context 0,
    // capture end 1000 past the row starts). The mirrored starts stay
    // 555/556: they match the frozen fixture and sit inside its
    // 100..1000 capture (I05 keeps in-capture starts untouched).
    let proc_native = NativeIdentity::new(1, 2, 0, 0, "cbc(aes)", Some("cbc-aes-aesni"));
    let mut input = base_input(
        vec![
            row(7, 43812, 1000, 555, 20, proc_native.clone(), u1, e1),
            row(7, 43813, 1001, 556, 30, proc_native, u2, e2),
        ],
        50,
    );
    input.interval_end_ns = 1000;
    input.metadata = MetadataAvailability::Unavailable(
        kryprobe_core::workload::MetadataUnavailable::NoPrincipal,
    );
    input.coverage = ReportCoverage {
        capture: CoverageLevel::Complete,
        attribution: CoverageLevel::Unavailable,
        metadata: CoverageLevel::Unavailable,
        correlation: CoverageLevel::Complete,
    };
    let live = assemble(input).expect("assembles");
    assert_eq!(live.render_text(), decoded.render_text());
}

/// Assembly is deterministic: shuffled input rows encode byte-identically.
#[test]
fn assembly_orders_rows_deterministically() {
    let mk = || {
        let (u1, e1) = unresolved();
        let (u2, e2) = unresolved();
        vec![
            row(9, 43813, 1001, 151, 30, native(), u1, e1),
            row(7, 43812, 1000, 150, 20, native(), u2, e2),
        ]
    };
    let mut rows = mk();
    rows.reverse();
    let a = assemble(base_input(mk(), 50)).expect("assembles");
    let b = assemble(base_input(rows, 50)).expect("assembles");
    assert_eq!(
        a.to_json_bytes().expect("encodes"),
        b.to_json_bytes().expect("encodes")
    );
    assert_eq!(a.rows[0].context.kh, 7);
}

/// Assembly enforces conservation: partition/ledger/interval/count
/// contradictions refuse typed instead of emitting a skewed report.
#[test]
fn assembly_enforces_conservation() {
    let mk = || {
        let (u1, e1) = unresolved();
        vec![row(7, 43812, 1000, 150, 50, native(), u1, e1)]
    };
    // Partition observed must equal the summed context calls.
    let mut input = base_input(mk(), 50);
    input.partition = ScopePartition::from_counts(49, 0, 0).expect("valid");
    assert!(matches!(
        assemble(input),
        Err(WorkloadBuildError::PartitionMismatch)
    ));
    // Inverted intervals refuse.
    let mut input = base_input(mk(), 50);
    input.interval_start_ns = 200;
    input.interval_end_ns = 100;
    assert!(matches!(
        assemble(input),
        Err(WorkloadBuildError::InvertedInterval)
    ));
    // Refused inserts above the unknown population refuse.
    let mut input = base_input(mk(), 50);
    input.system_total = CountOperand {
        value: 60,
        saturated: false,
        population: "global".to_string(),
    };
    input.partition = ScopePartition::from_counts(50, 0, 0).expect("valid");
    input.refused_inserts = 11;
    assert!(matches!(
        assemble(input),
        Err(WorkloadBuildError::RefusedExceedsUnknown)
    ));
    // Saturated operands cannot be quiescent.
    let mut input = base_input(mk(), 50);
    input.system_total = CountOperand {
        value: 50,
        saturated: true,
        population: "global".to_string(),
    };
    assert!(matches!(
        assemble(input),
        Err(WorkloadBuildError::LedgerRefused(_))
    ));
    // Duplicate accounting keys refuse (merging would corrupt rows).
    let (u1, e1) = unresolved();
    let (u2, e2) = unresolved();
    let dupes = vec![
        row(7, 43812, 1000, 150, 25, native(), u1, e1),
        row(7, 43812, 1000, 150, 25, native(), u2, e2),
    ];
    assert!(matches!(
        assemble(base_input(dupes, 50)),
        Err(WorkloadBuildError::DuplicateContext)
    ));
    // Row counts above the frozen budget refuse.
    let many: Vec<ReportRowInput> = (0..(MAX_V2_CONTEXT_ROWS + 1) as u64)
        .map(|c| {
            let (id, ev) = unresolved();
            row(7, 1000 + c, 1000, 150, 1, native(), id, ev)
        })
        .collect();
    assert!(matches!(
        assemble(base_input(many, 0)),
        Err(WorkloadBuildError::TooManyRows)
    ));
    // Call sums that overflow u64 refuse.
    let (u1, e1) = unresolved();
    let (u2, e2) = unresolved();
    let overflowing = vec![
        row(7, 43812, 1000, 150, u64::MAX, native(), u1, e1),
        row(7, 43813, 1001, 151, 1, native(), u2, e2),
    ];
    assert!(matches!(
        assemble(base_input(overflowing, 0)),
        Err(WorkloadBuildError::CallsOverflow)
    ));
    // Unproven exports a gap with unknown 0, never an exact unknown.
    let (u1, e1) = unresolved();
    let mut input = base_input(vec![row(7, 43812, 1000, 150, 50, native(), u1, e1)], 50);
    input.consistency = SnapshotConsistency::Unproven;
    let report = assemble(input).expect("unproven assembles");
    assert_eq!(report.ledger.unknown, 0);
    assert!(report.ledger.gap_unreconciled);
}

/// A writer that always fails short: `write` returns `Ok(0)`.
struct ShortWriter;

impl Write for ShortWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Ok(0)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A writer that fails flush after accepting bytes.
struct FlushFailWriter {
    accepted: Vec<u8>,
}

impl Write for FlushFailWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.accepted.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("flush failed"))
    }
}

/// A writer that fails with a fixed error kind (EPIPE / disk full).
struct KindWriter {
    kind: std::io::ErrorKind,
}

impl Write for KindWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(self.kind, "injected"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn small_report() -> kryprobe_report::workload::WorkloadReport {
    let (u1, e1) = unresolved();
    assemble(base_input(
        vec![row(7, 43812, 1000, 150, 50, native(), u1, e1)],
        50,
    ))
    .expect("assembles")
}

fn assert_io_kind(err: WorkloadWriteError, kind: std::io::ErrorKind) {
    match err {
        WorkloadWriteError::Io(io) => assert_eq!(io.kind(), kind, "io kind preserved"),
        other => panic!("expected Io error, got {other:?}"),
    }
}

/// Short writes surface as errors on both output paths — never a clean
/// terminal result after failed output.
#[test]
fn output_short_writes_propagate() {
    let report = small_report();
    let err = report
        .write_json_to(ShortWriter)
        .expect_err("short write fails");
    assert_io_kind(err, std::io::ErrorKind::WriteZero);
    let err = report
        .render_text_to(ShortWriter)
        .expect_err("short render fails");
    assert_io_kind(err, std::io::ErrorKind::WriteZero);
}

/// EPIPE surfaces with its kind intact on both output paths.
#[test]
fn output_epipe_propagates() {
    let report = small_report();
    let err = report
        .write_json_to(KindWriter {
            kind: std::io::ErrorKind::BrokenPipe,
        })
        .expect_err("EPIPE fails");
    assert_io_kind(err, std::io::ErrorKind::BrokenPipe);
    let err = report
        .render_text_to(KindWriter {
            kind: std::io::ErrorKind::BrokenPipe,
        })
        .expect_err("EPIPE render fails");
    assert_io_kind(err, std::io::ErrorKind::BrokenPipe);
}

/// Flush failures surface even after all bytes were accepted.
#[test]
fn output_flush_failure_propagates() {
    let report = small_report();
    let err = report
        .write_json_to(FlushFailWriter {
            accepted: Vec::new(),
        })
        .expect_err("flush failure fails");
    assert_io_kind(err, std::io::ErrorKind::Other);
    let err = report
        .render_text_to(FlushFailWriter {
            accepted: Vec::new(),
        })
        .expect_err("flush failure render fails");
    assert_io_kind(err, std::io::ErrorKind::Other);
}

/// Disk-full surfaces with its kind intact on both output paths.
#[test]
fn output_disk_full_propagates() {
    let report = small_report();
    let err = report
        .write_json_to(KindWriter {
            kind: std::io::ErrorKind::StorageFull,
        })
        .expect_err("disk full fails");
    assert_io_kind(err, std::io::ErrorKind::StorageFull);
    let err = report
        .render_text_to(KindWriter {
            kind: std::io::ErrorKind::StorageFull,
        })
        .expect_err("disk full render fails");
    assert_io_kind(err, std::io::ErrorKind::StorageFull);
}

/// Partial-then-failing output still fails: no clean result after bytes
/// were lost mid-stream.
#[test]
fn output_partial_then_failing_propagates() {
    struct PartialThenFail {
        remaining: usize,
    }
    impl Write for PartialThenFail {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "mid-stream",
                ));
            }
            let take = self.remaining.min(buf.len());
            self.remaining -= take;
            Ok(take)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let report = small_report();
    let err = report
        .write_json_to(PartialThenFail { remaining: 10 })
        .expect_err("mid-stream failure fails");
    assert_io_kind(err, std::io::ErrorKind::BrokenPipe);
}

/// Legacy v1 renders its stored partition with explicit limitations; any
/// scope re-evaluation refuses. Minimal behavior only.
#[test]
fn legacy_v1_renders_limitations_or_refuses() {
    let v1 = serde_json::json!({
        "schema": "kryprobe.workload-report.v1",
        "session": {"session_id": SESSION, "kernel_identity": "7.0.14"},
        "interval": {"start_ns": "100", "end_ns": "200", "consistency": "quiescent"},
        "profile": "api-returns",
        "boundary": "api_return",
        "contexts": [
            {"kh": "7", "cgroup_id": "43812", "tgid": 1000, "uid": 1000, "start_ns": "555", "execution_kind": "proc", "calls": "50",
             "workload": null, "attribution": null}
        ],
        "partition": {"matched": "50", "nonmatched": "0", "unknown_match": "0"},
        "selectors": {},
        "coverage": {"capture": "complete", "attribution": "complete", "metadata": "unavailable", "correlation": "complete"}
    });
    let text = render_legacy_v1(&v1).expect("stored v1 partition renders");
    assert!(text.contains("50"), "stored partition renders: {text}");
    assert!(text.contains("no native operation identity"), "{text}");
    assert!(text.contains("no authoritative ledger operands"), "{text}");
    assert!(
        text.contains("cannot bind re-evaluated selectors"),
        "{text}"
    );
    assert!(text.contains("untyped"), "{text}");
    // Non-empty selectors refuse: v1 cannot evaluate scopes.
    let mut scoped = v1.clone();
    scoped["selectors"] = serde_json::json!({"kind": "cgroup-id"});
    assert!(render_legacy_v1(&scoped).is_err());
    // Invalid v1 refuses.
    let mut bad = v1.clone();
    bad["partition"]["matched"] = serde_json::json!("18446744073709551615");
    bad["partition"]["nonmatched"] = serde_json::json!("1");
    assert!(render_legacy_v1(&bad).is_err());
}

/// An empty observation assembles, encodes valid v2, replays, and
/// renders an honest zero — with no fabricated unknown group.
#[test]
fn assembly_accepts_empty_observation() {
    let report = assemble(base_input(vec![], 0)).expect("empty assembles");
    assert_eq!(report.ledger.unknown, 0);
    assert!(!report.ledger.gap_unreconciled);
    let bytes = report.to_json_bytes().expect("encodes");
    kryprobe_report::validate::workload_v2::validate_bytes(&bytes).expect("valid v2");
    let replayed = report_from_bytes(&bytes).expect("replays");
    assert!(replayed.rows.is_empty());
    assert!(replayed.render_text().contains("0 calls across 0 rows"));
    let mut input = base_input(vec![], 0);
    input.group_by = GroupBy::Container;
    let grouped = assemble(input).expect("assembles");
    assert!(grouped.grouped_totals().is_empty());
}

/// A pendant cluster tag without a keyed identity rides the row through
/// a full roundtrip — preserved, never dropped — and still groups as
/// unknown (no key, no promotion).
#[test]
fn pendant_cluster_association_is_preserved() {
    let mut identity = WorkloadIdentity::none();
    identity.cluster = Some("cluster-a".to_string());
    let (_, evidence) = unresolved();
    let mk = || {
        vec![row(
            7,
            43812,
            1000,
            150,
            50,
            native(),
            identity.clone(),
            evidence.clone(),
        )]
    };
    let report = assemble(base_input(mk(), 50)).expect("assembles");
    let workload = report.rows[0].workload.as_ref().expect("workload rides");
    assert_eq!(workload.cluster.as_deref(), Some("cluster-a"));
    assert!(!workload.is_resolved());
    let bytes = report.to_json_bytes().expect("encodes");
    kryprobe_report::validate::workload_v2::validate_bytes(&bytes).expect("valid v2");
    let replayed = report_from_bytes(&bytes).expect("replays");
    assert_eq!(
        replayed.rows[0]
            .workload
            .as_ref()
            .expect("workload survives")
            .cluster
            .as_deref(),
        Some("cluster-a")
    );
    let mut input = base_input(mk(), 50);
    input.group_by = GroupBy::Container;
    let grouped = assemble(input).expect("assembles");
    assert_eq!(grouped.grouped_totals(), vec![(GroupKey::Unknown, 50)]);
}

/// Reader replay is bounded: a reader that never ends cannot OOM the
/// decoder, and an empty reader is malformed, not an empty report.
#[test]
fn replay_reader_is_bounded_and_empty_refuses() {
    struct Endless;
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(b'x');
            Ok(buf.len())
        }
    }
    assert!(matches!(
        report_from_reader(Endless),
        Err(WorkloadDecodeError::TooLarge)
    ));
    assert!(matches!(
        report_from_reader(b"".as_slice()),
        Err(WorkloadDecodeError::Malformed)
    ));
}

/// Driverless allocation records round-trip: the model marks the driver
/// explicitly unavailable, the encoder omits the key, the frozen
/// validator accepts the bytes, and replay restores the unavailable
/// marker (never a blank or fabricated name).
#[test]
fn driverless_allocation_record_round_trips() {
    let (no_id, no_ev) = unresolved();
    let driverless = NativeIdentity::new(1, 2, 0, 1, "cbc(aes)", None);
    driverless.validate().expect("absent driver validates");
    let report = assemble(base_input(
        vec![row(7, 43812, 1000, 150, 50, driverless, no_id, no_ev)],
        50,
    ))
    .expect("driverless assembles");
    assert!(report.rows[0].native.driver.is_none());
    let bytes = report.to_json_bytes().expect("encodes");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("is JSON");
    // The wire omits the absent driver (amended v2: absent, never empty).
    assert!(
        value["dictionary"][0]
            .as_object()
            .expect("entry")
            .get("driver")
            .is_none(),
        "absent driver encodes as omitted key"
    );
    // The frozen validator is the oracle: absent validates as unavailable.
    kryprobe_report::validate::workload_v2::validate_bytes(&bytes).expect("valid v2");
    let replayed = report_from_bytes(&bytes).expect("replays");
    assert!(replayed.rows[0].native.driver.is_none());
    assert_eq!(replayed, report);
    assert_eq!(replayed.to_json_bytes().expect("re-encodes"), bytes);
}

/// Present-but-empty drivers refuse at every owned boundary: model
/// validation, assembly, and wire decode (via the frozen validator).
#[test]
fn empty_driver_refuses() {
    let empty = NativeIdentity::new(1, 2, 0, 1, "cbc(aes)", Some(""));
    assert!(matches!(
        empty.validate(),
        Err(WorkloadBuildError::BadNativeIdentity)
    ));
    let (no_id, no_ev) = unresolved();
    let rows = vec![row(7, 43812, 1000, 150, 50, empty, no_id, no_ev)];
    assert!(matches!(
        assemble(base_input(rows, 50)),
        Err(WorkloadBuildError::BadNativeIdentity)
    ));
    // Wire bytes with a present-but-empty driver refuse decode.
    let (u_id, u_ev) = unresolved();
    let report = assemble(base_input(
        vec![row(7, 43812, 1000, 150, 50, native(), u_id, u_ev)],
        50,
    ))
    .expect("assembles");
    let mut value: serde_json::Value =
        serde_json::from_slice(&report.to_json_bytes().expect("encodes")).expect("is JSON");
    value["dictionary"][0]["driver"] = serde_json::json!("");
    let bytes = serde_json::to_vec(&value).expect("serializes");
    assert!(matches!(
        report_from_bytes(&bytes),
        Err(WorkloadDecodeError::SchemaDefects { .. })
    ));
}

/// Absent drivers render as explicit `unavailable` — never blank (which
/// would be ambiguous against a missing column) and never fabricated.
#[test]
fn absent_driver_renders_explicitly() {
    let (no_id, no_ev) = unresolved();
    let driverless = NativeIdentity::new(1, 2, 0, 1, "cbc(aes)", None);
    let report = assemble(base_input(
        vec![row(7, 43812, 1000, 150, 50, driverless, no_id, no_ev)],
        50,
    ))
    .expect("assembles");
    let text = report.render_text();
    let line = text
        .lines()
        .find(|line| line.starts_with('7'))
        .expect("detail row renders");
    assert!(
        line.contains(" unavailable "),
        "absent driver renders explicitly: {line}"
    );
    // Replay renders the identical explicit cell.
    let bytes = report.to_json_bytes().expect("encodes");
    let replayed = report_from_bytes(&bytes).expect("replays");
    assert_eq!(replayed.render_text(), text);
}

/// SEM03 helper: asserted container identity under a chosen lifetime
/// (`None` = explicitly unobserved lifetime, never a wildcard).
fn asserted_lifetime(
    container_id: &str,
    lifetime: Option<&str>,
) -> (WorkloadIdentity, AttributionEvidence) {
    (
        WorkloadIdentity::container(RUNTIME, container_id, lifetime),
        AttributionEvidence::asserted_metadata(
            Relationship::HookContext,
            METHOD_METADATA_FILE,
            Some(ValidityInterval::monotonic(100, 200)),
        ),
    )
}

/// Two rows sharing one runtime/id under one `AssemblyInput` with
/// container grouping: `lifetimes` supplies each row's lifetime.
/// INT: row starts sit inside the 100..200 capture (were 555/556
/// future starts before the SEM05 temporal-coherence invariant;
/// normalized to 150/151 per the I05 mapping, assertions untouched).
fn two_lifetime_input(lifetimes: [Option<&str>; 2]) -> AssemblyInput {
    let (id_a, ev_a) = asserted_lifetime(CID_A, lifetimes[0]);
    let (id_b, ev_b) = asserted_lifetime(CID_A, lifetimes[1]);
    let mut input = base_input(
        vec![
            row(7, 43812, 1000, 150, 50, native(), id_a, ev_a),
            row(7, 43813, 1001, 151, 50, native(), id_b, ev_b),
        ],
        100,
    );
    input.group_by = GroupBy::Container;
    input
}

/// SEM03/I01: same runtime/id under two known lifetimes yields two
/// separately labeled container groups — human output must not merge
/// lifetime-distinct identities into one aggregate.
#[test]
fn container_groups_split_by_lifetime() {
    let report =
        assemble(two_lifetime_input([Some("lifetime-a"), Some("lifetime-b")])).expect("assembles");
    let groups = report.grouped_totals();
    assert_eq!(groups.len(), 2, "lifetimes A/B stay distinct: {groups:?}");
    assert_eq!(
        groups,
        vec![
            (
                GroupKey::Container {
                    runtime: RUNTIME.to_string(),
                    id: CID_A.to_string(),
                    lifetime: Some("lifetime-a".to_string()),
                },
                50,
            ),
            (
                GroupKey::Container {
                    runtime: RUNTIME.to_string(),
                    id: CID_A.to_string(),
                    lifetime: Some("lifetime-b".to_string()),
                },
                50,
            ),
        ],
        "groups carry lifetime-qualified identity keys"
    );
    assert_eq!(
        groups.iter().map(|(_, calls)| calls).sum::<u64>(),
        100,
        "split groups still cover every row: {groups:?}"
    );
    let text = report.render_text();
    assert!(
        text.contains("groups (group_by=container, 2):"),
        "two groups render:\n{text}"
    );
    assert!(text.contains("lifetime-a"), "lifetime-a labeled:\n{text}");
    assert!(text.contains("lifetime-b"), "lifetime-b labeled:\n{text}");
    // The two detail WORKLOAD cells must differ: identical cells erase
    // the restart distinction the stored report preserves.
    let detail: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("container:"))
        .collect();
    assert_eq!(detail.len(), 2, "two detail rows render:\n{text}");
    assert_ne!(detail[0], detail[1], "detail rows stay distinct:\n{text}");
}

/// SEM03/I01: a known lifetime and an unobserved lifetime under one
/// runtime/id stay distinct; the unobserved side renders an explicit
/// `unknown` lifetime, never blank and never merged into the known
/// group.
#[test]
fn container_known_and_unknown_lifetimes_stay_distinct() {
    let report = assemble(two_lifetime_input([Some("lifetime-a"), None])).expect("assembles");
    let groups = report.grouped_totals();
    assert_eq!(
        groups.len(),
        2,
        "known vs unknown lifetimes stay distinct: {groups:?}"
    );
    let text = report.render_text();
    assert!(
        text.contains("groups (group_by=container, 2):"),
        "two groups render:\n{text}"
    );
    assert!(text.contains("lifetime-a"), "lifetime-a labeled:\n{text}");
    assert!(
        text.contains(":unknown calls=50"),
        "unobserved lifetime renders explicitly:\n{text}"
    );
}

/// SEM03/I01 collision fix (Wave-C P2): an OBSERVED lifetime whose
/// value is `unknown` must render apart from an UNOBSERVED lifetime.
/// Grouping already buckets them separately; the regression pins the
/// labels: observed lifetimes render quoted (`"unknown"`), unobserved
/// renders bare `unknown` — never byte-identical lines.
#[test]
fn container_observed_unknown_lifetime_stays_distinct_from_unobserved() {
    let report = assemble(two_lifetime_input([Some("unknown"), None])).expect("assembles");
    let groups = report.grouped_totals();
    assert_eq!(
        groups.len(),
        2,
        "observed-unknown vs unobserved stay distinct: {groups:?}"
    );
    let text = report.render_text();
    assert!(
        text.contains("groups (group_by=container, 2):"),
        "two groups render:\n{text}"
    );
    let group_lines: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("container "))
        .collect();
    assert_eq!(group_lines.len(), 2, "two group lines render:\n{text}");
    assert_ne!(
        group_lines[0], group_lines[1],
        "observed-unknown and unobserved group lines differ:\n{text}"
    );
    assert!(
        text.contains(":\"unknown\" calls=50"),
        "observed `unknown` lifetime renders quoted:\n{text}"
    );
    assert!(
        text.contains(":unknown calls=50"),
        "unobserved lifetime still renders bare `unknown`:\n{text}"
    );
    let detail: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("container:"))
        .collect();
    assert_eq!(detail.len(), 2, "two detail rows render:\n{text}");
    assert_ne!(detail[0], detail[1], "detail rows stay distinct:\n{text}");
    // Adversarial pin: even a lifetime spelling the quoted label
    // (`"unknown"` with literal quotes) cannot forge the unobserved
    // line — debug-escaping keeps every observed rendering quoted.
    let forged = assemble(two_lifetime_input([Some("\"unknown\""), None])).expect("assembles");
    let forged_text = forged.render_text();
    let forged_groups: Vec<&str> = forged_text
        .lines()
        .filter(|line| line.starts_with("container "))
        .collect();
    assert_eq!(
        forged_groups.len(),
        2,
        "two group lines render:\n{forged_text}"
    );
    assert_ne!(
        forged_groups[0], forged_groups[1],
        "quote-forging lifetime stays apart from unobserved:\n{forged_text}"
    );
    assert!(
        forged_text.contains(":\"\\\"unknown\\\"\" calls=50"),
        "forging lifetime renders escaped:\n{forged_text}"
    );
}

/// SEM03/I01 control: lifetime-qualified grouping changes no counts
/// and no stored bytes — totals still cover every row, the v2 JSON
/// round-trips byte-identically, and both lifetime rows survive with
/// their own calls.
#[test]
fn container_lifetime_grouping_preserves_totals_and_json() {
    let report =
        assemble(two_lifetime_input([Some("lifetime-a"), Some("lifetime-b")])).expect("assembles");
    assert_eq!(report.ledger.per_context_sum, 100);
    let text = report.render_text();
    assert!(
        text.contains("total: 100 calls across 2 rows"),
        "totals cover every row:\n{text}"
    );
    let bytes = report.to_json_bytes().expect("encodes");
    let replayed = report_from_bytes(&bytes).expect("replays");
    assert_eq!(
        replayed.to_json_bytes().expect("re-encodes"),
        bytes,
        "stored JSON round-trips byte-identically"
    );
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let contexts = value
        .get("contexts")
        .and_then(serde_json::Value::as_array)
        .expect("contexts array");
    assert_eq!(contexts.len(), 2, "both rows stored");
    let lifetimes: Vec<Option<&str>> = contexts
        .iter()
        .map(|row| {
            row.get("workload")
                .and_then(|w| w.get("container"))
                .and_then(|c| c.get("lifetime"))
                .and_then(serde_json::Value::as_str)
        })
        .collect();
    assert!(
        lifetimes.contains(&Some("lifetime-a")) && lifetimes.contains(&Some("lifetime-b")),
        "both lifetimes stored: {lifetimes:?}"
    );
}

/// SEM03/I01 control (D10): the container selector still matches both
/// lifetimes — grouping splits presentation, never selection.
#[test]
fn container_selector_matches_both_lifetimes() {
    let mut input = two_lifetime_input([Some("lifetime-a"), Some("lifetime-b")]);
    input.selector = WorkloadSelector::ContainerId {
        runtime: RUNTIME.to_string(),
        id: CID_A.to_string(),
        lifetime: None,
    };
    input.group_by = GroupBy::None;
    let report = assemble(input).expect("assembles");
    assert_eq!(report.partition.matched(), 100);
    assert_eq!(report.partition.nonmatched(), 0);
    assert_eq!(report.partition.unknown_match(), 0);
}

/// Somebody who asks for one cgroup must not get the calls of the others.
#[test]
fn a_selected_cgroup_shows_neither_rows_nor_calls_of_others() {
    let mut rows: Vec<ReportRowInput> = (0..3).map(|i| asserted_other(i, 10)).collect();
    let (identity, evidence) = unresolved();
    rows.push(row(9, 43812, 1000, 150, 20, native(), identity, evidence));
    // Its cgroup could not be read, so it can belong to the selected one.
    let (identity, evidence) = unresolved();
    rows.push(row(9, 0, 1000, 0, 5, native(), identity, evidence));
    let mut input = base_input(rows, 55);
    input.selector = WorkloadSelector::CgroupId(43812);
    input.partition = ScopePartition::from_counts(20, 30, 5).expect("valid partition");
    input.group_by = GroupBy::Cgroup;
    let text = assemble(input).expect("assembles").render_text();
    assert!(!text.contains(" 42000 "), "another cgroup:\n{text}");
    for line in [
        "rows (2):",
        "groups (group_by=cgroup, 2):",
        "total: 25 calls across 2 rows (whole system: 55 calls across 5 rows)",
    ] {
        assert!(text.lines().any(|found| found == line), "{line}:\n{text}");
    }
}

/// A4+B2 helper: one asserted nonmatch row with a distinct container id
/// (valid full-hex shape, never the selected key).
fn asserted_other(index: usize, calls: u64) -> ReportRowInput {
    let id = format!("{:064x}", index + 1);
    assert_ne!(id, CID_A, "other rows must not match the selector");
    let (identity, evidence) = (
        WorkloadIdentity::container(RUNTIME, &id, Some("lifetime-b")),
        AttributionEvidence::asserted_metadata(
            Relationship::HookContext,
            METHOD_METADATA_FILE,
            Some(ValidityInterval::monotonic(100, 200)),
        ),
    );
    row(
        7,
        42000 + index as u64,
        2000 + index as u32,
        150,
        calls,
        native(),
        identity,
        evidence,
    )
}

/// A4+B2 collision: the first matched row's group IS `Unknown` (a
/// cgroup-selector match with no container association under container
/// grouping — the only coherent shape: SEM02 bars resolved identities
/// on cgroup 0, so a cgroup-grouped match can never land there), so the
/// two group reservations dedup to one slot — the unknown line renders
/// once and the cap still holds.
#[test]
fn reservation_collision_dedups_to_one_group_slot() {
    let (matched_identity, matched_evidence) = unresolved();
    let mut rows: Vec<ReportRowInput> = (0..64).map(|i| asserted_other(i, 10)).collect();
    // Late accounting key (kh 9): without reservation this row and its
    // group both fall off the 64-cap.
    rows.push(row(
        9,
        43812,
        1000,
        150,
        20,
        native(),
        matched_identity,
        matched_evidence,
    ));
    let mut input = base_input(rows, 660);
    input.selector = WorkloadSelector::CgroupId(43812);
    input.partition = ScopePartition::from_counts(20, 640, 0).expect("valid partition");
    input.group_by = GroupBy::Container;
    let report = assemble(input).expect("assembles");
    assert_eq!(report.partition.matched(), 20);
    let text = report.render_text();
    // The matched row is reserved despite its late key.
    assert!(
        text.lines().any(|line| line.starts_with("9 43812 ")),
        "matched row renders:\n{text}"
    );
    assert!(
        !text.contains("more rows omitted"),
        "one row is left:\n{text}"
    );
    // The unknown group renders exactly once (deduped reservation).
    assert_eq!(
        text.lines()
            .filter(|line| *line == "unknown calls=20")
            .count(),
        1,
        "unknown group renders once:\n{text}"
    );
    assert!(
        !text.contains("more groups omitted"),
        "one group is left:\n{text}"
    );
}

/// B2 guard: a row with unresolved evidence (hence no established key —
/// coherence bars a keyed identity there) decides `Unknown` under the
/// shared classifier. It can belong to the selected container, so it stays.
#[test]
fn a_row_that_cannot_be_decided_is_shown() {
    let (no_identity, no_evidence) = unresolved();
    let mut rows: Vec<ReportRowInput> = (0..64).map(|i| asserted_other(i, 10)).collect();
    // Same late key slot as a match would take, but no association.
    rows.push(row(
        9,
        43812,
        1000,
        150,
        20,
        native(),
        no_identity,
        no_evidence,
    ));
    let mut input = base_input(rows, 660);
    input.selector = WorkloadSelector::ContainerId {
        runtime: RUNTIME.to_string(),
        id: CID_A.to_string(),
        lifetime: None,
    };
    input.partition = ScopePartition::from_counts(0, 640, 20).expect("valid partition");
    input.group_by = GroupBy::None;
    let report = assemble(input).expect("assembles");
    assert_eq!(report.partition.unknown_match(), 20);
    let text = report.render_text();
    assert!(
        text.lines().any(|line| line.starts_with("9 43812 ")),
        "{text}"
    );
    assert!(
        !text.contains("more groups omitted"),
        "single group fits, no group trailer:\n{text}"
    );
}

/// A4 unscoped rule: no selector means no row reservation, but the
/// `Unknown` group is still reserved — and the unscoped row trailer
/// counts every displaced call as matched (the whole-population rule).
#[test]
fn unscoped_overflow_reserves_only_the_unknown_group() {
    let (no_identity, no_evidence) = unresolved();
    let mut rows: Vec<ReportRowInput> = (0..64)
        .map(|i| {
            row(
                7,
                43812 + i as u64,
                1001 + i as u32,
                150,
                10,
                native(),
                WorkloadIdentity::none(),
                AttributionEvidence::unresolved(Relationship::HookContext),
            )
        })
        .collect();
    rows.push(row(9, 0, 1000, 0, 720, native(), no_identity, no_evidence));
    let mut input = base_input(rows, 1360);
    input.group_by = GroupBy::Cgroup;
    let report = assemble(input).expect("assembles");
    let text = report.render_text();
    assert!(
        !text.lines().any(|line| line.starts_with("9 ")),
        "unscoped overflow reserves no row:\n{text}"
    );
    assert!(
        text.lines().any(|line| line
            == "+1 more rows omitted (720 calls; matched=720 nonmatched=0 unknown_match=0)"),
        "unscoped trailer matches the whole displaced population:\n{text}"
    );
    assert!(
        text.lines().any(|line| line == "unknown calls=720"),
        "unknown group reserved:\n{text}"
    );
    assert!(
        text.lines()
            .any(|line| line == "+1 more groups omitted (10 calls)"),
        "one named group displaced:\n{text}"
    );
    assert!(
        text.contains("total: 1360 calls across 65 rows"),
        "total line unchanged:\n{text}"
    );
}

// v0.4.0 B3: v3 window vehicle.

fn windowed_input(window: WorkloadWindow) -> AssemblyInput {
    let (u1, e1) = unresolved();
    let mut input = base_input(vec![row(7, 43812, 1000, 150, 50, native(), u1, e1)], 50);
    input.window = Some(window);
    input.version = ReportVersion::V3;
    input
}

/// v3 round-trips its window state: assemble → v3 bytes (v3 const +
/// `window.state`) → decode → identical typed report → byte-identical
/// re-encode. The window claim never reaches the shared renderer.
#[test]
fn v3_roundtrip_preserves_window_state() {
    for (window, state) in [
        (
            WorkloadWindow::state_only(WindowState::Complete),
            "complete",
        ),
        (
            WorkloadWindow::state_only(WindowState::Interrupted),
            "interrupted",
        ),
    ] {
        let report = assemble(windowed_input(window.clone())).expect("assembles");
        assert_eq!(report.window, Some(window));
        let bytes = report.to_json_bytes().expect("encodes");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(value["schema"], workload_v3::SCHEMA_ID);
        assert_eq!(value["window"]["state"], state);
        assert!(
            workload_v3::validate_workload_v3(&value).is_empty(),
            "v3 wrapper accepts v3 bytes"
        );
        let replay = report_from_bytes(&bytes).expect("replays");
        assert_eq!(replay, report);
        assert_eq!(
            replay.to_json_bytes().expect("re-encodes"),
            bytes,
            "v3 re-encode is byte-identical"
        );
        let mut plain = report.clone();
        plain.window = None;
        assert_eq!(
            report.render_text(),
            plain.render_text(),
            "shared renderer ignores the window claim"
        );
    }
}

/// The frozen v2 validator refuses v3 values (the `window` key is
/// unknown to v2) — v3 never silently absorbs into the v2 path.
#[test]
fn v2_validator_refuses_v3_value() {
    let value = assemble(windowed_input(WorkloadWindow::state_only(
        WindowState::Interrupted,
    )))
    .expect("assembles")
    .to_json_value();
    let findings = workload_v2::validate_workload_v2(&value);
    assert!(
        findings
            .iter()
            .any(|f| matches!(f, workload_v2::V2Finding::UnknownKey)),
        "v2 names the unknown v3 key: {findings:?}"
    );
}

/// The v3 wrapper checks the window shape itself and runs every other
/// rule through the unmodified v2 core: a missing/mistyped/open
/// window refuses, a v2-core defect (bad session) surfaces through the
/// wrapper, and a v2 value is not a v3 value.
#[test]
fn v3_wrapper_checks_window_then_v2_core() {
    let value = assemble(windowed_input(WorkloadWindow::state_only(
        WindowState::Interrupted,
    )))
    .expect("assembles")
    .to_json_value();
    let mut missing = value.clone();
    missing.as_object_mut().expect("object").remove("window");
    let mut bad_state = value.clone();
    bad_state["window"]["state"] = serde_json::json!("cut");
    let mut open = value.clone();
    open["window"]["extra"] = serde_json::json!(1);
    let mut bad_core = value.clone();
    bad_core["session"]["session_id"] = serde_json::json!("short");
    for (tag, broken) in [
        ("missing window", &missing),
        ("bad state", &bad_state),
        ("open window", &open),
        ("v2-core defect", &bad_core),
    ] {
        assert!(
            !workload_v3::validate_workload_v3(broken).is_empty(),
            "{tag} refuses"
        );
        let bytes = serde_json::to_vec(broken).expect("json");
        assert!(
            matches!(
                report_from_bytes(&bytes),
                Err(WorkloadDecodeError::SchemaDefects { .. })
            ),
            "{tag} decode refuses typed"
        );
        // The caller names the version; the count must not claim another.
        let text = report_from_bytes(&bytes).expect_err(tag).to_string();
        assert!(
            text.starts_with("workload-report schema defects: "),
            "{text}"
        );
    }
    // Strip symmetry: the v3 value minus its window, under the v2
    // const, is exactly v2-clean — the wrapper adds no second core.
    let mut stripped = missing.clone();
    stripped["schema"] = serde_json::json!(workload_v2::SCHEMA_ID);
    assert!(
        workload_v2::validate_workload_v2(&stripped).is_empty(),
        "stripped subset is v2-clean"
    );
    // A v2 value offered as v3 refuses on the version const.
    let v2_value = small_report().to_json_value();
    assert!(
        workload_v3::validate_workload_v3(&v2_value)
            .iter()
            .any(|f| matches!(f, workload_v2::V2Finding::UnknownVersion)),
        "v2 const is not v3"
    );
}
