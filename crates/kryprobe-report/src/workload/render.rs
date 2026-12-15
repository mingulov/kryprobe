// SPDX-License-Identifier: GPL-3.0-or-later
//! Report renderer (M1 Stage 2C): one human rendering consumed by both
//! live output and replay.
//!
//! Bounded: at most [`WORKLOAD_RENDER_MAX_ROWS`] detail rows and
//! [`WORKLOAD_RENDER_MAX_GROUPS`] group lines render; reservation keeps
//! the first selector-matched row and (in the group block) the
//! [`GroupKey::Unknown`] line plus the matched row's group inside the
//! caps, and the rest collapse into trailers naming the displaced
//! populations while every total still covers every row.
//! Deterministic: rows render in accounting-key order, groups in key
//! order, reservation never reorders. Unknown attribution renders as
//! explicit `unknown` cells and an explicit `unknown` group — never a
//! host row, never blank. Ancestor associations render as row context
//! only: grouping counts each row exactly once, so parent/child totals
//! never add.

use super::codec::WorkloadWriteError;
use super::model::{
    GroupBy, ReportRow, ReportVersion, WindowState, WorkloadReport, WorkloadSelector,
};
use kryprobe_core::kcrypto::{AeadRowEvidence, KeyLenState, LenState, TfmFlagsState};
use kryprobe_core::workload::{
    AttributionEvidence, AttributionStatus, ObservationBoundary, Relationship, ScopeDecision,
    SnapshotConsistency, WorkloadIdentity, decide_workload_scope,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

/// Max detail rows rendered; the rest collapse into a trailer naming the
/// displaced calls (the totals below always cover every row — the cap
/// bounds text, never the counts).
pub const WORKLOAD_RENDER_MAX_ROWS: usize = 64;

/// Max group lines rendered; the rest collapse into a trailer naming the
/// displaced calls.
pub const WORKLOAD_RENDER_MAX_GROUPS: usize = 64;

/// One grouping bucket. There is deliberately no host bucket: rows whose
/// workload is unknown aggregate under [`GroupKey::Unknown`], never under
/// a fabricated host identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum GroupKey {
    /// The whole observed population (`group_by: none` only).
    Observed,
    /// One captured cgroup id.
    Cgroup(u64),
    /// One lifetime-qualified container identity: mirrors
    /// [`kryprobe_core::workload::IdentityKey::Container`] (I01/SEM03),
    /// so distinct runtimes, ids, or observed lifetimes each split and
    /// restart lifetimes never merge into one aggregate group.
    Container {
        /// Runtime instance identity.
        runtime: String,
        /// Full container id.
        id: String,
        /// Observed lifetime, or `None` when unobserved (an explicit
        /// unknown that groups — and renders — apart from every known
        /// lifetime).
        lifetime: Option<String>,
    },
    /// Rows with no groupable identity (unknown cgroup, or no resolved
    /// container under container grouping). Sorts last.
    Unknown,
}

impl WorkloadReport {
    /// Grouped call totals over this report's declared [`GroupBy`]: each
    /// row lands in exactly one group, so the groups always sum to the
    /// ledger's per-context sum (parent/child non-additivity holds by
    /// construction — ancestor associations never form groups). Groups
    /// sort by key with [`GroupKey::Unknown`] last.
    ///
    /// CHANGE-TOGETHER with [`group_key_for_row`](Self::group_key_for_row):
    /// the per-row bucket rule there must mirror this fold exactly (same
    /// `Unknown` conditions, same [`normalize_lifetime`] handling) — the
    /// `bucket_rule_agreement_across_group_by` test pins the agreement.
    #[must_use]
    pub fn grouped_totals(&self) -> Vec<(GroupKey, u64)> {
        match self.group_by {
            GroupBy::None => vec![(GroupKey::Observed, self.ledger.per_context_sum)],
            GroupBy::Cgroup => {
                let mut groups: BTreeMap<u64, u64> = BTreeMap::new();
                let mut unknown: u64 = 0;
                for row in &self.rows {
                    if row.context.cgroup == 0 {
                        unknown = unknown
                            .checked_add(row.calls)
                            .expect("groups partition validated rows");
                    } else {
                        let total = groups.entry(row.context.cgroup).or_insert(0);
                        *total = total
                            .checked_add(row.calls)
                            .expect("groups partition validated rows");
                    }
                }
                let mut totals: Vec<(GroupKey, u64)> = groups
                    .into_iter()
                    .map(|(cgroup, calls)| (GroupKey::Cgroup(cgroup), calls))
                    .collect();
                if unknown > 0 {
                    totals.push((GroupKey::Unknown, unknown));
                }
                totals
            }
            GroupBy::Container => {
                let mut groups: BTreeMap<(String, String, Option<String>), u64> = BTreeMap::new();
                let mut unknown: u64 = 0;
                for row in &self.rows {
                    match row.workload.as_ref().and_then(|w| w.container.as_ref()) {
                        Some(container) => {
                            let total = groups
                                .entry((
                                    container.runtime.clone(),
                                    container.id.clone(),
                                    normalize_lifetime(&container.lifetime),
                                ))
                                .or_insert(0);
                            *total = total
                                .checked_add(row.calls)
                                .expect("groups partition validated rows");
                        }
                        None => {
                            unknown = unknown
                                .checked_add(row.calls)
                                .expect("groups partition validated rows");
                        }
                    }
                }
                let mut totals: Vec<(GroupKey, u64)> = groups
                    .into_iter()
                    .map(|((runtime, id, lifetime), calls)| {
                        (
                            GroupKey::Container {
                                runtime,
                                id,
                                lifetime,
                            },
                            calls,
                        )
                    })
                    .collect();
                if unknown > 0 {
                    totals.push((GroupKey::Unknown, unknown));
                }
                totals
            }
        }
    }

    /// Grouping key for one row under this report's [`GroupBy`]: the
    /// per-row bucket rule behind [`grouped_totals`](Self::grouped_totals),
    /// so reservation and grouping can never disagree about which rows
    /// a group line covers.
    ///
    /// CHANGE-TOGETHER with [`grouped_totals`](Self::grouped_totals): any
    /// bucket-rule change there must land here too (and vice versa) — the
    /// `bucket_rule_agreement_across_group_by` test pins the agreement.
    fn group_key_for_row(&self, row: &ReportRow) -> GroupKey {
        match self.group_by {
            GroupBy::None => GroupKey::Observed,
            GroupBy::Cgroup => {
                if row.context.cgroup == 0 {
                    GroupKey::Unknown
                } else {
                    GroupKey::Cgroup(row.context.cgroup)
                }
            }
            GroupBy::Container => match row.workload.as_ref().and_then(|w| w.container.as_ref()) {
                Some(container) => GroupKey::Container {
                    runtime: container.runtime.clone(),
                    id: container.id.clone(),
                    lifetime: normalize_lifetime(&container.lifetime),
                },
                None => GroupKey::Unknown,
            },
        }
    }

    /// The shared core selector behind this report's stored selector:
    /// `CgroupId` maps to `cgroup`, `ContainerId{runtime, id}` maps to
    /// `container` (the report lifetime never narrows the selection —
    /// D10), and unscoped reports map to nothing (they reserve nothing).
    /// An unmappable stored selector maps to nothing too (defensive:
    /// assembly and decode refuse those before render).
    fn shared_selector(&self) -> Option<kryprobe_core::workload::WorkloadSelector> {
        match &self.selector {
            WorkloadSelector::None => None,
            WorkloadSelector::CgroupId(id) => {
                kryprobe_core::workload::WorkloadSelector::cgroup(*id).ok()
            }
            WorkloadSelector::ContainerId { runtime, id, .. } => {
                kryprobe_core::workload::WorkloadSelector::container(runtime, id, None).ok()
            }
        }
    }

    /// One scope decision per row, in row order, from the shared core
    /// classifier: match decisions reuse
    /// [`decide_workload_scope`](kryprobe_core::workload::decide_workload_scope)
    /// so stale or unknown attribution can never become a match through
    /// display logic. Classifier inputs reconstruct exactly as the codec
    /// does (absent workload → [`WorkloadIdentity::none`], absent
    /// evidence → unresolved `HookContext`). Unscoped reports match
    /// their whole observed population (the assembly/decode rule); a
    /// defensively-unmappable scoped selector decides every row
    /// `Unknown` (match-ness unestablished — never a reservation).
    fn scope_decisions(&self) -> Vec<ScopeDecision> {
        match (self.shared_selector(), &self.selector) {
            (Some(shared), _) => self
                .rows
                .iter()
                .map(|row| {
                    let identity = row.workload.clone().unwrap_or_else(WorkloadIdentity::none);
                    let evidence = row.evidence.clone().unwrap_or_else(|| {
                        AttributionEvidence::unresolved(Relationship::HookContext)
                    });
                    decide_workload_scope(&shared, &row.context, &identity, &evidence)
                })
                .collect(),
            (None, WorkloadSelector::None) => {
                vec![ScopeDecision::Match; self.rows.len()]
            }
            (None, _) => vec![ScopeDecision::Unknown; self.rows.len()],
        }
    }

    /// Index of the first row in accounting-key order whose decision is
    /// `Match` — the single reserved row slot. `None` for unscoped
    /// reports and when no row matches; `Unknown`-decision rows can
    /// never reserve.
    fn first_match_row(&self, decisions: &[ScopeDecision]) -> Option<usize> {
        self.shared_selector()?;
        decisions
            .iter()
            .position(|decision| *decision == ScopeDecision::Match)
    }

    /// Reserved group-line indices (at most two slots): the
    /// [`GroupKey::Unknown`] line when present, plus the first matched
    /// row's group. A collision (the matched row's group IS `Unknown`)
    /// dedups to one slot.
    fn reserved_group_indices(
        &self,
        groups: &[(GroupKey, u64)],
        decisions: &[ScopeDecision],
    ) -> Vec<usize> {
        let mut reserved_keys: Vec<GroupKey> = Vec::with_capacity(2);
        if groups.iter().any(|(key, _)| *key == GroupKey::Unknown) {
            reserved_keys.push(GroupKey::Unknown);
        }
        if let Some(matched) = self.first_match_row(decisions) {
            let key = self.group_key_for_row(&self.rows[matched]);
            if !reserved_keys.contains(&key) {
                reserved_keys.push(key);
            }
        }
        groups
            .iter()
            .enumerate()
            .filter(|(_, (key, _))| reserved_keys.contains(key))
            .map(|(index, _)| index)
            .collect()
    }

    /// Render this report as bounded deterministic human text (see the
    /// module docs for the bounding, ordering, and unknown-row rules).
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut text = String::new();
        let consistency = match self.interval.consistency {
            SnapshotConsistency::Quiescent => "quiescent",
            SnapshotConsistency::Unproven => "unproven",
        };
        let version_word = match self.version {
            ReportVersion::V4 => "v4",
            // v2/v3 keep the historical header byte-identical.
            _ => "v2",
        };
        text.push_str(&format!(
            "workload-report {version_word} session {} kernel {} interval {}..{}ns {} profile {}{}\n",
            crate::sanitize_cell(&self.session.session_id),
            crate::sanitize_cell(&self.session.kernel_identity),
            self.interval.start_ns,
            self.interval.end_ns,
            consistency,
            crate::sanitize_cell(&self.profile),
            // The lifecycle boundary is declared only where it
            // applies: api-return renders stay byte-identical.
            if self.boundary == ObservationBoundary::Lifecycle {
                " boundary=lifecycle"
            } else {
                ""
            },
        ));
        text.push_str(&format!(
            "ledger: system={} per_context={} unknown={} refused={} gap={} saturated={}/{}\n",
            self.ledger.system_total,
            self.ledger.per_context_sum,
            self.ledger.unknown,
            self.ledger.refused_inserts,
            self.ledger.gap_unreconciled,
            self.ledger.system_saturated,
            self.ledger.per_context_saturated,
        ));
        if self.ledger.gap_unreconciled {
            text.push_str("ledger: gap unreconciled; no exact unknown established\n");
        }
        text.push_str(&format!(
            "partition: matched={} nonmatched={} unknown_match={} observed={}\n",
            self.partition.matched(),
            self.partition.nonmatched(),
            self.partition.unknown_match(),
            self.partition.observed(),
        ));
        let selector = match &self.selector {
            WorkloadSelector::None => "none".to_string(),
            WorkloadSelector::CgroupId(id) => format!("cgroup-id {id}"),
            WorkloadSelector::ContainerId { runtime, id, .. } => format!(
                "container-id {}:{}",
                crate::sanitize_cell(runtime),
                crate::sanitize_cell(id)
            ),
        };
        let (scope, group_by) = (
            match self.scope {
                super::model::ReportScope::Unscoped => "unscoped",
                super::model::ReportScope::Scoped => "scoped",
            },
            match self.group_by {
                GroupBy::None => "none",
                GroupBy::Cgroup => "cgroup",
                GroupBy::Container => "container",
            },
        );
        text.push_str(&format!(
            "selectors: {selector}; scope: system/{scope}; group_by: {group_by}\n"
        ));
        text.push_str(&format!("metadata: {}\n", render_metadata(&self.metadata)));
        text.push_str(&format!(
            "coverage: capture={} attribution={} metadata={} correlation={}\n",
            coverage_word(self.coverage.capture),
            coverage_word(self.coverage.attribution),
            coverage_word(self.coverage.metadata),
            coverage_word(self.coverage.correlation),
        ));
        // Reservation inputs: one scope decision per row (shared
        // classifier, codec-identical inputs) plus the first matched
        // row's index. Unscoped reports reserve nothing.
        let decisions = self.scope_decisions();
        let first_match = self.first_match_row(&decisions);
        text.push_str(&format!("rows ({}):\n", self.rows.len()));
        if self.version == ReportVersion::V4 {
            text.push_str(
                "KH CGROUP TGID UID START_NS KIND CALLS FAM OP RES CTX ALGORITHM DRIVER WORKLOAD STATUS ANCESTOR TFM_FLAGS SETKEY AEAD_LENGTHS KEY_LENGTH\n",
            );
        } else {
            text.push_str(
                "KH CGROUP TGID UID START_NS KIND CALLS FAM OP RES CTX ALGORITHM DRIVER WORKLOAD STATUS ANCESTOR\n",
            );
        }
        let chosen_rows = choose_bounded(
            self.rows.len(),
            WORKLOAD_RENDER_MAX_ROWS,
            &first_match.into_iter().collect::<Vec<_>>(),
        );
        let chosen_rows: BTreeSet<usize> = chosen_rows.into_iter().collect();
        let (mut omitted_rows, mut omitted_calls) = (0usize, 0u64);
        let (mut omitted_matched, mut omitted_nonmatched, mut omitted_unknown) = (0u64, 0u64, 0u64);
        for (index, row) in self.rows.iter().enumerate() {
            if !chosen_rows.contains(&index) {
                omitted_rows += 1;
                omitted_calls = omitted_calls
                    .checked_add(row.calls)
                    .expect("omitted rows are a validated subset");
                let bucket = match decisions[index] {
                    ScopeDecision::Match => &mut omitted_matched,
                    ScopeDecision::NonMatch => &mut omitted_nonmatched,
                    ScopeDecision::Unknown => &mut omitted_unknown,
                };
                *bucket = bucket
                    .checked_add(row.calls)
                    .expect("omitted rows are a validated subset");
                continue;
            }
            if self.version == ReportVersion::V4 {
                text.push_str(&format!(
                    "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n",
                    row.context.kh,
                    row.context.cgroup,
                    row.context.tgid,
                    row.context.uid,
                    row.context.start_ns,
                    kind_word(row.context.execution_kind),
                    row.calls,
                    row.native.family,
                    row.native.op,
                    row.native.result,
                    row.native.context,
                    crate::sanitize_cell(&row.native.algorithm),
                    render_driver(row),
                    render_workload(row),
                    render_status(row),
                    render_ancestor(row),
                    render_tfm_flags(&row.tfm_flags),
                    row.setkey_presence.wire_name(),
                    render_aead_lengths(&row.aead_lengths),
                    render_key_length(&row.key_length),
                ));
            } else {
                text.push_str(&format!(
                    "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n",
                    row.context.kh,
                    row.context.cgroup,
                    row.context.tgid,
                    row.context.uid,
                    row.context.start_ns,
                    kind_word(row.context.execution_kind),
                    row.calls,
                    row.native.family,
                    row.native.op,
                    row.native.result,
                    row.native.context,
                    crate::sanitize_cell(&row.native.algorithm),
                    render_driver(row),
                    render_workload(row),
                    render_status(row),
                    render_ancestor(row),
                ));
            }
        }
        if omitted_rows > 0 {
            text.push_str(&format!(
                "+{omitted_rows} more rows omitted ({omitted_calls} calls; matched={omitted_matched} nonmatched={omitted_nonmatched} unknown_match={omitted_unknown})\n",
            ));
        }
        let groups = self.grouped_totals();
        text.push_str(&format!(
            "groups (group_by={group_by}, {}):\n",
            groups.len()
        ));
        let chosen_groups = choose_bounded(
            groups.len(),
            WORKLOAD_RENDER_MAX_GROUPS,
            &self.reserved_group_indices(&groups, &decisions),
        );
        let chosen_groups: BTreeSet<usize> = chosen_groups.into_iter().collect();
        let (mut omitted_groups, mut omitted_group_calls) = (0usize, 0u64);
        for (index, (key, calls)) in groups.iter().enumerate() {
            if !chosen_groups.contains(&index) {
                omitted_groups += 1;
                omitted_group_calls = omitted_group_calls
                    .checked_add(*calls)
                    .expect("omitted groups are a validated subset");
                continue;
            }
            text.push_str(&format!("{} calls={calls}\n", render_group(key)));
        }
        if omitted_groups > 0 {
            text.push_str(&format!(
                "+{omitted_groups} more groups omitted ({omitted_group_calls} calls)\n",
            ));
        }
        text.push_str(&format!(
            "total: {} calls across {} rows\n",
            self.ledger.per_context_sum,
            self.rows.len(),
        ));
        // P2C v4 WINDOW line (v4-only — v2 carries no window and the
        // v3 state-only suffix stays cmd_report-owned): state,
        // requested/actual durations, and stop reason, exact ns
        // magnitudes (no rounding). A missing magnitude renders
        // `unknown` (unreachable on validated v4 — assembly and the
        // validator both require the actual — but the renderer never
        // fabricates).
        if self.version == ReportVersion::V4
            && let Some(window) = &self.window
        {
            text.push_str(&render_window_line(window));
        }
        text
    }

    /// Write [`render_text`](Self::render_text) to `writer`, then flush:
    /// every I/O failure surfaces as an I/O error with its kind intact
    /// (see [`WorkloadWriteError::Io`]). A returned `Err` means the
    /// output is NOT a clean terminal result.
    pub fn render_text_to(&self, mut writer: impl Write) -> Result<(), WorkloadWriteError> {
        let text = self.render_text();
        writer
            .write_all(text.as_bytes())
            .map_err(WorkloadWriteError::Io)?;
        writer.flush().map_err(WorkloadWriteError::Io)?;
        Ok(())
    }
}

/// Renders one capture-window line (P2D: shared by the v4
/// report renderer above and the live human tables in
/// `kryprobe-cli`, so the two surfaces can never word the same
/// window differently): state, exact-ns requested/actual durations
/// (`unknown` when absent — never fabricated), and the stop reason
/// (`none` when absent; sanitized to one line).
#[must_use]
pub fn render_window_line(window: &super::model::WorkloadWindow) -> String {
    let state = match window.state {
        WindowState::Complete => "complete",
        WindowState::Interrupted => "interrupted",
    };
    let requested = window
        .requested_duration_ns
        .map_or_else(|| "unknown".to_owned(), |n| n.to_string());
    let actual = window
        .actual_duration_ns
        .map_or_else(|| "unknown".to_owned(), |n| n.to_string());
    let stop = window
        .stop_reason
        .as_deref()
        .map_or_else(|| "none".to_owned(), crate::sanitize_cell);
    format!(
        "WINDOW state={state} requested_duration_ns={requested} actual_duration_ns={actual} stop_reason={stop}\n"
    )
}

/// Choose `cap` indices out of `total` with `reserved` always
/// chosen: reserved indices (deduped, in-range) win, the remainder
/// fills in original order, and the chosen render in original relative
/// order (no move-to-front). `total <= cap` returns every index, so
/// reports that fit render byte-identically with no trailer. The cap is
/// never exceeded.
fn choose_bounded(total: usize, cap: usize, reserved: &[usize]) -> Vec<usize> {
    if total <= cap {
        return (0..total).collect();
    }
    let mut seen = BTreeSet::new();
    let mut chosen = Vec::with_capacity(cap);
    for &index in reserved {
        if index < total && seen.insert(index) {
            chosen.push(index);
        }
    }
    for index in 0..total {
        if chosen.len() == cap {
            break;
        }
        if seen.insert(index) {
            chosen.push(index);
        }
    }
    chosen.sort_unstable();
    chosen.truncate(cap);
    chosen
}

/// One v4 `TFM_FLAGS` cell: `<word>/fips=<true|false|unknown>`
/// (a measured zero reads `0/fips=false`, never `unknown`), or
/// `unknown(<reason>)` — known/unknown distinguishable at a
/// glance, matching the stored v4 evidence exactly.
fn render_tfm_flags(state: &TfmFlagsState) -> String {
    match state {
        TfmFlagsState::Known {
            flags,
            fips_compliance,
        } => {
            let fips = match fips_compliance {
                Some(value) => value.to_string(),
                None => "unknown".to_string(),
            };
            format!("{flags}/fips={fips}")
        }
        TfmFlagsState::Unknown(reason) => format!("unknown({})", reason.wire_name()),
    }
}

/// One v4 AEAD lens cell: the exact sum when known (a genuine
/// zero reads `0`, never `unknown`), `<sum>+<n>?(<reason>)` when
/// partial, `unknown(<reason>)` otherwise — matching the stored
/// v4 evidence exactly.
fn render_len_state(state: &LenState) -> String {
    match state {
        LenState::Known { bytes } => bytes.to_string(),
        LenState::Partial {
            bytes,
            unknown_events,
            reason,
        } => format!("{bytes}+{unknown_events}?({})", reason.wire_name()),
        LenState::Unknown(reason) => format!("unknown({})", reason.wire_name()),
    }
}

/// One v4 `AEAD_LENGTHS` cell: the three lens cells (comma
/// joins — the row is space-separated, so no lens cell may
/// contain a space).
fn render_aead_lengths(evidence: &AeadRowEvidence) -> String {
    format!(
        "assoc={},crypt={},auth={}",
        render_len_state(&evidence.assoclen),
        render_len_state(&evidence.cryptlen),
        render_len_state(&evidence.authsize),
    )
}

/// One v4 `KEY_LENGTH` cell: `<len>B(<ok>ok,<fail>failed)` when a
/// setkey succeeded, `failed(errno=<e>,attempts=<n>)` when none
/// did, `unknown(<reason>)` otherwise.
fn render_key_length(state: &KeyLenState) -> String {
    match state {
        KeyLenState::Known {
            length,
            successes,
            failures,
        } => format!("{length}B({successes}ok,{failures}failed)"),
        KeyLenState::Failed { errno, attempts } => {
            format!("failed(errno={errno},attempts={attempts})")
        }
        KeyLenState::Unknown(reason) => format!("unknown({})", reason.wire_name()),
    }
}

fn kind_word(kind: kryprobe_core::workload::ExecutionKind) -> &'static str {
    match kind {
        kryprobe_core::workload::ExecutionKind::Proc => "proc",
        kryprobe_core::workload::ExecutionKind::Kthread => "kthread",
        kryprobe_core::workload::ExecutionKind::Softirq => "softirq",
        kryprobe_core::workload::ExecutionKind::Unknown => "unknown",
    }
}

fn coverage_word(level: super::model::CoverageLevel) -> &'static str {
    match level {
        super::model::CoverageLevel::Complete => "complete",
        super::model::CoverageLevel::Partial => "partial",
        super::model::CoverageLevel::Unavailable => "unavailable",
    }
}

fn render_metadata(metadata: &super::model::MetadataAvailability) -> String {
    match metadata {
        super::model::MetadataAvailability::Available => "available".to_string(),
        super::model::MetadataAvailability::Unavailable(reason) => format!(
            "unavailable ({})",
            match reason {
                kryprobe_core::workload::MetadataUnavailable::NoPrincipal => "no_principal",
                kryprobe_core::workload::MetadataUnavailable::HelperRefused => "helper_refused",
                kryprobe_core::workload::MetadataUnavailable::BudgetExceeded => "budget_exceeded",
                kryprobe_core::workload::MetadataUnavailable::UnsupportedEnvironment =>
                    "unsupported_environment",
                kryprobe_core::workload::MetadataUnavailable::ParseFailed => "parse_failed",
            }
        ),
    }
}

/// Driver cell for one row: the verbatim name, or explicit
/// `unavailable` when the record carries no driver (allocation captures
/// carry zero driver bytes) — never blank, never fabricated.
fn render_driver(row: &super::model::ReportRow) -> String {
    match row.native.driver.as_deref() {
        Some(driver) => crate::sanitize_cell(driver),
        None => "unavailable".to_string(),
    }
}

/// Primary workload associations for one row (container, pod, node — in
/// that deterministic order; the ancestor is row context and renders in
/// its own column). Empty means unknown: renders `unknown`, never blank
/// and never a fabricated host label.
fn render_workload(row: &super::model::ReportRow) -> String {
    let Some(workload) = &row.workload else {
        return "unknown".to_string();
    };
    let mut cells = Vec::new();
    if let Some(container) = &workload.container {
        cells.push(format!(
            "container:{}:{}:{}",
            crate::sanitize_cell(&container.runtime),
            crate::sanitize_cell(&container.id),
            render_lifetime(&container.lifetime),
        ));
    }
    if let Some(pod) = &workload.pod {
        // Debug-quote the ORIGINAL validated fields: quoting survives
        // `:` in either field, while sanitize-first would collapse
        // controls to `?` before quoting and leave a second collision.
        cells.push(format!("pod:{:?}:{:?}", pod.cluster, pod.uid));
    }
    if let Some(node) = &workload.node {
        cells.push(format!("node:{}", crate::sanitize_cell(node)));
    }
    if cells.is_empty() {
        "unknown".to_string()
    } else {
        cells.join(",")
    }
}

/// Association status word for one row; rows without a claim are
/// explicitly `unresolved` (unknown attribution survives rendering as
/// unknown — it never becomes a host row).
fn render_status(row: &super::model::ReportRow) -> &'static str {
    match row.evidence.as_ref().map(|e| e.status) {
        Some(AttributionStatus::Verified) => "verified",
        Some(AttributionStatus::Asserted) => "asserted",
        Some(AttributionStatus::Unresolved) | None => "unresolved",
        Some(AttributionStatus::Ambiguous) => "ambiguous",
        Some(AttributionStatus::Stale) => "stale",
        Some(AttributionStatus::Unsupported) => "unsupported",
    }
}

/// Ancestor-container context for one row (informational only — grouping
/// never counts it, so parent/child totals never add). Mirrors the
/// primary's lifetime rule via [`render_lifetime`]: quoted when observed,
/// bare `unknown` when not.
fn render_ancestor(row: &super::model::ReportRow) -> String {
    match row
        .workload
        .as_ref()
        .and_then(|w| w.ancestor_container.as_ref())
    {
        Some(ancestor) => format!(
            "container:{}:{}:{}",
            crate::sanitize_cell(&ancestor.runtime),
            crate::sanitize_cell(&ancestor.id),
            render_lifetime(&ancestor.lifetime),
        ),
        None => "-".to_string(),
    }
}

/// Lifetime key normalization, mirroring the frozen identity rule
/// (`identity_keys` in `kryprobe_core::workload`): only a non-empty
/// observed lifetime participates in the key; `None` (or empty, which
/// normalizes to unobserved) groups apart from every known lifetime.
fn normalize_lifetime(lifetime: &Option<String>) -> Option<String> {
    match lifetime {
        Some(seen) if !seen.is_empty() => Some(seen.clone()),
        _ => None,
    }
}

/// Lifetime display: an observed lifetime renders quoted (`"..."`,
/// debug-escaped so quotes, backslashes, and control characters can
/// neither break the terminal nor forge a colliding label), while an
/// unobserved lifetime renders bare `unknown` — explicitly apart from
/// EVERY observed value (no quoted rendering can equal the bare
/// word), never blank, so a missing lifetime cannot be mistaken for a
/// known one (not even one observed as `unknown`).
fn render_lifetime(lifetime: &Option<String>) -> String {
    match normalize_lifetime(lifetime) {
        Some(seen) => format!("{seen:?}"),
        None => "unknown".to_string(),
    }
}

fn render_group(key: &GroupKey) -> String {
    match key {
        GroupKey::Observed => "observed".to_string(),
        GroupKey::Cgroup(id) => format!("cgroup {id}"),
        GroupKey::Container {
            runtime,
            id,
            lifetime,
        } => format!(
            "container {}:{}:{}",
            crate::sanitize_cell(runtime),
            crate::sanitize_cell(id),
            render_lifetime(lifetime),
        ),
        GroupKey::Unknown => "unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::model::{
        CoverageLevel, MetadataAvailability, NativeIdentity, ReportCoverage, ReportInterval,
        ReportLedger, ReportScope, ReportSession, WorkloadSelector,
    };
    use super::*;
    use kryprobe_core::workload::{
        ContextIdentity, ExecutionKind, ObservationBoundary, ScopePartition,
    };

    const TEST_RUNTIME: &str = "docker://host-a";
    const TEST_RUNTIME_B: &str = "docker://host-b";
    const TEST_CID_A: &str = "70f16eb35cd4991d07a1545beb8522e7f3f59b6642aa2f2afecff68f2be2eb57";
    const TEST_CID_B: &str = "9c4d2f7a8b1e4a6c9d0f3b5a7c8e1d2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b1c3d";

    fn agreement_row(cgroup: u64, workload: Option<WorkloadIdentity>, calls: u64) -> ReportRow {
        ReportRow {
            context: ContextIdentity::new(7, cgroup, 1000, 1000, 150, ExecutionKind::Proc),
            calls,
            native: NativeIdentity::new(1, 2, 0, 1, "cbc(aes)", Some("cbc-aes-aesni")),
            workload,
            evidence: None,
            tfm_flags: TfmFlagsState::unknown_default(),
            setkey_presence: kryprobe_core::kcrypto::SetkeyPresence::UnknownLifetime,
            aead_lengths: AeadRowEvidence::absent_default(),
            key_length: KeyLenState::unknown_default(),
        }
    }

    fn agreement_report(group_by: GroupBy, rows: Vec<ReportRow>) -> WorkloadReport {
        let sum: u64 = rows.iter().map(|row| row.calls).sum();
        WorkloadReport {
            session: ReportSession {
                session_id: "0123456789abcdef0123456789abcdef".to_string(),
                kernel_identity: "test".to_string(),
            },
            interval: ReportInterval {
                start_ns: 100,
                end_ns: 200,
                consistency: SnapshotConsistency::Quiescent,
            },
            profile: "test".to_string(),
            boundary: ObservationBoundary::ApiReturn,
            rows,
            ledger: ReportLedger {
                system_total: sum,
                per_context_sum: sum,
                unknown: 0,
                consistency: SnapshotConsistency::Quiescent,
                gap_unreconciled: false,
                system_saturated: false,
                per_context_saturated: false,
                refused_inserts: 0,
            },
            partition: ScopePartition::from_counts(sum, 0, 0).expect("valid partition"),
            selector: WorkloadSelector::None,
            scope: ReportScope::Unscoped,
            group_by,
            metadata: MetadataAvailability::Available,
            coverage: ReportCoverage {
                capture: CoverageLevel::Complete,
                attribution: CoverageLevel::Complete,
                metadata: CoverageLevel::Complete,
                correlation: CoverageLevel::Complete,
            },
            window: None,
            readiness: None,
            pre_live_count: None,
            version: ReportVersion::V2,
        }
    }

    /// Two-copy bucket rule: every row's [`WorkloadReport::group_key_for_row`]
    /// must match the [`WorkloadReport::grouped_totals`] bucket it folds
    /// into, across all [`GroupBy`] variants — including the overflow
    /// shapes no other test pins (`None` vs `Some`-without-container
    /// workloads, `None` vs empty vs lifetime-mixed container lifetimes).
    #[test]
    fn bucket_rule_agreement_across_group_by() {
        let rows = vec![
            // Unknown cgroup, no workload at all.
            agreement_row(0, None, 10),
            // Unknown cgroup, workload present but containerless.
            agreement_row(0, Some(WorkloadIdentity::none()), 20),
            // Known cgroup, no workload: splits across grouping axes.
            agreement_row(42, None, 30),
            // Unobserved lifetime.
            agreement_row(
                42,
                Some(WorkloadIdentity::container(TEST_RUNTIME, TEST_CID_A, None)),
                40,
            ),
            // Empty lifetime: normalizes to unobserved, same bucket.
            agreement_row(
                42,
                Some(WorkloadIdentity::container(
                    TEST_RUNTIME,
                    TEST_CID_A,
                    Some(""),
                )),
                50,
            ),
            // Lifetime-mixed pair: distinct buckets.
            agreement_row(
                42,
                Some(WorkloadIdentity::container(
                    TEST_RUNTIME,
                    TEST_CID_A,
                    Some("lifetime-a"),
                )),
                60,
            ),
            agreement_row(
                42,
                Some(WorkloadIdentity::container(
                    TEST_RUNTIME,
                    TEST_CID_A,
                    Some("lifetime-b"),
                )),
                70,
            ),
            // Distinct runtime/id, unobserved lifetime.
            agreement_row(
                43,
                Some(WorkloadIdentity::container(
                    TEST_RUNTIME_B,
                    TEST_CID_B,
                    None,
                )),
                80,
            ),
            // Unknown cgroup but known container: unknown under cgroup
            // grouping, named under container grouping.
            agreement_row(
                0,
                Some(WorkloadIdentity::container(
                    TEST_RUNTIME,
                    TEST_CID_A,
                    Some("lifetime-a"),
                )),
                90,
            ),
        ];
        for (group_by, bucket_count) in [
            (GroupBy::None, 1),
            (GroupBy::Cgroup, 3),
            (GroupBy::Container, 5),
        ] {
            let report = agreement_report(group_by, rows.clone());
            let totals = report.grouped_totals();
            assert_eq!(
                totals.len(),
                bucket_count,
                "group_by {group_by:?}: fixture must hold its buckets"
            );
            let mut expected: BTreeMap<GroupKey, u64> = BTreeMap::new();
            for row in &report.rows {
                let key = report.group_key_for_row(row);
                assert!(
                    totals.iter().any(|(bucket, _)| *bucket == key),
                    "group_by {group_by:?}: row key {key:?} has no bucket"
                );
                let total = expected.entry(key).or_insert(0);
                *total = total
                    .checked_add(row.calls)
                    .expect("fixture calls sum without overflow");
            }
            let actual: BTreeMap<GroupKey, u64> = totals.iter().cloned().collect();
            assert_eq!(
                actual, expected,
                "group_by {group_by:?}: per-row keys must fold to grouped_totals"
            );
            let ordered: Vec<(GroupKey, u64)> = expected.into_iter().collect();
            assert_eq!(
                totals, ordered,
                "group_by {group_by:?}: grouped_totals sorts by key"
            );
        }
    }
}
