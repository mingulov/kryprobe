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
    AttributionEvidence, AttributionStatus, ContainerRef, DisplayNames, ObservationBoundary,
    Relationship, ScopeDecision, SnapshotConsistency, WorkloadIdentity, decide_workload_scope,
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
    /// container under container grouping: none named, or only by a stale
    /// or ambiguous binding). Sorts last.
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
                    match groupable_container(row) {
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
            GroupBy::Container => match groupable_container(row) {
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

    /// The report without the rows that the selector excludes. Rows that
    /// cannot be decided stay.
    fn selected(&self) -> Self {
        let mut decisions = self.scope_decisions().into_iter();
        let mut selected = self.clone();
        selected
            .rows
            .retain(|_| decisions.next() != Some(ScopeDecision::NonMatch));
        selected.ledger.per_context_sum = selected
            .rows
            .iter()
            .fold(0, |sum: u64, row| sum.saturating_add(row.calls));
        selected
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
    /// No display names: every row renders its numeric cgroup/container
    /// identity, exactly as before.
    #[must_use]
    pub fn render_text(&self) -> String {
        self.render_text_with_names(&DisplayNames::empty())
    }

    /// Count the retained names the bounded table SHOWS (v0.5.0 P2E):
    /// distinct entries with at least one rendered row carrying the
    /// name cell. Uses the same row selection (reservation +
    /// [`WORKLOAD_RENDER_MAX_ROWS`]) and the same naming predicate
    /// ([`row_name`]) as the table above, so the trailer count can
    /// never overstate the table — retained-but-capped names are
    /// covered by the rows trailer, not counted here.
    #[must_use]
    pub fn count_shown_names(&self, names: &DisplayNames) -> usize {
        let selected = self.selected();
        let decisions = selected.scope_decisions();
        let first_match = selected.first_match_row(&decisions);
        let chosen = choose_bounded(
            selected.rows.len(),
            WORKLOAD_RENDER_MAX_ROWS,
            &first_match.into_iter().collect::<Vec<_>>(),
        );
        let mut shown = BTreeSet::new();
        for index in chosen {
            if row_name(&selected.rows[index], names).is_some() {
                shown.insert(selected.rows[index].context.cgroup);
            }
        }
        shown.len()
    }

    /// Render this report with resolved container display names (v0.5.0
    /// P2E): rows whose binding is usable (`Asserted`/`Verified`) and
    /// established the carried name show it as a `name:"..."` cell
    /// after the identity cells; every other row — missing, stale,
    /// rejected, ambiguous, unresolved, unnamed, or named only for
    /// another association — renders numeric, exactly as
    /// [`render_text`](Self::render_text).
    /// Group lines and the `CGROUP` column stay numeric: groups
    /// aggregate populations, not bindings, so a group-level name
    /// would imply a uniform binding the rows may not share.
    #[must_use]
    pub fn render_text_with_names(&self, names: &DisplayNames) -> String {
        let mut text = String::new();
        let consistency = match self.interval.consistency {
            SnapshotConsistency::Quiescent => "quiescent",
            SnapshotConsistency::Unproven => "unproven",
        };
        let version_word = match self.version {
            ReportVersion::V4 => "v4",
            ReportVersion::V5 => "v5",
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
        let selected = self.selected();
        let decisions = selected.scope_decisions();
        let first_match = selected.first_match_row(&decisions);
        text.push_str(&format!("rows ({}):\n", selected.rows.len()));
        if self.version.carries_evidence() {
            text.push_str(
                "KH CGROUP TGID UID START_NS KIND CALLS FAMILY OP RESULT CONTEXT ALGORITHM DRIVER WORKLOAD STATUS ANCESTOR TFM_FLAGS SETKEY AEAD_LENGTHS ALG_KEY_LENGTH\n",
            );
        } else {
            text.push_str(
                "KH CGROUP TGID UID START_NS KIND CALLS FAMILY OP RESULT CONTEXT ALGORITHM DRIVER WORKLOAD STATUS ANCESTOR\n",
            );
        }
        let chosen_rows = choose_bounded(
            selected.rows.len(),
            WORKLOAD_RENDER_MAX_ROWS,
            &first_match.into_iter().collect::<Vec<_>>(),
        );
        let chosen_rows: BTreeSet<usize> = chosen_rows.into_iter().collect();
        let (mut omitted_rows, mut omitted_calls) = (0usize, 0u64);
        let (mut omitted_matched, mut omitted_nonmatched, mut omitted_unknown) = (0u64, 0u64, 0u64);
        for (index, row) in selected.rows.iter().enumerate() {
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
            if self.version.carries_evidence() {
                text.push_str(&format!(
                    "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n",
                    row.context.kh,
                    row.context.cgroup,
                    row.context.tgid,
                    row.context.uid,
                    row.context.start_ns,
                    kind_word(row.context.execution_kind),
                    row.calls,
                    code_word(&FAMILY_WORDS, row.native.family),
                    code_word(&OP_WORDS, row.native.op),
                    code_word(&RESULT_WORDS, row.native.result),
                    code_word(&CONTEXT_WORDS, row.native.context),
                    crate::sanitize_cell(&row.native.algorithm),
                    render_driver(row),
                    render_workload(row, names),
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
                    code_word(&FAMILY_WORDS, row.native.family),
                    code_word(&OP_WORDS, row.native.op),
                    code_word(&RESULT_WORDS, row.native.result),
                    code_word(&CONTEXT_WORDS, row.native.context),
                    crate::sanitize_cell(&row.native.algorithm),
                    render_driver(row),
                    render_workload(row, names),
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
        let groups = selected.grouped_totals();
        text.push_str(&format!(
            "groups (group_by={group_by}, {}):\n",
            groups.len()
        ));
        let chosen_groups = choose_bounded(
            groups.len(),
            WORKLOAD_RENDER_MAX_GROUPS,
            &selected.reserved_group_indices(&groups, &decisions),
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
            "total: {} calls across {} rows",
            selected.ledger.per_context_sum,
            selected.rows.len(),
        ));
        if self.selector != WorkloadSelector::None {
            text.push_str(&format!(
                " (whole system: {} calls across {} rows)",
                self.ledger.per_context_sum,
                self.rows.len(),
            ));
        }
        text.push('\n');
        // P2C v4 WINDOW line (v4-only — v2 carries no window and the
        // v3 state-only suffix stays cmd_report-owned): state,
        // requested/actual durations, and stop reason, exact ns
        // magnitudes (no rounding). A missing magnitude renders
        // `unknown` (unreachable on validated v4 — assembly and the
        // validator both require the actual — but the renderer never
        // fabricates).
        if self.version.carries_evidence()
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
/// (a measured zero reads `0/fips=unknown`, never a bare `unknown`), or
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

/// One v4 `ALG_KEY_LENGTH` cell. The length belongs to the algorithm and
/// driver, not to the row's workload: setkey calls are counted per
/// algorithm, and the caller that set a key is not recorded. Form: `<len>B(<ok>ok,<fail>failed)` when a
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

/// Names of the codes that a row carries, in code order (`KFAM_*`, `KOP_*`,
/// `KRES_*` and `KCTX_*` in `kryprobe-abi`). `docs/json.md` lists them for
/// readers of the stored bytes, which keep the numbers.
const FAMILY_WORDS: [&str; 7] = [
    "any", "skcipher", "aead", "ahash", "shash", "akcipher", "rng",
];
pub(crate) const OP_WORDS: [&str; 12] = [
    "0", "alloc", "destroy", "encrypt", "decrypt", "digest", "finup", "update", "final", "init",
    "setkey", "reset",
];
pub(crate) const RESULT_WORDS: [&str; 4] = ["ok", "error", "queued", "unobserved"];
const CONTEXT_WORDS: [&str; 4] = ["process", "kthread", "softirq", "unknown"];

/// The name of a code; a code without a name stays a number.
pub(crate) fn code_word(words: &[&str], code: u8) -> String {
    words
        .get(usize::from(code))
        .map_or_else(|| code.to_string(), |word| (*word).to_owned())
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

/// Whether the row's workload identity is established: a stale or
/// ambiguous binding keeps its identity but proves nothing about the
/// calls.
fn has_usable_binding(row: &ReportRow) -> bool {
    matches!(
        row.evidence.as_ref().map(|e| e.status),
        Some(AttributionStatus::Verified | AttributionStatus::Asserted)
    )
}

/// The container whose total the row's calls count toward.
fn groupable_container(row: &ReportRow) -> Option<&ContainerRef> {
    row.workload
        .as_ref()
        .filter(|_| has_usable_binding(row))
        .and_then(|workload| workload.container.as_ref())
}

/// The display name for one row's binding, if the row may show
/// it: the binding must be usable (`Asserted`/`Verified`), the
/// cgroup readable, and the row's triple one of the name's
/// establishing triples. The single naming predicate behind both
/// the row cells and the trailer count, so the two can never
/// disagree about which rows a name shows beside.
fn row_name<'n>(row: &ReportRow, names: &'n DisplayNames) -> Option<&'n str> {
    if !has_usable_binding(row) || row.context.cgroup == 0 {
        return None;
    }
    names.get_for_binding(row.context.cgroup, row.context.tgid, row.context.start_ns)
}

/// Primary workload associations for one row (container, pod, node — in
/// that deterministic order; the ancestor is row context and renders in
/// its own column), plus the resolved display name when the row's
/// binding is usable and established the carried name.
/// Empty means unknown: renders `unknown`, never blank and never a
/// fabricated host label. Rows whose binding is stale, ambiguous,
/// unresolved, unnamed, or established by another association render
/// their numeric identity exactly as before — the name is an
/// addition, never a replacement.
fn render_workload(row: &super::model::ReportRow, names: &DisplayNames) -> String {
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
    // Display names (v0.5.0 P2E) name only usable bindings, and
    // only beside rows of the establishing association (tier-2 P2E
    // finding 1): a stale, ambiguous, or unresolved row keeps
    // numeric identity even when the map carries its cgroup (a
    // BudgetDropped key shares the cgroup of a named sibling — the
    // status gate, not map membership, decides), as does a usable
    // same-cgroup row another chunk resolved without the name (the
    // binding gate, not the bare cgroup, decides). Cgroup 0 is
    // unreadable and never named. The name sanitizes like every
    // other human cell (controls render `?`) and debug-quotes
    // (embedded quotes, commas, and colons stay inside the quotes,
    // never forging a second cell).
    if let Some(name) = row_name(row, names) {
        cells.push(format!("name:{:?}", crate::sanitize_cell(name)));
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
    use kryprobe_core::workload::{METHOD_METADATA_FILE, WorkloadOrigin};

    const TEST_RUNTIME: &str = "docker://host-a";
    const TEST_RUNTIME_B: &str = "docker://host-b";
    const TEST_CID_A: &str = "70f16eb35cd4991d07a1545beb8522e7f3f59b6642aa2f2afecff68f2be2eb57";
    const TEST_CID_B: &str = "9c4d2f7a8b1e4a6c9d0f3b5a7c8e1d2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b1c3d";

    fn agreement_row(cgroup: u64, workload: Option<WorkloadIdentity>, calls: u64) -> ReportRow {
        ReportRow {
            context: ContextIdentity::new(7, cgroup, 1000, 1000, 150, ExecutionKind::Proc),
            calls,
            native: NativeIdentity::new(1, 2, 0, 1, "cbc(aes)", Some("cbc-aes-aesni")),
            evidence: workload.as_ref().map(|_| asserted_evidence()),
            workload,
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

    fn named_row(cgroup: u64, evidence: Option<AttributionEvidence>) -> ReportRow {
        let mut row = agreement_row(
            cgroup,
            Some(WorkloadIdentity::container(
                TEST_RUNTIME,
                TEST_CID_A,
                Some("life-a"),
            )),
            5,
        );
        row.evidence = evidence;
        row
    }

    fn asserted_evidence() -> AttributionEvidence {
        AttributionEvidence::asserted_metadata(
            Relationship::HookContext,
            METHOD_METADATA_FILE,
            None,
        )
    }

    fn stale_evidence() -> AttributionEvidence {
        AttributionEvidence::new(
            Relationship::HookContext,
            METHOD_METADATA_FILE,
            WorkloadOrigin::OperatorMetadataFile,
            AttributionStatus::Stale,
            None,
        )
    }

    fn names(pairs: &[(u64, &str)]) -> DisplayNames {
        let mut out = DisplayNames::from_entries(
            pairs
                .iter()
                .map(|(cgroup, name)| (*cgroup, (*name).to_string()))
                .collect(),
            0,
        )
        .expect("valid names");
        // Bound to the `agreement_row` triple (tgid 1000, start 150):
        // names render only beside establishing rows.
        for (cgroup, _) in pairs {
            out.bind_triple(*cgroup, 1000, 150);
        }
        out
    }

    const NAMED_WORKLOAD_CELL: &str = "container:docker://host-a:70f16eb35cd4991d07a1545beb8522e7f3f59b6642aa2f2afecff68f2be2eb57:\"life-a\",name:\"web-0\"";
    const PLAIN_WORKLOAD_CELL: &str = "container:docker://host-a:70f16eb35cd4991d07a1545beb8522e7f3f59b6642aa2f2afecff68f2be2eb57:\"life-a\"";

    /// The numbers of the stored format mean nothing to a reader.
    #[test]
    fn codes_render_as_the_words_of_the_other_reports() {
        assert_eq!(code_word(&FAMILY_WORDS, 1), "skcipher");
        assert_eq!(code_word(&FAMILY_WORDS, 6), "rng");
        assert_eq!(code_word(&OP_WORDS, 3), "encrypt");
        assert_eq!(code_word(&OP_WORDS, 11), "reset");
        assert_eq!(code_word(&RESULT_WORDS, 0), "ok");
        assert_eq!(code_word(&RESULT_WORDS, 3), "unobserved");
        assert_eq!(code_word(&CONTEXT_WORDS, 1), "kthread");
        // A newer code is shown as it is, not guessed.
        assert_eq!(code_word(&FAMILY_WORDS, 7), "7");
        assert_eq!(code_word(&OP_WORDS, 0), "0");
    }

    #[test]
    fn usable_row_shows_name_with_exact_bytes() {
        let report = agreement_report(
            GroupBy::None,
            vec![named_row(42, Some(asserted_evidence()))],
        );
        let text = report.render_text_with_names(&names(&[(42, "web-0")]));
        let row = format!(
            "7 42 1000 1000 150 proc 5 skcipher destroy ok kthread cbc(aes) cbc-aes-aesni {NAMED_WORKLOAD_CELL} asserted -\n"
        );
        assert!(text.contains(&row), "named row line:\n{text}");
    }

    #[test]
    fn bound_name_ignores_other_triple_same_cgroup() {
        // Tier-2 P2E finding 1: two usable rows share cgroup 42 but
        // only the first triple established the name — the second
        // row (another chunk's resolution) stays numeric. (Pre-fix
        // the cgroup-wide lookup named both rows.)
        let mut sibling = named_row(42, Some(asserted_evidence()));
        sibling.context.tgid = 2000;
        sibling.context.start_ns = 250;
        let report = agreement_report(
            GroupBy::None,
            vec![named_row(42, Some(asserted_evidence())), sibling],
        );
        let text = report.render_text_with_names(&names(&[(42, "web-0")]));
        let named = "7 42 1000 1000 150 proc 5 skcipher destroy ok kthread cbc(aes) cbc-aes-aesni";
        let plain = "7 42 2000 1000 250 proc 5 skcipher destroy ok kthread cbc(aes) cbc-aes-aesni";
        let named_line = text
            .lines()
            .find(|line| line.starts_with(named))
            .expect("establishing row renders");
        assert!(
            named_line.contains(NAMED_WORKLOAD_CELL),
            "establishing row named:\n{text}"
        );
        let plain_line = text
            .lines()
            .find(|line| line.starts_with(plain))
            .expect("sibling row renders");
        assert!(
            plain_line.contains(PLAIN_WORKLOAD_CELL),
            "sibling row numeric:\n{text}"
        );
        assert!(
            !plain_line.contains("name:"),
            "no name leaks to the sibling:\n{text}"
        );
    }

    #[test]
    fn stale_row_with_map_hit_stays_numeric() {
        // The status gate, not map membership, decides: a stale row
        // keeps its numeric identity even when the map carries its
        // cgroup (a BudgetDropped key shares the cgroup of a named
        // sibling).
        let report = agreement_report(GroupBy::None, vec![named_row(42, Some(stale_evidence()))]);
        let text = report.render_text_with_names(&names(&[(42, "web-0")]));
        let row = format!(
            "7 42 1000 1000 150 proc 5 skcipher destroy ok kthread cbc(aes) cbc-aes-aesni {PLAIN_WORKLOAD_CELL} stale -\n"
        );
        assert!(text.contains(&row), "stale row stays numeric:\n{text}");
        assert!(!text.contains("name:"), "no name cell anywhere:\n{text}");
    }

    /// A group total says that a container made those calls, which a
    /// stale binding does not establish: such calls count as unknown,
    /// like they do for a container selector.
    #[test]
    fn a_stale_binding_adds_nothing_to_a_container_total() {
        let report = agreement_report(
            GroupBy::Container,
            vec![
                named_row(42, Some(asserted_evidence())),
                named_row(43, Some(stale_evidence())),
            ],
        );
        let text = report.render_text();
        let groups = text.split_once("groups (").expect("group section").1;
        assert!(groups.contains(":\"life-a\" calls=5\n"), "{text}");
        assert!(groups.contains("unknown calls=5\n"), "{text}");
        assert!(
            text.contains(" stale -\n"),
            "the row keeps its mark:\n{text}"
        );
    }

    #[test]
    fn unresolved_row_with_map_hit_stays_numeric() {
        let report = agreement_report(GroupBy::None, vec![named_row(42, None)]);
        let text = report.render_text_with_names(&names(&[(42, "web-0")]));
        assert!(text.contains(PLAIN_WORKLOAD_CELL), "{text}");
        assert!(text.contains(" unresolved "), "{text}");
        assert!(!text.contains("name:"), "{text}");
    }

    #[test]
    fn cgroup_zero_never_named() {
        let report = agreement_report(GroupBy::None, vec![named_row(0, Some(asserted_evidence()))]);
        let text = report.render_text_with_names(&names(&[(0, "web-0")]));
        assert!(!text.contains("name:"), "{text}");
    }

    #[test]
    fn empty_names_render_byte_identical() {
        let report = agreement_report(
            GroupBy::Container,
            vec![
                named_row(42, Some(asserted_evidence())),
                named_row(43, Some(stale_evidence())),
                named_row(0, None),
            ],
        );
        assert_eq!(
            report.render_text_with_names(&DisplayNames::empty()),
            report.render_text()
        );
    }

    #[test]
    fn hostile_name_sanitizes_and_quotes_without_row_split() {
        let report = agreement_report(
            GroupBy::None,
            vec![named_row(42, Some(asserted_evidence()))],
        );
        let text = report.render_text_with_names(&names(&[(42, "a\"b,c\nd")]));
        // Controls sanitize to `?`, quotes escape inside the quotes:
        // the hostile name can neither split the row nor forge a cell.
        assert!(
            text.contains("name:\"a\\\"b,c?d\" asserted"),
            "quoted hostile name:\n{text}"
        );
        assert_eq!(
            text.lines()
                .filter(|line| line.contains("name:\"a\\\"b,c?d\""))
                .count(),
            1,
            "exactly one row line carries the name:\n{text}"
        );
    }

    #[test]
    fn shown_names_count_respects_row_cap() {
        // Tier-2 P2E finding 4: 65 retained names over 65 usable
        // rows — the table prints 64, so the shown count is 64
        // (the 65th is covered by the rows trailer, never counted
        // here). Reports that fit count every shown name.
        let rows: Vec<ReportRow> = (0..65u64)
            .map(|i| named_row(1000 + i, Some(asserted_evidence())))
            .collect();
        let report = agreement_report(GroupBy::None, rows);
        let mut bound = DisplayNames::from_entries(
            (0..65u64).map(|i| (1000 + i, format!("web-{i}"))).collect(),
            0,
        )
        .expect("valid names");
        for i in 0..65u64 {
            bound.bind_triple(1000 + i, 1000, 150);
        }
        assert_eq!(report.count_shown_names(&bound), 64);
        let text = report.render_text_with_names(&bound);
        assert!(
            text.contains("+1 more rows omitted"),
            "capped row covered by the rows trailer:\n{text}"
        );
        let small = agreement_report(
            GroupBy::None,
            vec![
                named_row(7, Some(asserted_evidence())),
                named_row(8, Some(asserted_evidence())),
            ],
        );
        assert_eq!(small.count_shown_names(&names(&[(7, "a"), (8, "b")])), 2);
    }

    #[test]
    fn group_lines_stay_numeric() {
        let report = agreement_report(
            GroupBy::Container,
            vec![named_row(42, Some(asserted_evidence()))],
        );
        let text = report.render_text_with_names(&names(&[(42, "web-0")]));
        assert!(text.contains(NAMED_WORKLOAD_CELL), "{text}");
        let groups = text
            .split("groups (")
            .nth(1)
            .expect("groups section renders");
        assert!(
            !groups.contains("name:"),
            "group lines never name bindings:\n{text}"
        );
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
