// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure snapshot resolution (Stage 2A contract): captured request keys +
//! a validated metadata snapshot in, a bound snapshot response out.
//!
//! Pure by construction: no OS reads, no I/O, no ambient clocks, no
//! current-host queries. Replay after workloads disappear uses exactly
//! this entry point over captured bytes.

use super::{
    AttributionEvidence, AttributionStatus, ChunkInfo, MAX_SNAPSHOT_RESPONSE_BYTES,
    MAX_STRING_FIELD_BYTES, METHOD_METADATA_FILE, MetadataSnapshot, MetadataUnavailable,
    Relationship, ResolvedAssociation, ResponseStatus, SnapshotCounters, SnapshotErrorCode,
    SnapshotInterval, SnapshotKey, SnapshotKeyDetail, SnapshotKeyError, SnapshotRequest,
    SnapshotResponse, ValidityInterval, WorkloadIdentity, WorkloadOrigin,
};
use std::collections::{BTreeMap, BTreeSet};

/// Resolve one snapshot request against one metadata snapshot.
///
/// Rules (frozen, Stage 2A contract):
///
/// - The request and snapshot validate first; malformed input refuses
///   typed before any association is produced.
/// - Kernel binding is exact: a key is servable only when the snapshot
///   kernel is `Known` and equals the key's `kernel_scope`. Mismatch
///   yields [`SnapshotErrorCode::KernelMismatch`]; unknown snapshot
///   kernel yields [`SnapshotErrorCode::UnknownKernel`]. Either way the
///   key is refused — never served under a foreign kernel.
/// - Cgroup matching is exact `u64` equality against entry `cgroup_id`,
///   except cgroup 0 (unreadable): a zero key never resolves, whatever
///   the file claims. Zero matches yield `Unresolved`; two or more
///   yield `Ambiguous` (counts stay split, never merged).
/// - A single match with no established identity stays `Unresolved`
///   (observation coherence: usable statuses require an identity).
/// - A single match whose binding is explicitly `Stale` stays `Stale`
///   (reported with its identity, counted as unusable).
/// - Otherwise the binding asserts only when its validity interval
///   COVERS the request's capture interval: uncovered counts stay
///   unknown (`Stale` when a validity window exists but does not
///   cover, `Unresolved` when none does), never `Asserted`. An absent
///   capture interval or an absent validity window cannot establish
///   coverage. The pure path never corroborates: `Verified` is
///   unreachable here by construction.
/// - Associations keep request order. The response fits
///   [`MAX_SNAPSHOT_RESPONSE_BYTES`]: tail associations convert to
///   `BudgetExceeded` errors (status `Truncated`) until it fits; if even
///   the all-errors response cannot fit, resolution refuses with
///   [`MetadataUnavailable::BudgetExceeded`].
pub fn resolve(
    request: &SnapshotRequest,
    snapshot: &MetadataSnapshot,
) -> Result<SnapshotResponse, MetadataUnavailable> {
    request.validate()?;
    snapshot.validate()?;
    let mut associations = Vec::with_capacity(request.keys.len());
    let mut errors = Vec::new();
    for key in &request.keys {
        match resolve_one_key(key, snapshot, request.capture_interval.as_ref()) {
            Ok(assoc) => associations.push(assoc),
            Err(error) => errors.push(error),
        }
    }
    let mut response = SnapshotResponse {
        session_id: request.session_id.clone(),
        kernel_identity: snapshot.kernel_identity.clone(),
        associations,
        errors,
        status: ResponseStatus::Complete,
        chunk: ChunkInfo::single(),
        counters: SnapshotCounters {
            resolved: 0,
            unresolved: 0,
            refused: 0,
        },
    };
    truncate_to_budget(&mut response)?;
    response.validate()?;
    Ok(response)
}

/// Whether a binding validity window covers the counted capture
/// interval: both must exist, and the validity must contain the whole
/// capture. Overlap alone does not establish applicability to every call
/// in the aggregate.
fn validity_covers_capture(
    capture: Option<&SnapshotInterval>,
    validity: Option<&ValidityInterval>,
) -> bool {
    match (capture, validity) {
        (Some(capture), Some(validity)) => {
            validity.start_ns <= capture.start_ns && capture.end_ns <= validity.end_ns
        }
        _ => false,
    }
}

/// Resolve one key: kernel gate first, then cgroup match, then identity,
/// staleness, and capture coverage.
fn resolve_one_key(
    key: &SnapshotKey,
    snapshot: &MetadataSnapshot,
    capture: Option<&SnapshotInterval>,
) -> Result<ResolvedAssociation, SnapshotKeyError> {
    if !snapshot.kernel_identity.matches_scope(&key.kernel_scope) {
        let (code, detail) = match &snapshot.kernel_identity {
            super::KernelIdentity::Known(_) => (
                SnapshotErrorCode::KernelMismatch,
                SnapshotKeyDetail::KernelDiffers,
            ),
            super::KernelIdentity::Unknown => (
                SnapshotErrorCode::UnknownKernel,
                SnapshotKeyDetail::KernelUnknown,
            ),
        };
        return Err(SnapshotKeyError {
            key: key.clone(),
            code,
            detail,
        });
    }
    // Cgroup 0 is unreadable: the unknown-cgroup population never
    // resolves, whatever the file claims for id 0.
    if key.cgroup == 0 {
        return Ok(ResolvedAssociation {
            key: key.clone(),
            identity: WorkloadIdentity::none(),
            evidence: AttributionEvidence::unresolved(Relationship::HookContext),
        });
    }
    let mut matches = snapshot
        .entries
        .iter()
        .filter(|entry| entry.cgroup_id == Some(key.cgroup));
    // All entries were validated before lookup. One match must exhaust the
    // iterator; a second matching entry proves ambiguity immediately.
    match (matches.next(), matches.next()) {
        (None, _) => Ok(ResolvedAssociation {
            key: key.clone(),
            identity: WorkloadIdentity::none(),
            evidence: AttributionEvidence::unresolved(Relationship::HookContext),
        }),
        (Some(entry), None) => {
            let identity = WorkloadIdentity {
                container: entry.container.clone(),
                pod: entry.pod.clone(),
                cluster: entry.cluster.clone(),
                node: entry.node.clone(),
                ancestor_container: entry.ancestor_container.clone(),
            };
            // Observation coherence: a usable status requires an
            // established identity.
            if !identity.is_resolved() {
                return Ok(ResolvedAssociation {
                    key: key.clone(),
                    identity: WorkloadIdentity::none(),
                    evidence: AttributionEvidence::unresolved(Relationship::HookContext),
                });
            }
            // An explicitly stale binding stays stale.
            if entry.binding.status == AttributionStatus::Stale {
                return Ok(ResolvedAssociation {
                    key: key.clone(),
                    identity,
                    evidence: AttributionEvidence::new(
                        Relationship::HookContext,
                        &entry.binding.method,
                        WorkloadOrigin::OperatorMetadataFile,
                        AttributionStatus::Stale,
                        entry.binding.validity,
                    ),
                });
            }
            // Assertion requires capture coverage; uncovered counts stay
            // unknown, never asserted.
            if validity_covers_capture(capture, entry.binding.validity.as_ref()) {
                return Ok(ResolvedAssociation {
                    key: key.clone(),
                    identity,
                    evidence: AttributionEvidence::asserted_metadata(
                        Relationship::HookContext,
                        &entry.binding.method,
                        entry.binding.validity,
                    ),
                });
            }
            if entry.binding.validity.is_some() {
                return Ok(ResolvedAssociation {
                    key: key.clone(),
                    identity,
                    evidence: AttributionEvidence::new(
                        Relationship::HookContext,
                        &entry.binding.method,
                        WorkloadOrigin::OperatorMetadataFile,
                        AttributionStatus::Stale,
                        entry.binding.validity,
                    ),
                });
            }
            Ok(ResolvedAssociation {
                key: key.clone(),
                identity: WorkloadIdentity::none(),
                evidence: AttributionEvidence::unresolved(Relationship::HookContext),
            })
        }
        (Some(_), Some(_)) => Ok(ResolvedAssociation {
            key: key.clone(),
            identity: WorkloadIdentity::none(),
            evidence: AttributionEvidence::new(
                Relationship::HookContext,
                METHOD_METADATA_FILE,
                WorkloadOrigin::OperatorMetadataFile,
                AttributionStatus::Ambiguous,
                None,
            ),
        }),
    }
}

/// Recompute exact counters over the current associations/errors.
fn recount(response: &mut SnapshotResponse) {
    let mut resolved: u64 = 0;
    let mut unresolved: u64 = 0;
    for assoc in &response.associations {
        match assoc.evidence.status {
            AttributionStatus::Verified | AttributionStatus::Asserted => resolved += 1,
            AttributionStatus::Unresolved
            | AttributionStatus::Ambiguous
            | AttributionStatus::Stale
            | AttributionStatus::Unsupported => unresolved += 1,
        }
    }
    response.counters = SnapshotCounters {
        resolved,
        unresolved,
        refused: response.errors.len() as u64,
    };
}

/// Convert request-order tail associations into budget errors until the
/// response fits the byte budget. Refuses when even the all-errors
/// response cannot fit.
///
/// The compact JSON representation is additive. On each tail conversion,
/// only one association, one refusal, the two array delimiters between
/// elements, the status and the counters can change. Serialize those actual
/// values (not an estimate) and keep the first candidate that fits. This
/// makes no monotonicity assumption and preserves the exact order of errors.
/// Sizing work is linear in initial bytes plus converted-row bytes, instead
/// of serializing the entire response for every removed row.
pub fn truncate_to_budget(response: &mut SnapshotResponse) -> Result<(), MetadataUnavailable> {
    use super::snapshot::wire_len;
    recount(response);
    let mut bytes = response.encoded_len()?;
    while bytes > MAX_SNAPSHOT_RESPONSE_BYTES {
        let Some(dropped) = response.associations.pop() else {
            return Err(MetadataUnavailable::BudgetExceeded);
        };
        // Before removing the last row, its preceding comma existed exactly
        // when there is still another association left in the array.
        let old_row = wire_len(&dropped)? + usize::from(!response.associations.is_empty());
        let old_header = wire_len(&(&response.status, &response.counters))?;
        match dropped.evidence.status {
            AttributionStatus::Verified | AttributionStatus::Asserted => {
                response.counters.resolved -= 1
            }
            AttributionStatus::Unresolved
            | AttributionStatus::Ambiguous
            | AttributionStatus::Stale
            | AttributionStatus::Unsupported => response.counters.unresolved -= 1,
        }
        let error = SnapshotKeyError {
            key: dropped.key,
            code: SnapshotErrorCode::BudgetExceeded,
            detail: SnapshotKeyDetail::BudgetDropped,
        };
        let new_row = wire_len(&error)? + usize::from(!response.errors.is_empty());
        response.errors.push(error);
        response.counters.refused += 1;
        response.status = ResponseStatus::Truncated;
        let new_header = wire_len(&(&response.status, &response.counters))?;
        // Tuple punctuation in the two header measurements is identical.
        bytes = bytes
            .checked_sub(old_row)
            .and_then(|n| n.checked_add(new_row))
            .and_then(|n| n.checked_add(new_header))
            .and_then(|n| n.checked_sub(old_header))
            .ok_or(MetadataUnavailable::ParseFailed)?;
    }
    Ok(())
}

/// Resolved container display names for one served snapshot (v0.5.0
/// P2E): the cgroup-keyed `display_name` bindings a response
/// established, plus the exact count of eligible names withheld from
/// the transport record. Display-only: names never participate in
/// identity, selection, or grouping — rows without a name render
/// their numeric cgroup/container identity, exactly as before.
///
/// The resolver's string bound applies end to end: every name is
/// 1..=[`MAX_STRING_FIELD_BYTES`] bytes (validated at construction),
/// and the transport line packs names only while they fit its byte
/// budget — withheld names count in [`DisplayNames::omitted`], never
/// silently dropped, never truncated into a shorter name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayNames {
    /// Eligible names by captured cgroup id (cgroup order).
    names: BTreeMap<u64, String>,
    /// Eligible names withheld (transport budget or merge conflict):
    /// the honest truncation marker — rows for withheld names render
    /// numeric, never a guess.
    omitted: u64,
    /// Cgroups whose name conflicted mid-merge (tier-1 P2E finding 2):
    /// sticky — a later chunk can never re-insert a name for a
    /// withheld cgroup, so conflicting evidence stays a refusal even
    /// when metadata mutates between chunk serves. Never serialized
    /// (the transport line carries names + omitted only).
    withheld: BTreeSet<u64>,
    /// Establishing triples per cgroup (tier-2 P2E finding 1): the
    /// (cgroup, tgid, start_ns) associations whose response
    /// established this cgroup's name. Resolutions are triple-keyed
    /// while names arrive cgroup-keyed, and chunks serve independent
    /// snapshots — a name renders ONLY beside rows of its
    /// establishing triples, never beside a same-cgroup row another
    /// chunk resolved differently. Never serialized (the transport
    /// line carries names + omitted only; the launcher re-binds each
    /// record to its own response on receipt).
    established: BTreeMap<u64, BTreeSet<(u64, u32, u64)>>,
}

impl DisplayNames {
    /// No names, nothing withheld (renders byte-identical to today).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build from parsed entries: every name must be non-empty (an
    /// empty name would render blank) and within
    /// [`MAX_STRING_FIELD_BYTES`]. Anything else refuses typed —
    /// the launcher maps that to unavailable names, never a refusal.
    /// The value is UNBOUND (no establishing triples): the launcher
    /// binds each parsed record to its own response before it can
    /// name any row.
    pub fn from_entries(
        entries: BTreeMap<u64, String>,
        omitted: u64,
    ) -> Result<Self, MetadataUnavailable> {
        for name in entries.values() {
            if name.is_empty() {
                return Err(MetadataUnavailable::ParseFailed);
            }
            if name.len() > MAX_STRING_FIELD_BYTES {
                return Err(MetadataUnavailable::BudgetExceeded);
            }
        }
        Ok(Self {
            names: entries,
            omitted,
            withheld: BTreeSet::new(),
            established: BTreeMap::new(),
        })
    }

    /// Merge one chunk's names into this aggregate: disjoint entries
    /// union, same-cgroup same-name dedupes, and a same-cgroup
    /// DIFFERENT name (metadata changed between chunk serves) drops
    /// the cgroup's name — conflicting evidence is never a guess —
    /// counting it withheld. The drop is STICKY: a later chunk can
    /// never re-insert a name for a withheld cgroup (a re-offered
    /// name is skipped, already counted). Establishing triples
    /// union on agreement (each chunk names only its own rows) and
    /// clear on conflict. Omitted counts sum (saturating; real sums
    /// stay at most the served key count).
    pub fn merge(&mut self, other: Self) {
        self.omitted = self.omitted.saturating_add(other.omitted);
        for (cgroup, name) in other.names {
            if self.withheld.contains(&cgroup) {
                continue;
            }
            match self.names.get(&cgroup) {
                None => {
                    self.names.insert(cgroup, name);
                    if let Some(triples) = other.established.get(&cgroup) {
                        self.established.insert(cgroup, triples.clone());
                    }
                }
                Some(known) if known == &name => {
                    if let Some(triples) = other.established.get(&cgroup) {
                        self.established
                            .entry(cgroup)
                            .or_default()
                            .extend(triples.iter().copied());
                    }
                }
                Some(_) => {
                    self.names.remove(&cgroup);
                    self.established.remove(&cgroup);
                    self.withheld.insert(cgroup);
                    self.omitted = self.omitted.saturating_add(1);
                }
            }
        }
        self.withheld.extend(other.withheld);
    }

    /// Bind this record to the response that carried it: entries
    /// without a usable association in THAT response (usable status,
    /// established identity, readable cgroup) are dropped — a name
    /// with no usable association is ineligible, never rendered —
    /// and each surviving entry records its establishing triples.
    /// When binding empties every entry, the withheld count resets
    /// to zero as well: `omitted` counts eligible-but-withheld names
    /// (established by THIS response, dropped only by the transport
    /// budget — see [`display_names_for`] + [`to_record_line`](Self::to_record_line)),
    /// and binding just proved this record established nothing, so a
    /// positive withheld-eligible count is impossible (tier-2 P2E
    /// fix2 finding 3'). The launcher applies this on receipt,
    /// before any merge.
    pub fn bind_to_response(&mut self, response: &SnapshotResponse) {
        let mut usable: BTreeMap<u64, BTreeSet<(u64, u32, u64)>> = BTreeMap::new();
        for assoc in &response.associations {
            if !matches!(
                assoc.evidence.status,
                AttributionStatus::Verified | AttributionStatus::Asserted
            ) {
                continue;
            }
            if !assoc.identity.is_resolved() {
                continue;
            }
            if assoc.key.cgroup == 0 {
                continue;
            }
            usable.entry(assoc.key.cgroup).or_default().insert((
                assoc.key.cgroup,
                assoc.key.tgid,
                assoc.key.start_ns,
            ));
        }
        self.names.retain(|cgroup, _| usable.contains_key(cgroup));
        if self.names.is_empty() {
            self.omitted = 0;
        }
        let mut established = BTreeMap::new();
        for cgroup in self.names.keys() {
            if let Some(triples) = usable.get(cgroup) {
                established.insert(*cgroup, triples.clone());
            }
        }
        self.established = established;
    }

    /// Record one establishing triple for a carried name: the
    /// single-triple form of [`bind_to_response`](Self::bind_to_response)
    /// for tests and fixtures that hand-build values outside the
    /// serve path (the serve path always binds from the response).
    pub fn bind_triple(&mut self, cgroup: u64, tgid: u32, start_ns: u64) {
        self.established
            .entry(cgroup)
            .or_default()
            .insert((cgroup, tgid, start_ns));
    }

    /// The eligible name for one captured cgroup, if any: raw map
    /// membership, for parsing and merge tests — NOT render
    /// eligibility (rendering additionally requires the row's triple
    /// to be an establishing one; see
    /// [`get_for_binding`](Self::get_for_binding)).
    #[must_use]
    pub fn get(&self, cgroup: u64) -> Option<&str> {
        self.names.get(&cgroup).map(String::as_str)
    }

    /// The eligible name for one row's binding, if that binding
    /// established it: the entry must exist AND the row's
    /// (cgroup, tgid, start_ns) triple must be one of its
    /// establishing triples. Unbound values (no recorded triples)
    /// name nothing — strict, never a cgroup-wide guess.
    #[must_use]
    pub fn get_for_binding(&self, cgroup: u64, tgid: u32, start_ns: u64) -> Option<&str> {
        let name = self.names.get(&cgroup)?;
        if self
            .established
            .get(&cgroup)
            .is_some_and(|triples| triples.contains(&(cgroup, tgid, start_ns)))
        {
            Some(name.as_str())
        } else {
            None
        }
    }

    /// Count of eligible names carried.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether no eligible name is carried.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Eligible names withheld from this value.
    #[must_use]
    pub fn omitted(&self) -> u64 {
        self.omitted
    }

    /// Pack these names into one
    /// `{"display_names":{...},"omitted":N}` transport line of at most
    /// `budget` bytes: entries take in cgroup order while the full
    /// line (skeleton plus the final omitted spillover digits) fits,
    /// and dropped entries count in the line's `omitted` — the
    /// truncation marker stays exact. `None` when there is nothing to
    /// say (no names, nothing withheld): the helper then emits no
    /// record at all. Callers pass a budget that fits the record
    /// skeleton (tens of bytes — the helper passes 32 KiB); smaller
    /// budgets still yield a well-formed line that may exceed them.
    #[must_use]
    pub fn to_record_line(&self, budget: usize) -> Option<String> {
        if self.names.is_empty() && self.omitted == 0 {
            return None;
        }
        let mut fragments: Vec<String> = Vec::with_capacity(self.names.len());
        for (cgroup, name) in &self.names {
            let key = serde_json::to_string(&cgroup.to_string()).expect("u64 key serializes");
            let value = serde_json::to_string(name).expect("validated name serializes");
            fragments.push(format!("{key}:{value}"));
        }
        let mut prefix: Vec<usize> = Vec::with_capacity(fragments.len() + 1);
        prefix.push(0);
        for fragment in &fragments {
            prefix.push(prefix.last().expect("seeded") + fragment.len());
        }
        let mut take = fragments.len();
        loop {
            let withheld = self.omitted.saturating_add((fragments.len() - take) as u64);
            let mut size = format!("{{\"display_names\":{{}},\"omitted\":{withheld}}}").len();
            if take > 0 {
                size += prefix[take] + (take - 1);
            }
            if size <= budget || take == 0 {
                let body = fragments[..take].join(",");
                let line = format!("{{\"display_names\":{{{body}}},\"omitted\":{withheld}}}");
                // A below-skeleton budget yields a well-formed but
                // over-budget line by design (see the doc above) —
                // assert fit only where the loop guarantees it.
                debug_assert!(
                    take == 0 || line.len() <= budget,
                    "packed line fits its budget"
                );
                return Some(line);
            }
            take -= 1;
        }
    }
}

/// Derive the display names one response established (v0.5.0 P2E):
/// the cgroup-keyed `display_name` view over a paired
/// request/snapshot/response triple. Eligibility replays the frozen
/// [`resolve`] rules per association — usable status
/// (`Asserted`/`Verified`, the same pair that counts as attributed),
/// established identity, readable cgroup, exactly one metadata entry
/// claiming the cgroup, and a non-empty `display_name` on that
/// entry. Missing, stale, rejected, ambiguous, unresolved, or
/// unsupported bindings — and empty names — yield no name: those
/// rows keep numeric cgroup/container identity, never blank, never a
/// guess.
///
/// The request, snapshot, and response validate first, and the
/// response must answer the request ([`bind_response_to_request`]):
/// a mismatched triple refuses typed instead of naming foreign
/// keys. Derivation failure is data, never an error — callers skip
/// the names record and serve/render numeric. The returned value is
/// unbound (the transport line carries names + omitted only); the
/// launcher binds each received record to its own response.
pub fn display_names_for(
    request: &SnapshotRequest,
    snapshot: &MetadataSnapshot,
    response: &SnapshotResponse,
) -> Result<DisplayNames, MetadataUnavailable> {
    request.validate()?;
    snapshot.validate()?;
    response.validate()?;
    bind_response_to_request(request, response).map_err(|_| MetadataUnavailable::HelperRefused)?;
    let mut names = BTreeMap::new();
    for assoc in &response.associations {
        if !matches!(
            assoc.evidence.status,
            AttributionStatus::Verified | AttributionStatus::Asserted
        ) {
            continue;
        }
        if !assoc.identity.is_resolved() {
            continue;
        }
        // Cgroup 0 is unreadable: the unknown-cgroup population is
        // never named, whatever the file claims for id 0.
        if assoc.key.cgroup == 0 {
            continue;
        }
        let mut matches = snapshot
            .entries
            .iter()
            .filter(|entry| entry.cgroup_id == Some(assoc.key.cgroup));
        let (Some(entry), None) = (matches.next(), matches.next()) else {
            continue;
        };
        let Some(name) = entry.display_name.as_deref() else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        names.insert(assoc.key.cgroup, name.to_string());
    }
    Ok(DisplayNames {
        names,
        omitted: 0,
        withheld: BTreeSet::new(),
        established: BTreeMap::new(),
    })
}

/// Verify that a response answers a request: session equality, kernel
/// scope agreement (every served association answers a key inside the
/// response kernel scope; only typed kernel refusals may come from a
/// foreign kernel), temporal agreement (every Asserted/Verified
/// association's validity covers the request capture interval),
/// chunk validity, every association/error key drawn from (and
/// covering, for single-chunk responses) the request keys exactly once,
/// and a valid response value. Refusals name the rule, never input bytes.
pub fn bind_response_to_request(
    request: &SnapshotRequest,
    response: &SnapshotResponse,
) -> Result<(), String> {
    request
        .validate()
        .map_err(|e| format!("binding requires a valid request: {e:?}"))?;
    response
        .validate()
        .map_err(|e| format!("binding requires a valid response: {e:?}"))?;
    if response.session_id != request.session_id {
        return Err("response session does not match request session".to_string());
    }
    for assoc in &response.associations {
        if !response
            .kernel_identity
            .matches_scope(&assoc.key.kernel_scope)
        {
            return Err(
                "response association answers a key outside the response kernel scope".to_string(),
            );
        }
        // Receiving-boundary temporal validation (R3): an Asserted or
        // Verified association applies its counts only when its validity
        // window covers the request's counted capture interval — the same
        // coverage rule the resolver enforces when producing replies.
        // Stale and weaker statuses assert nothing about the counted
        // interval, so they carry no temporal requirement here.
        if matches!(
            assoc.evidence.status,
            AttributionStatus::Asserted | AttributionStatus::Verified
        ) && !validity_covers_capture(
            request.capture_interval.as_ref(),
            assoc.evidence.validity.as_ref(),
        ) {
            return Err(
                "response association validity does not cover the request capture interval"
                    .to_string(),
            );
        }
    }
    for error in &response.errors {
        let kernel_refusal = matches!(
            error.code,
            SnapshotErrorCode::KernelMismatch | SnapshotErrorCode::UnknownKernel
        );
        if !kernel_refusal
            && !response
                .kernel_identity
                .matches_scope(&error.key.kernel_scope)
        {
            return Err(
                "response error answers a key outside the response kernel scope".to_string(),
            );
        }
    }
    let mut seen: Vec<&SnapshotKey> = Vec::new();
    for assoc in &response.associations {
        check_key_membership(request, &assoc.key, &mut seen, "association")?;
    }
    for error in &response.errors {
        check_key_membership(request, &error.key, &mut seen, "error")?;
    }
    if response.chunk.total == 1 && seen.len() != request.keys.len() {
        return Err("single-chunk response must cover every request key exactly once".to_string());
    }
    Ok(())
}

/// One membership + duplication check for a bound key.
fn check_key_membership<'k>(
    request: &SnapshotRequest,
    key: &'k SnapshotKey,
    seen: &mut Vec<&'k SnapshotKey>,
    role: &str,
) -> Result<(), String> {
    if !request.keys.contains(key) {
        return Err(format!("response {role} answers no request key"));
    }
    if seen.contains(&key) {
        return Err(format!("request key answered twice by response {role}s"));
    }
    seen.push(key);
    Ok(())
}

/// Whether chunk `indices` form exactly one complete sequence for
/// `total` chunks: every index in `0..total` present exactly once.
#[must_use]
pub fn chunk_sequence_complete(total: u32, indices: &[u32]) -> bool {
    if total == 0 || indices.len() != total as usize {
        return false;
    }
    let mut sorted = indices.to_vec();
    sorted.sort_unstable();
    sorted.iter().enumerate().all(|(i, v)| *v == i as u32)
}

#[cfg(test)]
mod tests {
    use super::super::{MetadataEntry, SnapshotInterval};
    use super::*;

    const SESSION: &str = "0123456789abcdef0123456789abcdef";

    fn key(cgroup: u64) -> SnapshotKey {
        SnapshotKey {
            kernel_scope: "kernel-A".to_string(),
            cgroup,
            tgid: 1000,
            start_ns: 555,
        }
    }

    fn snapshot() -> MetadataSnapshot {
        MetadataSnapshot {
            collector: "test".to_string(),
            snapshot_interval: SnapshotInterval {
                start_ns: 1000,
                end_ns: 2000,
            },
            kernel_identity: super::super::KernelIdentity::Known("kernel-A".to_string()),
            entries: Vec::new(),
        }
    }

    fn named_entry(cgroup: u64, name: Option<&str>) -> MetadataEntry {
        MetadataEntry {
            container: Some(super::super::ContainerRef {
                runtime: "docker://host-a".to_string(),
                id: "70f16eb35cd4991d07a1545beb8522e7f3f59b6642aa2f2afecff68f2be2eb57".to_string(),
                lifetime: Some("life-a".to_string()),
            }),
            pod: None,
            cluster: None,
            node: None,
            ancestor_container: None,
            display_name: name.map(str::to_string),
            cgroup_id: Some(cgroup),
            binding: super::super::BindingProvenance {
                method: METHOD_METADATA_FILE.to_string(),
                source: WorkloadOrigin::OperatorMetadataFile,
                status: AttributionStatus::Asserted,
                validity: Some(ValidityInterval::monotonic(100, 1000)),
            },
        }
    }

    fn covered_request(cgroups: &[u64]) -> SnapshotRequest {
        SnapshotRequest {
            session_id: SESSION.to_string(),
            keys: cgroups.iter().map(|cgroup| key(*cgroup)).collect(),
            capture_interval: Some(SnapshotInterval {
                start_ns: 200,
                end_ns: 800,
            }),
        }
    }

    fn names_for(request: &SnapshotRequest, snapshot: &MetadataSnapshot) -> DisplayNames {
        let response = resolve(request, snapshot).expect("resolves");
        display_names_for(request, snapshot, &response).expect("derives")
    }

    #[test]
    fn chunk_completeness_is_exact() {
        assert!(chunk_sequence_complete(1, &[0]));
        assert!(chunk_sequence_complete(2, &[1, 0]));
        assert!(!chunk_sequence_complete(0, &[]));
        assert!(!chunk_sequence_complete(2, &[0]));
        assert!(!chunk_sequence_complete(2, &[0, 0, 1]));
        assert!(!chunk_sequence_complete(2, &[0, 2]));
    }

    #[test]
    fn duplicate_answers_refuse_binding() {
        let request = SnapshotRequest {
            session_id: SESSION.to_string(),
            keys: vec![key(1)],
            capture_interval: None,
        };
        let response = resolve(&request, &snapshot()).expect("resolves");
        assert!(bind_response_to_request(&request, &response).is_ok());
        let mut doubled = response.clone();
        doubled.associations.push(doubled.associations[0].clone());
        doubled.counters.unresolved += 1;
        assert!(bind_response_to_request(&request, &doubled).is_err());
    }

    #[test]
    fn key_in_both_association_and_error_refuses() {
        let request = SnapshotRequest {
            session_id: SESSION.to_string(),
            keys: vec![key(1)],
            capture_interval: None,
        };
        let mut response = resolve(&request, &snapshot()).expect("resolves");
        response.errors.push(SnapshotKeyError {
            key: key(1),
            code: SnapshotErrorCode::Unsupported,
            detail: SnapshotKeyDetail::UnsupportedKey,
        });
        response.counters.refused += 1;
        assert!(bind_response_to_request(&request, &response).is_err());
    }

    #[test]
    fn unresolved_cgroup_zero_stays_unknown() {
        let mut zero = key(0);
        zero.cgroup = 0;
        let request = SnapshotRequest {
            session_id: SESSION.to_string(),
            keys: vec![zero],
            capture_interval: None,
        };
        let mut snap = snapshot();
        snap.entries.push(MetadataEntry {
            container: None,
            pod: None,
            cluster: None,
            node: None,
            ancestor_container: None,
            display_name: None,
            cgroup_id: Some(0),
            binding: super::super::BindingProvenance {
                method: METHOD_METADATA_FILE.to_string(),
                source: WorkloadOrigin::OperatorMetadataFile,
                status: AttributionStatus::Asserted,
                validity: None,
            },
        });
        // Cgroup 0 is unreadable: a file claiming cgroup 0 never yields
        // an asserted association — the unknown-cgroup population stays
        // unknown with no identity, counted unresolved.
        let response = resolve(&request, &snap).expect("resolves");
        assert_eq!(response.associations.len(), 1);
        assert_eq!(
            response.associations[0].evidence.status,
            AttributionStatus::Unresolved
        );
        assert!(!response.associations[0].identity.is_resolved());
        assert_eq!(response.counters.resolved, 0);
        assert_eq!(response.counters.unresolved, 1);
    }

    #[test]
    fn valid_asserted_binding_yields_name() {
        let request = covered_request(&[42]);
        let mut snap = snapshot();
        snap.entries.push(named_entry(42, Some("web-0")));
        let names = names_for(&request, &snap);
        assert_eq!(names.get(42), Some("web-0"));
        assert_eq!(names.len(), 1);
        assert_eq!(names.omitted(), 0);
        assert!(names.get(43).is_none());
    }

    #[test]
    fn missing_binding_yields_no_name() {
        let request = covered_request(&[42]);
        let names = names_for(&request, &snapshot());
        assert!(names.is_empty());
        assert_eq!(names.omitted(), 0);
    }

    #[test]
    fn explicit_stale_keeps_identity_but_no_name() {
        let request = covered_request(&[42]);
        let mut snap = snapshot();
        let mut entry = named_entry(42, Some("web-0"));
        entry.binding.status = AttributionStatus::Stale;
        snap.entries.push(entry);
        let response = resolve(&request, &snap).expect("resolves");
        assert_eq!(
            response.associations[0].evidence.status,
            AttributionStatus::Stale
        );
        assert!(response.associations[0].identity.is_resolved());
        let names = display_names_for(&request, &snap, &response).expect("derives");
        assert!(names.is_empty(), "stale bindings stay numeric");
    }

    #[test]
    fn uncovered_validity_is_stale_without_name() {
        let request = covered_request(&[42]);
        let mut snap = snapshot();
        let mut entry = named_entry(42, Some("web-0"));
        entry.binding.validity = Some(ValidityInterval::monotonic(1, 10));
        snap.entries.push(entry);
        let response = resolve(&request, &snap).expect("resolves");
        assert_eq!(
            response.associations[0].evidence.status,
            AttributionStatus::Stale
        );
        assert!(names_for(&request, &snap).is_empty());
    }

    #[test]
    fn ambiguity_yields_no_name() {
        let request = covered_request(&[42]);
        let mut snap = snapshot();
        snap.entries.push(named_entry(42, Some("web-0")));
        snap.entries.push(named_entry(42, Some("web-1")));
        let response = resolve(&request, &snap).expect("resolves");
        assert_eq!(
            response.associations[0].evidence.status,
            AttributionStatus::Ambiguous
        );
        assert!(names_for(&request, &snap).is_empty());
    }

    #[test]
    fn cgroup_zero_never_named() {
        let request = covered_request(&[0]);
        let mut snap = snapshot();
        snap.entries.push(named_entry(0, Some("web-0")));
        assert!(names_for(&request, &snap).is_empty());
    }

    #[test]
    fn empty_display_name_yields_no_name() {
        // An empty name would render blank: the binding asserts (the
        // identity resolves) but no name derives — numeric, never blank.
        let request = covered_request(&[42]);
        let mut snap = snapshot();
        snap.entries.push(named_entry(42, Some("")));
        let response = resolve(&request, &snap).expect("resolves");
        assert_eq!(
            response.associations[0].evidence.status,
            AttributionStatus::Asserted
        );
        assert!(names_for(&request, &snap).is_empty());
    }

    #[test]
    fn identity_less_match_unresolved_without_name() {
        // A name without an established identity stays unresolved
        // (observation coherence) and unnamed — never a guess.
        let request = covered_request(&[42]);
        let mut snap = snapshot();
        let mut entry = named_entry(42, Some("web-0"));
        entry.container = None;
        snap.entries.push(entry);
        let response = resolve(&request, &snap).expect("resolves");
        assert_eq!(
            response.associations[0].evidence.status,
            AttributionStatus::Unresolved
        );
        assert!(names_for(&request, &snap).is_empty());
    }

    #[test]
    fn kernel_mismatch_key_yields_no_name() {
        let mut foreign = key(42);
        foreign.kernel_scope = "kernel-B".to_string();
        let request = SnapshotRequest {
            session_id: SESSION.to_string(),
            keys: vec![foreign],
            capture_interval: Some(SnapshotInterval {
                start_ns: 200,
                end_ns: 800,
            }),
        };
        let mut snap = snapshot();
        snap.entries.push(named_entry(42, Some("web-0")));
        let response = resolve(&request, &snap).expect("resolves");
        assert!(response.associations.is_empty());
        assert_eq!(response.errors.len(), 1);
        assert!(names_for(&request, &snap).is_empty());
    }

    #[test]
    fn mismatched_response_refuses() {
        let request = covered_request(&[42]);
        let mut snap = snapshot();
        snap.entries.push(named_entry(42, Some("web-0")));
        let response = resolve(&request, &snap).expect("resolves");
        let mut foreign = covered_request(&[42]);
        foreign.session_id = "abcdefabcdefabcdefabcdefabcdefab".to_string();
        assert_eq!(
            display_names_for(&foreign, &snap, &response),
            Err(MetadataUnavailable::HelperRefused)
        );
    }

    #[test]
    fn record_line_packs_exact_bytes() {
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(42u64, "web-0".to_string());
        entries.insert(7u64, "db".to_string());
        let names = DisplayNames::from_entries(entries, 0).expect("valid");
        assert_eq!(
            names.to_record_line(32768).as_deref(),
            Some(r#"{"display_names":{"7":"db","42":"web-0"},"omitted":0}"#)
        );
        assert_eq!(DisplayNames::empty().to_record_line(32768), None);
    }

    #[test]
    fn record_line_truncates_with_exact_omitted() {
        let mut entries = std::collections::BTreeMap::new();
        for cgroup in 1u64..=10 {
            entries.insert(cgroup, format!("name-{cgroup:03}"));
        }
        let names = DisplayNames::from_entries(entries, 0).expect("valid");
        let full = names.to_record_line(32768).expect("fits the real budget");
        assert!(full.contains(r#""omitted":0"#), "{full}");
        // A budget that fits the skeleton plus two entries (cgroup
        // order) withholds the other eight, counted exactly.
        let two = "{\"display_names\":{\"1\":\"name-001\",\"2\":\"name-002\"},\"omitted\":8}";
        let line = names.to_record_line(two.len()).expect("packs");
        assert_eq!(line, two);
        assert!(line.len() <= two.len());
        // Omitted-only values still emit their honest marker.
        let marker =
            DisplayNames::from_entries(std::collections::BTreeMap::new(), 3).expect("valid");
        assert_eq!(
            marker.to_record_line(32768).as_deref(),
            Some(r#"{"display_names":{},"omitted":3}"#)
        );
    }

    #[test]
    fn merge_unions_dedupes_and_drops_conflicts() {
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(42u64, "web-0".to_string());
        entries.insert(43u64, "db".to_string());
        let mut merged = DisplayNames::from_entries(entries, 1).expect("valid");
        let mut chunk = std::collections::BTreeMap::new();
        chunk.insert(43u64, "db".to_string());
        chunk.insert(44u64, "cache".to_string());
        merged.merge(DisplayNames::from_entries(chunk, 2).expect("valid"));
        assert_eq!(merged.get(42), Some("web-0"));
        assert_eq!(merged.get(43), Some("db"));
        assert_eq!(merged.get(44), Some("cache"));
        assert_eq!(merged.len(), 3);
        assert_eq!(merged.omitted(), 3);
        // Conflicting evidence drops the name and counts it withheld.
        let mut conflict = std::collections::BTreeMap::new();
        conflict.insert(42u64, "web-X".to_string());
        merged.merge(DisplayNames::from_entries(conflict, 0).expect("valid"));
        assert!(merged.get(42).is_none());
        assert_eq!(merged.get(44), Some("cache"));
        assert_eq!(merged.omitted(), 4);
    }

    #[test]
    fn merge_conflict_drop_is_sticky() {
        // Tier-1 P2E finding 2: once conflicting evidence drops a
        // cgroup's name, later chunks can never re-insert one —
        // even when metadata mutates back — and the re-offer is
        // not double-counted.
        let mut first = std::collections::BTreeMap::new();
        first.insert(42u64, "web-0".to_string());
        let mut merged = DisplayNames::from_entries(first, 0).expect("valid");
        let mut conflict = std::collections::BTreeMap::new();
        conflict.insert(42u64, "web-X".to_string());
        merged.merge(DisplayNames::from_entries(conflict, 0).expect("valid"));
        assert!(merged.get(42).is_none());
        assert_eq!(merged.omitted(), 1);
        let mut reoffer = std::collections::BTreeMap::new();
        reoffer.insert(42u64, "web-0".to_string());
        merged.merge(DisplayNames::from_entries(reoffer, 0).expect("valid"));
        assert!(merged.get(42).is_none(), "stays withheld");
        assert_eq!(merged.omitted(), 1, "counted once");
    }

    #[test]
    fn bind_to_response_drops_entries_without_usable_association() {
        // Tier-2 P2E finding 1 (launcher half): a name renders only
        // for triples with a usable association in the response that
        // carried the record — stale, unresolved, and absent keys
        // lose their entries, never rendered.
        let request = covered_request(&[42, 43, 44]);
        let mut snap = snapshot();
        snap.entries.push(named_entry(42, Some("web-0")));
        let mut stale = named_entry(43, Some("db"));
        stale.binding.status = AttributionStatus::Stale;
        snap.entries.push(stale);
        let response = resolve(&request, &snap).expect("resolves");
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(42u64, "web-0".to_string());
        entries.insert(43u64, "db".to_string());
        entries.insert(44u64, "cache".to_string());
        let mut names = DisplayNames::from_entries(entries, 0).expect("valid");
        names.bind_to_response(&response);
        assert_eq!(names.get(42), Some("web-0"));
        assert!(names.get(43).is_none(), "stale loses its entry");
        assert!(names.get(44).is_none(), "unresolved loses its entry");
        assert_eq!(names.len(), 1);
    }

    #[test]
    fn bind_to_response_zeroes_omitted_when_nothing_binds() {
        // Tier-2 P2E fix2 finding 3': with zero usable associations
        // the record established no eligible names, so a positive
        // withheld count is impossible — binding empties every entry
        // AND the omitted count. (Pre-fix `omitted` survived,
        // yielding `names: 0 shown, 1 omitted (truncated)`.)
        let request = covered_request(&[42]);
        let snap = snapshot();
        let response = resolve(&request, &snap).expect("resolves");
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(42u64, "web-0".to_string());
        let mut names = DisplayNames::from_entries(entries, 1).expect("valid");
        names.bind_to_response(&response);
        assert!(names.is_empty());
        assert_eq!(names.omitted(), 0);
        // Kept green: a record that DOES bind keeps its withheld
        // count — only the emptied record resets.
        let mut snap = snapshot();
        snap.entries.push(named_entry(42, Some("web-0")));
        let response = resolve(&request, &snap).expect("resolves");
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(42u64, "web-0".to_string());
        let mut names = DisplayNames::from_entries(entries, 2).expect("valid");
        names.bind_to_response(&response);
        assert_eq!(names.get(42), Some("web-0"));
        assert_eq!(names.omitted(), 2);
    }

    #[test]
    fn bind_to_response_records_establishing_triples() {
        // Tier-2 P2E finding 1: binding records the usable triples —
        // the entry names exactly those, never a same-cgroup sibling
        // triple another chunk resolved.
        let request = covered_request(&[42]);
        let mut snap = snapshot();
        snap.entries.push(named_entry(42, Some("web-0")));
        let response = resolve(&request, &snap).expect("resolves");
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(42u64, "web-0".to_string());
        let mut names = DisplayNames::from_entries(entries, 0).expect("valid");
        assert!(
            names.get_for_binding(42, 1000, 555).is_none(),
            "unbound values name nothing"
        );
        names.bind_to_response(&response);
        assert_eq!(names.get_for_binding(42, 1000, 555), Some("web-0"));
        assert!(
            names.get_for_binding(42, 2000, 666).is_none(),
            "sibling triple stays numeric"
        );
        assert!(names.get_for_binding(43, 1000, 555).is_none());
    }

    #[test]
    fn merge_unions_established_triples_on_agreement() {
        // Tier-2 P2E finding 1: agreeing chunks union their triples —
        // each chunk's rows keep their own name, no cross-chunk leak.
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(42u64, "web-0".to_string());
        let mut merged = DisplayNames::from_entries(entries, 0).expect("valid");
        merged.bind_triple(42, 100, 555);
        let mut chunk = std::collections::BTreeMap::new();
        chunk.insert(42u64, "web-0".to_string());
        let mut other = DisplayNames::from_entries(chunk, 0).expect("valid");
        other.bind_triple(42, 200, 666);
        merged.merge(other);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged.get_for_binding(42, 100, 555), Some("web-0"));
        assert_eq!(merged.get_for_binding(42, 200, 666), Some("web-0"));
        assert!(merged.get_for_binding(42, 300, 777).is_none());
        assert_eq!(merged.omitted(), 0);
    }

    #[test]
    fn merge_conflict_clears_established_triples() {
        // Tier-2 P2E finding 1: a conflict drops the name AND its
        // triples — the cgroup stays withheld and numeric.
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(42u64, "web-0".to_string());
        let mut merged = DisplayNames::from_entries(entries, 0).expect("valid");
        merged.bind_triple(42, 100, 555);
        let mut conflict = std::collections::BTreeMap::new();
        conflict.insert(42u64, "web-X".to_string());
        let mut other = DisplayNames::from_entries(conflict, 0).expect("valid");
        other.bind_triple(42, 200, 666);
        merged.merge(other);
        assert!(merged.get(42).is_none());
        assert!(merged.get_for_binding(42, 100, 555).is_none());
        assert!(merged.get_for_binding(42, 200, 666).is_none());
        assert_eq!(merged.omitted(), 1);
    }

    #[test]
    fn budget_dropped_key_derives_no_name() {
        // Tier-1 P2E finding 4: names derive ONLY from usable
        // associations, never from the error list — a key the
        // finalizer dropped (association popped, BudgetDropped
        // error pushed — the exact `truncate_to_budget` shape,
        // whose pop→error behavior is frozen core) derives no
        // name and still derives Ok (an answered-but-unnamed key
        // is data, not a refusal). The render-level analog is an
        // Unresolved row, which stays numeric by the status gate.
        let request = covered_request(&[42]);
        let mut snap = snapshot();
        snap.entries.push(named_entry(42, Some("web-0")));
        let mut response = resolve(&request, &snap).expect("resolves");
        assert_eq!(response.associations.len(), 1);
        let dropped = response.associations.pop().expect("one association");
        response.errors.push(super::super::SnapshotKeyError {
            key: dropped.key,
            code: super::super::SnapshotErrorCode::BudgetExceeded,
            detail: super::super::SnapshotKeyDetail::BudgetDropped,
        });
        response.status = super::super::ResponseStatus::Truncated;
        recount(&mut response);
        let names = display_names_for(&request, &snap, &response).expect("derives");
        assert!(names.get(42).is_none(), "dropped keys stay numeric");
        assert!(names.is_empty());
    }

    #[test]
    fn from_entries_refuses_empty_and_overlong_names() {
        let mut empty = std::collections::BTreeMap::new();
        empty.insert(42u64, String::new());
        assert_eq!(
            DisplayNames::from_entries(empty, 0),
            Err(MetadataUnavailable::ParseFailed)
        );
        let mut overlong = std::collections::BTreeMap::new();
        overlong.insert(42u64, "n".repeat(super::super::MAX_STRING_FIELD_BYTES + 1));
        assert_eq!(
            DisplayNames::from_entries(overlong, 0),
            Err(MetadataUnavailable::BudgetExceeded)
        );
    }
}
