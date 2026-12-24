// SPDX-License-Identifier: GPL-3.0-or-later
//! Who asked for a request, where it ran and where it completed, and the
//! filters over that. Each of the three can be unknown, and then says so.
//!
//! - A task is a PID and its start time: a reused PID is another task.
//! - A PID of a worker or a stack never proves who asked for the work.
//! - Filters run after requests are matched. The completion of an admitted
//!   request belongs to it wherever it ran. Fields that are unknown follow
//!   [`UnknownPolicy`] and are counted apart.

/// One userspace task lifetime: a pid/tgid plus the `/proc` start-time
/// marker that discriminates PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TaskLifetime {
    /// Thread id (pid namespace of the observer).
    pub pid: u32,
    /// Thread-group id.
    pub tgid: u32,
    /// `/proc/<pid>/stat` field-22 start time, clock ticks since boot.
    /// `None` means unobserved — an unqualified lifetime, never joined.
    pub start_marker: Option<u64>,
}

/// Best-effort start-marker read for `pid`: `/proc/<pid>/stat` field 22
/// (start time, ticks since boot). `None` when the pid is dead,
/// unreadable, or unparseable — never a panic, never a guess. Bounded:
/// at most 64 KiB is read (a stat line is far shorter).
#[must_use]
pub fn read_start_marker(pid: u32) -> Option<u64> {
    use std::io::Read;
    let path = format!("/proc/{pid}/stat");
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(64 * 1024).read_to_end(&mut buf).ok()?;
    // Field 1 is `(comm)`: raw bytes that need not be UTF-8 and may
    // contain spaces/parens. The fields after it start past the LAST `)`.
    let text = String::from_utf8_lossy(&buf);
    let after = text.rsplit(')').next()?;
    let mut fields = after.split_whitespace();
    // Fields 3..=21 precede field 22 (9 fields to skip after `)`:
    // state ppid pgrp session tty_nr tpgid flags minflt cminflt … —
    // count exactly: field 3 is index 0 here, field 22 is index 19.
    fields.nth(19)?.parse::<u64>().ok().filter(|m| *m > 0)
}

/// How much stack evidence a context carries. Markers only — raw stack
/// IPs never ride a context (privacy gate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StackMarker {
    /// No stack captured (helper errno, absent row, unobserved).
    #[default]
    Missing,
    /// A representative sample (e.g. api-returns first-seen `KSTACK`
    /// row): frames may be attached, but they sample the population,
    /// never each observation.
    Sampled,
    /// A per-observation stack. No current profile produces these;
    /// reserved so synthetic/qualified producers stay representable.
    Full,
}

/// The task lifetime that issued the call, plus first-seen identity
/// scalars. Every scalar is optional: unknown stays `None`, never
/// zero-filled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitterContext {
    /// Issuing lifetime (marker may be `None` — unqualified then).
    pub lifetime: TaskLifetime,
    /// Calling thread comm at first sight (rename drifts, never
    /// re-keys). Kernel bytes, lossy-decoded: may carry control
    /// characters — renderers must route it through
    /// `kryprobe_report::sanitize_cell`, never raw.
    pub comm: Option<String>,
    /// Calling uid at first sight.
    pub uid: Option<u32>,
    /// Calling cgroup id at first sight.
    pub cgroup: Option<u64>,
    /// Parent thread-group id (`None` when the chase failed).
    pub ppid: Option<u32>,
    /// Stack evidence marker.
    pub stack: StackMarker,
}

/// A decoded api-returns who row for filter-time identity rebuild:
/// every scalar [`SubmitterContext::from_who`] maps, with `comm`
/// carried as the FULL decoded display string. The capture path
/// keeps decoding frozen `[u8; 16]` kernel bytes through `from_who`;
/// this sibling exists because a decoded row's comm is already a
/// string — routing it back through a byte array would re-truncate
/// multi-byte content and change exact-filter identity (P6r2-N2).
/// `pcomm` is display-only and never enters filter identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedWhoRow<'a> {
    /// Calling thread id (lifetime pid).
    pub tid: u32,
    /// Thread-group id (lifetime tgid).
    pub tgid: u32,
    /// Full decoded display comm (never re-truncated).
    pub comm: &'a str,
    /// Calling uid at first sight.
    pub uid: u32,
    /// Calling cgroup id at first sight.
    pub cgroup: u64,
    /// Parent thread-group id (0 = chase failed).
    pub ppid: u32,
    /// Raw stack word (negative = missing).
    pub stack: i32,
}

impl SubmitterContext {
    /// Builds a submitter from a DECODED who row (filter-time sibling
    /// of [`from_who`](Self::from_who)): the identical scalar mapping
    /// (ppid 0 unqualifies, negative stack is missing, non-negative
    /// sampled), except `comm` is the row's FULL decoded display
    /// string — never re-encoded through a byte array (P6r2-N2:
    /// re-truncating decoded text to 16 bytes changes exact-filter
    /// identity). Byte-distinct kernel names that decode identically
    /// match identically — defined behavior (the filter compares
    /// rendered identity; the lossy decode already happened at
    /// capture), never a silent mismatch.
    #[must_use]
    pub fn from_decoded_who(row: &DecodedWhoRow, start_marker: Option<u64>) -> Self {
        Self {
            lifetime: TaskLifetime {
                pid: row.tid,
                tgid: row.tgid,
                start_marker,
            },
            comm: Some(row.comm.to_owned()),
            uid: Some(row.uid),
            cgroup: Some(row.cgroup),
            ppid: if row.ppid == 0 { None } else { Some(row.ppid) },
            stack: if row.stack < 0 {
                StackMarker::Missing
            } else {
                StackMarker::Sampled
            },
        }
    }
}

/// Where an op body (or terminal edge) ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionKind {
    /// Ran in process context on this lifetime.
    Process(TaskLifetime),
    /// Ran on a worker (kworker/cryptd): the worker is named, and the
    /// original user causality needs a proved handoff edge or stays
    /// unavailable.
    Worker {
        /// Executing worker lifetime.
        worker: TaskLifetime,
        /// Proved causal handoff to the originator, when one exists.
        handoff: Option<TaskLifetime>,
    },
    /// Ran in softirq: the interrupted task is context, never origin.
    SoftIrq {
        /// Interrupted task lifetime, when observed.
        interrupted: Option<TaskLifetime>,
    },
    /// Execution site unobserved.
    Unknown,
}

/// Execution context: where the op body ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionContext {
    /// Execution site.
    pub kind: ExecutionKind,
}

impl ExecutionContext {
    /// Process-context execution on `lifetime` (api-returns: the
    /// observed API ran and returned in the caller's process context —
    /// the tally row's own lifetime).
    #[must_use]
    pub fn process(lifetime: TaskLifetime) -> Self {
        Self {
            kind: ExecutionKind::Process(lifetime),
        }
    }

    /// Explicitly unobserved execution.
    #[must_use]
    pub fn unknown() -> Self {
        Self {
            kind: ExecutionKind::Unknown,
        }
    }
}

/// Completion context: where the terminal edge landed. Set once the
/// request is admitted; an admitted completion follows its request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletionContext {
    /// Landing site.
    pub landed: ExecutionContext,
    /// Always true on an admitted completion: the completion follows
    /// its request even when the landing task fails the submitter
    /// filter. Filters gate admission, never orphan completions.
    pub follows_request: bool,
}

impl CompletionContext {
    /// Completion at `landed`: the terminal edge belongs to its
    /// admitted request, unconditionally.
    #[must_use]
    pub fn follows(landed: ExecutionContext) -> Self {
        Self {
            landed,
            follows_request: true,
        }
    }
}

/// One request's three independently captured contexts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestContext {
    /// Opaque request id (joins to the lifecycle record).
    pub request_id: String,
    /// Submitter context (`None` = explicitly unavailable).
    pub submitter: Option<SubmitterContext>,
    /// Execution context (always present; may be `Unknown`).
    pub execution: ExecutionContext,
    /// Completion context (`None` until the terminal edge lands).
    pub completion: Option<CompletionContext>,
    /// Original evidence version (behind any consumer label).
    pub evidence_version: String,
    /// Original rule version (behind any consumer label).
    pub rule_version: String,
    /// Consumer label, when a consumer view relabels this context.
    /// Informational only: the original versions above are preserved.
    pub consumer_label: Option<String>,
}

impl RequestContext {
    /// Request-lifecycle contexts: explicitly unobserved. The frozen
    /// lifecycle edges carry no task identity (no pid/tid/comm — see
    /// `decode::RawEdge`), and BPF is frozen, so there is no proved
    /// join to any task lifetime. The submitter is unavailable, the
    /// execution is unknown, and no completion context is claimed —
    /// never guessed from worker PIDs or stack text.
    #[must_use]
    pub fn lifecycle_unobserved(
        request_id: &str,
        evidence_version: &str,
        rule_version: &str,
    ) -> Self {
        Self {
            request_id: request_id.to_owned(),
            submitter: None,
            execution: ExecutionContext::unknown(),
            completion: None,
            evidence_version: evidence_version.to_owned(),
            rule_version: rule_version.to_owned(),
            consumer_label: None,
        }
    }
}

/// Unknown-inclusion policy for ONE filter. Explicit per filter, never
/// a global default: the caller states, per filter construction, what
/// happens to records whose filtered field is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnknownPolicy {
    /// Unknown fields do not match: the verdict is
    /// [`FilterVerdict::Unknown`] (counted, visible, never Admitted).
    #[default]
    Exclude,
    /// Unknown fields pass: the verdict is [`FilterVerdict::Admitted`].
    /// Loud opt-in only.
    Include,
}

/// Per-request filter. Every field is optional (`None` = unconstrained);
/// set fields must ALL match for admission. Filters run after
/// identity/correlation ingestion, per request — never per edge — so an
/// admitted completion follows its request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContextFilter {
    /// Constrain submitter process ID (thread-group ID, exact match).
    pub submitter_pid: Option<u32>,
    /// Constrain submitter uid (exact match).
    pub submitter_uid: Option<u32>,
    /// Constrain submitter comm (exact match).
    pub submitter_comm: Option<String>,
    /// What happens to records whose constrained field is unknown.
    pub unknown_policy: UnknownPolicy,
}

/// Filter verdict for one request. Filtered and unknown are SEPARATE
/// populations: `FilteredOut` failed a constraint, `Unknown` could not
/// be evaluated under the filter's policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterVerdict {
    /// Admitted (all constraints matched, or unknowns included).
    Admitted,
    /// A set constraint failed on a known field.
    FilteredOut,
    /// A set constraint met an unknown field under
    /// [`UnknownPolicy::Exclude`].
    Unknown,
}

/// Applies `filter` to one request's contexts. EVERY set constraint
/// is evaluated (P6-N6): a known mismatch on ANY constrained field
/// decides [`FilterVerdict::FilteredOut`] immediately — an
/// included unknown satisfies ONLY its own field and never
/// short-circuits a later mismatch. Fields the request cannot
/// answer (`None` submitter, `None` constrained scalar) resolve
/// through the filter's [`UnknownPolicy`] ONLY when no known
/// mismatch decided first. The completion is never evaluated
/// separately: admission is per request, so an admitted completion
/// follows.
#[must_use]
pub fn apply_filter(req: &RequestContext, filter: &ContextFilter) -> FilterVerdict {
    let mut saw_unknown = false;
    if let Some(want) = filter.submitter_pid {
        match req.submitter.as_ref() {
            None => saw_unknown = true,
            Some(sub) if sub.lifetime.tgid != want => return FilterVerdict::FilteredOut,
            Some(_) => {}
        }
    }
    if let Some(want) = filter.submitter_uid {
        match req.submitter.as_ref().and_then(|sub| sub.uid) {
            None => saw_unknown = true,
            Some(got) if got != want => return FilterVerdict::FilteredOut,
            Some(_) => {}
        }
    }
    if let Some(want) = filter.submitter_comm.as_deref() {
        match req.submitter.as_ref().and_then(|sub| sub.comm.as_deref()) {
            None => saw_unknown = true,
            Some(got) if got != want => return FilterVerdict::FilteredOut,
            Some(_) => {}
        }
    }
    if saw_unknown {
        match filter.unknown_policy {
            UnknownPolicy::Exclude => FilterVerdict::Unknown,
            UnknownPolicy::Include => FilterVerdict::Admitted,
        }
    } else {
        FilterVerdict::Admitted
    }
}

/// Separate tallies for the three verdict populations. Every evaluated
/// request lands in exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FilterTally {
    /// Admitted requests.
    pub admitted: u64,
    /// Requests failing a constraint on a known field.
    pub filtered_out: u64,
    /// Requests unresolvable under the filter's unknown policy.
    pub unknown: u64,
}

impl FilterTally {
    /// Records one verdict.
    pub fn record(&mut self, verdict: FilterVerdict) {
        match verdict {
            FilterVerdict::Admitted => self.admitted = self.admitted.saturating_add(1),
            FilterVerdict::FilteredOut => self.filtered_out = self.filtered_out.saturating_add(1),
            FilterVerdict::Unknown => self.unknown = self.unknown.saturating_add(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_decoded_who_preserves_full_decoded_comm() {
        // P6r2-N2: fifteen U+FFFD (45 bytes — the 15x0xff decode)
        // ride whole, far past the old 16-byte re-truncation; ppid
        // and stack map exactly like `from_who`.
        let visible = "\u{fffd}".repeat(15);
        let row = DecodedWhoRow {
            tid: 101,
            tgid: 100,
            comm: &visible,
            uid: 1000,
            cgroup: 45,
            ppid: 0,
            stack: -1,
        };
        let sub = SubmitterContext::from_decoded_who(&row, Some(1));
        assert_eq!(sub.comm.as_deref(), Some(visible.as_str()));
        assert_eq!(sub.comm.as_deref().map(str::len), Some(45));
        assert_eq!(sub.ppid, None, "ppid 0 is chase failure, not init");
        assert_eq!(sub.stack, StackMarker::Missing);
        assert_eq!(
            sub.lifetime,
            TaskLifetime {
                pid: 101,
                tgid: 100,
                start_marker: Some(1),
            }
        );
    }

    #[test]
    fn lifecycle_contexts_are_explicitly_unobserved() {
        let req = RequestContext::lifecycle_unobserved("req:9", "evidence:v1", "rule:v1");
        assert_eq!(req.submitter, None);
        assert_eq!(req.execution, ExecutionContext::unknown());
        assert_eq!(req.completion, None);
        // Under an excluding filter the unobserved request lands in the
        // unknown population — counted, never admitted-by-default.
        let filter = ContextFilter {
            submitter_pid: Some(100),
            ..Default::default()
        };
        assert_eq!(apply_filter(&req, &filter), FilterVerdict::Unknown);
    }

    #[test]
    fn process_completion_follows_its_request() {
        let lifetime = TaskLifetime {
            pid: 101,
            tgid: 100,
            start_marker: Some(50_000),
        };
        let completion = CompletionContext::follows(ExecutionContext::process(lifetime));
        assert!(completion.follows_request);
    }

    fn filtered_request() -> RequestContext {
        // Matching pid, MISSING uid, KNOWN comm mismatch: the comm
        // mismatch is decisive whatever the unknown policy says.
        let sub = SubmitterContext {
            lifetime: TaskLifetime {
                pid: 101,
                tgid: 100,
                start_marker: Some(50_000),
            },
            comm: Some("different".to_owned()),
            uid: None,
            cgroup: Some(7),
            ppid: Some(1),
            stack: StackMarker::Missing,
        };
        RequestContext {
            request_id: "req:filter".to_owned(),
            submitter: Some(sub),
            execution: ExecutionContext::unknown(),
            completion: None,
            evidence_version: "evidence:v1".to_owned(),
            rule_version: "rule:v1".to_owned(),
            consumer_label: None,
        }
    }

    #[test]
    fn known_mismatch_dominates_included_unknown() {
        // P6-N6 RED: include-unknown must satisfy ONLY its own field
        // — a known comm mismatch still filters out.
        let req = filtered_request();
        let filter = ContextFilter {
            submitter_pid: Some(100),
            submitter_uid: Some(1000),
            submitter_comm: Some("wanted".to_owned()),
            unknown_policy: UnknownPolicy::Include,
        };
        assert_eq!(apply_filter(&req, &filter), FilterVerdict::FilteredOut);
    }

    #[test]
    fn known_mismatch_dominates_excluded_unknown() {
        // Same decisive mismatch under Exclude (unknown would ALSO
        // refuse — but the verdict is FilteredOut, never Unknown).
        let req = filtered_request();
        let filter = ContextFilter {
            submitter_pid: Some(100),
            submitter_uid: Some(1000),
            submitter_comm: Some("wanted".to_owned()),
            unknown_policy: UnknownPolicy::Exclude,
        };
        assert_eq!(apply_filter(&req, &filter), FilterVerdict::FilteredOut);
    }

    #[test]
    fn unknown_resolves_via_policy_absent_mismatch() {
        // No known mismatch: the missing uid resolves through the
        // policy (Include admits, Exclude counts unknown).
        let req = filtered_request();
        let include = ContextFilter {
            submitter_pid: Some(100),
            submitter_uid: Some(1000),
            submitter_comm: Some("different".to_owned()),
            unknown_policy: UnknownPolicy::Include,
        };
        assert_eq!(apply_filter(&req, &include), FilterVerdict::Admitted);
        let exclude = ContextFilter {
            unknown_policy: UnknownPolicy::Exclude,
            ..include
        };
        assert_eq!(apply_filter(&req, &exclude), FilterVerdict::Unknown);
    }
}
