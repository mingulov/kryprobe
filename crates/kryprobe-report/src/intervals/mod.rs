// SPDX-License-Identifier: GPL-3.0-or-later
//! Captures as JSON lines, `kryprobe.intervals/v2` (ADR-0017, ADR-0018).
//!
//! A stream is a sequence of JSON lines: `start`, then for each interval its
//! `calls` rows followed by one `interval` record, then `end`. The `interval`
//! record seals the rows before it. Rows without a seal belong to an interval
//! that was never finished and do not count.
//!
//! Version 1 is what 0.7 to 0.9 wrote. The types here hold both: a field that
//! came with version 2 is `None` in version 1. Unknown fields, record types and
//! words of a newer KryProbe are ignored, and counted where that matters.

mod cbom;
mod diff;
mod filter;
mod keys;
mod metrics;
mod reader;
mod table;

pub use cbom::cyclonedx;
pub use diff::{Comparison, Side};
pub use filter::{Filter, InvalidPattern, Verdict};
pub use keys::keys_that_pass;
pub use metrics::{Metrics, otlp_line};
pub use reader::{IntervalSummary, InvalidStream};
pub(crate) use table::aligned;
pub use table::{View, has_key, render_interval};

use crate::sanitize_cell;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema name on every line that 0.7 to 0.9 wrote.
pub const INTERVALS_V1: &str = "kryprobe.intervals/v1";
/// Schema name on every line since 0.10.
pub const INTERVALS_V2: &str = "kryprobe.intervals/v2";

/// Whether the first line of a file belongs to an interval capture. That line
/// can be cut off: a crash or a full disk during the very first write.
#[must_use]
pub fn starts_stream(first_line: &[u8]) -> bool {
    match serde_json::from_slice::<serde_json::Value>(first_line.trim_ascii_end()) {
        Ok(record) => record["schema"] == INTERVALS_V1 || record["schema"] == INTERVALS_V2,
        Err(_) => first_line.starts_with(b"{\"record\":\"start\""),
    }
}

/// One line of the stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "lowercase")]
pub enum IntervalRecord {
    /// A capture, or its continuation in a new file, begins.
    Start(Start),
    /// Calls of one caller with one algorithm in one interval.
    Calls(Calls),
    /// Calls of one caller to one function of the crypto library. Such calls do
    /// not go through the crypto API. Since 0.11.
    #[serde(rename = "library_calls")]
    LibraryCalls(Calls),
    /// What the kernel says about a driver in the rows. Since version 2.
    Driver(Driver),
    /// An interval is finished; seals the `calls` records before it.
    Interval(Interval),
    /// The capture continues in a new file.
    Rotated(Rotated),
    /// The capture is finished.
    End(End),
    /// A record type of a newer KryProbe.
    #[serde(other)]
    Unknown,
}

/// `start`: what is measured, and how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Start {
    /// [`INTERVALS_V2`] or [`INTERVALS_V1`].
    pub schema: String,
    /// Identifies the capture across files.
    pub session: String,
    /// 1 for a new capture, one more in each file that continues it.
    pub part: u64,
    /// Number of the next interval.
    pub next_seq: u64,
    /// KryProbe version.
    pub version: String,
    /// Kernel release.
    pub kernel: String,
    /// Boot ID; monotonic times are only comparable within one boot.
    pub boot_id: String,
    /// Wall clock time (UTC).
    pub time: String,
    /// Monotonic time at which the first interval begins, after the first
    /// reading. That interval can include calls made during the reading.
    pub monotonic_ns: u64,
    /// Requested interval length; `null` when the whole capture is one
    /// interval.
    pub interval_seconds: Option<u64>,
    /// Requested capture length, `null` when it runs until it is stopped.
    pub duration_seconds: Option<u64>,
    /// Hooks that this kernel offers to KryProbe.
    pub hooks_expected: u64,
    /// Hooks that are attached.
    pub hooks_attached: u64,
    /// Kernel functions that KryProbe knows but cannot observe here.
    pub hooks_unavailable: Vec<String>,
    /// Most caller rows the kernel table can hold.
    pub caller_rows_max: u64,
    /// Whether rows of ended processes are removed to make room.
    pub removes_ended_processes: bool,
    /// Calls counted before the first interval: after the last hook was
    /// attached, until the counters were read for the first time.
    pub calls_before_start: u64,
    /// Kind of probe on the hooks: `fexit` or `kprobe.session`. `null` when
    /// unknown, absent in files before 0.9.
    #[serde(default)]
    pub probes: Option<String>,
    /// Whether KryProbe can find out where calls come from. `false`: every
    /// `origin` is `null`, because the names of kernel functions are hidden
    /// from this user. `null` in files before 0.9.
    #[serde(default)]
    pub origins_known: Option<bool>,
    /// Whether KryProbe can tell a softirq from the process that it
    /// interrupts. `false`: such calls are charged to that process.
    #[serde(default)]
    pub softirqs_known: Option<bool>,
    /// Name of the computer.
    #[serde(default)]
    pub host: Option<String>,
    /// Architecture, such as `x86_64`.
    #[serde(default)]
    pub arch: Option<String>,
    /// FIPS mode of the kernel: `enabled`, `disabled`, or `unsupported` when
    /// the kernel has no such mode. `null` when unreadable.
    #[serde(default)]
    pub fips: Option<String>,
    /// What the capture was limited to: name of the filter to its values.
    /// `null`: everything.
    #[serde(default)]
    pub filters: Option<BTreeMap<String, Vec<String>>>,
    /// The crypto library; `null` when it is not observed.
    #[serde(default)]
    pub library: Option<Library>,
}

/// Which functions of the kernel's crypto library are observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Library {
    /// Functions with a hook. More can follow when a module is loaded.
    pub functions_observed: u64,
    /// Functions of this kernel that KryProbe knows but cannot observe here.
    pub functions_unavailable: Vec<String>,
    /// Like `calls_before_start` of the crypto API.
    pub calls_before_start: u64,
}

/// `calls` and `library_calls`: one caller, one algorithm, one kind of call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Calls {
    /// [`INTERVALS_V2`] or [`INTERVALS_V1`].
    pub schema: String,
    /// Capture this belongs to.
    pub session: String,
    /// Interval number, from 1.
    pub seq: u64,
    /// Algorithm family.
    pub family: String,
    /// Algorithm name as the kernel gives it.
    pub algorithm: String,
    /// Driver; `null` when none was chosen yet (allocation).
    pub driver: Option<String>,
    /// Operation.
    pub operation: String,
    /// The function that was called. In `library_calls` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// Result class.
    pub result: String,
    /// Execution context.
    pub context: String,
    /// Calls in this interval.
    pub calls: u64,
    /// Bytes in this interval. `null` when this kernel does not show them:
    /// the function that takes the data has no hook.
    pub bytes: Option<u64>,
    /// Process ID.
    pub tgid: u32,
    /// Command name, `null` when unknown.
    pub comm: Option<String>,
    /// User ID.
    pub uid: u32,
    /// Cgroup ID, `null` when unreadable.
    pub cgroup_id: Option<u64>,
    /// Start of the process since boot, `null` when unreadable. Together
    /// with `tgid` it identifies a process.
    pub process_start_ns: Option<u64>,
    /// Monotonic time of the last call.
    pub last_ns: u64,
    /// What made these calls:
    /// `self-test`, `random`, `signature`, `dm-crypt`, `ipsec`, `tls`,
    /// `af_alg` or `other`. `null` when unknown, absent in files of 0.7.
    #[serde(default)]
    pub origin: Option<String>,
    /// Kernel function outside of the crypto API that made these calls.
    #[serde(default)]
    pub origin_function: Option<String>,
    /// Whether these calls were made inside those of another row:
    /// the kernel works in layers. Not added to numbers of operations.
    #[serde(default)]
    pub inner: Option<bool>,
    /// Name of the error, such as `EBADMSG`. With `result` `error` only.
    #[serde(default)]
    pub error: Option<String>,
    /// Size of the key; `null` when unknown or without a key.
    #[serde(default)]
    pub key_bytes: Option<u32>,
    /// Size of the initialization vector.
    #[serde(default)]
    pub iv_bytes: Option<u32>,
    /// Size of the authentication tag, `null` also when calls differ.
    #[serde(default)]
    pub tag_bytes: Option<u32>,
    /// Name of the process; `comm` is that of the thread.
    #[serde(default)]
    pub process: Option<String>,
    /// Path of the program, `null` when the process has ended too soon.
    #[serde(default)]
    pub program: Option<String>,
    /// Path of the cgroup below the root of the hierarchy.
    #[serde(default)]
    pub cgroup_path: Option<String>,
    /// Unit of systemd that the cgroup belongs to.
    #[serde(default)]
    pub service: Option<String>,
    /// Container ID that the name of the cgroup holds.
    #[serde(default)]
    pub container: Option<String>,
}

impl Calls {
    /// Whether the row counts operations that no other row counts.
    #[must_use]
    pub fn is_outer(&self) -> bool {
        self.inner != Some(true)
    }

    /// Whether the kernel made these calls for no process: in a softirq, or for
    /// itself in a function like those of BLAKE2s.
    pub(crate) fn is_of_nobody(&self) -> bool {
        self.context == "softirq" || self.uid == u32::MAX
    }
}

/// `driver`: facts from `/proc/crypto`, before the first `interval` record of
/// a file that has rows with this driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Driver {
    /// [`INTERVALS_V2`].
    pub schema: String,
    /// Capture this belongs to.
    pub session: String,
    /// Interval number.
    pub seq: u64,
    /// Name of the driver, as in `calls`.
    pub driver: String,
    /// Algorithm that it implements.
    pub algorithm: String,
    /// Kernel module; `null` when it is a part of the kernel itself.
    pub module: Option<String>,
    /// The kernel prefers the driver with the highest number.
    pub priority: Option<i64>,
    /// Result of the self-test: `passed` or `unknown`.
    pub selftest: Option<String>,
    /// Whether it is allowed in FIPS mode. Only Red Hat's kernels say this.
    pub fips: Option<bool>,
    /// Whether only other drivers can use it.
    pub internal: bool,
}

/// `interval`: totals of a finished interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interval {
    /// [`INTERVALS_V2`] or [`INTERVALS_V1`].
    pub schema: String,
    /// Capture this belongs to.
    pub session: String,
    /// Interval number, from 1, without gaps.
    pub seq: u64,
    /// Wall clock time (UTC) at the beginning.
    pub start_time: String,
    /// Wall clock time (UTC) at the end.
    pub end_time: String,
    /// Monotonic time at the beginning.
    pub start_ns: u64,
    /// Monotonic time at the end. The next interval begins here.
    pub end_ns: u64,
    /// How long reading the counters took. A call in this time after
    /// `end_ns` can be in this interval or in the next one. For the last
    /// interval it includes detaching the hooks, and there is no next one.
    pub read_ns: u64,
    /// `calls` records before this one.
    pub rows: u64,
    /// Sum of their calls.
    pub calls: u64,
    /// `true` when nothing is known to be missing (`loss` is empty).
    pub complete: bool,
    /// What is missing.
    pub loss: Vec<Loss>,
    /// Which functions the kernel skipped probes for, as a part of the losses
    /// `skipped_probes` and `skipped_library_probes`.
    #[serde(default)]
    pub missed: Vec<Missed>,
    /// Those of `calls` that are in rows with `inner`.
    #[serde(default)]
    pub inner_calls: u64,
    /// Calls that do not match the filters; not in `calls`, and without those
    /// that were made inside other calls.
    #[serde(default)]
    pub filtered_calls: u64,
    /// The same totals for the crypto library; `null` when it is not observed.
    /// `complete` and `loss` are about both.
    #[serde(default)]
    pub library: Option<LibraryTotals>,
    /// What observing cost in this interval, with `--cost`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<Cost>,
    /// The keys in use at the end of this interval, with `--keys`. Keys of the
    /// crypto library cannot be told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<Keys>>,
}

/// Keys of one algorithm and length. Never the keys themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keys {
    /// Algorithm family.
    pub family: String,
    /// Algorithm name.
    pub algorithm: String,
    /// Driver name.
    pub driver: Option<String>,
    /// Length of each key, as in the rows of calls; `null` when it is unknown.
    pub key_bytes: Option<u32>,
    /// How many keys.
    pub keys: u64,
    /// How many of them have an unknown age: set before the capture, or copied
    /// from another one. Their earlier calls are not counted.
    pub keys_of_unknown_age: u64,
    /// Age of the oldest of the others; `null` when there is none.
    pub oldest_ns: Option<u64>,
    /// Calls with the key that has the most.
    pub calls_max: u64,
    /// Bytes of the key that has the most; `null` when the kernel does not tell them.
    pub bytes_max: Option<u64>,
}

/// Processor time that KryProbe itself used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cost {
    /// Runs of its probes.
    pub probe_runs: u64,
    /// Time in its probes, without entering and leaving them.
    pub probe_ns: u64,
    /// Time of its process, which reads the counters. The first interval has
    /// the time for the start, too.
    pub process_ns: u64,
}

impl Cost {
    pub(super) fn add(&mut self, more: Self) {
        self.probe_runs = self.probe_runs.saturating_add(more.probe_runs);
        self.probe_ns = self.probe_ns.saturating_add(more.probe_ns);
        self.process_ns = self.process_ns.saturating_add(more.process_ns);
    }

    /// One line for people.
    pub(super) fn line(self) -> String {
        let ms = |ns: u64| format!("{}.{} ms", ns / 1_000_000, ns / 100_000 % 10);
        format!(
            "  cost of KryProbe: {} in {} runs of its probes, {} in its process\n",
            ms(self.probe_ns),
            self.probe_runs,
            ms(self.process_ns)
        )
    }
}

/// Totals of the `library_calls` records of an interval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryTotals {
    /// `library_calls` records.
    pub rows: u64,
    /// Sum of their calls.
    pub calls: u64,
    /// Those that were made inside other calls, of the crypto API or library.
    pub inner_calls: u64,
    /// Calls that do not match the filters, without inner ones.
    pub filtered_calls: u64,
    /// Functions of a module that was loaded in this interval and that cannot be
    /// observed. Like those in [`Library`], from now on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions_unavailable: Vec<String>,
}

/// Probe runs that the kernel skipped at one function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Missed {
    /// Kernel function.
    pub function: String,
    /// How often.
    pub count: u64,
}

/// Something an interval does not show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Loss {
    /// What happened.
    pub reason: LossReason,
    /// How often, `null` when it cannot be counted.
    pub count: Option<u64>,
}

/// Why calls are missing from an interval.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum LossReason {
    /// Calls without a row because the caller table was full.
    CallerTableFull,
    /// The same for the table of the crypto library only: the rows of the crypto
    /// API are complete.
    LibraryCallerTableFull,
    /// The algorithm table is full: calls of new algorithms have no row.
    AlgorithmTableFull,
    /// Queued calls whose algorithm could not be read safely.
    UnnamedQueued,
    /// Calls that could not be counted because kernel data was unreadable.
    UnreadableCalls,
    /// Probe runs that the kernel skipped.
    SkippedProbes,
    /// The same at functions of the crypto library only: calls of the crypto
    /// API are complete.
    SkippedLibraryProbes,
    /// Hooks that are not attached, or core hooks that the kernel lacks. Also
    /// functions of a module that was loaded during the interval.
    HooksNotAttached,
    /// A probe was still counting when the counters were read last.
    ProbesStillRunning,
    /// Calls that are left out although nobody knows whether a filter matches:
    /// what it looks at is not known about them.
    NotKnownToFilter,
    /// New keys, and calls with a key, that found no place in the table for
    /// `--keys`: so many since the begin of the capture. All calls are counted.
    KeyTableFull,
    /// A word of a newer KryProbe.
    Other(String),
}

impl LossReason {
    /// The word used in the stream.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::CallerTableFull => "caller_table_full",
            Self::LibraryCallerTableFull => "library_caller_table_full",
            Self::AlgorithmTableFull => "algorithm_table_full",
            Self::UnnamedQueued => "unnamed_queued",
            Self::UnreadableCalls => "unreadable_calls",
            Self::SkippedProbes => "skipped_probes",
            Self::SkippedLibraryProbes => "skipped_library_probes",
            Self::HooksNotAttached => "hooks_not_attached",
            Self::ProbesStillRunning => "probes_still_running",
            Self::NotKnownToFilter => "not_known_to_filter",
            Self::KeyTableFull => "key_table_full",
            Self::Other(word) => word,
        }
    }
}

impl LossReason {
    /// The number of a capture, from those of its intervals.
    #[must_use]
    pub(crate) fn together(&self, one: u64, other: u64) -> u64 {
        match self {
            // Each interval has the same ones again.
            Self::HooksNotAttached | Self::KeyTableFull => one.max(other),
            _ => one.saturating_add(other),
        }
    }
}

impl From<String> for LossReason {
    fn from(word: String) -> Self {
        [
            Self::CallerTableFull,
            Self::LibraryCallerTableFull,
            Self::AlgorithmTableFull,
            Self::UnnamedQueued,
            Self::UnreadableCalls,
            Self::SkippedProbes,
            Self::SkippedLibraryProbes,
            Self::HooksNotAttached,
            Self::ProbesStillRunning,
            Self::NotKnownToFilter,
            Self::KeyTableFull,
        ]
        .into_iter()
        .find(|reason| reason.as_str() == word)
        .unwrap_or(Self::Other(word))
    }
}

impl From<LossReason> for String {
    fn from(reason: LossReason) -> Self {
        reason.as_str().to_owned()
    }
}

/// `reason` or `reason (count)`.
#[must_use]
pub fn loss_text(reason: &LossReason, count: Option<u64>) -> String {
    let reason = sanitize_cell(reason.as_str());
    match count {
        Some(count) => format!("{reason} ({count})"),
        None => format!("{reason} (not countable)"),
    }
}

/// `rotated`: the last line of a file whose name now points elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotated {
    /// [`INTERVALS_V2`] or [`INTERVALS_V1`].
    pub schema: String,
    /// Capture this belongs to.
    pub session: String,
    /// `part` of the `start` record in the new file.
    pub next_part: u64,
    /// First interval in the new file.
    pub next_seq: u64,
    /// Wall clock time (UTC).
    pub time: String,
}

/// `end`: totals of the whole capture, over all files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    /// [`INTERVALS_V2`] or [`INTERVALS_V1`].
    pub schema: String,
    /// Capture this belongs to.
    pub session: String,
    /// Why it ended: `duration`, `sigint`, `sigterm`, `sighup`, `command` (the
    /// command of `run` ended) or `closed` (nobody reads the output any more).
    pub reason: String,
    /// Wall clock time (UTC).
    pub time: String,
    /// Number of intervals.
    pub intervals: u64,
    /// Intervals that are not complete.
    pub incomplete_intervals: u64,
    /// Calls in all intervals.
    pub calls: u64,
    /// Calls to the crypto library in all intervals; `null` when it is not
    /// observed.
    #[serde(default)]
    pub library_calls: Option<u64>,
    /// Calls that the kernel counted and that are neither in an interval
    /// nor in a counted loss. `null` when the final counters could still
    /// move.
    pub unexplained_calls: Option<i64>,
}
