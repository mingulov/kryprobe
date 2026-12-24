// SPDX-License-Identifier: GPL-3.0-or-later
//! Starts and stops the kernel side of an interval capture.

use super::sink::{AppendFile, Sink, write_patiently};
use super::{Clock, Counters, Failure, INTERVAL_ROWS_MAX, Outcome, READ_EVERY_NS, Setup, drive};
use crate::args::CaptureArgs;
use crate::cmd_report::{preflight_out_writable, write_report};
use crate::live::{self, LiveConfig, LiveError, RealSensor, SessionSensor};
use crate::obstacles;
use crate::runtime_facts::{FipsState, kernel_fips_state};
use kryprobe_abi::kcrypto_ctx::KCtxKey;
use kryprobe_core::backend::{BackendRegistry, ConfigureContext};
use kryprobe_core::enums::BackendId;
use kryprobe_core::ids::{PlanGeneration, SessionId};
use kryprobe_privilege::bpfloader::ContextCapacity;
use kryprobe_privilege::btf_resolve::AttachGaps;
use kryprobe_privilege::host::{self, STALL_LIMIT};
use kryprobe_privilege::kallsyms;
use kryprobe_privilege::kcrypto_backend::{
    CallIdentity, Caller, Callers, CumulativeReading, FinalReading, KCryptoBackend, KeyInUse,
    ProfileBackend, RetireCandidate, register_kcrypto_profile,
};
use kryprobe_privilege::kcrypto_lifecycle::proc_crypto::{ProcCryptoEntry, snapshot_proc_crypto};
use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;
use kryprobe_privilege::probe_cost::{Measuring, ProbeCost};
use kryprobe_privilege::probe_kind::{self, ProbeKind};
use kryprobe_report::intervals::{Filter, IntervalSummary, Loss, LossReason};
use std::cell::Cell;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// The loss of each interval when hooks are not attached, or when the
/// kernel lacks core hooks. Without it, no rows of an algorithm would look
/// as if it had not been used.
pub(super) fn hook_loss(not_attached: u64, gaps: AttachGaps) -> Option<Loss> {
    let hooks = not_attached + gaps.core_unavailable;
    (hooks > 0 || !gaps.is_empty()).then_some(Loss {
        reason: LossReason::HooksNotAttached,
        count: (hooks > 0).then_some(hooks),
    })
}

/// How often a stop signal is looked for.
const STOP_POLL: Duration = Duration::from_millis(100);
/// How often the end of a command is looked for: somebody waits for it.
const SUBJECT_POLL: Duration = Duration::from_millis(10);

/// A capture that somebody else ends: the command of `run`.
pub(crate) trait Subject {
    /// Called often once the probes are attached. Why the capture ends now, or
    /// `None` to go on.
    fn ends(&mut self) -> Option<&'static str>;
}

/// Runs a capture; returns the exit code.
pub(crate) fn run(args: &CaptureArgs, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    run_with(args, None, stdout, stderr)
}

pub(crate) fn run_with(
    args: &CaptureArgs,
    subject: Option<&mut dyn Subject>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let command = args.command;
    if args.interval.is_some() || (args.tables.is_none() && args.out.is_none()) {
        return capture(args, subject, stdout, stderr);
    }
    // One report, shown or saved as a whole.
    if let Some(detail) = args.out.as_deref().and_then(preflight_out_writable) {
        let _ = writeln!(stderr, "{command}: {detail}");
        return 1;
    }
    let records = CaptureArgs {
        tables: None,
        out: None,
        ..args.clone()
    };
    let mut lines = Vec::new();
    let code = capture(&records, subject, &mut lines, stderr);
    if !matches!(code, 0 | 3) {
        return code;
    }
    let text = match args.tables {
        // The same text as for a saved file, made in the same way.
        Some(view) => IntervalSummary::read(&lines[..], view, Filter::default())
            .map(|summary| summary.render())
            .map_err(|err| err.to_string()),
        None => String::from_utf8(lines).map_err(|err| err.to_string()),
    };
    let text = match text {
        Ok(text) => text,
        Err(err) => {
            let _ = writeln!(stderr, "{command}: own records: {err}");
            return 1;
        }
    };
    if let Some(out) = &args.out {
        match write_report(out, &text) {
            Ok(()) => {
                let _ = writeln!(stderr, "{command}: wrote {}", out.display());
                return code;
            }
            Err(err) => {
                let _ = writeln!(
                    stderr,
                    "{command}: cannot write {}: {err}; the report follows on standard {}",
                    out.display(),
                    other_place(command)
                );
            }
        }
    }
    if let Err(err) = write_patiently(stdout, text.as_bytes(), STALL_LIMIT) {
        let _ = writeln!(stderr, "{command}: cannot write standard output: {err}");
        return 1;
    }
    if args.out.is_some() { 1 } else { code }
}

fn capture(
    request: &CaptureArgs,
    subject: Option<&mut dyn Subject>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let command = request.command;
    if request.filter.describe().contains_key("origin") && kallsyms::names_are_hidden() {
        let _ = writeln!(
            stderr,
            "{command}: --filter-origin needs the addresses of kernel functions, which this user \
             cannot see; run it as root"
        );
        return 4;
    }
    // The file is opened first: a capture that cannot be saved must not start.
    let sink = match request.out.as_deref().map(AppendFile::open).transpose() {
        Ok(Some(file)) => Sink::File(file),
        Ok(None) => Sink::Stdout(&mut *stdout),
        Err(detail) => {
            let _ = writeln!(stderr, "{command}: {detail}");
            return 1;
        }
    };
    match start(request, subject, sink) {
        Ok(outcome) => {
            let early = request.duration.is_some()
                && !request.default_duration
                && !matches!(outcome.reason, "duration" | NOBODY_READS);
            for note in notes(&outcome, early) {
                let _ = writeln!(stderr, "{command}: {note}");
            }
            if early || outcome.incomplete > 0 || outcome.unexplained_calls != Some(0) {
                3
            } else {
                0
            }
        }
        Err(failure) => {
            let (detail, code) = match &failure.error {
                LiveError::Internal(detail) => (detail.clone(), 1),
                LiveError::Unusable(detail) => (detail.clone(), 4),
                other => (other.to_string(), 4),
            };
            let _ = writeln!(stderr, "{command}: {detail}");
            if !failure.unwritten.is_empty() && request.out.is_some() {
                let _ = writeln!(
                    stderr,
                    "{command}: the records that are missing in the file follow on standard {}",
                    other_place(command)
                );
                let _ = write_patiently(stdout, failure.unwritten.as_bytes(), STALL_LIMIT);
            }
            if failure.finished_intervals > 0 {
                let _ = writeln!(
                    stderr,
                    "{command}: the capture ended early; intervals 1 to {} are finished",
                    failure.finished_intervals
                );
            }
            code
        }
    }
}

/// Where a report goes that cannot be saved. The standard output of `run`
/// belongs to the command.
fn other_place(command: &str) -> &'static str {
    if command == "run" { "error" } else { "output" }
}

/// What the exit code alone does not say.
fn notes(outcome: &Outcome, early: bool) -> Vec<String> {
    let mut notes = Vec::new();
    if early {
        notes.push(format!(
            "stopped by {} before the requested duration",
            outcome.reason.to_uppercase()
        ));
    }
    if outcome.incomplete > 0 {
        notes.push(format!(
            "{} of {} intervals are incomplete",
            outcome.incomplete, outcome.intervals
        ));
    }
    match outcome.unexplained_calls {
        Some(0) => {}
        Some(calls) => notes.push(format!("{calls} counted calls are in no interval")),
        None => notes.push("the final counters could not be checked".to_owned()),
    }
    notes
}

fn start(
    request: &CaptureArgs,
    subject: Option<&mut dyn Subject>,
    sink: Sink,
) -> Result<Outcome, Failure> {
    let refused = |error| Failure {
        error,
        finished_intervals: 0,
        unwritten: String::new(),
    };
    let mut registry = BackendRegistry::new();
    let profile = register_kcrypto_profile(&mut registry, LifecycleProfile::ApiReturns)
        .map_err(|err| refused(LiveError::Internal(format!("kcrypto registration: {err}"))))?;
    let ProfileBackend::ApiReturns(shared) = profile else {
        return Err(refused(LiveError::Internal(
            "interval capture got another profile".to_owned(),
        )));
    };
    let concrete = shared.backend();
    let generation = PlanGeneration::new(1);
    let capacity = configure(request, &registry, concrete, generation).map_err(refused)?;
    let mut sensor = RealSensor::new(concrete, generation);
    let result = observe(request, subject, concrete, &mut sensor, capacity, sink);
    result.map_err(|mut failure| {
        if let Err(cleanup) = sensor.cleanup() {
            failure.error =
                LiveError::Internal(format!("{}; cleanup also failed: {cleanup}", failure.error));
        }
        failure
    })
}

/// Loads and attaches the probes.
fn configure(
    request: &CaptureArgs,
    registry: &BackendRegistry,
    concrete: &KCryptoBackend,
    generation: PlanGeneration,
) -> Result<ContextCapacity, LiveError> {
    let cfg = LiveConfig {
        duration_secs: request.duration,
        tick_ms: live::DEFAULT_TICK_MS,
        json_audit: !kryprobe_privilege::host::is_brief(),
        profile: LifecycleProfile::ApiReturns,
        workload: false,
    };
    let session = SessionId::new(1);
    let backend = registry
        .get(BackendId::KCrypto)
        .ok_or_else(|| LiveError::Unusable("kcrypto backend not registered".to_owned()))?;
    let runtime = crate::runtime_facts::live_runtime();
    live::gate_check("session", &backend.capabilities().required, &runtime)?;
    let plan = live::plan_capture(backend, session, &runtime)?;
    let object = live::load_inputs(&cfg)?;
    let cpus = kryprobe_privilege::mapops::possible_cpus().ok();
    let mut capacity = live::context_capacity(false, cpus);
    if request.library {
        capacity = capacity.with_library(cpus.unwrap_or(u32::MAX));
    }
    concrete.stage_session_inputs(object);
    if request.keys {
        capacity = capacity.with_keys(cpus.unwrap_or(u32::MAX));
    }
    concrete.stage_context_capacity(capacity);
    live::note_attaching();
    backend
        .configure(
            &ConfigureContext {
                session,
                generation,
            },
            &plan,
        )
        .map_err(|err| live::backend_err("kcrypto configure", err))?;
    Ok(capacity)
}

fn observe(
    request: &CaptureArgs,
    subject: Option<&mut dyn Subject>,
    concrete: &KCryptoBackend,
    sensor: &mut RealSensor,
    capacity: ContextCapacity,
    sink: Sink,
) -> Result<Outcome, Failure> {
    let refused = |error| Failure {
        error,
        finished_intervals: 0,
        unwritten: String::new(),
    };
    let generation = PlanGeneration::new(1);
    let measuring = (request.cost.then(Measuring::begin).transpose()).map_err(|err| {
        refused(LiveError::Unusable(format!(
            "--cost is not possible: {err}"
        )))
    })?;
    let attached = sensor.open().map_err(refused)?;
    let (expected, coverage) = live::hook_coverage();
    let points = concrete.session_points(generation);
    live::report_attach(
        request.tables.is_none(),
        points.as_deref(),
        attached,
        expected,
        &coverage,
    );
    if let Ok(points) = &points {
        obstacles::check_attached(points).map_err(refused)?;
    }
    let signals = host::install_sigint_flag().and_then(|()| host::install_sigterm_flag());
    signals.map_err(|err| refused(LiveError::Internal(format!("signal handlers: {err}"))))?;
    if !host::in_initial_pid_namespace() && request.filter.describe().contains_key("pid") {
        kryprobe_privilege::note!(
            "{}: --filter-pid is the process ID on the host, not the one in this container",
            request.command
        );
    }

    let not_attached = expected.saturating_sub(attached) as u64;
    let fact = |path: &str| {
        std::fs::read_to_string(path)
            .map(|text| text.trim().to_owned())
            .map_err(|err| refused(LiveError::Unusable(format!("{path}: {err}"))))
    };
    let setup = Setup {
        session: fact("/proc/sys/kernel/random/uuid")?,
        kernel: fact("/proc/sys/kernel/osrelease")?,
        boot_id: fact("/proc/sys/kernel/random/boot_id")?,
        host: fact("/proc/sys/kernel/hostname").ok(),
        // `null` means "not known".
        fips: Some(kernel_fips_state())
            .filter(|state| *state != FipsState::Unreadable)
            .map(|state| state.as_str().to_owned()),
        filter: &request.filter,
        interval_seconds: request.interval,
        duration_seconds: request.duration,
        hooks_expected: expected as u64,
        hooks_attached: attached as u64,
        hooks_unavailable: live::unavailable_hooks(&coverage),
        probes: concrete
            .session_probe_kind(generation)
            .ok()
            .map(|kind| kind.name().to_owned()),
        origins_known: !kallsyms::names_are_hidden(),
        softirqs_known: concrete.session_softirqs_known(generation).unwrap_or(false),
        library: concrete.session_library(generation).ok().flatten(),
        hook_loss: hook_loss(not_attached, coverage.gaps()),
        caller_rows_max: u64::from(capacity.ctx),
        read_every_ns: READ_EVERY_NS,
        rows_max: INTERVAL_ROWS_MAX,
        metrics_file: request.metrics_file.as_deref(),
        process_gone: host::in_initial_pid_namespace()
            .then_some(&host::process_is_gone as &dyn Fn(u32) -> bool),
    };
    let hidden = (setup.library.as_ref()).map_or(0, |(_, unavailable)| unavailable.len());
    if request.tables.is_some_and(|view| !view.verbose) && hidden > 0 {
        // A capture without intervals says it in its report.
        kryprobe_privilege::note!(
            "{}: functions of the crypto library that cannot be observed here: {hidden} (-v names \
             them)",
            request.command
        );
    }
    let seen_off = Cell::new(false);
    let mut counters = LiveCounters {
        backend: concrete,
        sensor,
        generation,
        barrier: 0,
        callers: Callers::of_system(),
        drivers: HashMap::new(),
        // Only this kind can miss calls when tasks are paused.
        pausing_noted: setup.probes.as_deref() != Some(ProbeKind::Trampoline.name())
            || probe_kind::tasks_can_pause() != Some(false),
        measuring,
        keys_max: request.keys.then_some(capacity.keys),
        seen_off: &seen_off,
        off_noted: false,
    };
    let mut clock = SystemClock {
        seen_off: &seen_off,
        message: subject.is_none().then(|| started(request)),
        subject,
    };
    drive(&setup, &mut counters, &mut clock, sink, request.tables)
}

/// The one line that every capture begins with.
fn started(request: &CaptureArgs) -> String {
    let command = request.command;
    match (request.duration, request.interval) {
        (Some(seconds), Some(interval)) if seconds < interval => format!(
            "{command}: capturing for {seconds} s, less than one interval: there is one report at \
             the end"
        ),
        (Some(seconds), _) => {
            format!("{command}: capturing for {seconds} s, Ctrl-C ends it earlier")
        }
        (None, _) => format!("{command}: capturing, Ctrl-C ends it"),
    }
}

struct LiveCounters<'a, 'b> {
    backend: &'a KCryptoBackend,
    sensor: &'a mut RealSensor<'b>,
    generation: PlanGeneration,
    barrier: u64,
    callers: Callers,
    /// Those that were asked for; `None`: the kernel does not list it.
    drivers: HashMap<String, Option<ProcCryptoEntry>>,
    pausing_noted: bool,
    /// The kernel measures as long as this lives.
    measuring: Option<Measuring>,
    /// Room for keys, when somebody asked for them.
    keys_max: Option<u32>,
    seen_off: &'a Cell<bool>,
    off_noted: bool,
}

impl Counters for LiveCounters<'_, '_> {
    fn read(&mut self) -> Result<CumulativeReading, LiveError> {
        self.barrier += 1;
        self.backend
            .session_reading(self.generation, self.barrier)
            .map_err(|err| live::backend_err("interval reading", err))
    }

    fn callers(&mut self, rows: &[(KCtxKey, &CallIdentity)]) -> Result<Vec<Caller>, LiveError> {
        self.backend
            .session_callers(self.generation, rows, &mut self.callers)
            .map_err(|err| live::backend_err("interval callers", err))
    }

    fn driver(&mut self, name: &str) -> Option<ProcCryptoEntry> {
        if !self.drivers.contains_key(name)
            && let Ok(listed) = snapshot_proc_crypto(Path::new("/proc/crypto"))
        {
            for entry in listed.entries {
                if let Some(driver) = entry.driver.clone() {
                    self.drivers.insert(driver, Some(entry));
                }
            }
        }
        self.drivers.entry(name.to_owned()).or_default().clone()
    }

    fn retire(&mut self, rows: &[RetireCandidate]) -> Result<Vec<KCtxKey>, LiveError> {
        self.backend
            .session_retire(self.generation, rows)
            .map_err(|err| live::backend_err("interval table", err))
    }

    fn finish(&mut self) -> Result<FinalReading, LiveError> {
        let sample = self.sensor.finish()?;
        self.backend
            .session_final_reading(self.generation, sample.snapshot.overflow_identities)
            .map_err(|err| live::backend_err("interval final reading", err))
    }

    fn cost(&mut self) -> Result<Option<ProbeCost>, LiveError> {
        if self.measuring.is_none() {
            return Ok(None);
        }
        self.backend
            .session_cost(self.generation)
            .map(Some)
            .map_err(|err| live::backend_err("own cost", err))
    }

    fn keys(&mut self) -> Result<Option<(Vec<KeyInUse>, bool)>, LiveError> {
        self.keys_max
            .map(|max| self.backend.session_keys(self.generation, max))
            .transpose()
            .map_err(|err| live::backend_err("keys", err))
    }

    fn switched_off(&mut self) -> bool {
        if !self.pausing_noted && probe_kind::tasks_can_pause() == Some(true) {
            self.pausing_noted = true;
            kryprobe_privilege::note!(
                "report: the preemption mode of the kernel has changed; calls can be missed from \
                 now on, and are counted as skipped_probes. A new capture uses other probes"
            );
        }
        let off = self.seen_off.take() || obstacles::tracing_is_off();
        if off && !std::mem::replace(&mut self.off_noted, true) {
            obstacles::note_tracing_off();
        }
        off
    }
}

/// The reason when standard output was closed, as `| head` does.
const NOBODY_READS: &str = "closed";

/// Between two readings, the clock looks whether somebody has switched the
/// function tracing off.
struct SystemClock<'a, 's> {
    seen_off: &'a Cell<bool>,
    /// Tells the user that the capture has begun.
    message: Option<String>,
    subject: Option<&'s mut dyn Subject>,
}

impl SystemClock<'_, '_> {
    /// Why the capture ends now.
    fn stop(&mut self) -> Option<&'static str> {
        if let Some(subject) = &mut self.subject {
            return subject.ends();
        }
        if host::SIGINT_SEEN.load(Ordering::Relaxed) {
            return Some(host::stop_signal_reason());
        }
        crate::READER_IS_GONE
            .load(Ordering::Relaxed)
            .then_some(NOBODY_READS)
    }
}

impl Clock for SystemClock<'_, '_> {
    fn wait_until(&mut self, deadline_ns: u64) -> Result<Option<&'static str>, LiveError> {
        loop {
            if let Some(reason) = self.stop() {
                return Ok(Some(reason));
            }
            let Some(left) = deadline_ns
                .checked_sub(self.now()?)
                .filter(|left| *left > 0)
            else {
                return Ok(None);
            };
            if obstacles::tracing_is_off() {
                self.seen_off.set(true);
            }
            let step = if self.subject.is_some() {
                SUBJECT_POLL
            } else {
                STOP_POLL
            };
            std::thread::sleep(Duration::from_nanos(left).min(step));
        }
    }

    fn now(&self) -> Result<u64, LiveError> {
        host::monotonic_ns().map_err(|err| LiveError::Internal(format!("interval clock: {err}")))
    }

    fn utc(&self) -> String {
        crate::token::utc_now_string()
    }

    fn begun(&mut self) {
        if let Some(message) = self.message.take() {
            kryprobe_privilege::note!("{message}");
        }
    }
}
