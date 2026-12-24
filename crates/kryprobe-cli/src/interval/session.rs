// SPDX-License-Identifier: GPL-3.0-or-later
//! Starts and stops the kernel side of an interval capture.

use super::sink::{AppendFile, Sink};
use super::{Clock, Counters, Failure, Outcome, Setup, drive};
use crate::live::{self, LIVE_SOURCE, LiveConfig, LiveError, RealSensor, SessionSensor};
use kryprobe_abi::kcrypto_ctx::KCtxKey;
use kryprobe_core::backend::{BackendRegistry, ConfigureContext};
use kryprobe_core::budget::BudgetManager;
use kryprobe_core::enums::BackendId;
use kryprobe_core::ids::{PlanGeneration, SessionId};
use kryprobe_core::plan::PlanBudget;
use kryprobe_privilege::bpfloader::ContextCapacity;
use kryprobe_privilege::btf_resolve::AttachGaps;
use kryprobe_privilege::call_origin::Origins;
use kryprobe_privilege::host;
use kryprobe_privilege::kcrypto_backend::{
    Caller, CumulativeReading, FinalReading, KCryptoBackend, ProfileBackend, RetireCandidate,
    register_kcrypto_profile,
};
use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;
use kryprobe_report::intervals::{Loss, LossReason};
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

/// The command line of an interval capture.
pub(crate) struct Request<'a> {
    pub(crate) interval_seconds: u64,
    pub(crate) duration_seconds: Option<u64>,
    /// Text for people instead of JSON lines.
    pub(crate) human: bool,
    pub(crate) out: Option<&'a Path>,
    pub(crate) token: Option<&'a Path>,
}

/// Runs the command; returns its exit code.
pub(crate) fn run(request: &Request, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    // The file is opened first: a capture that cannot be saved must not start.
    let sink = match request.out.map(AppendFile::open).transpose() {
        Ok(Some(file)) => Sink::File(file),
        Ok(None) => Sink::Stdout(stdout),
        Err(detail) => {
            let _ = writeln!(stderr, "report: {detail}");
            return 1;
        }
    };
    match start(request, sink) {
        Ok(outcome) => {
            let early = request.duration_seconds.is_some() && outcome.reason != "duration";
            for note in notes(&outcome, early) {
                let _ = writeln!(stderr, "report: {note}");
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
            let _ = writeln!(stderr, "report: {detail}");
            if failure.finished_intervals > 0 {
                let _ = writeln!(
                    stderr,
                    "report: the capture ended early; intervals 1 to {} are finished",
                    failure.finished_intervals
                );
            }
            code
        }
    }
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

fn start(request: &Request, sink: Sink) -> Result<Outcome, Failure> {
    let refused = |error| Failure {
        error,
        finished_intervals: 0,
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
    let result = observe(request, concrete, &mut sensor, capacity, sink);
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
    request: &Request,
    registry: &BackendRegistry,
    concrete: &KCryptoBackend,
    generation: PlanGeneration,
) -> Result<ContextCapacity, LiveError> {
    let cfg = LiveConfig {
        source: LIVE_SOURCE.to_owned(),
        duration_secs: request.duration_seconds,
        tick_ms: live::DEFAULT_TICK_MS,
        token: request.token.map(Path::to_owned),
        json_audit: !request.human,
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
    let (object, token) = live::load_inputs(&cfg)?;
    let capacity = live::context_capacity(false, kryprobe_privilege::mapops::possible_cpus().ok());
    concrete.stage_session_inputs(object, token);
    concrete.stage_context_capacity(capacity);
    let mut budget = BudgetManager::new(PlanBudget::open());
    live::note_attaching();
    backend
        .configure(
            &mut ConfigureContext {
                session,
                generation,
                budget: &mut budget,
            },
            &plan,
        )
        .map_err(|err| live::backend_err("kcrypto configure", err))?;
    Ok(capacity)
}

fn observe(
    request: &Request,
    concrete: &KCryptoBackend,
    sensor: &mut RealSensor,
    capacity: ContextCapacity,
    sink: Sink,
) -> Result<Outcome, Failure> {
    let refused = |error| Failure {
        error,
        finished_intervals: 0,
    };
    let generation = PlanGeneration::new(1);
    let attached = sensor.open().map_err(refused)?;
    let (expected, coverage) = live::hook_coverage();
    live::report_attach(
        !request.human,
        concrete.session_points(generation).as_deref(),
        attached,
        expected,
        &coverage,
    );
    let signals = host::install_sigint_flag().and_then(|()| host::install_sigterm_flag());
    signals.map_err(|err| refused(LiveError::Internal(format!("signal handlers: {err}"))))?;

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
        interval_seconds: request.interval_seconds,
        duration_seconds: request.duration_seconds,
        hooks_expected: expected as u64,
        hooks_attached: attached as u64,
        hooks_unavailable: live::unavailable_hooks(&coverage),
        hook_loss: hook_loss(not_attached, coverage.gaps()),
        caller_rows_max: u64::from(capacity.ctx),
        process_gone: host::in_initial_pid_namespace()
            .then_some(&host::process_is_gone as &dyn Fn(u32) -> bool),
    };
    let mut counters = LiveCounters {
        backend: concrete,
        sensor,
        generation,
        barrier: 0,
        origins: Origins::default(),
    };
    drive(&setup, &mut counters, &mut SystemClock, sink, request.human)
}

struct LiveCounters<'a, 'b> {
    backend: &'a KCryptoBackend,
    sensor: &'a mut RealSensor<'b>,
    generation: PlanGeneration,
    barrier: u64,
    origins: Origins,
}

impl Counters for LiveCounters<'_, '_> {
    fn read(&mut self) -> Result<CumulativeReading, LiveError> {
        self.barrier += 1;
        self.backend
            .session_reading(self.generation, self.barrier)
            .map_err(|err| live::backend_err("interval reading", err))
    }

    fn callers(&mut self, keys: &[KCtxKey]) -> Result<Vec<Caller>, LiveError> {
        self.backend
            .session_callers(self.generation, keys, &mut self.origins)
            .map_err(|err| live::backend_err("interval callers", err))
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
}

struct SystemClock;

impl Clock for SystemClock {
    fn wait_until(&mut self, deadline_ns: u64) -> Result<Option<&'static str>, LiveError> {
        loop {
            if host::SIGINT_SEEN.load(Ordering::Relaxed) {
                return Ok(Some(host::stop_signal_reason()));
            }
            let Some(left) = deadline_ns
                .checked_sub(self.now()?)
                .filter(|left| *left > 0)
            else {
                return Ok(None);
            };
            std::thread::sleep(Duration::from_nanos(left).min(STOP_POLL));
        }
    }

    fn now(&self) -> Result<u64, LiveError> {
        host::monotonic_ns().map_err(|err| LiveError::Internal(format!("interval clock: {err}")))
    }

    fn utc(&self) -> String {
        crate::token::utc_now_string()
    }
}
