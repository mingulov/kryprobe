// SPDX-License-Identifier: GPL-3.0-or-later
//! Kernel-crypto aggregate backend through the frozen seven-method trait.
//!
//! Configure owns one sensor, its links and its collector under a mutex. The
//! same active generation may configure idempotently; foreign or closed
//! generations require a fresh backend. No live caller receives a link clone.
//!
//! `finish_session` closes links, checks the collector join and forwarded tail,
//! then closes the drain fence and reads one terminal map sample with cold who
//! joins. Finalize consumes only that generation's checked receipt, caches its
//! summary, and refuses configured callers without a receipt. It never reads
//! active maps.
//!
//! Ring and who loss indicators belong to the backend; queue refusal belongs
//! to shared transport. A difference between KTOT and KAGG samples is not an
//! insertion-loss oracle. A `Quiescent` fence receipt proves no in-flight
//! writer remained; `Pending` leaves a non-atomic sample.
//!
//! Decode retains the existing row and privacy contracts: aggregate metadata
//! only, no keys, IVs, payload buffers or fabricated C10 attribution. Loading,
//! attachment and map access reuse the existing privileged authority paths.

pub(crate) mod integrity;
mod interval;
pub use interval::{CallIdentity, CumulativeReading, FinalReading, LossTotals, RetireCandidate};
pub(crate) mod object;
pub(crate) mod observe;
mod session;
pub use session::AggregateTerminalSample;
use session::{ConfiguredSession, SessionPhase};
pub(crate) mod snapshot_ctx;
pub(crate) mod snapshot_drops;
pub(crate) mod snapshot_keylen;
pub(crate) mod snapshot_lenjoin;
pub(crate) mod snapshot_misses;
pub(crate) mod snapshot_who;

// 1A-M10: the pre-split `pub` surface, re-exported so
// `kcrypto_backend::X` paths keep resolving.
#[cfg(test)]
pub(crate) use integrity::integrity_for_counts;
pub(crate) use integrity::integrity_for_snapshot;
pub(crate) use object::kcrypto_object_bytes;
pub use object::{
    LocateMiss, ObjectLocateError, ObjectOrigin, kcrypto_object_candidates,
    lifecycle_object_candidates, locate_kcrypto_object_bytes, locate_kcrypto_object_identity,
    locate_lifecycle_object_bytes, locate_lifecycle_object_identity, pins_enforced,
    profile_pins_enforced, resolve_kcrypto_object, resolve_lifecycle_object, sha256_hex,
};
pub use observe::{observation_for_ctx, observation_for_who};
pub use snapshot_ctx::{CtxSnapshot, snapshot_ctx, snapshot_ctx_terminal};
pub use snapshot_drops::{
    KDROP_DESTROY, KDROP_SITES, SnapshotError, fold_drop_lanes, snapshot_drops, snapshot_twin_drops,
};
pub use snapshot_keylen::{KeyLenSnapshot, snapshot_keylen};
pub use snapshot_lenjoin::{LenJoinSnapshot, snapshot_len_join};
pub use snapshot_misses::{
    AggProgMissAbs, AggProgMissDelta, MissError, MissTerminal, join_agg_miss_deltas,
    miss_sections_for_object, miss_terminal_from_join, miss_terminal_no_baseline,
    run_bringup_with_baseline, snapshot_agg_misses,
};
pub use snapshot_who::{WhoCache, WhoJoins, WhoSnapshot, snapshot_who, snapshot_who_cached};
// 1A-M10: unit-test-only helpers (the tests mod stayed whole in
// this file; production reaches them through the phases above).
#[cfg(test)]
pub(crate) use object::{PINNED_DIGESTS, PINNED_OBJECTS, pin_skip_warning, verify_object_pinned};
#[cfg(test)]
pub(crate) use observe::{name_from_words, symbol_for, unpack_head};
pub(crate) use observe::{observation_for_agg, observation_for_ident, observation_for_totals};
pub(crate) use snapshot_who::read_kqskip;
#[cfg(test)]
pub(crate) use snapshot_who::{fold_vwho, stack_ips_from_bytes};

use std::fs::File;
use std::os::fd::AsRawFd;
// 1A-M10: the unit tests stayed in this file, so their imports live
// here behind cfg(test); production names moved to the phases.
use crate::bpfloader::ContextCapacity;
use crate::bpfloader::KCRYPTO_MAPS;
use crate::bpfloader::PointStatus;
use crate::btf_resolve::{
    AttachOutcome, BtfError, ConfiguredError, ConfiguredKcrypto, ConfiguredPoint, HookCoverage,
    KCRYPTO_ROUTE_SYMBOLS, KCRYPTO_SYMBOLS, StagedKcrypto, attach_kcrypto_staged,
    drift_reason_for_program, load_kcrypto_staged_sized, resolve_hook_coverage,
};
use crate::kcrypto_lifecycle::profile::{LifecycleProfile, SessionGuard, acquire_kcrypto_session};
#[cfg(test)]
use crate::kcrypto_snapshot::SnapshotRows;
use crate::kcrypto_snapshot::{ParsedRow, parse_snapshot_row};
#[cfg(test)]
use crate::mapops::MapOpsError;
#[cfg(test)]
use kryprobe_abi::kcrypto_agg::{
    KCTX_PROC, KFAM_AEAD, KFAM_AHASH, KFAM_AKCIPHER, KFAM_ANY, KFAM_RNG, KFAM_SHASH, KFAM_SK,
    KOP_ALLOC, KOP_DEC, KOP_DESTROY, KOP_DIGEST, KOP_ENC, KOP_FINAL, KOP_FINUP, KOP_INIT,
    KOP_RESET, KOP_UPDATE, KRES_OK, VParams, VWho,
};
use kryprobe_core::backend::{
    Backend, BackendCapabilities, BackendPlan, BackendRegistry, BackendSummary, ConfigureContext,
    DecodeContext, DetectContext, DetectedInstance, DuplicateBackend, FinalizeContext, PlanContext,
    RawEvent,
};
use kryprobe_core::budget::BudgetKind;
use kryprobe_core::enums::{BackendId, CaptureMode};
use kryprobe_core::error::{
    BackendError, BudgetReason, DeniedReason, InternalError, SafetyReason, UnsupportedReason,
};
use kryprobe_core::evidence::{IntegritySummary, NativeObservation};
use kryprobe_core::ids::PlanGeneration;
use kryprobe_core::plan::{CapabilityRequirements, OffsetProbe};
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
/// Static descriptor: the kcrypto backend gates on BTF only (D2 — ringbuf
/// is universal past the floor, `uprobe_multi`/`cookies` are N/A to fexit).
pub const KCRYPTO_CAPABILITIES: BackendCapabilities = BackendCapabilities {
    backend: BackendId::KCrypto,
    name: "kcrypto",
    required: CapabilityRequirements {
        uprobe_multi: false,
        cookies: false,
        ringbuf: false,
        btf: true,
    },
};

/// kcrypto BPF maps held per configured sensor, in
/// [`KCRYPTO_MAPS`] creation order: `KAGG`, `KTOT`, `KIDN`,
/// `KRING`, `KCFG` (K1 five) + `KWHO`/`KSTACK`/`KERR`/`KPARAMS` (K5
/// attribution four) + `KDROPS` (fix-wave pre-`KTOT` site counters) +
/// `KCTX`/`KCTX_DROPS`/`KCTLCLOSED`/`KCTXOVF`/`KCTLCOUNT` (ctx-v1
/// five) + `KATTRLOSS` (F02 WHO-loss flag) + `KQSKIP` (tier-2 C5
/// queued-omission counter). The `StateEntries`
/// charge on first configure derives from the manifest length
/// (the message contract is maps-count, so the charge tracks
/// the loaded map count — never a stale literal).
fn kcrypto_map_count() -> u64 {
    KCRYPTO_MAPS.len() as u64
}

/// Kernel-crypto backend: a system-wide fexit sensor owned by `configure`
/// plus a decode counter. `Send + Sync` via the mutex + atomics (the sensor
/// is fd-backed, no interior aliasing).
pub struct KCryptoBackend {
    state: Mutex<Option<ConfiguredSession>>,
    staged: Mutex<StagedBringup>,
    decoded: AtomicUsize,
    session: Mutex<Option<SessionGuard>>,
}

/// One-shot bringup inputs staged by the live session (H1(b)/M2): the
/// already-read object bytes (no third locator read) plus the held
/// token file (token-only delegation loads through it). Drained
/// exactly once by the `configure` that loads; empty unless staged.
#[derive(Default)]
struct StagedBringup {
    object: Option<Vec<u8>>,
    token: Option<File>,
    capacity: Option<ContextCapacity>,
}

impl std::fmt::Debug for KCryptoBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // L5: `Relaxed` counter read; `try_lock` (never blocks — a
        // `Debug` that deadlocks while its own mutex is held would be
        // a debugging nightmare).
        f.debug_struct("KCryptoBackend")
            .field("decoded", &self.decoded.load(Ordering::Relaxed))
            .field(
                "configured",
                &self.state.try_lock().map(|s| s.is_some()).unwrap_or(false),
            )
            .field(
                "session_held",
                &self
                    .session
                    .try_lock()
                    .map(|s| s.is_some())
                    .unwrap_or(false),
            )
            .finish()
    }
}

impl KCryptoBackend {
    /// Unconfigured backend: no sensor, zero decoded, nothing staged.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(None),
            staged: Mutex::new(StagedBringup::default()),
            decoded: AtomicUsize::new(0),
            session: Mutex::new(None),
        }
    }

    /// Stages one-shot bringup inputs for the next loading `configure`
    /// (H1(b)/M2): live passes its already-read object bytes plus the
    /// held token file, so `configure` neither re-reads the object
    /// (M2's third read) nor loads privilege-only (token-only
    /// delegation works: the single sensor loads through the token).
    /// Overwrites any previous staging; drained exactly once.
    pub fn stage_session_inputs(&self, object: Vec<u8>, token: Option<File>) {
        let mut staged = self
            .staged
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        staged.object = Some(object);
        staged.token = token;
    }

    /// Stages the context-table sizes for the next loading `configure`
    /// (unset: the object's own sizes).
    pub fn stage_context_capacity(&self, capacity: ContextCapacity) {
        self.staged
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .capacity = Some(capacity);
    }

    /// Drains staged inputs (empty unless staged since the last drain).
    fn take_staged_inputs(&self) -> StagedBringup {
        let mut staged = self
            .staged
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        StagedBringup {
            object: staged.object.take(),
            token: staged.token.take(),
            capacity: staged.capacity.take(),
        }
    }
}

/// Shared ownership for the live session (H1(b)): live holds one
/// clone for the sensor accessor while the registry owns another for
/// the frozen-trait lifecycle — both name the SAME backend state, so
/// ticks and finalize share one sensor with no trait change. A local
/// wrapper (not a bare `Arc`) because the orphan rule forbids
/// implementing the foreign [`Backend`] trait for `Arc` directly.
#[derive(Debug, Clone)]
pub struct SharedKcryptoBackend {
    inner: std::sync::Arc<KCryptoBackend>,
}

impl SharedKcryptoBackend {
    /// Wraps a fresh unconfigured backend.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(KCryptoBackend::new()),
        }
    }

    /// Borrows the shared concrete backend (staging + governed session access).
    #[must_use]
    pub fn backend(&self) -> &KCryptoBackend {
        &self.inner
    }
}

impl Default for SharedKcryptoBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for SharedKcryptoBackend {
    fn id(&self) -> BackendId {
        self.inner.id()
    }

    fn capabilities(&self) -> &'static BackendCapabilities {
        self.inner.capabilities()
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Result<Vec<DetectedInstance>, BackendError> {
        self.inner.detect(ctx)
    }

    fn plan(
        &self,
        ctx: &PlanContext<'_>,
        instance: &DetectedInstance,
        mode: CaptureMode,
    ) -> Result<BackendPlan, BackendError> {
        self.inner.plan(ctx, instance, mode)
    }

    fn configure(
        &self,
        ctx: &mut ConfigureContext<'_>,
        plan: &BackendPlan,
    ) -> Result<(), BackendError> {
        self.inner.configure(ctx, plan)
    }

    fn decode(
        &self,
        ctx: &DecodeContext<'_>,
        event: RawEvent<'_>,
    ) -> Result<NativeObservation, BackendError> {
        self.inner.decode(ctx, event)
    }

    fn finalize(&self, ctx: &FinalizeContext<'_>) -> Result<BackendSummary, BackendError> {
        self.inner.finalize(ctx)
    }
}

impl Default for KCryptoBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// Single registration helper (the CLI imports this; never redefines it).
pub fn register_kcrypto(registry: &mut BackendRegistry) -> Result<(), DuplicateBackend> {
    registry.register(Box::new(KCryptoBackend::new()))
}

/// Shared registration (H1(b)): registers the backend AND returns a
/// live-held clone onto the same state, so ticks and finalize share
/// one sensor. The CLI live session imports this; never redefines it.
pub fn register_kcrypto_shared(
    registry: &mut BackendRegistry,
) -> Result<SharedKcryptoBackend, DuplicateBackend> {
    let shared = SharedKcryptoBackend::new();
    registry.register(Box::new(shared.clone()))?;
    Ok(shared)
}

/// The live-held handle for the registered profile (T06 F8c): exactly
/// one `BackendId::KCrypto` backend per registry — registering the
/// second profile is a typed [`DuplicateBackend`], never a second
/// capture (structural exclusion within a session).
#[derive(Debug, Clone)]
pub enum ProfileBackend {
    /// Aggregate sensor handle (`api-returns`).
    ApiReturns(SharedKcryptoBackend),
    /// Edge-pairing sensor handle (`request-lifecycle`).
    RequestLifecycle(crate::kcrypto_lifecycle::backend::SharedLifecycleBackend),
}

/// Profile registration (T06 F8c): the ONE registry entry point —
/// registry and live entry points both select through this, so they
/// can never diverge. The CLI live session imports this; never
/// redefines it.
pub fn register_kcrypto_profile(
    registry: &mut BackendRegistry,
    profile: LifecycleProfile,
) -> Result<ProfileBackend, DuplicateBackend> {
    match profile {
        LifecycleProfile::ApiReturns => {
            register_kcrypto_shared(registry).map(ProfileBackend::ApiReturns)
        }
        LifecycleProfile::RequestLifecycle => {
            crate::kcrypto_lifecycle::backend::register_lifecycle_shared(registry)
                .map(ProfileBackend::RequestLifecycle)
        }
    }
}

/// Charge one budget kind, mapping refusal to a typed exhaustion error
/// (the [`SyntheticBackend`](kryprobe_core::synthetic::SyntheticBackend) pattern).
/// Shared with the lifecycle backend (same charging semantics).
pub(crate) fn charge(
    ctx: &mut ConfigureContext<'_>,
    kind: BudgetKind,
    amount: u64,
) -> Result<(), BackendError> {
    ctx.budget.charge(kind, amount).map_err(|omission| {
        let name = match kind {
            BudgetKind::Links => "links",
            BudgetKind::StateEntries => "state_entries",
            _ => "budget",
        };
        BackendError::Exhausted(BudgetReason::with_detail(name, &omission.to_string()))
    })
}

/// BTF resolution failure: the whole backend is unavailable (D4 — honest;
/// BTF-complete kernels carry all 9 long-standing APIs). Shared by `detect`
/// and the `Resolve` arm of [`configured_error_to_backend`], and by the
/// lifecycle backend's `detect` (same unavailability semantics).
pub(crate) fn btf_unsupported(err: &BtfError) -> BackendError {
    BackendError::Unsupported(UnsupportedReason::with_detail(
        "kcrypto_btf_unresolvable",
        &err.to_string(),
    ))
}

/// One configured point as `name=load-word` for error detail.
/// A skipped (`Missing`) point maps back to its symbol through
/// the coverage (tier-1 MJ-1, mirroring the doctor/audit
/// vocabulary): a drifted hook reads
/// `program=incompatible:reason`, never the `program=missing`
/// mislabel. Without a coverage the word stays plain.
fn point_word(point: &ConfiguredPoint, coverage: Option<&HookCoverage>) -> String {
    let load = match &point.load {
        PointStatus::Loaded { .. } => match &point.attach {
            Some(AttachOutcome::Attached) => "loaded+attached".to_owned(),
            Some(AttachOutcome::Failed { detail }) => format!("loaded+attach-failed:{detail}"),
            None => "loaded+unattached".to_owned(),
        },
        PointStatus::Missing { .. } => {
            match coverage.and_then(|coverage| drift_reason_for_program(coverage, &point.name)) {
                Some(reason) => format!("incompatible:{reason}"),
                None => "missing".to_owned(),
            }
        }
        PointStatus::Unsupported { detail, .. } => format!("unsupported:{detail}"),
    };
    format!("{}={load}", point.name)
}

/// Per-point outcomes joined for the `NoPointAttached` detail (diagnosable,
/// never swallowed — the K1 guarantee rides into the error).
fn points_summary(points: &[ConfiguredPoint], coverage: Option<&HookCoverage>) -> String {
    format!(
        "{} points: {}",
        points.len(),
        points
            .iter()
            .map(|point| point_word(point, coverage))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Exact D5 error map: `Resolve → Unsupported`, `Load → Denied`,
/// `Configure → Internal` (post-load map-write failure is a defect marker),
/// `AttachSetup → Denied`, `NoPointAttached → Unsupported` iff every point
/// is `Missing` (whole backend unavailable — honest) else `Denied`,
/// `SessionBusy → Unsafe` (cross-profile exclusion),
/// `ResolvedGateUnattached → Denied` (resolved gate + validated hook +
/// unloaded recorder is a link/load failure, never an unavailable
/// backend). Shared with the lifecycle backend (same taxonomy for both
/// profiles' bring-up).
pub(crate) fn configured_error_to_backend(err: ConfiguredError) -> BackendError {
    match err {
        ConfiguredError::Resolve(inner) => btf_unsupported(&inner),
        ConfiguredError::Load(inner) => BackendError::Denied(DeniedReason::with_detail(
            "kcrypto_load_denied",
            &inner.to_string(),
        )),
        ConfiguredError::Configure(inner) => BackendError::Internal(InternalError::with_detail(
            "kcrypto_kcfg_write",
            &inner.to_string(),
        )),
        ConfiguredError::AttachSetup { detail } => {
            BackendError::Denied(DeniedReason::with_detail("kcrypto_attach_setup", &detail))
        }
        ConfiguredError::NoPointAttached { points } => {
            // Fail-soft coverage for the drift mapping above (tier-1
            // MJ-1): a failed BTF re-read on this error path keeps
            // the words plain rather than refusing the diagnosis.
            let coverage = resolve_hook_coverage().ok();
            let detail = points_summary(&points, coverage.as_ref());
            // Vacuous `all` on an empty vec yields Unsupported: no point
            // even attempted, so nothing was denied.
            if points
                .iter()
                .all(|p| matches!(p.load, PointStatus::Missing { .. }))
            {
                BackendError::Unsupported(UnsupportedReason::with_detail(
                    "kcrypto_no_point_attached",
                    &detail,
                ))
            } else {
                BackendError::Denied(DeniedReason::with_detail(
                    "kcrypto_no_point_attached",
                    &detail,
                ))
            }
        }
        ConfiguredError::SessionBusy { live, want } => {
            BackendError::Unsafe(SafetyReason::with_detail(
                "kcrypto_session_busy",
                &format!(
                    "'{}' is live, '{}' refused (no cross-profile capture)",
                    live.as_str(),
                    want.as_str()
                ),
            ))
        }
        refusal @ ConfiguredError::ResolvedGateUnattached { .. } => BackendError::Denied(
            DeniedReason::with_detail("kcrypto_resolved_gate_unattached", &refusal.to_string()),
        ),
    }
}

impl Backend for KCryptoBackend {
    fn id(&self) -> BackendId {
        BackendId::KCrypto
    }

    fn capabilities(&self) -> &'static BackendCapabilities {
        &KCRYPTO_CAPABILITIES
    }

    fn detect(&self, _ctx: &DetectContext<'_>) -> Result<Vec<DetectedInstance>, BackendError> {
        // D4.1: per-hook admission — detect succeeds with ≥1
        // validated hook (core or route, post layout-darken);
        // zero validated refuses (exit 4 via `Unsupported`,
        // per-hook diagnosis in the detail).
        let coverage = resolve_hook_coverage().map_err(|err| btf_unsupported(&err))?;
        let validated = coverage.core.ids.len() + coverage.route.ids.len();
        if validated == 0 {
            let mut words = Vec::new();
            for name in KCRYPTO_SYMBOLS {
                words.push(
                    match coverage
                        .core
                        .incompatible
                        .iter()
                        .find(|d| &d.symbol == name)
                    {
                        Some(drift) => format!("{name}=incompatible:{}", drift.reason),
                        None => format!("{name}=missing"),
                    },
                );
            }
            for name in KCRYPTO_ROUTE_SYMBOLS {
                words.push(
                    match coverage
                        .route
                        .incompatible
                        .iter()
                        .find(|d| &d.symbol == name)
                    {
                        Some(drift) => format!("{name}=incompatible:{}", drift.reason),
                        None => format!("{name}=missing"),
                    },
                );
            }
            return Err(BackendError::Unsupported(UnsupportedReason::with_detail(
                "kcrypto_no_hook_validated",
                &words.join(", "),
            )));
        }
        let mut detail = format!(
            "system kcrypto sensor ({}/{} core + {}/{} route fexit points)",
            coverage.core.ids.len(),
            KCRYPTO_SYMBOLS.len(),
            coverage.route.ids.len(),
            KCRYPTO_ROUTE_SYMBOLS.len(),
        );
        if !coverage.darkened.is_empty() {
            let families: Vec<&str> = coverage
                .darkened
                .iter()
                .map(|d| d.family.display())
                .collect();
            detail.push_str(&format!("; darkened: {}", families.join(", ")));
        }
        Ok(vec![DetectedInstance {
            backend: BackendId::KCrypto,
            object: None,
            detail,
        }])
    }

    fn plan(
        &self,
        _ctx: &PlanContext<'_>,
        _instance: &DetectedInstance,
        _mode: CaptureMode,
    ) -> Result<BackendPlan, BackendError> {
        // D4.1: probe ordinals size from validated hooks (core +
        // route post-darken), not the fixed 9 — partial-family
        // sessions plan exactly what bring-up will attach.
        let coverage = resolve_hook_coverage().map_err(|err| btf_unsupported(&err))?;
        let points = coverage.core.ids.len() + coverage.route.ids.len();
        Ok(BackendPlan {
            backend: BackendId::KCrypto,
            probes: (0..points)
                .map(|ordinal| OffsetProbe {
                    file_offset: 0,
                    cookie: 0,
                    descriptor_id: ordinal as u32,
                })
                .collect(),
            required: KCRYPTO_CAPABILITIES.required,
        })
    }

    fn configure(
        &self,
        ctx: &mut ConfigureContext<'_>,
        _plan: &BackendPlan,
    ) -> Result<(), BackendError> {
        // Serialize bring-up with close/read/finalize; no temporary second
        // sensor can escape while a concurrent configure replaces state.
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(current) = state.as_ref() {
            if current.generation == ctx.generation && matches!(current.phase, SessionPhase::Active)
            {
                return Ok(());
            }
            return Err(session::protocol(
                "kcrypto_session_already_configured",
                "use a fresh backend for a new or closed generation",
            ));
        }
        // First configure: claim the process share
        // for api-returns (no cross-profile capture: a live lifecycle
        // session refuses this typed). The local hold covers the
        // load; success stashes it with the sensor, failure drops it
        // (a failed bring-up holds nothing).
        let session = acquire_kcrypto_session(LifecycleProfile::ApiReturns).map_err(|busy| {
            BackendError::Unsafe(SafetyReason::with_detail(
                "kcrypto_session_busy",
                &busy.to_string(),
            ))
        })?;
        // Staged inputs win when
        // the live session staged them (H1(b)/M2 — the already-read
        // bytes skip the locator re-read; the staged token loads
        // token-only delegations), else the historical direct path:
        // locate + privileged load. `staged` stays alive across the
        // load so the borrowed token fd cannot close mid-bring-up.
        let staged = self.take_staged_inputs();
        let bytes = match staged.object {
            Some(bytes) => bytes,
            None => kcrypto_object_bytes()?,
        };
        let token_fd = staged.token.as_ref().map(File::as_raw_fd);
        let started_ns = crate::host::monotonic_ns()
            .map_err(|err| session::protocol("kcrypto_attach_clock", &err.to_string()))?;
        // Miss-telemetry labels (M1 Stage 1): sections come from
        // the actually loaded bytes (single parse, no
        // loader-knowledge duplication).
        let miss_sections = miss_sections_for_object(&bytes).unwrap_or_default();
        // Staged bring-up through the F03 sequencing seam (BPF1):
        // load (unattached) → baseline-read → attach. The baseline
        // reads the loaded-but-unattached programs — before
        // fence-open and the first attach, so no admitted execution
        // precedes it and bring-up misses share the capture's start.
        // Fail-soft — an unreadable counter yields unavailable
        // telemetry, never a failed configure.
        // (`loader`, not `staged`: the `StagedBringup` inputs above
        // hold the borrowed token file open across the load — a
        // shadow here would close it mid-bring-up.)
        let loader = load_kcrypto_staged_sized(
            &bytes,
            token_fd,
            staged.capacity.unwrap_or(ContextCapacity::OBJECT),
        )
        .map_err(configured_error_to_backend)?;
        let (sensor, miss_baseline) = run_bringup_with_baseline(
            loader,
            |loader: &StagedKcrypto| snapshot_agg_misses(&loader.loaded.progs, &miss_sections).ok(),
            attach_kcrypto_staged,
        )
        .map_err(configured_error_to_backend)?;
        // Charge only after the load succeeds (a failed configure charges
        // nothing); the sensor stashes only after the charges land, so a
        // refused charge drops the fresh sensor and leaves state unconfigured.
        charge(ctx, BudgetKind::Links, sensor.links.len() as u64)?;
        charge(ctx, BudgetKind::StateEntries, kcrypto_map_count())?;
        *state = Some(ConfiguredSession::new(
            ctx.generation,
            sensor,
            started_ns,
            miss_sections,
            miss_baseline,
        ));
        // Retain the process hold for this backend's configured lifetime.
        *self
            .session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(session);
        Ok(())
    }

    fn decode(
        &self,
        ctx: &DecodeContext<'_>,
        event: RawEvent<'_>,
    ) -> Result<NativeObservation, BackendError> {
        let parsed = parse_snapshot_row(event.payload)?;
        // Identity comes from the session issuer (unique across backends);
        // exhaustion refuses typed, never mints a duplicate.
        let id = ctx.id_issuer.issue().map_err(|exhausted| {
            BackendError::Exhausted(BudgetReason::with_detail(
                "observation_ids",
                &exhausted.to_string(),
            ))
        })?;
        let observation = match parsed {
            ParsedRow::Agg { kagg, vagg } => observation_for_agg(&kagg, &vagg, id),
            ParsedRow::Totals { vagg } => observation_for_totals(&vagg, id),
            ParsedRow::Ident { kctl } => observation_for_ident(&kctl, id),
        };
        // L5: pure counter — `Relaxed` suffices (no data rides it).
        self.decoded.fetch_add(1, Ordering::Relaxed);
        Ok(observation)
    }

    fn finalize(&self, _ctx: &FinalizeContext<'_>) -> Result<BackendSummary, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(state) = guard.as_mut() else {
            return Ok(BackendSummary {
                backend: BackendId::KCrypto,
                observations: self.decoded.load(Ordering::Relaxed) as u64,
                integrity: IntegritySummary::default(),
            });
        };
        match &state.phase {
            SessionPhase::Sampled(integrity) => {
                let summary = BackendSummary {
                    backend: BackendId::KCrypto,
                    observations: self.decoded.load(Ordering::Relaxed) as u64,
                    integrity: *integrity,
                };
                state.phase = SessionPhase::Finalized(summary);
                Ok(summary)
            }
            SessionPhase::Finalized(summary) => Ok(*summary),
            SessionPhase::Active => Err(session::protocol(
                "kcrypto_terminal_receipt_missing",
                "close, join and sample this generation first",
            )),
            SessionPhase::Failed(err) => Err(session::protocol(
                "kcrypto_session_failed",
                &err.to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpfloader::LoaderError;
    use kryprobe_abi::kcrypto_agg::{KWHO_IDENTITY_PRESENT, kctl_pack_head};
    use kryprobe_core::ids::{IdIssuer, SessionId};

    fn unsupported_reason(err: &BackendError) -> (&'static str, Option<String>) {
        match err {
            BackendError::Unsupported(reason) => (reason.reason, reason.detail.clone()),
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    fn denied_reason(err: &BackendError) -> (&'static str, Option<String>) {
        match err {
            BackendError::Denied(reason) => (reason.reason, reason.detail.clone()),
            other => panic!("expected Denied, got {other:?}"),
        }
    }

    fn internal_reason(err: &BackendError) -> (&'static str, Option<String>) {
        match err {
            BackendError::Internal(reason) => (reason.reason, reason.detail.clone()),
            other => panic!("expected Internal, got {other:?}"),
        }
    }

    #[test]
    fn error_map_covers_all_five_variants() {
        // Resolve -> Unsupported (shared with detect).
        let err = configured_error_to_backend(ConfiguredError::Resolve(BtfError::MissingFunc {
            name: "crypto_aead_encrypt".to_owned(),
        }));
        let (reason, detail) = unsupported_reason(&err);
        assert_eq!(reason, "kcrypto_btf_unresolvable");
        assert!(detail.expect("detail").contains("crypto_aead_encrypt"));

        // Load -> Denied.
        let err = configured_error_to_backend(ConfiguredError::Load(LoaderError::BadObject {
            reason: "truncated".to_owned(),
        }));
        let (reason, detail) = denied_reason(&err);
        assert_eq!(reason, "kcrypto_load_denied");
        assert!(detail.expect("detail").contains("truncated"));

        // Configure -> Internal (defect marker).
        let err =
            configured_error_to_backend(ConfiguredError::Configure(MapOpsError::UpdateFailed {
                stage: "kcfg".to_owned(),
                errno: 5,
            }));
        let (reason, _) = internal_reason(&err);
        assert_eq!(reason, "kcrypto_kcfg_write");

        // AttachSetup -> Denied.
        let err = configured_error_to_backend(ConfiguredError::AttachSetup {
            detail: "no cookies".to_owned(),
        });
        let (reason, detail) = denied_reason(&err);
        assert_eq!(reason, "kcrypto_attach_setup");
        assert_eq!(detail.as_deref(), Some("no cookies"));
    }

    #[test]
    fn resolved_gate_refusal_maps_to_denied() {
        // AF round 2: the typed resolved-gate refusal surfaces as
        // Denied (a link/load failure on a validated hook — never
        // Unsupported, never swallowed), with program + gate +
        // symbol in the detail.
        let err = configured_error_to_backend(ConfiguredError::ResolvedGateUnattached {
            program: "kcrypto_aeadenc_len".to_owned(),
            gate: "aead_len_ok".to_owned(),
            symbol: "crypto_aead_encrypt".to_owned(),
            status: "missing".to_owned(),
        });
        let (reason, detail) = denied_reason(&err);
        assert_eq!(reason, "kcrypto_resolved_gate_unattached");
        let detail = detail.expect("detail");
        assert!(detail.contains("kcrypto_aeadenc_len"), "{detail}");
        assert!(detail.contains("aead_len_ok"), "{detail}");
        assert!(detail.contains("crypto_aead_encrypt"), "{detail}");
    }

    fn point(name: &str, load: PointStatus, attach: Option<AttachOutcome>) -> ConfiguredPoint {
        ConfiguredPoint {
            name: name.to_owned(),
            load,
            attach,
        }
    }

    #[test]
    fn no_point_attached_splits_missing_vs_other() {
        // Every point Missing -> Unsupported (whole backend unavailable).
        let all_missing = ConfiguredError::NoPointAttached {
            points: vec![
                point(
                    "a",
                    PointStatus::Missing {
                        name: "a".to_owned(),
                    },
                    None,
                ),
                point(
                    "b",
                    PointStatus::Missing {
                        name: "b".to_owned(),
                    },
                    None,
                ),
            ],
        };
        let err = configured_error_to_backend(all_missing);
        let (reason, detail) = unsupported_reason(&err);
        assert_eq!(reason, "kcrypto_no_point_attached");
        assert_eq!(detail.as_deref(), Some("2 points: a=missing, b=missing"));

        // Any loaded-but-unattached point -> Denied.
        let failed_attach = ConfiguredError::NoPointAttached {
            points: vec![
                point(
                    "a",
                    PointStatus::Missing {
                        name: "a".to_owned(),
                    },
                    None,
                ),
                point(
                    "b",
                    PointStatus::Loaded {
                        name: "b".to_owned(),
                    },
                    Some(AttachOutcome::Failed {
                        detail: "EPERM".to_owned(),
                    }),
                ),
            ],
        };
        let err = configured_error_to_backend(failed_attach);
        let (reason, detail) = denied_reason(&err);
        assert_eq!(reason, "kcrypto_no_point_attached");
        assert_eq!(
            detail.as_deref(),
            Some("2 points: a=missing, b=loaded+attach-failed:EPERM")
        );

        // Load-level Unsupported is not Missing -> Denied.
        let unsupported = ConfiguredError::NoPointAttached {
            points: vec![point(
                "a",
                PointStatus::Unsupported {
                    name: "a".to_owned(),
                    detail: "verifier".to_owned(),
                },
                None,
            )],
        };
        let (reason, _) = denied_reason(&configured_error_to_backend(unsupported));
        assert_eq!(reason, "kcrypto_no_point_attached");

        // Empty vec: vacuous all-Missing -> Unsupported (nothing denied).
        let empty = ConfiguredError::NoPointAttached { points: vec![] };
        let (reason, detail) = unsupported_reason(&configured_error_to_backend(empty));
        assert_eq!(reason, "kcrypto_no_point_attached");
        assert_eq!(detail.as_deref(), Some("0 points: "));
    }

    #[test]
    fn point_word_maps_drift_through_coverage() {
        use crate::btf_resolve::{CoreDrift, CoreResolution};
        let coverage = HookCoverage {
            core: CoreResolution {
                incompatible: vec![CoreDrift {
                    symbol: "crypto_aead_decrypt".to_owned(),
                    reason: "arity 3 != 4".to_owned(),
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let skipped = point(
            "kcrypto_aeaddec",
            PointStatus::Missing {
                name: "kcrypto_aeaddec".to_owned(),
            },
            None,
        );
        assert_eq!(
            point_word(&skipped, Some(&coverage)),
            "kcrypto_aeaddec=incompatible:arity 3 != 4"
        );
        assert_eq!(point_word(&skipped, None), "kcrypto_aeaddec=missing");
        // Unknown programs fall back to the plain word even with coverage.
        let other = point(
            "zzz",
            PointStatus::Missing {
                name: "zzz".to_owned(),
            },
            None,
        );
        assert_eq!(point_word(&other, Some(&coverage)), "zzz=missing");
    }

    #[test]
    fn symbol_table_pins_eighteen_rows() {
        let rows = [
            ((KFAM_SK, KOP_ENC), "crypto_skcipher_encrypt"),
            ((KFAM_SK, KOP_DEC), "crypto_skcipher_decrypt"),
            ((KFAM_AEAD, KOP_ENC), "crypto_aead_encrypt"),
            ((KFAM_AEAD, KOP_DEC), "crypto_aead_decrypt"),
            ((KFAM_AKCIPHER, KOP_ENC), "crypto_akcipher_sync_encrypt"),
            ((KFAM_AKCIPHER, KOP_DEC), "crypto_akcipher_sync_decrypt"),
            ((KFAM_RNG, KOP_RESET), "crypto_rng_reset"),
            ((KFAM_AHASH, KOP_DIGEST), "crypto_ahash_digest"),
            ((KFAM_SHASH, KOP_DIGEST), "crypto_shash_digest"),
            ((KFAM_SHASH, KOP_FINUP), "crypto_shash_finup"),
            ((KFAM_AHASH, KOP_FINUP), "crypto_ahash_finup"),
            ((KFAM_AHASH, KOP_FINAL), "crypto_ahash_final"),
            ((KFAM_SHASH, KOP_FINAL), "crypto_shash_final"),
            ((KFAM_SHASH, KOP_UPDATE), "crypto_shash_update"),
            ((KFAM_AHASH, KOP_UPDATE), "crypto_ahash_update"),
            ((KFAM_AHASH, KOP_INIT), "crypto_ahash_init"),
            ((KFAM_ANY, KOP_ALLOC), "crypto_alloc_tfm_node"),
            ((KFAM_ANY, KOP_DESTROY), "crypto_destroy_tfm"),
        ];
        for ((fam, op), symbol) in rows {
            assert_eq!(symbol_for(fam, op), Some(symbol));
        }
        // Alloc/destroy name under every family; unknown pairs name nothing.
        for fam in [
            KFAM_ANY,
            KFAM_SK,
            KFAM_AEAD,
            KFAM_AHASH,
            KFAM_SHASH,
            KFAM_AKCIPHER,
            KFAM_RNG,
        ] {
            assert_eq!(symbol_for(fam, KOP_ALLOC), Some("crypto_alloc_tfm_node"));
            assert_eq!(symbol_for(fam, KOP_DESTROY), Some("crypto_destroy_tfm"));
        }
        assert_eq!(symbol_for(KFAM_SK, KOP_DIGEST), None);
        assert_eq!(symbol_for(KFAM_ANY, KOP_ENC), None);
        assert_eq!(symbol_for(KFAM_AEAD, KOP_FINUP), None);
        assert_eq!(symbol_for(KFAM_SK, KOP_UPDATE), None);
        assert_eq!(symbol_for(KFAM_SK, KOP_FINAL), None);
        assert_eq!(symbol_for(KFAM_SHASH, KOP_INIT), None);
        assert_eq!(symbol_for(KFAM_AKCIPHER, KOP_DIGEST), None);
        assert_eq!(symbol_for(KFAM_AKCIPHER, KOP_UPDATE), None);
        assert_eq!(symbol_for(KFAM_RNG, KOP_DIGEST), None);
        assert_eq!(symbol_for(KFAM_SK, KOP_RESET), None);
        assert_eq!(symbol_for(KFAM_RNG, KOP_ENC), None);
    }

    /// One `VWho` lane: first `comm` byte, `tid`, `(uid, stack)`
    /// identity, `(calls, first_ns, last_ns)` tallies, and the
    /// provenance marker (mirrors the ABI `who_lane` tuple shape).
    fn vwho_lane(
        comm0: u8,
        tid: u32,
        id: (u32, i32),
        tally: (u64, u64, u64),
        marked: bool,
    ) -> VWho {
        let mut comm = [0u8; 16];
        comm[0] = comm0;
        VWho {
            comm,
            tid,
            uid: id.0,
            cgroup: 7,
            ppid: 1,
            pcomm: [b'p'; 16],
            stack: id.1,
            calls: tally.0,
            first_ns: tally.1,
            last_ns: tally.2,
            identity_present: if marked { KWHO_IDENTITY_PRESENT } else { 0 },
            _rsv: 0,
        }
    }

    #[test]
    fn fold_vwho_sums_calls_and_folds_stamps() {
        // Insertion-frozen identity: uid/cgroup/ppid/pcomm/stack ride the
        // UNIQUE marked lane (per-key insertion-time meaning), while
        // tid/comm ride the latest-writer lane (greatest last_ns). The
        // marked lane here is deliberately NOT the latest writer, and
        // the idle lane carries a below-min first_ns to pin the
        // busy-only first-min exclusion beyond the live BPF shape
        // (live idle lanes are zero-stamped since the Task-2 I-1 fix).
        let lanes = [
            vwho_lane(b'm', 11, (1000, 5), (3, 100, 200), true), // inserting lane
            vwho_lane(b'w', 12, (2000, 9), (7, 100, 300), false), // latest writer
            vwho_lane(b'i', 13, (3000, 11), (0, 50, 150), false), // idle lane
        ];
        let folded = fold_vwho(&lanes).expect("unique mark qualifies");
        assert_eq!(folded.calls, 10);
        assert_eq!(folded.first_ns, 100);
        assert_eq!(folded.last_ns, 300);
        assert_eq!(
            (folded.uid, folded.stack),
            (1000, 5),
            "insertion-frozen identity rides the marked lane, not the latest"
        );
        assert_eq!(folded.comm[0], b'w', "tid/comm ride the latest lane");
        assert_eq!(folded.tid, 12);
        assert_eq!(folded.identity_present, KWHO_IDENTITY_PRESENT);
        assert_eq!(folded._rsv, 0);
    }

    #[test]
    fn fold_vwho_all_idle_folds_to_zero_stamps() {
        // A marked all-idle key still qualifies (insertion observed,
        // nothing attributed yet): calls 0, first 0 (no busy lane),
        // last maxed, identity from the marked lane.
        let lanes = [vwho_lane(b'a', 11, (1000, 5), (0, 100, 100), true)];
        let folded = fold_vwho(&lanes).expect("marked idle qualifies");
        assert_eq!(folded.calls, 0);
        assert_eq!(folded.first_ns, 0);
        assert_eq!(folded.last_ns, 100);
        assert_eq!((folded.tid, folded.uid), (11, 1000));
        assert_eq!(folded.identity_present, KWHO_IDENTITY_PRESENT);
        // Missing provenance refuses: empty lanes, or no marked lane.
        assert_eq!(fold_vwho(&[]), None);
        let unmarked = [vwho_lane(b'b', 12, (1000, 5), (3, 100, 200), false)];
        assert_eq!(fold_vwho(&unmarked), None);
        // Conflicting provenance refuses: two marked lanes.
        let marked = vwho_lane(b'a', 11, (1000, 5), (3, 100, 200), true);
        assert_eq!(fold_vwho(&[marked, marked]), None);
    }

    #[test]
    fn fold_vwho_scales_to_2048_lanes() {
        // Audit #9/R1: per-tick fold cost must stay sane at lane scale.
        // Generous wall bound (a linear fold takes ~us) — trips only on
        // pathological blowup, never flakes. Exactly one lane marked
        // (insertion provenance); identity rides it, tid/comm the latest.
        let lanes: Vec<_> = (0..2048u64)
            .map(|i| {
                vwho_lane(
                    b'x',
                    100 + (i % 97) as u32,
                    (1000, 5),
                    (3, 100, 200 + i),
                    i == 0,
                )
            })
            .collect();
        let start = std::time::Instant::now();
        let folded = fold_vwho(&lanes).expect("unique mark qualifies");
        let elapsed = start.elapsed();
        assert_eq!(folded.calls, 3 * 2048);
        assert_eq!(folded.last_ns, 200 + 2047);
        assert_eq!((folded.uid, folded.stack), (1000, 5));
        assert_eq!(folded.tid, 100 + (2047 % 97) as u32);
        assert_eq!(folded.identity_present, KWHO_IDENTITY_PRESENT);
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "2048-lane fold took {elapsed:?}"
        );
    }

    #[test]
    fn stack_ips_truncate_at_first_zero() {
        // 127-frame KSTACK value shape: frames, then zero padding.
        let mut bytes = [0u8; 1016];
        for (i, ip) in [0xfff1u64, 0xfff2, 0xfff3].iter().enumerate() {
            bytes[i * 8..i * 8 + 8].copy_from_slice(&ip.to_le_bytes());
        }
        assert_eq!(
            stack_ips_from_bytes(&bytes),
            vec![0xfff1u64, 0xfff2, 0xfff3]
        );
        assert!(stack_ips_from_bytes(&[0u8; 1016]).is_empty());
        assert!(stack_ips_from_bytes(&[]).is_empty());
    }

    #[test]
    fn head_unpack_inverts_pack() {
        for fam in 0..=5u8 {
            for op in 0..=7u8 {
                for res in 0..=4u8 {
                    for ctx in 0..=4u8 {
                        assert_eq!(
                            unpack_head(kctl_pack_head(fam, op, res, ctx)),
                            (fam, op, res, ctx)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn locator_miss_message_keeps_k2_vocabulary() {
        let err = ObjectLocateError {
            env_dir: Some("/nope".to_owned()),
            misses: vec![
                LocateMiss {
                    candidate: PathBuf::from("/nope/kcrypto.bpf.o"),
                    error: "No such file or directory (os error 2)".to_owned(),
                },
                LocateMiss {
                    candidate: PathBuf::from("/exe/kryprobe-bpf/kcrypto.bpf.o"),
                    error: "No such file or directory (os error 2)".to_owned(),
                },
            ],
        };
        assert_eq!(
            err.to_string(),
            "object missing (tried KRYPROBE_BPF_DIR=/nope, \
             /nope/kcrypto.bpf.o: No such file or directory (os error 2); \
             /exe/kryprobe-bpf/kcrypto.bpf.o: No such file or directory (os error 2))"
        );
        let unset = ObjectLocateError {
            env_dir: None,
            misses: vec![LocateMiss {
                candidate: PathBuf::from("target/kryprobe-bpf/kcrypto.bpf.o"),
                error: "No such file or directory (os error 2)".to_owned(),
            }],
        };
        assert!(
            unset
                .to_string()
                .starts_with("object missing (tried KRYPROBE_BPF_DIR=(unset), ")
        );
    }

    #[test]
    fn locator_candidates_cover_env_file_dir_and_unset() {
        // Real file tried as-is; missing path dir-joined; exe tier joins
        // the bundled subpath; dev tier always last.
        let scratch = kryprobe_testkit::TempDir::named("k3-1-backend-cand").expect("scratch");
        let file = scratch.path().join("cand.o");
        std::fs::write(&file, b"object").expect("write tmp file");
        let exe = PathBuf::from("/exe/dir");
        assert_eq!(
            kcrypto_object_candidates(file.to_str(), Some(exe.as_path()), false),
            vec![
                file.clone(),
                PathBuf::from("/exe/dir/kryprobe-bpf/kcrypto.bpf.o"),
                PathBuf::from("target/kryprobe-bpf/kcrypto.bpf.o"),
            ]
        );
        // Absent child of the same guard (never created).
        let missing = scratch.path().join("absent");
        assert_eq!(
            kcrypto_object_candidates(missing.to_str(), None, false),
            vec![
                missing.join("kcrypto.bpf.o"),
                PathBuf::from("target/kryprobe-bpf/kcrypto.bpf.o"),
            ]
        );
    }

    #[test]
    fn locator_candidates_elevated_drops_env_and_dev_tiers() {
        // H-SEC-01: elevated processes (root/file caps) never steer on
        // env or CWD — exe-bundled tier only.
        let scratch = kryprobe_testkit::TempDir::named("k3-1-backend-cand-elev").expect("scratch");
        let file = scratch.path().join("cand.o");
        std::fs::write(&file, b"object").expect("write tmp file");
        let exe = PathBuf::from("/exe/dir");
        assert_eq!(
            kcrypto_object_candidates(file.to_str(), Some(exe.as_path()), true),
            vec![PathBuf::from("/exe/dir/kryprobe-bpf/kcrypto.bpf.o")]
        );
        // Elevated + unknown exe dir: no tiers at all (never fabricated).
        assert!(kcrypto_object_candidates(Some("/tmp/x"), None, true).is_empty());
    }

    #[test]
    fn verify_object_pin_rules() {
        // Hex encoding pins the standard sha256("abc") vector.
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Empty pins (dev build): verification skipped.
        assert!(verify_object_pinned(b"anything", &[]).is_ok());
        // Pinned digest matches.
        let digest = sha256_hex(b"release-object");
        assert!(verify_object_pinned(b"release-object", &[digest.as_str()]).is_ok());
        // Mismatch fails loud with the failure named.
        let err = verify_object_pinned(b"tampered-object", &[digest.as_str()])
            .expect_err("tampered bytes must not verify");
        assert!(err.contains("untrusted object"), "names the failure: {err}");
    }

    #[test]
    fn pin_skip_warning_names_dev_skip() {
        // Empty pin set: the skip is named (fail-open made visible).
        let warn = pin_skip_warning(true).expect("empty pins must warn");
        assert!(
            warn.contains("PINNED_DIGESTS") || warn.contains("pin"),
            "warning names the skipped control: {warn}"
        );
        // Pinned builds stay silent.
        assert_eq!(pin_skip_warning(false), None);
    }

    #[test]
    fn pins_enforced_tracks_baked_pins() {
        assert_eq!(
            pins_enforced(),
            !PINNED_DIGESTS.is_empty() || !PINNED_OBJECTS.is_empty()
        );
    }

    #[test]
    fn names_decode_nul_truncated() {
        let mut words = [0u64; 16];
        words[0] = u64::from_le_bytes(*b"cbc(aes)");
        words[1] = 0; // NUL terminates in the second word
        assert_eq!(name_from_words(&words), "cbc(aes)");
        assert_eq!(name_from_words(&[0u64; 16]), "");
        // No NUL in 128B: the whole field (kernel names always NUL-pad, but
        // the decoder never over-reads regardless).
        assert_eq!(name_from_words(&[0x6161_6161_6161_6161u64; 16]).len(), 128);
    }

    /// Hand 382B agg row with `calls` observations (3A-M-T7: the
    /// canonical builder; fills preserved from the old local copy).
    fn hand_agg(calls: u64) -> Vec<u8> {
        kryprobe_testkit::kcrypto_rows::agg_row_bytes(kryprobe_testkit::kcrypto_rows::AggSpec {
            family: KFAM_SK,
            op: KOP_ENC,
            result: KRES_OK,
            ctx: KCTX_PROC,
            name: b"cbc(aes)",
            drv: b"",
            calls,
            bytes: 0,
            ok: calls,
            errors: 0,
            queued: 0,
        })
    }

    /// Hand 122B totals row with `calls` observations (3A-M-T7:
    /// canonical builder; fills preserved from the old local copy).
    fn hand_totals(calls: u64) -> Vec<u8> {
        kryprobe_testkit::kcrypto_rows::totals_row_bytes(calls, 640, calls)
    }

    /// Cross-crate consistency (3A-M-T7): the canonical testkit
    /// builders mirror the wire consts — drift fails here, not as a
    /// mysterious decode rejection in a consumer suite.
    #[test]
    fn canonical_row_layout_matches_wire_consts() {
        use crate::kcrypto_snapshot::{
            IDENT_BYTES_LEN, ROW_BYTES_LEN, ROW_KIND_AGG, ROW_KIND_IDENT, ROW_KIND_TOTALS,
            SNAPSHOT_VERSION, TOTALS_BYTES_LEN,
        };
        use kryprobe_testkit::kcrypto_rows as canonical;
        assert_eq!(canonical::VERSION, SNAPSHOT_VERSION);
        assert_eq!(canonical::KIND_AGG, ROW_KIND_AGG);
        assert_eq!(canonical::KIND_TOTALS, ROW_KIND_TOTALS);
        assert_eq!(canonical::KIND_IDENT, ROW_KIND_IDENT);
        assert_eq!(canonical::AGG_LEN, ROW_BYTES_LEN);
        assert_eq!(canonical::TOTALS_LEN, TOTALS_BYTES_LEN);
        assert_eq!(canonical::IDENT_LEN, IDENT_BYTES_LEN);
    }

    fn hand_snapshot(agg_calls: &[u64], tot_calls: Option<u64>) -> SnapshotRows {
        SnapshotRows {
            rows: agg_calls
                .iter()
                .map(|c| crate::kcrypto_snapshot::RowBytes::new(hand_agg(*c)).expect("hand row"))
                .collect(),
            totals: tot_calls.map(|c| {
                crate::kcrypto_snapshot::TotalsBytes::new(hand_totals(c)).expect("hand totals")
            }),
            idents: vec![],
            overflow_identities: 0,
            ctx_overflow_identities: 0,
            drops: 0,
            monotonic_ns: 7,
            lagmax_ns: None,
        }
    }

    #[test]
    fn partial_path_gap_reports_with_totals_preserved() {
        // Non-atomic sample skew cannot establish insertion failure.
        let snap = hand_snapshot(&[10, 20], Some(40));
        let integrity = integrity_for_snapshot(&snap, 0, 0, 0).expect("gap maps");
        assert_eq!(
            integrity.state_insert_failures, 0,
            "non-atomic difference is not loss"
        );
        assert_eq!(integrity.ring_reservation_failures, 0);
        // Healthy: no gap, drops ride through saturating.
        let snap = hand_snapshot(&[10, 20], Some(30));
        let integrity = integrity_for_snapshot(&snap, 3, 0, 0).expect("healthy maps");
        assert_eq!(integrity.state_insert_failures, 0);
        assert_eq!(integrity.ring_reservation_failures, 3);
        // K5: who_drops merges into the state-insert counter (saturating).
        let snap = hand_snapshot(&[10, 20], Some(40));
        let integrity = integrity_for_snapshot(&snap, 0, 5, 0).expect("who drops merge");
        assert_eq!(
            integrity.state_insert_failures, 5,
            "only measured who_drops"
        );
        let integrity = integrity_for_snapshot(&snap, 0, u64::MAX, 0).expect("who drops saturate");
        assert_eq!(integrity.state_insert_failures, u64::MAX);
        // Totals missing: no baseline, no gap claim (live-impossible).
        let snap = hand_snapshot(&[10], None);
        let integrity = integrity_for_snapshot(&snap, 0, 0, 0).expect("missing totals maps");
        assert_eq!(integrity.state_insert_failures, 0);
        // The other 8 counters pin zero with N/A reasons in code.
        assert_eq!(
            integrity,
            IntegritySummary {
                ring_reservation_failures: 0,
                state_insert_failures: 0,
                ..IntegritySummary::default()
            }
        );
        // Totals preserved: the totals row still decodes to a full
        // aggregate observation even on the PARTIAL path.
        let backend = KCryptoBackend::new();
        let totals =
            crate::kcrypto_snapshot::TotalsBytes::new(hand_totals(40)).expect("hand totals");
        let event = crate::kcrypto_snapshot::raw_event_for_totals(&totals);
        let issuer = IdIssuer::default();
        let baseline = IntegritySummary::default();
        let ctx = DecodeContext {
            session: SessionId::new(1),
            generation: PlanGeneration::new(1),
            integrity: &baseline,
            id_issuer: &issuer,
        };
        let obs = backend.decode(&ctx, event).expect("totals decodes");
        assert_eq!(obs.backend_payload["counts"]["calls"].as_u64(), Some(40));
        assert_eq!(obs.backend_payload["bytes"].as_u64(), Some(640));
    }

    #[test]
    fn non_atomic_sample_gap_is_not_insertion_loss() {
        // A writer can advance KTOT after KAGG was read. The 25-call
        // difference has no omission oracle; only who_drops is measured.
        let snap = hand_snapshot(&[100], Some(125));
        let integrity = integrity_for_snapshot(&snap, 7, 5, 0).expect("valid rows");
        assert_eq!(integrity.state_insert_failures, 5);
        assert_eq!(integrity.ring_reservation_failures, 7);
    }

    #[test]
    fn aggregate_ring_loss_is_owned_once_in_driver_rollup() {
        use kryprobe_core::backend::DriverReport;
        let snap = hand_snapshot(&[100], Some(100));
        let mut report = DriverReport::default();
        report.push_summary(BackendSummary {
            backend: BackendId::KCrypto,
            observations: 0,
            integrity: integrity_for_snapshot(&snap, 7, 0, 0).expect("valid rows"),
        });
        report
            .feed_shared_losses(crate::kcrypto_snapshot::shared_losses_from_drain(
                &crate::drain::DrainStats {
                    queue_drops: 3,
                    ..Default::default()
                },
            ))
            .expect("single transport feed");
        let rolled = report.session_integrity_checked().expect("fed report");
        assert_eq!(
            (rolled.ring_reservation_failures, rolled.user_queue_drops),
            (7, 3)
        );
    }

    #[test]
    fn kdrop_site_names_pin_eight() {
        // Fix wave (G-C1): the KDROPS site order is a BPF/userspace
        // contract — index order pins exactly (destroy is separately
        // keyed: it always skips via C7, never a loss signal).
        assert_eq!(
            KDROP_SITES,
            [
                "cfg_fail",
                "fret_fail",
                "arg_null",
                "chase_fail",
                "name_fail",
                "destroy_skip",
                "spare_6",
                "spare_7",
            ]
        );
        assert_eq!(KDROP_DESTROY, 5);
        assert_eq!(KDROP_SITES[KDROP_DESTROY], "destroy_skip");
    }

    #[test]
    fn integrity_for_counts_matches_snapshot_wrapper() {
        // M5: the staged fast path computes integrity from closing
        // counts — identical to the parse-then-compute wrapper.
        let snap = hand_snapshot(&[10, 20], Some(30));
        let via_snapshot = integrity_for_snapshot(&snap, 3, 5, 9).expect("wrapper computes");
        let via_counts = integrity_for_counts(30, Some(30), 3, 5, 9).expect("core computes");
        assert_eq!(via_counts, via_snapshot);
        assert_eq!(via_counts.ring_reservation_failures, 3);
        assert_eq!(via_counts.state_insert_failures, 5, "gap 0 + who 5");
        assert_eq!(
            via_counts.queued_attribution_omissions, 9,
            "qskip rides its own counter"
        );
        // Gap leg: totals beyond Σagg do not change measured insertion loss.
        let gapped = integrity_for_counts(30, Some(40), 0, 1, 0).expect("gap");
        assert_eq!(gapped.state_insert_failures, 1, "only measured who drops");
        // Missing totals: no baseline, no gap claim.
        let nobase = integrity_for_counts(30, None, 0, 2, 0).expect("no baseline");
        assert_eq!(nobase.state_insert_failures, 2);
    }

    #[test]
    fn who_cache_hit_skips_rejoin_on_quiescent_row() {
        // H4: quiescent rows (same last_ns + stack id) reuse joins;
        // any advance or any new key rejoins. tgid-recycle safe: new
        // activity always advances last_ns (folded max), so a hit
        // implies an unchanged map entry.
        let mut cache = WhoCache::new();
        let joins = WhoJoins {
            stack_ips: vec![0xfff0, 0xfff1],
            first_errno: Some(-2),
            params: Some(VParams::default()),
        };
        assert_eq!(cache.lookup(7, 42, 100, 3), None, "cold miss");
        cache.store(7, 42, 100, 3, joins.clone());
        assert_eq!(
            cache.lookup(7, 42, 100, 3),
            Some(joins.clone()),
            "quiescent hit"
        );
        assert_eq!(
            cache.lookup(7, 42, 101, 3),
            None,
            "advanced last_ns rejoins"
        );
        assert_eq!(
            cache.lookup(7, 42, 100, 4),
            None,
            "changed stack id rejoins"
        );
        assert_eq!(cache.lookup(7, 43, 100, 3), None, "other tgid misses");
        assert_eq!(cache.lookup(8, 42, 100, 3), None, "other kh misses");
        // Restoring advances the entry (no unbounded growth: one
        // entry per live key; dead keys evaporate on process exit...
        // see the struct docs for the session bound).
        cache.store(7, 42, 101, 3, joins.clone());
        assert_eq!(cache.lookup(7, 42, 101, 3), Some(joins));
    }

    #[test]
    fn kdrop_fold_sums_percpu_lanes_saturating() {
        // Synthetic 3-CPU lanes: exact sum, short read refuses, overflow
        // saturates (never wraps — magnitude honesty at scale).
        let lanes: Vec<u8> = [10u64, 20, 30]
            .iter()
            .flat_map(|lane| lane.to_le_bytes())
            .collect();
        assert_eq!(fold_drop_lanes(&lanes, 3), Some(60));
        assert_eq!(fold_drop_lanes(&lanes, 4), None);
        assert_eq!(fold_drop_lanes(&lanes[..16], 3), None);
        let lanes: Vec<u8> = [u64::MAX, 1]
            .iter()
            .flat_map(|lane| lane.to_le_bytes())
            .collect();
        assert_eq!(fold_drop_lanes(&lanes, 2), Some(u64::MAX));
    }

    #[test]
    fn session_sensor_before_configure_is_typed_error() {
        // H1(b): the tick sensor comes from the configured backend —
        // before configure there is no sensor, typed (never a panic
        // or a silent empty handle).
        let backend = KCryptoBackend::new();
        let err = match backend.open_session(PlanGeneration::new(1)) {
            Ok(_) => panic!("unconfigured backend has no sensor"),
            Err(err) => err,
        };
        match err {
            BackendError::Internal(reason) => {
                assert_eq!(reason.reason, "kcrypto_sensor_unconfigured")
            }
            other => panic!("expected Internal(unconfigured), got {other:?}"),
        }
    }

    fn configured_with_non_map_fds() -> ConfiguredKcrypto {
        use crate::bpfloader::{KcryptoMaps, LoadedKcrypto};
        use crate::fd::OwnedFd;
        use std::os::fd::IntoRawFd;
        let fd = || {
            let file = std::fs::File::open("/dev/null").expect("owned inert fd");
            // SAFETY: ownership transfers from File exactly once.
            unsafe { OwnedFd::from_raw_fd(file.into_raw_fd()) }
        };
        ConfiguredKcrypto {
            loaded: LoadedKcrypto {
                maps: KcryptoMaps {
                    config: fd(),
                    agg: fd(),
                    total: fd(),
                    ident: fd(),
                    ring: fd(),
                    who: fd(),
                    stack: fd(),
                    err: fd(),
                    params: fd(),
                    keylen: fd(),
                    drops: fd(),
                    ctx: fd(),
                    ctx_drops: fd(),
                    ctl_closed: fd(),
                    ctx_ovf: fd(),
                    ctl_count: fd(),
                    attr_loss: fd(),
                    qskip: fd(),
                },
                progs: Vec::new(),
            },
            links: Vec::new(),
            points: Vec::new(),
        }
    }

    #[test]
    fn configured_finalize_requires_checked_terminal_receipt() {
        let backend = KCryptoBackend::new();
        *backend.state.lock().unwrap() = Some(ConfiguredSession::new(
            PlanGeneration::new(4),
            configured_with_non_map_fds(),
            1,
            std::collections::HashMap::new(),
            None,
        ));
        let ctx = FinalizeContext {
            session: SessionId::new(1),
            coverage: &kryprobe_core::evidence::CoverageSummary::not_run(),
            integrity: &IntegritySummary::default(),
        };
        let err = backend
            .finalize(&ctx)
            .expect_err("configured but never stopped");
        let BackendError::Internal(reason) = err else {
            panic!("typed refusal expected")
        };
        assert_eq!(
            reason.reason, "kcrypto_terminal_receipt_missing",
            "refuse before reading any map"
        );
    }

    #[test]
    fn pre_drive_cleanup_closes_only_its_generation_and_retains_attach_metadata() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        let backend = KCryptoBackend::new();
        let generation = PlanGeneration::new(4);
        let (owned, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut sensor = configured_with_non_map_fds();
        // A real OS lifetime signal: a duplicated owner would keep this peer
        // open after cleanup. No fd-number reuse or timing assumption.
        let link = unsafe { crate::fd::OwnedFd::from_raw_fd(owned.into_raw_fd()) };
        sensor.links.push((
            "owned test link".to_owned(),
            crate::attach::OwnedLink::from_fd(link),
        ));
        *backend.state.lock().unwrap() = Some(ConfiguredSession::new(
            generation,
            sensor,
            10,
            std::collections::HashMap::new(),
            None,
        ));
        assert!(backend.abort_session(PlanGeneration::new(5)).is_err());
        assert_eq!(
            peer.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(backend.abort_session(generation).unwrap(), None);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0, "sole link owner closed");
        assert_eq!(
            backend.abort_session(generation).unwrap(),
            None,
            "repeat cleanup is idempotent"
        );
        let guard = backend.state.lock().unwrap();
        let state = guard.as_ref().unwrap();
        assert_eq!(state.attached_points, 1);
        assert!(state.sensor.links.is_empty());
        assert!(matches!(state.phase, SessionPhase::Failed(_)));
        drop(guard);
        assert!(backend.open_session(generation).is_err());
        assert!(backend.finish_session(generation).is_err());
        let ctx = FinalizeContext {
            session: SessionId::new(1),
            coverage: &kryprobe_core::evidence::CoverageSummary::not_run(),
            integrity: &IntegritySummary::default(),
        };
        assert!(
            backend
                .finalize(&ctx)
                .unwrap_err()
                .to_string()
                .contains("kcrypto_session_failed")
        );
    }

    #[test]
    fn failed_fence_close_ends_the_session() {
        // The links are gone once `finish_session` starts, so a fence
        // that cannot close must leave nothing admissible behind: a
        // later tick would read a detached sensor as live, and a second
        // finish would retry a close that was already refused.
        let backend = KCryptoBackend::new();
        let generation = PlanGeneration::new(4);
        *backend.state.lock().unwrap() = Some(ConfiguredSession::new(
            generation,
            configured_with_non_map_fds(),
            10,
            std::collections::HashMap::new(),
            None,
        ));
        let first = backend.finish_session(generation).unwrap_err().to_string();
        assert!(first.contains("kcrypto_fence_close"), "{first}");
        for (what, err) in [
            (
                "tick",
                backend.session_tick(generation, 0).unwrap_err().to_string(),
            ),
            (
                "who",
                backend.session_who(generation).unwrap_err().to_string(),
            ),
            (
                "finish",
                backend.finish_session(generation).unwrap_err().to_string(),
            ),
        ] {
            assert!(err.contains("kcrypto_session_closed"), "{what}: {err}");
        }
        let ctx = FinalizeContext {
            session: SessionId::new(1),
            coverage: &kryprobe_core::evidence::CoverageSummary::not_run(),
            integrity: &IntegritySummary::default(),
        };
        let refused = backend.finalize(&ctx).unwrap_err().to_string();
        assert!(refused.contains("kcrypto_session_failed"), "{refused}");
    }

    #[test]
    fn repeated_finalize_returns_the_staged_summary_without_new_reads() {
        let backend = KCryptoBackend::new();
        let mut state = ConfiguredSession::new(
            PlanGeneration::new(4),
            configured_with_non_map_fds(),
            10,
            std::collections::HashMap::new(),
            None,
        );
        state.phase = SessionPhase::Sampled(integrity_for_counts(100, Some(125), 7, 5, 0).unwrap());
        *backend.state.lock().unwrap() = Some(state);
        backend.decoded.store(12, Ordering::Relaxed);
        let ctx = FinalizeContext {
            session: SessionId::new(1),
            coverage: &kryprobe_core::evidence::CoverageSummary::not_run(),
            integrity: &IntegritySummary::default(),
        };
        let first = backend.finalize(&ctx).unwrap();
        backend.decoded.store(99, Ordering::Relaxed);
        assert_eq!(backend.finalize(&ctx).unwrap(), first);
        assert_eq!(
            (
                first.observations,
                first.integrity.ring_reservation_failures,
                first.integrity.state_insert_failures
            ),
            (12, 7, 5)
        );
    }

    #[test]
    fn terminal_ctx_refuses_without_quiescent_receipt() {
        // F-01: unfenced and Pending sessions omit the line (Err);
        // only a Quiescent receipt reaches the walk (fail-soft Nones
        // on the inert-fd sensor — the gate, not the walk, is under
        // test here).
        let backend = KCryptoBackend::new();
        let generation = PlanGeneration::new(6);
        let fresh = || {
            ConfiguredSession::new(
                generation,
                configured_with_non_map_fds(),
                10,
                std::collections::HashMap::new(),
                None,
            )
        };
        // Unfenced (no finish yet): refuse.
        *backend.state.lock().unwrap() = Some(fresh());
        assert!(backend.session_ctx_terminal(generation).is_err());
        // Pending fence: refuse.
        let mut pending = fresh();
        pending.fence_outcome = Some(crate::kcrypto_fence::CloseOutcome::Pending);
        *backend.state.lock().unwrap() = Some(pending);
        assert!(backend.session_ctx_terminal(generation).is_err());
        // Quiescent: reach the walk (all-None on inert FDs).
        let mut proven = fresh();
        proven.fence_outcome = Some(crate::kcrypto_fence::CloseOutcome::Quiescent(
            crate::kcrypto_fence::QuiescentReceipt { fence_ns: 1 },
        ));
        *backend.state.lock().unwrap() = Some(proven);
        let terminal = backend.session_ctx_terminal(generation).unwrap();
        assert_eq!(
            (
                terminal.rows,
                terminal.present_calls,
                terminal.system_calls,
                terminal.unknown_calls,
                terminal.drops
            ),
            (None, None, None, None, None)
        );
    }

    #[test]
    fn unreadable_miss_stats_keep_capture_partial() {
        // M1: unreadable miss telemetry is fail-SOFT (Unavailable —
        // the capture keeps its partial verdict path), never a
        // session failure and never a zero. Fail-CLOSED only on the
        // fence receipt itself (Pending/unfenced refuse like ctx).
        let backend = KCryptoBackend::new();
        let generation = PlanGeneration::new(7);
        let quiescent = || {
            crate::kcrypto_fence::CloseOutcome::Quiescent(crate::kcrypto_fence::QuiescentReceipt {
                fence_ns: 1,
            })
        };
        // Unfenced / Pending: hard refuse (unproven, like ctx).
        *backend.state.lock().unwrap() = Some(ConfiguredSession::new(
            generation,
            configured_with_non_map_fds(),
            10,
            std::collections::HashMap::new(),
            None,
        ));
        assert!(backend.session_miss_terminal(generation).is_err());
        let mut pending = ConfiguredSession::new(
            generation,
            configured_with_non_map_fds(),
            10,
            std::collections::HashMap::new(),
            None,
        );
        pending.fence_outcome = Some(crate::kcrypto_fence::CloseOutcome::Pending);
        *backend.state.lock().unwrap() = Some(pending);
        assert!(backend.session_miss_terminal(generation).is_err());
        // Quiescent + no baseline: Ok(Unavailable), not Err.
        let mut nobase = ConfiguredSession::new(
            generation,
            configured_with_non_map_fds(),
            10,
            std::collections::HashMap::new(),
            None,
        );
        nobase.fence_outcome = Some(quiescent());
        *backend.state.lock().unwrap() = Some(nobase);
        match backend.session_miss_terminal(generation) {
            Ok(MissTerminal::Unavailable { reason }) => {
                assert!(reason.contains("baseline"), "{reason}");
            }
            other => panic!("want Unavailable, got {other:?}"),
        }
        // Quiescent + baseline but unreadable current (inert-FD prog
        // with a section label — GET_INFO refuses): Ok(Unavailable).
        let mut table = std::collections::HashMap::new();
        table.insert(
            "kcrypto_skenc".to_owned(),
            "fexit/crypto_skcipher_encrypt".to_owned(),
        );
        let mut sensor = configured_with_non_map_fds();
        sensor.loaded.progs.push(("kcrypto_skenc".to_owned(), {
            use std::os::fd::IntoRawFd;
            let file = std::fs::File::open("/dev/null").expect("inert fd");
            // SAFETY: ownership transfers from File exactly once.
            unsafe { crate::fd::OwnedFd::from_raw_fd(file.into_raw_fd()) }
        }));
        let baseline = vec![AggProgMissAbs {
            section: "fexit/crypto_skcipher_encrypt".to_owned(),
            program_id: 41,
            misses: 0,
            run_cnt: 0,
            stats_enabled: Some(true),
        }];
        let mut badread = ConfiguredSession::new(generation, sensor, 10, table, Some(baseline));
        badread.fence_outcome = Some(quiescent());
        *backend.state.lock().unwrap() = Some(badread);
        match backend.session_miss_terminal(generation) {
            Ok(MissTerminal::Unavailable { reason }) => {
                assert!(reason.contains("unreadable"), "{reason}");
            }
            other => panic!("want Unavailable, got {other:?}"),
        }
    }

    #[test]
    #[ignore = "BPF lane: run with `cargo xtask test bpf`"]
    fn finish_session_quiescent_under_hammer_freezes_terminal() {
        // F1 (M1 review): the adversarial close — 4 threads hammering
        // AF_ALG roundtrips while `finish_session` runs the
        // detach-first + CLOSED + polls + grace/rescan sequence. The
        // close must still return `Quiescent` (fast, no deadline
        // slog: detach stops new invocations at the source), and the
        // terminal ctx read must be contradiction-free (all-Some — a
        // torn read would None an operand) and frozen across re-reads
        // (no post-receipt admission past detach+CLOSED).
        //
        // Honesty note: this test LOCKS the fixed behavior; it is
        // a characterization lock with teeth, not a deterministic
        // red-green pair (the old race window is microseconds per
        // close — see the old-order control outcome in the freeze
        // record). The order itself is proven by construction (see
        // `detach_and_close_fence` + ADR-0009/ADR-0010/ADR-0011):
        // CLOSED refuses laggards (refused entrants touch nothing —
        // the admit gate is top-of-path in every hook), the polls
        // drain stragglers, the grace+rescan closes the
        // increment-visibility race; detach-first bounds the wait.
        // N1 strengthening: a per-thread ready barrier PROVES the
        // hammers overlapped the close (no probabilistic overlap),
        // and the first terminal read happens BEFORE stop/join —
        // equality across the join demonstrates stability
        // immediately after receipt (a post-receipt admission would
        // appear only in the second read). Privileged: needs root +
        // BTF + the built BPF object; SKIPs otherwise (same
        // discipline as the `kcrypto_ctx` privileged lane).
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::time::{Duration, Instant};

        if !(crate::host::euid_is_root()
            && std::path::Path::new("/sys/kernel/btf/vmlinux").exists())
        {
            println!("SKIP: needs root + BTF (privileged exactness lane)");
            return;
        }
        let object = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("kryprobe-bpf")
            .join("kcrypto.bpf.o");
        let object = match std::fs::read(&object) {
            Ok(bytes) => bytes,
            Err(_) => {
                println!("SKIP: missing BPF object — run `cargo xtask build --bpf`");
                return;
            }
        };
        // Total-refusal skips (tier-1 round-14 U-MINOR-3, same
        // production-refusal class as U-MAJOR-2): production
        // refuses the session on `NoPointAttached`, total
        // per-point load refusal (`Load(LoadFailed)`), map-creation
        // denial (`Load(MapFailed)`), and bringup failure
        // (`Resolve`) — so the hammer skips, never fails.
        // `Configure` (production `Internal`), `SessionBusy`, and
        // structural `Load` variants still fail loudly below.
        // Lower bound BEFORE the first possible attach (the
        // `started_ns` contract in `session.rs`; production
        // `configure` records it pre-load likewise): the load
        // attaches points one by one, and any kernel-crypto event
        // in that window stamps a row's `first_ns` — reading the
        // bound after the load made those stamps precede it and
        // `validate_interval` refused the terminal sample (the L6
        // el9 `kcrypto_terminal_interval` failure; the 5.14 attach
        // window measured ~30 s of exposure in-guest).
        let started = crate::host::monotonic_ns().expect("monotonic clock");
        let sensor = match crate::btf_resolve::load_kcrypto_configured(&object, None) {
            Ok(sensor) => sensor,
            Err(crate::btf_resolve::ConfiguredError::NoPointAttached { points }) => {
                println!(
                    "SKIP: hammer needs ≥1 attached point (all refused: {} points)",
                    points.len()
                );
                return;
            }
            Err(crate::btf_resolve::ConfiguredError::Load(
                crate::bpfloader::LoaderError::LoadFailed { stage, errno, .. },
            )) => {
                println!(
                    "SKIP: hammer needs ≥1 loadable point (all refused: {stage} errno {errno})"
                );
                return;
            }
            Err(crate::btf_resolve::ConfiguredError::Load(
                crate::bpfloader::LoaderError::MapFailed { stage, errno },
            )) => {
                println!(
                    "SKIP: hammer needs creatable maps (map creation denied: {stage} errno {errno})"
                );
                return;
            }
            Err(crate::btf_resolve::ConfiguredError::Resolve(err)) => {
                println!("SKIP: hammer needs a usable bringup, refused on this kernel: {err}");
                return;
            }
            Err(err) => panic!("hammer bring-up failed: {err}"),
        };
        assert!(!sensor.links.is_empty(), "test needs attached links");
        let backend = KCryptoBackend::new();
        let generation = PlanGeneration::new(7);
        *backend.state.lock().unwrap() = Some(ConfiguredSession::new(
            generation,
            sensor,
            started,
            std::collections::HashMap::new(),
            None,
        ));
        backend.open_session(generation).expect("drain open");

        let stop = Arc::new(AtomicBool::new(false));
        let ready: Vec<Arc<AtomicU64>> = (0..4).map(|_| Arc::new(AtomicU64::new(0))).collect();
        // M2: first fixture failure, if any — failed traffic must
        // never read ready (the join below fails the test loud).
        let first_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let mut hammers = Vec::new();
        for thread in 0..4 {
            let stop = Arc::clone(&stop);
            let ready = Arc::clone(&ready[thread]);
            let first_err = Arc::clone(&first_err);
            hammers.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match kryprobe_testkit::alg_fixture::skcipher_roundtrip("cbc(aes)", 4) {
                        Ok(_) => {
                            ready.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            let mut slot = first_err.lock().unwrap();
                            if slot.replace(format!("{err:?}")).is_none() {
                                stop.store(true, Ordering::Relaxed);
                            }
                            return;
                        }
                    }
                }
            }));
        }
        // Ready barrier: every hammer completed >= 1 SUCCESSFUL
        // roundtrip batch BEFORE the close starts, and all four loop
        // until stop (set after the close returns) — every hammer was
        // alive and generating traffic across the close, and the maps
        // hold hammer-attributed rows for the freeze comparison. A
        // write overlapping the CLOSED store itself is highly
        // probable but not controlled (characterization, not proof).
        let barrier = Instant::now();
        while ready.iter().any(|r| r.load(Ordering::Relaxed) == 0) {
            assert!(
                barrier.elapsed() < Duration::from_secs(30),
                "hammers never became ready"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        let t0 = Instant::now();
        let sample = backend
            .finish_session(generation)
            .expect("finish under hammer");
        let close_dt = t0.elapsed();

        assert!(
            sample.fence.is_quiescent_receipt(),
            "close quiesces under hammer, got {:?}",
            sample.fence
        );
        assert!(
            close_dt < Duration::from_secs(4),
            "close is fast, not a deadline slog: {close_dt:?}"
        );
        // First terminal read BEFORE stop/join: stability immediately
        // after receipt, while refused post-close traffic still flies.
        let terminal = backend
            .session_ctx_terminal(generation)
            .expect("terminal ctx after Quiescent");
        stop.store(true, Ordering::Relaxed);
        for hammer in hammers {
            hammer.join().expect("hammer joins");
        }
        // M2: the barrier above only proves successful batches ran;
        // a fixture failure anywhere fails the test (failed traffic
        // never reads ready, so readiness still implies success).
        let first_err = first_err.lock().unwrap().clone();
        assert!(first_err.is_none(), "hammer traffic failed: {first_err:?}");
        let (Some(rows), Some(present), Some(system), Some(unknown), Some(drops)) = (
            terminal.rows,
            terminal.present_calls,
            terminal.system_calls,
            terminal.unknown_calls,
            terminal.drops,
        ) else {
            panic!("torn terminal read: {terminal:?}");
        };
        // `unknown` is Some, so `checked_sub` succeeded: the direct
        // subtraction below cannot underflow.
        assert_eq!(unknown, system - present, "unknown-by-difference holds");
        assert!(rows > 0 && system > 0, "hammer traffic observed");
        let terminal2 = backend
            .session_ctx_terminal(generation)
            .expect("second terminal read");
        assert_eq!(
            (
                terminal2.rows,
                terminal2.present_calls,
                terminal2.system_calls,
                terminal2.unknown_calls,
                terminal2.drops
            ),
            (
                Some(rows),
                Some(present),
                Some(system),
                Some(unknown),
                Some(drops)
            ),
            "terminal frozen from receipt across the join"
        );
    }

    #[test]
    fn terminal_interval_rejects_contradictions_without_clamping() {
        let mut sample = AggregateTerminalSample {
            snapshot: hand_snapshot(&[1], Some(1)),
            who: Vec::new(),
            who_drops: 0,
            queued_omissions: 0,
            drops: [0; 8],
            drain: Default::default(),
            started_ns: 10,
            fence: crate::kcrypto_fence::CloseOutcome::Pending,
        };
        sample.snapshot.monotonic_ns = 200;
        assert!(
            sample.validate_interval().is_ok(),
            "zero stamps remain unspecified"
        );
        for (first, last) in [(9u64, 100u64), (20, 201), (100, 20)] {
            let mut bytes = hand_agg(1);
            bytes[302..310].copy_from_slice(&first.to_le_bytes());
            bytes[310..318].copy_from_slice(&last.to_le_bytes());
            sample.snapshot.rows = vec![crate::kcrypto_snapshot::RowBytes::new(bytes).unwrap()];
            assert!(
                sample.validate_interval().is_err(),
                "contradictory {first}/{last}"
            );
        }
        sample.snapshot.rows.clear();
        sample.snapshot.monotonic_ns = 9;
        assert!(
            sample.validate_interval().is_err(),
            "upper wall precedes lower wall"
        );
    }

    #[test]
    fn terminal_map_failure_is_not_an_empty_success_sample() {
        let sensor = configured_with_non_map_fds();
        assert!(crate::kcrypto_snapshot::terminal_rows(&sensor, Vec::new()).is_err());
    }

    #[test]
    fn drain_open_failure_is_sticky_for_direct_backend_callers() {
        let backend = KCryptoBackend::new();
        let generation = PlanGeneration::new(4);
        *backend.state.lock().unwrap() = Some(ConfiguredSession::new(
            generation,
            configured_with_non_map_fds(),
            10,
            std::collections::HashMap::new(),
            None,
        ));
        let first = backend.open_session(generation).unwrap_err();
        assert!(first.to_string().contains("kcrypto_session_drain"));
        let second = backend.open_session(generation).unwrap_err();
        assert!(
            second.to_string().contains("kcrypto_session_closed"),
            "failed capture cannot restart its collector: {second}"
        );
        assert!(backend.abort_session(generation).is_ok());
    }

    #[test]
    fn running_read_failure_refuses_later_sampling_and_finalize() {
        let backend = KCryptoBackend::new();
        let generation = PlanGeneration::new(4);
        *backend.state.lock().unwrap() = Some(ConfiguredSession::new(
            generation,
            configured_with_non_map_fds(),
            10,
            std::collections::HashMap::new(),
            None,
        ));
        let first = backend.session_who(generation).unwrap_err();
        assert!(first.to_string().contains("kcrypto_session_who"));
        assert!(
            backend
                .session_who(generation)
                .unwrap_err()
                .to_string()
                .contains("kcrypto_session_closed")
        );
        assert!(backend.finish_session(generation).is_err());
        let ctx = FinalizeContext {
            session: SessionId::new(1),
            coverage: &kryprobe_core::evidence::CoverageSummary::not_run(),
            integrity: &IntegritySummary::default(),
        };
        let err = backend.finalize(&ctx).unwrap_err().to_string();
        assert!(err.contains("kcrypto_session_failed"));
        assert!(
            err.contains("kcrypto_session_who"),
            "original failure retained"
        );
        assert!(backend.abort_session(generation).is_ok());
    }

    #[test]
    fn staged_inputs_roundtrip_and_drain_once() {
        // H1(b)/M2: live stages its already-read object bytes + token
        // file; configure drains them exactly once (second drain is
        // empty — no stale reuse across generations).
        let backend = KCryptoBackend::new();
        let scratch = kryprobe_testkit::TempDir::named("k3-merge-stage").expect("scratch");
        let probe = scratch.path().join("probe");
        std::fs::write(&probe, b"token").expect("write probe");
        let file = std::fs::File::open(&probe).expect("open probe");
        backend.stage_session_inputs(vec![0x7f, b'E', b'L', b'F'], Some(file));
        let first = backend.take_staged_inputs();
        assert_eq!(first.object, Some(vec![0x7f, b'E', b'L', b'F']));
        assert!(first.token.is_some(), "staged token drains");
        let second = backend.take_staged_inputs();
        assert_eq!(second.object, None, "bytes drain once");
        assert!(second.token.is_none(), "token drains once");
    }
}
