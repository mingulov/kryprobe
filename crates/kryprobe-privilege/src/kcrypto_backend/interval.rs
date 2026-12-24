// SPDX-License-Identifier: GPL-3.0-or-later
//! Cumulative readings of a running aggregate session (ADR-0017).
//!
//! An interval capture subtracts two readings of the same counters. This
//! module reads them and removes the rows of processes that no longer exist.
//! It never resets a counter.

use super::session::{ConfiguredSession, SessionPhase, configured, protocol};
use super::snapshot_ctx::{caller_rows, read_drops_by_table};
use super::snapshot_who::{join_stack, read_kqskip};
use super::{
    CtxSnapshot, KCryptoBackend, KDROP_DESTROY, MissTerminal, join_agg_miss_deltas,
    miss_terminal_from_join, observe, snapshot_agg_misses, snapshot_drops,
};
use crate::btf_resolve::{ConfiguredKcrypto, KCRYPTO_TWIN_SECTIONS};
use crate::call_origin::{Origin, Origins};
use crate::fd::OwnedFd;
use crate::kcrypto_fence::CloseOutcome;
use crate::kcrypto_snapshot::{ParsedRow, parse_snapshot_row, read_running_tables, take_overflows};
use crate::library_calls::{self, LibraryHooks, SkippedRuns};
use crate::mapops::{MapOpsError, map_delete, map_lookup_bytes, percpu_buffer_len};
use crate::places::Places;
use crate::probe_cost::{ProbeCost, of_programs};
use kryprobe_abi::kcrypto_agg::{NO_USER, VWho, kh_of, try_fold_vwho_bytes};
use kryprobe_abi::kcrypto_ctx::{
    KCTX_KEY_SIZE, KCtxKey, VCTX_SIZE, VCtx, try_fold_vctx, vctx_from_bytes,
};
use kryprobe_abi::kcrypto_library::LibraryCall;
use kryprobe_core::error::BackendError;
use kryprobe_core::ids::PlanGeneration;
use std::collections::{BTreeMap, HashMap};

/// Who made the calls of a row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    /// Name of the thread; `None` when unknown.
    pub command: Option<String>,
    /// Name of the process, that of its first thread; `None` when unknown.
    pub process: Option<String>,
    /// What made the first call; `None` when unknown.
    pub origin: Option<Origin>,
    /// Size of the authentication tag; `None` when unknown, when the calls
    /// differ, and when there is none.
    pub tag_bytes: Option<u32>,
    /// Path of the program; `None` when the process is gone.
    pub program: Option<String>,
    /// Path of the cgroup; `None` when it is gone.
    pub cgroup_path: Option<String>,
}

/// What was found out about callers before.
#[derive(Debug, Default)]
pub struct Callers {
    origins: Origins,
    places: Places,
}

impl Callers {
    /// Nothing yet, on the running system.
    #[must_use]
    pub fn of_system() -> Self {
        Self {
            origins: Origins::default(),
            places: Places::of_system(),
        }
    }
}

/// What one counted row is about: the words behind a row hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallIdentity {
    /// Algorithm family (`skcipher`, `aead`, `ahash`, …).
    pub family: &'static str,
    /// Operation (`encrypt`, `digest`, …).
    pub operation: &'static str,
    /// Result class (`ok`, `error`, `queued`).
    pub result: &'static str,
    /// Execution context (`process`, `kthread`, `softirq`, …).
    pub context: &'static str,
    /// Algorithm name as the kernel gives it.
    pub algorithm: String,
    /// Driver name; `None` when no driver was chosen yet (allocation), and in
    /// the crypto library, which has none.
    pub driver: Option<String>,
    /// The function of the crypto library; `None` for the crypto API.
    pub library_function: Option<&'static str>,
    /// `false`: these calls work on data, but nothing says how much.
    pub bytes_known: bool,
}

/// Operations of library functions that get no data.
const WITHOUT_DATA: [&str; 7] = [
    "decrypt-final",
    "derive",
    "encrypt-final",
    "final",
    "generate",
    "init",
    "setkey",
];

impl CallIdentity {
    /// What a row of the crypto library is about, `None` when its number is
    /// unknown. `has_length`: whether this function says how long its data is.
    fn of_library(kh: u64, has_length: impl Fn(u16) -> bool) -> Option<Self> {
        let call = LibraryCall::of_hash(kh);
        let function = library_calls::function(call.function)?;
        Some(Self {
            family: function.family,
            operation: function.operation,
            result: observe::result_name(call.result),
            context: observe::context_name(call.context),
            algorithm: function.algorithm.to_owned(),
            driver: None,
            library_function: Some(function.symbol),
            bytes_known: WITHOUT_DATA.contains(&function.operation) || has_length(call.function),
        })
    }

    /// The kernel function that these calls were made of.
    #[must_use]
    pub fn hook(&self) -> String {
        if let Some(function) = self.library_function {
            return function.to_owned();
        }
        match (self.family, self.operation) {
            (_, "alloc") => "crypto_alloc_tfm_node".to_owned(),
            ("akcipher", operation) => format!("crypto_akcipher_sync_{operation}"),
            (family, operation) => format!("crypto_{family}_{operation}"),
        }
    }
}

/// Loss counters since the hooks were attached. All of them only grow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LossTotals {
    /// Counted calls that got no row because the caller table was full.
    pub caller_table_full: u64,
    /// The same for the caller table of the crypto library.
    pub library_table_full: u64,
    /// Probe runs that could not read what they needed to count a call.
    pub unreadable_calls: u64,
    /// Queued calls that were counted without a name.
    pub unnamed_queued: u64,
    /// Probe runs that the kernel skipped at functions of the crypto API
    /// (`None`: counter unreadable).
    pub skipped_runs: Option<u64>,
    /// The same at functions of the crypto library.
    pub skipped_library_runs: Option<u64>,
    /// Functions of the crypto library in modules that were loaded meanwhile:
    /// they got their hook late, or none.
    pub late_hooks: u64,
}

/// One reading of every counter an interval needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CumulativeReading {
    /// Monotonic time before the first counter was read.
    pub read_start_ns: u64,
    /// Monotonic time after the last counter was read.
    pub read_end_ns: u64,
    /// Every caller row, summed over CPUs. Those of the crypto library too.
    pub callers: Vec<CtxSnapshot>,
    /// Row hash to names. Read after `callers`, so every row has one.
    pub identities: HashMap<u64, CallIdentity>,
    /// `true` when the table of algorithm rows has no free entry. A new
    /// algorithm is then counted in `total_calls` only, and the kernel side
    /// cannot say so: its table of already reported rows is full as well.
    pub identity_table_full: bool,
    /// Rows refused by that table since the previous reading.
    pub identity_overflows: u64,
    /// All counted calls of the crypto API (`KTOT`).
    pub total_calls: u64,
    /// All counted calls of the crypto library.
    pub library_calls: u64,
    /// Loss counters.
    pub losses: LossTotals,
    /// Skipped probe runs of each kernel function with some.
    pub skipped_at: BTreeMap<String, u64>,
    /// Functions of the crypto library that cannot be observed. More can come
    /// with a module.
    pub library_unavailable: Vec<String>,
}

/// The last reading, taken after the hooks were detached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalReading {
    /// The counters.
    pub reading: CumulativeReading,
    /// `true` when no probe could still be running. Only then do the
    /// counters have to add up exactly.
    pub quiescent: bool,
}

/// A row that may be removed: its key and the call count last read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetireCandidate {
    /// Row key.
    pub key: KCtxKey,
    /// Calls at the previous readings. A row that moved is kept.
    pub calls: u64,
}

/// `read_start_ns` is the time before the first counter was read, including
/// the two that the caller passes: a loss after it may be in none of them.
fn read_all(
    sensor: &ConfiguredKcrypto,
    read_start_ns: u64,
    skipped: Option<Skipped>,
    identity_overflows: u64,
) -> Result<CumulativeReading, String> {
    let mut callers = caller_rows(&sensor.loaded.maps.ctx).map_err(|err| err.to_string())?;
    let library = caller_rows(&sensor.loaded.maps.library).map_err(|err| err.to_string())?;
    let (caller_table_full, library_table_full) =
        read_drops_by_table(sensor).map_err(|err| err.to_string())?;
    let tables = read_running_tables(sensor).map_err(|err| err.to_string())?;
    let mut identities = HashMap::with_capacity(tables.rows.len());
    for row in &tables.rows {
        let ParsedRow::Agg { kagg, .. } =
            parse_snapshot_row(row.as_bytes()).map_err(|err| err.to_string())?
        else {
            return Err("algorithm table: unexpected row kind".to_owned());
        };
        let (alg, drv) = (kagg.alg(), kagg.drv());
        let driver = observe::name_from_words(&drv);
        let kh = kh_of(kagg.fam(), kagg.op(), kagg.res(), kagg.ctx(), &alg, &drv);
        if is_of_library(kh) {
            return Err(format!(
                "algorithm row {kh:#x} looks like a library function"
            ));
        }
        identities.insert(
            kh,
            CallIdentity {
                family: observe::family_name(kagg.fam()),
                operation: observe::op_name(kagg.op()),
                result: observe::result_name(kagg.res()),
                context: observe::context_name(kagg.ctx()),
                algorithm: observe::name_from_words(&alg),
                driver: (!driver.is_empty()).then_some(driver),
                library_function: None,
                bytes_known: true,
            },
        );
    }
    let has_length = |number| {
        let hooks = sensor.library.as_ref();
        hooks.is_some_and(|hooks| hooks.has_length(number))
    };
    for row in &library {
        let kh = row.key.kh;
        let identity = CallIdentity::of_library(kh, has_length)
            .ok_or_else(|| format!("library row {kh:#x} has no function"))?;
        identities.insert(kh, identity);
    }
    callers.extend(library);
    let drops = snapshot_drops(sensor).map_err(|err| err.to_string())?;
    let unnamed_queued = read_kqskip(sensor).map_err(|err| err.to_string())?;
    let read_end_ns = crate::host::monotonic_ns().map_err(|err| err.to_string())?;
    Ok(CumulativeReading {
        read_start_ns,
        read_end_ns,
        callers,
        identities,
        identity_table_full: tables.identity_table_full,
        identity_overflows,
        total_calls: tables.total_calls,
        library_calls: tables.library_calls,
        losses: LossTotals {
            caller_table_full,
            library_table_full,
            unreadable_calls: drops[..KDROP_DESTROY]
                .iter()
                .fold(0, |sum, n| sum.saturating_add(*n)),
            unnamed_queued,
            skipped_runs: skipped.as_ref().map(|runs| sum(&runs.api)),
            skipped_library_runs: skipped.as_ref().map(|runs| sum(&runs.library)),
            late_hooks: sensor.library.as_ref().map_or(0, LibraryHooks::late),
        },
        skipped_at: skipped.map_or_else(BTreeMap::new, |mut runs| {
            // A function belongs to one of the two only.
            runs.api.append(&mut runs.library);
            runs.api
        }),
        library_unavailable: (sensor.library.as_ref())
            .map_or_else(Vec::new, LibraryHooks::unavailable),
    })
}

/// Whether a row with this hash is about the crypto library: its number, result
/// and context need the lower half only.
fn is_of_library(kh: u64) -> bool {
    kh >> 32 == 0
}

fn clock() -> Result<u64, BackendError> {
    crate::host::monotonic_ns().map_err(|err| protocol("kcrypto_reading_clock", &err.to_string()))
}

/// Skipped probe runs of each kernel function.
struct Skipped {
    api: SkippedRuns,
    library: SkippedRuns,
}

fn sum(runs: &SkippedRuns) -> u64 {
    runs.values()
        .fold(0, |sum, more| u64::saturating_add(sum, *more))
}

/// Since the counting began, until now or until it ended. `None` when either
/// reading failed.
fn skipped_runs(state: &ConfiguredSession) -> Option<Skipped> {
    let baseline = state.miss_baseline.as_ref()?;
    let current = state.misses_at_end.clone().unwrap_or_else(|| {
        snapshot_agg_misses(
            &state.sensor.loaded.progs,
            &state.sensor.loaded.starts,
            &state.sensor.links,
            &state.miss_sections,
        )
        .map_err(|err| err.to_string())
    });
    match miss_terminal_from_join(join_agg_miss_deltas(baseline, &current.ok()?)) {
        MissTerminal::Available(deltas) => {
            let library = match &state.sensor.library {
                Some(library) => library.skipped_while_counting()?,
                None => BTreeMap::new(),
            };
            let mut api = BTreeMap::new();
            for delta in deltas.iter().filter(|delta| delta.miss_delta > 0) {
                let runs: &mut u64 = api.entry(function_of(&delta.section)).or_default();
                *runs = runs.saturating_add(delta.miss_delta);
            }
            Some(Skipped { api, library })
        }
        MissTerminal::Unavailable { .. } => None,
    }
}

/// The kernel function that a program with this section is attached to.
fn function_of(section: &str) -> String {
    let hook = section.split_once('/').map_or(section, |(_, hook)| hook);
    let twin = KCRYPTO_TWIN_SECTIONS.iter().find(|(twin, _)| *twin == hook);
    twin.map_or(hook, |(_, function)| *function).to_owned()
}

impl KCryptoBackend {
    /// Whether the sensor can tell a softirq from the process that it
    /// interrupts.
    ///
    /// # Errors
    ///
    /// No session is configured.
    pub fn session_softirqs_known(&self, generation: PlanGeneration) -> Result<bool, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        Ok(configured(&mut guard, generation)?
            .sensor
            .loaded
            .softirqs_known)
    }

    /// The functions of the crypto library that this session observes: how many,
    /// and the names of those that it cannot. `None` when it was not asked to.
    ///
    /// # Errors
    ///
    /// No session is configured.
    pub fn session_library(
        &self,
        generation: PlanGeneration,
    ) -> Result<Option<(u64, Vec<String>)>, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let library = &configured(&mut guard, generation)?.sensor.library;
        Ok(library.as_ref().map(|library| {
            let unavailable = library.unavailable();
            (library.observed().len() as u64, unavailable)
        }))
    }

    /// What the probes of this session have cost so far. Their time is zero
    /// without a [`Measuring`](crate::probe_cost::Measuring).
    ///
    /// # Errors
    ///
    /// No session is configured, or the kernel does not say it.
    pub fn session_cost(&self, generation: PlanGeneration) -> Result<ProbeCost, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let sensor = &configured(&mut guard, generation)?.sensor;
        let loaded = sensor.loaded.progs.iter().chain(&sensor.loaded.starts);
        let library = sensor.library.iter().flat_map(LibraryHooks::programs);
        of_programs(loaded.map(|(_, program)| program).chain(library))
            .map_err(|err| protocol("kcrypto_cost", &err))
    }

    /// Read every counter of a running session once.
    ///
    /// # Errors
    ///
    /// Any unreadable map except the skipped-run counters, which are
    /// optional kernel statistics and read as `None`.
    pub fn session_reading(
        &self,
        generation: PlanGeneration,
        barrier: u64,
    ) -> Result<CumulativeReading, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        state.active()?;
        let result = (|| {
            let drain = state
                .drain
                .as_ref()
                .ok_or_else(|| protocol("kcrypto_drain_missing", "open session first"))?;
            let read_start_ns = clock()?;
            if let Some(library) = &mut state.sensor.library {
                library.follow_modules(&state.sensor.loaded);
            }
            let overflows = take_overflows(drain, barrier)
                .map_err(|err| protocol("kcrypto_reading_events", &err.to_string()))?;
            read_all(&state.sensor, read_start_ns, skipped_runs(state), overflows)
                .map_err(|err| protocol("kcrypto_reading", &err))
        })();
        if let Err(err) = &result {
            state.phase = SessionPhase::Failed(err.clone());
        }
        result
    }

    /// Read the counters after [`KCryptoBackend::finish_session`].
    /// `identity_overflows` is the number that its sample reported.
    ///
    /// # Errors
    ///
    /// The session was not finished, or a map is unreadable.
    pub fn session_final_reading(
        &self,
        generation: PlanGeneration,
        identity_overflows: u64,
    ) -> Result<FinalReading, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        let quiescent = match state.fence_outcome {
            Some(CloseOutcome::Quiescent(_)) => true,
            Some(CloseOutcome::Pending) => false,
            None => {
                return Err(protocol(
                    "kcrypto_final_reading_unfenced",
                    "final reading before the hooks were detached",
                ));
            }
        };
        let reading = read_all(
            &state.sensor,
            clock()?,
            skipped_runs(state),
            identity_overflows,
        )
        .map_err(|err| protocol("kcrypto_final_reading", &err))?;
        Ok(FinalReading { reading, quiescent })
    }

    /// Names and origins of callers, in the order asked. They are `None` when
    /// `KWHO` had no place for the caller.
    ///
    /// # Errors
    ///
    /// The map cannot be read.
    pub fn session_callers(
        &self,
        generation: PlanGeneration,
        callers: &[(KCtxKey, &CallIdentity)],
        known: &mut Callers,
    ) -> Result<Vec<Caller>, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        if let Some(library) = &state.sensor.library {
            known.origins.observe(library.observed());
        }
        callers
            .iter()
            .map(|(key, identity)| {
                caller_of(&state.sensor, key, identity, known)
                    .map_err(|err| protocol("kcrypto_caller", &err.to_string()))
            })
            .collect()
    }

    /// Delete the rows of processes that no longer exist and return the
    /// deleted keys. The caller has seen each row unchanged while the
    /// process was already gone; both are checked again here.
    ///
    /// # Errors
    ///
    /// The map cannot be read or written.
    pub fn session_retire(
        &self,
        generation: PlanGeneration,
        candidates: &[RetireCandidate],
    ) -> Result<Vec<KCtxKey>, BackendError> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let state = configured(&mut guard, generation)?;
        state.active()?;
        let mut retired = Vec::new();
        for candidate in candidates {
            if !crate::host::process_is_gone(candidate.key.tgid) {
                continue;
            }
            if retire_row(&state.sensor, candidate)
                .map_err(|err| protocol("kcrypto_retire", &err.to_string()))?
            {
                retired.push(candidate.key);
            }
        }
        Ok(retired)
    }
}

/// `KCtxKey` in map byte order (the inverse of `kctx_key_from_bytes`).
fn ctx_key_bytes(key: &KCtxKey) -> [u8; KCTX_KEY_SIZE] {
    let mut bytes = [0u8; KCTX_KEY_SIZE];
    bytes[..8].copy_from_slice(&key.kh.to_le_bytes());
    bytes[8..16].copy_from_slice(&key.cgroup.to_le_bytes());
    bytes[16..20].copy_from_slice(&key.tgid.to_le_bytes());
    bytes[20..24].copy_from_slice(&key.uid.to_le_bytes());
    bytes[24..32].copy_from_slice(&key.start_ns.to_le_bytes());
    bytes[32..36].copy_from_slice(&key.key_bytes.to_le_bytes());
    bytes[36..40].copy_from_slice(&key.errno.to_le_bytes());
    bytes[40..].copy_from_slice(&key.caller.to_le_bytes());
    bytes
}

fn caller_of(
    sensor: &ConfiguredKcrypto,
    key: &KCtxKey,
    identity: &CallIdentity,
    known: &mut Callers,
) -> Result<Caller, MapOpsError> {
    let unnamed = Caller {
        cgroup_path: known.places.cgroup(key.cgroup),
        ..Caller::default()
    };
    let (_, value_len) = percpu_buffer_len(size_of::<VWho>())?;
    let (_, names) = tables_of(sensor, key);
    // SAFETY: KWHO and KLIBWHO are PerCpuHashMap<KCtxKey, VWho> with this key
    // and a VWho per possible CPU; `value_len` covers all of them.
    let raw =
        match unsafe { map_lookup_bytes(names, &ctx_key_bytes(key), value_len, "interval/caller") }
        {
            Ok(raw) => raw,
            Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => {
                return Ok(unnamed);
            }
            Err(err) => return Err(err),
        };
    // A row that is just being inserted has no identity yet.
    let Some(who) = try_fold_vwho_bytes(&raw) else {
        return Ok(unnamed);
    };
    let origin = known
        .origins
        .of_id(who.stack, who.caller, &identity.hook(), || {
            join_stack(sensor, who.stack)
        })?;
    // The kernel does the work of a softirq for nobody.
    let named = key.uid != NO_USER;
    let process = Some(command_text(&who.leader_comm)).filter(|name| named && !name.is_empty());
    let program =
        (process.as_deref()).and_then(|name| known.places.program(key.tgid, key.start_ns, name));
    let tag_bytes = caller_row(sensor, key, "interval/caller-tag")?
        .filter(|row| row.authsize_mixed == 0 && row.authsize_unknown == 0)
        .filter(|row| row.authsize_known > 0)
        .map(|row| row.authsize_value);
    Ok(Caller {
        command: named.then(|| command_text(&who.comm)),
        process,
        origin,
        tag_bytes,
        program,
        ..unnamed
    })
}

/// The tables that hold this row and the names of its caller.
fn tables_of<'a>(sensor: &'a ConfiguredKcrypto, key: &KCtxKey) -> (&'a OwnedFd, &'a OwnedFd) {
    let maps = &sensor.loaded.maps;
    match is_of_library(key.kh) {
        true => (&maps.library, &maps.library_who),
        false => (&maps.ctx, &maps.who),
    }
}

/// One caller row, summed over CPUs.
fn caller_row(
    sensor: &ConfiguredKcrypto,
    key: &KCtxKey,
    what: &'static str,
) -> Result<Option<VCtx>, MapOpsError> {
    let (ncpu, value_len) = percpu_buffer_len(VCTX_SIZE)?;
    let (rows, _) = tables_of(sensor, key);
    // SAFETY: KCTX and KLIB are PerCpuHashMap<KCtxKey, VCtx> with this key and
    // a VCTX_SIZE value per possible CPU; `value_len` covers all of them.
    let raw = match unsafe { map_lookup_bytes(rows, &ctx_key_bytes(key), value_len, what) } {
        Ok(raw) => raw,
        Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => return Ok(None),
        Err(err) => return Err(err),
    };
    let lanes: Option<Vec<_>> = (0..ncpu)
        .map(|cpu| {
            raw.get(cpu * VCTX_SIZE..(cpu + 1) * VCTX_SIZE)
                .and_then(vctx_from_bytes)
        })
        .collect();
    Ok(lanes.and_then(|lanes| try_fold_vctx(&lanes)))
}

fn command_text(comm: &[u8; 16]) -> String {
    let end = comm.iter().position(|b| *b == 0).unwrap_or(comm.len());
    String::from_utf8_lossy(&comm[..end]).into_owned()
}

/// Delete one caller row if its count did not move. The row with the names of
/// the same caller goes with it: it never holds counts.
fn retire_row(
    sensor: &ConfiguredKcrypto,
    candidate: &RetireCandidate,
) -> Result<bool, MapOpsError> {
    let current = caller_row(sensor, &candidate.key, "interval/retire-read")?;
    let key = ctx_key_bytes(&candidate.key);
    if current.is_none_or(|row| row.calls != candidate.calls) {
        return Ok(false);
    }
    let (rows, names) = tables_of(sensor, &candidate.key);
    if !map_delete(rows, &key, "interval/retire")? {
        return Ok(false);
    }
    map_delete(names, &key, "interval/retire-name")?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kryprobe_abi::kcrypto_ctx::kctx_key_from_bytes;

    #[test]
    fn a_section_names_the_kernel_function() {
        for (section, function) in [
            ("fexit/crypto_skcipher_encrypt", "crypto_skcipher_encrypt"),
            ("fentry/crypto_ahash_final", "crypto_ahash_final"),
            ("kprobe.session/crypto_shash_digest", "crypto_shash_digest"),
            // A second program on the same function.
            ("fexit/crypto_aead_encrypt_len", "crypto_aead_encrypt"),
        ] {
            assert_eq!(function_of(section), function);
        }
    }

    #[test]
    fn a_row_names_the_kernel_function() {
        for (family, operation, function) in [
            ("skcipher", "encrypt", "crypto_skcipher_encrypt"),
            ("shash", "digest", "crypto_shash_digest"),
            ("akcipher", "decrypt", "crypto_akcipher_sync_decrypt"),
            ("rng", "reset", "crypto_rng_reset"),
            ("any", "alloc", "crypto_alloc_tfm_node"),
        ] {
            let identity = CallIdentity {
                family,
                operation,
                result: "ok",
                context: "process",
                algorithm: String::new(),
                driver: None,
                library_function: None,
                bytes_known: true,
            };
            assert_eq!(identity.hook(), function);
        }
    }

    #[test]
    fn row_keys_round_trip_through_the_map_decoders() {
        let key = KCtxKey {
            kh: 0x0102_0304_0506_0708,
            cgroup: 0x1112_1314_1516_1718,
            tgid: 0x2122_2324,
            uid: 0x3132_3334,
            start_ns: 0x4142_4344_4546_4748,
            key_bytes: 0x5152_5354,
            errno: -74,
            caller: 0xffff_ffff_8123_4567,
        };
        assert_eq!(kctx_key_from_bytes(&ctx_key_bytes(&key)), Some(key));
    }

    #[test]
    fn command_text_stops_at_the_terminator_and_survives_a_full_name() {
        assert_eq!(command_text(b"curl\0garbage\0\0\0\0"), "curl");
        assert_eq!(command_text(b"sixteen-chars-ab"), "sixteen-chars-ab");
        assert_eq!(command_text(&[0; 16]), "");
    }
}
