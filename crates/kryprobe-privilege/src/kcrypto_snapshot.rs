// SPDX-License-Identifier: GPL-3.0-or-later
//! kcrypto snapshot rows: map walk + row codec + ring drain (K2 Task 1).
//!
//! Data foundation for Task 2's backend: [`snapshot_rows`] walks the K1
//! sensor maps (`KAGG` full walk + percpu [`fold_vagg`], `KTOT`,
//! `KIDN[KIDN_DROPS]`, `KRING` drain) and packs everything into
//! versioned snapshot rows; [`parse_snapshot_row`] is the fallible
//! decode entry Task 2's `decode` calls per [`RawEvent`], and the
//! `raw_event_for_*` constructors wrap typed rows into `RawEvent`s with
//! D7 headers.
//!
//! Row wire (D7): `ver:u8` (`0x01`) + `kind:u8` (`1` agg / `2` totals /
//! `3` ident) + body. Agg body = `KAgg` key bytes (260) + folded `VAgg`
//! (120) = 382B; totals body = folded `VAgg` (120) = 122B; ident body =
//! `KCtl` ring record (48) = 50B. Header (D7): `backend_id` 3,
//! `event_kind` observation, `flags` bit0 `status_canonical`, `tgid`/
//! `tid`/`cpu` zero (system-wide aggregates have no single owner —
//! documented-unknown per C10, never fabricated), `monotonic_ns` from
//! the row (`VAgg.last_ns` for agg/totals, `KCtl.val2` first-seen ns
//! for idents).
//!
//! Live ticks share one session drain; their userspace barrier only orders
//! forwarded host records. Shutdown joins that drain and decodes its complete
//! forwarded tail. Terminal map reads are still non-atomic: this profile has
//! no kernel writer fence. Ring loss belongs to the backend; measured queue
//! loss is fed once from the checked drain statistics.
//!
//! Privacy (kp2 S9): snapshot bytes re-encode K1 map/ring bytes only —
//! aggregate counters, algorithm/driver names, and identity hashes. No
//! keys, IVs, plaintext, ciphertext, digests, buffers, or pointers flow
//! through these paths or logs (the K1 canary + tripwire suites stay
//! green and unmodified).
//!
//! No new privileged syscall sites: map access reuses [`crate::mapops`],
//! the ring reuses [`DrainThread`], time is unprivileged `clock_gettime`.

use kryprobe_abi::kcrypto_agg::{
    KAGG_MAX_ENTRIES, KAgg, KCTL_IDENT, KCTL_OVERFLOW, KCtl, KDROPS_SLOTS, KIDN_DROPS, KTOT_SLOTS,
    VAgg, fold_vagg, kagg_from_bytes, kctl_from_bytes, try_fold_vagg, vagg_from_bytes,
};
use kryprobe_abi::kcrypto_ctx::{KCTL_CTX_OVERFLOW, KCtxKey, VCtx, fold_vctx};
use kryprobe_abi::{ABI_VERSION, BACKEND_KCRYPTO, EVENT_OBSERVATION, RawEventHeader};
use kryprobe_core::DrainConfig;
use kryprobe_core::backend::RawEvent;
use kryprobe_core::error::{BackendError, InputReason};
use kryprobe_core::evidence::SharedLosses;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use crate::btf_resolve::ConfiguredKcrypto;
use crate::drain::{DrainError, DrainEvent, DrainThread};
use crate::fd::OwnedFd;
use crate::mapops::{
    MapOpsError, map_get_next_key, map_key_len, map_lookup_bytes, percpu_buffer_len,
};

/// Snapshot row wire version (D7).
pub const SNAPSHOT_VERSION: u8 = 0x01;
/// Snapshot row kind: aggregate (key + folded value).
pub const ROW_KIND_AGG: u8 = 1;
/// Snapshot row kind: totals (folded value only).
pub const ROW_KIND_TOTALS: u8 = 2;
/// Snapshot row kind: ring identity record.
pub const ROW_KIND_IDENT: u8 = 3;
/// Agg row bytes: ver + kind + `KAgg` (260) + folded `VAgg` (120).
pub const ROW_BYTES_LEN: usize = 382;
/// Totals row bytes: ver + kind + folded `VAgg` (120).
pub const TOTALS_BYTES_LEN: usize = 122;
/// Ident row bytes: ver + kind + `KCtl` (48).
pub const IDENT_BYTES_LEN: usize = 50;

/// Shared exact-length check (1A-M5): the three row newtypes are
/// thin wrappers over this, so the invariant lives in one place.
fn check_len(bytes: &[u8], expect: usize, reason: &'static str) -> Result<(), BackendError> {
    if bytes.len() != expect {
        return Err(BackendError::CorruptInput(InputReason::new(reason)));
    }
    Ok(())
}

/// One `KAGG` snapshot row: exactly 382 bytes (D7). The field is
/// private (1A-M5) — callers read through [`RowBytes::as_bytes`],
/// so post-construction mutation cannot compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowBytes(Vec<u8>);

impl RowBytes {
    /// Wrap exact-length bytes; anything else is [`BackendError::CorruptInput`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, BackendError> {
        check_len(&bytes, ROW_BYTES_LEN, "snapshot_row_len")?;
        Ok(Self(bytes))
    }

    /// Read-only view of the row bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for RowBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// One `KTOT` snapshot row: exactly 122 bytes (D7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotalsBytes(Vec<u8>);

impl TotalsBytes {
    /// Wrap exact-length bytes; anything else is [`BackendError::CorruptInput`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, BackendError> {
        check_len(&bytes, TOTALS_BYTES_LEN, "snapshot_totals_len")?;
        Ok(Self(bytes))
    }

    /// Read-only view of the row bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for TotalsBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// One `KRING` snapshot record: exactly 50 bytes (D7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentBytes(Vec<u8>);

impl IdentBytes {
    /// Wrap exact-length bytes; anything else is [`BackendError::CorruptInput`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, BackendError> {
        check_len(&bytes, IDENT_BYTES_LEN, "snapshot_ident_len")?;
        Ok(Self(bytes))
    }

    /// Read-only view of the record bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for IdentBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// One snapshot pass over a configured kcrypto sensor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRows {
    /// Full `KAGG` walk (key iteration + percpu fold), map order.
    pub rows: Vec<RowBytes>,
    /// `KTOT` row (`None` only if the key reads `ENOENT` — impossible
    /// on the array map, but the shape stays honest).
    pub totals: Option<TotalsBytes>,
    /// `KRING` `IDENT` + `OVERFLOW` records drained since the last call,
    /// ring order.
    pub idents: Vec<IdentBytes>,
    /// `OVERFLOW`-kind records in this drain (healthy: 0).
    pub overflow_identities: u64,
    /// `CTX_OVERFLOW`-kind records in this drain (healthy: 0):
    /// first-per-`kh` `KCTX`-full notices, independent of KIDN-full.
    pub ctx_overflow_identities: u64,
    /// `KIDN[KIDN_DROPS]` at snapshot time (M3: retained, not
    /// discarded — the feed and finalize reuse the closing snapshot's
    /// value instead of re-reading the key at session end).
    pub drops: u8,
    /// Snapshot wall (`CLOCK_MONOTONIC`, taken before the walk).
    pub monotonic_ns: u64,
    /// Window-max ring ingest lag in ns (R1 drain-lag gap):
    /// max over this window's timestamped `KRING` records
    /// (`IDENT`/`OVERFLOW` kinds) of (consume `CLOCK_MONOTONIC` −
    /// `KCtl.val2` event ns), saturating. Sparse by design (one
    /// record per new identity — steady-state windows read `None`).
    /// `None` means zero timestamped records (no data, not zero lag).
    pub lagmax_ns: Option<u64>,
}

/// Decoded snapshot row.
// By-value decode result, moved once per row: the 380B `Agg` variant is
// the row shape itself (no indirection — Task 2 matches by value).
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy)]
pub enum ParsedRow {
    /// Aggregate row: attribution key + folded counters.
    Agg {
        /// Attribution key.
        kagg: KAgg,
        /// Folded counters.
        vagg: VAgg,
    },
    /// Totals row: folded counters.
    Totals {
        /// Folded counters.
        vagg: VAgg,
    },
    /// Ring identity record.
    Ident {
        /// Identity control record.
        kctl: KCtl,
    },
}

// Manual: `KAgg` is packed without `Debug`, so the fields print through
// the sound unaligned accessors (names only — no secret bytes exist on
// this path to leak).
impl std::fmt::Debug for ParsedRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Agg { kagg, vagg } => f
                .debug_struct("Agg")
                .field("fam", &kagg.fam())
                .field("op", &kagg.op())
                .field("res", &kagg.res())
                .field("ctx", &kagg.ctx())
                .field("alg", &kagg.alg())
                .field("drv", &kagg.drv())
                .field("vagg", vagg)
                .finish(),
            Self::Totals { vagg } => f.debug_struct("Totals").field("vagg", vagg).finish(),
            Self::Ident { kctl } => f.debug_struct("Ident").field("kctl", kctl).finish(),
        }
    }
}

/// Fallible snapshot-row decode (Task 2's entry): ver/kind/len checks
/// fail as [`BackendError::CorruptInput`] with pinned reason strings.
/// Check order is version → kind → length.
pub fn parse_snapshot_row(payload: &[u8]) -> Result<ParsedRow, BackendError> {
    let corrupt = |reason: &'static str| BackendError::CorruptInput(InputReason::new(reason));
    // A short buffer has no version/kind to verify: it reports the
    // earliest check it cannot satisfy, never panics.
    if payload.first() != Some(&SNAPSHOT_VERSION) {
        return Err(corrupt("snapshot_version"));
    }
    let Some(kind) = payload.get(1) else {
        return Err(corrupt("snapshot_kind"));
    };
    match *kind {
        ROW_KIND_AGG => {
            if payload.len() != ROW_BYTES_LEN {
                return Err(corrupt("snapshot_row_len"));
            }
            // Exact slices: the decoders only fail on wrong length, so
            // the fallbacks below are unreachable-but-honest.
            let kagg =
                kagg_from_bytes(&payload[2..262]).ok_or_else(|| corrupt("snapshot_row_len"))?;
            let vagg =
                vagg_from_bytes(&payload[262..382]).ok_or_else(|| corrupt("snapshot_row_len"))?;
            Ok(ParsedRow::Agg { kagg, vagg })
        }
        ROW_KIND_TOTALS => {
            if payload.len() != TOTALS_BYTES_LEN {
                return Err(corrupt("snapshot_totals_len"));
            }
            let vagg =
                vagg_from_bytes(&payload[2..122]).ok_or_else(|| corrupt("snapshot_totals_len"))?;
            Ok(ParsedRow::Totals { vagg })
        }
        ROW_KIND_IDENT => {
            if payload.len() != IDENT_BYTES_LEN {
                return Err(corrupt("snapshot_ident_len"));
            }
            let kctl =
                kctl_from_bytes(&payload[2..50]).ok_or_else(|| corrupt("snapshot_ident_len"))?;
            Ok(ParsedRow::Ident { kctl })
        }
        _ => Err(corrupt("snapshot_kind")),
    }
}

/// D7 snapshot header: kcrypto backend, observation kind, `status_canonical`.
fn snapshot_header(payload_len: usize, monotonic_ns: u64) -> RawEventHeader {
    RawEventHeader {
        abi_version: ABI_VERSION,
        backend_id: BACKEND_KCRYPTO,
        event_kind: EVENT_OBSERVATION,
        flags: 0x0001, // bit0: status_canonical (D7).
        total_len: (size_of::<RawEventHeader>() + payload_len) as u32,
        // System-wide aggregates: no single tgid/tid/cpu — zeros are
        // documented-unknown per C10, never fabricated attribution.
        cpu: 0,
        session_cookie: 0,
        monotonic_ns,
        tgid: 0,
        tid: 0,
        process_generation: 0,
        plan_generation: 0,
        reserved: 0,
    }
}

/// Wrap an agg row into a borrowed [`RawEvent`] (infallible: the typed
/// row guarantees exact length, so every lookup below hits; the `0`
/// fallbacks are unreachable-but-panic-free).
pub fn raw_event_for_agg(row: &RowBytes) -> RawEvent<'_> {
    let monotonic_ns = row
        .0
        .get(262..382)
        .and_then(vagg_from_bytes)
        .map(|vagg| vagg.last_ns)
        .unwrap_or(0);
    RawEvent {
        header: snapshot_header(row.0.len(), monotonic_ns),
        payload: &row.0,
    }
}

/// Wrap a totals row into a borrowed [`RawEvent`] (infallible; see
/// [`raw_event_for_agg`]).
pub fn raw_event_for_totals(totals: &TotalsBytes) -> RawEvent<'_> {
    let monotonic_ns = totals
        .0
        .get(2..122)
        .and_then(vagg_from_bytes)
        .map(|vagg| vagg.last_ns)
        .unwrap_or(0);
    RawEvent {
        header: snapshot_header(totals.0.len(), monotonic_ns),
        payload: &totals.0,
    }
}

/// Wrap an ident record into a borrowed [`RawEvent`] (infallible; the
/// stamp is the record's first-seen ns — see [`raw_event_for_agg`]).
pub fn raw_event_for_ident(ident: &IdentBytes) -> RawEvent<'_> {
    let monotonic_ns = ident
        .0
        .get(2..50)
        .and_then(kctl_from_bytes)
        .map(|kctl| kctl.val2)
        .unwrap_or(0);
    RawEvent {
        header: snapshot_header(ident.0.len(), monotonic_ns),
        payload: &ident.0,
    }
}

/// Wrap row bytes into a borrowed [`RawEvent`] with a caller-supplied
/// stamp (H3): the tick loop parses each row once and reuses the
/// parsed stamp instead of re-slicing the payload for the header.
/// Same header shape as the `raw_event_for_*` constructors — only the
/// stamp source differs (parsed, not re-parsed).
pub fn raw_event_stamped(payload: &[u8], monotonic_ns: u64) -> RawEvent<'_> {
    RawEvent {
        header: snapshot_header(payload.len(), monotonic_ns),
        payload,
    }
}

/// Feed only the aggregate transport's measured queue losses. The backend
/// already owns the KIDN ring-reservation indicator.
#[must_use]
pub fn shared_losses_from_drain(stats: &crate::drain::DrainStats) -> SharedLosses {
    stats.shared_losses(0)
}

/// `CLOCK_MONOTONIC` now (unprivileged; the snapshot wall). The
/// syscall lives in [`host::monotonic_ns`](crate::host::monotonic_ns)
/// (single unsafe site); this keeps the snapshot error vocabulary.
fn monotonic_now() -> Result<u64, MapOpsError> {
    crate::host::monotonic_ns().map_err(|err| MapOpsError::LookupFailed {
        stage: "snapshot/clock".to_owned(),
        errno: err.raw_os_error().unwrap_or(libc::EIO),
    })
}

/// Little-endian `VAgg` encode: the exact inverse of [`vagg_from_bytes`]
/// (field order per the struct decl; offsets mirror the decoder).
fn vagg_to_bytes(vagg: &VAgg) -> [u8; 120] {
    let mut out = [0u8; 120];
    let words = [
        vagg.calls,
        vagg.bytes,
        vagg.ok,
        vagg.errors,
        vagg.queued,
        vagg.first_ns,
        vagg.last_ns,
    ];
    for (i, word) in words.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    for (i, bucket) in vagg.lat.iter().enumerate() {
        out[56 + i * 8..64 + i * 8].copy_from_slice(&bucket.to_le_bytes());
    }
    out
}

/// Full `KAGG` walk: key iteration + per-key percpu lookup + [`fold_vagg`].
fn walk_kagg(sensor: &ConfiguredKcrypto) -> Result<Vec<RowBytes>, MapOpsError> {
    let (ncpu, value_len) = percpu_buffer_len(size_of::<VAgg>())?;
    let mut rows = Vec::new();
    // M8: one lane buffer per walk, cleared per row (not one alloc
    // per row per tick).
    let mut lanes: Vec<VAgg> = Vec::with_capacity(ncpu);
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KAGG key is KAgg, exactly 260B (bpf-kcrypto map def).
        let next = unsafe {
            map_get_next_key(
                &sensor.loaded.maps.agg,
                key.as_deref(),
                260,
                "snapshot/kagg-iter",
            )
        }?;
        let Some(k) = next else { break };
        // SAFETY: KAGG is PerCpuHashMap<KAgg, VAgg>; VAgg is 120B
        // (vagg_to_bytes [u8; 120]); ncpu is possible_cpus, and the
        // kernel writes all possible lanes.
        let raw = unsafe {
            map_lookup_bytes(&sensor.loaded.maps.agg, &k, value_len, "snapshot/kagg-val")
        }?;
        lanes.clear();
        for c in 0..ncpu {
            let lane = raw
                .get(c * 120..(c + 1) * 120)
                .and_then(vagg_from_bytes)
                .ok_or_else(|| MapOpsError::LookupFailed {
                    stage: "snapshot/kagg-lane".to_owned(),
                    errno: libc::EBADMSG,
                })?;
            lanes.push(lane);
        }
        let folded = fold_vagg(&lanes);
        // Hand bytes → typed: the kernel hands exactly 260 key bytes,
        // so the row assembles to exactly 382 by construction.
        let mut bytes = Vec::with_capacity(ROW_BYTES_LEN);
        bytes.push(SNAPSHOT_VERSION);
        bytes.push(ROW_KIND_AGG);
        bytes.extend_from_slice(&k);
        bytes.extend_from_slice(&vagg_to_bytes(&folded));
        debug_assert_eq!(bytes.len(), ROW_BYTES_LEN);
        rows.push(RowBytes(bytes));
        key = Some(k);
    }
    Ok(rows)
}

/// `KTOT` read + percpu fold over all per-program slots (`None` on
/// slot-0 `ENOENT` only — any other errno fails the snapshot).
pub(crate) fn read_ktot(sensor: &ConfiguredKcrypto) -> Result<Option<TotalsBytes>, MapOpsError> {
    let (ncpu, value_len) = percpu_buffer_len(size_of::<VAgg>())?;
    let mut lanes = Vec::with_capacity(ncpu * KTOT_SLOTS as usize);
    for prog in 0..KTOT_SLOTS {
        // SAFETY: KTOT is PerCpuArray<VAgg> with one slot per program
        // (ADR-0013); VAgg is 120B (vagg_to_bytes [u8; 120]); ncpu is
        // possible_cpus.
        let raw = match unsafe {
            map_lookup_bytes(
                &sensor.loaded.maps.total,
                &prog.to_le_bytes(),
                value_len,
                "snapshot/ktot",
            )
        } {
            Ok(raw) => raw,
            Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => {
                if prog == 0 {
                    return Ok(None);
                }
                return Err(MapOpsError::LookupFailed {
                    stage: "snapshot/ktot-slot".to_owned(),
                    errno,
                });
            }
            Err(err) => return Err(err),
        };
        for c in 0..ncpu {
            let lane = raw
                .get(c * 120..(c + 1) * 120)
                .and_then(vagg_from_bytes)
                .ok_or_else(|| MapOpsError::LookupFailed {
                    stage: "snapshot/ktot-lane".to_owned(),
                    errno: libc::EBADMSG,
                })?;
            lanes.push(lane);
        }
    }
    let mut bytes = Vec::with_capacity(TOTALS_BYTES_LEN);
    bytes.push(SNAPSHOT_VERSION);
    bytes.push(ROW_KIND_TOTALS);
    bytes.extend_from_slice(&vagg_to_bytes(&fold_vagg(&lanes)));
    debug_assert_eq!(bytes.len(), TOTALS_BYTES_LEN);
    Ok(Some(TotalsBytes(bytes)))
}

/// Checked `KTOT` read + percpu fold over all per-program slots for
/// the M1 receipt path (N5): same bytes as [`read_ktot`] when clean,
/// `EOVERFLOW` when the fold refuses (lane-sum overflow or an
/// already-saturated input word — ADR-0008 §(e)).
/// Tick/report/legacy-terminal callers keep [`read_ktot`]
/// (saturating fold, frozen behavior).
pub(crate) fn read_ktot_checked(
    sensor: &ConfiguredKcrypto,
) -> Result<Option<TotalsBytes>, MapOpsError> {
    let (ncpu, value_len) = percpu_buffer_len(size_of::<VAgg>())?;
    let mut lanes = Vec::with_capacity(ncpu * KTOT_SLOTS as usize);
    for prog in 0..KTOT_SLOTS {
        // SAFETY: KTOT is PerCpuArray<VAgg> with one slot per program
        // (ADR-0013); VAgg is 120B (vagg_to_bytes [u8; 120]); ncpu is
        // possible_cpus.
        let raw = match unsafe {
            map_lookup_bytes(
                &sensor.loaded.maps.total,
                &prog.to_le_bytes(),
                value_len,
                "snapshot/ktot",
            )
        } {
            Ok(raw) => raw,
            Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => {
                if prog == 0 {
                    return Ok(None);
                }
                return Err(MapOpsError::LookupFailed {
                    stage: "snapshot/ktot-slot".to_owned(),
                    errno,
                });
            }
            Err(err) => return Err(err),
        };
        for c in 0..ncpu {
            let lane = raw
                .get(c * 120..(c + 1) * 120)
                .and_then(vagg_from_bytes)
                .ok_or_else(|| MapOpsError::LookupFailed {
                    stage: "snapshot/ktot-lane".to_owned(),
                    errno: libc::EBADMSG,
                })?;
            lanes.push(lane);
        }
    }
    let folded = try_fold_vagg(&lanes).ok_or_else(|| MapOpsError::LookupFailed {
        stage: "snapshot/ktot-checked".to_owned(),
        errno: libc::EOVERFLOW,
    })?;
    let mut bytes = Vec::with_capacity(TOTALS_BYTES_LEN);
    bytes.push(SNAPSHOT_VERSION);
    bytes.push(ROW_KIND_TOTALS);
    bytes.extend_from_slice(&vagg_to_bytes(&folded));
    debug_assert_eq!(bytes.len(), TOTALS_BYTES_LEN);
    Ok(Some(TotalsBytes(bytes)))
}

/// Read `KIDN[KIDN_DROPS]` (the ring-reserve counter) into
/// [`SnapshotRows::drops`]. Absent key = healthy zero; any other errno
/// fails the snapshot (a broken `KIDN` read must be loud, never a
/// silent zero).
fn read_kidn_drops(sensor: &ConfiguredKcrypto) -> Result<u8, MapOpsError> {
    // SAFETY: KIDN is HashMap<u64, u8>; value_len 1 is exact.
    match unsafe {
        map_lookup_bytes(
            &sensor.loaded.maps.ident,
            &KIDN_DROPS.to_le_bytes(),
            1,
            "snapshot/kidn-drops",
        )
    } {
        Ok(value) => Ok(value.first().copied().unwrap_or(0)),
        Err(MapOpsError::LookupFailed { errno, .. }) if errno == libc::ENOENT => Ok(0),
        Err(err) => Err(err),
    }
}

/// `KRING` max entries: the 1MiB ringbuf (`KCRYPTO_MAPS` dims; the K1
/// suites hardcode the same `1 << 20`, and K1 dims are frozen).
const KRING_MAX_ENTRIES: u32 = 1 << 20;

/// Short-lived drain budgets: deep enough that KIDN-gated record counts
/// (at most one `IDENT` + one `OVERFLOW` for each of the
/// [`KAGG_MAX_ENTRIES`] identities)
/// can never fill the queue behind a concurrently-draining receiver.
const DRAIN_BUDGET: DrainConfig = DrainConfig {
    max_events_per_iter: 1024,
    queue_depth: 2 * KAGG_MAX_ENTRIES as u64,
    poll_timeout_ms: 10,
};

/// Map a drain setup failure onto [`MapOpsError`] (errno preserved, stage
/// names the snapshot ring path — the only error shape [`snapshot_rows`]
/// returns).
fn drain_setup_error(err: DrainError) -> MapOpsError {
    match err {
        DrainError::ThreadSpawnFailed { detail } => MapOpsError::LookupFailed {
            stage: format!("snapshot/ring-spawn:{detail}"),
            errno: libc::EAGAIN,
        },
        DrainError::WorkerPanicked | DrainError::CollectorDisconnected => {
            MapOpsError::LookupFailed {
                stage: format!("snapshot/ring-worker:{err}"),
                errno: libc::EIO,
            }
        }
        DrainError::ConfigInvalid { reason } => MapOpsError::LookupFailed {
            stage: format!("snapshot/ring-config:{reason}"),
            errno: libc::EINVAL,
        },
        DrainError::MmapFailed { stage, errno } => MapOpsError::LookupFailed {
            stage: format!("snapshot/ring-{stage}"),
            errno,
        },
        DrainError::EpollFailed { stage, errno } => MapOpsError::LookupFailed {
            stage: format!("snapshot/ring-{stage}"),
            errno,
        },
        // Unreachable from the spawn path (the snapshot ring has no
        // sensor states) — mapped, never panicked, for totality.
        DrainError::StateInvalid { expected, actual } => MapOpsError::LookupFailed {
            stage: format!("snapshot/ring-state:expected {expected}, sensor is {actual}"),
            errno: libc::EINVAL,
        },
    }
}

/// Push one ring record into the ident set: `IDENT`/`OVERFLOW`/
/// `CTX_OVERFLOW` kinds encode as [`IdentBytes`] (the two overflow
/// kinds additionally counted, separately — KIDN-full vs KCTX-full
/// are independent attribution losses); reserved kinds
/// (`GENCHANGE`/`GAP`/`HEALTH`, never emitted — K1 pins) skip
/// forward-compatibly. Non-48B payloads fail loud (BPF/ABI drift).
fn push_ident_record(
    record: Vec<u8>,
    idents: &mut Vec<IdentBytes>,
    overflow_identities: &mut u64,
    ctx_overflow_identities: &mut u64,
    lagmax_ns: &mut Option<u64>,
) -> Result<(), MapOpsError> {
    if record.len() != 48 {
        return Err(MapOpsError::LookupFailed {
            stage: "snapshot/ring-record-len".to_owned(),
            errno: libc::EBADMSG,
        });
    }
    let kctl = kctl_from_bytes(&record).ok_or_else(|| MapOpsError::LookupFailed {
        stage: "snapshot/ring-record-decode".to_owned(),
        errno: libc::EBADMSG,
    })?;
    // R1 drain lag: consume-time minus event-time, saturating (a
    // post-ingest clock step never underflows into a huge lag).
    // Control records are rare (2048/lifetime), so a clock read
    // per record is affordable and exact.
    if kctl.kind == KCTL_IDENT || kctl.kind == KCTL_OVERFLOW || kctl.kind == KCTL_CTX_OVERFLOW {
        let lag = monotonic_now()?.saturating_sub(kctl.val2);
        *lagmax_ns = Some(lagmax_ns.map_or(lag, |prev| prev.max(lag)));
    }
    match kctl.kind {
        KCTL_IDENT | KCTL_OVERFLOW | KCTL_CTX_OVERFLOW => {
            if kctl.kind == KCTL_OVERFLOW {
                *overflow_identities = overflow_identities.saturating_add(1);
            }
            if kctl.kind == KCTL_CTX_OVERFLOW {
                *ctx_overflow_identities = ctx_overflow_identities.saturating_add(1);
            }
            let mut bytes = Vec::with_capacity(IDENT_BYTES_LEN);
            bytes.push(SNAPSHOT_VERSION);
            bytes.push(ROW_KIND_IDENT);
            bytes.extend_from_slice(&record);
            debug_assert_eq!(bytes.len(), IDENT_BYTES_LEN);
            idents.push(IdentBytes(bytes));
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Collect ring records until the barrier checkpoint, then sweep the
/// post-barrier tail the worker may have pushed before observing stop.
fn collect_until_barrier(
    receiver: &std::sync::mpsc::Receiver<DrainEvent>,
    expected_barrier: u64,
    idents: &mut Vec<IdentBytes>,
    overflow_identities: &mut u64,
    ctx_overflow_identities: &mut u64,
    lagmax_ns: &mut Option<u64>,
) -> Result<(), MapOpsError> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(MapOpsError::LookupFailed {
                stage: "snapshot/ring-barrier-deadline".to_owned(),
                errno: libc::ETIMEDOUT,
            });
        }
        match receiver.recv_timeout(remaining) {
            Ok(DrainEvent::Record(record)) => {
                push_ident_record(
                    record,
                    idents,
                    overflow_identities,
                    ctx_overflow_identities,
                    lagmax_ns,
                )?;
            }
            Ok(DrainEvent::Barrier(id)) if id == expected_barrier => {
                for _ in 0..DRAIN_BUDGET.queue_depth {
                    match receiver.try_recv() {
                        Ok(DrainEvent::Record(record)) => push_ident_record(
                            record,
                            idents,
                            overflow_identities,
                            ctx_overflow_identities,
                            lagmax_ns,
                        )?,
                        _ => break,
                    }
                }
                return Ok(());
            }
            Ok(DrainEvent::Barrier(_)) => continue,
            Err(RecvTimeoutError::Timeout) => {
                return Err(MapOpsError::LookupFailed {
                    stage: "snapshot/ring-drain".to_owned(),
                    errno: libc::ETIMEDOUT,
                });
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(MapOpsError::LookupFailed {
                    stage: "snapshot/ring-drain".to_owned(),
                    errno: libc::EPIPE,
                });
            }
        }
    }
}

/// Spawn the session `KRING` drain: one spawn per session, shared by
/// every tick through [`snapshot_rows_with_drain`] (2B-C1 — a per-tick
/// spawn/stop pays thread + ~2MB mmap + epoll + up to 10ms quantum on
/// every tick, making sub-100ms cadence unachievable). Stop it once,
/// after closing owned links, via [`DrainThread::stop_and_drain`].
pub fn session_drain(sensor: &ConfiguredKcrypto) -> Result<DrainThread, MapOpsError> {
    DrainThread::spawn(&sensor.loaded.maps.ring, KRING_MAX_ENTRIES, &DRAIN_BUDGET)
        .map_err(drain_setup_error)
}

/// Drain one barrier window through a session drain: inject `barrier`,
/// collect records up to it, sweep the in-channel tail.
///
/// Window-attribution note: records the worker pushes after emitting
/// the barrier but before the sweep observe no newer barrier yet, so
/// the sweep attributes them to this window (up to one tick early).
/// Every forwarded record is consumed once. Queue refusals remain measured
/// separately; the per-call tail-race loss below cannot occur
/// while the drain stays open.
fn drain_idents_with(
    drain: &DrainThread,
    barrier: u64,
) -> Result<(Vec<IdentBytes>, u64, u64, Option<u64>), MapOpsError> {
    // The worker emits the barrier after the backlog it observed, so
    // this is a host checkpoint, not proof that kernel writers finished.
    drain.inject_barrier(barrier);
    let mut idents = Vec::new();
    let mut overflow_identities = 0;
    let mut ctx_overflow_identities = 0;
    let mut lagmax_ns = None;
    collect_until_barrier(
        drain.receiver(),
        barrier.max(1),
        &mut idents,
        &mut overflow_identities,
        &mut ctx_overflow_identities,
        &mut lagmax_ns,
    )?;
    Ok((
        idents,
        overflow_identities,
        ctx_overflow_identities,
        lagmax_ns,
    ))
}

/// Drain `KRING` through a short-lived [`DrainThread`] (spawn/stop per
/// call): one-shot wrapper retained for single snapshots for diagnostics. Live ticks share a [`session_drain`] instead (2B-C1).
/// This diagnostic wrapper does not return transport statistics. Production
/// finalization uses the persistent collector and its checked statistics.
///
/// Tail race CLOSED (P7/T12 — was an ACCEPTED v0.1 limitation):
/// records the worker forwarded after the post-barrier tail sweep
/// (see `collect_until_barrier`) now join this window through
/// join-then-sweep (`stop_and_drain`): the worker is joined BEFORE
/// the final channel sweep, and its own final ring sweep forwards
/// stop-time ring residue first — so the microsecond window between
/// the sweep and `stop()` no longer loses records.
///
/// Caller rule (retained defense-in-depth): treat unjoined hashes
/// (ident never seen for a row) as unknown
/// (`coverage_gap`/`unknown`) — never misattribute, crash, or
/// silently drop.
fn drain_idents(
    sensor: &ConfiguredKcrypto,
) -> Result<(Vec<IdentBytes>, u64, u64, Option<u64>), MapOpsError> {
    let drain = session_drain(sensor)?;
    let result = drain_idents_with(&drain, 1);
    // Always joined (even on collect failure) so the thread never escapes.
    let (stats, tail) = drain.stop_and_drain();
    let stats = stats.map_err(|err| MapOpsError::LookupFailed {
        stage: format!("snapshot/ring-stop:{err}"),
        errno: libc::EIO,
    });
    let (mut idents, mut overflow_identities, mut ctx_overflow_identities, mut lagmax_ns) =
        match (result, stats) {
            (Err(primary), Err(cleanup)) => {
                return Err(MapOpsError::LookupFailed {
                    stage: format!("{primary}; cleanup also failed: {cleanup}"),
                    errno: libc::EIO,
                });
            }
            (Err(primary), _) => return Err(primary),
            (_, Err(cleanup)) => return Err(cleanup),
            (Ok(rows), Ok(_)) => rows,
        };
    for event in tail {
        if let DrainEvent::Record(record) = event {
            push_ident_record(
                record,
                &mut idents,
                &mut overflow_identities,
                &mut ctx_overflow_identities,
                &mut lagmax_ns,
            )?;
        }
    }
    Ok((
        idents,
        overflow_identities,
        ctx_overflow_identities,
        lagmax_ns,
    ))
}

/// Snapshot every kcrypto map through a session drain: same walk as
/// [`snapshot_rows`], but the `KRING` window runs on the shared
/// [`DrainThread`] instead of a per-call spawn/stop (2B-C1).
///
/// `barrier` identifies this window on the drain: nonzero, distinct
/// per call within the drain's life (a tick counter satisfies this;
/// the id rides the `Barrier` event for debuggability — collection
/// consumes exactly one barrier per call, so sequential windows never
/// coalesce).
pub fn snapshot_rows_with_drain(
    sensor: &ConfiguredKcrypto,
    drain: &DrainThread,
    barrier: u64,
) -> Result<SnapshotRows, MapOpsError> {
    let monotonic_ns = monotonic_now()?;
    let rows = walk_kagg(sensor)?;
    let totals = read_ktot(sensor)?;
    let drops = read_kidn_drops(sensor)?;
    let (idents, overflow_identities, ctx_overflow_identities, lagmax_ns) =
        drain_idents_with(drain, barrier)?;
    Ok(SnapshotRows {
        rows,
        totals,
        idents,
        overflow_identities,
        ctx_overflow_identities,
        drops,
        monotonic_ns,
        lagmax_ns,
    })
}

/// What one interval reading needs from the aggregate maps.
pub(crate) struct RunningTables {
    /// Every `KAGG` row.
    pub(crate) rows: Vec<RowBytes>,
    /// `KAGG` has no free entry.
    pub(crate) identity_table_full: bool,
    /// `KTOT` calls, summed without saturation.
    pub(crate) total_calls: u64,
}

/// Read the aggregate maps of a running or finished session.
pub(crate) fn read_running_tables(
    sensor: &ConfiguredKcrypto,
) -> Result<RunningTables, MapOpsError> {
    let rows = walk_kagg(sensor)?;
    let missing = |stage: &str| MapOpsError::LookupFailed {
        stage: stage.to_owned(),
        errno: libc::EBADMSG,
    };
    let totals = read_ktot_checked(sensor)?.ok_or_else(|| missing("reading/total-calls"))?;
    let total_calls = match parse_snapshot_row(totals.as_bytes()) {
        Ok(ParsedRow::Totals { vagg }) => vagg.calls,
        _ => return Err(missing("reading/total-calls-row")),
    };
    Ok(RunningTables {
        identity_table_full: rows.len() >= KAGG_MAX_ENTRIES as usize,
        rows,
        total_calls,
    })
}

/// Empty the event queue and return how many rows the algorithm table
/// refused since the last call.
pub(crate) fn take_overflows(drain: &DrainThread, barrier: u64) -> Result<u64, MapOpsError> {
    drain_idents_with(drain, barrier).map(|(_, overflows, _, _)| overflows)
}

/// Read final maps and decode the joined host tail. This is a non-atomic
/// sample: link close and the userspace barrier provide no kernel writer fence.
pub(crate) fn terminal_rows(
    sensor: &ConfiguredKcrypto,
    tail: Vec<DrainEvent>,
) -> Result<SnapshotRows, MapOpsError> {
    let mut snapshot = SnapshotRows {
        rows: walk_kagg(sensor)?,
        totals: read_ktot(sensor)?,
        drops: read_kidn_drops(sensor)?,
        idents: Vec::new(),
        overflow_identities: 0,
        ctx_overflow_identities: 0,
        monotonic_ns: 0,
        lagmax_ns: None,
    };
    append_drain_tail(&mut snapshot, tail)?;
    Ok(snapshot)
}

/// Decode forwarded tail records once, preserving their channel order.
pub(crate) fn append_drain_tail(
    snapshot: &mut SnapshotRows,
    tail: Vec<DrainEvent>,
) -> Result<(), MapOpsError> {
    for event in tail {
        if let DrainEvent::Record(record) = event {
            push_ident_record(
                record,
                &mut snapshot.idents,
                &mut snapshot.overflow_identities,
                &mut snapshot.ctx_overflow_identities,
                &mut snapshot.lagmax_ns,
            )?;
        }
    }
    Ok(())
}

/// Snapshot every kcrypto map of a configured sensor: `KAGG` full walk +
/// percpu fold, `KTOT`, the `KIDN_DROPS` validation read, and a `KRING`
/// drain. Map order for rows, ring order for idents.
///
/// One-shot form (spawn/stop per call): retained for single snapshots
/// for diagnostics. Live ticks use [`snapshot_rows_with_drain`].
pub fn snapshot_rows(sensor: &ConfiguredKcrypto) -> Result<SnapshotRows, MapOpsError> {
    let monotonic_ns = monotonic_now()?;
    let rows = walk_kagg(sensor)?;
    let totals = read_ktot(sensor)?;
    let drops = read_kidn_drops(sensor)?;
    let (idents, overflow_identities, ctx_overflow_identities, lagmax_ns) = drain_idents(sensor)?;
    Ok(SnapshotRows {
        rows,
        totals,
        idents,
        overflow_identities,
        ctx_overflow_identities,
        drops,
        monotonic_ns,
        lagmax_ns,
    })
}

/// Resident-entry counts over the agg maps (R1 occupancy gap):
/// every count the sealed P9 cells never gave. RESIDENCY, not loss
/// accounting: these count live map entries at close (arrays report
/// their slot count); drops/loss ride the snapshot `drops` and
/// integrity fields, never this struct. Each map is counted
/// independently; a failed walk yields `None` for that map (honest,
/// never a silent zero) and never fails the session — occupancy is
/// best-effort telemetry, not validity input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AggOccupancy {
    /// Resident `KAGG` rows.
    pub kagg: Option<u64>,
    /// `KTOT` slots by construction (one per program, ADR-0013).
    pub ktot: Option<u64>,
    /// Resident `KIDN` keys (first-seen gate + drop counters).
    pub kidn: Option<u64>,
    /// `KRING` pending bytes: always `None` (no ringbuf-occupancy
    /// API in aya-ebpf 0.2.1 — stated, not faked).
    pub kring_pending: Option<u64>,
    /// Resident `KWHO` rows.
    pub kwho: Option<u64>,
    /// Resident `KSTACK` ids (`None` when the stack-trace map
    /// refuses iteration on the running kernel).
    pub kstack: Option<u64>,
    /// Resident `KERR` rows.
    pub kerr: Option<u64>,
    /// Resident `KPARAMS` rows.
    pub kparams: Option<u64>,
    /// Resident `KKEYLEN` rows (v0.5.0 P2).
    pub kkeylen: Option<u64>,
    /// `KDROPS` counter slots by construction (programs × 8 sites,
    /// ADR-0013). Slot count, NOT drops observed — loss accounting
    /// rides the snapshot `drops` + integrity fields.
    pub kdrops_slots: Option<u64>,
    /// Resident `KCTX` rows (ctx-v1).
    pub kctx: Option<u64>,
}

/// Terminal ctx-v1 attribution account (M1 early gate): the operands
/// of the unknown-by-difference identity from one consistent
/// post-fence read. Every field is fail-soft (`None` = unreadable,
/// never a silent zero); the JUDGE recomputes
/// `unknown == system - present` and treats operands-present-but-
/// `unknown == None` as a contradiction (invalid), distinct from an
/// unreadable walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CtxTerminal {
    /// Resident `KCTX` rows.
    pub rows: Option<u64>,
    /// Σ `KCTX[*].calls` (saturating; call counts never near u64::MAX).
    pub present_calls: Option<u64>,
    /// `KTOT` system-ledger calls.
    pub system_calls: Option<u64>,
    /// `system - present` (checked; `None` on missing operands or a
    /// negative difference — see the struct docs).
    pub unknown_calls: Option<u64>,
    /// Exact `KCTX_DROPS` refuse-new count.
    pub drops: Option<u64>,
}

/// Iteration safety cap: 4x the largest agg map (`KWHO`, 16,384) —
/// a corrupt map iterator terminates here instead of spinning.
const OCCUPANCY_WALK_CAP: u64 = 65_536;

/// Count resident keys of one map fd by `get_next_key` iteration.
/// `None` on any walk failure (honest, never a silent zero).
fn count_map_entries(fd: &OwnedFd, stage: &str) -> Option<u64> {
    let key_size = map_key_len(fd, stage).ok()?;
    let mut count = 0u64;
    let mut key: Option<Vec<u8>> = None;
    loop {
        if count >= OCCUPANCY_WALK_CAP {
            return None;
        }
        // SAFETY: `key_size` comes from the kernel.
        let next = unsafe { map_get_next_key(fd, key.as_deref(), key_size, stage) }.ok()?;
        let Some(k) = next else { break };
        key = Some(k);
        count += 1;
    }
    Some(count)
}

/// Fold one `KCTX` dump into per-key totals (ADR-0008 §(e)): each
/// `(key, per-CPU lanes)` entry folds independently via [`fold_vctx`] —
/// counts never merge across context keys. Order-preserving.
#[must_use]
pub fn fold_ctx_dump(dump: &[(KCtxKey, Vec<VCtx>)]) -> Vec<(KCtxKey, VCtx)> {
    dump.iter()
        .map(|(key, lanes)| (*key, fold_vctx(lanes)))
        .collect()
}

/// Unknown-by-difference outcome over a consistent stop snapshot: the
/// system total, the summed per-context contribution, the unknown
/// magnitude, and the exact refused-insert count (`KCTX_DROPS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtxUnknownOutcome {
    /// The system total operand (`KTOT.calls`).
    pub system_total: u64,
    /// The summed per-context operand (`ΣKCTX.calls`).
    pub per_context_sum: u64,
    /// The unknown magnitude (`system_total − per_context_sum`).
    pub unknown: u64,
    /// Exact refused-insert count (informational: refused calls are
    /// already inside `unknown`, never double-counted).
    pub refused: u64,
}

/// Resolve unknown-by-difference from a fenced terminal snapshot
/// (ADR-0008 §(e)): checked subtraction via the Task 01 contract —
/// contradiction surfaces, never saturates. Callers must only invoke
/// this with a `Quiescent` receipt; unproven snapshots stay samples.
pub fn ctx_unknown_from_totals(
    system_total: u64,
    per_context_sum: u64,
    refused: u64,
) -> Result<CtxUnknownOutcome, String> {
    let diff = kryprobe_core::workload::UnknownByDifference::compute(
        kryprobe_core::workload::SnapshotConsistency::Quiescent,
        system_total,
        per_context_sum,
    )?;
    Ok(CtxUnknownOutcome {
        system_total: diff.system_total,
        per_context_sum: diff.per_context_sum,
        unknown: diff.unknown,
        refused,
    })
}

/// Read [`AggOccupancy`] through retained map FDs, including after link close.
/// Each count is an independent best-effort walk, not a consistency proof.
#[must_use]
pub fn snapshot_occupancy(sensor: &ConfiguredKcrypto) -> AggOccupancy {
    let maps = &sensor.loaded.maps;
    AggOccupancy {
        kagg: count_map_entries(&maps.agg, "snapshot/occ-kagg"),
        ktot: Some(u64::from(KTOT_SLOTS)),
        kidn: count_map_entries(&maps.ident, "snapshot/occ-kidn"),
        kring_pending: None,
        kwho: count_map_entries(&maps.who, "snapshot/occ-kwho"),
        kstack: count_map_entries(&maps.stack, "snapshot/occ-kstack"),
        kerr: count_map_entries(&maps.err, "snapshot/occ-kerr"),
        kparams: count_map_entries(&maps.params, "snapshot/occ-kparams"),
        kkeylen: count_map_entries(&maps.keylen, "snapshot/occ-kkeylen"),
        kdrops_slots: Some(u64::from(KDROPS_SLOTS)),
        kctx: count_map_entries(&maps.ctx, "snapshot/occ-kctx"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn collector_waits_for_its_expected_host_barrier() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(DrainEvent::Barrier(99)).unwrap();
        tx.send(DrainEvent::Barrier(98)).unwrap();
        let mut record = vec![0; 48];
        record[0] = KCTL_IDENT;
        tx.send(DrainEvent::Record(record)).unwrap();
        tx.send(DrainEvent::Barrier(7)).unwrap();
        let mut idents = Vec::new();
        collect_until_barrier(&rx, 7, &mut idents, &mut 0, &mut 0, &mut None).unwrap();
        assert_eq!(
            idents.len(),
            1,
            "earlier unrelated markers cannot terminate this window"
        );
    }

    #[test]
    fn terminal_unavailable_topology_refuses_before_bpf() {
        use crate::mapops::topology_tests::{assert_refused, sensor, with_topology};
        let (result, calls) = with_topology(None, || super::terminal_rows(&sensor(), Vec::new()));
        assert_refused(result, calls, libc::ENODATA);
    }
    #[test]
    fn unavailable_topology_refuses_totals_before_bpf() {
        use crate::mapops::topology_tests::{assert_refused, sensor, with_topology};
        let (result, calls) = with_topology(None, || super::read_ktot(&sensor()));
        assert_refused(result, calls, libc::ENODATA);
    }

    use super::*;

    #[test]
    fn vagg_encode_inverts_decode() {
        let vagg = VAgg {
            calls: 7,
            bytes: 224,
            ok: 6,
            errors: 1,
            queued: 0,
            first_ns: 100,
            last_ns: 200,
            lat: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        let bytes = vagg_to_bytes(&vagg);
        assert_eq!(bytes.len(), 120);
        // Spot-check offsets against the decoder's layout.
        assert_eq!(u64::from_le_bytes(bytes[0..8].try_into().unwrap()), 7);
        assert_eq!(u64::from_le_bytes(bytes[48..56].try_into().unwrap()), 200);
        assert_eq!(u64::from_le_bytes(bytes[112..120].try_into().unwrap()), 8);
        assert_eq!(vagg_from_bytes(&bytes).expect("roundtrip"), vagg);
        assert_eq!(
            vagg_from_bytes(&vagg_to_bytes(&VAgg::default())).expect("zero roundtrip"),
            VAgg::default()
        );
    }

    #[test]
    fn fixed_bytes_reject_wrong_len() {
        // 1A-M5: each newtype enforces its exact length (pins the
        // shared check through the refactor).
        for (len, ok) in [(ROW_BYTES_LEN - 1, false), (ROW_BYTES_LEN, true)] {
            assert_eq!(RowBytes::new(vec![0u8; len]).is_ok(), ok, "row {len}");
        }
        for (len, ok) in [(TOTALS_BYTES_LEN + 1, false), (TOTALS_BYTES_LEN, true)] {
            assert_eq!(TotalsBytes::new(vec![0u8; len]).is_ok(), ok, "totals {len}");
        }
        for (len, ok) in [(0, false), (IDENT_BYTES_LEN, true)] {
            assert_eq!(IdentBytes::new(vec![0u8; len]).is_ok(), ok, "ident {len}");
        }
    }

    #[test]
    fn fixed_bytes_expose_read_only_view() {
        // 1A-M5: callers read through as_bytes/AsRef — the field is
        // private, so post-construction mutation cannot compile.
        let row = RowBytes::new(vec![7u8; ROW_BYTES_LEN]).expect("hand row");
        assert_eq!(row.as_bytes().len(), ROW_BYTES_LEN);
        assert_eq!(row.as_bytes()[0], 7);
        let as_ref: &[u8] = row.as_ref();
        assert_eq!(as_ref.len(), ROW_BYTES_LEN);
    }

    #[test]
    fn monotonic_clock_is_live() {
        let first = monotonic_now().expect("clock reads");
        let second = monotonic_now().expect("clock reads");
        assert!(first > 0, "CLOCK_MONOTONIC is nonzero");
        assert!(second >= first, "CLOCK_MONOTONIC never goes backwards");
    }

    #[test]
    fn stamped_event_matches_parsed_stamp_header() {
        // H3: the stamped constructor carries the same header the
        // parsing constructor derives — only the stamp source differs.
        let vagg = VAgg {
            calls: 7,
            bytes: 224,
            ok: 6,
            errors: 1,
            queued: 0,
            first_ns: 100,
            last_ns: 200,
            lat: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        let mut bytes = vec![SNAPSHOT_VERSION, ROW_KIND_TOTALS];
        bytes.extend_from_slice(&vagg_to_bytes(&vagg));
        let totals = TotalsBytes::new(bytes).expect("hand totals");
        let parsed = raw_event_for_totals(&totals);
        let stamped = raw_event_stamped(&totals.0, 200);
        assert_eq!(stamped.header, parsed.header, "same header shape");
        assert_eq!(stamped.header.monotonic_ns, 200);
        assert_eq!(stamped.payload, parsed.payload);
    }
}
