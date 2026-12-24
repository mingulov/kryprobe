// SPDX-License-Identifier: GPL-3.0-or-later
//! Raw BPF spine loader: pure parse + syscall instantiate (T7c1).
//!
//! The load facet (`BpfLoadAuthority::load_program*` on
//! `LocalPrivilegedAuthority`) is the only entry: it asserts the frozen
//! [`SPINE_MAPS`] dims via [`parse_spine_object`], creates the maps,
//! applies relocations, and loads both programs with
//! `expected_attach_type = UPROBE_MULTI` and no BTF. Every fallible BPF
//! step reports stage + errno. The syscall half (`instantiate`,
//! `mapcreate`, `progload`) is crate-private.
//!
//! Micro-borrow: fail-closed raw loader incl. frozen dims + symbolic
//! map-fd fixups (osslscope loader-prepare pattern, reimplemented).
//!
//! K1 adds a second, independent load path for fexit/kcrypto objects
//! ([`parse_kcrypto_object`], [`load_kcrypto`]): `fexit/*` sections,
//! at most 64 programs, optional `.text`, the frozen [`KCRYPTO_MAPS`] dims,
//! `TRACING`/`FEXIT` loads with per-prog `attach_btf_id` (R1), and a
//! dot-free pin gate (R3). The spine path above is byte-identical.

pub(crate) mod instantiate;
pub(crate) mod kfunc;
pub(crate) mod mapcreate;
pub mod parse;
pub(crate) mod progload;

pub use instantiate::{
    CallbackLoad, check_pin_name, load_kcrypto, load_kcrypto_as, load_lifecycle, pin_fd,
};
pub use parse::{
    BpfInsn, MapReloc, ParsedKcrypto, ParsedSpine, insns_to_bytes, parse_kcrypto_object,
    parse_spine_object, valid_kcrypto_dims, valid_kcrypto_section,
};

use crate::fd::OwnedFd;
use crate::probe_kind::ProbeKind;
use kryprobe_abi::kcrypto_agg::{
    KAGG_MAX_ENTRIES, KATTRLOSS_SLOTS, KDROPS_SLOTS, KQSKIP_SLOTS, KTOT_SLOTS,
};
use kryprobe_abi::kcrypto_ctx::{KCTLCOUNT_SLOTS, KCTX_DROPS_SLOTS, KCTX_MAX_ENTRIES};
use kryprobe_abi::kcrypto_library::{KLIBFN_MAX, LibraryFunction};
use kryprobe_core::ProgramId;

/// Frozen dims of one spine map (ground truth: the built object).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapDims {
    /// BPF map type id.
    pub map_type: u32,
    /// Key size in bytes.
    pub key_size: u32,
    /// Value size in bytes.
    pub value_size: u32,
    /// Maximum entries.
    pub max_entries: u32,
}

/// Frozen spine maps, in creation order. Asserted against the object.
pub const SPINE_MAPS: &[(&str, MapDims)] = &[
    (
        "CONFIG",
        MapDims {
            map_type: 2,
            key_size: 4,
            value_size: 8,
            max_entries: 2,
        },
    ),
    (
        "START",
        MapDims {
            map_type: 2,
            key_size: 4,
            value_size: 8,
            max_entries: 1,
        },
    ),
    (
        "COUNT",
        MapDims {
            map_type: 6,
            key_size: 4,
            value_size: 8,
            max_entries: 64,
        },
    ),
    (
        "EVENTS",
        MapDims {
            map_type: 27,
            key_size: 0,
            value_size: 0,
            max_entries: 262_144,
        },
    ),
    (
        "LOSS",
        MapDims {
            map_type: 6,
            key_size: 4,
            value_size: 8,
            max_entries: 3,
        },
    ),
];

/// Frozen kcrypto maps, in creation order. Asserted against the object.
///
/// The exact Task-2 contract (`KConfig` 124B per C2 + the K4-fix3
/// `shash_base` word + the D3 `akcipher_base` word + the
/// `type_tfmsize_off` word + the K5 attribution tail + the ctx-v1
/// lifetime pair + the R4-M1 scan-bounds pair + the v0.5.0 P2/P3
/// AEAD-length/frontend-base tail, `KAgg` 260B, `VAgg` 120B —
/// `planning/kryprobe-phaseK1-sensor-plan.md` Task 2) plus the four K5
/// attribution maps (`KWHO`/`KSTACK`/`KERR`/`KPARAMS` —
/// `planning/kryprobe-phaseK5-attribution-token-design.md` §2.1) plus
/// the v0.5.0 P2 `KKEYLEN` setkey-length map plus
/// the fix-wave `KDROPS` pre-`KTOT` site counters (G-C1) plus the five
/// ctx-v1 maps (`KCTX`/`KCTX_DROPS`/`KCTLCLOSED`/`KCTXOVF`/`KCTLCOUNT`
/// — ADR-0008/ADR-0009, `VCtx` 112B with the v0.5.0 P3 AEAD tail)
/// plus the F02 `KATTRLOSS` WHO-loss flag
/// (BPF2: loss indication independent of `KIDN` capacity) plus the
/// tier-2 C5 `KQSKIP` queued-omission counter;
/// names dot-free per R3 (`evidence/k0/P1-attach-matrix.txt`).
pub const KCRYPTO_MAPS: &[(&str, MapDims)] = &[
    (
        "KCFG",
        MapDims {
            map_type: 2,
            key_size: 4,
            value_size: 132,
            max_entries: 1,
        },
    ),
    (
        "KAGG",
        MapDims {
            map_type: 5,
            key_size: 260,
            value_size: 120,
            max_entries: KAGG_MAX_ENTRIES,
        },
    ),
    (
        "KTOT",
        MapDims {
            map_type: 6,
            key_size: 4,
            value_size: 120,
            max_entries: KTOT_SLOTS,
        },
    ),
    (
        "KIDN",
        MapDims {
            map_type: 1,
            key_size: 8,
            value_size: 1,
            max_entries: KAGG_MAX_ENTRIES,
        },
    ),
    (
        "KRING",
        MapDims {
            map_type: 27,
            key_size: 0,
            value_size: 0,
            max_entries: 1_048_576,
        },
    ),
    (
        "KWHO",
        MapDims {
            map_type: 5,
            key_size: 48,
            value_size: 112,
            max_entries: 2048,
        },
    ),
    (
        "KSTACK",
        MapDims {
            map_type: 7,
            key_size: 4,
            value_size: 1016,
            max_entries: 1024,
        },
    ),
    (
        "KERR",
        MapDims {
            map_type: 1,
            key_size: 8,
            value_size: 4,
            max_entries: KAGG_MAX_ENTRIES,
        },
    ),
    (
        "KPARAMS",
        MapDims {
            map_type: 1,
            key_size: 8,
            value_size: 16,
            max_entries: KAGG_MAX_ENTRIES,
        },
    ),
    (
        "KKEYLEN",
        MapDims {
            map_type: 5,
            key_size: 8,
            value_size: 32,
            max_entries: KAGG_MAX_ENTRIES,
        },
    ),
    (
        "KCALL",
        MapDims {
            map_type: 1,
            key_size: 8,
            value_size: 16,
            max_entries: 16_384,
        },
    ),
    (
        "KOUTER",
        MapDims {
            map_type: 1,
            key_size: 8,
            value_size: 8,
            max_entries: 4096,
        },
    ),
    (
        "KTFMKEY",
        MapDims {
            map_type: 1,
            key_size: 8,
            value_size: 16,
            max_entries: 16_384,
        },
    ),
    (
        "KKEYAT",
        MapDims {
            map_type: 1,
            key_size: 8,
            value_size: 32,
            max_entries: 4096,
        },
    ),
    (
        "KQUEUED",
        MapDims {
            map_type: 1,
            key_size: 16,
            value_size: 24,
            max_entries: 4096,
        },
    ),
    (
        "KFAILED",
        MapDims {
            map_type: 2,
            key_size: 4,
            value_size: 8,
            max_entries: 1,
        },
    ),
    (
        "KZERO",
        MapDims {
            map_type: 2,
            key_size: 4,
            value_size: 120,
            max_entries: 1,
        },
    ),
    (
        "KDROPS",
        MapDims {
            map_type: 6,
            key_size: 4,
            value_size: 8,
            max_entries: KDROPS_SLOTS,
        },
    ),
    (
        "KCTX",
        MapDims {
            map_type: 5,
            key_size: 48,
            value_size: 112,
            max_entries: 1024,
        },
    ),
    (
        "KCTX_DROPS",
        MapDims {
            map_type: 6,
            key_size: 4,
            value_size: 8,
            max_entries: KCTX_DROPS_SLOTS,
        },
    ),
    (
        "KCTLCLOSED",
        MapDims {
            map_type: 2,
            key_size: 4,
            value_size: 1,
            max_entries: 1,
        },
    ),
    (
        "KCTXOVF",
        MapDims {
            map_type: 1,
            key_size: 8,
            value_size: 1,
            max_entries: KAGG_MAX_ENTRIES,
        },
    ),
    (
        "KCTLCOUNT",
        MapDims {
            map_type: 6,
            key_size: 4,
            value_size: 8,
            max_entries: KCTLCOUNT_SLOTS,
        },
    ),
    (
        "KATTRLOSS",
        MapDims {
            map_type: 6,
            key_size: 4,
            value_size: 8,
            max_entries: KATTRLOSS_SLOTS,
        },
    ),
    (
        "KQSKIP",
        MapDims {
            map_type: 6,
            key_size: 4,
            value_size: 8,
            max_entries: KQSKIP_SLOTS,
        },
    ),
    (
        "KLIB",
        MapDims {
            map_type: 5,
            key_size: 48,
            value_size: 112,
            max_entries: 1,
        },
    ),
    (
        "KLIBWHO",
        MapDims {
            map_type: 5,
            key_size: 48,
            value_size: 112,
            max_entries: 1,
        },
    ),
    (
        "KLIBFN",
        MapDims {
            map_type: 2,
            key_size: 4,
            value_size: size_of::<LibraryFunction>() as u32,
            max_entries: KLIBFN_MAX,
        },
    ),
];

/// Entry counts for the two tables that hold one row per process and
/// algorithm. The object's own sizes fill after about 200 processes on
/// a FIPS host, where each `getrandom()` caller adds five rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextCapacity {
    /// `KCTX` entries.
    pub ctx: u32,
    /// `KWHO` entries.
    pub who: u32,
    /// Entries of `KLIB` and of `KLIBWHO`: callers of the crypto library.
    pub library: u32,
}

impl ContextCapacity {
    /// The sizes built into the object.
    pub const OBJECT: Self = Self {
        ctx: KCTX_MAX_ENTRIES,
        who: 2 * KCTX_MAX_ENTRIES,
        library: 1,
    };

    /// Most bytes both tables may take, unless the object's own sizes
    /// already need more.
    pub const BUDGET_BYTES: u64 = 128 << 20;

    /// The largest size, up to 16,384 rows in each table, that fits
    /// [`Self::BUDGET_BYTES`] on a host with `cpus` possible CPUs.
    ///
    /// Both tables get the same size because each caller row in `KWHO`
    /// needs its `KCTX` row: without it the caller's user, cgroup and
    /// start time are unknown.
    #[must_use]
    pub fn for_cpus(cpus: u32) -> Self {
        [16_384, 8192, 4096, 2048]
            .into_iter()
            .map(|rows| Self {
                ctx: rows,
                who: rows,
                library: 1,
            })
            .find(|size| size.bytes(cpus) <= Self::BUDGET_BYTES)
            .unwrap_or(Self::OBJECT)
    }

    /// The same with room for callers of the crypto library: for as many as the
    /// other tables have, or for a half or a quarter when that would take more
    /// than half of [`Self::BUDGET_BYTES`] on a host with `cpus` possible CPUs.
    #[must_use]
    pub fn with_library(self, cpus: u32) -> Self {
        let bytes = |rows| {
            let library = Self {
                ctx: rows,
                who: rows,
                library: 1,
            };
            library.bytes(cpus)
        };
        let library = [self.ctx, self.ctx / 2]
            .into_iter()
            .find(|rows| bytes(*rows) <= Self::BUDGET_BYTES / 2)
            .unwrap_or(self.ctx / 4);
        Self { library, ..self }
    }

    /// Bytes of keys and per-CPU values when both tables are full.
    /// Kernel bookkeeping comes on top.
    #[must_use]
    pub fn bytes(self, cpus: u32) -> u64 {
        let entry = |key: u64, value: u64| key + value * u64::from(cpus);
        (u64::from(self.ctx) + u64::from(self.who)) * entry(48, 112)
    }

    /// Entry count to create map `name` with.
    pub(crate) fn entries(self, name: &str, dims: MapDims) -> u32 {
        match name {
            "KCTX" => self.ctx,
            "KWHO" => self.who,
            "KLIB" | "KLIBWHO" => self.library,
            // The library has other call stacks than the API.
            "KSTACK" if self.library > 1 => 4 * dims.max_entries,
            _ => dims.max_entries,
        }
    }
}

/// One parsed map: name + dims as found in the object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMap {
    /// Map name as found in the object.
    pub name: String,
    /// Dims as found in the object.
    pub dims: MapDims,
}

/// One parsed program: insn stream with calls resolved, map fds pending.
#[derive(Debug, Clone)]
pub struct ParsedProg {
    /// Program name.
    pub name: String,
    /// ELF section the program came from.
    pub section: String,
    /// Instruction stream with calls resolved.
    pub insns: Vec<BpfInsn>,
}

/// Raw loader failure: stage + detail, never a panic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoaderError {
    /// Object I/O failure.
    Io {
        /// Loader stage that failed.
        stage: &'static str,
        /// Failure detail.
        detail: String,
    },
    /// Object failed structural validation.
    BadObject {
        /// Rejection reason.
        reason: String,
    },
    /// Program id refused by the load-facet allowlist: a forbidden
    /// program, NOT a corrupt object (X16). Callers map this to exit 4
    /// / `Denied`, never to a corruption bucket.
    NotAllowed {
        /// Refused program id.
        id: ProgramId,
    },
    /// Map dims disagree with the frozen ground truth.
    DimMismatch {
        /// Offending map name.
        name: String,
    },
    /// Map type the raw loader does not support.
    UnsupportedMap {
        /// Offending map name.
        name: String,
    },
    /// Map symbol defined twice: the frozen table names each map once,
    /// so a duplicate is a corrupt/aliased object, never a merge.
    DuplicateMap {
        /// Offending map name.
        name: String,
    },
    /// Map creation failed.
    MapFailed {
        /// Loader stage that failed.
        stage: String,
        /// Kernel errno.
        errno: i32,
    },
    /// Program load failed.
    LoadFailed {
        /// Loader stage that failed.
        stage: String,
        /// Kernel errno.
        errno: i32,
        /// Verifier log tail.
        log: String,
    },
    /// Record buffer violates the 8-alignment precondition.
    MisalignedRecord {
        /// Misalignment residue (`addr % 8`, nonzero by
        /// construction): the same diagnostic value as the
        /// address, without carrying a pointer through the
        /// error (P7/T12 sol04 — no raw pointers in
        /// errors/debug/logs, even for rejected data).
        misalign: usize,
    },
    /// Pin name refused by the dot-free gate (R3): bpffs refuses dotted
    /// names with EPERM, so the loader rejects them typed, before any
    /// syscall. Empty names, `/`, and NUL fail here too (fail-closed
    /// path hygiene, same variant).
    BadPinName {
        /// Refused pin name.
        name: String,
    },
}

impl std::fmt::Display for LoaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { stage, detail } => write!(f, "loader I/O at {stage}: {detail}"),
            Self::BadObject { reason } => write!(f, "bad spine object: {reason}"),
            Self::NotAllowed { id } => {
                write!(f, "program {id:?} not in approved allowlist")
            }
            Self::DimMismatch { name } => write!(f, "map '{name}' dims mismatch frozen SPINE_MAPS"),
            Self::UnsupportedMap { name } => write!(f, "object has unknown map '{name}'"),
            Self::DuplicateMap { name } => write!(f, "object defines map '{name}' twice"),
            Self::MapFailed { stage, errno } => {
                write!(f, "map create failed at {stage}: errno {errno}")
            }
            Self::LoadFailed { stage, errno, log } => {
                write!(f, "prog load failed at {stage}: errno {errno}: {log}")
            }
            Self::MisalignedRecord { misalign } => {
                write!(
                    f,
                    "record buffer misaligned by {misalign} (violates 8-alignment)"
                )
            }
            Self::BadPinName { name } => {
                write!(
                    f,
                    "pin name '{name}' rejected: dot-free, slash-free, non-empty (R3)"
                )
            }
        }
    }
}

impl std::error::Error for LoaderError {}

/// Loaded spine maps, one RAII fd per map.
#[derive(Debug)]
pub struct SpineMaps {
    /// CONFIG map handle.
    pub config: OwnedFd,
    /// START map handle.
    pub start: OwnedFd,
    /// COUNT map handle.
    pub count: OwnedFd,
    /// EVENTS map handle.
    pub events: OwnedFd,
    /// LOSS map handle.
    pub loss: OwnedFd,
}

/// Loaded spine programs: entry + return.
#[derive(Debug)]
pub struct SpineProgs {
    /// Entry probe program handle.
    pub entry: OwnedFd,
    /// Return probe program handle.
    pub ret: OwnedFd,
}

/// Fully loaded spine: maps + programs, all RAII-owned.
#[derive(Debug)]
pub struct LoadedSpine {
    /// Loaded spine maps.
    pub maps: SpineMaps,
    /// Loaded spine programs.
    pub progs: SpineProgs,
}

/// Loaded kcrypto maps, one RAII fd per map (K1 Task 1 five + K5
/// Task 3 attribution four — [`snapshot_who`](crate::kcrypto_backend::snapshot_who)
/// reads the tail; dropping them here would close userspace's only
/// handles while the programs still reference the maps).
#[derive(Debug)]
pub struct KcryptoMaps {
    /// `KCFG` (resolved BTF ids + offsets).
    pub config: OwnedFd,
    /// `KAGG` (percpu aggregate counters).
    pub agg: OwnedFd,
    /// `KTOT` (global totals).
    pub total: OwnedFd,
    /// `KIDN` (ident/drop counters).
    pub ident: OwnedFd,
    /// `KRING` (ident record ring).
    pub ring: OwnedFd,
    /// `KWHO` (per-cpu caller identity; size: [`ContextCapacity`]).
    pub who: OwnedFd,
    /// `KSTACK` (kernel stack traces, 1024 entries).
    pub stack: OwnedFd,
    /// `KERR` (first errno per row hash).
    pub err: OwnedFd,
    /// `KPARAMS` (crypto params per row hash).
    pub params: OwnedFd,
    /// `KKEYLEN` (v0.5.0 P2 setkey-length state per identity hash).
    pub keylen: OwnedFd,
    /// `KKEYAT` (where a driver keeps the length of a key, per row hash).
    pub key_at: OwnedFd,
    /// `KDROPS` (pre-`KTOT` skip sites, 8 per-CPU u64 counters per
    /// program — ADR-0013).
    pub drops: OwnedFd,
    /// `KCTX` (ctx-v1 per-context counters; size: [`ContextCapacity`]).
    pub ctx: OwnedFd,
    /// `KCTX_DROPS` (ctx-v1 exact refused-insert count, 1 per-CPU u64).
    pub ctx_drops: OwnedFd,
    /// `KCTLCLOSED` (ctx-v1 fence closed flag, 1 byte).
    pub ctl_closed: OwnedFd,
    /// `KCTXOVF` (ctx-v1 first-per-`kh` overflow gate).
    pub ctx_ovf: OwnedFd,
    /// `KCTLCOUNT` (ctx-v1 per-CPU active-writer count, one per-CPU
    /// u64 lane per program — ADR-0013).
    pub ctl_count: OwnedFd,
    /// `KATTRLOSS` (F02 WHO-loss flag, one per-CPU u64 lane per
    /// program — ADR-0013; each lane saturates at 255 and the host
    /// fold saturates at 255 into `who_drops`).
    pub attr_loss: OwnedFd,
    /// `KQSKIP` (tier-2 C5 queued-omission counter, one exact
    /// per-CPU u64 lane per program — ADR-0013; the host folds
    /// lanes × slots exactly for conservation + integrity).
    pub qskip: OwnedFd,
    /// `KLIB` (callers of the crypto library; size: [`ContextCapacity`]).
    pub library: OwnedFd,
    /// `KLIBWHO` (their names and call stacks).
    pub library_who: OwnedFd,
    /// `KLIBFN` (what the hooks know about each library function).
    pub library_functions: OwnedFd,
}

/// The program that observes the functions of the crypto library, ready to be
/// loaded. It belongs to the maps that were created with it.
#[derive(Debug, Default)]
pub struct LibraryCode {
    /// One program for each function; the number of the function is missing.
    pub(crate) fexit: Vec<BpfInsn>,
    /// One program for all of them, when this kernel has such programs.
    pub(crate) session: Option<Vec<BpfInsn>>,
    /// Maps that only programs use. The code names them by their number, so
    /// they stay open as long as a program can still be loaded.
    pub(crate) _maps: Vec<OwnedFd>,
}

/// Fully loaded kcrypto object: maps + per-program fds, all RAII-owned.
///
/// `progs` carries only the programs that loaded; the per-point outcomes
/// (including `Missing`/`Unsupported`) ride the sibling [`PointStatus`]
/// vector returned by [`load_kcrypto`].
#[derive(Debug)]
pub struct LoadedKcrypto {
    /// Loaded kcrypto maps.
    pub maps: KcryptoMaps,
    /// Loaded programs as (name, handle) pairs.
    pub progs: Vec<(String, OwnedFd)>,
    /// The kernel function of each program in `progs`, in the same order.
    pub symbols: Vec<String>,
    /// Programs that run when a call starts, with the name of their hook's
    /// program. Only in the trampoline form: a session program does both.
    pub starts: Vec<(String, OwnedFd)>,
    /// Not loaded yet.
    pub library: LibraryCode,
    /// The form in which all programs were loaded.
    pub kind: ProbeKind,
    /// They can tell a softirq from the process that it interrupts.
    pub softirqs_known: bool,
}

/// Loaded lifecycle maps, by T06 profile name.
#[derive(Debug)]
pub struct LifecycleMaps {
    /// `LCFG` (sensor config, 64 bytes).
    pub config: OwnedFd,
    /// `LRING` (raw edge ringbuf).
    pub ring: OwnedFd,
    /// `LLOSS` (per-CPU per-hook loss counters, 5 classes × 4
    /// lanes; userspace folds per class).
    pub loss: OwnedFd,
    /// `LAGG` (per-CPU accepted-edge aggregate, 4 entries).
    pub agg: OwnedFd,
    /// `LCTR` (per-CPU per-program invocation sequences, 2 lanes;
    /// BPF-owned — userspace keeps the fd, never reads it).
    pub ctr: OwnedFd,
    /// `KSETKEY` (bounded per-transform setkey-presence map, P4;
    /// BPF-written — userspace keeps the fd; keys never render).
    pub setkey: OwnedFd,
    /// `KTOK` (bounded transient token→frontend scratch, P4;
    /// BPF-owned — userspace keeps the fd, never reads it).
    pub setkey_tok: OwnedFd,
    /// `LSETKLOSS` (per-CPU setkey-map pressure counters, P4;
    /// userspace sums at ledger time).
    pub setkey_loss: OwnedFd,
}

/// Loaded lifecycle object: maps + programs as (section, handle)
/// pairs (sections, not bare names: the attach dispatch routes on
/// the `fentry/`/`fexit/` prefix each program was parsed from).
///
/// No `try_clone` by design (T06): the sensor has exactly one owner.
/// The live-tick duplication (H1(b) pattern) arrives with the T08
/// backend wiring, alongside its first user.
#[derive(Debug)]
pub struct LoadedLifecycle {
    /// Loaded lifecycle maps.
    pub maps: LifecycleMaps,
    /// Loaded programs as (section, handle) pairs.
    pub progs: Vec<(String, OwnedFd)>,
}

/// Per-point load outcome (K1 Task 1; the plan's Self-Review pre-authorizes
/// this return extension: `load_kcrypto` takes attach ids and returns
/// per-point outcomes). A missing point degrades its op, never fails the
/// load: the load succeeds iff at least one program loads. Attach-level
/// attached/unsupported/missing arrives with the attach wiring (Task 3/K2),
/// which maps `Loaded` forward; `Missing`/`Unsupported` already degrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PointStatus {
    /// Program loaded with its `attach_btf_id`, ready to attach.
    Loaded {
        /// Program name.
        name: String,
    },
    /// No `attach_btf_id` was supplied for this program; skipped.
    Missing {
        /// Program name.
        name: String,
    },
    /// Load refused (verifier/capability); `detail` is a short reason.
    Unsupported {
        /// Program name.
        name: String,
        /// Short refusal reason.
        detail: String,
    },
}

impl PointStatus {
    /// Program name this outcome belongs to.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Loaded { name } | Self::Missing { name } | Self::Unsupported { name, .. } => name,
        }
    }
}

/// 8-alignment precondition for record buffers (abi `split_header` rule).
pub fn check_record_align(bytes: &[u8]) -> Result<(), LoaderError> {
    let addr = bytes.as_ptr() as usize;
    if addr.is_multiple_of(8) {
        Ok(())
    } else {
        Err(LoaderError::MisalignedRecord { misalign: addr % 8 })
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    fn dims(name: &str) -> MapDims {
        KCRYPTO_MAPS
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, d)| *d)
            .expect("known map")
    }

    #[test]
    fn object_capacity_matches_the_object() {
        assert_eq!(ContextCapacity::OBJECT.ctx, dims("KCTX").max_entries);
        assert_eq!(ContextCapacity::OBJECT.who, dims("KWHO").max_entries);
        // `bytes` must price the real row widths.
        for cpus in [1u32, 12, 128] {
            let want: u64 = ["KCTX", "KWHO"]
                .iter()
                .map(|name| {
                    let d = dims(name);
                    u64::from(d.max_entries)
                        * (u64::from(d.key_size) + u64::from(d.value_size) * u64::from(cpus))
                })
                .sum();
            assert_eq!(ContextCapacity::OBJECT.bytes(cpus), want);
        }
    }

    #[test]
    fn capacity_steps_down_with_cpus_and_keeps_the_floor() {
        for (cpus, rows) in [
            (1, 16_384),
            (36, 16_384),
            (37, 8192),
            (128, 4096),
            (256, 2048),
        ] {
            let size = ContextCapacity::for_cpus(cpus);
            assert_eq!((size.ctx, size.who), (rows, rows), "{cpus} CPUs");
        }
        assert_eq!(ContextCapacity::for_cpus(1024), ContextCapacity::OBJECT);
        for (cpus, rows) in [(1, 16_384), (17, 16_384), (18, 8192), (64, 4096)] {
            let size = ContextCapacity::for_cpus(cpus).with_library(cpus);
            assert_eq!(size.library, rows, "{cpus} CPUs");
        }
        for cpus in 1..=4096 {
            let size = ContextCapacity::for_cpus(cpus);
            assert!(size.ctx >= ContextCapacity::OBJECT.ctx);
            assert!(size.who >= ContextCapacity::OBJECT.who);
            assert!(
                size == ContextCapacity::OBJECT
                    || size.bytes(cpus) <= ContextCapacity::BUDGET_BYTES,
                "{cpus} CPUs over budget"
            );
        }
    }

    #[test]
    fn capacity_resizes_only_the_two_context_tables() {
        let big = ContextCapacity {
            ctx: 8192,
            who: 16_384,
            library: 2048,
        };
        for (name, d) in KCRYPTO_MAPS {
            let want = match *name {
                "KCTX" => 8192,
                "KWHO" => 16_384,
                "KLIB" | "KLIBWHO" => 2048,
                "KSTACK" => 4 * d.max_entries,
                _ => d.max_entries,
            };
            assert_eq!(big.entries(name, *d), want, "{name}");
            assert_eq!(
                ContextCapacity::OBJECT.entries(name, *d),
                d.max_entries,
                "{name}"
            );
        }
    }
}
