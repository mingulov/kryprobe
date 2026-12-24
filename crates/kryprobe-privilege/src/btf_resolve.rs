// SPDX-License-Identifier: GPL-3.0-or-later
//! vmlinux BTF resolver: func ids + struct-member offsets, unprivileged.
//!
//! [`resolve_core_btf_ids`] buckets the 9 P0 kcrypto attach symbols
//! (D4.1: validated / missing / incompatible —
//! `evidence/k0/P0-btf-ids.txt` pinned the original whole-map shape);
//! [`resolve_kcrypto_bringup`] walks the family-scoped offset
//! legs the aggregate BPF needs (K0 P2 chain +
//! `task_struct.flags` for the kthread classifier + the C2
//! AEAD/ahash length reads + the `crypto_shash.base` link (6.12 moved
//! it to byte 8 — G6 option (a): loader-side resolution, no CO-RE
//! relocations)) with per-family darken instead of the retired
//! whole-map [`BtfError::FirstMemberMoved`] refusal; and
//! [`resolve_lifecycle_offsets`] returns the shape-validated lifecycle
//! set (D3: per-consumer resolution, no shared union). All parse
//! `/sys/kernel/btf/vmlinux` raw
//! (world-readable; no privilege, no bpftool subprocess) with a strict
//! sequential walker: every truncation, unknown kind, or misaligned
//! member offset is [`BtfError`], never a guess.
//!
//! Micro-borrow: none — direct decode against the BTF spec
//! (`Documentation/bpf/btf.rst`, UAPI `linux/btf.h`).
//!
//! K1 Task 3 adds the CONFIG injection: [`kconfig_from_offsets`] (pure
//! 11-offsets + K5 attribution offsets + ctx-v1 pairs + R4-M1 scan
//! bounds + v0.5.0 P2/P3 tail → 124B projection) and
//! [`load_kcrypto_configured`] (the single resolve → load → write-KCFG
//! → attach entry; F03 splits it into [`load_kcrypto_staged`] +
//! [`attach_kcrypto_staged`] + [`start_counting`] so K2 reads the miss
//! baseline just before the first call counts). K5 Task 3 adds [`resolve_kcrypto_offsets`]
//! (fail-soft parent/params offsets + flags for the KCFG tail).

use crate::attach::{OwnedLink, attach_group_tracing, attach_kprobe};
use crate::bpfloader::kfunc::PreemptCount;
use crate::bpfloader::{ContextCapacity, LoadedKcrypto, LoaderError, PointStatus, load_kcrypto_as};
use crate::btf::{Btf, SplitBtf};
use crate::fd::OwnedFd;
use crate::library_calls::LibraryHooks;
use crate::local::LocalPrivilegedAuthority;
use crate::mapops::{MapOpsError, map_update_bytes};
use crate::probe::bpf_sys::{BPF_TRACE_FENTRY, BPF_TRACE_KPROBE_SESSION};
use crate::probe_kind::{ProbeKind, choose, read_facts};
use kryprobe_abi::kcrypto_agg::KConfig;
use kryprobe_core::attach::{CookieAllocator, GenerationGuard, LinkGroup};
use kryprobe_core::authority::AttachAuthority;
use kryprobe_core::ids::PlanGeneration;
use kryprobe_core::object::{ObjectRef, ObjectRole};
use kryprobe_core::plan::TargetScope;
use kryprobe_core::program::ProgramId;
use std::collections::HashMap;
use std::path::Path;

/// vmlinux BTF image (world-readable on the K0 host and the 6.12 guest).
const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";
/// Module BTF directory (world-readable; one file per BTF-carrying
/// module — absent file = module not loaded or built without BTF).
pub(crate) const MODULE_BTF_DIR: &str = "/sys/kernel/btf";

/// `PF_KTHREAD` — "I am a kernel thread" task flag.
///
/// Value from Linux `include/linux/sched.h`:
/// `#define PF_KTHREAD 0x00200000 /* I am a kernel thread */`
/// (verified against the installed
/// `linux-headers-7.0.0-31-generic/include/linux/sched.h:1781`).
pub const PF_KTHREAD: u32 = 0x0020_0000;

/// The 9 P0 kcrypto attach symbols (`evidence/k0/P0-btf-ids.txt`).
/// Single-definition statics in the crypto core: the first `FUNC`
/// record with the name is the attach target (K0 took the same row).
pub const KCRYPTO_SYMBOLS: &[&str] = &[
    "crypto_alloc_tfm_node",
    "crypto_destroy_tfm",
    "crypto_skcipher_encrypt",
    "crypto_skcipher_decrypt",
    "crypto_aead_encrypt",
    "crypto_aead_decrypt",
    "crypto_ahash_digest",
    "crypto_shash_digest",
    "crypto_shash_finup",
];

/// The 12 route symbols: alternate entry points whose
/// out-of-line presence varies by kernel (e.g. `crypto_ahash_final`
/// exists on 5.14/6.12 but not 7.3/7.4; `crypto_ahash_init` exists
/// on 6.12/7.3/7.4 but not 5.14; `crypto_shash_update`/
/// `crypto_shash_final` exist on 5.14/6.12 but not 7.3/7.4;
/// `crypto_ahash_update` exists on 6.12+ but is a static inline
/// on 5.14, where no fexit can attach; the two
/// `crypto_akcipher_sync_*` wrappers are out-of-line on 6.12+ but
/// absent on 5.14 (D3 M4 hooks: host 7.3.8 validates 5/8 with zero
/// incompatible; el9 stays 4/8 with `init`, `update` and both
/// sync wrappers missing; el10 validates 8/8; 7.4-rc6
/// validates 5/8 with sync fired via `keyctl pkey_encrypt`
/// (D3 guest re-run; rc6 pins never admit 7.4 final); the two
/// `crypto_*_setkey` sites (v0.5.0 P2) are out-of-line on 6.12+ but
/// route-scoped all the same — a kernel without them reports key
/// length unknown with `hook_missing`, never a refusal;
/// `crypto_rng_reset` (v0.5.0 Issue 5) is the out-of-line RNG
/// reseed entry on 6.12+ and 7.3 — a kernel without it, or with
/// an unproven `crypto_rng.base` first-member link, reports RNG
/// reseed unknown with the hook named in coverage, never a refusal;
/// `crypto_shash_tfm_digest` is a digest entry of its own on kernels whose
/// compiler put `crypto_shash_digest` into it).
/// Resolved best-effort by
/// [`resolve_route_btf_ids`]: a missing one skips its program
/// (`Missing`, never gating) and is named in coverage; a present
/// one must also prove its prototype (M6) or it lands in
/// [`RouteResolution::incompatible`] instead of attaching.
pub const KCRYPTO_ROUTE_SYMBOLS: &[&str] = &[
    "crypto_ahash_final",
    "crypto_ahash_finup",
    "crypto_ahash_init",
    "crypto_shash_update",
    "crypto_shash_final",
    "crypto_ahash_update",
    "crypto_akcipher_sync_encrypt",
    "crypto_akcipher_sync_decrypt",
    "crypto_skcipher_setkey",
    "crypto_aead_setkey",
    "crypto_rng_reset",
    "crypto_shash_tfm_digest",
    "crypto_shash_setkey",
    "crypto_ahash_setkey",
];

/// Program-name side of the route mapping, index-parallel to
/// [`KCRYPTO_ROUTE_SYMBOLS`]: [`ConfiguredPoint::name`] carries the
/// BPF program name, never the kernel symbol, so point-side route
/// classification keys off this table (comparing point names to the
/// symbol table matches nothing). Pinned to the real object's
/// `fexit/<route-symbol>` sections by `route_programs_pin_sections`.
pub const KCRYPTO_ROUTE_PROGRAMS: &[&str] = &[
    "kcrypto_ahashfinal",
    "kcrypto_ahashfinup",
    "kcrypto_ahashinit",
    "kcrypto_shashupdate",
    "kcrypto_shashfinal",
    "kcrypto_ahashupdate",
    "kcrypto_akcipherenc",
    "kcrypto_akcipherdec",
    "kcrypto_setkey_sk",
    "kcrypto_setkey_aead",
    "kcrypto_rngreset",
    "kcrypto_tfmdigest",
    "kcrypto_setkey_shash",
    "kcrypto_setkey_ahash",
];

/// The v0.5.0 P3 AEAD lengths-twin sections: `(twin section suffix,
/// main core symbol)` pairs. Twins need DISTINCT sections
/// (same-named link sections merge — the twin code would land dead
/// after the main leg's exit and trip the reachability gate), so
/// each twin section is its main leg's section plus the `_len`
/// suffix (no dots, R3); the staged loader matches each twin
/// section to its main leg's validated BTF id per-program (see the
/// twin-entries assembly in [`load_kcrypto_staged`]).
pub const KCRYPTO_TWIN_SECTIONS: &[(&str, &str)] = &[
    ("crypto_aead_encrypt_len", "crypto_aead_encrypt"),
    ("crypto_aead_decrypt_len", "crypto_aead_decrypt"),
];

/// Route symbol for a route program name (`None` for core/other
/// programs): index-parallel lookup over [`KCRYPTO_ROUTE_PROGRAMS`]
/// into [`KCRYPTO_ROUTE_SYMBOLS`].
pub fn route_symbol_for_program(program: &str) -> Option<&'static str> {
    KCRYPTO_ROUTE_PROGRAMS
        .iter()
        .position(|name| *name == program)
        .map(|index| KCRYPTO_ROUTE_SYMBOLS[index])
}

/// Program-name side of the core mapping, index-parallel to
/// [`KCRYPTO_SYMBOLS`] (D4.2: doctor classifies points by program
/// name — the symbol table matches nothing there). Pinned to the
/// real object's `fexit/<core-symbol>` sections by
/// `core_programs_pin_sections`.
pub const KCRYPTO_CORE_PROGRAMS: &[&str] = &[
    "kcrypto_alloc",
    "kcrypto_destroy",
    "kcrypto_skenc",
    "kcrypto_skdec",
    "kcrypto_aeadenc",
    "kcrypto_aeaddec",
    "kcrypto_ahash",
    "kcrypto_shash",
    "kcrypto_finup",
];

/// Core symbol for a core program name (`None` for route/other
/// programs): index-parallel lookup over [`KCRYPTO_CORE_PROGRAMS`]
/// into [`KCRYPTO_SYMBOLS`], plus the two v0.5.0 P3 AEAD lengths
/// twins (explicit arms — twins ride their own `_len` sections and
/// share only their mains' symbols, so they sit outside the
/// index-parallel tables by design).
pub fn core_symbol_for_program(program: &str) -> Option<&'static str> {
    match program {
        "kcrypto_aeadenc_len" => return Some("crypto_aead_encrypt"),
        "kcrypto_aeaddec_len" => return Some("crypto_aead_decrypt"),
        _ => {}
    }
    KCRYPTO_CORE_PROGRAMS
        .iter()
        .position(|name| *name == program)
        .map(|index| KCRYPTO_SYMBOLS[index])
}

/// v0.5.0 P3 AEAD lengths-twin program names (see
/// [`is_aeadlen_twin`]): the mask-gated twins on the aggregate
/// path (AF gate-attach evidence + expectation derive from these,
/// never a second spelling).
pub const AEADLEN_TWIN_PROGRAMS: &[&str] = &["kcrypto_aeadenc_len", "kcrypto_aeaddec_len"];

/// v0.5.0 P2 setkey-leg program names (see [`is_setkey_leg`]): the
/// mask-gated setkey legs on the aggregate path (same single
/// source as the twins above).
pub const SETKEY_LEG_PROGRAMS: &[&str] = &["kcrypto_setkey_sk", "kcrypto_setkey_aead"];

/// True iff the program is a v0.5.0 P3 AEAD lengths twin: an
/// auxiliary recorder sharing its main leg's hook (doctor counts
/// hooks, not recorders — twins never inflate the attached
/// fraction, and a failed twin surfaces by program name in the
/// unattached list plus the per-row v4 evidence reasons).
pub fn is_aeadlen_twin(program: &str) -> bool {
    AEADLEN_TWIN_PROGRAMS.contains(&program)
}

/// True iff the program is a v0.5.0 P2 setkey-length leg (one per
/// frontend family — the length join reads `hooks_ok` off both).
pub fn is_setkey_leg(program: &str) -> bool {
    SETKEY_LEG_PROGRAMS.contains(&program)
}

/// True iff the route symbol's program is a v0.5.0 P2 setkey leg
/// (AF gate-attach: index-parallel derivation over
/// [`KCRYPTO_ROUTE_SYMBOLS`] → [`KCRYPTO_ROUTE_PROGRAMS`], never a
/// hardcoded symbol — core symbols always read false).
fn setkey_leg_symbol(symbol: &str) -> bool {
    KCRYPTO_ROUTE_SYMBOLS
        .iter()
        .position(|name| *name == symbol)
        .is_some_and(|index| is_setkey_leg(KCRYPTO_ROUTE_PROGRAMS[index]))
}

/// AF-gated (program, gate, validated symbol) triples (round 3):
/// the ONE derivation behind both guards — [`resolved_gate_refusal`]
/// (load mode) consults it, and [`load_kcrypto_staged`] stores it in
/// [`StagedKcrypto::gated`] for the attach-mode check in
/// [`attach_kcrypto_staged`]. Derived ONCE at load; the attach side
/// consumes (it cannot re-derive validation from `loaded`).
///
/// The derivations are the SAME as the round-1 entry filter and
/// [`expected_attach_points_for`] (never a second spelling): setkey
/// legs via [`SETKEY_LEG_PROGRAMS`] → [`route_symbol_for_program`] →
/// `route.ids`, AEAD twins via [`AEADLEN_TWIN_PROGRAMS`] →
/// [`core_symbol_for_program`] → `core.ids`, masks via
/// [`crate::perf_fields::mask_for`] on `ApiReturns`. Canonical order:
/// setkey legs, then AEAD twins (the evidence order). Unmappable
/// programs (table drift) are skipped — unprovable means never
/// refuse (pins guard the tables).
fn gated_programs(
    core: &CoreResolution,
    route: &RouteResolution,
    config: crate::perf_fields::FieldConfig,
) -> Vec<(&'static str, &'static str, &'static str)> {
    let mask = crate::perf_fields::mask_for(
        config,
        crate::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
    );
    let mut gated: Vec<(&str, &str, &str)> = Vec::with_capacity(4);
    if mask.setkey_ok == crate::perf_fields::MaskWord::Resolved {
        for program in SETKEY_LEG_PROGRAMS {
            let Some(symbol) = route_symbol_for_program(program) else {
                continue; // Table drift: unmappable means unprovable — never refuse (pins guard the tables).
            };
            if route.ids.contains_key(symbol) {
                gated.push((program, "setkey_ok", symbol));
            }
        }
    }
    if mask.aead_len_ok == crate::perf_fields::MaskWord::Resolved {
        for program in AEADLEN_TWIN_PROGRAMS {
            let Some(main) = core_symbol_for_program(program) else {
                continue; // Same unmappable-never-refuse rule as above.
            };
            if core.ids.contains_key(main) {
                gated.push((program, "aead_len_ok", main));
            }
        }
    }
    gated
}

/// Resolved-gate refusal check (AF round 2, pure): the first AF-gated
/// program whose mask is `Resolved` for the active config, whose hook
/// validated, but whose load status is not `Loaded` — a link/load
/// failure, never legit (proceeding would earn P2/P3 credit with zero
/// lengths recorded: the mains attach, the gate words read 1, the
/// driver stamp exercises, and an unattached twin drops nothing, so
/// `UNEXPECTED_LOSS` stays clean). `None` means bring-up may proceed.
///
/// Gated triples come from [`gated_programs`] (the shared round-3
/// derivation — the SAME rule as the round-1 entry filter and
/// [`expected_attach_points_for`], never a second spelling). The five
/// rules: masked + `Missing` is the legit round-1 withhold; resolved +
/// unvalidated + `Missing` is legit (no entry possible — the
/// UNPROVEN-GATE verdict path handles credit); resolved + validated +
/// not-loaded refuses; resolved + validated + `Loaded` proceeds;
/// `None` (legacy/unset env) never refuses. Darkened families read
/// through the unvalidated rule (their mains never sit in `core.ids`,
/// so the existing Partial path is unchanged).
fn resolved_gate_refusal(
    core: &CoreResolution,
    route: &RouteResolution,
    config: Option<crate::perf_fields::FieldConfig>,
    statuses: &[PointStatus],
) -> Option<ConfiguredError> {
    let config = config?;
    let gated = gated_programs(core, route, config);
    let refuse = |program: &str, gate: &str, symbol: &str, status: String| {
        ConfiguredError::ResolvedGateUnattached {
            program: program.to_owned(),
            gate: gate.to_owned(),
            symbol: symbol.to_owned(),
            status,
        }
    };
    for (program, gate, symbol) in gated {
        match statuses.iter().find(|status| status.name() == program) {
            Some(PointStatus::Loaded { .. }) => {}
            Some(PointStatus::Missing { .. }) => {
                return Some(refuse(program, gate, symbol, "missing".to_owned()));
            }
            Some(PointStatus::Unsupported { detail, .. }) => {
                return Some(refuse(
                    program,
                    gate,
                    symbol,
                    format!("unsupported:{detail}"),
                ));
            }
            None => {
                return Some(refuse(program, gate, symbol, "absent".to_owned()));
            }
        }
    }
    None
}

/// Expected attach points for an aggregate session over post-darken
/// coverage: one per validated hook plus one per v0.5.0 P3 AEAD
/// lengths twin whose main leg validated (L3 Y1: attach counts
/// programs — links exist per program, twins included — so a
/// symbol-only expected reads systematic Partial on every fully
/// attached session). The twin rule mirrors the twin-entries
/// assembly in [`load_kcrypto_staged`] exactly: each
/// [`KCRYPTO_TWIN_SECTIONS`] main validated in `core.ids` admits
/// its twin, so a darkened AEAD family (mains stripped to
/// `incompatible`) admits none, and a kernel without AEAD hooks
/// admits none either. Derived from the program↔symbol tables,
/// never a hardcoded total — and the pin stays loud: expected
/// derives from validated symbols + this rule, attached from
/// actual links, and their equality stays the coverage CHECK,
/// never true by construction.
pub fn expected_attach_points(coverage: &HookCoverage) -> usize {
    let twins = KCRYPTO_TWIN_SECTIONS
        .iter()
        .filter(|(_, main)| coverage.core.ids.contains_key(*main))
        .count();
    coverage.core.ids.len() + coverage.route.ids.len() + twins
}

/// Expected attach points under an aggregate field config (AF
/// gate-attach): the unmasked [`expected_attach_points`] base
/// minus the validated-but-masked programs — the SAME rule as the
/// [`load_kcrypto_staged`] entry filter (validated setkey-leg
/// route symbols when `setkey_ok` is off, validated AEAD mains'
/// twins when `aead_len_ok` is off, both via
/// [`crate::perf_fields::mask_for`] on `ApiReturns`), derived,
/// never hardcoded. `None` (legacy: no active config) and
/// unmasked configs (`combined`, `p6-timestamp-focus`) read the
/// base exactly. A masked symbol that never validated subtracts
/// nothing (it contributed nothing to the base — no double
/// exclusion with missing/drifted/darkened).
pub fn expected_attach_points_for(
    coverage: &HookCoverage,
    config: Option<crate::perf_fields::FieldConfig>,
) -> usize {
    let base = expected_attach_points(coverage);
    let Some(config) = config else {
        return base;
    };
    let mask = crate::perf_fields::mask_for(
        config,
        crate::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
    );
    let mut skipped = 0;
    if mask.setkey_ok == crate::perf_fields::MaskWord::Off {
        skipped += coverage
            .route
            .ids
            .keys()
            .filter(|symbol| setkey_leg_symbol(symbol.as_str()))
            .count();
    }
    if mask.aead_len_ok == crate::perf_fields::MaskWord::Off {
        skipped += KCRYPTO_TWIN_SECTIONS
            .iter()
            .filter(|(_, main)| coverage.core.ids.contains_key(*main))
            .count();
    }
    base - skipped
}

/// Drift reason for a program name through post-darken coverage
/// (tier-1 MINOR): maps the program back to its symbol (core or
/// route) and returns the `incompatible` reason when the symbol
/// drifted — including `layout unproven: ...` for hooks stripped
/// by a darkened family. Diagnostics use this so a drifted hook
/// never mislabels as `missing` (doctor Failed stage, live
/// attach audit).
pub fn drift_reason_for_program<'a>(coverage: &'a HookCoverage, program: &str) -> Option<&'a str> {
    let symbol = core_symbol_for_program(program).or_else(|| route_symbol_for_program(program))?;
    coverage
        .core
        .incompatible
        .iter()
        .map(|drift| (drift.symbol.as_str(), drift.reason.as_str()))
        .chain(
            coverage
                .route
                .incompatible
                .iter()
                .map(|drift| (drift.symbol.as_str(), drift.reason.as_str())),
        )
        .find(|(name, _)| *name == symbol)
        .map(|(_, reason)| reason)
}

/// One route hook present in this kernel's BTF but with a drifted
/// prototype (M6): its program must NOT attach (the fexit would
/// misread registers), and it surfaces distinctly from
/// [`RouteResolution::missing`] — absence is ordinary per-kernel
/// variation, drift is loud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDrift {
    /// The route symbol whose prototype drifted.
    pub symbol: String,
    /// Why the prototype refuses: the [`BtfError::BadPrototype`]
    /// reason (expected vs actual shape), a rival-root refusal
    /// (R2-M1), an unreadable-prototype note (R2-m1), an unproven
    /// `crypto_akcipher.base` link (the two akcipher hooks only —
    /// tier-2 MAJOR#2), or an unproven `crypto_rng.base`
    /// first-member link (the RNG reset hook only — v0.5.0 Issue 5).
    pub reason: String,
}

/// Best-effort route-hook resolution (M6): every
/// [`KCRYPTO_ROUTE_SYMBOLS`] entry lands in exactly one of the three
/// buckets, in list order. Only a validated hook attaches; a missing
/// one skips quietly (`Missing`, never gating) while a drifted one
/// skips loudly (named with its reason in `doctor` and the live
/// session note).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RouteResolution {
    /// Shape-validated hooks: symbol → vmlinux BTF FUNC id. The
    /// loader attaches exactly these.
    pub ids: HashMap<String, u32>,
    /// Symbols with no BTF FUNC on this kernel (ordinary
    /// per-kernel variation: inline-only or absent).
    pub missing: Vec<String>,
    /// Symbols present but prototype-drifted (never attached).
    pub incompatible: Vec<RouteDrift>,
}

/// Best-effort CORE-hook resolution (D4.1: the route M6 buckets
/// extended to [`KCRYPTO_SYMBOLS`] — presence alone no longer
/// admits a core point, and one darkened family no longer
/// refuses the session). Every entry lands in exactly one of
/// the three buckets, in list order (post layout-darken strip,
/// stripped hooks append after any pre-existing `incompatible`
/// entries — membership is the load-bearing invariant, not
/// order). Only a validated hook
/// attaches; a missing one loads its program as `Missing`
/// (never gating) while a drifted one stays loud (named with
/// its reason in `doctor`, coverage, and the live audit).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CoreResolution {
    /// Shape-validated hooks: symbol → vmlinux BTF FUNC id. The
    /// loader attaches exactly these.
    pub ids: HashMap<String, u32>,
    /// Symbols with no BTF FUNC on this kernel (ordinary
    /// per-kernel variation: inline-only or absent).
    pub missing: Vec<String>,
    /// Symbols present but prototype-drifted (never attached).
    pub incompatible: Vec<CoreDrift>,
}

/// A core symbol present but unbindable (D4.1 mirror of
/// [`RouteDrift`], separate because the scope text differs:
/// core drift darkens a whole capture family, route drift only
/// its hook).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreDrift {
    /// The core symbol whose prototype drifted.
    pub symbol: String,
    /// Why the prototype refuses: the [`BtfError::BadPrototype`]
    /// reason (expected vs actual shape), a rival-root refusal
    /// (R2-M1), an unreadable-prototype note, or a
    /// `layout unproven: ...` note (bring-up moved the hook here
    /// when its family's offsets failed — same bucket invariant:
    /// every symbol still lands in exactly one bucket).
    pub reason: String,
}

/// Capture families with aggregate (KCFG) offset needs (D4.1).
/// Alloc/destroy and the akcipher route hooks need no aggregate
/// offsets (alloc reads its proven arg0 + the shared chase,
/// destroy reads nothing, akcipher is route-scoped), so they
/// are not families here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreFamily {
    /// `crypto_skcipher_encrypt/decrypt` (+ `sk_req_base`).
    SkCipher,
    /// `crypto_aead_encrypt/decrypt` (+ `aead_cryptlen_off`).
    Aead,
    /// `crypto_ahash_digest` + ahash route hooks (+ `ahash_nbytes_off`).
    Ahash,
    /// `crypto_shash_digest/finup` + shash route hooks (+ `shash_base`).
    Shash,
}

impl CoreFamily {
    /// Family of a validated core symbol, if it consumes
    /// family offsets (`None` for alloc/destroy).
    fn of_core_symbol(name: &str) -> Option<CoreFamily> {
        match name {
            "crypto_skcipher_encrypt" | "crypto_skcipher_decrypt" => Some(CoreFamily::SkCipher),
            "crypto_aead_encrypt" | "crypto_aead_decrypt" => Some(CoreFamily::Aead),
            "crypto_ahash_digest" => Some(CoreFamily::Ahash),
            "crypto_shash_digest" | "crypto_shash_finup" => Some(CoreFamily::Shash),
            _ => None,
        }
    }

    /// Family of a validated route symbol, if it consumes
    /// family offsets (`None` for the akcipher sync hooks —
    /// route-scoped link, no aggregate offsets).
    fn of_route_symbol(name: &str) -> Option<CoreFamily> {
        match name {
            "crypto_ahash_init"
            | "crypto_ahash_final"
            | "crypto_ahash_finup"
            | "crypto_ahash_update" => Some(CoreFamily::Ahash),
            "crypto_shash_update" | "crypto_shash_final" | "crypto_shash_tfm_digest" => {
                Some(CoreFamily::Shash)
            }
            _ => None,
        }
    }

    /// Short display name for coverage/doctor/audit.
    pub fn display(self) -> &'static str {
        match self {
            CoreFamily::SkCipher => "skcipher",
            CoreFamily::Aead => "aead",
            CoreFamily::Ahash => "ahash",
            CoreFamily::Shash => "shash",
        }
    }
}

/// Which families need offsets (have ≥1 validated hook among
/// the core + route resolutions) — D4.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FamilyNeed {
    /// Skcipher hooks validated.
    pub sk: bool,
    /// AEAD hooks validated.
    pub aead: bool,
    /// Ahash hooks validated.
    pub ahash: bool,
    /// Shash hooks validated.
    pub shash: bool,
}

impl FamilyNeed {
    /// All families (the fail-closed legacy resolution —
    /// tier-1 round-9 MINOR: fixture-only since the whole-map
    /// resolver was removed).
    #[cfg(test)]
    const ALL: FamilyNeed = FamilyNeed {
        sk: true,
        aead: true,
        ahash: true,
        shash: true,
    };

    /// Need from validated hooks (core + route). Over post-strip
    /// buckets this is exactly the lit families (darkened families
    /// have no validated hooks left) — the C3 lane test scopes its
    /// link pins to these.
    pub fn from_resolutions(core: &CoreResolution, route: &RouteResolution) -> FamilyNeed {
        let mut need = FamilyNeed::default();
        for name in core.ids.keys().chain(route.ids.keys()) {
            let family =
                CoreFamily::of_core_symbol(name).or_else(|| CoreFamily::of_route_symbol(name));
            match family {
                Some(CoreFamily::SkCipher) => need.sk = true,
                Some(CoreFamily::Aead) => need.aead = true,
                Some(CoreFamily::Ahash) => need.ahash = true,
                Some(CoreFamily::Shash) => need.shash = true,
                None => {}
            }
        }
        need
    }

    /// Bind order (consultation order): the shared chase binds
    /// through the first needed family.
    fn bind_order(self) -> Vec<CoreFamily> {
        [
            (CoreFamily::SkCipher, self.sk),
            (CoreFamily::Aead, self.aead),
            (CoreFamily::Ahash, self.ahash),
            (CoreFamily::Shash, self.shash),
        ]
        .into_iter()
        .filter_map(|(family, need)| need.then_some(family))
        .collect()
    }
}

/// Whether `family` already darkened (a darkened family skips
/// its later legs and links — its words stay zero, never
/// partial proofs).
fn is_darkened(darkened: &[FamilyDarken], family: CoreFamily) -> bool {
    darkened.iter().any(|d| d.family == family)
}

/// A family darkened by layout (D4.1): its hooks validated but
/// its offsets are unproven, so the hooks must not attach (the
/// BPF would misread at zeroed offsets). Bring-up strips the
/// family's hooks from both resolutions (moved to
/// `incompatible` with a `layout unproven: ...` reason, keeping
/// the one-bucket invariant) and zeroes the family's KCFG
/// words (unread — no leg attaches).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyDarken {
    /// The darkened family.
    pub family: CoreFamily,
    /// Human reason: which layout proof failed.
    pub reason: String,
    /// The structured refusal (fail-closed wrapper re-raises
    /// the first darken's error, preserving legacy precedence).
    pub error: BtfError,
}

/// BTF resolution failure: I/O, malformed image, a missing record,
/// or a moved first-member link (C3 — the BPF hardcodes 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtfError {
    /// BTF image I/O failure.
    Io {
        /// Failure detail.
        detail: String,
    },
    /// BTF image is malformed.
    BadBtf {
        /// Rejection reason.
        reason: String,
    },
    /// Function record absent from BTF.
    MissingFunc {
        /// Missing function name.
        name: String,
    },
    /// Type record absent from BTF.
    MissingType {
        /// Missing type name.
        name: String,
    },
    /// Struct member absent from its type.
    MissingMember {
        /// Containing type name.
        type_name: String,
        /// Missing member name.
        member: String,
    },
    /// First-member link moved off offset 0 (the BPF hardcodes 0).
    FirstMemberMoved {
        /// Containing type name.
        type_name: String,
        /// Moved member name.
        member: String,
        /// Observed nonzero offset.
        offset: u32,
    },
    /// Function prototype incompatible with the lifecycle sensor's
    /// reads (arg0 must be a request pointer, return a 32-bit int).
    BadPrototype {
        /// Function name.
        name: String,
        /// Incompatibility detail.
        reason: String,
    },
    /// Duplicate BTF definitions of one name with a chain linking a
    /// DIFFERENT def than the bound entry def (T07-R3-09): offsets
    /// from one def cannot be mixed with a chase rooted in another.
    IncompatibleDefinitions {
        /// Duplicated type name.
        type_name: String,
        /// Entry def id the offsets were bound to.
        entry_id: u32,
        /// Rival def id the chain links.
        linked_id: u32,
        /// Chain that links the rival def (e.g. `crypto_skcipher.base`).
        via: String,
    },
    /// Member/type search hit a traversal limit or a type cycle
    /// (T07-R3-10): the search is INCOMPLETE — never a proven
    /// absence. Mapping this to `MissingMember`/`MissingType` would
    /// let an unreachable `refcnt` select always-final mode and
    /// retire retained releases unconditionally.
    TraversalIncomplete {
        /// What was sought (member or type name).
        sought: String,
        /// Limit detail (cap depth or cycle id).
        detail: String,
    },
}

impl std::fmt::Display for BtfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { detail } => write!(f, "BTF I/O: {detail}"),
            Self::BadBtf { reason } => write!(f, "malformed BTF: {reason}"),
            Self::MissingFunc { name } => write!(f, "BTF has no FUNC '{name}'"),
            Self::MissingType { name } => write!(f, "BTF has no struct '{name}'"),
            Self::MissingMember { type_name, member } => {
                write!(f, "BTF struct '{type_name}' has no member '{member}'")
            }
            Self::FirstMemberMoved {
                type_name,
                member,
                offset,
            } => {
                write!(
                    f,
                    "BTF struct '{type_name}' member '{member}' moved to byte {offset} (BPF hardcodes 0)"
                )
            }
            Self::BadPrototype { name, reason } => {
                write!(f, "BTF FUNC '{name}' prototype refused: {reason}")
            }
            Self::IncompatibleDefinitions {
                type_name,
                entry_id,
                linked_id,
                via,
            } => {
                write!(
                    f,
                    "BTF '{type_name}' has rival definitions: offsets bound to id {entry_id} but {via} links id {linked_id}"
                )
            }
            Self::TraversalIncomplete { sought, detail } => {
                write!(f, "BTF search for '{sought}' incomplete: {detail}")
            }
        }
    }
}

impl std::error::Error for BtfError {}

/// K5 attribution offsets + ctx-v1 lifetime offset: the 7 BPF
/// parent/params chase offsets plus the `task_struct.start_time`
/// offset (all u32 byte offsets) plus the fail-soft gate flags.
///
/// Group-atomic by contract: `parent_ok` is true iff ALL three parent
/// members resolve (else all three offsets are 0); `params_ok` is true
/// iff ALL four params members resolve (else all four are 0);
/// `start_ok` is true iff the start-time member resolves (else the
/// offset is 0). The BPF gates each chase on its flag, and userspace
/// omits the gated keys when the flag is false — never zero-filled
/// in output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KcryptoOffsets {
    /// `task_struct.real_parent` (bytes; K5 parent chase).
    pub task_real_parent: u32,
    /// `task_struct.tgid` (bytes; K5 parent chase).
    pub task_tgid: u32,
    /// `task_struct.comm` (bytes; K5 parent chase).
    pub task_comm: u32,
    /// `crypto_alg.cra_blocksize` (bytes; K5 crypto params).
    pub cra_blocksize: u32,
    /// `crypto_alg.cra_ivsize` (bytes; K5 crypto params).
    pub cra_ivsize: u32,
    /// `crypto_alg.cra_min_keysize` (bytes; K5 crypto params).
    pub cra_min_keysize: u32,
    /// `crypto_alg.cra_max_keysize` (bytes; K5 crypto params).
    pub cra_max_keysize: u32,
    /// `crypto_type.tfmsize` member offset (bytes; K5 params
    /// chase prerequisite — the alloc chase adds the VALUE read
    /// here to the mem base. Lives in the fail-soft params group
    /// (tier-2 C2), NOT the fail-closed aggregate: its only
    /// consumer is optional alloc enrichment, so an unproven
    /// layout omits params instead of refusing the session).
    pub type_tfmsize_off: u32,
    /// True iff all three parent offsets resolved.
    pub parent_ok: bool,
    /// True iff all four params offsets resolved AND the
    /// `crypto_alloc_tfm_node` shape is proven (arg1 bound to
    /// THE `crypto_type`, `void *` return) AND the `tfmsize`
    /// layout is proven — the params row is read through the
    /// alloc chase, so any unproven leg omits params rather than
    /// risk misattribution.
    pub params_ok: bool,
    /// `task_struct.start_time` (bytes; ctx-v1 lifetime discriminator —
    /// read from the group leader, see below).
    pub task_start_off: u32,
    /// True iff the start-time member resolved.
    pub start_ok: bool,
    /// `task_struct.group_leader` (bytes; F5: BPF chases the leader
    /// before reading `start_time`, so `start_ns` is the
    /// PROCESS-group start, never the current thread's).
    pub task_group_leader_off: u32,
    /// True iff the group-leader member resolved.
    pub gl_ok: bool,
    /// `aead_request.assoclen` (bytes; v0.5.0 P3 AEAD length read).
    /// Exact-u32 scalar, group-atomic with the AEAD-LEN flag.
    pub aead_assoclen_off: u32,
    /// `crypto_aead.authsize` (bytes, frontend-relative; v0.5.0 P3
    /// tag-width read). Exact-u32 scalar, group-atomic with the
    /// AEAD-LEN flag.
    pub aead_authsize_off: u32,
    /// `crypto_aead.base` (bytes; v0.5.0 P2/P3 base→frontend
    /// denormalization). Embedded `crypto_tfm`, carried whenever
    /// the base leg proves (the shared leg — gated per consumer:
    /// inert for the twins behind `aead_len_ok`, live for the
    /// setkey leg behind `setkey_ok`).
    pub aead_base_off: u32,
    /// `crypto_skcipher.base` (bytes; v0.5.0 P2 setkey chase).
    /// Embedded `crypto_tfm`, group-atomic with the setkey flag.
    pub sk_base_off: u32,
    /// True iff all three AEAD-LEN legs resolved (else the two
    /// scalar words are 0 and the BPF reads no lengths; the
    /// shared base word is still carried when proven — see
    /// [`KcryptoOffsets::aead_base_off`]).
    pub aead_len_ok: bool,
    /// True iff both frontend-base legs resolved (else the
    /// skcipher word is 0 and the BPF chases no setkey identity;
    /// the shared AEAD base word rides its own proof — see
    /// [`KcryptoOffsets::aead_base_off`]).
    pub setkey_ok: bool,
    /// `crypto_ahash.base` (bytes). `None` leaves the key length of an ahash
    /// unknown.
    pub ahash_base_off: Option<u32>,
    /// `crypto_alg.cra_flags` (bytes). `None` leaves queued requests without
    /// their names.
    pub alg_flags_off: Option<u32>,
}

/// K5 attribution-offset resolution failure: the BTF image itself is
/// unreadable or malformed. Unresolvable MEMBERS never surface here —
/// they yield `*_ok=false` + zeros inside [`KcryptoOffsets`] (fail-soft).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// BTF image I/O failure.
    Io {
        /// Failure detail.
        detail: String,
    },
    /// BTF image is malformed.
    BadBtf {
        /// Rejection reason.
        reason: String,
    },
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { detail } => write!(f, "BTF I/O: {detail}"),
            Self::BadBtf { reason } => write!(f, "malformed BTF: {reason}"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// Lossless promotion into the configured bring-up error (both variants
/// carry their text across; the fail-soft member cases never construct
/// a [`ResolveError`], so no information is dropped here).
impl From<ResolveError> for BtfError {
    fn from(err: ResolveError) -> Self {
        match err {
            ResolveError::Io { detail } => Self::Io { detail },
            ResolveError::BadBtf { reason } => Self::BadBtf { reason },
        }
    }
}

/// Explicit-offset reads for the aggregate kcrypto BPF (all u32 byte
/// offsets): the K0 P2 identity chain plus `task_struct.flags`
/// (kthread via [`PF_KTHREAD`]) plus the AEAD/ahash length reads
/// (C2). Enter the BPF via the CONFIG map (G6 option (a)).
///
/// D3: this is the AGGREGATE consumer's own set — the lifecycle's
/// `sk_base` prerequisite it never used is gone (it lives in
/// [`LifecycleOffsets` now), so an skcipher reorder refuses the
/// lifecycle sensor, never the aggregate one, and vice versa.
///
/// Tier-2 MAJOR#2 applies the same scoping one level down: the
/// akcipher frontend link is NOT a member (only the two akcipher
/// route fexits add it — the BPF reads `akcipher_base` nowhere
/// else), so its proof lives in route scope
/// ([`resolve_akcipher_base`], gating the akcipher hooks in
/// [`RouteResolution`]): a broken akcipher layout darkens the
/// akcipher route, never the session. Tier-2 C2 extends the
/// scoping to `crypto_type.tfmsize`: its only consumer is
/// optional alloc enrichment, so it lives in the fail-soft K5
/// params group ([`KcryptoOffsets::type_tfmsize_off`]) — an
/// unproven layout omits params, never refuses the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AggregateOffsets {
    /// `skcipher_request.base`.
    pub sk_req_base: u32,
    /// `crypto_async_request.tfm`.
    pub async_tfm: u32,
    /// `crypto_tfm.__crt_alg`.
    pub tfm_alg: u32,
    /// `crypto_alg.cra_name`.
    pub alg_name: u32,
    /// `crypto_alg.cra_driver_name`.
    pub alg_drv: u32,
    /// `crypto_alg.cra_name` array extent in bytes (R5-M1: the BPF
    /// stops its alg probe read at this length, so the copy window
    /// never crosses the field).
    pub alg_name_len: u32,
    /// `crypto_alg.cra_driver_name` array extent in bytes (same
    /// R5-M1 read bound for the driver copy).
    pub alg_drv_len: u32,
    /// `task_struct.flags`.
    pub task_flags: u32,
    /// `aead_request.cryptlen` (C2: AEAD bytes).
    pub aead_cryptlen_off: u32,
    /// `ahash_request.nbytes` (C2: ahash bytes).
    pub ahash_nbytes_off: u32,
    /// `crypto_shash.base` (shash tfm link; @0 on 7.0, @8 on 6.12 —
    /// CONFIG-resolved so the reorder resolves instead of refusing).
    pub shash_base: u32,
}

/// Explicit-offset reads for the lifecycle BPF (all u32 byte
/// offsets): the transform chase (`tfm_alg`/`alg_drv`), the
/// frontend→base normalization (`sk_base`/`aead_base`, shared with
/// the userspace tracker), the op request link
/// (`req_base`/`req_tfm`, first-seen admission), the op
/// request-metadata reads (`req_cryptlen`/`req_flags`, P3
/// entry-side scalars), the AEAD op reads (`aead_req_base`/
/// `aead_req_cryptlen`/`aead_req_assoclen`/`aead_authsize`, P5
/// entry-side scalars), and the destroy refcount word
/// (`refcnt_off`, meaningful only when `refcnt_present`).
///
/// D3: the LIFECYCLE consumer's own set — arming no longer requires
/// the aggregate's legacy fields (`task_flags`, AEAD/hash lengths,
/// shash link), and every member is SHAPE-validated, not just
/// offset-resolved: pointers prove their pointee struct, embedded
/// bases prove their struct, the name proves its array extent, the
/// metadata words prove exact 4-byte scalars, and the refcount
/// proves its counter width. `refcnt_present` is soft
/// (7.2 dropped the field — absence means always-final mode, never
/// a refusal); every other member is fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleOffsets {
    /// `crypto_tfm.__crt_alg` (PTR at STRUCT `crypto_alg`).
    pub tfm_alg: u32,
    /// `crypto_alg.cra_driver_name` (byte ARRAY ≥ 64).
    pub alg_drv: u32,
    /// `crypto_skcipher.base` (embedded STRUCT `crypto_tfm`).
    pub sk_base: u32,
    /// `skcipher_request.base` (embedded STRUCT
    /// `crypto_async_request`).
    pub req_base: u32,
    /// `crypto_async_request.tfm` (PTR at STRUCT `crypto_tfm`).
    pub req_tfm: u32,
    /// `skcipher_request.cryptlen` (exact 4-byte scalar — the API
    /// input length the op programs chase at entry).
    pub req_cryptlen: u32,
    /// `crypto_async_request.flags` (exact 4-byte scalar — added to
    /// the chased base address, like `req_tfm`).
    pub req_flags: u32,
    /// `crypto_tfm.refcnt` (4-byte counter; 0 when absent).
    pub refcnt_off: u32,
    /// The kernel carries `crypto_tfm.refcnt` (false on 7.2+:
    /// unconditional destroy — the tracker retires every observed
    /// destroy).
    pub refcnt_present: bool,
    /// `aead_request.base` (embedded STRUCT `crypto_async_request`
    /// — the AEAD op programs' request→base link).
    pub aead_req_base: u32,
    /// `aead_request.cryptlen` (exact 4-byte scalar — the AEAD API
    /// input length the op programs chase at entry).
    pub aead_req_cryptlen: u32,
    /// `aead_request.assoclen` (exact 4-byte scalar — the
    /// associated-data length the AEAD op programs chase at entry).
    pub aead_req_assoclen: u32,
    /// `crypto_aead.base` (embedded STRUCT `crypto_tfm` — the AEAD
    /// frontend→base normalization, shared with the userspace
    /// tracker like `sk_base`).
    pub aead_base: u32,
    /// `crypto_aead.authsize` (exact 4-byte scalar — the tag width
    /// the AEAD op programs chase off the submit's frontend).
    pub aead_authsize: u32,
    /// `crypto_tfm.crt_flags` (exact 4-byte scalar; 0 when absent).
    /// The allocation-time transform-flags word the alloc programs
    /// snapshot at return (P1).
    pub tfm_flags_off: u32,
    /// The kernel carries `crypto_tfm.crt_flags` (soft like
    /// `refcnt_present`: absence means flags evidence stays
    /// layout-unavailable — the member sits at offset 0 on current
    /// kernels, so presence is never inferred from the offset).
    pub tfm_flags_present: bool,
    /// `crypto_alg.cra_name` (byte ARRAY ≥ 64 — hard like
    /// `alg_drv`: the v8 algorithm chase reads it at entry).
    pub alg_name: u32,
    /// `task_struct.flags` (exact 4-byte scalar; 0 when the entry
    /// group is unproven — v8 pairing fill, soft).
    pub task_flags: u32,
    /// `PF_KTHREAD` (header constant; written verbatim, the ctx
    /// classifier word — v8).
    pub pf_kthread: u32,
    /// `task_struct.group_leader` (PTR at STRUCT `task_struct`;
    /// 0 when unproven — v8, soft).
    pub task_group_leader: u32,
    /// `task_struct.start_time` (0 when unproven — v8, soft,
    /// K5-precedent offset proof).
    pub task_start_time: u32,
    /// The whole entry-context group resolved (flags proven,
    /// group_leader bound to THE `task_struct`, start_time
    /// present): only then do the op programs fill the v8 pair
    /// words — a partial group never chases.
    pub entry_present: bool,
}

/// Process-lifetime vmlinux BTF image (H1(a)): the sysfs image is
/// boot-pinned (content-stable per boot; a reread mid-session could
/// only observe the same bytes), so one read serves every resolver in
/// the process. Failures are NOT cached (read-then-store: only a
/// successful read is stored) — a BTF that appears late still
/// resolves late. Two racing first readers may both read; one image
/// wins and both observe identical bytes.
static VMLINUX_BTF_BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

/// Shared BTF image bytes; the detail string keeps the exact
/// historical `{VMLINUX_BTF}: {err}` shape for all error channels.
pub(crate) fn vmlinux_btf_bytes() -> Result<&'static [u8], String> {
    if let Some(cached) = VMLINUX_BTF_BYTES.get() {
        return Ok(cached);
    }
    let bytes = std::fs::read(VMLINUX_BTF).map_err(|err| format!("{VMLINUX_BTF}: {err}"))?;
    Ok(VMLINUX_BTF_BYTES.get_or_init(|| bytes))
}

/// Resolve the 9 [`KCRYPTO_SYMBOLS`] best-effort with prototype
/// validation (D4.1): every symbol lands in exactly one
/// [`CoreResolution`] bucket. Unprivileged. Only BTF I/O/parse
/// failures are `Err`; missing and incompatible symbols are data
/// (their programs load as `Missing`, never gating the session —
/// but only validated hooks attach). Product bring-up, `detect`,
/// and the lanes use this (tier-1 round-9 MINOR: the retired
/// fail-closed whole-map resolver had no callers left, so it was
/// removed rather than kept beside this).
pub fn resolve_core_btf_ids() -> Result<CoreResolution, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    Ok(btf_core_ids_from_btf(&btf))
}

/// Resolve the [`KCRYPTO_ROUTE_SYMBOLS`] best-effort with
/// prototype validation (M6): every symbol lands in exactly one
/// [`RouteResolution`] bucket. Unprivileged. Only BTF I/O/parse
/// failures are `Err`; missing and incompatible symbols are data
/// (their programs load as `Missing`, never gating the session —
/// but only validated hooks attach).
pub fn resolve_route_btf_ids() -> Result<RouteResolution, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    Ok(btf_route_ids_from_btf(&btf))
}

/// Raw FUNC presence for the route symbols (R3-m1): presence
/// WITHOUT prototype validation — the crosscheck baseline the
/// partition test compares buckets against (present ⟺
/// ids|incompatible, absent ⟺ missing). kallsyms presence does NOT
/// imply BTF presence (builds can omit functions from BTF), so the
/// test asserts on this map, with kallsyms names as diagnostic
/// context only. Unprivileged.
pub fn resolve_route_func_presence() -> Result<HashMap<String, bool>, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    let mut out = HashMap::with_capacity(KCRYPTO_ROUTE_SYMBOLS.len());
    for name in KCRYPTO_ROUTE_SYMBOLS {
        out.insert((*name).to_owned(), btf.func_id(name)?.is_some());
    }
    Ok(out)
}

/// Raw FUNC presence for ARBITRARY names (v0.5.0 Issue 5 survey
/// seam): the unvalidated counterpart for names OUTSIDE the
/// core/route tables — the infeasible-verdict cross-checks assert
/// absence through this (a present FUNC means the kernel
/// out-of-lined a surveyed operation and the verdict must be
/// revisited). Vmlinux BTF only: module presence is out of view
/// here and is recorded per verdict in
/// [`SpikeRoute::module_routes`](crate::spike_verdicts::SpikeRoute::module_routes),
/// never inferred from this map. Unprivileged.
pub fn resolve_func_presence(names: &[&str]) -> Result<HashMap<String, bool>, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    let mut out = HashMap::with_capacity(names.len());
    for name in names {
        out.insert((*name).to_owned(), btf.func_id(name)?.is_some());
    }
    Ok(out)
}

/// Every named member of struct/union `struct_name` in BTF order,
/// descending into anonymous carriers (v0.5.0 Phase 1 spike survey
/// seam: the P5/P6 verdicts prove linkage ABSENCE against this —
/// `aead_request`/`skcipher_request`/`crypto_async_request` carry no
/// xfrm member, `sk_buff` carries no `sp`). Live vmlinux BTF,
/// unprivileged; a genuinely absent struct is
/// [`BtfError::MissingType`] (the `esp_data` absence proof asserts
/// on that), a truncated search is `TraversalIncomplete`, never a
/// shortened list.
pub fn resolve_struct_members(struct_name: &str) -> Result<Vec<String>, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    Ok(btf
        .member_names(struct_name)?
        .into_iter()
        .map(str::to_owned)
        .collect())
}

/// Raw FUNC presence for the core symbols (D4.2 test seam): the
/// unvalidated counterpart to [`resolve_core_btf_ids`] — tests
/// cross-check bucketing against it (a raw FUNC validates or
/// drifts, never `missing`; absence is `missing`, never
/// validated). Unprivileged.
pub fn resolve_core_func_presence() -> Result<HashMap<String, bool>, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    let mut out = HashMap::with_capacity(KCRYPTO_SYMBOLS.len());
    for name in KCRYPTO_SYMBOLS {
        out.insert((*name).to_owned(), btf.func_id(name)?.is_some());
    }
    Ok(out)
}

/// The two akcipher route symbols: the only hooks whose fexit
/// reads the `crypto_akcipher.base` link, hence the only ones the
/// link proof gates. Keep in sync with the akcipher dispatch arms
/// of [`Btf::route_proto_id`] (btf.rs): a symbol gated here must
/// validate there, and vice versa.
fn is_akcipher_route(name: &str) -> bool {
    matches!(
        name,
        "crypto_akcipher_sync_encrypt" | "crypto_akcipher_sync_decrypt"
    )
}

/// Prove the akcipher frontend link over an already-parsed image:
/// `crypto_akcipher.base` is an embedded STRUCT `crypto_tfm` (with
/// nonzero extent, contained in its parent) rooted in THE bound
/// `crypto_tfm` entry — the exact proof the fail-closed aggregate
/// used to carry (tier-2 MAJOR#2 moved it to route scope: only the
/// two akcipher fexits add this offset, so only they are gated by
/// it). The offset is NOT a C3 first-member link (@8 on 7.3 —
/// `reqsize` + alignment pad lead).
fn akcipher_base_from_btf(btf: &Btf) -> Result<u32, BtfError> {
    let akcipher_entry = btf.find_struct("crypto_akcipher")?;
    let (base, tfm_id) =
        btf.member_embedded_target_in(akcipher_entry, "crypto_akcipher", "base", "crypto_tfm")?;
    let tfm_entry = btf.find_struct("crypto_tfm")?;
    require_proto_root("crypto_tfm", tfm_entry, tfm_id, "crypto_akcipher.base")?;
    Ok(base)
}

/// Resolve the akcipher frontend-link offset (`crypto_akcipher.base`)
/// from vmlinux BTF. Unprivileged. Fail-closed per call: the ROUTE
/// resolver calls the `_from_btf` core per hook (an unproven link
/// darkens the akcipher hooks via [`RouteResolution::incompatible`]),
/// while staged bring-up resolves it once for the KCFG word (zero
/// when unproven — then unread, since the gate darkened every
/// reader on the same parse).
pub fn resolve_akcipher_base() -> Result<u32, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    akcipher_base_from_btf(&btf)
}

/// The RNG reset route symbol: the only hook whose fexit reads the
/// reset `tfm` as a `crypto_tfm` with NO added offset, hence the
/// only one the first-member link proof gates. Keep in sync with
/// the reset dispatch arm of [`Btf::route_proto_id`] (btf.rs): a
/// symbol gated here must validate there, and vice versa.
fn is_rng_route(name: &str) -> bool {
    matches!(name, "crypto_rng_reset")
}

/// Prove the RNG frontend link over an already-parsed image:
/// `crypto_rng.base` is an embedded STRUCT `crypto_tfm` (with
/// nonzero extent, contained in its parent) rooted in THE bound
/// `crypto_tfm` entry — the akcipher tier-2 MAJOR#2 proof at
/// route scope. Unlike the akcipher link, the offset is NOT
/// carried in KCFG: the reset fexit adds nothing, so the ROUTE
/// gate (below) admits the hook only on a proven offset of
/// exactly 0 (@0 on 6.12 and 7.3 — `crypto_rng` is a bare
/// single-member frontend there).
fn rng_base_from_btf(btf: &Btf) -> Result<u32, BtfError> {
    let rng_entry = btf.find_struct("crypto_rng")?;
    let (base, tfm_id) =
        btf.member_embedded_target_in(rng_entry, "crypto_rng", "base", "crypto_tfm")?;
    let tfm_entry = btf.find_struct("crypto_tfm")?;
    require_proto_root("crypto_tfm", tfm_entry, tfm_id, "crypto_rng.base")?;
    Ok(base)
}

/// Resolve the RNG frontend-link offset (`crypto_rng.base`) from
/// vmlinux BTF. Unprivileged. Gate-only (no KCFG word — the reset
/// fexit adds nothing): the ROUTE resolver calls the `_from_btf`
/// core per hook, and anything but a proven 0 darkens the reset
/// hook via [`RouteResolution::incompatible`].
pub fn resolve_rng_base() -> Result<u32, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    rng_base_from_btf(&btf)
}

/// Best-effort validated resolution over an already-parsed image
/// for the route symbols (M6): a present symbol still has to prove
/// the shape its fexit reads — a drifted prototype is
/// [`RouteResolution::incompatible`] (never attached, never silently
/// skipped), not [`RouteResolution::missing`]. The two akcipher
/// hooks additionally prove the `crypto_akcipher.base` link they
/// add (tier-2 MAJOR#2): an unproven link darkens exactly those
/// two hooks, never the session. The RNG reset hook additionally
/// proves the `crypto_rng.base` FIRST-MEMBER link (v0.5.0 Issue 5):
/// its fexit adds no offset, so anything but a proven 0 darkens
/// exactly that hook, never the session.
fn btf_route_ids_from_btf(btf: &Btf) -> RouteResolution {
    let mut ids = HashMap::with_capacity(KCRYPTO_ROUTE_SYMBOLS.len());
    let mut missing = Vec::new();
    let mut incompatible = Vec::new();
    for name in KCRYPTO_ROUTE_SYMBOLS {
        match btf.route_proto_id(name) {
            Ok(id) => {
                // Akcipher link gate: the fexit adds this offset to
                // the sync `tfm` argument, so a validated prototype
                // alone must not attach it. Any link refusal —
                // dropped/misshapen `base`, missing `crypto_tfm`,
                // rival root — lands the hook in `incompatible`
                // with the refusal text (loud, never attached).
                if is_akcipher_route(name)
                    && let Err(err) = akcipher_base_from_btf(btf)
                {
                    incompatible.push(RouteDrift {
                        symbol: (*name).to_owned(),
                        reason: format!("crypto_akcipher.base link unproven: {err}"),
                    });
                    continue;
                }
                // RNG link gate: the reset fexit reads the `tfm`
                // argument as a `crypto_tfm` with NO added offset,
                // so a validated prototype alone must not attach
                // it — only a proven first-member link admits it.
                // Any link refusal, or a proven-but-nonzero
                // offset, lands the hook in `incompatible` with
                // the refusal text (loud, never attached).
                if is_rng_route(name) {
                    match rng_base_from_btf(btf) {
                        Ok(0) => {}
                        Ok(off) => {
                            incompatible.push(RouteDrift {
                                symbol: (*name).to_owned(),
                                reason: format!(
                                    "crypto_rng.base link unproven: want first-member offset 0, BTF proves {off}"
                                ),
                            });
                            continue;
                        }
                        Err(err) => {
                            incompatible.push(RouteDrift {
                                symbol: (*name).to_owned(),
                                reason: format!("crypto_rng.base link unproven: {err}"),
                            });
                            continue;
                        }
                    }
                }
                ids.insert((*name).to_owned(), id);
            }
            // Absent from this kernel's BTF: ordinary per-kernel
            // variation (its program loads as `Missing`). R2-m1:
            // NOTHING else lands here — only a genuinely absent
            // FUNC record is `missing`.
            Err(BtfError::MissingFunc { .. }) => missing.push((*name).to_owned()),
            // Present but drifted: NEVER attached, and named
            // distinctly from missing (drift is loud).
            Err(BtfError::BadPrototype { reason, .. }) => {
                incompatible.push(RouteDrift {
                    symbol: (*name).to_owned(),
                    reason,
                });
            }
            // R2-M1: prototype rooted in a rival same-named def —
            // present, so never `missing`; unbindable, so never
            // attached.
            Err(BtfError::IncompatibleDefinitions {
                type_name,
                entry_id,
                linked_id,
                via,
            }) => incompatible.push(RouteDrift {
                symbol: (*name).to_owned(),
                reason: format!(
                    "{via} roots rival {type_name} def {linked_id}, want entry {entry_id}"
                ),
            }),
            // R2-m1: corrupt refs inside an otherwise parsed image
            // are unreadable, not absent — loud, never attached.
            Err(BtfError::BadBtf { reason }) => incompatible.push(RouteDrift {
                symbol: (*name).to_owned(),
                reason: format!("unreadable prototype: {reason}"),
            }),
            // Defensive: the route path raises no other variant
            // today (no I/O, no member reads); an unknown failure
            // still must not attach, and must not claim absence.
            Err(other) => incompatible.push(RouteDrift {
                symbol: (*name).to_owned(),
                reason: format!("unresolvable: {other}"),
            }),
        }
    }
    RouteResolution {
        ids,
        missing,
        incompatible,
    }
}

/// Core-hook buckets over an already-parsed image (D4.1: the
/// `btf_route_ids_from_btf` discipline for [`KCRYPTO_SYMBOLS`]).
/// Infallible by design — every symbol lands in exactly one
/// bucket, in list order. Only `ids` attach; `missing` is
/// ordinary per-kernel variation (inline-only or absent) and
/// `incompatible` is loud (drift reason recorded, never
/// attached).
fn btf_core_ids_from_btf(btf: &Btf) -> CoreResolution {
    let mut ids = HashMap::with_capacity(KCRYPTO_SYMBOLS.len());
    let mut missing = Vec::new();
    let mut incompatible = Vec::new();
    for name in KCRYPTO_SYMBOLS {
        match btf.core_proto_id(name) {
            Ok(id) => {
                ids.insert((*name).to_owned(), id);
            }
            // Absent from this kernel's BTF: ordinary per-kernel
            // variation (its program loads as `Missing`). R2-m1:
            // NOTHING else lands here — only a genuinely absent
            // FUNC record is `missing`.
            Err(BtfError::MissingFunc { .. }) => missing.push((*name).to_owned()),
            // Present but drifted: NEVER attached, and named
            // distinctly from missing (drift is loud).
            Err(BtfError::BadPrototype { reason, .. }) => {
                incompatible.push(CoreDrift {
                    symbol: (*name).to_owned(),
                    reason,
                });
            }
            // R2-M1: prototype rooted in a rival same-named def —
            // present, so never `missing`; unbindable, so never
            // attached.
            Err(BtfError::IncompatibleDefinitions {
                type_name,
                entry_id,
                linked_id,
                via,
            }) => incompatible.push(CoreDrift {
                symbol: (*name).to_owned(),
                reason: format!(
                    "{via} roots rival {type_name} def {linked_id}, want entry {entry_id}"
                ),
            }),
            // R2-m1: corrupt refs inside an otherwise parsed image
            // are unreadable, not absent — loud, never attached.
            Err(BtfError::BadBtf { reason }) => incompatible.push(CoreDrift {
                symbol: (*name).to_owned(),
                reason: format!("unreadable prototype: {reason}"),
            }),
            // Defensive: the core path raises no other variant
            // today (no I/O, no member reads); an unknown failure
            // still must not attach, and must not claim absence.
            Err(other) => incompatible.push(CoreDrift {
                symbol: (*name).to_owned(),
                reason: format!("unresolvable: {other}"),
            }),
        }
    }
    CoreResolution {
        ids,
        missing,
        incompatible,
    }
}

/// Session-kfunc FUNC names (T06 W8): the two kfuncs the fsession BPF
/// calls through loader-rewritten stubs. Guest-proven present even
/// on 6.12.111 — kfunc presence is NOT the floor discriminator (the
/// FSESSION attach acceptance at load is); a missing kfunc still
/// refuses the rewrite fail-closed with the cause named.
pub const KFUNC_SYMBOLS: &[&str] = &["bpf_session_is_return", "bpf_session_cookie"];

/// Resolve the [`KFUNC_SYMBOLS`] to vmlinux BTF FUNC ids.
/// Unprivileged. Both must resolve; a missing kfunc fails the whole
/// call (fail-closed: a half rewrite would leave a sentinel the
/// verifier refuses, but the typed error here names the cause).
pub fn resolve_kfunc_ids() -> Result<HashMap<String, u32>, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    btf_ids_from_btf_for(&btf, KFUNC_SYMBOLS)
}

/// Where this kernel keeps the preempt counter of a CPU: in a variable of its
/// own (up to 6.1 and from 6.15 on), or in `pcpu_hot`. `None` when neither BTF
/// nor the list of symbols names one.
pub(crate) fn resolve_preempt_count() -> Result<Option<PreemptCount>, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    preempt_count_of(&Btf::parse(bytes)?, crate::kallsyms::read_kallsyms)
}

fn preempt_count_of(
    btf: &Btf,
    kallsyms: impl FnOnce() -> String,
) -> Result<Option<PreemptCount>, BtfError> {
    const ALONE: &str = "__preempt_count";
    const SHARED: &str = "pcpu_hot";
    let place_in_shared = || btf.member_offset(SHARED, "preempt_count");
    if let Some(id) = btf.find_variable(ALONE)? {
        return Ok(Some(PreemptCount::Variable { id, offset: 0 }));
    }
    if let Some(id) = btf.find_variable(SHARED)? {
        let offset = place_in_shared()?;
        return Ok(Some(PreemptCount::Variable { id, offset }));
    }
    let names = ["__per_cpu_offset", ALONE, SHARED];
    let [cpu_offsets, alone, shared] = crate::kallsyms::addresses(&kallsyms(), names);
    let address = match (alone, shared) {
        (Some(address), _) => address,
        (None, Some(start)) => start.wrapping_add(u64::from(place_in_shared()?)),
        (None, None) => return Ok(None),
    };
    Ok(cpu_offsets.map(|cpu_offsets| PreemptCount::Symbol {
        cpu_offsets,
        address,
    }))
}

/// Resolve the [`LifecycleOffsets`] from vmlinux BTF. Unprivileged.
///
/// D3: the lifecycle arm's OWN resolution — shape-validated per
/// member (pointers prove pointees, bases prove structs, the name
/// proves its extent, the refcount proves its width) and independent
/// of the aggregate's legacy fields. Only `refcnt` is soft (absent
/// on 7.2+ → always-final mode); every other gap fails the arm.
pub fn resolve_lifecycle_offsets() -> Result<LifecycleOffsets, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    resolve_lifecycle_offsets_from(bytes)
}

/// Resolve the 8 K5 attribution offsets from vmlinux BTF. Unprivileged.
///
/// Fail-soft per group (never `Err` for members): each unresolvable
/// member zeroes its whole group (`parent_ok`/`params_ok` false + group
/// zeros). Hard [`ResolveError`] only when BTF itself is unreadable
/// (I/O) or malformed (parse) — the image both callers and the BPF
/// chase trust must be intact, or nothing resolves.
///
/// Params members resolve as DIRECT `crypto_alg` members (the BPF adds
/// these offsets to the chased `__crt_alg` pointer with no family
/// knowledge). On this kernel only `cra_blocksize` exists there: the
/// iv/keysize members live in the per-family containers at NEGATIVE,
/// family-DIFFERING offsets from the embedded `base` (bpftool-proven on
/// 7.0: skcipher min/max/iv 20/16/12 bytes BEFORE base, aead iv 12
/// bytes before base with no key members, hashes with neither) — so
/// no single base-relative
/// offset set could serve all families, and `params_ok=false` (with the
/// whole params group zeroed) is the CORRECT verdict here, not a gap:
/// emitting family-wrong params would be mislabeled garbage.
pub fn resolve_kcrypto_offsets() -> Result<KcryptoOffsets, ResolveError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| ResolveError::Io { detail })?;
    resolve_kcrypto_offsets_from(bytes)
}

/// Bring-up resolutions over one BTF image: core hooks
/// ([`CoreResolution`]: validated ids attach, missing and
/// incompatible skip per symbol — D4.1), crypto offsets
/// (family-scoped: shared fail-closed, per-family darkens),
/// K5 groups (fail-soft inside the struct), route hooks
/// ([`RouteResolution`]: validated ids attach, missing and
/// incompatible skip per symbol), the families darkened by
/// layout (hooks stripped from both resolutions below), and the
/// route-scoped akcipher link (validated offset, or 0 when the
/// link proof fails on this same parse — then unread, since the
/// route gate darkened both akcipher hooks above).
/// Bring-up resolution: everything one parse proves (core +
/// route buckets with layout-darkened families stripped,
/// family-scoped aggregate offsets, fail-soft K5 offsets, the
/// darkened families, and the route-scoped akcipher link).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KcryptoBringup {
    /// Core hook buckets, darkened families stripped.
    pub core: CoreResolution,
    /// Family-scoped aggregate offsets (darkened families zeroed).
    pub off: AggregateOffsets,
    /// K5 attribution offsets (fail-soft: flags + zeros inside).
    pub k5: KcryptoOffsets,
    /// Route hook buckets, darkened families stripped.
    pub route: RouteResolution,
    /// Families darkened by layout (hooks stripped above).
    pub darkened: Vec<FamilyDarken>,
    /// Validated akcipher link offset, or 0 when unproven.
    pub akcipher_base: u32,
}

/// Strip a layout-darkened family's hooks from both resolutions
/// (D4.1): each hook moves `ids` → `incompatible` with a
/// `layout unproven: ...` reason — the one-bucket invariant
/// holds (every symbol still lands in exactly one bucket), and
/// the loader (entries from `ids` only) never attaches them.
fn strip_darkened_family(
    core: &mut CoreResolution,
    route: &mut RouteResolution,
    darken: &FamilyDarken,
) {
    let reason = format!("layout unproven: {}", darken.reason);
    for name in KCRYPTO_SYMBOLS {
        if CoreFamily::of_core_symbol(name) == Some(darken.family)
            && core.ids.remove(*name).is_some()
        {
            core.incompatible.push(CoreDrift {
                symbol: (*name).to_owned(),
                reason: reason.clone(),
            });
        }
    }
    for name in KCRYPTO_ROUTE_SYMBOLS {
        if CoreFamily::of_route_symbol(name) == Some(darken.family)
            && route.ids.remove(*name).is_some()
        {
            route.incompatible.push(RouteDrift {
                symbol: (*name).to_owned(),
                reason: reason.clone(),
            });
        }
    }
}

/// All bringup resolutions over one BTF image with ONE parse
/// (H1(a)). Only the parse and the shared layout can fail, as
/// [`BtfError`]; per-hook and per-family gaps ride the buckets
/// (never attached, always named) — even an all-darkened bind
/// set proceeds alloc-only with the darkens reported.
fn resolve_kcrypto_bringup_from(bytes: &[u8]) -> Result<KcryptoBringup, BtfError> {
    let btf = Btf::parse(bytes)?;
    let mut core = btf_core_ids_from_btf(&btf);
    let mut route = btf_route_ids_from_btf(&btf);
    let need = FamilyNeed::from_resolutions(&core, &route);
    let (off, darkened) = aggregate_offsets_from_btf_for(&btf, need)?;
    for darken in &darkened {
        strip_darkened_family(&mut core, &mut route, darken);
    }
    // Fail-soft member cases ride INSIDE `k5` (flags + zeros); only a
    // BTF image that vanished mid-bring-up fails here (fail-closed: the
    // resolutions above already trusted that same image).
    let k5 = kcrypto_offsets_from_btf(&btf);
    // Route-scoped link (tier-2 MAJOR#2): the same-parse route gate
    // above already darkened both akcipher hooks when this proof
    // fails, so 0 is unread then (the BPF adds this offset only in
    // the two akcipher fexits) — the session never refuses here.
    let akcipher_base = akcipher_base_from_btf(&btf).unwrap_or(0);
    Ok(KcryptoBringup {
        core,
        off,
        k5,
        route,
        darkened,
        akcipher_base,
    })
}

/// Unprivileged bringup resolution (tier-1 MAJOR): the same
/// one-parse computation production bring-up loads against
/// (need from validated hooks, family-scoped offsets, darkened
/// families stripped) without loading anything. The canary
/// tests oracle against this — not the legacy full-need
/// resolver — so layout-darkened kernels the product supports
/// pass instead of panicking. Only BTF I/O/parse and
/// shared-layout failures are `Err`.
pub fn resolve_kcrypto_bringup() -> Result<KcryptoBringup, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    resolve_kcrypto_bringup_from(bytes)
}

/// One-parse hook coverage for live/doctor display (D4.2): core
/// buckets + route buckets with layout-darkened families
/// stripped (same computation as bring-up, re-resolved fresh —
/// the pre-existing route-display discipline; TOCTOU divergence
/// from the live session's bring-up is accepted as for route).
/// Only BTF I/O/parse and shared-layout failures are `Err`
/// (an all-darkened bind set still resolves alloc-only).
pub fn resolve_hook_coverage() -> Result<HookCoverage, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let bringup = resolve_kcrypto_bringup_from(bytes)?;
    Ok(HookCoverage {
        core: bringup.core,
        route: bringup.route,
        darkened: bringup.darkened,
    })
}

/// Post-darken hook coverage (D4.1/D4.2): every core + route
/// symbol sits in exactly one bucket; `darkened` names the
/// families stripped by layout (their hooks read in
/// `incompatible` with `layout unproven: ...` reasons).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HookCoverage {
    /// Core buckets after layout-darken stripping.
    pub core: CoreResolution,
    /// Route buckets after layout-darken stripping.
    pub route: RouteResolution,
    /// Families darkened by layout (hooks stripped above).
    pub darkened: Vec<FamilyDarken>,
}

/// What a session cannot observe because of the kernel, even when every
/// hook that it can use is attached.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttachGaps {
    /// Families darkened by layout.
    pub families_darkened: u64,
    /// Core hooks that this kernel lacks, or has in an unknown form.
    /// Those of a darkened family count too.
    pub core_unavailable: u64,
}

impl AttachGaps {
    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

impl HookCoverage {
    /// The gaps of this kernel. Route hooks differ between kernels and
    /// are no gap.
    pub fn gaps(&self) -> AttachGaps {
        AttachGaps {
            families_darkened: self.darkened.len() as u64,
            core_unavailable: (self.core.missing.len() + self.core.incompatible.len()) as u64,
        }
    }
}

/// [`resolve_kcrypto_offsets`] over an injected BTF image (test seam).
fn resolve_kcrypto_offsets_from(bytes: &[u8]) -> Result<KcryptoOffsets, ResolveError> {
    let btf = Btf::parse(bytes).map_err(|err| match err {
        BtfError::BadBtf { reason } => ResolveError::BadBtf { reason },
        // Defensive: the parser only emits `BadBtf` today; any other
        // shape still means "BTF unusable", with its text preserved.
        other => ResolveError::BadBtf {
            reason: other.to_string(),
        },
    })?;
    Ok(kcrypto_offsets_from_btf(&btf))
}

/// K5 group resolution over an already-parsed image (H1(a) combo
/// core). Infallible by design: any member error (missing
/// type/member, or a misaligned offset the BPF could not use) is
/// "unresolvable" → group fail-soft, never Err.
fn kcrypto_offsets_from_btf(btf: &Btf) -> KcryptoOffsets {
    // Any member error (missing type/member, or a misaligned offset the
    // BPF could not use) is "unresolvable" → group fail-soft, never Err.
    let parent = (
        btf.member_offset("task_struct", "real_parent").ok(),
        btf.member_offset("task_struct", "tgid").ok(),
        btf.member_offset("task_struct", "comm").ok(),
    );
    let params = (
        btf.member_offset("crypto_alg", "cra_blocksize").ok(),
        btf.member_offset("crypto_alg", "cra_ivsize").ok(),
        btf.member_offset("crypto_alg", "cra_min_keysize").ok(),
        btf.member_offset("crypto_alg", "cra_max_keysize").ok(),
    );
    let (parent_ok, (task_real_parent, task_tgid, task_comm)) = match parent {
        (Some(rp), Some(tgid), Some(comm)) => (true, (rp, tgid, comm)),
        _ => (false, (0, 0, 0)),
    };
    // Params provenance (tier-2 BLOCKER): the params row is read
    // through the alloc chase (`frontend->tfmsize` + tfm→alg), so
    // the group additionally requires the proven
    // `crypto_alloc_tfm_node` shape (arg1 bound to THE
    // `crypto_type`, `void *` mem-base return). Drift omits
    // params (fail-soft with group zeros, rows unaffected),
    // never misattributes.
    let alloc_shape_ok = btf.alloc_tfm_node_proto_id().is_ok();
    // Chase layout (tier-2 C2, hardened tier-2 C3): `tfmsize`
    // must be an exact UNSIGNED u32 scalar (the BPF adds the
    // VALUE read here — a signed `-1` would displace ~4G, and a
    // 4-byte wrapper is not a scalar). Missing type/member or
    // wrong shape → `None` → the group below goes fail-soft;
    // the layout proof failing must never refuse the session
    // (its only consumer is optional alloc enrichment).
    let tfmsize = btf
        .find_struct("crypto_type")
        .ok()
        .and_then(|entry| btf.member_u32_in(entry, "crypto_type", "tfmsize").ok());
    let (
        params_ok,
        (cra_blocksize, cra_ivsize, cra_min_keysize, cra_max_keysize, type_tfmsize_off),
    ) = match (params, tfmsize) {
        ((Some(bs), Some(iv), Some(min), Some(max)), Some(tfmsize)) if alloc_shape_ok => {
            (true, (bs, iv, min, max, tfmsize))
        }
        _ => (false, (0, 0, 0, 0, 0)),
    };
    let (start_ok, task_start_off) = match btf.member_offset("task_struct", "start_time").ok() {
        Some(off) => (true, off),
        None => (false, 0),
    };
    let (gl_ok, task_group_leader_off) = match btf.member_offset("task_struct", "group_leader").ok()
    {
        Some(off) => (true, off),
        None => (false, 0),
    };
    // v0.5.0 P2/P3 groups (fail-soft, lifecycle shape proofs): the
    // AEAD scalars prove exact 4-byte width (`member_counter_in` —
    // a lying offset would mis-chase) and the frontend bases prove
    // embedded `crypto_tfm` bound to THE `crypto_tfm` root
    // (rival-def refusal, lifecycle precedent). Any unproven leg
    // fails its group (an unproven AEAD base fails BOTH groups —
    // the shared leg) — the BPF then gates that consumer off and
    // userspace renders the field unknown, never zero. The shared
    // base WORD is still carried when proven (below), so a scalar
    // failure never starves the setkey leg.
    let tfm_entry = btf.find_struct("crypto_tfm").ok();
    let aead_entry = btf.find_struct("crypto_aead").ok();
    let assoclen = btf.find_struct("aead_request").ok().and_then(|adreq| {
        btf.member_counter_in(adreq, "aead_request", "assoclen")
            .ok()
    });
    let authsize =
        aead_entry.and_then(|root| btf.member_counter_in(root, "crypto_aead", "authsize").ok());
    let aead_base = match (aead_entry, tfm_entry) {
        (Some(root), Some(tfm)) => btf
            .member_embedded_target_in(root, "crypto_aead", "base", "crypto_tfm")
            .ok()
            .and_then(|(off, tgt)| (tgt == tfm).then_some(off)),
        _ => None,
    };
    let frontend_base = |frontend: &str| {
        let root = btf.find_struct(frontend).ok()?;
        let (off, target) = btf
            .member_embedded_target_in(root, frontend, "base", "crypto_tfm")
            .ok()?;
        (Some(target) == tfm_entry).then_some(off)
    };
    let sk_base = frontend_base("crypto_skcipher");
    let alg_flags_off = btf
        .find_struct("crypto_alg")
        .ok()
        .and_then(|root| btf.member_u32_in(root, "crypto_alg", "cra_flags").ok());
    // The shared base word rides independently of the AEAD-LEN
    // group: on group failure the scalar words zero (the twins
    // gate on `aead_len_ok` and read nothing) while a proven base
    // is still carried for the setkey leg (live behind
    // `setkey_ok`). Zeroing it here would chase
    // `tfm = frontend + 0` in the AEAD setkey leg while reporting
    // a proven layout — dropping every AEAD setkey observation.
    let (aead_len_ok, (aead_assoclen_off, aead_authsize_off, aead_base_off)) =
        match (assoclen, authsize, aead_base) {
            (Some(a), Some(t), Some(b)) => (true, (a, t, b)),
            _ => (false, (0, 0, aead_base.unwrap_or(0))),
        };
    let (setkey_ok, sk_base_off) = match (sk_base, aead_base) {
        (Some(s), Some(_)) => (true, s),
        _ => (false, 0),
    };
    KcryptoOffsets {
        task_real_parent,
        task_tgid,
        task_comm,
        cra_blocksize,
        cra_ivsize,
        cra_min_keysize,
        cra_max_keysize,
        type_tfmsize_off,
        parent_ok,
        params_ok,
        task_start_off,
        start_ok,
        task_group_leader_off,
        gl_ok,
        aead_assoclen_off,
        aead_authsize_off,
        aead_base_off,
        sk_base_off,
        aead_len_ok,
        setkey_ok,
        ahash_base_off: frontend_base("crypto_ahash"),
        alg_flags_off,
    }
}

/// Pure CONFIG projection (K1 Task 3 head, K5 Task 3 tail, ctx-v1
/// lifetime pairs, R4-M1 name-scan bounds, v0.5.0 P2/P3 tail): the
/// aggregate offsets plus the route-scoped akcipher link
/// ([`resolve_akcipher_base`] — 0 when the link proof fails, then
/// unread since the route gate darkened both akcipher hooks) plus
/// [`PF_KTHREAD`] project to the 132B [`KConfig`] in
/// C2 word order, with the 8 K5 attribution offsets plus flags
/// (`parent_ok`/`params_ok` nonzero iff the group resolved — a false
/// flag pairs with group zeros by [`resolve_kcrypto_offsets`]), the
/// ctx-v1 start-time offset plus `start_ok`, the ctx-v1
/// group-leader offset plus `gl_ok` (F5), and the R4-M1 name-scan
/// bounds. Total, with no failure mode: every input word is copied
/// verbatim, except the scan bounds, which clamp to the frozen 128B
/// `KAGG` lanes (a wider future field truncates canonically in the
/// BPF).
#[must_use]
pub fn kconfig_from_offsets(
    off: AggregateOffsets,
    k5: KcryptoOffsets,
    akcipher_base: u32,
) -> KConfig {
    KConfig {
        sk_req_base: off.sk_req_base,
        async_tfm: off.async_tfm,
        tfm_alg: off.tfm_alg,
        alg_name: off.alg_name,
        alg_drv: off.alg_drv,
        task_flags: off.task_flags,
        pf_kthread: PF_KTHREAD,
        aead_cryptlen_off: off.aead_cryptlen_off,
        ahash_nbytes_off: off.ahash_nbytes_off,
        shash_base: off.shash_base,
        akcipher_base,
        task_real_parent: k5.task_real_parent,
        task_tgid: k5.task_tgid,
        task_comm: k5.task_comm,
        cra_blocksize: k5.cra_blocksize,
        cra_ivsize: k5.cra_ivsize,
        cra_min_keysize: k5.cra_min_keysize,
        cra_max_keysize: k5.cra_max_keysize,
        parent_ok: u8::from(k5.parent_ok),
        params_ok: u8::from(k5.params_ok),
        _pad2: [0, 0],
        task_start_off: k5.task_start_off,
        start_ok: u8::from(k5.start_ok),
        _pad3: [0, 0, 0],
        task_group_leader_off: k5.task_group_leader_off,
        gl_ok: u8::from(k5.gl_ok),
        _pad4: [0, 0, 0],
        alg_name_len: off.alg_name_len.min(128),
        alg_drv_len: off.alg_drv_len.min(128),
        type_tfmsize_off: k5.type_tfmsize_off,
        aead_assoclen_off: k5.aead_assoclen_off,
        aead_authsize_off: k5.aead_authsize_off,
        aead_base_off: k5.aead_base_off,
        sk_base_off: k5.sk_base_off,
        aead_len_ok: u8::from(k5.aead_len_ok),
        setkey_ok: u8::from(k5.setkey_ok),
        ahash_base_ok: u8::from(k5.ahash_base_off.is_some()),
        _pad5: 0,
        ahash_base_off: k5.ahash_base_off.unwrap_or(0),
        // It cannot be the first member, so 0 says "not known".
        alg_flags_off: k5.alg_flags_off.unwrap_or(0),
    }
}

/// Per-point attach outcome for a loaded kcrypto program.
///
/// Maps [`PointStatus::Loaded`] forward to the attach-time export the
/// Task-1 handoff promises `doctor`: `Missing`/`Unsupported` points
/// already degrade at load and carry no attach outcome (`None` on
/// [`ConfiguredPoint::attach`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachOutcome {
    /// Tracing link created; the point observes system-wide.
    Attached,
    /// Load succeeded but the link failed; `detail` is the refusal.
    Failed {
        /// Link refusal detail.
        detail: String,
    },
}

/// One configured attach point: load outcome + (when loaded) attach outcome.
///
/// `load` is the [`load_kcrypto`] verdict, never swallowed: K2 routes
/// `Missing`/`Unsupported` to its degraded-coverage export and
/// `Loaded`+`Attached` to live points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredPoint {
    /// Program name (carries the `fexit/<symbol>` section's program).
    pub name: String,
    /// Load outcome from [`load_kcrypto`].
    pub load: PointStatus,
    /// Attach outcome; `None` unless `load` is [`PointStatus::Loaded`].
    pub attach: Option<AttachOutcome>,
}

impl ConfiguredPoint {
    /// The kernel refused to load or to attach this hook. A hook that the
    /// kernel does not have is not refused.
    fn refused(&self) -> bool {
        matches!(self.load, PointStatus::Unsupported { .. })
            || matches!(self.attach, Some(AttachOutcome::Failed { .. }))
    }
}

/// A fully configured kcrypto sensor: resolved, loaded, KCFG-written,
/// attached. RAII: drop detaches links, then closes progs/maps.
#[derive(Debug)]
pub struct ConfiguredKcrypto {
    /// Loaded maps + programs (only the programs that loaded).
    pub loaded: LoadedKcrypto,
    /// Live tracing links (only the points that attached), load order.
    pub links: Vec<(String, OwnedLink)>,
    /// Live links of [`LoadedKcrypto::starts`].
    pub start_links: Vec<OwnedLink>,
    /// Per-point load + attach outcomes (D4.2: retained for the
    /// live attach audit and doctor — load verdicts for every
    /// parsed program, attach verdicts for loaded ones).
    pub points: Vec<ConfiguredPoint>,
    /// Hooks on the crypto library, when the tables have room for its callers.
    pub(crate) library: Option<LibraryHooks>,
    /// Monotonic time just before the fence opened: no row is older, and
    /// from here on every attached hook counts. 0 before [`start_counting`].
    pub counting_since_ns: u64,
}

/// Configured bring-up failure: resolution, load, KCFG write, group
/// minting, or a total attach failure. Per-point outcomes ride the
/// [`ConfiguredError::NoPointAttached`] variant (diagnosable, never
/// swallowed); every other stage fails before any point exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfiguredError {
    /// BTF resolution failed.
    Resolve(BtfError),
    /// Object load failed.
    Load(LoaderError),
    /// KCFG write failed.
    Configure(MapOpsError),
    /// Attach-group setup failed before any point existed.
    AttachSetup {
        /// Failure detail.
        detail: String,
    },
    /// No point attached; per-point outcomes ride along.
    NoPointAttached {
        /// Per-point load/attach outcomes (diagnosable).
        points: Vec<ConfiguredPoint>,
    },
    /// Resolved-gate recorder unattached (AF round 2 load mode,
    /// round 3 attach mode): the active field config resolves this
    /// gate, the hook validated, but the gated program did not load
    /// (round 2) or did not attach (round 3) — a link/load failure,
    /// never legit (masked or unvalidated programs legitimately read
    /// `Missing` and never land here). Refuses bring-up loudly:
    /// proceeding would earn P2/P3 credit with zero lengths recorded.
    ResolvedGateUnattached {
        /// Gated program that failed to load/attach (e.g. `kcrypto_aeadenc_len`).
        program: String,
        /// Resolved gate that requires it (`aead_len_ok` / `setkey_ok`).
        gate: String,
        /// Validated hook symbol the recorder rides (e.g. `crypto_aead_encrypt`).
        symbol: String,
        /// Outcome observed (load mode: `missing`,
        /// `unsupported:<detail>`, `absent`; attach mode: `attach
        /// failed: <detail>`, `attach outcome absent`, `absent`).
        status: String,
    },
    /// Another profile holds the process (no cross-profile capture).
    SessionBusy {
        /// Profile currently live in this process.
        live: crate::kcrypto_lifecycle::profile::LifecycleProfile,
        /// Profile that was refused.
        want: crate::kcrypto_lifecycle::profile::LifecycleProfile,
    },
}

impl std::fmt::Display for ConfiguredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(err) => write!(f, "kcrypto resolve: {err}"),
            Self::Load(err) => write!(f, "kcrypto load: {err}"),
            Self::Configure(err) => write!(f, "kcrypto KCFG write: {err}"),
            Self::AttachSetup { detail } => {
                write!(f, "kcrypto attach setup: {detail}")
            }
            Self::NoPointAttached { points } => {
                write!(
                    f,
                    "kcrypto attach: no point attached ({} points)",
                    points.len()
                )
            }
            Self::ResolvedGateUnattached {
                program,
                gate,
                symbol,
                status,
            } => {
                write!(
                    f,
                    "kcrypto attach: resolved gate {gate} but {program} unattached (validated {symbol}; {status})"
                )
            }
            Self::SessionBusy { live, want } => {
                write!(
                    f,
                    "kcrypto session busy: '{}' is live, '{}' refused (no cross-profile capture)",
                    live.as_str(),
                    want.as_str()
                )
            }
        }
    }
}

impl std::error::Error for ConfiguredError {}

impl ConfiguredError {
    /// Kernel errno when the bring-up error carries one, else `EIO`
    /// (generic I/O failure — the `bpf_sys::last_errno` fallback
    /// precedent). Moved here from the CLI (1B-M7): errno plumbing
    /// over privilege error types lives behind the boundary.
    #[must_use]
    pub fn bringup_errno(&self) -> i32 {
        match self {
            Self::Load(
                LoaderError::MapFailed { errno, .. } | LoaderError::LoadFailed { errno, .. },
            )
            | Self::Configure(
                MapOpsError::LookupFailed { errno, .. } | MapOpsError::UpdateFailed { errno, .. },
            ) => *errno,
            _ => libc::EIO,
        }
    }
}

/// Zero-identity object for system-wide groups (the fexit path never
/// reads it; same shape as the suite scaffolding).
pub(crate) fn system_object() -> ObjectRef {
    ObjectRef {
        dev: 0,
        ino: 0,
        size: 0,
        mtime: 0,
        role: ObjectRole::Executable,
    }
}

/// One AF-gated recorder carried across the F03 stage boundary
/// (round 3): a (program, gate, validated symbol) triple derived ONCE
/// at load by [`gated_programs`] and consumed by the attach-mode
/// guard in [`attach_kcrypto_staged`] — the attach half cannot
/// re-derive validation from `loaded`, so the load half carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedProgram {
    /// Gated program name (e.g. `kcrypto_aeadenc_len`).
    pub program: String,
    /// Resolved gate that requires it (`aead_len_ok` / `setkey_ok`).
    pub gate: String,
    /// Validated hook symbol the recorder rides.
    pub symbol: String,
}

/// Gated triples carried across the stage boundary (AF round 3):
/// owned [`gated_programs`] derivation; legacy `None` carries
/// nothing (mirrors the load guard's early-`None`). Sole caller: the
/// load half of staged bring-up.
fn carried_gated_programs(
    core: &CoreResolution,
    route: &RouteResolution,
    field_config: Option<crate::perf_fields::FieldConfig>,
) -> Vec<GatedProgram> {
    field_config
        .map(|config| gated_programs(core, route, config))
        .unwrap_or_default()
        .into_iter()
        .map(|(program, gate, symbol)| GatedProgram {
            program: program.to_owned(),
            gate: gate.to_owned(),
            symbol: symbol.to_owned(),
        })
        .collect()
}

/// Resolved-gate attach refusal check (AF round 3, pure): the first
/// carried gated triple whose point lacks [`AttachOutcome::Attached`]
/// — `Failed` OR absent (no point entry at all, or a point with no
/// attach outcome) all refuse. Absent refuses defensively: both loop
/// arms in [`attach_kcrypto_staged`] push an outcome today, so a
/// missing outcome means the attach loop never saw the program — a
/// failure mode, never legit. `None` means bring-up may proceed.
/// Ungated programs are untouched: the at-least-one rule still holds
/// for them (their partial attach degrades to Partial downstream).
fn gated_attach_refusal(
    gated: &[GatedProgram],
    points: &[ConfiguredPoint],
) -> Option<ConfiguredError> {
    for triple in gated {
        let status = match points.iter().find(|point| point.name == triple.program) {
            Some(point) => match &point.attach {
                Some(AttachOutcome::Attached) => continue,
                Some(AttachOutcome::Failed { detail }) => {
                    format!("attach failed: {detail}")
                }
                None => "attach outcome absent".to_owned(),
            },
            None => "attach entry absent".to_owned(),
        };
        return Some(ConfiguredError::ResolvedGateUnattached {
            program: triple.program.clone(),
            gate: triple.gate.clone(),
            symbol: triple.symbol.clone(),
            status,
        });
    }
    None
}

/// Aggregate programs loaded (and KCFG-written) but NOT yet
/// attached: the F03 staged bring-up state (BPF1). Holds the exact
/// loaded maps + program handles. Consumed by
/// [`attach_kcrypto_staged`]; drop closes progs/maps with no links.
#[derive(Debug)]
pub struct StagedKcrypto {
    /// Loaded maps + programs (only the programs that loaded).
    pub loaded: LoadedKcrypto,
    /// Per-point load verdicts in parsed-program order (the attach
    /// half joins these with per-point attach outcomes).
    pub statuses: Vec<PointStatus>,
    /// AF-gated triples derived once at load (the attach-mode guard
    /// consumes these — see [`GatedProgram`]).
    pub gated: Vec<GatedProgram>,
}

/// Per-symbol diagnosis for the zero-validated refusal (D4.1):
/// every core + route symbol reads `Missing` (no BTF FUNC) or
/// `Unsupported` (drifted — reason carried, never attached).
/// Point `name`s are kernel symbols here (no program loaded to
/// name); order is core list order, then route list order.
fn unvalidated_points(core: &CoreResolution, route: &RouteResolution) -> Vec<ConfiguredPoint> {
    let mut points = Vec::with_capacity(KCRYPTO_SYMBOLS.len() + KCRYPTO_ROUTE_SYMBOLS.len());
    for name in KCRYPTO_SYMBOLS {
        let load = match core.incompatible.iter().find(|d| d.symbol == *name) {
            Some(drift) => PointStatus::Unsupported {
                name: (*name).to_owned(),
                detail: drift.reason.clone(),
            },
            None => PointStatus::Missing {
                name: (*name).to_owned(),
            },
        };
        points.push(ConfiguredPoint {
            name: (*name).to_owned(),
            load,
            attach: None,
        });
    }
    for name in KCRYPTO_ROUTE_SYMBOLS {
        let load = match route.incompatible.iter().find(|d| d.symbol == *name) {
            Some(drift) => PointStatus::Unsupported {
                name: (*name).to_owned(),
                detail: drift.reason.clone(),
            },
            None => PointStatus::Missing {
                name: (*name).to_owned(),
            },
        };
        points.push(ConfiguredPoint {
            name: (*name).to_owned(),
            load,
            attach: None,
        });
    }
    points
}

/// Staged bring-up, first half: resolve BTF ids + offsets (+ K5
/// attribution offsets, fail-soft) → load → write KCFG. No fence
/// open, no attach: nothing executes yet, so the caller reads the
/// miss baseline from [`StagedKcrypto::loaded`] before arming.
///
/// Physical order is resolve → load → write (the KCFG write needs
/// the loaded map fd, so it cannot precede the load): KCFG lands
/// BEFORE any attach, so no observation runs unconfigured (the BPF
/// `pf_kthread` gate would skip it anyway).
pub fn load_kcrypto_staged(
    kind: ProbeKind,
    object_bytes: &[u8],
    capacity: ContextCapacity,
) -> Result<StagedKcrypto, ConfiguredError> {
    // H1(a): one shared image read (cached) + ONE parse serves all
    // three resolutions (was: 3 reads + 3 parses per load, 7 per
    // session with detect).
    let bytes =
        vmlinux_btf_bytes().map_err(|detail| ConfiguredError::Resolve(BtfError::Io { detail }))?;
    let bringup = resolve_kcrypto_bringup_from(bytes).map_err(ConfiguredError::Resolve)?;
    let KcryptoBringup {
        core,
        off,
        k5,
        route,
        darkened: _darkened,
        akcipher_base,
    } = bringup;
    // AF gate-attach: when the active field config masks a gate,
    // the gated programs get NO entry here (masked gates stop the
    // program literally — attach-then-skip-count would re-trip the
    // BPF chase-loss arms on every setkey/AEAD event and poison
    // `UNEXPECTED_LOSS`). Withheld programs load as `Missing`
    // (never gating) and the mask-skip evidence names them below.
    let field_config = crate::perf_fields::active_config();
    let mask = field_config.map(|config| {
        crate::perf_fields::mask_for(
            config,
            crate::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        )
    });
    let setkey_off = mask.is_some_and(|gate| gate.setkey_ok == crate::perf_fields::MaskWord::Off);
    let aead_off = mask.is_some_and(|gate| gate.aead_len_ok == crate::perf_fields::MaskWord::Off);
    // Entries from validated hooks only (D4.1): a symbol absent
    // from this kernel — or drifted, or layout-darkened —
    // supplies no entry, so its program loads as `Missing`
    // (never gating) and coverage names it.
    let mut entries: Vec<(String, u32)> =
        Vec::with_capacity(core.ids.len() + route.ids.len() + KCRYPTO_TWIN_SECTIONS.len());
    for name in KCRYPTO_SYMBOLS.iter().chain(KCRYPTO_ROUTE_SYMBOLS.iter()) {
        if setkey_off && setkey_leg_symbol(name) {
            continue;
        }
        if let Some(id) = core.ids.get(*name).or_else(|| route.ids.get(*name)) {
            entries.push(((*name).to_owned(), *id));
        }
    }
    // v0.5.0 P3 twin entries: each validated AEAD core symbol also
    // supplies its lengths twin's `_len`-suffixed section entry
    // (same BTF id — the kernel attaches both programs to the one
    // symbol). Twins ride their mains' validation: a darkened AEAD
    // family supplies no twin entries, so the twins load as
    // `Missing` (never gating) and coverage names the mains.
    for (twin_section, main) in KCRYPTO_TWIN_SECTIONS {
        if aead_off {
            continue;
        }
        if let Some(id) = core.ids.get(*main) {
            entries.push(((*twin_section).to_owned(), *id));
        }
    }
    if entries.is_empty() {
        // Zero validated hooks (D4.1): refuse with per-hook
        // diagnosis instead of loading an empty sensor — each
        // symbol reads `Missing` (no BTF) or `Unsupported`
        // (drifted, with its reason). Maps to exit 4 via the
        // `NoPointAttached` rule (never a fake success).
        return Err(ConfiguredError::NoPointAttached {
            points: unvalidated_points(&core, &route),
        });
    }
    let (loaded, statuses) =
        load_kcrypto_as(kind, object_bytes, &entries, capacity).map_err(ConfiguredError::Load)?;
    // AF round 2: a resolved gate whose hook validated but whose
    // recorder did not load is a link/load failure — refuse bring-up
    // loudly (proceeding would earn P2/P3 credit with zero lengths
    // recorded). Masked, unvalidated, darkened, and legacy (`None`)
    // programs legitimately read `Missing` and never refuse here.
    if let Some(refusal) = resolved_gate_refusal(&core, &route, field_config, &statuses) {
        return Err(refusal);
    }
    let mut cfg = kconfig_from_offsets(off, k5, akcipher_base);
    // v0.5.0 perf field config (H1 prototype, additive): when the
    // campaign driver exports KRYPROBE_PERF_FIELDS, force the masked
    // gates off (offsets retained). Unset/empty/unknown keeps the
    // resolved gates (unknown warns loudly inside `active_config`;
    // `field_config` was read once above for the AF entry filter).
    if let Some(config) = field_config {
        cfg = crate::perf_fields::mask_kconfig(cfg, config);
    }
    map_update_bytes(
        &loaded.maps.config,
        &0u32.to_le_bytes(),
        &cfg.to_bytes(),
        "kcrypto_configured/kcfg",
    )
    .map_err(ConfiguredError::Configure)?;
    crate::key_place::tell_sensor(&loaded.maps.key_at);
    // H1 judge evidence (input-free: config + effective gate words
    // only). The api-returns sensor never consults LCFG, so
    // tfm_flags_present reports 0 (inactive on this profile).
    if let Some(config) = field_config {
        crate::note!(
            "{}",
            crate::perf_fields::render_evidence(
                config,
                crate::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
                cfg.aead_len_ok != 0,
                cfg.setkey_ok != 0,
                false,
            )
        );
        // AF gate-attach: name the mask-withheld programs (never
        // silent — the masked programs' absence is provable from
        // this line + the gate words above + row counts). Unmasked
        // configs print nothing further.
        if let Some(line) = crate::perf_fields::render_unattached_masked(config) {
            crate::note!("{line}");
        }
    }
    // AF round 3: carry the gated triples across the stage
    // boundary — derived ONCE here by the shared `gated_programs`
    // (the same triples the round-2 guard above consulted); the
    // attach half consumes them (it cannot re-derive validation).
    let gated = carried_gated_programs(&core, &route, field_config);
    Ok(StagedKcrypto {
        loaded,
        statuses,
        gated,
    })
}

/// Staged bring-up, second half: attach every loaded point system-wide
/// behind the closed fence. Nothing counts until [`start_counting`]. Consumes the [`StagedKcrypto`] (the SAME
/// program handles — program identities are exact across the stage
/// boundary, never re-loaded).
///
/// Per-point outcomes ride the returned sensor's `points` in
/// parsed-program order (load verdict + attach verdict each).
///
/// Each link rides its own allocator-issued [`LinkGroup`] (generation
/// 1, single-shot bring-up issuance — the fexit attach ignores cookies
/// and only generation-guards, so group and guard share issuance and
/// never go stale) through the attach facet
/// (`AttachAuthority::attach_group` on [`LocalPrivilegedAuthority`]).
/// Each link group is labeled [`ProgramId::KCryptoFexit`] (1B-L3):
/// link groups, allowlist checks, and diagnostics identify kcrypto
/// programs as kcrypto — never as the uprobe self-probe.
///
/// Succeeds iff at least one point attaches (the load rule, mapped
/// forward) AND every AF-gated recorder carried in
/// [`StagedKcrypto::gated`] attaches (round 3 — a gated `link_create`
/// failure refuses even when another program attached); a total
/// attach failure drops everything (RAII) and returns the per-point
/// outcomes in the error. Per-point outcomes also ride the sensor
/// (D4.2 — retained, never dropped, for the live audit and doctor).
pub fn attach_kcrypto_staged(staged: StagedKcrypto) -> Result<ConfiguredKcrypto, ConfiguredError> {
    let StagedKcrypto {
        loaded,
        statuses,
        gated,
    } = staged;
    // ADR-0009 fence: closed while hooks attach, so that no hook counts
    // before all of them do.
    crate::kcrypto_fence::hold_kernel_fence(&loaded.maps).map_err(ConfiguredError::Configure)?;
    let authority = LocalPrivilegedAuthority;
    let mut alloc = CookieAllocator::new(PlanGeneration::new(1));
    let guard = GenerationGuard {
        generation: PlanGeneration::new(1),
    };
    let mut links: Vec<(String, OwnedLink)> = Vec::with_capacity(loaded.progs.len());
    let mut start_links = Vec::with_capacity(loaded.starts.len());
    let mut outcomes: Vec<(String, AttachOutcome)> = Vec::with_capacity(loaded.progs.len());
    for ((name, prog), symbol) in loaded.progs.iter().zip(&loaded.symbols) {
        let range = alloc
            .allocate(1)
            .map_err(|exhausted| ConfiguredError::AttachSetup {
                detail: format!("cookie range for {name}: {exhausted}"),
            })?;
        let group = LinkGroup::from_range(
            system_object(),
            ProgramId::KCryptoFexit,
            TargetScope::System,
            true,
            range,
        );
        let attached = if loaded.kind == ProbeKind::Session {
            // A `_len` twin has its own section, but hooks the same function.
            let function = KCRYPTO_TWIN_SECTIONS
                .iter()
                .find(|(twin, _)| twin == symbol)
                .map_or(symbol.as_str(), |(_, main)| *main);
            attach_kprobe(prog, BPF_TRACE_KPROBE_SESSION, function)
        } else {
            authority.attach_group(&group, &guard, prog, Path::new(""), &[])
        };
        // The start program follows its hook. In the other order, a call in
        // between would leave a mark that nothing takes away.
        let attached = attached.and_then(|link| {
            let Some((_, start)) = loaded.starts.iter().find(|(hook, _)| hook == name) else {
                return Ok(link);
            };
            start_links.push(attach_group_tracing(
                &group,
                &guard,
                start,
                BPF_TRACE_FENTRY,
            )?);
            Ok(link)
        });
        match attached {
            Ok(link) => {
                links.push((name.clone(), link));
                outcomes.push((name.clone(), AttachOutcome::Attached));
            }
            Err(err) => outcomes.push((
                name.clone(),
                AttachOutcome::Failed {
                    detail: err.to_string(),
                },
            )),
        }
    }
    let mut points = Vec::with_capacity(statuses.len());
    for status in &statuses {
        let attach = outcomes
            .iter()
            .find(|(name, _)| name == status.name())
            .map(|(_, outcome)| outcome.clone());
        points.push(ConfiguredPoint {
            name: status.name().to_owned(),
            load: status.clone(),
            attach,
        });
    }
    if links.is_empty() {
        return Err(ConfiguredError::NoPointAttached { points });
    }
    // AF round 3: a gated recorder that loaded OK but failed
    // `link_create` refuses bring-up loudly — the round-2 guard
    // passed (Loaded), yet proceeding would earn P2/P3 credit with
    // zero lengths recorded (the at-least-one rule would otherwise
    // return a live sensor). Lives INSIDE this function so both
    // entries are covered: the K2 atomic `load_kcrypto_configured`
    // and direct staged-halves users (BPF1 baseline path). The
    // total-failure arm above keeps `NoPointAttached`; this arm
    // fires only when at least one point attached. The typed
    // refusal names program + gate + symbol + attach detail
    // (simple and loud — the diagnosis rides the message, and the
    // same `ResolvedGateUnattached → Denied` backend mapping as
    // round 2 applies).
    if let Some(refusal) = gated_attach_refusal(&gated, &points) {
        return Err(refusal);
    }
    Ok(ConfiguredKcrypto {
        loaded,
        links,
        start_links,
        points,
        library: None,
        counting_since_ns: 0,
    })
}

/// Staged bring-up, last step: take the start time and open the fence. From
/// here on every attached hook counts.
pub fn start_counting(sensor: &mut ConfiguredKcrypto) -> Result<(), ConfiguredError> {
    if let Some(library) = &mut sensor.library {
        library.begin_counting();
    }
    sensor.counting_since_ns =
        crate::host::monotonic_ns().map_err(|err| ConfiguredError::AttachSetup {
            detail: format!("start clock: {err}"),
        })?;
    crate::kcrypto_fence::open_kernel_fence(&sensor.loaded.maps).map_err(ConfiguredError::Configure)
}

/// Loads and attaches all hooks behind the closed fence, in the form that
/// misses no call on this kernel. When the kernel refuses one of them, all
/// hooks go back to fexit, so that one capture has one kind of probe.
pub fn attach_kcrypto(
    object_bytes: &[u8],
    capacity: ContextCapacity,
) -> Result<ConfiguredKcrypto, ConfiguredError> {
    let mut sensor = attach_hooks(object_bytes, capacity)?;
    if capacity.library > ContextCapacity::OBJECT.library {
        sensor.library = Some(LibraryHooks::attach(&sensor.loaded));
    }
    Ok(sensor)
}

fn attach_hooks(
    object_bytes: &[u8],
    capacity: ContextCapacity,
) -> Result<ConfiguredKcrypto, ConfiguredError> {
    let bring_up =
        |kind| load_kcrypto_staged(kind, object_bytes, capacity).and_then(attach_kcrypto_staged);
    let wanted = read_facts().map_or(ProbeKind::Trampoline, |facts| choose(&facts).0);
    if wanted == ProbeKind::Session {
        match bring_up(ProbeKind::Session) {
            Ok(sensor) if !sensor.points.iter().any(ConfiguredPoint::refused) => return Ok(sensor),
            Ok(sensor) => {
                let refused = sensor.points.iter().filter(|point| point.refused());
                let names: Vec<&str> = refused.map(|point| point.name.as_str()).collect();
                crate::detail!(
                    "kprobe.session refused for {}: using fexit",
                    names.join(", ")
                );
            }
            Err(err) => crate::detail!("kprobe.session refused ({err}): using fexit"),
        }
    }
    bring_up(ProbeKind::Trampoline)
}

/// Single configured entry for K2: staged load (see
/// [`load_kcrypto_staged`]) followed by immediate attach (see
/// [`attach_kcrypto_staged`]). Order: resolve, load, write-KCFG, attach,
/// fence-open. Callers that read a miss baseline (BPF1) use the steps
/// directly so the baseline lands just before the fence opens;
/// doctor/canary/ctx callers keep this atomic entry.
pub fn load_kcrypto_configured(object_bytes: &[u8]) -> Result<ConfiguredKcrypto, ConfiguredError> {
    let mut sensor = attach_kcrypto(object_bytes, ContextCapacity::OBJECT)?;
    start_counting(&mut sensor)?;
    Ok(sensor)
}

/// Resolve one struct-member byte offset from live vmlinux BTF.
/// Unprivileged. The exactness suite's C3 re-verification rides this
/// (same walker, same fail-closed errors — no second implementation).
pub fn resolve_member_offset(type_name: &str, member: &str) -> Result<u32, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let btf = Btf::parse(bytes)?;
    btf.member_offset(type_name, member)
}

/// Fixture-only whole-map id resolution (tier-1 round-9 MINOR:
/// the public whole-map resolver was removed; the id fixtures
/// still pin this shape).
#[cfg(test)]
fn resolve_btf_ids_from(bytes: &[u8]) -> Result<HashMap<String, u32>, BtfError> {
    let btf = Btf::parse(bytes)?;
    btf_ids_from_btf(&btf)
}

/// Func-id resolution over an already-parsed image (H1(a): the
/// bringup combo parses once and shares the `Btf` across all three
/// resolutions instead of parsing per resolver).
/// Fixture-only (tier-1 round-9 MINOR).
#[cfg(test)]
fn btf_ids_from_btf(btf: &Btf) -> Result<HashMap<String, u32>, BtfError> {
    let out = btf_ids_from_btf_for(btf, KCRYPTO_SYMBOLS)?;
    // Alloc row admission (tier-2 C3 BLOCKER): FUNC-name presence
    // admits the attach point, but the fexit READS arg0 as a C
    // string and classifies the return as `ERR_PTR` — a drifted
    // arg0 or return would mislabel or misclassify every alloc
    // row, so the row shape proves here, fail-closed (the map
    // above is discarded on refusal). The arg1/`void *`
    // enrichment shape stays fail-soft in the K5 params group.
    btf.alloc_row_proto_id()?;
    Ok(out)
}

/// Func-id resolution over an already-parsed image for an explicit
/// symbol list (T06 profile scoping: the caller names exactly the
/// symbols its profile needs — no more). Every symbol must resolve;
/// the first missing one fails the whole call (fail-closed: a half
/// map would silently drop attach points).
fn btf_ids_from_btf_for(btf: &Btf, symbols: &[&str]) -> Result<HashMap<String, u32>, BtfError> {
    let mut out = HashMap::with_capacity(symbols.len());
    for name in symbols {
        let id = btf.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: (*name).to_owned(),
        })?;
        out.insert((*name).to_owned(), id);
    }
    Ok(out)
}

/// Resolve the request-lifecycle manifest's symbols to vmlinux BTF
/// ids (T06, grown by the T07.2 alloc site, the T07.3 destroy site,
/// and the T07.4 configuration sites). Unprivileged.
/// Profile-scoped: only the manifest's required symbols resolve —
/// the full 9-symbol api-returns set is a different profile's
/// business. Every resolved symbol's prototype is validated against
/// the sensor's reads for its shape (op: arg0 pointer, 32-bit int
/// return; alloc: `(name, type, mask)` args, tfm-pointer return;
/// destroy: `(mem, tfm)` pointers, void return; setkey:
/// `(frontend, key, len)` args, errno return; setauthsize:
/// `(aead, authsize)` args, errno return); a name that
/// resolves with an incompatible shape refuses startup.
/// T07-R4-N2: each prototype's STRUCT root must be the SAME bound
/// entry id the offsets resolver binds — a prototype pointing at a
/// rival same-named def refuses instead of keying the join on one
/// def while BPF reads at another's offsets.
pub fn resolve_lifecycle_ids() -> Result<HashMap<String, u32>, BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    resolve_lifecycle_ids_from(bytes)
}

/// Prototype root must be the bound entry def (T07-R4-N2): same
/// [`BtfError::IncompatibleDefinitions`] refusal the offsets
/// resolver raises for rival chain links.
fn require_proto_root(
    type_name: &str,
    entry_id: u32,
    pointee_id: u32,
    via: &str,
) -> Result<(), BtfError> {
    if pointee_id != entry_id {
        return Err(BtfError::IncompatibleDefinitions {
            type_name: type_name.to_owned(),
            entry_id,
            linked_id: pointee_id,
            via: via.to_owned(),
        });
    }
    Ok(())
}

/// Resolve + prototype-validate over an explicit BTF image (the
/// fixture seam: H02 drives synthetic images through this; the
/// vmlinux path above delegates after reading the bytes).
pub fn resolve_lifecycle_ids_from(bytes: &[u8]) -> Result<HashMap<String, u32>, BtfError> {
    use crate::kcrypto_lifecycle::profile::{LifecycleProfile, ProtoShape, manifest};
    let btf = Btf::parse(bytes)?;
    let table = manifest(LifecycleProfile::RequestLifecycle);
    let symbols: Vec<&str> = table.required.iter().map(|s| s.symbol).collect();
    let ids = btf_ids_from_btf_for(&btf, &symbols)?;
    // T07-R4-N2 single-definition roots: each prototype-referenced
    // STRUCT binds ONCE (first match — the same entry
    // `lifecycle_offsets_from_btf` binds); a prototype pointing at a
    // rival same-named def refuses below.
    let tfm_entry = btf.find_struct("crypto_tfm")?;
    let sk_entry = btf.find_struct("crypto_skcipher")?;
    let sreq_entry = btf.find_struct("skcipher_request")?;
    let aead_entry = btf.find_struct("crypto_aead")?;
    let adreq_entry = btf.find_struct("aead_request")?;
    for site in table.required {
        let sym = site.symbol;
        match site.shape {
            ProtoShape::Op => {
                let (_, pointee) = btf.lifecycle_proto_id(site.symbol, "skcipher_request")?;
                require_proto_root(
                    "skcipher_request",
                    sreq_entry,
                    pointee,
                    &format!("{sym}.arg0"),
                )?;
            }
            ProtoShape::OpAead => {
                let (_, pointee) = btf.lifecycle_proto_id(site.symbol, "aead_request")?;
                require_proto_root("aead_request", adreq_entry, pointee, &format!("{sym}.arg0"))?;
            }
            ProtoShape::Alloc => {
                let (_, pointee) = btf.alloc_proto_id(site.symbol, "crypto_skcipher")?;
                require_proto_root(
                    "crypto_skcipher",
                    sk_entry,
                    pointee,
                    &format!("{sym}.return"),
                )?;
            }
            ProtoShape::AllocAead => {
                let (_, pointee) = btf.alloc_proto_id(site.symbol, "crypto_aead")?;
                require_proto_root("crypto_aead", aead_entry, pointee, &format!("{sym}.return"))?;
            }
            ProtoShape::Destroy => {
                let (_, pointee) = btf.destroy_proto_id(site.symbol)?;
                require_proto_root("crypto_tfm", tfm_entry, pointee, &format!("{sym}.arg1"))?;
            }
            ProtoShape::SetkeySk => {
                let (_, pointee) = btf.setkey_proto_id(site.symbol, "crypto_skcipher")?;
                require_proto_root("crypto_skcipher", sk_entry, pointee, &format!("{sym}.arg0"))?;
            }
            ProtoShape::SetAuthsize => {
                let (_, pointee) = btf.setauthsize_proto_id(site.symbol)?;
                require_proto_root("crypto_aead", aead_entry, pointee, &format!("{sym}.arg0"))?;
            }
            ProtoShape::SetkeyAead => {
                let (_, pointee) = btf.setkey_proto_id(site.symbol, "crypto_aead")?;
                require_proto_root("crypto_aead", aead_entry, pointee, &format!("{sym}.arg0"))?;
            }
        }
    }
    Ok(ids)
}

/// One optional callback site's resolve outcome (P4 contract §9):
/// attach-if-present, never gating — absence is quiet, drift is
/// loud, readiness carries the load inputs.
#[derive(Debug)]
pub enum CallbackSiteOutcome {
    /// Module BTF parsed, prototype pinned, BTF object fd open:
    /// the loader attaches `fentry/<symbol>` with this id + obj fd.
    Ready {
        /// Global BTF FUNC id (split-image address).
        func_id: u32,
        /// BTF object fd (`attach_btf_obj_fd` at load): the module's,
        /// or the kernel's own for a built-in provider.
        obj_fd: OwnedFd,
    },
    /// No module BTF file and no such function in the kernel image
    /// (module not loaded or built without BTF): quiet skip — the sensor runs submit/return-only and
    /// the point records `Missing`, never a refusal.
    Absent,
    /// Module present but unusable (unreadable/ unparseable BTF,
    /// missing symbol, drifted prototype, rival def, or no BTF
    /// object): loud — the point records `Unsupported` with this
    /// detail, and bring-up continues without the site.
    Refused {
        /// Why the site refused (static-shaped, no BTF bytes).
        detail: String,
    },
}

/// Resolve the manifest's OPTIONAL callback sites (P4): per-site
/// outcomes, never fail-closed across sites (a refused callback
/// must not gate the sensor — only its own point records it).
/// Unprivileged reads (sysfs BTF) + one privileged step (the BTF
/// object fd, opened during bring-up): an `Err` here means the
/// SHARED base (vmlinux BTF) is unreadable — the required resolve
/// trips on that first in practice, so this `Err` is a diagnosed
/// race, never a silent skip.
pub fn resolve_callback_sites() -> Result<
    Vec<(
        crate::kcrypto_lifecycle::profile::CallbackSite,
        CallbackSiteOutcome,
    )>,
    BtfError,
> {
    use crate::kcrypto_lifecycle::profile::{CallbackShape, LifecycleProfile, manifest};
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let base = Btf::parse(bytes)?;
    let sreq_entry = base.find_struct("skcipher_request")?;
    let table = manifest(LifecycleProfile::RequestLifecycle);
    let mut out = Vec::with_capacity(table.callbacks.len());
    for site in table.callbacks {
        let path = format!("{MODULE_BTF_DIR}/{}", site.module);
        // The proven FUNC id and the name of the BTF object holding it.
        let found = match std::fs::read(&path) {
            Ok(bytes) => Btf::parse(&bytes).and_then(|module| {
                let split = SplitBtf::new(&base, &module);
                match site.shape {
                    CallbackShape::Cryptd => split.cryptd_proto_id(site.symbol, sreq_entry),
                    CallbackShape::FixtureOp => split.kxc_proto_id(site.symbol),
                }
                .map(|id| Some((id, site.module)))
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                built_in_callback(&base, site, sreq_entry).map(|id| id.map(|id| (id, "vmlinux")))
            }
            Err(err) => Err(BtfError::Io {
                detail: format!("{path}: {err}"),
            }),
        };
        let outcome = match found {
            Ok(None) => CallbackSiteOutcome::Absent,
            Ok(Some((func_id, object))) => match find_module_btf(object) {
                Ok(Some(obj_fd)) => CallbackSiteOutcome::Ready { func_id, obj_fd },
                Ok(None) => CallbackSiteOutcome::Refused {
                    detail: format!("BTF file present but no BTF object named '{object}'"),
                },
                Err(errno) => CallbackSiteOutcome::Refused {
                    detail: format!("BTF object discovery errno {errno}"),
                },
            },
            Err(err) => CallbackSiteOutcome::Refused {
                detail: err.to_string(),
            },
        };
        out.push((*site, outcome));
    }
    Ok(out)
}

/// The site's FUNC id in the kernel image, for a provider that is built
/// in (`CONFIG_CRYPTO_CRYPTD=y`) and so has no module BTF. `None`: the
/// kernel has no such function, so its module is not loaded.
pub(crate) fn built_in_callback(
    base: &Btf<'_>,
    site: &crate::kcrypto_lifecycle::profile::CallbackSite,
    sreq_entry: u32,
) -> Result<Option<u32>, BtfError> {
    use crate::kcrypto_lifecycle::profile::CallbackShape;
    match (site.shape, base.func_id(site.symbol)?) {
        (CallbackShape::Cryptd, Some(id)) => SplitBtf::new(base, base)
            .cryptd_shape(id, site.symbol, sreq_entry)
            .map(Some),
        // The test fixture exists only as a module.
        (CallbackShape::FixtureOp, _) | (_, None) => Ok(None),
    }
}

/// BTF object discovery (P4, privileged): iterate kernel BTF objects
/// and open the one whose kernel name is `module` (`vmlinux` for
/// the base image, the module name for module BTF). `Ok(None)` when
/// no object carries the name (raced unload, or a BTF file without
/// a live object — the caller refuses loud, never attaches blind).
/// Bounded (refuses past the cap instead of looping forever);
/// `ENOENT` mid-walk is a raced unload (skip, not evidence).
pub fn find_module_btf(module: &str) -> Result<Option<OwnedFd>, i32> {
    let mut name_buf = [0u8; 128];
    find_btf_where(|fd| {
        crate::probe::bpf_sys::btf_kernel_name(fd.as_raw_fd(), &mut name_buf)
            .map(|name| name.as_deref() == Some(module))
    })
}

/// One bounded walk; match attributes of the held object, not a path which
/// could resolve to a different generation. Existing lifecycle callers retain
/// their original predicate; the fixed count domain requires kernel-owned BTF.
pub(crate) fn find_btf_where(
    mut matches: impl FnMut(&OwnedFd) -> Result<bool, i32>,
) -> Result<Option<OwnedFd>, i32> {
    use crate::probe::bpf_sys::{btf_get_fd_by_id, btf_get_next_id};
    const CAP: u32 = 65_536;
    let mut id = 0u32;
    let mut seen = 0u32;
    loop {
        let Some(next) = btf_get_next_id(id)? else {
            return Ok(None);
        };
        id = next;
        seen += 1;
        if seen > CAP {
            return Err(libc::ELOOP);
        }
        let fd = match btf_get_fd_by_id(next) {
            Ok(fd) => fd,
            Err(libc::ENOENT) => continue,
            Err(errno) => return Err(errno),
        };
        let qualified = match matches(&fd) {
            Ok(qualified) => qualified,
            // Raced unload (the fd's object vanished) — skip it.
            Err(libc::ENOENT) => continue,
            Err(errno) => return Err(errno),
        };
        if qualified {
            return Ok(Some(fd));
        }
    }
}

/// Resolve the fixture `op->req` chase (P4 arm input): the
/// `kxc_op.req` member byte offset plus the T08-`refcnt_present`
/// -style presence word. Absent module BTF reads `(0, false)` —
/// the honest fixture-absent verdict (the fixture program gates on
/// it and the loader cannot attach it either). Present
/// module BTF with an unresolvable member (missing struct/member,
/// non-pointer, wrong pointee, rival def) FAILS the arm —
/// absence is quiet, unreadability is loud (fail-closed twin
/// drift: a zeroed guess would mis-chase).
pub fn resolve_fixture_op_req() -> Result<(u32, bool), BtfError> {
    let bytes = vmlinux_btf_bytes().map_err(|detail| BtfError::Io { detail })?;
    let base = Btf::parse(bytes)?;
    let path = format!("{MODULE_BTF_DIR}/kcrypto_fixture");
    let module_bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, false)),
        Err(err) => {
            return Err(BtfError::Io {
                detail: format!("{path}: {err}"),
            });
        }
    };
    let module = Btf::parse(&module_bytes)?;
    let split = SplitBtf::new(&base, &module);
    let sk_entry = base.find_struct("skcipher_request")?;
    split.kxc_op_req(sk_entry).map(|off| (off, true))
}

/// C3 first-member links: struct/member pairs the BPF reads at
/// literal offset 0 (verified first members on the K1 host BTF; C
/// guarantees no padding before the initial member, so only a struct
/// reorder can move them — which fails closed below). The retired fifth
/// link (`crypto_shash.base`, @8 on 6.12) is CONFIG-resolved instead
/// ([`AggregateOffsets::shash_base`]).
pub const FIRST_MEMBER_LINKS: &[(&str, &str)] = &[
    ("aead_request", "base"),
    ("ahash_request", "base"),
    ("shash_desc", "tfm"),
    ("skcipher_request", "cryptlen"),
];

/// Fixture-only whole-map offset resolution (tier-1 round-9
/// MINOR: the public whole-map resolver was removed; the layout
/// fixtures still pin this shape).
#[cfg(test)]
fn resolve_aggregate_offsets_from(bytes: &[u8]) -> Result<AggregateOffsets, BtfError> {
    let btf = Btf::parse(bytes)?;
    aggregate_offsets_from_btf(&btf)
}

/// Family entries bound so far (options: a family binds its
/// request entry on the shared-bind path or its own leg — an
/// unneeded family's entry stays `None` and is never read).
#[derive(Default)]
struct FamilyEntries {
    sreq: Option<u32>,
    adreq: Option<u32>,
    ahreq: Option<u32>,
    shash: Option<u32>,
    desc: Option<u32>,
}

/// Aggregate resolution over an already-parsed image (H1(a) combo core).
///
/// R3-M1: shape-proving, not offset-only (the lifecycle resolver's
/// discipline, extended to the KCFG the api-returns BPF reads).
/// Every field proves the shape its BPF read needs: chase links
/// prove pointer targets and embedded layouts with bound roots
/// (rival-def refusal), scalars prove exact 4-byte counter width,
/// and the two name arrays prove extents covering the BPF's 128B
/// copies (measured 128/128 on 5.14/6.12/7.3/7.4 — but the proof
/// measures per kernel and accepts a 64/64 floor, never assumes).
///
/// Fail-closed legacy: full family need, and the first darken's
/// error re-raises (same consultation order as the historical
/// walk, so the first defect still wins — except in one
/// multi-defect corner, tier-1 MN-4: when an early family bind
/// darkens and a later family's bind succeeds, the retrying walk
/// proves the shared tail through that later bind, so a tail
/// failure wins where the historical walk stopped at the earlier
/// bind error. Single-defect identity is unchanged; the corner
/// needs two simultaneous BTF defects, and the wrapper's only
/// caller is [`resolve_aggregate_offsets_from`], kept for the
/// layout fixtures only — scoped bring-up (which reports darkens
/// on the `Ok` path) supersedes it).
/// Fixture-only (tier-1 round-9 MINOR).
#[cfg(test)]
fn aggregate_offsets_from_btf(btf: &Btf) -> Result<AggregateOffsets, BtfError> {
    let (off, darkened) = aggregate_offsets_from_btf_for(btf, FamilyNeed::ALL)?;
    if let Some(first) = darkened.first() {
        return Err(first.error.clone());
    }
    Ok(off)
}

/// Family-scoped aggregate resolution (D4.1): offsets resolve
/// only for needed families (≥1 validated hook); a needed
/// family whose layout fails darkens (recorded reason, zeroed
/// KCFG words — unread, since bring-up strips its hooks)
/// instead of refusing the session. Shared chase roots bind
/// through the first needed family (consultation order); the
/// shared tail (tfm→alg→names→task) stays fail-closed — every
/// lit leg needs it. `Err` only when shared fails: even an
/// all-darkened bind set resolves (direct `crypto_tfm` bind,
/// alloc-only session) with the darkens reported.
/// Full-need walks keep the historical member order exactly,
/// so legacy precedence tests pin through the wrapper above.
fn aggregate_offsets_from_btf_for(
    btf: &Btf,
    need: FamilyNeed,
) -> Result<(AggregateOffsets, Vec<FamilyDarken>), BtfError> {
    // Single-definition threading (T07-R3-09, as in the lifecycle
    // resolver): each entry binds ONCE; every chain through the
    // name must land on that SAME id. Binds interleave with member
    // proofs in consultation order (struct touch order matches the
    // pre-shape member order), so multi-defect error precedence is
    // unchanged — with one exception (tier-1 MN-4): a recorded
    // Phase A darken loses to a later Phase B tail failure (the
    // tail proves through the retrying family's bind and its `?`
    // discards the recorded darken). The first defect in
    // consultation order wins everywhere else.
    let mut darkened: Vec<FamilyDarken> = Vec::new();
    let mut entries = FamilyEntries::default();
    // Family KCFG words (darkened families keep zeros — unread,
    // since bring-up strips their hooks — never partial proofs).
    let mut sk_req_base = 0u32;
    let mut aead_cryptlen_off = 0u32;
    let mut ahash_nbytes_off = 0u32;
    let mut shash_base = 0u32;
    // Phase A — shared bind through the first needed family (a
    // failed bind darkens that family and retries the next; the
    // darkened binder's hooks are already stripped by the time
    // any leg attaches, so its half-proven words stay unread).
    let mut areq_entry: Option<u32> = None;
    let mut tfm_entry: Option<u32> = None;
    let mut bound: Option<CoreFamily> = None;
    for family in need.bind_order() {
        let attempt: Result<(), BtfError> = (|| {
            match family {
                // Request→async→tfm→alg chase roots (the BPF adds
                // these offsets then dereferences — the target
                // proves the pointee).
                CoreFamily::SkCipher => {
                    let sreq = btf.find_struct("skcipher_request")?;
                    let (base, areq_id) = btf.member_embedded_target_in(
                        sreq,
                        "skcipher_request",
                        "base",
                        "crypto_async_request",
                    )?;
                    let areq = btf.find_struct("crypto_async_request")?;
                    require_proto_root(
                        "crypto_async_request",
                        areq,
                        areq_id,
                        "skcipher_request.base",
                    )?;
                    entries.sreq = Some(sreq);
                    sk_req_base = base;
                    areq_entry = Some(areq);
                    Ok(())
                }
                CoreFamily::Aead => {
                    let adreq = btf.find_struct("aead_request")?;
                    let (_, areq_id) = btf.member_embedded_target_in(
                        adreq,
                        "aead_request",
                        "base",
                        "crypto_async_request",
                    )?;
                    let areq = btf.find_struct("crypto_async_request")?;
                    require_proto_root("crypto_async_request", areq, areq_id, "aead_request.base")?;
                    entries.adreq = Some(adreq);
                    areq_entry = Some(areq);
                    Ok(())
                }
                CoreFamily::Ahash => {
                    let ahreq = btf.find_struct("ahash_request")?;
                    let (_, areq_id) = btf.member_embedded_target_in(
                        ahreq,
                        "ahash_request",
                        "base",
                        "crypto_async_request",
                    )?;
                    let areq = btf.find_struct("crypto_async_request")?;
                    require_proto_root(
                        "crypto_async_request",
                        areq,
                        areq_id,
                        "ahash_request.base",
                    )?;
                    entries.ahreq = Some(ahreq);
                    areq_entry = Some(areq);
                    Ok(())
                }
                CoreFamily::Shash => {
                    // No async leg: shash legs chase
                    // desc.tfm→shash→base→tfm→alg, so the bind
                    // lands tfm directly (the desc→shash link
                    // proves in the C3 turn, as before).
                    let shash = btf.find_struct("crypto_shash")?;
                    let (base, tfm_id) =
                        btf.member_embedded_target_in(shash, "crypto_shash", "base", "crypto_tfm")?;
                    let tfm = btf.find_struct("crypto_tfm")?;
                    require_proto_root("crypto_tfm", tfm, tfm_id, "crypto_shash.base")?;
                    entries.shash = Some(shash);
                    shash_base = base;
                    tfm_entry = Some(tfm);
                    Ok(())
                }
            }
        })();
        match attempt {
            Ok(()) => {
                bound = Some(family);
                break;
            }
            // A failed bind — including a rival-def disagreement
            // with the canonical shared root — darkens only this
            // family (tier-1 round-13 ruling on the contested
            // shared-type finding): every OTHER lit family is
            // re-verified against the measured roots (Phase C
            // shash leg vs `tfm`, Phase D aead/ahash turns vs
            // `areq_entry`), so no lit family ever consumes a root
            // its own refs contradict; the darkened family's hooks
            // are stripped and its legs never attach. Refusing the
            // session here would trade degraded capture for
            // tripwire conservatism with no soundness gain.
            Err(err) => darkened.push(FamilyDarken {
                family,
                reason: format!("shared bind unproven: {err}"),
                error: err,
            }),
        }
    }
    // Phase B — shared tail (fail-closed: every lit leg chases
    // tfm→alg→names and classifies ctx, so a shared defect
    // refuses the session — never a half-chased KCFG).
    let mut async_tfm = 0u32;
    if let Some(family) = bound {
        if family != CoreFamily::Shash {
            // Sk/Aead/Ahash binds landed areq; the shash bind
            // landed tfm directly (no async leg — zero stays).
            let areq = areq_entry.expect("bind landed areq");
            let (tfm_off, areq_tfm_id) =
                btf.member_ptr_target_in(areq, "crypto_async_request", "tfm", "crypto_tfm")?;
            async_tfm = tfm_off;
            let tfm = btf.find_struct("crypto_tfm")?;
            require_proto_root("crypto_tfm", tfm, areq_tfm_id, "crypto_async_request.tfm")?;
            tfm_entry = Some(tfm);
        }
    } else {
        // No usable family bind — either no op family needs offsets
        // (alloc/destroy/akcipher-only session) or every needed bind
        // failed and darkened (tier-1 MAJOR: validated non-family
        // hooks stay usable, so the session proceeds alloc-only and
        // detect succeeds with >=1 validated hook). tfm→alg binds
        // directly; the shared tail below still proves names + task
        // fail-closed, and the darkens ride the Ok return (the
        // wrapper strips their hooks and reports them).
        tfm_entry = Some(btf.find_struct("crypto_tfm")?);
    }
    let tfm = tfm_entry.expect("bind landed tfm");
    let (tfm_alg, tfm_alg_id) =
        btf.member_ptr_target_in(tfm, "crypto_tfm", "__crt_alg", "crypto_alg")?;
    let alg_entry = btf.find_struct("crypto_alg")?;
    require_proto_root("crypto_alg", alg_entry, tfm_alg_id, "crypto_tfm.__crt_alg")?;
    // Name windows: the BPF copies at most the resolved extent
    // at each offset (`read_name` with the `alg_name_len`/
    // `alg_drv_len` bounds — R5-M1: the copy window never crosses
    // the field, so bytes past the bound stay unread, not merely
    // zeroed after the fact; the frozen 128B KAGG lanes stay
    // zero-padded past the copy) and scans each copy only to the
    // same bound (R4-M1 backstop). Each array holds at least one
    // historical extent (64); the driver array starts where the
    // name array ends (consecutive char arrays admit no padding —
    // an overlap would mislabel `cra_name` tail bytes as driver
    // bytes); and the combined extent covers the 128B alg lane
    // (exact on 64/64 kernels, slack on 128/128 ones). The bounded
    // driver read must sit inside `crypto_alg` (R6-m1: the exact
    // copy window, not the historical fixed 128B).
    //
    // R4-m2: the name floor check runs IMMEDIATELY after the name
    // lookup (before the driver lookup) — consultation order says
    // a `cra_name` defect wins over a later driver defect, and a
    // shared lookup-then-check block would report the driver's.
    let (alg_name, name_len) = btf.member_array_len_in(alg_entry, "crypto_alg", "cra_name")?;
    if name_len < 64 {
        return Err(BtfError::BadBtf {
            reason: format!("crypto_alg.cra_name holds {name_len} bytes, fewer than 64"),
        });
    }
    let (alg_drv, drv_len) = btf.member_array_len_in(alg_entry, "crypto_alg", "cra_driver_name")?;
    if drv_len < 64 {
        return Err(BtfError::BadBtf {
            reason: format!("crypto_alg.cra_driver_name holds {drv_len} bytes, fewer than 64"),
        });
    }
    if alg_drv as u64 != alg_name as u64 + name_len as u64 {
        return Err(BtfError::BadBtf {
            reason: format!(
                "crypto_alg.cra_driver_name at {alg_drv}, want adjacency at {}",
                alg_name as u64 + name_len as u64
            ),
        });
    }
    // The 64/64 floors above plus adjacency already imply 128B
    // alg-lane coverage (name_len + drv_len >= 128 with no gap),
    // so no separate check: it could never fire.
    // R6-m1: the containment width is the ACTUAL bounded driver
    // read (`min` with the 128B lane, mirroring `read_name`) — the
    // historical fixed 128B width refused layouts the bounded copy
    // never escapes. (Name-side containment still follows
    // transitively: adjacency pins the driver at `name + name_len`,
    // so the driver window inside the parent keeps the name field
    // inside too.)
    btf.check_contained_in(alg_entry, "crypto_alg", alg_drv, drv_len.min(128))?;
    // Scalars the BPF reads with `read_u32` (exact 4-byte counter
    // width — a narrowed/shifted/wider value misreads).
    let task_entry = btf.find_struct("task_struct")?;
    let task_flags = btf.member_counter_in(task_entry, "task_struct", "flags")?;
    // Phase C — per-family legs (a needed family's layout
    // failure darkens that family — recorded reason, zeroed
    // words — instead of refusing the session; unneeded
    // families skip silently). Skcipher has no leg: its only
    // family word (`sk_req_base`) resolves on the bind path —
    // a needed skcipher either bound (resolved) or darkened.
    // Order keeps the historical relative order (aead, ahash,
    // shash after the sk bind), so full-need precedence is
    // unchanged.
    if need.aead && !is_darkened(&darkened, CoreFamily::Aead) {
        let leg: Result<u32, BtfError> = (|| {
            let adreq = match entries.adreq {
                Some(id) => id,
                None => {
                    let id = btf.find_struct("aead_request")?;
                    entries.adreq = Some(id);
                    id
                }
            };
            btf.member_counter_in(adreq, "aead_request", "cryptlen")
        })();
        match leg {
            Ok(off) => aead_cryptlen_off = off,
            Err(err) => darkened.push(FamilyDarken {
                family: CoreFamily::Aead,
                reason: format!("aead offsets unproven: {err}"),
                error: err,
            }),
        }
    }
    if need.ahash && !is_darkened(&darkened, CoreFamily::Ahash) {
        let leg: Result<u32, BtfError> = (|| {
            let ahreq = match entries.ahreq {
                Some(id) => id,
                None => {
                    let id = btf.find_struct("ahash_request")?;
                    entries.ahreq = Some(id);
                    id
                }
            };
            btf.member_counter_in(ahreq, "ahash_request", "nbytes")
        })();
        match leg {
            Ok(off) => ahash_nbytes_off = off,
            Err(err) => darkened.push(FamilyDarken {
                family: CoreFamily::Ahash,
                reason: format!("ahash offsets unproven: {err}"),
                error: err,
            }),
        }
    }
    if need.shash && !is_darkened(&darkened, CoreFamily::Shash) && bound != Some(CoreFamily::Shash)
    {
        // Shash frontend base (the BPF adds this to
        // `shash_desc.tfm` before the tfm→alg chase).
        let leg: Result<u32, BtfError> = (|| {
            let shash = match entries.shash {
                Some(id) => id,
                None => {
                    let id = btf.find_struct("crypto_shash")?;
                    entries.shash = Some(id);
                    id
                }
            };
            let (base, tfm_id) =
                btf.member_embedded_target_in(shash, "crypto_shash", "base", "crypto_tfm")?;
            require_proto_root("crypto_tfm", tfm, tfm_id, "crypto_shash.base")?;
            Ok(base)
        })();
        match leg {
            Ok(base) => shash_base = base,
            Err(err) => darkened.push(FamilyDarken {
                family: CoreFamily::Shash,
                reason: format!("shash offsets unproven: {err}"),
                error: err,
            }),
        }
    }
    // No akcipher frontend link here (tier-2 MAJOR#2): only the
    // two akcipher route fexits consume it, so its proof gates
    // those hooks in route scope (`akcipher_base_from_btf`) —
    // a broken akcipher layout must not refuse the session.
    // No `crypto_type.tfmsize` here (tier-2 C2): its only
    // consumer is optional alloc enrichment, so it resolves
    // fail-soft in the K5 params group (a third `params_ok` leg) —
    // an unproven layout must not refuse the session.
    // C3 first-member links: literal offset 0 (the BPF hardcodes 0)
    // AND the member shape the BPF reads there (R3-M1: offset-only
    // would admit a same-named stranger at 0). The offset gate runs
    // FIRST so a moved link still reports `FirstMemberMoved` (not a
    // shape/containment refusal for the displaced member).
    // Phase D — per lit family (table order): an unneeded or
    // darkened family's link skips; a lit link failure darkens
    // the family (recorded reason, zeroed words) instead of
    // refusing the session.
    for (type_name, member) in FIRST_MEMBER_LINKS {
        let mapped = match (*type_name, *member) {
            ("aead_request", "base") => Some((CoreFamily::Aead, need.aead)),
            ("ahash_request", "base") => Some((CoreFamily::Ahash, need.ahash)),
            ("shash_desc", "tfm") => Some((CoreFamily::Shash, need.shash)),
            ("skcipher_request", "cryptlen") => Some((CoreFamily::SkCipher, need.sk)),
            // Defensive: the table is fixed, but an unmapped future
            // link still proves its offset below (C3: the BPF
            // hardcodes 0) and refuses fail-closed on a move — it
            // darkens nothing, having no family.
            _ => None,
        };
        if let Some((family, needed)) = mapped
            && (!needed || is_darkened(&darkened, family))
        {
            continue;
        }
        let link: Result<(), BtfError> = (|| {
            let offset = btf.member_offset(type_name, member)?;
            if offset != 0 {
                return Err(BtfError::FirstMemberMoved {
                    type_name: (*type_name).to_owned(),
                    member: (*member).to_owned(),
                    offset,
                });
            }
            match (*type_name, *member) {
                ("aead_request", "base") => {
                    let adreq = entries.adreq.expect("lit aead bound its entry");
                    let areq = areq_entry.expect("lit aead shares the async bind");
                    let (_off, id) = btf.member_embedded_target_in(
                        adreq,
                        "aead_request",
                        "base",
                        "crypto_async_request",
                    )?;
                    require_proto_root("crypto_async_request", areq, id, "aead_request.base")?;
                    Ok(())
                }
                ("ahash_request", "base") => {
                    let ahreq = entries.ahreq.expect("lit ahash bound its entry");
                    let areq = areq_entry.expect("lit ahash shares the async bind");
                    let (_off, id) = btf.member_embedded_target_in(
                        ahreq,
                        "ahash_request",
                        "base",
                        "crypto_async_request",
                    )?;
                    require_proto_root("crypto_async_request", areq, id, "ahash_request.base")?;
                    Ok(())
                }
                ("shash_desc", "tfm") => {
                    // Bound HERE (not hoisted): pre-shape code first
                    // touches `shash_desc` at C3 turn 3, so a hoisted
                    // bind would let desc-missing beat an aead/ahash
                    // defect that consultation order says wins.
                    let desc = btf.find_struct("shash_desc")?;
                    entries.desc = Some(desc);
                    let shash = entries.shash.expect("lit shash bound its entry");
                    let (_off, id) =
                        btf.member_ptr_target_in(desc, "shash_desc", "tfm", "crypto_shash")?;
                    require_proto_root("crypto_shash", shash, id, "shash_desc.tfm")?;
                    Ok(())
                }
                ("skcipher_request", "cryptlen") => {
                    // A lit skcipher always bound (tried first among
                    // needed — success binds, failure darkens).
                    let sreq = entries.sreq.expect("lit skcipher bound its entry");
                    btf.member_counter_in(sreq, "skcipher_request", "cryptlen")?;
                    Ok(())
                }
                _ => Ok(()),
            }
        })();
        if let Err(err) = link {
            let Some((family, _)) = mapped else {
                // Unmapped future link: the historical offset-only
                // gate — a move refuses, nothing to darken.
                return Err(err);
            };
            let reason = format!(
                "{} link {}.{} unproven: {err}",
                family.display(),
                type_name,
                member
            );
            match family {
                CoreFamily::SkCipher => sk_req_base = 0,
                CoreFamily::Aead => aead_cryptlen_off = 0,
                CoreFamily::Ahash => ahash_nbytes_off = 0,
                CoreFamily::Shash => shash_base = 0,
            }
            darkened.push(FamilyDarken {
                family,
                reason,
                error: err,
            });
        }
    }
    let out = AggregateOffsets {
        sk_req_base,
        async_tfm,
        tfm_alg,
        alg_name,
        alg_drv,
        alg_name_len: name_len,
        alg_drv_len: drv_len,
        task_flags,
        aead_cryptlen_off,
        ahash_nbytes_off,
        shash_base,
    };
    Ok((out, darkened))
}

/// Lifecycle resolution over an explicit BTF image (fixture seam;
/// the vmlinux path above delegates after reading the bytes).
fn resolve_lifecycle_offsets_from(bytes: &[u8]) -> Result<LifecycleOffsets, BtfError> {
    let btf = Btf::parse(bytes)?;
    lifecycle_offsets_from_btf(&btf)
}

/// Name-array extent the lifecycle BPF copy trusts (T07.2 wire
/// bound: 63 bytes + NUL — the resolver proves the member holds at
/// least this many bytes before the chase copies into it).
const LIFECYCLE_NAME_BOUND: u32 = 64;

/// Lifecycle resolution over an already-parsed image: shape-proving
/// (D3), not offset-only. Only the `refcnt` member is soft — its
/// ABSENCE resolves to always-final mode (7.2 dropped the field);
/// a present-but-misshapen `refcnt`, or any other gap, fails the
/// arm (fail closed: a half-proven chase mis-chases in BPF).
fn lifecycle_offsets_from_btf(btf: &Btf) -> Result<LifecycleOffsets, BtfError> {
    // T07-R3-09 single-definition threading: each entry name binds
    // ONCE (in the same consultation order as before, so missing-type
    // precedence is unchanged); every later consultation of the same
    // name resolves THROUGH the bound id, and every chained reference
    // must land on that SAME id — a chain linking a rival duplicate
    // def refuses instead of mixing offsets across defs.
    let tfm_entry = btf.find_struct("crypto_tfm")?;
    let alg_entry = btf.find_struct("crypto_alg")?;
    let sk_entry = btf.find_struct("crypto_skcipher")?;
    let sreq_entry = btf.find_struct("skcipher_request")?;
    let areq_entry = btf.find_struct("crypto_async_request")?;
    let aead_entry = btf.find_struct("crypto_aead")?;
    let adreq_entry = btf.find_struct("aead_request")?;
    let (tfm_alg, alg_id) =
        btf.member_ptr_target_in(tfm_entry, "crypto_tfm", "__crt_alg", "crypto_alg")?;
    if alg_id != alg_entry {
        return Err(BtfError::IncompatibleDefinitions {
            type_name: "crypto_alg".to_owned(),
            entry_id: alg_entry,
            linked_id: alg_id,
            via: "crypto_tfm.__crt_alg".to_owned(),
        });
    }
    let alg_drv = btf.member_bytes_in(
        alg_entry,
        "crypto_alg",
        "cra_driver_name",
        LIFECYCLE_NAME_BOUND,
    )?;
    // v8 algorithm word (hard like `alg_drv`): `cra_name` is a
    // fundamental `crypto_alg` member — absence refuses the arm.
    let alg_name =
        btf.member_bytes_in(alg_entry, "crypto_alg", "cra_name", LIFECYCLE_NAME_BOUND)?;
    // v8 entry-context group (soft, K5 precedent): `flags` proves
    // exact 4-byte width, `group_leader` proves its pointer target
    // is THE `task_struct` root, `start_time` proves by offset
    // (the K5 ctx-v1 precedent). Any leg missing zeroes the group
    // (`entry_present` false) — the op programs then never fill
    // pair words (pairing stays honestly unknown, arm proceeds).
    let task_entry = btf.find_struct("task_struct").ok();
    let entry_flags =
        task_entry.and_then(|e| btf.member_counter_in(e, "task_struct", "flags").ok());
    let entry_leader = task_entry.and_then(|e| {
        btf.member_ptr_target_in(e, "task_struct", "group_leader", "task_struct")
            .ok()
            .filter(|(_, tgt)| *tgt == e)
            .map(|(off, _)| off)
    });
    let entry_start = btf.member_offset("task_struct", "start_time").ok();
    let (entry_present, (task_flags, task_group_leader, task_start_time)) =
        match (entry_flags, entry_leader, entry_start) {
            (Some(f), Some(g), Some(s)) => (true, (f, g, s)),
            _ => (false, (0, 0, 0)),
        };
    let (sk_base, sk_tfm_id) =
        btf.member_embedded_target_in(sk_entry, "crypto_skcipher", "base", "crypto_tfm")?;
    if sk_tfm_id != tfm_entry {
        return Err(BtfError::IncompatibleDefinitions {
            type_name: "crypto_tfm".to_owned(),
            entry_id: tfm_entry,
            linked_id: sk_tfm_id,
            via: "crypto_skcipher.base".to_owned(),
        });
    }
    let (req_base, req_areq_id) = btf.member_embedded_target_in(
        sreq_entry,
        "skcipher_request",
        "base",
        "crypto_async_request",
    )?;
    if req_areq_id != areq_entry {
        return Err(BtfError::IncompatibleDefinitions {
            type_name: "crypto_async_request".to_owned(),
            entry_id: areq_entry,
            linked_id: req_areq_id,
            via: "skcipher_request.base".to_owned(),
        });
    }
    let (req_tfm, req_tfm_id) =
        btf.member_ptr_target_in(areq_entry, "crypto_async_request", "tfm", "crypto_tfm")?;
    if req_tfm_id != tfm_entry {
        return Err(BtfError::IncompatibleDefinitions {
            type_name: "crypto_tfm".to_owned(),
            entry_id: tfm_entry,
            linked_id: req_tfm_id,
            via: "crypto_async_request.tfm".to_owned(),
        });
    }
    // P3 entry-side scalars (hard members — a missing/misshapen
    // length or flags word refuses the arm, never zero-chases):
    // `member_counter_in`'s INT path proves exact 4-byte value
    // width, which is the whole proof a u32 scalar needs.
    let req_cryptlen = btf.member_counter_in(sreq_entry, "skcipher_request", "cryptlen")?;
    let req_flags = btf.member_counter_in(areq_entry, "crypto_async_request", "flags")?;
    // P5 AEAD entry-side words (hard members, same shape proof):
    // the AEAD request→base link proves its embedded struct AND its
    // bound root (rival-def refusal, like the skcipher link); the
    // AEAD frontend base proves its struct AND root; the three
    // scalars prove exact 4-byte width.
    let (aead_req_base, aead_areq_id) =
        btf.member_embedded_target_in(adreq_entry, "aead_request", "base", "crypto_async_request")?;
    if aead_areq_id != areq_entry {
        return Err(BtfError::IncompatibleDefinitions {
            type_name: "crypto_async_request".to_owned(),
            entry_id: areq_entry,
            linked_id: aead_areq_id,
            via: "aead_request.base".to_owned(),
        });
    }
    let (aead_base, aead_tfm_id) =
        btf.member_embedded_target_in(aead_entry, "crypto_aead", "base", "crypto_tfm")?;
    if aead_tfm_id != tfm_entry {
        return Err(BtfError::IncompatibleDefinitions {
            type_name: "crypto_tfm".to_owned(),
            entry_id: tfm_entry,
            linked_id: aead_tfm_id,
            via: "crypto_aead.base".to_owned(),
        });
    }
    let aead_req_cryptlen = btf.member_counter_in(adreq_entry, "aead_request", "cryptlen")?;
    let aead_req_assoclen = btf.member_counter_in(adreq_entry, "aead_request", "assoclen")?;
    let aead_authsize = btf.member_counter_in(aead_entry, "crypto_aead", "authsize")?;
    // P1 allocation-time flags word (soft like refcnt: absence
    // resolves to layout-unavailable evidence, never a refusal;
    // present-but-misshapen refuses — a lying type would snapshot
    // unrelated storage as flags).
    let (tfm_flags_off, tfm_flags_present) =
        match btf.member_counter_in(tfm_entry, "crypto_tfm", "crt_flags") {
            Ok(off) => (off, true),
            Err(BtfError::MissingMember { .. } | BtfError::MissingType { .. }) => (0, false),
            Err(other) => return Err(other),
        };
    let (refcnt_off, refcnt_present) =
        match btf.member_counter_in(tfm_entry, "crypto_tfm", "refcnt") {
            Ok(off) => (off, true),
            // Soft absence: the whole TYPE missing means the BTF is too
            // old for the lifecycle sensor at all (the hard members
            // above already proved `crypto_tfm` exists, so a missing
            // TYPE here is unreachable — but match it soft anyway: it
            // can only mean "no refcount to read", never "sensor-safe").
            Err(BtfError::MissingMember { .. } | BtfError::MissingType { .. }) => (0, false),
            Err(other) => return Err(other),
        };
    Ok(LifecycleOffsets {
        tfm_alg,
        alg_drv,
        sk_base,
        req_base,
        req_tfm,
        req_cryptlen,
        req_flags,
        refcnt_off,
        refcnt_present,
        aead_req_base,
        aead_req_cryptlen,
        aead_req_assoclen,
        aead_base,
        aead_authsize,
        tfm_flags_off,
        tfm_flags_present,
        alg_name,
        task_flags,
        pf_kthread: PF_KTHREAD,
        task_group_leader,
        task_start_time,
        entry_present,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btf::{
        BTF_MAGIC, BTF_VERSION, Btf, KIND_ARRAY, KIND_FUNC, KIND_FUNC_PROTO, KIND_INT, KIND_PTR,
        KIND_STRUCT,
    };

    #[test]
    fn bringup_errno_prefers_carried_errno_else_eio() {
        // 1B-M7: errno plumbing lives here — carried errnos surface,
        // errno-less stages fall back to EIO (documented precedent).
        let carried = [
            ConfiguredError::Load(LoaderError::MapFailed {
                stage: "m".to_owned(),
                errno: 13,
            }),
            ConfiguredError::Load(LoaderError::LoadFailed {
                stage: "l".to_owned(),
                errno: 22,
                log: String::new(),
            }),
            ConfiguredError::Configure(MapOpsError::LookupFailed {
                stage: "k".to_owned(),
                errno: 2,
            }),
            ConfiguredError::Configure(MapOpsError::UpdateFailed {
                stage: "u".to_owned(),
                errno: 28,
            }),
        ];
        assert_eq!(
            carried
                .iter()
                .map(ConfiguredError::bringup_errno)
                .collect::<Vec<_>>(),
            vec![13, 22, 2, 28]
        );
        assert_eq!(
            ConfiguredError::AttachSetup {
                detail: "d".to_owned()
            }
            .bringup_errno(),
            libc::EIO
        );
    }

    /// Minimal synthetic BTF image builder (header + types + strtab).
    struct BtfBuild {
        strs: Vec<u8>,
        types: Vec<u8>,
    }

    impl BtfBuild {
        fn new() -> Self {
            Self {
                strs: vec![0],
                types: Vec::new(),
            }
        }

        fn str(&mut self, s: &str) -> u32 {
            let off = self.strs.len() as u32;
            self.strs.extend_from_slice(s.as_bytes());
            self.strs.push(0);
            off
        }

        fn word(&mut self, w: u32) {
            self.types.extend_from_slice(&w.to_le_bytes());
        }

        fn rec(&mut self, name: u32, kind: u8, vlen: u32, kind_flag: bool, size_ty: u32) {
            let flag = if kind_flag { 1u32 } else { 0 };
            self.word(name);
            self.word((u32::from(kind) << 24) | (vlen & 0xffff) | (flag << 31));
            self.word(size_ty);
        }

        fn member(&mut self, name: u32, ty: u32, bits: u32) {
            self.word(name);
            self.word(ty);
            self.word(bits);
        }

        /// INT type with explicit storage size + value encoding
        /// (bits/offset/encoding), for narrowed/shifted/malformed
        /// leaves. Ids stay positional, as in every fixture.
        fn int_enc(&mut self, name: &str, size: u32, bits: u32, offset: u32, encoding: u32) {
            let name_off = self.str(name);
            let data = (bits & 0xff) | ((offset & 0xff) << 16) | ((encoding & 0x0f) << 24);
            self.word(name_off);
            self.word(u32::from(KIND_INT) << 24);
            self.word(size);
            self.word(data);
        }

        fn finish(&self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&BTF_MAGIC.to_le_bytes());
            out.push(BTF_VERSION);
            out.push(0);
            out.extend_from_slice(&24u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
            out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
            out.extend_from_slice(&(self.strs.len() as u32).to_le_bytes());
            out.extend_from_slice(&self.types);
            out.extend_from_slice(&self.strs);
            out
        }
    }

    /// Synthetic image: FUNC `tfunc` (id 1), STRUCT `tstruct` (id 3)
    /// with `aaa`@0 and `bbb`@8, STRUCT `inner` (id 4) with `deep`@4,
    /// STRUCT `outer` (id 6) with `aaa`@0 + anonymous `inner`@4,
    /// STRUCT `bf` (id 7, kind-flagged) with `m1`@16.
    fn fixture() -> Vec<u8> {
        let mut b = BtfBuild::new();
        let o_func = b.str("tfunc");
        let o_struct = b.str("tstruct");
        let o_aaa = b.str("aaa");
        let o_bbb = b.str("bbb");
        let o_inner = b.str("inner");
        let o_deep = b.str("deep");
        let o_outer = b.str("outer");
        let o_bf = b.str("bf");
        let o_m1 = b.str("m1");
        // [1] FUNC tfunc -> [2], global linkage.
        b.rec(o_func, KIND_FUNC, 1, false, 2);
        // [2] FUNC_PROTO () -> [5].
        b.rec(0, KIND_FUNC_PROTO, 0, false, 5);
        // [3] STRUCT tstruct { aaa @0 bits, bbb @64 bits }.
        b.rec(o_struct, KIND_STRUCT, 2, false, 16);
        b.member(o_aaa, 5, 0);
        b.member(o_bbb, 5, 64);
        // [4] STRUCT inner { deep @32 bits }.
        b.rec(o_inner, KIND_STRUCT, 1, false, 8);
        b.member(o_deep, 5, 32);
        // [5] INT (member type).
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        // [6] STRUCT outer { aaa @0, <anon inner> @32 bits }.
        b.rec(o_outer, KIND_STRUCT, 2, false, 12);
        b.member(o_aaa, 5, 0);
        b.member(0, 4, 32);
        // [7] STRUCT bf, kind-flagged { m1: raw (0<<24)|128 bits }.
        b.rec(o_bf, KIND_STRUCT, 1, true, 24);
        b.member(o_m1, 5, 128);
        b.finish()
    }

    #[test]
    fn synthetic_ids_and_offsets_are_exact() {
        let bytes = fixture();
        let btf = Btf::parse(&bytes).expect("fixture must parse");
        assert_eq!(btf.func_id("tfunc").unwrap(), Some(1));
        assert_eq!(btf.func_id("nope").unwrap(), None);
        assert_eq!(btf.member_offset("tstruct", "aaa").unwrap(), 0);
        assert_eq!(btf.member_offset("tstruct", "bbb").unwrap(), 8);
        // Anonymous descent adds: outer.inner @4 + inner.deep @4.
        assert_eq!(btf.member_offset("outer", "deep").unwrap(), 8);
        // Kind-flagged bit offset: low 24 bits / 8.
        assert_eq!(btf.member_offset("bf", "m1").unwrap(), 16);
    }

    #[test]
    fn the_preempt_counter_is_found_without_btf_variables() {
        let symbols = |counter: &str| {
            format!("ffffffff826543c0 D __per_cpu_offset\n0000000000020000 A {counter}\n")
        };
        let found = |btf: &[u8], kallsyms: String| {
            preempt_count_of(&Btf::parse(btf).expect("BTF"), || kallsyms).expect("no error")
        };
        let at = |address| {
            Some(PreemptCount::Symbol {
                cpu_offsets: 0xffff_ffff_8265_43c0,
                address,
            })
        };
        assert_eq!(found(&fixture(), symbols("__preempt_count")), at(0x20000));
        // `pcpu_hot` has the counter somewhere inside.
        let mut shared = BtfBuild::new();
        let (name, member) = (shared.str("pcpu_hot"), shared.str("preempt_count"));
        shared.rec(name, KIND_STRUCT, 1, false, 64);
        shared.member(member, 2, 64);
        shared.rec(0, KIND_INT, 0, false, 4);
        shared.word(0x0100_0020);
        assert_eq!(found(&shared.finish(), symbols("pcpu_hot")), at(0x20008));
        // The kernel hides its addresses, or has no such counter.
        for kallsyms in ["", "0000000000000000 A __preempt_count\n"] {
            assert_eq!(found(&fixture(), kallsyms.to_owned()), None);
        }
        assert_eq!(found(&fixture(), symbols("other")), None);
    }

    #[test]
    fn synthetic_missing_is_typed() {
        let bytes = fixture();
        let btf = Btf::parse(&bytes).expect("fixture must parse");
        assert!(matches!(
            btf.member_offset("nosuch", "aaa"),
            Err(BtfError::MissingType { .. })
        ));
        assert!(matches!(
            btf.member_offset("tstruct", "nosuch"),
            Err(BtfError::MissingMember { .. })
        ));
        assert!(matches!(
            resolve_btf_ids_from(&bytes),
            Err(BtfError::MissingFunc { .. })
        ));
    }

    /// Minimal destroy-shape image (T07.3): [1] INT u32,
    /// [2] STRUCT `crypto_tfm`, [3] PTR→2, [4] STRUCT `other`,
    /// [5] PTR→4, [6] PTR→0 (`void *`), [7] FUNC_PROTO
    /// `(arg0, arg1) -> ret`, [8] FUNC `dstr`.
    fn destroy_fixture(ret: u32, arg0: u32, arg1: u32, nargs: u32) -> Vec<u8> {
        let mut b = BtfBuild::new();
        let o_int = b.str("u32");
        let o_tfm = b.str("crypto_tfm");
        let o_other = b.str("other");
        let o_dstr = b.str("dstr");
        b.rec(o_int, KIND_INT, 0, false, 4);
        b.word(0x0000_0020);
        b.rec(o_tfm, KIND_STRUCT, 0, false, 64);
        b.rec(0, KIND_PTR, 0, false, 2);
        b.rec(o_other, KIND_STRUCT, 0, false, 64);
        b.rec(0, KIND_PTR, 0, false, 4);
        b.rec(0, KIND_PTR, 0, false, 0);
        let params: Vec<u32> = if nargs == 2 {
            vec![arg0, arg1]
        } else {
            vec![arg0; nargs as usize]
        };
        b.rec(0, KIND_FUNC_PROTO, nargs, false, ret);
        for param in params {
            b.word(0);
            b.word(param);
        }
        b.rec(o_dstr, KIND_FUNC, 1, false, 7);
        b.finish()
    }

    #[test]
    fn destroy_wellformed_proto_resolves() {
        let bytes = destroy_fixture(0, 6, 3, 2);
        let btf = Btf::parse(&bytes).expect("fixture must parse");
        assert_eq!(btf.destroy_proto_id("dstr").expect("good destroy"), (8, 2));
    }

    #[test]
    fn destroy_misshapen_protos_refuse() {
        let bad = [
            // Non-void return: the exit run would read a status.
            (1, 6, 3, 2),
            // One arg: no tfm to read the refcount from.
            (0, 6, 3, 1),
            // INT mem: not a pointer at all.
            (0, 1, 3, 2),
            // INT tfm: the refcount read needs a pointer.
            (0, 6, 1, 2),
            // Tfm at the wrong struct: refcount from a stranger.
            (0, 6, 5, 2),
        ];
        for (ret, arg0, arg1, nargs) in bad {
            let bytes = destroy_fixture(ret, arg0, arg1, nargs);
            let btf = Btf::parse(&bytes).expect("fixture must parse");
            assert!(
                matches!(
                    btf.destroy_proto_id("dstr"),
                    Err(BtfError::BadPrototype { .. })
                ),
                "shape ({ret}, {arg0}, {arg1}, {nargs}) must refuse"
            );
        }
    }

    #[test]
    fn hostile_images_fail_closed() {
        // Empty / truncated / bad-magic / bad-version.
        assert!(matches!(Btf::parse(&[]), Err(BtfError::BadBtf { .. })));
        assert!(matches!(
            Btf::parse(&[0u8; 10]),
            Err(BtfError::BadBtf { .. })
        ));
        let mut bytes = fixture();
        bytes[0] = 0x00;
        assert!(matches!(Btf::parse(&bytes), Err(BtfError::BadBtf { .. })));
        let mut bytes = fixture();
        bytes[2] = 0x7f;
        assert!(matches!(Btf::parse(&bytes), Err(BtfError::BadBtf { .. })));
        // Ranges past the end.
        for at in [8usize, 12, 16, 20] {
            let mut bytes = fixture();
            bytes[at..at + 4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
            assert!(matches!(Btf::parse(&bytes), Err(BtfError::BadBtf { .. })));
        }
        // Empty string section.
        let mut bytes = fixture();
        bytes[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(Btf::parse(&bytes), Err(BtfError::BadBtf { .. })));
        // Unknown kind on the first record.
        let mut bytes = fixture();
        bytes[24 + 4..24 + 8].copy_from_slice(&((31u32) << 24).to_le_bytes());
        assert!(matches!(Btf::parse(&bytes), Err(BtfError::BadBtf { .. })));
        // Truncated image (cut mid-types).
        let bytes = fixture();
        assert!(matches!(
            Btf::parse(&bytes[..bytes.len() / 2]),
            Err(BtfError::BadBtf { .. })
        ));
    }

    #[test]
    fn misaligned_member_is_bad_btf() {
        // `bbb` at 7 bits: not byte-aligned, must fail closed (our 9
        // reads are all byte-aligned; a sub-byte offset is a wrong
        // assumption, never a guess). The ALIGNED sibling still
        // resolves: checks apply to the sought member only (K5:
        // `task_struct` bitfields must not break the parent chase).
        let mut bytes = fixture();
        // [3] aux starts at 24 (hdr) + 12 ([1]) + 12 ([2]) + 12 ([3] hdr).
        let m1_off_at = 24 + 12 + 12 + 12 + 12 + 8;
        bytes[m1_off_at..m1_off_at + 4].copy_from_slice(&7u32.to_le_bytes());
        let btf = Btf::parse(&bytes).expect("shape still parses");
        assert!(matches!(
            btf.member_offset("tstruct", "bbb"),
            Err(BtfError::BadBtf { .. })
        ));
        assert_eq!(btf.member_offset("tstruct", "aaa").unwrap(), 0);
    }

    /// Kind-flagged struct with a leading 1-bit field: `bf1` (width 1,
    /// bit 0) then `good` (width 0, bit 64 = byte 8).
    fn bitfield_fixture() -> Vec<u8> {
        let mut b = BtfBuild::new();
        let o_mixed = b.str("mixed");
        let o_bf1 = b.str("bf1");
        let o_good = b.str("good");
        // [1] INT (shared member type).
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        // [2] STRUCT mixed { bf1: 1-bit field, good @ byte 8 }.
        b.rec(o_mixed, KIND_STRUCT, 2, true, 16);
        b.member(o_bf1, 1, 1 << 24);
        b.member(o_good, 1, 64);
        b.finish()
    }

    #[test]
    fn sought_member_past_bitfield_resolves() {
        // The K5 `task_struct` shape: a bitfield BEFORE the sought
        // member skips (never fatal), and the sought member resolves.
        let bytes = bitfield_fixture();
        let btf = Btf::parse(&bytes).expect("fixture must parse");
        assert_eq!(btf.member_offset("mixed", "good").unwrap(), 8);
    }

    #[test]
    fn sought_bitfield_fails_closed() {
        // A bitfield has no byte offset to read: seeking one fails
        // closed (BTF spec: nonzero width in the high byte under the
        // kind flag), never a guessed byte read.
        let bytes = bitfield_fixture();
        let btf = Btf::parse(&bytes).expect("fixture must parse");
        assert!(matches!(
            btf.member_offset("mixed", "bf1"),
            Err(BtfError::BadBtf { .. })
        ));
    }

    #[test]
    fn pf_kthread_pins_cited_value() {
        // The value is verified against the installed kernel headers
        // (see the const docs); this pins it against accidental edits.
        assert_eq!(PF_KTHREAD, 0x0020_0000);
    }

    /// Synthetic crypto image: the 9 [`AggregateOffsets`] structs plus the
    /// 4 [`FIRST_MEMBER_LINKS`] members. `moved` relocates one member
    /// to byte 8 (fail-closed proof for C3 links; resolution proof for
    /// the CONFIG-resolved `crypto_shash.base`). `drop` omits one member
    /// entirely (missing-member fail-closed proof).
    fn crypto_fixture(moved: Option<(&str, &str)>) -> Vec<u8> {
        crypto_fixture_inner(moved.map(|(s, m)| (s, m, 8)), None, &[])
    }

    /// Typed aggregate fixture (R3-M1): the eleven aggregate structs
    /// with REAL member shapes (the resolver proves shapes now, so
    /// shared-INT typing no longer resolves). Ids in emission order:
    /// [1] INT u32, [2] INT char, [3] ARRAY char[64],
    /// [4] ARRAY char[64], [5] STRUCT `crypto_alg`,
    /// [6] PTR→alg, [7] STRUCT `crypto_tfm`, [8] PTR→tfm,
    /// [9] STRUCT `crypto_async_request`,
    /// [10] STRUCT `skcipher_request`, [11] STRUCT `crypto_shash`,
    /// [12] PTR→shash, [13] STRUCT `shash_desc`,
    /// [14] STRUCT `aead_request`, [15] STRUCT `ahash_request`,
    /// [16] STRUCT `task_struct`, [17] STRUCT `crypto_skcipher`,
    /// [18] INT u16 (scalar-narrowing spare),
    /// [19] ARRAY char[32] (name-floor spare),
    /// [20] ARRAY char[128] (name-window spare),
    /// [21] STRUCT `crypto_alg` rival (empty, size 512 — another
    /// layout under the same name), [22] PTR→[21] (rival-link spare),
    /// [23] STRUCT `crypto_akcipher` (`base`→[7] @ 8, mirroring the
    /// live layout where `reqsize` + pad lead), [24] STRUCT
    /// `crypto_type` (`tfmsize` u32 @ 68, live offset).
    /// The 64/64 name arrays pin the minimum boundary exactly
    /// (`cra_name`@60 + 64 == `cra_driver_name`@124, combined 128).
    /// `moved` displaces one member to a given byte (C3 links + the
    /// 6.12 shash base go to 8 via the wrapper; negatives choose);
    /// `drop` omits one member (absence probes); `patch` forces
    /// member type ids (negative shapes — a slice, since R6-m1
    /// containment negatives patch two members at once).
    fn crypto_fixture_inner(
        moved: Option<(&str, &str, u32)>,
        drop: Option<(&str, &str)>,
        patch: &[(&str, &str, u32)],
    ) -> Vec<u8> {
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT char (array index + element).
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        // [3] ARRAY char[64], [4] ARRAY char[64] (elem [2], idx [1]).
        for _ in 0..2 {
            b.rec(0, KIND_ARRAY, 0, false, 0);
            b.word(2);
            b.word(1);
            b.word(64);
        }
        let shape = |s: &str, m: &str, ty: u32| -> Option<u32> {
            if drop == Some((s, m)) {
                return None;
            }
            if let Some((_, _, pty)) = patch.iter().find(|(ps, pm, _)| *ps == s && *pm == m) {
                return Some(*pty);
            }
            Some(ty)
        };
        let at = |s: &str, m: &str, byte: u32| -> u32 {
            if let Some((ms, mm, moff)) = moved
                && (ms, mm) == (s, m)
            {
                moff
            } else {
                byte
            }
        };
        // Manual emission (ids positional — see header comment).
        // [5] STRUCT crypto_alg.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_alg",
            &[("cra_name", 3, 60), ("cra_driver_name", 4, 124)],
            256,
        );
        // [6] PTR -> [5].
        b.rec(0, KIND_PTR, 0, false, 5);
        // [7] STRUCT crypto_tfm.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_tfm",
            &[("__crt_alg", 6, 32)],
            64,
        );
        // [8] PTR -> [7].
        b.rec(0, KIND_PTR, 0, false, 7);
        // [9] STRUCT crypto_async_request.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_async_request",
            &[("tfm", 8, 32)],
            64,
        );
        // [10] STRUCT skcipher_request.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "skcipher_request",
            &[("cryptlen", 1, 0), ("base", 9, 32)],
            128,
        );
        // [11] STRUCT crypto_shash.
        emit_struct(&mut b, &shape, &at, "crypto_shash", &[("base", 7, 0)], 128);
        // [12] PTR -> [11].
        b.rec(0, KIND_PTR, 0, false, 11);
        // [13] STRUCT shash_desc (16B: a moved `tfm`@8 still fits,
        // so the C3 gate reports `FirstMemberMoved`, not escape).
        emit_struct(&mut b, &shape, &at, "shash_desc", &[("tfm", 12, 0)], 16);
        // [14] STRUCT aead_request (128B: same displaced-fit rule).
        emit_struct(
            &mut b,
            &shape,
            &at,
            "aead_request",
            &[("base", 9, 0), ("cryptlen", 1, 52)],
            128,
        );
        // [15] STRUCT ahash_request (128B: same displaced-fit rule).
        emit_struct(
            &mut b,
            &shape,
            &at,
            "ahash_request",
            &[("base", 9, 0), ("nbytes", 1, 48)],
            128,
        );
        // [16] STRUCT task_struct.
        emit_struct(&mut b, &shape, &at, "task_struct", &[("flags", 1, 44)], 64);
        // [17] STRUCT crypto_skcipher.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_skcipher",
            &[("base", 7, 8)],
            128,
        );
        // [18] INT u16 (negative-shape spare: scalar narrowing).
        b.rec(0, KIND_INT, 0, false, 2);
        b.word(0x0100_0010);
        // [19] ARRAY char[32] (floor spare), [20] ARRAY char[128]
        // (window spare); elem [2] char, index [1] u32.
        for nelems in [32u32, 128u32] {
            b.rec(0, KIND_ARRAY, 0, false, 0);
            b.word(2);
            b.word(1);
            b.word(nelems);
        }
        // [21] rival `crypto_alg` (empty, size 512 — a same-named
        // def with another layout), [22] PTR→[21].
        let o_rival = b.str("crypto_alg");
        b.rec(o_rival, KIND_STRUCT, 0, false, 512);
        b.rec(0, KIND_PTR, 0, false, 21);
        // [23] STRUCT crypto_akcipher (128B: `base`→[7] @ 8 —
        // the live `reqsize` + pad layout).
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_akcipher",
            &[("base", 7, 8)],
            128,
        );
        // [24] STRUCT crypto_type (80B: `tfmsize` u32 @ 68 — the
        // live member offset).
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_type",
            &[("tfmsize", 1, 68)],
            80,
        );
        b.finish()
    }

    /// Emit one fixture STRUCT honoring drop/patch/move closures
    /// (keeps the typed fixtures' positional-id emission readable —
    /// one call per struct id).
    fn emit_struct(
        b: &mut BtfBuild,
        shape: &impl Fn(&str, &str, u32) -> Option<u32>,
        at: &impl Fn(&str, &str, u32) -> u32,
        name: &str,
        members: &[(&str, u32, u32)],
        size: u32,
    ) {
        let mut kept = Vec::new();
        for (member, ty, byte) in members {
            if let Some(ty) = shape(name, member, *ty) {
                kept.push((member, ty, at(name, member, *byte) * 8));
            }
        }
        let o_name = b.str(name);
        b.rec(o_name, KIND_STRUCT, kept.len() as u32, false, size);
        for (member, ty, bits) in kept {
            let o_member = b.str(member);
            b.member(o_member, ty, bits);
        }
    }

    /// Typed lifecycle fixture (D3): the five lifecycle structs with
    /// REAL member shapes, not the shared-INT typing of
    /// `crypto_fixture` — PTR links, an embedded STRUCT, a char
    /// ARRAY bound, and a refcount STRUCT. Ids in emission order:
    /// [1] INT u32, [2] INT char, [3] STRUCT `refcount_struct`,
    /// [4] ARRAY char[64], [5] STRUCT `crypto_alg`, [6] PTR→alg,
    /// [7] STRUCT `crypto_tfm`, [8] PTR→tfm,
    /// [9] STRUCT `crypto_async_request`,
    /// [10] STRUCT `skcipher_request`, [11] STRUCT `crypto_skcipher`.
    /// `patch` forces one member's type id (negative shapes);
    /// `drop` omits one member (absence probes).
    fn lifecycle_fixture(patch: Option<(&str, &str, u32)>, drop: Option<(&str, &str)>) -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_PTR};
        let mut b = BtfBuild::new();
        // `patch` forces one member's type id (negative shapes);
        // `drop` omits one member (absence probes). Name strings
        // don't consume type ids, so interning up front is safe.
        let shape = |s: &str, m: &str, ty: u32| -> Option<u32> {
            if drop == Some((s, m)) {
                return None;
            }
            if let Some((ps, pm, pty)) = patch
                && (ps, pm) == (s, m)
            {
                return Some(pty);
            }
            Some(ty)
        };
        // [1] INT u32, [2] INT char (array index + element).
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        // [3] STRUCT refcount_struct { refs: [1] @0 }.
        let o_rc = b.str("refcount_struct");
        let o_refs = b.str("refs");
        b.rec(o_rc, KIND_STRUCT, 1, false, 4);
        b.member(o_refs, 1, 0);
        // [4] ARRAY char[64] (elem [2], index [1], 64 elems).
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(64);
        // [5] STRUCT crypto_alg { cra_name: [4] @60,
        // cra_driver_name: [4] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_aname = b.str("cra_name");
        let o_drv = b.str("cra_driver_name");
        let mut alg: Vec<(u32, u32, u32)> = Vec::new();
        if let Some(ty) = shape("crypto_alg", "cra_name", 4) {
            alg.push((o_aname, ty, 60 * 8));
        }
        if let Some(ty) = shape("crypto_alg", "cra_driver_name", 4) {
            alg.push((o_drv, ty, 188 * 8));
        }
        b.rec(o_alg, KIND_STRUCT, alg.len() as u32, false, 256);
        for (name, ty, bits) in alg {
            b.member(name, ty, bits);
        }
        // [6] PTR -> [5].
        b.rec(0, KIND_PTR, 0, false, 5);
        // [7] STRUCT crypto_tfm { crt_flags: [1] @0, __crt_alg: [6]
        // @32, refcnt: [3] @40 }.
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        let o_crtflags = b.str("crt_flags");
        let o_refcnt = b.str("refcnt");
        let mut tfm: Vec<(u32, u32, u32)> = Vec::new();
        if let Some(ty) = shape("crypto_tfm", "crt_flags", 1) {
            tfm.push((o_crtflags, ty, 0));
        }
        if let Some(ty) = shape("crypto_tfm", "__crt_alg", 6) {
            tfm.push((o_crt, ty, 32 * 8));
        }
        if let Some(ty) = shape("crypto_tfm", "refcnt", 3) {
            tfm.push((o_refcnt, ty, 40 * 8));
        }
        b.rec(o_tfm, KIND_STRUCT, tfm.len() as u32, false, 64);
        for (name, ty, bits) in tfm {
            b.member(name, ty, bits);
        }
        // [8] PTR -> [7].
        b.rec(0, KIND_PTR, 0, false, 7);
        // [9] STRUCT crypto_async_request { tfm: [8] @32, flags: [1] @40 }.
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        let mut asy: Vec<(u32, u32, u32)> = Vec::new();
        if let Some(ty) = shape("crypto_async_request", "tfm", 8) {
            asy.push((o_tfm_m, ty, 32 * 8));
        }
        if let Some(ty) = shape("crypto_async_request", "flags", 1) {
            asy.push((o_flags, ty, 40 * 8));
        }
        b.rec(o_async, KIND_STRUCT, asy.len() as u32, false, 64);
        for (name, ty, bits) in asy {
            b.member(name, ty, bits);
        }
        // [10] STRUCT skcipher_request { cryptlen: [1] @0, base: [9] @32 }.
        let o_req = b.str("skcipher_request");
        let o_base = b.str("base");
        let o_cryptlen = b.str("cryptlen");
        let mut req: Vec<(u32, u32, u32)> = Vec::new();
        if let Some(ty) = shape("skcipher_request", "cryptlen", 1) {
            req.push((o_cryptlen, ty, 0));
        }
        if let Some(ty) = shape("skcipher_request", "base", 9) {
            req.push((o_base, ty, 32 * 8));
        }
        b.rec(o_req, KIND_STRUCT, req.len() as u32, false, 128);
        for (name, ty, bits) in req {
            b.member(name, ty, bits);
        }
        // [11] STRUCT crypto_skcipher { base: [7] @8 } (72 bytes:
        // the 64-byte embedded `base` must sit INSIDE the parent —
        // R4 containment refuses the old 64-byte lie, exactly like
        // real kernels, where `base` is the trailing member).
        let o_sk = b.str("crypto_skcipher");
        let o_sk_base = b.str("base");
        let mut sk: Vec<(u32, u32, u32)> = Vec::new();
        if let Some(ty) = shape("crypto_skcipher", "base", 7) {
            sk.push((o_sk_base, ty, 8 * 8));
        }
        b.rec(o_sk, KIND_STRUCT, sk.len() as u32, false, 72);
        for (name, ty, bits) in sk {
            b.member(name, ty, bits);
        }
        // [12] ARRAY char[8] (negative-extent patch target: a name
        // bound shorter than the BPF copy must refuse, not truncate
        // silently past the member).
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(8);
        // [13] STRUCT crypto_aead { authsize: [1] @0, base: [7] @8 }
        // (72 bytes — the embedded `base` sits INSIDE the parent,
        // like the skcipher def above).
        let o_aead = b.str("crypto_aead");
        let o_authsize = b.str("authsize");
        let mut aead: Vec<(u32, u32, u32)> = Vec::new();
        if let Some(ty) = shape("crypto_aead", "authsize", 1) {
            aead.push((o_authsize, ty, 0));
        }
        if let Some(ty) = shape("crypto_aead", "base", 7) {
            aead.push((o_sk_base, ty, 8 * 8));
        }
        b.rec(o_aead, KIND_STRUCT, aead.len() as u32, false, 72);
        for (name, ty, bits) in aead {
            b.member(name, ty, bits);
        }
        // [14] STRUCT aead_request { cryptlen: [1] @0, assoclen: [1]
        // @4, base: [9] @32 }.
        let o_adreq = b.str("aead_request");
        let o_assoclen = b.str("assoclen");
        let mut adreq: Vec<(u32, u32, u32)> = Vec::new();
        if let Some(ty) = shape("aead_request", "cryptlen", 1) {
            adreq.push((o_cryptlen, ty, 0));
        }
        if let Some(ty) = shape("aead_request", "assoclen", 1) {
            adreq.push((o_assoclen, ty, 4 * 8));
        }
        if let Some(ty) = shape("aead_request", "base", 9) {
            adreq.push((o_base, ty, 32 * 8));
        }
        b.rec(o_adreq, KIND_STRUCT, adreq.len() as u32, false, 128);
        for (name, ty, bits) in adreq {
            b.member(name, ty, bits);
        }
        b.finish()
    }

    #[test]
    fn synthetic_lifecycle_offsets_resolve_exact() {
        let bytes = lifecycle_fixture(None, None);
        let off = resolve_lifecycle_offsets_from(&bytes).expect("typed fixture resolves");
        assert_eq!(
            off,
            LifecycleOffsets {
                tfm_alg: 32,
                alg_drv: 188,
                sk_base: 8,
                req_base: 32,
                req_tfm: 32,
                req_cryptlen: 0,
                req_flags: 40,
                refcnt_off: 40,
                refcnt_present: true,
                aead_req_base: 32,
                aead_req_cryptlen: 0,
                aead_req_assoclen: 4,
                aead_base: 8,
                aead_authsize: 0,
                tfm_flags_off: 0,
                tfm_flags_present: true,
                alg_name: 60,
                task_flags: 0,
                pf_kthread: PF_KTHREAD,
                task_group_leader: 0,
                task_start_time: 0,
                entry_present: false,
            }
        );
    }

    #[test]
    fn synthetic_lifecycle_tfmflags_absence_is_soft_but_shape_is_hard() {
        // P1: `crypto_tfm.crt_flags` absence resolves soft (flags
        // evidence stays layout-unavailable, never a zero-chase);
        // present-but-misshapen (PTR/array where the 4-byte scalar
        // belongs) is drift and fails closed. A 4-byte struct
        // wrapper with a proven counter word at 0 qualifies under
        // the shared `member_counter_in` proof (the refcnt
        // precedent in this same resolver) — the flags word read
        // is the same storage either way.
        let bytes = lifecycle_fixture(None, Some(("crypto_tfm", "crt_flags")));
        let off = resolve_lifecycle_offsets_from(&bytes).expect("absence is soft");
        assert!(!off.tfm_flags_present);
        assert_eq!(off.tfm_flags_off, 0);
        for bad_ty in [6u32, 4u32] {
            let bytes = lifecycle_fixture(Some(("crypto_tfm", "crt_flags", bad_ty)), None);
            assert!(
                resolve_lifecycle_offsets_from(&bytes).is_err(),
                "crt_flags type {bad_ty} must refuse"
            );
        }
    }

    #[test]
    fn synthetic_lifecycle_wrong_shapes_refuse() {
        // PTR at the wrong pointee (tfm→crypto_tfm where the chase
        // needs crypto_alg): a valid offset with a lying type must
        // refuse — resolving it would mis-chase.
        let bytes = lifecycle_fixture(Some(("crypto_tfm", "__crt_alg", 8)), None);
        assert!(resolve_lifecycle_offsets_from(&bytes).is_err());
        // INT where the chase dereferences a PTR.
        let bytes = lifecycle_fixture(Some(("crypto_async_request", "tfm", 1)), None);
        assert!(resolve_lifecycle_offsets_from(&bytes).is_err());
        // INT where the chase reads an embedded STRUCT base.
        let bytes = lifecycle_fixture(Some(("crypto_skcipher", "base", 1)), None);
        assert!(resolve_lifecycle_offsets_from(&bytes).is_err());
        // Name ARRAY shorter than the 64-byte BPF copy bound.
        let bytes = lifecycle_fixture(Some(("crypto_alg", "cra_driver_name", 12)), None);
        assert!(resolve_lifecycle_offsets_from(&bytes).is_err());
        // Missing link member (not refcnt — refcnt absence is soft).
        let bytes = lifecycle_fixture(None, Some(("crypto_async_request", "tfm")));
        assert!(matches!(
            resolve_lifecycle_offsets_from(&bytes),
            Err(BtfError::MissingMember { .. })
        ));
    }

    #[test]
    fn synthetic_lifecycle_metadata_members_fail_closed() {
        // P3 entry-side scalars are hard members: a missing length
        // or flags word refuses the arm (never a zero-chase).
        let bytes = lifecycle_fixture(None, Some(("skcipher_request", "cryptlen")));
        assert!(matches!(
            resolve_lifecycle_offsets_from(&bytes),
            Err(BtfError::MissingMember { .. })
        ));
        let bytes = lifecycle_fixture(None, Some(("crypto_async_request", "flags")));
        assert!(matches!(
            resolve_lifecycle_offsets_from(&bytes),
            Err(BtfError::MissingMember { .. })
        ));
        // A PTR where the chase reads a u32 scalar refuses (lying type
        // with a valid offset would mis-chase exactly like the link
        // members above).
        let bytes = lifecycle_fixture(Some(("crypto_async_request", "flags", 8)), None);
        assert!(resolve_lifecycle_offsets_from(&bytes).is_err());
    }

    #[test]
    fn synthetic_lifecycle_aead_members_fail_closed() {
        // P5 AEAD words are hard members, like the P3 scalars: a
        // missing length/tag/base word refuses the arm (never a
        // zero-chase into AEAD offsets).
        for member in [
            ("aead_request", "cryptlen"),
            ("aead_request", "assoclen"),
            ("aead_request", "base"),
            ("crypto_aead", "base"),
            ("crypto_aead", "authsize"),
        ] {
            let bytes = lifecycle_fixture(None, Some(member));
            assert!(
                matches!(
                    resolve_lifecycle_offsets_from(&bytes),
                    Err(BtfError::MissingMember { .. })
                ),
                "{member:?} absence must refuse"
            );
        }
        // A PTR where the chase reads a u32 scalar refuses.
        let bytes = lifecycle_fixture(Some(("aead_request", "assoclen", 8)), None);
        assert!(resolve_lifecycle_offsets_from(&bytes).is_err());
        // An INT where the chase reads an embedded STRUCT base refuses.
        let bytes = lifecycle_fixture(Some(("crypto_aead", "base", 1)), None);
        assert!(resolve_lifecycle_offsets_from(&bytes).is_err());
    }

    #[test]
    fn synthetic_lifecycle_refcnt_absence_is_soft_but_shape_is_hard() {
        // 7.2 has no `crypto_tfm.refcnt`: absence resolves soft
        // (always-final mode), never a missing-member error.
        let bytes = lifecycle_fixture(None, Some(("crypto_tfm", "refcnt")));
        let off = resolve_lifecycle_offsets_from(&bytes).expect("absence is soft");
        assert!(!off.refcnt_present);
        assert_eq!(off.refcnt_off, 0);
        // Present-but-wrong-shape (a PTR, not a counter) is drift,
        // not absence: fail closed.
        let bytes = lifecycle_fixture(Some(("crypto_tfm", "refcnt", 6)), None);
        assert!(resolve_lifecycle_offsets_from(&bytes).is_err());
    }

    /// Duplicate-`crypto_tfm` fixture (T07-R3-09): a divergent DECOY
    /// def (fully valid shape, `__crt_alg` @24) plus the REAL def (the
    /// `lifecycle_fixture` [7] layout: `__crt_alg` @32, refcnt @40).
    /// The `skcipher`/`async_request` chains ALWAYS link the REAL def
    /// (id-resolved at build time); `decoy_first` orders the decoy
    /// before the real def so first-match entry lookups hit the decoy
    /// while the chains root in the real def.
    fn lifecycle_dup_fixture(decoy_first: bool) -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_PTR};
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT char.
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        // [3] STRUCT refcount_struct { refs: [1] @0 }.
        let o_rc = b.str("refcount_struct");
        let o_refs = b.str("refs");
        b.rec(o_rc, KIND_STRUCT, 1, false, 4);
        b.member(o_refs, 1, 0);
        // [4] ARRAY char[64].
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(64);
        // [5] STRUCT crypto_alg { cra_driver_name: [4] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_drv = b.str("cra_driver_name");
        let o_aname = b.str("cra_name");
        b.rec(o_alg, KIND_STRUCT, 2, false, 256);
        b.member(o_aname, 4, 60 * 8);
        b.member(o_drv, 4, 188 * 8);
        // [6] PTR -> [5].
        b.rec(0, KIND_PTR, 0, false, 5);
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        let o_refcnt = b.str("refcnt");
        // Next emitted id is 7; the two `crypto_tfm` defs take the next
        // two ids in `decoy_first` order.
        let real_id = if decoy_first { 8 } else { 7 };
        // REAL def: `__crt_alg` @32 (PTR -> crypto_alg), refcnt @40.
        let emit_real = |b: &mut BtfBuild| {
            b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
            b.member(o_crt, 6, 32 * 8);
            b.member(o_refcnt, 3, 40 * 8);
        };
        // DECOY def: valid shape, divergent `__crt_alg` @24.
        let emit_decoy = |b: &mut BtfBuild| {
            b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
            b.member(o_crt, 6, 24 * 8);
            b.member(o_refcnt, 3, 40 * 8);
        };
        if decoy_first {
            emit_decoy(&mut b);
            emit_real(&mut b);
        } else {
            emit_real(&mut b);
        }
        // PTR -> REAL def; async/sreq/sk chains root in the real def.
        let ptr_id = if decoy_first { 9 } else { 8 };
        b.rec(0, KIND_PTR, 0, false, real_id);
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        b.rec(o_async, KIND_STRUCT, 2, false, 64);
        b.member(o_tfm_m, ptr_id, 32 * 8);
        b.member(o_flags, 1, 40 * 8);
        let async_id = ptr_id + 1;
        let o_req = b.str("skcipher_request");
        let o_base = b.str("base");
        let o_cryptlen = b.str("cryptlen");
        b.rec(o_req, KIND_STRUCT, 2, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_base, async_id, 32 * 8);
        let o_sk = b.str("crypto_skcipher");
        b.rec(o_sk, KIND_STRUCT, 1, false, 72);
        b.member(o_base, real_id, 8 * 8);
        if !decoy_first {
            emit_decoy(&mut b);
        }
        // AEAD lanes root in the REAL defs (plain defs — the decoy
        // game covers `crypto_tfm` only, and these names are unique).
        let o_aead = b.str("crypto_aead");
        let o_authsize = b.str("authsize");
        b.rec(o_aead, KIND_STRUCT, 2, false, 72);
        b.member(o_authsize, 1, 0);
        b.member(o_base, real_id, 8 * 8);
        let o_adreq = b.str("aead_request");
        let o_assoclen = b.str("assoclen");
        b.rec(o_adreq, KIND_STRUCT, 3, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_assoclen, 1, 4 * 8);
        b.member(o_base, async_id, 32 * 8);
        b.finish()
    }

    #[test]
    fn synthetic_lifecycle_duplicate_tfm_divergent_chain_refuses() {
        // T07-R3-09: entry lookups first-match the DECOY (`__crt_alg`
        // @24) while the alloc/invoke chains root in the REAL def
        // (`__crt_alg` @32) — mixing the two would hand BPF a 24 the
        // real chase never proves. Refuse, naming the rival defs.
        let bytes = lifecycle_dup_fixture(true);
        assert!(matches!(
            resolve_lifecycle_offsets_from(&bytes),
            Err(BtfError::IncompatibleDefinitions { .. })
        ));
    }

    #[test]
    fn synthetic_lifecycle_duplicate_tfm_unreferenced_resolves() {
        // Mere duplication is NOT refusal: the divergent decoy sorts
        // AFTER the real def, every chain links the bound (first) def,
        // and resolution agrees with the single-def fixture exactly.
        let bytes = lifecycle_dup_fixture(false);
        let off = resolve_lifecycle_offsets_from(&bytes).expect("unreferenced dup resolves");
        assert_eq!(
            off,
            LifecycleOffsets {
                tfm_alg: 32,
                alg_drv: 188,
                sk_base: 8,
                req_base: 32,
                req_tfm: 32,
                req_cryptlen: 0,
                req_flags: 40,
                refcnt_off: 40,
                refcnt_present: true,
                tfm_flags_off: 0,
                tfm_flags_present: false,
                aead_req_base: 32,
                aead_req_cryptlen: 0,
                aead_req_assoclen: 4,
                aead_base: 8,
                aead_authsize: 0,
                alg_name: 60,
                task_flags: 0,
                pf_kthread: PF_KTHREAD,
                task_group_leader: 0,
                task_start_time: 0,
                entry_present: false,
            }
        );
    }

    /// Lifecycle image whose `crypto_tfm` carries NO direct `refcnt`:
    /// the NAMED member sits `levels` anonymous carriers deep (T07-R3-10
    /// — each carrier is a 4-byte STRUCT with one anonymous member @0;
    /// the last level carries NAMED `refcnt: u32` @0). All other
    /// lifecycle members resolve exactly like `lifecycle_fixture`.
    fn lifecycle_deep_refcnt_fixture(levels: u32) -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_PTR};
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT char, [3] ARRAY char[64].
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(64);
        // [4] STRUCT crypto_alg { cra_driver_name: [3] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_drv = b.str("cra_driver_name");
        let o_aname = b.str("cra_name");
        b.rec(o_alg, KIND_STRUCT, 2, false, 256);
        b.member(o_aname, 3, 60 * 8);
        b.member(o_drv, 3, 188 * 8);
        // [5] PTR -> [4].
        b.rec(0, KIND_PTR, 0, false, 4);
        // [6] STRUCT crypto_tfm { __crt_alg: [5] @32, anon: [7] @40 }.
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        let o_refcnt = b.str("refcnt");
        b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
        b.member(o_crt, 5, 32 * 8);
        b.member(0, 7, 40 * 8);
        // [7..7+levels): the anonymous chain (4-byte carriers).
        for i in 0..levels {
            if i + 1 == levels {
                b.rec(0, KIND_STRUCT, 1, false, 4);
                b.member(o_refcnt, 1, 0);
            } else {
                b.rec(0, KIND_STRUCT, 1, false, 4);
                b.member(0, 7 + i + 1, 0);
            }
        }
        // Trailing chains root in the REAL lane types: PTR -> [6],
        // async, sreq, sk (ids continue past the chain).
        let mut next = 7 + levels;
        b.rec(0, KIND_PTR, 0, false, 6);
        let ptr_id = next;
        next += 1;
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        b.rec(o_async, KIND_STRUCT, 2, false, 64);
        b.member(o_tfm_m, ptr_id, 32 * 8);
        b.member(o_flags, 1, 40 * 8);
        let async_id = next;
        let o_req = b.str("skcipher_request");
        let o_cryptlen = b.str("cryptlen");
        let o_base = b.str("base");
        b.rec(o_req, KIND_STRUCT, 2, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_base, async_id, 32 * 8);
        let o_sk = b.str("crypto_skcipher");
        b.rec(o_sk, KIND_STRUCT, 1, false, 72);
        b.member(o_base, 6, 8 * 8);
        // AEAD lanes (plain defs — the depth game covers `refcnt` only).
        let o_aead = b.str("crypto_aead");
        let o_authsize = b.str("authsize");
        b.rec(o_aead, KIND_STRUCT, 2, false, 72);
        b.member(o_authsize, 1, 0);
        b.member(o_base, 6, 8 * 8);
        let o_adreq = b.str("aead_request");
        let o_assoclen = b.str("assoclen");
        b.rec(o_adreq, KIND_STRUCT, 3, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_assoclen, 1, 4 * 8);
        b.member(o_base, async_id, 32 * 8);
        b.finish()
    }

    /// Lifecycle image whose `crypto_tfm` hides `refcnt` behind a
    /// SELF-CYCLIC anonymous carrier (T07-R3-10): carrier C's only
    /// member is anonymous of type C — the search never terminates
    /// with a proven answer.
    fn lifecycle_cyclic_refcnt_fixture() -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_PTR};
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT char, [3] ARRAY char[64].
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(64);
        // [4] STRUCT crypto_alg { cra_driver_name: [3] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_drv = b.str("cra_driver_name");
        let o_aname = b.str("cra_name");
        b.rec(o_alg, KIND_STRUCT, 2, false, 256);
        b.member(o_aname, 3, 60 * 8);
        b.member(o_drv, 3, 188 * 8);
        // [5] PTR -> [4].
        b.rec(0, KIND_PTR, 0, false, 4);
        // [6] STRUCT crypto_tfm { __crt_alg: [5] @32, anon: [7] @40 }.
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
        b.member(o_crt, 5, 32 * 8);
        b.member(0, 7, 40 * 8);
        // [7] STRUCT C { anon: [7] @0 } (self-cycle, 4 bytes).
        b.rec(0, KIND_STRUCT, 1, false, 4);
        b.member(0, 7, 0);
        // [8] PTR -> [6], [9] async, [10] sreq, [11] sk.
        b.rec(0, KIND_PTR, 0, false, 6);
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        b.rec(o_async, KIND_STRUCT, 2, false, 64);
        b.member(o_tfm_m, 8, 32 * 8);
        b.member(o_flags, 1, 40 * 8);
        let o_req = b.str("skcipher_request");
        let o_cryptlen = b.str("cryptlen");
        let o_base = b.str("base");
        b.rec(o_req, KIND_STRUCT, 2, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_base, 9, 32 * 8);
        let o_sk = b.str("crypto_skcipher");
        b.rec(o_sk, KIND_STRUCT, 1, false, 72);
        b.member(o_base, 6, 8 * 8);
        // AEAD lanes (plain defs — the cycle game covers `refcnt` only).
        let o_aead = b.str("crypto_aead");
        let o_authsize = b.str("authsize");
        b.rec(o_aead, KIND_STRUCT, 2, false, 72);
        b.member(o_authsize, 1, 0);
        b.member(o_base, 6, 8 * 8);
        let o_adreq = b.str("aead_request");
        let o_assoclen = b.str("assoclen");
        b.rec(o_adreq, KIND_STRUCT, 3, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_assoclen, 1, 4 * 8);
        b.member(o_base, 9, 32 * 8);
        b.finish()
    }

    #[test]
    fn synthetic_lifecycle_refcnt_behind_nine_anon_refuses_incomplete() {
        // T07-R3-10: `refcnt` 9 anonymous levels deep EXCEEDS the
        // 8-level search — an incomplete traversal must HARD-error,
        // never soft-absent (soft absence would select always-final
        // mode and retire retained releases unconditionally).
        let bytes = lifecycle_deep_refcnt_fixture(9);
        assert!(matches!(
            resolve_lifecycle_offsets_from(&bytes),
            Err(BtfError::TraversalIncomplete { .. })
        ));
    }

    #[test]
    fn synthetic_lifecycle_refcnt_behind_eight_anon_resolves() {
        // Boundary control: exactly 8 levels is the proven-searchable
        // limit — resolves with `refcnt` found at tfm-relative 40.
        let bytes = lifecycle_deep_refcnt_fixture(8);
        let off = resolve_lifecycle_offsets_from(&bytes).expect("8-deep search completes");
        assert!(off.refcnt_present);
        assert_eq!(off.refcnt_off, 40);
    }

    #[test]
    fn synthetic_lifecycle_refcnt_anon_cycle_refuses_incomplete() {
        // T07-R3-10: a self-cyclic anonymous carrier never yields a
        // proven answer — incomplete, not absent.
        let bytes = lifecycle_cyclic_refcnt_fixture();
        assert!(matches!(
            resolve_lifecycle_offsets_from(&bytes),
            Err(BtfError::TraversalIncomplete { .. })
        ));
    }

    #[test]
    fn synthetic_aggregate_offsets_resolve_exact() {
        // D3: aggregate bring-up resolves its OWN members — the
        // T07 `sk_base` prerequisite it never used is gone,
        // (tier-2 MAJOR#2) the akcipher link it never used either
        // (proof gates those hooks in route scope, not here), and
        // (tier-2 C2) the `tfmsize` layout whose only consumer is
        // optional alloc enrichment (fail-soft K5 leg, not here).
        // R3-M1: the fixture carries real member shapes now (the
        // resolver proves them), and the name arrays sit adjacent
        // (`cra_driver_name`@124 == 60 + 64).
        let bytes = crypto_fixture(None);
        let off = resolve_aggregate_offsets_from(&bytes).expect("crypto fixture resolves");
        assert_eq!(
            off,
            AggregateOffsets {
                sk_req_base: 32,
                async_tfm: 32,
                tfm_alg: 32,
                alg_name: 60,
                alg_drv: 124,
                alg_name_len: 64,
                alg_drv_len: 64,
                task_flags: 44,
                aead_cryptlen_off: 52,
                ahash_nbytes_off: 48,
                shash_base: 0,
            }
        );
    }

    #[test]
    fn aggregate_accepts_broken_akcipher_link() {
        // Tier-2 MAJOR#2, inverted mirror of
        // `shash_base_missing_member_fails_closed`: `crypto_akcipher`
        // WITHOUT `base` must NOT refuse the aggregate — the link
        // proof gates only the two akcipher route hooks (which go
        // `incompatible`, loud), never the session.
        let bytes = crypto_fixture_inner(None, Some(("crypto_akcipher", "base")), &[]);
        resolve_aggregate_offsets_from(&bytes).expect("broken akcipher link must not refuse");
        // Same for a misshapen link: `base` retyped to the u32
        // spare (not an embedded STRUCT) still resolves.
        let bytes = crypto_fixture_inner(None, None, &[("crypto_akcipher", "base", 1)]);
        resolve_aggregate_offsets_from(&bytes).expect("misshapen akcipher link must not refuse");
    }

    #[test]
    fn aggregate_accepts_broken_tfmsize() {
        // Tier-2 C2, same inversion as the akcipher link:
        // `crypto_type` WITHOUT `tfmsize` must NOT refuse the
        // aggregate — the layout proof is a fail-soft K5 leg
        // (params omitted), never a session refusal.
        let bytes = crypto_fixture_inner(None, Some(("crypto_type", "tfmsize")), &[]);
        resolve_aggregate_offsets_from(&bytes).expect("broken tfmsize must not refuse");
        // Same for a misshapen member: `tfmsize` retyped to the
        // u16 narrowing spare (not an exact u32 scalar — the K5
        // leg would refuse it) still resolves.
        let bytes = crypto_fixture_inner(None, None, &[("crypto_type", "tfmsize", 18)]);
        resolve_aggregate_offsets_from(&bytes).expect("misshapen tfmsize must not refuse");
    }

    #[test]
    fn aggregate_incompatible_member_refuses_despite_root() {
        // R3-M1: correct STRUCT roots throughout, but `cra_name`
        // patched to a u32 (not a char ARRAY) — the name-window
        // proof refuses instead of copying 128B from a 4-byte word.
        let bytes = crypto_fixture_inner(None, None, &[("crypto_alg", "cra_name", 1)]);
        let err = resolve_aggregate_offsets_from(&bytes).expect_err("misshapen member must fail");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("cra_name")),
            "names the misshapen member: {err:?}"
        );
        // Same for a narrowed scalar: `nbytes` patched to the u16
        // spare refuses the exact-width counter proof.
        let bytes = crypto_fixture_inner(None, None, &[("ahash_request", "nbytes", 18)]);
        let err = resolve_aggregate_offsets_from(&bytes).expect_err("narrowed scalar must fail");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("nbytes")),
            "names the narrowed member: {err:?}"
        );
    }

    #[test]
    fn aggregate_name_window_branches_refuse() {
        // Floor: `cra_name` as char[32] holds less than the 64-byte
        // historical minimum.
        let bytes = crypto_fixture_inner(None, None, &[("crypto_alg", "cra_name", 19)]);
        let err = resolve_aggregate_offsets_from(&bytes).expect_err("short name must fail");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("fewer than 64")),
            "names the floor: {err:?}"
        );
        // Adjacency: `cra_driver_name` displaced to 8 breaks the
        // name+64 adjacency the 128B alg copy needs.
        let bytes = crypto_fixture_inner(Some(("crypto_alg", "cra_driver_name", 8)), None, &[]);
        let err = resolve_aggregate_offsets_from(&bytes).expect_err("gap must fail");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("adjacency")),
            "names adjacency: {err:?}"
        );
        // R6-m1: char[128] name + 64B driver at 188 (adjacent and
        // covering) now ACCEPTS — the bounded driver read [188..252)
        // sits inside the 256B fixture parent (the historical fixed
        // 128B window [188..316) refused this layout).
        let bytes = crypto_fixture_inner(
            Some(("crypto_alg", "cra_driver_name", 188)),
            None,
            &[("crypto_alg", "cra_name", 20)],
        );
        let off = resolve_aggregate_offsets_from(&bytes).expect("bounded read fits");
        assert_eq!(off.alg_name, 60);
        assert_eq!(off.alg_drv, 188);
        assert_eq!(off.alg_name_len, 128);
        assert_eq!(off.alg_drv_len, 64);
        // C3 stranger at offset 0: `aead_request.base` as a u32 is
        // at the right offset with the wrong shape.
        let bytes = crypto_fixture_inner(None, None, &[("aead_request", "base", 1)]);
        let err = resolve_aggregate_offsets_from(&bytes).expect_err("stranger must fail");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("aead_request.base")),
            "names the stranger: {err:?}"
        );
        // Rival root: `__crt_alg` linked through the spare PTR to
        // the second `crypto_alg` def refuses — the bound entry is
        // the first.
        let bytes = crypto_fixture_inner(None, None, &[("crypto_tfm", "__crt_alg", 22)]);
        let err = resolve_aggregate_offsets_from(&bytes).expect_err("rival root must fail");
        assert!(
            matches!(
                err,
                BtfError::IncompatibleDefinitions {
                    entry_id: 5,
                    linked_id: 21,
                    ..
                }
            ),
            "names entry vs rival: {err:?}"
        );
    }

    #[test]
    fn aggregate_name_defect_beats_later_driver_defect() {
        // R4-m2: `cra_name` as char[32] (below the 64 floor) paired
        // with a MISSING `cra_driver_name` reports the NAME defect
        // — consultation order says the earlier member wins, so the
        // name floor check runs before the driver lookup.
        let bytes = crypto_fixture_inner(
            None,
            Some(("crypto_alg", "cra_driver_name")),
            &[("crypto_alg", "cra_name", 19)],
        );
        let err = resolve_aggregate_offsets_from(&bytes).expect_err("paired defect must fail");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("cra_name")
                && reason.contains("fewer than 64")),
            "the name defect wins, not the missing driver: {err:?}"
        );
    }

    #[test]
    fn aggregate_bounded_driver_escape_still_refuses() {
        // R6-m1: containment stays fail-closed — char[128] name +
        // char[128] driver at 188 (adjacent, covering) refuses: the
        // BOUNDED driver read [188..316) genuinely escapes the 256B
        // fixture parent. (The 64B-driver sibling of this layout now
        // accepts — see the R6-m1 block in
        // `aggregate_name_window_branches_refuse`.)
        let bytes = crypto_fixture_inner(
            Some(("crypto_alg", "cra_driver_name", 188)),
            None,
            &[
                ("crypto_alg", "cra_name", 20),
                ("crypto_alg", "cra_driver_name", 20),
            ],
        );
        let err = resolve_aggregate_offsets_from(&bytes).expect_err("genuine escape must fail");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("escapes")),
            "names the escape: {err:?}"
        );
    }

    #[test]
    fn kconfig_from_offsets_lays_out_c2_words() {
        // Pure CONFIG projection (K1 Task 3 head + K5 Task 3 tail +
        // ctx-v1 lifetime pairs + R4-M1 scan bounds): the 9
        // aggregate head offsets + the route-scoped akcipher link
        // (8, the live value — passed separately since tier-2
        // MAJOR#2) + PF_KTHREAD → the 124B KCFG wire layout in C2
        // word order, with the K5
        // attribution offsets + flags
        // verbatim in the tail (a false flag pairs with group zeros
        // — here the params group is off, so its cra words are 0;
        // word 25 still projects the leg verbatim since the
        // projection copies unconditionally — only the resolver
        // pairs the flag with group zeros; the ctx-v1 start pair is
        // on, the F5 group-leader pair is on), the two R4-M1 scan
        // bounds, and the K5 chase-layout leg (word 25 — sourced
        // from K5 since tier-2 C2).
        // The 256-byte name extent pins the 128 clamp (wider future
        // fields truncate to the frozen `KAGG` lanes).
        let off = AggregateOffsets {
            sk_req_base: 32,
            async_tfm: 32,
            tfm_alg: 32,
            alg_name: 60,
            alg_drv: 188,
            alg_name_len: 256,
            alg_drv_len: 64,
            task_flags: 44,
            aead_cryptlen_off: 52,
            ahash_nbytes_off: 48,
            shash_base: 8,
        };
        let k5 = KcryptoOffsets {
            task_real_parent: 1432,
            task_tgid: 1424,
            task_comm: 1648,
            cra_blocksize: 0,
            cra_ivsize: 0,
            cra_min_keysize: 0,
            cra_max_keysize: 0,
            type_tfmsize_off: 68,
            parent_ok: true,
            params_ok: false,
            task_start_off: 1664,
            start_ok: true,
            task_group_leader_off: 1392,
            gl_ok: true,
            aead_assoclen_off: 40,
            aead_authsize_off: 0,
            aead_base_off: 8,
            sk_base_off: 24,
            aead_len_ok: true,
            setkey_ok: true,
            ahash_base_off: Some(16),
            alg_flags_off: Some(36),
        };
        let cfg = kconfig_from_offsets(off, k5, 8);
        let mut want = [0u8; 132];
        for (i, word) in [
            32u32, 32, 32, 60, 188, 44, PF_KTHREAD, 52, 48, 8, 8, 1432, 1424, 1648, 0, 0, 0, 0,
        ]
        .iter()
        .enumerate()
        {
            want[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        want[72] = 1;
        want[73] = 0;
        want[76..80].copy_from_slice(&1664u32.to_le_bytes());
        want[80] = 1;
        want[84..88].copy_from_slice(&1392u32.to_le_bytes());
        want[88] = 1;
        want[92..96].copy_from_slice(&128u32.to_le_bytes());
        want[96..100].copy_from_slice(&64u32.to_le_bytes());
        want[100..104].copy_from_slice(&68u32.to_le_bytes());
        // v0.5.0 P2/P3 tail: the AEAD-length + frontend-base words
        // with their gates (verbatim projection, like the K5 legs —
        // only the resolver pairs flags with group zeros).
        want[104..108].copy_from_slice(&40u32.to_le_bytes());
        want[108..112].copy_from_slice(&0u32.to_le_bytes());
        want[112..116].copy_from_slice(&8u32.to_le_bytes());
        want[116..120].copy_from_slice(&24u32.to_le_bytes());
        want[120] = 1;
        want[121] = 1;
        want[122] = 1;
        want[124..128].copy_from_slice(&16u32.to_le_bytes());
        want[128..132].copy_from_slice(&36u32.to_le_bytes());
        assert_eq!(cfg.to_bytes(), want);
    }

    /// Synthetic K5 image: `task_struct` with the 3 parent members +
    /// the 2 ctx-v1 lifetime members (`start_time`, `group_leader`) +
    /// `crypto_alg` with the 4 params members. `drop` omits one member
    /// entirely (group fail-soft proof).
    fn k5_fixture(drop: Option<(&str, &str)>) -> Vec<u8> {
        k5_fixture_inner(drop, true, false)
    }

    /// [`k5_fixture`] with an alloc-shape knob: `alloc` true appends
    /// the exact `crypto_alloc_tfm_node` prototype block the params
    /// group conjoins (tier-2 BLOCKER) — [4] STRUCT `crypto_type`
    /// (`tfmsize` u32 @ 68, the chase-layout leg — tier-2 C2),
    /// [5] INT char, [6] name PTR→[5], [7] frontend
    /// PTR→[4], [8] void* return PTR, [9] exact 5-arg FUNC_PROTO,
    /// [10] FUNC→[9], [11] INT `unsigned int` (the `tfmsize`
    /// leaf — the K5 leg requires exact-UNSIGNED, tier-2 C3) —
    /// so member-complete images resolve `params_ok`; false
    /// omits it (provenance fail-soft proof). `drop` of
    /// `("crypto_type", "tfmsize")` emits [4] bare (layout
    /// fail-soft proof — the alloc-shape proof needs the entry,
    /// not the member). `signed_tfmsize` retypes the member to
    /// the SIGNED shared [1] (signed-layout fail-soft proof).
    fn k5_fixture_inner(drop: Option<(&str, &str)>, alloc: bool, signed_tfmsize: bool) -> Vec<u8> {
        let mut b = BtfBuild::new();
        // [1] INT (shared member type).
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        let mut named = |name: &str, members: &[(&str, u32)]| {
            let kept: Vec<(&str, u32)> = members
                .iter()
                .copied()
                .filter(|(member, _)| drop != Some((name, *member)))
                .collect();
            let o_name = b.str(name);
            b.rec(o_name, KIND_STRUCT, kept.len() as u32, false, 4096);
            for (member, byte) in kept {
                let o_member = b.str(member);
                b.member(o_member, 1, byte * 8);
            }
        };
        named(
            "task_struct",
            &[
                ("real_parent", 1432),
                ("tgid", 1424),
                ("comm", 1648),
                ("start_time", 1664),
                ("group_leader", 1392),
            ],
        );
        named(
            "crypto_alg",
            &[
                ("cra_blocksize", 36),
                ("cra_ivsize", 400),
                ("cra_min_keysize", 404),
                ("cra_max_keysize", 408),
            ],
        );
        if alloc {
            let o_ctype = b.str("crypto_type");
            if drop == Some(("crypto_type", "tfmsize")) {
                b.rec(o_ctype, KIND_STRUCT, 0, false, 64); // [4] bare
            } else {
                // [4] with the exact-unsigned-u32 `tfmsize`
                // member @ 68 (live offset; member type [11],
                // forward-referenced — or the SIGNED shared [1]
                // when `signed_tfmsize`).
                b.rec(o_ctype, KIND_STRUCT, 1, false, 128); // [4]
                let o_tfmsize = b.str("tfmsize");
                b.member(o_tfmsize, if signed_tfmsize { 1 } else { 11 }, 68 * 8);
            }
            b.int_enc("char", 1, 8, 0, 0); // [5]
            b.rec(0, KIND_PTR, 0, false, 5); // [6]
            b.rec(0, KIND_PTR, 0, false, 4); // [7]
            b.rec(0, KIND_PTR, 0, false, 0); // [8]
            b.rec(0, KIND_FUNC_PROTO, 5, false, 8); // [9]
            for ty in [6u32, 7, 1, 1, 1] {
                b.word(0);
                b.word(ty);
            }
            let o_alloc = b.str("crypto_alloc_tfm_node");
            b.rec(o_alloc, KIND_FUNC, 0, false, 9); // [10]
            b.int_enc("unsigned int", 4, 32, 0, 0); // [11]
        }
        b.finish()
    }

    #[test]
    fn synthetic_k5_offsets_resolve_exact() {
        let bytes = k5_fixture(None);
        let off = resolve_kcrypto_offsets_from(&bytes).expect("K5 fixture resolves");
        assert_eq!(
            off,
            KcryptoOffsets {
                task_real_parent: 1432,
                task_tgid: 1424,
                task_comm: 1648,
                cra_blocksize: 36,
                cra_ivsize: 400,
                cra_min_keysize: 404,
                cra_max_keysize: 408,
                type_tfmsize_off: 68,
                parent_ok: true,
                params_ok: true,
                task_start_off: 1664,
                start_ok: true,
                task_group_leader_off: 1392,
                gl_ok: true,
                // The K5 fixture carries no P2/P3 types: both groups
                // fail soft (flags false, words zero) without
                // disturbing the resolved groups.
                aead_assoclen_off: 0,
                aead_authsize_off: 0,
                aead_base_off: 0,
                sk_base_off: 0,
                ahash_base_off: None,
                // The fixture has the member with a signed type.
                alg_flags_off: None,
                aead_len_ok: false,
                setkey_ok: false,
            }
        );
    }

    /// Synthetic P2/P3 image: `crypto_tfm` (bare STRUCT root),
    /// `crypto_aead` (`authsize` exact-u32 @ 0 + `base` embedded
    /// `crypto_tfm` @ 8), `crypto_skcipher` (`base` embedded
    /// `crypto_tfm` @ 24), `aead_request` (`assoclen` exact-u32 @ 40).
    /// `drop` omits one member entirely (group fail-soft proof);
    /// `retype` swaps one member's type id (shape fail-soft proof —
    /// e.g. a PTR where the proof needs an embedded STRUCT).
    fn p2p3_fixture(drop: Option<(&str, &str)>, retype: Option<(&str, &str, u32)>) -> Vec<u8> {
        let mut b = BtfBuild::new();
        // [1] INT (shared exact-u32 member type).
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        // [2] PTR (retype target: a pointer where a scalar or an
        // embedded struct belongs must fail the shape proof).
        b.rec(0, KIND_PTR, 0, false, 1);
        let mut named = |name: &str, size: u32, members: &[(&str, u32, u32)]| {
            let o_name = b.str(name);
            let kept: Vec<(&str, u32, u32)> = members
                .iter()
                .copied()
                .filter(|(member, _, _)| drop != Some((name, *member)))
                .map(|(member, ty, byte)| {
                    let ty = match retype {
                        Some((t, m, swap)) if t == name && m == member => swap,
                        _ => ty,
                    };
                    (member, ty, byte)
                })
                .collect();
            b.rec(o_name, KIND_STRUCT, kept.len() as u32, false, size);
            for (member, ty, byte) in kept {
                let o_member = b.str(member);
                b.member(o_member, ty, byte * 8);
            }
        };
        named("crypto_tfm", 64, &[]);
        named("crypto_skcipher", 88, &[("base", 3, 24)]);
        named("crypto_aead", 72, &[("authsize", 1, 0), ("base", 3, 8)]);
        named("aead_request", 64, &[("assoclen", 1, 40)]);
        b.finish()
    }

    #[test]
    fn synthetic_p2p3_offsets_resolve_exact() {
        let bytes = p2p3_fixture(None, None);
        let off = resolve_kcrypto_offsets_from(&bytes).expect("P2/P3 fixture resolves");
        assert_eq!(
            (
                off.aead_assoclen_off,
                off.aead_authsize_off,
                off.aead_base_off,
                off.sk_base_off,
                off.aead_len_ok,
                off.setkey_ok,
            ),
            (40, 0, 8, 24, true, true)
        );
    }

    #[test]
    fn synthetic_p2p3_missing_member_fails_soft_per_group() {
        // One missing AEAD scalar fails the AEAD-LEN group only
        // (flag false, scalar words zero — the twins read nothing)
        // while the proven shared base word is still carried for
        // the setkey leg; the setkey group still resolves.
        let bytes = p2p3_fixture(Some(("aead_request", "assoclen")), None);
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(!off.aead_len_ok);
        assert_eq!(
            (
                off.aead_assoclen_off,
                off.aead_authsize_off,
                off.aead_base_off
            ),
            (0, 0, 8)
        );
        assert!(off.setkey_ok);
        assert_eq!(off.sk_base_off, 24);
        // Symmetric case: a missing `authsize` carries the proven
        // base the same way (the setkey leg never depends on the
        // scalar legs).
        let bytes = p2p3_fixture(Some(("crypto_aead", "authsize")), None);
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(!off.aead_len_ok);
        assert_eq!(
            (
                off.aead_assoclen_off,
                off.aead_authsize_off,
                off.aead_base_off
            ),
            (0, 0, 8)
        );
        assert!(off.setkey_ok);
        assert_eq!(off.sk_base_off, 24);
        // One missing base zeroes the SETKEY group only; the AEAD-LEN
        // group still resolves (the AEAD legs need only the AEAD
        // base, never the skcipher one).
        let bytes = p2p3_fixture(Some(("crypto_skcipher", "base")), None);
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(!off.setkey_ok);
        assert_eq!(off.sk_base_off, 0);
        assert!(off.aead_len_ok);
        assert_eq!(
            (
                off.aead_assoclen_off,
                off.aead_authsize_off,
                off.aead_base_off
            ),
            (40, 0, 8)
        );
        // A missing AEAD base zeroes BOTH groups (shared leg).
        let bytes = p2p3_fixture(Some(("crypto_aead", "base")), None);
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(!off.aead_len_ok);
        assert!(!off.setkey_ok);
        assert_eq!(
            (
                off.aead_assoclen_off,
                off.aead_authsize_off,
                off.aead_base_off
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn synthetic_p2p3_wrong_shapes_fail_soft() {
        // A PTR where the proof needs an exact-u32 scalar: the AEAD
        // scalar at a lying offset must not resolve (reading through
        // it would mis-chase).
        let bytes = p2p3_fixture(None, Some(("aead_request", "assoclen", 2)));
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(!off.aead_len_ok);
        // A PTR where the proof needs an embedded `crypto_tfm`: both
        // groups fail soft (the AEAD base is the shared leg).
        let bytes = p2p3_fixture(None, Some(("crypto_aead", "base", 2)));
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(!off.aead_len_ok);
        assert!(!off.setkey_ok);
        // An embedded STRUCT of the wrong TYPE (skcipher base bound
        // to `crypto_aead` instead of `crypto_tfm`): the setkey
        // group fails soft (rival-def refusal, lifecycle precedent).
        let bytes = p2p3_fixture(None, Some(("crypto_skcipher", "base", 5)));
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(!off.setkey_ok);
        assert!(off.aead_len_ok);
    }

    #[test]
    fn synthetic_k5_missing_member_fails_soft_per_group() {
        // One missing parent member zeroes the PARENT group only (flags
        // + offsets); the params group still resolves fully.
        let bytes = k5_fixture(Some(("task_struct", "tgid")));
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(!off.parent_ok);
        assert_eq!(
            (off.task_real_parent, off.task_tgid, off.task_comm),
            (0, 0, 0)
        );
        assert!(off.params_ok);
        assert_eq!(
            (
                off.cra_blocksize,
                off.cra_ivsize,
                off.cra_min_keysize,
                off.cra_max_keysize,
                off.type_tfmsize_off
            ),
            (36, 400, 404, 408, 68)
        );
        // One missing params member zeroes the PARAMS group only (even
        // though `cra_blocksize` itself resolves — group-atomic).
        let bytes = k5_fixture(Some(("crypto_alg", "cra_ivsize")));
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(off.parent_ok);
        assert_eq!(
            (off.task_real_parent, off.task_tgid, off.task_comm),
            (1432, 1424, 1648)
        );
        assert!(!off.params_ok);
        assert_eq!(
            (
                off.cra_blocksize,
                off.cra_ivsize,
                off.cra_min_keysize,
                off.cra_max_keysize,
                off.type_tfmsize_off
            ),
            (0, 0, 0, 0, 0)
        );
        // Each ctx-v1 lifetime member fails soft INDEPENDENTLY (F5):
        // a missing `group_leader` zeroes only its own pair (BPF then
        // emits the unknown-lifetime bucket), never the parent/params
        // groups or the start-time pair.
        let bytes = k5_fixture(Some(("task_struct", "group_leader")));
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(off.parent_ok);
        assert!(off.params_ok);
        assert!(off.start_ok);
        assert_eq!(off.task_start_off, 1664);
        assert!(!off.gl_ok);
        assert_eq!(off.task_group_leader_off, 0);
        let bytes = k5_fixture(Some(("task_struct", "start_time")));
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(!off.start_ok);
        assert_eq!(off.task_start_off, 0);
        assert!(off.gl_ok);
        assert_eq!(off.task_group_leader_off, 1392);
    }

    #[test]
    fn synthetic_k5_unproven_alloc_omits_params() {
        // Tier-2 BLOCKER at the resolver: all four params members
        // resolve, but the alloc shape is absent (no
        // `crypto_alloc_tfm_node` FUNC at all) — the params group
        // goes fail-soft (flag + zeros), sibling groups untouched,
        // never Err (rows flow, params omitted).
        let bytes = k5_fixture_inner(None, false, false);
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(off.parent_ok);
        assert!(!off.params_ok);
        assert_eq!(
            (
                off.cra_blocksize,
                off.cra_ivsize,
                off.cra_min_keysize,
                off.cra_max_keysize,
                off.type_tfmsize_off
            ),
            (0, 0, 0, 0, 0)
        );
    }

    #[test]
    fn synthetic_k5_unproven_tfmsize_omits_params() {
        // Tier-2 C2 at the resolver: all four params members resolve
        // AND the alloc shape is proven, but the `tfmsize` layout leg
        // is unproven (`crypto_type` bare, member dropped) — the
        // params group goes fail-soft (flag + five zeros), sibling
        // groups untouched, never Err.
        let bytes = k5_fixture_inner(Some(("crypto_type", "tfmsize")), true, false);
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(off.parent_ok);
        assert!(!off.params_ok);
        assert_eq!(
            (
                off.cra_blocksize,
                off.cra_ivsize,
                off.cra_min_keysize,
                off.cra_max_keysize,
                off.type_tfmsize_off
            ),
            (0, 0, 0, 0, 0)
        );
        assert!(off.start_ok && off.gl_ok, "siblings untouched: {off:?}");
    }

    #[test]
    fn synthetic_k5_signed_tfmsize_omits_params() {
        // Tier-2 C3 at the resolver: the `tfmsize` member is a
        // SIGNED 32-bit INT (same width/offset, wrong encoding) —
        // the BPF would add a `-1` as a ~4G displacement, so the
        // exact-unsigned leg refuses it and the params group goes
        // fail-soft (flag + five zeros), siblings untouched,
        // never Err.
        let bytes = k5_fixture_inner(None, true, true);
        let off = resolve_kcrypto_offsets_from(&bytes).expect("fail-soft never errs");
        assert!(off.parent_ok);
        assert!(!off.params_ok);
        assert_eq!(
            (
                off.cra_blocksize,
                off.cra_ivsize,
                off.cra_min_keysize,
                off.cra_max_keysize,
                off.type_tfmsize_off
            ),
            (0, 0, 0, 0, 0)
        );
        assert!(off.start_ok && off.gl_ok, "siblings untouched: {off:?}");
    }

    #[test]
    fn synthetic_k5_malformed_btf_is_hard_err() {
        // Unreadable IMAGE (not members): truncated bytes fail hard as
        // `BadBtf` (fail-closed: nothing resolves off a broken image).
        let bytes = k5_fixture(None);
        let err = resolve_kcrypto_offsets_from(&bytes[..bytes.len() / 2])
            .expect_err("truncated image must fail");
        assert!(matches!(err, ResolveError::BadBtf { .. }), "got {err}");
    }

    #[test]
    fn shash_base_at_8_resolves_not_refuses() {
        // 6.12 layout (K4 task-4 refusal evidence, replicated 2x + BTF
        // cross-proven): `crypto_shash.base` @ 8. The shash base link is
        // CONFIG-resolved like the other offsets — resolution, not
        // refusal — so this fixture must RESOLVE with `shash_base == 8`.
        let bytes = crypto_fixture(Some(("crypto_shash", "base")));
        let off = resolve_aggregate_offsets_from(&bytes).expect("6.12 shash layout must resolve");
        assert_eq!(off.shash_base, 8);
    }

    #[test]
    fn shash_base_missing_member_fails_closed() {
        // `crypto_shash` without `base`: resolution failure must still
        // fail closed with `MissingMember` (same exit-4 honesty as the
        // retired C3 refusal — a kernel that drops the member refuses
        // here, never mis-chases in BPF).
        let bytes = crypto_fixture_inner(None, Some(("crypto_shash", "base")), &[]);
        let err = resolve_aggregate_offsets_from(&bytes).expect_err("missing shash.base must fail");
        assert_eq!(
            err,
            BtfError::MissingMember {
                type_name: "crypto_shash".to_owned(),
                member: "base".to_owned(),
            }
        );
    }

    #[test]
    fn moved_first_member_fails_closed() {
        // Every C3 link, moved to byte 8 in turn: each must be
        // FirstMemberMoved naming the exact struct/member/offset (never
        // a silently-resolved offset set).
        for (type_name, member) in FIRST_MEMBER_LINKS {
            let bytes = crypto_fixture(Some((type_name, member)));
            let err = resolve_aggregate_offsets_from(&bytes).expect_err("moved link must fail");
            assert_eq!(
                err,
                BtfError::FirstMemberMoved {
                    type_name: (*type_name).to_owned(),
                    member: (*member).to_owned(),
                    offset: 8,
                },
                "link {type_name}.{member}"
            );
        }
    }

    /// Bringup fixture: the crypto structs (with K5 members merged in)
    /// plus all 9 [`KCRYPTO_SYMBOLS`] as FUNCs sharing one FUNC_PROTO.
    fn bringup_fixture() -> Vec<u8> {
        bringup_fixture_inner(34)
    }

    /// [`bringup_fixture`] with an alloc-prototype knob:
    /// `alloc_target` is the FUNC_PROTO `crypto_alloc_tfm_node`
    /// targets — 34 (the exact 5-arg block, healthy) or 2 (the
    /// dummy 0-arg proto: the row shape is unproven, so ids
    /// resolution — and the combo — refuse fail-closed).
    fn bringup_fixture_inner(alloc_target: u32) -> Vec<u8> {
        let mut b = BtfBuild::new();
        // [1] INT u32 (shared scalar type), [2] FUNC_PROTO (shared).
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_FUNC_PROTO, 0, false, 1);
        // [3..11] the 9 FUNCs in symbol order.
        // `crypto_alloc_tfm_node` (first) targets its exact 5-arg
        // prototype [34] (appended below — the K5 params group
        // proves the alloc shape, so the healthy-combo fixture
        // must carry it); the rest share the dummy 0-arg proto [2]
        // (core ids prove presence, plus the alloc row shape —
        // tier-2 C3 BLOCKER). The forward id is pinned by
        // `bringup_combo_matches_split_resolvers` (a wrong target
        // refuses the bring-up) and
        // `bringup_broken_alloc_row_refuses` (the refusal names
        // the arity).
        for name in KCRYPTO_SYMBOLS {
            let o_name = b.str(name);
            let target = if *name == "crypto_alloc_tfm_node" {
                alloc_target
            } else {
                2
            };
            b.rec(o_name, KIND_FUNC, 1, false, target);
        }
        // [12] INT char, [13]/[14] ARRAY char[64] (elem [12], idx [1]).
        // Named (tier-2 C5 BLOCKER): the alloc row proof pins
        // the resolved leaf name, and the healthy combo must
        // carry it.
        let o_char = b.str("char");
        b.rec(o_char, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        for _ in 0..2 {
            b.rec(0, KIND_ARRAY, 0, false, 0);
            b.word(12);
            b.word(1);
            b.word(64);
        }
        // R3-M1: crypto members carry REAL shapes (the aggregate
        // resolver proves them); k5 members stay u32 (offset-only,
        // fail-soft). Carriers are size 4096 so containment is
        // trivial; the EMBEDDED structs (`crypto_tfm`,
        // `crypto_async_request`) are size 64 — a 4096B embedded
        // member would escape any carrier. Offsets stay the pins
        // below (except the now-adjacent `cra_driver_name`@124 ==
        // 60 + 64).
        let shape = |_: &str, _: &str, ty: u32| -> Option<u32> { Some(ty) };
        let at = |_: &str, _: &str, byte: u32| -> u32 { byte };
        // [15] alg (names + k5 params), [16] PTR->alg.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_alg",
            &[
                ("cra_name", 13, 60),
                ("cra_driver_name", 14, 124),
                ("cra_blocksize", 1, 36),
                ("cra_ivsize", 1, 400),
                ("cra_min_keysize", 1, 404),
                ("cra_max_keysize", 1, 408),
            ],
            4096,
        );
        b.rec(0, KIND_PTR, 0, false, 15);
        // [17] tfm, [18] PTR->tfm, [19] async-request.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_tfm",
            &[("__crt_alg", 16, 32)],
            64,
        );
        b.rec(0, KIND_PTR, 0, false, 17);
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_async_request",
            &[("tfm", 18, 32)],
            64,
        );
        // [20] skcipher-request, [21] shash, [22] PTR->shash, [23] desc.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "skcipher_request",
            &[("cryptlen", 1, 0), ("base", 19, 32)],
            4096,
        );
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_shash",
            &[("base", 17, 0)],
            4096,
        );
        b.rec(0, KIND_PTR, 0, false, 21);
        emit_struct(&mut b, &shape, &at, "shash_desc", &[("tfm", 22, 0)], 4096);
        // [24] aead-request, [25] ahash-request.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "aead_request",
            &[("base", 19, 0), ("cryptlen", 1, 52)],
            4096,
        );
        emit_struct(
            &mut b,
            &shape,
            &at,
            "ahash_request",
            &[("base", 19, 0), ("nbytes", 1, 48)],
            4096,
        );
        // [26] task (flags + k5 group), [27] skcipher frontend.
        emit_struct(
            &mut b,
            &shape,
            &at,
            "task_struct",
            &[
                ("flags", 1, 44),
                ("real_parent", 1, 1432),
                ("tgid", 1, 1424),
                ("comm", 1, 1648),
            ],
            4096,
        );
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_skcipher",
            &[("base", 17, 8)],
            4096,
        );
        // [28] akcipher frontend (base→[17] @ 8, live layout).
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_akcipher",
            &[("base", 17, 8)],
            4096,
        );
        // [29] crypto_type carrier (`tfmsize` u32 @ 68, live offset;
        // member type [35], the exact-unsigned leaf — tier-2 C3).
        emit_struct(
            &mut b,
            &shape,
            &at,
            "crypto_type",
            &[("tfmsize", 35, 68)],
            4096,
        );
        // [30..34] exact `crypto_alloc_tfm_node` prototype block
        // (tier-2 BLOCKER): [30] name PTR→char [12], [31]
        // frontend PTR→`crypto_type` [29], [32] INT s32 (the `node`
        // word — kernel-exact though unpinned), [33] void* return
        // PTR, [34] the 5-arg FUNC_PROTO FUNC [3] targets.
        b.rec(0, KIND_PTR, 0, false, 12); // [30]
        b.rec(0, KIND_PTR, 0, false, 29); // [31]
        b.int_enc("int", 4, 32, 0, 1); // [32]
        b.rec(0, KIND_PTR, 0, false, 0); // [33]
        b.rec(0, KIND_FUNC_PROTO, 5, false, 33); // [34]
        for ty in [30u32, 31, 1, 1, 32] {
            b.word(0);
            b.word(ty);
        }
        // [35] INT `unsigned int` (size 4, 32 value bits at
        // offset 0, encoding UNSIGNED — the `tfmsize` leaf the
        // K5 leg pins; forward-referenced by [29], like [34]).
        b.int_enc("unsigned int", 4, 32, 0, 0); // [35]
        b.finish()
    }

    #[test]
    fn bringup_combo_matches_split_resolvers() {
        // H1(a): one parse serves all three bringup resolutions —
        // identical results to the three separate resolvers.
        // D4.1: the fixture's non-alloc FUNCs share the dummy
        // 0-arg proto, so presence admits them to the fail-closed
        // map but prototype validation lands them `incompatible`
        // (only the exact alloc shape validates) — and offsets
        // resolve for the alloc-only need (shared tail only).
        let bytes = bringup_fixture();
        let bringup = resolve_kcrypto_bringup_from(&bytes).expect("combo resolves");
        let KcryptoBringup {
            core,
            off,
            k5,
            route,
            darkened,
            akcipher_base,
        } = bringup;
        assert_eq!(resolve_btf_ids_from(&bytes).expect("ids resolve").len(), 9);
        assert_eq!(core.ids.len(), 1);
        assert_eq!(core.ids["crypto_alloc_tfm_node"], 3);
        assert!(core.missing.is_empty());
        assert_eq!(core.incompatible.len(), 8);
        assert!(darkened.is_empty());
        // The combo fixture carries no route FUNCs: all eight resolve
        // soft-missing without failing the bringup, none drifted.
        assert!(route.ids.is_empty());
        assert_eq!(route.missing.len(), KCRYPTO_ROUTE_SYMBOLS.len());
        assert!(route.incompatible.is_empty());
        assert_eq!(
            k5,
            resolve_kcrypto_offsets_from(&bytes).expect("k5 resolves")
        );
        // Spot values pin the combo to the fixture (not just to the
        // split path): shared tail resolves (tfm→alg→names→task),
        // family words stay zero (no op family needs them).
        assert_eq!(
            off,
            AggregateOffsets {
                sk_req_base: 0,
                async_tfm: 0,
                tfm_alg: 32,
                alg_name: 60,
                alg_drv: 124,
                alg_name_len: 64,
                alg_drv_len: 64,
                task_flags: 44,
                aead_cryptlen_off: 0,
                ahash_nbytes_off: 0,
                shash_base: 0,
            }
        );
        assert!(k5.parent_ok && k5.params_ok);
        // Chase-layout leg rides K5 (tier-2 C2): the fixture's
        // `crypto_type.tfmsize` is @ 68.
        assert_eq!(k5.type_tfmsize_off, 68);
        // Route-scoped link rides the combo (tier-2 MAJOR#2): the
        // fixture's `crypto_akcipher.base` is @ 8.
        assert_eq!(akcipher_base, 8);
    }

    #[test]
    fn bringup_broken_alloc_row_darkens_hook() {
        // Tier-2 C3 BLOCKER at the resolver (D4.1 bucket form):
        // the alloc FUNC retargeted at the dummy 0-arg proto
        // (unproven row shape) refuses ids resolution fail-closed
        // with the arity named — but the combo resolves with the
        // hook `incompatible` (FUNC-name presence alone never
        // admits the point, and one darkened hook no longer
        // refuses the session).
        let bytes = bringup_fixture_inner(2);
        let err = resolve_btf_ids_from(&bytes).expect_err("ids must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("want exactly 5")),
            "ids: arity-specific refusal: {err:?}"
        );
        let bringup = resolve_kcrypto_bringup_from(&bytes).expect("combo resolves");
        assert!(bringup.core.ids.is_empty());
        assert_eq!(bringup.core.incompatible.len(), 9);
        let alloc = bringup
            .core
            .incompatible
            .iter()
            .find(|d| d.symbol == "crypto_alloc_tfm_node")
            .expect("alloc drifted, not missing");
        assert!(
            alloc.reason.contains("want exactly 5"),
            "arity-specific reason: {}",
            alloc.reason
        );
    }

    /// RNG route fixture: exact `crypto_rng_reset` FUNC (3-arg
    /// `(tfm, seed, slen)` + s32 return) plus STRUCT `crypto_rng`
    /// whose `base` member shape follows `link`: `Some(bits)` puts
    /// an embedded STRUCT `crypto_tfm` at that bit offset, `None`
    /// leaves the frontend memberless. All other route symbols
    /// absent. Ids: [1] frontend, [2] tfm entry, [3] PTR→[1],
    /// [4] u8, [5] PTR→[4], [6] u32, [7] s32, [8] proto, [9] FUNC.
    fn rng_reset_gate_fixture(link: Option<u32>) -> Vec<u8> {
        let mut b = BtfBuild::new();
        let o_rng = b.str("crypto_rng");
        let o_base = b.str("base");
        let o_tfm = b.str("crypto_tfm");
        let o_reset = b.str("crypto_rng_reset");
        match link {
            Some(bits) => {
                b.rec(o_rng, KIND_STRUCT, 1, false, 32); // [1]
                b.member(o_base, 2, bits);
            }
            None => {
                b.rec(o_rng, KIND_STRUCT, 0, false, 32); // [1]
            }
        }
        b.rec(o_tfm, KIND_STRUCT, 0, false, 32); // [2] entry
        b.rec(0, KIND_PTR, 0, false, 1); // [3]
        b.int_enc("unsigned char", 1, 8, 0, 0); // [4]
        b.rec(0, KIND_PTR, 0, false, 4); // [5]
        b.int_enc("unsigned int", 4, 32, 0, 0); // [6]
        b.int_enc("int", 4, 32, 0, 1); // [7]
        b.rec(0, KIND_FUNC_PROTO, 3, false, 7); // [8]
        for ty in [3u32, 5, 6] {
            b.word(0);
            b.word(ty);
        }
        b.rec(o_reset, KIND_FUNC, 1, false, 8); // [9]
        b.finish()
    }

    #[test]
    fn rng_base_link_proves_zero_offset() {
        // v0.5.0 Issue 5: `crypto_rng.base` is a first-member
        // embedded STRUCT `crypto_tfm` — the gate proves offset 0.
        let bytes = rng_reset_gate_fixture(Some(0));
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(rng_base_from_btf(&btf).expect("link proves"), 0);
    }

    #[test]
    fn rng_base_gate_validates_proven_link() {
        // A proven first-member link admits the reset hook: the
        // validated prototype + the link proof land it in `ids`.
        let bytes = rng_reset_gate_fixture(Some(0));
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let route = btf_route_ids_from_btf(&btf);
        assert_eq!(route.ids.get("crypto_rng_reset"), Some(&9));
        assert!(!route.missing.iter().any(|n| n == "crypto_rng_reset"));
        assert!(
            !route
                .incompatible
                .iter()
                .any(|d| d.symbol == "crypto_rng_reset"),
            "proven link attaches: {:?}",
            route.incompatible
        );
    }

    #[test]
    fn rng_base_gate_darkens_moved_link() {
        // The BPF chases the reset `tfm` as `crypto_tfm` with no
        // added offset, so a `base` at any nonzero offset darkens
        // the hook (loud `incompatible`, never attached, never
        // mislabeled `missing`).
        let bytes = rng_reset_gate_fixture(Some(64));
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let route = btf_route_ids_from_btf(&btf);
        assert!(!route.ids.contains_key("crypto_rng_reset"));
        assert!(!route.missing.iter().any(|n| n == "crypto_rng_reset"));
        let drift = route
            .incompatible
            .iter()
            .find(|d| d.symbol == "crypto_rng_reset")
            .expect("moved link darkens, not missing");
        assert!(
            drift.reason.contains("crypto_rng.base"),
            "link-specific reason: {}",
            drift.reason
        );
    }

    #[test]
    fn rng_base_gate_darkens_missing_link() {
        // A frontend without the `base` member proves nothing —
        // same loud darken as a moved link.
        let bytes = rng_reset_gate_fixture(None);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let route = btf_route_ids_from_btf(&btf);
        assert!(!route.ids.contains_key("crypto_rng_reset"));
        assert!(!route.missing.iter().any(|n| n == "crypto_rng_reset"));
        assert!(
            route
                .incompatible
                .iter()
                .any(|d| d.symbol == "crypto_rng_reset"),
            "missing link darkens: {:?}",
            route.incompatible
        );
    }

    #[test]
    fn route_tables_carry_rng_reset_index_parallel() {
        // The accepted reset route rides the route tables: symbol
        // and program entries exist and map back index-parallel.
        let pos = KCRYPTO_ROUTE_SYMBOLS
            .iter()
            .position(|n| *n == "crypto_rng_reset")
            .expect("reset symbol in route table");
        assert_eq!(
            KCRYPTO_ROUTE_PROGRAMS[pos], "kcrypto_rngreset",
            "program entry index-parallel with symbol"
        );
        assert_eq!(
            route_symbol_for_program("kcrypto_rngreset"),
            Some("crypto_rng_reset")
        );
    }

    #[test]
    fn route_buckets_cover_reset_exactly_once_live() {
        // Unknown-vs-zero on live BTF (unprivileged): the reset
        // route lands in exactly one bucket — validated, absent,
        // or drifted — never silent, never double-counted. Loud
        // skip when BTF is unreadable (nothing to prove).
        let bytes = match vmlinux_btf_bytes() {
            Ok(bytes) => bytes,
            Err(detail) => {
                println!("SKIP: live BTF unreadable ({detail}) — no bucket to prove");
                return;
            }
        };
        let btf = Btf::parse(bytes).expect("live BTF parses");
        let route = btf_route_ids_from_btf(&btf);
        let hits = u32::from(route.ids.contains_key("crypto_rng_reset"))
            + u32::from(route.missing.iter().any(|n| n == "crypto_rng_reset"))
            + u32::from(
                route
                    .incompatible
                    .iter()
                    .any(|d| d.symbol == "crypto_rng_reset"),
            );
        assert_eq!(hits, 1, "reset lands in exactly one bucket");
    }

    /// Core bucket fixture: exact `crypto_skcipher_encrypt`
    /// (validates), 2-arg `crypto_aead_encrypt` (arity drift),
    /// all other core symbols absent.
    fn core_bucket_fixture() -> Vec<u8> {
        let mut b = BtfBuild::new();
        // [1] INT s32 return.
        b.int_enc("int", 4, 32, 0, 1);
        // [2] STRUCT skcipher_request.
        let o_sk = b.str("skcipher_request");
        b.rec(o_sk, KIND_STRUCT, 0, false, 64);
        // [3] PTR → [2].
        b.rec(0, KIND_PTR, 0, false, 2);
        // [4] FUNC_PROTO 1-arg → [1]; aux (0,[3]).
        b.rec(0, KIND_FUNC_PROTO, 1, false, 1);
        b.word(0);
        b.word(3);
        // [5] FUNC crypto_skcipher_encrypt → [4].
        let o_enc = b.str("crypto_skcipher_encrypt");
        b.rec(o_enc, KIND_FUNC, 1, false, 4);
        // [6] FUNC_PROTO 2-arg → [1]; aux (0,[3]) × 2.
        b.rec(0, KIND_FUNC_PROTO, 2, false, 1);
        b.word(0);
        b.word(3);
        b.word(0);
        b.word(3);
        // [7] FUNC crypto_aead_encrypt → [6] (drifted arity).
        let o_aead = b.str("crypto_aead_encrypt");
        b.rec(o_aead, KIND_FUNC, 1, false, 6);
        b.finish()
    }

    #[test]
    fn core_buckets_partition_symbols() {
        // D4.1: exact hook validates, drifted hook lands
        // `incompatible` with its reason, absent hooks land
        // `missing` — every symbol in exactly one bucket.
        let bytes = core_bucket_fixture();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let core = btf_core_ids_from_btf(&btf);
        assert_eq!(core.ids.len(), 1);
        assert_eq!(core.ids["crypto_skcipher_encrypt"], 5);
        assert_eq!(core.missing.len(), KCRYPTO_SYMBOLS.len() - 2);
        assert!(!core.missing.contains(&"crypto_skcipher_encrypt".to_owned()));
        assert!(!core.missing.contains(&"crypto_aead_encrypt".to_owned()));
        assert_eq!(core.incompatible.len(), 1);
        assert_eq!(core.incompatible[0].symbol, "crypto_aead_encrypt");
        assert!(
            core.incompatible[0].reason.contains("exactly 1"),
            "arity reason carried: {}",
            core.incompatible[0].reason
        );
    }

    #[test]
    fn family_offsets_partial_need_skips_absent() {
        // D4.1: sk-only need resolves shared + sk words while an
        // absent aead member (dropped `cryptlen`) stays unread —
        // the fail-closed full resolution still refuses it.
        let bytes = crypto_fixture_inner(None, Some(("aead_request", "cryptlen")), &[]);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let need = FamilyNeed {
            sk: true,
            ..FamilyNeed::default()
        };
        let (off, darkened) =
            aggregate_offsets_from_btf_for(&btf, need).expect("partial need resolves");
        assert!(darkened.is_empty());
        assert_ne!(off.sk_req_base, 0);
        assert_ne!(off.tfm_alg, 0);
        assert_eq!(off.aead_cryptlen_off, 0);
        assert_eq!(off.ahash_nbytes_off, 0);
        assert_eq!(off.shash_base, 0);
        let err = aggregate_offsets_from_btf(&btf).expect_err("full need refuses");
        assert!(
            matches!(err, BtfError::MissingMember { .. }),
            "absent member refuses fail-closed: {err:?}"
        );
    }

    #[test]
    fn family_layout_failure_darkens_session_proceeds() {
        // D4.1: a moved aead first-member link darkens aead
        // (recorded reason, zeroed words) while the other
        // families resolve — the fail-closed full resolution
        // still refuses with the move named.
        let bytes = crypto_fixture(Some(("aead_request", "base")));
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let (off, darkened) =
            aggregate_offsets_from_btf_for(&btf, FamilyNeed::ALL).expect("darken, not refuse");
        assert_eq!(darkened.len(), 1);
        assert_eq!(darkened[0].family, CoreFamily::Aead);
        assert!(
            darkened[0].reason.contains("aead_request.base"),
            "link named: {}",
            darkened[0].reason
        );
        assert_eq!(off.aead_cryptlen_off, 0);
        assert_ne!(off.sk_req_base, 0);
        assert_ne!(off.ahash_nbytes_off, 0);
        // shash resolves @0 on this fixture (7.0 layout) — the
        // single-darken assertion above (not the word value)
        // proves it stayed lit.
        let err = aggregate_offsets_from_btf(&btf).expect_err("full need refuses");
        assert!(
            matches!(err, BtfError::FirstMemberMoved { .. }),
            "move refuses fail-closed: {err:?}"
        );
    }

    #[test]
    fn all_darkened_bind_set_proceeds_alloc_only() {
        // Tier-1 MAJOR: every needed bind failing darkens (recorded
        // reason, zeroed words) instead of refusing the session —
        // validated non-family hooks stay usable (detect succeeds
        // with >=1 validated hook) while the shared tail still
        // proves fail-closed. The legacy full-need wrapper still
        // refuses with the move named.
        let bytes = crypto_fixture_inner(None, Some(("skcipher_request", "base")), &[]);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let need = FamilyNeed {
            sk: true,
            ..FamilyNeed::default()
        };
        let (off, darkened) =
            aggregate_offsets_from_btf_for(&btf, need).expect("all-darkened proceeds");
        assert_eq!(darkened.len(), 1);
        assert_eq!(darkened[0].family, CoreFamily::SkCipher);
        assert!(
            darkened[0].reason.contains("skcipher_request"),
            "struct named: {}",
            darkened[0].reason
        );
        assert_eq!(off.sk_req_base, 0);
        assert_ne!(off.tfm_alg, 0);
        let err = aggregate_offsets_from_btf(&btf).expect_err("legacy wrapper refuses");
        assert!(
            matches!(err, BtfError::MissingMember { .. }),
            "absent member refuses fail-closed: {err:?}"
        );
        // Tier-1 MINOR: multi-family all-darkened (sk dropped, aead
        // moved) proceeds the same way, with both darkens recorded
        // in consultation order.
        let bytes = crypto_fixture_inner(
            Some(("aead_request", "base", 8)),
            Some(("skcipher_request", "base")),
            &[],
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let need = FamilyNeed {
            sk: true,
            aead: true,
            ..FamilyNeed::default()
        };
        let (off, darkened) =
            aggregate_offsets_from_btf_for(&btf, need).expect("multi-family all-darkened proceeds");
        assert_eq!(darkened.len(), 2);
        assert_eq!(darkened[0].family, CoreFamily::SkCipher);
        assert_eq!(darkened[1].family, CoreFamily::Aead);
        assert_eq!(off.sk_req_base, 0);
        assert_ne!(off.tfm_alg, 0);
    }

    #[test]
    fn strip_darkened_family_moves_hooks() {
        // D4.1: stripping moves the darkened family's hooks
        // `ids` → `incompatible` in BOTH resolutions with a
        // `layout unproven` reason; other hooks stay validated.
        let mut core = CoreResolution {
            ids: HashMap::from([
                ("crypto_skcipher_encrypt".to_owned(), 5),
                ("crypto_aead_encrypt".to_owned(), 7),
                ("crypto_alloc_tfm_node".to_owned(), 3),
            ]),
            missing: Vec::new(),
            incompatible: Vec::new(),
        };
        let mut route = RouteResolution {
            ids: HashMap::from([("crypto_ahash_update".to_owned(), 9)]),
            missing: Vec::new(),
            incompatible: Vec::new(),
        };
        let darken = FamilyDarken {
            family: CoreFamily::Aead,
            reason: "aead offsets unproven: boom".to_owned(),
            error: BtfError::BadBtf {
                reason: "boom".to_owned(),
            },
        };
        strip_darkened_family(&mut core, &mut route, &darken);
        assert_eq!(core.ids.len(), 2);
        assert!(!core.ids.contains_key("crypto_aead_encrypt"));
        assert_eq!(core.incompatible.len(), 1);
        assert_eq!(core.incompatible[0].symbol, "crypto_aead_encrypt");
        assert!(
            core.incompatible[0].reason.contains("layout unproven"),
            "reason: {}",
            core.incompatible[0].reason
        );
        assert_eq!(route.ids.len(), 1);
        assert!(route.incompatible.is_empty());
    }

    #[test]
    fn expected_attach_points_twin_rule_both_ways() {
        // L3 Y1: expected counts programs (one link per program,
        // twins included), so each validated AEAD main admits its
        // lengths twin — and only validated mains do. Unprivileged:
        // pure coverage construction, no BTF reads.
        let coverage_for = |core: &[&str], route: &[&str]| HookCoverage {
            core: CoreResolution {
                ids: core
                    .iter()
                    .enumerate()
                    .map(|(i, name)| ((*name).to_owned(), i as u32 + 1))
                    .collect(),
                missing: Vec::new(),
                incompatible: Vec::new(),
            },
            route: RouteResolution {
                ids: route
                    .iter()
                    .enumerate()
                    .map(|(i, name)| ((*name).to_owned(), i as u32 + 101))
                    .collect(),
                missing: Vec::new(),
                incompatible: Vec::new(),
            },
            darkened: Vec::new(),
        };
        // The twin rule derives from the program↔symbol table (never
        // a hardcoded total): every twin main is a core symbol, so
        // the `core.ids` lookup keys off the right bucket, and every
        // twin section is distinct from its main's (no entry
        // collision in the staged loader).
        for (twin_section, main) in KCRYPTO_TWIN_SECTIONS {
            assert!(
                KCRYPTO_SYMBOLS.contains(main),
                "twin main {main} is a core symbol"
            );
            assert_ne!(*twin_section, *main);
        }
        assert_eq!(KCRYPTO_TWIN_SECTIONS.len(), 2);
        // Full validation: 9 core + 14 route hooks + 2 twins.
        let full = coverage_for(KCRYPTO_SYMBOLS, KCRYPTO_ROUTE_SYMBOLS);
        assert_eq!(expected_attach_points(&full), 25);
        // Validated AEAD mains → twins counted (sparse rest: the
        // rule keys off the mains alone, not the full table).
        let aead_only = coverage_for(&["crypto_aead_encrypt", "crypto_aead_decrypt"], &[]);
        assert_eq!(expected_attach_points(&aead_only), 4);
        // One validated main → exactly its twin.
        let one_main = coverage_for(&["crypto_alloc_tfm_node", "crypto_aead_encrypt"], &[]);
        assert_eq!(expected_attach_points(&one_main), 3);
        // Missing mains → twins excluded (one side validated here
        // would still admit one; neither is, so zero).
        let no_aead = coverage_for(&["crypto_alloc_tfm_node", "crypto_skcipher_encrypt"], &[]);
        assert_eq!(expected_attach_points(&no_aead), 2);
        // No-AEAD boundary: route-only validation admits no twins.
        let route_only = coverage_for(&[], &["crypto_ahash_init", "crypto_rng_reset"]);
        assert_eq!(expected_attach_points(&route_only), 2);
        // Drifted/darkened mains → twins excluded: the mains sit in
        // `incompatible` (never `ids`), so the rule admits nothing.
        let mut dark = coverage_for(&["crypto_alloc_tfm_node", "crypto_aead_encrypt"], &[]);
        dark.core.incompatible.push(CoreDrift {
            symbol: "crypto_aead_decrypt".to_owned(),
            reason: "arity drift".to_owned(),
        });
        assert_eq!(expected_attach_points(&dark), 3);
        // Darkened through the production strip: AEAD validated
        // admits twins, then the family darken strips the mains and
        // the twins drop with them (same fate as the staged
        // loader's twin entries).
        let mut coverage = coverage_for(
            &[
                "crypto_alloc_tfm_node",
                "crypto_aead_encrypt",
                "crypto_aead_decrypt",
            ],
            &["crypto_rng_reset"],
        );
        assert_eq!(expected_attach_points(&coverage), 6);
        strip_darkened_family(
            &mut coverage.core,
            &mut coverage.route,
            &FamilyDarken {
                family: CoreFamily::Aead,
                reason: "aead offsets unproven: boom".to_owned(),
                error: BtfError::BadBtf {
                    reason: "boom".to_owned(),
                },
            },
        );
        assert_eq!(expected_attach_points(&coverage), 2);
    }

    #[test]
    fn setkey_leg_symbol_derives_from_route_table() {
        // AF gate-attach: the entry filter keys off the
        // index-parallel route tables, never hardcoded symbols —
        // exactly the two setkey-leg route symbols read true, every
        // other route symbol and every core symbol reads false.
        let mut leg_symbols = Vec::new();
        for symbol in KCRYPTO_ROUTE_SYMBOLS {
            if setkey_leg_symbol(symbol) {
                leg_symbols.push(*symbol);
            }
        }
        assert_eq!(
            leg_symbols,
            ["crypto_skcipher_setkey", "crypto_aead_setkey"]
        );
        for symbol in KCRYPTO_SYMBOLS {
            assert!(!setkey_leg_symbol(symbol), "{symbol}");
        }
        assert!(!setkey_leg_symbol("crypto_aead_encrypt_len"));
        assert!(!setkey_leg_symbol("nope"));
        // The program tables agree both ways (single source of
        // truth for the gated names).
        assert_eq!(SETKEY_LEG_PROGRAMS.len(), 2);
        assert_eq!(AEADLEN_TWIN_PROGRAMS.len(), 2);
        for program in SETKEY_LEG_PROGRAMS {
            assert!(is_setkey_leg(program));
            assert!(!is_aeadlen_twin(program));
        }
        for program in AEADLEN_TWIN_PROGRAMS {
            assert!(is_aeadlen_twin(program));
            assert!(!is_setkey_leg(program));
        }
    }

    #[test]
    fn twin_main_spellings_agree() {
        // AF2-1: the round-2 guard maps twin→main via
        // `core_symbol_for_program`'s explicit arms while the entry
        // filter and expectation read `KCRYPTO_TWIN_SECTIONS` — pin all
        // three spellings together so they can never desync into a
        // false refusal or a silent tier-2-gap miss.
        let guarded: Vec<&str> = AEADLEN_TWIN_PROGRAMS
            .iter()
            .map(|program| {
                core_symbol_for_program(program)
                    .unwrap_or_else(|| panic!("twin {program} unmappable"))
            })
            .collect();
        assert_eq!(guarded.len(), KCRYPTO_TWIN_SECTIONS.len());
        for (section, main) in KCRYPTO_TWIN_SECTIONS {
            assert_eq!(section.to_string(), format!("{main}_len"));
            assert!(guarded.contains(main), "{main}");
        }
    }

    #[test]
    fn expected_attach_points_for_subtracts_masked_only() {
        // AF gate-attach: the masked expectation is the unmasked
        // base minus validated-but-masked programs only — same rule
        // as the staged loader's entry filter. Unprivileged: pure
        // coverage construction, no BTF reads, no env reads (the
        // config passes explicitly, so no test pollutes another).
        use crate::perf_fields::FieldConfig;
        let coverage_for = |core: &[&str], route: &[&str]| HookCoverage {
            core: CoreResolution {
                ids: core
                    .iter()
                    .enumerate()
                    .map(|(i, name)| ((*name).to_owned(), i as u32 + 1))
                    .collect(),
                missing: Vec::new(),
                incompatible: Vec::new(),
            },
            route: RouteResolution {
                ids: route
                    .iter()
                    .enumerate()
                    .map(|(i, name)| ((*name).to_owned(), i as u32 + 101))
                    .collect(),
                missing: Vec::new(),
                incompatible: Vec::new(),
            },
            darkened: Vec::new(),
        };
        // Full validation: base 25; legacy None reads the base.
        let full = coverage_for(KCRYPTO_SYMBOLS, KCRYPTO_ROUTE_SYMBOLS);
        assert_eq!(expected_attach_points_for(&full, None), 25);
        // Unmasked configs read the base exactly (combined/default
        // behavior unchanged; p6-focus masks nothing).
        assert_eq!(
            expected_attach_points_for(&full, Some(FieldConfig::Combined)),
            25
        );
        assert_eq!(
            expected_attach_points_for(&full, Some(FieldConfig::P6TimestampFocus)),
            25
        );
        // Isolated configs drop exactly their masked programs.
        assert_eq!(
            expected_attach_points_for(&full, Some(FieldConfig::P2Only)),
            23
        );
        assert_eq!(
            expected_attach_points_for(&full, Some(FieldConfig::P3Only)),
            23
        );
        assert_eq!(
            expected_attach_points_for(&full, Some(FieldConfig::P1Only)),
            21
        );
        assert_eq!(
            expected_attach_points_for(&full, Some(FieldConfig::P4Only)),
            21
        );
        // Masked-but-never-validated subtracts nothing (no double
        // exclusion with missing/drifted/darkened): route-only
        // coverage without setkey symbols keeps its base under p3.
        let route_only = coverage_for(&[], &["crypto_ahash_init", "crypto_rng_reset"]);
        assert_eq!(expected_attach_points(&route_only), 2);
        assert_eq!(
            expected_attach_points_for(&route_only, Some(FieldConfig::P3Only)),
            2
        );
        assert_eq!(
            expected_attach_points_for(&route_only, Some(FieldConfig::P2Only)),
            2
        );
        // One validated setkey symbol under p3 drops exactly one.
        let one_setkey = coverage_for(&[], &["crypto_ahash_init", "crypto_aead_setkey"]);
        assert_eq!(
            expected_attach_points_for(&one_setkey, Some(FieldConfig::P3Only)),
            1
        );
        // Twins: validated mains under p2 drop their twins; p3
        // (aead resolved) keeps them.
        let aead_only = coverage_for(&["crypto_aead_encrypt", "crypto_aead_decrypt"], &[]);
        assert_eq!(
            expected_attach_points_for(&aead_only, Some(FieldConfig::P2Only)),
            2
        );
        assert_eq!(
            expected_attach_points_for(&aead_only, Some(FieldConfig::P3Only)),
            4
        );
        // Missing mains under p2: twins already excluded from the
        // base, nothing further to subtract.
        let no_aead = coverage_for(&["crypto_alloc_tfm_node", "crypto_skcipher_encrypt"], &[]);
        assert_eq!(
            expected_attach_points_for(&no_aead, Some(FieldConfig::P2Only)),
            2
        );
    }

    #[test]
    fn resolved_gate_refusal_ignores_masked_missing() {
        // AF round 2, rule 1: masked (Off) + Missing is the LEGIT
        // round-1 withhold — never refuse, however many gated
        // programs read Missing. Unprivileged: pure coverage +
        // status construction, no BTF reads, no env reads.
        use crate::perf_fields::FieldConfig;
        let core = core_for(KCRYPTO_SYMBOLS);
        let route = route_for(KCRYPTO_ROUTE_SYMBOLS);
        // p3-only masks the setkey legs: both Missing, twins Loaded.
        let statuses = vec![
            missing_status(SETKEY_LEG_PROGRAMS[0]),
            missing_status(SETKEY_LEG_PROGRAMS[1]),
            loaded_status(AEADLEN_TWIN_PROGRAMS[0]),
            loaded_status(AEADLEN_TWIN_PROGRAMS[1]),
        ];
        assert_eq!(
            resolved_gate_refusal(&core, &route, Some(FieldConfig::P3Only), &statuses),
            None
        );
        // p2-only masks the twins: mirror image.
        let statuses = vec![
            loaded_status(SETKEY_LEG_PROGRAMS[0]),
            loaded_status(SETKEY_LEG_PROGRAMS[1]),
            missing_status(AEADLEN_TWIN_PROGRAMS[0]),
            missing_status(AEADLEN_TWIN_PROGRAMS[1]),
        ];
        assert_eq!(
            resolved_gate_refusal(&core, &route, Some(FieldConfig::P2Only), &statuses),
            None
        );
        // p1-only masks both families: all four Missing, still legit.
        let statuses = SETKEY_LEG_PROGRAMS
            .iter()
            .chain(AEADLEN_TWIN_PROGRAMS.iter())
            .copied()
            .map(missing_status)
            .collect::<Vec<_>>();
        assert_eq!(
            resolved_gate_refusal(&core, &route, Some(FieldConfig::P1Only), &statuses),
            None
        );
    }

    #[test]
    fn resolved_gate_refusal_ignores_unvalidated_missing() {
        // AF round 2, rule 2: resolved + main/symbol NOT validated +
        // Missing is LEGIT (no entry possible; the UNPROVEN-GATE
        // verdict path handles credit) — never refuse.
        use crate::perf_fields::FieldConfig;
        // No AEAD mains validated, no setkey symbols validated.
        let core = core_for(&["crypto_alloc_tfm_node", "crypto_skcipher_encrypt"]);
        let route = route_for(&["crypto_ahash_init", "crypto_rng_reset"]);
        let all_missing = SETKEY_LEG_PROGRAMS
            .iter()
            .chain(AEADLEN_TWIN_PROGRAMS.iter())
            .copied()
            .map(missing_status)
            .collect::<Vec<_>>();
        // Resolved on one side each (p3: aead; p2: setkey), and both
        // sides (combined): no validated hook, no refusal.
        for config in [
            FieldConfig::P3Only,
            FieldConfig::P2Only,
            FieldConfig::Combined,
        ] {
            assert_eq!(
                resolved_gate_refusal(&core, &route, Some(config), &all_missing),
                None,
                "{config:?}"
            );
        }
    }

    #[test]
    fn resolved_gate_refusal_refuses_validated_missing() {
        // AF round 2, rule 3: resolved + validated + Missing is a
        // LINK/LOAD FAILURE — refuse loudly, naming program + gate +
        // symbol. `Unsupported` and absent (no status at all) refuse
        // likewise: any non-loaded outcome is never legit here.
        use crate::perf_fields::FieldConfig;
        let core = core_for(KCRYPTO_SYMBOLS);
        let route = route_for(KCRYPTO_ROUTE_SYMBOLS);
        // p3-only (aead resolved): enc twin Missing refuses.
        let statuses = vec![
            loaded_status(AEADLEN_TWIN_PROGRAMS[1]),
            missing_status(AEADLEN_TWIN_PROGRAMS[0]),
        ];
        let err = resolved_gate_refusal(&core, &route, Some(FieldConfig::P3Only), &statuses)
            .expect("validated resolved Missing refuses");
        assert!(
            matches!(err, ConfiguredError::ResolvedGateUnattached { .. }),
            "typed refusal, got {err:?}"
        );
        let text = err.to_string();
        assert!(text.contains("kcrypto_aeadenc_len"), "{text}");
        assert!(text.contains("aead_len_ok"), "{text}");
        assert!(text.contains("crypto_aead_encrypt"), "{text}");
        // p2-only (setkey resolved): aead setkey leg Missing refuses.
        let statuses = vec![
            loaded_status(SETKEY_LEG_PROGRAMS[0]),
            missing_status(SETKEY_LEG_PROGRAMS[1]),
        ];
        let err = resolved_gate_refusal(&core, &route, Some(FieldConfig::P2Only), &statuses)
            .expect("validated resolved Missing refuses");
        let text = err.to_string();
        assert!(text.contains("kcrypto_setkey_aead"), "{text}");
        assert!(text.contains("setkey_ok"), "{text}");
        assert!(text.contains("crypto_aead_setkey"), "{text}");
        // A verifier/capability refusal refuses with its reason.
        let statuses = vec![PointStatus::Unsupported {
            name: AEADLEN_TWIN_PROGRAMS[0].to_owned(),
            detail: "verifier".to_owned(),
        }];
        let err = resolved_gate_refusal(&core, &route, Some(FieldConfig::P3Only), &statuses)
            .expect("validated resolved Unsupported refuses");
        assert!(err.to_string().contains("unsupported:verifier"), "{err}");
        // No status at all (program absent from the object) refuses.
        let err = resolved_gate_refusal(&core, &route, Some(FieldConfig::P3Only), &[])
            .expect("validated resolved absent refuses");
        assert!(err.to_string().contains("absent"), "{err}");
    }

    #[test]
    fn resolved_gate_refusal_accepts_validated_loaded() {
        // AF round 2, rule 4: resolved + validated + Loaded is normal
        // — proceed. Qualified kernels (all validated, links succeed)
        // behave byte-identically to round 1: the check returns None
        // and prints nothing.
        use crate::perf_fields::FieldConfig;
        let core = core_for(KCRYPTO_SYMBOLS);
        let route = route_for(KCRYPTO_ROUTE_SYMBOLS);
        let all_loaded = SETKEY_LEG_PROGRAMS
            .iter()
            .chain(AEADLEN_TWIN_PROGRAMS.iter())
            .copied()
            .map(loaded_status)
            .collect::<Vec<_>>();
        // Combined and p6-focus resolve everything and mask nothing.
        for config in [FieldConfig::Combined, FieldConfig::P6TimestampFocus] {
            assert_eq!(
                resolved_gate_refusal(&core, &route, Some(config), &all_loaded),
                None,
                "{config:?}"
            );
        }
    }

    #[test]
    fn resolved_gate_refusal_ignores_legacy_none() {
        // AF round 2, rule 5: `None` (legacy/unset env) is base
        // behavior exactly as today — never refuse (no mask to
        // consult), even with every hook validated and every gated
        // program Missing.
        let core = core_for(KCRYPTO_SYMBOLS);
        let route = route_for(KCRYPTO_ROUTE_SYMBOLS);
        let all_missing = SETKEY_LEG_PROGRAMS
            .iter()
            .chain(AEADLEN_TWIN_PROGRAMS.iter())
            .copied()
            .map(missing_status)
            .collect::<Vec<_>>();
        assert_eq!(
            resolved_gate_refusal(&core, &route, None, &all_missing),
            None
        );
    }

    #[test]
    fn resolved_gate_refusal_ignores_darkened() {
        // AF round 2, darkened families: mains stripped from
        // `core.ids` (into `incompatible` with `layout unproven`
        // reasons) read through the unvalidated rule — never refuse,
        // and the existing Partial path is unchanged.
        use crate::perf_fields::FieldConfig;
        let mut core = core_for(&["crypto_alloc_tfm_node", "crypto_skcipher_encrypt"]);
        core.incompatible = vec![
            CoreDrift {
                symbol: "crypto_aead_encrypt".to_owned(),
                reason: "layout unproven: aead offsets".to_owned(),
            },
            CoreDrift {
                symbol: "crypto_aead_decrypt".to_owned(),
                reason: "layout unproven: aead offsets".to_owned(),
            },
        ];
        let route = route_for(KCRYPTO_ROUTE_SYMBOLS);
        let statuses = vec![
            missing_status(AEADLEN_TWIN_PROGRAMS[0]),
            missing_status(AEADLEN_TWIN_PROGRAMS[1]),
        ];
        assert_eq!(
            resolved_gate_refusal(&core, &route, Some(FieldConfig::P3Only), &statuses),
            None
        );
    }

    #[test]
    fn gated_attach_refusal_refuses_failed() {
        // AF round 3: gated + attach-Failed refuses bring-up — the
        // tier-2 hole (loaded OK, `link_create` failed, another
        // program attached). Typed variant naming program + gate +
        // symbol + attach detail. Unprivileged: pure construction.
        let gated = vec![GatedProgram {
            program: AEADLEN_TWIN_PROGRAMS[0].to_owned(),
            gate: "aead_len_ok".to_owned(),
            symbol: "crypto_aead_encrypt".to_owned(),
        }];
        // The gated twin failed its link; an ungated main attached
        // (the at-least-one rule would otherwise return a live
        // sensor) — still refuses.
        let points = vec![
            attached_point("kcrypto_aeadenc"),
            failed_point(AEADLEN_TWIN_PROGRAMS[0], "ENOMEM"),
        ];
        let err = gated_attach_refusal(&gated, &points).expect("gated attach-Failed refuses");
        assert!(
            matches!(err, ConfiguredError::ResolvedGateUnattached { .. }),
            "typed refusal, got {err:?}"
        );
        let text = err.to_string();
        assert!(text.contains("kcrypto_aeadenc_len"), "{text}");
        assert!(text.contains("aead_len_ok"), "{text}");
        assert!(text.contains("crypto_aead_encrypt"), "{text}");
        assert!(text.contains("attach failed: ENOMEM"), "{text}");
        // Setkey-leg side: same rule, other gate.
        let gated = vec![GatedProgram {
            program: SETKEY_LEG_PROGRAMS[1].to_owned(),
            gate: "setkey_ok".to_owned(),
            symbol: "crypto_aead_setkey".to_owned(),
        }];
        let points = vec![
            attached_point("kcrypto_aeadenc"),
            failed_point(SETKEY_LEG_PROGRAMS[1], "EPERM"),
        ];
        let err = gated_attach_refusal(&gated, &points).expect("gated attach-Failed refuses");
        let text = err.to_string();
        assert!(text.contains("kcrypto_setkey_aead"), "{text}");
        assert!(text.contains("setkey_ok"), "{text}");
        assert!(text.contains("crypto_aead_setkey"), "{text}");
        assert!(text.contains("attach failed: EPERM"), "{text}");
    }

    #[test]
    fn gated_attach_refusal_refuses_absent() {
        // AF round 3: gated + absent outcome refuses defensively —
        // both no point entry at all and a point with no attach
        // outcome (the attach loop never saw the program).
        let gated = vec![GatedProgram {
            program: AEADLEN_TWIN_PROGRAMS[0].to_owned(),
            gate: "aead_len_ok".to_owned(),
            symbol: "crypto_aead_encrypt".to_owned(),
        }];
        // No point entry for the gated program (only an attached
        // ungated main) refuses.
        let points = vec![attached_point("kcrypto_aeadenc")];
        let err = gated_attach_refusal(&gated, &points).expect("gated absent-entry refuses");
        assert!(
            matches!(err, ConfiguredError::ResolvedGateUnattached { .. }),
            "typed refusal, got {err:?}"
        );
        assert!(err.to_string().contains("attach entry absent"), "{err}");
        // A point entry with no attach outcome refuses likewise.
        let points = vec![
            attached_point("kcrypto_aeadenc"),
            ConfiguredPoint {
                name: AEADLEN_TWIN_PROGRAMS[0].to_owned(),
                load: loaded_status(AEADLEN_TWIN_PROGRAMS[0]),
                attach: None,
            },
        ];
        let err = gated_attach_refusal(&gated, &points).expect("gated outcome-None refuses");
        assert!(err.to_string().contains("attach outcome absent"), "{err}");
    }

    #[test]
    fn gated_attach_refusal_accepts_attached() {
        // AF round 3: gated + Attached proceeds — qualified kernels
        // (all validated, all links succeed) behave byte-identically
        // to round 2: the check returns None and prints nothing.
        let gated = vec![
            GatedProgram {
                program: SETKEY_LEG_PROGRAMS[0].to_owned(),
                gate: "setkey_ok".to_owned(),
                symbol: "crypto_skcipher_setkey".to_owned(),
            },
            GatedProgram {
                program: AEADLEN_TWIN_PROGRAMS[0].to_owned(),
                gate: "aead_len_ok".to_owned(),
                symbol: "crypto_aead_encrypt".to_owned(),
            },
        ];
        let points = vec![
            attached_point(SETKEY_LEG_PROGRAMS[0]),
            attached_point(AEADLEN_TWIN_PROGRAMS[0]),
            attached_point("kcrypto_aeadenc"),
        ];
        assert_eq!(gated_attach_refusal(&gated, &points), None);
    }

    #[test]
    fn gated_attach_refusal_ignores_ungated_partial() {
        // AF round 3: non-gated partial attach keeps the at-least-one
        // rule — an ungated Failed outcome never refuses when every
        // gated recorder attached (Partial coverage path preserved).
        let gated = vec![GatedProgram {
            program: AEADLEN_TWIN_PROGRAMS[0].to_owned(),
            gate: "aead_len_ok".to_owned(),
            symbol: "crypto_aead_encrypt".to_owned(),
        }];
        let points = vec![
            attached_point(AEADLEN_TWIN_PROGRAMS[0]),
            failed_point("kcrypto_skdec", "ENOMEM"),
        ];
        assert_eq!(gated_attach_refusal(&gated, &points), None);
        // Empty gated list (masked/legacy configs carry nothing):
        // any partial attach proceeds.
        let points = vec![
            attached_point("kcrypto_aeadenc"),
            failed_point("kcrypto_skdec", "ENOMEM"),
        ];
        assert_eq!(gated_attach_refusal(&[], &points), None);
    }

    #[test]
    fn gated_carry_derivation_agreement() {
        // AF round 3: the carried gated list derives by the SAME rule
        // as rounds 1–2 (never a second spelling) — setkey legs via
        // `SETKEY_LEG_PROGRAMS` → `route_symbol_for_program` →
        // `route.ids`, twins via `AEADLEN_TWIN_PROGRAMS` →
        // `core_symbol_for_program` → `core.ids`, masks via
        // `mask_for` on `ApiReturns` — in canonical order (setkey
        // legs, then AEAD twins). Twin side included: carried twin
        // mains agree with `KCRYPTO_TWIN_SECTIONS` (the AF2-1 pin
        // extended to the carried list).
        use crate::perf_fields::FieldConfig;
        let core = core_for(KCRYPTO_SYMBOLS);
        let route = route_for(KCRYPTO_ROUTE_SYMBOLS);
        // Combined (nothing masked): all four, canonical order.
        let gated = gated_programs(&core, &route, FieldConfig::Combined);
        assert_eq!(
            gated,
            vec![
                (
                    SETKEY_LEG_PROGRAMS[0],
                    "setkey_ok",
                    route_symbol_for_program(SETKEY_LEG_PROGRAMS[0]).unwrap(),
                ),
                (
                    SETKEY_LEG_PROGRAMS[1],
                    "setkey_ok",
                    route_symbol_for_program(SETKEY_LEG_PROGRAMS[1]).unwrap(),
                ),
                (
                    AEADLEN_TWIN_PROGRAMS[0],
                    "aead_len_ok",
                    core_symbol_for_program(AEADLEN_TWIN_PROGRAMS[0]).unwrap(),
                ),
                (
                    AEADLEN_TWIN_PROGRAMS[1],
                    "aead_len_ok",
                    core_symbol_for_program(AEADLEN_TWIN_PROGRAMS[1]).unwrap(),
                ),
            ]
        );
        // Twin side agrees with the twin-sections table mains.
        let twin_mains: Vec<&str> = KCRYPTO_TWIN_SECTIONS
            .iter()
            .map(|(_, main)| *main)
            .collect();
        let carried_mains: Vec<&str> = gated[2..].iter().map(|(_, _, main)| *main).collect();
        assert_eq!(carried_mains, twin_mains);
        // p3-only masks the setkey legs: twins only.
        let gated = gated_programs(&core, &route, FieldConfig::P3Only);
        assert_eq!(gated.len(), 2);
        assert!(gated.iter().all(|(_, gate, _)| *gate == "aead_len_ok"));
        // p2-only masks the twins: setkey legs only.
        let gated = gated_programs(&core, &route, FieldConfig::P2Only);
        assert_eq!(gated.len(), 2);
        assert!(gated.iter().all(|(_, gate, _)| *gate == "setkey_ok"));
        // p1-only masks both families: nothing carried, nothing to
        // refuse at attach (round-1 withhold stays legit).
        assert!(gated_programs(&core, &route, FieldConfig::P1Only).is_empty());
        // Unvalidated hooks (no AEAD mains, no setkey symbols):
        // nothing carried under any resolving config.
        let core = core_for(&["crypto_alloc_tfm_node", "crypto_skcipher_encrypt"]);
        let route = route_for(&["crypto_ahash_init", "crypto_rng_reset"]);
        for config in [
            FieldConfig::P3Only,
            FieldConfig::P2Only,
            FieldConfig::Combined,
        ] {
            assert!(
                gated_programs(&core, &route, config).is_empty(),
                "{config:?}"
            );
        }
        // Darkened AEAD family (mains stripped from `core.ids`):
        // no twin carried — the existing Partial path is unchanged.
        let mut core = core_for(&["crypto_alloc_tfm_node", "crypto_skcipher_encrypt"]);
        core.incompatible = vec![CoreDrift {
            symbol: "crypto_aead_encrypt".to_owned(),
            reason: "layout unproven: aead offsets".to_owned(),
        }];
        let route = route_for(KCRYPTO_ROUTE_SYMBOLS);
        let gated = gated_programs(&core, &route, FieldConfig::Combined);
        assert!(
            gated
                .iter()
                .all(|(program, _, _)| !is_aeadlen_twin(program))
        );
        // Load/attach scope agreement: the round-2 guard consults
        // exactly the carried triples — with every gated program
        // Missing, refusal fires iff the carried list is non-empty.
        let core = core_for(KCRYPTO_SYMBOLS);
        let route = route_for(KCRYPTO_ROUTE_SYMBOLS);
        for config in [
            FieldConfig::Combined,
            FieldConfig::P6TimestampFocus,
            FieldConfig::P3Only,
            FieldConfig::P2Only,
            FieldConfig::P1Only,
            FieldConfig::P4Only,
        ] {
            let carried = gated_programs(&core, &route, config);
            let all_missing = SETKEY_LEG_PROGRAMS
                .iter()
                .chain(AEADLEN_TWIN_PROGRAMS.iter())
                .copied()
                .map(missing_status)
                .collect::<Vec<_>>();
            assert_eq!(
                resolved_gate_refusal(&core, &route, Some(config), &all_missing).is_some(),
                !carried.is_empty(),
                "{config:?}"
            );
        }
    }

    #[test]
    fn carried_gated_none_is_empty() {
        // AF3-1: legacy `None` carries no triples across the stage
        // boundary — the attach guard iterates zero triples and never
        // refuses (mirrors the load guard's early-`None`).
        use crate::perf_fields::FieldConfig;
        let core = core_for(KCRYPTO_SYMBOLS);
        let route = route_for(KCRYPTO_ROUTE_SYMBOLS);
        assert!(carried_gated_programs(&core, &route, None).is_empty());
        // Sanity: a masked config carries its gated triples through
        // the same helper (p3-only: setkey masked, so the AEAD twins
        // are the gated ones).
        let carried = carried_gated_programs(&core, &route, Some(FieldConfig::P3Only));
        assert_eq!(carried.len(), AEADLEN_TWIN_PROGRAMS.len());
        assert!(
            carried
                .iter()
                .all(|triple| is_aeadlen_twin(&triple.program))
        );
    }

    /// Core buckets validating exactly `names` (AF round-2 refusal
    /// tests: pure construction, no BTF reads).
    fn core_for(names: &[&str]) -> CoreResolution {
        CoreResolution {
            ids: names
                .iter()
                .enumerate()
                .map(|(i, name)| ((*name).to_owned(), i as u32 + 1))
                .collect(),
            missing: Vec::new(),
            incompatible: Vec::new(),
        }
    }

    /// Route buckets validating exactly `names` (same seam as
    /// [`core_for`]).
    fn route_for(names: &[&str]) -> RouteResolution {
        RouteResolution {
            ids: names
                .iter()
                .enumerate()
                .map(|(i, name)| ((*name).to_owned(), i as u32 + 101))
                .collect(),
            missing: Vec::new(),
            incompatible: Vec::new(),
        }
    }

    /// A `Loaded` load verdict for `program` (refusal-test seam).
    fn loaded_status(program: &str) -> PointStatus {
        PointStatus::Loaded {
            name: program.to_owned(),
        }
    }

    /// A `Missing` load verdict for `program` (refusal-test seam).
    fn missing_status(program: &str) -> PointStatus {
        PointStatus::Missing {
            name: program.to_owned(),
        }
    }

    /// An attached point for `program` (round-3 refusal-test seam:
    /// `Loaded` + `Attached`).
    fn attached_point(program: &str) -> ConfiguredPoint {
        ConfiguredPoint {
            name: program.to_owned(),
            load: loaded_status(program),
            attach: Some(AttachOutcome::Attached),
        }
    }

    /// A link-failed point for `program` (round-3 refusal-test seam:
    /// `Loaded` + `Failed`).
    fn failed_point(program: &str, detail: &str) -> ConfiguredPoint {
        ConfiguredPoint {
            name: program.to_owned(),
            load: loaded_status(program),
            attach: Some(AttachOutcome::Failed {
                detail: detail.to_owned(),
            }),
        }
    }

    #[test]
    fn unvalidated_points_name_all_symbols() {
        // D4.1: the zero-validated refusal diagnoses every
        // symbol — drifted read `Unsupported` with reasons,
        // the rest `Missing`.
        let core = CoreResolution {
            ids: HashMap::new(),
            missing: vec!["crypto_skcipher_encrypt".to_owned()],
            incompatible: vec![CoreDrift {
                symbol: "crypto_aead_encrypt".to_owned(),
                reason: "arity drift".to_owned(),
            }],
        };
        let route = RouteResolution {
            ids: HashMap::new(),
            missing: KCRYPTO_ROUTE_SYMBOLS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            incompatible: Vec::new(),
        };
        let points = unvalidated_points(&core, &route);
        assert_eq!(
            points.len(),
            KCRYPTO_SYMBOLS.len() + KCRYPTO_ROUTE_SYMBOLS.len()
        );
        let aead = points
            .iter()
            .find(|p| p.name == "crypto_aead_encrypt")
            .expect("drifted hook present");
        assert!(
            matches!(&aead.load, PointStatus::Unsupported { detail, .. }
                if detail.contains("arity drift")),
            "reason carried: {:?}",
            aead.load
        );
        assert!(aead.attach.is_none());
        let sk = points
            .iter()
            .find(|p| p.name == "crypto_skcipher_encrypt")
            .expect("missing hook present");
        assert!(matches!(sk.load, PointStatus::Missing { .. }));
    }

    #[test]
    fn route_rival_root_lands_incompatible() {
        // R2-M1 at the resolver: a route hook rooted in a rival
        // same-named def is present-but-unbindable — it lands in
        // `incompatible` (never attached, never `missing`); the
        // other four symbols stay `missing` on this bare image.
        let mut b = BtfBuild::new();
        b.int_enc("int", 4, 32, 0, 1); // [1] s32 ret
        let o_req = b.str("ahash_request");
        b.rec(o_req, KIND_STRUCT, 0, false, 64); // [2] entry
        b.rec(o_req, KIND_STRUCT, 0, false, 128); // [3] rival
        b.rec(0, KIND_PTR, 0, false, 3); // [4] PTR -> rival
        b.rec(0, KIND_FUNC_PROTO, 1, false, 1); // [5]
        b.word(0);
        b.word(4);
        let o_init = b.str("crypto_ahash_init");
        b.rec(o_init, KIND_FUNC, 1, false, 5); // [6]
        let bytes = b.finish();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let route = btf_route_ids_from_btf(&btf);
        assert!(route.ids.is_empty());
        assert_eq!(route.missing.len(), KCRYPTO_ROUTE_SYMBOLS.len() - 1);
        assert!(!route.missing.contains(&"crypto_ahash_init".to_owned()));
        assert_eq!(route.incompatible.len(), 1);
        assert_eq!(route.incompatible[0].symbol, "crypto_ahash_init");
        assert!(
            route.incompatible[0].reason.contains("rival"),
            "reason names the rival root: {}",
            route.incompatible[0].reason
        );
    }

    /// Akcipher route-gate fixture (tier-2 MAJOR#2): both sync FUNCs
    /// share one exact 5-arg `(tfm, src, slen, dst, dlen)` prototype
    /// with an s32 return; `members` shapes the `crypto_akcipher`
    /// STRUCT (`&[("base", 4, 8)]` valid, `&[]` dropped, base
    /// retyped to [1] misshapen). Ids positional: [1] INT u32,
    /// [2] INT s32, [3] INT u8, [4] STRUCT `crypto_tfm` (bare,
    /// 64B), [5] STRUCT `crypto_akcipher` (128B), [6] PTR→akcipher,
    /// [7]/[8] buffer PTRs, [9] FUNC_PROTO, [10]/[11] the two FUNCs.
    fn akcipher_route_fixture(members: &[(&str, u32, u32)]) -> Vec<u8> {
        let mut b = BtfBuild::new();
        b.int_enc("unsigned int", 4, 32, 0, 0); // [1]
        b.int_enc("int", 4, 32, 0, 1); // [2]
        b.int_enc("unsigned char", 1, 8, 0, 0); // [3]
        let o_tfm = b.str("crypto_tfm");
        b.rec(o_tfm, KIND_STRUCT, 0, false, 64); // [4]
        let shape = |_: &str, _: &str, ty: u32| -> Option<u32> { Some(ty) };
        let at = |_: &str, _: &str, byte: u32| -> u32 { byte };
        emit_struct(&mut b, &shape, &at, "crypto_akcipher", members, 128); // [5]
        b.rec(0, KIND_PTR, 0, false, 5); // [6]
        b.rec(0, KIND_PTR, 0, false, 3); // [7]
        b.rec(0, KIND_PTR, 0, false, 3); // [8]
        b.rec(0, KIND_FUNC_PROTO, 5, false, 2); // [9]
        for ty in [6u32, 7, 1, 8, 1] {
            b.word(0);
            b.word(ty);
        }
        for name in [
            "crypto_akcipher_sync_encrypt",
            "crypto_akcipher_sync_decrypt",
        ] {
            let o_func = b.str(name);
            b.rec(o_func, KIND_FUNC, 0, false, 9); // [10]/[11]
        }
        b.finish()
    }

    #[test]
    fn akcipher_base_from_btf_proves_link() {
        // Direct core proof: valid link resolves @ 8, a dropped
        // `base` refuses MissingMember, a u32-typed `base`
        // refuses misshapen (not an embedded STRUCT).
        let bytes = akcipher_route_fixture(&[("base", 4, 8)]);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(akcipher_base_from_btf(&btf).expect("valid link proves"), 8);
        let bytes = akcipher_route_fixture(&[]);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(
            akcipher_base_from_btf(&btf).expect_err("dropped base must refuse"),
            BtfError::MissingMember {
                type_name: "crypto_akcipher".to_owned(),
                member: "base".to_owned(),
            }
        );
        let bytes = akcipher_route_fixture(&[("base", 1, 8)]);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = akcipher_base_from_btf(&btf).expect_err("misshapen base must refuse");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("not embedded STRUCT")),
            "names the misshapen link: {err:?}"
        );
    }

    #[test]
    fn route_akcipher_pair_attaches_with_proven_link() {
        // Valid prototypes + proven link: both hooks validate; the
        // other six symbols stay missing on this bare image.
        let bytes = akcipher_route_fixture(&[("base", 4, 8)]);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let route = btf_route_ids_from_btf(&btf);
        assert_eq!(route.ids.len(), 2);
        assert!(route.ids.contains_key("crypto_akcipher_sync_encrypt"));
        assert!(route.ids.contains_key("crypto_akcipher_sync_decrypt"));
        assert!(route.incompatible.is_empty());
        assert_eq!(route.missing.len(), KCRYPTO_ROUTE_SYMBOLS.len() - 2);
    }

    #[test]
    fn route_akcipher_pair_dark_without_base_member() {
        // Valid prototypes + dropped `base`: BOTH hooks land
        // `incompatible` with the link refusal named (loud, never
        // attached) — while the other six symbols stay plainly
        // missing (the link gate touches akcipher hooks only).
        let bytes = akcipher_route_fixture(&[]);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let route = btf_route_ids_from_btf(&btf);
        assert!(route.ids.is_empty());
        assert_eq!(route.incompatible.len(), 2);
        for drift in &route.incompatible {
            assert!(
                is_akcipher_route(&drift.symbol),
                "only akcipher hooks gate: {}",
                drift.symbol
            );
            assert!(
                drift.reason.contains("crypto_akcipher.base link unproven"),
                "reason names the link refusal: {}",
                drift.reason
            );
        }
        assert_eq!(route.missing.len(), KCRYPTO_ROUTE_SYMBOLS.len() - 2);
    }

    #[test]
    fn route_akcipher_pair_dark_with_misshapen_base() {
        // Valid prototypes + u32-typed `base` (not an embedded
        // STRUCT): same dark pair, same loud bucket.
        let bytes = akcipher_route_fixture(&[("base", 1, 8)]);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let route = btf_route_ids_from_btf(&btf);
        assert!(route.ids.is_empty());
        assert_eq!(route.incompatible.len(), 2);
        assert!(
            route
                .incompatible
                .iter()
                .all(|drift| drift.reason.contains("crypto_akcipher.base link unproven")),
            "reasons name the link refusal: {:?}",
            route.incompatible
        );
        assert_eq!(route.missing.len(), KCRYPTO_ROUTE_SYMBOLS.len() - 2);
    }

    #[test]
    fn route_non_akcipher_ignores_missing_akcipher_link() {
        // Route scope cuts both ways: with NO akcipher types at all
        // (no FUNCs, no STRUCTs), a valid `crypto_ahash_init` hook
        // still validates — akcipher absence touches nothing else.
        let mut b = BtfBuild::new();
        b.int_enc("int", 4, 32, 0, 1); // [1] s32 ret
        let o_req = b.str("ahash_request");
        b.rec(o_req, KIND_STRUCT, 0, false, 64); // [2] entry
        b.rec(0, KIND_PTR, 0, false, 2); // [3] PTR -> entry
        b.rec(0, KIND_FUNC_PROTO, 1, false, 1); // [4]
        b.word(0);
        b.word(3);
        let o_init = b.str("crypto_ahash_init");
        b.rec(o_init, KIND_FUNC, 0, false, 4); // [5]
        let bytes = b.finish();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let route = btf_route_ids_from_btf(&btf);
        assert_eq!(route.ids.len(), 1);
        assert!(route.ids.contains_key("crypto_ahash_init"));
        assert!(route.incompatible.is_empty());
        assert_eq!(route.missing.len(), KCRYPTO_ROUTE_SYMBOLS.len() - 1);
    }

    /// T07-R4-N1 fixture: full lifecycle image whose
    /// `crypto_tfm.refcnt` is a 4-byte kind-flagged UNION of a
    /// full-width `raw` u32 view and a 16-bit bitfield view at bit
    /// offset 8, in `raw_first` member order. The bitfield overlaps
    /// word 0 ([8,24) ⊂ [0,32)) without proving it.
    fn lifecycle_union_bitfield_fixture(raw_first: bool) -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_UNION};
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT char.
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        // [3] UNION counter_u (kind-flagged): bitfield member word
        // carries (width << 24) | bit_offset per `linux/btf.h`.
        let v0 = b.str("v0");
        let v1 = b.str("v1");
        let u_name = b.str("counter_u");
        let bitfield_word = (16u32 << 24) | 8;
        b.rec(u_name, KIND_UNION, 2, true, 4);
        if raw_first {
            b.member(v0, 1, 0);
            b.member(v1, 1, bitfield_word);
        } else {
            b.member(v0, 1, bitfield_word);
            b.member(v1, 1, 0);
        }
        // [4] ARRAY char[64].
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(64);
        // [5] STRUCT crypto_alg { cra_driver_name: [4] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_drv = b.str("cra_driver_name");
        let o_aname = b.str("cra_name");
        b.rec(o_alg, KIND_STRUCT, 2, false, 256);
        b.member(o_aname, 4, 60 * 8);
        b.member(o_drv, 4, 188 * 8);
        // [6] PTR -> [5].
        b.rec(0, KIND_PTR, 0, false, 5);
        // [7] STRUCT crypto_tfm { __crt_alg: [6] @32, refcnt: [3] @40 }.
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        let o_refcnt = b.str("refcnt");
        b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
        b.member(o_crt, 6, 32 * 8);
        b.member(o_refcnt, 3, 40 * 8);
        // [8] PTR -> [7].
        b.rec(0, KIND_PTR, 0, false, 7);
        // [9] async, [10] sreq, [11] sk.
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        b.rec(o_async, KIND_STRUCT, 2, false, 64);
        b.member(o_tfm_m, 8, 32 * 8);
        b.member(o_flags, 1, 40 * 8);
        let o_req = b.str("skcipher_request");
        let o_cryptlen = b.str("cryptlen");
        let o_base = b.str("base");
        b.rec(o_req, KIND_STRUCT, 2, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_base, 9, 32 * 8);
        let o_sk = b.str("crypto_skcipher");
        b.rec(o_sk, KIND_STRUCT, 1, false, 72);
        b.member(o_base, 7, 8 * 8);
        b.finish()
    }

    /// T07-R4-N1 fixture: full lifecycle image whose
    /// `crypto_tfm.refcnt` is a 4-byte UNION (no kind flag) of a
    /// full-width `raw` u32 view at bit 0 and a u16 view at bit
    /// offset 16, in `raw_first` member order. The u16 overlaps
    /// word 0 ([16,32) ⊂ [0,32)) without proving it.
    fn lifecycle_union_offset_fixture(raw_first: bool) -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_UNION};
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT char, [3] INT u16.
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        b.int_enc("", 2, 16, 0, 1);
        // [4] UNION counter_u { raw @0, narrow @16 }.
        let v0 = b.str("v0");
        let v1 = b.str("v1");
        let u_name = b.str("counter_u");
        b.rec(u_name, KIND_UNION, 2, false, 4);
        if raw_first {
            b.member(v0, 1, 0);
            b.member(v1, 3, 16);
        } else {
            b.member(v0, 3, 16);
            b.member(v1, 1, 0);
        }
        // [5] ARRAY char[64].
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(64);
        // [6] STRUCT crypto_alg { cra_driver_name: [5] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_drv = b.str("cra_driver_name");
        let o_aname = b.str("cra_name");
        b.rec(o_alg, KIND_STRUCT, 2, false, 256);
        b.member(o_aname, 5, 60 * 8);
        b.member(o_drv, 5, 188 * 8);
        // [7] PTR -> [6].
        b.rec(0, KIND_PTR, 0, false, 6);
        // [8] STRUCT crypto_tfm { __crt_alg: [7] @32, refcnt: [4] @40 }.
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        let o_refcnt = b.str("refcnt");
        b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
        b.member(o_crt, 7, 32 * 8);
        b.member(o_refcnt, 4, 40 * 8);
        // [9] PTR -> [8].
        b.rec(0, KIND_PTR, 0, false, 8);
        // [10] async, [11] sreq, [12] sk.
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        b.rec(o_async, KIND_STRUCT, 2, false, 64);
        b.member(o_tfm_m, 9, 32 * 8);
        b.member(o_flags, 1, 40 * 8);
        let o_req = b.str("skcipher_request");
        let o_cryptlen = b.str("cryptlen");
        let o_base = b.str("base");
        b.rec(o_req, KIND_STRUCT, 2, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_base, 10, 32 * 8);
        let o_sk = b.str("crypto_skcipher");
        b.rec(o_sk, KIND_STRUCT, 1, false, 72);
        b.member(o_base, 8, 8 * 8);
        b.finish()
    }

    #[test]
    fn synthetic_lifecycle_union_bitfield_raw_first_refuses() {
        let bytes = lifecycle_union_bitfield_fixture(true);
        assert!(
            resolve_lifecycle_offsets_from(&bytes).is_err(),
            "raw-first union must refuse the overlapping bitfield sibling"
        );
    }

    #[test]
    fn synthetic_lifecycle_union_bitfield_narrow_first_refuses() {
        let bytes = lifecycle_union_bitfield_fixture(false);
        assert!(
            resolve_lifecycle_offsets_from(&bytes).is_err(),
            "narrow-first union must refuse regardless of order"
        );
    }

    #[test]
    fn synthetic_lifecycle_union_offset_raw_first_refuses() {
        let bytes = lifecycle_union_offset_fixture(true);
        assert!(
            resolve_lifecycle_offsets_from(&bytes).is_err(),
            "raw-first union must refuse the overlapping u16-at-16 sibling"
        );
    }

    #[test]
    fn synthetic_lifecycle_union_offset_narrow_first_refuses() {
        let bytes = lifecycle_union_offset_fixture(false);
        assert!(
            resolve_lifecycle_offsets_from(&bytes).is_err(),
            "narrow-first union must refuse regardless of order"
        );
    }

    /// T07-R5-01 fixture: full lifecycle image whose
    /// `crypto_tfm.refcnt` is a 4-byte kind-flagged UNION of a
    /// full-width `raw` u32 view and a zero-type (VOID, id 0)
    /// 16-bit bitfield view at bit offset 8, in `raw_first`
    /// member order. The VOID sibling overlaps word 0 ([8,24)
    /// ⊂ [0,32)) without proving it — the `mtype == 0` early
    /// skip must not bypass the N1 overlap refusal.
    fn lifecycle_union_zerotype_fixture(raw_first: bool) -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_UNION};
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT char.
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        // [3] UNION counter_u (kind-flagged): bitfield member word
        // carries (width << 24) | bit_offset per `linux/btf.h`.
        // The narrow sibling names type id 0 (VOID).
        let v0 = b.str("v0");
        let v1 = b.str("v1");
        let u_name = b.str("counter_u");
        let bitfield_word = (16u32 << 24) | 8;
        b.rec(u_name, KIND_UNION, 2, true, 4);
        if raw_first {
            b.member(v0, 1, 0);
            b.member(v1, 0, bitfield_word);
        } else {
            b.member(v0, 0, bitfield_word);
            b.member(v1, 1, 0);
        }
        // [4] ARRAY char[64].
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(64);
        // [5] STRUCT crypto_alg { cra_driver_name: [4] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_drv = b.str("cra_driver_name");
        let o_aname = b.str("cra_name");
        b.rec(o_alg, KIND_STRUCT, 2, false, 256);
        b.member(o_aname, 4, 60 * 8);
        b.member(o_drv, 4, 188 * 8);
        // [6] PTR -> [5].
        b.rec(0, KIND_PTR, 0, false, 5);
        // [7] STRUCT crypto_tfm { __crt_alg: [6] @32, refcnt: [3] @40 }.
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        let o_refcnt = b.str("refcnt");
        b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
        b.member(o_crt, 6, 32 * 8);
        b.member(o_refcnt, 3, 40 * 8);
        // [8] PTR -> [7].
        b.rec(0, KIND_PTR, 0, false, 7);
        // [9] async, [10] sreq, [11] sk.
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        b.rec(o_async, KIND_STRUCT, 2, false, 64);
        b.member(o_tfm_m, 8, 32 * 8);
        b.member(o_flags, 1, 40 * 8);
        let o_req = b.str("skcipher_request");
        let o_cryptlen = b.str("cryptlen");
        let o_base = b.str("base");
        b.rec(o_req, KIND_STRUCT, 2, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_base, 9, 32 * 8);
        let o_sk = b.str("crypto_skcipher");
        b.rec(o_sk, KIND_STRUCT, 1, false, 72);
        b.member(o_base, 7, 8 * 8);
        b.finish()
    }

    #[test]
    fn synthetic_lifecycle_union_zerotype_raw_first_refuses() {
        let bytes = lifecycle_union_zerotype_fixture(true);
        let res = resolve_lifecycle_offsets_from(&bytes);
        assert!(
            res.is_err(),
            "raw-first union must refuse the overlapping zero-type sibling, got {res:?}"
        );
    }

    #[test]
    fn synthetic_lifecycle_union_zerotype_narrow_first_refuses() {
        let bytes = lifecycle_union_zerotype_fixture(false);
        let res = resolve_lifecycle_offsets_from(&bytes);
        assert!(
            res.is_err(),
            "narrow-first union must refuse the zero-type sibling regardless of order, got {res:?}"
        );
    }

    /// T07-R4-N2 fixture: full lifecycle image (layout chains on the
    /// entry defs + all 7 manifest prototypes valid) with a rival
    /// second `crypto_tfm` def `B` ([8], 4 bytes). When
    /// `destroy_rival` is set, `crypto_destroy_tfm`'s arg1 points at
    /// `B` while every layout chain references the entry def `A`
    /// ([7]); otherwise all roots agree on `A` (positive control).
    fn lifecycle_proto_rival_fixture(destroy_rival: bool, swap_aead_op: bool) -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_PTR};
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT char (named — tier-2 C5
        // BLOCKER: the alloc arg0 proof pins the leaf name).
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        let o_char = b.str("char");
        b.rec(o_char, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        // [3] STRUCT refcount_struct { refs: [1] @0 }.
        let o_rc = b.str("refcount_struct");
        let o_refs = b.str("refs");
        b.rec(o_rc, KIND_STRUCT, 1, false, 4);
        b.member(o_refs, 1, 0);
        // [4] ARRAY char[64].
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(64);
        // [5] STRUCT crypto_alg { cra_driver_name: [4] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_drv = b.str("cra_driver_name");
        let o_aname = b.str("cra_name");
        b.rec(o_alg, KIND_STRUCT, 2, false, 256);
        b.member(o_aname, 4, 60 * 8);
        b.member(o_drv, 4, 188 * 8);
        // [6] PTR -> [5].
        b.rec(0, KIND_PTR, 0, false, 5);
        // [7] STRUCT crypto_tfm A { __crt_alg: [6] @32, refcnt: [3] @40 }.
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        let o_refcnt = b.str("refcnt");
        b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
        b.member(o_crt, 6, 32 * 8);
        b.member(o_refcnt, 3, 40 * 8);
        // [8] STRUCT crypto_tfm B (rival, 4 bytes, nonempty).
        let o_pad = b.str("pad");
        b.rec(o_tfm, KIND_STRUCT, 1, false, 4);
        b.member(o_pad, 1, 0);
        // [9] PTR -> [7].
        b.rec(0, KIND_PTR, 0, false, 7);
        // [10] STRUCT crypto_async_request { tfm: [9] @32, flags: [1] @40 }.
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        b.rec(o_async, KIND_STRUCT, 2, false, 64);
        b.member(o_tfm_m, 9, 32 * 8);
        b.member(o_flags, 1, 40 * 8);
        // [11] STRUCT skcipher_request { cryptlen: [1] @0, base: [10] @32 }.
        let o_req = b.str("skcipher_request");
        let o_base = b.str("base");
        let o_cryptlen = b.str("cryptlen");
        b.rec(o_req, KIND_STRUCT, 2, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_base, 10, 32 * 8);
        // [12] STRUCT crypto_skcipher { base: [7] @8 }.
        let o_sk = b.str("crypto_skcipher");
        b.rec(o_sk, KIND_STRUCT, 1, false, 72);
        b.member(o_base, 7, 8 * 8);
        // [13] STRUCT crypto_aead { authsize: [1] @0, base: [7] @8 }
        // (prototype root AND offsets lane — the P5 resolver proves
        // both members).
        let o_aead = b.str("crypto_aead");
        let o_authsize = b.str("authsize");
        b.rec(o_aead, KIND_STRUCT, 2, false, 72);
        b.member(o_authsize, 1, 0);
        b.member(o_base, 7, 8 * 8);
        // [14] STRUCT aead_request { cryptlen: [1] @0, assoclen: [1]
        // @4, base: [10] @32 }.
        let o_adreq = b.str("aead_request");
        let o_assoclen = b.str("assoclen");
        b.rec(o_adreq, KIND_STRUCT, 3, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_assoclen, 1, 4 * 8);
        b.member(o_base, 10, 32 * 8);
        // [15] PTR -> [11] (sk op arg0), [16] PTR -> [12] (sk
        // alloc return, setkey-sk arg0), [17] PTR -> destroy target
        // ([8] rival or [7] entry), [18] PTR -> [13] (aead roots),
        // [19] PTR -> [2] (char/key/mem pointers), [20] PTR -> [14]
        // (aead op arg0 — or [11] when `swap_aead_op` proves the
        // AEAD-expected-name gate refuses a skcipher-shaped proto).
        b.rec(0, KIND_PTR, 0, false, 11);
        b.rec(0, KIND_PTR, 0, false, 12);
        b.rec(0, KIND_PTR, 0, false, if destroy_rival { 8 } else { 7 });
        b.rec(0, KIND_PTR, 0, false, 13);
        b.rec(0, KIND_PTR, 0, false, 2);
        b.rec(0, KIND_PTR, 0, false, if swap_aead_op { 11 } else { 14 });
        // [21] PROTO op-sk (sreq *) -> s32.
        b.rec(0, KIND_FUNC_PROTO, 1, false, 1);
        b.word(0);
        b.word(15);
        // [22] PROTO op-aead (adreq *) -> s32.
        b.rec(0, KIND_FUNC_PROTO, 1, false, 1);
        b.word(0);
        b.word(20);
        // [23] PROTO alloc-sk (char *, u32, u32) -> sk *.
        b.rec(0, KIND_FUNC_PROTO, 3, false, 16);
        b.word(0);
        b.word(19);
        b.word(0);
        b.word(1);
        b.word(0);
        b.word(1);
        // [24] PROTO destroy (mem *, tfm *) -> void.
        b.rec(0, KIND_FUNC_PROTO, 2, false, 0);
        b.word(0);
        b.word(19);
        b.word(0);
        b.word(17);
        // [25] PROTO setkey-sk (sk *, key *, u32) -> s32.
        b.rec(0, KIND_FUNC_PROTO, 3, false, 1);
        b.word(0);
        b.word(16);
        b.word(0);
        b.word(19);
        b.word(0);
        b.word(1);
        // [26] PROTO setauthsize (aead *, u32) -> s32.
        b.rec(0, KIND_FUNC_PROTO, 2, false, 1);
        b.word(0);
        b.word(18);
        b.word(0);
        b.word(1);
        // [27] PROTO setkey-aead (aead *, key *, u32) -> s32.
        b.rec(0, KIND_FUNC_PROTO, 3, false, 1);
        b.word(0);
        b.word(18);
        b.word(0);
        b.word(19);
        b.word(0);
        b.word(1);
        // [28] PROTO alloc-aead (char *, u32, u32) -> aead *.
        b.rec(0, KIND_FUNC_PROTO, 3, false, 18);
        b.word(0);
        b.word(19);
        b.word(0);
        b.word(1);
        b.word(0);
        b.word(1);
        // [29..38] the 10 manifest FUNCs.
        for (name, proto) in [
            ("crypto_skcipher_encrypt", 21),
            ("crypto_skcipher_decrypt", 21),
            ("crypto_alloc_skcipher", 23),
            ("crypto_destroy_tfm", 24),
            ("crypto_skcipher_setkey", 25),
            ("crypto_aead_setauthsize", 26),
            ("crypto_aead_setkey", 27),
            ("crypto_aead_encrypt", 22),
            ("crypto_aead_decrypt", 22),
            ("crypto_alloc_aead", 28),
        ] {
            let o_name = b.str(name);
            b.rec(o_name, KIND_FUNC, 1, false, proto);
        }
        b.finish()
    }

    #[test]
    fn synthetic_lifecycle_ids_destroy_rival_root_refuses() {
        // The layout chains agree on the entry def, so the offsets
        // resolver passes — the refusal must come from the prototype
        // root binding (ids resolver), which sees destroy point at
        // the rival def.
        let bytes = lifecycle_proto_rival_fixture(true, false);
        let off = resolve_lifecycle_offsets_from(&bytes).expect("chains agree on A");
        assert_eq!(off.refcnt_off, 40);
        assert!(off.refcnt_present);
        let err = resolve_lifecycle_ids_from(&bytes)
            .expect_err("destroy rooted in the rival def must refuse");
        assert!(
            matches!(
                err,
                BtfError::IncompatibleDefinitions {
                    entry_id: 7,
                    linked_id: 8,
                    ..
                }
            ),
            "rival root must refuse as incompatible definitions, got {err:?}"
        );
    }

    #[test]
    fn synthetic_lifecycle_ids_swapped_aead_op_refuses() {
        // P5: an AEAD op site with a skcipher-shaped prototype (arg0
        // at `skcipher_request`, not `aead_request`) refuses startup
        // — the AEAD attach pins AEAD shapes, never family confusion.
        let bytes = lifecycle_proto_rival_fixture(false, true);
        let err = resolve_lifecycle_ids_from(&bytes)
            .expect_err("skcipher-shaped AEAD op proto must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { .. }),
            "swapped AEAD op must refuse as bad prototype, got {err:?}"
        );
    }

    #[test]
    fn synthetic_lifecycle_ids_all_entry_roots_resolve() {
        // Positive control: every prototype root points at the bound
        // entry def — both resolvers agree with exact offsets.
        let bytes = lifecycle_proto_rival_fixture(false, false);
        let ids = resolve_lifecycle_ids_from(&bytes).expect("all-A roots resolve");
        assert_eq!(ids.len(), 10);
        assert_eq!(ids["crypto_destroy_tfm"], 32);
        assert_eq!(ids["crypto_aead_encrypt"], 36);
        assert_eq!(ids["crypto_alloc_aead"], 38);
        assert_eq!(
            resolve_lifecycle_offsets_from(&bytes).expect("all-A chains resolve"),
            LifecycleOffsets {
                tfm_alg: 32,
                alg_drv: 188,
                sk_base: 8,
                req_base: 32,
                req_tfm: 32,
                req_cryptlen: 0,
                req_flags: 40,
                refcnt_off: 40,
                refcnt_present: true,
                tfm_flags_off: 0,
                tfm_flags_present: false,
                aead_req_base: 32,
                aead_req_cryptlen: 0,
                aead_req_assoclen: 4,
                aead_base: 8,
                aead_authsize: 0,
                alg_name: 60,
                task_flags: 0,
                pf_kthread: PF_KTHREAD,
                task_group_leader: 0,
                task_start_time: 0,
                entry_present: false,
            }
        );
    }

    /// T07-R4-02 fixture: full lifecycle image whose
    /// `crypto_tfm.refcnt` is a 4-byte UNION of a full-width `raw`
    /// u32 view and a malformed INT leaf declaring storage size
    /// `0x2000_0004` with a 32-bit zero-offset value, in `raw_first`
    /// member order. The wrapper (4 bytes) passes every extent
    /// gate, so the leaf reaches the size check directly: `size * 8`
    /// wraps to 32 in release (fail-open) and panics in debug/test.
    fn lifecycle_malformed_leaf_fixture(raw_first: bool) -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_UNION};
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT char, [3] INT malformed size.
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.rec(0, KIND_INT, 0, false, 1);
        b.word(0x0100_0008);
        b.int_enc("", 0x2000_0004, 32, 0, 1);
        // [4] UNION counter_u { raw @0, bad @0 }.
        let v0 = b.str("v0");
        let v1 = b.str("v1");
        let u_name = b.str("counter_u");
        b.rec(u_name, KIND_UNION, 2, false, 4);
        if raw_first {
            b.member(v0, 1, 0);
            b.member(v1, 3, 0);
        } else {
            b.member(v0, 3, 0);
            b.member(v1, 1, 0);
        }
        // [5] ARRAY char[64].
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(64);
        // [6] STRUCT crypto_alg { cra_driver_name: [5] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_drv = b.str("cra_driver_name");
        let o_aname = b.str("cra_name");
        b.rec(o_alg, KIND_STRUCT, 2, false, 256);
        b.member(o_aname, 5, 60 * 8);
        b.member(o_drv, 5, 188 * 8);
        // [7] PTR -> [6].
        b.rec(0, KIND_PTR, 0, false, 6);
        // [8] STRUCT crypto_tfm { __crt_alg: [7] @32, refcnt: [4] @40 }.
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        let o_refcnt = b.str("refcnt");
        b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
        b.member(o_crt, 7, 32 * 8);
        b.member(o_refcnt, 4, 40 * 8);
        // [9] PTR -> [8].
        b.rec(0, KIND_PTR, 0, false, 8);
        // [10] async, [11] sreq, [12] sk.
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        b.rec(o_async, KIND_STRUCT, 2, false, 64);
        b.member(o_tfm_m, 9, 32 * 8);
        b.member(o_flags, 1, 40 * 8);
        let o_req = b.str("skcipher_request");
        let o_cryptlen = b.str("cryptlen");
        let o_base = b.str("base");
        b.rec(o_req, KIND_STRUCT, 2, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_base, 10, 32 * 8);
        let o_sk = b.str("crypto_skcipher");
        b.rec(o_sk, KIND_STRUCT, 1, false, 72);
        b.member(o_base, 8, 8 * 8);
        // AEAD lanes (plain defs — the malformation game covers the
        // counter leaf only).
        let o_aead = b.str("crypto_aead");
        let o_authsize = b.str("authsize");
        b.rec(o_aead, KIND_STRUCT, 2, false, 72);
        b.member(o_authsize, 1, 0);
        b.member(o_base, 8, 8 * 8);
        let o_adreq = b.str("aead_request");
        let o_assoclen = b.str("assoclen");
        b.rec(o_adreq, KIND_STRUCT, 3, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_assoclen, 1, 4 * 8);
        b.member(o_base, 10, 32 * 8);
        b.finish()
    }

    /// T07-R4-02 fixture: full lifecycle image whose
    /// `cra_driver_name` is an EMPTY array (`nelems == 0`, so the
    /// member-extent gate computes `0 * size == 0` and lets the
    /// member through) of INTs declaring storage size `0x2000_0001`
    /// with an 8-bit zero-offset value. The element reaches the size
    /// check directly: `size * 8` wraps to 8 in release (where the
    /// later `nelems` gate still refuses) and panics in debug/test.
    fn lifecycle_malformed_element_fixture() -> Vec<u8> {
        use crate::btf::{KIND_ARRAY, KIND_PTR};
        let mut b = BtfBuild::new();
        // [1] INT u32, [2] INT malformed size.
        b.rec(0, KIND_INT, 0, false, 4);
        b.word(0x0100_0020);
        b.int_enc("", 0x2000_0001, 8, 0, 1);
        // [3] STRUCT refcount_struct { refs: [1] @0 }.
        let o_rc = b.str("refcount_struct");
        let o_refs = b.str("refs");
        b.rec(o_rc, KIND_STRUCT, 1, false, 4);
        b.member(o_refs, 1, 0);
        // [4] ARRAY [2] x 0 (empty: extent 0 passes the member
        // gate so the element itself reaches the size check).
        b.rec(0, KIND_ARRAY, 0, false, 0);
        b.word(2);
        b.word(1);
        b.word(0);
        // [5] STRUCT crypto_alg { cra_driver_name: [4] @188 }.
        let o_alg = b.str("crypto_alg");
        let o_drv = b.str("cra_driver_name");
        let o_aname = b.str("cra_name");
        b.rec(o_alg, KIND_STRUCT, 2, false, 256);
        b.member(o_aname, 4, 60 * 8);
        b.member(o_drv, 4, 188 * 8);
        // [6] PTR -> [5].
        b.rec(0, KIND_PTR, 0, false, 5);
        // [7] STRUCT crypto_tfm { __crt_alg: [6] @32, refcnt: [3] @40 }.
        let o_tfm = b.str("crypto_tfm");
        let o_crt = b.str("__crt_alg");
        let o_refcnt = b.str("refcnt");
        b.rec(o_tfm, KIND_STRUCT, 2, false, 64);
        b.member(o_crt, 6, 32 * 8);
        b.member(o_refcnt, 3, 40 * 8);
        // [8] PTR -> [7].
        b.rec(0, KIND_PTR, 0, false, 7);
        // [9] async, [10] sreq, [11] sk.
        let o_async = b.str("crypto_async_request");
        let o_tfm_m = b.str("tfm");
        let o_flags = b.str("flags");
        b.rec(o_async, KIND_STRUCT, 2, false, 64);
        b.member(o_tfm_m, 8, 32 * 8);
        b.member(o_flags, 1, 40 * 8);
        let o_req = b.str("skcipher_request");
        let o_cryptlen = b.str("cryptlen");
        let o_base = b.str("base");
        b.rec(o_req, KIND_STRUCT, 2, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_base, 9, 32 * 8);
        let o_sk = b.str("crypto_skcipher");
        b.rec(o_sk, KIND_STRUCT, 1, false, 72);
        b.member(o_base, 7, 8 * 8);
        // AEAD lanes (plain defs — the malformation game covers the
        // name element only).
        let o_aead = b.str("crypto_aead");
        let o_authsize = b.str("authsize");
        b.rec(o_aead, KIND_STRUCT, 2, false, 72);
        b.member(o_authsize, 1, 0);
        b.member(o_base, 7, 8 * 8);
        let o_adreq = b.str("aead_request");
        let o_assoclen = b.str("assoclen");
        b.rec(o_adreq, KIND_STRUCT, 3, false, 128);
        b.member(o_cryptlen, 1, 0);
        b.member(o_assoclen, 1, 4 * 8);
        b.member(o_base, 9, 32 * 8);
        b.finish()
    }

    #[test]
    fn synthetic_lifecycle_malformed_leaf_raw_first_refuses() {
        let bytes = lifecycle_malformed_leaf_fixture(true);
        let err = resolve_lifecycle_offsets_from(&bytes)
            .expect_err("wrapping leaf size must refuse, never pass or panic");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("bytes, not 4")),
            "size gate must refuse the wrapping leaf, got {err:?}"
        );
    }

    #[test]
    fn synthetic_lifecycle_malformed_leaf_narrow_first_refuses() {
        let bytes = lifecycle_malformed_leaf_fixture(false);
        let err = resolve_lifecycle_offsets_from(&bytes)
            .expect_err("wrapping leaf size must refuse, never pass or panic");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("bytes, not 4")),
            "size gate must refuse the wrapping leaf, got {err:?}"
        );
    }

    #[test]
    fn synthetic_lifecycle_malformed_element_int_refuses() {
        let bytes = lifecycle_malformed_element_fixture();
        let err = resolve_lifecycle_offsets_from(&bytes)
            .expect_err("wrapping element size must refuse, never pass or panic");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason } if reason.contains("bytes, not 1")),
            "size gate must refuse the wrapping element, got {err:?}"
        );
    }
}
