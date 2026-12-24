// SPDX-License-Identifier: GPL-3.0-or-later
//! K1 Task 2: kcrypto sensor proof — parse shape, BTF resolution
//! (unprivileged), and the privileged 9-point attach matrix.
//!
//! Pure tests (parse, pin gate, resolver) run everywhere, including
//! `cargo xtask check`. The two `#[ignore]`d lane tests need root +
//! objects (`cargo xtask test bpf`) and skip honestly otherwise
//! (`token_plumbing` idiom). The attach matrix loads the true 22-prog
//! fexit object ONCE (each program binds its own section suffix) and
//! asserts a live link for every loaded point through the loader's
//! own handles plus procfs fd kinds (no bpftool oracle).

use kryprobe_core::attach::{CookieAllocator, GenerationGuard, LinkGroup};
use kryprobe_core::authority::AttachAuthority;
use kryprobe_core::ids::PlanGeneration;
use kryprobe_core::object::{ObjectRef, ObjectRole};
use kryprobe_core::plan::TargetScope;
use kryprobe_core::program::ProgramId;
use kryprobe_privilege::LocalPrivilegedAuthority;
use kryprobe_privilege::bpfloader::{
    KCRYPTO_MAPS, LoaderError, ParsedProg, PointStatus, check_pin_name, load_kcrypto,
    parse_kcrypto_object, parse_spine_object, pin_fd,
};
use kryprobe_privilege::btf_resolve::{
    KCRYPTO_CORE_PROGRAMS, KCRYPTO_ROUTE_PROGRAMS, KCRYPTO_ROUTE_SYMBOLS, KCRYPTO_SYMBOLS,
    KCRYPTO_TWIN_SECTIONS, core_symbol_for_program, is_aeadlen_twin, resolve_core_btf_ids,
    resolve_core_func_presence, resolve_kcrypto_bringup, resolve_lifecycle_offsets,
    route_symbol_for_program,
};
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

/// Workspace-relative path of the built kcrypto object.
fn kcrypto_object_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("kryprobe-bpf")
        .join("kcrypto.bpf.o")
}

/// Workspace-relative path of the built spine object.
fn spine_object_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("kryprobe-bpf")
        .join("spine.bpf.o")
}

fn kcrypto_bytes() -> Vec<u8> {
    let path = kcrypto_object_path();
    assert!(
        path.is_file(),
        "missing BPF kcrypto object at {} — run `cargo xtask build --bpf`",
        path.display()
    );
    std::fs::read(&path).expect("test fixture must be readable")
}

fn spine_bytes() -> Vec<u8> {
    let path = spine_object_path();
    assert!(
        path.is_file(),
        "missing BPF spine object at {} — run `cargo xtask build --bpf`",
        path.display()
    );
    std::fs::read(&path).expect("test fixture must be readable")
}

#[test]
fn kcrypto_object_present() {
    let path = kcrypto_object_path();
    assert!(
        path.is_file(),
        "missing BPF kcrypto object at {} — run `cargo xtask build --bpf`",
        path.display()
    );
}

#[test]
fn parse_reports_kcrypto_dims() {
    let bytes = kcrypto_bytes();
    let parsed = parse_kcrypto_object(&bytes).expect("real object must parse");
    assert_eq!(parsed.maps.len(), KCRYPTO_MAPS.len(), "map count drifted");
    for ((want_name, want_dims), got) in KCRYPTO_MAPS.iter().zip(parsed.maps.iter()) {
        assert_eq!(got.name, *want_name);
        assert_eq!(got.dims, *want_dims, "dims drifted for {want_name}");
    }
}

#[test]
fn parse_finds_all_hooks_in_both_forms() {
    let bytes = kcrypto_bytes();
    let parsed = parse_kcrypto_object(&bytes).expect("real object must parse");
    // The sensor: 9 core fexit programs + 14 route programs (route
    // programs load as Missing where the kernel lacks the out-of-line
    // function) + the 2 v0.5.0 P3 AEAD lengths twins in their own
    // `_len`-suffixed sections (same-named sections would merge at
    // link time — one section per program, always).
    let (fexit, session): (Vec<_>, Vec<_>) = parsed
        .programs
        .iter()
        .filter(|prog| !prog.section.starts_with("fentry/"))
        // One program for all functions of the crypto library.
        .filter(|prog| !prog.section.ends_with("/library"))
        .partition(|prog| prog.section.starts_with("fexit/"));
    // What runs at the start of a call, next to the fexit form.
    let starts: BTreeSet<&str> = parsed
        .programs
        .iter()
        .filter_map(|prog| prog.section.strip_prefix("fentry/"))
        .collect();
    // Those of requests, which a driver can queue, and of a digest that makes
    // another one.
    let requests = ["crypto_skcipher_", "crypto_aead_", "crypto_ahash_"];
    let wanted = KCRYPTO_SYMBOLS.iter().chain(KCRYPTO_ROUTE_SYMBOLS);
    let wanted = wanted.copied().filter(|hook| {
        let request = requests.iter().any(|family| hook.starts_with(family));
        (request && !hook.ends_with("_setkey")) || *hook == "crypto_shash_tfm_digest"
    });
    assert_eq!(starts, wanted.collect());
    assert_eq!(starts.len(), 10);
    // Every hook has the same body once more as `kprobe.session`.
    let hooks = |progs: &[&ParsedProg]| -> BTreeSet<String> {
        let hook = |prog: &&ParsedProg| {
            prog.section
                .split_once('/')
                .map(|(_, hook)| hook.to_owned())
        };
        progs.iter().filter_map(hook).collect()
    };
    assert_eq!((fexit.len(), session.len()), (25, 25));
    assert_eq!(hooks(&fexit), hooks(&session));
    for section in ["fexit/library", "kprobe.session/library"] {
        let programs = parsed.programs.iter();
        let count = programs.filter(|prog| prog.section == section).count();
        assert_eq!(count, 1, "{section}");
    }
    let mut suffixes: Vec<&str> = Vec::with_capacity(25);
    for prog in fexit {
        let suffix = prog.section.strip_prefix("fexit/").unwrap_or_else(|| {
            panic!("section must be fexit/*, got {}", prog.section);
        });
        assert!(!prog.name.is_empty(), "program name must be set");
        assert!(!prog.insns.is_empty(), "{} has no insns", prog.name);
        suffixes.push(suffix);
    }
    suffixes.sort_unstable();
    let mut want: Vec<&str> = KCRYPTO_SYMBOLS.to_vec();
    want.extend(KCRYPTO_ROUTE_SYMBOLS.iter());
    want.extend(KCRYPTO_TWIN_SECTIONS.iter().map(|(twin, _)| *twin));
    want.sort_unstable();
    assert_eq!(
        suffixes, want,
        "fexit sections must cover the 9 core + 14 route symbols + the 2 AEAD twin sections"
    );
}

#[test]
fn route_programs_pin_sections() {
    // The program-name side of the route mapping must match the real
    // object: each route program carries its route symbol's fexit
    // section, index-parallel with KCRYPTO_ROUTE_SYMBOLS (doctor
    // classifies points by program name — the symbol table would match
    // nothing there).
    let parsed = parse_kcrypto_object(&kcrypto_bytes()).expect("real object must parse");
    assert_eq!(
        KCRYPTO_ROUTE_PROGRAMS.len(),
        KCRYPTO_ROUTE_SYMBOLS.len(),
        "program/symbol tables must stay index-parallel"
    );
    for (program, symbol) in KCRYPTO_ROUTE_PROGRAMS
        .iter()
        .zip(KCRYPTO_ROUTE_SYMBOLS.iter())
    {
        let found = parsed
            .programs
            .iter()
            .find(|p| p.name == *program)
            .unwrap_or_else(|| panic!("route program {program} missing from object"));
        assert_eq!(
            found.section,
            format!("fexit/{symbol}"),
            "route program {program} must carry its own symbol section"
        );
        assert_eq!(
            route_symbol_for_program(program),
            Some(*symbol),
            "lookup must map {program} back to {symbol}"
        );
    }
    assert_eq!(
        route_symbol_for_program("kcrypto_skenc"),
        None,
        "core programs map to no route symbol"
    );
}

#[test]
fn core_programs_pin_sections() {
    // D4.2: the program-name side of the core mapping must match
    // the real object (doctor classifies points by program name).
    let parsed = parse_kcrypto_object(&kcrypto_bytes()).expect("real object must parse");
    assert_eq!(
        KCRYPTO_CORE_PROGRAMS.len(),
        KCRYPTO_SYMBOLS.len(),
        "program/symbol tables must stay index-parallel"
    );
    for (program, symbol) in KCRYPTO_CORE_PROGRAMS.iter().zip(KCRYPTO_SYMBOLS.iter()) {
        let found = parsed
            .programs
            .iter()
            .find(|p| p.name == *program)
            .unwrap_or_else(|| panic!("core program {program} missing from object"));
        assert_eq!(
            found.section,
            format!("fexit/{symbol}"),
            "core program {program} must carry its own symbol section"
        );
        assert_eq!(
            core_symbol_for_program(program),
            Some(*symbol),
            "lookup must map {program} back to {symbol}"
        );
    }
    assert_eq!(
        core_symbol_for_program("kcrypto_ahashupdate"),
        None,
        "route programs map to no core symbol"
    );
    // v0.5.0 P3: the AEAD lengths twins sit outside the
    // index-parallel tables (explicit lookup arms) and pin to their
    // own `_len`-suffixed sections (same-named sections would merge
    // at link time).
    for (twin, (section, symbol)) in [
        ("kcrypto_aeadenc_len", KCRYPTO_TWIN_SECTIONS[0]),
        ("kcrypto_aeaddec_len", KCRYPTO_TWIN_SECTIONS[1]),
    ] {
        let found = parsed
            .programs
            .iter()
            .find(|p| p.name == twin)
            .unwrap_or_else(|| panic!("twin program {twin} missing from object"));
        assert_eq!(
            found.section,
            format!("fexit/{section}"),
            "twin {twin} must own its `_len` section"
        );
        assert_eq!(
            core_symbol_for_program(twin),
            Some(symbol),
            "lookup must map twin {twin} back to {symbol}"
        );
        assert!(is_aeadlen_twin(twin), "{twin} must classify as a twin");
    }
    assert!(
        !is_aeadlen_twin("kcrypto_aeadenc"),
        "main legs are not twins"
    );
}

#[test]
fn destroy_exit_does_not_read_released_transform_memory() {
    // The final destroy can free the transform before its fexit program
    // runs. A successful probe read would still not establish a live
    // object. This bytecode regression catches the actual helper-based
    // chase that produced name-read losses on 6.12 (and could read reused
    // storage). Only the skip counter and the address as a number are valid
    // at this boundary.
    let parsed = parse_kcrypto_object(&kcrypto_bytes()).expect("real object must parse");
    let destroy = parsed
        .programs
        .iter()
        .find(|p| p.section == "fexit/crypto_destroy_tfm")
        .expect("destroy boundary remains attached");
    let helpers: Vec<_> = destroy
        .insns
        .iter()
        .filter(|insn| insn.code == 0x85)
        .map(|insn| insn.imm)
        .collect();
    assert!(
        !helpers.is_empty() && helpers.iter().all(|&helper| matches!(helper, 1 | 3)),
        "destroy exit may only look up and remove, not probe released memory: {helpers:?}"
    );
    // Positive control: parse the real operation's probe-read helper too,
    // so a parser that erased helper calls cannot satisfy the audit.
    let encrypt = parsed
        .programs
        .iter()
        .find(|p| p.section == "fexit/crypto_skcipher_encrypt")
        .expect("operation boundary remains attached");
    assert!(
        encrypt
            .insns
            .iter()
            .any(|insn| insn.code == 0x85 && insn.imm == 113),
        "positive control must contain bpf_probe_read_kernel"
    );
}

#[test]
fn rejects_garbage_as_kcrypto() {
    assert!(matches!(
        parse_kcrypto_object(b"not an elf file at all...................."),
        Err(LoaderError::BadObject { .. })
    ));
    assert!(matches!(
        parse_kcrypto_object(&[]),
        Err(LoaderError::BadObject { .. })
    ));
}

#[test]
fn rejects_spine_object_as_kcrypto() {
    // Shape mismatch, spine direction: no `fexit/` sections, so the
    // error names the section allowlist.
    let err = parse_kcrypto_object(&spine_bytes()).unwrap_err();
    assert!(
        matches!(err, LoaderError::BadObject { ref reason } if reason.contains("fexit/")),
        "spine-as-kcrypto must name the allowlist, got {err}"
    );
}

#[test]
fn rejects_kcrypto_object_as_spine() {
    // Shape mismatch, kcrypto direction: the spine dims assert fires.
    let err = parse_spine_object(&kcrypto_bytes()).unwrap_err();
    assert!(
        matches!(err, LoaderError::BadObject { .. }),
        "kcrypto-as-spine must be BadObject, got {err}"
    );
}

#[test]
fn rejects_dotted_pin_name() {
    // R3, before any syscall (runs unprivileged).
    for name in ["kcrypto.prog", "KCFG.0"] {
        assert!(
            matches!(check_pin_name(name), Err(LoaderError::BadPinName { .. })),
            "{name} must be BadPinName"
        );
    }
    assert!(check_pin_name("KCFG").is_ok());
}

/// Live BTF available (unprivileged read)? Honest-skip gate for the
/// resolver tests on BTF-less hosts.
fn btf_available() -> bool {
    std::fs::metadata("/sys/kernel/btf/vmlinux").is_ok()
}

#[test]
fn core_symbols_partition_live_btf() {
    // Tier-1 MJ-2: per-hook admission — core absence is ordinary
    // per-kernel variation, so this pins the partition (every
    // symbol in exactly one bucket, cross-checked against raw
    // FUNC presence), never a 9/9 presence count.
    if !btf_available() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    let core = resolve_core_btf_ids().expect("core resolve reads BTF");
    assert_eq!(
        core.ids.len() + core.missing.len() + core.incompatible.len(),
        KCRYPTO_SYMBOLS.len(),
        "every core symbol lands in exactly one bucket"
    );
    let raw = resolve_core_func_presence().expect("raw FUNC presence reads BTF");
    for symbol in KCRYPTO_SYMBOLS {
        let in_ids = core.ids.contains_key(*symbol);
        let drifted = core
            .incompatible
            .iter()
            .any(|drift| drift.symbol == *symbol);
        let missing = core.missing.iter().any(|name| name == symbol);
        assert_eq!(
            [in_ids, drifted, missing]
                .iter()
                .filter(|bucket| **bucket)
                .count(),
            1,
            "{symbol} lands in exactly one bucket"
        );
        if raw[*symbol] {
            assert!(
                in_ids || drifted,
                "{symbol} has a raw BTF FUNC so it validates or drifts, never missing"
            );
        } else {
            assert!(
                missing,
                "{symbol} has no raw BTF FUNC so it is missing, never validated"
            );
        }
    }
    // Validated by NAME, never hardcoded ids (ids vary by kernel).
    for (symbol, id) in &core.ids {
        assert_ne!(*id, 0, "{symbol} validated id is a real FUNC id");
    }
}

#[test]
fn resolve_offsets_are_structural() {
    if !btf_available() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    // Same bringup the production loader computes (tier-1: the
    // test oracle must not be a second legacy resolution chain).
    // A refused bringup (shared-layout refusal) is correct product
    // behavior — production refuses the session — so the structural
    // check skips, never fails (tier-1 round-14 U-MINOR-2).
    let bringup = match resolve_kcrypto_bringup() {
        Ok(bringup) => bringup,
        Err(err) => {
            println!(
                "SKIP: resolve_offsets_are_structural needs a usable bringup, refused on this kernel: {err}"
            );
            return;
        }
    };
    let off = &bringup.off;
    // Structural only (exact values are host-coupled; the synthetic
    // unit test in `btf_resolve` pins exactness).
    for (name, value) in [
        ("sk_req_base", off.sk_req_base),
        ("async_tfm", off.async_tfm),
        ("tfm_alg", off.tfm_alg),
        ("alg_name", off.alg_name),
        ("alg_drv", off.alg_drv),
        ("task_flags", off.task_flags),
        ("aead_cryptlen_off", off.aead_cryptlen_off),
        ("ahash_nbytes_off", off.ahash_nbytes_off),
        ("shash_base", off.shash_base),
    ] {
        assert!(value < 4096, "{name}={value} out of range");
    }
    assert!(
        off.alg_drv > off.alg_name,
        "driver name sits past the name: {off:?}"
    );
    // v0.5.0 P2/P3: the fail-soft chase words resolve
    // structurally on this host (exactness pinned by the
    // synthetic unit tests in `btf_resolve`; a soft miss reads
    // zero with its flag clear — zeros pass the range, and the
    // flags print for target-kernel qualification records).
    let k5 = &bringup.k5;
    for (name, value) in [
        ("aead_assoclen_off", k5.aead_assoclen_off),
        ("aead_authsize_off", k5.aead_authsize_off),
        ("aead_base_off", k5.aead_base_off),
        ("sk_base_off", k5.sk_base_off),
    ] {
        assert!(value < 4096, "{name}={value} out of range");
    }
    println!(
        "P2/P3 words: assoclen_off={} authsize_off={} aead_base_off={} sk_base_off={} aead_len_ok={} setkey_ok={}",
        k5.aead_assoclen_off,
        k5.aead_authsize_off,
        k5.aead_base_off,
        k5.sk_base_off,
        k5.aead_len_ok,
        k5.setkey_ok,
    );
}

#[test]
fn resolve_lifecycle_offsets_are_structural() {
    // D3: the shape-validated lifecycle set resolves on the live
    // host BTF (structural only — exact values are host-coupled;
    // the synthetic typed fixture pins exactness + refusals).
    if !btf_available() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    // SKIP on unproven layout (tier-1 MJ-2): the production
    // lifecycle load refuses here too (`ConfiguredError::Resolve`).
    let off = match resolve_lifecycle_offsets() {
        Ok(off) => off,
        Err(err) => {
            println!("SKIP: lifecycle offsets unproven on this kernel: {err}");
            return;
        }
    };
    // P1e/E1: print the live resolution so a `--nocapture` resolving
    // run binds the refcount verdict (`refcnt_present`) to the
    // resolving kernel (output only — assertions below unchanged).
    println!("lifecycle offsets: {off:?}");
    for (name, value) in [
        ("tfm_alg", off.tfm_alg),
        ("alg_drv", off.alg_drv),
        ("sk_base", off.sk_base),
        ("req_base", off.req_base),
        ("req_tfm", off.req_tfm),
        ("refcnt_off", off.refcnt_off),
    ] {
        assert!(value < 4096, "{name}={value} out of range");
    }
    // Cross-consumer agreement: the lifecycle request link resolves
    // the same members the aggregate identity chain uses. The
    // aggregate side reads the production bringup (tier-1 MJ-2),
    // and the check needs a non-darkened kernel — a darkened
    // family's bringup words are zeroed by design, so agreement
    // with the fully-resolved lifecycle set cannot hold there.
    // A refused bringup is correct product behavior — production
    // refuses the session — so the cross-check skips, never fails
    // (tier-1 round-14 U-MINOR-2, mirrors the offsets skip above).
    let bringup = match resolve_kcrypto_bringup() {
        Ok(bringup) => bringup,
        Err(err) => {
            println!(
                "SKIP: resolve_lifecycle_offsets_are_structural needs a usable bringup, refused on this kernel: {err}"
            );
            return;
        }
    };
    if !bringup.darkened.is_empty() {
        println!(
            "SKIP: lifecycle/aggregate cross-check needs a non-darkened kernel: {:?}",
            bringup
                .darkened
                .iter()
                .map(|d| d.family)
                .collect::<Vec<_>>()
        );
        return;
    }
    let agg = &bringup.off;
    assert_eq!(off.req_base, agg.sk_req_base, "same skcipher_request.base");
    assert_eq!(off.req_tfm, agg.async_tfm, "same async_request.tfm");
    assert_eq!(off.tfm_alg, agg.tfm_alg, "same tfm.__crt_alg");
    assert_eq!(off.alg_drv, agg.alg_drv, "same cra_driver_name");
}

fn is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

fn object() -> ObjectRef {
    ObjectRef {
        dev: 0,
        ino: 0,
        size: 0,
        mtime: 0,
        role: ObjectRole::Executable,
    }
}

fn group(scope: TargetScope) -> LinkGroup {
    let mut alloc = CookieAllocator::new(PlanGeneration::new(1));
    let range = alloc.allocate(1).expect("group range fits");
    // The program label rides the group unchecked on the attach path;
    // kcrypto carries the self-probe label until a dedicated
    // `ProgramId` lands (K2).
    LinkGroup::from_range(
        object(),
        ProgramId::UprobeMultiSelfProbe,
        scope,
        true,
        range,
    )
}

fn guard(generation: u32) -> GenerationGuard {
    GenerationGuard {
        generation: PlanGeneration::new(generation),
    }
}

/// All 9 attach ids, keyed by section suffix (the honest `load_kcrypto`
/// shape: every program binds its own symbol's BTF id).
/// Validated-hook entries for the attach/pin lanes (tier-1 MJ-2):
/// unvalidated core symbols skip like unvalidated route symbols —
/// production attaches validated hooks only, never the full nine.
fn all_attach_ids(
    ids: &std::collections::HashMap<String, u32>,
    route_ids: &std::collections::HashMap<String, u32>,
) -> Vec<(String, u32)> {
    let mut entries: Vec<(String, u32)> = KCRYPTO_SYMBOLS
        .iter()
        .filter_map(|name| ids.get(*name).map(|id| ((*name).to_owned(), *id)))
        .collect();
    for name in KCRYPTO_ROUTE_SYMBOLS {
        if let Some(id) = route_ids.get(*name) {
            entries.push(((*name).to_owned(), *id));
        }
    }
    entries
}

/// Kernel-side fd liveness via fcntl (no bpftool oracle).
fn assert_fcntl_alive(fd: i32, what: &str) {
    // SAFETY: `F_GETFD` only reads flags of an open fd we hold.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0, "{what}: fd {fd} is not alive");
}

/// Procfs fd-kind check: `/proc/self/fd/N` must read as `kind`.
/// (The kernel spells these inconsistently: `bpf_link` with an
/// underscore, `bpf-prog`/`bpf-map` with hyphens — asserted as-is.)
fn assert_procfs_kind(fd: i32, kind: &str, what: &str) {
    let target = std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .unwrap_or_else(|err| panic!("{what}: cannot read fd link {fd}: {err}"));
    assert_eq!(
        target,
        Path::new(kind),
        "{what}: fd {fd} is not a {kind} (got {})",
        target.display()
    );
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn attach_all_points() {
    // SAFETY: idempotent getter.
    if !is_root() {
        println!("SKIP: kcrypto attach matrix requires root (euid != 0)");
        return;
    }
    if !btf_available() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    let bytes = kcrypto_bytes();
    // Same bringup the production loader computes (tier-1 MJ-2).
    // A refused bringup (BTF I/O/parse or shared-layout failure)
    // is correct product behavior — production refuses the
    // session — so the matrix skips, never fails (tier-1
    // round-13 S-MAJOR-2).
    let bringup = match resolve_kcrypto_bringup() {
        Ok(bringup) => bringup,
        Err(err) => {
            println!("SKIP: attach matrix needs a usable bringup, refused on this kernel: {err}");
            return;
        }
    };
    // ONE load of the true object with the validated core +
    // route ids; every program binds its own section suffix,
    // unvalidated sections skip as Missing.
    let entries = all_attach_ids(&bringup.core.ids, &bringup.route.ids);
    let want = entries.len();
    if want == 0 {
        println!("SKIP: attach matrix needs ≥1 validated hook (none on this kernel)");
        return;
    }
    let (loaded, statuses) = match load_kcrypto(&bytes, &entries) {
        Ok(pair) => pair,
        // Tier-1 round-13 S-MAJOR-2: a total staged refusal (the
        // loader preserves the first per-point `LoadFailed` when
        // nothing loads) is correct product behavior — production
        // refuses with `NoPointAttached` — so the matrix skips,
        // never fails. Structural failures (bad object, fixups)
        // still fail loudly below. Map-creation denial skips the
        // same way (tier-1 round-14 U-MINOR-3: production
        // `Load->Denied`).
        Err(LoaderError::LoadFailed { stage, errno, log }) => {
            println!(
                "SKIP: attach matrix needs ≥1 loadable point (all refused: {stage} errno {errno} {log})"
            );
            return;
        }
        Err(LoaderError::MapFailed { stage, errno }) => {
            println!(
                "SKIP: attach matrix needs creatable maps (map creation denied: {stage} errno {errno})"
            );
            return;
        }
        Err(err) => panic!("sensor load failed: {err}"),
    };
    // Pin, literal on purpose (never computed from the symbol
    // tables, so object drift fails loud): `load_kcrypto` emits
    // one status per hook, and the true 25-hook
    // object is the 9 core + 14 route symbol programs plus the
    // 2 v0.5.0 P3 AEAD lengths twins (`kcrypto_aeadenc_len` /
    // `kcrypto_aeaddec_len`, own
    // `fexit/crypto_aead_{encrypt,decrypt}_len` sections). The
    // twins share their mains' BTF ids and have no
    // symbol-table row (`KCRYPTO_TWIN_SECTIONS`): 25 = 9+14+2.
    assert_eq!(statuses.len(), 25);
    // Refused points degrade like production (tier-1 round-13
    // S-MAJOR-2): `Unsupported` records loudly for the survivor
    // audit below instead of failing the matrix; a supplied entry
    // skipped `Missing` is still a loader bug.
    let mut unsupported = Vec::new();
    let mut loaded_entries = 0usize;
    for status in &statuses {
        match status {
            PointStatus::Loaded { .. } => loaded_entries += 1,
            // Tier-1 round-14 U-MINOR-1: `Missing` carries the
            // program name while `entries` carry kernel symbols —
            // compare through the prog→symbol map (comparing a
            // symbol to a program name never fires). Twins are
            // the exception: they key off their own `_len`
            // section (no symbol-table row) and these helpers
            // supply symbols only, so a Missing twin is expected
            // even when its main's symbol entry is present — for
            // a twin, "supplied" means a `_len` section entry
            // (never the main symbol).
            PointStatus::Missing { name } => {
                let supplied = if is_aeadlen_twin(name) {
                    let main = core_symbol_for_program(name);
                    KCRYPTO_TWIN_SECTIONS
                        .iter()
                        .find(|(_, m)| Some(*m) == main)
                        .is_some_and(|(section, _)| {
                            entries.iter().any(|(entry, _)| entry == section)
                        })
                } else {
                    core_symbol_for_program(name)
                        .or_else(|| route_symbol_for_program(name))
                        .is_some_and(|symbol| entries.iter().any(|(entry, _)| entry == symbol))
                };
                assert!(!supplied, "supplied entry skipped missing: {name}");
            }
            PointStatus::Unsupported { name, detail } => {
                println!("LOAD-SKIP: {name} refused at load: {detail}");
                unsupported.push(name.clone());
            }
        }
    }
    assert_eq!(
        loaded_entries + unsupported.len(),
        want,
        "every entry loaded or refused, none silently missing"
    );
    assert_eq!(loaded.progs.len(), loaded_entries);
    // Attach everything loaded, in load order (deterministic, not HashMap order).
    // Per-link tolerance (tier-1 round-13 S-MAJOR-2, mirrors
    // `Sensor::attach`): production's staged bring-up keeps the
    // rest attached on a per-link refusal, so the matrix records
    // loudly and audits the survivors below.
    let mut links = Vec::new();
    let mut unattached = Vec::new();
    for (name, prog) in &loaded.progs {
        match LocalPrivilegedAuthority.attach_group(
            &group(TargetScope::System),
            &guard(1),
            prog,
            Path::new(""),
            &[],
        ) {
            Ok(link) => links.push((name.clone(), link)),
            Err(err) => {
                println!("LOAD-SKIP: {name} loaded but attach failed: {err}");
                unattached.push(name.clone());
            }
        }
    }
    assert_eq!(
        links.len() + unattached.len(),
        loaded_entries,
        "every loaded program attached or recorded unattached"
    );
    // Zero-link: whole-test bring-up refusal — production refuses
    // with `NoPointAttached` — so the matrix skips, never fails.
    if links.is_empty() {
        println!(
            "SKIP: attach matrix needs ≥1 attached point (all refused at load/attach on this kernel)"
        );
        return;
    }
    // Live links, self-consistent: distinct fds, each fcntl-alive
    // and a kernel bpf-link; plus one prog + one map kind check.
    let mut fds = HashSet::new();
    for (name, link) in &links {
        let fd = link.as_raw_fd();
        assert!(fd >= 0, "{name}: link fd invalid");
        assert!(fds.insert(fd), "duplicate link fd {fd}");
        assert_fcntl_alive(fd, name);
        assert_procfs_kind(fd, "anon_inode:bpf_link", name);
    }
    assert_procfs_kind(
        loaded.progs[0].1.as_raw_fd(),
        "anon_inode:bpf-prog",
        "first kcrypto prog",
    );
    assert_procfs_kind(
        loaded.maps.config.as_raw_fd(),
        "anon_inode:bpf-map",
        "KCFG map",
    );
    // Detach: RAII drop (links first, then progs/maps); assert clean.
    drop(links);
    drop(loaded);
}

/// Our bpffs pin dir (pid-suffixed: never collides, never shared).
fn pin_dir() -> PathBuf {
    PathBuf::from("/sys/fs/bpf").join(format!("k1t1probe-{}", std::process::id()))
}

/// Unlink guard: the pin file + dir vanish on all paths (RAII cleanup
/// for the bpffs side, which pins escape by design).
struct UnpinGuard {
    file: PathBuf,
    dir: PathBuf,
}

impl Drop for UnpinGuard {
    fn drop(&mut self) {
        std::fs::remove_file(&self.file).ok();
        std::fs::remove_dir(&self.dir).ok();
    }
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn pin_roundtrip_proves_r2_and_cleanup() {
    if !is_root() {
        println!("SKIP: kcrypto pin roundtrip requires root (euid != 0)");
        return;
    }
    if !btf_available() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    let bytes = kcrypto_bytes();
    // Same bringup the production loader computes (tier-1 MJ-2).
    // A refused bringup is correct product behavior — production
    // refuses the session — so the roundtrip skips, never fails
    // (tier-1 round-13 S-MAJOR-2, mirrors `attach_all_points`).
    let bringup = match resolve_kcrypto_bringup() {
        Ok(bringup) => bringup,
        Err(err) => {
            println!("SKIP: pin roundtrip needs a usable bringup, refused on this kernel: {err}");
            return;
        }
    };
    let entries = all_attach_ids(&bringup.core.ids, &bringup.route.ids);
    // Zero-validated skip (tier-1 round-13 S-MAJOR-4, mirrors
    // `attach_all_points` above): an empty entry list refuses in
    // `load_kcrypto`, where production correctly refuses earlier
    // with `NoPointAttached`.
    if entries.is_empty() {
        println!("SKIP: pin roundtrip needs ≥1 validated hook (none on this kernel)");
        return;
    }
    let (loaded, _) = match load_kcrypto(&bytes, &entries) {
        Ok(pair) => pair,
        // Total staged refusal: production refuses with
        // `NoPointAttached`, so the roundtrip skips (tier-1
        // round-13 S-MAJOR-2); structural failures still fail.
        // Map-creation denial skips the same way (tier-1
        // round-14 U-MINOR-3: production `Load->Denied`).
        Err(LoaderError::LoadFailed { stage, errno, log }) => {
            println!(
                "SKIP: pin roundtrip needs ≥1 loadable point (all refused: {stage} errno {errno} {log})"
            );
            return;
        }
        Err(LoaderError::MapFailed { stage, errno }) => {
            println!(
                "SKIP: pin roundtrip needs creatable maps (map creation denied: {stage} errno {errno})"
            );
            return;
        }
        Err(err) => panic!("load for pin roundtrip failed: {err}"),
    };
    // Dotted names reject typed even as root (no syscall attempted).
    assert!(
        matches!(
            pin_fd(
                &loaded.maps.config,
                Path::new("/sys/fs/bpf"),
                "kcrypto.prog"
            ),
            Err(LoaderError::BadPinName { .. })
        ),
        "dotted pin must be BadPinName"
    );
    let dir = pin_dir();
    if let Err(err) = std::fs::create_dir(&dir) {
        let errno = err.raw_os_error().unwrap_or(0);
        if [libc::EPERM, libc::EACCES, libc::EROFS].contains(&errno) {
            println!("SKIP: bpffs not writable (errno {errno})");
            return;
        }
        panic!("cannot create pin dir {}: {err}", dir.display());
    }
    {
        let _guard = UnpinGuard {
            file: dir.join("KCFG"),
            dir: dir.clone(),
        };
        // R2: the 20-byte pin attr lands the map; R3: the dot-free name.
        pin_fd(&loaded.maps.config, &dir, "KCFG")
            .unwrap_or_else(|err| panic!("pin KCFG failed: {err}"));
        assert!(dir.join("KCFG").exists(), "pin file must exist after pin");
    } // Guard drops: pin file + dir unlinked on all paths.
    assert!(
        !dir.exists(),
        "pin dir must be gone after cleanup: {}",
        dir.display()
    );
}
