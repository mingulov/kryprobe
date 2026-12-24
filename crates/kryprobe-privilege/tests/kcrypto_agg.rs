// SPDX-License-Identifier: GPL-3.0-or-later
//! K1 Task 2: kcrypto sensor exactness — privileged P4-method proof.
//!
//! Each test loads the true 22-prog fexit object, inits `KCFG` from the
//! live resolver, attaches, runs committed fixture traffic
//! ([`kryprobe_testkit::alg_fixture`]), and compares sensor deltas
//! against fixture-reported truth (never against requested inputs).
//! Map reads are independent (raw `BPF_MAP_*` via the loader's own map
//! fds — the k0load-style dump, committed this time).
//!
//! Parallelism: tests run in parallel threads, and every sensor instance
//! is system-wide — so each test uses a DISTINCT algorithm and matches
//! rows by decoded identity (multi-row find/sum). Cross-test traffic
//! lands in other rows; background host crypto (none observed) would
//! too. `KTOT` assertions are therefore conservation-shaped
//! (`KTOT == ΣKAGG`, lower bounds), never exact equality with fixture
//! counts. (Tier-2 C4/C5: a queued observation on a gated leg
//! lands in `KTOT` only — its reads are skipped — so the oracle
//! reconciles `KTOT == ΣKAGG + KQSKIP` against the independently
//! measured omission count, never a bare equality.)
//!
//! Honest skips: every privileged test returns early (not `#[ignore]`d
//! out — they run and print `SKIP`) when not root or when BTF is
//! missing. The C3 re-verification needs only BTF and runs everywhere.

use kryprobe_abi::kcrypto_agg::{
    KCTL_GAP, KCTL_GENCHANGE, KCTL_HEALTH, KCTL_IDENT, KCTL_OVERFLOW, KCTX_PROC, KConfig, KCtl,
    KFAM_AEAD, KFAM_AHASH, KFAM_AKCIPHER, KFAM_ANY, KFAM_SHASH, KFAM_SK, KIDN_DROPS, KOP_ALLOC,
    KOP_DEC, KOP_DIGEST, KOP_ENC, KOP_FINAL, KOP_FINUP, KOP_UPDATE, KQSKIP_SLOTS, KRES_ERR,
    KRES_OK, KRES_QUEUED, KTOT_SLOTS, VAgg, fold_vagg, kagg_from_bytes, kcrypto_ident_hash,
    kctl_from_bytes, kctl_pack_head, kctl_pack_lens, kh_of, vagg_from_bytes,
};
use kryprobe_core::attach::{CookieAllocator, GenerationGuard, LinkGroup};
use kryprobe_core::authority::AttachAuthority;
use kryprobe_core::ids::PlanGeneration;
use kryprobe_core::object::{ObjectRef, ObjectRole};
use kryprobe_core::plan::TargetScope;
use kryprobe_core::program::ProgramId;
use kryprobe_privilege::LocalPrivilegedAuthority;
use kryprobe_privilege::attach::OwnedLink;
use kryprobe_privilege::bpfloader::{LoadedKcrypto, LoaderError, PointStatus, load_kcrypto};
use kryprobe_privilege::btf_resolve::{
    FIRST_MEMBER_LINKS, FamilyNeed, KCRYPTO_ROUTE_SYMBOLS, KCRYPTO_SYMBOLS, KCRYPTO_TWIN_SECTIONS,
    PF_KTHREAD, RouteResolution, core_symbol_for_program, is_aeadlen_twin, resolve_akcipher_base,
    resolve_core_btf_ids, resolve_core_func_presence, resolve_kcrypto_bringup,
    resolve_kcrypto_offsets, resolve_member_offset, resolve_route_btf_ids,
    resolve_route_func_presence, route_symbol_for_program,
};
use kryprobe_privilege::capture_gate::{CaptureVerdict, CellSums, GateCell, check_cells};
use kryprobe_privilege::kcrypto_fence::{CloseOutcome, close_kernel_fence};
use kryprobe_privilege::mapops::{
    map_get_next_key, map_lookup_bytes, map_update_bytes, possible_cpus,
};
use kryprobe_testkit::alg_fixture;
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

fn kcrypto_bytes() -> Vec<u8> {
    let path = kcrypto_object_path();
    assert!(
        path.is_file(),
        "missing BPF kcrypto object at {} — run `cargo xtask build --bpf`",
        path.display()
    );
    std::fs::read(&path).expect("test fixture must be readable")
}

fn is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

fn btf_available() -> bool {
    std::fs::metadata("/sys/kernel/btf/vmlinux").is_ok()
}

/// Loud env-gate marker (F-C3): the sudo runner accepts a skip ONLY
/// from an allowlisted body printing this exact line
/// (`scripts/sudo_lane.py::ENV_GATED_BODIES`; prerequisites in
/// `docs/lane-environment.md`). Byte-identical to the helper in
/// `kryprobe-cli/tests/live_k5.rs` (separate test targets cannot
/// share it — keep the format strings in sync by review). Never
/// silent, never general.
fn print_env_gate_skip(test: &str, prereq: &str) {
    println!("SKIP (env-gated): {test} requires {prereq}; see docs/lane-environment.md");
}

/// Any-kind validated count (tier-1 round-13 S-MAJOR-5): the
/// coarse lane gate matches bring-up/`detect`/canary (≥1 validated
/// hook of either kind) — per-test `require_*` gates enforce the
/// hooks each test's strict assertions need.
fn validated_any_links() -> usize {
    kryprobe_privilege::btf_resolve::resolve_hook_coverage()
        .map(|coverage| coverage.core.ids.len() + coverage.route.ids.len())
        .unwrap_or(0)
}

/// Privileged-gate: true when this test must run (root + BTF +
/// ≥1 validated hook of either kind). Callers `return` early on
/// false (honest skip, prints why).
fn lane_ready(name: &str) -> bool {
    if !is_root() {
        println!("SKIP: {name} requires root (euid != 0)");
        return false;
    }
    if !btf_available() {
        println!("SKIP: {name} requires /sys/kernel/btf/vmlinux");
        return false;
    }
    if validated_any_links() == 0 {
        println!("SKIP: {name} needs ≥1 validated hook (none on this kernel)");
        return false;
    }
    true
}

/// Per-hook admission gate (tier-1 MJ-2): the traffic test `test`
/// strictly asserts rows from every listed core hook, so each must
/// be validated (post layout-darken strip — a darkened family's
/// hooks sit in `incompatible` and gate to SKIP here). Prints the
/// bucket diagnosis and returns false when any hook is missing,
/// drifted, or darkened: the suite must not fail on the layout
/// absence/drift production handles.
fn require_core_hooks(test: &str, symbols: &[&str]) -> bool {
    let bringup = match resolve_kcrypto_bringup() {
        Ok(bringup) => bringup,
        Err(err) => {
            println!("SKIP: {test} needs a readable BTF image: {err}");
            return false;
        }
    };
    for symbol in symbols {
        if bringup.core.ids.contains_key(*symbol) {
            continue;
        }
        if bringup.core.missing.iter().any(|m| m == symbol) {
            println!("SKIP: {test} needs {symbol}, missing on this kernel (no BTF FUNC)");
            return false;
        }
        match bringup
            .core
            .incompatible
            .iter()
            .find(|drift| drift.symbol == *symbol)
        {
            Some(drift) => println!(
                "SKIP: {test} needs {symbol}, incompatible on this kernel: {}",
                drift.reason
            ),
            None => println!("SKIP: {test} needs {symbol}, in no bucket (resolver gap?)"),
        }
        return false;
    }
    true
}

/// Any-hook variant of [`require_core_hooks`] for tests whose only
/// strict assertion is that traffic produced rows: any one listed
/// hook validated keeps the test live.
fn require_any_core_hook(test: &str, symbols: &[&str]) -> bool {
    let bringup = match resolve_kcrypto_bringup() {
        Ok(bringup) => bringup,
        Err(err) => {
            println!("SKIP: {test} needs a readable BTF image: {err}");
            return false;
        }
    };
    if symbols
        .iter()
        .any(|symbol| bringup.core.ids.contains_key(*symbol))
    {
        return true;
    }
    println!(
        "SKIP: {test} needs one of {} validated, none is on this kernel",
        symbols.join("/")
    );
    false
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

/// Lane akcipher-link word (tier-2 C2): mirrors production's optional
/// resolution (staged bring-up writes zero when the proof fails — the
/// suite must not fail on the layout absence/drift production
/// handles). On proof failure additionally pins the pairing: the
/// route gate darkened both akcipher hooks, so no akcipher program
/// attaches and the zero word stays unread.
fn akcipher_base_for_lane(route: &RouteResolution) -> u32 {
    let link = resolve_akcipher_base();
    if link.is_err() {
        for name in KCRYPTO_ROUTE_SYMBOLS
            .iter()
            .filter(|n| n.contains("akcipher"))
        {
            assert!(
                !route.ids.contains_key(*name),
                "link proof failed but {name} still validated (the route gate must darken it)"
            );
        }
    }
    link.unwrap_or(0)
}

/// Loaded + configured + attached sensor (RAII: drop detaches everything).
struct Sensor {
    loaded: LoadedKcrypto,
    /// Held (never read): dropping detaches.
    #[allow(dead_code)]
    links: Vec<OwnedLink>,
    /// Programs refused at load (verifier/capability): the lane
    /// attaches the rest like production, and each traffic test
    /// skips when a program it strictly needs is listed here
    /// ([`Sensor::require_loaded`]).
    unsupported: Vec<String>,
    /// Programs loaded but refused at attach: same treatment as
    /// [`Sensor::unsupported`] — production's staged bring-up keeps
    /// the rest attached, so the lane records the failure loudly
    /// and each traffic test skips when a program it strictly
    /// needs is listed here (tier-1 round-13 S-MAJOR-2).
    unattached: Vec<String>,
}

impl Sensor {
    /// Load once with the validated core + route ids from the same
    /// bringup the production loader computes, init `KCFG` from it,
    /// attach everything loaded. Returns `None` (after a `SKIP`
    /// print) when the bringup or the whole load refuses — that is
    /// correct product behavior, production refuses the session
    /// (tier-1 round-13 S-MAJOR-2). Panics (with stage context)
    /// only on catastrophic load failure (a structural
    /// `load_kcrypto` error is not a staged refusal — it means no
    /// graded unit ran, like a production measure-time fatal).
    /// Entries are validated
    /// hooks only (tier-1 MJ-2): never presence-admitted drifted
    /// hooks, never darkened-family hooks against zeroed KCFG
    /// words. A refused (verifier/capability) point degrades like
    /// production — recorded in [`Sensor::unsupported`], never a
    /// harness panic (tier-1 MAJOR); a loaded-but-unattachable
    /// point degrades the same way into [`Sensor::unattached`]
    /// (tier-1 round-13 S-MAJOR-2), because production's staged
    /// bring-up keeps the rest attached and reports the refusal
    /// instead of failing the session.
    fn attach(test: &str) -> Option<Self> {
        let bytes = kcrypto_bytes();
        let bringup = match resolve_kcrypto_bringup() {
            Ok(bringup) => bringup,
            Err(err) => {
                println!("SKIP: {test} needs a usable bringup, refused on this kernel: {err}");
                return None;
            }
        };
        let mut entries: Vec<(String, u32)> = KCRYPTO_SYMBOLS
            .iter()
            .filter_map(|name| {
                bringup
                    .core
                    .ids
                    .get(*name)
                    .map(|id| ((*name).to_owned(), *id))
            })
            .collect();
        for name in KCRYPTO_ROUTE_SYMBOLS {
            if let Some(id) = bringup.route.ids.get(*name) {
                entries.push(((*name).to_owned(), *id));
            }
        }
        let want = entries.len();
        let (loaded, statuses) = match load_kcrypto(&bytes, &entries) {
            Ok(pair) => pair,
            // Total staged refusal: production refuses with
            // `NoPointAttached`, so the test skips (tier-1
            // round-13 S-MAJOR-2); structural failures still fail.
            // Map-creation denial skips the same way (tier-1
            // round-14 U-MINOR-3: production `Load->Denied`).
            Err(LoaderError::LoadFailed { stage, errno, log }) => {
                println!(
                    "SKIP: {test} needs ≥1 loadable point (all refused: {stage} errno {errno} {log})"
                );
                return None;
            }
            Err(LoaderError::MapFailed { stage, errno }) => {
                println!(
                    "SKIP: {test} needs creatable maps (map creation denied: {stage} errno {errno})"
                );
                return None;
            }
            Err(err) => panic!("{test}: sensor load failed: {err}"),
        };
        // Pin, literal on purpose (never computed from the symbol
        // tables, so object drift fails loud): `load_kcrypto`
        // emits one status per parsed program, and the true
        // 22-prog object is the 9 core + 11 route symbol
        // programs plus the 2 v0.5.0 P3 AEAD lengths twins
        // (`kcrypto_aeadenc_len` / `kcrypto_aeaddec_len`, own
        // `fexit/crypto_aead_{encrypt,decrypt}_len` sections).
        // The twins share their mains' BTF ids and have no
        // symbol-table row (`KCRYPTO_TWIN_SECTIONS`):
        // 25 = 9 + 14 + 2.
        assert_eq!(statuses.len(), 25);
        // Refused points degrade like production (tier-1 MAJOR): an
        // entry is never silently Missing (entries were supplied),
        // and refused programs record loudly for the per-test load
        // gates below instead of panicking the harness.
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
                // supply symbols only, so a Missing twin is
                // expected even when its main's symbol entry is
                // present — for a twin, "supplied" means a `_len`
                // section entry (never the main symbol).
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
        let off = &bringup.off;
        // Production-shaped K5 tail (tier-2 C2): the BPF alloc chase
        // is pre-gated on `params_ok`, so the lane must resolve the
        // real K5 group — a zeroed tail would disarm the chase under
        // test and the alloc proofs would attest an unproven path.
        let k5 = &bringup.k5;
        let cfg = KConfig {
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
            // Route-scoped link (tier-2 MAJOR#2): the aggregate no
            // longer carries it — resolve separately, mirroring
            // production's optional resolution (staged bring-up
            // writes zero when the proof fails — tier-2 C2): the
            // suite must not fail on the layout absence/drift
            // production handles.
            akcipher_base: akcipher_base_for_lane(&bringup.route),
            // Chase-layout leg (tier-2 C2): rides K5 fail-soft.
            type_tfmsize_off: k5.type_tfmsize_off,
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
            // R4-M1 scan bounds (same clamp as `kconfig_from_offsets`;
            // zero would zero every name in the BPF scan).
            alg_name_len: off.alg_name_len.min(128),
            alg_drv_len: off.alg_drv_len.min(128),
            aead_assoclen_off: k5.aead_assoclen_off,
            aead_authsize_off: k5.aead_authsize_off,
            aead_base_off: k5.aead_base_off,
            sk_base_off: k5.sk_base_off,
            aead_len_ok: u8::from(k5.aead_len_ok),
            setkey_ok: u8::from(k5.setkey_ok),
            ahash_base_ok: 0,
            _pad5: 0,
            ahash_base_off: 0,
            alg_flags_off: 0,
        };
        map_update_bytes(
            &loaded.maps.config,
            &0u32.to_le_bytes(),
            &cfg.to_bytes(),
            "kcrypto_agg/kcfg",
        )
        .expect("KCFG init");
        let mut alloc = CookieAllocator::new(PlanGeneration::new(1));
        let mut links = Vec::with_capacity(want);
        let mut unattached = Vec::new();
        for (name, prog) in &loaded.progs {
            let range = alloc.allocate(1).expect("group range fits");
            let group = LinkGroup::from_range(
                object(),
                ProgramId::UprobeMultiSelfProbe,
                TargetScope::System,
                true,
                range,
            );
            let guard = GenerationGuard {
                generation: PlanGeneration::new(1),
            };
            match LocalPrivilegedAuthority.attach_group(&group, &guard, prog, Path::new(""), &[]) {
                Ok(link) => links.push(link),
                Err(err) => {
                    // Tier-1 round-13 S-MAJOR-2: production's staged
                    // bring-up keeps the rest attached on a per-link
                    // refusal, so the lane records loudly and degrades
                    // — per-test `require_*` gates below skip tests
                    // whose needed programs didn't attach.
                    println!("LOAD-SKIP: {name} loaded but attach failed: {err}");
                    unattached.push(name.clone());
                }
            }
        }
        // Tier-1 round-9 MAJOR: links attach only for loaded
        // programs, so the count pins `loaded_entries`, not
        // `want` — asserting `want` panicked on a refusing
        // kernel and left the `require_*` gates below dead.
        // Round-13 S-MAJOR-2: a loaded program either attaches or
        // is recorded unattached — both sides of the degraded
        // outcome pin the count, never a panic.
        assert_eq!(
            links.len() + unattached.len(),
            loaded_entries,
            "every loaded program attached or recorded unattached"
        );
        Some(Self {
            loaded,
            links,
            unsupported,
            unattached,
        })
    }

    /// Load gate (tier-1 MAJOR): the traffic test `test` strictly
    /// asserts rows from every listed program, so each must have
    /// loaded (validation alone doesn't prove the verifier
    /// accepted it) and attached (a verifier pass doesn't prove
    /// the link succeeded). Prints the refusal and returns false
    /// when any needed program was refused at load or at attach
    /// (tier-1 round-13 S-MAJOR-2).
    fn require_loaded(&self, test: &str, programs: &[&str]) -> bool {
        for program in programs {
            if self.unsupported.iter().any(|u| u == program) {
                println!("SKIP: {test} needs {program} loaded, refused at load on this kernel");
                return false;
            }
            if self.unattached.iter().any(|u| u == program) {
                println!("SKIP: {test} needs {program} attached, attach failed on this kernel");
                return false;
            }
        }
        true
    }

    /// Any-program variant of [`Sensor::require_loaded`] for tests
    /// whose only strict assertion is that traffic produced rows.
    fn require_any_loaded(&self, test: &str, programs: &[&str]) -> bool {
        if programs.iter().any(|program| {
            !self.unsupported.iter().any(|u| u == program)
                && !self.unattached.iter().any(|u| u == program)
        }) {
            return true;
        }
        println!(
            "SKIP: {test} needs one of {} loaded+attached, all refused on this kernel",
            programs.join("/")
        );
        false
    }

    /// Quiesce before terminal reads (tier-2 C6 MAJOR-2): detach
    /// FIRST (stops new BPF invocations at the source), then close
    /// the kernel fence and require the `Quiescent` receipt — the
    /// lane mirrors the product F1 order
    /// (`end_counting`, whose first close it skips). Every read below
    /// (`dump_kagg`/`dump_ktot`/`dump_kqskip`/`drain_ring`/
    /// `dump_kerr`/KWHO joins) runs past this call, so the three
    /// non-atomic map dumps compare settled maps, never live ones.
    fn detach_and_fence(&mut self) {
        self.links.clear();
        match close_kernel_fence(&self.loaded.maps).expect("lane fence close") {
            CloseOutcome::Quiescent(_) => {}
            CloseOutcome::Pending => panic!("lane fence never drained (sick machine?)"),
        }
    }
}

/// One dumped `KAGG` row: decoded attribution + names + folded value.
#[derive(Clone)]
struct AggRow {
    fam: u8,
    op: u8,
    res: u8,
    ctx: u8,
    alg: String,
    drv: String,
    /// Raw identity words (for the hash join).
    alg_words: [u64; 16],
    drv_words: [u64; 16],
    val: VAgg,
}

impl AggRow {
    fn ident_hash(&self) -> u64 {
        kcrypto_ident_hash(self.fam, self.op, &self.alg_words, &self.drv_words)
    }
}

fn words_to_bytes(words: &[u64; 16]) -> [u8; 128] {
    let mut out = [0u8; 128];
    for (i, w) in words.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Dump every `KAGG` row (key iteration + per-CPU fold).
fn dump_kagg(sensor: &Sensor) -> Vec<AggRow> {
    let ncpu = possible_cpus().expect("trusted possible CPU topology") as usize;
    let mut rows = Vec::new();
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KAGG key is KAgg, exactly 260B.
        let next =
            unsafe { map_get_next_key(&sensor.loaded.maps.agg, key.as_deref(), 260, "kagg/iter") }
                .expect("KAGG iteration");
        let Some(k) = next else { break };
        assert_eq!(k.len(), 260, "KAGG key size drifted");
        // SAFETY: KAGG value is VAgg, 120B × possible_cpus.
        let raw = unsafe { map_lookup_bytes(&sensor.loaded.maps.agg, &k, 120 * ncpu, "kagg/val") }
            .expect("KAGG lookup");
        let mut lanes = Vec::with_capacity(ncpu);
        for c in 0..ncpu {
            lanes.push(vagg_from_bytes(&raw[c * 120..(c + 1) * 120]).expect("VAgg lane"));
        }
        let keyd = kagg_from_bytes(&k).expect("KAgg key");
        let alg_words = keyd.alg();
        let drv_words = keyd.drv();
        rows.push(AggRow {
            fam: keyd.fam(),
            op: keyd.op(),
            res: keyd.res(),
            ctx: keyd.ctx(),
            alg: cstr(&words_to_bytes(&alg_words)),
            drv: cstr(&words_to_bytes(&drv_words)),
            alg_words,
            drv_words,
            val: fold_vagg(&lanes),
        });
        key = Some(k);
    }
    rows
}

/// Fold the `KQSKIP` queued-omission counter (tier-2 C5): lanes ×
/// per-program slots summed EXACTLY (mirrors the product
/// `read_kqskip` fold). The conservation oracle reconciles
/// `KTOT == ΣKAGG + KQSKIP` against this independently measured
/// count — never a derived gap.
fn dump_kqskip(sensor: &Sensor) -> u64 {
    let ncpu = possible_cpus().expect("trusted possible CPU topology") as usize;
    let mut total = 0u64;
    for prog in 0..KQSKIP_SLOTS {
        // SAFETY: KQSKIP value is u64 × possible_cpus, one slot per program.
        let raw = unsafe {
            map_lookup_bytes(
                &sensor.loaded.maps.qskip,
                &prog.to_le_bytes(),
                8 * ncpu,
                "kqskip/val",
            )
        }
        .expect("KQSKIP lookup");
        for c in 0..ncpu {
            let mut word = [0u8; 8];
            word.copy_from_slice(&raw[c * 8..(c + 1) * 8]);
            total = total.saturating_add(u64::from_le_bytes(word));
        }
    }
    total
}

/// Fold ALL `KTOT` per-program slots (ADR-0013: one slot per program;
/// mirrors the product `read_ktot` fold exactly).
fn dump_ktot(sensor: &Sensor) -> VAgg {
    let ncpu = possible_cpus().expect("trusted possible CPU topology") as usize;
    let mut lanes = Vec::with_capacity(ncpu * KTOT_SLOTS as usize);
    for prog in 0..KTOT_SLOTS {
        // SAFETY: KTOT value is VAgg, 120B × possible_cpus, one slot per program.
        let raw = unsafe {
            map_lookup_bytes(
                &sensor.loaded.maps.total,
                &prog.to_le_bytes(),
                120 * ncpu,
                "ktot/val",
            )
        }
        .expect("KTOT lookup");
        for c in 0..ncpu {
            lanes.push(vagg_from_bytes(&raw[c * 120..(c + 1) * 120]).expect("KTOT lane"));
        }
    }
    fold_vagg(&lanes)
}

/// M6 host-BTF proof: on a real kernel image every route symbol
/// lands in exactly one bucket, and every validated id is a real
/// FUNC id. Unprivileged (pure BTF read); skips honestly without
/// vmlinux BTF.
/// R3-m1: buckets crosscheck against RAW vmlinux BTF FUNC presence
/// (no validation — the baseline the bucketing must match): raw
/// present ⟺ ids|incompatible, raw absent ⟺ missing. kallsyms
/// rides along as diagnostic context only (built-in kallsyms
/// presence does not prove BTF presence — builds can omit
/// functions from BTF). The zero-incompatible pin lives in the
/// pinned-kernel test, which runs where the matrix declares the
/// kernel pinned — this test must not fail on an unknown kernel
/// where production correctly skips drift.
#[test]
fn route_resolution_partitions_live_btf() {
    if !btf_available() {
        println!("SKIP: route partition needs /sys/kernel/btf/vmlinux on this host");
        return;
    }
    let route = resolve_route_btf_ids().expect("route resolve reads BTF");
    assert_eq!(
        route.ids.len() + route.missing.len() + route.incompatible.len(),
        KCRYPTO_ROUTE_SYMBOLS.len(),
        "every route symbol lands in exactly one bucket"
    );
    let raw = resolve_route_func_presence().expect("raw FUNC presence reads BTF");
    // Diagnostic context only (T1E-m1 rule kept: `[module]`-suffixed
    // lines never count — modular is never in vmlinux BTF).
    let kallsyms = kryprobe_privilege::kallsyms::read_kallsyms();
    let kallsyms_present = |symbol: &str| {
        kallsyms.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.nth(2).is_some_and(|name| name == symbol)
                && fields.next().is_none_or(|fourth| !fourth.starts_with('['))
        })
    };
    for symbol in KCRYPTO_ROUTE_SYMBOLS {
        let in_ids = route.ids.contains_key(*symbol);
        let drifted = route
            .incompatible
            .iter()
            .any(|drift| drift.symbol == *symbol);
        let missing = route.missing.iter().any(|name| name == symbol);
        assert_eq!(
            [in_ids, drifted, missing]
                .iter()
                .filter(|bucket| **bucket)
                .count(),
            1,
            "{symbol} lands in exactly one bucket"
        );
        let context = format!("kallsyms_present={}", kallsyms_present(symbol));
        if raw[*symbol] {
            assert!(
                in_ids || drifted,
                "{symbol} has a raw BTF FUNC so it validates or drifts, never missing ({context})"
            );
        } else {
            assert!(
                missing,
                "{symbol} has no raw BTF FUNC so it is missing, never validated ({context})"
            );
        }
    }
    for (symbol, id) in &route.ids {
        assert_ne!(*id, 0, "{symbol} validated id is a real FUNC id");
    }
}

/// D4.2: the core buckets partition live BTF exactly like the
/// route ones — every symbol in one bucket, cross-checked
/// against raw FUNC presence. Partition-only (no fixed counts):
/// an unknown kernel where production correctly darkens must
/// not fail here.
#[test]
fn core_buckets_partition_live_btf() {
    if !btf_available() {
        println!("SKIP: core partition needs /sys/kernel/btf/vmlinux on this host");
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
    for (symbol, id) in &core.ids {
        assert_ne!(*id, 0, "{symbol} validated id is a real FUNC id");
    }
}

/// F-B1 regression pin: `KTOT` holds one slot per program (ADR-0013);
/// `dump_ktot` must fold all of them. A slot-count change fails here
/// loudly instead of silently diverging the test reader again.
#[test]
fn ktot_slot_count_pinned() {
    assert_eq!(
        KTOT_SLOTS, 26,
        "KTOT per-program slot count drifted; update dump_ktot"
    );
}

/// Count `KIDN` entries (+ read the drops counter, 0 when absent).
fn dump_kidn(sensor: &Sensor) -> (usize, u8) {
    let mut count = 0;
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KIDN key is u64, exactly 8B.
        let next =
            unsafe { map_get_next_key(&sensor.loaded.maps.ident, key.as_deref(), 8, "kidn/iter") }
                .expect("KIDN iteration");
        let Some(k) = next else { break };
        count += 1;
        key = Some(k);
    }
    // SAFETY: KIDN value is u8; value_len 1 is exact.
    let drops = unsafe {
        map_lookup_bytes(
            &sensor.loaded.maps.ident,
            &KIDN_DROPS.to_le_bytes(),
            1,
            "kidn/drops",
        )
    }
    .map(|v| v[0])
    .unwrap_or(0);
    (count, drops)
}

/// Drain `KRING` (test-local mmap consumer; read-only snapshot — the
/// consumer position is left alone since every test owns fresh maps).
fn drain_ring(sensor: &Sensor) -> Vec<KCtl> {
    let page = 4096usize;
    let max = 1usize << 20;
    // SAFETY: page-aligned lengths, valid map fd, checked for failure.
    let cons = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            sensor.loaded.maps.ring.as_raw_fd(),
            0,
        )
    };
    assert!(cons != libc::MAP_FAILED, "ring consumer mmap");
    struct Unmap {
        ptr: *mut libc::c_void,
        len: usize,
    }
    impl Drop for Unmap {
        fn drop(&mut self) {
            unsafe { libc::munmap(self.ptr, self.len) };
        }
    }
    let _cons = Unmap {
        ptr: cons,
        len: page,
    };
    let prod_len = page + 2 * max;
    // SAFETY: same contract as above.
    let prod = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            prod_len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            sensor.loaded.maps.ring.as_raw_fd(),
            page as libc::off_t,
        )
    };
    assert!(prod != libc::MAP_FAILED, "ring producer mmap");
    let _prod = Unmap {
        ptr: prod,
        len: prod_len,
    };
    // SAFETY: the two header words are live for the mappings' lifetime.
    let consumer = unsafe { *(cons as *const u64) };
    let producer = unsafe { *(prod as *const u64) };
    // SAFETY: the double mapping spans `2 * max` readable bytes.
    let data = unsafe { std::slice::from_raw_parts((prod as *const u8).add(page), 2 * max) };
    let mask = max as u64 - 1;
    let mut out = Vec::new();
    let mut pos = consumer;
    let mut visited = 0;
    while pos < producer && visited < 1024 {
        visited += 1;
        let off = (pos & mask) as usize;
        let hdr = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        if hdr & (1 << 31) != 0 {
            break; // Busy (writer in flight): stop like the drain worker.
        }
        let len = (hdr & !(1 << 31 | 1 << 30)) as usize;
        if len > max {
            break; // Corrupt length: stop, never over-read.
        }
        let total = 8 + ((len + 7) & !7);
        if pos.saturating_add(total as u64) > producer {
            break; // Torn record: stop.
        }
        if hdr & (1 << 30) == 0 {
            let rec = &data[off + 8..off + 8 + len];
            out.push(
                kctl_from_bytes(rec)
                    .unwrap_or_else(|| panic!("ring record is not a 48B KCtl (len={len})")),
            );
        }
        pos = pos.saturating_add(total as u64);
    }
    out
}

/// Sum rows matching `(fam, op, res, alg)` over all contexts (the P4
/// find/sum: background + cross-test traffic lives in other rows).
/// Rows match by NUL-terminated string: requested-name hashes are
/// cross-run unstable (heap padding past NUL is hashed).
fn sum_rows(rows: &[AggRow], fam: u8, op: u8, res: u8, alg: &str) -> VAgg {
    let mut out = VAgg::default();
    for row in rows
        .iter()
        .filter(|r| r.fam == fam && r.op == op && r.res == res && r.alg == alg)
    {
        out.calls = out.calls.saturating_add(row.val.calls);
        out.bytes = out.bytes.saturating_add(row.val.bytes);
        out.ok = out.ok.saturating_add(row.val.ok);
        out.errors = out.errors.saturating_add(row.val.errors);
        out.queued = out.queued.saturating_add(row.val.queued);
    }
    out
}

/// Capture gates: row-level pre-checks mirroring each test's asserted
/// cells (shared-VM stray-traffic retry — see `capture_gate`). Bounds
/// mirror the truth assertions exactly; unasserted dimensions stay
/// `Any` (the gate never rejects a capture the test would accept),
/// except OK-row class, which is exact by the BPF class-bucket
/// invariant. Alloc class stays `Any`: its ok value is
/// product-unspecified (the test deliberately does not assert it).
fn vagg_sums(val: &VAgg) -> CellSums {
    (val.calls, val.bytes, val.ok, val.errors, val.queued)
}

fn gate_skcipher(rows: &[AggRow]) -> CaptureVerdict {
    const CELLS: &[GateCell] = &[
        GateCell::bounded(
            "skcipher/enc",
            KFAM_SK,
            KOP_ENC,
            KRES_OK,
            "cbc(aes)",
            48,
            50,
            32,
        ),
        GateCell::bounded(
            "skcipher/dec",
            KFAM_SK,
            KOP_DEC,
            KRES_OK,
            "cbc(aes)",
            48,
            50,
            32,
        ),
        GateCell::calls_bytes(
            "any/alloc",
            KFAM_ANY,
            KOP_ALLOC,
            KRES_OK,
            "cbc(aes)",
            1,
            1,
            0,
        ),
        GateCell::calls(
            "skcipher/enc-err",
            KFAM_SK,
            KOP_ENC,
            KRES_ERR,
            "cbc(aes)",
            0,
            0,
        ),
        GateCell::calls(
            "skcipher/dec-err",
            KFAM_SK,
            KOP_DEC,
            KRES_ERR,
            "cbc(aes)",
            0,
            0,
        ),
    ];
    check_cells(CELLS, |c| {
        vagg_sums(&sum_rows(rows, c.fam, c.op, c.res, c.alg))
    })
}

fn gate_aead(rows: &[AggRow]) -> CaptureVerdict {
    const CELLS: &[GateCell] = &[
        GateCell::exact(
            "aead/enc", KFAM_AEAD, KOP_ENC, KRES_OK, "gcm(aes)", 11, 32, 11, 0, 0,
        ),
        GateCell::exact(
            "aead/dec", KFAM_AEAD, KOP_DEC, KRES_OK, "gcm(aes)", 10, 48, 10, 0, 0,
        ),
        GateCell::exact(
            "aead/dec-err",
            KFAM_AEAD,
            KOP_DEC,
            KRES_ERR,
            "gcm(aes)",
            1,
            48,
            0,
            1,
            0,
        ),
    ];
    check_cells(CELLS, |c| {
        vagg_sums(&sum_rows(rows, c.fam, c.op, c.res, c.alg))
    })
}

fn gate_hash(rows: &[AggRow]) -> CaptureVerdict {
    // G1 kernel-shape-aware hash cells (see `kcrypto_driver`'s
    // `gate_capture`): digest rows select the digest cells,
    // final-only rows (5.14 routing, zero bytes by design; clone
    // finalize lands there too, shash legs absent) select the
    // final cells with shash legs exact-zero, neither shape is
    // `Short`. Both together are `Excess` only when one shape's
    // required counts are satisfied (the other shape's rows are
    // then genuine contamination); mixed rows with neither shape
    // satisfied are `Short`, so a capture shortfall fails
    // immediately instead of hiding behind a retry (e63454d
    // semantics). Shape is read from the observed rows, never a
    // version string.
    let mut cells: [GateCell; 3] = [
        GateCell::exact(
            "ahash/digest",
            KFAM_AHASH,
            KOP_DIGEST,
            KRES_OK,
            "sha256",
            10,
            64,
            10,
            0,
            0,
        ),
        GateCell::exact(
            "shash/digest",
            KFAM_SHASH,
            KOP_DIGEST,
            KRES_OK,
            "sha256",
            10,
            64,
            10,
            0,
            0,
        ),
        GateCell::exact(
            "shash/finup",
            KFAM_SHASH,
            KOP_FINUP,
            KRES_OK,
            "sha256",
            6,
            16,
            6,
            0,
            0,
        ),
    ];
    let digest = vagg_sums(&sum_rows(rows, KFAM_AHASH, KOP_DIGEST, KRES_OK, "sha256"));
    let fin = vagg_sums(&sum_rows(rows, KFAM_AHASH, KOP_FINAL, KRES_OK, "sha256"));
    match (digest.0 > 0, fin.0 > 0) {
        (true, false) => {}
        (false, true) => {
            // Final shape: 10 oneshots + 6 clone finalize = 16
            // ahash/final calls at 0 bytes; shash legs exact-zero.
            cells[0] = GateCell::exact(
                "ahash/final",
                KFAM_AHASH,
                KOP_FINAL,
                KRES_OK,
                "sha256",
                16,
                0,
                16,
                0,
                0,
            );
            cells[1] = GateCell::exact(
                "shash/digest",
                KFAM_SHASH,
                KOP_DIGEST,
                KRES_OK,
                "sha256",
                0,
                64,
                0,
                0,
                0,
            );
            cells[2] = GateCell::exact(
                "shash/finup",
                KFAM_SHASH,
                KOP_FINUP,
                KRES_OK,
                "sha256",
                0,
                16,
                0,
                0,
                0,
            );
        }
        (false, false) => {
            return CaptureVerdict::Short(format!(
                "ahash shape: neither digest nor final rows observed \
                 (digest {digest:?}, final {fin:?}); one kernel shape must \
                 appear — zero coverage fails loud"
            ));
        }
        (true, true) => {
            // Mixed rows are retryable contamination (`Excess`)
            // only when one shape's required counts are satisfied
            // and the other shape's rows are the stray. When
            // neither shape meets its required counts the capture
            // is short (e.g. 9/10 digest calls + a stray final):
            // `Short` fails immediately, never a retry that could
            // hide an intermittent miss (e63454d semantics).
            let shash_digest =
                vagg_sums(&sum_rows(rows, KFAM_SHASH, KOP_DIGEST, KRES_OK, "sha256"));
            let shash_finup = vagg_sums(&sum_rows(rows, KFAM_SHASH, KOP_FINUP, KRES_OK, "sha256"));
            let digest_satisfied = digest.0 >= 10 && shash_digest.0 >= 10 && shash_finup.0 >= 6;
            let final_satisfied = fin.0 >= 16;
            if !digest_satisfied && !final_satisfied {
                return CaptureVerdict::Short(format!(
                    "ahash shape: mixed digest+final rows with capture \
                     shortfall (digest {digest:?}, final {fin:?}, \
                     shash_digest {shash_digest:?}, shash_finup \
                     {shash_finup:?}); neither shape meets its required \
                     counts — shortfall fails loud, never a retry"
                ));
            }
            return CaptureVerdict::Excess(format!(
                "ahash shape: mixed digest+final rows \
                 (digest {digest:?}, final {fin:?}); exactly one kernel \
                 shape may appear"
            ));
        }
    }
    check_cells(&cells, |c| {
        vagg_sums(&sum_rows(rows, c.fam, c.op, c.res, c.alg))
    })
}

fn gate_burst(rows: &[AggRow], ops: u64) -> CaptureVerdict {
    // Runtime truth: the burst length is fixture-reported per attempt.
    let cells = [GateCell::exact(
        "burst/enc",
        KFAM_SK,
        KOP_ENC,
        KRES_OK,
        "ctr(aes)",
        ops,
        4096,
        ops,
        0,
        0,
    )];
    check_cells(&cells, |c| {
        vagg_sums(&sum_rows(rows, c.fam, c.op, c.res, c.alg))
    })
}

/// Hand-built dump row (gate classification tests only).
#[allow(clippy::too_many_arguments)]
fn agg_row(
    fam: u8,
    op: u8,
    res: u8,
    alg: &str,
    calls: u64,
    bytes: u64,
    ok: u64,
    errors: u64,
    queued: u64,
) -> AggRow {
    AggRow {
        fam,
        op,
        res,
        ctx: KCTX_PROC,
        alg: alg.to_owned(),
        drv: "t-drv".to_owned(),
        alg_words: [0u64; 16],
        drv_words: [0u64; 16],
        val: VAgg {
            calls,
            bytes,
            ok,
            errors,
            queued,
            first_ns: 100,
            last_ns: 200,
            lat: [0; 8],
        },
    }
}

#[test]
fn capture_gates_classify_agg_tables() {
    // skcipher truth (dec at 49 exercises the bound interior; alloc
    // ok left 0 pins the class-Any behavior).
    let truth = vec![
        agg_row(KFAM_SK, KOP_ENC, KRES_OK, "cbc(aes)", 50, 1600, 50, 0, 0),
        agg_row(KFAM_SK, KOP_DEC, KRES_OK, "cbc(aes)", 49, 1568, 49, 0, 0),
        agg_row(KFAM_ANY, KOP_ALLOC, KRES_OK, "cbc(aes)", 1, 0, 0, 0, 0),
    ];
    assert_eq!(gate_skcipher(&truth), CaptureVerdict::Clean);
    // Absent error rows sum to zeros: clean, not short.
    // Stray decrypt op: excess.
    let mut rows = truth.clone();
    rows[1] = agg_row(KFAM_SK, KOP_DEC, KRES_OK, "cbc(aes)", 51, 1632, 51, 0, 0);
    assert!(matches!(gate_skcipher(&rows), CaptureVerdict::Excess(_)));
    // Stray error row where the test asserts absence: excess.
    let mut rows = truth.clone();
    rows.push(agg_row(
        KFAM_SK, KOP_ENC, KRES_ERR, "cbc(aes)", 1, 32, 0, 1, 0,
    ));
    assert!(matches!(gate_skcipher(&rows), CaptureVerdict::Excess(_)));
    // Kworker miss below the G9 floor: short, never retried.
    let mut rows = truth.clone();
    rows[0] = agg_row(KFAM_SK, KOP_ENC, KRES_OK, "cbc(aes)", 47, 1504, 47, 0, 0);
    assert!(matches!(gate_skcipher(&rows), CaptureVerdict::Short(_)));

    // AEAD truth.
    let truth = vec![
        agg_row(KFAM_AEAD, KOP_ENC, KRES_OK, "gcm(aes)", 11, 352, 11, 0, 0),
        agg_row(KFAM_AEAD, KOP_DEC, KRES_OK, "gcm(aes)", 10, 480, 10, 0, 0),
        agg_row(KFAM_AEAD, KOP_DEC, KRES_ERR, "gcm(aes)", 1, 48, 0, 1, 0),
    ];
    assert_eq!(gate_aead(&truth), CaptureVerdict::Clean);
    let mut rows = truth.clone();
    rows[1] = agg_row(KFAM_AEAD, KOP_DEC, KRES_OK, "gcm(aes)", 11, 528, 11, 0, 0);
    assert!(matches!(gate_aead(&rows), CaptureVerdict::Excess(_)));
    let mut rows = truth.clone();
    rows[0] = agg_row(KFAM_AEAD, KOP_ENC, KRES_OK, "gcm(aes)", 10, 320, 10, 0, 0);
    assert!(matches!(gate_aead(&rows), CaptureVerdict::Short(_)));

    // Hash truth.
    let truth = vec![
        agg_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, "sha256", 10, 640, 10, 0, 0),
        agg_row(KFAM_SHASH, KOP_DIGEST, KRES_OK, "sha256", 10, 640, 10, 0, 0),
        agg_row(KFAM_SHASH, KOP_FINUP, KRES_OK, "sha256", 6, 96, 6, 0, 0),
    ];
    assert_eq!(gate_hash(&truth), CaptureVerdict::Clean);
    // The v4 signature shape (foreign bytes at excess calls): excess.
    let mut rows = truth.clone();
    rows[1] = agg_row(
        KFAM_SHASH, KOP_DIGEST, KRES_OK, "sha256", 11, 26424, 11, 0, 0,
    );
    assert!(matches!(gate_hash(&rows), CaptureVerdict::Excess(_)));
    let mut rows = truth.clone();
    rows[2] = agg_row(KFAM_SHASH, KOP_FINUP, KRES_OK, "sha256", 5, 80, 5, 0, 0);
    assert!(matches!(gate_hash(&rows), CaptureVerdict::Short(_)));
    // G1 final shape (5.14 routing): 10 oneshots + 6 clone finalize
    // in final rows at zero bytes, digest and shash rows absent —
    // clean at exact truth.
    let final_truth = vec![
        agg_row(KFAM_AHASH, KOP_FINAL, KRES_OK, "sha256", 16, 0, 16, 0, 0),
        agg_row(KFAM_SHASH, KOP_DIGEST, KRES_OK, "sha256", 0, 0, 0, 0, 0),
        agg_row(KFAM_SHASH, KOP_FINUP, KRES_OK, "sha256", 0, 0, 0, 0, 0),
    ];
    assert_eq!(gate_hash(&final_truth), CaptureVerdict::Clean);
    // Neither shape: loud Short.
    let mut rows = final_truth.clone();
    rows.remove(0);
    assert!(matches!(
        gate_hash(&rows),
        CaptureVerdict::Short(ref d) if d.contains("neither digest nor final")
    ));
    // Final shortfall is Short; mixed shapes are Excess.
    let mut rows = final_truth.clone();
    rows[0] = agg_row(KFAM_AHASH, KOP_FINAL, KRES_OK, "sha256", 15, 0, 15, 0, 0);
    assert!(matches!(gate_hash(&rows), CaptureVerdict::Short(_)));
    let mut rows = truth.clone();
    rows.push(agg_row(
        KFAM_AHASH, KOP_FINAL, KRES_OK, "sha256", 1, 0, 1, 0, 0,
    ));
    assert!(matches!(
        gate_hash(&rows),
        CaptureVerdict::Excess(ref d) if d.contains("mixed digest+final")
    ));
    // Mixed rows with a capture shortfall are Short, never a retry:
    // 9/10 digest calls + a stray final failed immediately at
    // e63454d and must not hide behind re-capture now. A
    // companion-leg shortfall (finup 5/6) under mixed rows is
    // likewise Short.
    let mut rows = truth.clone();
    rows[0] = agg_row(KFAM_AHASH, KOP_DIGEST, KRES_OK, "sha256", 9, 576, 9, 0, 0);
    rows.push(agg_row(
        KFAM_AHASH, KOP_FINAL, KRES_OK, "sha256", 1, 0, 1, 0, 0,
    ));
    assert!(matches!(
        gate_hash(&rows),
        CaptureVerdict::Short(ref d)
            if d.contains("mixed digest+final") && d.contains("shortfall")
    ));
    let mut rows = truth.clone();
    rows[2] = agg_row(KFAM_SHASH, KOP_FINUP, KRES_OK, "sha256", 5, 80, 5, 0, 0);
    rows.push(agg_row(
        KFAM_AHASH, KOP_FINAL, KRES_OK, "sha256", 1, 0, 1, 0, 0,
    ));
    assert!(matches!(gate_hash(&rows), CaptureVerdict::Short(_)));
    // Final-shape mirror: 15/16 finals + a stray digest is Short;
    // exact 16 finals + a stray digest is genuine contamination.
    let mut rows = final_truth.clone();
    rows[0] = agg_row(KFAM_AHASH, KOP_FINAL, KRES_OK, "sha256", 15, 0, 15, 0, 0);
    rows.push(agg_row(
        KFAM_AHASH, KOP_DIGEST, KRES_OK, "sha256", 1, 64, 1, 0, 0,
    ));
    assert!(matches!(
        gate_hash(&rows),
        CaptureVerdict::Short(ref d) if d.contains("shortfall")
    ));
    let mut rows = final_truth.clone();
    rows.push(agg_row(
        KFAM_AHASH, KOP_DIGEST, KRES_OK, "sha256", 1, 64, 1, 0, 0,
    ));
    assert!(matches!(
        gate_hash(&rows),
        CaptureVerdict::Excess(ref d) if d.contains("mixed digest+final")
    ));

    // Burst truth at synthetic runtime ops.
    let ops = 150_000u64;
    let truth = vec![agg_row(
        KFAM_SK,
        KOP_ENC,
        KRES_OK,
        "ctr(aes)",
        ops,
        ops * 4096,
        ops,
        0,
        0,
    )];
    assert_eq!(gate_burst(&truth, ops), CaptureVerdict::Clean);
    let mut rows = truth.clone();
    rows[0] = agg_row(
        KFAM_SK,
        KOP_ENC,
        KRES_OK,
        "ctr(aes)",
        ops + 1,
        (ops + 1) * 4096,
        ops + 1,
        0,
        0,
    );
    assert!(matches!(gate_burst(&rows, ops), CaptureVerdict::Excess(_)));
    let mut rows = truth.clone();
    rows[0] = agg_row(
        KFAM_SK,
        KOP_ENC,
        KRES_OK,
        "ctr(aes)",
        ops - 1,
        (ops - 1) * 4096,
        ops - 1,
        0,
        0,
    );
    assert!(matches!(gate_burst(&rows, ops), CaptureVerdict::Short(_)));
}

/// The reconciling oracle is load-bearing on a NONZERO omission
/// (tier-2 C6 MAJOR-2): a totals table whose `KTOT` exceeds
/// `ΣKAGG` by exactly the independently measured `KQSKIP`
/// (`qskip = 2` here, on calls/queued only — an omission charges
/// zero bytes and never ok/errors) passes; the same table with
/// `qskip = 0` fails. Host-side (no BPF): pins the formula the
/// five lane oracles share, where live traffic always yields
/// `qskip == 0`.
#[test]
fn totals_oracle_reconciles_nonzero_qskip() {
    let rows = vec![
        agg_row(KFAM_SK, KOP_ENC, KRES_OK, "cbc(aes)", 50, 1600, 50, 0, 0),
        agg_row(KFAM_SK, KOP_DEC, KRES_OK, "cbc(aes)", 50, 1600, 50, 0, 0),
        agg_row(KFAM_SK, KOP_ENC, KRES_QUEUED, "cbc(aes)", 3, 96, 0, 0, 3),
    ];
    // ΣKAGG: calls 103, bytes 3296, ok 100, errors 0, queued 3.
    // KTOT with two queued omissions (KTOT-only by design):
    // calls 105, queued 5, bytes/ok/errors unchanged.
    let tot = VAgg {
        calls: 105,
        bytes: 3296,
        ok: 100,
        errors: 0,
        queued: 5,
        first_ns: 100,
        last_ns: 200,
        lat: [0; 8],
    };
    assert_totals_conservation(&rows, &tot, 2, "nonzero-qskip");
}

/// Companion: the same nonzero-gap table FAILS without the
/// reconciliation term — the oracle is not a vacuous equality.
#[test]
#[should_panic(expected = "KTOT.calls != ΣKAGG + KQSKIP")]
fn totals_oracle_rejects_unreconciled_gap() {
    let rows = vec![
        agg_row(KFAM_SK, KOP_ENC, KRES_OK, "cbc(aes)", 50, 1600, 50, 0, 0),
        agg_row(KFAM_SK, KOP_DEC, KRES_OK, "cbc(aes)", 50, 1600, 50, 0, 0),
        agg_row(KFAM_SK, KOP_ENC, KRES_QUEUED, "cbc(aes)", 3, 96, 0, 0, 3),
    ];
    let tot = VAgg {
        calls: 105,
        bytes: 3296,
        ok: 100,
        errors: 0,
        queued: 5,
        first_ns: 100,
        last_ns: 200,
        lat: [0; 8],
    };
    assert_totals_conservation(&rows, &tot, 0, "unreconciled-gap");
}

/// `ok + errors + queued == calls` on every row (the conservation law;
/// destroy rows are exempt — none exist — see the BPF limitation note).
fn assert_conservation(rows: &[AggRow], what: &str) {
    for row in rows {
        let sum = row.val.ok + row.val.errors + row.val.queued;
        assert_eq!(
            sum, row.val.calls,
            "{what}: row fam={} op={} res={} ctx={} alg={:?} breaks conservation ({sum} != {})",
            row.fam, row.op, row.res, row.ctx, row.alg, row.val.calls
        );
    }
}

/// C4/C6 honest zeros: `lat` all zero, only IDENT/OVERFLOW kinds on the ring.
fn assert_honest_zeros(rows: &[AggRow], ring: &[KCtl], what: &str) {
    for row in rows {
        assert_eq!(
            row.val.lat, [0; 8],
            "{what}: lat nonzero on fam={} op={} alg={:?}",
            row.fam, row.op, row.alg
        );
    }
    for ctl in ring {
        assert!(
            ctl.kind == KCTL_IDENT || ctl.kind == KCTL_OVERFLOW,
            "{what}: reserved ring kind {} emitted",
            ctl.kind
        );
        assert!(
            ctl.kind != KCTL_GENCHANGE && ctl.kind != KCTL_GAP && ctl.kind != KCTL_HEALTH,
            "{what}: reserved kind {} must stay zero-pinned",
            ctl.kind
        );
    }
}

/// C5 ring join: every IDENT references a dumped row by hash, with
/// consistent packed head/lengths/first-seen window.
///
/// Multi-row gates (several rows sharing one `(fam, op, alg, drv)` gate
/// via distinct `res`/`ctx` — e.g. dec-OK + dec-ERR): the IDENT carries
/// the FIRST-SEEN row's head, which need not be the dump-order-first
/// match — so the head must equal SOME row's head, and the `ns` must
/// fall in the UNION window across the gate's rows.
fn assert_ident_join(rows: &[AggRow], ring: &[KCtl], what: &str) {
    for ctl in ring.iter().filter(|c| c.kind == KCTL_IDENT) {
        let gated: Vec<&AggRow> = rows
            .iter()
            .filter(|r| r.ident_hash() == ctl.key_hash)
            .collect();
        assert!(
            !gated.is_empty(),
            "{what}: IDENT {:016x} joins no dumped row ({} rows)",
            ctl.key_hash,
            rows.len()
        );
        let heads: Vec<u64> = gated
            .iter()
            .map(|r| kctl_pack_head(r.fam, r.op, r.res, r.ctx))
            .collect();
        assert!(
            heads.contains(&ctl.val0),
            "{what}: IDENT head {:#x} matches no row of gate {:016x} ({heads:?})",
            ctl.val0,
            ctl.key_hash
        );
        // Lengths are gate-uniform (same names on every row).
        let (alg_len, drv_len) = (gated[0].alg.len() as u32, gated[0].drv.len() as u32);
        assert_eq!(
            ctl.val1,
            kctl_pack_lens(alg_len, drv_len),
            "{what}: IDENT lens mismatch for {:016x}",
            ctl.key_hash
        );
        let first = gated.iter().map(|r| r.val.first_ns).min().unwrap_or(0);
        let last = gated.iter().map(|r| r.val.last_ns).max().unwrap_or(0);
        assert!(
            first <= ctl.val2 && ctl.val2 <= last,
            "{what}: IDENT ns {} outside gate window [{first}, {last}]",
            ctl.val2
        );
        assert_eq!(ctl.val3, 0, "{what}: IDENT val3 must be reserved zero");
    }
}

/// Suite serialization lock: the sensors are system-wide, so parallel
/// tests' traffic would race each other's dumps (`KTOT` vs `ΣKAGG` is
/// exact only under quiescence). Each privileged test holds this across
/// its whole body (attach→detach), making sensor lifetimes disjoint;
/// per-identity find/sum additionally isolates each test's own traffic.
/// Poison-tolerant: a failed test must not cascade into lock errors.
static SUITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn suite_guard() -> std::sync::MutexGuard<'static, ()> {
    SUITE_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// `KTOT == ΣKAGG + KQSKIP` over ALL dumped rows (totals
/// conservation; holds exactly when neither map overflowed —
/// asserted overflow-free first). Queued omissions land in
/// `KTOT` only by design (tier-2 C4/C5) and reconcile against
/// the independently measured `KQSKIP` count (`qskip` — never a
/// derived gap): calls and queued admit it, bytes/ok/errors do
/// not (an omission charges zero bytes and never ok/errors).
fn assert_totals_conservation(rows: &[AggRow], tot: &VAgg, qskip: u64, what: &str) {
    let mut sum = VAgg::default();
    for row in rows {
        sum.calls = sum.calls.saturating_add(row.val.calls);
        sum.bytes = sum.bytes.saturating_add(row.val.bytes);
        sum.ok = sum.ok.saturating_add(row.val.ok);
        sum.errors = sum.errors.saturating_add(row.val.errors);
        sum.queued = sum.queued.saturating_add(row.val.queued);
    }
    assert_eq!(
        tot.calls,
        sum.calls.saturating_add(qskip),
        "{what}: KTOT.calls != ΣKAGG + KQSKIP"
    );
    assert_eq!(tot.bytes, sum.bytes, "{what}: KTOT.bytes != ΣKAGG");
    assert_eq!(tot.ok, sum.ok, "{what}: KTOT.ok != ΣKAGG");
    assert_eq!(tot.errors, sum.errors, "{what}: KTOT.errors != ΣKAGG");
    assert_eq!(
        tot.queued,
        sum.queued.saturating_add(qskip),
        "{what}: KTOT.queued != ΣKAGG + KQSKIP"
    );
}

/// No-overflow gate: no `OVERFLOW` ring event, drops counter zero, and
/// small maps (far from the caps). Call BEFORE any fold that
/// assumes overflow-freedom (totals conservation, exactness).
fn assert_no_overflow(sensor: &Sensor, ring: &[KCtl], what: &str) {
    assert!(
        ring.iter().all(|c| c.kind != KCTL_OVERFLOW),
        "{what}: OVERFLOW ring event present"
    );
    let (kidn_count, drops) = dump_kidn(sensor);
    assert_eq!(drops, 0, "{what}: ring-reserve drops counter nonzero");
    assert!(
        kidn_count < 64,
        "{what}: KIDN unexpectedly large ({kidn_count})"
    );
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn skcipher_exactness() {
    let _guard = suite_guard();
    if !lane_ready("skcipher_exactness") {
        return;
    }
    if !require_core_hooks(
        "skcipher_exactness",
        &[
            "crypto_alloc_tfm_node",
            "crypto_skcipher_encrypt",
            "crypto_skcipher_decrypt",
        ],
    ) {
        return;
    }
    // Bounded re-capture on the contamination signature (kernel-wide
    // rows + shared-VM background traffic — see `capture_gate`).
    // EXCESS re-captures (max 3); SHORTFALL fails immediately.
    let (sensor, rows, tot, ring) = {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let Some(mut sensor) = Sensor::attach("skcipher_exactness") else {
                return;
            };
            if !sensor.require_loaded(
                "skcipher_exactness",
                &["kcrypto_alloc", "kcrypto_skenc", "kcrypto_skdec"],
            ) {
                return;
            }
            let counts = alg_fixture::skcipher_roundtrip("cbc(aes)", 50).expect("skcipher traffic");
            assert_eq!((counts.enc, counts.dec), (50, 50));
            sensor.detach_and_fence();
            let rows = dump_kagg(&sensor);
            let tot = dump_ktot(&sensor);
            let ring = drain_ring(&sensor);
            match gate_skcipher(&rows) {
                CaptureVerdict::Clean => break (sensor, rows, tot, ring),
                CaptureVerdict::Short(detail) => {
                    panic!("capture shortfall (sensor miss, not contamination): {detail}")
                }
                CaptureVerdict::Excess(detail) if attempt < 3 => {
                    println!(
                        "RETRY: skcipher capture attempt {attempt} contaminated ({detail}); re-capturing on a fresh sensor"
                    );
                }
                CaptureVerdict::Excess(detail) => {
                    panic!("capture contaminated 3/3 attempts (shared-VM stray traffic): {detail}")
                }
            }
        }
    };
    assert_no_overflow(&sensor, &ring, "skcipher");
    // Per-identity exactness (P4: fixture truth vs sensor delta).
    // BOUNDED 48..=50 (G9 kworker-miss finding: cbc(aes) is
    // cryptd-async here and ~1% of kworker completions never reach BPF
    // — see the kcrypto_driver comment + evidence/review-remain/
    // g9-kworker-miss/). Shape stays exact.
    let enc = sum_rows(&rows, KFAM_SK, KOP_ENC, KRES_OK, "cbc(aes)");
    assert!(
        (48..=50).contains(&enc.calls) && enc.bytes == enc.calls * 32 && enc.ok == enc.calls,
        "sk enc bounded 48..=50 with exact shape: {enc:?}"
    );
    assert_eq!(enc.errors, 0, "sk enc errors");
    assert_eq!(
        enc.queued, 0,
        "sk enc queued (ok cell carries no queued subcount)"
    );
    let dec = sum_rows(&rows, KFAM_SK, KOP_DEC, KRES_OK, "cbc(aes)");
    assert!(
        (48..=50).contains(&dec.calls) && dec.bytes == dec.calls * 32 && dec.ok == dec.calls,
        "sk dec bounded 48..=50 with exact shape: {dec:?}"
    );
    let alloc = sum_rows(&rows, KFAM_ANY, KOP_ALLOC, KRES_OK, "cbc(aes)");
    assert_eq!(alloc.calls, 1, "sk alloc calls (one bind)");
    assert_eq!(alloc.bytes, 0, "alloc carries no bytes");
    // Error rows for this identity must not exist (clean roundtrip).
    let enc_err = sum_rows(&rows, KFAM_SK, KOP_ENC, KRES_ERR, "cbc(aes)");
    let dec_err = sum_rows(&rows, KFAM_SK, KOP_DEC, KRES_ERR, "cbc(aes)");
    assert_eq!(
        enc_err.calls + dec_err.calls,
        0,
        "no error rows on clean traffic"
    );
    assert_conservation(&rows, "skcipher");
    assert_totals_conservation(&rows, &tot, dump_kqskip(&sensor), "skcipher");
    assert_honest_zeros(&rows, &ring, "skcipher");
    assert_ident_join(&rows, &ring, "skcipher");
    // First/last stamps are seen-edge stamps inside the run window.
    for row in &rows {
        assert!(
            row.val.first_ns > 0 && row.val.first_ns <= row.val.last_ns,
            "skcipher: bad stamps on {:?}/{}",
            row.alg,
            row.op
        );
    }
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn aead_exactness_and_bad_tag_errors() {
    let _guard = suite_guard();
    if !lane_ready("aead_exactness_and_bad_tag_errors") {
        return;
    }
    if !alg_fixture::aead_alg_available("gcm(aes)") {
        println!(
            "SKIP: aead_exactness_and_bad_tag_errors requires an AEAD alg (none bind on this kernel)"
        );
        return;
    }
    if !require_core_hooks(
        "aead_exactness_and_bad_tag_errors",
        &["crypto_aead_encrypt", "crypto_aead_decrypt"],
    ) {
        return;
    }
    // Bounded re-capture on the contamination signature (see
    // `capture_gate`): EXCESS re-captures (max 3), SHORTFALL fails.
    let (sensor, rows, tot, ring) = {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let Some(mut sensor) = Sensor::attach("aead_exactness_and_bad_tag_errors") else {
                return;
            };
            if !sensor.require_loaded(
                "aead_exactness_and_bad_tag_errors",
                &["kcrypto_aeadenc", "kcrypto_aeaddec"],
            ) {
                return;
            }
            let counts = alg_fixture::aead_roundtrip("gcm(aes)", 10).expect("aead traffic");
            assert_eq!((counts.enc, counts.dec), (10, 10));
            alg_fixture::aead_decrypt_bad_tag("gcm(aes)").expect("bad-tag decrypt must EBADMSG");
            sensor.detach_and_fence();
            let rows = dump_kagg(&sensor);
            let tot = dump_ktot(&sensor);
            let ring = drain_ring(&sensor);
            match gate_aead(&rows) {
                CaptureVerdict::Clean => break (sensor, rows, tot, ring),
                CaptureVerdict::Short(detail) => {
                    panic!("capture shortfall (sensor miss, not contamination): {detail}")
                }
                CaptureVerdict::Excess(detail) if attempt < 3 => {
                    println!(
                        "RETRY: aead capture attempt {attempt} contaminated ({detail}); re-capturing on a fresh sensor"
                    );
                }
                CaptureVerdict::Excess(detail) => {
                    panic!("capture contaminated 3/3 attempts (shared-VM stray traffic): {detail}")
                }
            }
        }
    };
    assert_no_overflow(&sensor, &ring, "aead");
    // N=10 clean roundtrip + 1 bad-tag encrypt + 1 bad-tag (failed) decrypt.
    let enc = sum_rows(&rows, KFAM_AEAD, KOP_ENC, KRES_OK, "gcm(aes)");
    assert_eq!(enc.calls, 11, "aead enc calls (10 + bad-tag setup)");
    assert_eq!(enc.bytes, 11 * 32, "aead enc bytes (C2 cryptlen)");
    assert_eq!(enc.ok, 11, "aead enc ok");
    let dec = sum_rows(&rows, KFAM_AEAD, KOP_DEC, KRES_OK, "gcm(aes)");
    assert_eq!(dec.calls, 10, "aead dec calls");
    assert_eq!(dec.bytes, 10 * 48, "aead dec bytes (cryptlen incl. tag)");
    assert_eq!(dec.ok, 10, "aead dec ok");
    // The errors bucket, proven live: the bad-tag decrypt classified ERR.
    let dec_err = sum_rows(&rows, KFAM_AEAD, KOP_DEC, KRES_ERR, "gcm(aes)");
    assert_eq!(dec_err.calls, 1, "bad-tag decrypt observed");
    assert_eq!(dec_err.errors, 1, "bad-tag decrypt classified errors");
    assert_eq!(dec_err.ok, 0, "bad-tag decrypt not ok");
    assert_eq!(
        dec_err.bytes, 48,
        "bad-tag decrypt bytes (failed leg still sized)"
    );
    assert_eq!(dec_err.queued, 0, "no queued on sync host");
    assert_conservation(&rows, "aead");
    assert_totals_conservation(&rows, &tot, dump_kqskip(&sensor), "aead");
    assert_honest_zeros(&rows, &ring, "aead");
    assert_ident_join(&rows, &ring, "aead");
}

/// KWHO per-lane stride for the live `hash/who-value` reader below.
/// The kernel writes `stride * possible_cpus` bytes with no userspace
/// length (`map_lookup_bytes` takes none), so an undersized stride is
/// a kernel heap overwrite (L-SEC-02). Pinned to the ABI `VWho` twin
/// by `kwho_live_stride_matches_abi_twin`.
const KWHO_LIVE_STRIDE: usize = 112;

#[test]
fn kwho_live_stride_matches_abi_twin() {
    // INT-1: the privileged `hash/who-value` reader sizes its kernel
    // buffer AND its lane split from KWHO_LIVE_STRIDE; the kernel
    // writes the full ABI `VWho` per possible CPU. Any drift between
    // the live stride and the twin is a heap overwrite live, so this
    // unprivileged pin must fail before any privileged run can.
    use kryprobe_abi::kcrypto_agg::{VWho, vwho_from_bytes};
    assert_eq!(
        KWHO_LIVE_STRIDE,
        std::mem::size_of::<VWho>(),
        "live KWHO stride must equal the ABI VWho twin size"
    );
    assert_eq!(
        KWHO_LIVE_STRIDE, 112,
        "ABI VWho is 88B (F01 provenance tail)"
    );
    assert_eq!(KWHO_LIVE_STRIDE % 8, 0, "percpu lanes stay 8-aligned");
    assert!(
        vwho_from_bytes(&[0u8; KWHO_LIVE_STRIDE]).is_some(),
        "exactly-stride lanes must decode"
    );
    assert!(
        vwho_from_bytes(&[0u8; 80]).is_none(),
        "stale-80B lanes must refuse"
    );
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn hash_points_observed() {
    let _guard = suite_guard();
    if !lane_ready("hash_points_observed") {
        return;
    }
    if !require_core_hooks(
        "hash_points_observed",
        &[
            "crypto_ahash_digest",
            "crypto_shash_digest",
            "crypto_shash_finup",
        ],
    ) {
        return;
    }
    let prepared = alg_fixture::PreparedHashFinups::new("sha256").expect("prepare hash prefix");
    // Bounded re-capture on the contamination signature (see
    // `capture_gate`): EXCESS re-captures (max 3), SHORTFALL fails.
    // Preparation stays pre-sensor (invisible); `finish` repeats.
    let (sensor, rows, tot, ring) = {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let Some(mut sensor) = Sensor::attach("hash_points_observed") else {
                return;
            };
            if !sensor.require_loaded(
                "hash_points_observed",
                &["kcrypto_ahash", "kcrypto_shash", "kcrypto_finup"],
            ) {
                return;
            }
            let single = alg_fixture::hash_digest("sha256", 10).expect("hash traffic");
            assert_eq!(single.digests, 10);
            assert_eq!(single.digest_len, 32);
            let multi = prepared
                .finish(6)
                .expect("cloned finup traffic and digest goldens");
            assert_eq!((multi.digests, multi.digest_len), (6, 32));
            sensor.detach_and_fence();
            let rows = dump_kagg(&sensor);
            let tot = dump_ktot(&sensor);
            let ring = drain_ring(&sensor);
            match gate_hash(&rows) {
                CaptureVerdict::Clean => break (sensor, rows, tot, ring),
                CaptureVerdict::Short(detail) => {
                    panic!("capture shortfall (sensor miss, not contamination): {detail}")
                }
                CaptureVerdict::Excess(detail) if attempt < 3 => {
                    println!(
                        "RETRY: hash capture attempt {attempt} contaminated ({detail}); re-capturing on a fresh sensor"
                    );
                }
                CaptureVerdict::Excess(detail) => {
                    panic!("capture contaminated 3/3 attempts (shared-VM stray traffic): {detail}")
                }
            }
        }
    };
    assert_no_overflow(&sensor, &ring, "hash");
    // Single-shot digest: one ahash + one shash observation per op,
    // each sized 64B (C2 nbytes / shash len arg). The hash legs are
    // kernel-shape-aware (G1): digest-shaped kernels (6.12+) land
    // the 10 oneshots in ahash/digest rows behind sync shash
    // digest/finup legs; 5.14 routes hash through ahash/final (0
    // bytes by design), where the 6 clone finalize also land (16
    // calls total) and no shash rows fire (guest row dump).
    // Exactly one shape at exact truth, other legs exact-zero;
    // shape read from the rows, never a version string.
    let ahash_digest = sum_rows(&rows, KFAM_AHASH, KOP_DIGEST, KRES_OK, "sha256");
    let ahash_final = sum_rows(&rows, KFAM_AHASH, KOP_FINAL, KRES_OK, "sha256");
    if ahash_digest.calls > 0 {
        assert_eq!(ahash_digest.calls, 10, "ahash digest calls");
        assert_eq!(ahash_digest.bytes, 10 * 64, "ahash digest bytes");
        assert_eq!(ahash_digest.ok, 10, "ahash digest ok");
        assert_eq!(
            (
                ahash_final.calls,
                ahash_final.bytes,
                ahash_final.ok,
                ahash_final.errors,
                ahash_final.queued
            ),
            (0, 0, 0, 0, 0),
            "ahash final rows absent on a digest-shaped kernel"
        );
        let shash = sum_rows(&rows, KFAM_SHASH, KOP_DIGEST, KRES_OK, "sha256");
        assert_eq!(shash.calls, 10, "shash digest calls");
        assert_eq!(shash.bytes, 10 * 64, "shash digest bytes (len arg)");
        assert_eq!(shash.ok, 10, "shash digest ok");
        // Prepared prefix is outside capture. One finup per clone on
        // the qualified shash route, sized only by its 16-byte
        // final argument.
        let finup = sum_rows(&rows, KFAM_SHASH, KOP_FINUP, KRES_OK, "sha256");
        assert_eq!(finup.calls, 6, "one finup per clone");
        assert_eq!(finup.bytes, 6 * 16, "finup argument bytes, not full input");
        assert_eq!(finup.ok, 6, "finup ok");
        assert_eq!((finup.errors, finup.queued), (0, 0));
    } else {
        assert_eq!(
            ahash_final.calls, 16,
            "ahash final calls (5.14 shape: 10 oneshots + 6 clones)"
        );
        assert_eq!(ahash_final.bytes, 0, "ahash final bytes zero by design");
        assert_eq!(ahash_final.ok, 16, "ahash final ok");
        assert_eq!((ahash_final.errors, ahash_final.queued), (0, 0));
        assert_eq!(
            (
                ahash_digest.calls,
                ahash_digest.bytes,
                ahash_digest.ok,
                ahash_digest.errors,
                ahash_digest.queued
            ),
            (0, 0, 0, 0, 0),
            "ahash digest absent on a final-shaped kernel"
        );
        let shash = sum_rows(&rows, KFAM_SHASH, KOP_DIGEST, KRES_OK, "sha256");
        assert_eq!(
            (
                shash.calls,
                shash.bytes,
                shash.ok,
                shash.errors,
                shash.queued
            ),
            (0, 0, 0, 0, 0),
            "shash digest absent on a final-shaped kernel"
        );
        let finup = sum_rows(&rows, KFAM_SHASH, KOP_FINUP, KRES_OK, "sha256");
        assert_eq!(
            (
                finup.calls,
                finup.bytes,
                finup.ok,
                finup.errors,
                finup.queued
            ),
            (0, 0, 0, 0, 0),
            "shash finup absent on a final-shaped kernel"
        );
    }
    // Global counts cannot be satisfied by foreign traffic replacing a
    // missing owned call. Join each fixture-proof row to its full KWHO
    // identity: shash/finup carries the proof on a digest-shaped
    // kernel, ahash/final on a final-shaped kernel (16 calls there;
    // final rows exact-zero/absent on the digest shape, so the final
    // leg is vacuous there) — a missed fixture final plus one foreign
    // final of the same algorithm must not pass counts + conservation.
    for row in rows.iter().filter(|r| {
        ((r.fam == KFAM_SHASH && r.op == KOP_FINUP) || (r.fam == KFAM_AHASH && r.op == KOP_FINAL))
            && r.alg == "sha256"
    }) {
        use kryprobe_abi::kcrypto_agg::{kh_of, vwho_from_bytes};
        use kryprobe_abi::kcrypto_ctx::{KCTX_KEY_SIZE, kctx_key_from_bytes};
        let hash = kh_of(
            row.fam,
            row.op,
            row.res,
            row.ctx,
            &row.alg_words,
            &row.drv_words,
        );
        let mut key = None;
        let mut owned_calls = 0;
        loop {
            // SAFETY: KWHO has the keys of KCTX, values KWHO_LIVE_STRIDE bytes per
            // possible CPU (pinned to the ABI VWho twin by
            // kwho_live_stride_matches_abi_twin).
            let next = unsafe {
                map_get_next_key(
                    &sensor.loaded.maps.who,
                    key.as_deref(),
                    KCTX_KEY_SIZE,
                    "hash/who-key",
                )
            }
            .expect("caller keys");
            let Some(k) = next else { break };
            let identity = kctx_key_from_bytes(&k).expect("caller key layout");
            if identity.kh == hash {
                let raw = unsafe {
                    map_lookup_bytes(
                        &sensor.loaded.maps.who,
                        &k,
                        KWHO_LIVE_STRIDE
                            * possible_cpus().expect("trusted possible CPU topology") as usize,
                        "hash/who-value",
                    )
                }
                .expect("caller values");
                let calls: u64 = raw
                    .as_chunks::<KWHO_LIVE_STRIDE>()
                    .0
                    .iter()
                    .map(|lane| vwho_from_bytes(lane).expect("caller value layout").calls)
                    .sum();
                assert_eq!(
                    identity.tgid,
                    std::process::id(),
                    "foreign traffic cannot satisfy the fixture \
                     (fam={} op={} alg={:?})",
                    row.fam,
                    row.op,
                    row.alg
                );
                owned_calls += calls;
            }
            key = Some(k);
        }
        assert_eq!(
            owned_calls, row.val.calls,
            "caller counts reconcile to aggregate (fam={} op={} alg={:?})",
            row.fam, row.op, row.alg
        );
    }
    assert_conservation(&rows, "hash");
    assert_totals_conservation(&rows, &tot, dump_kqskip(&sensor), "hash");
    assert_honest_zeros(&rows, &ring, "hash");
    assert_ident_join(&rows, &ring, "hash");
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn burst_exactness_near_million() {
    let _guard = suite_guard();
    if !lane_ready("burst_exactness_near_million") {
        return;
    }
    if !require_core_hooks("burst_exactness_near_million", &["crypto_skcipher_encrypt"]) {
        return;
    }
    // Bounded re-capture on the contamination signature (see
    // `capture_gate`): EXCESS re-captures (max 3), SHORTFALL fails.
    // The gate's truth is this attempt's fixture-reported ops.
    let (sensor, rows, tot, ring, ops) = {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let Some(mut sensor) = Sensor::attach("burst_exactness_near_million") else {
                return;
            };
            if !sensor.require_loaded("burst_exactness_near_million", &["kcrypto_skenc"]) {
                return;
            }
            // Distinct alg from the skcipher test (parallel-run isolation).
            let burst = alg_fixture::burst_encrypt("ctr(aes)", 10).expect("burst traffic");
            assert!(
                burst.ops > 100_000,
                "burst made sensible progress: {}",
                burst.ops
            );
            sensor.detach_and_fence();
            let rows = dump_kagg(&sensor);
            let tot = dump_ktot(&sensor);
            let ring = drain_ring(&sensor);
            match gate_burst(&rows, burst.ops) {
                CaptureVerdict::Clean => break (sensor, rows, tot, ring, burst.ops),
                CaptureVerdict::Short(detail) => {
                    panic!("capture shortfall (sensor miss, not contamination): {detail}")
                }
                CaptureVerdict::Excess(detail) if attempt < 3 => {
                    println!(
                        "RETRY: burst capture attempt {attempt} contaminated ({detail}); re-capturing on a fresh sensor"
                    );
                }
                CaptureVerdict::Excess(detail) => {
                    panic!("capture contaminated 3/3 attempts (shared-VM stray traffic): {detail}")
                }
            }
        }
    };
    assert_no_overflow(&sensor, &ring, "burst");
    // P4 at scale: the sensor delta equals fixture truth EXACTLY.
    let enc = sum_rows(&rows, KFAM_SK, KOP_ENC, KRES_OK, "ctr(aes)");
    assert_eq!(enc.calls, ops, "burst enc calls == fixture truth");
    assert_eq!(
        enc.bytes,
        ops * 4096,
        "burst enc bytes == ops * 4KiB (no sampling, no drops)"
    );
    assert_eq!(enc.ok, ops, "burst enc ok");
    assert_eq!(enc.errors + enc.queued, 0, "burst clean buckets");
    assert_conservation(&rows, "burst");
    assert_totals_conservation(&rows, &tot, dump_kqskip(&sensor), "burst");
    assert_honest_zeros(&rows, &ring, "burst");
    assert_ident_join(&rows, &ring, "burst");
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn kcfg_roundtrip_matches_resolver() {
    let _guard = suite_guard();
    if !lane_ready("kcfg_roundtrip_matches_resolver") {
        return;
    }
    // Load only (no attach, no traffic): the KCFG row
    // (`KConfig::WIRE_SIZE` bytes) the loader path writes must
    // read back byte-identical (pin + codec + dims).
    let bytes = kcrypto_bytes();
    // Same bringup the production loader computes (tier-1: the
    // test oracle must not be a second legacy resolution chain).
    // Entries are validated hooks only (tier-1 MJ-2, as in
    // `Sensor::attach` above). A refused bringup is correct
    // product behavior — production refuses the session — so the
    // roundtrip skips, never fails (tier-1 round-13 S-MAJOR-2).
    let bringup = match resolve_kcrypto_bringup() {
        Ok(bringup) => bringup,
        Err(err) => {
            println!("SKIP: KCFG roundtrip needs a usable bringup, refused on this kernel: {err}");
            return;
        }
    };
    // Entries are validated hooks, core+route like production
    // staged bring-up and `Sensor::attach` (tier-1 round-13
    // S-MAJOR-5): core-only entries go empty on a core-zero
    // kernel where the product proceeds route-only.
    let entries: Vec<(String, u32)> = KCRYPTO_SYMBOLS
        .iter()
        .filter_map(|name| {
            bringup
                .core
                .ids
                .get(*name)
                .map(|id| ((*name).to_owned(), *id))
        })
        .chain(KCRYPTO_ROUTE_SYMBOLS.iter().filter_map(|name| {
            bringup
                .route
                .ids
                .get(*name)
                .map(|id| ((*name).to_owned(), *id))
        }))
        .collect();
    // Total staged refusal: production refuses with
    // `NoPointAttached`, so the roundtrip skips (tier-1 round-13
    // S-MAJOR-2); structural failures still fail. Map-creation
    // denial skips the same way (tier-1 round-14 U-MINOR-3:
    // production `Load->Denied`).
    let (loaded, _) = match load_kcrypto(&bytes, &entries) {
        Ok(pair) => pair,
        Err(LoaderError::LoadFailed { stage, errno, log }) => {
            println!(
                "SKIP: KCFG roundtrip needs ≥1 loadable point (all refused: {stage} errno {errno} {log})"
            );
            return;
        }
        Err(LoaderError::MapFailed { stage, errno }) => {
            println!(
                "SKIP: KCFG roundtrip needs creatable maps (map creation denied: {stage} errno {errno})"
            );
            return;
        }
        Err(err) => panic!("load for KCFG roundtrip failed: {err}"),
    };
    let off = &bringup.off;
    // Production-shaped K5 tail (tier-2 C2): same as the body-test
    // site above — the roundtrip pins the real loader projection.
    let k5 = &bringup.k5;
    let cfg = KConfig {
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
        // Route-scoped link (tier-2 MAJOR#2): the aggregate no
        // longer carries it — resolve separately, mirroring
        // production's optional resolution (tier-2 C2 helper).
        akcipher_base: akcipher_base_for_lane(&bringup.route),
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
        // R4-M1 scan bounds (same clamp as `kconfig_from_offsets`;
        // zero would zero every name in the BPF scan).
        alg_name_len: off.alg_name_len.min(128),
        alg_drv_len: off.alg_drv_len.min(128),
        // Chase-layout leg (tier-2 C2): rides K5 fail-soft.
        type_tfmsize_off: k5.type_tfmsize_off,
        aead_assoclen_off: k5.aead_assoclen_off,
        aead_authsize_off: k5.aead_authsize_off,
        aead_base_off: k5.aead_base_off,
        sk_base_off: k5.sk_base_off,
        aead_len_ok: u8::from(k5.aead_len_ok),
        setkey_ok: u8::from(k5.setkey_ok),
        ahash_base_ok: 0,
        _pad5: 0,
        ahash_base_off: 0,
        alg_flags_off: 0,
    };
    let want = cfg.to_bytes();
    assert_eq!(
        want.len(),
        132,
        "KCFG wire is 132B (C2 + shash_base + akcipher_base + K5 tail + ctx-v1 pair + F5 pair + R4-M1 bounds + type_tfmsize_off + v0.5.0 P2/P3 words + two offsets for key lengths and queued requests)"
    );
    map_update_bytes(
        &loaded.maps.config,
        &0u32.to_le_bytes(),
        &want,
        "kcfg/roundtrip",
    )
    .expect("KCFG write");
    // SAFETY: the buffer is exactly `KConfig::WIRE_SIZE` — the
    // `KCFG` map value size (loader `KCRYPTO_MAPS` `value_size`
    // 132 + BPF `size_of::<KConfig>() == 132` static assert),
    // pinned to `cfg.to_bytes().len()` by the assert above.
    // Symbolic, never a literal: a wire growth must not stale
    // this read into a short-buffer heap overwrite (L-SEC-02;
    // the stale 104B literal here SIGABRT'd under the 132B wire).
    let got = unsafe {
        map_lookup_bytes(
            &loaded.maps.config,
            &0u32.to_le_bytes(),
            KConfig::WIRE_SIZE,
            "kcfg/roundtrip",
        )
    }
    .expect("KCFG read");
    assert_eq!(got, want, "KCFG must roundtrip byte-identical");
}

#[test]
fn c3_first_member_links_reverified() {
    // Unprivileged (BTF read only): re-verifies every C3 literal-0 link
    // from LIVE BTF and fails closed on any nonzero (same walker the
    // loader asserts with — a kernel struct reorder breaks loudly here
    // instead of mis-chasing in BPF). Scoped to lit families
    // (tier-1 MINOR): an unneeded or darkened family's link is
    // unread by production, so the pin skips it with reason
    // instead of failing where the product proceeds degraded.
    if !btf_available() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    assert_eq!(
        FIRST_MEMBER_LINKS.len(),
        4,
        "four C3 links (shash retired to resolution)"
    );
    // A refused bringup (shared-layout refusal) is correct product
    // behavior — production refuses the session — so the structural
    // check skips, never fails (tier-1 round-14 U-MINOR-2).
    let bringup = match resolve_kcrypto_bringup() {
        Ok(bringup) => bringup,
        Err(err) => {
            println!(
                "SKIP: c3_first_member_links_reverified needs a usable bringup, refused on this kernel: {err}"
            );
            return;
        }
    };
    let need = FamilyNeed::from_resolutions(&bringup.core, &bringup.route);
    let mut checked = 0u32;
    for (type_name, member) in FIRST_MEMBER_LINKS {
        // Same table as Phase D (a future link panics here until
        // mapped — loud, matching the fail-closed link gate).
        let lit = match (*type_name, *member) {
            ("aead_request", "base") => need.aead,
            ("ahash_request", "base") => need.ahash,
            ("shash_desc", "tfm") => need.shash,
            ("skcipher_request", "cryptlen") => need.sk,
            _ => panic!("FIRST_MEMBER_LINKS carries an unmapped link {type_name}.{member}"),
        };
        if !lit {
            println!("SKIP: C3 {type_name}.{member} unchecked — family unlit on this kernel");
            continue;
        }
        let offset = resolve_member_offset(type_name, member)
            .unwrap_or_else(|err| panic!("C3 resolve {type_name}.{member}: {err}"));
        assert_eq!(
            offset, 0,
            "C3 first-member link {type_name}.{member} moved to byte {offset} (BPF hardcodes 0)"
        );
        checked += 1;
    }
    if checked == 0 {
        // Vacuity guard (tier-1 MINOR): a zero-check pass must still
        // prove WHY nothing was lit — every C3 family unneeded or
        // darkened per the bringup, with the darken reasons named
        // (a kernel that wrongly darkens everything passes loudly,
        // not silently; the moved-link refusal itself is pinned by
        // the synthetic `FirstMemberMoved` fixtures).
        assert!(
            !need.sk && !need.aead && !need.ahash && !need.shash,
            "no link checked but a family is lit (lit-mapping breakage?)"
        );
        for darken in &bringup.darkened {
            println!(
                "SKIP cause: {} family darkened: {}",
                darken.family.display(),
                darken.reason
            );
        }
        println!("SKIP: no C3 link lit on this kernel — nothing to reverify");
    }
}

// ---------------------------------------------------------------------------
// Tier-2 oracles: sync-akcipher terminal errors (MAJOR#4) and queued
// length honesty (MAJOR#3), live through real kernel traffic.
// ---------------------------------------------------------------------------

/// Fresh RSA key material for the akcipher oracle: a 2048-bit
/// keypair plus a self-signed cert, generated per test (no
/// committed secrets — the sensor keys on the kernel alg name,
/// never the subject).
struct RsaKeymat {
    dir: PathBuf,
    cert_der: PathBuf,
    priv_der: PathBuf,
    pdata: PathBuf,
}

/// RAII cleanup (tier-2 C2): the scratch dir (private key material +
/// redirected tool output) is removed when the keymat drops — prior
/// runs left every dir behind.
impl Drop for RsaKeymat {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 15B plaintext (odd size — the sensor must report `slen` exactly).
const ORACLE_PDATA: &[u8] = b"0123456789abcde";

fn rsa_keymat(test: &str) -> Option<RsaKeymat> {
    // Exclusively created private dir (tier-2 C2): `create_dir`
    // (never `create_dir_all`) fails on a pre-existing path — a
    // planted symlink or prior-run dir can neither hijack nor
    // inherit the key material — and 0700 is umask-proof (no
    // group/other bits to mask off). Bounded suffix retries absorb
    // stale dirs from killed runs.
    use std::os::unix::fs::DirBuilderExt as _;
    let mut dir = None;
    for attempt in 0..16u32 {
        let cand = std::env::temp_dir().join(format!(
            "kprobe-akcipher-oracle-{test}-{}-{attempt}",
            std::process::id()
        ));
        match std::fs::DirBuilder::new().mode(0o700).create(&cand) {
            Ok(()) => {
                dir = Some(cand);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                println!("SKIP: cannot create {cand:?}: {err}");
                return None;
            }
        }
    }
    let Some(dir) = dir else {
        println!("SKIP: scratch dir namespace exhausted (16 stale dirs?)");
        return None;
    };
    // Construct the keymat BEFORE the fallible steps (tier-1
    // re-review): every `?`/`None` return below then drops it, and
    // the `Drop` impl removes the scratch dir — constructing it
    // last leaked the dir (with key material) on openssl/pdata
    // failures.
    let km = RsaKeymat {
        cert_der: dir.join("cert.der"),
        priv_der: dir.join("priv.der"),
        pdata: dir.join("pdata.bin"),
        dir,
    };
    let run = |prog: &str, args: &[&str]| -> Option<()> {
        // Missing tool binary is host-prereq variance: env-gate (never
        // a silent pass). Any other launch error (present but broken —
        // permissions, formats) stays a loud SKIP (lane FAIL), as does
        // a failing openssl run below.
        let out = match std::process::Command::new(prog)
            .args(args)
            .current_dir(&km.dir)
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                println!("akcipher oracle: cannot run {prog} (missing tool)");
                print_env_gate_skip(
                    "akcipher_sync_terminal_error_is_err_with_first_errno",
                    "keyutils-and-ENOSYS-pkey-decrypt",
                );
                return None;
            }
            Err(err) => {
                println!("SKIP: akcipher oracle cannot run {prog}: {err:?}");
                return None;
            }
        };
        if out.status.success() {
            return Some(());
        }
        println!(
            "SKIP: {prog} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
        None
    };
    run(
        "openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            "key.pem",
            "-out",
            "cert.der",
            "-outform",
            "DER",
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=kryprobe-oracle",
        ],
    )?;
    run(
        "openssl",
        &[
            "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER", "-out", "priv.der",
        ],
    )?;
    if std::fs::write(&km.pdata, ORACLE_PDATA).is_err() {
        println!("SKIP: cannot write pdata");
        return None;
    }
    Some(km)
}

/// keyctl pkey traffic in a FRESH session keyring (auto-cleaned on
/// exit): padd the cert, query, encrypt the pdata; padd the private
/// blob, encrypt again, attempt decrypt. Returns
/// (encrypts_ok, decrypt_keyctl_rc). Honest SKIP (`None`) when
/// keyctl is missing or a padd fails (restricted keyring / the
/// `pkcs8_key_parser` module is absent — the decrypt leg needs a
/// private key the kernel can parse).
///
/// The keyctl exit codes are DIAGNOSTIC + lane selection (printed;
/// `dec_rc` selects the ENOSYS lane vs the decrypt-capable skip —
/// never asserted as oracle: the sensor rows below are).
///
/// Pre-sensor ENOSYS probe (tier-2 C3): runs the priv-leg
/// padd→encrypt→decrypt BEFORE the sensor attaches and returns
/// true iff the decrypt fails with the independently observed
/// `keyctl_pkey_decrypt: Function not implemented` tool diagnostic
/// (ENOSYS established via tool stderr, not via the sensor under
/// test — the sensor rows stay the oracle for the measured run).
/// Any other outcome (decrypt works, setup fails, decrypt fails
/// differently) prints its SKIP reason and returns false, so the
/// oracle only runs where its pinned errno holds. `LC_ALL=C` pins
/// the strerror spelling; paths ride as quoted positional args
/// ($1 priv blob, $2 pdata, $3 ct, $4 pt).
fn probe_decrypt_enosys(km: &RsaKeymat) -> bool {
    let ct = km.dir.join("probe-ct.bin");
    let pt = km.dir.join("probe-pt.bin");
    let script = "P=$(keyctl padd asymmetric kp @s < \"$1\") || exit 14; \
         keyctl pkey_encrypt \"$P\" 0 \"$2\" enc=pkcs1 > \"$3\" || exit 15; \
         keyctl pkey_decrypt \"$P\" 0 \"$3\" enc=pkcs1 > \"$4\"; echo PROBE_RC=$?";
    let out = match std::process::Command::new("keyctl")
        .env("LC_ALL", "C")
        .arg("session")
        .arg("-")
        .arg("sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .arg(&km.priv_der)
        .arg(&km.pdata)
        .arg(&ct)
        .arg(&pt)
        .output()
    {
        Ok(out) => out,
        // Host-prereq variance (missing tool): env-gate, never silent.
        // Any other launch error (present but non-executable, search
        // denied) is breakage — loud SKIP (lane FAIL).
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            println!("ENOSYS probe: cannot run keyctl (missing tool)");
            print_env_gate_skip(
                "akcipher_sync_terminal_error_is_err_with_first_errno",
                "keyutils-and-ENOSYS-pkey-decrypt",
            );
            return false;
        }
        Err(err) => {
            println!("SKIP: ENOSYS probe cannot run keyctl: {err:?}");
            return false;
        }
    };
    match out.status.code() {
        // Host-prereq variance (kernel lacks the parser / FIPS refuses
        // the pad): the lane cannot be established here — env-gate.
        Some(14) => {
            println!("ENOSYS probe: padd failed (needs pkcs8_key_parser)");
            print_env_gate_skip(
                "akcipher_sync_terminal_error_is_err_with_first_errno",
                "keyutils-and-ENOSYS-pkey-decrypt",
            );
            return false;
        }
        Some(15) => {
            println!("ENOSYS probe: encrypt failed (FIPS pkcs1pad refusal?)");
            print_env_gate_skip(
                "akcipher_sync_terminal_error_is_err_with_first_errno",
                "keyutils-and-ENOSYS-pkey-decrypt",
            );
            return false;
        }
        _ => {}
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let probe_rc: Option<i32> = stdout.lines().find_map(|line| {
        line.strip_prefix("PROBE_RC=")
            .and_then(|rc| rc.parse().ok())
    });
    match probe_rc {
        // Host-prereq variance (decrypt-capable kernel): this oracle
        // needs a failing decrypt — env-gate.
        Some(0) => {
            println!(
                "ENOSYS probe: host decrypts (decrypt-capable); the ENOSYS lane needs a failing decrypt"
            );
            print_env_gate_skip(
                "akcipher_sync_terminal_error_is_err_with_first_errno",
                "keyutils-and-ENOSYS-pkey-decrypt",
            );
            return false;
        }
        // Unintelligible tool output stays a loud SKIP (lane FAIL):
        // broken tooling, not a host profile.
        None => {
            println!("SKIP: ENOSYS probe has no PROBE_RC marker (keyctl output garbled?)");
            return false;
        }
        Some(_) => {}
    }
    // The decrypt failed: admit the lane only on the independently
    // observed ENOSYS diagnostic (op-prefixed, so a padd/encrypt
    // message cannot satisfy it).
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("keyctl_pkey_decrypt: Function not implemented") {
        println!("ENOSYS probe: decrypt fails ENOSYS (lane admitted)");
        true
    } else {
        // Host-prereq variance (differently-failing decrypt): env-gate.
        // The parsed PROBE_RC only — the shell's own exit code is 0
        // (trailing echo) and raw tool stderr is external text that
        // could smuggle skip-words past the marker rule.
        println!(
            "ENOSYS probe: decrypt fails, but not ENOSYS (PROBE_RC={probe_rc:?}; not the ENOSYS lane)"
        );
        print_env_gate_skip(
            "akcipher_sync_terminal_error_is_err_with_first_errno",
            "keyutils-and-ENOSYS-pkey-decrypt",
        );
        false
    }
}

/// Route prerequisite (tier-2 C4 MAJOR): the ENOSYS oracle
/// requires BOTH akcipher hooks, but `Sensor::attach` accepts
/// missing route points — without this gate an unvalidated hook
/// would surface as a mystery oracle failure ("no decrypt
/// rows") instead of a named skip. Resolve the route table and
/// require every akcipher symbol validated, naming the bucket
/// (missing vs incompatible + reason) of any that did not. A
/// validated hook that then fails to load or attach still panics
/// inside `Sensor::attach` (visible, never silent).
fn require_akcipher_routes() -> bool {
    let route = match resolve_route_btf_ids() {
        Ok(route) => route,
        Err(err) => {
            println!("SKIP: route table unreadable: {err}");
            return false;
        }
    };
    let akcipher: Vec<&&str> = KCRYPTO_ROUTE_SYMBOLS
        .iter()
        .filter(|n| n.contains("akcipher"))
        .collect();
    assert!(
        akcipher.len() == 2,
        "ENOSYS oracle needs exactly the 2 akcipher routes, found {}",
        akcipher.len()
    );
    for name in akcipher {
        if route.ids.contains_key(*name) {
            println!("route prerequisite: {name} validated");
            continue;
        }
        if route.missing.iter().any(|m| m.as_str() == *name) {
            println!("SKIP: akcipher route {name} missing on this kernel (no BTF FUNC)");
            return false;
        }
        match route
            .incompatible
            .iter()
            .find(|drift| drift.symbol.as_str() == *name)
        {
            Some(drift) => {
                println!(
                    "SKIP: akcipher route {name} incompatible on this kernel: {}",
                    drift.reason
                );
            }
            None => {
                println!("SKIP: akcipher route {name} in no bucket (resolver gap?)");
            }
        }
        return false;
    }
    true
}

fn keyctl_pkey_traffic(km: &RsaKeymat) -> Option<(u32, Option<i32>)> {
    let ct = km.dir.join("ct.bin");
    // Paths ride as quoted positional args (tier-2 C2), never
    // interpolated into the shell source: $1 cert, $2 pdata, $3 ct
    // output, $4 private blob, $5 scratch dir ($0 is the "sh" below).
    let script = "K=$(keyctl padd asymmetric kq @s < \"$1\") || exit 11; \
         keyctl pkey_query \"$K\" 0 >/dev/null || exit 12; \
         keyctl pkey_encrypt \"$K\" 0 \"$2\" enc=pkcs1 > \"$3\" || exit 13; \
         P=$(keyctl padd asymmetric kp @s < \"$4\") || exit 14; \
         keyctl pkey_encrypt \"$P\" 0 \"$2\" enc=pkcs1 > \"$3-priv\" || exit 15; \
         keyctl pkey_decrypt \"$P\" 0 \"$3-priv\" enc=pkcs1 > \"$5/pt.bin\"; echo DEC_RC=$?";
    // The probe admitted this lane on a working keyctl seconds ago;
    // a spawn failure here is a broken machine, not variance — loud
    // SKIP (lane FAIL), never a silent pass.
    let out = match std::process::Command::new("keyctl")
        .arg("session")
        .arg("-")
        .arg("sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .arg(&km.cert_der)
        .arg(&km.pdata)
        .arg(&ct)
        .arg(&km.priv_der)
        .arg(&km.dir)
        .output()
    {
        Ok(out) => out,
        Err(err) => {
            println!("SKIP: keyctl traffic cannot run keyctl: {err:?}");
            return None;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!(
        "keyctl traffic rc={} stdout={stdout:?} stderr={stderr:?}",
        out.status
    );
    // Traffic-setup failures SKIP (tier-2 C3 — the old panics
    // assumed these never fail, but FIPS el10 refuses the
    // pkcs1pad instantiation at the tool-internal query
    // (SMOKE.md FIPS notes): a host that cannot run the traffic
    // has nothing to assert, so it skips with its reason, never
    // panics.
    match out.status.code() {
        Some(11) => {
            println!("SKIP: cert padd failed (restricted keyring?)");
            None
        }
        Some(12) => {
            println!("SKIP: cert query failed (restricted/tool behavior?)");
            None
        }
        Some(13) => {
            println!("SKIP: cert encrypt failed (FIPS pkcs1pad refusal?)");
            None
        }
        Some(14) => {
            println!("SKIP: private padd failed (needs pkcs8_key_parser)");
            None
        }
        Some(15) => {
            println!("SKIP: priv-leg encrypt failed (FIPS pkcs1pad refusal?)");
            None
        }
        _ => {
            let dec_rc = stdout
                .lines()
                .find_map(|line| line.strip_prefix("DEC_RC=").and_then(|rc| rc.parse().ok()));
            Some((2, dec_rc))
        }
    }
}

/// Dump every `KERR` entry (kh → first error). `KERR` is a plain
/// `HashMap<u64, i32>` (not percpu): 8B key, 4B value.
fn dump_kerr(sensor: &Sensor) -> Vec<(u64, i32)> {
    let mut out = Vec::new();
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KERR keys are 8 bytes (u64 kh).
        let next = unsafe {
            map_get_next_key(
                &sensor.loaded.maps.err,
                key.as_deref(),
                8,
                "akcipher/kerr-key",
            )
        }
        .expect("kerr keys");
        let Some(k) = next else { break };
        let kh = u64::from_le_bytes(k[..8].try_into().expect("8B kh"));
        // SAFETY: KERR values are 4 bytes (i32 errno).
        let raw =
            unsafe { map_lookup_bytes(&sensor.loaded.maps.err, &k, 4, "akcipher/kerr-value") }
                .expect("kerr value");
        out.push((
            kh,
            i32::from_le_bytes(raw[..4].try_into().expect("4B errno")),
        ));
        key = Some(k);
    }
    out
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn akcipher_sync_terminal_error_is_err_with_first_errno() {
    let _guard = suite_guard();
    if !lane_ready("akcipher_sync_terminal_error_is_err_with_first_errno") {
        return;
    }
    let Some(km) = rsa_keymat("terminal-error") else {
        return;
    };
    // ENOSYS capability first (tier-2 C3): the probe establishes —
    // pre-sensor, via tool stderr — that this host's decrypt fails
    // ENOSYS. Only then does the sensor attach and the measured
    // traffic run (a decrypt-capable or differently-failing host
    // never reaches the oracle).
    if !probe_decrypt_enosys(&km) {
        return;
    }
    // Route prerequisite (tier-2 C4 MAJOR): the errno probe
    // above does not establish that either optional akcipher
    // hook validated — qualify both before the oracle runs.
    if !require_akcipher_routes() {
        return;
    }
    let Some(mut sensor) = Sensor::attach("akcipher_sync_terminal_error_is_err_with_first_errno")
    else {
        return;
    };
    if !sensor.require_loaded(
        "akcipher_sync_terminal_error_is_err_with_first_errno",
        &["kcrypto_akcipherenc", "kcrypto_akcipherdec"],
    ) {
        return;
    }
    let Some((enc_n, dec_rc)) = keyctl_pkey_traffic(&km) else {
        return;
    };
    println!("decrypt keyctl rc={dec_rc:?} (measured-run confirmation + diagnostic)");
    // Second layer (tier-2 C2): the measured run's decrypt must
    // still fail — if it somehow succeeded after the probe failed,
    // skip rather than mis-assert. The exit code only selects the
    // lane; the sensor rows stay the oracle.
    match dec_rc {
        Some(0) => {
            println!("SKIP: measured decrypt succeeded after a failing probe (inconsistent host?)");
            return;
        }
        Some(_) => {}
        None => {
            println!("SKIP: no DEC_RC marker (keyctl output garbled?)");
            return;
        }
    }
    sensor.detach_and_fence();
    let rows = dump_kagg(&sensor);
    let ring = drain_ring(&sensor);
    assert_no_overflow(&sensor, &ring, "akcipher-terminal-error");
    // Both encrypts ok (cert + private keys), slen-exact bytes: the
    // by-sign classifier keeps 0 → OK.
    assert_eq!(enc_n, 2, "two pkey_encrypt ran");
    let enc = sum_rows(&rows, KFAM_AKCIPHER, KOP_ENC, KRES_OK, "pkcs1pad(rsa)");
    assert_eq!(enc.calls, 2, "two encrypts observed");
    assert_eq!(
        enc.bytes,
        2 * ORACLE_PDATA.len() as u64,
        "encrypt slen-exact bytes"
    );
    assert_eq!(enc.ok, 2, "encrypts ok");
    assert_eq!((enc.errors, enc.queued), (0, 0));
    // The decrypt leg: reached the kernel and failed with the
    // pinned -ENOSYS (the default op on hosts without the decrypt
    // wiring — decrypt-capable hosts skip above), classified
    // ERRORS, never queued: the sync wrappers wait away
    // `-EINPROGRESS`/`-EBUSY` via `crypto_wait_req`, so no sync
    // return is "still queued".
    let dec_err = sum_rows(&rows, KFAM_AKCIPHER, KOP_DEC, KRES_ERR, "pkcs1pad(rsa)");
    assert!(dec_err.calls >= 1, "decrypt reached the kernel");
    assert_eq!(dec_err.errors, dec_err.calls, "every decrypt errors");
    assert_eq!(dec_err.ok, 0, "no decrypt ok");
    assert_eq!(dec_err.queued, 0, "no decrypt queued on the ERR row");
    assert_eq!(
        dec_err.bytes,
        dec_err.calls * 256,
        "decrypt slen-exact bytes (256B RSA ct)"
    );
    let dec_queued = sum_rows(&rows, KFAM_AKCIPHER, KOP_DEC, KRES_QUEUED, "pkcs1pad(rsa)");
    assert_eq!(dec_queued.calls, 0, "no QUEUED decrypt row exists at all");
    // First-error retention: the ERR row's kh carries the terminal
    // negative errno in KERR (the `observe` gate records ERR
    // verdicts only), which the render rule surfaces (pinned by
    // `k5_who_row_first_errno_rule`).
    let kerr = dump_kerr(&sensor);
    let mut joined = 0u32;
    for row in rows.iter().filter(|r| {
        r.fam == KFAM_AKCIPHER && r.op == KOP_DEC && r.res == KRES_ERR && r.alg == "pkcs1pad(rsa)"
    }) {
        let kh = kh_of(
            row.fam,
            row.op,
            row.res,
            row.ctx,
            &row.alg_words,
            &row.drv_words,
        );
        let errno = kerr
            .iter()
            .find_map(|(k, e)| (*k == kh).then_some(*e))
            .unwrap_or_else(|| panic!("KERR holds the decrypt ERR kh {kh}"));
        assert_eq!(
            errno,
            -libc::ENOSYS,
            "KERR holds the pinned -ENOSYS (ENOSYS lane pins the exact errno, not any negative)"
        );
        joined += 1;
    }
    assert!(joined >= 1, "at least one decrypt ERR row joined KERR");
    assert_conservation(&rows, "akcipher-terminal-error");
    assert_totals_conservation(
        &rows,
        &dump_ktot(&sensor),
        dump_kqskip(&sensor),
        "akcipher-terminal-error",
    );
    assert_honest_zeros(&rows, &ring, "akcipher-terminal-error");
    assert_ident_join(&rows, &ring, "akcipher-terminal-error");
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn queued_lengths_and_kerr_stay_honest() {
    let _guard = suite_guard();
    if !lane_ready("queued_lengths_and_kerr_stay_honest") {
        return;
    }
    if !require_any_core_hook(
        "queued_lengths_and_kerr_stay_honest",
        &["crypto_ahash_digest", "crypto_shash_digest"],
    ) {
        return;
    }
    let Some(mut sensor) = Sensor::attach("queued_lengths_and_kerr_stay_honest") else {
        return;
    };
    if !sensor.require_any_loaded(
        "queued_lengths_and_kerr_stay_honest",
        &["kcrypto_ahash", "kcrypto_shash"],
    ) {
        return;
    }
    // Broad sync traffic (no queued rows expected on sync-driver
    // hosts — the invariant binds whenever any appear, e.g. on
    // async-driver hosts, where a direct trigger is infeasible:
    // AF_ALG confines hash names to its allowlist
    // (`crypto.af_alg_restrict=1`), so no async `cryptd(...)`
    // instance is reachable, and lowering that sysctl is a global
    // security-policy change the suite must not make).
    let dig = alg_fixture::hash_digest("sha256", 5).expect("hash traffic");
    assert_eq!(dig.digests, 5);
    sensor.detach_and_fence();
    let rows = dump_kagg(&sensor);
    assert!(!rows.is_empty(), "traffic produced rows to scan");
    // MAJOR#3: a QUEUED update/finup row charges 0 bytes — on the
    // queued path the kernel returns WITHOUT the `*_finish` nbytes
    // restore, so the field holds the buffered-adjusted value, not
    // the caller's input length (`crypto/ahash.c`).
    let mut queued_scanned = 0u32;
    for row in rows.iter().filter(|r| {
        r.fam == KFAM_AHASH && (r.op == KOP_UPDATE || r.op == KOP_FINUP) && r.res == KRES_QUEUED
    }) {
        assert_eq!(
            row.val.bytes, 0,
            "queued ahash update/finup charges no bytes (length unavailable)"
        );
        assert!(row.val.calls >= 1, "the queued call still counts");
        queued_scanned += 1;
    }
    println!("queued update/finup rows scanned: {queued_scanned} (0 on sync-driver hosts)");
    // MAJOR#4 KERR gate: every retained first-error is negative — a
    // positive return (decrypt's output length) or a queued return
    // is not an errno and never consumes a KERR entry.
    let kerr = dump_kerr(&sensor);
    for (kh, errno) in &kerr {
        assert!(*errno < 0, "KERR[{kh}] holds non-error {errno}");
    }
    println!("KERR entries scanned: {} (all negative)", kerr.len());
}

/// Dump every `KPARAMS` key (kh). `KPARAMS` is a plain
/// `HashMap<u64, VParams>` (not percpu): 8B key, 16B value (values
/// unread here — presence is the assertion).
fn dump_kparams(sensor: &Sensor) -> Vec<u64> {
    let mut out = Vec::new();
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KPARAMS keys are 8 bytes (u64 kh).
        let next = unsafe {
            map_get_next_key(
                &sensor.loaded.maps.params,
                key.as_deref(),
                8,
                "unproven-params/kparams-key",
            )
        }
        .expect("kparams keys");
        let Some(k) = next else { break };
        out.push(u64::from_le_bytes(k[..8].try_into().expect("8B kh")));
        key = Some(k);
    }
    out
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn unproven_params_yield_rows_without_params() {
    let _guard = suite_guard();
    if !lane_ready("unproven_params_yield_rows_without_params") {
        return;
    }
    // Fail-soft leg only (tier-2 C2 BLOCKER): on a params-bearing
    // host the alloc chase is proven and this contract is vacuous.
    let k5 = resolve_kcrypto_offsets().expect("K5 offsets resolve fail-soft");
    if k5.params_ok {
        // Host-prereq variance (params-bearing kernel): this contract
        // covers the fail-soft path only — env-gate.
        println!(
            "unproven-params oracle: host proves params; this contract covers the fail-soft path only"
        );
        print_env_gate_skip(
            "unproven_params_yield_rows_without_params",
            "unproven-params-host",
        );
        return;
    }
    if !require_core_hooks(
        "unproven_params_yield_rows_without_params",
        &["crypto_alloc_tfm_node"],
    ) {
        return;
    }
    let Some(mut sensor) = Sensor::attach("unproven_params_yield_rows_without_params") else {
        return;
    };
    if !sensor.require_loaded(
        "unproven_params_yield_rows_without_params",
        &["kcrypto_alloc"],
    ) {
        return;
    }
    let counts = alg_fixture::skcipher_roundtrip("cbc(aes)", 5).expect("skcipher traffic");
    assert_eq!((counts.enc, counts.dec), (5, 5));
    sensor.detach_and_fence();
    let rows = dump_kagg(&sensor);
    // Rows flow: the alloc leg emits its requested-name row.
    // (`>= 1`: shared-VM background binds only add rows.)
    let alloc = sum_rows(&rows, KFAM_ANY, KOP_ALLOC, KRES_OK, "cbc(aes)");
    assert!(
        alloc.calls >= 1,
        "alloc rows flow while params are unproven: {alloc:?}"
    );
    // ...but KPARAMS stays empty: the chase is pre-gated on
    // `params_ok`, so no chase ran and no params recorded.
    // (Contamination-proof: with `params_ok == 0` in this sensor's
    // KCFG, no event from any source can insert.)
    let params = dump_kparams(&sensor);
    assert!(
        params.is_empty(),
        "KPARAMS must stay empty without proven params: {params:?}"
    );
}
