// SPDX-License-Identifier: GPL-3.0-or-later
//! K1 Task 3: configured-entry proof + secret-canary tripwire.
//!
//! `kconfig_bytes_match_live_resolver` is the unprivileged half of
//! brief Step 1 (resolve + KCFG bytes equal the 9 resolved offsets +
//! pad per C2 plus the K5 attribution tail, from live BTF).
//! `configured_entry_writes_kcfg_from_
//! resolver` is the privileged half: `load_kcrypto_configured` writes
//! the 132B KCFG row the live resolver dictates, attaches each
//! validated hook (missing/incompatible/darkened hooks skip as
//! `Missing`), and the row reads back byte-identical
//! (from the map fd, then again after a real bpffs pin).
//! `canary_kcrypto` plants `KPROBE-CANARY-*`
//! markers in key, IV, and plaintext fixture buffers and byte-scans
//! every `KAGG`/`KTOT`/`KIDN`/`KRING`/`KCFG`/`KCTX`/`KKEYLEN` dump for
//! zero occurrences (kp2 §9 never-list tripwire: any drift that
//! leaks buffer bytes fails the build). v0.5.0 P2/P3 extends the
//! traffic to AEAD (canary key/IV/plaintext through `gcm(aes)`) so
//! the `KCTX` AEAD tail and the `KKEYLEN` setkey records hold live
//! writes under the scan — never vacuous zeros.
//!
//! Honest skips: the privileged tests are `#[ignore]`d lane tests
//! (`cargo xtask test bpf`) and return early when not root or when BTF
//! is missing (`kcrypto_agg` idiom). The two pre-H2 bodies take no
//! suite mutex (neither asserts totals, and the canary matches rows
//! by identity). The H2 live legs assert EXACT totals on system-wide
//! sensors, so they serialize on `H2_SUITE_LOCK` (the lane
//! additionally serializes bodies via its lock file).

use kryprobe_abi::kcrypto_agg::{
    KConfig, KFAM_AEAD, KFAM_AHASH, KFAM_AKCIPHER, KFAM_RNG, KFAM_SHASH, KFAM_SK, KOP_DEC, KOP_ENC,
    KOP_RESET, KRES_OK, VAgg, VKeyLen, fold_vagg, kagg_from_bytes, vagg_from_bytes,
};
use kryprobe_abi::kcrypto_ctx::VCTX_SIZE;
use kryprobe_privilege::bpfloader::{
    KCRYPTO_MAPS, LoaderError, PointStatus, parse_kcrypto_object, pin_fd,
};
use kryprobe_privilege::btf_resolve::{
    AttachOutcome, ConfiguredError, ConfiguredKcrypto, ConfiguredPoint, CoreFamily,
    KCRYPTO_ROUTE_PROGRAMS, KCRYPTO_ROUTE_SYMBOLS, RouteResolution, core_symbol_for_program,
    is_aeadlen_twin, kconfig_from_offsets, load_kcrypto_configured, resolve_akcipher_base,
    resolve_core_func_presence, resolve_func_presence, resolve_hook_coverage,
    resolve_kcrypto_bringup, resolve_rng_base, resolve_route_btf_ids, resolve_route_func_presence,
    route_symbol_for_program,
};
use kryprobe_privilege::kcrypto_backend::{snapshot_ctx, snapshot_keylen};
use kryprobe_privilege::mapops::{map_get_next_key, map_lookup_bytes, possible_cpus};
use kryprobe_privilege::op_coverage::{ISSUE5_COVERAGE, InfeasibleReason, OpCoverageVerdict};
use kryprobe_testkit::alg_fixture;
use std::collections::HashSet;
use std::path::PathBuf;

/// Byte-scan needle: every canary fixture buffer starts with this.
const NEEDLE: &[u8] = b"KPROBE-CANARY";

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

/// Canary akcipher-link word (tier-2 C2): mirrors production's
/// optional resolution (staged bring-up writes zero when the proof
/// fails — the suite must not fail on the layout absence/drift
/// production handles). On proof failure additionally pins the
/// pairing: the route gate darkened both akcipher hooks, so no
/// akcipher program attaches and the zero word stays unread.
fn akcipher_base_for_canary(route: &RouteResolution) -> u32 {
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

/// Validated-hook count (core + route) behind the zero-validated
/// skip in [`lane_ready`] (tier-1 round-10 MINOR, same shape as the
/// `live_session`/`live_k5` gate): bring-up refuses with
/// `NoPointAttached` where the product has nothing to attach, so
/// the lane skips instead of failing. Any-kind (not core-only):
/// bring-up succeeds at ≥1 validated hook of either kind.
fn validated_hook_count() -> usize {
    resolve_hook_coverage()
        .map(|coverage| coverage.core.ids.len() + coverage.route.ids.len())
        .unwrap_or(0)
}

/// Privileged-gate: true when this test must run (root + BTF +
/// ≥1 validated hook). Callers `return` early on false (honest
/// skip, prints why).
fn lane_ready(name: &str) -> bool {
    if !is_root() {
        println!("SKIP: {name} requires root (euid != 0)");
        return false;
    }
    if !btf_available() {
        println!("SKIP: {name} requires /sys/kernel/btf/vmlinux");
        return false;
    }
    if validated_hook_count() == 0 {
        println!("SKIP: {name} needs ≥1 validated hook (none on this kernel)");
        return false;
    }
    true
}

/// Validated-hook outcome contract (tier-1 round-13 S-MAJOR-2):
/// validation proves the hook exists with a compatible shape — it
/// does NOT prove the verifier accepted the program or the link
/// attached. So a validated hook either loads + attaches, or
/// refuses loudly at exactly one staged point: `Unsupported` at
/// load (with detail, never attached) or `Failed` at attach (with
/// detail). `Missing` is never valid here (a validated hook's id
/// was supplied — a skip would be a loader bug), and `attach` is
/// `None` unless loaded. Refusals print (`LOAD-SKIP`) so a
/// degraded run audits its survivors instead of passing silently.
fn assert_validated_point_shape(point: &ConfiguredPoint, symbol: &str) {
    match &point.load {
        PointStatus::Loaded { .. } => match &point.attach {
            Some(AttachOutcome::Attached) => {}
            Some(AttachOutcome::Failed { detail }) => {
                assert!(
                    !detail.is_empty(),
                    "{}: attach refusal carries detail",
                    point.name
                );
                println!(
                    "LOAD-SKIP: {} ({symbol}) loaded but attach failed: {detail}",
                    point.name
                );
            }
            None => panic!(
                "{}: loaded hook must have an attach outcome, got None",
                point.name
            ),
        },
        PointStatus::Unsupported { detail, .. } => {
            assert!(
                !detail.is_empty(),
                "{}: load refusal carries detail",
                point.name
            );
            assert_eq!(
                point.attach, None,
                "{}: refused hook must not attach",
                point.name
            );
            println!(
                "LOAD-SKIP: {} ({symbol}) refused at load: {detail}",
                point.name
            );
        }
        PointStatus::Missing { .. } => panic!(
            "{}: validated hook must not skip Missing (id was supplied), got {:?}",
            point.name, point.load
        ),
    }
}

/// Total-refusal bring-up (tier-1 round-13 S-MAJOR-2, widened
/// round-14 U-MAJOR-2): production refuses the session on
/// `NoPointAttached`, on total per-point load refusal (wrapped as
/// `Load(LoadFailed)`, never `NoPointAttached`), on map-creation
/// denial (`Load(MapFailed)`), and on bringup failure (`Resolve`
/// — `Load->Denied`, `Resolve->Unsupported`, exit 4) — so the
/// test skips, never fails. `Configure` (production `Internal`),
/// `SessionBusy`, and structural `Load` variants (a corrupt repo
/// object is our defect) still panic.
fn bringup_or_skip(test: &str, bytes: &[u8]) -> Option<ConfiguredKcrypto> {
    match load_kcrypto_configured(bytes) {
        Ok(sensor) => Some(sensor),
        Err(ConfiguredError::NoPointAttached { points }) => {
            println!(
                "SKIP: {test} needs ≥1 attached point (all refused: {} points)",
                points.len()
            );
            None
        }
        Err(ConfiguredError::Load(LoaderError::LoadFailed { stage, errno, .. })) => {
            println!("SKIP: {test} needs ≥1 loadable point (all refused: {stage} errno {errno})");
            None
        }
        Err(ConfiguredError::Load(LoaderError::MapFailed { stage, errno })) => {
            println!(
                "SKIP: {test} needs creatable maps (map creation denied: {stage} errno {errno})"
            );
            None
        }
        Err(ConfiguredError::Resolve(err)) => {
            println!("SKIP: {test} needs a usable bringup, refused on this kernel: {err}");
            None
        }
        Err(err) => panic!("{test}: configured bring-up failed: {err}"),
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

/// One decoded `KAGG` row (positive-control shape: attribution + name).
struct Row {
    fam: u8,
    op: u8,
    res: u8,
    alg: String,
    val: VAgg,
}

/// Decode every `KAGG` row (key iteration + per-CPU fold).
fn dump_kagg_rows(sensor: &ConfiguredKcrypto) -> Vec<Row> {
    let ncpu = possible_cpus().expect("trusted possible CPU topology") as usize;
    let mut rows = Vec::new();
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KAGG key is KAgg, exactly 260B.
        let next = unsafe {
            map_get_next_key(
                &sensor.loaded.maps.agg,
                key.as_deref(),
                260,
                "canary/kagg-iter",
            )
        }
        .expect("KAGG iteration");
        let Some(k) = next else { break };
        assert_eq!(k.len(), 260, "KAGG key size drifted");
        // SAFETY: KAGG value is VAgg, 120B × possible_cpus.
        let raw =
            unsafe { map_lookup_bytes(&sensor.loaded.maps.agg, &k, 120 * ncpu, "canary/kagg-val") }
                .expect("KAGG lookup");
        let mut lanes = Vec::with_capacity(ncpu);
        for c in 0..ncpu {
            lanes.push(vagg_from_bytes(&raw[c * 120..(c + 1) * 120]).expect("VAgg lane"));
        }
        let keyd = kagg_from_bytes(&k).expect("KAgg key");
        let alg_words = keyd.alg();
        rows.push(Row {
            fam: keyd.fam(),
            op: keyd.op(),
            res: keyd.res(),
            alg: cstr(&words_to_bytes(&alg_words)),
            val: fold_vagg(&lanes),
        });
        key = Some(k);
    }
    rows
}

/// Raw ring payload bytes (test-local mmap consumer; twin of the
/// `kcrypto_agg` drain, byte-scan shaped: no `KCtl` decode — the
/// canary scans payload bytes, never parses records).
fn drain_ring_bytes(sensor: &ConfiguredKcrypto) -> Vec<u8> {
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
            out.extend_from_slice(&data[off + 8..off + 8 + len]);
        }
        pos = pos.saturating_add(total as u64);
    }
    out
}

/// Raw bytes of every map + the ring (KCFG + all KAGG keys/values +
/// KTOT + all KIDN keys/values + ring payloads): the canary haystack.
fn dump_all_bytes(sensor: &ConfiguredKcrypto) -> Vec<u8> {
    let ncpu = possible_cpus().expect("trusted possible CPU topology") as usize;
    let mut out = Vec::new();
    // SAFETY: KCFG wire is exactly `size_of::<KConfig>()` (132B:
    // BPF `size_of::<KConfig>() == 132` static assert + loader
    // `KCRYPTO_MAPS` KCFG `value_size` 132 + host `to_bytes` `[u8; 132]`;
    // pinned by `kcfg_read_size_matches_wire`).
    out.extend_from_slice(
        &unsafe {
            map_lookup_bytes(
                &sensor.loaded.maps.config,
                &0u32.to_le_bytes(),
                std::mem::size_of::<KConfig>(),
                "canary/kcfg",
            )
        }
        .expect("KCFG dump"),
    );
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KAGG key is KAgg, exactly 260B.
        let next = unsafe {
            map_get_next_key(
                &sensor.loaded.maps.agg,
                key.as_deref(),
                260,
                "canary/kagg-keys",
            )
        }
        .expect("KAGG iteration");
        let Some(k) = next else { break };
        out.extend_from_slice(&k);
        out.extend_from_slice(
            // SAFETY: KAGG value is VAgg, 120B × possible_cpus.
            &unsafe {
                map_lookup_bytes(&sensor.loaded.maps.agg, &k, 120 * ncpu, "canary/kagg-vals")
            }
            .expect("KAGG lookup"),
        );
        key = Some(k);
    }
    // SAFETY: KTOT value is VAgg, 120B × possible_cpus.
    out.extend_from_slice(
        &unsafe {
            map_lookup_bytes(
                &sensor.loaded.maps.total,
                &0u32.to_le_bytes(),
                120 * ncpu,
                "canary/ktot",
            )
        }
        .expect("KTOT dump"),
    );
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KIDN key is u64, exactly 8B.
        let next = unsafe {
            map_get_next_key(
                &sensor.loaded.maps.ident,
                key.as_deref(),
                8,
                "canary/kidn-keys",
            )
        }
        .expect("KIDN iteration");
        let Some(k) = next else { break };
        out.extend_from_slice(&k);
        out.extend_from_slice(
            // SAFETY: KIDN value is u8; value_len 1 is exact.
            &unsafe { map_lookup_bytes(&sensor.loaded.maps.ident, &k, 1, "canary/kidn-vals") }
                .expect("KIDN lookup"),
        );
        key = Some(k);
    }
    out.extend_from_slice(&drain_ring_bytes(sensor));
    // v0.5.0 P3: the `KCTX` rows, AEAD tail included (only the
    // AEAD twins write the tail — skcipher rows scan their zero
    // tails, AEAD traffic its live sums).
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KCTX key is KCtxKey, KCTX_KEY_SIZE bytes.
        let next = unsafe {
            map_get_next_key(
                &sensor.loaded.maps.ctx,
                key.as_deref(),
                kryprobe_abi::kcrypto_ctx::KCTX_KEY_SIZE,
                "canary/kctx-keys",
            )
        }
        .expect("KCTX iteration");
        let Some(k) = next else { break };
        out.extend_from_slice(&k);
        out.extend_from_slice(
            // SAFETY: KCTX value is VCtx, VCTX_SIZE × possible_cpus.
            &unsafe {
                map_lookup_bytes(
                    &sensor.loaded.maps.ctx,
                    &k,
                    VCTX_SIZE * ncpu,
                    "canary/kctx-vals",
                )
            }
            .expect("KCTX lookup"),
        );
        key = Some(k);
    }
    // v0.5.0 P2: the `KKEYLEN` setkey-length records (lengths and
    // tallies only — the key buffer must never land here).
    let mut key: Option<Vec<u8>> = None;
    loop {
        // SAFETY: KKEYLEN key is u64, exactly 8B.
        let next = unsafe {
            map_get_next_key(
                &sensor.loaded.maps.keylen,
                key.as_deref(),
                8,
                "canary/kkeylen-keys",
            )
        }
        .expect("KKEYLEN iteration");
        let Some(k) = next else { break };
        out.extend_from_slice(&k);
        out.extend_from_slice(
            // SAFETY: KKEYLEN value is VKeyLen, 32B × possible_cpus.
            &unsafe {
                map_lookup_bytes(
                    &sensor.loaded.maps.keylen,
                    &k,
                    std::mem::size_of::<VKeyLen>() * ncpu,
                    "canary/kkeylen-vals",
                )
            }
            .expect("KKEYLEN lookup"),
        );
        key = Some(k);
    }
    out
}

/// Byte substring (never a string parse: the dumps are not UTF-8).
fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn kconfig_bytes_match_live_resolver() {
    // Unprivileged (BTF read only): the KCFG bytes the configured
    // entry writes equal the 9 live-resolved aggregate offsets +
    // the route-scoped akcipher link + `PF_KTHREAD`
    // in C2 word order (the former zero pad word is `akcipher_base`
    // now), plus the 8 K5 attribution offsets + flags verbatim in
    // the tail, plus the ctx-v1 start-time offset + flag (ADR-0008).
    if !btf_available() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    // Tier-1 MAJOR: oracle against the family-scoped bringup (the
    // same computation production loads), not the legacy full-need
    // resolver — layout-darkened kernels the product supports
    // resolve here instead of panicking. A refused bringup
    // (shared-layout refusal) is correct product behavior —
    // production refuses the session — so the check skips, never
    // fails (tier-1 round-14 U-MINOR-2).
    let bringup = match resolve_kcrypto_bringup() {
        Ok(bringup) => bringup,
        Err(err) => {
            println!(
                "SKIP: kconfig_bytes_match_live_resolver needs a usable bringup, refused on this kernel: {err}"
            );
            return;
        }
    };
    let off = bringup.off;
    let k5 = bringup.k5;
    let akcipher_base = akcipher_base_for_canary(&bringup.route);
    assert_eq!(
        akcipher_base, bringup.akcipher_base,
        "canary link gate agrees with bringup"
    );
    for darken in &bringup.darkened {
        let word = match darken.family {
            CoreFamily::SkCipher => off.sk_req_base,
            CoreFamily::Aead => off.aead_cryptlen_off,
            CoreFamily::Ahash => off.ahash_nbytes_off,
            CoreFamily::Shash => off.shash_base,
        };
        assert_eq!(
            word, 0,
            "{:?} darkened: family word zeroed (unread, hooks stripped)",
            darken.family
        );
    }
    let bytes = kconfig_from_offsets(off, k5, akcipher_base).to_bytes();
    assert_eq!(
        bytes.len(),
        132,
        "KCFG wire is 132B (C2 + shash_base + akcipher_base + K5 tail + ctx-v1 tail + F5 tail + R4-M1 bounds + type_tfmsize_off + v0.5.0 P2/P3 words + two offsets for key lengths and queued requests)"
    );
    let word =
        |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    assert_eq!(word(0), off.sk_req_base, "word 0: sk_req_base");
    assert_eq!(word(4), off.async_tfm, "word 1: async_tfm");
    assert_eq!(word(8), off.tfm_alg, "word 2: tfm_alg");
    assert_eq!(word(12), off.alg_name, "word 3: alg_name");
    assert_eq!(word(16), off.alg_drv, "word 4: alg_drv");
    assert_eq!(word(20), off.task_flags, "word 5: task_flags");
    assert_eq!(
        word(24),
        kryprobe_privilege::btf_resolve::PF_KTHREAD,
        "word 6: pf_kthread"
    );
    assert_eq!(word(28), off.aead_cryptlen_off, "word 7: aead_cryptlen_off");
    assert_eq!(word(32), off.ahash_nbytes_off, "word 8: ahash_nbytes_off");
    assert_eq!(word(36), off.shash_base, "word 9: shash_base");
    assert_eq!(word(40), akcipher_base, "word 10: akcipher_base");
    // K5 tail (K5 Task 3): offsets verbatim + flags as 0/1 + zero pad.
    assert_eq!(word(44), k5.task_real_parent, "word 11: task_real_parent");
    assert_eq!(word(48), k5.task_tgid, "word 12: task_tgid");
    assert_eq!(word(52), k5.task_comm, "word 13: task_comm");
    assert_eq!(word(56), k5.cra_blocksize, "word 14: cra_blocksize");
    assert_eq!(word(60), k5.cra_ivsize, "word 15: cra_ivsize");
    assert_eq!(word(64), k5.cra_min_keysize, "word 16: cra_min_keysize");
    assert_eq!(word(68), k5.cra_max_keysize, "word 17: cra_max_keysize");
    assert_eq!(bytes[72], u8::from(k5.parent_ok), "parent_ok flag");
    assert_eq!(bytes[73], u8::from(k5.params_ok), "params_ok flag");
    assert_eq!(&bytes[74..76], &[0, 0], "K5 tail zero pad");
    // ctx-v1 tail: start-time offset verbatim + flag as 0/1 + zero pad.
    assert_eq!(word(76), k5.task_start_off, "word 19: task_start_off");
    assert_eq!(bytes[80], u8::from(k5.start_ok), "start_ok flag");
    assert_eq!(&bytes[81..84], &[0, 0, 0], "ctx tail zero pad");
    // F5 tail: group-leader offset verbatim + flag as 0/1 + zero pad.
    assert_eq!(
        word(84),
        k5.task_group_leader_off,
        "word 21: task_group_leader_off"
    );
    assert_eq!(bytes[88], u8::from(k5.gl_ok), "gl_ok flag");
    assert_eq!(&bytes[89..92], &[0, 0, 0], "F5 tail zero pad");
    // R4-M1 tail: name-scan bounds verbatim (loader-clamped to the
    // frozen 128B `KAGG` lanes).
    assert_eq!(word(92), off.alg_name_len.min(128), "word 23: alg_name_len");
    assert_eq!(word(96), off.alg_drv_len.min(128), "word 24: alg_drv_len");
    assert_eq!(word(100), k5.type_tfmsize_off, "word 25: type_tfmsize_off");
}

/// F-B2 regression pin: the KCFG test reads size their kernel
/// buffer from `size_of::<KConfig>()`, which must equal the 132B wire
/// (BPF `size_of::<KConfig>() == 132` static assert + host `to_bytes`
/// `[u8; 132]`) AND the loader `KCRYPTO_MAPS` KCFG `value_size` the
/// kernel instantiates. Any drift between the type and the manifest
/// fails here, unprivileged, before a short buffer can reach the
/// kernel (the stale literal 76 was an L-SEC-02 heap overwrite that
/// SIGABRTed both privileged bodies on fedora lane 1).
#[test]
fn kcfg_read_size_matches_wire() {
    assert_eq!(
        std::mem::size_of::<KConfig>(),
        132,
        "KCFG wire is 132B (C2 + shash_base + akcipher_base + K5 tail + ctx-v1 tail + F5 tail + R4-M1 bounds + type_tfmsize_off + v0.5.0 P2/P3 words + two offsets for key lengths and queued requests)"
    );
    assert_eq!(
        KConfig::default().to_bytes().len(),
        std::mem::size_of::<KConfig>(),
        "host to_bytes must cover the whole KConfig wire value"
    );
    let (_, dims) = KCRYPTO_MAPS
        .iter()
        .find(|(name, _)| *name == "KCFG")
        .expect("KCFG in loader manifest");
    assert_eq!(
        dims.value_size as usize,
        std::mem::size_of::<KConfig>(),
        "loader KCFG value_size must equal the KConfig wire size"
    );
    assert_eq!(dims.key_size, 4, "KCFG key is u32");
}

/// Our bpffs pin dir (pid-suffixed: never collides, never shared).
fn pin_dir() -> PathBuf {
    PathBuf::from("/sys/fs/bpf").join(format!("k1t3probe-{}", std::process::id()))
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

/// Kernel release prefixes whose route validation this tree has
/// PROVEN clean (R3-m2 pin set). Extend a prefix only with fresh
/// matrix evidence — a doctor route row showing zero incompatible
/// on that release.
///
/// D2 guest-matrix extensions (0.3.0): exact builds only. Each
/// D2 cell proves ONE kernel build (doctor route row with zero
/// incompatible), so each D2 entry is the full release string
/// and matches with `==` (see the admission check below).
/// A same-line but untested
/// build (another z-stream spin, another rc6 build) skips both
/// legs loudly: route hooks are optional by product design, so
/// failing the gate on an untested build's drift would punish
/// correctly-skipped behavior. Extend an entry only with fresh
/// matrix evidence for that exact build. 7.4 final is NOT
/// admitted: the rc6 cell does not prove the final release.
/// (`7.3.` predates this rule and stays as D1 sealed it.)
const PINNED_ROUTE_RELEASES: &[&str] = &[
    "7.3.",
    "5.14.0-741.22.1.el9_9.x86_64",
    "6.12.0-264.16.1.el10_3.x86_64",
    "7.4.0-rc6-virtme",
];

/// Validated route sets PROVEN per exact build (R4-m1/R5-m2): an
/// empty-`incompatible` check alone would pass with every route
/// `missing` (zero hooks proven), so each proven build asserts
/// its own positive hook set — and the set is build-specific (a
/// different build may legitimately omit a FUNC from BTF). Only
/// builds in this table assert; other releases on a pinned
/// prefix skip that leg loudly until fresh matrix evidence
/// proves them. Extend only with fresh matrix evidence.
///
/// Provenance (D2 guest matrix, doctor route rows + attach
/// outcomes, all zero incompatible):
///
/// - `7.3.8-300.fc45.x86_64`: host; `finup` + `init` + `update`
///   plus both akcipher sync wrappers (D3 batch, 5/8 live) plus
///   the RNG reset hook (v0.5.0 Issue 5: FUNC + 3-arg shape +
///   first-member link re-proven on live BTF).
/// - `5.14.0-741.22.1.el9_9.x86_64`: el9 guest; the other four
///   route hooks validate (`init`, `update` and both sync
///   wrappers have no BTF there — out-of-line absence, not
///   drift; reset unlisted — no el9 evidence either way).
/// - `6.12.0-264.16.1.el10_3.x86_64`: el10 guest; all eight
///   route hooks validated (D3 re-run: doctor 8/8 + attach 8/8
///   live) plus the RNG reset hook (v0.5.0 Issue 5: FUNC +
///   3-arg shape + first-member link read from the target BTF
///   image).
/// - `7.4.0-rc6-virtme`: 7.4-rc6 guest; `finup` + `init` +
///   `update` plus both sync wrappers (D3 re-run: doctor 5/8 +
///   attach 5/5 live, sync fired via `keyctl pkey_encrypt`;
///   `ahash_final`, `shash_update`, `shash_final` have no BTF
///   on 7.4 — inlined, not drift).
const PINNED_VALIDATED_BY_BUILD: &[(&str, &[&str])] = &[
    (
        "7.3.8-300.fc45.x86_64",
        &[
            "crypto_ahash_finup",
            "crypto_ahash_init",
            "crypto_ahash_update",
            "crypto_akcipher_sync_encrypt",
            "crypto_akcipher_sync_decrypt",
            "crypto_rng_reset",
        ],
    ),
    (
        "5.14.0-741.22.1.el9_9.x86_64",
        &[
            "crypto_ahash_final",
            "crypto_ahash_finup",
            "crypto_shash_update",
            "crypto_shash_final",
        ],
    ),
    (
        "6.12.0-264.16.1.el10_3.x86_64",
        &[
            "crypto_ahash_final",
            "crypto_ahash_finup",
            "crypto_ahash_init",
            "crypto_shash_update",
            "crypto_shash_final",
            "crypto_ahash_update",
            "crypto_akcipher_sync_encrypt",
            "crypto_akcipher_sync_decrypt",
            "crypto_rng_reset",
        ],
    ),
    (
        "7.4.0-rc6-virtme",
        &[
            "crypto_ahash_finup",
            "crypto_ahash_init",
            "crypto_ahash_update",
            "crypto_akcipher_sync_encrypt",
            "crypto_akcipher_sync_decrypt",
        ],
    ),
];

/// R3-m2: zero-incompatible pin for PINNED kernel releases only.
/// The generic canary below accepts per-route skip outcomes on ANY
/// root+BTF host (supported skip must stay green there); this test
/// asserts every present hook validates — but only where the
/// running release is in [`PINNED_ROUTE_RELEASES`], skipping
/// loudly elsewhere (an env-var gate would be dead in tree: no
/// runner sets it). Unprivileged (pure BTF read).
#[test]
fn route_hooks_validate_clean_on_pinned_kernels() {
    // Fail-closed pin: an unreadable release or BTF on this host
    // fails — only a NON-pinned release skips (nothing to prove).
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("pinned route pin cannot read kernel release");
    // Full-string entries match exactly (a suffix-extended
    // release must not ride a pinned build's leg); the `7.3.`
    // entry keeps its D1 prefix form.
    let admitted = PINNED_ROUTE_RELEASES.iter().any(|prefix| {
        if prefix.ends_with('.') {
            release.starts_with(prefix)
        } else {
            release.trim() == *prefix
        }
    });
    if !admitted {
        println!(
            "SKIP: pinned route pin covers {PINNED_ROUTE_RELEASES:?}, host runs {}",
            release.trim()
        );
        return;
    }
    assert!(
        btf_available(),
        "pinned route pin on {}: /sys/kernel/btf/vmlinux unreadable — cannot prove clean",
        release.trim()
    );
    let route = resolve_route_btf_ids().expect("route resolve reads BTF");
    assert!(
        route.incompatible.is_empty(),
        "pinned kernels validate clean: {:?}",
        route.incompatible
    );
    // R4-m1: the proven hooks must actually be validated (not
    // merely non-incompatible) — the pin proves live coverage,
    // not just the absence of drift. R5-m2: only on proven builds
    // (exact release match against the per-build table) — other
    // builds on a pinned prefix skip this leg loudly. The release
    // string is only the trigger: the assertion reads live BTF,
    // so a same-string local rebuild either re-proves the hooks
    // or fails loudly — no build-ID binding needed.
    match PINNED_VALIDATED_BY_BUILD
        .iter()
        .find(|(build, _)| *build == release.trim())
    {
        Some((_, hooks)) => {
            for hook in *hooks {
                assert!(
                    route.ids.contains_key(*hook),
                    "pinned kernels validate {hook}: ids={:?} missing={:?}",
                    route.ids.keys().collect::<Vec<_>>(),
                    route.missing
                );
            }
        }
        None => {
            println!(
                "SKIP: validated hook sets proven on {:?}, host runs {}",
                PINNED_VALIDATED_BY_BUILD
                    .iter()
                    .map(|(build, _)| *build)
                    .collect::<Vec<_>>(),
                release.trim()
            );
        }
    }
}

/// v0.5.0 Issue 5: the infeasible verdicts' absent FUNCs have no
/// BTF FUNC on pinned builds (unprivileged live-BTF read). A
/// present FUNC here means the kernel out-of-lined a surveyed
/// operation — the verdict must be revisited, never silently
/// kept. Loud skip off-pinned or when BTF is unreadable.
#[test]
fn issue5_absent_funcs_missing_from_live_btf() {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("issue5 absence pin cannot read kernel release");
    let admitted = PINNED_ROUTE_RELEASES.iter().any(|prefix| {
        if prefix.ends_with('.') {
            release.starts_with(prefix)
        } else {
            release.trim() == *prefix
        }
    });
    if !admitted {
        println!(
            "SKIP: issue5 absence pin covers {PINNED_ROUTE_RELEASES:?}, host runs {}",
            release.trim()
        );
        return;
    }
    if !btf_available() {
        println!("SKIP: issue5 absence pin needs live BTF, host has none");
        return;
    }
    let mut absent = Vec::new();
    for verdict in ISSUE5_COVERAGE {
        let OpCoverageVerdict::Infeasible(route) = verdict else {
            continue;
        };
        absent.extend(route.absent_funcs.iter());
    }
    let presence = resolve_func_presence(&absent).expect("presence reads live BTF");
    for func in absent {
        assert_eq!(
            presence.get(func),
            Some(&false),
            "infeasible {func} must have no BTF FUNC on {}",
            release.trim()
        );
    }
}

/// v0.5.0 Issue 5 akcipher reverify (unprivileged live-BTF read):
/// on a proven build the two sync hooks validate exactly when the
/// build's pin set lists them (el9 skips both as `Missing` —
/// out-of-line absence, not drift), and a validated pair always
/// resolves the `crypto_akcipher.base` link the fexits add.
#[test]
fn akcipher_sync_hooks_reverify_on_pinned() {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("akcipher reverify cannot read kernel release");
    let Some((_, hooks)) = PINNED_VALIDATED_BY_BUILD
        .iter()
        .find(|(build, _)| *build == release.trim())
    else {
        println!(
            "SKIP: akcipher reverify proven on {:?}, host runs {}",
            PINNED_VALIDATED_BY_BUILD
                .iter()
                .map(|(build, _)| *build)
                .collect::<Vec<_>>(),
            release.trim()
        );
        return;
    };
    assert!(
        btf_available(),
        "akcipher reverify on {}: live BTF unreadable — cannot re-prove",
        release.trim()
    );
    let route = resolve_route_btf_ids().expect("route resolve reads BTF");
    let want_validated = hooks.contains(&"crypto_akcipher_sync_encrypt")
        && hooks.contains(&"crypto_akcipher_sync_decrypt");
    for symbol in [
        "crypto_akcipher_sync_encrypt",
        "crypto_akcipher_sync_decrypt",
    ] {
        if want_validated {
            assert!(
                route.ids.contains_key(symbol),
                "pinned build validates {symbol}: missing={:?} incompatible={:?}",
                route.missing,
                route.incompatible
            );
        } else {
            assert!(
                route.missing.iter().any(|n| n == symbol),
                "unproven build skips {symbol} as Missing: ids={:?} incompatible={:?}",
                route.ids.keys().collect::<Vec<_>>(),
                route.incompatible
            );
        }
    }
    if want_validated {
        let link = resolve_akcipher_base().expect("validated pair resolves its link");
        assert!(
            link > 0,
            "akcipher link is a nonzero route-scoped offset, got {link}"
        );
    }
}

/// v0.5.0 Issue 5 RNG reset reverify (unprivileged live-BTF read):
/// the reset hook validates exactly on the proven builds whose
/// pin set lists it, and a validated hook always resolves the
/// `crypto_rng.base` first-member link (offset 0 — the fexit adds
/// nothing, so any other value would misread).
#[test]
fn rng_reset_hook_reverify_on_pinned() {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("reset reverify cannot read kernel release");
    let Some((_, hooks)) = PINNED_VALIDATED_BY_BUILD
        .iter()
        .find(|(build, _)| *build == release.trim())
    else {
        println!(
            "SKIP: reset reverify proven on {:?}, host runs {}",
            PINNED_VALIDATED_BY_BUILD
                .iter()
                .map(|(build, _)| *build)
                .collect::<Vec<_>>(),
            release.trim()
        );
        return;
    };
    assert!(
        btf_available(),
        "reset reverify on {}: live BTF unreadable — cannot re-prove",
        release.trim()
    );
    let route = resolve_route_btf_ids().expect("route resolve reads BTF");
    if hooks.contains(&"crypto_rng_reset") {
        assert!(
            route.ids.contains_key("crypto_rng_reset"),
            "pinned build validates crypto_rng_reset: missing={:?} incompatible={:?}",
            route.missing,
            route.incompatible
        );
        assert_eq!(
            resolve_rng_base().expect("validated reset resolves its link"),
            0,
            "reset link is the proven first-member offset 0"
        );
    } else {
        assert!(
            !route.ids.contains_key("crypto_rng_reset"),
            "unproven build must not validate crypto_rng_reset"
        );
    }
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn configured_entry_writes_kcfg_from_resolver() {
    if !lane_ready("configured_entry_writes_kcfg_from_resolver") {
        return;
    }
    let bytes = kcrypto_bytes();
    let Some(sensor) = bringup_or_skip("configured_entry_writes_kcfg_from_resolver", &bytes) else {
        return;
    };
    let points = &sensor.points;
    // M1: the object carries 9 core mains + 14 route
    // points plus the 2 v0.5.0 P3 AEAD lengths twins
    // (`kcrypto_aeadenc_len` / `kcrypto_aeaddec_len`, own
    // `fexit/crypto_aead_{encrypt,decrypt}_len` sections), each
    // checked independently against live BTF (post-darken
    // coverage): validated hooks load + attach or refuse loudly
    // at exactly one staged point
    // ([`assert_validated_point_shape`]); missing/incompatible/
    // darkened ones skip as `Missing` (never attached). The
    // count is a literal pin (never computed from the symbol
    // tables): configured points ride the staged per-program
    // statuses, and the twins share their mains' BTF ids with
    // no symbol-table row (`KCRYPTO_TWIN_SECTIONS`), so
    // 25 = 9 + 14 + 2 — the symbol tables alone sum to 23.
    assert_eq!(
        points.len(),
        25,
        "the matrix is 9 core + 14 route + 2 AEAD twins = 25 programs"
    );
    // R2-m3: exact identity sets BEFORE outcome checks — duplicates
    // rejected first (a duplicate must never substitute for an
    // omitted point), the route set pinned to the program table, and
    // the core set pinned to the real object's programs (an
    // unrecognized program never counts as core).
    let names: Vec<&str> = points.iter().map(|point| point.name.as_str()).collect();
    let unique: HashSet<&str> = names.iter().copied().collect();
    assert_eq!(
        unique.len(),
        points.len(),
        "no duplicate point may substitute for an omitted one"
    );
    let parsed = parse_kcrypto_object(&bytes).expect("real object must parse");
    // The `kprobe.session` form of each hook, and the programs for the start of
    // a call, belong to one of these. The program for the crypto library is loaded
    // once for each of its functions, later than the points.
    let object_programs: HashSet<&str> = parsed
        .programs
        .iter()
        .filter(|prog| prog.section.starts_with("fexit/") && prog.name != "library_fexit")
        .map(|prog| prog.name.as_str())
        .collect();
    let route_names: HashSet<&str> = unique
        .iter()
        .copied()
        .filter(|name| route_symbol_for_program(name).is_some())
        .collect();
    let want_route: HashSet<&str> = KCRYPTO_ROUTE_PROGRAMS.iter().copied().collect();
    assert_eq!(route_names, want_route, "exact route identity set");
    let core_names: HashSet<&str> = unique.difference(&route_names).copied().collect();
    let want_core: HashSet<&str> = object_programs.difference(&want_route).copied().collect();
    assert_eq!(core_names, want_core, "exact core identity set");
    // Core side = 9 mains + the 2 AEAD lengths twins (twins
    // classify core: no route symbol; see the 22 pin above).
    assert_eq!(core_names.len(), 11, "9 core mains + 2 AEAD lengths twins");
    // Tier-1 MAJOR: post-darken coverage drives BOTH arms — core
    // hooks validate per-hook and darken per-family (D4.1), so a
    // drifted/darkened kernel the product supports must pass here,
    // with unvalidated hooks skipping as `Missing` (never attached)
    // and validated ones loading + attaching.
    let coverage = resolve_hook_coverage().expect("coverage reads BTF");
    // Tier-1 round-9 MINOR: the loop's bucket expectations come
    // from the production resolver, so the missing/present
    // partition is anchored against RAW BTF FUNC presence
    // (independent of the resolver's validator — a resolver
    // that mis-files a hook across that line fails here). The
    // validated-vs-drifted split of present FUNCs stays
    // resolver-derived in this lane; its independent carriers
    // are the `btf_resolve` drift fixtures, the unprivileged
    // partition tests, and the pinned-build pins above.
    let raw_route = resolve_route_func_presence().expect("raw route FUNC presence reads BTF");
    let raw_core = resolve_core_func_presence().expect("raw core FUNC presence reads BTF");
    let mut core = 0;
    for point in points {
        match route_symbol_for_program(&point.name) {
            Some(symbol) => {
                if coverage.route.ids.contains_key(symbol) {
                    assert!(
                        raw_route.get(symbol).copied().unwrap_or(false),
                        "{symbol}: validated route hook must have a raw BTF FUNC"
                    );
                    assert_validated_point_shape(point, symbol);
                } else {
                    assert!(
                        matches!(point.load, PointStatus::Missing { .. }),
                        "{}: unvalidated route hook must skip, got {:?}",
                        point.name,
                        point.load
                    );
                    assert_eq!(
                        point.attach, None,
                        "{}: skipped route hook must not attach, got {:?}",
                        point.name, point.attach
                    );
                    assert!(
                        coverage.route.missing.contains(&symbol.to_owned())
                            || coverage
                                .route
                                .incompatible
                                .iter()
                                .any(|drift| drift.symbol == symbol),
                        "{symbol}: skipped hook is missing or incompatible in live BTF"
                    );
                    assert_eq!(
                        coverage.route.missing.contains(&symbol.to_owned()),
                        !raw_route.get(symbol).copied().unwrap_or(false),
                        "{symbol}: missing files exactly the hooks with no raw BTF FUNC"
                    );
                }
            }
            None => {
                core += 1;
                let symbol = core_symbol_for_program(&point.name)
                    .unwrap_or_else(|| panic!("{}: unknown core program", point.name));
                if coverage.core.ids.contains_key(symbol) {
                    assert!(
                        raw_core.get(symbol).copied().unwrap_or(false),
                        "{symbol}: validated core hook must have a raw BTF FUNC"
                    );
                    assert_validated_point_shape(point, symbol);
                } else {
                    assert!(
                        matches!(point.load, PointStatus::Missing { .. }),
                        "{}: unvalidated core hook must skip, got {:?}",
                        point.name,
                        point.load
                    );
                    assert_eq!(
                        point.attach, None,
                        "{}: skipped core hook must not attach, got {:?}",
                        point.name, point.attach
                    );
                    assert!(
                        coverage.core.missing.contains(&symbol.to_owned())
                            || coverage
                                .core
                                .incompatible
                                .iter()
                                .any(|drift| drift.symbol == symbol),
                        "{symbol}: skipped hook is missing or incompatible in live BTF"
                    );
                    assert_eq!(
                        coverage.core.missing.contains(&symbol.to_owned()),
                        !raw_core.get(symbol).copied().unwrap_or(false),
                        "{symbol}: missing files exactly the hooks with no raw BTF FUNC"
                    );
                }
            }
        }
    }
    // Same core-side decomposition as `core_names` above:
    // 9 mains + 2 AEAD lengths twins = 11 non-route points.
    assert_eq!(core, 11, "9 core mains + 2 AEAD lengths twins");
    // Survivor-derived counts (tier-1 round-13 S-MAJOR-2): on a
    // refusing kernel fewer than the validated hooks attach — the
    // links pin the `Attached` points and the progs pin the
    // `Loaded` points (both audited per-point above), never the
    // validation count.
    let want_links = points
        .iter()
        .filter(|point| point.attach == Some(AttachOutcome::Attached))
        .count();
    assert_eq!(sensor.links.len(), want_links, "one link per attached hook");
    let want_progs = points
        .iter()
        .filter(|point| matches!(point.load, PointStatus::Loaded { .. }))
        .count();
    assert_eq!(
        sensor.loaded.progs.len(),
        want_progs,
        "one prog per loaded hook"
    );
    // The KCFG row reads back byte-identical to the bringup's bytes.
    // (Tier-1 MAJOR: oracle against the family-scoped bringup —
    // `coverage` above came from `resolve_hook_coverage`, which
    // drops offsets, so re-resolve the full bringup here rather
    // than the legacy full-need resolver that Errs on any darken.
    // The link word mirrors production's optional resolution —
    // tier-2 C2 helper — so the suite survives the layout
    // absence/drift the configured entry handles; the per-point
    // loop above already pins no-attach for unvalidated hooks.
    // Tier-1 round-9 MINOR: this byte oracle derives from the
    // production resolver, so it pins wiring and format (the
    // configured entry wrote exactly the resolver's bytes), not
    // resolution correctness — offset correctness is carried by
    // the `btf_resolve`/`btf` layout fixtures and the traffic
    // lanes' decoded rows, not by this comparison.)
    let oracle = resolve_kcrypto_bringup().expect("bringup must resolve");
    // Family identity, not just the count (tier-1 MINOR): two
    // different darkened families must not compare equal.
    let oracle_families: std::collections::HashSet<CoreFamily> =
        oracle.darkened.iter().map(|d| d.family).collect();
    let coverage_families: std::collections::HashSet<CoreFamily> =
        coverage.darkened.iter().map(|d| d.family).collect();
    assert_eq!(
        oracle_families, coverage_families,
        "oracle and coverage agree on darkened families"
    );
    let want = kconfig_from_offsets(
        oracle.off,
        oracle.k5,
        akcipher_base_for_canary(&coverage.route),
    )
    .to_bytes();
    // SAFETY: KCFG wire is exactly `size_of::<KConfig>()` (132B:
    // BPF static assert + loader `KCRYPTO_MAPS` `value_size` 132 + host
    // `to_bytes` `[u8; 132]`; pinned by `kcfg_read_size_matches_wire`).
    let got = unsafe {
        map_lookup_bytes(
            &sensor.loaded.maps.config,
            &0u32.to_le_bytes(),
            std::mem::size_of::<KConfig>(),
            "configured/kcfg",
        )
    }
    .expect("KCFG read");
    assert_eq!(got, want, "KCFG must equal the resolver's bytes");
    // From the pinned map too (bpffs-writability skips only this step:
    // the fd read-back above is the unconditional injection proof).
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
        pin_fd(&sensor.loaded.maps.config, &dir, "KCFG")
            .unwrap_or_else(|err| panic!("pin KCFG failed: {err}"));
        assert!(dir.join("KCFG").exists(), "pin file must exist after pin");
        // SAFETY: KCFG wire is exactly `size_of::<KConfig>()` (132B:
        // same provenance as the fd read-back above).
        let pinned = unsafe {
            map_lookup_bytes(
                &sensor.loaded.maps.config,
                &0u32.to_le_bytes(),
                std::mem::size_of::<KConfig>(),
                "configured/kcfg-pinned",
            )
        }
        .expect("KCFG pinned read");
        assert_eq!(pinned, want, "pinned KCFG must equal the resolver's bytes");
    }
    assert!(
        !dir.exists(),
        "pin dir must be gone after cleanup: {}",
        dir.display()
    );
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn canary_kcrypto() {
    // The fixture buffers must carry the needle, or the scan is vacuous
    // (a fixture refactor dropping the markers fails HERE, loudly).
    assert!(
        alg_fixture::CANARY_KEY.starts_with(NEEDLE),
        "canary key must start with the needle"
    );
    assert!(
        alg_fixture::CANARY_IV.starts_with(NEEDLE),
        "canary IV must start with the needle"
    );
    assert!(
        alg_fixture::CANARY_PT.starts_with(NEEDLE),
        "canary plaintext must start with the needle"
    );
    if !lane_ready("canary_kcrypto") {
        return;
    }
    let bytes = kcrypto_bytes();
    let Some(sensor) = bringup_or_skip("canary_kcrypto", &bytes) else {
        return;
    };
    let points = &sensor.points;
    // Coverage-aware point contract (same as the configured-entry
    // test above, tier-1 MAJOR): a validated hook loads + attaches
    // or refuses loudly at exactly one staged point
    // ([`assert_validated_point_shape`]); only a hook the
    // post-darken coverage marked absent or incompatible may skip
    // as Missing (R5-m3: a blanket Missing allowance would let a
    // validated program vanish while the skcipher positive control
    // below still passes).
    let coverage = resolve_hook_coverage().expect("coverage reads BTF");
    for point in points {
        match route_symbol_for_program(&point.name) {
            Some(symbol) if coverage.route.ids.contains_key(symbol) => {
                assert_validated_point_shape(point, symbol);
            }
            Some(symbol) => {
                assert!(
                    matches!(point.load, PointStatus::Missing { .. }),
                    "{}: unvalidated route hook must skip, got {:?}",
                    point.name,
                    point.load
                );
                assert_eq!(
                    point.attach, None,
                    "{}: skipped route hook must not attach, got {:?}",
                    point.name, point.attach
                );
                assert!(
                    coverage.route.missing.contains(&symbol.to_owned())
                        || coverage
                            .route
                            .incompatible
                            .iter()
                            .any(|drift| drift.symbol == symbol),
                    "{symbol}: skipped hook is missing or incompatible in live BTF"
                );
            }
            None => {
                let symbol = core_symbol_for_program(&point.name)
                    .unwrap_or_else(|| panic!("{}: unknown core program", point.name));
                if coverage.core.ids.contains_key(symbol) {
                    assert_validated_point_shape(point, symbol);
                } else {
                    assert!(
                        matches!(point.load, PointStatus::Missing { .. }),
                        "{}: unvalidated core hook must skip, got {:?}",
                        point.name,
                        point.load
                    );
                    assert_eq!(
                        point.attach, None,
                        "{}: skipped core hook must not attach, got {:?}",
                        point.name, point.attach
                    );
                    assert!(
                        coverage.core.missing.contains(&symbol.to_owned())
                            || coverage
                                .core
                                .incompatible
                                .iter()
                                .any(|drift| drift.symbol == symbol),
                        "{symbol}: skipped hook is missing or incompatible in live BTF"
                    );
                }
            }
        }
    }
    // Tier-1 MAJOR: the positive control needs validated skcipher
    // hooks — on kernels where sk is unvalidated or darkened (which
    // the product supports), sk traffic runs unobserved, so the
    // bounded-calls control is inapplicable and skips with reason.
    // Validation alone doesn't prove observation (tier-1 round-13
    // S-MAJOR-2): a validated-but-refused hook sees nothing, so
    // usability additionally requires a live link. The ring +
    // absence checks below need planted traffic (tier-1
    // MJ-3/MN-6): they run when the alloc hook observes it, and
    // skip otherwise — a no-traffic absence scan would pass
    // vacuously.
    let attached = |symbol: &str| {
        sensor.links.iter().any(|(name, _)| {
            core_symbol_for_program(name)
                .or_else(|| route_symbol_for_program(name))
                .is_some_and(|linked| linked == symbol)
        })
    };
    let sk_usable = ["crypto_skcipher_encrypt", "crypto_skcipher_decrypt"]
        .iter()
        .all(|symbol| coverage.core.ids.contains_key(*symbol) && attached(symbol));
    let alloc_usable = coverage.core.ids.contains_key("crypto_alloc_tfm_node")
        && attached("crypto_alloc_tfm_node");
    if sk_usable {
        let counts =
            alg_fixture::skcipher_canary_roundtrip("cbc(aes)", 20).expect("canary traffic");
        assert_eq!((counts.enc, counts.dec), (20, 20));
        // Positive control: the sensor SAW the canary ops (an unconfigured
        // sensor would pass the absence scan trivially — this blocks that).
        // BOUNDED 18..=20 (G9 kworker-miss finding: cbc(aes) is
        // cryptd-async here and ~1% of kworker completions never reach BPF
        // — see the kcrypto_driver comment + evidence/review-remain/
        // g9-kworker-miss/).
        let rows = dump_kagg_rows(&sensor);
        for (op, what) in [(KOP_ENC, "enc"), (KOP_DEC, "dec")] {
            let mut calls = 0u64;
            for row in rows.iter().filter(|r| {
                r.fam == KFAM_SK && r.op == op && r.res == KRES_OK && r.alg == "cbc(aes)"
            }) {
                calls = calls.saturating_add(row.val.calls);
            }
            assert!(
                (18..=20).contains(&calls),
                "canary {what} calls bounded 18..=20: {calls}"
            );
        }
    } else {
        println!(
            "SKIP: skcipher hooks unvalidated or darkened on this kernel — positive control inapplicable"
        );
        if !alloc_usable {
            // No hook observes canary traffic: the ring assertion
            // would fail spuriously (empty by construction) and the
            // absence scan would pass vacuously, so the test ends
            // here — the point-contract loop above already ran.
            println!(
                "SKIP: alloc hook unusable too — ring/absence checks inapplicable on this kernel"
            );
            return;
        }
        // The alloc hook still observes the traffic: plant it so the
        // ring carries alloc IDENTs and the absence scan below
        // checks dumps written by a live hook.
        let counts =
            alg_fixture::skcipher_canary_roundtrip("cbc(aes)", 20).expect("canary traffic");
        assert_eq!((counts.enc, counts.dec), (20, 20));
    }
    // v0.5.0 P2/P3: AEAD traffic plants canary key/IV/plaintext
    // through `gcm(aes)` so the `KCTX` tail scan covers live twin
    // writes (the skcipher traffic above already ran its canary
    // setkey, so `KKEYLEN` holds a live record wherever the setkey
    // path is live).
    let aead_usable = ["crypto_aead_encrypt", "crypto_aead_decrypt"]
        .iter()
        .all(|symbol| coverage.core.ids.contains_key(*symbol) && attached(symbol))
        && alg_fixture::aead_alg_available("gcm(aes)");
    if aead_usable {
        let counts =
            alg_fixture::aead_canary_roundtrip("gcm(aes)", 20).expect("canary AEAD traffic");
        assert_eq!((counts.enc, counts.dec), (20, 20));
        // Anti-vacuity for the tail scan: the sensor SAW the canary
        // AEAD ops (exactness is the acceptance gate's job — here any
        // observation proves live twin writes under the scan).
        let rows = dump_kagg_rows(&sensor);
        for (op, what) in [(KOP_ENC, "enc"), (KOP_DEC, "dec")] {
            let mut calls = 0u64;
            for row in rows.iter().filter(|r| {
                r.fam == KFAM_AEAD && r.op == op && r.res == KRES_OK && r.alg == "gcm(aes)"
            }) {
                calls = calls.saturating_add(row.val.calls);
            }
            assert!(calls > 0, "canary AEAD {what} observed: {calls}");
        }
    } else {
        println!(
            "SKIP: AEAD hooks unvalidated/darkened or gcm(aes) unavailable — tail scan covers sk-only rows"
        );
    }
    // v0.5.0 P2/P3 anti-vacuity: where the path is live (hook
    // attached + offsets resolved), the maps hold live writes —
    // a silent path fails here, never passes an empty scan.
    let k5_live = resolve_kcrypto_bringup().map(|bringup| bringup.k5).ok();
    if attached("crypto_skcipher_setkey") && k5_live.as_ref().is_some_and(|k5| k5.setkey_ok) {
        let keylen = snapshot_keylen(&sensor).expect("KKEYLEN snapshot");
        assert!(
            !keylen.is_empty(),
            "live setkey path must record the canary setkey"
        );
    }
    let twin_live = sensor.links.iter().any(|(name, _)| is_aeadlen_twin(name))
        && k5_live.as_ref().is_some_and(|k5| k5.aead_len_ok);
    if twin_live && aead_usable {
        let (rows, _) = snapshot_ctx(&sensor).expect("KCTX snapshot");
        assert!(
            rows.iter().any(|row| {
                let tail = &row.val;
                tail.assoclen_bytes > 0
                    || tail.assoclen_unknown > 0
                    || tail.cryptlen_bytes > 0
                    || tail.cryptlen_unknown > 0
                    || tail.authsize_known > 0
                    || tail.authsize_unknown > 0
            }),
            "live twin path must write tail words under AEAD traffic"
        );
    }
    // The ring dump path is live (alloc IDENT at minimum).
    let ring = drain_ring_bytes(&sensor);
    assert!(!ring.is_empty(), "ring must carry canary IDENTs");
    // Absence: no canary marker byte-sequence anywhere in the dumps.
    let hay = dump_all_bytes(&sensor);
    assert!(
        !hay.is_empty(),
        "haystack must be non-empty (dumps actually read)"
    );
    assert!(
        !contains_bytes(&hay, NEEDLE),
        "canary marker leaked into KAGG/KTOT/KIDN/KRING/KCFG/KCTX/KKEYLEN dumps ({} bytes scanned)",
        hay.len()
    );
}

// ---------------------------------------------------------------------------
// v0.5.0 Task H2 live legs (all `#[ignore]`d lane bodies, run by the
// coordinator at integration via `scripts/sudo-lane.sh`; NOT_RUN here).
//
// (a) Issue-5 live positive controls (task-D-report commands 2-5)
// with independent counts: akcipher encrypt/decrypt, verify-via-
// decrypt, the owner `pcspkr` module case, and RNG reset. Plus a
// live-BTF resurvey pinning the documented-infeasible routes' typed
// coverage verdicts (KPP, RNG generate, akcipher async/verify).
// (b) Canary gap 4b: live-traversal legs for digest, signature,
// RNG-output, and AAD markers (the base canary pins key/IV/PT/tag).
// ---------------------------------------------------------------------------

/// Fold the matching `KAGG` rows into one `VAgg` (exact-count oracle).
fn sum_rows(rows: &[Row], fam: u8, op: u8, res: u8, alg: &str) -> VAgg {
    let mut lanes = Vec::new();
    for row in rows
        .iter()
        .filter(|r| r.fam == fam && r.op == op && r.res == res && r.alg == alg)
    {
        lanes.push(row.val);
    }
    fold_vagg(&lanes)
}

/// Print the exact lane env-gate marker (sudo_lane.py matches the
/// complete line; any other skip text fails the body).
fn print_env_gate_skip(test: &str, prereq: &str) {
    println!("{}", env_gate_skip_line(test, prereq));
}

/// The exact marker line (split from the printer so the I-2
/// no-over-fix test pins the spelling byte-for-byte).
fn env_gate_skip_line(test: &str, prereq: &str) -> String {
    format!("SKIP (env-gated): {test} requires {prereq}; see docs/lane-environment.md")
}

/// True when `symbol` has a live attach link on the sensor.
fn symbol_attached(sensor: &ConfiguredKcrypto, symbol: &str) -> bool {
    sensor.links.iter().any(|(name, _)| {
        core_symbol_for_program(name)
            .or_else(|| route_symbol_for_program(name))
            .is_some_and(|linked| linked == symbol)
    })
}

/// RSA key material for the keyctl legs (mirrors the `kcrypto_agg`
/// oracle: openssl-built pkcs8 private DER + fixed pdata in an
/// exclusively-created 0700 scratch dir, RAII-removed; the x509
/// cert is built alongside as an openssl intermediate).
struct H2Keymat {
    dir: PathBuf,
    priv_der: PathBuf,
    pdata: PathBuf,
}

impl Drop for H2Keymat {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 15B pdata (odd size — the sensor must report `slen` exactly).
const H2_PDATA: &[u8] = b"0123456789abcde";

/// Build RSA keymat, or `None` with the exact env-gate marker when a
/// tool binary is missing (host-prereq variance, never a silent
/// pass). A failing openssl run stays loud via `SKIP:` (lane FAIL —
/// I-2 mirror, mirroring the `kcrypto_agg` oracle's identical
/// closure). Lane FAILs stay loud via `SKIP:` (existing idiom).
fn h2_keymat(test: &str, prereq: &str) -> Option<H2Keymat> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut dir = None;
    for attempt in 0..16u32 {
        let cand = std::env::temp_dir().join(format!(
            "kprobe-h2-oracle-{test}-{}-{attempt}",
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
    let km = H2Keymat {
        priv_der: dir.join("priv.der"),
        pdata: dir.join("pdata.bin"),
        dir,
    };
    let run = |prog: &str, args: &[&str]| -> Option<()> {
        let out = match std::process::Command::new(prog)
            .args(args)
            .current_dir(&km.dir)
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                println!("h2 oracle: cannot run {prog} (missing tool)");
                print_env_gate_skip(test, prereq);
                return None;
            }
            Err(err) => {
                println!("SKIP: h2 oracle cannot run {prog}: {err:?}");
                return None;
            }
        };
        if out.status.success() {
            return Some(());
        }
        // A failing openssl run is breakage, never host-prereq
        // variance (I-2 mirror, malfunction-as-skip class): openssl
        // touches no keyring, and the lane doc lists no openssl
        // failure among the env-skip shapes — the `kcrypto_agg`
        // oracle's identical closure stays loud here too. Loud
        // `SKIP:` (lane FAIL), never the env-gate marker.
        println!(
            "SKIP: h2 oracle: {prog} {} failed: {}",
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
            "/CN=kryprobe-h2-oracle",
        ],
    )?;
    run(
        "openssl",
        &[
            "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER", "-out", "priv.der",
        ],
    )?;
    if std::fs::write(&km.pdata, H2_PDATA).is_err() {
        println!("SKIP: cannot write pdata");
        return None;
    }
    Some(km)
}

/// Recognized prerequisite-absence exit codes for H2 keyctl
/// session scripts (tier-2 R4 I-2, malfunction-as-skip class).
/// Every H2 session script types its keyctl stages with sentinels
/// (`|| exit 14..18`, mirroring the `kcrypto_agg` oracle's 14/15),
/// and docs/lane-environment.md (`keyutils-working-pkey`) env-skips
/// exactly these host shapes: a missing parser/keyring (padd), FIPS
/// pkcs1pad refusal (encrypt/sign), kernels without decrypt/verify
/// wiring. Returns the lane log reason for a recognized code,
/// `None` for anything else (sh errors, keyctl usage failures —
/// all breakage, never a skip).
fn h2_keyctl_prereq_reason(code: i32) -> Option<&'static str> {
    match code {
        14 => Some("padd failed (needs pkcs8_key_parser / session keyring)"),
        15 => Some("encrypt failed (FIPS pkcs1pad refusal?)"),
        16 => Some("decrypt failed (kernel without decrypt wiring?)"),
        17 => Some("sign failed (FIPS pkcs1pad refusal?)"),
        18 => Some("verify failed (kernel without verify wiring?)"),
        _ => None,
    }
}

/// Classified H2 keyctl session outcome (I-2): success passes the
/// stdout through, `PrereqAbsent` carries the env-gate reason, and
/// `UnexpectedFailure` carries the raw status text for the loud
/// lane-FAIL line — a crash/signal/unrecognized exit is NEVER a
/// skip (the lane FAILs on the `SKIP:` text, never ENV_GATED_SKIP;
/// see scripts/sudo_lane.py::body_verdict).
enum H2KeyctlOutcome {
    Success,
    PrereqAbsent(&'static str),
    UnexpectedFailure(String),
}

fn h2_keyctl_outcome(status: &std::process::ExitStatus) -> H2KeyctlOutcome {
    if status.success() {
        return H2KeyctlOutcome::Success;
    }
    match status.code().and_then(h2_keyctl_prereq_reason) {
        Some(reason) => H2KeyctlOutcome::PrereqAbsent(reason),
        // Signal death has no code (`code()` is None) and lands
        // here alongside every unrecognized nonzero.
        None => H2KeyctlOutcome::UnexpectedFailure(status.to_string()),
    }
}

/// Run one `keyctl` session script (fresh session keyring,
/// auto-cleaned on exit). Paths ride as quoted positional args,
/// never interpolated. Returns stdout on exit 0; on failure the
/// exit classifies (I-2): a RECOGNIZED prerequisite absence (the
/// 14..18 stage sentinels, or the missing-tool spawn arm below)
/// prints the exact env-gate marker, while a crash, signal death,
/// or unrecognized nonzero prints the loud `SKIP:` lane-FAIL line
/// (fail, never skip). Both failure shapes return `None`.
fn h2_keyctl_session(test: &str, prereq: &str, script: &str, args: &[PathBuf]) -> Option<String> {
    let mut cmd = std::process::Command::new("keyctl");
    cmd.arg("session")
        .arg("-")
        .arg("sh")
        .arg("-c")
        .arg(script)
        .arg("sh");
    for arg in args {
        cmd.arg(arg);
    }
    let out = match cmd.output() {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            println!("h2 oracle: cannot run keyctl (missing tool)");
            print_env_gate_skip(test, prereq);
            return None;
        }
        Err(err) => {
            println!("SKIP: h2 oracle cannot run keyctl: {err:?}");
            return None;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    println!(
        "keyctl session rc={} stdout={stdout:?} stderr={stderr:?}",
        out.status
    );
    match h2_keyctl_outcome(&out.status) {
        H2KeyctlOutcome::Success => Some(stdout),
        H2KeyctlOutcome::PrereqAbsent(reason) => {
            println!("h2 oracle: keyctl session prereq-absent ({reason})");
            print_env_gate_skip(test, prereq);
            None
        }
        H2KeyctlOutcome::UnexpectedFailure(status) => {
            println!(
                "SKIP: h2 oracle: keyctl session FAILED unexpectedly (status={status} — crash or unrecognized failure, not a recognized prereq absence; lane FAIL, never a skip)"
            );
            None
        }
    }
}

#[test]
fn h2_keyctl_outcome_recognized_absent_is_skip_shaped() {
    // I-2 no-over-fix control: every stage sentinel still classifies
    // prereq-absent (the marker path), through REAL child statuses.
    for code in [14, 15, 16, 17, 18] {
        let out = std::process::Command::new("sh")
            .args(["-c", &format!("exit {code}")])
            .output()
            .expect("sh must run");
        assert!(!out.status.success());
        assert!(
            matches!(
                h2_keyctl_outcome(&out.status),
                H2KeyctlOutcome::PrereqAbsent(_)
            ),
            "exit {code} must stay a recognized prereq absence"
        );
        assert!(h2_keyctl_prereq_reason(code).is_some());
    }
    // The marker the prereq-absent arm prints is lane-exact.
    assert_eq!(
        env_gate_skip_line(
            "issue5_akcipher_live_encrypt_decrypt",
            "keyutils-working-pkey"
        ),
        "SKIP (env-gated): issue5_akcipher_live_encrypt_decrypt requires keyutils-working-pkey; see docs/lane-environment.md"
    );
}

#[test]
fn h2_keyctl_outcome_crash_and_stray_nonzero_stay_loud() {
    // Tier-2 R4 I-2 replay: a crashing oracle child (SIGSEGV, the
    // simulated crash) and a nonzero outside the recognized set must
    // NEVER classify prereq-absent — both stay loud (lane FAIL,
    // never skip).
    let segv = std::process::Command::new("sh")
        .args(["-c", "kill -11 $$"])
        .output()
        .expect("sh must run");
    assert!(
        segv.status.code().is_none(),
        "a SIGSEGV death carries no exit code"
    );
    assert!(
        matches!(
            h2_keyctl_outcome(&segv.status),
            H2KeyctlOutcome::UnexpectedFailure(_)
        ),
        "a crashed child must stay loud"
    );
    for code in [1, 2, 3, 13, 19, 126, 127] {
        let out = std::process::Command::new("sh")
            .args(["-c", &format!("exit {code}")])
            .output()
            .expect("sh must run");
        assert!(
            matches!(
                h2_keyctl_outcome(&out.status),
                H2KeyctlOutcome::UnexpectedFailure(_)
            ),
            "exit {code} is outside the recognized set — must stay loud"
        );
        assert!(h2_keyctl_prereq_reason(code).is_none());
    }
    // Exit 0 is success, never either failure arm.
    let ok = std::process::Command::new("sh")
        .args(["-c", "exit 0"])
        .output()
        .expect("sh must run");
    assert!(matches!(
        h2_keyctl_outcome(&ok.status),
        H2KeyctlOutcome::Success
    ));
}

// --- H2 inline AF_ALG helpers (rng/hash/AAD legs) ---
//
// `kryprobe-testkit` owns the shared fixtures and is out of scope
// for this task, so the H2-only legs bind AF_ALG locally (same UAPI
// shapes as `alg_fixture.rs` + the `kcrypto_perf.py` AEAD driver).

const H2_ALG_SET_KEY: i32 = 1;
const H2_ALG_SET_OP: i32 = 3;
const H2_ALG_SET_AEAD_ASSOCLEN: i32 = 4;
const H2_ALG_SET_AEAD_AUTHSIZE: i32 = 5;
const H2_ALG_OP_DECRYPT: u32 = 0;
const H2_ALG_OP_ENCRYPT: u32 = 1;

/// RAII AF_ALG fd.
struct H2AlgFd(std::os::fd::RawFd);

impl Drop for H2AlgFd {
    fn drop(&mut self) {
        // SAFETY: owned fd, closed once here.
        unsafe {
            libc::close(self.0);
        }
    }
}

fn h2_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// `struct sockaddr_alg` bytes (88B UAPI layout, `strncpy`-padded).
fn h2_sockaddr_alg(salg_type: &str, name: &str) -> [u8; 88] {
    let mut out = [0u8; 88];
    out[0..2].copy_from_slice(&(libc::AF_ALG as u16).to_ne_bytes());
    let type_bytes = salg_type.as_bytes();
    let type_len = type_bytes.len().min(13);
    out[2..2 + type_len].copy_from_slice(&type_bytes[..type_len]);
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len().min(63);
    out[24..24 + name_len].copy_from_slice(&name_bytes[..name_len]);
    out
}

/// `socket(AF_ALG, SOCK_SEQPACKET)` + `bind` to `type(name)`.
fn h2_alg_bind(salg_type: &str, name: &str) -> Result<H2AlgFd, (String, i32)> {
    // SAFETY: plain socket creation; no pointers.
    let fd = unsafe { libc::socket(libc::AF_ALG, libc::SOCK_SEQPACKET, 0) };
    if fd < 0 {
        return Err(("socket".to_owned(), h2_errno()));
    }
    let addr = h2_sockaddr_alg(salg_type, name);
    // SAFETY: `addr` is a live 88-byte `sockaddr_alg`.
    let bound = unsafe {
        libc::bind(
            fd,
            addr.as_ptr().cast::<libc::sockaddr>(),
            addr.len() as libc::socklen_t,
        )
    };
    if bound != 0 {
        let errno = h2_errno();
        // SAFETY: freshly created fd, closed once here.
        unsafe {
            libc::close(fd);
        }
        return Err(("bind".to_owned(), errno));
    }
    Ok(H2AlgFd(fd))
}

/// `accept` an op socket off a bound tfm fd.
fn h2_op_socket(tfm: &H2AlgFd) -> Result<H2AlgFd, (String, i32)> {
    // SAFETY: no addr out-param; fd owned by `tfm`.
    let fd = unsafe { libc::accept(tfm.0, std::ptr::null_mut(), std::ptr::null_mut()) };
    if fd < 0 {
        return Err(("accept".to_owned(), h2_errno()));
    }
    Ok(H2AlgFd(fd))
}

/// Read exactly `out.len()` bytes (short reads fail loudly).
fn h2_read_exact(fd: &H2AlgFd, out: &mut [u8], stage: &str) -> Result<(), (String, i32)> {
    let mut got = 0;
    while got < out.len() {
        // SAFETY: `out[got..]` is live for the read.
        let n = unsafe {
            libc::read(
                fd.0,
                out[got..].as_mut_ptr().cast::<libc::c_void>(),
                out.len() - got,
            )
        };
        if n <= 0 {
            return Err((stage.to_owned(), h2_errno()));
        }
        got += n as usize;
    }
    Ok(())
}

/// RNG reseed leg: `ALG_SET_KEY` with a 32B seed on `rng/stdrng`
/// (each call traverses `crypto_rng_reset`). Returns the errno on
/// failure (the caller counts rc-0 reseeds as the oracle).
fn h2_rng_reseed(op_or_tfm: &H2AlgFd, seed: &[u8; 32]) -> Result<(), i32> {
    // SAFETY: `seed` outlives the call.
    let rc = unsafe {
        libc::setsockopt(
            op_or_tfm.0,
            libc::SOL_ALG,
            H2_ALG_SET_KEY,
            seed.as_ptr().cast::<libc::c_void>(),
            seed.len() as libc::socklen_t,
        )
    };
    if rc == 0 { Ok(()) } else { Err(h2_errno()) }
}

/// One AEAD op with explicit AAD: `sendmsg` (OP + IV cmsgs) of
/// `assoc || msg`, `recv` of `assoc || out || tag`. Returns the raw
/// output block (assoc echo first — the caller verifies traversal).
fn h2_aead_op(
    op: &H2AlgFd,
    enc: bool,
    iv: &[u8],
    assoc: &[u8],
    msg: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, (String, i32)> {
    let mut payload = Vec::with_capacity(assoc.len() + msg.len());
    payload.extend_from_slice(assoc);
    payload.extend_from_slice(msg);
    let iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cbuf = [0u8; 256];
    // SAFETY: null pointers and zero lengths form an empty Linux msghdr;
    // initialize libc-specific padding before supplying the two live buffers.
    let mut msgh: libc::msghdr = unsafe { std::mem::zeroed() };
    msgh.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msgh.msg_iovlen = 1;
    msgh.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
    msgh.msg_controllen = cbuf.len() as _;
    // SAFETY: `cbuf`/`payload` outlive the `sendmsg`; cmsg writes
    // stay in bounds (OP header + u32, then IV header + ivlen + iv;
    // callers cap iv at 16B, buffer is 256B).
    unsafe {
        let first = libc::CMSG_FIRSTHDR(&msgh);
        if first.is_null() {
            return Err(("sendmsg/cmsg".to_owned(), libc::ENOBUFS));
        }
        (*first).cmsg_level = libc::SOL_ALG;
        (*first).cmsg_type = H2_ALG_SET_OP;
        (*first).cmsg_len = libc::CMSG_LEN(4) as _;
        (libc::CMSG_DATA(first) as *mut u32).write_unaligned(if enc {
            H2_ALG_OP_ENCRYPT
        } else {
            H2_ALG_OP_DECRYPT
        });
        let second = libc::CMSG_NXTHDR(&msgh, first);
        if second.is_null() {
            return Err(("sendmsg/cmsg-iv".to_owned(), libc::ENOBUFS));
        }
        (*second).cmsg_level = libc::SOL_ALG;
        (*second).cmsg_type = 2; // ALG_SET_IV
        (*second).cmsg_len = libc::CMSG_LEN(4 + iv.len() as u32) as _;
        let data = libc::CMSG_DATA(second);
        (data as *mut u32).write_unaligned(iv.len() as u32);
        std::ptr::copy_nonoverlapping(iv.as_ptr(), data.add(4), iv.len());
        // Exact spanned control length (both cmsgs, aligned).
        let want = libc::CMSG_SPACE(4) + libc::CMSG_SPACE(4 + iv.len() as u32);
        msgh.msg_controllen = want as _;
        let sent = libc::sendmsg(op.0, &msgh, 0);
        if sent < 0 {
            return Err(("sendmsg".to_owned(), h2_errno()));
        }
        if sent as usize != payload.len() {
            return Err(("sendmsg-short".to_owned(), libc::EIO));
        }
    }
    let mut out = vec![0u8; out_len];
    h2_read_exact(op, &mut out, "aead recv")?;
    Ok(out)
}

/// Hash leg: one `sendmsg` of the message on a hash op socket, one
/// `recv` of the digest. Returns the digest bytes (the marker the
/// canary scans for — pseudorandom, unknowable without this read).
fn h2_hash_once(op: &H2AlgFd, msg: &[u8], digest_len: usize) -> Result<Vec<u8>, (String, i32)> {
    // SAFETY: `msg` outlives the call.
    let sent = unsafe {
        libc::send(
            op.0,
            msg.as_ptr().cast::<libc::c_void>(),
            msg.len(),
            libc::MSG_MORE,
        )
    };
    if sent < 0 {
        return Err(("hash send".to_owned(), h2_errno()));
    }
    if sent as usize != msg.len() {
        return Err(("hash send-short".to_owned(), libc::EIO));
    }
    // Zero-length final send flushes the hash (AF_ALG hash idiom).
    // SAFETY: null base with zero length sends nothing.
    let flushed = unsafe { libc::send(op.0, std::ptr::null(), 0, 0) };
    if flushed < 0 {
        return Err(("hash flush".to_owned(), h2_errno()));
    }
    let mut out = vec![0u8; digest_len];
    h2_read_exact(op, &mut out, "hash recv")?;
    Ok(out)
}

/// Multiset-added marker lines: lines containing `marker` whose
/// count grew from `before` to `after` (the pcspkr module-case
/// oracle — only additions count, so ring wrap never inflates).
fn multiset_added_lines(before: &str, after: &str, marker: &str) -> u64 {
    use std::collections::HashMap;
    let mut counts: HashMap<&str, i64> = HashMap::new();
    for line in before.lines() {
        if line.contains(marker) {
            *counts.entry(line).or_insert(0) -= 1;
        }
    }
    for line in after.lines() {
        if line.contains(marker) {
            *counts.entry(line).or_insert(0) += 1;
        }
    }
    counts.values().filter(|v| **v > 0).map(|v| *v as u64).sum()
}

#[test]
fn h2_multiset_added_lines_counts_only_additions() {
    let before = "[1.0] pcspkr: verify ok\n[2.0] other: x\n";
    let after = "[1.0] pcspkr: verify ok\n[2.0] other: x\n[3.0] pcspkr: verify ok\n[4.0] pcspkr: verify ok\n";
    assert_eq!(multiset_added_lines(before, after, "pcspkr"), 2);
    // Ring wrap drops old lines but never adds: no additions, no count.
    assert_eq!(
        multiset_added_lines(after, "[4.0] pcspkr: verify ok\n", "pcspkr"),
        0
    );
    // Non-marker lines never count.
    assert_eq!(multiset_added_lines("", "[5.0] other: y\n", "pcspkr"), 0);
}

#[test]
fn h2_aad_marker_pins_needle_prefix_and_width() {
    assert_eq!(H2_CANARY_AAD.len(), 32);
    assert!(H2_CANARY_AAD.starts_with(NEEDLE));
}

/// Calls delta for rows matching `pred` across a pre/post snapshot
/// pair (H-fix m-1/m-2): pre-existing ambient rows cancel, so only
/// window rows count. Saturating: a shrinking counter renders 0
/// (fail-closed under the callers' lower-bound asserts), never wraps.
fn calls_delta_where(before: &[Row], after: &[Row], mut pred: impl FnMut(&Row) -> bool) -> u64 {
    let mut sum = |rows: &[Row]| {
        rows.iter()
            .filter(|row| pred(row))
            .map(|row| row.val.calls)
            .sum::<u64>()
    };
    sum(after).saturating_sub(sum(before))
}

#[test]
fn h2_calls_delta_cancels_ambient_and_detects_shortfall() {
    let row = |fam: u8, op: u8, alg: &str, calls: u64| Row {
        fam,
        op,
        res: KRES_OK,
        alg: alg.to_owned(),
        val: VAgg {
            calls,
            ..VAgg::default()
        },
    };
    // Ambient-only rows cancel: zero oracle ops observed reads 0
    // (the m-2 ROW1 vector: foreign rows satisfied `> 0` before).
    let before = vec![row(KFAM_AEAD, KOP_ENC, "gcm(aes)", 3)];
    let after = vec![row(KFAM_AEAD, KOP_ENC, "gcm(aes)", 3)];
    assert_eq!(
        calls_delta_where(&before, &after, |r| r.fam == KFAM_AEAD
            && r.alg == "gcm(aes)"),
        0
    );
    // Window rows count exactly; foreign rows never leak in.
    let after = vec![
        row(KFAM_AEAD, KOP_ENC, "gcm(aes)", 8),
        row(KFAM_AEAD, KOP_ENC, "cbc(aes)", 99),
    ];
    assert_eq!(
        calls_delta_where(&before, &after, |r| r.fam == KFAM_AEAD
            && r.op == KOP_ENC
            && r.alg == "gcm(aes)"),
        5
    );
    // Shortfall is visible: 1-of-10 reads 1 (the m-2 ROW7 vector).
    let short = vec![row(KFAM_AEAD, KOP_ENC, "gcm(aes)", 4)];
    assert_eq!(
        calls_delta_where(&before, &short, |r| r.fam == KFAM_AEAD
            && r.alg == "gcm(aes)"),
        1
    );
    // Shrinking counters saturate to 0 (fail-closed), never wrap.
    assert_eq!(calls_delta_where(&short, &before, |_| true), 0);
}

#[test]
fn h2_absent_funcs_pinned_exact() {
    // m-5 closest pin (oracle-shares-table-with-product): a typo in
    // `absent_funcs` would look up a nonexistent BTF name, read
    // absent, and pass the resurvey — so the lists are pinned
    // verbatim here and any spelling change must update both places
    // under review. The semantic check stays the privileged resurvey
    // leg (with its hooked-present positive control); see the fix
    // report for why no unprivileged positive check exists.
    let mut got: Vec<(&str, Vec<&str>)> = Vec::new();
    for verdict in ISSUE5_COVERAGE {
        let OpCoverageVerdict::Infeasible(route) = verdict else {
            continue;
        };
        got.push((route.op, route.absent_funcs.to_vec()));
    }
    assert_eq!(
        got,
        vec![
            (
                "akcipher verify (owner pcspkr module case)",
                vec![
                    "crypto_akcipher_verify",
                    "crypto_akcipher_sync_verify",
                    "crypto_akcipher_sign",
                    "crypto_akcipher_sync_sign",
                ],
            ),
            (
                "akcipher async request path",
                vec!["crypto_akcipher_encrypt", "crypto_akcipher_decrypt"],
            ),
            (
                "KPP ops (set_secret, generate_public_key, compute_shared_secret)",
                vec![
                    "crypto_kpp_set_secret",
                    "crypto_kpp_generate_public_key",
                    "crypto_kpp_compute_shared_secret",
                ],
            ),
            (
                "RNG generate (crypto_rng_generate, crypto_rng_get_bytes)",
                vec![
                    "crypto_rng_generate",
                    "crypto_rng_get_bytes",
                    "crypto_rng_seed",
                ],
            ),
        ]
    );
}

/// H2 suite serialization lock: the H2 live legs assert EXACT
/// totals on system-wide sensors, so they hold this across their
/// whole body (bring-up through final dump), making sensor lifetimes
/// disjoint under manual parallel runs too (the lane additionally
/// serializes bodies via its lock file). The two pre-H2 bodies keep
/// their no-mutex discipline (they assert no totals). Poison-tolerant.
static H2_SUITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn h2_suite_guard() -> std::sync::MutexGuard<'static, ()> {
    H2_SUITE_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// H2 bring-up: lane gate + BPF load + attach, requiring the named
/// route/core symbols validated AND attached (anything less is an
/// inapplicable control — `SKIP:` loud, existing idiom).
fn h2_bringup(test: &str, symbols: &[&str]) -> Option<ConfiguredKcrypto> {
    if !lane_ready(test) {
        return None;
    }
    let bytes = kcrypto_bytes();
    let sensor = bringup_or_skip(test, &bytes)?;
    let coverage = resolve_hook_coverage().expect("coverage reads BTF");
    for symbol in symbols {
        let validated =
            coverage.core.ids.contains_key(*symbol) || coverage.route.ids.contains_key(*symbol);
        if !validated {
            println!(
                "SKIP: {test}: {symbol} unvalidated on this kernel — positive control inapplicable"
            );
            return None;
        }
        if !symbol_attached(&sensor, symbol) {
            println!(
                "SKIP: {test}: {symbol} validated but unattached — positive control inapplicable"
            );
            return None;
        }
    }
    Some(sensor)
}

/// Issue-5 live positive control, akcipher encrypt/decrypt
/// (task-D-report command 2): exactly one `keyctl pkey_encrypt` +
/// one `keyctl pkey_decrypt` (both rc 0 — the independent count)
/// must observe exactly one `(akcipher,encrypt,ok)` + one
/// `(akcipher,decrypt,ok)` row for `pkcs1pad(rsa)`.
#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn issue5_akcipher_live_encrypt_decrypt() {
    const TEST: &str = "issue5_akcipher_live_encrypt_decrypt";
    let _guard = h2_suite_guard();
    const PREREQ: &str = "keyutils-working-pkey";
    let Some(sensor) = h2_bringup(
        TEST,
        &[
            "crypto_akcipher_sync_encrypt",
            "crypto_akcipher_sync_decrypt",
        ],
    ) else {
        return;
    };
    let Some(km) = h2_keymat(TEST, PREREQ) else {
        return;
    };
    let ct = km.dir.join("enc.bin");
    // $1 pdata, $2 ct output, $3 private blob, $4 scratch dir.
    let script = "P=$(keyctl padd asymmetric kp @s < \"$3\") || exit 14; \
         keyctl pkey_encrypt \"$P\" 0 \"$1\" enc=pkcs1 > \"$2\" || exit 15; \
         keyctl pkey_decrypt \"$P\" 0 \"$2\" enc=pkcs1 > \"$4/pt.bin\" || exit 16";
    let args = [
        km.pdata.clone(),
        ct.clone(),
        km.priv_der.clone(),
        km.dir.clone(),
    ];
    let Some(_) = h2_keyctl_session(TEST, PREREQ, script, &args) else {
        return;
    };
    // Independent count: the 2 keyctl invocations above (rc 0 —
    // `h2_keyctl_session` returns only on exit 0).
    println!("ORACLE: 2 keyctl invocations (encrypt + decrypt), both rc 0");
    let ct_len = std::fs::metadata(&ct).expect("ct written").len();
    let rows = dump_kagg_rows(&sensor);
    let enc = sum_rows(&rows, KFAM_AKCIPHER, KOP_ENC, KRES_OK, "pkcs1pad(rsa)");
    let dec = sum_rows(&rows, KFAM_AKCIPHER, KOP_DEC, KRES_OK, "pkcs1pad(rsa)");
    println!(
        "OBSERVED: enc calls={} bytes={} ok={} err={} queued={}, dec calls={} bytes={} ok={} err={} queued={}",
        enc.calls,
        enc.bytes,
        enc.ok,
        enc.errors,
        enc.queued,
        dec.calls,
        dec.bytes,
        dec.ok,
        dec.errors,
        dec.queued
    );
    for row in rows.iter().filter(|r| r.fam == KFAM_AKCIPHER) {
        println!(
            "ROW: akcipher op={} res={} alg={} calls={} bytes={}",
            row.op, row.res, row.alg, row.val.calls, row.val.bytes
        );
    }
    assert_eq!(enc.calls, 1, "exactly one akcipher encrypt observed");
    assert_eq!(enc.bytes, H2_PDATA.len() as u64, "encrypt slen-exact bytes");
    assert_eq!((enc.ok, enc.errors, enc.queued), (1, 0, 0));
    assert_eq!(dec.calls, 1, "exactly one akcipher decrypt observed");
    assert_eq!(dec.bytes, ct_len, "decrypt dlen-exact bytes");
    assert_eq!((dec.ok, dec.errors, dec.queued), (1, 0, 0));
    // No other akcipher rows anywhere (no async twin, no error twin).
    let total: u64 = rows
        .iter()
        .filter(|r| r.fam == KFAM_AKCIPHER)
        .map(|r| r.val.calls)
        .sum();
    assert_eq!(total, 2, "akcipher family carries exactly the 2 oracle ops");
}

/// Issue-5 verify control (task-D-report command 3): `keyctl
/// pkey_sign` + `keyctl pkey_verify` (both rc 0). Success-via-decrypt
/// dispatch observes exactly one FURTHER `(akcipher,decrypt,ok)` row
/// across the verify leg; a 0-row verify proves async-path dispatch
/// and reports DARK (the documented shape), never clean — but only
/// when the live-sensor positive control passes (the rc-0 sign leg
/// observed rows, so the sensor was alive; H-fix m-1). Anything else
/// (extra rows, wrong-alg rows) contradicts the dispatch model and
/// fails.
#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn issue5_akcipher_verify_via_decrypt() {
    const TEST: &str = "issue5_akcipher_verify_via_decrypt";
    let _guard = h2_suite_guard();
    const PREREQ: &str = "keyutils-working-pkey";
    let Some(sensor) = h2_bringup(TEST, &["crypto_akcipher_sync_decrypt"]) else {
        return;
    };
    let Some(km) = h2_keymat(TEST, PREREQ) else {
        return;
    };
    // m-1 liveness baseline: snapshot BEFORE the sign leg so the
    // DARK arm below can prove the sensor was alive (sign-leg rows
    // observed) rather than blind.
    let pre_sign = dump_kagg_rows(&sensor);
    // $1 private blob, $2 pdata, $3 scratch dir.
    let sign = "P=$(keyctl padd asymmetric kp @s < \"$1\") || exit 14; \
         keyctl pkey_sign \"$P\" 0 \"$2\" enc=pkcs1 > \"$3/sig.bin\" || exit 17";
    let sargs = [km.priv_der.clone(), km.pdata.clone(), km.dir.clone()];
    let Some(_) = h2_keyctl_session(TEST, PREREQ, sign, &sargs) else {
        return;
    };
    let sig_len = std::fs::metadata(km.dir.join("sig.bin"))
        .expect("sig written")
        .len();
    assert!(
        sig_len >= 128,
        "RSA signature must be non-trivial: {sig_len}B"
    );
    let before = dump_kagg_rows(&sensor);
    let before_dec = sum_rows(&before, KFAM_AKCIPHER, KOP_DEC, KRES_OK, "pkcs1pad(rsa)").calls;
    let verify = "P=$(keyctl padd asymmetric kp @s < \"$1\") || exit 14; \
         keyctl pkey_verify \"$P\" 0 \"$2\" \"$3/sig.bin\" enc=pkcs1 || exit 18";
    let Some(_) = h2_keyctl_session(TEST, PREREQ, verify, &sargs) else {
        return;
    };
    println!("ORACLE: 1 keyctl pkey_sign rc 0 + 1 keyctl pkey_verify rc 0");
    let after = dump_kagg_rows(&sensor);
    let delta =
        sum_rows(&after, KFAM_AKCIPHER, KOP_DEC, KRES_OK, "pkcs1pad(rsa)").calls - before_dec;
    // Wrong-alg / wrong-class decrypt rows across the verify leg
    // contradict the model (verify dispatches nowhere else).
    let mut foreign = 0u64;
    for row in &after {
        if row.fam != KFAM_AKCIPHER || row.op != KOP_DEC {
            continue;
        }
        let prev: u64 = before
            .iter()
            .filter(|r| r.fam == row.fam && r.op == row.op && r.res == row.res && r.alg == row.alg)
            .map(|r| r.val.calls)
            .sum();
        if !(row.res == KRES_OK && row.alg == "pkcs1pad(rsa)") {
            foreign += row.val.calls.saturating_sub(prev);
        }
    }
    println!("OBSERVED: decrypt-ok delta={delta} across verify, foreign decrypt rows={foreign}");
    assert_eq!(
        foreign, 0,
        "verify dispatches only via pkcs1pad(rsa) decrypt-ok"
    );
    if delta == 0 {
        // Live-sensor positive control (H-fix m-1,
        // malfunction-as-success class): the sign leg ran rc 0 under
        // this sensor — if it observed nothing either, the sensor may
        // be blind and a 0-row verify proves nothing, so fail with a
        // typed reason instead of DARK-passing.
        let sign_rows = calls_delta_where(&pre_sign, &before, |row| {
            row.fam == KFAM_AKCIPHER
                && (row.op == KOP_ENC || row.op == KOP_DEC)
                && row.res == KRES_OK
                && row.alg == "pkcs1pad(rsa)"
        });
        println!("OBSERVED: sign-leg pkcs1pad(rsa) rows={sign_rows} (sensor-liveness control)");
        assert!(
            sign_rows > 0,
            "SENSOR-LIVENESS-UNPROVEN: 0 rows across rc-0 sign AND rc-0 verify \
             (blind sensor indistinguishable from async dispatch)"
        );
        println!(
            "DARK: akcipher-verify async-path dispatch (0 rows across a rc-0 verify; verify-via-decrypt unobserved on this kernel)"
        );
    } else {
        assert_eq!(
            delta, 1,
            "verify-via-decrypt observes exactly one further decrypt-ok row"
        );
    }
}

/// Issue-5 owner `pcspkr` module case (task-D-report command 4):
/// `insmod $KRYPROBE_PCSPKR_KO verify=1`, sleep 2, `rmmod pcspkr`.
/// The module's dmesg-reported verify count must equal the observed
/// `(akcipher,decrypt,*)` row delta; mismatch is a dark-path finding
/// (FAIL — product and oracle must agree). Refuses to touch a
/// foreign `pcspkr` module and removes only what it loaded.
#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn issue5_pcspkr_module_case() {
    const TEST: &str = "issue5_pcspkr_module_case";
    let _guard = h2_suite_guard();
    const PREREQ: &str = "owner-pcspkr-module";
    let ko = match std::env::var("KRYPROBE_PCSPKR_KO") {
        Ok(path) if std::fs::metadata(&path).is_ok() => path,
        _ => {
            println!("h2 oracle: KRYPROBE_PCSPKR_KO unset or unreadable (owner-supplied object)");
            print_env_gate_skip(TEST, PREREQ);
            return;
        }
    };
    let marker = std::env::var("KRYPROBE_PCSPKR_MARKER").unwrap_or_else(|_| "pcspkr".to_owned());
    let alg_filter = std::env::var("KRYPROBE_PCSPKR_ALG").ok();
    // Refuse to touch a foreign module (the in-tree PC-speaker
    // driver shares the name — removing it would be machine
    // mutation beyond the test's mandate).
    let modules = std::fs::read_to_string("/proc/modules").unwrap_or_default();
    if modules.lines().any(|line| line.starts_with("pcspkr ")) {
        println!("SKIP: {TEST}: pcspkr already loaded (foreign module?) — refusing insmod/rmmod");
        return;
    }
    let Some(sensor) = h2_bringup(TEST, &["crypto_akcipher_sync_decrypt"]) else {
        return;
    };
    let dmesg = || -> Option<String> {
        let out = std::process::Command::new("dmesg").output().ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let Some(before_msg) = dmesg() else {
        println!("SKIP: {TEST}: dmesg unreadable (needs CAP_SYSLOG)");
        return;
    };
    let rows_before = dump_kagg_rows(&sensor);
    let insmod = std::process::Command::new("insmod")
        .arg(&ko)
        .arg("verify=1")
        .output();
    let loaded = match insmod {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            println!(
                "SKIP: {TEST}: insmod failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            return;
        }
        Err(err) => {
            println!("SKIP: {TEST}: cannot run insmod: {err:?}");
            return;
        }
    };
    assert!(loaded);
    std::thread::sleep(std::time::Duration::from_secs(2));
    // Best-effort removal of exactly what we loaded (failure is
    // loud — a leaked test module must never pass silently).
    let rmmod = std::process::Command::new("rmmod").arg("pcspkr").output();
    match rmmod {
        Ok(out) if out.status.success() => {}
        Ok(out) => panic!(
            "h2 oracle: rmmod pcspkr failed (module LEAKED, remove by hand): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(err) => panic!("h2 oracle: cannot run rmmod (module LEAKED): {err:?}"),
    }
    let Some(after_msg) = dmesg() else {
        println!("SKIP: {TEST}: dmesg unreadable after the run");
        return;
    };
    // Module-reported count: multiset-added marker lines (only
    // additions count — ring wrap may drop old lines, never adds).
    let module_count = multiset_added_lines(&before_msg, &after_msg, &marker);
    let rows_after = dump_kagg_rows(&sensor);
    let mut delta = 0u64;
    let mut breakdown = Vec::new();
    for row in &rows_after {
        if row.fam != KFAM_AKCIPHER || row.op != KOP_DEC {
            continue;
        }
        if let Some(want) = &alg_filter
            && &row.alg != want
        {
            continue;
        }
        let prev: u64 = rows_before
            .iter()
            .filter(|r| r.fam == row.fam && r.op == row.op && r.res == row.res && r.alg == row.alg)
            .map(|r| r.val.calls)
            .sum();
        let leg = row.val.calls.saturating_sub(prev);
        breakdown.push(format!("{} res={} +{leg}", row.alg, row.res));
        delta += leg;
    }
    println!("ORACLE: module dmesg marker lines added={module_count} (marker={marker:?})");
    println!(
        "OBSERVED: akcipher-decrypt call delta={delta} [{}]",
        breakdown.join(", ")
    );
    assert!(
        module_count >= 1,
        "control vacuous: the module reported 0 verifies (marker={marker:?})"
    );
    if module_count != delta {
        println!(
            "DARK: pcspkr module-case mismatch (module={module_count} vs observed={delta}) — dark-path finding"
        );
    }
    assert_eq!(
        module_count, delta,
        "module-reported verify count must equal the observed decrypt delta"
    );
}

/// Issue-5 RNG reset live positive control (task-D-report command
/// 5): exactly N=50 `ALG_SET_KEY` reseeds with distinct 32B seeds +
/// M=50 16B generates on `rng/stdrng` (the unprivileged AF_ALG
/// driver; KryProbe observes). Expects exactly 50 `(rng,reset,ok)`
/// rows, `bytes` = 50×32, zero `(rng,*,queued)` rows, and zero rows
/// attributable to the M generates (inline path, unobservable by
/// design). Then the seed-canary: one reseed with a `KPROBE-CANARY`
/// seed (proving traversal via the +1 row) and a zero-occurrence
/// byte-scan of all dumps.
#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn issue5_rng_reset_live() {
    const TEST: &str = "issue5_rng_reset_live";
    let _guard = h2_suite_guard();
    const PREREQ: &str = "afalg-rng-std";
    const N: u64 = 50;
    const M: u64 = 50;
    let Some(sensor) = h2_bringup(TEST, &["crypto_rng_reset"]) else {
        return;
    };
    let tfm = match h2_alg_bind("rng", "stdrng") {
        Ok(tfm) => tfm,
        Err((stage, errno)) => {
            println!("h2 oracle: AF_ALG rng/stdrng unavailable ({stage} errno={errno})");
            print_env_gate_skip(TEST, PREREQ);
            return;
        }
    };
    // AF_ALG order: reseed (ALG_SET_KEY on the tfm) BEFORE the
    // first accept — setkey on a tfm with an accepted op socket
    // draws EBUSY (proven: accept-then-setkey errno=16,
    // setkey-then-accept rc 0 on rng/stdrng).
    let mut reseeds = 0u64;
    for i in 0u64..N {
        let mut seed = [0xA5u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        match h2_rng_reseed(&tfm, &seed) {
            Ok(()) => reseeds += 1,
            Err(errno) => panic!("h2 oracle: reseed {i} failed errno={errno} (broken control)"),
        }
    }
    let op = match h2_op_socket(&tfm) {
        Ok(op) => op,
        Err((stage, errno)) => {
            println!("h2 oracle: rng accept failed ({stage} errno={errno})");
            print_env_gate_skip(TEST, PREREQ);
            return;
        }
    };
    let mut generates = 0u64;
    for _ in 0..M {
        let mut out = [0u8; 16];
        match h2_read_exact(&op, &mut out, "rng generate") {
            Ok(()) => generates += 1,
            Err((stage, errno)) => panic!("h2 oracle: generate failed ({stage} errno={errno})"),
        }
    }
    println!(
        "ORACLE: {reseeds} reseeds rc 0 (distinct 32B seeds) + {generates} 16B generates rc 0"
    );
    assert_eq!((reseeds, generates), (N, M));
    let rows = dump_kagg_rows(&sensor);
    let reset = sum_rows(&rows, KFAM_RNG, KOP_RESET, KRES_OK, "stdrng");
    let rng_calls: u64 = rows
        .iter()
        .filter(|r| r.fam == KFAM_RNG)
        .map(|r| r.val.calls)
        .sum();
    let rng_queued: u64 = rows
        .iter()
        .filter(|r| r.fam == KFAM_RNG)
        .map(|r| r.val.queued)
        .sum();
    let rng_errors: u64 = rows
        .iter()
        .filter(|r| r.fam == KFAM_RNG)
        .map(|r| r.val.errors)
        .sum();
    println!(
        "OBSERVED: (rng,reset,ok) calls={} bytes={} ok={}, family calls={rng_calls} queued={rng_queued} errors={rng_errors}",
        reset.calls, reset.bytes, reset.ok
    );
    for row in rows.iter().filter(|r| r.fam == KFAM_RNG) {
        println!(
            "ROW: rng op={} res={} alg={} calls={} bytes={}",
            row.op, row.res, row.alg, row.val.calls, row.val.bytes
        );
    }
    assert_eq!(reset.calls, N, "exactly N reset rows");
    assert_eq!(reset.bytes, N * 32, "slen-exact reset bytes");
    assert_eq!(reset.ok, N, "all resets ok");
    assert_eq!(rng_queued, 0, "zero (rng,*,queued) rows");
    assert_eq!(rng_errors, 0, "zero rng errors");
    assert_eq!(rng_calls, N, "zero rows attributable to the M generates");
    // Seed-canary: one reseed with a NEEDLE seed, then a
    // zero-occurrence scan of every dump (extends `canary_kcrypto`).
    // Drop the op socket first: setkey on a tfm with a live op
    // draws EBUSY (same order rule as the main reseed loop).
    drop(op);
    let mut cseeds = [0u8; 32];
    cseeds[..NEEDLE.len()].copy_from_slice(NEEDLE);
    cseeds[NEEDLE.len()..].fill(b'S');
    h2_rng_reseed(&tfm, &cseeds).expect("canary reseed must traverse");
    let rows2 = dump_kagg_rows(&sensor);
    let total2: u64 = rows2
        .iter()
        .filter(|r| r.fam == KFAM_RNG)
        .map(|r| r.val.calls)
        .sum();
    assert_eq!(
        total2,
        N + 1,
        "canary reseed traversed the hook (anti-vacuity)"
    );
    let hay = dump_all_bytes(&sensor);
    assert!(
        !hay.is_empty(),
        "haystack must be non-empty (dumps actually read)"
    );
    assert!(
        !contains_bytes(&hay, NEEDLE),
        "canary RNG seed leaked into dumps ({} bytes scanned)",
        hay.len()
    );
}

/// Issue-5 live resurvey: re-verify every documented-infeasible
/// route against LIVE BTF (KPP ops, RNG generate, akcipher async +
/// verify absence) and every hooked route's symbol presence. Prints
/// the typed coverage verdict per route — never silent. Any drift
/// (an absent FUNC appears, a hooked symbol vanishes) contradicts
/// the survey and fails.
#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn issue5_infeasible_routes_resurvey_live() {
    const TEST: &str = "issue5_infeasible_routes_resurvey_live";
    if !btf_available() {
        println!("SKIP: {TEST} requires /sys/kernel/btf/vmlinux");
        return;
    }
    let mut absent = Vec::new();
    let mut hooked = Vec::new();
    for verdict in ISSUE5_COVERAGE {
        match verdict {
            OpCoverageVerdict::Infeasible(route) => absent.extend(route.absent_funcs.iter()),
            OpCoverageVerdict::Hooked(route) => hooked.push(route.symbol),
        }
    }
    let presence = resolve_func_presence(&absent).expect("presence reads live BTF");
    for func in &absent {
        assert_eq!(
            presence.get(*func),
            Some(&false),
            "infeasible {func} gained a BTF FUNC on live BTF (survey drift — re-run the Issue-5 hook bar)"
        );
    }
    let hooked_presence = resolve_func_presence(&hooked).expect("presence reads live BTF");
    for func in &hooked {
        assert_eq!(
            hooked_presence.get(*func),
            Some(&true),
            "hooked {func} vanished from live BTF (survey drift — the hook cannot attach)"
        );
    }
    for verdict in ISSUE5_COVERAGE {
        match verdict {
            OpCoverageVerdict::Hooked(route) => {
                println!(
                    "COVERAGE: {} => HOOKED (symbol={} program={} family={} op={}) [{}]",
                    route.symbol,
                    route.symbol,
                    route.program,
                    route.family,
                    route.op,
                    route.doc_anchor
                );
            }
            OpCoverageVerdict::Infeasible(route) => {
                let reason = match &route.reason {
                    InfeasibleReason::NoOutOfLineBoundary { detail } => {
                        format!("NoOutOfLineBoundary: {detail}")
                    }
                    InfeasibleReason::ProviderOnlyDispatch { detail } => {
                        format!("ProviderOnlyDispatch: {detail}")
                    }
                };
                println!(
                    "COVERAGE: {} => INFEASIBLE ({reason}) covered_via={:?} [{}]",
                    route.op, route.covered_via, route.doc_anchor
                );
            }
        }
    }
    println!(
        "Unsupported Issue-5 routes produce typed coverage verdicts + documentation, never silent absence."
    );
}

/// 32B AAD marker (NEEDLE-prefixed associated data for the gap-4b
/// AAD leg — the kernel AEAD path must traverse it, the dumps must
/// never contain it).
const H2_CANARY_AAD: &[u8; 32] = b"KPROBE-CANARY-AD-BUFFER-01234567";

/// Canary gap 4b (aggregate side): live-traversal legs for AAD,
/// digest, signature, and RNG-output markers. The base
/// `canary_kcrypto` pins key/IV/plaintext/tag; these four
/// never-list classes (kp2 §9) get their own plant+capture+scan
/// legs here with per-marker positive controls (each marker provably
/// traversed the kernel path under observation) and per-marker
/// zero-occurrence scans of every dump.
#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn canary_kcrypto_extended_markers() {
    const TEST: &str = "canary_kcrypto_extended_markers";
    const AEAD_PREREQ: &str = "afalg-aead-gcm";
    const HASH_PREREQ: &str = "afalg-hash-sha256";
    let _guard = h2_suite_guard();
    assert!(
        H2_CANARY_AAD.starts_with(NEEDLE),
        "AAD marker must start with the needle"
    );
    if !lane_ready(TEST) {
        return;
    }
    let bytes = kcrypto_bytes();
    let Some(sensor) = bringup_or_skip(TEST, &bytes) else {
        return;
    };
    let coverage = resolve_hook_coverage().expect("coverage reads BTF");
    // AAD leg needs AEAD encrypt+decrypt observed (mirror the base
    // canary's gate); digest leg needs any digest-path hook.
    let aead_usable = ["crypto_aead_encrypt", "crypto_aead_decrypt"]
        .iter()
        .all(|symbol| coverage.core.ids.contains_key(*symbol) && symbol_attached(&sensor, symbol))
        && alg_fixture::aead_alg_available("gcm(aes)");
    if !aead_usable {
        println!("h2 AAD leg: AEAD hooks unusable or gcm(aes) unavailable");
        print_env_gate_skip(TEST, AEAD_PREREQ);
        return;
    }
    let hash_usable = [
        "crypto_ahash_digest",
        "crypto_shash_digest",
        "crypto_shash_finup",
    ]
    .iter()
    .any(|symbol| coverage.core.ids.contains_key(*symbol) && symbol_attached(&sensor, symbol));
    if !hash_usable {
        println!("h2 digest leg: no digest-path hook usable");
        print_env_gate_skip(TEST, HASH_PREREQ);
        return;
    }
    // m-2 pre-leg snapshot: the positive controls below assert
    // pre/post DELTAS, so pre-existing ambient rows cancel.
    let rows_pre = dump_kagg_rows(&sensor);
    // --- AAD leg: gcm(aes) with NEEDLE-prefixed associated data.
    let tfm = match h2_alg_bind("aead", "gcm(aes)") {
        Ok(tfm) => tfm,
        Err((stage, errno)) => {
            println!("h2 AAD leg: AEAD bind failed ({stage} errno={errno})");
            print_env_gate_skip(TEST, AEAD_PREREQ);
            return;
        }
    };
    // SAFETY: `CANARY_KEY` outlives the call.
    let keyed = unsafe {
        libc::setsockopt(
            tfm.0,
            libc::SOL_ALG,
            H2_ALG_SET_KEY,
            alg_fixture::CANARY_KEY.as_ptr().cast::<libc::c_void>(),
            alg_fixture::CANARY_KEY.len() as libc::socklen_t,
        )
    };
    if keyed != 0 {
        println!("h2 AAD leg: AEAD setkey failed errno={}", h2_errno());
        print_env_gate_skip(TEST, AEAD_PREREQ);
        return;
    }
    // Authsize 16 via the kernel quirk (null value, optlen carries it).
    // SAFETY: null value, length-only.
    let authed = unsafe {
        libc::setsockopt(
            tfm.0,
            libc::SOL_ALG,
            H2_ALG_SET_AEAD_AUTHSIZE,
            std::ptr::null(),
            16,
        )
    };
    if authed != 0 {
        println!("h2 AAD leg: AEAD authsize failed errno={}", h2_errno());
        print_env_gate_skip(TEST, AEAD_PREREQ);
        return;
    }
    let op = match h2_op_socket(&tfm) {
        Ok(op) => op,
        Err((stage, errno)) => {
            println!("h2 AAD leg: AEAD accept failed ({stage} errno={errno})");
            print_env_gate_skip(TEST, AEAD_PREREQ);
            return;
        }
    };
    let assoclen: u32 = H2_CANARY_AAD.len() as u32;
    // SAFETY: `assoclen` outlives the call.
    let aclen = unsafe {
        libc::setsockopt(
            op.0,
            libc::SOL_ALG,
            H2_ALG_SET_AEAD_ASSOCLEN,
            (&assoclen as *const u32).cast::<libc::c_void>(),
            4,
        )
    };
    if aclen != 0 {
        // EOPNOTSUPP here (RHEL 6.12 FIPS: ASSOCLEN refused on both
        // op and tfm fds) means nonzero-AAD AF_ALG traffic is
        // unavailable — the AAD leg is inapplicable, skip loud.
        println!("h2 AAD leg: AEAD assoclen failed errno={}", h2_errno());
        print_env_gate_skip(TEST, AEAD_PREREQ);
        return;
    }
    let mut iv12 = [0u8; 12];
    iv12.copy_from_slice(&alg_fixture::CANARY_IV[..12]);
    for i in 0..5u32 {
        // Encrypt: output is assoc echo || ct || tag (32+32+16).
        let enc = match h2_aead_op(&op, true, &iv12, H2_CANARY_AAD, alg_fixture::CANARY_PT, 80) {
            Ok(enc) => enc,
            Err((stage, errno)) => panic!("h2 AAD leg: encrypt {i} failed ({stage} errno={errno})"),
        };
        assert_eq!(
            &enc[..32],
            H2_CANARY_AAD,
            "AAD must traverse (assoc echo proves it)"
        );
        // Decrypt takes the encrypt block back (assoc inside).
        let dec = match h2_aead_op(&op, false, &iv12, &enc[..32], &enc[32..], 64) {
            Ok(dec) => dec,
            Err((stage, errno)) => panic!("h2 AAD leg: decrypt {i} failed ({stage} errno={errno})"),
        };
        assert_eq!(&dec[..32], H2_CANARY_AAD, "decrypt assoc echo");
        assert_eq!(&dec[32..], alg_fixture::CANARY_PT, "decrypt roundtrips");
    }
    // --- Digest leg: sha256 over NEEDLE plaintext, keep the digests.
    let htfm = match h2_alg_bind("hash", "sha256") {
        Ok(htfm) => htfm,
        Err((stage, errno)) => {
            println!("h2 digest leg: hash bind failed ({stage} errno={errno})");
            print_env_gate_skip(TEST, HASH_PREREQ);
            return;
        }
    };
    let hop = match h2_op_socket(&htfm) {
        Ok(hop) => hop,
        Err((stage, errno)) => {
            println!("h2 digest leg: hash accept failed ({stage} errno={errno})");
            print_env_gate_skip(TEST, HASH_PREREQ);
            return;
        }
    };
    let mut digest = Vec::new();
    for i in 0..5u32 {
        match h2_hash_once(&hop, alg_fixture::CANARY_PT, 32) {
            Ok(d) => {
                assert_eq!(d.len(), 32, "sha256 digest width");
                if digest.is_empty() {
                    digest = d;
                } else {
                    assert_eq!(digest, d, "same input hashes identically");
                }
            }
            Err((stage, errno)) => panic!("h2 digest leg: hash {i} failed ({stage} errno={errno})"),
        }
    }
    // m-2 post-leg snapshot: closes the AEAD+digest observation
    // window (signature/RNG legs run unobserved by design).
    let rows_post = dump_kagg_rows(&sensor);
    // --- Signature leg: RSA pkey_sign, keep the signature bytes (the
    // sign path itself is unhooked — the SCAN is this leg).
    let sig = {
        const SIG_PREREQ: &str = "keyutils-working-pkey";
        let Some(km) = h2_keymat(TEST, SIG_PREREQ) else {
            return;
        };
        let sign = "P=$(keyctl padd asymmetric kp @s < \"$1\") || exit 14; \
             keyctl pkey_sign \"$P\" 0 \"$2\" enc=pkcs1 > \"$3/sig.bin\" || exit 17";
        let sargs = [km.priv_der.clone(), km.pdata.clone(), km.dir.clone()];
        let Some(_) = h2_keyctl_session(TEST, SIG_PREREQ, sign, &sargs) else {
            return;
        };
        let sig = std::fs::read(km.dir.join("sig.bin")).expect("sig written");
        assert!(
            sig.len() >= 128,
            "RSA signature must be non-trivial: {}B",
            sig.len()
        );
        sig
    };
    // --- RNG-output leg: raw generator bytes (the generate path is
    // unobservable by design — the SCAN is this leg).
    let rngout = {
        const RNG_PREREQ: &str = "afalg-rng-std";
        let rtfm = match h2_alg_bind("rng", "stdrng") {
            Ok(rtfm) => rtfm,
            Err((stage, errno)) => {
                println!(
                    "h2 RNG-output leg: AF_ALG rng/stdrng unavailable ({stage} errno={errno})"
                );
                print_env_gate_skip(TEST, RNG_PREREQ);
                return;
            }
        };
        let rop = match h2_op_socket(&rtfm) {
            Ok(rop) => rop,
            Err((stage, errno)) => {
                println!("h2 RNG-output leg: rng accept failed ({stage} errno={errno})");
                print_env_gate_skip(TEST, RNG_PREREQ);
                return;
            }
        };
        let mut rngout = [0u8; 32];
        match h2_read_exact(&rop, &mut rngout, "rng output") {
            Ok(()) => rngout.to_vec(),
            Err((stage, errno)) => panic!("h2 RNG-output leg failed ({stage} errno={errno})"),
        }
    };
    // --- Positive controls: the sensor SAW the AEAD + digest legs
    // (an unconfigured sensor would pass the scan trivially).
    // Pre/post deltas bound to the oracle op counts (H-fix m-2,
    // ambient-satisfies-count class): pre-existing ambient rows
    // cancel, so foreign rows satisfy nothing with zero oracle ops
    // observed. Lower bounds — ambient rows inside the window can
    // only add: the oracle ran 5 encrypts + 5 decrypts + 5 digests,
    // all rc 0.
    let enc_delta = calls_delta_where(&rows_pre, &rows_post, |r| {
        r.fam == KFAM_AEAD && r.op == KOP_ENC && r.alg == "gcm(aes)"
    });
    let dec_delta = calls_delta_where(&rows_pre, &rows_post, |r| {
        r.fam == KFAM_AEAD && r.op == KOP_DEC && r.alg == "gcm(aes)"
    });
    let hash_delta = calls_delta_where(&rows_pre, &rows_post, |r| {
        (r.fam == KFAM_AHASH || r.fam == KFAM_SHASH) && r.alg == "sha256"
    });
    println!(
        "OBSERVED: AAD-leg gcm(aes) enc delta={enc_delta} dec delta={dec_delta}, digest-leg sha256 delta={hash_delta}"
    );
    assert!(
        enc_delta >= 5,
        "AAD-leg encrypt ops observed: {enc_delta} (oracle ran 5)"
    );
    assert!(
        dec_delta >= 5,
        "AAD-leg decrypt ops observed: {dec_delta} (oracle ran 5)"
    );
    assert!(
        hash_delta >= 5,
        "digest-leg hash ops observed: {hash_delta} (oracle ran 5)"
    );
    for row in rows_post.iter().filter(|r| {
        (r.fam == KFAM_AEAD && r.alg == "gcm(aes)")
            || ((r.fam == KFAM_AHASH || r.fam == KFAM_SHASH) && r.alg == "sha256")
    }) {
        println!(
            "ROW: fam={} op={} res={} alg={} calls={}",
            row.fam, row.op, row.res, row.alg, row.val.calls
        );
    }
    println!("ORACLE: 5 AAD roundtrips + 5 sha256 digests + 1 RSA sign + 1 RNG read, all rc 0");
    // --- Per-marker zero-occurrence scans (lengths in the message;
    // digest/signature/RNG-output are pseudorandom — collisions ≈ 0).
    let hay = dump_all_bytes(&sensor);
    assert!(
        !hay.is_empty(),
        "haystack must be non-empty (dumps actually read)"
    );
    assert!(
        !contains_bytes(&hay, NEEDLE),
        "NEEDLE (key/IV/PT/AAD inputs) leaked into dumps ({} bytes scanned)",
        hay.len()
    );
    assert!(
        !contains_bytes(&hay, H2_CANARY_AAD),
        "AAD marker (32B) leaked into dumps ({} bytes scanned)",
        hay.len()
    );
    assert!(
        !contains_bytes(&hay, &digest),
        "digest marker ({}B) leaked into dumps ({} bytes scanned)",
        digest.len(),
        hay.len()
    );
    assert!(
        !contains_bytes(&hay, &sig),
        "signature marker ({}B) leaked into dumps ({} bytes scanned)",
        sig.len(),
        hay.len()
    );
    assert!(
        !contains_bytes(&hay, &rngout),
        "RNG-output marker ({}B) leaked into dumps ({} bytes scanned)",
        rngout.len(),
        hay.len()
    );
}
