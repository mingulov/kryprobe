// SPDX-License-Identifier: GPL-3.0-or-later
//! K1 Task 3: configured-entry proof + secret-canary tripwire.
//!
//! `kconfig_bytes_match_live_resolver` is the unprivileged half of
//! brief Step 1 (resolve + KCFG bytes equal the 9 resolved offsets +
//! pad per C2 plus the K5 attribution tail, from live BTF).
//! `configured_entry_writes_kcfg_from_
//! resolver` is the privileged half: `load_kcrypto_configured` writes
//! the 124B KCFG row the live resolver dictates, attaches each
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
//! is missing (`kcrypto_agg` idiom). No suite mutex: neither test
//! asserts totals, and the canary matches rows by identity, so the two
//! sensors cannot race each other's assertions.

use kryprobe_abi::kcrypto_agg::{
    KConfig, KFAM_AEAD, KFAM_SK, KOP_DEC, KOP_ENC, KRES_OK, VAgg, VKeyLen, fold_vagg,
    kagg_from_bytes, vagg_from_bytes,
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
use kryprobe_privilege::op_coverage::{ISSUE5_COVERAGE, OpCoverageVerdict};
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
    match load_kcrypto_configured(bytes, None) {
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
    // SAFETY: KCFG wire is exactly `size_of::<KConfig>()` (124B:
    // BPF `size_of::<KConfig>() == 124` static assert + loader
    // `KCRYPTO_MAPS` KCFG `value_size` 124 + host `to_bytes` `[u8; 124]`;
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
        // SAFETY: KCTX key is KCtxKey, exactly 32B.
        let next = unsafe {
            map_get_next_key(
                &sensor.loaded.maps.ctx,
                key.as_deref(),
                32,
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
            // SAFETY: KKEYLEN value is VKeyLen, exactly 32B.
            &unsafe {
                map_lookup_bytes(
                    &sensor.loaded.maps.keylen,
                    &k,
                    std::mem::size_of::<VKeyLen>(),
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
        124,
        "KCFG wire is 124B (C2 + shash_base + akcipher_base + K5 tail + ctx-v1 tail + F5 tail + R4-M1 bounds + type_tfmsize_off + v0.5.0 P2/P3 words)"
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
/// buffer from `size_of::<KConfig>()`, which must equal the 124B wire
/// (BPF `size_of::<KConfig>() == 124` static assert + host `to_bytes`
/// `[u8; 124]`) AND the loader `KCRYPTO_MAPS` KCFG `value_size` the
/// kernel instantiates. Any drift between the type and the manifest
/// fails here, unprivileged, before a short buffer can reach the
/// kernel (the stale literal 76 was an L-SEC-02 heap overwrite that
/// SIGABRTed both privileged bodies on fedora lane 1).
#[test]
fn kcfg_read_size_matches_wire() {
    assert_eq!(
        std::mem::size_of::<KConfig>(),
        124,
        "KCFG wire is 124B (C2 + shash_base + akcipher_base + K5 tail + ctx-v1 tail + F5 tail + R4-M1 bounds + type_tfmsize_off + v0.5.0 P2/P3 words)"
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
    // M1: the 22-prog object carries 9 core mains + 11 route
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
    // 22 = 9 + 11 + 2 — the symbol tables alone sum to 20.
    assert_eq!(
        points.len(),
        22,
        "the matrix is 9 core + 11 route + 2 AEAD twins = 22 programs"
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
    let object_programs: HashSet<&str> = parsed
        .programs
        .iter()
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
    // SAFETY: KCFG wire is exactly `size_of::<KConfig>()` (124B:
    // BPF static assert + loader `KCRYPTO_MAPS` `value_size` 124 + host
    // `to_bytes` `[u8; 124]`; pinned by `kcfg_read_size_matches_wire`).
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
        // SAFETY: KCFG wire is exactly `size_of::<KConfig>()` (124B:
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
