// SPDX-License-Identifier: GPL-3.0-or-later
//! M1 Task 06: per-program lane pins (ADR-0013).
//!
//! The 22 fexit programs own disjoint lanes in the formerly shared
//! per-CPU slots (`KTOT`, `KCTLCOUNT`, `KDROPS`, `KCTX_DROPS`,
//! `KATTRLOSS`, `KQSKIP`), which restores exactness without BPF atomic RMW: the
//! trampoline guard serializes each program against itself per CPU,
//! and distinct programs touch disjoint slots. Ordinals follow BPF
//! declaration order; the BPF twin + `max_entries` expressions are
//! pinned below (twin direction per `kcrypto_agg.rs` module docs:
//! duplication + backstops, since the BPF crate is GPL-2.0-only and
//! cannot link this GPL-3.0 crate).

use kryprobe_abi::kcrypto_agg::{
    KATTRLOSS_SLOTS, KDROPS_SITES_PER_PROG, KDROPS_SLOTS, KPROG_AEADDEC, KPROG_AEADDEC_LEN,
    KPROG_AEADENC, KPROG_AEADENC_LEN, KPROG_AHASH, KPROG_AHASHFINAL, KPROG_AHASHFINUP,
    KPROG_AHASHINIT, KPROG_AHASHUPDATE, KPROG_AKCIPHERDEC, KPROG_AKCIPHERENC, KPROG_ALLOC,
    KPROG_DESTROY, KPROG_FINUP, KPROG_RNGRESET, KPROG_SETKEY_AEAD, KPROG_SETKEY_SK, KPROG_SHASH,
    KPROG_SHASHFINAL, KPROG_SHASHUPDATE, KPROG_SKDEC, KPROG_SKENC, KQSKIP_SLOTS, KTOT_SLOTS,
    N_KPROGS,
};
use kryprobe_abi::kcrypto_ctx::{KCTLCOUNT_SLOTS, KCTX_DROPS_SLOTS};

#[test]
fn program_ordinals_pinned_in_declaration_order() {
    assert_eq!(KPROG_ALLOC, 0);
    assert_eq!(KPROG_DESTROY, 1);
    assert_eq!(KPROG_SKENC, 2);
    assert_eq!(KPROG_SKDEC, 3);
    assert_eq!(KPROG_AEADENC, 4);
    assert_eq!(KPROG_AEADDEC, 5);
    assert_eq!(KPROG_AHASH, 6);
    assert_eq!(KPROG_SHASH, 7);
    assert_eq!(KPROG_FINUP, 8);
    assert_eq!(KPROG_AHASHFINAL, 9);
    assert_eq!(KPROG_AHASHFINUP, 10);
    assert_eq!(KPROG_AHASHINIT, 11);
    assert_eq!(KPROG_SHASHUPDATE, 12);
    assert_eq!(KPROG_SHASHFINAL, 13);
    assert_eq!(KPROG_AHASHUPDATE, 14);
    assert_eq!(KPROG_AKCIPHERENC, 15);
    assert_eq!(KPROG_AKCIPHERDEC, 16);
    assert_eq!(KPROG_SETKEY_SK, 17);
    assert_eq!(KPROG_SETKEY_AEAD, 18);
    assert_eq!(KPROG_AEADENC_LEN, 19);
    assert_eq!(KPROG_AEADDEC_LEN, 20);
    // v0.5.0 Issue 5: the RNG reset fexit owns the next lane.
    assert_eq!(KPROG_RNGRESET, 21);
    assert_eq!(N_KPROGS, 22);
}

#[test]
fn per_program_slot_counts_pinned() {
    assert_eq!(KTOT_SLOTS, N_KPROGS);
    assert_eq!(KCTLCOUNT_SLOTS, N_KPROGS);
    assert_eq!(KCTX_DROPS_SLOTS, N_KPROGS);
    assert_eq!(KATTRLOSS_SLOTS, N_KPROGS);
    assert_eq!(KQSKIP_SLOTS, N_KPROGS);
    assert_eq!(KDROPS_SITES_PER_PROG, 8);
    assert_eq!(KDROPS_SLOTS, N_KPROGS * KDROPS_SITES_PER_PROG);
    assert_eq!(KDROPS_SLOTS, 176);
}

/// BPF twin backstop: the sensor source must declare the same
/// ordinals, count, and `max_entries` expressions (else the twin
/// drifted from this contract).
#[test]
fn bpf_twin_matches_abi_consts() {
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    for (name, val) in [
        ("KPROG_ALLOC", 0),
        ("KPROG_DESTROY", 1),
        ("KPROG_SKENC", 2),
        ("KPROG_SKDEC", 3),
        ("KPROG_AEADENC", 4),
        ("KPROG_AEADDEC", 5),
        ("KPROG_AHASH", 6),
        ("KPROG_SHASH", 7),
        ("KPROG_FINUP", 8),
        ("KPROG_AHASHFINAL", 9),
        ("KPROG_AHASHFINUP", 10),
        ("KPROG_AHASHINIT", 11),
        ("KPROG_SHASHUPDATE", 12),
        ("KPROG_SHASHFINAL", 13),
        ("KPROG_AHASHUPDATE", 14),
        ("KPROG_AKCIPHERENC", 15),
        ("KPROG_AKCIPHERDEC", 16),
        ("KPROG_SETKEY_SK", 17),
        ("KPROG_SETKEY_AEAD", 18),
        ("KPROG_AEADENC_LEN", 19),
        ("KPROG_AEADDEC_LEN", 20),
        ("KPROG_RNGRESET", 21),
        ("N_KPROGS", 22),
    ] {
        let decl = format!("const {name}: u32 = {val};");
        assert!(src.contains(&decl), "BPF twin missing `{decl}`");
    }
    assert!(
        src.contains(
            "static KTOT: PerCpuArray<VAgg> = PerCpuArray::with_max_entries(N_KPROGS, 0);"
        ),
        "KTOT must size by N_KPROGS"
    );
    assert!(
        src.contains(
            "static KCTLCOUNT: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS, 0);"
        ),
        "KCTLCOUNT must size by N_KPROGS"
    );
    assert!(
        src.contains(
            "static KCTX_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS, 0);"
        ),
        "KCTX_DROPS must size by N_KPROGS"
    );
    assert!(
        src.contains(
            "static KATTRLOSS: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS, 0);"
        ),
        "KATTRLOSS must size by N_KPROGS"
    );
    assert!(
        src.contains(
            "static KQSKIP: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS, 0);"
        ),
        "KQSKIP must size by N_KPROGS"
    );
    assert!(
        src.contains(
            "static KDROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(N_KPROGS * 8, 0);"
        ),
        "KDROPS must size by N_KPROGS * 8"
    );
}

/// v0.5.0 P2 twin backstop: the setkey programs and their state map
/// exist in the sensor source (ordinals above size their lanes; the
/// map keys identity hashes to key-length state, never key bytes).
#[test]
fn bpf_twin_carries_setkey_programs_and_keylen_map() {
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    for section in [
        "#[fexit(function = \"crypto_skcipher_setkey\")]",
        "#[fexit(function = \"crypto_aead_setkey\")]",
    ] {
        assert!(src.contains(section), "BPF twin missing `{section}`");
    }
    assert!(
        src.contains("static KKEYLEN: PerCpuHashMap<u64, VKeyLen>"),
        "BPF twin must declare the KKEYLEN identity→key-length map"
    );
    assert!(
        src.contains("const KOP_SETKEY: u8 = 10;"),
        "BPF twin must carry the KOP_SETKEY identity-hash domain tag"
    );
}

/// v0.5.0 P3 twin backstop: the AEAD lengths twins ride their own
/// `_len`-suffixed sections (same-named link sections MERGE — the
/// twin code would land dead after the main leg's exit and trip the
/// loader's reachability gate — so the loader matches each twin
/// section to its main leg's validated entry per-program).
#[test]
fn bpf_twin_carries_aeadlen_programs() {
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    for twin in ["pub fn kcrypto_aeadenc_len", "pub fn kcrypto_aeaddec_len"] {
        assert!(src.contains(twin), "BPF twin missing `{twin}`");
    }
    for section in [
        "#[fexit(function = \"crypto_aead_encrypt_len\")]",
        "#[fexit(function = \"crypto_aead_decrypt_len\")]",
    ] {
        assert_eq!(
            src.matches(section).count(),
            1,
            "BPF twin must own exactly one `{section}`"
        );
    }
    // And the main legs keep their plain sections (no dupes — one
    // section per program, always).
    for section in [
        "#[fexit(function = \"crypto_aead_encrypt\")]",
        "#[fexit(function = \"crypto_aead_decrypt\")]",
    ] {
        assert_eq!(
            src.matches(section).count(),
            1,
            "main leg must own exactly one `{section}`"
        );
    }
}
