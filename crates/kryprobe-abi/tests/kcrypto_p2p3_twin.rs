// SPDX-License-Identifier: GPL-3.0-or-later
//! v0.5.0 P2/P3 twin + privacy backstops (unprivileged).
//!
//! The BPF sensor owns the `KConfig`/`VCtx`/`VKeyLen` originals; the
//! host mirrors in `kryprobe_abi` duplicate them. The layout pins
//! (`kcrypto_layout.rs`, `ctx_layout.rs`) pin the host side; these
//! tests pin the BPF side by source inspection (same
//! `include_str!` discipline as `kprog_lanes.rs`), plus the P2
//! privacy proof: hooks of functions that take a key or data read the
//! scalar length argument and never the buffer.

/// Extract the top-level function body starting at `marker` (the `fn
/// name` line): brace-match from the signature's opening brace to its
/// balance. Panics when the marker or the balance is missing (the
/// sensor moved — the test must move with it, loudly).
fn fn_body<'a>(src: &'a str, marker: &str) -> &'a str {
    let start = src
        .find(marker)
        .unwrap_or_else(|| panic!("BPF twin missing `{marker}`"));
    let open = src[start..]
        .find('{')
        .unwrap_or_else(|| panic!("BPF twin `{marker}` has no body"));
    let mut depth = 0u32;
    let mut end = start + open;
    for (i, byte) in src[start + open..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    end = start + open + i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    assert_eq!(depth, 0, "BPF twin `{marker}` body never balances");
    &src[start..end]
}

#[test]
fn bpf_kconfig_carries_p2p3_tail_in_order() {
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    let body = fn_body(src, "struct KConfig");
    let mut at = 0usize;
    for field in [
        "pub aead_assoclen_off: u32,",
        "pub aead_authsize_off: u32,",
        "pub aead_base_off: u32,",
        "pub sk_base_off: u32,",
        "pub aead_len_ok: u8,",
        "pub setkey_ok: u8,",
        "pub ahash_base_ok: u8,",
        "pub follow_keys: u8,",
        "pub ahash_base_off: u32,",
        "pub alg_flags_off: u32,",
    ] {
        let found = body[at..]
            .find(field)
            .unwrap_or_else(|| panic!("BPF KConfig twin missing `{field}`"));
        at += found + field.len();
    }
    assert!(
        src.contains("const _: () = assert!(size_of::<KConfig>() == 112);"),
        "BPF twin must pin KConfig at 112B"
    );
}

#[test]
fn bpf_vctx_carries_aead_tail_in_order() {
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    let body = fn_body(src, "struct VCtx");
    let mut at = 0usize;
    for field in [
        "pub assoclen_bytes: u64,",
        "pub assoclen_unknown: u64,",
        "pub cryptlen_bytes: u64,",
        "pub cryptlen_unknown: u64,",
        "pub authsize_value: u32,",
        "pub authsize_mixed: u32,",
        "pub authsize_known: u64,",
        "pub authsize_unknown: u64,",
    ] {
        let found = body[at..]
            .find(field)
            .unwrap_or_else(|| panic!("BPF VCtx twin missing `{field}`"));
        at += found + field.len();
    }
    assert!(
        src.contains("const _: () = assert!(size_of::<VCtx>() == 112);"),
        "BPF twin must pin VCtx at 112B"
    );
}

#[test]
fn bpf_vkeylen_mirror_matches_host_layout() {
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    let body = fn_body(src, "struct VKeyLen");
    let mut at = 0usize;
    for field in [
        "pub success_obs: u64,",
        "pub failed_obs: u64,",
        "pub first_len: u32,",
        "pub last_len: u32,",
        "pub mixed: u32,",
        "pub last_status: i32,",
    ] {
        let found = body[at..]
            .find(field)
            .unwrap_or_else(|| panic!("BPF VKeyLen twin missing `{field}`"));
        at += found + field.len();
    }
    assert!(
        src.contains("const _: () = assert!(size_of::<VKeyLen>() == 32);"),
        "BPF twin must pin VKeyLen at 32B"
    );
}

/// The `hook!` entry of `symbol`: name, lane, arguments and body.
fn hook<'a>(src: &'a str, symbol: &str) -> &'a str {
    let at = src
        .find(&format!("\n    \"{symbol}\",\n"))
        .unwrap_or_else(|| panic!("no hook for {symbol}"));
    let end = src[at..].find("\n);\n").expect("hook ends");
    &src[at..at + end]
}

#[test]
fn hooks_with_data_buffers_read_only_the_object_and_the_length() {
    // Argument 1 (and 3) of these functions point to keys, seeds or data. A
    // program gets only what its hook asks for: argument 0, and argument 2,
    // the length. This holds for both forms of a program.
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    for symbol in [
        "crypto_skcipher_setkey",
        "crypto_aead_setkey",
        "crypto_shash_setkey",
        "crypto_ahash_setkey",
        "crypto_rng_reset",
        "crypto_akcipher_sync_encrypt",
        "crypto_akcipher_sync_decrypt",
        "crypto_shash_update",
        "crypto_shash_digest",
        "crypto_shash_finup",
        "crypto_shash_tfm_digest",
    ] {
        let hook = hook(src, symbol);
        assert!(hook.contains("shape(Some(2), "), "{symbol}: {hook}");
    }
    // Nothing else in the sensor reads the arguments, except the programs at
    // the start of a call: the first one. The end of a call reads the result and
    // the address that it returns to.
    let reads = src.matches("context_word(ctx, ").count()
        - src.matches("$start(context_word(ctx, 0))").count()
        - src
            .matches("$start(context_word(ctx, REG_ARGUMENTS[0]))")
            .count();
    let form = ["fn fexit_call(", "fn session_start(", "fn session_end("]
        .map(|name| fn_body(src, name).matches("context_word(ctx, ").count());
    assert_eq!(form, [3, 2, 2]);
    // The library: its stack, return address and result.
    let library = fn_body(src, "fn library_session(");
    let library = library.matches("context_word(ctx, ").count();
    assert_eq!(library, 3);
    assert_eq!(reads, form.iter().sum::<usize>() + library);
}

#[test]
fn hooks_on_the_library_read_only_lengths() {
    // The loader tells the place of three lengths, and of one structure that
    // keeps two of them. Nothing else is asked for.
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    let lengths = fn_body(src, "fn library_lengths");
    let argument = |name: &str| lengths.matches(&format!("argument({name})")).count();
    let asked = [
        "position",
        "function.key_len",
        "function.tag_len",
        "function.key_in",
    ];
    assert_eq!(asked.map(argument), [1; 4]);
    assert_eq!(lengths.matches("argument(").count(), 4);
    assert!(lengths.contains("match function.data_len"));
    for read in ["key_in_offset", "tag_in_offset"] {
        let one = format!("read_u32(structure.wrapping_add(function.{read} as u64))");
        assert_eq!(lengths.matches(&one).count(), 1, "{read}");
    }
    assert_eq!(lengths.matches("read_").count(), 3, "and the pointer to it");
}

#[test]
fn aeadlen_twin_drops_before_capture_when_gate_off() {
    // H-fix I-1 (gate-without-execution-drop class): under p2-only
    // the loader masks `aead_len_ok` to 0, and the P3 twin must stop
    // BEFORE any chase, hash, read, or KCTX-tail write — mirroring
    // the setkey None-arm (`setkey_base_offs`), which is the
    // no-leak control. The skip is counted exactly on the twin's own
    // `KDROPS_CHASE` lane, never silent. Positive controls keep the
    // test honest: the gate call, the counted drop, the early return,
    // and every capture anchor must all be present AND ordered.
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    let gate_fn = fn_body(src, "fn aeadlen_gate_ok");
    assert!(
        gate_fn.contains("aead_len_ok"),
        "aeadlen_gate_ok must consult the aead_len_ok gate word"
    );
    let shared = fn_body(src, "fn aeadlen_observe");
    let gate_call = shared
        .find("aeadlen_gate_ok()")
        .expect("aeadlen_observe must consult the twin gate");
    // Every capture anchor must exist (positive controls) and must
    // sit AFTER the gate call: no chase, hash, read, or tail write
    // runs gate-off.
    for anchor in [
        "call.first",
        "chase_req_tfm",
        "fill_row_key(",
        "read_aead_lens(",
        "update_aead_tail(",
    ] {
        let at = shared
            .find(anchor)
            .unwrap_or_else(|| panic!("aeadlen_observe body lost `{anchor}`"));
        assert!(
            gate_call < at,
            "twin gate must precede `{anchor}` (gate-without-execution-drop)"
        );
    }
    // The gate-off arm counts the skip exactly, then returns: the
    // counted drop precedes the arm's return, both before any anchor.
    let arm = &shared[gate_call..];
    let drop = arm
        .find("drop_inc(prog, KDROPS_CHASE)")
        .expect("gate-off arm must count the skip exactly");
    let ret = arm.find("return 0").expect("gate-off arm must return");
    assert!(
        drop < ret,
        "gate-off arm must count before it returns (never silent)"
    );
    // No-over-fix control: the resolved path still reads cryptlen
    // FIRST (before the assoclen/authsize gate section), exactly as
    // before the fix — p3-only and combined keep the twin running.
    let reader = fn_body(src, "fn read_aead_lens");
    let crypt = reader
        .find("AEAD_CRYPTLEN_VALID")
        .expect("read_aead_lens must still read cryptlen");
    let gate = reader
        .find("aead_len_ok")
        .expect("read_aead_lens must still consult aead_len_ok");
    assert!(
        crypt < gate,
        "resolved path must keep cryptlen-first order (no-over-fix)"
    );
}

#[test]
fn aead_twins_fold_assoclen_and_authsize() {
    // P3 twin proof: the AEAD lengths twins (`kcrypto_aeadenc_len` /
    // `kcrypto_aeaddec_len` — separate 512B frames, since no frame
    // carries the lengths through `observe`, LLVM-proven) recompute
    // the row hash via the shared `fill_row_key` discipline, route
    // their reads through `read_aead_lens` (validity-gated
    // `try_read_u32` per scalar — faults are unknown, never folded
    // zeros), and fold into the live lane. A twin that stopped
    // folding lengths fails here.
    let src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
    for twin in ["crypto_aead_encrypt_len", "crypto_aead_decrypt_len"] {
        assert!(
            hook(src, twin).contains("aeadlen_observe("),
            "{twin} must run the shared twin observation"
        );
    }
    // Both forms of every hook write only inside the fence.
    let forms = fn_body(src, "macro_rules! hook");
    for write in ["$body(fexit_call(ctx, &SHAPE));", "$body(call);"] {
        let fenced = format!("if fence_admit($prog) {{ {write} fence_release($prog); }}");
        let words = forms.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(words.contains(&fenced), "{write} must be fenced");
    }
    let shared = fn_body(src, "fn aeadlen_observe");
    assert!(
        shared.contains("fill_row_key("),
        "aeadlen_observe must recompute kh via the shared key fill"
    );
    assert!(
        shared.contains("read_aead_lens(&mut lens, req, tfm,"),
        "aeadlen_observe must route reads through read_aead_lens"
    );
    assert!(
        shared.contains("ctx_row::<OfApi>(") && shared.contains("update_aead_tail("),
        "aeadlen_observe must fold into the live lane"
    );
    let reader = fn_body(src, "fn read_aead_lens");
    assert!(
        reader.contains("try_read_u32"),
        "read_aead_lens must validity-gate every scalar"
    );
    // The tail words read inline (no tuple — frame budget), gated
    // on `aead_len_ok`.
    for word in [
        "aead_assoclen_off",
        "aead_authsize_off",
        "aead_base_off",
        "aead_len_ok",
    ] {
        assert!(reader.contains(word), "read_aead_lens must use `{word}`");
    }
}
