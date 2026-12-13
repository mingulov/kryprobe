// SPDX-License-Identifier: GPL-3.0-or-later
//! T8: token fdinfo parsing, token plumbing, and the root token smoke lane.
//!
//! [`smoke`] runs the full roundtrip only as root on a token-capable kernel;
//! everywhere else it skips honestly like every other BPF lane. The roundtrip
//! mechanics live in [`kryprobe_privilege::token::run_smoke_roundtrip`]
//! (shared with `kryprobe selftest token-smoke`); this lane only gates.
//!
//! SERIAL LANE (B6): no concurrent BPF loads on the host during [`smoke`] —
//! the extras-only leak comparison tolerates ambient teardown, but a
//! concurrent loader's ids report `Leaked` honestly.

use kryprobe_privilege::token::TokenAxes;
use kryprobe_privilege::token::parse_token_fdinfo;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// fdinfo table (pure; runs everywhere)
// ---------------------------------------------------------------------------

const SAMPLE: &str = "pos:\t0\nflags:\t02000002\nmnt_id:\t17\nino:\t42\n\
    allowed_cmds:\t0x21\nallowed_maps:\t0x8000044\nallowed_progs:\t0x4\n\
    allowed_attachs:\t0x1000000000000\n";

#[test]
fn fdinfo_case() {
    let axes = parse_token_fdinfo(SAMPLE).expect("parse sample");
    assert_eq!(axes, TokenAxes::smoke_expected());
}

#[test]
fn fdinfo_missing_case() {
    for (name, body) in [
        ("empty", ""),
        (
            "no_cmds",
            "allowed_maps:\t0x1\nallowed_progs:\t0x1\nallowed_attachs:\t0x1\n",
        ),
        (
            "no_attachs",
            "allowed_cmds:\t0x1\nallowed_maps:\t0x1\nallowed_progs:\t0x1\n",
        ),
    ] {
        assert!(parse_token_fdinfo(body).is_err(), "{name} must fail");
    }
}

#[test]
fn fdinfo_bad_value_case() {
    let bad = SAMPLE.replace("0x21", "bogus");
    assert!(parse_token_fdinfo(&bad).is_err(), "non-hex must fail");
    assert!(
        parse_token_fdinfo(
            "allowed_cmds:\t0x1\nallowed_maps:\t0x1\n\
         allowed_progs:\t0x1\nallowed_attachs:\t"
        )
        .is_err(),
        "bare key must fail"
    );
}

// ---------------------------------------------------------------------------
// plumbing errors (fail-closed, runs everywhere)
// ---------------------------------------------------------------------------

#[test]
fn bad_fd_plumbing_case() {
    use kryprobe_privilege::token::{TokenError, read_token_axes};
    use std::os::fd::{AsRawFd, BorrowedFd};
    // SAFETY: never dereferenced; read fails before use.
    let bad = unsafe { BorrowedFd::borrow_raw(-7) };
    let err = read_token_axes(bad.as_raw_fd()).unwrap_err();
    assert!(matches!(err, TokenError::BadFd));
}

#[test]
fn mint_denied_unprivileged_case() {
    use kryprobe_privilege::token::{TokenError, mint_smoke_token};
    // SAFETY: idempotent getter.
    if unsafe { libc::geteuid() } == 0 {
        println!("SKIP: unprivileged-mint proof needs euid != 0 (see smoke)");
        return;
    }
    let err = mint_smoke_token().unwrap_err();
    assert!(
        matches!(err, TokenError::Denied { errno, .. } if errno == libc::EPERM || errno == libc::EACCES),
        "unprivileged mint must deny, got {err}"
    );
}

// ---------------------------------------------------------------------------
// spawn + worker gates (runs everywhere; binary-dependent parts skip)
// ---------------------------------------------------------------------------

/// Bad fds never reach exec: as root the mint-ns join fails first
/// (125), before the drop (126) and the image exec (127);
/// unprivileged the group-drop already fails closed (126) — the
/// group-drop must precede the join (`setgroups` is EPERM after
/// `setns`). Either way the parent observes an exit code, never a
/// silent privileged child.
#[test]
#[cfg(target_os = "linux")]
fn spawn_ns_join_fails_closed() {
    use kryprobe_privilege::token::spawn_smoke_worker;
    // SAFETY: idempotent getter.
    let root = unsafe { libc::geteuid() } == 0;
    let code = spawn_smoke_worker(-1, -1, -1, -1).expect("spawn must report");
    assert_eq!(code, if root { 125 } else { 126 }, "join/drop outcome");
}

#[test]
fn worker_direct_without_marker() {
    let exe = worker_path();
    if !exe.is_file() {
        println!("SKIP: token_worker not built (run `cargo xtask test bpf`)");
        return;
    }
    let status = std::process::Command::new(&exe)
        .env_remove("KRYPROBE_SMOKE_WORKER")
        .output()
        .expect("spawn worker")
        .status;
    assert_eq!(status.code(), Some(2), "direct run must exit 2 (usage)");
}

/// In-ns worker path (T18): spawned INTO the mint ns with a
/// token-less socket (peer closed) and a bogus object, the worker
/// must sail past the outer-identity gate (not 3) and the userns
/// stage (not 6) and fail honestly at token receive (5). Root +
/// token-capable kernel (capability-probed, tier-2 I1 — backports
/// run) + fixtures; proven-incapable kernels skip via the absence
/// signal, other mint denials skip via mint `Denied`.
#[test]
fn worker_in_mint_ns_skips_unshare() {
    use kryprobe_privilege::token::{
        TokenError, denial_proves_no_token_support, mint_smoke_token, spawn_smoke_worker,
    };
    // SAFETY: idempotent getter.
    if unsafe { libc::geteuid() } != 0 {
        println!("SKIP: in-ns worker proof needs euid == 0");
        return;
    }
    let exe = worker_path();
    if !exe.is_file() {
        println!("SKIP: token_worker not built (run `cargo xtask test bpf`)");
        return;
    }
    let minted = match mint_smoke_token() {
        Ok(minted) => minted,
        Err(err) if denial_proves_no_token_support(&err) => {
            println!("SKIP: kernel lacks BPF token delegation (confirmed: {err})");
            return;
        }
        Err(TokenError::Denied { errno, .. })
            if [libc::EPERM, libc::EACCES, libc::EOPNOTSUPP].contains(&errno) =>
        {
            println!("SKIP: kernel denied split-flow mint (errno {errno})");
            return;
        }
        Err(err) => panic!("mint failed dishonestly: {err}"),
    };
    // Socket with the peer closed: the worker's token recv fails
    // closed (exit 5) instead of blocking forever.
    let mut pair = [0; 2];
    // SAFETY: valid out-param pair; both ends closed below.
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) },
        0
    );
    // SAFETY: `pair[1]` is open and owned here.
    unsafe {
        libc::close(pair[1]);
    }
    // SAFETY: read-only probe fd, closed below.
    let obj = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
    assert!(obj >= 0, "open /dev/null");
    let exe_cstr =
        std::ffi::CString::new(exe.as_os_str().as_encoded_bytes()).expect("worker path cstr");
    // Stable fd numbers for the child (libc-open: no CLOEXEC, survives exec).
    // SAFETY: read-only image fd, closed below.
    let exe_fd = unsafe { libc::open(exe_cstr.as_ptr(), libc::O_RDONLY) };
    assert!(exe_fd >= 0, "open worker image");
    let code = spawn_smoke_worker(exe_fd, pair[0], obj, minted.ns_fd()).expect("spawn must report");
    // SAFETY: all three fds owned here, closed exactly once.
    unsafe {
        libc::close(exe_fd);
        libc::close(pair[0]);
        libc::close(obj);
    }
    assert_eq!(
        code, 5,
        "in-ns worker must reach the token stage (exit 5), got {code}"
    );
}

#[test]
fn worker_refuses_outer_root() {
    // SAFETY: idempotent getters.
    if unsafe { libc::geteuid() } != 0 {
        println!("SKIP: outer-root proof needs euid == 0");
        return;
    }
    let exe = worker_path();
    if !exe.is_file() {
        println!("SKIP: token_worker not built (run `cargo xtask test bpf`)");
        return;
    }
    let status = std::process::Command::new(&exe)
        .args(["--fd", "9", "--object-fd", "9"])
        .env("KRYPROBE_SMOKE_WORKER", "1")
        .output()
        .expect("spawn worker")
        .status;
    assert_eq!(status.code(), Some(3), "outer root must exit 3");
}

// ---------------------------------------------------------------------------
// root roundtrip smoke (gated; honest skip)
// ---------------------------------------------------------------------------

/// Workspace-relative path of the built spine object (bpf_pipeline idiom).
fn spine_object_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/kryprobe-bpf/spine.bpf.o")
}

/// Debug path of the token_worker fixture binary (spine_fixture idiom).
fn worker_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/token_worker")
}

/// Loud env-gate marker (F-C3): the sudo runner accepts a skip ONLY
/// from an allowlisted body printing this exact line
/// (`scripts/sudo_lane.py::ENV_GATED_BODIES`; prerequisites in
/// `docs/lane-environment.md`). Byte-identical to the helpers in
/// `kryprobe-cli/tests/live_k5.rs` and
/// `kryprobe-privilege/tests/kcrypto_agg.rs` (separate test targets
/// cannot share it — keep the format strings in sync by review).
/// Never silent, never general.
fn print_env_gate_skip(test: &str, prereq: &str) {
    println!("SKIP (env-gated): {test} requires {prereq}; see docs/lane-environment.md");
}

/// R-AC1 refused-mint gate: on a qualifying product refusal runs the
/// matched live oracle and, on agreement, prints the proof (both
/// syscall results + guest profile) plus the exact
/// `token-mint-refused` env-gate marker. True iff the leg is gated
/// (the caller returns a skip); false — oracle disagreement, or any
/// other error — prints nothing and leaves the error for the loud
/// arms below.
fn refused_gate(test: &str, err: &kryprobe_privilege::token::TokenError) -> bool {
    use kryprobe_privilege::token::confirm_mint_refused;
    let Some(refusal) = confirm_mint_refused(err) else {
        return false;
    };
    println!("{refusal}");
    print_env_gate_skip(test, "token-mint-refused");
    true
}

#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn smoke() {
    // SAFETY: idempotent getter.
    if unsafe { libc::geteuid() } != 0 {
        println!("SKIP: token smoke lane requires root (euid != 0)");
        return;
    }
    run_roundtrip("smoke");
}

/// Token-path allowlist denial (X16): an unlisted program id is refused
/// with typed `LoaderError::NotAllowed` before the object bytes parse,
/// so empty bytes plus a real minted token suffice — no BPF load is
/// attempted. Root + token-capable kernel + fixtures; proven-incapable
/// hosts env-gate on the mint absence signal (F-C3, tier-2 I1 — the
/// mint attempt is the capability probe, backports run), refused
/// mints env-gate on live-oracle agreement (R-AC1), other hosts skip
/// via the euid gate or mint `Denied`.
#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn token_path_allowlist_denies_unlisted_object() {
    use kryprobe_core::authority::BpfLoadAuthority;
    use kryprobe_privilege::LocalPrivilegedAuthority;
    use kryprobe_privilege::ProgramId;
    use kryprobe_privilege::bpfloader::LoaderError;
    use kryprobe_privilege::token::{TokenError, denial_proves_no_token_support, mint_smoke_token};
    // SAFETY: idempotent getter.
    if unsafe { libc::geteuid() } != 0 {
        println!("SKIP: token-path allowlist proof needs euid == 0");
        return;
    }
    let minted = match mint_smoke_token() {
        Ok(minted) => minted,
        Err(err) if denial_proves_no_token_support(&err) => {
            println!("token delegation unavailable: kernel lacks BPF token support ({err})");
            print_env_gate_skip(
                "token_path_allowlist_denies_unlisted_object",
                "kernel-6.9-token",
            );
            return;
        }
        // Refused-mint env-gate (R-AC1): product token-create EPERM
        // + agreeing live oracle → proof + marker. Before the plain
        // SKIP arm (which would swallow the refusal); disagreement
        // falls through to it and stays loud.
        Err(err) if refused_gate("token_path_allowlist_denies_unlisted_object", &err) => {
            return;
        }
        Err(TokenError::Denied { errno, .. })
            if [libc::EPERM, libc::EACCES, libc::EOPNOTSUPP].contains(&errno) =>
        {
            println!("SKIP: kernel denied split-flow mint (errno {errno})");
            return;
        }
        Err(err) => panic!("mint failed dishonestly: {err}"),
    };
    let err = match LocalPrivilegedAuthority.load_program_with_token(
        ProgramId::UprobeMultiP11Probe,
        &[],
        minted.handle(),
    ) {
        // `LoadedSpine` is not `Debug`, so no `expect_err` here.
        Ok(_) => panic!("unlisted program id must be denied on the token path"),
        Err(err) => err,
    };
    assert!(
        matches!(err, LoaderError::NotAllowed { id } if id == ProgramId::UprobeMultiP11Probe),
        "token-path denial must be typed NotAllowed, got {err}"
    );
}

/// Refused-mint gate agrees with the live oracle (R-AC1): with the
/// product refusal STIPULATED, the gate decision must match a direct
/// mint's reality. The gate consults the independent raw oracle
/// (tier-2 J1); oracle success — or any non-`token-create`-EPERM
/// oracle outcome — refuses the gate, oracle `token-create` EPERM
/// confirms it. Root-only, mint-only (no fixtures, no BPF loads); on
/// a capable host this exercises the DISAGREEMENT arm (stipulated
/// product EPERM + proven raw-oracle success → no gate), on el9 the
/// agreement arm. Registered lane body (the sudo lane reconciles the
/// full `--ignored --list` inventory exactly) and euid-gated for
/// unprivileged runs.
#[test]
#[ignore = "BPF lane: run with `cargo xtask test bpf`"]
fn refused_gate_matches_live_oracle() {
    use kryprobe_privilege::token::{
        TokenError, confirm_mint_refused, is_token_create_eperm, mint_oracle_token_for_test,
        mint_smoke_token,
    };
    // SAFETY: idempotent getter.
    if unsafe { libc::geteuid() } != 0 {
        println!("SKIP: refused-gate oracle proof needs euid == 0");
        return;
    }
    let stipulated = TokenError::Denied {
        stage: "token-create",
        errno: libc::EPERM,
    };
    match mint_smoke_token() {
        Ok(_) => {
            // Tier-2 F1: prove the RAW oracle minted too. The gate
            // check below alone cannot: `confirm_mint_refused`
            // returns `None` both when the oracle succeeds and when
            // it malfunctions before the mint (fork/protocol failure
            // never reaches `BPF_TOKEN_CREATE`), so a broken oracle
            // would record a silent PASS here. An oracle that
            // malfunctions on a capable host FAILS loudly instead.
            mint_oracle_token_for_test().expect(
                "capable host: raw oracle mint must succeed (oracle malfunction fails loud)",
            );
            assert!(
                confirm_mint_refused(&stipulated).is_none(),
                "oracle success must refuse the gate (disagreement stays loud)"
            );
        }
        Err(err) if is_token_create_eperm(&err) => {
            let refusal = confirm_mint_refused(&stipulated)
                .expect("oracle token-create EPERM must confirm the gate");
            println!("refused-gate oracle agreement:\n{refusal}");
        }
        Err(_) => assert!(
            confirm_mint_refused(&stipulated).is_none(),
            "oracle non-refusal must refuse the gate"
        ),
    }
}

#[cfg(target_os = "linux")]
fn run_roundtrip(test: &str) {
    use kryprobe_privilege::token::{
        TokenError, denial_proves_no_token_support, run_smoke_roundtrip,
    };

    let object = spine_object_path();
    assert!(
        object.is_file(),
        "missing BPF spine object at {} — run `cargo xtask test bpf`",
        object.display()
    );
    let exe = worker_path();
    assert!(
        exe.is_file(),
        "missing token_worker at {} — run `cargo xtask test bpf`",
        exe.display()
    );
    match run_smoke_roundtrip(&exe, &object) {
        // Phase A authority gate: exact expected delegation axes.
        Ok(axes) => assert_eq!(axes, TokenAxes::smoke_expected(), "smoke axes"),
        // Proven-absence env-gate (F-C3, tier-2 I1): the roundtrip's
        // own mint attempt is the capability probe — skip ONLY on
        // its definitive absence signal, with the proof on the log.
        Err(err) if denial_proves_no_token_support(&err) => {
            println!("token delegation unavailable: kernel lacks BPF token support ({err})");
            print_env_gate_skip(test, "kernel-6.9-token");
        }
        // Refused-mint env-gate (R-AC1): product token-create EPERM
        // + agreeing live oracle → proof + marker. Before the plain
        // SKIP arm (which would swallow the refusal); disagreement,
        // and every post-mint failure (worker exit, leaks — the
        // oracle never runs for those), falls through and stays loud.
        Err(err) if refused_gate(test, &err) => {}
        Err(TokenError::Denied { errno, .. })
            if [libc::EPERM, libc::EACCES, libc::EOPNOTSUPP].contains(&errno) =>
        {
            println!("SKIP: kernel denied token mint (errno {errno})");
        }
        Err(err) => panic!("smoke failed dishonestly: {err}"),
    }
}

#[cfg(not(target_os = "linux"))]
fn run_roundtrip(_test: &str) {
    println!("SKIP: token smoke lane is Linux-only");
}
