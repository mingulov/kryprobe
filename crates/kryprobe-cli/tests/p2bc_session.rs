// SPDX-License-Identifier: GPL-3.0-or-later
//! P2BC lane legs: gated session/v1 + workload v4 end to end (FOUR
//! `#[ignore]`d tests).
//!
//! - `p2bc_happy_v1_v4`: idle gated workload capture — 32/32 live,
//!   session/v1 (pre-live canary rows + readiness + complete
//!   terminal) and workload v4 (full window + carried receipt),
//!   with the canary's own 32 as the pre-live oracle.
//! - `p2bc_oracle_and_flood`: foreign flood across attach+window
//!   (B7-negative: no veto, no overcount) plus a foreign oracle
//!   child emitting exactly N post-live digests (measured-exact).
//! - `p2bc_wrong_family_refuses_with_v1`: in-process skcipher
//!   thread across the window — R5b refusal with the reason in v1.
//! - `p2bc_interrupt_during_canary_writes_interrupted_v1`:
//!   SIGINT-flag set before capture (as if during attach) — R4
//!   with `terminal.state = interrupted` in v1.
//!
//! Lane discipline (same as P2A): run under sudo holding BOTH lane
//! locks — one invocation per leg, locks held only around the
//! invocation:
//!
//! ```sh
//! WS=/home/user/src/m/kryprobe-ws/.worktrees/kcrypto-v050-p2bc
//! flock /tmp/kryprobe-bpf-lane.lock -c "flock $WS/.artifacts/locks/kcrypto-v050-p2.lock -c \
//!   'sudo -E $WS/target/debug/deps/p2bc_session-* p2bc_happy_v1_v4 --exact --nocapture --ignored'"
//! ```
//!
//! Env: `P2BC_SECS` (happy-leg window, default 8), `P2BC_OUT`
//! (report dir, default `evidence/kcrypto-v050-p2bc/runs` under the
//! worktree — the happy leg also persists its v1+v4 bytes there).

use std::path::PathBuf;

fn is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

/// Print the exact lane env-gate marker (sudo_lane.py matches the
/// complete line; any other skip text fails the body). Mirrors
/// `canary_gate.rs` / `kcrypto_canary.rs` byte-for-byte.
fn print_env_gate_skip(test: &str, prereq: &str) {
    println!("SKIP (env-gated): {test} requires {prereq}; see docs/lane-environment.md");
}

fn lane_ready(name: &str) -> bool {
    if !is_root() {
        println!("SKIP: {name} requires root (euid != 0)");
        return false;
    }
    if std::fs::metadata("/sys/kernel/btf/vmlinux").is_err() {
        println!("SKIP: {name} requires /sys/kernel/btf/vmlinux");
        return false;
    }
    true
}

fn digest_hook_present(test: &str) -> bool {
    let coverage = match kryprobe_privilege::btf_resolve::resolve_hook_coverage() {
        Ok(coverage) => coverage,
        Err(err) => {
            println!("SKIP: {test} needs readable BTF: {err}");
            return false;
        }
    };
    if coverage.core.ids.contains_key("crypto_ahash_digest") {
        return true;
    }
    print_env_gate_skip(test, "validated-digest-hook");
    false
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "?".to_owned())
}

fn fips_state() -> String {
    std::fs::read_to_string("/proc/sys/crypto/fips_enabled")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unreadable".to_owned())
}

fn stage_object() {
    let object_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/kryprobe-bpf/kcrypto.bpf.o");
    if object_path.is_file() {
        // SAFETY: test process-global, set once before capture.
        unsafe { std::env::set_var("KRYPROBE_BPF_DIR", object_path.as_os_str()) };
    }
}

fn out_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("P2BC_OUT") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../evidence/kcrypto-v050-p2bc/runs")
}

fn write_report(name: &str, line: &str) {
    let dir = out_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!(
        "p2bc-{}-{}.txt",
        kernel_release().replace('/', "_"),
        name
    ));
    let _ = std::fs::write(&path, line);
}

fn write_bytes(name: &str, bytes: &[u8]) {
    let dir = out_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!(
        "p2bc-{}-{}.json",
        kernel_release().replace('/', "_"),
        name
    ));
    let _ = std::fs::write(&path, bytes);
}

fn window_secs() -> u64 {
    std::env::var("P2BC_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8)
}

fn live_config(secs: u64) -> kryprobe_cli::live::LiveConfig {
    kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(secs),
        tick_ms: 500,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: true,
    }
}

fn lane_runtime() -> kryprobe_core::capability::RuntimeCapabilities {
    kryprobe_core::capability::RuntimeCapabilities {
        kernel_release: kernel_release(),
        uprobe_multi: true,
        cookies: true,
        ringbuf: true,
        btf_present: true,
        userns: true,
        yama_scope: 0,
        caps: vec!["CAP_BPF".to_owned(), "CAP_SYS_ADMIN".to_owned()],
    }
}

fn finish_opts() -> kryprobe_cli::workload::WorkloadFinishOpts {
    kryprobe_cli::workload::WorkloadFinishOpts {
        group_by: kryprobe_report::workload::GroupBy::Cgroup,
        filter_cgroup_id: None,
        metadata_file: None,
        profile: "api-returns".to_string(),
        requested_duration_secs: Some(window_secs()),
    }
}

/// Foreign-tgid flood child: loops counted sha256 digests until
/// `P2BC_FLOOD_UNTIL_MS` (unix millis). Parent spawns the current
/// test exe filtered to this test only. No-op without the env var.
#[test]
fn p2bc_flood_child() {
    let until: u128 = match std::env::var("P2BC_FLOOD_UNTIL_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        Some(v) => v,
        None => return,
    };
    let now_ms = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis()
    };
    let mut rounds = 0u64;
    while now_ms() < until {
        let _ = kryprobe_testkit::alg_fixture::hash_digest("sha256", 4);
        rounds += 1;
    }
    eprintln!("p2bc_flood_child: {rounds} digest rounds");
}

/// Foreign-tgid oracle child: sleeps `P2BC_ORACLE_SLEEP_SECS`,
/// emits exactly `P2BC_ORACLE_DIGESTS` counted sha256 digests, then
/// exits. No-op without the env vars.
#[test]
fn p2bc_oracle_child() {
    let sleep_secs: u64 = match std::env::var("P2BC_ORACLE_SLEEP_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        Some(v) => v,
        None => return,
    };
    let digests: u64 = std::env::var("P2BC_ORACLE_DIGESTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    std::thread::sleep(std::time::Duration::from_secs(sleep_secs));
    kryprobe_testkit::alg_fixture::hash_digest("sha256", digests).expect("oracle digests land");
    eprintln!("p2bc_oracle_child: emitted {digests} post-live digests");
}

/// Child handle that kills on drop (a panicking parent must never
/// leave a CPU-burning noise child behind to wedge the lane).
struct KillOnDrop(Option<std::process::Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_child(test: &str, env: &[(&str, String)]) -> KillOnDrop {
    let exe = std::env::current_exe().expect("current exe");
    let mut cmd = std::process::Command::new(exe);
    cmd.args([test, "--exact", "--nocapture"]);
    // A normally-exiting child prints its own libtest `test result`
    // summary; on inherited stdout that second summary trips the
    // lane's exact-summary verdict. Children's diagnostics all ride
    // stderr (eprintln!), so stdout is safe to discard.
    cmd.stdout(std::process::Stdio::null());
    for (key, value) in env {
        cmd.env(key, value);
    }
    KillOnDrop(Some(cmd.spawn().expect("spawn leg child")))
}

fn is_counted(row: &kryprobe_report::ApiReturnRow) -> bool {
    use kryprobe_abi::kcrypto_agg::{KFAM_AHASH, KOP_DIGEST};
    row.family == KFAM_AHASH && row.op == KOP_DIGEST && row.algorithm == "sha256"
}

/// P2BC happy path: idle gated workload capture — 32/32 live with
/// the session/v1 (pre-live canary rows, readiness, complete
/// terminal) and workload v4 (full window + carried receipt). The
/// canary's own 32 are the pre-live oracle: exactly 32 pre-live
/// counted calls at our tgid, zero measured.
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2bc_happy_v1_v4() {
    let name = "p2bc_happy_v1_v4";
    if !lane_ready(name) || !digest_hook_present(name) {
        return;
    }
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    stage_object();
    let secs = window_secs();
    let own = std::process::id();
    let t0 = std::time::Instant::now();
    let (outcome, receipt) =
        kryprobe_cli::live::run_live_capture_with_canary(&live_config(secs), &lane_runtime())
            .expect("idle gated capture goes live");
    let receipt = receipt.expect("live receipt");
    let wall_ms = t0.elapsed().as_millis();
    // Gate receipt: 32/32, decision evidence present, clean window.
    assert_eq!(receipt.seen, 32);
    assert_eq!(receipt.expected, 32);
    assert_eq!(receipt.failure_reason, None);
    assert_eq!(receipt.foreign_error_rows, 0);
    assert_eq!(receipt.ktot_gap, Some(0));
    assert_eq!(receipt.own_tgid, own);
    let live_since = receipt.live_since_ns.expect("live");
    assert!(!outcome.interrupted);
    // Boundary: the first-seen sample, stamped strictly pre-live.
    let boundary = outcome.live_boundary.as_ref().expect("boundary");
    assert_eq!(boundary.live_since_ns, live_since);
    assert!(boundary.pre_stamp_ns < live_since);
    // Session/v1: readiness mirrors the receipt; the canary's 32
    // are exactly pre-live at our tgid; nothing own-tgid measures.
    let session = outcome.api_session.as_ref().expect("session/v1");
    assert_eq!(session.readiness.canary_seen, 32);
    assert_eq!(session.readiness.failure_reason, None);
    assert_eq!(session.readiness.live_since_ns, Some(live_since));
    assert_eq!(session.readiness.capture_tgid, own);
    assert_eq!(session.interval_start_ns, live_since);
    assert_eq!(
        session.terminal.state,
        kryprobe_report::ApiTerminalState::Complete
    );
    let own_pre: u64 = session
        .rows
        .iter()
        .filter(|row| {
            row.phase == kryprobe_report::RowPhase::PreLive && row.tgid == own && is_counted(row)
        })
        .map(|row| row.calls)
        .sum();
    assert_eq!(own_pre, 32, "canary oracle: exactly 32 pre-live own");
    let own_measured: u64 = session
        .rows
        .iter()
        .filter(|row| {
            row.phase == kryprobe_report::RowPhase::Measured && row.tgid == own && is_counted(row)
        })
        .map(|row| row.calls)
        .sum();
    assert_eq!(own_measured, 0, "nothing own-tgid measures post-live");
    // Workload v4: full window, carried receipt, bound session id,
    // measured-only rows (no own-tgid counted row survives).
    let finished = kryprobe_cli::workload::finish_workload_report(&outcome, &finish_opts())
        .expect("workload finishes");
    let report = &finished.report;
    assert_eq!(report.version, kryprobe_report::workload::ReportVersion::V4);
    let window = report.window.as_ref().expect("window");
    assert_eq!(
        window.state,
        kryprobe_report::workload::WindowState::Complete
    );
    assert_eq!(window.requested_duration_ns, Some(secs * 1_000_000_000));
    assert_eq!(
        window.actual_duration_ns,
        Some(report.interval.end_ns - report.interval.start_ns)
    );
    assert_eq!(window.stop_reason, None);
    assert_eq!(report.readiness.as_ref(), Some(&session.readiness));
    assert_eq!(report.pre_live_count, Some(session.pre_live_count() as u64));
    assert_eq!(report.session.session_id, session.session_id);
    assert_eq!(report.interval.start_ns, live_since);
    assert!(
        report.rows.iter().all(|row| row.context.tgid != own
            || !(row.native.family == kryprobe_abi::kcrypto_agg::KFAM_AHASH
                && row.native.op == kryprobe_abi::kcrypto_agg::KOP_DIGEST
                && row.native.algorithm == "sha256")),
        "canary rows excluded from measured aggregates"
    );
    // Persist the pair for the record; replay it back below.
    let v1_bytes = session.to_json_bytes().expect("v1 encodes");
    let v4_bytes = report.to_json_bytes().expect("v4 encodes");
    write_bytes("happy-session-v1", &v1_bytes);
    write_bytes("happy-report-v4", &v4_bytes);
    let replay_v1 = kryprobe_report::ApiReturnSession::from_bytes(&v1_bytes).expect("v1 replays");
    assert_eq!(replay_v1, *session);
    let replay_v4 = kryprobe_report::workload::report_from_bytes(&v4_bytes).expect("v4 replays");
    assert_eq!(replay_v4, *report);
    assert!(
        replay_v4.render_text().contains("WINDOW state=complete"),
        "v4 replay carries the WINDOW line"
    );
    let line = format!(
        "P2BC leg=happy kernel={} fips={} wall={}ms live_since={} pre_live={} measured={} window={:?} session={}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        live_since,
        session.pre_live_count(),
        session.measured_calls(),
        window.state,
        session.session_id,
    );
    print!("{line}");
    write_report("happy", &line);
}

/// P2BC oracle + flood: a foreign child floods counted digests
/// across attach+window (B7-negative — no veto, no overcount)
/// while a second foreign child sleeps past live, then emits
/// exactly N counted digests (post-live oracle: its measured
/// calls equal N exactly, with zero pre-live rows).
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2bc_oracle_and_flood() {
    let name = "p2bc_oracle_and_flood";
    if !lane_ready(name) || !digest_hook_present(name) {
        return;
    }
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    stage_object();
    // Oracle timing: attach runs ~12s on this lane (budget 120s);
    // the oracle sleeps 60s (5x observed) and the window runs 90s,
    // so live < emit < terminal with wide margins. The leg VERIFIES
    // the ordering (live_since < emit floor) rather than assuming.
    const SLEEP_SECS: u64 = 60;
    const WINDOW_SECS: u64 = 90;
    const ORACLE_DIGESTS: u64 = 100;
    let until_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        + 180_000;
    let _flood = spawn_child(
        "p2bc_flood_child",
        &[("P2BC_FLOOD_UNTIL_MS", until_ms.to_string())],
    );
    std::thread::sleep(std::time::Duration::from_millis(500));
    let spawn_mono = kryprobe_privilege::host::monotonic_ns().expect("clock");
    let oracle = spawn_child(
        "p2bc_oracle_child",
        &[
            ("P2BC_ORACLE_SLEEP_SECS", SLEEP_SECS.to_string()),
            ("P2BC_ORACLE_DIGESTS", ORACLE_DIGESTS.to_string()),
        ],
    );
    let oracle_tgid = oracle.0.as_ref().expect("oracle child").id();
    let _oracle = oracle;
    let emit_floor = spawn_mono + SLEEP_SECS * 1_000_000_000;
    let own = std::process::id();
    let t0 = std::time::Instant::now();
    let (outcome, receipt) = kryprobe_cli::live::run_live_capture_with_canary(
        &live_config(WINDOW_SECS),
        &lane_runtime(),
    )
    .expect("flood must not veto live");
    let (outcome, receipt) = (outcome, receipt.expect("live receipt"));
    let wall_ms = t0.elapsed().as_millis();
    assert_eq!(receipt.seen, 32);
    assert_eq!(receipt.failure_reason, None);
    let live_since = receipt.live_since_ns.expect("live");
    assert!(
        live_since < emit_floor,
        "setup ordering broke (live_after_oracle_sleep={live_since} >= {emit_floor}): attach exceeded 5x observed"
    );
    let session = outcome.api_session.as_ref().expect("session/v1");
    // Flood evidence: foreign counted traffic spans the window
    // (pre-live rows exist) without vetoing.
    let flood_pre: u64 = session
        .rows
        .iter()
        .filter(|row| {
            row.phase == kryprobe_report::RowPhase::PreLive && row.tgid != own && is_counted(row)
        })
        .map(|row| row.calls)
        .sum();
    assert!(flood_pre > 0, "flood covers the window");
    // Oracle exactness: exactly N measured at the oracle tgid,
    // zero pre-live there (it slept through the window).
    let oracle_measured: u64 = session
        .rows
        .iter()
        .filter(|row| {
            row.phase == kryprobe_report::RowPhase::Measured
                && row.tgid == oracle_tgid
                && is_counted(row)
        })
        .map(|row| row.calls)
        .sum();
    assert_eq!(oracle_measured, ORACLE_DIGESTS, "post-live oracle exact");
    assert!(
        session.rows.iter().all(|row| {
            row.phase != kryprobe_report::RowPhase::PreLive || row.tgid != oracle_tgid
        }),
        "oracle child has no pre-live rows"
    );
    assert_eq!(
        session.terminal.state,
        kryprobe_report::ApiTerminalState::Complete
    );
    let line = format!(
        "P2BC leg=oracle kernel={} fips={} wall={}ms flood_pre={} oracle_measured={} live=true\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        flood_pre,
        oracle_measured,
    );
    print!("{line}");
    write_report("oracle", &line);
}

/// P2BC wrong-family: an in-process skcipher thread across the
/// window — R5b refusal with the explicit reason in v1 (all rows
/// pre_live, terminal failed).
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2bc_wrong_family_refuses_with_v1() {
    let name = "p2bc_wrong_family_refuses_with_v1";
    if !lane_ready(name) || !digest_hook_present(name) {
        return;
    }
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    stage_object();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker = {
        let done = std::sync::Arc::clone(&done);
        std::thread::spawn(move || {
            let mut rounds = 0u64;
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = kryprobe_testkit::alg_fixture::skcipher_roundtrip("cbc(aes)", 1);
                rounds += 1;
            }
            eprintln!("p2bc_wrong_family: {rounds} skcipher rounds");
        })
    };
    let t0 = std::time::Instant::now();
    let result = kryprobe_cli::live::run_live_capture_with_canary(
        &live_config(window_secs()),
        &lane_runtime(),
    );
    let wall_ms = t0.elapsed().as_millis();
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = worker.join();
    match result {
        Ok((outcome, receipt)) => {
            panic!("wrong-family traffic must refuse R5b, got ok: {outcome:?} {receipt:?}");
        }
        Err(err) => {
            let detail = err.to_string();
            assert!(
                detail.contains("canary_wrong_family:"),
                "R5b reason: {detail}"
            );
            match err {
                kryprobe_cli::live::LiveError::CanaryRefused {
                    reason,
                    receipt,
                    api_session,
                    ..
                } => {
                    let pristine = receipt.failure_reason.as_deref().expect("R5b reason");
                    assert!(
                        pristine.starts_with("canary_wrong_family:"),
                        "receipt keeps pristine R5b: {pristine}"
                    );
                    assert!(reason.starts_with(pristine));
                    let session = api_session.expect("R5b retains session/v1");
                    assert_eq!(session.readiness.failure_reason.as_deref(), Some(pristine));
                    assert!(
                        session
                            .rows
                            .iter()
                            .all(|row| row.phase == kryprobe_report::RowPhase::PreLive),
                        "refusal retains all rows pre_live"
                    );
                    assert_eq!(
                        session.terminal.state,
                        kryprobe_report::ApiTerminalState::Failed
                    );
                    let line = format!(
                        "P2BC leg=wrong-family kernel={} fips={} wall={}ms verdict=R5b exit=4 pre_live={}\n",
                        kernel_release(),
                        fips_state(),
                        wall_ms,
                        session.pre_live_count(),
                    );
                    print!("{line}");
                    write_report("wrong-family", &line);
                }
                other => panic!("wrong-family must thread CanaryRefused, got: {other:?}"),
            }
        }
    }
}

/// P2BC canary interrupt: the SIGINT flag set before capture (as if
/// the signal landed during attach) — R4 with
/// `terminal.state = interrupted` in v1. The flag resets at scope
/// end (guard), so no later test in this process observes it.
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2bc_interrupt_during_canary_writes_interrupted_v1() {
    struct FlagReset;
    impl Drop for FlagReset {
        fn drop(&mut self) {
            kryprobe_privilege::host::SIGINT_SEEN
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let name = "p2bc_interrupt_during_canary_writes_interrupted_v1";
    if !lane_ready(name) || !digest_hook_present(name) {
        return;
    }
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    stage_object();
    // The orchestrator reinstalls the SIGINT flag (wiping it) during
    // setup, so a one-shot pre-set never survives: a 1 ms re-set
    // loop re-arms within a millisecond of the wipe, and attach
    // takes seconds — the flag is therefore set throughout attach
    // and the gate's first poll observes R4 deterministically
    // (seen=0: the loop-top check fires before issuance).
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let setter = {
        let done = std::sync::Arc::clone(&done);
        std::thread::spawn(move || {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                kryprobe_privilege::host::SIGINT_SEEN
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        })
    };
    let _reset = FlagReset;
    let t0 = std::time::Instant::now();
    let (outcome, receipt) = kryprobe_cli::live::run_live_capture_with_canary(
        &live_config(window_secs()),
        &lane_runtime(),
    )
    .expect("canary interrupt stays on the Ok path");
    let receipt = receipt.expect("R4 receipt");
    let wall_ms = t0.elapsed().as_millis();
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = setter.join();
    let reason = receipt.failure_reason.as_deref().expect("R4 reason");
    assert_eq!(reason, "canary_interrupted:seen=0");
    assert!(outcome.interrupted);
    let session = outcome.api_session.as_ref().expect("R4 retains session/v1");
    assert_eq!(session.readiness.failure_reason.as_deref(), Some(reason));
    assert_eq!(
        session.terminal.state,
        kryprobe_report::ApiTerminalState::Interrupted
    );
    assert_eq!(session.terminal.stop_reason.as_deref(), Some(reason));
    let line = format!(
        "P2BC leg=interrupt kernel={} fips={} wall={}ms verdict=R4 exit=3 stop={reason}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
    );
    print!("{line}");
    write_report("interrupt", &line);
}
