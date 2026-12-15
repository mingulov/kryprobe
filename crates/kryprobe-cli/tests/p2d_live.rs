// SPDX-License-Identifier: GPL-3.0-or-later
//! P2D lane legs: live `--exclude-selftest` + capture-window facts
//! end to end (ONE `#[ignore]`d test,
//! `p2d_exclude_selftest_live`): gated capture with a foreign-tgid
//! oracle child emitting same-algorithm digests across the window —
//! 32/32 live; every own-tgid pre-live key hides (the canary's full
//! traffic: counted ahash digests plus the co-observed shash layer
//! and the one alloc), the oracle workload stays visible, `raw =
//! visible + excluded` holds on real observations, and the live
//! capture-window facts (requested/actual/stop) plus the JSON
//! verdict words render.
//!
//! Lane discipline (same as P2A/P2BC): run under sudo holding BOTH
//! lane locks — one invocation per leg, locks held only around the
//! invocation:
//!
//! ```sh
//! WS=/home/user/src/m/kryprobe-ws/.worktrees/kcrypto-v050-p2d
//! flock /tmp/kryprobe-bpf-lane.lock -c "flock $WS/.artifacts/locks/kcrypto-v050-p2.lock -c \
//!   'sudo -E $WS/target/debug/deps/p2d_live-* p2d_exclude_selftest_live --exact --nocapture --ignored'"
//! ```
//!
//! Env: `P2D_SECS` (window, default 30), `P2D_OUT` (report dir,
//! default `evidence/kcrypto-v050-p2d/runs` under the worktree),
//! `P2D_ORACLE_ROUNDS` (default 20), `P2D_ORACLE_SLEEP_MS`
//! (default 1000), `P2D_ORACLE_DIGESTS` (per round, default 5).

use std::path::PathBuf;

fn is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

/// Print the exact lane env-gate marker (sudo_lane.py matches the
/// complete line; any other skip text fails the body). Mirrors
/// `canary_gate.rs` / `p2bc_session.rs` byte-for-byte.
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
    if let Ok(dir) = std::env::var("P2D_OUT") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../evidence/kcrypto-v050-p2d/runs")
}

fn write_report(name: &str, line: &str) {
    let dir = out_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!(
        "p2d-{}-{}.txt",
        kernel_release().replace('/', "_"),
        name
    ));
    let _ = std::fs::write(&path, line);
}

fn window_secs() -> u64 {
    std::env::var("P2D_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30)
}

fn oracle_rounds() -> u64 {
    std::env::var("P2D_ORACLE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
}

fn oracle_sleep_ms() -> u64 {
    std::env::var("P2D_ORACLE_SLEEP_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
}

fn oracle_digests() -> u64 {
    std::env::var("P2D_ORACLE_DIGESTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5)
}

fn live_config(secs: u64) -> kryprobe_cli::live::LiveConfig {
    kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(secs),
        tick_ms: 500,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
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

/// Foreign-tgid oracle child: emits `P2D_ORACLE_DIGESTS` counted
/// sha256 digests per round, `P2D_ORACLE_ROUNDS` rounds spaced
/// `P2D_ORACLE_SLEEP_MS` apart — a same-algorithm user workload
/// spanning the window (some rounds may land pre-live; spanning
/// keys stay visible by design). No-op without the env var.
#[test]
fn p2d_oracle_child() {
    let rounds: u64 = match std::env::var("P2D_ORACLE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        Some(v) => v,
        None => return,
    };
    let sleep_ms = oracle_sleep_ms();
    let digests = oracle_digests();
    for round in 0..rounds {
        kryprobe_testkit::alg_fixture::hash_digest("sha256", digests).expect("oracle digests land");
        if round + 1 < rounds {
            std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
        }
    }
    eprintln!(
        "p2d_oracle_child: emitted {} digests in {rounds} rounds",
        rounds * digests
    );
}

/// Child handle that kills on drop (a panicking parent must never
/// leave a noise child behind to wedge the lane).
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

/// P2D live leg: gated capture with a same-algorithm foreign oracle
/// across the window. Proves on real observations that the canary's
/// 32 exclude exactly, the user workload stays visible, `raw =
/// visible + excluded` holds, and the capture-window facts + JSON
/// verdict words render.
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2d_exclude_selftest_live() {
    let name = "p2d_exclude_selftest_live";
    if !lane_ready(name) || !digest_hook_present(name) {
        return;
    }
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    stage_object();
    let secs = window_secs();
    let rounds = oracle_rounds();
    let own = std::process::id();
    let oracle = spawn_child(
        "p2d_oracle_child",
        &[
            ("P2D_ORACLE_ROUNDS", rounds.to_string()),
            ("P2D_ORACLE_SLEEP_MS", oracle_sleep_ms().to_string()),
            ("P2D_ORACLE_DIGESTS", oracle_digests().to_string()),
        ],
    );
    let oracle_tgid = oracle.0.as_ref().expect("oracle child").id();
    let _oracle = oracle;
    let t0 = std::time::Instant::now();
    let (outcome, receipt) =
        kryprobe_cli::live::run_live_capture_with_canary(&live_config(secs), &lane_runtime())
            .expect("gated capture goes live");
    let receipt = receipt.expect("live receipt");
    let wall_ms = t0.elapsed().as_millis();
    // Gate receipt: 32/32 live, uninterrupted, our tgid scoped.
    assert_eq!(receipt.seen, 32);
    assert_eq!(receipt.expected, 32);
    assert_eq!(receipt.failure_reason, None);
    assert_eq!(receipt.own_tgid, own);
    let live_since = receipt.live_since_ns.expect("live");
    assert!(!outcome.interrupted);
    // Session/v1: the canary's 32 are exactly pre-live at our tgid
    // (the pre-live oracle); the oracle child measured something.
    let session = outcome.api_session.as_ref().expect("session/v1");
    assert_eq!(session.readiness.capture_tgid, own);
    let own_pre: u64 = session
        .rows
        .iter()
        .filter(|row| {
            row.phase == kryprobe_report::RowPhase::PreLive && row.tgid == own && is_counted(row)
        })
        .map(|row| row.calls)
        .sum();
    assert_eq!(own_pre, 32, "canary oracle: exactly 32 pre-live own");
    let oracle_calls: u64 = session
        .rows
        .iter()
        .filter(|row| row.tgid == oracle_tgid && is_counted(row))
        .map(|row| row.calls)
        .sum();
    assert!(
        oracle_calls > 0,
        "oracle child traffic present (tgid={oracle_tgid})"
    );
    // Provenance cut on the real observations: every own-tgid
    // pre-live key hides (the canary's full traffic — counted ahash
    // digests plus the co-observed shash layer and the one alloc —
    // per the P2BC predicate), the oracle key stays visible, and
    // the `raw = visible + excluded` identity holds.
    let own_pre_total: u64 = session
        .rows
        .iter()
        .filter(|row| row.phase == kryprobe_report::RowPhase::PreLive && row.tgid == own)
        .map(|row| row.calls)
        .sum();
    assert!(
        own_pre_total >= 32,
        "own pre-live covers the canary: {own_pre_total}"
    );
    let (visible, totals) = kryprobe_cli::selftest_filter::exclude_selftest_rows(
        outcome.observations.clone(),
        outcome.api_session.as_ref(),
    );
    assert_eq!(
        totals.excluded_calls, own_pre_total,
        "everything own-tgid pre-live hides (idle: no spanning own key)"
    );
    assert!(totals.excluded_rows >= 1);
    assert_eq!(
        totals.raw_who_calls,
        totals.visible_who_calls + totals.excluded_calls,
        "raw = visible + excluded on real rows"
    );
    let visible_tgids: Vec<u64> = visible
        .iter()
        .filter(|obs| {
            obs.backend_payload
                .get("row")
                .and_then(serde_json::Value::as_str)
                == Some("who")
        })
        .filter_map(|obs| obs.backend_payload.get("tgid")?.as_u64())
        .collect();
    assert!(
        visible_tgids.contains(&u64::from(oracle_tgid)),
        "oracle workload stays visible"
    );
    // The WHO block over the visible rows renders no canary key:
    // no own-tgid line carries the excluded 32 calls.
    let who_text = kryprobe_report::live_render::render_who_block(&visible);
    let renders_canary_row = who_text.lines().any(|line| {
        let mut cells = line.split_whitespace();
        let tgid = cells.nth(1).and_then(|word| word.parse::<u32>().ok());
        let calls = cells.last().and_then(|word| word.parse::<u64>().ok());
        tgid == Some(own) && calls == Some(32)
    });
    assert!(!renders_canary_row, "canary row hidden: {who_text}");
    // Capture-window facts: requested mirrors the config, actual is
    // the positive measured length with teardown included (it may
    // exceed requested — P2BC precedent: 8s requested, 9.13s
    // actual), no stop on a clean run.
    let window = outcome.capture_window.as_ref().expect("capture window");
    assert_eq!(window.requested_duration_ns, Some(secs * 1_000_000_000));
    let actual = window.actual_duration_ns.expect("measured actual");
    assert!(actual > 0, "actual is positive");
    assert!(
        actual < secs * 1_000_000_000 + 120_000_000_000,
        "actual sane (teardown included): {actual}"
    );
    assert_eq!(window.stop_reason, None);
    // Live JSON over the real outcome: uninterrupted verdict + the
    // mirrored window fields; the filtered render drops our tgid.
    let text = kryprobe_cli::cmd_report::render_report_json(&outcome).expect("JSON renders");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("JSON parses");
    assert_eq!(doc["verdict"]["interrupted"], false);
    assert_eq!(
        doc["capture_window"]["stop_reason"],
        serde_json::Value::Null
    );
    assert_eq!(
        doc["capture_window"]["requested_duration_ns"],
        serde_json::json!((secs * 1_000_000_000).to_string())
    );
    let mut filtered = outcome.clone();
    filtered.observations = visible;
    let text =
        kryprobe_cli::cmd_report::render_report_json(&filtered).expect("filtered JSON renders");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("filtered JSON parses");
    assert!(
        doc["observations"]
            .as_array()
            .expect("array")
            .iter()
            .all(|obs| obs["backend_payload"]["tgid"] != own),
        "no own-tgid who row in filtered JSON"
    );
    // The shared WINDOW formatter on the real facts.
    let line =
        kryprobe_report::workload::render_window_line(&kryprobe_report::workload::WorkloadWindow {
            state: kryprobe_report::workload::WindowState::Complete,
            requested_duration_ns: window.requested_duration_ns,
            actual_duration_ns: window.actual_duration_ns,
            stop_reason: window.stop_reason.clone(),
        });
    assert!(
        line.starts_with("WINDOW state=complete requested_duration_ns="),
        "shared WINDOW line: {line}"
    );
    let line = format!(
        "P2D leg=exclude kernel={} fips={} wall={}ms live_since={} excluded={} visible={} raw={} oracle={} actual={}ns\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        live_since,
        totals.excluded_calls,
        totals.visible_who_calls,
        totals.raw_who_calls,
        oracle_calls,
        actual,
    );
    print!("{line}");
    write_report("exclude", &line);
}
