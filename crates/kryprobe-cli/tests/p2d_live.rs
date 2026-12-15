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
//! P2D fix1 (tier-2 finding 1): the oracle is a real oracle — the
//! leg joins the child bounded and requires exit 0 (a failed worker
//! never yields PASS), and the child stamps every round
//! (CLOCK_MONOTONIC, before/after) so the leg asserts an
//! independently-counted in-window digest batch: rounds strictly
//! after `live_since` are measured traffic, exactly (a straddling
//! round fails the leg INDETERMINATE — loud, retry — never a
//! guess). The oracle keys + counts match before and after the cut.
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
//! Test-only child controls (never lane env):
//! `P2D_ORACLE_STAMPS` (round-stamp file path),
//! `P2D_ORACLE_FAIL_AFTER_ROUND` (0-based round after which the
//! child panics — the scripted fail-child pin).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Child;
use std::time::{Duration, Instant};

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

/// `CLOCK_MONOTONIC` in ns via the privilege crate's clock seam
/// (ADR-0002 rule B: no direct `libc::clock_gettime` outside
/// `kryprobe-privilege`) — the same clock `live_since_ns` is
/// stamped on, so child round stamps compare directly against it.
fn monotonic_ns() -> u64 {
    kryprobe_privilege::host::monotonic_ns().expect("oracle monotonic clock")
}

/// Foreign-tgid oracle child: emits `P2D_ORACLE_DIGESTS` counted
/// sha256 digests per round, `P2D_ORACLE_ROUNDS` rounds spaced
/// `P2D_ORACLE_SLEEP_MS` apart — a same-algorithm user workload
/// spanning the window (some rounds may land pre-live; spanning
/// keys stay visible by design). With `P2D_ORACLE_STAMPS` set,
/// appends one `before_ns after_ns` line per round (monotonic —
/// the parent's independent in-window count). With
/// `P2D_ORACLE_FAIL_AFTER_ROUND=n`, panics after emitting round `n`
/// (0-based) — a batch emitted, then a failed worker. No-op without
/// the rounds env var.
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
    let fail_after: Option<u64> = std::env::var("P2D_ORACLE_FAIL_AFTER_ROUND")
        .ok()
        .and_then(|v| v.parse().ok());
    let mut stamps = std::env::var("P2D_ORACLE_STAMPS").ok().map(|path| {
        std::fs::File::create(&path)
            .unwrap_or_else(|err| panic!("oracle stamps create {path}: {err}"))
    });
    for round in 0..rounds {
        let before = monotonic_ns();
        kryprobe_testkit::alg_fixture::hash_digest("sha256", digests).expect("oracle digests land");
        let after = monotonic_ns();
        if let Some(file) = stamps.as_mut() {
            use std::io::Write as _;
            writeln!(file, "{before} {after}").expect("oracle stamps append");
        }
        if fail_after == Some(round) {
            panic!("p2d_oracle_child: injected failure after round {round}");
        }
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

/// Bounded oracle join (P2D fix1, tier-2 finding 1): waits until
/// `deadline` for the child, then kills it. `Ok` iff the child
/// exited 0 — any failure or timeout is a loud `Err`, which the leg
/// turns into a panic (a failed worker never yields PASS). Shared
/// by the lane leg and the scripted fail-child pin below.
fn join_oracle_child(child: &mut Child, deadline: Instant) -> Result<(), String> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("oracle child failed: {status}"))
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("oracle child timed out (killed)".to_owned());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(format!("oracle child wait failed: {err}")),
        }
    }
}

/// Latest-wins who `calls` per `key_hash` at one tgid over raw or
/// visible observations (the same latest-wins the exclusion totals
/// use): the before/after-cut oracle comparison.
fn oracle_latest_calls(
    observations: &[kryprobe_core::evidence::NativeObservation],
    tgid: u32,
) -> BTreeMap<u64, u64> {
    let mut latest = BTreeMap::new();
    for obs in observations {
        if obs
            .backend_payload
            .get("row")
            .and_then(serde_json::Value::as_str)
            != Some("who")
        {
            continue;
        }
        let key = obs
            .backend_payload
            .get("key_hash")
            .and_then(serde_json::Value::as_u64);
        let row_tgid = obs
            .backend_payload
            .get("tgid")
            .and_then(serde_json::Value::as_u64);
        let calls = obs
            .backend_payload
            .get("calls")
            .and_then(serde_json::Value::as_u64);
        if let (Some(kh), Some(row), Some(calls)) = (key, row_tgid, calls)
            && row == u64::from(tgid)
        {
            latest.insert(kh, calls);
        }
    }
    latest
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
    let stamps_path = std::env::temp_dir().join(format!("p2d-oracle-stamps-{own}.txt"));
    let _ = std::fs::remove_file(&stamps_path);
    let mut oracle = spawn_child(
        "p2d_oracle_child",
        &[
            ("P2D_ORACLE_ROUNDS", rounds.to_string()),
            ("P2D_ORACLE_SLEEP_MS", oracle_sleep_ms().to_string()),
            ("P2D_ORACLE_DIGESTS", oracle_digests().to_string()),
            (
                "P2D_ORACLE_STAMPS",
                stamps_path.to_string_lossy().into_owned(),
            ),
        ],
    );
    let oracle_tgid = oracle.0.as_ref().expect("oracle child").id();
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
    // P2D fix1 (tier-2 finding 1): the oracle must complete bounded
    // with exit 0 — a child that emits a batch and then fails (or
    // hangs) fails the leg loudly here, never a PASS below.
    let child_budget = Duration::from_millis(rounds.saturating_mul(oracle_sleep_ms()))
        .saturating_add(Duration::from_secs(120));
    join_oracle_child(
        oracle.0.as_mut().expect("oracle child"),
        Instant::now() + child_budget,
    )
    .unwrap_or_else(|msg| panic!("P2D oracle: {msg}"));
    // The independently-counted in-window batch: every round the
    // child stamped strictly after `live_since` completed after the
    // boundary sample, so its digests are measured traffic —
    // exactly (the gate stamps `live_since` after the first-seen
    // sample; cumulative counts never un-occur). A round straddling
    // the boundary is INDETERMINATE — loud retry, never a guess —
    // and an empty batch proves nothing, so it fails too.
    let stamps_text = std::fs::read_to_string(&stamps_path).unwrap_or_else(|err| {
        panic!(
            "P2D oracle: stamps unreadable {}: {err}",
            stamps_path.display()
        )
    });
    let stamps: Vec<(u64, u64)> = stamps_text
        .lines()
        .map(|line| {
            let mut words = line.split_whitespace();
            let before = words.next().unwrap_or_else(|| {
                panic!("P2D oracle: bad stamp line: {line:?} in {stamps_text:?}")
            });
            let after = words.next().unwrap_or_else(|| {
                panic!("P2D oracle: bad stamp line: {line:?} in {stamps_text:?}")
            });
            (
                before.parse().unwrap_or_else(|_| {
                    panic!("P2D oracle: bad stamp line: {line:?} in {stamps_text:?}")
                }),
                after.parse().unwrap_or_else(|_| {
                    panic!("P2D oracle: bad stamp line: {line:?} in {stamps_text:?}")
                }),
            )
        })
        .collect();
    assert_eq!(
        stamps.len() as u64,
        rounds,
        "oracle stamped every round (exit 0 + full stamps): {stamps_text:?}"
    );
    let digests = oracle_digests();
    let straddlers = stamps
        .iter()
        .filter(|(before, after)| *before <= live_since && live_since <= *after)
        .count();
    assert_eq!(
        straddlers, 0,
        "P2D oracle: INDETERMINATE — a round straddles live_since={live_since} (retry the leg): {stamps_text:?}"
    );
    let post_live_rounds = stamps
        .iter()
        .filter(|(before, _)| *before > live_since)
        .count() as u64;
    let expected_live = post_live_rounds.saturating_mul(digests);
    assert!(
        expected_live > 0,
        "P2D oracle: no in-window batch — every round predates live_since={live_since} (the oracle proves nothing): {stamps_text:?}"
    );
    // Session/v1: the canary's 32 are exactly pre-live at our tgid
    // (the pre-live oracle); the oracle child's in-window batch is
    // exactly the independently-counted expected total.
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
    // The oracle batch assertion (P2D fix1): measured-phase counted
    // calls at the oracle tgid equal the independently-counted
    // in-window expected total (post-live rounds x digests per
    // round) — an asserted expected total, not a captured count.
    let measured_oracle: u64 = session
        .rows
        .iter()
        .filter(|row| {
            row.phase == kryprobe_report::RowPhase::Measured
                && row.tgid == oracle_tgid
                && is_counted(row)
        })
        .map(|row| row.calls)
        .sum();
    assert_eq!(
        measured_oracle,
        expected_live,
        "oracle in-window batch: measured {measured_oracle} != expected {expected_live} \
         ({post_live_rounds} post-live rounds x {digests}; tgid={oracle_tgid} live_since={live_since} \
         coverage={:?}): {stamps_text:?}",
        kryprobe_report::live_render::trailer_dims(&outcome.coverage),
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
    // Same keys and counts before and after the cut (P2D fix1):
    // the cut hides nothing at the oracle tgid — the latest-wins
    // oracle map over the raw observations equals the one over the
    // visible rows, and it is non-empty (the workload stays
    // visible).
    let raw_oracle = oracle_latest_calls(&outcome.observations, oracle_tgid);
    let cut_oracle = oracle_latest_calls(&visible, oracle_tgid);
    assert!(
        !raw_oracle.is_empty(),
        "oracle keys present pre-cut (tgid={oracle_tgid})"
    );
    assert_eq!(
        raw_oracle, cut_oracle,
        "oracle keys + counts identical before/after the cut"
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
        "P2D leg=exclude kernel={} fips={} wall={}ms live_since={} excluded={} visible={} raw={} oracle={} oracle_live={} oracle_expect={} actual={}ns\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        live_since,
        totals.excluded_calls,
        totals.visible_who_calls,
        totals.raw_who_calls,
        oracle_calls,
        measured_oracle,
        expected_live,
        actual,
    );
    print!("{line}");
    write_report("exclude", &line);
    let _ = std::fs::remove_file(&stamps_path);
}

/// P2D fix1 pin (tier-2 finding 1, scripted — no lane needed): a
/// child that emits a batch and then fails must fail the shared
/// join loudly (the leg turns that `Err` into a panic, never PASS),
/// and a clean child must join `Ok`. Unprivileged (plain `cargo
/// test`): AF_ALG hashing only, milliseconds of work.
#[test]
fn p2d_oracle_join_verdicts() {
    let name = "p2d_oracle_join_verdicts";
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    let stamps = std::env::temp_dir().join(format!("p2d-pin-stamps-{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&stamps);
    // Fail direction: two rounds emitted (rounds 0-1 stamped), then
    // the injected panic — the join must report the failure.
    let mut failing = spawn_child(
        "p2d_oracle_child",
        &[
            ("P2D_ORACLE_ROUNDS", "3".to_owned()),
            ("P2D_ORACLE_SLEEP_MS", "1".to_owned()),
            ("P2D_ORACLE_DIGESTS", "2".to_owned()),
            ("P2D_ORACLE_FAIL_AFTER_ROUND", "1".to_owned()),
            ("P2D_ORACLE_STAMPS", stamps.to_string_lossy().into_owned()),
        ],
    );
    let err = join_oracle_child(
        failing.0.as_mut().expect("fail child"),
        Instant::now() + Duration::from_secs(60),
    )
    .expect_err("a child that emits then fails must fail the join");
    assert!(err.contains("failed"), "loud failure reason: {err}");
    let stamped = std::fs::read_to_string(&stamps).expect("pin stamps readable");
    assert_eq!(
        stamped.lines().count(),
        2,
        "the batch (rounds 0-1) precedes the failure: {stamped:?}"
    );
    // Success direction: one clean round joins `Ok`.
    let _ = std::fs::remove_file(&stamps);
    let mut clean = spawn_child(
        "p2d_oracle_child",
        &[
            ("P2D_ORACLE_ROUNDS", "1".to_owned()),
            ("P2D_ORACLE_SLEEP_MS", "1".to_owned()),
            ("P2D_ORACLE_DIGESTS", "2".to_owned()),
            ("P2D_ORACLE_STAMPS", stamps.to_string_lossy().into_owned()),
        ],
    );
    join_oracle_child(
        clean.0.as_mut().expect("clean child"),
        Instant::now() + Duration::from_secs(60),
    )
    .expect("a clean child joins Ok");
    let stamped = std::fs::read_to_string(&stamps).expect("pin stamps readable");
    assert_eq!(
        stamped.lines().count(),
        1,
        "one clean round stamped: {stamped:?}"
    );
    let _ = std::fs::remove_file(&stamps);
}
