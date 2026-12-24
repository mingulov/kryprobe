// SPDX-License-Identifier: GPL-3.0-or-later
//! P2W lane legs: interactive report readiness gate end to end
//! (SEVEN `#[ignore]`d tests). The gate-selection legs run the
//! production binary (`report --system --require-ready
//! --session-out FILE`); the refusal leg dispatches the same argv
//! in-process (every R-veto is own-tgid/attach-scoped, so no
//! cross-process stimulus can induce a gate refusal — the leg
//! drives the identical production path with a real lane capture).
//!
//! - `p2w_gated_full_batch`: gated JSON capture with a stamped
//!   foreign oracle — 32/32 live, the independently-counted
//!   in-window batch measured-exact in the raw v1, the
//!   raw/rendered pair linked by session id, exit consistent
//!   with the rendered verdict.
//! - `p2w_gated_exclude_selftest`: gated human capture with
//!   `--exclude-selftest` — the canary hides, the oracle
//!   workload stays visible, the totals identity holds, the raw
//!   v1 keeps every pre-filter row, scope + readiness lines
//!   render.
//! - `p2w_gated_workload`: gated workload-json capture — v4 and
//!   v1 share the session id, the receipt carries over, rows are
//!   measured-only, exit 3.
//! - `p2w_gated_sigint_gate_time`: SIGINT during the canary —
//!   R4 (`canary_interrupted:seen=N`), exit 3, the v1 terminal
//!   interrupted, `live_since` null on every surface.
//! - `p2w_gated_sigint_post_live`: SIGINT after live — exit 3,
//!   the v1 terminal interrupted with `sigint`, the JSON names
//!   the cut, `live_since` present (declared, not refused).
//! - `p2w_gated_refusal`: wrong-family traffic across the window
//!   — R5b typed refusal, exit 4, empty stdout, no `live_since`
//!   anywhere, the v1 evidence persisted (all pre_live, failed).
//! - `p2w_ungated_control`: ordinary capture stays ungated — no
//!   session evidence, no gated lines, verdict-consistent exit;
//!   bare `--exclude-selftest` and the gate+request-lifecycle /
//!   gate+legacy-jsonl pairings refuse at exit 2 without
//!   capturing.
//!
//! Deferred (with evidence): an INDUCED terminal-failure-after-
//! readiness lane leg. The attempt — a 10 s SIGSTOP freeze under
//! three foreign flood children after live — still reconciled
//! `Complete`: the aggregate sensor counts in BPF maps (no
//! per-event ring to overflow — traffic volume cannot drop), the
//! terminal gate is `failed_reasons` (ktot gap, agg/who skew,
//! drain residue, pending fence, terminal loss — none inducible
//! by well-formed userspace floods), and teardown quiesces before
//! the terminal sample (no agg/who skew to race). No deterministic
//! userspace stimulus fails the reconcile, so the failure SHAPE
//! (failed v1 + exit 3 + live_since intact on both renders) is
//! pinned by the `gated_terminal_failure_*` unit tests in
//! `cmd_report.rs` instead — the P2BC precedent (faithful
//! simulation where inducement is unavailable).
//!
//! Oracle discipline (the P2D lessons, verbatim): the oracle child
//! stamps every round (CLOCK_MONOTONIC, before/after) into an
//! exclusive 0700 stamps dir under a vetted temp parent; the leg
//! joins the child bounded and requires exit 0 (a failed worker
//! never yields PASS); only rounds strictly inside
//! `(live_since+δ, window_end-δ)` count (δ=100ms — anything
//! nearer an edge fails INDETERMINATE, loud retry, never a
//! guess); digest keys join both WHO maps with latest-wins
//! counts. Test-exe children null stdout (one libtest summary);
//! binary children pipe stdout+stderr (the rendered bytes are the
//! evidence under test) and every leg prints exactly one `P2W`
//! summary line.
//!
//! Lane discipline (same as P2A/P2BC/P2D): run under sudo holding
//! BOTH lane locks — one invocation per leg, locks held only
//! around the invocation:
//!
//! ```sh
//! WS=/home/user/src/m/kryprobe-ws/.worktrees/kcrypto-v050-p2w
//! flock /tmp/kryprobe-bpf-lane.lock -c "flock $WS/.artifacts/locks/kcrypto-v050-p2.lock -c \
//!   'sudo -E <path of p2w_report, printed by cargo test --no-run> p2w_gated_full_batch --exact --nocapture --ignored'"
//! ```
//!
//! Env: `P2W_OUT` (report dir, default
//! `evidence/kcrypto-v050-p2w/runs` under the worktree — legs also
//! persist their raw v1 bytes there), `P2W_SECS` (oracle-leg
//! window, default 30), `P2W_ORACLE_ROUNDS` (default 20),
//! `P2W_ORACLE_SLEEP_MS` (default 1000), `P2W_ORACLE_DIGESTS`
//! (per round, default 5). Test-only child controls (never lane
//! env): `P2W_ORACLE_STAMPS` (round-stamp file path — inside a
//! fresh exclusive 0700 dir per run), `P2W_ORACLE_FAIL_AFTER_ROUND`
//! (0-based round after which the child panics — the scripted
//! fail-child pin), `P2W_SLEEP_MS` (the reap-pin sleeper child's
//! sleep length).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

fn is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

/// Print the exact lane env-gate marker (sudo_lane.py matches the
/// complete line; any other skip text fails the body). Mirrors
/// `canary_gate.rs` / `p2bc_session.rs` / `p2d_live.rs`
/// byte-for-byte.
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

/// All four lane prerequisites (root + BTF + digest hook + sha256):
/// every P2W leg gates on exactly these, with the exact markers.
fn leg_ready(name: &str) -> bool {
    if !lane_ready(name) || !digest_hook_present(name) {
        return false;
    }
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return false;
    }
    true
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
    // The lane runs dev builds (empty pins): the explicit opt-in
    // lets elevated loads proceed (binary children inherit it via
    // `binary_command` below — no reliance on ambient env).
    // SAFETY: test process-global, set once before capture.
    unsafe { std::env::set_var("KRYPROBE_ALLOW_UNPINNED", "1") };
}

fn out_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("P2W_OUT") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../evidence/kcrypto-v050-p2w/runs")
}

fn write_report(name: &str, line: &str) {
    let dir = out_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!(
        "p2w-{}-{}.txt",
        kernel_release().replace('/', "_"),
        name
    ));
    let _ = std::fs::write(&path, line);
}

fn write_bytes(name: &str, bytes: &[u8]) {
    let dir = out_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!(
        "p2w-{}-{}.json",
        kernel_release().replace('/', "_"),
        name
    ));
    let _ = std::fs::write(&path, bytes);
}

fn window_secs() -> u64 {
    std::env::var("P2W_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(14)
}

fn oracle_rounds() -> u64 {
    std::env::var("P2W_ORACLE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9)
}

fn oracle_sleep_ms() -> u64 {
    std::env::var("P2W_ORACLE_SLEEP_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
}

fn oracle_digests() -> u64 {
    std::env::var("P2W_ORACLE_DIGESTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5)
}

/// `CLOCK_MONOTONIC` in ns via the privilege crate's clock seam
/// (ADR-0002 rule B: no direct `libc::clock_gettime` outside
/// `kryprobe-privilege`) — the same clock `live_since_ns` is
/// stamped on, so child round stamps compare directly against it.
fn monotonic_ns() -> u64 {
    kryprobe_privilege::host::monotonic_ns().expect("oracle monotonic clock")
}

/// Foreign-tgid oracle child: emits `P2W_ORACLE_DIGESTS` counted
/// sha256 digests per round, `P2W_ORACLE_ROUNDS` rounds spaced
/// `P2W_ORACLE_SLEEP_MS` apart — a same-algorithm user workload
/// spanning the window. With `P2W_ORACLE_STAMPS` set, appends one
/// `before_ns after_ns` line per round (monotonic — the parent's
/// independent in-window count). With
/// `P2W_ORACLE_FAIL_AFTER_ROUND=n`, panics after emitting round `n`
/// (0-based) — a batch emitted, then a failed worker. No-op without
/// the rounds env var.
#[test]
fn p2w_oracle_child() {
    let rounds: u64 = match std::env::var("P2W_ORACLE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        Some(v) => v,
        None => return,
    };
    let sleep_ms = oracle_sleep_ms();
    let digests = oracle_digests();
    let fail_after: Option<u64> = std::env::var("P2W_ORACLE_FAIL_AFTER_ROUND")
        .ok()
        .and_then(|v| v.parse().ok());
    let mut stamps = std::env::var("P2W_ORACLE_STAMPS").ok().map(|path| {
        std::fs::File::create(&path)
            .unwrap_or_else(|err| panic!("oracle stamps create {path}: {err}"))
    });
    // Rounds follow a fixed schedule, so a slow start or slow rounds
    // cannot move two oracles towards each other.
    let start = std::env::var("P2W_ORACLE_START_NS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(monotonic_ns);
    for round in 0..rounds {
        let due = start + round * sleep_ms * 1_000_000;
        std::thread::sleep(Duration::from_nanos(due.saturating_sub(monotonic_ns())));
        let before = monotonic_ns();
        kryprobe_testkit::alg_fixture::hash_digest("sha256", digests).expect("oracle digests land");
        let after = monotonic_ns();
        if let Some(file) = stamps.as_mut() {
            use std::io::Write as _;
            writeln!(file, "{before} {after}").expect("oracle stamps append");
        }
        if fail_after == Some(round) {
            panic!("p2w_oracle_child: injected failure after round {round}");
        }
    }
    eprintln!(
        "p2w_oracle_child: emitted {} digests in {rounds} rounds",
        rounds * digests
    );
}

/// Reap-pin sleeper child: sleeps `P2W_SLEEP_MS`, then exits 0 — the
/// bounded-reap pin kills it mid-sleep. No-op without the env var
/// (plain `cargo test` runs it as an instant pass).
#[test]
fn p2w_sleeper_child() {
    let ms: u64 = match std::env::var("P2W_SLEEP_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        Some(v) => v,
        None => return,
    };
    std::thread::sleep(Duration::from_millis(ms));
}

/// Post-kill reap grace (P2D fix2, tier-2 finding 3): a SIGKILLed
/// child reaps in milliseconds; 5 s is generous without hanging the
/// lane when a child wedges in uninterruptible kernel work.
const REAP_GRACE: Duration = Duration::from_secs(5);

/// Bounded post-kill reap: `try_wait` until `grace` elapses — never a
/// blocking `wait()`. `Ok(status)` when the child reaped; `Err`
/// names the unreaped state. The caller reports loudly (the join)
/// or abandons the handle (the drop guard below); nobody blocks.
fn reap_after_kill(child: &mut Child, grace: Duration) -> Result<ExitStatus, String> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if start.elapsed() >= grace {
                    return Err(format!("still running {grace:?} after kill"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(format!("unwaitable after kill: {err}")),
        }
    }
}

/// Child handle that kills on drop (a panicking parent must never
/// leave a noise child behind to wedge the lane).
struct KillOnDrop(Option<std::process::Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            // Bounded reap (P2D fix2, tier-2 finding 3): a drop guard
            // must never hang the lane on a D-state child — reap
            // within the grace, then abandon the handle (a parent's
            // exit reaps its unreaped children; hanging here wedges
            // every later leg behind this lane's locks).
            let _ = reap_after_kill(&mut child, REAP_GRACE);
        }
    }
}

/// Spawns the current test exe filtered to one child body. A
/// normally-exiting child prints its own libtest `test result`
/// summary; on inherited stdout that second summary trips the
/// lane's exact-summary verdict — so stdout is nulled (children's
/// diagnostics all ride stderr).
fn spawn_test_child(test: &str, env: &[(&str, String)]) -> KillOnDrop {
    let exe = std::env::current_exe().expect("current exe");
    let mut cmd = std::process::Command::new(exe);
    cmd.args([test, "--exact", "--nocapture"]);
    cmd.stdout(std::process::Stdio::null());
    for (key, value) in env {
        cmd.env(key, value);
    }
    KillOnDrop(Some(cmd.spawn().expect("spawn leg child")))
}

/// Bounded oracle join (P2D fix1, tier-2 finding 1): waits until
/// `deadline` for the child, then kills it. `Ok` iff the child
/// exited 0 — any failure or timeout is a loud `Err`, which the leg
/// turns into a panic (a failed worker never yields PASS).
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
                    return match reap_after_kill(child, REAP_GRACE) {
                        Ok(_) => Err("oracle child timed out (killed)".to_owned()),
                        Err(state) => Err(format!(
                            "oracle child timed out (killed; unreaped: {state})"
                        )),
                    };
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(format!("oracle child wait failed: {err}")),
        }
    }
}

/// Bounded wait for a binary child: polls `try_wait` until
/// `deadline` (never a blocking `wait()`), then kills and reaps
/// bounded. Returns the exit status — legs assert the exact code
/// (0/3/4 by shape), so no success requirement lives here.
fn wait_child_bounded(
    child: &mut Child,
    deadline: Instant,
    what: &str,
) -> Result<ExitStatus, String> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    return match reap_after_kill(child, REAP_GRACE) {
                        Ok(_) => Err(format!("{what} timed out (killed)")),
                        Err(state) => Err(format!("{what} timed out (killed; unreaped: {state})")),
                    };
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(format!("{what} wait failed: {err}")),
        }
    }
}

/// Builds the production binary command for one gated argv: stdout
/// and stderr piped (the rendered bytes and markers are the
/// evidence under test — drained by reader threads, never
/// inherited), dev-build pin opt-in explicit (no reliance on
/// ambient env under `sudo -E`).
fn binary_command(argv: &[&str]) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_kryprobe"));
    cmd.args(argv);
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    cmd.env("KRYPROBE_ALLOW_UNPINNED", "1");
    cmd
}

/// One drained binary child: the reader threads own the pipes (no
/// deadlock at any output size) and record every stderr line plus
/// the gate-phase markers the SIGINT legs signal on.
struct BinaryChild {
    child: KillOnDrop,
    stdout: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    stderr_lines: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    saw_canary: std::sync::Arc<AtomicBool>,
    saw_live: std::sync::Arc<AtomicBool>,
    /// Signal gate (tier-2 P2W finding 6, hardened by 6'a):
    /// the stderr reader signals only while armed; `wait` disarms
    /// under the same lock BEFORE reaping (and `Drop` disarms on
    /// every other exit path, before the `KillOnDrop` reap), so
    /// the reader's kill and the parent's reap serialize through
    /// the child owner — a delayed reader can never signal a
    /// recycled pid.
    signal_gate: std::sync::Arc<std::sync::Mutex<bool>>,
    /// Recorded read failures (tier-2 P2W finding 6'c): the reader
    /// threads record I/O and UTF-8 failures here, and `wait`
    /// panics loud on any recorded failure — never a partial
    /// harvest of a truncated buffer.
    stdout_error: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    stderr_error: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    /// Reader-thread handles: `wait` joins them (reader
    /// completion establishes drain — no quiet-slice poll).
    stdout_thread: Option<std::thread::JoinHandle<()>>,
    stderr_thread: Option<std::thread::JoinHandle<()>>,
}

/// Gated kill (tier-2 P2W finding 6): signals `pid` only while the
/// gate is armed — the check and the kill hold the gate lock, and
/// `wait` disarms under the same lock before reaping, so a kill
/// either precedes the reap (safe: the pid is still ours, a zombie
/// at worst) or never issues (a delayed reader after disarm).
/// Returns whether the kill was attempted. ESRCH (raced exit) is
/// ignored — the wait reports the real status, and the leg's shape
/// assertions fail loud on anything unexpected.
fn gated_kill(gate: &std::sync::Mutex<bool>, pid: u32, sig: i32) -> bool {
    let armed = gate.lock().expect("signal gate");
    if !*armed {
        return false;
    }
    // SAFETY: kill-by-pid of our own spawned child while the gate
    // (which `wait` disarms before reaping) proves the pid is ours.
    let _ = unsafe { libc::kill(pid as i32, sig) };
    true
}

/// Reads one stdout pipe to end (tier-2 P2W finding 6'c): the
/// bytes plus any recorded I/O failure — the error is never
/// discarded (a truncated buffer with markers present must fail
/// loud at `wait`, never harvest).
fn read_stdout_pipe(pipe: &mut impl std::io::Read) -> (Vec<u8>, Option<String>) {
    let mut buf = Vec::new();
    match pipe.read_to_end(&mut buf) {
        Ok(_) => (buf, None),
        Err(err) => (buf, Some(format!("stdout read failed: {err}"))),
    }
}

/// Drives one stderr line stream (tier-2 P2W finding 6'c): every
/// line reaches `on_line`, and the FIRST I/O or UTF-8 failure
/// records (never EOF-masks it — `map_while(Result::ok)` dropped
/// the failure and left a truncated buffer to pass with markers
/// present). Reading stops at the first failure; `wait` panics
/// loud on the recorded error instead of harvesting.
fn drive_stderr_lines(
    reader: impl std::io::BufRead,
    on_line: &mut impl FnMut(String),
) -> Option<String> {
    for item in reader.lines() {
        match item {
            Ok(line) => on_line(line),
            Err(err) => return Some(format!("stderr read failed: {err}")),
        }
    }
    None
}

/// Instant-canary delivery (tier-2 P2W finding 6'b): runs the
/// signal FIRST, publishes the flag the owner waits on SECOND. The
/// owner disarms on `wait`, which follows `wait_marker` on this
/// flag — publishing first lets the disarm land before the kill,
/// suppressing the stimulus (the R4 leg can lose its SIGINT that
/// way). Signaling first means a latched flag implies the kill was
/// attempted while the gate held the pid ours. Returns the
/// signal's outcome.
fn signal_then_publish(flag: &AtomicBool, signal: impl FnOnce() -> bool) -> bool {
    let attempted = signal();
    flag.store(true, Ordering::Relaxed);
    attempted
}

/// Joins the drained-reader handles (tier-2 P2W finding 6'c):
/// reader completion is ESTABLISHED — handles unfinished after
/// `grace`, or a failed (panicked) reader, fail LOUD (never a
/// partial harvest of half-drained buffers).
fn join_drained_readers(
    stdout_thread: &mut Option<std::thread::JoinHandle<()>>,
    stderr_thread: &mut Option<std::thread::JoinHandle<()>>,
    what: &str,
    grace: Duration,
) {
    let start = Instant::now();
    let finished = |handle: &Option<std::thread::JoinHandle<()>>| {
        handle.as_ref().is_some_and(|h| h.is_finished())
    };
    while !(finished(stdout_thread) && finished(stderr_thread)) {
        if start.elapsed() > grace {
            panic!(
                "P2W {what}: reader threads unfinished after drain grace {grace:?} — refusing a partial harvest"
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    for (name, slot) in [("stdout", stdout_thread), ("stderr", stderr_thread)] {
        if let Some(handle) = slot.take() {
            handle.join().unwrap_or_else(|_| {
                panic!("P2W {what}: {name} reader thread failed — refusing a partial harvest")
            });
        }
    }
}

impl BinaryChild {
    fn spawn(argv: &[&str]) -> Self {
        Self::spawn_with(argv, None)
    }

    /// Spawns with an instant canary signal: when `Some(sig)`, the
    /// stderr reader thread itself delivers `sig` the moment it
    /// reads the canary-phase marker (no main-thread poll hop —
    /// the R4 window is the gate's final loop-top check, tens of
    /// ms after the marker, so every scheduling slice counts).
    fn spawn_with(argv: &[&str], instant_canary_sig: Option<i32>) -> Self {
        Self::spawn_command(binary_command(argv), instant_canary_sig)
    }

    /// Spawns any piped child under the drained-reader harness:
    /// legs spawn the production binary; the read-error pin spawns
    /// a scripted shell child — the harness (drain threads, signal
    /// gate, loud `wait`) is command-agnostic.
    fn spawn_command(mut cmd: std::process::Command, instant_canary_sig: Option<i32>) -> Self {
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("spawn harnessed child");
        let pid = child.id();
        let stdout_pipe = child.stdout.take().expect("stdout pipe");
        let stderr_pipe = child.stderr.take().expect("stderr pipe");
        let stdout: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let stderr_lines: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let saw_canary = std::sync::Arc::new(AtomicBool::new(false));
        let saw_live = std::sync::Arc::new(AtomicBool::new(false));
        let signal_gate = std::sync::Arc::new(std::sync::Mutex::new(true));
        let stdout_error = std::sync::Arc::new(std::sync::Mutex::new(None));
        let stderr_error = std::sync::Arc::new(std::sync::Mutex::new(None));
        // Drain threads: stdout accumulates bytes; stderr
        // accumulates lines and latches the phase markers. Threads
        // end at EOF (child exit closes the pipes); `wait` joins
        // the handles (reader completion establishes drain). Both
        // record read failures (finding 6'c) for `wait` to fail
        // loud on — never a silent truncation.
        let out_buf = std::sync::Arc::clone(&stdout);
        let out_err = std::sync::Arc::clone(&stdout_error);
        let stdout_thread = std::thread::spawn(move || {
            let mut pipe = stdout_pipe;
            let (buf, err) = read_stdout_pipe(&mut pipe);
            *out_buf.lock().expect("stdout buffer") = buf;
            *out_err.lock().expect("stdout error") = err;
        });
        let err_buf = std::sync::Arc::clone(&stderr_lines);
        let canary_flag = std::sync::Arc::clone(&saw_canary);
        let live_flag = std::sync::Arc::clone(&saw_live);
        let gate = std::sync::Arc::clone(&signal_gate);
        let err_err = std::sync::Arc::clone(&stderr_error);
        let stderr_thread = std::thread::spawn(move || {
            let reader = std::io::BufReader::new(stderr_pipe);
            let mut signaled = false;
            let mut on_line = |line: String| {
                if line.contains("kryprobe: readiness state=canary") {
                    // Instant signal (once): the reader delivers
                    // through the signal gate — a kill either
                    // precedes the parent's reap or never issues
                    // (a delayed reader after disarm can never
                    // signal a recycled pid). The signal runs
                    // BEFORE the flag publishes (finding 6'b):
                    // the owner disarms on `wait`, which follows
                    // `wait_marker` on this flag, so publishing
                    // first could suppress the stimulus.
                    if !signaled && let Some(sig) = instant_canary_sig {
                        signaled = true;
                        signal_then_publish(&canary_flag, || gated_kill(&gate, pid, sig));
                    } else {
                        canary_flag.store(true, Ordering::Relaxed);
                    }
                }
                if line.contains("kryprobe: live canary=") {
                    live_flag.store(true, Ordering::Relaxed);
                }
                err_buf.lock().expect("stderr buffer").push(line);
            };
            let err = drive_stderr_lines(reader, &mut on_line);
            *err_err.lock().expect("stderr error") = err;
        });
        Self {
            child: KillOnDrop(Some(child)),
            stdout,
            stderr_lines,
            saw_canary,
            saw_live,
            signal_gate,
            stdout_error,
            stderr_error,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
        }
    }

    fn pid(&self) -> u32 {
        self.child.0.as_ref().expect("binary child").id()
    }

    /// Signals the child (callers send `SIGINT` only): raw
    /// `kill(2)` on the child pid (the testexe carries no signal
    /// crate — libc only, like the euid probe above). Legs call
    /// this before `wait` (program order — already serialized
    /// through the child owner, unlike the reader thread's
    /// gated kill above).
    fn signal(&self, sig: i32) {
        // SAFETY: kill-by-pid of our own spawned, unreaped child
        // (legs call this before `wait`, which takes `self`) —
        // delivery is asserted, not tolerated (ESRCH tolerance
        // lives only in the reader thread's gated kill, where the
        // exit race is real).
        let rc = unsafe { libc::kill(self.pid() as i32, sig) };
        assert_eq!(rc, 0, "signal {sig} delivered to {}", self.pid());
    }

    /// Waits bounded for the child, then harvests the drained
    /// buffers (reader completion first: the threads end at EOF,
    /// so joining them establishes drain — no quiet-slice poll).
    fn wait(mut self, deadline: Instant, what: &str) -> (ExitStatus, Vec<u8>, Vec<String>) {
        // Disarm FIRST (tier-2 P2W finding 6): under the gate lock,
        // before the reap below — orders any in-flight reader kill
        // before the reap (safe) or suppresses a delayed one.
        *self.signal_gate.lock().expect("signal gate") = false;
        let status =
            wait_child_bounded(self.child.0.as_mut().expect("binary child"), deadline, what)
                .unwrap_or_else(|msg| panic!("P2W {what}: {msg}"));
        // Reader completion (finding 6'c): EOF precedes reap, so
        // both threads exit on their own — ESTABLISH that (bounded
        // by the same 5 s grace; a wedged pipe must never hang the
        // lane), and fail loud on a grace expiry or a failed
        // reader rather than harvest half-drained buffers.
        join_drained_readers(
            &mut self.stdout_thread,
            &mut self.stderr_thread,
            what,
            Duration::from_secs(5),
        );
        // Recorded read failures (finding 6'(c)): an I/O or UTF-8
        // failure fails LOUD here — same as a grace expiry or a
        // failed join — never a partial harvest of a truncated
        // buffer that happens to carry markers.
        let stdout_err = self.stdout_error.lock().expect("stdout error").take();
        let stderr_err = self.stderr_error.lock().expect("stderr error").take();
        if stdout_err.is_some() || stderr_err.is_some() {
            panic!(
                "P2W {what}: reader hit a read failure (stdout: {}, stderr: {}) — refusing a partial harvest",
                stdout_err.as_deref().unwrap_or("ok"),
                stderr_err.as_deref().unwrap_or("ok"),
            );
        }
        let stdout = std::mem::take(&mut *self.stdout.lock().expect("stdout buffer"));
        let stderr = std::mem::take(&mut *self.stderr_lines.lock().expect("stderr buffer"));
        (status, stdout, stderr)
    }
}

impl Drop for BinaryChild {
    /// Disarms the signal gate FIRST (tier-2 P2W finding 6'a): any
    /// unwind before `wait` (a gate-marker timeout, a failed
    /// signal assert) drops the child here — the disarm precedes
    /// the `KillOnDrop` reap (field drops run after `Drop::drop`),
    /// so no reap ever lands with the gate armed and a delayed
    /// reader (its handle drops detached; it keeps its `Arc`
    /// clones until EOF) can never signal a recycled pid. Never
    /// panics (a drop during unwind must not double-panic).
    fn drop(&mut self) {
        if let Ok(mut armed) = self.signal_gate.lock() {
            *armed = false;
        }
    }
}

/// Temp-parent safety predicate (P2D fix3, tier-2 re-review
/// finding 2; owner rule hardened by fix4): safe iff the sticky
/// bit is set AND the parent owner is us or root, or the parent
/// is euid-owned and writable by neither group nor others.
fn temp_parent_safe(mode: u32, uid: u32, me: u32) -> bool {
    const S_ISVTX: u32 = 0o1000;
    const S_IWGRP: u32 = 0o020;
    const S_IWOTH: u32 = 0o002;
    (mode & S_ISVTX != 0 && (uid == me || uid == 0))
        || (uid == me && mode & (S_IWGRP | S_IWOTH) == 0)
}

/// Temp-parent gate (P2D fix3): before creating anything, verify
/// the temp parent is safe — otherwise fail LOUD (panic, never
/// skip: an unsafe parent is a hostile or misconfigured host, not
/// a missing optional prereq). Returns the vetted parent.
fn check_temp_parent_safe() -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    let parent = std::env::temp_dir();
    let md = std::fs::metadata(&parent).unwrap_or_else(|err| {
        panic!(
            "P2W stamps: temp parent {} unreadable: {err} (refusing to create stamps anywhere else)",
            parent.display()
        )
    });
    // SAFETY: idempotent getter (the `is_root` precedent).
    let me = unsafe { libc::geteuid() };
    if !temp_parent_safe(md.mode(), md.uid(), me) {
        panic!(
            "P2W stamps: refusing unsafe temp parent {} (mode {:o}, uid {}): \
             needs the sticky bit with owner you-or-root, or euid ownership \
             without group/other write — anyone else able to replace entries \
             could substitute our 0700 stamps dir",
            parent.display(),
            md.mode() & 0o7777,
            md.uid(),
        );
    }
    parent
}

/// Exclusive round-stamps dir (P2D fix2, tier-2 finding 4; gated +
/// no shared-path cleanup per fix3): a fresh `mkdtemp`-style 0700
/// directory per stamps file — `create_dir` (never replace, never
/// follow) + retry on collision — holding the `stamps.txt` the
/// oracle child writes. Crashed runs leak one small dir each for
/// the OS tmp cleaner (any same-name cleanup would need a liveness
/// proof `/proc` cannot give across PID namespaces).
struct StampsDir {
    dir: PathBuf,
    file: PathBuf,
}

impl StampsDir {
    /// Best-effort cleanup of OUR OWN exclusive dir (the stamps file
    /// rides inside). Ignored errors: a leftover is pid+nonce
    /// namespaced, never reused, reaped by the OS tmp cleaner. Never
    /// touches a shared path.
    fn remove_best_effort(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn create_stamps_dir(tag: &str) -> StampsDir {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let parent = check_temp_parent_safe();
    for _ in 0..100 {
        // Unpredictable name: monotonic ns (same-process repeats
        // disambiguated by the counter) — a pre-created collision is
        // a retry, never a reuse. Planting NEVER removes first (a
        // pre-plant deletion could eat another namespace's fixture
        // sharing our numeric pid).
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!("p2w-{tag}-{pid}-{:x}-{nonce}", monotonic_ns()));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                // `create` honors the umask — pin 0700 explicitly
                // (fresh empty dir, so nothing could enter between).
                if std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).is_err() {
                    let _ = std::fs::remove_dir_all(&dir);
                    continue;
                }
                let file = dir.join("stamps.txt");
                return StampsDir { dir, file };
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => panic!(
                "P2W stamps: cannot create exclusive dir {}: {err}",
                dir.display()
            ),
        }
    }
    panic!(
        "P2W stamps: no exclusive dir after 100 tries in {}",
        parent.display()
    );
}

/// Window guard band δ (P2D fix3, tier-2 re-review finding 1):
/// 100 ms in ns (≥100x margin over the microsecond-scale
/// read→stamp gaps at both edges — see the `p2d_live.rs`
/// justification, which this file inherits verbatim). Only rounds
/// strictly inside `(live_since+δ, window_end-δ)` count; any round
/// within δ of either edge fails INDETERMINATE (loud retry).
const WINDOW_GUARD_NS: u64 = 100_000_000;

/// In-window oracle batch (P2D fix2, tier-2 finding 1;
/// guard-banded by fix3): count ONLY rounds strictly inside
/// `(live_since+δ, window_end-δ)` — both stamps on the same
/// monotonic clock. A round within δ of either edge is
/// INDETERMINATE (`Err` — loud retry); an empty in-window batch
/// proves nothing (`Err`). `Ok((in_window_rounds, expected_digests))`.
fn in_window_batch(
    stamps: &[(u64, u64)],
    live_since: u64,
    window_end: u64,
    digests_per_round: u64,
    guard_ns: u64,
) -> Result<(u64, u64), String> {
    for (before, after) in stamps {
        if *before <= live_since.saturating_add(guard_ns)
            && *after >= live_since.saturating_sub(guard_ns)
        {
            return Err(format!(
                "INDETERMINATE — a round lands within δ={guard_ns}ns of live_since={live_since} (retry the leg)"
            ));
        }
        if *before <= window_end.saturating_add(guard_ns)
            && *after >= window_end.saturating_sub(guard_ns)
        {
            return Err(format!(
                "INDETERMINATE — a round lands within δ={guard_ns}ns of window_end={window_end} (retry the leg)"
            ));
        }
    }
    let lo = live_since.saturating_add(guard_ns);
    let hi = window_end.saturating_sub(guard_ns);
    let rounds = stamps
        .iter()
        .filter(|(before, after)| *before > lo && *after < hi)
        .count() as u64;
    if rounds == 0 {
        return Err(format!(
            "no in-window batch — every round lands outside (live_since={live_since}+δ, window_end={window_end}-δ) (the oracle proves nothing)"
        ));
    }
    Ok((rounds, rounds.saturating_mul(digests_per_round)))
}

/// `(tgid, in_window_rounds, expected_digests)` of every oracle with
/// no round in a guard band; at least one must be clear. The choice
/// uses time stamps only, before any count is compared. Any other
/// failure of any oracle fails the leg.
fn clear_batches(
    oracles: &[(u32, Vec<(u64, u64)>)],
    live_since: u64,
    window_end: u64,
    digests_per_round: u64,
    guard_ns: u64,
) -> Result<Vec<(u32, u64, u64)>, String> {
    let mut clear = Vec::new();
    let mut blocked = Vec::new();
    for (tgid, stamps) in oracles {
        match in_window_batch(stamps, live_since, window_end, digests_per_round, guard_ns) {
            Ok((rounds, digests)) => clear.push((*tgid, rounds, digests)),
            Err(msg) if msg.starts_with("INDETERMINATE") => blocked.push(msg),
            Err(msg) => return Err(msg),
        }
    }
    if clear.is_empty() {
        return Err(blocked.join("; "));
    }
    Ok(clear)
}

/// Measured counted calls of one process.
fn measured_calls(session: &kryprobe_report::ApiReturnSession, tgid: u32) -> u64 {
    session
        .rows
        .iter()
        .filter(|row| {
            row.phase == kryprobe_report::RowPhase::Measured
                && row.tgid == tgid
                && native_canary::is_counted(row, &session.readiness)
        })
        .map(|row| row.calls)
        .sum()
}

/// Latest-wins who `calls` per `key_hash` at one tgid over a
/// rendered JSON doc's observations (array order wins — the same
/// cumulative-snapshot idiom the exclusion totals use): the
/// raw/rendered-pair comparison for JSON legs.
fn json_latest_calls(doc: &serde_json::Value, tgid: u32) -> BTreeMap<u64, u64> {
    let mut latest = BTreeMap::new();
    let empty = Vec::new();
    let observations = doc
        .get("observations")
        .and_then(serde_json::Value::as_array)
        .unwrap_or(&empty);
    for obs in observations {
        let payload = obs.get("backend_payload");
        if payload
            .and_then(|p| p.get("row"))
            .and_then(serde_json::Value::as_str)
            != Some("who")
        {
            continue;
        }
        let key = payload
            .and_then(|p| p.get("key_hash"))
            .and_then(serde_json::Value::as_u64);
        let row_tgid = payload
            .and_then(|p| p.get("tgid"))
            .and_then(serde_json::Value::as_u64);
        let calls = payload
            .and_then(|p| p.get("calls"))
            .and_then(serde_json::Value::as_u64);
        if let (Some(kh), Some(row), Some(calls)) = (key, row_tgid, calls)
            && row == u64::from(tgid)
        {
            latest.insert(kh, calls);
        }
    }
    latest
}

#[path = "support/native_canary.rs"]
mod native_canary;

/// Digest-key join check (P2D fix2, tier-2 finding 2): every counted
/// digest key from the session/v1 measured rows at the oracle tgid
/// must appear — with latest-wins-consistent counts — in BOTH WHO
/// maps. `measured`/`pre` fold the session/v1 counted calls per `kh`
/// at that tgid; `raw`/`visible` are the latest-wins WHO maps.
/// Exact: both surfaces derive from the same terminal who sample,
/// so latest == pre + measured per key.
fn check_digest_keys_joined(
    measured: &BTreeMap<u64, u64>,
    pre: &BTreeMap<u64, u64>,
    raw: &BTreeMap<u64, u64>,
    visible: &BTreeMap<u64, u64>,
) -> Result<(), String> {
    if measured.is_empty() {
        return Err("no measured digest keys to join".to_owned());
    }
    for (kh, calls) in measured {
        let terminal = pre.get(kh).copied().unwrap_or(0).saturating_add(*calls);
        match raw.get(kh) {
            Some(seen) if *seen == terminal => {}
            other => {
                return Err(format!(
                    "digest key {kh:016x}: raw latest-wins {other:?} != pre+measured terminal {terminal}"
                ));
            }
        }
        match visible.get(kh) {
            Some(seen) if *seen == terminal => {}
            other => {
                return Err(format!(
                    "digest key {kh:016x}: visible latest-wins {other:?} != pre+measured terminal {terminal}"
                ));
            }
        }
    }
    Ok(())
}

/// P2D fix1 pin (tier-2 finding 1, scripted — no lane needed): a
/// child that emits a batch and then fails must fail the shared
/// join loudly (the leg turns that `Err` into a panic, never PASS),
/// and a clean child must join `Ok`. Unprivileged (plain `cargo
/// test`): AF_ALG hashing only, milliseconds of work.
#[test]
fn p2w_oracle_join_verdicts() {
    let name = "p2w_oracle_join_verdicts";
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    let stamps_dir = create_stamps_dir("pin-stamps");
    let stamps = stamps_dir.file.clone();
    // Fail direction: two rounds emitted (rounds 0-1 stamped), then
    // the injected panic — the join must report the failure.
    let mut failing = spawn_test_child(
        "p2w_oracle_child",
        &[
            ("P2W_ORACLE_ROUNDS", "3".to_owned()),
            ("P2W_ORACLE_SLEEP_MS", "1".to_owned()),
            ("P2W_ORACLE_DIGESTS", "2".to_owned()),
            ("P2W_ORACLE_FAIL_AFTER_ROUND", "1".to_owned()),
            ("P2W_ORACLE_STAMPS", stamps.to_string_lossy().into_owned()),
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
    // Success direction: one clean round joins `Ok` (the child
    // truncates the stamps file on open — no reset needed).
    let mut clean = spawn_test_child(
        "p2w_oracle_child",
        &[
            ("P2W_ORACLE_ROUNDS", "1".to_owned()),
            ("P2W_ORACLE_SLEEP_MS", "1".to_owned()),
            ("P2W_ORACLE_DIGESTS", "2".to_owned()),
            ("P2W_ORACLE_STAMPS", stamps.to_string_lossy().into_owned()),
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
    stamps_dir.remove_best_effort();
}

/// Wherever the capture goes live, one of two oracles half a round
/// apart is clear of the guard band. One oracle alone is not.
#[test]
fn p2w_oracle_pair_always_has_a_clear_batch() {
    const MS: u64 = 1_000_000;
    let rounds = |start: u64| -> Vec<(u64, u64)> {
        (0..20)
            .map(|round| {
                let before = (start + round * 1001) * MS;
                (before, before + MS)
            })
            .collect()
    };
    let pair = [(1, rounds(1000)), (2, rounds(1500))];
    let mut alone_blocked = 0;
    for live_ms in 3000..6000 {
        let (live, end) = (live_ms * MS, (live_ms + 30_000) * MS);
        let clear = clear_batches(&pair, live, end, 5, WINDOW_GUARD_NS)
            .unwrap_or_else(|msg| panic!("live at {live_ms} ms: {msg}"));
        for (tgid, count, digests) in clear {
            let stamps = &pair.iter().find(|(id, _)| *id == tgid).expect("tgid").1;
            let inside = stamps.iter().filter(|(before, _)| *before > live).count() as u64;
            assert_eq!(
                (count, digests),
                (inside, inside * 5),
                "live at {live_ms} ms"
            );
        }
        alone_blocked +=
            u32::from(in_window_batch(&pair[0].1, live, end, 5, WINDOW_GUARD_NS).is_err());
    }
    assert!(
        alone_blocked > 500,
        "one oracle hits the band: {alone_blocked}"
    );
    // No clear oracle, and an oracle with no round in the window, both fail.
    let blocked = [(1, rounds(1000)), (2, rounds(1000))];
    let err = clear_batches(&blocked, 3000 * MS, 33_000 * MS, 5, WINDOW_GUARD_NS)
        .expect_err("both in the band");
    assert!(err.contains("INDETERMINATE"), "{err}");
    let idle = (1, vec![(MS, 2 * MS)]);
    let busy = (2, rounds(1500));
    for oracles in [[idle.clone(), busy.clone()], [busy, idle]] {
        let err = clear_batches(&oracles, 3000 * MS, 33_000 * MS, 5, WINDOW_GUARD_NS)
            .expect_err("an idle oracle is not skipped");
        assert!(err.contains("no in-window batch"), "{err}");
    }
}

/// P2D fix2 pins (tier-2 finding 1, scripted — no lane needed;
/// guard-banded by fix3): the in-window batch counts ONLY rounds
/// strictly inside `(live_since+δ, window_end-δ)`; straddlers, rounds
/// within δ of either edge, and empty batches fail loud
/// (INDETERMINATE / proves-nothing). Pure — unprivileged `cargo
/// test`.
#[test]
fn p2w_window_batch_pins() {
    // Ten in-window rounds x 5 digests; one pre-window and one
    // post-window round excluded, none straddling, none in-band
    // (δ=50: countable span is (1050, 1950)).
    let mut stamps = vec![(100u64, 200u64), (2100u64, 2200u64)];
    for round in 0..10u64 {
        stamps.push((1100 + round * 80, 1150 + round * 80));
    }
    assert_eq!(
        in_window_batch(&stamps, 1000, 2000, 5, 50),
        Ok((10, 50)),
        "only strictly-inside rounds count"
    );
    // Start straddler → INDETERMINATE naming live_since.
    let err =
        in_window_batch(&[(900, 1100)], 1000, 2000, 5, 50).expect_err("start straddler fails");
    assert!(
        err.contains("INDETERMINATE") && err.contains("live_since=1000"),
        "loud start edge: {err}"
    );
    // End straddler → INDETERMINATE naming window_end.
    let err = in_window_batch(&[(1900, 2100)], 1000, 2000, 5, 50).expect_err("end straddler fails");
    assert!(
        err.contains("INDETERMINATE") && err.contains("window_end=2000"),
        "loud end edge: {err}"
    );
    // Exact edge contact is conservative: `after == window_end`
    // straddles (retry), never counted.
    let err = in_window_batch(&[(1900, 2000)], 1000, 2000, 5, 50).expect_err("edge contact fails");
    assert!(err.contains("INDETERMINATE"), "loud edge contact: {err}");
    // Below-band and above-band rounds at both edges retry.
    for (round, edge) in [
        ((850u64, 950u64), "live_since=1000"),
        ((1050u64, 1080u64), "live_since=1000"),
        ((1930u64, 1960u64), "window_end=2000"),
        ((2020u64, 2050u64), "window_end=2000"),
    ] {
        let err = in_window_batch(&[round], 1000, 2000, 5, 100).expect_err("in-band round fails");
        assert!(
            err.contains("INDETERMINATE") && err.contains(edge),
            "loud in-band round {round:?}: {err}"
        );
    }
    // Band-boundary contact is conservative: `before == live_since+δ`
    // is in-band (retry), never counted; just outside counts.
    let err = in_window_batch(&[(1100, 1150)], 1000, 2000, 5, 100)
        .expect_err("band-boundary contact fails");
    assert!(err.contains("INDETERMINATE"), "loud band contact: {err}");
    assert_eq!(
        in_window_batch(&[(1101, 1150), (1800, 1899)], 1000, 2000, 5, 100),
        Ok((2, 10)),
        "rounds just outside the band count"
    );
    // One in-band round poisons an otherwise countable batch.
    let err = in_window_batch(&[(1101, 1150), (1930, 1960)], 1000, 2000, 5, 100)
        .expect_err("mixed batch with an in-band round fails");
    assert!(err.contains("INDETERMINATE"), "loud mixed batch: {err}");
    // Empty batches fail: all pre-window, all post-window, and a
    // degenerate window no round can sit inside.
    for (stamps, live_since, window_end) in [
        (vec![(100u64, 200u64)], 1000u64, 2000u64),
        (vec![(2100u64, 2200u64)], 1000u64, 2000u64),
        (vec![(1500u64, 1600u64)], 2000u64, 1000u64),
    ] {
        let err = in_window_batch(&stamps, live_since, window_end, 5, 50).expect_err("empty fails");
        assert!(
            err.contains("no in-window batch"),
            "loud empty batch: {err}"
        );
    }
}

/// P2D fix2 pins (tier-2 finding 2, scripted — no lane needed): the
/// digest-key join passes exactly when every measured key appears
/// with latest-wins counts (pre + measured) in BOTH WHO maps —
/// absence from either map, count drift, or an empty measured set
/// all fail loud. Pure — unprivileged `cargo test`.
#[test]
fn p2w_digest_key_join_pins() {
    let measured = BTreeMap::from([(0xdeadu64, 40u64), (0xbeefu64, 10u64)]);
    let pre = BTreeMap::from([(0xdeadu64, 10u64)]);
    let terminal = BTreeMap::from([(0xdeadu64, 50u64), (0xbeefu64, 10u64)]);
    assert_eq!(
        check_digest_keys_joined(&measured, &pre, &terminal, &terminal),
        Ok(()),
        "joined keys with latest-wins counts pass"
    );
    let mut missing_raw = terminal.clone();
    missing_raw.remove(&0xdead);
    let err = check_digest_keys_joined(&measured, &pre, &missing_raw, &terminal)
        .expect_err("raw absence fails");
    assert!(
        err.contains("000000000000dead") && err.contains("raw latest-wins"),
        "loud raw absence: {err}"
    );
    let mut missing_visible = terminal.clone();
    missing_visible.remove(&0xbeef);
    let err = check_digest_keys_joined(&measured, &pre, &terminal, &missing_visible)
        .expect_err("visible absence fails");
    assert!(
        err.contains("000000000000beef") && err.contains("visible latest-wins"),
        "loud visible absence: {err}"
    );
    let mut drifted = terminal.clone();
    drifted.insert(0xdead, 49);
    let err = check_digest_keys_joined(&measured, &pre, &drifted, &terminal)
        .expect_err("count drift fails");
    assert!(err.contains("terminal 50"), "loud count drift: {err}");
    let err = check_digest_keys_joined(&BTreeMap::new(), &pre, &terminal, &terminal)
        .expect_err("empty measured fails");
    assert!(err.contains("no measured digest keys"), "loud empty: {err}");
}

/// Tier-2 P2W finding 3 pins (scripted — no lane needed): the
/// FILTERED key join fails when the counted digest key is missing
/// from the human WHO block even with a non-counted row still
/// present at the tgid (the old any-row check passed exactly this
/// shape), when the key's count drifts (swapped), and when the
/// WHO block truncates; the exact render joins. Pure —
/// unprivileged `cargo test`.
#[test]
fn p2w_filtered_key_join_negative_control() {
    let measured = BTreeMap::from([(0xdeadu64, 40u64)]);
    let pre = BTreeMap::from([(0xdeadu64, 10u64)]);
    // Missing counted key with a non-counted row still present
    // at the tgid: the old any-row check passed this; the join
    // must fail it.
    let missing = "KH TGID COMM UID CALLS OP ALGORITHM ORIGIN\nbbbbbbbbbbbbbbbb 4242 other 0 50 digest sha256 other\n";
    let rendered = human_latest_calls(missing, 4242).expect("parses");
    assert_eq!(rendered, BTreeMap::from([(0xbbbbbbbbbbbbbbbbu64, 50u64)]));
    let err = check_digest_keys_joined(&measured, &pre, &rendered, &rendered)
        .expect_err("missing counted key fails");
    assert!(
        err.contains("000000000000dead") && err.contains("raw latest-wins"),
        "loud missing key: {err}"
    );
    // Swapped count on the counted key fails.
    let swapped = "KH TGID COMM UID CALLS OP ALGORITHM ORIGIN\n000000000000dead 4242 somecomm 0 49 digest sha256 other\n";
    let rendered = human_latest_calls(swapped, 4242).expect("parses");
    let err = check_digest_keys_joined(&measured, &pre, &rendered, &rendered)
        .expect_err("swapped count fails");
    assert!(err.contains("terminal 50"), "loud count drift: {err}");
    // The exact render (pre + measured terminal) joins.
    let exact = "KH TGID COMM UID CALLS OP ALGORITHM ORIGIN\n000000000000dead 4242 somecomm 0 50 digest sha256 other\n";
    let rendered = human_latest_calls(exact, 4242).expect("parses");
    assert_eq!(
        check_digest_keys_joined(&measured, &pre, &rendered, &rendered),
        Ok(()),
        "exact filtered render joins"
    );
    // Rows at other tgids (or unknown) skip; the block ends at
    // the next section; a truncated block refuses loudly.
    let scoped = "KH TGID COMM UID CALLS OP ALGORITHM ORIGIN\n000000000000dead 9999 other 0 7 digest sha256 other\n000000000000dead unknown other 0 7 digest sha256 other\n000000000000dead 4242 somecomm 0 50 digest sha256 other\nPARTIAL: x\n";
    assert_eq!(
        human_latest_calls(scoped, 4242).expect("parses"),
        BTreeMap::from([(0xdeadu64, 50u64)]),
        "only the tgid's rows join"
    );
    let truncated = "KH TGID COMM UID CALLS OP ALGORITHM ORIGIN\n000000000000dead 4242 somecomm 0 50 digest sha256 other\n+3 more\n";
    let err = human_latest_calls(truncated, 4242).expect_err("truncation refuses");
    assert!(err.contains("truncated"), "loud truncation: {err}");
    assert!(
        human_latest_calls("WHO: none\n", 4242)
            .expect("parses")
            .is_empty(),
        "empty WHO parses empty (the join then fails the absence)"
    );
}

/// Tier-2 P2W finding 7 pins (scripted — no lane needed): the
/// shared JSON verdict helper matches exit 0/3 against an
/// EXPLICIT `complete`/`partial` status — a missing or unknown
/// status fails loudly instead of matching exit 3 by default.
/// Pure — unprivileged `cargo test`.
#[test]
fn p2w_verdict_helper_pins() {
    use std::panic::AssertUnwindSafe;
    let doc = serde_json::json!({"verdict": {"status": "partial"}});
    assert_json_exit_matches_verdict(3, &doc, "pin");
    let doc = serde_json::json!({"verdict": {"status": "complete"}});
    assert_json_exit_matches_verdict(0, &doc, "pin");
    for (code, doc) in [
        (3, serde_json::json!({"verdict": {}})),
        (3, serde_json::json!({})),
        (3, serde_json::json!({"verdict": {"status": "weird"}})),
        (0, serde_json::json!({"verdict": {"status": "partial"}})),
        (3, serde_json::json!({"verdict": {"status": "complete"}})),
    ] {
        let failed = std::panic::catch_unwind(AssertUnwindSafe(|| {
            assert_json_exit_matches_verdict(code, &doc, "pin");
        }))
        .is_err();
        assert!(failed, "exit {code} with verdict {doc:?} must fail loudly");
    }
}

/// Tier-2 P2W finding 7 pins (scripted — no lane needed): the
/// gate-time retry shape passes only when raw AND rendered agree
/// on the honest post-live cut — a contradictory JSON (the old
/// raw-only check discarded exactly this) or a non-post-live raw
/// fails loudly. Pure — unprivileged `cargo test`.
#[test]
fn p2w_retry_shape_pins() {
    use kryprobe_report::api_session::{
        ApiSessionAssembly, SessionTerminalRow, assemble_api_session,
    };
    let session = assemble_api_session(ApiSessionAssembly {
        session_id: "0123456789abcdef0123456789abcdef".to_string(),
        kernel_identity: "6.12.0-test".to_string(),
        readiness: kryprobe_report::ReadinessReceipt {
            canary_seen: 32,
            canary_expected: 32,
            counted_family: "ahash".to_string(),
            counted_op: "digest".to_string(),
            counted_algorithm: "sha256".to_string(),
            attach_coverage: kryprobe_report::AttachCoverage::Complete,
            live_since_ns: Some(2_000),
            failure_reason: None,
            foreign_error_rows: 0,
            driven_agg_calls: 40,
            driven_who_calls: 40,
            ktot_gap: Some(0),
            capture_tgid: 4242,
        },
        boundary: Vec::new(),
        pre_stamp_ns: 1_000,
        terminal_rows: vec![SessionTerminalRow {
            kh: 0xc1,
            family: 3,
            op: 5,
            result: 0,
            context: 0,
            algorithm: "sha256".to_string(),
            driver: None,
            cgroup_id: 42,
            tgid: 4242,
            uid: 1000,
            start_ns: 555,
            execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
            calls: 32,
        }],
        terminal_ns: 9_000,
        started_ns: 500,
        consistency: kryprobe_core::workload::SnapshotConsistency::Quiescent,
        terminal: kryprobe_report::ApiSessionTerminal {
            state: kryprobe_report::ApiTerminalState::Interrupted,
            stop_reason: Some("sigint".to_string()),
            ended_ns: 9_000,
        },
    })
    .expect("post-live v1 assembles");
    let agreeing = serde_json::json!({
        "verdict": {"status": "partial", "interrupted": true},
        "capture_window": {"stop_reason": "sigint"},
        "readiness": {
            "session_id": "0123456789abcdef0123456789abcdef",
            "live_since_ns": "2000",
        },
    });
    assert_eq!(
        check_post_live_retry_shape(3, &session, &agreeing),
        Ok(()),
        "the honest post-live cut retries"
    );
    // Each rendered contradiction fails (the old raw-only check
    // retried past every one of these).
    for (field, mut doc) in [
        ("status", agreeing.clone()),
        ("interrupted", agreeing.clone()),
        ("stop", agreeing.clone()),
        ("session", agreeing.clone()),
        ("live", agreeing.clone()),
    ] {
        match field {
            "status" => doc["verdict"]["status"] = serde_json::json!("complete"),
            "interrupted" => doc["verdict"]["interrupted"] = serde_json::json!(false),
            "stop" => {
                doc["capture_window"]["stop_reason"] =
                    serde_json::json!("canary_interrupted:seen=0")
            }
            "session" => {
                doc["readiness"]["session_id"] =
                    serde_json::json!("ffffffffffffffffffffffffffffffff")
            }
            _ => doc["readiness"]["live_since_ns"] = serde_json::Value::Null,
        }
        let err = check_post_live_retry_shape(3, &session, &doc)
            .expect_err("a contradictory JSON never retries");
        assert!(
            err.contains("contradict") || err.contains("does not link"),
            "loud {field} contradiction: {err}"
        );
    }
    // Non-post-live raw shapes fail too.
    let mut refused = session.clone();
    refused.readiness.live_since_ns = None;
    assert!(
        check_post_live_retry_shape(3, &refused, &agreeing).is_err(),
        "missing live_since never retries"
    );
    assert!(
        check_post_live_retry_shape(4, &session, &agreeing).is_err(),
        "exit 4 never retries"
    );
}

/// Tier-2 P2W finding 4 pins (scripted — no lane needed): leg
/// destinations are fresh per run (distinct, nonexistent,
/// namespaced paths — no reusable file for a stale run to
/// leave behind). Pure — unprivileged `cargo test`.
#[test]
fn p2w_fresh_run_path_pins() {
    let first = fresh_run_path("pin", "session-v1.json");
    let second = fresh_run_path("pin", "session-v1.json");
    assert_ne!(first, second, "no destination reuse across runs");
    for path in [&first, &second] {
        assert!(!path.exists(), "fresh destinations start absent");
        assert_eq!(
            path.parent(),
            Some(out_dir().as_path()),
            "namespaced inside the report dir"
        );
        let name = path.file_name().expect("file name").to_string_lossy();
        assert!(
            name.contains("-pin-") && name.ends_with(".session-v1.json"),
            "tag + suffix namespaced: {name}"
        );
    }
}

/// Tier-2 P2W finding 4 pins (scripted — no lane needed): the
/// run bind accepts the current run's acknowledged v1 at its own
/// capture tgid, and rejects the stale shapes — a previous run's
/// file (foreign tgid, no acknowledgement for this path) and a
/// missing acknowledgement. The old fixed-path read-back passed
/// exactly the stale shape. Pure — unprivileged `cargo test`.
#[test]
fn p2w_session_binding_pins() {
    use kryprobe_report::api_session::{
        ApiSessionAssembly, SessionTerminalRow, assemble_api_session,
    };
    use std::panic::AssertUnwindSafe;
    let session = assemble_api_session(ApiSessionAssembly {
        session_id: "0123456789abcdef0123456789abcdef".to_string(),
        kernel_identity: "6.12.0-test".to_string(),
        readiness: kryprobe_report::ReadinessReceipt {
            canary_seen: 0,
            canary_expected: 32,
            counted_family: "ahash".to_string(),
            counted_op: "digest".to_string(),
            counted_algorithm: "sha256".to_string(),
            attach_coverage: kryprobe_report::AttachCoverage::Complete,
            live_since_ns: None,
            failure_reason: Some("canary_wrong_family:skcipher".to_string()),
            foreign_error_rows: 0,
            driven_agg_calls: 8,
            driven_who_calls: 8,
            ktot_gap: Some(0),
            capture_tgid: 4242,
        },
        boundary: Vec::new(),
        pre_stamp_ns: 1_000,
        terminal_rows: vec![SessionTerminalRow {
            kh: 0xc1,
            family: 3,
            op: 5,
            result: 0,
            context: 0,
            algorithm: "sha256".to_string(),
            driver: None,
            cgroup_id: 42,
            tgid: 4242,
            uid: 1000,
            start_ns: 555,
            execution_kind: kryprobe_core::workload::ExecutionKind::Proc,
            calls: 8,
        }],
        terminal_ns: 9_000,
        started_ns: 500,
        consistency: kryprobe_core::workload::SnapshotConsistency::Unproven,
        terminal: kryprobe_report::ApiSessionTerminal {
            state: kryprobe_report::ApiTerminalState::Failed,
            stop_reason: Some("canary_wrong_family:skcipher".to_string()),
            ended_ns: 9_000,
        },
    })
    .expect("R5b-shaped v1 assembles");
    let raw_path = fresh_run_path("pin", "session-v1.json");
    let ack = format!("wrote session {}", raw_path.display());
    // The current run's acknowledged v1 binds.
    assert_session_bound_to_run(&session, &ack, 4242, &raw_path, "pin");
    // A previous run's file (foreign tgid, no ack for this path)
    // is rejected — the stale-PASS shape.
    let stale = std::panic::catch_unwind(AssertUnwindSafe(|| {
        assert_session_bound_to_run(
            &session,
            "wrote session /elsewhere/old.json",
            9999,
            &raw_path,
            "pin",
        );
    }))
    .is_err();
    assert!(stale, "stale v1 (foreign tgid, foreign ack) rejected");
    // The right tgid without this path's acknowledgement is
    // rejected too (a failed persist leaves nothing to bind).
    let unacked = std::panic::catch_unwind(AssertUnwindSafe(|| {
        assert_session_bound_to_run(&session, "some other stderr", 4242, &raw_path, "pin");
    }))
    .is_err();
    assert!(unacked, "missing acknowledgement rejected");
}

/// Tier-2 P2W finding 4' pins (scripted — no lane needed): the
/// pristine display/v1 pair binds exactly — bare AND with the
/// documented drain-statistics suffix (the real lane shape: the
/// live refusal line carries `; known drain statistics: …` while
/// the v1 stays pristine) — while the re-review's `n=`-only
/// mutant (stderr `n=6`, v1 `n=5`, in both bare and suffixed
/// clothing) FAILS the leg's exact binding — and PASSES the old
/// prefix-only assertions (the hole the fix closes: `contains` on
/// stderr plus `starts_with` on the v1 never compare the two
/// surfaces). An unknown suffix, and a missing or doubled
/// `report: live session unusable: ` line, fail loud. Pure —
/// unprivileged `cargo test`.
#[test]
fn p2w_refusal_reason_binding_pins() {
    use std::panic::AssertUnwindSafe;
    let pristine = "canary_wrong_family:family=skcipher,op=encrypt,n=5";
    let drain = "; known drain statistics: DrainStats { records: 6, queue_drops: 0, backlog_bytes: 0, busy: false }";
    let stderr = |reason: &str| {
        format!(
            "kryprobe: readiness state=canary sample=1/4\nreport: live session unusable: {reason}\nwrote session /tmp/p2w-pin/raw.json\n"
        )
    };
    let fails_binding = |stderr_text: &str| {
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            assert_refusal_reason_bound(stderr_text, pristine, "pin");
        }))
        .is_err()
    };
    // The pristine pair binds, bare and suffixed (the suffixed
    // shape is what the leg asserts on a real lane run).
    assert_refusal_reason_bound(&stderr(pristine), pristine, "pin");
    assert_refusal_reason_bound(&stderr(&format!("{pristine}{drain}")), pristine, "pin");
    // The `n=`-only mutant: identical but for the displayed
    // count — bare and suffixed.
    for mutant in [
        stderr(pristine).replace("n=5", "n=6"),
        stderr(&format!("{pristine}{drain}")).replace("n=5", "n=6"),
    ] {
        // The OLD prefix assertions pass this mutant (the hole).
        assert!(
            mutant.contains("canary_wrong_family:") && pristine.starts_with("canary_wrong_family:"),
            "prefix-only checks pass the mutant"
        );
        // The NEW exact binding fails it (the fix).
        assert!(
            fails_binding(&mutant),
            "the n=-only mutant fails: {mutant:?}"
        );
    }
    // An unknown suffix fails loud (suffixes cannot hide skew).
    assert!(
        fails_binding(&stderr(
            "canary_wrong_family:family=skcipher,op=encrypt,n=5; n=6"
        )),
        "unknown suffix fails loud"
    );
    // A missing or doubled unusable line fails loud, never binds.
    for bad in [
        "kryprobe: readiness state=canary sample=1/4\n".to_owned(),
        format!(
            "{}{}",
            stderr(pristine),
            stderr(pristine).replace("kryprobe: readiness state=canary sample=1/4\n", "")
        ),
    ] {
        assert!(
            refusal_displayed_reason(&bad).is_err(),
            "loud non-binding stderr: {bad:?}"
        );
    }
}

/// Tier-2 P2W finding 4'' pins (scripted — no lane needed): the
/// display suffix must match the COMPLETE production rendering
/// with NOTHING trailing — the fix2 `starts_with` check passes
/// the re-review's tail-smuggle mutant (a valid `DrainStats { … }`
/// followed by `; canary_wrong_family:…n=6`, a contradictory
/// second reason). The drain suffix ends at the Debug struct's
/// closing brace; the cleanup suffix matches the `finish_capture`
/// grammar fully (`cleanup also failed: ` + the `LiveError`
/// display + the `live cleanup: ` backend detail, whose parenthesized
/// detail legitimately contains `; ` inside — only trailing text
/// past the grammar fails). Truncated, overlong, and unknown
/// suffixes fail loud; pristine bare + both suffixed pairs pass.
/// Pure — unprivileged `cargo test`.
#[test]
fn p2w_refusal_suffix_exactness_pins() {
    use std::panic::AssertUnwindSafe;
    let pristine = "canary_wrong_family:family=skcipher,op=encrypt,n=5";
    let drain = "; known drain statistics: DrainStats { records: 6, queue_drops: 0, backlog_bytes: 0, busy: false }";
    // Production-shaped cleanup suffixes (`finish_capture`: the
    // `LiveError` display renders `live session …: live cleanup: …`;
    // the parenthesized backend detail legitimately holds `; ` inside).
    let cleanup_detailed = "; cleanup also failed: live session internal error: live cleanup: defect: internal: kcrypto_cleanup_drain (drain worker panicked; partial drain statistics: None; forwarded tail events: 0)";
    let cleanup_bare =
        "; cleanup also failed: live session unusable: live cleanup: exhausted: targets";
    let stderr = |reason: &str| {
        format!(
            "kryprobe: readiness state=canary sample=1/4\nreport: live session unusable: {reason}\nwrote session /tmp/p2w-pin/raw.json\n"
        )
    };
    let fails_binding = |stderr_text: &str| {
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            assert_refusal_reason_bound(stderr_text, pristine, "pin");
        }))
        .is_err()
    };
    // Pristine pairs bind: bare and both documented suffixes.
    assert_refusal_reason_bound(&stderr(pristine), pristine, "pin");
    assert_refusal_reason_bound(&stderr(&format!("{pristine}{drain}")), pristine, "pin");
    assert_refusal_reason_bound(
        &stderr(&format!("{pristine}{cleanup_detailed}")),
        pristine,
        "pin",
    );
    assert_refusal_reason_bound(
        &stderr(&format!("{pristine}{cleanup_bare}")),
        pristine,
        "pin",
    );
    // The tier-2 tail-smuggle mutant: a valid drain rendering plus
    // a contradictory second reason — the fix2 `starts_with` passes
    // this (the hole); the exact grammar fails it.
    let smuggled_drain =
        format!("{pristine}{drain}; canary_wrong_family:family=skcipher,op=encrypt,n=6");
    assert!(
        fails_binding(&stderr(&smuggled_drain)),
        "tail-smuggled drain fails: {smuggled_drain:?}"
    );
    // Same smuggle past a valid cleanup suffix fails too.
    for base in [cleanup_detailed, cleanup_bare] {
        let smuggled =
            format!("{pristine}{base}; canary_wrong_family:family=skcipher,op=encrypt,n=6");
        assert!(
            fails_binding(&stderr(&smuggled)),
            "tail-smuggled cleanup fails: {smuggled:?}"
        );
    }
    // Re-review-3 mutant: the smuggled second reason re-balanced
    // with a final `)` — the detail ends at the BALANCING paren
    // (the original one), so the smuggle trails and fails.
    let rebalanced = format!(
        "{pristine}{cleanup_detailed}; canary_wrong_family:family=skcipher,op=encrypt,n=6)"
    );
    assert!(
        fails_binding(&stderr(&rebalanced)),
        "re-balanced smuggle fails: {rebalanced:?}"
    );
    // Balanced parens INSIDE the detail are legitimate production
    // shape — a worker epoll failure mid-session keeps partial
    // statistics, rendered as `Some(DrainStats { … })` inside the
    // cleanup detail — and still bind.
    let nested_parens = format!(
        "{pristine}; cleanup also failed: live session internal error: live cleanup: defect: internal: kcrypto_cleanup_drain (epoll setup failed at poll: errno 22; partial drain statistics: Some(DrainStats {{ records: 6, queue_drops: 0, backlog_bytes: 0, busy: false }}); forwarded tail events: 3)"
    );
    assert_refusal_reason_bound(&stderr(&nested_parens), pristine, "pin");
    // Truncated, overlong, and malformed suffixes fail loud.
    for bad_suffix in [
        // Truncated drain renderings.
        "; known drain statistics: DrainStats { records: 6, queue_drops: 0, backlog_bytes: 0, busy: false",
        "; known drain statistics: DrainStats { records: 6, queue_drops: 0 }",
        "; known drain statistics: ",
        "; known drain statistics:",
        // Overlong drain renderings (nothing may trail the brace).
        "; known drain statistics: DrainStats { records: 6, queue_drops: 0, backlog_bytes: 0, busy: false } ",
        "; known drain statistics: DrainStats { records: 6, queue_drops: 0, backlog_bytes: 0, busy: false }; n=6",
        // Malformed drain values.
        "; known drain statistics: DrainStats { records: 6, queue_drops: 0, backlog_bytes: 0, busy: maybe }",
        "; known drain statistics: DrainStats { records: -1, queue_drops: 0, backlog_bytes: 0, busy: false }",
        "; known drain statistics: DrainStats { records: 6, queue_drops: 0, backlog_bytes: 0, busy: false, extra: 1 }",
        // Truncated / malformed cleanup renderings.
        "; cleanup also failed: ",
        "; cleanup also failed:",
        "; cleanup also failed: bogus",
        "; cleanup also failed: live session unusable: ",
        // Overlong cleanup (trailing past the grammar).
        "; cleanup also failed: live session unusable: live cleanup: exhausted: targets ",
        // Unknown suffix vocabulary.
        "; n=6",
        "; canary_wrong_family:family=skcipher,op=encrypt,n=6",
    ] {
        let bad = format!("{pristine}{bad_suffix}");
        assert!(
            fails_binding(&stderr(&bad)),
            "bad suffix fails loud: {bad_suffix:?}"
        );
    }
}

/// P2D fix2 pin (tier-2 finding 3, scripted — no lane needed): a
/// child outliving its deadline is killed and reaped within the
/// grace — the join reports the timeout loudly and leaves no zombie
/// behind (no blocking `wait()` remains on any path in this file).
/// Unprivileged `cargo test`; ~2 s of sleeping child.
#[test]
fn p2w_bounded_reap_pin() {
    let mut sleeper = spawn_test_child(
        "p2w_sleeper_child",
        &[("P2W_SLEEP_MS", "120000".to_owned())],
    );
    let child = sleeper.0.as_mut().expect("sleeper child");
    let err = join_oracle_child(child, Instant::now() + Duration::from_secs(2))
        .expect_err("an over-deadline child must fail the join");
    assert!(err.contains("timed out"), "loud timeout: {err}");
    assert!(
        child.try_wait().expect("reaped").is_some(),
        "the killed child reaped within the grace — no zombie left"
    );
}

/// Tier-2 P2W finding 6 pins (scripted — no lane needed): the
/// gated kill attempts while armed (signal 0: an existence check
/// only — never delivered, ESRCH ignored like a raced exit) and
/// never attempts once disarmed (the `wait` state — a delayed
/// reader after disarm cannot signal a recycled pid). Pure —
/// unprivileged `cargo test`.
#[test]
fn p2w_signal_gate_pins() {
    use std::sync::Mutex;
    let gate = Mutex::new(true);
    let me = std::process::id();
    assert!(gated_kill(&gate, me, 0), "armed gate attempts the kill");
    assert!(
        gated_kill(&gate, u32::MAX, 0),
        "armed gate attempts even on ESRCH (raced exit ignored)"
    );
    *gate.lock().expect("gate") = false;
    assert!(
        !gated_kill(&gate, me, 0),
        "disarmed gate never attempts (no syscall at all)"
    );
    assert!(
        !gated_kill(&gate, u32::MAX, 0),
        "disarmed gate stays silent on any pid"
    );
}

/// Tier-2 P2W finding 6 pin (scripted — no lane needed): the
/// rewritten `wait` harvests a fast child's full output through
/// reader completion (a usage refusal exits before any capture —
/// unprivileged-safe). Guards the completion join against
/// truncation regressions; legs assert no behavior change.
#[test]
fn p2w_binary_child_harvest_pin() {
    let binary = BinaryChild::spawn(&[
        "report",
        "--system",
        "--require-ready",
        "--session-out",
        "raw.json",
        "--format",
        "jsonl",
    ]);
    let (status, stdout, stderr) = binary.wait(Instant::now() + Duration::from_secs(60), "pin");
    assert_eq!(status.code(), Some(2), "usage refusal exits 2");
    assert!(stdout.is_empty(), "refusals render nothing");
    assert!(
        stderr.iter().any(|line| line.contains("--format")),
        "completion-joined stderr carries the refusal: {stderr:?}"
    );
}

/// Tier-2 P2W finding 6'a pin (scripted — no lane needed): an
/// unwind BEFORE `wait` (the gate-marker-timeout shape — a panic
/// while the child is owned, exactly like `wait_marker` firing
/// before `wait`) still disarms the signal gate: the drop runs
/// before the `KillOnDrop` reap, so no reap lands armed. A mutant
/// restoring the old shape (no `Drop` disarm) leaves the gate
/// armed here and fails this pin. The child is a fast usage
/// refusal (exits before any capture — unprivileged-safe).
#[test]
fn p2w_unwind_before_wait_disarms_gate() {
    use std::panic::AssertUnwindSafe;
    let binary = BinaryChild::spawn(&[
        "report",
        "--system",
        "--require-ready",
        "--session-out",
        "raw.json",
        "--format",
        "jsonl",
    ]);
    let gate = std::sync::Arc::clone(&binary.signal_gate);
    assert!(
        *gate.lock().expect("gate"),
        "the gate starts armed (the pin premise)"
    );
    // The timeout shape: the owner panics while holding the child
    // (never reaching `wait`) — the unwind drops it.
    let timeout = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _owned = binary;
        panic!("scripted gate-marker timeout");
    }));
    assert!(timeout.is_err(), "the scripted timeout unwound");
    assert!(
        !*gate.lock().expect("gate"),
        "unwind-before-wait disarms (no reap-with-armed-gate)"
    );
}

/// Tier-2 P2W finding 6'b pins (scripted — no lane needed): the
/// instant-canary helper signals BEFORE it publishes — a witness
/// inside the signal closure still sees the flag down, and the
/// flag latches only after the attempt (a latched flag implies the
/// kill was attempted while the gate held the pid ours). A mutant
/// restoring the old shape (publish-first) trips the witness and
/// fails this pin. Pure — unprivileged `cargo test`.
#[test]
fn p2w_signal_before_publish_pins() {
    // Signal-before-publish: the flag is still down while the
    // signal runs.
    let flag = AtomicBool::new(false);
    let attempted = signal_then_publish(&flag, || {
        assert!(
            !flag.load(Ordering::Relaxed),
            "the signal precedes the publish"
        );
        true
    });
    assert!(attempted, "the signal outcome returns");
    assert!(
        flag.load(Ordering::Relaxed),
        "the publish follows the attempt"
    );
    // A suppressed signal (disarmed gate) still publishes (the
    // owner must not hang in `wait_marker` on a raced exit).
    let flag = AtomicBool::new(false);
    let attempted = signal_then_publish(&flag, || false);
    assert!(!attempted, "suppression reports");
    assert!(
        flag.load(Ordering::Relaxed),
        "the marker latches even when suppressed"
    );
}

/// Tier-2 P2W finding 6'c pins (scripted — no lane needed): the
/// drain join establishes reader completion — finished handles
/// join, while an unfinished handle past the grace and a failed
/// (panicked) reader both fail LOUD (never a partial harvest). A
/// mutant restoring the old shape (grace expiry breaks out and
/// `let _ = handle.join()` ignores failures, harvesting anyway)
/// returns normally on both and fails this pin. Unprivileged
/// `cargo test` (scripted threads, no child).
#[test]
fn p2w_drain_join_loudness_pins() {
    use std::panic::AssertUnwindSafe;
    // Finished handles join (what `wait` meets after EOF).
    let mut out = Some(std::thread::spawn(|| {}));
    let mut err = Some(std::thread::spawn(|| {}));
    join_drained_readers(&mut out, &mut err, "pin", Duration::from_secs(5));
    assert!(out.is_none() && err.is_none(), "joined handles take");
    // An unfinished handle past the grace fails loud (the
    // sleeper lingers detached ~2 s; it holds nothing).
    let mut out = Some(std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(2));
    }));
    let mut err: Option<std::thread::JoinHandle<()>> = None;
    let expired = std::panic::catch_unwind(AssertUnwindSafe(|| {
        join_drained_readers(&mut out, &mut err, "pin", Duration::from_millis(50));
    }))
    .is_err();
    assert!(expired, "grace expiry fails loud (no partial harvest)");
    // A failed reader fails loud.
    let mut out = Some(std::thread::spawn(|| {}));
    let mut err = Some(std::thread::spawn(|| panic!("scripted reader failure")));
    let failed = std::panic::catch_unwind(AssertUnwindSafe(|| {
        join_drained_readers(&mut out, &mut err, "pin", Duration::from_secs(5));
    }))
    .is_err();
    assert!(failed, "a failed reader fails loud");
}

/// Tier-2 P2W finding 6'(c) pins (scripted — no lane needed): a
/// read failure is RECORDED, never EOF-masked — `read_stdout_pipe`
/// reports the I/O error beside the partial bytes, and
/// `drive_stderr_lines` delivers every line up to the FIRST I/O
/// or UTF-8 failure and reports it (the fix2 `map_while(Result::ok)`
/// dropped the failure and left a truncated buffer to pass with
/// markers present — the hole). Clean streams record nothing.
/// Pure — unprivileged `cargo test`.
#[test]
fn p2w_read_error_recording_pins() {
    use std::io::{BufReader, Read};
    // A failing stdout pipe records beside its partial bytes.
    struct FailAfter {
        bytes: Vec<u8>,
    }
    impl Read for FailAfter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.bytes.is_empty() {
                return Err(std::io::Error::other("scripted read error"));
            }
            let take = self.bytes.len().min(buf.len());
            buf[..take].copy_from_slice(&self.bytes[..take]);
            self.bytes.drain(..take);
            Ok(take)
        }
    }
    let (bytes, err) = read_stdout_pipe(&mut FailAfter {
        bytes: b"part".to_vec(),
    });
    assert_eq!(bytes, b"part", "partial bytes kept");
    assert!(
        err.is_some_and(|msg| msg.contains("scripted read error")),
        "the stdout I/O failure records"
    );
    let (bytes, err) = read_stdout_pipe(&mut &b"whole".to_vec()[..]);
    assert_eq!(bytes, b"whole");
    assert!(err.is_none(), "a clean stdout records nothing");
    // Invalid UTF-8 after valid lines: the lines deliver, the
    // failure records (never EOF-masks the truncation).
    let mut lines = Vec::new();
    let err = drive_stderr_lines(
        BufReader::new(&b"kryprobe: readiness state=canary\nwrote session /tmp/x\n\xff\n"[..]),
        &mut |line: String| lines.push(line),
    );
    assert_eq!(
        lines,
        ["kryprobe: readiness state=canary", "wrote session /tmp/x"],
        "lines before the failure deliver"
    );
    assert!(err.is_some(), "the UTF-8 failure records: {err:?}");
    // A failing stderr stream records too.
    let mut lines = Vec::new();
    let err = drive_stderr_lines(
        BufReader::new(FailAfter {
            bytes: b"first\n".to_vec(),
        }),
        &mut |line: String| lines.push(line),
    );
    assert_eq!(lines, ["first"], "the line before the failure delivers");
    assert!(err.is_some(), "the stderr I/O failure records: {err:?}");
    // A clean stream records nothing.
    let mut lines = Vec::new();
    let err = drive_stderr_lines(BufReader::new(&b"a\nb\n"[..]), &mut |line: String| {
        lines.push(line);
    });
    assert_eq!(lines, ["a", "b"]);
    assert!(err.is_none(), "a clean stderr records nothing");
}

/// Tier-2 P2W finding 6'(c) end-to-end pin (scripted — no lane
/// needed): a child whose stderr carries the required markers
/// plus the write acknowledgement and THEN an invalid (non-UTF-8)
/// line must make `wait` PANIC — never harvest the truncated
/// buffer (the re-review-2 shape: markers+ack present, buffer
/// truncated). The child is a scripted shell one-liner (exits on
/// its own — unprivileged-safe); the harness reaps it before the
/// loud failure, so no zombie escapes the pin.
#[test]
fn p2w_read_error_fails_loud_pin() {
    use std::panic::AssertUnwindSafe;
    let mut cmd = std::process::Command::new("sh");
    cmd.args([
        "-c",
        // Octal `\377`, not `\xff`: dash (CI's /bin/sh) does not
        // interpret `\xHH`, so the hex form emits literal text there
        // and the pin fails; octal is POSIX-mandated everywhere.
        "echo 'kryprobe: readiness state=canary' >&2; echo 'wrote session /tmp/p2w-pin/raw.json' >&2; printf '\\377\\n' >&2; echo body",
    ]);
    let child = BinaryChild::spawn_command(cmd, None);
    let harvested = std::panic::catch_unwind(AssertUnwindSafe(|| {
        child.wait(Instant::now() + Duration::from_secs(30), "pin")
    }));
    assert!(
        harvested.is_err(),
        "a recorded read failure panics in `wait` — never a partial harvest"
    );
}

/// P2D fix2 pin (tier-2 finding 4, scripted — no lane needed): the
/// stamps dir is exclusive (a fresh `create_dir` per call),
/// 0700, holds the stamps file, and removes on success. A
/// same-named leftover from a crashed run is never reused and
/// never removed (no recursive shared-path cleanup — the OS tmp
/// cleaner owns it). Unprivileged `cargo test`.
#[test]
fn p2w_stamps_dir_pin() {
    use std::os::unix::fs::PermissionsExt;
    let stamps = create_stamps_dir("pin");
    assert!(stamps.dir.is_dir(), "exclusive dir exists");
    let mode = std::fs::metadata(&stamps.dir)
        .expect("dir metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700, "exclusive dir is 0700");
    assert_eq!(
        stamps.file.parent(),
        Some(stamps.dir.as_path()),
        "stamps file rides inside the exclusive dir"
    );
    let again = create_stamps_dir("pin");
    assert_ne!(stamps.dir, again.dir, "no dir reuse across creates");
    assert!(
        stamps.dir.is_dir(),
        "a fresh create never removes a live peer"
    );
    // Crashed-run leftovers with FOREIGN pids — pid 1 (alive) and
    // u32::MAX (certainly dead) — in the naming shape, so a
    // regressed PID-filtered pre-clean would eat one and fail this
    // pin. Both must survive later creates byte-identical; then
    // this pin removes exactly the two paths it planted (own plants
    // only, never a scan). Planting NEVER removes first.
    let parent = stamps.dir.parent().expect("stamps parent").to_path_buf();
    let me = std::process::id();
    let run_nonce = monotonic_ns();
    let mut plants = Vec::new();
    for (pid, marker) in [(1u32, "1 1\n"), (u32::MAX, "9 9\n")] {
        let mut planted = None;
        for attempt in 0..100u32 {
            let stranded =
                parent.join(format!("p2w-pin-{pid}-deadbeef-{me}-{run_nonce}-{attempt}"));
            match std::fs::create_dir(&stranded) {
                Ok(()) => {
                    std::fs::write(stranded.join("stamps.txt"), marker).expect("plant marker");
                    planted = Some(stranded);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("plant create failed for {}: {e}", stranded.display()),
            }
        }
        plants.push(planted.expect("plant leftover (100 collision retries)"));
    }
    let after = create_stamps_dir("pin");
    for (stranded, marker) in plants.iter().zip(["1 1\n", "9 9\n"]) {
        assert_ne!(stranded, &after.dir, "no reuse of the leftover");
        assert_eq!(
            std::fs::read_to_string(stranded.join("stamps.txt")).expect("leftover readable"),
            marker,
            "a later create never removes or alters a crashed-run leftover"
        );
        std::fs::remove_dir_all(stranded).expect("pin cleans its plants");
    }
    after.remove_best_effort();
    std::fs::write(&stamps.file, "1 2\n").expect("stamps writable");
    assert_eq!(
        std::fs::read_to_string(&stamps.file).expect("stamps readable"),
        "1 2\n",
        "stamps round-trip through the exclusive file"
    );
    stamps.remove_best_effort();
    assert!(!stamps.dir.exists(), "removed on success");
    again.remove_best_effort();
    assert!(!again.dir.exists(), "removed on success");
}

/// P2D fix3 pin (tier-2 re-review finding 2, scripted — no lane
/// needed; owner rule hardened by fix4): the temp-parent safety
/// predicate accepts a sticky parent owned by us or root and an
/// euid-owned parent without group/other write, and rejects
/// everything else. Pure — unprivileged `cargo test`.
#[test]
fn p2w_temp_parent_gate_pins() {
    let me = 1000u32;
    assert!(temp_parent_safe(0o41777, 0, me), "1777 root-owned /tmp");
    assert!(temp_parent_safe(0o41755, me, me), "1755 euid-owned sticky");
    assert!(
        !temp_parent_safe(0o41777, 4242, me),
        "1777 other-owned sticky"
    );
    assert!(
        !temp_parent_safe(0o41755, 4242, me),
        "1755 other-owned sticky"
    );
    assert!(temp_parent_safe(0o40700, me, me), "0700 own");
    assert!(temp_parent_safe(0o40755, me, me), "0755 own");
    assert!(temp_parent_safe(0o40750, me, me), "0750 own");
    assert!(!temp_parent_safe(0o40770, me, me), "0770 own");
    assert!(!temp_parent_safe(0o40777, 0, me), "0777 root-owned");
    assert!(!temp_parent_safe(0o40777, me, me), "0777 own");
    assert!(!temp_parent_safe(0o40775, 4242, me), "0775 other-owned");
    assert!(!temp_parent_safe(0o40755, 4242, me), "0755 other-owned");
    assert!(!temp_parent_safe(0o40700, 4242, me), "0700 other-owned");
}

/// Reads one stamps file: every line is `before_ns after_ns` on
/// the monotonic clock, and a joined (exit-0) oracle stamped every
/// round — a short file fails loudly (a worker that stops stamping
/// but exits 0 would otherwise shrink the batch silently).
fn read_stamps(path: &std::path::Path, rounds: u64) -> Vec<(u64, u64)> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("P2W oracle: stamps unreadable {}: {err}", path.display()));
    let stamps: Vec<(u64, u64)> = text
        .lines()
        .map(|line| {
            let mut words = line.split_whitespace();
            let before: u64 = words
                .next()
                .unwrap_or_else(|| panic!("P2W oracle: bad stamp line: {line:?} in {text:?}"))
                .parse()
                .unwrap_or_else(|_| panic!("P2W oracle: bad stamp line: {line:?} in {text:?}"));
            let after: u64 = words
                .next()
                .unwrap_or_else(|| panic!("P2W oracle: bad stamp line: {line:?} in {text:?}"))
                .parse()
                .unwrap_or_else(|_| panic!("P2W oracle: bad stamp line: {line:?} in {text:?}"));
            (before, after)
        })
        .collect();
    assert_eq!(
        stamps.len() as u64,
        rounds,
        "oracle stamped every round (exit 0 + full stamps): {text:?}"
    );
    stamps
}

/// One traffic child. The legs run two, half a round apart: the
/// capture goes live at a moment no test controls, and one child
/// alone has a round in the guard band there in one run of five.
struct Oracle {
    child: KillOnDrop,
    stamps: StampsDir,
}

fn spawn_oracle(tag: &str, start_ns: u64) -> Oracle {
    let stamps = create_stamps_dir(tag);
    let child = spawn_test_child(
        "p2w_oracle_child",
        &[
            ("P2W_ORACLE_START_NS", start_ns.to_string()),
            ("P2W_ORACLE_ROUNDS", oracle_rounds().to_string()),
            ("P2W_ORACLE_SLEEP_MS", oracle_sleep_ms().to_string()),
            ("P2W_ORACLE_DIGESTS", oracle_digests().to_string()),
            (
                "P2W_ORACLE_STAMPS",
                stamps.file.to_string_lossy().into_owned(),
            ),
        ],
    );
    Oracle { child, stamps }
}

fn spawn_oracle_pair(tag: &str) -> [Oracle; 2] {
    let start = monotonic_ns();
    let half_round = oracle_sleep_ms() * 1_000_000 / 2;
    [
        spawn_oracle(tag, start),
        spawn_oracle(tag, start + half_round),
    ]
}

/// Every oracle must complete bounded with exit 0 — a child that
/// emits a batch and then fails (or hangs) fails the leg loudly
/// here, never a PASS below. Returns each tgid with its stamps.
fn join_oracle_pair(oracles: &mut [Oracle; 2]) -> Vec<(u32, Vec<(u64, u64)>)> {
    let rounds = oracle_rounds();
    let budget = Duration::from_millis(rounds.saturating_mul(oracle_sleep_ms()))
        .saturating_add(Duration::from_secs(120));
    let deadline = Instant::now() + budget;
    oracles
        .iter_mut()
        .map(|oracle| {
            let child = oracle.child.0.as_mut().expect("oracle child");
            let tgid = child.id();
            join_oracle_child(child, deadline).unwrap_or_else(|msg| panic!("P2W oracle: {msg}"));
            (tgid, read_stamps(&oracle.stamps.file, rounds))
        })
        .collect()
}

/// Reads one persisted raw session/v1 (replay-proves-persist: the
/// file must decode through the crate validator).
fn read_session(path: &std::path::Path) -> kryprobe_report::ApiReturnSession {
    let bytes = std::fs::read(path)
        .unwrap_or_else(|err| panic!("P2W: session unreadable {}: {err}", path.display()));
    kryprobe_report::ApiReturnSession::from_bytes(&bytes).expect("session/v1 replays")
}

/// Fresh per-run leg path (tier-2 P2W finding 4):
/// kernel- + tag-namespaced inside the report dir (the raw side
/// of the raw/rendered pair, archived with the leg's summary
/// line), plus pid + monotonic + counter uniqueness — a previous
/// run's file (or a failed persist leaving nothing) can never
/// satisfy a later run's read-back. Fixed reusable paths are
/// gone: every leg captures `--session-out` (and `--out`) to a
/// fresh destination, then binds it below.
fn fresh_run_path(tag: &str, suffix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = out_dir();
    let _ = std::fs::create_dir_all(&dir);
    let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(
        "p2w-{}-{}-{}-{:x}-{nonce}.{suffix}",
        kernel_release().replace('/', "_"),
        tag,
        std::process::id(),
        monotonic_ns(),
    ))
}

/// Binds one persisted v1 to the current run (tier-2 P2W finding
/// 4): the run's own stderr must acknowledge THIS path's write,
/// and the v1's capture tgid must be the current capture process
/// (the binary child's pid — the test exe's own for the
/// in-process refusal leg). A stale file from a previous run
/// carries a foreign tgid and no acknowledgement: rejected,
/// never PASS.
fn assert_session_bound_to_run(
    session: &kryprobe_report::ApiReturnSession,
    stderr_text: &str,
    expect_tgid: u32,
    raw_path: &std::path::Path,
    what: &str,
) {
    let ack = format!("wrote session {}", raw_path.display());
    assert!(
        stderr_text.contains(&ack),
        "P2W {what}: current run acknowledged its v1 persist ({ack})"
    );
    assert_eq!(
        session.readiness.capture_tgid, expect_tgid,
        "P2W {what}: v1 capture tgid binds the current run"
    );
}

/// Extracts the FULL displayed refusal reason from the current
/// `report: live session unusable: ` stderr line (tier-2 P2W
/// finding 4'): exactly one such line, and its remainder is the
/// reason the operator saw. Prefix checks alone pass an `n=`-only
/// mismatch between the display and the retained evidence, so the
/// leg compares this remainder EXACTLY against the v1
/// `failure_reason` (the tgid/path bind above still applies).
fn refusal_displayed_reason(stderr_text: &str) -> Result<String, String> {
    const PREFIX: &str = "report: live session unusable: ";
    let hits: Vec<&str> = stderr_text
        .lines()
        .filter(|line| line.starts_with(PREFIX))
        .collect();
    match hits.as_slice() {
        [line] => Ok(line[PREFIX.len()..].to_owned()),
        [] => Err("no `report: live session unusable: ` line".to_owned()),
        _ => Err(format!("{} unusable lines (want exactly one)", hits.len())),
    }
}

/// Whether `suffix` is the COMPLETE production drain rendering
/// (tier-2 P2W finding 4''): `known drain statistics: ` plus the
/// `DrainStats` Debug struct with NOTHING trailing — the struct
/// ends at its closing brace. Production renders `{stats:?}` in
/// `finish_capture`, so field order, spelling, and spacing are
/// fixed; values are decimal `u64` (no padding, no overflow) and
/// `bool`. A `starts_with` check passes a smuggled second reason
/// after a valid struct — this grammar does not.
fn suffix_is_exact_drain_stats(suffix: &str) -> bool {
    let Some(rest) = suffix.strip_prefix("known drain statistics: ") else {
        return false;
    };
    let Some(body) = rest
        .strip_prefix("DrainStats { ")
        .and_then(|rest| rest.strip_suffix(" }"))
    else {
        return false;
    };
    // Exact field grammar: `records: N, queue_drops: N,
    // backlog_bytes: N, busy: B` — four fields, this order.
    let mut fields = body.split(", ");
    let u64_field = |field: Option<&str>, name: &str| -> bool {
        let Some(value) = field
            .and_then(|field| field.strip_prefix(name))
            .and_then(|value| value.strip_prefix(": "))
        else {
            return false;
        };
        !value.is_empty()
            && !(value.len() > 1 && value.starts_with('0'))
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && value.parse::<u64>().is_ok()
    };
    if !u64_field(fields.next(), "records") {
        return false;
    }
    if !u64_field(fields.next(), "queue_drops") {
        return false;
    }
    if !u64_field(fields.next(), "backlog_bytes") {
        return false;
    }
    match fields.next() {
        Some("busy: true") | Some("busy: false") => {}
        _ => return false,
    }
    fields.next().is_none()
}

/// Whether `suffix` is the COMPLETE production cleanup rendering
/// (tier-2 P2W finding 4''): `cleanup also failed: ` plus the
/// `LiveError` display (`live session unusable: …` or `live
/// session internal error: …`) plus the production teardown
/// detail (`live cleanup: ` plus the typed `BackendError`
/// rendering `<label>: <reason>[ (<Detail>)]`), with NOTHING
/// trailing. The parenthesized detail is free-form — it
/// legitimately holds `; ` inside (the drain-failure receipt) —
/// so only text past the final `)` (or past the bare reason)
/// fails; a smuggled second reason trails there.
fn suffix_is_exact_cleanup(suffix: &str) -> bool {
    let Some(rest) = suffix.strip_prefix("cleanup also failed: ") else {
        return false;
    };
    let rest = if let Some(rest) = rest.strip_prefix("live session unusable: ") {
        rest
    } else if let Some(rest) = rest.strip_prefix("live session internal error: ") {
        rest
    } else {
        return false;
    };
    let Some(rest) = rest.strip_prefix("live cleanup: ") else {
        return false;
    };
    // Typed `BackendError` labels (kryprobe-core error.rs).
    const LABELS: [&str; 8] = [
        "defect: internal",
        "unsupported",
        "denied",
        "unstable",
        "exhausted",
        "unsafe",
        "ambiguous",
        "corrupt_input",
    ];
    let reason_part = LABELS
        .iter()
        .find_map(|label| rest.strip_prefix(label)?.strip_prefix(": "));
    let Some(reason_part) = reason_part else {
        return false;
    };
    // `<reason>` is one static token (no whitespace, no `;`, no
    // parens); an optional ` (<Detail>)` runs to the BALANCING `)`
    // with nothing trailing. Depth-counted on purpose (tier-2 P2W
    // finding 4''): the detail legitimately holds `; ` and balanced
    // parens inside (real drain-failure receipts do, e.g. an
    // `(os error N)` tail) — but the detail ENDS at the paren that
    // balances the opening one, so a smuggled second reason past it
    // (even re-balanced with a final `)`) trails and fails.
    let reason_ok = |reason: &str| {
        !reason.is_empty()
            && !reason.contains([';', '(', ')'])
            && !reason.chars().any(char::is_whitespace)
    };
    match reason_part.find(' ') {
        None => reason_ok(reason_part),
        Some(space) => {
            let (reason, wrapped) = reason_part.split_at(space);
            if !reason_ok(reason) {
                return false;
            }
            let Some(detail) = wrapped.strip_prefix(" (") else {
                return false;
            };
            let mut depth = 1u32;
            for (i, c) in detail.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            // `)` is one byte: the detail ends here.
                            return detail.len() == i + 1;
                        }
                    }
                    _ => {}
                }
            }
            false
        }
    }
}

/// Binds the displayed refusal reason to the retained v1 reason
/// (tier-2 P2W finding 4', hardened by 4''): the FULL stderr
/// reason must equal the FULL v1 `failure_reason` — modulo the
/// ONE documented display-only suffix. Production appends
/// `; known drain statistics: …` (or `; cleanup also failed: …`)
/// to the DISPLAYED reason at teardown (`finish_capture` — the
/// live lane carries drain stats, so the real refusal line HAS
/// the suffix) while the retained v1 reason stays pristine
/// R-vocabulary (which never contains `;`). So the core (before
/// `; `) compares EXACTLY — a display that alters even one core
/// value (the re-review's `n=`-only mutant) fails here — and any
/// suffix must match the COMPLETE production rendering with
/// NOTHING trailing (a smuggled second reason after a valid
/// struct fails here — the re-review-2 tail mutant).
fn assert_refusal_reason_bound(stderr_text: &str, v1_reason: &str, what: &str) {
    let displayed = refusal_displayed_reason(stderr_text)
        .unwrap_or_else(|msg| panic!("P2W {what}: {msg}: {stderr_text}"));
    let (core, suffix) = match displayed.split_once("; ") {
        Some((core, suffix)) => (core, Some(suffix)),
        None => (displayed.as_str(), None),
    };
    if let Some(suffix) = suffix {
        assert!(
            suffix_is_exact_drain_stats(suffix) || suffix_is_exact_cleanup(suffix),
            "P2W {what}: displayed suffix matches the complete production rendering exactly: {suffix:?}"
        );
    }
    assert_eq!(
        core, v1_reason,
        "P2W {what}: displayed reason binds the retained v1 reason exactly"
    );
}

/// Exit↔verdict pin for JSON legs: exit 0 iff the rendered
/// `verdict.status` reads `complete` (anything else is partial at
/// exit 3 — no other code is honest for a rendered report). The
/// status reads EXPLICITLY (tier-2 P2W finding 7): a missing or
/// unknown status never matches an exit.
fn assert_json_exit_matches_verdict(code: i32, doc: &serde_json::Value, what: &str) {
    let status = doc["verdict"]["status"].as_str().unwrap_or("?");
    assert!(
        code == 0 || code == 3,
        "P2W {what}: rendered report exits 0/3, got {code}"
    );
    assert!(
        status == "partial" || status == "complete",
        "P2W {what}: verdict status reads explicit partial/complete, got {status:?}"
    );
    assert_eq!(
        code == 0,
        status == "complete",
        "P2W {what}: exit {code} matches verdict status {status:?}"
    );
}

/// P2W full-batch leg: gated JSON capture with a same-algorithm
/// foreign oracle across the window. Proves through the production
/// binary that the gate goes 32/32 live, the independently-counted
/// in-window batch lands measured-exact in the raw v1, the
/// raw/rendered pair links by session id with latest-wins-consistent
/// digest keys, and the exit matches the rendered verdict.
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2w_gated_full_batch() {
    let name = "p2w_gated_full_batch";
    if !leg_ready(name) {
        return;
    }
    stage_object();
    let secs = window_secs();
    let digests = oracle_digests();
    let mut oracles = spawn_oracle_pair("full-stamps");
    let raw_path = fresh_run_path("full", "session-v1.json");
    let t0 = Instant::now();
    let binary = BinaryChild::spawn(&[
        "report",
        "--system",
        "--duration",
        &secs.to_string(),
        "--format",
        "json",
        "--require-ready",
        "--session-out",
        &raw_path.to_string_lossy(),
    ]);
    let own = binary.pid();
    let deadline = Instant::now() + Duration::from_secs(secs) + Duration::from_secs(180);
    let (status, stdout, stderr) = binary.wait(deadline, "full-batch capture");
    let wall_ms = t0.elapsed().as_millis();
    let code = status.code().expect("binary exits with a code");
    let stamps = join_oracle_pair(&mut oracles);
    // Raw side: the gate went 32/32 live scoped to the binary's own
    // tgid; the canary's 32 are exactly pre-live there.
    let session = read_session(&raw_path);
    // Freshness bind (finding 4): this run's ack plus the current
    // capture tgid — a stale v1 never satisfies this.
    assert_session_bound_to_run(&session, &stderr.join("\n"), own, &raw_path, "full-batch");
    assert_eq!(session.readiness.canary_seen, 32);
    assert_eq!(session.readiness.canary_expected, 32);
    assert_eq!(session.readiness.failure_reason, None);
    assert_eq!(session.readiness.capture_tgid, own);
    let live_since = session.readiness.live_since_ns.expect("live");
    assert_eq!(
        session.terminal.state,
        kryprobe_report::ApiTerminalState::Complete
    );
    let own_pre: u64 = session
        .rows
        .iter()
        .filter(|row| {
            row.phase == kryprobe_report::RowPhase::PreLive
                && row.tgid == own
                && native_canary::is_counted(row, &session.readiness)
        })
        .map(|row| row.calls)
        .sum();
    assert_eq!(own_pre, 32, "canary oracle: exactly 32 pre-live own");
    // The independently-counted in-window batch: rounds stamped
    // strictly inside `(live_since+δ, window_end-δ)` are measured
    // traffic — exactly. `window_end` is the terminal sample's own
    // wall on the same clock (no post-teardown read can admit
    // rounds after capture ended).
    let window_end = session.interval_end_ns;
    assert!(
        window_end > live_since,
        "P2W oracle: degenerate window [{live_since}, {window_end}]"
    );
    let clear = clear_batches(&stamps, live_since, window_end, digests, WINDOW_GUARD_NS)
        .unwrap_or_else(|msg| panic!("P2W oracle: {msg}"));
    for &(tgid, rounds, expected) in &clear {
        let measured = measured_calls(&session, tgid);
        assert_eq!(
            measured, expected,
            "oracle in-window batch: measured {measured} != expected {expected} \
             ({rounds} in-window rounds x {digests}; tgid={tgid} live_since={live_since} \
             window_end={window_end}): {stamps:?}"
        );
    }
    // The key joins below follow one clear oracle.
    let (oracle_tgid, _, expected_live) = clear[0];
    let measured_oracle = measured_calls(&session, oracle_tgid);
    // Rendered side: the JSON parses, links to the raw session,
    // labels its scope, and carries the oracle keys with
    // latest-wins counts; the exit matches the verdict.
    let text = String::from_utf8(stdout).expect("JSON is UTF-8");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("JSON parses");
    assert_json_exit_matches_verdict(code, &doc, "full-batch");
    assert_eq!(doc["readiness"]["session_id"], session.session_id);
    assert_eq!(
        doc["readiness"]["live_since_ns"],
        serde_json::json!(live_since.to_string())
    );
    assert_eq!(doc["readiness"]["scope"], "all-session");
    assert_eq!(doc["verdict"]["interrupted"], false);
    let mut measured_keys: BTreeMap<u64, u64> = BTreeMap::new();
    let mut pre_keys: BTreeMap<u64, u64> = BTreeMap::new();
    for row in &session.rows {
        if row.tgid != oracle_tgid || !native_canary::is_counted(row, &session.readiness) {
            continue;
        }
        let slot = if row.phase == kryprobe_report::RowPhase::Measured {
            &mut measured_keys
        } else {
            &mut pre_keys
        };
        slot.entry(row.kh)
            .and_modify(|calls| *calls = calls.saturating_add(row.calls))
            .or_insert(row.calls);
    }
    assert_eq!(
        measured_keys.values().sum::<u64>(),
        measured_oracle,
        "the joined keys carry the full asserted batch"
    );
    let rendered = json_latest_calls(&doc, oracle_tgid);
    assert!(
        !rendered.is_empty(),
        "oracle keys present in the render (tgid={oracle_tgid})"
    );
    check_digest_keys_joined(&measured_keys, &pre_keys, &rendered, &rendered.clone())
        .unwrap_or_else(|msg| panic!("P2W oracle key join: {msg} (tgid={oracle_tgid})"));
    assert!(
        stderr.iter().any(|line| line.contains("wrote session")),
        "the persist names its destination"
    );
    let line = format!(
        "P2W leg=full-batch kernel={} fips={} wall={}ms exit={code} live_since={} window_end={} oracle={} expect={} session={}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        live_since,
        window_end,
        measured_oracle,
        expected_live,
        session.session_id,
    );
    print!("{line}");
    write_report("full-batch", &line);
    for oracle in &oracles {
        oracle.stamps.remove_best_effort();
    }
}

/// Parses one rendered `excluded selftest:` totals line into
/// `(rows, calls, raw, visible, excluded)` — integers in line
/// order (the line shape is product-owned; a shape drift fails
/// the parse loudly instead of misreading).
fn parse_excluded_line(human: &str) -> (u64, u64, u64, u64, u64) {
    let line = human
        .lines()
        .find(|line| line.starts_with("excluded selftest:"))
        .expect("excluded totals line renders");
    let ints: Vec<u64> = line
        .split(|c: char| !c.is_ascii_digit())
        .filter(|word| !word.is_empty())
        .map(|word| word.parse().expect("totals are numeric"))
        .collect();
    assert_eq!(
        ints.len(),
        5,
        "totals line carries rows/calls/raw/visible/excluded: {line:?}"
    );
    (ints[0], ints[1], ints[2], ints[3], ints[4])
}

/// Latest-wins who `calls` per `key_hash` at one tgid over a
/// rendered HUMAN report's WHO block (tier-2 P2W finding 3): the
/// filtered leg's raw/rendered-pair comparison — every counted
/// digest key must appear with terminal counts, not merely any row
/// at the tgid. Scoped to the WHO block (header to the first
/// non-row line); a truncated block (`+N more`) refuses loudly —
/// a hidden key would misjoin, never silently pass.
fn human_latest_calls(human: &str, tgid: u32) -> Result<BTreeMap<u64, u64>, String> {
    let mut latest = BTreeMap::new();
    let mut in_who = false;
    for line in human.lines() {
        if !in_who {
            if line == kryprobe_report::live_render::WHO_HEADER {
                in_who = true;
            }
            continue;
        }
        if line.starts_with('+') {
            return Err(format!(
                "WHO block truncated ({line:?}) — a hidden key cannot join"
            ));
        }
        // A WHO row: eight cells, hex `KH`, numeric `CALLS`.
        // Anything else ends the block (the next section); rows at
        // other tgids (or unknown) skip.
        let cells: Vec<&str> = line.split_whitespace().collect();
        let row = if cells.len() == 8 {
            u64::from_str_radix(cells[0], 16)
                .ok()
                .zip(cells[4].parse::<u64>().ok())
        } else {
            None
        };
        let Some((kh, calls)) = row else {
            break;
        };
        if cells[1]
            .parse::<u32>()
            .is_ok_and(|row_tgid| row_tgid == tgid)
        {
            latest.insert(kh, calls);
        }
    }
    Ok(latest)
}

/// P2W exclude leg: gated human capture with `--exclude-selftest`
/// and a same-algorithm foreign oracle. Proves through the
/// production binary that the whole own-tgid pre-live population
/// hides (the canary's full traffic), every counted oracle digest
/// key renders with terminal counts (the filtered key join),
/// `raw = visible + excluded` holds on the rendered totals, the
/// raw v1 keeps every pre-filter row, and the scope/readiness
/// lines render with the exit matching the trailer.
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2w_gated_exclude_selftest() {
    let name = "p2w_gated_exclude_selftest";
    if !leg_ready(name) {
        return;
    }
    stage_object();
    let secs = window_secs();
    let digests = oracle_digests();
    let mut oracles = spawn_oracle_pair("exclude-stamps");
    let raw_path = fresh_run_path("exclude", "session-v1.json");
    let human_path = fresh_run_path("exclude", "human.txt");
    let t0 = Instant::now();
    let binary = BinaryChild::spawn(&[
        "report",
        "--system",
        "--duration",
        &secs.to_string(),
        "--format",
        "human",
        "--out",
        &human_path.to_string_lossy(),
        "--require-ready",
        "--session-out",
        &raw_path.to_string_lossy(),
        "--exclude-selftest",
    ]);
    let own = binary.pid();
    let deadline = Instant::now() + Duration::from_secs(secs) + Duration::from_secs(180);
    let (status, stdout, stderr) = binary.wait(deadline, "exclude capture");
    let wall_ms = t0.elapsed().as_millis();
    let code = status.code().expect("binary exits with a code");
    assert!(
        stdout.is_empty(),
        "file mode prints no stdout ({} bytes)",
        stdout.len()
    );
    let stamps = join_oracle_pair(&mut oracles);
    // Raw side: 32/32 live at the binary's tgid, the canary's 32
    // exactly pre-live (persisted BEFORE the render cut), and the
    // independently-counted in-window oracle batch measured-exact.
    let session = read_session(&raw_path);
    // Freshness bind (finding 4): this run's ack plus the current
    // capture tgid — a stale v1 never satisfies this.
    assert_session_bound_to_run(&session, &stderr.join("\n"), own, &raw_path, "exclude");
    assert_eq!(session.readiness.canary_seen, 32);
    assert_eq!(session.readiness.failure_reason, None);
    assert_eq!(session.readiness.capture_tgid, own);
    let live_since = session.readiness.live_since_ns.expect("live");
    assert_eq!(
        session.terminal.state,
        kryprobe_report::ApiTerminalState::Complete
    );
    let own_pre: u64 = session
        .rows
        .iter()
        .filter(|row| {
            row.phase == kryprobe_report::RowPhase::PreLive
                && row.tgid == own
                && native_canary::is_counted(row, &session.readiness)
        })
        .map(|row| row.calls)
        .sum();
    assert_eq!(own_pre, 32, "raw keeps the hidden canary rows");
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
    let window_end = session.interval_end_ns;
    assert!(
        window_end > live_since,
        "P2W oracle: degenerate window [{live_since}, {window_end}]"
    );
    let clear = clear_batches(&stamps, live_since, window_end, digests, WINDOW_GUARD_NS)
        .unwrap_or_else(|msg| panic!("P2W oracle: {msg}"));
    for &(tgid, rounds, expected) in &clear {
        let measured = measured_calls(&session, tgid);
        assert_eq!(
            measured, expected,
            "oracle in-window batch: measured {measured} != expected {expected} \
             ({rounds} in-window rounds x {digests}; tgid={tgid} live_since={live_since} \
             window_end={window_end}): {stamps:?}"
        );
    }
    // The key joins below follow one clear oracle.
    let (oracle_tgid, _, expected_live) = clear[0];
    let measured_oracle = measured_calls(&session, oracle_tgid);
    // Rendered side: the file carries the filtered tables — the
    // canary hides, the oracle stays, the totals identity holds,
    // scope + readiness render, and the exit matches the trailer.
    // Freshness bind (finding 4 audit): the human save went to
    // the fresh path and this run acknowledged it.
    assert!(
        stderr
            .iter()
            .any(|line| line.contains(&format!("wrote {}", human_path.display()))),
        "the human save acknowledges the fresh path"
    );
    let human = std::fs::read_to_string(&human_path).expect("human report saved");
    assert!(
        code == 0 || code == 3,
        "P2W exclude: rendered report exits 0/3, got {code}"
    );
    assert_eq!(
        code == 0,
        human.contains("COMPLETE\n"),
        "P2W exclude: exit {code} matches the trailer"
    );
    let (_rows, calls, raw, visible, excluded) = parse_excluded_line(&human);
    assert_eq!(calls, excluded, "calls == excluded");
    assert_eq!(raw, visible + excluded, "raw = visible + excluded");
    assert_eq!(
        excluded, own_pre_total,
        "everything own-tgid pre-live hides (idle: no spanning own key)"
    );
    // Filtered key join (tier-2 P2W finding 3): the unfiltered
    // leg's counted-key + calls check on the FILTERED output —
    // every counted oracle digest key renders with terminal
    // (pre + measured) counts, not merely any row at the tgid
    // (the oracle tgid is unfiltered, so visible == terminal).
    let mut measured_keys: BTreeMap<u64, u64> = BTreeMap::new();
    let mut pre_keys: BTreeMap<u64, u64> = BTreeMap::new();
    for row in &session.rows {
        if row.tgid != oracle_tgid || !native_canary::is_counted(row, &session.readiness) {
            continue;
        }
        let slot = if row.phase == kryprobe_report::RowPhase::Measured {
            &mut measured_keys
        } else {
            &mut pre_keys
        };
        slot.entry(row.kh)
            .and_modify(|calls| *calls = calls.saturating_add(row.calls))
            .or_insert(row.calls);
    }
    let rendered = human_latest_calls(&human, oracle_tgid)
        .unwrap_or_else(|msg| panic!("P2W exclude WHO parse: {msg} (tgid={oracle_tgid})"));
    check_digest_keys_joined(&measured_keys, &pre_keys, &rendered, &rendered)
        .unwrap_or_else(|msg| panic!("P2W exclude key join: {msg} (tgid={oracle_tgid})"));
    let renders_canary_row = human.lines().any(|line| {
        let mut cells = line.split_whitespace();
        let tgid = cells.nth(1).and_then(|word| word.parse::<u32>().ok());
        let calls = cells.last().and_then(|word| word.parse::<u64>().ok());
        tgid == Some(own) && calls == Some(32)
    });
    assert!(!renders_canary_row, "canary row hidden: {human}");
    assert!(
        human.contains("scope: aggregate rows and TOTAL are all-session (pre-live included)\n"),
        "scope label: {human}"
    );
    assert!(
        human.contains(&format!(
            "readiness: live_since_ns={live_since} session={}",
            session.session_id
        )),
        "readiness line binds the raw session: {human}"
    );
    let line = format!(
        "P2W leg=exclude kernel={} fips={} wall={}ms exit={code} excluded={excluded} visible={visible} raw={raw} oracle={measured_oracle} expect={expected_live} session={}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        session.session_id,
    );
    print!("{line}");
    write_report("exclude", &line);
    for oracle in &oracles {
        oracle.stamps.remove_best_effort();
    }
}

/// P2W workload leg: gated workload-json capture through the
/// production binary. Proves the compatible workload view gates
/// too — v4 and the raw v1 share the session id, the readiness
/// receipt carries over, rows are measured-only (no own-tgid
/// counted row survives the split), and the exit stays 3 with a
/// complete window.
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2w_gated_workload() {
    let name = "p2w_gated_workload";
    if !leg_ready(name) {
        return;
    }
    stage_object();
    let secs = 8u64;
    let raw_path = fresh_run_path("workload", "session-v1.json");
    let t0 = Instant::now();
    let binary = BinaryChild::spawn(&[
        "report",
        "--system",
        "--duration",
        &secs.to_string(),
        "--format",
        "workload-json",
        "--group-by",
        "cgroup",
        "--require-ready",
        "--session-out",
        &raw_path.to_string_lossy(),
    ]);
    let own = binary.pid();
    let deadline = Instant::now() + Duration::from_secs(secs) + Duration::from_secs(180);
    let (status, stdout, stderr) = binary.wait(deadline, "workload capture");
    let wall_ms = t0.elapsed().as_millis();
    let code = status.code().expect("binary exits with a code");
    assert_eq!(code, 3, "live workload stays partial (capture coverage)");
    // Raw side: 32/32 live, complete terminal.
    let session = read_session(&raw_path);
    // Freshness bind (finding 4): this run's ack plus the current
    // capture tgid — a stale v1 never satisfies this.
    assert_session_bound_to_run(&session, &stderr.join("\n"), own, &raw_path, "workload");
    assert_eq!(session.readiness.canary_seen, 32);
    assert_eq!(session.readiness.failure_reason, None);
    assert_eq!(session.readiness.capture_tgid, own);
    let live_since = session.readiness.live_since_ns.expect("live");
    assert_eq!(
        session.terminal.state,
        kryprobe_report::ApiTerminalState::Complete
    );
    // Rendered side: v4 shares the session id, carries the
    // receipt, and measures only (the canary never survives).
    let report = kryprobe_report::workload::report_from_bytes(&stdout).expect("v4 parses");
    assert_eq!(
        report.version,
        if session.readiness.counted_op == "digest" {
            kryprobe_report::workload::ReportVersion::V4
        } else {
            kryprobe_report::workload::ReportVersion::V5
        }
    );
    assert_eq!(report.session.session_id, session.session_id);
    assert_eq!(report.readiness.as_ref(), Some(&session.readiness));
    assert_eq!(report.pre_live_count, Some(session.pre_live_count() as u64));
    assert_eq!(report.interval.start_ns, live_since);
    let window = report.window.as_ref().expect("window");
    assert_eq!(
        window.state,
        kryprobe_report::workload::WindowState::Complete
    );
    assert_eq!(window.requested_duration_ns, Some(secs * 1_000_000_000));
    assert_eq!(window.stop_reason, None);
    assert!(
        report.rows.iter().all(|row| row.context.tgid != own
            || !(row.native.family == kryprobe_abi::kcrypto_agg::KFAM_AHASH
                && row.native.op == native_canary::op(&session.readiness)
                && row.native.algorithm == "sha256")),
        "canary rows excluded from measured aggregates"
    );
    write_bytes("workload-report-v4", &stdout);
    let line = format!(
        "P2W leg=workload kernel={} fips={} wall={}ms exit={code} live_since={} pre_live={} measured={} session={}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        live_since,
        session.pre_live_count(),
        session.measured_calls(),
        session.session_id,
    );
    print!("{line}");
    write_report("workload", &line);
}

/// Waits for one latched stderr marker (gate-phase signal timing):
/// polls every 5 ms until `timeout` — a missing marker fails loudly
/// (the child never reached the phase) instead of signaling blind.
fn wait_marker(flag: &AtomicBool, timeout: Duration, what: &str) {
    let start = Instant::now();
    while !flag.load(Ordering::Relaxed) {
        assert!(
            start.elapsed() < timeout,
            "P2W {what}: marker never arrived within {timeout:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Post-live retry shape (tier-2 P2W finding 7): the ONLY
/// retryable gate-time outcome is the honest post-live cut — raw
/// AND rendered agreeing (Interrupted, `sigint`, live declared,
/// exit 3). The gate-time retry verifies the rendered JSON agrees
/// (the post-live leg's assertions, verbatim) BEFORE discarding
/// it — a contradictory JSON is a product defect, never a lost
/// race.
fn check_post_live_retry_shape(
    code: i32,
    session: &kryprobe_report::ApiReturnSession,
    doc: &serde_json::Value,
) -> Result<(), String> {
    let stop = session
        .terminal
        .stop_reason
        .clone()
        .unwrap_or_else(|| "<none>".to_owned());
    if code != 3 {
        return Err(format!("raw code {code} is not the retryable exit 3"));
    }
    if session.terminal.state != kryprobe_report::ApiTerminalState::Interrupted {
        return Err("raw terminal is not interrupted".to_owned());
    }
    if stop != "sigint" {
        return Err(format!("raw stop {stop:?} is not the retryable sigint"));
    }
    let Some(live_since) = session.readiness.live_since_ns else {
        return Err("raw live_since is missing (never declared)".to_owned());
    };
    // Rendered agreement (the post-live leg, assertion for
    // assertion — the retry discards this JSON only when every
    // one holds).
    let status = doc
        .get("verdict")
        .and_then(|verdict| verdict.get("status"))
        .and_then(serde_json::Value::as_str);
    if status != Some("partial") {
        return Err(format!("rendered status {status:?} contradicts partial"));
    }
    let interrupted = doc
        .get("verdict")
        .and_then(|verdict| verdict.get("interrupted"))
        .and_then(serde_json::Value::as_bool);
    if interrupted != Some(true) {
        return Err(format!(
            "rendered interrupted {interrupted:?} contradicts the cut"
        ));
    }
    let rendered_stop = doc
        .get("capture_window")
        .and_then(|window| window.get("stop_reason"))
        .and_then(serde_json::Value::as_str);
    if rendered_stop != Some("sigint") {
        return Err(format!(
            "rendered stop {rendered_stop:?} contradicts sigint"
        ));
    }
    let rendered_session = doc
        .get("readiness")
        .and_then(|readiness| readiness.get("session_id"))
        .and_then(serde_json::Value::as_str);
    if rendered_session != Some(session.session_id.as_str()) {
        return Err("rendered session id does not link the raw session".to_owned());
    }
    let want_live = live_since.to_string();
    let rendered_live = doc
        .get("readiness")
        .and_then(|readiness| readiness.get("live_since_ns"))
        .and_then(serde_json::Value::as_str);
    if rendered_live != Some(want_live.as_str()) {
        return Err(format!(
            "rendered live_since_ns {rendered_live:?} contradicts {want_live}"
        ));
    }
    Ok(())
}

/// One gate-time attempt: spawns the gated binary with the
/// reader thread delivering SIGINT the instant it reads the
/// canary-phase marker, waits bounded, and harvests the exit code,
/// the raw v1, the rendered JSON, and the stderr lines. Each
/// attempt captures to a FRESH destination (finding 4 audit): a
/// retry never reads the previous attempt's v1 after a persist
/// failure — and the v1 binds to the attempt's own capture tgid
/// plus its write acknowledgement.
fn gate_time_attempt(
    secs: u64,
) -> (
    i32,
    kryprobe_report::ApiReturnSession,
    serde_json::Value,
    Vec<String>,
) {
    let raw_path = fresh_run_path("sigint-gate", "session-v1.json");
    let binary = BinaryChild::spawn_with(
        &[
            "report",
            "--system",
            "--duration",
            &secs.to_string(),
            "--format",
            "json",
            "--require-ready",
            "--session-out",
            &raw_path.to_string_lossy(),
        ],
        Some(libc::SIGINT),
    );
    let own = binary.pid();
    wait_marker(
        &binary.saw_canary,
        Duration::from_secs(120),
        "gate-time signal",
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    let (status, stdout, stderr) = binary.wait(deadline, "gate-time SIGINT capture");
    let code = status.code().expect("binary exits with a code");
    let session = read_session(&raw_path);
    assert_session_bound_to_run(&session, &stderr.join("\n"), own, &raw_path, "sigint-gate");
    let text = String::from_utf8(stdout).expect("JSON is UTF-8");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("JSON parses");
    (code, session, doc, stderr)
}

/// P2W gate-time SIGINT leg: SIGINT lands during the canary —
/// R4 (`canary_interrupted:seen=N`), exit 3, the raw v1 terminal
/// interrupted with the R4 reason, the JSON names the cut, and
/// `live_since` is null on every surface (never declared).
///
/// Bounded attempts (3): the R4 window is the gate's final
/// loop-top check — tens of ms after the canary marker — so a
/// mistimed stimulus yields an HONEST post-live outcome instead.
/// A lost race is verified as exactly that shape (Interrupted +
/// `sigint` + live declared + exit 3) before retrying, so a retry
/// can only mask stimulus timing, never a product defect — any
/// other shape fails immediately, and exhaustion fails loud.
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2w_gated_sigint_gate_time() {
    let name = "p2w_gated_sigint_gate_time";
    if !leg_ready(name) {
        return;
    }
    stage_object();
    let secs = 30u64;
    let t0 = Instant::now();
    let mut attempts = 0u32;
    let (code, session, doc, stderr) = loop {
        attempts += 1;
        let (code, session, doc, stderr) = gate_time_attempt(secs);
        let stop = session
            .terminal
            .stop_reason
            .clone()
            .unwrap_or_else(|| "<none>".to_owned());
        if stop.starts_with("canary_interrupted:seen=") {
            break (code, session, doc, stderr);
        }
        // Lost race — but verify it first: the ONLY retryable
        // shape is the honest post-live cut (a mistimed
        // stimulus) with raw AND rendered agreeing; anything
        // else is a product defect and fails now, never a
        // silent retry.
        check_post_live_retry_shape(code, &session, &doc).unwrap_or_else(|msg| {
            panic!("P2W gate-time: non-R4 outcome is not the retryable post-live shape: {msg}")
        });
        assert!(
            attempts < 3,
            "P2W gate-time: lost race 3x (post-live sigint every time — retry the leg)"
        );
        eprintln!("P2W gate-time: lost race on attempt {attempts} (post-live sigint) — retrying");
    };
    let wall_ms = t0.elapsed().as_millis();
    assert_eq!(code, 3, "R4 stays partial");
    // Raw side: interrupted terminal carrying the R4 reason, no
    // live declaration.
    assert_eq!(
        session.terminal.state,
        kryprobe_report::ApiTerminalState::Interrupted
    );
    let stop = session
        .terminal
        .stop_reason
        .as_deref()
        .expect("R4 stop reason");
    assert!(
        stop.starts_with("canary_interrupted:seen="),
        "R4 reason: {stop}"
    );
    assert_eq!(session.readiness.live_since_ns, None);
    assert_eq!(session.readiness.failure_reason.as_deref(), Some(stop));
    // Rendered side: partial + interrupted + the R4 stop, the
    // readiness object links the session with null live_since.
    assert_eq!(doc["verdict"]["status"], "partial");
    assert_eq!(doc["verdict"]["interrupted"], true);
    assert_eq!(doc["capture_window"]["stop_reason"], stop);
    assert_eq!(doc["readiness"]["session_id"], session.session_id);
    assert_eq!(doc["readiness"]["live_since_ns"], serde_json::Value::Null);
    assert!(
        stderr.iter().any(|line| line.contains(stop)),
        "stderr names the R4 reason"
    );
    let line = format!(
        "P2W leg=sigint-gate kernel={} fips={} wall={}ms exit={code} attempts={attempts} stop={stop} session={}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        session.session_id,
    );
    print!("{line}");
    write_report("sigint-gate", &line);
}

/// P2W post-live SIGINT leg: SIGINT lands mid-window after the
/// gate declared live — exit 3, the raw v1 terminal interrupted
/// with `sigint`, the JSON names the cut, and `live_since` stays
/// present (declared live is not a refusal).
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2w_gated_sigint_post_live() {
    let name = "p2w_gated_sigint_post_live";
    if !leg_ready(name) {
        return;
    }
    stage_object();
    let secs = 30u64;
    let raw_path = fresh_run_path("sigint-post", "session-v1.json");
    let t0 = Instant::now();
    let binary = BinaryChild::spawn(&[
        "report",
        "--system",
        "--duration",
        &secs.to_string(),
        "--format",
        "json",
        "--require-ready",
        "--session-out",
        &raw_path.to_string_lossy(),
    ]);
    let own = binary.pid();
    // Settle 5 s into the measurement window (far from both edges:
    // live declared, window end 25 s out), then cut it short.
    wait_marker(
        &binary.saw_live,
        Duration::from_secs(120),
        "post-live signal",
    );
    std::thread::sleep(Duration::from_secs(5));
    binary.signal(libc::SIGINT);
    let deadline = Instant::now() + Duration::from_secs(120);
    let (status, stdout, stderr) = binary.wait(deadline, "post-live SIGINT capture");
    let wall_ms = t0.elapsed().as_millis();
    let code = status.code().expect("binary exits with a code");
    assert_eq!(code, 3, "post-live SIGINT stays partial");
    // Raw side: interrupted terminal carrying `sigint`, the live
    // declaration intact.
    let session = read_session(&raw_path);
    // Freshness bind (finding 4 audit — this leg had no tgid bind
    // at all: a stale post-live v1 satisfied every assertion).
    assert_session_bound_to_run(&session, &stderr.join("\n"), own, &raw_path, "sigint-post");
    assert_eq!(
        session.terminal.state,
        kryprobe_report::ApiTerminalState::Interrupted
    );
    assert_eq!(session.terminal.stop_reason.as_deref(), Some("sigint"));
    let live_since = session.readiness.live_since_ns.expect("live");
    assert_eq!(session.readiness.failure_reason, None);
    // Rendered side: partial + interrupted + the sigint stop, the
    // readiness object links the session with live_since present.
    let text = String::from_utf8(stdout).expect("JSON is UTF-8");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("JSON parses");
    assert_eq!(doc["verdict"]["status"], "partial");
    assert_eq!(doc["verdict"]["interrupted"], true);
    assert_eq!(doc["capture_window"]["stop_reason"], "sigint");
    assert_eq!(doc["readiness"]["session_id"], session.session_id);
    assert_eq!(
        doc["readiness"]["live_since_ns"],
        serde_json::json!(live_since.to_string())
    );
    assert!(
        stderr
            .iter()
            .any(|line| line.contains("interrupted by SIGINT")),
        "stderr names the cut"
    );
    let line = format!(
        "P2W leg=sigint-post kernel={} fips={} wall={}ms exit={code} live_since={live_since} session={}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        session.session_id,
    );
    print!("{line}");
    write_report("sigint-post", &line);
}

/// P2W refusal leg: wrong-family traffic across the window refuses
/// R5b through the production argv path — typed reason, exit 4,
/// empty stdout, no `live_since` anywhere, the v1 evidence
/// persisted (all pre_live, failed terminal).
///
/// In-process dispatch (`kryprobe_cli::run` with the gated argv —
/// the identical production path: args → gated capture → refusal
/// finish), not an exec: every R-veto is own-tgid/attach-scoped,
/// so no cross-process stimulus can induce a gate refusal, while
/// an in-process skcipher thread (the P2BC precedent) refuses R5b
/// deterministically. The capture itself is a real lane capture.
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2w_gated_refusal() {
    let name = "p2w_gated_refusal";
    if !leg_ready(name) {
        return;
    }
    stage_object();
    // Fresh per-run destination (finding 4): a previous run's R5b
    // file can never satisfy this run's read-back after a
    // persistence failure — re-runs work trivially.
    let raw_path = fresh_run_path("refusal", "session-v1.json");
    // Wrong-family traffic at our own tgid across the window (the
    // P2BC precedent): the first gate polls already see skcipher
    // rows — R5b, deterministically.
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker = {
        let done = std::sync::Arc::clone(&done);
        std::thread::spawn(move || {
            let mut rounds = 0u64;
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = kryprobe_testkit::alg_fixture::skcipher_roundtrip("cbc(aes)", 1);
                rounds += 1;
            }
            eprintln!("p2w_gated_refusal: {rounds} skcipher rounds");
        })
    };
    let argv: Vec<String> = [
        "kryprobe",
        "report",
        "--system",
        "--duration",
        "8",
        "--format",
        "human",
        "--require-ready",
        "--session-out",
    ]
    .iter()
    .map(|word| word.to_string())
    .chain(std::iter::once(raw_path.to_string_lossy().into_owned()))
    .collect();
    let t0 = Instant::now();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = kryprobe_cli::run(&argv, &mut stdout, &mut stderr);
    let wall_ms = t0.elapsed().as_millis();
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = worker.join();
    assert_eq!(code, 4, "decided refusals exit 4");
    assert!(stdout.is_empty(), "refusals omit the normal report");
    let errors = String::from_utf8(stderr).expect("stderr is UTF-8");
    assert!(
        !errors.contains("live_since"),
        "live_since withheld: {errors}"
    );
    let session = read_session(&raw_path);
    // Run bind (finding 4): the current write acknowledgement
    // plus the capture tgid (the in-process capture runs at the
    // test exe's own pid) — a stale R5b file carries a foreign
    // tgid and no acknowledgement.
    assert_session_bound_to_run(&session, &errors, std::process::id(), &raw_path, "refusal");
    let reason = session
        .readiness
        .failure_reason
        .as_deref()
        .expect("R5b reason in v1");
    assert!(
        reason.starts_with("canary_wrong_family:"),
        "pristine R5b: {reason}"
    );
    // Cross-surface binding (finding 4'): the FULL displayed
    // reason binds the FULL retained reason exactly (modulo the
    // one documented display-only suffix — a display/v1 `n=`
    // mismatch fails here; the prefix checks above pass it).
    assert_refusal_reason_bound(&errors, reason, "refusal");
    assert_eq!(session.readiness.live_since_ns, None);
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
    assert_eq!(session.terminal.stop_reason.as_deref(), Some(reason));
    let line = format!(
        "P2W leg=refusal kernel={} fips={} wall={}ms exit={code} verdict=R5b pre_live={} session={}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        session.pre_live_count(),
        session.session_id,
    );
    print!("{line}");
    write_report("refusal", &line);
}

/// P2W ungated control: ordinary capture stays ungated — it
/// renders with no session evidence and no gated lines, and the
/// exit matches the verdict. The gate's loud pairings refuse at
/// exit 2 without capturing: bare `--exclude-selftest`, the gate
/// with request-lifecycle, and the gate with legacy jsonl.
#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn p2w_ungated_control() {
    let name = "p2w_ungated_control";
    if !leg_ready(name) {
        return;
    }
    stage_object();
    let secs = 8u64;
    let t0 = Instant::now();
    // Ungated JSON: renders, verdict-consistent exit, no readiness
    // object, no session persist.
    let binary = BinaryChild::spawn(&[
        "report",
        "--system",
        "--duration",
        &secs.to_string(),
        "--format",
        "json",
    ]);
    let deadline = Instant::now() + Duration::from_secs(secs) + Duration::from_secs(180);
    let (status, stdout, stderr) = binary.wait(deadline, "ungated JSON capture");
    let code = status.code().expect("binary exits with a code");
    let text = String::from_utf8(stdout).expect("JSON is UTF-8");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("JSON parses");
    assert_json_exit_matches_verdict(code, &doc, "ungated control");
    assert!(
        doc.get("readiness").is_none(),
        "ungated JSON carries no readiness key"
    );
    assert!(
        !stderr.iter().any(|line| line.contains("wrote session")),
        "ungated captures persist no session"
    );
    // Ungated human to a file: no scope/readiness lines, exit
    // matches the trailer. Fresh per-run destination (finding 4):
    // a stale human report never satisfies the read-back.
    let human_path = fresh_run_path("ungated", "human.txt");
    let binary = BinaryChild::spawn(&[
        "report",
        "--system",
        "--duration",
        &secs.to_string(),
        "--format",
        "human",
        "--out",
        &human_path.to_string_lossy(),
    ]);
    let deadline = Instant::now() + Duration::from_secs(secs) + Duration::from_secs(180);
    let (status, stdout, stderr) = binary.wait(deadline, "ungated human capture");
    let code_human = status.code().expect("binary exits with a code");
    assert!(stdout.is_empty(), "file mode prints no stdout");
    assert!(
        stderr
            .iter()
            .any(|line| line.contains(&format!("wrote {}", human_path.display()))),
        "the human save acknowledges the fresh path"
    );
    let human = std::fs::read_to_string(&human_path).expect("human report saved");
    assert!(
        code_human == 0 || code_human == 3,
        "P2W ungated: rendered report exits 0/3, got {code_human}"
    );
    assert_eq!(
        code_human == 0,
        human.contains("COMPLETE\n"),
        "P2W ungated: exit {code_human} matches the trailer"
    );
    assert!(
        !human.contains("all-session") && !human.contains("readiness:"),
        "ungated human carries no gated lines"
    );
    // Loud pairings: each refuses at exit 2 without capturing.
    for (argv, needle) in [
        (
            vec!["report", "--system", "--exclude-selftest"],
            "--exclude-selftest needs --require-ready",
        ),
        (
            vec![
                "report",
                "--system",
                "--require-ready",
                "--session-out",
                "raw.json",
                "--kcrypto-profile",
                "request-lifecycle",
            ],
            "--require-ready needs the api-returns profile",
        ),
        (
            vec![
                "report",
                "--system",
                "--require-ready",
                "--session-out",
                "raw.json",
                "--format",
                "jsonl",
            ],
            "--require-ready needs --format human",
        ),
    ] {
        let binary = BinaryChild::spawn(&argv);
        let (status, stdout, stderr) =
            binary.wait(Instant::now() + Duration::from_secs(60), "usage refusal");
        assert_eq!(
            status.code(),
            Some(2),
            "P2W ungated: {argv:?} refuses at exit 2"
        );
        assert!(stdout.is_empty(), "refusals render nothing: {argv:?}");
        assert!(
            stderr.iter().any(|line| line.contains(needle)),
            "P2W ungated: {argv:?} names its pairing ({needle})"
        );
    }
    let wall_ms = t0.elapsed().as_millis();
    let line = format!(
        "P2W leg=ungated kernel={} fips={} wall={}ms exits={code}/{code_human}/2/2/2\n",
        kernel_release(),
        fips_state(),
        wall_ms,
    );
    print!("{line}");
    write_report("ungated", &line);
}
