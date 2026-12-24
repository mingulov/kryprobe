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
//! independently-counted in-window digest batch: rounds wholly
//! inside `[live_since, window_end]` — the terminal sample's own
//! wall on the same clock (P2D fix2, tier-2 re-review finding 1) —
//! are measured traffic, exactly (a round straddling either edge
//! fails the leg INDETERMINATE — loud, retry — never a guess). The
//! oracle keys + counts match before and after the cut, and every
//! counted digest key joins both WHO maps with latest-wins counts
//! (fix2 finding 2).
//!
//! P2D fix2 also bounds the post-kill reap (finding 3 — never a
//! blocking `wait()`; grace expiry fails loud with the child state)
//! and moves the stamps file into a fresh exclusive 0700 dir per run
//! (finding 4 — no predictable shared `/tmp` path with the
//! privileged child).
//!
//! P2D fix3 (tier-2 re-review findings): a guard band δ=100ms around
//! each window edge (finding 1 — a round between the deciding read
//! and its stamp offsets the batch without crossing a timestamp edge,
//! so any round within δ of `live_since` or `window_end` fails the
//! leg INDETERMINATE — loud retry, never a guess); a temp-parent gate
//! before any stamps create (finding 2 — sticky bit, or euid-owned
//! and not world-writable, else fail loud); and no recursive cleanup
//! of shared paths at all (finding 3 — the `/proc`-based dead-peer
//! pre-clean is gone, since lookup errors prove nothing across PID
//! namespaces; nonce uniqueness + success-removal, crashed runs leak
//! one small dir each for the OS tmp cleaner).
//!
//! Lane discipline (same as P2A/P2BC): run under sudo holding BOTH
//! lane locks — one invocation per leg, locks held only around the
//! invocation:
//!
//! ```sh
//! WS=/home/user/src/m/kryprobe-ws/.worktrees/kcrypto-v050-p2d
//! flock /tmp/kryprobe-bpf-lane.lock -c "flock $WS/.artifacts/locks/kcrypto-v050-p2.lock -c \
//!   'sudo -E <path of p2d_live, printed by cargo test --no-run> p2d_exclude_selftest_live --exact --nocapture --ignored'"
//! ```
//!
//! Env: `P2D_SECS` (window, default 30), `P2D_OUT` (report dir,
//! default `evidence/kcrypto-v050-p2d/runs` under the worktree),
//! `P2D_ORACLE_ROUNDS` (default 20), `P2D_ORACLE_SLEEP_MS`
//! (default 1000), `P2D_ORACLE_DIGESTS` (per round, default 5).
//! Test-only child controls (never lane env):
//! `P2D_ORACLE_STAMPS` (round-stamp file path — inside a fresh
//! exclusive 0700 dir per run, never a predictable `/tmp` name),
//! `P2D_ORACLE_FAIL_AFTER_ROUND` (0-based round after which the
//! child panics — the scripted fail-child pin), `P2D_SLEEP_MS`
//! (the reap-pin sleeper child's sleep length).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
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
        .unwrap_or(14)
}

fn oracle_rounds() -> u64 {
    std::env::var("P2D_ORACLE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9)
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
    // Rounds follow a fixed schedule, so a slow start or slow rounds
    // cannot move two oracles towards each other.
    let start = std::env::var("P2D_ORACLE_START_NS")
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
            panic!("p2d_oracle_child: injected failure after round {round}");
        }
    }
    eprintln!(
        "p2d_oracle_child: emitted {} digests in {rounds} rounds",
        rounds * digests
    );
}

/// Reap-pin sleeper child: sleeps `P2D_SLEEP_MS`, then exits 0 — the
/// bounded-reap pin kills it mid-sleep. No-op without the env var
/// (plain `cargo test` runs it as an instant pass).
#[test]
fn p2d_sleeper_child() {
    let ms: u64 = match std::env::var("P2D_SLEEP_MS")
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
/// names the unreaped state (still running — SIGKILL is
/// uncatchable, so only D-state outlives the grace — or
/// unwaitable). The caller reports loudly (the join) or abandons the
/// handle (the drop guard below); nobody blocks on it.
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
            // within the grace, then abandon the handle. Abandoning
            // leaks at most one zombie slot until the test process
            // itself exits (a parent's exit reaps its unreaped
            // children); hanging here wedges every later leg behind
            // this lane's locks. Deliberate: loud lanes beat wedged
            // lanes.
            let _ = reap_after_kill(&mut child, REAP_GRACE);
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
                    // Bounded reap (P2D fix2, tier-2 finding 3): never
                    // a blocking `wait()` here — a D-state child
                    // reports its state loudly instead of hanging the
                    // lane past the deadline.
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

#[path = "support/native_canary.rs"]
mod native_canary;

/// Temp-parent safety predicate (P2D fix3, tier-2 re-review
/// finding 2; owner rule hardened by fix4): a stamps dir is only
/// as safe as the directory holding its entry. `mode` is the
/// parent's full `st_mode`, `uid` its owner, `me` our euid. Safe
/// iff the sticky bit is set AND the parent owner is us or root
/// (sticky lets the parent owner replace entries, so any other
/// owner is a substitution hole; root is TCB — the lane leg runs
/// as root anyway, and a root attacker owns the box regardless),
/// or the parent is euid-owned and writable by neither group nor
/// others (nobody else can reach the entry).
fn temp_parent_safe(mode: u32, uid: u32, me: u32) -> bool {
    const S_ISVTX: u32 = 0o1000;
    const S_IWGRP: u32 = 0o020;
    const S_IWOTH: u32 = 0o002;
    (mode & S_ISVTX != 0 && (uid == me || uid == 0))
        || (uid == me && mode & (S_IWGRP | S_IWOTH) == 0)
}

/// Temp-parent gate (P2D fix3, tier-2 re-review finding 2): before
/// creating anything, verify the temp parent is safe per
/// `temp_parent_safe` — otherwise fail LOUD (panic, never skip: a
/// safe TMPDIR is CI-provided, so an unsafe parent is a hostile or
/// misconfigured host, not a missing optional prereq like BTF or
/// sha256 — skipping would silently drop the leg's coverage exactly
/// when the host looks wrong). Returns the vetted parent. `metadata`
/// follows a final-component symlink, matching the resolution the
/// later `create_dir` uses.
fn check_temp_parent_safe() -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    let parent = std::env::temp_dir();
    let md = std::fs::metadata(&parent).unwrap_or_else(|err| {
        panic!(
            "P2D stamps: temp parent {} unreadable: {err} (refusing to create stamps anywhere else)",
            parent.display()
        )
    });
    // SAFETY: idempotent getter (the `is_root` precedent).
    let me = unsafe { libc::geteuid() };
    if !temp_parent_safe(md.mode(), md.uid(), me) {
        panic!(
            "P2D stamps: refusing unsafe temp parent {} (mode {:o}, uid {}): \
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
/// pre-clean dropped by fix3): a fresh `mkdtemp`-style 0700
/// directory per stamps file — `create_dir` (never replace, never
/// follow) + retry on collision — holding the `stamps.txt` the
/// oracle child writes. No predictable `/tmp` path shared with the
/// privileged child by name. The temp parent is vetted by
/// `check_temp_parent_safe` first, so the 0700 entry itself cannot
/// be replaced under us. No recursive cleanup of shared paths
/// anywhere in this file (P2D fix3, tier-2 re-review finding 3):
/// nonce uniqueness + success-removal only — a crashed run leaks one
/// small dir for the OS tmp cleaner to reap (documented tradeoff:
/// any same-name cleanup would need a liveness proof `/proc` cannot
/// give across PID namespaces).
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
        // a retry, never a reuse.
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!("p2d-{tag}-{pid}-{:x}-{nonce}", monotonic_ns()));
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
                "P2D stamps: cannot create exclusive dir {}: {err}",
                dir.display()
            ),
        }
    }
    panic!(
        "P2D stamps: no exclusive dir after 100 tries in {}",
        parent.display()
    );
}

/// Window guard band δ (P2D fix3, tier-2 re-review finding 1):
/// 100 ms in ns. Only rounds strictly inside
/// `(live_since+δ, window_end-δ)` count; any round whose
/// `[before, after]` comes within δ of either edge fails the leg
/// INDETERMINATE (loud retry, never a guess).
///
/// δ justification — both read→stamp gaps are traced syscall-only
/// paths with no sleep, I/O, or lock wait between the last map read
/// and the stamp:
///
/// - Start edge: `run_canary_phase` (`live/canary.rs`) polls
///   (`snapshot_tick` + `snapshot_who` + `snapshot_qskip` — one burst
///   of BPF map syscalls each) and stamps `live_since` with the very
///   next statement (`let stamp = clock_now()?` — one vDSO
///   `clock_gettime`). Between the last map syscall and the stamp
///   sits only the row parse + the §5 tally over a few dozen rows:
///   userspace CPU, microseconds.
/// - End edge: `finish_session` (`kcrypto_backend/session.rs`) runs
///   the terminal map reads (`terminal_rows` + `snapshot_who` +
///   `read_kqskip` + `snapshot_drops` — bounded walks over small
///   maps, one syscall per entry) and stamps
///   `snapshot.monotonic_ns` (= `window_end`) with the very next
///   statement — again one vDSO read after userspace-only folding.
///
/// Either gap is microseconds-to-sub-millisecond on a live host; 1 ms
/// is already a generous upper bound, so δ=100ms carries ≥100x
/// margin. Against the default 1000ms round spacing a band costs a
/// loud retry only when an edge phase lands within ±δ of a round
/// (~20% per edge worst case — sane: the leg passes within a retry or
/// two. Single-sided overshoot beyond δ fails LOUD (assertion FAIL,
/// not a retry); only simultaneous two-sided >100x overshoot in
/// exact cancelling alignment could false-PASS, which is negligible).
const WINDOW_GUARD_NS: u64 = 100_000_000;

/// In-window oracle batch (P2D fix2, tier-2 finding 1; guard-banded
/// by fix3): count ONLY rounds strictly inside
/// `(live_since+δ, window_end-δ)` — both stamps on the same monotonic
/// clock. A round within δ of either edge (straddling it, or sitting
/// wholly beside it inside the band — the read→stamp gap shape) is
/// INDETERMINATE (`Err` — loud retry: part or all of its digests may
/// or may not be measured, never a guess); an empty in-window batch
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

/// Digest-key join check (P2D fix2, tier-2 finding 2): every counted
/// digest key from the session/v1 measured rows at the oracle tgid
/// must appear — with latest-wins-consistent counts — in BOTH WHO
/// maps. `measured`/`pre` fold the session/v1 counted calls per `kh`
/// at that tgid; `raw`/`visible` are the latest-wins WHO maps. Exact:
/// both surfaces derive from the same terminal who sample (the
/// closing ingest upserts it latest per `(kh, tgid)`; the session
/// splits it pre/measured), so latest == pre + measured per key.
/// Map equality alone must not pass while the digest key is absent
/// from the report.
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

/// Reads one stamps file: one `before_ns after_ns` line per round.
/// A short file fails loudly.
fn read_stamps(path: &std::path::Path, rounds: u64) -> Vec<(u64, u64)> {
    let stamps_text = std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("P2D oracle: stamps unreadable {}: {err}", path.display()));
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
    let child = spawn_child(
        "p2d_oracle_child",
        &[
            ("P2D_ORACLE_START_NS", start_ns.to_string()),
            ("P2D_ORACLE_ROUNDS", oracle_rounds().to_string()),
            ("P2D_ORACLE_SLEEP_MS", oracle_sleep_ms().to_string()),
            ("P2D_ORACLE_DIGESTS", oracle_digests().to_string()),
            (
                "P2D_ORACLE_STAMPS",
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
            join_oracle_child(child, deadline).unwrap_or_else(|msg| panic!("P2D oracle: {msg}"));
            (tgid, read_stamps(&oracle.stamps.file, rounds))
        })
        .collect()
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
    let own = std::process::id();
    let mut oracles = spawn_oracle_pair("oracle-stamps");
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
    let stamps = join_oracle_pair(&mut oracles);
    // The independently-counted in-window batch: every round the
    // child stamped strictly inside `(live_since+δ, window_end-δ)`
    // (both stamps on the same monotonic clock) completed after the
    // boundary sample and before the terminal sample, so its digests
    // are measured traffic — exactly (the gate stamps `live_since`
    // after the first-seen sample; cumulative counts never
    // un-occur). A round within δ of either edge — straddling it, or
    // sitting wholly beside it inside the read→stamp gap window — is
    // INDETERMINATE: loud retry, never a guess. An empty batch proves
    // nothing, so it fails too.
    // Session/v1: the canary's 32 are exactly pre-live at our tgid
    // (the pre-live oracle); the oracle child's in-window batch is
    // exactly the independently-counted expected total.
    let session = outcome.api_session.as_ref().expect("session/v1");
    assert_eq!(session.readiness.capture_tgid, own);
    // P2D fix2 (tier-2 finding 1): bind the oracle batch to the
    // measurement window on BOTH edges. `window_end` is the terminal
    // sample's own wall — the same CLOCK_MONOTONIC the gate stamps
    // `live_since` on and the child stamps rounds on — read from the
    // outcome itself, so no post-teardown clock read can admit
    // rounds after capture ended. (The producer stamps it just after
    // the terminal map reads: a digest landing in that microsecond
    // gap with `after <= window_end` would fail the exact batch
    // assertion below — loud, never a false PASS.)
    let window_end = session.interval_end_ns;
    assert!(
        window_end > live_since,
        "P2D oracle: degenerate window [{live_since}, {window_end}] (terminal stamp not after live_since)"
    );
    let digests = oracle_digests();
    let clear = clear_batches(&stamps, live_since, window_end, digests, WINDOW_GUARD_NS)
        .unwrap_or_else(|msg| panic!("P2D oracle: {msg}: {stamps:?}"));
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
    // The oracle batch assertion (P2D fix1, window-bound by fix2):
    // measured-phase counted calls at the oracle tgid equal the
    // independently-counted in-window expected total (in-window
    // rounds x digests per round) — an asserted expected total, not
    // a captured count.
    for &(tgid, rounds, expected) in &clear {
        let measured = measured_calls(session, tgid);
        assert_eq!(
            measured,
            expected,
            "oracle in-window batch: measured {measured} != expected {expected} \
             ({rounds} in-window rounds x {digests}; tgid={tgid} live_since={live_since} \
             window_end={window_end} coverage={:?}): {stamps:?}",
            kryprobe_report::live_render::trailer_dims(&outcome.coverage)
        );
    }
    // The key joins below follow one clear oracle.
    let (oracle_tgid, _, expected_live) = clear[0];
    let measured_oracle = measured_calls(session, oracle_tgid);
    let oracle_calls: u64 = session
        .rows
        .iter()
        .filter(|row| row.tgid == oracle_tgid && native_canary::is_counted(row, &session.readiness))
        .map(|row| row.calls)
        .sum();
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
    // Key join (P2D fix2, tier-2 finding 2): the counted digest
    // key(s) from the session/v1 measured rows at the oracle tgid
    // must appear — with latest-wins-consistent counts — in BOTH the
    // raw and visible WHO maps. Map equality alone could pass on a
    // surviving co-observed key while the digest key is absent from
    // the report.
    let mut measured_keys: BTreeMap<u64, u64> = BTreeMap::new();
    let mut pre_keys: BTreeMap<u64, u64> = BTreeMap::new();
    for row in &session.rows {
        if row.tgid != oracle_tgid || !native_canary::is_counted(row, &session.readiness) {
            continue;
        }
        let slot = if row.phase == kryprobe_report::RowPhase::Measured {
            &mut measured_keys
        } else {
            // PreLive: the only other phase (two-phase enum).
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
    check_digest_keys_joined(&measured_keys, &pre_keys, &raw_oracle, &cut_oracle)
        .unwrap_or_else(|msg| panic!("P2D oracle key join: {msg} (tgid={oracle_tgid})"));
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
        "P2D leg=exclude kernel={} fips={} wall={}ms live_since={} window_end={} guard_ns={} excluded={} visible={} raw={} oracle={} oracle_live={} oracle_expect={} actual={}ns\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        live_since,
        window_end,
        WINDOW_GUARD_NS,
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
    for oracle in &oracles {
        oracle.stamps.remove_best_effort();
    }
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
    // Exclusive stamps dir (P2D fix2, tier-2 finding 4 — the same
    // pattern as the leg): the child truncates via `File::create`,
    // so one dir serves both directions.
    let stamps_dir = create_stamps_dir("pin-stamps");
    let stamps = stamps_dir.file.clone();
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
    // Success direction: one clean round joins `Ok` (the child
    // truncates the stamps file on open — no reset needed).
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
    stamps_dir.remove_best_effort();
}

/// Wherever the capture goes live, one of two oracles half a round
/// apart is clear of the guard band. One oracle alone is not.
#[test]
fn p2d_oracle_pair_always_has_a_clear_batch() {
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
fn p2d_window_batch_pins() {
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
    // P2D fix3 band cases (δ=100, window (1000, 2000)): a round
    // wholly below live_since but within δ — the deciding-read gap
    // shape — retries instead of silently counting as pre-window.
    let err = in_window_batch(&[(850, 950)], 1000, 2000, 5, 100).expect_err("below-band fails");
    assert!(
        err.contains("INDETERMINATE") && err.contains("live_since=1000"),
        "loud below-band round: {err}"
    );
    // A round wholly above live_since but within δ — the same gap on
    // the inside — retries instead of counting.
    let err = in_window_batch(&[(1050, 1080)], 1000, 2000, 5, 100).expect_err("above-band fails");
    assert!(
        err.contains("INDETERMINATE") && err.contains("live_since=1000"),
        "loud above-band round: {err}"
    );
    // Mirror at the end edge: wholly below window_end but within δ.
    let err = in_window_batch(&[(1930, 1960)], 1000, 2000, 5, 100).expect_err("end-band fails");
    assert!(
        err.contains("INDETERMINATE") && err.contains("window_end=2000"),
        "loud end-band round: {err}"
    );
    // Band-boundary contact is conservative: `before == live_since+δ`
    // is in-band (retry), never counted.
    let err = in_window_batch(&[(1100, 1150)], 1000, 2000, 5, 100)
        .expect_err("band-boundary contact fails");
    assert!(err.contains("INDETERMINATE"), "loud band contact: {err}");
    // Just outside the band counts: (1101, 1150) clears lo=1100 and
    // hi=1900.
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
fn p2d_digest_key_join_pins() {
    let measured = BTreeMap::from([(0xdeadu64, 40u64), (0xbeefu64, 10u64)]);
    let pre = BTreeMap::from([(0xdeadu64, 10u64)]);
    let terminal = BTreeMap::from([(0xdeadu64, 50u64), (0xbeefu64, 10u64)]);
    assert_eq!(
        check_digest_keys_joined(&measured, &pre, &terminal, &terminal),
        Ok(()),
        "joined keys with latest-wins counts pass"
    );
    // Absent from the raw map → loud, naming raw.
    let mut missing_raw = terminal.clone();
    missing_raw.remove(&0xdead);
    let err = check_digest_keys_joined(&measured, &pre, &missing_raw, &terminal)
        .expect_err("raw absence fails");
    assert!(
        err.contains("000000000000dead") && err.contains("raw latest-wins"),
        "loud raw absence: {err}"
    );
    // Absent from the visible map → loud, naming visible (map
    // equality alone would still pass here — the join catches it).
    let mut missing_visible = terminal.clone();
    missing_visible.remove(&0xbeef);
    let err = check_digest_keys_joined(&measured, &pre, &terminal, &missing_visible)
        .expect_err("visible absence fails");
    assert!(
        err.contains("000000000000beef") && err.contains("visible latest-wins"),
        "loud visible absence: {err}"
    );
    // Count drift (stale latest-wins) → loud.
    let mut drifted = terminal.clone();
    drifted.insert(0xdead, 49);
    let err = check_digest_keys_joined(&measured, &pre, &drifted, &terminal)
        .expect_err("count drift fails");
    assert!(err.contains("terminal 50"), "loud count drift: {err}");
    // Empty measured set → loud (nothing joined proves nothing).
    let err = check_digest_keys_joined(&BTreeMap::new(), &pre, &terminal, &terminal)
        .expect_err("empty measured fails");
    assert!(err.contains("no measured digest keys"), "loud empty: {err}");
}

/// P2D fix2 pin (tier-2 finding 3, scripted — no lane needed): a
/// child outliving its deadline is killed and reaped within the
/// grace — the join reports the timeout loudly and leaves no zombie
/// behind (no blocking `wait()` remains on any path in this file —
/// grep `\.wait\(\)`: only `try_wait`). The grace-expiry branch
/// itself (SIGKILL survived — D-state only, uncatchable) is
/// code-argued: it returns `Err` with the child state, never blocks.
/// Unprivileged `cargo test`; ~2 s of sleeping child.
#[test]
fn p2d_bounded_reap_pin() {
    let mut sleeper = spawn_child(
        "p2d_sleeper_child",
        &[("P2D_SLEEP_MS", "120000".to_owned())],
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

/// P2D fix2 pin (tier-2 finding 4, scripted — no lane needed;
/// pre-clean dropped by fix3): the stamps dir is exclusive (a fresh
/// `create_dir` per call — a second create never reuses the first),
/// 0700, holds the stamps file, and removes on success. A same-named
/// leftover from a crashed run is never reused (the nonce differs)
/// and never removed (no recursive shared-path cleanup — the OS tmp
/// cleaner owns it). Unprivileged `cargo test`.
#[test]
fn p2d_stamps_dir_pin() {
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
    // Crashed-run simulation (tier-2 finding 3): leftovers with
    // FOREIGN pids — pid 1 (alive) and u32::MAX (certainly dead) —
    // planted in the naming shape, so a regressed PID-filtered
    // pre-clean (which exempted live pids) would eat one and fail
    // this pin. Both must survive later creates byte-identical;
    // then this pin removes exactly the two paths it planted (no
    // enumeration, no pid parsing — own plants only, never a scan).
    let parent = stamps.dir.parent().expect("stamps parent").to_path_buf();
    // The foreign pid stays in the pid slot (that is what a
    // regressed PID-filtered pre-clean would parse); our own pid
    // plus a per-run nonce ride the tail so concurrent pin runs
    // sharing TMPDIR plant disjoint names (tier-1 fix5 note).
    // Planting NEVER removes first (tier-2 re-review-5 finding 1:
    // a pre-plant deletion could eat another namespace's fixture
    // sharing our numeric pid) — a stale plant from our own
    // crashed run simply never collides (fresh nonce per pin
    // run), and the OS tmp cleaner reaps it.
    let me = std::process::id();
    let run_nonce = monotonic_ns();
    let mut plants = Vec::new();
    for (pid, marker) in [(1u32, "1 1\n"), (u32::MAX, "9 9\n")] {
        let mut planted = None;
        for attempt in 0..100u32 {
            let stranded =
                parent.join(format!("p2d-pin-{pid}-deadbeef-{me}-{run_nonce}-{attempt}"));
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
/// predicate accepts a sticky parent owned by us or root (the
/// `/tmp` 1777 case) and an euid-owned parent without group/other
/// write, and rejects everything else — notably a sticky parent
/// owned by anyone else (the parent owner may replace entries)
/// and a shared writable parent without the sticky bit. Pure —
/// unprivileged `cargo test`. (The `check_temp_parent_safe`
/// wrapper itself panics loud
/// on an unsafe parent; a live panic pin would need process-global
/// TMPDIR mutation, which races the parallel pins — the predicate
/// pin plus the loud panic message carry the behavior.)
#[test]
fn p2d_temp_parent_gate_pins() {
    let me = 1000u32;
    // Sticky parent: safe only when its owner is us or root (the
    // parent owner may replace entries — any other owner is a
    // substitution hole; root is TCB).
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
    // Euid-owned and writable by neither group nor others: safe
    // (private TMPDIR). Group-writable stays unsafe: group members
    // could replace the entry (tier-1 finding 1).
    assert!(temp_parent_safe(0o40700, me, me), "0700 own");
    assert!(temp_parent_safe(0o40755, me, me), "0755 own");
    assert!(temp_parent_safe(0o40750, me, me), "0750 own");
    assert!(!temp_parent_safe(0o40770, me, me), "0770 own");
    // Shared writable without the sticky bit: unsafe.
    assert!(!temp_parent_safe(0o40777, 0, me), "0777 root-owned");
    assert!(!temp_parent_safe(0o40777, me, me), "0777 own");
    assert!(!temp_parent_safe(0o40775, 4242, me), "0775 other-owned");
    // Not world-writable but not ours either: unsafe (we cannot
    // prove exclusive entry control; creation there fails loud
    // anyway).
    assert!(!temp_parent_safe(0o40755, 4242, me), "0755 other-owned");
    assert!(!temp_parent_safe(0o40700, 4242, me), "0700 other-owned");
}
