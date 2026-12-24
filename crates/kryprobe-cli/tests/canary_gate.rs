// SPDX-License-Identifier: GPL-3.0-or-later
//! P2A lane legs: production canary gate end to end (THREE `#[ignore]`d tests).
//!
//! - `canary_gate_idle`: happy path — gated capture goes 32/32 live with a
//!   full receipt (5 progress spans, `live_since`, durations). Prints the
//!   complete own-tgid row inventory (R5b-scope evidence: every own row must
//!   sit on digest/sha256 or canary setup/teardown) and asserts the session
//!   terminal (F4: loss counters, `ktot_gap`, fence, coverage).
//! - `canary_gate_afalg`: ambient immunity (spike §5.4) — a foreign-tgid
//!   AF_ALG noise child hammers hash+skcipher across attach + window; the
//!   gate must still go 32/32 live with a clean terminal (F4).
//! - `canary_gate_overcount`: B7 negative control — a second IN-PROCESS
//!   issuer thread (same tgid, foreign to the canary site) fires digests
//!   across attach + window; the gate must refuse R2 overcount (exit 4).
//!
//! Config via env: `P2A_OUT` (report dir; default
//! `<worktree>/evidence/kcrypto-v050-p2a/runs`), `P2A_SECS` (window secs,
//! default 8). Run under sudo holding BOTH lane locks — one invocation per
//! leg, locks held only around the invocation:
//!
//! ```sh
//! flock /tmp/kryprobe-bpf-lane.lock -c "flock $WS/.artifacts/locks/kcrypto-v050-p2.lock -c \
//!   'sudo -E <path of canary_gate, printed by cargo test --no-run> canary_gate_idle --exact --nocapture'"
//! ```

use std::io::Write;
use std::path::PathBuf;

fn is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

/// Print the exact lane env-gate marker (sudo_lane.py matches the
/// complete line; any other skip text fails the body). Mirrors
/// `kcrypto_canary.rs::env_gate_skip_line` byte-for-byte.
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
    let bucket = if coverage
        .core
        .missing
        .iter()
        .any(|m| m == "crypto_ahash_digest")
    {
        "missing"
    } else {
        "incompatible/darkened"
    };
    // Kernel-shape env-gate (lane F-C3): the bucket detail rides stderr so
    // the marker line stays byte-exact for sudo_lane.py.
    eprintln!("canary_gate: {test} digest hook {bucket} on this kernel");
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

/// AF_ALG ambient child (foreign tgid): loops hash+skcipher traffic until
/// `P2A_CHILD_UNTIL_MS` (unix millis). Parent spawns the current test exe
/// filtered to this test only. No-op without the env var.
#[test]
fn canary_gate_ambient_child() {
    let until: u128 = match std::env::var("P2A_CHILD_UNTIL_MS")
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
        let _ = kryprobe_testkit::alg_fixture::skcipher_roundtrip("cbc(aes)", 2);
        rounds += 1;
    }
    eprintln!("canary_gate_ambient_child: {rounds} traffic rounds");
}

fn row_kind(obs: &kryprobe_core::evidence::NativeObservation) -> &str {
    obs.backend_payload
        .get("row")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("?")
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
    if let Ok(dir) = std::env::var("P2A_OUT") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../evidence/kcrypto-v050-p2a/runs")
}

fn window_secs() -> u64 {
    std::env::var("P2A_SECS")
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
        workload: false,
    }
}

fn lane_runtime() -> kryprobe_core::capability::RuntimeCapabilities {
    kryprobe_core::capability::RuntimeCapabilities {
        kernel_release: "p2a-leg".to_owned(),
        uprobe_multi: true,
        cookies: true,
        ringbuf: true,
        btf_present: true,
        userns: true,
        yama_scope: 0,
        caps: vec!["CAP_BPF".to_owned(), "CAP_SYS_ADMIN".to_owned()],
    }
}

/// Ambient child handle that kills on drop (a panicking parent must never
/// leave a CPU-burning noise child behind to wedge the lane).
struct KillOnDrop(Option<std::process::Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn write_report(name: &str, line: &str) {
    let dir = out_dir();
    std::fs::create_dir_all(&dir).expect("out dir");
    let path = dir.join(format!("p2a-{}-{}.txt", kernel_release(), name));
    let mut file = std::fs::File::create(&path).expect("report file");
    file.write_all(line.as_bytes()).expect("write line");
    println!("P2A: report → {}", path.display());
}

/// Cross-checks the gate's verdict from the terminal observations (spike
/// judge inputs) and prints the FULL own-tgid inventory (R5b-scope
/// evidence). Returns `(own_counted_calls, foreign_counted_calls,
/// own_opposite_calls, own_other_rows)`.
fn inspect_outcome(
    outcome: &kryprobe_cli::live::LiveOutcome,
    own: u32,
    counted_op: &str,
) -> (u64, u64, u64, Vec<String>) {
    let driven: Vec<_> = outcome
        .observations
        .iter()
        .filter(|o| {
            row_kind(o) == "agg"
                && o.backend_payload["family"] == "ahash"
                && o.backend_payload["op"] == counted_op
                && o.backend_payload["algorithm"] == "sha256"
        })
        .collect();
    let mut own_counted = 0u64;
    let mut foreign_counted = 0u64;
    for row in &driven {
        for o in outcome.observations.iter().filter(|o| {
            row_kind(o) == "who" && o.backend_payload["key_hash"] == row.backend_payload["key_hash"]
        }) {
            let calls = o.backend_payload["calls"].as_u64().unwrap_or(0);
            if o.backend_payload["tgid"] == own {
                own_counted += calls;
            } else {
                foreign_counted += calls;
            }
        }
    }
    let mut own_opposite = 0u64;
    for row in outcome.observations.iter().filter(|o| {
        row_kind(o) == "agg"
            && o.backend_payload["family"] == "ahash"
            && o.backend_payload["op"]
                == (if counted_op == "digest" {
                    "final"
                } else {
                    "digest"
                })
            && o.backend_payload["algorithm"] == "sha256"
    }) {
        for o in outcome.observations.iter().filter(|o| {
            row_kind(o) == "who" && o.backend_payload["key_hash"] == row.backend_payload["key_hash"]
        }) {
            if o.backend_payload["tgid"] == own {
                own_opposite += o.backend_payload["calls"].as_u64().unwrap_or(0);
            }
        }
    }
    // Full own inventory: every own-tgid who row joined to its agg row.
    let mut other = Vec::new();
    for o in outcome
        .observations
        .iter()
        .filter(|o| row_kind(o) == "who" && o.backend_payload["tgid"] == own)
    {
        let kh = &o.backend_payload["key_hash"];
        let calls = o.backend_payload["calls"].as_u64().unwrap_or(0);
        let agg = outcome
            .observations
            .iter()
            .find(|a| row_kind(a) == "agg" && a.backend_payload["key_hash"] == *kh);
        match agg {
            Some(a) => {
                let shape = format!(
                    "{}:{}:{}:{} calls={}",
                    a.backend_payload["family"].as_str().unwrap_or("?"),
                    a.backend_payload["op"].as_str().unwrap_or("?"),
                    a.backend_payload["algorithm"].as_str().unwrap_or("?"),
                    a.backend_payload["result"].as_str().unwrap_or("?"),
                    calls
                );
                println!("P2A own-row: {shape}");
                // Independent mirror of the gate's own-shape scope: the
                // counted set, the whole shash dispatch family, the `any`
                // bind, and setup/teardown attribution are the canary
                // itself.
                let family = a.backend_payload["family"].as_str().unwrap_or("?");
                let op = a.backend_payload["op"].as_str().unwrap_or("?");
                let alg = a.backend_payload["algorithm"].as_str().unwrap_or("?");
                let result = a.backend_payload["result"].as_str().unwrap_or("?");
                // Independent mirror of the gate's own-shape scope (I5):
                // the counted set (alg only — R10/R1/R2/R3 own its
                // verdicts), the shash dispatch family (alg + ok +
                // dispatch bound), and setup/teardown incl. the `any`
                // bind (alg + ok + setup bound). Must agree with the
                // gate exactly — any drift fails `other.is_empty()`.
                let shash_dispatch = family == "shash"
                    && matches!(op, "digest" | "finup" | "update" | "final" | "init")
                    && alg == "sha256"
                    && result == "ok"
                    && calls <= kryprobe_cli::live::canary::CANARY_DISPATCH_ROW_MAX_CALLS;
                let setup = (family == "ahash" || family == "any")
                    && (op == "alloc" || op == "destroy")
                    && alg == "sha256"
                    && result == "ok"
                    && calls <= kryprobe_cli::live::canary::CANARY_SETUP_ROW_MAX_CALLS;
                let prefix = counted_op == "final"
                    && family == "ahash"
                    && matches!(op, "init" | "update")
                    && alg == "sha256"
                    && result == "ok"
                    && calls <= 32;
                let own_shape =
                    (family == "ahash" && op == counted_op && alg == "sha256" && result == "ok")
                        || prefix
                        || shash_dispatch
                        || setup;
                if !own_shape {
                    other.push(shape);
                }
            }
            None => {
                let shape = format!("unjoined kh={kh} calls={calls}");
                println!("P2A own-row: {shape}");
                other.push(shape);
            }
        }
    }
    (own_counted, foreign_counted, own_opposite, other)
}

fn run_gated(
    name: &str,
) -> (
    kryprobe_cli::live::LiveOutcome,
    kryprobe_cli::live::canary::CanaryReceipt,
) {
    let secs = window_secs();
    let cfg = live_config(secs);
    let runtime = lane_runtime();
    match kryprobe_cli::live::run_live_capture_with_canary(&cfg, &runtime) {
        Ok((outcome, receipt)) => {
            let receipt = receipt.expect("a decided gate leaves a receipt");
            println!(
                "P2A {name}: ok; seen={}/{} live_since_ns={:?} failure={:?} exec_to_live_ms={:?} spans={:?}",
                receipt.seen,
                receipt.expected,
                receipt.live_since_ns,
                receipt.failure_reason,
                receipt.exec_to_live_ms,
                receipt
                    .progress
                    .iter()
                    .map(|span| format!("{}:{}ms", span.state, span.duration_ms))
                    .collect::<Vec<_>>()
            );
            (outcome, receipt)
        }
        Err(err) => {
            panic!("P2A {name}: unexpected session error: {err}");
        }
    }
}

fn assert_live_receipt(receipt: &kryprobe_cli::live::canary::CanaryReceipt) {
    assert_eq!(receipt.seen, 32);
    assert_eq!(receipt.expected, 32);
    assert_eq!(receipt.family, "ahash");
    assert!(matches!(receipt.op, "digest" | "final"));
    assert_eq!(receipt.alg, "sha256");
    assert!(receipt.digest_link);
    assert_eq!(receipt.gaps.families_darkened, 0);
    assert_eq!(receipt.attached_points, receipt.expected_points);
    assert!(receipt.live_since_ns.is_some());
    assert_eq!(receipt.failure_reason, None);
    assert!(receipt.exec_to_live_ms.is_some());
    let states: Vec<&str> = receipt.progress.iter().map(|span| span.state).collect();
    assert_eq!(
        states,
        vec!["resolving", "loading", "attaching", "canary", "live"]
    );
}

fn dim_counter(dim: &kryprobe_core::evidence::DimensionCoverage, name: &str) -> Option<u64> {
    dim.counters
        .iter()
        .find(|c| c.name == name)
        .map(|c| c.value)
}

fn status_short(status: kryprobe_core::enums::CoverageStatus) -> &'static str {
    use kryprobe_core::enums::CoverageStatus;
    match status {
        CoverageStatus::CompleteForDeclaredBoundary => "complete",
        CoverageStatus::Partial => "partial",
        CoverageStatus::Unsupported => "unsupported",
        CoverageStatus::NotRun => "notrun",
        CoverageStatus::Unknown => "unknown",
    }
}

/// Terminal integrity cross-check (F4): the live legs assert the session
/// terminal, not just the gate verdict — every verdict-relevant loss
/// counter zero, the post-quiescent `ktot_gap` zero, a `Quiescent` fence
/// receipt, and the measured-clean coverage shape. Prints every captured
/// value (leg-backed evidence) before asserting. Returns a one-line summary
/// for the report.
fn assert_terminal_integrity(
    outcome: &kryprobe_cli::live::LiveOutcome,
    receipt: &kryprobe_cli::live::canary::CanaryReceipt,
    name: &str,
) -> String {
    use kryprobe_cli::live::FenceState;
    use kryprobe_core::enums::CoverageStatus;

    // Fence: a receipt proves no admitted writer remained when the terminal
    // reads ran (D4.3) — the reads below are exact, not a torn sample.
    let fence_ns = match outcome.fence {
        Some(FenceState::Quiescent { fence_ns }) => fence_ns,
        other => panic!("P2A {name}: terminal fence must be Quiescent, got {other:?}"),
    };
    println!("P2A {name}: fence=quiescent fence_ns={fence_ns}");

    // Attachment: full + cross-checked against the gate receipt.
    let attach = &outcome.coverage.attachment;
    assert_eq!(
        attach.status,
        CoverageStatus::CompleteForDeclaredBoundary,
        "P2A {name}: attachment must be complete: {attach:?}"
    );
    assert_eq!(
        dim_counter(attach, "probes_attached"),
        Some(receipt.attached_points as u64),
        "P2A {name}: attached must match the receipt"
    );
    assert_eq!(
        dim_counter(attach, "probes_expected"),
        Some(receipt.expected_points as u64),
        "P2A {name}: expected must match the receipt"
    );
    assert!(
        dim_counter(attach, "uncovered:families_darkened").is_none(),
        "P2A {name}: no darkened families on the lane: {attach:?}"
    );

    // Aggregate counts: post-quiescent gap zero, no pre-KTOT loss on the
    // verdict-relevant sites, no kernel delivery skips. Clean reads
    // Unknown (S04: transport health cannot prove the kernel invoked the
    // sensor for every operation) — never Complete, never Partial.
    let agg = &outcome.coverage.aggregate_counts;
    assert_eq!(
        agg.status,
        CoverageStatus::Unknown,
        "P2A {name}: clean aggregate_counts is Unknown: {agg:?}"
    );
    assert_eq!(
        dim_counter(agg, "ktot_gap"),
        Some(0),
        "P2A {name}: post-quiescent ktot_gap must be 0: {agg:?}"
    );
    for site in [
        "cfg_fail",
        "fret_fail",
        "arg_null",
        "chase_fail",
        "name_fail",
    ] {
        assert_eq!(
            dim_counter(agg, &format!("predrop_{site}")),
            Some(0),
            "P2A {name}: predrop_{site} must be 0"
        );
    }
    // Non-verdict sites (at/after KDROP_DESTROY): captured, never asserted.
    for site in ["destroy_skip", "spare_6", "spare_7"] {
        println!(
            "P2A {name}: predrop_{site}={:?}",
            dim_counter(agg, &format!("predrop_{site}"))
        );
    }
    println!(
        "P2A {name}: snapshot_agg_calls={:?} snapshot_totals_calls={:?} gap_unreconciled={:?}",
        dim_counter(agg, "snapshot_agg_calls"),
        dim_counter(agg, "snapshot_totals_calls"),
        dim_counter(agg, "snapshot_gap_unreconciled"),
    );
    match dim_counter(agg, "kernel_misses") {
        Some(misses) => assert_eq!(misses, 0, "P2A {name}: kernel_misses must be 0"),
        None => println!(
            "P2A {name}: kernel_misses unmeasured ({:?})",
            dim_counter(agg, "uncovered:kernel_delivery_unmeasured")
        ),
    }

    // Detailed events: every transport counter zero; clean reads Unknown.
    let det = &outcome.coverage.detailed_events;
    assert_eq!(
        det.status,
        CoverageStatus::Unknown,
        "P2A {name}: clean detailed_events is Unknown: {det:?}"
    );
    for counter in [
        "ring_drops",
        "overflow_identities",
        "ctx_overflow_identities",
        "user_queue_drops",
        "terminal_backlog_bytes",
        "terminal_busy",
    ] {
        assert_eq!(
            dim_counter(det, counter),
            Some(0),
            "P2A {name}: {counter} must be 0: {det:?}"
        );
    }

    // Attribution: no insert loss, no queued omissions — the one dimension
    // a clean capture completes.
    let attr = &outcome.coverage.attribution;
    assert_eq!(
        attr.status,
        CoverageStatus::CompleteForDeclaredBoundary,
        "P2A {name}: clean attribution is complete: {attr:?}"
    );
    assert_eq!(
        dim_counter(attr, "who_drops"),
        Some(0),
        "P2A {name}: who_drops must be 0"
    );
    assert_eq!(
        dim_counter(attr, "queued_omissions"),
        Some(0),
        "P2A {name}: queued_omissions must be 0"
    );

    println!(
        "P2A {name}: coverage attach={} agg={} det={} attr={} completion={}",
        status_short(attach.status),
        status_short(agg.status),
        status_short(det.status),
        status_short(attr.status),
        status_short(outcome.coverage.completion.status),
    );
    format!(
        "gap=0 fence_ns={fence_ns} cov=attach:{}/agg:{}/det:{}/attr:{}",
        status_short(attach.status),
        status_short(agg.status),
        status_short(det.status),
        status_short(attr.status),
    )
}

#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn canary_gate_idle() {
    let name = "canary_gate_idle";
    if !lane_ready(name) || !digest_hook_present(name) {
        return;
    }
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    stage_object();
    let own = std::process::id();
    let t0 = std::time::Instant::now();
    let (outcome, receipt) = run_gated("idle");
    let wall_ms = t0.elapsed().as_millis();
    assert_live_receipt(&receipt);
    let (own_counted, foreign_counted, own_opposite, other) =
        inspect_outcome(&outcome, own, receipt.op);
    assert_eq!(
        own_counted, 32,
        "cross-check: exactly one native return per issued operation"
    );
    assert_eq!(
        own_opposite, 0,
        "cross-check: the opposite completion must be absent"
    );
    assert!(other.is_empty(), "own rows outside digest/setup: {other:?}");
    assert!(!outcome.interrupted);
    let terminal = assert_terminal_integrity(&outcome, &receipt, "idle");
    let line = format!(
        "P2A leg=idle kernel={} fips={} wall={}ms own={} foreign={} opposite_own={} counted_op={} other_own={} interrupted={} live=true {terminal}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        own_counted,
        foreign_counted,
        own_opposite,
        receipt.op,
        other.len(),
        outcome.interrupted,
    );
    print!("{line}");
    write_report("idle", &line);
}

#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn canary_gate_afalg() {
    let name = "canary_gate_afalg";
    if !lane_ready(name) || !digest_hook_present(name) {
        return;
    }
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    stage_object();
    // Foreign-tgid noise across the whole capture (attach + window); the
    // guard kills it at scope end even on panic (the timer is a backstop).
    let until_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        + 120_000;
    let exe = std::env::current_exe().expect("current exe");
    let _child = KillOnDrop(Some(
        std::process::Command::new(exe)
            .args(["canary_gate_ambient_child", "--exact", "--nocapture"])
            .env("P2A_CHILD_UNTIL_MS", until_ms.to_string())
            .spawn()
            .expect("spawn ambient child"),
    ));
    // Let foreign traffic establish before attach opens the window.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let own = std::process::id();
    let t0 = std::time::Instant::now();
    let (outcome, receipt) = run_gated("afalg");
    let wall_ms = t0.elapsed().as_millis();
    drop(_child);
    assert_live_receipt(&receipt);
    let (own_counted, foreign_counted, own_opposite, other) =
        inspect_outcome(&outcome, own, receipt.op);
    assert_eq!(own_counted, 32, "ambient must not move the verdict count");
    assert_eq!(own_opposite, 0);
    assert!(other.is_empty(), "own rows outside digest/setup: {other:?}");
    assert!(
        foreign_counted > 1000,
        "ambient child must pollute (foreign={foreign_counted})"
    );
    assert!(!outcome.interrupted);
    let terminal = assert_terminal_integrity(&outcome, &receipt, "afalg");
    let line = format!(
        "P2A leg=afalg kernel={} fips={} wall={}ms own={} foreign={} opposite_own={} counted_op={} other_own={} interrupted={} live=true {terminal}\n",
        kernel_release(),
        fips_state(),
        wall_ms,
        own_counted,
        foreign_counted,
        own_opposite,
        receipt.op,
        other.len(),
        outcome.interrupted,
    );
    print!("{line}");
    write_report("afalg", &line);
}

#[test]
#[ignore = "BPF lane: run under sudo holding both P2 locks (bpf + kcrypto-v050-p2)"]
fn canary_gate_overcount() {
    let name = "canary_gate_overcount";
    if !lane_ready(name) || !digest_hook_present(name) {
        return;
    }
    if !kryprobe_privilege::canary::hash_alg_available("sha256") {
        print_env_gate_skip(name, "afalg-hash-sha256");
        return;
    }
    stage_object();
    // B7 negative control: a second IN-PROCESS issuer (same tgid, foreign
    // to the canary site) fires continuously across attach + window, so the
    // first post-attach poll already overcounts — R2, deterministically.
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let extra = {
        let done = std::sync::Arc::clone(&done);
        std::thread::spawn(move || {
            let mut rounds = 0u64;
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = kryprobe_privilege::canary::issue_hash_digests("sha256", 4);
                rounds += 1;
            }
            eprintln!("canary_gate_overcount: {rounds} extra-issuer rounds");
        })
    };
    let secs = window_secs();
    let cfg = live_config(secs);
    let runtime = lane_runtime();
    let t0 = std::time::Instant::now();
    let result = kryprobe_cli::live::run_live_capture_with_canary(&cfg, &runtime);
    let wall_ms = t0.elapsed().as_millis();
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = extra.join();
    match result {
        Ok((outcome, receipt)) => {
            panic!("B7 control must refuse R2, got ok: {outcome:?} {receipt:?}");
        }
        Err(err) => {
            let detail = err.to_string();
            assert!(
                detail.contains("canary_overcount:seen=") && detail.contains("expected=32"),
                "B7 control must refuse R2 overcount, got: {detail}"
            );
            assert_eq!(
                err.exit_code(),
                4,
                "refusals exit 4 (decided — no longer open)"
            );
            // I3b: the refusal threads its receipt (P2B session/v1 input).
            match err {
                kryprobe_cli::live::LiveError::CanaryRefused {
                    reason,
                    receipt,
                    cleanup_error,
                    api_session,
                } => {
                    assert!(
                        reason.contains("canary_overcount:seen=") && reason.contains("expected=32"),
                        "receipt reason names R2: {reason}"
                    );
                    let pristine = receipt.failure_reason.as_deref().expect("R2 reason");
                    assert!(
                        pristine.starts_with("canary_overcount:seen=")
                            && pristine.contains(",expected=32")
                            && !pristine.contains(';'),
                        "receipt keeps pristine R-vocabulary: {pristine}"
                    );
                    assert!(
                        reason.starts_with(pristine),
                        "error reason extends the receipt reason: {reason}"
                    );
                    assert_eq!(receipt.live_since_ns, None);
                    assert!(receipt.seen > 32, "overcount seen: {}", receipt.seen);
                    assert_eq!(receipt.expected, 32);
                    assert!(receipt.digest_link);
                    assert_eq!(receipt.gaps.families_darkened, 0);
                    assert_eq!(receipt.attached_points, receipt.expected_points);
                    assert_eq!(
                        cleanup_error, None,
                        "direct refusal carries no cleanup error"
                    );
                    // P2B: the refusal retains its session/v1 (all
                    // rows pre_live, terminal failed carrying R2).
                    let session = api_session.expect("R2 retains session/v1");
                    assert_eq!(session.readiness.failure_reason.as_deref(), Some(pristine));
                    assert!(
                        session
                            .rows
                            .iter()
                            .all(|row| row.phase == kryprobe_report::RowPhase::PreLive)
                    );
                    assert_eq!(
                        session.terminal.state,
                        kryprobe_report::ApiTerminalState::Failed
                    );
                }
                other => panic!("B7 control must thread CanaryRefused, got: {other:?}"),
            }
            let line = format!(
                "P2A leg=overcount kernel={} fips={} wall={}ms verdict=R2 exit=4 detail={detail}\n",
                kernel_release(),
                fips_state(),
                wall_ms,
            );
            print!("{line}");
            write_report("overcount", &line);
        }
    }
}
