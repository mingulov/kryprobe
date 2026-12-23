// SPDX-License-Identifier: GPL-3.0-or-later
//! K3 Task 1: live capture session + consolidated locator tests.
//!
//! Locator legs pin the D2 3-tier order (`KRYPROBE_BPF_DIR` file-or-dir →
//! exe-dir bundled → CWD dev object) with exact per-candidate fs errors.
//! Live legs drive `run_live_capture` (fake registries unprivileged, real
//! backend under the BPF lane lock for the privileged proof).

use std::path::PathBuf;

#[path = "support/poll_outage.rs"]
mod poll_outage;

/// Serializes every test that mutates or depends on `KRYPROBE_BPF_DIR`
/// (process-global; parallel tests would race).
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn env_guard() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Exact `ENOENT` render on this platform (Linux-only repo).
fn enoent_text() -> String {
    std::io::Error::from_raw_os_error(libc::ENOENT).to_string()
}

/// Unique scratch dir per test (no shared state; removed on drop,
/// including on failure).
fn scratch(name: &str) -> kryprobe_testkit::TempDir {
    kryprobe_testkit::TempDir::named(&format!("k3-1-{name}")).expect("scratch dir")
}

fn set_bpf_dir(value: &std::ffi::OsStr) {
    // SAFETY: held under ENV_LOCK; restored before the guard drops.
    unsafe { std::env::set_var("KRYPROBE_BPF_DIR", value) };
}

fn remove_bpf_dir() {
    // SAFETY: held under ENV_LOCK; restored before the guard drops.
    unsafe { std::env::remove_var("KRYPROBE_BPF_DIR") };
}

/// Tier-2 candidate for this test binary (the exe-dir probe).
fn exe_tier_candidate() -> PathBuf {
    let exe = std::env::current_exe().expect("current exe");
    exe.parent()
        .expect("exe parent")
        .join("kryprobe-bpf")
        .join("kcrypto.bpf.o")
}

#[test]
fn locator_env_file_wins_live() {
    let _guard = env_guard();
    let prior = std::env::var_os("KRYPROBE_BPF_DIR");
    let scratch = scratch("locator-file");
    let dir = scratch.path();
    let file = dir.join("custom.o");
    std::fs::write(&file, b"fake-object").expect("write tmp object");
    set_bpf_dir(file.as_os_str());
    let (found, bytes) =
        kryprobe_privilege::locate_kcrypto_object_bytes().expect("env file locates");
    assert_eq!(found, file, "tier 1: env file tried as-is");
    assert_eq!(bytes, b"fake-object", "single read returns the bytes");
    match prior {
        Some(value) => set_bpf_dir(&value),
        None => remove_bpf_dir(),
    }
}

#[test]
fn locator_env_dir_joins_live() {
    let _guard = env_guard();
    let prior = std::env::var_os("KRYPROBE_BPF_DIR");
    let scratch = scratch("locator-dir");
    let dir = scratch.path();
    let object = dir.join("kcrypto.bpf.o");
    std::fs::write(&object, b"fake-object").expect("write tmp object");
    set_bpf_dir(dir.as_os_str());
    let (found, bytes) =
        kryprobe_privilege::locate_kcrypto_object_bytes().expect("env dir locates");
    assert_eq!(found, object, "tier 1: env dir joined with kcrypto.bpf.o");
    assert_eq!(bytes, b"fake-object", "single read returns the bytes");
    match prior {
        Some(value) => set_bpf_dir(&value),
        None => remove_bpf_dir(),
    }
}

#[test]
fn locator_miss_or_dev_fallback_pins_order() {
    let _guard = env_guard();
    let prior = std::env::var_os("KRYPROBE_BPF_DIR");
    // Absent env path: tier 1 must miss; tiers 2 (exe-dir) and 3 (CWD dev)
    // then decide the outcome. The dev tier may legitimately hit on trees
    // with a prebuilt object, so both arms assert exact order evidence.
    // Absent child of a guard dir (never created).
    let absent_scratch = scratch("absent");
    let absent = absent_scratch.path().join("absent");
    set_bpf_dir(absent.as_os_str());
    let tier1 = absent.join("kcrypto.bpf.o");
    let tier2 = exe_tier_candidate();
    let tier3 = PathBuf::from("target/kryprobe-bpf/kcrypto.bpf.o");
    match kryprobe_privilege::locate_kcrypto_object_bytes() {
        // Either later tier may rescue the env miss (G9: the lane stages
        // the exe tier, so tier 2 hits on lane-run trees; tier 3 hits on
        // trees with a prebuilt dev object). The miss of tier 1 + the
        // try order stay pinned by the Err arm and the pure-candidates
        // unit test.
        Ok((path, _)) => assert!(
            path == tier2 || path == tier3,
            "a later tier rescues the env miss (tier 1 missed): {}",
            path.display()
        ),
        Err(err) => {
            assert_eq!(err.env_dir.as_deref(), absent.to_str());
            let tried: Vec<PathBuf> = err
                .misses
                .iter()
                .map(|miss| miss.candidate.clone())
                .collect();
            assert_eq!(
                tried,
                vec![tier1, tier2, tier3],
                "3-tier try order with exact candidates"
            );
            for miss in &err.misses {
                assert_eq!(
                    miss.error,
                    enoent_text(),
                    "exact fs error for {}",
                    miss.candidate.display()
                );
            }
            let text = err.to_string();
            assert!(
                text.starts_with("object missing (tried KRYPROBE_BPF_DIR="),
                "K2 wrapper vocabulary preserved: {text}"
            );
        }
    }
    match prior {
        Some(value) => set_bpf_dir(&value),
        None => remove_bpf_dir(),
    }
}

#[test]
fn live_gate_fail_names_gate() {
    // No caps: the static btf gate fails before detect/configure (no
    // attach possible in any environment, as root or not).
    let mut registry = kryprobe_core::backend::BackendRegistry::new();
    kryprobe_privilege::kcrypto_backend::register_kcrypto(&mut registry).expect("register");
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(1),
        tick_ms: 1000,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let runtime = kryprobe_core::capability::RuntimeCapabilities {
        kernel_release: "test".to_owned(),
        uprobe_multi: false,
        cookies: false,
        ringbuf: false,
        btf_present: false,
        userns: false,
        yama_scope: 0,
        caps: Vec::new(),
    };
    let err = kryprobe_cli::live::run_live_capture_with_registry(&cfg, &runtime, &registry)
        .expect_err("gate must fail");
    match err {
        kryprobe_cli::live::LiveError::Unusable(reason) => {
            assert!(reason.contains("btf"), "gate named, got: {reason}");
        }
        other => panic!("expected Unusable, got {other:?}"),
    }
}

#[test]
fn live_detect_empty_is_honest() {
    let registry = fake_registry(0);
    let (cfg, runtime) = open_session();
    let err = kryprobe_cli::live::run_live_capture_with_registry(&cfg, &runtime, &registry)
        .expect_err("empty detect must fail");
    match err {
        kryprobe_cli::live::LiveError::Unusable(reason) => {
            assert!(
                reason.contains("no instances"),
                "honest empty, got: {reason}"
            );
        }
        other => panic!("expected Unusable, got {other:?}"),
    }
}

#[test]
fn live_missing_backend_is_unusable() {
    let registry = kryprobe_core::backend::BackendRegistry::new();
    let (cfg, runtime) = open_session();
    let err = kryprobe_cli::live::run_live_capture_with_registry(&cfg, &runtime, &registry)
        .expect_err("missing backend must fail");
    assert_eq!(
        err,
        kryprobe_cli::live::LiveError::Unusable("kcrypto backend not registered".to_owned())
    );
}

#[test]
fn live_bad_source_rejected() {
    let registry = fake_registry(1);
    let (mut cfg, runtime) = open_session();
    cfg.source = "openssl".to_owned();
    let err = kryprobe_cli::live::run_live_capture_with_registry(&cfg, &runtime, &registry)
        .expect_err("bad source must fail");
    match err {
        kryprobe_cli::live::LiveError::Unusable(reason) => {
            assert!(
                reason.contains("kernel-crypto"),
                "names the live source, got: {reason}"
            );
        }
        other => panic!("expected Unusable, got {other:?}"),
    }
}

#[test]
fn live_registry_injection_dispatches_on_profile() {
    // The injection seam dispatches exactly like the production entry:
    // a request-lifecycle config refuses typed (no concrete backend
    // handle exists here) — it must never silently run aggregate.
    let registry = fake_registry(1);
    let (mut cfg, runtime) = open_session();
    cfg.profile =
        kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::RequestLifecycle;
    let err = kryprobe_cli::live::run_live_capture_with_registry(&cfg, &runtime, &registry)
        .expect_err("lifecycle over injection must fail");
    match err {
        kryprobe_cli::live::LiveError::Unusable(reason) => {
            assert!(
                reason.contains("concrete backend"),
                "names the missing handle, got: {reason}"
            );
        }
        other => panic!("expected Unusable, got {other:?}"),
    }
}

#[test]
fn live_shared_feed_exactly_once() {
    use kryprobe_core::backend::{DriverReport, SharedFeedError};
    use kryprobe_core::evidence::SharedLosses;
    let mut report = DriverReport::default();
    let first = SharedLosses::new(11, 0);
    report
        .feed_shared_losses(first)
        .expect("first feed accepted");
    let err = report
        .feed_shared_losses(SharedLosses::new(100, 100))
        .expect_err("second feed refuses");
    assert_eq!(err, SharedFeedError::DuplicateFeed);
    assert_eq!(report.shared_losses(), Some(first), "first feed stands");
}

#[test]
fn live_config_default_tick_is_1000ms() {
    let cfg = kryprobe_cli::live::LiveConfig::default();
    assert_eq!(cfg.tick_ms, 1000);
}

fn fake_registry(instances: usize) -> kryprobe_core::backend::BackendRegistry {
    let mut registry = kryprobe_core::backend::BackendRegistry::new();
    registry
        .register(Box::new(FakeBackend { instances }))
        .expect("fake registers");
    registry
}

#[test]
fn invalid_live_duration_is_rejected_before_bringup() {
    use kryprobe_cli::live::{LiveConfig, LiveError};
    use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;

    let (_, mut runtime) = open_session();
    runtime.btf_present = false; // A broken input must be refused even before this gate.
    let registry = fake_registry(0);
    for profile in [
        LifecycleProfile::ApiReturns,
        LifecycleProfile::RequestLifecycle,
    ] {
        for seconds in [0, u64::MAX] {
            let cfg = LiveConfig {
                duration_secs: Some(seconds),
                profile,
                ..LiveConfig::default()
            };
            for result in [
                kryprobe_cli::live::run_live_capture(&cfg, &runtime),
                kryprobe_cli::live::run_live_capture_with_registry(&cfg, &runtime, &registry),
            ] {
                assert!(
                    matches!(&result, Err(LiveError::Internal(message)) if message.contains("duration")),
                    "{profile:?} duration {seconds} must fail before bring-up: {result:?}"
                );
            }
        }
    }
}

/// Open-gates session inputs (all caps present; the fake stops the run
/// before any attach regardless).
fn open_session() -> (
    kryprobe_cli::live::LiveConfig,
    kryprobe_core::capability::RuntimeCapabilities,
) {
    (
        kryprobe_cli::live::LiveConfig {
            source: "kernel-crypto".to_owned(),
            duration_secs: Some(1),
            tick_ms: 1000,
            token: None,
            json_audit: false,
            profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
            workload: false,
        },
        kryprobe_core::capability::RuntimeCapabilities {
            kernel_release: "test".to_owned(),
            uprobe_multi: true,
            cookies: true,
            ringbuf: true,
            btf_present: true,
            userns: true,
            yama_scope: 0,
            caps: vec!["CAP_BPF".to_owned()],
        },
    )
}

static FAKE_OPEN_CAPS: kryprobe_core::backend::BackendCapabilities =
    kryprobe_core::backend::BackendCapabilities {
        backend: kryprobe_core::enums::BackendId::KCrypto,
        name: "fake-kcrypto",
        required: kryprobe_core::plan::CapabilityRequirements {
            uprobe_multi: false,
            cookies: false,
            ringbuf: false,
            btf: false,
        },
    };

/// Fake kcrypto-id backend: scripted detect, fail-closed configure,
/// loud decode/finalize. The remaining fake legs stop before `configure`
/// (source/detect arms), so `configure` never runs — it refuses loudly
/// if the session ever overruns the scripted stop.
struct FakeBackend {
    instances: usize,
}

impl kryprobe_core::backend::Backend for FakeBackend {
    fn id(&self) -> kryprobe_core::enums::BackendId {
        kryprobe_core::enums::BackendId::KCrypto
    }

    fn capabilities(&self) -> &'static kryprobe_core::backend::BackendCapabilities {
        &FAKE_OPEN_CAPS
    }

    fn detect(
        &self,
        _ctx: &kryprobe_core::backend::DetectContext<'_>,
    ) -> Result<Vec<kryprobe_core::backend::DetectedInstance>, kryprobe_core::error::BackendError>
    {
        Ok((0..self.instances)
            .map(|_| kryprobe_core::backend::DetectedInstance {
                backend: kryprobe_core::enums::BackendId::KCrypto,
                object: None,
                detail: "fake instance".to_owned(),
            })
            .collect())
    }

    fn plan(
        &self,
        _ctx: &kryprobe_core::backend::PlanContext<'_>,
        _instance: &kryprobe_core::backend::DetectedInstance,
        _mode: kryprobe_core::enums::CaptureMode,
    ) -> Result<kryprobe_core::backend::BackendPlan, kryprobe_core::error::BackendError> {
        Ok(kryprobe_core::backend::BackendPlan {
            backend: kryprobe_core::enums::BackendId::KCrypto,
            probes: Vec::new(),
            required: FAKE_OPEN_CAPS.required,
        })
    }

    fn configure(
        &self,
        _ctx: &mut kryprobe_core::backend::ConfigureContext<'_>,
        _plan: &kryprobe_core::backend::BackendPlan,
    ) -> Result<(), kryprobe_core::error::BackendError> {
        Err(kryprobe_core::error::BackendError::Denied(
            kryprobe_core::error::DeniedReason::with_detail("fake_denied", "scripted"),
        ))
    }

    fn decode(
        &self,
        _ctx: &kryprobe_core::backend::DecodeContext<'_>,
        _event: kryprobe_core::backend::RawEvent<'_>,
    ) -> Result<kryprobe_core::evidence::NativeObservation, kryprobe_core::error::BackendError>
    {
        panic!("fake decode must not run: configure is scripted to fail");
    }

    fn finalize(
        &self,
        _ctx: &kryprobe_core::backend::FinalizeContext<'_>,
    ) -> Result<kryprobe_core::backend::BackendSummary, kryprobe_core::error::BackendError> {
        panic!("fake finalize must not run: configure is scripted to fail");
    }
}

fn is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

fn btf_available() -> bool {
    std::fs::metadata("/sys/kernel/btf/vmlinux").is_ok()
}

/// Any-kind validated count (tier-1 round-11 U2): the coarse lane
/// gate matches bring-up/`detect`/canary (≥1 validated hook of
/// either kind) — per-test [`require_core_hooks`] gates enforce
/// the hooks each test's strict assertions actually need.
fn validated_any_links() -> usize {
    kryprobe_privilege::btf_resolve::resolve_hook_coverage()
        .map(|coverage| coverage.core.ids.len() + coverage.route.ids.len())
        .unwrap_or(0)
}

/// Per-hook require gate (tier-1 round-11 U2, mirrors the
/// `kcrypto_agg` helper): the live proof strictly asserts rows
/// from every listed core hook, so each must be validated (post
/// layout-darken strip — a darkened family's hooks sit in
/// `incompatible` and gate to SKIP here). Prints the bucket
/// diagnosis and returns false when any hook is missing, drifted,
/// or darkened: the suite must not fail on the layout
/// absence/drift production handles.
fn require_core_hooks(test: &str, symbols: &[&str]) -> bool {
    let coverage = match kryprobe_privilege::btf_resolve::resolve_hook_coverage() {
        Ok(coverage) => coverage,
        Err(err) => {
            println!("SKIP: {test} needs a readable BTF image: {err}");
            return false;
        }
    };
    for symbol in symbols {
        if coverage.core.ids.contains_key(*symbol) {
            continue;
        }
        if coverage.core.missing.iter().any(|m| m == symbol) {
            println!("SKIP: {test} needs {symbol}, missing on this kernel (no BTF FUNC)");
            return false;
        }
        match coverage
            .core
            .incompatible
            .iter()
            .find(|drift| drift.symbol == *symbol)
        {
            Some(drift) => println!(
                "SKIP: {test} needs {symbol}, incompatible on this kernel: {}",
                drift.reason
            ),
            None => println!("SKIP: {test} needs {symbol}, in no bucket (resolver gap?)"),
        }
        return false;
    }
    true
}

fn lane_ready(name: &str) -> bool {
    if !is_root() {
        println!("SKIP: {name} requires root (euid != 0)");
        return false;
    }
    if !btf_available() {
        println!("SKIP: {name} requires /sys/kernel/btf/vmlinux");
        return false;
    }
    if validated_any_links() == 0 {
        println!("SKIP: {name} needs ≥1 validated hook (none on this kernel)");
        return false;
    }
    true
}

/// Suite serialization lock: sensors are system-wide. The privileged proof
/// holds this across its whole body (attach→detach). Poison-tolerant.
static SUITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn suite_guard() -> std::sync::MutexGuard<'static, ()> {
    SUITE_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// Workspace-relative path of the built kcrypto object.
fn kcrypto_object_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/kryprobe-bpf/kcrypto.bpf.o")
}

/// A `bpftool link show` block header: `<id>:` followed by the link
/// kind, e.g. `15125: tracing  prog 18393` (K4 evidence
/// `evidence/k4-1/s1-mon.d/link-*.txt`).
fn is_link_header(line: &str) -> bool {
    let mut parts = line.splitn(2, ':');
    matches!(parts.next(), Some(id) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_some()
}

/// Count TRUE `trace_fexit` links in `bpftool link show` output.
///
/// Each link is a block (a `<id>:` header plus continuation lines); only
/// blocks carrying `attach_type trace_fexit` count. Foreign links
/// (`raw_tracepoint`/`perf_event`, 1–2 lines each) and transient
/// `Error: ...` lines are ignored, and empty output yields 0. Counting
/// raw lines instead passes the gate mid-ramp (3 lines per tracing
/// link), which flaked exactness assertions — see K4 T1 root cause.
fn count_trace_fexit_links(output: &str) -> usize {
    let mut count = 0;
    let mut in_block = false;
    let mut block_has_fexit = false;
    for line in output.lines() {
        if is_link_header(line) {
            in_block = true;
            block_has_fexit = false;
        } else if in_block && !block_has_fexit && line.contains("attach_type trace_fexit") {
            block_has_fexit = true;
            count += 1;
        }
    }
    count
}

/// Tracing-link count via bpftool (lane-only helper; the test runs as
/// root so no sudo indirection is needed). `None` when bpftool itself
/// errors (transient during attach storms — the caller retries; the
/// overall timeout keeps a broken bpftool loud).
fn link_count_or_none() -> Option<usize> {
    let output = std::process::Command::new("bpftool")
        .args(["link", "show"])
        .output()
        .or_else(|_| {
            std::process::Command::new("/usr/sbin/bpftool")
                .args(["link", "show"])
                .output()
        })
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(count_trace_fexit_links(&text))
}

/// `target_btf_id` of one `bpftool link show` detail line (`None`
/// when the line carries no target id; mirrors `live_k5.rs`).
fn parse_target_btf_id(line: &str) -> Option<u32> {
    let mut words = line.split_whitespace();
    while let Some(word) = words.next() {
        if word == "target_btf_id" {
            return words.next()?.parse().ok();
        }
    }
    None
}

/// `target_btf_id` values of TRUE `trace_fexit` links in `bpftool
/// link show` output (tier-1 round-14 U-MAJOR-1, mirrors
/// `live_k5.rs`): one id per fexit block — the attached kernel
/// function's live-BTF id, the same id space the bringup
/// validated — in block order. Foreign and non-fexit blocks
/// contribute nothing.
fn trace_fexit_target_ids(output: &str) -> Vec<u32> {
    let mut ids = Vec::new();
    let mut in_fexit_block = false;
    let mut taken = false;
    for line in output.lines() {
        if is_link_header(line) {
            in_fexit_block = false;
            taken = false;
        } else if !taken && !in_fexit_block && line.contains("attach_type trace_fexit") {
            in_fexit_block = true;
        } else if in_fexit_block
            && !taken
            && let Some(id) = parse_target_btf_id(line)
        {
            ids.push(id);
            taken = true;
        }
    }
    ids
}

/// `target_btf_id`s of TRUE `trace_fexit` links via bpftool. `None`
/// when bpftool itself errors (the caller retries).
fn link_target_ids_or_none() -> Option<Vec<u32>> {
    let output = std::process::Command::new("bpftool")
        .args(["link", "show"])
        .output()
        .or_else(|_| {
            std::process::Command::new("/usr/sbin/bpftool")
                .args(["link", "show"])
                .output()
        })
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(trace_fexit_target_ids(&text))
}

#[test]
fn link_parser_empty_case() {
    // `link-0.txt`: zero bytes before attach.
    assert_eq!(count_trace_fexit_links(""), 0);
    assert_eq!(count_trace_fexit_links("\n"), 0);
}

#[test]
fn link_parser_midramp_with_error_case() {
    // Verbatim `s1-mon.d/link-21.txt` (modulo trailing spaces): 3
    // tracing links plus a transient per-id error line → 3, not 10.
    let sample = "15125: tracing  prog 18393\n\
        \tprog_type tracing  attach_type trace_fexit\n\
        \ttarget_obj_id 1  target_btf_id 105300\n\
        15126: tracing  prog 18394\n\
        \tprog_type tracing  attach_type trace_fexit\n\
        \ttarget_obj_id 1  target_btf_id 105301\n\
        15127: tracing  prog 18395\n\
        \tprog_type tracing  attach_type trace_fexit\n\
        \ttarget_obj_id 1  target_btf_id 105317\n\
        Error: can't get link by id (15128): Resource temporarily unavailable\n";
    assert_eq!(count_trace_fexit_links(sample), 3);
}

#[test]
fn target_id_parser_pins_fexit_blocks() {
    // Same mid-ramp shape: ids kept per fexit block in order, the
    // error line contributes nothing.
    let sample = "15125: tracing  prog 18393\n\
        \tprog_type tracing  attach_type trace_fexit\n\
        \ttarget_obj_id 1  target_btf_id 105300\n\
        15126: tracing  prog 18394\n\
        \tprog_type tracing  attach_type trace_fexit\n\
        \ttarget_obj_id 1  target_btf_id 105301\n\
        15127: raw_tracepoint  prog 18395\n\
        \tprog_type tracing  attach_type trace_raw_tp\n\
        \ttarget_obj_id 0  target_btf_id 999999\n\
        Error: can't get link by id (15128): Resource temporarily unavailable\n";
    assert_eq!(trace_fexit_target_ids(sample), vec![105300, 105301]);
    assert_eq!(trace_fexit_target_ids(""), Vec::<u32>::new());
}

#[test]
fn link_parser_foreign_only_case() {
    // Verbatim shapes from `s3-late-module-load.txt` (1-line
    // raw_tracepoint/perf_event) and `s4-two-implementations.txt`
    // (2-line perf_event + uprobe/uretprobe continuation): no fexit → 0.
    let sample = "15407: raw_tracepoint  prog 18717\n\
        15408: raw_tracepoint  prog 18718\n\
        15410: perf_event  prog 18716\n\
        15826: perf_event  prog 18715\n\
        \tuprobe /proc/self/fd/18+0x27a60\n\
        15827: perf_event  prog 18715\n\
        \turetprobe /proc/self/fd/58+0x315f0  cookie 413\n";
    assert_eq!(count_trace_fexit_links(sample), 0);
}

#[test]
fn link_parser_full_session_case() {
    // A fully attached session holds one core trace_fexit link per
    // validated core hook (single sensor, H1(b); 9 on a full host,
    // was 18 across the twins), plus resolved route hooks; the live
    // gate waits for the validated count (the synthetic sample
    // models the full-host 9). Foreign links interleaved must not
    // inflate the count.
    let mut sample = String::from("15407: raw_tracepoint  prog 18717\n");
    for id in 15125..15125 + 9 {
        sample.push_str(&format!(
            "{id}: tracing  prog {}\n\tprog_type tracing  attach_type trace_fexit\n\ttarget_obj_id 1  target_btf_id 105300\n",
            18393 + (id - 15125)
        ));
    }
    sample.push_str("15826: perf_event  prog 18715\n\tuprobe /proc/self/fd/18+0x27a60\n");
    assert_eq!(count_trace_fexit_links(&sample), 9);
}

fn lane_runtime() -> kryprobe_core::capability::RuntimeCapabilities {
    kryprobe_core::capability::RuntimeCapabilities {
        kernel_release: "lane".to_owned(),
        uprobe_multi: true,
        cookies: true,
        ringbuf: true,
        btf_present: true,
        userns: true,
        yama_scope: 0,
        caps: vec!["CAP_BPF".to_owned(), "CAP_SYS_ADMIN".to_owned()],
    }
}

fn row_kind(obs: &kryprobe_core::evidence::NativeObservation) -> &str {
    obs.backend_payload
        .get("row")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("?")
}

/// Compact per-(row,family,op,result,algorithm) call sums for failure
/// messages (only rendered on failure).
fn breakdown(observations: &[kryprobe_core::evidence::NativeObservation]) -> String {
    let mut sums: std::collections::BTreeMap<(String, String, String, String, String), u64> =
        std::collections::BTreeMap::new();
    for obs in observations {
        let key = (
            row_kind(obs).to_owned(),
            obs.backend_payload
                .get("family")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
                .to_owned(),
            obs.backend_payload
                .get("op")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
                .to_owned(),
            obs.backend_payload
                .get("result")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
                .to_owned(),
            obs.backend_payload
                .get("algorithm")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
                .to_owned(),
        );
        let calls = obs.backend_payload["counts"]["calls"].as_u64().unwrap_or(0);
        *sums.entry(key).or_default() += calls;
    }
    format!("{sums:?}")
}

/// Sum `counts.calls` over agg observations matching
/// (family, op, result, algorithm).
fn sum_obs(
    observations: &[kryprobe_core::evidence::NativeObservation],
    family: &str,
    op: &str,
    result: &str,
    alg: &str,
) -> u64 {
    observations
        .iter()
        .filter(|o| row_kind(o) == "agg")
        .filter(|o| {
            o.backend_payload
                .get("family")
                .and_then(serde_json::Value::as_str)
                == Some(family)
        })
        .filter(|o| {
            o.backend_payload
                .get("op")
                .and_then(serde_json::Value::as_str)
                == Some(op)
        })
        .filter(|o| {
            o.backend_payload
                .get("result")
                .and_then(serde_json::Value::as_str)
                == Some(result)
        })
        .filter(|o| {
            o.backend_payload
                .get("algorithm")
                .and_then(serde_json::Value::as_str)
                == Some(alg)
        })
        .map(|o| {
            o.backend_payload["counts"]["calls"]
                .as_u64()
                .expect("calls")
        })
        .sum()
}

/// Needed symbol → the (family, op) its probe records.
/// Hook-injective by BPF construction: each `observe()` call site
/// in `crates/bpf-kcrypto/src/bin/kcrypto.rs` records a unique
/// pair, so a fired row for the pair proves that symbol's link
/// existed. Panics on an unmapped symbol: a need without a fired
/// rule would silently skip, so new needs fail loud here.
fn live_proof_probe_cells(symbol: &str) -> (&'static str, &'static str) {
    match symbol {
        "crypto_skcipher_encrypt" => ("skcipher", "encrypt"),
        "crypto_skcipher_decrypt" => ("skcipher", "decrypt"),
        "crypto_aead_encrypt" => ("aead", "encrypt"),
        "crypto_aead_decrypt" => ("aead", "decrypt"),
        "crypto_ahash_digest" => ("ahash", "digest"),
        "crypto_shash_digest" => ("shash", "digest"),
        "crypto_shash_finup" => ("shash", "finup"),
        _ => panic!("live_proof_probe_cells: no fired rule for needed symbol {symbol}"),
    }
}

/// True when the outcome carries a fired agg row from the needed
/// symbol's probe (calls > 0 over any result/algorithm — error
/// rows still prove the probe fired, hence the link existed).
/// Queued completions never yield agg rows: on the gated raw legs
/// the chase is skipped on QUEUED and they divert to totals-only,
/// while the shash legs are fully synchronous (QUEUED unreachable
/// — see the `observe_queued_unattributed` doc in kcrypto.rs). A
/// queued-only leg would read dry here — the documented
/// attached-but-dry one-sidedness, not a missed firing (tier-1
/// round-33; qualified round-34).
fn live_proof_fired(
    observations: &[kryprobe_core::evidence::NativeObservation],
    symbol: &str,
) -> bool {
    let (family, op) = live_proof_probe_cells(symbol);
    observations.iter().any(|obs| {
        row_kind(obs) == "agg"
            && obs
                .backend_payload
                .get("family")
                .and_then(serde_json::Value::as_str)
                == Some(family)
            && obs
                .backend_payload
                .get("op")
                .and_then(serde_json::Value::as_str)
                == Some(op)
            && obs.backend_payload["counts"]["calls"].as_u64().unwrap_or(0) > 0
    })
}

/// In-process completed-outcome authorizer (codex tier-2 T2b
/// finding 2): the outcome carries the session's own evidence. A
/// needed leg with fired rows the gate never saw panics (rows ⟹
/// the link existed ⟹ a harness miss — poll-independent proof,
/// checked first); otherwise the skip needs BOTH a weak Attachment
/// dimension (the session admits attach shortfall: attached <
/// expected or a darkened family) AND window coverage
/// (`window_blind == false` from the gate's outage tracker).
/// Coverage rules out harness blindness (codex tier-2 T3 finding 1,
/// mechanism T4 finding 1): a blind gate over attached needs plus
/// an UNRELATED refusal yields exactly the dry + weak-Attachment
/// shape — but a quiet window with no ≥5s blind stretch proves
/// the links were absent (links persist; any mid-window success
/// with live links would have seen them). Fixed counts and
/// freshness bounds cannot substitute: both are satisfiable by
/// polls entirely outside the capture window. A complete
/// dimension — or a blind window — panics (vmlinux BTF is
/// immutable, so the gate's validation cannot drift from the
/// session's). Returns only on an honest skip. Residual
/// one-sidedness (documented, same as the text authorizer): an
/// attached-but-dry needed leg with no ambient rows skips instead
/// of asserting.
fn authorize_live_proof_skip(
    outcome: &kryprobe_cli::live::LiveOutcome,
    need_ids: &[(&str, u32)],
    seen: &std::collections::HashSet<u32>,
    window_blind: bool,
) {
    for (symbol, id) in need_ids {
        if live_proof_fired(&outcome.observations, symbol) {
            assert!(
                seen.contains(id),
                "live_capture_proves_session: needed {symbol} fired rows but the gate never saw its link — harness miss, not a refusal ({})",
                breakdown(&outcome.observations)
            );
            println!(
                "live_capture_proves_session: needed {symbol} fired and gate-observed (trip failed on sibling legs)"
            );
        }
    }
    // Window-coverage floor (codex tier-2 T3 finding 1, mechanism
    // T4 finding 1): the weak-dim skip below additionally needs a
    // covered window — a blind gate over attached needs plus an
    // UNRELATED refusal yields exactly the dry + weak-Attachment
    // shape, so the dimension alone cannot authorize it. The flag
    // comes from the gate's outage tracker: fixed counts and
    // freshness bounds are satisfiable by polls entirely outside
    // the capture window (pre-attach successes, a post-detach
    // sliver — the child stays alive after detach). Fired rows
    // above stay poll-independent proof (checked first).
    assert!(
        !window_blind,
        "live_capture_proves_session: exit-3 skip needs window coverage — bpftool was blind for ≥5s of the gate window (or never answered): harness blindness, and the weak Attachment dim may name unrelated legs, not a refusal"
    );
    let attach_complete = outcome
        .coverage
        .dimension(kryprobe_core::evidence::CoverageDimension::Attachment)
        .status
        == kryprobe_core::enums::CoverageStatus::CompleteForDeclaredBoundary;
    if attach_complete {
        panic!(
            "live_capture_proves_session: attach-complete session with unseen needs — the gate missed live links, not a refusal ({})",
            breakdown(&outcome.observations)
        );
    }
    println!(
        "live_capture_proves_session: Attachment dimension weak — session admits attach shortfall"
    );
}

#[cfg(test)]
mod live_proof_outcome_tests {
    use super::*;

    // NOTE (codex tier-2 T2b finding 2; polarity pins tier-1
    // round-33): `authorize_live_proof_skip`'s dimension polarity
    // is pinned via `dry_outcome` below (dry+Partial skips,
    // dry+Complete panics). The fired-join's row paths
    // (`row`/`family`/`op`/`counts.calls` over
    // `NativeObservation.backend_payload`) are shared verbatim with
    // `breakdown()`/`sum_obs()`, which the proof test's own
    // post-trip asserts exercise over real observations on every
    // lane run, and the branch structure mirrors the text
    // authorizer, which `live_k5.rs::gate_outcome_tests` pins
    // exhaustively (a scripted `drive_session` cannot feed the
    // fired branch — `SuccessBackend` who-ifies every decode).
    /// Minimal completed outcome: dry (no observations),
    /// caller-chosen attachment status, everything else inert.
    fn dry_outcome(
        status: kryprobe_core::enums::CoverageStatus,
    ) -> kryprobe_cli::live::LiveOutcome {
        let mut coverage = kryprobe_core::evidence::CoverageSummary::not_run();
        coverage.attachment = kryprobe_core::evidence::DimensionCoverage::new(
            status,
            kryprobe_core::evidence::ValidityInterval {
                start_ns: 0,
                end_ns: None,
            },
        );
        kryprobe_cli::live::LiveOutcome {
            observations: Vec::new(),
            summary: kryprobe_core::backend::BackendSummary {
                backend: kryprobe_core::enums::BackendId::KCrypto,
                observations: 0,
                integrity: kryprobe_core::evidence::IntegritySummary::default(),
            },
            coverage,
            integrity: kryprobe_core::evidence::IntegritySummary::default(),
            terminal_state: kryprobe_core::session::SessionState::Finalized,
            interrupted: false,
            enrichment: None,
            lifecycle_totals: None,
            fence: None,
            fips: None,
            stop: None,
            workload_preflight: None,
            workload_terminal: None,
            workload_capture: None,
            workload_misses: None,
            workload_attribution_error: None,
            canary_receipt: None,
            live_boundary: None,
            stashed_terminal: None,
            terminal_reconcile: None,
            api_session: None,
            capture_window: None,
        }
    }

    #[test]
    fn authorizer_skips_on_dry_weak_attach() {
        let outcome = dry_outcome(kryprobe_core::enums::CoverageStatus::Partial);
        let seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
        authorize_live_proof_skip(&outcome, &[("crypto_ahash_digest", 2)], &seen, false);
    }

    #[test]
    #[should_panic(expected = "attach-complete session")]
    fn authorizer_panics_on_dry_complete_attach() {
        let outcome =
            dry_outcome(kryprobe_core::enums::CoverageStatus::CompleteForDeclaredBoundary);
        let seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
        authorize_live_proof_skip(&outcome, &[("crypto_ahash_digest", 2)], &seen, false);
    }

    #[test]
    #[should_panic(expected = "harness blindness")]
    fn authorizer_panics_on_blind_weak_attach() {
        // Tier-2 T3 finding 1 regression case (mechanism T4 finding
        // 1): dry + weak Attachment on a blind window is exactly
        // the blind-gate / unrelated-refusal shape — the weak dim
        // may name legs this test never needed, so the skip is
        // unauthorized. The timing shapes feeding the flag (T4-1's
        // pre-attach + sliver successes with a blind middle) are
        // pinned on the tracker itself (poll_outage tests, compiled
        // into this target via the support include above).
        let outcome = dry_outcome(kryprobe_core::enums::CoverageStatus::Partial);
        let seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
        authorize_live_proof_skip(&outcome, &[("crypto_ahash_digest", 2)], &seen, true);
    }

    #[test]
    #[should_panic(expected = "harness blindness")]
    fn authorizer_panics_on_t4_shape_wired_through_tracker() {
        // Tier-2 T4 finding 1 end-to-end shape: successes before
        // attach and one sliver after detach (this loop polls
        // before checking session end), blind during capture —
        // the latched outage must refuse the skip.
        let t0 = std::time::Instant::now();
        let mut outage = poll_outage::PollOutage::new(t0);
        outage.note_success(t0);
        outage.note_success(t0);
        outage.note_success(t0);
        outage.note_failure(t0);
        outage.note_failure(t0 + std::time::Duration::from_secs(16));
        outage.note_success(t0 + std::time::Duration::from_secs(16));
        let outcome = dry_outcome(kryprobe_core::enums::CoverageStatus::Partial);
        let seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
        authorize_live_proof_skip(
            &outcome,
            &[("crypto_ahash_digest", 2)],
            &seen,
            outage.blind(t0 + std::time::Duration::from_secs(20)),
        );
    }

    #[test]
    fn probe_cells_pin_all_seven_needs() {
        // Index-parallel to NEEDED in live_capture_proves_session;
        // a swapped pair would authorize against the wrong leg.
        assert_eq!(
            live_proof_probe_cells("crypto_skcipher_encrypt"),
            ("skcipher", "encrypt")
        );
        assert_eq!(
            live_proof_probe_cells("crypto_skcipher_decrypt"),
            ("skcipher", "decrypt")
        );
        assert_eq!(
            live_proof_probe_cells("crypto_aead_encrypt"),
            ("aead", "encrypt")
        );
        assert_eq!(
            live_proof_probe_cells("crypto_aead_decrypt"),
            ("aead", "decrypt")
        );
        assert_eq!(
            live_proof_probe_cells("crypto_ahash_digest"),
            ("ahash", "digest")
        );
        assert_eq!(
            live_proof_probe_cells("crypto_shash_digest"),
            ("shash", "digest")
        );
        assert_eq!(
            live_proof_probe_cells("crypto_shash_finup"),
            ("shash", "finup")
        );
    }
}

#[test]
#[ignore = "BPF lane: run under sudo with the lane lock + lease"]
fn live_capture_proves_session() {
    let _suite = suite_guard();
    if !lane_ready("live_capture_proves_session") {
        return;
    }
    if !kryprobe_testkit::alg_fixture::aead_alg_available("gcm(aes)") {
        println!(
            "SKIP: live_capture_proves_session requires an AEAD alg (none bind on this kernel)"
        );
        return;
    }
    // Per-hook traffic gate (tier-1 round-11 U2): the strict
    // asserts below need rows from all four op families (skcipher
    // enc+dec, aead enc+dec+bad-tag, ahash digest-or-final shape
    // (G1 — the digest hook attaches on both shapes; only the
    // firing leg differs), shash digest+finup) — a degraded kernel
    // the product captures on
    // must skip here, not go red.
    if !require_core_hooks(
        "live_capture_proves_session",
        &[
            "crypto_skcipher_encrypt",
            "crypto_skcipher_decrypt",
            "crypto_aead_encrypt",
            "crypto_aead_decrypt",
            "crypto_ahash_digest",
            "crypto_shash_digest",
            "crypto_shash_finup",
        ],
    ) {
        return;
    }
    let _env = env_guard();
    let prior = std::env::var_os("KRYPROBE_BPF_DIR");
    // Both the backend's `configure` and the session sensor resolve the
    // object through the consolidated locator; elevated runs refuse the
    // env tier, so the lane-staged exe tier serves (the env set below is
    // belt-and-braces for manual non-lane runs).
    let object_path = kcrypto_object_path();
    assert!(
        object_path.is_file(),
        "BPF object must be prebuilt: {}",
        object_path.display()
    );
    set_bpf_dir(object_path.as_os_str());

    // Mid-session traffic burst (positive control): gated on the
    // session sensor fully attached (one true `trace_fexit` link per
    // validated core hook — one session per K4 graded gates) —
    // deterministic, no sleep-guessing against BPF load times — and
    // done well before the window closes. Synchronously prepare
    // before run_live_capture can attach. The worker only
    // clones/finalizes the retained operation after readiness.
    let prepared = kryprobe_testkit::alg_fixture::PreparedHashFinups::new("sha512")
        .expect("prepare hash prefix before attachment");
    // Start-clean (tier-1 round-13 S-MINOR-6, mirrors live_k5's
    // `gate_needed_links`): R11's lowered threshold trips
    // instantly on a dirty degraded lane with zero session links,
    // firing traffic before attach — a dirty lane fails loudly
    // here instead.
    assert_eq!(
        link_count_or_none(),
        Some(0),
        "live_capture_proves_session: lane must start clean (no kryprobe-owned trace_fexit links)"
    );
    // Needed-leg ids (tier-1 round-14 U-MAJOR-1): the strict
    // asserts below need rows from these 7 hooks, so the gate trips
    // when their `target_btf_id`s are OBSERVED — validation counts
    // can't see per-point refusal (a refused needed leg spun the
    // old count gate into a timeout panic, or tripped it via
    // unrelated links and failed row asserts, where production
    // captures degraded).
    const NEEDED: [&str; 7] = [
        "crypto_skcipher_encrypt",
        "crypto_skcipher_decrypt",
        "crypto_aead_encrypt",
        "crypto_aead_decrypt",
        "crypto_ahash_digest",
        "crypto_shash_digest",
        "crypto_shash_finup",
    ];
    let coverage = match kryprobe_privilege::btf_resolve::resolve_hook_coverage() {
        Ok(coverage) => coverage,
        Err(err) => {
            println!(
                "SKIP: live_capture_proves_session needs readable BTF for the attach gate: {err}"
            );
            return;
        }
    };
    let mut need_ids = Vec::with_capacity(NEEDED.len());
    for symbol in NEEDED {
        match coverage.core.ids.get(symbol) {
            Some(id) => need_ids.push((symbol, *id)),
            None => {
                println!(
                    "SKIP: live_capture_proves_session needs {symbol} observed, unvalidated on this kernel"
                );
                return;
            }
        }
    }

    // Main run in the background: 8s window, 1s ticks → 9 ticks
    // (opening + mids + closing). The main thread gates on observed
    // needed ids, fires traffic inline after the trip, then joins.
    // (Roles swapped vs the old shape — the session blocked main
    // while a traffic thread gated on counts; the needed-id gate
    // must see session end to skip a refused session promptly
    // instead of joining a worker spinning on a dead count.)
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(8),
        tick_ms: 1000,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let runtime = lane_runtime();
    // Window-coverage proof for the exit authorizer (codex
    // tier-2 T3 finding 1, mechanism T4 finding 1): the weak-dim
    // skip conjoins session evidence with this outage tracker,
    // ruling out harness blindness (a blind gate over attached
    // needs + an unrelated refusal would otherwise skip).
    // Coverage, not magnitude or recency: pre-attach successes and
    // a post-detach sliver poll satisfy any fixed count or
    // freshness bound while missing the whole capture window — the
    // child stays alive after detach, and this loop polls before
    // checking session end. Seeded here, immediately before
    // spawning the worker and after all pre-launch setup (codex
    // tier-2 T6 finding 1, placement refined by T7 finding 2):
    // pre-spawn setup time is not window time (nothing can attach
    // before the session exists), so measuring it could only latch
    // a slow setup into false blindness — while post-spawn time
    // must be measured, since the worker runs concurrently.
    let mut outage = poll_outage::PollOutage::new(std::time::Instant::now());
    let session = std::thread::spawn(move || kryprobe_cli::live::run_live_capture(&cfg, &runtime));
    let start = std::time::Instant::now();
    // Needed ids ever observed (codex tier-2 T2b finding 2): the
    // exit authorizer joins these sticky sightings against the
    // outcome's own rows — fired-but-unseen is a harness miss.
    // (`missing` below is the per-poll trip variable, not this.)
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut last_log = std::time::Instant::now() - std::time::Duration::from_secs(10);
    let gate_wait = loop {
        if let Some(ids) = link_target_ids_or_none() {
            outage.note_success(std::time::Instant::now());
            for (_, id) in &need_ids {
                if ids.contains(id) {
                    seen.insert(*id);
                }
            }
            let missing: Vec<&str> = need_ids
                .iter()
                .filter(|(_, id)| !ids.contains(id))
                .map(|(symbol, _)| *symbol)
                .collect();
            if missing.is_empty() {
                break start.elapsed();
            }
            if last_log.elapsed() >= std::time::Duration::from_secs(5) {
                println!(
                    "live proof: waiting for attach (missing: {:?}, {:?} elapsed)",
                    missing,
                    start.elapsed()
                );
                last_log = std::time::Instant::now();
            }
        } else {
            outage.note_failure(std::time::Instant::now());
        }
        if session.is_finished() {
            // Coverage cutoff frozen at completion detection
            // (codex tier-2 T6 finding 2): the exit authorizer
            // below evaluates the tracker at THIS instant, not
            // after joining the worker — a scheduling pause during
            // result handling must not flip a covered window.
            let completed_at = std::time::Instant::now();
            // Session ended without a trip: attach is synchronous
            // at startup, so a completed session refused the
            // untripped legs — traffic never fired, so the proof
            // skips. Total refusal (`Unusable`) skips the same way
            // (the error itself is the outcome evidence); only
            // `Internal` (a kryprobe defect) fails loudly. A
            // completed outcome authorizes its own skip via its
            // rows + Attachment dimension (codex tier-2 T2b
            // finding 2) CONJOINED with the window-coverage floor
            // (codex tier-2 T3 finding 1, mechanism T4 finding 1):
            // coverage proves window visibility, never attach
            // truth — but outcomes alone cannot distinguish
            // needed-refused from attached-but-blind plus an
            // unrelated refusal, so the outage latch rules out
            // blindness.
            match session
                .join()
                .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
            {
                Err(err) if matches!(err, kryprobe_cli::live::LiveError::Internal(_)) => {
                    panic!("live capture failed: {err}")
                }
                Err(err) => {
                    println!(
                        "SKIP: live_capture_proves_session needs a usable session, refused: {err}"
                    );
                    return;
                }
                Ok(outcome) => {
                    authorize_live_proof_skip(
                        &outcome,
                        &need_ids,
                        &seen,
                        outage.blind(completed_at),
                    );
                    let unseen: Vec<&str> = need_ids
                        .iter()
                        .filter(|(_, id)| !seen.contains(id))
                        .map(|(symbol, _)| *symbol)
                        .collect();
                    println!(
                        "SKIP: live_capture_proves_session needs {} observed, refused at load/attach on this kernel",
                        unseen.join("/")
                    );
                    return;
                }
            }
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(180),
            "live_capture_proves_session: sensors attach within 180s (links: {:?})",
            link_count_or_none()
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    println!("live proof: attach gate passed after {gate_wait:?}");
    // Traffic inline after the trip (session live, needed legs
    // observing): the positive controls the asserts pin below.
    // Wrapped in `catch_unwind` (tier-1 round-15 R15-M4): a
    // fixture `.expect()` failure must not detach the session
    // thread — its sensor would stay live until the window ends
    // and trip the next lane test's start-clean assert. The join
    // below reaps the session FIRST; only then does a traffic
    // panic resume (it still fails the test — a traffic panic is a
    // fixture failure, never a skip).
    let traffic_outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let sk =
            kryprobe_testkit::alg_fixture::skcipher_roundtrip("cbc(aes)", 20).expect("skcipher");
        let single = kryprobe_testkit::alg_fixture::hash_digest("sha512", 8).expect("hash");
        let multi = prepared
            .finish(4)
            .expect("cloned finups and digest goldens");
        let aead = kryprobe_testkit::alg_fixture::aead_roundtrip("gcm(aes)", 10).expect("aead");
        kryprobe_testkit::alg_fixture::aead_decrypt_bad_tag("gcm(aes)")
            .expect("bad-tag decrypt must EBADMSG");
        (sk, single, multi, aead)
    }));
    // Join the window (BEFORE resuming any traffic panic), then
    // attest. A post-trip `Unusable` means the session degraded
    // after attach — the asserts can't run, so the proof skips;
    // `Internal` (a kryprobe defect) fails.
    let joined = session
        .join()
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
    // Defect-first attribution (tier-1 round-20 U-MINOR-8,
    // three cases spelled out round-22 U7): `Internal` panics
    // here (a kryprobe defect reports, not a concurrent fixture
    // panic); a traffic-only failure fails at the resume below;
    // `Unusable` skips in the match only with ok traffic (with a
    // traffic panic the resume fails first).
    if let Err(err) = &joined
        && matches!(err, kryprobe_cli::live::LiveError::Internal(_))
    {
        panic!("live capture failed: {err}");
    }
    let (sk, single, multi, aead) = match traffic_outcome {
        Ok(values) => values,
        Err(payload) => std::panic::resume_unwind(payload),
    };
    let outcome = match joined {
        Ok(outcome) => outcome,
        Err(err) if !matches!(err, kryprobe_cli::live::LiveError::Internal(_)) => {
            println!(
                "SKIP: live_capture_proves_session needs a usable session end-to-end, refused after attach: {err}"
            );
            return;
        }
        Err(_) => unreachable!("Internal panics defect-first above"),
    };
    assert_eq!((sk.enc, sk.dec), (20, 20), "skcipher positive control");
    assert_eq!((single.digests, single.digest_len), (8, 64), "hash control");
    assert_eq!(
        (multi.digests, multi.digest_len),
        (4, 64),
        "cloned finup control"
    );
    assert_eq!((aead.enc, aead.dec), (10, 10), "aead control");

    // Observations decode; ids are unique and positive. (G9: NOT
    // 1..N — G2 latest-per-key eviction consumes issuer ids for rows
    // that later ticks overwrite, so survivors are a sparse
    // subsequence; H2 pins latest-wins at first-seen slots.)
    assert!(!outcome.observations.is_empty(), "session decodes rows");
    let mut seen = std::collections::HashSet::new();
    for obs in &outcome.observations {
        assert!(obs.id.get() > 0, "positive ids");
        assert!(seen.insert(obs.id.get()), "ids unique across session");
        assert_eq!(obs.backend, kryprobe_core::enums::BackendId::KCrypto);
    }
    // Finalize counts decodes, observations carry latest-per-key survivors
    // (documented in live.rs): strictly more decodes than survivors —
    // the totals key repeats every tick, so eviction always engages.
    assert!(
        outcome.summary.observations > outcome.observations.len() as u64,
        "finalize(decodes) > emitted(survivors): {} vs {}",
        outcome.summary.observations,
        outcome.observations.len()
    );
    assert_eq!(
        outcome.summary.backend,
        kryprobe_core::enums::BackendId::KCrypto
    );

    // Latest-wins: one totals row (single Totals key across all ticks, last
    // tick wins). Cross-tick conservation sums are meaningless post-eviction,
    // so the totals row asserts presence plus traffic flow instead.
    let totals: Vec<_> = outcome
        .observations
        .iter()
        .filter(|o| row_kind(o) == "totals")
        .collect();
    assert_eq!(totals.len(), 1, "latest-wins: exactly one totals row");
    assert!(
        totals[0].backend_payload["counts"]["calls"]
            .as_u64()
            .expect("calls")
            >= 1,
        "KTOT observed traffic"
    );

    // Fixture truth present (lower bounds: ambient traffic may add rows,
    // never remove the driven ones).
    // skcipher bounds are 18, not 20 (G9 kworker-miss finding: cbc(aes)
    // is cryptd-async here and ~1% of kworker completions never reach
    // BPF — see the driver test comment + evidence/review-remain/
    // g9-kworker-miss/). Other sync families pin full fixture counts
    // (no kworker leg); shash finup is a lower bound instead (L4 F2:
    // ambient variance — see the assert comment).
    assert!(
        sum_obs(
            &outcome.observations,
            "skcipher",
            "encrypt",
            "ok",
            "cbc(aes)"
        ) >= 18,
        "skcipher encrypt rows decode; breakdown: {}",
        breakdown(&outcome.observations)
    );
    assert!(
        sum_obs(
            &outcome.observations,
            "skcipher",
            "decrypt",
            "ok",
            "cbc(aes)"
        ) >= 18,
        "skcipher decrypt rows decode"
    );
    // Kernel-shape-aware hash proof (G1): digest-shaped kernels
    // (6.12+ routing) land the 8 oneshots in ahash/digest rows
    // behind sync shash digest/finup legs; 5.14 routes hash
    // through ahash/final (ok rows, zero bytes by design), where
    // the 4 clone finalize also land and no shash rows fire at
    // all (native ahash drivers; guest row dump). Positive proof
    // on whichever shape the kernel emits — NEITHER shape at >=8
    // fails loud (zero coverage never passes). Shape is read from
    // the decoded rows, never a kernel-version string. (The
    // attach gate above still keys on the `crypto_ahash_digest`
    // link: the hook validates and attaches on final-shaped
    // kernels too — it simply never fires there, as the el9 FIPS
    // lane proved.)
    let ahash_digest = sum_obs(&outcome.observations, "ahash", "digest", "ok", "sha512");
    let ahash_final = sum_obs(&outcome.observations, "ahash", "final", "ok", "sha512");
    assert!(
        ahash_digest >= 8 || ahash_final >= 8,
        "ahash rows decode in either kernel shape (digest={ahash_digest}, \
         final={ahash_final}, need one >= 8); breakdown: {}",
        breakdown(&outcome.observations)
    );
    let digest_shape = ahash_digest >= 8;
    if digest_shape {
        assert!(
            sum_obs(&outcome.observations, "shash", "digest", "ok", "sha512") >= 8,
            "shash digest rows decode (digest shape)"
        );
    }
    if digest_shape {
        // Ambient-proof lower bound (L4 F2): identical FIPS-guest runs
        // observed 4, 7, and 34 shash-finup calls — ambient-system
        // sha512-finup pollution lands in these agg rows, which carry no
        // tgid, so driven-only exactness here would need a ctx join
        // (disproportionate; the ctx suites already prove per-process
        // exactness). Byte/caller exactness below stays exact by scoping
        // to the rows our own tgid claims via `who` rows.
        assert!(
            sum_obs(&outcome.observations, "shash", "finup", "ok", "sha512") >= 4,
            "driven finups present (ambient may add); breakdown: {}",
            breakdown(&outcome.observations)
        );
        // Round-3 scope (tier-2 re-review): NO result filter here — scope
        // by TGID first via `who` rows below, then assert `result == "ok"`
        // on every driven row before counting. The round-2 ok filter hid
        // separately keyed error/queued rows for our tgid from the
        // zero-errors scrutiny round 1 had.
        let all_finups: Vec<_> = outcome
            .observations
            .iter()
            .filter(|o| {
                row_kind(o) == "agg"
                    && o.backend_payload["family"] == "shash"
                    && o.backend_payload["op"] == "finup"
                    && o.backend_payload["algorithm"] == "sha512"
            })
            .collect();
        println!(
            "live_capture_proves_session: {} shash-finup agg rows total",
            all_finups.len()
        );
        // Driven-only scoping (L4 F2 companion): agg rows carry no tgid,
        // so the byte/caller exactness below applies to the rows our own
        // tgid claims via `who` rows; ambient finup rows (the pollution
        // behind the 4/7/34 variance) are covered only by the lower bound
        // above. An empty driven set fails loud at the bytes assert
        // (0 != 64), never a silent pass.
        let own = std::process::id();
        let finups: Vec<_> = all_finups
            .into_iter()
            .filter(|row| {
                outcome.observations.iter().any(|o| {
                    row_kind(o) == "who"
                        && o.backend_payload["key_hash"] == row.backend_payload["key_hash"]
                        && o.backend_payload["tgid"] == own
                })
            })
            .collect();
        println!(
            "live_capture_proves_session: {} driven finup rows (own tgid)",
            finups.len()
        );
        // Assert-then-count (round 3, tier-2 re-review): every driven row
        // for our tgid is ok — restores round 1's zero-errors scrutiny
        // for the fixture TGID before the byte floor and the exact
        // who.calls count below. A separately keyed error/queued row for
        // our tgid fails here, never slips past the count.
        for row in &finups {
            assert_eq!(
                row.backend_payload["result"], "ok",
                "driven finup row for our tgid is error-free"
            );
        }
        // Lower bound (L4 F2, merged-ambient case): the driven rows hold
        // our exact 64 final-arg bytes, but same-key ambient finups (same
        // family/op/result/ctx/alg/driver — the KAgg key carries no tgid)
        // merge INTO these rows and add their own bytes. Per-process byte
        // exactness lives in the ctx suites; quiet runs still observe
        // exactly 64 here. An empty driven set fails loud (0 < 64).
        assert!(
            finups
                .iter()
                .map(|o| o.backend_payload["bytes"].as_u64().expect("bytes"))
                .sum::<u64>()
                >= 4 * 16,
            "driven final-arg bytes present (ambient may add)"
        );
        // Driven attribution (L4 F2 round 2, tier-2 I1): our tgid's
        // `who.calls` summed across the driven successful finup rows is
        // EXACTLY the fixture's 4 finups (`prepared.finish(4)` above;
        // shash is sync so no kworker leg can lose one). Same-key
        // ambient finups merge into these rows but attribute to foreign
        // tgids — they can no longer stand in for a missing driven
        // finup (the `.any()` hole: 3 driven + 1 ambient satisfied both
        // floors). Who-filter, NOT ctx join (tier-1 decision stands).
        let mut own_finup_calls: u64 = 0;
        for row in finups {
            // Ok-keyed rows (pinned by the round-3 assert above; res is in
            // the KAgg key): merged ambient ok traffic adds calls/bytes,
            // never errors/queued.
            assert_eq!(row.backend_payload["counts"]["errors"], 0);
            assert_eq!(row.backend_payload["counts"]["queued"], 0);
            let callers: Vec<_> = outcome
                .observations
                .iter()
                .filter(|o| {
                    row_kind(o) == "who"
                        && o.backend_payload["key_hash"] == row.backend_payload["key_hash"]
                })
                .collect();
            own_finup_calls += callers
                .iter()
                .filter(|o| o.backend_payload["tgid"] == std::process::id())
                .map(|o| o.backend_payload["calls"].as_u64().expect("caller calls"))
                .sum::<u64>();
            assert_eq!(
                callers
                    .iter()
                    .map(|o| o.backend_payload["calls"].as_u64().expect("caller calls"))
                    .sum::<u64>(),
                row.backend_payload["counts"]["calls"]
                    .as_u64()
                    .expect("calls"),
                "finup caller counts reconcile"
            );
        }
        assert_eq!(
            own_finup_calls, 4,
            "fixture tgid finup calls exact (ambient attributes to foreign tgids)"
        );
    } else {
        // Final shape (G1): no shash legs fire (native ahash
        // drivers); clone finalize lands in ahash/final alongside
        // the oneshots, so driven proof is the exact own-tgid
        // final-call count (8 oneshots + 4 clones = 12) via `who`
        // rows — the same who-filter discipline as the finup block
        // above, NOT a ctx join. Bytes are 0 by design, so calls
        // carry the proof. An empty driven set fails loud (0 != 12).
        let all_finals: Vec<_> = outcome
            .observations
            .iter()
            .filter(|o| {
                row_kind(o) == "agg"
                    && o.backend_payload["family"] == "ahash"
                    && o.backend_payload["op"] == "final"
                    && o.backend_payload["algorithm"] == "sha512"
            })
            .collect();
        println!(
            "live_capture_proves_session: {} ahash-final agg rows total",
            all_finals.len()
        );
        let own = std::process::id();
        let finals: Vec<_> = all_finals
            .into_iter()
            .filter(|row| {
                outcome.observations.iter().any(|o| {
                    row_kind(o) == "who"
                        && o.backend_payload["key_hash"] == row.backend_payload["key_hash"]
                        && o.backend_payload["tgid"] == own
                })
            })
            .collect();
        println!(
            "live_capture_proves_session: {} driven final rows (own tgid)",
            finals.len()
        );
        for row in &finals {
            assert_eq!(
                row.backend_payload["result"], "ok",
                "driven final row for our tgid is error-free"
            );
            assert_eq!(
                row.backend_payload["bytes"], 0,
                "final rows carry zero bytes by design"
            );
        }
        let mut own_final_calls: u64 = 0;
        for row in finals {
            assert_eq!(row.backend_payload["counts"]["errors"], 0);
            assert_eq!(row.backend_payload["counts"]["queued"], 0);
            let callers: Vec<_> = outcome
                .observations
                .iter()
                .filter(|o| {
                    row_kind(o) == "who"
                        && o.backend_payload["key_hash"] == row.backend_payload["key_hash"]
                })
                .collect();
            own_final_calls += callers
                .iter()
                .filter(|o| o.backend_payload["tgid"] == std::process::id())
                .map(|o| o.backend_payload["calls"].as_u64().expect("caller calls"))
                .sum::<u64>();
            assert_eq!(
                callers
                    .iter()
                    .map(|o| o.backend_payload["calls"].as_u64().expect("caller calls"))
                    .sum::<u64>(),
                row.backend_payload["counts"]["calls"]
                    .as_u64()
                    .expect("calls"),
                "final caller counts reconcile"
            );
        }
        assert_eq!(
            own_final_calls, 12,
            "fixture tgid final calls exact (8 oneshots + 4 clone finalize; \
             ambient attributes to foreign tgids)"
        );
    }
    assert!(
        sum_obs(&outcome.observations, "aead", "encrypt", "ok", "gcm(aes)") >= 10,
        "aead encrypt rows decode"
    );
    assert!(
        sum_obs(&outcome.observations, "aead", "decrypt", "ok", "gcm(aes)") >= 10,
        "aead decrypt rows decode"
    );
    assert!(
        sum_obs(
            &outcome.observations,
            "aead",
            "decrypt",
            "error",
            "gcm(aes)"
        ) >= 1,
        "bad-tag error row decodes"
    );

    // Idents: drained exactly once each across all ticks (no per-tick
    // finalize loss — M1 — and no duplication); healthy drain, no overflow.
    let idents: Vec<_> = outcome
        .observations
        .iter()
        .filter(|o| row_kind(o) == "ident")
        .collect();
    assert!(!idents.is_empty(), "fixture traffic yields idents");
    assert!(
        idents.iter().all(|o| {
            o.backend_payload
                .get("ident_kind")
                .and_then(serde_json::Value::as_str)
                != Some("overflow")
        }),
        "healthy drain has no OVERFLOW records"
    );
    let mut seen: std::collections::HashMap<(u64, String), usize> =
        std::collections::HashMap::new();
    for obs in &idents {
        let hash = obs.backend_payload["key_hash"].as_u64().expect("key_hash");
        let kind = obs.backend_payload["ident_kind"]
            .as_str()
            .expect("ident_kind")
            .to_owned();
        *seen.entry((hash, kind)).or_default() += 1;
    }
    for (key, count) in &seen {
        assert_eq!(*count, 1, "ident {key:?} drained exactly once");
    }

    // Healthy lane: zero losses everywhere, coverage COMPLETE.
    assert_eq!(
        outcome.summary.integrity,
        kryprobe_core::evidence::IntegritySummary::default(),
        "healthy lane: zero backend losses"
    );
    assert_eq!(
        outcome.integrity,
        kryprobe_core::evidence::IntegritySummary::default(),
        "healthy lane: zero session losses"
    );
    assert_eq!(
        outcome.coverage.overall(),
        kryprobe_core::enums::CoverageStatus::Unknown,
        "healthy lane: delivery/completion unmeasured (weaker: {:?})",
        outcome.coverage.weaker_dimensions()
    );
    assert_eq!(
        outcome.coverage.weaker_dimensions(),
        vec!["aggregate_counts", "detailed_events", "completion"],
        "T02: reconciled session still leaves delivery/completion unknown"
    );

    // A zero window is rejected before another capture is attached.
    let cfg0 = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(0),
        tick_ms: 1000,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let err = kryprobe_cli::live::run_live_capture(&cfg0, &lane_runtime())
        .expect_err("zero-window capture must fail before attach");
    assert!(matches!(
        err,
        kryprobe_cli::live::LiveError::Internal(ref reason) if reason.contains("duration")
    ));

    match prior {
        Some(value) => set_bpf_dir(&value),
        None => remove_bpf_dir(),
    }
}

#[test]
fn locator_candidates_pin_three_tier_order() {
    use kryprobe_privilege::kcrypto_backend::kcrypto_object_candidates;
    // Env file tried as-is, then exe tier, then dev tier.
    let cand_scratch = scratch("cand");
    let file = cand_scratch.path().join("cand.o");
    std::fs::write(&file, b"x").expect("candidate probe file");
    let exe = PathBuf::from("/exe/dir");
    assert_eq!(
        kcrypto_object_candidates(file.to_str(), Some(exe.as_path()), false),
        vec![
            file.clone(),
            PathBuf::from("/exe/dir/kryprobe-bpf/kcrypto.bpf.o"),
            PathBuf::from("target/kryprobe-bpf/kcrypto.bpf.o"),
        ]
    );
    // Env dir joined; unknown exe dir skips tier 2 (never fabricated).
    let dir = cand_scratch.path().join("cand-dir");
    assert_eq!(
        kcrypto_object_candidates(dir.to_str(), None, false),
        vec![
            dir.join("kcrypto.bpf.o"),
            PathBuf::from("target/kryprobe-bpf/kcrypto.bpf.o"),
        ]
    );
    // Unset env: exe tier first, dev last.
    assert_eq!(
        kcrypto_object_candidates(None, Some(exe.as_path()), false),
        vec![
            PathBuf::from("/exe/dir/kryprobe-bpf/kcrypto.bpf.o"),
            PathBuf::from("target/kryprobe-bpf/kcrypto.bpf.o"),
        ]
    );
}

/// 1B-H4: a controller walked through bring-up to `Attaching` — the
/// state `drive_session` requires on entry (production reaches it via
/// gate → detect → plan → configure in `run_live_session`).
fn attached_controller() -> kryprobe_core::session::SessionController {
    use kryprobe_core::session::SessionState as S;
    let mut controller = kryprobe_core::session::SessionController::new();
    for state in [S::Qualified, S::Discovering, S::Attaching] {
        controller.transition(state).expect("bring-up hop legal");
    }
    controller
}

/// P0-4 (3A-C-T2): scripted sensor serving canned ticks through the
/// `SessionSensor` seam — the live success path without privilege.
struct ScriptedSensor {
    script: Vec<kryprobe_privilege::kcrypto_snapshot::SnapshotRows>,
    who: kryprobe_privilege::kcrypto_backend::WhoSnapshot,
    drop_sites: [u64; 8],
    barriers: std::sync::Mutex<Vec<u64>>,
    tables: std::sync::atomic::AtomicU64,
    finished: std::sync::atomic::AtomicBool,
}

impl kryprobe_cli::live::SessionSensor for ScriptedSensor {
    fn snapshot_tick(
        &mut self,
        barrier_id: u64,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<kryprobe_privilege::kcrypto_snapshot::SnapshotRows, kryprobe_cli::live::LiveError>
    {
        self.barriers
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .push(barrier_id);
        let idx = (barrier_id - 1) as usize;
        if idx + 1 >= self.script.len() {
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(self.script[idx.min(self.script.len() - 1)].clone())
    }

    fn kallsyms_text(&mut self) -> String {
        self.tables
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self.finished.load(std::sync::atomic::Ordering::Relaxed) {
            "0000000000001000 T fixture_entry\n".to_owned()
        } else {
            "0000000000001000 T stale_entry\n".to_owned()
        }
    }

    fn snapshot_who(
        &mut self,
    ) -> Result<
        (Vec<kryprobe_privilege::kcrypto_backend::WhoSnapshot>, u64),
        kryprobe_cli::live::LiveError,
    > {
        // Three same-key running caller rows consume three IDs. Rendering
        // these provisional rows must not be required for terminal output.
        Ok((
            vec![self.who.clone(), self.who.clone(), self.who.clone()],
            0,
        ))
    }

    fn snapshot_qskip(&mut self) -> Result<u64, kryprobe_cli::live::LiveError> {
        Ok(0)
    }

    fn finish(
        &mut self,
    ) -> Result<
        kryprobe_privilege::kcrypto_backend::AggregateTerminalSample,
        kryprobe_cli::live::LiveError,
    > {
        self.finished
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut snapshot = self.script.last().expect("script").clone();
        snapshot.idents.clear();
        snapshot.overflow_identities = 0;
        Ok(
            kryprobe_privilege::kcrypto_backend::AggregateTerminalSample {
                snapshot,
                who: vec![self.who.clone()],
                who_drops: 0,
                queued_omissions: 0,
                drops: self.drop_sites,
                drain: Default::default(),
                started_ns: 0,
                fence: kryprobe_privilege::kcrypto_fence::CloseOutcome::Pending,
            },
        )
    }

    fn cleanup(
        &mut self,
    ) -> Result<Option<kryprobe_privilege::drain::DrainStats>, kryprobe_cli::live::LiveError> {
        self.finished
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(None)
    }
}

/// Success-path fake backend: scripted detect/plan/configure, counting
/// decode over production `observation_for_who`, scripted finalize.
struct SuccessBackend {
    decodes: std::sync::atomic::AtomicU64,
    finalized: std::sync::atomic::AtomicBool,
    /// Parsed ONCE at construction (empty fixture text): decode must
    /// not parse per call, or the H-T3(1) parse-count leg below would
    /// count fake-backend parses alongside tick parses.
    table: kryprobe_privilege::kallsyms::SymTable<'static>,
}

impl kryprobe_core::backend::Backend for SuccessBackend {
    fn id(&self) -> kryprobe_core::enums::BackendId {
        kryprobe_core::enums::BackendId::KCrypto
    }

    fn capabilities(&self) -> &'static kryprobe_core::backend::BackendCapabilities {
        &FAKE_OPEN_CAPS
    }

    fn detect(
        &self,
        _ctx: &kryprobe_core::backend::DetectContext<'_>,
    ) -> Result<Vec<kryprobe_core::backend::DetectedInstance>, kryprobe_core::error::BackendError>
    {
        Ok(vec![kryprobe_core::backend::DetectedInstance {
            backend: kryprobe_core::enums::BackendId::KCrypto,
            object: None,
            detail: "success fake".to_owned(),
        }])
    }

    fn plan(
        &self,
        _ctx: &kryprobe_core::backend::PlanContext<'_>,
        _instance: &kryprobe_core::backend::DetectedInstance,
        _mode: kryprobe_core::enums::CaptureMode,
    ) -> Result<kryprobe_core::backend::BackendPlan, kryprobe_core::error::BackendError> {
        Ok(kryprobe_core::backend::BackendPlan {
            backend: kryprobe_core::enums::BackendId::KCrypto,
            probes: Vec::new(),
            required: FAKE_OPEN_CAPS.required,
        })
    }

    fn configure(
        &self,
        _ctx: &mut kryprobe_core::backend::ConfigureContext<'_>,
        _plan: &kryprobe_core::backend::BackendPlan,
    ) -> Result<(), kryprobe_core::error::BackendError> {
        Ok(())
    }

    fn decode(
        &self,
        ctx: &kryprobe_core::backend::DecodeContext<'_>,
        _event: kryprobe_core::backend::RawEvent<'_>,
    ) -> Result<kryprobe_core::evidence::NativeObservation, kryprobe_core::error::BackendError>
    {
        let id = ctx.id_issuer.issue().map_err(|_| {
            kryprobe_core::error::BackendError::Internal(kryprobe_core::error::InternalError::new(
                "scripted_id_exhausted",
            ))
        })?;
        self.decodes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(kryprobe_privilege::kcrypto_backend::observation_for_who(
            &kryprobe_privilege::kcrypto_backend::WhoSnapshot {
                key: Default::default(),
                val: Default::default(),
                stack_ips: Vec::new(),
                first_errno: None,
                params: None,
            },
            id,
            &self.table,
        ))
    }

    fn finalize(
        &self,
        _ctx: &kryprobe_core::backend::FinalizeContext<'_>,
    ) -> Result<kryprobe_core::backend::BackendSummary, kryprobe_core::error::BackendError> {
        self.finalized
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(kryprobe_core::backend::BackendSummary {
            backend: kryprobe_core::enums::BackendId::KCrypto,
            observations: self.decodes.load(std::sync::atomic::Ordering::Relaxed),
            integrity: kryprobe_core::evidence::IntegritySummary::default(),
        })
    }
}

fn script_agg_as(calls: u64, name8: &[u8; 8]) -> kryprobe_privilege::kcrypto_snapshot::RowBytes {
    // 3A-M-T7: canonical builder (fills preserved from the old local copy).
    let out =
        kryprobe_testkit::kcrypto_rows::agg_row_bytes(kryprobe_testkit::kcrypto_rows::AggSpec {
            family: kryprobe_abi::kcrypto_agg::KFAM_SK,
            op: kryprobe_abi::kcrypto_agg::KOP_ENC,
            result: kryprobe_abi::kcrypto_agg::KRES_OK,
            ctx: kryprobe_abi::kcrypto_agg::KCTX_PROC,
            name: name8.as_slice(),
            drv: b"",
            calls,
            bytes: 0,
            ok: 0,
            errors: 0,
            queued: 0,
        });
    kryprobe_privilege::kcrypto_snapshot::RowBytes::new(out).expect("hand row")
}

fn script_totals(calls: u64) -> kryprobe_privilege::kcrypto_snapshot::TotalsBytes {
    // 3A-M-T7: canonical builder (fills preserved from the old local copy).
    let out = kryprobe_testkit::kcrypto_rows::totals_row_bytes(calls, 0, 0);
    kryprobe_privilege::kcrypto_snapshot::TotalsBytes::new(out).expect("hand totals")
}

fn script_ident() -> kryprobe_privilege::kcrypto_snapshot::IdentBytes {
    // 3A-M-T7: canonical builder.
    let out = kryprobe_testkit::kcrypto_rows::ident_row_bytes();
    kryprobe_privilege::kcrypto_snapshot::IdentBytes::new(out).expect("hand ident")
}

struct TerminalSensor {
    cleanups: usize,
    finishes: usize,
    ticks: usize,
    cleanup_error: bool,
}

impl kryprobe_cli::live::SessionSensor for TerminalSensor {
    fn snapshot_tick(
        &mut self,
        _: u64,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<kryprobe_privilege::kcrypto_snapshot::SnapshotRows, kryprobe_cli::live::LiveError>
    {
        self.ticks += 1;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
            rows: vec![script_agg_as(10, b"cbc(aes)")],
            totals: Some(script_totals(10)),
            idents: Vec::new(),
            overflow_identities: 0,
            ctx_overflow_identities: 0,
            drops: 0,
            monotonic_ns: 100,
            lagmax_ns: None,
        })
    }
    fn kallsyms_text(&mut self) -> String {
        String::new()
    }
    fn snapshot_who(
        &mut self,
    ) -> Result<
        (Vec<kryprobe_privilege::kcrypto_backend::WhoSnapshot>, u64),
        kryprobe_cli::live::LiveError,
    > {
        Ok((Vec::new(), 0))
    }
    fn snapshot_qskip(&mut self) -> Result<u64, kryprobe_cli::live::LiveError> {
        Ok(0)
    }
    fn finish(
        &mut self,
    ) -> Result<
        kryprobe_privilege::kcrypto_backend::AggregateTerminalSample,
        kryprobe_cli::live::LiveError,
    > {
        self.finishes += 1;
        let mut ident = vec![0; 50];
        ident[0] = 1;
        ident[1] = 3;
        ident[2] = kryprobe_abi::kcrypto_agg::KCTL_IDENT;
        let mut overflow = ident.clone();
        overflow[2] = kryprobe_abi::kcrypto_agg::KCTL_OVERFLOW;
        Ok(
            kryprobe_privilege::kcrypto_backend::AggregateTerminalSample {
                snapshot: kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
                    rows: vec![script_agg_as(100, b"cbc(aes)")],
                    totals: Some(script_totals(125)),
                    idents: vec![
                        kryprobe_privilege::kcrypto_snapshot::IdentBytes::new(ident).unwrap(),
                        kryprobe_privilege::kcrypto_snapshot::IdentBytes::new(overflow).unwrap(),
                    ],
                    overflow_identities: 1,
                    ctx_overflow_identities: 0,
                    drops: 7,
                    monotonic_ns: 200,
                    lagmax_ns: None,
                },
                who: Vec::new(),
                who_drops: 0,
                queued_omissions: 0,
                drops: [0; 8],
                drain: kryprobe_privilege::drain::DrainStats {
                    records: 5,
                    queue_drops: 3,
                    ..Default::default()
                },
                started_ns: 10,
                fence: kryprobe_privilege::kcrypto_fence::CloseOutcome::Pending,
            },
        )
    }
    fn cleanup(
        &mut self,
    ) -> Result<Option<kryprobe_privilege::drain::DrainStats>, kryprobe_cli::live::LiveError> {
        self.cleanups += 1;
        if self.cleanup_error {
            Err(kryprobe_cli::live::LiveError::Internal(
                "scripted_cleanup_failure".to_owned(),
            ))
        } else {
            Ok(None)
        }
    }
}

#[test]
fn invalid_duration_in_attached_aggregate_driver_cleans_up_without_panicking() {
    use kryprobe_cli::live::{LiveConfig, LiveError, drive_session};
    use kryprobe_core::ids::{IdIssuer, PlanGeneration, SessionId};

    let _suite = suite_guard();
    for seconds in [u64::MAX, 0] {
        let mut controller = attached_controller();
        let backend = kryprobe_privilege::kcrypto_backend::KCryptoBackend::new();
        let mut sensor = TerminalSensor {
            cleanups: 0,
            finishes: 0,
            ticks: 0,
            cleanup_error: false,
        };
        let cfg = LiveConfig {
            duration_secs: Some(seconds),
            ..LiveConfig::default()
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drive_session(
                &cfg,
                &backend,
                &mut sensor,
                &stop,
                9,
                9,
                0,
                SessionId::new(1),
                PlanGeneration::new(1),
                &IdIssuer::default(),
                None,
                &mut controller,
                None,
            )
        }))
        .expect("invalid duration must never panic");
        assert!(
            matches!(result, Err(LiveError::Internal(ref message)) if message.contains("duration")),
            "duration {seconds} must be rejected: {result:?}"
        );
        assert_eq!((sensor.cleanups, sensor.finishes, sensor.ticks), (1, 0, 0));
        assert_eq!(
            controller.state(),
            kryprobe_core::session::SessionState::FailedPartial
        );
    }
}

#[test]
fn terminal_sample_replaces_running_rows_and_keeps_stop_only_tail() {
    let _suite = suite_guard();
    let mut controller = attached_controller();
    let backend = kryprobe_privilege::kcrypto_backend::KCryptoBackend::new();
    let mut sensor = TerminalSensor {
        cleanups: 0,
        finishes: 0,
        ticks: 0,
        cleanup_error: false,
    };
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(60),
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let outcome = kryprobe_cli::live::drive_session(
        &cfg,
        &backend,
        &mut sensor,
        &std::sync::atomic::AtomicBool::new(false),
        9,
        9,
        0,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        None,
        &mut controller,
        None,
    )
    .expect("terminal sample");
    let agg = outcome
        .observations
        .iter()
        .find(|row| row.backend_payload["row"] == "agg")
        .expect("agg");
    assert_eq!(
        (
            agg.backend_payload["counts"]["calls"].as_u64(),
            outcome
                .observations
                .iter()
                .filter(|row| row.backend_payload["row"] == "ident")
                .count(),
            outcome.integrity.user_queue_drops
        ),
        (Some(100), 2, 3),
        "terminal counters replace running rows; stop-only IDENT/OVERFLOW and real queue drops survive"
    );
    assert_eq!(
        outcome.integrity.state_insert_failures, 0,
        "25-call sample skew is not loss"
    );
    assert_eq!(outcome.coverage.aggregate_counts.interval.start_ns, 10);
    assert_eq!(outcome.coverage.aggregate_counts.interval.end_ns, Some(200));
    assert_eq!((sensor.finishes, sensor.cleanups), (1, 0));
    let json = kryprobe_cli::cmd_report::render_report_json(&outcome).expect("ordinary JSON");
    let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
    let counts = doc["coverage"]["aggregate_counts"]["counters"]
        .as_array()
        .unwrap();
    for (name, value) in [
        ("snapshot_agg_calls", "100"),
        ("snapshot_totals_calls", "125"),
        ("snapshot_gap_unreconciled", "25"),
        ("uncovered:aggregate_snapshot_not_quiescent", "1"),
    ] {
        assert!(
            counts
                .iter()
                .any(|c| c["name"] == name && c["value"] == value),
            "JSON retains {name}"
        );
    }
    let jsonl = kryprobe_report::live_render::render_live_jsonl(
        &outcome.observations,
        &outcome.coverage,
        false,
    )
    .unwrap();
    let schema = include_bytes!("../../../schemas/event-v0.schema.json");
    let (findings, replay) =
        kryprobe_report::validate_and_render_reader(std::io::Cursor::new(jsonl.as_bytes()), schema);
    assert!(
        findings.is_empty(),
        "schema/replay validation: {findings:?}"
    );
    let replay = replay.expect("replay summary");
    assert!(replay.contains("partial"), "replay stays partial: {replay}");
    assert!(
        !jsonl.contains("snapshot_gap_unreconciled"),
        "frozen schema has no counter field"
    );
    for row in jsonl
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
    {
        if row["kind"] == "coverage_gap" {
            assert!(row["payload"]["omitted_count"].is_null());
            assert_ne!(row["payload"]["reason"], "missing_final_barrier");
        }
        if row["kind"] == "session_end" {
            assert_eq!(row["payload"]["verdict"], "PARTIAL");
            assert_eq!(
                row["payload"]["final_barrier"], "validated",
                "host stream completion only"
            );
        }
    }
    let policy = kryprobe_policy::parse_policy("version: 1\nrules:\n  - id: no-kernel-md5\n    source: kernel-crypto\n    match:\n      stage: executed\n      algorithm: md5\n    decision: deny\n").unwrap();
    assert!(matches!(
        kryprobe_policy::evaluate(&policy, &outcome.observations, &outcome.coverage),
        kryprobe_policy::PolicyVerdict::Inconclusive { .. }
    ));
}

#[test]
fn refused_initial_transition_still_cleans_up_and_keeps_both_errors() {
    let _suite = suite_guard();
    let backend = kryprobe_privilege::kcrypto_backend::KCryptoBackend::new();
    let mut controller = attached_controller();
    controller
        .transition(kryprobe_core::session::SessionState::Observing)
        .unwrap();
    let mut sensor = TerminalSensor {
        cleanups: 0,
        finishes: 0,
        ticks: 0,
        cleanup_error: true,
    };
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(60),
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let err = kryprobe_cli::live::drive_session(
        &cfg,
        &backend,
        &mut sensor,
        &std::sync::atomic::AtomicBool::new(false),
        9,
        9,
        0,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        None,
        &mut controller,
        None,
    )
    .expect_err("invalid entry state");
    assert_eq!((sensor.cleanups, sensor.finishes, sensor.ticks), (1, 0, 0));
    let text = err.to_string();
    assert!(
        text.contains("session start") && text.contains("scripted_cleanup_failure"),
        "{text}"
    );
}

#[test]
fn sigint_reset_causal_control() {
    // A bounded reproduction of the old test interference: reset exactly
    // after the setter, before the driver can observe it. The no-reset leg
    // is the positive control. All real global-aware tests now own this guard.
    let _suite = suite_guard();
    struct SignalSensor {
        inner: TerminalSensor,
        reset: bool,
    }
    impl kryprobe_cli::live::SessionSensor for SignalSensor {
        fn snapshot_tick(
            &mut self,
            id: u64,
            stop: &std::sync::atomic::AtomicBool,
        ) -> Result<kryprobe_privilege::kcrypto_snapshot::SnapshotRows, kryprobe_cli::live::LiveError>
        {
            let row = self.inner.snapshot_tick(id, stop)?;
            if id == 1 {
                stop.store(false, std::sync::atomic::Ordering::Relaxed);
                kryprobe_privilege::host::SIGINT_SEEN
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                if self.reset {
                    std::thread::spawn(|| {
                        kryprobe_privilege::host::SIGINT_SEEN
                            .store(false, std::sync::atomic::Ordering::Relaxed)
                    })
                    .join()
                    .unwrap();
                }
            }
            Ok(row)
        }
        fn kallsyms_text(&mut self) -> String {
            String::new()
        }
        fn snapshot_who(
            &mut self,
        ) -> Result<
            (Vec<kryprobe_privilege::kcrypto_backend::WhoSnapshot>, u64),
            kryprobe_cli::live::LiveError,
        > {
            Ok((Vec::new(), 0))
        }
        fn snapshot_qskip(&mut self) -> Result<u64, kryprobe_cli::live::LiveError> {
            Ok(0)
        }
        fn finish(
            &mut self,
        ) -> Result<
            kryprobe_privilege::kcrypto_backend::AggregateTerminalSample,
            kryprobe_cli::live::LiveError,
        > {
            self.inner.finish()
        }
        fn cleanup(
            &mut self,
        ) -> Result<Option<kryprobe_privilege::drain::DrainStats>, kryprobe_cli::live::LiveError>
        {
            self.inner.cleanup()
        }
    }
    for reset in [true, false] {
        kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut sensor = SignalSensor {
            inner: TerminalSensor {
                cleanups: 0,
                finishes: 0,
                ticks: 0,
                cleanup_error: false,
            },
            reset,
        };
        let mut controller = attached_controller();
        let backend = kryprobe_privilege::kcrypto_backend::KCryptoBackend::new();
        let cfg = kryprobe_cli::live::LiveConfig {
            source: "kernel-crypto".to_owned(),
            duration_secs: Some(60),
            tick_ms: 1,
            token: None,
            json_audit: false,
            profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
            workload: false,
        };
        let outcome = kryprobe_cli::live::drive_session(
            &cfg,
            &backend,
            &mut sensor,
            &std::sync::atomic::AtomicBool::new(false),
            9,
            9,
            0,
            kryprobe_core::ids::SessionId::new(1),
            kryprobe_core::ids::PlanGeneration::new(1),
            &kryprobe_core::ids::IdIssuer::default(),
            None,
            &mut controller,
            None,
        )
        .unwrap();
        assert_eq!(
            (outcome.interrupted, sensor.inner.ticks),
            if reset { (false, 2) } else { (true, 1) }
        );
        kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn live_success_path_scripted_sensor_three_ticks() {
    // P0-4: N ticks → decode → coverage → finalize, unprivileged.
    // 3 ticks × (2 distinct agg + totals + ident + who), latest-per-key:
    // 2 agg + totals + who + 3 idents = 7 observations; decode serves
    // agg/totals/ident every tick (12 calls).
    // H-T3(1): guard BEFORE construction — the fake backend parses its
    // table once at construction, and that parse must not land in a
    // concurrent test's count window.
    let _suite = suite_guard();
    let mut controller = attached_controller();
    let tick = |wall: u64| kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
        rows: vec![
            script_agg_as(10, b"cbc(aes)"),
            script_agg_as(20, b"gcm(aes)"),
        ],
        totals: Some(script_totals(30)),
        idents: vec![script_ident()],
        overflow_identities: 0,
        ctx_overflow_identities: 0,
        drops: 7,
        monotonic_ns: wall,
        lagmax_ns: None,
    };
    let sensor = ScriptedSensor {
        script: vec![tick(100), tick(200), tick(300)],
        who: kryprobe_privilege::kcrypto_backend::WhoSnapshot {
            key: Default::default(),
            val: Default::default(),
            stack_ips: vec![0x1004],
            first_errno: None,
            params: None,
        },
        drop_sites: [0; 8],
        barriers: std::sync::Mutex::new(Vec::new()),
        tables: std::sync::atomic::AtomicU64::new(0),
        finished: std::sync::atomic::AtomicBool::new(false),
    };
    let backend = SuccessBackend {
        decodes: std::sync::atomic::AtomicU64::new(0),
        finalized: std::sync::atomic::AtomicBool::new(false),
        table: kryprobe_privilege::kallsyms::SymTable::parse(""),
    };
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(60),
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = sensor;
    // Count real symbol-table parses separately from symbol source reads.
    let parses_before = kryprobe_privilege::kallsyms::parse_calls();
    let outcome = kryprobe_cli::live::drive_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        9,
        9,
        0,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        None,
        &mut controller,
        None,
    )
    .expect("scripted session drives green");
    // Row counts: latest-per-key (2 agg + totals + who) + every
    // disjoint ident (3).
    assert_eq!(outcome.observations.len(), 7, "4 keys + 3 idents");
    assert_eq!(
        backend.decodes.load(std::sync::atomic::Ordering::Relaxed),
        15,
        "three ticks plus the terminal aggregate/totals sample"
    );
    // Barrier cadence: exactly 3 ticks, sequential ids from 1.
    assert_eq!(
        sensor
            .barriers
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone(),
        vec![1, 2, 3]
    );
    // Distinct ident rows keep the IDs they would have received when
    // running caller projections still existed. Only terminal callers survive.
    assert_eq!(
        outcome
            .observations
            .iter()
            .map(|o| o.id.get())
            .collect::<Vec<_>>(),
        vec![4, 11, 18, 22, 23, 24, 25]
    );
    let who = outcome.observations.last().unwrap();
    assert_eq!(
        who.backend_payload["stack"]["frames"],
        serde_json::json!([{"ip": 0x1004, "sym": "fixture_entry"}])
    );
    // The terminal projection gets a fresh table. Earlier symbolization
    // cannot affect any emitted caller row.
    assert_eq!(sensor.tables.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(
        kryprobe_privilege::kallsyms::parse_calls() - parses_before,
        1,
        "one real parse for the terminal caller frames"
    );
    // 1B-H4: the governed session ends Finalized, observably.
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
    assert_eq!(
        controller.state(),
        kryprobe_core::session::SessionState::Finalized
    );
    // Drops accounting: scripted session drops ride the coverage.
    let ring = outcome
        .coverage
        .detailed_events
        .counters
        .iter()
        .find(|c| c.name == "ring_drops")
        .expect("ring_drops counter")
        .value;
    assert_eq!(ring, 7);
    // Interval walls come from the snapshots (first → closing).
    // Completion carries the decoded magnitude plus the T02 unobserved
    // reason (api-returns never observes terminal completion).
    let completion_names: Vec<&str> = outcome
        .coverage
        .completion
        .counters
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(
        completion_names,
        vec!["observations_decoded", "uncovered:completion_unobserved"]
    );
    // Exactly-once feed + finalize: Ok outcome proves the shared feed
    // ran once (double-feed errors) and finalize filed its summary.
    assert!(
        backend.finalized.load(std::sync::atomic::Ordering::Relaxed),
        "finalize ran once"
    );
    assert!(
        sensor.finished.load(std::sync::atomic::Ordering::Relaxed),
        "sensor finish ran once"
    );
}

/// M-T4: sensor serving unbounded identical ticks — the session
/// ends only when the shared stop flag fires, so a stop-ignoring
/// driver would hang this test instead of passing it.
struct MidStopSensor {
    tick: kryprobe_privilege::kcrypto_snapshot::SnapshotRows,
    ticks: std::sync::Arc<std::sync::atomic::AtomicU64>,
    finished: std::sync::atomic::AtomicBool,
}

impl kryprobe_cli::live::SessionSensor for MidStopSensor {
    fn snapshot_tick(
        &mut self,
        _barrier_id: u64,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<kryprobe_privilege::kcrypto_snapshot::SnapshotRows, kryprobe_cli::live::LiveError>
    {
        let served = self
            .ticks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        // Deterministic rendezvous (Stage 3 item 8): the third tick
        // waits for the driver's own stop disjunction instead of
        // racing it. The spawner latches its channel — the stop flag
        // (stop test) or SIGINT_SEEN (interrupted test) — exactly
        // when it observes tick 3, so the driver can serve neither
        // fewer (the latch needs tick 3) nor more (the latch lands
        // before tick 3 returns, and nothing clears it). No sleeps:
        // progress is guaranteed by construction on both sides of
        // the rendezvous; the 60 s bound is a deadlock guard that
        // fails loudly, never a synchronization timeout.
        if served == 3 {
            let start = std::time::Instant::now();
            while !stop.load(std::sync::atomic::Ordering::Relaxed)
                && !kryprobe_privilege::host::SIGINT_SEEN.load(std::sync::atomic::Ordering::Relaxed)
            {
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(60),
                    "tick-3 rendezvous: neither stop nor SIGINT latched within 60s"
                );
                std::thread::yield_now();
            }
        }
        Ok(self.tick.clone())
    }

    fn kallsyms_text(&mut self) -> String {
        String::new()
    }

    fn snapshot_who(
        &mut self,
    ) -> Result<
        (Vec<kryprobe_privilege::kcrypto_backend::WhoSnapshot>, u64),
        kryprobe_cli::live::LiveError,
    > {
        Ok((Vec::new(), 0))
    }

    fn snapshot_qskip(&mut self) -> Result<u64, kryprobe_cli::live::LiveError> {
        Ok(0)
    }

    fn finish(
        &mut self,
    ) -> Result<
        kryprobe_privilege::kcrypto_backend::AggregateTerminalSample,
        kryprobe_cli::live::LiveError,
    > {
        self.finished
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut snapshot = self.tick.clone();
        snapshot.idents.clear();
        snapshot.overflow_identities = 0;
        Ok(
            kryprobe_privilege::kcrypto_backend::AggregateTerminalSample {
                snapshot,
                who: Vec::new(),
                who_drops: 0,
                queued_omissions: 0,
                drops: [0; 8],
                drain: Default::default(),
                started_ns: 0,
                fence: kryprobe_privilege::kcrypto_fence::CloseOutcome::Pending,
            },
        )
    }

    fn cleanup(
        &mut self,
    ) -> Result<Option<kryprobe_privilege::drain::DrainStats>, kryprobe_cli::live::LiveError> {
        self.finished
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(None)
    }
}

#[test]
fn live_stop_mid_run_tears_down_cleanly() {
    // M-T4: a second thread sets the shared stop flag exactly when
    // the 3rd tick starts (rendezvous in `MidStopSensor`), and the
    // driver must end the session (Ok, Finalized, exactly-once
    // finalize + sensor finish) after exactly 3 ticks — not hang,
    // not error, and never a timing window.
    let _suite = suite_guard();
    let mut controller = attached_controller();
    let tick = kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
        rows: vec![script_agg_as(10, b"cbc(aes)")],
        totals: Some(script_totals(10)),
        idents: vec![script_ident()],
        overflow_identities: 0,
        ctx_overflow_identities: 0,
        drops: 0,
        monotonic_ns: 100,
        lagmax_ns: None,
    };
    let ticks = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut sensor = MidStopSensor {
        tick,
        ticks: ticks.clone(),
        finished: std::sync::atomic::AtomicBool::new(false),
    };
    let backend = SuccessBackend {
        decodes: std::sync::atomic::AtomicU64::new(0),
        finalized: std::sync::atomic::AtomicBool::new(false),
        table: kryprobe_privilege::kallsyms::SymTable::parse(""),
    };
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(3600),
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let outcome = std::thread::scope(|scope| {
        scope.spawn(|| {
            while ticks.load(std::sync::atomic::Ordering::Relaxed) < 3 {
                std::thread::yield_now();
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        kryprobe_cli::live::drive_session(
            &cfg,
            &backend,
            &mut sensor,
            &stop,
            9,
            9,
            0,
            kryprobe_core::ids::SessionId::new(1),
            kryprobe_core::ids::PlanGeneration::new(1),
            &kryprobe_core::ids::IdIssuer::default(),
            None,
            &mut controller,
            None,
        )
    })
    .expect("stopped session drives green");
    let served = sensor.ticks.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        served, 3,
        "the rendezvous serves exactly 3 ticks (deterministic, no window)"
    );
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
    assert!(
        backend.finalized.load(std::sync::atomic::Ordering::Relaxed),
        "finalize ran once"
    );
    assert!(
        sensor.finished.load(std::sync::atomic::Ordering::Relaxed),
        "sensor finish ran once"
    );
}

/// M1 Stage 3: scripted terminal sample with a configurable row set —
/// one tick (immediate stop), then the scripted terminal.
struct WorkloadDriveSensor {
    rows: Vec<kryprobe_privilege::kcrypto_snapshot::RowBytes>,
    totals: Option<kryprobe_privilege::kcrypto_snapshot::TotalsBytes>,
}

impl kryprobe_cli::live::SessionSensor for WorkloadDriveSensor {
    fn snapshot_tick(
        &mut self,
        _: u64,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<kryprobe_privilege::kcrypto_snapshot::SnapshotRows, kryprobe_cli::live::LiveError>
    {
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
            rows: Vec::new(),
            totals: None,
            idents: Vec::new(),
            overflow_identities: 0,
            ctx_overflow_identities: 0,
            drops: 0,
            monotonic_ns: 100,
            lagmax_ns: None,
        })
    }

    fn kallsyms_text(&mut self) -> String {
        String::new()
    }

    fn snapshot_who(
        &mut self,
    ) -> Result<
        (Vec<kryprobe_privilege::kcrypto_backend::WhoSnapshot>, u64),
        kryprobe_cli::live::LiveError,
    > {
        Ok((Vec::new(), 0))
    }

    fn snapshot_qskip(&mut self) -> Result<u64, kryprobe_cli::live::LiveError> {
        Ok(0)
    }

    fn finish(
        &mut self,
    ) -> Result<
        kryprobe_privilege::kcrypto_backend::AggregateTerminalSample,
        kryprobe_cli::live::LiveError,
    > {
        Ok(
            kryprobe_privilege::kcrypto_backend::AggregateTerminalSample {
                snapshot: kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
                    rows: self.rows.clone(),
                    totals: self.totals.clone(),
                    idents: Vec::new(),
                    overflow_identities: 0,
                    ctx_overflow_identities: 0,
                    drops: 0,
                    monotonic_ns: 200,
                    lagmax_ns: None,
                },
                who: Vec::new(),
                who_drops: 0,
                queued_omissions: 0,
                drops: [0; 8],
                drain: Default::default(),
                started_ns: 10,
                fence: kryprobe_privilege::kcrypto_fence::CloseOutcome::Pending,
            },
        )
    }

    fn cleanup(
        &mut self,
    ) -> Result<Option<kryprobe_privilege::drain::DrainStats>, kryprobe_cli::live::LiveError> {
        Ok(None)
    }
}

fn workload_drive_config() -> kryprobe_cli::live::LiveConfig {
    kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(60),
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: true,
    }
}

fn drive_scripted_workload(
    sensor: &mut dyn kryprobe_cli::live::SessionSensor,
    cfg: &kryprobe_cli::live::LiveConfig,
) -> Result<kryprobe_cli::live::LiveOutcome, kryprobe_cli::live::LiveError> {
    let backend = kryprobe_privilege::kcrypto_backend::KCryptoBackend::new();
    let mut controller = attached_controller();
    kryprobe_cli::live::drive_session(
        cfg,
        &backend,
        sensor,
        &std::sync::atomic::AtomicBool::new(false),
        9,
        9,
        0,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        None,
        &mut controller,
        None,
    )
}

#[test]
fn workload_drive_parses_terminal_natives_and_ledger() {
    // M1 Stage 3: workload mode parses the terminal KAGG walk into
    // native identities (verbatim names, absent driver explicit,
    // kh join key recomputed identically) plus the KTOT ledger and
    // capture interval. The KCTX join and helper preflight ride the
    // orchestrator (concrete backend), so they stay None here.
    let _suite = suite_guard();
    let mut sensor = TerminalSensor {
        cleanups: 0,
        finishes: 0,
        ticks: 0,
        cleanup_error: false,
    };
    let outcome = drive_scripted_workload(&mut sensor, &workload_drive_config())
        .expect("workload drive greens");
    let terminal = outcome.workload_terminal.expect("terminal essentials");
    assert_eq!(terminal.natives.len(), 1);
    assert_eq!(terminal.system_total, 125);
    assert!(!terminal.system_saturated);
    assert_eq!(
        (terminal.interval_start_ns, terminal.interval_end_ns),
        (10, 200)
    );
    let native = &terminal.natives[0];
    assert_eq!(native.native.family, kryprobe_abi::kcrypto_agg::KFAM_SK);
    assert_eq!(native.native.algorithm, "cbc(aes)");
    assert_eq!(native.native.driver, None);
    assert_eq!(native.kind, kryprobe_core::workload::ExecutionKind::Proc);
    // The kh join key equals the ABI hash over the same row bytes.
    let row = script_agg_as(100, b"cbc(aes)");
    let parsed = kryprobe_privilege::kcrypto_snapshot::parse_snapshot_row(row.as_bytes())
        .expect("scripted row parses");
    let kryprobe_privilege::kcrypto_snapshot::ParsedRow::Agg { kagg, .. } = parsed else {
        panic!("scripted row is agg");
    };
    assert_eq!(
        native.kh,
        kryprobe_abi::kcrypto_agg::kh_of(
            kagg.fam(),
            kagg.op(),
            kagg.res(),
            kagg.ctx(),
            &kagg.alg(),
            &kagg.drv()
        )
    );
    assert!(outcome.workload_capture.is_none());
    assert!(outcome.workload_preflight.is_none());
}

#[test]
fn workload_drive_absent_without_workload_mode() {
    // Historical sessions pay no parse cost and carry no workload
    // state (exact behavior preservation).
    let _suite = suite_guard();
    let mut sensor = TerminalSensor {
        cleanups: 0,
        finishes: 0,
        ticks: 0,
        cleanup_error: false,
    };
    let mut cfg = workload_drive_config();
    cfg.workload = false;
    let outcome = drive_scripted_workload(&mut sensor, &cfg).expect("historical drive greens");
    assert!(outcome.workload_terminal.is_none());
    assert!(outcome.workload_capture.is_none());
    assert!(outcome.workload_preflight.is_none());
}

#[test]
fn workload_drive_refuses_corrupt_terminal() {
    // A terminal row that fails parsing refuses at ingest (unusable
    // terminal — the snapshot disagrees with itself); a missing
    // terminal totals row is unusable capture (no system operand, no
    // ledger); an all-zero algorithm name passes ingest (renders
    // unknown there) but cannot establish native identity, so the
    // workload join refuses internal.
    let _suite = suite_guard();
    let row_len = script_agg_as(1, b"cbc(aes)").as_bytes().len();
    let corrupt = kryprobe_privilege::kcrypto_snapshot::RowBytes::new(vec![0xFF; row_len])
        .expect("length-valid corrupt row");
    let mut sensor = WorkloadDriveSensor {
        rows: vec![corrupt],
        totals: Some(script_totals(10)),
    };
    let err = drive_scripted_workload(&mut sensor, &workload_drive_config())
        .expect_err("corrupt terminal refuses");
    assert!(
        matches!(err, kryprobe_cli::live::LiveError::Unusable(_)),
        "corrupt row is unusable: {err:?}"
    );

    let mut sensor = WorkloadDriveSensor {
        rows: vec![script_agg_as(10, b"cbc(aes)")],
        totals: None,
    };
    let err = drive_scripted_workload(&mut sensor, &workload_drive_config())
        .expect_err("missing totals refuses");
    assert!(
        matches!(err, kryprobe_cli::live::LiveError::Unusable(_)),
        "missing totals is unusable: {err:?}"
    );

    let zero_alg =
        kryprobe_testkit::kcrypto_rows::agg_row_bytes(kryprobe_testkit::kcrypto_rows::AggSpec {
            family: kryprobe_abi::kcrypto_agg::KFAM_SK,
            op: kryprobe_abi::kcrypto_agg::KOP_ENC,
            result: kryprobe_abi::kcrypto_agg::KRES_OK,
            ctx: kryprobe_abi::kcrypto_agg::KCTX_PROC,
            name: b"",
            drv: b"",
            calls: 10,
            bytes: 0,
            ok: 0,
            errors: 0,
            queued: 0,
        });
    let mut sensor = WorkloadDriveSensor {
        rows: vec![
            kryprobe_privilege::kcrypto_snapshot::RowBytes::new(zero_alg).expect("hand row"),
        ],
        totals: Some(script_totals(10)),
    };
    let err = drive_scripted_workload(&mut sensor, &workload_drive_config())
        .expect_err("zero algorithm refuses");
    assert!(
        matches!(err, kryprobe_cli::live::LiveError::Internal(_)),
        "zero algorithm is internal: {err:?}"
    );
}

#[test]
fn live_sigint_ends_window_with_interrupted_outcome() {
    // 4B-M5: a recorded SIGINT ends the window like a stop, but the
    // outcome carries `interrupted` so finishes render partial + exit 3.
    // Serialized (suite guard): SIGINT_SEEN is process-global.
    let _suite = suite_guard();
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut controller = attached_controller();
    let tick = kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
        rows: vec![script_agg_as(10, b"cbc(aes)")],
        totals: Some(script_totals(10)),
        idents: vec![script_ident()],
        overflow_identities: 0,
        ctx_overflow_identities: 0,
        drops: 0,
        monotonic_ns: 100,
        lagmax_ns: None,
    };
    let ticks = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut sensor = MidStopSensor {
        tick,
        ticks: ticks.clone(),
        finished: std::sync::atomic::AtomicBool::new(false),
    };
    let backend = SuccessBackend {
        decodes: std::sync::atomic::AtomicU64::new(0),
        finalized: std::sync::atomic::AtomicBool::new(false),
        table: kryprobe_privilege::kallsyms::SymTable::parse(""),
    };
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: None,
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let outcome = std::thread::scope(|scope| {
        scope.spawn(|| {
            while ticks.load(std::sync::atomic::Ordering::Relaxed) < 3 {
                std::thread::yield_now();
            }
            kryprobe_privilege::host::SIGINT_SEEN.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        kryprobe_cli::live::drive_session(
            &cfg,
            &backend,
            &mut sensor,
            &stop,
            9,
            9,
            0,
            kryprobe_core::ids::SessionId::new(1),
            kryprobe_core::ids::PlanGeneration::new(1),
            &kryprobe_core::ids::IdIssuer::default(),
            None,
            &mut controller,
            None,
        )
    })
    .expect("interrupted session drives green");
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    assert!(outcome.interrupted, "outcome carries interrupted");
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
    assert!(
        backend.finalized.load(std::sync::atomic::Ordering::Relaxed),
        "finalize ran once"
    );
}

#[test]
fn live_progress_hook_sees_every_tick() {
    // 4B-M5: the progress hook fires once per tick with (tick, rows, drops).
    let _suite = suite_guard();
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut controller = attached_controller();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let progress = {
        let seen = std::sync::Arc::clone(&seen);
        move |tick: u64, rows: u64, drops: u64| {
            seen.lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .push((tick, rows, drops));
        }
    };
    let tick = |wall: u64| kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
        rows: vec![script_agg_as(10, b"cbc(aes)")],
        totals: Some(script_totals(10)),
        idents: vec![script_ident()],
        overflow_identities: 0,
        ctx_overflow_identities: 0,
        drops: 0,
        monotonic_ns: wall,
        lagmax_ns: None,
    };
    let mut sensor = ScriptedSensor {
        script: vec![tick(100), tick(200)],
        who: kryprobe_privilege::kcrypto_backend::WhoSnapshot {
            key: Default::default(),
            val: Default::default(),
            stack_ips: Vec::new(),
            first_errno: None,
            params: None,
        },
        drop_sites: [0; 8],
        barriers: std::sync::Mutex::new(Vec::new()),
        tables: std::sync::atomic::AtomicU64::new(0),
        finished: std::sync::atomic::AtomicBool::new(false),
    };
    let backend = SuccessBackend {
        decodes: std::sync::atomic::AtomicU64::new(0),
        finalized: std::sync::atomic::AtomicBool::new(false),
        table: kryprobe_privilege::kallsyms::SymTable::parse(""),
    };
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(60),
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let outcome = kryprobe_cli::live::drive_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        9,
        9,
        0,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        None,
        &mut controller,
        Some(&progress),
    )
    .expect("scripted session drives green");
    assert!(!outcome.interrupted);
    let seen = seen.lock().unwrap_or_else(|poison| poison.into_inner());
    assert_eq!(seen.len(), 2, "one progress call per tick");
    assert_eq!(seen[0].0, 1);
    assert_eq!(seen[1].0, 2);
    assert!(
        seen.iter().all(|(_, rows, _)| *rows == 2),
        "agg + ident rows"
    );
}

#[test]
fn live_observations_bounded_by_row_keys_not_ticks() {
    // H2/H-T3(2): 5 identical ticks accumulate latest-per-key (2 agg +
    // totals + who = 4) plus every disjoint ident (5) — 9 total, not
    // 5x5=25. Memory is O(keys + idents), never O(ticks x rows).
    // H-T3(1): guard before construction (see the 3-tick test).
    let _suite = suite_guard();
    let mut controller = attached_controller();
    let tick = |wall: u64| kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
        rows: vec![
            script_agg_as(10, b"cbc(aes)"),
            script_agg_as(20, b"gcm(aes)"),
        ],
        totals: Some(script_totals(30)),
        idents: vec![script_ident()],
        overflow_identities: 0,
        ctx_overflow_identities: 0,
        drops: 7,
        monotonic_ns: wall,
        lagmax_ns: None,
    };
    let mut sensor = ScriptedSensor {
        script: vec![tick(100), tick(200), tick(300), tick(400), tick(500)],
        who: kryprobe_privilege::kcrypto_backend::WhoSnapshot {
            key: Default::default(),
            val: Default::default(),
            stack_ips: Vec::new(),
            first_errno: None,
            params: None,
        },
        drop_sites: [0; 8],
        barriers: std::sync::Mutex::new(Vec::new()),
        tables: std::sync::atomic::AtomicU64::new(0),
        finished: std::sync::atomic::AtomicBool::new(false),
    };
    let backend = SuccessBackend {
        decodes: std::sync::atomic::AtomicU64::new(0),
        finalized: std::sync::atomic::AtomicBool::new(false),
        table: kryprobe_privilege::kallsyms::SymTable::parse(""),
    };
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(60),
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let parses_before = kryprobe_privilege::kallsyms::parse_calls();
    let outcome = kryprobe_cli::live::drive_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        9,
        9,
        0,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        None,
        &mut controller,
        None,
    )
    .expect("scripted session drives green");
    assert_eq!(
        sensor
            .barriers
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .len(),
        5,
        "all 5 ticks ran"
    );
    assert_eq!(
        outcome.observations.len(),
        9,
        "latest-per-key (4) + all idents (5), not 25"
    );
    // Decode still runs per row per tick (latest counters need fresh
    // decodes); only accumulation is bounded.
    assert_eq!(
        backend.decodes.load(std::sync::atomic::Ordering::Relaxed),
        23,
        "5 ticks x (2 agg + totals + ident), then 3 terminal cumulative rows"
    );
    assert_eq!(sensor.tables.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert_eq!(
        kryprobe_privilege::kallsyms::parse_calls() - parses_before,
        0,
        "callers without frames never need a kernel symbol table"
    );
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
}

#[test]
fn live_corrupt_snapshot_row_fails_closed() {
    // H3: the in-loop single parse is also the corruption gate — a
    // garbage row fails the tick typed (`Internal`), never panics and
    // never decodes half a row.
    // H-T3(1): guard before construction (see the 3-tick test).
    let _suite = suite_guard();
    let mut controller = attached_controller();
    let mut bad = vec![0u8; 382];
    bad[0] = 0x01;
    bad[1] = 9; // no such row kind
    let tick = kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
        rows: vec![kryprobe_privilege::kcrypto_snapshot::RowBytes::new(bad).expect("382B")],
        totals: None,
        idents: Vec::new(),
        overflow_identities: 0,
        ctx_overflow_identities: 0,
        drops: 0,
        monotonic_ns: 100,
        lagmax_ns: None,
    };
    let mut sensor = ScriptedSensor {
        script: vec![tick],
        who: kryprobe_privilege::kcrypto_backend::WhoSnapshot {
            key: Default::default(),
            val: Default::default(),
            stack_ips: Vec::new(),
            first_errno: None,
            params: None,
        },
        drop_sites: [0; 8],
        barriers: std::sync::Mutex::new(Vec::new()),
        tables: std::sync::atomic::AtomicU64::new(0),
        finished: std::sync::atomic::AtomicBool::new(false),
    };
    let backend = SuccessBackend {
        decodes: std::sync::atomic::AtomicU64::new(0),
        finalized: std::sync::atomic::AtomicBool::new(false),
        table: kryprobe_privilege::kallsyms::SymTable::parse(""),
    };
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(60),
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    // The corrupt row fails before the who/kallsyms stage — the
    // session must parse zero tables, not one-per-row-then-fail.
    let parses_before = kryprobe_privilege::kallsyms::parse_calls();
    let err = kryprobe_cli::live::drive_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        9,
        9,
        0,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        None,
        &mut controller,
        None,
    )
    .expect_err("corrupt row must fail the session");
    assert!(
        sensor.finished.load(std::sync::atomic::Ordering::Relaxed),
        "a corrupt tick still closes and joins its sensor"
    );
    let msg = format!("{err:?}");
    assert!(
        msg.contains("live parse agg"),
        "names the failing stage: {msg}"
    );
    assert_eq!(
        backend.decodes.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "nothing decodes past a corrupt row"
    );
    assert_eq!(
        kryprobe_privilege::kallsyms::parse_calls() - parses_before,
        0,
        "corrupt tick parses no kallsyms table"
    );
    // 1B-H4: the failure parks the machine in FailedPartial (the
    // session still fails closed — the escape records, not recovers).
    assert_eq!(
        controller.state(),
        kryprobe_core::session::SessionState::FailedPartial
    );
}

/// 3A-M-T6: fake backend whose decode fails — drives the live session
/// into the `FailedPartial` escape without privilege.
struct FailingBackend;

impl kryprobe_core::backend::Backend for FailingBackend {
    fn id(&self) -> kryprobe_core::enums::BackendId {
        kryprobe_core::enums::BackendId::KCrypto
    }

    fn capabilities(&self) -> &'static kryprobe_core::backend::BackendCapabilities {
        &FAKE_OPEN_CAPS
    }

    fn detect(
        &self,
        _ctx: &kryprobe_core::backend::DetectContext<'_>,
    ) -> Result<Vec<kryprobe_core::backend::DetectedInstance>, kryprobe_core::error::BackendError>
    {
        Ok(vec![kryprobe_core::backend::DetectedInstance {
            backend: kryprobe_core::enums::BackendId::KCrypto,
            object: None,
            detail: "failing fake".to_owned(),
        }])
    }

    fn plan(
        &self,
        _ctx: &kryprobe_core::backend::PlanContext<'_>,
        _instance: &kryprobe_core::backend::DetectedInstance,
        _mode: kryprobe_core::enums::CaptureMode,
    ) -> Result<kryprobe_core::backend::BackendPlan, kryprobe_core::error::BackendError> {
        Ok(kryprobe_core::backend::BackendPlan {
            backend: kryprobe_core::enums::BackendId::KCrypto,
            probes: Vec::new(),
            required: FAKE_OPEN_CAPS.required,
        })
    }

    fn configure(
        &self,
        _ctx: &mut kryprobe_core::backend::ConfigureContext<'_>,
        _plan: &kryprobe_core::backend::BackendPlan,
    ) -> Result<(), kryprobe_core::error::BackendError> {
        Ok(())
    }

    fn decode(
        &self,
        _ctx: &kryprobe_core::backend::DecodeContext<'_>,
        _event: kryprobe_core::backend::RawEvent<'_>,
    ) -> Result<kryprobe_core::evidence::NativeObservation, kryprobe_core::error::BackendError>
    {
        Err(kryprobe_core::error::BackendError::Internal(
            kryprobe_core::error::InternalError::new("scripted_decode_failed"),
        ))
    }

    fn finalize(
        &self,
        _ctx: &kryprobe_core::backend::FinalizeContext<'_>,
    ) -> Result<kryprobe_core::backend::BackendSummary, kryprobe_core::error::BackendError> {
        Ok(kryprobe_core::backend::BackendSummary {
            backend: kryprobe_core::enums::BackendId::KCrypto,
            observations: 0,
            integrity: kryprobe_core::evidence::IntegritySummary::default(),
        })
    }
}

#[test]
fn live_backend_failure_runs_failed_partial_recovery() {
    // 3A-M-T6 (1B-H4): a backend decode failure fails the session AND
    // parks the machine in `FailedPartial`; the recovery edge
    // `FailedPartial -> Finalized` stays legal (a future consumer may
    // still finalize partial results — today the escape only records).
    let _suite = suite_guard();
    let mut controller = attached_controller();
    let tick = kryprobe_privilege::kcrypto_snapshot::SnapshotRows {
        rows: vec![script_agg_as(10, b"cbc(aes)")],
        totals: None,
        idents: Vec::new(),
        overflow_identities: 0,
        ctx_overflow_identities: 0,
        drops: 0,
        monotonic_ns: 100,
        lagmax_ns: None,
    };
    let mut sensor = ScriptedSensor {
        script: vec![tick],
        who: kryprobe_privilege::kcrypto_backend::WhoSnapshot {
            key: Default::default(),
            val: Default::default(),
            stack_ips: Vec::new(),
            first_errno: None,
            params: None,
        },
        drop_sites: [0; 8],
        barriers: std::sync::Mutex::new(Vec::new()),
        tables: std::sync::atomic::AtomicU64::new(0),
        finished: std::sync::atomic::AtomicBool::new(false),
    };
    let backend = FailingBackend;
    let cfg = kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: Some(60),
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let err = kryprobe_cli::live::drive_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        9,
        9,
        0,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        None,
        &mut controller,
        None,
    )
    .expect_err("failing decode must fail the session");
    assert!(
        sensor.finished.load(std::sync::atomic::Ordering::Relaxed),
        "a decode failure still closes and joins its sensor"
    );
    let msg = format!("{err:?}");
    assert!(
        msg.contains("live decode agg"),
        "names the failing stage: {msg}"
    );
    assert_eq!(
        controller.state(),
        kryprobe_core::session::SessionState::FailedPartial
    );
    assert!(
        controller
            .transition(kryprobe_core::session::SessionState::Finalized)
            .is_ok(),
        "FailedPartial -> Finalized recovery edge stays legal"
    );
}

/// T06 item 4: scripted lifecycle sensor serving canned per-tick
/// completions through the `LifecycleSessionSensor` seam — the
/// request-lifecycle success path without privilege. The stop flag is
/// shared with the driver (the seam itself owns no stop): the last
/// scripted tick latches it, so the session ends after its Nth tick.
struct ScriptedLifecycleSensor<'a> {
    ticks: Vec<Vec<kryprobe_core::kcrypto::RequestRecord>>,
    finish_records: Vec<kryprobe_core::kcrypto::RequestRecord>,
    finish_staged: bool,
    ledger: kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleLedger,
    now: u64,
    drains: std::sync::atomic::AtomicU64,
    taken: std::sync::atomic::AtomicU64,
    closed: std::sync::atomic::AtomicBool,
    quiets: std::sync::atomic::AtomicU64,
    quiet_backlog: u64,
    stop: &'a std::sync::atomic::AtomicBool,
}

impl kryprobe_cli::live::LifecycleSessionSensor for ScriptedLifecycleSensor<'_> {
    fn wait_for_activity(
        &mut self,
        _max_wait: std::time::Duration,
        _pending_writer: bool,
    ) -> Result<(), kryprobe_cli::live::LiveError> {
        Ok(()) // The next scripted drain is already available.
    }

    fn drain_tick(
        &mut self,
        _max_records: usize,
    ) -> Result<
        kryprobe_privilege::kcrypto_lifecycle::sensor::DrainOutcome,
        kryprobe_cli::live::LiveError,
    > {
        let call = self
            .drains
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if call + 1 >= self.ticks.len() as u64 {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let completed = self.ticks[(call as usize).min(self.ticks.len() - 1)].len();
        Ok(
            kryprobe_privilege::kcrypto_lifecycle::sensor::DrainOutcome {
                records: completed,
                completed,
                busy: false,
                lagmax_ns: None,
            },
        )
    }

    fn take_completed(
        &mut self,
    ) -> Result<Vec<kryprobe_core::kcrypto::RequestRecord>, kryprobe_cli::live::LiveError> {
        // Retention drains once: the Nth take surfaces the Nth
        // scripted tick; takes past the script (the closing take)
        // surface nothing new — until `finish_stop` stages the
        // reconciled records, which the next take surfaces (the
        // production retain-then-take protocol).
        if self.finish_staged {
            self.finish_staged = false;
            return Ok(self.finish_records.clone());
        }
        let call = self
            .taken
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if call >= self.ticks.len() as u64 {
            return Ok(Vec::new());
        }
        Ok(self.ticks[call as usize].clone())
    }

    fn verify_identity(&self) -> Result<(), kryprobe_cli::live::LiveError> {
        // Scripted sensor: identity is trivially valid (no kernel
        // objects to re-verify).
        Ok(())
    }

    fn fence_admissions(&mut self) -> Result<(), kryprobe_cli::live::LiveError> {
        // Scripted sensor: no admission table to fence (P7-N5 seam
        // addition — the ordered phase is pinned in `kcrypto_output`).
        Ok(())
    }

    fn in_flight(&self) -> Result<u64, kryprobe_cli::live::LiveError> {
        // Scripted sensor: nothing in flight (no fence rounds run —
        // this suite's scripted counts stay exactly as scripted).
        Ok(0)
    }

    fn close_input(&mut self) -> Result<(), kryprobe_cli::live::LiveError> {
        self.closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn drain_quiet(
        &mut self,
    ) -> Result<
        kryprobe_privilege::kcrypto_lifecycle::sensor::QuietOutcome,
        kryprobe_cli::live::LiveError,
    > {
        self.quiets
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(
            kryprobe_privilege::kcrypto_lifecycle::sensor::QuietOutcome {
                rounds: 1,
                records: 0,
                quiet: self.quiet_backlog == 0,
                backlog_bytes: self.quiet_backlog,
            },
        )
    }

    fn finish_stop(&mut self, stop_ns: u64) -> Result<(), kryprobe_cli::live::LiveError> {
        assert_eq!(stop_ns, self.now, "finish stamps the closing wall");
        self.finish_staged = true;
        Ok(())
    }

    fn ledger(
        &self,
    ) -> Result<
        kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleLedger,
        kryprobe_cli::live::LiveError,
    > {
        Ok(self.ledger.clone())
    }

    fn now_ns(&self) -> Result<u64, kryprobe_cli::live::LiveError> {
        Ok(self.now)
    }
}

fn lifecycle_record(
    id: u64,
    terminal: kryprobe_core::kcrypto::Terminal,
) -> kryprobe_core::kcrypto::RequestRecord {
    // Mirrors the reducer contract: grounded terminals carry the
    // submit-to-terminal span; Unknown carries no duration (T05
    // rejects unknown+duration — a span without endpoints would be
    // fabricated timing).
    let duration_ns = if terminal == kryprobe_core::kcrypto::Terminal::Unknown {
        None
    } else {
        Some(1000 + id)
    };
    kryprobe_core::kcrypto::RequestRecord {
        id,
        tfm_id: None,
        terminal,
        duration_ns,
        meta: kryprobe_core::kcrypto::RequestMeta {
            family: kryprobe_core::kcrypto::LifecycleFamily::Skcipher,
            direction: kryprobe_core::kcrypto::OpDirection::Encrypt,
            cryptlen: Some(16),
            req_flags: Some(0),
            epoch: Some(0),
            tfm_meta: None,
            aead: None,
            pairing: Default::default(),
        },
    }
}

fn lifecycle_test_ledger(
    admitted: u64,
    emitted: u64,
    unfinished: u64,
) -> kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleLedger {
    kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleLedger {
        completed: Vec::new(),
        edge_hits: [
            2, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        adapter: kryprobe_privilege::kcrypto_lifecycle::async_adapter::AdapterStats::default(),
        decode: kryprobe_privilege::kcrypto_lifecycle::decode::DecodeStats {
            admitted,
            ..kryprobe_privilege::kcrypto_lifecycle::decode::DecodeStats::default()
        },
        reducer: kryprobe_core::kcrypto::ReducerStats {
            admitted,
            emitted,
            unfinished,
            ..kryprobe_core::kcrypto::ReducerStats::default()
        },
        kernel_loss: [0; 5],
        setkey_drops: [0; 2],
        agg_accepted: [
            2, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        retained_dropped: 0,
        view_valid: true,
        loss_baseline: [0; 5],
        agg_baseline: [0; 22],
        prog_misses: Vec::new(),
        miss_current: Vec::new(),
        tfm_stats: kryprobe_privilege::kcrypto_lifecycle::tfm::TfmStats::default(),
        generations: Vec::new(),
        enrichment: kryprobe_privilege::kcrypto_lifecycle::sensor::EnrichmentStatus::Available {
            entries: 0,
            truncated: false,
        },
    }
}

fn lifecycle_live_config() -> kryprobe_cli::live::LiveConfig {
    kryprobe_cli::live::LiveConfig {
        source: "kernel-crypto".to_owned(),
        duration_secs: None,
        tick_ms: 1,
        token: None,
        json_audit: false,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::RequestLifecycle,
        workload: false,
    }
}

#[test]
fn invalid_duration_in_attached_lifecycle_driver_detaches_without_panicking() {
    use kryprobe_cli::live::{LiveError, drive_lifecycle_session};
    use kryprobe_core::ids::{IdIssuer, PlanGeneration, SessionId};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let _suite = suite_guard();
    for seconds in [u64::MAX, 0] {
        let mut controller = attached_controller();
        let stop = AtomicBool::new(false);
        let mut sensor = ScriptedLifecycleSensor {
            ticks: vec![Vec::new()],
            finish_records: Vec::new(),
            finish_staged: false,
            ledger: lifecycle_test_ledger(0, 0, 0),
            now: 555,
            drains: AtomicU64::new(0),
            taken: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            quiets: AtomicU64::new(0),
            quiet_backlog: 0,
            stop: &stop,
        };
        let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
        let cfg = kryprobe_cli::live::LiveConfig {
            duration_secs: Some(seconds),
            ..lifecycle_live_config()
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drive_lifecycle_session(
                &cfg,
                &backend,
                &mut sensor,
                &stop,
                9,
                SessionId::new(1),
                PlanGeneration::new(1),
                &IdIssuer::default(),
                &mut controller,
                None,
            )
        }))
        .expect("invalid duration must never panic");
        assert!(
            matches!(result, Err(LiveError::Internal(ref message)) if message.contains("duration")),
            "duration {seconds} must be rejected: {result:?}"
        );
        assert!(
            sensor.closed.load(Ordering::Relaxed),
            "must detach on error"
        );
        assert_eq!(sensor.drains.load(Ordering::Relaxed), 0);
        assert_eq!(
            controller.state(),
            kryprobe_core::session::SessionState::FailedPartial
        );
    }
}

#[test]
fn live_lifecycle_scripted_session_drives_green() {
    let _suite = suite_guard();
    // T06 item 4: two scripted ticks (grounded sync + callback) plus
    // one truthless finish record decode through the REAL lifecycle
    // backend into three kept observations; the machine finalizes;
    // the shared feed adds nothing (no double count); completion
    // flips on the unfinished record while delivery dimensions stay
    // Unknown.
    use kryprobe_core::kcrypto::Terminal;
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = ScriptedLifecycleSensor {
        ticks: vec![
            vec![lifecycle_record(1, Terminal::Sync(0))],
            vec![lifecycle_record(2, Terminal::Callback(-5))],
        ],
        finish_records: vec![lifecycle_record(3, Terminal::Unknown)],
        finish_staged: false,
        ledger: lifecycle_test_ledger(3, 3, 1),
        now: 555,
        drains: std::sync::atomic::AtomicU64::new(0),
        taken: std::sync::atomic::AtomicU64::new(0),
        closed: std::sync::atomic::AtomicBool::new(false),
        quiets: std::sync::atomic::AtomicU64::new(0),
        quiet_backlog: 0,
        stop: &stop,
    };
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let cfg = lifecycle_live_config();
    // Fully-attached scripted session: the attached count tracks the
    // manifest's program boundary (P4 adds the two fentry callbacks,
    // 7 -> 9) so attachment stays Complete.
    let attached_points = kryprobe_privilege::kcrypto_lifecycle::profile::max_programs(
        &kryprobe_privilege::kcrypto_lifecycle::profile::manifest(
            kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::RequestLifecycle,
        ),
    );
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        attached_points,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect("scripted lifecycle session drives green");
    assert_eq!(outcome.observations.len(), 3, "every completion kept");
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
    assert_eq!(outcome.summary.observations, 3, "decode counts all three");
    // Same profile/decoder: every observation carries the lifecycle
    // envelope (row + capture profile + terminal triple).
    for observation in &outcome.observations {
        assert_eq!(
            observation.backend_payload["row"], "lifecycle",
            "lifecycle row: {}",
            observation.backend_payload
        );
        assert_eq!(
            observation.backend_payload["capture_profile"], "request-lifecycle",
            "lifecycle profile: {}",
            observation.backend_payload
        );
    }
    assert_eq!(
        outcome.observations[0].backend_payload["terminal"],
        serde_json::json!("sync")
    );
    assert_eq!(
        outcome.observations[0].backend_payload["status"],
        serde_json::json!(0)
    );
    assert_eq!(
        outcome.observations[1].backend_payload["terminal"],
        serde_json::json!("callback")
    );
    assert_eq!(
        outcome.observations[2].backend_payload["terminal"],
        serde_json::json!("unknown")
    );
    assert!(
        outcome.observations[2].backend_payload["status"].is_null(),
        "unknown terminal carries no trusted status: {}",
        outcome.observations[2].backend_payload
    );
    // Empty shared feed: session integrity equals the summary
    // integrity exactly (a second accrual would double).
    assert_eq!(
        outcome.integrity, outcome.summary.integrity,
        "no double count through the shared feed"
    );
    // Coverage: unfinished flips completion; delivery stays Unknown.
    assert_eq!(
        outcome.coverage.completion.status,
        kryprobe_core::enums::CoverageStatus::Partial
    );
    assert_eq!(
        outcome.coverage.aggregate_counts.status,
        kryprobe_core::enums::CoverageStatus::Unknown
    );
    assert_eq!(
        outcome.coverage.detailed_events.status,
        kryprobe_core::enums::CoverageStatus::Unknown
    );
    assert_eq!(
        outcome.coverage.attachment.status,
        kryprobe_core::enums::CoverageStatus::CompleteForDeclaredBoundary
    );
    // Ring-clock interval: both walls are the scripted now.
    assert_eq!(outcome.coverage.completion.interval.start_ns, 555);
    assert_eq!(outcome.coverage.completion.interval.end_ns, Some(555));
    // Two loop ticks (the close drains quiet, not ticked).
    assert_eq!(
        sensor.drains.load(std::sync::atomic::Ordering::Relaxed),
        2,
        "2 loop ticks"
    );
    // Detach-then-drain ran exactly once at close.
    assert!(
        sensor.closed.load(std::sync::atomic::Ordering::Relaxed),
        "input closed at close"
    );
    assert_eq!(
        sensor.quiets.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "one quiet drain at close"
    );
}

#[test]
fn live_lifecycle_observation_cap_truncates_deterministically() {
    let _suite = suite_guard();
    // Round-2 (sol-M2/astra-M4, C12): past 100K decoded records the
    // session stops early with exactly the cap kept, an explicit
    // truncation counter, and `Partial` completion — bounded
    // memory, valid kept evidence, loud stop.
    use kryprobe_core::kcrypto::Terminal;
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let flood: Vec<kryprobe_core::kcrypto::RequestRecord> = (0..100_001)
        .map(|id| lifecycle_record(id, Terminal::Sync(0)))
        .collect();
    let mut sensor = ScriptedLifecycleSensor {
        ticks: vec![flood],
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(100_001, 100_001, 0),
        now: 999,
        drains: std::sync::atomic::AtomicU64::new(0),
        taken: std::sync::atomic::AtomicU64::new(0),
        closed: std::sync::atomic::AtomicBool::new(false),
        quiets: std::sync::atomic::AtomicU64::new(0),
        quiet_backlog: 0,
        stop: &stop,
    };
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let cfg = lifecycle_live_config();
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect("truncated session still finalizes");
    assert_eq!(outcome.observations.len(), 100_000, "cap kept exactly");
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
    assert_eq!(
        outcome.coverage.completion.status,
        kryprobe_core::enums::CoverageStatus::Partial,
        "truncation flips completion"
    );
    assert!(
        outcome
            .coverage
            .completion
            .counters
            .iter()
            .any(|c| c.name == "observations_truncated" && c.value == 1),
        "truncation counter present: {:?}",
        outcome.coverage.completion.counters
    );
    // Round-3 (sol/astra-M3): the dropped record is COUNTED in
    // session integrity (`budget_omissions`), never silently
    // omitted — memory bounded AND output loss accounted.
    assert_eq!(
        outcome.integrity.budget_omissions, 1,
        "one cap drop attested: {:?}",
        outcome.integrity
    );
}

#[test]
fn live_lifecycle_close_backlog_flips_transport() {
    let _suite = suite_guard();
    // Round-2 (sol-M2/astra-M3): a nonzero quiet-verdict backlog
    // reaches coverage and flips `detailed_events` — teardown
    // backlog is reported evidence, never vanishing state.
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = ScriptedLifecycleSensor {
        ticks: vec![Vec::new()],
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(0, 0, 0),
        now: 111,
        drains: std::sync::atomic::AtomicU64::new(0),
        taken: std::sync::atomic::AtomicU64::new(0),
        closed: std::sync::atomic::AtomicBool::new(false),
        quiets: std::sync::atomic::AtomicU64::new(0),
        quiet_backlog: 80,
        stop: &stop,
    };
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let cfg = lifecycle_live_config();
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect("backlogged close still finalizes");
    assert_eq!(
        outcome.coverage.detailed_events.status,
        kryprobe_core::enums::CoverageStatus::Partial,
        "backlog flips transport"
    );
    assert!(
        outcome
            .coverage
            .detailed_events
            .counters
            .iter()
            .any(|c| c.name == "close_backlog_bytes" && c.value == 80),
        "backlog counter present: {:?}",
        outcome.coverage.detailed_events.counters
    );
    assert_eq!(
        outcome.coverage.completion.status,
        kryprobe_core::enums::CoverageStatus::Partial,
        "M2 provisional-hold: close backlog voids exact completion"
    );
}

#[test]
fn live_lifecycle_backlog_never_hides_transport_residual() {
    let _suite = suite_guard();
    // P6r2-N1 (reviewer's exact driver scenario): 73 accepted,
    // 0 consumed, no kernel losses, quiet-close backlog 128 bytes —
    // driven through the REAL `drive_lifecycle_session` + the
    // production session exporter. The residual rides UNEXPLAINED
    // in BOTH backlog branches (0 control + 128), and the backlog
    // measurement exports visibly with honest labeling (never a
    // silent `loss: {}`).
    use std::sync::atomic::{AtomicBool, AtomicU64};
    for backlog in [0u64, 128u64] {
        let mut controller = attached_controller();
        let stop = AtomicBool::new(false);
        let mut ledger = lifecycle_test_ledger(0, 0, 0);
        ledger.edge_hits = [0; 22];
        ledger.agg_accepted = [0; 22];
        ledger.agg_accepted[0] = 73;
        let mut sensor = ScriptedLifecycleSensor {
            ticks: vec![Vec::new()],
            finish_records: Vec::new(),
            finish_staged: false,
            ledger,
            now: 173,
            drains: AtomicU64::new(0),
            taken: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            quiets: AtomicU64::new(0),
            quiet_backlog: backlog,
            stop: &stop,
        };
        let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
        let cfg = lifecycle_live_config();
        let outcome = kryprobe_cli::live::drive_lifecycle_session(
            &cfg,
            &backend,
            &mut sensor,
            &stop,
            12,
            kryprobe_core::ids::SessionId::new(1),
            kryprobe_core::ids::PlanGeneration::new(1),
            &kryprobe_core::ids::IdIssuer::default(),
            &mut controller,
            None,
        )
        .expect("backlogged close still finalizes");
        let totals = outcome.lifecycle_totals.as_ref().expect("totals ride");
        assert_eq!(
            totals.transport_residual, 73,
            "backlog {backlog}: residual never suppressed"
        );
        let text = kryprobe_cli::cmd_report::render_lifecycle_session(&outcome, cfg.profile)
            .expect("session exports");
        assert!(
            text.contains("\"transport.agg_residual_unexplained\":73"),
            "backlog {backlog}: residual exports: {text}"
        );
        assert!(
            !text.contains("\"loss\":{}"),
            "backlog {backlog}: no silent empty loss: {text}"
        );
        if backlog == 0 {
            assert_eq!(totals.loss_total(), 73, "0-branch: residual only");
        } else {
            assert!(
                text.contains("\"transport.close_backlog_bytes\":128"),
                "backlog {backlog}: measurement exports honestly: {text}"
            );
        }
    }
}

#[test]
fn live_lifecycle_registry_backend_drives_same_decoder() {
    let _suite = suite_guard();
    // T06 item 4 core: the backend reached through the REAL registry
    // (registered via `register_lifecycle_shared`) decodes and
    // finalizes through the live driver — registry and live entry
    // points choose the same profile/decoder, pinned without
    // privilege (no configure/attach runs here).
    let mut registry = kryprobe_core::backend::BackendRegistry::new();
    kryprobe_privilege::kcrypto_lifecycle::backend::register_lifecycle_shared(&mut registry)
        .expect("lifecycle registers once");
    let backend = registry
        .get(kryprobe_core::enums::BackendId::KCrypto)
        .expect("registered backend resolves");
    assert_eq!(backend.capabilities().name, "kcrypto-lifecycle");
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = ScriptedLifecycleSensor {
        ticks: vec![Vec::new()],
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(0, 0, 0),
        now: 777,
        drains: std::sync::atomic::AtomicU64::new(0),
        taken: std::sync::atomic::AtomicU64::new(0),
        closed: std::sync::atomic::AtomicBool::new(false),
        quiets: std::sync::atomic::AtomicU64::new(0),
        quiet_backlog: 0,
        stop: &stop,
    };
    let cfg = lifecycle_live_config();
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &cfg,
        backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect("registry backend drives through the live driver");
    assert!(outcome.observations.is_empty(), "no completions, no rows");
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
    assert_eq!(
        outcome.coverage.completion.status,
        kryprobe_core::enums::CoverageStatus::CompleteForDeclaredBoundary,
        "nothing unfinished completes"
    );
}

#[test]
fn live_lifecycle_unconfigured_sensor_refuses_typed() {
    let _suite = suite_guard();
    // The production sensor over an unconfigured backend refuses on
    // the first tick with a typed `Internal` naming the lifecycle
    // stage (the `session_sensor` precedent); the machine parks in
    // `FailedPartial` (best-effort — the original error wins).
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let mut production = kryprobe_cli::live::RealLifecycleSensor::new(&backend);
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let cfg = lifecycle_live_config();
    let err = kryprobe_cli::live::drive_lifecycle_session(
        &cfg,
        &backend,
        &mut production,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect_err("unconfigured sensor must refuse");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("lifecycle"),
        "names the lifecycle stage: {msg}"
    );
    assert!(
        matches!(err, kryprobe_cli::live::LiveError::Internal(_)),
        "driver defect maps Internal: {msg}"
    );
    assert_eq!(
        controller.state(),
        kryprobe_core::session::SessionState::FailedPartial
    );
}

/// Scripted drain outcomes for sustained-drain tests (T07-R3-05):
/// `drain_tick` serves one scripted `(records, busy)` outcome per
/// call, `take_completed` serves one scripted batch per take; past
/// either script, drains go quiet and takes go empty. Sets the
/// shared stop flag once `stop_after_drains` drains have run
/// (`u64::MAX` disables — the session's own deadline/cap ends it).
struct BurstLifecycleSensor<'a> {
    drains: Vec<(usize, bool)>,
    takes: Vec<Vec<kryprobe_core::kcrypto::RequestRecord>>,
    finish_records: Vec<kryprobe_core::kcrypto::RequestRecord>,
    finish_staged: bool,
    ledger: kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleLedger,
    now: u64,
    drain_calls: std::sync::atomic::AtomicU64,
    take_calls: std::sync::atomic::AtomicU64,
    stop_after_drains: u64,
    stop: &'a std::sync::atomic::AtomicBool,
    quiet_gate: Option<(
        std::sync::mpsc::SyncSender<()>,
        std::sync::mpsc::Receiver<()>,
    )>,
    delivered: Option<std::sync::mpsc::SyncSender<()>>,
    stop_on_wait: bool,
}

impl kryprobe_cli::live::LifecycleSessionSensor for BurstLifecycleSensor<'_> {
    fn wait_for_activity(
        &mut self,
        max_wait: std::time::Duration,
        pending_writer: bool,
    ) -> Result<(), kryprobe_cli::live::LiveError> {
        if self.stop_on_wait {
            assert!(
                pending_writer,
                "busy head needs a retry yield, not readable-fd spinning"
            );
            assert!(
                max_wait <= std::time::Duration::from_millis(50),
                "cancellation remains bounded"
            );
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(()) // The producer gate has already made the next batch ready.
    }

    fn drain_tick(
        &mut self,
        _max_records: usize,
    ) -> Result<
        kryprobe_privilege::kcrypto_lifecycle::sensor::DrainOutcome,
        kryprobe_cli::live::LiveError,
    > {
        let call = self
            .drain_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if call + 1 >= self.stop_after_drains {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let (records, busy) = self
            .drains
            .get(call as usize)
            .copied()
            .unwrap_or((0, false));
        if records == 0 && !busy {
            if let Some((quiet, resume)) = self.quiet_gate.take() {
                quiet.send(()).expect("announce quiet snapshot");
                resume.recv().expect("producer releases snapshot");
            }
        } else if records > 0
            && let Some(delivered) = self.delivered.take()
        {
            delivered.send(()).expect("announce drain after idle");
        }
        Ok(
            kryprobe_privilege::kcrypto_lifecycle::sensor::DrainOutcome {
                records,
                completed: records,
                busy,
                lagmax_ns: None,
            },
        )
    }

    fn take_completed(
        &mut self,
    ) -> Result<Vec<kryprobe_core::kcrypto::RequestRecord>, kryprobe_cli::live::LiveError> {
        if self.finish_staged {
            self.finish_staged = false;
            return Ok(self.finish_records.clone());
        }
        let call = self
            .take_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(self.takes.get(call as usize).cloned().unwrap_or_default())
    }

    fn verify_identity(&self) -> Result<(), kryprobe_cli::live::LiveError> {
        Ok(())
    }

    fn fence_admissions(&mut self) -> Result<(), kryprobe_cli::live::LiveError> {
        // Burst sensor: no admission table to fence (P7-N5 seam
        // addition — the ordered phase is pinned in `kcrypto_output`).
        Ok(())
    }

    fn in_flight(&self) -> Result<u64, kryprobe_cli::live::LiveError> {
        // Burst sensor: nothing in flight (no fence rounds run —
        // this suite's scripted counts stay exactly as scripted).
        Ok(0)
    }

    fn close_input(&mut self) -> Result<(), kryprobe_cli::live::LiveError> {
        Ok(())
    }

    fn drain_quiet(
        &mut self,
    ) -> Result<
        kryprobe_privilege::kcrypto_lifecycle::sensor::QuietOutcome,
        kryprobe_cli::live::LiveError,
    > {
        Ok(
            kryprobe_privilege::kcrypto_lifecycle::sensor::QuietOutcome {
                rounds: 1,
                records: 0,
                quiet: true,
                backlog_bytes: 0,
            },
        )
    }

    fn finish_stop(&mut self, stop_ns: u64) -> Result<(), kryprobe_cli::live::LiveError> {
        assert_eq!(stop_ns, self.now, "finish stamps the closing wall");
        self.finish_staged = true;
        Ok(())
    }

    fn ledger(
        &self,
    ) -> Result<
        kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleLedger,
        kryprobe_cli::live::LiveError,
    > {
        Ok(self.ledger.clone())
    }

    fn now_ns(&self) -> Result<u64, kryprobe_cli::live::LiveError> {
        Ok(self.now)
    }
}

#[test]
fn live_lifecycle_tick_drains_to_quiet() {
    let _suite = suite_guard();
    // T07-R3-05: one tick sustains three drain rounds (busy, busy,
    // quiet) — the burst collapses into a SINGLE window (one
    // progress call with the summed rows/records), not three
    // sleep-separated ticks that let the ring drop mid-burst.
    use kryprobe_core::kcrypto::Terminal;
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = BurstLifecycleSensor {
        drains: vec![(5, false), (3, false), (0, false)],
        takes: vec![
            vec![lifecycle_record(1, Terminal::Sync(0))],
            vec![lifecycle_record(2, Terminal::Sync(0))],
            Vec::new(),
        ],
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(2, 2, 0),
        now: 555,
        drain_calls: std::sync::atomic::AtomicU64::new(0),
        take_calls: std::sync::atomic::AtomicU64::new(0),
        stop_after_drains: 3,
        stop: &stop,
        quiet_gate: None,
        delivered: None,
        stop_on_wait: false,
    };
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let progress = {
        let seen = std::sync::Arc::clone(&seen);
        move |tick: u64, rows: u64, drops: u64| {
            seen.lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .push((tick, rows, drops));
        }
    };
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let cfg = lifecycle_live_config();
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        Some(&progress),
    )
    .expect("sustained session drives green");
    assert_eq!(
        sensor
            .drain_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        3,
        "three rounds drained"
    );
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "one window for the burst: {seen:?}");
    assert_eq!(seen[0], (1, 2, 8), "rows and drops summed: {seen:?}");
    assert_eq!(outcome.observations.len(), 2, "every completion kept");
    assert_eq!(outcome.summary.observations, 2);
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
}

#[test]
fn live_lifecycle_drain_round_cap_bounds_flood() {
    let _suite = suite_guard();
    // T07-R3-05: an endless busy producer cannot starve the window
    // — the per-tick round cap bounds the sustained loop (the
    // first window drains exactly 8 rounds), the window still
    // elapses (progress flows), and the stop flag ends the session
    // on the next round.
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = BurstLifecycleSensor {
        drains: vec![(10, false); 20],
        takes: Vec::new(),
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(0, 0, 0),
        now: 555,
        drain_calls: std::sync::atomic::AtomicU64::new(0),
        take_calls: std::sync::atomic::AtomicU64::new(0),
        stop_after_drains: 9,
        stop: &stop,
        quiet_gate: None,
        delivered: None,
        stop_on_wait: false,
    };
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let progress = {
        let seen = std::sync::Arc::clone(&seen);
        move |tick: u64, rows: u64, drops: u64| {
            seen.lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .push((tick, rows, drops));
        }
    };
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let cfg = lifecycle_live_config();
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &cfg,
        &backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        Some(&progress),
    )
    .expect("capped session drives green");
    assert_eq!(
        sensor
            .drain_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        9,
        "8 capped rounds + 1 stop round"
    );
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "windows elapse under flood: {seen:?}");
    assert_eq!(seen[0], (1, 0, 80), "first window capped at 8×10: {seen:?}");
    assert!(outcome.observations.is_empty());
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
}

#[test]
fn live_lifecycle_idle_burst_does_not_wait_for_display_tick() {
    let _suite = suite_guard();
    // Catch a driver that sleeps for the display cadence after an empty
    // ring snapshot. Channels place the burst after that snapshot; no
    // sleep guesses where the producer and consumer are. The receive
    // timeout is a deadlock/response guard, not the synchronization.
    use std::sync::{atomic::AtomicBool, mpsc::sync_channel};
    use std::time::Duration;
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let stop = AtomicBool::new(false);
    let (quiet_tx, quiet_rx) = sync_channel(1);
    let (resume_tx, resume_rx) = sync_channel(1);
    let (delivered_tx, delivered_rx) = sync_channel(1);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let mut sensor = BurstLifecycleSensor {
                drains: vec![(0, false), (1, false)],
                takes: vec![
                    Vec::new(),
                    vec![lifecycle_record(
                        1,
                        kryprobe_core::kcrypto::Terminal::Sync(0),
                    )],
                ],
                finish_records: Vec::new(),
                finish_staged: false,
                ledger: lifecycle_test_ledger(1, 1, 0),
                now: 555,
                drain_calls: std::sync::atomic::AtomicU64::new(0),
                take_calls: std::sync::atomic::AtomicU64::new(0),
                stop_after_drains: 2,
                stop: &stop,
                quiet_gate: Some((quiet_tx, resume_rx)),
                delivered: Some(delivered_tx),
                stop_on_wait: false,
            };
            let mut cfg = lifecycle_live_config();
            cfg.tick_ms = 30_000;
            let mut controller = attached_controller();
            kryprobe_cli::live::drive_lifecycle_session(
                &cfg,
                &kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new(),
                &mut sensor,
                &stop,
                7,
                kryprobe_core::ids::SessionId::new(1),
                kryprobe_core::ids::PlanGeneration::new(1),
                &kryprobe_core::ids::IdIssuer::default(),
                &mut controller,
                None,
            )
        });
        let quiet = quiet_rx.recv_timeout(Duration::from_secs(2));
        let released = resume_tx.send(());
        let responsive = delivered_rx.recv_timeout(Duration::from_secs(2));
        // Always stop and join, including the failing old implementation.
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let outcome = worker
            .join()
            .expect("session worker")
            .expect("session result");
        assert!(quiet.is_ok(), "initial quiet snapshot reached: {quiet:?}");
        assert!(released.is_ok(), "producer released the snapshot");
        assert!(
            responsive.is_ok(),
            "ready burst waited for the display tick: {responsive:?}"
        );
        assert_eq!(outcome.observations.len(), 1, "owned completion preserved");
    });
}
#[test]
fn live_lifecycle_display_cadence_is_independent_of_drain_windows() {
    let _suite = suite_guard();
    // A backlog requires three service windows, all before the next
    // display tick. Only the initial update and final pending totals
    // should reach the output callback.
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = BurstLifecycleSensor {
        drains: vec![(10, false); 17],
        takes: Vec::new(),
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(0, 0, 0),
        now: 555,
        drain_calls: std::sync::atomic::AtomicU64::new(0),
        take_calls: std::sync::atomic::AtomicU64::new(0),
        stop_after_drains: 17,
        stop: &stop,
        quiet_gate: None,
        delivered: None,
        stop_on_wait: false,
    };
    let mut cfg = lifecycle_live_config();
    cfg.tick_ms = 30_000;
    let mut controller = attached_controller();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let report = {
        let seen = std::sync::Arc::clone(&seen);
        move |tick, rows, records| seen.lock().unwrap().push((tick, rows, records))
    };
    kryprobe_cli::live::drive_lifecycle_session(
        &cfg,
        &kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new(),
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        Some(&report),
    )
    .expect("session");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(1, 0, 80), (2, 0, 90)],
        "busy drains must not turn display updates into a hot output loop"
    );
}

#[test]
fn live_lifecycle_busy_without_progress_services_wait_and_stop() {
    let _suite = suite_guard();
    // A pending producer can leave the oldest record busy. A bounded
    // drain cap alone still spins between windows unless zero-progress
    // windows yield. Cancellation arrives at that wait boundary.
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = BurstLifecycleSensor {
        drains: vec![(0, true); 17],
        takes: Vec::new(),
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(0, 0, 0),
        now: 555,
        drain_calls: std::sync::atomic::AtomicU64::new(0),
        take_calls: std::sync::atomic::AtomicU64::new(0),
        stop_after_drains: 17, // watchdog bounds the broken spin path
        stop: &stop,
        quiet_gate: None,
        delivered: None,
        stop_on_wait: true,
    };
    let mut controller = attached_controller();
    kryprobe_cli::live::drive_lifecycle_session(
        &lifecycle_live_config(),
        &kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new(),
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect("session");
    assert!(
        sensor
            .drain_calls
            .load(std::sync::atomic::Ordering::Relaxed)
            <= 9,
        "busy record spun through multiple windows instead of yielding"
    );
}

#[test]
fn sustained_backlog_services_stop() {
    let _suite = suite_guard();
    // P2/K05: records keep flowing (sustained backlog); stop must be
    // serviced inside the same window — the round cap and quiet are
    // bounds, not prerequisites. Stop latched at round 5 of 8 ends
    // the session at exactly 5 drains; every completion is kept.
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    use kryprobe_core::kcrypto::Terminal;
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = BurstLifecycleSensor {
        drains: vec![(10, false); 8],
        takes: (1..=5)
            .map(|id| vec![lifecycle_record(id, Terminal::Sync(0))])
            .collect(),
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(5, 5, 0),
        now: 555,
        drain_calls: std::sync::atomic::AtomicU64::new(0),
        take_calls: std::sync::atomic::AtomicU64::new(0),
        stop_after_drains: 5,
        stop: &stop,
        quiet_gate: None,
        delivered: None,
        stop_on_wait: false,
    };
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &lifecycle_live_config(),
        &backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect("stopped session still finalizes");
    assert_eq!(
        sensor
            .drain_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        5,
        "stop waited for quiet/round cap instead of ending the window"
    );
    assert_eq!(outcome.observations.len(), 5, "every completion kept");
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
}

#[test]
fn busy_record_yields_without_spin() {
    let _suite = suite_guard();
    // P2/K05: a busy head with zero progress yields through
    // `wait_for_activity` (pending-writer retry, bounded wait —
    // asserted inside the fake) instead of spinning windows.
    // Cancellation latched at that single wait ends the session:
    // exactly 8 capped rounds + 1 stop round proves one yield.
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = BurstLifecycleSensor {
        drains: vec![(0, true); 17],
        takes: Vec::new(),
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(0, 0, 0),
        now: 555,
        drain_calls: std::sync::atomic::AtomicU64::new(0),
        take_calls: std::sync::atomic::AtomicU64::new(0),
        stop_after_drains: 17, // watchdog bounds the broken spin path
        stop: &stop,
        quiet_gate: None,
        delivered: None,
        stop_on_wait: true,
    };
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &lifecycle_live_config(),
        &backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect("yielded session still finalizes");
    assert_eq!(
        sensor
            .drain_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        9,
        "busy record spun past one window instead of yielding once"
    );
    assert!(outcome.observations.is_empty());
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
}

#[test]
fn observation_cap_counts_omissions() {
    let _suite = suite_guard();
    // P2/K05: cap truncation counts EVERY dropped record across
    // batches — loop batches plus stop-time reconciliation — not a
    // bare flag. 60K + 60K loop records with a 10-record finish tail
    // keeps exactly 100K and attests 20,010 omissions in both the
    // coverage counter and session integrity (the existing
    // single-drop test cannot tell a flag from a count).
    use kryprobe_core::kcrypto::Terminal;
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let batch = |base: u64| {
        (base..base + 60_000)
            .map(|id| lifecycle_record(id, Terminal::Sync(0)))
            .collect::<Vec<_>>()
    };
    let mut sensor = BurstLifecycleSensor {
        drains: vec![(60_000, false), (60_000, false)],
        takes: vec![batch(0), batch(60_000)],
        finish_records: (120_000..120_010)
            .map(|id| lifecycle_record(id, Terminal::Sync(0)))
            .collect(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(120_010, 120_010, 0),
        now: 999,
        drain_calls: std::sync::atomic::AtomicU64::new(0),
        take_calls: std::sync::atomic::AtomicU64::new(0),
        stop_after_drains: u64::MAX, // the cap itself must stop the loop
        stop: &stop,
        quiet_gate: None,
        delivered: None,
        stop_on_wait: false,
    };
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &lifecycle_live_config(),
        &backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect("truncated session still finalizes");
    assert_eq!(
        sensor
            .drain_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        2,
        "cap must stop the loop after the second batch"
    );
    assert_eq!(outcome.observations.len(), 100_000, "cap kept exactly");
    assert_eq!(
        outcome.integrity.budget_omissions, 20_010,
        "every dropped record attested: {:?}",
        outcome.integrity
    );
    assert!(
        outcome
            .coverage
            .completion
            .counters
            .iter()
            .any(|c| c.name == "observations_truncated" && c.value == 20_010),
        "truncation count (not flag) present: {:?}",
        outcome.coverage.completion.counters
    );
    assert_eq!(
        outcome.coverage.completion.status,
        kryprobe_core::enums::CoverageStatus::Partial,
        "truncation flips completion"
    );
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
    // P2D fix1 (tier-2 finding 3): the cap-triggered loop break
    // records a window reason (no bare `complete` + `none`).
    assert_eq!(
        outcome
            .capture_window
            .as_ref()
            .expect("capture window")
            .stop_reason
            .as_deref(),
        Some("observation_cap"),
        "cap-triggered loop break records a window reason"
    );
}

#[test]
fn observation_cap_teardown_only_omissions_keep_no_window_reason() {
    let _suite = suite_guard();
    // P2D fix1 (tier-2 finding 3, second half): omissions the
    // stop-phase drains add AFTER the loop already broke (here the
    // loop fills exactly to the cap and stops on the stop flag —
    // the cap never triggers the break) are still counted in
    // integrity, but the window keeps no stop reason — teardown
    // loss must not wear the cap label.
    use kryprobe_core::kcrypto::Terminal;
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let batch = |base: u64, len: u64| {
        (base..base + len)
            .map(|id| lifecycle_record(id, Terminal::Sync(0)))
            .collect::<Vec<_>>()
    };
    let mut sensor = BurstLifecycleSensor {
        drains: vec![(60_000, false), (40_000, false)],
        takes: vec![batch(0, 60_000), batch(60_000, 40_000)],
        finish_records: (100_000..100_010)
            .map(|id| lifecycle_record(id, Terminal::Sync(0)))
            .collect(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(100_010, 100_010, 0),
        now: 999,
        drain_calls: std::sync::atomic::AtomicU64::new(0),
        take_calls: std::sync::atomic::AtomicU64::new(0),
        stop_after_drains: 3, // the stop flag (not the cap) ends the loop
        stop: &stop,
        quiet_gate: None,
        delivered: None,
        stop_on_wait: false,
    };
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    let outcome = kryprobe_cli::live::drive_lifecycle_session(
        &lifecycle_live_config(),
        &backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect("session finalizes");
    assert_eq!(outcome.observations.len(), 100_000, "cap filled exactly");
    assert_eq!(
        outcome.integrity.budget_omissions, 10,
        "teardown drops still attested: {:?}",
        outcome.integrity
    );
    assert_eq!(
        outcome
            .capture_window
            .as_ref()
            .expect("capture window")
            .stop_reason,
        None,
        "teardown-only omissions keep no window reason"
    );
    assert_eq!(
        outcome.terminal_state,
        kryprobe_core::session::SessionState::Finalized
    );
}

/// P2/K05: lifecycle backend whose terminal accounting fails — the
/// final-output seam. Decodes delegate to the real backend; only
/// `finalize` (end-of-session facts) reports a defect.
struct FinalizeFailingBackend {
    inner: kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend,
}

impl kryprobe_core::backend::Backend for FinalizeFailingBackend {
    fn id(&self) -> kryprobe_core::enums::BackendId {
        self.inner.id()
    }

    fn capabilities(&self) -> &'static kryprobe_core::backend::BackendCapabilities {
        self.inner.capabilities()
    }

    fn detect(
        &self,
        ctx: &kryprobe_core::backend::DetectContext<'_>,
    ) -> Result<Vec<kryprobe_core::backend::DetectedInstance>, kryprobe_core::error::BackendError>
    {
        self.inner.detect(ctx)
    }

    fn plan(
        &self,
        ctx: &kryprobe_core::backend::PlanContext<'_>,
        instance: &kryprobe_core::backend::DetectedInstance,
        mode: kryprobe_core::enums::CaptureMode,
    ) -> Result<kryprobe_core::backend::BackendPlan, kryprobe_core::error::BackendError> {
        self.inner.plan(ctx, instance, mode)
    }

    fn configure(
        &self,
        ctx: &mut kryprobe_core::backend::ConfigureContext<'_>,
        plan: &kryprobe_core::backend::BackendPlan,
    ) -> Result<(), kryprobe_core::error::BackendError> {
        self.inner.configure(ctx, plan)
    }

    fn decode(
        &self,
        ctx: &kryprobe_core::backend::DecodeContext<'_>,
        event: kryprobe_core::backend::RawEvent<'_>,
    ) -> Result<kryprobe_core::evidence::NativeObservation, kryprobe_core::error::BackendError>
    {
        self.inner.decode(ctx, event)
    }

    fn finalize(
        &self,
        _ctx: &kryprobe_core::backend::FinalizeContext<'_>,
    ) -> Result<kryprobe_core::backend::BackendSummary, kryprobe_core::error::BackendError> {
        Err(kryprobe_core::error::BackendError::Internal(
            kryprobe_core::error::InternalError::new("p2_probe_finalize_failed"),
        ))
    }

    fn note_output_omissions(&self, omitted: u64) {
        self.inner.note_output_omissions(omitted);
    }
}

#[test]
fn backend_finalize_failure_parks_failed_partial() {
    let _suite = suite_guard();
    // P2/K05 (P2r/C5 renamed: this covers backend finalization, not
    // the final-output seams — a terminal-accounting (finalize)
    // failure cannot yield a clean session): the driver surfaces the
    // error and parks the machine in `FailedPartial`, never
    // `Finalized`.
    kryprobe_privilege::host::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut controller = attached_controller();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut sensor = ScriptedLifecycleSensor {
        ticks: vec![Vec::new()],
        finish_records: Vec::new(),
        finish_staged: false,
        ledger: lifecycle_test_ledger(0, 0, 0),
        now: 555,
        drains: std::sync::atomic::AtomicU64::new(0),
        taken: std::sync::atomic::AtomicU64::new(0),
        closed: std::sync::atomic::AtomicBool::new(false),
        quiets: std::sync::atomic::AtomicU64::new(0),
        quiet_backlog: 0,
        stop: &stop,
    };
    let backend = FinalizeFailingBackend {
        inner: kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new(),
    };
    let err = kryprobe_cli::live::drive_lifecycle_session(
        &lifecycle_live_config(),
        &backend,
        &mut sensor,
        &stop,
        7,
        kryprobe_core::ids::SessionId::new(1),
        kryprobe_core::ids::PlanGeneration::new(1),
        &kryprobe_core::ids::IdIssuer::default(),
        &mut controller,
        None,
    )
    .expect_err("finalize failure must surface, not pass clean");
    assert!(
        matches!(err, kryprobe_cli::live::LiveError::Internal(_)),
        "defect-class finalize failure stays Internal: {err:?}"
    );
    assert_eq!(
        controller.state(),
        kryprobe_core::session::SessionState::FailedPartial,
        "failed session parks FailedPartial, never Finalized"
    );
}

#[test]
fn selftest_out_write_failure_cannot_be_clean() {
    // P2r/C5: the reached `--out` final-write seam through `run()`.
    // `selftest synthetic` is deterministic and needs no privilege;
    // an unwritable `--out` (missing parent dir, so the atomic
    // tmp+rename cannot land) must exit not-clean with the path on
    // stderr. Positive control first: the same command to a good
    // writer exits 0, proving validation passed and only the write
    // failed below.
    let argv_ok: Vec<String> = ["kryprobe", "selftest", "synthetic"]
        .iter()
        .map(ToString::to_string)
        .collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = kryprobe_cli::run(&argv_ok, &mut stdout, &mut stderr);
    assert_eq!(
        code,
        0,
        "control run must exit clean: stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(!stdout.is_empty(), "control run must emit JSONL");
    let dir = scratch("out-fail");
    let bad = dir.path().join("no-such-dir").join("synth.jsonl");
    let argv_bad: Vec<String> = [
        "kryprobe",
        "selftest",
        "synthetic",
        "--out",
        bad.to_str().expect("utf-8 scratch path"),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = kryprobe_cli::run(&argv_bad, &mut stdout, &mut stderr);
    assert_ne!(code, 0, "failed --out write must not exit clean");
    let stderr_text = String::from_utf8(stderr).expect("stderr utf-8");
    assert!(
        stderr_text.contains("cannot write") && stderr_text.contains("no-such-dir"),
        "stderr names the failed write: {stderr_text}"
    );
    assert!(stdout.is_empty(), "file run writes no stdout");
}

#[test]
fn report_live_unwritable_out_reaches_live_handler() {
    // P2r2/R2(a) + P6-N8: the run()-level proof on the LIVE report
    // path (ReportLive argv -> cmd_report::run_report_live through
    // REAL dispatch). T11/P6 contract flip (approved): jsonl +
    // request-lifecycle runs the capture (session-envelope export)
    // instead of refusing. The legs pin, without gaps: the parse
    // boundary (bogus --source stops at parse, exit 2, no write);
    // the run()-level live dispatch via a deterministic
    // handler-internal pre-write failure (valid argv + --out under a
    // missing parent dir -> exit 1 through run() — kills the
    // return-42 dispatch mutation); argv→handler --out plumbing;
    // failure-before-write (no file, no capture); the live-handler
    // verdict prefix; and the request-lifecycle profile end to end
    // (parsed into the handler in every leg — P6-N8 closes the
    // ApiReturns gap the direct legs had).
    //
    // N8 lead rejected (verified in run_live_capture): a nonexistent
    // --token is NOT deterministic — token resolution precedes BPF
    // but falls back to process capabilities, so a capable host
    // would proceed to a real capture. The --out precheck is a pure
    // filesystem precondition: deterministic on every host.
    //
    // Old-vs-new assertion mapping (MSG-01a flip, MSG-03): exit 1
    // refusal -> exit 4 typed live failure (argv leg: exit 2, parse
    // owns source spelling); "cannot export request-lifecycle rows"
    // -> "bogus-source" named by the handler; "report:" live verdict
    // kept; no-stdout kept; no-file-before-failure kept (every leg);
    // "no cannot write" kept on live failure; "not selftest" kept.
    // No property dropped: the run()-level leg pins live dispatch +
    // failure-before-write + verdict + profile. The argv→handler
    // --out path is exercised only for the pre-write failure leg
    // (missing parent dir); successful --out delivery is not pinned
    // here (one-time S1 guest proof, no regression guard — P2-R3-N3).
    let dir = scratch("report-live-out");
    let good = dir.path().join("report.jsonl");
    let argv: Vec<String> = [
        "kryprobe",
        "report",
        "--system",
        "--source",
        "bogus-source",
        "--format",
        "jsonl",
        "--kcrypto-profile",
        "request-lifecycle",
        "--out",
        good.to_str().expect("utf-8 scratch path"),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = kryprobe_cli::run(&argv, &mut stdout, &mut stderr);
    assert_eq!(
        code,
        2,
        "bogus --source stops at parse: stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    let text = String::from_utf8(stderr).expect("stderr utf-8");
    assert!(
        text.contains("bogus-source"),
        "parse names the source: {text}"
    );
    assert!(stdout.is_empty(), "no capture output past parse");
    assert!(!good.exists(), "parse failure precedes any --out write");
    // Run()-level leg (P6-N8): VALID argv — request-lifecycle profile
    // included — plus an --out whose parent directory does not
    // exist. Dispatch reaches the live handler, which refuses BEFORE
    // any capture or write (exit 1, handler verdict, no file).
    let missing = dir.path().join("no-such-dir").join("report.jsonl");
    let argv: Vec<String> = [
        "kryprobe",
        "report",
        "--system",
        "--source",
        "kernel-crypto",
        "--format",
        "jsonl",
        "--kcrypto-profile",
        "request-lifecycle",
        "--out",
        missing.to_str().expect("utf-8 scratch path"),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    // The same argv parses to ReportLive carrying the request-lifecycle
    // profile + the --out path (argv→Command pins the profile end;
    // the run below pins the dispatch end).
    let command = kryprobe_cli::args::parse(&argv)
        .expect("valid argv parses")
        .command;
    match &command {
        kryprobe_cli::args::Command::ReportLive { profile, out, .. } => {
            assert_eq!(
                *out,
                Some(missing.clone()),
                "argv --out reaches the command: {out:?}"
            );
            let parsed = ["kryprobe", "report", "--system"]
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            let default = match kryprobe_cli::args::parse(&parsed)
                .expect("default argv parses")
                .command
            {
                kryprobe_cli::args::Command::ReportLive { profile, .. } => profile,
                other => panic!("expected ReportLive, got {other:?}"),
            };
            assert_ne!(
                *profile, default,
                "request-lifecycle argv must not parse to the default profile"
            );
        }
        other => panic!("expected ReportLive, got {other:?}"),
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = kryprobe_cli::run(&argv, &mut stdout, &mut stderr);
    assert_eq!(
        code,
        1,
        "pre-write failure exits 1 through run(): stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(stdout.is_empty(), "no stdout on pre-write failure");
    let text = String::from_utf8(stderr).expect("stderr utf-8");
    assert!(
        text.contains("report: cannot write"),
        "live-handler verdict refuses the write: {text}"
    );
    assert!(
        text.contains(missing.to_str().expect("utf-8 scratch path")),
        "verdict names the argv --out path: {text}"
    );
    assert!(
        !text.contains("selftest"),
        "verdict is the live handler's, not selftest's: {text}"
    );
    assert!(!missing.exists(), "failure precedes any --out write");
    // Live-handler legs through the crate-public entry: the profile
    // comes from parsing a VALID request-lifecycle argv (P6-N8: the
    // direct legs run request-lifecycle, not the ApiReturns default).
    let parsed = [
        "kryprobe",
        "report",
        "--system",
        "--format",
        "jsonl",
        "--kcrypto-profile",
        "request-lifecycle",
    ]
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>();
    let profile = match kryprobe_cli::args::parse(&parsed)
        .expect("valid argv parses")
        .command
    {
        kryprobe_cli::args::Command::ReportLive { profile, .. } => profile,
        other => panic!("expected ReportLive, got {other:?}"),
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = kryprobe_cli::cmd_report::run_report_live(
        "bogus-source",
        Some(0),
        kryprobe_cli::args::ReportFormat::Jsonl,
        Some(&good),
        None,
        profile,
        false,
        false,
        false,
        None,
        &kryprobe_cli::args::FilterArgs::default(),
        kryprobe_report::workload::GroupBy::None,
        None,
        None,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(
        code,
        4,
        "live capture attempted: stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    let text = String::from_utf8(stderr).expect("stderr utf-8");
    assert!(
        text.contains("bogus-source"),
        "live failure names the source: {text}"
    );
    assert!(
        text.contains("report:"),
        "verdict comes from the live report handler: {text}"
    );
    assert!(stdout.is_empty(), "no capture output past the failure");
    assert!(!good.exists(), "failure precedes any --out write");
    // Fault: unwritable --out (missing parent dir) reaches the same
    // live failure — the failure mode is the capture's, not a write's.
    let bad = dir.path().join("no-such-dir").join("report.jsonl");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = kryprobe_cli::cmd_report::run_report_live(
        "bogus-source",
        Some(0),
        kryprobe_cli::args::ReportFormat::Jsonl,
        Some(&bad),
        None,
        profile,
        false,
        false,
        false,
        None,
        &kryprobe_cli::args::FilterArgs::default(),
        kryprobe_report::workload::GroupBy::None,
        None,
        None,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(
        code,
        4,
        "unwritable --out keeps the live failure: stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    let text = String::from_utf8(stderr).expect("stderr utf-8");
    assert!(text.contains("bogus-source"), "live failure named: {text}");
    assert!(
        !text.contains("cannot write"),
        "no write attempted past the failure: {text}"
    );
    assert!(
        !text.contains("selftest"),
        "verdict is the live handler's, not selftest's: {text}"
    );
    assert!(stdout.is_empty());
}

#[test]
fn stdout_write_failure_cannot_be_clean() {
    // P2r/C5: the reached stdout write-failure seam end to end: the
    // real binary with stdout wired to /dev/full (every write fails
    // ENOSPC) must exit not-clean with the stdout note on stderr.
    // Positive control first: piped stdout exits 0, proving the
    // command itself is clean in this environment.
    //
    // P2r2/R2(b): this test fails at WRITE time, so it cannot see a
    // flush-only failure (Astra's flush-removal mutation stayed
    // green). Flush-only sensitivity lives in the main.rs unit test
    // `flush_only_failure_is_not_clean`, which drives the factored
    // main tail with an injected writer.
    let bin = env!("CARGO_BIN_EXE_kryprobe");
    let control = std::process::Command::new(bin)
        .args(["selftest", "synthetic"])
        .output()
        .expect("spawn control");
    assert!(
        control.status.success(),
        "control run must exit clean: {}",
        String::from_utf8_lossy(&control.stderr)
    );
    assert!(!control.stdout.is_empty(), "control run must emit JSONL");
    let full = std::fs::File::create("/dev/full").expect("open /dev/full");
    let out = std::process::Command::new(bin)
        .args(["selftest", "synthetic"])
        .stdout(std::process::Stdio::from(full))
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("spawn /dev/full run");
    assert!(
        !out.status.success(),
        "failed stdout flush must not exit clean"
    );
    let stderr_text = String::from_utf8(out.stderr).expect("stderr utf-8");
    assert!(
        stderr_text.contains("stdout"),
        "stderr names stdout: {stderr_text}"
    );
}

#[test]
fn live_bringup_misses_share_admission_interval() {
    use kryprobe_cli::live::telemetry_miss_line;
    use kryprobe_privilege::kcrypto_backend::{
        AggProgMissAbs, MissTerminal, join_agg_miss_deltas, miss_terminal_from_join,
        run_bringup_with_baseline,
    };
    use std::cell::RefCell;

    // CLI-level F03/BPF1 oracle: scripted bring-up through the public
    // sequencing + join + terminal mapping, rendered by the REAL
    // `telemetry_miss_line` (the stderr shape twinned with the Python
    // `parse_telemetry` consumer). Three misses behind the closed fence,
    // then five misses + seven known admitted calls from the moment it
    // opens, no later misses: the terminal line must count the five or
    // declare unavailability — never a measured zero.
    let snap = |kernel: &RefCell<(u64, u64, u64)>| {
        let got = kernel.borrow();
        vec![AggProgMissAbs {
            section: "fexit/scripted".to_owned(),
            program_id: 41,
            misses: got.0,
            run_cnt: got.1,
            stats_enabled: Some(false),
        }]
    };
    let kernel = RefCell::new((0u64, 0u64, 0u64));
    let (sensor, baseline) = run_bringup_with_baseline(
        &kernel,
        |staged: &RefCell<(u64, u64, u64)>| -> Result<_, std::convert::Infallible> {
            staged.borrow_mut().0 += 3;
            Ok(staged)
        },
        |held: &&RefCell<(u64, u64, u64)>| Some(snap(held)),
        |held: &mut &RefCell<(u64, u64, u64)>| {
            let mut got = held.borrow_mut();
            got.0 += 5;
            got.1 += 7;
            got.2 += 7;
            Ok(())
        },
    )
    .expect("scripted bring-up");
    let current = snap(sensor);
    assert_eq!(sensor.borrow().2, 7, "window must admit known calls");
    let terminal = miss_terminal_from_join(join_agg_miss_deltas(
        baseline.as_ref().expect("baseline read"),
        &current,
    ));
    // Fail-soft shape holds at every layer: Available carries the
    // joined deltas, Unavailable carries a reason.
    match &terminal {
        MissTerminal::Available(deltas) => assert_eq!(deltas.len(), 1),
        MissTerminal::Unavailable { reason } => assert!(!reason.is_empty()),
    }
    let line = telemetry_miss_line(&terminal);
    assert!(
        line.contains("\"miss_delta\":5") || line.contains("\"unavailable\":true"),
        "terminal must count bring-up misses, got: {line}"
    );
    assert!(
        !line.contains("\"miss_delta\":0"),
        "terminal must never report measured zero for known misses, got: {line}"
    );
}
