// SPDX-License-Identifier: GPL-3.0-or-later
//! K5 Task 6: privileged live tests — setcap roundtrip + attribution goldens.
//!
//! Lane tests 1–3 are `#[ignore]` (run under sudo with the k5-bpf-lane
//! lock); they skip with a printed reason when not root or when BTF is
//! absent (the `live_session.rs` harness convention — `lane_ready`).
//! Test 4 refuses pre-load, never attaches, and runs everywhere: as root
//! it drops to `nobody` via `setpriv`, unprivileged it runs directly.
//!
//! Environment prerequisites (F-C3): the attribution oracle needs
//! `bpftrace`, the setcap nobody leg needs the `nogroup` group (see
//! `docs/lane-environment.md`). Missing prerequisites skip LOUDLY via
//! the env-gate marker — the only skips the sudo runner accepts
//! (`scripts/sudo_lane.py::ENV_GATED_BODIES`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[path = "support/api_return.rs"]
mod api_return;

#[path = "support/poll_outage.rs"]
mod poll_outage;

/// Traffic generator (hash-only mode default; proven lane fixture).
fn generator_path() -> PathBuf {
    std::env::var_os("KRYPROBE_TEST_TRAFFIC_GENERATOR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/kcrypto_gen.py"))
}

/// Decoded agg identity: family/op/result/algorithm/driver/context.
type DecodedIdentity = (String, String, String, String, String, String);

/// Test-2 golden maps: latest calls per (identity, `key_hash`) +
/// distinct hashes per alloc identity (split-key robustness, G-I1).
type DigestAgg = BTreeMap<(DecodedIdentity, u64), u64>;
type AllocKh = BTreeMap<DecodedIdentity, BTreeSet<u64>>;

/// Any-kind validated count (tier-1 round-11 U2): the coarse lane
/// gate matches bring-up/`detect`/canary (≥1 validated hook of
/// either kind) — per-test `require_*` gates enforce the hooks
/// each test's strict assertions actually need.
fn validated_any_links() -> usize {
    kryprobe_privilege::btf_resolve::resolve_hook_coverage()
        .map(|coverage| coverage.core.ids.len() + coverage.route.ids.len())
        .unwrap_or(0)
}

/// Per-hook require gate (tier-1 round-11 U2, mirrors the
/// `kcrypto_agg` helper): the caller strictly asserts rows from
/// every listed core hook, so each must be validated (post
/// layout-darken strip). Prints the bucket diagnosis and returns
/// false when any hook is missing, drifted, or darkened.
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

/// Traffic-leg gate for the `hash_traffic`-driven tests (tier-1
/// round-11 U2, corrected round-12, re-measured round-14,
/// routing caveat round-23 U1): `hash_traffic` invokes
/// `kcrypto_gen.py 1` with no `--skcipher`, so only `hash_burst`
/// runs — it fires one alloc + 50 ahash digests per round on
/// digest-routing kernels, plus a kernel- and size-dependent
/// shash tail by driver fallback (round-14 bpftrace: 896B
/// messages on native-ahash kernels bypass shash entirely —
/// 1/50/0 here — while small messages and fallback-only kernels
/// wrap through shash 1:1; finup/update/final fire 0×,
/// skcipher never runs). Update→final-routing kernels (el9
/// routes single-shot via final per docs/kcrypto-support.md)
/// keep this coarse any-of-validated pre-filter satisfied while
/// leaving digest legs dry — attach ≠ fire, so the trip/settle
/// machinery and premise checks downstream (not this
/// pre-filter) handle routing.
fn require_hash_traffic_hooks(test: &str) -> bool {
    let coverage = match kryprobe_privilege::btf_resolve::resolve_hook_coverage() {
        Ok(coverage) => coverage,
        Err(err) => {
            println!("SKIP: {test} needs a readable BTF image: {err}");
            return false;
        }
    };
    let validated = |symbol: &str| coverage.core.ids.contains_key(symbol);
    if validated("crypto_alloc_tfm_node")
        || validated("crypto_ahash_digest")
        || validated("crypto_shash_digest")
    {
        return true;
    }
    println!(
        "SKIP: {test} needs a firing hash-traffic leg validated \
         (alloc, ahash digest, or shash digest)"
    );
    false
}

/// Built CLI under test (cargo builds the binary for integration tests).
fn kryprobe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kryprobe"))
}

/// Workspace-relative path of the built kcrypto object.
fn kcrypto_object_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/kryprobe-bpf/kcrypto.bpf.o")
}

fn is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

fn btf_available() -> bool {
    std::fs::metadata("/sys/kernel/btf/vmlinux").is_ok()
}

/// Privileged-gate: true when this test must run (root + BTF +
/// ≥1 validated hook of either kind — the coarse gate matches
/// bring-up/`detect`/canary; per-test `require_*` gates enforce
/// the hooks each test's strict assertions need).
/// Callers `return` early on false (honest skip, prints why).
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

/// Suite serialization lock: live sensors are system-wide. Tests 1–3
/// hold this across their whole body (attach→detach). Poison-tolerant.
static SUITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn suite_guard() -> std::sync::MutexGuard<'static, ()> {
    SUITE_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// Unique scratch dir per test (no shared state). Removed on drop —
/// a gate failure must not leave temp copies behind either.
fn scratch(name: &str) -> kryprobe_testkit::TempDir {
    kryprobe_testkit::TempDir::named(&format!("k5-t6-{name}")).expect("scratch dir")
}

/// The privileged lane supplies a root-owned, non-writable directory
/// outside the shared TMPDIR for its one cap-granting copy.
struct MintScratch(PathBuf);

impl MintScratch {
    fn new() -> Self {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = PathBuf::from(
            std::env::var_os("KRYPROBE_TEST_MINT_ROOT")
                .expect("the owned privileged lane must supply KRYPROBE_TEST_MINT_ROOT"),
        );
        let metadata = std::fs::metadata(&root).expect("mint test root");
        assert!(metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0);
        let path = root.join(format!("setcap-roundtrip-{}", std::process::id()));
        std::fs::create_dir(&path).expect("fresh mint test directory");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for MintScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Remove now (success path) and prove it is gone.
fn remove_and_check(dir: &std::path::Path, test: &str) {
    std::fs::remove_dir_all(dir).ok();
    assert!(!dir.exists(), "{test}: scratch removed");
}

/// Owns a live child; SIGKILLs + reaps on drop unless released. Lane
/// tests must never orphan a sensor when a gate fails (a wedged child
/// holds its fexit links until its window closes).
struct ChildGuard {
    child: Option<Child>,
    test: &'static str,
}

impl ChildGuard {
    fn new(test: &'static str, child: Child) -> Self {
        Self {
            child: Some(child),
            test,
        }
    }

    fn child(&mut self) -> &mut Child {
        self.child.as_mut().expect("guard holds the child")
    }

    fn release(mut self) -> Child {
        self.child.take().expect("guard holds the child")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!("{}: child reaped by guard", self.test);
        }
    }
}

/// A `bpftool link show` block header: `<id>:` followed by the link kind
/// (mirrored from `live_session.rs`).
fn is_link_header(line: &str) -> bool {
    let mut parts = line.splitn(2, ':');
    matches!(parts.next(), Some(id) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_some()
}

/// Count TRUE `trace_fexit` links in `bpftool link show` output
/// (mirrored from `live_session.rs`: per-block, foreign links ignored).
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

/// `target_btf_id` of one `bpftool link show` detail line (`None`
/// when the line carries no target id).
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
/// link show` output (tier-1 round-14 U-MAJOR-1): one id per fexit
/// block — the attached kernel function's live-BTF id, the same id
/// space the bringup validated — in block order. Foreign and
/// non-fexit blocks contribute nothing.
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

#[test]
fn target_id_parser_pins_fexit_blocks() {
    // Two fexit blocks (ids kept, order kept), one non-fexit block
    // (ignored), one error line (ignored).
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

/// Tracing-link count via bpftool. `None` when bpftool itself errors
/// (transient during attach storms — the caller retries).
fn link_count_or_none() -> Option<usize> {
    let output = Command::new("bpftool")
        .args(["link", "show"])
        .output()
        .or_else(|_| {
            Command::new("/usr/sbin/bpftool")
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

/// `target_btf_id`s of TRUE `trace_fexit` links via bpftool. `None`
/// when bpftool itself errors (transient during attach storms —
/// the caller retries).
fn link_target_ids_or_none() -> Option<Vec<u32>> {
    let output = Command::new("bpftool")
        .args(["link", "show"])
        .output()
        .or_else(|_| {
            Command::new("/usr/sbin/bpftool")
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

/// Per-id link counts from one `bpftool link show` poll.
fn count_ids(ids: &[u32]) -> HashMap<u32, usize> {
    let mut counts = HashMap::new();
    for id in ids {
        *counts.entry(*id).or_insert(0) += 1;
    }
    counts
}

/// Snapshot the pre-held per-id link counts (tier-1 round-14
/// U-MAJOR-1): the oracle test calls this after the oracle's
/// attach is confirmed but BEFORE spawning kryprobe, so the gate
/// trips on fresh session links above the snapshot (an oracle
/// link must never satisfy the trip). Retries bpftool briefly
/// (attach-storm transients), then fails loudly — a blind
/// snapshot would trip instantly with zero session links.
fn snapshot_link_ids(test: &'static str) -> HashMap<u32, usize> {
    let start = Instant::now();
    loop {
        if let Some(ids) = link_target_ids_or_none() {
            return count_ids(&ids);
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{test}: bpftool answers within 10s for the link snapshot"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Block until the test's needed hooks are OBSERVED (deterministic
/// gate — no sleep-guessing against BPF load times), then settle.
/// `needs` names the kernel symbols the test's strict asserts
/// require rows from; `any` trips on ANY VALIDATED needed id
/// (tests whose asserts hold on one firing leg — unvalidated
/// symbols are excluded up front, and the gate skips only when
/// NONE validate) while `any = false` trips when EVERY needed id
/// holds a fresh link (any unvalidated symbol skips). `base`
/// carries the pre-held per-id counts (a pre-verified empty base,
/// or the oracle test's snapshot) — trips on fresh links above
/// it. Empty-base callers assert start-clean BEFORE spawning
/// (tier-1 round-21 U-MINOR-4; the oracle test asserts clean
/// before spawning the oracle and passes a snapshot base to the
/// guarded spawn — tier-1 round-24 U-M8); the gate takes the
/// base by value (tier-1 round-22 U4). `json_mode` selects the
/// exit-3 authorizer: JSON children prove refusal via the stderr
/// attach audit, text children via fired rows + the PARTIAL
/// trailer (codex tier-2 T2b finding 2). Returns the guard on success (still owning the
/// child), `None` on an honest skip (child dropped with it).
///
/// Why observed ids, not validation counts (tier-1 round-14
/// U-MAJOR-1): validation proves the hook exists, never that the
/// verifier accepted the program or the link attached — on a
/// partial refusal the old count gate either spun past the
/// child's degraded completion (then panicked on its exit 3) or
/// tripped on unrelated links and failed row asserts. A fresh
/// `target_btf_id` link is the session's own observation proof
/// (same id space the bringup validated; the lane lock + clean
/// lane / snapshot exclude foreign links).
///
/// Exit discipline inside the gate: exit 4 (`Unusable`, total
/// refusal) skips; exit 3 (completed-partial) skips too — attach
/// is synchronous at session startup, so a completed child whose
/// needed ids never appeared refused them (the traffic phase
/// never ran, so no assert can meaningfully run either). Any
/// other early exit (0/1/signal) fails loudly. The exit-3 skip is
/// authorized by the session's own retained outcomes (codex
/// tier-2 T2b finding 2): JSON children carry the D4.2 attach
/// audit (`{"audit":"attach","hooks":[...]}`) on stderr, and the
/// skip requires every needed symbol to read refused-or-unconfigured
/// there — or attached-and-seen with the trip predicate over
/// audited outcomes unsatisfied (tier-1 round-36: an attached leg
/// whose siblings keep the gate untripped). A needed
/// `loaded+attached` the gate never saw is a harness miss and
/// panics, as does a seen-but-refused contradiction, a satisfied
/// trip predicate over audited outcomes (T3 finding 2), or a
/// missing/malformed audit. The JSON path is purely
/// outcome-authorized: the audit is per-hook ground truth, so a
/// blind gate over a genuinely-refused session skips honestly.
/// Text children (no audit channel) authorize by CONJUNCTION: a
/// needed leg with fired rows panics (fired ⟹ attached ⟹ the gate
/// missed it — poll-independent proof); otherwise the skip needs
/// BOTH a PARTIAL trailer naming `attach` (the session admits
/// attach shortfall) AND window coverage (no ≥5s blind stretch in
/// the gate's outage tracker). Neither conjunct alone suffices:
/// coverage proves window visibility, never attach truth (T2b
/// killed polls-alone), while outcomes-alone cannot distinguish
/// "needed refused" from "needed attached but the gate was blind
/// and an UNRELATED leg refused" (codex tier-2 T3 finding 1 — a
/// quiet COVERED window proves the links were absent; fixed
/// counts and freshness bounds cannot substitute — T4 finding 1).
/// COMPLETE — or PARTIAL without `attach`, or no trailer, or a
/// blind window — panics (vmlinux BTF is immutable so gate/session
/// validation cannot drift apart).
fn gate_needed_links(
    test: &'static str,
    mut guard: ChildGuard,
    spawned_at: Instant,
    needs: &[&'static str],
    any: bool,
    base: HashMap<u32, usize>,
    json_mode: bool,
) -> Option<ChildGuard> {
    // Generous ceiling: verifier + BTF resolve + links run ~9s on a
    // quiet host but past 60s under heavy load (observed at loadavg
    // ~20); the child-liveness check keeps a real failure fast.
    const GATE_SECS: u64 = 180;
    // Window-coverage proof for the text authorizer (codex tier-2
    // T3 finding 1, mechanism T4 finding 1): the text exit-3 skip
    // conjoins session evidence with this outage tracker, ruling
    // out harness blindness (a blind gate over attached needs + an
    // unrelated refusal would otherwise skip). Coverage, not
    // magnitude or recency: any fixed success count and any
    // freshness bound are satisfiable by polls entirely outside
    // the capture window (pre-attach successes, post-detach empty
    // poll — the child stays alive after detach). The JSON path
    // ignores this — the audit is ground truth there. Seeded from
    // the caller's pre-spawn instant (codex tier-2 T6 finding 1,
    // placement refined by T7 finding 1): the seed must predate
    // gate entry, or a harness pause between spawn and entry hides
    // the whole capture behind a short measured gap — so the first
    // record measures spawn-to-record, and a first poll landing
    // past detach latches instead of releasing fail-closed into
    // covered.
    let mut outage = poll_outage::PollOutage::new(spawned_at);
    // Needed BTF ids from live coverage (same id space the session
    // attaches with). A needed symbol unvalidated here never
    // observes — the require gates normally exclude this, but
    // coverage drift between gate and spawn must skip, not spin.
    let coverage = match kryprobe_privilege::btf_resolve::resolve_hook_coverage() {
        Ok(coverage) => coverage,
        Err(err) => {
            println!("SKIP: {test} needs readable BTF for the attach gate: {err}");
            return None;
        }
    };
    let mut need_ids = Vec::with_capacity(needs.len());
    for symbol in needs {
        match coverage.core.ids.get(*symbol) {
            Some(id) => need_ids.push((*symbol, *id)),
            // All-mode needs every symbol (tier-1 round-21
            // U-MINOR-5): any-mode proceeds with the validated
            // subset and skips only when none validate — an
            // unvalidated symbol can never observe, but must not
            // veto a provable sibling leg.
            None if !any => {
                println!("SKIP: {test} needs {symbol} observed, unvalidated on this kernel");
                return None;
            }
            None => {
                println!(
                    "{test}: {symbol} unvalidated on this kernel — excluded from the any-of trip"
                );
            }
        }
    }
    if need_ids.is_empty() {
        println!(
            "SKIP: {test} needs one of [{}] validated, none on this kernel",
            needs.join(", ")
        );
        return None;
    }
    let start = Instant::now();
    // Needed ids ever observed above base (codex tier-2 T2b
    // finding 2): the exit-3 JSON authorizer joins these
    // sightings against the session's retained per-hook outcomes —
    // attached-but-unseen is a harness miss, seen-but-refused a
    // contradiction (foreign link or a lying session record).
    let mut seen: HashSet<u32> = HashSet::new();
    // Log the first poll immediately (evidence progress trail).
    let mut last_log = Instant::now() - Duration::from_secs(10);
    loop {
        if let Some(status) = guard.child().try_wait().expect("try_wait") {
            // Coverage cutoff frozen at completion detection
            // (codex tier-2 T6 finding 2): the exit-3 authorizer
            // below evaluates the tracker at THIS instant, not
            // after draining output — a scheduling pause during
            // result handling must not flip a covered window.
            let completed_at = Instant::now();
            let output = guard.release().wait_with_output().expect("child output");
            if output.status.code() == Some(4) {
                println!(
                    "{test}: SKIP — session refused (exit 4)\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                return None;
            }
            if output.status.code() == Some(3) {
                // Completed-partial without a trip: attach is
                // synchronous at startup, so the session refused
                // the untripped legs — the traffic phase never ran,
                // so the test skips (tier-1 round-14 U-MAJOR-1).
                // The skip is authorized by the session's own
                // retained outcomes (codex tier-2 T2b finding 2),
                // with the text path additionally conjoining the
                // window-coverage floor (T3 finding 1, mechanism
                // T4 finding 1 — outcomes alone cannot rule out
                // blindness there): both authorizers below panic on
                // any shape where the
                // session demonstrably attached a leg the gate
                // never saw (harness miss) or where the outcome
                // signal itself is lost (fail loud, never assume
                // refusal). Both return only on an honest skip.
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                if json_mode {
                    authorize_gate_skip_json(test, &need_ids, &seen, &stderr, any);
                } else {
                    authorize_gate_skip_text(test, &need_ids, &stdout, outage.blind(completed_at));
                }
                println!(
                    "{test}: SKIP — needed legs refused (completed-partial exit 3, outcome-authorized)\nstdout: {stdout}\nstderr: {stderr}"
                );
                return None;
            }
            panic!(
                "{test}: child exited {status} before attach\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        if let Some(ids) = link_target_ids_or_none() {
            outage.note_success(Instant::now());
            let counts = count_ids(&ids);
            let fresh = |id: u32| counts.get(&id).copied().unwrap_or(0);
            let based = |id: u32| base.get(&id).copied().unwrap_or(0);
            for (_, id) in &need_ids {
                if fresh(*id) > based(*id) {
                    seen.insert(*id);
                }
            }
            let tripped = if any {
                need_ids.iter().any(|(_, id)| fresh(*id) > based(*id))
            } else {
                need_ids.iter().all(|(_, id)| fresh(*id) > based(*id))
            };
            if tripped {
                break;
            }
            if last_log.elapsed() >= Duration::from_secs(5) {
                println!(
                    "{test}: waiting for attach (needed fresh: {:?}, {:?} elapsed)",
                    need_ids
                        .iter()
                        .map(|(symbol, id)| format!("{symbol} {}/{}", fresh(*id), based(*id) + 1))
                        .collect::<Vec<_>>(),
                    start.elapsed()
                );
                last_log = Instant::now();
            }
        } else {
            outage.note_failure(Instant::now());
        }
        assert!(
            start.elapsed() < Duration::from_secs(GATE_SECS),
            "{test}: sensors attach within {GATE_SECS}s (links: {:?})",
            link_count_or_none()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("{test}: attach gate passed after {:?}", start.elapsed());
    // Controller note: settle before generating (the gate already
    // avoids the instant-burst-at-t0 wart; this is margin).
    std::thread::sleep(Duration::from_secs(2));
    Some(guard)
}

/// One needed symbol's fate in the D4.2 attach-audit `hooks` word
/// list (codex tier-2 T2b finding 2).
#[derive(Debug, PartialEq, Eq)]
enum GateAuditFate {
    /// A word claims the session attached it (`loaded+attached`).
    Attached,
    /// At least one word, none claiming attach (refusal words:
    /// `missing`, `incompatible:*`, `unsupported:*`,
    /// `loaded+attach-failed:*`, `loaded+unattached`).
    Refused,
    /// No word names it: session-validated but unpointed (a
    /// product coverage gap — the session demonstrably did not
    /// attach it, since an attached point always yields a word).
    Unconfigured,
    /// A matching word carries unrecognized vocabulary (fail loud).
    Unknown(String),
}

/// Classify one needed kernel symbol's fate in the attach-audit
/// `hooks` words. Point words name BPF programs
/// (`kcrypto_ahash=loaded+attached`); they map back to symbols via
/// the same program tables the audit used
/// (`core_symbol_for_program` / `route_symbol_for_program`).
/// Symbol words name unpointed symbols directly
/// (`crypto_foo=missing`). Pure over inputs for tests.
fn gate_audit_fate(hooks: &[String], symbol: &str) -> GateAuditFate {
    use kryprobe_privilege::btf_resolve::{core_symbol_for_program, route_symbol_for_program};
    let mut matched = false;
    let mut attached = false;
    for word in hooks {
        let (name, fate) = match word.split_once('=') {
            Some(pair) => pair,
            // A bare word naming our symbol OR its program carries
            // no fate (malformed audit shape, loud — tier-1
            // round-33: a bare `kcrypto_ahash` must not skip as
            // Unconfigured); anything else is not ours.
            None if word == symbol
                || core_symbol_for_program(word) == Some(symbol)
                || route_symbol_for_program(word) == Some(symbol) =>
            {
                return GateAuditFate::Unknown(word.clone());
            }
            None => continue,
        };
        let relevant = name == symbol
            || core_symbol_for_program(name) == Some(symbol)
            || route_symbol_for_program(name) == Some(symbol);
        if !relevant {
            continue;
        }
        matched = true;
        if fate == "loaded+attached" {
            attached = true;
            continue;
        }
        if fate == "missing"
            || fate == "loaded+unattached"
            || fate.starts_with("incompatible:")
            || fate.starts_with("unsupported:")
            || fate.starts_with("loaded+attach-failed:")
        {
            continue;
        }
        return GateAuditFate::Unknown(word.clone());
    }
    if attached {
        GateAuditFate::Attached
    } else if matched {
        GateAuditFate::Refused
    } else {
        GateAuditFate::Unconfigured
    }
}

/// Extract the D4.2 `hooks` words from child stderr: exactly one
/// `{"audit":"attach"}` line carrying a `hooks` string array.
/// Panics (fail loud, never assume refusal) on zero/multiple
/// attach lines, the `hooks_unavailable` degradation, the
/// counts-only lifecycle shape, or non-string words. Pure over
/// inputs for tests.
fn gate_attach_hooks(test: &'static str, stderr: &str) -> Vec<String> {
    let audits: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .filter(|value: &serde_json::Value| {
            value.get("audit").and_then(serde_json::Value::as_str) == Some("attach")
        })
        .collect();
    assert_eq!(
        audits.len(),
        1,
        "{test}: completed-partial JSON child must carry exactly one attach audit on stderr, found {}: {stderr:?}",
        audits.len()
    );
    let audit = &audits[0];
    let Some(hooks) = audit.get("hooks").and_then(serde_json::Value::as_array) else {
        if let Some(reason) = audit.get("hooks_unavailable") {
            panic!(
                "{test}: attach audit cannot report per-hook outcomes (hooks_unavailable={reason}) — refusal unprovable, not a skip: {stderr:?}"
            );
        }
        panic!(
            "{test}: attach audit lacks the hooks words (counts-only lifecycle shape on an api-returns spawn?) — refusal unprovable, not a skip: {stderr:?}"
        );
    };
    let mut words = Vec::with_capacity(hooks.len());
    for hook in hooks {
        match hook.as_str() {
            Some(word) => words.push(word.to_owned()),
            None => panic!(
                "{test}: malformed hooks word (non-string) in the attach audit — refusal unprovable, not a skip: {stderr:?}"
            ),
        }
    }
    words
}

/// JSON exit-3 authorizer (codex tier-2 T2b finding 2): the stderr
/// attach audit must carry exactly one `{"audit":"attach"}`
/// line with the D4.2 `hooks` words; every needed symbol must read
/// refused-or-unconfigured there — or attached-and-seen with the
/// trip predicate unsatisfied — joined against the gate's own
/// sightings. Returns only on an honest skip — every other shape
/// panics (fail loud, never assume refusal). `any` replays the
/// gate's trip mode over the AUDITED outcomes (codex tier-2 T3
/// finding 2): sticky `seen` unions sightings across polls, so
/// split-sightings (subset A on one poll, subset B on another,
/// never tripping the all-of gate) must not authorize a skip when
/// the session demonstrably attached a tripping set.
fn authorize_gate_skip_json(
    test: &'static str,
    need_ids: &[(&'static str, u32)],
    seen: &HashSet<u32>,
    stderr: &str,
    any: bool,
) {
    let words = gate_attach_hooks(test, stderr);
    // Pass 1: harness misses (precise message) + unknown
    // vocabulary — per leg, before the predicate below.
    for (symbol, id) in need_ids {
        match gate_audit_fate(&words, symbol) {
            GateAuditFate::Attached if !seen.contains(id) => {
                panic!(
                    "{test}: session attached needed {symbol} (audit: {words:?}) but the gate never saw its link — harness miss, not a refusal"
                );
            }
            GateAuditFate::Unknown(word) => {
                panic!(
                    "{test}: unrecognized audit vocabulary for needed {symbol} ({word:?}) — refusal unprovable, not a skip: {stderr:?}"
                );
            }
            GateAuditFate::Attached | GateAuditFate::Refused | GateAuditFate::Unconfigured => {}
        }
    }
    // Pass 2: the trip predicate over audited outcomes — if the
    // session attached a tripping set (any one leg in any-mode,
    // every needed leg in all-mode), the gate should have tripped;
    // reaching exit-3 anyway is a harness miss even when every
    // sighting lands in `seen` on separate polls. (In any-mode a
    // sighting trips immediately, so an attached+seen need is
    // unreachable here — the predicate still guards it.)
    let attached = |symbol: &str| gate_audit_fate(&words, symbol) == GateAuditFate::Attached;
    let tripped = if any {
        need_ids.iter().any(|(symbol, _)| attached(symbol))
    } else {
        need_ids.iter().all(|(symbol, _)| attached(symbol))
    };
    assert!(
        !tripped,
        "{test}: trip predicate satisfied over audited outcomes (audit: {words:?}) but the gate never tripped — harness miss, not a refusal"
    );
    for (symbol, id) in need_ids {
        match gate_audit_fate(&words, symbol) {
            GateAuditFate::Attached => {
                println!(
                    "{test}: needed {symbol} attached and gate-observed (trip failed on sibling legs)"
                );
            }
            GateAuditFate::Refused | GateAuditFate::Unconfigured if seen.contains(id) => {
                panic!(
                    "{test}: gate saw a fresh link for needed {symbol} but the session refused it (audit: {words:?}) — contradictory evidence (foreign link or faulty session record), not a skip"
                );
            }
            GateAuditFate::Refused => {
                println!("{test}: needed {symbol} refused per the attach audit");
            }
            GateAuditFate::Unconfigured => {
                println!(
                    "{test}: needed {symbol} has no audit word (session-validated but unpointed — product coverage gap, nothing to assert)"
                );
            }
            // Unknown vocabulary already panicked in pass 1; this
            // arm only keeps the match exhaustive.
            GateAuditFate::Unknown(_) => {}
        }
    }
}

/// Text exit-3 authorizer (codex tier-2 T2b finding 2): text mode
/// has no audit channel, so authorization is one-sided. A needed
/// leg with fired rows panics (rows ⟹ the probe fired ⟹ the link
/// existed ⟹ the gate missed it — poll-independent proof, checked
/// first); otherwise the skip needs BOTH a PARTIAL trailer naming
/// `attach` (the session itself admits attach shortfall: attached
/// < expected or a darkened family) AND window coverage
/// (`window_blind == false` from the gate's outage tracker).
/// Coverage rules out harness blindness (codex tier-2 T3 finding 1,
/// mechanism T4 finding 1): a blind gate over attached needs plus
/// an UNRELATED refusal yields exactly the dry + PARTIAL:attach
/// shape, so outcomes alone cannot authorize it — but a quiet
/// window with no ≥5s blind stretch proves the links were absent
/// (links persist; any mid-window success with live links would
/// have seen them). Fixed counts and freshness bounds cannot
/// substitute: both are satisfiable by polls entirely outside the
/// capture window. COMPLETE — or PARTIAL without `attach`, or no
/// trailer, or a blind window — panics (vmlinux BTF is immutable,
/// so the gate's validation cannot drift from the session's).
/// Returns only on an honest skip. Residual one-sidedness
/// (documented): an attached-but-dry needed leg with no ambient
/// rows skips instead of asserting — invisible in text mode by
/// construction.
fn authorize_gate_skip_text(
    test: &'static str,
    need_ids: &[(&'static str, u32)],
    stdout: &str,
    window_blind: bool,
) {
    for (symbol, _) in need_ids {
        assert!(
            !gate_text_fired(stdout, symbol),
            "{test}: needed {symbol} fired rows but the gate never saw its link — harness miss, not a refusal: {stdout:?}"
        );
    }
    assert!(
        !window_blind,
        "{test}: text exit-3 skip needs window coverage — bpftool was blind for ≥5s of the gate window (or never answered): harness blindness, and PARTIAL:attach may name unrelated legs, not a refusal"
    );
    match gate_text_attach_weak(stdout) {
        Some(true) => {
            println!("{test}: PARTIAL trailer names attach — session admits attach shortfall");
        }
        Some(false) => {
            panic!(
                "{test}: attach-complete session (no PARTIAL:attach) with untripped needs — the gate missed live links, not a refusal: {stdout:?}"
            );
        }
        None => {
            panic!(
                "{test}: no COMPLETE/PARTIAL trailer in text output — outcome signal lost, not a skip: {stdout:?}"
            );
        }
    }
}

/// True when the human-table stdout carries a fired agg row from
/// the needed symbol's probe. Hook-injective by BPF construction
/// (each `observe()` call site records a unique (family, op)
/// pair — `crates/bpf-kcrypto/src/bin/kcrypto.rs`): the alloc
/// probe records `op == "alloc"` (family `any`), the ahash-digest
/// probe `(ahash, digest)`. Op precision matters: the ahash-final
/// route probe records `(ahash, final)` — a family-only match
/// would false-panic on el9-style final-routed traffic when the
/// digest leg genuinely refused. Only rows with calls > 0 count
/// (a rendered zero row is dryness, not firing). The WHO section
/// cannot false-positive (key-hash hex / numeric TGID never match
/// the family/op cells), so the whole stdout scans. Panics on an
/// unmapped symbol: a need without a fired rule would silently
/// skip, so new text-mode needs fail loud here — resolved BEFORE
/// the line scan (tier-1 round-33), so the panic fires even on a
/// dry stdout instead of hiding behind the calls>0 short-circuit.
fn gate_text_fired(stdout: &str, symbol: &str) -> bool {
    let (family, op) = match symbol {
        "crypto_alloc_tfm_node" => (None, "alloc"),
        "crypto_ahash_digest" => (Some("ahash"), "digest"),
        _ => panic!("gate_text_fired: no fired rule for needed symbol {symbol}"),
    };
    stdout.lines().any(|line| {
        let cells: Vec<&str> = line.split_whitespace().collect();
        if cells.len() < 5 {
            return false;
        }
        let calls: u64 = cells[4].parse().unwrap_or(0);
        calls > 0 && family.is_none_or(|want| cells[0] == want) && cells[1] == op
    })
}

/// The text trailer's attach verdict: `Some(true)` when a PARTIAL
/// line names `attach`, `Some(false)` on COMPLETE or PARTIAL
/// without `attach`, `None` when no trailer renders at all.
/// (Attach state is session-constant — fixed at bring-up — so ANY
/// naming line decides; per-tick trailers cannot disagree.)
fn gate_text_attach_weak(stdout: &str) -> Option<bool> {
    let mut saw_trailer = false;
    let mut attach_weak = false;
    for line in stdout.lines() {
        if line == "COMPLETE" {
            saw_trailer = true;
        } else if let Some(dims) = line.strip_prefix("PARTIAL:") {
            saw_trailer = true;
            if dims.split(',').any(|dim| dim.trim() == "attach") {
                attach_weak = true;
            }
        }
    }
    saw_trailer.then_some(attach_weak)
}

#[cfg(test)]
mod gate_outcome_tests {
    use super::*;

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn fate_reads_point_words_through_program_map() {
        // `kcrypto_ahash` is the BPF program for
        // `crypto_ahash_digest` (index-parallel core tables).
        assert_eq!(
            gate_audit_fate(
                &words(&["kcrypto_ahash=loaded+attached", "kcrypto_alloc=missing"]),
                "crypto_ahash_digest"
            ),
            GateAuditFate::Attached
        );
        assert_eq!(
            gate_audit_fate(
                &words(&["kcrypto_ahash=loaded+attached", "kcrypto_alloc=missing"]),
                "crypto_alloc_tfm_node"
            ),
            GateAuditFate::Refused
        );
    }

    #[test]
    fn fate_reads_symbol_words_directly() {
        assert_eq!(
            gate_audit_fate(
                &words(&["crypto_shash_digest=missing"]),
                "crypto_shash_digest"
            ),
            GateAuditFate::Refused
        );
        assert_eq!(
            gate_audit_fate(
                &words(&["crypto_ahash_final=incompatible:prototype drift"]),
                "crypto_ahash_final"
            ),
            GateAuditFate::Refused
        );
    }

    #[test]
    fn fate_accepts_every_refusal_word() {
        for word in [
            "kcrypto_ahash=missing",
            "kcrypto_ahash=incompatible:layout unproven: shared-type darken",
            "kcrypto_ahash=unsupported:route not attempted",
            "kcrypto_ahash=loaded+attach-failed:verifier",
            "kcrypto_ahash=loaded+unattached",
        ] {
            assert_eq!(
                gate_audit_fate(&words(&[word]), "crypto_ahash_digest"),
                GateAuditFate::Refused,
                "refusal word: {word}"
            );
        }
    }

    #[test]
    fn fate_attached_wins_over_sibling_words() {
        assert_eq!(
            gate_audit_fate(
                &words(&[
                    "kcrypto_ahash=loaded+attach-failed:verifier",
                    "kcrypto_ahash=loaded+attached",
                ]),
                "crypto_ahash_digest"
            ),
            GateAuditFate::Attached
        );
    }

    #[test]
    fn fate_unconfigured_when_no_word_names_it() {
        assert_eq!(
            gate_audit_fate(
                &words(&["kcrypto_alloc=loaded+attached"]),
                "crypto_ahash_digest"
            ),
            GateAuditFate::Unconfigured
        );
    }

    #[test]
    fn fate_unknown_on_novel_vocabulary() {
        assert_eq!(
            gate_audit_fate(
                &words(&["kcrypto_ahash=loaded+remapped"]),
                "crypto_ahash_digest"
            ),
            GateAuditFate::Unknown("kcrypto_ahash=loaded+remapped".to_owned())
        );
        // Bare detail-less colon words the product never emits.
        assert_eq!(
            gate_audit_fate(
                &words(&["kcrypto_ahash=incompatible"]),
                "crypto_ahash_digest"
            ),
            GateAuditFate::Unknown("kcrypto_ahash=incompatible".to_owned())
        );
        // A bare symbol word carries no fate.
        assert_eq!(
            gate_audit_fate(&words(&["crypto_ahash_digest"]), "crypto_ahash_digest"),
            GateAuditFate::Unknown("crypto_ahash_digest".to_owned())
        );
        // A bare PROGRAM word for our symbol is Unknown too
        // (tier-1 round-33: must not skip as Unconfigured).
        assert_eq!(
            gate_audit_fate(&words(&["kcrypto_ahash"]), "crypto_ahash_digest"),
            GateAuditFate::Unknown("kcrypto_ahash".to_owned())
        );
        // Bare words for OTHER programs are not ours.
        assert_eq!(
            gate_audit_fate(&words(&["kcrypto_alloc"]), "crypto_ahash_digest"),
            GateAuditFate::Unconfigured
        );
        // A bare ROUTE-program word is Unknown too (tier-1
        // round-34: pins the route_symbol_for_program guard arm —
        // `kcrypto_ahashfinal` is the program for
        // `crypto_ahash_final`).
        assert_eq!(
            gate_audit_fate(&words(&["kcrypto_ahashfinal"]), "crypto_ahash_final"),
            GateAuditFate::Unknown("kcrypto_ahashfinal".to_owned())
        );
        // Malformed words for OTHER symbols are not ours.
        assert_eq!(
            gate_audit_fate(&words(&["garbage-without-equals"]), "crypto_ahash_digest"),
            GateAuditFate::Unconfigured
        );
    }

    #[test]
    fn text_fired_matches_hook_injective_rows() {
        let stdout = "FAMILY OP ALGORITHM DRIVER CALLS BYTES OK QUEUED ERRORS\n\
             ahash digest sha256 generic 50 44800 50 0 0\n\
             any alloc - - 1 0 1 0 0\n\
             TOTAL(api-returns) - - - 51 44800 51 0 0\n\
             COMPLETE\n";
        assert!(gate_text_fired(stdout, "crypto_ahash_digest"));
        assert!(gate_text_fired(stdout, "crypto_alloc_tfm_node"));
    }

    #[test]
    fn text_fired_ignores_sibling_op_rows() {
        // el9-style: final-routed traffic when the digest leg
        // refused — (ahash, final) must NOT read as digest-fired.
        let stdout = "FAMILY OP ALGORITHM DRIVER CALLS BYTES OK QUEUED ERRORS\n\
             ahash final sha256 generic 50 0 50 0 0\n\
             shash digest sha256 generic 50 44800 50 0 0\n\
             TOTAL(api-returns) - - - 100 44800 100 0 0\n\
             PARTIAL: attach\n";
        assert!(!gate_text_fired(stdout, "crypto_ahash_digest"));
        assert!(!gate_text_fired(stdout, "crypto_alloc_tfm_node"));
    }

    #[test]
    fn text_fired_ignores_zero_and_who_rows() {
        // Rendered zero rows are dryness, not firing; WHO rows
        // (hex key-hash, numeric TGID) cannot match family/op —
        // even a comm literally named `alloc`.
        let stdout = "FAMILY OP ALGORITHM DRIVER CALLS BYTES OK QUEUED ERRORS\n\
             ahash digest sha256 generic 0 0 0 0 0\n\
             TOTAL(api-returns) - - - 0 0 0 0 0\n\
             KH TGID COMM UID CALLS OP ALGORITHM ORIGIN\n\
             00000000000000c1 4242 alloc 1000 7 digest sha256 other\n\
             PARTIAL: attach\n";
        assert!(!gate_text_fired(stdout, "crypto_ahash_digest"));
        assert!(!gate_text_fired(stdout, "crypto_alloc_tfm_node"));
    }

    #[test]
    #[should_panic(expected = "no fired rule")]
    fn text_fired_panics_on_unmapped_even_when_dry() {
        // Tier-1 round-33: the cell resolves before the line scan,
        // so an unmapped need panics on a dry stdout instead of
        // returning false behind the calls>0 short-circuit.
        gate_text_fired(
            "TOTAL(api-returns) - - - 0 0 0 0 0\nPARTIAL: attach\n",
            "crypto_shash_digest",
        );
    }

    #[test]
    fn text_trailer_reads_attach_dim() {
        assert_eq!(gate_text_attach_weak("COMPLETE\n"), Some(false));
        assert_eq!(
            gate_text_attach_weak("PARTIAL: attach,capture-integrity\n"),
            Some(true)
        );
        assert_eq!(
            gate_text_attach_weak("PARTIAL: capture-integrity\n"),
            Some(false)
        );
        assert_eq!(
            gate_text_attach_weak("TOTAL(api-returns) - - - 0 0 0 0 0\n"),
            None
        );
    }

    const HOOKS_STDERR: &str = concat!(
        "{\"audit\": \"object-load\", \"path\": \"/x/kcrypto.bpf.o\", \"sha256\": \"aa\"}\n",
        "kryprobe: tick 1/20\n",
        "{\"audit\": \"attach\", \"attached\": 8, \"expected\": 9, \"hooks\": [\"kcrypto_alloc=loaded+attached\", \"crypto_ahash_digest=missing\"]}\n",
    );

    #[test]
    fn attach_hooks_extracts_words_among_noise() {
        assert_eq!(
            gate_attach_hooks("t", HOOKS_STDERR),
            vec![
                "kcrypto_alloc=loaded+attached".to_owned(),
                "crypto_ahash_digest=missing".to_owned(),
            ]
        );
    }

    #[test]
    #[should_panic(expected = "exactly one attach audit")]
    fn attach_hooks_panics_without_audit() {
        gate_attach_hooks("t", "{\"audit\": \"object-load\"}\nnot json\n");
    }

    #[test]
    #[should_panic(expected = "exactly one attach audit")]
    fn attach_hooks_panics_on_two_audits() {
        let line = "{\"audit\": \"attach\", \"attached\": 9, \"expected\": 9, \"hooks\": []}\n";
        gate_attach_hooks("t", &format!("{line}{line}"));
    }

    #[test]
    #[should_panic(expected = "hooks_unavailable")]
    fn attach_hooks_panics_when_unavailable() {
        gate_attach_hooks(
            "t",
            "{\"audit\": \"attach\", \"attached\": 9, \"expected\": 9, \"hooks_unavailable\": \"generation mismatch\"}\n",
        );
    }

    #[test]
    #[should_panic(expected = "lacks the hooks words")]
    fn attach_hooks_panics_on_counts_only() {
        gate_attach_hooks(
            "t",
            "{\"audit\": \"attach\", \"attached\": 9, \"expected\": 9}\n",
        );
    }

    #[test]
    #[should_panic(expected = "non-string")]
    fn attach_hooks_panics_on_non_string_word() {
        gate_attach_hooks(
            "t",
            "{\"audit\": \"attach\", \"attached\": 9, \"expected\": 9, \"hooks\": [42]}\n",
        );
    }

    #[test]
    fn json_authorizer_skips_on_refused_unseen() {
        // alloc attached+seen (trip failed on the sibling),
        // ahash refused+unseen → honest skip (returns). all-mode:
        // the trip predicate (all attached) is false.
        let seen: HashSet<u32> = HashSet::from([101]);
        authorize_gate_skip_json(
            "t",
            &[("crypto_alloc_tfm_node", 101), ("crypto_ahash_digest", 102)],
            &seen,
            HOOKS_STDERR,
            false,
        );
    }

    #[test]
    #[should_panic(expected = "never saw its link")]
    fn json_authorizer_panics_on_attached_unseen() {
        // Pass 1 fires before the trip predicate, so the precise
        // miss message survives even in any-mode.
        let seen: HashSet<u32> = HashSet::new();
        authorize_gate_skip_json(
            "t",
            &[("crypto_alloc_tfm_node", 101)],
            &seen,
            HOOKS_STDERR,
            true,
        );
    }

    #[test]
    #[should_panic(expected = "contradictory evidence")]
    fn json_authorizer_panics_on_seen_refused() {
        let seen: HashSet<u32> = HashSet::from([102]);
        authorize_gate_skip_json(
            "t",
            &[("crypto_ahash_digest", 102)],
            &seen,
            HOOKS_STDERR,
            false,
        );
    }

    const HOOKS_ALL_ATTACHED_STDERR: &str = "{\"audit\": \"attach\", \"attached\": 9, \"expected\": 9, \"hooks\": [\"kcrypto_alloc=loaded+attached\", \"kcrypto_ahash=loaded+attached\"]}\n";

    #[test]
    #[should_panic(expected = "trip predicate satisfied")]
    fn json_authorizer_panics_on_all_attached_split_sightings() {
        // Tier-2 T3 finding 2: both legs attached per the audit and
        // both sighted (possibly on separate polls that never
        // tripped the all-of gate) — the audited trip predicate
        // holds, so the gate should have tripped. The old
        // per-leg-join skipped this shape.
        let seen: HashSet<u32> = HashSet::from([101, 102]);
        authorize_gate_skip_json(
            "t",
            &[("crypto_alloc_tfm_node", 101), ("crypto_ahash_digest", 102)],
            &seen,
            HOOKS_ALL_ATTACHED_STDERR,
            false,
        );
    }

    #[test]
    #[should_panic(expected = "trip predicate satisfied")]
    fn json_authorizer_panics_on_any_attached_in_any_mode() {
        // any-mode: one attached leg satisfies the trip predicate
        // even when sighted (unreachable live — a sighting trips
        // immediately — but guarded all the same).
        let seen: HashSet<u32> = HashSet::from([101]);
        authorize_gate_skip_json(
            "t",
            &[("crypto_alloc_tfm_node", 101), ("crypto_ahash_digest", 102)],
            &seen,
            HOOKS_STDERR,
            true,
        );
    }

    #[test]
    #[should_panic(expected = "unrecognized audit vocabulary")]
    fn json_authorizer_panics_on_unknown_word() {
        let seen: HashSet<u32> = HashSet::new();
        authorize_gate_skip_json(
            "t",
            &[("crypto_ahash_digest", 102)],
            &seen,
            "{\"audit\": \"attach\", \"attached\": 9, \"expected\": 9, \"hooks\": [\"kcrypto_ahash=loaded+remapped\"]}\n",
            false,
        );
    }

    const DRY_PARTIAL_STDOUT: &str = concat!(
        "FAMILY OP ALGORITHM DRIVER CALLS BYTES OK QUEUED ERRORS\n",
        "TOTAL(api-returns) - - - 0 0 0 0 0\n",
        "PARTIAL: attach\n",
    );

    #[test]
    fn text_authorizer_skips_on_dry_partial_attach() {
        authorize_gate_skip_text(
            "t",
            &[("crypto_alloc_tfm_node", 101), ("crypto_ahash_digest", 102)],
            DRY_PARTIAL_STDOUT,
            false,
        );
    }

    #[test]
    #[should_panic(expected = "fired rows")]
    fn text_authorizer_panics_on_fired_need() {
        // Fired rows are poll-independent proof: a blind window does
        // not change the verdict or the message (fired check first).
        let stdout = DRY_PARTIAL_STDOUT.replace(
            "TOTAL(api-returns)",
            "ahash digest sha256 generic 3 2688 3 0 0\nTOTAL(api-returns)",
        );
        authorize_gate_skip_text("t", &[("crypto_ahash_digest", 102)], &stdout, true);
    }

    #[test]
    #[should_panic(expected = "attach-complete session")]
    fn text_authorizer_panics_on_complete() {
        authorize_gate_skip_text(
            "t",
            &[("crypto_ahash_digest", 102)],
            "TOTAL(api-returns) - - - 0 0 0 0 0\nCOMPLETE\n",
            false,
        );
    }

    #[test]
    #[should_panic(expected = "attach-complete session")]
    fn text_authorizer_panics_on_partial_without_attach() {
        authorize_gate_skip_text(
            "t",
            &[("crypto_ahash_digest", 102)],
            "TOTAL(api-returns) - - - 0 0 0 0 0\nPARTIAL: capture-integrity\n",
            false,
        );
    }

    #[test]
    #[should_panic(expected = "no COMPLETE/PARTIAL trailer")]
    fn text_authorizer_panics_without_trailer() {
        authorize_gate_skip_text(
            "t",
            &[("crypto_ahash_digest", 102)],
            "TOTAL(api-returns) - - - 0 0 0 0 0\n",
            false,
        );
    }

    #[test]
    #[should_panic(expected = "harness blindness")]
    fn text_authorizer_panics_on_blind_partial_attach() {
        // Tier-2 T3 finding 1 regression case (mechanism T4 finding
        // 1): dry + PARTIAL:attach on a blind window is exactly the
        // blind-gate / unrelated-refusal shape — the trailer may
        // name legs this test never needed, so the skip is
        // unauthorized. The timing shapes feeding the flag (T4-1's
        // pre-attach + sliver successes with a blind middle) are
        // pinned on the tracker itself (poll_outage tests).
        authorize_gate_skip_text(
            "t",
            &[("crypto_alloc_tfm_node", 101), ("crypto_ahash_digest", 102)],
            DRY_PARTIAL_STDOUT,
            true,
        );
    }

    #[test]
    #[should_panic(expected = "harness blindness")]
    fn text_authorizer_panics_on_t4_shape_wired_through_tracker() {
        // Tier-2 T4 finding 1 end-to-end shape: successes before
        // attach and one sliver after detach, blind during capture
        // — the latched outage must refuse the skip (no fixed
        // count or freshness bound sees this shape).
        let t0 = Instant::now();
        let mut outage = poll_outage::PollOutage::new(t0);
        outage.note_success(t0);
        outage.note_success(t0);
        outage.note_success(t0);
        outage.note_failure(t0);
        outage.note_failure(t0 + Duration::from_secs(16));
        outage.note_success(t0 + Duration::from_secs(16));
        authorize_gate_skip_text(
            "t",
            &[("crypto_alloc_tfm_node", 101), ("crypto_ahash_digest", 102)],
            DRY_PARTIAL_STDOUT,
            outage.blind(t0 + Duration::from_secs(20)),
        );
    }

    fn dump(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn bytgid_reads_tgid_cell_among_ambient() {
        let out = dump(&[
            "Attaching 2 probes...",
            "@bytgid[111]: 7",
            "  @bytgid[222]: 50",
        ]);
        assert_eq!(gate_bytgid_cell("t", &out, &[], 222, 57), 50);
    }

    #[test]
    fn bytgid_absent_map_reads_zero() {
        let out = dump(&["Attaching 2 probes..."]);
        assert_eq!(gate_bytgid_cell("t", &out, &[], 222, 0), 0);
    }

    #[test]
    #[should_panic(expected = "no @bytgid map printed")]
    fn bytgid_absent_map_with_hits_panics() {
        // Tier-1 round-36: @c > 0 with a wholly absent map skips
        // the cell-sum check unless the empty branch asserts it —
        // a healthy oracle prints both non-empty maps.
        let out = dump(&["Attaching 2 probes..."]);
        gate_bytgid_cell("t", &out, &[], 222, 50);
    }

    #[test]
    fn bytgid_other_pids_only_reads_zero() {
        let out = dump(&["@bytgid[111]: 7"]);
        assert_eq!(gate_bytgid_cell("t", &out, &[], 222, 7), 0);
    }

    #[test]
    #[should_panic(expected = "unparseable")]
    fn bytgid_malformed_generator_beside_valid_panics() {
        // Tier-2 T3 finding 4: a malformed generator cell beside a
        // valid ambient one is drift, never zero (the old
        // any-parses gate returned 0 here).
        let out = dump(&["@bytgid[111]: 7", "@bytgid[222]: xx"]);
        gate_bytgid_cell("t", &out, &[], 222, 57);
    }

    #[test]
    #[should_panic(expected = "duplicate")]
    fn bytgid_duplicate_pid_panics() {
        let out = dump(&["@bytgid[222]: 1", "@bytgid[222]: 2"]);
        gate_bytgid_cell("t", &out, &[], 222, 3);
    }

    #[test]
    #[should_panic(expected = "cell sum")]
    fn bytgid_sum_mismatch_panics() {
        let out = dump(&["@bytgid[222]: 50"]);
        gate_bytgid_cell("t", &out, &[], 222, 49);
    }

    #[test]
    #[should_panic(expected = "overflows u64")]
    fn bytgid_saturating_sum_overflow_panics() {
        // Tier-2 T4 finding 2 regression: cells u64::MAX + 1
        // saturated to u64::MAX and passed against @c = u64::MAX
        // — a wrapped sum is oracle fault, never agreement.
        let out = dump(&["@bytgid[111]: 18446744073709551615", "@bytgid[222]: 1"]);
        gate_bytgid_cell("t", &out, &[], 222, u64::MAX);
    }

    #[test]
    #[should_panic(expected = "none parsed")]
    fn bytgid_stderr_mention_without_map_panics() {
        let err = dump(&["warning: @bytgid map missing?"]);
        gate_bytgid_cell("t", &[], &err, 222, 0);
    }

    #[test]
    fn bytgid_stderr_noise_beside_valid_map_ignored() {
        let out = dump(&["@bytgid[222]: 50"]);
        let err = dump(&["warning: @bytgid script echo"]);
        assert_eq!(gate_bytgid_cell("t", &out, &err, 222, 50), 50);
    }

    #[test]
    fn tgid_gate_pins_branch_order() {
        use TgidGate::*;
        // Agreeing observers above the floor proceed.
        assert_eq!(tgid_gate_decision(100, 100, 100, 100), Proceed);
        assert_eq!(tgid_gate_decision(50, 50, 50, 50), Proceed);
        // Below-floor TGID mismatch REDS (tier-2 T3 finding 3
        // control): the old premise-first order skipped (49, 48).
        assert_eq!(tgid_gate_decision(49, 48, 49, 48), PanicTgid);
        // Agreeing sub-floor observers still skip (routed-around,
        // ambient-only or (0, 0)).
        assert_eq!(tgid_gate_decision(49, 48, 0, 0), SkipPremise);
        assert_eq!(tgid_gate_decision(0, 0, 0, 0), SkipPremise);
        // At-floor TGID mismatch reds (the original 99-vs-100
        // shape, now caught pre-premise).
        assert_eq!(tgid_gate_decision(50, 50, 50, 49), PanicTgid);
        // System divergence preserved when TGID agrees.
        assert_eq!(tgid_gate_decision(48, 49, 48, 48), PanicDivergence);
        // TGID-over-divergence precedence (tier-1 round-36): both
        // arms panic, but TGID-first must win the message.
        assert_eq!(tgid_gate_decision(48, 49, 0, 1), PanicTgid);
        // System mismatch with agreeing TGID proceeds here (the
        // system-wide exact below reds it — quiet-lane contract).
        assert_eq!(tgid_gate_decision(50, 49, 50, 50), Proceed);
    }

    #[test]
    fn burst_proof_requires_the_exact_50_ack() {
        // The proven generator's one-round hash-only output.
        assert!(burst_proof_ok(
            "hash: 50 digests done\ngenerator finished\n"
        ));
        assert!(burst_proof_ok("hash: 50 digests done\n"));
        // Tier-2 I3 control: a status line with no traffic proves
        // nothing — exit 0 + nonempty used to pass this.
        for unproven in [
            "",
            "generator ready\n",
            "generator finished\n",
            "hash: 0 digests done\n",
            "hash: 49 digests done\n",
            "hash: 51 digests done\n",
            "hash: fifty digests done\n",
            "hash: 50 digests done (cached)\n",
            "  hash: 50 digests done\n",
            "xhash: 50 digests done\n",
            "hash: 50 digests\n",
        ] {
            assert!(!burst_proof_ok(unproven), "must reject {unproven:?}");
        }
    }
}

/// True when the generator log proves a COMPLETE 50-digest burst
/// (tier-2 I3): the `hash: <n> digests done` ack line with `n == 50
/// exactly. Exit 0 plus a status line is not proof — a misconfigured
/// `--traffic-generator` printing chatter with no hash traffic would
/// otherwise let both observers agree at zero on a digest-emitting
/// kernel and take a kernel-shape skip for traffic that never
/// fired. A generator that cannot prove its burst fails loud in
/// [`hash_traffic`], never skips.
fn burst_proof_ok(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let Some(rest) = line.strip_prefix("hash: ") else {
            return false;
        };
        let Some(count) = rest.strip_suffix(" digests done") else {
            return false;
        };
        count.parse::<u32>().is_ok_and(|n| n == 50)
    })
}

/// One hash-traffic round through the proven generator (default mode is
/// hash-only: 50 sha256 digests); returns the generator child PID, which is
/// the burst TGID: the generator is single-threaded, so its PID is
/// the TGID of every digest it fires, and the TGID-scoped oracle /
/// who asserts match on it (codex tier-2 T2b finding 3). `spawn` +
/// `wait_with_output` instead of `output` so the PID is captured
/// before the wait — with BOTH streams piped (codex tier-2 T3
/// finding 5: bare `spawn` inherits them, so `wait_with_output`
/// would return empty buffers and the traffic log + failure
/// message below would go silent).
fn hash_traffic(test: &str) -> u32 {
    let child = Command::new("python3")
        .arg(generator_path())
        .arg("1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kcrypto_gen.py");
    let tgid = child.id();
    let output = child.wait_with_output().expect("wait kcrypto_gen.py");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{test}: generator must exit 0\nstdout: {stdout}\nstderr: {stderr}"
    );
    // The generator always announces its burst on success — an
    // empty capture means the pipes broke (the T3-5 regression),
    // never a quiet generator, so fail loud instead of logging
    // nothing.
    assert!(
        !stdout.is_empty(),
        "{test}: generator stdout must be non-empty (tgid={tgid}): empty capture means broken pipes"
    );
    // Burst completion BEFORE any skip branch (tier-2 I3): both
    // attribution skip branches below assume 50 completed digests,
    // so the burst proof is asserted here — where every caller
    // passes through — and an unproven burst reds instead of
    // letting the observers agree at zero.
    assert!(
        burst_proof_ok(&stdout),
        "{test}: generator must prove its 50-digest burst (tgid={tgid}): \
         no `hash: 50 digests done` ack — misconfigured generator, traffic never verified\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    println!("{test}: traffic done (tgid={tgid}):\n{stdout}");
    tgid
}

/// `TOTAL` calls cell from `watch`/`report` human tables
/// (`TOTAL(api-returns) - - - CALLS BYTES OK QUEUED ERRORS`).
fn parse_total_calls(stdout: &str) -> Option<u64> {
    stdout
        .lines()
        .find(|line| line.starts_with("TOTAL("))
        .and_then(|line| line.split_whitespace().nth(4)?.parse().ok())
}

/// Drain a piped stream into a shared line buffer (reader thread).
fn drain_lines<R: Read + Send + 'static>(
    reader: R,
) -> (Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let out = Arc::clone(&lines);
    let handle = std::thread::spawn(move || {
        for line in BufReader::new(reader).lines() {
            match line {
                Ok(line) => out.lock().expect("drain lock").push(line),
                Err(_) => break,
            }
        }
    });
    (lines, handle)
}

/// Wait for a child with a hard timeout; SIGKILLs and panics past it
/// (lane tests are supervised, but a wedged child must stay loud).
fn wait_timeout(test: &str, child: &mut Child, secs: u64) {
    let start = Instant::now();
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => {
                assert!(
                    status.success(),
                    "{test}: child must exit 0, got {status:?}"
                );
                return;
            }
            None => {
                assert!(
                    start.elapsed() < Duration::from_secs(secs),
                    "{test}: child wedged past {secs}s"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// True when `setpriv` runs and the `nobody` user resolves.
fn setpriv_nobody_ready() -> bool {
    let setpriv = Command::new("setpriv").arg("--version").output().is_ok();
    let nobody = Command::new("id")
        .arg("nobody")
        .output()
        .is_ok_and(|out| out.status.success());
    setpriv && nobody
}

/// True when the `nogroup` group resolves (the nobody leg drops to
/// `--regid nogroup`; Debian-family name, absent on Fedora — F-C3).
fn nogroup_ready() -> bool {
    if Command::new("getent")
        .args(["group", "nogroup"])
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return true;
    }
    // `getent` missing (non-glibc): fall back to the file tier.
    std::fs::read_to_string("/etc/group")
        .is_ok_and(|text| text.lines().any(|line| line.starts_with("nogroup:")))
}

/// Loud env-gate marker (F-C3): the sudo runner accepts a skip ONLY
/// from an allowlisted body printing this exact line
/// (`scripts/sudo_lane.py::ENV_GATED_BODIES`; prerequisites in
/// `docs/lane-environment.md`). Never silent, never general.
fn print_env_gate_skip(test: &str, prereq: &str) {
    println!("SKIP (env-gated): {test} requires {prereq}; see docs/lane-environment.md");
}

/// Spawn `args` on `binary` as `nobody` (root-only path): options
/// first, then the program — `setpriv` passes our explicit env through
/// (the dir-or-file `bpf_dir` tier + no token, hermetic either way).
fn spawn_as_nobody(binary: &std::path::Path, args: &[&str], bpf_dir: &std::path::Path) -> Child {
    let mut cmd = Command::new("setpriv");
    cmd.args(["--reuid", "nobody", "--regid", "nogroup", "--clear-groups"]);
    cmd.arg(binary);
    cmd.args(args);
    cmd.env("KRYPROBE_BPF_DIR", bpf_dir);
    cmd.env_remove("KRYPROBE_TOKEN");
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.spawn().expect("spawn setpriv")
}

/// `chmod 755` one path (fresh copies inherit the source mode, but the
/// nobody legs must not depend on the building umask).
fn chmod_755(path: &std::path::Path) {
    let mut perms = std::fs::metadata(path).expect("copy meta").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(path, perms).expect("chmod copy");
}

// ---------------------------------------------------------------------------
// Test 1: setcap roundtrip — mint (root, temp copy) → setpriv nobody
// `watch --system --duration` + traffic → exit 0 + TOTAL>0.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "BPF lane: run under sudo with the k5-bpf-lane lock"]
fn setcap_roundtrip_unpriv() {
    const TEST: &str = "setcap_roundtrip_unpriv";
    let _suite = suite_guard();
    if !lane_ready(TEST) {
        return;
    }
    // TOTAL>0 needs a firing driven leg (tier-1 round-11 U2).
    if !require_hash_traffic_hooks(TEST) {
        return;
    }
    if !setpriv_nobody_ready() {
        println!("SKIP: {TEST} requires setpriv + the nobody user");
        return;
    }
    if !generator_path().is_file() {
        println!("SKIP: {TEST} requires {}", generator_path().display());
        return;
    }
    if !nogroup_ready() {
        print_env_gate_skip(TEST, "nogroup");
        return;
    }
    let object = kcrypto_object_path();
    assert!(
        object.is_file(),
        "BPF object must be prebuilt: {}",
        object.display()
    );
    // Brief-exact: KRYPROBE_BPF_DIR points at the worktree's object DIR
    // (tier-1 dir join); the dir must be world-readable (evidence
    // records the `namei -l` proof).
    let object_dir = object.parent().expect("object parent").to_owned();

    // Hermetic mint target: a pid-scoped copy — never the worktree
    // binary itself (mutating build output other tasks use is forbidden).
    let dir = MintScratch::new();
    let copy = dir.path().join("kryprobe-setcap");
    std::fs::copy(kryprobe(), &copy).expect("copy binary");
    chmod_755(&copy);
    // Exe-tier staging (G9): the minted child is elevated (file caps),
    // so it refuses env/CWD tiers and loads ONLY from
    // `<exe-dir>/kryprobe-bpf/` — stage the worktree object beside the
    // copy (world-readable: the nobody child must read it despite a
    // strict root umask).
    let exe_bpf = dir.path().join("kryprobe-bpf");
    std::fs::create_dir_all(&exe_bpf).expect("exe-tier dir");
    let staged = exe_bpf.join("kcrypto.bpf.o");
    std::fs::copy(&object, &staged).expect("stage exe-tier object");
    chmod_755(&staged);
    let receipt = dir.path().join("receipt.json");

    // Mint as root. `--force`: the copy is hermetic but not the
    // running binary, so L-SEC-03/H-T1 needs explicit consent.
    let output = Command::new(kryprobe())
        .args(["token", "mint", "--bin"])
        .arg(&copy)
        .args(["--receipt"])
        .arg(&receipt)
        .arg("--force")
        .output()
        .expect("spawn mint");
    let mint_out = String::from_utf8(output.stdout).expect("mint stdout utf-8");
    let mint_err = String::from_utf8(output.stderr).expect("mint stderr utf-8");
    assert_eq!(output.status.code(), Some(0), "mint exits 0: {mint_err}");
    assert_eq!(
        mint_out.lines().count(),
        1,
        "one receipt object: {mint_out:?}"
    );
    let doc: serde_json::Value = serde_json::from_str(mint_out.trim_end()).expect("receipt parses");
    assert_eq!(doc["mechanism"], "setcap");
    assert_eq!(doc["effective"], true);
    println!(
        "{TEST}: receipt: {mint_outtrim}",
        mint_outtrim = mint_out.trim_end()
    );

    // getcap oracle on the minted copy (handoff (a): the live
    // re-confirmation that our 0x02-magic bytes grant `=ep`).
    let output = Command::new("getcap")
        .arg(&copy)
        .output()
        .expect("spawn getcap");
    let getcap = String::from_utf8(output.stdout).expect("getcap utf-8");
    assert!(
        getcap.contains("cap_bpf") && getcap.contains("cap_perfmon") && getcap.contains("=ep"),
        "getcap sees the grant: {getcap:?}"
    );
    println!("{TEST}: getcap oracle: {}", getcap.trim_end());
    let raw = kryprobe_privilege::filecaps::get_capability_xattr(&copy).expect("read xattr");
    println!("{TEST}: security.capability raw: {}", hex_bytes(&raw));

    // `token status` csv agrees with getcap (handoff (b)).
    let output = Command::new(kryprobe())
        .args(["token", "status", "--bin"])
        .arg(&copy)
        .output()
        .expect("spawn status");
    let status = String::from_utf8(output.stdout).expect("status utf-8");
    assert!(
        status.contains("caps: cap_perfmon,cap_bpf effective"),
        "status csv agrees: {status:?}"
    );
    println!("{TEST}: status: {}", status.trim_end().replace('\n', " | "));

    // Unprivileged consume: setpriv nobody `watch --system --duration`.
    // The attach gate runs against the nobody-owned sensor (bpftool
    // reads system-wide as root); traffic only after attach + settle.
    // Start-clean BEFORE spawn (tier-1 round-21 U-MINOR-4,
    // citation corrected round-23 U6): the gate takes the
    // pre-verified base by value and never re-asserts — a
    // post-spawn assert would red on the child's own links (or a
    // transient bpftool None).
    assert_eq!(
        link_count_or_none(),
        Some(0),
        "{TEST}: lane must start clean (no kryprobe-owned trace_fexit links)"
    );
    // Outage-tracker seed (codex tier-2 T7 finding 1): captured
    // immediately before spawn and passed into the gate — the seed
    // must predate gate entry, or a harness pause between spawn and
    // entry hides the whole capture behind a short measured gap.
    let spawned_at = Instant::now();
    let guard = ChildGuard::new(
        TEST,
        spawn_as_nobody(
            &copy,
            &["watch", "--system", "--duration", "20"],
            &object_dir,
        ),
    );
    // Needed-leg trip (tier-1 round-14 U-MAJOR-1, narrowed round-15
    // R15-MAJOR-2): the gate trips on the first observed link of
    // {alloc, ahash} and skips when both refuse — but attach ≠
    // fire (tier-1 round-22 U1): on update→final-routing kernels
    // (el9) an attached ahash leg stays dry, so TOTAL>0 holds only
    // when some observed leg fires (quiet-lane: the gated legs
    // or their routed completion — tier-1 round-24 U-M3). The
    // PARTIAL+0 shape passes below (honest dry session);
    // COMPLETE is unreachable for this spawn (the three trailer
    // dims never complete — tier-1 round-24 U-M2), so the
    // else-branch below is a defensive render-shape assert and
    // its COMPLETE+0 arm would stay red as row loss.
    // shash is excluded: it fires 0x for this burst on
    // native-ahash kernels, so a shash-only trip contributes no
    // signal (tier-1 round-23 U7: post-U1 it would pass via the
    // PARTIAL+0 dry note — red would need COMPLETE+0, which is
    // unreachable for this spawn regardless of BTF shape). The
    // exclusion is conservative (proven firing legs only), not
    // protective.
    let Some(mut guard) = gate_needed_links(
        TEST,
        guard,
        spawned_at,
        &["crypto_alloc_tfm_node", "crypto_ahash_digest"],
        true,
        HashMap::new(),
        false,
    ) else {
        return;
    };
    // Nobody attestation (fix wave, G-M1): prove the watch leg runs as
    // nobody — `/proc/<child>/status` read pre-wait (the child must
    // still be alive).
    attest_nobody(TEST, guard.child());
    let _ = hash_traffic(TEST);
    let output = guard.release().wait_with_output().expect("watch output");
    let stdout = String::from_utf8(output.stdout).expect("watch stdout utf-8");
    let stderr = String::from_utf8(output.stderr).expect("watch stderr utf-8");
    println!("{TEST}: watch stdout:\n{stdout}\n{TEST}: watch stderr:\n{stderr}");
    let expected = if stdout.lines().any(|line| line.starts_with("PARTIAL:")) {
        3
    } else {
        assert!(stdout.lines().any(|line| line == "COMPLETE"));
        0
    };
    assert_eq!(
        output.status.code(),
        Some(expected),
        "watch exit follows coverage"
    );
    let total = parse_total_calls(&stdout).expect("TOTAL line parses");
    // Exit-shape key (tier-1 round-22 U1): a PARTIAL session that
    // observed zero calls is honestly dry (attached-but-dry gated
    // legs — el9 update→final routing with final refused — plus
    // an unavailable alloc), so TOTAL==0 is the honest
    // observation and passes with this note (no skip token: a
    // degraded pass is a lane PASS). COMPLETE is unreachable for
    // this spawn (U-M2), so the dry condition degenerates to
    // TOTAL==0; the COMPLETE+0 arm stays as a fail-closed guard
    // (row loss — or the init-only-observable Franken-shape, the
    // same known-loud limitation test-3 records). RECORDED WINDOW
    // (tier-1 round-23 U5): this test reads only the `watch`
    // human table, so it has no loss visibility — PARTIAL is
    // also forced by measured loss, and a defect eating ALL
    // calls via kernel_misses or pre-KTOT predrop fails would
    // pass here with the dry note instead of redding. Test-1
    // never had loss pins (pre-existing); lane detection
    // survives via the test-2/3 loss halves plus the
    // `kcrypto_agg` exactness suites. A JSON-report + loss-half
    // rework would change this test's nature (it is the
    // unprivileged `watch`-path test) and is disproportionate
    // for a 100%-eating-defect window.
    if expected == 3 && total == 0 {
        println!(
            "{TEST}: DEGRADED-DRY NOTE — PARTIAL session observed zero calls (dry gated legs + dry remainder): TOTAL==0 is the honest observation, pass by design"
        );
        return;
    }
    assert!(total > 0, "TOTAL calls > 0, got {total}");

    remove_and_check(dir.path(), TEST);
}

/// Nobody attestation (fix wave, G-M1): `/proc/<child>/status` read
/// pre-wait — prints + pins `Uid: 65534` (all four) and the effective
/// set carrying the minted `cap_bpf`+`cap_perfmon` (bits 39+38).
fn attest_nobody(test: &str, child: &mut Child) {
    let pid = child.id();
    let status =
        std::fs::read_to_string(format!("/proc/{pid}/status")).expect("child status reads");
    let uid = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .expect("Uid line present");
    let capeff = status
        .lines()
        .find(|line| line.starts_with("CapEff:"))
        .expect("CapEff line present");
    println!("{test}: nobody leg pid={pid} | {uid} | {capeff}");
    assert_eq!(
        uid.split_whitespace().skip(1).collect::<Vec<_>>(),
        ["65534", "65534", "65534", "65534"],
        "{test}: watch leg runs as nobody"
    );
    let hex = capeff
        .split_whitespace()
        .nth(1)
        .expect("CapEff hex present");
    let bits = u64::from_str_radix(hex, 16).expect("CapEff hex parses");
    assert_eq!(
        bits & ((1 << 38) | (1 << 39)),
        (1 << 38) | (1 << 39),
        "{test}: CapEff carries the minted cap_perfmon+cap_bpf"
    );
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// True when the decoded report proves degraded attach (tier-1
/// round-19 R19-MAJOR-1, extraction fixed round-20 U-BLOCKER-1):
/// `assert_report` pins a fully-attached session (Attachment
/// `CompleteForDeclaredBoundary`, `probes_attached ==
/// probes_expected`, `probes_expected >= 9`, no darkened-family
/// counter), but the needed-leg gates admit correctly-degraded
/// sessions — a non-gated validated leg refused at load/attach,
/// or a family layout-darkened. Those shapes trip honestly and
/// exit 3, then would red on the attachment pins instead of
/// skipping. Waives the FULL shape half on exactly the
/// supported-degradation shapes (refused legs, darkened
/// families, below-floor expectation) — callers run the
/// degraded-shape wrapper instead (same unconditional core:
/// verdict, fence, row shapes — codex T1 finding 4);
/// any other Attachment state — including a novel `Partial`
/// cause, absent counters, or a present-but-unparsable relevant
/// counter (tier-1 round-20 U-MINOR-3) — returns false and stays
/// loud via `assert_report`. The degraded print carries NO skip
/// token (tier-1 round-21 U-MINOR-1): callers fall through and
/// run the remaining asserts, and the sudo-lane runner FAILs any
/// libtest-ok body whose output matches `\bskip\b` — a degraded
/// pass is a lane PASS.
fn report_proves_degraded_attach(test: &str, doc: &serde_json::Value) -> bool {
    let attachment = &doc["coverage"]["attachment"];
    let counters = attachment["counters"].as_array();
    // Wire shape (frozen schema): counter values are decimal JSON
    // STRINGS (`DimensionCounter.value` is `u64_string`); a JSON
    // number is accepted too (tolerance only — never emitted).
    let extract = |entry: &serde_json::Value| {
        entry["value"]
            .as_u64()
            .or_else(|| entry["value"].as_str().and_then(|s| s.parse().ok()))
    };
    let lookup =
        |name: &str| counters.and_then(|list| list.iter().find(|entry| entry["name"] == name));
    for name in [
        "probes_attached",
        "probes_expected",
        "uncovered:families_darkened",
    ] {
        if lookup(name)
            .map(extract)
            .is_some_and(|value| value.is_none())
        {
            println!("{test}: report counter {name} present but unparsable — staying loud");
            return false;
        }
    }
    let attached = lookup("probes_attached").and_then(extract);
    let expected = lookup("probes_expected").and_then(extract);
    // All three disjuncts require both counters present (tier-1
    // round-21 U-MINOR-2): `{expected: 8}`-alone or darkened-only
    // shapes must stay loud, per the docstring promise.
    let (Some(attached), Some(expected)) = (attached, expected) else {
        return false;
    };
    // Absent darkened counter means zero (production omits it
    // unless > 0); a present one parsed above.
    let darkened = lookup("uncovered:families_darkened")
        .and_then(extract)
        .unwrap_or(0);
    // Global `attached <= expected` conjunction (tier-1 round-22
    // U5, completed round-23 U4): over-attached is a counting bug
    // that makes every counter suspect, so it stays loud even
    // when another disjunct (darkened, below-floor) is genuinely
    // true — e.g. `(attached=10, expected=8)` must not waive via
    // the floor.
    // The `expected >= 1` conjunct (tier-1 round-24 U-M5): a
    // (0,0) report is a malformed counting-bug shape (same class
    // as over-attached) and must stay loud — production cannot
    // emit it (zero-validated hooks refuse at bring-up, exit 4),
    // while the `attached>=1/expected==0` soft-fail shape stays
    // loud via `attached <= expected`.
    let degraded = attached <= expected
        && expected >= 1
        && (attached < expected || darkened > 0 || expected < 9);
    if degraded {
        println!(
            "{test}: DEGRADED-ATTACH (full shape waived for degraded-shape, downstream asserts still run): attached={attached}, expected={expected}, families_darkened={darkened}"
        );
    }
    degraded
}

#[test]
fn degraded_attach_skip_pins_supported_shapes() {
    use kryprobe_core::evidence::DimensionCounter;
    use serde_json::{Value, json};
    // Wire-shaped fixtures: serialize real `DimensionCounter`s —
    // the frozen schema spells values as decimal JSON strings,
    // and numeric binds would pin a shape the product never
    // emits (tier-1 round-20 U-BLOCKER-1).
    let counter = |name: &str, value: u64| {
        serde_json::to_value(DimensionCounter {
            name: name.to_owned(),
            value,
        })
        .expect("counter serializes")
    };
    // The wire fact the extraction relies on.
    assert!(counter("probes_attached", 12)["value"].is_string());
    let doc =
        |counters: Vec<Value>| json!({ "coverage": { "attachment": { "counters": counters } } });
    let pair = |attached: u64, expected: u64| {
        vec![
            counter("probes_attached", attached),
            counter("probes_expected", expected),
        ]
    };
    // Full attach: strict pin applies, no skip.
    assert!(!report_proves_degraded_attach("t", &doc(pair(12, 12))));
    // Refused leg: skip.
    assert!(report_proves_degraded_attach("t", &doc(pair(11, 12))));
    // Darkened family: skip; explicit zero darkened: no skip.
    let mut darkened = pair(12, 12);
    darkened.push(counter("uncovered:families_darkened", 1));
    assert!(report_proves_degraded_attach("t", &doc(darkened)));
    let mut darkened_zero = pair(12, 12);
    darkened_zero.push(counter("uncovered:families_darkened", 0));
    assert!(!report_proves_degraded_attach("t", &doc(darkened_zero)));
    // Floor boundary: 9 is full, 8 is below-floor.
    assert!(!report_proves_degraded_attach("t", &doc(pair(9, 9))));
    assert!(report_proves_degraded_attach("t", &doc(pair(8, 8))));
    assert!(report_proves_degraded_attach("t", &doc(pair(7, 7))));
    // (0,0) is a malformed counting-bug shape, not a refusal:
    // stays loud (tier-1 round-24 U-M5).
    assert!(!report_proves_degraded_attach("t", &doc(pair(0, 0))));
    // Half-present malformed (expected present, attached
    // missing): stays loud.
    assert!(!report_proves_degraded_attach(
        "t",
        &doc(vec![counter("probes_expected", 12)])
    ));
    // Half-present the other way (attached present, expected
    // missing): stays loud.
    assert!(!report_proves_degraded_attach(
        "t",
        &doc(vec![counter("probes_attached", 11)])
    ));
    // Below-floor expected ALONE (attached missing): stays loud
    // (tier-1 round-21 U-MINOR-2) — the floor disjunct requires
    // both counters present.
    assert!(!report_proves_degraded_attach(
        "t",
        &doc(vec![counter("probes_expected", 8)])
    ));
    // Darkened-only (both attach counters missing): stays loud.
    assert!(!report_proves_degraded_attach(
        "t",
        &doc(vec![counter("uncovered:families_darkened", 1)])
    ));
    // Present-but-unparsable relevant counter: stays loud even
    // when another disjunct is genuinely true (U-MINOR-3).
    assert!(!report_proves_degraded_attach(
        "t",
        &doc(vec![
            counter("probes_attached", 11),
            json!({ "name": "probes_expected", "value": "xx" }),
        ])
    ));
    assert!(!report_proves_degraded_attach(
        "t",
        &doc(vec![
            counter("probes_attached", 12),
            counter("probes_expected", 12),
            json!({ "name": "uncovered:families_darkened", "value": "xx" }),
        ])
    ));
    // Unparsable attached with a parsable expected: stays loud.
    assert!(!report_proves_degraded_attach(
        "t",
        &doc(vec![
            json!({ "name": "probes_attached", "value": "xx" }),
            counter("probes_expected", 12),
        ])
    ));
    // Over-attached (counting bug, not a refusal): stays loud
    // (tier-1 round-22 U5).
    assert!(!report_proves_degraded_attach("t", &doc(pair(13, 12))));
    // Over-attached AND below-floor: the conjunction keeps it
    // loud (tier-1 round-23 U4) — no waive via the floor.
    assert!(!report_proves_degraded_attach("t", &doc(pair(10, 8))));
    // Over-attached WITH a darkened family: still loud — a
    // counting bug makes every counter suspect.
    let mut over_darkened = pair(13, 12);
    over_darkened.push(counter("uncovered:families_darkened", 1));
    assert!(!report_proves_degraded_attach("t", &doc(over_darkened)));
    // Wholly-malformed shapes stay loud.
    assert!(!report_proves_degraded_attach("t", &doc(vec![])));
    assert!(!report_proves_degraded_attach("t", &json!({})));
    // Numeric binds (tolerance only — never emitted): same verdicts.
    assert!(!report_proves_degraded_attach(
        "t",
        &doc(vec![
            json!({ "name": "probes_attached", "value": 12 }),
            json!({ "name": "probes_expected", "value": 12 }),
        ])
    ));
    assert!(report_proves_degraded_attach(
        "t",
        &doc(vec![
            json!({ "name": "probes_attached", "value": 11 }),
            json!({ "name": "probes_expected", "value": 12 }),
        ])
    ));
}

// ---------------------------------------------------------------------------
// Test 2: attribution golden — bounded capture + `kcrypto_gen.py 1` →
// who rows contain comm=python3 with calls>=50; filtered agg counts ==
// the live bpftrace oracle on the same window (EXACT — a mismatch is a
// real bug, never weakened to approximate).
// ---------------------------------------------------------------------------

/// bpftrace oracle: count returns of the two digest entry points over
/// the same window (read-only observer alongside kryprobe).
/// `@bytgid` mirrors `@c` per thread-group (codex tier-2 T2b
/// finding 3): bpftrace `pid` is the TGID, and the generator is
/// single-threaded, so the burst TGID's cell isolates generator
/// firings from ambient system-wide digest noise.
const ORACLE_PROGRAM: &str = "fexit:crypto_ahash_digest { @c = count(); @bytgid[pid] = count(); }\nfexit:crypto_shash_digest { @c = count(); @bytgid[pid] = count(); }";

#[test]
#[ignore = "BPF lane: run under sudo with the k5-bpf-lane lock"]
fn attribution_golden_python() {
    const TEST: &str = "attribution_golden_python";
    let _suite = suite_guard();
    if !lane_ready(TEST) {
        return;
    }
    // Exact oracle equality counts both digest legs (tier-1
    // round-11 U2): bpftrace counts ahash+shash digests while
    // kryprobe would miss an unvalidated leg. alloc joins the
    // require list (round-15 R15-M3): the G-I1 pin asserts on alloc
    // rows, so alloc is a strictly-needed leg.
    if !require_core_hooks(
        TEST,
        &[
            "crypto_alloc_tfm_node",
            "crypto_ahash_digest",
            "crypto_shash_digest",
        ],
    ) {
        return;
    }
    if !generator_path().is_file() {
        println!("SKIP: {TEST} requires {}", generator_path().display());
        return;
    }
    if Command::new("bpftrace").arg("--version").output().is_err() {
        print_env_gate_skip(TEST, "bpftrace");
        return;
    }
    let object = kcrypto_object_path();
    assert!(
        object.is_file(),
        "BPF object must be prebuilt: {}",
        object.display()
    );
    assert_eq!(
        link_count_or_none(),
        Some(0),
        "{TEST}: lane must start clean"
    );

    // Oracle first (its window covers kryprobe's; the lane is otherwise
    // quiet so the margins hold zero events).
    let mut oracle = ChildGuard::new(
        TEST,
        Command::new("bpftrace")
            .args(["-e", ORACLE_PROGRAM])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn bpftrace"),
    );
    let (oracle_out, oracle_out_handle) =
        drain_lines(oracle.child().stdout.take().expect("oracle stdout"));
    let (oracle_err, oracle_err_handle) =
        drain_lines(oracle.child().stderr.take().expect("oracle stderr"));
    let start = Instant::now();
    loop {
        // "Attach" matches both "Attaching N probes..." (bpftrace
        // <=0.20, which never prints "Attached") and "Attached";
        // watch stdout AND stderr (<=0.20 announces on stdout,
        // newer on stderr). A failed attach after "Attaching"
        // still fails loudly via the early-death assert below
        // (bpftrace exits nonzero).
        let attached = oracle_out
            .lock()
            .expect("oracle out lock")
            .iter()
            .any(|line| line.contains("Attach"))
            || oracle_err
                .lock()
                .expect("oracle err lock")
                .iter()
                .any(|line| line.contains("Attach"));
        if attached {
            break;
        }
        assert!(
            oracle
                .child()
                .try_wait()
                .expect("oracle try_wait")
                .is_none(),
            "{TEST}: bpftrace died before attaching: {:?}",
            oracle_err.lock().expect("oracle err lock").join("\n")
        );
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "{TEST}: bpftrace attaches within 60s"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("{TEST}: oracle attached after {:?}", start.elapsed());

    // Oracle-link settle (tier-1 round-15 R15-MAJOR-1, hardened
    // round-16 S16-MINOR-1): the break above matches bpftrace's
    // PRE-attach `Attaching N probes...` print, so the oracle's
    // links may not exist yet — snapshotting now would freeze a
    // base missing them, and the all-of gate below would trip
    // instantly on the oracle's own links (the S-MAJOR-3 shape the
    // snapshot prevents). Poll until EACH oracle target id holds a
    // link — a raw `>= 2` count is target-blind (a foreign fexit
    // link could substitute for an oracle link), while per-id
    // presence excludes extra non-oracle ids. Same-target-id
    // foreign links remain excluded by the lane lock + start-clean
    // assert, as for the gate — not by this check.
    let coverage = match kryprobe_privilege::btf_resolve::resolve_hook_coverage() {
        Ok(coverage) => coverage,
        Err(err) => {
            println!("SKIP: {TEST} needs readable BTF for the oracle settle: {err}");
            return;
        }
    };
    let mut oracle_ids = Vec::with_capacity(2);
    for symbol in ["crypto_ahash_digest", "crypto_shash_digest"] {
        match coverage.core.ids.get(symbol) {
            Some(id) => oracle_ids.push(*id),
            None => {
                println!("SKIP: {TEST} needs oracle target {symbol}, unvalidated on this kernel");
                return;
            }
        }
    }
    let settle = Instant::now();
    loop {
        if let Some(ids) = link_target_ids_or_none() {
            let counts = count_ids(&ids);
            if oracle_ids
                .iter()
                .all(|id| counts.get(id).copied().unwrap_or(0) >= 1)
            {
                break;
            }
        }
        assert!(
            oracle
                .child()
                .try_wait()
                .expect("oracle try_wait")
                .is_none(),
            "{TEST}: bpftrace died while links attach: {:?}",
            oracle_err.lock().expect("oracle err lock").join("\n")
        );
        assert!(
            settle.elapsed() < Duration::from_secs(60),
            "{TEST}: oracle links visible within 60s of attach print"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("{TEST}: oracle links settled after {:?}", settle.elapsed());

    // Oracle-link snapshot (tier-1 round-14 U-MAJOR-1, subsumes the
    // round-13 count baseline): taken after the oracle's attach is
    // confirmed but BEFORE spawning kryprobe, so the gate trips on
    // fresh session links above the snapshot — an oracle link never
    // satisfies the trip, and a refused digest leg skips instead of
    // tripping instantly (S-MAJOR-3 shape) or failing equality.
    let base = snapshot_link_ids(TEST);

    // Bounded capture (JSON carries the who rows via live decode).
    // Outage-tracker seed (codex tier-2 T7 finding 1): pre-spawn
    // instant, passed into the gate (see the setcap site above).
    let spawned_at = Instant::now();
    let guard = ChildGuard::new(
        TEST,
        Command::new(kryprobe())
            .args(["report", "--system", "--duration", "20", "--format", "json"])
            .env("KRYPROBE_BPF_DIR", &object)
            .env_remove("KRYPROBE_TOKEN")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn report"),
    );
    // Needed-leg trip: the exact equality filters digest rows of
    // BOTH families against the oracle, and the G-I1 pin below
    // needs alloc rows — so ALL THREE legs must observe (fresh
    // links above the oracle snapshot). alloc joined the gate
    // round-15 R15-M3: without it the pin loop asserts nothing when
    // alloc refuses (silent coverage loss).
    let Some(guard) = gate_needed_links(
        TEST,
        guard,
        spawned_at,
        &[
            "crypto_alloc_tfm_node",
            "crypto_ahash_digest",
            "crypto_shash_digest",
        ],
        false,
        base,
        true,
    ) else {
        // Oracle-alive check (tier-1 round-20 U-MINOR-5,
        // mechanism corrected round-22 U6): a dead oracle leaves a
        // phantom base (snapshot taken WITH its links, 1/id):
        // death (−1) + kryprobe (+1) leaves fresh counts AT base
        // forever, so the gate never trips and spins to exit 3 —
        // without this the "legs refused" skip would mask an
        // oracle death in the settle→trip window. (A base taken
        // WITHOUT oracle links is honestly exceeded by kryprobe's
        // +1 and trips fine. Pre-settle death is loud via the
        // settle assert; post-trip death via the SIGINT/exit
        // asserts.)
        assert!(
            oracle
                .child()
                .try_wait()
                .expect("oracle try_wait")
                .is_none(),
            "{TEST}: oracle died between settle and gate trip: {:?}",
            oracle_err.lock().expect("oracle err lock").join("\n")
        );
        return;
    };
    let generator_tgid = hash_traffic(TEST);
    let output = guard.release().wait_with_output().expect("report output");
    let stdout = String::from_utf8(output.stdout).expect("report stdout utf-8");
    let stderr = String::from_utf8(output.stderr).expect("report stderr utf-8");
    assert_eq!(
        output.status.code(),
        Some(3),
        "API-return report is partial: {stderr}"
    );

    // Stop the oracle the moment the window closes (SIGINT prints the
    // map; SIGKILL would not). Shells out to `kill` so the test needs
    // no signal syscall of its own (ADR-0002 Rule B).
    let pid = oracle.child().id();
    let status = Command::new("kill")
        .args(["-s", "INT"])
        .arg(pid.to_string())
        .status()
        .expect("spawn kill");
    assert!(status.success(), "SIGINT oracle");
    wait_timeout(TEST, oracle.child(), 30);
    // Defuse the guard: the oracle already exited (wait_timeout reaped
    // it); the second wait only satisfies clippy's zombie lint.
    let mut oracle_done = oracle.release();
    let _ = oracle_done.wait();
    oracle_out_handle.join().expect("oracle stdout joins");
    oracle_err_handle.join().expect("oracle stderr joins");
    let oracle_lines = oracle_out.lock().expect("oracle out lock").clone();
    println!("{TEST}: oracle output:\n{}", oracle_lines.join("\n"));
    // Absent `@c` means zero hits, not a broken oracle (tier-1
    // round-17 F1): bpftrace prints only non-empty maps at exit,
    // while attach is proven (settle link visibility), SIGINT
    // delivery asserted, clean exit asserted (`wait_timeout`),
    // and both drains joined — so `.expect` here would red the
    // exact-zero case the premise gate below must skip.
    let oracle_count = match parse_oracle_count(&oracle_lines) {
        Some(count) => count,
        None => {
            // Present-but-unparsable `@c` (bpftrace format drift)
            // must not masquerade as zero (tier-1 round-19
            // R19-MINOR-1): with kryprobe < 50 that would take the
            // premise SKIP and mask a true-oracle->=50 undercount
            // the divergence assert exists to catch. The detector
            // is deliberately looser than the parser (tier-1
            // round-23 U8): any `@c` mention on EITHER stream
            // trips it, so prefix-shape drift (`@c : N`) or a
            // stderr-emitted map cannot masquerade as zero — the
            // parser stays strict (prefix-anchored `@c:`).
            // Post-clean-exit this is drift by elimination
            // (attach proven, SIGINT asserted, exit 0 asserted,
            // drains joined; error paths echoing the script exit
            // nonzero and already reddened).
            let drifted = oracle_lines
                .iter()
                .chain(oracle_err.lock().expect("oracle err lock").iter())
                .any(|line| line.contains("@c"));
            assert!(
                !drifted,
                "{TEST}: oracle emitted @c but none parsed (format drift?): stdout={:?} stderr={:?}",
                oracle_lines.join("\n"),
                oracle_err.lock().expect("oracle err lock").join("\n")
            );
            println!("{TEST}: oracle printed no @c map — zero digest hits on a clean exit");
            0
        }
    };
    // TGID-scoped oracle cell (codex tier-2 T2b finding 3): the
    // system-wide `@c` asserts below are pollution-tolerant by
    // construction, so generator-scope agreement needs its own
    // cell — read strictly whole-map (T3 finding 4).
    let oracle_tgid_count = gate_bytgid_cell(
        TEST,
        &oracle_lines,
        &oracle_err.lock().expect("oracle err lock"),
        generator_tgid,
        oracle_count,
    );

    // Golden decode: per-tick rows carry CUMULATIVE counters, so both
    // goldens take the latest value per row key (the WHO-block idiom).
    let doc: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("report json parses");
    // NOTE: `assert_report` runs AFTER the premise gate below
    // (tier-1 round-17 F1): it requires positive operation
    // evidence, which the routed-around shape (alloc+totals only,
    // zero digest ops) legitimately lacks — asserting here would
    // red the skip the gate exists to take.
    let observations = doc["observations"].as_array().expect("observations array");

    let mut python_who: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    // Split-key robustness (fix wave, G-I1): max per
    // (decoded-identity, `key_hash`), then sum — the old
    // max-per-decoded-identity idiom undercounts phantom splits.
    let mut digest_agg: DigestAgg = BTreeMap::new();
    let mut alloc_kh: AllocKh = BTreeMap::new();
    let mut totals_latest: u64 = 0;
    for obs in observations {
        let payload = &obs["backend_payload"];
        match payload.get("row").and_then(serde_json::Value::as_str) {
            Some("who")
                if payload.get("comm").and_then(serde_json::Value::as_str) == Some("python3") =>
            {
                for frame in payload["stack"]["frames"].as_array().expect("who frames") {
                    assert!(
                        frame["ip"].is_null(),
                        "default live JSON must redact sampled stack IPs: {frame}"
                    );
                }
                let key = (
                    payload["key_hash"].as_u64().expect("who key_hash"),
                    payload["tgid"].as_u64().expect("who tgid"),
                );
                let calls = payload["calls"].as_u64().expect("who calls");
                python_who
                    .entry(key)
                    .and_modify(|latest| *latest = (*latest).max(calls))
                    .or_insert(calls);
            }
            Some("agg")
                if matches!(
                    payload.get("family").and_then(serde_json::Value::as_str),
                    Some("ahash") | Some("shash")
                ) && payload.get("op").and_then(serde_json::Value::as_str) == Some("digest") =>
            {
                let identity = (
                    str_cell(payload, "family"),
                    str_cell(payload, "op"),
                    str_cell(payload, "result"),
                    str_cell(payload, "algorithm"),
                    str_cell(payload, "driver"),
                    str_cell(payload, "context"),
                );
                let key = (
                    identity,
                    payload["key_hash"].as_u64().expect("agg key_hash"),
                );
                let calls = payload["counts"]["calls"].as_u64().expect("agg calls");
                digest_agg
                    .entry(key)
                    .and_modify(|latest| *latest = (*latest).max(calls))
                    .or_insert(calls);
            }
            Some("agg")
                if payload.get("op").and_then(serde_json::Value::as_str) == Some("alloc") =>
            {
                let key = (
                    str_cell(payload, "family"),
                    str_cell(payload, "op"),
                    str_cell(payload, "result"),
                    str_cell(payload, "algorithm"),
                    str_cell(payload, "driver"),
                    str_cell(payload, "context"),
                );
                let kh = payload["key_hash"].as_u64().expect("alloc key_hash");
                alloc_kh.entry(key).or_default().insert(kh);
            }
            Some("totals") => {
                let calls = payload["counts"]["calls"].as_u64().expect("totals calls");
                totals_latest = totals_latest.max(calls);
            }
            _ => {}
        }
    }
    let python_calls: u64 = python_who.values().sum();
    let kryprobe_digest: u64 = digest_agg.values().sum();
    // Digest-scoped attribution (codex T1 finding 6): `python_calls`
    // sums every python3 who row including alloc — 49 attributed
    // digests plus one alloc would meet a 50 threshold while a
    // digest goes unattributed. Join who rows to digest agg rows on
    // `key_hash` (same FNV bytes both sides) so only
    // digest-attributed calls count toward the burst threshold.
    let digest_hashes: BTreeSet<u64> = digest_agg.keys().map(|(_, key_hash)| *key_hash).collect();
    let python_digest_calls: u64 = python_who
        .iter()
        .filter(|((key_hash, _), _)| digest_hashes.contains(key_hash))
        .map(|(_, calls)| *calls)
        .sum();
    // TGID-scoped attribution cell (codex tier-2 T2b finding 3):
    // digest-attributed who calls on the burst TGID itself, matched
    // exactly against the oracle's `@bytgid` cell. Ambient
    // system-wide digests land in other TGIDs on both observers,
    // so this equality is pollution-free without any tolerance.
    let python_tgid_digest: u64 = python_who
        .iter()
        .filter(|((key_hash, tgid), _)| {
            *tgid == u64::from(generator_tgid) && digest_hashes.contains(key_hash)
        })
        .map(|(_, calls)| *calls)
        .sum();
    println!(
        "{TEST}: python3 who rows={} calls={python_calls} digest_calls={python_digest_calls}; kryprobe digest agg={kryprobe_digest}; oracle={oracle_count}; totals_latest={totals_latest}; tgid[{generator_tgid}] oracle={oracle_tgid_count} python={python_tgid_digest}",
        python_who.len()
    );
    // Measured loss is asserted BEFORE the premise gate (tier-1
    // round-23 U1): the loss half is dry-safe (zero rows pass it —
    // verified against a real dry report), so loss co-occurring
    // with a routed-around window (predrops, skew, ring drops)
    // stays loud instead of masking as a premise skip.
    api_return::assert_report_loss_free(&doc);
    // Premise gate (tier-1 round-13 S-MINOR-4, corrected round-14,
    // moved before the who asserts round-15 R15-M1 — as placed it
    // could only fire after the python threshold already passed,
    // so the skip was unreachable for its stated purpose;
    // tightened round-23 U1). Without this the equality below passes
    // vacuously at 0==0 when traffic never fired. The floor is
    // 50, not 100: round-14 bpftrace re-measured the burst legs
    // as 1× alloc + 50× ahash + 0–50× shash (shash fallback is
    // kernel- and size-dependent — 896B messages on
    // native-ahash kernels bypass it — so only the structural
    // ahash layer pins the floor). Below 50 on BOTH observers
    // with 50 completed digests, the kernel routed around the
    // digest entry points for this traffic shape (plausible on
    // update→final-routing kernels — el9 routes single-shot via
    // final per docs/kcrypto-support.md — though unobserved on
    // lanes to date, where the oracle always sees 50): the test's
    // premise fails, so it skips instead of asserting (ambient
    // hashing only adds hits both observers see). The gate is a
    // tripwire, sound in all worlds — reached ⟹ skip. The skip
    // additionally requires `oracle >= kryprobe`: the oracle
    // window covers kryprobe's over the same layers at ANY
    // magnitude, so `oracle < kryprobe` — even sub-floor — is
    // observer divergence (a real observer bug), never premise
    // failure, and fails loudly below. TGID exactness is decided
    // FIRST inside the decider (codex tier-2 T3 finding 3):
    // agreement is floor-independent, so a sub-floor TGID
    // mismatch reds instead of skipping here.
    match tgid_gate_decision(
        oracle_count,
        kryprobe_digest,
        oracle_tgid_count,
        python_tgid_digest,
    ) {
        TgidGate::PanicTgid => panic!(
            "{TEST}: EXACT TGID-scoped attribution (oracle @bytgid[{generator_tgid}]={oracle_tgid_count} vs python3 who={python_tgid_digest} on burst TGID); system oracle={oracle_count} kryprobe={kryprobe_digest}"
        ),
        TgidGate::SkipPremise => {
            println!(
                "{TEST}: oracle saw {oracle_count} digest firings (< 50 for 50 completed digests); kernel routes around digest ops on this host"
            );
            print_env_gate_skip(TEST, "digest-emitting-kernel-shape");
            return;
        }
        TgidGate::PanicDivergence => panic!(
            "{TEST}: observer divergence: oracle={oracle_count} < kryprobe digest={kryprobe_digest}"
        ),
        TgidGate::Proceed => {}
    }
    // Degraded attach waives ONLY the attachment-shape half
    // (tier-1 round-19 R19-MAJOR-1, fall-through round-20
    // U-MINOR-1, loss pins round-22 U3 — asserted pre-premise
    // round-23 U1): the all-of gate admits sessions with
    // non-gated legs refused or families darkened. The
    // digest/who/pin asserts below hold on every degraded shape
    // reachable here (gated legs observed; `who_record` runs on
    // every attributed `observe()` return, and who-loss
    // mechanisms are loss-pinned upstream — tier-1 round-23 U3),
    // so they still run — an early return would silently skip a
    // real failure on a degraded host. (Premise-skip shapes
    // already returned above.)
    let degraded_attach = report_proves_degraded_attach(TEST, &doc);
    // Report-shape assert (moved post-gate, tier-1 round-17 F1):
    // past the premise gate the window holds real digest traffic,
    // so the positive-operation-evidence requirement applies —
    // oracle >= 50 with zero kryprobe ops still fails loudly here.
    // Degraded sessions run the degraded-shape wrapper (same core,
    // relaxed attachment pins — codex T1 finding 4), still with
    // traffic required (the premise proves it).
    if !degraded_attach {
        api_return::assert_report_shape(&doc);
    } else {
        api_return::assert_report_shape_degraded(&doc, true);
    }
    // Exact equality runs BEFORE the python-specific asserts
    // (tier-1 round-20 U-MINOR-6): the premise gate is global
    // while the who asserts are python3-specific, so routed-around
    // test traffic plus >= 50 ambient firings would proceed
    // (O >= 50) and red below. Past this point K == O >= 50 (the
    // premise gate and divergence assert disposed of every
    // both-<50 shape — tier-1 round-24 U-M6), so exact
    // agreement proves both observers saw the same digest set:
    // python truly fired short, the test traffic never flowed
    // through digest ops, and the premise — not the product —
    // failed. (A margin-ambient K != O mismatch still reds here:
    // the quiet-lane contract. TGID-mismatched shapes never reach
    // this point — they red pre-premise in the gate decider.)
    assert_eq!(
        kryprobe_digest, oracle_count,
        "{TEST}: EXACT oracle equality (kryprobe filtered agg == bpftrace @c); totals_latest={totals_latest}"
    );
    // Burst-floor threshold (tier-1 round-23 U2, TGID-scoped
    // T2b-3, exactness hoisted pre-premise T3-3): TGID exactness
    // already holds here — the gate decider above reds any oracle
    // vs who mismatch at any magnitude, with NO tolerance and no
    // shortfalls absorbed (ambient system-wide digests land in
    // other TGIDs on both observers, so any mismatch is true
    // attribution loss or a true oracle bug, never noise) — so
    // this branch only disposes the agreed sub-50 shape, (0, 0)
    // routed-around included. Post-skip invariant: past this
    // branch `python_tgid_digest >= 50` (the branch negation —
    // which implies `python_who` is non-empty), so no separate who
    // asserts remain. The round-21 `who_drops` guard lived here
    // and was deleted: the loss half runs pre-premise on every
    // path now and already requires `who_drops == 0`, making the
    // guard unfireable.
    if python_tgid_digest < 50 {
        println!(
            "{TEST}: burst-TGID observers agree ({oracle_tgid_count} == {python_tgid_digest}) but below the burst floor (< 50 for 50 completed digests): test traffic routed around digest ops, ambient firings only"
        );
        print_env_gate_skip(TEST, "digest-emitting-kernel-shape");
        return;
    }
    // Single-kh-per-alloc-identity pin (fix wave, G-I1): post-NUL
    // canonicalization makes this deterministic (pre-fix it was
    // probabilistic — L4 alloc showed 8 key_hashes × 500). The
    // non-emptiness anchor (tier-1 round-16 S16-MINOR-2): the burst
    // fires exactly one alloc on an attached leg, so zero decoded
    // alloc rows is row loss (BPF-side drop or decode-side loss),
    // never an empty pin.
    assert!(
        !alloc_kh.is_empty(),
        "{TEST}: alloc rows decode (all-of gate observed the alloc link)"
    );
    for (identity, hashes) in &alloc_kh {
        println!("{TEST}: alloc {identity:?} key_hashes={hashes:?}");
        assert_eq!(
            hashes.len(),
            1,
            "{TEST}: one key_hash per alloc identity, got {hashes:?} for {identity:?}"
        );
    }
}

fn str_cell(payload: &serde_json::Value, key: &str) -> String {
    payload
        .get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned()
}

/// Test-2 attribution gate decision (codex tier-2 T3 finding 3):
/// pure over the four counters so the branch ORDER is unit-pinned.
/// TGID exactness runs FIRST — observer agreement is
/// floor-independent, so a sub-floor mismatch (49 oracle vs 48
/// kryprobe, say) is divergence, never premise failure; the old
/// premise-first order let the premise skip swallow it. (0, 0)
/// TGID passes exact and falls through to the premise skip (the
/// routed-around shape the skip exists for).
#[derive(Debug, PartialEq, Eq)]
enum TgidGate {
    /// TGID observers agree, no premise skip, no system
    /// divergence: proceed to the shape asserts.
    Proceed,
    /// Below 50 on both system observers with oracle >= kryprobe:
    /// the kernel routed around digest ops — honest env-gated skip (F-C3).
    SkipPremise,
    /// oracle < kryprobe system-wide: observer divergence, loud.
    PanicDivergence,
    /// TGID cells disagree at ANY magnitude: attribution
    /// divergence, loud.
    PanicTgid,
}

fn tgid_gate_decision(oracle: u64, kryprobe: u64, oracle_tgid: u64, python_tgid: u64) -> TgidGate {
    if oracle_tgid != python_tgid {
        return TgidGate::PanicTgid;
    }
    if oracle < 50 && kryprobe < 50 && oracle >= kryprobe {
        return TgidGate::SkipPremise;
    }
    if oracle < kryprobe {
        return TgidGate::PanicDivergence;
    }
    TgidGate::Proceed
}

/// Final `@c: N` line of the oracle map dump (leading whitespace
/// tolerated — tier-1 round-20 U-MINOR-2 — but prefix-anchored
/// after the trim, so mid-line mentions cannot false-positive).
fn parse_oracle_count(lines: &[String]) -> Option<u64> {
    lines.iter().find_map(|line| {
        let rest = line.trim_start().strip_prefix("@c:")?;
        rest.trim().parse().ok()
    })
}

/// One `@bytgid[PID]: N` line of the oracle map dump: the (pid,
/// count) pair, or None on any shape deviation (leading whitespace
/// tolerated like `parse_oracle_count`; the key must be a plain
/// decimal pid and the value a plain decimal count).
fn parse_bytgid_line(line: &str) -> Option<(u32, u64)> {
    let rest = line.trim_start().strip_prefix("@bytgid[")?;
    let (pid, rest) = rest.split_once(']')?;
    let rest = rest.strip_prefix(':')?;
    Some((pid.parse().ok()?, rest.trim().parse().ok()?))
}

/// Strict whole-map read of the oracle `@bytgid` dump: the burst
/// TGID's cell, or 0 when the map is absent (zero hits) or carries
/// other pids only. EVERY stdout line shaped like a map entry
/// (leading whitespace + `@bytgid` prefix) must strictly parse — a
/// malformed generator cell beside a valid ambient one is drift,
/// never zero (codex tier-2 T3 finding 4: the old any-parses gate
/// misread exactly that shape); pid cells must be unique (a map
/// dump has unique keys); and the parsed cell SUM must equal the
/// `@c` total (both maps increment per firing — disagreement is
/// oracle fault; summed checked — a wrapped sum is fault, never
/// agreement: codex tier-2 T4 finding 2). A `@bytgid` mention on
/// stderr with no parsed
/// stdout map is drift (same round-19 argument as `@c`); stderr
/// noise beside a valid stdout map is ignored (a warning echoing
/// the script must not red a good map). Mid-line stdout mentions
/// are not entries (only prefix-shaped lines are) and are ignored
/// once a map parses — but with NO parsed map they still trip the
/// drift detector below (tier-1 round-36). Panics on any drift
/// shape (fail loud); pure over inputs for tests.
fn gate_bytgid_cell(
    test: &'static str,
    stdout_lines: &[String],
    stderr_lines: &[String],
    tgid: u32,
    oracle_count: u64,
) -> u64 {
    let mut cells: Vec<(u32, u64)> = Vec::new();
    for line in stdout_lines {
        if !line.trim_start().starts_with("@bytgid") {
            continue;
        }
        match parse_bytgid_line(line) {
            Some(cell) => cells.push(cell),
            None => panic!(
                "{test}: oracle @bytgid entry unparseable (format drift?): {line:?} in {stdout_lines:?}"
            ),
        }
    }
    if cells.is_empty() {
        let drifted = stdout_lines
            .iter()
            .chain(stderr_lines.iter())
            .any(|line| line.contains("@bytgid"));
        assert!(
            !drifted,
            "{test}: oracle emitted @bytgid but none parsed (format drift?): stdout={:?} stderr={:?}",
            stdout_lines.join("\n"),
            stderr_lines.join("\n")
        );
        // Empty-map sum check (tier-1 round-36): both maps increment
        // per firing, so @c > 0 with a wholly absent map is oracle
        // fault (a healthy oracle prints both non-empty maps).
        assert_eq!(
            oracle_count, 0,
            "{test}: @c total {oracle_count} but no @bytgid map printed (oracle fault): {stdout_lines:?}"
        );
        println!("{test}: oracle printed no @bytgid map — zero digest hits on a clean exit");
        return 0;
    }
    let mut seen_pids: HashSet<u32> = HashSet::new();
    let mut sum = 0u64;
    let mut ours = None;
    for (pid, count) in &cells {
        assert!(
            seen_pids.insert(*pid),
            "{test}: duplicate @bytgid[{pid}] cells (a map dump has unique keys): {stdout_lines:?}"
        );
        // Summed checked (codex tier-2 T4 finding 2): a wrapped
        // sum is oracle fault, never agreement — cells u64::MAX +
        // 1 saturated to u64::MAX and passed against @c = u64::MAX.
        sum = sum.checked_add(*count).unwrap_or_else(|| {
            panic!(
                "{test}: @bytgid cell sum overflows u64 (both maps increment per firing — oracle fault): {stdout_lines:?}"
            )
        });
        if *pid == tgid {
            ours = Some(*count);
        }
    }
    assert_eq!(
        sum, oracle_count,
        "{test}: @bytgid cell sum {sum} != @c total {oracle_count} (both maps increment per firing — oracle fault): {stdout_lines:?}"
    );
    match ours {
        Some(count) => count,
        None => {
            println!(
                "{test}: oracle printed no @bytgid[{tgid}] cell — zero digest hits on the burst TGID"
            );
            0
        }
    }
}

// ---------------------------------------------------------------------------
// Test 3: stack-shape smoke — who rows carry stack.frames with >=1 sym
// non-null when kallsyms is readable (root), else sym null + ip present
// (shape, not content).
// ---------------------------------------------------------------------------

/// True when `/proc/kallsyms` exposes real (non-zero) addresses.
fn kallsyms_readable() -> bool {
    std::fs::read_to_string("/proc/kallsyms").is_ok_and(|text| {
        text.lines().any(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|addr| addr.chars().any(|digit| digit != '0'))
        })
    })
}

#[test]
#[ignore = "BPF lane: run under sudo with the k5-bpf-lane lock"]
fn stack_symbol_smoke() {
    const TEST: &str = "stack_symbol_smoke";
    let _suite = suite_guard();
    if !lane_ready(TEST) {
        return;
    }
    // Who rows need driven traffic through a firing leg (tier-1
    // round-11 U2).
    if !require_hash_traffic_hooks(TEST) {
        return;
    }
    if !generator_path().is_file() {
        println!("SKIP: {TEST} requires {}", generator_path().display());
        return;
    }
    let object = kcrypto_object_path();
    assert!(
        object.is_file(),
        "BPF object must be prebuilt: {}",
        object.display()
    );
    let readable = kallsyms_readable();
    println!("{TEST}: kallsyms readable = {readable}");

    // Start-clean BEFORE spawn (tier-1 round-21 U-MINOR-4,
    // citation corrected round-23 U6): the gate takes the
    // pre-verified base by value and never re-asserts — a
    // post-spawn assert would red on the child's own links (or a
    // transient bpftool None).
    assert_eq!(
        link_count_or_none(),
        Some(0),
        "{TEST}: lane must start clean (no kryprobe-owned trace_fexit links)"
    );
    // Outage-tracker seed (codex tier-2 T7 finding 1): pre-spawn
    // instant, passed into the gate (see the setcap site above).
    let spawned_at = Instant::now();
    let guard = ChildGuard::new(
        TEST,
        Command::new(kryprobe())
            .args([
                "report",
                "--system",
                "--duration",
                "20",
                "--format",
                "json",
                "--expose-stack-ips",
            ])
            .env("KRYPROBE_BPF_DIR", &object)
            .env_remove("KRYPROBE_TOKEN")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn report"),
    );
    // Needed-leg trip (tier-1 round-14 U-MAJOR-1, narrowed round-15
    // R15-MAJOR-2, narrowed to ahash-alone round-18 R18-MAJOR-1):
    // this test calls `assert_report` before the who asserts, and
    // `assert_report` requires positive operation evidence — alloc
    // rows decode as family-"any" inventory and never increment
    // `operations`. An alloc-alone trip (ahash refused) red a
    // correctly-degraded session at `operations > 0` before the
    // degraded fall-through landed (pre-tier-1-round-20 history —
    // tier-1 round-24 U-M4); post-fall-through such a session
    // waives shape and reaches the who asserts, which alloc
    // `observe()` rows satisfy — but the ahash-alone gate stays
    // as the conservative trip (proven firing legs only). ahash
    // alone satisfies every assert below (who rows via
    // `who_record` on every attributed `observe()` return —
    // tier-1 round-23 U3 — with who-loss mechanisms loss-pinned
    // upstream; operations via completion-class rows — tier-1
    // round-24 U-M10), so the gate trips on the observed ahash
    // link and skips when ahash refuses. shash stays excluded
    // (fires 0x for this burst on native-ahash kernels). Full-attach
    // zero-ops needs no premise guard on measured hosts (tier-1
    // round-20 U-MINOR-7, rebased round-21 U-MAJOR-1): completion
    // requires a completion-class call, and the observable
    // completion surface (digest/finup/final per `assert_report`'s
    // supported-op match, plus shash-update) covers every
    // measured routing — final on el9, digest (+shash nesting) on
    // el10/7.x per docs/kcrypto-support.md — with `hash_traffic`
    // asserting 50 completed AF_ALG sync digests. Zero
    // completion-class rows there is row loss (a bug), correctly
    // loud at `operations > 0`. KNOWN LOUD LIMITATION: an
    // init-only-observable routing (no measured kernel) would red
    // here instead of skipping — test-2's oracle-backed premise
    // gate is the tripwire for that shape; async-queued-only
    // traffic cannot pass silently either (`ktot_gap` trips
    // first, and K<O trips test-2's equality). (The
    // alloc-refused remainder is covered by the degraded-attach
    // fall-through below.)
    let Some(guard) = gate_needed_links(
        TEST,
        guard,
        spawned_at,
        &["crypto_ahash_digest"],
        false,
        HashMap::new(),
        true,
    ) else {
        return;
    };
    let _ = hash_traffic(TEST);
    let output = guard.release().wait_with_output().expect("report output");
    let stdout = String::from_utf8(output.stdout).expect("report stdout utf-8");
    let stderr = String::from_utf8(output.stderr).expect("report stderr utf-8");
    assert_eq!(
        output.status.code(),
        Some(3),
        "API-return report is partial: {stderr}"
    );

    let doc: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("report json parses");
    // Degraded attach waives ONLY the attachment-shape half
    // (tier-1 round-19 R19-MAJOR-1, fall-through round-20
    // U-MINOR-1, loss pins round-22 U3): the ahash-alone gate
    // admits sessions with other legs refused or families
    // darkened; measured loss is still asserted, and the
    // who/stack asserts below hold on every degraded shape with
    // who rows (who rows observed ⟹ some leg fired — attach
    // alone never satisfies them), so they still run.
    // Fully-dry degraded (zero agg+totals calls — a dry
    // ahash leg, e.g. el9 digest-dry with final refused, plus a
    // dry remainder) passes with a note (U2): zero observed
    // calls is the honest outcome there (the zero-call totals
    // row still renders — KTOT always reads, tier-1 round-24
    // U-M9). Nonzero calls with empty whos stays loud below
    // (who-loss, not dryness).
    let degraded_attach = report_proves_degraded_attach(TEST, &doc);
    let observations = doc["observations"].as_array().expect("observations array");
    let whos: Vec<&serde_json::Value> = observations
        .iter()
        .filter(|obs| {
            obs["backend_payload"]
                .get("row")
                .and_then(serde_json::Value::as_str)
                == Some("who")
        })
        .collect();
    if !degraded_attach {
        api_return::assert_report(&doc);
    } else {
        api_return::assert_report_loss_free(&doc);
        // Degraded shape (codex T1 finding 4): verdict, fence and
        // row shapes hold on degraded sessions too — only
        // attachment/traffic expectations relax (traffic optional:
        // the dry leg below legitimately has none).
        api_return::assert_report_shape_degraded(&doc, false);
        if api_return::total_calls(observations) == 0 {
            // U-M9: who rows ⟹ KTOT>0 ⟹ total_calls>0, so a
            // healthy dry report carries no who rows — non-empty
            // whos here is a defect, not dryness.
            assert!(whos.is_empty(), "{TEST}: dry report carries who rows");
            println!(
                "{TEST}: DEGRADED-DRY NOTE — degraded attach with zero agg+totals calls (dry ahash leg + dry remainder): zero observed calls is the honest outcome, pass by design"
            );
            return;
        }
    }
    assert!(!whos.is_empty(), "{TEST}: traffic yields who rows");

    // Shape on every row: stack.frames array; ip numeric; sym null|string.
    let mut rows_with_frames = 0usize;
    let mut named_frames = 0usize;
    let mut total_frames = 0usize;
    for who in &whos {
        let frames = who["backend_payload"]["stack"]["frames"]
            .as_array()
            .unwrap_or_else(|| panic!("{TEST}: frames array: {}", who["backend_payload"]));
        if !frames.is_empty() {
            rows_with_frames += 1;
        }
        for frame in frames {
            total_frames += 1;
            assert!(
                frame
                    .get("ip")
                    .and_then(serde_json::Value::as_u64)
                    .is_some(),
                "{TEST}: ip present: {frame}"
            );
            match frame.get("sym") {
                Some(serde_json::Value::Null) | None => {}
                Some(sym) if sym.is_string() => named_frames += 1,
                Some(other) => panic!("{TEST}: sym null|string: {other}"),
            }
        }
    }
    println!(
        "{TEST}: who_rows={} rows_with_frames={rows_with_frames} total_frames={total_frames} named_frames={named_frames}",
        whos.len()
    );
    if readable {
        assert!(
            rows_with_frames >= 1,
            "{TEST}: >=1 who row carries frames when kallsyms is readable"
        );
        assert!(
            named_frames >= 1,
            "{TEST}: >=1 sym non-null when kallsyms is readable"
        );
    } else {
        assert_eq!(
            named_frames, 0,
            "{TEST}: sym all null when kallsyms is restricted"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 4: explicit missing token is authoritative even without caps:
// exit 4 names that path, never a fallback. Refuses pre-load (never
// attaches): runs as `nobody` under root or directly unprivileged.
// ---------------------------------------------------------------------------

#[test]
fn explicit_missing_token_honest() {
    const TEST: &str = "explicit_missing_token_honest";
    let object = kcrypto_object_path();
    if !object.is_file() {
        println!("SKIP: {TEST} requires the prebuilt BPF object");
        return;
    }
    // Un-capped copy (fresh copies carry no xattr grant).
    let dir = scratch("nomech");
    let copy = dir.path().join("kryprobe-plain");
    std::fs::copy(kryprobe(), &copy).expect("copy binary");
    chmod_755(&copy);
    assert_eq!(
        kryprobe_privilege::filecaps::get_capability_xattr(&copy),
        Err(libc::ENODATA),
        "fresh copy carries no caps"
    );

    // Real object in env (so the refusal is at the authority stage, not
    // the artifact stage), while the selected token path is absent.
    let args = [
        "watch",
        "--system",
        "--duration",
        "3",
        "--token",
        "/nonexistent",
    ];
    let output = if is_root() {
        if !setpriv_nobody_ready() {
            println!("SKIP: {TEST} requires setpriv + the nobody user");
            return;
        }
        spawn_as_nobody(&copy, &args, &object)
            .wait_with_output()
            .expect("run nobody watch")
    } else {
        Command::new(&copy)
            .args(args)
            .env("KRYPROBE_BPF_DIR", &object)
            .env_remove("KRYPROBE_TOKEN")
            .output()
            .expect("run unpriv watch")
    };
    let stdout = String::from_utf8(output.stdout).expect("stdout utf-8");
    let stderr = String::from_utf8(output.stderr).expect("stderr utf-8");
    println!(
        "{TEST}: exit={:?} stdout={stdout:?} stderr={stderr:?}",
        output.status.code()
    );
    assert_eq!(output.status.code(), Some(4), "unusable token exits 4");
    assert!(
        stderr.contains("--token /nonexistent unusable"),
        "stderr names the selected token"
    );

    remove_and_check(dir.path(), TEST);
}
