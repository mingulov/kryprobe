// SPDX-License-Identifier: GPL-3.0-or-later
//! v0.5.0 P2E container display names: the r4 Phase 2 container-name
//! cases over the real helper subprocess as an ordinary user — valid
//! metadata emits the bounded names record, and every other binding
//! shape (missing, stale, malformed) serves without one, so rows
//! keep numeric identity; the namespace-relative hint stays unnamed
//! while a covering-validity control names. Fixture proc
//! and cgroup trees are built per test under the system temp dir
//! (unique names, removed afterwards); nothing here needs root,
//! runtime services, or network. Helper refusal (the sixth r4 case)
//! pins at the CLI finish boundary, where the refused serve degrades
//! to numeric rows with an evidence-driven exit.

use kryprobe_core::workload::{
    AttributionStatus, SnapshotKey, SnapshotRequest, SnapshotResponse, decode_response,
};
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[path = "support/mod.rs"]
mod support;

const SESSION: &str = "0123456789abcdef0123456789abcdef";
const OS_RELEASE: &str = "7.0.0-test";
const BOOT_ID: &str = "test-boot-id-001";
const KERNEL_A: &str = "7.0.0-test/test-boot-id-001";

fn helper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kryprobe-workload-helper"))
}

fn scratch_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "kwh-p2e-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("wall clock")
            .as_nanos()
    ))
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("fixture parent");
    }
    fs::write(path, bytes).expect("fixture write");
}

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn create(tag: &str) -> Self {
        let dir = scratch_dir(tag);
        write_file(
            &dir.join("proc/sys/kernel/osrelease"),
            format!("{OS_RELEASE}\n").as_bytes(),
        );
        write_file(
            &dir.join("proc/sys/kernel/random/boot_id"),
            format!("{BOOT_ID}\n").as_bytes(),
        );
        write_file(&dir.join("proc/uptime"), b"100.00 200.00\n");
        fs::create_dir_all(dir.join("cgroup")).expect("cgroup root");
        Self { dir }
    }

    fn proc_root(&self) -> PathBuf {
        self.dir.join("proc")
    }

    fn cgroup_root(&self) -> PathBuf {
        self.dir.join("cgroup")
    }

    fn cgroup_dir(&self, rel: &str) -> u64 {
        let path = self.cgroup_root().join(rel);
        fs::create_dir_all(&path).expect("cgroup dir");
        fs::metadata(&path).expect("cgroup stat").ino()
    }

    fn pid(&self, tgid: u32, cgroup_hint: &str, start_ticks: u64) {
        let base = self.proc_root().join(tgid.to_string());
        write_file(
            &base.join("cgroup"),
            format!("0::{cgroup_hint}\n").as_bytes(),
        );
        write_file(
            &base.join("stat"),
            format!(
                "{tgid} (fixture-proc) R 1 1 1 0 -1 4194304 10 0 0 0 5 5 0 0 20 0 2 0 {start_ticks} 0 0\n"
            )
            .as_bytes(),
        );
    }

    fn metadata_file(&self, name: &str, body: &str) -> PathBuf {
        let path = self.dir.join(name);
        write_file(&path, body.as_bytes());
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn key(cgroup: u64, tgid: u32) -> SnapshotKey {
    SnapshotKey {
        kernel_scope: KERNEL_A.to_string(),
        cgroup,
        tgid,
        start_ns: 555,
    }
}

fn request_json_with_capture(keys: &[SnapshotKey], start_ns: u64, end_ns: u64) -> Vec<u8> {
    let request = SnapshotRequest {
        session_id: SESSION.to_string(),
        keys: keys.to_vec(),
        capture_interval: Some(kryprobe_core::workload::SnapshotInterval { start_ns, end_ns }),
    };
    serde_json::to_vec(&request).expect("request encodes")
}

fn metadata_json(entries_json: &str) -> String {
    format!(
        r#"{{"collector":"p2e-fixture-v1","snapshot_interval":{{"start_ns":1000,"end_ns":2000}},"kernel_identity":{{"known":{KERNEL_A:?}}},"entries":[{entries_json}]}}"#
    )
}

fn entry(cgroup: u64, status: &str, validity_json: Option<&str>) -> String {
    let validity = validity_json.unwrap_or("null");
    format!(
        r#"{{"container":{{"runtime":"docker://host-a","id":"70f16eb35cd4991d07a1545beb8522e7f3f59b6642aa2f2afecff68f2be2eb57","lifetime":"life-a"}},"display_name":"web-0","cgroup_id":{cgroup},"binding":{{"method":"metadata_file","source":"operator_metadata_file","status":"{status}","validity":{validity}}}}}"#
    )
}

struct Run {
    status: i32,
    stdout: Vec<u8>,
    stderr: String,
}

fn run_helper(args: &[&str], stdin_bytes: &[u8]) -> Run {
    support::scrub_inherited_fds();
    let mut child = Command::new(helper_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("helper spawns as ordinary user");
    child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(stdin_bytes)
        .expect("stdin writes (P2E serves read stdin: no raced refusal)");
    let output = child.wait_with_output().expect("helper reaped");
    Run {
        status: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn run_serve(fixture: &Fixture, metadata: Option<&Path>, stdin_bytes: &[u8]) -> Run {
    let proc_root = fixture.proc_root();
    let cgroup_root = fixture.cgroup_root();
    let proc_arg = proc_root.to_string_lossy().into_owned();
    let cgroup_arg = cgroup_root.to_string_lossy().into_owned();
    let mut owned: Vec<String> = vec![
        "--proc-root".to_string(),
        proc_arg,
        "--cgroup-root".to_string(),
        cgroup_arg,
    ];
    if let Some(path) = metadata {
        owned.push("--metadata".to_string());
        owned.push(path.to_string_lossy().into_owned());
    }
    let args: Vec<&str> = owned.iter().map(String::as_str).collect();
    run_helper(&args, stdin_bytes)
}

fn decode_stdout(run: &Run) -> SnapshotResponse {
    assert_eq!(run.status, 0, "expected success, stderr: {}", run.stderr);
    decode_response(&run.stdout).expect("stdout is a valid SnapshotResponse")
}

fn stderr_error(run: &Run) -> String {
    assert_ne!(run.status, 0, "expected refusal");
    assert!(
        run.stdout.is_empty(),
        "refusal must not emit a partial response"
    );
    for line in run.stderr.lines() {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line)
            && let Some(name) = value.get("error").and_then(|e| e.as_str())
        {
            return name.to_string();
        }
    }
    panic!("no JSON error line in stderr: {}", run.stderr);
}

/// stderr lines carrying the names marker (normally zero or one).
fn names_lines(stderr: &str) -> Vec<&str> {
    stderr
        .lines()
        .filter(|line| line.contains("display_names"))
        .collect()
}

#[test]
fn valid_metadata_emits_names_record() {
    let fixture = Fixture::create("valid");
    let live = fixture.cgroup_dir("live-group");
    let meta = fixture.metadata_file(
        "meta.json",
        &metadata_json(&entry(
            live,
            "asserted",
            Some(r#"{"start_ns":500,"end_ns":2500,"clock":"monotonic_boot"}"#),
        )),
    );
    let run = run_serve(
        &fixture,
        Some(&meta),
        &request_json_with_capture(&[key(live, 4242)], 1000, 2000),
    );
    let response = decode_stdout(&run);
    assert_eq!(
        response.associations[0].evidence.status,
        AttributionStatus::Asserted
    );
    let lines = names_lines(&run.stderr);
    assert_eq!(
        lines,
        vec![format!(
            r#"{{"display_names":{{"{live}":"web-0"}},"omitted":0}}"#
        )],
        "exactly one exact names record, stderr: {}",
        run.stderr
    );
}

#[test]
fn missing_binding_emits_no_record() {
    let fixture = Fixture::create("missing");
    let meta = fixture.metadata_file("meta.json", &metadata_json(""));
    let run = run_serve(
        &fixture,
        Some(&meta),
        &request_json_with_capture(&[key(43812, 4242)], 1000, 2000),
    );
    let response = decode_stdout(&run);
    assert_eq!(
        response.associations[0].evidence.status,
        AttributionStatus::Unresolved
    );
    assert!(
        names_lines(&run.stderr).is_empty(),
        "missing bindings stay numeric, stderr: {}",
        run.stderr
    );
}

#[test]
fn stale_binding_keeps_identity_without_record() {
    let fixture = Fixture::create("stale");
    let live = fixture.cgroup_dir("live-group");
    let meta = fixture.metadata_file(
        "meta.json",
        &metadata_json(&entry(
            live,
            "asserted",
            Some(r#"{"start_ns":100,"end_ns":200,"clock":"monotonic_boot"}"#),
        )),
    );
    let run = run_serve(
        &fixture,
        Some(&meta),
        &request_json_with_capture(&[key(live, 4242)], 1000, 2000),
    );
    let response = decode_stdout(&run);
    assert_eq!(
        response.associations[0].evidence.status,
        AttributionStatus::Stale
    );
    assert!(
        response.associations[0].identity.container.is_some(),
        "stale keeps its asserted identity"
    );
    assert!(
        names_lines(&run.stderr).is_empty(),
        "stale bindings stay numeric, stderr: {}",
        run.stderr
    );
}

#[test]
fn malformed_metadata_refuses_without_record() {
    let fixture = Fixture::create("malformed");
    let request = request_json_with_capture(&[key(43812, 4242)], 1000, 2000);
    for (name, body) in [
        ("garbage.json", "{definitely not json".to_string()),
        (
            "overreach.json",
            metadata_json(&entry(43812, "verified", None)),
        ),
    ] {
        let meta = fixture.metadata_file(name, &body);
        // Refusals exit before reading stdin: hand-roll the spawn so
        // an EPIPE on the raced write still reaps and asserts.
        support::scrub_inherited_fds();
        let mut child = Command::new(helper_bin())
            .arg("--proc-root")
            .arg(fixture.proc_root())
            .arg("--cgroup-root")
            .arg(fixture.cgroup_root())
            .arg("--metadata")
            .arg(&meta)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("helper spawns");
        let _ = child
            .stdin
            .as_mut()
            .expect("stdin piped")
            .write_all(&request);
        let output = child.wait_with_output().expect("helper reaped");
        let run = Run {
            status: output.status.code().unwrap_or(-1),
            stdout: output.stdout,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        };
        assert_eq!(stderr_error(&run), "parse_failed", "case {name}");
        assert!(
            names_lines(&run.stderr).is_empty(),
            "refusals emit no record, case {name}, stderr: {}",
            run.stderr
        );
    }
}

/// Parse the `{"helper_counters":{...}}` record out of stderr.
fn helper_counters(stderr: &str) -> serde_json::Value {
    for line in stderr.lines() {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line)
            && let Some(counters) = value.get("helper_counters")
        {
            return counters.clone();
        }
    }
    panic!("no helper_counters record in stderr: {stderr}");
}

#[test]
fn namespace_relative_hint_stays_unnamed_while_control_names() {
    let fixture = Fixture::create("namespace");
    let live = fixture.cgroup_dir("live-group");
    // The control entry carries covering validity over the counted
    // capture, so it asserts and names (proving the serve is healthy
    // and naming works); the namespace-relative pid's key stays
    // unresolved and unnamed because its hint refuses before any
    // scan. The scan-absence counters prove the hint path decides:
    // removing hint checking lets the key scan and tombstone.
    fixture.pid(1001, "/live-group", 7);
    fixture.pid(1002, "relative-scope/abc", 9);
    let meta = fixture.metadata_file(
        "meta.json",
        &metadata_json(&format!(
            "{},{}",
            entry(
                live,
                "asserted",
                Some(r#"{"start_ns":500,"end_ns":2500,"clock":"monotonic_boot"}"#),
            ),
            entry(999991, "asserted", None)
        )),
    );
    let run = run_serve(
        &fixture,
        Some(&meta),
        &request_json_with_capture(&[key(live, 1001), key(999991, 1002)], 1000, 2000),
    );
    let response = decode_stdout(&run);
    assert_eq!(response.associations.len(), 2);
    assert_eq!(
        response.associations[0].evidence.status,
        AttributionStatus::Asserted,
        "control asserts"
    );
    assert_eq!(
        response.associations[1].evidence.status,
        AttributionStatus::Unresolved,
        "refused hint stays unresolved"
    );
    // Exactly one exact names record, for the control only.
    let lines = names_lines(&run.stderr);
    assert_eq!(
        lines,
        vec![format!(
            r#"{{"display_names":{{"{live}":"web-0"}},"omitted":0}}"#
        )],
        "control names, refused hint stays unnamed, stderr: {}",
        run.stderr
    );
    // The refused hint never reaches the scan: no positive insert,
    // no tombstone (removing hint checking scans 999991 and
    // tombstones it — the mutant this pins against).
    let counters = helper_counters(&run.stderr);
    assert_eq!(counters["inserts"].as_u64(), Some(0));
    assert_eq!(counters["tombstone_inserts"].as_u64(), Some(0));
}
