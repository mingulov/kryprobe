// SPDX-License-Identifier: GPL-3.0-or-later
//! Boot-unit legs through the built CLI (all unprivileged — no
//! BPF, no guest).
//!
//! - `units_*`: the checked-in unit files are byte-identical goldens
//!   of `boot units --prefix /usr/local`; prefix/out-dir honored.
//! - `capture_*`: arg validation plus the deterministic typed-error
//!   shape (`--token` at a missing path refuses closed, exit 4, on
//!   every host — even as root with objects built).
//! - `finalize_*`: the timeout-kill shape synthesizes an explicit
//!   incomplete receipt through the CLI; finalize always exits 0.
//! - `persist_*`: the CLI round-trips a seeded rundir into a hashed
//!   storedir; a second boot preserves the first boot's files.

use std::path::PathBuf;
use std::process::Command;

const BOOT_ID: &str = "11111111-2222-3333-4444-555555555555";
const BOOT_ID_2: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn kryprobe() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kryprobe"))
}

fn scratch(tag: &str) -> kryprobe_testkit::TempDir {
    kryprobe_testkit::TempDir::named(&format!("boot-it-{tag}")).expect("temp dir")
}

/// Splits `boot units` stdout into `(capture, persist)` at the
/// `# === … ===` separators.
fn split_units_stdout(text: &str) -> (String, String) {
    let mut capture = String::new();
    let mut persist = String::new();
    let mut current: Option<&mut String> = None;
    for line in text.lines() {
        if line == "# === kryprobe-boot.service ===" {
            current = Some(&mut capture);
            continue;
        }
        if line == "# === kryprobe-boot-persist.service ===" {
            current = Some(&mut persist);
            continue;
        }
        if let Some(out) = current.as_mut() {
            out.push_str(line);
            out.push('\n');
        }
    }
    (capture, persist)
}

#[test]
fn units_golden_matches_packaging() {
    let out = kryprobe()
        .args(["boot", "units", "--prefix", "/usr/local"])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (capture, persist) = split_units_stdout(&String::from_utf8(out.stdout).expect("utf8"));
    assert!(!capture.is_empty() && !persist.is_empty());
    let dir = workspace_root().join("packaging/systemd");
    assert_eq!(
        capture,
        std::fs::read_to_string(dir.join("kryprobe-boot.service")).expect("read"),
        "checked-in capture unit is the generator golden"
    );
    assert_eq!(
        persist,
        std::fs::read_to_string(dir.join("kryprobe-boot-persist.service")).expect("read"),
        "checked-in persist unit is the generator golden"
    );
}

#[test]
fn units_prefix_and_out_dir() {
    // A custom prefix rewrites both Exec lines.
    let out = kryprobe()
        .args(["boot", "units", "--prefix", "/opt/k"])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    let (capture, persist) = split_units_stdout(&String::from_utf8(out.stdout).expect("utf8"));
    assert!(capture.contains("ExecStart=/opt/k/bin/kryprobe boot capture"));
    assert!(capture.contains("ExecStopPost=/opt/k/bin/kryprobe boot finalize"));
    assert!(capture.contains(
        "ExecStopPost=-/usr/bin/systemctl start --no-block kryprobe-boot-persist.service"
    ));
    assert!(persist.contains("ExecStart=/opt/k/bin/kryprobe boot persist"));
    assert!(
        !persist.contains("WantedBy="),
        "trigger-only persist is never boot-enabled"
    );
    assert!(!capture.contains("/usr/local"));
    // --out-dir writes both files, byte-equal to the stdout form.
    let dir = scratch("units");
    let target = dir.path().join("units");
    std::fs::create_dir(&target).expect("mkdir");
    let out = kryprobe()
        .args([
            "boot",
            "units",
            "--prefix",
            "/opt/k",
            "--out-dir",
            &target.to_string_lossy(),
        ])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(target.join("kryprobe-boot.service")).expect("read"),
        capture
    );
    assert_eq!(
        std::fs::read_to_string(target.join("kryprobe-boot-persist.service")).expect("read"),
        persist
    );
}

#[test]
fn only_generated_units_are_world_readable_under_private_umask() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let scratch = scratch("unit-mode");
    let p = scratch.path();
    let sentinel = p.join("capture.json");
    std::fs::write(&sentinel, "private capture").unwrap();
    std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Replacement must rename a new inode, never chmod through the previous
    // unit path. Also cover replacing a 0600 file made by older versions.
    symlink(&sentinel, p.join("kryprobe-boot.service")).unwrap();
    let persist = p.join("kryprobe-boot-persist.service");
    std::fs::write(&persist, "old unit").unwrap();
    std::fs::set_permissions(&persist, std::fs::Permissions::from_mode(0o600)).unwrap();
    let run = Command::new("sh")
        .args([
            "-c",
            "umask 077; exec \"$1\" boot units --out-dir \"$2\"",
            "sh",
            env!("CARGO_BIN_EXE_kryprobe"),
        ])
        .arg(p)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    for name in ["kryprobe-boot.service", "kryprobe-boot-persist.service"] {
        let m = std::fs::symlink_metadata(p.join(name)).unwrap();
        assert!(m.is_file());
        assert_eq!(m.permissions().mode() & 0o7777, 0o644, "{name}");
    }
    assert_eq!(
        std::fs::read_to_string(&sentinel).unwrap(),
        "private capture"
    );
    assert_eq!(
        std::fs::metadata(&sentinel).unwrap().permissions().mode() & 0o7777,
        0o600
    );
}

#[test]
fn units_space_prefix_quotes_exe() {
    // A space-containing prefix (accepted by `install.sh`) renders
    // runnable quoted command lines — never a bare split path.
    let out = kryprobe()
        .args(["boot", "units", "--prefix", "/opt/my dir"])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    let (capture, persist) = split_units_stdout(&String::from_utf8(out.stdout).expect("utf8"));
    assert!(
        capture.contains("ExecStart=\"/opt/my dir/bin/kryprobe\" boot capture --duration 30"),
        "{capture}"
    );
    assert!(
        capture.contains("ExecStopPost=\"/opt/my dir/bin/kryprobe\" boot finalize"),
        "{capture}"
    );
    assert!(
        persist.contains("ExecStart=\"/opt/my dir/bin/kryprobe\" boot persist"),
        "{persist}"
    );
}

#[test]
fn boot_arg_validation() {
    for args in [
        vec!["boot"],
        vec!["boot", "bogus"],
        vec!["boot", "capture", "--duration", "0"],
        vec!["boot", "capture", "--duration", "99999"],
        vec!["boot", "capture", "--duration", "x"],
        vec!["boot", "capture", "--boot-id", "../escape"],
        vec!["boot", "capture", "--duration", "5", "--duration", "6"],
        vec!["boot", "capture", "--prefix", "/x"],
        vec!["boot", "finalize", "--duration", "5"],
        vec!["boot", "persist", "--token", "/x"],
        vec!["boot", "units", "--prefix", "relative"],
        // Control bytes would inject unit directives (no quoting
        // survives a newline) — usage, not a generated file.
        vec!["boot", "units", "--prefix", "/a\nb"],
        vec!["boot", "units", "--prefix", "/a\tb"],
        // An apostrophe quotes correctly but PID 1 rejects the unit
        // at load — usage, not an unloadable file.
        vec!["boot", "units", "--prefix", "/opt/o'brien"],
        // Fix 7'': `"` (proven bad-setting live) and `\`
        // (verify-fatal) share the apostrophe fate — usage too.
        vec!["boot", "units", "--prefix", "/opt/a\"b"],
        vec!["boot", "units", "--prefix", "/opt/a\\b"],
        vec!["boot", "units", "--prefix", "/a", "--prefix", "/b"],
        vec!["boot", "units", "--out-dir", "/nonexistent-kryprobe-dir"],
    ] {
        let out = kryprobe().args(&args).output().expect("spawn");
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} is usage: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn boot_help_names_all_legs() {
    let out = kryprobe().args(["boot", "--help"]).output().expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).expect("utf8");
    for word in ["capture", "finalize", "persist", "units"] {
        assert!(text.contains(word), "{text}");
    }
    let out = kryprobe().arg("--help").output().expect("spawn");
    assert!(
        String::from_utf8(out.stdout)
            .expect("utf8")
            .contains("boot capture|finalize|persist|units")
    );
}

#[test]
fn capture_missing_token_refuses_closed_with_handoff() {
    // Deterministic on every host: an explicit missing token pin
    // refuses closed (exit 4) before any attach — even as root with
    // objects built — leaving failure.txt and null timing, and no
    // session (finalize owns synthesis).
    let dir = scratch("capture");
    let run = dir.path().join("run");
    let store = dir.path().join("store");
    let out = kryprobe()
        .args([
            "boot",
            "capture",
            "--token",
            "/nonexistent-kryprobe-explicit-token",
            "--run-root",
            &run.to_string_lossy(),
            "--store-root",
            &store.to_string_lossy(),
            "--boot-id",
            BOOT_ID,
            "--duration",
            "2",
        ])
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rundir = run.join(BOOT_ID);
    assert!(rundir.join("failure.txt").is_file());
    assert!(rundir.join("timing.json").is_file());
    assert!(rundir.join("started_ns").is_file());
    assert!(!rundir.join("session.json").exists());
    let failure = std::fs::read_to_string(rundir.join("failure.txt")).expect("read");
    assert!(failure.contains("EXIT=4"), "{failure}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unusable"), "{stderr}");
    assert!(
        stderr.contains("notify skipped") || stderr.contains("notified READY"),
        "ordering released exactly once: {stderr}"
    );
}

#[test]
fn capture_induction_stall_flows_from_env() {
    // Fix 4(a) plumbing: the induction-only stall var flows through
    // `boot capture` into the leg (the missing-token shape keeps its
    // exit 4 — the stall precedes the typed refusal and notes loudly).
    let dir = scratch("capture-stall");
    let run = dir.path().join("run");
    let store = dir.path().join("store");
    let out = kryprobe()
        .args([
            "boot",
            "capture",
            "--token",
            "/nonexistent-kryprobe-explicit-token",
            "--run-root",
            &run.to_string_lossy(),
            "--store-root",
            &store.to_string_lossy(),
            "--boot-id",
            BOOT_ID,
            "--duration",
            "2",
        ])
        .env("KRYPROBE_BOOT_INDUCTION_STALL_MS", "50")
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("induction stall"), "{stderr}");
    assert!(run.join(BOOT_ID).join("started_ns").is_file());
}

#[test]
fn capture_malformed_induction_stall_is_usage() {
    // Fix 4(a): a malformed stall value is operator input error (exit
    // 2, like a malformed boot id) — never a silent no-stall leg.
    let dir = scratch("capture-stall-bad");
    // (Empty follows the `BOOT_ENV_*` convention — empty means unset,
    // not malformed — so it is not in this list.)
    for bad in [
        "abc",
        "0",
        "-5",
        "50 ",
        "3600001",
        "99999999999999999999999",
    ] {
        let out = kryprobe()
            .args([
                "boot",
                "capture",
                "--token",
                "/nonexistent-kryprobe-explicit-token",
                "--run-root",
                &dir.path().join("run").to_string_lossy(),
                "--store-root",
                &dir.path().join("store").to_string_lossy(),
                "--boot-id",
                BOOT_ID,
                "--duration",
                "2",
            ])
            .env("KRYPROBE_BOOT_INDUCTION_STALL_MS", bad)
            .output()
            .expect("spawn");
        assert_eq!(
            out.status.code(),
            Some(2),
            "{bad:?} is usage: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn capture_non_utf8_induction_stall_is_usage() {
    // RR4 minor 4: a non-UTF-8 stall value mapped to absence (a silent
    // no-stall leg). Post-fix it is operator input error (exit 2)
    // before anything is written.
    use std::os::unix::ffi::OsStrExt;
    let dir = scratch("capture-stall-nonutf8");
    let run = dir.path().join("run");
    let store = dir.path().join("store");
    let out = kryprobe()
        .args([
            "boot",
            "capture",
            "--token",
            "/nonexistent-kryprobe-explicit-token",
            "--run-root",
            &run.to_string_lossy(),
            "--store-root",
            &store.to_string_lossy(),
            "--boot-id",
            BOOT_ID,
            "--duration",
            "2",
        ])
        .env(
            "KRYPROBE_BOOT_INDUCTION_STALL_MS",
            std::ffi::OsStr::from_bytes(b"\xff\xfe"),
        )
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(2),
        "non-UTF-8 stall is usage: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !run.join(BOOT_ID).exists(),
        "nothing is written before the usage refusal"
    );
}

#[test]
fn capture_bad_env_boot_id_is_usage() {
    let dir = scratch("capture-env");
    let out = kryprobe()
        .args(["boot", "capture", "--duration", "2"])
        .env("KRYPROBE_BOOT_RUN_ROOT", dir.path().join("run"))
        .env("KRYPROBE_BOOT_STORE_ROOT", dir.path().join("store"))
        .env("KRYPROBE_BOOT_ID", "../escape")
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn finalize_timeout_shape_synthesizes_receipt() {
    // The systemd-kill shape: only the t0 stamp survives; finalize
    // (as ExecStopPost would, with the timeout verdict) synthesizes
    // the explicit incomplete receipt and persists the verdict.
    let dir = scratch("finalize");
    let run = dir.path().join("run");
    let store = dir.path().join("store");
    std::fs::create_dir_all(run.join(BOOT_ID)).expect("mkdir");
    std::fs::write(run.join(BOOT_ID).join("started_ns"), "1000000\n").expect("write");
    let out = kryprobe()
        .args([
            "boot",
            "finalize",
            "--run-root",
            &run.to_string_lossy(),
            "--store-root",
            &store.to_string_lossy(),
            "--boot-id",
            BOOT_ID,
        ])
        .env("SERVICE_RESULT", "timeout")
        .env("EXIT_CODE", "killed")
        .env("EXIT_STATUS", "TERM")
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rundir = run.join(BOOT_ID);
    let session = kryprobe_report::ApiReturnSession::from_bytes(
        &std::fs::read(rundir.join("session.json")).expect("read"),
    )
    .expect("synthesized session replays as v1");
    assert_eq!(session.readiness.live_since_ns, None);
    assert!(
        session
            .readiness
            .failure_reason
            .as_deref()
            .unwrap_or_default()
            .starts_with("canary_timeout:seen=0,elapsed_ms="),
        "{:?}",
        session.readiness.failure_reason
    );
    let service = std::fs::read_to_string(rundir.join("service-result.txt")).expect("read");
    assert!(service.contains("SERVICE_RESULT=timeout"), "{service}");
    assert!(service.contains("SYNTHESIZED=1"), "{service}");
}

#[test]
fn finalize_never_fails_boot() {
    // Even a broken layout exits 0 (loudly): boot continues.
    let dir = scratch("finalize-zero");
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"x").expect("write");
    let out = kryprobe()
        .args([
            "boot",
            "finalize",
            "--run-root",
            &blocker.to_string_lossy(),
            "--boot-id",
            BOOT_ID,
        ])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&out.stderr).is_empty());
}

#[test]
fn persist_roundtrip_hashes_and_second_boot() {
    let dir = scratch("persist");
    let run = dir.path().join("run");
    let store = dir.path().join("store");
    for boot_id in [BOOT_ID, BOOT_ID_2] {
        // Seed rundir via the finalize leg (real session bytes).
        std::fs::create_dir_all(run.join(boot_id)).expect("mkdir");
        std::fs::write(run.join(boot_id).join("started_ns"), "1000000\n").expect("write");
        let out = kryprobe()
            .args([
                "boot",
                "finalize",
                "--run-root",
                &run.to_string_lossy(),
                "--store-root",
                &store.to_string_lossy(),
                "--boot-id",
                boot_id,
            ])
            .env("SERVICE_RESULT", "exit-code")
            .env("EXIT_CODE", "exited")
            .env("EXIT_STATUS", "4")
            .output()
            .expect("spawn");
        assert_eq!(out.status.code(), Some(0));
        let out = kryprobe()
            .args([
                "boot",
                "persist",
                "--run-root",
                &run.to_string_lossy(),
                "--store-root",
                &store.to_string_lossy(),
                "--boot-id",
                boot_id,
            ])
            .output()
            .expect("spawn");
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Both boots persist side by side; the first survives the second.
    let first = std::fs::read(store.join(BOOT_ID).join("session.json")).expect("read");
    let second = std::fs::read(store.join(BOOT_ID_2).join("session.json")).expect("read");
    assert!(!first.is_empty() && !second.is_empty());
    for boot_id in [BOOT_ID, BOOT_ID_2] {
        // The sums verify with the system checker, in-dir.
        let out = Command::new("sha256sum")
            .arg("-c")
            .arg("SHA256SUMS")
            .current_dir(store.join(boot_id))
            .output()
            .expect("spawn");
        assert!(
            out.status.success(),
            "{}: {}",
            boot_id,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Running persist again must not put evidence that is already
/// stored at risk: an interruption used to leave a truncated
/// `session.json` where a verified one had been.
#[test]
fn interrupted_repeat_persist_keeps_the_stored_evidence() {
    let dir = scratch("persist-repeat");
    let run = dir.path().join("run");
    let store = dir.path().join("store");
    std::fs::create_dir_all(run.join(BOOT_ID)).expect("mkdir");
    std::fs::write(run.join(BOOT_ID).join("started_ns"), "1000000\n").expect("write");
    let leg = |leg: &str, limit: &str| {
        Command::new("sh")
            .args(["-c", &format!("{limit} exec \"$@\""), "sh"])
            .arg(env!("CARGO_BIN_EXE_kryprobe"))
            .args(["boot", leg, "--boot-id", BOOT_ID, "--run-root"])
            .arg(&run)
            .arg("--store-root")
            .arg(&store)
            .env("SERVICE_RESULT", "exit-code")
            .env("EXIT_CODE", "exited")
            .env("EXIT_STATUS", "4")
            .output()
            .expect("spawn")
    };
    assert!(leg("finalize", "").status.success());
    assert!(leg("persist", "").status.success());
    let session = store.join(BOOT_ID).join("session.json");
    let stored = std::fs::read(&session).expect("stored session");
    // One block: no file of the session's size can be written.
    assert!(stored.len() > 512);
    leg("persist", "ulimit -c 0; ulimit -f 1;");
    assert_eq!(std::fs::read(&session).expect("still stored"), stored);
    assert!(leg("persist", "").status.success());
}

#[test]
fn persist_missing_rundir_fails() {
    let dir = scratch("persist-missing");
    let out = kryprobe()
        .args([
            "boot",
            "persist",
            "--run-root",
            &dir.path().join("run").to_string_lossy(),
            "--store-root",
            &dir.path().join("store").to_string_lossy(),
            "--boot-id",
            BOOT_ID,
        ])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(1));
}
