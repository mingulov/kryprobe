// SPDX-License-Identifier: GPL-3.0-or-later
//! T10: CLI end-to-end (spawns the `kryprobe` binary) + parser unit tests.

use kryprobe_testkit::assert_golden;
use std::path::PathBuf;
use std::process::{Command, Output};

#[path = "support/api_return.rs"]
mod api_return;

fn kryprobe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kryprobe"))
}

fn run(args: &[&str]) -> Output {
    Command::new(kryprobe())
        .args(args)
        .output()
        .expect("spawn kryprobe")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout utf-8")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr utf-8")
}

fn golden_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/goldens")
        .join(name)
}

#[test]
fn version_exact_case() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    let want = "kryprobe 0.9.0\n";
    assert_eq!(stdout_of(&output), want);
}

#[test]
fn help_case() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    assert!(stdout_of(&output).contains("usage:"));
}

/// `-h` is what people type first; it must never open a file of that name.
#[test]
fn short_help_flag_case() {
    assert_eq!(run(&["-h"]).stdout, run(&["--help"]).stdout);
    let output = run(&["report", "-h"]);
    assert!(output.status.success(), "stderr: {}", stderr_of(&output));
    assert_eq!(output.stdout, run(&["report", "--help"]).stdout);
}

/// The reason must stay on the screen: a mistake in one command shows the
/// usage of that command, not the list of all commands.
#[test]
fn usage_error_shows_only_the_command_in_question() {
    let output = run(&["report", "--system", "--out"]);
    assert_eq!(output.status.code(), Some(2));
    let text = stderr_of(&output);
    assert!(text.starts_with("report: --out needs a value\n"), "{text}");
    assert!(text.contains("usage: kryprobe report FILE"), "{text}");
    assert!(text.contains("kryprobe report --help"), "{text}");
    assert!(!text.contains("commands:"), "{text}");
    // Without a known command, the list of commands is the answer.
    for args in [&[][..], &["frobnicate"][..]] {
        assert!(stderr_of(&run(args)).contains("commands:"), "{args:?}");
    }
}

/// KryProbe's own result documents look like input for `report FILE`.
#[test]
fn replay_names_a_finished_report_case() {
    let scratch = kryprobe_testkit::TempDir::named("finished-output").unwrap();
    for (name, document) in [
        (
            "report --format json",
            r#"{"observations":[],"capture_window":{}}"#,
        ),
        (
            "library-counts",
            r#"{"schema":"kryprobe/library-entry-counts/v2"}"#,
        ),
    ] {
        let file = scratch.path().join("result.json");
        std::fs::write(&file, document).unwrap();
        let output = run(&["report", file.to_str().unwrap()]);
        assert_eq!(output.status.code(), Some(2));
        let text = stderr_of(&output);
        assert!(text.contains(&format!("the output of {name}")), "{text}");
        assert!(!text.contains("missing key"), "{text}");
    }
}

/// A file of a newer version is not a damaged file.
#[test]
fn replay_names_a_format_it_does_not_know() {
    let scratch = kryprobe_testkit::TempDir::named("newer-format").unwrap();
    let file = scratch.path().join("newer.json");
    for (schema, document) in [
        (
            "kryprobe.intervals/v2",
            "{\"record\":\"start\",\"schema\":\"kryprobe.intervals/v2\"}\n{\"record\":\"end\"}\n",
        ),
        (
            "kryprobe.workload-report.v9",
            "{\n  \"schema\": \"kryprobe.workload-report.v9\"\n}\n",
        ),
    ] {
        std::fs::write(&file, document).unwrap();
        let output = run(&["report", file.to_str().unwrap()]);
        assert_eq!(output.status.code(), Some(2));
        let text = stderr_of(&output);
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains(&format!("has the format {schema}")), "{text}");
        assert!(text.contains("newer version"), "{text}");
    }
}

/// `degraded: caps` alone does not say what to do.
#[test]
fn degraded_doctor_names_the_next_step() {
    let output = run(&["doctor"]);
    let stdout = stdout_of(&output);
    let last = stdout.lines().last().expect("doctor prints");
    if output.status.code() == Some(0) {
        assert_eq!(last, "verdict: ready");
    } else {
        assert!(last.starts_with("next: "), "{stdout}");
    }
}

#[test]
fn backends_golden_case() {
    let output = run(&["backends"]);
    assert!(output.status.success(), "stderr: {}", stderr_of(&output));
    if !btf_available() {
        // BTF-absent hosts render `kcrypto: unavailable (...)`; the golden
        // pins the BTF-present `available` render, so skip the golden here
        // (BTF-adaptive, like the doctor markers below).
        assert!(
            stdout_of(&output).contains("kcrypto: unavailable ("),
            "missing unavailable kcrypto row"
        );
        return;
    }
    assert_golden(&golden_path("backends.txt"), &output.stdout);
}

#[test]
fn backends_json_shape_case() {
    for args in [&["--json", "backends"][..], &["backends", "--json"][..]] {
        let output = run(args);
        assert!(
            output.status.success(),
            "args {args:?}: {}",
            stderr_of(&output)
        );
        let json: serde_json::Value =
            serde_json::from_str(&stdout_of(&output)).expect("backends json");
        let backends = json["backends"].as_array().expect("backends array");
        assert_eq!(backends.len(), 2);
        let ids: Vec<&str> = backends
            .iter()
            .map(|b| b["id"].as_str().expect("id"))
            .collect();
        assert_eq!(ids, ["synthetic", "kcrypto"]);
        let caps = &backends[0]["capabilities"];
        for gate in ["uprobe_multi", "cookies", "ringbuf", "btf"] {
            assert!(caps[gate].is_boolean(), "gate {gate}");
        }
        // K2.3: the live kcrypto row mirrors synthetic's capabilities shape.
        let kcrypto_caps = &backends[1]["capabilities"];
        for gate in ["uprobe_multi", "cookies", "ringbuf", "btf"] {
            assert!(kcrypto_caps[gate].is_boolean(), "kcrypto gate {gate}");
        }
    }
}

const PROBE_NAMES: [&str; 24] = [
    "kernel_release",
    "bpf_syscall",
    "map_create",
    "prog_load_minimal",
    "uprobe_multi_link_self",
    "attach_cookies",
    "ringbuf_create",
    "btf_present",
    // W8: session-kfunc capability gate, beside the BTF row it reads.
    "fsession_capable",
    "userns_create",
    "yama_scope",
    "cap_state",
    "token_create_exists",
    "file_caps_gate",
    "uretprobe_seccomp_fork",
    // K2.3: appended after the existing 14, never reordered.
    "kcrypto_symbols",
    // D4.2: core coverage row right behind the symbols row.
    "kcrypto_core",
    // Route hooks: coverage row right behind the core row.
    "kcrypto_route",
    // Review-remain (4B-H6.3): resolved object path, ahead of the
    // attach probe that consumes it.
    "kcrypto_object",
    "kcrypto_attach",
    // Which kind of probe is used on this kernel, and why.
    "probe_kind",
    "lockdown",
    // D4.6: kernel FIPS mode, informational, ahead of the
    // delegation probe that stays last.
    "fips",
    // K5: delegation probe, appended last, never reordered.
    "token_delegated",
];

/// K2.3 verdict dimensions (brief-exact spellings).
const VERDICT_DIMS: [&str; 5] = ["symbols", "caps", "btf", "attach", "object"];

fn btf_available_at(path: &std::path::Path) -> bool {
    std::fs::metadata(path).is_ok()
}

fn btf_available() -> bool {
    btf_available_at(std::path::Path::new("/sys/kernel/btf/vmlinux"))
}

#[test]
fn btf_gate_predicate_case() {
    // The golden gate is pure path-existence: a missing path maps to
    // BTF-absent (skip), an existing file maps to present (compare).
    assert!(!btf_available_at(std::path::Path::new(
        "/nonexistent-dir/kryprobe-btf-probe"
    )));
    let btf_scratch = kryprobe_testkit::TempDir::named("btf").expect("scratch dir");
    let probe = btf_scratch.path().join("vmlinux");
    std::fs::write(&probe, b"vmlinux").expect("write btf probe");
    assert!(btf_available_at(&probe));
}

#[test]
fn doctor_human_markers_case() {
    let output = run(&["doctor"]);
    let stdout = stdout_of(&output);
    for name in PROBE_NAMES {
        assert!(
            stdout.contains(&format!("probe {name}:")),
            "missing probe {name}"
        );
    }
    assert!(
        stdout.contains("backend synthetic: active (test-only)"),
        "missing synthetic row"
    );
    // ADR-0004: kernel-only scope — no p11/openssl backend rows.
    for retired in ["backend p11:", "backend openssl:"] {
        assert!(
            !stdout.contains(retired),
            "retired row {retired} still rendered"
        );
    }
    // K2.3: live kcrypto row (BTF-gated; lane hosts have BTF).
    if btf_available() {
        assert!(
            stdout.contains("backend kcrypto: available"),
            "missing live kcrypto row"
        );
    } else {
        assert!(
            stdout.contains("backend kcrypto: unavailable ("),
            "missing unavailable kcrypto row"
        );
    }
    // K2.3: coverage profile + verdict trailer (verdict value varies by
    // privilege, so the shape — not the value — is pinned here; exact
    // ready/missing mappings ride the cmd_doctor unit truth table).
    assert!(
        stdout.contains("coverage-profile: kernel-crypto-v1"),
        "missing coverage profile"
    );
    let verdict = stdout
        .lines()
        .find(|line| line.starts_with("verdict: "))
        .expect("missing verdict line");
    if verdict == "verdict: ready" {
        assert_eq!(output.status.code(), Some(0));
    } else {
        assert_eq!(output.status.code(), Some(3));
        let pieces = verdict
            .strip_prefix("verdict: degraded: ")
            .expect("bad verdict render");
        assert!(!pieces.is_empty(), "empty degraded pieces");
        for piece in pieces.split(',') {
            assert!(
                VERDICT_DIMS.contains(&piece),
                "bad verdict dimension {piece}"
            );
        }
    }
}

#[test]
fn doctor_json_shape_case() {
    let output = run(&["doctor", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout_of(&output)).expect("doctor json");
    let probes = json["probes"].as_array().expect("probes array");
    assert_eq!(probes.len(), PROBE_NAMES.len());
    for (probe, want) in probes.iter().zip(PROBE_NAMES) {
        assert_eq!(probe["name"], want);
        let outcome = probe["outcome"].as_str().expect("outcome");
        assert!(
            ["pass", "denied", "skipped", "failed"].contains(&outcome),
            "bad outcome {outcome}"
        );
        // 4B-H6.3: a passing object row names the resolved artifact.
        if want == "kcrypto_object" && outcome == "pass" {
            let detail = probe["detail"].as_str().expect("object detail");
            assert!(
                detail.ends_with("kcrypto.bpf.o"),
                "object detail names artifact: {detail}"
            );
        }
        // Volatile by shape: a passing release row names a dotted version.
        if want == "kernel_release" && outcome == "pass" {
            let detail = probe["detail"].as_str().expect("release detail");
            assert!(
                detail.contains('.') && detail.chars().any(|c| c.is_ascii_digit()),
                "release shape: {detail}"
            );
        }
        // D4.6: a passing fips row names the mode, nothing else.
        if want == "fips" && outcome == "pass" {
            let detail = probe["detail"].as_str().expect("fips detail");
            assert!(
                ["enabled", "disabled"].contains(&detail),
                "fips mode shape: {detail}"
            );
        }
    }
    assert_eq!(json["backends"].as_array().expect("backends").len(), 2);
    // K2.3: coverage profile + verdict (exact keys, brief-exact spellings).
    assert_eq!(json["coverage_profile"], "kernel-crypto-v1");
    let verdict = &json["verdict"];
    let status = verdict["status"].as_str().expect("verdict status");
    assert_eq!(
        output.status.code(),
        Some(if status == "ready" { 0 } else { 3 })
    );
    assert!(
        ["ready", "degraded"].contains(&status),
        "bad status {status}"
    );
    let missing = verdict["missing"].as_array().expect("verdict missing");
    if status == "ready" {
        assert!(missing.is_empty(), "ready with missing {missing:?}");
    } else {
        assert!(!missing.is_empty(), "degraded with empty missing");
    }
    for piece in missing {
        let piece = piece.as_str().expect("missing piece str");
        assert!(
            VERDICT_DIMS.contains(&piece),
            "bad verdict dimension {piece}"
        );
    }
}

#[test]
fn token_status_case() {
    // K5: read-only and unprivileged; the built binary carries no
    // file caps, and the pin line determines the exit on this host.
    let output = run(&["token", "status"]);
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("caps: none not-effective"),
        "caps line: {stdout:?}"
    );
    let pin_usable = match stdout.lines().find(|line| line.starts_with("pin: ")) {
        Some(line) if line.starts_with("pin: present token-verified") => true,
        Some(line)
            if line.starts_with("pin: present unreadable")
                || line.starts_with("pin: present unverified")
                || line.starts_with("pin: absent unreadable")
                || line.starts_with("pin: unknown") =>
        {
            false
        }
        other => panic!("unexpected pin line {other:?}: {stdout:?}"),
    };
    assert_eq!(output.status.code(), Some(if pin_usable { 0 } else { 3 }));
    // Missing target reports with a reason and inconclusive status.
    let output = run(&["token", "status", "--bin", "/nonexistent-k5-zzz"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stdout_of(&output).contains("caps: unreadable ("));
    // Mint grammar errors are usage errors (exit 2), never panics.
    let output = run(&["token"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_of(&output).contains("usage:"));
}

#[test]
fn token_diagnostics_name_the_environment_candidate() {
    let scratch = kryprobe_testkit::TempDir::named("token-env-diagnostics").unwrap();
    let pin = scratch.path().join("not-a-token");
    std::fs::write(&pin, b"not a token").unwrap();
    let status = Command::new(kryprobe())
        .args(["token", "status"])
        .env("KRYPROBE_TOKEN", &pin)
        .output()
        .unwrap();
    let status_text = stdout_of(&status);
    assert!(
        status_text.contains(&pin.display().to_string()),
        "{status_text}"
    );
    let doctor = Command::new(kryprobe())
        .args(["doctor", "--json"])
        .env("KRYPROBE_TOKEN", &pin)
        .output()
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    let row = doc["probes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "token_delegated")
        .unwrap();
    assert!(
        row.to_string().contains(&pin.display().to_string()),
        "{row}"
    );
}

#[test]
fn inspect_self_case() {
    let pid = std::process::id();
    let output = run(&["inspect", "--pid", &pid.to_string()]);
    assert!(output.status.success(), "stderr: {}", stderr_of(&output));
    assert!(stdout_of(&output).contains(&format!("pid: {pid}")));
}

#[test]
fn inspect_self_json_case() {
    let pid = std::process::id();
    let output = run(&["inspect", "--pid", &pid.to_string(), "--json"]);
    assert!(output.status.success(), "stderr: {}", stderr_of(&output));
    let json: serde_json::Value = serde_json::from_str(&stdout_of(&output)).expect("inspect json");
    assert_eq!(json["pid"], pid);
}

#[test]
fn inspect_gone_case() {
    // Reaped child pid: deterministically gone (modulo instant pid reuse).
    let mut child = Command::new("true").spawn().expect("spawn true");
    let pid = child.id();
    assert!(child.wait().expect("reap").success());
    let output = run(&["inspect", "--pid", &pid.to_string()]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout: {}",
        stdout_of(&output)
    );
    assert!(stderr_of(&output).contains("target gone"));
}

#[test]
fn inspect_bad_pid_case() {
    for args in [
        &["inspect"][..],
        &["inspect", "--pid", "abc"][..],
        &["inspect", "--pid"][..],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "args {args:?}");
        assert!(stderr_of(&output).contains("usage:"), "args {args:?}");
    }
}

#[test]
fn selftest_synthetic_twice_identical_case() {
    let first = run(&["selftest", "synthetic"]);
    assert!(first.status.success(), "stderr: {}", stderr_of(&first));
    let second = run(&["selftest", "synthetic"]);
    assert!(second.status.success(), "stderr: {}", stderr_of(&second));
    assert!(!first.stdout.is_empty());
    assert_eq!(
        first.stdout, second.stdout,
        "synthetic output must be byte-identical"
    );
    let stderr = stderr_of(&first);
    assert!(
        stderr.contains("phase returned"),
        "stderr summary: {stderr}"
    );
    assert!(stderr.contains("integrity:"), "stderr summary: {stderr}");
}

#[test]
fn selftest_synthetic_out_case() {
    let scratch = kryprobe_testkit::TempDir::named("cli").expect("temp dir");
    let file = scratch.path().join("synth.jsonl");
    let output = run(&["selftest", "synthetic", "--out", file.to_str().unwrap()]);
    assert!(output.status.success(), "stderr: {}", stderr_of(&output));
    assert!(output.stdout.is_empty(), "file mode prints no stdout");
    let via_file = std::fs::read(&file).expect("read out file");
    let via_stdout = run(&["selftest", "synthetic"]);
    assert_eq!(via_file, via_stdout.stdout);
}

#[test]
fn report_on_selftest_output_case() {
    let scratch = kryprobe_testkit::TempDir::named("cli-r").expect("temp dir");
    let file = scratch.path().join("synth.jsonl");
    let synth = run(&["selftest", "synthetic", "--out", file.to_str().unwrap()]);
    assert!(synth.status.success());
    let output = run(&["report", file.to_str().unwrap()]);
    assert!(output.status.success(), "stderr: {}", stderr_of(&output));
    assert!(stdout_of(&output).contains("phase "));
}

#[test]
fn report_invalid_case() {
    let scratch = kryprobe_testkit::TempDir::named("cli-i").expect("temp dir");
    let dir = scratch.path();
    let file = dir.join("bad.jsonl");
    std::fs::write(&file, "not json\n{\"schema\":\"kryprobe.event/v0\"}\n").expect("write bad");
    let output = run(&["report", file.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!stderr_of(&output).is_empty());
    let output = run(&["report", dir.join("missing.jsonl").to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    let output = run(&["report"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn stub_commands_case() {
    for sub in ["plan", "observe", "run"] {
        let output = run(&[sub, "--anything", "goes"]);
        assert_eq!(output.status.code(), Some(4), "sub {sub}");
        assert!(
            stderr_of(&output).contains("unsupported-in-thin-spine"),
            "sub {sub}: {}",
            stderr_of(&output)
        );
    }
}

#[test]
fn usage_errors_case() {
    for args in [
        vec![],
        vec!["--bogus"],
        vec!["frobnicate"],
        vec!["doctor", "--bogus"],
        vec!["doctor", "extra"],
        vec!["selftest"],
        vec!["selftest", "bogus"],
        vec!["selftest", "bpf", "--calls", "0"],
        vec!["selftest", "bpf", "--calls", "abc"],
        vec!["report", "a", "b"],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "args {args:?}");
        assert!(stderr_of(&output).contains("usage:"), "args {args:?}");
    }
}

// ---------------------------------------------------------------------------
// Parser unit tests (every flag through the library parser).
// ---------------------------------------------------------------------------

use kryprobe_cli::args::{ArgsError, Command as CliCommand, parse};

/// An argument that is not UTF-8 refuses instead of being rewritten:
/// a lossy path would name (and write) a different file, exit 0.
#[test]
fn non_utf8_argument_refuses_without_writing_case() {
    use std::os::unix::ffi::OsStrExt;
    let dir = scratch("non-utf8-arg");
    let output = Command::new(kryprobe())
        .current_dir(dir.path())
        .args(["selftest", "synthetic", "--out"])
        .arg(std::ffi::OsStr::from_bytes(b"bad\xffname.jsonl"))
        .output()
        .expect("spawn kryprobe");
    assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    assert!(
        stderr_of(&output).contains("argument 4 is not valid UTF-8"),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(
        std::fs::read_dir(dir.path()).expect("list").count(),
        0,
        "nothing written under another name"
    );
}

/// A diagnostic that cannot be written must not turn the documented
/// exit code into a panic (101).
#[test]
fn unwritable_stderr_keeps_the_usage_exit_code() {
    use std::os::unix::ffi::OsStrExt;
    for arg in [&b"\xff"[..], b"no-such-command"] {
        let full = std::fs::File::create("/dev/full").expect("open /dev/full");
        let status = Command::new(kryprobe())
            .arg(std::ffi::OsStr::from_bytes(arg))
            .stderr(full)
            .status()
            .expect("spawn kryprobe");
        assert_eq!(status.code(), Some(2), "{arg:?}");
    }
}

fn parsed(argv: &[&str]) -> Result<kryprobe_cli::args::Args, ArgsError> {
    let owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
    parse(&owned)
}

#[test]
fn parser_globals_case() {
    assert!(parsed(&["kryprobe", "--help"]).is_err());
    assert!(parsed(&["kryprobe", "--version"]).is_err());
    let args = parsed(&["kryprobe", "--json", "doctor"]).expect("global json");
    assert!(matches!(
        args.command,
        CliCommand::Doctor {
            json: true,
            versions: false
        }
    ));
    let args = parsed(&["kryprobe", "doctor", "--json"]).expect("command json");
    assert!(matches!(
        args.command,
        CliCommand::Doctor {
            json: true,
            versions: false
        }
    ));
    let args = parsed(&["kryprobe", "doctor"]).expect("plain doctor");
    assert!(matches!(
        args.command,
        CliCommand::Doctor {
            json: false,
            versions: false
        }
    ));
}

#[test]
fn parser_inspect_case() {
    let args = parsed(&["kryprobe", "inspect", "--pid", "42"]).expect("inspect pid");
    assert!(matches!(
        args.command,
        CliCommand::Inspect {
            pid: 42,
            json: false
        }
    ));
    let args = parsed(&["kryprobe", "inspect", "--pid", "42", "--json"]).expect("inspect json");
    assert!(matches!(
        args.command,
        CliCommand::Inspect {
            pid: 42,
            json: true
        }
    ));
    assert!(parsed(&["kryprobe", "inspect"]).is_err());
    assert!(parsed(&["kryprobe", "inspect", "--pid"]).is_err());
    assert!(parsed(&["kryprobe", "inspect", "--pid", "abc"]).is_err());
    assert!(parsed(&["kryprobe", "inspect", "--pid", "1", "--bogus"]).is_err());
}

#[test]
fn parser_selftest_case() {
    let args = parsed(&["kryprobe", "selftest", "synthetic"]).expect("synth");
    assert!(matches!(
        args.command,
        CliCommand::SelftestSynthetic { out: None }
    ));
    let args = parsed(&["kryprobe", "selftest", "synthetic", "--out", "f"]).expect("synth out");
    assert!(matches!(
        args.command,
        CliCommand::SelftestSynthetic { out: Some(_) }
    ));
    let args = parsed(&["kryprobe", "selftest", "bpf"]).expect("bpf defaults");
    assert!(matches!(
        args.command,
        CliCommand::SelftestBpf {
            calls: 200,
            out: None
        }
    ));
    let args = parsed(&[
        "kryprobe", "selftest", "bpf", "--calls", "20000", "--out", "f",
    ])
    .expect("bpf full");
    assert!(matches!(
        args.command,
        CliCommand::SelftestBpf {
            calls: 20000,
            out: Some(_)
        }
    ));
    let args = parsed(&["kryprobe", "selftest", "token-smoke"]).expect("token");
    assert!(matches!(args.command, CliCommand::SelftestToken));
    assert!(parsed(&["kryprobe", "selftest"]).is_err());
    assert!(parsed(&["kryprobe", "selftest", "bogus"]).is_err());
    assert!(parsed(&["kryprobe", "selftest", "bpf", "--calls", "0"]).is_err());
    assert!(parsed(&["kryprobe", "selftest", "synthetic", "--calls", "5"]).is_err());
}

// ---------------------------------------------------------------------------
// K3 Task 2: watch + live report renders (hand-fed outcomes, no privilege)
// + binary behavior (unpriv exit-4 honesty, parse errors) + privileged
// live proof (ignored, lane lock + lease).
// ---------------------------------------------------------------------------

use kryprobe_core::backend::BackendSummary;
use kryprobe_core::enums::{BackendId, CallKind, CoverageStatus, EvidencePhase, OperationClass};
use kryprobe_core::evidence::{
    CoverageSummary, DimensionCounter, DimensionCoverage, IntegrityRef, IntegritySummary,
    NativeObservation, NativeResult, ValidityInterval,
};
use kryprobe_core::ids::ObservationId;

/// `observation_for_agg`-shaped agg fixture: the exact payload keys the
/// backend's D8 mapping emits (row/family/op/result/algorithm/driver/
/// context/counts/bytes/window/status_canonical).
#[allow(clippy::too_many_arguments)]
fn agg_obs(
    id: u64,
    family: &str,
    op: &str,
    result: &str,
    algorithm: &str,
    driver: &str,
    context: &str,
    calls: u64,
    bytes: u64,
    ok: u64,
    errors: u64,
    queued: u64,
) -> NativeObservation {
    let class = match op {
        "encrypt" => OperationClass::Encrypt,
        "decrypt" => OperationClass::Decrypt,
        "digest" | "finup" => OperationClass::Digest,
        _ => OperationClass::Unknown,
    };
    NativeObservation {
        id: ObservationId::new(id),
        backend: BackendId::KCrypto,
        target: None,
        object: None,
        implementation: None,
        phase: EvidencePhase::Completed,
        call_kind: CallKind::Operation,
        operation_class: class,
        native_name: None,
        native_code: None,
        native_result: NativeResult::KCrypto { status: 0 },
        started_ns: Some(100),
        ended_ns: Some(200),
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: serde_json::json!({
            "row": "agg",
            "family": family,
            "op": op,
            "result": result,
            "algorithm": algorithm,
            "driver": driver,
            "context": context,
            "counts": {"calls": calls, "ok": ok, "errors": errors, "queued": queued},
            "bytes": bytes,
            "window": {"first_ns": 100, "last_ns": 200},
            "status_canonical": true,
            "capture_profile": "api-returns",
            "count_unit": "api_invocation_return",
            "completion_coverage": "unobserved",
        }),
    }
}

/// Totals-carrier fixture (the aggregate-completion shape).
fn totals_obs(
    id: u64,
    calls: u64,
    bytes: u64,
    ok: u64,
    errors: u64,
    queued: u64,
) -> NativeObservation {
    NativeObservation {
        id: ObservationId::new(id),
        backend: BackendId::KCrypto,
        target: None,
        object: None,
        implementation: None,
        phase: EvidencePhase::Completed,
        call_kind: CallKind::Unknown,
        operation_class: OperationClass::Unknown,
        native_name: None,
        native_code: None,
        native_result: NativeResult::KCrypto { status: 0 },
        started_ns: Some(100),
        ended_ns: Some(200),
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: serde_json::json!({
            "row": "totals",
            "counts": {"calls": calls, "ok": ok, "errors": errors, "queued": queued},
            "bytes": bytes,
            "window": {"first_ns": 100, "last_ns": 200},
            "status_canonical": true,
            "capture_profile": "api-returns",
            "count_unit": "api_invocation_return",
            "completion_coverage": "unobserved",
        }),
    }
}

/// First-seen marker fixture (must never render as a table row).
fn ident_obs(id: u64) -> NativeObservation {
    NativeObservation {
        id: ObservationId::new(id),
        backend: BackendId::KCrypto,
        target: None,
        object: None,
        implementation: None,
        phase: EvidencePhase::Discovered,
        call_kind: CallKind::Operation,
        operation_class: OperationClass::Encrypt,
        native_name: None,
        native_code: None,
        native_result: NativeResult::KCrypto { status: 0 },
        started_ns: Some(100),
        ended_ns: None,
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: serde_json::json!({
            "row": "ident",
            "ident_kind": "ident",
            "key_hash": 1234,
            "family": "skcipher",
            "op": "encrypt",
            "result": "ok",
            "context": "process",
            "name_lens": {"alg": 8, "drv": 5},
            "first_seen_ns": 100,
            "capture_profile": "api-returns",
        }),
    }
}

fn dim(status: CoverageStatus, counters: Vec<(&str, u64)>) -> DimensionCoverage {
    let mut dim = DimensionCoverage::new(
        status,
        ValidityInterval {
            start_ns: 100,
            end_ns: Some(200),
        },
    );
    for (name, value) in counters {
        dim.counters.push(DimensionCounter {
            name: name.to_owned(),
            value,
        });
    }
    dim
}

fn complete_dim() -> DimensionCoverage {
    dim(CoverageStatus::CompleteForDeclaredBoundary, Vec::new())
}

/// Healthy session coverage: every dimension complete.
fn healthy_coverage(decoded: u64) -> CoverageSummary {
    CoverageSummary {
        target_population: complete_dim(),
        object_discovery: complete_dim(),
        attachment: dim(
            CoverageStatus::CompleteForDeclaredBoundary,
            vec![("probes_attached", 9), ("probes_expected", 9)],
        ),
        aggregate_counts: dim(
            CoverageStatus::CompleteForDeclaredBoundary,
            vec![("ktot_gap", 0)],
        ),
        detailed_events: dim(
            CoverageStatus::CompleteForDeclaredBoundary,
            vec![("ring_drops", 0), ("overflow_identities", 0)],
        ),
        attribution: complete_dim(),
        correlation: complete_dim(),
        completion: dim(
            CoverageStatus::CompleteForDeclaredBoundary,
            vec![("observations_decoded", decoded)],
        ),
    }
}

/// Gapped session coverage: attachment + aggregate_counts partial.
fn gapped_coverage() -> CoverageSummary {
    CoverageSummary {
        target_population: complete_dim(),
        object_discovery: complete_dim(),
        attachment: dim(
            CoverageStatus::Partial,
            vec![("probes_attached", 8), ("probes_expected", 9)],
        ),
        aggregate_counts: dim(CoverageStatus::Partial, vec![("ktot_gap", 7)]),
        detailed_events: dim(
            CoverageStatus::CompleteForDeclaredBoundary,
            vec![("ring_drops", 0), ("overflow_identities", 0)],
        ),
        attribution: complete_dim(),
        correlation: complete_dim(),
        completion: dim(
            CoverageStatus::CompleteForDeclaredBoundary,
            vec![("observations_decoded", 2)],
        ),
    }
}

fn outcome_with(
    observations: Vec<NativeObservation>,
    coverage: CoverageSummary,
) -> kryprobe_cli::live::LiveOutcome {
    let decoded = observations.len() as u64;
    kryprobe_cli::live::LiveOutcome {
        observations,
        summary: BackendSummary {
            backend: BackendId::KCrypto,
            observations: decoded,
            integrity: IntegritySummary::default(),
        },
        coverage,
        integrity: IntegritySummary::default(),
        terminal_state: kryprobe_core::session::SessionState::Finalized,
        interrupted: false,
        // Aggregate-profile fixture: no registry snapshot.
        enrichment: None,
        // Aggregate-profile fixture: no lifecycle reducer.
        lifecycle_totals: None,
        fence: None,
        fips: None,
        stop: None,
        // Non-workload fixture: no helper, no terminal, no capture.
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

/// Two-tick cumulative session (mirrors `tests/goldens/watch.txt`).
fn watch_fixture() -> kryprobe_cli::live::LiveOutcome {
    let observations = vec![
        agg_obs(
            1, "skcipher", "encrypt", "ok", "cbc(aes)", "aesni", "process", 10, 1000, 10, 0, 0,
        ),
        agg_obs(
            2, "aead", "decrypt", "error", "gcm(aes)", "aesni", "process", 1, 64, 0, 1, 0,
        ),
        totals_obs(3, 11, 1064, 10, 1, 0),
        agg_obs(
            4, "skcipher", "encrypt", "ok", "cbc(aes)", "aesni", "process", 25, 2500, 25, 0, 0,
        ),
        agg_obs(
            5, "aead", "decrypt", "error", "gcm(aes)", "aesni", "process", 2, 128, 0, 2, 0,
        ),
        agg_obs(
            6, "aead", "decrypt", "ok", "gcm(aes)", "aesni", "process", 5, 320, 5, 0, 0,
        ),
        totals_obs(7, 32, 2948, 30, 2, 0),
        ident_obs(8),
    ];
    outcome_with(observations, healthy_coverage(8))
}

/// Single-tick gapped session (mirrors `tests/goldens/report_partial.txt`).
fn partial_fixture() -> kryprobe_cli::live::LiveOutcome {
    let observations = vec![
        agg_obs(
            1, "skcipher", "encrypt", "ok", "cbc(aes)", "aesni", "process", 3, 300, 3, 0, 0,
        ),
        totals_obs(2, 10, 1000, 10, 0, 0),
    ];
    outcome_with(observations, gapped_coverage())
}

/// Minimal healthy session (mirrors `tests/goldens/report_live.json`).
fn json_fixture() -> kryprobe_cli::live::LiveOutcome {
    let observations = vec![agg_obs(
        1, "skcipher", "encrypt", "ok", "cbc(aes)", "aesni", "process", 3, 300, 3, 0, 0,
    )];
    outcome_with(observations, healthy_coverage(1))
}

#[test]
fn watch_tables_handfed_markers_case() {
    let text = kryprobe_report::live_render::render_watch_tables(
        &watch_fixture().observations,
        &watch_fixture().coverage,
        None,
        false,
    );
    assert!(
        text.starts_with("FAMILY OP ALGORITHM DRIVER CALLS BYTES OK QUEUED ERRORS\n"),
        "exact header: {text:?}"
    );
    // Latest-wins per row key, then summed across result classes.
    assert!(
        text.contains("aead decrypt gcm(aes) aesni 7 448 5 0 2\n"),
        "aead row: {text:?}"
    );
    assert!(
        text.contains("skcipher encrypt cbc(aes) aesni 25 2500 25 0 0\n"),
        "skcipher row: {text:?}"
    );
    assert!(
        text.contains("TOTAL(api-returns) - - - 32 2948 30 0 2\n"),
        "totals row: {text:?}"
    );
    assert!(text.ends_with("COMPLETE\n"), "trailer: {text:?}");
    assert!(!text.contains("ident"), "idents never table rows: {text:?}");
}

#[test]
fn report_human_partial_handfed_markers_case() {
    // Report human renders the same tables as watch, plus the verdict.
    let text = kryprobe_report::live_render::render_watch_tables(
        &partial_fixture().observations,
        &partial_fixture().coverage,
        None,
        false,
    );
    assert!(
        text.contains("skcipher encrypt cbc(aes) aesni 3 300 3 0 0\n"),
        "table row: {text:?}"
    );
    assert!(
        text.ends_with("PARTIAL: attach,capture-integrity\n"),
        "gap dims named per kp2 §8: {text:?}"
    );
}

#[test]
fn report_json_handfed_shape_case() {
    let text = kryprobe_cli::cmd_report::render_report_json(&json_fixture()).expect("renders");
    assert!(text.ends_with('\n'), "one doc plus newline: {text:?}");
    let doc: serde_json::Value = serde_json::from_str(text.trim_end()).expect("report json parses");
    let mut keys: Vec<&str> = doc
        .as_object()
        .expect("top-level object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "capture_window",
            "coverage",
            "enrichment",
            "fence",
            "fips",
            "integrity",
            "observations",
            "verdict"
        ]
    );
    // Brief order on the wire starts with `observations` (the byte-exact
    // golden pins the full order).
    assert!(
        text.starts_with("{\"observations\":"),
        "key order: {text:?}"
    );
    // T07-R2-09: the hand-fed aggregate fixture honestly reports no
    // registry snapshot (null, not a fabricated inventory).
    assert!(doc["enrichment"].is_null(), "no silent inventory: {text:?}");
    // D4.3: the hand-fed fixture closed no fence (null, never a
    // fabricated receipt).
    assert!(doc["fence"].is_null(), "no silent receipt: {text:?}");
    // D4.6: the hand-fed fixture read no FIPS mode (null, never a
    // guessed mode).
    assert!(doc["fips"].is_null(), "no silent mode: {text:?}");
    // P2D: the hand-fed fixture captured no window (null, never
    // zero-fabricated) and saw no SIGINT.
    assert!(
        doc["capture_window"].is_null(),
        "no silent window: {text:?}"
    );
    assert_eq!(doc["verdict"]["status"], "complete");
    assert_eq!(doc["verdict"]["missing"], serde_json::json!([]));
    assert_eq!(doc["verdict"]["interrupted"], false);
    assert_eq!(doc["observations"].as_array().expect("obs array").len(), 1);
}

/// WHO attribution fixture (shape-gated keys only).
fn who_obs_e2e(id: u64, tid: u32, tgid: u32, comm: &str, uid: u32) -> NativeObservation {
    NativeObservation {
        id: ObservationId::new(id),
        backend: BackendId::KCrypto,
        target: None,
        object: None,
        implementation: None,
        phase: EvidencePhase::Discovered,
        call_kind: CallKind::Unknown,
        operation_class: OperationClass::Unknown,
        native_name: None,
        native_code: None,
        native_result: NativeResult::KCrypto { status: 0 },
        started_ns: Some(10),
        ended_ns: Some(20),
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: serde_json::json!({
            "row": "who",
            "key_hash": 194,
            "tgid": tgid,
            "tid": tid,
            "comm": comm,
            "uid": uid,
            "cgroup": 7,
            "stack": {"id": -22, "frames": []},
            "calls": 6,
            "first_ns": 10,
            "last_ns": 20,
            "capture_profile": "api-returns",
        }),
    }
}

#[test]
fn who_display_filter_keeps_aggregate_totals_identical() {
    // D4.4 (MUST 4): a WHO display filter hides WHO rows but the
    // filtered and unfiltered renders of the same fixture carry
    // identical aggregate rows and TOTAL — filtering judges views,
    // never totals.
    use kryprobe_cli::request_filter::apply_request_filter;
    use kryprobe_privilege::kcrypto_context::{ContextFilter, UnknownPolicy};
    let observations = vec![
        agg_obs(
            1, "skcipher", "encrypt", "ok", "cbc(aes)", "aesni", "process", 10, 1000, 10, 0, 0,
        ),
        totals_obs(2, 10, 1000, 10, 0, 0),
        who_obs_e2e(3, 101, 100, "bash", 1000),
        who_obs_e2e(4, 102, 200, "sh", 1000),
    ];
    let coverage = healthy_coverage(4);
    let plain =
        kryprobe_report::live_render::render_watch_tables(&observations, &coverage, None, false);
    let filter = ContextFilter {
        submitter_pid: Some(100),
        submitter_uid: None,
        submitter_comm: None,
        unknown_policy: UnknownPolicy::Exclude,
    };
    let view = apply_request_filter(&observations, &filter, "evidence:v1", "rule:v1");
    assert_eq!(view.observations.len(), 3, "one WHO row hides");
    assert_eq!(view.tally.filtered_out, 1);
    let filtered = kryprobe_report::live_render::render_watch_tables(
        &view.observations,
        &coverage,
        None,
        false,
    );
    let total_of = |text: &str| {
        text.lines()
            .find(|line| line.starts_with("TOTAL("))
            .expect("TOTAL line")
            .to_owned()
    };
    assert_eq!(
        total_of(&filtered),
        total_of(&plain),
        "identical TOTAL under filter"
    );
    assert_eq!(total_of(&plain), "TOTAL(api-returns) - - - 10 1000 10 0 0");
    // Tier-1 MINOR: the comment promises identical aggregate ROWS
    // too — pin the data line, not just the TOTAL.
    let data_line = "skcipher encrypt cbc(aes) aesni 10 1000 10 0 0";
    assert!(
        plain.contains(data_line) && filtered.contains(data_line),
        "identical agg data line under filter:\nplain:\n{plain}\nfiltered:\n{filtered}"
    );
}

/// Spawn with caller-controlled env + cwd (deterministic locator tiers).
fn run_with(env: &[(&str, &str)], cwd: &std::path::Path, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(kryprobe());
    cmd.args(args).current_dir(cwd);
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.output().expect("spawn kryprobe")
}

/// Empty scratch dir (locators miss tier 3 here).
fn scratch(name: &str) -> kryprobe_testkit::TempDir {
    kryprobe_testkit::TempDir::named(&format!("k3-2-{name}")).expect("scratch dir")
}

#[test]
fn watch_unusable_exit4_case() {
    // All three locator tiers miss (absent env path, no exe-bundled
    // object, empty cwd): the session is unusable even as root — no
    // attach is attempted, so this proves exit 4 without privilege.
    let tier2 = kryprobe()
        .parent()
        .expect("exe parent")
        .join("kryprobe-bpf")
        .join("kcrypto.bpf.o");
    if tier2.is_file() {
        println!("SKIP: exe-bundled object present (tier 2 would hit)");
        return;
    }
    let scratch = scratch("watch-4");
    let dir = scratch.path();
    let absent = dir.join("absent.o");
    let output = run_with(
        &[("KRYPROBE_BPF_DIR", absent.to_str().expect("utf-8 tmp"))],
        dir,
        &["watch", "--system", "--duration", "1"],
    );
    assert_eq!(
        output.status.code(),
        Some(4),
        "stderr: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(stderr.contains("watch:"), "stderr: {stderr}");
    assert!(stderr.contains("object missing"), "stderr: {stderr}");
}

#[test]
fn report_unusable_exit4_case() {
    let tier2 = kryprobe()
        .parent()
        .expect("exe parent")
        .join("kryprobe-bpf")
        .join("kcrypto.bpf.o");
    if tier2.is_file() {
        println!("SKIP: exe-bundled object present (tier 2 would hit)");
        return;
    }
    let scratch = scratch("report-4");
    let dir = scratch.path();
    let absent = dir.join("absent.o");
    let output = run_with(
        &[("KRYPROBE_BPF_DIR", absent.to_str().expect("utf-8 tmp"))],
        dir,
        &["report", "--system", "--duration", "1"],
    );
    assert_eq!(
        output.status.code(),
        Some(4),
        "stderr: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(stderr.contains("report:"), "stderr: {stderr}");
    assert!(stderr.contains("object missing"), "stderr: {stderr}");
}

#[test]
fn watch_bad_source_is_parse_error_case() {
    // `--source` other than `kernel-crypto` is already a parse error
    // (verified here, not reimplemented in the render path).
    let output = run(&["watch", "--system", "--source", "openssl"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        stderr_of(&output)
    );
    assert!(stderr_of(&output).contains("usage:"));
}

#[test]
fn report_bad_source_is_parse_error_case() {
    let output = run(&["report", "--system", "--source", "openssl"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        stderr_of(&output)
    );
    assert!(stderr_of(&output).contains("usage:"));
}

// --- Privileged live proof (lane lock + lease; honest skip otherwise). ---

/// Suite serialization lock: live sessions attach system-wide sensors.
static LANE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lane_guard() -> std::sync::MutexGuard<'static, ()> {
    LANE_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

/// Workspace-relative path of the built kcrypto object.
fn kcrypto_object_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/kryprobe-bpf/kcrypto.bpf.o")
}

/// Privileged-gate: true when this test must run (root + BTF + object).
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
    if !kcrypto_object_path().is_file() {
        println!("SKIP: {name} requires a prebuilt kcrypto.bpf.o");
        return false;
    }
    true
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

/// Tracing-link count via bpftool (`None` when bpftool itself errors —
/// transient during attach storms; the caller retries).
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
    // A fully attached session holds the 9 core trace_fexit links (single sensor,
    // H1(b); was 18 across the session + backend twins), plus resolved route
    // hooks; the `n >= 9` gates below pin the core unit (the synthetic sample
    // models those 9). Foreign links interleaved must not inflate the count.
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

/// Positive-control traffic, gated on the session sensor fully
/// attached (9 true `trace_fexit` links, single sensor — one session
/// per K4 graded gates) — deterministic, no sleep-guessing.
fn spawn_traffic() -> std::thread::JoinHandle<()> {
    std::thread::spawn(|| {
        let start = std::time::Instant::now();
        loop {
            if link_count_or_none().is_some_and(|n| n >= 9) {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(60),
                "sensors attach within 60s (links: {:?})",
                link_count_or_none()
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let sk =
            kryprobe_testkit::alg_fixture::skcipher_roundtrip("cbc(aes)", 20).expect("skcipher");
        assert_eq!((sk.enc, sk.dec), (20, 20), "skcipher positive control");
        let single = kryprobe_testkit::alg_fixture::hash_digest("sha512", 8).expect("hash");
        assert_eq!((single.digests, single.digest_len), (8, 64), "hash control");
        let aead = kryprobe_testkit::alg_fixture::aead_roundtrip("gcm(aes)", 10).expect("aead");
        assert_eq!((aead.enc, aead.dec), (10, 10), "aead control");
        kryprobe_testkit::alg_fixture::aead_decrypt_bad_tag("gcm(aes)")
            .expect("bad-tag decrypt must EBADMSG");
    })
}

#[test]
#[ignore = "BPF lane: run under sudo with the lane lock + lease"]
fn watch_live_proves_traffic_case() {
    let _guard = lane_guard();
    if !lane_ready("watch_live_proves_traffic_case") {
        return;
    }
    if !kryprobe_testkit::alg_fixture::aead_alg_available("gcm(aes)") {
        println!(
            "SKIP: watch_live_proves_traffic_case requires an AEAD alg (none bind on this kernel)"
        );
        return;
    }
    let traffic = spawn_traffic();
    let output = Command::new(kryprobe())
        .args(["watch", "--system", "--duration", "2"])
        .env("KRYPROBE_BPF_DIR", kcrypto_object_path())
        .output()
        .expect("spawn kryprobe watch");
    traffic.join().expect("traffic joins");
    assert_eq!(
        output.status.code(),
        Some(3),
        "the partial watch exits 3; stderr: {}",
        stderr_of(&output)
    );
    let stdout = stdout_of(&output);
    for marker in ["cbc(aes)", "gcm(aes)", "sha512", "TOTAL"] {
        assert!(stdout.contains(marker), "missing {marker}: {stdout}");
    }
    // Human output proves traffic and trailer rendering. The separate JSON
    // report test checks measured loss counters that watch does not display.
    let trailers: Vec<_> = stdout
        .lines()
        .filter(|line| line.starts_with("PARTIAL:") || *line == "COMPLETE")
        .collect();
    assert_eq!(trailers, ["PARTIAL: capture-integrity,completion"]);
}

#[test]
#[ignore = "BPF lane: run under sudo with the lane lock + lease"]
fn report_live_proves_json_case() {
    let _guard = lane_guard();
    if !lane_ready("report_live_proves_json_case") {
        return;
    }
    if !kryprobe_testkit::alg_fixture::aead_alg_available("gcm(aes)") {
        println!(
            "SKIP: report_live_proves_json_case requires an AEAD alg (none bind on this kernel)"
        );
        return;
    }
    let traffic = spawn_traffic();
    let output = Command::new(kryprobe())
        .args(["report", "--system", "--duration", "2", "--format", "json"])
        .env("KRYPROBE_BPF_DIR", kcrypto_object_path())
        .output()
        .expect("spawn kryprobe report");
    traffic.join().expect("traffic joins");
    assert_eq!(
        output.status.code(),
        Some(3),
        "API returns leave delivery/completion unknown; stderr: {}",
        stderr_of(&output)
    );
    let doc: serde_json::Value =
        serde_json::from_str(stdout_of(&output).trim_end()).expect("report json parses");
    for key in ["observations", "coverage", "integrity", "verdict"] {
        assert!(doc.get(key).is_some(), "missing key {key}");
    }
    api_return::assert_report(&doc);
    // Totals conserved across all ticks (ambient-proof summation).
    let observations = doc["observations"].as_array().expect("obs array");
    let sum = |row: &str, field: &str| -> u64 {
        observations
            .iter()
            .filter(|o| o["backend_payload"]["row"] == row)
            .map(|o| o["backend_payload"][field].as_u64().expect("numeric field"))
            .sum()
    };
    let sum_counts = |row: &str| -> u64 {
        observations
            .iter()
            .filter(|o| o["backend_payload"]["row"] == row)
            .map(|o| {
                o["backend_payload"]["counts"]["calls"]
                    .as_u64()
                    .expect("calls")
            })
            .sum()
    };
    assert_eq!(sum_counts("totals"), sum_counts("agg"), "KTOT == Σagg");
    assert_eq!(
        sum("totals", "bytes"),
        sum("agg", "bytes"),
        "bytes conserved"
    );
    // `--out` writes the same bytes the stdout form prints.
    let scratch = scratch("report-out");
    let dir = scratch.path();
    let file = dir.join("report.json");
    let traffic = spawn_traffic();
    let output = Command::new(kryprobe())
        .args([
            "report",
            "--system",
            "--duration",
            "2",
            "--format",
            "json",
            "--out",
            file.to_str().expect("utf-8 tmp"),
        ])
        .env("KRYPROBE_BPF_DIR", kcrypto_object_path())
        .output()
        .expect("spawn kryprobe report --out");
    traffic.join().expect("traffic joins");
    assert_eq!(
        output.status.code(),
        Some(3),
        "API returns leave delivery/completion unknown; stderr: {}",
        stderr_of(&output)
    );
    assert!(output.stdout.is_empty(), "file mode prints no stdout");
    let via_file = std::fs::read(&file).expect("read out file");
    assert!(
        !via_file.is_empty() && via_file.ends_with(b"\n"),
        "file holds one doc plus newline"
    );
    let file_doc: serde_json::Value = serde_json::from_slice(&via_file).expect("file json parses");
    api_return::assert_report(&file_doc);
}

// ---------------------------------------------------------------------------
// K3 Task 3: `check` exit matrix (0/1/2/3/4/10). Binary legs run unpriv
// (policy parses before capture; forced object-miss proves 4); the
// hand-fed legs (10/0/3/1 mapping) ride `cmd_check` unit tests; live
// 10/0 are lane-locked + leased (ignored).
// ---------------------------------------------------------------------------

/// k3-3 scratch dir (policy files live here).
fn check_scratch(name: &str) -> kryprobe_testkit::TempDir {
    kryprobe_testkit::TempDir::named(&format!("k3-3-{name}")).expect("scratch dir")
}

fn write_policy(dir: &std::path::Path, text: &str) -> PathBuf {
    let file = dir.join("policy.yaml");
    std::fs::write(&file, text).expect("write policy");
    file
}

/// Valid policy whose deny rule matches nothing observable.
fn clean_policy_text() -> &'static str {
    "version: 1\nrules:\n  - id: no-such-alg\n    source: kernel-crypto\n    match:\n      stage: returned\n      algorithm: no-such-alg-zzz\n    decision: deny\n"
}

/// Valid YAML the live preflight refuses: `executed` needs proved
/// completion and live capture observes none (D4.5).
fn executed_policy_text() -> &'static str {
    "version: 1\nrules:\n  - id: no-such-alg\n    source: kernel-crypto\n    match:\n      stage: executed\n      algorithm: no-such-alg-zzz\n    decision: deny\n"
}

#[test]
fn check_unusable_exit4_case() {
    // Valid policy + all three locator tiers missing: policy parses,
    // capture is unusable — exit 4 without privilege (watch idiom).
    let tier2 = kryprobe()
        .parent()
        .expect("exe parent")
        .join("kryprobe-bpf")
        .join("kcrypto.bpf.o");
    if tier2.is_file() {
        println!("SKIP: exe-bundled object present (tier 2 would hit)");
        return;
    }
    let scratch = check_scratch("check-4");
    let dir = scratch.path();
    let policy = write_policy(dir, clean_policy_text());
    let absent = dir.join("absent.o");
    let output = run_with(
        &[("KRYPROBE_BPF_DIR", absent.to_str().expect("utf-8 tmp"))],
        dir,
        &[
            "check",
            "--system",
            "--duration",
            "1",
            "--policy",
            policy.to_str().expect("utf-8 tmp"),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(4),
        "stderr: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(stderr.contains("check:"), "stderr: {stderr}");
    assert!(stderr.contains("object missing"), "stderr: {stderr}");
}

#[test]
fn check_bad_policy_exit2_case() {
    // Policy parses before capture: bad policy exits 2 even when the
    // lane is unusable (no privilege needed, fully deterministic).
    let scratch = check_scratch("check-2");
    let dir = scratch.path();
    for (text, what) in [
        (
            "version: 1\nrules:\n  - id: r\n    source: kernel-crypto\n    match:\n      algorithm: md5\n      bogus: x\n    decision: deny\n",
            "unknown match key",
        ),
        ("version: 2\nrules: []\n", "unknown version"),
        ("version: [1\n", "malformed yaml"),
    ] {
        let policy = write_policy(dir, text);
        let output = run(&[
            "check",
            "--system",
            "--duration",
            "1",
            "--policy",
            policy.to_str().expect("utf-8 tmp"),
        ]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{what}: stderr: {}",
            stderr_of(&output)
        );
        assert!(
            stderr_of(&output).contains("check:"),
            "{what}: {}",
            stderr_of(&output)
        );
    }
    // Unreadable policy path is a usage error too, never a panic.
    let output = run(&[
        "check",
        "--system",
        "--policy",
        dir.join("no-such-policy.yaml").to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn check_executed_stage_exit2_case() {
    // D4.5 (MUST 5): `executed` refuses BEFORE attachment — exit 2
    // even when the lane is unusable (no privilege needed, fully
    // deterministic). On the scoped lane permitting it would certify
    // unprovable absence as Clean (no coverage dimensions there);
    // system-wide the same rule would read Inconclusive, and the
    // refusal keeps the sharper exit-2 usage error.
    let scratch = check_scratch("check-exec");
    let dir = scratch.path();
    let policy = write_policy(dir, executed_policy_text());
    let absent = dir.join("absent.o");
    let output = run_with(
        &[("KRYPROBE_BPF_DIR", absent.to_str().expect("utf-8 tmp"))],
        dir,
        &[
            "check",
            "--system",
            "--duration",
            "1",
            "--policy",
            policy.to_str().expect("utf-8 tmp"),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(stderr.contains("unsupported"), "stderr: {stderr}");
    assert!(stderr.contains("executed"), "stderr: {stderr}");
    assert!(stderr.contains("no-such-alg"), "rule named: {stderr}");
}

#[test]
fn check_scoped_executed_stage_exit2_case() {
    // Tier-1 MN-11: the refusal above fires on the scoped lane too,
    // where the load-bearing behavior lives (the scoped evaluator
    // has no coverage dimensions, so an `executed` deny would
    // otherwise certify unprovable absence as Clean). Same
    // unusable-lane setup — the preflight runs before any capture.
    let scratch = check_scratch("check-exec-scoped");
    let dir = scratch.path();
    let policy = write_policy(dir, executed_policy_text());
    let absent = dir.join("absent.o");
    let output = run_with(
        &[("KRYPROBE_BPF_DIR", absent.to_str().expect("utf-8 tmp"))],
        dir,
        &[
            "check",
            "--system",
            "--duration",
            "1",
            "--filter-cgroup-id",
            "42",
            "--policy",
            policy.to_str().expect("utf-8 tmp"),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(stderr.contains("unsupported"), "stderr: {stderr}");
    assert!(stderr.contains("executed"), "stderr: {stderr}");
    assert!(stderr.contains("no-such-alg"), "rule named: {stderr}");
}

#[test]
fn check_bad_args_exit2_case() {
    let scratch = check_scratch("check-args");
    let dir = scratch.path();
    let policy = write_policy(dir, clean_policy_text());
    let policy_arg = policy.to_str().expect("utf-8 tmp").to_owned();
    let cases: Vec<Vec<&str>> = vec![
        vec!["check"],
        vec!["check", "--system"],
        vec!["check", "--policy", &policy_arg],
        vec![
            "check",
            "--system",
            "--source",
            "openssl",
            "--policy",
            &policy_arg,
        ],
        vec![
            "check",
            "--system",
            "--duration",
            "0",
            "--policy",
            &policy_arg,
        ],
    ];
    for args in &cases {
        let output = run(args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "args {args:?}: stderr: {}",
            stderr_of(&output)
        );
        assert!(
            stderr_of(&output).contains("usage:"),
            "args {args:?}: {}",
            stderr_of(&output)
        );
    }
}

/// Violation trigger pick (L4 F1): the algorithm whose traffic the
/// deny rule matches, plus its control shape. md5 is the historical
/// pick; sha256 is the FIPS alternate (md5 listed in `/proc/crypto`
/// but refused at bind).
struct ViolationTrigger {
    alg: &'static str,
    ops: u64,
    digest_len: usize,
    rule_id: &'static str,
}

/// Pure trigger selection (L4 F1), unit-tested below: md5 when
/// bindable (path unchanged), else the FIPS-bindable sha256
/// alternate; loud panic when neither binds — zero violation
/// coverage must never pass silently.
fn select_violation_trigger(md5_binds: bool, sha256_binds: bool) -> ViolationTrigger {
    if md5_binds {
        ViolationTrigger {
            alg: "md5",
            ops: 20,
            digest_len: 16,
            rule_id: "no-kernel-md5",
        }
    } else if sha256_binds {
        ViolationTrigger {
            alg: "sha256",
            ops: 20,
            digest_len: 32,
            rule_id: "no-kernel-sha256",
        }
    } else {
        panic!(
            "check_live_violation_exit10_case: neither the md5 control nor the sha256 \
             alternate binds — zero violation coverage, failing loud"
        );
    }
}

/// Hash positive-control traffic, gated on the session sensor fully
/// attached (the `spawn_traffic` 9-true-link idiom). The algorithm is
/// the [`select_violation_trigger`] pick; failure messages name it
/// (md5 renders byte-identical to the historical messages).
fn spawn_hash_traffic(
    algorithm: &'static str,
    ops: u64,
    digest_len: usize,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let start = std::time::Instant::now();
        loop {
            if link_count_or_none().is_some_and(|n| n >= 9) {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(60),
                "sensors attach within 60s (links: {:?})",
                link_count_or_none()
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let control = format!("{algorithm} control");
        let got =
            kryprobe_testkit::alg_fixture::hash_digest(algorithm, ops).expect(control.as_str());
        assert_eq!(
            (got.digests, got.digest_len),
            (ops, digest_len),
            "{control}"
        );
    })
}

#[test]
#[ignore = "BPF lane: run under sudo with the lane lock + lease"]
fn check_live_violation_exit10_case() {
    let _guard = lane_guard();
    if !lane_ready("check_live_violation_exit10_case") {
        return;
    }
    // L4 F1 round 2 (tier-2 I2): bindability decides — no
    // `/proc/crypto` listing gate (it bypassed the selector: md5
    // absent from the listing skipped before sha256 was even tried,
    // and before the panic arm). md5 when bindable (policy and
    // traffic render exactly as before), else the FIPS-bindable
    // sha256 alternate; neither bindable fails loud inside the
    // selector (never a silent zero-coverage pass).
    let trigger = select_violation_trigger(
        kryprobe_testkit::alg_fixture::hash_alg_available("md5"),
        kryprobe_testkit::alg_fixture::hash_alg_available("sha256"),
    );
    if trigger.alg != "md5" {
        println!(
            "FIPS-LEG: check_live_violation_exit10_case md5 bind refused, \
             using the sha256 alternate trigger"
        );
    }
    let scratch = check_scratch("live-10");
    let dir = scratch.path();
    let policy = write_policy(
        dir,
        &format!(
            "version: 1\nrules:\n  - id: {rule}\n    source: kernel-crypto\n    match:\n      stage: returned\n      algorithm: \"*{alg}*\"\n    decision: deny\n",
            rule = trigger.rule_id,
            alg = trigger.alg,
        ),
    );
    let traffic = spawn_hash_traffic(trigger.alg, trigger.ops, trigger.digest_len);
    let output = Command::new(kryprobe())
        .args([
            "check",
            "--system",
            "--duration",
            "2",
            "--policy",
            policy.to_str().expect("utf-8 tmp"),
        ])
        .env("KRYPROBE_BPF_DIR", kcrypto_object_path())
        .output()
        .expect("spawn kryprobe check");
    traffic.join().expect("traffic joins");
    assert_eq!(
        output.status.code(),
        Some(10),
        "live {} + deny rule exits 10; stderr: {}",
        trigger.alg,
        stderr_of(&output)
    );
    let stdout = stdout_of(&output);
    assert!(stdout.contains("VIOLATION"), "stdout: {stdout}");
    assert!(stdout.contains(trigger.rule_id), "stdout: {stdout}");
    // kp2 §13 row 12: the detail names algorithm/driver/context/evidence.
    let stderr = stderr_of(&output);
    for marker in ["algorithm=", "driver=", "context=", "evidence="] {
        assert!(stderr.contains(marker), "missing {marker}: {stderr}");
    }
}

#[test]
fn violation_trigger_prefers_md5_when_bindable() {
    let trigger = select_violation_trigger(true, true);
    assert_eq!(
        (
            trigger.alg,
            trigger.ops,
            trigger.digest_len,
            trigger.rule_id
        ),
        ("md5", 20, 16, "no-kernel-md5")
    );
}

#[test]
fn violation_trigger_uses_sha256_when_md5_refused() {
    let trigger = select_violation_trigger(false, true);
    assert_eq!(
        (
            trigger.alg,
            trigger.ops,
            trigger.digest_len,
            trigger.rule_id
        ),
        ("sha256", 20, 32, "no-kernel-sha256")
    );
}

#[test]
#[should_panic(expected = "neither the md5 control nor the sha256 alternate")]
fn violation_trigger_both_dead_fails_loud() {
    let _trigger = select_violation_trigger(false, false);
}

#[test]
#[ignore = "BPF lane: run under sudo with the lane lock + lease"]
fn check_live_clean_exit3_inconclusive_case() {
    let _guard = lane_guard();
    if !lane_ready("check_live_clean_exit3_inconclusive_case") {
        return;
    }
    if !kryprobe_testkit::alg_fixture::aead_alg_available("gcm(aes)") {
        println!(
            "SKIP: check_live_clean_exit3_inconclusive_case requires an AEAD alg (none bind on this kernel)"
        );
        return;
    }
    let scratch = check_scratch("live-0");
    let dir = scratch.path();
    let policy = write_policy(dir, clean_policy_text());
    let traffic = spawn_traffic();
    let output = Command::new(kryprobe())
        .args([
            "check",
            "--system",
            "--duration",
            "2",
            "--policy",
            policy.to_str().expect("utf-8 tmp"),
        ])
        .env("KRYPROBE_BPF_DIR", kcrypto_object_path())
        .output()
        .expect("spawn kryprobe check");
    traffic.join().expect("traffic joins");
    assert_eq!(
        output.status.code(),
        Some(3),
        "healthy lane + clean policy exits 3 (T02: delivery/completion unmeasured); stderr: {}",
        stderr_of(&output)
    );
    assert!(
        stdout_of(&output).contains("INCONCLUSIVE missing=capture-integrity,completion"),
        "stdout: {}",
        stdout_of(&output)
    );
}

#[test]
fn parser_report_stub_case() {
    let args = parsed(&["kryprobe", "report", "f.jsonl"]).expect("report");
    assert!(matches!(args.command, CliCommand::Report { .. }));
    assert!(parsed(&["kryprobe", "report"]).is_err());
    assert!(parsed(&["kryprobe", "report", "a", "b"]).is_err());
    for sub in ["plan", "observe", "run"] {
        let args = parsed(&["kryprobe", sub, "--anything"]).expect("stub");
        assert!(matches!(args.command, CliCommand::Stub { .. }));
    }
    assert!(parsed(&["kryprobe"]).is_err());
    assert!(parsed(&["kryprobe", "--bogus"]).is_err());
    assert!(parsed(&["kryprobe", "frobnicate"]).is_err());
}

#[test]
fn kernel_only_surface_rejects_import() {
    let dir = kryprobe_testkit::TempDir::named("retired-import").unwrap();
    let input = dir.path().join("profile.json");
    std::fs::write(
        &input,
        r#"{"schema":"p11scope/observed-profile/v3","capture":{"mode":"profile"}}"#,
    )
    .unwrap();
    let valid = run(&["import", input.to_str().unwrap()]);
    assert_eq!(valid.status.code(), Some(2));
    assert!(stdout_of(&valid).is_empty());
    let out = run(&["import", "/path-that-must-not-be-read"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!stdout_of(&out).contains("p11scope"));
    let help = stdout_of(&run(&["--help"]));
    assert!(!help.contains("import FILE"));
    let backends = stdout_of(&run(&["backends"]));
    assert!(!backends.lines().any(|l| l.starts_with("p11:")));
    assert!(!backends.lines().any(|l| l.starts_with("openssl:")));
    assert!(backends.contains("kcrypto:"));
}
