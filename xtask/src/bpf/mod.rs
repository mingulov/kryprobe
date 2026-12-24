// SPDX-License-Identifier: GPL-3.0-or-later
//! xtask BPF lanes: `build --bpf` and `test bpf` (T7 split).

pub(crate) mod stack;
pub(crate) mod strip;

use crate::channel_from_file;
use crate::child::{run_child, run_child_in_timeout};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// Build the BPF spine object with the pinned nightly (T7b).
pub(crate) fn build_bpf() -> i32 {
    build_bpf_inner(&[
        ("bpf-spine", "spine", "spine.bpf.o", Strip::GcDeadFuncs),
        (
            "bpf-kcrypto",
            "kcrypto",
            "kcrypto.bpf.o",
            Strip::DropUnreferencedText,
        ),
        (
            "bpf-kcrypto",
            "kcrypto-lifecycle",
            "kcrypto-lifecycle.bpf.o",
            Strip::DropUnreferencedText,
        ),
    ])
}

/// Pinned linker (4B-M6): same fail-loud style as the nightly skew
/// gate — the strip recipes are sensitive to linker output shape.
const PINNED_BPF_LINKER: &str = "0.10.4";

/// True when `bpf-linker --version` output is exactly the pin.
fn linker_version_ok(text: &str) -> bool {
    let mut words = text.split_whitespace();
    matches!(words.next(), Some("bpf-linker")) && words.next() == Some(PINNED_BPF_LINKER)
}

/// Sync key for one BPF lockfile (BP-M2): the lock text minus the
/// root `[[package]]` stanza (the crate's own name/version, which
/// differs by design) and minus sourceless stanzas (first-party
/// path dependencies — tier-2 C3: `bpf-kcrypto` depends on
/// `kryprobe-bpf-shared` while `bpf-spine` depends on
/// `kryprobe-abi`, so the first-party stanzas differ by design;
/// they resolve from the same tree and their versions pin in the
/// manifest gate, leaving the registry closure as the compared
/// surface). Pure over text for tests.
fn lockfile_sync_key(text: &str) -> String {
    let mut kept = Vec::new();
    for stanza in text.split("[[package]]") {
        let root = stanza
            .lines()
            .any(|line| line == "name = \"bpf-spine\"" || line == "name = \"bpf-kcrypto\"");
        let first_party = !stanza.lines().any(|line| line.starts_with("source = "));
        if !root && !first_party {
            kept.push(stanza);
        }
    }
    kept.join("[[package]]")
}

/// Which strip recipe applies to one BPF object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strip {
    /// Spine: GC dead `.text` functions, keep live ones.
    GcDeadFuncs,
    /// Kcrypto (R4): assert zero call relocs, drop `.text` entirely.
    DropUnreferencedText,
}

/// Build each `(crate dir, bin, output, strip)` row with the pinned
/// nightly + bpf-linker, then strip per row. Both BPF crates share the
/// same pinned nightly (a skew fails the build loudly).
fn build_bpf_inner(rows: &[(&str, &str, &str, Strip)]) -> i32 {
    let root = match workspace_root() {
        Some(root) => root,
        None => {
            eprintln!(
                "xtask build --bpf: cannot find workspace root (no crates/bpf-spine above here)"
            );
            return 1;
        }
    };
    let pin_file = root.join("crates/bpf-spine/rust-toolchain.toml");
    let channel = match channel_from_file(&pin_file) {
        Some(channel) => channel,
        None => {
            eprintln!(
                "xtask build --bpf: cannot read pinned channel from {}",
                pin_file.display()
            );
            return 1;
        }
    };
    for (dir, _, _, _) in rows {
        let pin = root.join("crates").join(dir).join("rust-toolchain.toml");
        match channel_from_file(&pin) {
            Some(other) if other == channel => {}
            Some(other) => {
                eprintln!(
                    "xtask build --bpf: BPF pin skew: {} pins {other}, want {channel}",
                    pin.display()
                );
                return 1;
            }
            None => {
                eprintln!(
                    "xtask build --bpf: cannot read pinned channel from {}",
                    pin.display()
                );
                return 1;
            }
        }
    }
    // BP-M2: the twin lockfiles must agree modulo the root stanza —
    // drift means the two objects resolved different closures.
    let spine_lock = fs::read_to_string(root.join("crates/bpf-spine/Cargo.lock"));
    let kcrypto_lock = fs::read_to_string(root.join("crates/bpf-kcrypto/Cargo.lock"));
    match (&spine_lock, &kcrypto_lock) {
        (Ok(a), Ok(b)) if lockfile_sync_key(a) == lockfile_sync_key(b) => {}
        (Ok(_), Ok(_)) => {
            eprintln!(
                "xtask build --bpf: BPF lockfile skew: crates/bpf-spine/Cargo.lock and \
                 crates/bpf-kcrypto/Cargo.lock disagree past the root stanza"
            );
            return 1;
        }
        _ => {
            eprintln!("xtask build --bpf: cannot read both BPF Cargo.lock files");
            return 1;
        }
    }
    if !toolchain_present(&channel) {
        eprintln!("xtask build --bpf: BPF toolchain '{channel}' is not installed");
        eprintln!(
            "install it with: rustup toolchain install {channel} -c rust-src -c rustfmt -c clippy --profile minimal"
        );
        return 1;
    }
    for component in ["rustfmt", "clippy"] {
        // BP-M1: the lint gates need these components on the pinned nightly.
        let probe = if component == "rustfmt" {
            "fmt"
        } else {
            "clippy"
        };
        if !rustup_probe(&channel, &["cargo", probe, "--version"]) {
            eprintln!(
                "xtask build --bpf: BPF toolchain '{channel}' lacks the {component} component"
            );
            eprintln!("install it with: rustup component add --toolchain {channel} {component}");
            return 1;
        }
    }
    match Command::new("bpf-linker").arg("--version").output() {
        Ok(out) if linker_version_ok(&String::from_utf8_lossy(&out.stdout)) => {}
        Ok(out) => {
            eprintln!(
                "xtask build --bpf: bpf-linker skew: want {PINNED_BPF_LINKER}, got {:?} (docs/dependencies/pins.md)",
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
            );
            eprintln!(
                "a prebuilt reporting 0.0.0 cannot satisfy the gate; install from source with: cargo install bpf-linker --version {PINNED_BPF_LINKER} --locked"
            );
            return 1;
        }
        Err(_) => {
            eprintln!("xtask build --bpf: `bpf-linker` not found on PATH");
            eprintln!("install it with: cargo install bpf-linker@{PINNED_BPF_LINKER}");
            return 1;
        }
    }
    let code = lint_bpf(&root, &channel, rows);
    if code != 0 {
        return code;
    }
    for (dir, bin, out, strip) in rows {
        let code = build_one(&root, &channel, dir, bin, out, *strip);
        if code != 0 {
            return code;
        }
        let object = root.join("target/kryprobe-bpf").join(out);
        if let Err(reason) = check_stack(&object) {
            eprintln!("xtask build --bpf: {}: {reason}", object.display());
            return 1;
        }
    }
    0
}

/// No program of `object` may come near the limit of the kernel.
fn check_stack(object: &std::path::Path) -> Result<(), String> {
    let bytes = fs::read(object).map_err(|e| e.to_string())?;
    let functions = stack::stack_use(&bytes)?;
    if let Some((name, used)) = functions.first() {
        println!("  stack: at most {used} of 512 bytes ({name})");
    }
    let too_much: Vec<&str> = functions
        .iter()
        .filter(|(_, used)| *used > stack::ALLOWED)
        .map(|(name, _)| name.as_str())
        .collect();
    if too_much.is_empty() {
        return Ok(());
    }
    Err(format!(
        "more than {} bytes of stack in {}",
        stack::ALLOWED,
        too_much.join(", ")
    ))
}

/// Lint budget (BP-M1): fmt is instant; clippy cold-compiles under
/// nightly — 600s bounds a pathological hang, loudly (no retry: a
/// lint failure is a verdict, not a flake).
const LINT_TIMEOUT_SECS: u64 = 600;

/// fmt + clippy per BPF crate under the pinned nightly (BP-M1). No
/// `--all-targets`: the crates are bin-only `no_std` (test targets
/// cannot build there — `can't find crate for test`).
fn lint_bpf(root: &std::path::Path, channel: &str, rows: &[(&str, &str, &str, Strip)]) -> i32 {
    for (dir, _, _, _) in rows {
        let workdir = root.join("crates").join(dir);
        let target_dir = workdir.join("target");
        let target_dir = target_dir.to_string_lossy();
        for argv in [
            &["run", channel, "cargo", "fmt", "--check"][..],
            &[
                "run",
                channel,
                "cargo",
                "clippy",
                "--locked",
                "--target-dir",
                &target_dir,
                "--",
                "-D",
                "warnings",
            ][..],
        ] {
            match run_child_in_timeout(&workdir, "rustup", argv, LINT_TIMEOUT_SECS) {
                Some(0) => {}
                Some(code) => return code,
                None => {
                    eprintln!(
                        "xtask build --bpf: [{dir}] lint step timed out after {LINT_TIMEOUT_SECS}s"
                    );
                    return 1;
                }
            }
        }
    }
    0
}

/// BPF object build budget (4B-L2): the linker hang flake spins for
/// 7+ minutes on a <1s link — 120s bounds it with a loud retry.
const BUILD_TIMEOUT_SECS: u64 = 120;

/// Build + strip one BPF object row.
fn build_one(
    root: &std::path::Path,
    channel: &str,
    dir: &str,
    bin: &str,
    out: &str,
    strip: Strip,
) -> i32 {
    let workdir = root.join("crates").join(dir);
    // This is also the path consumed below. An ambient host target must
    // never redirect compilation while we read an older per-crate object.
    let target_dir = workdir.join("target");
    let target_dir = target_dir.to_string_lossy();
    // BP-M2: the committed lockfiles are authoritative, like every host lane.
    let argv: &[&str] = &[
        "run",
        channel,
        "cargo",
        "build",
        "--locked",
        "--release",
        "--target-dir",
        &target_dir,
        "--bin",
        bin,
    ];
    // 4B-L2: timeout → loud retry-once → fail. The retry stays
    // visible so flakes stay counted, never silent.
    let code = match run_child_in_timeout(&workdir, "rustup", argv, BUILD_TIMEOUT_SECS) {
        Some(code) => code,
        None => {
            eprintln!("xtask build --bpf: [{out}] build timed out once; retrying once");
            match run_child_in_timeout(&workdir, "rustup", argv, BUILD_TIMEOUT_SECS) {
                Some(code) => code,
                None => {
                    eprintln!("xtask build --bpf: [{out}] build timed out twice; failing");
                    return 1;
                }
            }
        }
    };
    if code != 0 {
        return code;
    }
    let built = root
        .join("crates")
        .join(dir)
        .join("target/bpfel-unknown-none/release")
        .join(bin);
    let dest_dir = root.join("target/kryprobe-bpf");
    let dest = dest_dir.join(out);
    if let Err(err) = fs::create_dir_all(&dest_dir) {
        eprintln!(
            "xtask build --bpf: cannot create {}: {err}",
            dest_dir.display()
        );
        return 1;
    }
    let bytes = match fs::read(&built) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("xtask build --bpf: cannot read {}: {err}", built.display());
            return 1;
        }
    };
    let stripped = match strip {
        Strip::GcDeadFuncs => strip::strip_dead_text_funcs(&bytes),
        Strip::DropUnreferencedText => strip::drop_unreferenced_text(&bytes),
    };
    let stripped = match stripped {
        Ok((stripped, report)) => {
            if report.removed.is_empty() {
                println!("+ strip [{out}]: no dead .text functions");
            } else {
                println!(
                    "+ strip [{out}]: removed {} ({} -> {} .text bytes)",
                    report.removed.join(", "),
                    report.text_before,
                    report.text_after
                );
            }
            stripped
        }
        Err(err) => {
            eprintln!("xtask build --bpf [{out}]: {err}");
            return 1;
        }
    };
    if let Err(err) = fs::write(&dest, &stripped) {
        eprintln!("xtask build --bpf: cannot write {}: {err}", dest.display());
        return 1;
    }
    println!("+ wrote {} (stripped)", dest.display());
    0
}

/// BPF lane: object (incremental) + fixture bin, then the pipeline tests.
///
/// Unprivileged runs pass through the loader's honest Denied path;
/// privileged runs execute the full attach/drain/loss roundtrip.
pub(crate) fn test_bpf() -> i32 {
    let code = build_bpf();
    if code != 0 {
        return code;
    }
    for bin in ["spine_fixture", "token_worker"] {
        let code = run_child(
            "cargo",
            &[
                "build",
                "--locked",
                "-p",
                "kryprobe-privilege",
                "--bin",
                bin,
            ],
        );
        if code != 0 {
            return code;
        }
    }
    let code = run_child(
        "cargo",
        &[
            "build",
            "--locked",
            "-p",
            "kryprobe-cli",
            "--bin",
            "kryprobe",
        ],
    );
    if code != 0 {
        return code;
    }
    for (package, suite) in bpf_lane_suites() {
        let mut args = vec!["test", "--locked", "-p", package, "--test", suite];
        args.extend(suite_libtest_tail(suite));
        let code = run_child("cargo", &args);
        if code != 0 {
            return code;
        }
    }
    0
}

/// BPF lane suites. Keep the `("pkg", "suite"),` line shape: the
/// `lane_guard` integration test enrolls suites by parsing these
/// lines textually.
fn bpf_lane_suites() -> [(&'static str, &'static str); 12] {
    [
        ("kryprobe-privilege", "bpf_pipeline"),
        ("kryprobe-privilege", "decoy_pid"),
        ("kryprobe-privilege", "token_plumbing"),
        ("kryprobe-privilege", "kcrypto_attach"),
        ("kryprobe-privilege", "kcrypto_agg"),
        ("kryprobe-privilege", "kcrypto_canary"),
        ("kryprobe-privilege", "kcrypto_ctx"),
        ("kryprobe-privilege", "kcrypto_lifecycle_object"),
        ("kryprobe-privilege", "kcrypto_lifecycle_decode"),
        ("kryprobe-privilege", "kcrypto_lifecycle_sensor"),
        ("kryprobe-privilege", "kcrypto_tfm_lifecycle"),
        ("kryprobe-cli", "cli_bpf_e2e"),
    ]
}

/// Suites that run single-threaded (`--test-threads=1`).
///
/// `kcrypto_ctx` only: libtest threads share a tgid and the ctx
/// sensors are system-wide, so parallel bodies land in each other's
/// per-tgid rows (F-B3 — parallel-only failures; serial 11/11 +
/// sudo-lane --exact 5/5 prove the bodies, not the shape).
const SERIAL_SUITES: &[&str] = &["kcrypto_ctx"];

/// libtest tail for one lane suite (pure for tests): the TFM suite's
/// three live bodies need a successful runtime fsession probe, so the
/// sudo runner accounts for those individually and this lane always
/// runs the suite's host and fixture bodies (no libtest tail at
/// all); every other suite runs `--include-ignored`, serial suites
/// additionally single-threaded.
fn suite_libtest_tail(suite: &str) -> Vec<&'static str> {
    if suite == "kcrypto_tfm_lifecycle" {
        return Vec::new();
    }
    let mut tail = vec!["--", "--include-ignored"];
    if SERIAL_SUITES.contains(&suite) {
        tail.push("--test-threads=1");
    }
    tail
}

/// True when `rustup run <channel> <args...>` succeeds.
fn rustup_probe(channel: &str, args: &[&str]) -> bool {
    let mut full = vec!["run", channel];
    full.extend_from_slice(args);
    Command::new("rustup")
        .args(full)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// True when `rustup run <channel> rustc --version` succeeds.
fn toolchain_present(channel: &str) -> bool {
    rustup_probe(channel, &["rustc", "--version"])
}

/// Walk up to the directory containing `crates/bpf-spine/Cargo.toml`.
fn workspace_root() -> Option<PathBuf> {
    crate::root::climb_to("crates/bpf-spine/Cargo.toml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockfile_sync_ignores_root_stanza() {
        // BP-M2: the twin lockfiles must agree modulo the root
        // package stanza (the crate name differs by design).
        // Registry stanzas carry `source = "registry+..."` (real
        // lock text); first-party path stanzas carry no source.
        let spine = "version = 4\n\n[[package]]\nname = \"bpf-spine\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"aya-ebpf\"\nversion = \"0.2.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"kryprobe-abi\"\nversion = \"0.2.0\"\n";
        let kcrypto = spine
            .replace("bpf-spine", "bpf-kcrypto")
            .replace("kryprobe-abi", "kryprobe-bpf-shared");
        assert_eq!(lockfile_sync_key(spine), lockfile_sync_key(&kcrypto));
        let drifted = spine.replace("0.2.1", "0.2.2");
        assert_ne!(lockfile_sync_key(spine), lockfile_sync_key(&drifted));
    }

    #[test]
    fn kctx_suite_runs_serial() {
        // F-B3: libtest threads share a tgid and the ctx sensors are
        // system-wide, so only the kctx suite runs serially
        // (--test-threads=1); every other suite keeps the parallel
        // shape (serial 11/11 + sudo-lane --exact 5/5 prove the bodies).
        assert_eq!(SERIAL_SUITES, &["kcrypto_ctx"]);
        for serial in SERIAL_SUITES {
            assert!(
                bpf_lane_suites().iter().any(|(_, suite)| suite == serial),
                "serial suite enrolled in the lane table: {serial}"
            );
        }
        assert_eq!(
            suite_libtest_tail("kcrypto_ctx"),
            ["--", "--include-ignored", "--test-threads=1"]
        );
    }

    #[test]
    fn other_suites_keep_parallel_shape() {
        assert_eq!(
            suite_libtest_tail("kcrypto_agg"),
            ["--", "--include-ignored"]
        );
        assert!(suite_libtest_tail("kcrypto_tfm_lifecycle").is_empty());
    }

    #[test]
    fn linker_version_gate() {
        // 4B-M6: exact pin match only — a drifted linker changes
        // emitted objects the strip recipes are sensitive to.
        assert!(linker_version_ok("bpf-linker 0.10.4\n"));
        assert!(!linker_version_ok("bpf-linker 0.10.5\n"));
        assert!(!linker_version_ok("bpf-linker 0.10.4-rc1\n"));
        assert!(!linker_version_ok(""));
        assert!(!linker_version_ok("not-a-linker 0.10.4\n"));
    }
}
