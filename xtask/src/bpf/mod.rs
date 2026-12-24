// SPDX-License-Identifier: GPL-3.0-or-later
//! `xtask build --bpf`: builds and checks the two BPF objects.

pub(crate) mod stack;
pub(crate) mod strip;

use crate::channel_from_file;
use crate::child::run_child_in_timeout;
use std::fs;
use std::process::Command;

const CRATE: &str = "crates/bpf-kcrypto";

/// The programs of the crate, and the object that each becomes.
const OBJECTS: [(&str, &str); 2] = [
    ("kcrypto", "kcrypto.bpf.o"),
    ("kcrypto-lifecycle", "kcrypto-lifecycle.bpf.o"),
];

/// Pinned linker (4B-M6): same fail-loud style as the nightly skew
/// gate — the strip recipe is sensitive to linker output shape.
const PINNED_BPF_LINKER: &str = "0.10.4";

/// True when `bpf-linker --version` output is exactly the pin.
fn linker_version_ok(text: &str) -> bool {
    let mut words = text.split_whitespace();
    matches!(words.next(), Some("bpf-linker")) && words.next() == Some(PINNED_BPF_LINKER)
}

/// Builds each object with the pinned nightly and bpf-linker.
pub(crate) fn build_bpf() -> i32 {
    let Some(root) = crate::root::climb_to("crates/bpf-kcrypto/Cargo.toml") else {
        eprintln!("xtask build --bpf: cannot find workspace root (no {CRATE} above here)");
        return 1;
    };
    let pin_file = root.join(CRATE).join("rust-toolchain.toml");
    let Some(channel) = channel_from_file(&pin_file) else {
        eprintln!(
            "xtask build --bpf: cannot read pinned channel from {}",
            pin_file.display()
        );
        return 1;
    };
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
    let code = lint_bpf(&root, &channel);
    if code != 0 {
        return code;
    }
    for (bin, out) in OBJECTS {
        let code = build_one(&root, &channel, bin, out);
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

/// fmt and clippy under the pinned nightly (BP-M1). No `--all-targets`:
/// the crate is bin-only `no_std` (test targets cannot build there —
/// `can't find crate for test`).
fn lint_bpf(root: &std::path::Path, channel: &str) -> i32 {
    let workdir = root.join(CRATE);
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
                eprintln!("xtask build --bpf: lint step timed out after {LINT_TIMEOUT_SECS}s");
                return 1;
            }
        }
    }
    0
}

/// BPF object build budget (4B-L2): the linker hang flake spins for
/// 7+ minutes on a <1s link — 120s bounds it with a loud retry.
const BUILD_TIMEOUT_SECS: u64 = 120;

/// Builds one object and removes what the kernel would refuse in it.
fn build_one(root: &std::path::Path, channel: &str, bin: &str, out: &str) -> i32 {
    let workdir = root.join(CRATE);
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
    let built = workdir.join("target/bpfel-unknown-none/release").join(bin);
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
    let stripped = match strip::drop_unreferenced_text(&bytes) {
        Ok(stripped) => stripped,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linker_version_gate() {
        // 4B-M6: exact pin match only — a drifted linker changes
        // emitted objects the strip recipe is sensitive to.
        assert!(linker_version_ok("bpf-linker 0.10.4\n"));
        assert!(!linker_version_ok("bpf-linker 0.10.5\n"));
        assert!(!linker_version_ok("bpf-linker 0.10.4-rc1\n"));
        assert!(!linker_version_ok(""));
        assert!(!linker_version_ok("not-a-linker 0.10.4\n"));
    }
}
