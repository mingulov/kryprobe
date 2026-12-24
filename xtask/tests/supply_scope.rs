// SPDX-License-Identifier: GPL-3.0-or-later
//! `xtask verify supply` checks the programs and the BPF code, wherever it is
//! started. A script in the place of the scanner writes down how it is called.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

fn check_scope(relative: &str, exit: i32) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let root = root.canonicalize().unwrap();
    let scratch = kryprobe_testkit::TempDir::named("supply-scope").unwrap();
    let dir = scratch.path();
    let log = dir.join("calls");
    symlink(env!("CARGO"), dir.join("cargo")).unwrap();
    let scanner = dir.join("cargo-deny");
    let script = format!(
        "#!/bin/sh\n[ \"$1\" != --version ] || exit 0\n\
         printf '%s: %s\\n' \"$PWD\" \"$*\" >> \"$LOG\"\nexit {exit}\n"
    );
    fs::write(&scanner, script).unwrap();
    fs::set_permissions(&scanner, fs::Permissions::from_mode(0o700)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["verify", "supply"])
        .current_dir(root.join(relative))
        .env_clear()
        .env("HOME", dir)
        .env("CARGO_HOME", dir)
        .env("CARGO_NET_OFFLINE", "true")
        .env("PATH", dir)
        .env("LOG", &log)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(exit), "from {relative}: {stderr}");
    let line = |manifest| {
        let root = root.display();
        format!("{root}: deny --locked --manifest-path {manifest} --config deny.toml check\n")
    };
    let mut expected = line("Cargo.toml");
    if exit == 0 {
        expected += &line("crates/bpf-kcrypto/Cargo.toml");
    }
    assert_eq!(fs::read_to_string(log).unwrap(), expected);
}

#[test]
fn supply_checks_both_lock_files_from_anywhere() {
    check_scope(".", 0);
    check_scope("crates/kryprobe-cli", 0);
}

#[test]
fn a_finding_of_the_scanner_fails() {
    check_scope(".", 3);
}
