// SPDX-License-Identifier: GPL-3.0-or-later
//! Verify supply scope from the workspace root and from a member.
//! Use real Cargo dispatch but private, offline argv recorders, never scanners.
//! Promoted from `pr-13`; the deny stub additionally records its cwd
//! (final-proposal A13: deny is cwd-dependent, so the proof asserts
//! the cwd canonicalizes to the root alongside the three locks).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

fn check_scope(relative: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let scratch = kryprobe_testkit::TempDir::named("supply-scope").unwrap();
    let dir = scratch.path();
    let log = dir.join("calls");
    symlink(env!("CARGO"), dir.join("cargo")).unwrap();
    for tool in ["cargo-deny", "cargo-audit"] {
        let path = dir.join(tool);
        fs::write(
            &path,
            r#"#!/bin/sh
set -eu
[ "$1" != --version ] || exit 0
case "$0" in */cargo-deny) printf '%s\n' deny >> "$LOG"; printf 'cwd=%s\n' "$PWD" >> "$LOG"; exit 0 ;; esac
file=Cargo.lock
while [ "$#" -gt 0 ]; do
    case "$1" in
        --file|-f) shift; file=$1 ;;
        --file=*) file=${1#--file=} ;;
        -f?*) file=${1#-f} ;;
    esac
    shift
done
case "$file" in /*) ;; *) file=$PWD/$file ;; esac
printf '%s\n' "$file" >> "$LOG"
if [ ! -s "$file" ]; then
    printf 'cannot read supplied lockfile: %s\n' "$file" >&2
    exit 41
fi
"#,
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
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
    assert!(
        out.status.success(),
        "from {relative}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let calls = fs::read_to_string(log).unwrap();
    let mut lines = calls.lines();
    assert_eq!(lines.next(), Some("deny"));
    let cwd = lines
        .next()
        .and_then(|line| line.strip_prefix("cwd="))
        .expect("deny cwd record");
    assert_eq!(
        fs::canonicalize(cwd).unwrap(),
        root,
        "deny ran from the workspace root"
    );
    let observed: Vec<_> = lines.map(|f| fs::canonicalize(f).unwrap()).collect();
    let expected = [
        "Cargo.lock",
        "crates/bpf-kcrypto/Cargo.lock",
        "crates/bpf-spine/Cargo.lock",
    ]
    .map(|path| root.join(path).canonicalize().unwrap());
    assert_eq!(observed, expected);
}

#[test]
fn supply_reads_the_three_locks_from_root() {
    check_scope(".");
}

#[test]
fn supply_reads_the_same_three_locks_from_a_member() {
    check_scope("crates/kryprobe-cli");
}
