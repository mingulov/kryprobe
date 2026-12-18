// SPDX-License-Identifier: GPL-3.0-or-later
//! The count-only domain is explicitly requested and cannot choose symbols.
use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_kryprobe"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn discover_count_only_and_preserve_default_profile() {
    let help = run(&["library-counts", "--help"]);
    assert!(
        help.status.success(),
        "{}",
        String::from_utf8_lossy(&help.stderr)
    );
    let txt = String::from_utf8(help.stdout).unwrap();
    for term in ["--system", "--duration", "entries", "not", "API"] {
        assert!(txt.contains(term), "{term}: {txt}");
    }
    assert!(
        !String::from_utf8(run(&["report", "--help"]).stdout)
            .unwrap()
            .contains("api+lib"),
        "default must not silently enable a new domain"
    );
}

#[test]
fn require_system_explicit_bounded_duration_no_dynamic_targets() {
    for tail in [
        vec![],
        vec!["--system"],
        vec!["--duration", "1"],
        vec!["--system", "--duration", "0"],
        vec!["--system", "--duration", "301"],
        vec!["--system", "--duration", "1", "--symbol", "any"],
        vec!["--system", "--duration", "1", "--filter-pid", "1"],
    ] {
        let mut args = vec!["library-counts"];
        args.extend(tail);
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
}
