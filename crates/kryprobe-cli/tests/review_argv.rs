// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline CLI contracts. Parse only, never dispatch an inspection or report.
//!
//! Promoted from `pr-16` (A8+B6 exactly-once guard); the A11 selftest-help
//! exits method + helpers promoted with the A11 help-text fix.
use kryprobe_cli::args::{self, ArgsError};

fn parse(words: &[&str]) -> Result<args::Args, ArgsError> {
    let argv: Vec<String> = std::iter::once("kryprobe")
        .chain(words.iter().copied())
        .map(str::to_owned)
        .collect();
    args::parse(&argv)
}

fn expect_usage(words: &[&str]) {
    let result = parse(words);
    assert!(
        matches!(result, Err(ArgsError::Usage(_))),
        "expected a usage refusal for {words:?}, got {result:?}"
    );
}

#[test]
fn single_pid_and_missing_pid_controls() {
    assert!(parse(&["inspect", "--json", "--pid", "123"]).is_ok());
    expect_usage(&["inspect", "--json"]);
    expect_usage(&["inspect", "--pid"]);
}

#[test]
fn conflicting_pid_is_not_silently_replaced() {
    expect_usage(&["inspect", "--pid", "123", "--json", "--pid", "456"]);
}

#[test]
fn identical_pid_occurrences_also_violate_exactly_once() {
    expect_usage(&["inspect", "--pid", "123", "--pid", "123"]);
}

#[test]
fn single_and_missing_destination_controls() {
    for sub in [["selftest", "synthetic"], ["report", "--system"]] {
        assert!(parse(&[sub[0], sub[1], "--out", "selected"]).is_ok());
        expect_usage(&[sub[0], sub[1], "--out"]);
    }
}

// Proposed duplicate-destination behavior. Do not silently drop either request.
#[test]
fn two_synthetic_destinations_are_ambiguous() {
    expect_usage(&["selftest", "synthetic", "--out", "first", "--out", "second"]);
}

#[test]
fn two_report_destinations_are_ambiguous() {
    expect_usage(&["report", "--system", "--out", "first", "--out", "second"]);
}

// Third --out site: selftest bpf shares the same exactly-once guard.
#[test]
fn selftest_bpf_destination_controls() {
    assert!(parse(&["selftest", "bpf", "--out", "selected"]).is_ok());
    assert!(parse(&["selftest", "bpf", "--calls", "3", "--out", "selected"]).is_ok());
    expect_usage(&["selftest", "bpf", "--out"]);
}

#[test]
fn two_bpf_destinations_are_ambiguous() {
    expect_usage(&["selftest", "bpf", "--out", "first", "--out", "second"]);
    expect_usage(&[
        "selftest", "bpf", "--calls", "3", "--out", "first", "--out", "second",
    ]);
}

// Companion patch: token mint/status operands refuse repeats at parse
// time, before any privileged action.
#[test]
fn mint_operand_controls() {
    assert!(parse(&["token", "mint"]).is_ok());
    assert!(parse(&["token", "mint", "--bin", "a", "--receipt", "r"]).is_ok());
    assert!(parse(&["token", "status"]).is_ok());
    assert!(parse(&["token", "status", "--bin", "a"]).is_ok());
    expect_usage(&["token", "mint", "--bin"]);
    expect_usage(&["token", "mint", "--receipt"]);
    expect_usage(&["token", "status", "--bin"]);
}

#[test]
fn duplicate_mint_bin_is_ambiguous() {
    expect_usage(&["token", "mint", "--bin", "first", "--bin", "second"]);
    expect_usage(&["token", "mint", "--bin", "same", "--bin", "same"]);
}

#[test]
fn duplicate_mint_receipt_is_ambiguous() {
    expect_usage(&["token", "mint", "--receipt", "first", "--receipt", "second"]);
    expect_usage(&[
        "token",
        "mint",
        "--bin",
        "a",
        "--receipt",
        "first",
        "--receipt",
        "second",
    ]);
}

#[test]
fn duplicate_status_bin_is_ambiguous() {
    expect_usage(&["token", "status", "--bin", "first", "--bin", "second"]);
}

fn lists_exit(command: &str, code: u8) -> bool {
    let help = args::subcommand_help(command).expect("documented command");
    let section = help.split_once("exits:").expect("exit code list").1;
    section.split_whitespace().any(|token| {
        token
            .trim_matches(|c: char| !c.is_ascii_digit())
            .parse::<u8>()
            == Ok(code)
    })
}

#[test]
fn existing_help_exit_controls() {
    assert!(lists_exit("doctor", 3));
    assert!(lists_exit("check", 10));
    assert!(lists_exit("selftest", 2));
}

#[test]
fn selftest_help_lists_partial_and_unavailable_exits() {
    let missing: Vec<_> = [3, 4]
        .into_iter()
        .filter(|n| !lists_exit("selftest", *n))
        .collect();
    assert!(missing.is_empty(), "selftest help omits exits {missing:?}");
}
