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

// P2W: the gated session destination shares the same exactly-once
// guard (a repeated --session-out is ambiguous, a missing value is
// a usage error), and only the gated pair takes it.
#[test]
fn report_session_out_destination_controls() {
    assert!(
        parse(&[
            "report",
            "--system",
            "--require-ready",
            "--session-out",
            "raw.json"
        ])
        .is_ok()
    );
    expect_usage(&["report", "--system", "--require-ready", "--session-out"]);
    expect_usage(&[
        "report",
        "--system",
        "--require-ready",
        "--session-out",
        "first",
        "--session-out",
        "second",
    ]);
    expect_usage(&[
        "report",
        "--system",
        "--require-ready",
        "--session-out",
        "same",
        "--session-out",
        "same",
    ]);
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

fn usage_text(words: &[&str]) -> String {
    match parse(words) {
        Err(ArgsError::Usage(reason)) => reason,
        other => panic!("expected a usage refusal for {words:?}, got {other:?}"),
    }
}

/// Every single-value flag of the live commands, with a valid value.
const LIVE_VALUE_FLAGS: [(&str, &str, &str); 25] = [
    ("watch", "--source", "kernel-crypto"),
    ("watch", "--duration", "1"),
    ("watch", "--token", "t"),
    ("watch", "--kcrypto-profile", "api-returns"),
    ("watch", "--filter-pid", "1"),
    ("watch", "--filter-uid", "1"),
    ("watch", "--filter-comm", "dd"),
    ("watch", "--group-by", "none"),
    ("watch", "--filter-cgroup-id", "1"),
    ("watch", "--workload-metadata", "m"),
    ("report", "--source", "kernel-crypto"),
    ("report", "--duration", "1"),
    ("report", "--token", "t"),
    ("report", "--format", "human"),
    ("report", "--kcrypto-profile", "api-returns"),
    ("report", "--filter-pid", "1"),
    ("report", "--filter-uid", "1"),
    ("report", "--filter-comm", "dd"),
    ("report", "--group-by", "none"),
    ("report", "--filter-cgroup-id", "1"),
    ("report", "--workload-metadata", "m"),
    ("check", "--source", "kernel-crypto"),
    ("check", "--duration", "1"),
    ("check", "--token", "t"),
    ("check", "--kcrypto-profile", "api-returns"),
];

#[test]
fn repeated_live_value_flags_are_ambiguous() {
    for (command, flag, value) in LIVE_VALUE_FLAGS {
        let mut words = vec![command, "--system"];
        if command == "check" {
            words.extend(["--policy", "p"]);
        }
        words.extend([flag, value]);
        assert!(parse(&words).is_ok(), "single {command} {flag} stays valid");
        words.extend([flag, value]);
        assert_eq!(
            usage_text(&words),
            format!("{command}: {flag} may occur only once")
        );
    }
    expect_usage(&["check", "--system", "--policy", "a", "--policy", "b"]);
    expect_usage(&["selftest", "bpf", "--calls", "3", "--calls", "4"]);
    // Repeating a switch cannot change its meaning: still accepted.
    assert!(parse(&["watch", "--system", "--system"]).is_ok());
}

/// A forgotten value must not swallow the next option: the option
/// would be dropped and its name used as a path or a filter.
#[test]
fn an_option_is_never_taken_as_a_value() {
    for words in [
        &["report", "--system", "--out", "--exclude-selftest"][..],
        &["report", "--system", "--filter-comm", "--expose-stack-ips"],
        &["watch", "--system", "--token", "--duration", "5"],
        &["check", "--system", "--policy", "--duration", "5"],
        &["selftest", "synthetic", "--out", "--out"],
        &["selftest", "bpf", "--out", "--calls", "3"],
        &["token", "mint", "--receipt", "--force"],
        &["boot", "capture", "--run-root", "--store-root", "/x"],
    ] {
        let reason = usage_text(words);
        assert!(reason.contains("needs a value"), "{words:?}: {reason}");
    }
    // The explicit spelling of such a file name still works.
    assert!(parse(&["report", "--system", "--out", "./--exclude-selftest"]).is_ok());
}

/// The kernel cuts a thread name to 15 bytes, so a longer filter would
/// hide every row and read as "this program made no calls".
#[test]
fn comm_filter_that_no_thread_name_can_match_is_refused() {
    for command in ["watch", "report"] {
        let filter = |comm| parse(&[command, "--system", "--filter-comm", comm]);
        assert!(
            usage_text(&[command, "--system", "--filter-comm", "systemd-journald"])
                .contains("'systemd-journal'"),
            "{command}: names the spelling that matches"
        );
        assert!(filter("systemd-journal").is_ok());
        // Two bytes each: seven fit, eight do not.
        assert!(filter("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}").is_ok());
        assert!(filter("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}").is_err());
        // One invalid raw byte prints as one three-byte U+FFFD.
        assert!(filter("\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}").is_ok());
    }
}

/// The metadata file is an input: naming it as a destination would
/// replace it with the report.
#[test]
fn report_never_overwrites_its_metadata_input() {
    let gated = ["report", "--system", "--require-ready"];
    for (out, session) in [("./meta.json", "raw.json"), ("view.txt", "meta.json")] {
        let mut words = gated.to_vec();
        words.extend(["--out", out, "--session-out", session]);
        assert!(parse(&words).is_ok());
        words.extend(["--workload-metadata", "meta.json"]);
        assert!(usage_text(&words).contains("--workload-metadata"));
    }
    let mut words = gated.to_vec();
    words.extend(["--out", "view.txt", "--session-out", "raw.json"]);
    words.extend(["--workload-metadata", "meta.json"]);
    assert!(parse(&words).is_ok());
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

/// A denied target exits 4 (a process of another user); help must not send readers to "internal failure".
#[test]
fn inspect_help_lists_denied_exit() {
    assert!(lists_exit("inspect", 4));
}

/// The command reference names every option that `--help` offers.
#[test]
fn command_reference_lists_every_option() {
    let reference = include_str!("../../../docs/commands.md");
    let mut missing = Vec::new();
    for command in [
        "doctor", "inspect", "selftest", "token", "watch", "report", "check", "boot",
    ] {
        let documented: String = reference
            .lines()
            .filter(|line| line.starts_with(&format!("kryprobe {command} ")))
            .collect();
        let help = args::subcommand_help(command).expect("documented command");
        let synopsis = help.split("\n\n").next().expect("usage lines");
        for word in synopsis.split([' ', '[', ']', '\n']) {
            if word.starts_with("--")
                && !documented.contains(&format!("{word} "))
                && !documented.contains(&format!("{word}]"))
            {
                missing.push(format!("{command} {word}"));
            }
        }
    }
    assert!(missing.is_empty(), "docs/commands.md omits {missing:?}");
}

// Tier-2 P2W finding 5: one destination inside/through the other
// refuses at parse time (exit 2), before any capture — either
// direction; independent pairs parse.
#[test]
fn report_nested_destinations_refuse() {
    expect_usage(&[
        "report",
        "--system",
        "--require-ready",
        "--session-out",
        "view/raw.json",
        "--out",
        "view",
    ]);
    expect_usage(&[
        "report",
        "--system",
        "--require-ready",
        "--session-out",
        "view",
        "--out",
        "view/report.txt",
    ]);
    assert!(
        parse(&[
            "report",
            "--system",
            "--require-ready",
            "--session-out",
            "raw.json",
            "--out",
            "report.txt",
        ])
        .is_ok()
    );
}

// Tier-2 P2W finding 5': the aliased counterexample refuses at
// parse time (exit 2, the independence diagnostic) in BOTH
// directions — `alias`→`data` with `data/view` a symlink-to-dir —
// while the `jump/../view` over-refusal pair parses (the `..`
// ascends the physical dir, so it names `elsewhere/view`).
#[test]
fn report_aliased_destinations_refuse_at_parse() {
    let scratch = kryprobe_testkit::TempDir::named("p2w-fix2-argv").expect("scratch dir");
    let data = scratch.path().join("data");
    std::fs::create_dir(&data).expect("data dir");
    let target = scratch.path().join("target");
    std::fs::create_dir(&target).expect("target dir");
    std::os::unix::fs::symlink(&target, data.join("view")).expect("view symlink");
    std::os::unix::fs::symlink(&data, scratch.path().join("alias")).expect("alias symlink");
    let entry = data.join("view").to_string_lossy().into_owned();
    let nested = scratch
        .path()
        .join("alias")
        .join("view")
        .join("raw.json")
        .to_string_lossy()
        .into_owned();
    for (out, session_out) in [(&entry, &nested), (&nested, &entry)] {
        let argv = [
            "report",
            "--system",
            "--require-ready",
            "--session-out",
            session_out,
            "--out",
            out,
        ];
        match parse(&argv) {
            Err(ArgsError::Usage(reason)) => assert!(
                reason.contains("must be independent"),
                "independence diagnostic for {argv:?}: {reason}"
            ),
            result => panic!("aliased pair must refuse at parse: {argv:?} -> {result:?}"),
        }
    }
    // The over-refusal control parses.
    let elsewhere = scratch.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("elsewhere dir");
    std::fs::create_dir(elsewhere.join("sub")).expect("sub dir");
    std::os::unix::fs::symlink(elsewhere.join("sub"), scratch.path().join("jump"))
        .expect("jump symlink");
    let jumped = scratch
        .path()
        .join("jump")
        .join("..")
        .join("view")
        .to_string_lossy()
        .into_owned();
    let nested = scratch
        .path()
        .join("view")
        .join("raw.json")
        .to_string_lossy()
        .into_owned();
    assert!(
        parse(&[
            "report",
            "--system",
            "--require-ready",
            "--session-out",
            &nested,
            "--out",
            &jumped,
        ])
        .is_ok(),
        "`jump/../view` (elsewhere/view) parses"
    );
}

// Tier-2 P2W finding 5'': the CHAINED counterexample refuses at
// parse time (exit 2, the independence diagnostic) in BOTH
// directions — `data/view → ../target` with `shortcut →
// data/view` (the fix2 guard passed this pair: `canonicalize`
// resolved `shortcut` straight to `target`, never recording the
// `data/view` entry traversed inside).
#[test]
fn report_chained_destinations_refuse_at_parse() {
    let scratch = kryprobe_testkit::TempDir::named("p2w-fix3-argv").expect("scratch dir");
    let data = scratch.path().join("data");
    std::fs::create_dir(&data).expect("data dir");
    let target = scratch.path().join("target");
    std::fs::create_dir(&target).expect("target dir");
    std::os::unix::fs::symlink("../target", data.join("view")).expect("view symlink");
    std::os::unix::fs::symlink("data/view", scratch.path().join("shortcut"))
        .expect("shortcut symlink");
    let entry = data.join("view").to_string_lossy().into_owned();
    let nested = scratch
        .path()
        .join("shortcut")
        .join("raw.json")
        .to_string_lossy()
        .into_owned();
    for (out, session_out) in [(&entry, &nested), (&nested, &entry)] {
        let argv = [
            "report",
            "--system",
            "--require-ready",
            "--session-out",
            session_out,
            "--out",
            out,
        ];
        match parse(&argv) {
            Err(ArgsError::Usage(reason)) => assert!(
                reason.contains("must be independent"),
                "independence diagnostic for {argv:?}: {reason}"
            ),
            result => panic!("chained pair must refuse at parse: {argv:?} -> {result:?}"),
        }
    }
}
