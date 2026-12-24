// SPDX-License-Identifier: GPL-3.0-or-later
//! README pins (3B-H2): the exit-code table is the `USAGE` family
//! verbatim — README edits and CLI edits cannot drift apart.

/// The exit codes, mirrored from `args::USAGE`.
const EXITS: &[(u8, &str)] = &[
    (0, "complete"),
    (1, "internal error"),
    (2, "wrong usage or input"),
    (3, "something is missing, and the output says what"),
    (4, "this computer or user cannot do it"),
    (5, "this boot was already recorded (boot)"),
    (10, "policy violation (check)"),
];

fn readme() -> String {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    std::fs::read_to_string(&path).expect("README reads")
}

#[test]
fn readme_pins_usage_exits() {
    let usage = kryprobe_cli::args::USAGE;
    let usage = usage.split_whitespace().collect::<Vec<_>>().join(" ");
    let readme = readme();
    // The pin table itself tracks USAGE (CLI side cannot drift).
    for (code, meaning) in EXITS {
        assert!(
            usage.contains(&format!("{code} {meaning}")),
            "USAGE must carry exit {code} ({meaning})"
        );
    }
    // README carries every (code, meaning) pair as a table row.
    for line in readme.lines().filter(|line| line.starts_with('|')) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() < 4 {
            continue;
        }
        if let Ok(code) = cells[1].parse::<u8>() {
            let want = EXITS
                .iter()
                .find(|(c, _)| *c == code)
                .unwrap_or_else(|| panic!("README exit row {code} unknown to the pin table"));
            assert_eq!(cells[2], want.1, "README meaning for exit {code}");
        }
    }
    for (code, meaning) in EXITS {
        assert!(
            readme.lines().any(|line| {
                line.starts_with('|')
                    && line.contains(&format!("| {code} "))
                    && line.contains(meaning)
            }),
            "README must table exit {code} ({meaning})"
        );
    }
}

/// The quick start and the packages have it as the first thing to look at.
#[test]
fn the_example_report_shows_what_the_quick_start_says() {
    let example = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/example.jsonl");
    let report = std::process::Command::new(env!("CARGO_BIN_EXE_kryprobe"))
        .args(["report", example])
        .output()
        .expect("runs");
    assert_eq!(report.status.code(), Some(0));
    let text = String::from_utf8(report.stdout).expect("text");
    for shown in ["nothing is missing", " dm-crypt ", " ipsec ", " wireguard "] {
        assert!(text.contains(shown), "{shown}: {text}");
    }
}
