// SPDX-License-Identifier: GPL-3.0-or-later
//! P6/T11 views suite: task-lifetime contexts, filters, aggregates,
//! lifecycle session streaming, and subcommand help.
//!
//! RED-first: these tests name the P6 contract (task record items 2–6,
//! tests plan `kcrypto_views` row). Unprivileged and hermetic, except
//! `proc_start_marker_reads_own_lifetime`, which reads only the test's
//! own `/proc/self` (no fixture, no VM).

use kryprobe_cli::args::{ArgsError, parse};
use kryprobe_privilege::kcrypto_context::{
    CompletionContext, ExecutionContext, ExecutionKind, FilterVerdict, RequestContext, StackMarker,
    SubmitterContext, TaskLifetime, UnknownPolicy, apply_filter, read_start_marker,
};
use kryprobe_report::{SessionWriter, validate_lifecycle_session};

fn argv(words: &[&str]) -> Vec<String> {
    std::iter::once("kryprobe")
        .chain(words.iter().copied())
        .map(str::to_owned)
        .collect()
}

/// Runs `kryprobe …` through the library shell, capturing both streams.
fn run(words: &[&str]) -> (i32, String, String) {
    let argv = argv(words);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = kryprobe_cli::run(&argv, &mut stdout, &mut stderr);
    (
        code,
        String::from_utf8(stdout).expect("stdout utf-8"),
        String::from_utf8(stderr).expect("stderr utf-8"),
    )
}

fn lifetime(pid: u32, marker: Option<u64>) -> TaskLifetime {
    TaskLifetime {
        pid,
        tgid: pid,
        start_marker: marker,
    }
}

fn submitter(pid: u32, marker: Option<u64>) -> SubmitterContext {
    SubmitterContext {
        lifetime: lifetime(pid, marker),
        comm: Some("fixture".to_owned()),
        uid: Some(1000),
        cgroup: Some(7),
        ppid: Some(1),
        stack: StackMarker::Full,
    }
}

fn admitted_request() -> RequestContext {
    RequestContext {
        request_id: "req:1".to_owned(),
        submitter: Some(submitter(100, Some(50_000))),
        execution: ExecutionContext {
            kind: ExecutionKind::Process(lifetime(100, Some(50_000))),
        },
        completion: None,
        evidence_version: "evidence:p6-test".to_owned(),
        rule_version: "rule:p6-test".to_owned(),
        consumer_label: None,
    }
}

// ---------------------------------------------------------------------------
// C01: PID reuse is a new task lifetime.
// ---------------------------------------------------------------------------

#[test]
fn proc_start_marker_reads_own_lifetime() {
    // The marker read is best-effort over /proc: our own pid has a
    // start time; a dead pid has none (never a panic, never a guess).
    let own = std::process::id();
    let marker = read_start_marker(own);
    assert!(
        marker.is_some_and(|m| m > 0),
        "own pid must have a nonzero start marker"
    );
    assert_eq!(read_start_marker(u32::MAX), None, "dead pid stays None");
}

// ---------------------------------------------------------------------------
// O02: completion on another worker under a submitter PID filter — the
// admitted completion follows its request.
// ---------------------------------------------------------------------------

#[test]
fn worker_completion_survives_submitter_filter() {
    let mut req = admitted_request();
    // Completion lands on another worker (pid 7), not the submitter.
    req.completion = Some(CompletionContext {
        landed: ExecutionContext {
            kind: ExecutionKind::Worker {
                worker: lifetime(7, Some(11)),
                handoff: Some(lifetime(100, Some(50_000))),
            },
        },
        follows_request: true,
    });
    // A submitter-pid filter naming the ORIGINAL submitter admits the
    // request; the completion follows even though pid 7 itself would
    // fail the filter.
    let filter = kryprobe_privilege::kcrypto_context::ContextFilter {
        submitter_pid: Some(100),
        unknown_policy: UnknownPolicy::Exclude,
        ..Default::default()
    };
    let verdict = apply_filter(&req, &filter);
    assert_eq!(
        verdict,
        FilterVerdict::Admitted,
        "admitted completion follows its request"
    );
    // Control: a filter naming nobody involved filters the request out.
    let other = kryprobe_privilege::kcrypto_context::ContextFilter {
        submitter_pid: Some(4242),
        unknown_policy: UnknownPolicy::Exclude,
        ..Default::default()
    };
    assert_eq!(apply_filter(&req, &other), FilterVerdict::FilteredOut);
}

// ---------------------------------------------------------------------------
// Unknown populations: never silently dropped.
// ---------------------------------------------------------------------------

#[test]
fn unknown_consumer_is_not_dropped_silently() {
    // A request whose submitter is entirely unknown, under a filter
    // that excludes unknowns: verdict Unknown (counted, visible), never
    // a silent drop and never Admitted-by-default.
    let mut req = admitted_request();
    req.submitter = None;
    let filter = kryprobe_privilege::kcrypto_context::ContextFilter {
        submitter_pid: Some(100),
        unknown_policy: UnknownPolicy::Exclude,
        ..Default::default()
    };
    assert_eq!(apply_filter(&req, &filter), FilterVerdict::Unknown);
    // Under the include-unknowns policy the same request is admitted —
    // the policy is explicit, per filter, never a global default smuggle.
    let include = kryprobe_privilege::kcrypto_context::ContextFilter {
        submitter_pid: Some(100),
        unknown_policy: UnknownPolicy::Include,
        ..Default::default()
    };
    assert_eq!(apply_filter(&req, &include), FilterVerdict::Admitted);
    // Filtered and unknown populations stay separate tallies.
    let mut tally = kryprobe_privilege::kcrypto_context::FilterTally::default();
    tally.record(FilterVerdict::Admitted);
    tally.record(FilterVerdict::FilteredOut);
    tally.record(FilterVerdict::Unknown);
    assert_eq!(
        (tally.admitted, tally.filtered_out, tally.unknown),
        (1, 1, 1)
    );
}

// ---------------------------------------------------------------------------
// Streaming: unknown versions refuse; missing trailers cannot be clean.
// ---------------------------------------------------------------------------

fn session_fixture() -> String {
    let mut writer = SessionWriter::new("session:views");
    writer
        .session_start(
            "request-lifecycle",
            "evidence:v1",
            "rule:v1",
            kryprobe_report::KCRYPTO_LIFECYCLE_V1,
        )
        .expect("start emits");
    writer
        .observation(&serde_json::json!({
            "schema": "kryprobe.kcrypto.lifecycle/v1",
            "request_id": "fixture:req-1",
            "tfm_id": null,
            "terminal": "sync",
            "status": 0,
            "duration_ns": "120",
        }))
        .expect("valid observation emits");
    writer.receipt(true, 1, 1, 0).expect("receipt emits");
    writer.into_string()
}

#[test]
fn unknown_stream_version_refuses() {
    // Control: the well-formed fixture validates clean.
    assert!(
        validate_lifecycle_session(&session_fixture()).is_empty(),
        "fixture must validate clean"
    );
    // A foreign-version record anywhere refuses the WHOLE stream.
    let evil = session_fixture().replacen(
        "kryprobe.kcrypto.lifecycle-session/v1",
        "kryprobe.kcrypto.lifecycle-session/v9",
        1,
    );
    let findings = validate_lifecycle_session(&evil);
    assert!(
        !findings.is_empty(),
        "foreign stream version must refuse, not parse"
    );
    // An embedded observation with a foreign payload version is a
    // stream defect too, not a silent skip. (Target the observation's
    // record: the bare version string also appears in the start
    // record's pinned payload_schema declaration.)
    let evil_payload = session_fixture().replacen(
        "\"schema\":\"kryprobe.kcrypto.lifecycle/v1\",\"status\"",
        "\"schema\":\"kryprobe.kcrypto.lifecycle/v9\",\"status\"",
        1,
    );
    assert!(
        evil_payload.contains("lifecycle/v9"),
        "mutation must land inside the embedded record"
    );
    assert!(
        !validate_lifecycle_session(&evil_payload).is_empty(),
        "foreign payload version inside the envelope must refuse"
    );
}

#[test]
fn missing_terminal_trailer_cannot_be_clean() {
    // Strip the receipt: the stream is truncated — findings are nonempty
    // and no clean verdict is reachable.
    let fixture = session_fixture();
    let mut lines: Vec<&str> = fixture.lines().collect();
    assert!(lines.len() >= 2, "fixture needs start + receipt");
    lines.pop();
    let truncated = lines.join("\n") + "\n";
    let findings = validate_lifecycle_session(&truncated);
    assert!(
        !findings.is_empty(),
        "receiptless stream must carry findings"
    );
    assert!(
        findings.contains(&kryprobe_report::SessionFinding::MissingReceipt),
        "one finding names the missing terminal trailer: {findings:?}"
    );
}

// ---------------------------------------------------------------------------
// Help: the discovery path works and names the profile floor.
// ---------------------------------------------------------------------------

#[test]
fn subcommand_help_succeeds_and_names_profile_floor() {
    let (code, stdout, _) = run(&["report", "--help"]);
    assert_eq!(code, 0, "report --help must succeed, not usage-error");
    assert!(
        stdout.contains("request-lifecycle") && stdout.contains("7.0"),
        "report --help names the profile and its kernel floor: {stdout}"
    );
    // `--help` after flags still wins (early exit, no capture).
    let (code, stdout, _) = run(&["watch", "--system", "--help"]);
    assert_eq!(code, 0);
    assert!(
        stdout.starts_with("usage: kryprobe watch"),
        "flag-order help: {stdout}"
    );
    // Control: the global parser still rejects real usage errors.
    assert!(matches!(
        parse(&argv(&["watch", "--bogus"])),
        Err(ArgsError::Usage(_))
    ));
}

#[test]
fn check_help_names_own_exits() {
    // `check` documents its own exit family: 3 inconclusive, 10
    // violation — distinct from watch/report.
    let (code, stdout, _) = run(&["check", "--help"]);
    assert_eq!(code, 0, "check --help must succeed");
    assert!(stdout.contains("10 violation"), "exit 10: {stdout}");
    assert!(stdout.contains("3 none seen"), "exit 3: {stdout}");
    assert!(stdout.contains("--policy"), "policy flag: {stdout}");
    // Unknown subcommand help stays a usage error (exit 2), never a
    // silent empty page.
    let (code, _, stderr) = run(&["frobnicate", "--help"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("unknown command"), "names it: {stderr}");
}

#[test]
fn report_help_states_its_exits() {
    let (_, stdout, _) = run(&["report", "--help"]);
    assert!(
        stdout.contains("0 complete") && stdout.contains("3 something is missing"),
        "report help states its exits: {stdout}"
    );
    let (_, stdout, _) = run(&["watch", "--help"]);
    assert!(
        stdout.contains("exit codes: as `kryprobe report`"),
        "{stdout}"
    );
}

#[test]
fn policy_surface_rejects_loudly() {
    // Unknown policy versions refuse (exit 2 at the CLI), never parse.
    assert!(
        kryprobe_policy::parse_policy(r#"{"version": 2, "rules": []}"#).is_err(),
        "version 2 must refuse"
    );
    // Unknown match keys refuse — a typo never becomes a wildcard.
    assert!(
        kryprobe_policy::parse_rule(
            r#"{"id": "x", "source": "kernel-crypto", "match": {"bogus_key": 1}, "decision": "deny"}"#
        )
        .is_err(),
        "unknown match key must refuse"
    );
    // Unknown decisions refuse.
    assert!(
        kryprobe_policy::parse_rule(
            r#"{"id": "x", "source": "kernel-crypto", "match": {}, "decision": "maybe"}"#
        )
        .is_err(),
        "unknown decision must refuse"
    );
    // Control: the documented keys parse, including an empty match
    // (vacuous AND over the rule's source).
    let rule = kryprobe_policy::parse_rule(
        r#"{"id": "x", "source": "kernel-crypto", "match": {"context": "softirq", "uid": 0}, "decision": "report"}"#,
    )
    .expect("documented keys parse");
    assert!(!rule.match_spec.is_empty());
    let rule = kryprobe_policy::parse_rule(
        r#"{"id": "y", "source": "kernel-crypto", "match": {}, "decision": "deny"}"#,
    )
    .expect("empty match parses");
    assert!(rule.match_spec.is_empty());
}

#[test]
fn filter_surface_is_discoverable_and_typed() {
    // P6-N3: the help names every filter, and mistyped filter values are
    // usage errors (exit 2 at parse — no capture runs, deterministic on
    // every host).
    let (code, stdout, _) = run(&["report", "--help"]);
    assert_eq!(code, 0, "report --help must succeed");
    for name in kryprobe_report::intervals::Filter::names() {
        let flag = format!("--filter-{name}");
        assert!(
            stdout.contains(&flag),
            "report --help names {flag}: {stdout}"
        );
    }
    for argv in [
        vec!["watch", "--system", "--filter-pid", "nope"],
        vec!["watch", "--system", "--filter-uid", "-1"],
        vec!["report", "--system", "--filter-uid", "x"],
    ] {
        let (code, _, stderr) = run(&argv);
        assert_eq!(code, 2, "args {argv:?} must be a usage error");
        assert!(
            stderr.contains(": --filter-") && stderr.contains(argv[3]),
            "typed filter refusal: {stderr}"
        );
    }
}
