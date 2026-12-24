// SPDX-License-Identifier: GPL-3.0-or-later
use super::super::{Cost, Driver, Keys, KeysInUse, Library, LibraryTotals, Loss, Missed};
use super::*;

const SESSION: &str = "6f1c2c1e-0f5e-4a53-9a0b-0a5a3f1f2d10";

fn start(part: u64, next_seq: u64) -> IntervalRecord {
    IntervalRecord::Start(Start {
        schema: INTERVALS_V2.to_owned(),
        session: SESSION.to_owned(),
        part,
        next_seq,
        version: "0.7.0".to_owned(),
        kernel: "6.12.0".to_owned(),
        boot_id: "b".to_owned(),
        time: "2026-12-23T10:00:00Z".to_owned(),
        monotonic_ns: 1_000,
        interval_seconds: Some(60),
        duration_seconds: None,
        hooks_expected: 20,
        hooks_attached: 20,
        hooks_unavailable: Vec::new(),
        caller_rows_max: 16_384,
        removes_ended_processes: true,
        calls_before_start: 3,
        probes: Some("kprobe.session".to_owned()),
        origins_known: Some(true),
        softirqs_known: Some(true),
        host: Some("web1".to_owned()),
        arch: Some("x86_64".to_owned()),
        fips: Some("disabled".to_owned()),
        filters: None,
        library: None,
    })
}

fn calls(seq: u64, comm: &str, calls: u64) -> IntervalRecord {
    IntervalRecord::Calls(Calls {
        seq,
        ..row(comm, calls)
    })
}

pub(in crate::intervals) fn row(comm: &str, calls: u64) -> Calls {
    Calls {
        schema: INTERVALS_V2.to_owned(),
        session: SESSION.to_owned(),
        seq: 1,
        family: "skcipher".to_owned(),
        algorithm: "cbc(aes)".to_owned(),
        driver: Some("cbc-aes-aesni".to_owned()),
        operation: "encrypt".to_owned(),
        function: None,
        result: "ok".to_owned(),
        context: "process".to_owned(),
        calls,
        bytes: Some(calls.saturating_mul(16)),
        tgid: 42,
        comm: Some(comm.to_owned()),
        uid: 0,
        cgroup_id: Some(7),
        process_start_ns: Some(99),
        last_ns: 5,
        origin: Some("af_alg".to_owned()),
        origin_function: None,
        inner: Some(false),
        error: None,
        key_bytes: None,
        iv_bytes: None,
        tag_bytes: None,
        process: None,
        program: None,
        cgroup_path: None,
        service: None,
        container: None,
    }
}

fn interval(seq: u64, rows: u64, calls: u64, loss: Vec<Loss>) -> IntervalRecord {
    IntervalRecord::Interval(Interval {
        schema: INTERVALS_V2.to_owned(),
        session: SESSION.to_owned(),
        seq,
        start_time: format!("2026-12-23T10:0{}:00Z", seq - 1),
        end_time: format!("2026-12-23T10:0{seq}:00Z"),
        start_ns: seq * 100,
        end_ns: seq * 100 + 100,
        read_ns: 1,
        rows,
        calls,
        complete: loss.is_empty(),
        loss,
        missed: Vec::new(),
        inner_calls: 0,
        filtered_calls: 0,
        library: None,
        cost: None,
        keys: None,
    })
}

fn rotated(next_part: u64, next_seq: u64) -> IntervalRecord {
    IntervalRecord::Rotated(Rotated {
        schema: INTERVALS_V2.to_owned(),
        session: SESSION.to_owned(),
        next_part,
        next_seq,
        time: "2026-12-23T10:05:00Z".to_owned(),
    })
}

fn end(intervals: u64, incomplete: u64, calls: u64, unexplained: Option<i64>) -> IntervalRecord {
    IntervalRecord::End(End {
        schema: INTERVALS_V2.to_owned(),
        session: SESSION.to_owned(),
        reason: "sigterm".to_owned(),
        time: "2026-12-23T10:05:00Z".to_owned(),
        intervals,
        incomplete_intervals: incomplete,
        calls,
        library_calls: None,
        unexplained_calls: unexplained,
    })
}

fn driver(seq: u64) -> IntervalRecord {
    IntervalRecord::Driver(Driver {
        schema: INTERVALS_V2.to_owned(),
        session: SESSION.to_owned(),
        seq,
        driver: "cbc-aes-aesni".to_owned(),
        algorithm: "cbc(aes)".to_owned(),
        module: Some("aesni_intel".to_owned()),
        priority: Some(400),
        selftest: Some("passed".to_owned()),
        fips: None,
        internal: false,
    })
}

fn text(records: &[IntervalRecord]) -> String {
    records
        .iter()
        .map(|record| serde_json::to_string(record).expect("record") + "\n")
        .collect()
}

/// A finished capture with these rows.
pub(in crate::intervals) fn whole_with(rows: &[Calls]) -> String {
    let calls = rows.iter().map(|row| row.calls).sum();
    let inner = rows.iter().filter(|row| !row.is_outer());
    let mut sealed = interval(1, rows.len() as u64, calls, vec![]);
    if let IntervalRecord::Interval(sealed) = &mut sealed {
        sealed.inner_calls = inner.map(|row| row.calls).sum();
    }
    let mut records = vec![start(1, 1)];
    records.extend(rows.iter().cloned().map(IntervalRecord::Calls));
    records.extend([sealed, end(1, 0, calls, Some(0))]);
    text(&records)
}

/// A call of the function `sha256` of the crypto library.
fn library_row(comm: &str, calls: u64) -> Calls {
    Calls {
        family: "library".to_owned(),
        algorithm: "sha256".to_owned(),
        driver: None,
        operation: "digest".to_owned(),
        function: Some("sha256".to_owned()),
        origin: Some("other".to_owned()),
        origin_function: Some("ima_calc_file_hash".to_owned()),
        ..row(comm, calls)
    }
}

/// The `interval` record of [`whole_with_library`].
pub(in crate::intervals) fn interval_with_library() -> Interval {
    whole_with_library(&[row("curl", 1)])
        .into_iter()
        .find_map(|record| match record {
            IntervalRecord::Interval(interval) => Some(interval),
            _ => None,
        })
        .expect("an interval")
}

/// A finished capture that also observed the crypto library.
pub(in crate::intervals) fn whole_with_library(rows: &[Calls]) -> Vec<IntervalRecord> {
    let calls = rows.iter().map(|row| row.calls).sum();
    let inner = rows.iter().filter(|row| !row.is_outer());
    let mut records = vec![
        start(1, 1),
        interval(1, 1, 5, vec![]),
        end(1, 0, 5, Some(0)),
    ];
    for record in &mut records {
        match record {
            IntervalRecord::Start(start) => {
                start.library = Some(Library {
                    functions_observed: 90,
                    functions_unavailable: vec!["aes_ccm_encrypt".to_owned()],
                    calls_before_start: 7,
                });
            }
            IntervalRecord::Interval(interval) => {
                interval.library = Some(LibraryTotals {
                    rows: rows.len() as u64,
                    calls,
                    inner_calls: inner.clone().map(|row| row.calls).sum(),
                    filtered_calls: 0,
                    functions_unavailable: Vec::new(),
                });
            }
            IntervalRecord::End(end) => end.library_calls = Some(calls),
            _ => {}
        }
    }
    let rows = rows.iter().cloned().map(IntervalRecord::LibraryCalls);
    records.splice(
        1..1,
        [IntervalRecord::Calls(row("curl", 5))]
            .into_iter()
            .chain(rows),
    );
    records
}

fn read(records: &[IntervalRecord]) -> Result<IntervalSummary, InvalidStream> {
    read_bytes(text(records).as_bytes())
}

fn read_bytes(bytes: &[u8]) -> Result<IntervalSummary, InvalidStream> {
    IntervalSummary::read(bytes, View::default(), Filter::default())
}

fn whole() -> Vec<IntervalRecord> {
    vec![
        start(1, 1),
        calls(1, "curl", 5),
        calls(1, "sshd", 2),
        interval(1, 2, 7, vec![]),
        interval(2, 0, 0, vec![]),
        calls(3, "curl", 4),
        interval(3, 1, 4, vec![]),
        end(3, 0, 11, Some(0)),
    ]
}

#[test]
fn a_finished_capture_is_complete_and_adds_up() {
    let summary = read(&whole()).expect("valid");
    assert!(summary.is_complete());
    let text = summary.render();
    assert!(text.contains("3 intervals of 60 s"), "{text}");
    let row = |comm: &str| {
        text.lines()
            .find(|line| line.trim_start().starts_with(comm))
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .expect("row")
    };
    assert_eq!(row("curl")[6..], ["af_alg", "9", "144"]);
    assert_eq!(row("sshd")[6..], ["af_alg", "2", "32"]);
    assert!(text.find("curl") < text.find("sshd"), "busiest first");
}

#[test]
fn a_killed_capture_keeps_its_finished_intervals_only() {
    let mut records = whole();
    records.truncate(6);
    let mut stream = text(&records);
    stream.push_str("{\"record\":\"calls\",\"schema\":\"kryprobe.int");
    let summary = read_bytes(stream.as_bytes()).expect("valid");
    assert!(!summary.is_complete());
    let text = summary.render();
    assert!(text.contains("2 intervals"), "{text}");
    assert!(text.contains("no end record"), "{text}");
    let curl = text
        .lines()
        .find(|line| line.contains("curl"))
        .expect("row");
    assert_eq!(curl.split_whitespace().nth(7), Some("5"));
}

#[test]
fn a_new_capture_may_follow_a_killed_one_in_the_same_file() {
    let mut stream = text(&whole()[..2]);
    stream.push_str("{\"record\":\"cal\n");
    let mut second = text(&whole());
    second = second.replace(SESSION, "another");
    stream.push_str(&second);
    let summary = read_bytes(stream.as_bytes()).expect("valid");
    assert!(!summary.is_complete(), "the first one has no end");
    assert_eq!(summary.captures.len(), 2);
    assert_eq!(summary.captures[0].calls, 0);
    assert_eq!(summary.captures[1].calls, 11);
}

/// A write that failed after some bytes, on a file that cannot be shortened:
/// all of its text follows again.
#[test]
fn text_that_comes_again_counts_once() {
    let once = text(&whole());
    for length in 0..=once.len() {
        let stream = format!("{}!\n{once}", &once[..length]);
        let summary = read_bytes(stream.as_bytes())
            .unwrap_or_else(|err| panic!("again after {length} bytes: {err}"));
        assert_eq!(summary.captures.len(), 1, "{length}");
        let capture = &summary.captures[0];
        assert_eq!((capture.intervals, capture.calls), (3, 11), "{length}");
        assert!(!summary.render().contains("missing:"), "{length}");
    }
}

/// Two captures in one file, the first one cut off after `length` bytes. The
/// command name has characters of more than one byte.
fn cut_and_continued(first: &[u8], length: usize) -> Vec<u8> {
    let mut stream = first[..length].to_vec();
    if length > 0 && !stream.ends_with(b"\n") {
        stream.push(b'\n');
    }
    stream.extend(text(&whole()).replace(SESSION, "another").into_bytes());
    stream
}

#[test]
fn a_file_cut_at_any_byte_is_readable_and_never_complete() {
    let first = text(&whole()).replace("curl", "caf\u{e9}\u{fffd}");
    let first = first.as_bytes();
    let sealed = |length: usize| {
        let whole_lines = String::from_utf8_lossy(&first[..length])
            .lines()
            .filter(|line| line.starts_with("{\"record\":\"interval\"") && line.ends_with('}'))
            .count();
        [0, 7, 7, 11][whole_lines]
    };
    for length in 1..first.len() {
        let alone = read_bytes(&first[..length]);
        // The last byte is only the line break.
        let finished = length == first.len() - 1;
        match alone {
            Ok(summary) => {
                assert_eq!(summary.is_complete(), finished, "{length}");
                assert_eq!(summary.captures[0].calls, sealed(length), "{length}");
            }
            // Not even the first record is whole.
            Err(err) => assert_eq!(err.detail, "no start record", "{length}"),
        }
        let both = read_bytes(&cut_and_continued(first, length)[..])
            .unwrap_or_else(|err| panic!("cut after {length} bytes: {err}"));
        assert_eq!(both.is_complete(), finished, "{length}");
        let calls: u64 = both.captures.iter().map(|capture| capture.calls).sum();
        assert_eq!(calls, sealed(length) + 11, "{length}");
    }
}

#[test]
fn a_disk_that_stays_full_can_cut_off_several_captures() {
    let cut = "{\"record\":\"start\",\"sch\n";
    let stream = format!(
        "{}{cut}{cut}{}",
        text(&whole()[..4]),
        text(&whole()).replace(SESSION, "b")
    );
    let summary = read_bytes(stream.as_bytes()).expect("valid");
    assert_eq!(summary.captures.len(), 2);
    // Also a capture that never got further than its first line is a gap.
    let stream = format!("{}{cut}", text(&whole()));
    let summary = read_bytes(stream.as_bytes()).expect("valid");
    assert!(!summary.is_complete());
    assert!(
        summary.render().contains("cut-off or damaged lines"),
        "{}",
        summary.render()
    );
}

/// A crash of the computer can leave zero bytes, or a part of a line.
#[test]
fn a_damaged_line_costs_only_its_own_interval() {
    let records = whole();
    let stream = text(&records);
    let lines: Vec<&str> = stream.lines().collect();
    let too_long = format!("{{\"record\":\"{}\"}}", "x".repeat(2 << 20));
    for damage in [
        "\0\0\0\0",
        "{\"record\":\"cal",
        "}garbage{",
        "\"bytes\":3200,\"tgid\":42}",
        "3200}",
        &too_long,
    ] {
        // Several lines next to each other can be damaged as well.
        for (first, count) in (0..lines.len()).flat_map(|line| [(line, 1), (line, 2), (line, 4)]) {
            let damaged = first..(first + count).min(lines.len());
            let mut stream = String::new();
            for (number, line) in lines.iter().enumerate() {
                stream.push_str(if damaged.contains(&number) {
                    damage
                } else {
                    line
                });
                stream.push('\n');
            }
            // Another capture follows.
            stream.push_str(&text(&whole()).replace(SESSION, "another"));
            let summary = read_bytes(stream.as_bytes()).expect("readable");
            assert!(!summary.is_complete());
            assert!(!summary.render().contains("nothing is missing"));
            assert_eq!(summary.damaged_lines, damaged.len() as u64);

            let seq_of = |record: &IntervalRecord| match record {
                IntervalRecord::Calls(row) => Some(row.seq),
                IntervalRecord::Interval(interval) => Some(interval.seq),
                _ => None,
            };
            let lost: Vec<u64> = records[damaged.clone()].iter().filter_map(seq_of).collect();
            let expected: u64 = records
                .iter()
                .map(|record| match record {
                    IntervalRecord::Interval(one) if !lost.contains(&one.seq) => one.calls,
                    _ => 0,
                })
                .sum();
            let started = damaged.start > 0;
            let read: u64 = summary.captures.iter().map(|one| one.calls).sum();
            let expected = if started { expected + 11 } else { 11 };
            assert_eq!(read, expected, "{damaged:?}\n{}", summary.render());
            assert_eq!(summary.captures.len(), 1 + usize::from(started));
        }
    }
}

#[test]
fn damaged_intervals_are_named() {
    let records = whole();
    let damaged = |lines: &[usize]| {
        let mut stream = String::new();
        for (number, record) in records.iter().enumerate() {
            let line = text(std::slice::from_ref(record));
            stream.push_str(if lines.contains(&number) {
                "\0\n"
            } else {
                &line
            });
        }
        read_bytes(stream.as_bytes()).expect("readable").render()
    };
    let last_interval = records
        .iter()
        .rposition(|record| matches!(record, IntervalRecord::Interval(_)))
        .expect("interval");
    let one = damaged(&[1]);
    assert!(one.contains("missing: interval 1 (damaged lines)"), "{one}");
    let two = damaged(&[1, last_interval]);
    assert!(
        two.contains("missing: 2 intervals between 1 and 3 (damaged lines)"),
        "{two}"
    );
}

/// Without a damaged line, a gap is a contradiction.
#[test]
fn a_missing_line_is_not_a_damaged_line() {
    let mut records = whole();
    records.remove(1);
    read(&records).expect_err("the totals do not match");
}

#[test]
fn rotated_files_are_each_complete() {
    let first = [
        start(1, 1),
        calls(1, "curl", 5),
        interval(1, 1, 5, vec![]),
        rotated(2, 2),
    ];
    let second = [
        start(2, 2),
        calls(2, "curl", 1),
        interval(2, 1, 1, vec![]),
        end(2, 0, 6, Some(0)),
    ];
    let [first, second] = [read(&first), read(&second)].map(|part| part.expect("a part"));
    assert!(first.is_complete() && second.is_complete());
    let text = first.render();
    assert!(text.contains("nothing is missing in this part\n"), "{text}");
    assert!(text.contains("continues in the next file"), "{text}");
    let text = second.render();
    assert!(text.contains("nothing is missing in this part\n"), "{text}");
    let earlier = "part 2; what came before is in another file";
    assert!(text.contains(earlier), "{text}");
}

#[test]
fn joined_files_are_added_up_only_when_nothing_is_repeated() {
    let part = |number: u64, seq: u64, last: IntervalRecord| {
        [
            start(number, seq),
            calls(seq, "curl", 5),
            interval(seq, 1, 5, vec![]),
            last,
        ]
    };
    let first = part(1, 1, rotated(2, 2));
    let second = part(2, 2, rotated(3, 3));
    let third = part(3, 3, end(3, 0, 15, Some(0)));

    let all = read(&[first.clone(), second.clone(), third.clone()].concat()).expect("in order");
    assert!(all.is_complete());
    assert_eq!(all.totals.calls, 15);

    // One file is missing: its calls are, too.
    let gap = read(&[first.clone(), third.clone()].concat()).expect("valid");
    assert!(!gap.is_complete());
    let text = gap.render();
    assert!(
        text.contains("missing: interval 2, before this part"),
        "{text}"
    );

    for (name, files) in [
        ("the same file twice", [&first, &first]),
        ("a finished file twice", [&third, &third]),
        ("newest first", [&second, &first]),
    ] {
        let err = read(&files.map(|file| file.to_vec()).concat()).expect_err(name);
        assert_eq!(err.line, 5, "{name}: {err}");
    }
}

/// Work in a softirq was asked for by no process.
#[test]
fn softirq_calls_have_a_caller_of_their_own() {
    let IntervalRecord::Calls(mut row) = calls(1, "unused", 4) else {
        unreachable!()
    };
    row.context = "softirq".to_owned();
    row.comm = None;
    let mut totals = Totals::new(View::default());
    totals.add(&[row]);
    let text = totals.render();
    assert!(text.contains("(softirq)  -    cbc(aes)"), "{text}");
}

#[test]
fn impossible_numbers_are_refused_and_do_not_overflow() {
    for records in [
        vec![end(0, 0, 0, Some(0))],
        vec![rotated(2, 1)],
        vec![start(1, 1), end(u64::MAX, 0, 0, Some(0))],
        vec![start(u64::MAX, 2), rotated(1, 2)],
        vec![
            start(2, u64::MAX),
            IntervalRecord::Interval(Interval {
                start_time: String::new(),
                end_time: String::new(),
                start_ns: 0,
                end_ns: 1,
                read_ns: 0,
                schema: INTERVALS_V2.to_owned(),
                session: SESSION.to_owned(),
                seq: u64::MAX,
                rows: 0,
                calls: 0,
                complete: true,
                loss: vec![],
                missed: vec![],
                inner_calls: 0,
                filtered_calls: 0,
                library: None,
                cost: None,
                keys: None,
            }),
        ],
    ] {
        assert!(read(&records).is_err(), "{records:?}");
    }
    let huge = [
        start(1, 1),
        calls(1, "a", u64::MAX / 16),
        calls(1, "b", u64::MAX),
        interval(1, 2, u64::MAX, vec![]),
    ];
    assert!(read(&huge).is_err(), "the sum of the rows does not fit");
}

#[test]
fn loss_anywhere_makes_the_capture_incomplete() {
    let lossy = |count| Loss {
        reason: LossReason::CallerTableFull,
        count,
    };
    let records = [
        start(1, 1),
        interval(1, 0, 0, vec![lossy(Some(3))]),
        interval(2, 0, 0, vec![lossy(Some(4))]),
        end(2, 2, 0, Some(0)),
    ];
    let summary = read(&records).expect("valid");
    assert!(!summary.is_complete());
    assert!(summary.render().contains("caller_table_full (7)"));

    let mut unknown = records.clone();
    unknown[2] = interval(2, 0, 0, vec![lossy(None)]);
    let text = read(&unknown).expect("valid").render();
    assert!(text.contains("caller_table_full (not countable)"), "{text}");

    // Hooks that are missing all the time are the same hooks each time.
    let mut hooks = records.clone();
    for (seq, record) in (1..).zip(&mut hooks[1..3]) {
        let loss = Loss {
            reason: LossReason::HooksNotAttached,
            count: Some(5),
        };
        *record = interval(seq, 0, 0, vec![loss]);
    }
    let text = read(&hooks).expect("valid").render();
    assert!(text.contains("hooks_not_attached (5)"), "{text}");

    // The last file alone must not look better than the whole capture.
    let last_file = [
        start(2, 9),
        interval(9, 0, 0, vec![]),
        end(9, 1, 50, Some(0)),
    ];
    assert!(!read(&last_file).expect("valid").is_complete());
    for unexplained in [None, Some(1), Some(-1)] {
        let mut records = whole();
        records[7] = end(3, 0, 11, unexplained);
        assert!(!read(&records).expect("valid").is_complete());
    }
}

#[test]
fn contradictions_are_refused() {
    let replaced = |index: usize, record: IntervalRecord| {
        let mut records = whole();
        records[index] = record;
        records
    };
    let removed = |index: usize| {
        let mut records = whole();
        records.remove(index);
        records
    };
    let cases = [
        ("row missing", removed(1)),
        ("interval missing", removed(4)),
        ("start missing", removed(0)),
        ("wrong call total", replaced(3, interval(1, 2, 8, vec![]))),
        ("wrong row total", replaced(3, interval(1, 1, 7, vec![]))),
        ("row of another interval", replaced(5, calls(2, "curl", 4))),
        (
            "end counts too many calls",
            replaced(7, end(3, 0, 12, Some(0))),
        ),
        ("end hides loss", replaced(7, end(3, 1, 11, Some(0)))),
        (
            "end counts too many intervals",
            replaced(7, end(4, 0, 11, Some(0))),
        ),
        ("rotation skips a file", replaced(7, rotated(3, 4))),
        ("part 1 starts late", replaced(0, start(1, 2))),
        ("unsealed rows before the end", {
            let mut records = whole();
            records.insert(7, calls(4, "curl", 1));
            records
        }),
        ("records after the end", {
            let mut records = whole();
            records.push(interval(4, 0, 0, vec![]));
            records
        }),
    ];
    for (name, records) in cases {
        assert!(read(&records).is_err(), "{name}");
    }
    let complete_with_loss = text(&[start(1, 1), interval(1, 0, 0, vec![])]).replace(
        "\"loss\":[]",
        "\"loss\":[{\"reason\":\"skipped_probes\",\"count\":1}]",
    );
    assert!(read_bytes(complete_with_loss.as_bytes()).is_err());
    let other_schema = text(&whole()).replacen("intervals/v2", "intervals/v1", 1);
    assert!(read_bytes(other_schema.as_bytes()).is_err());
    assert!(read_bytes(&b""[..]).is_err());
}

#[test]
fn a_file_of_version_0_7_has_no_origin() {
    let new = include_str!("../../tests/fixtures/intervals-v1.jsonl").to_owned();
    let old = new.replace(",\"origin\":\"af_alg\"", "");
    assert_ne!(old, new);
    let table = |text: &str| read_bytes(text.as_bytes()).expect("valid").render();
    assert!(table(&new).contains(" af_alg "), "{}", table(&new));
    assert_eq!(
        table(&old).matches(" unknown ").count(),
        5,
        "{}",
        table(&old)
    );
}

#[test]
fn fields_of_a_later_version_are_ignored() {
    let old = text(&whole());
    let new = old.replace("{\"record\"", "{\"later\":{\"x\":[1]},\"record\"");
    assert_ne!(old, new);
    let new = read_bytes(new.as_bytes()).expect("valid");
    assert_eq!(new.render(), read(&whole()).expect("valid").render());
    // A field that is missing, or another kind of record, is no such case.
    for (from, to) in [
        ("\"rows\":", "\"later\":"),
        ("\"record\":\"interval\"", "\"record\":\"later\""),
    ] {
        let text = old.replacen(from, to, 1);
        assert_ne!(old, text);
        assert!(read_bytes(text.as_bytes()).is_err(), "{from}");
    }
}

#[test]
fn text_output_cannot_be_forged_by_a_command_name() {
    let loss = Loss {
        reason: LossReason::Other("\u{1b}[31m".to_owned()),
        count: None,
    };
    let records = [
        start(1, 1),
        calls(1, "curl", 5),
        interval(1, 1, 5, vec![loss]),
    ];
    let text = read(&records).expect("valid").render();
    assert!(text.contains("missing: ") && !text.contains('\u{1b}'));

    let rows = [match calls(1, "a\nroot\u{1b}[2J", 1) {
        IntervalRecord::Calls(row) => row,
        _ => unreachable!(),
    }];
    let IntervalRecord::Interval(interval) = interval(1, 1, 1, vec![]) else {
        unreachable!()
    };
    let text = super::super::render_interval(&interval, &rows, &[], View::default());
    assert_eq!(text.lines().count(), 3, "{text}");
    assert!(!text.contains('\u{1b}'));
}

/// It ended the program: a table column has at most 65,535 characters.
#[test]
fn a_name_of_any_length_can_be_shown() {
    let long = "x".repeat(70_000);
    let summary = read(&[
        start(1, 1),
        calls(1, &long, 5),
        interval(1, 1, 5, vec![]),
        end(1, 0, 5, Some(0)),
    ])
    .expect("valid");
    assert!(summary.render().contains(&long));
}

#[test]
fn the_published_schema_names_the_same_fields() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../../../../schemas/intervals-v2.schema.json"))
            .expect("schema");
    let keys = |value: &serde_json::Value| {
        let mut keys: Vec<String> = match value {
            serde_json::Value::Object(map) => map.keys().cloned().collect(),
            serde_json::Value::Array(list) => list
                .iter()
                .map(|key| key.as_str().expect("name").to_owned())
                .collect(),
            _ => panic!("neither names nor fields"),
        };
        keys.sort();
        keys
    };
    let loss = Loss {
        reason: LossReason::SkippedProbes,
        count: None,
    };
    let mut with_cost = interval(1, 0, 0, vec![loss.clone()]);
    if let IntervalRecord::Interval(interval) = &mut with_cost {
        interval.cost = Some(Cost::default());
        interval.keys = Some(KeysInUse::default());
    }
    let cost = serde_json::to_value(Cost::default()).expect("cost");
    let known = &schema["$defs"]["interval"]["properties"]["cost"]["properties"];
    assert_eq!(keys(&cost), keys(known));
    let known = &schema["$defs"]["interval"]["properties"]["keys"]["properties"];
    let in_use = serde_json::to_value(KeysInUse::default()).expect("keys");
    assert_eq!(keys(&in_use), keys(known));
    let row = serde_json::to_value(Keys::default()).expect("keys");
    assert_eq!(keys(&row), keys(&known["rows"]["items"]["properties"]));
    let records = [
        start(1, 1),
        calls(1, "curl", 1),
        IntervalRecord::LibraryCalls(library_row("curl", 1)),
        driver(1),
        with_cost,
        rotated(2, 2),
        end(1, 0, 0, None),
    ];
    let mut kinds = Vec::new();
    for record in records {
        let value = serde_json::to_value(record).expect("record");
        let kind = value["record"].as_str().expect("kind").to_owned();
        let definition = &schema["$defs"][&kind];
        assert_eq!(keys(&value), keys(&definition["properties"]), "{kind}");
        // Files of 0.10 do not have the fields that came later.
        let is_old = |key: &String| {
            let is_new = matches!(
                (kind.as_str(), key.as_str()),
                ("start" | "interval", "library")
                    | ("interval", "cost" | "keys")
                    | ("end", "library_calls")
            );
            !is_new
        };
        let required: Vec<_> = keys(&value).into_iter().filter(is_old).collect();
        assert_eq!(required, keys(&definition["required"]), "{kind}");
        kinds.push(serde_json::json!({"$ref": format!("#/$defs/{kind}")}));
    }
    assert_eq!(schema["oneOf"], serde_json::Value::Array(kinds));
    let definition = &schema["$defs"]["loss"];
    let value = serde_json::to_value(loss).expect("loss");
    assert_eq!(keys(&value), keys(&definition["required"]));
    let reasons = [
        LossReason::CallerTableFull,
        LossReason::LibraryCallerTableFull,
        LossReason::AlgorithmTableFull,
        LossReason::UnnamedQueued,
        LossReason::UnreadableCalls,
        LossReason::SkippedProbes,
        LossReason::SkippedLibraryProbes,
        LossReason::HooksNotAttached,
        LossReason::ProbesStillRunning,
        LossReason::NotKnownToFilter,
    ];
    for reason in &reasons {
        let word = serde_json::json!(reason);
        assert_eq!(word, reason.as_str());
        assert_eq!(&LossReason::from(reason.as_str().to_owned()), reason);
    }
    assert_eq!(
        definition["properties"]["reason"]["examples"],
        serde_json::json!(reasons)
    );
}

/// Written by 0.8.0 on Linux 6.1.
#[test]
fn a_file_of_version_1_stays_readable() {
    let old = include_str!("../../tests/fixtures/intervals-v1.jsonl");
    let summary = read_bytes(old.as_bytes()).expect("valid");
    assert!(summary.is_complete());
    let text = summary.render();
    assert!(text.contains("  53 calls, nothing is missing"), "{text}");
    assert!(text.contains("essivkeys  272  sha256"), "{text}");
}

/// The program is updated, and its service goes on with the same file.
#[test]
fn a_capture_of_version_2_may_follow_one_of_version_1() {
    let mut both = include_bytes!("../../tests/fixtures/intervals-v1.jsonl").to_vec();
    both.extend(text(&whole()).bytes());
    let summary = read_bytes(&both).expect("valid");
    assert_eq!(summary.captures.len(), 2);
    assert_eq!(summary.totals.calls, 53 + 11);
}

#[test]
fn records_and_words_of_a_later_version_are_skipped_and_counted() {
    let mut records = whole();
    records.insert(2, driver(1));
    let old = text(&records);
    let (first, rest) = old.split_once('\n').expect("lines");
    let later = "{\"record\":\"later\",\"schema\":\"kryprobe.intervals/v2\",\"x\":1}";
    let new = format!("{first}\n{later}\n{rest}");
    let summary = read_bytes(new.as_bytes()).expect("valid");
    assert!(!summary.is_complete());
    assert!(summary.render().contains("does not know, not shown: 1"));

    let word = r#"{"reason":"later_reason","count":3}"#;
    let loss: Loss = serde_json::from_str(word).expect("a word of its own");
    assert_eq!(loss.reason, LossReason::Other("later_reason".to_owned()));
    assert_eq!(serde_json::to_string(&loss).expect("loss"), word);
}

#[test]
fn a_filter_that_cannot_decide_makes_the_summary_incomplete() {
    let mut known = row("curl", 5);
    known.cgroup_path = Some("/system.slice/web.service".to_owned());
    known.service = Some("web.service".to_owned());
    let stream = whole_with(&[known, row("job", 3)]);
    let mut filter = Filter::default();
    assert_eq!(filter.add("service", "web.service"), Ok(true));
    let summary = IntervalSummary::read(stream.as_bytes(), View::default(), filter).expect("valid");
    assert!(!summary.is_complete());
    let text = summary.render();
    assert!(text.contains("\n  5 calls\n"), "{text}");
    assert!(text.contains("missing: not_known_to_filter (3)"), "{text}");
    assert!(!text.contains("other calls"), "{text}");
}

#[test]
fn a_filter_limits_the_rows_and_says_what_it_leaves_out() {
    let mut filter = Filter::default();
    assert_eq!(filter.add("comm", "curl"), Ok(true));
    let summary = IntervalSummary::read(text(&whole()).as_bytes(), View::default(), filter);
    let text = summary.expect("valid").render();
    assert!(text.contains("curl") && !text.contains("sshd"), "{text}");
    assert!(text.contains("  2 other calls do not match the filter"));
    assert!(text.contains("\n  9 calls, nothing is missing"), "{text}");
}

#[test]
fn what_was_filtered_during_the_capture_is_named() {
    let mut records = whole();
    let IntervalRecord::Start(start) = &mut records[0] else {
        unreachable!()
    };
    start.filters = Some(BTreeMap::from([(
        "comm".to_owned(),
        vec!["curl".to_owned(), "sshd".to_owned()],
    )]));
    let IntervalRecord::Interval(interval) = &mut records[3] else {
        unreachable!()
    };
    interval.filtered_calls = 9;
    interval.missed = vec![Missed {
        function: "crypto_shash_digest".to_owned(),
        count: 1,
    }];
    let text = read(&records).expect("valid").render();
    assert!(
        text.contains("captured only: comm curl or sshd; 9 other calls were left out"),
        "{text}"
    );
}

#[test]
fn calls_inside_calls_are_not_in_the_heading() {
    let mut records = whole();
    let IntervalRecord::Calls(row) = &mut records[2] else {
        unreachable!()
    };
    row.inner = Some(true);
    let summary = read(&records).expect("valid");
    assert!(summary.render().contains("  9 calls, nothing is missing"));
}

#[test]
fn verbose_shows_the_drivers_of_the_table() {
    let mut other = row("curl", 1);
    other.driver = Some("sha256-avx2".to_owned());
    let mut stream = whole_with(&[row("curl", 5), other]);
    let mut facts = driver(1);
    if let IntervalRecord::Driver(facts) = &mut facts {
        facts.fips = Some(true);
    }
    let mut unused = driver(1);
    if let IntervalRecord::Driver(unused) = &mut unused {
        unused.driver = "ghash-generic".to_owned();
    }
    let first_line = stream.find('\n').expect("start record") + 1;
    stream.insert_str(first_line, &text(&[facts, unused]));
    let shown = |view, filter| {
        (IntervalSummary::read(stream.as_bytes(), view, filter).expect("stream")).render()
    };
    let verbose = View {
        verbose: true,
        ..View::default()
    };
    let all = shown(verbose, Filter::default());
    let line = "  cbc-aes-aesni  cbc(aes)   aesni_intel  passed     allowed         400\n";
    assert!(all.contains(line), "{all}");
    assert!(!all.contains("ghash-generic"), "{all}");
    assert!(!shown(View::default(), Filter::default()).contains("aesni_intel"));
    let mut filter = Filter::default();
    filter.add("driver", "sha256-avx2").expect("filter");
    let filtered = shown(verbose, filter);
    assert!(!filtered.contains("aesni_intel"), "{filtered}");
}

#[test]
fn process_ids_of_a_container_are_those_of_the_host() {
    let note = "process IDs are those of the host";
    let mut records = whole();
    assert!(!read(&records).expect("stream").render().contains(note));
    if let IntervalRecord::Start(start) = &mut records[0] {
        start.removes_ended_processes = false;
    }
    let text = read(&records).expect("stream").render();
    assert!(text.contains(note), "{text}");
}

/// The example is what programs are written after.
#[test]
fn the_example_in_the_documents_is_a_whole_capture() {
    let page = include_str!("../../../../docs/json.md");
    let example = page.split("```json\n").nth(1).expect("example");
    let example = example.split("```").next().expect("end of the example");
    let summary = read_bytes(example.as_bytes()).expect("stream");
    assert!(summary.is_complete());
    let fields = |record: &str| {
        let value: serde_json::Value = serde_json::from_str(record).expect("record");
        let names = value.as_object().expect("object").keys().cloned();
        names.collect::<BTreeSet<_>>()
    };
    for line in example.lines() {
        let record: IntervalRecord = serde_json::from_str(line).expect("record");
        let written = serde_json::to_string(&record).expect("record");
        assert_eq!(
            fields(line),
            fields(&written),
            "all fields are in the example"
        );
    }
}

#[test]
fn the_crypto_library_has_its_own_table_and_no_common_sum() {
    let mut inner = library_row("curl", 20);
    inner.inner = Some(true);
    let records = whole_with_library(&[library_row("ima", 30), inner]);
    let summary = read(&records).expect("valid");
    assert!(summary.is_complete());
    let text = summary.render();
    let totals = "  5 calls to the crypto API and 30 to its library, nothing is missing";
    assert!(text.contains(totals), "{text}");
    let (api, library) = text
        .split_once("Crypto library and public keys")
        .expect("two tables");
    assert!(
        api.contains("cbc(aes)") && !api.contains("sha256"),
        "{text}"
    );
    assert!(
        library.contains("ima_calc_file_hash()") && !library.contains("cbc"),
        "{text}"
    );
    assert!(
        library.contains("20 calls that the kernel made inside these"),
        "{text}"
    );
    let hidden = "functions of the crypto library that cannot be observed: 1 (-v names them)";
    assert!(text.contains(hidden), "{text}");
    let view = View {
        verbose: true,
        ..View::default()
    };
    let stream = super::tests::text(&records);
    let summary = IntervalSummary::read(stream.as_bytes(), view, Filter::default());
    let text = summary.expect("valid").render();
    assert!(!text.contains(hidden), "{text}");
    assert!(
        text.contains("cannot be observed: aes_ccm_encrypt"),
        "{text}"
    );
}

#[test]
fn library_rows_must_match_their_totals() {
    let whole = || whole_with_library(&[library_row("ima", 30)]);
    let is_library = |record: &IntervalRecord| matches!(record, IntervalRecord::LibraryCalls(_));
    let mut without_row = whole();
    without_row.retain(|record| !is_library(record));
    let mut other_number = whole();
    for record in &mut other_number {
        if let IntervalRecord::LibraryCalls(row) = record {
            row.calls = 31;
        }
    }
    let mut other_end = whole();
    if let Some(IntervalRecord::End(end)) = other_end.last_mut() {
        end.library_calls = Some(31);
    }
    for (records, line) in [(without_row, 3), (other_number, 4), (other_end, 5)] {
        assert_eq!(read(&records).expect_err("does not add up").line, line);
    }
}
