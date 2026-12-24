// SPDX-License-Identifier: GPL-3.0-or-later
use super::sink::{AppendFile, Sink};
use super::testing::{FakeClock, INSIDE_THE_API, NANOS, Script, caller, library_caller, reading};
use super::*;
use kryprobe_privilege::btf_resolve::AttachGaps;
use kryprobe_report::intervals::{IntervalSummary, InvalidStream};
use std::cell::Cell;
use std::io::Write;
use std::path::Path;

const ALL_GONE: &dyn Fn(u32) -> bool = &|_| true;

fn setup(duration_seconds: Option<u64>) -> Setup<'static> {
    Setup {
        session: "s".to_owned(),
        kernel: "6.12.0".to_owned(),
        boot_id: "b".to_owned(),
        host: Some("web1".to_owned()),
        fips: Some("disabled".to_owned()),
        filter: Box::leak(Box::default()),
        interval_seconds: Some(10),
        duration_seconds,
        hooks_expected: 20,
        hooks_attached: 20,
        hooks_unavailable: Vec::new(),
        probes: Some("fexit".to_owned()),
        origins_known: true,
        softirqs_known: true,
        library: None,
        hook_loss: None,
        caller_rows_max: 16_384,
        read_every_ns: u64::MAX,
        rows_max: usize::MAX,
        metrics_file: None,
        process_gone: None,
    }
}

#[test]
fn each_interval_has_its_own_part_of_the_cost() {
    let now = Cell::new(0);
    let readings = vec![reading(&[]), reading(&[caller(1, 5)]), reading(&[])];
    let mut script = Script::new(&now, readings);
    script.measured = true;
    let (outcome, text) = play(&setup(Some(20)), &mut script, None);
    outcome.expect("finished");
    let runs: Vec<_> = (intervals(&text).iter())
        .map(|interval| interval.cost.expect("measured").probe_runs)
        .collect();
    assert_eq!(runs, [30, 30]);
    let shown = summary(&text).expect("valid").render();
    let line = "  cost of KryProbe: 0.0 ms in 60 runs of its probes, 0.0 ms in its process\n";
    assert!(shown.contains(line), "{shown}");
}

#[test]
fn keys_with_the_same_names_and_length_share_a_row() {
    let now = Cell::new(0);
    let kh = caller(1, 5).key.kh;
    let mut second = reading(&[caller(1, 5)]);
    for (kh, family, algorithm) in [
        (3, "aead", "rfc4106(gcm(aes))"),
        (4, "ahash", "sha256"),
        (5, "ahash", "hmac(sha256)"),
    ] {
        let mut identity = second.identities[&1].clone();
        (identity.family, identity.algorithm) = (family, algorithm.to_owned());
        second.identities.insert(kh, identity);
    }
    let mut script = Script::new(&now, vec![reading(&[]), second.clone(), second]);
    let key = |kh, key_bytes, set_ns, calls| KeyInUse {
        kh,
        key_bytes,
        set_ns,
        calls,
        bytes: 16 * calls,
    };
    script.keys = Some(vec![
        key(kh, Some(16), Some(1), 3),
        key(kh, Some(32), Some(2), 9),
        key(kh, Some(16), None, 4),
        // As in the rows of calls, without the salt.
        key(3, Some(20), Some(1), 2),
        // A hash without a key, and one whose key is older than the capture.
        key(4, None, None, 8),
        key(5, None, None, 1),
        // The table of names was full.
        key(77, Some(16), Some(1), 1),
    ]);
    script.keys_without_place = 6;
    let old_kernel = Setup {
        hooks_unavailable: vec!["crypto_ahash_update".to_owned()],
        ..setup(Some(20))
    };
    let (outcome, text) = play(&old_kernel, &mut script, None);
    outcome.expect("finished");
    // First the keys, then the reading with the names of their last calls. At the
    // end nothing is called any more, and the order does not matter.
    assert_eq!(script.readings_after_keys, [2, 0]);
    let interval = intervals(&text).remove(0);
    let keys = interval.keys.expect("asked for");
    let rows: Vec<_> = (keys.iter())
        .map(|row| {
            let name = row.algorithm.split('(').next().expect("a name");
            let counts = (row.keys, row.keys_of_unknown_age);
            (name, row.key_bytes, counts, row.calls_max, row.bytes_max)
        })
        .collect();
    let expected = [
        ("cbc", Some(32), (1, 0), 9, Some(144)),
        ("cbc", Some(16), (2, 1), 4, Some(64)),
        ("rfc4106", Some(16), (1, 0), 2, Some(32)),
        // The bytes came with steps that this kernel hides.
        ("hmac", None, (1, 1), 1, None),
    ];
    assert_eq!(rows, expected);
    // Missing keys are a loss as any other. Each interval names the same ones.
    let loss = Loss {
        reason: LossReason::KeyTableFull,
        count: Some(6),
    };
    assert_eq!((interval.complete, interval.loss), (false, vec![loss]));
    let shown = summary(&text).expect("valid").render();
    assert!(shown.contains("key_table_full (6)"), "{shown}");
}

/// The numbers of the file are totals, and stay correct over intervals.
#[test]
fn the_metrics_file_adds_up_the_intervals() {
    let directory = kryprobe_testkit::TempDir::named("metrics").expect("temporary directory");
    let path = directory.path().join("kryprobe.prom");
    let now = Cell::new(0);
    let readings = vec![
        reading(&[]),
        reading(&[caller(1, 5)]),
        reading(&[caller(1, 7), caller(2, 4)]),
    ];
    let with_file = Setup {
        metrics_file: Some(&path),
        ..setup(Some(20))
    };
    let (outcome, _) = play(&with_file, &mut Script::new(&now, readings), None);
    assert_eq!(outcome.expect("finished").intervals, 2);
    let text = std::fs::read_to_string(&path).expect("written");
    let calls: Vec<_> = (text.lines())
        .filter(|line| line.starts_with("kryprobe_calls_total{"))
        .collect();
    let of = |service: &str, count: &str| {
        let line = calls.iter().find(|line| line.contains(service));
        assert!(line.expect(service).ends_with(count), "{text}");
    };
    of("service=\"job1.service\"", "} 7");
    of("service=\"job2.service\"", "} 4");
    assert!(text.contains("kryprobe_intervals_total 2\n"), "{text}");
}

fn summary(text: &str) -> Result<IntervalSummary, InvalidStream> {
    IntervalSummary::read(text.as_bytes(), View::default(), Filter::default())
}

fn records(text: &str) -> Vec<IntervalRecord> {
    text.lines()
        .map(|line| serde_json::from_str(line).expect(line))
        .collect()
}

fn intervals(text: &str) -> Vec<Interval> {
    records(text)
        .into_iter()
        .filter_map(|record| match record {
            IntervalRecord::Interval(interval) => Some(interval),
            _ => None,
        })
        .collect()
}

/// Runs a script against memory and returns the outcome and the text.
fn play(
    setup: &Setup,
    script: &mut Script,
    signal_at_ns: Option<u64>,
) -> (Result<Outcome, Failure>, String) {
    let mut out = Vec::new();
    let mut clock = FakeClock {
        now: script.now,
        signal_at_ns,
        begun_at_ns: None,
    };
    let outcome = drive(setup, script, &mut clock, Sink::Stdout(&mut out), None);
    (outcome, String::from_utf8(out).expect("text"))
}

#[test]
fn intervals_follow_each_other_without_gaps_and_add_up() {
    let now = Cell::new(3 * NANOS);
    let mut script = Script::new(
        &now,
        vec![
            reading(&[caller(1, 100)]),
            reading(&[caller(1, 104), caller(2, 1)]),
            reading(&[caller(1, 104), caller(2, 1)]),
            reading(&[caller(1, 105), caller(2, 6)]),
        ],
    );
    let (outcome, text) = play(&setup(Some(25)), &mut script, None);
    assert_eq!(
        outcome.expect("finished"),
        Outcome {
            reason: "duration",
            intervals: 3,
            incomplete: 0,
            unexplained_calls: Some(0),
        }
    );
    let intervals = intervals(&text);
    let grid: Vec<_> = intervals
        .iter()
        .map(|interval| (interval.start_ns, interval.end_ns, interval.calls))
        .collect();
    // The first reading takes 5 ns, and counting begins after it.
    let at = |seconds: u64| (3 + seconds) * NANOS + 5;
    assert_eq!(
        grid,
        [(at(0), at(10), 5), (at(10), at(20), 0), (at(20), at(25), 6)]
    );
    assert_eq!(intervals[0].start_time, "1970-01-01T00:00:03Z");
    assert_eq!(intervals[0].end_time, intervals[1].start_time);
    let Some(IntervalRecord::Start(start)) = records(&text).into_iter().next() else {
        panic!("no start record");
    };
    assert_eq!(start.calls_before_start, 100);
    let summary = summary(&text).expect("a valid stream");
    assert!(summary.is_complete());
}

/// Who starts work after this message wants to see all of it.
#[test]
fn a_capture_says_that_it_runs_only_when_calls_count() {
    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]), reading(&[])]);
    script.read_time_ns = NANOS;
    let mut clock = FakeClock {
        now: &now,
        signal_at_ns: None,
        begun_at_ns: None,
    };
    let mut out = Vec::new();
    let sink = Sink::Stdout(&mut out);
    drive(&setup(Some(10)), &mut script, &mut clock, sink, None).expect("finished");
    assert_eq!(clock.begun_at_ns, Some(NANOS), "after the first reading");
}

#[test]
fn no_interval_covers_time_in_which_calls_were_not_measured() {
    // Calls during the first reading can be in `calls_before_start`, and
    // calls after the first hook is gone are not seen at all.
    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]), reading(&[])]);
    script.read_time_ns = NANOS;
    script.detach_time_ns = 2 * NANOS;
    let (outcome, text) = play(&setup(Some(10)), &mut script, None);
    outcome.expect("finished");
    let Some(IntervalRecord::Start(start)) = records(&text).into_iter().next() else {
        panic!("no start record");
    };
    assert_eq!(start.monotonic_ns, NANOS, "after the first reading");
    let only = &intervals(&text)[0];
    assert_eq!((only.start_ns, only.end_ns), (NANOS, 11 * NANOS));
    assert_eq!(only.read_ns, 3 * NANOS, "detaching and reading");
}

#[test]
fn a_slow_reading_does_not_shift_the_grid() {
    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]); 5]);
    script.read_time_ns = 13 * NANOS;
    let (outcome, text) = play(&setup(None), &mut script, Some(58 * NANOS));
    outcome.expect("finished");
    let ends: Vec<_> = intervals(&text)
        .iter()
        .map(|interval| interval.end_ns / NANOS)
        .collect();
    // Readings take 13 s, and counting begins after the first one. The
    // boundaries at 23, 33, 43 and 53 are each served as soon as the
    // reading before them is done.
    assert_eq!(ends, [23, 36, 49, 62]);
    assert!(summary(&text).expect("valid").is_complete());
}

#[test]
fn a_signal_finishes_the_running_interval() {
    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]), reading(&[caller(1, 2)])]);
    let (outcome, text) = play(&setup(None), &mut script, Some(4 * NANOS));
    let outcome = outcome.expect("finished");
    assert_eq!((outcome.reason, outcome.intervals), ("sigterm", 1));
    assert!(script.finished);
    let interval = &intervals(&text)[0];
    assert_eq!((interval.end_ns, interval.calls), (4 * NANOS, 2));
    assert!(text.ends_with("}\n"));
}

#[test]
fn loss_and_missing_hooks_make_intervals_incomplete() {
    let now = Cell::new(0);
    let mut lossy = reading(&[]);
    lossy.losses.caller_table_full = 2;
    lossy.total_calls = 2;
    let script = || vec![reading(&[]), lossy.clone(), lossy.clone()];
    let (outcome, text) = play(&setup(Some(20)), &mut Script::new(&now, script()), None);
    let outcome = outcome.expect("finished");
    assert_eq!((outcome.intervals, outcome.incomplete), (2, 1));
    assert_eq!(outcome.unexplained_calls, Some(0));
    assert!(!intervals(&text)[0].complete);
    assert!(intervals(&text)[1].complete);

    let now = Cell::new(0);
    let mut darkened = setup(Some(20));
    darkened.hook_loss = Some(Loss {
        reason: LossReason::HooksNotAttached,
        count: Some(1),
    });
    let (outcome, _) = play(&darkened, &mut Script::new(&now, script()), None);
    assert_eq!(outcome.expect("finished").incomplete, 2);
}

/// `sysctl kernel.ftrace_enabled=0` leaves the probes attached.
#[test]
fn probes_that_the_kernel_does_not_run_are_a_loss() {
    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]); 7]);
    script.switched_off_ns = 12 * NANOS..18 * NANOS;
    let often = Setup {
        read_every_ns: 5 * NANOS,
        hook_loss: Some(Loss {
            reason: LossReason::HooksNotAttached,
            count: Some(2),
        }),
        ..setup(Some(30))
    };
    let (outcome, text) = play(&often, &mut script, None);
    outcome.expect("finished");
    let counts: Vec<_> = intervals(&text)
        .iter()
        .map(|one| one.loss.iter().map(|loss| loss.count).collect::<Vec<_>>())
        .collect();
    assert_eq!(counts, [vec![Some(2)], vec![None], vec![Some(2)]]);
}

/// Two modules came within one interval, and the kernel lacks other hooks.
#[test]
fn hooks_of_several_late_modules_are_added_up() {
    let now = Cell::new(0);
    let late = |hooks| {
        let mut later = reading(&[]);
        later.losses.late_hooks = hooks;
        later
    };
    let mut script = Script::new(&now, vec![late(0), late(3), late(8), late(8)]);
    let often = Setup {
        read_every_ns: 5 * NANOS,
        hook_loss: Some(Loss {
            reason: LossReason::HooksNotAttached,
            count: Some(2),
        }),
        ..setup(Some(15))
    };
    let (outcome, text) = play(&often, &mut script, None);
    outcome.expect("finished");
    let counts: u64 = (intervals(&text).iter())
        .flat_map(|one| one.loss.iter().map(|loss| loss.count.expect("known")))
        .sum();
    // The missing hooks are a loss of each interval.
    assert_eq!(counts, 8 + 2 * intervals(&text).len() as u64);
}

#[test]
fn a_core_hook_that_the_kernel_lacks_is_a_loss() {
    use super::session::hook_loss;
    let gaps = |families_darkened, core_unavailable| AttachGaps {
        families_darkened,
        core_unavailable,
    };
    let count = |loss: Option<Loss>| loss.map(|loss| (loss.reason, loss.count));
    let lost = |count| Some((LossReason::HooksNotAttached, count));
    assert_eq!(count(hook_loss(0, gaps(0, 0))), None);
    assert_eq!(count(hook_loss(2, gaps(0, 0))), lost(Some(2)));
    // RHEL 8: all its hooks are attached, but none sees a cipher.
    assert_eq!(count(hook_loss(0, gaps(0, 5))), lost(Some(5)));
    assert_eq!(count(hook_loss(1, gaps(0, 5))), lost(Some(6)));
    assert_eq!(count(hook_loss(0, gaps(1, 0))), lost(None));
}

#[test]
fn a_probe_that_still_runs_at_the_end_is_reported() {
    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]), reading(&[])]);
    script.quiescent = false;
    let (outcome, text) = play(&setup(Some(10)), &mut script, None);
    let outcome = outcome.expect("finished");
    assert_eq!((outcome.incomplete, outcome.unexplained_calls), (1, None));
    assert_eq!(
        intervals(&text)[0].loss[0].reason,
        LossReason::ProbesStillRunning
    );
}

#[test]
fn ended_processes_make_room_only_after_their_last_calls_are_written() {
    let now = Cell::new(0);
    let mut script = Script::new(
        &now,
        vec![
            reading(&[]),
            reading(&[caller(1, 5)]),
            reading(&[caller(1, 5)]),
            reading(&[]),
        ],
    );
    // The kernel's total keeps the calls of removed rows.
    let mut readings: Vec<_> = script.readings.by_ref().collect();
    readings[3].total_calls = 5;
    script.readings = readings.into_iter();
    let mut removing = setup(Some(30));
    removing.process_gone = Some(ALL_GONE);
    let (outcome, text) = play(&removing, &mut script, None);
    assert_eq!(script.retired, [caller(1, 5).key]);
    assert_eq!(outcome.expect("finished").unexplained_calls, Some(0));
    let calls: Vec<_> = intervals(&text).iter().map(|one| one.calls).collect();
    assert_eq!(calls, [5, 0, 0]);
}

#[test]
fn a_row_without_a_name_gets_none_from_another_row() {
    let now = Cell::new(0);
    let older = caller(1, 3);
    let mut newer = caller(1, 1);
    newer.key.start_ns += 50;
    let mut as_root = newer.clone();
    as_root.key.uid = 0;
    let mut unreadable = caller(404, 1);
    unreadable.key.cgroup = 0;
    unreadable.key.start_ns = 0;
    let nameless = vec![older.key, as_root.key, unreadable.key];
    let mut script = Script::new(
        &now,
        vec![reading(&[]), reading(&[older, newer, as_root, unreadable])],
    );
    script.nameless = nameless;
    let (outcome, text) = play(&setup(Some(10)), &mut script, None);
    outcome.expect("finished");
    let rows: Vec<_> = records(&text)
        .into_iter()
        .filter_map(|record| match record {
            IntervalRecord::Calls(row) => Some(row),
            _ => None,
        })
        .collect();
    let names: Vec<_> = rows
        .iter()
        .map(|row| (row.calls, row.comm.as_deref(), row.origin.as_deref()))
        .collect();
    let cmd1 = (1, Some("cmd1"), Some("random"));
    let nobody = (1, None, None);
    assert_eq!(names, [(3, None, None), nobody, cmd1, nobody]);
    assert_eq!(rows[3].cgroup_id, None);
    assert_eq!(rows[3].process_start_ns, None);
}

/// One process uses `ctr(aes)` itself, and `ccm(aes)`, which uses `ctr(aes)`.
#[test]
fn each_place_that_calls_tells_whether_its_calls_are_inner_ones() {
    let now = Cell::new(0);
    let at = |place, calls| {
        let mut row = caller(1, calls);
        row.key.caller = place;
        row
    };
    let rows = [at(1, 5), at(INSIDE_THE_API, 3), at(2, 2)];
    let mut script = Script::new(&now, vec![reading(&[]), reading(&rows)]);
    let (outcome, text) = play(&setup(Some(10)), &mut script, None);
    outcome.expect("finished");
    let rows = calls_records(&text);
    let facts: Vec<_> = (rows.iter())
        .map(|row| (row.calls, row.bytes, row.last_ns, row.inner))
        .collect();
    let direct = (7, Some(7 * 16), 5, Some(false));
    assert_eq!(facts, [direct, (3, Some(3 * 16), 3, Some(true))]);
    let interval = &intervals(&text)[0];
    assert_eq!(
        (interval.rows, interval.calls, interval.inner_calls),
        (2, 10, 3)
    );
}

#[test]
fn a_row_without_an_algorithm_stops_the_capture() {
    let now = Cell::new(0);
    let mut unknown = caller(1, 1);
    unknown.key.kh = 99;
    let mut script = Script::new(&now, vec![reading(&[]), reading(&[]), reading(&[unknown])]);
    let (outcome, text) = play(&setup(None), &mut script, None);
    let failure = outcome.expect_err("refused");
    assert_eq!(failure.finished_intervals, 1);
    let summary = summary(&text).expect("still readable");
    assert!(!summary.is_complete());
}

/// Does something to the output file while the capture waits for its second
/// interval.
struct Rotating<'a> {
    clock: FakeClock<'a>,
    path: &'a Path,
    rotate: fn(&Path),
    waits: u32,
}

impl Clock for Rotating<'_> {
    fn wait_until(&mut self, deadline_ns: u64) -> Result<Option<&'static str>, LiveError> {
        self.waits += 1;
        if self.waits == 2 {
            (self.rotate)(self.path);
        }
        self.clock.wait_until(deadline_ns)
    }

    fn now(&self) -> Result<u64, LiveError> {
        self.clock.now()
    }

    fn utc(&self) -> String {
        self.clock.utc()
    }
}

/// Does something before each wait.
struct Changing<'a> {
    clock: FakeClock<'a>,
    change: &'a mut dyn FnMut(),
}

impl Clock for Changing<'_> {
    fn wait_until(&mut self, deadline_ns: u64) -> Result<Option<&'static str>, LiveError> {
        (self.change)();
        self.clock.wait_until(deadline_ns)
    }

    fn now(&self) -> Result<u64, LiveError> {
        self.clock.now()
    }

    fn utc(&self) -> String {
        self.clock.utc()
    }
}

/// Three intervals into a file that `rotate` changes during the second one.
fn drive_rotating(path: &Path, rotate: fn(&Path)) -> Result<Outcome, Failure> {
    let now = Cell::new(0);
    let mut script = Script::new(
        &now,
        vec![
            reading(&[]),
            reading(&[caller(1, 1)]),
            reading(&[caller(1, 3)]),
            reading(&[caller(1, 7)]),
        ],
    );
    let mut clock = Rotating {
        clock: FakeClock {
            now: &now,
            signal_at_ns: None,
            begun_at_ns: None,
        },
        path,
        rotate,
        waits: 0,
    };
    let sink = Sink::File(AppendFile::open(path).expect("open"));
    drive(&setup(Some(30)), &mut script, &mut clock, sink, None)
}

fn numbered_calls(text: &str) -> Vec<(u64, u64)> {
    intervals(text)
        .iter()
        .map(|one| (one.seq, one.calls))
        .collect()
}

#[test]
fn a_rotated_file_and_its_successor_are_both_whole() {
    let dir = kryprobe_testkit::TempDir::named("interval-rotate").expect("temp dir");
    let path = dir.path().join("crypto.jsonl");
    drive_rotating(&path, |path| {
        std::fs::rename(path, path.with_extension("1")).expect("rotate");
    })
    .expect("finished");
    let old = std::fs::read_to_string(path.with_extension("1")).expect("old file");
    let new = std::fs::read_to_string(&path).expect("new file");
    assert_eq!(numbered_calls(&old), [(1, 1)]);
    assert_eq!(numbered_calls(&new), [(2, 2), (3, 4)]);
    for text in [old, new] {
        let summary = summary(&text).expect("valid");
        assert!(summary.is_complete());
    }
}

/// The name can go away: the folder has a new name, or something else has the
/// name now.
#[test]
fn a_file_without_a_successor_goes_on_and_does_not_claim_one() {
    let dir = kryprobe_testkit::TempDir::named("interval-no-successor").expect("temp dir");
    let folder = dir.path().join("logs");
    std::fs::create_dir(&folder).expect("folder");
    drive_rotating(&folder.join("crypto.jsonl"), |path| {
        let folder = path.parent().expect("folder");
        std::fs::rename(folder, folder.with_extension("old")).expect("rename");
    })
    .expect("finished");
    let path = dir.path().join("crypto.jsonl");
    drive_rotating(&path, |path| {
        std::fs::rename(path, path.with_extension("1")).expect("rotate");
        std::fs::write(path, "my notes\n").expect("foreign file");
    })
    .expect("finished");
    assert_eq!(std::fs::read(&path).expect("foreign file"), b"my notes\n");
    for old in [
        dir.path().join("logs.old/crypto.jsonl"),
        path.with_extension("1"),
    ] {
        let old = std::fs::read_to_string(old).expect("old file");
        assert_eq!(numbered_calls(&old), [(1, 1), (2, 2), (3, 4)]);
        let summary = summary(&old).expect("valid");
        assert!(summary.is_complete(), "{old}");
    }
}

/// The file and its folder are deleted: nothing can be written until somebody
/// makes the folder again.
#[test]
fn records_wait_for_a_file_that_can_be_written() {
    let dir = kryprobe_testkit::TempDir::named("interval-waiting").expect("temp dir");
    let folder = dir.path().join("logs");
    let path = folder.join("crypto.jsonl");
    for returns in [true, false] {
        std::fs::create_dir(&folder).expect("folder");
        let now = Cell::new(0);
        let readings = [0, 1, 3, 7, 15].map(|calls| reading(&[caller(1, calls)]));
        let mut script = Script::new(&now, readings.to_vec());
        let mut waits = 0;
        let mut clock = Changing {
            clock: FakeClock {
                now: &now,
                signal_at_ns: None,
                begun_at_ns: None,
            },
            change: &mut || {
                waits += 1;
                match waits {
                    2 => std::fs::remove_dir_all(&folder).expect("remove"),
                    4 if returns => std::fs::create_dir(&folder).expect("folder again"),
                    _ => {}
                }
            },
        };
        let sink = Sink::File(AppendFile::open(&path).expect("open"));
        let result = drive(&setup(Some(40)), &mut script, &mut clock, sink, None);
        let text = if returns {
            result.expect("finished");
            let text = std::fs::read_to_string(&path).expect("new file");
            std::fs::remove_dir_all(&folder).expect("remove");
            text
        } else {
            result.expect_err("no file").unwritten
        };
        assert_eq!(numbered_calls(&text), [(2, 2), (3, 4), (4, 8)]);
        let summary = summary(&text).expect("valid");
        assert!(summary.is_complete(), "{text}");
    }
}

/// The tables are read more often than an interval ends.
#[test]
fn processes_that_end_inside_an_interval_make_room_and_keep_their_calls() {
    let now = Cell::new(0);
    let mut script = Script::new(
        &now,
        vec![
            reading(&[]),
            reading(&[caller(1, 1), caller(2, 5)]),
            reading(&[caller(1, 1), caller(2, 6)]),
            // Process 1 has been removed.
            reading(&[caller(2, 6), caller(3, 4)]),
            reading(&[caller(2, 9), caller(3, 4)]),
        ],
    );
    let mut clock = FakeClock {
        now: &now,
        signal_at_ns: None,
        begun_at_ns: None,
    };
    let gone = |tgid| tgid == 1;
    let mut text = Vec::new();
    let setup = Setup {
        read_every_ns: 5 * NANOS,
        process_gone: Some(&gone),
        ..setup(Some(20))
    };
    drive(
        &setup,
        &mut script,
        &mut clock,
        Sink::Stdout(&mut text),
        None,
    )
    .expect("finished");
    assert_eq!(script.retired, [caller(1, 1).key]);
    let text = String::from_utf8(text).expect("text");
    let calls: Vec<_> = records(&text)
        .into_iter()
        .filter_map(|record| match record {
            IntervalRecord::Calls(row) => Some((row.seq, row.tgid, row.calls, row.bytes?)),
            _ => None,
        })
        .collect();
    assert_eq!(
        calls,
        [(1, 1, 1, 16), (1, 2, 6, 96), (2, 2, 3, 48), (2, 3, 4, 64)]
    );
    assert_eq!(numbered_calls(&text), [(1, 7), (2, 7)]);
}

#[test]
fn a_process_that_starts_another_program_has_its_name_and_its_path() {
    let of = |process: Option<&str>, program: Option<&str>| Caller {
        process: process.map(str::to_owned),
        program: program.map(str::to_owned),
        ..Caller::default()
    };
    let bash = || of(Some("bash"), Some("/usr/bin/bash"));
    for (latest, expected) in [
        (
            of(Some("backup"), Some("/opt/backup")),
            of(Some("backup"), Some("/opt/backup")),
        ),
        // It ended before its path was read: no path is better than a wrong one.
        (of(Some("backup"), None), of(Some("backup"), None)),
        // The same program, which has ended.
        (of(Some("bash"), None), bash()),
        (of(None, None), bash()),
    ] {
        let mut known = bash();
        update(&mut known, latest);
        assert_eq!(known, expected);
    }
}

/// The callers of an interval are kept in memory.
#[test]
fn an_interval_with_too_many_callers_ends_early() {
    let now = Cell::new(0);
    let three: Vec<_> = (1..4).map(|tgid| caller(tgid, 1)).collect();
    let mut script = Script::new(
        &now,
        vec![
            reading(&[]),
            reading(&three),
            reading(&three),
            reading(&three),
        ],
    );
    let mut clock = FakeClock {
        now: &now,
        signal_at_ns: None,
        begun_at_ns: None,
    };
    let mut text = Vec::new();
    let setup = Setup {
        read_every_ns: 5 * NANOS,
        rows_max: 3,
        ..setup(Some(10))
    };
    drive(
        &setup,
        &mut script,
        &mut clock,
        Sink::Stdout(&mut text),
        None,
    )
    .expect("finished");
    let text = String::from_utf8(text).expect("text");
    let ends: Vec<_> = intervals(&text)
        .iter()
        .map(|one| (one.seq, one.end_ns / NANOS, one.calls))
        .collect();
    assert_eq!(ends, [(1, 5, 3), (2, 10, 0)]);
}

#[test]
fn an_emptied_file_gets_one_new_start() {
    let dir = kryprobe_testkit::TempDir::named("interval-emptied").expect("temp dir");
    let path = dir.path().join("crypto.jsonl");
    drive_rotating(&path, |path| {
        std::fs::write(path, "").expect("copytruncate");
    })
    .expect("finished");
    let text = std::fs::read_to_string(&path).expect("file");
    assert_eq!(text.matches("\"record\":\"start\"").count(), 1, "{text}");
    assert_eq!(numbered_calls(&text), [(2, 2), (3, 4)]);
    let summary = summary(&text).expect("valid");
    assert!(summary.is_complete());
}

#[test]
fn a_file_cut_inside_a_line_stays_readable() {
    let dir = kryprobe_testkit::TempDir::named("interval-cut").expect("temp dir");
    let path = dir.path().join("crypto.jsonl");
    drive_rotating(&path, |path| {
        let file = std::fs::File::options().write(true).open(path);
        file.and_then(|file| file.set_len(700)).expect("cut");
    })
    .expect("finished");
    let text = std::fs::read_to_string(&path).expect("file");
    let summary = summary(&text).expect("valid");
    assert!(!summary.is_complete(), "interval 1 is gone");
    assert!(summary.render().contains(", 2 intervals of 10 s"), "{text}");
}

/// Accepts a number of writes, then fails like a closed pipe.
struct ClosedPipe(u32);

impl Write for ClosedPipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.0 == 0 {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        self.0 -= 1;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_write_ends_the_capture_and_names_what_is_safe() {
    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]); 9]);
    let mut clock = FakeClock {
        now: &now,
        signal_at_ns: None,
        begun_at_ns: None,
    };
    let mut pipe = ClosedPipe(3);
    let failure = drive(
        &setup(None),
        &mut script,
        &mut clock,
        Sink::Stdout(&mut pipe),
        None,
    )
    .expect_err("the pipe is closed");
    assert_eq!(failure.finished_intervals, 2);
    assert!(matches!(failure.error, LiveError::Internal(_)));
}

#[test]
fn text_output_holds_the_same_calls() {
    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]), reading(&[caller(1, 5)])]);
    let mut out = Vec::new();
    let mut clock = FakeClock {
        now: &now,
        signal_at_ns: None,
        begun_at_ns: None,
    };
    drive(
        &setup(Some(10)),
        &mut script,
        &mut clock,
        Sink::Stdout(&mut out),
        Some(View::default()),
    )
    .expect("finished");
    let text = String::from_utf8(out).expect("text");
    assert!(text.starts_with("1970-01-01T00:00:00Z .. 1970-01-01T00:00:10Z  5 calls\n"));
    assert!(text.contains("cbc(aes)"), "{text}");
}

fn calls_records(text: &str) -> Vec<Calls> {
    let rows = records(text).into_iter().filter_map(|record| match record {
        IntervalRecord::Calls(row) => Some(row),
        _ => None,
    });
    rows.collect()
}

fn entry(driver: &str, internal: bool) -> ProcCryptoEntry {
    ProcCryptoEntry {
        name: "cbc(aes)".to_owned(),
        driver: Some(driver.to_owned()),
        module: Some("aesni_intel".to_owned()),
        priority: Some(400),
        selftest: Some("passed".to_owned()),
        internal,
        iv_bytes: Some(16),
        key_bytes: None,
        fips: None,
        entry_type: Some("skcipher".to_owned()),
        flags: None,
        truncated: false,
        name_truncated: false,
    }
}

#[test]
fn rows_tell_keys_errors_and_places() {
    let now = Cell::new(0);
    let mut small = caller(1, 3);
    small.key.key_bytes = 16;
    let mut failed = caller(1, 1);
    failed.key.key_bytes = 32;
    failed.key.errno = 74;
    // `setkey` failed, or was never called.
    let mut no_key = failed.clone();
    no_key.key.errno = 126;
    let rows = vec![reading(&[]), reading(&[small, failed, no_key])];
    let mut script = Script::new(&now, rows);
    script.drivers = vec![entry("cbc-aes-aesni", false)];
    let (outcome, text) = play(&setup(Some(10)), &mut script, None);
    outcome.expect("finished");
    let rows = calls_records(&text);
    let facts: Vec<_> = rows
        .iter()
        .map(|row| (row.calls, row.key_bytes, row.error.as_deref(), row.iv_bytes))
        .collect();
    assert_eq!(
        facts,
        [
            (3, Some(16), None, Some(16)),
            (1, Some(32), Some("EBADMSG"), Some(16)),
            (1, None, Some("ENOKEY"), Some(16))
        ]
    );
    let row = &rows[0];
    assert_eq!(row.inner, Some(false));
    assert_eq!(row.origin_function.as_deref(), Some("_get_random_bytes"));
    assert_eq!(
        row.cgroup_path.as_deref(),
        Some("/system.slice/job1.service")
    );
    assert_eq!(row.service.as_deref(), Some("job1.service"));
    assert_eq!(row.container, None);
}

#[test]
fn each_file_has_the_facts_about_its_drivers_once() {
    let now = Cell::new(0);
    let readings = [0, 1, 2].map(|calls| reading(&[caller(1, calls)]));
    let mut script = Script::new(&now, readings.to_vec());
    script.drivers = vec![entry("cbc-aes-aesni", false), entry("other", false)];
    let (outcome, text) = play(&setup(Some(20)), &mut script, None);
    outcome.expect("finished");
    let drivers = |text: &str| -> Vec<Driver> {
        let all = records(text).into_iter().filter_map(|record| match record {
            IntervalRecord::Driver(driver) => Some(driver),
            _ => None,
        });
        all.collect()
    };
    let known = drivers(&text);
    assert_eq!(known.len(), 1, "{text}");
    assert_eq!(known[0].driver, "cbc-aes-aesni");
    assert_eq!(known[0].module.as_deref(), Some("aesni_intel"));
    assert_eq!((known[0].priority, known[0].internal), (Some(400), false));
    assert_eq!(known[0].seq, 1);
}

/// Work goes through layers: `cryptd(__cbc-aes)` calls `__cbc-aes`.
#[test]
fn calls_inside_other_calls_are_marked_and_not_operations() {
    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]), reading(&[caller(1, 5)])]);
    script.drivers = vec![entry("cbc-aes-aesni", true)];
    let (outcome, text) = play(&setup(Some(10)), &mut script, None);
    outcome.expect("finished");
    assert_eq!(calls_records(&text)[0].inner, Some(true));
    let interval = &intervals(&text)[0];
    assert_eq!((interval.calls, interval.inner_calls), (5, 5));
}

#[test]
fn calls_that_a_filter_cannot_sort_are_a_loss() {
    let now = Cell::new(0);
    let mut filter = Filter::default();
    assert_eq!(filter.add("service", "job1.service"), Ok(true));
    let rows = [caller(1, 5), caller(2, 3), caller(3, 1)];
    let mut script = Script::new(&now, vec![reading(&[]), reading(&rows)]);
    // It was gone before its service could be looked up.
    script.nameless = vec![rows[1].key];
    let filtered = Setup {
        filter: &filter,
        ..setup(Some(10))
    };
    let (outcome, text) = play(&filtered, &mut script, None);
    assert_eq!(outcome.expect("finished").incomplete, 1);
    let interval = &intervals(&text)[0];
    assert_eq!((interval.calls, interval.filtered_calls), (5, 1));
    let loss = Loss {
        reason: LossReason::NotKnownToFilter,
        count: Some(3),
    };
    assert_eq!((interval.complete, &interval.loss), (false, &vec![loss]));
}

#[test]
fn a_filter_says_how_many_calls_it_leaves_out() {
    let now = Cell::new(0);
    let mut filter = Filter::default();
    assert_eq!(filter.add("pid", "2"), Ok(true));
    let rows = [caller(1, 5), caller(2, 3)];
    let mut script = Script::new(&now, vec![reading(&[]), reading(&rows)]);
    let filtered = Setup {
        filter: &filter,
        ..setup(Some(10))
    };
    let (outcome, text) = play(&filtered, &mut script, None);
    assert_eq!(outcome.expect("finished").unexplained_calls, Some(0));
    let interval = &intervals(&text)[0];
    assert_eq!((interval.calls, interval.filtered_calls), (3, 5));
    assert_eq!((interval.rows, interval.complete), (1, true));
    assert!(summary(&text).expect("valid").is_complete());
}

#[test]
fn an_ordinary_report_is_one_interval() {
    let now = Cell::new(0);
    let readings = [0, 1, 4].map(|calls| reading(&[caller(1, calls)]));
    let mut script = Script::new(&now, readings.to_vec());
    let one = Setup {
        interval_seconds: None,
        read_every_ns: 5 * NANOS,
        ..setup(Some(10))
    };
    let (outcome, text) = play(&one, &mut script, None);
    assert_eq!(outcome.expect("finished").intervals, 1);
    assert_eq!(numbered_calls(&text), [(1, 4)]);
    assert!(text.contains("\"interval_seconds\":null"), "{text}");
    assert!(summary(&text).expect("valid").is_complete());

    let now = Cell::new(0);
    let mut script = Script::new(&now, vec![reading(&[]), reading(&[])]);
    let until_stopped = Setup {
        interval_seconds: None,
        ..setup(None)
    };
    let (outcome, _) = play(&until_stopped, &mut script, Some(1000 * NANOS));
    let outcome = outcome.expect("finished");
    assert_eq!((outcome.reason, outcome.intervals), ("sigterm", 1));
}

#[test]
fn skipped_probe_runs_have_the_name_of_their_function() {
    let now = Cell::new(0);
    let with = |runs: u64| {
        let mut reading = reading(&[]);
        reading.losses.skipped_runs = Some(runs);
        reading.skipped_at = [("crypto_shash_digest".to_owned(), runs)].into();
        reading
    };
    // Two readings in one interval.
    let mut script = Script::new(&now, vec![with(1), with(3), with(4)]);
    let often = Setup {
        read_every_ns: 5 * NANOS,
        ..setup(Some(10))
    };
    let (outcome, text) = play(&often, &mut script, None);
    assert_eq!(outcome.expect("finished").incomplete, 1);
    let missed = &intervals(&text)[0].missed;
    let missed: Vec<_> = (missed.iter())
        .map(|one| (one.function.as_str(), one.count))
        .collect();
    assert_eq!(missed, [("crypto_shash_digest", 3)]);
}

#[test]
fn the_size_of_a_key_is_without_the_nonce_behind_it() {
    for (algorithm, given, size) in [
        ("cbc(aes)", 32, Some(32)),
        ("cbc(aes)", 0, None),
        // Two keys, as everybody writes it.
        ("xts(aes)", 64, Some(64)),
        ("rfc4106(gcm(aes))", 20, Some(16)),
        ("seqiv(rfc4106(gcm(aes)))", 36, Some(32)),
        ("__rfc4106(gcm(aes))", 20, Some(16)),
        ("rfc4309(ccm(aes))", 19, Some(16)),
        ("rfc7539esp(chacha20,poly1305)", 36, Some(32)),
        // A header, a key for the hash and one for the cipher.
        ("authenc(hmac(sha256),cbc(aes))", 72, None),
        ("echainiv(authenc(hmac(sha256),cbc(aes)))", 72, None),
        ("essiv(authenc(hmac(sha256),cbc(aes)),sha256)", 56, None),
        ("krb5enc(cmac(camellia),cts(cbc(camellia)))", 48, None),
        ("rfc4106(gcm(aes))", 3, None),
    ] {
        assert_eq!(key_size(algorithm, given), size, "{algorithm} {given}");
    }
}

/// Some kernels hide a function from every probe.
#[test]
fn a_hash_without_its_update_function_has_unknown_bytes() {
    let setup = Setup {
        hooks_unavailable: vec!["crypto_shash_update".to_owned()],
        ..setup(None)
    };
    let identity = |family, operation| CallIdentity {
        family,
        operation,
        result: "ok",
        context: "process",
        algorithm: "sha256".to_owned(),
        driver: None,
        library_function: None,
        bytes_known: true,
    };
    assert!(!shows_bytes(&setup, &identity("shash", "final")));
    assert!(shows_bytes(&setup, &identity("shash", "digest")));
    assert!(shows_bytes(&setup, &identity("ahash", "final")));
}

#[test]
fn calls_to_the_library_have_their_own_records_and_totals() {
    let now = Cell::new(0);
    let mut script = Script::new(
        &now,
        vec![
            reading(&[library_caller(1, 100)]),
            reading(&[caller(1, 5), library_caller(1, 130)]),
            reading(&[caller(1, 5), library_caller(1, 130), library_caller(2, 4)]),
        ],
    );
    let observed = Setup {
        library: Some((90, vec!["aes_ccm_encrypt".to_owned()])),
        ..setup(Some(20))
    };
    let (outcome, text) = play(&observed, &mut script, None);
    assert_eq!(outcome.expect("finished").unexplained_calls, Some(0));
    let records = records(&text);
    let IntervalRecord::Start(start) = &records[0] else {
        panic!("no start: {text}");
    };
    let library = start.library.as_ref().expect("observed");
    assert_eq!(
        (start.calls_before_start, library.calls_before_start),
        (0, 100)
    );
    assert_eq!(library.functions_observed, 90);
    let of_library: Vec<_> = (records.iter())
        .filter_map(|record| match record {
            IntervalRecord::LibraryCalls(row) => {
                Some((row.seq, row.tgid, row.function.as_deref(), row.calls))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        of_library,
        [(1, 1, Some("sha256"), 30), (2, 2, Some("sha256"), 4)]
    );
    assert!(
        calls_records(&text)
            .iter()
            .all(|row| row.function.is_none())
    );
    let totals: Vec<_> = intervals(&text)
        .into_iter()
        .map(|one| {
            (
                one.rows,
                one.calls,
                one.library.map(|library| library.calls),
            )
        })
        .collect();
    assert_eq!(totals, [(1, 5, Some(30)), (0, 0, Some(4))]);
    let Some(IntervalRecord::End(end)) = records.last() else {
        panic!("no end: {text}");
    };
    assert_eq!((end.calls, end.library_calls), (5, Some(34)));
    assert!(summary(&text).expect("valid").is_complete());
}

#[test]
fn a_module_that_is_loaded_later_makes_its_interval_incomplete() {
    let now = Cell::new(0);
    let mut later = reading(&[]);
    later.losses.late_hooks = 3;
    let readings = vec![reading(&[]), later.clone(), later];
    let mut script = Script::new(&now, readings);
    let (outcome, text) = play(&setup(Some(20)), &mut script, None);
    assert_eq!(outcome.expect("finished").incomplete, 1);
    let late = Loss {
        reason: LossReason::HooksNotAttached,
        count: Some(3),
    };
    assert_eq!(intervals(&text)[0].loss, [late]);
}

/// A function that cannot be observed is no loss, but it has a name.
#[test]
fn hidden_functions_of_a_later_module_are_named_once() {
    let hides = |names: &[&str], late_hooks| {
        let mut reading = reading(&[]);
        reading.library_unavailable = names.iter().map(|name| (*name).to_owned()).collect();
        reading.losses.late_hooks = late_hooks;
        reading
    };
    let both = ["aes_ccm_encrypt", "chacha20poly1305_encrypt"];
    let readings = vec![
        hides(&both[..1], 0),
        hides(&both, 1),
        hides(&both, 1),
        hides(&both, 1),
    ];
    let observed = Setup {
        library: Some((90, vec!["aes_ccm_encrypt".to_owned()])),
        ..setup(Some(30))
    };
    let now = Cell::new(0);
    let (_, text) = play(&observed, &mut Script::new(&now, readings.clone()), None);
    let named: Vec<_> = intervals(&text)
        .into_iter()
        .map(|one| {
            let library = one.library.expect("observed");
            (one.complete, library.functions_unavailable)
        })
        .collect();
    let new = vec!["chacha20poly1305_encrypt".to_owned()];
    assert_eq!(named, [(false, new), (true, vec![]), (true, vec![])]);
    let text = summary(&text).expect("valid").render();
    assert!(
        text.contains("cannot be observed: 2 (-v names them)"),
        "{text}"
    );
    // Somebody who looks at tables sees the name too.
    let now = Cell::new(0);
    let mut script = Script::new(&now, readings);
    let mut clock = FakeClock {
        now: script.now,
        signal_at_ns: None,
        begun_at_ns: None,
    };
    let mut out = Vec::new();
    let view = Some(View::default());
    let sink = Sink::Stdout(&mut out);
    drive(&observed, &mut script, &mut clock, sink, view).expect("finished");
    let text = String::from_utf8(out).expect("text");
    let line = "  cannot be observed: chacha20poly1305_encrypt\n";
    assert_eq!(text.matches(line).count(), 1, "{text}");
}

#[test]
fn a_function_that_does_not_say_how_much_data_it_gets_has_unknown_bytes() {
    let with = |bytes_known| {
        let mut last = reading(&[library_caller(1, 3)]);
        for identity in last.identities.values_mut() {
            identity.bytes_known = bytes_known;
        }
        let observed = Setup {
            library: Some((90, Vec::new())),
            ..setup(Some(10))
        };
        let now = Cell::new(0);
        let mut script = Script::new(&now, vec![reading(&[]), last]);
        let (_, text) = play(&observed, &mut script, None);
        let bytes = records(&text).into_iter().find_map(|record| match record {
            IntervalRecord::LibraryCalls(row) => Some(row.bytes),
            _ => None,
        });
        bytes.expect("a row")
    };
    assert_eq!((with(true), with(false)), (Some(48), None));
}
