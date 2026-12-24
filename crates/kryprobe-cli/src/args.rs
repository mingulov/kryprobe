// SPDX-License-Identifier: GPL-3.0-or-later
//! Hand argument parser: globals, subcommands, usage errors (exit 2).

use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;
use kryprobe_privilege::library_counts::{CountSeconds, LibrarySet};
use kryprobe_report::intervals::{Filter, View};
use std::path::PathBuf;

pub use crate::help::{USAGE, of_command as subcommand_help};

/// Early exits plus usage errors (exit 2; reason + [`USAGE`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgsError {
    /// `--help`: print [`USAGE`], exit 0.
    Help,
    /// `--version`: print version, exit 0.
    Version,
    /// `<command> --help`: print that command's help, exit 0.
    SubHelp {
        /// Subcommand the help was requested for.
        command: String,
    },
    /// Usage/input error reason.
    Usage(String),
}

/// Render format for live `report` (default: human).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReportFormat {
    /// Human-readable text summary.
    #[default]
    Human,
    /// Machine-readable JSON.
    Json,
    /// Validated event-v0 JSONL stream (session envelope records).
    Jsonl,
    /// Machine-readable `workload-report-v2` JSON document (typed
    /// workload report bytes, replayable via `report FILE`).
    WorkloadJson,
}

/// Post-ingestion WHO display filter (P6-N3, labeled D4.4):
/// `--filter-pid`/`--filter-uid`/`--filter-comm` constrain the
/// submitter identity AFTER capture ingestion, per request —
/// WHO attribution rows hide or show, aggregate rows and TOTAL
/// stay system-wide. All `None` disables filtering (every row
/// renders, no FILTER line). Unknown policy is always `Exclude`
/// from the CLI (unresolvable requests count `unknown`, never
/// admitted-by-default).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterArgs {
    /// Constrain submitter process ID / thread-group ID (exact match).
    pub pid: Option<u32>,
    /// Constrain submitter uid (exact match).
    pub uid: Option<u32>,
    /// Constrain submitter comm (exact match).
    pub comm: Option<String>,
}

impl FilterArgs {
    /// True when at least one constraint is set (filtering active).
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.pid.is_some() || self.uid.is_some() || self.comm.is_some()
    }
}

/// Parsed command with merged `--json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Explicit host-wide count-only kernel-library observation, independent of API returns.
    LibraryCounts {
        /// Requested sample duration in seconds (1..=300).
        duration: CountSeconds,
        /// Which compiled-in functions to count.
        set: LibrarySet,
        /// A table or the JSON document. `None`: a table in a terminal.
        text: Option<bool>,
    },
    /// Probe matrix + backend rows.
    Doctor {
        /// Render JSON instead of human tables.
        json: bool,
        /// Artifact versions (binary + BPF objects) instead of probes.
        versions: bool,
        /// Every probe instead of the summary.
        verbose: bool,
    },
    /// Backend registry + states.
    Backends {
        /// Render JSON instead of human rows.
        json: bool,
    },
    /// Snapshot one process.
    Inspect {
        /// Target process id.
        pid: u32,
        /// Render JSON instead of human rows.
        json: bool,
    },
    /// Deterministic scripted session (`--out` or stdout).
    SelftestSynthetic {
        /// Output file, or stdout when `None`.
        out: Option<PathBuf>,
    },
    /// BPF pipeline selftest.
    SelftestBpf {
        /// Fixture call count.
        calls: u64,
        /// Output file, or stdout when `None`.
        out: Option<PathBuf>,
    },
    /// Gives the program file the capabilities for captures.
    CapsGrant {
        /// Binary to grant caps on (`None` selects the current exe).
        bin: Option<PathBuf>,
        /// Receipt copy destination (`None` prints stdout only).
        receipt: Option<PathBuf>,
        /// Overwrite an existing receipt; also allows a target that
        /// is not the running kryprobe binary.
        force: bool,
    },
    /// The capabilities of the program file.
    CapsStatus {
        /// Binary to inspect (`None` selects the current exe).
        bin: Option<PathBuf>,
    },
    /// Takes the capabilities away from the program file.
    CapsRevoke {
        /// Binary to change (`None` selects the current exe).
        bin: Option<PathBuf>,
        /// Whether it may be another program than this one.
        force: bool,
    },
    /// A capture that ends with one report, or has one in each interval.
    Capture(CaptureArgs),
    /// A capture of one command and its children.
    Run {
        /// How to report it.
        capture: CaptureArgs,
        /// The command and its arguments.
        argv: Vec<String>,
    },
    /// Shows a saved file.
    Report {
        /// The file.
        file: PathBuf,
        /// How much of it.
        view: View,
        /// Which rows.
        filter: Filter,
    },
    /// Compares two saved files.
    Diff {
        /// The older one.
        old: PathBuf,
        /// The newer one.
        new: PathBuf,
        /// How much to show.
        view: View,
        /// Which rows.
        filter: Filter,
    },
    /// Offline comparison of validated saved returns with one historical count shape.
    RngReference {
        /// Original API-return session, never changed.
        file: PathBuf,
    },
    /// A report of 0.8 and before (live kcrypto capture).
    /// `duration` is an optional window in seconds; `None` takes the
    /// 60s command default.
    ReportLive {
        /// Accepted `--source` spelling (only `kernel-crypto` in v0.1).
        source: String,
        /// Optional capture window in seconds.
        duration: Option<u64>,
        /// Render format.
        format: ReportFormat,
        /// Output file, or stdout when `None`.
        out: Option<PathBuf>,
        /// Capture profile (`api-returns` default, `request-lifecycle`).
        profile: LifecycleProfile,
        /// Explicitly expose sampled kernel stack IPs in live api-returns JSON.
        expose_stack_ips: bool,
        /// Hide proven-selftest rows from the live human/JSON render
        /// (raw rows preserved; excluded totals rendered).
        exclude_selftest: bool,
        /// Run the counted-canary readiness gate before measuring
        /// (v0.5.0 P2W): the window opens only after the gate
        /// declares live. Needs `--session-out` (the gate persists
        /// its raw session/v1 evidence there); allowed only with the
        /// api-returns human/json/workload views.
        require_ready: bool,
        /// Raw native-operation-specific API-return session destination for gated captures
        /// (canonical bytes, persisted before any render filtering).
        session_out: Option<PathBuf>,
        /// Post-ingestion submitter filter (all-`None` disables).
        filter: FilterArgs,
        /// Workload row grouping (`None` keeps the historical render).
        group_by: kryprobe_report::workload::GroupBy,
        /// Exact cgroup-id view (`None` shows the whole population).
        filter_cgroup_id: Option<u64>,
        /// Optional workload metadata file feeding the helper.
        workload_metadata: Option<PathBuf>,
    },
    /// System-wide policy check (live kcrypto capture evaluated
    /// against the policy; exit 10 on confirmed violation).
    Check {
        /// Accepted `--source` spelling (only `kernel-crypto` in v0.1).
        source: String,
        /// Optional capture window in seconds.
        duration: Option<u64>,
        /// Policy file (required: v0.1 has no default policy).
        policy: PathBuf,
        /// Capture profile (`api-returns` default, `request-lifecycle`).
        profile: LifecycleProfile,
        /// Exact cgroup-id scope (`None` checks the whole population).
        filter_cgroup_id: Option<u64>,
        /// Optional workload metadata file feeding the helper
        /// (needs `--filter-cgroup-id`: system-wide checks take no
        /// metadata).
        workload_metadata: Option<PathBuf>,
    },
    /// Opt-in boot capture legs (v0.5.0).
    Boot {
        /// Which boot leg to run.
        action: BootAction,
    },
}

/// What a capture records and how it is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureArgs {
    /// Name of the command, for messages.
    pub command: &'static str,
    /// Length of one interval in seconds; `None`: one report at the end.
    pub interval: Option<u64>,
    /// Capture time in seconds; `None` runs until it is stopped.
    pub duration: Option<u64>,
    /// Nobody asked for this duration.
    pub default_duration: bool,
    /// Tables; `None`: JSON lines.
    pub tables: Option<View>,
    /// Output file, or stdout when `None`.
    pub out: Option<PathBuf>,
    /// Which rows.
    pub filter: Filter,
    /// Also calls to the crypto library.
    pub library: bool,
}

/// One `boot` leg with its parsed inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootAction {
    /// Gated boot capture into the rundir (the unit's `ExecStart`).
    Capture {
        /// Capture window in seconds (`None` takes the boot default).
        duration: Option<u64>,
        /// `--run-root` override.
        run_root: Option<PathBuf>,
        /// `--store-root` override.
        store_root: Option<PathBuf>,
        /// `--boot-id` override.
        boot_id: Option<String>,
    },
    /// Unit failure handler (the unit's `ExecStopPost`; always exits 0).
    Finalize {
        /// `--run-root` override.
        run_root: Option<PathBuf>,
        /// `--store-root` override.
        store_root: Option<PathBuf>,
        /// `--boot-id` override.
        boot_id: Option<String>,
    },
    /// Rundir → storedir copy + hashes (the persist unit's `ExecStart`).
    Persist {
        /// `--run-root` override.
        run_root: Option<PathBuf>,
        /// `--store-root` override.
        store_root: Option<PathBuf>,
        /// `--boot-id` override.
        boot_id: Option<String>,
    },
    /// Print or write both unit files.
    Units {
        /// Install prefix (default `/usr/local`).
        prefix: String,
        /// Write both files here instead of printing (`None` prints).
        out_dir: Option<PathBuf>,
    },
}

/// Parsed argv: exactly one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// Command to dispatch.
    pub command: Command,
    /// Details about the work of KryProbe itself.
    pub verbose: bool,
}

pub(crate) fn usage(reason: impl Into<String>) -> ArgsError {
    ArgsError::Usage(reason.into())
}

/// `--name=value` as two words.
fn split_values(args: &[String]) -> Vec<String> {
    args.iter()
        .flat_map(|arg| match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                vec![name.to_owned(), value.to_owned()]
            }
            _ => vec![arg.clone()],
        })
        .collect()
}

/// Removes `-v` and `--verbose`; whether there was one.
fn take_verbose(args: &mut Vec<String>) -> bool {
    let before = args.len();
    args.retain(|arg| arg != "-v" && arg != "--verbose");
    args.len() < before
}

/// Parses argv (including argv[0]); `--help`/`--version` are early exits.
pub fn parse(argv: &[String]) -> Result<Args, ArgsError> {
    let mut rest = argv.get(1..).unwrap_or(&[]);
    let mut json = false;
    let mut verbose = false;
    while let Some((flag, tail)) = rest.split_first() {
        match flag.as_str() {
            "--help" | "-h" => return Err(ArgsError::Help),
            "--version" | "-V" => return Err(ArgsError::Version),
            "--json" => json = true,
            "--verbose" | "-v" => verbose = true,
            _ => break,
        }
        rest = tail;
    }
    let Some((sub, args)) = rest.split_first() else {
        return Err(usage("missing command"));
    };
    let mut args = args.to_vec();
    // One set of options for all of these.
    if matches!(sub.as_str(), "report" | "watch" | "run" | "diff") {
        if json {
            args.insert(0, "--json".to_owned());
        }
        if verbose {
            args.insert(0, "--verbose".to_owned());
        }
        return match sub.as_str() {
            "report" => crate::args_report::parse_report(&args),
            "watch" => crate::args_report::parse_watch(&args),
            "run" => crate::args_report::parse_run(&args),
            _ => crate::args_report::parse_diff(&args),
        };
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Err(ArgsError::SubHelp {
            command: sub.clone(),
        });
    }
    let mut args = split_values(&args);
    verbose |= take_verbose(&mut args);
    // `--json` before the command is refused where a command has none.
    let command = match sub.as_str() {
        "help" => {
            return Err(match args.as_slice() {
                [] => ArgsError::Help,
                [command] => ArgsError::SubHelp {
                    command: command.clone(),
                },
                _ => usage("help: want only one command"),
            });
        }
        "version" if args.is_empty() => return Err(ArgsError::Version),
        "library-counts" => parse_library_counts(&args, json)?,
        "doctor" => parse_doctor(&args, json, verbose)?,
        "backends" => parse_simple(&args, json, "backends", |json| Command::Backends { json })?,
        "inspect" => crate::args_sub::parse_inspect(&args, json)?,
        "selftest" => {
            reject_json("selftest", json)?;
            crate::args_sub::parse_selftest(&args)?
        }
        "check" => {
            reject_json("check", json)?;
            crate::args_sub::parse_check(&args)?
        }
        "caps" | "token" => {
            reject_json(sub, json)?;
            crate::args_sub::parse_caps(sub, &args)?
        }
        "boot" => {
            reject_json("boot", json)?;
            crate::args_sub::parse_boot(&args)?
        }
        other => return Err(usage(format!("unknown command '{other}'"))),
    };
    Ok(Args { command, verbose })
}

/// Refuses `--json` for a command that has no such output.
fn reject_json(sub: &str, json: bool) -> Result<(), ArgsError> {
    if json {
        return Err(usage(format!("{sub}: --json is not supported")));
    }
    Ok(())
}

/// `doctor`: bare, `--json`, `--versions` (each at most once,
/// any order); anything else is a usage error.
fn parse_doctor(args: &[String], json: bool, verbose: bool) -> Result<Command, ArgsError> {
    let mut json = json;
    let mut versions = false;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else if arg == "--versions" {
            versions = true;
        } else {
            return Err(usage(format!("doctor: unexpected '{arg}'")));
        }
    }
    Ok(Command::Doctor {
        json,
        versions,
        verbose,
    })
}

fn parse_simple(
    args: &[String],
    json: bool,
    name: &str,
    build: impl Fn(bool) -> Command,
) -> Result<Command, ArgsError> {
    let mut json = json;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else {
            return Err(usage(format!("{name}: unexpected '{arg}'")));
        }
    }
    Ok(build(json))
}

fn parse_library_counts(args: &[String], json: bool) -> Result<Command, ArgsError> {
    let usage = |text: &str| usage(format!("library-counts: {text}"));
    let mut all = false;
    let mut json = json;
    let mut duration = None;
    let mut text = None;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            // There is nothing else than the whole system.
            "--system" => {}
            "--all" => all = true,
            "--json" => json = true,
            "--duration" if duration.is_none() => {
                duration = Some(
                    words
                        .next()
                        .and_then(|text| crate::args_report::seconds(text))
                        .and_then(|seconds| u16::try_from(seconds).ok())
                        .and_then(CountSeconds::new)
                        .ok_or_else(|| usage("--duration must be from 1s to 5m"))?,
                );
            }
            "--format" if text.is_none() => {
                text = Some(match words.next().map(String::as_str) {
                    Some("json") => false,
                    Some("human" | "text") => true,
                    _ => return Err(usage("--format must be json or human")),
                });
            }
            other => return Err(usage(&format!("unexpected '{other}'"))),
        }
    }
    if json && text == Some(true) {
        return Err(usage("--json and --format human contradict each other"));
    }
    Ok(Command::LibraryCounts {
        duration: duration.ok_or_else(|| usage("--duration is required"))?,
        set: if all {
            LibrarySet::All
        } else {
            LibrarySet::Scatterlist
        },
        text: text.or(json.then_some(false)),
    })
}

/// The usage that follows an error: that of the command in `argv`, or the
/// list of commands when `argv` names none.
#[must_use]
pub fn usage_after_error(argv: &[String]) -> String {
    let command = argv.iter().skip(1).find(|word| !word.starts_with('-'));
    let Some((command, help)) =
        command.and_then(|word| subcommand_help(word).map(|help| (word, help)))
    else {
        return USAGE.to_owned();
    };
    let synopsis = help.split("\n\n").next().unwrap_or(help);
    format!("{synopsis}\n`kryprobe {command} --help` explains the options.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        std::iter::once("kryprobe")
            .chain(words.iter().copied())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn early_exits_win() {
        for (words, exit) in [
            (&["--help"][..], ArgsError::Help),
            (&["--help", "doctor"], ArgsError::Help),
            (&["help"], ArgsError::Help),
            (&["--version"], ArgsError::Version),
            (&["-V"], ArgsError::Version),
            (&["version"], ArgsError::Version),
        ] {
            assert_eq!(parse(&argv(words)), Err(exit), "{words:?}");
        }
    }

    #[test]
    fn missing_and_unknown_commands() {
        for words in [
            &[][..],
            &["frobnicate"],
            &["version", "x"],
            &["help", "a", "b"],
        ] {
            let result = parse(&argv(words));
            assert!(matches!(result, Err(ArgsError::Usage(_))), "{words:?}");
        }
    }

    #[test]
    fn help_wins_anywhere() {
        for (words, command) in [
            (&["watch", "--help"][..], "watch"),
            (&["watch", "--duration", "5", "-h"], "watch"),
            (&["run", "-o", "f", "--help"], "run"),
            (&["check", "--policy", "p", "--help"], "check"),
            (&["help", "caps"], "caps"),
            (&["frobnicate", "--help"], "frobnicate"),
        ] {
            let command = command.to_owned();
            assert_eq!(
                parse(&argv(words)),
                Err(ArgsError::SubHelp { command }),
                "{words:?}"
            );
        }
        assert_eq!(subcommand_help("frobnicate"), None);
    }

    #[test]
    fn verbose_is_for_every_command() {
        for (words, verbose) in [
            (&["doctor"][..], false),
            (&["-v", "doctor"], true),
            (&["doctor", "--verbose"], true),
            (&["caps", "status", "-v"], true),
            (&["report"], false),
            (&["--verbose", "report"], true),
            (&["report", "-v"], true),
            (&["report", "--format", "json", "-v"], true),
            (&["run", "-v", "ls"], true),
            (&["run", "ls", "-v"], false),
        ] {
            assert_eq!(
                parse(&argv(words)).expect("valid").verbose,
                verbose,
                "{words:?}"
            );
        }
    }

    #[test]
    fn json_is_refused_where_there_is_none() {
        for words in [
            &["--json", "selftest", "synthetic"][..],
            &["--json", "check", "--policy", "p.yaml"],
            &["--json", "report", "s.jsonl"],
            &["--json", "diff", "a", "b"],
        ] {
            let err = parse(&argv(words)).expect_err("must not be silent");
            assert!(
                matches!(&err, ArgsError::Usage(reason) if reason.contains("--json")),
                "{words:?} {err:?}"
            );
        }
        assert_eq!(
            parse(&argv(&["--json", "inspect", "--pid=1"]))
                .unwrap()
                .command,
            Command::Inspect { pid: 1, json: true }
        );
    }

    #[test]
    fn library_counts_has_a_required_duration() {
        let of = |words: &[&str]| parse(&argv(words)).map(|args| args.command);
        let counts = |seconds, all, text| Command::LibraryCounts {
            duration: CountSeconds::new(seconds).expect("in range"),
            set: if all {
                LibrarySet::All
            } else {
                LibrarySet::Scatterlist
            },
            text,
        };
        for (words, expected) in [
            (
                &["library-counts", "--system", "--duration", "9"][..],
                counts(9, false, None),
            ),
            (
                &[
                    "library-counts",
                    "--all",
                    "--duration=5m",
                    "--format",
                    "human",
                ],
                counts(300, true, Some(true)),
            ),
            (
                &["library-counts", "--duration", "9s", "--format", "text"],
                counts(9, false, Some(true)),
            ),
            (
                &["--json", "library-counts", "--duration", "9"],
                counts(9, false, Some(false)),
            ),
        ] {
            assert_eq!(of(words).expect("valid"), expected, "{words:?}");
        }
        for bad in [
            &["library-counts"][..],
            &["library-counts", "--duration", "0"],
            &["library-counts", "--duration", "6m"],
            &["library-counts", "--duration", "9", "x"],
            &[
                "library-counts",
                "--duration",
                "9",
                "--json",
                "--format",
                "human",
            ],
        ] {
            assert!(matches!(of(bad), Err(ArgsError::Usage(_))), "{bad:?}");
        }
    }

    #[test]
    fn simple_commands_merge_json() {
        assert_eq!(
            parse(&argv(&["doctor"])).unwrap().command,
            Command::Doctor {
                json: false,
                versions: false,
                verbose: false,
            }
        );
        assert_eq!(
            parse(&argv(&["--json", "doctor"])).unwrap().command,
            Command::Doctor {
                json: true,
                versions: false,
                verbose: false,
            }
        );
        assert_eq!(
            parse(&argv(&["backends", "--json"])).unwrap().command,
            Command::Backends { json: true }
        );
        assert!(matches!(
            parse(&argv(&["doctor", "extra"])),
            Err(ArgsError::Usage(_))
        ));
    }

    #[test]
    fn doctor_versions_flag() {
        assert_eq!(
            parse(&argv(&["doctor", "--versions"])).unwrap().command,
            Command::Doctor {
                json: false,
                versions: true,
                verbose: false,
            }
        );
        assert_eq!(
            parse(&argv(&["--json", "doctor", "--versions"]))
                .unwrap()
                .command,
            Command::Doctor {
                json: true,
                versions: true,
                verbose: false,
            }
        );
    }

    #[test]
    fn inspect_needs_pid() {
        assert_eq!(
            parse(&argv(&["inspect", "--pid", "1"])).unwrap().command,
            Command::Inspect {
                pid: 1,
                json: false
            }
        );
        for bad in [
            vec!["inspect"],
            vec!["inspect", "--pid"],
            vec!["inspect", "--pid", "nope"],
            vec!["inspect", "--pid", "1", "extra"],
        ] {
            assert!(
                matches!(parse(&argv(&bad)), Err(ArgsError::Usage(_))),
                "args {bad:?} must be a usage error"
            );
        }
    }

    #[test]
    fn selftest_grammars() {
        assert_eq!(
            parse(&argv(&["selftest", "synthetic"])).unwrap().command,
            Command::SelftestSynthetic { out: None }
        );
        assert!(matches!(
            parse(&argv(&["selftest"])),
            Err(ArgsError::Usage(_))
        ));
        assert!(matches!(
            parse(&argv(&["selftest", "bpf", "--calls", "0"])),
            Err(ArgsError::Usage(_))
        ));
        assert_eq!(
            parse(&argv(&["selftest", "bpf"])).unwrap().command,
            Command::SelftestBpf {
                calls: 200,
                out: None
            }
        );
    }

    #[test]
    fn check_needs_a_policy() {
        assert_eq!(
            parse(&argv(&["check", "--policy=p.yaml"])).unwrap().command,
            Command::Check {
                source: "kernel-crypto".to_owned(),
                duration: None,
                policy: PathBuf::from("p.yaml"),
                profile: LifecycleProfile::ApiReturns,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "check",
                "--system",
                "--duration",
                "1m",
                "--policy",
                "p.yaml",
            ]))
            .unwrap()
            .command,
            Command::Check {
                source: "kernel-crypto".to_owned(),
                duration: Some(60),
                policy: PathBuf::from("p.yaml"),
                profile: LifecycleProfile::ApiReturns,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        for bad in [
            vec!["check"],
            vec!["check", "--system"],
            vec!["check", "--system", "--policy"],
            vec!["check", "--system", "--policy", "p.yaml", "--duration", "0"],
            vec!["check", "--policy", "p.yaml", "--duration", "86401"],
            vec![
                "check", "--system", "--policy", "p.yaml", "--format", "json",
            ],
        ] {
            assert!(
                matches!(parse(&argv(&bad)), Err(ArgsError::Usage(_))),
                "args {bad:?} must be a usage error"
            );
        }
    }

    #[test]
    fn import_command_retired() {
        // ADR-0004: the `import` command is retired (kernel-only scope).
        // Any `import` argv is an unknown command (usage error, exit 2),
        // and USAGE no longer advertises it.
        for words in [
            vec!["import"],
            vec!["import", "r.json"],
            vec!["import", "a", "b"],
            vec!["--json", "import", "r.json"],
        ] {
            let err = parse(&argv(&words)).expect_err("import must not parse");
            assert!(
                matches!(&err, ArgsError::Usage(reason) if reason.contains("unknown command")),
                "args {words:?} gave {err:?}"
            );
        }
        assert!(
            !USAGE.contains("import FILE"),
            "usage must not advertise import:\n{USAGE}"
        );
    }

    #[test]
    fn commands_and_options_that_never_worked_are_unknown() {
        for words in [
            vec!["plan"],
            vec!["observe"],
            vec!["selftest", "token-smoke"],
            vec!["watch", "--system", "--token", "t"],
            vec!["report", "--system", "--token", "t"],
            vec!["boot", "capture", "--token", "t"],
        ] {
            assert!(parse(&argv(&words)).is_err(), "{words:?}");
        }
        for word in ["--token", "token-smoke", "kryprobe plan", "observe"] {
            assert!(!USAGE.contains(word), "{word}");
        }
    }

    #[test]
    fn caps_and_its_old_name() {
        let command = |words: &[&str]| parse(&argv(words)).map(|args| args.command);
        for (words, bin, receipt, force) in [
            (&["caps", "grant"][..], None, None, false),
            (&["token", "mint"], None, None, false),
            (
                &["caps", "grant", "--bin", "k", "--receipt=r", "--force"],
                Some("k"),
                Some("r"),
                true,
            ),
        ] {
            assert_eq!(
                command(words).expect("valid"),
                Command::CapsGrant {
                    bin: bin.map(PathBuf::from),
                    receipt: receipt.map(PathBuf::from),
                    force,
                }
            );
        }
        let bin = Some(PathBuf::from("k"));
        assert_eq!(
            command(&["token", "status", "--bin", "k"]).expect("valid"),
            Command::CapsStatus { bin: bin.clone() }
        );
        assert_eq!(
            command(&["caps", "revoke", "--bin", "k"]).expect("valid"),
            Command::CapsRevoke {
                bin: bin.clone(),
                force: false
            }
        );
        assert_eq!(
            command(&["caps", "revoke", "--force", "--bin", "k"]).expect("valid"),
            Command::CapsRevoke { bin, force: true }
        );
        for bad in [
            &["caps"][..],
            &["caps", "frobnicate"],
            &["caps", "grant", "--bin"],
            &["caps", "grant", "extra"],
            &["caps", "grant", "--pin", "p"],
            &["caps", "status", "--receipt", "r"],
            &["caps", "status", "--force"],
            &["--json", "caps", "status"],
        ] {
            assert!(matches!(command(bad), Err(ArgsError::Usage(_))), "{bad:?}");
        }
    }
}
