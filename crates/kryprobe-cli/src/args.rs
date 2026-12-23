// SPDX-License-Identifier: GPL-3.0-or-later
//! Hand argument parser: globals, subcommands, usage errors (exit 2).

use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;
use kryprobe_privilege::library_counts::{CountSeconds, LibrarySet};
use std::path::PathBuf;

/// Full usage text (also the `--help` output).
pub const USAGE: &str = "\
usage: kryprobe [--json] <command> [args]

commands:
  doctor [--json] [--versions]   probe matrix + backend rows (--versions: artifact versions)
  backends [--json]            backend registry + states
  inspect --pid N [--json]     snapshot one process
  selftest synthetic [--out F] deterministic scripted session
  selftest bpf [--calls N] [--out F]
                               BPF pipeline against spine_fixture
  selftest token-smoke         root token roundtrip (needs root)
  token mint [--bin PATH] [--receipt PATH] [--force]
                               root one-shot file-cap grant + receipt (setcap)
  token status [--bin PATH]     file caps + token-pin usability (never privileged)
  watch --system [--source S] [--duration N] [--token PATH] [--kcrypto-profile P] [--filter-* ...] [--group-by G] [--filter-cgroup-id ID] [--workload-metadata F]
                               continuous system-wide observe (live kcrypto)
  report --system [--duration N] [--format human|json|jsonl|workload-json] [--out F] [--source S] [--token PATH] [--kcrypto-profile P] [--expose-stack-ips] [--exclude-selftest] [--require-ready --session-out F] [--filter-* ...] [--group-by G] [--filter-cgroup-id ID] [--workload-metadata F]
                               bounded system-wide capture + render (live kcrypto)
  report --system --interval N [--duration N] [--format human|jsonl] [--out F] [--token PATH]
                               long capture that reports every N seconds
  library-counts --system --duration N [--all] [--format json|text]
                               separate count-only kernel-library entries (1..300s)
  report FILE                  validate + render a JSONL stream or workload report
  report --compare-rng-reference FILE
                               compare saved counts with one historical field reference
  check --system --policy F [--duration N] [--source S] [--token PATH] [--kcrypto-profile P] [--filter-cgroup-id ID] [--workload-metadata F]
                               system-wide policy check (exit 10 on violation)
  boot capture|finalize|persist|units [...]
                               opt-in boot capture legs (see `boot --help`)
  plan|observe|run ...         unsupported in thin spine (exit 4)

globals:
  --help                       print this usage (exit 0)
  --version                    print version (exit 0)
  --json                       JSON output (commands that support it)

exit codes: 0 clean/ok; 1 internal failure; 2 usage/invalid input;
  3 inconclusive/PARTIAL; 4 environment-unusable; 5 same-boot retry
  refusal (boot capture); 10 policy violation.

`<command> --help` prints per-command help with examples (exit 0).
";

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
        /// Print a table instead of the JSON document.
        text: bool,
    },
    /// Probe matrix + backend rows.
    Doctor {
        /// Render JSON instead of human tables.
        json: bool,
        /// Artifact versions (binary + BPF objects) instead of probes.
        versions: bool,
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
    /// Root token roundtrip.
    SelftestToken,
    /// Root one-shot file-cap grant (`token mint`): `--bin` target
    /// (default: current exe), `--receipt` copy, `--force` overwrite
    /// plus foreign-binary override.
    TokenMint {
        /// Binary to grant caps on (`None` selects the current exe).
        bin: Option<PathBuf>,
        /// Receipt copy destination (`None` prints stdout only).
        receipt: Option<PathBuf>,
        /// Overwrite an existing receipt; also allows a target that
        /// is not the running kryprobe binary.
        force: bool,
    },
    /// File caps + token-pin usability (`token status`, unprivileged).
    TokenStatus {
        /// Binary to inspect (`None` selects the current exe).
        bin: Option<PathBuf>,
    },
    /// Continuous system-wide observe (`--system` select-all; live
    /// kcrypto capture). `duration` is an optional window in seconds;
    /// `None` observes until interrupted.
    Watch {
        /// Accepted `--source` spelling (only `kernel-crypto` in v0.1).
        source: String,
        /// Optional capture window in seconds.
        duration: Option<u64>,
        /// Explicit BPF token path (overrides env + default pin).
        token: Option<PathBuf>,
        /// Capture profile (`api-returns` default, `request-lifecycle`).
        profile: LifecycleProfile,
        /// Post-ingestion submitter filter (all-`None` disables).
        filter: FilterArgs,
        /// Workload row grouping (`None` keeps the historical tables).
        group_by: kryprobe_report::workload::GroupBy,
        /// Exact cgroup-id view (`None` shows the whole population).
        filter_cgroup_id: Option<u64>,
        /// Optional workload metadata file feeding the helper.
        workload_metadata: Option<PathBuf>,
    },
    /// Validate + render a stream.
    Report {
        /// Stream file to validate and render.
        file: PathBuf,
    },
    /// Offline comparison of validated saved returns with one historical count shape.
    RngReference {
        /// Original API-return session, never changed.
        file: PathBuf,
    },
    /// Bounded system-wide capture + render (live kcrypto capture).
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
        /// Explicit BPF token path (overrides env + default pin).
        token: Option<PathBuf>,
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
    /// Live capture that reports every `interval` seconds (ADR-0017).
    ReportIntervals {
        /// Length of one interval in seconds.
        interval: u64,
        /// Capture window in seconds; `None` runs until it is stopped.
        duration: Option<u64>,
        /// JSON lines instead of text.
        jsonl: bool,
        /// File to append to (JSON lines only), or stdout when `None`.
        out: Option<PathBuf>,
        /// Explicit BPF token path (overrides env + default pin).
        token: Option<PathBuf>,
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
        /// Explicit BPF token path (overrides env + default pin).
        token: Option<PathBuf>,
        /// Capture profile (`api-returns` default, `request-lifecycle`).
        profile: LifecycleProfile,
        /// Exact cgroup-id scope (`None` checks the whole population).
        filter_cgroup_id: Option<u64>,
        /// Optional workload metadata file feeding the helper
        /// (needs `--filter-cgroup-id`: system-wide checks take no
        /// metadata).
        workload_metadata: Option<PathBuf>,
    },
    /// Thin-spine stub (`plan`/`observe`/`run`).
    Stub {
        /// Stub subcommand name (echoed in the refusal).
        name: String,
    },
    /// Opt-in boot capture legs (v0.5.0).
    Boot {
        /// Which boot leg to run.
        action: BootAction,
    },
}

/// One `boot` leg with its parsed inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootAction {
    /// Gated boot capture into the rundir (the unit's `ExecStart`).
    Capture {
        /// Capture window in seconds (`None` takes the boot default).
        duration: Option<u64>,
        /// Explicit BPF token path (overrides env + default pin).
        token: Option<PathBuf>,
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
}

pub(crate) fn usage(reason: impl Into<String>) -> ArgsError {
    ArgsError::Usage(reason.into())
}

/// Parses argv (including argv[0]); `--help`/`--version` are early exits.
pub fn parse(argv: &[String]) -> Result<Args, ArgsError> {
    let mut rest = argv.get(1..).unwrap_or(&[]);
    let mut json = false;
    while let Some((flag, tail)) = rest.split_first() {
        match flag.as_str() {
            "--help" => return Err(ArgsError::Help),
            "--version" => return Err(ArgsError::Version),
            "--json" => {
                json = true;
                rest = tail;
            }
            _ => break,
        }
    }
    let Some((sub, args)) = rest.split_first() else {
        return Err(usage("missing subcommand"));
    };
    // P6 discovery path: `<command> --help` wins anywhere in the tail
    // (early exit, no capture, exit 0) — uniformly, one site, so no
    // subcommand grammar can strand it as "unexpected".
    if args.iter().any(|arg| arg == "--help") {
        return Err(ArgsError::SubHelp {
            command: sub.clone(),
        });
    }
    // Global `--json` is threaded through only where a command speaks
    // it; anywhere else it is a usage error (exit 2), never silently
    // discarded.
    let command = match sub.as_str() {
        "library-counts" => parse_library_counts(args, json)?,
        "doctor" => parse_doctor(args, json)?,
        "backends" => parse_simple(args, json, "backends", |json| Command::Backends { json })?,
        "inspect" => crate::args_sub::parse_inspect(args, json)?,
        "selftest" => {
            reject_json("selftest", json)?;
            crate::args_sub::parse_selftest(args)?
        }
        "report" => {
            reject_json("report", json)?;
            crate::args_sub::parse_report(args)?
        }
        "watch" => {
            reject_json("watch", json)?;
            crate::args_sub::parse_watch(args)?
        }
        "check" => {
            reject_json("check", json)?;
            crate::args_sub::parse_check(args)?
        }
        "token" => {
            reject_json("token", json)?;
            crate::args_sub::parse_token(args)?
        }
        "boot" => {
            reject_json("boot", json)?;
            crate::args_sub::parse_boot(args)?
        }
        "plan" | "observe" | "run" => {
            reject_json(sub, json)?;
            Command::Stub { name: sub.clone() }
        }
        other => return Err(usage(format!("unknown subcommand '{other}'"))),
    };
    Ok(Args { command })
}

/// `doctor`/`backends`: bare or `--json`, nothing else.
/// Reject global `--json` for subcommands that do not speak it
/// (1A-L6: one guard helper, not seven inline copies).
fn reject_json(sub: &str, json: bool) -> Result<(), ArgsError> {
    if json {
        return Err(usage(format!("{sub}: --json is not supported")));
    }
    Ok(())
}

/// `doctor`: bare, `--json`, `--versions` (each at most once,
/// any order); anything else is a usage error.
fn parse_doctor(args: &[String], json: bool) -> Result<Command, ArgsError> {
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
    Ok(Command::Doctor { json, versions })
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
    let mut system = false;
    let mut all = false;
    let mut duration = None;
    let mut text = None;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--system" if !system => system = true,
            "--all" if !all => all = true,
            "--duration" if duration.is_none() => {
                duration = Some(
                    words
                        .next()
                        .and_then(|s| s.parse::<u16>().ok())
                        .and_then(CountSeconds::new)
                        .ok_or_else(|| usage("duration must be 1..=300 seconds"))?,
                );
            }
            "--format" if text.is_none() => {
                text = Some(match words.next().map(String::as_str) {
                    Some("json") => false,
                    Some("text") => true,
                    _ => return Err(usage("format must be json or text")),
                });
            }
            _ => {
                return Err(usage(
                    "expected --system --duration N [--all] [--format json|text]",
                ));
            }
        }
    }
    if !system {
        return Err(usage("explicit --system required"));
    }
    if json && text == Some(true) {
        return Err(usage("--json and --format text contradict each other"));
    }
    Ok(Command::LibraryCounts {
        duration: duration.ok_or_else(|| usage("explicit --duration required"))?,
        set: if all {
            LibrarySet::All
        } else {
            LibrarySet::Scatterlist
        },
        text: text.unwrap_or(false),
    })
}

/// Per-command help (`<command> --help`, exit 0). `None` for unknown
/// names (the caller then reports unknown-subcommand, exit 2).
#[must_use]
pub fn subcommand_help(command: &str) -> Option<&'static str> {
    match command {
        "library-counts" => Some(
            "usage: kryprobe library-counts --system --duration N [--all] [--format json|text]

Count observed entries to kernel crypto library functions, which callers such
as WireGuard use without the Crypto API. The entries are not API returns,
packets or callers, and rows overlap: never add them.

  --system       count for the whole system (required)
  --duration N   1..300 seconds (required)
  --all          count every function KryProbe knows (ChaCha20-Poly1305,
                 Curve25519, BLAKE2s, MD5, SHA-1, SHA-2, HMAC, ARC4, DES, AES
                 key setup); without it only the two ChaCha20-Poly1305
                 scatterlist functions
  --format F     json (default) or text

A function is named with the reason when it was not counted. Exit 3 when
something could not be counted, 4 when nothing could.
",
        ),
        "doctor" => Some(DOCTOR_HELP),
        "backends" => Some(BACKENDS_HELP),
        "inspect" => Some(INSPECT_HELP),
        "selftest" => Some(SELFTEST_HELP),
        "token" => Some(TOKEN_HELP),
        "watch" => Some(WATCH_HELP),
        "report" => Some(REPORT_HELP),
        "check" => Some(CHECK_HELP),
        "boot" => Some(BOOT_HELP),
        "plan" | "observe" | "run" => Some(STUB_HELP),
        _ => None,
    }
}

const DOCTOR_HELP: &str = "\
usage: kryprobe doctor [--json] [--versions]

Probe matrix + backend rows (--versions: artifact versions instead).

exits: 0 ready (or versions shown); 1 internal failure; 2 usage/invalid input;
  3 degraded.
";

const BACKENDS_HELP: &str = "\
usage: kryprobe backends [--json]

Backend registry + states.

exits: 0 ok; 1 internal failure; 2 usage/invalid input.
";

const INSPECT_HELP: &str = "\
usage: kryprobe inspect --pid N [--json]

Snapshot one process (--pid exactly once).

exits: 0 ok; 1 internal failure or no such process; 2 usage/invalid
  input; 4 denied (another user's process needs privilege).
";

const SELFTEST_HELP: &str = "\
usage: kryprobe selftest synthetic [--out F]
       kryprobe selftest bpf [--calls N] [--out F]
       kryprobe selftest token-smoke      (needs root)

Deterministic scripted session (synthetic), BPF pipeline against
spine_fixture (bpf, default 200 calls), or root token roundtrip.

exits: 0 ok; 1 internal failure; 2 usage/invalid input;
  3 partial (bpf lane); 4 unavailable (bpf and token-smoke lanes).
";

const TOKEN_HELP: &str = "\
usage: kryprobe token mint [--bin PATH] [--receipt PATH] [--force]
       kryprobe token status [--bin PATH]

Root one-shot file-cap grant + receipt (mint), or file caps +
token-pin usability, never privileged (status).

setup:
  install:    sudo packaging/install.sh   # mint is a step inside
  privilege:  kryprobe token status       # verify effective caps

exits: 0 ok; 1 internal failure; 2 usage/invalid input;
  3 status unavailable; 4 environment-unusable.
";

const WATCH_HELP: &str = "\
usage: kryprobe watch --system [--source kernel-crypto] [--duration N] [--token PATH] [--kcrypto-profile P] [--filter-pid N] [--filter-uid N] [--filter-comm S] [--group-by none|cgroup|container] [--filter-cgroup-id ID] [--workload-metadata FILE]

System-wide observe (live kcrypto capture) until stopped. Prints
aggregated human tables once, when the capture ends. --system is required (system scope only).

flags:
  --system               select-all scope (required)
  --source S             only 'kernel-crypto' in v0.1
  --duration N           capture window in seconds (1..=86400; default: until stdin closes)
  --token PATH           explicit token pin (unqualified; fails closed)
  --kcrypto-profile P    api-returns (default) | request-lifecycle
  --filter-pid N         WHO display filter: only rows with submitter TGID N (post-ingestion)
  --filter-uid N         WHO display filter: only rows with submitter uid N (post-ingestion)
  --filter-comm S        WHO display filter: only rows with submitter comm S (post-ingestion)
  --group-by G           workload grouping: none (default, historical tables) | cgroup | container
  --filter-cgroup-id ID  exact cgroup-id view (selectors are views, never confinement)
  --workload-metadata F  optional metadata file feeding the unprivileged helper

filters (--filter-*): WHO display filters — they constrain the
submitter identity AFTER capture ingestion, per request (capture
is unfiltered, views filter). WHO rows failing a constraint hide
(FILTERED OUT); rows the filter cannot evaluate stay visible and
count UNKNOWN (lifecycle rows always: frozen edges carry no task
identity). Aggregate rows and TOTAL stay system-wide under any
filter — a filtered and an unfiltered capture of the same fixture
render identical aggregate totals. Tallies ride the FILTER line
plus coverage counters (filter_admitted/filter_filtered/
filter_unknown); an admitted completion follows its request.

workload views (--group-by, --filter-cgroup-id): render the common
typed workload report instead of the historical tables. Any workload
flag selects workload mode (api-returns profile only). Selectors are
post-ingestion views over the captured population: they partition
rows into matched/nonmatched/unknown_match, never delete evidence.
Context is observed execution (event-time cgroup, thread-group, and
lifetime discriminator) — it does not establish workload origin.
Coverage carries four independent dimensions: capture, attribution,
metadata, correlation.

capture profiles (--kcrypto-profile):
  api-returns        per-API return tallies + caller contexts (default;
                     needs BTF, bpf(), ringbuf; release never gates)
  request-lifecycle  per-request submit/terminal lifecycles (needs
                     kernel 7.0+ fsession attach, type 58; pre-7.0
                     kernels refuse it typed, never a silent no-op)

setup:
  install:    sudo packaging/install.sh
              (install -> token mint -> token status + doctor verify;
              re-mint after every binary swap)
  privilege:  kryprobe token status   # file caps + usability, unprivileged
              kryprobe doctor         # probe matrix must pass first

streams: progress + telemetry go to stderr (human-only, unstable —
  never script on them); the final tables go to stdout. Startup is
  capability-based: after install + token mint the file-cap binary
  captures as its owner, no sudo.

examples:
  kryprobe watch --system --duration 30
  kryprobe watch --system --duration 30 --kcrypto-profile request-lifecycle
  kryprobe watch --system --duration 30 --group-by cgroup
  kryprobe watch --system --duration 30 --group-by container --workload-metadata meta.json
  kryprobe watch --system --kcrypto-profile frobnicate
      # exit 2: unsupported profile (names api-returns|request-lifecycle)

exits: 0 complete coverage; 1 internal failure; 2 usage/invalid
  input; 3 PARTIAL (coverage gaps or SIGINT-cut window - tables are
  the preserved evidence); 4 environment-unusable.
";

const REPORT_HELP: &str = "\
usage: kryprobe report FILE
       kryprobe report --compare-rng-reference FILE
       kryprobe report --system --interval N [--duration N] [--format human|jsonl] [--out F] [--token PATH]
       kryprobe report --system [--duration N] [--format human|json|jsonl|workload-json] [--out F] [--source kernel-crypto] [--token PATH] [--kcrypto-profile P] [--expose-stack-ips] [--exclude-selftest] [--require-ready --session-out FILE] [--filter-pid N] [--filter-uid N] [--filter-comm S] [--group-by none|cgroup|container] [--filter-cgroup-id ID] [--workload-metadata FILE]

Validate + render a stream or stored workload report (FILE), or
bounded system-wide capture + render (live mode needs --system;
default window 60s).

--interval N reports every N seconds (1..=86400) and runs until --duration is
over or it is stopped (Ctrl-C, SIGTERM). Each call is in exactly one interval,
and each interval says whether something is missing. JSON lines are appended to
--out; renaming the file (log rotation) starts a new one.

Offline --compare-rng-reference: compare measured return counts with the documented
RHEL 10.3 field reference. JSON only; no inferred reseeds or random-byte estimate.
Returns 3 when the session is incomplete.

flags (live mode):
  --system               select-all scope (required for live capture)
  --duration N           capture window in seconds (1..=86400)
  --format F             human (default) | json | jsonl | workload-json
  --out F                output file (default: stdout)
  --source S             only 'kernel-crypto' in v0.1
  --token PATH           explicit token pin (unqualified; fails closed)
  --kcrypto-profile P    api-returns (default) | request-lifecycle
  --expose-stack-ips    include numeric stack IPs (sensitive; requires --format json, api-returns)
  --exclude-selftest    hide proven-selftest rows (requires the gate; raw kept, totals rendered; human/json only)
  --require-ready       run the counted-canary readiness gate first (needs --session-out)
  --session-out F       persist the raw API-return session (v1 digest / v2 final; pre-filter)
  --filter-pid N         WHO display filter: only rows with submitter TGID N (post-ingestion)
  --filter-uid N         WHO display filter: only rows with submitter uid N (post-ingestion)
  --filter-comm S        WHO display filter: only rows with submitter comm S (post-ingestion)
  --group-by G           workload grouping: none (default, historical render) | cgroup | container
  --filter-cgroup-id ID  exact cgroup-id view (selectors are views, never confinement)
  --workload-metadata F  optional metadata file feeding the unprivileged helper

filters (--filter-*): WHO display filters — they constrain the
submitter identity AFTER capture ingestion, per request (capture
is unfiltered, views filter). WHO rows failing a constraint hide
(FILTERED OUT); rows the filter cannot evaluate stay visible and
count UNKNOWN (lifecycle rows always: frozen edges carry no task
identity). Aggregate rows and TOTAL stay system-wide under any
filter — a filtered and an unfiltered capture of the same fixture
render identical aggregate totals. Tallies ride the FILTER line,
coverage counters, and the session envelope; an admitted completion
follows its request.

selftest (--exclude-selftest): hides WHO rows with proven canary
provenance (gated session, capture tgid, fully pre-live key) from
the live human/JSON render. Requires the readiness gate
(--require-ready --session-out FILE) — without a gated session
nothing is proven, so the pairing refuses loudly. Raw rows are
preserved (stored evidence keeps everything), excluded totals
render with the raw = visible + excluded identity, and uncertain
rows — including a same-algorithm user workload — stay visible.
Kernel-selftest traffic has no proven mark yet and stays
visible. Human/json only (jsonl stays raw; workload reports
split pre-live already).

readiness gate (--require-ready --session-out FILE): the
measurement window opens only after the counted canary declares
live (32/32). Ordinary capture stays ungated; the gate is
opt-in per invocation and never falls back silently. Supported
with api-returns human, json, and workload views only (the
request-lifecycle profile and legacy jsonl refuse the pairing).
The canonical raw session/v1 persists to --session-out before
any render filtering, independently of --out (the two files must
differ); the rendered report and the raw session share the
session id. A decided refusal prints its typed reason, exits 4,
withholds live_since, and omits the normal report (retained
refusal evidence persists when available); gate-time or
post-live SIGINT and terminal reconcile failure stay partial at
exit 3. Gated human/JSON aggregates are all-session (pre-live
included); measured claims exclude pre-live traffic — see the
raw session's measured rows.

workload views (--group-by, --filter-cgroup-id, --format
workload-json): render the common typed workload report instead of
the historical formats. Any workload flag selects workload mode
(api-returns profile only; json/jsonl refuse workload flags).
Selectors are post-ingestion views over the captured population:
they partition rows into matched/nonmatched/unknown_match, never
delete evidence. Context is observed execution (event-time cgroup,
thread-group, and lifetime discriminator) — it does not establish
workload origin. Coverage carries four independent dimensions:
capture, attribution, metadata, correlation. `report FILE`
replays stored `workload-report-v2` bytes identically with no host
queries (replay works after workloads disappear); legacy v1 reports
render their stored partition plus limitations.

privacy: live JSON api-returns who frames use ip:null by default.
The explicit --expose-stack-ips option keeps numeric IPs for local
diagnosis. Human, JSONL and workload reports carry no stack IPs.
Historical JSON files remain unchanged and may contain raw IPs.
`report FILE` continues to accept JSONL and workload reports.

capture profiles (--kcrypto-profile):
  api-returns        per-API return tallies + caller contexts (default;
                     needs BTF, bpf(), ringbuf; release never gates)
  request-lifecycle  per-request submit/terminal lifecycles (needs
                     kernel 7.0+ fsession attach, type 58; pre-7.0
                     kernels refuse it typed, never a silent no-op)

setup:
  install:    sudo packaging/install.sh
              (install -> token mint -> token status + doctor verify;
              re-mint after every binary swap)
  privilege:  kryprobe token status   # file caps + usability, unprivileged
              kryprobe doctor         # probe matrix must pass first

streams: progress + telemetry go to stderr (human-only, unstable —
  never script on them); the final tables (or --format bytes) go to
  stdout (or --out). Startup is capability-based: after install +
  token mint the file-cap binary captures as its owner, no sudo.

examples:
  kryprobe report session.jsonl
  kryprobe report stored-workload.json
  kryprobe report --system --duration 10 --format json
  kryprobe report --system --duration 10 --format json --expose-stack-ips
  kryprobe report --system --duration 10 --format workload-json --out stored-workload.json
  kryprobe report --system --duration 10 --group-by cgroup --filter-cgroup-id 123
  kryprobe report --system --duration 10 --format json --kcrypto-profile frobnicate
      # exit 2: unsupported profile (names api-returns|request-lifecycle)

exits: 0 verdict clean/complete; 1 internal failure; 2 usage/invalid
  input; 3 PARTIAL/inconclusive (coverage gaps - the report names
  them); 4 environment-unusable.
";

const CHECK_HELP: &str = "\
usage: kryprobe check --system --policy F [--duration N] [--source kernel-crypto] [--token PATH] [--kcrypto-profile P] [--filter-cgroup-id ID] [--workload-metadata FILE]

System-wide policy check: live kcrypto capture evaluated against
the policy (--policy required: v0.1 has no default policy). The
policy reads, parses, and preflights BEFORE capture: `executed`
stages refuse (exit 2, completion unobserved in 0.3) without
attaching anything.

flags:
  --system               select-all scope (required)
  --policy F             policy file (required)
  --duration N           capture window in seconds (1..=86400)
  --source S             only 'kernel-crypto' in v0.1
  --token PATH           explicit token pin (unqualified; fails closed)
  --kcrypto-profile P    api-returns (default) | request-lifecycle
  --filter-cgroup-id ID  cgroup-scoped check: exact cgroup-id scope (selectors are views, never confinement)
  --workload-metadata F  optional metadata file feeding the unprivileged helper (scoped checks only)

workload scopes (--filter-cgroup-id): evaluate the policy over the
common typed workload report restricted to one exact cgroup view
(api-returns profile only). Selectors are post-ingestion views over
the captured population: definitely matching violations exit 10
(even with unrelated gaps), unknown scope or capture gaps void a
clean verdict (exit 3). Context is observed execution (event-time
cgroup, thread-group, and lifetime discriminator) — it does not
establish workload origin. Coverage carries four independent
dimensions: capture, attribution, metadata, correlation.

capture profiles (--kcrypto-profile):
  api-returns        per-API return tallies + caller contexts (default;
                     needs BTF, bpf(), ringbuf; release never gates)
  request-lifecycle  per-request submit/terminal lifecycles (needs
                     kernel 7.0+ fsession attach, type 58; pre-7.0
                     kernels refuse it typed, never a silent no-op)

setup:
  install:    sudo packaging/install.sh
              (install -> token mint -> token status + doctor verify;
              re-mint after every binary swap)
  privilege:  kryprobe token status   # file caps + usability, unprivileged
              kryprobe doctor         # probe matrix must pass first

streams: progress + verdict detail go to stderr (human-only,
  unstable — never script on them); the verdict line goes to
  stdout. Startup is capability-based: after install + token mint
  the file-cap binary captures as its owner, no sudo.

examples:
  kryprobe check --system --policy policy/kcrypto-baseline.yaml --duration 30
  kryprobe check --system --policy policy/kcrypto-baseline.yaml --filter-cgroup-id 123 --duration 30
  kryprobe check --system --policy policy/kcrypto-baseline.yaml --kcrypto-profile frobnicate
      # exit 2: unsupported profile (names api-returns|request-lifecycle)

exits: 10 policy violation; 3 inconclusive (none seen, but a live check
  cannot prove there was none, so it never returns 0); 1 internal
  failure; 2 usage/invalid input; 4 environment-unusable.
";

const STUB_HELP: &str = "\
plan|observe|run are unsupported in the thin spine (exit 4).
";

const BOOT_HELP: &str = "\
usage: kryprobe boot capture [--duration N] [--token PATH] [--run-root DIR] [--store-root DIR] [--boot-id ID]
       kryprobe boot finalize [--run-root DIR] [--store-root DIR] [--boot-id ID]
       kryprobe boot persist [--run-root DIR] [--store-root DIR] [--boot-id ID]
       kryprobe boot units [--prefix P] [--out-dir DIR]

Opt-in boot capture legs (v0.5.0): the gated 32-row ahash canary
capture runs before cryptsetup under Type=notify, then persists its
evidence after writable local storage is available.

legs:
  capture    gated capture into /run/kryprobe/boot/<boot-id>/ (session
             + human/JSON/JSONL renders + timing); notifies READY at
             live_since or a terminal readiness failure, then keeps
             capturing the window (boot never waits for it)
  finalize   unit failure handler (ExecStopPost): persists the systemd
             service result, synthesizes the boot failure receipt when
             the capture left none; always exits 0 (boot continues)
  persist    copies the rundir into /var/lib/kryprobe/boot/<boot-id>/
             and writes SHA256SUMS over the stored bytes
  units      prints both unit files (or writes them with --out-dir);
             the checked-in files are goldens of this output

flags:
  --duration N       capture window in seconds (1..=86400; default 30)
  --token PATH       explicit token pin (unqualified; fails closed)
  --run-root DIR     active root (default /run/kryprobe/boot)
  --store-root DIR   persistent root (default /var/lib/kryprobe/boot)
  --boot-id ID       boot id (default: /proc/sys/kernel/random/boot_id)
  --prefix P         absolute install prefix for unit paths: the installed
                     native package uses /usr/lib/kryprobe; a default tar
                     install uses /usr/local. Specify for mixed/custom layouts.
  --out-dir DIR      write both unit files here (must exist)

Each flag beats its KRYPROBE_BOOT_RUN_ROOT / KRYPROBE_BOOT_STORE_ROOT
/ KRYPROBE_BOOT_ID env override. Every failure path leaves an
explicit receipt — there are no silent skips (see
docs/kcrypto-boot-capture.md).

examples:
  kryprobe boot capture --duration 30
  kryprobe boot finalize
  kryprobe boot persist
  kryprobe boot units --prefix /usr/local --out-dir /etc/systemd/system

exits: 0 ok (finalize always); 1 internal failure or unwritable
  evidence (capture) / persistence failure (persist); 2
  usage/invalid input; 3 partial/interrupted (capture); 4 decided
  refusal or unusable lane (capture); 5 same-boot retry refusal
  (capture — the rundir holds a prior invocation; clear it first).
";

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
        assert_eq!(parse(&argv(&["--help"])), Err(ArgsError::Help));
        assert_eq!(parse(&argv(&["--help", "doctor"])), Err(ArgsError::Help));
        assert_eq!(parse(&argv(&["--version"])), Err(ArgsError::Version));
    }

    #[test]
    fn missing_and_unknown_subcommands() {
        assert!(matches!(parse(&argv(&[])), Err(ArgsError::Usage(_))));
        assert!(matches!(
            parse(&argv(&["frobnicate"])),
            Err(ArgsError::Usage(_))
        ));
    }

    #[test]
    fn simple_commands_merge_json() {
        assert_eq!(
            parse(&argv(&["doctor"])).unwrap().command,
            Command::Doctor {
                json: false,
                versions: false
            }
        );
        assert_eq!(
            parse(&argv(&["--json", "doctor"])).unwrap().command,
            Command::Doctor {
                json: true,
                versions: false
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
                versions: true
            }
        );
        assert_eq!(
            parse(&argv(&["--json", "doctor", "--versions"]))
                .unwrap()
                .command,
            Command::Doctor {
                json: true,
                versions: true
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
        assert_eq!(
            parse(&argv(&["selftest", "token-smoke"])).unwrap().command,
            Command::SelftestToken
        );
        assert!(matches!(
            parse(&argv(&["selftest", "token-smoke", "extra"])),
            Err(ArgsError::Usage(_))
        ));
    }

    #[test]
    fn report_wants_exactly_one_file() {
        assert!(matches!(
            parse(&argv(&["report", "s.jsonl"])).unwrap().command,
            Command::Report { .. }
        ));
        for bad in [vec!["report"], vec!["report", "a", "b"]] {
            assert!(
                matches!(parse(&argv(&bad)), Err(ArgsError::Usage(_))),
                "args {bad:?} must be a usage error"
            );
        }
    }

    #[test]
    fn watch_needs_system_scope() {
        // `--system` select-all is the only v0.1 scope: bare `watch`
        // and flag soup without it are usage errors.
        assert_eq!(
            parse(&argv(&["watch", "--system"])).unwrap().command,
            Command::Watch {
                source: "kernel-crypto".to_owned(),
                duration: None,
                token: None,
                profile: LifecycleProfile::ApiReturns,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&["watch", "--system", "--duration", "60"]))
                .unwrap()
                .command,
            Command::Watch {
                source: "kernel-crypto".to_owned(),
                duration: Some(60),
                token: None,
                profile: LifecycleProfile::ApiReturns,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&["watch", "--source", "kernel-crypto", "--system"]))
                .unwrap()
                .command,
            Command::Watch {
                source: "kernel-crypto".to_owned(),
                duration: None,
                token: None,
                profile: LifecycleProfile::ApiReturns,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        for bad in [
            vec!["watch"],
            vec!["watch", "--duration", "60"],
            vec!["watch", "--system", "--duration"],
            vec!["watch", "--system", "--duration", "0"],
            vec!["watch", "--system", "--duration", "nope"],
            vec!["watch", "--system", "--source", "openssl"],
            vec!["watch", "--system", "extra"],
        ] {
            assert!(
                matches!(parse(&argv(&bad)), Err(ArgsError::Usage(_))),
                "args {bad:?} must be a usage error"
            );
        }
    }

    #[test]
    fn parse_duration_enforces_cli_bounds_for_all_live_commands() {
        for command in ["watch", "report", "check"] {
            for duration in ["0", "86401", "18446744073709551615"] {
                let mut args = vec![command, "--system", "--duration", duration];
                if command == "check" {
                    args.extend(["--policy", "policy.yaml"]);
                }
                assert!(
                    matches!(parse(&argv(&args)), Err(ArgsError::Usage(_))),
                    "{command} must reject duration {duration} as invalid input"
                );
            }

            for (duration, expected) in [("1", 1), ("86400", 86400)] {
                let mut args = vec![command, "--system", "--duration", duration];
                if command == "check" {
                    args.extend(["--policy", "policy.yaml"]);
                }
                let parsed = parse(&argv(&args)).expect("boundary duration must be valid");
                let parsed_duration = match parsed.command {
                    Command::Watch { duration, .. }
                    | Command::ReportLive { duration, .. }
                    | Command::Check { duration, .. } => duration,
                    other => panic!("unexpected parsed command: {other:?}"),
                };
                assert_eq!(parsed_duration, Some(expected), "{command}");
            }
        }
    }

    #[test]
    fn interval_report_takes_its_own_options_only() {
        let base = ["report", "--system", "--interval", "60"];
        let with = |extra: &[&str]| {
            let args: Vec<_> = base.iter().chain(extra).copied().collect();
            parse(&argv(&args)).map(|parsed| parsed.command)
        };
        assert_eq!(
            with(&[
                "--format",
                "jsonl",
                "--out",
                "f",
                "--duration",
                "300",
                "--token",
                "t"
            ])
            .expect("valid"),
            Command::ReportIntervals {
                interval: 60,
                duration: Some(300),
                jsonl: true,
                out: Some(PathBuf::from("f")),
                token: Some(PathBuf::from("t")),
            }
        );
        assert!(matches!(
            with(&[]).expect("valid"),
            Command::ReportIntervals {
                duration: None,
                jsonl: false,
                out: None,
                ..
            }
        ));
        for refused in [
            &["--out", "f"][..],
            &["--format", "json"],
            &["--format", "workload-json"],
            &["--group-by", "cgroup"],
            &["--filter-cgroup-id", "7"],
            &["--workload-metadata", "f"],
            &["--filter-pid", "1"],
            &["--filter-comm", "curl"],
            &["--expose-stack-ips"],
            &["--exclude-selftest"],
            &["--require-ready"],
            &["--session-out", "f"],
            &["--kcrypto-profile", "request-lifecycle"],
            &["--interval", "5"],
        ] {
            assert!(
                matches!(with(refused), Err(ArgsError::Usage(_))),
                "{refused:?}"
            );
        }
        for seconds in ["0", "86401", "-1", "1.5", "", "60s"] {
            let args = ["report", "--system", "--interval", seconds];
            assert!(parse(&argv(&args)).is_err(), "{seconds:?}");
        }
        assert!(parse(&argv(&["report", "--interval", "60"])).is_err());
    }

    #[test]
    fn stack_ip_opt_in_is_accepted_only_for_live_report() {
        let parsed = parse(&argv(&[
            "report",
            "--system",
            "--format",
            "json",
            "--expose-stack-ips",
        ]))
        .expect("live JSON report opt-in parses");
        assert!(matches!(
            parsed.command,
            Command::ReportLive {
                expose_stack_ips: true,
                ..
            }
        ));
        assert!(parse(&argv(&["report", "--system", "--expose-stack-ips"])).is_err());
        assert!(
            parse(&argv(&[
                "report",
                "--system",
                "--format",
                "jsonl",
                "--expose-stack-ips"
            ]))
            .is_err()
        );
        assert!(
            parse(&argv(&[
                "report",
                "--system",
                "--format",
                "workload-json",
                "--expose-stack-ips"
            ]))
            .is_err()
        );
        assert!(
            parse(&argv(&[
                "report",
                "--system",
                "--format",
                "json",
                "--kcrypto-profile",
                "request-lifecycle",
                "--expose-stack-ips"
            ]))
            .is_err()
        );
        assert!(parse(&argv(&["watch", "--system", "--expose-stack-ips"])).is_err());
        assert!(parse(&argv(&["report", "stored.jsonl", "--expose-stack-ips"])).is_err());
        assert!(
            parse(&argv(&[
                "check",
                "--system",
                "--policy",
                "p.yaml",
                "--expose-stack-ips"
            ]))
            .is_err()
        );
    }

    #[test]
    fn report_exclude_selftest_grammar() {
        // P2D: the flag parses on the historical live views (human +
        // json), and its help line names the scope. P2W: it
        // additionally requires the gate — without a gated session
        // nothing is proven, so the bare pairing refuses loudly.
        for format in ["human", "json"] {
            let parsed = parse(&argv(&[
                "report",
                "--system",
                "--format",
                format,
                "--require-ready",
                "--session-out",
                "raw.json",
                "--exclude-selftest",
            ]))
            .expect("flag parses with the gate");
            assert!(matches!(
                parsed.command,
                Command::ReportLive {
                    exclude_selftest: true,
                    require_ready: true,
                    ..
                }
            ));
            assert!(
                parse(&argv(&[
                    "report",
                    "--system",
                    "--format",
                    format,
                    "--exclude-selftest"
                ]))
                .is_err(),
                "{format} without the gate refuses"
            );
        }
        assert!(
            subcommand_help("report")
                .expect("report help")
                .contains("--exclude-selftest")
        );
        // jsonl is a raw evidence export: filtering would destroy
        // evidence, so the pairing refuses loudly (with or without
        // the gate — the gate itself refuses jsonl too).
        for gate in [vec![], vec!["--require-ready", "--session-out", "raw.json"]] {
            let mut words = vec![
                "report",
                "--system",
                "--format",
                "jsonl",
                "--exclude-selftest",
            ];
            words.extend(gate);
            assert!(parse(&argv(&words)).is_err(), "{words:?} refuses");
        }
        // Workload mode splits pre-live canary rows by construction:
        // the flag refuses there too rather than no-op silently.
        for extra in [
            vec!["--group-by", "cgroup"],
            vec!["--filter-cgroup-id", "42"],
            vec!["--format", "workload-json"],
        ] {
            let mut words = vec![
                "report",
                "--system",
                "--require-ready",
                "--session-out",
                "raw.json",
                "--exclude-selftest",
            ];
            words.extend(extra);
            assert!(parse(&argv(&words)).is_err(), "{words:?} refuses");
        }
        // Other commands do not take the flag.
        assert!(parse(&argv(&["watch", "--system", "--exclude-selftest"])).is_err());
        assert!(parse(&argv(&["report", "stored.jsonl", "--exclude-selftest"])).is_err());
    }

    #[test]
    fn report_require_ready_grammar() {
        // P2W: the gate is the `--require-ready --session-out FILE`
        // pair on the api-returns human/json/workload views; the
        // help names both flags.
        for words in [
            vec![
                "report",
                "--system",
                "--require-ready",
                "--session-out",
                "raw.json",
            ],
            vec![
                "report",
                "--system",
                "--format",
                "json",
                "--require-ready",
                "--session-out",
                "raw.json",
            ],
            vec![
                "report",
                "--system",
                "--format",
                "workload-json",
                "--require-ready",
                "--session-out",
                "raw.json",
            ],
            vec![
                "report",
                "--system",
                "--group-by",
                "cgroup",
                "--require-ready",
                "--session-out",
                "raw.json",
            ],
        ] {
            let parsed = parse(&argv(&words)).expect("gate pairing parses");
            assert!(matches!(
                parsed.command,
                Command::ReportLive {
                    require_ready: true,
                    session_out: Some(_),
                    ..
                }
            ));
        }
        let help = subcommand_help("report").expect("report help");
        assert!(help.contains("--require-ready"), "help names the gate");
        assert!(
            help.contains("--session-out"),
            "help names the evidence file"
        );
        // Neither half of the pair means anything alone; the gate
        // refuses the request-lifecycle profile and legacy jsonl
        // (exit 2, never a silent ungated run); the raw session and
        // the rendered report are separate files.
        for words in [
            vec!["report", "--system", "--require-ready"],
            vec!["report", "--system", "--session-out", "raw.json"],
            vec!["report", "--system", "--session-out"],
            vec![
                "report",
                "--system",
                "--session-out",
                "a.json",
                "--session-out",
                "b.json",
            ],
            vec![
                "report",
                "--system",
                "--require-ready",
                "--session-out",
                "raw.json",
                "--kcrypto-profile",
                "request-lifecycle",
            ],
            vec![
                "report",
                "--system",
                "--require-ready",
                "--session-out",
                "raw.json",
                "--format",
                "jsonl",
            ],
            vec![
                "report",
                "--system",
                "--require-ready",
                "--session-out",
                "same.json",
                "--out",
                "same.json",
            ],
        ] {
            assert!(
                matches!(parse(&argv(&words)), Err(ArgsError::Usage(_))),
                "{words:?} refuses"
            );
        }
        // Other commands do not take the pair.
        assert!(parse(&argv(&["watch", "--system", "--require-ready"])).is_err());
        assert!(parse(&argv(&["report", "stored.jsonl", "--require-ready"])).is_err());
    }

    #[test]
    fn report_live_needs_system_scope() {
        // `report FILE` still renders a file; any `--flag` selects the
        // live grammar, which requires `--system`.
        assert!(matches!(
            parse(&argv(&["report", "s.jsonl"])).unwrap().command,
            Command::Report { .. }
        ));
        assert_eq!(
            parse(&argv(&["report", "--system"])).unwrap().command,
            Command::ReportLive {
                source: "kernel-crypto".to_owned(),
                duration: None,
                format: ReportFormat::Human,
                out: None,
                token: None,
                profile: LifecycleProfile::ApiReturns,
                expose_stack_ips: false,
                exclude_selftest: false,
                require_ready: false,
                session_out: None,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "report",
                "--system",
                "--duration",
                "60",
                "--format",
                "json",
                "--out",
                "o.json",
            ]))
            .unwrap()
            .command,
            Command::ReportLive {
                source: "kernel-crypto".to_owned(),
                duration: Some(60),
                format: ReportFormat::Json,
                out: Some(PathBuf::from("o.json")),
                token: None,
                profile: LifecycleProfile::ApiReturns,
                expose_stack_ips: false,
                exclude_selftest: false,
                require_ready: false,
                session_out: None,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&["report", "--system", "--format", "jsonl"]))
                .unwrap()
                .command,
            Command::ReportLive {
                source: "kernel-crypto".to_owned(),
                duration: None,
                format: ReportFormat::Jsonl,
                out: None,
                token: None,
                profile: LifecycleProfile::ApiReturns,
                expose_stack_ips: false,
                exclude_selftest: false,
                require_ready: false,
                session_out: None,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        for bad in [
            vec!["report", "--duration", "60"],
            vec!["report", "--system", "--format", "yaml"],
            vec!["report", "--system", "--format"],
            vec!["report", "--system", "--out"],
            vec!["report", "--system", "--duration", "0"],
            vec!["report", "s.jsonl", "--system"],
        ] {
            assert!(
                matches!(parse(&argv(&bad)), Err(ArgsError::Usage(_))),
                "args {bad:?} must be a usage error"
            );
        }
    }

    #[test]
    fn check_needs_system_scope_and_policy() {
        assert_eq!(
            parse(&argv(&["check", "--system", "--policy", "p.yaml"]))
                .unwrap()
                .command,
            Command::Check {
                source: "kernel-crypto".to_owned(),
                duration: None,
                policy: PathBuf::from("p.yaml"),
                token: None,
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
                "60",
                "--policy",
                "p.yaml",
            ]))
            .unwrap()
            .command,
            Command::Check {
                source: "kernel-crypto".to_owned(),
                duration: Some(60),
                policy: PathBuf::from("p.yaml"),
                token: None,
                profile: LifecycleProfile::ApiReturns,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        for bad in [
            vec!["check"],
            vec!["check", "--system"],
            vec!["check", "--policy", "p.yaml"],
            vec!["check", "--system", "--policy"],
            vec!["check", "--system", "--policy", "p.yaml", "--duration", "0"],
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
    fn workload_selectors_deferred_on_system_commands() {
        // kp2 §3: workload scope and report filters need attribution
        // semantics first — v0.1 names the deferral, never a bare parse.
        // M1 adds the real `--filter-cgroup-id` view; the old
        // scope-ish spellings now hint it (below), while pid/tree/unit
        // /comm stay deferred.
        for cmd in ["watch", "check"] {
            for flag in ["--pid", "--tree", "--unit", "--comm"] {
                let words: Vec<&str> = if cmd == "check" {
                    vec![cmd, "--system", "--policy", "p.yaml", flag, "x"]
                } else {
                    vec![cmd, "--system", flag, "x"]
                };
                let err = parse(&argv(&words)).expect_err("deferred selector must not parse");
                assert!(
                    matches!(&err, ArgsError::Usage(reason) if reason.contains("deferred")),
                    "{words:?} gave {err:?}"
                );
            }
        }
        let words = vec!["report", "--system", "--pid", "x"];
        let err = parse(&argv(&words)).expect_err("deferred selector must not parse");
        assert!(
            matches!(&err, ArgsError::Usage(reason) if reason.contains("deferred")),
            "{words:?} gave {err:?}"
        );
    }

    #[test]
    fn superseded_cgroup_spellings_hint_the_view_flag() {
        // M1: `--cgroup`/`--cgroup-id` are not views — the error names
        // the supported spelling, never a bare "unexpected".
        for words in [
            vec!["watch", "--system", "--cgroup", "x"],
            vec!["watch", "--system", "--cgroup-id", "x"],
            vec!["report", "--system", "--cgroup-id", "x"],
            vec!["report", "--system", "--cgroup", "x"],
            vec!["check", "--system", "--policy", "p.yaml", "--cgroup", "x"],
            vec![
                "check",
                "--system",
                "--policy",
                "p.yaml",
                "--cgroup-id",
                "x",
            ],
        ] {
            let err = parse(&argv(&words)).expect_err("hinted spelling must not parse");
            assert!(
                matches!(&err, ArgsError::Usage(reason) if reason.contains("--filter-cgroup-id")),
                "args {words:?} gave {err:?}"
            );
        }
    }

    #[test]
    fn pod_runtime_container_selectors_refuse() {
        // Pod/runtime selectors refuse until M2; the container
        // selector is not an M1 view (container grouping is).
        for cmd in ["watch", "report", "check"] {
            for (flag, needle) in [
                ("--filter-pod", "until M2"),
                ("--filter-runtime", "until M2"),
                ("--filter-container", "not supported in M1"),
            ] {
                let mut words = vec![cmd, "--system"];
                if cmd == "check" {
                    words.extend(["--policy", "p.yaml"]);
                }
                words.extend([flag, "x"]);
                let err = parse(&argv(&words)).expect_err("selector must not parse");
                assert!(
                    matches!(&err, ArgsError::Usage(reason) if reason.contains(needle)),
                    "args {words:?} gave {err:?}"
                );
            }
        }
    }

    #[test]
    fn workload_view_flags_parse() {
        use kryprobe_report::workload::GroupBy;
        assert_eq!(
            parse(&argv(&[
                "watch",
                "--system",
                "--group-by",
                "container",
                "--filter-cgroup-id",
                "42",
                "--workload-metadata",
                "m.json",
            ]))
            .unwrap()
            .command,
            Command::Watch {
                source: "kernel-crypto".to_owned(),
                duration: None,
                token: None,
                profile: LifecycleProfile::ApiReturns,
                filter: FilterArgs::default(),
                group_by: GroupBy::Container,
                filter_cgroup_id: Some(42),
                workload_metadata: Some(PathBuf::from("m.json")),
            }
        );
        assert_eq!(
            parse(&argv(&[
                "report",
                "--system",
                "--format",
                "workload-json",
                "--group-by",
                "cgroup",
            ]))
            .unwrap()
            .command,
            Command::ReportLive {
                source: "kernel-crypto".to_owned(),
                duration: None,
                format: ReportFormat::WorkloadJson,
                out: None,
                token: None,
                profile: LifecycleProfile::ApiReturns,
                expose_stack_ips: false,
                exclude_selftest: false,
                require_ready: false,
                session_out: None,
                filter: FilterArgs::default(),
                group_by: GroupBy::Cgroup,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "check",
                "--system",
                "--policy",
                "p.yaml",
                "--filter-cgroup-id",
                "7",
                "--workload-metadata",
                "m.json",
            ]))
            .unwrap()
            .command,
            Command::Check {
                source: "kernel-crypto".to_owned(),
                duration: None,
                policy: PathBuf::from("p.yaml"),
                token: None,
                profile: LifecycleProfile::ApiReturns,
                filter_cgroup_id: Some(7),
                workload_metadata: Some(PathBuf::from("m.json")),
            }
        );
        // `--group-by none` is explicit historical rendering.
        assert!(matches!(
            parse(&argv(&["watch", "--system", "--group-by", "none"]))
                .unwrap()
                .command,
            Command::Watch {
                group_by: GroupBy::None,
                ..
            }
        ));
    }

    #[test]
    fn workload_unsupported_combinations_refuse() {
        // Every unsupported combination is a usage error (exit 2)
        // naming the rule — never a silent downgrade.
        for words in [
            // Workload views need the api-returns KCTX maps.
            vec![
                "watch",
                "--system",
                "--kcrypto-profile",
                "request-lifecycle",
                "--group-by",
                "cgroup",
            ],
            vec![
                "report",
                "--system",
                "--kcrypto-profile",
                "request-lifecycle",
                "--format",
                "workload-json",
            ],
            vec![
                "check",
                "--system",
                "--policy",
                "p.yaml",
                "--kcrypto-profile",
                "request-lifecycle",
                "--filter-cgroup-id",
                "5",
            ],
            // Brief-exact JSON/JSONL carry no workload rows.
            vec![
                "report",
                "--system",
                "--format",
                "json",
                "--group-by",
                "cgroup",
            ],
            vec![
                "report",
                "--system",
                "--format",
                "jsonl",
                "--filter-cgroup-id",
                "5",
            ],
            vec![
                "report",
                "--system",
                "--format",
                "json",
                "--workload-metadata",
                "m.json",
            ],
            // Submitter filters need request rows.
            vec![
                "watch",
                "--system",
                "--filter-pid",
                "1",
                "--group-by",
                "cgroup",
            ],
            vec![
                "report",
                "--system",
                "--filter-comm",
                "x",
                "--format",
                "workload-json",
            ],
            // Grouping is a report rendering axis, not a check scope.
            vec![
                "check",
                "--system",
                "--policy",
                "p.yaml",
                "--group-by",
                "cgroup",
            ],
            // System-wide checks take no metadata.
            vec![
                "check",
                "--system",
                "--policy",
                "p.yaml",
                "--workload-metadata",
                "m.json",
            ],
            // The unreadable marker is never selectable.
            vec!["watch", "--system", "--filter-cgroup-id", "0"],
            vec!["report", "--system", "--filter-cgroup-id", "0"],
            vec![
                "check",
                "--system",
                "--policy",
                "p.yaml",
                "--filter-cgroup-id",
                "0",
            ],
            // Malformed view values.
            vec!["watch", "--system", "--group-by", "pod"],
            vec!["watch", "--system", "--group-by"],
            vec!["report", "--system", "--filter-cgroup-id", "nope"],
            vec!["report", "--system", "--filter-cgroup-id"],
            vec!["watch", "--system", "--workload-metadata"],
        ] {
            assert!(
                matches!(parse(&argv(&words)), Err(ArgsError::Usage(_))),
                "args {words:?} must be a usage error"
            );
        }
    }

    #[test]
    fn help_describes_workload_contract() {
        // Per-command help teaches the M1 contract: selectors as
        // views, context as observed execution, four coverage dims.
        for command in ["watch", "report", "check"] {
            let help = subcommand_help(command).expect("help text");
            for needle in [
                "Selectors are",
                "views",
                "observed execution",
                "capture",
                "attribution",
                "metadata",
                "correlation",
            ] {
                assert!(
                    help.contains(needle),
                    "{command} help misses {needle:?}:\n{help}"
                );
            }
        }
        for needle in ["--group-by", "--filter-cgroup-id", "--workload-metadata"] {
            assert!(USAGE.contains(needle), "usage misses {needle:?}:\n{USAGE}");
        }
    }

    #[test]
    fn usage_documents_system_scope() {
        // `--help` output is the contract surface for the new scope.
        for needle in [
            "watch --system",
            "report --system",
            "check --system --policy",
            "--source",
            "--duration",
            "--token",
        ] {
            assert!(USAGE.contains(needle), "usage misses {needle:?}:\n{USAGE}");
        }
    }

    #[test]
    fn global_json_rejected_where_unsupported() {
        for words in [
            vec!["--json", "selftest", "synthetic"],
            vec!["--json", "selftest", "bpf"],
            vec!["--json", "selftest", "token-smoke"],
            vec!["--json", "report", "s.jsonl"],
            vec!["--json", "report", "--system"],
            vec!["--json", "watch", "--system"],
            vec!["--json", "check", "--system", "--policy", "p.yaml"],
            vec!["--json", "plan"],
            vec!["--json", "observe"],
            vec!["--json", "run"],
        ] {
            let err = parse(&argv(&words)).expect_err("global --json must not be silent");
            assert!(
                matches!(&err, ArgsError::Usage(reason) if reason.contains("--json")),
                "args {words:?} gave {err:?}"
            );
        }
        // Supported commands still merge the global flag.
        assert_eq!(
            parse(&argv(&["--json", "inspect", "--pid", "1"]))
                .unwrap()
                .command,
            Command::Inspect { pid: 1, json: true }
        );
    }

    #[test]
    fn import_command_retired() {
        // ADR-0004: the `import` command is retired (kernel-only scope).
        // Any `import` argv is an unknown subcommand (usage error, exit 2),
        // and USAGE no longer advertises it. Historical `import_shell`
        // records still validate structurally (`report FILE`); see the
        // report-crate compatibility test, not the parser.
        for words in [
            vec!["import"],
            vec!["import", "r.json"],
            vec!["import", "a", "b"],
            vec!["--json", "import", "r.json"],
        ] {
            let err = parse(&argv(&words)).expect_err("import must not parse");
            assert!(
                matches!(&err, ArgsError::Usage(reason) if reason.contains("unknown subcommand")),
                "args {words:?} gave {err:?}"
            );
        }
        assert!(
            !USAGE.contains("import FILE"),
            "usage must not advertise import:\n{USAGE}"
        );
    }

    #[test]
    fn stubs_accept_anything() {
        for sub in ["plan", "observe", "run"] {
            assert_eq!(
                parse(&argv(&[sub, "--anything", "goes"])).unwrap().command,
                Command::Stub {
                    name: sub.to_owned()
                }
            );
        }
    }

    #[test]
    fn k5_token_grammars() {
        // Bare verbs with all-defaults.
        assert_eq!(
            parse(&argv(&["token", "mint"])).unwrap().command,
            Command::TokenMint {
                bin: None,
                receipt: None,
                force: false,
            }
        );
        assert_eq!(
            parse(&argv(&["token", "status"])).unwrap().command,
            Command::TokenStatus { bin: None }
        );
        // Full mint spelling.
        assert_eq!(
            parse(&argv(&[
                "token",
                "mint",
                "--bin",
                "k",
                "--receipt",
                "r.json",
                "--force",
            ]))
            .unwrap()
            .command,
            Command::TokenMint {
                bin: Some(PathBuf::from("k")),
                receipt: Some(PathBuf::from("r.json")),
                force: true,
            }
        );
        assert_eq!(
            parse(&argv(&["token", "status", "--bin", "k"]))
                .unwrap()
                .command,
            Command::TokenStatus {
                bin: Some(PathBuf::from("k")),
            }
        );
        for bad in [
            vec!["token"],
            vec!["token", "frobnicate"],
            vec!["token", "mint", "--bin"],
            vec!["token", "mint", "--receipt"],
            vec!["token", "mint", "extra"],
            vec!["token", "mint", "--pin", "p"],
            vec!["token", "status", "--receipt", "r"],
            vec!["token", "status", "extra"],
            vec!["--json", "token", "mint"],
            vec!["--json", "token", "status"],
        ] {
            assert!(
                matches!(parse(&argv(&bad)), Err(ArgsError::Usage(_))),
                "args {bad:?} must be a usage error"
            );
        }
        assert!(
            USAGE.contains("token mint") && USAGE.contains("token status"),
            "usage lists token mint|status:\n{USAGE}"
        );
    }

    #[test]
    fn f8a_live_commands_accept_kcrypto_profile() {
        // Round-1 (sol-M5/astra-M8): live entry points select the
        // capture profile by name; unset keeps api-returns, garbage
        // is a usage error (never a silent default).
        use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;
        assert_eq!(
            parse(&argv(&[
                "watch",
                "--system",
                "--kcrypto-profile",
                "request-lifecycle",
            ]))
            .unwrap()
            .command,
            Command::Watch {
                source: "kernel-crypto".to_owned(),
                duration: None,
                token: None,
                profile: LifecycleProfile::RequestLifecycle,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&["watch", "--system"])).unwrap().command,
            Command::Watch {
                source: "kernel-crypto".to_owned(),
                duration: None,
                token: None,
                profile: LifecycleProfile::ApiReturns,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "report",
                "--system",
                "--kcrypto-profile",
                "request-lifecycle",
            ]))
            .unwrap()
            .command,
            Command::ReportLive {
                source: "kernel-crypto".to_owned(),
                duration: None,
                format: ReportFormat::Human,
                out: None,
                token: None,
                profile: LifecycleProfile::RequestLifecycle,
                expose_stack_ips: false,
                exclude_selftest: false,
                require_ready: false,
                session_out: None,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "check",
                "--system",
                "--policy",
                "p.yaml",
                "--kcrypto-profile",
                "request-lifecycle",
            ]))
            .unwrap()
            .command,
            Command::Check {
                source: "kernel-crypto".to_owned(),
                duration: None,
                policy: PathBuf::from("p.yaml"),
                token: None,
                profile: LifecycleProfile::RequestLifecycle,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        for bad in [
            vec!["watch", "--system", "--kcrypto-profile", "lifecycle"],
            vec!["watch", "--system", "--kcrypto-profile"],
            vec!["report", "--system", "--kcrypto-profile", "bogus"],
            vec![
                "check",
                "--system",
                "--policy",
                "p.yaml",
                "--kcrypto-profile",
                "bogus",
            ],
        ] {
            assert!(
                matches!(parse(&argv(&bad)), Err(ArgsError::Usage(_))),
                "{bad:?} must be a usage error"
            );
        }
    }

    #[test]
    fn k5_live_commands_accept_token_path() {
        assert_eq!(
            parse(&argv(&["watch", "--system", "--token", "t"]))
                .unwrap()
                .command,
            Command::Watch {
                source: "kernel-crypto".to_owned(),
                duration: None,
                token: Some(PathBuf::from("t")),
                profile: LifecycleProfile::ApiReturns,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&["report", "--system", "--token", "t"]))
                .unwrap()
                .command,
            Command::ReportLive {
                source: "kernel-crypto".to_owned(),
                duration: None,
                format: ReportFormat::Human,
                out: None,
                token: Some(PathBuf::from("t")),
                profile: LifecycleProfile::ApiReturns,
                expose_stack_ips: false,
                exclude_selftest: false,
                require_ready: false,
                session_out: None,
                filter: FilterArgs::default(),
                group_by: kryprobe_report::workload::GroupBy::None,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "check", "--system", "--policy", "p.yaml", "--token", "t",
            ]))
            .unwrap()
            .command,
            Command::Check {
                source: "kernel-crypto".to_owned(),
                duration: None,
                policy: PathBuf::from("p.yaml"),
                token: Some(PathBuf::from("t")),
                profile: LifecycleProfile::ApiReturns,
                filter_cgroup_id: None,
                workload_metadata: None,
            }
        );
        for bad in [
            vec!["watch", "--system", "--token"],
            vec!["report", "--system", "--token"],
            vec!["check", "--system", "--policy", "p.yaml", "--token"],
            vec!["report", "s.jsonl", "--token", "t"],
        ] {
            assert!(
                matches!(parse(&argv(&bad)), Err(ArgsError::Usage(_))),
                "args {bad:?} must be a usage error"
            );
        }
    }

    #[test]
    fn subcommand_help_wins_anywhere_in_tail() {
        // P6 discovery path: `--help` after any flags is an early
        // exit naming the subcommand — never "unexpected".
        for tail in [
            vec!["watch", "--help"],
            vec!["watch", "--system", "--help"],
            vec!["report", "--help"],
            vec!["check", "--system", "--policy", "p", "--help"],
            vec!["doctor", "--help"],
        ] {
            assert!(
                matches!(parse(&argv(&tail)), Err(ArgsError::SubHelp { .. })),
                "args {tail:?} must request subcommand help"
            );
        }
        assert_eq!(
            parse(&argv(&["watch", "--help"])),
            Err(ArgsError::SubHelp {
                command: "watch".to_owned()
            })
        );
        // Unknown subcommands still report unknown (the help
        // request carries the name; dispatch rejects it, exit 2).
        assert_eq!(
            parse(&argv(&["frobnicate", "--help"])),
            Err(ArgsError::SubHelp {
                command: "frobnicate".to_owned()
            })
        );
        assert_eq!(subcommand_help("frobnicate"), None);
    }

    #[test]
    fn every_subcommand_has_help() {
        for sub in [
            "doctor", "backends", "inspect", "selftest", "token", "watch", "report", "check",
            "plan", "observe", "run",
        ] {
            assert!(
                subcommand_help(sub)
                    .is_some_and(|text| text.contains("usage:") || text.contains("unsupported")),
                "{sub} has help text"
            );
        }
    }

    #[test]
    fn live_capture_helps_name_profile_floor() {
        // The three live-capture helps pin the same contract: both
        // profiles, the 7.0+ lifecycle floor, and their own exits.
        for sub in ["watch", "report", "check"] {
            let text = subcommand_help(sub).expect("help exists");
            assert!(text.contains("api-returns"), "{sub} names api-returns");
            assert!(
                text.contains("request-lifecycle"),
                "{sub} names request-lifecycle"
            );
            assert!(text.contains("7.0"), "{sub} names the kernel floor");
            assert!(text.contains("unsupported profile"), "{sub} shows one");
        }
        let watch = subcommand_help("watch").expect("watch help");
        assert!(
            watch.contains("0 complete coverage") && watch.contains("3 PARTIAL"),
            "watch exits name the coverage result: {watch}"
        );
    }

    #[test]
    fn kcrypto_profile_parses_per_subcommand() {
        use LifecycleProfile::{ApiReturns, RequestLifecycle};
        // Default is api-returns everywhere.
        for tail in [
            vec!["watch", "--system"],
            vec!["report", "--system"],
            vec!["check", "--system", "--policy", "p"],
        ] {
            let command = parse(&argv(&tail)).unwrap().command;
            let profile = match command {
                Command::Watch { profile, .. }
                | Command::ReportLive { profile, .. }
                | Command::Check { profile, .. } => profile,
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(profile, ApiReturns, "default for {tail:?}");
        }
        // Explicit request-lifecycle selects per subcommand.
        assert!(matches!(
            parse(&argv(&[
                "watch",
                "--system",
                "--kcrypto-profile",
                "request-lifecycle"
            ]))
            .unwrap()
            .command,
            Command::Watch {
                profile: RequestLifecycle,
                ..
            }
        ));
        // Unsupported profiles are usage errors naming the supported set.
        for tail in [
            vec!["watch", "--system", "--kcrypto-profile", "frobnicate"],
            vec!["report", "--system", "--kcrypto-profile", "frobnicate"],
            vec![
                "check",
                "--system",
                "--policy",
                "p",
                "--kcrypto-profile",
                "frobnicate",
            ],
        ] {
            match parse(&argv(&tail)) {
                Err(ArgsError::Usage(reason)) => assert!(
                    reason.contains("api-returns|request-lifecycle"),
                    "names supported profiles: {reason}"
                ),
                other => panic!("args {tail:?} must be a usage error, got {other:?}"),
            }
        }
    }

    #[test]
    fn watch_accepts_request_filter_flags() {
        // P6-N3 RED: post-ingestion per-request submitter filters
        // (pid/uid/comm) on the watch path.
        assert!(matches!(
            parse(&argv(&["watch", "--system", "--filter-pid", "123"]))
                .unwrap()
                .command,
            Command::Watch {
                filter: FilterArgs {
                    pid: Some(123),
                    uid: None,
                    comm: None,
                },
                ..
            }
        ));
        assert!(matches!(
            parse(&argv(&[
                "watch",
                "--system",
                "--filter-uid",
                "1000",
                "--filter-comm",
                "bash"
            ]))
            .unwrap()
            .command,
            Command::Watch {
                filter: FilterArgs {
                    pid: None,
                    uid: Some(1000),
                    comm: Some(_),
                },
                ..
            }
        ));
        for bad in [
            vec!["watch", "--system", "--filter-pid", "nope"],
            vec!["watch", "--system", "--filter-uid", "-1"],
            vec!["watch", "--system", "--filter-pid"],
        ] {
            assert!(
                matches!(parse(&argv(&bad)), Err(ArgsError::Usage(_))),
                "args {bad:?} must be a usage error"
            );
        }
    }

    #[test]
    fn report_live_accepts_request_filter_flags() {
        // P6-N3 RED: the same filter surface on report --system.
        assert!(matches!(
            parse(&argv(&["report", "--system", "--filter-comm", "crypt"]))
                .unwrap()
                .command,
            Command::ReportLive {
                filter: FilterArgs {
                    pid: None,
                    uid: None,
                    comm: Some(_),
                },
                ..
            }
        ));
        assert!(matches!(
            parse(&argv(&["report", "--system", "--filter-uid", "x"])),
            Err(ArgsError::Usage(_))
        ));
    }

    #[test]
    fn watch_and_report_help_name_filter_flags() {
        // P6-N3 RED: the discovery path documents the filter surface.
        for help in [WATCH_HELP, REPORT_HELP] {
            for flag in ["--filter-pid", "--filter-uid", "--filter-comm"] {
                assert!(help.contains(flag), "help names {flag}");
            }
        }
    }
}
