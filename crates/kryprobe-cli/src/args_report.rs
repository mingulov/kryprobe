// SPDX-License-Identifier: GPL-3.0-or-later
//! Options of `report`, `watch`, `run`, `diff` and `export`: one set for all.

use crate::args::{
    Args, ArgsError, CaptureArgs, Command, ExportFormat, FilterArgs, ReportFormat, usage,
};
use crate::args_sub::{
    KERNEL_CRYPTO_SOURCE, MAX_DURATION_SECS, check_workload_filters, check_workload_profile,
    output_paths_dependent, parse_group_by, parse_profile, same_output_file,
};
use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;
use kryprobe_report::intervals::{Filter, InvalidPattern, View};
use kryprobe_report::workload::GroupBy;
use std::path::{Path, PathBuf};

/// Capture time of a report when nobody asked for one.
const REPORT_SECONDS: u64 = 60;
/// Time between two tables of `watch`.
const WATCH_SECONDS: u64 = 5;
/// The schema of interval records allows no more.
const CAPTURE_SECONDS_MAX: u64 = 365 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Human,
    Lines,
    /// One document of 0.8 and before, for the whole system.
    Json,
    WorkloadJson,
}

/// Everything that was on the command line.
#[derive(Default)]
struct Options {
    /// Files, or the command of `run`.
    words: Vec<String>,
    /// Names of the options, for messages.
    given: Vec<&'static str>,
    view: View,
    duration: Option<u64>,
    interval: Option<u64>,
    format: Option<Format>,
    out: Option<PathBuf>,
    metrics_file: Option<PathBuf>,
    /// Name and value of `--filter-NAME`.
    filters: Vec<(&'static str, String)>,
    // Those of the older reports.
    profile: LifecycleProfile,
    group_by: Option<GroupBy>,
    expose_stack_ips: bool,
    exclude_selftest: bool,
    require_ready: bool,
    session_out: Option<PathBuf>,
    workload_metadata: Option<PathBuf>,
}

/// Options with a value: other names for the same, and the first is the one
/// in messages.
const WITH_VALUE: [&[&str]; 11] = [
    &["--metrics-file"],
    &["--duration"],
    &["--interval"],
    &["--format"],
    &["--out", "-o"],
    &["--source"],
    &["--kcrypto-profile"],
    &["--group-by"],
    &["--session-out"],
    &["--workload-metadata"],
    &["--compare-rng-reference"],
];
const WITHOUT_VALUE: [&[&str]; 11] = [
    &["--cost"],
    &["--keys"],
    &["--no-library"],
    &["--system"],
    &["--wide"],
    &["--all"],
    &["--verbose", "-v"],
    &["--json"],
    &["--expose-stack-ips"],
    &["--exclude-selftest"],
    &["--require-ready"],
];
/// Options that only make sense for a capture.
const OF_CAPTURES: [&str; 17] = [
    "--cost",
    "--keys",
    "--metrics-file",
    "--no-library",
    "--system",
    "--duration",
    "--interval",
    "--format",
    "--json",
    "--out",
    "--source",
    "--kcrypto-profile",
    "--group-by",
    "--session-out",
    "--workload-metadata",
    "--expose-stack-ips",
    "--require-ready",
];

/// The filter behind an option: `--filter-NAME`, or a short form.
fn filter_name(option: &str) -> Option<&'static str> {
    let name = match option {
        "--pid" => "pid",
        "--cgroup" => "cgroup",
        _ => option.strip_prefix("--filter-")?,
    };
    Filter::names().find(|known| *known == name)
}

fn known(options: &[&[&'static str]], option: &str) -> Option<&'static str> {
    let names = options.iter().find(|names| names.contains(&option))?;
    Some(names[0])
}

/// Seconds of `90`, `90s`, `5m`, `2h` or `1d`.
pub(crate) fn seconds(text: &str) -> Option<u64> {
    let unit = [("s", 1), ("m", 60), ("h", 3600), ("d", 86_400)]
        .into_iter()
        .find_map(|(unit, seconds)| Some((text.strip_suffix(unit)?, seconds)));
    let (number, seconds) = unit.unwrap_or((text, 1));
    // `parse` would also take `+5`.
    if !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse::<u64>().ok()?.checked_mul(seconds)
}

impl Options {
    /// Reads `args`. For `run`, the first word that is no option begins the
    /// command, which can have any options itself.
    fn read(command: &str, args: &[String]) -> Result<Self, ArgsError> {
        let mut options = Self::default();
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            if arg == "--" {
                options.words.extend(rest.cloned());
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                options.words.push(arg.clone());
                if command == "run" {
                    options.words.extend(rest.cloned());
                    break;
                }
                continue;
            }
            if matches!(arg.as_str(), "--help" | "-h") {
                return Err(ArgsError::SubHelp {
                    command: command.to_owned(),
                });
            }
            let (name, value) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value)),
                _ => (arg.as_str(), None),
            };
            if let Some(name) = known(&WITHOUT_VALUE, name) {
                if value.is_some() {
                    return Err(usage(format!("{command}: {name} takes no value")));
                }
                options.set(name);
                continue;
            }
            let filter = filter_name(name);
            let Some(known) = known(&WITH_VALUE, name).or(filter.map(|_| "--filter-*")) else {
                return Err(unknown(command, name));
            };
            let value = match value {
                Some(value) => value,
                None => match rest.next() {
                    // Taking it would drop that option and use its name.
                    Some(next) if next.starts_with("--") => {
                        return Err(usage(format!(
                            "{command}: {name} needs a value, got '{next}'"
                        )));
                    }
                    Some(next) => next,
                    None => return Err(usage(format!("{command}: {name} needs a value"))),
                },
            };
            if value.is_empty() {
                return Err(usage(format!("{command}: {name} needs a value")));
            }
            if let Some(filter) = filter {
                options.filters.push((filter, value.to_owned()));
            } else if options.given.contains(&known) {
                return Err(usage(format!("{command}: {name} may occur only once")));
            } else {
                options.set_value(command, known, value)?;
            }
            options.given.push(known);
        }
        Ok(options)
    }

    fn set(&mut self, name: &'static str) {
        match name {
            "--wide" => self.view.wide = true,
            "--all" => self.view.all = true,
            "--verbose" => self.view.verbose = true,
            "--expose-stack-ips" => self.expose_stack_ips = true,
            "--exclude-selftest" => self.exclude_selftest = true,
            "--require-ready" => self.require_ready = true,
            // The whole system is the default, and `json` looks at `given`.
            _ => {}
        }
        self.given.push(name);
    }

    fn set_value(
        &mut self,
        command: &str,
        name: &'static str,
        value: &str,
    ) -> Result<(), ArgsError> {
        let time = |max: u64| {
            let fits = seconds(value).filter(|seconds| (1..=max).contains(seconds));
            fits.map(Some).ok_or_else(|| {
                usage(format!(
                    "{command}: {name} '{value}' must be a time from 1s to {}d, such as 30s, 5m or 2h",
                    max / 86_400
                ))
            })
        };
        match name {
            "--duration" => self.duration = time(CAPTURE_SECONDS_MAX)?,
            "--interval" => self.interval = time(MAX_DURATION_SECS)?,
            "--format" => {
                self.format = Some(match value {
                    "human" | "text" => Format::Human,
                    "jsonl" => Format::Lines,
                    "json" => Format::Json,
                    "workload-json" => Format::WorkloadJson,
                    _ => {
                        return Err(usage(format!(
                            "{command}: unsupported --format '{value}' (human|jsonl|json|workload-json)"
                        )));
                    }
                });
            }
            "--source" if value != KERNEL_CRYPTO_SOURCE => {
                return Err(usage(format!(
                    "{command}: unsupported --source '{value}' (only '{KERNEL_CRYPTO_SOURCE}')"
                )));
            }
            "--kcrypto-profile" => self.profile = parse_profile(value, command)?,
            "--group-by" => self.group_by = Some(parse_group_by(value, command)?),
            "--metrics-file" if value.starts_with('-') => {
                return Err(usage(format!(
                    "{command}: {name} needs the name of a file, got '{value}'"
                )));
            }
            "--metrics-file" if !value.ends_with(".prom") => {
                return Err(usage(format!(
                    "{command}: the name for {name} must end with .prom: node_exporter reads no \
                     other files"
                )));
            }
            "--metrics-file" => self.metrics_file = Some(PathBuf::from(value)),
            "--out" if value == "-" => {
                return Err(usage(format!(
                    "{command}: without {name} the report goes to standard output"
                )));
            }
            // Most likely another option, and the name is missing.
            "--out" if value.starts_with('-') => {
                return Err(usage(format!(
                    "{command}: {name} needs the name of a file, got '{value}'; './{value}' is one"
                )));
            }
            "--out" => self.out = Some(PathBuf::from(value)),
            "--session-out" => self.session_out = Some(PathBuf::from(value)),
            "--workload-metadata" => self.workload_metadata = Some(PathBuf::from(value)),
            "--compare-rng-reference" => self.words.push(value.to_owned()),
            _ => {}
        }
        Ok(())
    }

    /// The format, with `--json` as a short form.
    fn format(&self, command: &str) -> Result<Format, ArgsError> {
        match (self.format, self.given.contains(&"--json")) {
            (None, false) => Ok(Format::Human),
            (None | Some(Format::Lines), true) => Ok(Format::Lines),
            (Some(format), false) => Ok(format),
            (Some(_), true) => Err(usage(format!(
                "{command}: --json means --format jsonl; give only one of them"
            ))),
        }
    }

    fn filter(&self, command: &str) -> Result<Filter, ArgsError> {
        let mut filter = Filter::default();
        for (name, value) in &self.filters {
            let is_known = |word: &str| {
                matches!(word, "ok" | "error" | "queued")
                    || kryprobe_privilege::errors::is_name(word)
            };
            if *name == "result" && !value.contains('*') && !is_known(value) {
                return Err(usage(format!(
                    "{command}: --filter-result '{value}' is not ok, error, queued or an error such \
                     as EBADMSG"
                )));
            }
            filter
                .add(name, value)
                .map_err(|InvalidPattern(why)| usage(format!("{command}: {why}")))?;
        }
        Ok(filter)
    }

    /// The option that only the older reports have, if there is one.
    fn of_older_report(&self, format: Format) -> Option<&'static str> {
        let options = [
            (format == Format::Json, "--format json"),
            (format == Format::WorkloadJson, "--format workload-json"),
            (
                self.profile != LifecycleProfile::ApiReturns,
                "--kcrypto-profile request-lifecycle",
            ),
            (
                self.group_by.is_some_and(|by| by != GroupBy::None),
                "--group-by",
            ),
            (self.workload_metadata.is_some(), "--workload-metadata"),
            (self.expose_stack_ips, "--expose-stack-ips"),
            (self.require_ready, "--require-ready"),
            (self.session_out.is_some(), "--session-out"),
            (self.exclude_selftest, "--exclude-selftest"),
        ];
        let given = options.iter().find(|(given, _)| *given);
        given.map(|(_, name)| *name)
    }

    /// The capture that the options describe.
    fn capture(&self, command: &'static str) -> Result<CaptureArgs, ArgsError> {
        let tables = self.format(command)? == Format::Human;
        if !tables && (self.view.wide || self.view.all) {
            return Err(usage(format!(
                "{command}: --wide and --all are for tables; JSON lines have everything"
            )));
        }
        if tables && self.interval.is_some() && self.out.is_some() {
            return Err(usage(format!(
                "{command}: --out needs --json when there is one table after another; '> FILE' \
                 saves them"
            )));
        }
        if self.given.contains(&"--keys") && !self.filter(command)?.is_for_keys() {
            return Err(usage(format!(
                "{command}: --keys can be combined only with --filter-algorithm and --filter-driver: \
                 nobody knows whose key it is"
            )));
        }
        if self.metrics_file.is_some() && self.interval.is_none() {
            return Err(usage(format!(
                "{command}: --metrics-file needs --interval: it is written after each one"
            )));
        }
        if let (Some(metrics), Some(out)) = (&self.metrics_file, &self.out)
            && same_output_file(metrics, out)
        {
            return Err(usage(format!(
                "{command}: --metrics-file and --out must be different files"
            )));
        }
        Ok(CaptureArgs {
            command,
            interval: self.interval,
            duration: self.duration,
            default_duration: false,
            tables: tables.then_some(self.view),
            out: self.out.clone(),
            filter: self.filter(command)?,
            library: !self.given.contains(&"--no-library"),
            metrics_file: self.metrics_file.clone(),
            cost: self.given.contains(&"--cost"),
            keys: self.given.contains(&"--keys"),
        })
    }

    fn with(&self, command: Command) -> Args {
        Args {
            command,
            verbose: self.view.verbose,
        }
    }

    /// One of the files in `words`.
    fn file(&self, index: usize) -> PathBuf {
        match self.words[index].as_str() {
            "-" => PathBuf::from("/dev/stdin"),
            name => PathBuf::from(name),
        }
    }

    /// Refuses the first given option that `refused` names.
    fn refuse(&self, command: &str, refused: &[&str], why: &str) -> Result<(), ArgsError> {
        match self.given.iter().find(|name| refused.contains(name)) {
            Some(name) => Err(usage(format!("{command}: {name} {why}"))),
            None => Ok(()),
        }
    }
}

fn unknown(command: &str, option: &str) -> ArgsError {
    let names = || Filter::names().collect::<Vec<_>>().join(", ");
    usage(match option {
        "--comm" => format!("{command}: unexpected '--comm'; use --filter-comm"),
        "--unit" => format!("{command}: unexpected '--unit'; use --filter-service"),
        "--cgroup-id" => format!("{command}: unexpected '--cgroup-id'; use --filter-cgroup-id"),
        _ if option.starts_with("--filter-") => format!(
            "{command}: unexpected '{option}'; there is --filter- with {}",
            names()
        ),
        _ => format!("{command}: unexpected '{option}'"),
    })
}

/// `report FILE`, or a capture.
pub(crate) fn parse_report(args: &[String]) -> Result<Args, ArgsError> {
    let options = Options::read("report", args)?;
    if options.given.contains(&"--compare-rng-reference") {
        if options.given.len() > 1 || options.words.len() > 1 {
            return Err(usage(
                "report --compare-rng-reference: want exactly one saved API-return FILE",
            ));
        }
        return Ok(options.with(Command::RngReference {
            file: options.file(0),
        }));
    }
    match options.words.len() {
        0 => {}
        1 => {
            let why = "is for a capture; a FILE is only shown";
            options.refuse("report", &OF_CAPTURES, why)?;
            options.refuse("report", &["--exclude-selftest"], why)?;
            return Ok(options.with(Command::Report {
                file: options.file(0),
                view: options.view,
                filter: options.filter("report")?,
            }));
        }
        _ => return Err(usage("report: want only one FILE; `diff` compares two")),
    }
    let format = options.format("report")?;
    if let Some(older) = options.of_older_report(format) {
        return Ok(options.with(older_report(&options, "report", format, older)?));
    }
    let mut capture = options.capture("report")?;
    if capture.interval.is_none() && capture.duration.is_none() {
        capture.duration = Some(REPORT_SECONDS);
        capture.default_duration = true;
    }
    Ok(options.with(Command::Capture(capture)))
}

/// A capture that shows a table again and again.
pub(crate) fn parse_watch(args: &[String]) -> Result<Args, ArgsError> {
    let mut options = Options::read("watch", args)?;
    if let Some(word) = options.words.first() {
        return Err(usage(format!("watch: unexpected '{word}'")));
    }
    let format = options.format("watch")?;
    if let Some(older) = options.of_older_report(format) {
        let of_report = [
            "--expose-stack-ips",
            "--exclude-selftest",
            "--require-ready",
            "--session-out",
        ];
        options.refuse("watch", &of_report, "is for `report`")?;
        if matches!(format, Format::Json | Format::WorkloadJson) {
            return Err(usage(format!("watch: {older} is for `report`")));
        }
        options.duration = options.duration.or(Some(MAX_DURATION_SECS));
        return Ok(options.with(older_report(&options, "watch", format, older)?));
    }
    options.interval = options.interval.or(Some(WATCH_SECONDS));
    Ok(options.with(Command::Capture(options.capture("watch")?)))
}

/// A capture of one command.
pub(crate) fn parse_run(args: &[String]) -> Result<Args, ArgsError> {
    let options = Options::read("run", args)?;
    let why = "is not possible: the capture lasts as long as the command";
    options.refuse("run", &["--duration", "--interval"], why)?;
    options.refuse("run", &["--system", "--metrics-file"], "is for `report`")?;
    let format = options.format("run")?;
    if let Some(older) = options.of_older_report(format) {
        return Err(usage(format!("run: {older} is for `report`")));
    }
    let places = ["cgroup", "cgroup-id", "service", "container"];
    if let Some((name, _)) = options
        .filters
        .iter()
        .find(|(name, _)| places.contains(name))
    {
        return Err(usage(format!(
            "run: --filter-{name} is not possible: the command gets a cgroup of its own"
        )));
    }
    if format == Format::Lines && options.out.is_none() {
        return Err(usage(
            "run: --json needs --out FILE, because the command writes to standard output",
        ));
    }
    if options.words.is_empty() {
        return Err(usage("run: which command?"));
    }
    if options.words[0].is_empty() {
        return Err(usage("run: the name of the command is empty"));
    }
    Ok(options.with(Command::Run {
        capture: options.capture("run")?,
        argv: options.words.clone(),
    }))
}

/// Compares two files.
pub(crate) fn parse_diff(args: &[String]) -> Result<Args, ArgsError> {
    let options = Options::read("diff", args)?;
    options.refuse(
        "diff",
        &OF_CAPTURES,
        "is not possible: `diff` compares files",
    )?;
    let for_reports = ["--exclude-selftest", "--wide", "--verbose"];
    options.refuse("diff", &for_reports, "is for `report`")?;
    if options.words.len() != 2 {
        return Err(usage("diff: want two files, the older one first"));
    }
    if options.words.iter().all(|word| word == "-") {
        return Err(usage(
            "diff: only one of the files can be the standard input",
        ));
    }
    Ok(options.with(Command::Diff {
        old: options.file(0),
        new: options.file(1),
        view: options.view,
        filter: options.filter("diff")?,
    }))
}

/// Writes a file in another format.
pub(crate) fn parse_export(args: &[String]) -> Result<Args, ArgsError> {
    // The formats have other names than those of reports.
    let mut format = None;
    let mut rest = Vec::new();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let value = match word.strip_prefix("--format") {
            Some("") => words.next().map(String::as_str),
            Some(value) => value.strip_prefix('='),
            None => {
                rest.push(word.clone());
                continue;
            }
        };
        format = Some(match value {
            Some("cyclonedx") => ExportFormat::CycloneDx,
            Some("otlp") => ExportFormat::Otlp,
            _ => return Err(usage("export: want --format cyclonedx or --format otlp")),
        });
    }
    let options = Options::read("export", &rest)?;
    options.refuse(
        "export",
        &OF_CAPTURES,
        "is not possible: `export` reads a file",
    )?;
    let for_reports = ["--exclude-selftest", "--wide", "--all", "--verbose"];
    options.refuse("export", &for_reports, "is for `report`")?;
    let Some(format) = format else {
        return Err(usage("export: want --format cyclonedx or --format otlp"));
    };
    if options.words.len() != 1 {
        return Err(usage(
            "export: want one file of `report --json`, or - for standard input",
        ));
    }
    Ok(options.with(Command::Export {
        file: options.file(0),
        format,
        filter: options.filter("export")?,
    }))
}

/// `service`: the options of a capture without an end.
pub(crate) fn parse_service(args: &[String]) -> Result<Args, ArgsError> {
    let mut options = Options::read("service", args)?;
    if !options.words.is_empty() {
        return Err(usage(format!(
            "service: unexpected '{}'; it takes only options",
            options.words[0]
        )));
    }
    options.refuse(
        "service",
        &["--duration"],
        "is not possible: a service records until it is stopped",
    )?;
    options.refuse(
        "service",
        &["--json", "--format", "--out", "--wide", "--all"],
        &format!(
            "is not possible: it writes {}",
            crate::cmd_service::LOG_FILE
        ),
    )?;
    if (options.metrics_file.as_ref()).is_some_and(|file| !file.is_absolute()) {
        return Err(usage("service: --metrics-file needs a path from / on"));
    }
    if options.metrics_file.as_deref().and_then(Path::parent) == Some(Path::new("/")) {
        return Err(usage(
            "service: --metrics-file needs a folder: it is the only one that the service may change",
        ));
    }
    let mut arguments = vec!["report".to_owned()];
    if options.interval.is_none() {
        arguments.extend(["--interval".to_owned(), "60s".to_owned()]);
    }
    let output = ["--json", "--out", crate::cmd_service::LOG_FILE];
    arguments.extend(output.map(str::to_owned));
    arguments.extend_from_slice(args);
    // What the service cannot start with is refused here.
    parse_report(&arguments[1..])?;
    let metrics_file = options.metrics_file.take();
    Ok(options.with(Command::Service {
        arguments,
        metrics_file,
    }))
}

/// A report of 0.8 and before. `because` is the option that asks for it.
fn older_report(
    options: &Options,
    command: &str,
    format: Format,
    because: &str,
) -> Result<Command, ArgsError> {
    let refuse = |why: String| Err(usage(format!("{command}: {why}")));
    let not_both = |other: &str| refuse(format!("{other} cannot be combined with {because}"));
    if options.interval.is_some() {
        return not_both("--interval");
    }
    if options.view.wide || options.view.all {
        return not_both("--wide and --all");
    }
    for name in ["--no-library", "--cost", "--keys"] {
        if options.given.contains(&name) {
            return not_both(name);
        }
    }
    if options.duration > Some(MAX_DURATION_SECS) {
        return refuse(format!("with {because}, --duration can be at most 24h"));
    }
    let mut filter = FilterArgs::default();
    let mut filter_cgroup_id = None;
    options.filter(command)?;
    for (name, value) in &options.filters {
        let id = value.parse().ok();
        let again = match *name {
            "pid" => std::mem::replace(&mut filter.pid, id).is_some(),
            "uid" => std::mem::replace(&mut filter.uid, id).is_some(),
            "comm" if value.contains('*') => return not_both("a '*' in --filter-comm"),
            "comm" => filter.comm.replace(value.clone()).is_some(),
            "cgroup-id" => std::mem::replace(&mut filter_cgroup_id, value.parse().ok()).is_some(),
            _ => return not_both(&format!("--filter-{name}")),
        };
        if again {
            return refuse(format!(
                "with {because}, --filter-{name} may occur only once"
            ));
        }
    }
    let format = match format {
        Format::Human => ReportFormat::Human,
        Format::Lines => ReportFormat::Jsonl,
        Format::Json => ReportFormat::Json,
        Format::WorkloadJson => ReportFormat::WorkloadJson,
    };
    let profile = options.profile;
    let group_by = options.group_by.unwrap_or(GroupBy::None);
    let workload = group_by != GroupBy::None
        || filter_cgroup_id.is_some()
        || options.workload_metadata.is_some()
        || format == ReportFormat::WorkloadJson;
    check_workload_profile(command, workload, profile)?;
    check_workload_filters(command, workload, &filter)?;
    if workload && matches!(format, ReportFormat::Json | ReportFormat::Jsonl) {
        return refuse(
            "--group-by, --filter-cgroup-id and --workload-metadata need --format human or --format workload-json here"
                .to_owned(),
        );
    }
    if options.expose_stack_ips
        && (format != ReportFormat::Json || profile != LifecycleProfile::ApiReturns)
    {
        return refuse(
            "--expose-stack-ips needs --format json and the api-returns profile".to_owned(),
        );
    }
    check_readiness(options, command, format, workload)?;
    // The metadata file is an input: the report would replace it.
    if let Some(metadata) = &options.workload_metadata {
        for (flag, dest) in [
            ("--out", &options.out),
            ("--session-out", &options.session_out),
        ] {
            if (dest.as_ref()).is_some_and(|dest| same_output_file(dest, metadata)) {
                return refuse(format!(
                    "{flag} and --workload-metadata must differ (the report would replace its input)"
                ));
            }
        }
    }
    Ok(Command::ReportLive {
        duration: options.duration,
        format,
        out: options.out.clone(),
        profile,
        expose_stack_ips: options.expose_stack_ips,
        exclude_selftest: options.exclude_selftest,
        require_ready: options.require_ready,
        session_out: options.session_out.clone(),
        filter,
        group_by,
        filter_cgroup_id,
        workload_metadata: options.workload_metadata.clone(),
    })
}

/// Rules for `--require-ready`, `--session-out` and `--exclude-selftest`,
/// which only work together.
fn check_readiness(
    options: &Options,
    command: &str,
    format: ReportFormat,
    workload: bool,
) -> Result<(), ArgsError> {
    let refuse = |why: &str| Err(usage(format!("{command}: {why}")));
    let ready = options.require_ready;
    if ready && options.session_out.is_none() {
        return refuse("--require-ready needs --session-out FILE, where it saves the raw session");
    }
    if !ready && options.session_out.is_some() {
        return refuse("--session-out needs --require-ready");
    }
    if ready && options.profile != LifecycleProfile::ApiReturns {
        return refuse("--require-ready needs the api-returns profile");
    }
    if ready && format == ReportFormat::Jsonl {
        return refuse("--require-ready cannot be combined with --format jsonl");
    }
    if ready && let (Some(out), Some(session)) = (&options.out, &options.session_out) {
        if same_output_file(out, session) {
            return refuse("--session-out and --out must differ");
        }
        // A symbolic link on the way passes both checks before the capture,
        // and the rename then replaces it.
        if output_paths_dependent(out, session) {
            return refuse(
                "--session-out and --out must be independent: one of them is inside the other",
            );
        }
    }
    if options.exclude_selftest && !ready {
        return refuse("--exclude-selftest needs --require-ready --session-out FILE");
    }
    if options.exclude_selftest && workload {
        return refuse("--exclude-selftest cannot be combined with workload options");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::parse;

    fn command(words: &[&str]) -> Result<Command, ArgsError> {
        let argv = std::iter::once("kryprobe").chain(words.iter().copied());
        parse(&argv.map(str::to_owned).collect::<Vec<_>>()).map(|args| args.command)
    }

    fn capture(words: &[&str]) -> CaptureArgs {
        match command(words).expect("valid") {
            Command::Capture(capture) | Command::Run { capture, .. } => capture,
            other => panic!("{words:?} is no capture: {other:?}"),
        }
    }

    /// The reason why the words are refused.
    fn refused(words: &[&str]) -> String {
        match command(words) {
            Err(ArgsError::Usage(reason)) => reason,
            other => panic!("{words:?} is not refused: {other:?}"),
        }
    }

    fn one_report() -> CaptureArgs {
        CaptureArgs {
            command: "report",
            interval: None,
            duration: Some(60),
            default_duration: true,
            tables: Some(View::default()),
            out: None,
            filter: Filter::default(),
            library: true,
            metrics_file: None,
            cost: false,
            keys: false,
        }
    }

    #[test]
    fn the_metrics_file_has_a_name_that_somebody_reads() {
        let in_service = |file| refused(&["service", "--metrics-file", file]);
        assert!(in_service("/var/lib/m/kryprobe.txt").contains("must end with .prom"));
        // The unit makes the folder writable: not all of the computer.
        assert!(in_service("/kryprobe.prom").contains("needs a folder"));
        assert!(command(&["service", "--metrics-file", "/var/lib/m/k.prom"]).is_ok());
    }

    #[test]
    fn keys_can_be_filtered_only_by_their_names() {
        let names = ["--filter-algorithm", "gcm*", "--filter-driver", "*-aesni"];
        assert!(capture(&[&["report", "--keys"], &names[..]].concat()).keys);
        for (filter, value) in [
            ("--filter-comm", "x"),
            ("--filter-service", "x"),
            ("--filter-result", "ok"),
        ] {
            let reason = refused(&["watch", "--keys", filter, value]);
            assert!(reason.contains("whose key it is"), "{filter}: {reason}");
        }
        assert!(!capture(&["report"]).keys);
    }

    #[test]
    fn a_time_can_have_a_unit() {
        for (text, expected) in [
            ("90", Some(90)),
            ("90s", Some(90)),
            ("5m", Some(300)),
            ("2h", Some(7200)),
            ("1d", Some(86_400)),
            ("", None),
            ("s", None),
            ("+5", None),
            ("-1", None),
            ("1.5", None),
            ("5 m", None),
            ("1h30m", None),
            ("18446744073709551615", Some(u64::MAX)),
            ("18446744073709551615m", None),
        ] {
            assert_eq!(seconds(text), expected, "{text:?}");
        }
    }

    #[test]
    fn a_report_needs_no_option() {
        assert_eq!(capture(&["report"]), one_report());
        assert_eq!(capture(&["report", "--system"]), one_report());
        let ten = CaptureArgs {
            duration: Some(10),
            default_duration: false,
            ..one_report()
        };
        assert_eq!(capture(&["report", "--duration", "10"]), ten);
        assert_eq!(capture(&["report", "--system", "--duration=10s"]), ten);
    }

    #[test]
    fn a_capture_can_leave_the_crypto_library_out() {
        let without = CaptureArgs {
            library: false,
            ..one_report()
        };
        assert_eq!(capture(&["report", "--no-library"]), without);
        assert!(capture(&["watch"]).library && capture(&["run", "ls"]).library);
        assert!(!capture(&["watch", "--no-library"]).library);
        assert!(!capture(&["run", "--no-library", "ls"]).library);
        for words in [
            &["report", "--no-library", "file"][..],
            &["report", "--no-library", "--format", "json"],
            &["diff", "--no-library", "a", "b"],
        ] {
            assert!(refused(words).contains("--no-library"), "{words:?}");
        }
    }

    #[test]
    fn intervals_have_no_end_of_their_own() {
        let every_minute = CaptureArgs {
            interval: Some(60),
            duration: None,
            default_duration: false,
            ..one_report()
        };
        assert_eq!(capture(&["report", "--interval", "1m"]), every_minute);
        let saved = CaptureArgs {
            duration: Some(365 * 86_400),
            tables: None,
            out: Some(PathBuf::from("f")),
            ..every_minute.clone()
        };
        for words in [
            &[
                "report",
                "--interval",
                "60",
                "--duration",
                "365d",
                "--json",
                "-o",
                "f",
            ][..],
            &[
                "--json",
                "report",
                "--interval=60",
                "--duration=365d",
                "--out=f",
            ],
            &[
                "report",
                "--interval",
                "60",
                "--duration",
                "365d",
                "--format",
                "jsonl",
                "--out",
                "f",
            ],
        ] {
            assert_eq!(capture(words), saved, "{words:?}");
        }
    }

    #[test]
    fn watch_is_a_report_every_five_seconds() {
        let watch = CaptureArgs {
            command: "watch",
            interval: Some(5),
            duration: None,
            default_duration: false,
            ..one_report()
        };
        assert_eq!(capture(&["watch"]), watch);
        assert_eq!(capture(&["watch", "--system"]), watch);
        assert_eq!(capture(&["watch", "--interval", "1s"]).interval, Some(1));
        assert_eq!(capture(&["watch", "--duration", "60"]).duration, Some(60));
        // The older reports have no intervals, and must end.
        for (words, duration) in [
            (&["watch", "--group-by", "cgroup"][..], 86_400),
            (
                &[
                    "watch",
                    "--kcrypto-profile",
                    "request-lifecycle",
                    "--duration",
                    "9",
                ],
                9,
            ),
        ] {
            let command = command(words).expect("valid");
            assert!(
                matches!(command, Command::ReportLive { duration: Some(seconds), .. } if seconds == duration),
                "{command:?}"
            );
        }
        refused(&["watch", "extra"]);
        refused(&["watch", "--format", "json"]);
        refused(&["watch", "--require-ready", "--session-out", "f"]);
    }

    #[test]
    fn filters_repeat_and_have_short_forms() {
        let filter = capture(&[
            "report",
            "--pid",
            "7",
            "--filter-pid=8",
            "--cgroup",
            "/system.slice",
            "--filter-algorithm",
            "*aes*",
        ])
        .filter;
        let described = filter.describe();
        assert_eq!(described["pid"], ["7", "8"]);
        assert_eq!(described["cgroup"], ["/system.slice"]);
        assert_eq!(described["algorithm"], ["*aes*"]);
        for (words, reason) in [
            (
                &["report", "--pid", "x"][..],
                "--filter-pid 'x' is not a number",
            ),
            (
                &["report", "--filter-comm", "0123456789abcdef"],
                "use '0123456789abcde'",
            ),
            (&["report", "--filter-cgroup-id", "0"], "is not a cgroup ID"),
            (
                &["report", "--filter-pod", "x"],
                "there is --filter- with algorithm, cgroup,",
            ),
            (&["report", "--unit", "x"], "use --filter-service"),
            (&["watch", "--cgroup-id", "7"], "use --filter-cgroup-id"),
            (&["watch", "--comm", "sh"], "use --filter-comm"),
        ] {
            let why = refused(words);
            assert!(why.contains(reason), "{words:?}: {why}");
        }
    }

    #[test]
    fn a_file_is_shown_and_can_be_filtered() {
        let mut filter = Filter::default();
        filter.add("uid", "0").expect("valid");
        assert_eq!(
            command(&["report", "s.jsonl", "--wide", "--filter-uid", "0"]).expect("valid"),
            Command::Report {
                file: PathBuf::from("s.jsonl"),
                view: View {
                    wide: true,
                    ..View::default()
                },
                filter,
            }
        );
        let stdin = command(&["report", "-"]).expect("valid");
        assert!(matches!(stdin, Command::Report { file, .. } if file.ends_with("dev/stdin")));
        let odd = command(&["report", "--", "--odd"]).expect("valid");
        assert!(matches!(odd, Command::Report { file, .. } if file.ends_with("--odd")));
        assert!(refused(&["report", "a", "b"]).contains("`diff` compares two"));
        for option in OF_CAPTURES {
            let words = match WITHOUT_VALUE.iter().any(|names| names[0] == option) {
                true => vec!["report", "f", option],
                false => vec![
                    "report",
                    "f",
                    option,
                    match option {
                        "--format" => "jsonl",
                        "--source" => "kernel-crypto",
                        "--kcrypto-profile" => "api-returns",
                        "--group-by" => "none",
                        "--metrics-file" => "k.prom",
                        _ => "5",
                    },
                ],
            };
            let why = refused(&words);
            assert!(why.contains("a FILE is only shown"), "{words:?}: {why}");
        }
    }

    #[test]
    fn the_options_of_run_end_where_the_command_begins() {
        let run = |words: &[&str]| match command(words).expect("valid") {
            Command::Run { capture, argv } => (capture, argv),
            other => panic!("{other:?}"),
        };
        let (capture, argv) = run(&["run", "-o", "f", "--", "ls", "--help", "-v"]);
        assert_eq!(argv, ["ls", "--help", "-v"]);
        assert_eq!(capture.out, Some(PathBuf::from("f")));
        assert_eq!((capture.interval, capture.duration), (None, None));
        let (capture, argv) = run(&["run", "--json", "-o", "f", "sh", "--", "--json"]);
        assert_eq!(
            (capture.tables, argv),
            (None, vec!["sh".into(), "--".into(), "--json".into()])
        );
        for words in [
            &["run"][..],
            &["run", "--"],
            &["run", ""],
            &["run", "--duration", "5", "ls"],
            &["run", "--interval", "5", "ls"],
            &["run", "--format", "json", "ls"],
            &["run", "--json", "ls"],
            &["run", "--cgroup", "/a", "ls"],
            &["run", "--filter-service", "a", "ls"],
            &["run", "--group-by", "cgroup", "ls"],
        ] {
            refused(words);
        }
    }

    #[test]
    fn diff_wants_two_files() {
        let command = command(&["diff", "--all", "old", "-"]).expect("valid");
        assert!(
            matches!(&command, Command::Diff { old, new, view, .. }
                if old.ends_with("old") && new.ends_with("stdin") && view.all),
            "{command:?}"
        );
        for words in [
            &["diff", "old"][..],
            &["diff", "a", "b", "c"],
            &["diff", "-", "-"],
            &["diff", "a", "b", "--duration", "5"],
            &["diff", "a", "b", "-o", "f"],
            &["diff", "a", "b", "--wide"],
            &["diff", "a", "b", "-v"],
        ] {
            refused(words);
        }
    }

    #[test]
    fn values_are_checked() {
        for words in [
            &["report", "--duration"][..],
            &["report", "--duration", "0"],
            &["report", "--duration", "366d"],
            &["report", "--duration", "nope"],
            &["report", "--duration="],
            &["report", "--duration", "5", "--duration", "6"],
            &["report", "-o", "a", "--out", "b"],
            &["report", "--interval", "86401"],
            &["report", "--interval", "0"],
            &["report", "--out", "--wide"],
            &["report", "--out", "-v"],
            &["report", "--out", "-"],
            // A second start would find a file that it cannot continue.
            &["watch", "--out", "f"],
            &["report", "--filter-result", "EBADMESSAGE"],
            &["report", "--wide=yes"],
            &["report", "--source", "openssl"],
            &["report", "--format", "xml"],
            &["report", "--json", "--format", "human"],
            &["report", "--json", "--wide"],
            &["report", "--kcrypto-profile", "other"],
            &["report", "--group-by", "pod"],
            &["report", "-x"],
        ] {
            refused(words);
        }
    }

    #[test]
    fn a_result_has_a_known_name() {
        for name in ["ok", "error", "queued", "EBADMSG", "errno 1000", "E*"] {
            command(&["report", "f", "--filter-result", name]).expect(name);
        }
    }

    #[test]
    fn older_reports_keep_their_options() {
        let older = |words: &[&str]| match command(words).expect("valid") {
            Command::ReportLive {
                duration,
                format,
                filter,
                filter_cgroup_id,
                ..
            } => (duration, format, filter, filter_cgroup_id),
            other => panic!("{words:?}: {other:?}"),
        };
        let none = FilterArgs::default;
        assert_eq!(
            older(&[
                "report",
                "--system",
                "--format",
                "json",
                "--expose-stack-ips"
            ]),
            (None, ReportFormat::Json, none(), None)
        );
        let filter = FilterArgs {
            pid: Some(7),
            uid: Some(0),
            comm: Some("curl".to_owned()),
        };
        assert_eq!(
            older(&[
                "report",
                "--format",
                "json",
                "--filter-pid",
                "7",
                "--filter-uid",
                "0",
                "--filter-comm",
                "curl",
                "--duration",
                "24h",
            ]),
            (Some(86_400), ReportFormat::Json, filter, None)
        );
        assert_eq!(
            older(&[
                "report",
                "--format",
                "workload-json",
                "--filter-cgroup-id",
                "42"
            ]),
            (None, ReportFormat::WorkloadJson, none(), Some(42))
        );
        assert_eq!(
            older(&["report", "--json", "--kcrypto-profile", "request-lifecycle"]).1,
            ReportFormat::Jsonl
        );
        for (words, because) in [
            (&["--interval", "5"][..], "--interval cannot be combined"),
            (&["--wide"], "--wide and --all cannot be combined"),
            (&["--duration", "2d"], "--duration can be at most 24h"),
            (
                &["--filter-driver", "x"],
                "--filter-driver cannot be combined",
            ),
            (
                &["--pid", "1", "--pid", "2"],
                "--filter-pid may occur only once",
            ),
            (&["--filter-comm", "a*"], "'*' in --filter-comm"),
            (&["--group-by", "cgroup"], "need --format human"),
            (&["--filter-cgroup-id", "7"], "need --format human"),
        ] {
            let words = [&["report", "--format", "json"], words].concat();
            let why = refused(&words);
            assert!(why.contains(because), "{words:?}: {why}");
        }
        for words in [
            &["report", "--expose-stack-ips"][..],
            &["report", "--json", "--expose-stack-ips"],
            &["report", "--format", "workload-json", "--filter-pid", "7"],
            &[
                "report",
                "--group-by",
                "cgroup",
                "--kcrypto-profile",
                "request-lifecycle",
            ],
            &["report", "--workload-metadata", "m", "--out", "m"],
        ] {
            refused(words);
        }
    }

    #[test]
    fn readiness_needs_a_file_for_its_session() {
        let ready = ["report", "--require-ready", "--session-out", "raw.json"];
        for extra in [
            &[][..],
            &["--format", "json"],
            &["--format", "workload-json"],
            &["--group-by", "cgroup"],
            &["--exclude-selftest"],
            &["--format", "json", "--exclude-selftest"],
            &["--out", "view.json"],
        ] {
            let command = command(&[&ready, extra].concat()).expect("valid");
            assert!(
                matches!(
                    command,
                    Command::ReportLive {
                        require_ready: true,
                        session_out: Some(_),
                        ..
                    }
                ),
                "{extra:?}"
            );
        }
        for extra in [
            &["--json"][..],
            &["--kcrypto-profile", "request-lifecycle"],
            &["--group-by", "cgroup", "--exclude-selftest"],
            &["--filter-cgroup-id", "42", "--exclude-selftest"],
            &["--out", "raw.json"],
            &["--out", "./raw.json"],
            &["--out", "raw.json/view"],
            &["--workload-metadata", "raw.json"],
        ] {
            refused(&[&ready, extra].concat());
        }
        refused(&["report", "--require-ready"]);
        refused(&["report", "--session-out", "raw.json"]);
        refused(&["report", "--exclude-selftest"]);
    }
}
