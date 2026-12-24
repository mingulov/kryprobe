// SPDX-License-Identifier: GPL-3.0-or-later
//! Numbers for monitoring systems: a text file for Prometheus, and OTLP.

use super::table::{Column, Totals};
use super::{Calls, Interval, LossReason, Start};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// What makes a series. No process IDs and no names of commands: each new value
/// is a series for ever.
const LABELS: [(&str, Column); 6] = [
    ("algorithm", Column::Algorithm),
    ("key_bits", Column::Key),
    ("operation", Column::Operation),
    ("result", Column::Result),
    ("origin", Column::OriginKind),
    ("service", Column::KindOfPlace),
];
const COLUMNS: &[Column] = &[
    LABELS[0].1,
    LABELS[1].1,
    LABELS[2].1,
    LABELS[3].1,
    LABELS[4].1,
    LABELS[5].1,
];
/// Every user can invent algorithm names and start services, so there is a limit.
/// Then calls of more series have `(other)` as service, and after as many again in
/// all labels.
const SERIES_MAX: usize = 5000;

/// Names of the two tables in the label `api`.
const APIS: [&str; 2] = ["crypto-api", "library"];

/// Totals since the capture began.
#[derive(Debug, Clone)]
pub struct Metrics {
    start: Start,
    tables: [Totals; 2],
    intervals: u64,
    incomplete: u64,
    /// Known numbers of what is missing, by reason.
    loss: BTreeMap<LossReason, u64>,
    /// Functions that this kernel does not let KryProbe observe.
    unobservable: BTreeSet<String>,
    /// End of the last interval, or begin of the capture.
    end_unix_ns: u64,
}

impl Metrics {
    /// For a capture that begins.
    #[must_use]
    pub fn new(start: Start) -> Self {
        let table = || Totals::of_series(COLUMNS, SERIES_MAX);
        let unobservable = (start.library.iter())
            .flat_map(|library| &library.functions_unavailable)
            .chain(&start.hooks_unavailable);
        Self {
            unobservable: unobservable.cloned().collect(),
            end_unix_ns: unix_ns(&start.time).unwrap_or(0),
            start,
            tables: [table(), table()],
            intervals: 0,
            incomplete: 0,
            loss: BTreeMap::new(),
        }
    }

    /// Adds a finished interval.
    pub fn add(&mut self, interval: &Interval, rows: &[Calls], library_rows: &[Calls]) {
        self.tables[0].add(rows);
        self.tables[1].add(library_rows);
        self.intervals += 1;
        self.incomplete += u64::from(!interval.complete);
        for loss in &interval.loss {
            let sum = self.loss.entry(loss.reason.clone()).or_default();
            // Without a number it is at least one, and never nothing.
            *sum = loss.reason.together(*sum, loss.count.unwrap_or(1));
        }
        let library = interval.library.iter();
        (self.unobservable)
            .extend(library.flat_map(|library| library.functions_unavailable.iter().cloned()));
        self.end_unix_ns = unix_ns(&interval.end_time).unwrap_or(self.end_unix_ns);
    }

    /// The text format of Prometheus, for the textfile collector of
    /// `node_exporter`.
    #[must_use]
    pub fn prometheus(&self) -> String {
        let mut out = String::new();
        let mut metric = |name: &str, kind: &str, help: &str, lines: &[(String, String)]| {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for (labels, value) in lines {
                let _ = writeln!(out, "{name}{labels} {value}");
            }
        };
        let one = |value: u64| [(String::new(), value.to_string())];
        let start = &self.start;
        let word = |value: &Option<String>| value.clone().unwrap_or_else(|| "unknown".to_owned());
        metric(
            "kryprobe_info",
            "gauge",
            "Version of KryProbe, kernel and FIPS mode of the kernel.",
            &[(
                labels(&[
                    ("version", &start.version),
                    ("kernel", &start.kernel),
                    ("fips", &word(&start.fips)),
                ]),
                "1".to_owned(),
            )],
        );
        let series = |bytes: bool| -> Vec<(String, String)> {
            let mut lines = Vec::new();
            for (api, table) in APIS.iter().zip(&self.tables) {
                for (cells, calls, known_bytes) in table.numbers() {
                    let value = if bytes { known_bytes } else { Some(calls) };
                    let Some(value) = value else { continue };
                    let mut all = vec![("api", *api)];
                    all.extend(names(cells));
                    lines.push((labels(&all), value.to_string()));
                }
            }
            lines
        };
        metric(
            "kryprobe_calls_total",
            "counter",
            "Calls to the crypto of the kernel since the capture began, without calls inside others.",
            &series(false),
        );
        metric(
            "kryprobe_bytes_total",
            "counter",
            "Bytes of these calls, as far as the kernel tells them.",
            &series(true),
        );
        metric(
            "kryprobe_intervals_total",
            "counter",
            "Finished intervals of the capture.",
            &one(self.intervals),
        );
        metric(
            "kryprobe_incomplete_intervals_total",
            "counter",
            "Intervals in which something is missing.",
            &one(self.incomplete),
        );
        let missing: Vec<_> = (self.loss.iter())
            .map(|(reason, count)| (labels(&[("reason", reason.as_str())]), count.to_string()))
            .collect();
        metric(
            "kryprobe_missing_total",
            "counter",
            "What is missing, by reason, as far as it can be counted.",
            &missing,
        );
        metric(
            "kryprobe_unobservable_functions",
            "gauge",
            "Functions that KryProbe knows, and that this kernel does not have or does not show.",
            &one(self.unobservable.len() as u64),
        );
        metric(
            "kryprobe_last_interval_timestamp_seconds",
            "gauge",
            "End of the last finished interval, or begin of the capture.",
            &one(self.end_unix_ns / 1_000_000_000),
        );
        out
    }
}

/// The names of the labels with the cells of a row, in words of such systems.
fn names(cells: &[String]) -> impl Iterator<Item = (&'static str, &str)> {
    let cells = cells.iter().map(|cell| match cell.as_str() {
        "?" => "unknown",
        // Without a value, for example without a key.
        "-" => "",
        cell => cell,
    });
    LABELS.iter().map(|(name, _)| *name).zip(cells)
}

fn labels(pairs: &[(&str, &str)]) -> String {
    let pairs = pairs.iter().map(|(name, value)| {
        let value = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("{name}=\"{}\"", value.replace('\n', "\\n"))
    });
    format!("{{{}}}", pairs.collect::<Vec<_>>().join(","))
}

/// One finished interval as a line of OTLP in JSON, as the `otlpjsonfile`
/// receiver of the OpenTelemetry collector reads it.
#[must_use]
pub fn otlp_line(
    start: &Start,
    interval: &Interval,
    rows: &[Calls],
    library_rows: &[Calls],
) -> String {
    let mut metrics = Metrics::new(start.clone());
    metrics.add(interval, rows, library_rows);
    let end = metrics.end_unix_ns;
    let begin = unix_ns(&interval.start_time).unwrap_or(end);
    let point = |attributes: Vec<Value>, value: u64| {
        json!({
            "attributes": attributes,
            "startTimeUnixNano": begin.to_string(),
            "timeUnixNano": end.to_string(),
            "asInt": value.to_string(),
        })
    };
    let (mut calls, mut bytes) = (Vec::new(), Vec::new());
    for (api, table) in APIS.iter().zip(&metrics.tables) {
        for (cells, count, known_bytes) in table.numbers() {
            let mut attributes = vec![attribute("kryprobe.api", api)];
            attributes.extend(
                names(cells)
                    .filter(|(_, value)| !value.is_empty())
                    .map(|(name, value)| attribute(&format!("kryprobe.{name}"), value)),
            );
            if let Some(known_bytes) = known_bytes {
                bytes.push(point(attributes.clone(), known_bytes));
            }
            calls.push(point(attributes, count));
        }
    }
    let missing: Vec<_> = (metrics.loss.iter())
        .map(|(reason, count)| point(vec![attribute("kryprobe.reason", reason.as_str())], *count))
        .collect();
    let sum = |name: &str, unit: &str, about: &str, points: Vec<Value>| {
        // 1 is `AGGREGATION_TEMPORALITY_DELTA`.
        json!({
            "name": name, "unit": unit, "description": about,
            "sum": {"aggregationTemporality": 1, "isMonotonic": true, "dataPoints": points},
        })
    };
    let mut resource = vec![
        attribute("service.name", "kryprobe"),
        attribute("service.version", &start.version),
        attribute("os.type", "linux"),
        attribute("os.version", &start.kernel),
    ];
    resource.extend(start.host.as_ref().map(|host| attribute("host.name", host)));
    let line = json!({"resourceMetrics": [{
        "resource": {"attributes": resource},
        "scopeMetrics": [{
            "scope": {"name": "kryprobe", "version": start.version},
            "metrics": [
                sum("kryprobe.calls", "{call}",
                    "Calls to the crypto of the kernel, without calls inside others", calls),
                sum("kryprobe.bytes", "By", "Bytes of these calls", bytes),
                sum("kryprobe.incomplete_intervals", "{interval}",
                    "Intervals in which something is missing",
                    vec![point(Vec::new(), metrics.incomplete)]),
                // No sum: intervals can name the same hooks and keys again.
                {
                    "name": "kryprobe.missing", "unit": "{event}",
                    "description": "What is missing in this interval at least",
                    "gauge": {"dataPoints": missing},
                },
            ],
        }],
    }]});
    line.to_string()
}

fn attribute(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

/// `2026-12-24T17:26:48Z` as nanoseconds since 1970.
fn unix_ns(utc: &str) -> Option<u64> {
    let digits: Vec<u64> = (utc.strip_suffix('Z')?)
        .split(['-', 'T', ':'])
        .map(|part| part.parse().ok())
        .collect::<Option<_>>()?;
    let [year, month, day, hour, minute, second] = digits[..] else {
        return None;
    };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || !(1970..3000).contains(&year) {
        return None;
    }
    // Days since 1 March of the year 0, so that a leap day is the last one of a
    // year.
    let (years, months) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days =
        years * 365 + years / 4 - years / 100 + years / 400 + (months * 153 + 2) / 5 + day - 1;
    let seconds = days.checked_sub(719_468)? * 86_400 + hour * 3600 + minute * 60 + second;
    seconds.checked_mul(1_000_000_000)
}

#[cfg(test)]
mod tests {
    use super::super::reader::tests::row;
    use super::super::{IntervalRecord, Loss};
    use super::*;

    #[test]
    fn times_are_converted_exactly() {
        let seconds = |utc| unix_ns(utc).map(|ns| ns / 1_000_000_000);
        // From `date -u -d TIME +%s`.
        assert_eq!(seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(seconds("2024-02-29T23:59:59Z"), Some(1_709_251_199));
        assert_eq!(seconds("2026-12-24T17:26:48Z"), Some(1_798_133_208));
        assert_eq!(seconds("2100-03-01T00:00:00Z"), Some(4_107_542_400));
        for wrong in [
            "",
            "now",
            "2026-13-01T00:00:00Z",
            "2026-12-24 17:26:48",
            "2026-12-24Z",
        ] {
            assert_eq!(unix_ns(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn labels_cannot_be_broken_by_a_name() {
        assert_eq!(labels(&[("a", "x\"\\\ny")]), "{a=\"x\\\"\\\\\\ny\"}");
    }

    /// Any user can invent names of algorithms and services.
    #[test]
    fn there_is_a_limit_for_series() {
        let mut table = Totals::of_series(COLUMNS, 3);
        let many: Vec<_> = (0..10)
            .map(|n| {
                let mut row = row("curl", 2);
                row.algorithm = format!("invented-{n}");
                row
            })
            .collect();
        table.add(&many);
        table.add(&many[..1]);
        let series: Vec<_> = table.numbers().collect();
        assert_eq!(series.len(), 7);
        assert_eq!(series.iter().map(|(_, calls, _)| calls).sum::<u64>(), 22);
        // First only the service is given up: a new algorithm is seen.
        let known = series.iter().find(|(cells, ..)| cells[0] == "invented-5");
        assert_eq!(known.expect("its name").0.last().expect("cells"), "(other)");
        let other = series.iter().find(|(cells, ..)| cells[0] == "(other)");
        assert_eq!(other.expect("one row for the rest").1, 8);
    }

    #[test]
    fn a_session_has_no_series_of_its_own() {
        let mut table = Totals::of_series(COLUMNS, 100);
        let in_service = |service: &str| {
            let mut row = row("curl", 2);
            row.service = Some(service.to_owned());
            row
        };
        table.add(&[
            in_service("session-5.scope"),
            in_service("session-61.scope"),
            in_service("run-r0f3a.service"),
            in_service("run-u12.service"),
            in_service("nginx-main.service"),
        ]);
        let services: Vec<_> = (table.numbers())
            .map(|(cells, ..)| cells.last().expect("a service").clone())
            .collect();
        assert_eq!(
            services,
            ["nginx-main.service", "run-*.service", "session-*.scope"]
        );
    }

    #[test]
    fn a_loss_is_never_nothing_and_the_same_hooks_count_once() {
        let mut interval = crate::intervals::reader::tests::interval_with_library();
        let loss = |reason, count| Loss { reason, count };
        interval.loss = vec![
            loss(LossReason::HooksNotAttached, Some(2)),
            loss(LossReason::ProbesStillRunning, None),
            loss(LossReason::SkippedProbes, Some(3)),
        ];
        let IntervalRecord::Start(start) = crate::intervals::reader::tests::start(1, 1) else {
            panic!("a start record");
        };
        let mut metrics = Metrics::new(start);
        // Before the first interval: a rule for old numbers is quiet.
        let begin = "\nkryprobe_last_interval_timestamp_seconds 0\n";
        assert!(!metrics.prometheus().contains(begin));
        metrics.add(&interval, &[], &[]);
        metrics.add(&interval, &[], &[]);
        let text = metrics.prometheus();
        for (reason, count) in [
            ("hooks_not_attached", 2),
            ("probes_still_running", 2),
            ("skipped_probes", 6),
        ] {
            let line = format!("\nkryprobe_missing_total{{reason=\"{reason}\"}} {count}\n");
            assert!(text.contains(&line), "{line} {text}");
        }
    }
}
