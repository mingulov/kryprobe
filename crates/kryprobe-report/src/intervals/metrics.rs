// SPDX-License-Identifier: GPL-3.0-or-later
//! Numbers for monitoring systems: a text file for Prometheus, and OTLP.

use super::table::{Column, Totals};
use super::{Calls, Interval, LossReason, Start};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// What makes a series. No process IDs and no names of commands: each new value
/// is a series for ever.
const LABELS: [(&str, Column); 6] = [
    ("algorithm", Column::Algorithm),
    ("key_bits", Column::Key),
    ("operation", Column::Operation),
    ("result", Column::Result),
    ("origin", Column::OriginKind),
    ("service", Column::Place),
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
/// Calls of more series have `(other)` in all labels.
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
    end_unix_ns: u64,
}

impl Metrics {
    /// For a capture that begins.
    #[must_use]
    pub fn new(start: Start) -> Self {
        let table = || Totals::of_series(COLUMNS, SERIES_MAX);
        Self {
            start,
            tables: [table(), table()],
            intervals: 0,
            incomplete: 0,
            loss: BTreeMap::new(),
            end_unix_ns: 0,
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
            *sum = sum.saturating_add(loss.count.unwrap_or(0));
        }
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
            "Bytes of these calls. Without a line, the kernel does not tell them.",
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
            "kryprobe_last_interval_timestamp_seconds",
            "gauge",
            "End of the last finished interval.",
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
                sum("kryprobe.missing", "{event}",
                    "What is missing, as far as it can be counted", missing),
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
        assert_eq!(series.len(), 4);
        assert_eq!(series.iter().map(|(_, calls, _)| calls).sum::<u64>(), 22);
        let other = series.iter().find(|(cells, ..)| cells[0] == "(other)");
        assert_eq!(other.expect("one row for the rest").1, 14);
    }
}
