// SPDX-License-Identifier: GPL-3.0-or-later
//! A file that always holds the totals so far, for the textfile collector of
//! `node_exporter`.

use kryprobe_report::intervals::{Calls, Interval, Metrics, Start};
use std::path::{Path, PathBuf};

pub(super) struct MetricsFile {
    path: PathBuf,
    metrics: Metrics,
    /// Why the last write failed.
    failed: Option<String>,
}

impl MetricsFile {
    /// Writes the file for the first time, so that a wrong path is an error at
    /// once.
    pub(super) fn begin(path: &Path, start: Start) -> Result<Self, String> {
        let file = Self {
            path: path.to_owned(),
            metrics: Metrics::new(start),
            failed: None,
        };
        file.replace().map(|()| file)
    }

    /// Adds an interval. A file that cannot be written now is written after the
    /// next one: the numbers are totals.
    pub(super) fn add(&mut self, interval: &Interval, rows: &[Calls], library_rows: &[Calls]) {
        self.metrics.add(interval, rows, library_rows);
        let failed = self.replace().err();
        match (&self.failed, &failed) {
            (None, Some(detail)) => kryprobe_privilege::note!(
                "report: {detail}; the capture goes on and tries again after each interval"
            ),
            (Some(_), None) => kryprobe_privilege::note!("report: the metrics are written again"),
            _ => {}
        }
        self.failed = failed;
    }

    /// Why the file does not have the last numbers.
    pub(super) fn failed(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    fn replace(&self) -> Result<(), String> {
        kryprobe_report::write_metrics_atomic(&self.path, &self.metrics.prometheus())
            .map_err(|err| format!("{}: {err:#}", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start_record() -> Start {
        let line = r#"{"schema":"kryprobe.intervals/v2","session":"s","part":1,"next_seq":1,
            "version":"0.13.0","kernel":"7.4.0","boot_id":"b","time":"2026-12-24T10:00:00Z",
            "monotonic_ns":1,"interval_seconds":60,"duration_seconds":null,"hooks_expected":20,
            "hooks_attached":20,"hooks_unavailable":[],"caller_rows_max":16384,
            "removes_ended_processes":true,"calls_before_start":0}"#;
        serde_json::from_str(line).expect("a start record")
    }

    #[test]
    fn the_file_is_replaced_and_everybody_can_read_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = kryprobe_testkit::TempDir::named("metrics").expect("temporary directory");
        let path = directory.path().join("kryprobe.prom");
        std::fs::write(&path, "old").expect("write");
        MetricsFile::begin(&path, start_record()).expect("writes");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("kryprobe_info{version="), "{text}");
        let mode = std::fs::metadata(&path).expect("file").permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[test]
    fn a_wrong_path_is_an_error_at_once() {
        let missing = Path::new("/nonexistent/kryprobe.prom");
        let refused = MetricsFile::begin(missing, start_record());
        assert!(refused.err().expect("refused").contains("/nonexistent"));
        assert!(MetricsFile::begin(Path::new("/"), start_record()).is_err());
    }
}
