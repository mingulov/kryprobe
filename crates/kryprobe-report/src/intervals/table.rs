// SPDX-License-Identifier: GPL-3.0-or-later
//! The one table for rows of a capture.

use super::{Calls, Interval, loss_text};
use crate::live_render::SOFTIRQ_CALLER;
use crate::sanitize_cell;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

/// Rows of a table that is not asked for in full.
const ROWS_MAX: usize = 30;
/// So many processes of one row are told apart.
const PROCESSES_MAX: usize = 100_000;
/// Longest cell that the columns make room for: the kernel's own limit for
/// names. A longer one in a damaged file only moves the rest of its line.
const WIDTH_MAX: usize = 128;

/// How much a table shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct View {
    /// More columns.
    pub wide: bool,
    /// All rows, each process for itself, and calls inside other calls.
    pub all: bool,
    /// Facts about the capture itself.
    pub verbose: bool,
}

/// Rows added up for a table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Totals {
    view: View,
    rows: BTreeMap<Key, Sum>,
    /// Calls and bytes of all rows that are not inside others.
    pub(super) calls: u64,
    pub(super) bytes: u64,
    inner_calls: u64,
}

/// What rows of the table differ in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    /// Cells of all columns but the number of the process, calls and bytes.
    cells: Vec<String>,
    /// Process ID and start time, when each process has its own row.
    process: Option<(u32, Option<u64>)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Sum {
    calls: u64,
    /// Rows without a number of bytes.
    unknown_bytes: bool,
    bytes: u64,
    processes: HashSet<(u32, Option<u64>)>,
}

impl Totals {
    pub(super) fn new(view: View) -> Self {
        Self {
            view,
            ..Self::default()
        }
    }

    pub(super) fn add(&mut self, rows: &[Calls]) {
        for row in rows {
            if row.is_outer() {
                self.calls = self.calls.saturating_add(row.calls);
                self.bytes = self.bytes.saturating_add(row.bytes.unwrap_or(0));
            } else {
                self.inner_calls = self.inner_calls.saturating_add(row.calls);
                if !self.view.all {
                    continue;
                }
            }
            let process = (row.tgid, row.process_start_ns);
            let key = Key {
                cells: cells(row, self.view),
                process: self.view.all.then_some(process),
            };
            let sum = self.rows.entry(key).or_default();
            sum.calls = sum.calls.saturating_add(row.calls);
            sum.unknown_bytes |= row.bytes.is_none();
            sum.bytes = sum.bytes.saturating_add(row.bytes.unwrap_or(0));
            if row.context != "softirq" && sum.processes.len() < PROCESSES_MAX {
                sum.processes.insert(process);
            }
        }
    }

    /// The most frequent calls first.
    pub(super) fn render(&self) -> String {
        let mut rows: Vec<_> = self.rows.iter().collect();
        rows.sort_by(|a, b| b.1.calls.cmp(&a.1.calls).then_with(|| a.0.cmp(b.0)));
        let shown = if self.view.all { rows.len() } else { ROWS_MAX };
        let hidden = rows.split_off(shown.min(rows.len()));
        let mut out = String::new();
        if rows.is_empty() {
            out.push_str("  no calls\n");
        } else {
            let mut table = vec![head(self.view)];
            table.extend(rows.iter().map(|(key, sum)| line(key, sum)));
            out.push_str(&aligned(&table));
        }
        if !hidden.is_empty() {
            let calls = (hidden.iter()).fold(0u64, |all, (_, sum)| all.saturating_add(sum.calls));
            let _ = writeln!(
                out,
                "  and {} more rows with {calls} calls (--all shows them)",
                hidden.len()
            );
        }
        if self.inner_calls > 0 && !self.view.all {
            let _ = writeln!(
                out,
                "  {} calls that the kernel made inside these are not shown (--all shows them)",
                self.inner_calls
            );
        }
        out
    }
}

fn head(view: View) -> Vec<String> {
    let columns: &[&str] = if view.wide {
        &[
            "COMMAND",
            "PID",
            "UID",
            "SERVICE",
            "FAMILY",
            "ALGORITHM",
            "DRIVER",
            "KEY",
            "OPERATION",
            "RESULT",
            "ORIGIN",
            "CALLS",
            "BYTES",
        ]
    } else {
        &[
            "COMMAND",
            "PID",
            "ALGORITHM",
            "KEY",
            "OPERATION",
            "RESULT",
            "ORIGIN",
            "CALLS",
            "BYTES",
        ]
    };
    columns.iter().map(|&column| column.to_owned()).collect()
}

/// Cells of a row, without process ID, calls and bytes.
fn cells(row: &Calls, view: View) -> Vec<String> {
    let softirq = row.context == "softirq";
    let command = match &row.program {
        Some(program) if view.wide && !softirq => program.clone(),
        _ if view.all && !softirq => row.comm.clone().unwrap_or_else(|| "?".to_owned()),
        _ => command(row),
    };
    let algorithm = row.algorithm.clone();
    let mut origin = match (row.origin.as_deref(), &row.origin_function) {
        (Some("other"), Some(function)) => format!("{function}()"),
        (Some(origin), _) => origin.to_owned(),
        (None, _) => "unknown".to_owned(),
    };
    if !row.is_outer() {
        origin.push_str(", inner");
    }
    let result = row.error.as_ref().unwrap_or(&row.result).clone();
    let narrow = [key_bits(row), row.operation.clone(), result, origin];
    let mut cells = vec![command];
    if view.wide {
        cells.push(if softirq {
            "-".to_owned()
        } else {
            row.uid.to_string()
        });
        cells.push(place(row));
        cells.push(row.family.clone());
        cells.push(algorithm);
        cells.push(row.driver.clone().unwrap_or_else(|| "-".to_owned()));
    } else {
        cells.push(algorithm);
    }
    cells.extend(narrow);
    cells.iter().map(|cell| sanitize_cell(cell)).collect()
}

fn line(key: &Key, sum: &Sum) -> Vec<String> {
    let mut line = key.cells.clone();
    let mut processes = sum.processes.iter();
    let process = match (processes.next(), processes.len()) {
        (None, _) => "-".to_owned(),
        (Some((pid, _)), 0) => pid.to_string(),
        (Some(_), more) => format!("{} PIDs", more + 1),
    };
    line.insert(1, process);
    line.push(sum.calls.to_string());
    line.push(if sum.unknown_bytes {
        "?".to_owned()
    } else {
        sum.bytes.to_string()
    });
    line
}

/// The name that people know a caller by.
pub(super) fn command(row: &Calls) -> String {
    if row.context == "softirq" {
        return SOFTIRQ_CALLER.to_owned();
    }
    let name = row.process.as_deref().or(row.comm.as_deref());
    match name.map(|name| (name, name.split_once('/'))) {
        // Such as kworker/3:1 and ksoftirqd/3: one for each CPU, or more.
        Some((_, Some((group, _)))) if row.context == "kthread" => format!("{group}/*"),
        Some((name, _)) => name.to_owned(),
        None => "?".to_owned(),
    }
}

/// Container, service or cgroup of a row.
fn place(row: &Calls) -> String {
    match (&row.container, &row.service, &row.cgroup_path) {
        (Some(container), _, _) => container.chars().take(12).collect(),
        (None, Some(service), _) => service.clone(),
        (None, None, Some(path)) => path.clone(),
        (None, None, None) => "-".to_owned(),
    }
}

/// Size of the key in bits, `?` when it is unknown, `-` without a key.
fn key_bits(row: &Calls) -> String {
    const KEYED_HASHES: [&str; 9] = [
        "hmac(",
        "cmac(",
        "xcbc(",
        "cbcmac(",
        "vmac",
        "poly1305",
        "ghash",
        "polyval",
        "michael_mic",
    ];
    if let Some(bytes) = row.key_bytes {
        return (u64::from(bytes) * 8).to_string();
    }
    let keyed = match row.family.as_str() {
        "skcipher" | "aead" | "akcipher" => !row.algorithm.contains("null"),
        "ahash" | "shash" => (KEYED_HASHES.iter()).any(|name| row.algorithm.starts_with(name)),
        _ => false,
    };
    if keyed { "?" } else { "-" }.to_owned()
}

/// Lines with columns; the last two are numbers, whose ends line up.
fn aligned(table: &[Vec<String>]) -> String {
    let columns = table.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0usize; columns];
    for row in table {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count()).min(WIDTH_MAX);
        }
    }
    let mut out = String::new();
    for row in table {
        let mut line = String::from("  ");
        for (column, (cell, width)) in row.iter().zip(&widths).enumerate() {
            if column + 2 >= columns {
                let _ = write!(line, "{cell:>width$}  ");
            } else {
                let _ = write!(line, "{cell:<width$}  ");
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// One interval as text: a heading and its rows, busiest first.
#[must_use]
pub fn render_interval(interval: &Interval, rows: &[Calls], view: View) -> String {
    let mut totals = Totals::new(view);
    totals.add(rows);
    let mut out = format!(
        "{} .. {}  {} calls{}\n",
        interval.start_time,
        interval.end_time,
        totals.calls,
        if interval.complete {
            ""
        } else {
            ", incomplete"
        }
    );
    for loss in &interval.loss {
        let _ = writeln!(out, "  missing: {}", loss_text(&loss.reason, loss.count));
    }
    out.push_str(&totals.render());
    if interval.filtered_calls > 0 {
        let _ = writeln!(
            out,
            "  {} other calls do not match the filter",
            interval.filtered_calls
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::reader::tests::row;
    use super::*;

    const ALL: View = View {
        wide: false,
        all: true,
        verbose: false,
    };

    fn table(rows: &[Calls], view: View) -> String {
        let mut totals = Totals::new(view);
        totals.add(rows);
        totals.render()
    }

    #[test]
    fn processes_with_one_name_share_a_row() {
        let mut rows = vec![row("curl", 5), row("curl", 6), row("sshd", 3)];
        rows[1].tgid = 43;
        assert_eq!(
            table(&rows, View::default()),
            "  COMMAND  PID      ALGORITHM  KEY  OPERATION  RESULT  ORIGIN  CALLS  BYTES\n  \
               curl     2 PIDs   cbc(aes)   ?    encrypt    ok      af_alg     11    176\n  \
               sshd     42       cbc(aes)   ?    encrypt    ok      af_alg      3     48\n"
                .replace("2 PIDs   ", "2 PIDs  ")
                .replace("PID      ", "PID     ")
                .replace("42       ", "42      ")
        );
        let all = table(&rows, ALL);
        assert!(all.contains("curl     43 ") && all.contains("curl     42 "));
    }

    #[test]
    fn a_long_table_says_what_it_leaves_out() {
        let rows: Vec<_> = (0..33).map(|n| row(&format!("c{n:02}"), 2)).collect();
        let text = table(&rows, View::default());
        assert_eq!(text.lines().count(), 1 + 30 + 1);
        assert!(text.ends_with("  and 3 more rows with 6 calls (--all shows them)\n"));
        assert_eq!(table(&rows, ALL).lines().count(), 1 + 33);
    }

    #[test]
    fn calls_inside_calls_are_not_added() {
        let mut rows = vec![row("curl", 5), row("curl", 5)];
        rows[1].algorithm = "__cbc(aes)".to_owned();
        rows[1].inner = Some(true);
        let text = table(&rows, View::default());
        assert!(!text.contains("__cbc"));
        assert!(text.contains("5 calls that the kernel made inside these are not shown"));
        let text = table(&rows, ALL);
        assert!(text.contains("__cbc(aes)") && text.contains("af_alg, inner"));
    }

    #[test]
    fn a_failed_call_shows_its_error_and_a_known_key_its_bits() {
        let mut row = row("curl", 5);
        (row.result, row.error) = ("error".to_owned(), Some("EBADMSG".to_owned()));
        row.key_bytes = Some(32);
        (row.origin, row.origin_function) = (Some("other".to_owned()), Some("smb3".to_owned()));
        row.bytes = None;
        let text = table(&[row], View::default());
        let cells: Vec<_> = text.lines().nth(1).expect("row").split("  ").collect();
        let cells: Vec<_> = (cells.iter().map(|cell| cell.trim()))
            .filter(|cell| !cell.is_empty())
            .collect();
        assert_eq!(
            cells,
            [
                "curl", "42", "cbc(aes)", "256", "encrypt", "EBADMSG", "smb3()", "5", "?"
            ]
        );
    }

    #[test]
    fn a_plain_hash_has_no_key_and_an_hmac_an_unknown_one() {
        let mut row = row("curl", 5);
        row.family = "shash".to_owned();
        for (algorithm, key) in [("sha256", "-"), ("hmac(sha256)", "?")] {
            row.algorithm = algorithm.to_owned();
            assert_eq!(key_bits(&row), key);
        }
    }

    #[test]
    fn kernel_threads_of_one_kind_share_a_name() {
        let mut row = row("kworker/3:1H", 5);
        assert_eq!(command(&row), "kworker/3:1H", "a program can have any name");
        row.context = "kthread".to_owned();
        assert_eq!(command(&row), "kworker/*");
    }

    #[test]
    fn the_wide_table_has_program_service_and_driver() {
        let mut row = row("curl", 5);
        row.program = Some("/usr/bin/curl".to_owned());
        row.service = Some("web.service".to_owned());
        let view = View {
            wide: true,
            ..View::default()
        };
        let text = table(std::slice::from_ref(&row), view);
        for cell in ["/usr/bin/curl", "web.service", "cbc-aes-aesni", "skcipher"] {
            assert!(text.contains(cell), "{cell}\n{text}");
        }
        row.container = Some("0123456789abcdef".to_owned());
        assert_eq!(place(&row), "0123456789ab");
    }
}
