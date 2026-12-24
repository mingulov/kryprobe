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
    /// Lines and columns of the terminal that the text must fit in.
    pub screen: Option<(usize, usize)>,
}

/// A column of a table, without process ID, calls and bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Column {
    Command,
    /// Name of the thread, the only name in files of 0.7 to 0.9.
    Thread,
    Uid,
    Place,
    Family,
    Algorithm,
    Driver,
    /// Of the crypto library.
    Function,
    Key,
    Operation,
    /// With the name of the error.
    Result,
    /// Only whether there was an error.
    Outcome,
    /// With the name of the function.
    Origin,
    /// Only the kind.
    OriginKind,
    /// Whether the calls were made inside other calls.
    Layer,
}

impl Column {
    fn head(self) -> &'static str {
        match self {
            Self::Command | Self::Thread => "COMMAND",
            Self::Uid => "UID",
            Self::Place => "SERVICE",
            Self::Family => "FAMILY",
            Self::Algorithm => "ALGORITHM",
            Self::Driver => "DRIVER",
            Self::Function => "FUNCTION",
            Self::Key => "KEY",
            Self::Operation => "OPERATION",
            Self::Result | Self::Outcome => "RESULT",
            Self::Origin | Self::OriginKind => "ORIGIN",
            Self::Layer => "LAYER",
        }
    }
}

/// Columns of a table for people.
fn columns(view: View) -> &'static [Column] {
    use Column::{Algorithm, Command, Driver, Family, Key, Operation, Origin, Place, Result, Uid};
    if view.wide {
        &[
            Command, Uid, Place, Family, Algorithm, Driver, Key, Operation, Result, Origin,
        ]
    } else {
        &[Command, Algorithm, Key, Operation, Result, Origin]
    }
}

/// The same for the crypto library.
fn library_columns(view: View) -> &'static [Column] {
    use Column::{
        Algorithm, Command, Family, Function, Key, Operation, Origin, Place, Result, Uid,
    };
    if view.wide {
        &[
            Command, Uid, Place, Family, Algorithm, Function, Key, Operation, Result, Origin,
        ]
    } else {
        columns(view)
    }
}

/// The command of calls that the kernel makes for itself, whatever process runs.
const KERNEL_CALLER: &str = "(kernel)";

/// The heading of a table with calls to the crypto library.
pub(super) const LIBRARY_HEADING: &str =
    "Crypto library and public keys, not included in the calls above:";

/// Rows added up for a table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Totals {
    view: View,
    columns: &'static [Column],
    /// Also rows of calls inside other calls.
    with_inner: bool,
    rows: BTreeMap<Key, Sum>,
    /// Calls of all rows that are not inside others.
    pub(super) calls: u64,
    /// Those of `calls` that can be inside others: nobody knows.
    unsorted_calls: u64,
    inner_calls: u64,
    /// Calls that do not match the filter.
    filtered_calls: u64,
    /// The most rows that there is room for on a screen.
    room: Option<usize>,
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
            columns: columns(view),
            with_inner: view.all,
            ..Self::default()
        }
    }

    /// For the crypto library, which has no drivers.
    pub(super) fn of_library(view: View) -> Self {
        Self {
            columns: library_columns(view),
            ..Self::new(view)
        }
    }

    /// All rows, with these columns.
    pub(super) fn with_columns(columns: &'static [Column]) -> Self {
        Self {
            columns,
            with_inner: true,
            ..Self::default()
        }
    }

    /// Mentions so many calls that are in no row.
    pub(super) fn leave_out(&mut self, calls: u64) {
        self.filtered_calls = self.filtered_calls.saturating_add(calls);
    }

    /// Cells and calls of each row.
    pub(super) fn cells_and_calls(&self) -> impl Iterator<Item = (&[String], u64)> {
        (self.rows.iter()).map(|(key, sum)| (&key.cells[..], sum.calls))
    }

    pub(super) fn add(&mut self, rows: &[Calls]) {
        for row in rows {
            if row.is_outer() {
                self.calls = self.calls.saturating_add(row.calls);
                if row.inner.is_none() {
                    self.unsorted_calls = self.unsorted_calls.saturating_add(row.calls);
                }
            } else {
                self.inner_calls = self.inner_calls.saturating_add(row.calls);
                if !self.with_inner {
                    continue;
                }
            }
            let process = (row.tgid, row.process_start_ns);
            let key = Key {
                cells: cells(row, self.columns, self.view),
                process: self.view.all.then_some(process),
            };
            let sum = self.rows.entry(key).or_default();
            sum.calls = sum.calls.saturating_add(row.calls);
            sum.unknown_bytes |= row.bytes.is_none();
            sum.bytes = sum.bytes.saturating_add(row.bytes.unwrap_or(0));
            if !row.is_of_nobody() && sum.processes.len() < PROCESSES_MAX {
                sum.processes.insert(process);
            }
        }
    }

    fn rows_shown(&self) -> usize {
        let limit = if self.view.all { usize::MAX } else { ROWS_MAX };
        (self.rows.len().min(limit)).min(self.room.unwrap_or(limit))
    }

    /// The most frequent calls first.
    pub(super) fn render(&self) -> String {
        let mut rows: Vec<_> = self.rows.iter().collect();
        rows.sort_by(|a, b| b.1.calls.cmp(&a.1.calls).then_with(|| a.0.cmp(b.0)));
        let shown = self.rows_shown();
        let hidden = rows.split_off(shown.min(rows.len()));
        let mut out = String::new();
        if rows.is_empty() {
            out.push_str("  no calls\n");
        } else {
            let mut table = vec![head(self.columns, &["CALLS", "BYTES"])];
            table[0].insert(1, "PID".to_owned());
            table.extend(rows.iter().map(|(key, sum)| line(key, sum)));
            out.push_str(&aligned(&table, 2));
        }
        if !hidden.is_empty() {
            let calls = (hidden.iter()).fold(0u64, |all, (_, sum)| all.saturating_add(sum.calls));
            let _ = writeln!(
                out,
                "  and {} more rows with {calls} calls (--all shows them)",
                hidden.len()
            );
        }
        if self.unsorted_calls > 0 {
            let _ = writeln!(
                out,
                "  {} calls can be parts of others; KryProbe could not tell",
                self.unsorted_calls
            );
        }
        if self.inner_calls > 0 && !self.view.all {
            let _ = writeln!(
                out,
                "  {} calls that the kernel made inside these are not shown (--all shows them)",
                self.inner_calls
            );
        }
        if self.filtered_calls > 0 {
            let _ = writeln!(
                out,
                "  {} other calls do not match the filter",
                self.filtered_calls
            );
        }
        out
    }
}

/// The names of `columns` and then those of the numbers.
pub(super) fn head(columns: &[Column], numbers: &[&str]) -> Vec<String> {
    let names = columns.iter().map(|column| column.head());
    names
        .chain(numbers.iter().copied())
        .map(str::to_owned)
        .collect()
}

/// Cells of a row, without process ID, calls and bytes.
fn cells(row: &Calls, columns: &[Column], view: View) -> Vec<String> {
    let of_nobody = row.is_of_nobody();
    let cell = |column: &Column| match column {
        Column::Command => match &row.program {
            Some(program) if view.wide && !of_nobody => program.clone(),
            _ if view.all && !of_nobody => row.comm.clone().unwrap_or_else(|| "?".to_owned()),
            _ => command(row),
        },
        Column::Thread => short_name(row, row.comm.as_deref()),
        Column::Uid if of_nobody => "-".to_owned(),
        Column::Uid => row.uid.to_string(),
        Column::Place => place(row),
        Column::Family => row.family.clone(),
        Column::Algorithm => row.algorithm.clone(),
        Column::Driver => row.driver.clone().unwrap_or_else(|| "-".to_owned()),
        Column::Function => row.function.clone().unwrap_or_else(|| "-".to_owned()),
        Column::Key => key_bits(row),
        Column::Operation => row.operation.clone(),
        Column::Result => row.error.as_ref().unwrap_or(&row.result).clone(),
        Column::Outcome => row.result.clone(),
        Column::Layer => if row.is_outer() { "outer" } else { "inner" }.to_owned(),
        Column::OriginKind => row.origin.clone().unwrap_or_else(|| "unknown".to_owned()),
        Column::Origin => {
            let origin = match (row.origin.as_deref(), &row.origin_function) {
                (Some("other"), Some(function)) => format!("{function}()"),
                (Some(origin), _) => origin.to_owned(),
                (None, _) => "unknown".to_owned(),
            };
            origin + if row.is_outer() { "" } else { ", inner" }
        }
    };
    let cells = columns.iter().map(cell);
    cells.map(|cell| sanitize_cell(&cell)).collect()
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
    short_name(row, row.process.as_deref().or(row.comm.as_deref()))
}

/// This name of the caller of a row; the same one for kernel threads that do
/// the same work.
fn short_name(row: &Calls, name: Option<&str>) -> String {
    if row.context == "softirq" {
        return SOFTIRQ_CALLER.to_owned();
    }
    if row.is_of_nobody() {
        return KERNEL_CALLER.to_owned();
    }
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

/// Lines with columns; the last `numbers` are numbers, whose ends line up.
pub(crate) fn aligned(table: &[Vec<String>], numbers: usize) -> String {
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
            if column + numbers >= columns {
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

/// One interval as text: a heading and its rows, busiest first. Then those of
/// the crypto library, if it is observed.
#[must_use]
pub fn render_interval(
    interval: &Interval,
    rows: &[Calls],
    library_rows: &[Calls],
    view: View,
) -> String {
    let mut totals = Totals::new(view);
    totals.add(rows);
    totals.leave_out(interval.filtered_calls);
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
    let mut of_library = Totals::of_library(view);
    of_library.add(library_rows);
    if let Some((lines, _)) = view.screen {
        // Two heads, the heading between them, and lines below the tables.
        let room = lines.saturating_sub(out.lines().count() + 9);
        let (first, second) = share(room, totals.rows_shown(), of_library.rows_shown());
        (totals.room, of_library.room) = (Some(first), Some(second));
    }
    out.push_str(&totals.render());
    if let Some(library) = &interval.library {
        of_library.leave_out(library.filtered_calls);
        let _ = writeln!(out, "{LIBRARY_HEADING}");
        out.push_str(&of_library.render());
        if !library.functions_unavailable.is_empty() {
            let names = library.functions_unavailable.join(", ");
            let _ = writeln!(out, "  cannot be observed: {}", sanitize_cell(&names));
        }
    }
    match view.screen {
        Some(size) => on_screen(&out, size),
        None => out,
    }
}

/// How many of `room` lines each of two tables gets. One that needs less than
/// half leaves the rest to the other.
fn share(room: usize, first: usize, second: usize) -> (usize, usize) {
    let half = room / 2;
    if first <= half {
        (first, room - first)
    } else if second <= half {
        (room - second, second)
    } else {
        (half, room - half)
    }
}

/// `text` in place of what the terminal shows now. A line that is too long
/// would take the room of two, so it is cut and ends with `>`.
fn on_screen(text: &str, (lines, columns): (usize, usize)) -> String {
    let mut out = String::from("\x1b[H\x1b[J");
    for line in text.lines().take(lines.saturating_sub(1)) {
        if line.chars().count() > columns {
            out.extend(line.chars().take(columns.saturating_sub(1)));
            out.push('>');
        } else {
            out.push_str(line);
        }
        out.push('\n');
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
        screen: None,
    };

    fn table(rows: &[Calls], view: View) -> String {
        let mut totals = Totals::new(view);
        totals.add(rows);
        totals.render()
    }

    #[test]
    fn a_screen_shows_both_tables_and_not_more_than_fits() {
        // A number that is cut must not look like another number.
        assert_eq!(
            on_screen("ab\n1234\n12345\n", (9, 4)),
            "\x1b[H\x1b[Jab\n1234\n123>\n"
        );
        assert_eq!(share(20, 3, 50), (3, 17));
        assert_eq!(share(20, 50, 3), (17, 3));
        assert_eq!(share(21, 50, 50), (10, 11));

        let interval = super::super::reader::tests::interval_with_library();
        let many = |name: &str| -> Vec<_> {
            (0..40)
                .map(|i| row(&format!("{name}-{i:02}-with-a-long-name"), 100 - i))
                .collect()
        };
        let (api, library) = (many("api"), many("lib"));
        let view = |screen| View {
            screen,
            ..View::default()
        };
        let text = render_interval(&interval, &api, &library, view(Some((24, 50))));
        let text = text
            .strip_prefix("\x1b[H\x1b[J")
            .expect("clears the screen");
        assert!(text.lines().count() < 24, "{text}");
        assert!(
            text.lines().all(|line| line.chars().count() <= 50),
            "{text}"
        );
        for shown in [
            "api-00",
            "lib-00",
            "more rows",
            LIBRARY_HEADING.get(..40).unwrap(),
        ] {
            assert!(text.contains(shown), "{shown}: {text}");
        }
        let all = render_interval(&interval, &api, &library, view(None));
        assert!(!all.contains('\x1b') && all.lines().count() > 60);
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
    fn calls_that_can_be_inside_others_are_named() {
        let mut rows = vec![row("curl", 5), row("curl", 7)];
        rows[1].inner = None;
        let note = "  7 calls can be parts of others; KryProbe could not tell\n";
        assert!(table(&rows, View::default()).ends_with(note));
        assert!(table(&rows, ALL).ends_with(note));
        assert!(!table(&rows[..1], ALL).contains("parts of others"));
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
