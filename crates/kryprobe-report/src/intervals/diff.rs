// SPDX-License-Identifier: GPL-3.0-or-later
//! What one capture has and another has not.

use super::reader::{IntervalSummary, InvalidStream};
use super::table::{Column, Totals, aligned, head};
use super::{Filter, INTERVALS_V2, View};
use crate::sanitize_cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::BufRead;

/// What is read of each row. Processes, users and numbers of calls are
/// different in each capture.
const COLUMNS: &[Column] = &[
    Column::Command,
    Column::Thread,
    Column::Algorithm,
    Column::Driver,
    Column::Key,
    Column::Operation,
    Column::Result,
    Column::Outcome,
    Column::Origin,
    Column::OriginKind,
    Column::Layer,
];

/// What makes a row.
const KEY: &[Column] = &[
    Column::Command,
    Column::Algorithm,
    Column::Driver,
    Column::Key,
    Column::Operation,
    Column::Result,
    Column::Origin,
];

/// The part of it that files of 0.7 to 0.9 have too.
const OLD_KEY: &[Column] = &[
    Column::Thread,
    Column::Algorithm,
    Column::Driver,
    Column::Operation,
    Column::Outcome,
    Column::OriginKind,
];

/// One of the two files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The first one.
    Old,
    /// The second one.
    New,
}

/// Compares two captures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    old: IntervalSummary,
    new: IntervalSummary,
    view: View,
    key: &'static [Column],
}

type Rows = BTreeMap<Vec<String>, u64>;

impl Comparison {
    /// Reads both files; only rows that pass `filter` count.
    ///
    /// # Errors
    ///
    /// The file that is not a valid capture, and why.
    pub fn read(
        old: impl BufRead,
        new: impl BufRead,
        view: View,
        filter: &Filter,
    ) -> Result<Self, (Side, InvalidStream)> {
        let totals = || Totals::with_columns(COLUMNS);
        let old = IntervalSummary::read_into(totals(), old, view, filter.clone())
            .map_err(|invalid| (Side::Old, invalid))?;
        let new = IntervalSummary::read_into(totals(), new, view, filter.clone())
            .map_err(|invalid| (Side::New, invalid))?;
        let mut captures = old.captures.iter().chain(&new.captures);
        let key = if captures.all(|capture| capture.start.schema == INTERVALS_V2) {
            KEY
        } else {
            OLD_KEY
        };
        Ok(Self {
            old,
            new,
            view,
            key,
        })
    }

    /// The rows of one file, by the cells that they are compared by.
    fn rows(&self, file: &IntervalSummary) -> Rows {
        let place = |wanted: &Column| COLUMNS.iter().position(|column| column == wanted);
        let places: Vec<_> = self.key.iter().filter_map(place).collect();
        let layer = place(&Column::Layer).unwrap_or_default();
        // Old files do not tell which calls are inner ones.
        let all = self.view.all || self.key == OLD_KEY;
        let mut rows = Rows::new();
        for (cells, calls) in file.totals.cells_and_calls() {
            if all || cells[layer] == "outer" {
                let key = places.iter().map(|place| cells[*place].clone());
                let sum = rows.entry(key.collect()).or_default();
                *sum = sum.saturating_add(calls);
            }
        }
        rows
    }

    /// `true` when both files are complete.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.old.is_complete() && self.new.is_complete()
    }

    /// The differences as text.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (name, file) in [("OLD", &self.old), ("NEW", &self.new)] {
            let (Some(first), Some(last)) = (file.captures.first(), file.captures.last()) else {
                continue;
            };
            let _ = writeln!(
                out,
                "{name}  {} .. {}, kernel {}{}",
                sanitize_cell(&first.start.time),
                sanitize_cell(&last.last_time),
                sanitize_cell(&last.start.kernel),
                if file.is_complete() {
                    ""
                } else {
                    ", incomplete: rows can be missing"
                },
            );
        }
        if self.key == OLD_KEY {
            out.push_str("Files of KryProbe 0.9 and before have no key sizes and error names.\n");
        }
        let (old, new) = (self.rows(&self.old), self.rows(&self.new));
        let only = |rows: &Rows, others: &Rows| {
            let rows = rows
                .iter()
                .filter(|(cells, _)| !others.contains_key(*cells));
            rows.map(|(cells, calls)| (cells.clone(), vec![*calls]))
                .collect()
        };
        self.table(&mut out, "only in OLD", only(&old, &new), &["CALLS"]);
        self.table(&mut out, "only in NEW", only(&new, &old), &["CALLS"]);
        let both = old.iter().filter_map(|(cells, calls)| {
            let new = new.get(cells)?;
            Some((cells.clone(), vec![*calls, *new]))
        });
        let both: Vec<_> = both.collect();
        if self.view.all {
            self.table(&mut out, "in both", both, &["OLD CALLS", "NEW CALLS"]);
        } else if !both.is_empty() {
            let rows = if both.len() == 1 { "row" } else { "rows" };
            let _ = writeln!(out, "\nin both: {} {rows} (--all shows them)", both.len());
        }
        out
    }

    fn table(
        &self,
        out: &mut String,
        title: &str,
        mut rows: Vec<(Vec<String>, Vec<u64>)>,
        numbers: &[&str],
    ) {
        let _ = writeln!(out, "\n{title}:");
        if rows.is_empty() {
            out.push_str("  nothing\n");
            return;
        }
        // The most frequent calls first, like in a report.
        rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut table = vec![head(self.key, numbers)];
        for (mut cells, calls) in rows {
            cells.extend(calls.iter().map(u64::to_string));
            table.push(cells);
        }
        out.push_str(&aligned(&table, numbers.len()));
    }
}

#[cfg(test)]
mod tests {
    use super::super::reader::tests::{row, whole_with};
    use super::super::{Calls, INTERVALS_V1};
    use super::*;

    fn compare(old: &str, new: &str, view: View) -> Comparison {
        let filter = Filter::default();
        Comparison::read(old.as_bytes(), new.as_bytes(), view, &filter).expect("valid")
    }

    const ALL: View = View {
        wide: false,
        all: true,
        verbose: false,
    };

    fn with_key(comm: &str, bits: u32) -> Calls {
        let mut row = row(comm, 5);
        row.key_bytes = Some(bits / 8);
        row
    }

    #[test]
    fn numbers_and_processes_are_no_difference() {
        let mut later = row("curl", 9);
        (later.tgid, later.uid, later.bytes) = (4711, 1000, None);
        let (old, new) = (whole_with(&[row("curl", 5)]), whole_with(&[later]));
        let same = compare(&old, &new, View::default());
        assert!(same.is_complete());
        let text = same.render();
        assert!(text.contains("only in OLD:\n  nothing\n"), "{text}");
        assert!(text.contains("only in NEW:\n  nothing\n"), "{text}");
        assert!(
            text.ends_with("in both: 1 row (--all shows them)\n"),
            "{text}"
        );
        let text = compare(&old, &new, ALL).render();
        let last = text.lines().last().expect("a row");
        let cells: Vec<_> = last.split_whitespace().collect();
        assert_eq!(
            (cells[0], &cells[cells.len() - 2..]),
            ("curl", &["5", "9"][..])
        );
    }

    #[test]
    fn another_key_or_driver_is_a_difference() {
        let mut other_driver = with_key("sshd", 256);
        other_driver.driver = Some("cbc-aes-generic".to_owned());
        let old = whole_with(&[with_key("curl", 128), with_key("sshd", 256)]);
        let new = whole_with(&[with_key("curl", 256), other_driver]);
        let text = compare(&old, &new, View::default()).render();
        let (old, new) = text.split_once("only in NEW:").expect("both parts");
        assert!(
            old.contains(" 128 ") && old.contains(" cbc-aes-aesni "),
            "{old}"
        );
        assert!(
            new.contains(" 256 ") && new.contains(" cbc-aes-generic "),
            "{new}"
        );
        assert!(!text.contains("in both"), "{text}");
    }

    #[test]
    fn inner_calls_are_compared_only_when_asked_for() {
        let mut inner = row("curl", 5);
        (inner.algorithm, inner.inner) = ("__cbc(aes)".to_owned(), Some(true));
        let old = whole_with(&[row("curl", 5), inner]);
        let new = whole_with(&[row("curl", 5)]);
        assert!(
            !compare(&old, &new, View::default())
                .render()
                .contains("__cbc")
        );
        assert!(compare(&old, &new, ALL).render().contains("__cbc(aes)"));
    }

    /// After an update of KryProbe itself, new columns are no differences.
    #[test]
    fn an_old_file_is_compared_by_what_it_has() {
        let mut new = with_key("worker-1", 256);
        new.process = Some("curl".to_owned());
        (new.origin, new.origin_function) = (Some("other".to_owned()), Some("f".to_owned()));
        let mut old = row("worker-1", 5);
        old.origin = Some("other".to_owned());
        let old = whole_with(&[old]).replace(INTERVALS_V2, INTERVALS_V1);
        let text = compare(&old, &whole_with(&[new]), View::default()).render();
        assert!(text.contains("have no key sizes"), "{text}");
        assert!(text.contains("in both: 1 row"), "{text}");
    }

    #[test]
    fn the_damaged_file_is_named() {
        let good = whole_with(&[row("curl", 5)]);
        let read = |old: &str, new: &str| {
            let read = Comparison::read(
                old.as_bytes(),
                new.as_bytes(),
                View::default(),
                &Filter::default(),
            );
            read.map_err(|(side, _)| side).err()
        };
        assert_eq!(read(&good, &good), None);
        assert_eq!(read("", &good), Some(Side::Old));
        assert_eq!(read(&good, "{}"), Some(Side::New));
        let cut = good.lines().next().expect("start").to_owned() + "\n";
        let text = compare(&good, &cut, View::default());
        assert!(!text.is_complete());
        assert!(text.render().contains("incomplete: rows can be missing"));
    }
}
