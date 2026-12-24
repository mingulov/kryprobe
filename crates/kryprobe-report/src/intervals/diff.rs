// SPDX-License-Identifier: GPL-3.0-or-later
//! What one capture has and another has not.

use super::reader::{IntervalSummary, InvalidStream};
use super::table::{Column, LIBRARY_HEADING, Totals, aligned, head};
use super::{Filter, INTERVALS_V2, Start, View};
use crate::sanitize_cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::BufRead;

/// What is read of each row. Processes, users and numbers of calls are
/// different in each capture.
const COLUMNS: &[Column] = &[
    Column::Command,
    Column::Thread,
    Column::Algorithm,
    Column::Driver,
    Column::Function,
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

/// The same without what a user without root cannot find out.
const KEY_WITHOUT_ORIGIN: &[Column] = &[
    Column::Command,
    Column::Algorithm,
    Column::Driver,
    Column::Key,
    Column::Operation,
    Column::Result,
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
const OLD_KEY_WITHOUT_ORIGIN: &[Column] = &[
    Column::Thread,
    Column::Algorithm,
    Column::Driver,
    Column::Operation,
    Column::Outcome,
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
    /// A file does not tell which calls are inner ones, so all are compared.
    all: bool,
}

type Rows = BTreeMap<Vec<String>, u64>;
/// Names of functions.
type Names = BTreeSet<String>;

/// The functions of the crypto library that a file could not observe.
fn unseen_by(file: &IntervalSummary) -> Names {
    let captures = file.captures.iter();
    captures
        .flat_map(|capture| capture.library_unavailable.iter().cloned())
        .collect()
}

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
        let tables = || (Totals::with_columns(COLUMNS), Totals::with_columns(COLUMNS));
        let old = IntervalSummary::read_into(tables(), old, view, filter.clone())
            .map_err(|invalid| (Side::Old, invalid))?;
        let new = IntervalSummary::read_into(tables(), new, view, filter.clone())
            .map_err(|invalid| (Side::New, invalid))?;
        let all = |is: fn(&Start) -> bool| {
            (old.captures.iter().chain(&new.captures)).all(|capture| is(&capture.start))
        };
        let origins_known = all(|start| start.origins_known == Some(true));
        let version_2 = all(|start| start.schema == INTERVALS_V2);
        let key = match (version_2, origins_known) {
            (true, true) => KEY,
            (true, false) => KEY_WITHOUT_ORIGIN,
            (false, true) => OLD_KEY,
            (false, false) => OLD_KEY_WITHOUT_ORIGIN,
        };
        Ok(Self {
            old,
            new,
            view,
            key,
            all: view.all || !version_2 || !origins_known,
        })
    }

    /// The rows of one file, by the cells that they are compared by. Those of
    /// `unseen` functions, which the other file cannot have, are left out and
    /// named in `left_out`.
    fn rows(&self, totals: &Totals, unseen: &Names, left_out: &mut Names) -> Rows {
        let place = |wanted: &Column| COLUMNS.iter().position(|column| column == wanted);
        let places: Vec<_> = self.key.iter().filter_map(place).collect();
        let layer = place(&Column::Layer).unwrap_or_default();
        let function = place(&Column::Function).unwrap_or_default();
        let mut rows = Rows::new();
        for (cells, calls) in totals.cells_and_calls() {
            if self.all || cells[layer] == "outer" {
                if unseen.contains(&cells[function]) {
                    left_out.insert(cells[function].clone());
                    continue;
                }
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
            for filters in file.captures.iter().filter_map(|one| one.filters()) {
                let _ = writeln!(out, "     captured only: {filters}");
            }
        }
        if !self.key.contains(&Column::Key) {
            out.push_str("Files of KryProbe 0.9 and before have no key sizes and error names.\n");
        }
        if !self.key.contains(&Column::Origin) && !self.key.contains(&Column::OriginKind) {
            out.push_str(
                "One of the captures does not know where calls came from: compared without it,\n\
                 and with the calls that the kernel makes inside others.\n",
            );
        }
        self.compare(&mut out, &self.old.totals, &self.new.totals);
        match (self.old.has_library(), self.new.has_library()) {
            (true, true) => {
                let _ = writeln!(out, "\n{LIBRARY_HEADING}");
                self.compare(&mut out, &self.old.library, &self.new.library);
            }
            (false, false) => {}
            (old, _) => {
                let name = if old { "NEW" } else { "OLD" };
                let _ = writeln!(
                    out,
                    "\n{name} does not have the calls to the crypto library: not compared"
                );
            }
        }
        out
    }

    /// The differences between two tables.
    fn compare(&self, out: &mut String, old: &Totals, new: &Totals) {
        let (mut left_out_of_old, mut left_out_of_new) = (Names::new(), Names::new());
        let old = self.rows(old, &unseen_by(&self.new), &mut left_out_of_old);
        let new = self.rows(new, &unseen_by(&self.old), &mut left_out_of_new);
        let left_out = !(left_out_of_old.is_empty() && left_out_of_new.is_empty());
        for (other, functions) in [("NEW", left_out_of_old), ("OLD", left_out_of_new)] {
            if !functions.is_empty() {
                let names = Vec::from_iter(functions).join(", ");
                let _ = writeln!(
                    out,
                    "\n{other} could not observe these functions, so they are not compared: {names}"
                );
            }
        }
        if old.is_empty() && new.is_empty() {
            out.push_str(if left_out {
                "\nno other calls in either of them\n"
            } else {
                "\nno calls in either of them\n"
            });
            return;
        }
        let only = |rows: &Rows, others: &Rows| {
            let rows = rows
                .iter()
                .filter(|(cells, _)| !others.contains_key(*cells));
            rows.map(|(cells, calls)| (cells.clone(), vec![*calls]))
                .collect()
        };
        self.table(out, "only in OLD", only(&old, &new), &["CALLS"]);
        self.table(out, "only in NEW", only(&new, &old), &["CALLS"]);
        let both = old.iter().filter_map(|(cells, calls)| {
            let new = new.get(cells)?;
            Some((cells.clone(), vec![*calls, *new]))
        });
        let both: Vec<_> = both.collect();
        if self.view.all {
            self.table(out, "in both", both, &["OLD CALLS", "NEW CALLS"]);
        } else if !both.is_empty() {
            let rows = if both.len() == 1 { "row" } else { "rows" };
            let _ = writeln!(out, "\nin both: {} {rows} (--all shows them)", both.len());
        }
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
    use super::super::reader::tests::{row, whole_with, whole_with_library};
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
        screen: None,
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
    fn captures_without_origins_are_compared_without_them() {
        let mut own = row("curl", 5);
        own.origin_function = Some("skcipher_recvmsg".to_owned());
        let mut inner = own.clone();
        (inner.algorithm, inner.inner) = ("ecb(aes)".to_owned(), Some(true));
        let root = whole_with(&[own.clone(), inner.clone()]);
        for row in [&mut own, &mut inner] {
            (row.origin, row.origin_function, row.inner) = (None, None, None);
        }
        let user =
            whole_with(&[own, inner]).replace("\"origins_known\":true", "\"origins_known\":false");
        let text = compare(&root, &user, View::default()).render();
        assert!(text.contains("in both: 2 rows"), "{text}");
        assert!(text.contains("does not know where calls came from"));
        assert!(!text.contains("ORIGIN"), "{text}");
    }

    #[test]
    fn filters_of_a_capture_are_named() {
        let old = whole_with(&[row("curl", 5)]);
        let new = old.replace("\"filters\":null", "\"filters\":{\"comm\":[\"curl\"]}");
        let text = compare(&old, &new, View::default()).render();
        assert_eq!(text.matches("captured only: comm curl").count(), 1);
    }

    #[test]
    fn no_calls_at_all_are_not_called_the_same() {
        let one = whole_with(&[row("curl", 5)]);
        let mut filter = Filter::default();
        filter.add("comm", "sshd").expect("filter");
        let (old, new) = (one.as_bytes(), one.as_bytes());
        let none = Comparison::read(old, new, View::default(), &filter).expect("valid");
        assert!(none.render().ends_with("\nno calls in either of them\n"));
    }

    /// The numbers behind the name change all the time.
    #[test]
    fn kernel_threads_of_old_files_are_one_caller() {
        let of = |name| {
            let mut row = row(name, 5);
            row.context = "kthread".to_owned();
            whole_with(&[row]).replace(INTERVALS_V2, INTERVALS_V1)
        };
        let text = compare(&of("kworker/u8:1"), &of("kworker/u8:3"), View::default()).render();
        assert!(text.contains("in both: 1 row"), "{text}");
    }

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

    #[test]
    fn the_crypto_library_is_compared_only_when_both_files_have_it() {
        let mut library = row("ima", 3);
        (library.algorithm, library.function) = ("sha256".to_owned(), Some("sha256".to_owned()));
        let with = |rows: &[Calls]| {
            let records = whole_with_library(rows);
            let line = |record| serde_json::to_string(record).expect("record") + "\n";
            records.iter().map(line).collect::<String>()
        };
        let text = compare(&with(&[library]), &with(&[]), View::default()).render();
        let (api, library) = text.split_once(LIBRARY_HEADING).expect("two parts");
        assert!(api.contains("in both: 1 row"), "{text}");
        assert!(library.contains(" sha256 "), "{text}");
        let text = compare(&with(&[]), &whole_with(&[row("curl", 5)]), View::default()).render();
        assert!(!text.contains(LIBRARY_HEADING), "{text}");
        assert!(
            text.contains("NEW does not have the calls to the crypto library"),
            "{text}"
        );
    }

    /// After an update, the new kernel can let KryProbe see more. That is no news
    /// about the crypto.
    #[test]
    fn a_function_that_one_kernel_hides_is_not_compared() {
        let of = |function: &str, algorithm: &str| {
            let mut row = row("ima", 3);
            (row.algorithm, row.function) = (algorithm.to_owned(), Some(function.to_owned()));
            row
        };
        let text = |rows: &[Calls], hidden: &str| {
            let records = whole_with_library(rows);
            let line = |record| serde_json::to_string(record).expect("record") + "\n";
            let text = records.iter().map(line).collect::<String>();
            text.replace("aes_ccm_encrypt", hidden)
        };
        let (ccm, sha) = (of("new_function", "ccm(aes)"), of("sha256", "sha256"));
        let old = text(&[], "new_function");
        let new = text(&[ccm, sha], "nothing_else");
        for (old, new, other) in [(&old, &new, "OLD"), (&new, &old, "NEW")] {
            let text = compare(old, new, View::default()).render();
            let line = format!(
                "{other} could not observe these functions, so they are not compared: \
                 new_function\n"
            );
            assert!(text.contains(&line), "{text}");
            assert!(!text.contains("ccm(aes)"), "{text}");
            assert!(text.contains(" sha256 "), "still compared: {text}");
        }
        // NEW has calls, but none that can be compared.
        let new = text(&[of("new_function", "ccm(aes)")], "nothing_else");
        let text = compare(&old, &new, View::default()).render();
        assert!(text.contains("no other calls in either of them"), "{text}");
    }
}
