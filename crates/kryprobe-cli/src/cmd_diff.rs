// SPDX-License-Identifier: GPL-3.0-or-later
//! `diff`: compares two saved captures.

use kryprobe_report::intervals::{Comparison, Filter, Side, View};
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::Path;

/// Shows the differences. Exit 3 when one of the files is incomplete.
pub(crate) fn run(
    old: &Path,
    new: &Path,
    view: View,
    filter: &Filter,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let mut open = |file: &Path| match File::open(file) {
        Ok(opened) => Some(BufReader::new(opened)),
        Err(err) => {
            let _ = writeln!(stderr, "diff: cannot open {}: {err}", file.display());
            None
        }
    };
    let (Some(old_lines), Some(new_lines)) = (open(old), open(new)) else {
        return 2;
    };
    let comparison = match Comparison::read(old_lines, new_lines, view, filter) {
        Ok(comparison) => comparison,
        Err((side, invalid)) => {
            let file = match side {
                Side::Old => old,
                Side::New => new,
            };
            let _ = writeln!(
                stderr,
                "diff: {}: {invalid}\ndiff: it compares files of `kryprobe report --json`",
                file.display()
            );
            return 2;
        }
    };
    let written = stdout.write_all(comparison.render().as_bytes());
    if let Err(err) = written.and_then(|()| stdout.flush()) {
        let _ = writeln!(stderr, "diff: cannot write standard output: {err}");
        return 1;
    }
    if comparison.is_complete() { 0 } else { 3 }
}
