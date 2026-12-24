// SPDX-License-Identifier: GPL-3.0-or-later
//! `diff`: compares two saved captures.

use crate::cmd_report::unpacker;
use kryprobe_report::intervals::{Comparison, Filter, Side, View};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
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
    let mut open = |file: &Path| {
        let mut lines = match File::open(file) {
            Ok(opened) => BufReader::new(opened),
            Err(err) => {
                let _ = writeln!(stderr, "diff: cannot open {}: {err}", file.display());
                return None;
            }
        };
        // An error of reading comes again below.
        if let Some(program) = lines.fill_buf().ok().and_then(unpacker) {
            let file = file.display();
            let _ = writeln!(
                stderr,
                "diff: {file} is compressed. Unpack it first: {program} {file} > FILE"
            );
            return None;
        }
        Some(lines)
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
