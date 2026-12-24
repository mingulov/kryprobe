// SPDX-License-Identifier: GPL-3.0-or-later
//! `export`: a saved capture in the format of another program.

use crate::args::ExportFormat;
use crate::cmd_report::unpacker;
use kryprobe_report::intervals::{Filter, IntervalSummary, cyclonedx, otlp_line};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

/// Writes the export. Exit 3 when the file is incomplete.
pub(crate) fn run(
    file: &Path,
    format: ExportFormat,
    filter: &Filter,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let name = file.display();
    let mut lines = match File::open(file) {
        Ok(opened) => BufReader::new(opened),
        Err(err) => {
            let _ = writeln!(stderr, "export: cannot open {name}: {err}");
            return 2;
        }
    };
    // An error of reading comes again below.
    if let Some(program) = lines.fill_buf().ok().and_then(unpacker) {
        let _ = writeln!(
            stderr,
            "export: {name} is compressed; try `{program} {name} | kryprobe export ... -`"
        );
        return 2;
    }
    let mut written = Ok(());
    let complete = match format {
        ExportFormat::CycloneDx => {
            let serial = match std::fs::read_to_string("/proc/sys/kernel/random/uuid") {
                Ok(serial) => serial,
                Err(err) => {
                    let _ = writeln!(stderr, "export: no number for the document: {err}");
                    return 1;
                }
            };
            cyclonedx(lines, filter.clone(), &serial).map(|(text, complete)| {
                written = stdout.write_all(text.as_bytes());
                complete
            })
        }
        // Each interval at once: the file can be the output of a running capture.
        ExportFormat::Otlp => {
            IntervalSummary::for_each(lines, filter.clone(), |start, interval, rows, library| {
                let line = otlp_line(start, interval, rows, library);
                written = writeln!(stdout, "{line}").and_then(|()| stdout.flush());
                // The input can be a capture without an end.
                written.is_ok()
            })
        }
    };
    if let Err(err) = written.and_then(|()| stdout.flush()) {
        let _ = writeln!(stderr, "export: cannot write standard output: {err}");
        return 1;
    }
    match complete {
        Ok(true) => 0,
        Ok(false) => {
            let _ = writeln!(
                stderr,
                "export: something is missing in {name}; `kryprobe report` says what"
            );
            3
        }
        Err(invalid) => {
            let _ = writeln!(
                stderr,
                "export: {name}: {invalid}\nexport: it reads files of `kryprobe report --json`"
            );
            2
        }
    }
}
