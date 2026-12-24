// SPDX-License-Identifier: GPL-3.0-or-later
//! kryprobe CLI: the outermost ring.
//!
//! Exit codes: see [`help::USAGE`].

// A write error on stderr must not end a capture: use `note!`.
#![cfg_attr(not(test), deny(clippy::print_stderr))]

pub mod args;
mod args_report;
mod args_sub;
pub mod boot;
pub mod cmd_boot;
pub mod cmd_caps;
pub mod cmd_check;
mod cmd_diff;
pub mod cmd_doctor;
mod cmd_export;
pub mod cmd_inspect;
pub mod cmd_report;
mod cmd_run;
mod cmd_service;
#[cfg(test)]
mod fixtures;
pub mod help;
mod interval;
mod library_counts;
pub mod live;
mod object_origin;
mod obstacles;
mod privacy;
pub mod request_filter;
mod rng_reference;
pub mod runtime_facts;
pub mod selftest_filter;
pub mod token;
pub mod verdict;
pub mod workload;

use args::{ArgsError, Command, USAGE};
use std::io::{IsTerminal, Write};
use std::sync::atomic::AtomicBool;

/// Set when nobody reads standard output any more, as after `| head`: a capture
/// for it then ends.
pub static READER_IS_GONE: AtomicBool = AtomicBool::new(false);

/// Dispatches `argv` (including argv[0]); returns the process exit code.
pub fn run(argv: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let args::Args { command, verbose } = match args::parse(argv) {
        Ok(args) => args,
        Err(ArgsError::Help) => {
            let _ = writeln!(stdout, "{USAGE}");
            return 0;
        }
        Err(ArgsError::Version) => {
            let _ = writeln!(stdout, "kryprobe {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Err(ArgsError::SubHelp { command }) => match args::subcommand_help(&command) {
            Some(text) => {
                let _ = writeln!(stdout, "{text}");
                return 0;
            }
            None => {
                let _ = writeln!(stderr, "{}\n{USAGE}", args::unknown_command(&command));
                return 2;
            }
        },
        Err(ArgsError::Usage(reason)) => {
            let _ = writeln!(stderr, "{reason}\n{}", args::usage_after_error(argv));
            return 2;
        }
    };
    // Older reports and boot captures keep what they write to stderr.
    if !verbose && matches!(command, Command::Capture(_) | Command::Run { .. }) {
        kryprobe_privilege::host::be_brief();
    }
    match command {
        Command::Doctor {
            json,
            versions,
            verbose,
        } => cmd_doctor::run(json, versions, verbose, stdout),
        Command::LibraryCounts {
            duration,
            set,
            text,
        } => {
            let text = text.unwrap_or_else(|| std::io::stdout().is_terminal());
            library_counts::run(set, duration, text, stdout, stderr)
        }
        Command::Inspect { pid, json } => cmd_inspect::run(pid, json, stdout, stderr),
        Command::CapsGrant {
            bin,
            receipt,
            force,
        } => cmd_caps::run_grant(bin.as_deref(), receipt.as_deref(), force, stdout, stderr),
        Command::CapsStatus { bin } => cmd_caps::run_status(bin.as_deref(), stdout),
        Command::CapsRevoke { bin, force } => cmd_caps::run_revoke(bin.as_deref(), force, stderr),
        Command::Capture(mut args) => {
            if let Some(view) = (args.tables.as_mut()).filter(|_| args.command == "watch")
                && args.out.is_none()
                && std::env::var_os("TERM").is_some_and(|term| term != "dumb")
            {
                view.screen = kryprobe_privilege::host::terminal_size();
            }
            interval::run(&args, stdout, stderr)
        }
        Command::Run { capture, argv } => cmd_run::run(&capture, &argv, stderr),
        Command::Report { file, view, filter } => {
            cmd_report::run(&file, view, &filter, stdout, stderr)
        }
        Command::Diff {
            old,
            new,
            view,
            filter,
        } => cmd_diff::run(&old, &new, view, &filter, stdout, stderr),
        Command::Export {
            file,
            format,
            filter,
        } => cmd_export::run(&file, format, &filter, stdout, stderr),
        Command::Service {
            arguments,
            metrics_file,
        } => cmd_service::run(&arguments, metrics_file.as_deref(), stdout, stderr),
        Command::RngReference { file } => rng_reference::run(&file, stdout, stderr),
        Command::ReportLive {
            duration,
            format,
            out,
            profile,
            expose_stack_ips,
            exclude_selftest,
            require_ready,
            session_out,
            filter,
            group_by,
            filter_cgroup_id,
            workload_metadata,
        } => cmd_report::run_report_live(
            duration,
            format,
            out.as_deref(),
            profile,
            expose_stack_ips,
            exclude_selftest,
            require_ready,
            session_out.as_deref(),
            &filter,
            group_by,
            filter_cgroup_id,
            workload_metadata.as_deref(),
            stdout,
            stderr,
        ),
        Command::Check {
            duration,
            policy,
            profile,
            filter_cgroup_id,
            workload_metadata,
        } => cmd_check::run(
            duration,
            &policy,
            profile,
            filter_cgroup_id,
            workload_metadata.as_deref(),
            stdout,
            stderr,
        ),
        Command::Boot { action } => match action {
            args::BootAction::Capture {
                duration,
                run_root,
                store_root,
                boot_id,
            } => cmd_boot::run_capture(
                duration,
                run_root.as_deref(),
                store_root.as_deref(),
                boot_id.as_deref(),
                stderr,
            ),
            args::BootAction::Finalize {
                run_root,
                store_root,
                boot_id,
            } => cmd_boot::run_finalize(
                run_root.as_deref(),
                store_root.as_deref(),
                boot_id.as_deref(),
                stderr,
            ),
            args::BootAction::Persist {
                run_root,
                store_root,
                boot_id,
            } => cmd_boot::run_persist(
                run_root.as_deref(),
                store_root.as_deref(),
                boot_id.as_deref(),
                stderr,
            ),
            args::BootAction::Units { prefix, out_dir } => {
                cmd_boot::run_units(&prefix, out_dir.as_deref(), stdout, stderr)
            }
        },
    }
}
