// SPDX-License-Identifier: GPL-3.0-or-later
//! kryprobe CLI: the outermost ring (T10).
//!
//! Exit codes (kp2 family): 0 clean/success; 1 internal failure; 2
//! usage or invalid input; 3 inconclusive/PARTIAL (ran, coverage
//! gaps receipted); 4 environment-unusable (denied, missing
//! artifacts, uninstalled backends); 10 confirmed policy violation
//! (`check` only).

// A write error on stderr must not end a capture: use `note!`.
#![cfg_attr(not(test), deny(clippy::print_stderr))]

pub mod args;
mod args_sub;
pub mod boot;
pub mod cmd_backends;
pub mod cmd_boot;
pub mod cmd_check;
pub mod cmd_doctor;
pub mod cmd_inspect;
pub mod cmd_report;
pub mod cmd_selftest;
pub mod cmd_stub;
pub mod cmd_token;
pub mod cmd_watch;
mod interval;
mod library_counts;
pub mod live;
mod object_origin;
mod obstacles;
mod privacy;
pub mod request_filter;
mod rng_reference;
pub mod runtime_facts;
pub mod selftest_bpf;
pub mod selftest_filter;
pub mod selftest_synth;
pub mod selftest_token;
pub mod token;
pub mod verdict;
pub mod workload;

use args::{ArgsError, Command, USAGE};
use std::io::Write;

/// Dispatches `argv` (including argv[0]); returns the process exit code.
pub fn run(argv: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let command = match args::parse(argv) {
        Ok(args) => args.command,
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
                let _ = writeln!(stderr, "unknown subcommand '{command}'\n{USAGE}");
                return 2;
            }
        },
        Err(ArgsError::Usage(reason)) => {
            let _ = writeln!(stderr, "{reason}\n{}", args::usage_after_error(argv));
            return 2;
        }
    };
    match command {
        Command::Doctor { json, versions } => cmd_doctor::run(json, versions, stdout),
        Command::LibraryCounts {
            duration,
            set,
            text,
        } => library_counts::run(set, duration, text, stdout, stderr),
        Command::Backends { json } => cmd_backends::run(json, stdout, stderr),
        Command::Inspect { pid, json } => cmd_inspect::run(pid, json, stdout, stderr),
        Command::SelftestSynthetic { out } => selftest_synth::run(out.as_deref(), stdout, stderr),
        Command::SelftestBpf { calls, out } => {
            selftest_bpf::run(calls, out.as_deref(), stdout, stderr)
        }
        Command::SelftestToken => selftest_token::run(stdout, stderr),
        Command::TokenMint {
            bin,
            receipt,
            force,
        } => cmd_token::run_mint(bin.as_deref(), receipt.as_deref(), force, stdout, stderr),
        Command::TokenStatus { bin } => cmd_token::run_status(bin.as_deref(), stdout),
        Command::Watch {
            source,
            duration,
            token,
            profile,
            filter,
            group_by,
            filter_cgroup_id,
            workload_metadata,
        } => cmd_watch::run_watch(
            &source,
            duration,
            token.as_deref(),
            profile,
            &filter,
            group_by,
            filter_cgroup_id,
            workload_metadata.as_deref(),
            stdout,
            stderr,
        ),
        Command::Report { file } => cmd_report::run(&file, stdout, stderr),
        Command::RngReference { file } => rng_reference::run(&file, stdout, stderr),
        Command::ReportLive {
            source,
            duration,
            format,
            out,
            token,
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
            &source,
            duration,
            format,
            out.as_deref(),
            token.as_deref(),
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
        Command::ReportIntervals {
            interval,
            duration,
            jsonl,
            out,
            token,
        } => interval::run(
            &interval::Request {
                interval_seconds: interval,
                duration_seconds: duration,
                human: !jsonl,
                out: out.as_deref(),
                token: token.as_deref(),
            },
            stdout,
            stderr,
        ),
        Command::Check {
            source,
            duration,
            policy,
            token,
            profile,
            filter_cgroup_id,
            workload_metadata,
        } => cmd_check::run(
            &source,
            duration,
            &policy,
            token.as_deref(),
            profile,
            filter_cgroup_id,
            workload_metadata.as_deref(),
            stdout,
            stderr,
        ),
        Command::Stub { name } => cmd_stub::run(&name, stderr),
        Command::Boot { action } => match action {
            args::BootAction::Capture {
                duration,
                token,
                run_root,
                store_root,
                boot_id,
            } => cmd_boot::run_capture(
                duration,
                token.as_deref(),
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
