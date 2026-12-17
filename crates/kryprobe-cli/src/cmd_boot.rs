// SPDX-License-Identifier: GPL-3.0-or-later
//! `kryprobe boot` legs: capture, finalize, persist, units.
//!
//! Thin argv/exit-code shells over [`boot`](crate::boot): each handler
//! resolves its inputs (layout, clock, mint), delegates to the leg,
//! and maps the outcome to the kp2 exit family. Arg-shape errors exit
//! 2 at the parse layer; the handlers below only see well-formed
//! inputs plus environment/filesystem truth.

use crate::boot::{
    BOOT_DEFAULT_DURATION_SECS, BootCaptureConfig, LayoutOverrides, ServiceResult,
    production_capture, render_units, resolve_layout, run_boot_capture_with, run_boot_finalize,
    run_boot_persist,
};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Runs `boot capture`: one gated boot capture into the rundir.
/// Returns the leg exit (0/3/4/5/1 — see [`run_boot_capture_with`]).
#[allow(clippy::too_many_arguments)]
pub fn run_capture(
    duration: Option<u64>,
    token: Option<&Path>,
    run_root: Option<&Path>,
    store_root: Option<&Path>,
    boot_id: Option<&str>,
    stderr: &mut dyn Write,
) -> i32 {
    // The authoritative execution t0 precedes ALL leg work (layout,
    // rundir, the library's later session-entry clock): `timing.json`
    // measures every duration from this one stamp.
    let started_ns = match kryprobe_privilege::host::monotonic_ns() {
        Ok(ns) => ns,
        Err(err) => {
            let _ = writeln!(stderr, "boot capture: readiness clock unreadable: {err}");
            return 1;
        }
    };
    let layout = match resolve_layout(&LayoutOverrides {
        run_root: run_root.map(Path::to_owned),
        store_root: store_root.map(Path::to_owned),
        boot_id: boot_id.map(str::to_owned),
    }) {
        Ok(layout) => layout,
        Err(err) => {
            let _ = writeln!(stderr, "boot capture: {err}");
            // An unreadable /proc boot id is environmental (exit 4);
            // a malformed explicit/env id is caller input (exit 2).
            return match err {
                crate::boot::LayoutError::InvalidBootId(_) => 2,
                crate::boot::LayoutError::BootIdUnreadable(_) => 4,
            };
        }
    };
    // The induction-only stall parses at the input layer (like the
    // boot id): malformed is operator usage (exit 2), never a silent
    // no-stall leg.
    let induction_stall_ms = match crate::boot::induction_stall_from_env() {
        Ok(stall) => stall,
        Err(detail) => {
            let _ = writeln!(stderr, "boot capture: {detail}");
            return 2;
        }
    };
    let cfg = BootCaptureConfig {
        layout,
        duration_secs: duration.unwrap_or(BOOT_DEFAULT_DURATION_SECS),
        started_ns,
        notify_socket: crate::boot::BootNotify::socket_from_env(),
        induction_stall_ms,
    };
    let token_owned = token.map(Path::to_owned);
    run_boot_capture_with(
        &cfg,
        |notify| production_capture(cfg.duration_secs, token_owned.clone(), notify),
        stderr,
    )
}

/// Runs `boot finalize` (the unit's owned failure handler): persists
/// the service result, synthesizes the failure receipt when the
/// capture left none. ALWAYS exits 0 — boot MUST continue.
pub fn run_finalize(
    run_root: Option<&Path>,
    store_root: Option<&Path>,
    boot_id: Option<&str>,
    stderr: &mut dyn Write,
) -> i32 {
    let layout = match resolve_layout(&LayoutOverrides {
        run_root: run_root.map(Path::to_owned),
        store_root: store_root.map(Path::to_owned),
        boot_id: boot_id.map(str::to_owned),
    }) {
        Ok(layout) => layout,
        // Even layout failure exits 0 here (loud): finalize owns
        // boot-continuation, and a nonzero ExecStopPost would only
        // rename the unit result while hiding this note.
        Err(err) => {
            let _ = writeln!(stderr, "boot finalize: {err} (nothing persisted)");
            return 0;
        }
    };
    let now_ns = kryprobe_privilege::host::monotonic_ns().unwrap_or(0);
    let minted = crate::workload::mint_session_id().ok();
    run_boot_finalize(
        &layout,
        &ServiceResult::from_env(),
        now_ns,
        &crate::live::api_session_kernel_identity(),
        minted.as_deref(),
        stderr,
    )
}

/// Runs `boot persist`: copies the rundir into the boot-ID-scoped
/// storedir and hashes it. Exit 0 faithful, 1 persistence failure.
pub fn run_persist(
    run_root: Option<&Path>,
    store_root: Option<&Path>,
    boot_id: Option<&str>,
    stderr: &mut dyn Write,
) -> i32 {
    let layout = match resolve_layout(&LayoutOverrides {
        run_root: run_root.map(Path::to_owned),
        store_root: store_root.map(Path::to_owned),
        boot_id: boot_id.map(str::to_owned),
    }) {
        Ok(layout) => layout,
        Err(err) => {
            let _ = writeln!(stderr, "boot persist: {err}");
            return match err {
                crate::boot::LayoutError::InvalidBootId(_) => 2,
                crate::boot::LayoutError::BootIdUnreadable(_) => 4,
            };
        }
    };
    run_boot_persist(&layout, stderr)
}

/// Runs `boot units`: prints both unit files to stdout, or writes
/// them into `--out-dir`. Exit 0 written, 1 write failure, 2 usage
/// (the parse layer owns prefix/dir shape — this shell only reports
/// I/O truth).
pub fn run_units(
    prefix: &str,
    out_dir: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let (capture, persist) = render_units(prefix);
    match out_dir {
        None => {
            let _ = writeln!(stdout, "# === {} ===", crate::boot::BOOT_UNIT_NAME);
            let _ = write!(stdout, "{capture}");
            let _ = writeln!(stdout, "# === {} ===", crate::boot::BOOT_PERSIST_UNIT_NAME);
            let _ = write!(stdout, "{persist}");
            0
        }
        Some(dir) => {
            for (name, text) in [
                (crate::boot::BOOT_UNIT_NAME, &capture),
                (crate::boot::BOOT_PERSIST_UNIT_NAME, &persist),
            ] {
                let path: PathBuf = dir.join(name);
                match kryprobe_report::write_generated_unit_atomic(&path, text) {
                    Ok(()) => {
                        let _ = writeln!(stderr, "wrote {}", path.display());
                    }
                    Err(err) => {
                        let _ =
                            writeln!(stderr, "boot units: cannot write {}: {err}", path.display());
                        return 1;
                    }
                }
            }
            0
        }
    }
}
