// SPDX-License-Identifier: GPL-3.0-or-later
//! `selftest token-smoke`: root token roundtrip (exit 0/1/4).
//!
//! Non-root exits 4 (`needs root`) before touching anything; root runs
//! the shared [`run_smoke_roundtrip`](kryprobe_privilege::token::run_smoke_roundtrip)
//! path. Kernels PROVEN to lack token delegation (the mint attempt
//! itself fails with the definitive absence signal — tier-2 I1, no
//! release parsing, so backports like RHEL 9.6+ on 5.14 run) exit 4
//! with the loud F-C3 env-gate marker
//! (`scripts/sudo_lane.py::SELFTEST_ENV_GATED_BODIES`); mints the
//! kernel refuses (`token-create` EPERM) exit 4 with the
//! `token-mint-refused` marker ONLY when the matched live oracle
//! agrees (R-AC1) — oracle disagreement stays loud. Other mint
//! denials also exit 4; worker failures and leaks are exit 1 (never
//! silent, never unmarked skips).

use crate::cmd_selftest::{locate_bpf_object, sibling_binary};
use kryprobe_privilege::host as priv_host;
use kryprobe_privilege::token::{TokenError, denial_proves_no_token_support, run_smoke_roundtrip};
use std::io::Write;

/// R-AC1 refused-mint gate: on a qualifying product refusal runs the
/// matched live oracle and, on agreement, writes the proof (both
/// syscall results + guest profile) plus the exact
/// `token-mint-refused` env-gate marker. True iff the leg is gated
/// (the caller exits 4 `unavailable`); false — oracle disagreement,
/// a failed proof write (tier-2 J4: NO marker after it), or any
/// other error — leaves the error for the loud arms below. (Both the
/// oracle and the classification live behind the privilege boundary,
/// 1B-M7: no `libc::` here.)
fn refused_gate(stderr: &mut dyn Write, err: &TokenError) -> bool {
    use kryprobe_privilege::token::confirm_mint_refused;
    let Some(refusal) = confirm_mint_refused(err) else {
        return false;
    };
    if writeln!(stderr, "{refusal}").is_err() {
        return false;
    }
    let _ = writeln!(
        stderr,
        "SKIP (env-gated): selftest-token-smoke requires token-mint-refused; see docs/lane-environment.md"
    );
    true
}

/// Runs `selftest token-smoke`.
pub fn run(stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    // Root gate via the privilege boundary (1B-M7: no `libc::` here).
    if !priv_host::euid_is_root() {
        let _ = writeln!(stderr, "selftest token-smoke: needs root (euid != 0)");
        return 4;
    }
    let Some(worker) = sibling_binary("token_worker", "KRYPROBE_TOKEN_WORKER") else {
        let _ = writeln!(stderr, "selftest token-smoke: missing token_worker sibling");
        return 4;
    };
    let Some(object) = locate_bpf_object() else {
        let _ = writeln!(
            stderr,
            "selftest token-smoke: missing object (run `cargo xtask build --bpf`)"
        );
        return 4;
    };
    match run_smoke_roundtrip(&worker, &object) {
        Ok(_) => crate::live::emit_stdout_text(
            stdout,
            stderr,
            "selftest token-smoke",
            "token-smoke: pass\n",
            0,
        ),
        // Proven-absence env-gate (tier-2 I1): the mint attempt
        // itself is the capability probe — skip ONLY on its
        // definitive absence signal, with the proof on the log.
        Err(err) if denial_proves_no_token_support(&err) => {
            let _ = writeln!(
                stderr,
                "selftest token-smoke: kernel lacks BPF token delegation (confirmed: {err})"
            );
            let _ = writeln!(
                stderr,
                "SKIP (env-gated): selftest-token-smoke requires kernel-6.9-token; see docs/lane-environment.md"
            );
            4
        }
        // Refused-mint env-gate (R-AC1): product token-create EPERM
        // + agreeing live oracle → proof + marker, exit 4. Before the
        // refused arm (which would swallow the refusal); disagreement,
        // and every post-mint failure (worker exit, leaks — the
        // oracle never runs for those), falls through and stays loud.
        Err(err) if refused_gate(&mut *stderr, &err) => 4,
        // Refusal classification lives behind the boundary (1B-M7).
        Err(TokenError::Denied { errno, .. }) if priv_host::errno_is_refused(errno) => {
            let _ = writeln!(
                stderr,
                "selftest token-smoke: kernel denied mint (errno {errno})"
            );
            4
        }
        Err(err) => {
            let _ = writeln!(stderr, "selftest token-smoke: {err}");
            1
        }
    }
}
