// SPDX-License-Identifier: GPL-3.0-or-later
//! Program-load, self-link, and token probe rows (T6c1 split).

use super::bpf_sys::{
    BPF_PROG_LOAD, BPF_PROG_TYPE_TRACING, BPF_TOKEN_CREATE, BPF_TRACE_FSESSION, Insn, ProgAttr,
    TokenAttr, bpf, last_errno, load_prog_fd,
};
use crate::fd::OwnedFd;
use crate::probe::ProbeOutcome;
use core::ffi::c_void;

/// Loads a 2-insn `TRACING` program with `expected_attach_type =
/// FSESSION` against `attach_btf_id` (ratification C: the capability
/// probe MUST load with 58 — a plain fentry probe would `-EACCES` and
/// misreport). `mov r0, 0; exit` verifies as the session entry shape;
/// the fd (or errno) is the whole signal.
pub(crate) fn load_minimal_fsession(attach_btf_id: u32) -> Result<OwnedFd, i32> {
    // mov r0, 0; exit
    let insns = [
        Insn {
            code: 0xb7,
            dst_src: 0,
            off: 0,
            imm: 0,
        },
        Insn {
            code: 0x95,
            dst_src: 0,
            off: 0,
            imm: 0,
        },
    ];
    let license = b"GPL\0";
    let mut attr = ProgAttr {
        prog_type: BPF_PROG_TYPE_TRACING,
        insn_cnt: 2,
        insns: (&raw const insns).addr() as u64,
        license: (&raw const license).addr() as u64,
        rest: [0; 20],
    };
    // UAPI offsets (cf. `FexitProgAttr`): 68 is
    // `expected_attach_type` (high half of rest[5]); 108 is
    // `attach_btf_id` (high half of rest[10]).
    attr.rest[5] = (u64::from(BPF_TRACE_FSESSION)) << 32;
    attr.rest[10] = (u64::from(attach_btf_id)) << 32;
    // SAFETY: `attr` (+ pointed-to insns/license) outlive the syscall.
    load_prog_fd(|| unsafe {
        bpf(
            BPF_PROG_LOAD,
            (&raw mut attr).cast::<c_void>(),
            size_of::<ProgAttr>() as u32,
        )
    })
}

/// Info-only: is `BPF_TOKEN_CREATE` recognized by this kernel?
pub fn token_create_exists() -> ProbeOutcome {
    let mut attr = TokenAttr {
        flags: 0,
        bpffs_fd: u32::MAX,
    };
    // SAFETY: `attr` is a live stack struct; size matches its type.
    let ret = unsafe {
        bpf(
            BPF_TOKEN_CREATE,
            (&raw mut attr).cast::<c_void>(),
            size_of::<TokenAttr>() as u32,
        )
    };
    if ret >= 0 {
        let _owned = unsafe { OwnedFd::from_raw_fd(ret as i32) };
        return ProbeOutcome::pass("BPF_TOKEN_CREATE accepted call");
    }
    token_create_verdict(last_errno())
}

/// Reads the errno of `BPF_TOKEN_CREATE` on a bad bpffs fd.
fn token_create_verdict(errno: i32) -> ProbeOutcome {
    match errno {
        e if e == libc::EBADF => {
            ProbeOutcome::pass("BPF_TOKEN_CREATE recognized (EBADF on bad bpffs fd)")
        }
        e if e == libc::EPERM || e == libc::EACCES => ProbeOutcome::skipped(format!(
            "BPF_TOKEN_CREATE indeterminate (errno {e}: bpf() refused before reading the command)"
        )),
        e if e == libc::EINVAL => ProbeOutcome::skipped(
            "BPF_TOKEN_CREATE indeterminate (EINVAL: unknown cmd or rejected args)",
        ),
        e if e == libc::EOPNOTSUPP => ProbeOutcome::skipped("BPF_TOKEN_CREATE not supported"),
        e => ProbeOutcome::skipped(format!("BPF_TOKEN_CREATE unexpected errno {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_before_the_command_does_not_prove_tokens_exist() {
        // A kernel with tokens looks up the bad fd before it checks
        // any privilege, so it answers EBADF to everyone.
        assert!(matches!(
            token_create_verdict(libc::EBADF),
            ProbeOutcome::Pass { .. }
        ));
        // EPERM/EACCES come from the check in front of all commands
        // (5.14 with unprivileged BPF off, an LSM, seccomp): the same
        // answer an unknown command gets.
        for errno in [libc::EPERM, libc::EACCES] {
            assert!(
                matches!(token_create_verdict(errno), ProbeOutcome::Skipped { .. }),
                "errno {errno}"
            );
        }
    }
}
