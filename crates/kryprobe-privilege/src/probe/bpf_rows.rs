// SPDX-License-Identifier: GPL-3.0-or-later
//! Kernel/bpf()-syscall/map probe rows (T6c1 split).

use super::bpf_sys::{
    BPF_MAP_CREATE, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_RINGBUF, bpf, denied_or_skipped, fd_or_errno,
    last_errno,
};
use super::decoders::parse_kernel_release;
use crate::bpfloader::mapcreate::map_create_raw;
use crate::fd::OwnedFd;
use crate::probe::ProbeOutcome;

/// Report the running kernel release (informational only: the
/// capability probes below decide support, never this number —
/// api-returns runs wherever BTF + fexit + ringbuf exist).
pub fn kernel_release() -> ProbeOutcome {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return ProbeOutcome::skipped("uname failed");
    }
    let raw = uts
        .release
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect::<Vec<u8>>();
    let text = String::from_utf8_lossy(&raw);
    match parse_kernel_release(&text) {
        Some(v) => ProbeOutcome::pass(format!(
            "kernel {}.{} (informational; capability probes decide)",
            v.0, v.1
        )),
        None => ProbeOutcome::skipped(format!("unparseable release '{text}'")),
    }
}

/// `BPF_MAP_CREATE` with empty args: EINVAL proves the syscall exists.
pub fn bpf_syscall() -> ProbeOutcome {
    // SAFETY: null attr with size 0 copies nothing; kernel rejects args.
    let ret = unsafe { bpf(BPF_MAP_CREATE, std::ptr::null_mut(), 0) };
    if ret >= 0 {
        let _owned = unsafe { OwnedFd::from_raw_fd(ret as i32) };
        return ProbeOutcome::pass("bpf() accepted empty MAP_CREATE");
    }
    let errno = last_errno();
    if errno == libc::EPERM || errno == libc::EACCES {
        ProbeOutcome::denied("bpf_syscall", errno)
    } else if errno == libc::EINVAL {
        ProbeOutcome::pass("bpf() present (EINVAL on empty args)")
    } else {
        ProbeOutcome::skipped(format!("bpf() unexpected errno {errno}"))
    }
}

/// Creates a real one-entry ARRAY map; the fd closes via RAII.
pub fn map_create() -> ProbeOutcome {
    match fd_or_errno(map_create_raw(BPF_MAP_TYPE_ARRAY, 4, 8, 1, None)) {
        Ok(_fd) => ProbeOutcome::pass("ARRAY map created"),
        Err(errno) => denied_or_skipped("map_create", errno),
    }
}

/// Creates a real RINGBUF map; the fd closes via RAII.
pub fn ringbuf_create() -> ProbeOutcome {
    match fd_or_errno(map_create_raw(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, None)) {
        Ok(_fd) => ProbeOutcome::pass("RINGBUF map created"),
        Err(errno) => denied_or_skipped("ringbuf_create", errno),
    }
}
