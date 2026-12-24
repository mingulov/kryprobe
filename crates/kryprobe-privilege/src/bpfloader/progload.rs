// SPDX-License-Identifier: GPL-3.0-or-later
//! Raw `BPF_PROG_LOAD`. Attr sizes are compile-time asserted.
//!
//! K1 adds [`prog_load_fexit_raw`]: `TRACING` + expected `FEXIT` +
//! per-prog `attach_btf_id` (R1 — `evidence/k0/P1-attach-matrix.txt`; the
//! Task-1 fentry shape migrated to exit-edge tracing per ruling C1).
//!
//! The unit tests check the attrs that [`plain_prog_attr`] and
//! [`plain_fexit_attr`] build, without privileges and without a syscall.

use crate::probe::bpf_sys::{
    BPF_PROG_LOAD, BPF_PROG_TYPE_KPROBE, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, BPF_TRACE_FEXIT,
    BPF_TRACE_FSESSION, BPF_TRACE_UPROBE_MULTI, bpf,
};
use core::ffi::{c_long, c_void};
use std::os::fd::RawFd;

/// Verifier log verbosity (2 = verbose).
const LOG_LEVEL: u32 = 2;

/// Verifier log verbosity for kcrypto loads (1 = errors + stats).
///
/// The 9 kcrypto programs are loop-bearing (~600 insns each: key
/// zero/hash/name-scan loops), and their level-2 verbose log exceeds
/// ANY reasonable buffer (measured: overflows even 64MiB) — at which
/// point the kernel fails the load with `ENOSPC` instead of truncating
/// (the verbose log must be complete to be useful). Level 1 keeps the
/// error + verdict lines the `LoadFailed` tail needs while bounding the
/// volume to ~100 bytes on success
/// (`evidence/k1-2/step3-enospc-rootcause.txt`). The loop-free spine
/// keeps level 2 (frozen behavior).
const KCRYPTO_LOG_LEVEL: u32 = 1;

/// `BPF_PROG_LOAD` attr through `expected_attach_type` (72 bytes, UAPI order).
#[repr(C)]
pub(crate) struct ProgLoadAttr {
    pub(crate) prog_type: u32,
    pub(crate) insn_cnt: u32,
    pub(crate) insns: u64,
    pub(crate) license: u64,
    pub(crate) log_level: u32,
    pub(crate) log_size: u32,
    pub(crate) log_buf: u64,
    pub(crate) kern_version: u32,
    pub(crate) prog_flags: u32,
    pub(crate) prog_name: [u8; 16],
    pub(crate) prog_ifindex: u32,
    pub(crate) expected_attach_type: u32,
}

const _: () = assert!(size_of::<ProgLoadAttr>() == 72);

/// `BPF_PROG_LOAD` attr for fexit through the attach union (116 bytes,
/// UAPI order): the K0-proven shape (`attach_btf_id` at load,
/// no prog BTF — `evidence/k0/P1-attach-matrix.txt` R1).
#[repr(C)]
pub(crate) struct FexitProgAttr {
    pub(crate) prog_type: u32,
    pub(crate) insn_cnt: u32,
    pub(crate) insns: u64,
    pub(crate) license: u64,
    pub(crate) log_level: u32,
    pub(crate) log_size: u32,
    pub(crate) log_buf: u64,
    pub(crate) kern_version: u32,
    pub(crate) prog_flags: u32,
    pub(crate) prog_name: [u8; 16],
    pub(crate) prog_ifindex: u32,
    pub(crate) expected_attach_type: u32,
    pub(crate) prog_btf_fd: u32,
    pub(crate) func_info_rec_size: u32,
    pub(crate) func_info: u64,
    pub(crate) func_info_cnt: u32,
    pub(crate) line_info_rec_size: u32,
    pub(crate) line_info: u64,
    pub(crate) line_info_cnt: u32,
    pub(crate) attach_btf_id: u32,
    pub(crate) attach_union: u32,
}

/// Bytes handed to the kernel for the fexit prog attr: the 116-byte
/// UAPI prefix, not the 4-byte alignment tail `repr(C)` appends.
pub(crate) const FEXIT_PROG_ATTR_LEN: u32 = 116;

const _: () = assert!(size_of::<FexitProgAttr>() == 120);

// W8: the fentry split is gone — lifecycle loads ride
// `prog_load_fsession_raw`; api-returns keeps `prog_load_fexit_raw`.

/// Route a program section to its tracing attach type: `fsession/` →
/// `FSESSION`, `fentry/` → `FENTRY`, `fexit/` → `FEXIT` (nonempty
/// target required); anything else is not a tracing program. Pure
/// for tests; the load dispatch builds each program's spec from
/// this. (W8: lifecycle objects carry `fsession/` only; the
/// fentry/fexit arms serve the frozen api-returns path and stale
/// objects, which the lifecycle allowlist refuses first.)
#[must_use]
pub(crate) fn attach_type_for_section(section: &str) -> Option<u32> {
    if section
        .strip_prefix("fsession/")
        .is_some_and(|rest| !rest.is_empty())
    {
        Some(BPF_TRACE_FSESSION)
    } else if section
        .strip_prefix("fentry/")
        .is_some_and(|rest| !rest.is_empty())
    {
        Some(BPF_TRACE_FENTRY)
    } else if section
        .strip_prefix("fexit/")
        .is_some_and(|rest| !rest.is_empty())
    {
        Some(BPF_TRACE_FEXIT)
    } else {
        None
    }
}

static LICENSE: &[u8; 4] = b"GPL\0";

fn prog_name16(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let bytes = name.as_bytes();
    let len = bytes.len().min(15);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

/// One program load's attr inputs: the values the
/// constructors project (pointers as `u64`, exactly as the attrs
/// carry them; `attach_btf_id` is 0 unless tracing; `attach_union`
/// is 0 unless module-fentry (P4: the module BTF object fd rides
/// the `attach_prog_fd`/`attach_btf_obj_fd` union word)).
pub(crate) struct ProgSpec<'a> {
    pub(crate) prog_type: u32,
    pub(crate) name: &'a str,
    pub(crate) insns_ptr: u64,
    pub(crate) insn_cnt: u32,
    pub(crate) log_level: u32,
    pub(crate) log_ptr: u64,
    pub(crate) log_len: u32,
    pub(crate) expected_attach_type: u32,
    pub(crate) attach_btf_id: u32,
    pub(crate) attach_union: u32,
}

/// Plain 72-byte spine attr .
pub(crate) fn plain_prog_attr(spec: &ProgSpec<'_>) -> ProgLoadAttr {
    ProgLoadAttr {
        prog_type: spec.prog_type,
        insn_cnt: spec.insn_cnt,
        insns: spec.insns_ptr,
        license: LICENSE.as_ptr() as u64,
        log_level: spec.log_level,
        log_size: spec.log_len,
        log_buf: spec.log_ptr,
        kern_version: 0,
        prog_flags: 0,
        prog_name: prog_name16(spec.name),
        prog_ifindex: 0,
        expected_attach_type: spec.expected_attach_type,
    }
}

/// Plain 116-byte fexit attr (the K0-proven
/// shape with per-prog `attach_btf_id` at load).
pub(crate) fn plain_fexit_attr(spec: &ProgSpec<'_>) -> FexitProgAttr {
    FexitProgAttr {
        prog_type: spec.prog_type,
        insn_cnt: spec.insn_cnt,
        insns: spec.insns_ptr,
        license: LICENSE.as_ptr() as u64,
        log_level: spec.log_level,
        log_size: spec.log_len,
        log_buf: spec.log_ptr,
        kern_version: 0,
        prog_flags: 0,
        prog_name: prog_name16(spec.name),
        prog_ifindex: 0,
        expected_attach_type: spec.expected_attach_type,
        prog_btf_fd: 0,
        func_info_rec_size: 0,
        func_info: 0,
        func_info_cnt: 0,
        line_info_rec_size: 0,
        line_info: 0,
        line_info_cnt: 0,
        attach_btf_id: spec.attach_btf_id,
        attach_union: spec.attach_union,
    }
}

/// The three log fields of a load. An empty `log` asks for none; the kernel
/// refuses a level without a buffer.
fn log_request(log: &mut [u8], level: u32) -> (u32, u64, u32) {
    if log.is_empty() {
        (0, 0, 0)
    } else {
        (level, log.as_mut_ptr() as u64, log.len() as u32)
    }
}

/// Raw `BPF_PROG_LOAD`; `log` receives the verifier log. Returns fd or -1.
///
/// Crate-private: reached only via the load facet's instantiate path.
pub(crate) fn prog_load_raw(
    name: &str,
    insn_bytes: &[u8],
    insn_cnt: u32,
    log: &mut [u8],
) -> c_long {
    let (log_level, log_ptr, log_len) = log_request(log, LOG_LEVEL);
    // SAFETY: attr + pointees (insns, license, log) outlive the syscall.
    unsafe {
        let mut attr = plain_prog_attr(&ProgSpec {
            prog_type: BPF_PROG_TYPE_KPROBE,
            name,
            insns_ptr: insn_bytes.as_ptr() as u64,
            insn_cnt,
            log_level,
            log_ptr,
            log_len,
            expected_attach_type: BPF_TRACE_UPROBE_MULTI,
            attach_btf_id: 0,
            attach_union: 0,
        });
        bpf(
            BPF_PROG_LOAD,
            (&raw mut attr).cast::<c_void>(),
            size_of::<ProgLoadAttr>() as u32,
        )
    }
}

/// Raw `BPF_PROG_LOAD` for a program of the kprobe kind: `attach_type` is
/// `BPF_TRACE_KPROBE_MULTI` or `BPF_TRACE_KPROBE_SESSION`. The functions are
/// named when it is linked. Returns fd or -1.
pub(crate) fn prog_load_kprobe_raw(
    name: &str,
    insn_bytes: &[u8],
    insn_cnt: u32,
    attach_type: u32,
    log: &mut [u8],
) -> c_long {
    let (log_level, log_ptr, log_len) = log_request(log, KCRYPTO_LOG_LEVEL);
    let mut attr = plain_prog_attr(&ProgSpec {
        prog_type: BPF_PROG_TYPE_KPROBE,
        name,
        insns_ptr: insn_bytes.as_ptr() as u64,
        insn_cnt,
        log_level,
        log_ptr,
        log_len,
        expected_attach_type: attach_type,
        attach_btf_id: 0,
        attach_union: 0,
    });
    // SAFETY: attr + pointees (insns, license, log) outlive the syscall.
    unsafe {
        bpf(
            BPF_PROG_LOAD,
            (&raw mut attr).cast::<c_void>(),
            size_of::<ProgLoadAttr>() as u32,
        )
    }
}

/// Raw `BPF_PROG_LOAD` for one fexit program; `log` receives the
/// verifier log. Returns fd or -1.
///
/// `TRACING(26)` + expected `FEXIT(25)` + per-prog `attach_btf_id` at
/// load (R1), a 116-byte attr. No prog BTF (K0 P1 attaches without it).
/// `attach_btf_obj_fd` is that of the module with the function, or 0.
///
/// Crate-private: reached only via [`load_kcrypto`](super::instantiate::load_kcrypto).
pub(crate) fn prog_load_fexit_raw(
    name: &str,
    insn_bytes: &[u8],
    insn_cnt: u32,
    attach_btf_id: u32,
    attach_btf_obj_fd: RawFd,
    log: &mut [u8],
) -> c_long {
    let (log_level, log_ptr, log_len) = log_request(log, KCRYPTO_LOG_LEVEL);
    // SAFETY: attr + pointees (insns, license, log) outlive the syscall.
    unsafe {
        let mut attr = plain_fexit_attr(&ProgSpec {
            prog_type: BPF_PROG_TYPE_TRACING,
            name,
            insns_ptr: insn_bytes.as_ptr() as u64,
            insn_cnt,
            log_level,
            log_ptr,
            log_len,
            expected_attach_type: BPF_TRACE_FEXIT,
            attach_btf_id,
            attach_union: attach_btf_obj_fd as u32,
        });
        bpf(
            BPF_PROG_LOAD,
            (&raw mut attr).cast::<c_void>(),
            FEXIT_PROG_ATTR_LEN,
        )
    }
}

/// Raw `BPF_PROG_LOAD` for a module-fentry program (P4): the same
/// 116-byte UAPI shape as fexit, `expected_attach_type = FENTRY`,
/// `attach_btf_id` = the target module function's BTF id (global —
/// module BTF ids address the split image), `attach_union` = the
/// module BTF object fd (`attach_btf_obj_fd`, found by kernel-name
/// discovery; the fd must outlive this call only — the loaded
/// program holds its own BTF reference).
pub(crate) fn prog_load_fentry_raw(
    name: &str,
    insn_bytes: &[u8],
    insn_cnt: u32,
    attach_btf_id: u32,
    attach_btf_obj_fd: RawFd,
    log: &mut [u8],
) -> c_long {
    let (log_level, log_ptr, log_len) = log_request(log, KCRYPTO_LOG_LEVEL);
    // SAFETY: attr + pointees (insns, license, log) outlive the syscall.
    unsafe {
        let mut attr = plain_fexit_attr(&ProgSpec {
            prog_type: BPF_PROG_TYPE_TRACING,
            name,
            insns_ptr: insn_bytes.as_ptr() as u64,
            insn_cnt,
            log_level,
            log_ptr,
            log_len,
            expected_attach_type: BPF_TRACE_FENTRY,
            attach_btf_id,
            attach_union: attach_btf_obj_fd as u32,
        });
        bpf(
            BPF_PROG_LOAD,
            (&raw mut attr).cast::<c_void>(),
            FEXIT_PROG_ATTR_LEN,
        )
    }
}

/// Raw `BPF_PROG_LOAD` for an fsession program (T06 W8): the same
/// 116-byte UAPI shape as fexit, `expected_attach_type = FSESSION`
/// (58), `attach_btf_id` = the target kernel function's BTF id.
/// Floor 7.0+: older kernels refuse with `EINVAL` (unknown attach
/// type), which the lifecycle bringup maps to a typed pre-7.0
/// refusal — never retried as fentry/fexit.
pub(crate) fn prog_load_fsession_raw(
    name: &str,
    insn_bytes: &[u8],
    insn_cnt: u32,
    attach_btf_id: u32,
    log: &mut [u8],
) -> c_long {
    let (log_level, log_ptr, log_len) = log_request(log, KCRYPTO_LOG_LEVEL);
    // SAFETY: attr + pointees (insns, license, log) outlive the syscall.
    unsafe {
        let mut attr = plain_fexit_attr(&ProgSpec {
            prog_type: BPF_PROG_TYPE_TRACING,
            name,
            insns_ptr: insn_bytes.as_ptr() as u64,
            insn_cnt,
            log_level,
            log_ptr,
            log_len,
            expected_attach_type: BPF_TRACE_FSESSION,
            attach_btf_id,
            attach_union: 0,
        });
        bpf(
            BPF_PROG_LOAD,
            (&raw mut attr).cast::<c_void>(),
            FEXIT_PROG_ATTR_LEN,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Never a real fd: constructors never syscall, so this value only
    /// proves fd placement (never dereferenced, never closed).
    const FAKE_FD: RawFd = 123_456_789;

    fn spine_spec() -> ProgSpec<'static> {
        ProgSpec {
            prog_type: BPF_PROG_TYPE_KPROBE,
            name: "entry",
            insns_ptr: 0x1000,
            insn_cnt: 7,
            log_level: LOG_LEVEL,
            log_ptr: 0x2000,
            log_len: 1024,
            expected_attach_type: BPF_TRACE_UPROBE_MULTI,
            attach_btf_id: 0,
            attach_union: 0,
        }
    }

    fn fexit_spec() -> ProgSpec<'static> {
        ProgSpec {
            prog_type: BPF_PROG_TYPE_TRACING,
            name: "fexit_crypto",
            insns_ptr: 0x3000,
            insn_cnt: 600,
            log_level: KCRYPTO_LOG_LEVEL,
            log_ptr: 0x4000,
            log_len: 2048,
            expected_attach_type: BPF_TRACE_FEXIT,
            attach_btf_id: 4242,
            attach_union: 0,
        }
    }

    #[test]
    fn a_load_without_a_buffer_asks_for_no_log() {
        assert_eq!(log_request(&mut [], KCRYPTO_LOG_LEVEL), (0, 0, 0));
        let mut log = [0u8; 8];
        let at = log.as_mut_ptr() as u64;
        assert_eq!(log_request(&mut log, LOG_LEVEL), (LOG_LEVEL, at, 8));
    }

    #[test]
    fn kernel_attr_lens_pin_uapi_prefixes() {
        // The kernel lengths exclude the `repr(C)` alignment tails (116,
        // not 120): pin them so an accidental `size_of` swap fails here instead of E2BIG at load.
        assert_eq!(FEXIT_PROG_ATTR_LEN, 116);
    }

    #[test]
    fn plain_spine_attr_is_todays_72_bytes() {
        // The spine `None` path: frozen bytes (flags 0, uprobe-multi
        // attach, level-2 log) — any drift breaks privileged loads.
        let spec = spine_spec();
        let attr = plain_prog_attr(&spec);
        assert_eq!(attr.prog_type, BPF_PROG_TYPE_KPROBE);
        assert_eq!(attr.insn_cnt, 7);
        assert_eq!(attr.insns, 0x1000);
        assert_eq!(attr.log_level, LOG_LEVEL);
        assert_eq!(attr.log_size, 1024);
        assert_eq!(attr.log_buf, 0x2000);
        assert_eq!(attr.prog_flags, 0);
        assert_eq!(&attr.prog_name[..5], b"entry");
        assert_eq!(attr.prog_name[5], 0);
        assert_eq!(attr.expected_attach_type, BPF_TRACE_UPROBE_MULTI);
        assert_eq!(size_of::<ProgLoadAttr>(), 72);
    }

    fn fsession_spec() -> ProgSpec<'static> {
        ProgSpec {
            prog_type: BPF_PROG_TYPE_TRACING,
            name: "fsession_crypto",
            insns_ptr: 0x5000,
            insn_cnt: 100,
            log_level: KCRYPTO_LOG_LEVEL,
            log_ptr: 0x6000,
            log_len: 2048,
            expected_attach_type: BPF_TRACE_FSESSION,
            attach_btf_id: 5150,
            attach_union: 0,
        }
    }

    #[test]
    fn module_fentry_attr_carries_obj_fd_in_union() {
        // P4: the module BTF object fd rides the attach union
        // word (0 everywhere
        // else — the specs above pin the zero).
        let mut spec = fsession_spec();
        spec.expected_attach_type = BPF_TRACE_FENTRY;
        spec.attach_union = FAKE_FD as u32;
        let plain = plain_fexit_attr(&spec);
        assert_eq!(plain.attach_btf_id, 5150);
        assert_eq!(plain.attach_union, FAKE_FD as u32);
    }

    #[test]
    fn plain_fsession_attr_pins_tracing_session_shape() {
        // The W8 session: fsession loads pin TRACING + FSESSION(58)
        // (not FENTRY/FEXIT) with the per-prog id at load, flags 0.
        let spec = fsession_spec();
        let attr = plain_fexit_attr(&spec);
        assert_eq!(attr.prog_type, BPF_PROG_TYPE_TRACING);
        assert_eq!(attr.attach_btf_id, 5150);
        assert_eq!(attr.expected_attach_type, BPF_TRACE_FSESSION);
        assert_ne!(attr.expected_attach_type, BPF_TRACE_FENTRY);
        assert_ne!(attr.expected_attach_type, BPF_TRACE_FEXIT);
        assert_eq!(attr.prog_flags, 0);
        assert_eq!(attr.log_level, KCRYPTO_LOG_LEVEL);
        assert_eq!(size_of::<FexitProgAttr>(), 120);
    }

    #[test]
    fn attach_type_routes_by_section_prefix() {
        assert_eq!(
            attach_type_for_section("fentry/crypto_skcipher_encrypt"),
            Some(BPF_TRACE_FENTRY)
        );
        assert_eq!(
            attach_type_for_section("fexit/crypto_skcipher_encrypt"),
            Some(BPF_TRACE_FEXIT)
        );
        assert_eq!(attach_type_for_section("kprobe/x"), None);
        assert_eq!(attach_type_for_section("fentry"), None);
        assert_eq!(attach_type_for_section(""), None);
    }

    #[test]
    fn plain_fexit_attr_carries_attach_btf_id() {
        // The fexit `None` path: TRACING + FEXIT + per-prog id at load
        // (R1), flags 0, level-1 log — the K0-proven shape.
        let spec = fexit_spec();
        let attr = plain_fexit_attr(&spec);
        assert_eq!(attr.prog_type, BPF_PROG_TYPE_TRACING);
        assert_eq!(attr.attach_btf_id, 4242);
        assert_eq!(attr.expected_attach_type, BPF_TRACE_FEXIT);
        assert_eq!(attr.prog_flags, 0);
        assert_eq!(attr.log_level, KCRYPTO_LOG_LEVEL);
        assert_eq!(size_of::<FexitProgAttr>(), 120);
    }
}
