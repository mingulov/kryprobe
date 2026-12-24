// SPDX-License-Identifier: GPL-3.0-or-later
//! What keeps every capture from working on this computer, and what to do
//! about it. Without this, a report would be empty and look normal.

use crate::cmd_doctor::parse_lockdown_mode;
use crate::live::LiveError;
use kryprobe_privilege::btf_resolve::{AttachOutcome, ConfiguredPoint};
use kryprobe_privilege::host;
use kryprobe_privilege::kallsyms;
use std::fs::read_to_string;

const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

/// Core programs that see an operation. The other two only see that an
/// algorithm is allocated or freed.
const OPERATIONS: &[&str] = &[
    "kcrypto_skenc",
    "kcrypto_skdec",
    "kcrypto_aeadenc",
    "kcrypto_aeaddec",
    "kcrypto_ahash",
    "kcrypto_shash",
    "kcrypto_finup",
];

/// The first obstacle that can be known before the probes are loaded.
pub(crate) fn find() -> Option<String> {
    let status = read_to_string("/proc/self/status").unwrap_or_default();
    missing_capabilities(&status, host::euid_is_root())
        .or_else(|| {
            let outside = host::in_initial_user_namespace();
            (!outside && has(&status, "CapEff:", CAP_BPF)).then_some(
                "the kernel does not allow this in a user namespace, for example in a rootless \
                 container; run KryProbe on the host",
            )
        })
        .or_else(of_kernel)
        .map(str::to_owned)
}

/// Whether `token mint` would make a program that this container cannot start:
/// the kernel refuses a file with capabilities that no process here can have.
pub(crate) fn of_mint() -> Option<&'static str> {
    let status = read_to_string("/proc/self/status").unwrap_or_default();
    beyond_reach(&status)
}

const OUT_OF_REACH: &str = "nothing in this container can have CAP_BPF and CAP_PERFMON; start it \
     with '--cap-add BPF --cap-add PERFMON' (not possible in a rootless container), or run \
     KryProbe on the host";

fn beyond_reach(status: &str) -> Option<&'static str> {
    let reachable = |cap| has(status, "CapBnd:", cap);
    (!reachable(CAP_BPF) || !reachable(CAP_PERFMON)).then_some(OUT_OF_REACH)
}

fn missing_capabilities(status: &str, root: bool) -> Option<&'static str> {
    let effective = |cap| has(status, "CapEff:", cap);
    if effective(CAP_SYS_ADMIN) {
        return None;
    }
    match (effective(CAP_BPF), effective(CAP_PERFMON)) {
        (true, true) => None,
        (true, false) => Some("CAP_PERFMON is missing; a capture needs CAP_BPF and CAP_PERFMON"),
        // An ordinary user gets the advice to use root or `token mint`.
        (false, _) if root => Some(
            beyond_reach(status)
                .unwrap_or("this process gave up CAP_BPF; a capture needs CAP_BPF and CAP_PERFMON"),
        ),
        (false, _) => None,
    }
}

/// Whether a line of `/proc/self/status` holds a capability. An unreadable
/// file has none.
fn has(status: &str, line: &str, cap: u32) -> bool {
    let bits = status.lines().find_map(|text| text.strip_prefix(line));
    bits.and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        .is_some_and(|bits| bits >> cap & 1 == 1)
}

/// A setting of the kernel that stops all probes.
pub(crate) fn of_kernel() -> Option<&'static str> {
    let lockdown = read_to_string("/sys/kernel/security/lockdown").unwrap_or_default();
    if parse_lockdown_mode(&lockdown) == Some("confidentiality") {
        return Some(
            "this kernel is locked down (mode 'confidentiality') and lets no program read \
             kernel data; KryProbe cannot work here",
        );
    }
    tracing_is_off().then_some(
        "the function tracing of this kernel is switched off, so no probe sees a call; \
         'sysctl kernel.ftrace_enabled=1' switches it on",
    )
}

/// The kernel keeps all probes attached, but none of them runs. Linux 7.4 does
/// not allow this while probes are attached, 6.12 does.
pub(crate) fn tracing_is_off() -> bool {
    read_to_string("/proc/sys/kernel/ftrace_enabled").is_ok_and(|value| value.trim() == "0")
}

/// Says that this happened during a capture.
pub(crate) fn note_tracing_off() {
    kryprobe_privilege::note!(
        "report: somebody switched the function tracing of the kernel off \
         (kernel.ftrace_enabled=0); no call is seen until it is switched on"
    );
}

/// A capture that sees no operation at all must not start: its report would
/// look as if nothing used the crypto API.
pub(crate) fn check_attached(points: &[ConfiguredPoint]) -> Result<(), LiveError> {
    let attached = |name: &str| {
        points.iter().any(|point| {
            point.name == name && matches!(point.attach, Some(AttachOutcome::Attached))
        })
    };
    let seen = OPERATIONS.iter().filter(|name| attached(name)).count();
    if seen == 0 {
        return Err(LiveError::Unusable(
            "none of the probes that see encryption and hashing could be attached on this \
             kernel; 'kryprobe doctor' shows why"
                .to_owned(),
        ));
    }
    if kallsyms::names_are_hidden() {
        let why = if host::euid_is_root() {
            "/proc/sys/kernel/kptr_restrict is 2"
        } else {
            "'kryprobe token mint' does not allow it; run KryProbe as root"
        };
        kryprobe_privilege::note!(
            "kryprobe: note: the origin of all calls is unknown, because the kernel hides the \
             names of its functions: {why}"
        );
    }
    if seen < OPERATIONS.len() {
        kryprobe_privilege::note!(
            "kryprobe: warning: only {seen} of the {} main functions are observed on this kernel; \
             calls of the others are not counted",
            OPERATIONS.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(effective: &[u32], bounding: &[u32]) -> String {
        let bits = |caps: &[u32]| caps.iter().fold(0u64, |bits, cap| bits | 1 << cap);
        format!(
            "Name:\tkryprobe\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\n",
            bits(effective),
            bits(bounding)
        )
    }

    #[test]
    fn the_missing_capability_is_named() {
        let all = [CAP_SYS_ADMIN, CAP_PERFMON, CAP_BPF];
        for good in [&all[..], &[CAP_SYS_ADMIN], &[CAP_BPF, CAP_PERFMON]] {
            assert_eq!(missing_capabilities(&status(good, &all), true), None);
        }
        let only_bpf = missing_capabilities(&status(&[CAP_BPF], &all), true);
        assert!(only_bpf.is_some_and(|text| text.starts_with("CAP_PERFMON is missing")));
        // Root of a usual container, then an ordinary user.
        let container = status(&[0, 1], &[0, 1]);
        assert_eq!(missing_capabilities(&container, true), Some(OUT_OF_REACH));
        assert_eq!(missing_capabilities(&container, false), None);
        assert!(missing_capabilities("", true).is_some());
    }

    #[test]
    fn a_mint_needs_both_capabilities_in_reach() {
        assert_eq!(beyond_reach(&status(&[], &[CAP_BPF, CAP_PERFMON])), None);
        for bounding in [&[CAP_BPF][..], &[CAP_PERFMON], &[CAP_SYS_ADMIN]] {
            assert_eq!(beyond_reach(&status(&[], bounding)), Some(OUT_OF_REACH));
        }
    }
}
