// SPDX-License-Identifier: GPL-3.0-or-later
//! Which kind of probe sees every call on the running kernel.
//!
//! From Linux 5.12 to 7.4 a task can be paused inside a fentry, fexit or
//! fsession program. Until it goes on, the kernel skips that program for all
//! other tasks on the CPU, and their calls are missed (issue #43). Programs of
//! the kprobe kind run without a pause. They cost more, so they are used only
//! where calls would be missed.
//!
//! All facts come from the running kernel, never from its version.

use crate::btf_resolve::{BtfError, resolve_func_presence, resolve_struct_members};

/// How the probes are attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    /// fentry, fexit and fsession programs.
    Trampoline,
    /// `kprobe.session`: arguments at the start of a call, result at its end.
    Session,
    /// `kprobe.multi` at the start of a call. It cannot see results.
    Entry,
}

impl ProbeKind {
    /// Its name in reports: what the kernel calls it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Trampoline => "fexit",
            Self::Session => "kprobe.session",
            Self::Entry => "kprobe.multi",
        }
    }
}

/// What the kernel says about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindFacts {
    /// One guard for each CPU: `struct bpf_prog` has the member `active`.
    pub guard_per_cpu: bool,
    /// Tasks can be paused inside the kernel. `None` when it cannot be read.
    pub can_pause: Option<bool>,
    /// `kprobe.multi` exists (`struct fprobe`).
    pub multi: bool,
    /// `kprobe.session` exists (`bpf_session_cookie`).
    pub session: bool,
    /// Probes at the end of a call share a small number of slots, which run out
    /// when tasks are paused: `struct fprobe` has the member `rethook`.
    pub shared_return_slots: bool,
}

/// The kind of probe for these facts, and why.
#[must_use]
pub fn choose(facts: &KindFacts) -> (ProbeKind, &'static str) {
    if !facts.guard_per_cpu {
        (ProbeKind::Trampoline, "a paused task blocks no other task")
    } else if facts.can_pause == Some(false) {
        (ProbeKind::Trampoline, "tasks are not paused in the kernel")
    } else if facts.session && facts.multi && !facts.shared_return_slots {
        (ProbeKind::Session, "a paused task would block other tasks")
    } else if facts.multi {
        (ProbeKind::Entry, "a paused task would block other tasks")
    } else {
        (ProbeKind::Trampoline, "this kernel has no better kind")
    }
}

/// Reads the facts of the running kernel.
pub fn read_facts() -> Result<KindFacts, BtfError> {
    let prog = resolve_struct_members("bpf_prog")?;
    let fprobe = match resolve_struct_members("fprobe") {
        Ok(members) => Some(members),
        Err(BtfError::MissingType { .. }) => None,
        Err(e) => return Err(e),
    };
    let session = resolve_func_presence(&["bpf_session_cookie"])?;
    Ok(KindFacts {
        guard_per_cpu: prog.iter().any(|m| m == "active"),
        can_pause: tasks_can_pause(),
        multi: fprobe.is_some(),
        session: session.values().all(|present| *present),
        shared_return_slots: fprobe.is_some_and(|f| f.iter().any(|m| m == "rethook")),
    })
}

/// Root only, and not readable in lockdown mode.
const PREEMPT_MODE: &str = "/sys/kernel/debug/sched/preempt";

/// Whether this kernel could also run without pausing tasks. Not from 7.0 on.
#[must_use]
pub fn pausing_is_optional() -> bool {
    std::fs::read_to_string(PREEMPT_MODE).is_ok_and(|mode| offers_voluntary(&mode))
}

fn offers_voluntary(mode: &str) -> bool {
    mode.split_whitespace()
        .any(|word| word.trim_matches(['(', ')']) == "voluntary")
}

/// Whether tasks can be paused inside the kernel now. Root can change it at any
/// time. `None` when it cannot be read.
#[must_use]
pub fn tasks_can_pause() -> Option<bool> {
    let mode = std::fs::read_to_string(PREEMPT_MODE).ok();
    let build = std::fs::read_to_string("/proc/sys/kernel/version").unwrap_or_default();
    can_pause(mode.as_deref(), &build)
}

/// `mode` is like `none (voluntary) full lazy`, with the active one in
/// brackets. `build` is the text of `uname -v`: without the word `PREEMPT` the
/// kernel never pauses tasks, with `PREEMPT_DYNAMIC` only `mode` can tell.
fn can_pause(mode: Option<&str>, build: &str) -> Option<bool> {
    let active = mode.and_then(|m| Some(m.split_once('(')?.1.split_once(')')?.0));
    match active {
        Some("none" | "voluntary") => Some(false),
        Some("full" | "lazy") => Some(true),
        _ if build.contains("PREEMPT_DYNAMIC") || build.is_empty() => None,
        _ => Some(build.contains("PREEMPT")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DYNAMIC: &str = "#1 SMP PREEMPT_DYNAMIC Sun Dec 20 21:52:25 UTC 2026";

    #[test]
    fn the_mode_in_brackets_counts() {
        assert_eq!(can_pause(Some("full (lazy) \n"), DYNAMIC), Some(true));
        assert_eq!(
            can_pause(Some("none voluntary (full) \n"), DYNAMIC),
            Some(true)
        );
        assert_eq!(
            can_pause(Some("none (voluntary) full lazy \n"), DYNAMIC),
            Some(false)
        );
        assert_eq!(
            can_pause(Some("(none) voluntary full \n"), DYNAMIC),
            Some(false)
        );
    }

    #[test]
    fn only_some_kernels_offer_a_mode_without_pauses() {
        assert!(offers_voluntary("none voluntary (full) \n"));
        assert!(offers_voluntary("none (voluntary) full lazy \n"));
        assert!(!offers_voluntary("full (lazy) \n"));
        assert!(!offers_voluntary(""));
    }

    #[test]
    fn without_a_mode_the_build_tells_or_it_is_unknown() {
        assert_eq!(can_pause(None, DYNAMIC), None);
        assert_eq!(
            can_pause(None, "#1 SMP Thu Oct 15 21:33:01 UTC 2026"),
            Some(false)
        );
        assert_eq!(
            can_pause(None, "#1 SMP PREEMPT Thu Oct 15 2026"),
            Some(true)
        );
        assert_eq!(
            can_pause(None, "#1 SMP PREEMPT_RT Thu Oct 15 2026"),
            Some(true)
        );
        assert_eq!(can_pause(None, ""), None);
        for odd in ["", "full lazy", "(new) full", "(full"] {
            assert_eq!(can_pause(Some(odd), DYNAMIC), None, "{odd:?}");
        }
    }

    /// Facts as read on these kernels, in the modes they can run in.
    #[test]
    fn real_kernels_get_the_kind_that_misses_nothing() {
        let facts = |guard_per_cpu, can_pause, multi, session, shared_return_slots| KindFacts {
            guard_per_cpu,
            can_pause,
            multi,
            session,
            shared_return_slots,
        };
        let yes = Some(true);
        let no = Some(false);
        for (kernel, facts, kind) in [
            (
                "7.5",
                facts(false, yes, true, true, false),
                ProbeKind::Trampoline,
            ),
            (
                "7.4 lazy",
                facts(true, yes, true, true, false),
                ProbeKind::Session,
            ),
            (
                "7.4 unknown",
                facts(true, None, true, true, false),
                ProbeKind::Session,
            ),
            (
                "6.18 voluntary",
                facts(true, no, true, true, false),
                ProbeKind::Trampoline,
            ),
            (
                "6.18 full",
                facts(true, yes, true, true, false),
                ProbeKind::Session,
            ),
            (
                "6.12 voluntary",
                facts(true, no, true, true, true),
                ProbeKind::Trampoline,
            ),
            (
                "6.12 full",
                facts(true, yes, true, true, true),
                ProbeKind::Entry,
            ),
            (
                "6.1 full",
                facts(true, yes, true, false, true),
                ProbeKind::Entry,
            ),
            (
                "5.15",
                facts(true, no, false, false, false),
                ProbeKind::Trampoline,
            ),
            (
                "5.15 PREEMPT",
                facts(true, yes, false, false, false),
                ProbeKind::Trampoline,
            ),
            (
                "5.10",
                facts(false, no, false, false, false),
                ProbeKind::Trampoline,
            ),
        ] {
            assert_eq!(choose(&facts).0, kind, "{kernel}");
        }
    }

    #[test]
    fn a_kernel_without_a_better_kind_says_so() {
        let facts = KindFacts {
            guard_per_cpu: true,
            can_pause: Some(true),
            multi: false,
            session: false,
            shared_return_slots: false,
        };
        assert_eq!(
            choose(&facts),
            (ProbeKind::Trampoline, "this kernel has no better kind")
        );
    }

    #[test]
    fn the_running_kernel_has_readable_facts() {
        let facts = read_facts().expect("facts of this kernel");
        assert!(!facts.session || facts.multi, "{facts:?}");
    }
}
