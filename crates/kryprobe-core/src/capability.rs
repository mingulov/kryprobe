// SPDX-License-Identifier: GPL-3.0-or-later
//! Runtime capability facts and per-backend requirements (ARCH §4.2).
//!
//! [`RuntimeCapabilities`] records actual probe results from the
//! qualification phase. Version text is supporting context only; only the
//! probed booleans gate attachment. A plan's
//! [`CapabilityRequirements`](crate::plan::CapabilityRequirements) must be
//! satisfied before any backend attaches.

use crate::plan::CapabilityRequirements;
use serde::{Deserialize, Serialize};

/// Probed host capabilities for one session's qualification phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCapabilities {
    /// Kernel release text; supporting context only, never a gate.
    pub kernel_release: String,
    /// Ring-buffer transport works.
    pub ringbuf: bool,
    /// Target kernel BTF is present (informational for baseline backends).
    pub btf_present: bool,
    /// A private user namespace is available for the worker.
    pub userns: bool,
    /// Yama `ptrace_scope` value observed at qualification time.
    pub yama_scope: u32,
    /// Effective capability names held (e.g. `"CAP_BPF"`).
    pub caps: Vec<String>,
}

impl RuntimeCapabilities {
    /// True when every capability the plan requires probed present.
    #[must_use]
    pub const fn satisfies(&self, required: &CapabilityRequirements) -> bool {
        (!required.ringbuf || self.ringbuf) && (!required.btf || self.btf_present)
    }

    /// Names of the required capabilities that did NOT probe present,
    /// in [`CapabilityRequirements`] field order (1B-H1/1B-L2: one
    /// gate vocabulary shared by `satisfies` and error attribution —
    /// empty exactly when `satisfies`).
    #[must_use]
    pub fn missing_gates(&self, required: &CapabilityRequirements) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if required.ringbuf && !self.ringbuf {
            missing.push("ringbuf");
        }
        if required.btf && !self.btf_present {
            missing.push("btf");
        }
        missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> RuntimeCapabilities {
        RuntimeCapabilities {
            kernel_release: "6.12.107+deb13-cloud-amd64".to_owned(),
            ringbuf: true,
            btf_present: false,
            userns: true,
            yama_scope: 1,
            caps: vec!["CAP_BPF".to_owned()],
        }
    }

    #[test]
    fn satisfies_checks_each_required_flag() {
        let runtime = runtime();
        let none = CapabilityRequirements::default();
        assert!(runtime.satisfies(&none));
        let need_ringbuf = CapabilityRequirements {
            ringbuf: true,
            ..CapabilityRequirements::default()
        };
        assert!(runtime.satisfies(&need_ringbuf));
        let need_btf = CapabilityRequirements {
            btf: true,
            ..CapabilityRequirements::default()
        };
        assert!(!runtime.satisfies(&need_btf));
    }

    #[test]
    fn missing_gates_names_each_gap_in_field_order() {
        // 1B-H1/1B-L2: the CLI's `missing_gates` copy moved here — one
        // gate vocabulary for `satisfies` and error attribution.
        let all = CapabilityRequirements {
            ringbuf: true,
            btf: true,
        };
        let none = RuntimeCapabilities {
            kernel_release: "test".to_owned(),
            ringbuf: false,
            btf_present: false,
            userns: false,
            yama_scope: 0,
            caps: Vec::new(),
        };
        assert_eq!(none.missing_gates(&all), vec!["ringbuf", "btf"]);
    }

    #[test]
    fn missing_gates_agrees_with_satisfies_exhaustively() {
        // All 4 required masks × all 4 runtime masks: `satisfies`
        // is exactly `missing_gates().is_empty()`, and every missing
        // name is a required-but-absent flag.
        for required_mask in 0..4u8 {
            let required = CapabilityRequirements {
                ringbuf: required_mask & 1 != 0,
                btf: required_mask & 2 != 0,
            };
            for runtime_mask in 0..4u8 {
                let runtime = RuntimeCapabilities {
                    kernel_release: String::new(),
                    ringbuf: runtime_mask & 1 != 0,
                    btf_present: runtime_mask & 2 != 0,
                    userns: false,
                    yama_scope: 0,
                    caps: Vec::new(),
                };
                let missing = runtime.missing_gates(&required);
                assert_eq!(
                    runtime.satisfies(&required),
                    missing.is_empty(),
                    "masks {required_mask:02b}/{runtime_mask:02b}"
                );
                for name in &missing {
                    let flag = match *name {
                        "ringbuf" => (required.ringbuf, runtime.ringbuf),
                        "btf" => (required.btf, runtime.btf_present),
                        other => panic!("unknown gate name {other}"),
                    };
                    assert_eq!(
                        flag,
                        (true, false),
                        "masks {required_mask:02b}/{runtime_mask:02b}"
                    );
                }
            }
        }
    }
}
