// SPDX-License-Identifier: GPL-3.0-or-later
//! What a backend needs from the kernel (CONTRACTS §4).

use serde::{Deserialize, Serialize};

/// Runtime capabilities that must be there before a sensor is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct CapabilityRequirements {
    /// Ring-buffer transport must be available.
    pub ringbuf: bool,
    /// Kernel BTF must be present.
    pub btf: bool,
}
