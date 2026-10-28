// SPDX-License-Identifier: GPL-3.0-or-later
//! Presentation boundary for sampled kernel stack addresses.

use kryprobe_core::enums::BackendId;
use kryprobe_core::evidence::NativeObservation;
use serde_json::Value;

/// Keep stack shape and symbols while hiding numeric instruction pointers.
pub(crate) fn redact_stack_ips(observations: &mut [NativeObservation]) {
    for observation in observations {
        if observation.backend != BackendId::KCrypto
            || observation
                .backend_payload
                .get("row")
                .and_then(Value::as_str)
                != Some("who")
        {
            continue;
        }
        let Some(frames) = observation
            .backend_payload
            .get_mut("stack")
            .and_then(|stack| stack.get_mut("frames"))
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for frame in frames {
            if let Some(ip) = frame.get_mut("ip") {
                *ip = Value::Null;
            }
        }
    }
}
