// SPDX-License-Identifier: GPL-3.0-or-later
//! kryprobe-privilege: everything that asks the kernel for something: loading
//! and attaching the sensors, reading their maps, capabilities, and `/proc`.

// A write error on stderr must not end a capture: use `note!`.
#![cfg_attr(not(test), deny(clippy::print_stderr))]

pub mod attach;
pub mod bpfloader;
mod btf;
pub mod btf_resolve;
pub mod call_origin;
pub mod canary;
pub mod command;
pub mod drain;
pub mod elevate;
pub mod errors;
pub mod fd;
pub mod filecaps;
pub mod host;
pub mod inspect;
pub mod kallsyms;
pub mod kcrypto_backend;
pub mod kcrypto_context;
pub mod kcrypto_fence;
pub mod kcrypto_lifecycle;
pub mod kcrypto_snapshot;
pub mod mapops;
pub mod nofollow;
pub mod places;
pub mod probe;
pub mod probe_cost;
pub mod probe_kind;
pub mod workload_launch;

pub use inspect::{InspectError, TargetSnapshot};
pub use kcrypto_backend::{
    LocateMiss, ObjectLocateError, ObjectOrigin, locate_kcrypto_object_bytes,
    locate_kcrypto_object_identity, locate_lifecycle_object_bytes,
    locate_lifecycle_object_identity, pins_enforced, profile_pins_enforced, resolve_kcrypto_object,
    resolve_lifecycle_object, sha256_hex,
};
pub use probe::{ProbeMatrix, ProbeOutcome, run_probe_matrix};

mod key_place;
mod library_calls;
pub mod library_counts;
mod module_loads;
