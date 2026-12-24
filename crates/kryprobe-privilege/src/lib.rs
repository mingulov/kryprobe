// SPDX-License-Identifier: GPL-3.0-or-later
//! kryprobe-privilege: privileged helpers (ELF readers/parsers in T6a).
//!
//! This crate hosts operations that need elevated privilege or raw
//! binary parsing. T6a provides ELF byte readers and dynamic-symbol
//! resolution; BPF/probe/authority attachment arrives in T6c.
//!
//! Program identities live in [`kryprobe_core::ProgramId`]
//! (re-exported here for convenience).

// A write error on stderr must not end a capture: use `note!`.
#![cfg_attr(not(test), deny(clippy::print_stderr))]

pub mod attach;
pub mod bpfloader;
pub mod bpfselftest;
mod btf;
pub mod btf_resolve;
pub mod call_origin;
pub mod canary;
pub mod capture_gate;
pub mod command;
pub mod decoy;
pub mod drain;
pub mod elevate;
pub mod elfread;
pub mod errors;
pub mod fanout;
pub mod fd;
pub mod filecaps;
pub mod host;
pub mod inspect;
pub mod kallsyms;
pub mod kcrypto_backend;
pub mod kcrypto_context;
pub mod kcrypto_ctx_obs;
pub mod kcrypto_fence;
pub mod kcrypto_lifecycle;
pub mod kcrypto_snapshot;
pub mod local;
pub mod mapops;
pub mod nofollow;
pub mod op_coverage;
pub mod perf_fields;
pub mod places;
pub mod probe;
pub mod probe_kind;
pub mod spike_timestamps;
pub mod spike_verdicts;
pub mod workload_launch;

pub use inspect::{InspectError, TargetSnapshot};
pub use kcrypto_backend::{
    LocateMiss, ObjectLocateError, ObjectOrigin, locate_kcrypto_object_bytes,
    locate_kcrypto_object_identity, locate_lifecycle_object_bytes,
    locate_lifecycle_object_identity, pins_enforced, profile_pins_enforced, resolve_kcrypto_object,
    resolve_lifecycle_object, sha256_hex,
};
pub use kryprobe_core::ProgramId;
pub use local::LocalPrivilegedAuthority;
pub use probe::{ProbeMatrix, ProbeOutcome, run_probe_matrix};

mod key_place;
mod library_calls;
pub mod library_counts;
