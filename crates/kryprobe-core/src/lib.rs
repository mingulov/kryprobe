// SPDX-License-Identifier: GPL-3.0-or-later
//! kryprobe-core: stable identities, enums, errors, and capabilities.
//!
//! Follows CONTRACTS §1–§2, §4, §14. Wire spellings come from
//! `schemas/event-v0.schema.json`, which is authoritative over examples.

pub mod backend;
pub mod capability;
pub mod enums;
pub mod error;
pub mod evidence;
pub mod ids;
pub mod kcrypto;
pub mod plan;
pub mod session;
pub mod target;
pub mod workload;
