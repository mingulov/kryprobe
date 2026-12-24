// SPDX-License-Identifier: GPL-3.0-or-later
//! Captured execution context (ADR-0008 §(g)): the observed hook-time
//! identity, never an inferred originator.

use serde::{Deserialize, Serialize};

/// Observed execution kind. A softirq execution names no process: the task
/// that seems to run has only been interrupted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionKind {
    /// Process context (no `PF_KTHREAD` on current).
    Proc,
    /// Kernel thread (`PF_KTHREAD`).
    Kthread,
    /// Reserved: never emitted by BPF.
    Softirq,
    /// `bpf_get_current_task` failed (essentially never).
    Unknown,
}

/// The observed boundary an execution context was captured at. Owned
/// and decodable (D12): IPC buffers decode into this without static
/// input. Later milestones extend the vocabulary versioned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationBoundary {
    /// Kernel crypto API return edge (M1).
    ApiReturn,
    /// Kernel crypto request-lifecycle edge (v0.5.0 Phase 1: the
    /// submit-to-terminal boundary whose generation-bound operations
    /// carry submit-pinned transform evidence into versioned
    /// workload-report-v4 output). Declared only by v4 bytes.
    Lifecycle,
}

impl ObservationBoundary {
    /// Stable wire spelling (workload-report v4 `boundary`).
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::ApiReturn => "api_return",
            Self::Lifecycle => "lifecycle",
        }
    }
}

/// Captured kernel/session context plus optional process lifetime.
///
/// Zero-means-unreadable: `cgroup == 0` or `start_ns == 0` rows form
/// explicit unknown populations and never merge with observed rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextIdentity {
    /// `kh_of` row hash over the full `KAgg` row.
    pub kh: u64,
    /// Event-time cgroup id; 0 = unreadable.
    pub cgroup: u64,
    /// Event-time thread-group id.
    pub tgid: u32,
    /// Event-time uid (low 32).
    pub uid: u32,
    /// Task start time, boot-time ns; 0 = unreadable.
    pub start_ns: u64,
    /// Observed execution kind.
    pub execution_kind: ExecutionKind,
}

impl ContextIdentity {
    /// Capture one observed context. No validation: every field value is
    /// representable, including the unreadable zeros.
    #[must_use]
    pub fn new(
        kh: u64,
        cgroup: u64,
        tgid: u32,
        uid: u32,
        start_ns: u64,
        execution_kind: ExecutionKind,
    ) -> Self {
        Self {
            kh,
            cgroup,
            tgid,
            uid,
            start_ns,
            execution_kind,
        }
    }

    /// The accounting key: two contexts share a `KCTX` row iff all five
    /// fields agree. Migration, uid change, and TGID reuse each split.
    #[must_use]
    pub fn accounting_key(&self) -> (u64, u64, u32, u32, u64) {
        (self.kh, self.cgroup, self.tgid, self.uid, self.start_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_boundary_round_trips_from_owned_buffer() {
        // The owned D12 boundary decodes from a non-static buffer and
        // round-trips wire-identically. (Round-2 D12 oracle.)
        let boundary = ObservationBoundary::ApiReturn;
        let bytes = serde_json::to_vec(&boundary).expect("serializes");
        assert_eq!(bytes, b"\"api_return\"");
        let owned = bytes.to_vec();
        let decoded: ObservationBoundary =
            serde_json::from_slice(&owned).expect("decodes from owned buffer");
        assert_eq!(decoded, boundary);
    }

    #[test]
    fn migration_uid_change_and_reuse_each_split_rows() {
        let a = ContextIdentity::new(7, 100, 1000, 1000, 555, ExecutionKind::Proc);
        let migrated = ContextIdentity::new(7, 200, 1000, 1000, 555, ExecutionKind::Proc);
        let dropped_root = ContextIdentity::new(7, 100, 1000, 0, 555, ExecutionKind::Proc);
        let reused_tgid = ContextIdentity::new(7, 100, 1000, 1000, 999, ExecutionKind::Proc);
        assert_ne!(a.accounting_key(), migrated.accounting_key());
        assert_ne!(a.accounting_key(), dropped_root.accounting_key());
        assert_ne!(a.accounting_key(), reused_tgid.accounting_key());
    }
}
