// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicit-rules policy engine over `NativeObservation` (K3 Task 3).
//!
//! Policies are JSON (`version` 1 and `rules`) with unknown-key rejection;
//! [`evaluate`] folds deny/report rules over one capture into a 3-state
//! [`PolicyVerdict`] (kp2 §8/`check`, D7).

pub mod eval;
pub mod glob;
pub mod rule;
pub mod workload;

pub use eval::{PolicyVerdict, evaluate, evaluate_for_source};
pub use rule::{Decision, MatchSpec, Policy, PolicyError, Rule, Stage, parse_policy, parse_rule};
pub use workload::{
    CaptureIntegrity, ScopeOutcome, ScopedError, ScopedRow, ScopedVerdict, SelectorError,
    WorkloadSelector, evaluate_scoped, evaluate_scoped_for_source, scope_rows,
};
