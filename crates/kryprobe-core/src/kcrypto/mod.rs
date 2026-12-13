// SPDX-License-Identifier: GPL-3.0-or-later
//! kcrypto lifecycle reducer: pure bounded edge semantics (TDD skeleton).

pub mod aead;
pub mod len_meta;
mod reducer;
pub mod tfm_meta;

pub use len_meta::{
    AeadRowEvidence, KeyLenState, KeyLenUnknownReason, LenState, LenUnknownReason,
    aead_evidence_from_fold, keylen_state_from_tallies,
};
pub use reducer::{
    AeadMeta, CallbackDisposition, Edge, GapReason, LifecycleFamily, LifecycleReducer, OpDirection,
    ReducerStats, RequestMeta, RequestRecord, ReturnDisposition, Terminal,
};
pub use tfm_meta::{
    FipsBitError, FipsComplianceBit, SetkeyPresence, TfmFlagsState, TfmMeta, TfmUnknownReason,
};
