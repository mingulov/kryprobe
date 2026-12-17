// SPDX-License-Identifier: GPL-3.0-or-later
//! Independent replay-side definition of the native return family.
//! Counting both operations together would let a mixed 16+16 pass.
pub(super) fn op(receipt: &kryprobe_report::ReadinessReceipt) -> u8 {
    use kryprobe_abi::kcrypto_agg::{KOP_DIGEST, KOP_FINAL};
    match receipt.counted_op.as_str() {
        "digest" => KOP_DIGEST,
        "final" => KOP_FINAL,
        other => panic!("unknown counted operation: {other}"),
    }
}
pub(super) fn is_counted(
    row: &kryprobe_report::ApiReturnRow,
    receipt: &kryprobe_report::ReadinessReceipt,
) -> bool {
    row.family == kryprobe_abi::kcrypto_agg::KFAM_AHASH
        && row.op == op(receipt)
        && row.algorithm == "sha256"
}
