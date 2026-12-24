// SPDX-License-Identifier: GPL-3.0-or-later
//! Independent wire-level controls for per-CPU caller accounting.

use kryprobe_abi::kcrypto_agg::{
    KWHO_IDENTITY_PRESENT, VWho, try_fold_vwho_bytes, vwho_from_bytes,
};
fn lane(i: u8, calls: u64, first: u64, last: u64, mark: u32) -> [u8; 112] {
    let mut b = [i; 112];
    b[56..64].copy_from_slice(&calls.to_le_bytes());
    b[64..72].copy_from_slice(&first.to_le_bytes());
    b[72..80].copy_from_slice(&last.to_le_bytes());
    b[80..84].copy_from_slice(&mark.to_le_bytes());
    b
}
// Independent order-statistic definition: unique marked lane; earliest lane at
// maximal last stamp; checked sum; minimum first stamp among nonzero counts.
fn reference(bytes: &[u8]) -> Option<VWho> {
    let (chunks, tail) = bytes.as_chunks::<112>();
    if !tail.is_empty() {
        return None;
    }
    let versus: Vec<_> = chunks
        .iter()
        .map(|b| vwho_from_bytes(b))
        .collect::<Option<_>>()?;
    let marks: Vec<_> = versus.iter().filter(|v| v.identity_present != 0).collect();
    if marks.len() != 1
        || marks[0].identity_present != KWHO_IDENTITY_PRESENT
        || versus.iter().any(|v| v.calls == u64::MAX)
    {
        return None;
    }
    let source = marks[0];
    let end = versus.iter().map(|v| v.last_ns).max()?;
    let winner = versus.iter().find(|v| v.last_ns == end)?;
    let total: u128 = versus.iter().map(|v| u128::from(v.calls)).sum();
    Some(VWho {
        calls: total.try_into().ok()?,
        first_ns: versus
            .iter()
            .filter(|v| v.calls != 0)
            .map(|v| v.first_ns)
            .min()
            .unwrap_or(0),
        last_ns: end,
        comm: winner.comm,
        tid: winner.tid,
        uid: source.uid,
        cgroup: source.cgroup,
        ppid: source.ppid,
        pcomm: source.pcomm,
        stack: source.stack,
        leader_comm: source.leader_comm,
        caller: source.caller,
        identity_present: KWHO_IDENTITY_PRESENT,
        _rsv: 0,
    })
}
#[test]
fn all_prefixes_reject_truncation_and_preserve_provenance() {
    let bits = [
        lane(2, 3, 12, 14, KWHO_IDENTITY_PRESENT),
        lane(4, 1, 7, 15, 0),
        lane(5, 0, 20, 15, 0),
    ]
    .concat();
    for i in 0..=bits.len() {
        assert_eq!(try_fold_vwho_bytes(&bits[..i]), reference(&bits[..i]));
    }
}
#[test]
fn independent_oracle_covers_ties_idle_malformed_markers_and_saturation() {
    let counts = [0, 1, u64::MAX - 1, u64::MAX];
    let markers = [0, KWHO_IDENTITY_PRESENT, 29];
    let mut bytes = Vec::with_capacity(224);
    for i in counts {
        for j in counts {
            for x in markers {
                for y in markers {
                    for a in [0, 5] {
                        for b in [0, 5] {
                            bytes.clear();
                            bytes.extend(lane(1, i, 9, a, x));
                            bytes.extend(lane(2, j, 3, b, y));
                            assert_eq!(
                                try_fold_vwho_bytes(&bytes),
                                reference(&bytes),
                                "{i} {j} {x} {y} {a} {b}"
                            );
                        }
                    }
                }
            }
        }
    }
}
#[test]
fn realistic_high_cpu_counts_use_only_the_observed_identity_and_latest_writer() {
    let mut bytes = Vec::with_capacity(2048 * 112);
    for n in [1, 8, 128, 2048] {
        bytes.clear();
        for i in 0..n {
            bytes.extend(lane(
                (i % 251) as u8,
                u64::from(i % 3 != 0),
                i,
                97 - i % 97,
                if i == n - 1 { KWHO_IDENTITY_PRESENT } else { 0 },
            ));
        }
        assert_eq!(try_fold_vwho_bytes(&bytes), reference(&bytes));
    }
}
#[test]
fn exact_max_sum_is_valid_but_saturation_and_overflow_are_not() {
    let pair = |a, b| [lane(3, a, 5, 8, KWHO_IDENTITY_PRESENT), lane(7, b, 6, 9, 0)].concat();
    assert_eq!(
        try_fold_vwho_bytes(&pair(u64::MAX - 1, 1)).map(|v| v.calls),
        Some(u64::MAX)
    );
    assert_eq!(try_fold_vwho_bytes(&pair(u64::MAX - 1, 2)), None);
    assert_eq!(try_fold_vwho_bytes(&pair(u64::MAX, 0)), None);
}
