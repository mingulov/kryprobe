// SPDX-License-Identifier: GPL-3.0-or-later
//! Tail truncation must size the final wire counters, not the original ones.
use kryprobe_core::workload::*;

/// Forty short, distinct keys. Vary only the widths of ASCII metadata
/// fields to move a known tail cutoff a byte at a time.
fn inputs(stale: usize, width: usize, padding: [usize; 2]) -> (SnapshotRequest, MetadataSnapshot) {
    let request = SnapshotRequest {
        session_id: "a".repeat(32),
        keys: (1..=40)
            .map(|cgroup| SnapshotKey {
                kernel_scope: "k".into(),
                cgroup,
                tgid: 1,
                start_ns: 1,
            })
            .collect(),
        capture_interval: Some(SnapshotInterval {
            start_ns: 100,
            end_ns: 200,
        }),
    };
    let snapshot = MetadataSnapshot {
        collector: "t".into(),
        snapshot_interval: SnapshotInterval {
            start_ns: 90,
            end_ns: 210,
        },
        kernel_identity: KernelIdentity::Known("k".into()),
        entries: request
            .keys
            .iter()
            .enumerate()
            .map(|(i, key)| MetadataEntry {
                container: Some(ContainerRef {
                    runtime: "c".repeat(width),
                    id: "i".repeat(width),
                    lifetime: Some("l".repeat(width)),
                }),
                pod: Some(PodRef {
                    cluster: "c".repeat(width),
                    uid: "u".repeat(width),
                    name: "n".repeat(width),
                    namespace: "s".repeat(width),
                }),
                node: Some("d".repeat(width + padding.get(i).copied().unwrap_or(0))),
                cluster: None,
                ancestor_container: None,
                display_name: None,
                cgroup_id: Some(key.cgroup),
                binding: BindingProvenance {
                    method: METHOD_METADATA_FILE.into(),
                    source: WorkloadOrigin::OperatorMetadataFile,
                    status: if i < stale {
                        AttributionStatus::Stale
                    } else {
                        AttributionStatus::Asserted
                    },
                    validity: Some(ValidityInterval::monotonic(90, 210)),
                },
            })
            .collect(),
    };
    let wire = encode_request(&request).unwrap();
    assert_eq!(wire.len(), 2298, "fixture wire layout changed");
    (
        decode_request(&wire).unwrap(),
        decode_metadata(&serde_json::to_vec(&snapshot).unwrap()).unwrap(),
    )
}

/// Resolve only a small enough prefix (no truncation), then explicitly
/// cover the untouched suffix with typed errors. No private resolver APIs.
fn candidate(
    request: &SnapshotRequest,
    snapshot: &MetadataSnapshot,
    keep: usize,
) -> SnapshotResponse {
    let mut prefix = request.clone();
    prefix.keys.truncate(keep);
    let mut response = resolve(&prefix, snapshot).unwrap();
    assert_eq!(response.status, ResponseStatus::Complete);
    assert_eq!(response.associations.len(), keep);
    for key in request.keys.iter().skip(keep).rev() {
        response.errors.push(SnapshotKeyError {
            key: key.clone(),
            code: SnapshotErrorCode::BudgetExceeded,
            detail: SnapshotKeyDetail::BudgetDropped,
        });
    }
    response.status = ResponseStatus::Truncated;
    response.counters.refused = (request.keys.len() - keep) as u64;
    response
}

fn check((request, snapshot): (SnapshotRequest, MetadataSnapshot), cutoff: usize, bytes: usize) {
    let trial = candidate(&request, &snapshot, cutoff);
    assert_eq!(
        serde_json::to_vec(&trial).unwrap().len(),
        bytes,
        "recalibrate fixture before judging the resolver"
    );
    let best = if bytes <= MAX_SNAPSHOT_RESPONSE_BYTES {
        trial
    } else {
        assert_eq!(
            encode_response(&trial),
            Err(MetadataUnavailable::BudgetExceeded)
        );
        candidate(&request, &snapshot, cutoff - 1)
    };
    let wire = encode_response(&best).expect("a legal truncated answer exists");
    let decoded = decode_response(&wire).unwrap();
    bind_response_to_request(&request, &decoded).unwrap();

    let answer = resolve(&request, &snapshot).expect("writable request should not be refused");
    assert_eq!(answer.status, ResponseStatus::Truncated);
    bind_response_to_request(&request, &answer).unwrap();
    assert_eq!(
        answer.associations.len(),
        decoded.associations.len(),
        "stop at the first fitting prefix"
    );
    assert_eq!(answer.associations, decoded.associations);
    assert_eq!(answer.counters, decoded.counters);
    assert!(
        answer
            .errors
            .iter()
            .all(|e| e.code == SnapshotErrorCode::BudgetExceeded
                && e.detail == SnapshotKeyDetail::BudgetDropped)
    );
    assert_eq!(encode_response(&answer).unwrap().len(), wire.len());
}

#[test]
fn refused_grows_to_two_digits() {
    check(inputs(0, 215, [26, 25]), 30, 65_537);
}

#[test]
fn resolved_shrinks_to_one_digit() {
    check(inputs(30, 157, [21, 0]), 39, 65_536);
}

#[test]
fn adjacent_lengths_still_choose_the_first_fitting_prefix() {
    for (pad, bytes) in [(24, 65_535), (25, 65_536), (27, 65_538)] {
        check(inputs(0, 215, [pad, 25]), 30, bytes);
    }
    for (pad, bytes) in [(20, 65_535), (22, 65_537)] {
        check(inputs(30, 157, [pad, 0]), 39, bytes);
    }
}
