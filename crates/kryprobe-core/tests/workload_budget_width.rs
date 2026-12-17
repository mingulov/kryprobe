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

/// Independent reference implementation: measure the complete actual encoding
/// and recount the entire candidate after every substitution. No incremental
/// byte accounting or assumptions about decimal widths, escapes, or statuses.
fn materializing_reference(response: &mut SnapshotResponse) -> Result<(), MetadataUnavailable> {
    loop {
        let resolved = response
            .associations
            .iter()
            .filter(|a| {
                matches!(
                    a.evidence.status,
                    AttributionStatus::Asserted | AttributionStatus::Verified
                )
            })
            .count();
        response.counters = SnapshotCounters {
            resolved: resolved as u64,
            unresolved: (response.associations.len() - resolved) as u64,
            refused: response.errors.len() as u64,
        };
        if serde_json::to_vec(response).unwrap().len() <= MAX_SNAPSHOT_RESPONSE_BYTES {
            return Ok(());
        }
        let dropped = response
            .associations
            .pop()
            .ok_or(MetadataUnavailable::BudgetExceeded)?;
        response.errors.push(SnapshotKeyError {
            key: dropped.key,
            code: SnapshotErrorCode::BudgetExceeded,
            detail: SnapshotKeyDetail::BudgetDropped,
        });
        response.status = ResponseStatus::Truncated;
    }
}

#[test]
fn budget_matches_materialized_prefixes_and_refusals() {
    use AttributionStatus::{Ambiguous, Asserted, Stale, Unresolved, Unsupported, Verified};
    let (mut req, snap) = inputs(0, 130, [0, 0]);
    req.keys.truncate(1);
    let base = resolve(&req, &snap).unwrap();
    // Includes no associations, no errors, already-present errors,
    // escapes/multibyte content, several decimal boundaries, no-fit,
    // mixed evidence statuses and both initial statuses.
    for &(n, seed_errors, escape, huge_keys) in &[
        (0, 0, false, false),
        (1, 0, false, false),
        (9, 9, true, false),
        (10, 10, true, false),
        (40, 0, true, false),
        (99, 9, false, false),
        (100, 99, true, false),
        (156, 100, false, false),
        (256, 0, true, true),
        (0, 256, true, true),
    ] {
        let mut initial = base.clone();
        let mk_key = |i: usize| SnapshotKey {
            cgroup: (i + 1) as u64,
            kernel_scope: if huge_keys {
                "\\".repeat(MAX_KERNEL_IDENTITY_BYTES)
            } else {
                format!("k/{i}/λ")
            },
            ..base.associations[0].key.clone()
        };
        initial.associations = (0..n)
            .map(|i| {
                let mut row = base.associations[0].clone();
                row.key = mk_key(i);
                row.evidence.status = [
                    Ambiguous,
                    Asserted,
                    Stale,
                    Unsupported,
                    Unresolved,
                    Verified,
                ][i % 6];
                if escape {
                    row.identity.node = Some("λ\n\"\\".repeat(32));
                }
                row
            })
            .collect();
        initial.errors = (0..seed_errors)
            .map(|i| SnapshotKeyError {
                key: mk_key(n + i),
                code: SnapshotErrorCode::Unsupported,
                detail: SnapshotKeyDetail::UnsupportedKey,
            })
            .collect();
        // Exercise the common finalizer, not the separate schema validator.
        initial.counters = SnapshotCounters {
            resolved: 12345,
            unresolved: 6789,
            refused: 11,
        };
        if seed_errors % 2 == 1 {
            initial.status = ResponseStatus::Truncated;
        }
        let mut expected = initial.clone();
        assert_eq!(
            truncate_to_budget(&mut initial),
            materializing_reference(&mut expected),
            "n={n} errors={seed_errors}"
        );
        assert_eq!(initial, expected, "n={n} errors={seed_errors}");
        assert_eq!(
            initial.encoded_len().unwrap(),
            serde_json::to_vec(&initial).unwrap().len()
        );
    }
}
