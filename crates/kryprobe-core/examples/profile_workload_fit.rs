// SPDX-License-Identifier: GPL-3.0-or-later
//! Public synthetic end-to-end resolver timing, including input validation.
//! Run this identical file in each checkout with:
//! cargo run --release -p kryprobe-core --example profile_workload_fit
use kryprobe_core::workload::*;
use std::hint::black_box;
use std::time::Instant;

fn main() {
    for &(entries, width, duplicate) in &[
        (1, 8, false),
        (1024, 8, false),
        (1024, 8, true),
        (40, 200, false),
    ] {
        let until = ValidityInterval::monotonic(10, 90);
        let kernel = "demo";
        let snapshot = MetadataSnapshot {
            collector: "synthetic".into(),
            snapshot_interval: SnapshotInterval {
                start_ns: 10,
                end_ns: 90,
            },
            kernel_identity: KernelIdentity::Known(kernel.into()),
            entries: (1..=entries)
                .map(|id| MetadataEntry {
                    container: Some(ContainerRef {
                        runtime: "r".repeat(width),
                        id: "c".repeat(width),
                        lifetime: Some("t".repeat(width)),
                    }),
                    pod: Some(PodRef {
                        cluster: "g".repeat(width),
                        uid: "u".repeat(width),
                        name: "p".repeat(width),
                        namespace: "s".repeat(width),
                    }),
                    cluster: Some("g".repeat(width)),
                    node: Some("n".repeat(width)),
                    ancestor_container: None,
                    display_name: None,
                    cgroup_id: Some(if duplicate { 1 } else { id }),
                    binding: BindingProvenance {
                        method: METHOD_METADATA_FILE.into(),
                        source: WorkloadOrigin::OperatorMetadataFile,
                        status: AttributionStatus::Asserted,
                        validity: Some(until),
                    },
                })
                .collect(),
        };
        let request = SnapshotRequest {
            session_id: "ab".repeat(16),
            keys: (1..=entries.min(40))
                .map(|id| SnapshotKey {
                    kernel_scope: kernel.into(),
                    cgroup: if duplicate { 1 } else { id },
                    tgid: id as u32,
                    start_ns: 1,
                })
                .collect(),
            capture_interval: Some(SnapshotInterval {
                start_ns: 40,
                end_ns: 60,
            }),
        };
        let request = decode_request(&encode_request(&request).unwrap()).unwrap();
        let snapshot = decode_metadata(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
        let answer = resolve(&request, &snapshot).unwrap();
        bind_response_to_request(&request, &answer).unwrap();
        let wire = encode_response(&answer).unwrap();
        // One independent run per process is preferable to treating loop
        // iterations as independent measurements.
        let start = Instant::now();
        for _ in 0..100 {
            black_box(resolve(black_box(&request), black_box(&snapshot)).unwrap());
        }
        let elapsed = start.elapsed().as_nanos() / 100;
        println!(
            "entries={entries},width={width},duplicate={duplicate},kept={},refused={},wire_bytes={},ns_per_resolve={elapsed}",
            answer.associations.len(),
            answer.errors.len(),
            wire.len()
        );
    }
}
