// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared decoder enforces the original limits, in order, even with a caller policy.
use kryprobe_core::workload::{
    MAX_METADATA_BYTES, MAX_METADATA_NESTING_DEPTH, MetadataUnavailable, decode_metadata,
    decode_metadata_with_policy,
};

#[test]
fn only_a_parsed_bounded_file_reaches_the_policy() {
    let oversized = vec![b' '; MAX_METADATA_BYTES + 1];
    for (bytes, expected) in [
        (&oversized[..], MetadataUnavailable::BudgetExceeded),
        (&b"!"[..], MetadataUnavailable::ParseFailed),
    ] {
        assert_eq!(
            decode_metadata_with_policy(bytes, |_| panic!("policy reached")).unwrap_err(),
            expected
        );
    }
}

#[test]
fn a_policy_may_refuse_but_cannot_skip_structure_or_semantic_checks() {
    let nesting = MAX_METADATA_NESTING_DEPTH + 1;
    let doc = format!("{}null{}", "[".repeat(nesting), "]".repeat(nesting));
    assert_eq!(
        decode_metadata_with_policy(doc.as_bytes(), |_| Err(MetadataUnavailable::ParseFailed))
            .unwrap_err(),
        MetadataUnavailable::ParseFailed
    );
    assert_eq!(
        decode_metadata_with_policy(doc.as_bytes(), |_| Ok(())).unwrap_err(),
        MetadataUnavailable::BudgetExceeded
    );
    let invalid = br#"{"collector":"","snapshot_interval":{"start_ns":9,"end_ns":3},"kernel_identity":{"known":"demo"},"entries":[]}"#;
    let intended = decode_metadata(invalid).unwrap_err();
    assert_eq!(
        decode_metadata_with_policy(invalid, |_| Ok(())).unwrap_err(),
        intended
    );
}

#[test]
fn the_only_parsed_value_is_read_only_and_typed_output_matches() {
    let valid = br#"{"collector":"fixture","snapshot_interval":{"start_ns":1,"end_ns":3},"kernel_identity":{"known":"demo"},"entries":[]}"#;
    let mut seen = 0;
    let actual = decode_metadata_with_policy(valid, |doc| {
        seen += 1;
        assert_eq!(doc["collector"], "fixture");
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, 1);
    assert_eq!(decode_metadata(valid).unwrap(), actual);
}
