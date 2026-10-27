// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded input property for the public YAML policy and rule parsers.

use kryprobe_policy::{parse_policy, parse_rule};
use proptest::prelude::*;
use std::collections::HashSet;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_yaml_never_panics_or_accepts_duplicate_rule_ids(text in any::<String>()) {
        let _ = parse_rule(&text);
        if let Ok(policy) = parse_policy(&text) {
            prop_assert_eq!(policy.version, 1);
            let mut ids = HashSet::new();
            for rule in &policy.rules {
                prop_assert!(!rule.id.trim().is_empty());
                prop_assert!(ids.insert(rule.id.as_str()));
            }
        }
    }
}
