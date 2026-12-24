// SPDX-License-Identifier: GPL-3.0-or-later
//! The table of keys that were in use at the end of an interval.

use super::table::aligned;
use super::{Filter, Keys, KeysInUse};
use crate::sanitize_cell;
use std::fmt::Write as _;

const ROWS_MAX: usize = 20;

impl KeysInUse {
    /// Those that pass the filters. `None` when that cannot be told.
    #[must_use]
    pub fn filtered(mut self, filter: &Filter) -> Option<Self> {
        if !filter.is_for_keys() {
            return None;
        }
        self.rows.retain(|keys| filter.passes(keys) == Some(true));
        Some(self)
    }

    pub(super) fn render(&self) -> String {
        let mut out = String::from("keys in use at the end, of the crypto API:\n");
        if self.rows.is_empty() {
            out.push_str("  no key with a call\n");
        } else {
            let heads = [
                "TYPE",
                "ALGORITHM",
                "DRIVER",
                "KEY",
                "KEYS",
                "OLDEST",
                "MOST CALLS",
                "MOST BYTES",
            ];
            let mut table = vec![heads.map(str::to_owned).to_vec()];
            table.extend(self.rows.iter().take(ROWS_MAX).map(line));
            out.push_str(&aligned(&table, 5));
        }
        if self.rows.len() > ROWS_MAX {
            let more = self.rows.len() - ROWS_MAX;
            let _ = writeln!(out, "  and {more} more rows (--json has them)");
        }
        if !self.complete {
            out.push_str("  some keys are missing: there were too many for KryProbe's table\n");
        }
        out
    }
}

fn line(keys: &Keys) -> Vec<String> {
    let oldest = match keys.oldest_ns {
        _ if keys.older_keys > 0 => "before start".to_owned(),
        Some(ns) => age(ns / 1_000_000_000),
        None => "-".to_owned(),
    };
    vec![
        // A keyed hash can be both `ahash` and `shash`: two layers, two keys.
        sanitize_cell(&keys.family),
        sanitize_cell(&keys.algorithm),
        sanitize_cell(keys.driver.as_deref().unwrap_or("-")),
        (u64::from(keys.key_bytes) * 8).to_string(),
        keys.keys.to_string(),
        oldest,
        keys.calls_max.to_string(),
        keys.bytes_max.to_string(),
    ]
}

/// A time in the largest unit that has at least two of it.
fn age(seconds: u64) -> String {
    let units = [(86_400, 'd'), (3600, 'h'), (60, 'm')];
    let unit = units.iter().find(|(length, _)| seconds >= 2 * length);
    let (length, name) = unit.copied().unwrap_or((1, 's'));
    format!("{}{name}", seconds / length)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some() -> KeysInUse {
        let row = |algorithm: &str, older_keys| Keys {
            family: "aead".to_owned(),
            algorithm: algorithm.to_owned(),
            driver: Some(format!("{algorithm}-aesni")),
            key_bytes: 32,
            keys: 3,
            older_keys,
            oldest_ns: Some(7_300_000_000_000),
            calls_max: 4_294_967_296,
            bytes_max: 5,
        };
        KeysInUse {
            complete: true,
            rows: vec![row("gcm(aes)", 0), row("ccm(aes)", 1)],
        }
    }

    #[test]
    fn a_key_that_is_older_than_the_capture_has_no_age() {
        let text = some().render();
        assert!(
            text.contains("gcm(aes)-aesni  256     3            2h  4294967296"),
            "{text}"
        );
        assert!(
            text.contains("ccm(aes)-aesni  256     3  before start"),
            "{text}"
        );
        assert!(!text.contains("missing"), "{text}");
        let more = KeysInUse {
            complete: false,
            ..some()
        };
        assert!(more.render().contains("some keys are missing"));
        assert_eq!(
            [0, 119, 120, 7199, 7200, 172_800].map(age),
            ["0s", "119s", "2m", "119m", "2h", "2d"]
        );
    }

    #[test]
    fn only_filters_about_the_algorithm_can_be_used() {
        let filter = |name: &str, value: &str| {
            let mut filter = Filter::default();
            assert_eq!(filter.add(name, value), Ok(true));
            filter
        };
        let rows = |filter: &Filter| some().filtered(filter).map(|keys| keys.rows.len());
        assert_eq!(rows(&Filter::default()), Some(2));
        assert_eq!(rows(&filter("algorithm", "gcm*")), Some(1));
        assert_eq!(rows(&filter("driver", "*-aesni")), Some(2));
        // Nobody knows whose key it is: better none than those of others.
        assert_eq!(rows(&filter("comm", "curl")), None);
        assert_eq!(rows(&filter("service", "x.service")), None);
    }
}
