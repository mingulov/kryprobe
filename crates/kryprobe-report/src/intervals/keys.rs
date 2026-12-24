// SPDX-License-Identifier: GPL-3.0-or-later
//! The table of keys that were in use at the end of an interval.

use super::table::{aligned, bits};
use super::{Filter, Keys};
use crate::sanitize_cell;
use std::fmt::Write as _;

const ROWS_MAX: usize = 20;

/// Those that pass the filters. `None` when that cannot be told.
#[must_use]
pub fn keys_that_pass(mut keys: Vec<Keys>, filter: &Filter) -> Option<Vec<Keys>> {
    if !filter.is_for_keys() {
        return None;
    }
    keys.retain(|keys| filter.passes(keys) == Some(true));
    Some(keys)
}

/// Drivers that only other drivers can use.
fn is_internal(keys: &Keys) -> bool {
    keys.algorithm.starts_with("__")
}

pub(super) fn render_keys(keys: &[Keys], all: bool) -> String {
    let mut out = String::from("keys in use at the end, of the crypto API:\n");
    let (inside, shown): (Vec<_>, Vec<_>) = keys.iter().partition(|keys| !all && is_internal(keys));
    if shown.is_empty() {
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
        let limit = if all { usize::MAX } else { ROWS_MAX };
        let mut table = vec![heads.map(str::to_owned).to_vec()];
        table.extend(shown.iter().take(limit).map(|keys| line(keys)));
        out.push_str(&aligned(&table, 5));
        if shown.len() > limit {
            let more = shown.len() - limit;
            let _ = writeln!(out, "  and {more} more rows (--all shows them)");
        }
    }
    if !inside.is_empty() {
        let keys: u64 = inside.iter().map(|keys| keys.keys).sum();
        let _ = writeln!(
            out,
            "  {keys} keys of drivers inside these are not shown (--all shows them)"
        );
    }
    out
}

fn line(keys: &Keys) -> Vec<String> {
    let oldest = match keys.oldest_ns {
        _ if keys.keys_of_unknown_age > 0 => "unknown".to_owned(),
        Some(ns) => age(ns / 1_000_000_000),
        None => "-".to_owned(),
    };
    vec![
        // A keyed hash can be both `ahash` and `shash`: two layers, two keys.
        sanitize_cell(&keys.family),
        sanitize_cell(&keys.algorithm),
        sanitize_cell(keys.driver.as_deref().unwrap_or("-")),
        keys.key_bytes.map_or_else(|| "?".to_owned(), bits),
        keys.keys.to_string(),
        oldest,
        keys.calls_max.to_string(),
        (keys.bytes_max).map_or_else(|| "?".to_owned(), |bytes| bytes.to_string()),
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

    fn some() -> Vec<Keys> {
        let row = |algorithm: &str, key_bytes, keys_of_unknown_age| Keys {
            family: "aead".to_owned(),
            algorithm: algorithm.to_owned(),
            driver: Some(format!("{algorithm}-aesni")),
            key_bytes,
            keys: 3,
            keys_of_unknown_age,
            oldest_ns: Some(7_300_000_000_000),
            calls_max: 4_294_967_296,
            bytes_max: key_bytes.map(|_| 5),
        };
        vec![
            row("gcm(aes)", Some(32), 0),
            row("ccm(aes)", None, 1),
            row("__gcm(aes)", Some(32), 0),
        ]
    }

    #[test]
    fn what_nobody_knows_about_a_key_is_said() {
        let text = render_keys(&some(), false);
        assert!(
            text.contains(" gcm(aes)-aesni  256     3       2h  4294967296"),
            "{text}"
        );
        assert!(
            text.contains(" ccm(aes)-aesni    ?     3  unknown"),
            "{text}"
        );
        assert!(!text.contains("__gcm"), "{text}");
        assert!(
            text.contains("\n  3 keys of drivers inside these"),
            "{text}"
        );
        assert!(render_keys(&some(), true).contains("__gcm(aes)-aesni"));
        let times = [0, 119, 120, 7199, 7200, 172_800];
        assert_eq!(times.map(age), ["0s", "119s", "2m", "119m", "2h", "2d"]);
    }

    #[test]
    fn only_filters_about_the_algorithm_can_be_used() {
        let filter = |name: &str, value: &str| {
            let mut filter = Filter::default();
            assert_eq!(filter.add(name, value), Ok(true));
            filter
        };
        let rows = |filter: &Filter| keys_that_pass(some(), filter).map(|keys| keys.len());
        assert_eq!(rows(&Filter::default()), Some(3));
        assert_eq!(rows(&filter("algorithm", "gcm*")), Some(1));
        assert_eq!(rows(&filter("driver", "*-aesni")), Some(3));
        // Nobody knows whose key it is: better none than those of others.
        assert_eq!(rows(&filter("comm", "curl")), None);
        assert_eq!(rows(&filter("service", "x.service")), None);
    }
}
