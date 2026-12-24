// SPDX-License-Identifier: GPL-3.0-or-later
//! Which rows of a capture to show.

use super::table::command;
use super::{Calls, Keys};
use std::collections::BTreeMap;

/// Limits a capture to some of its rows. Values of one filter are
/// alternatives; a row must pass every filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    by: BTreeMap<Field, Vec<String>>,
}

/// What a filter looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Field {
    Algorithm,
    Cgroup,
    CgroupId,
    Command,
    Container,
    Driver,
    Origin,
    Pid,
    Result,
    Service,
    Uid,
}

/// What the filters say about a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It matches.
    Shown,
    /// It does not.
    LeftOut,
    /// What a filter looks at is not known about this row. It is left out too,
    /// and that is a loss.
    Unknown,
}

/// Option name (`--filter-NAME`) and field.
const FIELDS: [(&str, Field); 11] = [
    ("algorithm", Field::Algorithm),
    ("cgroup", Field::Cgroup),
    ("cgroup-id", Field::CgroupId),
    ("comm", Field::Command),
    ("container", Field::Container),
    ("driver", Field::Driver),
    ("origin", Field::Origin),
    ("pid", Field::Pid),
    ("result", Field::Result),
    ("service", Field::Service),
    ("uid", Field::Uid),
];

/// Bytes that the kernel keeps of the name of a thread.
const COMMAND_MAX: usize = 15;

/// Length of a name in the kernel. An invalid byte is shown, and matched, as
/// one U+FFFD.
fn raw_length(name: &str) -> usize {
    let length = |c: char| if c == '\u{fffd}' { 1 } else { c.len_utf8() };
    name.chars().map(length).sum()
}

/// A filter value that can never match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidPattern(pub String);

impl Filter {
    /// Names of all filters.
    pub fn names() -> impl Iterator<Item = &'static str> {
        FIELDS.iter().map(|(name, _)| *name)
    }

    /// Whether everything passes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by.is_empty()
    }

    /// Adds a value to the filter `name`; `false` when there is no such filter.
    ///
    /// # Errors
    ///
    /// The value can match nothing.
    pub fn add(&mut self, name: &str, value: &str) -> Result<bool, InvalidPattern> {
        let Some((_, field)) = FIELDS.iter().find(|(known, _)| *known == name) else {
            return Ok(false);
        };
        let refuse = |why: &str| Err(InvalidPattern(format!("--filter-{name} '{value}' {why}")));
        if value.is_empty() {
            return refuse("matches nothing");
        }
        match field {
            Field::Pid | Field::Uid if value.parse::<u32>().is_err() => {
                return refuse("is not a number");
            }
            Field::CgroupId if !value.parse::<u64>().is_ok_and(|id| id != 0) => {
                return refuse("is not a cgroup ID");
            }
            Field::Command if !value.contains('*') && raw_length(value) > COMMAND_MAX => {
                return refuse(&format!(
                    "can match nothing: the kernel cuts names to {COMMAND_MAX} bytes; use '{}'",
                    String::from_utf8_lossy(&value.as_bytes()[..COMMAND_MAX])
                ));
            }
            Field::Cgroup if !value.starts_with(['/', '*']) => {
                return refuse("must be a path that begins with '/', as in /proc/PID/cgroup");
            }
            _ => {}
        }
        self.by.entry(*field).or_default().push(value.to_owned());
        Ok(true)
    }

    /// Name and values of each filter in use.
    #[must_use]
    pub fn describe(&self) -> BTreeMap<String, Vec<String>> {
        FIELDS
            .iter()
            .filter_map(|(name, field)| Some(((*name).to_owned(), self.by.get(field)?.clone())))
            .collect()
    }

    /// Leaves only the rows that pass, and returns the calls of the others: those
    /// that do not match, and those where that is not known. Like all sums, without
    /// calls inside other calls.
    pub fn apply(&self, rows: &mut Vec<Calls>) -> (u64, u64) {
        let (mut left_out, mut unknown) = (0u64, 0u64);
        rows.retain(|row| {
            let sum = match self.verdict(row) {
                Verdict::Shown => return true,
                Verdict::LeftOut => &mut left_out,
                Verdict::Unknown => &mut unknown,
            };
            if row.is_outer() {
                *sum = sum.saturating_add(row.calls);
            }
            false
        });
        (left_out, unknown)
    }

    /// Whether these keys pass; `None` when a filter looks at something that is
    /// not known about keys, such as the process.
    pub(super) fn passes(&self, keys: &Keys) -> Option<bool> {
        let mut passes = true;
        for (field, values) in &self.by {
            let name = match field {
                Field::Algorithm => Some(&keys.algorithm),
                Field::Driver => keys.driver.as_ref(),
                _ => return None,
            };
            passes &= name.is_some_and(|name| values.iter().any(|value| like(value, name)));
        }
        Some(passes)
    }

    /// Whether these filters can be used for keys, too.
    #[must_use]
    pub fn is_for_keys(&self) -> bool {
        self.passes(&Keys::default()).is_some()
    }

    /// What the filters say about a row.
    #[must_use]
    pub fn verdict(&self, row: &Calls) -> Verdict {
        let mut unknown = false;
        for (field, values) in &self.by {
            if values.iter().any(|value| field.matches(value, row)) {
                continue;
            }
            if field.is_known(row) {
                return Verdict::LeftOut;
            }
            unknown = true;
        }
        if unknown {
            Verdict::Unknown
        } else {
            Verdict::Shown
        }
    }
}

impl Field {
    /// Whether the row says what this filter looks at.
    fn is_known(self, row: &Calls) -> bool {
        // Such work belongs to no process and no cgroup.
        let of_nobody = row.is_of_nobody();
        match self {
            Self::Cgroup | Self::Container | Self::Service => {
                of_nobody || row.cgroup_path.is_some()
            }
            Self::CgroupId => of_nobody || row.cgroup_id.is_some(),
            Self::Command => of_nobody || row.comm.is_some() || row.process.is_some(),
            Self::Origin => row.origin.is_some(),
            // Files of 0.7 to 0.9 have no names of errors.
            Self::Result => row.result != "error" || row.error.is_some(),
            Self::Algorithm | Self::Driver | Self::Pid | Self::Uid => true,
        }
    }

    fn matches(self, value: &str, row: &Calls) -> bool {
        let name = |text: Option<&str>| text.is_some_and(|text| like(value, text));
        let nobody = row.is_of_nobody();
        match self {
            Self::Algorithm => like(value, &row.algorithm),
            Self::Cgroup => row.cgroup_path.as_deref().is_some_and(|path| {
                like(value, path)
                    || path
                        .strip_prefix(value.trim_end_matches('/'))
                        .is_some_and(|below| below.starts_with('/'))
            }),
            Self::CgroupId => row.cgroup_id.is_some_and(|id| value.parse() == Ok(id)),
            Self::Command => {
                name(row.comm.as_deref())
                    || name(row.process.as_deref())
                    || like(value, &command(row))
            }
            Self::Container => row
                .container
                .as_deref()
                .is_some_and(|id| like(value, id) || id.starts_with(value)),
            Self::Driver => name(row.driver.as_deref()),
            Self::Origin => name(row.origin.as_deref()) || name(row.origin_function.as_deref()),
            Self::Pid => !nobody && value.parse() == Ok(row.tgid),
            Self::Result => like(value, &row.result) || name(row.error.as_deref()),
            Self::Service => name(row.service.as_deref()),
            Self::Uid => !nobody && value.parse() == Ok(row.uid),
        }
    }
}

/// `*` in the pattern stands for any characters, also none.
fn like(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let Some(last) = parts.next_back() else {
        return rest.is_empty();
    };
    for part in parts {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
    }
    rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::super::reader::tests::row;
    use super::*;

    fn filter(values: &[(&str, &str)]) -> Filter {
        let mut filter = Filter::default();
        for (name, value) in values {
            assert_eq!(filter.add(name, value), Ok(true), "{name} {value}");
        }
        filter
    }

    fn matches(values: &[(&str, &str)], row: &Calls) -> bool {
        filter(values).verdict(row) == Verdict::Shown
    }

    #[test]
    fn what_is_not_known_is_not_the_same_as_no_match() {
        use Verdict::{LeftOut, Shown, Unknown};
        let mut short_lived = row("job", 5);
        (short_lived.cgroup_id, short_lived.origin) = (Some(7), None);
        let mut known = short_lived.clone();
        known.cgroup_path = Some("/user.slice".to_owned());
        let mut old_error = short_lived.clone();
        old_error.result = "error".to_owned();
        let mut softirq = short_lived.clone();
        softirq.context = "softirq".to_owned();
        for (values, row, expected) in [
            (&[("service", "job.service")][..], &short_lived, Unknown),
            (&[("service", "job.service")], &known, LeftOut),
            (&[("service", "job.service")], &softirq, LeftOut),
            (&[("cgroup", "/user.slice")], &short_lived, Unknown),
            (&[("container", "0123456789ab")], &short_lived, Unknown),
            (&[("cgroup-id", "7")], &short_lived, Shown),
            (&[("origin", "af_alg")], &short_lived, Unknown),
            (&[("result", "EBADMSG")], &old_error, Unknown),
            (&[("result", "error")], &old_error, Shown),
            (&[("result", "EBADMSG")], &short_lived, LeftOut),
            // One filter that does not match is enough.
            (
                &[("service", "job.service"), ("comm", "curl")],
                &short_lived,
                LeftOut,
            ),
        ] {
            assert_eq!(filter(values).verdict(row), expected, "{values:?}");
        }
        let mut inner = short_lived.clone();
        inner.inner = Some(true);
        let mut rows = vec![short_lived, known, inner];
        let service = filter(&[("service", "job.service")]);
        assert_eq!(service.apply(&mut rows), (5, 5));
        assert!(rows.is_empty());
    }

    #[test]
    fn a_star_stands_for_any_characters() {
        for (pattern, text, matches) in [
            ("gcm(aes)", "gcm(aes)", true),
            ("gcm(aes)", "rfc4106(gcm(aes))", false),
            ("*gcm(aes)*", "rfc4106(gcm(aes))", true),
            ("*aes*", "gcm(aes)", true),
            ("*", "", true),
            ("a*b*c", "a-b-b-c", true),
            ("a*b*c", "a-c", false),
            // The same characters cannot serve twice.
            ("ab*ba", "aba", false),
            ("a**b", "ab", true),
        ] {
            assert_eq!(like(pattern, text), matches, "{pattern} {text}");
        }
    }

    #[test]
    fn values_are_alternatives_and_filters_add_up() {
        let row = row("curl", 5);
        for (values, expected) in [
            (vec![], true),
            (vec![("pid", "42")], true),
            (vec![("pid", "43")], false),
            (vec![("pid", "43"), ("pid", "42")], true),
            (vec![("pid", "42"), ("algorithm", "*sha*")], false),
            (vec![("pid", "42"), ("algorithm", "cbc*")], true),
            (vec![("comm", "curl"), ("origin", "af_alg")], true),
            (vec![("result", "ok")], true),
            (vec![("result", "error")], false),
            (vec![("uid", "0"), ("driver", "*aesni")], true),
        ] {
            assert_eq!(matches(&values, &row), expected, "{values:?}");
        }
    }

    #[test]
    fn a_cgroup_includes_those_below_it() {
        let mut row = row("curl", 5);
        assert!(!matches(&[("cgroup", "/")], &row), "path not known");
        row.cgroup_path = Some("/system.slice/web.service".to_owned());
        for (path, expected) in [
            ("/", true),
            ("/system.slice", true),
            ("/system.slice/", true),
            ("/system.slice/web.service", true),
            ("/system", false),
            ("*/web.service", true),
        ] {
            assert_eq!(matches(&[("cgroup", path)], &row), expected, "{path}");
        }
    }

    #[test]
    fn work_for_nobody_matches_no_process() {
        let mut row = row("curl", 5);
        row.context = "softirq".to_owned();
        (row.tgid, row.uid, row.comm, row.cgroup_id) = (0, u32::MAX, None, None);
        for values in [("pid", "0"), ("uid", "4294967295"), ("cgroup", "/")] {
            assert!(!matches(&[values], &row), "{values:?}");
        }
        assert!(matches(&[("comm", "(softirq)")], &row));
        // The kernel hashes for itself in whatever process runs.
        row.context = "process".to_owned();
        for values in [("pid", "0"), ("uid", "4294967295"), ("cgroup", "/")] {
            assert!(!matches(&[values], &row), "{values:?}");
        }
        assert!(matches(&[("comm", "(kernel)")], &row));
        let mut filter = Filter::default();
        filter.add("service", "job.service").expect("filter");
        assert_eq!(filter.verdict(&row), Verdict::LeftOut, "known, not unknown");
    }

    #[test]
    fn an_error_is_found_by_its_name() {
        let mut row = row("curl", 5);
        (row.result, row.error) = ("error".to_owned(), Some("EBADMSG".to_owned()));
        for (value, expected) in [("error", true), ("EBADMSG", true), ("EINVAL", false)] {
            assert_eq!(matches(&[("result", value)], &row), expected);
        }
    }

    #[test]
    fn values_that_match_nothing_are_refused() {
        let mut filter = Filter::default();
        for (name, value) in [
            ("comm", ""),
            ("comm", "a-name-of-16-byt"),
            ("pid", "curl"),
            ("uid", "-1"),
            ("cgroup-id", "0"),
            ("cgroup", "web.service"),
        ] {
            assert!(filter.add(name, value).is_err(), "{name} {value}");
        }
        assert_eq!(filter.add("color", "red"), Ok(false));
        assert!(filter.is_empty());
    }
}
