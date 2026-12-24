// SPDX-License-Identifier: GPL-3.0-or-later
//! Which rows of a capture to show.

use super::Calls;
use super::table::command;
use std::collections::BTreeMap;

/// Limits a capture to some of its rows. Values of one filter are
/// alternatives; a row must pass every filter. What is not known about a row
/// does not match.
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

    /// Whether a row passes.
    #[must_use]
    pub fn matches(&self, row: &Calls) -> bool {
        self.by
            .iter()
            .all(|(field, values)| values.iter().any(|value| field.matches(value, row)))
    }
}

impl Field {
    fn matches(self, value: &str, row: &Calls) -> bool {
        let name = |text: Option<&str>| text.is_some_and(|text| like(value, text));
        // Work in a softirq belongs to no process.
        let nobody = row.context == "softirq";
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
                .is_some_and(|id| like(value, id) || (value.len() >= 12 && id.starts_with(value))),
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
        for (values, matches) in [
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
            assert_eq!(filter(&values).matches(&row), matches, "{values:?}");
        }
    }

    #[test]
    fn a_cgroup_includes_those_below_it() {
        let mut row = row("curl", 5);
        assert!(!filter(&[("cgroup", "/")]).matches(&row), "path not known");
        row.cgroup_path = Some("/system.slice/web.service".to_owned());
        for (path, matches) in [
            ("/", true),
            ("/system.slice", true),
            ("/system.slice/", true),
            ("/system.slice/web.service", true),
            ("/system", false),
            ("*/web.service", true),
        ] {
            assert_eq!(filter(&[("cgroup", path)]).matches(&row), matches, "{path}");
        }
    }

    #[test]
    fn work_for_nobody_matches_no_process() {
        let mut row = row("curl", 5);
        row.context = "softirq".to_owned();
        (row.tgid, row.uid, row.comm, row.cgroup_id) = (0, u32::MAX, None, None);
        for values in [("pid", "0"), ("uid", "4294967295"), ("cgroup", "/")] {
            assert!(!filter(&[values]).matches(&row), "{values:?}");
        }
        assert!(filter(&[("comm", "(softirq)")]).matches(&row));
    }

    #[test]
    fn an_error_is_found_by_its_name() {
        let mut row = row("curl", 5);
        (row.result, row.error) = ("error".to_owned(), Some("EBADMSG".to_owned()));
        for (value, matches) in [("error", true), ("EBADMSG", true), ("EINVAL", false)] {
            assert_eq!(filter(&[("result", value)]).matches(&row), matches);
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
