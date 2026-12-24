// SPDX-License-Identifier: GPL-3.0-or-later
//! `library-counts`: one window of kernel library function entries.
use kryprobe_privilege::library_counts::{CountSeconds, LibrarySet};
use kryprobe_privilege::{LocalPrivilegedAuthority, host};
use serde_json::Value;
use std::{
    fmt::Write as _,
    io::Write,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
pub(crate) fn run(
    set: LibrarySet,
    seconds: CountSeconds,
    text: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    if host::install_sigint_flag()
        .and_then(|()| host::install_sigterm_flag())
        .is_err()
    {
        let _ = writeln!(err, "library-counts: could not install stop handler");
        return 4;
    }
    let window = LocalPrivilegedAuthority.start_library_counts(set, seconds);
    let attached = window.attached();
    if attached > 0 {
        if writeln!(
            err,
            "library-counts: attached {attached}/{}; sample window open",
            set.size()
        )
        .and_then(|()| err.flush())
        .is_err()
        {
            return 1;
        }
        let start = Instant::now();
        let duration = Duration::from_secs(u64::from(seconds.get()));
        while !host::SIGINT_SEEN.load(Ordering::Relaxed) {
            let Some(rem) = duration.checked_sub(start.elapsed()) else {
                break;
            };
            std::thread::sleep(rem.min(Duration::from_millis(50)));
        }
    }
    let (code, value) = window.finish(host::SIGINT_SEEN.load(Ordering::Relaxed));
    if needs_root(&value) {
        let _ = writeln!(
            err,
            "library-counts: permission denied; run it as root, for example with sudo. The \
             capabilities of `kryprobe caps grant` are not enough: it needs CAP_SYS_ADMIN"
        );
    }
    let document = if text {
        render(&value)
    } else {
        format!("{value}\n")
    };
    match out
        .write_all(document.as_bytes())
        .and_then(|()| out.flush())
    {
        Ok(()) => code,
        Err(problem) => {
            let _ = writeln!(err, "library-counts: cannot write the result: {problem}");
            1
        }
    }
}

/// The document as a table: counted functions with entries, then those
/// without, then what was not counted and why.
fn render(document: &Value) -> String {
    let points = document["points"].as_array().map_or(&[][..], Vec::as_slice);
    let (counted, missing): (Vec<_>, Vec<_>) =
        points.iter().partition(|p| p["state"] == "observed");
    let (entered, quiet): (Vec<_>, Vec<_>) = counted
        .into_iter()
        .partition(|p| p["observed_entries"] != 0);

    let mut text = format!(
        "Kernel library functions entered, whole system, {} s requested{}\n",
        document["requested_seconds"],
        if document["interrupted"] == true {
            " (interrupted)"
        } else {
            ""
        }
    );
    for point in &entered {
        let _ = writeln!(
            text,
            "  {:<36} {:>12}",
            word(point, "symbol"),
            // `Value` ignores the width.
            point["observed_entries"].to_string()
        );
    }
    if entered.is_empty() {
        text.push_str(if !quiet.is_empty() {
            "  none observed\n"
        } else if needs_root(document) {
            "  nothing was counted: permission denied, run it as root\n"
        } else {
            "  nothing was counted\n"
        });
    }
    // One line per reason; the functions are the useful part.
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    let quiet = quiet
        .into_iter()
        .map(|p| ("no entry observed".to_owned(), p));
    let missing = missing.into_iter().map(|p| {
        let reason = match p["errno"].as_i64() {
            Some(errno) => format!("not counted, {} (errno {errno})", why(p)),
            None if p["state"] == "not_in_base_or_loaded_library_btf" => {
                "not in this kernel or its loaded modules".to_owned()
            }
            None => format!("not counted, {}", why(p)),
        };
        (reason, p)
    });
    for (reason, point) in quiet.chain(missing) {
        let name = word(point, "symbol");
        match groups.iter_mut().find(|(known, _)| *known == reason) {
            Some((_, names)) => names.push(name),
            None => groups.push((reason, vec![name])),
        }
    }
    for (reason, names) in groups {
        let _ = writeln!(text, "{reason}:");
        for name in names {
            let _ = writeln!(text, "  {name}");
        }
    }
    text.push_str(
        "Rows overlap and can miss entries: do not add them or add them to API returns.\n",
    );
    text
}

fn word(point: &Value, key: &str) -> String {
    point[key].as_str().unwrap_or("?").to_owned()
}

/// Why a function was not counted.
fn why(point: &Value) -> String {
    let words = match point["state"].as_str() {
        Some("base_btf_discovery_refused" | "base_btf_unavailable" | "kernel_btf_read_refused") => {
            "the type information of the kernel cannot be read"
        }
        Some("module_btf_discovery_refused") => "the type information of its module cannot be read",
        Some("module_loaded_after_start") => "its module was loaded later",
        Some("map_refused" | "program_refused" | "attach_refused") => {
            "the kernel refused the probe"
        }
        Some("counter_read_refused") => "the counter could not be read",
        _ => return word(point, "state"),
    };
    words.to_owned()
}

/// Whether the kernel refused the first step for lack of privileges. Looking
/// up its type information by ID needs `CAP_SYS_ADMIN`.
fn needs_root(document: &Value) -> bool {
    const EPERM: i32 = 1;
    let first = &document["points"][0];
    first["state"] == "base_btf_discovery_refused" && first["errno"] == EPERM
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_table_never_shows_an_uncounted_function_as_quiet() {
        let point = |symbol, state, errno: Option<i32>, entries: Option<u64>| json!({"symbol": symbol, "state": state, "errno": errno, "observed_entries": entries});
        let text = render(&json!({
            "requested_seconds": 5, "interrupted": true,
            "points": [
                point("sha1_final", "observed", None, Some(12)),
                point("md5_final", "observed", None, Some(0)),
                point("arc4_crypt", "attach_refused", Some(22), None),
                point("des_encrypt", "not_in_base_or_loaded_library_btf", None, None),
                point("des_decrypt", "not_in_base_or_loaded_library_btf", None, None),
                point("sha512", "module_loaded_after_start", None, None),
            ],
        }));
        assert_eq!(
            text,
            "Kernel library functions entered, whole system, 5 s requested (interrupted)\n\
            \x20 sha1_final                                     12\n\
            no entry observed:\n  md5_final\n\
            not counted, the kernel refused the probe (errno 22):\n  arc4_crypt\n\
            not in this kernel or its loaded modules:\n  des_encrypt\n  des_decrypt\n\
            not counted, its module was loaded later:\n  sha512\n\
            Rows overlap and can miss entries: do not add them or add them to API returns.\n"
        );
    }

    #[test]
    fn nothing_counted_is_not_nothing_observed() {
        let document = |state: &str, errno: Option<i32>, entries: Option<u64>| {
            json!({"requested_seconds": 1, "interrupted": false, "points": [
                {"symbol": "sha1", "state": state, "errno": errno, "observed_entries": entries},
                {"symbol": "md5", "state": "attach_refused", "errno": 22, "observed_entries": null},
            ]})
        };
        let quiet = render(&document("observed", None, Some(0)));
        assert!(
            quiet.contains("\n  none observed\nno entry observed:\n  sha1\n"),
            "{quiet}"
        );

        let user = document("base_btf_discovery_refused", Some(1), None);
        let text = render(&user);
        assert!(!text.contains("none observed"), "{text}");
        assert!(
            text.contains("\n  nothing was counted: permission denied, run it as root\n"),
            "{text}"
        );
        let line = "not counted, the type information of the kernel cannot be read (errno 1):";
        assert!(text.contains(line), "{text}");
        assert!(needs_root(&user));

        // Other reasons are not solved by root.
        for (state, errno) in [
            ("base_btf_unavailable", None),
            ("base_btf_discovery_refused", Some(23)),
            ("attach_refused", Some(1)),
        ] {
            let other = document(state, errno, None);
            assert!(!needs_root(&other), "{state}");
            assert!(
                render(&other).contains("\n  nothing was counted\n"),
                "{state}"
            );
        }
    }
}
