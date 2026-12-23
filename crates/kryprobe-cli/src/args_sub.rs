// SPDX-License-Identifier: GPL-3.0-or-later
//! Subcommand grammars: inspect, selftest, report, watch, check.

use crate::args::{ArgsError, BootAction, Command, FilterArgs, ReportFormat, usage};
use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;
use std::path::{Path, PathBuf};

/// Best-effort same-file test for `--out` vs `--session-out`
/// (tier-1 P2W finding 2): spelling equality catches the direct
/// case; canonicalization additionally resolves symlinks and
/// `.`/`..`, falling back to the canonicalized parent plus file
/// name when the file does not exist yet (the usual case — both
/// destinations are created by the run). A pair that resolves on
/// neither side falls back to spelling only.
pub(crate) fn same_output_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    fn resolve(p: &Path) -> Option<PathBuf> {
        std::fs::canonicalize(p).ok().or_else(|| {
            // A bare file name has an empty parent — resolve it
            // against the working directory like the OS would.
            let parent = match p.parent() {
                Some(q) if !q.as_os_str().is_empty() => q,
                _ => Path::new("."),
            };
            std::fs::canonicalize(parent)
                .ok()
                .and_then(|dir| p.file_name().map(|name| dir.join(name)))
        })
    }
    match (resolve(a), resolve(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Resolves one path component-wise for dependency comparison
/// (tier-2 P2W finding 5'): relative paths absolutize against the
/// working directory (so a relative spelling and an absolute
/// spelling of one destination compare equal), `.` segments drop,
/// every EXISTING prefix resolves through symlinks immediately,
/// and `..` collapses ONLY against a physically-resolved
/// directory tail — never lexically across an unresolved symlink
/// (so `jump/../view` with `jump` a symlink to `elsewhere/sub`
/// resolves to `elsewhere/view`, not `view` — the old lexical
/// collapse over-refused exactly that independent pair). Missing
/// entries, files, and the root stay literal — the traversal test
/// below still compares them spelling-wise, like the old guard.
fn resolved_parent_chain(p: &Path) -> PathBuf {
    use std::path::Component;
    let absolute = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    let relative_fallback = !absolute.is_absolute();
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if out.parent().is_some() && out.is_dir() {
                    // A physically-resolved directory tail: `..`
                    // ascends it (the tail is canonical — every
                    // existing component resolved below — so this
                    // pop can never cross an unresolved symlink).
                    out.pop();
                } else if out.parent().is_none() && !relative_fallback {
                    // At the filesystem root `..` stays put.
                } else {
                    // An unresolvable tail (a missing entry, a file,
                    // or a relative remainder under an unreadable
                    // cwd): keep `..` literal rather than collapse
                    // across something unproven.
                    out.push("..");
                }
            }
            Component::Normal(name) => {
                let next = out.join(name);
                match std::fs::canonicalize(&next) {
                    Ok(resolved) => out = resolved,
                    Err(_) => out.push(name),
                }
            }
        }
    }
    out
}

/// One destination's directory entry for the traversal test: the
/// component-wise-resolved parent chain plus the LITERAL final
/// name. `None` for paths naming no entry (the filesystem root,
/// `.`, `..`-only spellings). The final name stays literal on
/// purpose: the atomic-rename hazard is about the ENTRY the rename
/// replaces, so a symlink destination compares as its own entry,
/// not its target (naming the same directory through a distinct
/// entry is NOT a traversal).
fn normalized_entry(p: &Path) -> Option<(PathBuf, std::ffi::OsString)> {
    let name = p.file_name()?.to_owned();
    let parent = match p.parent() {
        Some(q) if !q.as_os_str().is_empty() => q,
        _ => Path::new("."),
    };
    Some((resolved_parent_chain(parent), name))
}

/// Maximum symlink hops expanded while recording traversal
/// (tier-2 P2W finding 5''): Linux resolves at most 40
/// (`MAXSYMLINKS`) — exceeding it means a loop or a hostile
/// chain, and the guard refuses (fail closed), never hangs and
/// never silently passes.
const MAX_TRAVERSAL_HOPS: u32 = 40;

/// Every directory entry traversed while resolving `parent`
/// (tier-2 P2W finding 5''): symlinks expand ONE at a time with
/// each hop recorded — INCLUDING entries inside symlink targets.
/// The fix2 per-component `canonicalize` resolved a chained
/// `shortcut → data/view → ../target` straight to `target`,
/// never recording the `data/view` entry the report rename then
/// replaced. Every component records (symlink, dir, file, or
/// missing — replacing any parent entry breaks a nested
/// destination), `..` collapses only against a
/// physically-resolved directory tail (the fix2 `jump/../view`
/// control stays green), and absolute symlink targets restart
/// from the root. Returns `None` on symlink loops, hop overflow,
/// or an unreadable link (the caller refuses — fail closed).
fn traversed_entries(
    parent: &Path,
) -> Option<std::collections::HashSet<(PathBuf, std::ffi::OsString)>> {
    use std::collections::{HashSet, VecDeque};
    use std::path::Component;
    let absolute = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(parent))
            .unwrap_or_else(|_| parent.to_path_buf())
    };
    let relative_fallback = !absolute.is_absolute();
    // Owned segments: symlink targets are per-hop locals, so the
    // queue cannot borrow them — each hop's expansion is owned.
    #[derive(Clone)]
    enum Seg {
        Prefix(std::ffi::OsString),
        Root,
        Cur,
        Parent,
        Normal(std::ffi::OsString),
    }
    let owned = |path: &Path| -> Vec<Seg> {
        path.components()
            .map(|component| match component {
                Component::Prefix(prefix) => Seg::Prefix(prefix.as_os_str().to_owned()),
                Component::RootDir => Seg::Root,
                Component::CurDir => Seg::Cur,
                Component::ParentDir => Seg::Parent,
                Component::Normal(name) => Seg::Normal(name.to_owned()),
            })
            .collect()
    };
    let mut queue: VecDeque<Seg> = owned(&absolute).into();
    let mut out = PathBuf::new();
    let mut entries = HashSet::new();
    let mut hops = 0u32;
    while let Some(segment) = queue.pop_front() {
        match segment {
            Seg::Prefix(prefix) => {
                out.push(prefix);
                continue;
            }
            Seg::Root => out.push(Component::RootDir.as_os_str()),
            Seg::Cur => continue,
            Seg::Parent => {
                if out.parent().is_some() && out.is_dir() {
                    // A physically-resolved directory tail: `..`
                    // ascends it (the tail is canonical — every
                    // symlink so far expanded below — so this pop
                    // can never cross an unresolved symlink).
                    out.pop();
                } else if out.parent().is_none() && !relative_fallback {
                    // At the filesystem root `..` stays put.
                } else {
                    // An unresolvable tail (a missing entry, a file,
                    // or a relative remainder under an unreadable
                    // cwd): keep `..` literal rather than collapse
                    // across something unproven. A literal `..` is
                    // not a real entry, so it records nothing.
                    out.push("..");
                }
            }
            Seg::Normal(name) => {
                let next = out.join(&name);
                // `symlink_metadata` never follows: only a symlink
                // expands (a full `canonicalize` here would skip
                // over entries inside the target — the fix2 hole).
                let is_symlink = std::fs::symlink_metadata(&next)
                    .is_ok_and(|meta| meta.file_type().is_symlink());
                entries.insert((out.clone(), name.clone()));
                if !is_symlink {
                    out.push(name);
                    continue;
                }
                hops += 1;
                if hops > MAX_TRAVERSAL_HOPS {
                    return None;
                }
                let Ok(target) = std::fs::read_link(&next) else {
                    // A symlink that vanished mid-walk (TOCTOU):
                    // fail closed.
                    return None;
                };
                if target.is_absolute() {
                    out = PathBuf::new();
                }
                let mut expanded: VecDeque<Seg> = owned(&target).into();
                expanded.append(&mut queue);
                queue = expanded;
            }
        }
    }
    Some(entries)
}

/// Whether resolving `desc` traverses the directory entry named by
/// `anc` (one direction of the dependency test): the entry set
/// recorded while resolving `desc`'s parent chain contains `anc`'s
/// (resolved parent, literal name) entry — including entries
/// reached INSIDE symlink targets (finding 5''). A root-like
/// `anc` (no entry) is traversed by every absolute path; a
/// symlink loop (or hop overflow) refuses — fail closed. Anything
/// else falls through to the stat preflights (which refuse root,
/// `.`, and missing parents before capture anyway).
fn traverses_entry(anc: &Path, desc: &Path) -> bool {
    let Some(anc_entry) = normalized_entry(anc) else {
        return desc.is_absolute();
    };
    let parent = match desc.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    match traversed_entries(parent) {
        Some(traversed) => traversed.contains(&anc_entry),
        None => true,
    }
}

/// Whether one output destination lies inside/through the other
/// (tier-2 P2W finding 5, hardened by 5'): `--out view
/// --session-out view/raw.json` with `view` a symlink-to-dir passes
/// both stat preflights, then the report rename replaces the
/// symlink and `view/raw.json` is unreachable though both writes
/// acked — and aliased spellings (`alias`→`data`, `--out data/view
/// --session-out alias/view/raw.json`) traverse the same replaced
/// entry through a different spelling. Either direction refuses
/// (the session persist renames atomically too). A sibling of
/// [`same_output_file`] on purpose: equality and traversal are
/// distinct predicates with distinct diagnostics (folding nesting
/// into the equality test would mislabel nested-but-different paths
/// as "must differ"). The question is entry traversal, not inode
/// identity: two distinct files inside a shared symlinked parent
/// are NOT dependent (neither traverses the other), and neither is
/// a path naming the same directory through a distinct entry.
pub(crate) fn output_paths_dependent(a: &Path, b: &Path) -> bool {
    traverses_entry(a, b) || traverses_entry(b, a)
}

/// Default fixture calls for `selftest bpf` (matches the T7 lane).
const DEFAULT_CALLS: u64 = 200;

/// Only `--source` spelling accepted in v0.1 (kp2 §2: the CLI carries a
/// source concept from the start; kernel-only scope per ADR-0004, so no
/// other source is accepted).
const KERNEL_CRYPTO_SOURCE: &str = "kernel-crypto";

/// The maximum user-requested capture window is 24 hours.
const MAX_DURATION_SECS: u64 = 86_400;

/// Exactly-once guard for single-value flags (A8+B6): a repeated
/// flag is a usage error even when both values agree — silently
/// keeping the last value risks a wrong-process snapshot (`--pid`)
/// or a misdirected output (`--out`, token mint operands), so
/// document-last-wins stays rejected. Call sites: `parse_inspect`
/// (`--pid`), the three `--out` sites (`parse_out_only`, selftest
/// bpf, live report), and `parse_token` (`mint --bin`/`--receipt`,
/// `status --bin`). Other single-value flags (`--token`,
/// `--duration`, …) are NOT covered here; the parser-wide audit is
/// deferred.
fn reject_repeat<T>(slot: &Option<T>, flag: &str, what: &str) -> Result<(), ArgsError> {
    if slot.is_some() {
        return Err(usage(format!("{what}: {flag} may occur only once")));
    }
    Ok(())
}

/// Parses `inspect --pid N [--json]` (requires exactly one pid).
pub(crate) fn parse_inspect(args: &[String], json: bool) -> Result<Command, ArgsError> {
    let mut pid: Option<u32> = None;
    let mut json = json;
    let mut rest = args;
    while let Some((arg, tail)) = rest.split_first() {
        match arg.as_str() {
            "--json" => {
                json = true;
                rest = tail;
            }
            "--pid" => {
                let Some((value, tail)) = tail.split_first() else {
                    return Err(usage("inspect: --pid needs a value"));
                };
                reject_repeat(&pid, "--pid", "inspect")?;
                pid = Some(value.parse().map_err(|_| usage("inspect: invalid --pid"))?);
                rest = tail;
            }
            other => return Err(usage(format!("inspect: unexpected '{other}'"))),
        }
    }
    let Some(pid) = pid else {
        return Err(usage("inspect: missing --pid N"));
    };
    Ok(Command::Inspect { pid, json })
}

/// Parses `selftest synthetic|bpf|token-smoke` plus each lane's flags.
pub(crate) fn parse_selftest(args: &[String]) -> Result<Command, ArgsError> {
    let Some((target, rest)) = args.split_first() else {
        return Err(usage("selftest: missing target"));
    };
    match target.as_str() {
        "synthetic" => {
            let out = parse_out_only(rest, "selftest synthetic")?;
            Ok(Command::SelftestSynthetic { out })
        }
        "bpf" => {
            let mut calls = DEFAULT_CALLS;
            let mut out = None;
            let mut rest = rest;
            while let Some((arg, tail)) = rest.split_first() {
                match arg.as_str() {
                    "--calls" => {
                        let Some((value, tail)) = tail.split_first() else {
                            return Err(usage("selftest bpf: --calls needs a value"));
                        };
                        calls = value
                            .parse()
                            .map_err(|_| usage("selftest bpf: invalid --calls"))?;
                        if calls == 0 {
                            return Err(usage("selftest bpf: --calls must be >= 1"));
                        }
                        rest = tail;
                    }
                    "--out" => {
                        let Some((value, tail)) = tail.split_first() else {
                            return Err(usage("selftest bpf: --out needs a value"));
                        };
                        reject_repeat(&out, "--out", "selftest bpf")?;
                        out = Some(PathBuf::from(value));
                        rest = tail;
                    }
                    other => return Err(usage(format!("selftest bpf: unexpected '{other}'"))),
                }
            }
            Ok(Command::SelftestBpf { calls, out })
        }
        "token-smoke" => {
            if let Some((arg, _)) = rest.split_first() {
                return Err(usage(format!("selftest token-smoke: unexpected '{arg}'")));
            }
            Ok(Command::SelftestToken)
        }
        other => Err(usage(format!("selftest: unknown target '{other}'"))),
    }
}

/// Only `--out FILE` is accepted after the target.
fn parse_out_only(args: &[String], what: &str) -> Result<Option<PathBuf>, ArgsError> {
    let mut out = None;
    let mut rest = args;
    while let Some((arg, tail)) = rest.split_first() {
        if arg != "--out" {
            return Err(usage(format!("{what}: unexpected '{arg}'")));
        }
        let Some((value, tail)) = tail.split_first() else {
            return Err(usage(format!("{what}: --out needs a value")));
        };
        reject_repeat(&out, "--out", what)?;
        out = Some(PathBuf::from(value));
        rest = tail;
    }
    Ok(out)
}

/// Parses `report FILE` (stream mode) or `report --system …` (live mode).
pub(crate) fn parse_report(args: &[String]) -> Result<Command, ArgsError> {
    if args.iter().any(|arg| arg == "--compare-rng-reference") {
        if let [flag, file] = args
            && flag == "--compare-rng-reference"
            && !file.starts_with("--")
        {
            return Ok(Command::RngReference {
                file: PathBuf::from(file),
            });
        }
        return Err(usage(
            "report --compare-rng-reference: want exactly one saved API-return FILE",
        ));
    }
    // Two ordinary modes: `report FILE` validates + renders a stream (unchanged),
    // while any `--flag` selects the live system-wide capture grammar
    // (kp2 §2), which requires `--system`.
    if args.iter().any(|arg| arg.starts_with("--")) {
        return parse_report_live(args);
    }
    if args.len() != 1 {
        return Err(usage("report: want exactly one FILE"));
    }
    Ok(Command::Report {
        file: PathBuf::from(&args[0]),
    })
}

/// Workload selectors and display filters stay out of v0.1 (kp2 §3:
/// `--system` is the honest mode; report filtering and workload scope
/// need attribution semantics first). Name the deferral instead of a
/// bare "unexpected" so callers learn the boundary.
fn is_deferred_selector(arg: &str) -> bool {
    matches!(arg, "--pid" | "--tree" | "--unit" | "--comm")
}

fn deferred(what: &str, arg: &str) -> ArgsError {
    usage(format!(
        "{what}: {arg} is deferred in v0.1 (system scope only)"
    ))
}

/// Pod/runtime/container workload selectors are not M1 CLI views:
/// pod and runtime selectors refuse until M2, and the container
/// selector is not exposed (container grouping via `--group-by
/// container` is the M1 container view).
fn is_m2_selector(arg: &str) -> bool {
    matches!(
        arg,
        "--filter-pod" | "--filter-runtime" | "--filter-container"
    )
}

fn m2_refusal(what: &str, arg: &str) -> ArgsError {
    if arg == "--filter-container" {
        usage(format!(
            "{what}: {arg} is not supported in M1 (M1 views: --filter-cgroup-id only; container grouping via --group-by container)"
        ))
    } else {
        usage(format!(
            "{what}: {arg} is refused until M2 (M1 supports cgroup-id views only)"
        ))
    }
}

/// The old scope-ish spellings are superseded by the explicit
/// post-ingestion view flag: name the supported spelling instead of a
/// bare "unexpected" so callers learn the boundary.
fn is_cgroup_hint(arg: &str) -> bool {
    matches!(arg, "--cgroup" | "--cgroup-id")
}

fn cgroup_hint(what: &str, arg: &str) -> ArgsError {
    usage(format!(
        "{what}: {arg} is not supported (use --filter-cgroup-id ID for cgroup views)"
    ))
}

/// Takes the value after a `--flag` (missing value is a usage error).
fn take_value<'a>(
    tail: &'a [String],
    flag: &str,
    what: &str,
) -> Result<(&'a str, &'a [String]), ArgsError> {
    let Some((value, rest)) = tail.split_first() else {
        return Err(usage(format!("{what}: {flag} needs a value")));
    };
    Ok((value, rest))
}

/// Only `kernel-crypto` exists in v0.1; anything else is invalid input
/// (exit 2), never a silent default.
fn parse_source(value: &str, what: &str) -> Result<String, ArgsError> {
    if value == KERNEL_CRYPTO_SOURCE {
        Ok(value.to_owned())
    } else {
        Err(usage(format!(
            "{what}: unsupported --source '{value}' (only '{KERNEL_CRYPTO_SOURCE}' in v0.1)"
        )))
    }
}

/// Capture window in seconds; values outside 1..=86400 are usage errors.
fn parse_duration(value: &str, what: &str) -> Result<u64, ArgsError> {
    let seconds: u64 = value
        .parse()
        .map_err(|_| usage(format!("{what}: invalid --duration")))?;
    if !(1..=MAX_DURATION_SECS).contains(&seconds) {
        return Err(usage(format!(
            "{what}: --duration must be 1..={MAX_DURATION_SECS} seconds"
        )));
    }
    Ok(seconds)
}

/// Length of one interval in seconds, with the same bounds as a capture.
fn parse_interval(value: &str) -> Result<u64, ArgsError> {
    value
        .parse()
        .ok()
        .filter(|seconds| (1..=MAX_DURATION_SECS).contains(seconds))
        .ok_or_else(|| {
            usage(format!(
                "report: --interval must be 1..={MAX_DURATION_SECS} seconds"
            ))
        })
}

/// Capture profile by exact name; anything else is invalid input
/// (exit 2), never a silent default.
fn parse_profile(value: &str, what: &str) -> Result<LifecycleProfile, ArgsError> {
    LifecycleProfile::parse(value).ok_or_else(|| {
        usage(format!(
            "{what}: unsupported --kcrypto-profile '{value}' (api-returns|request-lifecycle)"
        ))
    })
}

/// Submitter id constraint (exact u32 — pid or uid); unparseable is
/// a usage error (no silent default, no truncation).
fn parse_filter_id(value: &str, flag: &str, what: &str) -> Result<u32, ArgsError> {
    value.parse::<u32>().map_err(|_| {
        usage(format!(
            "{what}: invalid {flag} '{value}' (exact unsigned id)"
        ))
    })
}

/// Workload row grouping by exact name; anything else is invalid
/// input (exit 2), never a silent default.
fn parse_group_by(
    value: &str,
    what: &str,
) -> Result<kryprobe_report::workload::GroupBy, ArgsError> {
    use kryprobe_report::workload::GroupBy;
    match value {
        "none" => Ok(GroupBy::None),
        "cgroup" => Ok(GroupBy::Cgroup),
        "container" => Ok(GroupBy::Container),
        _ => Err(usage(format!(
            "{what}: unsupported --group-by '{value}' (none|cgroup|container)"
        ))),
    }
}

/// Exact cgroup-id view: unparseable or 0 is a usage error (the
/// unreadable marker is never selectable, even as a view).
fn parse_filter_cgroup_id(value: &str, what: &str) -> Result<u64, ArgsError> {
    let id: u64 = value.parse().map_err(|_| {
        usage(format!(
            "{what}: invalid --filter-cgroup-id '{value}' (exact cgroup id)"
        ))
    })?;
    if id == 0 {
        return Err(usage(format!(
            "{what}: --filter-cgroup-id refuses 0 (unreadable marker, never selectable)"
        )));
    }
    Ok(id)
}

/// M1 workload/profile combination rule: workload views need the
/// api-returns `KCTX` maps (the lifecycle profile carries none).
fn check_workload_profile(
    what: &str,
    workload: bool,
    profile: LifecycleProfile,
) -> Result<(), ArgsError> {
    if workload && profile != LifecycleProfile::ApiReturns {
        return Err(usage(format!(
            "{what}: workload views need the api-returns profile (request-lifecycle carries no workload maps)"
        )));
    }
    Ok(())
}

/// M1 workload/filter combination rule: submitter filters constrain
/// per-request submitter identity, which workload context rows do
/// not carry — combining them would misfilter, so it refuses.
fn check_workload_filters(
    what: &str,
    workload: bool,
    filter: &FilterArgs,
) -> Result<(), ArgsError> {
    if workload && filter.is_active() {
        return Err(usage(format!(
            "{what}: workload views cannot combine with --filter-pid/--filter-uid/--filter-comm (submitter filters need request rows)"
        )));
    }
    Ok(())
}

/// `watch --system [--source S] [--duration N] [--token PATH]`:
/// continuous system-wide observe. `--system` is required (select-all
/// is the only v0.1 scope). M1 workload flags (`--group-by`,
/// `--filter-cgroup-id`, `--workload-metadata`) select the typed
/// workload render instead of the historical tables.
pub(crate) fn parse_watch(args: &[String]) -> Result<Command, ArgsError> {
    let mut system = false;
    let mut source = KERNEL_CRYPTO_SOURCE.to_owned();
    let mut duration = None;
    let mut token = None;
    let mut profile = LifecycleProfile::default();
    let mut filter = FilterArgs::default();
    let mut group_by = kryprobe_report::workload::GroupBy::None;
    let mut filter_cgroup_id = None;
    let mut workload_metadata = None;
    let mut rest = args;
    while let Some((arg, tail)) = rest.split_first() {
        match arg.as_str() {
            "--system" => {
                system = true;
                rest = tail;
            }
            "--source" => {
                let (value, next) = take_value(tail, "--source", "watch")?;
                source = parse_source(value, "watch")?;
                rest = next;
            }
            "--duration" => {
                let (value, next) = take_value(tail, "--duration", "watch")?;
                duration = Some(parse_duration(value, "watch")?);
                rest = next;
            }
            "--token" => {
                let (value, next) = take_value(tail, "--token", "watch")?;
                token = Some(PathBuf::from(value));
                rest = next;
            }
            "--kcrypto-profile" => {
                let (value, next) = take_value(tail, "--kcrypto-profile", "watch")?;
                profile = parse_profile(value, "watch")?;
                rest = next;
            }
            "--filter-pid" => {
                let (value, next) = take_value(tail, "--filter-pid", "watch")?;
                filter.pid = Some(parse_filter_id(value, "--filter-pid", "watch")?);
                rest = next;
            }
            "--filter-uid" => {
                let (value, next) = take_value(tail, "--filter-uid", "watch")?;
                filter.uid = Some(parse_filter_id(value, "--filter-uid", "watch")?);
                rest = next;
            }
            "--filter-comm" => {
                let (value, next) = take_value(tail, "--filter-comm", "watch")?;
                filter.comm = Some(value.to_owned());
                rest = next;
            }
            "--group-by" => {
                let (value, next) = take_value(tail, "--group-by", "watch")?;
                group_by = parse_group_by(value, "watch")?;
                rest = next;
            }
            "--filter-cgroup-id" => {
                let (value, next) = take_value(tail, "--filter-cgroup-id", "watch")?;
                filter_cgroup_id = Some(parse_filter_cgroup_id(value, "watch")?);
                rest = next;
            }
            "--workload-metadata" => {
                let (value, next) = take_value(tail, "--workload-metadata", "watch")?;
                workload_metadata = Some(PathBuf::from(value));
                rest = next;
            }
            other if is_m2_selector(other) => return Err(m2_refusal("watch", other)),
            other if is_cgroup_hint(other) => return Err(cgroup_hint("watch", other)),
            other if is_deferred_selector(other) => return Err(deferred("watch", other)),
            other => return Err(usage(format!("watch: unexpected '{other}'"))),
        }
    }
    if !system {
        return Err(usage("watch: missing --system (system scope only in v0.1)"));
    }
    let workload = group_by != kryprobe_report::workload::GroupBy::None
        || filter_cgroup_id.is_some()
        || workload_metadata.is_some();
    check_workload_profile("watch", workload, profile)?;
    check_workload_filters("watch", workload, &filter)?;
    Ok(Command::Watch {
        source,
        duration,
        token,
        profile,
        filter,
        group_by,
        filter_cgroup_id,
        workload_metadata,
    })
}

/// `report --system [--duration N] [--format human|json] [--out F]
/// [--source S] [--token PATH]`: bounded system-wide capture + render.
/// M1 workload flags (`--group-by`, `--filter-cgroup-id`,
/// `--workload-metadata`, `--format workload-json`) select the typed
/// workload report instead of the historical formats.
fn parse_report_live(args: &[String]) -> Result<Command, ArgsError> {
    let mut system = false;
    let mut source = KERNEL_CRYPTO_SOURCE.to_owned();
    let mut duration = None;
    let mut interval = None;
    let mut format = ReportFormat::Human;
    let mut out = None;
    let mut token = None;
    let mut profile = LifecycleProfile::default();
    let mut expose_stack_ips = false;
    let mut exclude_selftest = false;
    let mut require_ready = false;
    let mut session_out = None;
    let mut filter = FilterArgs::default();
    let mut group_by = kryprobe_report::workload::GroupBy::None;
    let mut filter_cgroup_id = None;
    let mut workload_metadata = None;
    let mut rest = args;
    while let Some((arg, tail)) = rest.split_first() {
        match arg.as_str() {
            "--system" => {
                system = true;
                rest = tail;
            }
            "--source" => {
                let (value, next) = take_value(tail, "--source", "report")?;
                source = parse_source(value, "report")?;
                rest = next;
            }
            "--token" => {
                let (value, next) = take_value(tail, "--token", "report")?;
                token = Some(PathBuf::from(value));
                rest = next;
            }
            "--duration" => {
                let (value, next) = take_value(tail, "--duration", "report")?;
                duration = Some(parse_duration(value, "report")?);
                rest = next;
            }
            "--interval" => {
                let (value, next) = take_value(tail, "--interval", "report")?;
                reject_repeat(&interval, "--interval", "report")?;
                interval = Some(parse_interval(value)?);
                rest = next;
            }
            "--format" => {
                let (value, next) = take_value(tail, "--format", "report")?;
                format = match value {
                    "human" => ReportFormat::Human,
                    "json" => ReportFormat::Json,
                    "jsonl" => ReportFormat::Jsonl,
                    "workload-json" => ReportFormat::WorkloadJson,
                    _ => {
                        return Err(usage(format!(
                            "report: unsupported --format '{value}' (human|json|jsonl|workload-json)"
                        )));
                    }
                };
                rest = next;
            }
            "--out" => {
                let (value, next) = take_value(tail, "--out", "report")?;
                reject_repeat(&out, "--out", "report")?;
                out = Some(PathBuf::from(value));
                rest = next;
            }
            "--kcrypto-profile" => {
                let (value, next) = take_value(tail, "--kcrypto-profile", "report")?;
                profile = parse_profile(value, "report")?;
                rest = next;
            }
            "--expose-stack-ips" => {
                expose_stack_ips = true;
                rest = tail;
            }
            "--exclude-selftest" => {
                exclude_selftest = true;
                rest = tail;
            }
            "--require-ready" => {
                require_ready = true;
                rest = tail;
            }
            "--session-out" => {
                let (value, next) = take_value(tail, "--session-out", "report")?;
                reject_repeat(&session_out, "--session-out", "report")?;
                session_out = Some(PathBuf::from(value));
                rest = next;
            }
            "--filter-pid" => {
                let (value, next) = take_value(tail, "--filter-pid", "report")?;
                filter.pid = Some(parse_filter_id(value, "--filter-pid", "report")?);
                rest = next;
            }
            "--filter-uid" => {
                let (value, next) = take_value(tail, "--filter-uid", "report")?;
                filter.uid = Some(parse_filter_id(value, "--filter-uid", "report")?);
                rest = next;
            }
            "--filter-comm" => {
                let (value, next) = take_value(tail, "--filter-comm", "report")?;
                filter.comm = Some(value.to_owned());
                rest = next;
            }
            "--group-by" => {
                let (value, next) = take_value(tail, "--group-by", "report")?;
                group_by = parse_group_by(value, "report")?;
                rest = next;
            }
            "--filter-cgroup-id" => {
                let (value, next) = take_value(tail, "--filter-cgroup-id", "report")?;
                filter_cgroup_id = Some(parse_filter_cgroup_id(value, "report")?);
                rest = next;
            }
            "--workload-metadata" => {
                let (value, next) = take_value(tail, "--workload-metadata", "report")?;
                workload_metadata = Some(PathBuf::from(value));
                rest = next;
            }
            other if is_m2_selector(other) => return Err(m2_refusal("report", other)),
            other if is_cgroup_hint(other) => return Err(cgroup_hint("report", other)),
            other if is_deferred_selector(other) => return Err(deferred("report", other)),
            other => return Err(usage(format!("report: unexpected '{other}'"))),
        }
    }
    if !system {
        return Err(usage(
            "report: missing --system (live report needs --system; 'report FILE' renders a file)",
        ));
    }
    let workload = group_by != kryprobe_report::workload::GroupBy::None
        || filter_cgroup_id.is_some()
        || workload_metadata.is_some()
        || format == ReportFormat::WorkloadJson;
    if let Some(interval) = interval {
        let single = [
            (profile != LifecycleProfile::ApiReturns, "--kcrypto-profile"),
            (expose_stack_ips, "--expose-stack-ips"),
            (exclude_selftest, "--exclude-selftest"),
            (require_ready, "--require-ready"),
            (session_out.is_some(), "--session-out"),
            (
                filter.is_active(),
                "--filter-pid/--filter-uid/--filter-comm",
            ),
            (workload, "workload options"),
        ];
        if let Some((_, flag)) = single.iter().find(|(given, _)| *given) {
            return Err(usage(format!(
                "report: --interval cannot be combined with {flag}"
            )));
        }
        if format == ReportFormat::Json {
            return Err(usage("report: --interval needs --format human or jsonl"));
        }
        if out.is_some() && format != ReportFormat::Jsonl {
            return Err(usage(
                "report: --interval writes files only with --format jsonl",
            ));
        }
        return Ok(Command::ReportIntervals {
            interval,
            duration,
            jsonl: format == ReportFormat::Jsonl,
            out,
            token,
        });
    }
    check_workload_profile("report", workload, profile)?;
    check_workload_filters("report", workload, &filter)?;
    // The brief-exact JSON doc and the JSONL envelopes render live
    // observations, which carry no workload rows: workload flags
    // combine only with human (workload text) or workload-json.
    if workload && matches!(format, ReportFormat::Json | ReportFormat::Jsonl) {
        return Err(usage(
            "report: --group-by/--filter-cgroup-id/--workload-metadata need --format human or --format workload-json".to_string(),
        ));
    }
    if expose_stack_ips && (format != ReportFormat::Json || profile != LifecycleProfile::ApiReturns)
    {
        return Err(usage(
            "report: --expose-stack-ips needs --format json and api-returns profile".to_string(),
        ));
    }
    // P2W: the readiness gate is the `--require-ready
    // --session-out FILE` pair — neither flag means anything alone
    // (an ungated capture persists no session; a gate without its
    // evidence destination would silently drop the raw side of the
    // raw/rendered pair). The gate runs the counted canary, which
    // needs the api-returns profile and a non-legacy render: the
    // request-lifecycle profile and the legacy jsonl export refuse
    // loudly rather than silently running ungated.
    if require_ready && session_out.is_none() {
        return Err(usage(
            "report: --require-ready needs --session-out FILE (the gate persists its raw session/v1 evidence there)"
                .to_string(),
        ));
    }
    if !require_ready && session_out.is_some() {
        return Err(usage(
            "report: --session-out needs --require-ready (ungated captures persist no session)"
                .to_string(),
        ));
    }
    if require_ready && profile != LifecycleProfile::ApiReturns {
        return Err(usage(
            "report: --require-ready needs the api-returns profile (the counted canary gates api-returns captures only)"
                .to_string(),
        ));
    }
    if require_ready && format == ReportFormat::Jsonl {
        return Err(usage(
            "report: --require-ready needs --format human, --format json, or a workload view (legacy jsonl stays ungated)"
                .to_string(),
        ));
    }
    // (`session_out` is `Some` past the pair check above; the
    // same-file test resolves aliased spellings, not just
    // identical ones.)
    if require_ready
        && let (Some(o), Some(s)) = (out.as_ref(), session_out.as_ref())
        && same_output_file(o, s)
    {
        return Err(usage(
            "report: --session-out and --out must differ (the raw session and the rendered report are separate evidence)"
                .to_string(),
        ));
    }
    // Tier-2 P2W finding 5: one destination inside/through the
    // other refuses BEFORE capture (a symlinked ancestor passes
    // both stat preflights, then the atomic rename replaces the
    // link and the nested destination is unreachable though both
    // writes acked). Either direction refuses.
    if require_ready
        && let (Some(o), Some(s)) = (out.as_ref(), session_out.as_ref())
        && output_paths_dependent(o, s)
    {
        return Err(usage(
            "report: --session-out and --out must be independent (one destination inside the other would invalidate it when the atomic rename lands)"
                .to_string(),
        ));
    }
    // P2D: the proven-provenance cut covers the historical live
    // views only. The jsonl envelopes are raw evidence exports
    // (filtering would destroy evidence, not view it), and gated
    // workload reports already exclude pre-live canary rows by
    // construction (the measured split) — both refuse loudly rather
    // than silently ignoring the flag. P2W: the cut additionally
    // requires the gate itself — without a gated session nothing is
    // proven, so the pairing refuses loudly instead of filtering
    // zero rows in silence.
    if exclude_selftest && !require_ready {
        return Err(usage(
            "report: --exclude-selftest needs --require-ready --session-out FILE (provenance needs the gated session)"
                .to_string(),
        ));
    }
    if exclude_selftest && format == ReportFormat::Jsonl {
        return Err(usage(
            "report: --exclude-selftest needs --format human or --format json (jsonl stays raw)"
                .to_string(),
        ));
    }
    if exclude_selftest && workload {
        return Err(usage(
            "report: --exclude-selftest needs the historical live views (gated workload reports already exclude pre-live canary rows)"
                .to_string(),
        ));
    }
    Ok(Command::ReportLive {
        source,
        duration,
        format,
        out,
        token,
        profile,
        expose_stack_ips,
        exclude_selftest,
        require_ready,
        session_out,
        filter,
        group_by,
        filter_cgroup_id,
        workload_metadata,
    })
}

/// `check --system --policy F [--duration N] [--source S] [--token PATH]`:
/// system-wide policy check. `--policy` is required (v0.1 has no
/// default policy). `--filter-cgroup-id` scopes the check to one
/// exact cgroup view over the typed workload report.
pub(crate) fn parse_check(args: &[String]) -> Result<Command, ArgsError> {
    let mut system = false;
    let mut source = KERNEL_CRYPTO_SOURCE.to_owned();
    let mut duration = None;
    let mut policy = None;
    let mut token = None;
    let mut profile = LifecycleProfile::default();
    let mut filter_cgroup_id = None;
    let mut workload_metadata = None;
    let mut rest = args;
    while let Some((arg, tail)) = rest.split_first() {
        match arg.as_str() {
            "--system" => {
                system = true;
                rest = tail;
            }
            "--source" => {
                let (value, next) = take_value(tail, "--source", "check")?;
                source = parse_source(value, "check")?;
                rest = next;
            }
            "--duration" => {
                let (value, next) = take_value(tail, "--duration", "check")?;
                duration = Some(parse_duration(value, "check")?);
                rest = next;
            }
            "--policy" => {
                let (value, next) = take_value(tail, "--policy", "check")?;
                policy = Some(PathBuf::from(value));
                rest = next;
            }
            "--token" => {
                let (value, next) = take_value(tail, "--token", "check")?;
                token = Some(PathBuf::from(value));
                rest = next;
            }
            "--kcrypto-profile" => {
                let (value, next) = take_value(tail, "--kcrypto-profile", "check")?;
                profile = parse_profile(value, "check")?;
                rest = next;
            }
            "--filter-cgroup-id" => {
                let (value, next) = take_value(tail, "--filter-cgroup-id", "check")?;
                filter_cgroup_id = Some(parse_filter_cgroup_id(value, "check")?);
                rest = next;
            }
            "--workload-metadata" => {
                let (value, next) = take_value(tail, "--workload-metadata", "check")?;
                workload_metadata = Some(PathBuf::from(value));
                rest = next;
            }
            "--group-by" => {
                return Err(usage(
                    "check: --group-by is not supported (grouping is a report rendering axis)"
                        .to_string(),
                ));
            }
            other if is_m2_selector(other) => return Err(m2_refusal("check", other)),
            other if is_cgroup_hint(other) => return Err(cgroup_hint("check", other)),
            other if is_deferred_selector(other) => return Err(deferred("check", other)),
            other => return Err(usage(format!("check: unexpected '{other}'"))),
        }
    }
    if !system {
        return Err(usage("check: missing --system (system scope only in v0.1)"));
    }
    let Some(policy) = policy else {
        return Err(usage("check: missing --policy FILE"));
    };
    // System-wide checks evaluate live observations, which take no
    // metadata: the file only feeds scoped checks.
    if workload_metadata.is_some() && filter_cgroup_id.is_none() {
        return Err(usage(
            "check: --workload-metadata needs --filter-cgroup-id (system-wide checks take no metadata)"
                .to_string(),
        ));
    }
    check_workload_profile("check", filter_cgroup_id.is_some(), profile)?;
    Ok(Command::Check {
        source,
        duration,
        policy,
        token,
        profile,
        filter_cgroup_id,
        workload_metadata,
    })
}

/// `token mint [--bin PATH] [--receipt PATH] [--force]` /
/// `token status [--bin PATH]` (K5: mint-once delegation surface).
/// No `--pin` spelling exists in the setcap branch (unknown flags are
/// usage errors, never silently ignored).
pub(crate) fn parse_token(args: &[String]) -> Result<Command, ArgsError> {
    let Some((verb, rest)) = args.split_first() else {
        return Err(usage("token: missing verb (mint|status)"));
    };
    match verb.as_str() {
        "mint" => {
            let mut bin = None;
            let mut receipt = None;
            let mut force = false;
            let mut rest = rest;
            while let Some((arg, tail)) = rest.split_first() {
                match arg.as_str() {
                    "--bin" => {
                        let (value, next) = take_value(tail, "--bin", "token mint")?;
                        reject_repeat(&bin, "--bin", "token mint")?;
                        bin = Some(PathBuf::from(value));
                        rest = next;
                    }
                    "--receipt" => {
                        let (value, next) = take_value(tail, "--receipt", "token mint")?;
                        reject_repeat(&receipt, "--receipt", "token mint")?;
                        receipt = Some(PathBuf::from(value));
                        rest = next;
                    }
                    "--force" => {
                        force = true;
                        rest = tail;
                    }
                    other => return Err(usage(format!("token mint: unexpected '{other}'"))),
                }
            }
            Ok(Command::TokenMint {
                bin,
                receipt,
                force,
            })
        }
        "status" => {
            let mut bin = None;
            let mut rest = rest;
            while let Some((arg, tail)) = rest.split_first() {
                match arg.as_str() {
                    "--bin" => {
                        let (value, next) = take_value(tail, "--bin", "token status")?;
                        reject_repeat(&bin, "--bin", "token status")?;
                        bin = Some(PathBuf::from(value));
                        rest = next;
                    }
                    other => return Err(usage(format!("token status: unexpected '{other}'"))),
                }
            }
            Ok(Command::TokenStatus { bin })
        }
        other => Err(usage(format!(
            "token: unknown verb '{other}' (mint|status)"
        ))),
    }
}

/// Shared `--run-root`/`--store-root`/`--boot-id` overrides (v0.5.0
/// above): each flag at most once; the boot id validates here (an
/// explicit malformed id is usage, exit 2 — env-provided ids
/// validate at the leg, which owns env truth).
#[derive(Debug, Default)]
struct BootRoots {
    run_root: Option<PathBuf>,
    store_root: Option<PathBuf>,
    boot_id: Option<String>,
}

/// Parses one root-override flag; `Ok(true)` consumed it.
fn parse_boot_root<'a>(
    roots: &mut BootRoots,
    arg: &str,
    tail: &'a [String],
    what: &str,
) -> Result<(bool, &'a [String]), ArgsError> {
    match arg {
        "--run-root" => {
            let (value, next) = take_value(tail, "--run-root", what)?;
            reject_repeat(&roots.run_root, "--run-root", what)?;
            roots.run_root = Some(PathBuf::from(value));
            Ok((true, next))
        }
        "--store-root" => {
            let (value, next) = take_value(tail, "--store-root", what)?;
            reject_repeat(&roots.store_root, "--store-root", what)?;
            roots.store_root = Some(PathBuf::from(value));
            Ok((true, next))
        }
        "--boot-id" => {
            let (value, next) = take_value(tail, "--boot-id", what)?;
            reject_repeat(&roots.boot_id, "--boot-id", what)?;
            if let Err(detail) = crate::boot::validate_boot_id(value) {
                return Err(usage(format!("{what}: invalid --boot-id ({detail})")));
            }
            roots.boot_id = Some(value.to_owned());
            Ok((true, next))
        }
        _ => Ok((false, tail)),
    }
}

const NATIVE_BOOT_EXE: &str = "/usr/lib/kryprobe/bin/kryprobe";
const NATIVE_BOOT_PREFIX: &str = "/usr/lib/kryprobe";

/// Infer only installed layouts with a fixed, trusted executable path. A
/// detached CLI is a generator, not necessarily the intended boot binary.
fn default_boot_unit_prefix(
    exe: Option<&Path>,
    native_slot: impl FnOnce() -> std::io::Result<bool>,
) -> Result<&'static str, ArgsError> {
    if exe == Some(Path::new(NATIVE_BOOT_EXE)) {
        return Ok(NATIVE_BOOT_PREFIX);
    }
    if exe == Some(Path::new("/usr/local/bin/kryprobe")) || matches!(native_slot(), Ok(false)) {
        return Ok(crate::boot::BOOT_DEFAULT_PREFIX);
    }
    Err(usage(
        "boot units: cannot infer which installation to use; specify --prefix",
    ))
}

/// Parses `boot capture|finalize|persist|units …` (v0.5.0).
/// Unknown legs and flags refuse (exit 2); single-value flags occur
/// at most once.
pub(crate) fn parse_boot(args: &[String]) -> Result<Command, ArgsError> {
    let Some((verb, rest)) = args.split_first() else {
        return Err(usage("boot: missing leg (capture|finalize|persist|units)"));
    };
    match verb.as_str() {
        "capture" => {
            let what = "boot capture";
            let mut roots = BootRoots::default();
            let mut duration = None;
            let mut token = None;
            let mut rest = rest;
            while let Some((arg, tail)) = rest.split_first() {
                if let (true, next) = parse_boot_root(&mut roots, arg, tail, what)? {
                    rest = next;
                    continue;
                }
                match arg.as_str() {
                    "--duration" => {
                        let (value, next) = take_value(tail, "--duration", what)?;
                        reject_repeat(&duration, "--duration", what)?;
                        duration = Some(parse_duration(value, what)?);
                        rest = next;
                    }
                    "--token" => {
                        let (value, next) = take_value(tail, "--token", what)?;
                        reject_repeat(&token, "--token", what)?;
                        token = Some(PathBuf::from(value));
                        rest = next;
                    }
                    other => return Err(usage(format!("{what}: unexpected '{other}'"))),
                }
            }
            Ok(Command::Boot {
                action: BootAction::Capture {
                    duration,
                    token,
                    run_root: roots.run_root,
                    store_root: roots.store_root,
                    boot_id: roots.boot_id,
                },
            })
        }
        "finalize" | "persist" => {
            let what = format!("boot {verb}");
            let mut roots = BootRoots::default();
            let mut rest = rest;
            while let Some((arg, tail)) = rest.split_first() {
                if let (true, next) = parse_boot_root(&mut roots, arg, tail, &what)? {
                    rest = next;
                    continue;
                }
                return Err(usage(format!("{what}: unexpected '{arg}'")));
            }
            let action = if verb == "finalize" {
                BootAction::Finalize {
                    run_root: roots.run_root,
                    store_root: roots.store_root,
                    boot_id: roots.boot_id,
                }
            } else {
                BootAction::Persist {
                    run_root: roots.run_root,
                    store_root: roots.store_root,
                    boot_id: roots.boot_id,
                }
            };
            Ok(Command::Boot { action })
        }
        "units" => {
            let what = "boot units";
            let mut prefix = None;
            let mut out_dir = None;
            let mut rest = rest;
            while let Some((arg, tail)) = rest.split_first() {
                match arg.as_str() {
                    "--prefix" => {
                        let (value, next) = take_value(tail, "--prefix", what)?;
                        if prefix.is_some() {
                            return Err(usage(format!("{what}: --prefix may occur only once")));
                        }
                        if !value.starts_with('/') {
                            return Err(usage(format!("{what}: --prefix must be absolute")));
                        }
                        // A newline would inject a unit directive, and no
                        // quoting survives it — control bytes refuse here
                        // (spaces stay legal: the generator quotes them).
                        if value.chars().any(|c| c.is_control()) {
                            return Err(usage(format!(
                                "{what}: --prefix must not contain control characters"
                            )));
                        }
                        // An apostrophe quotes correctly but never RUNS:
                        // PID 1 rejects apostrophe executable paths at
                        // load ("bad unit file setting" — proven on a
                        // live manager against a quoted unit), so no
                        // quoting survives it either: refuse loudly
                        // here instead of generating a unit that cannot
                        // load. (`%` needs no refusal — `%%` escapes it
                        // into a runnable path.)
                        if value.contains('\'') {
                            return Err(usage(format!(
                                "{what}: --prefix must not contain an apostrophe \
                                 (systemd rejects apostrophe executable paths at load)"
                            )));
                        }
                        // A double quote shares the apostrophe fate
                        // (proven `bad-setting` on a live manager
                        // against a quoted unit), and a backslash
                        // renders verify-fatal even escaped — refuse
                        // both at generation time, like the apostrophe.
                        // (`;` is deliberately NOT refused: systemd
                        // treats a lone semicolon as a separator, and
                        // the renderer passes the executable path as
                        // one word.)
                        if value.contains('"') {
                            return Err(usage(format!(
                                "{what}: --prefix must not contain a double quote \
                                 (systemd rejects double-quote executable paths at load)"
                            )));
                        }
                        if value.contains('\\') {
                            return Err(usage(format!(
                                "{what}: --prefix must not contain a backslash \
                                 (systemd rejects backslash executable paths)"
                            )));
                        }
                        let trimmed = value.trim_end_matches('/');
                        prefix = Some(if trimmed.is_empty() { "/" } else { trimmed }.to_owned());
                        rest = next;
                    }
                    "--out-dir" => {
                        let (value, next) = take_value(tail, "--out-dir", what)?;
                        reject_repeat(&out_dir, "--out-dir", what)?;
                        let dir = PathBuf::from(value);
                        match std::fs::metadata(&dir) {
                            Ok(meta) if meta.is_dir() => {}
                            _ => {
                                return Err(usage(format!(
                                    "{what}: --out-dir {} is not a directory",
                                    dir.display()
                                )));
                            }
                        }
                        out_dir = Some(dir);
                        rest = next;
                    }
                    other => return Err(usage(format!("{what}: unexpected '{other}'"))),
                }
            }
            let prefix = match prefix {
                Some(prefix) => prefix,
                None => default_boot_unit_prefix(std::env::current_exe().ok().as_deref(), || {
                    match std::fs::symlink_metadata(NATIVE_BOOT_EXE) {
                        Ok(_) => Ok(true),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                        Err(err) => Err(err),
                    }
                })?
                .to_owned(),
            };
            Ok(Command::Boot {
                action: BootAction::Units { prefix, out_dir },
            })
        }
        other => Err(usage(format!(
            "boot: unknown leg '{other}' (capture|finalize|persist|units)"
        ))),
    }
}

#[cfg(test)]
mod native_boot_prefix_tests {
    use super::*;

    #[test]
    fn installed_image_selects_its_own_prefix_without_consulting_other_files() {
        let forbidden =
            || -> std::io::Result<bool> { panic!("exact installed image must be sufficient") };
        assert_eq!(
            default_boot_unit_prefix(Some(Path::new("/usr/lib/kryprobe/bin/kryprobe")), forbidden)
                .unwrap(),
            "/usr/lib/kryprobe"
        );
        assert_eq!(
            default_boot_unit_prefix(Some(Path::new("/usr/local/bin/kryprobe")), forbidden)
                .unwrap(),
            "/usr/local"
        );
    }

    #[test]
    fn ambiguous_images_require_explicit_prefix_without_inferring_from_a_suffix() {
        for exe in [
            None,
            Some(Path::new("/tmp/usr/lib/kryprobe/bin/kryprobe")),
            Some(Path::new("/usr/bin/kryprobe")),
        ] {
            assert!(default_boot_unit_prefix(exe, || Ok(true)).is_err());
            assert!(
                default_boot_unit_prefix(exe, || Err(std::io::ErrorKind::PermissionDenied.into()))
                    .is_err()
            );
            assert_eq!(
                default_boot_unit_prefix(exe, || Ok(false)).unwrap(),
                "/usr/local"
            );
        }
    }
}
