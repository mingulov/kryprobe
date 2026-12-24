// SPDX-License-Identifier: GPL-3.0-or-later
//! Options of `inspect`, `selftest`, `check`, `caps` and `boot`.

use crate::args::{ArgsError, BootAction, Command, FilterArgs, usage};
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
pub(crate) const KERNEL_CRYPTO_SOURCE: &str = "kernel-crypto";

/// The maximum user-requested capture window is 24 hours.
pub(crate) const MAX_DURATION_SECS: u64 = 86_400;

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
                let (value, next) = take_value(tail, "--pid", "inspect")?;
                pid = Some(value.parse().map_err(|_| usage("inspect: invalid --pid"))?);
                rest = next;
            }
            other => return Err(usage(format!("inspect: unexpected '{other}'"))),
        }
    }
    let Some(pid) = pid else {
        return Err(usage("inspect: missing --pid N"));
    };
    Ok(Command::Inspect { pid, json })
}

/// Parses `selftest synthetic|bpf` plus each lane's flags.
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
                        let (value, next) = take_value(tail, "--calls", "selftest bpf")?;
                        calls = value
                            .parse()
                            .map_err(|_| usage("selftest bpf: invalid --calls"))?;
                        if calls == 0 {
                            return Err(usage("selftest bpf: --calls must be >= 1"));
                        }
                        rest = next;
                    }
                    "--out" => {
                        let (value, next) = take_value(tail, "--out", "selftest bpf")?;
                        out = Some(PathBuf::from(value));
                        rest = next;
                    }
                    other => return Err(usage(format!("selftest bpf: unexpected '{other}'"))),
                }
            }
            Ok(Command::SelftestBpf { calls, out })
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
        let (value, next) = take_value(tail, "--out", what)?;
        out = Some(PathBuf::from(value));
        rest = next;
    }
    Ok(out)
}

/// Takes the value after a single-value `--flag`. Refused as usage
/// errors, for every such flag of every command:
/// - no value, or another option where the value belongs: taking it
///   would drop that option and use its name as a path or filter
///   (`./--name` still spells such a file);
/// - the same flag again later: keeping either value silently risks a
///   wrong-process snapshot or a misdirected output. Option names are
///   never values, so a later occurrence is always a repeat.
fn take_value<'a>(
    tail: &'a [String],
    flag: &str,
    what: &str,
) -> Result<(&'a str, &'a [String]), ArgsError> {
    let Some((value, rest)) = tail.split_first() else {
        return Err(usage(format!("{what}: {flag} needs a value")));
    };
    if value.starts_with("--") {
        return Err(usage(format!(
            "{what}: {flag} needs a value, got '{value}'"
        )));
    }
    if rest.iter().any(|arg| arg == flag) {
        return Err(usage(format!("{what}: {flag} may occur only once")));
    }
    Ok((value, rest))
}

/// Only `kernel-crypto` exists in v0.1; anything else is invalid input
/// (exit 2), never a silent default.
fn parse_source(value: &str, what: &str) -> Result<String, ArgsError> {
    if value == KERNEL_CRYPTO_SOURCE {
        Ok(value.to_owned())
    } else {
        Err(usage(format!(
            "{what}: unsupported --source '{value}' (only '{KERNEL_CRYPTO_SOURCE}')"
        )))
    }
}

/// Capture window in seconds; values outside 1..=86400 are usage errors.
fn parse_duration(value: &str, what: &str) -> Result<u64, ArgsError> {
    let seconds = crate::args_report::seconds(value)
        .ok_or_else(|| usage(format!("{what}: invalid --duration '{value}'")))?;
    if !(1..=MAX_DURATION_SECS).contains(&seconds) {
        return Err(usage(format!(
            "{what}: --duration must be 1..={MAX_DURATION_SECS} seconds"
        )));
    }
    Ok(seconds)
}

/// Capture profile by exact name; anything else is invalid input
/// (exit 2), never a silent default.
pub(crate) fn parse_profile(value: &str, what: &str) -> Result<LifecycleProfile, ArgsError> {
    LifecycleProfile::parse(value).ok_or_else(|| {
        usage(format!(
            "{what}: unsupported --kcrypto-profile '{value}' (api-returns|request-lifecycle)"
        ))
    })
}

/// Workload row grouping by exact name; anything else is invalid
/// input (exit 2), never a silent default.
pub(crate) fn parse_group_by(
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
pub(crate) fn check_workload_profile(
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
pub(crate) fn check_workload_filters(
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

/// `check --system --policy F [--duration N] [--source S]`:
/// system-wide policy check. `--policy` is required (v0.1 has no
/// default policy). `--filter-cgroup-id` scopes the check to one
/// exact cgroup view over the typed workload report.
pub(crate) fn parse_check(args: &[String]) -> Result<Command, ArgsError> {
    let mut source = KERNEL_CRYPTO_SOURCE.to_owned();
    let mut duration = None;
    let mut policy = None;
    let mut profile = LifecycleProfile::default();
    let mut filter_cgroup_id = None;
    let mut workload_metadata = None;
    let mut rest = args;
    while let Some((arg, tail)) = rest.split_first() {
        match arg.as_str() {
            // There is nothing else than the whole system.
            "--system" => rest = tail,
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
            other => return Err(usage(format!("check: unexpected '{other}'"))),
        }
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
        profile,
        filter_cgroup_id,
        workload_metadata,
    })
}

/// `caps grant|status|revoke`; `token mint|status` are the old names.
pub(crate) fn parse_caps(command: &str, args: &[String]) -> Result<Command, ArgsError> {
    let verbs = "grant, status or revoke";
    let Some((verb, mut rest)) = args.split_first() else {
        return Err(usage(format!("{command}: what to do? {verbs}")));
    };
    let grants = matches!(verb.as_str(), "grant" | "mint");
    if !grants && !matches!(verb.as_str(), "status" | "revoke") {
        return Err(usage(format!("{command}: unknown '{verb}' ({verbs})")));
    }
    let what = format!("{command} {verb}");
    let mut bin = None;
    let mut receipt = None;
    let mut force = false;
    while let Some((arg, tail)) = rest.split_first() {
        match arg.as_str() {
            "--bin" => {
                let (value, next) = take_value(tail, "--bin", &what)?;
                bin = Some(PathBuf::from(value));
                rest = next;
            }
            "--receipt" if grants => {
                let (value, next) = take_value(tail, "--receipt", &what)?;
                receipt = Some(PathBuf::from(value));
                rest = next;
            }
            "--force" if grants => {
                force = true;
                rest = tail;
            }
            other => return Err(usage(format!("{what}: unexpected '{other}'"))),
        }
    }
    Ok(match verb.as_str() {
        "status" => Command::CapsStatus { bin },
        "revoke" => Command::CapsRevoke { bin },
        _ => Command::CapsGrant {
            bin,
            receipt,
            force,
        },
    })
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
            roots.run_root = Some(PathBuf::from(value));
            Ok((true, next))
        }
        "--store-root" => {
            let (value, next) = take_value(tail, "--store-root", what)?;
            roots.store_root = Some(PathBuf::from(value));
            Ok((true, next))
        }
        "--boot-id" => {
            let (value, next) = take_value(tail, "--boot-id", what)?;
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
            let mut rest = rest;
            while let Some((arg, tail)) = rest.split_first() {
                if let (true, next) = parse_boot_root(&mut roots, arg, tail, what)? {
                    rest = next;
                    continue;
                }
                match arg.as_str() {
                    "--duration" => {
                        let (value, next) = take_value(tail, "--duration", what)?;
                        duration = Some(parse_duration(value, what)?);
                        rest = next;
                    }
                    other => return Err(usage(format!("{what}: unexpected '{other}'"))),
                }
            }
            Ok(Command::Boot {
                action: BootAction::Capture {
                    duration,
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
