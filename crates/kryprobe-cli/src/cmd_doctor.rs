// SPDX-License-Identifier: GPL-3.0-or-later
//! `doctor`: a short answer, or with `--verbose` and `--json` the 23-row probe
//! matrix plus backend rows plus the kcrypto coverage profile +
//! ready/degraded verdict.
//!
//! The 8 K2.3/K5/review/D4 rows extend [`run_probe_matrix`]'s 15 in fixed
//! order (appended after, never reordered) as a library consumer:
//! symbols via [`resolve_hook_coverage`], core via the same coverage,
//! route via the same coverage (post-darken buckets), object via
//! the resolved artifact,
//! attach via a real [`load_kcrypto_configured`] load+attach+RAII drop,
//! lockdown via a file parse, fips via the `fips_enabled` read,
//! `token_delegated` via CapEff. Lockdown,
//! fips, and `token_delegated` are informational and never block the
//! verdict.

use crate::cmd_backends::{backend_rows, human_row};
use kryprobe_privilege::bpfloader::PointStatus;
use kryprobe_privilege::btf_resolve::{
    AttachOutcome, ConfiguredError, ConfiguredPoint, HookCoverage, KCRYPTO_ROUTE_PROGRAMS,
    KCRYPTO_ROUTE_SYMBOLS, KCRYPTO_SYMBOLS, core_symbol_for_program, is_aeadlen_twin,
    load_kcrypto_configured, resolve_hook_coverage, route_symbol_for_program,
};
use kryprobe_privilege::probe::{ProbeOutcome, ProbeRow};
use kryprobe_privilege::probe_kind::{ProbeKind, choose, pausing_is_optional, read_facts};
use kryprobe_privilege::run_probe_matrix;
use std::io::Write;

/// Coverage profile string (brief-exact).
pub const COVERAGE_PROFILE: &str = "kernel-crypto-v1";

fn human_outcome(outcome: &ProbeOutcome) -> String {
    match outcome {
        ProbeOutcome::Pass { detail } => format!("pass: {detail}"),
        ProbeOutcome::Denied { stage, errno } => format!("denied: {stage} (errno {errno})"),
        ProbeOutcome::Skipped { reason } => format!("skipped: {reason}"),
        // 1B-M7: attempted-but-incomplete with no kernel errno — the
        // detail names counts, never a fabricated errno.
        ProbeOutcome::Failed { detail } => format!("failed: {detail}"),
    }
}

fn json_outcome(outcome: &ProbeOutcome) -> serde_json::Value {
    match outcome {
        ProbeOutcome::Pass { detail } => serde_json::json!({"outcome": "pass", "detail": detail}),
        ProbeOutcome::Denied { stage, errno } => {
            serde_json::json!({"outcome": "denied", "stage": stage, "errno": errno})
        }
        ProbeOutcome::Skipped { reason } => {
            serde_json::json!({"outcome": "skipped", "reason": reason})
        }
        ProbeOutcome::Failed { detail } => {
            serde_json::json!({"outcome": "failed", "detail": detail})
        }
    }
}

/// The kcrypto symbols validate post-darken (unprivileged) or the
/// BTF read fails; `Denied` never (resolution needs no privilege).
fn kcrypto_symbols_row() -> ProbeRow {
    // D4.1: validated fractions (post-darken), not presence.
    let outcome = match resolve_hook_coverage() {
        Ok(coverage) => symbols_outcome(coverage.core.ids.len(), coverage.route.ids.len()),
        Err(err) => ProbeOutcome::skipped(format!("bpf_btf_unreadable: {err}")),
    };
    ProbeRow {
        name: "kcrypto_symbols",
        outcome,
    }
}

/// Every core hook must be usable: 6.0 had one of nine, and with that
/// `ready` promised a report that misses nearly all calls. The route
/// hooks do not count: many kernels do not have all of them.
fn symbols_outcome(core: usize, route: usize) -> ProbeOutcome {
    let detail = format!(
        "{core}/{} core + {route}/{} route",
        KCRYPTO_SYMBOLS.len(),
        KCRYPTO_ROUTE_SYMBOLS.len(),
    );
    if core == KCRYPTO_SYMBOLS.len() {
        ProbeOutcome::pass(detail)
    } else if core + route == 0 {
        ProbeOutcome::skipped(String::from("no hook validated on this kernel"))
    } else {
        ProbeOutcome::failed(detail)
    }
}

/// What to do about the first missing part. The parts are listed in the
/// order in which they have to be solved.
fn next_step(missing: &str) -> Option<String> {
    if let Some(obstacle) = crate::obstacles::find() {
        return Some(obstacle);
    }
    let step = match missing {
        "symbols" => {
            "KryProbe cannot observe all of its main functions on this kernel, because they or \
             their type data are missing or unclear; `kryprobe doctor -v` names them"
        }
        "caps" => {
            "a live capture needs privileges: run it as root, or run \
             'sudo kryprobe caps grant' once. Saved files can be read without them"
        }
        "btf" => "this kernel has no readable type information (/sys/kernel/btf/vmlinux)",
        "attach" => "the kernel refused the probes; `kryprobe doctor -v` tells which",
        "object" => "a sensor file is missing or damaged: install KryProbe again",
        _ => return None,
    };
    Some(step.to_owned())
}

/// Attach privilege: tracing links need CAP_BPF (or CAP_SYS_ADMIN).
fn is_privileged(caps: &[String]) -> bool {
    crate::runtime_facts::caps_allow_bpf_bringup(caps)
}

/// Whether this process has the capabilities that `caps grant` gives to the
/// program file. The name of the row is older than its meaning: up to 0.9 it
/// also looked for a BPF token. Never feeds the coverage verdict.
#[must_use]
pub fn token_delegated_outcome(caps: &[String]) -> ProbeOutcome {
    if crate::runtime_facts::caps_allow_bpf_bringup(caps) {
        ProbeOutcome::pass("effective BPF capability")
    } else {
        ProbeOutcome::skipped("no effective BPF capability")
    }
}

/// Core-hook coverage row (D4.2): how many of the
/// [`KCRYPTO_SYMBOLS`] validate on this kernel, with the missing
/// names, any drifted (incompatible) ones, and any layout-darkened
/// families spelled out. Core hooks are attach-if-validated by
/// design (D4.1): a capture runs without a missing one, but the row
/// passes only with all of them, like the symbols row. A BTF I/O/parse/shared-layout failure skips (tier-1
/// MINOR: one root cause carries one severity — the symbols row skips
/// it too).
fn kcrypto_core_row() -> ProbeRow {
    let outcome = match resolve_hook_coverage() {
        Ok(coverage) => {
            let mut detail = format!("{}/{}", coverage.core.ids.len(), KCRYPTO_SYMBOLS.len());
            let mut gaps = Vec::new();
            if !coverage.core.missing.is_empty() {
                gaps.push(format!("missing: {}", coverage.core.missing.join(", ")));
            }
            for drift in &coverage.core.incompatible {
                gaps.push(format!("incompatible: {} ({})", drift.symbol, drift.reason));
            }
            if !coverage.darkened.is_empty() {
                let families: Vec<&str> = coverage
                    .darkened
                    .iter()
                    .map(|d| d.family.display())
                    .collect();
                gaps.push(format!("other data structures: {}", families.join(", ")));
            }
            if gaps.is_empty() {
                detail.push_str(" (all core hooks validated)");
            } else {
                detail.push_str(&format!(" (partial coverage; {})", gaps.join("; ")));
            }
            if coverage.core.ids.is_empty() {
                ProbeOutcome::skipped(format!("no core hook validated: {detail}"))
            } else if coverage.core.ids.len() < KCRYPTO_SYMBOLS.len() {
                ProbeOutcome::failed(detail)
            } else {
                ProbeOutcome::pass(detail)
            }
        }
        Err(err) => ProbeOutcome::skipped(format!("bpf_btf_unreadable: {err}")),
    };
    ProbeRow {
        name: "kcrypto_core",
        outcome,
    }
}

/// Route-hook coverage row: how many of the [`KCRYPTO_ROUTE_SYMBOLS`]
/// validated AND survived layout darken on this kernel, with the
/// missing names and any drifted (incompatible) ones spelled out.
/// Post-darken buckets (tier-1 MINOR — same [`resolve_hook_coverage`]
/// as the symbols/core/attach rows, so denominators agree when a
/// family darkens). Informational (`pass`) while ≥1 route hook
/// validates; at 0/8 the row is `skipped`, mirroring the core row.
/// Partial coverage says so in the detail (`partial coverage; …`,
/// tier-1 MINOR). Route hooks are attach-if-present by design, a
/// missing one is ordinary per-kernel variation, and an
/// incompatible one is skipped loudly (named with its reason)
/// rather than attached. A BTF I/O/parse or shared-layout failure
/// skips (tier-1 MINOR: one root cause carries one severity — the
/// symbols row skips it too).
fn kcrypto_route_row() -> ProbeRow {
    let outcome = match resolve_hook_coverage() {
        Ok(coverage) => {
            let mut detail = format!(
                "{}/{}",
                coverage.route.ids.len(),
                KCRYPTO_ROUTE_SYMBOLS.len()
            );
            let mut gaps = Vec::new();
            if !coverage.route.missing.is_empty() {
                gaps.push(format!("missing: {}", coverage.route.missing.join(", ")));
            }
            for drift in &coverage.route.incompatible {
                gaps.push(format!("incompatible: {} ({})", drift.symbol, drift.reason));
            }
            if !coverage.darkened.is_empty() {
                let families: Vec<&str> = coverage
                    .darkened
                    .iter()
                    .map(|d| d.family.display())
                    .collect();
                gaps.push(format!("other data structures: {}", families.join(", ")));
            }
            if gaps.is_empty() {
                detail.push_str(" (all route hooks resolvable)");
            } else {
                detail.push_str(&format!(" (partial coverage; {})", gaps.join("; ")));
            }
            if coverage.route.ids.is_empty() {
                ProbeOutcome::skipped(format!("no route hook validated: {detail}"))
            } else {
                ProbeOutcome::pass(detail)
            }
        }
        Err(err) => ProbeOutcome::skipped(format!("bpf_btf_unreadable: {err}")),
    };
    ProbeRow {
        name: "kcrypto_route",
        outcome,
    }
}

/// Resolved kcrypto object row (4B-H6.3): the effective artifact
/// path is inspectable, so a poisoned env/CWD shows up in `doctor`
/// output. Informational, never blocks the verdict.
fn kcrypto_object_row() -> ProbeRow {
    let outcome = match kryprobe_privilege::resolve_kcrypto_object() {
        Ok((origin, _)) => ProbeOutcome::pass(origin.to_string()),
        Err(err) => ProbeOutcome::skipped(err.to_string()),
    };
    ProbeRow {
        name: "kcrypto_object",
        outcome,
    }
}

/// First readable candidate via the consolidated privilege locator
/// (single read — bytes return with the path, never a re-open);
/// `Err` is the exact skip reason it reports.
fn kcrypto_object_bytes() -> Result<Vec<u8>, String> {
    let (_path, bytes) =
        kryprobe_privilege::resolve_kcrypto_object().map_err(|err| err.to_string())?;
    Ok(bytes)
}

/// Spine object candidates (G6 M1): the exe-bundled deploy tier,
/// then the dev-layout sibling (`target/kryprobe-bpf/` next to
/// `target/debug/`). Pure over the exe dir for tests.
fn spine_object_candidates(exe_dir: &std::path::Path) -> [std::path::PathBuf; 2] {
    [
        exe_dir.join("kryprobe-bpf/spine.bpf.o"),
        exe_dir.join("../kryprobe-bpf/spine.bpf.o"),
    ]
}

/// Best-effort spine object identity (G6 M1): first readable
/// candidate plus its sha256. `None` is environmental (thin spine
/// loads no spine object; dev shells may not have built one).
fn spine_object_identity() -> Option<(kryprobe_privilege::ObjectOrigin, String)> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf))?;
    for candidate in spine_object_candidates(&exe_dir) {
        if let Ok(bytes) = std::fs::read(&candidate) {
            let digest = kryprobe_privilege::sha256_hex(&bytes);
            return Some((kryprobe_privilege::ObjectOrigin::File(candidate), digest));
        }
    }
    None
}

/// Artifact versions: binary, both kcrypto profiles, optional spine,
/// and pin enforcement. Pure over inputs for tests.
fn versions_value(
    binary: &str,
    kcrypto: Option<(kryprobe_privilege::ObjectOrigin, String)>,
    lifecycle: Option<(kryprobe_privilege::ObjectOrigin, String)>,
    spine: Option<(kryprobe_privilege::ObjectOrigin, String)>,
    pins_enforced: bool,
    profile_pins_enforced: bool,
) -> serde_json::Value {
    let object = |identity: Option<(kryprobe_privilege::ObjectOrigin, String)>| match identity {
        Some((origin, sha256)) => crate::object_origin::receipt(&origin, &sha256),
        None => serde_json::Value::Null,
    };
    serde_json::json!({
        "binary": binary,
        "kcrypto": object(kcrypto),
        "kcrypto_lifecycle": object(lifecycle),
        "spine": object(spine),
        "pins_enforced": pins_enforced,
        "profile_pins_enforced": profile_pins_enforced,
    })
}

/// Runs `doctor --versions` (G6 M1); always exit 0 (absent objects
/// are data, not failure).
fn run_versions(json: bool, stdout: &mut dyn Write) -> i32 {
    let binary = env!("CARGO_PKG_VERSION");
    let identity = |(origin, bytes): (_, Vec<u8>)| (origin, kryprobe_privilege::sha256_hex(&bytes));
    let kcrypto = kryprobe_privilege::resolve_kcrypto_object()
        .ok()
        .map(identity);
    let lifecycle = kryprobe_privilege::resolve_lifecycle_object()
        .ok()
        .map(identity);
    let spine = spine_object_identity();
    let pins = kryprobe_privilege::pins_enforced();
    let profile_pins = kryprobe_privilege::profile_pins_enforced();
    if json {
        let _ = writeln!(
            stdout,
            "{}",
            versions_value(binary, kcrypto, lifecycle, spine, pins, profile_pins)
        );
        return 0;
    }
    let word = |identity: &Option<(kryprobe_privilege::ObjectOrigin, String)>| match identity {
        Some((path, digest)) => format!("{path} (sha256 {digest})"),
        None => "absent".to_owned(),
    };
    let _ = writeln!(stdout, "binary: {binary}");
    let _ = writeln!(stdout, "kcrypto: {}", word(&kcrypto));
    let _ = writeln!(stdout, "kcrypto_lifecycle: {}", word(&lifecycle));
    let _ = writeln!(stdout, "spine: {}", word(&spine));
    let _ = writeln!(stdout, "pins_enforced: {pins}");
    let _ = writeln!(stdout, "profile_pins_enforced: {profile_pins}");
    0
}

/// One configured point as `name=load-word` (shared with the
/// live attach audit — same vocabulary in both places).
pub(crate) fn point_word(point: &ConfiguredPoint) -> String {
    let load = match &point.load {
        PointStatus::Loaded { .. } => match &point.attach {
            Some(AttachOutcome::Attached) => "loaded+attached".to_owned(),
            Some(AttachOutcome::Failed { detail }) => format!("loaded+attach-failed:{detail}"),
            None => "loaded+unattached".to_owned(),
        },
        PointStatus::Missing { .. } => "missing".to_owned(),
        PointStatus::Unsupported { detail, .. } => format!("unsupported:{detail}"),
    };
    format!("{}={load}", point.name)
}

/// Per-point detail rides the denied stage (`Denied` carries no detail
/// field); the stage always starts with `attach` per the brief.
/// Words map drift through the coverage when provided (tier-1
/// MINOR — same mapping as the live attach audit): a
/// drifted/darkened hook reads `program=incompatible:reason`,
/// never `missing`. `None` keeps the bare `point_word`
/// vocabulary (symbol-named zero-validated points, tests).
fn attach_stage(points: &[ConfiguredPoint], coverage: Option<&HookCoverage>) -> String {
    let words = points
        .iter()
        .map(|point| match coverage {
            Some(coverage) => crate::live::audit_point_word(point, coverage),
            None => point_word(point),
        })
        .collect::<Vec<_>>()
        .join(", ");
    // Numerator counts core attach over the validated core hooks
    // when coverage is present (tier-1 MINOR: same denominator as
    // the pass path, so one drifted hook reads 8/8 on both), else
    // points-counted over the core points parsed (never a hardcoded
    // 9 — darkened families parse but never load); route points are
    // listed by word. Tier-1 MINOR: the zero-validated refusal names
    // SYMBOLS (no program loaded to name), so route membership
    // excludes route symbols too — otherwise 0 attached reads 0/20,
    // not 0/9; with coverage present it reads 0/0 (none validated,
    // none attached).
    let is_core = |point: &&ConfiguredPoint| {
        !KCRYPTO_ROUTE_PROGRAMS.contains(&point.name.as_str())
            && !KCRYPTO_ROUTE_SYMBOLS.contains(&point.name.as_str())
            // v0.5.0 P3: the AEAD lengths twins are auxiliary
            // recorders sharing their main legs' hooks — the
            // headline counts hooks, never recorders (a twin failure
            // still surfaces by program name in the words list).
            && !is_aeadlen_twin(&point.name)
    };
    let core_attached = points
        .iter()
        .filter(|point| is_core(point) && matches!(point.attach, Some(AttachOutcome::Attached)))
        .count();
    let core_total = match &coverage {
        Some(coverage) => coverage.core.ids.len(),
        None => points.iter().filter(is_core).count(),
    };
    format!("attach {core_attached}/{core_total}: {words}")
}

/// Pass detail for a clean attach: `c/C attached` plus the route
/// hook fraction, with every skipped core AND route hook's reason
/// spelled out (attach-if-validated: skipped hooks never fail the
/// row). Denominators are validated counts when the coverage
/// re-read succeeds, else points-counted (parsed programs).
fn attach_pass_detail(points: &[ConfiguredPoint], coverage: Option<&HookCoverage>) -> String {
    // Point names are BPF program names, so classification keys off
    // the program tables; only the skip display maps back to
    // kernel symbols.
    let is_route = |point: &&ConfiguredPoint| KCRYPTO_ROUTE_PROGRAMS.contains(&point.name.as_str());
    let attached = |point: &&ConfiguredPoint| matches!(point.attach, Some(AttachOutcome::Attached));
    let missing_load = |point: &&ConfiguredPoint| matches!(point.load, PointStatus::Missing { .. });
    // v0.5.0 P3: twins excluded (auxiliary recorders — the headline
    // counts hooks; see the words-path twin note above).
    let is_counted_core =
        |point: &&ConfiguredPoint| !is_route(point) && !is_aeadlen_twin(&point.name);
    let core_attached = points
        .iter()
        .filter(|point| is_counted_core(point) && attached(point))
        .count();
    let route_attached = points
        .iter()
        .filter(|point| is_route(point) && attached(point))
        .count();
    // Denominators: validated counts when known (the loader
    // attempted exactly these), else points-counted.
    let (core_total, route_total) = match &coverage {
        Some(coverage) => (coverage.core.ids.len(), coverage.route.ids.len()),
        None => (
            points.iter().filter(|point| !is_route(point)).count(),
            points
                .iter()
                .filter(|point| is_route(point) && !missing_load(point))
                .count(),
        ),
    };
    // Tier-1 MINOR: each skipped point maps to its kernel symbol
    // plus table membership — unknown programs render by program
    // name, never vanish, and never mislabel as "validated".
    let skipped_core: Vec<(String, bool)> = points
        .iter()
        .filter(|point| !is_route(point) && missing_load(point))
        .map(|point| {
            // v0.5.0 P3: a missing twin renders by program name
            // (mapping it to its shared symbol would duplicate the
            // main leg's skip entry).
            if is_aeadlen_twin(&point.name) {
                return (point.name.clone(), false);
            }
            match core_symbol_for_program(&point.name) {
                Some(symbol) => (symbol.to_owned(), true),
                None => (point.name.clone(), false),
            }
        })
        .collect();
    let skipped: Vec<(String, bool)> = points
        .iter()
        .filter(|point| is_route(point) && missing_load(point))
        .map(|point| match route_symbol_for_program(&point.name) {
            Some(symbol) => (symbol.to_owned(), true),
            None => (point.name.clone(), false),
        })
        .collect();
    let mut detail =
        format!("{core_attached}/{core_total} attached (+route {route_attached}/{route_total})");
    // T1E-m2: a point refused at load (`Unsupported`) or failed at
    // attach is not `Missing`, but it still did not attach —
    // render it with its status, or the row claims nothing is
    // missing while a hook failed.
    let unattached: Vec<String> = points
        .iter()
        .filter(|point| !missing_load(point) && !attached(point))
        .map(point_word)
        .collect();
    if skipped_core.is_empty() && skipped.is_empty() && unattached.is_empty() {
        detail.push_str("; no hook missing");
        return detail;
    }
    // R2-m1: skip reasons render from the resolutions (the same
    // buckets the loader built its entries from) — an incompatible
    // hook says so with its reason, never "no BTF".
    let Some(coverage) = coverage else {
        let mut gaps = unattached;
        let unknown: Vec<String> = skipped_core
            .iter()
            .chain(skipped.iter())
            .map(|(name, known)| {
                if *known {
                    name.clone()
                } else {
                    format!("unknown program skipped: {name}")
                }
            })
            .collect();
        if !unknown.is_empty() {
            gaps.push(format!(
                "skip reasons unavailable (BTF re-read failed): {}",
                unknown.join(", ")
            ));
        }
        detail.push_str(&format!("; {}", gaps.join("; ")));
        return detail;
    };
    let mut gaps = Vec::new();
    let mut no_btf = Vec::new();
    for (symbol, known) in skipped_core {
        if !known {
            // Outside the program tables: named, never "validated".
            gaps.push(format!("unknown program skipped: {symbol}"));
        } else if coverage.core.missing.iter().any(|name| name == &symbol) {
            no_btf.push(symbol);
        } else if let Some(drift) = coverage
            .core
            .incompatible
            .iter()
            .find(|drift| drift.symbol == symbol)
        {
            gaps.push(format!("incompatible: {} ({})", drift.symbol, drift.reason));
        } else {
            // Live-impossible (BTF is boot-pinned: the loader's
            // buckets equal this re-read's), but loud, never a lie.
            gaps.push(format!("skipped despite validating: {symbol}"));
        }
    }
    for (symbol, known) in skipped {
        if !known {
            // Outside the program tables: named, never "validated".
            gaps.push(format!("unknown program skipped: {symbol}"));
        } else if coverage.route.missing.iter().any(|name| name == &symbol) {
            no_btf.push(symbol);
        } else if let Some(drift) = coverage
            .route
            .incompatible
            .iter()
            .find(|drift| drift.symbol == symbol)
        {
            gaps.push(format!("incompatible: {symbol} ({})", drift.reason));
        } else {
            // Live-impossible (BTF is boot-pinned: the loader's
            // buckets equal this re-read's), but loud, never a lie.
            gaps.push(format!("skipped despite validating: {symbol}"));
        }
    }
    if !no_btf.is_empty() {
        gaps.push(format!("not in this kernel: {}", no_btf.join(", ")));
    }
    gaps.extend(unattached);
    detail.push_str(&format!("; {}", gaps.join("; ")));
    detail
}

fn attach_denied(err: &ConfiguredError) -> ProbeOutcome {
    match err {
        // 1B-M7: zero attached points is counted, not a syscall
        // failure — `Failed` carries counts, no invented errno.
        // Tier-1 MAJOR: drift maps through fail-soft coverage here
        // too — the all-links-failed refusal carries
        // program-named points (the loader skips unattempted
        // programs as `Missing`), and a drifted one must read
        // `incompatible:reason`, not `missing`. Symbol-named
        // zero-validated points fall back to `point_word`
        // (their drift already reads `Unsupported{detail}`).
        ConfiguredError::NoPointAttached { points } => {
            let coverage = resolve_hook_coverage().ok();
            ProbeOutcome::failed(attach_stage(points, coverage.as_ref()))
        }
        other => ProbeOutcome::denied(
            format!("attach: {other}"),
            // Errno plumbing lives behind the boundary (1B-M7).
            other.bringup_errno(),
        ),
    }
}

/// Attach probe outcome plus the verdict inputs it determines.
struct AttachProbe {
    row: ProbeRow,
    object_ok: bool,
    proven: bool,
    /// The kind of probe that was attached.
    kind: Option<ProbeKind>,
    /// Number of functions with a probe.
    attached: usize,
}

/// Real load + attach + RAII drop when privileged; skips otherwise.
/// Privilege is checked FIRST so unprivileged renders the caps skip
/// deterministically (never the object skip) with or without a built
/// object; the object check runs only when attach is possible.
fn kcrypto_attach_probe(caps: &[String]) -> AttachProbe {
    if !is_privileged(caps) {
        let have = if caps.is_empty() {
            String::from("none")
        } else {
            caps.join(",")
        };
        return AttachProbe {
            row: ProbeRow {
                name: "kcrypto_attach",
                outcome: ProbeOutcome::skipped(format!("needs CAP_BPF (have: {have})")),
            },
            object_ok: false,
            proven: false,
            kind: None,
            attached: 0,
        };
    }
    let bytes = match kcrypto_object_bytes() {
        Ok(bytes) => bytes,
        Err(reason) => {
            return AttachProbe {
                row: ProbeRow {
                    name: "kcrypto_attach",
                    outcome: ProbeOutcome::skipped(reason),
                },
                object_ok: false,
                proven: false,
                kind: None,
                attached: 0,
            };
        }
    };
    let mut kind = None;
    let mut attached = 0;
    let outcome = match load_kcrypto_configured(&bytes) {
        Ok(sensor) => {
            kind = Some(sensor.loaded.kind);
            let points = sensor.points.iter();
            attached = points
                .filter(|point| matches!(point.attach, Some(AttachOutcome::Attached)))
                .filter(|point| !is_aeadlen_twin(&point.name))
                .count();
            // D4.2: pass iff every point attached or was never
            // attempted (`Missing` load — unvalidated here, named
            // in the detail); a load refusal or attach failure is
            // `Failed` with counts — never a fabricated errno.
            let clean = sensor.points.iter().all(|point| {
                matches!(point.attach, Some(AttachOutcome::Attached))
                    || matches!(point.load, PointStatus::Missing { .. })
            });
            // Bring-up just resolved this same image, so the
            // re-read succeeds; `None` still renders honestly.
            let coverage = resolve_hook_coverage().ok();
            let outcome = if clean {
                ProbeOutcome::pass(attach_pass_detail(&sensor.points, coverage.as_ref()))
            } else {
                // 1B-M7: partial attach is counted — `Failed`, never a
                // fabricated errno. Drift maps through the same
                // coverage as the pass detail (tier-1 MINOR).
                ProbeOutcome::failed(attach_stage(&sensor.points, coverage.as_ref()))
            };
            drop(sensor);
            outcome
        }
        Err(err) => attach_denied(&err),
    };
    // Attached probes that never run prove nothing.
    let outcome = match crate::obstacles::of_kernel() {
        Some(obstacle) if matches!(outcome, ProbeOutcome::Pass { .. }) => {
            ProbeOutcome::failed(obstacle.to_owned())
        }
        _ => outcome,
    };
    let proven = matches!(outcome, ProbeOutcome::Pass { .. });
    AttachProbe {
        row: ProbeRow {
            name: "kcrypto_attach",
            outcome,
        },
        object_ok: true,
        proven,
        kind,
        attached,
    }
}

/// Which kind of probe captures use here, and why. Informational only.
fn probe_kind_row(attached: Option<ProbeKind>) -> ProbeRow {
    let outcome = match (read_facts(), attached) {
        (Ok(facts), attached) => {
            let (wanted, reason) = choose(&facts);
            match attached {
                Some(kind) if kind != wanted => ProbeOutcome::pass(format!(
                    "{}: {reason}. Calls that are missed because of it are counted{}",
                    kind.name(),
                    if pausing_is_optional() {
                        "; the boot option preempt=voluntary avoids them"
                    } else {
                        ""
                    },
                )),
                _ => ProbeOutcome::pass(format!("{}: {reason}", wanted.name())),
            }
        }
        (Err(err), Some(kind)) => ProbeOutcome::pass(format!("{} ({err})", kind.name())),
        (Err(err), None) => ProbeOutcome::skipped(format!("facts unreadable: {err}")),
    };
    ProbeRow {
        name: "probe_kind",
        outcome,
    }
}

/// First bracketed mode in the lockdown file (`[none] integrity ...`).
pub(crate) fn parse_lockdown_mode(text: &str) -> Option<&str> {
    let start = text.find('[')? + 1;
    let end = text[start..].find(']')?;
    Some(text[start..start + end].trim())
}

/// Lockdown mode, informational only (never blocks the verdict).
fn lockdown_row() -> ProbeRow {
    let outcome = match std::fs::read_to_string("/sys/kernel/security/lockdown") {
        Err(err) => ProbeOutcome::skipped(format!("lockdown file unreadable: {err}")),
        Ok(text) => match parse_lockdown_mode(&text) {
            Some(mode) => ProbeOutcome::pass(mode.to_owned()),
            None => ProbeOutcome::skipped(format!("lockdown mode unparseable: {}", text.trim())),
        },
    };
    ProbeRow {
        name: "lockdown",
        outcome,
    }
}

/// Kernel FIPS mode (D4.6, MUST 6): enabled, disabled, or unreadable
/// — informational only (never blocks the verdict), independently of
/// lockdown and policy. A readable mode passes with the mode as its
/// detail; an unreadable file skips (never a guessed mode).
fn fips_row() -> ProbeRow {
    use crate::runtime_facts::{FipsState, kernel_fips_state};
    let outcome = match kernel_fips_state() {
        FipsState::Enabled => ProbeOutcome::pass("enabled".to_owned()),
        FipsState::Disabled => ProbeOutcome::pass("disabled".to_owned()),
        FipsState::Unsupported => ProbeOutcome::skipped("this kernel has no FIPS mode".to_owned()),
        FipsState::Unreadable => {
            ProbeOutcome::skipped("fips_enabled file unreadable or unparseable".to_owned())
        }
    };
    ProbeRow {
        name: "fips",
        outcome,
    }
}

/// Ready rule (D11): all core symbols validated ∧ btf ∧ (CAP_BPF ∨ CAP_SYS_ADMIN) ∧
/// (priv → attach proven). Lockdown never blocks. Missing pieces in
/// brief order: symbols, caps, btf, attach, object.
fn coverage_verdict(
    symbols_ok: bool,
    btf_ok: bool,
    privileged: bool,
    object_ok: bool,
    attach_proven: bool,
) -> (&'static str, Vec<&'static str>) {
    let mut missing = Vec::new();
    if !symbols_ok {
        missing.push("symbols");
    }
    if !privileged {
        missing.push("caps");
    }
    if !btf_ok {
        missing.push("btf");
    }
    if privileged && object_ok && !attach_proven {
        missing.push("attach");
    }
    if privileged && !object_ok {
        missing.push("object");
    }
    let status = if missing.is_empty() {
        "ready"
    } else {
        "degraded"
    };
    (status, missing)
}

/// What the short form shows.
struct Brief<'a> {
    kernel: &'a str,
    root: bool,
    privileged: bool,
    attach: &'a AttachProbe,
    /// Functions that can be observed on this kernel, and the names of those
    /// that cannot.
    functions: Result<(usize, Vec<String>), String>,
    fips: &'a str,
    lockdown: &'a str,
    missing: &'a [&'static str],
}

/// The answer to "does it work here?" in a few lines.
fn brief(facts: &Brief) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut line = |name: &str, text: &str| {
        let _ = writeln!(out, "{name:<12}{text}");
    };
    line("KryProbe", env!("CARGO_PKG_VERSION"));
    line("kernel", facts.kernel);
    line(
        "privileges",
        match (facts.privileged, facts.root) {
            (true, true) => "root",
            (true, false) => {
                "capabilities, so without origins; `run`, `library-counts` and --require-ready need root"
            }
            (false, _) => "none",
        },
    );
    match &facts.functions {
        Ok((usable, hidden)) => {
            let kind = facts.attach.kind.map_or("", ProbeKind::name);
            line(
                "probes",
                &match (&facts.attach.row.outcome, facts.attach.attached) {
                    (ProbeOutcome::Skipped { .. }, _) => {
                        format!("not tried; {usable} functions can be observed")
                    }
                    (_, attached) => format!("{attached} of {usable} attached {kind}")
                        .trim_end()
                        .to_owned(),
                },
            );
            line(
                "not visible",
                &if hidden.is_empty() {
                    "nothing".to_owned()
                } else {
                    format!("{} (not in this kernel, or changed)", hidden.join(", "))
                },
            );
        }
        Err(err) => line("probes", &format!("no type information: {err}")),
    }
    line(
        "security",
        &format!("FIPS mode {}, lockdown {}", facts.fips, facts.lockdown),
    );
    if facts.missing.is_empty() {
        out.push_str("\nready: `kryprobe report` works here\n");
        return out;
    }
    let _ = writeln!(out, "\nnot ready: {}", facts.missing.join(", "));
    if let Some(step) = facts.missing.first().and_then(|first| next_step(first)) {
        let _ = writeln!(out, "next: {step}");
    }
    out.push_str("`kryprobe doctor -v` shows every check\n");
    out
}

/// Functions that can be observed here, and the names of the others.
fn functions() -> Result<(usize, Vec<String>), String> {
    let coverage = resolve_hook_coverage().map_err(|err| err.to_string())?;
    let changed = (coverage.core.incompatible.iter().map(|drift| &drift.symbol)).chain(
        coverage
            .route
            .incompatible
            .iter()
            .map(|drift| &drift.symbol),
    );
    let absent = coverage.core.missing.iter().chain(&coverage.route.missing);
    let mut hidden: Vec<String> = absent.chain(changed).map(ToString::to_string).collect();
    let families = coverage.darkened.iter();
    hidden.extend(families.map(|family| format!("all of {}", family.family.display())));
    Ok((coverage.core.ids.len() + coverage.route.ids.len(), hidden))
}

/// Runs `doctor`: exit 0 when ready and 3 when the verdict is degraded.
pub fn run(json: bool, versions: bool, verbose: bool, stdout: &mut dyn Write) -> i32 {
    if versions {
        return run_versions(json, stdout);
    }
    let caps = crate::runtime_facts::effective_cap_names();
    let privileged = is_privileged(&caps);
    if !json && !verbose {
        return run_brief(&caps, privileged, stdout);
    }
    let mut matrix = run_probe_matrix();
    let symbols_row = kcrypto_symbols_row();
    let symbols_ok = matches!(symbols_row.outcome, ProbeOutcome::Pass { .. });
    let attach = kcrypto_attach_probe(&caps);
    let lockdown = lockdown_row();
    let btf_ok = matrix
        .rows
        .iter()
        .find(|row| row.name == "btf_present")
        .is_some_and(|row| matches!(row.outcome, ProbeOutcome::Pass { .. }));
    matrix.rows.push(symbols_row);
    matrix.rows.push(kcrypto_core_row());
    matrix.rows.push(kcrypto_route_row());
    matrix.rows.push(kcrypto_object_row());
    matrix.rows.push(attach.row);
    matrix.rows.push(probe_kind_row(attach.kind));
    matrix.rows.push(lockdown);
    matrix.rows.push(fips_row());
    matrix.rows.push(ProbeRow {
        name: "token_delegated",
        outcome: token_delegated_outcome(&caps),
    });
    let (status, missing) = coverage_verdict(
        symbols_ok,
        btf_ok,
        privileged,
        attach.object_ok,
        attach.proven,
    );
    if json {
        let probes: Vec<serde_json::Value> = matrix
            .rows
            .iter()
            .map(|row| {
                let mut value = json_outcome(&row.outcome);
                value["name"] = serde_json::Value::String(row.name.to_owned());
                value
            })
            .collect();
        let backends: Vec<serde_json::Value> = backend_rows()
            .iter()
            .map(|row| serde_json::json!({"id": row.id, "state": row.state, "note": row.note}))
            .collect();
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::json!({
                "probes": probes,
                "backends": backends,
                "coverage_profile": COVERAGE_PROFILE,
                "verdict": {"status": status, "missing": missing},
            })
        );
        return if status == "ready" { 0 } else { 3 };
    }
    for row in &matrix.rows {
        let _ = writeln!(
            stdout,
            "probe {}: {}",
            row.name,
            human_outcome(&row.outcome)
        );
    }
    for row in &backend_rows() {
        let _ = writeln!(stdout, "backend {}", human_row(row));
    }
    let _ = writeln!(stdout, "coverage-profile: {COVERAGE_PROFILE}");
    if status == "ready" {
        let _ = writeln!(stdout, "verdict: ready");
    } else {
        let _ = writeln!(stdout, "verdict: degraded: {}", missing.join(","));
        if let Some(step) = missing.first().and_then(|first| next_step(first)) {
            let _ = writeln!(stdout, "next: {step}");
        }
    }
    if status == "ready" { 0 } else { 3 }
}

fn run_brief(caps: &[String], privileged: bool, stdout: &mut dyn Write) -> i32 {
    // Notes of the loader repeat in detail what the table says.
    kryprobe_privilege::host::be_brief();
    let attach = kcrypto_attach_probe(caps);
    let functions = functions();
    let symbols_ok = matches!(kcrypto_symbols_row().outcome, ProbeOutcome::Pass { .. });
    let (_, missing) = coverage_verdict(
        symbols_ok,
        functions.is_ok(),
        privileged,
        attach.object_ok,
        attach.proven,
    );
    let lockdown = std::fs::read_to_string("/sys/kernel/security/lockdown");
    let text = brief(&Brief {
        kernel: &crate::runtime_facts::os_release(),
        root: kryprobe_privilege::host::euid_is_root(),
        privileged,
        attach: &attach,
        functions,
        fips: crate::runtime_facts::kernel_fips_state().as_str(),
        lockdown: (lockdown.as_deref().ok())
            .and_then(parse_lockdown_mode)
            .unwrap_or("unknown"),
        missing: &missing,
    });
    let _ = stdout.write_all(text.as_bytes());
    if missing.is_empty() { 0 } else { 3 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kryprobe_privilege::btf_resolve::RouteDrift;
    use std::path::PathBuf;

    #[test]
    fn degraded_doctor_exit_matches_the_rendered_verdict() {
        let mut stdout = Vec::new();
        let code = run(true, false, false, &mut stdout);
        let json: serde_json::Value = serde_json::from_slice(&stdout).expect("doctor json");
        let status = json["verdict"]["status"].as_str().expect("verdict status");
        let expected = match status {
            "ready" => 0,
            "degraded" => 3,
            other => panic!("unknown doctor verdict {other}"),
        };
        assert_eq!(code, expected, "doctor's exit must reflect {status}");
    }

    #[test]
    fn the_short_form_answers_first_what_is_wrong() {
        let attach = |outcome, attached| AttachProbe {
            row: ProbeRow {
                name: "kcrypto_attach",
                outcome,
            },
            object_ok: true,
            proven: attached > 0,
            kind: (attached > 0).then_some(ProbeKind::Session),
            attached,
        };
        let done = attach(ProbeOutcome::pass("9/9"), 20);
        let mut facts = Brief {
            kernel: "7.4.0-generic",
            root: true,
            privileged: true,
            attach: &done,
            functions: Ok((20, vec!["crypto_ahash_final".to_owned()])),
            fips: "disabled",
            lockdown: "none",
            missing: &[],
        };
        let text = brief(&facts);
        assert!(
            text.contains("probes      20 of 20 attached kprobe.session\n"),
            "{text}"
        );
        assert!(
            text.contains("not visible crypto_ahash_final (not in"),
            "{text}"
        );
        assert!(
            text.ends_with("ready: `kryprobe report` works here\n"),
            "{text}"
        );
        assert!(text.lines().all(|line| line.len() <= 100), "{text}");

        let skipped = attach(ProbeOutcome::skipped("needs CAP_BPF"), 0);
        (facts.privileged, facts.root, facts.attach) = (false, false, &skipped);
        facts.missing = &["caps"];
        let text = brief(&facts);
        assert!(text.contains("privileges  none\n"), "{text}");
        assert!(
            text.contains("not tried; 20 functions can be observed"),
            "{text}"
        );
        assert!(text.contains("\nnot ready: caps\nnext: "), "{text}");
    }

    #[test]
    fn failed_outcome_renders_without_errno() {
        // 1B-M7: `Failed` carries counts/detail, never an errno — both
        // renderers spell it without inventing one.
        let failed = ProbeOutcome::failed("attach 7/9: aead_decrypt=loaded+unattached");
        assert_eq!(
            human_outcome(&failed),
            "failed: attach 7/9: aead_decrypt=loaded+unattached"
        );
        assert_eq!(
            json_outcome(&failed),
            serde_json::json!({
                "outcome": "failed",
                "detail": "attach 7/9: aead_decrypt=loaded+unattached",
            })
        );
    }

    fn attached_point(program: &str) -> ConfiguredPoint {
        ConfiguredPoint {
            name: program.to_owned(),
            load: PointStatus::Loaded {
                name: program.to_owned(),
            },
            attach: Some(AttachOutcome::Attached),
        }
    }

    fn unsupported_point(program: &str) -> ConfiguredPoint {
        ConfiguredPoint {
            name: program.to_owned(),
            load: PointStatus::Unsupported {
                name: program.to_owned(),
                detail: "verifier refuse".to_owned(),
            },
            attach: None,
        }
    }

    fn missing_point(program: &str) -> ConfiguredPoint {
        ConfiguredPoint {
            name: program.to_owned(),
            load: PointStatus::Missing {
                name: program.to_owned(),
            },
            attach: None,
        }
    }

    /// El9-shaped bring-up: 9 core programs attached, 4 route programs
    /// attached, 4 route programs missing (no BTF for their symbols:
    /// `ahash_init` and `ahash_update` are inline on 5.14 and the
    /// akcipher sync wrappers are absent there).
    fn el9_points() -> Vec<ConfiguredPoint> {
        let mut points = vec![
            "kcrypto_alloc",
            "kcrypto_destroy",
            "kcrypto_skenc",
            "kcrypto_skdec",
            "kcrypto_aeadenc",
            "kcrypto_aeaddec",
            "kcrypto_ahash",
            "kcrypto_shash",
            "kcrypto_finup",
        ]
        .into_iter()
        .map(attached_point)
        .collect::<Vec<_>>();
        for program in [
            "kcrypto_ahashfinal",
            "kcrypto_ahashfinup",
            "kcrypto_shashupdate",
            "kcrypto_shashfinal",
        ] {
            points.push(attached_point(program));
        }
        points.push(missing_point("kcrypto_ahashinit"));
        points.push(missing_point("kcrypto_ahashupdate"));
        points.push(missing_point("kcrypto_akcipherenc"));
        points.push(missing_point("kcrypto_akcipherdec"));
        points
    }

    #[test]
    fn attach_detail_classifies_by_program_name() {
        // Point names are BPF program names: classification must key
        // off the program tables (the symbol tables match nothing
        // here), and the skip display maps back to symbols with
        // reasons from the resolutions (R2-m1).
        use kryprobe_privilege::btf_resolve::{CoreDrift, CoreResolution, RouteResolution};
        use std::collections::HashMap;
        let points = el9_points();
        // El9-shaped coverage: 9/9 core validated, 4/8 route
        // validated + 4 missing (D4.2: denominators are validated
        // counts, not hardcoded 9).
        let core_ids: HashMap<String, u32> = KCRYPTO_SYMBOLS
            .iter()
            .enumerate()
            .map(|(i, name)| ((*name).to_owned(), i as u32))
            .collect();
        let route_ids: HashMap<String, u32> = [
            "crypto_ahash_final",
            "crypto_ahash_finup",
            "crypto_shash_update",
            "crypto_shash_final",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, name)| (name.to_owned(), i as u32))
        .collect();
        let coverage = HookCoverage {
            core: CoreResolution {
                ids: core_ids.clone(),
                missing: Vec::new(),
                incompatible: Vec::new(),
            },
            route: RouteResolution {
                ids: route_ids,
                missing: vec![
                    "crypto_ahash_init".to_owned(),
                    "crypto_ahash_update".to_owned(),
                    "crypto_akcipher_sync_encrypt".to_owned(),
                    "crypto_akcipher_sync_decrypt".to_owned(),
                ],
                incompatible: Vec::new(),
            },
            darkened: Vec::new(),
        };
        assert_eq!(
            attach_pass_detail(&points, Some(&coverage)),
            "9/9 attached (+route 4/4); not in this kernel: crypto_ahash_init, crypto_ahash_update, \
             crypto_akcipher_sync_encrypt, crypto_akcipher_sync_decrypt"
        );
        // An incompatible hook never renders as "no BTF".
        let mut drifted = coverage.clone();
        drifted
            .route
            .missing
            .retain(|name| name != "crypto_ahash_init");
        drifted.route.incompatible.push(RouteDrift {
            symbol: "crypto_ahash_init".to_owned(),
            reason: "prototype takes 3 arguments, want exactly 1".to_owned(),
        });
        assert_eq!(
            attach_pass_detail(&points, Some(&drifted)),
            "9/9 attached (+route 4/4); incompatible: crypto_ahash_init \
             (prototype takes 3 arguments, want exactly 1); not in this kernel: crypto_ahash_update, \
             crypto_akcipher_sync_encrypt, crypto_akcipher_sync_decrypt"
        );
        // An unreadable re-read still names the skipped hooks honestly.
        assert_eq!(
            attach_pass_detail(&points, None),
            "9/9 attached (+route 4/4); skip reasons unavailable \
             (BTF re-read failed): crypto_ahash_init, crypto_ahash_update, \
             crypto_akcipher_sync_encrypt, crypto_akcipher_sync_decrypt"
        );
        // T1E-m2: a route point refused at load is not `Missing`,
        // but the row must not claim nothing is missing.
        let mut refused = el9_points();
        let pos = refused
            .iter()
            .position(|point| point.name == "kcrypto_ahashinit")
            .expect("el9 fixture carries kcrypto_ahashinit");
        refused[pos] = unsupported_point("kcrypto_ahashinit");
        // The refused point loaded, so its hook validated (5/8).
        let mut refused_coverage = coverage.clone();
        refused_coverage
            .route
            .missing
            .retain(|name| name != "crypto_ahash_init");
        refused_coverage
            .route
            .ids
            .insert("crypto_ahash_init".to_owned(), 4);
        assert_eq!(
            attach_pass_detail(&refused, Some(&refused_coverage)),
            "9/9 attached (+route 4/5); not in this kernel: crypto_ahash_update, \
             crypto_akcipher_sync_encrypt, crypto_akcipher_sync_decrypt; \
             kcrypto_ahashinit=unsupported:verifier refuse"
        );
        // D4.2: a missing core point maps back to its symbol with
        // the core reason (drifted here, never "no BTF").
        let mut core_drift = el9_points();
        let pos = core_drift
            .iter()
            .position(|point| point.name == "kcrypto_aeaddec")
            .expect("el9 fixture carries kcrypto_aeaddec");
        core_drift[pos] = missing_point("kcrypto_aeaddec");
        let mut core_coverage = coverage.clone();
        core_coverage.core.ids.remove("crypto_aead_decrypt");
        core_coverage.core.incompatible.push(CoreDrift {
            symbol: "crypto_aead_decrypt".to_owned(),
            reason: "shadows the aead decrypt shape".to_owned(),
        });
        assert_eq!(
            attach_pass_detail(&core_drift, Some(&core_coverage)),
            "8/8 attached (+route 4/4); incompatible: crypto_aead_decrypt \
             (shadows the aead decrypt shape); not in this kernel: crypto_ahash_init, \
             crypto_ahash_update, crypto_akcipher_sync_encrypt, \
             crypto_akcipher_sync_decrypt"
        );
        let stage = attach_stage(&points, None);
        assert!(
            stage.starts_with("attach 9/9: "),
            "failure-path counter stays points-counted, got: {stage}"
        );
        assert!(
            stage.contains("kcrypto_ahashinit=missing"),
            "route words still listed, got: {stage}"
        );
    }

    #[test]
    fn attach_pass_detail_names_unknown_skipped_programs() {
        // Tier-1 MINOR: a `Missing` point outside the program tables
        // renders by program name — never vanishes into "no hook
        // missing".
        let points = vec![missing_point("kcrypto_mystery")];
        let detail = attach_pass_detail(&points, Some(&HookCoverage::default()));
        assert!(
            detail.contains("unknown program skipped: kcrypto_mystery"),
            "unknown program named as unknown, got: {detail}"
        );
        assert!(
            !detail.contains("no hook missing"),
            "no false all-clear, got: {detail}"
        );
        assert!(
            !detail.contains("despite validating"),
            "unknown program never mislabels as validated, got: {detail}"
        );
    }

    #[test]
    fn attach_stage_counts_symbols_in_zero_validated_space() {
        // Tier-1 MINOR: the zero-validated refusal names SYMBOLS (no
        // program loaded to name) — route symbols must not inflate
        // the core denominator (0 attached reads 0/9, not 0/20).
        let points: Vec<ConfiguredPoint> = KCRYPTO_SYMBOLS
            .iter()
            .chain(KCRYPTO_ROUTE_SYMBOLS.iter())
            .map(|symbol| missing_point(symbol))
            .collect();
        let stage = attach_stage(&points, None);
        assert!(
            stage.starts_with("attach 0/9: "),
            "symbol-space denominator stays core-only, got: {stage}"
        );
    }

    #[test]
    fn attach_stage_maps_drift_through_coverage() {
        // Tier-1 MINOR: with coverage, a skipped point whose symbol
        // drifted reads `program=incompatible:reason` (same mapping
        // as the live attach audit) — never `missing`.
        use kryprobe_privilege::btf_resolve::{CoreDrift, CoreResolution, RouteResolution};
        use std::collections::HashMap;
        let points = vec![missing_point("kcrypto_aeaddec")];
        let coverage = HookCoverage {
            core: CoreResolution {
                ids: HashMap::new(),
                missing: Vec::new(),
                incompatible: vec![CoreDrift {
                    symbol: "crypto_aead_decrypt".to_owned(),
                    reason: "arity drift".to_owned(),
                }],
            },
            route: RouteResolution {
                ids: HashMap::new(),
                missing: Vec::new(),
                incompatible: Vec::new(),
            },
            darkened: Vec::new(),
        };
        let stage = attach_stage(&points, Some(&coverage));
        assert!(
            stage.contains("kcrypto_aeaddec=incompatible:arity drift"),
            "drift mapped, got: {stage}"
        );
        assert!(
            !stage.contains("kcrypto_aeaddec=missing"),
            "no missing mislabel, got: {stage}"
        );
    }

    #[test]
    fn attach_stage_uses_validated_denominator_with_coverage() {
        // Tier-1 MINOR: same denominator as the pass path — one
        // drifted core hook reads 8/8 on a failed bring-up too (not
        // 8/9 over parsed points).
        use kryprobe_privilege::btf_resolve::{CoreDrift, CoreResolution, RouteResolution};
        use std::collections::HashMap;
        let mut points = el9_points();
        let pos = points
            .iter()
            .position(|point| point.name == "kcrypto_aeaddec")
            .expect("el9 fixture carries kcrypto_aeaddec");
        points[pos] = missing_point("kcrypto_aeaddec");
        let core_ids: HashMap<String, u32> = KCRYPTO_SYMBOLS
            .iter()
            .filter(|name| **name != "crypto_aead_decrypt")
            .enumerate()
            .map(|(i, name)| ((*name).to_owned(), i as u32))
            .collect();
        let coverage = HookCoverage {
            core: CoreResolution {
                ids: core_ids,
                missing: Vec::new(),
                incompatible: vec![CoreDrift {
                    symbol: "crypto_aead_decrypt".to_owned(),
                    reason: "arity drift".to_owned(),
                }],
            },
            route: RouteResolution {
                ids: HashMap::new(),
                missing: Vec::new(),
                incompatible: Vec::new(),
            },
            darkened: Vec::new(),
        };
        let stage = attach_stage(&points, Some(&coverage));
        assert!(
            stage.starts_with("attach 8/8: "),
            "validated denominator on the fail path, got: {stage}"
        );
        assert!(
            stage.contains("kcrypto_aeaddec=incompatible:arity drift"),
            "drift mapped, got: {stage}"
        );
    }

    #[test]
    fn spine_candidates_prefer_bundled_then_dev_layout() {
        let exe = PathBuf::from("/prefix/bin");
        assert_eq!(
            spine_object_candidates(&exe),
            [
                PathBuf::from("/prefix/bin/kryprobe-bpf/spine.bpf.o"),
                PathBuf::from("/prefix/bin/../kryprobe-bpf/spine.bpf.o"),
            ]
        );
    }

    #[test]
    fn versions_value_pins_shape() {
        let value = versions_value(
            "0.1.0",
            Some((
                kryprobe_privilege::ObjectOrigin::File("kcrypto.bpf.o".into()),
                "aa".to_owned(),
            )),
            Some((
                kryprobe_privilege::ObjectOrigin::File("kcrypto-lifecycle.bpf.o".into()),
                "bb".to_owned(),
            )),
            None,
            true,
            true,
        );
        assert_eq!(
            value,
            serde_json::json!({
                "binary": "0.1.0",
                "kcrypto": {"path": "kcrypto.bpf.o", "sha256": "aa"},
                "kcrypto_lifecycle": {"path": "kcrypto-lifecycle.bpf.o", "sha256": "bb"},
                "spine": null,
                "pins_enforced": true,
                "profile_pins_enforced": true,
            })
        );
        let embedded = versions_value(
            "0.1.0",
            Some((
                kryprobe_privilege::ObjectOrigin::Embedded("kcrypto.bpf.o"),
                "aa".into(),
            )),
            None,
            None,
            true,
            true,
        );
        assert_eq!(
            embedded["kcrypto"],
            serde_json::json!({"path": null, "source": "embedded", "object": "kcrypto.bpf.o", "sha256": "aa"})
        );
        let absent = versions_value("0.1.0", None, None, None, false, false);
        assert_eq!(absent["kcrypto"], serde_json::Value::Null);
        assert_eq!(absent["kcrypto_lifecycle"], serde_json::Value::Null);
        assert_eq!(absent["pins_enforced"], serde_json::json!(false));
        assert_eq!(absent["profile_pins_enforced"], serde_json::json!(false));
    }

    #[test]
    fn a_kernel_without_every_core_hook_is_not_ready() {
        let all = KCRYPTO_SYMBOLS.len();
        let passes =
            |core, route| matches!(symbols_outcome(core, route), ProbeOutcome::Pass { .. });
        assert!(passes(all, 0), "many kernels lack some route hooks");
        assert!(!passes(all - 1, KCRYPTO_ROUTE_SYMBOLS.len()));
        assert!(!passes(1, 0));
        assert!(!passes(0, 0));
    }

    #[test]
    fn verdict_truth_table_pins_ready_and_missing_set() {
        // (symbols, btf, priv, object, attach) → (status, missing).
        let cases = [
            ((true, true, true, true, true), ("ready", vec![])),
            // Unprivileged on a healthy host: caps only (attach/object
            // are priv-gated, never listed unpriv).
            (
                (true, true, false, false, false),
                ("degraded", vec!["caps"]),
            ),
            ((true, true, false, true, true), ("degraded", vec!["caps"])),
            // Each dimension alone.
            (
                (false, true, true, true, true),
                ("degraded", vec!["symbols"]),
            ),
            ((true, false, true, true, true), ("degraded", vec!["btf"])),
            (
                (true, true, true, true, false),
                ("degraded", vec!["attach"]),
            ),
            (
                (true, true, true, false, false),
                ("degraded", vec!["object"]),
            ),
            // Multi-missing keeps brief order: symbols, caps, btf, attach, object.
            (
                (false, false, false, false, false),
                ("degraded", vec!["symbols", "caps", "btf"]),
            ),
            (
                (false, false, true, false, false),
                ("degraded", vec!["symbols", "btf", "object"]),
            ),
            (
                (false, true, true, true, false),
                ("degraded", vec!["symbols", "attach"]),
            ),
            // Lockdown never blocks: no input for it (compile-time arity).
        ];
        for ((symbols, btf, priv_, object, attach), (status, missing)) in cases {
            assert_eq!(
                coverage_verdict(symbols, btf, priv_, object, attach),
                (status, missing),
                "symbols={symbols} btf={btf} priv={priv_} object={object} attach={attach}"
            );
        }
    }

    #[test]
    fn privilege_needs_bpf_or_admin() {
        let caps = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        assert!(is_privileged(&caps(&["CAP_BPF"])));
        assert!(is_privileged(&caps(&["CAP_SYS_ADMIN"])));
        assert!(is_privileged(&caps(&["CAP_BPF", "CAP_SYS_ADMIN"])));
        assert!(!is_privileged(&caps(&[])));
        assert!(!is_privileged(&caps(&["CAP_NET_RAW", "CAP_CHOWN"])));
    }

    #[test]
    fn locator_tier_order_env_exe_dev() {
        use kryprobe_privilege::kcrypto_backend::kcrypto_object_candidates;
        let dev = PathBuf::from("target/kryprobe-bpf/kcrypto.bpf.o");
        let exe = PathBuf::from("/exe/dir");
        let bundled = PathBuf::from("/exe/dir/kryprobe-bpf/kcrypto.bpf.o");
        // Unset env: exe-bundled first, dev last.
        assert_eq!(
            kcrypto_object_candidates(None, Some(exe.as_path()), false),
            [bundled.clone(), dev.clone()]
        );
        // Missing dir: dir-joined candidate first, then exe, then dev.
        // (Absent child of a guard dir — never created, RAII-cleaned.)
        let locator_scratch =
            kryprobe_testkit::TempDir::named("doctor-locator").expect("scratch dir");
        let dir = locator_scratch.path().join("absent");
        assert_eq!(
            kcrypto_object_candidates(
                Some(dir.to_str().expect("utf-8 tmp")),
                Some(exe.as_path()),
                false
            ),
            [dir.join("kcrypto.bpf.o"), bundled.clone(), dev.clone()]
        );
        // A real file is tried as-is (not dir-joined).
        let file = locator_scratch.path().join("file.o");
        std::fs::write(&file, b"object").expect("write tmp file");
        assert_eq!(
            kcrypto_object_candidates(
                Some(file.to_str().expect("utf-8 tmp")),
                Some(exe.as_path()),
                false
            ),
            [file.clone(), bundled.clone(), dev.clone()]
        );
        // Unknown exe dir: tier 2 skipped, never fabricated.
        assert_eq!(kcrypto_object_candidates(None, None, false), [dev]);
    }

    #[test]
    fn lockdown_parse_pins_bracketed_mode() {
        assert_eq!(
            parse_lockdown_mode("[none] integrity confidentiality"),
            Some("none")
        );
        assert_eq!(
            parse_lockdown_mode("[integrity] none confidentiality"),
            Some("integrity")
        );
        assert_eq!(parse_lockdown_mode("none"), None);
        assert_eq!(parse_lockdown_mode(""), None);
        assert_eq!(parse_lockdown_mode("[unclosed"), None);
    }

    #[test]
    fn unpriv_attach_probe_skips_on_caps_with_exact_csv() {
        // Pure over caps: no privilege, no object read.
        let probe = kcrypto_attach_probe(&["CAP_CHOWN".to_owned(), "CAP_NET_RAW".to_owned()]);
        assert_eq!(probe.row.name, "kcrypto_attach");
        assert!(!probe.object_ok);
        assert!(!probe.proven);
        match &probe.row.outcome {
            ProbeOutcome::Skipped { reason } => {
                assert_eq!(reason, "needs CAP_BPF (have: CAP_CHOWN,CAP_NET_RAW)");
            }
            other => panic!("expected caps skip, got {}", human_outcome(other)),
        }
        let empty = kcrypto_attach_probe(&[]);
        match &empty.row.outcome {
            ProbeOutcome::Skipped { reason } => {
                assert_eq!(reason, "needs CAP_BPF (have: none)");
            }
            other => panic!("expected empty-caps skip, got {}", human_outcome(other)),
        }
    }

    #[test]
    fn the_capability_row_passes_with_the_capability_only() {
        let row = |caps: &[&str]| {
            let caps: Vec<String> = caps.iter().map(|cap| (*cap).to_owned()).collect();
            token_delegated_outcome(&caps)
        };
        assert!(matches!(row(&["CAP_BPF"]), ProbeOutcome::Pass { .. }));
        assert!(matches!(row(&[]), ProbeOutcome::Skipped { .. }));
    }
}
