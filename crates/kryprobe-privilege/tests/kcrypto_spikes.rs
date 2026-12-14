// SPDX-License-Identifier: GPL-3.0-or-later
//! v0.5.0 Phase 1 round-3 spike cross-checks (Task F): P5 XFRM +
//! P6 async verdicts against live BTF, plus the el10 survey-fixture
//! consistency pin. All unprivileged (sysfs BTF reads only).
//!
//! Live-BTF legs run ONLY on the two surveyed builds (exact release
//! match) and skip loudly elsewhere: a verdict's machine-checked
//! evidence covers exactly the kernels the spike surveyed, and an
//! unsurveyed kernel must not fail the gate on layout drift it was
//! never pinned against. The el10 fixture leg runs everywhere (it
//! reads committed text, not the running kernel). Machine-checked
//! absence is vmlinux-scoped on both legs (live vmlinux BTF here,
//! dumped vmlinux BTF + guest kallsyms in the fixture); module
//! routes are recorded in the verdicts, not machine-pinned.

use kryprobe_privilege::btf_resolve::{BtfError, resolve_func_presence, resolve_struct_members};
use kryprobe_privilege::spike_verdicts::SPIKE_COVERAGE;

/// Exact releases the spike surveyed (host + el10 target BTF dump).
const SPIKE_PINNED_BUILDS: &[&str] = &["7.3.8-300.fc45.x86_64", "6.12.0-264.16.1.el10_3.x86_64"];

/// Pinned-build gate: `Some(release)` when the running kernel is one
/// of [`SPIKE_PINNED_BUILDS`], `None` (after a loud SKIP) otherwise.
/// Fail-closed on unreadable release or BTF: only a NON-pinned
/// release skips (nothing to prove there).
fn pinned_release() -> Option<String> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("spike pin cannot read kernel release");
    let release = release.trim().to_owned();
    if !SPIKE_PINNED_BUILDS.contains(&release.as_str()) {
        println!("SKIP: spike pins cover {SPIKE_PINNED_BUILDS:?}, host runs {release}");
        return None;
    }
    assert!(
        std::fs::metadata("/sys/kernel/btf/vmlinux").is_ok(),
        "spike pin on {release}: /sys/kernel/btf/vmlinux unreadable — cannot prove clean"
    );
    Some(release)
}

/// Every `absent_funcs` name is absent from pinned live vmlinux BTF
/// (vmlinux only — module BTF is never consulted, so this leg is
/// load-independent). A present FUNC means the kernel out-of-lined a
/// surveyed operation and the verdict must be revisited — fail loud,
/// never drift silent. Module-local same-name symbols do not trip
/// this: they are recorded per verdict in `module_routes`.
#[test]
fn spike_absent_funcs_absent_on_pinned_btf() {
    let Some(release) = pinned_release() else {
        return;
    };
    let names: Vec<&str> = SPIKE_COVERAGE
        .iter()
        .flat_map(|route| route.absent_funcs.iter().copied())
        .collect();
    assert!(!names.is_empty(), "spike table names absent FUNCs");
    let presence = resolve_func_presence(&names).expect("presence resolve reads BTF");
    for name in &names {
        assert_eq!(
            presence.get(*name),
            Some(&false),
            "spike verdict stale on {release}: `{name}` is present in live BTF"
        );
    }
}

/// Every `present_boundaries` name is present on pinned live BTF.
/// These are the analyzed-and-rejected boundaries: absence means the
/// evidence (not just the verdict) went stale and the survey must be
/// re-run before any hook work cites it.
#[test]
fn spike_present_boundaries_present_on_pinned_btf() {
    let Some(release) = pinned_release() else {
        return;
    };
    let names: Vec<&str> = SPIKE_COVERAGE
        .iter()
        .flat_map(|route| route.present_boundaries.iter().copied())
        .collect();
    assert!(!names.is_empty(), "spike table names present boundaries");
    let presence = resolve_func_presence(&names).expect("presence resolve reads BTF");
    for name in &names {
        assert_eq!(
            presence.get(*name),
            Some(&true),
            "spike evidence stale on {release}: `{name}` left live BTF — re-survey"
        );
    }
}

/// Every member claim holds on pinned live BTF: present members exist
/// (names leg), absent members do not (association leg — e.g. no xfrm
/// linkage on crypto request structs, no `sp` on `sk_buff`).
#[test]
fn spike_member_claims_hold_on_pinned_btf() {
    let Some(release) = pinned_release() else {
        return;
    };
    let mut checked = 0;
    for route in SPIKE_COVERAGE {
        for claim in route.member_claims {
            checked += 1;
            // Claimed structs must EXIST (absence proofs live in
            // `absent_structs`, checked by the next test): an
            // unreadable struct here is stale evidence, not a pass.
            let members = resolve_struct_members(claim.struct_name).unwrap_or_else(|err| {
                panic!(
                    "spike member claim unreadable on {release}: `{}`: {err}",
                    claim.struct_name
                )
            });
            let found = members.iter().any(|m| m == claim.member);
            assert_eq!(
                found, claim.present,
                "spike member claim stale on {release}: `{}`.`{}` present={found} in live BTF, verdict says {}",
                claim.struct_name, claim.member, claim.present,
            );
        }
    }
    assert!(checked > 0, "spike table carries member claims");
}

/// Every `absent_structs` name is wholly absent from pinned live BTF
/// (`MissingType` — e.g. no BTF `esp_data` to validate the opaque
/// `xfrm_state.data` hop against). Any other outcome (present, or an
/// unreadable image) fails: presence reopens the verdict, unreadable
/// BTF cannot prove absence.
#[test]
fn spike_absent_structs_missing_on_pinned_btf() {
    let Some(release) = pinned_release() else {
        return;
    };
    let mut checked = 0;
    for route in SPIKE_COVERAGE {
        for struct_name in route.absent_structs {
            checked += 1;
            match resolve_struct_members(struct_name) {
                Err(BtfError::MissingType { .. }) => {}
                Err(err) => {
                    panic!("spike absence proof unreadable on {release}: `{struct_name}`: {err}")
                }
                Ok(_) => panic!(
                    "spike verdict stale on {release}: struct `{struct_name}` exists in live BTF"
                ),
            }
        }
    }
    assert!(checked > 0, "spike table carries absent structs");
}

/// Every exact member set matches pinned live BTF exactly
/// (order-sensitive): the strong no-linkage proof — nothing beyond
/// the listed members exists to hide a chase in.
#[test]
fn spike_exact_member_sets_match_on_pinned_btf() {
    let Some(release) = pinned_release() else {
        return;
    };
    let mut checked = 0;
    for route in SPIKE_COVERAGE {
        for (struct_name, expected) in route.exact_member_sets {
            checked += 1;
            let members = resolve_struct_members(struct_name).unwrap_or_else(|err| {
                panic!("spike exact set unreadable on {release}: `{struct_name}`: {err}")
            });
            let expected: Vec<String> = expected.iter().map(ToString::to_string).collect();
            assert_eq!(
                members, expected,
                "spike exact set stale on {release}: `{struct_name}` drifted in live BTF",
            );
        }
    }
    assert!(checked > 0, "spike table carries exact member sets");
}

/// The el10 survey fixture pins the target-kernel half of every
/// verdict: each `func absent|present` line must match the verdict
/// tables, each member claim must match a fixture member line, and
/// each fixture `pin` line must appear verbatim in some verdict's
/// detail prose (numbers cannot drift from the dump). Runs everywhere
/// (committed text, no live kernel needed).
#[test]
fn spike_el10_fixture_matches_verdicts() {
    let fixture = include_str!("data/spike-survey-el10.txt");
    let mut func_lines = 0;
    let mut member_lines = 0;
    let mut struct_lines = 0;
    let mut exact_lines = 0;
    let mut pin_lines = 0;
    for (lineno, line) in fixture.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.as_slice() {
            ["func", "absent", name] => {
                func_lines += 1;
                assert!(
                    SPIKE_COVERAGE
                        .iter()
                        .any(|route| route.absent_funcs.contains(name)),
                    "fixture line {}: `{name}` marked absent but no verdict claims it",
                    lineno + 1,
                );
            }
            ["func", "present", name] => {
                func_lines += 1;
                assert!(
                    SPIKE_COVERAGE
                        .iter()
                        .any(|route| route.present_boundaries.contains(name)),
                    "fixture line {}: `{name}` marked present but no verdict claims it",
                    lineno + 1,
                );
            }
            ["member", struct_name, member, state] => {
                member_lines += 1;
                let present = match *state {
                    "present" => true,
                    "absent" => false,
                    _ => panic!("fixture line {}: bad member state `{state}`", lineno + 1),
                };
                assert!(
                    SPIKE_COVERAGE
                        .iter()
                        .any(|route| route
                            .member_claims
                            .iter()
                            .any(|claim| claim.struct_name == *struct_name
                                && claim.member == *member
                                && claim.present == present)),
                    "fixture line {}: member claim `{struct_name}.{member}={state}` matches no verdict",
                    lineno + 1,
                );
            }
            ["struct", "present", name] => {
                struct_lines += 1;
                assert!(
                    SPIKE_COVERAGE.iter().any(|route| route
                        .member_claims
                        .iter()
                        .any(|claim| claim.struct_name == *name)
                        || route
                            .exact_member_sets
                            .iter()
                            .any(|(struct_name, _)| struct_name == name)),
                    "fixture line {}: struct `{name}` marked present but no verdict claims it",
                    lineno + 1,
                );
            }
            ["struct", "absent", name] => {
                struct_lines += 1;
                assert!(
                    SPIKE_COVERAGE
                        .iter()
                        .any(|route| route.absent_structs.contains(name)),
                    "fixture line {}: struct `{name}` marked absent but no verdict claims it",
                    lineno + 1,
                );
            }
            ["members-exact", struct_name, members @ ..] => {
                exact_lines += 1;
                assert!(
                    SPIKE_COVERAGE
                        .iter()
                        .any(|route| route
                            .exact_member_sets
                            .iter()
                            .any(|(name, expected)| name == struct_name
                                && expected.len() == members.len()
                                && expected.iter().zip(members.iter()).all(|(a, b)| a == b))),
                    "fixture line {}: exact set for `{struct_name}` matches no verdict",
                    lineno + 1,
                );
            }
            ["pin", rest @ ..] => {
                pin_lines += 1;
                let pin = rest.join(" ");
                assert!(
                    SPIKE_COVERAGE
                        .iter()
                        .any(|route| route.reason.detail().contains(&pin)),
                    "fixture line {}: pin `{pin}` appears in no verdict detail",
                    lineno + 1,
                );
            }
            _ => panic!("fixture line {}: unparseable `{line}`", lineno + 1),
        }
    }
    assert!(func_lines > 0, "fixture pins FUNC facts");
    assert!(member_lines > 0, "fixture pins member facts");
    assert!(struct_lines > 0, "fixture pins struct facts");
    assert!(exact_lines > 0, "fixture pins exact member sets");
    assert!(pin_lines > 0, "fixture pins number facts");
    // Reverse direction: every verdict claim appears in the fixture
    // (a verdict citing el10 evidence the fixture never recorded is
    // ungrounded).
    for route in SPIKE_COVERAGE {
        for name in route.absent_funcs {
            assert!(
                fixture.contains(&format!("func absent {name}\n"))
                    || fixture.contains(&format!("func absent {name} ")),
                "verdict `{}` cites absent `{name}` with no el10 fixture line",
                route.op,
            );
        }
        for name in route.present_boundaries {
            assert!(
                fixture.contains(&format!("func present {name}\n"))
                    || fixture.contains(&format!("func present {name} ")),
                "verdict `{}` cites present `{name}` with no el10 fixture line",
                route.op,
            );
        }
        for name in route.absent_structs {
            assert!(
                fixture.contains(&format!("struct absent {name}\n")),
                "verdict `{}` cites absent struct `{name}` with no el10 fixture line",
                route.op,
            );
        }
        for claim in route.member_claims {
            let state = if claim.present { "present" } else { "absent" };
            assert!(
                fixture.contains(&format!(
                    "member {} {} {state}\n",
                    claim.struct_name, claim.member
                )),
                "verdict `{}` cites member `{}.{}`={} with no el10 fixture line",
                route.op,
                claim.struct_name,
                claim.member,
                state,
            );
        }
        for (struct_name, members) in route.exact_member_sets {
            let line = format!("members-exact {struct_name} {}\n", members.join(" "));
            assert!(
                fixture.contains(&line),
                "verdict `{}` cites exact set `{struct_name}` with no el10 fixture line",
                route.op,
            );
        }
    }
}
