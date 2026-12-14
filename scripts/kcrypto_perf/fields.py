#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""v0.5.0 perf field configs (Task H1): isolated + combined five-pair receipts.

The frozen five-pair protocol (docs/bench-thresholds.md, the T14
campaign) measures the observer with all resolved capture on. The
v0.5.0 release decision needs PER-FIELD receipts: each isolated new
field configuration and the final combined configuration must meet
the frozen budgets, and a field that fails its isolated or combined
frozen budget stays out of v0.5.0 (the harness must make that verdict
unambiguous).

This module is the harness half of that decision:

* the canonical field-config table (CONFIGS): what each config turns
  ON (and, equally, what it forces OFF) per capture profile;
* the isolation prover (isolation_verdict): per (config, profile),
  whether the config genuinely isolates (no other new field's capture
  active), with a typed reason — never a silent assumption;
* the loader contract (mask_for, evidence_line): the KCFG/LCFG gate
  masks the loader enforces from KRYPROBE_PERF_FIELDS, and the
  input-free stderr evidence line the loader prints at bring-up;
* the judge half (check_conformance): a staged cell's observed legs
  carry that evidence line on their capture stderr; the conformance
  check binds each leg back to its set's field_config and stamps the
  isolation verdict onto the receipt.

Rust twin: crates/kryprobe-privilege/src/perf_fields.rs (the loader
reads the same table). tests/kcrypto_perf/fields-twin.json pins the
shared contract; both sides' tests fail on drift.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

# The single knob the campaign driver exports per observed leg. Unset
# (or empty) means legacy behavior: every resolved gate stays on.
ENV_VAR = "KRYPROBE_PERF_FIELDS"

# H1 field configs (manifest set ids use the unhyphenated spelling:
# p1only/p2only/p3only/p4only/combined) plus the H3 P6 timestamp
# focus (cell definition only — the spike_timestamps prototype is
# uncalled, so its legs run as NOT_MEASURABLE envelopes feeding the
# Phase-1-exit SHIP/LIMITATION decision, never as budget verdicts).
CONFIGS = ("p1-only", "p2-only", "p3-only", "p4-only", "combined",
           "p6-timestamp-focus")

PROFILES = ("api-returns", "request-lifecycle")

# Per-field aggregate-path (api-returns) capture inventory: the KCFG
# gates and BPF programs that exist ONLY for that field. P1
# (transform flags) and P4 (setkey presence) have NO api-returns-path
# capture in this tree (their capture lives on the request-lifecycle
# profile: LTfm/LCFG tfm_flags_present + KSETKEY/KTOK + the tracker
# joins) — their aggregate inventory is structurally empty, which the
# isolation prover treats as honestly-absent, never as silently-off.
FIELD_AGG_CAPTURE = {
    "p1": {"gates": (), "programs": ()},
    "p2": {"gates": ("setkey_ok",),
           "programs": ("kcrypto_setkey_sk", "kcrypto_setkey_aead")},
    "p3": {"gates": ("aead_len_ok",),
           "programs": ("kcrypto_aeadenc", "kcrypto_aeaddec")},
    "p4": {"gates": (), "programs": ()},
}

# Lifecycle-path (request-lifecycle) capture inventory. Only P1 is
# loader-gateable here (LCFG tfm_flags_present); the P2 setkey edges,
# P3 request scalars, and P4 KSETKEY/KTOK writes have no per-field
# gate in this tree (adding one is a BPF change, out of scope here),
# so lifecycle legs cannot exclude them — the prover says so loudly.
FIELD_LIFECYCLE_CAPTURE = {
    "p1": {"gates": ("tfm_flags_present",), "gateable": True},
    "p2": {"gates": (), "gateable": False},
    "p3": {"gates": (), "gateable": False},
    "p4": {"gates": (), "gateable": False},
}

# Gate mask per (config, profile): "resolved" keeps the loader's
# resolved value (field capture ON where the layout proved), "off"
# forces the gate word to 0 (capture OFF, offsets retained as
# evidence of what was masked). Aggregate legs never consult LCFG
# words and lifecycle legs never consult KCFG words; both profiles'
# masks are still total so the evidence line is uniform.
_MASKS = {
    ("p1-only", "api-returns"): {
        "aead_len_ok": "off", "setkey_ok": "off",
        "tfm_flags_present": "off"},
    ("p2-only", "api-returns"): {
        "aead_len_ok": "off", "setkey_ok": "resolved",
        "tfm_flags_present": "off"},
    ("p3-only", "api-returns"): {
        "aead_len_ok": "resolved", "setkey_ok": "off",
        "tfm_flags_present": "off"},
    ("p4-only", "api-returns"): {
        "aead_len_ok": "off", "setkey_ok": "off",
        "tfm_flags_present": "off"},
    ("combined", "api-returns"): {
        "aead_len_ok": "resolved", "setkey_ok": "resolved",
        "tfm_flags_present": "resolved"},
    ("p1-only", "request-lifecycle"): {
        "aead_len_ok": "off", "setkey_ok": "off",
        "tfm_flags_present": "resolved"},
    ("p2-only", "request-lifecycle"): {
        "aead_len_ok": "off", "setkey_ok": "off",
        "tfm_flags_present": "off"},
    ("p3-only", "request-lifecycle"): {
        "aead_len_ok": "off", "setkey_ok": "off",
        "tfm_flags_present": "off"},
    ("p4-only", "request-lifecycle"): {
        "aead_len_ok": "off", "setkey_ok": "off",
        "tfm_flags_present": "off"},
    ("combined", "request-lifecycle"): {
        "aead_len_ok": "resolved", "setkey_ok": "resolved",
        "tfm_flags_present": "resolved"},
    # H3: nothing masked — the timestamp prototype is uncalled, so
    # there is no timestamp capture to isolate; the legs reserve the
    # cell shape and document the uncalled state (envelope only).
    ("p6-timestamp-focus", "api-returns"): {
        "aead_len_ok": "resolved", "setkey_ok": "resolved",
        "tfm_flags_present": "resolved"},
    ("p6-timestamp-focus", "request-lifecycle"): {
        "aead_len_ok": "resolved", "setkey_ok": "resolved",
        "tfm_flags_present": "resolved"},
}


class FieldConfigError(ValueError):
    """Fail-closed refusal: unknown config/profile/gate request."""


def parse_config(value: str) -> str:
    """Validate a KRYPROBE_PERF_FIELDS value (fail-closed)."""
    if value in CONFIGS:
        return value
    raise FieldConfigError(
        f"unknown {ENV_VAR}={value!r}, want one of {list(CONFIGS)}")


def mask_for(config: str, profile: str) -> dict:
    """Gate mask for a (config, profile) pair (fail-closed)."""
    try:
        return dict(_MASKS[(parse_config(config), profile)])
    except KeyError:
        raise FieldConfigError(
            f"unknown profile {profile!r}, want one of {list(PROFILES)}"
        ) from None


def isolation_verdict(config: str, profile: str) -> tuple:
    """Prove (or refuse) genuine isolation for a (config, profile).

    Returns (isolated: bool, reason: str). isolated=True means: the
    config's own new-field capture is active AND no other new field's
    capture is active AND the receipt evidence can confirm both. Any
    gap returns False with a typed reason — never a silent pass.
    """
    parse_config(config)
    if profile not in PROFILES:
        raise FieldConfigError(
            f"unknown profile {profile!r}, want one of {list(PROFILES)}")
    if config == "combined":
        return (True, "combined enables every gateable new-field capture "
                "on this profile by definition; nothing to exclude")
    if config == "p6-timestamp-focus":
        return (False, "p6-timestamp-focus: the spike_timestamps "
                "prototype is uncalled — no isolatable timestamp "
                "capture exists; envelope reserves the Phase-1-exit "
                "P6 SHIP/LIMITATION cell, never a budget verdict")
    if profile == "api-returns":
        field = {"p1-only": "p1", "p2-only": "p2", "p3-only": "p3",
                 "p4-only": "p4"}[config]
        own = FIELD_AGG_CAPTURE[field]["gates"]
        if not own:
            return (False, f"{config} has no api-returns-path capture in "
                    "this tree (p1/p4 live on request-lifecycle) — "
                    "an aggregate leg cannot activate it; use the "
                    "request-lifecycle focus sets")
        others = [g for g in ("aead_len_ok", "setkey_ok") if g not in own]
        return (True, f"{config} aggregate: own gate {own[0]}=resolved, "
                f"other gate {others[0]}=0 (masked), p1/p4 structurally "
                "absent from the api-returns object")
    # request-lifecycle legs: only P1 is gateable; P2/P3/P4 lifecycle
    # capture (setkey edges, request scalars, KSETKEY/KTOK) has no
    # per-field gate, so no focus config can exclude co-capture.
    if config == "p1-only":
        return (False, "p1-only lifecycle: tfm_flags_present=resolved but "
                "p2/p3/p4 lifecycle co-capture is ungated in this tree "
                "(setkey edges, request scalars, KSETKEY/KTOK) — "
                "isolation unprovable; envelope only")
    if config == "p4-only":
        return (False, "p4-only lifecycle: p4 KSETKEY/KTOK capture is "
                "ungated (always on) and p2/p3 lifecycle co-capture is "
                "ungated — isolation unprovable; envelope only")
    return (False, f"{config} lifecycle: p2/p3 have no focus meaning on "
            "the lifecycle path (their isolated configs are aggregate) "
            "and lifecycle co-capture is ungated — envelope only")


# Manifest set family rule: which configs may pair with which leg
# mode. Aggregate budgeted sets carry the genuinely-isolatable
# configs; lifecycle detail sets carry the focus configs as
# (honestly non-isolated) envelopes.
AGG_CONFIGS = ("p2-only", "p3-only", "combined")
DET_CONFIGS = ("p1-only", "p4-only", "combined", "p6-timestamp-focus")

# Own gates per (config, profile): the effective gate words whose 1
# proves the config's own capture ran (H-fix I-2,
# unproven-as-conformant class). A resolved own gate reading 0 is
# wiring-conformant but capture-unproven (UNPROVEN-GATE,
# budget-ineligible). Configs with no own gate on a profile (p1/p4
# aggregate — structurally absent; p2/p3/p4 lifecycle — ungated
# envelopes; p6 — prototype uncalled) have nothing to prove and keep
# the wiring verdict.
OWN_GATES = {
    ("p2-only", "api-returns"): ("setkey_ok",),
    ("p3-only", "api-returns"): ("aead_len_ok",),
    ("combined", "api-returns"): ("setkey_ok", "aead_len_ok"),
    ("p1-only", "request-lifecycle"): ("tfm_flags_present",),
    ("combined", "request-lifecycle"): ("tfm_flags_present",),
}

# Frozen v050 supported kernels (the budgets.applies campaign rule:
# qualified flat-out aggregate pair-sets run on 7.0.14 + 7.2.6; 6.12
# is floor envelope). Pinned like the B1/B2 numbers — the prose
# naming them is not machine-readable.
QUALIFIED_KERNELS = ("7.0.14", "7.2.6")

# Fields a budgeted receipt on (config, profile) may credit toward
# v0.5.0 (R-P14): aggregate budgeted configs credit exactly their
# aggregate-path fields. P1/P4 NEVER appear — they are lifecycle-only
# fields with inapplicable isolated aggregate budgets, so neither a
# lifecycle-envelope conformance nor an aggregate combined PASS
# grants them budget credit.
BUDGET_CREDIT_FIELDS = {
    ("p2-only", "api-returns"): ("p2",),
    ("p3-only", "api-returns"): ("p3",),
    ("combined", "api-returns"): ("p2", "p3"),
}

# Exercise evidence per workload driver (H-fix I-1,
# credit-without-exercise class): which aggregate capture an observed
# leg's stimulus actually traverses, keyed by the legs.tsv `driver`
# column — the same column the judge dispatches workload semantics
# on. AEAD capture (kcrypto_aeadenc/dec, the aead_len_ok gate) is
# exercised ONLY by the aead driver (AF_ALG gcm(aes) roundtrips —
# the P-AEAD class-table entry); skcipher traffic never enters it,
# so a skcipher-only receipt cannot credit p3 no matter what the
# gates read. Setkey capture (kcrypto_setkey_sk/aead, the setkey_ok
# gate) is exercised by every AF_ALG driver that keys its tfm:
# skcipher (ALG_SET_KEY in scripts/afalg-cipher.py) and aead
# (ALG_SET_KEY on the gcm tfm before accept — the H2 AEAD leg in
# kcrypto_canary.rs keys before it accepts). Fixture/idle drivers
# (async, none) and unknown or missing driver spellings exercise
# nothing (fail-closed: an unstamped or unrecognized stimulus never
# earns credit).
AEAD_EXERCISE_DRIVERS = ("aead",)
SETKEY_EXERCISE_DRIVERS = ("skcipher", "aead")

# Credit gate per field (H-fix I-1 mirror): each credited field
# names the exercised count its capture requires. Combined credits
# each exercised field independently — a skcipher-only combined
# receipt keeps its (genuinely measured) p2 credit while p3 stays
# withheld, never all-or-nothing either way.
CREDIT_EXERCISE_NEED = {"p2": "setkey_rows", "p3": "aead_rows"}

# Observed leg modes (H-fix NC-C, missing-mode class): the only
# legs.tsv `mode` values that ran an observer. The campaign driver
# always emits `mode` (kcrypto-perf.py leg generation), so a row
# with a missing or unknown mode is a malformed receipt — never an
# observation. `disabled` legs ran the driver only (no observer);
# any other unlisted spelling is refused loudly at conformance.
OBSERVED_LEG_MODES = ("aggregation", "full-details")


def leg_observed(leg: dict) -> bool:
    """True when the legs.tsv row ran an observer (H-fix NC-C).

    Only a known observed mode counts; missing (`mode` key
    absent) and unknown modes are NOT observed.
    """
    return leg.get("mode") in OBSERVED_LEG_MODES


def exercise_counts(legs: list) -> dict:
    """Observed-leg exercise counts by capture (H-fix I-1).

    Counts legs.tsv rows over OBSERVED legs only (leg_observed —
    a disabled leg ran no observer, so its stimulus proves
    nothing, and a missing/unknown mode is a malformed receipt,
    never an observation): `aead_rows` legs ran AEAD traffic,
    `setkey_rows` legs ran traffic that keys an AF_ALG tfm. Both
    derive from the receipt's own staged legs (mechanism, never
    assertion); unknown or missing drivers count for neither.
    """
    observed = [leg for leg in legs if leg_observed(leg)]
    return {
        "aead_rows": sum(1 for leg in observed
                        if leg.get("driver") in AEAD_EXERCISE_DRIVERS),
        "setkey_rows": sum(1 for leg in observed
                          if leg.get("driver") in SETKEY_EXERCISE_DRIVERS),
    }


def credited_fields(config: str, profile: str, verdict: dict) -> tuple:
    """Fields a receipt may credit toward v0.5.0 budgets (R-P14).

    Non-empty only when the receipt is budgeted, isolated, and
    CONFORMANT — AND the field's capture was exercised per the
    observed-leg driver stamps (H-fix I-1: gate words prove
    capture was ON; the exercised counts record that the receipt
    STAMPS the matching stimulus, i.e. the campaign driver ran
    that workload class on an observed leg — H-fix NC-B: a stamp,
    not proof traffic flowed, since the driver column is written
    before the run and capture rows are not re-derived here). A
    stamp alone therefore never suffices: the coordinator wiring
    (U-INT4) MUST conjoin this function's output with the budget
    PASS and per-leg validity (driver summary class and rc
    reconciled against the stamp — a leg whose summary shows the
    stamped workload never ran fails validity even when stamped).
    Every other shape — envelopes, UNPROVEN-GATE,
    NO-OBSERVED-LEGS, any refusal, an unexercised capture, a
    verdict without the exercised stamp — credits nothing.
    """
    if verdict.get("verdict") != "CONFORMANT":
        return ()
    if not verdict.get("isolated") or not verdict.get("budgeted"):
        return ()
    exercised = verdict.get("exercised") or {}
    out = []
    for field in BUDGET_CREDIT_FIELDS.get((config, profile), ()):
        need = CREDIT_EXERCISE_NEED.get(field)
        if need is not None and exercised.get(need, 0) > 0:
            out.append(field)
    return tuple(out)


def validate_v050_manifest(manifest: dict) -> list:
    """Validate v050 field-config wiring on a loaded manifest.

    Returns the list of set problems (empty == valid). Checks: every
    set carries a known field_config; aggregate sets use AGG_CONFIGS
    and are the only budgeted sets; detail sets use DET_CONFIGS and
    are never budgeted; budgets are the frozen numbers.
    """
    problems = []
    budgets = manifest.get("budgets", {})
    if budgets.get("B1_throughput_ratio_min") != 0.95:
        problems.append("budgets.B1_throughput_ratio_min must be 0.95")
    if budgets.get("B2_p99_ratio_max") != 1.1:
        problems.append("budgets.B2_p99_ratio_max must be 1.1")
    for entry in manifest.get("sets", []):
        sid = entry.get("id", "?")
        config = entry.get("field_config")
        if config not in CONFIGS:
            problems.append(f"{sid}: unknown field_config {config!r}")
            continue
        mode = entry.get("mode")
        budgeted = entry.get("budgeted")
        if mode == "aggregation":
            if config not in AGG_CONFIGS:
                problems.append(
                    f"{sid}: aggregate set with non-aggregate config "
                    f"{config!r} (want one of {list(AGG_CONFIGS)})")
            if entry.get("kernel") == "6.12.111":
                if budgeted:
                    problems.append(
                        f"{sid}: floor (6.12) aggregate sets stay "
                        "envelope (budgeted false)")
            elif not budgeted:
                problems.append(f"{sid}: aggregate v050 set must be budgeted")
        elif mode == "full-details":
            if config not in DET_CONFIGS:
                problems.append(
                    f"{sid}: detail set with non-detail config {config!r} "
                    f"(want one of {list(DET_CONFIGS)})")
            if budgeted:
                problems.append(
                    f"{sid}: detail v050 set must be envelope (budgeted "
                    "false) — flat detail legs truncate by construction")
        else:
            problems.append(f"{sid}: v050 set mode must be aggregation or "
                            f"full-details, got {mode!r}")
    # m-3 (shortfall-reclassified-as-valid class): the per-set wiring
    # checks above pass vacuously when budgeted sets are deleted, so
    # require the full budgeted coverage product explicitly. Axes
    # derived from the manifest mechanism, never a magic count:
    # budgeted-eligible configs (AGG_CONFIGS), the manifest's own
    # declared stimulus classes, and the frozen supported kernels.
    budgeted_agg = {
        (entry.get("field_config"), entry.get("class"),
         entry.get("kernel"))
        for entry in manifest.get("sets", [])
        if entry.get("budgeted") and entry.get("mode") == "aggregation"
    }
    if not budgeted_agg:
        problems.append("v050 campaign carries no budgeted aggregate "
                        "sets (coverage matrix empty)")
    else:
        expected = {
            (config, cls, kernel)
            for config in AGG_CONFIGS
            for cls in manifest.get("classes", {})
            for kernel in QUALIFIED_KERNELS
        }
        for cell in sorted(expected - budgeted_agg):
            problems.append(
                f"budgeted coverage matrix misses {cell}: aggregate "
                "budgeted sets must cover every eligible config x "
                "declared class x qualified kernel")
    return problems


# Loader evidence line (input-free: config/profile/gate words only, no
# captured bytes, no paths). Printed once per sensor bring-up on
# stderr; the judge binds each observed leg back to its set config.
EVIDENCE_RE = re.compile(
    r"^kryprobe_perf_fields: config=(\S+) profile=(\S+) "
    r"aead_len_ok=(0|1) setkey_ok=(0|1) tfm_flags_present=(0|1)$")


def evidence_line(config: str, profile: str, gates: dict) -> str:
    """Render the canonical loader evidence line."""
    parse_config(config)
    if profile not in PROFILES:
        raise FieldConfigError(f"unknown profile {profile!r}")
    for gate in ("aead_len_ok", "setkey_ok", "tfm_flags_present"):
        if gates.get(gate) not in (0, 1):
            raise FieldConfigError(
                f"gate {gate} must be 0/1, got {gates.get(gate)!r}")
    return (f"kryprobe_perf_fields: config={config} profile={profile} "
            f"aead_len_ok={gates['aead_len_ok']} "
            f"setkey_ok={gates['setkey_ok']} "
            f"tfm_flags_present={gates['tfm_flags_present']}")


def parse_evidence_line(line: str):
    """Parse an evidence line, or None when it is not one."""
    match = EVIDENCE_RE.match(line.strip())
    if not match:
        return None
    config, profile, aead, setkey, flags = match.groups()
    if config not in CONFIGS or profile not in PROFILES:
        return None
    return {"config": config, "profile": profile,
            "aead_len_ok": int(aead), "setkey_ok": int(setkey),
            "tfm_flags_present": int(flags)}


def find_leg_evidence(cell_dir: Path, leg_id: str):
    """Read a leg's evidence line from its capture stderr (or None)."""
    path = Path(cell_dir) / "legs" / f"{leg_id}-capture.stderr.log"
    try:
        text = path.read_text()
    except OSError:
        return None
    seen = None
    for line in text.splitlines():
        parsed = parse_evidence_line(line)
        if parsed is not None:
            if seen is not None:
                return {"error": "duplicate-evidence-line"}
            seen = parsed
    return seen


def check_conformance(cell_dir, set_entry: dict, legs: list) -> dict:
    """Bind a staged cell's observed legs to its set field_config.

    legs: legs.tsv rows (leg_id/mode dicts). Returns a typed verdict:
    CONFORMANT (every observed leg's evidence matches the set config
    and profile, gates consistent with the mask, and the config's own
    effective gates read 1), UNPROVEN-GATE (wiring conformant but a
    resolved own gate read 0 — capture unproven, budget-ineligible),
    or a loud refusal (MISSING-EVIDENCE, CONFIG-MISMATCH,
    PROFILE-MISMATCH, GATE-MISMATCH, DUPLICATE-EVIDENCE,
    NO-OBSERVED-LEGS, UNKNOWN-LEG-MODE). Disabled-side legs carry
    no evidence (no observer) and are skipped; legs with a missing
    or unknown mode are refused loudly (H-fix NC-C — a malformed
    receipt row, never an observation). The verdict also stamps
    the budgeted flag (R-P14), the isolation proof for the
    (config, profile), and the exercised counts (H-fix I-1:
    observed-leg AEAD/setkey row counts from the receipt's own
    staged legs — credited_fields withholds credit for
    unexercised captures).
    """
    config = set_entry.get("field_config")
    want_profile = {"aggregation": "api-returns",
                    "full-details": "request-lifecycle"}.get(
                        set_entry.get("mode"))
    isolated, reason = isolation_verdict(config, want_profile)
    budgeted = bool(set_entry.get("budgeted", False))
    verdict = {"set": set_entry.get("id"), "field_config": config,
               "profile": want_profile, "budgeted": budgeted,
               "isolated": isolated, "isolation_reason": reason,
               "legs": {}, "verdict": "CONFORMANT"}
    mask = mask_for(config, want_profile)
    own_gates = OWN_GATES.get((config, want_profile), ())

    def fail(leg_id, code):
        verdict["legs"][leg_id] = code
        verdict["verdict"] = code

    observed = [leg for leg in legs if leg_observed(leg)]
    # Stamped before every return (uniform shape on conformant and
    # refusal verdicts alike — refusals credit nothing via the
    # verdict gate, never via a missing stamp).
    verdict["exercised"] = exercise_counts(legs)
    if budgeted and not observed:
        # m-4 (empty-as-success class): a budgeted set with no
        # observed leg staged proves nothing — refuse loudly.
        # Envelopes keep the vacuous pass (descriptive, never
        # budgeted; the driver always stages legs).
        verdict["verdict"] = "NO-OBSERVED-LEGS"
        return verdict

    unproven = []
    for leg in legs:
        leg_id = leg["leg_id"]
        if leg.get("mode") == "disabled":
            verdict["legs"][leg_id] = "BASELINE-NO-OBSERVER"
            continue
        if not leg_observed(leg):
            # H-fix NC-C: a missing or unknown mode is a malformed
            # receipt row — refuse loudly, never treat as observed.
            fail(leg_id, "UNKNOWN-LEG-MODE")
            return verdict
        evidence = find_leg_evidence(cell_dir, leg_id)
        if evidence is None:
            fail(leg_id, "MISSING-EVIDENCE")
            return verdict
        if "error" in evidence:
            fail(leg_id, "DUPLICATE-EVIDENCE")
            return verdict
        if evidence["config"] != config:
            fail(leg_id, "CONFIG-MISMATCH")
            return verdict
        if evidence["profile"] != want_profile:
            fail(leg_id, "PROFILE-MISMATCH")
            return verdict
        # Masked gates MUST read 0 (enforced off — the no-over-fix
        # control: GATE-MISMATCH still fires exactly as before).
        # Resolved NON-own gates may read 0/1 (loader-resolved, never
        # a mismatch). A resolved OWN gate reading 0 is wiring
        # conformant but capture-unproven (I-2): the leg records
        # UNPROVEN-GATE and the receipt below turns budget-ineligible
        # instead of passing.
        for gate in ("aead_len_ok", "setkey_ok", "tfm_flags_present"):
            if mask[gate] == "off" and evidence[gate] != 0:
                fail(leg_id, "GATE-MISMATCH")
                return verdict
        zero_own = [gate for gate in own_gates if evidence[gate] != 1]
        if zero_own:
            verdict["legs"][leg_id] = "UNPROVEN-GATE"
            unproven.append((leg_id, zero_own))
        else:
            verdict["legs"][leg_id] = "CONFORMANT"
    if unproven:
        verdict["verdict"] = "UNPROVEN-GATE"
        verdict["isolated"] = False
        detail = ", ".join(f"{leg_id} ({'+'.join(gates)}=0)"
                           for leg_id, gates in unproven)
        verdict["isolation_reason"] = (
            f"{reason}; UNPROVEN-GATE: own gate(s) read 0 on {detail} "
            "(capture unproven — wiring conformant, budget-ineligible)")
    return verdict


def twin_contract() -> dict:
    """The Rust-twin contract (pinned by fields-twin.json)."""
    return {
        "env_var": ENV_VAR,
        "configs": list(CONFIGS),
        "profiles": list(PROFILES),
        "masks": {f"{c}/{p}": mask_for(c, p)
                  for c in CONFIGS for p in PROFILES},
        "isolation": {f"{c}/{p}": list(isolation_verdict(c, p))
                      for c in CONFIGS for p in PROFILES},
    }
