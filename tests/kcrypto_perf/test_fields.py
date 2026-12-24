#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Harness tests for the v0.5.0 perf field configs (Task H1).

Selector genuinely isolates (per-config capture-set proof), the v050
manifest validates, and the conformance judge accepts known-good and
rejects known-bad receipt fixtures. Run: python3 -B -m unittest
discover -s tests/kcrypto_perf -p 'test_*.py' (CI: .github/workflows/ci.yml).
"""

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "scripts"))

from kcrypto_perf.fields import (AGG_CONFIGS, CONFIGS, FIELD_AGG_CAPTURE,
                                 FIELD_LIFECYCLE_CAPTURE, FieldConfigError,
                                 QUALIFIED_KERNELS, check_conformance,
                                 credited_fields, evidence_line, exercise_counts,
                                 isolation_verdict, leg_observed, mask_for,
                                 parse_config, parse_evidence_line,
                                 twin_contract, validate_v050_manifest)
from kcrypto_perf.manifest import load_manifest


class ParseTest(unittest.TestCase):
    def test_all_brief_configs_parse(self):
        self.assertEqual(
            [parse_config(c) for c in
             ("p1-only", "p2-only", "p3-only", "p4-only", "combined",
              "p6-timestamp-focus")],
            list(CONFIGS))

    def test_unknown_config_refuses(self):
        for bad in ("", "p5-only", "P2-ONLY", "combined-agg", "p2only"):
            with self.assertRaises(FieldConfigError, msg=bad):
                parse_config(bad)

    def test_unknown_profile_refuses(self):
        with self.assertRaises(FieldConfigError):
            mask_for("p2-only", "api_returns")
        with self.assertRaises(FieldConfigError):
            isolation_verdict("p2-only", "nope")


class IsolationProofTest(unittest.TestCase):
    """Each isolated config genuinely isolates — or loudly refuses to."""

    def test_p2_only_agg_isolates(self):
        isolated, reason = isolation_verdict("p2-only", "api-returns")
        self.assertTrue(isolated, reason)
        mask = mask_for("p2-only", "api-returns")
        self.assertEqual(mask["setkey_ok"], "resolved")
        self.assertEqual(mask["aead_len_ok"], "off")
        # No other new field's capture active: p3 masked, p1/p4
        # structurally absent from the api-returns object.
        self.assertIn("aead_len_ok", reason)

    def test_p3_only_agg_isolates(self):
        isolated, reason = isolation_verdict("p3-only", "api-returns")
        self.assertTrue(isolated, reason)
        mask = mask_for("p3-only", "api-returns")
        self.assertEqual(mask["aead_len_ok"], "resolved")
        self.assertEqual(mask["setkey_ok"], "off")

    def test_combined_agg_enables_both(self):
        isolated, _ = isolation_verdict("combined", "api-returns")
        self.assertTrue(isolated)
        mask = mask_for("combined", "api-returns")
        self.assertEqual(mask["aead_len_ok"], "resolved")
        self.assertEqual(mask["setkey_ok"], "resolved")

    def test_p1_p4_agg_refuse_not_silent(self):
        # P1/P4 have no aggregate-path capture: an aggregate leg
        # cannot activate them, so claiming isolation would be theater.
        for config in ("p1-only", "p4-only"):
            isolated, reason = isolation_verdict(config, "api-returns")
            self.assertFalse(isolated, config)
            self.assertIn("request-lifecycle", reason)

    def test_timestamp_focus_is_envelope_not_isolated(self):
        for profile in ("api-returns", "request-lifecycle"):
            isolated, reason = isolation_verdict(
                "p6-timestamp-focus", profile)
            self.assertFalse(isolated, profile)
            self.assertIn("uncalled", reason)

    def test_lifecycle_focus_is_envelope_not_isolated(self):
        # P2/P3/P4 lifecycle co-capture is ungated: focus legs run as
        # honestly-non-isolated envelopes, never as isolated receipts.
        for config in ("p1-only", "p4-only"):
            isolated, reason = isolation_verdict(
                config, "request-lifecycle")
            self.assertFalse(isolated, config)
            self.assertIn("ungated", reason)

    def test_inventory_pins_gateable_capture(self):
        # Aggregate path: exactly p2/p3 own gates; p1/p4 have no
        # aggregate-path capture (their inventory is empty).
        self.assertEqual(FIELD_AGG_CAPTURE["p2"]["gates"], ("setkey_ok",))
        self.assertEqual(FIELD_AGG_CAPTURE["p3"]["gates"], ("aead_len_ok",))
        self.assertEqual(FIELD_AGG_CAPTURE["p1"]["gates"], ())
        self.assertEqual(FIELD_AGG_CAPTURE["p4"]["gates"], ())
        # Lifecycle path: p1 is the only gateable field.
        gateable = [f for f, inv in FIELD_LIFECYCLE_CAPTURE.items()
                    if inv["gateable"]]
        self.assertEqual(gateable, ["p1"])

    def test_capture_sets_disjoint_per_config(self):
        # Per-config capture-set proof: the gates each aggregate
        # config leaves resolved are exactly its own field's.
        own = {"p2-only": {"setkey_ok"}, "p3-only": {"aead_len_ok"},
               "combined": {"setkey_ok", "aead_len_ok"}}
        for config, want in own.items():
            mask = mask_for(config, "api-returns")
            resolved = {g for g, v in mask.items() if v == "resolved"
                        and g in ("aead_len_ok", "setkey_ok")}
            self.assertEqual(resolved, want, config)


class ManifestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = HERE / "cells-v050.json"
        cls.manifest = load_manifest(cls.path)

    def test_strict_loader_accepts(self):
        self.assertEqual(self.manifest["campaign"], "kcrypto-v050-fields")
        self.assertEqual(self.manifest["manifest_version"], 2)
        self.assertIn("_manifest_sha256", self.manifest)

    def test_frozen_budgets_pinned(self):
        budgets = self.manifest["budgets"]
        self.assertEqual(budgets["B1_throughput_ratio_min"], 0.95)
        self.assertEqual(budgets["B2_p99_ratio_max"], 1.1)

    def test_field_wiring_valid(self):
        self.assertEqual(validate_v050_manifest(self.manifest), [])

    def test_budgeted_sets_cover_configs_and_classes(self):
        budgeted = [s for s in self.manifest["sets"] if s["budgeted"]]
        got = {(s["field_config"], s["class"], s["kernel"]) for s in budgeted}
        for config in ("p2-only", "p3-only", "combined"):
            for cls in ("P-4K", "P-1M"):
                for kernel in ("7.0.14", "7.2.6"):
                    self.assertIn((config, cls, kernel), got)

    def test_detail_envelopes_cover_focus_configs(self):
        det = [s for s in self.manifest["sets"]
               if s["mode"] == "full-details"]
        configs = {s["field_config"] for s in det}
        self.assertEqual(configs, {"p1-only", "p4-only", "combined",
                                   "p6-timestamp-focus"})
        self.assertTrue(all(not s["budgeted"] for s in det))

    def test_timestamp_focus_never_budgeted(self):
        ts = [s for s in self.manifest["sets"]
              if s["field_config"] == "p6-timestamp-focus"]
        self.assertTrue(ts)
        for entry in ts:
            self.assertEqual(entry["mode"], "full-details")
            self.assertFalse(entry["budgeted"])

    def test_floor_stays_envelope(self):
        floor = [s for s in self.manifest["sets"] if s["kernel"] == "6.12.111"]
        self.assertTrue(floor)
        self.assertTrue(all(not s["budgeted"] for s in floor))

    def test_rejects_bad_wiring(self):
        bad = json.loads(self.path.read_bytes())
        bad["sets"][0]["field_config"] = "p1-only"
        problems = validate_v050_manifest(bad)
        self.assertTrue(any("non-aggregate config" in p for p in problems))
        bad["budgets"]["B1_throughput_ratio_min"] = 0.9
        problems = validate_v050_manifest(bad)
        self.assertTrue(any("B1" in p for p in problems))

    def test_rejects_focus_config_as_aggregate_budget_cell(self):
        # R-P14: P1/P4 are lifecycle-only fields — either focus config
        # on an aggregate budgeted set refuses (no isolated aggregate
        # budget exists to run it under).
        for focus in ("p1-only", "p4-only"):
            bad = json.loads(self.path.read_bytes())
            idx = next(i for i, s in enumerate(bad["sets"])
                       if s["budgeted"] and s["mode"] == "aggregation")
            bad["sets"][idx]["field_config"] = focus
            problems = validate_v050_manifest(bad)
            self.assertTrue(
                any("non-aggregate config" in p for p in problems),
                f"{focus} as aggregate budget cell must refuse")

    def test_budgeted_coverage_matrix_required(self):
        # m-3 (shortfall-reclassified-as-valid): deleting budgeted
        # sets must fail validation, never validate vacuously. Axes
        # derived from the mechanism (eligible configs x declared
        # classes x qualified kernels), count never literal.
        expected_cells = (len(AGG_CONFIGS)
                          * len(self.manifest["classes"])
                          * len(QUALIFIED_KERNELS))
        budgeted = [s for s in self.manifest["sets"]
                    if s["budgeted"] and s["mode"] == "aggregation"]
        self.assertEqual(len(budgeted), expected_cells)
        # Deleting every budgeted set refuses (was: [] valid).
        empty = json.loads(self.path.read_bytes())
        empty["sets"] = [s for s in empty["sets"]
                         if not (s["budgeted"]
                                 and s["mode"] == "aggregation")]
        problems = validate_v050_manifest(empty)
        self.assertTrue(any("no budgeted aggregate" in p for p in problems),
                        problems)
        # Deleting every set refuses (was: [] valid).
        nosets = json.loads(self.path.read_bytes())
        nosets["sets"] = []
        problems = validate_v050_manifest(nosets)
        self.assertTrue(any("no budgeted aggregate" in p for p in problems),
                        problems)
        # Deleting ONE budgeted set refuses with the missing cell.
        one_short = json.loads(self.path.read_bytes())
        idx = next(i for i, s in enumerate(one_short["sets"])
                   if s["budgeted"] and s["mode"] == "aggregation")
        missing = one_short["sets"].pop(idx)
        problems = validate_v050_manifest(one_short)
        self.assertTrue(any("coverage matrix misses" in p for p in problems),
                        problems)
        self.assertTrue(any(missing["field_config"] in p for p in problems),
                        problems)


class EvidenceTest(unittest.TestCase):
    def test_roundtrip(self):
        line = evidence_line("p2-only", "api-returns",
                             {"aead_len_ok": 0, "setkey_ok": 1,
                              "tfm_flags_present": 0})
        self.assertEqual(
            line, "kryprobe_perf_fields: config=p2-only profile=api-returns "
                  "aead_len_ok=0 setkey_ok=1 tfm_flags_present=0")
        self.assertEqual(parse_evidence_line(line),
                         {"config": "p2-only", "profile": "api-returns",
                          "aead_len_ok": 0, "setkey_ok": 1,
                          "tfm_flags_present": 0})

    def test_non_lines_ignored(self):
        self.assertIsNone(parse_evidence_line("machine: kernel=x"))
        self.assertIsNone(parse_evidence_line(
            "kryprobe_perf_fields: config=bogus profile=api-returns "
            "aead_len_ok=0 setkey_ok=0 tfm_flags_present=0"))

    def test_bad_gates_refuse(self):
        with self.assertRaises(FieldConfigError):
            evidence_line("p2-only", "api-returns",
                          {"aead_len_ok": 2, "setkey_ok": 0,
                           "tfm_flags_present": 0})


def _stage_cell(tmp: Path, legs: dict) -> Path:
    (tmp / "legs").mkdir()
    for leg_id, stderr in legs.items():
        (tmp / "legs" / f"{leg_id}-capture.stderr.log").write_text(stderr)
    return tmp


def _p2only_set():
    return {"id": "v050-p2only-P-4K-agg-7014", "mode": "aggregation",
            "field_config": "p2-only", "budgeted": True}


def _p3only_set():
    # class P-1M mirrors the retained skcipher cell codex replayed.
    return {"id": "v050-p3only-P-1M-agg-726", "mode": "aggregation",
            "class": "P-1M", "field_config": "p3-only", "budgeted": True}


def _combined_set():
    return {"id": "v050-combined-P-4K-agg-7014", "mode": "aggregation",
            "field_config": "combined", "budgeted": True}


def _p1only_detail_set():
    return {"id": "v050-p1only-P-4K-det-7014", "mode": "full-details",
            "field_config": "p1-only", "budgeted": False}


def _p4only_detail_set():
    return {"id": "v050-p4only-P-4K-det-7014", "mode": "full-details",
            "field_config": "p4-only", "budgeted": False}


def _legs_tsv_rows(driver="skcipher"):
    # Production legs.tsv rows carry the workload driver per leg
    # (the exercise evidence H-fix I-1 counts); the default stages
    # the standard v050 skcipher stimulus.
    return [{"leg_id": "leg00A", "mode": "disabled", "driver": driver},
            {"leg_id": "leg00B", "mode": "aggregation", "driver": driver}]


def _detail_legs_rows():
    return [{"leg_id": "leg00A", "mode": "disabled"},
            {"leg_id": "leg00B", "mode": "full-details"}]


class ConformanceTest(unittest.TestCase):
    def test_accepts_known_good(self):
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe: attached 22/22\n"
                          "kryprobe_perf_fields: config=p2-only "
                          "profile=api-returns aead_len_ok=0 setkey_ok=1 "
                          "tfm_flags_present=0\n"})
            verdict = check_conformance(cell, _p2only_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "CONFORMANT")
        self.assertTrue(verdict["isolated"])
        self.assertTrue(verdict["budgeted"])
        self.assertEqual(verdict["legs"]["leg00A"], "BASELINE-NO-OBSERVER")
        self.assertEqual(verdict["legs"]["leg00B"], "CONFORMANT")

    def test_resolved_zero_own_gate_is_unproven_gate(self):
        # H-fix I-2 (unproven-as-conformant class; M2 probe F2
        # verbatim): a resolved OWN gate reading 0 is wiring
        # conformant but capture-unproven — the leg measured the
        # baseline, so the receipt turns UNPROVEN-GATE (isolated
        # False, budget-ineligible) instead of passing. Was pinned
        # CONFORMANT before the fix.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=p2-only "
                          "profile=api-returns aead_len_ok=0 setkey_ok=0 "
                          "tfm_flags_present=0\n"})
            verdict = check_conformance(cell, _p2only_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "UNPROVEN-GATE")
        self.assertFalse(verdict["isolated"])
        self.assertEqual(verdict["legs"]["leg00A"], "BASELINE-NO-OBSERVER")
        self.assertEqual(verdict["legs"]["leg00B"], "UNPROVEN-GATE")
        self.assertIn("UNPROVEN-GATE", verdict["isolation_reason"])
        self.assertIn("setkey_ok", verdict["isolation_reason"])

    def test_combined_all_zero_is_unproven_gate(self):
        # I-2 mirror: combined resolves every gate, so all-zero
        # evidence previously passed too — the worst case (no field
        # measured, budget verdict taken).
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=combined "
                          "profile=api-returns aead_len_ok=0 setkey_ok=0 "
                          "tfm_flags_present=0\n"})
            verdict = check_conformance(cell, _combined_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "UNPROVEN-GATE")
        self.assertFalse(verdict["isolated"])

    def test_combined_one_zero_own_gate_is_unproven_gate(self):
        # I-2 mirror: combined credits both p2 and p3, so EITHER own
        # gate at 0 blocks the budget verdict.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=combined "
                          "profile=api-returns aead_len_ok=1 setkey_ok=0 "
                          "tfm_flags_present=1\n"})
            verdict = check_conformance(cell, _combined_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "UNPROVEN-GATE")
        self.assertFalse(verdict["isolated"])

    def test_lifecycle_zero_own_gate_is_unproven_gate(self):
        # I-2 mirror on the lifecycle path: p1-only resolves
        # tfm_flags_present; a 0 there is unproven, not conformant.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=p1-only "
                          "profile=request-lifecycle aead_len_ok=0 "
                          "setkey_ok=0 tfm_flags_present=0\n"})
            verdict = check_conformance(
                cell, _p1only_detail_set(), _detail_legs_rows())
        self.assertEqual(verdict["verdict"], "UNPROVEN-GATE")
        self.assertFalse(verdict["isolated"])

    def test_resolved_zero_non_own_gate_stays_conformant(self):
        # I-2 no-over-fix control: a resolved NON-own gate at 0 is
        # still wiring conformance (nothing to prove there) — only
        # own gates taint. tfm_flags_present is resolved-but-not-own
        # on combined/api-returns.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=combined "
                          "profile=api-returns aead_len_ok=1 setkey_ok=1 "
                          "tfm_flags_present=0\n"})
            verdict = check_conformance(cell, _combined_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "CONFORMANT")
        self.assertTrue(verdict["isolated"])

    def test_rejects_masked_gate_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=p2-only "
                          "profile=api-returns aead_len_ok=1 setkey_ok=1 "
                          "tfm_flags_present=0\n"})
            verdict = check_conformance(cell, _p2only_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "GATE-MISMATCH")

    def test_rejects_config_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=p3-only "
                          "profile=api-returns aead_len_ok=1 setkey_ok=0 "
                          "tfm_flags_present=0\n"})
            verdict = check_conformance(cell, _p2only_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "CONFIG-MISMATCH")

    def test_rejects_missing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": "no evidence here\n"})
            verdict = check_conformance(cell, _p2only_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "MISSING-EVIDENCE")

    def test_rejects_duplicate_evidence(self):
        line = ("kryprobe_perf_fields: config=p2-only profile=api-returns "
                "aead_len_ok=0 setkey_ok=1 tfm_flags_present=0\n")
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": line + line})
            verdict = check_conformance(cell, _p2only_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "DUPLICATE-EVIDENCE")


class EmptyLegsTest(unittest.TestCase):
    def test_budgeted_set_with_no_observed_legs_refuses(self):
        # m-4 (empty-as-success class): ROW4 probe verbatim — zero
        # legs staged on a budgeted set was vacuously CONFORMANT.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {})
            verdict = check_conformance(cell, _p2only_set(), [])
        self.assertEqual(verdict["verdict"], "NO-OBSERVED-LEGS")
        self.assertEqual(verdict["legs"], {})

    def test_budgeted_all_disabled_legs_refuses(self):
        # m-4 mirror: every leg disabled stages no observation either.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {})
            verdict = check_conformance(
                cell, _p2only_set(),
                [{"leg_id": "leg00A", "mode": "disabled"}])
        self.assertEqual(verdict["verdict"], "NO-OBSERVED-LEGS")

    def test_envelope_with_no_legs_stays_vacuous(self):
        # m-4 scoping pin: envelopes are descriptive, never budgeted,
        # and the driver always stages legs — the vacuous pass stands
        # there (documented, not silent).
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {})
            verdict = check_conformance(cell, _p1only_detail_set(), [])
        self.assertEqual(verdict["verdict"], "CONFORMANT")
        self.assertFalse(verdict["budgeted"])
        self.assertFalse(verdict["isolated"])


class BudgetCreditTest(unittest.TestCase):
    """R-P14: P1/P4 focus receipts never grant budget credit."""

    def _conformant_envelope(self, set_entry):
        config = set_entry["field_config"]
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=p1-only "
                          "profile=request-lifecycle aead_len_ok=0 "
                          "setkey_ok=0 tfm_flags_present=1\n"
                if config == "p1-only" else
                "kryprobe_perf_fields: config=p4-only "
                "profile=request-lifecycle aead_len_ok=0 "
                "setkey_ok=0 tfm_flags_present=0\n"})
            return check_conformance(cell, set_entry, _detail_legs_rows())

    def test_focus_receipts_carry_envelope_stamps(self):
        # R-P14 required records: budgeted=false, isolated=false,
        # typed isolation_reason on every focus receipt.
        for set_entry in (_p1only_detail_set(), _p4only_detail_set()):
            verdict = self._conformant_envelope(set_entry)
            self.assertEqual(verdict["verdict"], "CONFORMANT")
            self.assertFalse(verdict["budgeted"], set_entry)
            self.assertFalse(verdict["isolated"], set_entry)
            self.assertTrue(verdict["isolation_reason"], set_entry)

    def test_envelope_conformance_grants_no_credit(self):
        # R-P14 rejection test: a CONFORMANT lifecycle envelope
        # credits no field.
        for set_entry in (_p1only_detail_set(), _p4only_detail_set()):
            verdict = self._conformant_envelope(set_entry)
            self.assertEqual(
                credited_fields(set_entry["field_config"],
                                "request-lifecycle", verdict), ())

    def test_aggregate_combined_pass_credits_only_p2_p3(self):
        # R-P14 rejection test: an aggregate combined PASS credits
        # exactly the aggregate-path fields — never p1/p4. The leg
        # runs AEAD stimulus (H-fix I-1), which exercises BOTH
        # captures (aead ops + the gcm tfm setkey), so both credit.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=combined "
                          "profile=api-returns aead_len_ok=1 setkey_ok=1 "
                          "tfm_flags_present=1\n"})
            verdict = check_conformance(
                cell, _combined_set(), _legs_tsv_rows(driver="aead"))
        self.assertEqual(verdict["verdict"], "CONFORMANT")
        credit = credited_fields("combined", "api-returns", verdict)
        self.assertEqual(credit, ("p2", "p3"))
        self.assertNotIn("p1", credit)
        self.assertNotIn("p4", credit)

    def test_unproven_and_refusals_grant_no_credit(self):
        # UNPROVEN-GATE and every refusal credit nothing, even on a
        # budgeted aggregate set.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=p2-only "
                          "profile=api-returns aead_len_ok=0 setkey_ok=0 "
                          "tfm_flags_present=0\n"})
            verdict = check_conformance(
                cell, _p2only_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "UNPROVEN-GATE")
        self.assertEqual(credited_fields("p2-only", "api-returns", verdict),
                         ())
        refused = {"verdict": "GATE-MISMATCH", "isolated": False,
                   "budgeted": True}
        self.assertEqual(
            credited_fields("p2-only", "api-returns", refused), ())


class ExerciseCreditTest(unittest.TestCase):
    """H-fix I-1 (credit-without-exercise class): P3 credit requires
    EXERCISED AEAD capture — observed AEAD-stimulus legs in the
    receipt — never bare gate words. Mirror: P2 credit requires
    exercised setkey capture; combined credits each exercised field."""

    def _p3_line(self):
        return ("kryprobe_perf_fields: config=p3-only profile=api-returns "
                "aead_len_ok=1 setkey_ok=0 tfm_flags_present=0\n")

    def _combined_line(self):
        return ("kryprobe_perf_fields: config=combined profile=api-returns "
                "aead_len_ok=1 setkey_ok=1 tfm_flags_present=1\n")

    def test_skcipher_only_p3_receipt_credits_nothing(self):
        # Tier-2 R4 I-1 replay verbatim: the retained P-1M
        # skcipher-only cell + a gates-on loader line was CONFORMANT
        # with P3 credit. The wiring verdict still passes (gates
        # read 1) but the receipt now stamps zero AEAD exercise and
        # credits nothing.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": self._p3_line()})
            verdict = check_conformance(
                cell, _p3only_set(), _legs_tsv_rows(driver="skcipher"))
        self.assertEqual(verdict["verdict"], "CONFORMANT")
        self.assertEqual(verdict["exercised"],
                         {"aead_rows": 0, "setkey_rows": 1})
        self.assertEqual(
            credited_fields("p3-only", "api-returns", verdict), ())

    def test_skcipher_only_combined_withholds_p3_keeps_p2(self):
        # I-1 on combined: p3 stays withheld (no AEAD traffic) while
        # the genuinely-measured p2 credit survives — per-field
        # gating, never all-or-nothing.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": self._combined_line()})
            verdict = check_conformance(
                cell, _combined_set(), _legs_tsv_rows(driver="skcipher"))
        self.assertEqual(verdict["verdict"], "CONFORMANT")
        self.assertEqual(
            credited_fields("combined", "api-returns", verdict), ("p2",))

    def test_aead_exercised_p3_still_credits_p3(self):
        # I-1 no-over-fix control: an AEAD-exercised p3-only receipt
        # still credits p3 exactly as before.
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": self._p3_line()})
            verdict = check_conformance(
                cell, _p3only_set(), _legs_tsv_rows(driver="aead"))
        self.assertEqual(verdict["verdict"], "CONFORMANT")
        self.assertEqual(verdict["exercised"],
                         {"aead_rows": 1, "setkey_rows": 1})
        self.assertEqual(
            credited_fields("p3-only", "api-returns", verdict), ("p3",))

    def test_p2_requires_exercised_setkey(self):
        # I-1 mirror: gates-on (setkey_ok=1) with no AF_ALG traffic
        # (async fixture legs key no tfm) credits no p2; the
        # skcipher positive control still credits.
        line = ("kryprobe_perf_fields: config=p2-only profile=api-returns "
                "aead_len_ok=0 setkey_ok=1 tfm_flags_present=0\n")
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": line})
            verdict = check_conformance(
                cell, _p2only_set(), _legs_tsv_rows(driver="async"))
        self.assertEqual(verdict["verdict"], "CONFORMANT")
        self.assertEqual(verdict["exercised"],
                         {"aead_rows": 0, "setkey_rows": 0})
        self.assertEqual(
            credited_fields("p2-only", "api-returns", verdict), ())
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": line})
            verdict = check_conformance(
                cell, _p2only_set(), _legs_tsv_rows(driver="skcipher"))
        self.assertEqual(
            credited_fields("p2-only", "api-returns", verdict), ("p2",))

    def test_disabled_aead_leg_proves_nothing(self):
        # Only OBSERVED legs count: an AEAD leg on the disabled
        # (baseline, no observer) side plus an observed skcipher leg
        # still leaves p3 unexercised.
        legs = [{"leg_id": "leg00A", "mode": "disabled", "driver": "aead"},
                {"leg_id": "leg00B", "mode": "aggregation",
                 "driver": "skcipher"}]
        self.assertEqual(exercise_counts(legs),
                         {"aead_rows": 0, "setkey_rows": 1})
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": self._p3_line()})
            verdict = check_conformance(cell, _p3only_set(), legs)
        self.assertEqual(
            credited_fields("p3-only", "api-returns", verdict), ())

    def test_unknown_driver_and_missing_stamp_credit_nothing(self):
        # Fail-closed both ways: an unrecognized driver spelling
        # exercises nothing, and a hand-built CONFORMANT verdict
        # without the exercised stamp credits nothing.
        self.assertEqual(
            exercise_counts([{"leg_id": "leg00B", "mode": "aggregation",
                              "driver": "quantum"}]),
            {"aead_rows": 0, "setkey_rows": 0})
        self.assertEqual(
            exercise_counts([{"leg_id": "leg00B", "mode": "aggregation"}]),
            {"aead_rows": 0, "setkey_rows": 0})
        stamped = {"verdict": "CONFORMANT", "isolated": True,
                   "budgeted": True}
        self.assertEqual(
            credited_fields("p3-only", "api-returns", stamped), ())


class MissingModeTest(unittest.TestCase):
    """H-fix NC-C (missing-mode class): a legs.tsv row with a
    missing or unknown `mode` is a malformed receipt — never an
    observation."""

    def test_missing_and_unknown_modes_not_observed(self):
        # Tier-1 NC-C replay verbatim: a no-`mode` aead leg used to
        # count as observed (aead_rows 1, CONFORMANT, p3 credit).
        # Now it exercises nothing, like disabled legs.
        for legs in ([{"leg_id": "leg00B", "driver": "aead"}],
                     [{"leg_id": "leg00B", "mode": "quantum",
                       "driver": "aead"}]):
            self.assertEqual(
                exercise_counts(legs),
                {"aead_rows": 0, "setkey_rows": 0}, legs)
            self.assertFalse(leg_observed(legs[0]), legs)
        self.assertTrue(leg_observed({"mode": "aggregation"}))
        self.assertTrue(leg_observed({"mode": "full-details"}))
        self.assertFalse(leg_observed({"mode": "disabled"}))

    def test_missing_mode_leg_refuses_loudly(self):
        # The malformed row refuses at conformance (typed refusal,
        # never a silent pass), so it credits nothing. A healthy
        # observed leg rides along so the row reaches the per-leg
        # arm (a lone malformed row refuses one step earlier —
        # see the empty test below).
        line = ("kryprobe_perf_fields: config=p3-only "
                "profile=api-returns aead_len_ok=1 setkey_ok=0 "
                "tfm_flags_present=0\n")
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": line})
            good = {"leg_id": "leg00B", "mode": "aggregation",
                    "driver": "aead"}
            for bad in ({"leg_id": "leg00C", "driver": "aead"},
                        {"leg_id": "leg00C", "mode": "quantum",
                         "driver": "aead"}):
                verdict = check_conformance(
                    cell, _p3only_set(), [good, bad])
                self.assertEqual(verdict["verdict"], "UNKNOWN-LEG-MODE",
                                 bad)
                self.assertEqual(verdict["legs"]["leg00C"],
                                 "UNKNOWN-LEG-MODE", bad)
                self.assertEqual(
                    credited_fields("p3-only", "api-returns", verdict),
                    (), bad)

    def test_budgeted_only_malformed_modes_refuses_empty(self):
        # No observed leg staged at all: the budgeted set refuses
        # before the per-leg loop (empty-as-success stays closed).
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {})
            verdict = check_conformance(
                cell, _p3only_set(),
                [{"leg_id": "leg00B", "driver": "aead"}])
        self.assertEqual(verdict["verdict"], "NO-OBSERVED-LEGS")


class StampBoundaryTest(unittest.TestCase):
    """H-fix NC-B (stamp contract): the exercise counts are a
    driver stamp (planned stimulus), not proof traffic flowed —
    credit always requires the verdict conjunction here AND the
    budget/validity conjunction at coordinator wiring (U-INT4).
    Documents + pins the boundary; no behavior change."""

    def test_stamp_alone_never_credits(self):
        # An aead-stamped verdict with no traffic anywhere still
        # requires every conjunct this function enforces: drop any
        # one and credit vanishes.
        stamped = {"verdict": "CONFORMANT", "isolated": True,
                   "budgeted": True,
                   "exercised": {"aead_rows": 1, "setkey_rows": 1}}
        self.assertEqual(
            credited_fields("p3-only", "api-returns", stamped), ("p3",))
        for drop in ({"verdict": "UNPROVEN-GATE"}, {"isolated": False},
                     {"budgeted": False},
                     {"exercised": {"aead_rows": 0, "setkey_rows": 1}}):
            weakened = dict(stamped, **drop)
            self.assertEqual(
                credited_fields("p3-only", "api-returns", weakened),
                (), drop)

    def test_stamp_only_cell_documents_wiring_conjunct(self):
        # Tier-1 NC-B probe shape verbatim: a staged cell holding
        # only the loader evidence line plus an aead-stamped
        # observed leg — no traffic anywhere in the cell. The
        # receipt conforms and stamps aead_rows 1 (the stamp is
        # trusted at this layer by design); the docstring contract
        # pins that U-INT4 wiring must still conjoin budget PASS +
        # leg validity before treating p3 as measured.
        line = ("kryprobe_perf_fields: config=p3-only "
                "profile=api-returns aead_len_ok=1 setkey_ok=0 "
                "tfm_flags_present=0\n")
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {"leg00B": line})
            verdict = check_conformance(
                cell, _p3only_set(),
                [{"leg_id": "leg00A", "mode": "disabled",
                  "driver": "aead"},
                 {"leg_id": "leg00B", "mode": "aggregation",
                  "driver": "aead"}])
        self.assertEqual(verdict["verdict"], "CONFORMANT")
        self.assertEqual(verdict["exercised"],
                         {"aead_rows": 1, "setkey_rows": 1})
        self.assertEqual(
            credited_fields("p3-only", "api-returns", verdict), ("p3",))


class InventoryMechanismTest(unittest.TestCase):
    """m-5 (oracle-shares-table-with-product): the aggregate capture
    inventory is mechanically checked against the BPF sources at test
    time — every inventoried program names a real BPF program
    function, every inventoried gate names a real config word — so a
    committed table drift fails here, not in a receipt."""

    @classmethod
    def setUpClass(cls):
        cls.root = HERE.parent.parent
        cls.bpf_src = (cls.root / "crates/bpf-kcrypto/src/bin/kcrypto.rs"
                       ).read_text()
        cls.kconfig_src = (cls.root / "crates/kryprobe-abi/src/kcrypto_agg.rs"
                           ).read_text()
        cls.lcfg_src = (cls.root / "crates/kryprobe-privilege/src/"
                        "kcrypto_lifecycle/profile.rs").read_text()

    def test_agg_programs_name_real_bpf_programs(self):
        programs = set(re.findall(r"^    (kcrypto_\w+),$", self.bpf_src, re.M))
        self.assertTrue(programs, "BPF program extraction must not be empty")
        for field, inv in FIELD_AGG_CAPTURE.items():
            for program in inv["programs"]:
                self.assertIn(program, programs,
                              f"{field} inventories {program} which names "
                              "no BPF program function")

    def test_agg_gates_name_real_config_words(self):
        for field, inv in FIELD_AGG_CAPTURE.items():
            for gate in inv["gates"]:
                self.assertIn(f"pub {gate}", self.kconfig_src,
                              f"{field} inventories {gate} which names "
                              "no KConfig word")

    def test_lifecycle_gates_name_real_config_words(self):
        for field, inv in FIELD_LIFECYCLE_CAPTURE.items():
            for gate in inv["gates"]:
                self.assertIn(gate, self.lcfg_src,
                              f"{field} inventories {gate} which names "
                              "no LCFG word")


class TwinTest(unittest.TestCase):
    def test_contract_matches_pinned_json(self):
        pinned = json.loads((HERE / "fields-twin.json").read_text())
        self.assertEqual(twin_contract(), pinned)


if __name__ == "__main__":
    unittest.main()
