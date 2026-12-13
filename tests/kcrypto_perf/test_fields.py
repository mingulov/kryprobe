#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Harness tests for the v0.5.0 perf field configs (Task H1).

Selector genuinely isolates (per-config capture-set proof), the v050
manifest validates, and the conformance judge accepts known-good and
rejects known-bad receipt fixtures. Run: python3 -B -m unittest
discover -s tests/kcrypto_perf -p 'test_*.py' (CI: .github/workflows/ci.yml).
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "scripts"))

from kcrypto_perf.fields import (CONFIGS, FIELD_AGG_CAPTURE,
                                 FIELD_LIFECYCLE_CAPTURE, FieldConfigError,
                                 check_conformance, evidence_line,
                                 isolation_verdict, mask_for, parse_config,
                                 parse_evidence_line, twin_contract,
                                 validate_v050_manifest)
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
            "field_config": "p2-only"}


def _legs_tsv_rows():
    return [{"leg_id": "leg00A", "mode": "disabled"},
            {"leg_id": "leg00B", "mode": "aggregation"}]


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
        self.assertEqual(verdict["legs"]["leg00A"], "BASELINE-NO-OBSERVER")
        self.assertEqual(verdict["legs"]["leg00B"], "CONFORMANT")

    def test_resolved_gate_may_read_zero(self):
        # A resolved gate reading 0 is an honest unproven-layout leg,
        # never a mismatch (the rows render unknown, the receipt
        # records it).
        with tempfile.TemporaryDirectory() as tmp:
            cell = _stage_cell(Path(tmp), {
                "leg00B": "kryprobe_perf_fields: config=p2-only "
                          "profile=api-returns aead_len_ok=0 setkey_ok=0 "
                          "tfm_flags_present=0\n"})
            verdict = check_conformance(cell, _p2only_set(), _legs_tsv_rows())
        self.assertEqual(verdict["verdict"], "CONFORMANT")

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


class TwinTest(unittest.TestCase):
    def test_contract_matches_pinned_json(self):
        pinned = json.loads((HERE / "fields-twin.json").read_text())
        self.assertEqual(twin_contract(), pinned)


if __name__ == "__main__":
    unittest.main()
