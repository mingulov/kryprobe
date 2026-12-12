# SPDX-License-Identifier: GPL-3.0-or-later
"""QA #22 recorded-summary verdict rules, promoted to the measured epoch.

Source: the pr-22 characterization patch
(``reviews/v0.3.0/22-measurement-summary/measurement-summary.patch``),
8 methods with their original names. Promoted onto measured-epoch
fixtures (M1 ``manifest_version 4``): each rejection now also asserts
the reason substring the v2 rule reports, and explicit legacy-pinning
tests record what the v1 rules still accept (filed verdicts are never
rewritten). Also carries the M1 v4 loader tests and the QA #11
negative control (successor-checker boundaries stay exactly as
today — #11 is out of v0.4.0 per owner decision 6).
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(HERE))

import test_archive_verify as archive  # noqa: E402
import test_judge as fixture  # noqa: E402

V1 = "kcrypto-perf-verdicts/v1"
V2 = "kcrypto-perf-verdicts/v2"


def _measured_manifest():
    """In-memory measured-epoch M1 manifest (v3 shape + v4 epoch)."""
    manifest = archive._v3_manifest()
    manifest["manifest_version"] = 4
    manifest["global"]["verdict_rules"] = V2
    return manifest


def disabled_leg(case, manifest=None, drop=()):
    """Judge the disabled side's summary against the M1 manifest (pr-22
    shape + epoch selector). ``drop`` removes summary keys outright
    (a dict update cannot express a missing member)."""
    if manifest is None:
        manifest = _measured_manifest()
    entry = archive._cd_entry(manifest)
    legs = archive.CLI.gen_legs(entry, manifest, "set", n_pairs=1)
    if entry["id"] != "m1-P-4K-single-cd" or legs[0]["size"] != 4096:
        raise AssertionError("M1 v3 fixture moved; review the requested shape")
    summary = dict(fixture._summary(), size=4096, ops_total=12,
                   offered=12)
    summary.update(case)
    for key in drop:
        del summary[key]
    with tempfile.TemporaryDirectory() as work:
        # Vary only the fixture generator, not the real reader or verifier.
        with patch.object(fixture, "_summary",
                          side_effect=[{**summary}, summary]):
            cell = archive._sealed_m1_cell(work, manifest, entry, legs)
        result = archive.CLI.verify_cell(cell, manifest,
                                         check_imported=True)
        if not result["seal_ok"]:
            raise AssertionError("unexpected fixture consistency failure")
        if result["errors"]:
            return {"valid": False, "reasons": result["errors"]}
        leg = next(row for row in result["legs"]
                   if row["leg_id"] == "leg00A")
        # No observer report is supplied for B. Never claim a valid pair.
        if any(row["valid"] for row in result["legs"]
               if row["leg_id"] == "leg00B"):
            raise AssertionError("unexpected observer-side acceptance")
        return leg


class RecordedSummary(unittest.TestCase):
    """The 8 pr-22 methods, promoted onto measured-epoch fixtures."""

    def assert_rejected(self, change, reasons=(), **kwargs):
        result = disabled_leg(change, **kwargs)
        self.assertFalse(
            result["valid"],
            f"inconsistent summary was accepted: {change}")
        self.assertTrue(result["reasons"])
        for want in reasons:
            self.assertTrue(any(want in reason
                                for reason in result["reasons"]),
                            result["reasons"])
        return result

    def test_control_matching_driver(self):
        result = disabled_leg({})
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["stats"]["n"], 4)
        self.assertEqual(result["verdict_rules"], V2, result)

    def test_control_wrong_thread_count(self):
        self.assert_rejected({"threads": 2}, reasons=("threads",))

    def test_control_driver_failure(self):
        self.assert_rejected({"rc": 1, "fails": 1}, reasons=("rc",))

    def test_control_consistent_short_window(self):
        end = fixture._summary()["t_meas_start_ns"] + 1_000_000_000
        self.assert_rejected({"t_end_ns": end, "meas_window_s": 1.0},
                             reasons=("timing",))

    def test_one_second_recorded_as_thirty(self):
        end = fixture._summary()["t_meas_start_ns"] + 1_000_000_000
        self.assert_rejected({"t_end_ns": end}, reasons=("window",))

    def test_64_bytes_recorded_for_4096_byte_leg(self):
        self.assert_rejected({"size": 64}, reasons=("size",))

    def test_different_driver_class(self):
        self.assert_rejected({"class": "aead"}, reasons=("class",))

    def test_failure_count_conflicts_with_success(self):
        self.assert_rejected({"fails": 1}, reasons=("fails",))


class LegacyPins(unittest.TestCase):
    """V1 rules keep accepting what v1 always accepted on M1 v3 (and
    M1 v2, which stays legacy — only v4 judges measured)."""

    def assert_accepted(self, change, manifest, **kwargs):
        result = disabled_leg(change, manifest=manifest, **kwargs)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["verdict_rules"], V1, result)
        return result

    def test_legacy_short_window_recorded_as_thirty_accepted(self):
        end = fixture._summary()["t_meas_start_ns"] + 1_000_000_000
        self.assert_accepted({"t_end_ns": end},
                             archive._v3_manifest())

    def test_legacy_size_mismatch_accepted(self):
        self.assert_accepted({"size": 64}, archive._v3_manifest())

    def test_legacy_class_mismatch_accepted(self):
        self.assert_accepted({"class": "aead"}, archive._v3_manifest())

    def test_legacy_fails_conflict_accepted(self):
        self.assert_accepted({"fails": 1}, archive._v3_manifest())

    def test_legacy_negative_fails_accepted(self):
        self.assert_accepted({"fails": -1}, archive._v3_manifest())

    def test_legacy_m1v2_size_mismatch_accepted(self):
        # M1 manifest_version 2 is the legacy final matrix, NOT the
        # measured epoch (measured needs M1 v4).
        self.assert_accepted({"size": 64}, archive._v2_manifest())

    def test_legacy_missing_t_end_accepted(self):
        self.assert_accepted({}, archive._v3_manifest(),
                             drop=("t_end_ns",))

    def test_legacy_mistyped_t_end_accepted(self):
        self.assert_accepted(
            {"t_end_ns": str(fixture._summary()["t_end_ns"])},
            archive._v3_manifest())


class MeasuredExtras(unittest.TestCase):
    """V2 summary rules with no pr-22 counterpart (fails tail +
    t_end strictness)."""

    def test_negative_failure_count_rejected(self):
        result = disabled_leg({"fails": -1})
        self.assertFalse(result["valid"], result)
        self.assertTrue(any("fails" in reason
                            for reason in result["reasons"]),
                        result["reasons"])

    def test_missing_t_end_rejected(self):
        result = disabled_leg({}, drop=("t_end_ns",))
        self.assertFalse(result["valid"], result)
        self.assertTrue(any("t_end_ns" in reason
                            for reason in result["reasons"]),
                        result["reasons"])

    def test_mistyped_t_end_rejected(self):
        result = disabled_leg(
            {"t_end_ns": str(fixture._summary()["t_end_ns"])})
        self.assertFalse(result["valid"], result)
        self.assertTrue(any("t_end_ns" in reason
                            for reason in result["reasons"]),
                        result["reasons"])


class M1ManifestV4Tests(unittest.TestCase):
    """M1 loader accepts {1, 2, 3, 4} type-strict; v4 requires the v2
    rules id AND carries the expected_programs pin forward."""

    def _v4_doc(self):
        doc = json.loads((HERE / "cells-m1-v3.json").read_text())
        doc["manifest_version"] = 4
        doc["global"]["verdict_rules"] = V2
        return doc

    def _write(self, doc):
        path = Path(tempfile.mkdtemp()) / "m1.json"
        path.write_text(json.dumps(doc))
        return path

    def test_v4_loads(self):
        manifest = archive.CLI.km1manifest.load_manifest(
            self._write(self._v4_doc()))
        self.assertEqual(manifest["manifest_version"], 4)
        self.assertIn("_manifest_sha256", manifest)

    def test_v4_requires_rules_id(self):
        doc = self._v4_doc()
        del doc["global"]["verdict_rules"]
        with self.assertRaisesRegex(
                archive.CLI.km1manifest.InputError, "verdict_rules"):
            archive.CLI.km1manifest.load_manifest(self._write(doc))

    def test_v4_rejects_wrong_rules_id(self):
        doc = self._v4_doc()
        doc["global"]["verdict_rules"] = V1
        with self.assertRaisesRegex(
                archive.CLI.km1manifest.InputError, "verdict_rules"):
            archive.CLI.km1manifest.load_manifest(self._write(doc))

    def test_v4_requires_lane_pin(self):
        doc = self._v4_doc()
        del doc["global"]["expected_programs"]
        with self.assertRaisesRegex(
                archive.CLI.km1manifest.InputError,
                "expected_programs"):
            archive.CLI.km1manifest.load_manifest(self._write(doc))

    def test_v4_rejects_zero_lane_pin(self):
        doc = self._v4_doc()
        doc["global"]["expected_programs"] = 0
        with self.assertRaisesRegex(
                archive.CLI.km1manifest.InputError,
                "expected_programs"):
            archive.CLI.km1manifest.load_manifest(self._write(doc))

    def test_version_five_refused(self):
        doc = self._v4_doc()
        doc["manifest_version"] = 5
        with self.assertRaises(archive.CLI.km1manifest.InputError):
            archive.CLI.km1manifest.load_manifest(self._write(doc))

    def test_real_cells_m1_v4_end_to_end(self):
        manifest = archive.CLI.km1manifest.load_manifest(
            HERE / "cells-m1-v4.json")
        result = disabled_leg({}, manifest=manifest)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["verdict_rules"], V2, result)

    def test_real_cells_m1_v3_stays_legacy(self):
        manifest = archive.CLI.km1manifest.load_manifest(
            HERE / "cells-m1-v3.json")
        result = disabled_leg({}, manifest=manifest)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["verdict_rules"], V1, result)


class SuccessorCheckerBoundaryUnchanged(unittest.TestCase):
    """QA #11 negative control: #11 stays OUT of v0.4.0 (owner
    decision 6 — no successorvalidity change). These three
    checker-boundary behaviors are pinned exactly as today: two
    exceptions and one acceptance."""

    def test_null_ledger_raises(self):
        with self.assertRaises(AttributeError):
            archive.CLI.ksucc.check_successor_m_leg(
                {"ledger": None}, {}, miss_delta=0, truth=0)

    def test_nondecimal_digit_raises(self):
        # U+00B2 isdigit() is True but int() refuses it.
        with self.assertRaises(ValueError):
            archive.CLI.ksucc.check_successor_leg(
                observed=10, truth=10, report_misses=0,
                stderr_miss_delta=0, ktot_gap=0, programs="²",
                expected_programs=9)

    def test_floating_expected_count_accepted(self):
        # 9 == 9.0, so the pin comparison holds: no reasons.
        self.assertEqual(
            archive.CLI.ksucc.check_successor_leg(
                observed=10, truth=10, report_misses=0,
                stderr_miss_delta=0, ktot_gap=0, programs=9,
                expected_programs=9.0), [])


if __name__ == "__main__":
    unittest.main()
