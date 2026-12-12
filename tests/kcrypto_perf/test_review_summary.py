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
import time
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(HERE))

import test_archive_verify as archive  # noqa: E402
import test_judge as fixture  # noqa: E402
import test_m1 as m1builders  # noqa: E402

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


def _seal_observed_v4(work):
    """Seal one D/C pair cell with full C-side observed evidence.

    The B leg carries a measured-consistent driver summary plus
    the successor-consistent report/ctx/miss operands, so it
    judges the v3 provisional pre-gate + truth equation end to
    end. Returns (cell, v4, v3, truth, observed): the v3 twin
    shares the seal (same sha), proving v4 keeps every v3
    successor gate with only the epoch stamp changed."""
    v4 = _measured_manifest()
    v3 = archive._v3_manifest()
    if v3["_manifest_sha256"] != v4["_manifest_sha256"]:
        raise AssertionError("v3/v4 seal twin diverged")
    entry = archive._cd_entry(v4)
    legs = archive.CLI.gen_legs(entry, v4, "set", n_pairs=1)
    if legs[0]["mode"] != "disabled" \
            or legs[1]["mode"] != "aggregation" \
            or legs[0]["threads"] != 1:
        raise AssertionError("M1 cd fixture moved; review shape")
    ops_total = 100
    # Flat-7.x truth oracle: 2*ops + alloc, alloc = threads = 1.
    truth, misses = 2 * ops_total + 1, 2
    observed = truth - misses
    summaries = [
        dict(fixture._summary(), size=4096, ops_total=12,
             offered=12),
        dict(fixture._summary(), size=4096, ops_total=ops_total,
             offered=ops_total),
    ]
    with patch.object(fixture, "_summary", side_effect=summaries):
        cell = archive._sealed_m1_cell(work, v4, entry, legs)
    report = m1builders._api_report(observed, misses, 0)
    for counter in report["coverage"]["aggregate_counts"][
            "counters"]:
        if counter["name"] == "predrop_destroy_skip":
            # Single-thread legs pin destroy_skip == 1.
            counter["value"] = 1
    legs_dir = cell / "legs"
    (legs_dir / "leg00B-report.json").write_text(json.dumps(report))
    (legs_dir / "leg00B-capture.stderr.log").write_text(
        m1builders._ctx_line(3, observed, observed)
        + m1builders._miss_line(9, misses))
    (legs_dir / "leg00B-capture-rc.txt").write_text("capture_rc=0\n")
    names = [str(path.relative_to(cell)) for path in cell.rglob("*")
             if path.is_file() and path.name != "SHA256SUMS"]
    archive.CLI.krecept.seal_artifacts(cell, names, writers_done=True)
    return cell, v4, v3, truth, observed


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

    def test_enormous_t_end_invalid_without_raise(self):
        # A 400-digit t_end is a named invalid verdict,
        # never OverflowError out of the window compare.
        result = disabled_leg({"t_end_ns": 10**400})
        self.assertFalse(result["valid"], result)
        self.assertTrue(any("window" in reason
                            for reason in result["reasons"]),
                        result["reasons"])

    def test_exact_one_ms_window_deviation_passes(self):
        # The rule refuses iff strictly over 0.001s: an
        # exact 1ms deviation (1e6 ns) still passes.
        end = fixture._summary()["t_meas_start_ns"] \
            + 30_000_000_000 + 1_000_000
        result = disabled_leg({"t_end_ns": end})
        self.assertTrue(result["valid"], result)

    def test_just_over_one_ms_window_deviation_fails(self):
        end = fixture._summary()["t_meas_start_ns"] \
            + 30_000_000_000 + 1_000_001
        result = disabled_leg({"t_end_ns": end})
        self.assertFalse(result["valid"], result)
        self.assertTrue(any("window" in reason
                            for reason in result["reasons"]),
                        result["reasons"])

    def test_giant_t_end_either_sign_invalid_without_raise(self):
        # A 4300-digit t_end passes JSON decoding (exactly
        # at the conversion cap); the negative sign pushes
        # the derived delta to 4301 digits, past the cap,
        # so the old reason format raised ValueError
        # instead of judging invalid. Both signs are named
        # invalid verdicts with a bounded window reason,
        # never a raise.
        for label, t_end in (("+", 10**4300 - 1),
                             ("-", -(10**4300 - 1))):
            with self.subTest(sign=label):
                result = disabled_leg({"t_end_ns": t_end})
                self.assertFalse(result["valid"], result)
                reasons = [reason for reason in result["reasons"]
                           if "window" in reason]
                self.assertTrue(reasons, result["reasons"])
                for reason in reasons:
                    self.assertLess(len(reason), 1000, reason)
                    self.assertIn(f"{label}<int ~", reason, reason)
                    self.assertIn("bits>", reason, reason)

    def test_fractional_window_over_one_ms_refused(self):
        # No truncation: |29.999 - 30.0000000005|s =
        # 1,000,000.5ns > 1e6 ns, so the strict §1 rule
        # refuses (the old int() window accepted it).
        end = fixture._summary()["t_meas_start_ns"] \
            + 29_999_000_000
        result = disabled_leg({"t_end_ns": end,
                               "meas_window_s": 30.0000000005})
        self.assertFalse(result["valid"], result)
        self.assertTrue(any("window" in reason
                            for reason in result["reasons"]),
                        result["reasons"])

    def test_lowered_digit_cap_huge_t_end_invalid_without_raise(self):
        # Under a lowered int-string cap (640), a 640-digit t_end
        # still parses, but the derived delta has 641 digits — the
        # old fixed-threshold reason format str()-ed it and raised
        # ValueError instead of judging invalid. Both signs are
        # named invalid verdicts with a bounded window reason,
        # never a raise. The cap is restored even on failure.
        previous = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            for label, t_end in (("+", 10**640 - 1),
                                 ("-", -(10**640 - 1))):
                with self.subTest(sign=label):
                    result = disabled_leg({"t_end_ns": t_end})
                    self.assertFalse(result["valid"], result)
                    reasons = [reason for reason in result["reasons"]
                               if "window" in reason]
                    self.assertTrue(reasons, result["reasons"])
                    for reason in reasons:
                        self.assertLess(len(reason), 1000, reason)
                        self.assertIn(f"{label}<int ~", reason, reason)
                        self.assertIn("bits>", reason, reason)
        finally:
            sys.set_int_max_str_digits(previous)

    def test_disabled_digit_cap_huge_t_end_bounded_without_raise(self):
        # With the digit cap disabled, str() never raises — but
        # the reason must still stay bounded, not embed 5000
        # digits. The cap is restored even on failure.
        previous = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(0)
        try:
            for label, t_end in (("+", 10**5000 - 1),
                                 ("-", -(10**5000 - 1))):
                with self.subTest(sign=label):
                    result = disabled_leg({"t_end_ns": t_end})
                    self.assertFalse(result["valid"], result)
                    reasons = [reason for reason in result["reasons"]
                               if "window" in reason]
                    self.assertTrue(reasons, result["reasons"])
                    for reason in reasons:
                        self.assertLess(len(reason), 1000, reason)
                        self.assertIn(f"{label}<int ~", reason, reason)
                        self.assertIn("bits>", reason, reason)
        finally:
            sys.set_int_max_str_digits(previous)

    def test_default_digit_cap_multithousand_digit_both_signs(self):
        # Default cap: a multi-thousand-digit t_end of either
        # sign is an invalid window verdict with a bounded
        # reason — and a small delta still renders exactly in
        # the reason.
        for label, t_end in (("+", 10**4000 - 1),
                             ("-", -(10**4000 - 1))):
            with self.subTest(sign=label):
                result = disabled_leg({"t_end_ns": t_end})
                self.assertFalse(result["valid"], result)
                reasons = [reason for reason in result["reasons"]
                           if "window" in reason]
                self.assertTrue(reasons, result["reasons"])
                for reason in reasons:
                    self.assertLess(len(reason), 1000, reason)
                    self.assertIn(f"{label}<int ~", reason, reason)
                    self.assertIn("bits>", reason, reason)
        end = fixture._summary()["t_meas_start_ns"] + 1_000_000_000
        result = disabled_leg({"t_end_ns": end})
        self.assertFalse(result["valid"], result)
        self.assertTrue(any("derived 1000000000ns" in reason
                            for reason in result["reasons"]),
                        result["reasons"])

    def test_million_digit_t_end_rejected_fast(self):
        # The re-gate's 1,000,001-digit input with the cap
        # disabled: invalid, fast, bucket-carrying reason. The
        # O(1) bucket formats in microseconds; the ~1.6 s
        # end-to-end cost is the sealed fixture's own JSON
        # round-trip of the 1M-digit int (serde, not verdict
        # logic — profiled, this box), so the <5 s bound
        # keeps ~3x headroom instead of claiming the 0.66 s
        # pre-regression baseline the serde floor cannot earn.
        previous = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(0)
        try:
            start = time.monotonic()
            result = disabled_leg({"t_end_ns": -(10**1000000)})
            elapsed = time.monotonic() - start
        finally:
            sys.set_int_max_str_digits(previous)
        self.assertFalse(result["valid"], result)
        reasons = [reason for reason in result["reasons"]
                   if "window" in reason]
        self.assertTrue(reasons, result["reasons"])
        for reason in reasons:
            self.assertLess(len(reason), 1000, reason)
            self.assertIn("-<int ~", reason, reason)
            self.assertIn("bits>", reason, reason)
        self.assertLess(elapsed, 5, elapsed)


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


class V4SuccessorObservedLeg(unittest.TestCase):
    """v4 runs every v3 successor gate on observed legs: the
    C-side leg judges the provisional pre-gate + truth
    equation end to end under both epochs — V2-stamped on v4,
    V1-stamped on v3."""

    def test_v4_observed_c_leg_valid_with_successor_receipt(self):
        with tempfile.TemporaryDirectory() as work:
            cell, v4, v3, truth, observed = _seal_observed_v4(work)
            for manifest, rules in ((v4, V2), (v3, V1)):
                result = archive.CLI.verify_cell(
                    cell, manifest, check_imported=True)
                self.assertTrue(result["seal_ok"])
                self.assertEqual(result.get("errors"), [],
                                 result.get("errors"))
                leg = next(row for row in result["legs"]
                           if row["leg_id"] == "leg00B")
                self.assertTrue(leg["valid"], leg)
                self.assertEqual(leg["verdict_rules"], rules, leg)
                self.assertTrue(leg.get("successor_epoch"), leg)
                self.assertEqual(leg.get("successor", {}).get("truth"),
                                 truth, leg)
                self.assertEqual(
                    leg.get("successor", {}).get("observed"),
                    observed, leg)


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
