# SPDX-License-Identifier: GPL-3.0-or-later
"""QA #19 measurement-ledger verdict rules, promoted to the measured epoch.

Source: the pr-19 characterization patch
(``reviews/v0.3.0/19-measurement-ledger/measurement-ledger.patch``),
9 methods with their original names. Promoted onto measured-epoch
fixtures (frozen ``manifest_version 2``): each rejection now also
asserts the reason substring the v2 rule reports, and explicit
legacy-pinning tests record what the v1 rules still accept (filed
verdicts are never rewritten). Synthetic driver data only. No
driver, observer or guest is launched.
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

import test_judge as fixture  # noqa: E402
import test_manifest as manifest_fixture  # noqa: E402

V1 = "kcrypto-perf-verdicts/v1"
V2 = "kcrypto-perf-verdicts/v2"


def _measured_manifest():
    """In-memory measured-epoch manifest (frozen v2, no M1 schema)."""
    return {**fixture._manifest(), "manifest_version": 2}


def _legacy_manifest():
    """In-memory legacy manifest (no version key, like all old tests)."""
    return fixture._manifest()


def verify(*, summary=None, csv=None, manifest=None, drop=()):
    """Seal one two-leg cell and judge it (A varies, B is a control).

    ``drop`` removes summary keys from the A leg outright (a dict
    update cannot express a missing member)."""
    if manifest is None:
        manifest = _measured_manifest()
    baseline = dict(fixture._summary(), ops_total=12, offered=12)
    a = {**baseline, **(summary or {})}
    for key in drop:
        a.pop(key, None)
    rows = fixture._csv()
    with tempfile.TemporaryDirectory() as work:
        # Patch the fixture generators, never the product judge or its readers.
        with patch.object(fixture, "_summary",
                          side_effect=[a, baseline]), \
             patch.object(fixture, "_csv", side_effect=[
                 rows if csv is None else csv, rows]):
            cell = fixture._sealed_cell(
                work, manifest_sha=manifest["_manifest_sha256"])
        result = fixture.CLI.verify_cell(cell, manifest)
        if not result["seal_ok"]:
            raise AssertionError("unexpected test fixture seal failure")
        return result


def evaluate(*, summary=None, csv=None, manifest=None):
    """Judge one cell and form its pair (pr-19 shape)."""
    result = verify(summary=summary, csv=csv, manifest=manifest)
    if result["errors"]:
        return {"valid": False, "reasons": result["errors"]}
    return fixture.CLI.form_pairs([result])[0]


def asynchronous(sequence, measured=True):
    """Judge one async leg directly (pr-19 shape + epoch selector)."""
    spec = dict(fixture._leg_dict(), cls="P-ASYNC", driver="async",
                size=16)
    summary = dict(fixture._summary(), size=16, rows_meas=4)
    summary["class"] = "async"
    csv = "seq,phase,op,dt_ns\n" + "".join(
        f"{seq},meas,go,100\n" for seq in sequence)
    with tempfile.TemporaryDirectory() as work:
        fixture._write_leg(work, spec["leg_id"], summary, csv)
        return fixture.CLI.judge_leg(Path(work), spec, "7.0.14",
                                     fixture.WINDOWS, measured=measured)


def full_details_leg(drop=(), measured=True):
    """Judge one full-details leg directly (it reads ops_total past
    R19, so a missing member is a KeyError probe)."""
    spec = dict(fixture._leg_dict(), mode="full-details")
    summary = dict(fixture._summary(), ops_total=12, offered=12)
    for key in drop:
        del summary[key]
    with tempfile.TemporaryDirectory() as work:
        fixture._write_leg(work, spec["leg_id"], summary,
                           fixture._csv())
        # A parseable lifecycle report: without it the leg
        # refuses at the report gate before ever reading
        # ops_total, and the KeyError probe would be vacuous.
        receipt = {"kind": "session_receipt", "verdict": {},
                   "truncated": False, "admitted": 0, "emitted": 0,
                   "unfinished": 0, "loss": {}}
        (Path(work) / "legs"
         / f"{spec['leg_id']}-report.jsonl").write_text(
             json.dumps(receipt) + "\n")
        return fixture.CLI.judge_leg(Path(work), spec, "7.0.14",
                                     fixture.WINDOWS, measured=measured)


def bulk_leg(summary, measured=True):
    """Judge one disabled bulk leg directly (R22 covers bulk too)."""
    with tempfile.TemporaryDirectory() as work:
        fixture._write_leg(work, "leg05B", summary)
        leg = fixture._leg_dict("leg05B", "B", bulk=1)
        return fixture.CLI.judge_leg(Path(work), leg, "7.0.14",
                                     fixture.WINDOWS, measured=measured)


class MeasurementLedger(unittest.TestCase):
    """The 9 pr-19 methods, promoted onto measured-epoch fixtures."""

    def assert_leg_unusable(self, *, summary=None, csv=None,
                            reasons=()):
        result = verify(summary=summary, csv=csv)
        self.assertEqual(result.get("errors"), [], result.get("errors"))
        leg = next(row for row in result["legs"]
                   if row["leg_id"] == "leg00A")
        self.assertFalse(leg["valid"], leg)
        for want in reasons:
            self.assertTrue(any(want in reason
                                for reason in leg["reasons"]),
                            leg["reasons"])
        pair = fixture.CLI.form_pairs([result])[0]
        self.assertFalse(pair["valid"], pair)
        return result

    def test_control_measured_rate_can_differ_from_total(self):
        result = verify()
        self.assertEqual(result.get("errors"), [], result.get("errors"))
        for leg in result["legs"]:
            self.assertTrue(leg["valid"], leg)
            self.assertEqual(leg["verdict_rules"], V2, leg)
        pair = fixture.CLI.form_pairs([result])[0]
        self.assertTrue(pair["valid"], pair)
        self.assertEqual(pair["ratios"],
                         {"throughput": 1.0, "p50": 1.0, "p99": 1.0})
        self.assertEqual(pair["verdict_rules"], V2, pair)

    def test_control_disagreeing_row_count(self):
        self.assert_leg_unusable(summary={"rows_meas": 9},
                                 reasons=("rows_meas",))

    def test_control_async_unique_unordered_sequence(self):
        leg = asynchronous([2, 0, 3, 1])
        self.assertTrue(leg["valid"], leg)
        self.assertEqual(leg["stats"]["n"], 4)
        self.assertEqual(leg["verdict_rules"], V2, leg)

    def test_four_roundtrips_do_not_support_eight_operations(self):
        self.assert_leg_unusable(summary={"ops_meas": 8},
                                 reasons=("ops_meas",))

    def test_measurement_cannot_include_warmup(self):
        rows = fixture._csv().replace(",meas,encrypt,",
                                      ",warm,encrypt,", 1)
        self.assert_leg_unusable(csv=rows, reasons=("phase",))

    def test_negative_component_not_hidden_in_positive_sum(self):
        rows = fixture._csv().replace("encrypt,1000",
                                      "encrypt,-1000")
        self.assert_leg_unusable(csv=rows, reasons=("dt_ns",))

    def test_empty_measurement_is_a_verdict_not_an_exception(self):
        self.assert_leg_unusable(
            summary={"ops_meas": 0, "rows_meas": 0},
            csv="seq,phase,op,dt_ns\n", reasons=("empty",))

    def test_no_ratio_when_baseline_is_zero(self):
        # A zero baseline is a valid leg with undefined ratios:
        # the PAIR is invalid (never ZeroDivisionError, never epsilon).
        rows = fixture._csv().replace("1000", "0").replace("2000", "0")
        result = verify(csv=rows)
        self.assertEqual(result.get("errors"), [], result.get("errors"))
        leg = next(row for row in result["legs"]
                   if row["leg_id"] == "leg00A")
        self.assertTrue(leg["valid"], leg)
        pair = fixture.CLI.form_pairs([result])[0]
        self.assertFalse(pair["valid"], pair)
        self.assertTrue(any("zero" in reason
                            for reason in pair["reasons"]),
                        pair["reasons"])

    def test_async_sequence_number_repeated(self):
        leg = asynchronous([2, 0, 2, 1])
        self.assertFalse(leg["valid"], leg)
        self.assertTrue(any("seq" in reason
                            for reason in leg["reasons"]),
                        leg["reasons"])


class LegacyPins(unittest.TestCase):
    """V1 rules keep accepting what v1 always accepted (filed verdicts
    stand); only the all-epoch crash guards change legacy outcomes
    (those inputs have no verdict today — they raise)."""

    def test_legacy_async_repeat_accepted(self):
        leg = asynchronous([2, 0, 2, 1], measured=False)
        self.assertTrue(leg["valid"], leg)
        self.assertEqual(leg["verdict_rules"], V1, leg)

    def test_legacy_ops_meas_mismatch_accepted(self):
        pair = evaluate(summary={"ops_meas": 8},
                        manifest=_legacy_manifest())
        self.assertTrue(pair["valid"], pair)
        self.assertEqual(pair["verdict_rules"], V1, pair)

    def test_legacy_warm_row_accepted(self):
        rows = fixture._csv().replace(",meas,encrypt,",
                                      ",warm,encrypt,", 1)
        pair = evaluate(csv=rows, manifest=_legacy_manifest())
        self.assertTrue(pair["valid"], pair)

    def test_legacy_negative_component_accepted(self):
        rows = fixture._csv().replace("encrypt,1000",
                                      "encrypt,-1000")
        pair = evaluate(csv=rows, manifest=_legacy_manifest())
        self.assertTrue(pair["valid"], pair)

    def test_legacy_empty_measurement_invalid(self):
        # All-epoch crash guard: invalid, never percentile() on empty.
        result = verify(summary={"ops_meas": 0, "rows_meas": 0},
                        csv="seq,phase,op,dt_ns\n",
                        manifest=_legacy_manifest())
        leg = next(row for row in result["legs"]
                   if row["leg_id"] == "leg00A")
        self.assertFalse(leg["valid"], leg)
        self.assertTrue(any("empty" in reason
                            for reason in leg["reasons"]),
                        leg["reasons"])

    def test_legacy_zero_baseline_invalid(self):
        # All-epoch crash guard: invalid pair, never ZeroDivisionError.
        rows = fixture._csv().replace("1000", "0").replace("2000", "0")
        pair = evaluate(csv=rows, manifest=_legacy_manifest())
        self.assertFalse(pair["valid"], pair)
        self.assertTrue(any("zero" in reason
                            for reason in pair["reasons"]),
                        pair["reasons"])


class MeasuredExtras(unittest.TestCase):
    """V2 rules with no pr-19 counterpart (R19 tail + R22 on bulk)."""

    def test_measured_ops_cannot_exceed_total(self):
        result = verify(summary={"ops_total": 2})
        leg = next(row for row in result["legs"]
                   if row["leg_id"] == "leg00A")
        self.assertFalse(leg["valid"], leg)
        self.assertTrue(any("ops_total" in reason
                            for reason in leg["reasons"]),
                        leg["reasons"])

    def test_legacy_ops_exceeding_total_accepted(self):
        pair = evaluate(summary={"ops_total": 2},
                        manifest=_legacy_manifest())
        self.assertTrue(pair["valid"], pair)

    def test_missing_ops_total_refused(self):
        # A missing total cannot satisfy ops_meas <= ops_total:
        # the disabled leg refuses (never silently passes) and
        # the full-details leg refuses (never KeyError).
        result = verify(drop=("ops_total",))
        leg = next(row for row in result["legs"]
                   if row["leg_id"] == "leg00A")
        self.assertFalse(leg["valid"], leg)
        self.assertTrue(any("ops_total" in reason
                            for reason in leg["reasons"]),
                        leg["reasons"])
        leg = full_details_leg(drop=("ops_total",))
        self.assertFalse(leg["valid"], leg)
        self.assertTrue(any("ops_total" in reason
                            for reason in leg["reasons"]),
                        leg["reasons"])

    def test_r19_first_failure_precedence(self):
        # Detail-spec §1 order: the phase gate beats every
        # later R19 check, and the negative-component check
        # beats the trips/ops_total tail.
        rows = fixture._csv().replace(",meas,encrypt,",
                                      ",warm,encrypt,", 1)
        rows = rows.replace("decrypt,2000", "decrypt,-2000", 1)
        result = verify(summary={"ops_meas": 8, "ops_total": 1},
                        csv=rows)
        leg = next(row for row in result["legs"]
                   if row["leg_id"] == "leg00A")
        self.assertFalse(leg["valid"], leg)
        self.assertEqual(len(leg["reasons"]), 1, leg["reasons"])
        self.assertIn("phase", leg["reasons"][0], leg["reasons"])
        rows = fixture._csv().replace("encrypt,1000",
                                      "encrypt,-1000")
        result = verify(summary={"ops_meas": 8, "ops_total": 1},
                        csv=rows)
        leg = next(row for row in result["legs"]
                   if row["leg_id"] == "leg00A")
        self.assertFalse(leg["valid"], leg)
        self.assertEqual(len(leg["reasons"]), 1, leg["reasons"])
        self.assertIn("dt_ns", leg["reasons"][0], leg["reasons"])

    def test_measured_async_gapped_sequence_accepted(self):
        # Seq uniqueness is contiguity-free: unique but
        # gapped sequence numbers are a valid measurement.
        leg = asynchronous([0, 1, 5, 9])
        self.assertTrue(leg["valid"], leg)
        self.assertEqual(leg["stats"]["n"], 4)
        self.assertEqual(leg["verdict_rules"], V2, leg)

    def test_measured_bulk_control_valid(self):
        leg = bulk_leg(fixture._summary())
        self.assertTrue(leg["valid"], leg)
        self.assertEqual(leg["verdict_rules"], V2, leg)

    def test_measured_bulk_size_mismatch_invalid(self):
        leg = bulk_leg(dict(fixture._summary(), size=65))
        self.assertFalse(leg["valid"], leg)
        self.assertTrue(any("size" in reason
                            for reason in leg["reasons"]),
                        leg["reasons"])

    def test_measured_bulk_fails_conflict_invalid(self):
        leg = bulk_leg(dict(fixture._summary(), fails=1))
        self.assertFalse(leg["valid"], leg)
        self.assertTrue(any("fails" in reason
                            for reason in leg["reasons"]),
                        leg["reasons"])


class EpochTests(unittest.TestCase):
    """Manifest-only epoch selection (no CLI flag): frozen v2 or M1
    v4 judge measured; everything else (incl. keyless test
    manifests) judges legacy."""

    M1_SCHEMA = "kryprobe-perf-campaign-m1/v1"

    def test_measured_epoch_unit_table(self):
        epoch = fixture.CLI._measured_epoch
        self.assertTrue(epoch({"manifest_version": 2}))
        self.assertTrue(epoch({"$schema": self.M1_SCHEMA,
                               "manifest_version": 4}))
        self.assertFalse(epoch({}))
        self.assertFalse(epoch({"manifest_version": 1}))
        self.assertFalse(epoch({"manifest_version": 3}))
        self.assertFalse(epoch({"$schema": self.M1_SCHEMA,
                                "manifest_version": 2}))
        self.assertFalse(epoch({"$schema": self.M1_SCHEMA,
                                "manifest_version": 3}))

    def test_successor_manifest_unit_table(self):
        succ = fixture.CLI._is_successor_manifest
        self.assertFalse(succ({}))
        self.assertFalse(succ({"manifest_version": 1}))
        self.assertFalse(succ({"manifest_version": 2}))
        self.assertTrue(succ({"manifest_version": 3}))
        self.assertTrue(succ({"manifest_version": 4}))


class VerdictRulesPropagation(unittest.TestCase):
    """Every verdict layer carries its rules id: legs and cells from
    the judging epoch, pairs from unanimous legs, sets from the
    bound manifest."""

    def test_cell_and_leg_carry_v2_when_measured(self):
        result = verify()
        self.assertEqual(result["verdict_rules"], V2, result)
        for leg in result["legs"]:
            self.assertEqual(leg["verdict_rules"], V2, leg)

    def test_cell_and_leg_carry_v1_when_legacy(self):
        result = verify(manifest=_legacy_manifest())
        self.assertEqual(result["verdict_rules"], V1, result)
        for leg in result["legs"]:
            self.assertEqual(leg["verdict_rules"], V1, leg)

    def _leg(self, leg_id, side, order, rules):
        leg = {"leg_id": leg_id, "side": side, "bulk": 0,
               "valid": True, "reasons": [], "order": order,
               "stats": {"throughput": 100.0, "p50_ns": 1,
                         "p99_ns": 2}}
        if rules is not None:
            leg["verdict_rules"] = rules
        return leg

    def test_pair_propagates_unanimous_rules(self):
        pairs = fixture.CLI.form_pairs(
            [{"legs": [self._leg("leg00A", "A", 0, V2),
                       self._leg("leg00B", "B", 1, V2)]}])
        self.assertTrue(pairs[0]["valid"], pairs[0])
        self.assertEqual(pairs[0]["verdict_rules"], V2, pairs[0])

    def test_pair_falls_back_to_v1_without_unanimous_stamps(self):
        pairs = fixture.CLI.form_pairs(
            [{"legs": [self._leg("leg00A", "A", 0, None),
                       self._leg("leg00B", "B", 1, None)]}])
        self.assertEqual(pairs[0]["verdict_rules"], V1, pairs[0])
        pairs = fixture.CLI.form_pairs(
            [{"legs": [self._leg("leg00A", "A", 0, V2),
                       self._leg("leg00B", "B", 1, V1)]}])
        self.assertEqual(pairs[0]["verdict_rules"], V1, pairs[0])

    def test_pair_requires_unanimous_v2_for_v2_stamp(self):
        # One stamped leg beside an unstamped leg is not
        # unanimous v2 evidence (the pair predates
        # versioning); the empty input stays pinned to v1.
        self.assertEqual(fixture.CLI._propagated_rules([]), V1)
        pairs = fixture.CLI.form_pairs(
            [{"legs": [self._leg("leg00A", "A", 0, V2),
                       self._leg("leg00B", "B", 1, None)]}])
        self.assertEqual(pairs[0]["verdict_rules"], V1, pairs[0])

    def test_cost_only_projection_carries_rules_stamp(self):
        manifest = fixture.CLI.kmanifest.load_manifest(
            HERE / "cells-v2.json")
        judged = fixture.CLI.judge_set(
            "perf-P-ASYNC-det-paced-7014",
            [{"cell": "c", "errors": [],
              "legs": [self._leg("leg00B", "B", 0, V2)]}],
            manifest)
        self.assertEqual(judged["verdict"], "ENVELOPE", judged)
        self.assertEqual(judged["legs"][0]["verdict_rules"], V2,
                         judged["legs"])

    def test_cost_only_measured_invalid_leg_flips_set(self):
        # F3 (final gate): in the measured epoch a leg carrying
        # outcome="invalid" (the verified Task-12 failure signal —
        # R19/R22 refuse before the observer stage, so no stats
        # exist to publish) flips the cost-only set to INVALID
        # naming the leg and its reasons.
        manifest = fixture.CLI.kmanifest.load_manifest(
            HERE / "cells-v2.json")
        bad = dict(self._leg("leg00B", "B", 0, V2), valid=False,
                   outcome="invalid",
                   reasons=["async seq=2 repeated (measured epoch "
                            "requires unique sequence numbers)"])
        judged = fixture.CLI.judge_set(
            "perf-P-ASYNC-det-paced-7014",
            [{"cell": "c", "errors": [], "legs": [bad]}],
            manifest)
        self.assertEqual(judged["verdict"], "INVALID", judged)
        self.assertTrue(any("leg00B" in reason
                            for reason in judged["reasons"]),
                        judged["reasons"])
        self.assertTrue(any("seq" in reason
                            for reason in judged["reasons"]),
                        judged["reasons"])

    def test_cost_only_legacy_invalid_leg_stays_envelope(self):
        # F3 pin: the legacy epoch never re-judges (filed R1/P9
        # verdicts stand) — the same invalid-signal leg still
        # yields ENVELOPE under cells.json.
        manifest = fixture.CLI.kmanifest.load_manifest(
            HERE / "cells.json")
        bad = dict(self._leg("leg00B", "B", 0, V1), valid=False,
                   outcome="invalid",
                   reasons=["async seq=2 repeated (measured epoch "
                            "requires unique sequence numbers)"])
        judged = fixture.CLI.judge_set(
            "perf-P-ASYNC-det-paced-7014",
            [{"cell": "c", "errors": [], "legs": [bad]}],
            manifest)
        self.assertEqual(judged["verdict"], "ENVELOPE", judged)

    def test_cost_only_healthy_envelope_both_epochs(self):
        # F3 pin: a healthy async leg (valid=False,
        # outcome="envelope", non-empty terminals reason — the
        # observed judge_leg shape) yields ENVELOPE in both
        # epochs; the gate keys on the outcome value, never the
        # bare valid flag or reason non-emptiness.
        for name, rules in (("cells-v2.json", V2),
                            ("cells.json", V1)):
            manifest = fixture.CLI.kmanifest.load_manifest(
                HERE / name)
            leg = dict(self._leg("leg00B", "B", 0, rules),
                       valid=False, outcome="envelope",
                       reasons=["async terminals unknown: "
                                "unfinished=0 terms={'done': 4}"])
            judged = fixture.CLI.judge_set(
                "perf-P-ASYNC-det-paced-7014",
                [{"cell": "c", "errors": [], "legs": [leg]}],
                manifest)
            self.assertEqual(judged["verdict"], "ENVELOPE", judged)

    def test_m1_diag_projection_carries_rules_stamp(self):
        entry = {"kind": "m1-612-ctx", "kernel": "6.12.111"}
        stamped = dict(self._leg("leg00B", "B", 0, V2),
                       mode="aggregation")
        judged = fixture.CLI.judge_m1_diag(
            "m1-diag-612-ctx", entry, {"legs": [stamped]})
        self.assertEqual(judged["leg"]["verdict_rules"], V2,
                         judged["leg"])

    def test_set_verdict_carries_manifest_epoch(self):
        v2 = fixture.CLI.kmanifest.load_manifest(HERE / "cells-v2.json")
        judged = fixture.CLI.judge_set(
            "perf-P-4K-agg-7014", [{"cell": "c", "errors": []}], v2)
        self.assertEqual(judged["verdict_rules"], V2, judged)
        v1 = fixture.CLI.kmanifest.load_manifest(HERE / "cells.json")
        judged = fixture.CLI.judge_set(
            "perf-P-4K-agg-7014", [{"cell": "c", "errors": []}], v1)
        self.assertEqual(judged["verdict_rules"], V1, judged)

    def test_m1_set_verdict_carries_manifest_epoch(self):
        v4 = fixture.CLI.km1manifest.load_manifest(
            HERE / "cells-m1-v4.json")
        entry = fixture.CLI.find_set(v4, "m1-P-4K-single-cd")
        judged = fixture.CLI.judge_m1_set(
            "m1-P-4K-single-cd", entry,
            [{"cell": "fake", "errors": []}], v4)
        self.assertEqual(judged["verdict_rules"], V2, judged)
        v3 = fixture.CLI.km1manifest.load_manifest(
            HERE / "cells-m1-v3.json")
        entry = fixture.CLI.find_set(v3, "m1-P-4K-single-cd")
        judged = fixture.CLI.judge_m1_set(
            "m1-P-4K-single-cd", entry,
            [{"cell": "fake", "errors": []}], v3)
        self.assertEqual(judged["verdict_rules"], V1, judged)

    def test_m1_diag_propagates_leg_rules(self):
        entry = {"kind": "m1-612-ctx", "kernel": "6.12.111"}
        stamped = dict(self._leg("leg00B", "B", 0, V2),
                       mode="aggregation")
        judged = fixture.CLI.judge_m1_diag(
            "m1-diag-612-ctx", entry, {"legs": [stamped]})
        self.assertEqual(judged["verdict_rules"], V2, judged)
        judged = fixture.CLI.judge_m1_diag(
            "m1-diag-612-ctx", entry, {"legs": []})
        self.assertEqual(judged["verdict_rules"], V1, judged)


class FrozenManifestV2Tests(unittest.TestCase):
    """Frozen loader accepts {1, 2} type-strict; v2 requires the v2
    rules id in global."""

    def _write(self, doc):
        return manifest_fixture.write_manifest(doc)

    def _v2_doc(self):
        doc = manifest_fixture.minimal_manifest(manifest_version=2)
        doc["global"]["verdict_rules"] = V2
        return doc

    def test_rules_id_sync_across_modules(self):
        self.assertEqual(fixture.CLI.VERDICT_RULES_V2, V2)
        self.assertEqual(fixture.CLI.kmanifest.VERDICT_RULES_V2, V2)
        self.assertEqual(fixture.CLI.km1manifest.VERDICT_RULES_V2, V2)
        self.assertEqual(fixture.CLI.VERDICT_RULES_V1, V1)

    def test_v2_minimal_loads(self):
        manifest = fixture.CLI.kmanifest.load_manifest(
            self._write(self._v2_doc()))
        self.assertEqual(manifest["manifest_version"], 2)
        self.assertIn("_manifest_sha256", manifest)

    def test_v2_requires_rules_id(self):
        doc = self._v2_doc()
        del doc["global"]["verdict_rules"]
        with self.assertRaisesRegex(
                fixture.CLI.kmanifest.InputError, "verdict_rules"):
            fixture.CLI.kmanifest.load_manifest(self._write(doc))

    def test_v2_rejects_wrong_rules_id(self):
        doc = self._v2_doc()
        doc["global"]["verdict_rules"] = V1
        with self.assertRaisesRegex(
                fixture.CLI.kmanifest.InputError, "verdict_rules"):
            fixture.CLI.kmanifest.load_manifest(self._write(doc))

    def test_v2_rejects_non_int_version(self):
        for bad in (True, "2", 2.0):
            doc = manifest_fixture.minimal_manifest(
                manifest_version=bad)
            doc["global"]["verdict_rules"] = V2
            with self.assertRaises(
                    fixture.CLI.kmanifest.InputError, msg=repr(bad)):
                fixture.CLI.kmanifest.load_manifest(self._write(doc))

    def test_version_three_refused(self):
        with self.assertRaises(fixture.CLI.kmanifest.InputError):
            fixture.CLI.kmanifest.load_manifest(self._write(
                manifest_fixture.minimal_manifest(manifest_version=3)))

    def test_v1_still_loads(self):
        manifest = fixture.CLI.kmanifest.load_manifest(
            self._write(manifest_fixture.minimal_manifest()))
        self.assertEqual(manifest["manifest_version"], 1)

    def test_real_cells_v2_end_to_end(self):
        manifest = fixture.CLI.kmanifest.load_manifest(
            HERE / "cells-v2.json")
        with tempfile.TemporaryDirectory() as work:
            cell = fixture._sealed_cell(
                work, manifest_sha=manifest["_manifest_sha256"])
            result = fixture.CLI.verify_cell(cell, manifest)
        self.assertEqual(result.get("errors"), [], result.get("errors"))
        self.assertEqual(result["verdict_rules"], V2, result)
        self.assertTrue(all(leg["valid"] for leg in result["legs"]),
                        result["legs"])

    def test_real_cells_v1_stays_legacy(self):
        manifest = fixture.CLI.kmanifest.load_manifest(
            HERE / "cells.json")
        with tempfile.TemporaryDirectory() as work:
            cell = fixture._sealed_cell(
                work, manifest_sha=manifest["_manifest_sha256"])
            result = fixture.CLI.verify_cell(cell, manifest)
        self.assertEqual(result.get("errors"), [], result.get("errors"))
        self.assertEqual(result["verdict_rules"], V1, result)
        self.assertTrue(all(leg["valid"] for leg in result["legs"]),
                        result["legs"])


if __name__ == "__main__":
    unittest.main()
