# SPDX-License-Identifier: GPL-3.0-or-later
"""One deterministic script; compare evidence counts, never infer real activity."""
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


GOLDEN = Path("crates/kryprobe-core/tests/testdata/synthetic_session.golden.jsonl")
ORDINARY = Path("tests/fixtures/session-v0.jsonl")


def records(data):
    return [json.loads(line) for line in data.splitlines()]


def phase_counts(rows, kind):
    return Counter(r["payload"]["phase"] for r in rows if r["kind"] == kind)


class SyntheticRoundtrip(unittest.TestCase):
    def cli(self, *args, code=0):
        p = subprocess.run(
            [os.environ["KRYPROBE"], *args], timeout=10,
            capture_output=True, check=False,
        )
        self.assertEqual(p.returncode, code, p.stderr)
        return p

    def replay(self, data, code=0):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "script.jsonl"
            report.write_bytes(data)
            return self.cli("report", report, code=code).stdout.decode()

    def check_phase_summary(self, text, rows):
        counts = phase_counts(rows, "synthetic_observation")
        self.assertEqual(sum(counts.values()), 17)
        missing = []
        for phase, n in counts.items():
            if not any(re.search(rf"\b{phase}\b\s*[:= ]\s*{n}\b", line)
                       for line in text.splitlines()):
                missing.append(phase)
        self.assertFalse(missing, f"synthetic phases lack emitted counts: {missing}")
        self.assertIn("synthetic", text.lower(), "distinguish scripted from real evidence")

    def test_control_two_cli_runs_have_identical_bytes(self):
        a = self.cli("selftest", "synthetic").stdout
        b = self.cli("selftest", "synthetic").stdout
        self.assertEqual(a, b)
        self.assertTrue(a)

    def test_control_script_matches_independent_golden_except_session(self):
        actual = records(self.cli("selftest", "synthetic").stdout)
        expected = records(GOLDEN.read_bytes())
        for rows in (actual, expected):
            self.assertEqual(len({r.pop("session_id") for r in rows}), 1)
        self.assertEqual(actual, expected)
        observations = [r for r in actual if r["kind"] == "synthetic_observation"]
        self.assertEqual(len({r["payload"]["observation_id"] for r in observations}), 4)
        self.assertEqual(sum(r["kind"] == "synthetic_relationship" for r in actual), 1)
        self.assertEqual(phase_counts(actual, "synthetic_observation"),
                         {"discovered": 4, "selected": 4, "entered": 4,
                          "returned": 3, "completed": 2})

    def test_control_standard_operation_counts(self):
        data = ORDINARY.read_bytes()
        count = phase_counts(records(data), "operation_observation")["returned"]
        self.assertEqual(count, 3)
        # The stored session ended PARTIAL.
        self.assertIn(f"phase returned: {count} observations", self.replay(data, code=3))

    def test_selftest_names_its_own_phase_counts(self):
        run = self.cli("selftest", "synthetic")
        self.check_phase_summary(run.stderr.decode(), records(run.stdout))

    def test_replay_names_scripted_phase_counts(self):
        data = self.cli("selftest", "synthetic").stdout
        self.check_phase_summary(self.replay(data), records(data))

    def test_selftest_reports_the_two_intentional_detail_drops(self):
        text = self.cli("selftest", "synthetic").stderr.decode().lower()
        # Only the producer has the script integrity ledger. The historical
        # JSONL is insufficient to reconstruct the two omitted records.
        self.assertTrue(any(
            re.search(r"\b2\b", line) and
            any(term in line for term in ("drop", "loss", "lost", "ring_reservation_failures"))
            for line in text.splitlines()
        ), "selftest omits the scripted detail loss of 2")


if __name__ == "__main__":
    unittest.main()
