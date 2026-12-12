# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in CLI tests: replay only. Set KRYPROBE to an already built binary."""
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


FIXTURES = Path("crates/kryprobe-report/tests/fixtures/workload-v2")


def fixture(name):
    return json.loads((FIXTURES / (name + ".json")).read_text(encoding="utf-8"))


def cgroup_report(named, zero_calls=720):
    """The cgroup-0 population is NOT the ten uncaptured ledger calls."""
    data = fixture("unknown-context")
    data["scope"]["group_by"] = "cgroup"
    zero, base = data["contexts"]
    # Give the zero row a distinct late key; keep each native reference valid.
    data["dictionary"][0]["kh"] = zero["kh"] = "9"
    zero["calls"] = str(zero_calls)
    data["contexts"] = [zero] + [
        dict(base, cgroup_id=str(43812 + i), tgid=1001 + i) for i in range(named)
    ]
    # Swap the final named count with cgroup 0 without changing the ledger.
    data["contexts"][-1]["calls"] = str(740 - zero_calls)
    observed = 720 + 20 * named
    data["ledger"]["system_total"] = str(observed + 10)
    data["ledger"]["per_context_sum"] = data["partition"]["matched"] = str(observed)
    return data


def scoped_report(others):
    """One exact match with a distinct native operation, then unrelated rows."""
    data = fixture("matching-violation")
    data["scope"]["group_by"] = "cgroup"
    data["selectors"] = {"kind": "cgroup-id", "cgroup_id": "43812"}
    target, base = data["contexts"]
    data["contexts"] = [target]
    for i in range(others):
        row = copy.deepcopy(base)
        row.update(cgroup_id=str(42000 + i), tgid=2000 + i)
        row["workload"]["container"]["id"] = format(i + 1, "064x")
        data["contexts"].append(row)
    data["ledger"]["system_total"] = str(20 + 30 * others)
    data["ledger"]["per_context_sum"] = str(20 + 30 * others)
    data["partition"]["nonmatched"] = str(30 * others)
    return data


class BoundedReplay(unittest.TestCase):
    def replay(self, data, expected):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "case.json"
            report.write_text(json.dumps(data), encoding="utf-8")
            p = subprocess.run(
                [os.environ["KRYPROBE"], "report", report],
                capture_output=True, text=True, timeout=10, check=False,
            )
        self.assertEqual(p.returncode, expected, p.stderr)
        self.assertIn("workload-report v2", p.stdout)
        self.assertIn("total: " + data["ledger"]["per_context_sum"] + " calls", p.stdout)
        for line in p.stdout.splitlines():
            self.assertFalse(re.match(r"^\+\d+ more$", line),
                             f"bare +N more trailer survives: {line!r}")
        return p.stdout

    def test_control_63_named_plus_zero(self):
        text = self.replay(cgroup_report(63), 3)
        self.assertIn("unknown=10 refused=10", text)
        self.assertIn("unknown calls=720", text.splitlines())
        self.assertNotIn("more rows omitted", text)
        self.assertNotIn("more groups omitted", text)

    def test_unknown_group_survives_first_overflow(self):
        text = self.replay(cgroup_report(64), 3)
        self.assertIn("unknown=10 refused=10", text)
        self.assertTrue("unknown calls=720" in text.splitlines(),
                        "64 named cgroups hide the count of cgroup-0 calls")
        self.assertIn(
            "+1 more rows omitted (720 calls; matched=720 nonmatched=0 unknown_match=0)",
            text.splitlines())
        self.assertIn("+1 more groups omitted (20 calls)", text.splitlines())

    def test_unknown_group_not_indistinguishable_under_a_swap(self):
        large = self.replay(cgroup_report(65, 720), 3)
        small = self.replay(cgroup_report(65, 20), 3)
        self.assertTrue(large != small,
                        "same text for 720 and 20 cgroup-0 calls at fixed totals")

    def test_control_63_other_groups_plus_one_match(self):
        text = self.replay(scoped_report(63), 0)
        self.assertIn("matched=20 nonmatched=1890", text)
        self.assertIn("ecb(des)", text)
        self.assertNotIn("more rows omitted", text)
        self.assertNotIn("more groups omitted", text)

    def test_single_selected_operation_survives_first_overflow(self):
        text = self.replay(scoped_report(64), 0)
        self.assertIn("matched=20 nonmatched=1920", text)
        self.assertTrue("ecb(des)" in text,
                        "64 nonmatches displace the only selected operation")
        self.assertIn(
            "+1 more rows omitted (30 calls; matched=0 nonmatched=30 unknown_match=0)",
            text.splitlines())
        self.assertIn("+1 more groups omitted (30 calls)", text.splitlines())


if __name__ == "__main__":
    unittest.main()
