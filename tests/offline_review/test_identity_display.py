# SPDX-License-Identifier: GPL-3.0-or-later
"""Proposed display guarantees, not tests of internal identity comparison."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SEED = Path("crates/kryprobe-report/tests/fixtures/workload-v2/asserted-metadata.json")


def pod(cluster, uid):
    return {"pod": {"cluster": cluster, "uid": uid, "name": "api", "namespace": "qa"}}


def ancestor(lifetime=None):
    outer = {"runtime": "docker://host-a", "id": "b" * 64}
    if lifetime is not None:
        outer["lifetime"] = lifetime
    return {"ancestor_container": outer}


class IdentityDisplay(unittest.TestCase):
    def replay(self, extra, primary_lifetime=None):
        data = json.loads(SEED.read_text(encoding="utf-8"))
        row = data["contexts"][0]["workload"]
        row.update(extra)
        if primary_lifetime is not None:
            row["container"]["lifetime"] = primary_lifetime
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "identity.json"
            report.write_text(json.dumps(data), encoding="utf-8")
            p = subprocess.run(
                [os.environ["KRYPROBE"], "report", report],
                capture_output=True, text=True, timeout=10, check=False,
            )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("total: 100 calls across 2 rows", p.stdout)
        # Neither an ancestor nor a pod is a third container membership.
        self.assertIn("groups (group_by=container, 2)", p.stdout)
        return p.stdout

    def test_control_primary_restart(self):
        before = self.replay({}, "restart-1")
        after = self.replay({}, "restart-2")
        self.assertNotEqual(before, after)

    def test_control_pod_uid_changes(self):
        self.assertNotEqual(self.replay(pod("east", "a")), self.replay(pod("east", "b")))

    def test_control_outer_runtime_id_context(self):
        text = self.replay(ancestor("restart-1"))
        self.assertEqual(text.count("b" * 64), 1)

    def test_outer_restart_keeps_observed_lifetime_distinct(self):
        before = self.replay(ancestor("restart-1"))
        after = self.replay(ancestor("restart-2"))
        self.assertTrue(before != after, "two outer restarts produce the same human text")

    def test_outer_unobserved_lifetime_is_not_observed_unknown(self):
        absent = self.replay(ancestor())
        observed = self.replay(ancestor("unknown"))
        self.assertTrue(absent != observed, "missing outer lifetime equals the literal unknown")

    def test_structured_pod_identity_example_from_adr_0012(self):
        first = self.replay(pod("a:b", "c"))
        second = self.replay(pod("a", "b:c"))
        self.assertTrue(first != second, "two ADR-0012 identities display as pod:a:b:c")


if __name__ == "__main__":
    unittest.main()
