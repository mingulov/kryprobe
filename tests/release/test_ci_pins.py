# SPDX-License-Identifier: GPL-3.0-or-later
"""Finite CI contract: external action code is selected by immutable SHA."""

import re
import unittest
from pathlib import Path


CI = Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml"


class CiPins(unittest.TestCase):
    def test_every_action_uses_a_full_commit(self):
        text = CI.read_text()
        uses = re.findall(r"(?m)^\s*(?:-\s+)?uses:\s*(\S+)", text)
        self.assertTrue(uses, "CI must contain action steps")
        self.assertTrue(any(item.startswith("actions/checkout@") for item in uses))
        self.assertTrue(any(item.startswith("actions/upload-artifact@") for item in uses))
        for item in uses:
            with self.subTest(item=item):
                self.assertRegex(item, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")

    def test_workflow_defaults_to_no_token_permissions(self):
        self.assertRegex(CI.read_text(), r"(?m)^permissions: \{\}$")


if __name__ == "__main__":
    unittest.main()
