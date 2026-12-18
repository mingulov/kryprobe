# SPDX-License-Identifier: GPL-3.0-or-later
"""Finite CI contract: external action code is selected by immutable SHA."""

import re
import unittest
from pathlib import Path


WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
CI = WORKFLOWS / "ci.yml"
PACKAGE = WORKFLOWS / "package.yml"
PORTABLE = WORKFLOWS / "portable.yml"


class CiPins(unittest.TestCase):
    def test_every_action_uses_a_full_commit(self):
        uses = re.findall(r"(?m)^\s*(?:-\s+)?uses:\s*(\S+)",
                          CI.read_text() + PACKAGE.read_text() + PORTABLE.read_text())
        self.assertTrue(uses, "CI must contain action steps")
        self.assertTrue(any(item.startswith("actions/checkout@") for item in uses))
        self.assertTrue(any(item.startswith("actions/upload-artifact@") for item in uses))
        for item in uses:
            with self.subTest(item=item):
                self.assertRegex(item, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")

    def test_workflow_defaults_to_no_token_permissions(self):
        for workflow in (CI, PACKAGE, PORTABLE):
            with self.subTest(workflow=workflow.name):
                self.assertRegex(workflow.read_text(), r"(?m)^permissions: \{\}$")

    def test_native_qualification_is_readonly_and_pins_both_floor_images(self):
        workflow = PORTABLE.read_text()
        self.assertNotIn(": write", workflow)
        self.assertNotIn("release upload", workflow)
        images = re.findall(r"image=([a-z]+)@sha256:([0-9a-f]{64}) ", workflow)
        self.assertEqual(sorted(name for name, _ in images), ["almalinux", "debian"])

    def test_portable_qualification_covers_build_tooling(self):
        # build-release uses cargo xtask build --bpf, not just the shipped crates.
        text = PORTABLE.read_text()
        for path in ("crates/**", "xtask/**", ".cargo/**", "packaging/**",
                     ".github/workflows/stage-portable.yml"):
            self.assertIn(f'      - "{path}"', text)

    def test_package_build_job_cannot_write(self):
        build, publish = PACKAGE.read_text().split("\n  publish:\n")
        self.assertNotIn(": write", build)
        self.assertNotIn("actions/checkout", publish)


if __name__ == "__main__":
    unittest.main()
