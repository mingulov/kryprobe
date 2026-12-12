# SPDX-License-Identifier: GPL-3.0-or-later
"""Catch an unusable copy/paste command before anyone needs a BPF build."""

from pathlib import Path
import os
import re
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/kcrypto-quickstart-v0.3.0.md"
SCRIPT = "scripts/first-run-smoke.sh"


class FirstRunRecipe(unittest.TestCase):
    def invoke(self, *args):
        with tempfile.TemporaryDirectory() as work:
            missing = str(Path(work) / "missing stage")
            argv = [missing if token == "$stage" else token for token in args]
            result = subprocess.run(
                ["bash", SCRIPT, *argv], cwd=ROOT, timeout=10,
                env={"PATH": os.environ["PATH"], "TMPDIR": work},
                capture_output=True, text=True,
            )
            self.assertEqual(list(Path(work).iterdir()), [])
            return result, missing

    def test_usage_control(self):
        result, _ = self.invoke()
        self.assertEqual(result.returncode, 2)
        self.assertIn("--stage", result.stderr)

    def test_stage_reaches_installer(self):
        result, missing = self.invoke("--stage", "$stage")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(missing, result.stderr)

    def test_published_recipe_reaches_installer(self):
        # Parse a tiny allowlist, never execute a command taken from Markdown.
        commands = re.findall(r"`(bash scripts/first-run-smoke\.sh[^`]*)`", DOC.read_text())
        self.assertEqual(len(commands), 1)
        argv = shlex.split(commands[0])
        self.assertEqual(argv[:2], ["bash", SCRIPT])
        self.assertIn(argv[2:], ([], ["--stage", "$stage"]))
        if argv[2:]:
            self.assertIn('"$stage"', commands[0], "quote stage paths containing spaces")
        result, missing = self.invoke(*argv[2:])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(missing, result.stderr)
