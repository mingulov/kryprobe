# SPDX-License-Identifier: GPL-3.0-or-later
"""Typed pin-refusal checker: the intended `KRYPROBE_REQUIRE_PINS`
refusal is distinguished from success, crashes, timeouts, missing
tools, and unrelated nonzero exits."""

import importlib.util
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "pin_refusal", ROOT / "packaging" / "check-pin-refusal.py")
CHK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHK)

INTENDED = (
    "error: failed to run custom build command for `kryprobe-privilege v0.1.0`\n"
    "  thread 'main' panicked at crates/kryprobe-privilege/build.rs:66:9:\n"
    "  KRYPROBE_REQUIRE_PINS=1 but both pin sets are empty: "
    "refusing to bake an unpinned binary\n")
UNRELATED = (
    "error: package ID specification `kryprobe-no-such-crate` "
    "did not match any packages\n")


class Classifier(unittest.TestCase):
    def test_intended_refusal_accepted(self):
        verdict = CHK.classify_refusal(101, INTENDED)
        self.assertTrue(verdict.ok, verdict)
        self.assertEqual(verdict.kind, "pin-required")
        self.assertEqual(verdict.stage, "build-script")
        self.assertEqual(verdict.exit_code, 101)

    def test_unrelated_error_rejected(self):
        verdict = CHK.classify_refusal(101, UNRELATED)
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.kind, "unrelated-error")

    def test_success_is_not_a_refusal(self):
        verdict = CHK.classify_refusal(0, INTENDED)
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.kind, "no-refusal")

    def test_signal_exit_is_a_crash(self):
        verdict = CHK.classify_refusal(-9, INTENDED)
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.kind, "crash")

    def test_diagnostic_without_build_script_stage_rejected(self):
        text = INTENDED.replace("custom build command for `kryprobe-privilege",
                                "something else for `other-crate")
        verdict = CHK.classify_refusal(101, text)
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.kind, "unrelated-error")

    def test_wrong_exit_code_rejected(self):
        verdict = CHK.classify_refusal(2, INTENDED)
        self.assertFalse(verdict.ok)

    def test_self_test_cli_passes(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "packaging/check-pin-refusal.py"),
             "--self-test"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("unrelated-error", proc.stdout)


@unittest.skipUnless(shutil.which("cargo"), "cargo required for real legs")
class RealLegs(unittest.TestCase):
    def test_gate_with_positive_and_negative_controls(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "packaging/check-pin-refusal.py")],
            capture_output=True, text=True, cwd=ROOT,
            env={k: v for k, v in os.environ.items()
                 if not k.startswith("KRYPROBE_")})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("type=pin-required", proc.stdout)
        self.assertIn("positive-control", proc.stdout)
        self.assertIn("negative-control", proc.stdout)

    def test_missing_cargo_binary_is_distinguished(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "packaging/check-pin-refusal.py"),
             "--cargo", "/nonexistent/cargo"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("missing-binary", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
