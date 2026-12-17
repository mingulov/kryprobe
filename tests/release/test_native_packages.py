# SPDX-License-Identifier: GPL-3.0-or-later
"""Package gates are about actual payloads, not the Cargo target's name."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2]


class PortableNativeArtifacts(unittest.TestCase):
    def test_refuses_dynamic_stage_before_building_or_emitting_an_asset(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "stage/bin").mkdir(parents=True)
            os.symlink("/bin/sh", root / "stage/bin/kryprobe")
            argv = ["python3", SOURCE / "packaging/build-native.py", "--stage",
                    root / "stage", "--vendor", root / "unused", "--out", root / "out"]
            r = subprocess.run(argv, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("not a standalone x86-64 host executable", r.stderr)
            self.assertFalse((root / "out").exists())
