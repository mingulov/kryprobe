# SPDX-License-Identifier: GPL-3.0-or-later
"""Package gates are about actual payloads, not the Cargo target's name."""
from pathlib import Path
import importlib.util
import os
import re
import subprocess
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit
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

    def test_installed_readme_and_operator_notes_have_local_link_targets(self):
        # Exercise the shipping installer layout. Stub only unrelated child
        # processes: native package and pinned sensor qualification run in CI.
        spec = importlib.util.spec_from_file_location("native", SOURCE / "packaging/build-native.py")
        native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(native)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "root"
            sysroot = Path(work) / "rust"
            rust_docs = sysroot / "share/doc/rust"
            (rust_docs / "licenses").mkdir(parents=True)
            (rust_docs / "COPYRIGHT-library.html").write_text("fixture")
            with patch.object(native, "run", return_value=SimpleNamespace(stdout=str(sysroot))):
                native.populate(Path(work), Path(work), root, "test")
            doc = root / "usr/share/doc/kryprobe"
            seeds = [doc / p for p in ("README.md", "SECURITY.md", "docs/commands.md", "docs/kcrypto-support.md",
                "docs/decisions/ADR-0016.md", "schemas/library-entry-counts-v1.schema.json")]
            for f in seeds:
                self.assertTrue(f.is_file(), f"operator guide not installed: {f.relative_to(doc)}")
            # Resolve ordinary inline Markdown links, including wrapped labels
            # and fragments, throughout the delivered operator documentation.
            for page in doc.rglob("*.md"):
                for target in re.findall(r"\[[^\]]+\]\(([^)\s]+)\)", page.read_text()):
                    parsed = urlsplit(target)
                    if parsed.scheme or parsed.netloc or not parsed.path:
                        continue
                    asset = (page.parent / parsed.path).resolve()
                    self.assertTrue(asset.is_relative_to(doc) and asset.exists(),
                                    f"{page.relative_to(doc)}: missing {target}")
