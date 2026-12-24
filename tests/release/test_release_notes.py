# SPDX-License-Identifier: GPL-3.0-or-later
"""The text of a GitHub release."""
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_notes", ROOT / "scripts/release-notes.py")
SCRIPT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCRIPT)


class ReleaseNotes(unittest.TestCase):
    def test_the_newest_notes_can_be_published(self):
        page = max((ROOT / "docs/releases").glob("v*.md"), key=SCRIPT.number)
        version = page.stem[1:]
        text = SCRIPT.notes(version)
        self.assertNotIn(f"# KryProbe v{version}\n", text)
        self.assertEqual(text.count("## Install\n"), 1)
        self.assertIn(f"`kryprobe-{version}-1.x86_64.rpm`", text)
        for link in re.findall(r"\]\(([^)\s]+)\)", text):
            self.assertRegex(link, "^(https://|#)")
        self.assertTrue(text.endswith(f"...v{version})"))

    def test_a_link_to_nowhere_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "no such file: ../gone.md"):
            SCRIPT.absolute_links("[a](../gone.md)", "1.2.3")
