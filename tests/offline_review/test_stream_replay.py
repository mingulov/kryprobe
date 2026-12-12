# SPDX-License-Identifier: GPL-3.0-or-later
"""Stored JSONL compatibility tests. No live capture, no background writer."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


DEMO = Path("tests/fixtures/session-v0.jsonl")
IMPORT = Path("crates/kryprobe-report/tests/fixtures/import-shell-v1.jsonl")


def replay(payload, pipe=False):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path("/dev/stdin") if pipe else Path(tmp) / "sample"
        if not pipe:
            path.write_bytes(payload)
        return subprocess.run(
            [os.environ["KRYPROBE"], "report", path],
            input=payload if pipe else None,
            capture_output=True, timeout=10, check=False,
        )


class StreamReplay(unittest.TestCase):
    def test_control_single_session(self):
        for file in (DEMO, IMPORT):
            data = file.read_bytes()
            p = replay(data)
            self.assertEqual(p.returncode, 0, p.stderr)
            session = json.loads(data.splitlines()[0])["session_id"]
            self.assertIn(session.encode(), p.stdout)

    def test_independent_sessions_cannot_share_one_summary(self):
        # Both unmodified fixtures begin at time 0. Concatenation is ordered.
        p = replay(IMPORT.read_bytes() + DEMO.read_bytes())
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertIn(b"session", p.stderr.lower())
        for file in (IMPORT, DEMO):
            session = json.loads(file.read_bytes().splitlines()[0])["session_id"]
            self.assertNotIn(session.encode(), p.stderr)

    def test_control_repeated_session_clock_reset_is_still_rejected(self):
        p = replay(DEMO.read_bytes() * 2)
        self.assertEqual(p.returncode, 2)
        self.assertFalse(p.stdout)


if __name__ == "__main__":
    unittest.main()
