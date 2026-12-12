# SPDX-License-Identifier: GPL-3.0-or-later
"""Stored JSONL compatibility tests. No live capture, no background writer."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


DEMO = Path("tests/fixtures/session-v0.jsonl")
IMPORT = Path("crates/kryprobe-report/tests/fixtures/import-shell-v1.jsonl")
V2 = Path("crates/kryprobe-report/tests/fixtures/workload-v2/asserted-metadata.json")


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

    @unittest.skipUnless(sys.platform == "linux", "Linux /dev/stdin")
    def test_control_workload_v2_pipe_matches_file(self):
        payload = V2.read_bytes()
        regular, stream = replay(payload), replay(payload, pipe=True)
        self.assertEqual(regular.returncode, 0, regular.stderr)
        self.assertEqual(stream.returncode, 0, stream.stderr)
        self.assertEqual(regular.stdout, stream.stdout)

    @unittest.skipUnless(sys.platform == "linux", "Linux /dev/stdin")
    def test_event_v0_pipe_matches_file(self):
        payload = DEMO.read_bytes()
        regular, stream = replay(payload), replay(payload, pipe=True)
        self.assertEqual(regular.returncode, 0, regular.stderr)
        self.assertEqual(stream.returncode, regular.returncode, stream.stderr)
        self.assertEqual(stream.stdout, regular.stdout)

    def test_compact_workload_v2_routes_to_workload(self):
        compact = (json.dumps(json.loads(V2.read_bytes())) + "\n").encode()
        pretty, single = replay(V2.read_bytes()), replay(compact)
        self.assertEqual(pretty.returncode, 0, pretty.stderr)
        self.assertEqual(single.returncode, 0, single.stderr)
        self.assertEqual(single.stdout, pretty.stdout)

    def test_declared_workload_over_budget_refuses_too_large(self):
        compact = (json.dumps(json.loads(V2.read_bytes())) + "\n").encode()
        payload = compact + b"0" * (1_048_577 - len(compact) + 1024)
        self.assertGreater(len(payload), 1_048_577)
        p = replay(payload)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertIn(b"exceeds 1048576", p.stderr)

    def test_overlong_first_line_refuses_line_too_large(self):
        p = replay(b"y" * (1_048_576 + 100))
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertIn(b"line too large", p.stderr)

    def test_blank_leading_lines_replay_verbatim(self):
        blanks = b"\n  \n\t\n"
        demo, padded_demo = replay(DEMO.read_bytes()), replay(blanks + DEMO.read_bytes())
        self.assertEqual(demo.returncode, 0, demo.stderr)
        self.assertEqual(padded_demo.returncode, 0, padded_demo.stderr)
        self.assertEqual(padded_demo.stdout, demo.stdout)
        v2, padded_v2 = replay(V2.read_bytes()), replay(blanks + V2.read_bytes())
        self.assertEqual(v2.returncode, 0, v2.stderr)
        self.assertEqual(padded_v2.returncode, 0, padded_v2.stderr)
        self.assertEqual(padded_v2.stdout, v2.stdout)


if __name__ == "__main__":
    unittest.main()
