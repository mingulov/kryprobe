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
V1 = Path("tests/fixtures/workload_report_v1_sample.json")
LIFECYCLE = Path("crates/kryprobe-cli/tests/goldens/lifecycle_session.jsonl")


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


def pad_first_line(data, content_len, terminator=b"\n"):
    lines = data.split(b"\n")
    first = json.loads(lines[0])
    first["pad"] = ""
    shell = json.dumps(first)
    first["pad"] = "x" * (content_len - len(shell))
    padded = json.dumps(first).encode()
    assert len(padded) == content_len, len(padded)
    return padded + terminator + b"\n".join(lines[1:])


class StreamReplay(unittest.TestCase):
    def test_control_single_session(self):
        # The demo session ended PARTIAL; the import has no session_start.
        for file, code in ((DEMO, 3), (IMPORT, 0)):
            data = file.read_bytes()
            p = replay(data)
            self.assertEqual(p.returncode, code, p.stderr)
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
        self.assertEqual(regular.returncode, 3, regular.stderr)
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

    def test_pretty_workload_over_budget_routes_to_legacy(self):
        pretty = V2.read_bytes()
        self.assertNotIn(b"schema", pretty.splitlines()[0])
        payload = pretty + b"0" * (1_048_577 - len(pretty) + 1024)
        self.assertGreater(len(payload), 1_048_577)
        p = replay(payload)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertIn(b"finding(s)", p.stderr)
        self.assertNotIn(b"exceeds 1048576", p.stderr)

    def test_declared_workload_v1_over_budget_refuses_too_large(self):
        compact = (json.dumps(json.loads(V1.read_bytes())) + "\n").encode()
        self.assertIn(b"kryprobe.workload-report.v1", compact.splitlines()[0])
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

    def test_declared_workload_malformed_second_line_refuses(self):
        compact = (json.dumps(json.loads(V2.read_bytes())) + "\n").encode()
        self.assertIn(b"kryprobe.workload-report.v2", compact.splitlines()[0])
        canary = b"CANARY-declared-malformed-7f3a"
        payload = compact + b'{"oops": ' + canary + b"\n"
        p = replay(payload)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertIn(b"workload-report-v2 invalid", p.stderr)
        self.assertIn(b"not valid JSON", p.stderr)
        self.assertNotIn(canary, p.stderr)

    def test_lifecycle_at_cap_first_line_routes_lifecycle_lf(self):
        # Post-MINOR-3 pin: a marked first line completing exactly at
        # the sniff cap (MAX+1 content + LF) classifies per the
        # ordered sniff — lifecycle overlong wording, never legacy.
        payload = pad_first_line(LIFECYCLE.read_bytes(), 1_048_577)
        first, _ = payload.split(b"\n", 1)
        self.assertEqual(len(first), 1_048_577)
        p = replay(payload)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertIn(b"overlong (refused unparsed)", p.stderr)
        self.assertNotIn(b"line too large", p.stderr)

    def test_lifecycle_at_cap_first_line_routes_lifecycle_crlf(self):
        # CRLF twin: MAX content + CRLF completes exactly at the cap,
        # fits the per-line budget, and validates — partial renders
        # (legacy would refuse with exit 2 and empty stdout).
        payload = pad_first_line(LIFECYCLE.read_bytes(), 1_048_576, b"\r\n")
        first, _ = payload.split(b"\r\n", 1)
        self.assertEqual(len(first), 1_048_576)
        p = replay(payload)
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertEqual(p.stderr, b"")
        self.assertIn(b"lifecycle-session v1 verdict=partial", p.stdout)

    def test_blank_leading_lines_replay_verbatim(self):
        blanks = b"\n  \n\t\n"
        demo, padded_demo = replay(DEMO.read_bytes()), replay(blanks + DEMO.read_bytes())
        self.assertEqual(demo.returncode, 3, demo.stderr)
        self.assertEqual(padded_demo.returncode, 3, padded_demo.stderr)
        self.assertEqual(padded_demo.stdout, demo.stdout)
        v2, padded_v2 = replay(V2.read_bytes()), replay(blanks + V2.read_bytes())
        self.assertEqual(v2.returncode, 0, v2.stderr)
        self.assertEqual(padded_v2.returncode, 0, padded_v2.stderr)
        self.assertEqual(padded_v2.stdout, v2.stdout)

    def test_lifecycle_export_reports_stored_partial_receipt(self):
        data = LIFECYCLE.read_bytes()
        receipt = json.loads(data.splitlines()[-1])
        self.assertEqual(receipt["kind"], "session_receipt")
        self.assertEqual((receipt["verdict"], receipt["unfinished"]), ("partial", 1))
        p = replay(data)
        self.assertEqual(p.returncode, 3, p.stderr.splitlines()[1:2])
        self.assertIn(b"partial", p.stdout.lower())
        self.assertIn(b"unfinished", p.stdout.lower())

    def test_control_missing_lifecycle_receipt_is_not_clean(self):
        data = LIFECYCLE.read_bytes()
        body = b"".join(data.splitlines(keepends=True)[:-1])
        p = replay(body)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)

    def test_lifecycle_clean_receipt_replays_exit_zero(self):
        lines = LIFECYCLE.read_bytes().decode().splitlines(keepends=True)
        receipt = json.loads(lines[-1])
        receipt["verdict"] = "clean"
        receipt["unfinished"] = 0
        lines[-1] = json.dumps(receipt) + "\n"
        p = replay("".join(lines).encode())
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stderr, b"")
        self.assertIn(b"lifecycle-session v1 verdict=clean", p.stdout)
        self.assertIn(
            b"receipt: admitted=2 emitted=2 unfinished=0 loss=0 truncated=false",
            p.stdout,
        )

    def test_lifecycle_truncated_verdict_renders_with_diagnostic(self):
        lines = LIFECYCLE.read_bytes().decode().splitlines(keepends=True)
        receipt = json.loads(lines[-1])
        receipt["verdict"] = "truncated"
        receipt["truncated"] = True
        lines[-1] = json.dumps(receipt) + "\n"
        p = replay("".join(lines).encode())
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn(b"lifecycle-session v1 verdict=truncated", p.stdout)
        self.assertIn(b"stored receipt reports truncation", p.stderr)

    def test_lifecycle_truncated_verdict_failing_stdout_suppresses_diagnostic(self):
        lines = LIFECYCLE.read_bytes().decode().splitlines(keepends=True)
        receipt = json.loads(lines[-1])
        receipt["verdict"] = "truncated"
        receipt["truncated"] = True
        lines[-1] = json.dumps(receipt) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "truncated.jsonl"
            path.write_bytes("".join(lines).encode())
            read_end, write_end = os.pipe()
            os.close(read_end)  # no readers: every stdout write fails EPIPE
            try:
                p = subprocess.run(
                    [os.environ["KRYPROBE"], "report", path],
                    stdout=write_end, stderr=subprocess.PIPE,
                    timeout=10, check=False,
                )
            finally:
                os.close(write_end)
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertIn(b"cannot write stdout", p.stderr)
        self.assertNotIn(b"stored receipt reports truncation", p.stderr)

    def test_lifecycle_seq_gap_is_invalid(self):
        payload = LIFECYCLE.read_bytes().replace(b'"seq":2', b'"seq":9', 1)
        p = replay(payload)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertIn(b"finding(s)", p.stderr)

    def test_lifecycle_stream_over_1mib_has_no_workload_cap(self):
        lines = LIFECYCLE.read_bytes().splitlines()
        start, obs = json.loads(lines[0]), json.loads(lines[1])
        n = 6000
        out = [json.dumps(start)]
        for i in range(n):
            record = dict(obs)
            record["seq"] = 2 + i
            out.append(json.dumps(record))
        out.append(json.dumps({
            "schema": start["schema"], "kind": "coverage",
            "session": start["session"], "seq": 2 + n,
            "admitted": n, "emitted": n, "unfinished": 3,
            "loss": {}, "unknown": 0, "filtered": 0,
        }))
        out.append(json.dumps({
            "schema": start["schema"], "kind": "session_receipt",
            "session": start["session"], "seq": 3 + n,
            "verdict": "partial", "admitted": n, "emitted": n,
            "unfinished": 3, "loss": {}, "truncated": False,
        }))
        payload = ("\n".join(out) + "\n").encode()
        self.assertGreater(len(payload), 1_048_576)
        p = replay(payload)
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn(b"verdict=partial", p.stdout)
        self.assertIn(b"unfinished=3", p.stdout)

    @unittest.skipUnless(sys.platform == "linux", "Linux /dev/stdin")
    def test_lifecycle_pipe_matches_file(self):
        payload = LIFECYCLE.read_bytes()
        regular, stream = replay(payload), replay(payload, pipe=True)
        self.assertEqual(regular.returncode, 3, regular.stderr)
        self.assertEqual(stream.returncode, 3, stream.stderr)
        self.assertEqual(stream.stdout, regular.stdout)
        self.assertEqual(regular.stderr, b"")
        self.assertEqual(stream.stderr, b"")


if __name__ == "__main__":
    unittest.main()
