# SPDX-License-Identifier: GPL-3.0-or-later
"""Entirely offline: the real session writer must produce replayable archives."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


FIXTURE = Path("tests/fixtures/p2g/p2g-integrity.json")
LINE_CAP = 1024 * 1024


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


def large_session(final=False, partial=False):
    seed = json.loads(FIXTURE.read_bytes())
    # Form genuinely distinct caller keys from a normal measured fixture.
    seed["rows"] = seed["rows"][:1] + [
        dict(seed["rows"][1], tgid=10000 + i) for i in range(4400)
    ]
    if final:
        seed["schema"] = "kryprobe.api-return-session/v2"
        seed["readiness"]["counted_op"] = "final"
        row = seed["rows"][0]
        row["op"] = 8
        # Full-row FNV-1a ABI join over family/op/result/context and the two
        # fixed-size names; do not carry the digest path's hash into final.
        h = 0xcbf29ce484222325
        for b in bytes([row[k] for k in ("family", "op", "result", "context")]) + \
                row["algorithm"].encode().ljust(128, b"\0") + bytes(128):
            h = ((h ^ b) * 0x100000001b3) & ((1 << 64) - 1)
        row["kh"] = str(h)
    if partial:
        seed["terminal"].update(state="interrupted", stop_reason="signal")
    return seed


def cli(data, path="/dev/stdin"):
    return subprocess.run([os.environ["KRYPROBE"], "report", path],
                          input=data, capture_output=True, timeout=60, check=False)


class CanonicalLargeSessions(unittest.TestCase):
    def test_writer_roundtrip(self):
        for final, partial in ((False, False), (True, True)):
            with self.subTest(final=final, partial=partial):
                doc = large_session(final, partial)
                # Explicit schema first isolates writer from subsequent routing.
                declared = compact({"schema": doc["schema"], **doc})
                expected = 3 if partial else 0
                written = cli(declared)
                self.assertEqual(written.returncode, expected, written.stderr)
                self.assertEqual(written.stderr, b"")
                self.assertGreater(len(written.stdout), LINE_CAP)
                self.assertEqual(json.loads(written.stdout), doc)
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory, "session.json")
                    path.write_bytes(written.stdout)
                    for replayed in (cli(b"", path), cli(written.stdout)):
                        self.assertEqual(replayed.returncode, expected, replayed.stderr)
                        self.assertEqual(replayed.stderr, b"")
                        self.assertEqual(replayed.stdout, written.stdout)

    def test_canonical_preamble_cannot_raise_session_limit(self):
        doc = json.loads(FIXTURE.read_bytes())
        preamble = compact(dict(sorted(doc.items()))).split(b',"rows":[', 1)[0] + b',"rows":['
        # Sparse test file: the cap is checked before parsing any row bytes.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "large-session.json")
            with path.open("wb") as f:
                f.write(preamble)
                f.seek(64 * LINE_CAP)
                f.write(b"]")
            r = cli(b"", path)
            self.assertEqual((r.returncode, r.stdout), (2, b""))
            self.assertIn(b"session exceeds 67108864 bytes", r.stderr)

    def test_large_lookalikes_never_render(self):
        doc = large_session()
        for field, value in (("schema", "foreign"), ("schema", None),
                             ("terminal", {"state": "invented"})):
            sample = {**doc, field: value}
            with self.subTest(field=field, value=value):
                r = cli(compact(dict(sorted(sample.items()))))
                self.assertEqual(r.returncode, 2)
                self.assertEqual(r.stdout, b"")
        for prefix in ({"schema": "kryprobe.event/v0"},
                       {"schema": "kryprobe.workload-report.v2"},
                       {"unrelated": {"interval": doc["interval"],
                                      "readiness": doc["readiness"], "rows": []}}):
            r = cli(compact({**prefix, "padding": "x" * LINE_CAP}))
            self.assertEqual(r.returncode, 2)
            self.assertEqual(r.stdout, b"")
            self.assertIn(b"line too large", r.stderr)


if __name__ == "__main__":
    unittest.main()
