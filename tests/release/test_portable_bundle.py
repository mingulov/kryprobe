# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify an entire reviewed bundle; no interaction with a release server."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "packaging/release/check-portable-bundle.py"
TAG = "v0.6.0"
NAMES = ("kryprobe-0.6.0-1.x86_64.rpm", "kryprobe-0.6.0-licenses.tar.xz",
         "kryprobe-0.6.0-linux-x86_64", "kryprobe-v0.6.0-linux-x86_64.tar.gz",
         "kryprobe_0.6.0-1_amd64.deb")


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Bundle(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "dist"
        self.root.mkdir()
        for name in NAMES:
            (self.root / name).write_bytes(b"fixture:" + name.encode())
        manifest = "".join(f"{digest((self.root / n).read_bytes())}  {n}\n" for n in sorted(NAMES))
        self.manifest = self.root / "SHA256SUMS"
        self.manifest.write_bytes(manifest.encode())
        self.pin = digest(self.manifest.read_bytes())

    def check(self, tag=TAG, pin=None):
        return subprocess.run(["python3", "-B", str(CHECK), tag, str(self.root), pin or self.pin],
                              capture_output=True, text=True, timeout=5)

    def test_accept_complete_reviewed_set(self):
        p = self.check()
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_streamed_member_binds_its_trailing_byte(self):
        member = self.root / NAMES[2]
        prefix = b"fixed payload" * 100_000
        member.write_bytes(prefix + b"A")
        expected = "".join(f"{digest((self.root / n).read_bytes())}  {n}\n"
                           for n in sorted(NAMES)).encode()
        self.manifest.write_bytes(expected)
        pin = digest(expected)
        self.assertEqual(self.check(pin=pin).returncode, 0)
        member.write_bytes(prefix + b"B")
        result = self.check(pin=pin)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA256SUMS does not match", result.stderr)

    def test_reject_missing_or_extra_or_wrong_version_assets(self):
        (self.root / NAMES[-1]).unlink()
        self.assertGreater(self.check().returncode, 0)
        (self.root / NAMES[-1]).write_bytes(b"fixture:" + NAMES[-1].encode())
        extra = self.root / ".stale"
        extra.write_bytes(b"")
        self.assertGreater(self.check().returncode, 0)
        extra.unlink()
        self.assertGreater(self.check("v0.6.1").returncode, 0)

    def test_refuse_changed_bytes_even_with_other_pin(self):
        (self.root / NAMES[2]).write_bytes(b"wrong")
        self.assertGreater(self.check().returncode, 0)
        self.assertGreater(self.check(pin="0" * 64).returncode, 0)

    def test_never_read_checksum_paths_from_input(self):
        self.manifest.write_bytes((self.manifest.read_bytes().decode() + "0" * 64 + "  ../outside\n").encode())
        self.assertGreater(self.check(pin=digest(self.manifest.read_bytes())).returncode, 0)

    def test_no_symlinks_even_when_identical_bytes(self):
        p = self.root / NAMES[0]
        p.rename(self.root.parent / "outside")
        p.symlink_to(self.root.parent / "outside")
        self.assertGreater(self.check().returncode, 0)
        p.unlink()
        (self.root.parent / "outside").rename(p)
        self.manifest.rename(self.root.parent / "sums")
        self.manifest.symlink_to(self.root.parent / "sums")
        self.assertGreater(self.check().returncode, 0)
