# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression: a verified release tar must be rejected before execution."""

import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "packaging/release/release.py"
sys.path.insert(0, str(SCRIPT.parent))
from archive_guard import ArchiveError, regular_files

SPEC = importlib.util.spec_from_file_location("release_under_test", SCRIPT)
RELEASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RELEASE)
TOP = "kryprobe-stage-linux-x86_64"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def add_file(tar, name, data, mode=0o644):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    member.mode = mode
    tar.addfile(member, io.BytesIO(data))


def root_identity():
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                   text=True, timeout=60).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT,
                                   text=True, timeout=60).strip()
    return head, tree


class ArchiveInputs(unittest.TestCase):
    def test_staging_archive_symlink_refused(self):
        with tempfile.TemporaryDirectory(prefix="release-archive-") as scratch:
            root = Path(scratch)
            staging = root / "staging"
            staging.mkdir()
            outside = root / "outside.tar.gz"
            outside.write_bytes(b"not a tar")
            (staging / RELEASE.binary_stage("0.4.0")).symlink_to(outside)
            (staging / RELEASE.binary_stage("0.4.0").replace(
                "linux-x86_64", "source")).write_bytes(b"not a tar")
            head, tree = root_identity()
            pins = {"$schema": "kryprobe/release-pins-2", "release": "0.4.0",
                    "source_commit": head, "source_tree": tree,
                    "payload": {rel: "a" * 64
                                for rel in RELEASE.PAYLOAD_ORDER},
                    "vendor_tree_sha256": "b" * 64, "vendor_tree_files": 2}
            pin_file = root / "release-pins-0.4.0.json"
            pin_file.write_text(json.dumps(pins))
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--verify-only",
                 "--tag", "v0.4.0", "--src", str(ROOT),
                 "--staging", str(staging), "--pins", str(pin_file)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("REFUSED", proc.stderr)

    def test_regular_archive_positive_control(self):
        with tempfile.TemporaryDirectory(prefix="release-archive-") as scratch:
            path = Path(scratch) / "stage.tar.gz"
            with tarfile.open(path, "w:gz") as tar:
                add_file(tar, f"{TOP}/bin/kryprobe", b"safe", 0o755)
            blobs = regular_files(path, TOP, allowed_files={"bin/kryprobe"})
            self.assertEqual(blobs, {f"{TOP}/bin/kryprobe": b"safe"})
            self.assertFalse((Path(scratch) / TOP).exists(), "scan does not extract")

    def test_member_shape_refusals(self):
        with tempfile.TemporaryDirectory(prefix="release-archive-") as scratch:
            path = Path(scratch) / "stage.tar.gz"
            for shape in ("duplicate", "symlink", "hardlink", "fifo", "traversal",
                          "absolute", "unexpected", "special_mode", "oversize"):
                with self.subTest(shape=shape):
                    with tarfile.open(path, "w:gz") as tar:
                        add_file(tar, f"{TOP}/bin/kryprobe", b"safe", 0o755)
                        if shape == "duplicate":
                            add_file(tar, f"{TOP}/bin/kryprobe", b"later")
                        elif shape in ("symlink", "hardlink", "fifo"):
                            member = tarfile.TarInfo(f"{TOP}/bin/other")
                            member.type = {
                                "symlink": tarfile.SYMTYPE,
                                "hardlink": tarfile.LNKTYPE,
                                "fifo": tarfile.FIFOTYPE,
                            }[shape]
                            member.linkname = "kryprobe"
                            tar.addfile(member)
                        elif shape == "traversal":
                            add_file(tar, f"{TOP}/../outside", b"bad")
                        elif shape == "absolute":
                            add_file(tar, f"/{TOP}/outside", b"bad")
                        elif shape == "unexpected":
                            add_file(tar, f"{TOP}/bin/other", b"bad")
                        elif shape == "special_mode":
                            add_file(tar, f"{TOP}/bin/other", b"bad", 0o4755)
                    with self.assertRaises(ArchiveError):
                        allowed = {"bin/kryprobe", "bin/other"} if shape == "special_mode" else {"bin/kryprobe"}
                        regular_files(path, TOP, allowed_files=allowed,
                                      max_bytes=3 if shape == "oversize" else 1024)

    def test_pax_metadata_cannot_bypass_expanded_size_limit(self):
        with tempfile.TemporaryDirectory(prefix="release-archive-") as scratch:
            path = Path(scratch) / "pax.tar.gz"
            with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as tar:
                member = tarfile.TarInfo(f"{TOP}/bin/kryprobe")
                member.size = 1
                member.pax_headers = {"comment": "x" * (4 << 20)}
                tar.addfile(member, io.BytesIO(b"x"))
            with self.assertRaisesRegex(ArchiveError, "expanded size"):
                regular_files(path, TOP, allowed_files={"bin/kryprobe"},
                              max_members=1, max_bytes=1)

    def test_tar_record_padding_does_not_spend_file_byte_budget(self):
        with tempfile.TemporaryDirectory(prefix="release-archive-") as scratch:
            path = Path(scratch) / "padded.tar.gz"
            payload = b"x" * 10_000
            with tarfile.open(path, "w:gz") as tar:
                add_file(tar, f"{TOP}/bin/kryprobe", payload)
            self.assertEqual(
                regular_files(path, TOP, allowed_files={"bin/kryprobe"},
                              max_members=1, max_bytes=len(payload)),
                {f"{TOP}/bin/kryprobe": payload})

if __name__ == "__main__":
    unittest.main()
