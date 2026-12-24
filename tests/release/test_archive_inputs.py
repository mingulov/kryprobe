# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression: a verified release tar must be rejected before execution."""

import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packaging/release"))
from archive_guard import ArchiveError, regular_files

TOP = "kryprobe-stage-linux-x86_64"


def add_file(tar, name, data, mode=0o644):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    member.mode = mode
    tar.addfile(member, io.BytesIO(data))


class ArchiveInputs(unittest.TestCase):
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
