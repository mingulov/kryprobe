# SPDX-License-Identifier: GPL-3.0-or-later
"""Package gates are about actual payloads, not the Cargo target's name."""
from pathlib import Path
import filecmp
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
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

    @unittest.skipUnless(
        os.environ.get("KRYPROBE_TEST_PORTABLE_STAGE")
        and os.environ.get("KRYPROBE_TEST_PACKAGE_VENDOR"),
        "requires the trusted stage and complete vendored notices from portable CI",
    )
    def test_native_artifacts_ignore_rust_notice_mtime(self):
        stage = Path(os.environ["KRYPROBE_TEST_PORTABLE_STAGE"]).resolve()
        vendor = Path(os.environ["KRYPROBE_TEST_PACKAGE_VENDOR"]).resolve()
        rust = Path(subprocess.check_output(
            ["rustc", "--print", "sysroot"], text=True).strip()) / "share/doc/rust"
        epoch = 1790000000
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            fixture = root / "sysroot/share/doc/rust"
            fixture.mkdir(parents=True)
            shutil.copyfile(rust / "COPYRIGHT-library.html", fixture / "COPYRIGHT-library.html")
            shutil.copytree(rust / "licenses", fixture / "licenses")
            notice = fixture / "licenses/MIT.txt"
            before = notice.read_bytes()
            shim = root / "rustc"
            shim.write_text(
                "#!/bin/sh\n"
                'test "$#" -eq 2 && test "$1" = --print && test "$2" = sysroot || exit 91\n'
                'printf "%s\\n" "$KRYPROBE_NOTICE_TEST_SYSROOT"\n'
            )
            shim.chmod(0o755)
            env = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch),
                       KRYPROBE_NOTICE_TEST_SYSROOT=str(root / "sysroot"),
                       PATH=str(root) + os.pathsep + os.environ["PATH"])
            for label, timestamp in (("a", epoch - 20), ("b", epoch - 10)):
                # Same source inode/path and bytes. Only this pre-epoch mtime
                # differs; package tools normally clamp newer files only.
                os.utime(notice, (epoch, timestamp))
                opts = ["--stage", stage, "--vendor", vendor, "--out", root / label]
                result = subprocess.run(
                    [sys.executable, "-B", SOURCE / "packaging/build-native.py", *opts],
                    env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(notice.stat().st_mtime, timestamp)
                self.assertEqual(notice.read_bytes(), before)
            left, right = root / "a", root / "b"
            names = sorted(p.name for p in left.iterdir())
            self.assertEqual(names, sorted(p.name for p in right.iterdir()))
            self.assertEqual(len(names), 6)
            self.assertIn("SHA256SUMS", names)
            self.assertEqual(sum(name.endswith((".rpm", ".deb")) for name in names), 2)
            differences = [name for name in names
                           if not filecmp.cmp(left / name, right / name, shallow=False)]
            self.assertEqual(differences, [],
                             "Rust license input mtime affected released artifact bytes")
            rel = "usr/share/licenses/kryprobe/rust-licenses/MIT.txt"
            rpm, = left.glob("*.rpm")
            rpm_files = dict(line.rsplit("\t", 1) for line in subprocess.check_output(
                ["rpm", "-qp", "--qf", "[%{FILENAMES}\t%{FILEMTIMES}\n]", rpm],
                text=True).splitlines())
            self.assertEqual(rpm_files["/" + rel], str(epoch))
            deb, = left.glob("*.deb")
            deb_tar = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", deb])
            with tarfile.open(fileobj=io.BytesIO(deb_tar)) as payload:
                member = payload.getmember("./" + rel)
                self.assertEqual(member.mtime, epoch)
                self.assertEqual(payload.extractfile(member).read(), before)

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
