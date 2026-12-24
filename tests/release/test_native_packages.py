# SPDX-License-Identifier: GPL-3.0-or-later
"""Package gates are about actual payloads, not the Cargo target's name."""
from pathlib import Path
import filecmp
import importlib.util
import io
import os
import re
import shutil
import stat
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
    def test_native_artifacts_ignore_notice_metadata_and_caller_umask(self):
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
            # Independent changes relative to an otherwise identical package build.
            variants = (
                ("baseline", epoch - 20, 0o644, 0o755, 0o022),
                ("mtime", epoch - 10, 0o644, 0o755, 0o022),
                ("file-mode", epoch - 20, 0o600, 0o755, 0o022),
                ("directory-mode", epoch - 20, 0o644, 0o700, 0o022),
                ("restricted-caller", epoch - 20, 0o644, 0o755, 0o077),
                ("group-caller", epoch - 20, 0o644, 0o755, 0o002),
            )
            left = root / "baseline"
            for label, timestamp, file_mode, dir_mode, mask in variants:
                with self.subTest(input=label):
                    notice.chmod(file_mode)
                    notice.parent.chmod(dir_mode)
                    os.utime(notice, (epoch, timestamp))
                    target = root / label
                    opts = ["--stage", stage, "--vendor", vendor, "--out", target]
                    result = subprocess.run(
                        [sys.executable, "-B", SOURCE / "packaging/build-native.py", *opts],
                        env=env, umask=mask, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(notice.stat().st_mtime, timestamp)
                    self.assertEqual(stat.S_IMODE(notice.stat().st_mode), file_mode)
                    self.assertEqual(stat.S_IMODE(notice.parent.stat().st_mode), dir_mode)
                    self.assertEqual(notice.read_bytes(), before)
                    names = sorted(p.name for p in left.iterdir())
                    self.assertEqual(names, sorted(p.name for p in target.iterdir()))
                    self.assertEqual(len(names), 6)
                    self.assertIn("SHA256SUMS", names)
                    self.assertEqual(sum(name.endswith((".rpm", ".deb")) for name in names), 2)
                    differences = [name for name in names
                                   if not filecmp.cmp(left / name, target / name, shallow=False)]
                    self.assertEqual(differences, [], "packaging ambient inputs changed artifact bytes")

            directory = "usr/share/licenses/kryprobe/rust-licenses"
            rel = directory + "/MIT.txt"
            rpm, = left.glob("*.rpm")
            rpm_fields = "%{FILENAMES}\t%{FILEMTIMES}\t%{FILEMODES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\n"
            rpm_files = {}
            for line in subprocess.check_output(
                ["rpm", "-qp", "--qf", "[" + rpm_fields + "]", rpm], text=True
            ).splitlines():
                path, mtime, mode, owner, group = line.split("\t")
                rpm_files[path] = (int(mtime), stat.S_IMODE(int(mode)), owner, group)
            self.assertEqual(rpm_files["/" + rel], (epoch, 0o644, "root", "root"))
            self.assertEqual(rpm_files["/" + directory], (epoch, 0o755, "root", "root"))
            deb, = left.glob("*.deb")
            data = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", deb])
            with tarfile.open(fileobj=io.BytesIO(data)) as payload:
                dirs = (".", "./usr", "./usr/bin", "./usr/lib", "./usr/share",
                        "./usr/share/doc", "./usr/share/licenses", "./" + directory)
                for path in dirs:
                    node = payload.getmember(path)
                    self.assertTrue(node.isdir(), path)
                    self.assertEqual((node.mode, node.uid, node.gid), (0o755, 0, 0), path)
                for path in ("./" + rel, "./usr/share/doc/kryprobe/README.md"):
                    node = payload.getmember(path)
                    self.assertTrue(node.isfile(), path)
                    self.assertEqual((node.mode, node.uid, node.gid), (0o644, 0, 0), path)
                member = payload.getmember("./" + rel)
                self.assertEqual(member.mtime, epoch)
                self.assertEqual(payload.extractfile(member).read(), before)
            data = subprocess.check_output(["dpkg-deb", "--ctrl-tarfile", deb])
            with tarfile.open(fileobj=io.BytesIO(data)) as control:
                for path, expected in ((".", 0o755), ("./control", 0o644)):
                    node = control.getmember(path)
                    self.assertEqual((node.mode, node.uid, node.gid), (expected, 0, 0), path)

    def test_the_musl_notice_is_of_the_version_in_the_toolchain(self):
        """An update of Rust can bring a newer musl; then the notice must follow."""
        rust = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True, cwd=SOURCE).strip())
        library = rust / "lib/rustlib/x86_64-unknown-linux-musl/lib/self-contained/libc.a"
        versions = set(re.findall(rb"\0(1\.\d+\.\d+)\0", library.read_bytes()))
        notice, = (SOURCE / "packaging/release/license-texts").glob("musl-*.txt")
        self.assertEqual(versions, {notice.stem.removeprefix("musl-").encode()})

    def test_notice_normalization_refuses_link_without_changing_its_target(self):
        spec = importlib.util.spec_from_file_location("native", SOURCE / "packaging/build-native.py")
        native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(native)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            notices = root / "notices"
            notices.mkdir()
            outside = root / "outside"
            outside.write_text("unchanged")
            outside.chmod(0o600)
            timestamp = 1790000010
            os.utime(outside, (timestamp, timestamp))
            (notices / "fixture-link").symlink_to(outside)
            with self.assertRaisesRegex(ValueError, "unexpected notice type"):
                native.normalize_notices(notices, 1790000000)
            self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o600)
            self.assertEqual(outside.stat().st_mtime, timestamp)

    def test_links_in_the_packaged_pages_lead_somewhere(self):
        # Exercise the shipping installer layout. Stub only unrelated child
        # processes: native package and pinned sensor qualification run in CI.
        spec = importlib.util.spec_from_file_location("native", SOURCE / "packaging/build-native.py")
        native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(native)
        self.assertEqual({f"schemas/{p.name}" for p in (SOURCE / "schemas").iterdir()},
                         {rel for rel in native.OPERATOR_DOCS if rel.startswith("schemas/")})
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "root"
            sysroot = Path(work) / "rust"
            rust_docs = sysroot / "share/doc/rust"
            (rust_docs / "licenses").mkdir(parents=True)
            (rust_docs / "COPYRIGHT-library.html").write_text("fixture")
            with patch.object(native, "run", return_value=SimpleNamespace(stdout=str(sysroot))), \
                    patch.object(native.shell_help, "files", return_value={"man/man1/x.1": "x"}):
                native.populate(Path(work), Path(work), root, "1.2.3")
            self.assertEqual((root / "usr/share/man/man1/x.1").read_text(), "x")
            doc = root / "usr/share/doc/kryprobe"
            here, web = 0, 0
            tag = "https://github.com/mingulov/kryprobe/blob/v1.2.3/"
            for page in doc.rglob("*.md"):
                for target in re.findall(r"\[[^\]]+\]\(([^)\s]+)\)", page.read_text()):
                    parsed = urlsplit(target)
                    if target.startswith(tag):
                        web += 1
                        path = parsed.path.split("/v1.2.3/", 1)[1]
                        self.assertTrue((SOURCE / path).exists(), target)
                        self.assertFalse((doc / path).exists(), f"{target} is packaged")
                    elif not parsed.scheme and parsed.path:
                        here += 1
                        self.assertTrue((page.parent / parsed.path).exists(),
                                        f"{page.relative_to(doc)}: missing {target}")
            self.assertGreater(min(here, web), 5)
        page = "docs/json.md"
        self.assertEqual(native.with_web_links("[a](../ROADMAP.md#b) [c](policy.md) [d](#e)", page, "1.2.3"),
                         f"[a]({tag}ROADMAP.md#b) [c](policy.md) [d](#e)")
        with self.assertRaisesRegex(ValueError, "no such file: gone.md"):
            native.with_web_links("[a](gone.md)", page, "1.2.3")

