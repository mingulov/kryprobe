# SPDX-License-Identifier: GPL-3.0-or-later
"""Six-payload local stage archive: deterministic builder, guard-
verified members, and the qualified `install.sh --stage` path."""

import gzip
import hashlib
import importlib.util
import io
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = ROOT / "packaging" / "release"
sys.path.insert(0, str(RELEASE_DIR))
import archive_guard  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "stage_archive", ROOT / "packaging" / "build-stage-archive.py")
ARCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ARCH)

INSTALL_SH = ROOT / "packaging" / "install.sh"

SUMS_ORDER = (
    "bin/kryprobe",
    "bin/kryprobe-bpf/kcrypto.bpf.o",
    "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",
    "bin/kryprobe-workload-helper",
    "bin/spine_fixture",
    "kryprobe-bpf/spine.bpf.o",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_file(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def make_stage6(root):
    """Stub six-payload stage mirroring the Rust installer fixture."""
    stage = root / "stage"
    obj = stage / "bin/kryprobe-bpf/kcrypto.bpf.o"
    lifecycle = stage / "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"
    write_file(obj, b"fake-kcrypto-object\n")
    write_file(lifecycle, b"fake-lifecycle-object\n")
    write_file(stage / "kryprobe-bpf/spine.bpf.o", b"fake-spine-object\n")
    # Stub binary computes its doctor paths from $0 at run time, so
    # the staged-identity checks still pass after the archive is
    # extracted somewhere else (the real binary is exe-relative too).
    stub = (
        "#!/bin/sh\n"
        "objects=\"$(dirname -- \"$0\")/kryprobe-bpf\"\n"
        "aggregate=$(sha256sum \"$objects/kcrypto.bpf.o\")\n"
        "lifecycle=$(sha256sum \"$objects/kcrypto-lifecycle.bpf.o\")\n"
        "printf '{\"pins_enforced\":true,\"profile_pins_enforced\":true,"
        "\"objects\":[{\"sha256\":\"%s\",\"path\":\"%s/kcrypto.bpf.o\"},"
        "{\"sha256\":\"%s\",\"path\":\"%s/kcrypto-lifecycle.bpf.o\"}]}\\n' "
        "\"${aggregate%% *}\" \"$objects\" \"${lifecycle%% *}\" \"$objects\"\n")
    write_file(stage / "bin/kryprobe", stub.encode(), 0o755)
    write_file(stage / "bin/kryprobe-workload-helper", b"helper\n", 0o755)
    write_file(stage / "bin/spine_fixture", b"fixture\n", 0o755)
    digest = {rel: sha((stage / rel).read_bytes()) for rel in SUMS_ORDER}
    manifest = (
        '{"kryprobe_release_manifest":4,'
        '"binary":{"path":"bin/kryprobe","sha256":"%(bin)s"},'
        '"helper":{"path":"bin/kryprobe-workload-helper","sha256":"%(helper)s"},'
        '"fixture":{"path":"bin/spine_fixture","sha256":"%(fixture)s"},'
        '"objects":[{"name":"kcrypto.bpf.o",'
        '"path":"bin/kryprobe-bpf/kcrypto.bpf.o","sha256":"%(obj)s"},'
        '{"name":"kcrypto-lifecycle.bpf.o",'
        '"path":"bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",'
        '"sha256":"%(lifecycle)s"}],'
        '"spine_object":{"name":"spine.bpf.o",'
        '"path":"kryprobe-bpf/spine.bpf.o","sha256":"%(spine)s"},'
        '"pins_enforced":true,"profile_pins_enforced":true,'
        '"pin_digests":["%(obj)s","%(lifecycle)s"]}\n'
        % {
            "bin": digest["bin/kryprobe"],
            "helper": digest["bin/kryprobe-workload-helper"],
            "fixture": digest["bin/spine_fixture"],
            "obj": digest["bin/kryprobe-bpf/kcrypto.bpf.o"],
            "lifecycle": digest["bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"],
            "spine": digest["kryprobe-bpf/spine.bpf.o"],
        })
    write_file(stage / "manifest.json", manifest.encode())
    sums = "".join("%s  %s\n" % (digest[rel], rel) for rel in SUMS_ORDER)
    write_file(stage / "sha256sums.txt", sums.encode())
    return stage


class StageArchive(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="stage-archive-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.stage = make_stage6(self.root)

    def build(self, out_name="out.tar.gz"):
        out = self.root / out_name
        ARCH.build_archive(self.stage, INSTALL_SH, out)
        return out

    def test_build_is_deterministic_across_mtimes(self):
        first = self.build("first.tar.gz").read_bytes()
        for path in self.stage.rglob("*"):
            if path.is_file():
                os.utime(path, (1_700_000_000, 1_700_000_000))
        second = self.build("second.tar.gz").read_bytes()
        self.assertEqual(first, second)

    def test_members_match_sources_under_guard(self):
        out = self.build()
        members = archive_guard.regular_files(
            out, ARCH.TOP, allowed_files=ARCH.MEMBER_FILES,
            max_members=16, max_bytes=128 << 20)
        rel = {name[len(ARCH.TOP) + 1:]: data for name, data in members.items()}
        self.assertEqual(set(rel), ARCH.MEMBER_FILES)
        self.assertEqual(rel["packaging/install.sh"], INSTALL_SH.read_bytes())
        for name in SUMS_ORDER:
            self.assertEqual(rel["stage/" + name], (self.stage / name).read_bytes())
        verified = ARCH.verify_archive(out)
        self.assertEqual(set(verified), ARCH.MEMBER_FILES)

    def test_qualified_extract_install_uninstall_path(self):
        out = self.build()
        extract = self.root / "extract"
        extract.mkdir()
        with tarfile.open(out, "r:gz") as tar:
            tar.extractall(extract, filter="data")
        top = extract / ARCH.TOP
        destdir = self.root / "dest"
        install = subprocess.run(
            ["sh", str(top / "packaging/install.sh"),
             "--stage", str(top / "stage"),
             "--destdir", str(destdir), "--prefix", "/t", "--no-mint"],
            capture_output=True, text=True)
        self.assertEqual(install.returncode, 0, install.stderr)
        for name in SUMS_ORDER:
            self.assertTrue((destdir / "t" / name).is_file(), name)
        self.assertTrue(
            (destdir / "t/share/kryprobe/install-receipt.v2").is_file())
        uninstall = subprocess.run(
            ["sh", str(top / "packaging/install.sh"), "--uninstall",
             "--destdir", str(destdir), "--prefix", "/t"],
            capture_output=True, text=True)
        self.assertEqual(uninstall.returncode, 0, uninstall.stderr)
        for name in SUMS_ORDER:
            self.assertFalse((destdir / "t" / name).exists(), name)

    def test_builder_refuses_missing_seventh_symlink_and_bad_sums(self):
        cases = {}
        stage = make_stage6(self.root / "missing")
        (stage / "bin/spine_fixture").unlink()
        cases["missing"] = stage
        stage = make_stage6(self.root / "seventh")
        write_file(stage / "bin/extra", b"seventh\n")
        cases["seventh"] = stage
        stage = make_stage6(self.root / "link")
        spine = stage / "kryprobe-bpf/spine.bpf.o"
        target = self.root / "outside-spine"
        target.write_bytes(spine.read_bytes())
        spine.unlink()
        spine.symlink_to(target)
        cases["symlink"] = stage
        stage = make_stage6(self.root / "badsum")
        write_file(stage / "bin/spine_fixture", b"tampered\n", 0o755)
        cases["badsum"] = stage
        stage = make_stage6(self.root / "v3man")
        manifest = (stage / "manifest.json").read_bytes().replace(b":4,", b":3,")
        (stage / "manifest.json").write_bytes(manifest)
        cases["v3man"] = stage
        for name, stage in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ARCH.StageArchiveError):
                    ARCH.build_archive(stage, INSTALL_SH, self.root / f"{name}.tar.gz")

    def test_verify_refuses_extra_and_duplicate_members(self):
        out = self.build()
        with tarfile.open(out, "r:gz") as tar:
            blobs = {m.name: tar.extractfile(m).read()
                     for m in tar.getmembers() if m.isfile()}
        def retar(path, items):
            raw = io.BytesIO()
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w") as tar:
                    for name, data in items:
                        info = tarfile.TarInfo(name)
                        info.size = len(data)
                        tar.addfile(info, io.BytesIO(data))
            path.write_bytes(raw.getvalue())
        items = sorted(blobs.items())
        extra = self.root / "extra.tar.gz"
        retar(extra, items + [(f"{ARCH.TOP}/stage/bin/extra", b"x")])
        with self.assertRaises(ARCH.StageArchiveError):
            ARCH.verify_archive(extra)
        dup = self.root / "dup.tar.gz"
        retar(dup, items + [items[0]])
        with self.assertRaises(ARCH.StageArchiveError):
            ARCH.verify_archive(dup)

    def test_executable_modes_in_archive(self):
        out = self.build()
        with tarfile.open(out, "r:gz") as tar:
            modes = {m.name: stat.S_IMODE(m.mode) for m in tar.getmembers()}
        for name in ("bin/kryprobe", "bin/kryprobe-workload-helper",
                     "bin/spine_fixture"):
            self.assertEqual(modes[f"{ARCH.TOP}/stage/{name}"], 0o755, name)
        self.assertEqual(modes[f"{ARCH.TOP}/packaging/install.sh"], 0o755)
        self.assertEqual(
            modes[f"{ARCH.TOP}/stage/kryprobe-bpf/spine.bpf.o"], 0o644)


if __name__ == "__main__":
    unittest.main()
