# SPDX-License-Identifier: GPL-3.0-or-later
"""Finite contracts for the v0.2.0 draft archive inputs."""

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
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = ROOT / "packaging/release"
sys.path.insert(0, str(RELEASE_DIR))
SPEC = importlib.util.spec_from_file_location("v020_release", RELEASE_DIR / "v020.py")
V020 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V020)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_tar(path, top, files, later=None):
    with tarfile.open(path, "w:gz") as tar:
        for rel, data in files.items():
            member = tarfile.TarInfo(f"{top}/{rel}")
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
        if later:
            tar.addfile(later)


class V020Inputs(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="v020-inputs-")
        self.addCleanup(self.scratch.cleanup)
        self.staging = Path(self.scratch.name)
        self.payload = {rel: rel.encode() for rel in (
            "bin/kryprobe", "bin/kryprobe-workload-helper",
            "bin/kryprobe-bpf/kcrypto.bpf.o",
            "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",
        )}
        digests = {rel: sha(data) for rel, data in self.payload.items()}
        manifest = {
            "kryprobe_release_manifest": 3,
            "binary": {"path": "bin/kryprobe", "sha256": digests["bin/kryprobe"]},
            "helper": {"path": "bin/kryprobe-workload-helper",
                       "sha256": digests["bin/kryprobe-workload-helper"]},
            "objects": [
                {"name": "kcrypto.bpf.o", "path": "bin/kryprobe-bpf/kcrypto.bpf.o",
                 "sha256": digests["bin/kryprobe-bpf/kcrypto.bpf.o"]},
                {"name": "kcrypto-lifecycle.bpf.o",
                 "path": "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",
                 "sha256": digests["bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"]},
            ],
            "pins_enforced": True,
            "profile_pins_enforced": True,
            "pin_digests": [digests["bin/kryprobe-bpf/kcrypto.bpf.o"],
                            digests["bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"]],
        }
        self.binary = dict(self.payload)
        self.binary["manifest.json"] = (json.dumps(manifest, separators=(",", ":")) + "\n").encode()
        self.binary["sha256sums.txt"] = "".join(
            f"{digests[rel]}  {rel}\n" for rel in (
                "bin/kryprobe", "bin/kryprobe-bpf/kcrypto.bpf.o",
                "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",
                "bin/kryprobe-workload-helper",
            )).encode()
        self.vendor = {
            "vendor/one/Cargo.toml": b'[package]\nname = "one"\nversion = "1.0.0"\n',
            "vendor/one/.cargo-checksum.json": b'{}',
            "vendor/one/src/lib.rs": b"one",
            "LICENSES/dependencies/one-1.0.0/LICENSE": b"MIT",
        }
        listing = "".join(f"{sha(data)}  {rel}\n" for rel, data in sorted(self.vendor.items()))
        self.pins = {"$schema": "kryprobe/release-pins-2", "release": "0.2.0",
                     "source_commit": "a" * 40, "source_tree": "b" * 40,
                     "payload": digests,
                     "vendor_tree_sha256": sha(listing.encode()),
                     "vendor_tree_files": len(self.vendor)}
        self.write_inputs()

    def write_inputs(self):
        write_tar(self.staging / V020.BINARY_STAGE, V020.BINARY_STAGE.removesuffix(".tar.gz"),
                  self.binary)
        write_tar(self.staging / V020.SOURCE_STAGE, V020.SOURCE_STAGE.removesuffix(".tar.gz"),
                  self.vendor)

    def test_exact_inputs_accept(self):
        binary, vendor = V020.verify_staging(self.staging, self.pins)
        self.assertEqual(binary, self.binary)
        self.assertEqual(vendor, self.vendor)

    def test_missing_helper_and_unexpected_member_refuse(self):
        self.binary.pop("bin/kryprobe-workload-helper")
        self.write_inputs()
        with self.assertRaises(V020.ReleaseError):
            V020.verify_staging(self.staging, self.pins)
        self.binary["bin/kryprobe-workload-helper"] = self.payload["bin/kryprobe-workload-helper"]
        self.vendor["evidence/raw.csv"] = b"private"
        self.write_inputs()
        with self.assertRaises(V020.ReleaseError):
            V020.verify_staging(self.staging, self.pins)

    def test_unpinned_or_wrong_source_refuses(self):
        self.pins["source_commit"] = None
        with self.assertRaises(V020.ReleaseError):
            V020.verify_staging(self.staging, self.pins)
        self.pins["source_commit"] = "a" * 40
        self.pins["payload"]["bin/kryprobe-workload-helper"] = "c" * 64
        with self.assertRaises(V020.ReleaseError):
            V020.verify_staging(self.staging, self.pins)

    def test_later_link_refused_before_payload_use(self):
        link = tarfile.TarInfo(V020.BINARY_STAGE.removesuffix(".tar.gz") + "/bin/kryprobe")
        link.type = tarfile.SYMTYPE
        link.linkname = "../README.txt"
        write_tar(self.staging / V020.BINARY_STAGE,
                  V020.BINARY_STAGE.removesuffix(".tar.gz"), self.binary, link)
        with self.assertRaises(V020.ReleaseError):
            V020.verify_staging(self.staging, self.pins)

    def test_missing_dependency_notice_refuses(self):
        self.vendor.pop("LICENSES/dependencies/one-1.0.0/LICENSE")
        self.vendor["LICENSES/dependencies/unrelated/LICENSE"] = b"wrong"
        self.pins["vendor_tree_files"] = len(self.vendor)
        listing = "".join(f"{sha(data)}  {rel}\n" for rel, data in sorted(self.vendor.items()))
        self.pins["vendor_tree_sha256"] = sha(listing.encode())
        self.write_inputs()
        with self.assertRaises(V020.ReleaseError):
            V020.verify_staging(self.staging, self.pins)

    def test_archive_seal_names_delivered_asset(self):
        root = self.staging / "bundle"
        root.mkdir()
        (root / "file.txt").write_text("content")
        temporary = self.staging / "a-bundle.tar.gz"
        seal = V020.pack(root, temporary, "bundle.tar.gz")
        self.assertEqual(seal["asset"], "bundle.tar.gz")
        self.assertEqual(seal["sha256"], sha(temporary.read_bytes()))

    def test_delivered_notes_link_to_pinned_source_files(self):
        head = subprocess.check_output(["git", "rev-parse", "HEAD"],
                                       cwd=ROOT, text=True).strip()
        tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"],
                                       cwd=ROOT, text=True).strip()
        self.pins["source_commit"] = head
        self.pins["source_tree"] = tree
        with mock.patch.object(V020, "check_doctor"), mock.patch.object(
            V020, "abi_requirements", return_value={}
        ):
            binary, _, _ = V020.build_once(
                ROOT, head, tree, self.pins, b"{}", self.binary, self.vendor,
                self.staging / "work")
        notes = (binary / "RELEASE-NOTES.md").read_text()
        # The absorbed v0.2.0 notes point at the successor v0.3.0
        # quick start (the v0.2.0 file was renamed on absorption).
        for target in ("docs/kcrypto-quickstart-v0.3.0.md",
                       "docs/deployment.md", "docs/releases/v0.1.0.md"):
            self.assertIn(
                f"https://github.com/mingulov/kryprobe/blob/{head}/{target}", notes)

    def test_delivered_notes_refuse_absolute_host_link(self):
        source = self.staging / "source"
        notes = source / "docs/releases/v0.2.0.md"
        notes.parent.mkdir(parents=True)
        notes.write_text("[host](/etc/passwd)\n")
        with self.assertRaisesRegex(V020.ReleaseError, "release notes link"):
            V020.portable_notes(source, "a" * 40)


if __name__ == "__main__":
    unittest.main()
