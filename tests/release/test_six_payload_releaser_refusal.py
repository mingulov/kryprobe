# SPDX-License-Identifier: GPL-3.0-or-later
"""The untouched schema-2 releaser refuses six payloads: its exact
asset set stays the historical four. The qualified v0.5.0 artifact
is the local stage archive, never this publication path."""

import hashlib
import importlib.util
import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIR = ROOT / "packaging" / "release"
sys.path.insert(0, str(RELEASE_DIR))
SPEC = importlib.util.spec_from_file_location(
    "general_release", RELEASE_DIR / "release.py")
REL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REL)

VERSION = "0.5.0"
SPINE_PAIR = ("bin/spine_fixture", "kryprobe-bpf/spine.bpf.o")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_tar(path, top, files):
    with tarfile.open(path, "w:gz") as tar:
        for rel, data in files.items():
            member = tarfile.TarInfo(f"{top}/{rel}")
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))


def fixtures():
    payload = {rel: f"{VERSION}:{rel}".encode() for rel in REL.PAYLOAD_ORDER}
    digests = {rel: sha(data) for rel, data in payload.items()}
    binary = dict(payload)
    binary["manifest.json"] = REL.manifest_bytes(digests)
    binary["sha256sums.txt"] = REL.sums_bytes(digests)
    vendor = {
        "vendor/one/Cargo.toml": b'[package]\nname = "one"\nversion = "1.0.0"\n',
        "vendor/one/.cargo-checksum.json": b"{}",
        "vendor/one/src/lib.rs": b"one",
        "LICENSES/dependencies/one-1.0.0/LICENSE": b"MIT",
    }
    listing = "".join(f"{sha(data)}  {rel}\n" for rel, data in sorted(vendor.items()))
    pins = {"$schema": "kryprobe/release-pins-2", "release": VERSION,
            "source_commit": "a" * 40, "source_tree": "b" * 40,
            "payload": digests,
            "vendor_tree_sha256": sha(listing.encode()),
            "vendor_tree_files": len(vendor)}
    return binary, vendor, pins


class ReleaserRefusesSixPayloads(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="releaser-six-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)

    def stage(self, binary, vendor):
        staging = self.root / "staging"
        staging.mkdir(exist_ok=True)
        write_tar(staging / REL.binary_stage(VERSION),
                  REL.binary_stage(VERSION).removesuffix(".tar.gz"), binary)
        write_tar(staging / REL.source_stage(VERSION),
                  REL.source_stage(VERSION).removesuffix(".tar.gz"), vendor)
        return staging

    def test_four_payload_positive_control_accepts(self):
        binary, vendor, pins = fixtures()
        got_binary, got_vendor = REL.verify_staging(
            self.stage(binary, vendor), pins, VERSION)
        self.assertEqual(got_binary, binary)
        self.assertEqual(got_vendor, vendor)

    def test_six_payload_stage_refuses(self):
        binary, vendor, pins = fixtures()
        for rel in SPINE_PAIR:
            binary[rel] = f"{VERSION}:{rel}".encode()
        with self.assertRaises(REL.ReleaseError):
            REL.verify_staging(self.stage(binary, vendor), pins, VERSION)

    def test_six_payload_pins_refuse(self):
        _, _, pins = fixtures()
        for rel in SPINE_PAIR:
            pins["payload"][rel] = "0" * 64
        with self.assertRaises(REL.ReleaseError) as caught:
            REL.verified_pins(pins, VERSION)
        self.assertIn("four exact payload pins", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
