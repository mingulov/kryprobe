# SPDX-License-Identifier: GPL-3.0-or-later
"""Finite contracts for release archive inputs, any tag.

Exercises packaging/release/release.py: tag derivation, schema-2 pins
validation, staging verification, archive seals and portable notes.
Cases are version-agnostic (asserted once) or parametrized over current
synthetic fixtures; only schema-2 pins are accepted.
"""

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
SPEC = importlib.util.spec_from_file_location("general_release", RELEASE_DIR / "release.py")
REL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REL)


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


def fixtures(version):
    """Four-payload staging fixtures with consistent pins for a version."""
    payload = {rel: f"{version}:{rel}".encode() for rel in REL.PAYLOAD_ORDER}
    digests = {rel: sha(data) for rel, data in payload.items()}
    binary = dict(payload)
    binary["manifest.json"] = REL.manifest_bytes(digests)
    binary["sha256sums.txt"] = REL.sums_bytes(digests)
    vendor = {
        "vendor/one/Cargo.toml": b'[package]\nname = "one"\nversion = "1.0.0"\n',
        "vendor/one/.cargo-checksum.json": b'{}',
        "vendor/one/src/lib.rs": b"one",
        "LICENSES/dependencies/one-1.0.0/LICENSE": b"MIT",
    }
    listing = "".join(f"{sha(data)}  {rel}\n" for rel, data in sorted(vendor.items()))
    pins = {"$schema": "kryprobe/release-pins-2", "release": version,
            "source_commit": "a" * 40, "source_tree": "b" * 40,
            "payload": digests,
            "vendor_tree_sha256": sha(listing.encode()),
            "vendor_tree_files": len(vendor)}
    return binary, vendor, pins


class TagDerivation(unittest.TestCase):
    def test_names_derive_from_tag(self):
        self.assertEqual(REL.parse_tag("v0.4.0"), "0.4.0")
        self.assertEqual(REL.binary_asset("0.4.0"),
                         "kryprobe-v0.4.0-linux-x86_64.tar.gz")
        self.assertEqual(REL.source_asset("0.4.0"),
                         "kryprobe-v0.4.0-source.tar.gz")
        self.assertEqual(REL.notes_rel("0.4.0"), "docs/releases/v0.4.0.md")

    def test_staging_names_derive_from_tag(self):
        self.assertEqual(REL.binary_stage("0.4.0"),
                         "kryprobe-v0.4.0-stage-linux-x86_64.tar.gz")
        self.assertEqual(REL.source_stage("0.4.0"),
                         "kryprobe-v0.4.0-stage-source.tar.gz")

    def test_pins_names_match_convention(self):
        self.assertEqual(REL.expected_pins_name("0.4.0"), "release-pins-0.4.0.json")
        self.assertEqual(REL.expected_pins_name("1.0.0"), "release-pins-1.0.0.json")

    def test_malformed_tags_refuse(self):
        for bad in ("0.4.0", "v0.4", "v1.2.3.4", "release-9.9.9", ""):
            with self.subTest(tag=bad), self.assertRaises(REL.ReleaseError):
                REL.parse_tag(bad)

    def test_non_ascii_digits_refuse(self):
        # TAG_RE is [0-9], matching the CI grep: Python \d would accept
        # non-ASCII decimal digits (Arabic-Indic, fullwidth) that the
        # workflow gate rejects.
        for bad in ("v٠.٤.٠", "v４.０.０", "v0.٤.0"):
            with self.subTest(tag=bad), self.assertRaises(REL.ReleaseError):
                REL.parse_tag(bad)


class PinsValidation(unittest.TestCase):
    def test_historical_schema1_record_refuses(self):
        # The preserved historical schema-1 pins file is refused like
        # any other non-schema-2 pins: absence of valid schema-2 pins
        # is the refusal, with no version-specific code.
        pins = json.loads((ROOT / "packaging/release-pins.json").read_text())
        with self.assertRaisesRegex(REL.ReleaseError, "unknown"):
            REL.verified_pins(pins, "0.1.0")

    def test_real_null_template_refuses(self):
        pins = json.loads((ROOT / "packaging/release-pins-0.4.0.json").read_text())
        self.assertEqual(pins["release"], "0.4.0")
        with self.assertRaises(REL.ReleaseError):
            REL.verified_pins(pins, "0.4.0")

    def test_cross_release_pins_refuse(self):
        _binary, _vendor, pins = fixtures("0.4.0")
        REL.verified_pins(pins, "0.4.0")
        with self.assertRaises(REL.ReleaseError):
            REL.verified_pins(pins, "9.9.9")

    def test_unknown_schema_refuses(self):
        for schema in ("kryprobe/release-pins-9", "kryprobe/release-pins-1",
                       None):
            with self.subTest(schema=schema):
                with self.assertRaises(REL.ReleaseError):
                    REL.verified_pins({"$schema": schema,
                                       "release": "0.4.0"}, "0.4.0")


class ReleaseInputs(unittest.TestCase):
    VERSIONS = ("0.4.0",)

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="release-inputs-")
        self.addCleanup(self.scratch.cleanup)
        self.staging = Path(self.scratch.name)

    def write_inputs(self, version, binary, vendor):
        staging = self.staging / f"staging-{version}"
        staging.mkdir(exist_ok=True)
        write_tar(staging / REL.binary_stage(version),
                  REL.binary_stage(version).removesuffix(".tar.gz"), binary)
        write_tar(staging / REL.source_stage(version),
                  REL.source_stage(version).removesuffix(".tar.gz"), vendor)
        return staging

    def test_exact_inputs_accept(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                got_binary, got_vendor = REL.verify_staging(
                    staging, pins, version)
                self.assertEqual(got_binary, binary)
                self.assertEqual(got_vendor, vendor)

    def test_missing_helper_and_unexpected_member_refuse(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                binary.pop("bin/kryprobe-workload-helper")
                staging = self.write_inputs(version, binary, vendor)
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging(staging, pins, version)
                binary["bin/kryprobe-workload-helper"] = (
                    f"{version}:bin/kryprobe-workload-helper".encode())
                vendor["evidence/raw.csv"] = b"private"
                staging = self.write_inputs(version, binary, vendor)
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging(staging, pins, version)

    def test_unpinned_source_refuses(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                pins["source_commit"] = None
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging(staging, pins, version)

    def test_wrong_source_identity_refuses(self):
        # The payload is otherwise valid: staging verifies against these
        # pins before the source identity pins go wrong. The wrong
        # commit/tree pins stay wrong (never restored) and the refusal
        # must name identity enforcement, proving git_identity compares
        # the checkout against the pins instead of passing shape alone.
        head = subprocess.check_output(["git", "rev-parse", "HEAD"],
                                       cwd=ROOT, text=True).strip()
        tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"],
                                       cwd=ROOT, text=True).strip()
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                got_binary, _ = REL.verify_staging(staging, pins, version)
                self.assertEqual(got_binary, binary)
                pins["source_commit"] = "c" * 40
                pins["source_tree"] = "d" * 40
                self.assertNotEqual(head, pins["source_commit"])
                self.assertNotEqual(tree, pins["source_tree"])
                with self.assertRaisesRegex(
                        REL.ReleaseError,
                        "source checkout differs from exact source pins"):
                    REL.git_identity(ROOT, pins, version)
                with self.assertRaisesRegex(
                        REL.ReleaseError,
                        "source checkout differs from exact source pins"):
                    REL.verify_only(ROOT, staging, pins, f"v{version}")

    def test_wrong_payload_digest_refuses(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                pins["payload"]["bin/kryprobe-workload-helper"] = "c" * 64
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging(staging, pins, version)

    def test_later_link_refused_before_payload_use(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                staging = self.staging / f"staging-link-{version}"
                staging.mkdir(exist_ok=True)
                top = REL.binary_stage(version).removesuffix(".tar.gz")
                link = tarfile.TarInfo(top + "/bin/kryprobe")
                link.type = tarfile.SYMTYPE
                link.linkname = "../README.txt"
                write_tar(staging / REL.binary_stage(version),
                          top, binary, link)
                write_tar(staging / REL.source_stage(version),
                          REL.source_stage(version).removesuffix(".tar.gz"),
                          vendor)
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging(staging, pins, version)

    def test_missing_dependency_notice_refuses(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                vendor.pop("LICENSES/dependencies/one-1.0.0/LICENSE")
                vendor["LICENSES/dependencies/unrelated/LICENSE"] = b"wrong"
                pins["vendor_tree_files"] = len(vendor)
                listing = "".join(f"{sha(data)}  {rel}\n"
                                  for rel, data in sorted(vendor.items()))
                pins["vendor_tree_sha256"] = sha(listing.encode())
                staging = self.write_inputs(version, binary, vendor)
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging(staging, pins, version)

    def test_delivered_notes_link_to_pinned_source_files(self):
        head = subprocess.check_output(["git", "rev-parse", "HEAD"],
                                       cwd=ROOT, text=True).strip()
        tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"],
                                       cwd=ROOT, text=True).strip()
        targets = {
            "0.4.0": ("docs/releases/v0.3.0.md",
                      "docs/releases/v0.1.0.md",
                      "docs/kcrypto-quickstart-v0.4.0.md",
                      "docs/deployment.md"),
        }
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                pins["source_commit"] = head
                pins["source_tree"] = tree
                with mock.patch.object(REL, "check_doctor"), \
                        mock.patch.object(REL, "abi_requirements",
                                          return_value={}):
                    made, _, _ = REL.build_once(
                        ROOT, head, tree, pins, b"{}", binary, vendor,
                        self.staging / f"work-{version}", version)
                notes = (made / "RELEASE-NOTES.md").read_text()
                for target in targets[version]:
                    self.assertIn(
                        f"https://github.com/mingulov/kryprobe/blob/{head}/{target}",
                        notes)

    def test_delivered_notes_refuse_absolute_host_link(self):
        source = self.staging / "source"
        notes = source / "docs/releases/v0.4.0.md"
        notes.parent.mkdir(parents=True)
        notes.write_text("[host](/etc/passwd)\n")
        with self.assertRaisesRegex(REL.ReleaseError, "release notes link"):
            REL.portable_notes(source, "a" * 40, "0.4.0")

    def test_missing_notes_refuse(self):
        with self.assertRaisesRegex(REL.ReleaseError, "release notes"):
            REL.portable_notes(self.staging, "a" * 40, "9.9.9")

    def test_rebuilt_dist_outputs_ignored_unexpected_refused(self):
        # A re-dispatch after a post-upload failure re-downloads the
        # draft with the pipeline's own five rebuilt outputs alongside
        # the two staging inputs (stage names carry a -stage- infix,
        # so the rebuilt archives land under distinct names). Exactly
        # those five are ignored, never trusted; anything else refuses.
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                for name in ("RELEASE-MANIFEST.json", "RELEASE-NOTES.md",
                             "SHA256SUMS", REL.binary_asset(version),
                             REL.source_asset(version)):
                    (staging / name).write_bytes(b"rebuilt, never trusted")
                got_binary, got_vendor = REL.verify_staging(
                    staging, pins, version)
                self.assertEqual(got_binary, binary)
                self.assertEqual(got_vendor, vendor)
                (staging / "evidence.csv").write_text("private\n")
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging(staging, pins, version)

    def test_nonregular_staging_entry_refuses(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                (staging / REL.binary_stage(version)).rename(
                    staging / "real.tar.gz")
                (staging / REL.binary_stage(version)).symlink_to(
                    staging / "real.tar.gz")
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging(staging, pins, version)


class ArchiveSeals(unittest.TestCase):
    def test_seal_names_delivered_asset(self):
        with tempfile.TemporaryDirectory(prefix="release-seal-") as scratch:
            root = Path(scratch) / "bundle"
            root.mkdir()
            (root / "file.txt").write_text("content")
            temporary = Path(scratch) / "a-bundle.tar.gz"
            seal = REL.pack(root, temporary, "bundle.tar.gz")
            self.assertEqual(seal["asset"], "bundle.tar.gz")
            self.assertEqual(seal["sha256"], sha(temporary.read_bytes()))

    def test_pack_is_deterministic(self):
        with tempfile.TemporaryDirectory(prefix="release-seal-") as scratch:
            root = Path(scratch) / "bundle"
            (root / "sub").mkdir(parents=True)
            (root / "tool").write_bytes(b"exec")
            (root / "tool").chmod(0o755)
            (root / "sub" / "file.txt").write_text("content")
            first = Path(scratch) / "a.tar.gz"
            second = Path(scratch) / "b.tar.gz"
            REL.pack(root, first, "a.tar.gz")
            REL.pack(root, second, "b.tar.gz")
            self.assertEqual(first.read_bytes(), second.read_bytes())


if __name__ == "__main__":
    unittest.main()
