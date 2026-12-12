# SPDX-License-Identifier: GPL-3.0-or-later
"""Finite contracts for release archive inputs, any tag.

Exercises packaging/release/release.py: tag derivation, pins validation
for both schemas, staging verification, archive seals and portable
notes. Version-locked cases parametrize over v0.1.0/v0.2.0/v0.4.0
fixtures; version-agnostic behavior asserts once.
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


def v2_fixtures(version):
    """Four-payload staging fixtures with consistent pins for a version."""
    payload = {rel: f"{version}:{rel}".encode() for rel in REL.PAYLOAD_ORDER_V2}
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


def v1_fixtures():
    """Three-payload v0.1.0 staging fixtures with consistent pins."""
    raw = {"cli": b"v010-cli", "api": b"v010-api", "lifecycle": b"v010-lifecycle"}
    digests = {key: sha(data) for key, data in raw.items()}
    manifest = {
        "binary": {"sha256": digests["cli"]},
        "objects": [{"sha256": digests["api"]}, {"sha256": digests["lifecycle"]}],
        "pin_digests": [digests["api"], digests["lifecycle"]],
    }
    binary = {
        "bin/kryprobe": raw["cli"],
        "bin/kryprobe-bpf/kcrypto.bpf.o": raw["api"],
        "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o": raw["lifecycle"],
        "manifest.json": json.dumps(manifest).encode(),
        "sha256sums.txt": "".join(
            f"{digests[key]}  {key}\n" for key in ("cli", "api", "lifecycle")).encode(),
    }
    vendor = {
        "vendor/one/Cargo.toml": b'[package]\nname = "one"\nversion = "1.0.0"\n',
        "vendor/one/.cargo-checksum.json": b'{}',
        "LICENSES/dependencies/one-1.0.0/LICENSE": b"MIT",
    }
    listing = "".join(f"{sha(data)}  {rel}\n" for rel, data in sorted(vendor.items()))
    pins = {"$schema": "kryprobe/release-pins-1", "release": "0.1.0",
            "payload": {"cli": digests["cli"], "bpf_api": digests["api"],
                        "bpf_lifecycle": digests["lifecycle"]},
            "measured_checkpoints": {"t14": "d" * 40, "demo": "e" * 40},
            "counts": {"tracked_source_files": 407,
                       "binary_archive_members": 134,
                       "source_archive_members": 3383},
            "vendor_tree_sha256": sha(listing.encode()),
            "vendor_tree_files": len(vendor),
            "gpl2_text_sha256": "f" * 64}
    return binary, vendor, pins


def v1_doctor_stdout(pins):
    return json.dumps({
        "pins_enforced": True, "profile_pins_enforced": True,
        "kcrypto": {"sha256": pins["payload"]["bpf_api"]},
        "kcrypto_lifecycle": {"sha256": pins["payload"]["bpf_lifecycle"]},
    })


class TagDerivation(unittest.TestCase):
    def test_names_derive_from_tag(self):
        self.assertEqual(REL.parse_tag("v0.4.0"), "0.4.0")
        self.assertEqual(REL.binary_asset("0.4.0"),
                         "kryprobe-v0.4.0-linux-x86_64.tar.gz")
        self.assertEqual(REL.source_asset("0.4.0"),
                         "kryprobe-v0.4.0-source.tar.gz")
        self.assertEqual(REL.notes_rel("0.4.0"), "docs/releases/v0.4.0.md")

    def test_staging_names_derive_per_schema(self):
        self.assertEqual(REL.binary_stage_v2("0.4.0"),
                         "kryprobe-v0.4.0-stage-linux-x86_64.tar.gz")
        self.assertEqual(REL.source_stage_v2("0.4.0"),
                         "kryprobe-v0.4.0-stage-source.tar.gz")
        self.assertEqual(REL.binary_stage_v1("0.1.0"),
                         "kryprobe-v0.1.0-linux-x86_64.tar.gz")
        self.assertEqual(REL.source_stage_v1("0.1.0"),
                         "kryprobe-v0.1.0-source.tar.gz")

    def test_pins_names_match_convention(self):
        self.assertEqual(REL.expected_pins_name("0.1.0"), "release-pins.json")
        self.assertEqual(REL.expected_pins_name("0.2.0"), "release-pins-v020.json")
        self.assertEqual(REL.expected_pins_name("0.4.0"), "release-pins-0.4.0.json")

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
    def test_real_v010_record_validates(self):
        pins = json.loads((ROOT / "packaging/release-pins.json").read_text())
        self.assertEqual(REL.verified_pins(pins, "0.1.0"), "1")

    def test_real_null_templates_refuse(self):
        for name, version in (("release-pins-v020.json", "0.2.0"),
                              ("release-pins-0.4.0.json", "0.4.0")):
            with self.subTest(pins=name):
                pins = json.loads((ROOT / "packaging" / name).read_text())
                self.assertEqual(pins["release"], version)
                with self.assertRaises(REL.ReleaseError):
                    REL.verified_pins(pins, version)

    def test_cross_release_pins_refuse(self):
        v010 = json.loads((ROOT / "packaging/release-pins.json").read_text())
        with self.assertRaises(REL.ReleaseError):
            REL.verified_pins(v010, "0.2.0")
        _binary, _vendor, pins = v2_fixtures("0.2.0")
        self.assertEqual(REL.verified_pins(pins, "0.2.0"), "2")
        with self.assertRaises(REL.ReleaseError):
            REL.verified_pins(pins, "0.4.0")

    def test_unknown_schema_refuses(self):
        with self.assertRaises(REL.ReleaseError):
            REL.verified_pins({"$schema": "kryprobe/release-pins-9",
                               "release": "0.4.0"}, "0.4.0")

    def test_schema2_for_v010_refuses(self):
        # v0.1.0 is an immutable schema-1 historical record: schema-2
        # pins naming 0.1.0 on either side are refused, symmetric with
        # the schema-1 lock.
        _binary, _vendor, pins = v2_fixtures("0.1.0")
        with self.assertRaisesRegex(REL.ReleaseError, "historical v0.1.0"):
            REL.verified_pins(pins, "0.1.0")
        _binary, _vendor, pins = v2_fixtures("0.4.0")
        pins["release"] = "0.1.0"
        with self.assertRaisesRegex(REL.ReleaseError, "historical v0.1.0"):
            REL.verified_pins(pins, "0.4.0")


class ReleaseInputsV2(unittest.TestCase):
    VERSIONS = ("0.2.0", "0.4.0")

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="release-inputs-")
        self.addCleanup(self.scratch.cleanup)
        self.staging = Path(self.scratch.name)

    def write_inputs(self, version, binary, vendor):
        staging = self.staging / f"staging-{version}"
        staging.mkdir(exist_ok=True)
        write_tar(staging / REL.binary_stage_v2(version),
                  REL.binary_stage_v2(version).removesuffix(".tar.gz"), binary)
        write_tar(staging / REL.source_stage_v2(version),
                  REL.source_stage_v2(version).removesuffix(".tar.gz"), vendor)
        return staging

    def test_exact_inputs_accept(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = v2_fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                got_binary, got_vendor = REL.verify_staging_v2(
                    staging, pins, version)
                self.assertEqual(got_binary, binary)
                self.assertEqual(got_vendor, vendor)

    def test_missing_helper_and_unexpected_member_refuse(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = v2_fixtures(version)
                binary.pop("bin/kryprobe-workload-helper")
                staging = self.write_inputs(version, binary, vendor)
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging_v2(staging, pins, version)
                binary["bin/kryprobe-workload-helper"] = (
                    f"{version}:bin/kryprobe-workload-helper".encode())
                vendor["evidence/raw.csv"] = b"private"
                staging = self.write_inputs(version, binary, vendor)
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging_v2(staging, pins, version)

    def test_unpinned_or_wrong_source_refuses(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = v2_fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                pins["source_commit"] = None
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging_v2(staging, pins, version)
                pins["source_commit"] = "a" * 40
                pins["payload"]["bin/kryprobe-workload-helper"] = "c" * 64
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging_v2(staging, pins, version)

    def test_later_link_refused_before_payload_use(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = v2_fixtures(version)
                staging = self.staging / f"staging-link-{version}"
                staging.mkdir(exist_ok=True)
                top = REL.binary_stage_v2(version).removesuffix(".tar.gz")
                link = tarfile.TarInfo(top + "/bin/kryprobe")
                link.type = tarfile.SYMTYPE
                link.linkname = "../README.txt"
                write_tar(staging / REL.binary_stage_v2(version),
                          top, binary, link)
                write_tar(staging / REL.source_stage_v2(version),
                          REL.source_stage_v2(version).removesuffix(".tar.gz"),
                          vendor)
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging_v2(staging, pins, version)

    def test_missing_dependency_notice_refuses(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = v2_fixtures(version)
                vendor.pop("LICENSES/dependencies/one-1.0.0/LICENSE")
                vendor["LICENSES/dependencies/unrelated/LICENSE"] = b"wrong"
                pins["vendor_tree_files"] = len(vendor)
                listing = "".join(f"{sha(data)}  {rel}\n"
                                  for rel, data in sorted(vendor.items()))
                pins["vendor_tree_sha256"] = sha(listing.encode())
                staging = self.write_inputs(version, binary, vendor)
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging_v2(staging, pins, version)

    def test_delivered_notes_link_to_pinned_source_files(self):
        head = subprocess.check_output(["git", "rev-parse", "HEAD"],
                                       cwd=ROOT, text=True).strip()
        tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"],
                                       cwd=ROOT, text=True).strip()
        targets = {
            # The absorbed v0.2.0 notes point at the successor v0.4.0
            # quick start (the v0.2.0 file was renamed on absorption).
            "0.2.0": ("docs/releases/v0.3.0.md",
                      "docs/kcrypto-quickstart-v0.4.0.md",
                      "docs/deployment.md", "docs/releases/v0.1.0.md"),
            "0.4.0": ("docs/releases/v0.3.0.md",
                      "docs/releases/v0.1.0.md",
                      "docs/kcrypto-quickstart-v0.4.0.md",
                      "docs/deployment.md"),
        }
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = v2_fixtures(version)
                pins["source_commit"] = head
                pins["source_tree"] = tree
                with mock.patch.object(REL, "check_doctor_v2"), \
                        mock.patch.object(REL, "abi_requirements",
                                          return_value={}):
                    made, _, _ = REL.build_once_v2(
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
            REL.portable_notes_v2(source, "a" * 40, "0.4.0")

    def test_missing_notes_refuse(self):
        with self.assertRaisesRegex(REL.ReleaseError, "release notes"):
            REL.portable_notes_v2(self.staging, "a" * 40, "9.9.9")

    def test_rebuilt_dist_outputs_ignored_unexpected_refused(self):
        # A re-dispatch after a post-upload failure re-downloads the
        # draft with the pipeline's own five rebuilt outputs alongside
        # the two staging inputs (v2 stage names carry a -stage- infix,
        # so the rebuilt archives land under distinct names). Exactly
        # those five are ignored, never trusted; anything else refuses.
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = v2_fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                for name in ("RELEASE-MANIFEST.json", "RELEASE-NOTES.md",
                             "SHA256SUMS", REL.binary_asset(version),
                             REL.source_asset(version)):
                    (staging / name).write_bytes(b"rebuilt, never trusted")
                got_binary, got_vendor = REL.verify_staging_v2(
                    staging, pins, version)
                self.assertEqual(got_binary, binary)
                self.assertEqual(got_vendor, vendor)
                (staging / "evidence.csv").write_text("private\n")
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging_v2(staging, pins, version)

    def test_nonregular_staging_entry_refuses(self):
        for version in self.VERSIONS:
            with self.subTest(version=version):
                binary, vendor, pins = v2_fixtures(version)
                staging = self.write_inputs(version, binary, vendor)
                (staging / REL.binary_stage_v2(version)).rename(
                    staging / "real.tar.gz")
                (staging / REL.binary_stage_v2(version)).symlink_to(
                    staging / "real.tar.gz")
                with self.assertRaises(REL.ReleaseError):
                    REL.verify_staging_v2(staging, pins, version)


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", str(repo), *args], text=True, timeout=60).strip()


def init_repo(path):
    path.mkdir(parents=True)
    git(path, "init", "-b", "main", "-q")
    git(path, "config", "user.email", "test@example.invalid")
    git(path, "config", "user.name", "Release Test")
    git(path, "config", "commit.gpgsign", "false")
    return path


def commit_all(repo, message):
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


class ReleaseInputsV1(unittest.TestCase):
    """Historical v0.1.0 path: payload, manifest, self-report, vendor."""

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="release-inputs-v1-")
        self.addCleanup(self.scratch.cleanup)
        self.staging = Path(self.scratch.name)

    def write_inputs(self, binary, vendor):
        write_tar(self.staging / REL.binary_stage_v1("0.1.0"),
                  REL.binary_stage_v1("0.1.0").removesuffix(".tar.gz"), binary)
        write_tar(self.staging / REL.source_stage_v1("0.1.0"),
                  REL.source_stage_v1("0.1.0").removesuffix(".tar.gz"), vendor)

    def doctor_run(self, pins):
        return mock.patch.object(
            REL.subprocess, "run",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout=v1_doctor_stdout(pins)))

    def test_exact_inputs_accept_with_self_report(self):
        binary, vendor, pins = v1_fixtures()
        self.write_inputs(binary, vendor)
        with self.doctor_run(pins) as execute:
            payload, extra, vendor_files, notices = REL.verify_staging_v1(
                self.staging, pins, "0.1.0")
            execute.assert_called_once()
        self.assertEqual(set(payload), {"bin/kryprobe",
                                        "bin/kryprobe-bpf/kcrypto.bpf.o",
                                        "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"})
        self.assertEqual(set(extra), {"manifest.json", "sha256sums.txt"})
        self.assertTrue(any(key.startswith("one/") for key in vendor_files))
        self.assertTrue(notices)

    def test_payload_or_manifest_mismatch_refuses(self):
        binary, vendor, pins = v1_fixtures()
        self.write_inputs(binary, vendor)
        pins["payload"]["cli"] = "c" * 64
        with self.assertRaises(REL.ReleaseError):
            REL.verify_staging_v1(self.staging, pins, "0.1.0")

    def test_vendor_mismatch_refuses_after_self_report(self):
        binary, vendor, pins = v1_fixtures()
        vendor["vendor/one/extra.rs"] = b"unpinned"
        self.write_inputs(binary, vendor)
        with self.doctor_run(pins):
            with self.assertRaises(REL.ReleaseError):
                REL.verify_staging_v1(self.staging, pins, "0.1.0")

    def test_unexpected_staging_file_refuses_rebuilt_ignored(self):
        binary, vendor, pins = v1_fixtures()
        self.write_inputs(binary, vendor)
        (self.staging / "evidence.csv").write_text("private\n")
        with self.assertRaises(REL.ReleaseError):
            REL.verify_staging_v1(self.staging, pins, "0.1.0")
        (self.staging / "evidence.csv").unlink()
        (self.staging / "SHA256SUMS").write_text("rebuilt, never trusted\n")
        with self.doctor_run(pins):
            REL.verify_staging_v1(self.staging, pins, "0.1.0")

    def test_nonregular_staging_entry_refuses(self):
        binary, vendor, pins = v1_fixtures()
        self.write_inputs(binary, vendor)
        (self.staging / REL.binary_stage_v1("0.1.0")).rename(
            self.staging / "real.tar.gz")
        (self.staging / REL.binary_stage_v1("0.1.0")).symlink_to(
            self.staging / "real.tar.gz")
        with self.assertRaises(REL.ReleaseError):
            REL.verify_staging_v1(self.staging, pins, "0.1.0")

    def test_later_link_refused_before_execution(self):
        binary, vendor, pins = v1_fixtures()
        top = REL.binary_stage_v1("0.1.0").removesuffix(".tar.gz")
        link = tarfile.TarInfo(top + "/bin/kryprobe")
        link.type = tarfile.SYMTYPE
        link.linkname = "../README.txt"
        write_tar(self.staging / REL.binary_stage_v1("0.1.0"), top, binary, link)
        write_tar(self.staging / REL.source_stage_v1("0.1.0"),
                  REL.source_stage_v1("0.1.0").removesuffix(".tar.gz"), vendor)
        with mock.patch.object(REL.subprocess, "run", side_effect=AssertionError(
            "untrusted executable was reached"
        )) as execute:
            with self.assertRaises(REL.ReleaseError):
                REL.verify_staging_v1(self.staging, pins, "0.1.0")
            execute.assert_not_called()

    def test_self_report_mismatch_refuses(self):
        binary, vendor, pins = v1_fixtures()
        self.write_inputs(binary, vendor)
        bad = json.loads(v1_doctor_stdout(pins))
        bad["kcrypto"]["sha256"] = "c" * 64
        with mock.patch.object(REL.subprocess, "run", return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps(bad))):
            with self.assertRaises(REL.ReleaseError):
                REL.verify_staging_v1(self.staging, pins, "0.1.0")

    def test_git_identity_binds_tag_peel_and_clean_tree(self):
        repo = init_repo(Path(self.scratch.name) / "repo")
        (repo / "crates").mkdir()
        (repo / "crates" / "lib.rs").write_text("measured\n")
        (repo / "Cargo.toml").write_text("[workspace]\n")
        t14 = commit_all(repo, "measured T14")
        (repo / "docs").mkdir()
        (repo / "docs" / "notes.md").write_text("later docs\n")
        peel = commit_all(repo, "release source")
        git(repo, "tag", "v0.1.0")
        _binary, _vendor, pins = v1_fixtures()
        pins["measured_checkpoints"]["t14"] = t14
        got_peel, got_tree = REL.git_identity_v1(repo, "v0.1.0", pins)
        self.assertEqual(got_peel, peel)
        self.assertEqual(got_tree, git(repo, "rev-parse", "HEAD^{tree}"))
        (repo / "crates" / "lib.rs").write_text("dirty\n")
        with self.assertRaisesRegex(REL.ReleaseError, "uncommitted"):
            REL.git_identity_v1(repo, "v0.1.0", pins)

    def test_git_identity_refuses_build_input_delta(self):
        repo = init_repo(Path(self.scratch.name) / "repo-delta")
        (repo / "crates").mkdir()
        (repo / "crates" / "lib.rs").write_text("measured\n")
        t14 = commit_all(repo, "measured T14")
        (repo / "crates" / "lib.rs").write_text("changed\n")
        commit_all(repo, "release source")
        git(repo, "tag", "v0.1.0")
        _binary, _vendor, pins = v1_fixtures()
        pins["measured_checkpoints"]["t14"] = t14
        with self.assertRaisesRegex(REL.ReleaseError, "differ from measured T14"):
            REL.git_identity_v1(repo, "v0.1.0", pins)

    def test_notes_link_to_tag_tree_files(self):
        repo = init_repo(Path(self.scratch.name) / "repo-notes")
        (repo / "docs" / "releases").mkdir(parents=True)
        (repo / "docs" / "guide.md").write_text("guide\n")
        (repo / "docs" / "releases" / "v0.1.0.md").write_text(
            "See [one](../guide.md), [two](../guide.md), "
            "[three](../guide.md) and [four](../guide.md).\n")
        peel = commit_all(repo, "notes source")
        notes = REL.portable_notes_v1(repo, peel, "0.1.0")
        self.assertEqual(
            notes.count(f"https://github.com/mingulov/kryprobe/blob/{peel}/docs/guide.md"),
            4)

    def test_notes_refuse_bad_links(self):
        repo = init_repo(Path(self.scratch.name) / "repo-badnotes")
        (repo / "docs" / "releases").mkdir(parents=True)
        notes_file = repo / "docs" / "releases" / "v0.1.0.md"
        notes_file.write_text("[placeholder](../guide.md)\n")
        (repo / "docs" / "guide.md").write_text("guide\n")
        peel = commit_all(repo, "bad notes source")
        # Missing target and absolute host path: git has no such blob.
        for body in ("[gone](../missing.md)\n", "[host](/etc/passwd)\n"):
            with self.subTest(body=body):
                notes_file.write_text(body)
                with self.assertRaises(subprocess.CalledProcessError):
                    REL.portable_notes_v1(repo, peel, "0.1.0")
        # Escaping link: refused before git is consulted.
        notes_file.write_text("[out](../../../etc/passwd)\n")
        with self.assertRaises(AssertionError):
            REL.portable_notes_v1(repo, peel, "0.1.0")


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

    def test_legacy_pack_preserves_modes_deterministically(self):
        with tempfile.TemporaryDirectory(prefix="release-seal-v1-") as scratch:
            root = Path(scratch) / "bundle"
            root.mkdir()
            (root / "tool").write_bytes(b"exec")
            (root / "tool").chmod(0o755)
            (root / "plain.txt").write_text("content")
            first = Path(scratch) / "a.tar.gz"
            second = Path(scratch) / "b.tar.gz"
            seal = REL.pack_v1(root, first, "a.tar.gz")
            REL.pack_v1(root, second, "a.tar.gz")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(seal["asset"], "a.tar.gz")
            with tarfile.open(first, "r:gz") as tar:
                modes = {m.name: m.mode for m in tar if m.isfile()}
            self.assertEqual(modes["bundle/tool"], 0o755)
            self.assertEqual(modes["bundle/plain.txt"] & 0o777, 0o644)


if __name__ == "__main__":
    unittest.main()
