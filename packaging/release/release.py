#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Assemble any KryProbe release from exact source and staged input pins.

Single tag-parameterized releaser. Everything derives from --tag vX.Y.Z:
stage/archive asset names (kryprobe-vX.Y.Z-*), the notes path
(docs/releases/vX.Y.Z.md, which must exist in the pinned source), and the
expected pins filename (packaging/release-pins-<ver>.json, with the two
historical names grandfathered: release-pins.json for v0.1.0,
release-pins-v020.json for v0.2.0).

Pins dispatch on "$schema". Schema kryprobe/release-pins-2 (four payloads:
CLI, two BPF objects, workload helper) serves any tag except v0.1.0;
schema kryprobe/release-pins-1 is the historical v0.1.0 record and only
runs for tag v0.1.0. Both paths
fail closed: pins-shape validation including release==version, exact
source commit/tree enforcement, untrusted-staging archive guards (shared
archive_guard.py), deterministic double-build byte comparison, an
installed-consumer version check, portable-notes link resolution against
the pinned source, and readback discipline on every delivered byte.

Usage:
  release.py --tag vX.Y.Z --src DIR --staging DIR --pins FILE \
      --work DIR --out DIR
  release.py --verify-only --tag vX.Y.Z --src DIR --staging DIR --pins FILE

--verify-only checks pins, source identity and staging without building.
Full assembly re-verifies everything itself; it never trusts an earlier
--verify-only pass (staging is untrusted until each byte matches pins).
Stdlib plus archive_guard only.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path, PurePosixPath

from archive_guard import (
    ArchiveError, V01_BINARY_FILES,
    regular_files,
)

# [0-9], not \d: Python \d matches non-ASCII decimal digits that the
# workflow grep gate ([0-9]) rejects, so \d would accept tags CI refuses.
TAG_RE = re.compile(r"v([0-9]+\.[0-9]+\.[0-9]+)\Z")
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA64 = re.compile(r"[0-9a-f]{64}\Z")

PAYLOAD_ORDER_V2 = (
    "bin/kryprobe",
    "bin/kryprobe-bpf/kcrypto.bpf.o",
    "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",
    "bin/kryprobe-workload-helper",
)
BINARY_FILES_V2 = set(PAYLOAD_ORDER_V2) | {"manifest.json", "sha256sums.txt"}
SOURCE_PREFIXES = ("vendor/", "LICENSES/dependencies/")
REBUILT_NON_INPUTS = {"RELEASE-MANIFEST.json", "RELEASE-NOTES.md", "SHA256SUMS"}

# v0.1.0 legacy flow: runtime build inputs must be identical to the
# measured T14 commit, and the v1 staging binary allowlist is the
# historical delivered-binary member set plus dependency notices.
BUILD_INPUTS_V1 = ["crates", "xtask", "packaging", "Cargo.toml", "Cargo.lock",
                   "rust-toolchain.toml", ".cargo"]

SCHEMA_V1 = "kryprobe/release-pins-1"
SCHEMA_V2 = "kryprobe/release-pins-2"


class ReleaseError(ValueError):
    """A candidate input does not match the reviewed release contract."""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def parse_tag(tag):
    """Return the X.Y.Z version for a vX.Y.Z tag, else refuse.

    The refusal reason is static: raw tag input is never echoed.
    """
    match = TAG_RE.fullmatch(tag or "")
    if not match:
        raise ReleaseError("tag is not a vX.Y.Z release tag")
    return match.group(1)


def expected_pins_name(version):
    """Pins filename derived from the release version.

    New releases use release-pins-<ver>.json (dotted, matching the tag,
    archive and notes names). The two historical files keep their names:
    release-pins.json (v0.1.0) and release-pins-v020.json (v0.2.0).
    """
    if version == "0.1.0":
        return "release-pins.json"
    if version == "0.2.0":
        return "release-pins-v020.json"
    return f"release-pins-{version}.json"


def binary_asset(version):
    return f"kryprobe-v{version}-linux-x86_64.tar.gz"


def source_asset(version):
    return f"kryprobe-v{version}-source.tar.gz"


def binary_stage_v2(version):
    return f"kryprobe-v{version}-stage-linux-x86_64.tar.gz"


def source_stage_v2(version):
    return f"kryprobe-v{version}-stage-source.tar.gz"


def binary_stage_v1(version):
    return f"kryprobe-v{version}-linux-x86_64.tar.gz"


def source_stage_v1(version):
    return f"kryprobe-v{version}-source.tar.gz"


def notes_rel(version):
    return f"docs/releases/v{version}.md"


def manifest_bytes(digests):
    cli, api, lifecycle, helper = (digests[rel] for rel in PAYLOAD_ORDER_V2)
    doc = {
        "kryprobe_release_manifest": 3,
        "binary": {"path": "bin/kryprobe", "sha256": cli},
        "helper": {"path": "bin/kryprobe-workload-helper", "sha256": helper},
        "objects": [
            {"name": "kcrypto.bpf.o", "path": "bin/kryprobe-bpf/kcrypto.bpf.o", "sha256": api},
            {"name": "kcrypto-lifecycle.bpf.o",
             "path": "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o", "sha256": lifecycle},
        ],
        "pins_enforced": True,
        "profile_pins_enforced": True,
        "pin_digests": [api, lifecycle],
    }
    return (json.dumps(doc, separators=(",", ":")) + "\n").encode()


def sums_bytes(digests):
    return "".join(f"{digests[rel]}  {rel}\n" for rel in PAYLOAD_ORDER_V2).encode()


def verified_pins(pins, version):
    """Validate pins shape including release==version; return the schema.

    Schema 2 serves any tag except the historical v0.1.0. Schema 1 is
    the historical v0.1.0 record and only runs for that tag. Null
    placeholder pins are refused here, so a bootstrap pins file can
    never assemble or publish.
    """
    if not isinstance(pins, dict):
        raise ReleaseError("release pins are not an object")
    schema = pins.get("$schema")
    if schema == SCHEMA_V1:
        return _verified_pins_v1(pins, version)
    if schema == SCHEMA_V2:
        return _verified_pins_v2(pins, version)
    raise ReleaseError("release pins schema is unknown")


def _verified_pins_v1(pins, version):
    if version != "0.1.0" or pins.get("release") != "0.1.0":
        raise ReleaseError("schema-1 pins are the historical v0.1.0 record only")
    payload = pins.get("payload")
    if (not isinstance(payload, dict)
            or set(payload) != {"cli", "bpf_api", "bpf_lifecycle"}
            or any(not isinstance(value, str) or not SHA64.fullmatch(value)
                   for value in payload.values())):
        raise ReleaseError("v0.1.0 payload pins are missing")
    checkpoints = pins.get("measured_checkpoints")
    if (not isinstance(checkpoints, dict) or set(checkpoints) != {"t14", "demo"}
            or any(not isinstance(value, str) or not SHA40.fullmatch(value)
                   for value in checkpoints.values())):
        raise ReleaseError("v0.1.0 measured checkpoint pins are missing")
    counts = pins.get("counts")
    if (not isinstance(counts, dict)
            or set(counts) != {"tracked_source_files", "binary_archive_members",
                               "source_archive_members"}
            or any(not isinstance(value, int) or isinstance(value, bool) or value < 1
                   for value in counts.values())):
        raise ReleaseError("v0.1.0 member count pins are missing")
    if (not isinstance(pins.get("vendor_tree_sha256"), str)
            or not SHA64.fullmatch(pins["vendor_tree_sha256"])
            or not isinstance(pins.get("vendor_tree_files"), int)
            or isinstance(pins["vendor_tree_files"], bool)
            or pins["vendor_tree_files"] < 1
            or not isinstance(pins.get("gpl2_text_sha256"), str)
            or not SHA64.fullmatch(pins["gpl2_text_sha256"])):
        raise ReleaseError("v0.1.0 vendor tree or license text pins are missing")
    return "1"


def _verified_pins_v2(pins, version):
    if version == "0.1.0" or pins.get("release") == "0.1.0":
        raise ReleaseError("schema-2 pins are refused for the historical v0.1.0 record")
    if pins.get("release") != version:
        raise ReleaseError("release pins do not match the release tag")
    if (not isinstance(pins.get("source_commit"), str)
            or not SHA40.fullmatch(pins["source_commit"])
            or not isinstance(pins.get("source_tree"), str)
            or not SHA40.fullmatch(pins["source_tree"])):
        raise ReleaseError("release schema or exact source pins are missing")
    payload = pins.get("payload")
    if (not isinstance(payload, dict) or set(payload) != set(PAYLOAD_ORDER_V2)
            or any(not isinstance(value, str) or not SHA64.fullmatch(value)
                   for value in payload.values())):
        raise ReleaseError("four exact payload pins are missing")
    if (not isinstance(pins.get("vendor_tree_sha256"), str)
            or not SHA64.fullmatch(pins["vendor_tree_sha256"])
            or not isinstance(pins.get("vendor_tree_files"), int)
            or isinstance(pins["vendor_tree_files"], bool)
            or pins["vendor_tree_files"] < 2):
        raise ReleaseError("vendor and notice tree pins are missing")
    return "2"


def verify_staging(staging, pins, version):
    """Check all archive members before reading or materializing any payload.

    Dispatches on the validated pins schema. Schema 2 returns
    (binary, vendor) maps of relative name to bytes; schema 1 returns
    (payload, stage_extra, vendor_files, notices_files).
    """
    schema = verified_pins(pins, version)
    if schema == "1":
        return verify_staging_v1(staging, pins, version)
    return verify_staging_v2(staging, pins, version)


def verify_staging_v2(staging, pins, version):
    """Schema-2 staging check: two pinned inputs, rebuilt outputs ignored.

    Every staging input is untrusted until it matches pins exactly. Raw
    measurement evidence is never a release input (ADR-0012): any
    evidence-shaped or otherwise unexpected staging file is refused.
    Only the five rebuilt outputs are ignored, never trusted: a
    re-dispatch after a post-upload failure re-downloads the draft with
    the pipeline's own outputs alongside the staging inputs, and the v2
    stage names carry a -stage- infix, so the rebuilt archives land
    under distinct names.
    """
    verified_pins(pins, version)
    staging = Path(staging)
    if not staging.is_dir() or staging.is_symlink():
        raise ReleaseError("staging is not a regular directory")
    binary_stage = binary_stage_v2(version)
    source_stage = source_stage_v2(version)
    expected = {binary_stage, source_stage}
    members = list(staging.iterdir())
    nonfiles = sorted(p.name for p in members if not p.is_file() or p.is_symlink())
    if nonfiles:
        raise ReleaseError("refusing non-regular staging entries")
    have = {p.name for p in members}
    if not expected <= have:
        raise ReleaseError("staging inputs are missing")
    rebuilt = {binary_asset(version), source_asset(version)} | REBUILT_NON_INPUTS
    refused = sorted(extra for extra in have - expected
                     if extra not in rebuilt)
    if refused:
        raise ReleaseError("refusing unexpected staging files")
    try:
        top = binary_stage.removesuffix(".tar.gz")
        binary = {name[len(top) + 1:]: data for name, data in regular_files(
            staging / binary_stage, top, allowed_files=BINARY_FILES_V2,
            max_members=16, max_bytes=128 << 20).items()}
        source_top = source_stage.removesuffix(".tar.gz")
        vendor = {name[len(source_top) + 1:]: data for name, data in regular_files(
            staging / source_stage, source_top,
            allowed_files=set(), allowed_prefixes=SOURCE_PREFIXES,
            max_members=10_000, max_bytes=256 << 20).items()}
    except ArchiveError as exc:
        raise ReleaseError(str(exc)) from exc
    if set(binary) != BINARY_FILES_V2:
        raise ReleaseError("binary stage does not have exactly six files")
    digests = pins["payload"]
    if any(sha(binary[rel]) != digests[rel] for rel in PAYLOAD_ORDER_V2):
        raise ReleaseError("binary stage payload differs from pins")
    if (binary["manifest.json"] != manifest_bytes(digests)
            or binary["sha256sums.txt"] != sums_bytes(digests)):
        raise ReleaseError("binary stage manifest or checksums differ from payload")
    if (not any(rel.startswith(SOURCE_PREFIXES[0]) for rel in vendor)
            or not any(rel.startswith(SOURCE_PREFIXES[1]) for rel in vendor)):
        raise ReleaseError("source stage lacks vendor files or dependency notices")
    crates = {rel.split("/")[1] for rel in vendor if rel.startswith("vendor/")}
    for crate_dir in crates:
        cargo_toml = vendor.get(f"vendor/{crate_dir}/Cargo.toml")
        checksum = vendor.get(f"vendor/{crate_dir}/.cargo-checksum.json")
        if cargo_toml is None or checksum is None:
            raise ReleaseError("vendored crate lacks Cargo metadata or checksum")
        try:
            package = tomllib.loads(cargo_toml.decode())["package"]
            notice_dir = f"LICENSES/dependencies/{package['name']}-{package['version']}/"
        except (ValueError, KeyError, UnicodeDecodeError, TypeError) as exc:
            raise ReleaseError("vendored crate metadata is unreadable") from exc
        if not any(rel.startswith(notice_dir) for rel in vendor):
            raise ReleaseError("vendored crate lacks a corresponding license notice")
    listing = "".join(f"{sha(data)}  {rel}\n" for rel, data in sorted(vendor.items()))
    if (len(vendor) != pins["vendor_tree_files"]
            or sha(listing.encode()) != pins["vendor_tree_sha256"]):
        raise ReleaseError("vendor and notice tree differs from pins")
    return binary, vendor


def verify_staging_v1(staging, pins, version):
    """Legacy v0.1.0 staging check: payload, manifest, self-report, vendor.

    Every staging input is untrusted until it matches pins exactly. Raw
    measurement evidence is never a release input (ADR-0012): any
    evidence-shaped or otherwise unexpected staging file is refused.
    Only the three rebuilt outputs are ignored, never trusted.
    """
    verified_pins(pins, version)
    staging = Path(staging)
    if not staging.is_dir() or staging.is_symlink():
        raise ReleaseError("staging is not a regular directory")
    expected = {binary_stage_v1(version), source_stage_v1(version)}
    members = list(staging.iterdir())
    nonfiles = sorted(p.name for p in members if not p.is_file() or p.is_symlink())
    if nonfiles:
        raise ReleaseError("refusing non-regular staging entries")
    have = {p.name for p in members}
    if not expected <= have:
        raise ReleaseError("staging inputs are missing")
    refused = sorted(extra for extra in have - expected
                     if extra not in REBUILT_NON_INPUTS)
    if refused:
        raise ReleaseError("refusing unexpected staging files")

    top = binary_stage_v1(version).removesuffix(".tar.gz")
    try:
        blobs = regular_files(staging / binary_stage_v1(version), top,
                              allowed_files=V01_BINARY_FILES,
                              allowed_prefixes=("LICENSES/",), max_members=5000)
    except ArchiveError as exc:
        raise ReleaseError(str(exc)) from exc
    want_payload = {"bin/kryprobe": pins["payload"]["cli"],
                    "bin/kryprobe-bpf/kcrypto.bpf.o": pins["payload"]["bpf_api"],
                    "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o":
                        pins["payload"]["bpf_lifecycle"]}
    payload = {}
    for rel, want in want_payload.items():
        data = blobs.get(f"{top}/{rel}")
        if data is None or sha(data) != want:
            raise ReleaseError("binary archive payload differs from pins")
        payload[rel] = data
    stage_extra = {}
    for extra in ["manifest.json", "sha256sums.txt"]:
        data = blobs.get(f"{top}/{extra}")
        if data is None:
            raise ReleaseError("binary archive misses a stage companion file")
        stage_extra[extra] = data
    try:
        manifest = json.loads(stage_extra["manifest.json"])
    except (json.JSONDecodeError, UnicodeDecodeError):
        manifest = None
    if (not manifest
            or manifest.get("binary", {}).get("sha256") != pins["payload"]["cli"]
            or sorted(o.get("sha256") for o in manifest.get("objects", [])) !=
            sorted([pins["payload"]["bpf_api"], pins["payload"]["bpf_lifecycle"]])
            or sorted(manifest.get("pin_digests", [])) !=
            sorted([pins["payload"]["bpf_api"], pins["payload"]["bpf_lifecycle"]])):
        raise ReleaseError("binary archive manifest differs from pins")
    _check_staged_self_report_v1(blobs, top, want_payload, pins)

    src_top = source_stage_v1(version).removesuffix(".tar.gz")
    try:
        src_blobs = regular_files(staging / source_stage_v1(version), src_top,
                                  max_members=10_000)
    except ArchiveError as exc:
        raise ReleaseError(str(exc)) from exc
    vendor_files, notices_files, entries = {}, {}, []
    for name, data in src_blobs.items():
        rel = name[len(src_top) + 1:]
        if rel.startswith("vendor/"):
            vendor_files[rel[len("vendor/"):]] = data
            entries.append(f"{sha(data)}  {rel}\n")
        elif rel.startswith("LICENSES/dependencies/"):
            notices_files[rel[len("LICENSES/dependencies/"):]] = data
            entries.append(f"{sha(data)}  {rel}\n")
    entries.sort(key=lambda line: line.split("  ")[1])
    if (len(entries) != pins["vendor_tree_files"]
            or sha("".join(entries).encode()) != pins["vendor_tree_sha256"]):
        raise ReleaseError("staging vendor tree differs from pins")
    return payload, stage_extra, vendor_files, notices_files


def _check_staged_self_report_v1(blobs, top, want_payload, pins):
    """The staged v0.1.0 binary must self-report the pinned identities.

    Materialize only the three digest-pinned regular files with fresh
    safe modes; never let tar metadata create a link or replace the
    executable. Runs after every archive guard above, so a later
    duplicate or link can never reach execution.
    """
    tmp = Path(tempfile.mkdtemp(prefix="release-bin-"))
    try:
        for rel in want_payload:
            target = tmp / top / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blobs[f"{top}/{rel}"])
            target.chmod(0o755 if rel == "bin/kryprobe" else 0o644)
        cli = tmp / top / "bin" / "kryprobe"
        proc = subprocess.run([str(cli), "doctor", "--versions", "--json"],
                              capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReleaseError("staged binary does not execute") from exc
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if proc.returncode != 0:
        raise ReleaseError("staged binary doctor versions failed")
    try:
        rep = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ReleaseError("staged binary versions are not JSON") from exc
    if not (rep.get("pins_enforced") and rep.get("profile_pins_enforced")):
        raise ReleaseError("staged binary reports pins not enforced")
    if (rep.get("kcrypto") or {}).get("sha256") != pins["payload"]["bpf_api"]:
        raise ReleaseError("staged binary self-reported api BPF mismatch")
    if (rep.get("kcrypto_lifecycle") or {}).get("sha256") != pins["payload"]["bpf_lifecycle"]:
        raise ReleaseError("staged binary self-reported lifecycle BPF mismatch")


def git_identity(src, tag, pins, version, schema):
    """Bind the source checkout to the exact pinned commit and tree."""
    if schema == "1":
        return git_identity_v1(src, tag, pins)
    return git_identity_v2(src, pins, version)


def git_identity_v2(src, pins, version):
    """Use only Git objects from the checked-out, pinned source commit."""
    verified_pins(pins, version)
    head = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD"],
                                   text=True).strip()
    tree = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD^{tree}"],
                                   text=True).strip()
    if head != pins["source_commit"] or tree != pins["source_tree"]:
        raise ReleaseError("source checkout differs from exact source pins")
    return head, tree


def git_identity_v1(src, tag, pins):
    """Bind a v0.1.0 checkout to the tag peel with zero T14 input delta."""
    peel = subprocess.check_output(["git", "-C", str(src), "rev-parse", f"{tag}^{{}}"],
                                   text=True).strip()
    tree = subprocess.check_output(["git", "-C", str(src), "rev-parse", f"{peel}^{{tree}}"],
                                   text=True).strip()
    head = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD"],
                                   text=True).strip()
    if head != peel:
        raise ReleaseError("source checkout HEAD differs from the tag peel")
    # The legacy path copies install.sh, LICENSE, LICENSES and notes from
    # the working tree, so a dirty tree could smuggle unreviewed bytes into
    # the bundle. (Schema 2 builds the source tree from git archive and is
    # immune by construction.)
    dirty = subprocess.check_output(["git", "-C", str(src), "status", "--porcelain"],
                                    text=True)
    if dirty.strip():
        raise ReleaseError("source checkout has uncommitted changes")
    delta = subprocess.check_output(["git", "-C", str(src), "diff", "--name-only",
                                     pins["measured_checkpoints"]["t14"], peel,
                                     "--", *BUILD_INPUTS_V1], text=True)
    if delta.strip():
        raise ReleaseError("runtime build inputs differ from measured T14")
    return peel, tree


def portable_notes_v2(source, head, version):
    source = Path(source)
    notes_file = source / notes_rel(version)
    if not notes_file.is_file() or notes_file.is_symlink():
        raise ReleaseError("release notes are missing from pinned source")
    notes = notes_file.read_text()

    def portable_link(match):
        target = match.group(1)
        if "://" in target or target.startswith("#"):
            return match.group(0)
        path, marker, fragment = target.partition("#")
        resolved = posixpath.normpath(posixpath.join("docs/releases", path))
        if (resolved in (".", "..") or resolved.startswith(("../", "/"))
                or not (source / resolved).is_file()):
            raise ReleaseError("release notes link missing from pinned source")
        suffix = marker + fragment if marker else ""
        return "](https://github.com/mingulov/kryprobe/blob/" + head + "/" + resolved + suffix + ")"

    return re.sub(r"\]\(([^)\s]+)\)", portable_link, notes)


def portable_notes_v1(src, peel, version):
    """Legacy v0.1.0 notes: every relative link must name a tag-tree file."""
    src = Path(src)
    notes_file = src / notes_rel(version)
    if not notes_file.is_file() or notes_file.is_symlink():
        raise ReleaseError("release notes are missing from pinned source")

    def portable_link(match):
        target = match.group(1)
        if "://" in target or target.startswith("#"):
            return match.group(0)
        resolved = posixpath.normpath(posixpath.join("docs/releases", target))
        assert not resolved.startswith("../")
        subprocess.run(["git", "cat-file", "-e", peel + ":" + resolved],
                       cwd=src, check=True, capture_output=True)
        return "](https://github.com/mingulov/kryprobe/blob/" + peel + "/" + resolved + ")"

    notes = re.sub(r"\]\(([^)\s]+)\)", portable_link, notes_file.read_text())
    assert notes.count("https://github.com/mingulov/kryprobe/blob/" + peel + "/") == 4
    return notes


def abi_requirements(executable):
    versions = subprocess.check_output(["readelf", "--version-info", str(executable)],
                                       text=True)
    dynamic = subprocess.check_output(["readelf", "-d", str(executable)], text=True)
    required = sorted(set(re.findall(r"GLIBC_[0-9.]+", versions)),
                      key=lambda item: tuple(map(int, item.removeprefix("GLIBC_").split("."))))
    return {"required_glibc_symbols": required,
            "needed_libraries": sorted(set(re.findall(r"Shared library: \[(.*?)\]", dynamic)))}


def check_doctor_v2(binary, digests):
    cli = binary / "bin/kryprobe"
    doc = json.loads(subprocess.check_output([str(cli), "doctor", "--versions", "--json"],
                                             text=True, timeout=60))
    if not (doc.get("pins_enforced") and doc.get("profile_pins_enforced")):
        raise ReleaseError("CLI does not self-report enforced profile pins")
    for key, rel in (("kcrypto", "bin/kryprobe-bpf/kcrypto.bpf.o"),
                     ("kcrypto_lifecycle", "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o")):
        identity = doc.get(key) or {}
        if (identity.get("sha256") != digests[rel]
                or identity.get("path") != str(binary / rel)):
            raise ReleaseError("CLI object identity differs from pinned stage")


def build_once_v2(src, head, tree, pins, pins_bytes, payload, vendor, work, version):
    binary = work / f"kryprobe-v{version}-linux-x86_64"
    source = work / f"kryprobe-v{version}-source"
    (binary / "bin/kryprobe-bpf").mkdir(parents=True)
    for rel in PAYLOAD_ORDER_V2:
        target = binary / rel
        target.write_bytes(payload[rel])
        target.chmod(0o755 if rel in ("bin/kryprobe", "bin/kryprobe-workload-helper") else 0o644)
    for rel in ("manifest.json", "sha256sums.txt"):
        (binary / rel).write_bytes(payload[rel])
    check_doctor_v2(binary, pins["payload"])

    # Git archive is made from the exact pinned commit, never from mutable
    # working-tree files. Reject source links as releases have none.
    source.mkdir()
    archive = subprocess.check_output(["git", "-C", str(src), "archive", "--format=tar", head])
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        seen = set()
        for member in tar.getmembers():
            name = member.name.rstrip("/")
            if (not name or name.startswith("/") or "\\" in name
                    or any(part in ("", ".", "..") for part in name.split("/"))
                    or name in seen or not (member.isfile() or member.isdir())):
                raise ReleaseError("Git source archive has unsafe member")
            seen.add(name)
        tar.extractall(source, filter="data")
    for rel, data in vendor.items():
        target = source / rel
        if target.exists() or target.is_symlink():
            raise ReleaseError("vendored input would overwrite pinned source")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    gpl2 = source / "packaging/release/GPL-2.txt"
    if not gpl2.is_file():
        raise ReleaseError("pinned Git source lacks GPL-2 license text")
    shutil.copyfile(gpl2, source / "LICENSES/GPL-2.0-only.txt")

    (binary / "packaging").mkdir()
    shutil.copyfile(source / "packaging/install.sh", binary / "packaging/install.sh")
    shutil.copyfile(source / "LICENSE", binary / "LICENSE")
    shutil.copytree(source / "LICENSES", binary / "LICENSES")
    (binary / "RELEASE-NOTES.md").write_text(portable_notes_v2(source, head, version))
    abi = {"cli": abi_requirements(binary / "bin/kryprobe"),
           "workload_helper": abi_requirements(binary / "bin/kryprobe-workload-helper")}
    provenance = {
        "product": "KryProbe", "version": version,
        "source_commit": head, "source_tree": tree,
        "payload_sha256": pins["payload"],
        "pins_file_sha256": sha(pins_bytes),
        "vendor_tree_sha256": pins["vendor_tree_sha256"],
        "vendor_tree_files": pins["vendor_tree_files"],
        "abi": abi, "source_archive": source_asset(version),
        "evidence_included": False,
    }
    (binary / "PROVENANCE.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    (binary / "README.txt").write_text(
        f"KryProbe v{version} Linux x86-64 bundle\n"
        "Verify: sha256sum -c sha256sums.txt\n"
        "Install: sudo sh packaging/install.sh --stage \"$PWD\"\n"
        "The corresponding source, including vendored dependencies and notices,\n"
        f"is in {source_asset(version)}. See PROVENANCE.json for\n"
        "exact source/payload identities and ABI needs. See RELEASE-NOTES.md\n"
        "for qualified scope and limits.\n")
    (source / "RELEASE-PROVENANCE.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    (source / "RELEASE-PINS.json").write_bytes(pins_bytes)
    (source / "vendor-config.toml").write_text(
        '# Append to .cargo/config.toml for an offline source build.\n'
        '[source.crates-io]\nreplace-with = "vendored-sources"\n'
        '[source.vendored-sources]\ndirectory = "vendor"\n')
    (source / "BUILD-RELEASE.txt").write_text(
        f"KryProbe v{version} corresponding source\nSource commit: {head}\n"
        f"Source tree: {tree}\n\n"
        "The Git tree is unchanged. Bundle additions are vendor/, dependency\n"
        "notices, LICENSES/GPL-2.0-only.txt, vendor-config.toml,\n"
        "BUILD-RELEASE.txt, RELEASE-PROVENANCE.json and RELEASE-PINS.json.\n"
        f"The tracked packaging/{expected_pins_name(version)} is a bootstrap\n"
        "placeholder; RELEASE-PINS.json contains the reviewed post-source\n"
        "pin commit values.\n"
        "Use the toolchains in docs/dependencies/pins.md and an owned empty stage.\n"
        "A rebuilt payload may differ in bytes; the archive payload is the\n"
        "separately pinned candidate named in RELEASE-PROVENANCE.json.\n")
    return binary, source, abi


def build_once_v1(src, pins, peel, tree, vendor_files, notices_files,
                  payload, stage_extra, work, version):
    binary = work / f"kryprobe-v{version}-linux-x86_64"
    (binary / "bin" / "kryprobe-bpf").mkdir(parents=True)
    (binary / "bin" / "kryprobe").write_bytes(payload["bin/kryprobe"])
    (binary / "bin" / "kryprobe-bpf" / "kcrypto.bpf.o").write_bytes(
        payload["bin/kryprobe-bpf/kcrypto.bpf.o"])
    (binary / "bin" / "kryprobe-bpf" / "kcrypto-lifecycle.bpf.o").write_bytes(
        payload["bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"])
    (binary / "bin" / "kryprobe").chmod(0o755)
    for extra, data in stage_extra.items():
        (binary / extra).write_bytes(data)
    (binary / "packaging").mkdir()
    shutil.copyfile(src / "packaging/install.sh", binary / "packaging/install.sh")
    shutil.copyfile(src / "LICENSE", binary / "LICENSE")
    shutil.copytree(src / "LICENSES", binary / "LICENSES")
    gpl2 = Path(__file__).with_name("GPL-2.txt")
    if not gpl2.is_file() or digest(gpl2) != pins["gpl2_text_sha256"]:
        raise ReleaseError("GPL-2 text missing or not the pinned bytes")
    shutil.copyfile(gpl2, binary / "LICENSES/GPL-2.0-only.txt")
    for rel, data in notices_files.items():
        target = binary / "LICENSES/dependencies" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    (binary / "RELEASE-NOTES.md").write_text(portable_notes_v1(src, peel, version))

    versions = subprocess.check_output([str(binary / "bin/kryprobe"), "doctor",
                                        "--versions", "--json"], text=True)
    v = json.loads(versions)
    assert v["pins_enforced"] and v["profile_pins_enforced"]
    assert v["kcrypto"]["sha256"] == pins["payload"]["bpf_api"]
    assert v["kcrypto_lifecycle"]["sha256"] == pins["payload"]["bpf_lifecycle"]
    abi = subprocess.check_output(["readelf", "--version-info", str(binary / "bin/kryprobe")], text=True)
    dynamic = subprocess.check_output(["readelf", "-d", str(binary / "bin/kryprobe")], text=True)
    required = sorted(set(re.findall(r"GLIBC_[0-9.]+", abi)),
                      key=lambda x: tuple(map(int, x.split("_")[1].split("."))))
    needed = re.findall(r"Shared library: \[(.*?)\]", dynamic)
    provenance = {"product": "KryProbe", "version": version,
                  "publication_status": "PIPELINE_ASSEMBLED",
                  "source_commit": peel, "source_tree": tree,
                  "measured_source_checkpoint": pins["measured_checkpoints"]["t14"],
                  "accepted_demo_checkpoint": pins["measured_checkpoints"]["demo"],
                  "runtime_build_inputs_delta_from_t14": [],
                  "payload_source": "measured T14 payload, pin-verified staging bytes",
                  "payload": [
                      {"path": "bin/kryprobe",
                       "sha256": hashlib.sha256(payload["bin/kryprobe"]).hexdigest()},
                      {"name": "kcrypto.bpf.o", "path": "bin/kryprobe-bpf/kcrypto.bpf.o",
                       "sha256": hashlib.sha256(payload["bin/kryprobe-bpf/kcrypto.bpf.o"]).hexdigest()},
                      {"name": "kcrypto-lifecycle.bpf.o",
                       "path": "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",
                       "sha256": hashlib.sha256(payload["bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"]).hexdigest()},
                  ],
                  "manifest_sha256": digest(binary / "manifest.json"),
                  "target": "x86_64-unknown-linux-gnu",
                  "required_glibc_symbols": required, "needed_libraries": needed,
                  "live_evidence": "accepted T14/P10 evidence at its recorded identities; no new privileged run",
                  "source_archive": source_asset(version)}
    (binary / "PROVENANCE.json").write_text(json.dumps(provenance, indent=2) + "\n")
    (binary / "README.txt").write_text(
        f"KryProbe v{version} prepared Linux x86-64 bundle\n\nRequires glibc 2.39+, libgcc_s.so.1, and the documented kernel capabilities.\nVerify: sha256sum -c sha256sums.txt\nInstall: sudo sh packaging/install.sh --stage \"$PWD\"\nVerify installation: kryprobe doctor --versions; kryprobe doctor\n\nThe paired {source_asset(version)} contains product and dependency\nsources, notices, lockfiles and build instructions. Read RELEASE-NOTES.md\nfor measured limitations; full performance qualification remains incomplete.\n")

    source = work / f"kryprobe-v{version}-source"
    source.mkdir()
    archive = subprocess.check_output(["git", "archive", "--format=tar", peel], cwd=src)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        for m in tar:
            p = PurePosixPath(m.name)
            assert not p.is_absolute() and ".." not in p.parts
        tar.extractall(source, filter="data")
    for rel, data in vendor_files.items():
        target = source / "vendor" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    shutil.copytree(binary / "LICENSES/dependencies", source / "LICENSES/dependencies")
    shutil.copyfile(gpl2, source / "LICENSES/GPL-2.0-only.txt")
    shutil.copyfile(binary / "PROVENANCE.json", source / "RELEASE-PROVENANCE.json")
    (source / "vendor-config.toml").write_text(
        '# Release-bundle dependency sources; append to .cargo/config.toml to build offline.\n[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = "vendor"\n')
    (source / "BUILD-RELEASE.txt").write_text(
        f"KryProbe v{version} corresponding source\nSource commit: {peel}\nSource tree: {tree}\n\nAll tracked product files are identical to that commit. Added bundle files\nare vendor/, vendor-config.toml, dependency/GPL-2 notices, this document\nand RELEASE-PROVENANCE.json. No product source was rewritten.\n\nInstall the toolchains/linker pinned in docs/dependencies/pins.md.\nOptional offline dependencies (from this extracted directory):\n  cat vendor-config.toml >> .cargo/config.toml\nBuild with an absent or empty destination whose parent exists:\n  packaging/build-release.sh --dest /owned/empty-stage\nThrough mise where configured:\n  mise exec -- packaging/build-release.sh --dest /owned/empty-stage\n\nRust standard-library sources and the linker are toolchain prerequisites.\nThe binary bundle preserves the previously measured T14 payload; builds\nfrom a different path/environment may differ in bytes. Runtime sources\nand frozen build inputs are unchanged from accepted T14.\n")
    entries = subprocess.check_output(["git", "ls-tree", "-r", "-z", peel], cwd=src).decode().split("\0")
    entries = [e for e in entries if e]
    assert len(entries) == pins["counts"]["tracked_source_files"], len(entries)
    for entry in entries:
        meta, rel = entry.split("\t")
        mode, _typ, _obj = meta.split(" ")
        want = subprocess.check_output(["git", "show", f"{peel}:{rel}"], cwd=src)
        assert (source / rel).read_bytes() == want, rel
        assert ((source / rel).stat().st_mode & 0o111) == (int(mode, 8) & 0o111), rel
    return binary, source


def pack(root, path, asset_name):
    """Create a stable gzip/tar and compare every archived file to the tree."""
    files = {f"{root.name}/{p.relative_to(root)}": sha(p.read_bytes())
             for p in sorted(root.rglob("*")) if p.is_file()}

    def normalize(info):
        if not (info.isfile() or info.isdir()):
            raise ReleaseError("release tree contains a link or special file")
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = 0
        info.pax_headers = {}
        info.mode = 0o755 if info.isdir() or info.mode & 0o111 else 0o644
        return info

    with path.open("xb") as f, gzip.GzipFile(fileobj=f, mode="wb", filename="", mtime=0,
                                             compresslevel=6) as zipped:
        with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            tar.add(root, arcname=root.name, filter=normalize)
    top = root.name
    packed = regular_files(path, top, max_members=10_000, max_bytes=256 << 20)
    if {name: sha(data) for name, data in packed.items()} != files:
        raise ReleaseError("packed archive differs from assembled tree")
    return {"asset": asset_name, "sha256": sha(path.read_bytes()),
            "bytes": path.stat().st_size, "files": len(files)}


def pack_v1(root, path, asset_name):
    """Legacy v0.1.0 pack: stable gzip/tar preserving tree file modes.

    Kept byte-identical to the published v0.1.0 pack so a re-run from the
    immutable tag reproduces the published bytes.
    """
    files = {f"{root.name}/{p.relative_to(root)}": {"sha256": digest(p), "bytes": p.stat().st_size}
             for p in sorted(root.rglob("*")) if p.is_file()}

    def normalize(info):
        assert not info.issym() and not info.islnk(), info.name
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = 0
        info.pax_headers = {}
        return info

    with path.open("xb") as f, gzip.GzipFile(fileobj=f, mode="wb", filename="", mtime=0,
                                             compresslevel=6) as zipped:
        with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            tar.add(root, arcname=root.name, filter=normalize)
    seen = {}
    with tarfile.open(path, "r:gz") as tar:
        for member in tar:
            if member.isdir():
                continue
            assert member.isfile() and member.name in files and member.name not in seen
            with tar.extractfile(member) as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            seen[member.name] = {"sha256": actual, "bytes": member.size}
    assert seen == files
    return {"asset": asset_name, "sha256": digest(path), "bytes": path.stat().st_size,
            "files": len(files), "archive_member_comparison": "ALL_IDENTICAL"}


def consumer_checks_v2(binary, work, digests, version):
    """Rootless installed consumer acceptance for the exact package bytes."""
    env = {key: value for key, value in os.environ.items()
           if key not in ("KRYPROBE_BPF_DIR", "KRYPROBE_BPF_OBJ")}
    subprocess.run(["sha256sum", "-c", "sha256sums.txt"], cwd=binary,
                   env=env, check=True, capture_output=True)
    root = work / "consumer-root"
    subprocess.run(["sh", str(binary / "packaging/install.sh"), "--stage", str(binary),
                    "--destdir", str(root), "--prefix", "/usr", "--no-mint"],
                   env=env, check=True, capture_output=True)
    installed = root / "usr/bin"
    for rel in PAYLOAD_ORDER_V2:
        path = root / "usr" / rel
        if sha(path.read_bytes()) != digests[rel]:
            raise ReleaseError("installed consumer payload differs from pins")
    cli = installed / "kryprobe"
    reported = subprocess.check_output([str(cli), "--version"], env=env, text=True).strip()
    if version not in reported:
        raise ReleaseError("installed consumer version differs from release tag")
    check_doctor_v2(root / "usr", digests)
    synthetic = work / "synthetic.jsonl"
    subprocess.run([str(cli), "selftest", "synthetic", "--out", str(synthetic)],
                   env=env, check=True, capture_output=True)
    subprocess.run([str(cli), "report", str(synthetic)],
                   env=env, check=True, capture_output=True)
    subprocess.run(["sh", str(binary / "packaging/install.sh"), "--uninstall",
                    "--destdir", str(root), "--prefix", "/usr"],
                   env=env, check=True, capture_output=True)
    if any((root / "usr" / rel).exists() for rel in PAYLOAD_ORDER_V2):
        raise ReleaseError("installed consumer uninstall left a payload")


def consumer_checks_v1(binary, work):
    """Rootless install + version/synthetic/replay probes on the bundle."""
    neutral = work / "consumer"
    env = {k: v for k, v in os.environ.items()
           if k not in ["KRYPROBE_BPF_DIR", "KRYPROBE_BPF_OBJ"]}
    subprocess.run(["sha256sum", "-c", "sha256sums.txt"], cwd=binary,
                   env=env, check=True, capture_output=True)
    subprocess.run(["sh", str(binary / "packaging/install.sh"), "--stage", str(binary),
                    "--destdir", str(neutral / "root"), "--prefix", "/usr", "--no-mint"],
                   cwd=neutral.parent, env=env, check=True, capture_output=True)
    installed = neutral / "root/usr/bin/kryprobe"
    rep = json.loads(subprocess.check_output([str(installed), "doctor", "--versions", "--json"],
                                             env=env, text=True))
    assert rep["pins_enforced"] and rep["profile_pins_enforced"]
    subprocess.run([str(installed), "--version"], env=env, check=True, capture_output=True)
    subprocess.run([str(installed), "selftest", "synthetic", "--out",
                    str(neutral / "synthetic.jsonl")], env=env, check=True, capture_output=True)
    subprocess.run([str(installed), "report", str(neutral / "synthetic.jsonl")],
                   env=env, check=True, capture_output=True)


def assemble(src, staging, pins, pins_bytes, work, out, tag):
    """Verify pins, source and staging, then build the release twice."""
    version = parse_tag(tag)
    schema = verified_pins(pins, version)
    if schema == "1":
        return assemble_v1(src, staging, pins, work, out, tag, version)
    return assemble_v2(src, staging, pins, pins_bytes, work, out, version)


def assemble_v2(src, staging, pins, pins_bytes, work, out, version):
    verified_pins(pins, version)
    src, work, out = Path(src).resolve(), Path(work).resolve(), Path(out).resolve()
    head, tree = git_identity_v2(src, pins, version)
    payload, vendor = verify_staging_v2(staging, pins, version)
    for target in (work, out):
        if target.exists() and any(target.iterdir()):
            raise ReleaseError("work and output directories must be absent or empty")
        target.mkdir(parents=True, exist_ok=True)
    first = work / "a"
    second = work / "b"
    binary_a, source_a, abi_a = build_once_v2(src, head, tree, pins, pins_bytes,
                                              payload, vendor, first, version)
    consumer_checks_v2(binary_a, first, pins["payload"], version)
    binary_b, source_b, abi_b = build_once_v2(src, head, tree, pins, pins_bytes,
                                              payload, vendor, second, version)
    if abi_a != abi_b:
        raise ReleaseError("ABI inspection differs between assemblies")
    assets = []
    for a, b, name in (
        (binary_a, binary_b, binary_asset(version)),
        (source_a, source_b, source_asset(version)),
    ):
        pa, pb = work / ("a-" + name), work / ("b-" + name)
        seal = pack(a, pa, name)
        pack(b, pb, name)
        if pa.read_bytes() != pb.read_bytes():
            raise ReleaseError("release archive is not deterministic")
        shutil.copyfile(pa, out / name)
        assets.append(seal)
    shutil.copyfile(binary_a / "RELEASE-NOTES.md", out / "RELEASE-NOTES.md")
    (out / "RELEASE-MANIFEST.json").write_text(json.dumps({
        "product": "KryProbe", "version": version,
        "source_commit": head, "source_tree": tree,
        "payload_sha256": pins["payload"],
        "pins_file_sha256": sha(pins_bytes),
        "vendor_tree_sha256": pins["vendor_tree_sha256"],
        "abi": abi_a, "assets": assets, "evidence_included": False,
    }, indent=2, sort_keys=True) + "\n")
    names = ("RELEASE-MANIFEST.json", "RELEASE-NOTES.md",
             binary_asset(version), source_asset(version))
    (out / "SHA256SUMS").write_text("".join(
        f"{sha((out / name).read_bytes())}  {name}\n" for name in names))
    for entry in assets:
        delivered = out / entry["asset"]
        if (not delivered.is_file() or sha(delivered.read_bytes()) != entry["sha256"]
                or delivered.stat().st_size != entry["bytes"]):
            raise ReleaseError("release manifest asset differs from delivered bytes")
    if {p.name for p in out.iterdir()} != set(names) | {"SHA256SUMS"}:
        raise ReleaseError("release output differs from five-asset allowlist")
    return assets


def assemble_v1(src, staging, pins, work, out, tag, version):
    verified_pins(pins, version)
    # Consumer checks run children under foreign cwds, so relative CLI
    # paths would resolve against the wrong directory: resolve everything.
    src = Path(src).resolve()
    staging = Path(staging).resolve()
    work = Path(work).resolve()
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    peel, tree = git_identity_v1(src, tag, pins)
    payload, stage_extra, vendor_files, notices_files = verify_staging_v1(
        staging, pins, version)

    first = work / "build-a"
    binary_a, source_a = build_once_v1(src, pins, peel, tree, vendor_files,
                                       notices_files, payload, stage_extra,
                                       first, version)
    consumer_checks_v1(binary_a, first)
    second = work / "build-b"
    binary_b, source_b = build_once_v1(src, pins, peel, tree, vendor_files,
                                       notices_files, payload, stage_extra,
                                       second, version)
    assets = []
    for root_a, root_b, filename, want in [
            (binary_a, binary_b, binary_asset(version),
             pins["counts"]["binary_archive_members"]),
            (source_a, source_b, source_asset(version),
             pins["counts"]["source_archive_members"])]:
        pa, pb = work / ("a-" + filename), work / ("b-" + filename)
        aa = pack_v1(root_a, pa, filename)
        pack_v1(root_b, pb, filename)
        if pa.read_bytes() != pb.read_bytes():
            raise ReleaseError("nondeterministic build")
        if aa["files"] != want:
            raise ReleaseError("archive member count differs from pins")
        shutil.move(str(pa), str(out / filename))
        pb.unlink()
        assets.append(aa)

    notes = (first / f"kryprobe-v{version}-linux-x86_64" / "RELEASE-NOTES.md").read_text()
    (out / "RELEASE-NOTES.md").write_text(notes)
    manifest = {"product": "KryProbe", "version": version,
                "prepared_from_commit": peel, "source_tree": tree,
                "assets": assets, "evidence_preserved": False,
                "evidence_policy": "Raw measurement evidence is never a release asset (ADR-0012).",
                "runtime_source_changes": False,
                "live_qualification": "original accepted evidence at recorded payload hashes; full R1 remains open"}
    (out / "RELEASE-MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    order = ["RELEASE-MANIFEST.json", "RELEASE-NOTES.md",
             binary_asset(version), source_asset(version)]
    (out / "SHA256SUMS").write_text("".join(f"{digest(out / n)}  {n}\n" for n in order))
    back = json.loads((out / "RELEASE-MANIFEST.json").read_text())
    for entry in back["assets"]:
        p = out / entry["asset"]
        assert digest(p) == entry["sha256"] and p.stat().st_size == entry["bytes"], entry["asset"]
    assert sorted(p.name for p in out.iterdir() if p.is_file()) == sorted(order + ["SHA256SUMS"]), \
        "dist/ is not exactly the 5-asset set"
    return assets


def verify_only(src, staging, pins, tag):
    """Check pins, source identity and staging without building."""
    version = parse_tag(tag)
    schema = verified_pins(pins, version)
    head, _tree = git_identity(src, tag, pins, version, schema)
    verify_staging(staging, pins, version)
    return head


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--src", required=True)
    ap.add_argument("--staging", required=True)
    ap.add_argument("--pins", required=True)
    ap.add_argument("--work", required=False, default=None)
    ap.add_argument("--out", required=False, default=None)
    ap.add_argument("--verify-only", action="store_true",
                    help="verify pins, source and staging without building")
    args = ap.parse_args()
    try:
        version = parse_tag(args.tag)
    except ReleaseError as exc:
        print(f"release: REFUSED: {exc}", file=sys.stderr)
        return 1
    # The pins filename is part of the per-release contract: the reviewed
    # pins commit must carry it under its derived name, so a mislabeled or
    # cross-release pins file cannot be passed by accident. The expected
    # name derives from the validated tag, never from raw input bytes.
    if Path(args.pins).name != expected_pins_name(version):
        print(f"release: REFUSED: pins file must be named "
              f"{expected_pins_name(version)}", file=sys.stderr)
        return 1
    try:
        pins_bytes = Path(args.pins).read_bytes()
        pins = json.loads(pins_bytes)
    except (OSError, ValueError):
        print("release: REFUSED: pins file is unreadable", file=sys.stderr)
        return 1
    if args.verify_only:
        try:
            head = verify_only(args.src, args.staging, pins, args.tag)
        except (ReleaseError, OSError, ValueError, AssertionError,
                subprocess.CalledProcessError, subprocess.TimeoutExpired,
                tarfile.TarError) as exc:
            print(f"release: REFUSED: {exc}", file=sys.stderr)
            return 1
        print(f"release: inputs verified for {expected_pins_name(version)} "
              f"at source {head}")
        return 0
    if not args.work or not args.out:
        print("release: REFUSED: --work and --out are required to assemble",
              file=sys.stderr)
        return 1
    try:
        assets = assemble(args.src, args.staging, pins, pins_bytes,
                          args.work, args.out, args.tag)
    except (ReleaseError, OSError, ValueError, AssertionError,
            subprocess.CalledProcessError, subprocess.TimeoutExpired,
            tarfile.TarError) as exc:
        print(f"release: REFUSED: {exc}", file=sys.stderr)
        return 1
    print(f"release: assembled {len(assets) + 3} assets from exact pinned source and payload")
    return 0


if __name__ == "__main__":
    sys.exit(main())
