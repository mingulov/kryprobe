#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Assemble any KryProbe release from exact source and staged input pins.

Single tag-parameterized, schema-2-only releaser. Everything derives
from --tag vX.Y.Z: stage/archive asset names (kryprobe-vX.Y.Z-*), the
notes path (docs/releases/vX.Y.Z.md, which must exist in the pinned
source), and the expected pins filename
(packaging/release-pins-<ver>.json, dotted to match the tag).

Pins must carry "$schema" kryprobe/release-pins-2 with release equal to
the tag version, exact source commit/tree, four payload digests (CLI,
two BPF objects, workload helper) and vendor-tree pins. Any other pins
file — missing, null, or another schema — is refused with a static
message before anything else runs. The flow then fails closed: exact
source commit/tree enforcement, untrusted-staging archive guards
(shared archive_guard.py), deterministic double-build byte comparison,
an installed-consumer version check, portable-notes link resolution
against the pinned source, and readback discipline on every delivered
byte.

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
import tomllib
from pathlib import Path

from archive_guard import ArchiveError, regular_files

# [0-9], not \d: Python \d matches non-ASCII decimal digits that the
# workflow grep gate ([0-9]) rejects, so \d would accept tags CI refuses.
TAG_RE = re.compile(r"v([0-9]+\.[0-9]+\.[0-9]+)\Z")
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA64 = re.compile(r"[0-9a-f]{64}\Z")

PAYLOAD_ORDER = (
    "bin/kryprobe",
    "bin/kryprobe-bpf/kcrypto.bpf.o",
    "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",
    "bin/kryprobe-workload-helper",
)
BINARY_FILES = set(PAYLOAD_ORDER) | {"manifest.json", "sha256sums.txt"}
SOURCE_PREFIXES = ("vendor/", "LICENSES/dependencies/")
REBUILT_NON_INPUTS = {"RELEASE-MANIFEST.json", "RELEASE-NOTES.md", "SHA256SUMS"}

SCHEMA = "kryprobe/release-pins-2"


class ReleaseError(ValueError):
    """A candidate input does not match the reviewed release contract."""


def sha(data):
    return hashlib.sha256(data).hexdigest()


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

    Every release uses release-pins-<ver>.json (dotted, matching the
    tag, archive and notes names).
    """
    return f"release-pins-{version}.json"


def binary_asset(version):
    return f"kryprobe-v{version}-linux-x86_64.tar.gz"


def source_asset(version):
    return f"kryprobe-v{version}-source.tar.gz"


def binary_stage(version):
    return f"kryprobe-v{version}-stage-linux-x86_64.tar.gz"


def source_stage(version):
    return f"kryprobe-v{version}-stage-source.tar.gz"


def notes_rel(version):
    return f"docs/releases/v{version}.md"


def manifest_bytes(digests):
    cli, api, lifecycle, helper = (digests[rel] for rel in PAYLOAD_ORDER)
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
    return "".join(f"{digests[rel]}  {rel}\n" for rel in PAYLOAD_ORDER).encode()


def verified_pins(pins, version):
    """Validate schema-2 pins shape including release==version.

    Null placeholder pins are refused here, so a bootstrap pins file
    can never assemble or publish. Any pins file that is missing, null
    or of another schema is refused with a static message.
    """
    if not isinstance(pins, dict):
        raise ReleaseError("release pins are not an object")
    if pins.get("$schema") != SCHEMA:
        raise ReleaseError("release pins schema is unknown")
    if pins.get("release") != version:
        raise ReleaseError("release pins do not match the release tag")
    if (not isinstance(pins.get("source_commit"), str)
            or not SHA40.fullmatch(pins["source_commit"])
            or not isinstance(pins.get("source_tree"), str)
            or not SHA40.fullmatch(pins["source_tree"])):
        raise ReleaseError("release schema or exact source pins are missing")
    payload = pins.get("payload")
    if (not isinstance(payload, dict) or set(payload) != set(PAYLOAD_ORDER)
            or any(not isinstance(value, str) or not SHA64.fullmatch(value)
                   for value in payload.values())):
        raise ReleaseError("four exact payload pins are missing")
    if (not isinstance(pins.get("vendor_tree_sha256"), str)
            or not SHA64.fullmatch(pins["vendor_tree_sha256"])
            or not isinstance(pins.get("vendor_tree_files"), int)
            or isinstance(pins["vendor_tree_files"], bool)
            or pins["vendor_tree_files"] < 2):
        raise ReleaseError("vendor and notice tree pins are missing")


def verify_staging(staging, pins, version):
    """Staging check: two pinned inputs, rebuilt outputs ignored.

    Check all archive members before reading or materializing any
    payload. Returns (binary, vendor) maps of relative name to bytes.
    Every staging input is untrusted until it matches pins exactly. Raw
    measurement evidence is never a release input (ADR-0012): any
    evidence-shaped or otherwise unexpected staging file is refused.
    Only the five rebuilt outputs are ignored, never trusted: a
    re-dispatch after a post-upload failure re-downloads the draft with
    the pipeline's own outputs alongside the staging inputs, and the
    stage names carry a -stage- infix, so the rebuilt archives land
    under distinct names.
    """
    verified_pins(pins, version)
    staging = Path(staging)
    if not staging.is_dir() or staging.is_symlink():
        raise ReleaseError("staging is not a regular directory")
    binary_name = binary_stage(version)
    source_name = source_stage(version)
    expected = {binary_name, source_name}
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
        top = binary_name.removesuffix(".tar.gz")
        binary = {name[len(top) + 1:]: data for name, data in regular_files(
            staging / binary_name, top, allowed_files=BINARY_FILES,
            max_members=16, max_bytes=128 << 20).items()}
        source_top = source_name.removesuffix(".tar.gz")
        vendor = {name[len(source_top) + 1:]: data for name, data in regular_files(
            staging / source_name, source_top,
            allowed_files=set(), allowed_prefixes=SOURCE_PREFIXES,
            max_members=10_000, max_bytes=256 << 20).items()}
    except ArchiveError as exc:
        raise ReleaseError(str(exc)) from exc
    if set(binary) != BINARY_FILES:
        raise ReleaseError("binary stage does not have exactly six files")
    digests = pins["payload"]
    if any(sha(binary[rel]) != digests[rel] for rel in PAYLOAD_ORDER):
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


def git_identity(src, pins, version):
    """Use only Git objects from the checked-out, pinned source commit."""
    verified_pins(pins, version)
    head = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD"],
                                   text=True).strip()
    tree = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD^{tree}"],
                                   text=True).strip()
    if head != pins["source_commit"] or tree != pins["source_tree"]:
        raise ReleaseError("source checkout differs from exact source pins")
    return head, tree


def portable_notes(source, head, version):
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


def abi_requirements(executable):
    versions = subprocess.check_output(["readelf", "--version-info", str(executable)],
                                       text=True)
    dynamic = subprocess.check_output(["readelf", "-d", str(executable)], text=True)
    required = sorted(set(re.findall(r"GLIBC_[0-9.]+", versions)),
                      key=lambda item: tuple(map(int, item.removeprefix("GLIBC_").split("."))))
    return {"required_glibc_symbols": required,
            "needed_libraries": sorted(set(re.findall(r"Shared library: \[(.*?)\]", dynamic)))}


def check_doctor(binary, digests):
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


def build_once(src, head, tree, pins, pins_bytes, payload, vendor, work, version):
    binary = work / f"kryprobe-v{version}-linux-x86_64"
    source = work / f"kryprobe-v{version}-source"
    (binary / "bin/kryprobe-bpf").mkdir(parents=True)
    for rel in PAYLOAD_ORDER:
        target = binary / rel
        target.write_bytes(payload[rel])
        target.chmod(0o755 if rel in ("bin/kryprobe", "bin/kryprobe-workload-helper") else 0o644)
    for rel in ("manifest.json", "sha256sums.txt"):
        (binary / rel).write_bytes(payload[rel])
    check_doctor(binary, pins["payload"])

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
    (binary / "RELEASE-NOTES.md").write_text(portable_notes(source, head, version))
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


def consumer_checks(binary, work, digests, version):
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
    for rel in PAYLOAD_ORDER:
        path = root / "usr" / rel
        if sha(path.read_bytes()) != digests[rel]:
            raise ReleaseError("installed consumer payload differs from pins")
    cli = installed / "kryprobe"
    reported = subprocess.check_output([str(cli), "--version"], env=env, text=True).strip()
    if version not in reported:
        raise ReleaseError("installed consumer version differs from release tag")
    check_doctor(root / "usr", digests)
    synthetic = work / "synthetic.jsonl"
    subprocess.run([str(cli), "selftest", "synthetic", "--out", str(synthetic)],
                   env=env, check=True, capture_output=True)
    subprocess.run([str(cli), "report", str(synthetic)],
                   env=env, check=True, capture_output=True)
    subprocess.run(["sh", str(binary / "packaging/install.sh"), "--uninstall",
                    "--destdir", str(root), "--prefix", "/usr"],
                   env=env, check=True, capture_output=True)
    if any((root / "usr" / rel).exists() for rel in PAYLOAD_ORDER):
        raise ReleaseError("installed consumer uninstall left a payload")


def assemble(src, staging, pins, pins_bytes, work, out, tag):
    """Verify pins, source and staging, then build the release twice."""
    version = parse_tag(tag)
    verified_pins(pins, version)
    src, work, out = Path(src).resolve(), Path(work).resolve(), Path(out).resolve()
    head, tree = git_identity(src, pins, version)
    payload, vendor = verify_staging(staging, pins, version)
    for target in (work, out):
        if target.exists() and any(target.iterdir()):
            raise ReleaseError("work and output directories must be absent or empty")
        target.mkdir(parents=True, exist_ok=True)
    first = work / "a"
    second = work / "b"
    binary_a, source_a, abi_a = build_once(src, head, tree, pins, pins_bytes,
                                              payload, vendor, first, version)
    consumer_checks(binary_a, first, pins["payload"], version)
    binary_b, source_b, abi_b = build_once(src, head, tree, pins, pins_bytes,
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


def verify_only(src, staging, pins, tag):
    """Check pins, source identity and staging without building."""
    version = parse_tag(tag)
    verified_pins(pins, version)
    head, _tree = git_identity(src, pins, version)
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
