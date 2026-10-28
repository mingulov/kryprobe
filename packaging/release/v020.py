#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Assemble the v0.2.0 candidate from exact source and staged input pins.

This path is version scoped. The v0.1.0 T14 pins and published artifacts
remain under verify-inputs.py and assemble.py.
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

VERSION = "0.2.0"
BINARY_STAGE = "kryprobe-v0.2.0-stage-linux-x86_64.tar.gz"
SOURCE_STAGE = "kryprobe-v0.2.0-stage-source.tar.gz"
PAYLOAD_ORDER = (
    "bin/kryprobe",
    "bin/kryprobe-bpf/kcrypto.bpf.o",
    "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",
    "bin/kryprobe-workload-helper",
)
BINARY_FILES = set(PAYLOAD_ORDER) | {"manifest.json", "sha256sums.txt"}
SOURCE_PREFIXES = ("vendor/", "LICENSES/dependencies/")
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA64 = re.compile(r"[0-9a-f]{64}\Z")


class ReleaseError(ValueError):
    """A candidate input does not match the reviewed release contract."""


def sha(data):
    return hashlib.sha256(data).hexdigest()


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


def verified_pins(pins):
    if (not isinstance(pins, dict)
            or pins.get("$schema") != "kryprobe/release-pins-2"
            or pins.get("release") != VERSION
            or not isinstance(pins.get("source_commit"), str)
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
    return pins


def verify_staging(staging, pins):
    """Check all archive members before reading or materializing any payload."""
    verified_pins(pins)
    staging = Path(staging)
    if not staging.is_dir() or staging.is_symlink():
        raise ReleaseError("staging is not a regular directory")
    expected = {BINARY_STAGE, SOURCE_STAGE}
    members = list(staging.iterdir())
    if ({p.name for p in members} != expected
            or any(p.is_symlink() or not p.is_file() for p in members)):
        raise ReleaseError("staging must contain exactly two regular archives")
    try:
        top = BINARY_STAGE.removesuffix(".tar.gz")
        binary = {name[len(top) + 1:]: data for name, data in regular_files(
            staging / BINARY_STAGE, top, allowed_files=BINARY_FILES,
            max_members=16, max_bytes=128 << 20).items()}
        source_top = SOURCE_STAGE.removesuffix(".tar.gz")
        vendor = {name[len(source_top) + 1:]: data for name, data in regular_files(
            staging / SOURCE_STAGE, source_top,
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


def git_identity(src, pins):
    """Use only Git objects from the checked-out, pinned source commit."""
    head = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD"],
                                   text=True).strip()
    tree = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD^{tree}"],
                                   text=True).strip()
    if head != pins["source_commit"] or tree != pins["source_tree"]:
        raise ReleaseError("source checkout differs from exact source pins")
    return head, tree


def portable_notes(source, head):
    """Point delivered note links at files in the pinned source commit."""
    notes = (source / "docs/releases/v0.2.0.md").read_text()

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


def build_once(src, head, tree, pins, pins_bytes, payload, vendor, work):
    binary = work / "kryprobe-v0.2.0-linux-x86_64"
    source = work / "kryprobe-v0.2.0-source"
    (binary / "bin/kryprobe-bpf").mkdir(parents=True)
    for rel in PAYLOAD_ORDER:
        target = binary / rel
        target.write_bytes(payload[rel])
        target.chmod(0o755 if rel in ("bin/kryprobe", "bin/kryprobe-workload-helper") else 0o644)
    for rel in ("manifest.json", "sha256sums.txt"):
        (binary / rel).write_bytes(payload[rel])
    check_doctor(binary, pins["payload"])

    # Git archive is made from the exact pinned commit, never from mutable
    # working-tree files. Reject source links as this release has none.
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
    (binary / "RELEASE-NOTES.md").write_text(portable_notes(source, head))
    abi = {"cli": abi_requirements(binary / "bin/kryprobe"),
           "workload_helper": abi_requirements(binary / "bin/kryprobe-workload-helper")}
    provenance = {
        "product": "KryProbe", "version": VERSION,
        "source_commit": head, "source_tree": tree,
        "payload_sha256": pins["payload"],
        "pins_file_sha256": sha(pins_bytes),
        "vendor_tree_sha256": pins["vendor_tree_sha256"],
        "vendor_tree_files": pins["vendor_tree_files"],
        "abi": abi, "source_archive": "kryprobe-v0.2.0-source.tar.gz",
        "evidence_included": False,
    }
    (binary / "PROVENANCE.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    (binary / "README.txt").write_text(
        "KryProbe v0.2.0 Linux x86-64 bundle\n"
        "Verify: sha256sum -c sha256sums.txt\n"
        "Install: sudo sh packaging/install.sh --stage \"$PWD\"\n"
        "The corresponding source, including vendored dependencies and notices,\n"
        "is in kryprobe-v0.2.0-source.tar.gz. See PROVENANCE.json for\n"
        "exact source/payload identities and ABI needs. See RELEASE-NOTES.md\n"
        "for qualified scope and limits.\n")
    (source / "RELEASE-PROVENANCE.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    (source / "RELEASE-PINS.json").write_bytes(pins_bytes)
    (source / "vendor-config.toml").write_text(
        '# Append to .cargo/config.toml for an offline source build.\n'
        '[source.crates-io]\nreplace-with = "vendored-sources"\n'
        '[source.vendored-sources]\ndirectory = "vendor"\n')
    (source / "BUILD-RELEASE.txt").write_text(
        f"KryProbe v0.2.0 corresponding source\nSource commit: {head}\n"
        f"Source tree: {tree}\n\n"
        "The Git tree is unchanged. Bundle additions are vendor/, dependency\n"
        "notices, LICENSES/GPL-2.0-only.txt, vendor-config.toml,\n"
        "BUILD-RELEASE.txt, RELEASE-PROVENANCE.json and RELEASE-PINS.json.\n"
        "The tracked packaging/release-pins-v020.json is a bootstrap placeholder;\n"
        "RELEASE-PINS.json contains the reviewed post-source pin commit values.\n"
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


def consumer_checks(binary, work, digests):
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
    version = subprocess.check_output([str(cli), "--version"], env=env, text=True).strip()
    if VERSION not in version:
        raise ReleaseError("installed consumer version is not v0.2.0")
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


def assemble(src, staging, pins, pins_bytes, work, out):
    verified_pins(pins)
    src, work, out = Path(src).resolve(), Path(work).resolve(), Path(out).resolve()
    head, tree = git_identity(src, pins)
    payload, vendor = verify_staging(staging, pins)
    for target in (work, out):
        if target.exists() and any(target.iterdir()):
            raise ReleaseError("work and output directories must be absent or empty")
        target.mkdir(parents=True, exist_ok=True)
    first = work / "a"
    second = work / "b"
    binary_a, source_a, abi_a = build_once(src, head, tree, pins, pins_bytes,
                                          payload, vendor, first)
    consumer_checks(binary_a, first, pins["payload"])
    binary_b, source_b, abi_b = build_once(src, head, tree, pins, pins_bytes,
                                          payload, vendor, second)
    if abi_a != abi_b:
        raise ReleaseError("ABI inspection differs between assemblies")
    assets = []
    for a, b, name in (
        (binary_a, binary_b, "kryprobe-v0.2.0-linux-x86_64.tar.gz"),
        (source_a, source_b, "kryprobe-v0.2.0-source.tar.gz"),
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
        "product": "KryProbe", "version": VERSION,
        "source_commit": head, "source_tree": tree,
        "payload_sha256": pins["payload"],
        "pins_file_sha256": sha(pins_bytes),
        "vendor_tree_sha256": pins["vendor_tree_sha256"],
        "abi": abi_a, "assets": assets, "evidence_included": False,
    }, indent=2, sort_keys=True) + "\n")
    names = ("RELEASE-MANIFEST.json", "RELEASE-NOTES.md",
             "kryprobe-v0.2.0-linux-x86_64.tar.gz", "kryprobe-v0.2.0-source.tar.gz")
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


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--src", required=True)
    ap.add_argument("--staging", required=True)
    ap.add_argument("--pins", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.tag != "v0.2.0":
        print("v020: REFUSED: only v0.2.0 is supported", file=sys.stderr)
        return 1
    try:
        pins_bytes = Path(args.pins).read_bytes()
        pins = json.loads(pins_bytes)
        assets = assemble(args.src, args.staging, pins, pins_bytes, args.work, args.out)
    except (ReleaseError, OSError, ValueError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired, tarfile.TarError) as exc:
        print(f"v020: REFUSED: {exc}", file=sys.stderr)
        return 1
    print(f"v020: assembled {len(assets) + 3} assets from exact pinned source and payload")
    return 0


if __name__ == "__main__":
    sys.exit(main())
