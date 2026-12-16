#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic local stage archive for the six-payload stage.

The qualified v0.5.0 artifact is this archive: `packaging/install.sh`
and the dracut module files plus the complete manifest-v4 stage tree
under `stage/`. Extraction
followed by `install.sh --stage <top>/stage` is the qualified install
path. This builder never goes through `packaging/release/release.py`;
the untouched releaser keeps its exact four-payload asset set and
refuses six payloads.

Determinism: sorted members, zero mtime/uid/gid, empty uname/gname,
fixed modes, gzip header without a name and with mtime 0. The same
stage bytes always produce the same archive bytes.

Read-side discipline reuses `archive_guard.regular_files`: the whole
member list is checked against the exact expected set before any
member is materialized, and the embedded stage checksums are then
re-verified against the member bytes.
"""

import argparse
import gzip
import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "release"))
from archive_guard import ArchiveError, regular_files  # noqa: E402

TOP = "kryprobe-stage"

STAGE_PAYLOADS = (
    "bin/kryprobe",
    "bin/kryprobe-bpf/kcrypto.bpf.o",
    "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o",
    "bin/kryprobe-workload-helper",
    "bin/spine_fixture",
    "kryprobe-bpf/spine.bpf.o",
)
STAGE_FILES = frozenset(STAGE_PAYLOADS) | {"manifest.json", "sha256sums.txt"}
# Packaging material outside the six runtime payloads.
DRACUT_FILES = (
    "packaging/dracut/87kryprobe/kryprobe-boot.service",
    "packaging/dracut/87kryprobe/module-setup.sh",
    "packaging/dracut/update-initramfs.sh",
)
MEMBER_FILES = frozenset(
    {"packaging/install.sh"} | set(DRACUT_FILES)
    | {"stage/" + name for name in STAGE_FILES})
EXECUTABLES = frozenset({
    "packaging/install.sh",
    "packaging/dracut/87kryprobe/module-setup.sh",
    "packaging/dracut/update-initramfs.sh",
    "stage/bin/kryprobe",
    "stage/bin/kryprobe-workload-helper",
    "stage/bin/spine_fixture",
})
MANIFEST_V4_PREFIX = b'{"kryprobe_release_manifest":4,'
SUM_LINE = re.compile(r"([0-9a-f]{64})  (.+)\Z")
MAX_ARCHIVE_BYTES = 256 << 20


class StageArchiveError(ValueError):
    """The stage or archive does not match the six-payload contract."""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _check_stage_blobs(blobs, prefix=""):
    """`blobs` maps stage-relative names (optionally `prefix`-keyed via
    full member names handled by the caller) to bytes. The manifest
    must be v4 and the six checksum lines must cover exactly the
    payloads with matching digests. Byte-exact manifest validation
    itself stays with `install.sh --stage`, the qualified consumer."""
    manifest = blobs[prefix + "manifest.json"]
    if not manifest.startswith(MANIFEST_V4_PREFIX):
        raise StageArchiveError("stage manifest is not manifest v4")
    try:
        sums_text = blobs[prefix + "sha256sums.txt"].decode("ascii")
    except UnicodeDecodeError as exc:
        raise StageArchiveError("stage checksums are not ASCII") from exc
    lines = sums_text.split("\n")
    if lines[-1] != "" or len(lines) != len(STAGE_PAYLOADS) + 1:
        raise StageArchiveError("stage checksums do not have exactly six lines")
    seen = []
    for line in lines[:-1]:
        match = SUM_LINE.fullmatch(line)
        if match is None:
            raise StageArchiveError("malformed stage checksum line")
        digest, rel = match.groups()
        seen.append(rel)
        if rel not in STAGE_PAYLOADS or _sha(blobs[prefix + rel]) != digest:
            raise StageArchiveError("stage checksum does not match its payload")
    if tuple(seen) != STAGE_PAYLOADS:
        raise StageArchiveError("stage checksums do not cover exactly the six payloads")


def _read_stage(stage):
    stage = Path(stage)
    if stage.is_symlink() or not stage.is_dir():
        raise StageArchiveError("stage is not a regular directory")
    blobs = {}
    for path in sorted(stage.rglob("*")):
        rel = path.relative_to(stage).as_posix()
        if path.is_symlink():
            raise StageArchiveError(f"stage contains a non-regular entry: {rel}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise StageArchiveError(f"stage contains a non-regular entry: {rel}")
        blobs[rel] = path.read_bytes()
    if set(blobs) != STAGE_FILES:
        raise StageArchiveError("stage file set is not exactly the six-payload stage")
    _check_stage_blobs(blobs)
    return blobs


def build_archive(stage, install_sh, out):
    """Write the deterministic archive for `stage` to `out`."""
    blobs = _read_stage(stage)
    install_sh = Path(install_sh)
    if install_sh.is_symlink() or not install_sh.is_file():
        raise StageArchiveError("install.sh is not a regular file")
    members = {"packaging/install.sh": install_sh.read_bytes()}
    root = Path(__file__).resolve().parent.parent
    for rel in DRACUT_FILES:
        source = root / rel
        if source.is_symlink() or not source.is_file():
            raise StageArchiveError(f"{rel} is not a regular file")
        members[rel] = source.read_bytes()
    members.update({"stage/" + rel: data for rel, data in blobs.items()})
    out = Path(out)
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for rel in sorted(members):
                data = members[rel]
                info = tarfile.TarInfo(f"{TOP}/{rel}")
                info.size = len(data)
                info.mtime = 0
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode = 0o755 if rel in EXECUTABLES else 0o644
                info.type = tarfile.REGTYPE
                tar.addfile(info, io.BytesIO(data))
    out.write_bytes(raw.getvalue())
    # Read back through the guard: delivered bytes must verify as
    # written, member-for-member, before the build claims success.
    verified = verify_archive(out)
    if verified != members:
        raise StageArchiveError("archive readback differs from the staged members")
    return out


def verify_archive(path):
    """Return {relative member name: bytes} after guard + checksum
    verification; refuse any other member set or content."""
    try:
        blobs = regular_files(
            path, TOP, allowed_files=MEMBER_FILES,
            max_members=16, max_bytes=MAX_ARCHIVE_BYTES)
    except ArchiveError as exc:
        raise StageArchiveError(str(exc)) from exc
    members = {name[len(TOP) + 1:]: data for name, data in blobs.items()}
    if set(members) != MEMBER_FILES:
        raise StageArchiveError("archive members are not exactly the stage archive set")
    _check_stage_blobs(members, prefix="stage/")
    return members


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stage", help="six-payload stage directory")
    parser.add_argument("--out", help="archive path to write")
    parser.add_argument(
        "--install-sh",
        default=str(Path(__file__).resolve().parent / "install.sh"),
        help="installer script to embed (default: packaging/install.sh)")
    parser.add_argument("--verify", help="verify an existing archive and exit")
    args = parser.parse_args(argv)
    try:
        if args.verify:
            members = verify_archive(args.verify)
            print(f"stage-archive: verified {args.verify} "
                  f"({len(members)} members, sha256 "
                  f"{_sha(Path(args.verify).read_bytes())})")
            return 0
        if not args.stage or not args.out:
            parser.error("--stage and --out are required unless --verify is given")
        build_archive(args.stage, args.install_sh, args.out)
    except StageArchiveError as exc:
        print(f"stage-archive: {exc}", file=sys.stderr)
        return 1
    print(f"stage-archive: wrote {args.out} "
          f"(sha256 {_sha(Path(args.out).read_bytes())})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
