#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a reviewed portable release set without following filenames from its manifest."""
import argparse
import hashlib
from pathlib import Path
import re


def verify(tag, directory, expected):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("expected vX.Y.Z and a lowercase SHA-256 of SHA256SUMS")
    version = tag[1:]
    names = sorted((
        f"kryprobe-{version}-linux-x86_64", f"kryprobe-{version}-licenses.tar.xz",
        f"kryprobe-{version}-1.x86_64.rpm", f"kryprobe_{version}-1_amd64.deb",
        f"kryprobe-{tag}-linux-x86_64.tar.gz",
    ))
    if directory.is_symlink() or not directory.is_dir() or set(p.name for p in directory.iterdir()) != set(names) | {"SHA256SUMS"}:
        raise ValueError("expected precisely the portable assets and SHA256SUMS")
    if any(p.is_symlink() or not p.is_file() for p in directory.iterdir()):
        raise ValueError("only regular artifact files are accepted")
    # No user-controlled paths from SHA256SUMS. Recompute canonical bytes.
    lines = []
    for name in names:
        digest = hashlib.sha256()
        with (directory / name).open("rb") as stream:
            while chunk := stream.read(256 * 1024):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {name}\n")
    canonical = "".join(lines).encode("ascii")
    sums = directory / "SHA256SUMS"
    if sums.stat().st_size != len(canonical) or sums.read_bytes() != canonical:
        raise ValueError("SHA256SUMS does not match the exact issued assets")
    if hashlib.sha256(canonical).hexdigest() != expected:
        raise ValueError("bundle differs from the independently reviewed checksum")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("directory", type=Path)
    parser.add_argument("expected_sha256sums")
    args = parser.parse_args()
    try:
        verify(args.tag, args.directory, args.expected_sha256sums)
    except (OSError, ValueError) as error:
        parser.exit(1, f"portable bundle refused: {error}\n")
