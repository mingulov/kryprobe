#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copy exact dependency notices from a reviewed Cargo vendor directory.

Run after `cargo vendor --locked --sync` for both BPF manifests. The
four Aya packages omit their MIT license file from the crate tarballs;
the text of their project is stored in license-texts/aya-mit.txt. Review the resulting README and
files before pinning the source-stage archive.
"""

import argparse
import hashlib
import re
import shutil
import sys
import tomllib
from pathlib import Path

# These packages have no license file. They declare the license of their project.
AYA_CRATES = {"aya-build", "aya-ebpf", "aya-ebpf-bindings", "aya-ebpf-macros"}
AYA_PACKAGE = {"license": "MIT OR Apache-2.0", "repository": "https://github.com/aya-rs/aya"}
AYA_TEXT = Path(__file__).with_name("license-texts") / "aya-mit.txt"
AYA_SHA256 = "71f5b27660dcd9b566402a9fb724b04453d6da50a46c5e165c32147b2405a5cb"
NOTICE_NAME = re.compile(r"(?:LICENSE|COPYING|COPYRIGHT|NOTICE)(?:[-.].*)?\Z", re.I)
SAFE = re.compile(r"[A-Za-z0-9_.+-]+\Z")


def generate(vendor, out):
    vendor, out = Path(vendor), Path(out)
    if not vendor.is_dir() or vendor.is_symlink():
        raise ValueError("vendor root is not a directory")
    if out.exists() and any(out.iterdir()):
        raise ValueError("notice output must be absent or empty")
    out.mkdir(parents=True, exist_ok=True)
    crates = sorted(p for p in vendor.iterdir() if p.is_dir() and not p.is_symlink())
    if not crates or len(crates) != len(list(vendor.iterdir())):
        raise ValueError("vendor root has missing crates or unexpected entries")
    if hashlib.sha256(AYA_TEXT.read_bytes()).hexdigest() != AYA_SHA256:
        raise ValueError("bundled Aya MIT notice differs from reviewed bytes")
    table = ["# Dependency notices", "", "Generated from the exact vendored crate packages.",
             "Each package's original notice files are copied below. The four Aya",
             "packages lacking a shipped license file use the MIT text of their",
             "project; r-efi carries its MIT text in AUTHORS.",
             "", "| Crate | Version | Declared license |", "|---|---|---|"]
    for crate in crates:
        package = tomllib.loads((crate / "Cargo.toml").read_text())["package"]
        name, version, license_expr = (package[key] for key in ("name", "version", "license"))
        if not all(isinstance(value, str) and SAFE.fullmatch(value)
                   for value in (name, version)) or not isinstance(license_expr, str):
            raise ValueError("crate has unsafe or missing package metadata")
        dest = out / f"{name}-{version}"
        if dest.exists():
            raise ValueError("duplicate vendored package identity")
        dest.mkdir()
        found = 0
        for item in sorted(crate.iterdir()):
            if NOTICE_NAME.fullmatch(item.name):
                if not item.is_file() or item.is_symlink():
                    raise ValueError("crate notice is not a regular file")
                shutil.copyfile(item, dest / item.name)
                found += 1
        if not found and name in AYA_CRATES:
            if any(package.get(key) != value for key, value in AYA_PACKAGE.items()):
                raise ValueError(f"{name} does not declare the license of the Aya project")
            shutil.copyfile(AYA_TEXT, dest / "LICENSE-MIT")
            found += 1
        if not found and name == "r-efi":
            authors = (crate / "AUTHORS").read_text()
            if "Permission is hereby granted" not in authors or "Copyright" not in authors:
                raise ValueError("r-efi AUTHORS lacks its license notice")
            shutil.copyfile(crate / "AUTHORS", dest / "AUTHORS")
            found += 1
        if not found:
            raise ValueError(f"vendored package lacks a notice: {name}-{version}")
        table.append(f"| {name} | {version} | {license_expr} |")
    table.extend(["", "Bundled Aya MIT text SHA-256: `" + AYA_SHA256 + "`.", ""])
    (out / "README.md").write_text("\n".join(table))
    return len(crates)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--vendor", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    try:
        count = generate(args.vendor, args.out)
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f"make-notices-v020: REFUSED: {exc}", file=sys.stderr)
        return 1
    print(f"make-notices-v020: {count} crates have dependency notices")
    return 0


if __name__ == "__main__":
    sys.exit(main())
