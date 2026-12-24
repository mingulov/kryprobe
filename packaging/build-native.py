#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build glibc-independent amd64/x86_64 distribution artifacts from a trusted stage.

Run on the source checkout that produced the stage; do not execute unknown stages.
No root, postinstall scripts, file capabilities, container engine or network needed.
"""
import argparse
import hashlib
from itertools import chain
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packaging"
sys.path.insert(0, str(PACK))
import shell_help
HOST = ("kryprobe", "kryprobe-workload-helper")
MUSL_NOTICE = "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af"


def run(*args, **kw):
    return subprocess.run(list(map(str, args)), check=True, **kw)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


# What users need offline: the pages about using KryProbe, and all schemas. A
# list by hand, because a checkout can have drafts beside them.
OPERATOR_DOCS = (
    "README.md", "CHANGELOG.md", "docs/call-origin.md", "docs/commands.md",
    "docs/deployment.md", "docs/example.jsonl", "docs/interval-capture.md", "docs/json.md",
    "docs/kcrypto-boot-capture.md", "docs/kcrypto-boot-recipes.md",
    "docs/kcrypto-dracut-module.md", "docs/kcrypto-drbg-field-guide.md",
    "docs/kcrypto-evidence.md", "docs/kcrypto-quickstart.md",
    "docs/kcrypto-support.md", "docs/monitoring.md", "docs/older-reports.md", "docs/policy.md",
    "docs/runbook.md", "docs/versioning.md",
    "schemas/api-return-session-v1.schema.json", "schemas/api-return-session-v2.schema.json",
    "schemas/event-v0.schema.json", "schemas/intervals-v1.schema.json",
    "schemas/intervals-v2.schema.json", "schemas/kcrypto-lifecycle-session-v1.schema.json",
    "schemas/kcrypto-lifecycle-session-v2.schema.json",
    "schemas/kcrypto-lifecycle-v1.schema.json", "schemas/kcrypto-lifecycle-v2.schema.json",
    "schemas/library-entry-counts-v1.schema.json",
    "schemas/library-entry-counts-v2.schema.json", "schemas/rng-reference-v1.schema.json",
    "schemas/workload-metadata-v1.md", "schemas/workload-metadata-v1.schema.json",
    "schemas/workload-report-v2.schema.json", "schemas/workload-report-v3.schema.json",
    "schemas/workload-report-v4.schema.json", "schemas/workload-report-v5.schema.json",
    "schemas/workload-snapshot-v1.schema.json",
)
MARKDOWN_LINK = re.compile(r"(?<=\]\()[^)\s]+(?=\))")


def with_web_links(text, page, version):
    """Links to files that are not in the package lead to the web page of this
    version."""
    def link(match):
        target = urlsplit(match[0])
        if target.scheme or target.netloc or not target.path:
            return match[0]
        path = os.path.normpath((Path(page).parent / target.path).as_posix())
        if not (ROOT / path).exists():
            raise ValueError(f"{page}: no such file: {match[0]}")
        if path in OPERATOR_DOCS or path == "schemas":
            return match[0]
        return target._replace(scheme="https", netloc="github.com",
                               path=f"/mingulov/kryprobe/blob/v{version}/{path}").geturl()
    return MARKDOWN_LINK.sub(link, text)


def copy_operator_docs(dest, version):
    for rel in OPERATOR_DOCS:
        src = ROOT / rel
        if not src.is_file() or src.resolve(strict=True) != src:
            raise ValueError(f"missing or non-regular operator document: {rel}")
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        text = src.read_text()
        target.write_text(with_web_links(text, rel, version) if rel.endswith(".md") else text)


def populate(stage, vendor, root, version):
    prefix = "/usr/lib/kryprobe"
    run("sh", PACK / "install.sh", "--stage", stage, "--prefix", prefix,
        "--destdir", root, "--no-mint")
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/kryprobe").symlink_to("../lib/kryprobe/bin/kryprobe")
    licenses = root / "usr/share/licenses/kryprobe"
    licenses.mkdir(parents=True)
    shutil.copyfile(ROOT / "LICENSES/GPL-3.0-or-later.txt", licenses / "GPL-3.0-or-later.txt")
    shutil.copyfile(PACK / "release/GPL-2.txt", licenses / "GPL-2.0-only.txt")
    musl = PACK / "release/license-texts/musl-1.2.5.txt"
    if sha(musl) != MUSL_NOTICE:
        raise ValueError("unexpected musl notice bytes")
    shutil.copyfile(musl, licenses / "musl-COPYRIGHT")
    rustlib = Path(run("rustc", "--print", "sysroot", capture_output=True,
                       text=True).stdout.strip()) / "share/doc/rust"
    shutil.copyfile(rustlib / "COPYRIGHT-library.html", licenses / "rust-library.html")
    shutil.copytree(rustlib / "licenses", licenses / "rust-licenses")
    run(sys.executable, "-B", PACK / "release/make-notices-v020.py",
        "--vendor", vendor, "--out", licenses / "dependencies")
    doc = root / "usr/share/doc/kryprobe"
    doc.mkdir(parents=True)
    (doc / "copyright").write_text(
        f"KryProbe {version}\nSource: https://github.com/mingulov/kryprobe\n"
        "Host code: GPL-3.0-or-later; BPF objects: GPL-2.0-only.\n"
        "Full licenses and bundled dependency notices: /usr/share/licenses/kryprobe/\n")
    copy_operator_docs(doc, version)
    for name, text in shell_help.files(stage / "bin/kryprobe", version).items():
        path = root / "usr/share" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def normalize_notices(licenses, epoch):
    # Installed Rust notices are copied with their source metadata. Native
    # archive tools retain earlier mtimes and ordinary file modes.
    stamp = (int(epoch), int(epoch))
    for path in chain((licenses,), licenses.rglob("*")):
        kind = path.lstat().st_mode
        if stat.S_ISDIR(kind):
            mode = 0o755
        elif stat.S_ISREG(kind):
            mode = 0o644
        else:
            raise ValueError(f"unexpected notice type: {path}")
        os.chmod(path, mode, follow_symlinks=False)
        os.utime(path, stamp, follow_symlinks=False)


def archive_notices(licenses, path, epoch):
    """The bare ELF and its standalone redistribution notices are companions."""
    with tarfile.open(path, "w:xz", format=tarfile.PAX_FORMAT) as tar:
        for name in sorted(licenses.rglob("*")):
            info = tar.gettarinfo(str(name), "licenses/" + name.relative_to(licenses).as_posix())
            if not (info.isdir() or info.isfile()):
                raise ValueError(f"unexpected notice type: {name}")
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = int(epoch)
            info.mode = 0o755 if info.isdir() else 0o644
            if info.isdir():
                tar.addfile(info)
            else:
                with name.open("rb") as f:
                    tar.addfile(info, f)


def build(stage, vendor, out):
    # The target label cannot establish static linkage. Refuse dynamic input
    # before creating outputs or calling the stage installer.
    run("sh", PACK / "check-static-host.sh", *(stage / "bin" / n for n in HOST))
    manifest = json.loads((stage / "manifest.json").read_text())
    if manifest.get("kryprobe_release_manifest") != 3:
        raise ValueError("a stage with manifest v3 is required")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("unsupported package version")
    actual = run(stage / "bin/kryprobe", "--version", capture_output=True, text=True)
    if actual.stdout.strip() != f"kryprobe {version}":
        raise ValueError("stage and packaging source versions differ")
    if out.exists():
        raise ValueError("output must not already exist")
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch is None:
        epoch = run("git", "-C", ROOT, "log", "-1", "--format=%ct",
                    capture_output=True, text=True).stdout.strip()
    if not re.fullmatch(r"[0-9]+", epoch):
        raise ValueError("expected nonnegative integer SOURCE_DATE_EPOCH")
    env = dict(os.environ, SOURCE_DATE_EPOCH=epoch, TZ="UTC", LC_ALL="C")
    with tempfile.TemporaryDirectory(prefix="kryprobe-native-", dir=out.parent) as tmp:
        tmp = Path(tmp)
        root, dist = tmp / "root", tmp / "dist"
        root.mkdir()
        dist.mkdir()
        populate(stage, vendor, root, version)
        licenses = root / "usr/share/licenses/kryprobe"
        normalize_notices(licenses, epoch)
        # Exact byte payload audit: the existing stage installer checks the
        # digests before and after the copy; recheck the host ELFs.
        run("sh", PACK / "check-static-host.sh", *(root / "usr/lib/kryprobe/bin" / n for n in HOST))
        top = tmp / "rpmbuild"
        top.mkdir()
        run("rpmbuild", "-bb", "--define", f"_topdir {top}",
            "--define", f"kryprobe_version {version}", PACK / "kryprobe.spec",
            env=dict(env, KRYPROBE_FILETREE=str(root)))
        rpms = list((top / "RPMS").rglob("*.rpm"))
        if len(rpms) != 1:
            raise ValueError(f"expected exactly one rpm, found {len(rpms)}")
        rpm = dist / f"kryprobe-{version}-1.x86_64.rpm"
        rpms[0].rename(rpm)
        requires = run("rpm", "-qp", "--requires", rpm, env=env,
                       capture_output=True, text=True).stdout.splitlines()
        unexpected = [r for r in requires if not r.startswith("rpmlib(")]
        if unexpected:
            raise ValueError(f"unaccounted runtime RPM requirements: {unexpected}")
        debian = root / "DEBIAN"
        debian.mkdir()
        (debian / "control").write_text(
            f"Package: kryprobe\nVersion: {version}-1\nArchitecture: amd64\n"
            "Maintainer: Denis Mingulov <denis@mingulov.com>\nSection: admin\nPriority: optional\n"
            "Homepage: https://github.com/mingulov/kryprobe\n"
            "Description: Linux kernel cryptographic observability\n"
            " Inspect kernel cryptographic activity and replay saved sessions.\n"
            " Installation does not grant capabilities or enable any service.\n")
        deb = dist / f"kryprobe_{version}-1_amd64.deb"
        run("dpkg-deb", "--root-owner-group", "-Zxz", "--build", root, deb, env=env)
        single = dist / f"kryprobe-{version}-linux-x86_64"
        shutil.copyfile(root / "usr/lib/kryprobe/bin/kryprobe", single)
        single.chmod(0o755)
        notice = dist / f"kryprobe-{version}-licenses.tar.xz"
        archive_notices(licenses, notice, epoch)
        # Installable tar keeps the existing name and layout, but
        # now contains the same checked, glibc-independent hosts as RPM/DEB.
        archive = dist / f"kryprobe-v{version}-linux-x86_64.tar.gz"
        run(sys.executable, "-B", PACK / "build-stage-archive.py",
            "--stage", stage, "--out", archive)
        (dist / "SHA256SUMS").write_text(
            "".join(f"{sha(p)}  {p.name}\n" for p in sorted((single, deb, rpm, notice, archive))))
        dist.rename(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stage", "vendor", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    # This command assembles a private DESTDIR. Keep its created docs and DEB
    # control/scaffolding modes independent of the invoking shell's umask.
    previous_mask = os.umask(0o022)
    try:
        build(args.stage.resolve(), args.vendor.resolve(), args.out.resolve())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"build-native: refused: {error}\n")
    finally:
        os.umask(previous_mask)


if __name__ == "__main__":
    main()
