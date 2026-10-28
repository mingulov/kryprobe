# SPDX-License-Identifier: GPL-3.0-or-later
"""Read regular release tar members only after checking the entire member list.

The caller may run a digest-pinned executable extracted from the result.
Tar metadata is untrusted: a later duplicate/link can replace a member
that an earlier regular-file-only hash pass accepted.
"""

import gzip
import posixpath
import tarfile
import tempfile
import zlib
from pathlib import Path

V01_BINARY_TOP = "kryprobe-v0.1.0-linux-x86_64"
V01_SOURCE_TOP = "kryprobe-v0.1.0-source"
V01_BINARY_FILES = {
    "bin/kryprobe", "bin/kryprobe-bpf/kcrypto.bpf.o",
    "bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o", "manifest.json",
    "sha256sums.txt", "packaging/install.sh", "LICENSE",
    "RELEASE-NOTES.md", "README.txt", "PROVENANCE.json",
}


class ArchiveError(ValueError):
    """A release tar has an unsafe or unexpected member."""


def regular_files(path, top, *, allowed_files=None, allowed_prefixes=(),
                  max_members=20_000, max_bytes=1 << 28):
    """Return {full member name: bytes}; reject every unsafe header first.

    `allowed_files` is a set of relative names. Prefixes, when supplied,
    end in `/` and permit only ordinary files under that directory. A
    caller with a reviewed whole-tree digest can omit both allowlists.
    """
    if not top or "/" in top or top in (".", ".."):
        raise ArchiveError("invalid expected archive root")
    if max_members < 0 or max_bytes < 0:
        raise ArchiveError("invalid archive size limit")
    allowed = None if allowed_files is None else set(allowed_files)
    if any(not prefix.endswith("/") for prefix in allowed_prefixes):
        raise ArchiveError("invalid archive allowlist prefix")
    # Tarfile parses PAX/GNU extension bodies before yielding a member. Bound
    # the entire inflated stream first, so metadata cannot bypass max_bytes.
    # The allowance covers 512-byte headers, optional extensions and tar's
    # final 10 KiB record padding without changing the file-byte budget.
    expanded_limit = max_bytes + max(20_480, 4096 * (max_members + 1))
    try:
        with gzip.open(Path(path), "rb") as compressed, tempfile.SpooledTemporaryFile(
            max_size=8 << 20
        ) as plain:
            expanded = 0
            while chunk := compressed.read(min(1 << 20, expanded_limit - expanded + 1)):
                expanded += len(chunk)
                if expanded > expanded_limit:
                    raise ArchiveError("archive expanded size exceeds limit")
                plain.write(chunk)
            plain.seek(0)
            with tarfile.open(fileobj=plain, mode="r:") as tar:
                seen = set()
                files = []
                directories = set()
                total = 0
                count = 0
                for member in tar:
                    count += 1
                    if count > max_members:
                        raise ArchiveError("too many archive members")
                    raw = member.name
                    name = raw.rstrip("/")
                    parts = name.split("/")
                    if (not name or raw.startswith("/") or "\\" in raw
                            or any(ord(c) < 32 or ord(c) == 127 for c in raw)
                            or any(part in ("", ".", "..") for part in parts)
                            or posixpath.normpath(name) != name
                            or (raw != name and (not member.isdir() or raw != name + "/"))):
                        raise ArchiveError("noncanonical or escaping archive path")
                    if name in seen:
                        raise ArchiveError("duplicate archive member")
                    seen.add(name)
                    if name != top and not name.startswith(top + "/"):
                        raise ArchiveError("archive member outside expected root")
                    if member.isdir() and member.type == tarfile.DIRTYPE:
                        directories.add(name)
                        continue
                    if name == top or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                        raise ArchiveError("archive link or special member refused")
                    rel = name[len(top) + 1:]
                    if allowed is not None and rel not in allowed and not any(
                            rel.startswith(prefix) for prefix in allowed_prefixes):
                        raise ArchiveError("unexpected archive member")
                    if member.mode & 0o7000:
                        raise ArchiveError("archive file has special mode bits")
                    total += member.size
                    if member.size < 0 or total > max_bytes:
                        raise ArchiveError("archive expanded size exceeds limit")
                    files.append(member)
                if not files:
                    raise ArchiveError("archive has no regular files")
                implied = {top}
                for member in files:
                    parts = member.name.split("/")
                    implied.update("/".join(parts[:i]) for i in range(2, len(parts)))
                if not directories <= implied:
                    raise ArchiveError("unexpected empty archive directory")
                blobs = {}
                for member in files:
                    stream = tar.extractfile(member)
                    if stream is None:
                        raise ArchiveError("archive regular file is unreadable")
                    with stream:
                        data = stream.read()
                    if len(data) != member.size:
                        raise ArchiveError("archive regular file is truncated")
                    blobs[member.name] = data
                return blobs
    except (OSError, EOFError, zlib.error, tarfile.TarError) as exc:
        raise ArchiveError("archive is unreadable or malformed") from exc
