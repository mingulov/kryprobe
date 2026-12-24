#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""release-notes.py VERSION: the text of a GitHub release, from docs/releases/vVERSION.md.

Without the title, with absolute links and with a table of the files.
"""
from pathlib import Path
import posixpath
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
WEB = "https://github.com/mingulov/kryprobe"
INSTALL = """## Install

| File | For |
|---|---|
| `kryprobe-{0}-1.x86_64.rpm` | RHEL, Fedora and other RPM systems |
| `kryprobe_{0}-1_amd64.deb` | Debian, Ubuntu |
| `kryprobe-v{0}-linux-x86_64.tar.gz` | everything, with `install.sh` |
| `kryprobe-{0}-linux-x86_64` | one static program, no installation |

```sh
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify FILE --repo mingulov/kryprobe
```

"""


def number(path):
    return tuple(map(int, path.stem[1:].split(".")))


def absolute_links(text, version):
    def link(match):
        path, _, anchor = match[1].partition("#")
        if not path or ":" in path:
            return match[0]
        path = posixpath.normpath(posixpath.join("docs/releases", path))
        if not (ROOT / path).exists():
            raise SystemExit(f"no such file: {match[1]}")
        return f"]({WEB}/blob/v{version}/{path}{'#' + anchor if anchor else ''})"
    return re.sub(r"\]\(([^)\s]+)\)", link, text)


def joined_lines(text):
    """GitHub shows each line break of a release text."""
    out, code = [], False
    for line in text.split("\n"):
        fence = line.startswith("```")
        if (out and not code and not fence and line and out[-1]
                and not re.match(r"- |[|#]|\d+\. ", line) and not re.match(r"[|#]|```", out[-1])):
            out[-1] += " " + line.strip()
        else:
            out.append(line)
        code ^= fence
    return "\n".join(out)


def notes(version):
    pages = sorted((ROOT / "docs/releases").glob("v*.md"), key=number)
    page = ROOT / f"docs/releases/v{version}.md"
    previous = pages[pages.index(page) - 1].stem
    text = page.read_text().split(f"# KryProbe v{version}\n", 1)[1].strip("\n") + "\n"
    text = joined_lines(absolute_links(text, version))
    # Before the warnings and what comes after them.
    later = re.search(r"^## (Before you upgrade|Known limits|Qualification)", text, re.M)
    place = later.start() if later else len(text)
    lead = "" if later else "\n"
    text = text[:place] + lead + INSTALL.format(version) + text[place:]
    return f"{text.rstrip()}\n\n[Full changelog]({WEB}/compare/{previous}...v{version})"


if __name__ == "__main__":
    print(notes(sys.argv[1]))
