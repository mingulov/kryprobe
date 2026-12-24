#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Prints the newest kernel, release candidates included, that `vng -r` can
# download from kernel.ubuntu.com.
set -eu
base=https://kernel.ubuntu.com/mainline
# `~` sorts before the end of a name, so v7.5 comes after v7.5-rc7.
versions=$(curl -fsSL --retry 3 "$base/" |
    grep -oE 'href="v[0-9]+\.[0-9]+(\.[0-9]+)?(-rc[0-9]+)?/' | cut -d'"' -f2 | tr -d / |
    sed 's/-rc/~rc/' | sort -rV | sed 's/~rc/-rc/' | head -n 5)
for version in $versions; do
    if curl -fsSL "$base/$version/amd64/" 2>/dev/null | grep -q 'linux-modules-.*generic.*\.deb'; then
        echo "$version"
        exit 0
    fi
done
echo "newest-kernel.sh: no kernel found" >&2
exit 1
