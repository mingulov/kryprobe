#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the release package of one tag inside a fresh Fedora container.
# .github/workflows/package.yml runs it; podman or docker can run it locally.
#
# Usage: container-build.sh TAG SOURCE_DIR OUT_DIR
#
# The result depends on SOURCE_DIR, on HOME, and on Fedora's gcc and glibc
# versions, because the binaries contain paths and C startup code.
set -euo pipefail
tag=$1 src=$2 out=$3
export HOME=/home/user
mkdir -p "$HOME" "$(dirname "$src")"

dnf -y -q install binutils diffutils findutils gcc gcc-c++ git-core glibc-devel jq python3 rustup util-linux
rpm -q gcc glibc-devel binutils
rustup-init -y -q --profile minimal --default-toolchain 1.98.0
export PATH="$HOME/.cargo/bin:$PATH"
rustup toolchain install nightly-2026-09-16 -c rust-src -c rustfmt -c clippy --profile minimal
cargo install bpf-linker --version 0.10.4 --locked

# The full ref name: a branch with the same name as the tag must not win.
git init -q "$src"
cd "$src"
git fetch -q --depth 1 https://github.com/mingulov/kryprobe "refs/tags/$tag"
git checkout -q --detach FETCH_HEAD
git rev-parse HEAD > "$out/commit"
packaging/build-release.sh --dest /tmp/stage
if [ "$(/tmp/stage/bin/kryprobe --version)" != "kryprobe ${tag#v}" ]; then
    echo "the program version does not match $tag" >&2
    exit 1
fi
python3 packaging/build-stage-archive.py --stage /tmp/stage --out "$out/kryprobe-$tag-linux-x86_64.tar.gz"
cat /tmp/stage/sha256sums.txt
