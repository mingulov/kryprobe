#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# new-version.sh OLD NEW: writes the new version number to every file that has
# the current one, and lists what a person has to write.
set -eu
old=${1:?usage: new-version.sh OLD NEW} new=${2:?usage: new-version.sh OLD NEW}
cd "$(dirname "$0")/.."
pattern=$(printf %s "$old" | sed 's/\./\\./g')
for file in Cargo.toml crates/bpf-kcrypto/Cargo.toml crates/bpf-spine/Cargo.toml \
    crates/kryprobe-bpf-shared/Cargo.toml crates/kryprobe-cli/tests/cli_e2e.rs \
    crates/kryprobe-cli/tests/goldens/lifecycle_session.jsonl docs/kcrypto-quickstart.md \
    packaging/release/qualify-native.sh ROADMAP.md; do
    grep -q "$pattern" "$file" || { echo "no $old in $file" >&2; exit 1; }
    sed -i "s/$pattern/$new/g" "$file"
done
# Only the packages of this project, whatever their version was.
for lock in Cargo.lock crates/bpf-kcrypto/Cargo.lock crates/bpf-spine/Cargo.lock \
    crates/kryprobe-bpf-shared/Cargo.lock; do
    sed -i "/^name = \"\(kryprobe\|xtask\|bpf-kcrypto\|bpf-spine\)/{n;s/\"$pattern\"/\"$new\"/}" "$lock"
done
[ -e "docs/releases/v$new.md" ] || echo "to write: docs/releases/v$new.md"
grep -q "^## $new " CHANGELOG.md || echo "to write: CHANGELOG.md"
grep -q "docs/releases/v$new.md" packaging/build-native.py || echo "to add to the packages: packaging/build-native.py"
grep -q "v$new" docs/versioning.md || echo "to add: docs/versioning.md"
grep -q "tested with $new" docs/kcrypto-support.md || echo "after the tests: docs/kcrypto-support.md"
