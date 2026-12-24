#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# new-version.sh NEW: sets the version of the next release, and lists what a
# person has to write.
set -eu
new=${1:?usage: new-version.sh NEW}
cd "$(dirname "$0")/.."
sed -i "/^\[workspace.package\]/,/^\[/s/^version = .*/version = \"$new\"/" Cargo.toml
cargo update --workspace --offline
[ -e "docs/releases/v$new.md" ] || echo "to write: docs/releases/v$new.md"
grep -q "^## $new " CHANGELOG.md || echo "to write: CHANGELOG.md"
