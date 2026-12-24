#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# release.sh VERSION: tag and draft of a release, from the newest commit of main.
#
# GitHub builds the packages twice, on main and then from the tag. Both must be
# the same, byte for byte. Nothing is published: that is for a person to do.
# Can be started again after an error.
set -eu
version=${1:?usage: release.sh VERSION}
tag=v$version
cd "$(dirname "$0")/.."

fail() { echo "release.sh: $*" >&2; exit 1; }

git fetch -q origin main
commit=$(git rev-parse FETCH_HEAD)
[ "$(git rev-parse HEAD)" = "$commit" ] || fail "check out the newest commit of main first"
[ -z "$(git status --porcelain --untracked-files=no)" ] || fail "there are changes that are not in main"
grep -Fxq "version = \"$version\"" Cargo.toml || fail "Cargo.toml has another version"
[ "$(gh run list -w ci.yml -c "$commit" -s success --json databaseId --jq length)" -gt 0 ] ||
    fail "the checks (ci) of $commit are not green"
# Files of an older commit are of no use.
work=$PWD/target/release-$version-$commit
mkdir -p "$work"
python3 -B scripts/release-notes.py "$version" >"$work/notes.md"

newest() {
    gh run list -w "$1" -e workflow_dispatch -L 1 --json databaseId --jq '.[0].databaseId // 0'
}
# finished WORKFLOW REF [OPTION...]: starts it, waits, and sets $run.
finished() {
    before=$(newest "$1") workflow=$1 ref=$2
    shift 2
    gh workflow run "$workflow" --ref "$ref" "$@"
    run=$before
    while [ "$run" = "$before" ]; do
        sleep 5
        run=$(newest "$workflow")
    done
    [ "$(gh run view "$run" --json headSha --jq .headSha)" = "$commit" ] ||
        fail "run $run is of another commit"
    gh run watch "$run" --exit-status --interval 30 >/dev/null || fail "run $run failed"
}

# The pull request can have tested fewer kernels.
if [ ! -e "$work/tested" ]; then
    finished kernels.yml main -f kernels=listed
    touch "$work/tested"
fi
if [ ! -e "$work/built" ]; then
    finished portable.yml main
    gh run download "$run" -n kryprobe-x86_64-candidate -D "$work/files"
    gh run download "$run" -n build-info -D "$work"
    touch "$work/built"
fi
sums=$(sha256sum "$work/files/SHA256SUMS" | cut -d' ' -f1)
python3 -B packaging/release/check-portable-bundle.py "$tag" "$work/files" "$sums"

git rev-parse -q --verify "refs/tags/$tag" >/dev/null || git tag "$tag" "$commit"
[ "$(git rev-parse "$tag^{commit}")" = "$commit" ] || fail "$tag is another commit"
git push -q origin "refs/tags/$tag"
if ! gh release view "$tag" >/dev/null 2>&1; then
    { cat "$work/notes.md"; printf '\n## Built with\n\n'; cat "$work/build-info.md"; } >"$work/release.md"
    gh release create "$tag" --draft --verify-tag --title "KryProbe $version" --notes-file "$work/release.md"
fi
finished stage-portable.yml "$tag" -f "expect_sha256sums=$sums"
echo "The draft is ready. Read it, then publish it with:"
echo "  gh release edit $tag --draft=false"
