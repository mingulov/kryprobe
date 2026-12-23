#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Pinned release stage: BPF objects, digest-pinned release binary,
# atomic stage dir, manifest + hashes, doctor verify.
#
# Usage: packaging/build-release.sh --dest DIR [--cargo CARGO] [--portable]
#   --dest DIR     owned staging directory (must be absent or empty;
#                  relative paths resolve against the caller's
#                  directory before any build runs)
#   --cargo CARGO  cargo binary (default: $CARGO or cargo from PATH)
#   --portable     build all three x86-64 host programs for musl, verify static ELFs;
#                  the host must have rustup target x86_64-unknown-linux-musl and readelf
#
# Honors an explicit CARGO_TARGET_DIR for the host build and stages
# the executable paths that build reports (--message-format=json) —
# never guessed layout paths, so native-target and config-selected
# layouts stage the requested binaries. The BPF phase always uses the
# default target. Concurrent runs in one worktree serialize on a
# target-dir lock. Tools: POSIX sh, cargo, coreutils (sha256sum,
# mktemp), grep, flock, jq — no python.
#
# Two-phase order -- never rebuild objects after pinning without
# rebuilding the host binary (the pin would name bytes that no
# longer exist):
#   1. cargo xtask build --bpf
#   2. digest kcrypto.bpf.o and kcrypto-lifecycle.bpf.o (the two
#      hash-pinned objects; spine.bpf.o is staged unpinned — its
#      manifest/checksum digests are stage integrity only)
#   3. KRYPROBE_REQUIRE_PINS=1 KRYPROBE_PIN_OBJECTS=<name=digest,...>
#        cargo build --locked --release --message-format=json \
#          -p kryprobe-cli -p kryprobe-workload-helper \
#          -p kryprobe-privilege
#   4. resolve exactly one executable per binary from that one
#      invocation (refuse when missing or ambiguous), then stage
#      binary + helper + spine_fixture + both pinned objects +
#      spine.bpf.o atomically, manifest v4 + six-line sha256sums
#   5. verify staged doctor --versions: profile pins + both identities
#
# Stage layout (installed verbatim by install.sh --stage):
#   $DEST/bin/kryprobe
#   $DEST/bin/kryprobe-workload-helper
#   $DEST/bin/spine_fixture
#   $DEST/bin/kryprobe-bpf/kcrypto.bpf.o
#   $DEST/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o
#   $DEST/kryprobe-bpf/spine.bpf.o
#   $DEST/manifest.json
#   $DEST/sha256sums.txt
#
# The shipped object set is explicit, never an unbounded directory glob.
set -eu

DEST=
PORTABLE=0
CARGO_BIN=${CARGO:-cargo}

while [ $# -gt 0 ]; do
    case "$1" in
        --portable) PORTABLE=1; shift ;;
        --dest)
            if [ $# -lt 2 ]; then
                echo "build-release.sh: --dest needs a value" >&2
                exit 2
            fi
            DEST="$2"
            shift 2
            ;;
        --cargo)
            if [ $# -lt 2 ]; then
                echo "build-release.sh: --cargo needs a value" >&2
                exit 2
            fi
            CARGO_BIN="$2"
            shift 2
            ;;
        -h|--help)
            sed -n '2,47p' "$0"
            exit 0
            ;;
        *) echo "build-release.sh: unknown argument '$1'" >&2; exit 2 ;;
    esac
done

if [ -z "$DEST" ]; then
    echo "build-release.sh: --dest DIR is required" >&2
    exit 2
fi
# Resolve --dest against the caller's directory before anything
# changes directory: verification runs the staged binary from `/`,
# so a relative dest would fail after both builds (F06). A missing
# parent is an early explicit error, like a non-empty dest.
DEST_PARENT=$(dirname -- "$DEST")
if [ ! -d "$DEST_PARENT" ]; then
    echo "build-release.sh: dest parent missing: $DEST_PARENT" >&2
    exit 1
fi
DEST="$(CDPATH='' cd -- "$DEST_PARENT" && pwd -P)/$(basename -- "$DEST")"
# Caller-relative cargo: a $CARGO/--cargo spelling containing `/`
# resolves against the caller's directory, but both build phases and
# verification run after `cd` — absolutize the parent now, before the
# existence check below, so the executed binary is the validated one.
# Bare names stay PATH-resolved; a hit through a relative PATH entry
# is anchored textually against the caller directory. No symlink
# resolution anywhere: the spelling is preserved exactly so the
# invoked file is the named one.
case "$CARGO_BIN" in
    */*)
        CARGO_PARENT=$(dirname -- "$CARGO_BIN")
        CARGO_BASE=$(basename -- "$CARGO_BIN")
        CARGO_PARENT_ABS=$(CDPATH='' cd -- "$CARGO_PARENT" 2>/dev/null && pwd) || {
            echo "build-release.sh: cargo dir missing: $CARGO_PARENT" >&2
            exit 1
        }
        CARGO_BIN="$CARGO_PARENT_ABS/$CARGO_BASE"
        ;;
    *)
        CARGO_FOUND=$(command -v "$CARGO_BIN" 2>/dev/null) || CARGO_FOUND=
        if [ -n "$CARGO_FOUND" ] && [ -f "$CARGO_FOUND" ]; then
            case "$CARGO_FOUND" in
                /*) CARGO_BIN="$CARGO_FOUND" ;;
                *) CARGO_BIN="$(pwd)/$CARGO_FOUND" ;;
            esac
        fi
        ;;
esac
if ! command -v "$CARGO_BIN" >/dev/null 2>&1; then
    echo "build-release.sh: cargo not found: $CARGO_BIN" >&2
    exit 1
fi
if ! command -v sha256sum >/dev/null 2>&1; then
    echo "build-release.sh: sha256sum not found" >&2
    exit 1
fi
if ! command -v flock >/dev/null 2>&1; then
    echo "build-release.sh: flock not found" >&2
    exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
    echo "build-release.sh: jq not found" >&2
    exit 1
fi
if [ -e "$DEST" ] && [ -n "$(ls -A "$DEST" 2>/dev/null)" ]; then
    echo "build-release.sh: refusing non-empty dest: $DEST" >&2
    exit 1
fi

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
# One release build per worktree at a time: concurrent runs race on
# the shared target (a second BPF rewrite between our digest and our
# copy trips the drift check, or tears a read). The lock releases on
# process exit, so a killed run cannot wedge later ones.
mkdir -p "$ROOT/target"
exec 9>"$ROOT/target/.build-release.lock"
flock 9 || { echo "build-release.sh: cannot lock $ROOT/target" >&2; exit 1; }
OBJ_SRC="$ROOT/target/kryprobe-bpf/kcrypto.bpf.o"
LIFECYCLE_SRC="$ROOT/target/kryprobe-bpf/kcrypto-lifecycle.bpf.o"
SPINE_OBJ_SRC="$ROOT/target/kryprobe-bpf/spine.bpf.o"
# BIN_SRC/HELPER_SRC resolve from the phase-2 cargo JSON stream
# (after `cd "$ROOT"`): the host build honors an explicit
# CARGO_TARGET_DIR, `--target`, and `[build] target` config, and the
# staged executables are the ones that build reports — never assumed
# layout paths (F05). The BPF phase above always uses the default
# target (unset CARGO_TARGET_DIR), so OBJ_SRC stays fixed.

echo "+ phase 1: BPF objects"
( unset CARGO_TARGET_DIR; cd "$ROOT" && "$CARGO_BIN" xtask build --bpf )

for source in "$OBJ_SRC" "$LIFECYCLE_SRC" "$SPINE_OBJ_SRC"; do
    if [ ! -f "$source" ]; then
        echo "build-release.sh: missing $source after xtask build --bpf" >&2
        exit 1
    fi
done
SPINE_SOURCE_DIGEST=$(sha256sum "$SPINE_OBJ_SRC")
SPINE_SOURCE_DIGEST=${SPINE_SOURCE_DIGEST%% *}
DIGEST=$(sha256sum "$OBJ_SRC")
DIGEST=${DIGEST%% *}
LIFECYCLE_DIGEST=$(sha256sum "$LIFECYCLE_SRC")
LIFECYCLE_DIGEST=${LIFECYCLE_DIGEST%% *}
case "$DIGEST$LIFECYCLE_DIGEST" in
    *[!0-9a-f]*|"")
        echo "build-release.sh: bad digest: $DIGEST" >&2
        exit 1
        ;;
esac
if [ "${#DIGEST}" -ne 64 ] || [ "${#LIFECYCLE_DIGEST}" -ne 64 ]; then
    echo "build-release.sh: bad digest length: $DIGEST" >&2
    exit 1
fi
echo "+ object digest: $DIGEST"
echo "+ lifecycle digest: $LIFECYCLE_DIGEST"

echo "+ phase 2: pinned release binary"
cd "$ROOT"
# Invocation-true discovery: stage the executable paths this one
# cargo invocation reports — never guessed target-layout paths, so a
# native `--target` or `[build] target` config stages the requested
# pair instead of a stale default-target pair. Cargo's human progress
# stays on stderr; the JSON stream is captured for parsing and
# replayed to stdout when the build fails.
MSGS=$(mktemp "${TMPDIR:-/tmp}/kryprobe-build-msgs.XXXXXXXXXX")
BUILD_CODE=0
# Keep the BPF-producing xtask native; only the host payloads target musl.
set --
EMBED_DIR=''
if [ "$PORTABLE" = 1 ]; then
    set -- --target x86_64-unknown-linux-musl
    EMBED_DIR="$ROOT/target/kryprobe-bpf"
fi
KRYPROBE_EMBED_BPF_DIR="$EMBED_DIR" KRYPROBE_REQUIRE_PINS=1 KRYPROBE_PIN_DIGESTS='' \
    KRYPROBE_PIN_OBJECTS="kcrypto.bpf.o=$DIGEST,kcrypto-lifecycle.bpf.o=$LIFECYCLE_DIGEST" \
    "$CARGO_BIN" build --locked --release --message-format=json "$@" \
        -p kryprobe-cli -p kryprobe-workload-helper -p kryprobe-privilege >"$MSGS" || BUILD_CODE=$?
if [ "$BUILD_CODE" -ne 0 ]; then
    echo "build-release.sh: phase-2 cargo build failed (exit $BUILD_CODE)" >&2
    cat "$MSGS"
    rm -f "$MSGS"
    exit "$BUILD_CODE"
fi
# Exactly one executable compiler-artifact per binary from this one
# invocation; missing or ambiguous refuses loudly before staging.
# Identical paths deduped (unique); only distinct paths count as ambiguous.
artifact_of() {
    jq -s -r --arg name "$1" \
        '[.[] | select(.reason == "compiler-artifact" and .target.name == $name and (.executable // "") != "") | .executable] | unique | if length == 0 then error("missing executable artifact for \($name)") elif length > 1 then error("ambiguous executable artifacts for \($name): \(join(", "))") else .[0] end' \
        "$MSGS"
}
BIN_SRC=$(artifact_of kryprobe) || {
    echo "build-release.sh: refusing to stage kryprobe: no single reported artifact" >&2
    rm -f "$MSGS"
    exit 1
}
HELPER_SRC=$(artifact_of kryprobe-workload-helper) || {
    echo "build-release.sh: refusing to stage kryprobe-workload-helper: no single reported artifact" >&2
    rm -f "$MSGS"
    exit 1
}
FIXTURE_SRC=$(artifact_of spine_fixture) || {
    echo "build-release.sh: refusing to stage spine_fixture: no single reported artifact" >&2
    rm -f "$MSGS"
    exit 1
}
rm -f "$MSGS"
echo "+ staged-from build: $BIN_SRC"
echo "+ staged-from build: $HELPER_SRC"
echo "+ staged-from build: $FIXTURE_SRC"

if [ ! -f "$BIN_SRC" ]; then
    echo "build-release.sh: missing $BIN_SRC after release build" >&2
    exit 1
fi
if [ ! -f "$HELPER_SRC" ]; then
    echo "build-release.sh: missing $HELPER_SRC after release build" >&2
    exit 1
fi
if [ ! -f "$FIXTURE_SRC" ]; then
    echo "build-release.sh: missing $FIXTURE_SRC after release build" >&2
    exit 1
fi
if [ "$PORTABLE" = 1 ]; then
    sh "$ROOT/packaging/check-static-host.sh" "$BIN_SRC" "$HELPER_SRC" "$FIXTURE_SRC"
fi
HELPER_SOURCE_DIGEST=$(sha256sum "$HELPER_SRC")
HELPER_SOURCE_DIGEST=${HELPER_SOURCE_DIGEST%% *}
FIXTURE_SOURCE_DIGEST=$(sha256sum "$FIXTURE_SRC")
FIXTURE_SOURCE_DIGEST=${FIXTURE_SOURCE_DIGEST%% *}

echo "+ staging into $DEST"
STAGE_TMP=$(mktemp -d "${DEST}.tmp.XXXXXX")
trap 'rm -rf "$STAGE_TMP"' EXIT INT TERM
mkdir -p "$STAGE_TMP/bin/kryprobe-bpf" "$STAGE_TMP/kryprobe-bpf"
cp -f "$BIN_SRC" "$STAGE_TMP/bin/kryprobe"
cp -f "$HELPER_SRC" "$STAGE_TMP/bin/kryprobe-workload-helper"
cp -f "$FIXTURE_SRC" "$STAGE_TMP/bin/spine_fixture"
cp -f "$OBJ_SRC" "$STAGE_TMP/bin/kryprobe-bpf/kcrypto.bpf.o"
cp -f "$LIFECYCLE_SRC" "$STAGE_TMP/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"
cp -f "$SPINE_OBJ_SRC" "$STAGE_TMP/kryprobe-bpf/spine.bpf.o"
chmod 0755 "$STAGE_TMP/bin/kryprobe"
chmod 0755 "$STAGE_TMP/bin/kryprobe-workload-helper"
chmod 0755 "$STAGE_TMP/bin/spine_fixture"
chmod 0644 "$STAGE_TMP/bin/kryprobe-bpf/kcrypto.bpf.o"
chmod 0644 "$STAGE_TMP/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"
chmod 0644 "$STAGE_TMP/kryprobe-bpf/spine.bpf.o"
BIN_DIGEST=$(sha256sum "$STAGE_TMP/bin/kryprobe")
BIN_DIGEST=${BIN_DIGEST%% *}
HELPER_DIGEST=$(sha256sum "$STAGE_TMP/bin/kryprobe-workload-helper")
HELPER_DIGEST=${HELPER_DIGEST%% *}
FIXTURE_DIGEST=$(sha256sum "$STAGE_TMP/bin/spine_fixture")
FIXTURE_DIGEST=${FIXTURE_DIGEST%% *}
OBJ_DIGEST=$(sha256sum "$STAGE_TMP/bin/kryprobe-bpf/kcrypto.bpf.o")
OBJ_DIGEST=${OBJ_DIGEST%% *}
STAGED_LIFECYCLE_DIGEST=$(sha256sum "$STAGE_TMP/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o")
STAGED_LIFECYCLE_DIGEST=${STAGED_LIFECYCLE_DIGEST%% *}
SPINE_DIGEST=$(sha256sum "$STAGE_TMP/kryprobe-bpf/spine.bpf.o")
SPINE_DIGEST=${SPINE_DIGEST%% *}
if [ "$OBJ_DIGEST" != "$DIGEST" ] || [ "$STAGED_LIFECYCLE_DIGEST" != "$LIFECYCLE_DIGEST" ] || [ "$HELPER_DIGEST" != "$HELPER_SOURCE_DIGEST" ] || [ "$FIXTURE_DIGEST" != "$FIXTURE_SOURCE_DIGEST" ] || [ "$SPINE_DIGEST" != "$SPINE_SOURCE_DIGEST" ]; then
    echo "build-release.sh: staged payload digest drifted" >&2
    exit 1
fi
(cd "$STAGE_TMP" && sha256sum bin/kryprobe bin/kryprobe-bpf/kcrypto.bpf.o bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o bin/kryprobe-workload-helper bin/spine_fixture kryprobe-bpf/spine.bpf.o > sha256sums.txt)
cat > "$STAGE_TMP/manifest.json" <<EOF
{"kryprobe_release_manifest":4,"binary":{"path":"bin/kryprobe","sha256":"$BIN_DIGEST"},"helper":{"path":"bin/kryprobe-workload-helper","sha256":"$HELPER_DIGEST"},"fixture":{"path":"bin/spine_fixture","sha256":"$FIXTURE_DIGEST"},"objects":[{"name":"kcrypto.bpf.o","path":"bin/kryprobe-bpf/kcrypto.bpf.o","sha256":"$OBJ_DIGEST"},{"name":"kcrypto-lifecycle.bpf.o","path":"bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o","sha256":"$LIFECYCLE_DIGEST"}],"spine_object":{"name":"spine.bpf.o","path":"kryprobe-bpf/spine.bpf.o","sha256":"$SPINE_DIGEST"},"pins_enforced":true,"profile_pins_enforced":true,"pin_digests":["$DIGEST","$LIFECYCLE_DIGEST"]}
EOF
chmod 0644 "$STAGE_TMP/manifest.json" "$STAGE_TMP/sha256sums.txt"

echo "+ verifying staged doctor --versions"
VERSIONS=$(cd / && env -u KRYPROBE_BPF_DIR -u KRYPROBE_BPF_OBJ \
    "$STAGE_TMP/bin/kryprobe" doctor --versions --json) \
    || { echo "build-release.sh: staged doctor --versions failed" >&2; exit 1; }
echo "$VERSIONS" | grep -q -F '"pins_enforced":true' \
    || { echo "build-release.sh: staged binary is not pin-enforced: $VERSIONS" >&2; exit 1; }
echo "$VERSIONS" | grep -q -F '"profile_pins_enforced":true' \
    || { echo "build-release.sh: staged binary lacks profile-bound pins: $VERSIONS" >&2; exit 1; }
echo "$VERSIONS" | grep -q -F "\"sha256\":\"$DIGEST\"" \
    || { echo "build-release.sh: staged identity digest mismatch: $VERSIONS" >&2; exit 1; }
echo "$VERSIONS" | grep -q -F "\"path\":\"$STAGE_TMP/bin/kryprobe-bpf/kcrypto.bpf.o\"" \
    || { echo "build-release.sh: staged identity path mismatch: $VERSIONS" >&2; exit 1; }
echo "$VERSIONS" | grep -q -F "\"sha256\":\"$LIFECYCLE_DIGEST\"" \
    || { echo "build-release.sh: lifecycle identity digest mismatch: $VERSIONS" >&2; exit 1; }
echo "$VERSIONS" | grep -q -F "\"path\":\"$STAGE_TMP/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o\"" \
    || { echo "build-release.sh: lifecycle identity path mismatch: $VERSIONS" >&2; exit 1; }

if [ -e "$DEST" ]; then
    rmdir "$DEST" 2>/dev/null || {
        echo "build-release.sh: dest became non-empty: $DEST" >&2
        exit 1
    }
fi
mv "$STAGE_TMP" "$DEST"
trap - EXIT INT TERM
echo "+ staged $DEST"
echo "+ manifest: $DEST/manifest.json"
cat "$DEST/manifest.json"
echo
