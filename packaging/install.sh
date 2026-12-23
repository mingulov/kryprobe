#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Install kryprobe: binary + both BPF profiles + spine selftest
# pair (six-payload stages) + file-cap grant + verify.
#
# Usage: packaging/install.sh [--prefix PREFIX] [--destdir DIR] [--no-mint] [--stage DIR] [--uninstall]
#   --prefix PREFIX  install root (default: /usr/local)
#   --destdir DIR    staging root prepended to all paths (packaging)
#   --no-mint        skip the root `token mint` cap grant (verify skipped too)
#   --stage DIR      install from a `build-release.sh` stage, verified
#                    first and refused before copying when inconsistent:
#                    byte-exact manifest v3 (historical four payloads)
#                    or manifest v4 (six payloads) for the measured
#                    file digests, checksum list covering exactly the
#                    payload (four or six lines), exact stage file
#                    set with no non-regular entry, staged binary
#                    enforcing the staged objects' named pins,
#                    installed files re-hashed after copy. Default
#                    sources are the worktree target dirs (dev flow,
#                    explicitly unverified — never a release). The
#                    dev flow installs one complete profile pair
#                    (release preferred, else debug) and refuses mixed
#                    or partial pairs before touching the destination.
#                    The matching workload helper is included in the
#                    manifest, checksums, and installation. A
#                    manifest v4 stage also installs `spine_fixture`
#                    beside the binary and `spine.bpf.o` at the
#                    prefix-root `kryprobe-bpf/` directory (the
#                    elevated selftest lookup); the spine pair is
#                    checksum-verified but never hash-pinned.
#                    Installing over the other receipt version
#                    refuses: uninstall first (no implicit migration).
#   --uninstall      remove only the receipt-verified payload files
#                    (four via install-receipt.v1, six via
#                    install-receipt.v2; both receipts present is
#                    ambiguous and refuses); no source stage or
#                    build tree is needed.
#
# Tools: POSIX sh, coreutils (sha256sum, cmp, find, sort, head,
# sed), grep — no jq/python. The manifest templates are owned by
# build-release.sh; format drift fails closed.
#
# Layout (the H-SEC-01 trusted path — the ONLY tier an elevated
# kryprobe loads from):
#   $PREFIX/bin/kryprobe
#   $PREFIX/bin/kryprobe-workload-helper   (metadata reader, shipped
#     without file caps: the launcher confines
#     it itself, so caps would only add ambient authority)
#   $PREFIX/bin/spine_fixture              (six-payload installs;
#     selftest fixture, shipped without file caps)
#   $PREFIX/bin/kryprobe-bpf/kcrypto.bpf.o
#   $PREFIX/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o
#   $PREFIX/kryprobe-bpf/spine.bpf.o       (six-payload installs;
#     elevated lookup resolves `exe_dir/../kryprobe-bpf/spine.bpf.o`,
#     never the production-object directory)
#
# Requires a prior `cargo xtask build` + `cargo xtask build --bpf`,
# or a `packaging/build-release.sh --dest DIR` stage for --stage.
# Re-run after every binary swap: any replacement strips the xattr.
set -eu

PREFIX=/usr/local
DESTDIR=
MINT=1
STAGE=
UNINSTALL=0

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix|--destdir|--stage)
            if [ $# -lt 2 ]; then
                echo "install.sh: $1 needs a value" >&2
                exit 2
            fi
            if [ "$1" = "--prefix" ]; then PREFIX="$2";
            elif [ "$1" = "--destdir" ]; then DESTDIR="$2";
            else STAGE="$2"; fi
            shift 2
            ;;
        --no-mint) MINT=0; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help)
            sed -n '2,59p' "$0"
            exit 0
            ;;
        *) echo "install.sh: unknown argument '$1'" >&2; exit 2 ;;
    esac
done

if ! command -v sha256sum >/dev/null 2>&1; then
    echo "install.sh: sha256sum not found" >&2
    exit 1
fi
if ! command -v cmp >/dev/null 2>&1; then
    echo "install.sh: cmp not found" >&2
    exit 1
fi

fail() { echo "install.sh: $*" >&2; exit 1; }
validate_path() {
    case "$1" in /*) ;; *) fail "path must be absolute: $1" ;; esac
    case "$1" in *//*|*/./*|*/../*|*/.|*/..)
        fail "path has an unsafe component: $1" ;;
    esac
    case "$1" in *'
'*) fail "path contains a newline" ;; esac
}
while [ "$PREFIX" != / ] && [ "${PREFIX%/}" != "$PREFIX" ]; do
    PREFIX=${PREFIX%/}
done
validate_path "$PREFIX"
if [ -n "$DESTDIR" ]; then
    case "$DESTDIR" in
        /*) ;;
        .) DESTDIR=$(pwd -P) || fail "cannot resolve --destdir" ;;
        ./*) DESTDIR="$(pwd -P)/${DESTDIR#./}" || fail "cannot resolve --destdir" ;;
        *) DESTDIR="$(pwd -P)/$DESTDIR" || fail "cannot resolve --destdir" ;;
    esac
    validate_path "$DESTDIR"
    [ "$DESTDIR" != / ] || fail "--destdir / is a live root, not a staging root"
    while [ "${DESTDIR%/}" != "$DESTDIR" ]; do DESTDIR=${DESTDIR%/}; done
fi
PREFIX_ROOT=${PREFIX%/}
BIN_DIR="$DESTDIR$PREFIX_ROOT/bin"
BIN_DST="$BIN_DIR/kryprobe"
HELPER_DST="$BIN_DIR/kryprobe-workload-helper"
OBJ_DIR="$BIN_DIR/kryprobe-bpf"
OBJ_DST="$OBJ_DIR/kcrypto.bpf.o"
LIFECYCLE_DST="$OBJ_DIR/kcrypto-lifecycle.bpf.o"
FIXTURE_DST="$BIN_DIR/spine_fixture"
SPINE_OBJ_DIR="$DESTDIR$PREFIX_ROOT/kryprobe-bpf"
SPINE_DST="$SPINE_OBJ_DIR/spine.bpf.o"
RECEIPT_DIR="$DESTDIR$PREFIX_ROOT/share/kryprobe"
RECEIPT="$RECEIPT_DIR/install-receipt.v1"
RECEIPT_V2="$RECEIPT_DIR/install-receipt.v2"

# Check each existing ancestor, including the staging root, before
# following it. A live removal also requires root-owned, non-writable
# ancestors; staging has no privilege boundary but still refuses links.
check_directory_chain() {
    chain_path=$1
    chain_rest=${chain_path#/}
    chain_current=
    chain_live=${REQUIRE_SECURE_ROOT:-0}
    while :; do
        if [ -z "$chain_current" ]; then chain_check=/; else chain_check=$chain_current; fi
        [ ! -L "$chain_check" ] || fail "symlink directory refused: $chain_check"
        if [ -e "$chain_check" ]; then
            [ -d "$chain_check" ] || fail "not a directory: $chain_check"
            if [ "$chain_live" -eq 1 ]; then
                chain_owner=$(stat -c %u "$chain_check") || fail "cannot stat $chain_check"
                chain_mode=$(stat -c %a "$chain_check") || fail "cannot stat $chain_check"
                case "$chain_mode" in ''|*[!0-7]*) fail "invalid mode: $chain_check" ;; esac
                if [ "$chain_owner" -ne 0 ] || [ $((0$chain_mode & 022)) -ne 0 ]; then
                    fail "live directory is not root-owned and non-writable: $chain_check"
                fi
            fi
        fi
        [ -n "$chain_rest" ] || break
        chain_part=${chain_rest%%/*}
        chain_current=$chain_current/$chain_part
        if [ "$chain_rest" = "$chain_part" ]; then chain_rest=;
        else chain_rest=${chain_rest#*/}; fi
    done
}

receipt_digest() {
    receipt_line=$1
    receipt_name=$2
    receipt_hash=${receipt_line%% *}
    case "$receipt_hash" in ''|*[!0-9a-f]*) fail "malformed install receipt digest" ;; esac
    [ "${#receipt_hash}" -eq 64 ] || fail "malformed install receipt digest"
    [ "$receipt_line" = "$receipt_hash  $receipt_name" ] || fail "malformed install receipt path"
    printf '%s' "$receipt_hash"
}

preflight_payload() {
    payload_path=$1
    payload_hash=$2
    if [ ! -e "$payload_path" ] && [ ! -L "$payload_path" ]; then return; fi
    [ ! -L "$payload_path" ] && [ -f "$payload_path" ] || fail "not a regular installed file: $payload_path"
    payload_links=$(stat -c %h "$payload_path") || fail "cannot stat $payload_path"
    [ "$payload_links" -eq 1 ] || fail "multiply linked installed file: $payload_path"
    if [ -z "$DESTDIR" ]; then
        payload_owner=$(stat -c %u "$payload_path") || fail "cannot stat $payload_path"
        [ "$payload_owner" -eq 0 ] || fail "live installed file is not root-owned: $payload_path"
    fi
    payload_actual=$(sha256sum "$payload_path") || fail "cannot hash $payload_path"
    [ "${payload_actual%% *}" = "$payload_hash" ] || fail "installed file differs from receipt: $payload_path"
}

# The receipt file itself must be a singly-linked regular file (and
# root-owned, with cap tools available, for a live removal). Same
# discipline for both receipt versions.
check_receipt_file() {
    [ ! -L "$1" ] && [ -f "$1" ] || fail "not a regular install receipt"
    receipt_links=$(stat -c %h "$1") || fail "cannot stat receipt"
    [ "$receipt_links" -eq 1 ] || fail "multiply linked install receipt"
    if [ -z "$DESTDIR" ]; then
        [ "$(id -u)" -eq 0 ] || fail "live uninstall requires root"
        [ "$(stat -c %u "$1")" -eq 0 ] || fail "live receipt is not root-owned"
        command -v getcap >/dev/null 2>&1 || fail "live uninstall requires getcap"
        command -v setcap >/dev/null 2>&1 || fail "live uninstall requires setcap"
    fi
}

# Remove the receipt-owned payloads named as arguments. Every
# survivor was preflighted by the caller before any removal starts,
# so a mismatch can never leave a partial uninstall. Executables
# lose any file capabilities before removal on a live root.
remove_receipt_payloads() {
    for rp_path in "$@"; do
        [ -e "$rp_path" ] || continue
        if [ -z "$DESTDIR" ] && { [ "$rp_path" = "$BIN_DST" ] || [ "$rp_path" = "$HELPER_DST" ] || [ "$rp_path" = "$FIXTURE_DST" ]; }; then
            rp_caps=$(getcap "$rp_path") || fail "cannot inspect file capabilities: $rp_path"
            if [ -n "$rp_caps" ]; then
                setcap -r "$rp_path" || fail "cannot remove file capabilities: $rp_path"
                rp_caps=$(getcap "$rp_path") || fail "cannot recheck file capabilities: $rp_path"
                [ -z "$rp_caps" ] || fail "file capabilities remain: $rp_path"
            fi
        fi
        rm -- "$rp_path" || fail "could not remove $rp_path; receipt retained"
        echo "- removed $rp_path"
    done
}

stage_require_files() {
    for srf_file in "$@"; do
        if [ ! -f "$srf_file" ]; then
            echo "install.sh: stage lacks $srf_file" >&2
            exit 1
        fi
    done
}

if [ "$UNINSTALL" -eq 1 ]; then
    [ -z "$STAGE" ] && [ "$MINT" -eq 1 ] || fail "--uninstall cannot combine with --stage or --no-mint"
    if [ -z "$DESTDIR" ]; then REQUIRE_SECURE_ROOT=1; fi
    check_directory_chain "$RECEIPT_DIR"
    HAVE_V1=0
    HAVE_V2=0
    if [ -e "$RECEIPT" ] || [ -L "$RECEIPT" ]; then HAVE_V1=1; fi
    if [ -e "$RECEIPT_V2" ] || [ -L "$RECEIPT_V2" ]; then HAVE_V2=1; fi
    # Both receipts present is ambiguous ownership: no migration
    # retires v1 implicitly, so cleanup refuses and removes nothing.
    if [ "$HAVE_V1" -eq 1 ] && [ "$HAVE_V2" -eq 1 ]; then
        fail "both install-receipt.v1 and install-receipt.v2 are present; ambiguous cleanup refused"
    fi
    for path in "$BIN_DIR" "$OBJ_DIR"; do check_directory_chain "$path"; done
    if [ "$HAVE_V2" -eq 1 ]; then check_directory_chain "$SPINE_OBJ_DIR"; fi
    if [ "$HAVE_V1" -eq 0 ] && [ "$HAVE_V2" -eq 0 ]; then
        for path in "$BIN_DST" "$OBJ_DST" "$LIFECYCLE_DST" "$HELPER_DST" "$FIXTURE_DST" "$SPINE_DST"; do
            if [ -e "$path" ] || [ -L "$path" ]; then fail "payload exists without install receipt: $path"; fi
        done
        echo "install.sh: no installation receipt or payload; already absent"
        exit 0
    fi
    if [ "$HAVE_V2" -eq 1 ]; then
        check_receipt_file "$RECEIPT_V2"
        exec 3< "$RECEIPT_V2"
        IFS= read -r receipt_version <&3 || fail "truncated install receipt"
        IFS= read -r receipt_prefix <&3 || fail "truncated install receipt"
        IFS= read -r receipt_bin <&3 || fail "truncated install receipt"
        IFS= read -r receipt_obj <&3 || fail "truncated install receipt"
        IFS= read -r receipt_lifecycle <&3 || fail "truncated install receipt"
        IFS= read -r receipt_helper <&3 || fail "truncated install receipt"
        IFS= read -r receipt_fixture <&3 || fail "truncated install receipt"
        IFS= read -r receipt_spine <&3 || fail "truncated install receipt"
        exec 3<&-
        [ "$receipt_version" = kryprobe-install-receipt-v2 ] \
            && [ "$receipt_prefix" = "prefix=$PREFIX" ] || fail "install receipt prefix/version mismatch"
        expected_bin=$(receipt_digest "$receipt_bin" bin/kryprobe)
        expected_obj=$(receipt_digest "$receipt_obj" bin/kryprobe-bpf/kcrypto.bpf.o)
        expected_lifecycle=$(receipt_digest "$receipt_lifecycle" bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o)
        expected_helper=$(receipt_digest "$receipt_helper" bin/kryprobe-workload-helper)
        expected_fixture=$(receipt_digest "$receipt_fixture" bin/spine_fixture)
        expected_spine=$(receipt_digest "$receipt_spine" kryprobe-bpf/spine.bpf.o)
        printf 'kryprobe-install-receipt-v2\nprefix=%s\n%s  bin/kryprobe\n%s  bin/kryprobe-bpf/kcrypto.bpf.o\n%s  bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o\n%s  bin/kryprobe-workload-helper\n%s  bin/spine_fixture\n%s  kryprobe-bpf/spine.bpf.o\n' \
            "$PREFIX" "$expected_bin" "$expected_obj" "$expected_lifecycle" "$expected_helper" "$expected_fixture" "$expected_spine" \
            | cmp -s - "$RECEIPT_V2" || fail "install receipt has extra or malformed bytes"
        # Preflight all survivors before removing any: mismatched or
        # linked files make removal ambiguous. Missing files allow
        # retry after a prior interrupted uninstall.
        preflight_payload "$BIN_DST" "$expected_bin"
        preflight_payload "$OBJ_DST" "$expected_obj"
        preflight_payload "$LIFECYCLE_DST" "$expected_lifecycle"
        preflight_payload "$HELPER_DST" "$expected_helper"
        preflight_payload "$FIXTURE_DST" "$expected_fixture"
        preflight_payload "$SPINE_DST" "$expected_spine"
        remove_receipt_payloads "$BIN_DST" "$OBJ_DST" "$LIFECYCLE_DST" "$HELPER_DST" "$FIXTURE_DST" "$SPINE_DST"
        rm -- "$RECEIPT_V2" || fail "could not remove receipt"
        rmdir "$OBJ_DIR" "$SPINE_OBJ_DIR" "$RECEIPT_DIR" 2>/dev/null || :
        echo "+ uninstall verified"
        exit 0
    fi
    check_receipt_file "$RECEIPT"
    exec 3< "$RECEIPT"
    IFS= read -r receipt_version <&3 || fail "truncated install receipt"
    IFS= read -r receipt_prefix <&3 || fail "truncated install receipt"
    IFS= read -r receipt_bin <&3 || fail "truncated install receipt"
    IFS= read -r receipt_obj <&3 || fail "truncated install receipt"
    IFS= read -r receipt_lifecycle <&3 || fail "truncated install receipt"
    IFS= read -r receipt_helper <&3 || fail "truncated install receipt"
    exec 3<&-
    [ "$receipt_version" = kryprobe-install-receipt-v1 ] \
        && [ "$receipt_prefix" = "prefix=$PREFIX" ] || fail "install receipt prefix/version mismatch"
    expected_bin=$(receipt_digest "$receipt_bin" bin/kryprobe)
    expected_obj=$(receipt_digest "$receipt_obj" bin/kryprobe-bpf/kcrypto.bpf.o)
    expected_lifecycle=$(receipt_digest "$receipt_lifecycle" bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o)
    expected_helper=$(receipt_digest "$receipt_helper" bin/kryprobe-workload-helper)
    printf 'kryprobe-install-receipt-v1\nprefix=%s\n%s  bin/kryprobe\n%s  bin/kryprobe-bpf/kcrypto.bpf.o\n%s  bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o\n%s  bin/kryprobe-workload-helper\n' \
        "$PREFIX" "$expected_bin" "$expected_obj" "$expected_lifecycle" "$expected_helper" \
        | cmp -s - "$RECEIPT" || fail "install receipt has extra or malformed bytes"
    # Preflight all survivors before removing any: mismatched or linked
    # files make removal ambiguous. Missing files allow retry after a
    # prior interrupted uninstall, while the receipt still exists.
    preflight_payload "$BIN_DST" "$expected_bin"
    preflight_payload "$OBJ_DST" "$expected_obj"
    preflight_payload "$LIFECYCLE_DST" "$expected_lifecycle"
    preflight_payload "$HELPER_DST" "$expected_helper"
    remove_receipt_payloads "$BIN_DST" "$OBJ_DST" "$LIFECYCLE_DST" "$HELPER_DST"
    rm -- "$RECEIPT" || fail "could not remove receipt"
    rmdir "$OBJ_DIR" "$RECEIPT_DIR" 2>/dev/null || :
    echo "+ uninstall verified"
    exit 0
fi

STAGE_KIND=
FIXTURE_SRC=
SPINE_SRC=
FIXTURE_DIGEST=
SPINE_DIGEST=
if [ -n "$STAGE" ]; then
    # Physical path: the staged binary reports its own location that way.
    STAGE_ABS=$(CDPATH='' cd "$STAGE" && pwd -P) || {
        echo "install.sh: stage is not a directory: $STAGE" >&2
        exit 1
    }
    STAGE="$STAGE_ABS"
    BIN_SRC="$STAGE/bin/kryprobe"
    HELPER_SRC="$STAGE/bin/kryprobe-workload-helper"
    OBJ_SRC="$STAGE/bin/kryprobe-bpf/kcrypto.bpf.o"
    LIFECYCLE_SRC="$STAGE/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"
    MANIFEST="$STAGE/manifest.json"
    SUMS="$STAGE/sha256sums.txt"
    stage_require_files "$MANIFEST" "$SUMS"
    # No non-regular entry anywhere in the stage tree: a symlinked
    # or special payload refuses even when the bytes behind it hash
    # correctly, before any digest is taken.
    STAGE_SPECIAL=$(find "$STAGE" ! -type d ! -type f -print)
    if [ -n "$STAGE_SPECIAL" ]; then
        echo "install.sh: stage contains a non-regular entry: $STAGE_SPECIAL" >&2
        exit 1
    fi
    # Dispatch on the manifest version tag: v3 is the historical
    # four-payload stage, v4 the six-payload stage. Anything else
    # fails closed — there is no fallback from one kind to the other.
    case "$(head -c 31 "$MANIFEST")" in
        '{"kryprobe_release_manifest":3,') STAGE_KIND=v3 ;;
        '{"kryprobe_release_manifest":4,') STAGE_KIND=v4 ;;
        *)
            echo "install.sh: stage manifest is not a known manifest version" >&2
            exit 1
            ;;
    esac
    if [ "$STAGE_KIND" = v4 ]; then
        FIXTURE_SRC="$STAGE/bin/spine_fixture"
        SPINE_SRC="$STAGE/kryprobe-bpf/spine.bpf.o"
        stage_require_files "$BIN_SRC" "$OBJ_SRC" "$LIFECYCLE_SRC" "$HELPER_SRC" "$FIXTURE_SRC" "$SPINE_SRC"
        STAGE_EXPECTED=$(printf '%s\n' bin/kryprobe bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o bin/kryprobe-bpf/kcrypto.bpf.o bin/kryprobe-workload-helper bin/spine_fixture kryprobe-bpf/spine.bpf.o manifest.json sha256sums.txt | LC_ALL=C sort)
    else
        stage_require_files "$BIN_SRC" "$OBJ_SRC" "$LIFECYCLE_SRC" "$HELPER_SRC"
        STAGE_EXPECTED=$(printf '%s\n' bin/kryprobe bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o bin/kryprobe-bpf/kcrypto.bpf.o bin/kryprobe-workload-helper manifest.json sha256sums.txt | LC_ALL=C sort)
    fi
    # The stage file set is exact: a seventh payload (or any other
    # unlisted file) refuses, so nothing rides along unmeasured.
    STAGE_FOUND=$(CDPATH='' cd "$STAGE" && find . -type f -print | sed 's|^\./||' | LC_ALL=C sort)
    if [ "$STAGE_FOUND" != "$STAGE_EXPECTED" ]; then
        echo "install.sh: stage file set is not exactly the manifest $STAGE_KIND payload set" >&2
        exit 1
    fi
    # Hash the actual files being copied — the checksum list and the
    # manifest are claims about these bytes, never the source of
    # truth (F04). All validation below runs before anything is
    # copied, so a refused stage leaves the destination untouched.
    BIN_DIGEST=$(sha256sum "$BIN_SRC")
    BIN_DIGEST=${BIN_DIGEST%% *}
    HELPER_DIGEST=$(sha256sum "$HELPER_SRC")
    HELPER_DIGEST=${HELPER_DIGEST%% *}
    OBJ_DIGEST=$(sha256sum "$OBJ_SRC")
    OBJ_DIGEST=${OBJ_DIGEST%% *}
    LIFECYCLE_DIGEST=$(sha256sum "$LIFECYCLE_SRC")
    LIFECYCLE_DIGEST=${LIFECYCLE_DIGEST%% *}
    if [ "$STAGE_KIND" = v4 ]; then
        FIXTURE_DIGEST=$(sha256sum "$FIXTURE_SRC")
        FIXTURE_DIGEST=${FIXTURE_DIGEST%% *}
        SPINE_DIGEST=$(sha256sum "$SPINE_SRC")
        SPINE_DIGEST=${SPINE_DIGEST%% *}
    fi
    # The versioned manifest must be byte-exact (v3 or v4, per the
    # dispatched kind) for these measured digests: no JSON parser,
    # no fragment grep — any format drift fails closed. Templates
    # owned by build-release.sh; keep the two in lockstep. Compared
    # with cmp (byte-exact, NUL-safe): shell string comparison would
    # normalize trailing newlines and strip NULs. The v4 template
    # records the spine pair's digests for stage integrity but keeps
    # `pin_digests` at the two production objects: the spine pair is
    # never hash-pinned, and the pin checks below are unchanged.
    if [ "$STAGE_KIND" = v4 ]; then
        MANIFEST_EXPECTED=$(printf '{"kryprobe_release_manifest":4,"binary":{"path":"bin/kryprobe","sha256":"%s"},"helper":{"path":"bin/kryprobe-workload-helper","sha256":"%s"},"fixture":{"path":"bin/spine_fixture","sha256":"%s"},"objects":[{"name":"kcrypto.bpf.o","path":"bin/kryprobe-bpf/kcrypto.bpf.o","sha256":"%s"},{"name":"kcrypto-lifecycle.bpf.o","path":"bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o","sha256":"%s"}],"spine_object":{"name":"spine.bpf.o","path":"kryprobe-bpf/spine.bpf.o","sha256":"%s"},"pins_enforced":true,"profile_pins_enforced":true,"pin_digests":["%s","%s"]}' "$BIN_DIGEST" "$HELPER_DIGEST" "$FIXTURE_DIGEST" "$OBJ_DIGEST" "$LIFECYCLE_DIGEST" "$SPINE_DIGEST" "$OBJ_DIGEST" "$LIFECYCLE_DIGEST")
        printf '%s\n' "$MANIFEST_EXPECTED" | cmp -s - "$MANIFEST" || {
            echo "install.sh: stage manifest is not manifest v4 for these files" >&2
            exit 1
        }
        # The checksum list must cover exactly the six payloads.
        printf '%s  bin/kryprobe\n%s  bin/kryprobe-bpf/kcrypto.bpf.o\n%s  bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o\n%s  bin/kryprobe-workload-helper\n%s  bin/spine_fixture\n%s  kryprobe-bpf/spine.bpf.o\n' \
            "$BIN_DIGEST" "$OBJ_DIGEST" "$LIFECYCLE_DIGEST" "$HELPER_DIGEST" "$FIXTURE_DIGEST" "$SPINE_DIGEST" | cmp -s - "$SUMS" || {
            echo "install.sh: stage checksums do not match the payload files" >&2
            exit 1
        }
    else
        MANIFEST_EXPECTED=$(printf '{"kryprobe_release_manifest":3,"binary":{"path":"bin/kryprobe","sha256":"%s"},"helper":{"path":"bin/kryprobe-workload-helper","sha256":"%s"},"objects":[{"name":"kcrypto.bpf.o","path":"bin/kryprobe-bpf/kcrypto.bpf.o","sha256":"%s"},{"name":"kcrypto-lifecycle.bpf.o","path":"bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o","sha256":"%s"}],"pins_enforced":true,"profile_pins_enforced":true,"pin_digests":["%s","%s"]}' "$BIN_DIGEST" "$HELPER_DIGEST" "$OBJ_DIGEST" "$LIFECYCLE_DIGEST" "$OBJ_DIGEST" "$LIFECYCLE_DIGEST")
        printf '%s\n' "$MANIFEST_EXPECTED" | cmp -s - "$MANIFEST" || {
            echo "install.sh: stage manifest is not manifest v3 for these files" >&2
            exit 1
        }
        # The checksum list must cover exactly the shipped payload.
        printf '%s  bin/kryprobe\n%s  bin/kryprobe-bpf/kcrypto.bpf.o\n%s  bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o\n%s  bin/kryprobe-workload-helper\n' \
            "$BIN_DIGEST" "$OBJ_DIGEST" "$LIFECYCLE_DIGEST" "$HELPER_DIGEST" | cmp -s - "$SUMS" || {
            echo "install.sh: stage checksums do not match the payload files" >&2
            exit 1
        }
    fi
    # The staged binary itself must enforce the staged object's pin:
    # same predicate build-release.sh verifies after staging.
    STAGE_VERSIONS=$(cd / && env -u KRYPROBE_BPF_DIR -u KRYPROBE_BPF_OBJ \
        "$BIN_SRC" doctor --versions --json) || {
        echo "install.sh: staged binary doctor failed" >&2
        exit 1
    }
    echo "$STAGE_VERSIONS" | grep -q -F '"pins_enforced":true' || {
        echo "install.sh: staged binary is not pin-enforced: $STAGE_VERSIONS" >&2
        exit 1
    }
    echo "$STAGE_VERSIONS" | grep -q -F '"profile_pins_enforced":true' || {
        echo "install.sh: staged binary lacks profile-bound pins: $STAGE_VERSIONS" >&2
        exit 1
    }
    echo "$STAGE_VERSIONS" | grep -q -F "\"sha256\":\"$OBJ_DIGEST\"" || {
        echo "install.sh: staged binary does not trust the staged object: $STAGE_VERSIONS" >&2
        exit 1
    }
    echo "$STAGE_VERSIONS" | grep -q -F "\"path\":\"$OBJ_SRC\"" || {
        echo "install.sh: staged identity path mismatch: $STAGE_VERSIONS" >&2
        exit 1
    }
    echo "$STAGE_VERSIONS" | grep -q -F "\"sha256\":\"$LIFECYCLE_DIGEST\"" || {
        echo "install.sh: staged binary does not trust the staged lifecycle object: $STAGE_VERSIONS" >&2
        exit 1
    }
    echo "$STAGE_VERSIONS" | grep -q -F "\"path\":\"$LIFECYCLE_SRC\"" || {
        echo "install.sh: staged lifecycle identity path mismatch: $STAGE_VERSIONS" >&2
        exit 1
    }
else
    ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
    echo "install.sh: dev sources, no manifest verification" >&2
    # Dev bins come from the caller's Cargo target dir (cargo
    # semantics: a relative CARGO_TARGET_DIR resolves against the
    # CWD). BPF objects stay at the xtask lane path — xtask ignores
    # CARGO_TARGET_DIR, so worktree-local isolation never moves them.
    TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
    OBJ_SRC="$ROOT/target/kryprobe-bpf/kcrypto.bpf.o"
    LIFECYCLE_SRC="$ROOT/target/kryprobe-bpf/kcrypto-lifecycle.bpf.o"
    # Pair-coherent profile selection: one complete release pair,
    # else one complete debug pair, else refuse before touching the
    # destination. Never a mixed pair — independent per-binary
    # promotion installs an untested combination.
    RELEASE_BIN="$TARGET_DIR/release/kryprobe"
    RELEASE_HELPER="$TARGET_DIR/release/kryprobe-workload-helper"
    DEBUG_BIN="$TARGET_DIR/debug/kryprobe"
    DEBUG_HELPER="$TARGET_DIR/debug/kryprobe-workload-helper"
    if [ -f "$RELEASE_BIN" ] && [ -f "$RELEASE_HELPER" ]; then
        BIN_SRC="$RELEASE_BIN"
        HELPER_SRC="$RELEASE_HELPER"
    elif [ -f "$DEBUG_BIN" ] && [ -f "$DEBUG_HELPER" ]; then
        BIN_SRC="$DEBUG_BIN"
        HELPER_SRC="$DEBUG_HELPER"
    else
        MISSING_PAIR_PART=
        for candidate in "$RELEASE_BIN" "$RELEASE_HELPER" "$DEBUG_BIN" "$DEBUG_HELPER"; do
            if [ ! -f "$candidate" ]; then
                MISSING_PAIR_PART="$MISSING_PAIR_PART '$candidate'"
            fi
        done
        echo "install.sh: no complete release or debug pair; missing:$MISSING_PAIR_PART" >&2
        exit 1
    fi
fi

if [ ! -f "$BIN_SRC" ]; then
    echo "install.sh: missing $BIN_SRC (run \`cargo xtask build\` first)" >&2
    exit 1
fi
for source in "$OBJ_SRC" "$LIFECYCLE_SRC"; do
    if [ ! -f "$source" ]; then
        echo "install.sh: missing $source (run \`cargo xtask build --bpf\` first)" >&2
        exit 1
    fi
done
# Both flows require the helper sibling.
if [ ! -f "$HELPER_SRC" ]; then
    echo "install.sh: missing $HELPER_SRC (run \`cargo xtask build\` first)" >&2
    exit 1
fi

if [ -z "$STAGE" ]; then
    BIN_DIGEST=$(sha256sum "$BIN_SRC"); BIN_DIGEST=${BIN_DIGEST%% *}
    HELPER_DIGEST=$(sha256sum "$HELPER_SRC"); HELPER_DIGEST=${HELPER_DIGEST%% *}
    OBJ_DIGEST=$(sha256sum "$OBJ_SRC"); OBJ_DIGEST=${OBJ_DIGEST%% *}
    LIFECYCLE_DIGEST=$(sha256sum "$LIFECYCLE_SRC"); LIFECYCLE_DIGEST=${LIFECYCLE_DIGEST%% *}
fi

for path in "$BIN_DIR" "$OBJ_DIR" "$RECEIPT_DIR"; do check_directory_chain "$path"; done
if [ "$STAGE_KIND" = v4 ]; then check_directory_chain "$SPINE_OBJ_DIR"; fi
# Installing over the other receipt version would leave two
# receipts claiming overlapping payloads; there is no implicit
# migration, so refuse before copying and require an uninstall.
if [ "$STAGE_KIND" = v4 ]; then OTHER_RECEIPT="$RECEIPT"; else OTHER_RECEIPT="$RECEIPT_V2"; fi
if [ -e "$OTHER_RECEIPT" ] || [ -L "$OTHER_RECEIPT" ]; then
    fail "another receipt version is installed ($OTHER_RECEIPT); uninstall it before installing"
fi
umask 022
mkdir -p "$BIN_DIR" "$OBJ_DIR" "$RECEIPT_DIR"
if [ "$STAGE_KIND" = v4 ]; then mkdir -p "$SPINE_OBJ_DIR"; fi
for path in "$BIN_DIR" "$OBJ_DIR" "$RECEIPT_DIR"; do check_directory_chain "$path"; done
if [ "$STAGE_KIND" = v4 ]; then check_directory_chain "$SPINE_OBJ_DIR"; fi
# Replace destination inodes so an old hardlink or file capability is
# not carried over into the new installation.
cp --remove-destination "$BIN_SRC" "$BIN_DST"
cp --remove-destination "$OBJ_SRC" "$OBJ_DST"
cp --remove-destination "$LIFECYCLE_SRC" "$LIFECYCLE_DST"
chmod 0755 "$BIN_DST"
chmod 0644 "$OBJ_DST" "$LIFECYCLE_DST"
# The helper ships WITHOUT file caps and is never `token mint`ed:
# the launcher drops every capability in the child itself, so caps
# here would only add ambient authority the helper must not have.
cp --remove-destination "$HELPER_SRC" "$HELPER_DST"
chmod 0755 "$HELPER_DST"
echo "+ installed $BIN_DST"
echo "+ installed $OBJ_DST"
echo "+ installed $LIFECYCLE_DST"
echo "+ installed $HELPER_DST (no caps)"
if [ "$STAGE_KIND" = v4 ]; then
    # The spine pair also ships without file caps: the fixture is a
    # plain selftest workload, and the object is loaded by the
    # (minted) kryprobe binary, never executed directly.
    cp --remove-destination "$FIXTURE_SRC" "$FIXTURE_DST"
    cp --remove-destination "$SPINE_SRC" "$SPINE_DST"
    chmod 0755 "$FIXTURE_DST"
    chmod 0644 "$SPINE_DST"
    echo "+ installed $FIXTURE_DST (no caps)"
    echo "+ installed $SPINE_DST"
fi
# Confirm copied bytes before recording ownership. On mismatch the
# destination may be partial; the old receipt, if any, is retained.
INST_BIN_DIGEST=$(sha256sum "$BIN_DST"); INST_BIN_DIGEST=${INST_BIN_DIGEST%% *}
INST_HELPER_DIGEST=$(sha256sum "$HELPER_DST"); INST_HELPER_DIGEST=${INST_HELPER_DIGEST%% *}
INST_OBJ_DIGEST=$(sha256sum "$OBJ_DST"); INST_OBJ_DIGEST=${INST_OBJ_DIGEST%% *}
INST_LIFECYCLE_DIGEST=$(sha256sum "$LIFECYCLE_DST"); INST_LIFECYCLE_DIGEST=${INST_LIFECYCLE_DIGEST%% *}
if [ "$INST_BIN_DIGEST" != "$BIN_DIGEST" ] || [ "$INST_OBJ_DIGEST" != "$OBJ_DIGEST" ] || [ "$INST_LIFECYCLE_DIGEST" != "$LIFECYCLE_DIGEST" ] || [ "$INST_HELPER_DIGEST" != "$HELPER_DIGEST" ]; then
    fail "installed files do not match measured sources"
fi
echo "+ verified $BIN_DST"
echo "+ verified $OBJ_DST"
echo "+ verified $LIFECYCLE_DST"
echo "+ verified $HELPER_DST"
if [ "$STAGE_KIND" = v4 ]; then
    INST_FIXTURE_DIGEST=$(sha256sum "$FIXTURE_DST"); INST_FIXTURE_DIGEST=${INST_FIXTURE_DIGEST%% *}
    INST_SPINE_DIGEST=$(sha256sum "$SPINE_DST"); INST_SPINE_DIGEST=${INST_SPINE_DIGEST%% *}
    if [ "$INST_FIXTURE_DIGEST" != "$FIXTURE_DIGEST" ] || [ "$INST_SPINE_DIGEST" != "$SPINE_DIGEST" ]; then
        fail "installed files do not match measured sources"
    fi
    echo "+ verified $FIXTURE_DST"
    echo "+ verified $SPINE_DST"
fi

# A fixed-path, versioned receipt makes a later uninstall independent
# of the source stage. Rename a private temporary file in the same
# directory only after every payload has been rehashed. Six-payload
# installations record all six destinations in receipt v2; every
# other flow keeps the frozen v1 format.
if [ "$STAGE_KIND" = v4 ]; then
    RECEIPT_TMP=$(mktemp "$RECEIPT_DIR/.install-receipt.v2.XXXXXXXXXX")
    trap 'rm -f -- "$RECEIPT_TMP"' 0
    printf 'kryprobe-install-receipt-v2\nprefix=%s\n%s  bin/kryprobe\n%s  bin/kryprobe-bpf/kcrypto.bpf.o\n%s  bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o\n%s  bin/kryprobe-workload-helper\n%s  bin/spine_fixture\n%s  kryprobe-bpf/spine.bpf.o\n' \
        "$PREFIX" "$INST_BIN_DIGEST" "$INST_OBJ_DIGEST" "$INST_LIFECYCLE_DIGEST" "$INST_HELPER_DIGEST" "$INST_FIXTURE_DIGEST" "$INST_SPINE_DIGEST" > "$RECEIPT_TMP"
    chmod 0644 "$RECEIPT_TMP"
    mv -T -- "$RECEIPT_TMP" "$RECEIPT_V2"
    trap - 0
    echo "+ recorded $RECEIPT_V2"
else
    RECEIPT_TMP=$(mktemp "$RECEIPT_DIR/.install-receipt.v1.XXXXXXXXXX")
    trap 'rm -f -- "$RECEIPT_TMP"' 0
    printf 'kryprobe-install-receipt-v1\nprefix=%s\n%s  bin/kryprobe\n%s  bin/kryprobe-bpf/kcrypto.bpf.o\n%s  bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o\n%s  bin/kryprobe-workload-helper\n' \
        "$PREFIX" "$INST_BIN_DIGEST" "$INST_OBJ_DIGEST" "$INST_LIFECYCLE_DIGEST" "$INST_HELPER_DIGEST" > "$RECEIPT_TMP"
    chmod 0644 "$RECEIPT_TMP"
    mv -T -- "$RECEIPT_TMP" "$RECEIPT"
    trap - 0
    echo "+ recorded $RECEIPT"
fi

if [ -n "$DESTDIR" ]; then
    echo "install.sh: DESTDIR staging, skipping live cap grant + verify" >&2
    exit 0
fi
if [ "$MINT" -eq 0 ]; then
    echo "install.sh: INCOMPLETE: BPF load unavailable (--no-mint; cap grant + verify skipped)" >&2
    exit 3
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "install.sh: INCOMPLETE: BPF load unavailable (not root)" >&2
    echo "  Run the live install as root, or use --destdir to build a package." >&2
    exit 3
fi

"$BIN_DST" token mint --bin "$BIN_DST" \
    || { echo "install.sh: token mint failed" >&2; exit 1; }
echo "+ file caps granted; verifying"
"$BIN_DST" token status --bin "$BIN_DST"
# Preserve doctor's process status, then require exactly one passing row per mandatory
# aggregate predicate. Unselected probes (including lifecycle support) are
# informational here. Keep stdout byte-exact until validation: a shell
# variable could strip NULs and turn malformed output into a passing row.
DOCTOR_OUTPUT=$(mktemp "${TMPDIR:-/tmp}/kryprobe-doctor.XXXXXXXXXX")
trap 'rm -f -- "$DOCTOR_OUTPUT"' 0
trap 'exit 1' 1 2 15
DOCTOR_STATUS=0
"$BIN_DST" doctor > "$DOCTOR_OUTPUT" || DOCTOR_STATUS=$?
cat "$DOCTOR_OUTPUT"
if [ "$DOCTOR_STATUS" -ne 0 ]; then
    echo "install.sh: doctor verify failed (exit $DOCTOR_STATUS)" >&2
    exit "$DOCTOR_STATUS"
fi
# Both commands only read the file; neither pipeline side writes to it.
# shellcheck disable=SC2094
if ! tr -d '\000' < "$DOCTOR_OUTPUT" | cmp -s - "$DOCTOR_OUTPUT"; then
    echo "install.sh: doctor verify failed (NUL in output)" >&2
    exit 1
fi
for PROBE in kcrypto_object kcrypto_attach cap_state; do
    # Count selected names even with malformed spacing/delimiters, so a
    # malformed duplicate cannot hide alongside a well-formed passing row.
    if ! ROW_COUNT=$(LC_ALL=C grep -Ec "^[[:space:]]*probe[[:space:]]+$PROBE([^[:alnum:]_]|$)" "$DOCTOR_OUTPUT") \
        || [ "$ROW_COUNT" -ne 1 ] \
        || ! LC_ALL=C grep -Eq "^probe $PROBE: pass: [^[:space:][:cntrl:]][^[:cntrl:]]*$" "$DOCTOR_OUTPUT"; then
        echo "install.sh: doctor verify failed (expected one passing $PROBE row)" >&2
        exit 1
    fi
done
echo "+ install verified"
