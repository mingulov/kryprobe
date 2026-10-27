#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Rootless staged-install smoke. Live capture, mint and helper lookup
# require the separate owned guest acceptance journey.
set -eu

if [ "$#" -ne 2 ] || [ "$1" != "--stage" ]; then
    echo "usage: $0 --stage DIR" >&2
    exit 2
fi
STAGE=$2
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/kryprobe-first-run.XXXXXXXX")
trap 'rm -rf -- "$WORK"' 0
trap 'exit 1' 1 2 15

sh "$ROOT/packaging/install.sh" --stage "$STAGE" \
    --destdir "$WORK/root" --prefix /usr --no-mint
BIN="$WORK/root/usr/bin"
for rel in kryprobe kryprobe-workload-helper \
    kryprobe-bpf/kcrypto.bpf.o kryprobe-bpf/kcrypto-lifecycle.bpf.o; do
    if [ ! -f "$BIN/$rel" ]; then
        echo "first-run: FAIL: staged installation lacks $rel" >&2
        exit 1
    fi
done
if ! cmp -s "$STAGE/bin/kryprobe-workload-helper" "$BIN/kryprobe-workload-helper"; then
    echo "first-run: FAIL: installed helper differs from staged helper" >&2
    exit 1
fi
"$BIN/kryprobe" doctor --versions --json > "$WORK/versions.json"
"$BIN/kryprobe" selftest synthetic --out "$WORK/synthetic.jsonl" > /dev/null
"$BIN/kryprobe" report "$WORK/synthetic.jsonl" > /dev/null
sh "$ROOT/packaging/install.sh" --uninstall --destdir "$WORK/root" --prefix /usr
for rel in kryprobe kryprobe-workload-helper \
    kryprobe-bpf/kcrypto.bpf.o kryprobe-bpf/kcrypto-lifecycle.bpf.o; do
    if [ -e "$BIN/$rel" ]; then
        echo "first-run: FAIL: uninstall left $rel" >&2
        exit 1
    fi
done
if [ -e "$WORK/root/usr/share/kryprobe/install-receipt.v1" ]; then
    echo "first-run: FAIL: uninstall left its receipt" >&2
    exit 1
fi
echo "first-run: staged install, synthetic report and uninstall PASS"
echo "first-run: NOT_RUN: capability mint, live capture, policy and unprivileged helper lookup"
exit 3
