#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Test only. Unprivileged TCG; no networking, host disks, shares, KVM or secrets in the guest.
set -eu -o pipefail
stage=$(realpath -- "${1:?pass the portable six-payload release stage}")
root=$(cd "$(dirname "$0")/../../.." && pwd)
fixture="$root/packaging/release/el9-kernel"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
busy_url="https://deb.debian.org/debian/pool/main/b/busybox/busybox-static_1.37.0-6+b9_amd64.deb"
curl --fail --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 60 "$busy_url" -o busybox.deb
printf '%s  %s\n' 598a3fd92bdafc34cd81196b2952ad36e910e47a4ecf162f8ce5e8e262598e53 busybox.deb | sha256sum --strict -c -
dpkg-deb -x busybox.deb bb
(cd "$root" && cargo build --locked -p kryprobe-testkit --release --target x86_64-unknown-linux-musl --example el9_hash_witness --target-dir "$work/target")
python3 -B "$fixture/build.py" --witness "$work/target/x86_64-unknown-linux-musl/release/examples/el9_hash_witness" --repo "$root" --stage "$stage" --busybox bb/usr/bin/busybox --out initrd.gz
# Run both exact kernels even when one refuses. Every failed guest still makes
# the stage fail; no fallback has qualified the other kernel. The initramfs,
# witness and six candidate bytesets are identical between guests.
rc=0
for stream in 9.0 9.2; do
    mkdir "$work/$stream"
    if ! (cd "$work/$stream" && bash "$fixture/one-kernel.sh" "$stream" "$work/initrd.gz"); then
        rc=1
    fi
done
exit "$rc"
