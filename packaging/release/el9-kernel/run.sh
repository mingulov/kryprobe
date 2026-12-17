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
kernel=5.14.0-70.13.1.el9_0.x86_64
rpm_url="https://vault.almalinux.org/9.0/BaseOS/x86_64/os/Packages/kernel-core-$kernel.rpm"
busy_url="https://deb.debian.org/debian/pool/main/b/busybox/busybox-static_1.37.0-6+b9_amd64.deb"
curl --fail --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 90 "$rpm_url" -o kernel.rpm
curl --fail --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 60 "$busy_url" -o busybox.deb
# Hashes for the original signed AlmaLinux 9.0 core RPM and Debian static
# BusyBox. Verify before parsing any archive or copying any guest bytes.
printf '%s  %s\n' d54025b85466fd10f96238ce647b5f51575d7167e5cdb76c25e58378ceb2b39d kernel.rpm \
    598a3fd92bdafc34cd81196b2952ad36e910e47a4ecf162f8ce5e8e262598e53 busybox.deb | sha256sum --strict -c -
rpm2cpio kernel.rpm | cpio --extract --quiet --to-stdout "./lib/modules/$kernel/vmlinuz" > kernel
test -s kernel
dpkg-deb -x busybox.deb bb
(cd "$root" && cargo build --locked -p kryprobe-testkit --release --target x86_64-unknown-linux-musl --example el9_hash_witness --target-dir "$work/target")
python3 -B "$fixture/build.py" --witness "$work/target/x86_64-unknown-linux-musl/release/examples/el9_hash_witness" --repo "$root" --stage "$stage" --busybox bb/usr/bin/busybox --out initrd.gz
# No package install or BPF access by the CI host. Never accept modelled or
# pre-recorded output as a qualification: require the real emulator to exit
# and the independent receipt verifier to match its strict evidence contract.
if timeout --kill-after=6s 360s qemu-system-x86_64 \
    -machine q35,accel=tcg -cpu max -m 768M -smp 2 -nodefaults -display none \
    -no-reboot -nic none -monitor none -serial stdio -kernel kernel -initrd initrd.gz \
    -append 'console=ttyS0 rdinit=/init loglevel=3 panic=-1' > serial.log 2>&1; then
    if python3 -B "$fixture/qualify.py" serial.log; then exit 0; fi
fi
# Only an allowlisted guest reason and fixed stage markers leave this private
# guest console. Never publish raw sessions/replay or arbitrary console text.
python3 -B - serial.log <<'PY'
import pathlib, re, sys
p=pathlib.Path(sys.argv[1])
if p.exists():
    for line in p.open("rb"):
        if re.fullmatch(rb"KQ:(?:live|replay_exit|done)=[0-9]{1,3}\r?\n?",line):
            print(line.decode("ascii").rstrip(),file=sys.stderr)
        for reason in (b"canary_shape_final",b"canary_shape_mixed",b"bpf_btf_unreadable",
                       b"kcrypto_object_unreadable",b"Permission denied",b"Invalid argument",
                       b"Kernel panic",b"Unknown BTF",b"no route",b"not supported"):
            if reason.lower() in line.lower(): print("guest diagnostic:",reason.decode("ascii"),file=sys.stderr)
PY
echo "Early EL9 not qualified: kernel boot, native readiness, terminal accounting, filtering or replay did not verify." >&2
exit 1
