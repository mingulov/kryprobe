#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# run.sh IMAGE FILES LOG: a real boot with the boot capture, in a virtual machine.
#
# IMAGE is a cloud image of AlmaLinux 10 or another clone of RHEL 10; it is not
# changed. FILES has the RPM and the archive of one build. The machine installs
# them as docs/kcrypto-dracut-module.md says, starts again, and checks what the
# capture in the initramfs has recorded. LOG gets all it prints. The disk stays in
# target/boot-test.
set -eu
image=$(realpath "$1") files=$(realpath "$2") log=$3
here=$(realpath "$(dirname "$0")")
work=$here/../../target/boot-test
mkdir -p "$here/../../target"
mkdir "$work" "$work/seed"
cp "$files"/kryprobe-*.x86_64.rpm "$files"/kryprobe-v*-linux-x86_64.tar.gz "$here/guest.sh" "$work/seed"
echo 'instance-id: kryprobe-boot' >"$work/seed/meta-data"
cat >"$work/seed/user-data" <<'END'
#cloud-config
# A login prompt would take the serial line away from the test.
bootcmd:
  - systemctl mask serial-getty@ttyS0.service
runcmd:
  - mkdir -p /root/seed
  - mount -o ro LABEL=cidata /root/seed
  - sh -c 'sh /root/seed/guest.sh install >/dev/ttyS0 2>&1 || { echo "BOOT TEST failed"; poweroff; } >/dev/ttyS0'
END
xorriso -as mkisofs -quiet -V cidata -J -r -o "$work/seed.iso" "$work/seed"
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$work/disk.qcow2"
timeout 900 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -nic user \
    -drive "file=$work/disk.qcow2,format=qcow2,if=virtio" \
    -drive "file=$work/seed.iso,format=raw,if=virtio,readonly=on" \
    -display none -monitor none -serial "file:$log" </dev/null
grep -q "^BOOT TEST passed" "$log"
