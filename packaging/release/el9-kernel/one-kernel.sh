#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# One isolated child process per immutable kernel; failures stay independent.
set -eu -o pipefail
stream=${1:?expected a registered AlmaLinux stream}
initrd=${2:?expected common initramfs}
fixture=$(cd "$(dirname "$0")" && pwd)
pin=$(python3 -B "$fixture/qualify.py" --stream "$stream" --print-pin)
read -r kernel digest <<< "$pin"
echo "Native qualification: AlmaLinux $stream $kernel"
rpm_url="https://vault.almalinux.org/$stream/BaseOS/x86_64/os/Packages/kernel-core-$kernel.rpm"
curl --fail --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 90 "$rpm_url" -o kernel.rpm
printf '%s  %s\n' "$digest" kernel.rpm | sha256sum --strict -c -
rpm2cpio kernel.rpm | cpio --extract --quiet --to-stdout "./lib/modules/$kernel/vmlinuz" > kernel
test -s kernel
# No package install or BPF access by the CI host. Never accept modelled or
# pre-recorded output as a qualification: require the real emulator to exit
# and the independent receipt verifier to match its strict evidence contract.
if timeout --kill-after=6s 360s qemu-system-x86_64 \
    -machine q35,accel=tcg -cpu max -m 768M -smp 2 -nodefaults -display none \
    -no-reboot -nic none -monitor none -serial stdio -kernel kernel -initrd "$initrd" \
    -append 'console=ttyS0 rdinit=/init loglevel=3 panic=-1' > serial.log 2>&1; then
    if python3 -B "$fixture/qualify.py" --stream "$stream" --console serial.log; then exit 0; fi
fi
# Only an allowlisted guest reason and fixed stage markers leave this private
# guest console. Never publish raw sessions/replay or arbitrary console text.
python3 -B "$fixture/diagnostics.py" serial.log
echo "AlmaLinux $stream / $kernel not qualified: kernel boot, native readiness, terminal accounting, filtering or replay did not verify." >&2
exit 1
