#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# guest.sh install|check: the two halves of run.sh inside the virtual machine.
set -eux
if [ "$1" = install ]; then
    cd /root
    rpm -i /root/seed/kryprobe-*.x86_64.rpm
    tar -xzf /root/seed/kryprobe-v*-linux-x86_64.tar.gz
    cd kryprobe-stage
    kernel=$(uname -r)
    # The script wants a second boot entry, which cloud images do not have.
    entry=$(ls /boot/loader/entries/*"$kernel".conf)
    for file in vmlinuz-$kernel initramfs-$kernel.img; do cp "/boot/$file" "/boot/other-$file"; done
    sed -e "s/vmlinuz-/other-vmlinuz-/; s/initramfs-/other-initramfs-/; s/^title .*/title other/" \
        "$entry" >"${entry%"$kernel".conf}0-other.conf"
    # From here on: docs/kcrypto-dracut-module.md.
    echo 'export KRYPROBE_PREFIX=/usr/lib/kryprobe' >/etc/dracut.conf.d/90-kryprobe-prefix.conf
    cp -r packaging/dracut/87kryprobe /usr/lib/dracut/modules.d/
    sh packaging/dracut/update-initramfs.sh add
    kryprobe boot units --prefix /usr/lib/kryprobe --out-dir /etc/systemd/system
    systemctl daemon-reload
    systemctl add-wants multi-user.target kryprobe-boot-persist.service
    cp /root/seed/guest.sh /root/guest.sh
    cat >/etc/systemd/system/boot-test.service <<'END'
[Unit]
After=multi-user.target kryprobe-boot-persist.service
[Service]
Type=oneshot
ExecStart=/bin/sh /root/guest.sh check
ExecStopPost=/bin/sh -c 'test "$SERVICE_RESULT" = success || echo "BOOT TEST failed"; poweroff'
StandardOutput=tty
StandardError=inherit
TTYPath=/dev/ttyS0
[Install]
WantedBy=multi-user.target
END
    systemctl enable boot-test.service
    systemctl reboot
    exit
fi

store=/var/lib/kryprobe/boot/$(cat /proc/sys/kernel/random/boot_id)
for i in $(seq 60); do [ -e "$store/SHA256SUMS" ] && break; sleep 1; done
cd "$store"
sha256sum -c SHA256SUMS
cat service-result.txt timing.json
grep -qx SERVICE_RESULT=success service-result.txt
grep -qx SYNTHESIZED=0 service-result.txt
journalctl -b -o short-monotonic -u kryprobe-boot.service | grep 'live canary=32/32'
# It was live before the system on the disk took over.
live=$(python3 -c 'import json; print(int(json.load(open("timing.json"))["live_since_ns"]) // 1000)')
[ "$live" -lt "$(systemctl show -P UserspaceTimestampMonotonic)" ]
kryprobe report session.json | head -n 25

# The unit of docs/monitoring.md, with all its limits.
mkdir -p /var/lib/metrics
chown nobody /var/lib/metrics
kryprobe service --interval 5s --keys --metrics-file /var/lib/metrics/kryprobe.prom \
    >/etc/systemd/system/kryprobe.service
systemd-analyze verify /etc/systemd/system/kryprobe.service
systemctl daemon-reload
systemctl start kryprobe.service
sleep 8
head -c 100000 /dev/urandom | sha256sum
sleep 8
systemctl is-active kryprobe.service
grep '^kryprobe_intervals_total [1-9]' /var/lib/metrics/kryprobe.prom
systemctl stop kryprobe.service
[ "$(systemctl show -P Result kryprobe.service)" = success ]
kryprobe report /var/log/kryprobe/crypto.jsonl | head -n 25
[ "$(getenforce)" = Enforcing ]
echo "BOOT TEST passed on $(uname -r)"
