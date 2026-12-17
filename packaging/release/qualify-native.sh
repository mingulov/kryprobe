#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Inside an empty disposable distro container, never the build host.
# /artifacts is read-only. No network, host kernel capture, or service startup.
set -eu
. /etc/os-release
case "$1:$ID:$VERSION_ID" in
    rpm:almalinux:9.0)
        rpm --version
        rpm -Uvh /artifacts/*.rpm
        rpm -V kryprobe
        ;;
    deb:debian:11)
        dpkg --version | head -1
        dpkg -i /artifacts/*.deb
        test "$(dpkg-query -W -f='${Status}' kryprobe)" = "install ok installed"
        ;;
    *) echo "unexpected floor: $1 $ID $VERSION_ID" >&2; exit 1 ;;
esac
test "$(readlink -f /usr/bin/kryprobe)" = /usr/lib/kryprobe/bin/kryprobe
(cd /usr/lib/kryprobe && sha256sum -c /stage-sha256sums.txt)
standalone=$(sha256sum /artifacts/*-linux-x86_64)
installed=$(sha256sum /usr/bin/kryprobe)
test "${standalone%% *}" = "${installed%% *}"
kryprobe --version
kryprobe doctor --versions --json >/tmp/kryprobe-doctor.json
grep -Fq '"profile_pins_enforced":true' /tmp/kryprobe-doctor.json
kryprobe selftest synthetic --out /tmp/kryprobe-test.json >/tmp/kryprobe-synthetic.log
kryprobe report /tmp/kryprobe-test.json >/tmp/kryprobe-replay.log
grep -Fq '18 records' /tmp/kryprobe-replay.log
case "$1" in
  rpm) rpm -e kryprobe ;;
  deb) dpkg -r kryprobe ;;
esac
test ! -e /usr/bin/kryprobe
