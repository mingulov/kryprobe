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
# Qualification is offline: the installed README must lead to the guides,
# not to repository-only paths absent from the package.
for page in README.md SECURITY.md docs/commands.md docs/kcrypto-support.md \
    docs/kcrypto-quickstart-v0.6.0.md docs/releases/v0.6.0.md \
    docs/decisions/ADR-0016.md schemas/library-entry-counts-v1.schema.json; do
    test -s "/usr/share/doc/kryprobe/$page"
done
kryprobe --version
# Offline command contract only, not a live-kernel qualification.
kryprobe library-counts --help | grep -Fq -- '--system'
kryprobe doctor --versions --json >/tmp/kryprobe-doctor.json
grep -Fq '"profile_pins_enforced":true' /tmp/kryprobe-doctor.json
kryprobe selftest synthetic --out /tmp/kryprobe-test.json >/tmp/kryprobe-synthetic.log
kryprobe report /tmp/kryprobe-test.json >/tmp/kryprobe-replay.log
grep -Fq '18 records' /tmp/kryprobe-replay.log
# Preview only. The invoked package must not accidentally wire boot to an
# older /usr/local install. All three KryProbe commands must agree.
check_units() {
    dir=$1 prefix=$2
    grep -Fxq "ExecStart=$prefix/bin/kryprobe boot capture --duration 30" "$dir/kryprobe-boot.service"
    grep -Fxq "ExecStopPost=$prefix/bin/kryprobe boot finalize" "$dir/kryprobe-boot.service"
    grep -Fxq "ExecStart=$prefix/bin/kryprobe boot persist" "$dir/kryprobe-boot-persist.service"
}
mkdir /tmp/kp-package-units /tmp/kp-custom-units
/usr/bin/kryprobe boot units --out-dir /tmp/kp-package-units
check_units /tmp/kp-package-units /usr/lib/kryprobe
# A detached executable alongside a registered package is ambiguous. No
# default units may be written; an explicit, operator-selected path wins.
cp /usr/bin/kryprobe /tmp/kp-detached
status=0
/tmp/kp-detached boot units --out-dir /tmp/kp-custom-units 2>/tmp/kp-unit-error || status=$?
test "$status" -eq 2
grep -Fq 'specify --prefix' /tmp/kp-unit-error
test -z "$(ls -A /tmp/kp-custom-units)"
/tmp/kp-detached boot units --prefix /usr/local --out-dir /tmp/kp-custom-units
check_units /tmp/kp-custom-units /usr/local
case "$1" in
  rpm) rpm -e kryprobe ;;
  deb) dpkg -r kryprobe ;;
esac
test ! -e /usr/bin/kryprobe
# Run a *separate copy* after removal. A working installed layout does not
# show that a single executable can resolve both sensors without sidecars.
mkdir /tmp/kryprobe-bare
cp /artifacts/*-linux-x86_64 /tmp/kryprobe-bare/kryprobe
chmod 0755 /tmp/kryprobe-bare/kryprobe
/tmp/kryprobe-bare/kryprobe doctor --versions --json > /tmp/kryprobe-bare/versions.json
for name in kcrypto.bpf.o kcrypto-lifecycle.bpf.o; do
    sum=$(awk -v path="bin/kryprobe-bpf/$name" '$2 == path {print $1}' /stage-sha256sums.txt)
    test "${#sum}" = 64
    # The JSON receipt is compact; order is not a contract. The host verifier
    # separately checks exact per-profile objects, not independent substrings.
    grep -Fq "\"object\":\"$name\"" /tmp/kryprobe-bare/versions.json
    grep -Fq "\"sha256\":\"$sum\"" /tmp/kryprobe-bare/versions.json
done
grep -Fq '"source":"embedded"' /tmp/kryprobe-bare/versions.json
