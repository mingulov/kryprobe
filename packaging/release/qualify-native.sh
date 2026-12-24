#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Inside an empty disposable distro container, never the build host.
# /artifacts is read-only. No network, host kernel capture, or service startup.
set -eu
. /etc/os-release
case "$1:$ID:$VERSION_ID" in
    rpm:almalinux:9.0)
        # Exercise the documented offline verifier on the real floor interpreter
        # before installation. This CI pin comes from our separate build step;
        # release consumers must obtain theirs from a trusted independent source.
        python3 --version
        python3 -B /verify-bundle.py "$2" /artifacts "$3"
        if python3 -B /verify-bundle.py "$2" /artifacts \
            0000000000000000000000000000000000000000000000000000000000000000 \
            2>/tmp/kp-wrong-pin; then
            echo "floor verifier accepted wrong pin" >&2; exit 1
        fi
        grep -Fq 'differs from the independently reviewed checksum' /tmp/kp-wrong-pin
        echo "qualified old Python bundle verifier: exact set accepted, wrong pin refused"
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
# Check the real installed manual when package policy includes documentation.
# Do not silently skip a missing page: print its name before failing.
qualify_manual() {
    for page in README.md SECURITY.md docs/commands.md docs/kcrypto-support.md \
        docs/kcrypto-quickstart.md docs/interval-capture.md docs/releases/v0.10.0.md \
        docs/decisions/ADR-0016.md schemas/intervals-v1.schema.json \
        schemas/library-entry-counts-v1.schema.json \
        schemas/library-entry-counts-v2.schema.json; do
        test -s "/usr/share/doc/kryprobe/$page" || {
            echo "missing installed operator asset: $page" >&2; return 1;
        }
    done
}
case "$1" in
    rpm) qualify_manual ;;
    deb)
        # This pinned slim image intentionally discards manuals. First prove
        # that *its default installation* works with the policy untouched.
        # The same actual package is installed again with docs explicitly
        # included after the operational smoke below.
        test -s /usr/share/doc/kryprobe/copyright
        test ! -e /usr/share/doc/kryprobe/README.md
        echo "qualified default Debian slim documentation exclusion"
        ;;
esac
kryprobe --version
# Offline command contract only, not a live-kernel qualification.
kryprobe library-counts --help | grep -Fq -- '--duration T'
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
  deb)
    dpkg -r kryprobe
    test ! -e /usr/bin/kryprobe
    # One package only. No change to the image's persistent dpkg policy.
    dpkg --path-include='/usr/share/doc/kryprobe' \
         --path-include='/usr/share/doc/kryprobe/*' -i /artifacts/*.deb
    test "$(dpkg-query -W -f='${Status}' kryprobe)" = "install ok installed"
    qualify_manual
    # Compare the entire installed manual, including all nested schemas, to
    # what the candidate actually contains, not just the named entry pages.
    dpkg-deb --extract /artifacts/*.deb /tmp/kp-package-reference
    diff -r /tmp/kp-package-reference/usr/share/doc/kryprobe /usr/share/doc/kryprobe
    (cd /usr/lib/kryprobe && sha256sum -c /stage-sha256sums.txt)
    echo "qualified explicit Debian package manual, including nested files"
    dpkg -r kryprobe
    ;;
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
