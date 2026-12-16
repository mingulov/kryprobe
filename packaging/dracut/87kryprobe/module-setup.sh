#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# dracut module 87kryprobe (KryProbe v0.5.0 P3B): installs the P3A
# boot-capture payload into a RHEL 10 initramfs so the counted 32-row
# ahash canary gates live_since BEFORE the first cryptsetup
# device-mapper load (on the tested RHEL 10 LUKS-root topology that
# load happens in initramfs, so the dracut path is in scope).
#
# Pinned: dracut 107, systemd 257, kernel 6.12 (el10). RHEL 10 only.
# Every payload value here follows P3A
# (kryprobe-cli/src/boot.rs constants plus the packaging/systemd/
# goldens; see docs/kcrypto-dracut-module.md, "P3A sync point").
# The module number (87) is install-order only; boot
# order comes from the unit's Before=cryptsetup-pre.target.
#
# Fail-loud: check() names every missing payload file at FATAL level
# and refuses, and an explicitly requested module that fails check
# aborts the dracut build (dracut exits 1). install() aborts the
# build the same way: dracut's module loop IGNORES install()'s
# return (`module_install` is called bare in dracut.sh — only an
# installkernel failure aborts), so every required copy/link/mkdir
# below ends in `dfatal` + `exit 1` (the shipped 10systemd-module
# pattern), never a bare `return 1` — a hollow initramfs with a
# unit but no binary never ships, even under check-then-vanish
# TOCTOU.
#
# Persistent opt-in: a module whose check() passes is eligible for
# ORDINARY dracut builds (dracut auto-includes installed modules
# with a passing check), not just `--add kryprobe` runs — copying
# this directory into modules.d opts every future build on this
# host into the capture payload. That is intended (the capture
# must ride the images P3D boots); to opt back out, remove the
# directory per docs/kcrypto-dracut-module.md "Removal procedure".

# Build-host install prefix (matches `install.sh --prefix` and P3A's
# BOOT_DEFAULT_PREFIX); override only for staged builds and tests.
# The initramfs DESTINATION paths below stay /usr/local/... always:
# the unit's Exec lines are literal, and the binary locates its BPF
# objects relative to its own directory (the H-SEC-01 trusted path).
: "${KRYPROBE_PREFIX:=/usr/local}"

# kryprobe_check_file <path> <kind>: FATAL + nonzero unless <path>
# exists as <kind> (x = regular executable file, f = regular file).
# The x arm requires BOTH -f and -x: bare -x passes on a searchable
# directory, and dracut-install exits 0 creating the dest dir for a
# directory source — a dir at the binary path would ship a hollow
# image (probed live: `[ -x dir ]` passes; `dracut-install -D dest
# dir-src dst` exits 0 with dst/ created as a directory).
kryprobe_check_file() {
    case ${2-} in
        x) [ -f "$1" ] && [ -x "$1" ] ;;
        f) [ -f "$1" ] ;;
        *) return 1 ;;
    esac || {
        dfatal "87kryprobe: missing payload $1 (install kryprobe with --prefix $KRYPROBE_PREFIX first)"
        return 1
    }
    return 0
}

check() {
    # Never in a kdump image: after a panic the crash kernel must save
    # the dump, not wait for a capture to attach. mkdumprd exports this
    # marker, and the kdump modules key on it too.
    [ -z "${IN_KDUMP-}" ] || return 1
    kryprobe_check_file "$KRYPROBE_PREFIX/bin/kryprobe" x || return 1
    kryprobe_check_file "$KRYPROBE_PREFIX/bin/kryprobe-bpf/kcrypto.bpf.o" f || return 1
    # No lifecycle-object probe: boot capture runs the aggregate
    # profile (`LifecycleProfile::ApiReturns` in P3A
    # `production_capture`), which loads only kcrypto.bpf.o — the
    # lifecycle object has no boot consumer, so the boot module
    # neither probes nor ships it.
    kryprobe_check_file "$moddir/kryprobe-boot.service" f || return 1
    return 0
}

depends() {
    echo systemd
    return 0
}

# kryprobe_assert_regular <initdir-dest> <piece>: FATAL + exit 1
# unless the installed dest is a REGULAR file. Closes the check→copy
# TOCTOU swap: a directory swapped in at the source between check and
# copy installs as a directory with a zero helper exit — the shape
# assert aborts the build instead of shipping it hollow. Used for the
# object and the unit only: both are DATA files (the binary reads the
# object, PID 1 reads the unit — neither is ever exec'd), so no +x is
# needed and requiring it would refuse healthy builds.
kryprobe_assert_regular() {
    [ -f "$initdir/$1" ] \
        || { dfatal "87kryprobe: $2 installed as non-regular file $initdir/$1"; exit 1; }
}

# kryprobe_assert_regular_executable <initdir-dest> <piece>: FATAL +
# exit 1 unless the installed dest is a REGULAR EXECUTABLE file. Closes
# the mode-strip check→copy TOCTOU: dracut-install preserves the source
# mode, so a binary that loses its +x between check and copy installs as
# a regular NON-executable file with a zero helper exit (probed live:
# 644 source → exit 0, regular 644 dest) — the -f-only shape assert
# would pass it and ship an image whose capture and finalize commands
# cannot run. Binary dest only (see above for why object/unit stay -f).
kryprobe_assert_regular_executable() {
    [ -f "$initdir/$1" ] \
        || { dfatal "87kryprobe: $2 installed as non-regular file $initdir/$1"; exit 1; }
    [ -x "$initdir/$1" ] \
        || { dfatal "87kryprobe: $2 installed as non-executable file $initdir/$1"; exit 1; }
}

install() {
    # Fail-loud (see the header): each required helper aborts the
    # whole build — `dfatal` names the missing piece, `exit 1`
    # stops dracut. A bare nonzero return would NOT stop it (the
    # module loop ignores install()'s return), so only `exit 1`
    # appears below.
    # The CLI at its literal unit path (inst_binary resolves ldd deps).
    inst_binary "$KRYPROBE_PREFIX/bin/kryprobe" /usr/local/bin/kryprobe \
        || { dfatal "87kryprobe: cannot install kryprobe binary"; exit 1; }
    kryprobe_assert_regular_executable /usr/local/bin/kryprobe "kryprobe binary"
    # The aggregate BPF object beside the binary
    # (exe_dir-relative lookup). No lifecycle object: no boot
    # consumer (see check() above).
    inst_simple "$KRYPROBE_PREFIX/bin/kryprobe-bpf/kcrypto.bpf.o" /usr/local/bin/kryprobe-bpf/kcrypto.bpf.o \
        || { dfatal "87kryprobe: cannot install kcrypto.bpf.o"; exit 1; }
    kryprobe_assert_regular /usr/local/bin/kryprobe-bpf/kcrypto.bpf.o "kcrypto.bpf.o"
    # The initramfs capture unit plus its initrd.target enablement.
    inst_simple "$moddir/kryprobe-boot.service" /etc/systemd/system/kryprobe-boot.service \
        || { dfatal "87kryprobe: cannot install kryprobe-boot.service"; exit 1; }
    kryprobe_assert_regular /etc/systemd/system/kryprobe-boot.service "kryprobe-boot.service"
    mkdir -p "$initdir/etc/systemd/system/initrd.target.wants" \
        || { dfatal "87kryprobe: cannot create initrd.target.wants"; exit 1; }
    ln -sfn ../kryprobe-boot.service "$initdir/etc/systemd/system/initrd.target.wants/kryprobe-boot.service" \
        || { dfatal "87kryprobe: cannot link initrd.target.wants/kryprobe-boot.service"; exit 1; }
}
