#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Rebuild one kernel's initramfs with or without the KryProbe boot
# capture (dracut module 87kryprobe).
#
# Usage: update-initramfs.sh add|remove [KERNEL_VERSION]
#
# The new image is built beside the current one, checked, and only then
# renamed over it, so a failed build leaves the bootable image as it
# was. The first image without KryProbe stays as
# initramfs-<version>.img.pre-kryprobe. The script refuses to start
# unless another boot entry works without the image it replaces.
set -eu

fail() {
    echo "update-initramfs.sh: $*" >&2
    exit 1
}

case "${1-}" in
    add) SELECT=--add ;;
    remove) SELECT=--omit ;;
    *)
        echo "usage: update-initramfs.sh add|remove [KERNEL_VERSION]" >&2
        exit 2
        ;;
esac
KVER=${2:-$(uname -r)}
BOOT=${KRYPROBE_BOOT_DIR:-/boot}
IMAGE=$BOOT/initramfs-$KVER.img
BACKUP=$IMAGE.pre-kryprobe
NEW=$IMAGE.kryprobe-new
UNIT=etc/systemd/system/kryprobe-boot.service

[ -f "$IMAGE" ] || fail "no initramfs at $IMAGE"

# Two runs would write the same temporary image. The lock is on the
# directory itself, so it leaves no file behind.
exec 9< "$BOOT"
flock -n 9 || fail "another run is in progress"

# has_capture IMAGE: whether it carries the capture unit. An image that
# cannot be listed is an error, never a "no".
has_capture() {
    listing=$(lsinitrd "$1") || fail "cannot list $1"
    case "$listing" in
        *"$UNIT"*) return 0 ;;
        *) return 1 ;;
    esac
}

# independent_entry FILE: the boot entry's kernel and every image it
# loads exist, and none of them is the image being replaced (-ef also
# catches links to it).
independent_entry() {
    linux=$(awk '$1 == "linux" { print $2; exit }' "$1")
    [ -n "$linux" ] && [ -f "$BOOT${linux#/boot}" ] || return 1
    images=0
    # `$tuned_initrd`-style GRUB variables are not paths.
    for path in $(awk '$1 == "initrd" { for (i = 2; i <= NF; i++) if ($i !~ /^\$/) print $i }' "$1"); do
        file=$BOOT${path#/boot}
        [ -f "$file" ] || return 1
        [ "$file" -ef "$IMAGE" ] && return 1
        # An empty or cut-off image would not boot either.
        listing=$(lsinitrd "$file" 2>/dev/null) || return 1
        [ -n "$listing" ] || return 1
        images=$((images + 1))
    done
    [ "$images" -gt 0 ]
}

FALLBACK=
for entry in "$BOOT"/loader/entries/*.conf; do
    if [ -f "$entry" ] && independent_entry "$entry"; then
        FALLBACK=$entry
        break
    fi
done
[ -n "$FALLBACK" ] || fail "no other bootable entry: a bad image would leave this host unbootable"

DONE=0
LINKED=0
cleanup() {
    rm -f "$NEW"
    # Keep the backup if the rename already happened.
    if [ "$DONE" = 0 ] && [ "$LINKED" = 1 ] && [ "$BACKUP" -ef "$IMAGE" ]; then
        rm -f "$BACKUP"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

dracut --force "$SELECT" kryprobe "$NEW" "$KVER" || fail "dracut failed; $IMAGE is unchanged"
if [ "$SELECT" = --add ]; then
    has_capture "$NEW" || fail "the new image lacks the capture unit; $IMAGE is unchanged"
elif has_capture "$NEW"; then
    fail "the new image still carries the capture unit; $IMAGE is unchanged"
fi

# A hard link keeps the old bytes: the rename below gives IMAGE a new
# inode. An existing backup is never replaced: this script cannot know
# whether a newer image has ever booted.
if [ "$SELECT" = --add ] && [ ! -e "$BACKUP" ] && ! has_capture "$IMAGE"; then
    ln "$IMAGE" "$BACKUP"
    LINKED=1
fi
sync "$NEW"
mv -f "$NEW" "$IMAGE"
DONE=1

echo "updated: $IMAGE"
[ ! -e "$BACKUP" ] || echo "image without KryProbe: $BACKUP"
echo "fallback boot entry: $FALLBACK"
