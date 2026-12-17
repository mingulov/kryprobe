#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The musl target is an intention, not evidence. Inspect every host payload.
set -eu
[ "$#" -gt 0 ] || { echo "usage: check-static-host.sh ELF..." >&2; exit 2; }
export LC_ALL=C
for path do
    header=$(readelf -hW "$path")
    phdr=$(readelf -lW "$path")
    dyn=$(readelf -dW "$path")
    if ! printf '%s\n' "$header" | grep -Eq 'Type:[[:space:]]*(EXEC|DYN) ' ||
       ! printf '%s\n' "$header" | grep -Eq 'Machine: *Advanced Micro Devices X86-64' ||
       ! printf '%s\n' "$phdr" | grep -Eq '^ *LOAD ' ||
       printf '%s\n' "$phdr" | grep -Eq '^ *INTERP ' ||
       printf '%s\n' "$dyn" | grep -Fq '(NEEDED)'; then
        echo "not a standalone x86-64 host executable: $path" >&2
        exit 1
    fi
done
