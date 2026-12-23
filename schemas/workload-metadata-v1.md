<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Supplying `kernel_identity` for workload metadata

The pinned [v1 JSON Schema](workload-metadata-v1.schema.json) accepts a bounded
known string or the literal `"unknown"`. For a Linux live capture, use
`{"known":"<osrelease>/<boot_id>"}` with the exact case-sensitive values from
the capture's proc view, joined by one slash. [Get the two values and interpret
refusals](../docs/kcrypto-quickstart.md). The raw API-return session's
`session.kernel_identity` names only the release and is not this binding key.
Never guess a boot identity; a matching key is necessary but not sufficient
for a covering, asserted binding.

# Supplying container ids

Give `container.id` as the full 64-character lowercase id, not the short form
that `docker ps` prints, with a non-empty `runtime`. The schema accepts other
strings, but a report cannot hold them: KryProbe drops that container
association, and the rows keep their numeric cgroup unless the entry also
names a pod or node. Get the full id with
`docker inspect --format '{{.Id}}' NAME`.

# Supplying `validity`

A name is asserted only when `binding.validity` covers the whole capture,
from its first to its last nanosecond. A shorter window makes the row
`stale`. An entry with no `validity` is not used at all: the row stays
`unresolved`.

`monotonic_boot` means `CLOCK_MONOTONIC`, the clock that does not run while
the machine is suspended. `/proc/uptime` and `CLOCK_BOOTTIME` do count that
time, so on a machine that was suspended they give a wrong window. In Python
use `time.clock_gettime_ns(time.CLOCK_MONOTONIC)`. The file must exist when the
capture starts but is read only after it ends, so a tool can rewrite it with
the real end time while the capture runs.
