<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Capture for hours or days

`report` records for one minute and reports at its end. With `--interval` it reports
again and again until it is stopped:

```sh
sudo kryprobe report --interval 60s
sudo kryprobe report --interval 60s --json --out /var/log/kryprobe/crypto.jsonl
```

The first form prints a table for each interval. The second appends
[JSON lines](json.md) to a file, which can be read while the capture runs.
`kryprobe report FILE` checks the file and adds up its finished intervals.

- `--duration` ends the capture, after 365 days at most. Without it, Ctrl-C, `kill`
  or the end of the terminal do. They close the running interval early and write it.
- Closing standard input does not stop it, so it can run as a service.
- A file that cannot be written does not end the capture. When the disk is full or the
  folder has gone, KryProbe says it once, keeps the records in memory and tries
  again after each interval. Nothing is missing in the file afterwards. After 64 MiB,
  or when the capture ends before that, it prints the records on standard output and
  exits with 1.

## What the numbers mean

A call is counted when it returns, in exactly one interval, also when that happens
while the counters are read. An interval without calls is still written, so a gap in
the numbers means that a line is missing, not that nothing happened.

The capture goes from the `start_ns` of the first interval to the `end_ns` of the last
one. Reading the counters takes some milliseconds. Calls in that time count for the
interval before or after it.

`comm` is `null` when the name is not certain: process IDs are used again, and the
kernel table keeps only the name of the last user.

The kernel often works in a softirq, for example when it decrypts received IPsec
packets. Such work belongs to no process. All these calls with one algorithm share a
row with `context` `softirq`, `tgid` 0, `uid` 4294967295 and `comm` `null`; tables show
the command `(softirq)`. On a realtime kernel (`PREEMPT_RT`) they are charged to the
process that runs at that moment.

Calls of the BLAKE2s functions belong to no process either. The kernel makes them for itself, for
example for its random numbers or for WireGuard, in whatever process runs at that moment. They have `tgid` 0,
`uid` 4294967295 and `comm` `null` too, and tables show the command `(kernel)`. Their origin is known.

An interval says `"complete": true` when KryProbe knows of nothing that is missing.
Otherwise `loss` names what is missing and how much:

| Reason | Meaning |
|---|---|
| `caller_table_full` | Calls of further callers, because the table had no free row |
| `library_caller_table_full` | The same for the table of the crypto library only. The calls of the crypto API are complete |
| `algorithm_table_full` | More than 1023 kinds of calls; new kinds have no row. Names that could not be allocated do not fill the table: after 128 of them, new ones share the row `(other names)` |
| `unnamed_queued` | Queued calls whose algorithm could not be read safely |
| `unreadable_calls` | Calls whose kernel data could not be read |
| `skipped_probes` | Probe runs that the kernel skipped; `missed` names the functions. See [missed calls on busy CPUs](kcrypto-support.md#missed-calls-on-busy-cpus) |
| `skipped_library_probes` | The same for functions of the crypto library only. The calls of the crypto API are complete |
| `hooks_not_attached` | Hooks that could not be attached, or core hooks that this kernel lacks. Without a number: somebody has switched the function tracing of the kernel off (`kernel.ftrace_enabled=0`), and nothing is seen until it is on again |
| `probes_still_running` | Calls that a probe was still counting at the last reading |
| `not_known_to_filter` | Calls that a filter left out although it could not decide. For example, the service of a process that has ended before KryProbe looked is not known |

`complete` covers the hooks in the `start` record. `hooks_unavailable` there also names
functions that this kernel does not have, and `library.functions_unavailable` functions of the
crypto library that this kernel does not let KryProbe observe. Calls that no hook can see stay
invisible: see [kernel support](kcrypto-support.md).

When a kernel module with functions of the crypto library is loaded during a capture, KryProbe
observes them from its next look at the tables on, at most 5 seconds later. That interval has the
loss `hooks_not_attached`, also when the capture ends before that look. `library.functions_unavailable` of
the interval names new functions that cannot be observed. A module that is loaded, used
and removed again between two looks is not noticed: its calls are missing, and the report cannot say so.

While KryProbe observes functions of a module, that module cannot be removed: `modprobe -r` says that
it is in use until the capture ends.

KryProbe reads the kernel tables at least every 5 seconds, also in a longer interval,
and removes the rows of ended processes. So the table must have room only for the
callers of about 10 seconds: with the usual 16,384 rows and two kinds of calls for
each process, 800 new processes in a second. An interval that has 200,000 rows ends
early, because they are kept in memory until its end.

Removing needs the process IDs of the host. In a container with its own ones,
`removes_ended_processes` is `false`, and the table can fill during a long capture.
All process IDs in the report are then those of the host.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | All intervals are complete and the final check found no difference |
| 1 | Internal failure, or the output could not be written |
| 2 | Wrong usage; with `report FILE`, an invalid file |
| 3 | Something is missing, or a signal came before `--duration` was over |
| 4 | The capture could not start (privileges, kernel, a missing file) |

After an error, all intervals that were already written stay valid.

## As a service

```ini
[Unit]
Description=Kernel crypto use, once a minute

[Service]
ExecStart=/usr/bin/kryprobe report --interval 60s --json --out /var/log/kryprobe/crypto.jsonl
LogsDirectory=kryprobe
SuccessExitStatus=3
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
```

`SuccessExitStatus=3` is there because an incomplete interval is a result, not a
failure of the service. After a restart the new capture is appended to the same file
with its own `session`. After an update from 0.9 the file goes on in the new format,
which older versions cannot read.

## Log rotation

The file should be renamed, not copied: with `copytruncate`, lines that are written
between the copy and the truncation are lost. KryProbe notices the new name at the end
of the interval, ends the old file with `rotated` and continues in a new file; no
signal is needed. The old file is used for up to one more interval, so compress it
only in the next round:

```text
/var/log/kryprobe/crypto.jsonl {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    nocreate
}
```

`session` and `part` connect the files of one capture. `report` accepts them joined,
oldest first, and names intervals that are missing in between:

```sh
zcat -f crypto.jsonl.2.gz crypto.jsonl.1 crypto.jsonl | kryprobe report -
```

New files can be read only by their owner, because they name processes and users. An
existing file keeps its permissions. KryProbe refuses files that hold something else,
symbolic links, and a file that another capture is writing.
