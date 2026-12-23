<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Capture for hours or days

`report --system` measures one window and reports at its end. With
`--interval N` it reports every N seconds, until it is stopped:

```sh
sudo kryprobe report --system --interval 60
sudo kryprobe report --system --interval 60 --format jsonl --out /var/log/kryprobe/crypto.jsonl
```

The first form prints a table for each interval. The second appends JSON
lines to a file, which can be read while the capture runs.

- `--duration N` ends the capture after N seconds. Without it, Ctrl-C or
  SIGTERM ends it. Both finish the running interval first.
- Closing standard input does not stop it, so it can run as a service.
- It uses the `api-returns` profile. Views, filters and the readiness gate
  belong to single-window reports and are refused.

`kryprobe report FILE` checks a file and adds up its finished intervals:

```text
capture d4173c8c-877b-4f09-af11-960448237c72 part 1: 5 intervals of 2 s, 2026-12-23T17:40:32Z .. 2026-12-23T17:40:42Z
  kryprobe 0.7.0 on kernel 7.3.9-300.fc45.x86_64, hooks 19/19
  calls: 778; incomplete intervals: 0
  ended: duration

  COMMAND  FAMILY    ALGORITHM  DRIVER         OPERATION  RESULT  CALLS  BYTES
  python3  skcipher  cbc(aes)   cbc-aes-aesni  encrypt    ok        777  49728
  python3  any       cbc(aes)   -              alloc      ok          1      0
```

## What the numbers mean

Each call is counted in exactly one interval, also when it happens while the
counters are read. An interval without calls is still written, so a gap in
the numbering means that a line is missing, not that nothing happened.

An interval says `"complete": true` when KryProbe knows of nothing that is
missing. Otherwise `loss` names what is missing and how much:

| Reason | Meaning |
|---|---|
| `caller_table_full` | Calls of further callers, because the table had no free row |
| `algorithm_table_full` | More than 255 kinds of calls; new kinds have no row |
| `unnamed_queued` | Queued calls whose algorithm could not be read safely |
| `unreadable_calls` | Calls whose kernel data could not be read |
| `skipped_probes` | Probe runs that the kernel skipped |
| `hooks_not_attached` | Hooks that this kernel offers but that are not attached |
| `calls_still_running` | Calls that had not returned when the capture ended |

`complete` covers the hooks in the `start` record. Calls that no hook can see
stay invisible, see [Kernel support](kcrypto-support.md) and
`hooks_unavailable`.

Rows of ended processes are removed from the kernel table, so many
short-lived processes do not fill it. This needs the initial PID namespace.
In a container with its own, `removes_ended_processes` is `false`, and the
table can fill during a long capture.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | All intervals are complete and the final check found no difference |
| 1 | Internal failure, or the output could not be written |
| 2 | Wrong usage; with `report FILE`, an invalid file |
| 3 | Something is missing, or a signal came before `--duration` was over |
| 4 | The capture could not start (privileges, kernel, BPF object) |

After an error, all intervals that were already written stay valid.

## Reading the file

The format is `kryprobe.intervals/v1`
([schema](../schemas/intervals-v1.schema.json)):

1. `start`: versions, boot ID, hooks and the size of the caller table.
2. For each interval, its `calls` rows and then one `interval` record.
3. `end`: totals, and `unexplained_calls` from the final check.

A program that reads the file while it grows must collect `calls` rows until
their `interval` record arrives. Rows that are followed by a new `start`, or
by nothing, belong to an interval that was never finished. A line that was
cut off by a crash is followed by a new `start`.

`start_ns`, `end_ns`, `last_ns` and `process_start_ns` count since boot and
are only comparable within one `boot_id`. `last_ns` and the interval bounds do
not advance during suspend; `process_start_ns` does.

Calls per minute and algorithm, for finished intervals only:

```sh
jq -rn 'foreach inputs as $r ({rows: []};
    if $r.record == "calls" then .done = [] | .rows += [$r]
    elif $r.record == "interval" then .done = .rows | .rows = [] | .at = $r.end_time
    else .done = [] | .rows = [] end;
    .at as $at | .done[] | [$at, .comm, .algorithm, .operation, .calls] | @tsv)' crypto.jsonl
```

## As a service

```ini
[Unit]
Description=Kernel crypto use, once a minute

[Service]
ExecStart=/usr/bin/kryprobe report --system --interval 60 --format jsonl --out /var/log/kryprobe/crypto.jsonl
LogsDirectory=kryprobe
SuccessExitStatus=3
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`SuccessExitStatus=3` is there because an incomplete interval is a result,
not a failure of the service. After a restart the new capture is appended to
the same file with its own `session`.

## Log rotation

The file must be renamed, not copied. KryProbe notices the new name at the
end of the interval, ends the old file with `rotated` and continues in a new
file; no signal is needed. The old file is used for up to one more interval,
so compress it only in the next round:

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

`session` and `part` connect the files of one capture. New files are readable
by root only; they name processes and users. An existing file keeps its
permissions. KryProbe refuses files that hold something else, symbolic links,
and a file that another capture is writing.
