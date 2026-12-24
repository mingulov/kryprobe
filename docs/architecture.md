<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Architecture

## Parts

| Crate | Contents |
|---|---|
| `bpf-kcrypto` | the programs that run in the kernel: `kcrypto` for all captures, `kcrypto_lifecycle` for the profile `request-lifecycle` |
| `kryprobe-abi`, `kryprobe-bpf-shared` | the data that the kernel side and the program exchange |
| `kryprobe-privilege` | everything that talks to the kernel: types, loading, attaching, reading, capabilities |
| `kryprobe-core` | sessions, evidence and coverage of the older reports, workloads |
| `kryprobe-report` | records, files and tables |
| `kryprobe-policy` | rules of `check` |
| `kryprobe-cli` | the commands |
| `kryprobe-workload-helper` | a program without privileges that reads the metadata file for `--workload-metadata` ([ADR-0008](decisions/ADR-0008.md)) |
| `kryprobe-testkit` | only for tests |

- `core` does not use `report`, and only tests use `testkit`; `cargo xtask check` tests that.
- Only `kryprobe-privilege` makes system calls ([ADR-0002](decisions/ADR-0002.md)).

## A capture: `report`, `watch`, `run`

```text
 kernel functions ──► probes ──► tables in the kernel (KCTX, KLIB, ...)
                                     │ read every 5 seconds and at the end of an interval
                                     ▼
          Ledger: what changed since the last reading (ADR-0017)
                                     │ rows with process, algorithm, origin (ADR-0018)
                                     ▼
              table on the screen, or JSON lines in a file
```

1. `btf_resolve.rs` and `library_calls.rs` find the functions of the running kernel and compare their
   types. A function that does not fit is left out and named.
2. `probe_kind.rs` chooses between `fexit` and `kprobe.session` from what the kernel can do.
3. All probes are attached first. Then the sensor starts to count, and the capture says so.
4. The probes only add to counters. No event is sent for a call, so nothing is lost when
   there are many. A full table is counted as a loss.
5. `interval/` in `kryprobe-cli` reads the counters. A row is the difference between two readings.
6. At the end the sensor is closed, and KryProbe waits until no probe runs any more
   ([ADR-0009](decisions/ADR-0009.md), [0010](decisions/ADR-0010.md), [0011](decisions/ADR-0011.md)).
   Then it reads the counters one last time.
7. The sum of all rows must be the number of all calls that the sensor counted. Every difference and
   every probe run that the kernel skipped is shown as `missing`.

## Older captures

The [older reports](older-reports.md) and `check` run through `drive_session` and
`drive_lifecycle_session` in `live.rs`. They use the same sensor, but read it only at the end, and
write the formats of 0.8 and before, which do not change any more. The profile `request-lifecycle` has a
sensor of its own, which sends an event for the begin and the end of each request.

## Trust

- As root, or with capabilities, the program loads only BPF files from the directory beside it, and
  only those it was built with: see [deployment](deployment.md).
- A process is its number and its start time together ([ADR-0003](decisions/ADR-0003.md)).
- Keys, passwords, data and random numbers are never read. [What is read](kcrypto-capture-allowlist.md)
  is a list, and a test compares it with the code.

`session` and `snapshot` mean different things in different crates. In `core`, a session is the course of
a capture; in `report`, it is a pair of records. `report::snapshot` is a record, and
`privilege::kcrypto_snapshot` reads tables of the kernel.
