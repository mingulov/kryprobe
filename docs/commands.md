<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Commands

New here? Begin with the [quick start](kcrypto-quickstart.md).
`kryprobe help COMMAND` or `kryprobe COMMAND --help` explains each command and
has examples.

```
kryprobe report [--duration T] [--interval T] [--json] [--out FILE] [--wide] [--all] [filters]
kryprobe report FILE [--wide] [--all] [filters]
kryprobe report --compare-rng-reference FILE
kryprobe watch [--interval T] [--duration T] [--wide] [--all] [filters]
kryprobe run [--json] [--out FILE] [--wide] [--all] [filters] -- COMMAND [ARGUMENT...]
kryprobe diff [--all] [filters] OLD NEW
kryprobe export --format cyclonedx|otlp [filters] FILE
kryprobe service [--interval T] [--metrics-file FILE] [filters]
kryprobe library-counts --duration T [--all] [--format json|human]
kryprobe doctor [--json] [--versions]
kryprobe caps grant [--bin PATH] [--receipt PATH] [--force]
kryprobe caps status [--bin PATH]
kryprobe caps revoke [--bin PATH] [--force]
kryprobe check --policy FILE [--duration T] [--filter-cgroup-id N] [--workload-metadata FILE] [--kcrypto-profile P]
kryprobe boot capture [--duration T] [--run-root DIR] [--store-root DIR] [--boot-id ID]
kryprobe boot finalize [--run-root DIR] [--store-root DIR] [--boot-id ID]
kryprobe boot persist [--run-root DIR] [--store-root DIR] [--boot-id ID]
kryprobe boot units [--prefix P] [--out-dir DIR]
kryprobe inspect --pid N [--json]
```

Short forms: `-o` for `--out`, `-v` for `--verbose`, `-V` for `--version`, `-h`
for `--help`. `--option=value` is the same as `--option value`. A time is a
number of seconds, or has a unit: `90`, `90s`, `5m`, `2h`, `1d`. The commands
record the whole system; `--system` of older versions is accepted and changes
nothing.

| Exit code | Meaning |
|---|---|
| 0 | complete |
| 1 | internal error, or output that could not be written |
| 2 | wrong usage or input |
| 3 | something is missing, and the output says what |
| 4 | this computer or user cannot do it: privileges, kernel, or a missing part |
| 5 | `boot capture` only: this boot was already recorded |
| 10 | `check` only: policy violation |

`run` ends with the exit code of the command that it started. When that is 0 and the
report is incomplete or could not be saved, it ends with 3 or 1.

## Record

- **`report`** records the whole system for 60 seconds, or for `--duration`,
  and shows one table. With `--interval` it makes a report again and again, for
  hours or days: see [capture for hours or days](interval-capture.md).
- **`watch`** is `report --interval 5s`. In a terminal, each table takes the place of the last one and
  has as many rows as fit; a line that ends with `>` is cut. With `--json`, `--out` or a pipe, all is
  written one after the other. To keep the tables in a terminal too, use `report --interval 5s`.
- **`run`** starts a command in a cgroup of its own and records only that
  cgroup, so child processes belong to it, and nothing else does. It needs root.
  Under `sudo` the command runs as the user who called `sudo`. The report goes
  to standard error or to `--out`, so the output of the command stays as it is.
  When processes of the command still run at the end, KryProbe leaves them
  alone and says so. When a capture fails, the command still runs to its end.
- **`library-counts`** only counts calls of the kernel's crypto library. `report` shows them with
  their callers. It prints a table in a terminal and JSON otherwise; `--format` chooses.
  See [the meaning of its numbers](decisions/ADR-0016.md).

`report`, `watch` and `run` can also tell:

- **`--keys`**: the keys in use at the end of a report or interval, by algorithm and key size: how
  many, how old the oldest is, and how many calls and bytes the most used one had. This shows
  keys that are used for too long. Never the keys themselves. The age is `unknown` for a key from
  before the start, and only its calls since then count. One key can have a row for each layer of the
  kernel, for example `gcm(aes)` and `ctr(aes)`. Only keys of the crypto API are in the table, without public keys, and nobody
  knows whose they are, so only `--filter-algorithm` and `--filter-driver` can be used with it.
- **`--cost`**: how much processor time KryProbe itself took, in its probes and in its process. It
  needs root. Until the end of the capture the kernel measures all BPF programs of the computer.

`report --interval` can also write its totals into a [file for Prometheus](monitoring.md#prometheus),
with `--metrics-file`.

These commands show two tables: calls of the kernel's crypto API, and calls of its crypto
library, which WireGuard and other parts of the kernel use directly. They are never added
up, because the API uses the library too. `--no-library` leaves the second one out and
makes the start faster, most of all on kernels before 6.14.

Ctrl-C, `kill` and a closed terminal end a capture, and the report for the time
until then follows. When you asked for a duration and it was shorter, the exit
code is 3. After `| head` has seen enough, the capture ends without an error.

`--json` writes [JSON lines](json.md), which is the format to save: `report FILE`
and `diff` read it. `--out` replaces a file only when the report is complete, or
adds to it with `--interval`. It must not be a symbolic link, a device or a pipe,
or the file of a running capture. New files can be read only by their owner; with
`sudo` that is the user who called it. When a file cannot be written at the end,
for example because the disk is full, the report goes to standard output and the
exit code is 1.

### Filters

A filter chooses rows, and all totals follow it. It works for captures and for
saved files.

| Option | Matches |
|---|---|
| `--pid`, `--filter-pid N` | the process |
| `--filter-uid N` | the user |
| `--filter-comm NAME` | the name of the thread or of its process |
| `--cgroup`, `--filter-cgroup PATH` | this cgroup and all below it |
| `--filter-cgroup-id N` | exactly this cgroup, by number |
| `--filter-service NAME` | the systemd service |
| `--filter-container ID` | the container, by the beginning of its ID |
| `--filter-algorithm NAME` | such as `gcm(aes)` |
| `--filter-driver NAME` | such as `aesni*` |
| `--filter-origin ORIGIN` | [where the call came from](call-origin.md), or a function of the kernel |
| `--filter-result RESULT` | `ok`, `error`, `queued`, or an error such as `EBADMSG` |

`*` stands for any text. The same filter twice means one or the other; different
filters must all match. Calls in a softirq belong to no process, so no filter for
processes, users or cgroups matches them.

Sometimes KryProbe does not know whether a call matches: a process ended before its
service or cgroup could be looked up, or a file of an older version has no name of the
error. Such calls are left out, the report counts them as `not_known_to_filter`, and the
exit code is 3. `--filter-origin` needs root.

## Read saved files

- **`report FILE`** shows a file, `-` is standard input. It needs no privileges.
  Exit 3 means that the file is not complete, for example because the capture was
  cut off. Files of older versions can be read too; filters, `--wide` and `--all`
  are for the files of `report --json`.
- **`diff OLD NEW`** shows rows that only one of two files has. A row is a command
  with an algorithm, driver, key size, operation, result and origin; numbers of
  calls and process IDs do not matter. Exit 0, also when there are differences.
  Files of 0.7 to 0.9 have fewer facts, so with one of them only those are
  compared. The same is true for the origin when one capture ran without root.
- **`export FILE`** writes a file in the format of another program: a [CBOM](monitoring.md#cbom), or metrics
  for [OpenTelemetry](monitoring.md#opentelemetry).

## Prepare

- **`doctor`** tells in a few lines whether KryProbe can record here, and what to do
  if not. `-v` shows every check. Exit 0 when ready, 3 when not. `--versions` shows
  the versions of the program and of its BPF files.
- **`service`** prints a unit of systemd that [records all the time](monitoring.md).
- **`caps grant`** gives the program file the capabilities `CAP_BPF` and
  `CAP_PERFMON`, so that `report`, `watch` and `check` need no root. Every user who may
  start the program can then record the whole system. The file and all directories
  above it must belong to root and be writable only for root. Repeat it after each
  update. `caps status` shows the capabilities, `caps revoke` takes them away. For
  another program than this one, `grant` and `revoke` need `--force`.
  Until 0.9 these commands were `token mint` and `token status`, which still work.
  See [deployment](deployment.md).

## More

- **`check`** compares one capture with a policy: see [policy](policy.md).
- **`boot`** records a system start: see [boot capture](kcrypto-boot-capture.md).
- **`inspect`** shows user, capabilities, namespaces and cgroup of one process.
- `report --compare-rng-reference FILE` compares the counts of a saved session with
  [one known pattern of the random number generator](kcrypto-drbg-field-guide.md).
- [Older reports](older-reports.md): `--format json`, `--group-by`, `--require-ready`
  and others that exist since 0.8 and before.

## Environment variables

Variables cannot change what a privileged KryProbe loads: as root, or with
capabilities, it takes its BPF files only from the directory `kryprobe-bpf` beside
the program, and only when they are the ones it was built with. It then ignores the
first of these variables.

| Variable | Meaning |
|---|---|
| `KRYPROBE_BPF_DIR` | directory of the BPF files |
| `KRYPROBE_BOOT_RUN_ROOT`, `KRYPROBE_BOOT_STORE_ROOT`, `KRYPROBE_BOOT_ID` | the same as the options of `boot`, which come first |

Those for builds are in [Work on KryProbe itself](https://github.com/mingulov/kryprobe/blob/main/docs/development.md).
