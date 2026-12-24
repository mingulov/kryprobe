<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# When something does not work

Begin with `sudo kryprobe doctor`. Its last lines say what is missing and what to do; `-v` shows every check.

## `not ready`

Solve the first word; the others can depend on it.

| Word | Meaning | What to do |
|---|---|---|
| `symbols` | This kernel lacks functions that KryProbe observes, or their type data is unclear, as on Linux 6.0 | Use another kernel, or a newer KryProbe if the kernel is newer. `doctor -v` names the functions |
| `caps` | No rights | Use `sudo`, or `sudo kryprobe caps grant` once. After an update you need the latter again |
| `btf` | `/sys/kernel/btf/vmlinux` is missing | Use a kernel that was built with `CONFIG_DEBUG_INFO_BTF`, as those of the distributions |
| `attach` | The kernel refused the probes | The line `next:` has the reason if KryProbe knows it. Otherwise read the line `attach` of `doctor -v` |
| `object` | A BPF file is missing or was changed | Install KryProbe again. Do not copy the file from another computer |

Reasons for `attach` that no setting of KryProbe can change:

- **Lockdown mode `confidentiality`:** no program can read kernel data. It needs another boot configuration. The mode
  `integrity`, which Secure Boot sets on most distributions, is no obstacle.
- **Function tracing is off:** `sudo sysctl kernel.ftrace_enabled=1`.
- **Rootless container:** run KryProbe on the host.

## A capture ends with 3: something is missing

The report has lines that begin with `missing:`. [This table](interval-capture.md) explains each word. The usual ones:

- `skipped_probes`: many busy processes on one CPU, on Linux 5.12 to 6.13 with full preemption. The kernel option
  `preempt=voluntary` prevents it. See [missed calls](kcrypto-support.md#missed-calls-on-busy-cpus).
- `caller_table_full`: more different callers in a few seconds than the table has rows, usually 16,384. That takes hundreds
  of new processes in a second. In a container a long capture can be the reason too: capture on the host.
- `not_known_to_filter`: a filter by service or container, and a process that ended too early to know it.

On Linux 5.10 and 5.11 a report always ends with 3: these kernels do not tell whether they skipped a probe.

The [older reports](older-reports.md) with `--require-ready` or `check` can end with 3 although nothing is wrong: their format
never says that work which the kernel queued has finished.

## A report is empty

- Nothing used the crypto of the kernel in that time. Most programs use OpenSSL or another library, which KryProbe does not
  see. Try `sudo kryprobe run -- sha256sum --version` against `sudo kryprobe run -- cryptsetup benchmark`: the second one
  uses the kernel.
- It happened before KryProbe was attached. At a system start, use [boot capture](kcrypto-boot-capture.md).
- A filter excludes it. The report says how many calls were left out.

## The BPF files are not the right ones

When `kryprobe doctor --versions` shows another path than [expected](deployment.md#where-the-files-are), or KryProbe refuses a
file because of its SHA-256, somebody or something changed the installation. Keep the output of
`kryprobe doctor --versions --json` and a copy of the file, find out why, and install the package again.

## Exit codes

They are in the [README](../README.md#exit-codes). An error message that does not help is a bug: please
[report it](https://github.com/mingulov/kryprobe/issues), with the output of `kryprobe doctor --json`.
