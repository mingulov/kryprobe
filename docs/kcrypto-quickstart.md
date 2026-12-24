<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Quick start

KryProbe shows which programs use the crypto API of the Linux kernel, with
which algorithms and how often. This page goes from a download to a first
result. `VERSION` stands for the release that you downloaded, for example
`0.9.0`.

Reading saved files needs no privileges and no special kernel. A live
capture needs privileges and Linux 5.10 or newer (not 6.0) with BTF, for
example Debian 11, Ubuntu 22.04 or RHEL 9.
`kryprobe doctor` tells whether a host qualifies.

## 1. Install

| Download | Contents |
|---|---|
| `kryprobe-VERSION-1.x86_64.rpm`, `kryprobe_VERSION-1_amd64.deb` | Everything, and this manual. The best choice for most hosts. |
| `kryprobe-VERSION-linux-x86_64` | One static program file for a quick look. It cannot use `--workload-metadata` or `selftest bpf`. |
| `kryprobe-vVERSION-linux-x86_64.tar.gz` | Everything, with an installer for `/usr/local` and the dracut module for [boot capture](kcrypto-dracut-module.md) |

Check the download, then install it:

```sh
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify kryprobe-VERSION-1.x86_64.rpm --repo mingulov/kryprobe
sudo dnf install ./kryprobe-VERSION-1.x86_64.rpm       # Fedora, RHEL and similar
sudo apt install ./kryprobe_VERSION-1_amd64.deb        # Debian, Ubuntu
```

The attestation shows that GitHub Actions built the file from this repository.
A checksum from the same page shows only that the download is complete. The
packages have no OpenPGP signature, so `rpm -U` of RPM 6 refuses them; use
`dnf`, or `rpm -U --nosignature` after the check above.

The packages start no service and grant no privileges. For the tarball:

```sh
tar -xzf kryprobe-vVERSION-linux-x86_64.tar.gz
cd kryprobe-stage
sudo sh packaging/install.sh --stage "$PWD/stage"      # --uninstall removes it
```

The installer needs `cmp`, `getcap` and `setcap`, which only very small systems
and container images lack.

If you change from the tarball to a package, remove the old installation
first. Otherwise `/usr/local/bin/kryprobe` stays first in the search path; see
[the packaging guide](../packaging/release/README.md#migrating-a-default-tar-installation-to-a-native-package).

## 2. Try it without privileges

```sh
kryprobe selftest synthetic --out demo.jsonl
kryprobe report demo.jsonl
```

This writes and reads a scripted session of 18 records. It has no end record,
so the summary says `verdict: missing`. Nothing on your host was observed.

## 3. Give it privileges

A live capture needs the capabilities `CAP_BPF` and `CAP_PERFMON`. Either run
it with `sudo`, as below, or grant them once to the program file:

```sh
sudo kryprobe token mint
kryprobe token status
```

Then **every** user who may start the program can capture without `sudo`. An
update replaces the file and removes the capabilities, so repeat the command
after each update. The tarball installer runs it for you.

A capture with `sudo` shows more: only root can read the names of kernel functions,
so without it the column `ORIGIN` below is `unknown` for all calls.

```sh
sudo kryprobe doctor
```

The last line must be `verdict: ready`. If it is not, the `next:` line says
what to do. See also the [runbook](runbook.md). A computer that starts with Secure
Boot can have a locked-down kernel. KryProbe works in the lockdown mode `integrity`,
which most distributions use, but not in `confidentiality`.

## 4. See who uses what

```sh
sudo kryprobe report --system --interval 10 --duration 60
```

Attaching to the kernel takes a few seconds, more on a small host. Then a
table appears every 10 seconds:

```text
2026-12-23T18:24:13Z .. 2026-12-23T18:24:18Z  681 calls
  COMMAND  FAMILY    ALGORITHM  DRIVER         OPERATION  RESULT  ORIGIN  CALLS  BYTES
  python3  ahash     sha256     sha256-lib     digest     ok      af_alg    227  14528
  python3  shash     sha256     sha256-lib     digest     ok      af_alg    227  14528
  python3  skcipher  cbc(aes)   cbc-aes-aesni  encrypt    ok      af_alg    227  14528
```

- `ALGORITHM` is the kernel's name for the algorithm, `DRIVER` the
  implementation that was used.
- `FAMILY` is the part of the kernel API: `skcipher` ciphers, `aead`
  authenticated ciphers, `ahash` and `shash` hashes, `akcipher` public keys,
  `rng` random numbers.
- One request can give two rows, because the kernel uses one part of the API
  through another. Above, 227 digests were requested, not 454. Do not add rows.
- `ORIGIN` tells what made the calls: `af_alg` is a program that uses the kernel
  API, `random` the kernel's random number generator, `dm-crypt` disk
  encryption. See [Where calls come from](call-origin.md).
- `RESULT` `queued` means that the kernel finishes the call later. KryProbe
  did not see the end of it.
- Work for the disk or the network often runs in a kernel thread such as
  `kworker`, not in the program that asked for it.

No rows? The API was not used in that time, or only in ways that KryProbe
[cannot see](#what-kryprobe-cannot-see). To produce a row, run
`sudo modprobe algif_hash` and then:

```sh
sudo python3 -c 'import socket
s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET); s.bind(("hash", "sha256"))
c, _ = s.accept(); c.send(b"test"); print(c.recv(32).hex())'
```

To run for days and write JSON lines to a file, see
[Capture for hours or days](interval-capture.md).

## 5. Take one detailed report

```sh
sudo kryprobe report --system --duration 30
sudo kryprobe report --system --duration 30 --format json --out report.json
```

**These commands normally exit with 3 and say `PARTIAL`.** That is not an
error. The API-return view cannot show that every call was delivered or
finished, and says so with `capture-integrity,completion`. More names than
these two, `interrupted`, or a line `MISSED` mean that this capture missed
more than usual.

| Line | Meaning |
|---|---|
| `TOTAL(api-returns)` | Calls of all algorithms together |
| `FENCE quiescent` | No probe was running when the counters were read |
| `KH TGID COMM UID CALLS OP ALGORITHM ORIGIN` | Callers: process ID, thread name, user ID, what they called, and [where the calls come from](call-origin.md). `KH` identifies the row of the first table |
| `ORIGIN of calls` | The calls of all callers by origin |
| `MISSED` | The counts or the rows are too low, and why. When the kernel skipped probe runs, see [Missed calls on busy CPUs](kcrypto-support.md#missed-calls-on-busy-cpus) |
| `WINDOW` | Requested and actual time. It begins when all hooks are attached |

Lines on stderr that start with `kryprobe:` are progress and diagnostics.
[JSON output](json.md) describes the fields of the other formats.

To compare a known workload with its counts, let KryProbe prove first that it
is counting. It issues 32 test digests of its own:

```sh
sudo kryprobe report --system --duration 30 --require-ready --session-out session.json
```

Start the workload after the line `kryprobe: live canary=32/32`, not after a
fixed delay. If the digests are not all seen, the command gives the reason and
exits 4. `report session.json` checks the saved session and prints it as JSON.

Since Linux 7.3 the test digests need root, because the kernel keeps SHA-256
through AF_ALG for privileged processes (`/proc/sys/crypto/af_alg_restrict`).
The capabilities of step 3 are not enough there: the command says
`canary_alg_refused`.

## 6. Calls for each cgroup or container

```sh
sudo kryprobe report --system --duration 30 --group-by cgroup
sudo kryprobe report --system --duration 30 --group-by cgroup --format workload-json --out workload.json
kryprobe report workload.json
sudo kryprobe report --system --duration 30 --filter-cgroup-id 4021
```

The rows name the cgroup by its number, which is the inode number of its
directory (`stat -c %i /sys/fs/cgroup/system.slice`). Take the number for
`--filter-cgroup-id` from a report. The table then has only the calls of that
cgroup, and its last line compares them with the whole system. A saved report can be
read later on another host, also when the containers are gone.

KryProbe does not guess container names. They come from a file that you pass
with `--workload-metadata`; the [field guide](../schemas/workload-metadata-v1.md)
has its format. If names are missing, the report says why:

- `metadata: unavailable (no_principal)`: the capture ran as root. The file is
  read only for an ordinary user, so use the capabilities of step 3 and no
  `sudo`.
- `metadata: unavailable (helper_refused)`: the program
  `kryprobe-workload-helper` is missing or was refused. It is part of the
  packages and the tarball.
- All rows `unresolved`, and `metadata=partial`: the file is for another host
  or another boot. `kernel_identity.known` must be the output of
  `printf '%s/%s\n' "$(cat /proc/sys/kernel/osrelease)" "$(cat /proc/sys/kernel/random/boot_id)"`
  on the capture host. It changes with every boot.
- `stale`: the entry is not valid for the whole time of the capture. The row
  shows the container ID with this mark, and its calls are not counted for that
  container.

## 7. Check a policy

```yaml
version: 1
rules:
  - id: no-md5
    source: kernel-crypto
    match: {stage: returned, algorithm: md5}
    decision: deny
```

```sh
sudo kryprobe check --system --policy policy.yaml --duration 30
```

Exit 10 means that a forbidden call was seen. Exit 3 means that none was seen;
KryProbe cannot prove that there was none, so a live check never exits 0.
See the [policy guide](policy.md).

## What KryProbe cannot see

- **Calls before it was attached.**
- **Kernel code that uses the crypto library directly**, without the crypto
  API. WireGuard is the best-known example.
  `sudo kryprobe library-counts --system --duration 10 --all --format text`
  counts such calls, without callers. It needs root; the capabilities of step 3
  are not enough. See
  [its rules](decisions/ADR-0016.md), and do not add these counts to a report.
- **Crypto in hardware**, for example IPsec offloaded to a network card.
- **Crypto in programs** (OpenSSL and others) that never enters the kernel.
- **Functions that this kernel does not offer to probes.** The report and
  `doctor` name them.

Observation costs time: the kernel does extra work for each call. The
[measurements](kcrypto-support.md#p9-measured-performance-and-first-release-limits-t14)
of v0.1.0 show 18 to 26 percent less throughput for 4 KiB requests and 3 to 11
percent less for 1 MiB requests.

Next: [all commands](commands.md), [kernel support](kcrypto-support.md),
[what the numbers prove](kcrypto-evidence.md), [deployment](deployment.md),
[boot capture](kcrypto-boot-capture.md),
[random-number bursts](kcrypto-drbg-field-guide.md).
