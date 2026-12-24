<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Quick start

KryProbe shows which programs use the crypto API of the Linux kernel, with
which algorithms and how often. This page goes from a download to a first
result. `VERSION` stands for the number of the release that you downloaded.

Reading saved files needs no privileges and no special kernel. A live
capture needs privileges and Linux 5.10 or newer (not 6.0) with BTF, for
example Debian 11, Ubuntu 22.04 or RHEL 9.
`kryprobe doctor` tells whether a host qualifies.

## 1. Install

| Download | Contents |
|---|---|
| `kryprobe-VERSION-1.x86_64.rpm`, `kryprobe_VERSION-1_amd64.deb` | Everything, and this manual. The best choice for most hosts. |
| `kryprobe-VERSION-linux-x86_64` | One static program file for a quick look. It cannot use `--workload-metadata`. |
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

`dnf` says that the package is not signed when `/etc/dnf/dnf.conf` has `localpkg_gpgcheck=1`, as security
guides for RHEL ask. Then add `--nogpgcheck` after the check above, or let your organisation sign the file
with its own key (`rpmsign --addsign`).

The packages start no service and grant no privileges. For the tarball:

```sh
tar -xzf kryprobe-vVERSION-linux-x86_64.tar.gz
cd kryprobe-stage
sudo sh packaging/install.sh --stage "$PWD/stage"      # --uninstall removes it
```

The installer needs `cmp`, and `--uninstall` needs `getcap` and `setcap`: package `libcap2-bin`
on Debian and Ubuntu, `libcap` on Fedora and RHEL. On RHEL and similar systems `sudo` does not
look into `/usr/local/bin`, so call `sudo /usr/local/bin/kryprobe` there, or take the RPM.

If you change from the tarball to a package, remove the old installation
first, with `sudo sh packaging/install.sh --uninstall`. Otherwise the shell still finds
the old program in `/usr/local/bin`. More: [installation and rights](deployment.md).

## 2. Look at an example

This needs no root and records nothing. The packages have a saved report of a computer with an
encrypted disk, IPsec and WireGuard ([the file](example.jsonl)):

```sh
kryprobe report /usr/share/doc/kryprobe/docs/example.jsonl
```

Add `--filter-origin ipsec`, `--all` or `--wide` to see what they change.

## 3. Look whether it can work

```sh
sudo kryprobe doctor
```

The last line must say `ready`. If not, it says what to do; see also
[this page](runbook.md). A computer that starts with Secure Boot can have a locked-down
kernel. KryProbe works in the lockdown mode `integrity`, which most distributions use, but
not in `confidentiality`.

## 4. See who uses what

```sh
sudo kryprobe report
```

Attaching to the kernel takes a few seconds, more on a small computer. After a minute, or
after Ctrl-C, a table appears:

```text
2026-12-24T11:13:44Z .. 2026-12-24T11:14:44Z
  KryProbe 0.11.0 on web1, kernel 6.12.0-264.el10.x86_64 x86_64, FIPS mode enabled
  51 calls, nothing is missing

  COMMAND  PID   ALGORITHM  KEY  OPERATION  RESULT  ORIGIN  CALLS  BYTES
  python3  4242  cbc(aes)   128  encrypt    ok      af_alg     50   3200
  python3  4242  cbc(aes)   -    alloc      ok      af_alg      1      0
```

- `ALGORITHM` is the kernel's name for it.
- `KEY` is the size of the key in bits. `xts` uses two keys, so 512 means AES-256. `?` means
  that KryProbe does not know it: the key was set before the capture and this kernel does
  not tell, or there are several keys, as in `authenc`. `-` means that there is no key.
- `RESULT` is `ok`, the name of an error such as `EBADMSG` (the data was changed or the key is
  wrong), or `queued`: the kernel finishes the call later, and KryProbe did not see its end.
- `ORIGIN` tells what made the calls: `af_alg` is a program that uses the kernel API,
  `dm-crypt` disk encryption, `random` the kernel's random number generator. See
  [where calls come from](call-origin.md).
- Work for the disk or the network often runs in a kernel thread such as `kworker`, or in
  a `(softirq)`, not in the program that asked for it.
- The kernel works in layers: `gcm(aes)` uses `ctr(aes)`. The table shows the outer
  calls, so that each operation counts once. `--all` shows the others too.

`--wide` adds the user, the service or container, the program path and the driver. `-v`
adds facts about the capture and about the drivers, such as the kernel module.

No rows? The API was not used in that time, or only in ways that KryProbe
[cannot see](#what-kryprobe-cannot-see). To produce a row, run `sudo modprobe algif_hash`
and then, during a capture:

```sh
sudo python3 -c 'import socket
s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET); s.bind(("hash", "sha256"))
c, _ = s.accept(); c.send(b"test"); print(c.recv(32).hex())'
```

## 5. Ask more exactly

```sh
sudo kryprobe run -- cryptsetup benchmark          # only this command and its children
sudo kryprobe watch --filter-comm curl             # a new table every 5 seconds
sudo kryprobe report --filter-origin dm-crypt --duration 5m
sudo kryprobe report --cgroup /system.slice/sshd.service
```

[All filters](commands.md#filters) also work for saved files.

## 6. Save and compare

```sh
sudo kryprobe report --json -o before.jsonl
# ... update the kernel, change a setting ...
sudo kryprobe report --json -o after.jsonl
kryprobe diff before.jsonl after.jsonl
kryprobe report after.jsonl --filter-result error
```

Reading files needs no privileges, and works on another computer. The format is
[made for programs](json.md). With `--interval 60s` a capture goes on
[for hours or days](interval-capture.md).

## 7. Without root

```sh
sudo kryprobe caps grant
kryprobe report
```

This gives the program file the capabilities `CAP_BPF` and `CAP_PERFMON`. Then **every**
user who may start it can record the whole system. An update replaces the file and
removes the capabilities, so repeat the command after each update. The installer of the
tarball runs it for you. `sudo kryprobe caps revoke` takes them away.

A capture as root shows more: only root can read the names of kernel functions. Without
them the column `ORIGIN` is `unknown` for all calls, and inner calls such as `ctr(aes)` for
`gcm(aes)` cannot be told from others, so one operation can count several times. The table
says so.

## 8. Check a policy

```json
{"version": 1, "rules": [
  {"id": "no-md5", "source": "kernel-crypto",
   "match": {"stage": "returned", "algorithm": "md5"}, "decision": "deny"}
]}
```

```sh
sudo kryprobe check --policy policy.json --duration 30s
```

Exit 10 means that a forbidden call was seen. Exit 3 means that none was seen; KryProbe
cannot prove that there was none, so this command never exits 0. See the
[policy guide](policy.md).

## What KryProbe cannot see

- **Calls before it was attached.**
- **Some functions of the crypto library.** Kernel code can call it directly, without the crypto
  API, as WireGuard does. Reports have a second table for these calls. KryProbe knows about 130
  functions; those that this kernel has and does not let it observe are named by `report -v`.
  Work on single blocks is left out, for example `aes_encrypt()`.
- **Crypto in hardware**, for example IPsec in a network card.
- **Crypto in programs** (OpenSSL and others) that never enters the kernel.
- **Functions that this kernel does not offer to probes.** `doctor` names them.
- **Requests that the kernel refuses before the crypto API.** Since Linux 7.3 it has a list of
  algorithms that ordinary users can have through `AF_ALG` (`/proc/sys/crypto/af_alg_restrict`).

Observation costs time, because the kernel does extra work for each call: see
[the measurements](kcrypto-support.md#missed-calls-on-busy-cpus).

Next: [all commands](commands.md), [kernel support](kcrypto-support.md),
[what the numbers mean](kcrypto-evidence.md), [installation and rights](deployment.md),
[when something does not work](runbook.md),
[boot capture](kcrypto-boot-capture.md), [random-number bursts](kcrypto-drbg-field-guide.md),
[older reports](older-reports.md), [what stays stable](versioning.md).
