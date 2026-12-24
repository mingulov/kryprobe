<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Installation and rights

The [quick start](kcrypto-quickstart.md) has the short way. This page has the details.

## Where the files are

| Installed from | Program | BPF files and helper |
|---|---|---|
| RPM or DEB | `/usr/bin/kryprobe`, a link into `/usr/lib/kryprobe/bin` | in `/usr/lib/kryprobe/bin` |
| archive | `/usr/local/bin/kryprobe`; `--prefix` changes it | beside the program |
| program alone | wherever you put it | the BPF files are inside. There is no helper, so `--workload-metadata` does not work |

The two BPF files are in the folder `kryprobe-bpf` beside the program: `kcrypto.bpf.o`, and
`kcrypto-lifecycle.bpf.o` for `--kcrypto-profile request-lifecycle`. An installation starts no service.

**From the archive to a package:** remove the old installation first, with
`sudo sh packaging/install.sh --uninstall` from the folder of the archive. Otherwise the shell still finds the old
program in `/usr/local/bin`.

## Rights

Reading saved files needs none. A capture needs root, or a program file with two capabilities:

```sh
sudo kryprobe caps grant       # CAP_BPF and CAP_PERFMON for the installed program
kryprobe caps status           # shows them
sudo kryprobe caps revoke      # takes them away
```

After that, **every user who can start the program can capture**, and sees the names of programs and services of all
users. Limit it with the permissions of the file when you do not want that.

- **Each update removes the capabilities,** because the kernel ties them to the file. Run `caps grant` again.
- Without root, the kernel hides the addresses of its functions. Then the origin of calls is unknown.
- `caps grant` works only for a file that nobody but root can change, in folders for which the same is true. For another
  file than the running program it needs `--bin FILE --force`.
- `--receipt FILE` writes down what was done. When it ends with an error, look with `caps status` whether the
  capabilities are there.
- In a container: start it with `--cap-add BPF --cap-add PERFMON`. In a rootless container it is not possible.

## Which BPF files are used

A released program accepts only the two BPF files that it was built with: it has their SHA-256. `kryprobe doctor --versions`
shows path and SHA-256 of both.

With root or capabilities, KryProbe takes them only from the folder beside the program. If they are missing or changed there,
it stops. The program alone uses those inside it. `KRYPROBE_BPF_DIR` and the current folder count only for
development, without rights.

## Update, go back, remove

Packages: with `dnf` or `apt`. For the archive:

```sh
sudo sh packaging/install.sh --stage "$PWD/stage"      # install, or replace an older version
sudo sh packaging/install.sh --uninstall               # with --prefix, if you used it before
```

The installer checks each file against the checksums of the archive before it copies anything. As root it also runs
`caps grant`, unless you give `--no-mint`. An ordinary user can install into a `--prefix` of their own with `--no-mint`.

It removes only files that it installed and that are unchanged. When it refuses, somebody changed a file: look at
it before you delete it. To go back to a version before 0.12, uninstall first.

`--destdir DIR` copies into another folder, for making a package.

## Kernel

Linux 5.10 or newer with type data (`/sys/kernel/btf/vmlinux`), but not 6.0: see the
[tested kernels](kcrypto-support.md#kernels-tested). KryProbe looks at what the kernel can do and not at its version, so an
older kernel with the needed parts works too, as on RHEL 9.

## Permanent use

KryProbe is no service, but it can run as one: see the [example unit](interval-capture.md). Its probes exist only as long
as its process, so nothing stays in the kernel after a crash.

`kryprobe boot units` writes two units that record a system start. They are off until you enable them: see
[boot capture](kcrypto-boot-capture.md).

Before you switch a remote computer to FIPS mode: `ssh` then refuses `ed25519` keys. Add an RSA or ECDSA key first.
