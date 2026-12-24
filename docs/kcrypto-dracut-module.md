<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Boot capture in the initramfs (dracut module 87kryprobe)

On a host with an encrypted root, the disk is unlocked inside the
initramfs, before any unit of the installed system runs. The
[boot capture](kcrypto-boot-capture.md) unit alone starts too late to
see that. This dracut module puts the same capture into the initramfs.

Tested on RHEL 10.3-compatible Rocky Linux 10.3: kernel 6.12, dracut
107, systemd 257, LUKS2 root. Other distributions are not supported in
v0.5.0.

## What it does

1. systemd starts `kryprobe-boot.service` in the initramfs. The capture
   attaches, runs its counted 32-digest canary and declares itself live.
2. Only then does systemd set up encrypted devices. The unit runs before
   `cryptsetup-pre.target`, and every generated `systemd-cryptsetup@…`
   unit starts after that target.
3. The capture records until the initramfs hands over to the real root,
   however long the passphrase takes (at most an hour). It then writes
   its evidence to
   `/run/kryprobe/boot/<boot-id>/`. The handover waits for that (at most
   15 seconds).
4. `/run` survives the handover, so the real root can store the evidence
   under `/var/lib/kryprobe/boot/<boot-id>/`.

Boot continues on every failure. If the capture is not live within 30
seconds, systemd kills it, unlocks the disk as usual, and the evidence
directory holds an explicit failure receipt.

**Cost:** attaching delays the passphrase prompt on every boot, and writing the
evidence delays the handover. In a test machine with RHEL 10.3 and 2 CPUs these
took 1 and 3 seconds.

## Install

Choose the host layout deliberately. Native packages do not install the dracut
module or change boot configuration. Use the module and update helper from
the **matching full tarball or source**. For a native RPM/DEB install use
`/usr/lib/kryprobe` as the build-host prefix. For a default tar install use
`/usr/local`. Paths **inside the initramfs** stay at `/usr/local` in both
cases; do not rewrite the module's unit.

On a supported dracut host, if explicitly opting in with the native package,
put this line in a root-owned `/etc/dracut.conf.d/90-kryprobe-prefix.conf`:

```sh
export KRYPROBE_PREFIX=/usr/lib/kryprobe
```

Using a persistent drop-in matters: an environment variable supplied to a
single rebuild does not select the package at the next kernel upgrade.
[dracut 107 sources these drop-ins before loading modules](https://github.com/dracut-ng/dracut/blob/107/dracut.sh#L939-L951).
Remove or update this drop-in if switching back to a tar installation.
For the default tar layout no drop-in is required. From a trusted, verified
full tarball, run `sh packaging/install.sh --stage ./stage` from its extracted
root first, as root, if its payload is not already installed. Do **not** run
the tar installer for an RPM/DEB installation.

As root, from the matching full tarball or source tree:

```sh
cp -r packaging/dracut/87kryprobe /usr/lib/dracut/modules.d/
sh packaging/dracut/update-initramfs.sh add

# Store the evidence on every boot. Choose ONE host generator:
# native package:
/usr/bin/kryprobe boot units --prefix /usr/lib/kryprobe --out-dir /etc/systemd/system
# default tar instead:
# /usr/local/bin/kryprobe boot units --prefix /usr/local --out-dir /etc/systemd/system
systemctl daemon-reload
systemctl add-wants multi-user.target kryprobe-boot-persist.service
```

Do **not** enable `kryprobe-boot.service` in the real root as well. It
would find the evidence of the initramfs run, refuse to mix the two, and
show up as a failed unit.

`update-initramfs.sh` builds the new image beside the current one, checks
it, and only then renames it into place. A failed build changes nothing.
It refuses to run unless another boot entry (normally the rescue entry)
exists that does not use the image being replaced, and whose kernel and
images are there and can be listed. It cannot tell whether that entry
boots; try it once before you start. The script keeps the first image
without KryProbe as `/boot/initramfs-<version>.img.pre-kryprobe`. It never replaces
that copy: after a host change that the image needs, such as a new storage
driver, delete the copy before the next `add`.

Once the module directory is installed, dracut also includes it when it
builds images for new kernels. It never goes into kdump images: a crash
kernel must save the dump, not wait for a capture.

## Check a boot

```sh
D=/var/lib/kryprobe/boot/$(cat /proc/sys/kernel/random/boot_id)
(cd "$D" && sha256sum -c SHA256SUMS)
cat "$D/service-result.txt" "$D/timing.json"
kryprobe report "$D/session.json"
journalctl -b -o short-monotonic | grep -E 'kryprobe: live|systemd-cryptsetup@'
```

A good boot shows `SERVICE_RESULT=success` and `SYNTHESIZED=0`, a
`live_since_ns` in `timing.json`, and a `kryprobe: live canary=32/32`
journal line before `Starting systemd-cryptsetup@…`. The session says
`interrupted` with stop reason `sigterm`. That is the normal end here: the
handover stops the capture, and the evidence is complete up to that point.

The journal can also have the line `Failed to start kryprobe-boot-persist.service:
Unit kryprobe-boot-persist.service not found`, just before the change to the
installed system. This is harmless: the unit exists only in the installed system,
and `multi-user.target` starts it there.

`SYNTHESIZED=1` means the capture left no session and the receipt was
written for it. The
[failure table](kcrypto-boot-capture.md#failure-semantics) lists the
cases.

## Recover

If a boot with the new image fails, pick the rescue entry in the GRUB
menu, then restore the kept image. A kernel installed after the module has
no kept image; run `update-initramfs.sh remove <version>` for it instead.

```sh
cp /boot/initramfs-<version>.img.pre-kryprobe /boot/initramfs-<version>.img
```

## Remove

```sh
sh packaging/dracut/update-initramfs.sh remove
```

Then delete `/usr/lib/dracut/modules.d/87kryprobe`, the
`multi-user.target.wants` link of `kryprobe-boot-persist.service` and the
two unit files in `/etc/systemd/system`. Remove the optional native-prefix
drop-in if you created it. Rebuild any other kernel's image
with `update-initramfs.sh remove <version>`. Once the host has booted
without KryProbe, delete the leftover `/boot/*.pre-kryprobe`. Stored evidence under
`/var/lib/kryprobe/boot/` stays until you delete it.

## What is in the image

| Path | Content |
|---|---|
| `/usr/local/bin/kryprobe` | the CLI and the shared libraries it needs |
| `/usr/local/bin/kryprobe-bpf/kcrypto.bpf.o` | the API-return BPF object |
| `/etc/systemd/system/kryprobe-boot.service` | the capture unit |
| `/etc/systemd/system/initrd.target.wants/kryprobe-boot.service` | its enablement link |

The unit equals `packaging/systemd/kryprobe-boot.service` except for its
header, `WantedBy=initrd.target` and the longer window; a test compares
them. The module adds
no kernel modules. The canary needs the kernel's AF_ALG hash interface,
which is built into RHEL 10 kernels (`CONFIG_CRYPTO_USER_API_HASH=y`).
The build stops if any part of the payload is missing.
