<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Packages of a release

[How to make a release](../../docs/development.md#making-a-release) is on another page. This one says what the
files are and how to build them yourself.

| File | Content |
|---|---|
| `kryprobe-V-linux-x86_64` | the program alone, with both BPF files inside. It lacks the helper for `--workload-metadata` |
| `kryprobe-vV-linux-x86_64.tar.gz` | program, helper, BPF files, `install.sh` and units |
| `kryprobe-V-1.x86_64.rpm`, `kryprobe_V-1_amd64.deb` | the same under `/usr/lib/kryprobe`, with `/usr/bin/kryprobe` |
| `kryprobe-V-licenses.tar.xz` | licenses for the program alone and the archive; the packages contain them |
| `SHA256SUMS` | checksums of the other files |

The programs are static, need no library of the system, and are the same bytes in all files. The packages start no service, run no
scripts and grant no capabilities.

## Check a download

```sh
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify FILE --repo mingulov/kryprobe
```

The files of 0.5.1 and older were made with other tools. Those are in the source
of their tags.

## Build them

You need Linux on x86-64, `rustup`, `rpmbuild`, `dpkg-deb`, `readelf`, Python 3.11 or newer, and what
[a normal build](../../docs/development.md) needs. Use only a checkout that you trust: the scripts run what they build.

```sh
packaging/build-release.sh --portable --dest "$PWD/stage"
cargo vendor --locked --sync crates/bpf-kcrypto/Cargo.toml "$PWD/vendor" >/dev/null
python3 -B packaging/build-native.py --stage "$PWD/stage" --vendor "$PWD/vendor" --out "$PWD/artifacts"
(cd artifacts && sha256sum -c SHA256SUMS)
```

To get the same bytes as a release, use its commit, the same folders for the checkout and for Cargo, and the same
versions of the tools. The release text lists them under "Built with", from 0.12 on.

`packaging/release/check-portable-bundle.py vV DIR SHA256` checks that a folder has exactly these files. `SHA256`
is that of `SHA256SUMS`, and must not come from the same folder.

## What GitHub does

- [portable.yml](../../.github/workflows/portable.yml) builds the packages in each pull request that can change them, installs
  and removes them on AlmaLinux 9.0 and Debian 11, and replays a saved report there. That tests the programs, not
  the kernels of these systems.
- [stage-portable.yml](../../.github/workflows/stage-portable.yml) runs on a tag. It builds again, without a cache, and compares with
  the checksum that it was given. Only its last job can write: it attests the files and adds them to the draft.
  It replaces nothing and publishes nothing. When the checksums differ, find out why; do not just use the new one.
