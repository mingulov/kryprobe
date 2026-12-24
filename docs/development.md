<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Work on KryProbe itself

[Architecture](architecture.md) shows the parts, [decisions](DECISIONS.md) says why they are so,
and [`AGENTS.md`](../AGENTS.md) has the rules for changes.

## Build and test

You need Linux on x86-64, `rustup` and `bpf-linker`; no clang. The versions are in
[pins](dependencies/pins.md).

```sh
cargo xtask build --bpf        # the programs that run in the kernel; the tests need them
cargo xtask build              # the program
cargo xtask check              # what a change must pass: format, clippy, documentation, tests
python3 -B -m unittest discover -s tests/release
KRYPROBE=$PWD/target/debug/kryprobe python3 -B -m unittest discover -s tests/offline_review
```

`xtask check` does more than `cargo test`: it also compares the version of the compiler and checks
that only `kryprobe-privilege` talks to the kernel. Each checkout needs its own `target`.

None of this needs root. A change in behaviour comes with a test that fails without it.

**Expected outputs** are in `tests/goldens` and `tests/fixtures`. When a change alters them on
purpose, run the test once with `KRYPROBE_UPDATE_GOLDENS=1`. It writes the new file and still fails.
Read the difference, then run it again.

## Tests that need root

```sh
scripts/root-tests.py                  # all, 10 to 15 minutes
scripts/root-tests.py canary_gate      # those with this text in the name
```

These are the tests with `#[ignore]`. They attach to the running kernel and compare its counts with
traffic of a known size, so nothing else on the machine should use BPF or kernel crypto meanwhile. A
virtual machine is best. The script builds as you and runs only the tests with `sudo`. The outputs are
in `target/root-tests`.

A test that lacks something prints `SKIP (env-gated): TEST requires THING`. In CI only the tests in
`MAY_SKIP` of that script may do so, and `--allow-skips` accepts all. The script never
installs anything. The things are:

| Name in the message | What it is |
|---|---|
| `bpftrace` | the package `bpftrace`; it counts beside KryProbe |
| `digest-emitting-kernel-shape` | a kernel that hashes short data through the digest functions; RHEL 9 does not |
| `nogroup` | the group of this name; Fedora has none |
| `keyutils-working-pkey` | `keyctl` and `openssl`, and a kernel in which all four RSA operations of `keyctl` work |
| `keyutils-and-ENOSYS-pkey-decrypt` | the same tools, and a kernel that has no decryption with RSA keys |
| `afalg-hash-sha256`, `afalg-rng-std`, `afalg-aead-gcm` | sockets of the type `AF_ALG` for `sha256`, `stdrng` and `gcm(aes)` |
| `validated-digest-hook` | a kernel in which `crypto_ahash_digest` can be observed |
| `owner-pcspkr-module` | a signed `pcspkr.ko` in `KRYPROBE_PCSPKR_KO`, which must not be loaded yet |

`sudo python3 tests/intervals/live.py PROGRAM` tests a whole program with a load of known size. The
workflow `kernels` does that in virtual machines with old and new kernels.

`sh tests/boot/run.sh IMAGE FILES LOG` starts a virtual machine that records its own boot, as the page on the
[dracut module](kcrypto-dracut-module.md) describes. CI does it for each release.

## Variables for builds and tests

| Variable | Meaning |
|---|---|
| `KRYPROBE_ALLOW_UNPINNED=1` | a debug build may load BPF files as root that it does not know |
| `KRYPROBE_PIN_OBJECTS` | the BPF files that the program will accept, as `NAME=SHA256,NAME=SHA256` |
| `KRYPROBE_REQUIRE_PINS=1` | the build fails without them; for releases |
| `KRYPROBE_UPDATE_GOLDENS=1` | write expected outputs anew |

A release build always refuses files that it does not know. As root, every build takes them only from
the directory `kryprobe-bpf` beside the program: see [deployment](deployment.md).

## Formats

Each format has a `schema` of its own ([list](versioning.md#all-formats)). A new field that an old reader can
skip does not change it. When an old reader could misunderstand the new form, the format gets a new
name beside the old one; a released name never changes its meaning. The sensor and the program use the
number `ABI_VERSION` between them, and it must be equal.

## Making a release

1. `scripts/new-version.sh X.Y.Z` sets the version. Write `docs/releases/vX.Y.Z.md` and a section of
   `CHANGELOG.md`.
2. Open a pull request from a branch `release/vX.Y.Z`: that tests all kernels, not only three. Merge it when
   everything is green, also the checks that are not required, and wait for the run of `ci` on `main`.
3. `scripts/release.sh X.Y.Z` tests all kernels and a boot, and makes the tag and a draft with all files.
   GitHub builds them twice, and both must be the same.
4. Read the draft and publish it. Never move a published tag.

**When only dependencies or tools changed,** that is all. A new Rust version is such a change; new style rules
of it do not fail the checks.

**When own code changed,** also do this by hand before step 3 and write the result into the release notes:

- `tests/intervals/live.py --busy PROGRAM` on each kernel in [kernel support](kcrypto-support.md#kernels-tested),
  for example with `virtme-ng`;
- the same on RHEL 9 and 10 in FIPS mode, with the RPM of the pull request;
- the new version reads files of the last one, and the last one reads new files or refuses them clearly;
- somebody who did not write the change reads it and tries to break it.

More: [how packages are made](../packaging/release/README.md) and [versions](versioning.md).
