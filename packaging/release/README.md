<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# KryProbe release packaging

## Portable distribution, starting with 0.6.0

The normal read-only [portable qualification](../../.github/workflows/portable.yml)
builds one static x86-64 stage. The raw CLI, complete six-payload tarball, RPM
and DEB contain the same CLI bytes. The tarball/RPM/DEB also carry the BPF
objects and workload helper. The standalone CLI also embeds the two production
sensor objects and can use them on a qualifying host. Choose the full
distribution for the external workload helper or the dedicated spine self-test.
The separate license archive accompanies the raw ELF and the tarball; native packages
include their own notices. The old EL9/Debian 11 installation checks exercise
userspace and synthetic replay, not the target's kernel, BTF or privileges.

### Migrating a default tar installation to a native package

These are different installation roots. A native upgrade does **not** remove
or replace a tar install under `/usr/local`; a shell may still select the old
binary. Before changing anything, check `command -v kryprobe`, compare the
absolute binaries' `--version` and follow installed unit directives as well
as the interactive command. Preview freshly generated units in an empty
directory: `/usr/bin/kryprobe boot units --prefix /usr/lib/kryprobe --out-dir DIR`.
Only after choosing which installation to retain, use the **original tar
installer/receipt** to remove its default prefix, or the package manager to
remove the native package. Never remove both and never point the tar
uninstaller at a package-managed path. Refresh your shell's command cache
and regenerate any host units pointing to the previous install. Optional
initramfs deployments also require the [host-prefix and rollback checks](../../docs/kcrypto-dracut-module.md#install).
A stale initramfs is not changed by a package install.

**Only after separate owner approval** for a particular release: the owner
creates the tag and a **draft** release with no unrelated assets. Run the
read-only portable qualification on that exact tag and review/download the
candidate, or reproduce it independently. After checking the bundle use the
SHA-256 of its **whole SHA256SUMS file**, not a digest copied from an
unreviewed build. In a pull-request run the job may have checked out GitHub’s
synthetic merge commit rather than the submitted branch commit. Even when
the source trees match, their commit times can differ; the default package
timestamp comes from the actual checkout. Read the commit, tree and timestamp
in the job summary together with the build roots and tool/runner versions.
Rust dependency diagnostics and the development schema-drift locator can
embed absolute paths in the compiled host executables. For independent
rebuilds, use the same *physical* checkout and Cargo registry paths inside
separate clean machines/containers, not just the same commit and epoch.
Regular PR qualification may reuse the Cargo build cache; manual and
staging builds deliberately do not restore it. A green PR bundle qualifies the proposed change, but
does not replace the independent rebuilds of the final exact release input:

```sh
# From a trusted source checkout, using Python 3.9 or later; no release operations.
python3 -B packaging/release/check-portable-bundle.py vX.Y.Z ./dist "$REVIEWED_SUMS_SHA256"
```

The offline verifier needs only Python's standard library and never executes
the artifact. A minimal target image may have no Python; verify the same
bytes on a trusted machine before transferring them. The expected digest
must not be taken solely from the files being checked.

If the owner then explicitly chooses to stage that reviewed set, select
`stage-portable.yml` on **the tag**, not main, with `expect_sha256sums` set to
that digest. It checks successful exact-commit ordinary CI (all required
jobs), **rebuilds** using the same read-only qualification, installs the
packages on both baseline userlands again, and checks every byte against
the independently approved set. A changed compiler, distribution package,
build path, or artifact can cause a mismatch. Investigate it; do not just
replace the pin.

Only the final isolated job can attest and add assets to the existing draft.
Do not move the source tag or publish the draft while staging runs: the final
draft/target check and GitHub asset uploads are not one atomic operation.
It runs no repository scripts or downloaded payloads, checks the tag still
names the expected commit, refuses clobbering or deleting anything, and
compares downloaded draft assets byte-for-byte with the reviewed set. A
failed partial upload remains a draft; retrying with the same bytes verifies
existing assets and fills missing ones. Owner review/publication remains a
separate decision. The workflow never makes a tag or publishes a release.

## Check a download

```sh
sha256sum -c SHA256SUMS
gh attestation verify FILE --repo mingulov/kryprobe
```

The files of 0.5.1 and older were made with other tools. Those are in the source
of their tags.

### Portable x86-64 host payload

Install the locked toolchain's `x86_64-unknown-linux-musl` target with
`rustup target add x86_64-unknown-linux-musl`. From a checkout with the
normal BPF build prerequisites run:

```sh
packaging/build-release.sh --portable --dest /owned/empty-stage
```

This still rebuilds both production BPF objects and the spine object from
the checkout. Only the userspace Cargo invocation targets musl. All three
host executables must be x86-64 ELFs with loadable segments, no
`PT_INTERP`, and no `DT_NEEDED` entry. The existing byte-level object
checks and profile pins still apply. A lone portable CLI can resolve its two
embedded kernel sensors, replay captures, and run synthetic tests. A full
installation uses the trusted on-disk objects and adds the separate confined
workload helper and optional spine-test companion.
Static linking does **not** make a kernel implement BTF, hooks, BPF features
or permissions it lacks. It is not evidence that a specific RHEL 9 kernel
supports live capture. This option does not change or publish older assets.


### Building the native packages

Packages from a local or CI build are candidates, never a release by themselves.

On x86-64 Linux, install current `rpmbuild`/`rpm`, `dpkg-deb`, Python 3.11+,
readelf, the pinned Rust toolchain, and normal BPF build prerequisites. No
runtime package manager or glibc dependency is added to the CLI. Use a
trusted, current checkout. The installer executes the staged `doctor` while
verifying it; **do not use these commands against unknown stages**.

```sh
rustup target add x86_64-unknown-linux-musl
packaging/build-release.sh --portable --dest "$PWD/stage"
cargo vendor --locked --sync crates/bpf-kcrypto/Cargo.toml --sync crates/bpf-spine/Cargo.toml "$PWD/vendor" >/dev/null
python3 -B packaging/build-native.py --stage "$PWD/stage" --vendor "$PWD/vendor" --out "$PWD/artifacts"
(cd artifacts && sha256sum -c SHA256SUMS)
```

Output: one raw CLI, its redistributable notices archive, one RPM, one
DEB and their checksums. The native packages include all six stage files
and the notices. The standalone ELF and notices should be distributed
together; GitHub workflow artifact ZIPs may require `chmod +x` after
extraction. The bare CLI supports replay, synthetic tests, and resolution
of both built-in sensors for live kernel observation on qualified hosts.
Helper-dependent workloads and the separate spine test fixture need the
full distribution; see the single-binary details below. Native install provides `/usr/bin/kryprobe` pointing into
`/usr/lib/kryprobe/bin`; installs no service, starts no collector and
grants no file capabilities. Project and dependency licenses live under
`/usr/share/licenses/kryprobe`. The musl notice is the upstream
`musl-1.2.5/COPYRIGHT` (original tarball SHA-256
`a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`),
matching the pinned Rust target's bundled libc. Recheck that pin when
upgrading Rust. RPM packaging filters ONLY the spurious `rtld(GNU_HASH)`
dependency produced by ELF static-PIE classification and refuses any other
unexpected runtime dependency; it does not strip verified payload bytes.

[Portable CI](../../.github/workflows/portable.yml) installs, verifies the
six SHA-256 values, compares the standalone ELF, replays a synthetic
session and uninstalls on **AlmaLinux 9.0** (early RHEL 9-compatible
userspace, not RHEL certification) and **Debian 11** using frozen amd64
image manifests. These containers share a runner kernel. Compatibility
of live observation on a distributor's booted kernel requires separate
kernel, hook, BTF, privilege and loss verification. The existing native
target and privileged project CI are unchanged.

`SOURCE_DATE_EPOCH` defaults to the packaging checkout's commit time.
Native packages record that epoch and standard read-only notice permissions
(0644 files, 0755 directories) instead of inheriting toolchain metadata.
The native packager uses a 022 umask only in its own assembly process for
manuals and package scaffolding. Neither rule changes notice contents,
staged runtime payloads, nor the invoking shell's umask. Repeatability of
packaging *the same staged bytes* is distinct from reproducibility of
rebuilding the whole Rust/BPF toolchain. This workflow
uploads unsigned review candidates as Actions artifacts, never GitHub
release assets. Publishing, signing/attestation and tagging remain
separate owner decisions.


### Portable single-binary sensor discovery

The portable x86-64 executable includes the same two **profile-bound, SHA-256
verified** kernel-crypto sensor objects as the packages. With just the CLI,
`doctor --versions --json` exposes their source as `embedded`, their actual
object name and digest, and `path: null`. They are loaded from memory, not
written to a cache. This does not grant BPF permissions or replace kernel
hook/BTF qualification. A real package installation continues to use its
normal file-backed objects and reports their paths. An adjacent
`kryprobe-bpf` directory (even incomplete) or an explicit, effective
`KRYPROBE_BPF_DIR` selects normal filesystem lookup, not the embedded
fallback. Elevated processes never trust the environment or CWD. Developer
and legacy builds keep their previous behavior.

The full distribution is still necessary when requesting features that need an
external process: the isolated workload metadata helper, and the separate
spine fixture/object for the dedicated live spine self-test. The standalone
CLI does not implicitly download, install or execute helpers.
