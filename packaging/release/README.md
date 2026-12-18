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
Regular PR qualification may reuse the Cargo build cache; manual builds do
not restore it. A green PR bundle qualifies the proposed change, but does not
replace the independent rebuilds of the final exact release input:

```sh
# From a trusted source checkout, using Python 3.9 or later; no release operations.
python3 -B packaging/release/check-portable-bundle.py vX.Y.Z ./dist "$REVIEWED_SUMS_SHA256"
```

The offline verifier needs only Python's standard library and never executes
the artifact. A minimal target image may have no Python; verify the same
bytes on a trusted machine before transferring them. The expected digest
must not be taken solely from the files being checked.

If the owner separately authorizes staging, select `stage-portable.yml` on
the **reviewed control branch**, not the release tag. Select the branch at
the reviewed workflow commit and supply:

- `release_tag`: the existing `vX.Y.Z` tag;
- `expected_release_commit`: the exact full commit SHA that tag must name;
- `qualification_run_id`: one of the reviewed, successful original manual
  **Portable x86-64 packages** runs for that commit, while its artifact is retained;
- `expect_sha256sums`: the independently reviewed complete manifest digest.

The control branch does not change the release tag or rebuild its packages.
Read-only jobs check the tagged source's version, successful ordinary main CI
on that exact commit, and the source, workflow, successful attempt and
immutable artifact ID of the chosen qualification. They compare the closed
artifact set byte-for-byte through the reviewed manifest before relaying it
in the staging run. Prefer a new read-only exact-source qualification if
the chosen artifact expired; independently verify the pin rather than
changing it to accept a mismatch.

Only the final job can see and write the unpublished draft. It does not
check out or execute the source or payload. It rechecks the live tag,
existing draft and transported bytes, then makes a signed **promotion**
attestation that binds the source commit, original qualification run and
artifact, and reviewed pin. This is not a claim that the control workflow
built the bytes. Consumers can verify the artifact signature with:

```sh
gh attestation verify <file> --repo mingulov/kryprobe \
  --predicate-type https://github.com/mingulov/kryprobe/attestations/portable-promotion/v1
```

Do not move the source tag, replace the draft, or publish it while staging
runs: GitHub's final checks and uploads are not atomic. The writer does
not overwrite or delete assets, and reads each asset back to check equality.
A failed partial upload remains a draft; restarting with the same reviewed
bytes verifies existing assets and fills missing ones. Staging does not
create tags, create drafts, or publish releases.

## Six-file GNU-host packages: v0.5.0 and v0.5.1

`.github/workflows/package.yml` builds the package in a pinned Fedora
container, attests it, and uploads it to the GitHub release of the tag.
First build the same package locally and test that one:

```sh
mkdir out
podman run --rm -v "$PWD/packaging/release:/tools:ro,Z" -v "$PWD/out:/out:Z" \
  registry.fedoraproject.org/fedora@sha256:57d4f87ae32f4a6a5c6bbde6968ec40e5a1d1d853f03b0d6fc6788198410634b \
  bash /tools/container-build.sh vX.Y.Z /home/user/kryprobe /out
sha256sum out/*.tar.gz
```

Create a draft GitHub release, start the workflow with that checksum, and
publish the draft when the workflow has finished. It uploads nothing if its
own build differs:

```sh
gh workflow run package.yml --ref vX.Y.Z -f tag=vX.Y.Z -f expect_sha256=<sha256>
```

The tag v0.5.0 is older than this workflow, so it was built with
`--ref main` and with the source path of the tested build. A Fedora update
of gcc or glibc changes the bytes; build and test again if that happens.

Users check a download with
`gh attestation verify <file> --repo mingulov/kryprobe`.

The rest of this page is about the older four-file releases, which
`release.yml` publishes.

# Four-file releases

One schema-2-only releaser for any `vX.Y.Z` tag:
`packaging/release/release.py` derives stage and asset names
(`kryprobe-vX.Y.Z-*`), the notes path (`docs/releases/vX.Y.Z.md`, which
must exist in the pinned source) and the pins filename from `--tag`.
There are no per-version code copies.

The release consumes an exact source commit, staged payloads, and
vendored dependency sources with their notices. It produces five files:
the binary archive, corresponding source archive, release notes, manifest,
and `SHA256SUMS`. No measurement telemetry or VM files enter either archive.

Safety properties, enforced for every tag: schema-2 pins-shape
validation including `release == tag version`; exact source
commit/tree enforcement; untrusted-staging archive guards
(`archive_guard.py`, shared); deterministic double-build byte
comparison; an installed-consumer check including the release version;
portable-notes link resolution against the pinned source; readback
discipline on every delivered byte. Raw measurement evidence is never
a release asset or staging input (ADR-0012); unexpected staging files
are refused and the pipeline never auto-deletes stray draft assets —
the operator cleans the draft.

## Pins files: data, not code

Each release carries exactly one pins file with its measured values,
under one shared schema (`kryprobe/release-pins-2`: exact source
commit/tree, four payload digests, vendor-tree count and hash):

- `packaging/release-pins-<ver>.json` — the pins file for release
  `<ver>`, dotted to match the tag, archive and notes names (`vX.Y.Z`,
  `kryprobe-vX.Y.Z-*`, `vX.Y.Z.md`) without ambiguity. `release.py`
  enforces the mapping, so a mislabeled or cross-release pins file is
  refused before anything else.

A pins file in the source commit is always a null template: a Git commit
cannot contain its own hash. Filled pins land later on a pins-only
descendant commit (below), never in the source commit itself.
`release.py` refuses null pins, so a bootstrap pins file can never
assemble or publish — and any tag without valid schema-2 pins is
refused outright, with no version-specific code.

The older `packaging/release-pins.json` and
`packaging/release-pins-v020.json` files are preserved historical data
records only; the schema-2-only releaser refuses them.

## Prepare inputs locally

Use an owned scratch directory and a clean source commit. Generate dependency
sources from all three lockfiles (network access may be needed to download
lockfile-pinned crates):

```sh
scratch=/owned/empty-release-scratch
mkdir -p "$scratch/tmp"
cargo vendor --locked \
  --sync crates/bpf-kcrypto/Cargo.toml \
  --sync crates/bpf-spine/Cargo.toml "$scratch/vendor"
python3 -B packaging/release/make-notices-v020.py \
  --vendor "$scratch/vendor" --out "$scratch/notices"
```

Review `notices/README.md`, the copied license files, and the vendor
inventory. The Aya MIT text shipped with the release tooling has SHA-256
`71f5b27660dcd9b566402a9fb724b04453d6da50a46c5e165c32147b2405a5cb`;
its four source commits are checked by `make-notices-v020.py`. The
corresponding r-efi notice comes from each vendored crate's `AUTHORS`.

Note: `make-notices-v020.py` is version-agnostic code with a versioned
name; renaming it is a pending owner decision. Do not add new
per-version copies — extend this one tool.

Build the payload in the assigned source checkout with its own target/tmp
directories. `build-release.sh` creates the stage manifest v3 and checks
the CLI's named BPF pins:

```sh
CARGO_TARGET_DIR="$scratch/host-target" TMPDIR="$scratch/tmp" \
  mise exec -- packaging/build-release.sh --dest "$scratch/stage"
```

(Where mise provides no cargo, run `packaging/build-release.sh` with a
cargo on `PATH` instead.) The stage producer requires an existing empty
`tmp` directory. Package the two **input** tarballs under their fixed top
directory names with `VER` set to the release (e.g. `VER=0.4.0`). These
tarballs are untrusted until `release.py` validates every member and the
reviewed pins:

```sh
mkdir -p "$scratch/staging"
python3 -B - "$scratch" "$VER" <<'PY'
from pathlib import Path
import sys, tarfile
root = Path(sys.argv[1])
ver = sys.argv[2]
names = (
    (f"kryprobe-v{ver}-stage-linux-x86_64", (("stage", "."),)),
    (f"kryprobe-v{ver}-stage-source",
     (("vendor", "vendor"), ("notices", "LICENSES/dependencies"))),
)
for top, inputs in names:
    with tarfile.open(root / "staging" / (top + ".tar.gz"), "w:gz") as tar:
        for source, dest in inputs:
            arcname = top if dest == "." else top + "/" + dest
            tar.add(root / source, arcname=arcname)
PY
```

After source and payload qualification, derive and independently review
the source commit/tree, all four payload SHA-256 values, and the
vendor/notice file count and canonical listing hash
(`sha256  relative-path\n` lines sorted by path). Commit **only** the
filled `packaging/release-pins-<ver>.json` on a descendant of the frozen
source commit. Keep this pins commit distinct from the source tag.
`release.py` requires the source checkout to match those exact source
pins, and the release workflow checks that the descendant changes only
the pins file. The corresponding source archive includes
`RELEASE-PINS.json` with the actual reviewed values.

Run the assembler locally with that reviewed pins file. It performs a
rootless installed consumer check and two byte-identical archive builds:

```sh
python3 -B packaging/release/release.py --verify-only --tag "v$VER" \
  --src . --staging "$scratch/staging" \
  --pins /reviewed/pins-commit/packaging/release-pins-"$VER".json
python3 -B packaging/release/release.py --tag "v$VER" \
  --src . --staging "$scratch/staging" \
  --pins /reviewed/pins-commit/packaging/release-pins-"$VER".json \
  --work "$scratch/work" --out "$scratch/dist"
(cd "$scratch/dist" && sha256sum -c SHA256SUMS)
```

## Publish via the release workflow

The legacy, manually dispatched `release.yml` takes a pre-0.6 `vX.Y.Z` tag, the
pins-only descendant SHA, and an optional `tools_ref` naming the ref
that carries `packaging/release/*`. It requires an existing
owner-approved tag and staging draft, exact-commit CI green on the tag
peel (lanes parsed from the tag tree's own `ci.yml`, so each tag is
gated on the lanes its own tree ran), then verifies staging, assembles
deterministically, uploads the pipeline bytes over the draft, downloads
them back and verifies, attests every dist asset with Sigstore
provenance, and publishes the draft.

`tools_ref` defaults to the tag itself, which is correct for any tag
cut after this releaser merged: `require-green` resolves the ref
(full SHA, `refs/...`, tag or branch spelling) to a full immutable
SHA, and `publish` checks out and asserts that same SHA, so the
tooling cannot drift from the tree the verifier ran from. Tags cut
before the releaser merged cannot use the default: the v0.4.0 tag
tree has no `release.py`, and its pins-only descendant may add only
the pins file, so the owner dispatches `tools_ref` at the reviewed
main commit that carries the release tooling:

```sh
gh workflow run release.yml -f tag=v0.4.0 -f pins_sha=<pins-only-descendant-sha> -f tools_ref=<reviewed-main-sha>
```

Tooling provenance: `require-green` gates the resolved tooling SHA into
`main` history (exact `refs/heads/main` resolution, then
`merge-base --is-ancestor`) before the tooling-supplied verifier runs,
so dispatched tooling always comes from auditable `main` history --
whether the default tag peel or an explicit reviewed `main` SHA for a
tag that predates the releaser. `tools_ref` spellings are
ref-format-validated and exact-matched (traversal and escape spellings
fail closed), and the pins SHA is type-checked as a commit object after
fetch.

A tag without valid schema-2 pins is refused by `release.py` itself
(missing, null or wrong-schema pins file), and the legacy workflow independently rejects 0.6+ tags before reaching its writer.

Follow-ups explicitly not done here: the sparse-checkout single-file
semantics need a first-dispatch smoke check, and splitting the
assemble/attest steps into separate jobs to narrow token scope.

## Consumer verification

Verify checksums, then the Sigstore attestation GitHub recorded at
publish time (replace the owner if the repository ever moves):

```sh
sha256sum -c SHA256SUMS
gh attestation verify kryprobe-v0.4.0-linux-x86_64.tar.gz --owner mingulov
gh attestation verify kryprobe-v0.4.0-source.tar.gz --owner mingulov
```

Attestations cover all five published assets; the two archives above are
the minimum a consumer should verify.


### Portable x86-64 host payload (unreleased)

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


### Native package candidates (never a release by themselves)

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
