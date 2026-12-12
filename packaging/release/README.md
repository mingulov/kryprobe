<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# KryProbe release packaging (any tag)

One releaser for any `vX.Y.Z` tag: `packaging/release/release.py`
derives stage and asset names (`kryprobe-vX.Y.Z-*`), the notes path
(`docs/releases/vX.Y.Z.md`, which must exist in the pinned source) and
the pins filename from `--tag`. There are no per-version code copies.

The release consumes an exact source commit, staged payloads, and
vendored dependency sources with their notices. It produces five files:
the binary archive, corresponding source archive, release notes, manifest,
and `SHA256SUMS`. No measurement telemetry or VM files enter either archive.

Safety properties, enforced for every tag: pins-shape validation
including `release == tag version`; exact source commit/tree enforcement
(schema 2) or tag-peel plus zero-T14-delta enforcement (historical
v0.1.0); untrusted-staging archive guards (`archive_guard.py`, shared);
deterministic double-build byte comparison; an installed-consumer check
including the release version; portable-notes link resolution against the
pinned source; readback discipline on every delivered byte. Raw
measurement evidence is never a release asset or staging input (ADR-0012);
unexpected staging files are refused and the pipeline never auto-deletes
stray draft assets — the operator cleans the draft.

## Pins files: data, not code

Per-release measured values live in per-release pins files, one shared
schema each:

- `packaging/release-pins.json` — v0.1.0 historical record (schema 1:
  three payloads, T14 checkpoints, member counts, GPL-2 text pin).
  Only runs for tag `v0.1.0`.
- `packaging/release-pins-v020.json` — v0.2.0 bootstrap placeholder
  (schema 2, nulls; the candidate was absorbed unpublished).
- `packaging/release-pins-<ver>.json` — every newer release, dotted
  version (schema 2: exact source commit/tree, four payload digests,
  vendor-tree count and hash).

The dotted pattern matches the tag, archive and notes names
(`vX.Y.Z`, `kryprobe-vX.Y.Z-*`, `vX.Y.Z.md`) without ambiguity; the two
older names are grandfathered and `release.py` enforces the mapping, so
a mislabeled or cross-release pins file is refused before anything else.

A pins file in the source commit is always a null template: a Git commit
cannot contain its own hash. Filled pins land later on a pins-only
descendant commit (below), never in the source commit itself.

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

The historical v0.1.0 staging names carry no `-stage-` infix
(`kryprobe-v0.1.0-linux-x86_64.tar.gz`,
`kryprobe-v0.1.0-source.tar.gz`); `release.py` selects staging names by
pins schema.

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

The manually dispatched `release.yml` takes any `vX.Y.Z` tag plus the
pins-only descendant SHA. It requires an existing owner-approved tag and
staging draft, exact-commit CI green on the tag peel (lanes parsed from
the tag tree's own `ci.yml`, so each tag is gated on the lanes its own
tree ran), then verifies staging, assembles deterministically, uploads
the pipeline bytes over the draft, downloads them back and verifies,
attests every dist asset with Sigstore provenance, and publishes the
draft. Dispatch example:

```sh
gh workflow run release.yml -f tag=v0.4.0 -f pins_sha=<pins-only-descendant-sha>
```

`v0.1.0` is already published, so the workflow refuses it outright in
both jobs (`v0.1.0 is already published; the release workflow refuses
v0.1.0`). Local-only reproduction of `v0.1.0` via `release.py`
(schema-1 path: `--tag v0.1.0` with `packaging/release-pins.json`)
remains and is covered by the release test suite.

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
