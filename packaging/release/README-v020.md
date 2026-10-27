<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# v0.2.0 candidate packaging

The release consumes an exact source commit, four staged payloads, and
vendored dependency sources with their notices. It produces five files:
the binary archive, corresponding source archive, release notes, manifest,
and `SHA256SUMS`. No measurement telemetry or VM files enter either archive.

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

Build the payload in the assigned source checkout with its own target/tmp
directories. `build-release.sh` creates the stage manifest v3 and checks
the CLI's named BPF pins:

```sh
CARGO_TARGET_DIR="$scratch/host-target" TMPDIR="$scratch/tmp" \
  mise exec -- packaging/build-release.sh --dest "$scratch/stage"
```

The stage producer requires an existing empty `tmp` directory. Package the
two **input** tarballs under their fixed top directory names. These tarballs
are untrusted until `v020.py` validates every member and the reviewed pins:

```sh
mkdir -p "$scratch/staging"
python3 -B - "$scratch" <<'PY'
from pathlib import Path
import sys, tarfile
root = Path(sys.argv[1])
names = (
    ("kryprobe-v0.2.0-stage-linux-x86_64", (("stage", "."),)),
    ("kryprobe-v0.2.0-stage-source",
     (("vendor", "vendor"), ("notices", "LICENSES/dependencies"))),
)
for top, inputs in names:
    with tarfile.open(root / "staging" / (top + ".tar.gz"), "w:gz") as tar:
        for source, dest in inputs:
            arcname = top if dest == "." else top + "/" + dest
            tar.add(root / source, arcname=arcname)
PY
```

`release-pins-v020.json` is deliberately null in the source commit: a Git
commit cannot contain its own hash. After source and payload qualification,
derive and independently review the source commit/tree, all four payload
SHA-256 values, and the vendor/notice file count and canonical listing hash
(`sha256  relative-path\n` lines sorted by path). Commit **only** the filled
`packaging/release-pins-v020.json` on a descendant of the frozen source
commit. Keep this pins commit distinct from the source tag. `v020.py`
requires the source checkout to match those exact source pins, and the
candidate workflow checks that the descendant changes only the pins file.
The corresponding source archive includes `RELEASE-PINS.json` with the
actual reviewed values.

Run the assembler locally with that reviewed pins file. It performs a
rootless installed consumer check and two byte-identical archive builds:

```sh
python3 -B packaging/release/v020.py --tag v0.2.0 \
  --src . --staging "$scratch/staging" \
  --pins /reviewed/pins-commit/packaging/release-pins-v020.json \
  --work "$scratch/work" --out "$scratch/dist"
(cd "$scratch/dist" && sha256sum -c SHA256SUMS)
```

The manually dispatched `release-v020.yml` also requires an existing
owner-approved tag and staging draft, exact-commit four-job CI, and the
pins-only descendant SHA. It retains five candidate assets for owner
review; it has no GitHub Release upload or publish step. Fresh live
qualification, three scheduled greens, final notes, and explicit owner
publication approval are separate gates.
