<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Deployment / privilege operations

The install story end to end: layout, privilege model, the trusted
BPF object path, the `caps grant` → verify loop, and kernel
requirements. (`docs/commands.md` is the command reference; this is
the runbook.)

## Install layout (the trusted path)

Choose the distribution before following this runbook:

- Native RPM/DEB: `/usr/bin/kryprobe` points into `/usr/lib/kryprobe/bin`.
  The package manager owns that installation. Its installation does not grant
  file capabilities, start services or enable boot capture.
- Standalone portable CLI: run offline commands directly; its two
  production sensors are embedded, but not the external helper.
- Full tarball or source installation: the instructions below use
  `packaging/install.sh` (`--prefix`, default `/usr/local`; `--destdir` for
  staged packaging). Do not use this installer to remove a native package.

For the native-package and tar migration procedure, see the
[distribution guide](../packaging/release/README.md).
The tar/source installer copies
the binary, its workload helper and both kcrypto objects, records
their digests, and — as root — grants file caps and verifies:

```sh
cargo xtask build
cargo xtask build --bpf
sudo packaging/install.sh
```

Release packaging (pinned) instead stages first, then installs from
the verified stage:

```sh
packaging/build-release.sh --dest /owned/pkg-YYYYMMDD
sudo packaging/install.sh --stage /owned/pkg-YYYYMMDD
```

`build-release.sh` enforces the two-phase order: build BPF objects,
digest `kcrypto.bpf.o` and `kcrypto-lifecycle.bpf.o`, then build the
release CLI and workload helper together. The CLI build requires
`KRYPROBE_REQUIRE_PINS=1` and
`KRYPROBE_PIN_OBJECTS=kcrypto.bpf.o=<sha256>,kcrypto-lifecycle.bpf.o=<sha256>`.
Each digest is bound to its object name; swapping two trusted objects
is refused. It stages four files atomically: the binary, the helper and both objects.
It writes `manifest.json` v3 and `sha256sums.txt` with that explicit payload set,
and verifies that staged `doctor --versions` reports
`profile_pins_enforced: true` with both paths and digests. The installer
requires a byte-exact manifest and verifies every payload
file before copying. The six-file stages (v4) of 0.5.0 to 0.11.0 need the
installer of their own version. Never rebuild
objects after pinning without rebuilding the host binary: the pin
would name bytes that no longer exist. Later privileged lanes use an
immutable staged executable owned by the task, never a mutable
worktree binary.

Result:

```text
$PREFIX/bin/kryprobe
$PREFIX/bin/kryprobe-workload-helper
$PREFIX/bin/kryprobe-bpf/kcrypto.bpf.o
$PREFIX/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o
$PREFIX/share/kryprobe/install-receipt.v1
```

The helper is installed without file capabilities. The receipt is
written only after all copied payloads match their measured
sources. A `--destdir` packaging stage exits 0 after copying and
explicitly skips live mint/verification. A live install with `--no-mint`
or without root exits 3 with `INCOMPLETE: BPF load unavailable`; that
status is not a completed deployment. Run live installs as root: an
installation made by another user cannot be granted capabilities or
uninstalled later, because both require files owned by root.

`<exe-dir>/kryprobe-bpf/<object-name>` is the **trusted object
path** for each profile: the middle tier of the D2 locator try order (`KRYPROBE_BPF_DIR`
→ exe-bundled → CWD dev path). For **file-backed** objects, an elevated kryprobe (euid 0 or
effective `CAP_BPF`/`CAP_SYS_ADMIN`) loads **only** the exe-bundled
tier: env and CWD are refused. An installed but incomplete/unreadable
sensor layout fails closed rather than loading a stray file. A bare portable
CLI with no adjacent sensor directory takes a different route: it reads the
embedded bytes for the requested sensor and verifies that name's pinned
digest. An effective unprivileged `KRYPROBE_BPF_DIR` selects the filesystem
resolver instead. Never treat a missing/rejected installed file as proof of
a bare layout. Release builds additionally require the
name-bound sha256 baked into the binary. Legacy manual builds using
`KRYPROBE_PIN_DIGESTS` retain a flat allowlist and report
`profile_pins_enforced: false`; they are not accepted by the release
installer. The two pin variables cannot be combined. Elevated or delegated
kcrypto-profile loads without pins are refused. A build with debug assertions can opt in
to unpinned development loads with `KRYPROBE_ALLOW_UNPINNED=1`; release
builds ignore that opt-out. Permitted unpinned loads warn once. Release packaging
must set `KRYPROBE_REQUIRE_PINS=1` so a missing pin set fails the
build instead of shipping an unpinned binary, and must record the
baked digests in the release evidence. `doctor` prints the resolved
path (`kcrypto_object` row) so the effective configuration is
inspectable, and `doctor --versions` reports the object digests
under `kcrypto` and `kcrypto_lifecycle`, plus `pins_enforced` and
`profile_pins_enforced`. For a standalone embedded sensor, `doctor --versions
--json` reports `source: "embedded"` and `path: null`: the digest is for the
selected object, not a fictitious file. Neither successful resolution nor
pinning demonstrates live kernel attachment.

## Privilege model

- Steady state is **unprivileged + file caps**: `caps grant` (root
  one-shot) grants `cap_bpf,cap_perfmon+ep` on the installed binary.
  Day-to-day `watch`/`report`/`check` run as a normal user.
- Root runs are supported but unnecessary past install; env-capsule
  hygiene still applies (see below).

## Deploy / upgrade runbook

Every binary swap (upgrade, recompile, `cp`) **silently strips the
`security.capability` xattr** — the next `watch`/`report`/`check`
then exits 4. So the unit of deploy is binary + object + caps, always
together:

1. `cargo xtask build` + `cargo xtask build --bpf` (pinned
   toolchain; host + BPF pins in `docs/dependencies/pins.md`).
2. `sudo packaging/install.sh` (install → `caps grant` →
   `caps status` + `doctor` verify). With `--destdir` staging, run
   the mint + verify steps against the live paths after the files
   land.
3. Confirm `doctor -v` shows `probe kcrypto_object: pass:
   $PREFIX/bin/kryprobe-bpf/kcrypto.bpf.o` and `caps status`
   reports effective caps.
4. **Re-mint after every binary swap.** No exceptions; step 2 is the
   whole upgrade procedure. An upgrade from 0.5.0 to 0.11.0 also removes the
   two test files that these versions installed, `bin/spine_fixture` and
   `kryprobe-bpf/spine.bpf.o`. To go back to such a version, uninstall first.
5. Rollback is the previous bundle + re-mint + `doctor` re-verify
   (binary + object + caps move as a unit in both directions).

To remove a verified installation, run `sudo packaging/install.sh
--uninstall --prefix /usr/local` (use the prefix selected at install).
`--uninstall --destdir /owned/package-root --prefix /usr` removes a
package staging tree without root. Uninstall validates the fixed-path
receipt and all surviving payload hashes before removing any file;
changed, linked or symlinked files are refused. It removes capabilities
from the installed executables when present, then removes only the
owned payloads and the receipt. It leaves unrelated files, shared
directories, running processes and BPF pins alone. The receipt remains
if a removal fails, allowing a checked retry. If there is no receipt
but payload files remain, uninstall refuses and requires investigation.

`caps grant` resolves `--bin`, checks the opened regular file and its
directory chain are root-owned and not group- or world-writable, and
grants caps through that same open file descriptor. Granting to anything
but the running binary needs `--force`; this does not bypass safety
checks. Concurrent KryProbe mints sharing `/run` are refused using a
private root-owned advisory lock there; retry after the other mint finishes.
Other tools and separate `/run` mounts do not participate in this lock.
A `--receipt` path must have a secure root-owned directory chain and cannot
alias the binary or mint lock. A pending receipt means the grant was not
confirmed: run `caps status` on the target before treating it as complete.
Receipt and xattr writes cannot be crash-atomic. If a final receipt write
fails, KryProbe attempts to restore a pending receipt and the old xattr,
and reports either failure. A failed pending rewrite can leave a success
receipt visible even if the xattr was rolled back; inspect both after an
error. If stdout itself fails, the grant may already have happened; the
error directs the operator to inspect it.

## Kernel requirements

Linux 5.10 or newer (not 6.0) with BTF (`/sys/kernel/btf/vmlinux`),
fentry/fexit tracing and ringbuf. KryProbe does not compare version numbers:
the probes of `doctor` decide, never `uname`, so an older kernel with these
features backported can work too. The
[table of tested kernels](kcrypto-support.md#kernels-tested) has the
limits of 5.10, 6.0 and RHEL 8. The request-lifecycle sensor needs fsession
attach (type 58 — see ADR-0006); kernels without it refuse typed
(`Unsupported`, never a silent no-op).

On FIPS hosts: switching the crypto policy reloads sshd and drops
`ssh-ed25519` client keys. Stage an RSA key before enabling FIPS on a
remote host.

## Supervision and cgroup notes

KryProbe has no daemon mode. Supervise it like any batch job, with a timer or
a supervised one-shot. BPF links and maps live exactly as long
as the kryprobe process: killing it detaches everything, so there
is no stale-pin cleanup for operator-owned bpffs objects.

Two opt-in systemd units record a system start (see
`docs/kcrypto-boot-capture.md`): `kryprobe-boot.service` (a
`Type=notify` gated capture before `cryptsetup-pre.target`, with an
owned `ExecStopPost` failure handler) and
`kryprobe-boot-persist.service` (a companion oneshot that copies the
boot directory into persistent storage after local storage is
writable). Both ship disabled; the unit files under
`packaging/systemd/` are generated from `kryprobe-cli/src/boot.rs`
via `kryprobe boot units`.

## Elevated-mode hygiene

- `KRYPROBE_BPF_DIR` is only for development and is ignored when elevated, but
  prefer a clean environment and a neutral directory for root runs anyway.
