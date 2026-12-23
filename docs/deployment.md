<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Deployment / privilege operations

The install story end to end: layout, privilege model, the trusted
BPF object path, the `token mint` → verify loop, and kernel
requirements. (`docs/commands.md` is the command reference; this is
the runbook.)

## Install layout (the trusted path)

Choose the distribution before following this runbook:

- Native RPM/DEB: `/usr/bin/kryprobe` points into `/usr/lib/kryprobe/bin`.
  The package manager owns that installation. Its installation does not grant
  file capabilities, start services or enable boot capture.
- Standalone portable CLI: run offline commands directly; only its two
  production sensors are embedded, not the external helper or spine fixture.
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
is refused. It stages six files atomically: the binary, helper, both objects,
`spine_fixture` and `spine.bpf.o`. It writes
`manifest.json` v4 and `sha256sums.txt` with that explicit payload set,
and verifies that staged `doctor --versions` reports
`profile_pins_enforced: true` with both paths and digests. The installer
requires a byte-exact manifest and verifies every payload
file before copying. It also accepts the four-file v3 stage of older
releases; v1/v2 stages must be rebuilt. Never rebuild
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
$PREFIX/bin/spine_fixture                             (since v0.5.0)
$PREFIX/kryprobe-bpf/spine.bpf.o                       (since v0.5.0)
$PREFIX/share/kryprobe/install-receipt.v2              (since v0.5.0)
$PREFIX/share/kryprobe/install-receipt.v1              (v3 stage or no stage)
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

- Steady state is **unprivileged + file caps**: `token mint` (root
  one-shot) grants `cap_bpf,cap_perfmon+ep` on the installed binary.
  Day-to-day `watch`/`report`/`check` run as a normal user.
- Root runs are supported but unnecessary past install; env-capsule
  hygiene still applies (see below).
- Token-pin capture is not qualified: upstream Linux's BPF object-pin
  lookup does not retrieve token FDs. `--token` fails closed, even when
  file capabilities are available. `token status` and `doctor` report
  the selected pin candidate for diagnosis, without claiming it works.
  The user-namespace `selftest token-smoke` is separate from live capture.

## Deploy / upgrade runbook

Every binary swap (upgrade, recompile, `cp`) **silently strips the
`security.capability` xattr** — the next `watch`/`report`/`check`
then exits 4. So the unit of deploy is binary + object + caps, always
together:

1. `cargo xtask build` + `cargo xtask build --bpf` (pinned
   toolchain; host + BPF pins in `docs/dependencies/pins.md`).
2. `sudo packaging/install.sh` (install → `token mint` →
   `token status` + `doctor` verify). With `--destdir` staging, run
   the mint + verify steps against the live paths after the files
   land.
3. Confirm `doctor` shows `probe kcrypto_object: pass:
   $PREFIX/bin/kryprobe-bpf/kcrypto.bpf.o` and `token status`
   reports effective caps.
4. **Re-mint after every binary swap.** No exceptions; step 2 is the
   whole upgrade procedure between installs with the same receipt version.
   Between v0.4.0 or older and v0.5.0, in either direction, the receipt
   version changes: uninstall first (below), then install the other version.
   The v0.5.0 installer refuses otherwise. The v0.4.0 installer does not
   check; if it was run over v0.5.0, uninstall with the v0.4.0 installer and
   then with the v0.5.0 one.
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

`token mint` resolves `--bin`, checks the opened regular file and its
directory chain are root-owned and not group- or world-writable, and
grants caps through that same open file descriptor. Granting to anything
but the running binary needs `--force`; this does not bypass safety
checks. Concurrent KryProbe mints sharing `/run` are refused using a
private root-owned advisory lock there; retry after the other mint finishes.
Other tools and separate `/run` mounts do not participate in this lock.
A `--receipt` path must have a secure root-owned directory chain and cannot
alias the binary or mint lock. A pending receipt means the grant was not
confirmed: run `token status` on the target before treating it as complete.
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
[table of tested kernels](kcrypto-support.md#kernels-tested-with-070) has the
limits of 5.10, 6.0 and RHEL 8. The request-lifecycle sensor needs fsession
attach (type 58 — see ADR-0006); kernels without it refuse typed
(`Unsupported`, never a silent no-op). The full profile × family
× boundary × provider × kernel table is `docs/kcrypto-support.md`.

R&D runs so far (api-returns, `doctor` ready, rows flow under
dm-crypt load): Rocky 9.9 (`5.14.0-741.22.1.el9_9`), Rocky 10.3
(`6.12.0-264.16.1.el10_3`), each also with FIPS mode enabled
(`fips_enabled=1`, non-approved algorithms refused by the kernel
as expected). On both, request-lifecycle refuses typed (no
fsession below 7.0). FIPS operators: switching the crypto policy
reloads sshd and drops `ssh-ed25519` client keys — stage an RSA
key before enabling FIPS on a remote host.

## Privileged qualification

Run `scripts/sudo-lane.sh --out /owned/new-run` from the selected
worktree (through the project's Rust tool manager). This needs Python
3.10+, `mount`, `unshare`, `setpriv`, and root or `sudo -n`. It builds with Cargo's
JSON artifact output, records package/target/features and hashes, and
checks the complete ignored-body inventory before privileged execution.
It never chooses an executable by modification time. The TFM suite's
host tests also run in `cargo xtask test bpf`; its three privileged
bodies belong to this runtime-qualified lane.

The runner stages both kcrypto objects, the selftest spine object and
the current executables. The privileged executor copies the complete
bundle into an owned tmpfs under `/run`, verifies every required file,
and makes that root-owned copy read-only in a private mount namespace.
Copies appear at compiled-in fixture paths, including a custom Cargo
target directory. It holds `flock` with an ownership receipt and runs
each of the 40 lane bodies in its reviewed `EXPECTED` inventory separately,
with a 180-second deadline: 39 as root and the privilege-refusal proof
under a recorded non-root UID. Four further bodies are inventoried as
`OTHER_LANE` for the lab and vng guest runs.
The lane uses its sealed, root-owned debug build with the explicit
`KRYPROBE_ALLOW_UNPINNED=1` opt-in, recorded in `runtime.json`. It is
not a substitute for testing the pinned release build. The setcap
roundtrip uses a separate root-owned lane directory, never the shared
world-writable temporary directory or a mutable worktree executable.
An empty test result, timeout, unexplained `SKIP`, missing body or
changed artifact fails. The guest-ledger body is recorded as
`OTHER_LANE` and remains the responsibility of `scripts/kcrypto-lab.py`.

`--prepare-only` builds and seals without privilege;
`--run-prepared /owned/new-run` executes those bytes, including inside
an owned VM with the same checkout paths. A prepared directory permits
one execution attempt; use a fresh bundle for a repeat. Preparation
requires a lab traffic generator: `--traffic-generator PATH` snapshots
an explicitly supplied file (the default input is `/tmp/kcrypto_gen.py`).
Tests receive the verified runtime copy through an explicit path;
there is no ambient `/tmp` fallback during a lane run. Its input path
and digest are recorded. Absent prerequisites cannot produce a green result.

Cancellation closes the wrapper's custody pipe. The executor terminates
and reaps its owned descendants, including children that started another
session, before releasing the lock. The runner creates no PID namespace:
kernel TGIDs and test traffic identities remain in the same namespace.
If a child cannot yet be reaped, the lock remains held and cleanup is
reported as pending; the enclosing VM supervisor supplies the final bound.

`results.json`, `summary.json`, `ownership.json`, Cargo messages and
per-body commands/logs remain in the run directory. Exit 0 means every
required privileged body passed (a pressure-only selftest-bpf partial —
exit 3, both kinds observed, session_end PARTIAL, receipt in
summary.json `accepted_partials`; drop/trunc anomaly receipts still
fail — passes its body). Exit 1 means failure. Exit 4 means
the lane lock is held or the runtime proves lifecycle fsession refusal;
each affected body is explicitly `SUPPORTED_REFUSAL`, never `PASS`.
The aggregate results remain visible on that kernel. No mount outside
the private namespace is changed.

## Supervision and cgroup notes

v0.1 has no daemon mode and no cgroup integration:
`watch`/`report`/`check` are foreground batch commands, and workload
selectors (`--pid`, `--tree`, `--cgroup`, `--unit`) are deferred
past v0.1 and rejected when passed. Supervise kryprobe like any
batch job (a timer or a supervised one-shot); it needs no
cgroup placement of its own. BPF links and maps live exactly as long
as the kryprobe process — killing it detaches everything, so there
is no stale-pin cleanup for operator-owned bpffs objects.

v0.5.0 adds two opt-in systemd units (see
`docs/kcrypto-boot-capture.md`): `kryprobe-boot.service` (a
`Type=notify` gated capture before `cryptsetup-pre.target`, with an
owned `ExecStopPost` failure handler) and
`kryprobe-boot-persist.service` (a companion oneshot that copies the
boot directory into persistent storage after local storage is
writable). Both ship disabled; the unit files under
`packaging/systemd/` are generated from `kryprobe-cli/src/boot.rs`
via `kryprobe boot units`.

## Elevated-mode hygiene

- Never run elevated with a poisoned environment: `KRYPROBE_BPF_DIR`,
  `KRYPROBE_BPF_OBJ`, `KRYPROBE_FIXTURE`, and `KRYPROBE_TOKEN_WORKER`
  are dev-only overrides and are ignored when elevated, but prefer a
  clean env and a neutral CWD for root runs anyway. `KRYPROBE_TOKEN`
  selects a diagnostic pin candidate; it does not establish a supported
  token transport.
- `selftest token-smoke` is a root-only serial lane (no concurrent
  BPF activity on the host); see `docs/commands.md`.
