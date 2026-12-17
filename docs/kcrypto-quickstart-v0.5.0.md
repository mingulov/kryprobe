<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# KryProbe v0.5.0 quick start

**Prepared for the v0.5.0 release.** These commands
are for an owned Linux x86-64 test host with the pinned toolchains and
a kernel that passes the live capability probes. Read the
[release limits](releases/v0.5.0.md) before using results.

## Build and inspect a stage

From a clean release checkout, choose an absent or empty owned stage:

```sh
mkdir -p .artifacts
stage="$PWD/.artifacts/v050-stage"
mise exec -- packaging/build-release.sh --dest "$stage"
(cd "$stage" && sha256sum -c sha256sums.txt)
"$stage/bin/kryprobe" doctor --versions
```

The stage has manifest v4 and exactly six payloads: the CLI, the workload
helper, two pinned BPF objects, and the selftest fixture with its own
object. `doctor --versions` must show enforced named pins for both
production objects. The helper carries no file caps.

To move the stage to another host, pack it into one archive:

```sh
python3 packaging/build-stage-archive.py --stage "$stage" --out kryprobe-stage.tar.gz
```

Unpacked, `kryprobe-stage/` holds `stage/` and `packaging/`. Run the
install command below from there, with `stage="$PWD/stage"`.

## Install and check the live host

Install the verified stage as root from the same checkout:

```sh
sudo sh packaging/install.sh --stage "$stage"
/usr/local/bin/kryprobe doctor --versions
/usr/local/bin/kryprobe token status
/usr/local/bin/kryprobe doctor
```

`/usr/local/bin/kryprobe selftest bpf --calls 20000`, run as root, proves
that the kernel delivers every event: it must report 20,000 entries,
20,000 returns and `reconcile: clean`.

Use a privately owned test host and the [deployment runbook](deployment.md)
for the capability and token checks. `--destdir` copies a package without
live minting; `--no-mint` or a non-root live install exits 3 and reports
`INCOMPLETE`. Neither proves a usable live observer.

## Capture, replay and check policy

A live report takes some seconds to attach, and it misses work done in that
time. With `--require-ready --session-out FILE` it first counts 32 test
digests of its own and prints `live canary=32/32`. Start your workload after
that line:

```sh
/usr/local/bin/kryprobe report --system --duration 30 --require-ready --session-out session.json --format json --out report.json
/usr/local/bin/kryprobe report session.json
```

For a bounded workload report without that check:

```sh
/usr/local/bin/kryprobe report --system --duration 5 --group-by cgroup --format workload-json --out workload.json
/usr/local/bin/kryprobe report workload.json
```

The first command needs a live BPF-capable host; the second replays
stored evidence offline. Coverage and metadata gaps produce exit 3
with an explicit reason. A replay does not ask the host for labels.
For a JSON report with sampled stack frames,
`report --system --format json` writes `ip: null` by default. Add
`--expose-stack-ips` only when numeric kernel addresses are needed
for local diagnosis. The resulting report is sensitive host data.
Historical JSON files remain
unchanged and may still contain raw addresses. `report FILE` accepts
stored JSONL and workload reports, not one-shot JSON documents.
If a capture shows giant sha3-256 bursts on a randomness
consumer, read the [DRBG/CRNG field
guide](kcrypto-drbg-field-guide.md) before concluding the
application hashed anything.

For a policy check, write a policy with a `kernel-crypto` deny rule and
run `kryprobe check --system --policy policy.yaml --duration 5`.
Exit 10 means a forbidden call was seen. Exit 3 means none was seen, but
KryProbe cannot prove there was none. Every live check that runs to its
end in v0.5.0 gives one of these two: it never returns `CLEAN` (exit 0).
Do not write a script that waits for exit 0. Exits 1, 2 and 4 mean an
internal error, wrong input and an unusable host.

To capture the boot itself, including the unlock of an encrypted root,
see the [initramfs guide](kcrypto-dracut-module.md).

Remove only an installation with a matching receipt:

```sh
sudo sh packaging/install.sh --uninstall
```

The rootless stage smoke (`bash scripts/first-run-smoke.sh --stage "$stage"`) checks
install, synthetic report and uninstall on a private prefix. It exits
3 to mark capability mint, live capture, policy and helper lookup as
not run. Those were run as root, from the installed archive, on Rocky
Linux 10.3 (kernel 6.12, FIPS on) and on Linux 7.2.6. The [release
notes](releases/v0.5.0.md) say what is qualified and what is not.
