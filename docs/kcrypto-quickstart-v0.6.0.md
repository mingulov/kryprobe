<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Start here: portable KryProbe 0.6.0 (unreleased)

**To replay a capture, you do not need root, BPF privileges, or a matching kernel. A new live capture requires an authorized, compatible live host.** Choose the x86-64 artifact based on the job, not just the distribution name.

| Need | Candidate artifact |
|---|---|
| Inspect a saved file, generate a synthetic session, or observe system-wide kernel crypto where the host qualifies | Raw static CLI plus its redistribution notices. Its two pinned kernel sensors are built in. |
| Resolve workload metadata with the confined helper, or use the dedicated spine self-test | Full RPM, DEB, or six-payload tarball. Both native packages install `/usr/bin/kryprobe`; they do not start services or grant capabilities. |
| Set up capture during boot | Use the [boot deployment guide](kcrypto-boot-capture.md) and [dracut guide](kcrypto-dracut-module.md). A successful offline package installation does not qualify early boot. |

Verify the downloaded bytes against a **trusted** release or candidate manifest before running anything. A checksum fetched from the same unauthenticated location is not independent verification. See [packaging and qualification](../packaging/release/README.md) for the build, notices and artifact checks. Candidate CI artifacts are not published releases. The version printed by a development build comes from its pinned checkout.

## First five minutes, fully offline

Set `kp=./kryprobe` for a bare, executable copy, or `kp=/usr/bin/kryprobe` after native installation. Use a new private directory for the demo output.

```sh
"$kp" --version
"$kp" doctor --versions --json
"$kp" selftest synthetic --out demo.jsonl
"$kp" report demo.jsonl
```

A bare portable binary on its own reports `source: embedded`, no file path and a SHA-256 for **each** kernel object. A package uses its own sidecars normally. “Pinned” verifies object identity; it does not establish permission to load the object or prove that a hook exists. The synthetic fixture replays **18 records**. That proves the CLI and offline reader work, not that your host was monitored.

The native packages ship the version-matched operator guide, command contract,
coverage notes and linked schemas under `/usr/share/doc/kryprobe/`; start with
its `README.md`. A minimal Debian image can deliberately exclude documentation
at install time. The CLI still works. To read the manual without changing that
policy or installing anything, extract your verified DEB into an empty directory:

```sh
dpkg-deb --extract ./kryprobe_0.6.0-1_amd64.deb ./kryprobe-offline
less ./kryprobe-offline/usr/share/doc/kryprobe/README.md
```

The standalone ELF and six-payload tar do not contain that documentation tree.

## Moving from an existing tar installation to RPM or DEB

The tar installer normally uses `/usr/local`; the package installs a link at `/usr/bin/kryprobe` and the actual files below `/usr/lib/kryprobe`. Installing a package does **not** replace or remove a separately managed tar installation. If `/usr/local/bin` is first in your shell’s search path, `kryprobe` can still be the old executable. Use `command -v kryprobe`, `readlink -f /usr/bin/kryprobe`, and the absolute `/usr/bin/kryprobe doctor --versions --json` to distinguish the two; the development checkout’s version string alone is not an identity check. Do not move a running collector or delete managed files by hand.

Preview the opt-in units for the native layout using an explicit prefix. This works with both historical and updated generators and does not install or enable a service:

```sh
mkdir -m 700 my-units
/usr/bin/kryprobe boot units --prefix /usr/lib/kryprobe --out-dir "$PWD/my-units"
grep -E '^Exec(Start|StopPost)=' my-units/*.service
```

All generated **KryProbe** capture, finalization and persistence commands should name `/usr/lib/kryprobe/bin/kryprobe`, not a stale `/usr/local/bin/kryprobe`. For opt-in dracut deployment the matching source module’s *host payload prefix* is also `/usr/lib/kryprobe` for native packages; the deliberate paths *inside the initramfs* remain `/usr/local`. The native package alone does not install or enable the dracut module. Consult the boot guide and review the actual generated image before switching; this layout check is not native boot qualification.

## First live measurement

On a separately authorized host with the normal project prerequisites and privileges, first run `"$kp" doctor`. Start the collector in one terminal and the selected workload in another. For the API-returns profile:

```sh
"$kp" report --system --duration 30 --require-ready \
  --session-out session.json --format json --out rendered.json
"$kp" report session.json
```

Start the workload only after this invocation prints **`kryprobe: live canary=32/32` on stderr**, while capture is still active. A fixed sleep, the act of starting the process, or a systemd `READY=1` notification is not this signal. In particular the boot service also notifies systemd after a terminal failure so boot can proceed. The session records the actual counted completion: exactly 32 own SHA-256 requests on a single qualified ahash `digest` or `final` route. No declaration means no demonstrated live window. Do not count a refused/partial run as a clean negative; inspect the named reason, coverage and lost/unknown records. Live means the gate qualified its own counted route, not that every workload route was observed. A later loss, inconsistent terminal counts or an interrupted window can invalidate a conclusion even after a genuine live line. The raw replay input is `session.json`, not the rendered one-shot JSON.

The registered API is **not** all kernel cryptography: a kernel caller can use
a library directly without crossing a monitored API-return hook. A quiet API
report is not evidence that no kernel cryptography occurred. For a separately
bounded, system-wide count of just two direct scatterlist entry points, use
`kryprobe library-counts --system --duration 10` and read the
[independent count contract](decisions/ADR-0016.md). Even observed counts
are not per-application completions or a count of distinct operations. Never
add them to API returns. See the [coverage boundary](kcrypto-evidence.md#api-coverage-is-not-all-kernel-cryptography).

If the saved file is an API-return session, an optional **offline** check is
`kryprobe report --compare-rng-reference session.json`. This is not a reseed
detector. For example, even a full matching count pattern gives an interval
starting at zero. [Interpret the comparison](kcrypto-drbg-field-guide.md)
before using it; the raw session remains primary evidence.

The package installation checks use AlmaLinux 9.0 and Debian 11 *userlands*. A separate exact-kernel test on Alma 9.0 and 9.2 [did not qualify live capture](https://github.com/mingulov/kryprobe/pull/24). Portable ELF linkage and offline success cannot qualify their native kernels. Actual support depends on the running kernel's BTF, attachments, permissions and measurement results. See the [support matrix](kcrypto-support.md) and [full command contract](commands.md).

The packaged `api-returns` profile was also tested **live** on one named
[AlmaLinux 9.6 x86-64 kernel](kcrypto-support.md#packaged-060-on-almalinux-96).
That test reached counted readiness, preserved every independently driven
SHA-256 return and replayed the saved session. The whole live report still
exited 3: the broader coverage remains unknown even with a complete saved
session. Do not wait a fixed time or use that kernel name as a readiness
check; wait for the counted signal as described above.
