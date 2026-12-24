<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Boot capture

An opt-in systemd capture that reuses the Phase 2 readiness contract
at boot: 32 successful own-process SHA-256 completions on a single observed
ahash route gate `live_since`. The raw API-return session retains the
native completion and pre-live rows: v1 for digest, v2 for final. A
synthesized failure without an observed route remains a v1 refusal;
it is not evidence that a digest occurred.

The 32 requests go through the kernel's crypto socket (`AF_ALG`). Boot capture fails where the kernel has
none, or where `/proc/sys/crypto/af_alg_restrict` is 2. The ordinary `kryprobe report` does not need it.

## Purpose

Capture kernel-crypto activity before the first cryptsetup
device-mapper load on an owned encrypted RHEL 10.3 boot, with a
receipt that proves when observation became live. The capture unit
runs before `cryptsetup-pre.target`; boot ordering reaches it only after
`live_since` or a terminal readiness failure. Boot MUST continue on
every failure path — a failure persists an explicit coverage failure,
never a silent skip.

## Units

Both files live in `packaging/systemd/` and are generated from
`kryprobe-cli/src/boot.rs` — regenerate with
`kryprobe boot units --prefix <prefix>`, never hand-edit (a golden
test refuses drift). Only the capture unit is enabled; the persist
unit is trigger-only (no `[Install]` section). The two generated service
files contain static commands and install as mode 0644; capture sessions,
receipts and persisted evidence remain private:

```sh
# Choose the binary from the intended installation, not the first PATH match.
/usr/bin/kryprobe boot units --prefix /usr/lib/kryprobe --out-dir /etc/systemd/system
# Default tar/source install instead:
# /usr/local/bin/kryprobe boot units --prefix /usr/local --out-dir /etc/systemd/system
systemctl enable kryprobe-boot.service
```

The native package does not install or enable these units. If an older tar
installation coexists, running bare `kryprobe` can select it. Preview the
generator from the desired installation with `--out-dir` pointing to an empty
directory and inspect **both** ExecStart lines and the KryProbe ExecStopPost.
Existing units are not automatically rewritten by installation or upgrade.
For a custom tar prefix, always pass it explicitly; a detached generator
will refuse to guess if it also finds the native install. The checked-in
goldens are the conventional `/usr/local` tar layout, not native units.

`kryprobe-boot.service` (the capture unit):

- `Type=notify` with `NotifyAccess=main`: the capture process sends
  `READY=1` at the gate's live decision — or at its terminal failure
  — then keeps capturing its window. Boot never waits for the window.
- `TimeoutStartSec=30s`: the single bound, systemd process execution
  to `live_since`. On expiry systemd kills the capture and the owned
  failure handler synthesizes the receipt (below).
- `SIGTERM` after `READY` ends the window early and keeps the evidence:
  the session records `interrupted` with stop reason `sigterm`. Before
  `READY` it kills the capture, so a stuck attach never holds the boot
  past its bound. `TimeoutStopSec=15s` bounds the write-out, and
  `Before=initrd-switch-root.target` makes an initramfs wait for it.
- `ExecStopPost=… boot finalize`: runs on every stop (success, error,
  timeout kill) and always exits 0.
- `ExecStopPost=-/usr/bin/systemctl start --no-block kryprobe-boot-persist.service`:
  queue-starts persistence after finalize, once the evidence is
  complete. `ExecStopPost` lines run in order; `--no-block` makes the
  trigger fire-and-forget (the stop job never waits on persistence or
  storage — a synchronous trigger would couple startup failure to the
  storage it waits for), and the `-` prefix tolerates a trigger
  failure at shutdown. A boot-transaction run would be premature
  (`After=` on a `Type=notify` unit releases at `READY`, ~30 s before
  the evidence lands), so the persist unit carries no `[Install]`
  section and is never enabled.
- No `Condition*=` gates, no `Restart=`: a failure must leave a
  receipt, not skip or loop the boot.

`kryprobe-boot-persist.service` (the companion oneshot): queue-started
by the capture unit's `ExecStopPost` after finalize — whether the
capture succeeded or failed, so a failed capture still persists its
failure receipt — and runs once writable local storage is available
(`After=local-fs.target` only — ordering without activation: the
unit carries no mount-pulling directive of any kind, pinned by test).
Copies the boot directory and hashes it (`boot persist`). The store
path lives in the unit only as a pinned comment (`BOOT_STORE_ROOT`);
no mount activation comes from this unit under a standard proc
layout — the mount-table read walks `/proc` metadata (a mount placed
over that `/proc` path itself is out of scope); if the store is
unavailable the unit fails loudly instead of dragging storage up.
The store filesystem is operator-provisioned: persist creates
directories only and never mount structure — a store path crossing an
automount refuses loudly before touching storage (no mount is ever
activated; the normalized spelling checks before the walk's first
stat), and every run records the landing device (`st_dev` plus the
covering mountpoint whose device equals it, resolved by mount ancestry
when several rows share the device — a same-device overmount hides the
longest-prefix child) in the journal, so bytes landing on an underlying
dir instead of the intended mount are visible evidence — and when no
table mount matches the device, or ancestry cannot single one out, the
note says so loudly instead of pairing a mismatched mount. On btrfs
that note is normal, because a subvolume has its own device number.
Store paths must be symlink-free: persist
refuses any symlink component in the store path before resolving
anything (a symlinked store root could redirect under an automount
that no spelling names); run roots keep the operator-spelling rule.
Shutdown persistence is best-effort: `ExecStopPost` runs on every
stop INCLUDING shutdown stops, so the trigger can fire during a
shutdown stop — but the queued persist start may then never run while
systemd winds down, and `/run` does not survive the reboot, so a
shutdown in the middle of the capture window loses the tmpfs evidence
unless persistence completes first.

## Ordering set

The ordering targets are explicit reviewable constants
(`BOOT_ORDER_BEFORE`, `BOOT_ORDER_WANTS`, `BOOT_PERSIST_AFTER` in
`boot.rs`), rendered into the unit files by the generator:

| Unit | Wants | Before | After |
|------|-------|--------|-------|
| `kryprobe-boot.service` | `cryptsetup-pre.target` | `cryptsetup-pre.target`, `cryptsetup.target`, `initrd-switch-root.target` | — |
| `kryprobe-boot-persist.service` | — | — | `local-fs.target` (triggered by `kryprobe-boot.service` after finalize) |

Every generated `systemd-cryptsetup@…` unit carries
`After=cryptsetup-pre.target`, so the pair of `Wants=` and `Before=` on
that target holds back all encrypted-device setup until the capture is
live or has failed. `cryptsetup.target` alone would not do this: it is
reached after the devices are set up. The capture unit needs no
`After=`; it uses only `/sys`, `/proc` and `/run`, which systemd mounts
before it starts any unit.

## Timeout bound

`TimeoutStartSec=30s` bounds systemd process execution to
`live_since` — the release plan's frozen boot readiness bound. The
capture notifies `READY` at the gate decision, so the enforced bound
IS the execution-to-live bound (not window end). The receipt records
the measured margin (`exec_to_live_ms`); the gate's own 30 s
post-issuance wait and the unbounded synchronous attach are unchanged
— a slow attach trips the unit bound, and the timeout receipt says so.

## Layout

Active output (tmpfs, per boot):

```text
/run/kryprobe/boot/<boot-id>/
  session.json        canonical API-return session bytes (v1 digest / v2 final)
  readiness.json      extracted readiness receipt object
  report.txt          human render (live `report` bytes)
  report.json         JSON render (live `report` bytes)
  events.jsonl        JSONL render (live `report` bytes)
  timing.json         execution-to-live duration record
  service-result.txt  systemd service result, verbatim
  failure.txt         capture-owned typed-error handoff (errors only)
  started_ns          capture t0 stamp, monotonic ns (rundir only)
```

Persistent store (after local storage is writable):

```text
/var/lib/kryprobe/boot/<boot-id>/
  session.json  readiness.json  report.txt  report.json
  events.jsonl  timing.json  service-result.txt  failure.txt?
  SHA256SUMS    (sha256 over the stored bytes; `sha256sum -c` checks it)
```

A second boot creates a distinct boot-ID directory and preserves the
first boot's files — persist never deletes. `started_ns` never
persists (rundir-local; `timing.json` carries t0 forward).
Directories are `0700`, files `0600`. Cleanup and persistence touch
ONLY these two owned trees — no kills, unmounts, or policy changes.

Every path is a shared constant in `boot.rs`; the unit files carry no
copies (they name only the binary plus the leg).

## Receipt shapes

- `session.json` is a canonical API-return session (v1, or v2 on kernels
  that finish the test digests through `ahash/final`): the readiness receipt
  (`canary_seen`/`canary_expected=32`, `ahash`/`digest`/`sha256`,
  attach coverage, `live_since_ns` XOR `failure_reason`, F2/F10
  decision evidence), retained `pre_live` rows, measured rows, and
  the terminal receipt. Replays through `kryprobe report FILE`.
  Calls made while the hooks are being attached are not in it.
- `readiness.json` is the embedded `readiness` object, value-equal.
- `timing.json` is
  `{"started_monotonic_ns":"…"|"unknown","live_since_ns":"…"|null,"exec_to_live_ms":"…"|null}`
  (digit strings; nulls exactly when the gate never declared live).
  All three fields share one origin: the capture leg-entry t0 (stamped
  before layout resolution), never the library's later clock — whose
  own total renders qualified (`canary_exec_to_live_ms`) on the
  journal line, so one name never prints two origins. A missing t0
  renders the honest string `"unknown"` (never a substituted clock);
  the total is then null (unmeasurable without a genuine start) while
  a retained live session's `live_since` still recovers.
- `service-result.txt` is the systemd verdict verbatim
  (`SERVICE_RESULT`/`EXIT_CODE`/`EXIT_STATUS`) plus `SYNTHESIZED=0|1`.
- `failure.txt` is the capture-to-finalize handoff
  (`CAUSE=capture_error`, `EXIT=`, `ELAPSED_MS=`, `DETAIL=`).

## Failure semantics

| Case | Capture leg | Finalize leg | Boot |
|------|-------------|--------------|------|
| 32/32 live, window complete or ended by `SIGTERM` | emits session + renders + timing; `READY` at `live_since`; exit 0 (3 when the terminal reconcile failed) | persists verdict, no synthesis | continues |
| Decided refusal (31/32, overcount, attach shortfall, …) | emits refusal session + timing; `READY` with the R reason; exit 4 | persists verdict, no synthesis | continues |
| Typed pre-gate error (missing object, denial, internal) | `failure.txt` + null timing, NO session; `READY` with the error; exit 4/1 | synthesizes `canary_attach_shortfall:hook=unknown,bucket=unobserved` | continues |
| Killed while writing out (`TimeoutStopSec`) | live earlier | no session survived: synthesizes the `hook=unknown,bucket=unobserved` reason, never `seen=0` | continues |
| `TimeoutStartSec` kill | dead (no `READY`; ordering releases on the failed state) | synthesizes `canary_timeout:seen=0,elapsed_ms=<t0-measured, else unknown>` | continues |
| Interrupted / stopped undecided | renders + null timing, no session unless retained; `READY` with the terminal reason; exit 0 when stopped before decision, 3 when interrupted (per the render codes) | synthesizes when no session | continues |

Refused-without-retention (a retention or assembly failure left no
session, so finalize synthesizes R7) keeps the decided R word
journal-only: it rides the capture's stderr lines, never the
synthesized receipt.

The synthesized receipt carries zero rows, `Unproven` consistency, a
`failed` terminal, and `Unavailable` attach coverage — an explicit
incomplete receipt, never a fabricated measurement. A timeout without
a surviving t0 stamp synthesizes `elapsed_ms=unknown` (the unit's
bound may be a drop-in override, so no stock number stands in).
`finalize` always exits 0; every internal failure notes loudly to the
journal instead. When `timing.json` is absent beside a retained live
session, finalize's backstop recovers the session-declared
`live_since` from that session; without a t0 the start renders
`"unknown"` and the total stays null. An absent `readiness.json` is
restored from the session the same way. On the retry verdict (capture
exit 5) finalize preserves the prior invocation byte-identically —
it writes nothing, so the old session is never rebound under the
retry's verdict. A retry killed before returning exit 5 preserves the
same way (a pre-existing `service-result.txt` beside the old session
proves the verdict belongs to the killed retry); a manual
double-finalize likewise preserves idempotently.
Persist validates bundle completeness from the rundir BEFORE copying
and exits 1 on any gap, without writing a partial store: every bundle
must carry `session.json` (a valid session, establishing the
verdict), `readiness.json`, `timing.json`, and `service-result.txt`,
plus the three renders iff the verdict is live. Companions bind to
the verdict by content, not just name: `readiness.json` must equal
the session's embedded readiness, `timing.json`'s `live_since` must
match the session's declaration, its total must equal the stamps'
measure, and `SYNTHESIZED=1` never rides a live session, nor any
gate-decided bytes (finalize writes the flag only beside bytes it
synthesized), nor any `success` verdict — except an honest requested
stop (exact-R7 + tgid 0 + `success`/`killed`/`HUP|INT|TERM|PIPE`, the
clean killed statuses systemd.exec Table 7 documents — signals may come
from outside systemd, so the `KillSignal=` SIGTERM default does not
narrow them). A refusal bundle legitimately omits the renders (gated
parity); `failure.txt` stays optional. A required file vanishing
after the gate fails loudly, and a failed persist publishes no
manifest at all (a subset manifest would certify a partial bundle).
`SHA256SUMS` covers only this invocation's verified copies —
destination leftovers are never hashed in. Persist exits 0 once a
complete verdict-appropriate bundle is synced to disk and 1 on
incompleteness or any I/O/verification/confinement failure. Running it
again keeps stored files that already hold the same bytes, so an
interrupted repeat cannot damage them.
A same-boot retry into a rundir holding a prior invocation's
artifacts refuses loudly (exit 5, nothing written): retries must not
mix invocations — clear the rundir first for an explicit retry. The
refused chain is a clean no-op end-to-end: finalize preserves on the
retry verdict and a later persist finds the unchanged bundle stored.

## Overrides (tests and induction)

Each flag beats its env override beats the default:

| Flag | Env | Default |
|------|-----|---------|
| `--run-root` | `KRYPROBE_BOOT_RUN_ROOT` | `/run/kryprobe/boot` |
| `--store-root` | `KRYPROBE_BOOT_STORE_ROOT` | `/var/lib/kryprobe/boot` |
| `--boot-id` | `KRYPROBE_BOOT_ID` | `/proc/sys/kernel/random/boot_id` |

Boot ids validate as UUID-shaped (`[0-9a-fA-F-]`, ≤128 bytes) at the
parse layer for flags and at the leg for env. `boot capture` also
takes `--duration` (1–86400, default 30).
