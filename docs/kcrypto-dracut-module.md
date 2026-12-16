<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Dracut module 87kryprobe (v0.5.0 P3B)

A minimal RHEL 10 dracut module that installs the P3A boot-capture
payload into the initramfs, so the counted 32-row ahash canary gates
`live_since` BEFORE the first cryptsetup device-mapper load. On the
tested RHEL 10.3 LUKS-root guest that first load happens inside
initramfs
(`systemd-cryptsetup@…` at 4.49 s, `cryptsetup.target` in initrd),
so the dracut path is in scope and the real-root unit alone would
observe nothing pre-load.

Pinned: dracut 107, systemd 257, kernel 6.12 (el10). RHEL 10 only —
cross-distro initramfs is a v0.5.0 non-goal.

## Purpose

Reproduce the P3A readiness contract inside the generated initramfs:
the same binary, the same aggregate BPF object, the same unit body,
the same 32-row canary, the same 30 s execution-to-live bound, the
same explicit receipts, the same boot-continues-on-failure
semantics. The module adds no payload of its own — it places P3A's
payload where the topology demands it.

## Installed file set

The module source is `packaging/dracut/87kryprobe/` (exactly two
files; the number 87 is install-order only — boot order comes from
the unit's `Before=cryptsetup.target`):

| Module file | Installed into the initramfs | Why |
|---|---|---|
| `module-setup.sh` | (build-time only, not installed) | `check` refuses a missing/incomplete payload at FATAL level (an explicitly requested module that fails check aborts the build, exit 1); `depends` names `systemd`; `install` places the three files below and aborts the build (`dfatal` + `exit 1` per helper) on any copy/link/mkdir failure; the binary probe requires a REGULAR executable and each payload copy re-asserts the installed regular-file shape, while the binary dest additionally re-asserts the installed executable bit (a mode-stripped binary installs as a regular non-executable file with a zero helper exit — `-f`-only would ship it unexecutable; a directory at the path — or swapped in before the copy — aborts, never ships hollow; the object and the unit stay `-f`-only — data files, never exec'd) |
| `kryprobe-boot.service` | `/etc/systemd/system/kryprobe-boot.service` | the initramfs capture unit (P3A body, `WantedBy=initrd.target`) |

`install()` places exactly these initramfs paths (pinned by test):

| Initramfs path | Source | Why |
|---|---|---|
| `/usr/local/bin/kryprobe` | `$KRYPROBE_PREFIX/bin/kryprobe` (`inst_binary`, ldd deps resolved) | the capture/finalize binary; the destination stays `/usr/local/…` even for staged prefixes because the unit's Exec lines are literal |
| `/usr/local/bin/kryprobe-bpf/kcrypto.bpf.o` | `$KRYPROBE_PREFIX/bin/kryprobe-bpf/kcrypto.bpf.o` | the aggregate BPF object, exe_dir-relative trusted path (H-SEC-01) |
| `/etc/systemd/system/kryprobe-boot.service` | `$moddir/kryprobe-boot.service` | the capture unit |
| `/etc/systemd/system/initrd.target.wants/kryprobe-boot.service` | symlink created by `install()` | enablement: pulls the unit into initrd boot (`Before=` alone orders but does not pull) |

Deliberately NOT installed: the persist unit (the store is not
writable in initramfs — persistence runs in real root, below), the
lifecycle BPF object (boot capture runs the aggregate profile —
P3A `production_capture` sets `LifecycleProfile::ApiReturns` and
loads only `kcrypto.bpf.o`; the lifecycle object has no boot
consumer), the workload helper and spine pair (boot capture uses
neither), kernel modules (`installkernel` is absent — BPF/BTF come
from the running kernel and sysfs), network anything (the module
uses none).

Initramfs constraints: minimal footprint (three files plus the
binary's libc closure), no network, no writes outside the unit's
owned rundir (`/run/kryprobe/boot/<boot-id>/`, same as P3A), and
fail-loud at every layer (build-time `check` AND `install` — the
module loop ignores `install()`'s return, so each helper aborts
via `exit 1`; run-time receipts).

Persistent opt-in: copying this directory into `modules.d` opts
every future build on the host into the capture payload — dracut
auto-includes installed modules whose `check()` passes, not just
explicit `--add kryprobe` runs. That is intended (the capture must
ride the images P3D boots); to opt back out, remove the directory
per "Removal procedure" below.

## Initramfs ordering point

- `WantedBy=initrd.target` (the ONE ordering delta from P3A's
  `WantedBy=multi-user.target`, which names a target that does not
  exist in initrd): the wants-symlink pulls the service into initrd
  boot.
- `Before=cryptsetup.target`: the service starts — and its
  `Type=notify` startup completes at `READY` — before the first
  cryptsetup device-mapper load. (This edge alone does not order
  the unit against the GENERATED cryptsetup instance — both can
  run before the target with cryptsetup first — so the live leg
  (§2) pins an explicit `Before=` on the actual instance.)
- `TimeoutStartSec=30s`: the same single bound, systemd process
  execution to `live_since`; the capture notifies `READY` at the
  gate decision, so the enforced bound IS the execution-to-live
  bound.
- `After=` is empty (the same documented gap as P3A): P3D extends it
  from the tested boot graph, then the module's unit is
  re-transcribed and the initramfs regenerated.

## Readiness mapping

Every P3A leg behaves identically in initramfs except the persist
trigger:

| P3A leg | In initramfs |
|---|---|
| `boot capture` (`ExecStart`) | runs in initrd; `READY` at the live/refusal decision releases cryptsetup ordering; the window keeps capturing |
| `boot finalize` (`ExecStopPost`) | runs in initrd on every stop (success, error, timeout kill); always exits 0 |
| persist trigger (`ExecStopPost` systemctl start) | intentional no-op in initrd: the persist unit is absent there, and the `-` prefix tolerates the failure |
| `boot persist` | runs in REAL ROOT, started once by the operator/P3D after boot (below) — the trigger moves because the initrd trigger target does not exist |

`/run` moves across switch-root (systemd moves the initrd `/run`
into the new root), so the rundir survives into real root and the
real-root persist leg hashes exactly what the initrd legs wrote. P3D
verifies the rundir's presence post-boot (first check of every leg).

Three switch-root cases (P3D records which one each leg took, with
the OBSERVED finalize branch — the branches below were read off
P3A's landed `run_boot_finalize`, never assumed):

- Window complete in initrd (expected on measured boots — the
  receipt's password-prompt boot switches root at ~48 s, long after
  the 30 s window ends): `session.json`, renders, `timing.json`,
  and `service-result.txt` are all present; persist directly. If
  finalize were re-run here it would take the killed-retry preserve
  branch (session present + result present ⇒ preserve
  byte-identically, exit 0 — a harmless no-op), but still skip it:
  the rule is result present ⇒ skip.
- Switch-root kill with a retained session but a missing result
  (fast boot, window still running): `service-result.txt` is ABSENT
  while `session.json` is present. Run `kryprobe boot finalize`
  ONCE in real root (same boot id — `/proc` still names it) before
  persist. OBSERVED branch: the no-synthesis path ("session present
  (capture emitted); no synthesis") — finalize records the
  manual-run verdict (`$SERVICE_RESULT`, default `unknown`) with
  `SYNTHESIZED=0` and backstops `timing.json`. It does NOT
  synthesize a shortfall receipt: `unknown` here rides a retained
  live/refusal session, never a
  `canary_attach_shortfall:hook=unknown,bucket=unobserved`
  synthesis. Never export a fabricated `SERVICE_RESULT` to force a
  timeout verdict.
- Switch-root kill with NO session (bundle partial or empty): the
  same single manual finalize takes the synthesis branch instead —
  R7 shortfall (`canary_attach_shortfall:hook=unknown,bucket=unobserved`)
  unless the manual verdict is a timeout with no `failure.txt`,
  which yields `canary_timeout:seen=0,elapsed_ms=<t0-measured, else
  unknown>`. Record the observed reason; never assert shortfall
  without reading the receipt. If the bundle is then still
  incomplete, persist refuses loudly per its completeness gate —
  record the refusal, do not hand-edit.

Carried state vs fresh invocation: systemd can serialize a failed
initrd service across switch-root when the same-named unit exists
in real root — and it does here (the real-root units are
installed, merely unenabled). So a real-root
`kryprobe-boot.service` showing `failed` may be CARRIED initrd
state, not a fresh real-root run. Distinguish them on every leg
with the invocation-bound evidence ladder (probed live on user
units — invocation semantics are manager-wide): record `systemctl
show kryprobe-boot.service -p
LoadState,ActiveState,SubState,Result,ExecMainStatus,InvocationID,ActiveEnterTimestampMonotonic`
AND the initrd invocation id from the unit's initrd journal rows
(`journalctl -b -o verbose` rows before the `systemd[1]: Switching
root` landmark carry `INVOCATION_ID=` / `_SYSTEMD_INVOCATION_ID=`,
one id per invocation — probed: three invocations left 4 rows each
under three distinct ids), then: (1) a current `InvocationID`
EQUAL to the journal initrd id plus a NONZERO
`ActiveEnterTimestampMonotonic` at or before the landmark is carried
initrd state; (2) a current id that DIFFERS from the journal initrd id means a fresh real-root
invocation ran — the `ActiveEnter` stamp is then STALE, not carried
evidence (probed on a `Type=notify` unit:
an active invocation (`InvocationID=aa25373923264603abc13252ba7700b5`,
`ActiveEnterTimestampMonotonic=590372470059`) restarted into a
pre-`READY` `/bin/false` failure
(`InvocationID=2025e1fbd045456388b3c1937ba07875`, `Result=exit-code`)
keeps the old stamp byte-identical while the id rotates — a
stamp-only rule misreads it as carried); (3) a ZERO or MISSING id
or stamp is UNPROVEN on carried-vs-fresh grounds, never "carried" (a
never-started unit shows an empty `InvocationID` with all-zero
stamps — probed: `ActiveEnterTimestampMonotonic=0`,
`InactiveEnterTimestampMonotonic=0`,
`ExecMainStartTimestampMonotonic=0`; a fresh `Type=notify` failure
before `READY` keeps `ActiveEnterTimestampMonotonic=0` — probed:
exit-code (`InvocationID=bae55a5bebf64abdba3ce6b240e09d83`,
`ExecMainStatus=1`) and bad-exec shapes both read 0 while
`InactiveEnterTimestampMonotonic` is nonzero); (4) no initrd rows
for the unit in the journal means the initrd id is unrecoverable —
that shape is UNPROVEN-by-construction for the carried question:
record UNPROVEN and re-run, never a verdict; (5) an EQUAL id with a
NONZERO stamp AFTER the landmark is contradictory — re-landmark, never a verdict
(one invocation cannot enter active after the switch-root that
killed it, so the landmark or the id was misread).

## P3A sync point

Every payload value in this module comes from the P3A boot capture
(`kryprobe-cli/src/boot.rs`, `docs/kcrypto-boot-capture.md`,
`packaging/systemd/`):

| Module value | P3A source |
|---|---|
| unit `[Unit]`/`[Service]` bodies | `render_capture_unit` in `kryprobe-cli/src/boot.rs` (must stay byte-identical) |
| `TimeoutStartSec=30s` | `BOOT_START_TIMEOUT_SECS` |
| `--duration 30` | `BOOT_DEFAULT_DURATION_SECS` |
| `/usr/local/bin/kryprobe` paths | `BOOT_DEFAULT_PREFIX` + `BOOT_EXE_REL` |
| `Before=cryptsetup.target`, empty `After=` | `BOOT_ORDER_BEFORE` / `BOOT_ORDER_AFTER` |
| persist-trigger Exec line | `BOOT_PERSIST_UNIT_NAME` render in `render_capture_unit` |
| object path `bin/kryprobe-bpf/kcrypto.bpf.o` (aggregate only) | `packaging/install.sh` layout + `production_capture` (`LifecycleProfile::ApiReturns`) |
| retry refusal exit (`exit 5`) | `BOOT_RETRY_REFUSAL_EXIT` |
| finalize byte-identical preserve on the retry verdict | `run_boot_finalize` preserve branch (`service.result`/`code`/`status`) |
| killed-retry preserve (session + recorded result ⇒ preserve, exit 0; double-finalize idempotent) | landed `run_boot_finalize` killed-retry branch |
| present-but-unopenable `failure.txt` ⇒ loud R7 refusal (never absent-handling); read-side `nlink==1` | landed `FailureShape` classification + `open_read_nofollow` |
| kill-leg proof (`TimeoutStartSec=100ms` + induction-only `KRYPROBE_BOOT_INDUCTION_STALL_MS=30000` stall; `Result=timeout` + `failure.txt` ABSENT + PID 1 START-timeout record + pre-stall line with no post-stall line; READY-observed INVALID; marker-gated acceptance) | landed `docs/kcrypto-boot-capture.md` TimeoutStartSec leg + `BOOT_ENV_INDUCTION_STALL_MS`/`BOOT_STALL_MAX_MS` + `run_boot_finalize` synthesis |
| timing rules (`timing.json` digit-strings-or-null; 30 s release gate on the RAW stamps — both present AND `t0 ≤ live` AND `live − t0 ≤ 30,000,000,000 ns` (an inverted pair never reaches the upper bound); `live_since_ns` null exactly when the gate never declared live; total null exactly when unmeasurable per the `exec_total_ms` arms; parsed total EQUALS `exec_total_ms(start, live)` as a consistency check — exact equality, no tolerance) | landed `BootTiming`/`render_timing`/`exec_total_ms` + `check_timing_binding` + `docs/kcrypto-boot-capture.md` receipt shapes |
| persist checks: companions bind by content (readiness value-equal, timing `live_since` matches session + total equals the stamps' measure, `SYNTHESIZED=1` never on live); renders persist on live AND interrupted verdicts on production capture paths, withheld only on the decided-refusal/typed-error paths (`copy_bundle_held` copies present validated inputs regardless of verdict; a required name absent from the held set fails; renames still copy gate-time bytes); store device (`st_dev` + `major:minor` + mountpoint) journaled, or a loud no-attribution note; automount-crossing paths refuse; operator-provisioned store | landed persist gate + `docs/kcrypto-boot-capture.md` |
| synth reasons: `canary_timeout:seen=0,elapsed_ms=<t0-measured, else unknown>` (timeout verdict, no `failure.txt`); `canary_attach_shortfall:hook=unknown,bucket=unobserved` (all other synthesis) | landed `synthesize_reason` + `BOOT_SYNTH_UNOBSERVED` |
| `WantedBy=initrd.target` | P3B-OWNED delta (no P3A source; never "synced" back) |

The `dracut_module` test suite compares the module unit against
`packaging/systemd/kryprobe-boot.service`: the only allowed
differences are the file header and `WantedBy`.

## Removal procedure

Touch only owned paths — the module directory, the regenerated
initramfs, and the optional real-root unit files:

```sh
rm -rf /usr/lib/dracut/modules.d/87kryprobe
# Fallback guard (same block as handoff §1 — every forced regen is
# gated on a VERIFIED recovery route for this exact kernel+image):
KVER=$(uname -r)
# Canonical targets: the image the regen overwrites AND the backup the
# guard's own `cp` writes — an entry booting FROM the backup path
# qualifies under a target-only check, then the guard destroys it.
# (`readlink -f` here always succeeds: `/boot` exists, and a missing
# LEAF still canonicalizes — verified live; only a missing parent
# fails, and `/boot` is the parent.)
TARGET_CANON=$(readlink -f "/boot/initramfs-$KVER.img")
BACKUP_CANON=$(readlink -f "/boot/initramfs-$KVER.img.pre-kryprobe")
FALLBACK=""
for entry in /boot/loader/entries/*.conf; do
    linux=$(awk '/^linux /{print $2; exit}' "$entry")
    [ -n "$linux" ] && [ -f "/boot$linux" ] || continue
    inits=$(awk '/^initrd /{print $2}' "$entry")
    [ -n "$inits" ] || continue
    # Multi-initrd entries load EVERY line (BLS): the entry qualifies
    # only when NO line resolves to the target image or the backup
    # image and ALL lines' files exist — a first-line pass beside a
    # dependent second line is still dependent. Comparison is on
    # CANONICALIZED paths (`readlink -f` after the existence check — a
    # literal string compare admits aliases: same file, other
    # spelling): no `initrd` line may resolve to the target or the backup.
    ok=1
    for initrd in $inits; do
        [ -f "/boot$initrd" ] || { ok=0; break; }
        resolved=$(readlink -f "/boot$initrd")
        if [ "$resolved" = "$TARGET_CANON" ] || [ "$resolved" = "$BACKUP_CANON" ]; then
            ok=0
            break
        fi
    done
    [ "$ok" = 1 ] && FALLBACK="$entry"
done
# Record + re-verify: the FIRST regen records the proven fallback;
# every later regen re-runs this scan and must select the SAME entry
# — a newly selected entry carries no regen until it is (re-)proven,
# including a boot, exactly like the first (see below).
PREV_FALLBACK=$(cat /root/kryprobe-boot/fallback-entry.txt 2>/dev/null || true)
if [ -n "$PREV_FALLBACK" ] && [ "$PREV_FALLBACK" != "$FALLBACK" ]; then
    echo "fallback entry changed ($PREV_FALLBACK -> $FALLBACK): boot-prove the new entry before it carries a regen"
    exit 1
fi
[ -n "$FALLBACK" ] && mkdir -p /root/kryprobe-boot && echo "$FALLBACK" > /root/kryprobe-boot/fallback-entry.txt
[ -n "$FALLBACK" ] \
    && echo "fallback entry: $FALLBACK" \
    && cp "/boot/initramfs-$KVER.img" "/boot/initramfs-$KVER.img.pre-kryprobe" \
    && cmp "/boot/initramfs-$KVER.img" "/boot/initramfs-$KVER.img.pre-kryprobe" \
    && dracut --force /boot/initramfs-$KVER.img
# Post-regen re-verify: re-run the scan predicate on the RECORDED
# entry's CURRENT bytes (a same-pathname re-list proves nothing — the
# entry or its images may have changed under the regen). The leg fails
# unless the recorded entry still qualifies NOW (this also fails loud
# when no fallback scanned — no quiet skip past the regen).
[ -n "$FALLBACK" ] || { echo "no fallback entry recorded — regen refused"; exit 1; }
RECORDED=$(cat /root/kryprobe-boot/fallback-entry.txt)
[ "$RECORDED" = "$FALLBACK" ] || { echo "recorded fallback entry changed ($FALLBACK -> $RECORDED) — re-verify fails"; exit 1; }
inits_now=$(awk '/^initrd /{print $2}' "$RECORDED")
[ -n "$inits_now" ] || { echo "recorded fallback entry has no initrd lines — re-verify fails"; exit 1; }
ok_now=1
for initrd_now in $inits_now; do
    [ -f "/boot$initrd_now" ] || { ok_now=0; break; }
    resolved_now=$(readlink -f "/boot$initrd_now")
    if [ "$resolved_now" = "$TARGET_CANON" ] || [ "$resolved_now" = "$BACKUP_CANON" ]; then
        ok_now=0
        break
    fi
done
[ "$ok_now" = 1 ] || { echo "recorded fallback entry no longer qualifies — re-verify fails"; exit 1; }
echo "post-regen re-verify: $RECORDED still qualifies"
lsinitrd | grep kryprobe   # expect: no output
```

The guard proves, in order: (1) a SELECTABLE fallback entry exists
whose kernel file exists, whose EVERY `initrd` line's file exists,
and NONE of whose `initrd` lines resolves to the target OR the
backup (multi-initrd entries load every line — a dependent second
line disqualifies; comparison is on canonicalized paths, so an alias
of the target disqualifies too; the `/boot`-join assumes the RHEL 10
default XBOOTLDR layout — if the guest differs, adapt the join and
record the adaptation); (2) the SAME entry as every prior regen —
the first regen records the proven fallback and each later regen
re-verifies the scan still selects it (a newly selected entry is
(re-)proven including a boot before it carries a regen); (3) a
TESTED restore path — the current image retained and byte-verified
with `cmp`, and (on the first regen on the guest) the fallback
entry booted once via the console menu to prove the restore
end-to-end before relying on it; (4) the RECORDED entry still
qualifies AFTER the regen — the scan predicate re-run on its current
bytes (a same-pathname re-list would prove nothing). The regen output
is passed EXPLICITLY (positional image, per the dracut 107 usage
line), so the guard's backup provably covers the written path. The
`&&` chain aborts the sequence on ANY failure — a failed retain
never reaches `dracut --force`.

To also remove the real-root units (they were never enabled):
`rm -f /etc/systemd/system/kryprobe-boot.service
/etc/systemd/system/kryprobe-boot-persist.service`. The rundir is
tmpfs (gone on reboot); the store
(`/var/lib/kryprobe/boot/<boot-id>/`) is evidence — keep it or
delete it explicitly, never implicitly.

## P3D handoff — initramfs legs on the LUKS guest

Guest: owned encrypted RHEL 10.3, dracut 107. Install kryprobe on
the guest FIRST (binary plus the aggregate BPF object at
`/usr/local/…` via the qualified install path), then:

### 1. Install the module and regenerate

```sh
# Transfer the module source onto the guest first (the qualified
# install path does not put it there). This copy is a PERSISTENT
# OPT-IN: once installed, the module rides every future dracut
# build on the guest (passing check ⇒ auto-included), not just
# `--add kryprobe` runs — remove it per "Removal procedure" to opt out.
scp -r packaging/dracut/87kryprobe root@<guest>:/usr/lib/dracut/modules.d/
# Then on the guest — real-root units WITHOUT enabling either
# (presence is harmless; enablement is the hazard — see below):
kryprobe boot units --prefix /usr/local --out-dir /etc/systemd/system
# Fallback guard: gate the regen on a VERIFIED recovery route for
# this exact kernel+image (selectable entry + tested restore path).
# The `&&` chain aborts on ANY failure — a failed retain never
# reaches `dracut --force`:
KVER=$(uname -r)
# Canonical targets: the image the regen overwrites AND the backup the
# guard's own `cp` writes — an entry booting FROM the backup path
# qualifies under a target-only check, then the guard destroys it.
# (`readlink -f` here always succeeds: `/boot` exists, and a missing
# LEAF still canonicalizes — verified live; only a missing parent
# fails, and `/boot` is the parent.)
TARGET_CANON=$(readlink -f "/boot/initramfs-$KVER.img")
BACKUP_CANON=$(readlink -f "/boot/initramfs-$KVER.img.pre-kryprobe")
FALLBACK=""
for entry in /boot/loader/entries/*.conf; do
    linux=$(awk '/^linux /{print $2; exit}' "$entry")
    [ -n "$linux" ] && [ -f "/boot$linux" ] || continue
    inits=$(awk '/^initrd /{print $2}' "$entry")
    [ -n "$inits" ] || continue
    # Multi-initrd entries load EVERY line (BLS): the entry qualifies
    # only when NO line resolves to the target image or the backup
    # image and ALL lines' files exist — a first-line pass beside a
    # dependent second line is still dependent. Comparison is on
    # CANONICALIZED paths (`readlink -f` after the existence check — a
    # literal string compare admits aliases: same file, other
    # spelling): no `initrd` line may resolve to the target or the backup.
    ok=1
    for initrd in $inits; do
        [ -f "/boot$initrd" ] || { ok=0; break; }
        resolved=$(readlink -f "/boot$initrd")
        if [ "$resolved" = "$TARGET_CANON" ] || [ "$resolved" = "$BACKUP_CANON" ]; then
            ok=0
            break
        fi
    done
    [ "$ok" = 1 ] && FALLBACK="$entry"
done
# Record + re-verify: the FIRST regen records the proven fallback;
# every later regen re-runs this scan and must select the SAME entry
# — a newly selected entry carries no regen until it is (re-)proven,
# including a boot, exactly like the first (Removal procedure).
PREV_FALLBACK=$(cat /root/kryprobe-boot/fallback-entry.txt 2>/dev/null || true)
if [ -n "$PREV_FALLBACK" ] && [ "$PREV_FALLBACK" != "$FALLBACK" ]; then
    echo "fallback entry changed ($PREV_FALLBACK -> $FALLBACK): boot-prove the new entry before it carries a regen"
    exit 1
fi
[ -n "$FALLBACK" ] && mkdir -p /root/kryprobe-boot && echo "$FALLBACK" > /root/kryprobe-boot/fallback-entry.txt
[ -n "$FALLBACK" ] \
    && echo "fallback entry: $FALLBACK" \
    && cp "/boot/initramfs-$KVER.img" "/boot/initramfs-$KVER.img.pre-kryprobe" \
    && cmp "/boot/initramfs-$KVER.img" "/boot/initramfs-$KVER.img.pre-kryprobe" \
    && dracut --force --add kryprobe /boot/initramfs-$KVER.img
# Post-regen re-verify: re-run the scan predicate on the RECORDED
# entry's CURRENT bytes (a same-pathname re-list proves nothing — the
# entry or its images may have changed under the regen). The leg fails
# unless the recorded entry still qualifies NOW (this also fails loud
# when no fallback scanned — no quiet skip past the regen).
[ -n "$FALLBACK" ] || { echo "no fallback entry recorded — regen refused"; exit 1; }
RECORDED=$(cat /root/kryprobe-boot/fallback-entry.txt)
[ "$RECORDED" = "$FALLBACK" ] || { echo "recorded fallback entry changed ($FALLBACK -> $RECORDED) — re-verify fails"; exit 1; }
inits_now=$(awk '/^initrd /{print $2}' "$RECORDED")
[ -n "$inits_now" ] || { echo "recorded fallback entry has no initrd lines — re-verify fails"; exit 1; }
ok_now=1
for initrd_now in $inits_now; do
    [ -f "/boot$initrd_now" ] || { ok_now=0; break; }
    resolved_now=$(readlink -f "/boot$initrd_now")
    if [ "$resolved_now" = "$TARGET_CANON" ] || [ "$resolved_now" = "$BACKUP_CANON" ]; then
        ok_now=0
        break
    fi
done
[ "$ok_now" = 1 ] || { echo "recorded fallback entry no longer qualifies — re-verify fails"; exit 1; }
echo "post-regen re-verify: $RECORDED still qualifies"
lsinitrd | grep kryprobe
```

Expect: build exit 0; `lsinitrd` shows
`usr/local/bin/kryprobe`, `kryprobe-bpf/kcrypto.bpf.o` (aggregate
only — no lifecycle object),
`etc/systemd/system/kryprobe-boot.service`, and the
`initrd.target.wants` symlink.

do NOT enable `kryprobe-boot.service` in real root: a real-root
capture run would find the initramfs invocation's rundir and refuse
(P3A invocation binding, exit 5, nothing written), and its finalize
would preserve the initramfs evidence byte-identically — no
corruption. The hazard is ordering and pollution instead: the
refused unit's persist trigger would auto-start
`kryprobe-boot-persist.service` in real root, firing persist BEFORE
the kill-branch finalize-then-persist recovery runs (persisting or
loudly refusing a partial bundle outside the recorded leg), and the
refused capture would land as a failed real-root unit, breaking the
"no failed unit carries into real root" expectation the failure
legs assert. The dracut path runs capture in initrd and persist in
real root; the real-root capture unit stays disabled.

Fail-loud control (proves the build refuses a hollow module): move
`/usr/local/bin/kryprobe` aside, then build against a DISPOSABLE output
path outside `/boot` placed inside an owned private temp dir —
dracut 107 resolves the positional output with `readlink -f`, so a
fixed `/tmp` path pre-symlinked into `/boot` would turn a negative
control that unexpectedly PASSES into a `/boot` write:
```sh
CONTROL_DIR=$(mktemp -d /tmp/kryprobe-control-XXXXXX)
[ -O "$CONTROL_DIR" ] && [ "$(stat -c %a "$CONTROL_DIR")" = "700" ] \
    || { echo "control dir not owned-private — leg fails"; exit 1; }
CONTROL_IMG="$CONTROL_DIR/missing-bin.img"
[ ! -e "$CONTROL_IMG" ] || { echo "control output not fresh — leg fails"; exit 1; }
resolved=$(readlink -f "$CONTROL_IMG")
case "$resolved" in
    /boot/*|/boot) echo "control output resolves into /boot — leg fails"; exit 1 ;;
esac
dracut --force --add kryprobe "$CONTROL_IMG"
```
(the output is the positional image path per `dracut [OPTION...]
[<image> [<kernel version>]]`, so a negative control that
unexpectedly PASSES overwrites a disposable file, never the good
image), expect exit 1 with `87kryprobe: missing payload …` and
`Module 'kryprobe' cannot be installed.` Remove the control dir
(`rm -rf "$CONTROL_DIR"`). Restore, regenerate
(fallback guard).

### 2. Boot and verify the live leg

BEFORE the boot: pin the graph edge to the ACTUAL cryptsetup
instance. `Before=cryptsetup.target` alone does not order
kryprobe-boot against the generated instance (both can run before
the target with cryptsetup first), so resolve the root-mapping
instance name on the guest (from the P3C cryptsetup-window file —
`systemd-cryptsetup@luks\x2d<uuid>.service` form), add an explicit
`Before=<that instance>` line to the MODULE's unit beside the
target edge, and regenerate (fallback guard, §1). Record the
instance name; it is guest-specific and stays out of the shipped
module.

Reboot, unlock LUKS, then:

```sh
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
ls /run/kryprobe/boot/$BOOT_ID/
cat /run/kryprobe/boot/$BOOT_ID/readiness.json
cat /run/kryprobe/boot/$BOOT_ID/timing.json
kryprobe report /run/kryprobe/boot/$BOOT_ID/session.json
journalctl -b -o short-monotonic | grep -E "device-mapper|systemd-cryptsetup@|kryprobe-boot"
```

Expect: the rundir holds `session.json`, `readiness.json`,
`report.txt`, `report.json`, `events.jsonl`, `timing.json`, and
`service-result.txt`; `readiness.json` shows `canary_seen: 32`,
`canary_expected: 32`, and a `live_since_ns`; `timing.json` carries
digit-string stamps; the 30 s release gate compares the RAW stamps
(both present AND `t0 ≤ live` AND `live − t0 ≤ 30,000,000,000 ns` — the floored
`exec_to_live_ms` renders 30000 up to ~1 ms past the gate, so the ms value never decides release;
the lower bound runs FIRST — an inverted pair never reaches the upper
bound); as a consistency check the parsed
total EQUALS the stamps' own measure (`live − t0`, exact equality, no
tolerance — a planted total beside honest stamps refuses at persist).
Worked examples (ns): `t0 = 5,000,000,000, live = 35,000,000,000`
passes (difference exactly the bound); `t0 = 5,000,000,000, live =
35,000,000,001` fails (one past the bound); `t0 = 2,000,000, live =
1,000,000` fails — inverted, the lower bound rejects before the upper
bound is even read; a missing stamp fails (both present is required);
`live_since_ns` is null exactly when the gate
never declared live, and `exec_to_live_ms` is null exactly when
the total is unmeasurable — no live declaration, a missing t0
(rendered `"unknown"`, never a substituted clock), or an inverted
`t0 > live` (per the `exec_total_ms` arms); the report shows at
least one non-canary kernel-crypto row. Record
which switch-root case the leg took (result present with the initrd
verdict, retained-session recovery, or synthesis recovery).

Pre-load proof (ALL THREE required — the journal grep above is
landmarks only: a row emitted after the table load but before
`Finished` passes a journal comparison, so journal order alone
proves nothing):

(a) Graph edge: the baked unit carries the explicit
`Before=<actual instance>` line (verify from the module source +
regen log, or by extracting the unit with `lsinitrd`), AND the
initrd journal shows the instance's `Starting` line after
kryprobe-boot's completion — the edge held on this boot, not just
on paper.

(b) P3C load timestamp: the §A.7 pass output for the SAME boot —
the earliest attributed row's timestamp (pinned comm
`systemd-cryptse` + root unlock PID, `trace_clock=mono` sharing
the CLOCK_MONOTONIC base with the journal and the receipt), with
enrollment proven (the §A.5 `module-enablement.txt` receipt names
the wired enabler unit with `LoadState=loaded`, `Result=success`,
AND a nonzero `ExecMainStartTimestampMonotonic` —
`Result=success` is the service's INITIAL value, so a
loaded-never-ran unit reports it with a zero start timestamp and
result-plus-loaded without a nonzero start stays unproven — plus
in-window rows from the pinned actor). The enrollment path itself
is P3D/coordinator-wired per P3C (an initramfs-side write of the
module symbol via this module's ordering — not a module change):
without the enablement evidence (the ordered unit's success plus
the module symbol's presence in the post-boot `set_ftrace_filter`
readback) the load timestamp is INCOMPLETE on module grounds.
No §A.7 pass ⇒ no pre-load proof, however early the receipt looks.

(c) Dual timestamp comparison against that load: the load boundary
is the EARLIER of the two §A.7 surfaces — the ftrace surface (the
earliest attributed `dm_table_add_target` row's mono timestamp)
and the journal surface (the cryptsetup window's JSON Starting
endpoint `__MONOTONIC_TIMESTAMP`). BOTH the receipt's
`live_since_ns` AND a timestamped NON-CANARY row's `ts_ns`
(session.json `rows[]`; take a foreign-TGID row — foreign rows
never join the own-TGID canary tally, so one is necessarily
non-canary; own TGID = the `_PID` of the `kryprobe: live canary=`
gate line) must be STRICTLY BEFORE that earlier boundary. Record
all four stamps (both surfaces, both receipt stamps). Either
receipt stamp at or after the boundary fails the leg.

### 3. Persist in real root

```sh
systemctl start kryprobe-boot-persist.service
systemctl show kryprobe-boot-persist.service -p Result
ls /var/lib/kryprobe/boot/$BOOT_ID/
(cd /var/lib/kryprobe/boot/$BOOT_ID && sha256sum -c SHA256SUMS)
journalctl -b -p info | grep "boot persist"
```

Expect: `Result=success`; the store holds the complete bundle;
`sha256sum -c` verifies every line. The persist gate is P3A landed:
companions bind by CONTENT (`readiness.json` value-equals the
session's embedded readiness, `timing.json`'s `live_since` matches
the session's declaration AND its total equals the stamps' measure,
`SYNTHESIZED=1` never rides a live session); on production capture
paths the three renders persist on live AND interrupted verdicts (the
`Ok` arm renders every returned outcome — `finish_boot_session`,
single caller, writes the reports unconditionally while `live_since`
comes only from the receipt — so an interrupted/stopped capture
persists renders beside null timing (with a session only when one was
retained), per the landed guide's `Interrupted / stopped undecided`
row and the `LiveOutcome.interrupted` shape; renders are withheld only
on the decided-refusal/typed-error paths, whose arms write
session+timing/failure+timing and no renders — so a production refusal
bundle legitimately omits them; the copy layer itself,
`copy_bundle_held`, copies whatever present validated held inputs
regardless of verdict — a direct caller handing it renders beside a
refusal verdict gets them copied); a
required name absent from the held set fails loudly with no
partial manifest (the actual failure condition — in production the
gate and the copy share one collection, so this fires only for
direct callers); a pathname renamed after collection still copies
the gate-time bytes (held-handle design — the pinned inode, not the
pathname, is copied). Every run journals its landing device
(`boot persist: store <dir> on device <st_dev> (<major:minor>) at
mount <mountpoint> (<fstype>)` — `st_dev` plus the covering
mountpoint's `major:minor`, resolved by mount ancestry when several
rows share the device) or a loud no-attribution note (no table mount
matches the device, or ancestry cannot single one out) — record
whichever landed, and confirm the mount is the intended store
filesystem, not an underlying dir. The store is
operator-provisioned: a store path crossing an automount refuses
loudly before touching storage (no mount is ever activated).

### 4. Second boot

BEFORE the reboot, record bundle-1's hashes independently (a
wholesale consistent replacement of bundle + manifest would
re-verify together — the baseline must predate boot 2): in the
bundle-1 store directory run `sha256sum -c SHA256SUMS`, then
`sha256sum * > /root/kryprobe-boot/boot1-hashes.txt`. Reboot
again; run the manual persist FIRST (same `systemctl start`
as §3 — persistence on this path is always the manual real-root
leg), THEN check: a distinct boot-ID directory in the store with
the first boot's files preserved (`boot persist` never deletes —
re-verify the first bundle's hashes with `sha256sum -c` AFTER the
second persist lands AND compare against the INDEPENDENT baseline
`/root/kryprobe-boot/boot1-hashes.txt`, proving the second run
mixed nothing in and replaced nothing wholesale).

### 5. Failure legs (each must let boot continue with an explicit incomplete receipt)

Mirror P3A's induction, with the initramfs twist: drop-ins under
real-root `/etc/systemd/system/` do NOT reach the baked-in initramfs
unit — edit the MODULE's unit and regenerate instead:

- Missing object, TWO legs (the build control alone leaves r4's
  boot-continuation requirement open — keep it AND boot the
  missing object):
  - Build control: move the installed BPF object aside, regenerate
    against a DISPOSABLE output path outside `/boot` placed inside
    an owned private temp dir (same hostile-symlink reason as §1 —
    dracut 107 resolves the positional output with `readlink -f`):
    ```sh
    CONTROL_DIR=$(mktemp -d /tmp/kryprobe-control-XXXXXX)
    [ -O "$CONTROL_DIR" ] && [ "$(stat -c %a "$CONTROL_DIR")" = "700" ] \
        || { echo "control dir not owned-private — leg fails"; exit 1; }
    CONTROL_IMG="$CONTROL_DIR/missing-obj.img"
    [ ! -e "$CONTROL_IMG" ] || { echo "control output not fresh — leg fails"; exit 1; }
    resolved=$(readlink -f "$CONTROL_IMG")
    case "$resolved" in
        /boot/*|/boot) echo "control output resolves into /boot — leg fails"; exit 1 ;;
    esac
    dracut --force --add kryprobe "$CONTROL_IMG"
    ```
    (the positional image path, as in §1), expect the BUILD to
    refuse (exit 1, the `87kryprobe: missing payload …` line) —
    the module check fires before any image is written, and the
    disposable path keeps a negative control that unexpectedly
    PASSES from overwriting the good image. Remove the control dir,
    restore, regenerate (fallback guard).
  - Disposable-image boot: unpack the GOOD image outside `/boot`,
    delete the object, repack under a DISTINCT name — never
    overwrite the good image — and boot it once via a one-shot
    loader entry:
    ```sh
    KVER=$(uname -r)
    # Fail-closed recipe: any failed staging/extract/remove/repack line
    # stops the leg right there (no silent continuation into a garbage
    # repack). Options verified live on bash 5.3 (`bash -c 'set -euo
    # pipefail'` exits 0; `errexit`/`nounset`/`pipefail` all listed
    # under `set -o`); re-run that one-liner on the guest before the leg.
    set -euo pipefail
    file /boot/initramfs-$KVER.img   # match its compression below (zstd shown)
    rm -rf /tmp/kobjmissing && mkdir -p /tmp/kobjmissing && cd /tmp/kobjmissing
    /usr/lib/dracut/skipcpio /boot/initramfs-$KVER.img | zstd -d | cpio -id
    # Extraction gate: a failed extract leaves no payload — the
    # absence test below would still succeed and repack garbage. The
    # leg fails unless the extract produced the boot payload:
    [ -f usr/local/bin/kryprobe ] && [ -f etc/systemd/system/kryprobe-boot.service ] \
        || { echo "extraction produced no payload — leg fails"; exit 1; }
    # Object-present gate: a partial extraction can drop ONLY the
    # object and still pass the binary+unit gate above. The leg fails
    # unless THIS image carried the object before the deletion below:
    [ -f usr/local/bin/kryprobe-bpf/kcrypto.bpf.o ] \
        || { echo "object absent pre-delete — leg fails"; exit 1; }
    rm usr/local/bin/kryprobe-bpf/kcrypto.bpf.o
    [ ! -e usr/local/bin/kryprobe-bpf/kcrypto.bpf.o ] \
        && find . -print0 | cpio -o --format=newc --null | zstd > /boot/initramfs-$KVER-kobjmissing.img
    cp /boot/loader/entries/<good-entry>.conf /boot/loader/entries/kobjmissing.conf
    # Edit kobjmissing.conf: new title, initrd line -> /initramfs-$KVER-kobjmissing.img
    # (keep the same linux line). Boot it ONCE from the console menu —
    # never set it default.
    ```
    Expect: capture exit 4 (typed pre-gate error), `failure.txt`
    PRESENT in the rundir with the object-specific detail
    (`DETAIL=live session unusable: kcrypto object: object missing
    (tried KRYPROBE_BPF_DIR=…, &lt;candidate&gt;: No such file or
    directory (os error 2); …)` — exit 4 plus `failure.txt` plus R7
    alone also fit gate/detect/denied `Unusable` errors, and bare
    `kcrypto object:` also fits other locator failures, so require
    the absent-specific detail: `grep -F 'kcrypto object: object
    missing (tried'` AND `grep -F 'No such file or directory (os
    error 2)'` on the rundir's `failure.txt` must BOTH match), the
    synthesized R7 receipt
    `canary_attach_shortfall:hook=unknown,bucket=unobserved` with
    `SYNTHESIZED=1`, `live_since` withheld, boot reaching its
    target, persist `Result=success`. Bind the selected entry and the
    exact detail to the measured boot — record all three under
    `/root/kryprobe-boot/` BEFORE deleting the disposable image and
    entry, then re-run BOTH greps on the RECORDED copy (a detail read
    off an unrecorded rundir binds to nothing):
    ```sh
    set -euo pipefail
    BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
    cat /proc/cmdline > /root/kryprobe-boot/kobjmissing-cmdline.txt
    cp /boot/loader/entries/kobjmissing.conf /root/kryprobe-boot/kobjmissing-entry.txt
    cp /run/kryprobe/boot/$BOOT_ID/failure.txt /root/kryprobe-boot/kobjmissing-failure.txt
    grep -F 'kcrypto object: object missing (tried' /root/kryprobe-boot/kobjmissing-failure.txt
    grep -F 'No such file or directory (os error 2)' /root/kryprobe-boot/kobjmissing-failure.txt
    ```
    Afterwards delete the disposable image + entry and re-list `/boot`.
    Record the receipt.
- Attach failure: boot a kernel whose BTF lacks the digest hook,
  expect the R7 emit/synthesize path with `live_since` withheld.
- Gate-decision leg: raise the bound in the MODULE unit
  (`TimeoutStartSec=120s`), regenerate (fallback guard, §1), boot,
  expect live or a gate-decided refusal with `SYNTHESIZED=0`
  (same bar as P3A); restore, regenerate (fallback guard).
- Exact-31 leg (r4 REQUIRED): repeat the P3A exact-31 stimulus in
  initramfs under the raised-bound MODULE-unit leg above — NOT
  covered by P3A's real-root leg (the real-root capture unit stays
  disabled on this path); same bar and REQUIRED+ESCALATE
  disposition: if no stimulus clears it, record the missing guest
  receipt as an explicit gap.
- `TimeoutStartSec` leg (systemd kill, lowered bound + controlled
  stall): edit the MODULE unit (`TimeoutStartSec=100ms` plus
  `Environment=KRYPROBE_BOOT_INDUCTION_STALL_MS=30000`), regenerate
  (fallback guard, §1), boot, expect the kill DURING the controlled
  stall plus a SYNTHESIZED `canary_timeout:seen=0,elapsed_ms=…`
  (t0-measured ≈ 100 ms, or `unknown` when no t0 stamp survived —
  never the stock 30000); `SYNTHESIZED=1`, no gate journal lines.
  The 100 ms value is exact: ~2 decades above exec-to-t0-stamp
  latency (µs–ms), so the t0 stamp survives and the elapsed is
  measured rather than `unknown`; ~2 decades below the 30 s stall,
  so scheduling jitter cannot bridge the gap — and the leg
  completes in well under a second. The stall is induction-only
  (honored only through this MODULE-unit edit — the packaged units
  never set it): it fires after the t0 stamp write and before the
  gate wait, so the 30 s sleep exceeds the 100 ms bound 300× — on a
  guest that reaches the stall, the kill lands in the stall,
  pre-gate and pre-READY. Prove the kill with the actual systemd
  result: `Result=timeout` on the capture unit — the lowered bound
  plus a synth receipt alone does not prove a pre-`READY` stall (a
  fast typed failure synthesizes identically) — and
  require `failure.txt` ABSENT (a present handoff means the
  typed-error path, not the kill). `Result=timeout` alone still admits a
  stop-phase timeout, so also require the PID 1 START-timeout
  record: the journal line `start operation timed out` for
  `kryprobe-boot.service` (not `stop operation timed out`, which
  proves a stop-phase expiry instead), plus the journal pre-stall
  line (`induction stall: sleeping 30000 ms before the gate`) with
  NO post-stall line (`induction stall complete`) —
  killed in the stall. Acceptance is marker-gated: a timeout before
  the pre-stall
  marker leaves the run UNPROVEN — re-run the leg, never a pass,
  never a failure verdict. READY-observed means the leg INVALID: if
  the journal shows `READY` was reached, re-run the leg — a `READY`
  boot never passes the kill leg. Restore the MODULE unit,
  regenerate (fallback guard).
- Per-outcome checks (every leg): capture unit state matches the
  leg (`is-failed` with `Result=timeout`/`exit-code` on failure
  legs — note: query the INITRD journal via
  `journalctl -b` for the initrd unit lines, since the real-root
  unit never ran); boot reached its target (`default` target —
  `multi-user.target` — active); persist `Result=success`
  with the complete store bundle; `systemctl is-system-running`
  reports `degraded` on failed-unit legs only if a real-root unit
  failed — the initrd capture failure does NOT carry a failed unit
  into real root, so record the degraded state explicitly per leg.

### 6. Remove

Per "Removal procedure" above; `lsinitrd | grep kryprobe` must be
empty afterwards.
