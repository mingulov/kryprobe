<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Boot ftrace + audit recipes (Phase 3, P3C)

Execution-ready recipes for the tested encrypted-boot topology.
P3D executes these on the guest; this document is the execution
script. No code changes ride with it.

Scope (r4 §Phase 3): a kernel-command-line ftrace recipe for
pre-userspace KATs (Recipe A) and an audit-backlog recipe for
supporting boot context (Recipe B). Out of scope: the boot unit
(P3A), the dracut module (P3B), and any guest execution (P3D).

## 0. Tested topology (pins)

Observed by read-only SSH probe on 2026-12-15
(`rocky@localhost:2283`, no guest changes). The full boot
timeline lives in the workspace receipt
`evidence/kcrypto-v050-p3/topology-timeline.txt`; the lines
that matter here are quoted inline so this recipe does not
depend on uncommitted files. Journal stamps below are shown
in `-o short-monotonic` form (monotonic seconds since boot),
the human-readable form; §A.7 decides attribution on the
JSON header stamps (`__MONOTONIC_TIMESTAMP`), never on the
displayed rendering.

| Pin | Value |
|---|---|
| Guest OS | Rocky Linux 10.3 |
| Kernel | `6.12.0-264.16.1.el10_3.x86_64` |
| Init | `systemd 257` (`257-33.el10.rocky.0.1`) |
| Initramfs | dracut `107-11.el10` (systemd modules present) |
| Root | LUKS2 on `/dev/vda3`, LVM `rl/root` + `rl/swap` |
| LUKS UUID | `966acf87-66d5-42ff-94df-227a4d572bbc` |
| Mapper | `luks-966acf87-66d5-42ff-94df-227a4d572bbc` |
| Cipher (recorded) | `aes-xts-plain64` with a 512-bit master key |
| LUKS open site | initramfs (dracut path DECIDED: first cryptsetup device-mapper load precedes switch-root) |
| `rd.luks.uuid` | `luks-966acf87-66d5-42ff-94df-227a4d572bbc` |
| FIPS mode | off: `/proc/sys/crypto/fips_enabled` reads `0`; the `fips-crypto-policy-overlay` unit skips (`ConditionKernelCommandLine=fips=1` unmet) |

Receipt landmarks (monotonic seconds since boot):

- `[    3.852275]` `device-mapper: ioctl: 4.50.0-ioctl
  (2025-04-28) initialised: dm-devel@lists.linux.dev` — driver
  registration (`dm_init`), NOT a table load: `DM_TABLE_LOAD`
  ioctls arrive later, inside the cryptsetup service window
  (§A.7). Kept as a boot landmark only; it never satisfies
  the load-boundary rule.
- `[    4.492515]` `systemd-cryptsetup@luks-966acf87-….service`
  starts (initramfs, pre-switch-root). This opens the
  root-mapping table-load window (§A.7).
- `[   46.129250]` that service finishes — the ~42s gap is the
  passphrase prompt wait, not crypto work. This closes the
  window.
- `[   39.213615]` `systemd-cryptsetup[567]: Set cipher aes,
  mode xts-plain64, key size 512 bits for device
  /dev/disk/by-uuid/966acf87-…` — the in-window
  fresh-activation marker (§A.7). The recorded boot carries
  exactly one such line and zero `already active` /
  `activated externally` lines (the hollow-success markers).
- `[   47.900960]` `initrd-switch-root.target` reached;
  `[   50.561755]` switch-root done.

Cryptsetup actor (probed): the marker's `_COMM` is
`systemd-cryptse` — the 15-char truncation of the service
binary basename (`/usr/lib/systemd/systemd-cryptsetup`,
symlinked to `/bin/systemd-cryptsetup`) — and its `_PID`
is `567` on the recorded boot. §A.7 attributes
in-window rows only to this comm AND to the root unlock
PID (the `_PID` on the unit-scoped fresh-marker line —
root service unit plus the §0 LUKS UUID).

KAT readout lines (same probe, kernel-journal greps —
§A.6 matches against these):

```text
atomic64_test: passed for x86-64 platform with CX8 and with SSE
x86/mm: Checked W+X mappings: passed, no W+X pages found.
Loading compiled-in X.509 certificates
Loaded X.509 cert 'Rocky Enterprise Software Foundation: Rocky Linux kernel signing key: …'
Running certificate verification RSA selftest
Running certificate verification ECDSA selftest
```

No per-algorithm kernel-crypto KAT success lines appeared
on the probed boot (FIPS off) — an observation of the probed boot
(see §A.6); per-algorithm failures can log outside FIPS, so only
the absent success lines are the observation.

Current guest kernel command line (pre-recipe, exact):

```boot-cmdline
BOOT_IMAGE=(hd0,gpt2)/vmlinuz-6.12.0-264.16.1.el10_3.x86_64 root=/dev/mapper/rl-root ro console=tty0 crashkernel=2G-64G:256M,64G-:512M resume=UUID=7dd5d7ff-b511-415a-ab8a-0763739c387e rd.luks.uuid=luks-966acf87-66d5-42ff-94df-227a4d572bbc rd.lvm.lv=rl/root rd.lvm.lv=rl/swap console=ttyS0,115200n8
```

Expected command line after applying Recipes A+B (additions
appended; nothing existing removed or reordered). The run
records ONE buffer request — the recorded buffer request:
`8M` on the initial run, `16M` after the prescribed retry
(§A Failure modes). Apply AND acceptance both use the
recorded request; a 16M run compares against the 16M line,
never the 8M line:

```boot-cmdline
BOOT_IMAGE=(hd0,gpt2)/vmlinuz-6.12.0-264.16.1.el10_3.x86_64 root=/dev/mapper/rl-root ro console=tty0 crashkernel=2G-64G:256M,64G-:512M resume=UUID=7dd5d7ff-b511-415a-ab8a-0763739c387e rd.luks.uuid=luks-966acf87-66d5-42ff-94df-227a4d572bbc rd.lvm.lv=rl/root rd.lvm.lv=rl/swap console=ttyS0,115200n8 ftrace=function ftrace_filter=crypto_alloc_tfm_node,crypto_ahash_digest,crypto_skcipher_encrypt,crypto_skcipher_decrypt,dm_table_add_target trace_buf_size=8M trace_clock=mono audit=1 audit_backlog_limit=8192
```

Expected command line after the prescribed 16M retry (only
`trace_buf_size` differs):

```boot-cmdline
BOOT_IMAGE=(hd0,gpt2)/vmlinuz-6.12.0-264.16.1.el10_3.x86_64 root=/dev/mapper/rl-root ro console=tty0 crashkernel=2G-64G:256M,64G-:512M resume=UUID=7dd5d7ff-b511-415a-ab8a-0763739c387e rd.luks.uuid=luks-966acf87-66d5-42ff-94df-227a4d572bbc rd.lvm.lv=rl/root rd.lvm.lv=rl/swap console=ttyS0,115200n8 ftrace=function ftrace_filter=crypto_alloc_tfm_node,crypto_ahash_digest,crypto_skcipher_encrypt,crypto_skcipher_decrypt,dm_table_add_target trace_buf_size=16M trace_clock=mono audit=1 audit_backlog_limit=8192
```

Recovery pins (probed): BIOS boot (`/sys/firmware/efi`
absent), so GRUB loads the generated config
`/boot/grub2/grub.cfg` (root-only). That generated config
carries effective top-level serial lines (`serial
--speed=115200`, `terminal_input serial console`,
`terminal_output serial console`) with a 5s menu timeout
(`set timeout_style=menu`, `set timeout=5` — both
indented, so the preflight greps allow leading
whitespace). The generated config's `12_menu_auto_hide`
section is EMPTY (probed): EL10's auto-hide generator
emits nothing on serial-console systems, so no later
override wins over the top-level timeout lines — the
preflight re-proves all of this per run. Both listed
entries carry an initramfs that exists on disk (probed).
`grub2-editenv` shows
`saved_entry=d8155968dc38429ebb4d9bacec9e232a-6.12.0-264.16.1.el10_3.x86_64`
(the grubby DEFAULT id) and NO `next_entry` line. Two
entries exist with distinct kernel paths (index 0 the
default kernel, index 1 the rescue kernel).

## Recipe A — kernel-command-line ftrace for pre-userspace KATs

Goal: boot with the function tracer restricted to five stable
crypto/device-mapper symbols, then read the pre-userspace KAT
output and timestamp the first root-mapping table load from
two independent surfaces (ftrace `dm_table_add_target` rows
plus the journal cryptsetup-unit window).

### A.1 Exact command-line additions

Append exactly these four tokens (order as shown):

```text
ftrace=function ftrace_filter=crypto_alloc_tfm_node,crypto_ahash_digest,crypto_skcipher_encrypt,crypto_skcipher_decrypt,dm_table_add_target trace_buf_size=8M trace_clock=mono
```

- `ftrace=function`: enable the function tracer from boot.
- `ftrace_filter=…`: trace only these five symbols. Each one
  is present as an exact line in the guest's
  `available_filter_functions` (probed read-only 2026-12-15;
  §A.3 re-confirms before the reboot). That file — not
  kallsyms — is the eligibility authority: kallsyms presence
  alone does not prove a symbol is function-traceable.

| Symbol | Role | kallsyms (probed) | Filter file (probed) |
|---|---|---|---|
| `crypto_alloc_tfm_node` | transform alloc; the same hook KryProbe itself uses | `T` | exact line present |
| `crypto_ahash_digest` | hash data path | `T` | exact line present |
| `crypto_skcipher_encrypt` | crypt data path | `T` | exact line present |
| `crypto_skcipher_decrypt` | crypt data path | `T` | exact line present |
| `dm_table_add_target` | table-load boundary: runs once per target added while a device-mapper table loads | `t [dm_mod]` (local is fine) | exact line present |

  Two names are deliberately NOT in the set. Bare
  `crypto_alloc_tfm` is a phantom — no such export exists on
  this kernel (kallsyms carries only the `_node` form), so
  filtering it would silently narrow the trace. `dm_init` is
  init text, absent from `available_filter_functions`; init
  functions are not function-traceable, and its printk marks
  driver registration rather than any table load.
  Builtin-vs-module split (probed): the four crypto symbols
  are builtin (`T`, no module suffix) while
  `dm_table_add_target` is module code (`t [dm_mod]`). Only
  builtin call sites are enrolled when the boot filter is
  applied during early init (`set_ftrace_early_filters`,
  6.12 `kernel/trace/ftrace.c`); module symbols enroll when
  their module loads, so a running-kernel filter-file match
  does not prove boot-time enrollment for module symbols.
  §A.3 requires a proven early match on that basis.
- `trace_buf_size=8M`: 8 MiB of ring buffer per CPU, with an
  explicit memparse suffix (a bare number would mean bytes).
  This restores the recipe's documented 8 MiB intent: 8 MiB
  times 4 CPUs is 32 MiB of RAM, negligible on this guest,
  while the expected volume stays tiny (LUKS2 argon2id key
  derivation runs in cryptsetup userspace, so the
  kernel-visible pre-userspace crypto is the dm-crypt device
  setup: transform alloc + data-path calls). §A.5 verifies
  the effective capacity post-boot against the recorded
  buffer request: the leading integer of `buffer_size_kb`
  (ignore any parenthesized suffix — the stock guest reads
  `7 (expanded: 1408)`) must fall within `8192..8196` for
  an 8M request or `16384..16388` for a post-retry 16M
  request — the nominal size plus up to 4 KiB, one page, of
  sub-buffer rounding per CPU buffer; page rounding can
  report 8195 KiB for an 8M request and 16387 KiB for 16M
  on x86-64, so exact equality would reject valid
  allocations — 6.12 `kernel/trace/ring_buffer.c`
  allocation rounding. A 16M retry reporting 16387 KiB is
  valid against its own request; judging it against the 8M
  range would void a good run. §A.5 then checks the
  per-CPU loss counters (all three present on every CPU
  and zero) — but only after a verified freeze and a
  successful, complete per-CPU read (shortfalls mean
  INCOMPLETE, never a loss verdict).
- `trace_clock=mono`: pin the trace clock to `mono` at boot,
  so the §A.7 comparison is direct. The 6.12
  `trace_clocks[]` table (`kernel/trace/trace.c`) defines
  `mono` as `ktime_get_mono_fast_ns` — the CLOCK_MONOTONIC
  base — the same base as the journal `short-monotonic`
  stamps and the receipt's `live_since`. The default
  `local` clock (the probed active clock on the stock
  guest) and `global` are scheduler clocks whose alignment
  to CLOCK_MONOTONIC is unproven here. `uptime` prints
  jiffies ticks, not nanoseconds (`trace_clock_jiffies`,
  flagged non-nanosecond in the same table), so a printed
  value can fall numerically in-window while meaning a
  fraction of a second. `boot` includes suspend time
  (`ktime_get_boot_fast_ns`). A post-hoc conversion cannot
  bound that drift, so the recipe pins the clock at boot
  instead of recording an incomparable one — the sixth
  token is load-bearing evidence, not surface widening.
  §A.5 confirms the active clock reads `[mono]`; anything
  else voids the §A.7 comparison.

### A.2 Apply (guest root, one combined grubby call)

Do NOT run this section until the §A.3 symbol gate has
passed on the kernel about to boot — pre-flight before
apply (the handoff orders §A.3 first). Applying an ungated
set can arm a module-only entry that §A.3 would have
stopped. Recipes A and B share one reboot. BEFORE editing,
verify the recovery route — every check below must pass
(a GRUB menu without serial input means no shell-less
recovery, so stop):

```sh
test ! -e /sys/firmware/efi
grep -E '^terminal_input .*serial' /boot/grub2/grub.cfg
grep -E '^terminal_output .*serial' /boot/grub2/grub.cfg
grep -E '^serial ' /boot/grub2/grub.cfg
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?(["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*=["'"'"']?menu' /boot/grub2/grub.cfg
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?(["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*=["'"'"']?[1-9]' /boot/grub2/grub.cfg
STYLE_ASSIGNMENTS=$(grep -nE '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*=' /boot/grub2/grub.cfg); echo "$STYLE_ASSIGNMENTS"
LAST_STYLE=$(echo "$STYLE_ASSIGNMENTS" | tail -1); echo "$LAST_STYLE" | grep -E '["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*=["'"'"']?menu["'"'"']?[[:space:]]*$'
grep -nE '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*=[[:space:]]*["'"'"']?(hidden|countdown|\$)' /boot/grub2/grub.cfg && echo "HIDING STYLE PRESENT" || true
TIMEOUT_ASSIGNMENTS=$(grep -nE '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*=' /boot/grub2/grub.cfg); echo "$TIMEOUT_ASSIGNMENTS"
grep -E 'if[[:space:]]+\[[[:space:]]*["'"'"']\${menu_show_once_timeout}["'"'"'][[:space:]]*\]' /boot/grub2/grub.cfg
grub2-editenv list | grep 'menu_show_once_timeout' && echo "ONE-SHOT ARMED" || true
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*n["'"'"'\\]*u["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*h["'"'"'\\]*o["'"'"'\\]*w["'"'"'\\]*_["'"'"'\\]*o["'"'"'\\]*n["'"'"'\\]*c["'"'"'\\]*e["'"'"'\\]*_["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*=' /boot/grub2/grub.cfg && echo "ONE-SHOT ARMED" || true
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?for[[:space:]]+(timeout|timeout_style|menu_show_once_timeout)([[:space:]]|;|$)' /boot/grub2/grub.cfg && echo "FOR-LOOP VAR PRESENT" || true
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?[^[:space:]=;#]*\$[^[:space:]=;#]*=|(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?[^[:space:]=;#]*\$' /boot/grub2/grub.cfg && echo "DOLLAR-NAME PRESENT" || true
awk '{ sq = 0; dq = 0; boundary = 1; for (i = 1; i <= length($0); i++) { c = substr($0, i, 1); if (sq) { if (c == "'"'"'") sq = 0; boundary = 0; continue } if (dq) { if (c == "\\") { i++; continue } if (c == "\"") dq = 0; boundary = 0; continue } if (c == "\\") { i++; boundary = 0; continue } if (c == "'"'"'") { sq = 1; boundary = 0; continue } if (c == "\"") { dq = 1; boundary = 0; continue } if (c == "#" && boundary) break; if (c == " " || c == "\t" || c == ";" || c == "{" || c == "}" || c == "&" || c == "|" || c == "<" || c == ">") boundary = 1; else boundary = 0 } if (sq || dq) print }' /boot/grub2/grub.cfg | grep -E '.' && echo "UNTERMINATED QUOTE PRESENT" || true
awk 'function strip(s) { gsub(/["\047\\]/, "", s); return s } function cont(s,  i,c,q1,q2,b,n,k) { q1=0; q2=0; b=1; for (i=1; i<=length(s); i++) { c=substr(s,i,1); if (q1) { if (c=="\047") q1=0; b=0; continue } if (q2) { if (c=="\\") { i++; continue } if (c=="\"") q2=0; b=0; continue } if (c=="\\") { i++; b=0; continue } if (c=="\047") { q1=1; b=0; continue } if (c=="\"") { q2=1; b=0; continue } if (c=="#" && b) { s=substr(s,1,i-1); break } if (c==" "||c=="\t"||c==";"||c=="{"||c=="}"||c=="&"||c=="|"||c=="<"||c==">") b=1; else b=0 } n=0; for (k=length(s); k>=1 && substr(s,k,1)=="\\"; k--) n++; return n%2==1 } function setnoeq(s,  r) { if (match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?(s|se|set)([[:space:]]|$)/)) { r=substr(s,RSTART+RLENGTH-1); return r !~ /=/ } return 0 } function forkw(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?(f|fo|for)([[:space:]]|$)/) } function hasset(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?set([[:space:]]|$)/) } function hastmo(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?(set[[:space:]]+)?(timeout|timeout_style|menu_show_once_timeout)=/) } function bareq(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=/) } function idiom(s,  g) { g=s; sub(/.*;/,"",g); return match(g,/^[[:space:]]*(linux|linux16|linuxefi|initrd|initrd16|initrdefi)([[:space:]]|$)/) } function collectrefs(s,  t,m) { t=s; while (match(t, /[$][{]?[A-Za-z_][A-Za-z0-9_]*[}]?/)) { m=substr(t,RSTART,RLENGTH); sub(/^[$][{]?/,"",m); sub(/[}]?$/,"",m); if (m!="") REFS[m]=1; t=substr(t,RSTART+RLENGTH) } } function refhit(s,  t,m) { t=s; while (match(t, /(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=/)) { m=substr(t,RSTART,RLENGTH); sub(/=$/,"",m); sub(/.*[^A-Za-z0-9_]/,"",m); if (m in REFS) return 1; t=substr(t,RSTART+RLENGTH); if (t=="") break } return 0 } { L[NR]=$0 } END { for (j=1; j<=NR; j++) { js=strip(L[j]); if (hasset(js) || bareq(js)) collectrefs(js) } for (i=1; i<=NR; i++) { if (!cont(L[i])) continue; a=L[i]; b=(i<NR)?L[i+1]:""; as=strip(a); bs=strip(b); if (setnoeq(as)) { print a; continue } if (forkw(as)) { print a; continue } if (b!="") { if (hasset(bs)) { print a; continue } if (hastmo(bs)) { print a; continue } if (bareq(bs) && (!idiom(as) || refhit(bs))) { print a; continue } } } }' /boot/grub2/grub.cfg | grep -E '.' && echo "CONTINUED COMMAND PRESENT" || true
grep -a -o 'feature_timeout_style' /boot/grub2/*/normal.mod
grep -E 'BEGIN.*12_menu_auto_hide' /boot/grub2/grub.cfg
sed -n '/BEGIN.*12_menu_auto_hide/,/END.*12_menu_auto_hide/p' /boot/grub2/grub.cfg | grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?(["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*|["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*)=' && echo "AUTO-HIDE OVERRIDE PRESENT" || true
grub2-editenv list
grubby --info=ALL | grep -E '^(index|title)'
NENTRIES=$(grubby --info=ALL | grep -c '^index=')
NINITRDS=$(grubby --info=ALL | grep -cE '^initrd="[^"]+"')
test "$NENTRIES" -gt 0
test "$NINITRDS" -eq "$NENTRIES"
INITRDS=$(grubby --info=ALL | grep -E '^initrd="[^"]+"' | cut -d'"' -f2)
test -n "$INITRDS"
for f in $INITRDS; do test -f "$f" || echo "MISSING initramfs: $f"; done
```

The serial proof reads the generated config actually
loaded — `/boot/grub2/grub.cfg` on this BIOS guest
(`/sys/firmware/efi` absent; if present the topology
changed — stop), not `/etc/default/grub`: an advertised
`GRUB_TERMINAL="serial console"` with a stale generated
file is no recovery at all. The file is root-only, so an
unreadable file or a silent grep proves NOTHING — require
the serial, input, AND output greps to print their lines
(probed: `serial --speed=115200` plus `terminal_input
serial console` plus `terminal_output serial console`):
input without output is a blind menu the operator cannot
read, so either line missing stops the run. Require the
EFFECTIVE menu timeout, not mere existence: GRUB
executes top-down, but an `if/else` executes only its
taken arm (execute.c `grub_script_execute_cmdif` runs
the arm the `?` variable selects — never both), so
last-wins holds only along the PROVEN path: the
top-level command sequence plus the recorded one-shot
conditional below. ANY timeout/timeout_style assignment
inside any other conditional or loop block — any
`if/elif/else`, `for`, `while`, or `until` block other
than the recorded one-shot conditional, located by the
`-n` line numbers on the assignment lists — is an
unknown conditional: STOP (fail closed on the unproven
path), never walk-back-accepted. A `for` loop binding a
timeout/timeout_style/one-shot variable assigns off the
proven path too, so any `FOR-LOOP VAR PRESENT` line
stops the run (`! for` never binds — a no-op cmdname
miss, live-proved — but the trip skips `!` uniformly
and over-fires fail-closed there). A `$` in the NAME region — the command
word before an adjacent `=` — is an unproven name: GRUB
expands variables during `arglist_to_argv` before `set`
runs (execute.c), so `set time$out=0` (or the braced `set
time${out}=0`) with `out=out` assigns `timeout=0` while
the name patterns (no `$` tolerance) stay silent — so any
`DOLLAR-NAME PRESENT` line stops the run. The same trip
fires on a `$` in the command word itself: GRUB expands
variables in `arglist_to_argv` before the command lookup
(execute.c), so `$s timeout=0` with `s=set` assigns
`timeout=0` (live-proved under QEMU) while the listings stay
silent — so a `$` before any `=` in the command word stops
the run too, past one optional GRUB `!` prefix (execute.c
runs the second word as the command, so `! $s timeout=0`
with `s=set` assigns — live-proved under QEMU). GRUB's
`!` runs the second word as the command (execute.c takes
argv[1] as the cmdname when argv[0] is `!`, quotes and
backslashes stripped first — so `! set`, `! "set"`, `"!" set`
and `! timeout=` all execute their second word,
live-proved under QEMU) and inverts only the status,
never the assignment — so every command-word test skips
one optional `!` (literal, quoted or backslash-escaped)
at command position, in the listings, the trips, and the
continued-command predicates. Exactly one: a second `!`
is a no-op cmdname miss (live-proved), and `[ ! x ]`
test negation is unaffected (the `!` is an argument
there, never at command position). Word-position-only: the trip requires the `$`
before any `=` in the command word — the recorded value
line (`set
timeout="${menu_show_once_timeout}"`) and the spaced
feature-guard test (`[ x$feature_timeout_style = xy ]`)
never trip it. GRUB strings span lines: an unterminated
quote joins the next line into the same word (`{MULTILINE}`
+ `grub_lexer_unput` — yylex.l), so a line-local
brace/assignment reading miscounts continued bodies — and
grep cannot join lines, so any `UNTERMINATED QUOTE PRESENT`
line stops the run (fail closed). Either quote kind trips
it (`\"` never closes a double quote — `DQCHR` takes `ESC`
— and single quotes take no escapes; `#` comments only at
a token boundary). GRUB joins a line ending in `\` with
the next (`POS_MULTILINE` + `grub_lexer_unput` — yylex.l
— the `\` and the newline drop with no space inserted),
so a line-local assignment reading takes hidden values
or misses split words — and grep cannot join lines, so
any `CONTINUED COMMAND PRESENT` line stops the run (fail
closed). The trip fires only on continued pairs reaching
command position: a continued `set` with no `=` yet, a
continued `for`, a `set` or timeout/style/one-shot
assignment on the joined line, or a bare `NAME=` on the
joined line outside idiomatic `linux`/`initrd`
continuations — unless that swallowed `NAME` is
`$`-referenced (`$NAME` or `${NAME}`) by any assignment line
(`set`-form or bare `NAME=`, style/timeout included), which
trips regardless of idiom (a swallowed helper the chain
would resolve through is a hidden assignment — every chain
hop but the root is such a line, so any swallowed line
feeding any chain trips (quote/backslash-expanded `set`
intermediates included — the trip strips quotes and
backslashes before matching, so `"set" a=$b` collects like
`set a=$b` — and `!`-prefixed intermediates included too:
`! set a=$b` and `! a=$b` collect past the `!`, since
GRUB executes the second word). Idiomatic kernel-arg
continuations with no such reference stay silent — a `\`
inside a `#` comment or an escaped `\\` never joins, so
neither trips it; a `!`-prefixed kernel line (`! linux`)
trips rather than riding the idiom — fail-closed). A `menuentry`/`function`/`submenu` `{…}`
body is deferred: GRUB stores the body as `sourcecode`
(menuentry.c) and executes it only on selection (menu.c),
so body assignments never affect the menu display —
deferred assignments never decide the walk: cross body
lines out of the assignment lists by their `-n` numbers
and brace matching, and the positive classifier must not
print a body line as the deciding positive. Deferral is
per command, not per line: a `;`-tail after a body close
(`menuentry 'x' { echo }; set timeout=0`) executes at top
level, so tails after a closing brace stay in the
assignment lists and in the walk. Any
timeout/timeout_style assignment inside a deferred body
is an unproven path like an unknown conditional — STOP.
The recorded feature-guard conditionals
are the third proven shape: GRUB's normal module
exports `feature_timeout_style` as `y` at init
(normal/main.c `features[]` — the flag exists in the
installed GRUB exactly when it supports the style),
proven per-run by the normal.mod string check (which
must print). With the proof, the recorded guards —
`if [ x$feature_timeout_style = xy ]` and the
equivalent quoted `[ "${feature_timeout_style}" =
"y" ]` — take their then-arm, so then-arm assignments
join the PROVEN path while else-arms are dead (crossed
out of the walk — but still verified menu-positive,
any negative stops the run, fail-closed on the pin
itself). Without the proof, or on any other spelling
(`-n`, `==`, extra tests), a feature-guard is an
unknown conditional like any other. `LAST_STYLE` (the
last `STYLE_ASSIGNMENTS` line, in any spelling) must
read `menu`, and `TIMEOUT_ASSIGNMENTS` — EVERY later
timeout
assignment in ANY spelling (`set` with any whitespace,
past one optional `!` — literal or
quote/backslash-expanded (`"set"`, `s\et`) with or
without the prefix (`! set`, `! "set"`, `"!" set`) —
bare assignments (plain or `!`-prefixed), quoted names
or values, zero,
variable, `;`-chained or post-keyword inline commands
— GRUB lexes the whole word and strips quotes AND
backslashes (yylex.l: quotes, ESCapes and variables
concatenate into one WORD; the resplit states drop the
quotes and the wildcard unescape drops the backslash —
execute.c), so `set "timeout"=0`, `set "time"out=0`,
`set timeout''=0` and `set time\out=0` are all effective
zeroes, and `"set" timeout=0`, `s\et timeout=0`,
`! set timeout=0`, `! "set" timeout=0` and `! timeout=0`
assign through the expanded or `!`-prefixed command word
(execute.c runs the second word as the command under `!`
and inverts only the status — live-proved under QEMU;
the same strip applies to the command word before the
`set` lookup — live-proved under QEMU); matching tolerates
quotes and backslashes in the NAME, in the `set`
command word, and in one optional `!` prefix (exactly
one — a second `!` is a no-op, live-proved — while
`[ ! x ]` test negation never matches), while values keep
their bytes for the
value rules) — decides by a walk
back from the LAST printed assignment along the PROVEN
path. The `=` must sit in the name's word: GRUB assigns
the command word only (`set` takes argv[0] — corecmd.c
— and bare lines take their cmdname), so `name =v`
parses as two words (GRUB errors, no assignment) and
never enters the lists, while a blank right after `=`
means the word ended (the value is EMPTY — a stop).
One outer quote level is stripped from values (either
kind); anything deeper keeps its literal quotes. A
positive literal (quoted or unquoted) is menu-positive;
the trailing one-shot variable form
(probed: `set timeout="${menu_show_once_timeout}"`,
guarded by `if [ "${menu_show_once_timeout}" ]` in the
`14_menu_show_once` section) is menu-positive only when
the guard line prints (the recorded
`[ "${menu_show_once_timeout}" ]` test — quotes of
either kind plus braces required; any `=`/`-n`/extra
test is some other condition — unknown) and no
`ONE-SHOT ARMED` line prints (neither a
`menu_show_once_timeout` line in `grub2-editenv list`
nor such an assignment in grub.cfg — a grub.cfg
assignment in any spelling arms the guard as surely as
grubenv does, so any match stops the run) — and then it
never executes, so the walk back CONTINUES past it to
the previous assignment instead of accepting. Any other
variable reference (`${var}`/`$var`, quoted or bare)
resolves through earlier literal assignments: follow the
bounded chain back through earlier `<var>=` assignments
(at most eight hops — GRUB expands the reference where
it stands, so only earlier lines count, each hop
rethreads to its assigning line, and assignments on
continuation-swallowed lines never enter the chain — a
swallowed line is kernel args or hidden argv, not an
assignment, and the continued-command trip stops the run
before any chain could resolve through one): a positive
literal at
the end of the chain is menu-positive, while an
unresolvable variable, a zero, an over-bound chain, a
conditionally shadowed variable, or any other form —
zero or quoted zero, mixed text, empty — stops the run
(fail closed: an assignment the recipe cannot prove
menu-positive is never accepted — never accept on a
stale literal). A
later auto-hide override wins silently —
EL10's `12_menu_auto_hide` section, when populated,
conditionally sets `hidden`/`countdown` or a zero
timeout AFTER the top-level lines (quoted or inline
spellings included — the override grep reads the section
in command position); probed: the section is EMPTY on
this serial-console guest, so the section marker must
print yet carry no assignment line, and no
`AUTO-HIDE OVERRIDE PRESENT` line may print. The style
half decides with the same machinery:
`STYLE_ASSIGNMENTS` lists EVERY later style assignment
in ANY spelling (same command-position rule, same
quote-and-backslash tolerance on the name, the `set`
command word, AND one optional `!` prefix, `-n` line
numbers for the
block check);
`LAST_STYLE` takes its last line, which the menu
classifier must print — a `menu` value (quoted or not)
passes, while a `hidden`/`countdown` value, an EMPTY
value, or any other literal stops the run, and a
trailing comment or suffix fails the anchored classifier
(fail closed, as before). A variable-valued style
resolves through earlier lines with the same bounded
chain: proven `menu` passes and clears the hiding trip;
anything else stops the run. The trip fires on any
hiding literal or variable-valued style in ANY position
(and reads past the blank in `= hidden`, where the value
rule sees EMPTY — the grep over-fires there on purpose,
and the rule agrees): a trip line whose value is a
variable reference clears only by resolving to `menu`;
any other trip line — any `HIDING STYLE PRESENT` line
left standing — stops the run. A zero or hidden
effective timeout never shows the menu, so a
deciding-line mismatch stops the run. A
working kernel serial console alone does not prove
GRUB-menu serial input. The listing must show the
rescue entry (probed: index 1) alongside DEFAULT, and
every listed entry — DEFAULT and rescue alike — must
NAME a non-empty initrd: the entry count must equal
the non-empty-initrd count (a rescue entry without an
`initrd` directive contributes nothing to the loop, so
absence without the count check is invisible). Every
named initramfs must then exist on disk as a regular
FILE (`test -f`, never bare `test -e`: grubby renders
`initrd="${prefix}${value}"` unconditionally, so an
empty rescue value on a separate-`/boot` system renders
`initrd="/boot"` and `test -e` accepts the directory —
probed: `test -f /boot` false while `test -e /boot` is
true): the enumeration must be non-empty (`test -n`
guards a vacuous loop) and no `MISSING initramfs` line
may print — a listed rescue entry whose initramfs is
missing is no fallback at all.
Then record the edited entry's identity (the recorded
identity — rollback restores THIS entry, never a
re-resolved DEFAULT) and resolve the NEXT boot selection:

```sh
mkdir -p /root/kryprobe-boot/stock-entries
grubby --info=DEFAULT | grep -E '^(index|kernel|title|id)=' > /root/kryprobe-boot/stock-entries/edited-entry.txt
cat /root/kryprobe-boot/stock-entries/edited-entry.txt
```

The `grub2-editenv` output must show NO `next_entry` line
and NO `menu_show_once_timeout` line: the generated
config consults `next_entry` first (a pending one-shot
boots that entry instead of the edited one), and a set
one-shot timeout arms the trailing variable-form timeout
with an unknown value — either voids the run, so resolve
it before proceeding.
With no one-shot pending, `saved_entry` must equal the
recorded `id=` (probed: both name the default id) — that
proves GRUB boots the entry about to be edited. Then prove
the kernel selector resolves uniquely AT APPLY (EL10
grubby matches every entry sharing a kernel path, so a
shared path would widen rollback past the recorded
entry):

```sh
RECORDED_KERNEL=$(grep '^kernel=' /root/kryprobe-boot/stock-entries/edited-entry.txt | cut -d'"' -f2)
test "$(grubby --info=ALL | grep -c "kernel=\"$RECORDED_KERNEL\"")" -eq 1
```

The count must be exactly 1 (probed: two entries, distinct
kernels) — record it. Apply both recipes' tokens in a
single call against the DEFAULT entry only, so every other
entry stays a verified stock boot entry:

```sh
grubby --update-kernel=DEFAULT --args="ftrace=function ftrace_filter=crypto_alloc_tfm_node,crypto_ahash_digest,crypto_skcipher_encrypt,crypto_skcipher_decrypt,dm_table_add_target trace_buf_size=8M trace_clock=mono audit=1 audit_backlog_limit=8192"
grubby --info=DEFAULT | grep -E '^(root|args)='
grubby --info=ALL | grep -E '^(index|title)'
```

Reconstruct the effective options EXACTLY (grubby stores
`root=` and `BOOT_IMAGE=` separately from `args=` —
comparing `args=` alone fails a correct line, because
`args=` excludes `root=`; and the bare `root=` value is
the device path, not the option — the `root=` key must be
re-attached):

```sh
grubby --info=DEFAULT | awk -F'"' '/^root=/{r=$2} /^args=/{a=$2} END{print "root="r" "a}'
```

That reconstructed line must equal the §0 expected command
line for the recorded buffer request minus the
`BOOT_IMAGE=` token (8M line on the initial run, 16M line
after the prescribed retry; with the §A.3 surviving filter
set substituted when symbols were dropped). The `info=ALL`
listing must still show at least one untouched entry
besides DEFAULT (on this guest the rescue entry, index 1)
— that is the fallback the hang branch boots, reachable
only because the generated-config serial check above
passed.

Manual fallback (when that tool is unavailable): work on the
entry file directly. The entries directory is root-only; all
steps below run as guest root. BEFORE editing, verify the
recovery route without the stock tooling:

```sh
test ! -e /sys/firmware/efi
grep -E '^terminal_input .*serial' /boot/grub2/grub.cfg
grep -E '^terminal_output .*serial' /boot/grub2/grub.cfg
grep -E '^serial ' /boot/grub2/grub.cfg
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?(["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*=["'"'"']?menu' /boot/grub2/grub.cfg
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?(["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*=["'"'"']?[1-9]' /boot/grub2/grub.cfg
STYLE_ASSIGNMENTS=$(grep -nE '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*=' /boot/grub2/grub.cfg); echo "$STYLE_ASSIGNMENTS"
LAST_STYLE=$(echo "$STYLE_ASSIGNMENTS" | tail -1); echo "$LAST_STYLE" | grep -E '["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*=["'"'"']?menu["'"'"']?[[:space:]]*$'
grep -nE '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*=[[:space:]]*["'"'"']?(hidden|countdown|\$)' /boot/grub2/grub.cfg && echo "HIDING STYLE PRESENT" || true
TIMEOUT_ASSIGNMENTS=$(grep -nE '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*=' /boot/grub2/grub.cfg); echo "$TIMEOUT_ASSIGNMENTS"
grep -E 'if[[:space:]]+\[[[:space:]]*["'"'"']\${menu_show_once_timeout}["'"'"'][[:space:]]*\]' /boot/grub2/grub.cfg
grub2-editenv list | grep 'menu_show_once_timeout' && echo "ONE-SHOT ARMED" || true
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*n["'"'"'\\]*u["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*h["'"'"'\\]*o["'"'"'\\]*w["'"'"'\\]*_["'"'"'\\]*o["'"'"'\\]*n["'"'"'\\]*c["'"'"'\\]*e["'"'"'\\]*_["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*=' /boot/grub2/grub.cfg && echo "ONE-SHOT ARMED" || true
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?for[[:space:]]+(timeout|timeout_style|menu_show_once_timeout)([[:space:]]|;|$)' /boot/grub2/grub.cfg && echo "FOR-LOOP VAR PRESENT" || true
grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?[^[:space:]=;#]*\$[^[:space:]=;#]*=|(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?[^[:space:]=;#]*\$' /boot/grub2/grub.cfg && echo "DOLLAR-NAME PRESENT" || true
awk '{ sq = 0; dq = 0; boundary = 1; for (i = 1; i <= length($0); i++) { c = substr($0, i, 1); if (sq) { if (c == "'"'"'") sq = 0; boundary = 0; continue } if (dq) { if (c == "\\") { i++; continue } if (c == "\"") dq = 0; boundary = 0; continue } if (c == "\\") { i++; boundary = 0; continue } if (c == "'"'"'") { sq = 1; boundary = 0; continue } if (c == "\"") { dq = 1; boundary = 0; continue } if (c == "#" && boundary) break; if (c == " " || c == "\t" || c == ";" || c == "{" || c == "}" || c == "&" || c == "|" || c == "<" || c == ">") boundary = 1; else boundary = 0 } if (sq || dq) print }' /boot/grub2/grub.cfg | grep -E '.' && echo "UNTERMINATED QUOTE PRESENT" || true
awk 'function strip(s) { gsub(/["\047\\]/, "", s); return s } function cont(s,  i,c,q1,q2,b,n,k) { q1=0; q2=0; b=1; for (i=1; i<=length(s); i++) { c=substr(s,i,1); if (q1) { if (c=="\047") q1=0; b=0; continue } if (q2) { if (c=="\\") { i++; continue } if (c=="\"") q2=0; b=0; continue } if (c=="\\") { i++; b=0; continue } if (c=="\047") { q1=1; b=0; continue } if (c=="\"") { q2=1; b=0; continue } if (c=="#" && b) { s=substr(s,1,i-1); break } if (c==" "||c=="\t"||c==";"||c=="{"||c=="}"||c=="&"||c=="|"||c=="<"||c==">") b=1; else b=0 } n=0; for (k=length(s); k>=1 && substr(s,k,1)=="\\"; k--) n++; return n%2==1 } function setnoeq(s,  r) { if (match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?(s|se|set)([[:space:]]|$)/)) { r=substr(s,RSTART+RLENGTH-1); return r !~ /=/ } return 0 } function forkw(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?(f|fo|for)([[:space:]]|$)/) } function hasset(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?set([[:space:]]|$)/) } function hastmo(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?(set[[:space:]]+)?(timeout|timeout_style|menu_show_once_timeout)=/) } function bareq(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=/) } function idiom(s,  g) { g=s; sub(/.*;/,"",g); return match(g,/^[[:space:]]*(linux|linux16|linuxefi|initrd|initrd16|initrdefi)([[:space:]]|$)/) } function collectrefs(s,  t,m) { t=s; while (match(t, /[$][{]?[A-Za-z_][A-Za-z0-9_]*[}]?/)) { m=substr(t,RSTART,RLENGTH); sub(/^[$][{]?/,"",m); sub(/[}]?$/,"",m); if (m!="") REFS[m]=1; t=substr(t,RSTART+RLENGTH) } } function refhit(s,  t,m) { t=s; while (match(t, /(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=/)) { m=substr(t,RSTART,RLENGTH); sub(/=$/,"",m); sub(/.*[^A-Za-z0-9_]/,"",m); if (m in REFS) return 1; t=substr(t,RSTART+RLENGTH); if (t=="") break } return 0 } { L[NR]=$0 } END { for (j=1; j<=NR; j++) { js=strip(L[j]); if (hasset(js) || bareq(js)) collectrefs(js) } for (i=1; i<=NR; i++) { if (!cont(L[i])) continue; a=L[i]; b=(i<NR)?L[i+1]:""; as=strip(a); bs=strip(b); if (setnoeq(as)) { print a; continue } if (forkw(as)) { print a; continue } if (b!="") { if (hasset(bs)) { print a; continue } if (hastmo(bs)) { print a; continue } if (bareq(bs) && (!idiom(as) || refhit(bs))) { print a; continue } } } }' /boot/grub2/grub.cfg | grep -E '.' && echo "CONTINUED COMMAND PRESENT" || true
grep -a -o 'feature_timeout_style' /boot/grub2/*/normal.mod
grep -E 'BEGIN.*12_menu_auto_hide' /boot/grub2/grub.cfg
sed -n '/BEGIN.*12_menu_auto_hide/,/END.*12_menu_auto_hide/p' /boot/grub2/grub.cfg | grep -E '(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?(["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*|["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*)=' && echo "AUTO-HIDE OVERRIDE PRESENT" || true
grep -E '^GRUB_DEFAULT=saved' /etc/default/grub
ls /boot/loader/entries/
grub2-editenv list
for c in /boot/loader/entries/*.conf; do grep -q '^initrd [^[:space:]]' "$c" || echo "MISSING initrd directive: $c"; done
for c in /boot/loader/entries/*.conf; do for f in $(grep '^initrd ' "$c" | sed 's/^initrd //'); do test -f "/boot$f" || echo "MISSING initramfs: $f"; done; done
```

The serial proof reads the generated config actually
loaded (same file, same serial/input/output checks as
the main branch — the file is root-only, so a silent
grep proves NOTHING; input without output is a blind
menu). The EFFECTIVE timeout rule is the main branch's
(same all-forms assignment list, same branch rule along
the PROVEN path — unknown conditionals are never
walk-back-accepted, same feature proof — same walk back,
same quote-and-backslash-aware
positive literal (`set timeout=5` on the recorded guest),
same guarded one-shot proof in both halves, same bounded
chain for other variables, same hiding/auto-hide stops,
same dollar-name, unterminated-quote, and continued-command
trips (any `DOLLAR-NAME PRESENT`, `UNTERMINATED QUOTE PRESENT`,
or `CONTINUED COMMAND PRESENT` line stops the run),
same fail-closed stop on any other effective value — a
zero or hidden effective timeout never shows the menu),
`GRUB_DEFAULT` must read `saved`, and the entries listing
must show the rescue file alongside the default file.
Every entry file — default and rescue alike — must
CARRY a non-empty `initrd` directive (no `MISSING initrd
directive` line may print: an entry file without the
directive contributes nothing to the existence loop, so
absence without the per-file check is invisible).
Every named initramfs must then exist on disk as a
regular FILE: the `initrd` paths are relative to `/boot`
(probed: `initrd /initramfs-….img` with the file under
`/boot`), `test -f` (never bare `test -e`) decides each
one, and no `MISSING initramfs` line may print — a
listed rescue file whose initramfs is missing is no
fallback at all.
Then save the originals and record which file is the
edited one:

```sh
uname -r
grep -l "^version $(uname -r)$" /boot/loader/entries/*.conf
mkdir -p /root/kryprobe-boot/stock-entries
test -e /root/kryprobe-boot/stock-entries/<default-id>.conf || cp /boot/loader/entries/<default-id>.conf /root/kryprobe-boot/stock-entries/
echo <default-id>.conf > /root/kryprobe-boot/stock-entries/edited-entry.txt
grub2-editenv list | grep -E 'saved_entry|next_entry'
```

The stock save is never-overwrite: an existing backup is
kept, never replaced (a `test -e` guard before the copy
— never a bare `cp`). On a 16M retry the entry on disk is already
edited, so an unconditional save would bury the pristine
original under the 8M entry and rollback would restore
the measurement entry instead of stock. The retry path
restores the saved original BEFORE re-applying (Failure
modes), so the guard never blocks a legitimate save —
its only effect is refusing to clobber the pristine
backup.

Replace `<default-id>.conf` with the file the `grep -l`
printed (exactly one file must match; otherwise stop and
report). The recorded identity is that filename — every
later step reuses the recorded name, never a fresh lookup.
The environment must show NO `next_entry` line and NO
`menu_show_once_timeout` line (a pending one-shot boots
a different entry, and a set one-shot timeout arms the
trailing variable-form timeout with an unknown value —
resolve either before proceeding), and the `saved_entry`
value must equal
`<default-id>` (probed: `saved_entry` names the default
id): with `GRUB_DEFAULT=saved` that proves GRUB boots the
file about to be edited — an entry GRUB would not select
is the wrong file, so stop. File-addressed restore (the
recorded name, below) satisfies the identity rule by
construction — no kernel selector is involved. Then append
the same six tokens to that file's `options` line, leaving
every other line untouched.
Verify without the stock tooling: the `options` line must
show the six tokens appended, and a diff against the saved
original must show only that addition:

```sh
grep '^options' /boot/loader/entries/<default-id>.conf
diff /root/kryprobe-boot/stock-entries/<default-id>.conf /boot/loader/entries/<default-id>.conf
```

Restore (rollback for this branch): copy the saved original
back over the recorded file and diff again — the diff must
be empty — before the final reboot (the recorded name, not a
re-resolved lookup):

```sh
cp /root/kryprobe-boot/stock-entries/<default-id>.conf /boot/loader/entries/<default-id>.conf
diff /root/kryprobe-boot/stock-entries/<default-id>.conf /boot/loader/entries/<default-id>.conf
```

### A.3 Pre-flight (guest root, before reboot)

This section runs BEFORE §A.2 — pre-flight before apply.
§A.2 applies only a set this gate has passed, so a STOP
below leaves every boot entry untouched (nothing to roll
back). First confirm the running kernel is the one that
will boot. On the grubby path `uname -r` must match the
`kernel=` line of `grubby --info=DEFAULT`; on the manual
branch the match holds by construction (the edited file is
the one whose `version` equals `uname -r`). If they differ,
the checks below prove nothing — resolve the mismatch
before proceeding. Then confirm every filtered symbol
exists on the running kernel AND is function-traceable
(tracefs is root-only; the recipe already runs as guest
root):

```sh
for s in crypto_alloc_tfm_node crypto_ahash_digest crypto_skcipher_encrypt crypto_skcipher_decrypt dm_table_add_target; do
  grep -w "$s" /proc/kallsyms || echo "MISSING(kallsyms): $s"
  grep -q "^$s\( \[.*\]\)\?$" /sys/kernel/tracing/available_filter_functions || echo "MISSING(ftrace): $s"
done
```

Expected shape per symbol (addresses differ; the second line
is the filter-file exact line, with a `[dm_mod]` suffix for
the device-mapper symbol):

```text
ffffffff9a3abc00 T crypto_alloc_tfm_node
crypto_alloc_tfm_node
```

Classify each survivor as builtin or module from its
kallsyms line: `T`/`t` with no `[module]` suffix is builtin
(early); a `[module]` suffix is module code (late —
`dm_table_add_target [dm_mod]` here). Then apply the STOP
rule BEFORE any edit: if the surviving set is
empty, or if it holds no builtin symbol (a module-only
list whose effective boot filter may be empty), do NOT
boot and do NOT edit any entry — an empty effective filter
with `ftrace=function` would trace every function. Report
NO-BOUNDED-FILTER and stop. The stop precedes the
drop-and-re-apply step below, so a module-only default
entry is never armed. (A run that drops only
`dm_table_add_target` may still boot for KAT evidence, but
its timing gate is INCOMPLETE per §A.7.)

Only past the stop: drop any `MISSING` symbol from the
`ftrace_filter=` value for §A.2; record the dropped symbol
in the P3D report. Do not substitute another symbol
without coordinator review — an unreviewed substitution is
not this recipe. After drops, the run's expected command
line is the §0 expected line for the recorded buffer
request with the filter value replaced by the surviving
comma-joined set (the drop-adjusted expected line); §A.5
and the Expected output below compare against that line,
never against the unadjusted five-symbol line.

Proven early match rule: the surviving set must contain at
least one builtin symbol — that is the proven early match.
The boot filter is applied during early init
(`set_ftrace_early_filters`, 6.12
`kernel/trace/ftrace.c`) against the call sites registered
by then, so only builtin survivors are enrolled at boot. A
running-kernel filter-file match does not prove boot-time
enrollment for module symbols — and no boot-command-line
spelling repairs that: the early-filter path
(`ftrace_set_early_filter` → `ftrace_set_regex` →
`ftrace_set_hash` → `match_records` with no module) never
parses the `:mod:` command (that command exists only on
the runtime `set_ftrace_filter` write path), and unmatched
plain names never enter the module-filter cache — so a
`:mod:`-suffixed boot token matches nothing and plain
`dm_table_add_target` stays unenrolled when `dm_mod`
loads. There is NO source-proven boot-line mechanism that
enrolls module symbols on 6.12; this recipe ships none and
does not pretend the plain name suffices. Module
enrollment needs an initramfs-side filter write AFTER
`dm_mod` loads but BEFORE the root load — proposed via
the P3B kryprobe dracut module (see the P3D handoff; P3B
itself is out of scope here, and P3D/coordinator must wire
and prove the ordering). Until that path is wired AND its
enablement evidenced on the measured boot, §A.5 marks
module coverage unproven and the §A.7 timing gate stays
INCOMPLETE on module grounds — the gate's module rows are
unproven-by-default, not assumed.

Record the baseline for comparison after boot:

```sh
cat /proc/sys/crypto/fips_enabled
cat /proc/cmdline
```

Expected: `0`, then the §0 pre-recipe line.

### A.4 Reboot

```sh
reboot
```

Enter the LUKS passphrase at the serial-console prompt when
asked. Expect ~50 seconds from the boot loader to switch-root
(§0 landmarks: passphrase wait dominates). If the prompt never
appears, the run is void — capture the console log, then use
the serial GRUB menu (5s timeout, same serial console —
reachable only because §A.2 verified the serial lines in
the generated config actually loaded) to boot the verified
stock boot entry (the rescue entry) and roll back per the
handoff; report the hang. Had §A.2's generated-config
check failed, this branch would not exist and no edit would
have been made — an unverified serial route stops the run
before §A.2, it never degrades to blind reboot.

### A.5 Read the trace (guest root, after boot)

```sh
cat /proc/cmdline
mount | grep -q 'tracefs on /sys/kernel/tracing' || mount -t tracefs nodev /sys/kernel/tracing
cat /sys/kernel/tracing/available_tracers
cat /sys/kernel/tracing/current_tracer
cat /sys/kernel/tracing/trace_clock
cat /sys/kernel/tracing/tracing_on
cat /sys/kernel/tracing/set_ftrace_filter
cat /sys/kernel/tracing/buffer_size_kb
```

`current_tracer` must read `function` (the recipe armed the
function tracer, not `nop`). `tracing_on` must read `1` here.
`set_ftrace_filter` must list exactly the §A.3 surviving set
(one symbol per line; compare against the drop-adjusted
expected line). Module coverage: when `dm_table_add_target`
survived §A.3, the post-boot filter must still list it —
builtin survivors with a missing module symbol mean the
module enrolled too late (or not at all), and the timing
gate is INCOMPLETE per §A.7 (module coverage unproven).
The post-boot listing alone never proves enrollment
timing: enrollment is proven only with the initramfs
enablement evidenced (P3B path per §A.3/the handoff) AND
in-window rows from the pinned actor (§A.7) — a
boot-line-only run has no enrollment path, so its module
rows stay unproven-by-default. Persist the enablement
receipt into the boot directory — it is a manifest
member, and the timing gate reads it from there, never
from a side channel:

```sh
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
mkdir -p "/root/kryprobe-boot/$BOOT_ID"
systemctl show "$ENABLER_UNIT" -p Id,LoadState,ActiveState,Result,ExecMainStatus,ExecMainStartTimestampMonotonic > "/root/kryprobe-boot/$BOOT_ID/module-enablement.txt" 2>&1
echo "enabler exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
```

(The boot id and boot directory are established BEFORE
the receipt producer: in a fresh post-reboot shell the
producer's `$BOOT_ID` would otherwise expand empty and
the receipt would land outside the measured boot
directory, failing the §A.8 hash.)
`$ENABLER_UNIT` is the ordered enabler unit recorded at
wiring time (handoff step 1). On a boot-line-only run
with no enabler, write the single line `NO-ENABLER: boot
line only` into `module-enablement.txt` instead, and
record `enabler exit: none (no enabler)` in
`reader-status.txt`. The file must exist either way. The
receipt proves enrollment only when it names the wired
enabler unit (`Id=` equals the recorded unit) with
`LoadState=loaded`, `Result=success`, AND a nonzero
`ExecMainStartTimestampMonotonic` — the timestamp
proves the enabler RAN: `Result=success` is the
service's INITIAL value (a loaded-never-ran unit
reports it with a zero start timestamp — probed), so
result-plus-loaded without a nonzero start timestamp
keeps the module rows unproven-by-default —
`NO-ENABLER` (or any other state) likewise — timing
INCOMPLETE on module grounds per §A.7.
`buffer_size_kb` (leading
integer — ignore any parenthesized suffix) must fall
within the recorded buffer request's range (`8192..8196`
for 8M, `16384..16388` for a post-retry 16M — see §A.1;
a 16M run judged against the 8M range is a void check, not
a capacity failure). `trace_clock` must show `[mono]` as
the active trace clock (the §A.1 pin; anything else voids
the §A.7 comparison). Persist the live `tracing_on`
readback BEFORE freezing — the `1` proves the tracer was
on while the boot was being recorded; without it a
dead-on-arrival run (tracer never enabled) could still
show a frozen `0`. Then freeze the tracer before
reading — the ring is overwrite-mode, and a still-running
tracer can silently wrap the early boot rows:

```sh
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
mkdir -p "/root/kryprobe-boot/$BOOT_ID"
cat /sys/kernel/tracing/tracing_on > "/root/kryprobe-boot/$BOOT_ID/tracing-on-live.txt"
echo "live-readback exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
echo 0 > /sys/kernel/tracing/tracing_on
```

A freeze command is not a verified freeze: read it back.
`tracing-on-live.txt` must contain `1` (live on) and the
frozen readback must be `0` — a live value other than
`1` means the run recorded nothing (INCOMPLETE, tracer
never on), and a frozen value other than `0` means the
ring may still be wrapping, so NO loss verdict is
possible (INCOMPLETE, freeze unverified). Persist the
readbacks and freeze the per-CPU stats into the boot
directory (the buffer survives switch-root; it is
RAM-backed and never touches disk until copied). Every
producer's exit is appended to `reader-status.txt`
immediately (a `$?` read on the next line is already a
different command's status):

```sh
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
mkdir -p "/root/kryprobe-boot/$BOOT_ID"
cat /sys/kernel/tracing/tracing_on > "/root/kryprobe-boot/$BOOT_ID/tracing-on-frozen.txt"
echo "freeze-readback exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
cat /sys/kernel/tracing/buffer_size_kb > "/root/kryprobe-boot/$BOOT_ID/buffer-size-kb.txt"
echo "buffer-readback exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
cat /sys/kernel/tracing/current_tracer > "/root/kryprobe-boot/$BOOT_ID/current-tracer.txt"
echo "tracer-readback exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
grep -H . /sys/kernel/tracing/per_cpu/cpu*/stats > "/root/kryprobe-boot/$BOOT_ID/per-cpu-stats.txt" 2>&1
echo "stats exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
NCPUS=$(ls -d /sys/kernel/tracing/per_cpu/cpu* | wc -l)
echo "ncpus: $NCPUS" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
cat "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
head -12 /sys/kernel/tracing/trace
grep -E 'crypto_alloc_tfm_node|crypto_ahash_digest|crypto_skcipher_(en|de)crypt|dm_table_add_target' /sys/kernel/tracing/trace | head -40
grep -E 'overrun|dropped events' "/root/kryprobe-boot/$BOOT_ID/per-cpu-stats.txt"
grep -c 'LOST\|overrun\|dropped' /sys/kernel/tracing/trace || true
```

`tracing-on-frozen.txt` must contain `0` (the verified
freeze). The stats read needs a successful, complete
per-CPU read before any loss verdict: `stats exit` must be
0 AND each of the three counters (`:overrun:`,
`:commit overrun:`, `:dropped events:` — the leading colon
keeps `overrun` from matching `commit overrun` lines) must
appear exactly `ncpus` times in `per-cpu-stats.txt`. A
nonzero stats exit or a short count means the read is
incomplete — INCOMPLETE (stats incomplete), never a loss
verdict. Only past both gates do the values judge loss:
the frozen header's written-vs-buffered entries must
agree, and every per-CPU file must contain `overrun: 0`,
`commit overrun: 0`, and `dropped events: 0` lines — all
three loss counters present on every CPU and zero (these
counters, not the text grep, are the loss verdict, since
silent wrap leaves no text marker; a `commit overrun` of 1
can hide behind agreeing headers with `overrun` and
`dropped events` at zero; a disagreeing header with zero
counters is contradictory evidence — INCOMPLETE, not a
loss verdict). The counter names are verified against the
6.12 `kernel/trace/trace.c` per-CPU stats and a read-only
guest probe of `/sys/kernel/tracing/per_cpu/cpu*/stats`.
The trailing text grep must print `0` as a second opinion.

trace_pipe is interactive-only: never read it before §A.8
persistence (it consumes the evidence stream). After the
evidence is copied, `cat /sys/kernel/tracing/trace_pipe`
with the same grep is acceptable for interactive watching.

### A.6 Read the pre-userspace KAT readout (guest root)

The kernel's pre-userspace self-test output lands in dmesg.
Read it (monotonic output scoped to the measured boot, so
these stamps share the §A.7 clock base):

```sh
journalctl -k -b -o short-monotonic --no-pager | grep -iE 'selftest|self-test|certificate verification|atomic64_test|X\.509|W\+X' | head -30
journalctl -k -b -o short-monotonic --no-pager | grep 'device-mapper: ioctl'
```

On this topology (FIPS off) the typically expected readout
is the §0-quoted set: the certificate-verification RSA/ECDSA
selftests, the `atomic64_test: passed` line, the X.509
compiled-in and loaded-cert lines, and the W+X checks.
Record whatever matches — the step is record-oriented, not
a fixed-string gate. Per-algorithm kernel-crypto KAT
success lines are FIPS-gated, but per-algorithm failures
can log outside FIPS (upstream 6.12 `crypto/testmgr.c`
gates the success message on FIPS) — so the absent success
lines are an observation of the probed boot, not a general
FIPS rule. `fips=1` is NOT part of this recipe: do not add
it (it would change the tested topology). Their absence is
expected, not a failure. The `device-mapper: ioctl` line
records the driver-init landmark (§0); it is not a table
load.

### A.7 Timestamp the first root-mapping table load

Two independent surfaces, same load — but entry rows alone
prove nothing (below), so each row must be tied to the root
mapping's successful service invocation:

1. ftrace: `grep -w 'dm_table_add_target'
   /sys/kernel/tracing/trace` — the FULL list, no `head`
   (the actor rule needs every row). Each row carries its
   `TASK-PID` field, the CPU, and a mono timestamp (6.12
   `Documentation/trace/ftrace.rst`: rows print
   `TASK-PID  CPU#  TIMESTAMP  FUNCTION`, e.g.
   `bash-1977  [000]  17284.993652: …`). The row PID is
   the integer after the LAST hyphen of the `TASK-PID`
   field — split on the last hyphen because the comm
   itself may contain `-` (`systemd-cryptse-567` is comm
   `systemd-cryptse`, row PID `567`). Record every row
   with its row PID.
2. journal: the cryptsetup service lines for the measured
   boot — Starting, Finished, AND Failed — frozen into the
   boot directory:

```sh
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
mkdir -p "/root/kryprobe-boot/$BOOT_ID"
SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console journalctl -b -o short-monotonic SYSLOG_IDENTIFIER=systemd --grep='systemd-cryptsetup@luks\\x2d966acf87\\x2d66d5\\x2d42ff\\x2d94df\\x2d227a4d572bbc' --no-pager > "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window.txt" 2>> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
echo "window exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
cat "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window.txt"
```

   The `--grep` selector matches the MESSAGE text as the
   journal spells it: the instance renders its hyphens as
   the four characters `\x2d`
   (`luks\x2d966acf87\x2d…`), so the pattern doubles each
   backslash (`\\x2d` in shell single quotes is one
   literal backslash to the PCRE2 matcher). A single
   backslash would mean the character `-` to PCRE2
   (`\x2d` is a hex escape) and an unescaped hyphenated
   UUID matches nothing but the query's own sudo echo —
   both spellings miss the recorded pair, so verify the
   doubling character by character and confirm the UUID
   equals the §0 UUID before running (a mismatched UUID
   would persist the wrong unit's lines).
   `SYSLOG_IDENTIFIER=systemd` excludes sudo audit lines:
   any pattern echoes in some `COMMAND=` line, and only
   the PID-1 lifecycle lines carry the `systemd`
   identifier. (`-u <unit>` cannot substitute: the
   lifecycle lines carry `_SYSTEMD_UNIT=init.scope` —
   probed via `-o json` — so the unit selector misses
   them.) The single-reader form keeps the exit code
   honest (no pipe masks the reader's status). Every
   persisted journal query in this recipe runs with the
   sd-journal debug surface enabled
   (`SYSTEMD_LOG_LEVEL=debug`, client-side only —
   nothing on the guest changes), so an iteration-time
   file drop (clean-read rule below) is diagnosed
   instead of silent; each query's stderr appends to
   `reader-status.txt` (the diagnostics channel — every
   journal diagnostic lands there, never in the payload
   file), while stdout stays the payload. Every query
   also pins `SYSTEMD_LOG_TARGET=console` on the same
   prefix (client-side only — nothing on the guest
   changes): v257 `log.c` discards every diagnostic at
   dispatch when the target is null (the
   `LOG_TARGET_NULL` early-return) while the reader
   continues past the dropped file — so an inherited
   `SYSTEMD_LOG_TARGET=null` would suppress the drop
   diagnostic the clean-read rule vetoes on, and an
   inherited journal/kmsg/syslog target would reroute
   it off the persisted stderr channel (inherited
   console IS that stderr — harmless). The explicit
   prefix replaces any inherited value in the query's
   environment, and `console` writes to the query's own
   stderr — the persisted file. (`console` is the
   spelling: v257 accepts no `stderr` target — that value
   fails to parse. Any future persisted journal query
   carries the same two-variable prefix.) Debug mode
   prints one `-- Journal begins at … --` header line to
   short-format stdout (the v257 `src/journal/` show
   path prints it exactly when `DEBUG_LOGGING` holds;
   `-o json` implies quiet, so the JSON payload gains
   no header — both probed). Clean-empty rule (the single rule every
   classifier in this recipe uses — exit status plus
   payload form plus diagnostics): a clean empty is the
   reader's no-match exit plus the reader's empty
   payload form plus zero diagnostic lines (`ignoring
   file` / `Can't iterate through` in the diagnostics
   channel — any such line means INCOMPLETE, partial
   read, whatever the exit and form). The no-match exit
   is 1 for `--grep` readers (v257 mimics grep: `return
   -ENOENT` when the pattern matches nothing) and 0 for
   plain readers; the empty payload form is the literal
   `-- No entries --` line (after the debug header) for
   short-format readers and zero bytes for the JSON
   reader. So: this window query reports lines found as
   exit 0 with match lines; a clean empty as exit 1 with
   the header plus `-- No entries --` (no lifecycle
   lines — INCOMPLETE via the pass rule, not a failure);
   any other exit means the window is
   unavailable (reader failure — INCOMPLETE). Positive
   control: on the recorded boot this exact query returns
   the debug header plus exactly the known-good pair —
   the `Starting` line at `4.492515` and the `Finished`
   line at `46.129250` — and nothing else (probed). The
   short-monotonic file is the human surface — its DISPLAYED
   stamps never decide attribution (below). The deciding window
   surface is the same pair in single-line JSON, frozen beside
   the window file:

```sh
SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console journalctl -b -o json --output-fields=__MONOTONIC_TIMESTAMP,MESSAGE SYSLOG_IDENTIFIER=systemd --grep='systemd-cryptsetup@luks\\x2d966acf87\\x2d66d5\\x2d42ff\\x2d94df\\x2d227a4d572bbc' --no-pager > "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window-json.txt" 2>> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
echo "window-json exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
cat "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window-json.txt"
```

   Same lifecycle selector (doubled backslashes — the
   `\\x2d` spellings match the journal's literal text),
   same `SYSLOG_IDENTIFIER=systemd` sudo exclusion, same
   single-reader form, same two-variable prefix, same
   diagnostics channel. Same single clean-empty rule with
   this reader's form: exit 0 with match objects; a clean
   empty as exit 1 with zero bytes (`-o json` implies
   quiet, so no `-- No entries --` line is printed —
   probed); any other exit means the JSON window is
   unavailable (reader failure — INCOMPLETE). `-o json`
   prints one JSON object per line, so each pair object
   carries its own `__MONOTONIC_TIMESTAMP` (microseconds,
   the journal header's monotonic stamp) beside its
   `MESSAGE` — no block parsing, no field-order assumption.
   The load window is one pair, one job: EXACTLY one
   `Starting` object plus one `Finished` object — exactly
   one `Starting` print and exactly one `Finished` print,
   in order — with no other unit lifecycle object in the
   file (a successful invocation; P3D records the new
   run's values), evaluated on the JSON objects'
   `MESSAGE` fields. A canceled start job logs NO
   completion (v257 `job.c` carries no JOB_CANCELED
   start-job format, so the conflicting job is dropped
   silently while its lone `Starting` stands), which is
   why the gate counts instead of pairing: any extra
   line — a second `Starting`, a second `Finished`, a
   `Failed`, a canceled-silent lone start, any other
   lifecycle record — means an uncontrolled boot:
   INCOMPLETE (ambiguous invocation), never a
   cross-job pair. (Lifecycle records carry `JOB_ID`,
   but pairing is not the issue: on a controlled boot
   exactly one pair exists.) The pair endpoints are the
   `__MONOTONIC_TIMESTAMP` values on the two pair objects
   (divide by 1,000,000 for mono seconds), read with the
   MESSAGE-scoped pipelines (the file holds only the
   lifecycle selector's matches, so the `Starting` /
   `Finished` prefixes select the pair objects):

```sh
grep -F '"MESSAGE":"Starting systemd-cryptsetup@luks\\x2d966acf87' "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window-json.txt" | grep -o '"__MONOTONIC_TIMESTAMP":"[0-9]*"'
grep -F '"MESSAGE":"Finished systemd-cryptsetup@luks\\x2d966acf87' "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window-json.txt" | grep -o '"__MONOTONIC_TIMESTAMP":"[0-9]*"'
```

   The single `Starting` print and the single `Finished`
   print form the evaluated pair. Prove the single-pair
   shape with the count gates (MESSAGE greps — display
   skew cannot move them):

```sh
test "$(grep -F -c '"MESSAGE":"Starting systemd-cryptsetup@luks\\x2d966acf87' "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window-json.txt")" -eq 1
test "$(grep -F -c '"MESSAGE":"Finished systemd-cryptsetup@luks\\x2d966acf87' "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window-json.txt")" -eq 1
test "$(grep -F -c '"MESSAGE":"Failed' "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window-json.txt")" -eq 0
test "$(wc -l < "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window-json.txt")" -eq 2
head -1 "/root/kryprobe-boot/$BOOT_ID/cryptsetup-window-json.txt" | grep -F -q '"MESSAGE":"Starting systemd-cryptsetup@luks\\x2d966acf87'
```

   Exactly one `Starting`, exactly one `Finished`, zero
   `Failed`, exactly two lines total (the file holds
   only the lifecycle selector's matches, so any third
   line is a unit lifecycle line), and the first line a
   `Starting`: anything else is INCOMPLETE (ambiguous
   invocation). Positive control: on the recorded boot
   this exact query returns exactly two JSON objects — the
   `Starting` object with `__MONOTONIC_TIMESTAMP`
   `4492577` and the `Finished` object with `46129314`
   (probed) — the same pair the short file renders as
   `4.492515` → `46.129250`.
3. markers: the cryptsetup actor's own activation markers
   for the measured boot — the fresh marker AND both
   hollow-success markers — frozen beside the window:

```sh
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
mkdir -p "/root/kryprobe-boot/$BOOT_ID"
SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console journalctl -b -o short-monotonic SYSLOG_IDENTIFIER=systemd-cryptsetup --grep='Set cipher|already active|activated externally' --no-pager > "/root/kryprobe-boot/$BOOT_ID/cryptsetup-markers.txt" 2>> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
echo "markers exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
cat "/root/kryprobe-boot/$BOOT_ID/cryptsetup-markers.txt"
```

   Same single clean-empty rule as the window query (exit 0
   with match lines / exit 1 with the header plus the
   form / unavailable). The identifier excludes
   sudo echoes the same way. Positive control: on the
   recorded boot this exact query returns the debug
   header plus exactly one match line — the `Set cipher
   aes, mode xts-plain64, key size 512 bits for device
   /dev/disk/by-uuid/966acf87-…` marker at `39.213615` —
   with zero `already active` / `activated externally`
   lines (probed).
4. actor PIDs: the same markers selector in single-line
   JSON, so every marker line carries its process ID —
   frozen beside the window:

```sh
SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console journalctl -b -o json --output-fields=_PID,_SYSTEMD_UNIT,__MONOTONIC_TIMESTAMP,MESSAGE SYSLOG_IDENTIFIER=systemd-cryptsetup --grep='Set cipher|already active|activated externally' --no-pager > "/root/kryprobe-boot/$BOOT_ID/cryptsetup-pids.txt" 2>> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
echo "pids exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
cat "/root/kryprobe-boot/$BOOT_ID/cryptsetup-pids.txt"
```

   Same single clean-empty rule with this reader's form:
   exit 0 with match objects; a clean empty as exit 1
   with zero bytes (`-o json` implies quiet, so no `--
   No entries --` line is printed — probed); any other
   exit means the PIDs are unavailable (reader failure —
   INCOMPLETE). `-o json` prints one JSON object per
   line, so each line carries its own `_PID` beside its
   `MESSAGE` — no block parsing, no field-order
   assumption (verbose field order is not stable). Every
   record also carries `__MONOTONIC_TIMESTAMP`
   (microseconds, CLOCK_MONOTONIC base — the same base
   as the short-monotonic stamps and the mono ftrace
   clock; v257 emits it on every `-o json` record, and
   the recorded marker's `39213712` reads `39.213712 s`,
   the same event as its `39.213615` short-monotonic
   rendering). The JSON file is the PID+stamp surface:
   the attributed fresh-marker stamp is the
   `__MONOTONIC_TIMESTAMP` on the SAME JSON record as
   the resolved root unlock PID (divide by 1,000,000
   for mono seconds). MESSAGE-text joins across files
   are FORBIDDEN for attribution: identical marker text
   from a later invocation or a twin must never supply
   the stamp — only the resolved record's own stamp
   counts. Positive control: on the recorded boot this
   exact query returns exactly one JSON line with
   `_PID` `567` (probed, no debug header — JSON implies
   quiet) — the root unlock PID. The root unlock PID is
   the `_PID` on the unit-scoped in-window `Set cipher`
   line: the line must match the recorded root service
   invocation (`_SYSTEMD_UNIT` naming the §0 root
   cryptsetup service unit — the child logs under it)
   PLUS the §0 LUKS UUID in its device field, never
   UUID-alone (the marker names the BACKING device, so a
   same-device second mapper's marker matches the UUID
   grep; only the unit scope tells the invocations
   apart). Extract it with `grep` on the unit first,
   then the UUID (one JSON object per line, so the
   pipeline is a same-line match, then read its `_PID`):

```sh
grep -F '"_SYSTEMD_UNIT":"systemd-cryptsetup@luks\\x2d966acf87\\x2d66d5\\x2d42ff\\x2d94df\\x2d227a4d572bbc.service"' "/root/kryprobe-boot/$BOOT_ID/cryptsetup-pids.txt" | grep 'by-uuid/966acf87-66d5-42ff-94df-227a4d572bbc' | grep -o '"_PID":"[0-9]*"' | sort -u
```

   Read the SAME record's stamp with the identically
   scoped pipeline (same unit+UUID line match, then its
   `__MONOTONIC_TIMESTAMP`):

```sh
grep -F '"_SYSTEMD_UNIT":"systemd-cryptsetup@luks\\x2d966acf87\\x2d66d5\\x2d42ff\\x2d94df\\x2d227a4d572bbc.service"' "/root/kryprobe-boot/$BOOT_ID/cryptsetup-pids.txt" | grep 'by-uuid/966acf87-66d5-42ff-94df-227a4d572bbc' | grep -o '"__MONOTONIC_TIMESTAMP":"[0-9]*"' | sort -u
```

   (The unit value is the recorded service id with the
   journal's literal `\x2d` spellings, JSON-escaped as
   `\\x2d` — probed byte-for-byte on the recorded boot,
   where the PID pipeline prints exactly `"_PID":"567"`
   and the stamp pipeline prints exactly
   `"__MONOTONIC_TIMESTAMP":"39213712"`;
   `grep -F` matches it fixedly.) Each pipeline must
   print exactly one distinct line — one `_PID`, one
   stamp (the identical scoping plus the exactly-one
   rule bind both to the same single JSON record):
   zero means
   no proven root actor (a UUID-matching marker without
   the root unit scope resolves NOTHING — INCOMPLETE,
   ambiguous actor), two or more means the root unit
   unlocked twice — either way INCOMPLETE, never a
   guess. A concurrent mapper's `Set cipher` line —
   naming ITS device, or the SAME backing device under
   another unit — never enters this extraction.

Clean-read rule (window, markers, and PID queries — the JSON window
query vetoes on the same diagnostics):
the diagnostics channel (`reader-status.txt`, where
every query's stderr appends) must carry zero journal
diagnostic lines. Two drop surfaces, both diagnosed
there. First, v257 `journal_access_check_and_warn`
(`src/shared/journal-util.c`) logs `Journal file %s
corrupted, ignoring file.` — plus the truncated /
unsupported-feature / too-many-files siblings, every
one ending in `ignoring file` — yet returns success.
Second, v257 `real_journal_next`
(`src/libsystemd/sd-journal/sd-journal.c`) drops a file
whose iteration fails, logs `Can't iterate through %s,
ignoring: %m` at debug level (visible because every
query runs with `SYSTEMD_LOG_LEVEL=debug` plus a
pinned `SYSTEMD_LOG_TARGET=console`; the
iteration-drop diagnostic carries no `ignoring file`
anchor), and continues — the reader can exit 0/1 with
matches silently lost. Any `ignoring file` or `Can't
iterate through` line in the diagnostics means a
partial read: INCOMPLETE (partial read), whatever the
exit code and whatever lines did match — a dropped
file can hide a hollow-success marker, a lifecycle
line, or an audit match. A populated verdict needs
exit 0 plus content plus zero `ignoring file` lines
and zero iteration-drop diagnostics; a clean empty
needs the reader's no-match exit (1 for these `--grep`
readers) plus the reader's empty payload form plus
zero warnings.

Why entry is not success: on the 6.12 table-load path
(6.12 `drivers/md/dm-ioctl.c` `populate_table` called from
`table_load`), `dm_table_add_target` runs once per target
BEFORE `dm_table_complete`, queue setup, staging of the
inactive table, and the resume that swaps it live
(`do_resume` → `dm_swap_table`). A row proves the ioctl
reached target-add; only what follows proves the load
succeeded. Worse, a `Finished` line alone does not prove
THIS invocation loaded anything: systemd 257 returns 0
for an already-active volume before any passphrase, load,
or ioctl (v257 `src/cryptsetup/cryptsetup.c`: the
`crypt_status` check logs `Volume %s already active` and
returns 0), and a volume activated externally mid-attempt
returns 0 after logging `Volume '%s' has been activated
externally` (same file, `log_external_activation`). The
post-completion success marker attributable to the root
device is therefore the window's `Finished` line PLUS the
fresh-activation marker: `Set cipher …` is logged in the
attach path strictly after the already-active early
return, so an already-active invocation emits no such
line. Binding rule: the attribution comparison is
JSON-to-JSON — the resolved JSON record's
`__MONOTONIC_TIMESTAMP` falls strictly inside the JSON
pair endpoints (same JSON surface — no cross-surface
slack applies here; the recorded `39213712` sits inside
`4492577` → `46129314`) AND its line names cipher `aes`,
mode `xts-plain64`, 512-bit key, device
`by-uuid/966acf87-…` (matching the recorded topology),
AND zero `already active` / `activated externally` lines
anywhere in the measured boot (either hollowness marker
means some invocation succeeded without loading —
INCOMPLETE). No cross-format timestamp comparison may
decide attribution: `short-monotonic` adjusts the header
stamp by the source-vs-header realtime difference (v257
`logs-show.c`), so a realtime step between the samples
skews the DISPLAYED pair — on the recorded boot the
display already differs from the header by tens of
microseconds (`46.129250` vs `46129314`), and tier-2's
replay skews the displayed Finished close to `46.329250`,
which would admit the later invocation's `46.22` marker
under strict containment. The displayed stamps are the
human surface only.
No `Finished` — or a `Failed` — for the root
UUID means no proven success: INCOMPLETE, however many
rows exist.

Clock: pinned at boot (`trace_clock=mono`, §A.1). The
ftrace `mono` stamps and the journal `short-monotonic`
stamps share the CLOCK_MONOTONIC base (6.12
`kernel/trace/trace.c` `trace_clocks[]`: `mono` =
`ktime_get_mono_fast_ns`), as does the receipt's
`live_since`. Confirm the active trace clock is `[mono]`
(verified live in §A.5 and persisted as `trace-clock.txt`
in §A.8); any other active clock means the run did not
boot as pinned — INCOMPLETE.
Residual skew between the two surfaces is observer delay
(milliseconds); the window slack is ±0.250 s on the printed
mono seconds — generous margin on a common clock, and tight
enough that the retired 1 s slack's false pass (an
unrelated post-close row at +0.8 s) no longer falls inside.
That slack compares the FTRACE surface against the JSON
pair endpoints — the JSON window file is the deciding
surface for both comparisons (strict for the JSON marker
stamp, ±0.250 s for ftrace rows); the short-monotonic
display decides neither. The JSON record stamp needs no
slack (same surface as the JSON endpoints), so the
binding rule applies the slack to rows only.

Attribution (pinned-actor-plus-PID rule): EACH
in-window row is judged on its own — a row is attributed
to the root mapping only when its comm is the pinned
actor `systemd-cryptse` AND its row PID equals the root
unlock PID. Timestamp-only rules are FORBIDDEN here: a
concurrent mapper's process shares the comm and can load
inside the window — before root or after root, it makes
no difference — so no timestamp comparison (earliest,
latest, closest-to-close) can identify the root row,
and the retired single-actor rule (any shared comm
passes, so a lone LVM row's comm passed it) admits the
stranger outright. Counterexample, decided by this rule:
a second `systemd-cryptsetup` process loads a target at
`41.000000` while root loads at `46.000000`, with the
root marker at `39.213615` and the close at `46.129250`
— both rows pass every timestamp and comm check, but
only the `46.000000` row carries the root unlock PID:
the `41.000000` row is rejected, the `46.000000` row
accepted. Same-boot twin: PID `600` opens the SAME
backing device under another mapper name at `41.000000`
while the root unit's marker is filtered — its marker
matches the UUID grep, but the unit scope admits no
line, so the root unlock PID resolves to nothing:
INCOMPLETE (ambiguous actor), never `41.000000`.
Later-invocation twin: the first root marker's line is
filtered while a later root-unit invocation (PID `601`)
emits identical text at `46.220000` and loads at
`46.280000`, and a twin's identical text sits at
`40.500000` — the extraction yields only `601`, but
`601`'s own record stamp (`46.220000`) falls past the
`46.129250` close, so no fresh marker is proven
in-window: INCOMPLETE, and `46.280000` is never
attributed to the first pair (a MESSAGE-text join would
borrow the twin's `40.500000` and admit `46.280000` —
FORBIDDEN). Display-skew twin: the same fixture, but a
realtime step between the samples skews the DISPLAYED
Finished close from `46.129250` to `46.329250` (tier-2's
replay: header `46.129250`, marker `46.22`) — against the
displayed close, `601`'s own record stamp passes strict
containment and its `46.280000` row would be attributed
to the first pair. The JSON-to-JSON rule compares against
the header `46.129250` and rejects: INCOMPLETE, and
`46.280000` is never attributed to the first pair.
Rows outside the tight window, rows with any
other comm, and rows whose PID differs from the root
unlock PID are unattributed — they never satisfy the
rule, and unattributed rows never veto an attributed
one.

Pass rule: the active clock is mono AND exactly one
Starting object and one Finished object exist for the
root UUID, in order, with no other root-UUID lifecycle
object (one pair, one job) AND the resolved JSON
record's stamp is strictly inside the JSON pair endpoints AND
zero hollow-success markers exist in the boot AND the
root unlock PID resolves to exactly one distinct PID
AND at least one attributed row (pinned comm plus root
unlock PID) exists AND zero diagnostic lines
(`ignoring file` / `Can't iterate through`) appear in
the diagnostics channel. On a pass, the
load evidence is the earliest attributed row's timestamp
plus the JSON window endpoints plus the resolved record's stamp.
Anything else means Phase 3 timing gate: INCOMPLETE —
no rows, the symbol dropped in §A.3, module coverage or
enrollment unproven (§A.3/§A.5), a non-mono clock, no
successful pair (failed attempts stay INCOMPLETE),
ambiguous activation history, an ambiguous actor (zero
or several root-UUID PIDs), a missing fresh marker, a
hollow marker present, the window, markers, or PIDs
unavailable or partially read, or unattributed rows
only. There is no single-surface degraded pass for the
load boundary. The retired driver-init line
(`device-mapper: ioctl ... initialised`) stays a boot
landmark only; it never satisfies this rule.

On a pass, the KryProbe receipt's `live_since` is compared
against the earlier of the two surfaces (r4 §Phase 3:
receipt shows `live_since` plus at least one non-canary
kernel-crypto row before this load).

### A.8 Persist the evidence (guest root)

Run §A.5, §A.7, and §B.4 BEFORE the checksum step below:
§A.5 froze the per-CPU stats, the readbacks
(`buffer-size-kb.txt`, `current-tracer.txt`,
`tracing-on-live.txt`, `tracing-on-frozen.txt`), the
module-enablement receipt (`module-enablement.txt`), and
the first reader statuses; §A.7 froze the cryptsetup
window, the JSON window pair, the activation markers,
the actor PIDs, and their statuses; and §B.4 writes
the audit files
(including the ausearch diagnostics) plus the remaining
statuses into the same directory — all twenty-one files
must exist before hashing. Then copy the ftrace-side
evidence (every file named explicitly; no globs, so a
repeat run can neither re-hash its own manifest nor hide a
failed copy behind a pipe status):

```sh
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
mkdir -p "/root/kryprobe-boot/$BOOT_ID"
cp /sys/kernel/tracing/trace "/root/kryprobe-boot/$BOOT_ID/ftrace-trace.txt"
journalctl -k -b -o short-monotonic --no-pager > "/root/kryprobe-boot/$BOOT_ID/dmesg.txt"
cat /proc/cmdline > "/root/kryprobe-boot/$BOOT_ID/cmdline.txt"
cat /sys/kernel/tracing/trace_clock > "/root/kryprobe-boot/$BOOT_ID/trace-clock.txt"
cat /sys/kernel/tracing/set_ftrace_filter > "/root/kryprobe-boot/$BOOT_ID/ftrace-filter.txt"
```

Then hash the full explicit file list, check the hashing
status, and verify the manifest before handoff. If any copy
above printed an error, if the hash exit is nonzero, or if
the verify step reports a FAILED line, the persist step
failed: do not hand off, fix and re-run.

```sh
cd "/root/kryprobe-boot/$BOOT_ID"
sha256sum ftrace-trace.txt dmesg.txt cmdline.txt trace-clock.txt ftrace-filter.txt cryptsetup-window.txt cryptsetup-window-json.txt cryptsetup-markers.txt cryptsetup-pids.txt per-cpu-stats.txt buffer-size-kb.txt current-tracer.txt tracing-on-live.txt tracing-on-frozen.txt module-enablement.txt reader-status.txt dmesg-audit-full.txt auditctl-after.txt audit-boot.txt ausearch-stderr.txt journal-audit.txt > SHA256SUMS
echo "hash exit: $?"
sha256sum -c SHA256SUMS
ls -l
```

### Expected output

- `/proc/cmdline` equals the run's expected line byte-for-byte
  (the §0 expected line for the recorded buffer request, or
  the drop-adjusted expected line recorded per §A.3).
- `available_tracers` contains `function`; `current_tracer`
  reads `function`; `tracing_on` reads `1` (before the
  freeze); `set_ftrace_filter` lists exactly the §A.3
  surviving set (with module coverage and enrollment per
  §A.3/§A.5); `buffer_size_kb` (leading integer) falls
  within the recorded request's range (`8192..8196` for 8M,
  `16384..16388` for 16M); `trace_clock` shows `[mono]`.
- The trace grep shows `crypto_alloc_tfm_node` rows around
  the LUKS open plus attributed `dm_table_add_target` rows
  (pinned comm plus root unlock PID, in the tight window
  of a successful close with its fresh marker).
- The pre-freeze readback is `1` and the freeze readback
  is `0`, the stats read is successful and complete (exit
  0, every counter on every CPU), every
  per-CPU file shows `overrun: 0`, `commit overrun: 0`,
  and `dropped events: 0`, the frozen header's
  written-vs-buffered entries agree, and the lost/overrun
  text grep prints `0`.
- The §A.6 greps show the selftest lines, the X.509 load
  lines, the W+X line, and the `device-mapper: ioctl:
  4.50.0-ioctl` driver-init line.
- `/root/kryprobe-boot/<boot-id>/` holds the twenty-one
  evidence files plus a `sha256sum -c`-verified
  `SHA256SUMS`.
- §A.7 reports the earliest attributed load timestamp plus window
  and fresh-marker stamps, or Phase 3 timing gate: INCOMPLETE with
  the reason.

### Failure modes

| Symptom | Cause | Fix |
|---|---|---|
| `trace` is empty | tracefs not mounted, or filter matched nothing | Mount per §A.5; check `set_ftrace_filter` is non-empty; confirm symbols via §A.3 |
| `set_ftrace_filter` shows fewer symbols than §A.2 | A symbol was dropped (missing from the filter file) or mistyped | The run's expected line is the drop-adjusted one — compare against that; a pre-flight-confirmed symbol that vanishes is a void run — report it |
| Overrun, commit-overrun, or dropped nonzero (past the verified freeze and complete read) | Ring buffer wrapped | Record the loss verdict, then re-run with the recorded request at 16M: main branch — re-apply per §A.2 with `trace_buf_size=16M` directly (`grubby --args` key-replaces same-key tokens, so a bare re-apply yields exactly one options set); manual branch — restore-then-reapply retry: FIRST restore the pristine entry (copy the saved original back over the recorded file and confirm an empty diff), THEN re-apply per §A.2 with `trace_buf_size=16M` (re-applying over the edited file would append a second options set), and still do not re-save over the stock backup (never-overwrite §A.2 save). Expect the §0 16M line; judge `buffer_size_kb` against `16384..16388` |
| Freeze readback is not `0`, or the stats read is short (nonzero exit, missing counters) | Freeze unverified or read incomplete | NO loss verdict — INCOMPLETE (freeze unverified / stats incomplete); fix the read, re-run |
| Live readback is not `1` | Tracer never enabled on the measured boot | NO loss verdict — INCOMPLETE (tracer never on); fix the apply, re-run |
| No attributed `dm_table_add_target` rows (none in-window, wrong-actor comms, wrong row PIDs, ambiguous actor, or no successful close) | Symbol dropped, module coverage or enrollment unproven, failed attempt, concurrent mapper, or unrelated rows only | Timing gate INCOMPLETE per §A.7 — record the reason; never a degraded pass |
| Fresh marker missing or a hollow marker present | Already-active or externally-activated invocation | Timing gate INCOMPLETE per §A.7 — record which marker verdict failed |
| Active trace clock is not `[mono]` | Run did not boot as pinned | Timing gate INCOMPLETE per §A.7 — record the clock |
| No per-alg KAT success lines in dmesg on this boot | Expected observation of the probed boot (FIPS off); per-alg failures can log outside FIPS | Not a failure; do not add `fips=1` |
| Boot hangs before the passphrase prompt | Guest fault under the measurement entry | Capture the console log, boot the stock entry via the serial GRUB menu (§A.2 verified the route), roll back per §Handoff, report |
| Surviving filter set is empty or module-only | Every symbol missing, or no builtin survivor (no proven early match) | NO-BOUNDED-FILTER: do not boot at all and no entry was edited — report and stop |

## Recipe B — audit backlog for supporting boot context

Goal: keep the kernel audit subsystem's early-boot messages
instead of dropping them before auditd starts, so P3D can
correlate monotonic boot context (audit serials + journal)
with the KryProbe receipt.

NOT-REPLACEMENT: the audit recipe complements the KryProbe
receipt; it is not a replacement. The receipt stays the
sole source of kernel-crypto evidence.

NO-AUTO-AUDIT: no automatic audit-policy changes. This recipe
adds no `-w` watches and no `-a` syscall rules, neither on the
command line nor in `/etc/audit/`. With zero rules the audit
stream carries only what the kernel emits unconditionally
(subsystem init, backlog accounting, SELinux AVCs if any) —
that thin stream is the entire point: cheap boot context, not
surveillance.

### B.1 Exact command-line additions

```text
audit=1 audit_backlog_limit=8192
```

- `audit=1`: pin audit on explicitly (the RHEL default is on,
  but the recipe must not depend on a default).
- `audit_backlog_limit=8192`: hold up to 8192 unprocessed
  audit messages (default 64) so pre-auditd messages survive
  until the daemon drains them.

### B.2 Apply

Same single grubby call as §A.2 (both recipes' tokens ride
one reboot). No separate reboot for Recipe B.

### B.3 Pre-flight (guest root, before reboot)

Capture each reader's output to a file and record its exit
code; stderr is never discarded and no pipe masks a
reader's status:

```sh
auditctl -s
echo "auditctl exit: $?"
ausearch --start boot --raw > /root/p3c-audit-baseline.txt 2>/root/p3c-audit-baseline-stderr.txt
echo "ausearch exit: $?"
head -5 /root/p3c-audit-baseline.txt
SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console journalctl -b -o short-monotonic _TRANSPORT=audit --no-pager > /root/p3c-journal-baseline.txt 2>/root/p3c-journal-baseline-stderr.txt
echo "audit-journal exit: $?"
head -5 /root/p3c-journal-baseline.txt
```

Record the baseline `backlog_limit` and `enabled` values from
`auditctl -s` for the P3D report, plus both reader exits.
An ausearch exit of 1 with an empty file is
unavailable-with-diagnostics, not empty (man EXIT STATUS: 1
covers nothing-found AND argument/read errors alike — the
exit-ambiguous case never resolves to empty); only the
journal baseline (exit 0 with the debug header plus the
literal `-- No entries --` form and zero diagnostic
lines, or exit 0 with content) can declare the boot's
audit stream empty — a loud short-format journal query
never yields zero bytes, so zero bytes is not the empty
rule (see §B.4). The baseline splits stderr to its own
`/root` file (`p3c-journal-baseline-stderr.txt`, the
ausearch-baseline precedent in the same block), never
merged with `2>&1`: a routine debug file-open line
merged into the payload would fail the exact empty-form
comparison on zero records. The §B.4 clean-read rule
applies to the baseline too: diagnostic lines
(`ignoring file` / `Can't iterate through`) in the
split stderr file void any empty verdict, while routine
debug noise there leaves the payload's exact comparison
intact.
`ausearch --start boot` is a wall-clock cutoff
estimate (man NOTE: now minus `/proc/uptime`; clock steps
break it), never a boot scope — the journal read is the
authoritative boot context here as in §B.4.

### B.4 Read (guest root, after boot)

Run this section BEFORE the §A.8 checksum step: it writes
its files into the same boot directory the manifest covers.
Recompute the boot id first — it must equal the §A.5/§A.7
id, proving every section recorded the same boot. The
journal read is the authoritative boot context: scoped to
the measured boot (`-b`) with monotonic stamps
(`short-monotonic`), and the boot ID is recorded.
`ausearch --start boot` is NOT boot-scoped
— it estimates a wall-clock cutoff from uptime (man NOTE:
now minus `/proc/uptime`; a clock step admits prior-boot
rows or omits current-boot rows) — so `audit-boot.txt` is a
bounded, reviewed supporting extract only, never boot
evidence on its own. dmesg is the live ring (the current
boot by construction). Every reader's diagnostics are kept
and its exit recorded:

```sh
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
mkdir -p "/root/kryprobe-boot/$BOOT_ID"
auditctl -s > "/root/kryprobe-boot/$BOOT_ID/auditctl-after.txt" 2>&1
echo "auditctl exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
cat "/root/kryprobe-boot/$BOOT_ID/auditctl-after.txt"
dmesg > "/root/kryprobe-boot/$BOOT_ID/dmesg-audit-full.txt" 2>&1
echo "dmesg exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
grep -ci 'audit' "/root/kryprobe-boot/$BOOT_ID/dmesg-audit-full.txt"; echo "grep exit: $? (1 means no audit lines)"
SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console journalctl -b -o short-monotonic _TRANSPORT=audit --no-pager > "/root/kryprobe-boot/$BOOT_ID/journal-audit.txt" 2>> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
echo "audit-journal exit: $?" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
head -20 "/root/kryprobe-boot/$BOOT_ID/journal-audit.txt"
ausearch --start boot --raw 2>"/root/kryprobe-boot/$BOOT_ID/ausearch-stderr.txt" | head -100 > "/root/kryprobe-boot/$BOOT_ID/audit-boot.txt"
echo "ausearch exit: ${PIPESTATUS[0]} head exit: ${PIPESTATUS[1]}" >> "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
wc -lc "/root/kryprobe-boot/$BOOT_ID/audit-boot.txt" "/root/kryprobe-boot/$BOOT_ID/ausearch-stderr.txt"
cat "/root/kryprobe-boot/$BOOT_ID/audit-boot.txt"
cat "/root/kryprobe-boot/$BOOT_ID/reader-status.txt"
```

The journal empty form is literal: a successful zero-match
query (exit 0, no `--grep`) prints the debug header plus
exactly `-- No entries --` (probed, 17 bytes for the form
line with the newline) — never zero bytes from a
short-format reader. Journal reader-status rule (same in
§B.3; the single clean-empty rule of §A.7 with this
reader's no-match exit): exit 0 plus the literal empty
form plus zero diagnostic lines is empty; exit 0 plus
content plus zero diagnostics is populated; ANY nonzero
exit is unavailable (the diagnostics channel keeps the
stderr) — never empty. Only the journal reader (exit 0)
declares the boot's audit stream empty. Clean-read rule:
none of those verdicts stands when the diagnostics
channel (`reader-status.txt`) carries a journal
diagnostic line — the same two drop surfaces as §A.7
(v257 `journal_access_check_and_warn` skip warnings
ending in `ignoring file`, plus the debug-level
iteration-drop `Can't iterate through` from
`real_journal_next`; both audit queries run with the
same debug+destination prefix, so the diagnostics
reach the persisted stderr channel), so exit 0 with a
diagnostic plus
`-- No entries --` means zero matches in the readable
files, not an empty stream. Any `ignoring file` or
`Can't iterate through` line means INCOMPLETE (partial
read), never populated and never empty: populated needs
exit 0 plus content plus zero diagnostics, and the
literal empty form needs exit 0 plus zero diagnostics.

The ausearch result is a bounded extract: at most the first
100 raw lines are persisted, and P3D reviews the persisted
file in full (`cat`, not a `head` display over a full raw
copy). Both pipeline stages are validated — the producer
exit AND the bounded-reader status in the single
`PIPESTATUS` capture above (no bare `head` as the
classifier: a failed writer behind a successful producer
must read as reader failure, not empty). Bounded-reader
rule: a nonzero `head` exit is a bounded-reader failure
(unavailable-with-diagnostics — the stderr file is the
diagnostics) whatever the producer did. Past that, the
producer exit distinguishes truncation from failure: exit
0 with fewer than 100 lines is a complete extract (0
lines is an empty extract — but boot emptiness is still
declared from the journal reader, not ausearch); exit 0
with exactly 100 lines is a TRUNCATED reviewed head
(bounded by design, reviewed as far as retained —
complete-at-100 is indistinguishable from cut, so the
conservative label stands); exit 141 (SIGPIPE) with
exactly 100 lines is a clean truncation (the expected
early cutoff once `head` exits — normal, not a failure);
exit 141 with fewer than 100 lines is a short read
(unavailable-with-diagnostics — the producer died before
delivering); ANY other nonzero ausearch exit (1 is
nothing-found OR argument/read errors per man EXIT STATUS;
10/11/12 are checkpoint errors) is
unavailable-with-diagnostics — never empty. Empty,
unavailable, and populated stay three distinct recorded
outcomes, and the exit-ambiguous cases resolve to
unavailable, never empty.

### Expected output

- `auditctl -s` shows `enabled 1` and `backlog_limit 8192`;
  `backlog` is near zero after auditd drains it and
  `lost` is `0`.
- The saved `dmesg-audit-full.txt` shows the audit-subsystem
  init line (`audit: initializing netlink subsys`).
- `journal-audit.txt` is the authoritative boot context: the
  measured boot's `_TRANSPORT=audit` records in monotonic
  form with `audit(<epoch>.<serial>:…)` stamps that P3D
  correlates against the boot's monotonic timeline — or an
  explicit empty (exit 0 with the header plus the literal
  `-- No entries --` form and zero diagnostics),
  unavailable (nonzero exit with the diagnostics kept),
  or INCOMPLETE (partial read — a diagnostic present)
  verdict.
- `audit-boot.txt` is the bounded extract: at most 100 raw
  ausearch lines with the recorded producer and
  bounded-reader exits, the line count with its truncation
  status (complete / clean truncation / TRUNCATED head),
  and the stderr file — or the explicit
  unavailable-with-diagnostics verdict on a bounded-reader
  failure or any unexpected producer exit. It is a
  supporting extract, never boot evidence on its own.
- `reader-status.txt` holds every §B.4 producer status
  (auditctl, dmesg, audit-journal, ausearch, head)
  alongside the §A.5/§A.7 statuses, hashed with the rest.

### Failure modes

| Symptom | Cause | Fix |
|---|---|---|
| `backlog_limit` is not 8192 | Token lost (grubby typo) or overridden by `audit=` in another entry | Re-check `/proc/cmdline`; fix the entry; re-run |
| `lost` is nonzero | Burst exceeded even the raised backlog | Record the count; re-run with `audit_backlog_limit=16384` |
| `audit-boot.txt` holds 0 lines with ausearch exit 0, head exit 0 | No records in range | Not a failure; record the empty extract plus both exits — but boot emptiness is declared from the journal reader, not ausearch |
| `head` exits nonzero | Bounded reader failed to write | Record the result as unavailable-with-diagnostics (bounded-reader failure) — never empty, whatever the producer did |
| `ausearch` exits 141 with 100 lines | Normal early cutoff (`head` exited) | Clean truncation — not a failure; review the 100 retained lines |
| `ausearch` exits 141 with fewer than 100 lines | Producer died before delivering | Record the result as unavailable-with-diagnostics (short read) |
| `ausearch` exits nonzero (including 1, excluding the 141 rows above) | No-match OR reader failure — ambiguous per man EXIT STATUS | Record the result as unavailable-with-diagnostics with the exit code and stderr file — unavailable is never empty |
| `auditctl` missing | `audit` package absent | Report to the coordinator; do not install packages on the shared guest slot |

## What these recipes do NOT prove

- NOT-PROOF-1: no in-kernel tracer module. Recipe A uses the
  stock kernel function tracer via documented command-line
  parameters; nothing is compiled into or loaded alongside
  the kernel.
- NOT-PROOF-2: no BPF_PRELOAD. No BPF program is pinned or
  preloaded at boot by either recipe.
- NOT-PROOF-3: no host introspection beyond the stated
  surfaces. The recipes read only the kernel command line,
  tracefs, dmesg/journal, `/proc/kallsyms`,
  `/proc/sys/crypto/fips_enabled`, `/proc/sys/kernel/random/boot_id`,
  and the audit stream. They observe no other process, file,
  or network state.
- The recipes do not prove FIPS compliance, do not change the
  crypto policy, and do not attest to any boot other than the
  one they record.

## P3D handoff

Execution order (single guest slot, shared — no parallel
legs):

1. Pre-flight, both recipes (§A.3 + §B.3, guest root):
   ~10 minutes. Run §A.3 BEFORE §A.2 (pre-flight before
   apply — §A.2 applies only a gated set). Confirm the five
   filter-file symbols (or record the drop-adjusted set),
   record the fips/audit baselines, and confirm the LUKS
   cipher read-only (`cryptsetup luksDump /dev/vda3 |
   grep -iE 'cipher|version|pbkdf|MK bits'` — expect LUKS2,
   `aes-xts-plain64`, 512-bit master key). Module
   enrollment coordination (P3B proposal — wire before the
   measured boot): the boot line alone cannot enroll
   `dm_table_add_target` (§A.3), so a boot-line-only run's
   timing gate is INCOMPLETE on module grounds. The
   proposed enrollment path is an initramfs-side write of
   the module symbol to `set_ftrace_filter` via the P3B
   kryprobe dracut module, landing AFTER `dm_mod` loads
   (the filter file contains the symbol) but BEFORE the
   root table-load ioctl (ordered before the root
   cryptsetup service). P3B itself is out of scope here:
   P3D/coordinator must wire that ordering AND bring back
   enablement evidence from the measured boot (the ordered
   unit's success plus the symbol's presence in the
   post-boot filter). Without that evidence the module
   rows stay unproven-by-default — do not wire around the
   gate, record INCOMPLETE instead.
2. Apply (§A.2): ~5 minutes. Verify the recovery route
   against the generated config actually loaded (plus the
   one-shot/next-entry resolution), record the entry
   identity, prove the kernel selector resolves uniquely,
   one grubby call against DEFAULT (or the manual branch),
   verify the effective options with the exact
   root-reattached reconstruction (or the `options` line
   plus diff), confirm the untouched stock entry is still
   listed.
3. Reboot + passphrase (§A.4): ~10 minutes wall clock
   (~50s boot, rest is console handling).
4. Read (§A.5–§A.7 + §B.4): ~20 minutes. Trace status, mono
   clock, verified freeze, complete stats read, and loss
   counters, KAT readout, load-boundary window plus
   activation markers, then the authoritative journal plus
   the bounded ausearch extract into the boot directory.
5. Persist (§A.8): ~5 minutes. Copy the remaining evidence,
   hash the explicit twenty-one-file list, and confirm
   `sha256sum -c` reports OK before handoff.
6. Roll back: address the RECORDED entry (never re-resolve
   DEFAULT): `RECORDED_KERNEL=$(grep '^kernel='
   /root/kryprobe-boot/stock-entries/edited-entry.txt |
   cut -d'"' -f2)`, re-prove the selector still resolves
   uniquely (`grubby --info=ALL | grep -c
   "kernel=\"$RECORDED_KERNEL\""` must print 1 — entries
   may have changed since apply; if not 1, stop and report
   instead of touching ambiguous entries), then re-prove
   BLS-ID identity (`RECORDED_ID=$(grep '^id='
   /root/kryprobe-boot/stock-entries/edited-entry.txt |
   cut -d'"' -f2)`; `grubby --info="$RECORDED_KERNEL" |
   grep '^id='` must name that id — a replaced entry
   reusing the same kernel path keeps the count at 1 but
   changes the id, while the recipe strips arguments
   before comparing it, so the count alone would green a
   wrong entry; if the id differs, stop and report
   instead of touching the wrong entry), then `grubby
   --update-kernel="$RECORDED_KERNEL"
   --remove-args="ftrace ftrace_filter trace_buf_size trace_clock audit audit_backlog_limit"`
   (the same key list covers the 16M retry — it names keys,
   not values), verify with
   `grubby --info="$RECORDED_KERNEL"` that the touched
   entry's `id=` equals the recorded id, reboot once more
   to leave the guest on its stock command line:
   ~10 minutes. If §A.2's manual fallback was used instead
   of grubby, restore the recorded entry file from the saved
   original and confirm an empty diff before rebooting — the
   grubby remove-args path does not revert hand edits.
   If the measurement boot never reaches a shell, roll
   back from the serial GRUB menu instead: boot the
   verified stock boot entry, then apply the same restore
   and reboot.

Total: about one hour, dominated by two reboots and console
handling.

Bring back: the `/root/kryprobe-boot/<boot-id>/` directory
contents (twenty-one evidence files plus the verified
manifest), the `auditctl -s` before/after outputs, the
authoritative journal extract (`journal-audit.txt`) plus
the bounded ausearch extract (`audit-boot.txt` with its
recorded producer and bounded-reader exits, truncation
status, and stderr file — or the explicit
unavailable-with-diagnostics verdict), the load-boundary
evidence (earliest attributed `dm_table_add_target`
timestamp with its comm, cryptsetup window stamps with the
close verdict, fresh-marker stamp with its cipher line,
hollowness verdict, active trace clock confirmed `[mono]`),
the dropped-symbols list with the drop-adjusted expected line
(if any), the module-enrollment enablement evidence (or its
absence, with the INCOMPLETE reason), and the rollback
`/proc/cmdline` proving the guest is back on its stock line.
