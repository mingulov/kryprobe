<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Kernel crypto before userspace: ftrace and audit recipes

KryProbe needs a running userspace, so it cannot see what the kernel does
before the initramfs starts: the built-in algorithm self-tests, the
certificate self-tests, early module signature checks. The kernel's own
tracer can. These recipes cover that gap next to a
[boot capture](kcrypto-dracut-module.md). They load nothing and do not
replace the KryProbe receipt.

Run on Rocky Linux 10.3, kernel 6.12, with FIPS mode off.

## Turn it on

As root, for one kernel only. The rescue entry stays unchanged. Save the
current arguments first; turning the recipe off restores them:

```sh
mkdir -m 700 /root/boot-trace && cd /root/boot-trace &&
grubby --default-kernel > kernel &&
grubby --info="$(cat kernel)" | sed -n 's/^args="\(.*\)"$/\1/p' > args
cat kernel args   # must be exactly two lines, or stop here
```

More than two lines mean that several boot entries share this kernel; this
recipe cannot restore those. `mkdir` fails if you did this before. Then keep the saved files: they hold
the arguments from before the first try. Continue with:

```sh
kernel=$(cat /root/boot-trace/kernel)
for f in crypto_alloc_tfm_node crypto_ahash_digest crypto_shash_digest; do
    grep -x "$f" /sys/kernel/tracing/available_filter_functions || echo "MISSING: $f"
done
grubby --update-kernel="$kernel" --args='ftrace=function ftrace_filter=crypto_alloc_tfm_node,crypto_ahash_digest,crypto_shash_digest trace_buf_size=8M trace_clock=mono audit=1 audit_backlog_limit=8192'
systemctl reboot
```

| Token | Why |
|---|---|
| `ftrace=function` | starts the function tracer during early boot |
| `ftrace_filter=…` | records only these calls; the kernel silently ignores a name that the check above reports as missing |
| `trace_buf_size=8M` | per-CPU buffer, so early rows are not overwritten |
| `trace_clock=mono` | the clock of `live_since_ns` and of `journalctl -o short-monotonic`, so times compare directly |
| `audit=1 audit_backlog_limit=8192` | keeps early audit records until `auditd` starts; adds no audit rules |

## Read it

```sh
cd /sys/kernel/tracing
echo 0 > tracing_on                 # freeze before reading
cat current_tracer trace_clock      # function, [mono]
grep -HE 'overrun|dropped events' per_cpu/cpu*/stats  # every counter must be 0
cp trace /root/boot-ftrace.txt
grep -cE 'crypto_[a-z_]+ <-' /root/boot-ftrace.txt  # must not be 0
grep -oE 'crypto_[a-z_]+ <-[a-z_0-9.]+' /root/boot-ftrace.txt | sort | uniq -c | sort -rn
journalctl -k -b -o short-monotonic | grep -iE 'selftest|alg:'
auditctl -s                         # lost must be 0
```

Every boot computes hashes, so an empty trace means the recipe did not
work, not that the kernel used no crypto.

The caller after `<-` tells what ran: `test_ahash_vec_cfg` and
`__alg_test_hash` are algorithm self-tests, `pkcs7_digest` and
`public_key_verify_signature` are signature checks, and
`crypt_alloc_tfms_skcipher` is dm-crypt loading its table.

On the tested guest the first traced call came 1.27 s after boot, 13
seconds before the capture was live, and the buffer held about 2,700
calls with no loss. For the module loads that followed `live_since_ns`,
the traced calls of each process equalled KryProbe's rows exactly.

## Limits

- A nonzero `overrun`, `commit overrun` or `dropped events` counter means
  rows were lost. Raise `trace_buf_size` and
  boot again.
- A traced call shows that a function was entered, not that it
  succeeded, and it names no algorithm.
- With FIPS mode off the kernel does not log passed algorithm
  self-tests. Their absence from the log is not a failure.
- `auditd` often has nothing to report this early. `audit=1` adds context
  only; it is not evidence of crypto use.

## Turn it off

Put the saved arguments back, whatever they were, and compare:

```sh
cd /root/boot-trace
kernel=$(cat kernel)
now() { grubby --info="$kernel" | sed -n 's/^args="\(.*\)"$/\1/p'; }
words() { tr ' ' '\n' | sort -u; }
if [ "$(now | wc -l) $(wc -l < args)" = "1 1" ]; then
    added=$(now | words | comm -23 - <(words < args) | paste -sd' ')
    grubby --update-kernel="$kernel" --remove-args="$added"
    lost=$(now | words | comm -13 - <(words < args) | paste -sd' ')
    [ -z "$lost" ] || grubby --update-kernel="$kernel" --args="$lost"
    now | diff - args && echo restored
else
    echo "not exactly one boot entry for $kernel: nothing changed"
fi
```

This also undoes any other change made to these arguments since then.
Once it prints `restored`, delete `/root/boot-trace`. If `diff` shows lines
instead, the order differs, or a word given twice is missing. Order matters
for `console=` and for anything after `--`: correct the entry with
`grubby` or an editor, and keep `/root/boot-trace` until you have.

A kernel update copies the arguments to the new entry. Remove them there
too: `grubby --info=ALL | grep -B2 ftrace=` lists every entry that has
them.
