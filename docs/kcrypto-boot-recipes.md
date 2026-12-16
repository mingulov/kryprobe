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

As root, for the default kernel only. The rescue entry stays unchanged:

```sh
grubby --update-kernel=DEFAULT --args='ftrace=function ftrace_filter=crypto_alloc_tfm_node,crypto_ahash_digest,crypto_shash_digest trace_buf_size=8M trace_clock=mono audit=1 audit_backlog_limit=8192'
systemctl reboot
```

| Token | Why |
|---|---|
| `ftrace=function` | starts the function tracer during early boot |
| `ftrace_filter=…` | records only these calls; every name must appear in `/sys/kernel/tracing/available_filter_functions`, or the kernel ignores it silently |
| `trace_buf_size=8M` | per-CPU buffer, so early rows are not overwritten |
| `trace_clock=mono` | the clock of `live_since_ns` and of `journalctl -o short-monotonic`, so times compare directly |
| `audit=1 audit_backlog_limit=8192` | keeps early audit records until `auditd` starts; adds no audit rules |

## Read it

```sh
cd /sys/kernel/tracing
echo 0 > tracing_on                 # freeze before reading
cat current_tracer trace_clock      # function, [mono]
grep -H overrun per_cpu/cpu*/stats  # every counter must be 0
cp trace /root/boot-ftrace.txt
grep -oE 'crypto_[a-z_]+ <-[a-z_0-9.]+' /root/boot-ftrace.txt | sort | uniq -c | sort -rn
journalctl -k -b -o short-monotonic | grep -iE 'selftest|alg:'
auditctl -s                         # lost must be 0
```

The caller after `<-` tells what ran: `test_ahash_vec_cfg` and
`__alg_test_hash` are algorithm self-tests, `pkcs7_digest` and
`public_key_verify_signature` are signature checks, and
`crypt_alloc_tfms_skcipher` is dm-crypt loading its table.

On the tested guest the first traced call came 1.27 s after boot, 13
seconds before the capture was live, and the buffer held about 2,700
calls with no loss. For the module loads that followed `live_since_ns`,
the traced calls of each process equalled KryProbe's rows exactly.

## Limits

- A nonzero overrun means rows were lost. Raise `trace_buf_size` and
  boot again.
- A traced call shows that a function was entered, not that it
  succeeded, and it names no algorithm.
- With FIPS mode off the kernel does not log passed algorithm
  self-tests. Their absence from the log is not a failure.
- `auditd` often has nothing to report this early. `audit=1` adds context
  only; it is not evidence of crypto use.

## Turn it off

```sh
grubby --info=ALL | grep -B2 ftrace=   # the entry you changed
grubby --update-kernel=/boot/vmlinuz-<version> --remove-args='ftrace ftrace_filter trace_buf_size trace_clock audit audit_backlog_limit'
```

Name the kernel you changed: `DEFAULT` may be a newer one by now, and a
kernel update copies the arguments to new entries. If the host had its own `audit` setting before, leave `audit` out of that
list.
