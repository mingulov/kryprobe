<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Where calls come from

A process that shows up in a report need not use cryptography on purpose. The
kernel often works in its name: 60 reads of random numbers through `AF_ALG` caused
217,826 calls by `python3` on Linux 6.18, nearly all SHA3-256. In a boot of
RHEL 10.3 in FIPS mode, 69 % of the calls came from the random number generator
and 30 % from the self-tests of the algorithms.

So the caller tables of `report`, `watch` and `--interval` have a column
`ORIGIN`, and JSON a field `origin`:

| Origin | What made the calls |
|---|---|
| `self-test` | The kernel tests an algorithm before its first use |
| `random` | The random number generator of the crypto API, for any use of its numbers |
| `signature` | A signature check, for example of a kernel module |
| `dm-crypt` | Disk encryption, such as LUKS |
| `ipsec` | IPsec (ESP and AH) |
| `tls` | TLS in the kernel |
| `af_alg` | A program that uses the crypto API through `AF_ALG` sockets |
| `other` | Something else. The JSON report has the call stack |
| `unknown`, in JSON `null` | There is no usable call stack, see below |

When several fit, the innermost is shown: a TLS record that goes through IPsec
is encrypted twice, once for `tls` and once for `ipsec`. A self-test is always a
`self-test`, also that of the random number generator.

## How sure is it?

KryProbe reads the kernel call stack of the **first call** of each process with
each algorithm, operation and result, and looks for functions that only one of
these users has. All calls of the row get that origin. A process that does the
same thing for two reasons, for example SHA-512 for a signature and for random
numbers, has one origin for both. The numbers of calls and bytes do not
depend on it.

The same call tells whether a row is `inner`: made inside another crypto call,
such as `ctr(aes)` by `ccm(aes)`. A process that uses the same driver with the
same key size also directly has one row for both.

Work that the kernel hands to another thread before it calls the crypto API can
be `other`, because the stack of that thread does not show who asked for it. An
example is IPsec with an algorithm of the kernel module `cryptd`.

A row with an unknown origin stays in the report. The reasons are:

- KryProbe cannot read the names of kernel functions. Then all origins are
  unknown. On most systems this needs root or the capability `CAP_SYSLOG`, and
  `kryprobe token mint` is not enough. If `/proc/sys/kernel/kptr_restrict` is 2,
  root cannot read them either. A capture says so on standard error when it starts,
  and the `start` record of `--interval` has `"origins_known": false`.
- The table of stacks is full (1024 stacks), or two stacks fall on the same place
  in it twice.
- With `--interval`: a new process has the process ID of an earlier one, and the
  first call was made by the earlier one.
