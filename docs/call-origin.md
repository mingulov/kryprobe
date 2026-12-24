<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Where calls come from

A process that shows up in a report need not use cryptography on purpose. The
kernel often works in its name: 60 reads of random numbers through `AF_ALG` caused
217,826 calls by `python3` on Linux 6.18, nearly all SHA3-256. In a boot of
RHEL 10.3 in FIPS mode, 69 % of the calls came from the random number generator
and 27 % from the self-tests of the algorithms.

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
| `unknown`, in JSON `null` | The kernel stored no call stack |

When several fit, the first in this table is shown: a self-test of the random
number generator is a `self-test`.

## How sure is it?

KryProbe reads the kernel call stack of the **first call** of each process with
each algorithm, operation and result, and looks for functions that only one of
these users has. All calls of the row get that origin. A process that does the
same thing for two reasons, for example SHA-512 for a signature and for random
numbers, has one origin for both. The numbers of calls and bytes do not
depend on it.

A row without an origin stays in the report. `unknown` appears when the table of
stacks is full (1024 stacks), or when two stacks fall on the same place in it
twice.
