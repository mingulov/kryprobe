<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Where calls come from

A process that shows up in a report need not use cryptography on purpose. The
kernel often works in its name: 60 reads of random numbers through `AF_ALG` caused
217,826 calls by `python3` on Linux 6.18, nearly all SHA3-256. In a boot of
RHEL 10.3 in FIPS mode, 69 % of the calls came from the random number generator
and 30 % from the self-tests of the algorithms.

So all tables have a column `ORIGIN`, and JSON a field `origin`:

| Origin | What made the calls |
|---|---|
| `self-test` | The kernel tests an algorithm before its first use |
| `random` | The random number generators of the kernel, for any use of their numbers: that of the crypto API and `/dev/urandom` |
| `signature` | A signature check, for example of a kernel module |
| `dm-crypt` | Disk encryption, such as LUKS |
| `ipsec` | IPsec (ESP and AH) |
| `tls` | TLS in the kernel |
| `wireguard` | WireGuard |
| `af_alg` | A program that uses the crypto API through `AF_ALG` sockets |
| `other` | Something else. Tables show the function of the kernel that called, and JSON has it as `origin_function` |
| `unknown`, in JSON `null` | There is no usable call stack, see below |

When several fit, the innermost is shown: a TLS record that goes through IPsec
is encrypted twice, once for `tls` and once for `ipsec`. A self-test is always a
`self-test`, also that of the random number generator.

## How sure is it?

KryProbe counts each place in the kernel that calls the crypto API or library for itself. For the
**first call** of a process from such a place, it reads the kernel call stack and looks for
functions that only one of these users has. All further calls of this process from the
same place get that origin. This can only be wrong for a function of the kernel that
calls for several users: the first of them gives the origin. The numbers of
calls and bytes do not depend on it.

The place also tells whether calls are `inner`: made inside another crypto call that is
counted too, such as `ctr(aes)` by `ccm(aes)`.

Work that the kernel hands to another thread before it calls the crypto API can
be `other`, because the stack of that thread does not show who asked for it. An
example is IPsec with an algorithm of the kernel module `cryptd`.

A row with an unknown origin stays in the report. It is also unknown whether its calls are
inner ones, so it counts like the others, and the table says for how many calls this is so.
The reasons are:

- KryProbe cannot read the names of kernel functions. Then all origins are
  unknown. On most systems this needs root or the capability `CAP_SYSLOG`, and
  `kryprobe caps grant` is not enough. If `/proc/sys/kernel/kptr_restrict` is 2,
  root cannot read them either. A capture says so on standard error when it starts,
  and the `start` record of the JSON output has `"origins_known": false`.
- The table of stacks is full (1024 stacks), or two stacks fall on the same place
  in it twice.
- A new process has the process ID of an earlier one, and the
  first call was made by the earlier one.
