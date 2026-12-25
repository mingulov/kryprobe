<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Kernel support, limits and cost

## Kernels tested

One binary for all of them. It has no list of kernels: at each start it looks
at the functions, types and program kinds that the running kernel has, and
uses those. `sudo kryprobe doctor` shows the result for your kernel. Tested with
0.13.0 (6.0.19 with 0.11.0):

| Kernel | Hooks of `report` and `watch` | `request-lifecycle` |
|---|---|---|
| 7.4.0, 7.3.10 and 7.2.6, mainline builds | 20 of 20 | works |
| 7.3.9, Fedora 45 | 20 of 20 | works |
| 7.3.0-23 and 7.0.0-56, Ubuntu 26.04 | 20 of 20 | works |
| 7.0.14, mainline build | 20 of 20 | works |
| 6.18.58, mainline build | 20 of 20 | refused, needs 7.0 |
| 6.12.114 and 6.10.14, mainline builds | 23 of 23 | refused, needs 7.0 |
| 6.12.0-264, RHEL 10.3 in FIPS mode | 23 of 23 | refused, needs 7.0 |
| 6.6.160, mainline build | 21 of 21 | refused, needs 7.0 |
| 6.1.196, mainline build | 19 of 19 | refused, needs 7.0 |
| 5.19.17, 5.15.223 and 5.13.19, mainline builds | 19 of 19 | refused, needs 7.0 |
| 5.14.0-741, RHEL 9.9 in FIPS mode | 19 of 19 | refused, needs 7.0 |
| 5.10.276, mainline build | 19 of 19, never `complete` | refused, needs 7.0 |
| 6.0.19, mainline build | **not usable**, type data ambiguous | refused, needs 7.0 |

These were tested with 0.8.0 only: Debian 12 (6.1.0-59), Debian 11 (5.10.0-32), Ubuntu
22.04 (5.15.0-217), and the kernels of RHEL 9.2 and 9.0 (5.14.0-284 and 5.14.0-70), all
with all hooks, and the kernel of RHEL 8.10 (4.18.0-553), **hashes only**.

The number of hooks differs because kernels differ: 7.x has no separate
function for some steps of a hash. In each case with all hooks a load of known
size was counted exactly, in virtual machines with two CPUs.

So KryProbe needs Linux 5.10 or newer. The kernels of RHEL 9.0, 9.2 and 8.10
were tested as AlmaLinux builds. Version 0.6.0 needed Linux 6.10 or a late
RHEL 9. The limits:

- **5.10 and 5.11** do not tell how many probe runs they skipped. Each interval
  is therefore incomplete, with the reason `skipped_probes` and no number. For the
  same reason a session of `--require-ready` or of boot capture ends as `failed`:
  its rows are kept, but the boot unit exits 3.
- **`library-counts`** finds fewer of its 49 functions on older kernels. In these
  tests: 34 to 36 on 6.18 and newer, 19 on RHEL 10.3, 17 on RHEL 9.9, 7 on 6.1 to
  6.12, 5 on 5.15 and RHEL 9.0, 2 on RHEL 8 and none on 5.10. Its output names the
  others with the reason.
- **RHEL 8** compiles the cipher functions into their callers, so there is
  nothing to hook. Only hashes, keys of AEAD ciphers and resets of random number
  generators are seen. A JSON report has `attachment` as `partial` there, each
  interval has the loss `hooks_not_attached` (5), and `--require-ready` refuses with
  the name of the missing hook.
- **6.0.19** has several definitions of the same structures in its type data,
  and KryProbe does not guess which one is right.

In the last two cases `doctor` says `not ready: symbols` and exits 3.

These numbers are functions. `report -v` and the first record of the JSON output count
probes, which can be two more: the functions for AEAD ciphers have a second probe for the
lengths.

## The crypto library

`report`, `watch` and `run` observe about 130 functions of the crypto library, but no kernel has
all of them, and some have functions that KryProbe cannot observe. `report` says how many there
are, and `report -v` names them.

| Kernel | Observed | Not observed |
|---|---|---|
| 7.4.0 | 118 | none |
| 7.2.6 | 96 | none |
| 6.18.58 | 76 | none |
| 6.12.114, 6.6.160 | 31 | none |
| 6.1.196 | 28 | 4: `chacha20poly1305_encrypt`, `chacha20poly1305_decrypt` and the same two with `x` |
| 5.19.17, 5.15.223, 5.13.19 | 27, 25, 26 | 5: these four and `sha1_init` |
| 5.10.276 | 15 | 14: `sha1_init` and 13 in modules |

These are the functions of the kernel itself and of the modules that were loaded in the test. The
kernels up to 6.1 cannot hook a function with more than six arguments, and modules have
type information only since 5.11. Functions that are not observed do not make a report incomplete:
the report names them, and says nothing about their calls.

Without root, KryProbe can read the type information of modules only with the capability `CAP_SYS_ADMIN`.
Without it, the functions of modules are among those that cannot be observed.

`BYTES` is the length that the caller gives to the function. For `chacha20poly1305_decrypt()` it includes
the tag of 16 bytes, for AES-GCM it does not. In JSON it is `null` where a function does not get a length.

A driver of the crypto API can have the same name as a function of the library, for example
`md5_update` on RHEL 9. Its calls are in the first table, so it is not observed again.

## Missed calls on busy CPUs

Up to Linux 7.4 the kernel does not run a probe on a CPU where a run of the same probe
has not ended. When the kernel pauses a task inside a probe, the other tasks on that CPU
are not seen until it goes on. This needs several busy tasks on one CPU and a
preemption mode in which the kernel pauses tasks inside probes: `full` or `lazy`.
Linux 7.0 and later have only these two on x86-64.

KryProbe chooses the kind of probe from what the running kernel can do, not from its
version. `sudo kryprobe doctor -v` shows the choice (`probe_kind`), and the first record of
the JSON output has it as `probes`:

| Kernel can | Probes | Missed on busy CPUs |
|---|---|---|
| pause tasks in probes, and has `kprobe.session` with one run for each call (Linux 6.14 and newer) | `kprobe.session` | no |
| pause tasks in probes, but has no such probes (`full` on 5.12 to 6.13) | `fexit` | yes, counted |
| not pause tasks in probes (`none`, `voluntary`) | `fexit` | no |

Measured with 2 CPUs. Missed calls, for the number of busy processes on each CPU:

| Kernel and mode | KryProbe | 1 | 2 | 3 | 10 |
|---|---|---|---|---|---|
| 7.4, `lazy` | 0.8.0 | 0 % | 1.0 % | 2.1 % | 20.2 % |
| 7.4, `lazy` | 0.9.0 | 0 | 0 | 0 | 0 |
| 6.18.58, `full` | 0.8.0 | 0.8 % | 2.8 % | 3.0 % | 7.5 % |
| 6.18.58, `full` | 0.9.0 | 0 | 0 | 0 | 0 |
| 6.12.114, `full` | 0.9.0 | 0.3 % | 4.1 % | 4.8 % | 11.4 % |
| 6.12.114, `voluntary` | 0.9.0 | 0 | 0 | 0 | 0 |

The loss depends much on the load: another test with 0.8.0 lost up to 59 %. A report then
says `missing: skipped_probes` with a number. It is the number of probe
runs that the kernel skipped, which can be more than the number of calls.

**The crypto library** can miss a few calls where the table above says `kprobe.session`. An interrupt can call the
library while a probe runs on the same CPU, and the kernel then skips the inner probe. The random number generator does that
up to once a second on each CPU. Measured on 7.4, with CPUs that did nothing but crypto calls: 2 missed calls beside 2,500,000
counted ones. The report then says `missing: skipped_library_probes (1)` and ends with exit code 3. The table of the crypto
API is complete all the same. Rarely the skipped probe is one of the crypto API. On 7.0.14, with
180,000 calls in each capture, 7 of 247 captures missed 2 or 4 calls. The report then says `missing: skipped_probes (2)`.
On 7.4 none of 56 captures missed one.

**What to do on 5.12 to 6.13 with the mode `full`:** start the kernel with the option
`preempt=voluntary`. `doctor` says so when it applies.

**Cost:** while a report runs, one call takes about 1.3 to 1.5 µs longer on 7.4, and 3.5 to
3.9 µs on 6.12.114. That was measured in a virtual machine with two CPUs and a program that
does nothing but short calls: it still made 92,000 to 106,000 calls a second on 7.4, and
46,000 to 52,000 on 6.12.114, instead of 112,000 to 140,000. Other work slows down less.
Compared with 0.9.0 that is the same on 7.4, and about 10 % fewer calls a second on 6.12.114.

While probes of the kind `kprobe.session` are attached, the kernel also keeps 4 KB of memory
for each thread of the system.

## What is observed

`report`, `watch` and `run` attach to functions of the kernel's crypto API. At each start KryProbe
compares their types with those of the running kernel, and leaves out what does not fit.

| Kind | Functions | Kernels |
|---|---|---|
| Ciphers | `crypto_skcipher_encrypt`, `_decrypt` | all in the table above |
| Ciphers with authentication (AEAD) | `crypto_aead_encrypt`, `_decrypt` | all in the table above |
| Hashes | `crypto_ahash_digest`, `crypto_shash_digest`, `crypto_shash_finup` | all in the table above |
| | `crypto_ahash_init`, `_update`, `_final`, `_finup`; `crypto_shash_update`, `_final`, `_tfm_digest` | where the kernel has them |
| Public keys | `crypto_akcipher_sync_encrypt`, `_decrypt` | where the kernel has them, 6.12 and newer in the tests |
| Random numbers | `crypto_rng_reset` | where the kernel has it |
| Setup, not shown as calls | `crypto_alloc_tfm_node`, `crypto_destroy_tfm` | all in the table above |
| | `crypto_skcipher_setkey`, and the same for `aead`, `shash` and `ahash`: only the size of the key | where the kernel has them |

`doctor -v` and `hooks_unavailable` in the JSON output name what the running kernel does not have.

- A row is a call that **returned**. The result `queued` means that the kernel goes on later. Whether
  the driver then finished is not known.
- One operation can be several calls: `gcm(aes)` calls `ctr(aes)`, and a hash of long data is several
  calls. Such inner calls are marked. How the kernel splits work differs by version, and for hashes
  also by how the data lies in memory. So do not compare numbers of inner calls between kernels.
- The driver of a row is the one that the kernel selected. Whether it used hardware is not known.

## What is not observed, and why

- **Crypto in programs** (OpenSSL and others) and in hardware such as disks and network cards.
- **Signatures and key exchange through the crypto API**: `crypto_sig_*`, `crypto_kpp_*` and the
  asynchronous `crypto_akcipher_*`. The kernel compiles these functions into their callers, so there is
  nothing to attach to. Public keys used through the [crypto library](#the-crypto-library) are seen.
  A signature check that goes through `crypto_akcipher_sync_decrypt` is seen as `decrypt`.
- **Random numbers taken** from a generator (`crypto_rng_get_bytes`), for the same reason. See the
  [guide to random numbers](kcrypto-drbg-field-guide.md).
- **The end of queued work.** Only drivers know it.
- **Which IPsec connection or TLS session** a call belongs to. The kernel's data has no link from the
  request to it.
- **`PREEMPT_RT` kernels** count soft interrupts in another place, so such calls are shown for the task
  that ran them. On other kernels they have a row of their own without a process.
- **Keys, plaintext, ciphertext and random numbers** are never read:
  [what KryProbe reads](https://github.com/mingulov/kryprobe/blob/main/docs/kcrypto-capture-allowlist.md).

In FIPS mode the kernel refuses some algorithms. Such a call is a row with an error, or there is
no call at all, because the kernel already refuses to find the algorithm.

## Profile `request-lifecycle`

`report --kcrypto-profile request-lifecycle` is an [older report](older-reports.md) about single
requests: when each began and ended, with latency. It covers ciphers and AEAD, no hashes, and has no
processes. It needs Linux 7.0, because older kernels lack the kind of probe (`fsession`) that sees
the begin and end of a call as one. On them it ends with exit code 4 and says so.

Do not use it to count calls. It sends each event to the program and loses many when requests come fast: of 60,000
requests in a row it showed 16,998. Up to 0.13.0 the table does not say so; newer versions have a line `MISSED`.
The ordinary report counts in the kernel and does not have this limit.

## Older records

Up to 0.11.0 this page also had the test records of 0.1.0 to 0.6.0:
[the page of 0.10.0](https://github.com/mingulov/kryprobe/blob/v0.10.0/docs/kcrypto-support.md).
