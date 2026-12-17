<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Kernel DRBG-reseed and CRNG field guide (Issue 7)

A first-time user will misread this traffic, so read this
before concluding that an application performed thousands of
hashes. Every figure below comes from product Issue 7
("Annotate kernel DRBG-reseed sha3-256 storms (exact unit
signature inside)"), observed on RHEL 10.3 / 6.12 FIPS with
the v0.4.0 tag (`e1b5189`). (The 42.6 endpoint of the
bytes-per-HMAC range is r4's wording; Issue 7 says ~42.7.)
Nothing here is a universal kernel constant: re-verify the
signature before applying it to another kernel or profile.

## Attribution warning

**The kernel CRNG emits giant sha3-256 bursts that attribute
to whoever drained randomness.** A `getrandom` /
`get_random_bytes` drain can trigger HMAC-DRBG-SHA512 reseeds
via jitterentropy (`drbg_generate -> drbg_seed ->
jent_read_entropy -> jent_hash_time`), and the resulting
shash rows land on the draining process — not on the kernel
subsystem that ran them. Worked example from the issue: 52k
sha3 ops on `openssl` invite the false conclusion that the
application performed fifty thousand hashes.

> if you see sha3-256 counts in multiples of ~17k attributed
> to a randomness consumer, that is almost certainly kernel
> DRBG reseeding, not application hashing.

(Quoted verbatim from Issue 7.) Before filing a violation or
a bug on a sha3-256 burst, compare the `finup` / `update` /
`final` MIX for the same attributed process and window
against the reseed-unit signature below — a total near ~17k
alone proves nothing (17,300 `update` rows with no `finup`
is not one unit) — and check whether the attributed process
is a randomness consumer. This comparison needs shash hook
coverage; without it, withhold the conclusion.

## The reseed-unit signature

Stack-proven (`perf probe` on `crypto_shash_update` /
`finup`): each reseed runs an identical unit through the
shash API, per reseed unit:

- sha3-256 `finup` x 7,688
- sha3-256 `update` x 9,611
- sha3-256 `final` x 1

The signature is exact and recognizable: sha3-256 counts in
multiples of ~17k per unit are the fingerprint. Observed
0–64 units per window. Two calibration points bound
expectations: a 100 MB `/dev/urandom` read produced N=0
units, while a `cryptsetup luksFormat` produced N=5.

## The CRNG HMAC identity

The CRNG itself is HMAC-DRBG-SHA512 running through the
crypto API: roughly 42.6–42.7 bytes of output per HMAC, 6
finals per 256 B request. On the observed path, `hmac(sha512)`
rows mean "the kernel produced randomness" — but the rows
alone do not prove it: an application HMAC-SHA512 through the
kernel crypto API in the same window looks the same, and a
window can mix both. Corroborate with context (a randomness
consumer, the reseed signature nearby) before concluding
either way.

## What KryProbe does (and does not) do

Raw rows stay intact. KryProbe ships no derived
`drbg_reseed` row noting unit counts, and no flag to fold
the raw shash rows underneath one. Automatic DRBG/CRNG
annotation rows are an explicit v0.5.0 non-goal (r4 Phase 2);
this guide is the Issue 7 deliverable instead. Use the
signature above to recognize reseed traffic by eye; the
counts underneath remain the observed API returns, exactly
as `docs/kcrypto-evidence.md` describes them.

## Other rows that surprise people

From a field report on RHEL 10.3, kernel 6.12 with FIPS on (issue 8),
checked there against ftrace and block statistics. Other kernels and
settings can differ.

- **Disk encryption shows up under kernel threads.** Reading from a LUKS
  volume puts the `xts(aes)` rows on `kworker`, not on the program that
  reads. With `cryptsetup --perf-no_read_workqueue` most of them move to
  `ksoftirqd`. The reader shows only its own random-number calls.
- **One disk operation gives two rows.** The outer `xts(aes)` and the inner
  `__xts(aes)` each count it. Use one of them; do not add them up.
- **dm-verity hashes in `kworker`**, at the first read of a block. Setting
  it up is done in userspace and leaves no rows.
- **A refused algorithm shows allocations and no operations.** A LUKS
  format with Serpent under FIPS gave two allocation rows and nothing
  else. A remote refusal leaves no such trace: `scp` with a ChaCha20
  cipher was refused by the server, and the client showed only
  random-number rows.
- **KryProbe shows up in its own capture.** A quiet window held about 114
  calls by `kryprobe` itself. Allow for that when you compare captures.
