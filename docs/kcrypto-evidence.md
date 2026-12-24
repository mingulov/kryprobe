<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# What the numbers mean

## One call

KryProbe counts how often functions of the kernel **returned**. One call is one return of one function, for example of
`crypto_skcipher_encrypt`. It is not one file, packet or message: a long message can be many calls of `update` and one of
`final`.

One operation can also be several calls: `rfc4106(gcm(aes))` calls `gcm(aes)` for its work. Tables show only the outer
one and say how many inner ones there were; `--all` shows them, and JSON has all with `inner`.

The [crypto library](kcrypto-support.md#the-crypto-library) has a table of its own. Never add both: a driver of
the crypto API can use the library.

## Result

| Word | Meaning |
|---|---|
| `ok` | The function returned success |
| `queued` | The kernel does the work later. KryProbe does not see its end, nor whether it worked |
| `EBADMSG` and others | The error that the function returned. `EBADMSG` means that data was changed or the key is wrong |

An `alloc` row counts requests for an algorithm by the name that was asked for. An error there means that the kernel does not
have it or refuses it, for example in FIPS mode.

## Bytes

The length that the caller gave, added up. KryProbe does not read the data.

- Decryption with authentication (AEAD) includes the tag, encryption does not.
- `final` and `init` have no length: the bytes are in the rows of `update`.
- Some kernels do not let KryProbe observe the function that takes the data of a hash. Then the row of `final` has `?`,
  and `null` in JSON.
- How a hash is computed differs between kernels. For the same work, one uses `update` and `final`, another
  one `finup`. So compare the sum of all rows of an algorithm, not one operation.

## Who

The process that was running when the function returned. That is not always the one that wanted the work:

- **Encrypted disks** (`dm-crypt`): `kworker` does it, not the program that reads the file. With the option
  `no_read_workqueue` it is a soft interrupt.
- **Network packets** (IPsec, WireGuard): often a soft interrupt, shown as `(softirq)`, or a `kworker`.
- **Random numbers:** the process that took them, for example at each start of a program. In FIPS mode these are
  rows with `hmac(sha512)`: see the [guide](kcrypto-drbg-field-guide.md).

The column `ORIGIN` says which part of the kernel made the call: see [origin](call-origin.md). Names of the
process, its program and its service are those of its last call. Process IDs can be used again, so an old report
cannot prove which program had one.

## Nothing is missing, or something is

`nothing is missing`, in JSON `"complete": true`, means: all probes were attached all the time, the kernel reports no
skipped probe, and no table was full. Then the numbers are exact for the time of the capture. Otherwise the report names
[what is missing](interval-capture.md) and how much of it.

`0 calls` with nothing missing means that no observed function was called. It does **not** mean that nothing used cryptography:

- Programs mostly use OpenSSL or another library of their own. The kernel does not see that.
- Hardware can do the work without these functions, for example a network card with kTLS.
- Calls before the capture are not seen.
- Kernel code can use functions that KryProbe does not know: see [what is not observed](kcrypto-support.md#what-is-not-observed-and-why).

A total without missing calls was checked in another way too: the kernel part counts all calls once more in one number, and
at the end both must be equal.

## In the older reports

The [older reports](older-reports.md) (`--format json`, `--group-by`, `check`) are more careful, and their words are different:

- `aggregate_counts` and `detailed_events` are `Unknown` in a capture without loss and `Partial` with one, never
  `Complete`. `completion` is always `Unknown`, because of queued work.
- `snapshot_gap_unreconciled`, also called `ktot_gap`, is the difference between the total and the rows. While calls are
  running it can be a few calls and means nothing. With `fence` = `quiescent` all had ended.
- `uncovered:calls_without_row` counts calls for which the table of algorithms had no room, and `kernel_misses` the
  probe runs that the kernel skipped.
- The rows of algorithms have only a general status, with `status_canonical: true`. The exact error is `first_errno` in the rows of
  callers: the first one of that caller.
- `--filter-pid`, `--filter-uid` and `--filter-comm` hide rows of callers there. The totals stay those of the whole system.
- There is no latency: the fields for it are empty in the profile `api-returns`.
