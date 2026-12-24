<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# kcrypto evidence semantics (api-returns profile)

KryProbe v0.1 observes the kernel crypto API through a single-edge
fexit sensor: it sees API-invocation returns. Every row carries
`capture_profile: "api-returns"`; counted rows additionally carry
`count_unit: "api_invocation_return"` and
`completion_coverage: "unobserved"`. This note states what that does
and does not prove.

## What one count means

One count is one observed API-invocation return — not one delivered
kernel operation and not one completed request. Totals and aggregate
rows are read separately. Their difference (`snapshot_gap_unreconciled`,
also retained under the older `ktot_gap` diagnostic name) is not a lost-call
count: an in-flight writer can advance one read after the other. Only after
a `quiescent` close (below) is no writer in flight. A difference larger than
`queued_omissions` then means calls of algorithms that found the 1024-row
table full: they are in the totals but in no row, their number is in the counter
`uncovered:calls_without_row`, and `aggregate_counts` is `Partial`. Zero
difference and zero ring drops do not prove an atomic sample. They do not
prove the kernel invoked the sensor for every operation: runs that the
kernel skipped reach no map. They are counted as `kernel_misses` when the
kernel's counters are readable, with a counter `kernel_misses:<function>` for each
kernel function, and can be a large share of the calls when
[several busy tasks share a CPU](kcrypto-support.md#missed-calls-on-busy-cpus).

Accordingly a session without measured loss reports `aggregate_counts`,
`detailed_events`, and `completion` coverage as `Unknown` (reason
counters `uncovered:kernel_delivery_unmeasured` /
`uncovered:completion_unobserved`). Exact-count and absence claims
over such sessions are inconclusive, never clean. Measured loss still
flips its own dimension to `Partial`; real observations still fire
violations — only unprovable absence degrades.

## Checked stop and terminal sampling

Duration, stdin EOF, SIGINT and SIGTERM close the backend's owned links, join its
collector, decode every forwarded tail record once, and take one terminal
map sample with fresh who joins. Cumulative terminal rows replace running
rows. The interval starts when all hooks are attached and ends before the first
is detached; contradictory nonzero timestamps fail the capture. Hooks attach
and detach one after another, which takes seconds, and none of them counts in
that time. Up to 0.6 the interval included it, although some hooks were
missing.

The api-returns profile closes a kernel fence before the terminal
reads: CLOSED (all hooks stop counting), detach (no new invocations),
then drain with a deadline. The outcome renders as its own evidence line (`FENCE
quiescent fence_ns=<completion>` or `FENCE pending (drain deadline
exhausted; terminal sample non-atomic)`) in human output and as the
`fence` key (`{"state":"quiescent","fence_ns":"<completion>"}` /
`{"state":"pending"}` / `null` where no kcrypto fence closed) in
JSON. `Quiescent` proves no admitted writer remained when the
terminal reads ran; `Pending` means the snapshot stays a
non-atomic sample. A `Pending` close keeps the
`uncovered:aggregate_snapshot_not_quiescent` reason counters on
the `aggregate_counts` and `detailed_events` dimensions; a
`Quiescent` receipt removes them. The fence outcome is rendered
evidence: a receipt removes the disproven counters but upgrades
no dimension status — delivery stays unproven, so a dimension is
`Unknown` on a clean capture and `Partial` on measured loss,
never `Complete`.

The backend owns the measured ring and who drop indicators; shared transport
owns measured queue refusals. Ring 7 and queue 3 therefore remain 7 and 3.
The ring/who indicators are existing capped u8 counters, not unbounded exact
loss totals. A bounded final ring sweep also reports `terminal_backlog_bytes`
and `terminal_busy`; unread bytes are not missing-record counts. Worker panic,
poll/map/topology/decode failure or missing terminal receipt fails the capture
with any known partial drain statistics; panic never supplies clean zeros.

Ordinary JSON retains raw row/total measurements, diagnostic counters and
consistency reasons. Frozen event-v0 JSONL and replay preserve conservative
Unknown/Partial status but cannot preserve new counter names or the exact
sample-difference magnitude. A difference never becomes `omitted_count`.
`session_end.final_barrier = validated` attests completed host output only,
not atomic maps or finished kernel writers. `missing_final_barrier` means an
actually expected host marker failed, not that this profile lacks a kernel
quiescence protocol. Zero counters never qualify exact counts or absence.

## Row identity: requested names, allocation, failures

`alloc` rows key on the REQUESTED name (the `char`-leaf arg0
the kernel will parse — consumed by pointer type, never
compared as text, so wrapper spells like `cryptd(...)` key
exactly as passed) with driver empty in JSON (rendered
`unknown` in human tables — the transform is not chosen yet;
a used transform's name chases later from per-op hooks). `ok`
counts successful allocations (a valid
transform pointer returned); `errors` count `ERR_PTR`
failures with the first errno kept for the who join. Request,
success, and failure are three separate readings — an alloc
row never claims a resolved driver, and a failed return never
reads as an allocation.

## Byte operands per hook

The `BYTES` column folds the request length word each fexit
reads (measured at return, per invocation — summed, never
averaged):

- skcipher encrypt/decrypt: `skcipher_request.cryptlen` (input
  bytes processed).
- AEAD encrypt: `aead_request.cryptlen` (plaintext bytes; the
  produced tag is not in the operand). AEAD decrypt:
  `cryptlen` covers ciphertext + auth tag (the kernel refuses
  `cryptlen < authsize` with `-EINVAL`, so a decrypt operand
  always includes the tag bytes).
- ahash digest/finup/update: `ahash_request.nbytes`.
- shash digest/finup/update: the `len` argument word.
- akcipher sync encrypt/decrypt: the `slen` argument word.
- RNG reset: the `slen` argument word (seed bytes offered, never
  read).
- Zero-byte legs (operand literal `0`, never measured): ahash and
  shash `final` (finalization consumes prior state — charging
  `nbytes` there would double-count the update leg, and shash
  final takes no length argument), ahash `init`, and alloc rows.
- Queued rows carry `bytes = 0` (unavailable, not measured):
  on the queued path the length read is skipped (the request
  lifetime at fexit is unproven while the engine may complete
  concurrently), so a queued row's zero bytes must read as
  "unavailable", never as an empty operation.

## Status is representative, errnos are exact only on who rows

Aggregate and totals rows carry a canonical representative status
(`status_canonical: true`): ok/queued map to 0/`-EINPROGRESS`, every
error class maps to `-EIO`, whatever the true kernel errno was. The
representative status cannot satisfy a predicate that requires the
exact original errno; aggregate rows carry no `native_code`.

Exact native errnos appear only as `who` `first_errno`, at
row-hash scope: the first ERR-verdict return for that `kh`,
rendered when negative. Every negative `KERR` value is a
terminal error by construction — the BPF gates `KERR` on ERR
verdicts, so a queued return (or a positive output length)
records 0 and never consumes the slot. A row for `ENOKEY`
carries the selected driver but states
no driver-body execution: selection is observed, entry is unproven,
and zero successful work is counted.

## WHO scope: current-task context, not caller biography

A `who` row is keyed by row hash + thread group (`kh`, `tgid`)
and carries the CURRENT TASK's context as observed at the hooked
returns — `tgid`/`tid`/`comm`/`uid`/`cgroup`, the parent's
`ppid`/`pcomm`, a first-seen kernel stack id, and the
`first_ns`/`last_ns` seen-edge stamps. First-seen fields freeze
at insert; the hit path updates only `calls`, `last_ns`, `tid`
and `comm` (last-writer). `first_ns` is the first observed
return for the row, `last_ns` the latest — an observation
window, never a task lifetime.

The row makes no caller-lifetime or origin claim: the named pid
may be dead or recycled by display time, the comm may have been
renamed, and the observed task is the context the return ran in,
not proof of ultimate origin. Identity fields are snapshots for
attribution display; lifetime questions are out of scope.

In the [older reports](older-reports.md),
`--filter-pid`/`--filter-uid`/`--filter-comm` are WHO display
filters over these rows (TGID, exact uid, exact decoded comm).
They hide or show WHO rows after capture ingestion; aggregate
rows and `TOTAL(api-returns)` stay system-wide, so a filtered
and an unfiltered capture of the same fixture render identical
aggregate totals. In the reports since 0.10, filters apply to all
totals.

The sharpest attribution trap in this profile is kernel
randomness traffic: giant sha3-256 bursts attribute to
whoever drained randomness, and on the observed RHEL 10.3 /
6.12 FIPS path `hmac(sha512)` rows mean the kernel produced
randomness — but the rows alone cannot establish origin: an
application HMAC through the kernel crypto API looks
identical, and both sources can appear in the same window
(a randomness consumer can also compute HMAC-SHA512), so
corroborate with context before assigning origin. The
[DRBG/CRNG field guide](kcrypto-drbg-field-guide.md) gives
the exact reseed-unit signature and the worked example.

## Completion and latency are unobserved

Terminal request completion is not observed: no callback, fence, or
terminal-state edge exists in this profile. Per-invocation latency is
likewise unavailable — `lat` passes through verbatim (the BPF writes
zeros; no durations exist) and nothing derives microseconds from it.
Absence of a latency claim renders as unavailable, never as zero.

## G9 and the older bounded tests

The bounded kworker-miss and drain tests document a residual
short-count risk with explicit bounds; they do not claim a kernel
fix and they do not compute an exact missing count from static
inspection. A passing bounded test means "shortfall, if any, is
within the stated bound", not "delivery was complete".

## Supported observation boundary (v0.1)

- API selection and return classes per (family, op, result, context).
- Caller identity markers (who rows) with params and first failure.
- Non-atomic aggregate measurements and checked transport-loss accounting.
- Policy violations on real observations; inconclusive (never clean)
  absence/exact-count verdicts.

Out of scope: request completion, per-request latency, driver-body
entry proof, exact missing-operation counts, and any claim that a
clean ring implies complete kernel delivery.

## Hash API routing differs between kernels

The hash hooks are `crypto_ahash_digest`, `crypto_shash_digest`, and
`crypto_shash_finup`. Separate update/final APIs are hooked only as
kernel-dependent route coverage (D3: `ahash_init`/`ahash_update`/
`ahash_finup`/`ahash_final` + `shash_update`/`shash_final` attach
where the kernel provides them out-of-line — e.g. all six on
6.12, none of `ahash_final`/`shash_update`/`shash_final` on 7.x).
On the observed 6.12.111 SHA-256/SHA-512 AF_ALG route, a multipart
message ending with an empty send uses those separate update/final
APIs and produces no finup observation. On 7.2.6, shash update/final
wrappers route through finup instead. A zero finup count therefore
does not establish that no multipart hashing occurred.

Finup byte counts sum the `len` argument of observed finup calls;
they do not necessarily include input handled by an unhooked update.
Kernel release strings alone do not establish this call route.

The exact finup tests use a separate prepared-operation control: feed a
32-byte prefix before attachment, retain that operation, then clone and
finalize it with a 16-byte chunk for each measured digest. Independent
worker-only traces on 6.12.111 and 7.2.6 qualify one shash finup per clone
for the tested shash-backed SHA-256/SHA-512 routes. Digest goldens check
the full 48-byte message; observed finup bytes remain 16 per call. Native
ahash providers are not covered by that shash-route expectation.

## RHEL/FIPS ground truths (Issue 8)

Field observations from RHEL 10.3 / Linux 6.12 FIPS
(kryprobe v0.4.0), kept as replayable vectors in
`tests/fixtures/p2g/README.md`
(one vector per claim: oracle, expected rows, positive
control, refusal shape, observed kernel/profile).

FAQ — dm-crypt attribution: "dm-crypt attribution depends on
the workqueue flags — look at kworkers/softirqs, not the
reader." With default flags a LUKS read attributes its
skcipher rows to `kworker` threads while the reading task
shows only its own RNG calls; with `no_read_workqueue` the
decrypt volume moves to `ksoftirqd`. The submitting task never
executes the crypto either way.

Note — self-observation: `kryprobe` itself appears in `who`
rows (~114 calls in a quiet window), so expect observer
self-traffic when diffing captures.


## API coverage is not all kernel cryptography

The default API-returns profile cannot see a call that never reaches one of
its API hooks. For example, upstream WireGuard [sends](https://github.com/torvalds/linux/blob/e5f0a698b34ed76002dc5cff3804a61c80233a7a/drivers/net/wireguard/send.c#L216)
and [receives](https://github.com/torvalds/linux/blob/e5f0a698b34ed76002dc5cff3804a61c80233a7a/drivers/net/wireguard/receive.c#L278)
data through separate ChaCha20-Poly1305 scatterlist library functions.
A successful API canary or zero transport drops does not change this.
[`library-counts`](decisions/ADR-0016.md) observes those two entries if they
can be attached, and with `--all` the other direct library functions too (MD5,
SHA-1, SHA-2, HMAC, ARC4, DES, Curve25519 and more). It does not identify the
caller. Never add its counts to API returns to estimate unique operations.
