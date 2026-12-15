<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# P2G ground-truth vectors: Issue 8 RHEL/FIPS + WS #28

Replayable test vectors transcribed from product Issue 8
(RHEL10/FIPS ground truths, observed on RHEL 10.3 / Linux 6.12
FIPS with kryprobe v0.4.0) and workspace issue WS #28 (dm-crypt
AES-NI wrapper cross-check). One vector per Issue 8 claim, each
carrying the workload oracle, the expected rows, a positive
control, the refusal shape where applicable, and the observed
kernel/profile stamp (r4 Phase 2 acceptance).

Every figure below cites Issue 8 or WS #28. Tildes from the
issues are preserved; representative scales for relational
properties are marked ILLUSTRATIVE and must not be re-observed
as absolute counts.

## Layout

- `gen_p2g_vectors.py` — the checked-in generator (pure
  transcription: no live capture, no BPF, no privilege).
  Regenerate from the repo root with
  `python3 tests/fixtures/p2g/gen_p2g_vectors.py`.
- `p2g-*.json` — one canonical
  `kryprobe.api-return-session/v1` document per vector (sorted
  keys, compact separators, trailing newline): a 32/32 pre-live
  canary plus the transcribed measured rows. Row `kh` values
  are real `kh_of` identity hashes.
- The replay tests live in
  `crates/kryprobe-cli/tests/p2g_vectors.rs`: each fixture
  replays through the public `report` entry point (exit 0,
  canonical byte echo, byte-stable re-encode, `kh`
  recomputation) and then asserts its oracle/expected/control
  properties on the decoded session.

Zero-count claims (dd zero, no cipher rows, 0 ops) are encoded
as row *absence*: v1 refuses `calls: "0"`, and absence is how
the product renders zero too.

## Common envelope

Every fixture shares one coherent envelope: `live_since_ns`
2,000,000,000, quiescent `monotonic_boot` interval, a 32/32
ahash-digest-sha256 readiness receipt, a `complete` terminal,
and one pre-live canary row (32 calls, capture tgid 4242) that
doubles as the in-fixture positive control (the route
observes). Timestamps, tgids, uids, and cgroup ids outside the
pinned figures are representative transcription context, not
observed values.

`session.kernel_identity` carries the observed kernel/profile
plus a provenance suffix. Replay tests assert it verbatim, so
live bytes can never silently replace a vector
(no-live-confusion guard):

- Issue 8 vectors: `RHEL-10.3/Linux-6.12-FIPS/kryprobe-v0.4.0
  (transcribed Issue 8 vector; not a live capture)`
- WS #28 vectors: `WS28 source-comparison, two pinned
  revisions (static vector; no live capture)`

## Vectors

### V1 `p2g-crng-ratio.json` — CRNG bytes-per-HMAC ratio

- Oracle: 40 MiB (41,943,040 bytes) of `/dev/urandom` output.
- Expected rows: exactly 985,177 `hmac(sha512)` final rows.
- Derived check: 41,943,040 / 985,177 = 42.574… ≈ **~42.6
  bytes per HMAC** (Issue 8).
- Positive control: 6 finals per 256 B request (Issue 8) —
  256/6 agrees with the measured ratio within 1%.
- Interpretation (Issue 8): `hmac(sha512)` rows mean "the
  kernel produced randomness", never application HMAC.
- Judgment: family transcribed as shash/final (the DRBG
  shash-API mechanism); reader proc context.

### V2 `p2g-dmcrypt-default.json` — dm-crypt default attribution

- Oracle: 100 MB LUKS read (block IO).
- Expected rows: ~131k skcipher decrypt rows in kworker
  context (transcribed 65,500 outer `xts(aes)` + 65,500 inner
  `__xts(aes)` — the even split is ILLUSTRATIVE
  (the split numerators are not in Issue 8; the split follows
  V4's exact outer==inner pairing); the pinned figure is the
  ~131k kthread total); dd shows ~13 calls, its own RNG only
  (transcribed as CRNG HMAC finals in dd's context).
- Positive control: the dd RNG rows prove the window observed
  the reader too; zero dd cipher rows by absence.
- Interpretation (Issue 8): the submitting task never executes
  the crypto.

### V3 `p2g-dmcrypt-no-read-workqueue.json` — the ksoftirqd flip

- Oracle: the same ~100 MB LUKS read with
  `--perf-no_read_workqueue` — reusing the ~100 MB size is an
  explicit workload assumption (Issue 8 pins the 19,460/21,540
  row counts, not the flip leg's byte size).
- Expected rows (exact): 19,460 of 21,540 decrypt rows in
  `ksoftirqd` (softirq) context — transcribed 9,730 + 9,730
  per the V4 pairing
  (ILLUSTRATIVE: the split numerators are not in Issue 8);
  the 2,080 remainder in ambient
  kworker/softirq as one unknown-kind lump row (its split is
  unobserved); fully accounted (19,460 + 2,080 = 21,540).
- Expected absence: no proc rows at all (dd still zero).
- Positive control: the exact total reconciliation.

### V4 `p2g-luks-xts-pbkdf2.json` — LUKS2/XTS/PBKDF2 exactness

- Oracle (row-encoded): block IO counters — illustrative
  1,024-block write + 1,024-block read.
- Expected rows: outer `xts(aes)` + inner `__xts(aes)` per op;
  encrypt and decrypt counts exactly equal to block IO
  (1,024 each); all kthread; zero proc-context cipher rows.
- Oracle (documented, not row-encodable): FIPS forces
  `pbkdf2-sha256` at format (luksDump KDF field); format reads
  ~19.4 MB of randomness (byte counter); zero AF_ALG
  involvement anywhere in the LUKS path (socket audit).
- Positive control: the enc==dec==outer==inner==oracle
  quadruple equality.

### V5a `p2g-verity-format.json` — verity format silence + md5 refusal

- Oracle: `veritysetup format` exits — sha256 clean, md5
  refused already at format.
- Expected rows: none — a canary-only session (format is
  userspace-silent); zero md5 rows by absence.
- Refusal shape: the md5 refusal happens at format time with
  zero md5 op rows (the Phase 1 MD5 rule); the refusal itself
  is oracle-side (format exit).
- Positive control: V5b (sha256 verity works) — asserted by
  loading that fixture in the same test.

### V5b `p2g-verity-reads.json` — verity read verification

- Oracle: block reads over a representative 8,192-block device
  (ILLUSTRATIVE scale — the pinned shape is ~full-device
  coverage, Issue 8's tilde) plus a corruption leg (first error
  at block 412) surfacing EIO to the reader. The prefix
  describes block coverage in the example only.
- Expected rows: 8,192 ok hash rows in kworker context on
  first read + a 412-call err row that is
  a SYNTHETIC REPLAY CONTROL (shape-only: exercised so the
  replay path and the sha256-shape helper have something to
  check, not an observed count — Issue 8 reports only
  re-verify-to-first-error, so the first-error block
  POSITION (412) is ILLUSTRATIVE, neither an API-error
  count nor a bound, and a successful hash with a digest
  mismatch also yields EIO).
  EIO stays the external oracle outcome (reader-visible); it
  is not row-encoded (v1 carries no errno); zero proc rows.
- Judgments: sha256/ahash/digest transcribed (the issue names
  no hash; dm-verity default).

### V5c `p2g-integrity.json` — dm-integrity tag verification

- Oracle: sector + journal counters (representative 1,000
  sectors + 8 journal — ILLUSTRATIVE scale).
- Expected rows (exact formula): row count = sectors x2 +
  journal → 2,008 `hmac(sha256)` rows in kworker context.
- Judgment: ahash/digest transcribed (async verify path).

### V6 `p2g-serpent-allocs.json` — allocs-without-ops fail-closed

- Oracle: Serpent-LUKS `luksFormat` fails with dm ENOENT.
- Expected rows (exact): 2 alloc rows / 0 op rows — allocs
  without ops is the fail-closed signature (cf. Issue 5).
- Refusal shape: the dm ENOENT is oracle-side (format exit);
  the row shape pins that the failed format leaves no silent
  zero (allocs visible, ops absent).
- Positive control: V4 (aes-xts carries ops) — asserted by
  loading that fixture in the same test.
- Judgment: `serpent` name representative (the issue pins no
  cipher-mode string); alloc family ANY per the ident
  convention.

### V7 `p2g-scp-chacha-refused.json` + `p2g-scp-aes-works.json` — scp pair

- Oracle: `scp -c chacha20-poly1305` refused server-side under
  FIPS (transfer fails) while `scp -c aes256-ctr` works
  (transfer completes, exit 0).
- Expected rows (chacha leg): client RNG-only rows (count 7
  ILLUSTRATIVE — the issue pins the kind, not a count) with
  zero cipher rows by absence (exact). The measured row is
  bound to the representative client identity (tgid 5300 / uid
  1000), distinct from the observer/canary identity (4242/0).
  The aes leg shows the same userspace-crypto shape; the
  refusal/works contrast is oracle-side.
- Refusal shape: negotiation refused before any cipher
  activity — no cipher rows, RNG-only client.
- Positive control: the aes leg (same test, distinct session).

### V8 `p2g-self-traffic.json` — observer self-traffic

- Oracle: a quiet window with no workload.
- Expected rows: ~114 kryprobe-tgid proc calls, transcribed as
  one lumped row (the issue pins only the total); no workload
  rows. Whether the ~114 includes canary traffic is unpinned
  (the fixture carries the standard 32-call pre-live canary
  alongside).
- Positive control: the empty workload population attributes
  the window to the observer.

### V9 `p2g-ws28-xts-driver-old.json` / `-new.json` — WS #28 cross-check

- Oracle: the checked 39,360-case finite arithmetic model (not
  re-embedded — the model is private) over an ideal isolated
  workload (representative 1,024 accounting sectors —
  ILLUSTRATIVE scale). N derives per WS #28 as the sector
  delta × 512 bytes per sector / encryption-unit bytes:
  with 4 KiB units the current pair covers
  128 units per 1,024 sectors.
- Expected rows: the positive driver rows — the exact
  selected string `xts-aes-aesni` on the public row of both
  arms; the older SIMD/cryptd wrapper arm's inner row carries
  the internal driver `__xts-aes-aesni`. The older arm counts
  2 rows/op (outer `xts(aes)` + inner `__xts(aes)`, 256 total
  over N=128), the newer direct arm 1 row/op (outer only, 128
  total). Outer vs inner is
  distinguished structurally by the algorithm lane (`xts(aes)`
  outer/public, `__xts(aes)` inner/internal, outer first).
  The internal driver is pinned,
  not invented: the fixture models Q=0, which selects the
  immediate (non-deferred) path, and the research source
  (`research/dmcrypt-call-multiplicity-dec13`, README line 15)
  names the internal call `__xts-aes-aesni` on that path
  (cryptd only when deferred): "`simd_skcipher_encrypt/decrypt`
  calls the same API on the internal `__xts-aes-aesni` or
  cryptd."
- Asserted model relations: old arm I=N, 2P+Q=2N; direct arm
  I=0, P=N, Q=0. The current pair is the Q=0 example (exact
  2.0× ratio: 256 old vs 128 direct); no queued row is
  transcribed.
- Mechanism note (WS #28, documented only — no count pinned,
  no row transcribed): queued returns lose workload identity
  and length.
- UNCHECKED: the owned-guest + sector-counter comparison from
  the WS #28 owner comment (one owned guest, one checksummed
  direct-I/O workload, recording kernel/profile, workqueue
  config, positive control, and observed rows, testing I=N,
  2P+Q=2N vs I=0, P=N, Q=0). The WS #28→kryprobe#8 link-back
  itself is coordinator-side at merge; this item is the
  in-vector record.
- Guardrails (WS #28, binding): this vector is a positive
  driver-row and independent sector-counter cross-check —
  NOT evidence of faster encryption, kernel issues, tenant
  attribution, or a deployment setting to change.
- No-live-capture enforcement: (1) the static provenance
  marker in `kernel_identity` is asserted verbatim at replay —
  any live bytes in its place fail the vector; (2) the vector
  touches only checked-in bytes through the unprivileged
  `report`-replay + decode path (the test file performs no
  capture, attach, BPF, or plumbing calls —
  grep-verifiable); (3) the identity names no live kernel
  (WS #28 was a source comparison over two pinned revisions,
  never a capture).

## Replay-vs-leg disposition

All nine claims are fixture-replay + docs. No privileged leg
was added, for these per-claim reasons:

- V1 CRNG ratio: kernel/profile-specific exact count
  (985,177 finals on 6.12 FIPS); a 7.3 non-FIPS lane leg
  would pin a different number and contradict the vector.
- V2/V3 dm-crypt: need loop/device-mapper provisioning
  (shared-machine mutation the lane forbids) on the observed
  6.12 FIPS kernel; the lane offers neither.
- V4 XTS: same device needs as V2/V3, plus the outer/inner
  pairing is 6.12-cryptd-shape-specific (7.3 fires outer
  only per Amendment A-Y2).
- V5 verity/integrity: need dm-verity/dm-integrity devices on
  6.12 FIPS; the md5 refusal needs FIPS mode.
- V6 serpent / V7 chacha: FIPS-mode refusals; the lane runs
  non-FIPS.
- V8 self-traffic: ambient-dependent (~114 in a quiet window),
  not exactly reproducible as a leg.
- V9 WS #28: no live capture by owner constraint.

Re-observation on the RHEL 10.3 / 6.12 FIPS host remains the
path for live legs; these vectors are the comparison baseline.
