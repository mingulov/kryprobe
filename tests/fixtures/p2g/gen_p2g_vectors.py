#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate the P2G Issue 8 / WS #28 ground-truth vector fixtures.

Every figure below is transcribed from product Issue 8
(RHEL10/FIPS ground truths, observed on RHEL 10.3 / Linux 6.12
FIPS with kryprobe v0.4.0) or workspace issue WS #28 (dm-crypt
AES-NI wrapper cross-check). Approximations keep their tilde in
the comments and in README.md; representative scales for
relational properties (XTS outer==inner, integrity 2S+J, WS #28
wrapper arms) are marked ILLUSTRATIVE and must not be
re-observed as absolute counts.

Each fixture is one canonical `kryprobe.api-return-session/v1`
document (sorted keys, compact separators, trailing newline):
a 32/32 pre-live canary plus the transcribed measured rows.
Row `kh` values are real `kh_of` identity hashes (FNV-1a-64 over
fam/op/res/ctx + NUL-padded alg/drv lanes, matching
`crates/kryprobe-abi/src/kcrypto_agg.rs`); the replay tests
recompute them against the in-tree function.

Regenerate: `python3 tests/fixtures/p2g/gen_p2g_vectors.py`
from the repo root. Outputs are checked in; the replay tests
pin their exact bytes.

No live capture, no BPF, no privilege: pure transcription.
"""

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent

# Families / ops / results / contexts (kryprobe-abi kcrypto_agg).
SK, AEAD, AHASH, SHASH, AKCIPHER, RNG, ANY = 1, 2, 3, 4, 5, 6, 0
ALLOC, ENC, DEC, DIGEST, FINAL = 1, 3, 4, 5, 8
OK, ERR = 0, 1
CTX_PROC, CTX_KTHREAD, CTX_SOFTIRQ, CTX_UNKNOWN = 0, 1, 2, 3

FNV_BASIS = 14695981039346656037
FNV_PRIME = 1099511628211
MASK = (1 << 64) - 1

# Observed kernel/profile stamp (r4: every vector carries it).
# The "(transcribed ...; not a live capture)" suffix is the
# no-live-confusion guard: replay tests assert it verbatim, so
# live bytes can never silently replace a vector.
ISSUE8_IDENT = (
    "RHEL-10.3/Linux-6.12-FIPS/kryprobe-v0.4.0"
    " (transcribed Issue 8 vector; not a live capture)"
)
# WS #28 was a source comparison, never a capture: no kernel to
# stamp, only the static-vector marker (asserted verbatim).
WS28_IDENT = (
    "WS28 source-comparison, two pinned revisions"
    " (static vector; no live capture)"
)

LIVE_SINCE = 2_000_000_000
INTERVAL_END = 9_000_000_000
CANARY_TS = 1_500_000_000
CAPTURE_TGID = 4242  # representative kryprobe tgid
CGROUP = "1234"  # representative cgroup id


def canon_lane(name: str) -> bytes:
    raw = name.encode()[:128]
    cut = raw.split(b"\x00")[0]
    return cut + b"\x00" * (128 - len(cut))


def kh_of(fam: int, op: int, res: int, ctx: int, alg: str, drv: str) -> int:
    h = FNV_BASIS
    for byte in bytes((fam, op, res, ctx)) + canon_lane(alg) + canon_lane(drv):
        h = ((h ^ byte) * FNV_PRIME) & MASK
    return h


def row(phase, ts, fam, op, res, ctx, alg, kind, calls, tgid, uid,
        drv=None, start=None):
    r = {
        "phase": phase,
        "ts_ns": str(ts),
        "kh": str(kh_of(fam, op, res, ctx, alg, drv or "")),
        "family": fam,
        "op": op,
        "result": res,
        "context": ctx,
        "algorithm": alg,
        "cgroup_id": CGROUP,
        "tgid": tgid,
        "uid": uid,
        "start_ns": str(CANARY_TS - 100_000_000 if start is None else start),
        "execution_kind": kind,
        "calls": str(calls),
    }
    if drv is not None:
        r["driver"] = drv
    return r


def canary():
    # The counted readiness canary, transcribed as the standard
    # pre-live positive control in every vector: 32 ahash
    # digest sha256 rows under the capture tgid.
    return row("pre_live", CANARY_TS, AHASH, DIGEST, OK, CTX_PROC,
               "sha256", "proc", 32, CAPTURE_TGID, 0)


def session(session_id, kernel_identity, rows):
    assert len(session_id) == 32
    assert all(c in "0123456789abcdef" for c in session_id)
    assert 1 <= len(kernel_identity) <= 128
    doc = {
        "schema": "kryprobe.api-return-session/v1",
        "session": {
            "session_id": session_id,
            "kernel_identity": kernel_identity,
        },
        "interval": {
            "start_ns": str(LIVE_SINCE),
            "end_ns": str(INTERVAL_END),
            "consistency": "quiescent",
            "clock": "monotonic_boot",
        },
        "readiness": {
            "canary_seen": "32",
            "canary_expected": 32,
            "counted_family": "ahash",
            "counted_op": "digest",
            "counted_algorithm": "sha256",
            "attach_coverage": "complete",
            "live_since_ns": str(LIVE_SINCE),
            "failure_reason": None,
            "foreign_error_rows": "0",
            "driven_agg_calls": "32",
            "driven_who_calls": "32",
            "ktot_gap": "0",
            "capture_tgid": CAPTURE_TGID,
        },
        "rows": rows,
        "terminal": {
            "state": "complete",
            "stop_reason": None,
            "ended_ns": str(INTERVAL_END),
        },
    }
    # Canonical bytes: sorted keys, compact separators (matches
    # serde_json without preserve_order), trailing newline.
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def write(name, session_id, kernel_identity, rows):
    data = session(session_id, kernel_identity, [canary(), *rows])
    (OUT / name).write_bytes(data)
    print(f"{name}: {len(data)} bytes, {len(rows) + 1} rows")


TS = LIVE_SINCE + 500_000_000  # representative measured stamp


def main() -> int:
    # V1 CRNG bytes-per-HMAC ratio (Issue 8: 40 MiB of
    # /dev/urandom costs exactly 985,177 HMAC finals =
    # ~42.6 bytes per HMAC; 6 finals per 256 B request).
    # Family transcribed as shash/final (the DRBG shash-API
    # mechanism); reader context (proc).
    write("p2g-crng-ratio.json", "97520100000000000000000000000001",
          ISSUE8_IDENT, [
              row("measured", TS, SHASH, FINAL, OK, CTX_PROC,
                  "hmac(sha512)", "proc", 985_177, 5200, 1000),
          ])

    # V2 dm-crypt default attribution (Issue 8: a 100 MB LUKS
    # read attributes ~131k skcipher rows to kworker/u8:*; dd
    # shows ~13 calls, its own RNG only). The even 65,500/65,500
    # outer/inner split is ILLUSTRATIVE
    # (the split numerators are not in Issue 8; the split follows
    # V4's exact outer==inner pairing); the pinned figures are
    # the ~131k kthread total and the ~13 RNG-only dd calls
    # (cipher rows for dd: zero, by absence).
    write("p2g-dmcrypt-default.json", "97520200000000000000000000000002",
          ISSUE8_IDENT, [
              row("measured", TS, SK, DEC, OK, CTX_KTHREAD,
                  "xts(aes)", "kthread", 65_500, 101, 0),
              row("measured", TS + 1, SK, DEC, OK, CTX_KTHREAD,
                  "__xts(aes)", "kthread", 65_500, 102, 0),
              row("measured", TS + 2, SHASH, FINAL, OK, CTX_PROC,
                  "hmac(sha512)", "proc", 13, 5000, 1000),
          ])

    # V3 no_read_workqueue flip (Issue 8, exact: decrypt volume
    # moves to ksoftirqd/*, 19,460 of 21,540 rows; remainder
    # 2,080 in ambient kworker/softirq, fully accounted; dd
    # zero). Layer split as V2
    # (ILLUSTRATIVE — the split numerators are not in Issue 8;
    # only the 19,460/21,540 totals are exact).
    # Workload assumption: the flip leg reuses the same ~100 MB
    # LUKS read (Issue 8 pins the row counts, not the flip leg's
    # byte size). The remainder lump uses the unknown kind (its
    # kthread/softirq split is unobserved).
    write("p2g-dmcrypt-no-read-workqueue.json",
          "97520300000000000000000000000003", ISSUE8_IDENT, [
              row("measured", TS, SK, DEC, OK, CTX_SOFTIRQ,
                  "xts(aes)", "softirq", 9_730, 12, 0),
              row("measured", TS + 1, SK, DEC, OK, CTX_SOFTIRQ,
                  "__xts(aes)", "softirq", 9_730, 13, 0),
              row("measured", TS + 2, SK, DEC, OK, CTX_UNKNOWN,
                  "xts(aes)", "unknown", 2_080, 103, 0),
          ])

    # V4 LUKS2/XTS/PBKDF2 (Issue 8: XTS encrypt/decrypt row
    # counts match block IO exactly — outer xts(aes) + inner
    # __xts(aes) rows per op; FIPS forces pbkdf2-sha256 at
    # format; format reads ~19.4 MB of randomness; zero AF_ALG
    # involvement anywhere in the LUKS path). The 1,024-block
    # oracle scale is ILLUSTRATIVE (the pinned property is the
    # outer==inner==oracle equality); KDF, randomness bytes and
    # the AF_ALG audit live oracle-side in README.md. Zero
    # proc-context cipher rows by absence.
    write("p2g-luks-xts-pbkdf2.json", "97520400000000000000000000000004",
          ISSUE8_IDENT, [
              row("measured", TS, SK, ENC, OK, CTX_KTHREAD,
                  "xts(aes)", "kthread", 1_024, 101, 0),
              row("measured", TS + 1, SK, ENC, OK, CTX_KTHREAD,
                  "__xts(aes)", "kthread", 1_024, 102, 0),
              row("measured", TS + 2, SK, DEC, OK, CTX_KTHREAD,
                  "xts(aes)", "kthread", 1_024, 101, 0),
              row("measured", TS + 3, SK, DEC, OK, CTX_KTHREAD,
                  "__xts(aes)", "kthread", 1_024, 102, 0),
          ])

    # V5a verity format window (Issue 8: verity format is
    # userspace-silent; md5 verity refused already at format).
    # Canary-only session: zero workload rows, zero md5 rows by
    # absence. Oracle outcomes (sha256 format clean, md5 format
    # refused) in README.md.
    write("p2g-verity-format.json", "97520500000000000000000000000005",
          ISSUE8_IDENT, [])

    # V5b verity reads (Issue 8: reads verify in kworker context
    # — ~full-device hash on first read + re-verify to first
    # error on corruption, EIO surfaced). Scale ILLUSTRATIVE
    # (representative 8,192-block device, first error at block
    # 412): the pinned shapes are kthread context, full-device
    # coverage, zero proc rows; the prefix describes block
    # coverage in the example only. The 412-call err row is a
    # SYNTHETIC REPLAY CONTROL (shape-only: exercised so the
    # replay path and the sha256-shape helper have something to
    # check, not an observed count — Issue 8 reports only
    # re-verify-to-first-error, so the first-error block
    # POSITION (412) is ILLUSTRATIVE, neither an API-error
    # count nor a bound, and a successful hash with a digest
    # mismatch also yields EIO). EIO stays the external oracle
    # outcome (reader-visible), not row-encoded (v1 carries no
    # errno). sha256/ahash/digest are transcription judgments
    # (the issue names no hash).
    write("p2g-verity-reads.json", "97520500000000000000000000000006",
          ISSUE8_IDENT, [
              row("measured", TS, AHASH, DIGEST, OK, CTX_KTHREAD,
                  "sha256", "kthread", 8_192, 101, 0),
              row("measured", TS + 1, AHASH, DIGEST, ERR, CTX_KTHREAD,
                  "sha256", "kthread", 412, 102, 0),
          ])

    # V5c dm-integrity (Issue 8, exact formula: hmac-sha256 tags
    # verify per-sector, row count = sectors x2 + journal).
    # Scale ILLUSTRATIVE (1,000 sectors + 8 journal = 2,008
    # rows); the pinned property is the formula. ahash/digest
    # transcribed (async verify path).
    write("p2g-integrity.json", "97520500000000000000000000000007",
          ISSUE8_IDENT, [
              row("measured", TS, AHASH, DIGEST, OK, CTX_KTHREAD,
                  "hmac(sha256)", "kthread", 2_008, 101, 0),
          ])

    # V6 serpent allocs-without-ops (Issue 8, exact: Serpent-LUKS
    # fails at format with dm ENOENT — 2 allocs / 0 ops, the
    # fail-closed signature). Op rows absent; dm ENOENT
    # oracle-side. "serpent" name representative (the issue pins
    # no cipher-mode string); alloc family ANY per the ident
    # convention.
    write("p2g-serpent-allocs.json", "97520600000000000000000000000008",
          ISSUE8_IDENT, [
              row("measured", TS, ANY, ALLOC, OK, CTX_PROC,
                  "serpent", "proc", 2, 5100, 0),
          ])

    # V7a scp chacha refused (Issue 8: scp -c chacha20-poly1305
    # refused server-side under FIPS; the client shows RNG-only
    # rows, no cipher rows). Cipher rows absent (exact); the
    # RNG count 7 is ILLUSTRATIVE (the issue pins the RNG-only
    # kind, not a count). The client tgid/uid (5300/1000) is the
    # representative client identity, pinned by the replay test
    # (distinct from the observer 4242/0). Refusal oracle-side.
    write("p2g-scp-chacha-refused.json",
          "97520700000000000000000000000009", ISSUE8_IDENT, [
              row("measured", TS, SHASH, FINAL, OK, CTX_PROC,
                  "hmac(sha512)", "proc", 7, 5300, 1000),
          ])

    # V7b scp aes works (Issue 8: scp -c aes256-ctr works — the
    # positive control for V7a). Same RNG-only client shape
    # (userspace crypto both legs); the contrast is oracle-side
    # (transfer completes, exit 0).
    write("p2g-scp-aes-works.json", "9752070000000000000000000000000a",
          ISSUE8_IDENT, [
              row("measured", TS, SHASH, FINAL, OK, CTX_PROC,
                  "hmac(sha512)", "proc", 7, 5300, 1000),
          ])

    # V8 observer self-traffic (Issue 8: kryprobe itself appears
    # in who rows, ~114 calls in a quiet window). Transcribed
    # as one lumped proc row under the capture tgid (the issue
    # pins only the ~114 total); no workload rows by absence.
    # Whether the ~114 includes canary traffic is unpinned.
    write("p2g-self-traffic.json", "9752080000000000000000000000000b",
          ISSUE8_IDENT, [
              row("measured", TS, AHASH, DIGEST, OK, CTX_PROC,
                  "sha256", "proc", 114, CAPTURE_TGID, 0),
          ])

    # V9a/b WS #28 static cross-check (WS #28: the same selected
    # xts-aes-aesni name on two pinned revisions; the older
    # SIMD/cryptd wrapper and the newer direct implementation
    # have different API-return multiplicities for the same disk
    # activity; the checked oracle is a 39,360-case finite
    # arithmetic model). Scale ILLUSTRATIVE (ideal isolated
    # workload, 1,024 accounting sectors): N derives per WS #28
    # as the sector delta x 512 / encryption-unit bytes, so at 4
    # KiB units the pair covers 128 units per 1,024 sectors. Old
    # arm outer+inner (2 rows/op, the cryptd-wrap shape), new arm
    # outer-only (1 row/op). The public row carries the selected
    # driver name xts-aes-aesni in each arm; the old-arm inner
    # row carries the internal driver __xts-aes-aesni. The
    # fixture models Q=0, which selects the immediate
    # (non-deferred) path, and the research source
    # (research/dmcrypt-call-multiplicity-dec13, README line 15)
    # names the internal call __xts-aes-aesni on that path
    # (cryptd only when deferred) — pinned, not invented. Outer
    # vs inner is distinguished structurally by the algorithm
    # lane (Issue 8 xts(aes) / __xts(aes) convention, outer
    # first). Asserted model relations: old arm I=N, 2P+Q=2N;
    # direct arm I=0, P=N, Q=0. This pair is the Q=0 example
    # (exact 2.0x ratio); no queued row is transcribed. Queued
    # returns lose workload identity and length (mechanism note,
    # no count pinned).
    write("p2g-ws28-xts-driver-old.json",
          "9752090000000000000000000000000c", WS28_IDENT, [
              row("measured", TS, SK, DEC, OK, CTX_KTHREAD,
                  "xts(aes)", "kthread", 128, 101, 0,
                  drv="xts-aes-aesni"),
              row("measured", TS + 1, SK, DEC, OK, CTX_KTHREAD,
                  "__xts(aes)", "kthread", 128, 102, 0,
                  drv="__xts-aes-aesni"),
          ])
    write("p2g-ws28-xts-driver-new.json",
          "9752090000000000000000000000000d", WS28_IDENT, [
              row("measured", TS, SK, DEC, OK, CTX_KTHREAD,
                  "xts(aes)", "kthread", 128, 101, 0,
                  drv="xts-aes-aesni"),
          ])
    return 0


if __name__ == "__main__":
    sys.exit(main())
