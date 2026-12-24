// SPDX-License-Identifier: GPL-3.0-or-later
//! P2G lane: RHEL/FIPS ground-truth vectors (Issue 8 + WS #28).
//!
//! One replayable vector per Issue 8 claim, transcribed from the
//! owner-observed RHEL 10.3 / Linux 6.12 FIPS campaign
//! (kryprobe v0.4.0) into `tests/fixtures/p2g/*.json`
//! (`kryprobe.api-return-session/v1` documents). Each vector
//! carries the workload oracle, the expected rows, a positive
//! control, the refusal shape where applicable, and the observed
//! kernel/profile stamp; the catalog (oracles, transcription
//! judgments, per-vector disposition) lives in
//! `tests/fixtures/p2g/README.md`.
//!
//! Disposition: every claim replays from fixtures — there are no
//! privileged legs in this file. Live legs are lane-infeasible
//! for these claims: the lane runs Fedora 7.3 non-FIPS while
//! every figure was observed on RHEL 10.3 / 6.12 FIPS (XTS
//! outer/inner multiplicities, FIPS refusal shapes, and the
//! CRNG ratio are kernel/profile-specific — a 7.3 leg would pin
//! a different number, contradicting the vector); dm-crypt legs
//! need loop/device-mapper provisioning (shared-machine
//! mutation the lane forbids); the serpent/chacha/md5 refusals
//! need FIPS mode, which the lane lacks. See the README for the
//! per-vector reason.
//!
//! WS #28 rides as a static cross-check vector (driver row +
//! sector-counter arithmetic): no live capture, kernel work,
//! provider run, or product edit anywhere near it — the `ws28`
//! test asserts the static provenance marker verbatim, and this
//! file's only product contact is the unprivileged
//! `report`-replay + decode path (no capture, attach, BPF, or
//! plumbing calls).

use kryprobe_abi::kcrypto_agg::{
    KCTX_KTHREAD, KCTX_PROC, KCTX_SOFTIRQ, KCTX_UNKNOWN, KFAM_AEAD, KFAM_AHASH, KFAM_ANY,
    KFAM_SHASH, KFAM_SK, KOP_ALLOC, KOP_DEC, KOP_DIGEST, KOP_ENC, KOP_FINAL, KRES_ERR, KRES_OK,
};
use kryprobe_core::workload::ExecutionKind;
use kryprobe_report::{ApiReturnSession, RowPhase};
use std::path::PathBuf;

const ISSUE8_IDENT: &str = "RHEL-10.3/Linux-6.12-FIPS/kryprobe-v0.4.0 \
     (transcribed Issue 8 vector; not a live capture)";
const WS28_IDENT: &str = "WS28 source-comparison, two pinned revisions \
     (static vector; no live capture)";
const CAPTURE_TGID: u32 = 4242;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/p2g")
        .join(name)
}

/// Replay one vector fixture through the public `report` entry
/// point and decode it: exit 0, a table, schema
/// decode, byte-stable re-encode, and real `kh` identity hashes
/// recomputed against the in-tree function for every row.
fn replay(name: &str) -> ApiReturnSession {
    let path = fixture_path(name);
    let bytes = std::fs::read(&path).expect("fixture reads");
    let argv = vec![
        "kryprobe".to_string(),
        "report".to_string(),
        path.display().to_string(),
    ];
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = kryprobe_cli::run(&argv, &mut stdout, &mut stderr);
    assert_eq!(
        code,
        0,
        "{name}: replay exit {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(stderr.is_empty(), "{name}: replay stderr");
    let table = String::from_utf8(stdout).expect("text");
    assert!(table.contains("  PID "), "{name}: {table}");
    let session = ApiReturnSession::from_bytes(&bytes).expect("fixture decodes");
    let mut re_encoded = session.to_json_bytes().expect("re-encodes");
    re_encoded.push(b'\n');
    assert_eq!(re_encoded, bytes, "{name}: byte-stable re-encode");
    for row in &session.rows {
        let alg = kryprobe_abi::kcrypto_agg::setkey_ident_words(&row.algorithm);
        let drv =
            kryprobe_abi::kcrypto_agg::setkey_ident_words(row.driver.as_deref().unwrap_or(""));
        assert_eq!(
            row.kh,
            kryprobe_abi::kcrypto_agg::kh_of(
                row.family,
                row.op,
                row.result,
                row.context,
                &alg,
                &drv
            ),
            "{name}: real kh for {}",
            row.algorithm
        );
    }
    session
}

/// The standard positive control: the counted 32/32 ahash
/// digest sha256 canary as pre-live rows under a live
/// declaration.
fn check_canary(name: &str, session: &ApiReturnSession) {
    assert_eq!(session.readiness.canary_seen, 32, "{name}: canary seen");
    assert!(
        session.readiness.live_since_ns.is_some(),
        "{name}: live declared"
    );
    let pre: Vec<_> = session
        .rows
        .iter()
        .filter(|row| row.phase == RowPhase::PreLive)
        .collect();
    assert_eq!(pre.len(), 1, "{name}: one pre-live row");
    let canary = pre[0];
    assert_eq!(canary.family, KFAM_AHASH, "{name}: canary family");
    assert_eq!(canary.op, KOP_DIGEST, "{name}: canary op");
    assert_eq!(canary.algorithm, "sha256", "{name}: canary algorithm");
    assert_eq!(canary.calls, 32, "{name}: canary calls");
    assert_eq!(canary.tgid, CAPTURE_TGID, "{name}: canary tgid");
}

fn check_issue8_stamp(name: &str, session: &ApiReturnSession) {
    assert_eq!(
        session.kernel_identity, ISSUE8_IDENT,
        "{name}: observed stamp"
    );
}

fn measured(session: &ApiReturnSession) -> Vec<&kryprobe_report::ApiReturnRow> {
    session.measured_rows()
}

/// The full V5b verity-reads shape, shared by the reads test and the
/// format test's positive control: the control requires the sha256
/// verity shape specifically, not just any nonempty replay.
fn assert_verity_reads_shape(name: &str, session: &ApiReturnSession) {
    let rows = measured(session);
    assert_eq!(rows.len(), 2, "{name}: ok + synthetic err rows");
    let ok: Vec<_> = rows.iter().filter(|row| row.result == KRES_OK).collect();
    let err: Vec<_> = rows.iter().filter(|row| row.result == KRES_ERR).collect();
    assert_eq!(ok.len(), 1, "{name}: one ok row");
    assert_eq!(err.len(), 1, "{name}: one synthetic err row");
    assert_eq!(ok[0].family, KFAM_AHASH, "{name}: ok family");
    assert_eq!(ok[0].op, KOP_DIGEST, "{name}: ok op");
    assert_eq!(ok[0].algorithm, "sha256", "{name}: ok algorithm");
    assert_eq!(
        ok[0].context, KCTX_KTHREAD,
        "{name}: reads verify in kworker context"
    );
    assert_eq!(
        ok[0].execution_kind,
        ExecutionKind::Kthread,
        "{name}: ok kind"
    );
    assert_eq!(ok[0].calls, 8_192, "{name}: full-device hash on first read");
    assert_eq!(err[0].family, KFAM_AHASH, "{name}: err family");
    assert_eq!(err[0].op, KOP_DIGEST, "{name}: err op");
    assert_eq!(err[0].algorithm, "sha256", "{name}: err algorithm");
    assert_eq!(err[0].context, KCTX_KTHREAD, "{name}: err context");
    assert_eq!(
        err[0].execution_kind,
        ExecutionKind::Kthread,
        "{name}: err kind"
    );
    // The 412-call err row is a SYNTHETIC REPLAY CONTROL
    // (shape-only, not an observed count): the pinned shape is
    // the two-row sha256 form, not a bound on API errors.
    assert_eq!(
        err[0].calls, 412,
        "{name}: synthetic replay-control err row (412 illustrative calls)"
    );
    assert!(
        rows.iter()
            .all(|row| row.execution_kind != ExecutionKind::Proc),
        "{name}: zero proc rows"
    );
    assert!(
        rows.iter().all(|row| row.context == KCTX_KTHREAD),
        "{name}: all kworker context"
    );
}

/// The pinned userspace-crypto client shape shared by both scp legs:
/// exactly one RNG-only row (zero cipher rows by absence), bound
/// to the fixture's representative client identity (tgid 5300 /
/// uid 1000) — distinct from the observer/canary identity (tgid
/// 4242 / uid 0), so an observer-substituted row must not pass.
fn check_scp_client_shape(name: &str, session: &ApiReturnSession) {
    let rows = measured(session);
    assert_eq!(rows.len(), 1, "{name}: exactly the RNG-only client row");
    let row = rows[0];
    assert_eq!(row.family, KFAM_SHASH, "{name}: RNG-only family");
    assert_eq!(row.op, KOP_FINAL, "{name}: RNG-only op");
    assert_eq!(row.result, KRES_OK, "{name}: RNG-only result");
    assert_eq!(row.algorithm, "hmac(sha512)", "{name}: RNG-only algorithm");
    assert_eq!(row.context, KCTX_PROC, "{name}: client context");
    assert_eq!(
        row.execution_kind,
        ExecutionKind::Proc,
        "{name}: client kind"
    );
    assert_eq!(row.tgid, 5300, "{name}: representative client tgid");
    assert_eq!(row.uid, 1000, "{name}: representative client uid");
    assert_ne!(
        row.tgid, CAPTURE_TGID,
        "{name}: client distinct from the observer"
    );
    assert_eq!(
        row.calls, 7,
        "{name}: illustrative RNG count as transcribed"
    );
    assert!(
        rows.iter()
            .all(|row| row.family != KFAM_SK && row.family != KFAM_AEAD),
        "{name}: no cipher rows"
    );
}

#[test]
fn p2g_crng_ratio() {
    // Oracle: 40 MiB of /dev/urandom output (41,943,040 bytes).
    // Expected: exactly 985,177 hmac(sha512) finals = ~42.6
    // bytes per HMAC. Control: 6 finals per 256 B request.
    let session = replay("p2g-crng-ratio.json");
    check_issue8_stamp("crng", &session);
    check_canary("crng", &session);
    let rows = measured(&session);
    assert_eq!(rows.len(), 1, "one CRNG row");
    let row = rows[0];
    assert_eq!(row.family, KFAM_SHASH);
    assert_eq!(row.op, KOP_FINAL);
    assert_eq!(row.result, KRES_OK);
    assert_eq!(row.algorithm, "hmac(sha512)");
    assert_eq!(row.calls, 985_177);
    let ratio = 41_943_040.0 / row.calls as f64;
    assert_eq!((ratio * 10.0).round(), 426.0, "42.6 bytes per HMAC");
    let control = 256.0 / 6.0;
    assert!(
        ((control - ratio).abs() / ratio) < 0.01,
        "6 finals per 256 B agrees with the measured ratio"
    );
}

#[test]
fn p2g_dmcrypt_default() {
    // Oracle: 100 MB LUKS read (block IO). Expected: ~131k
    // skcipher rows in kworker context; dd ~13 calls, its own
    // RNG only (zero dd cipher rows). Control: the dd RNG rows
    // prove the window observed the reader too.
    let session = replay("p2g-dmcrypt-default.json");
    check_issue8_stamp("dmcrypt-default", &session);
    check_canary("dmcrypt-default", &session);
    let rows = measured(&session);
    let kthread_cipher: u64 = rows
        .iter()
        .filter(|row| row.family == KFAM_SK && row.execution_kind == ExecutionKind::Kthread)
        .map(|row| row.calls)
        .sum();
    assert_eq!(kthread_cipher, 131_000, "~131k kworker skcipher rows");
    for row in rows.iter().filter(|row| row.family == KFAM_SK) {
        assert_eq!(row.op, KOP_DEC, "reads decrypt");
        assert_eq!(row.context, KCTX_KTHREAD);
    }
    let dd: Vec<_> = rows.iter().filter(|row| row.tgid == 5000).collect();
    assert_eq!(dd.len(), 1, "one dd row");
    assert_eq!(dd[0].calls, 13, "dd ~13 calls");
    assert_eq!(dd[0].family, KFAM_SHASH, "dd RNG only");
    assert_eq!(dd[0].algorithm, "hmac(sha512)");
    assert!(
        rows.iter()
            .all(|row| row.execution_kind != ExecutionKind::Proc
                || (row.family != KFAM_SK && row.family != KFAM_AEAD)),
        "no proc-context cipher rows"
    );
}

#[test]
fn p2g_dmcrypt_no_read_workqueue() {
    // Oracle: the same 100 MB LUKS read with
    // --perf-no_read_workqueue. Expected (exact): 19,460 of
    // 21,540 rows in ksoftirqd context, the 2,080 remainder in
    // ambient kworker/softirq (fully accounted), dd zero.
    let session = replay("p2g-dmcrypt-no-read-workqueue.json");
    check_issue8_stamp("no-read-workqueue", &session);
    check_canary("no-read-workqueue", &session);
    let rows = measured(&session);
    let total: u64 = rows.iter().map(|row| row.calls).sum();
    assert_eq!(total, 21_540, "fully accounted total");
    let softirq: u64 = rows
        .iter()
        .filter(|row| row.execution_kind == ExecutionKind::Softirq)
        .map(|row| row.calls)
        .sum();
    assert_eq!(softirq, 19_460, "ksoftirqd share");
    let ambient_rows: Vec<_> = rows
        .iter()
        .filter(|row| row.execution_kind == ExecutionKind::Unknown)
        .collect();
    let ambient: u64 = ambient_rows.iter().map(|row| row.calls).sum();
    assert_eq!(ambient, 2_080, "ambient remainder");
    assert_eq!(ambient_rows.len(), 1, "one lumped ambient row");
    // The remainder is pinned as successful skcipher decrypts by a
    // direct full-tuple assertion, not just by its 2,080 sum: an
    // unrelated 2,080-call digest row must not fill it.
    let amb = ambient_rows[0];
    assert_eq!(amb.family, KFAM_SK, "ambient remainder is skcipher");
    assert_eq!(amb.op, KOP_DEC, "ambient remainder decrypts");
    assert_eq!(amb.result, KRES_OK, "ambient remainder successful");
    assert_eq!(
        amb.context, KCTX_UNKNOWN,
        "unobserved kthread/softirq split"
    );
    assert_eq!(
        amb.algorithm, "xts(aes)",
        "ambient remainder lump algorithm"
    );
    assert_eq!(amb.calls, 2_080, "ambient remainder calls");
    assert_eq!(softirq + ambient, total);
    let softirq_rows: Vec<_> = rows
        .iter()
        .filter(|row| row.execution_kind == ExecutionKind::Softirq)
        .collect();
    assert_eq!(softirq_rows.len(), 2, "outer+inner softirq rows");
    let mut softirq_algs: Vec<_> = softirq_rows
        .iter()
        .map(|row| row.algorithm.as_str())
        .collect();
    softirq_algs.sort_unstable();
    assert_eq!(
        softirq_algs,
        ["__xts(aes)", "xts(aes)"],
        "softirq outer+inner pair"
    );
    for row in &softirq_rows {
        assert_eq!(row.family, KFAM_SK);
        assert_eq!(row.op, KOP_DEC, "reads decrypt");
        assert_eq!(row.result, KRES_OK);
        assert_eq!(row.context, KCTX_SOFTIRQ);
        assert_eq!(row.calls, 9_730, "even split as transcribed");
    }
    assert!(
        rows.iter()
            .all(|row| row.execution_kind != ExecutionKind::Proc),
        "dd still zero: no proc rows at all"
    );
}

#[test]
fn p2g_luks_xts_pbkdf2() {
    // Oracle: block IO counters (1,024-block write + 1,024-block
    // read, illustrative scale) + the luksDump KDF field
    // (pbkdf2-sha256 under FIPS) + the format randomness byte
    // counter (~19.4 MB) + the AF_ALG socket audit (zero).
    // Expected rows: outer xts(aes) + inner __xts(aes) per op,
    // encrypt/decrypt counts exactly equal to block IO; zero
    // proc-context cipher rows (no userspace crypto in the LUKS
    // path). The KDF/randomness/AF_ALG oracle legs live in
    // README.md (not row-encodable).
    let session = replay("p2g-luks-xts-pbkdf2.json");
    check_issue8_stamp("luks-xts-pbkdf2", &session);
    check_canary("luks-xts-pbkdf2", &session);
    let rows = measured(&session);
    assert_eq!(rows.len(), 4, "outer+inner x enc+dec");
    for row in &rows {
        assert_eq!(row.family, KFAM_SK);
        assert_eq!(row.result, KRES_OK);
        assert_eq!(row.context, KCTX_KTHREAD);
        assert_eq!(row.calls, 1_024, "block-IO-exact counts");
    }
    let calls = |op: u8, alg: &str| -> u64 {
        rows.iter()
            .filter(|row| row.op == op && row.algorithm == alg)
            .map(|row| row.calls)
            .sum()
    };
    assert_eq!(calls(KOP_ENC, "xts(aes)"), 1_024);
    assert_eq!(calls(KOP_ENC, "__xts(aes)"), 1_024);
    assert_eq!(calls(KOP_DEC, "xts(aes)"), 1_024);
    assert_eq!(calls(KOP_DEC, "__xts(aes)"), 1_024);
    // The successful-skcipher-decrypt property holds by direct
    // assertion (full field tuple on the decrypt rows), not just
    // by the cell sums above.
    let dec: Vec<_> = rows.iter().filter(|row| row.op == KOP_DEC).collect();
    assert_eq!(dec.len(), 2, "outer+inner decrypt rows");
    let mut dec_algs: Vec<_> = dec.iter().map(|row| row.algorithm.as_str()).collect();
    dec_algs.sort_unstable();
    assert_eq!(
        dec_algs,
        ["__xts(aes)", "xts(aes)"],
        "decrypt outer+inner pair"
    );
    for row in &dec {
        assert_eq!(row.family, KFAM_SK, "decrypt rows are skcipher");
        assert_eq!(row.result, KRES_OK, "decrypt rows successful");
        assert_eq!(row.context, KCTX_KTHREAD, "decrypt rows in kworker context");
        assert_eq!(row.execution_kind, ExecutionKind::Kthread);
        assert_eq!(row.calls, 1_024, "decrypt counts equal block IO");
    }
    assert!(
        rows.iter()
            .all(|row| row.execution_kind != ExecutionKind::Proc),
        "zero proc-context cipher rows"
    );
    assert!(rows.iter().all(|row| row.context == KCTX_KTHREAD));
}

#[test]
fn p2g_verity_format() {
    // Oracle: veritysetup format exits (sha256 clean, md5
    // refused already at format). Expected: a userspace-silent
    // format window — zero workload rows, zero md5 rows.
    // Positive control: the verity-reads vector (sha256 works).
    let session = replay("p2g-verity-format.json");
    check_issue8_stamp("verity-format", &session);
    check_canary("verity-format", &session);
    assert!(measured(&session).is_empty(), "format is userspace-silent");
    assert!(
        session.rows.iter().all(|row| row.algorithm != "md5"),
        "zero md5 rows: refused already at format"
    );
    let reads = replay("p2g-verity-reads.json");
    assert_verity_reads_shape("verity-format-control", &reads);
}

#[test]
fn p2g_verity_reads() {
    // Oracle: block reads (representative 8,192-block device) +
    // a corruption leg (first error at block 412) surfacing EIO
    // to the reader. Expected: full-device hash on first read
    // in kworker context + a synthetic replay-control err row;
    // zero proc rows. EIO lives oracle-side (v1 carries no
    // errno).
    let session = replay("p2g-verity-reads.json");
    check_issue8_stamp("verity-reads", &session);
    check_canary("verity-reads", &session);
    assert_verity_reads_shape("verity-reads", &session);
}

#[test]
fn p2g_integrity() {
    // Oracle: sector + journal counters (representative 1,000
    // sectors + 8 journal). Expected (exact formula): row count
    // = sectors x2 + journal for hmac-sha256 per-sector tags.
    let session = replay("p2g-integrity.json");
    check_issue8_stamp("integrity", &session);
    check_canary("integrity", &session);
    let rows = measured(&session);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].algorithm, "hmac(sha256)");
    assert_eq!(rows[0].context, KCTX_KTHREAD);
    assert_eq!(rows[0].calls, 2 * 1_000 + 8, "sectors x2 + journal");
}

#[test]
fn p2g_serpent_allocs() {
    // Oracle: Serpent-LUKS luksFormat fails with dm ENOENT.
    // Expected (exact): 2 allocs / 0 ops — allocs without ops
    // is the fail-closed signature. Positive control: the
    // aes-xts vector carries ops.
    let session = replay("p2g-serpent-allocs.json");
    check_issue8_stamp("serpent", &session);
    check_canary("serpent", &session);
    let rows = measured(&session);
    let allocs: u64 = rows
        .iter()
        .filter(|row| row.family == KFAM_ANY && row.op == KOP_ALLOC)
        .map(|row| row.calls)
        .sum();
    assert_eq!(allocs, 2, "2 allocs");
    assert_eq!(rows.len(), 1, "and nothing else");
    assert!(
        rows.iter().all(|row| row.op == KOP_ALLOC),
        "0 ops: the fail-closed signature"
    );
    assert_eq!(rows[0].algorithm, "serpent");
    assert_eq!(rows[0].context, KCTX_PROC);
    let aes = replay("p2g-luks-xts-pbkdf2.json");
    assert!(
        measured(&aes).iter().any(|row| row.op != KOP_ALLOC),
        "aes-xts control carries ops"
    );
}

#[test]
fn p2g_scp_pair() {
    // Oracle: scp -c chacha20-poly1305 refused server-side under
    // FIPS (transfer fails) while scp -c aes256-ctr works
    // (transfer completes). Expected: the chacha client shows
    // RNG-only rows with zero cipher rows; the aes leg shows
    // the same userspace-crypto shape with a clean oracle.
    let refused = replay("p2g-scp-chacha-refused.json");
    check_issue8_stamp("scp-chacha", &refused);
    check_canary("scp-chacha", &refused);
    // Exact row multiset: unrelated proc digests must not accompany
    // the chacha HMAC row.
    check_scp_client_shape("scp-chacha", &refused);
    let works = replay("p2g-scp-aes-works.json");
    check_issue8_stamp("scp-aes", &works);
    check_canary("scp-aes", &works);
    // The positive userspace-crypto shape is required, not just
    // absence: a canary-only aes session must not pass.
    check_scp_client_shape("scp-aes", &works);
    assert_ne!(
        refused.session_id, works.session_id,
        "distinct legs, distinct sessions"
    );
}

#[test]
fn p2g_self_traffic() {
    // Oracle: a quiet window with no workload. Expected: ~114
    // kryprobe-tgid calls, no workload rows — the observer
    // sees itself.
    let session = replay("p2g-self-traffic.json");
    check_issue8_stamp("self-traffic", &session);
    check_canary("self-traffic", &session);
    let rows = measured(&session);
    assert_eq!(rows.len(), 1, "one lumped self row");
    assert_eq!(rows[0].tgid, CAPTURE_TGID, "kryprobe's own tgid");
    assert_eq!(rows[0].execution_kind, ExecutionKind::Proc);
    assert_eq!(rows[0].context, KCTX_PROC);
    assert_eq!(rows[0].calls, 114, "~114 calls in a quiet window");
}

#[test]
fn p2g_ws28_static() {
    // Oracle: the checked 39,360-case finite arithmetic model
    // over an ideal isolated workload (representative 1,024
    // accounting sectors). N derives per WS #28: the sector
    // delta x 512 bytes per sector / encryption-unit bytes (4
    // KiB units here), so the pair covers 128 units per 1,024
    // sectors. Expected: the positive driver rows — the exact
    // selected string xts-aes-aesni on the public row of both
    // arms, the internal driver __xts-aes-aesni on the old-arm
    // inner row (Q=0 selects the immediate path, whose internal
    // call the research source pins); the older SIMD/cryptd
    // wrapper arm counts 2 rows/op (outer+inner), the newer
    // direct arm 1 row/op (outer-only). This pair is the Q=0
    // example (exact 2.0x ratio). NOT evidence of faster
    // encryption, kernel issues, tenant attribution, or a
    // deployment setting to change (WS #28 guardrails, quoted
    // in README.md).
    //
    // No-live-capture enforcement: the static provenance marker
    // is asserted verbatim below (any live bytes in its place
    // fail the vector); the vector otherwise touches only
    // checked-in bytes through the unprivileged replay path.
    const SECTORS: u64 = 1_024;
    const BYTES_PER_SECTOR: u64 = 512;
    const UNIT_BYTES: u64 = 4_096;
    const N: u64 = SECTORS * BYTES_PER_SECTOR / UNIT_BYTES;
    assert_eq!(N, 128, "128 units per 1,024 sectors at 4 KiB units");

    let old = replay("p2g-ws28-xts-driver-old.json");
    assert_eq!(old.kernel_identity, WS28_IDENT, "static marker, verbatim");
    assert!(old.kernel_identity.contains("no live capture"));
    check_canary("ws28-old", &old);
    let old_rows = measured(&old);
    assert_eq!(old_rows.len(), 2, "outer + inner");
    // Driver pair: the public row carries the selected name
    // `xts-aes-aesni`; the old-arm inner row carries the
    // internal driver `__xts-aes-aesni`. The fixture models Q=0,
    // which selects the immediate (non-deferred) path, and the
    // pinned research source names the internal call
    // `__xts-aes-aesni` on that path (cryptd only when
    // deferred). Outer vs inner is distinguished structurally
    // by the algorithm lane (Issue 8 outer/inner convention),
    // pinned by position: a second outer row must not pass as
    // the inner.
    assert_eq!(old_rows[0].algorithm, "xts(aes)", "outer/public row");
    assert_eq!(old_rows[1].algorithm, "__xts(aes)", "inner/internal row");
    assert_eq!(
        old_rows[0].driver.as_deref(),
        Some("xts-aes-aesni"),
        "public/selected driver"
    );
    assert_eq!(
        old_rows[1].driver.as_deref(),
        Some("__xts-aes-aesni"),
        "internal driver on the Q=0 immediate path"
    );
    for row in &old_rows {
        assert_eq!(row.family, KFAM_SK);
        assert_eq!(row.op, KOP_DEC);
        assert_eq!(row.result, KRES_OK);
        assert_eq!(row.context, KCTX_KTHREAD);
        assert_eq!(row.execution_kind, ExecutionKind::Kthread);
        assert_eq!(row.calls, N, "one named return per unit");
    }
    // WS #28 old-arm prediction, asserted relations: I=N,
    // 2P+Q=2N with Q=0 (no queued rows transcribed).
    let internal: u64 = old_rows
        .iter()
        .filter(|row| row.algorithm == "__xts(aes)")
        .map(|row| row.calls)
        .sum();
    let public: u64 = old_rows
        .iter()
        .filter(|row| row.algorithm == "xts(aes)")
        .map(|row| row.calls)
        .sum();
    let queued: u64 = 0;
    assert_eq!(internal, N, "old arm: I=N");
    assert_eq!(2 * public + queued, 2 * N, "old arm: 2P+Q=2N");
    let old_total: u64 = old_rows.iter().map(|row| row.calls).sum();
    assert_eq!(old_total, 2 * N, "wrapped arm: 2 rows/op");

    let new = replay("p2g-ws28-xts-driver-new.json");
    assert_eq!(new.kernel_identity, WS28_IDENT, "static marker, verbatim");
    check_canary("ws28-new", &new);
    let new_rows = measured(&new);
    assert_eq!(new_rows.len(), 1, "outer only");
    // The direct arm requires the decrypt property explicitly:
    // full successful-skcipher-decrypt tuple on the direct row.
    assert_eq!(new_rows[0].driver.as_deref(), Some("xts-aes-aesni"));
    assert_eq!(new_rows[0].family, KFAM_SK, "direct arm is skcipher");
    assert_eq!(new_rows[0].op, KOP_DEC, "direct arm decrypts");
    assert_eq!(new_rows[0].result, KRES_OK, "direct arm successful");
    assert_eq!(new_rows[0].context, KCTX_KTHREAD, "direct arm context");
    assert_eq!(
        new_rows[0].execution_kind,
        ExecutionKind::Kthread,
        "direct arm kind"
    );
    assert_eq!(new_rows[0].algorithm, "xts(aes)");
    assert_eq!(new_rows[0].calls, N, "direct arm: 1 row/op");
    // WS #28 direct prediction: I=0, P=N, Q=0.
    assert!(
        new_rows.iter().all(|row| row.algorithm != "__xts(aes)"),
        "direct arm: I=0"
    );
    assert_eq!(new_rows[0].calls, N, "direct arm: P=N");
    assert_eq!(old_total, 2 * new_rows[0].calls, "Q=0 example: exact 2.0x");
    assert_ne!(old.session_id, new.session_id, "distinct arms");
}

#[test]
fn p2g_vector_docs_markings() {
    // The vector docs carry the tier-2 remedy markings: the
    // structural outer/inner distinction, the WS #28 N
    // derivation + Q=0 example + UNCHECKED comparison item, the
    // verity 412 SYNTHETIC REPLAY CONTROL with EIO oracle-side,
    // and the illustrative workqueue splits + workload
    // assumption. Each marking below is absent pre-fix, so this
    // test FAILS on the pre-fix docs.
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/p2g");
    let readme = std::fs::read_to_string(dir.join("README.md")).expect("vector README reads");
    let generator =
        std::fs::read_to_string(dir.join("gen_p2g_vectors.py")).expect("generator reads");
    assert!(
        readme.contains("distinguished structurally by the algorithm lane"),
        "Fix 1a: structural outer/inner distinction stated"
    );
    assert!(
        readme.contains("128 units per 1,024 sectors"),
        "Fix 2: N derivation stated"
    );
    assert!(readme.contains("2P+Q=2N"), "Fix 2: model relations stated");
    assert!(readme.contains("Q=0 example"), "Fix 2: Q=0 example marked");
    assert!(
        readme.contains("UNCHECKED") && readme.contains("owned-guest + sector-counter"),
        "Fix 2: UNCHECKED comparison item recorded"
    );
    assert!(
        readme.contains("SYNTHETIC REPLAY CONTROL")
            && readme.contains("POSITION (412) is ILLUSTRATIVE"),
        "Fix 3': 412 row marked synthetic replay control"
    );
    assert!(
        !readme.contains("Issue 8 reports the first-error"),
        "tier-2 re-review-2 finding 1: no 412 attribution to Issue 8"
    );
    assert!(
        readme.contains("EIO stays the external oracle outcome"),
        "Fix 3: EIO kept oracle-side"
    );
    assert!(
        readme.contains("split numerators are not in Issue 8"),
        "Fix 5: workqueue splits labeled illustrative"
    );
    assert!(
        readme.contains("workload assumption"),
        "Fix 5: V3 workload assumption recorded"
    );
    assert!(
        generator.contains("split numerators are not in Issue 8"),
        "Fix 5: generator splits labeled illustrative"
    );
}
