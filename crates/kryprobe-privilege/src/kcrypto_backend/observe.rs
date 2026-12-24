// SPDX-License-Identifier: GPL-3.0-or-later
//! D8 decode tables (1A-M10): snapshot rows to observations.

use super::{CtxSnapshot, WhoSnapshot};

/// Payload note on `UNOBSERVED` rows (unreachable-by-construction: only the
/// void destroy path carries this class, and it emits no rows).
const UNOBSERVED_NOTE: &str = "unobserved: void return carries no result class (destroy path)";

use crate::call_origin::CallOrigin;
use crate::kallsyms::{SymTable, symbolize_with};
use kryprobe_abi::kcrypto_agg::{
    KAgg, KCTL_IDENT, KCTL_OVERFLOW, KCTX_KTHREAD, KCTX_PROC, KCTX_SOFTIRQ, KCTX_UNKNOWN, KCtl,
    KFAM_AEAD, KFAM_AHASH, KFAM_AKCIPHER, KFAM_ANY, KFAM_RNG, KFAM_SHASH, KFAM_SK, KOP_ALLOC,
    KOP_DEC, KOP_DESTROY, KOP_DIGEST, KOP_ENC, KOP_FINAL, KOP_FINUP, KOP_INIT, KOP_RESET,
    KOP_UPDATE, KRES_ERR, KRES_OK, KRES_QUEUED, KRES_UNOBSERVED, NO_USER, VAgg, kctl_unpack_lens,
    kh_of,
};
use kryprobe_abi::kcrypto_ctx::KCTL_CTX_OVERFLOW;
use kryprobe_core::enums::{BackendId, CallKind, EvidencePhase, OperationClass};
use kryprobe_core::evidence::{
    IntegrityRef, NativeObservation, NativeResult, SafeTextId,
    payload_keys::{CAPTURE_API_RETURNS, COUNT_API_INVOCATION_RETURN, COVERAGE_UNOBSERVED},
};
use kryprobe_core::ids::ObservationId;
use serde_json::json;

// ---------------------------------------------------------------------------
// D8 decode tables (exact).
// ---------------------------------------------------------------------------

/// `(fam, op) → symbol`: the 18 D8 rows; `None` is honest-unknown (ANY+exec
/// and other live-impossible combos carry no symbol — the inventory marker
/// keeps them visible, never silent).
pub(crate) fn symbol_for(fam: u8, op: u8) -> Option<&'static str> {
    match op {
        KOP_ALLOC => Some("crypto_alloc_tfm_node"),
        KOP_DESTROY => Some("crypto_destroy_tfm"),
        KOP_ENC if fam == KFAM_SK => Some("crypto_skcipher_encrypt"),
        KOP_DEC if fam == KFAM_SK => Some("crypto_skcipher_decrypt"),
        KOP_ENC if fam == KFAM_AEAD => Some("crypto_aead_encrypt"),
        KOP_DEC if fam == KFAM_AEAD => Some("crypto_aead_decrypt"),
        KOP_ENC if fam == KFAM_AKCIPHER => Some("crypto_akcipher_sync_encrypt"),
        KOP_DEC if fam == KFAM_AKCIPHER => Some("crypto_akcipher_sync_decrypt"),
        KOP_RESET if fam == KFAM_RNG => Some("crypto_rng_reset"),
        KOP_DIGEST if fam == KFAM_AHASH => Some("crypto_ahash_digest"),
        KOP_DIGEST if fam == KFAM_SHASH => Some("crypto_shash_digest"),
        KOP_FINUP if fam == KFAM_SHASH => Some("crypto_shash_finup"),
        KOP_FINUP if fam == KFAM_AHASH => Some("crypto_ahash_finup"),
        KOP_FINAL if fam == KFAM_AHASH => Some("crypto_ahash_final"),
        KOP_FINAL if fam == KFAM_SHASH => Some("crypto_shash_final"),
        KOP_UPDATE if fam == KFAM_SHASH => Some("crypto_shash_update"),
        KOP_UPDATE if fam == KFAM_AHASH => Some("crypto_ahash_update"),
        KOP_INIT if fam == KFAM_AHASH => Some("crypto_ahash_init"),
        _ => None,
    }
}

/// `op → (call_kind, phase)`: ALLOC initializes (Selected); an
/// exec op with an observed return — ok, error, or queued — is
/// Returned (the fexit sensor sees the API return, never provider
/// entry or terminal completion, so no api-returns row is
/// Completed). An exec op with an unobserved result stays Entered
/// (no return observed, no return claimed). DESTROY is the mapped
/// unreachable arm (unknown, Returned). Out-of-range ops degrade to
/// (unknown, Entered) — live-impossible (the BPF writes 1–9 and
/// 11), never crash.
fn op_call_phase(op: u8, res: u8) -> (CallKind, EvidencePhase) {
    let observed_return = res == KRES_OK || res == KRES_ERR || res == KRES_QUEUED;
    let exec_phase = if observed_return {
        EvidencePhase::Returned
    } else {
        EvidencePhase::Entered
    };
    match op {
        KOP_ALLOC => (CallKind::Initialization, EvidencePhase::Selected),
        KOP_INIT | KOP_RESET => (CallKind::Initialization, exec_phase),
        KOP_ENC | KOP_DEC | KOP_DIGEST | KOP_UPDATE => (CallKind::Operation, exec_phase),
        KOP_FINUP | KOP_FINAL => (CallKind::Finalization, exec_phase),
        KOP_DESTROY => (CallKind::Unknown, EvidencePhase::Returned),
        _ => (CallKind::Unknown, EvidencePhase::Entered),
    }
}

/// `res → status`: canonical representatives (D9 — the sensor counts result
/// classes, not codes). Out-of-range classes degrade to 0 like UNOBSERVED.
fn status_for_res(res: u8) -> i32 {
    match res {
        KRES_OK => 0,
        KRES_ERR => -libc::EIO,
        KRES_QUEUED => -libc::EINPROGRESS,
        _ => 0,
    }
}

/// `op → operation class`: the frozen-schema 13-variant mapping for the ten
/// kcrypto ops (transform lifecycle is key management; anything else is
/// unknown, never guessed).
fn class_for_op(op: u8) -> OperationClass {
    match op {
        KOP_ENC => OperationClass::Encrypt,
        KOP_DEC => OperationClass::Decrypt,
        KOP_DIGEST | KOP_FINUP | KOP_UPDATE | KOP_FINAL | KOP_INIT => OperationClass::Digest,
        KOP_ALLOC | KOP_DESTROY | KOP_RESET => OperationClass::KeyManagement,
        _ => OperationClass::Unknown,
    }
}

pub(crate) fn family_name(fam: u8) -> &'static str {
    match fam {
        KFAM_ANY => "any",
        KFAM_SK => "skcipher",
        KFAM_AEAD => "aead",
        KFAM_AHASH => "ahash",
        KFAM_SHASH => "shash",
        KFAM_AKCIPHER => "akcipher",
        KFAM_RNG => "rng",
        _ => "unknown",
    }
}

pub(crate) fn op_name(op: u8) -> &'static str {
    match op {
        KOP_ALLOC => "alloc",
        KOP_DESTROY => "destroy",
        KOP_ENC => "encrypt",
        KOP_DEC => "decrypt",
        KOP_DIGEST => "digest",
        KOP_FINUP => "finup",
        KOP_UPDATE => "update",
        KOP_FINAL => "final",
        KOP_INIT => "init",
        KOP_RESET => "reset",
        _ => "unknown",
    }
}

pub(crate) fn result_name(res: u8) -> &'static str {
    match res {
        KRES_OK => "ok",
        KRES_ERR => "error",
        KRES_QUEUED => "queued",
        KRES_UNOBSERVED => "unobserved",
        _ => "unknown",
    }
}

/// `ctx → payload.context` (D8 verbatim spellings).
pub(crate) fn context_name(ctx: u8) -> &'static str {
    match ctx {
        KCTX_PROC => "process",
        KCTX_KTHREAD => "kthread",
        KCTX_SOFTIRQ => "softirq",
        KCTX_UNKNOWN => "unknown",
        _ => "unknown",
    }
}

/// `KCtl.val0` head unpack: the exact inverse of `kctl_pack_head`
/// (`fam | op<<8 | res<<16 | ctx<<24`).
pub(crate) fn unpack_head(val0: u64) -> (u8, u8, u8, u8) {
    (
        (val0 & 0xff) as u8,
        ((val0 >> 8) & 0xff) as u8,
        ((val0 >> 16) & 0xff) as u8,
        ((val0 >> 24) & 0xff) as u8,
    )
}

/// NUL-truncated kernel name from raw words (lossy: kernel names are ASCII;
/// empty on the alloc-path zero driver — never fabricated).
pub(crate) fn name_from_words(words: &[u64; 16]) -> String {
    let mut bytes = [0u8; 128];
    for (i, word) in words.iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Agg row → observation: the full D8 mapping. ANY-family rows force the
/// inventory shape (Selected / `execution: "unsupported"`); everything else
/// follows the op/res tables with identity in `backend_payload`.
pub(crate) fn observation_for_agg(
    kagg: &KAgg,
    vagg: &VAgg,
    id: ObservationId,
) -> NativeObservation {
    let (fam, op, res, ctx) = (kagg.fam(), kagg.op(), kagg.res(), kagg.ctx());
    let inventory = fam == KFAM_ANY;
    let (call_kind, mut phase) = op_call_phase(op, res);
    if inventory {
        phase = EvidencePhase::Selected;
    }
    // K5: the row hash (shared FNV-1a via `kryprobe-abi`, same bytes the
    // BPF hashed) so who-rows join; latency buckets pass through verbatim.
    let key_hash = kh_of(fam, op, res, ctx, &kagg.alg(), &kagg.drv());
    let mut payload = json!({
        "row": "agg",
        "key_hash": key_hash,
        "family": family_name(fam),
        "op": op_name(op),
        "result": result_name(res),
        "algorithm": name_from_words(&kagg.alg()),
        "driver": name_from_words(&kagg.drv()),
        "context": context_name(ctx),
        "counts": {"calls": vagg.calls, "ok": vagg.ok, "errors": vagg.errors, "queued": vagg.queued},
        "bytes": vagg.bytes,
        "lat": vagg.lat,
        "window": {"first_ns": vagg.first_ns, "last_ns": vagg.last_ns},
        "status_canonical": true,
        "capture_profile": CAPTURE_API_RETURNS,
        "count_unit": COUNT_API_INVOCATION_RETURN,
        "completion_coverage": COVERAGE_UNOBSERVED,
    });
    if inventory {
        payload["execution"] = json!("unsupported");
    }
    if res == KRES_UNOBSERVED {
        payload["result_note"] = json!(UNOBSERVED_NOTE);
    }
    NativeObservation {
        id,
        backend: BackendId::KCrypto,
        target: None,
        object: None,
        implementation: None,
        phase,
        call_kind,
        operation_class: class_for_op(op),
        native_name: symbol_for(fam, op).and_then(SafeTextId::new),
        native_code: None,
        native_result: NativeResult::KCrypto {
            status: status_for_res(res),
        },
        started_ns: Some(vagg.first_ns),
        ended_ns: Some(vagg.last_ns),
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: payload,
    }
}

/// Totals row → observation: the aggregate carrier. Status 0 is the
/// READ verdict (KTOT landed intact), not an op verdict — per-class
/// outcomes ride the payload counts, and K3 renders classes, never
/// codes. Returned, like every api-returns row: no completion observed.
pub(crate) fn observation_for_totals(vagg: &VAgg, id: ObservationId) -> NativeObservation {
    NativeObservation {
        id,
        backend: BackendId::KCrypto,
        target: None,
        object: None,
        implementation: None,
        phase: EvidencePhase::Returned,
        call_kind: CallKind::Unknown,
        operation_class: OperationClass::Unknown,
        native_name: None,
        native_code: None,
        native_result: NativeResult::KCrypto { status: 0 },
        started_ns: Some(vagg.first_ns),
        ended_ns: Some(vagg.last_ns),
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: json!({
            "row": "totals",
            "counts": {"calls": vagg.calls, "ok": vagg.ok, "errors": vagg.errors, "queued": vagg.queued},
            "bytes": vagg.bytes,
            "window": {"first_ns": vagg.first_ns, "last_ns": vagg.last_ns},
            "status_canonical": true,
            "capture_profile": CAPTURE_API_RETURNS,
            "count_unit": COUNT_API_INVOCATION_RETURN,
            "completion_coverage": COVERAGE_UNOBSERVED,
        }),
    }
}

/// Ident row → observation: a first-seen marker (`Discovered`, no verdict).
/// Call/class/symbol derive from the in-record head (no map join); the
/// status echoes the head class for Rust consumers (the wire renders
/// `not_applicable` for pre-return phases either way).
pub(crate) fn observation_for_ident(kctl: &KCtl, id: ObservationId) -> NativeObservation {
    let (fam, op, res, ctx) = unpack_head(kctl.val0);
    let (alg_len, drv_len) = kctl_unpack_lens(kctl.val1);
    let (call_kind, _) = op_call_phase(op, res);
    let ident_kind = match kctl.kind {
        KCTL_IDENT => "ident",
        KCTL_OVERFLOW => "overflow",
        KCTL_CTX_OVERFLOW => "ctx_overflow",
        _ => "unknown",
    };
    NativeObservation {
        id,
        backend: BackendId::KCrypto,
        target: None,
        object: None,
        implementation: None,
        phase: EvidencePhase::Discovered,
        call_kind,
        operation_class: class_for_op(op),
        native_name: symbol_for(fam, op).and_then(SafeTextId::new),
        native_code: None,
        native_result: NativeResult::KCrypto {
            status: status_for_res(res),
        },
        started_ns: Some(kctl.val2),
        ended_ns: None,
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: json!({
            "row": "ident",
            "ident_kind": ident_kind,
            "key_hash": kctl.key_hash,
            "family": family_name(fam),
            "op": op_name(op),
            "result": result_name(res),
            "context": context_name(ctx),
            "name_lens": {"alg": alg_len, "drv": drv_len},
            "first_seen_ns": kctl.val2,
            "capture_profile": CAPTURE_API_RETURNS,
        }),
    }
}

/// `comm`/`pcomm` decode: raw `[u8; 16]` from the kernel, lossy UTF-8,
/// trimmed at the first NUL (same shape as [`name_from_words`]).
fn comm_str(raw: &[u8; 16]) -> String {
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

/// `first_errno` render rule (tier-2 MAJOR#4, retiring the Task 2
/// review M-1 queued-code exclusions): the BPF gates `KERR` on ERR
/// verdicts (`observe` passes 0 unless `res == KRES_ERR`), so every
/// negative `KERR` value is a terminal error BY CONSTRUCTION —
/// including a terminal `-EBUSY` from the sync akcipher legs (whose
/// by-sign classifier counts it errors, never queued). Render every
/// negative; omit zero/positive (unreachable post-gate — the filter
/// backstops them) and absent.
fn render_first_errno(first_errno: Option<i32>) -> Option<i32> {
    first_errno.filter(|e| *e < 0)
}

/// Who row → observation: a caller-identity marker (`Discovered`, no
/// verdict — status pins neutral 0, and the wire renders `not_applicable`
/// for pre-return phases either way, as with idents).
///
/// Payload keys are exactly the K5 brief's list: `key_hash` (the row's
/// `kh`, straight from the `KWHO` key — joins the agg `key_hash`),
/// identity (`tgid`/`tid`/`comm`/`uid`/`cgroup`), parent
/// (`ppid`/`pcomm`), `stack` (`{id, frames: [{ip, sym|null}]}`,
/// symbolized through a shared [`SymTable`](crate::kallsyms::SymTable)),
/// `origin` (what made the first call, `null` without a stack), tallies
/// (`calls`/`first_ns`/`last_ns`), crypto params
/// (`blocksize`/`ivsize`/`min_keysize`/`max_keysize`), `first_errno`.
///
/// Omit-when-unresolved (never zero-filled in output): parent keys drop
/// when `ppid` is 0 with an all-zero `pcomm` (the BPF writes
/// both-or-neither, gated on `parent_ok`); params keys drop when `params`
/// is `None` (the BPF inserts `KPARAMS` iff `params_ok`, so an absent row
/// is unresolved); `first_errno` follows [`render_first_errno`]. A call in a
/// softirq has no caller: `uid` is `null`, `tgid` and `cgroup` are 0 and
/// `comm` is empty. The
/// `stack` block is never gated (a negative `id` is the raw helper errno
/// with empty `frames`; unresolvable syms are `null`, raw `ip` kept).
pub fn observation_for_who(
    who: &WhoSnapshot,
    id: ObservationId,
    table: &SymTable,
) -> NativeObservation {
    let parent_resolved = who.val.ppid != 0 || who.val.pcomm != [0u8; 16];
    let frames = symbolize_with(&who.stack_ips, table);
    let origin = CallOrigin::of_frames(&frames);
    let mut payload = json!({
        "row": "who",
        "key_hash": who.key.kh,
        "tgid": who.key.tgid,
        "tid": who.val.tid,
        "comm": comm_str(&who.val.comm),
        "uid": (who.val.uid != NO_USER).then_some(who.val.uid),
        "cgroup": who.val.cgroup,
        "stack": {
            "id": who.val.stack,
            "frames": frames.into_iter().map(|frame| {
                json!({"ip": frame.ip, "sym": frame.sym})
            }).collect::<Vec<_>>(),
        },
        "origin": origin.map(CallOrigin::as_str),
        "calls": who.val.calls,
        "first_ns": who.val.first_ns,
        "last_ns": who.val.last_ns,
        "capture_profile": CAPTURE_API_RETURNS,
    });
    if parent_resolved {
        payload["ppid"] = json!(who.val.ppid);
        payload["pcomm"] = json!(comm_str(&who.val.pcomm));
    }
    if let Some(params) = &who.params {
        payload["blocksize"] = json!(params.blocksize);
        payload["ivsize"] = json!(params.ivsize);
        payload["min_keysize"] = json!(params.min_keysize);
        payload["max_keysize"] = json!(params.max_keysize);
    }
    if let Some(errno) = render_first_errno(who.first_errno) {
        payload["first_errno"] = json!(errno);
    }
    NativeObservation {
        id,
        backend: BackendId::KCrypto,
        target: None,
        object: None,
        implementation: None,
        phase: EvidencePhase::Discovered,
        call_kind: CallKind::Unknown,
        operation_class: OperationClass::Unknown,
        native_name: None,
        native_code: None,
        native_result: NativeResult::KCrypto { status: 0 },
        started_ns: Some(who.val.first_ns),
        ended_ns: Some(who.val.last_ns),
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: payload,
    }
}

/// Build the context-qualified observation for one folded `KCTX` row
/// (ctx-v1, M1 Task 02): `row = "ctx"` with the full accounting key
/// (`kh`, `cgroup`, `tgid`, `uid`, `start_ns`) plus folded counters.
/// Zero `cgroup`/`start_ns` stay explicit (`context_unknown: true`) —
/// unknown context never renders as a host workload row.
pub fn observation_for_ctx(ctx: &CtxSnapshot, id: ObservationId) -> NativeObservation {
    let unknown = ctx.key.cgroup == 0 || ctx.key.start_ns == 0;
    let payload = json!({
        "row": "ctx",
        "key_hash": ctx.key.kh,
        "cgroup": ctx.key.cgroup,
        "tgid": ctx.key.tgid,
        "uid": ctx.key.uid,
        "start_ns": ctx.key.start_ns,
        "context_unknown": unknown,
        "calls": ctx.val.calls,
        "bytes": ctx.val.bytes,
        "ok": ctx.val.ok,
        "errors": ctx.val.errors,
        "queued": ctx.val.queued,
        "first_ns": ctx.val.first_ns,
        "last_ns": ctx.val.last_ns,
        "capture_profile": CAPTURE_API_RETURNS,
    });
    NativeObservation {
        id,
        backend: BackendId::KCrypto,
        target: None,
        object: None,
        implementation: None,
        phase: EvidencePhase::Discovered,
        call_kind: CallKind::Unknown,
        operation_class: OperationClass::Unknown,
        native_name: None,
        native_code: None,
        native_result: NativeResult::KCrypto { status: 0 },
        started_ns: Some(ctx.val.first_ns),
        ended_ns: Some(ctx.val.last_ns),
        correlation: None,
        integrity: IntegrityRef::new(0),
        backend_payload: payload,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kryprobe_abi::kcrypto_agg::{KWhoKey, VWho};
    use kryprobe_abi::kcrypto_ctx::{KCtxKey, VCtx};

    fn snapshot(cgroup: u64, start_ns: u64) -> CtxSnapshot {
        CtxSnapshot {
            key: KCtxKey {
                kh: 7,
                cgroup,
                tgid: 1000,
                uid: 1000,
                start_ns,
                key_bytes: 0,
                errno: 0,
                caller: 0,
            },
            val: VCtx {
                calls: 5,
                bytes: 2560,
                ok: 5,
                errors: 0,
                queued: 0,
                first_ns: 11,
                last_ns: 22,
                assoclen_bytes: 0,
                assoclen_unknown: 0,
                cryptlen_bytes: 0,
                cryptlen_unknown: 0,
                authsize_value: 0,
                authsize_mixed: 0,
                authsize_known: 0,
                authsize_unknown: 0,
            },
        }
    }

    #[test]
    fn ctx_row_renders_key_and_counters() {
        let obs = observation_for_ctx(&snapshot(43812, 555), ObservationId::new(3));
        assert_eq!(obs.backend_payload["row"], "ctx");
        assert_eq!(obs.backend_payload["context_unknown"], false);
        assert_eq!(obs.backend_payload["cgroup"], 43812u64);
        assert_eq!(obs.backend_payload["calls"], 5u64);
        assert_eq!(obs.started_ns, Some(11));
        assert_eq!(obs.ended_ns, Some(22));
    }

    #[test]
    fn unreadable_context_stays_explicit_never_host() {
        for (cgroup, start_ns) in [(0, 555), (43812, 0), (0, 0)] {
            let obs = observation_for_ctx(&snapshot(cgroup, start_ns), ObservationId::new(4));
            assert_eq!(
                obs.backend_payload["context_unknown"], true,
                "cgroup={cgroup} start_ns={start_ns}"
            );
            assert_eq!(obs.backend_payload["row"], "ctx");
        }
    }

    /// Received packets are nobody's work: the row must not show the "no user"
    /// number as a user.
    #[test]
    fn a_softirq_row_has_no_user() {
        let mut who = WhoSnapshot {
            key: KWhoKey {
                kh: 7,
                tgid: 0,
                _pad: 0,
            },
            val: VWho {
                comm: [0; 16],
                tid: 0,
                uid: NO_USER,
                cgroup: 0,
                ppid: 0,
                pcomm: [0; 16],
                stack: -1,
                calls: 3,
                first_ns: 11,
                last_ns: 22,
                identity_present: 1,
                _rsv: 0,
                leader_comm: [0; 16],
                caller: 0,
            },
            stack_ips: Vec::new(),
            first_errno: None,
            params: None,
        };
        let table = SymTable::default();
        let obs = observation_for_who(&who, ObservationId::new(5), &table);
        assert!(obs.backend_payload["uid"].is_null());
        assert_eq!(obs.backend_payload["comm"], "");
        who.val.uid = 0;
        let obs = observation_for_who(&who, ObservationId::new(5), &table);
        assert_eq!(obs.backend_payload["uid"], 0, "root is a user");
    }

    /// Synthetic RNG reset row: `stdrng` reseeded twice with the
    /// given result class (`KAgg` is packed — construct, never
    /// mutate — so the class rides the constructor).
    fn reset_row(res: u8, ok: u64, errors: u64) -> (KAgg, VAgg) {
        let mut alg = [0u64; 16];
        alg[0] = u64::from_le_bytes(*b"stdrng\x00\x00");
        let mut drv = [0u64; 16];
        drv[0] = u64::from_le_bytes(*b"drbg_nop");
        drv[1] = u64::from_le_bytes(*b"r_hmac_s");
        let kagg = KAgg {
            fam: KFAM_RNG,
            op: KOP_RESET,
            res,
            ctx: KCTX_PROC,
            alg,
            drv,
        };
        let vagg = VAgg {
            calls: 2,
            bytes: 96,
            ok,
            errors,
            queued: 0,
            first_ns: 11,
            last_ns: 22,
            lat: [0; 8],
        };
        (kagg, vagg)
    }

    #[test]
    fn reset_row_plumbs_family_op_symbol_class() {
        // v0.5.0 Issue 5 (unprivileged row plumbing): a synthetic
        // (rng, reset, ok) aggregate row decodes to family `rng`,
        // op `reset`, the reset symbol, key-management class (a
        // reseed establishes RNG state, like init establishes hash
        // state), Initialization kind, and Returned phase with a
        // neutral status.
        let (kagg, vagg) = reset_row(KRES_OK, 2, 0);
        let obs = observation_for_agg(&kagg, &vagg, ObservationId::new(7));
        assert_eq!(obs.backend_payload["row"], "agg");
        assert_eq!(obs.backend_payload["family"], "rng");
        assert_eq!(obs.backend_payload["op"], "reset");
        assert_eq!(obs.backend_payload["result"], "ok");
        assert_eq!(obs.backend_payload["algorithm"], "stdrng");
        assert_eq!(obs.backend_payload["context"], "process");
        assert_eq!(obs.backend_payload["bytes"], 96u64);
        assert_eq!(obs.backend_payload["counts"]["calls"], 2u64);
        assert_eq!(obs.backend_payload["counts"]["ok"], 2u64);
        assert_eq!(obs.call_kind, CallKind::Initialization);
        assert_eq!(obs.operation_class, OperationClass::KeyManagement);
        assert_eq!(obs.phase, EvidencePhase::Returned);
        assert_eq!(
            obs.native_name.as_ref().map(|n| n.as_str()),
            Some("crypto_rng_reset")
        );
        assert!(
            matches!(obs.native_result, NativeResult::KCrypto { status: 0 }),
            "ok reset carries a neutral status"
        );
        assert_eq!(obs.started_ns, Some(11));
        assert_eq!(obs.ended_ns, Some(22));
    }

    #[test]
    fn reset_error_row_carries_canonical_error_status() {
        // A failed reseed keeps the rng/reset naming with the
        // canonical error status (D9: the sensor counts result
        // classes, not codes).
        let (kagg, vagg) = reset_row(KRES_ERR, 0, 2);
        let obs = observation_for_agg(&kagg, &vagg, ObservationId::new(8));
        assert_eq!(obs.backend_payload["family"], "rng");
        assert_eq!(obs.backend_payload["op"], "reset");
        assert_eq!(obs.backend_payload["result"], "error");
        assert_eq!(obs.backend_payload["counts"]["errors"], 2u64);
        assert_eq!(obs.phase, EvidencePhase::Returned);
        assert!(
            matches!(
                obs.native_result,
                NativeResult::KCrypto { status } if status == -libc::EIO
            ),
            "error reset carries canonical -EIO"
        );
    }

    #[test]
    fn reset_ident_row_names_symbol_without_join() {
        // The first-seen ring record for a reset identity carries
        // the same family/op/symbol from its packed head (no map
        // join — the D8 tables decode it directly).
        let kctl = KCtl {
            kind: KCTL_IDENT,
            _p: [0; 3],
            key_hash: 0xabcd,
            val0: u64::from(KFAM_RNG)
                | (u64::from(KOP_RESET) << 8)
                | (u64::from(KRES_OK) << 16)
                | (u64::from(KCTX_PROC) << 24),
            val1: 6, // alg_len 6 ("stdrng"), drv_len 0
            val2: 99,
            val3: 0,
        };
        let obs = observation_for_ident(&kctl, ObservationId::new(9));
        assert_eq!(obs.backend_payload["row"], "ident");
        assert_eq!(obs.backend_payload["family"], "rng");
        assert_eq!(obs.backend_payload["op"], "reset");
        assert_eq!(obs.backend_payload["result"], "ok");
        assert_eq!(obs.operation_class, OperationClass::KeyManagement);
        assert_eq!(
            obs.native_name.as_ref().map(|n| n.as_str()),
            Some("crypto_rng_reset")
        );
    }

    #[test]
    fn every_forwarded_control_record_kind_is_named() {
        // The snapshot forwards exactly these three kinds; the context
        // table's own overflow must not read as an unrecognised record.
        for (kind, name) in [
            (KCTL_IDENT, "ident"),
            (KCTL_OVERFLOW, "overflow"),
            (KCTL_CTX_OVERFLOW, "ctx_overflow"),
        ] {
            let kctl = KCtl {
                kind,
                _p: [0; 3],
                key_hash: 0xabcd,
                val0: u64::from(KFAM_SK) | (u64::from(KOP_ENC) << 8),
                val1: 0,
                val2: 99,
                val3: 0,
            };
            let obs = observation_for_ident(&kctl, ObservationId::new(9));
            assert_eq!(obs.backend_payload["ident_kind"], name, "kind {kind}");
        }
    }
}
