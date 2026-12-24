// SPDX-License-Identifier: GPL-3.0-or-later
//! P3 `kcrypto_requests` suite (test plan P3–P6): synchronous request
//! identity + entry-side metadata over LEdge v6 bytes, end to end through
//! [`SensorCore`] (decode → first-seen admission → submit-lifetime binding →
//! reducer → ledger).
//!
//! Contract pinned here: each admitted invocation owns its opaque id;
//! `tfm_id` binds the SUBMIT's live generation (never a later reuse, never
//! timing proximity); entry-side scalars (family, direction, API input
//! length, request flags, selected driver, submit-pinned config epoch) ride
//! the record; immediate errno is exact; duration spans submit→return; a
//! failed wrapper (bad setkey, early ENOKEY) claims no provider entry and no
//! successful work; unknown/ambiguous binding stays explicit (`None`) and
//! never destroys the invocation identity.

use kryprobe_core::kcrypto::{LifecycleFamily, OpDirection, Terminal};
use kryprobe_privilege::kcrypto_lifecycle::sensor::{EnrichmentStatus, SensorCore, SessionContext};

/// Encrypt site (v6 `dir` echoes the site byte).
const ENC: u16 = 1;
/// Submit / return edge tags.
const SUBMIT: u8 = 1;
const RETURN: u8 = 2;
/// Transform sites (v1 `LTfm`).
const ALLOC_SK: u16 = 1;
const DESTROY: u16 = 2;
const SETKEY_SK: u16 = 3;

/// One 112-byte v7 `LEdge` (little-endian twin of the ABI struct):
/// `cryptlen@28`, `invoc@32`, `tfm@40`, `req_flags@48`, `fam@52`, `dir@53`,
/// `mflags@54` (bit0 cryptlen-valid, bit1 req-flags-valid), `drv@56` (55+NUL).
/// Submits carry metadata; returns carry all-zero metadata (R2 extended).
#[allow(clippy::too_many_arguments)]
fn edge_v7(
    edge: u8,
    site: u16,
    key: u64,
    ts_ns: u64,
    status: i32,
    invoc: u64,
    tfm: u64,
    cryptlen: Option<u32>,
    req_flags: Option<u32>,
    drv: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; 208];
    out[0..2].copy_from_slice(&0x434cu16.to_le_bytes());
    out[2] = 8;
    out[3] = edge;
    out[4..6].copy_from_slice(&site.to_le_bytes());
    out[8..16].copy_from_slice(&key.to_le_bytes());
    out[16..24].copy_from_slice(&ts_ns.to_le_bytes());
    out[24..28].copy_from_slice(&status.to_le_bytes());
    if edge == SUBMIT {
        let mut mflags = 0u16;
        if let Some(c) = cryptlen {
            out[28..32].copy_from_slice(&c.to_le_bytes());
            mflags |= 0x01;
        }
        if let Some(f) = req_flags {
            out[48..52].copy_from_slice(&f.to_le_bytes());
            mflags |= 0x02;
        }
        out[52] = 1; // LFAM_SK
        out[53] = site as u8; // dir == site
        out[54..56].copy_from_slice(&mflags.to_le_bytes());
        let n = drv.len().min(47);
        out[64..64 + n].copy_from_slice(&drv[..n]);
    }
    out[32..40].copy_from_slice(&invoc.to_le_bytes());
    out[40..48].copy_from_slice(&tfm.to_le_bytes());
    out
}

/// Default submit: encrypt, valid cryptlen + flags, selected driver.
fn op_submit(key: u64, ts: u64, invoc: u64, frontend: u64) -> Vec<u8> {
    edge_v7(
        SUBMIT,
        ENC,
        key,
        ts,
        0,
        invoc,
        frontend,
        Some(16),
        Some(0),
        b"kxcipher-sync",
    )
}

/// Default return: exact native status, zero metadata.
fn op_return(key: u64, ts: u64, invoc: u64, status: i32) -> Vec<u8> {
    edge_v7(RETURN, ENC, key, ts, status, invoc, 0, None, None, b"")
}

/// One 112-byte v1 `LTfm` (alloc/destroy/config halves for the tracker).
#[allow(clippy::too_many_arguments)]
fn tfm_rec(
    edge: u8,
    site: u16,
    key: u64,
    ts: u64,
    status: i32,
    aux: u32,
    aux2: u32,
    token: u64,
    name: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; 112];
    out[0..2].copy_from_slice(&0x544cu16.to_le_bytes());
    out[2] = 2; // LTfm v2 (P1 flags-ok bit; v1 refuses)
    out[3] = edge;
    out[4..6].copy_from_slice(&site.to_le_bytes());
    out[8..16].copy_from_slice(&key.to_le_bytes());
    out[16..24].copy_from_slice(&ts.to_le_bytes());
    out[24..28].copy_from_slice(&status.to_le_bytes());
    out[28..32].copy_from_slice(&aux.to_le_bytes());
    out[32..36].copy_from_slice(&aux2.to_le_bytes());
    out[40..48].copy_from_slice(&token.to_le_bytes());
    let n = name.len().min(63);
    out[48..48 + n].copy_from_slice(&name[..n]);
    out
}

fn alloc_pair(token: u64, ts: u64, frontend: u64, req: &[u8], drv: &[u8]) -> Vec<Vec<u8>> {
    vec![
        tfm_rec(SUBMIT, ALLOC_SK, 0, ts, 0, 0, 0, token, req),
        tfm_rec(RETURN, ALLOC_SK, frontend, ts + 5, 0, 0, 0, token, drv),
    ]
}

fn setkey_pair(token: u64, ts: u64, frontend: u64, len: u32, errno: i32) -> Vec<Vec<u8>> {
    vec![
        tfm_rec(SUBMIT, SETKEY_SK, frontend, ts, 0, len, 0, token, b""),
        tfm_rec(RETURN, SETKEY_SK, 0, ts + 5, errno, 0, 0, token, b""),
    ]
}

fn destroy_pair(token: u64, ts: u64, base: u64) -> Vec<Vec<u8>> {
    vec![
        tfm_rec(SUBMIT, DESTROY, base, ts, 0, 1, 1, token, b""),
        tfm_rec(RETURN, DESTROY, 0, ts + 5, 0, 0, 0, token, b""),
    ]
}

fn ctx() -> SessionContext {
    SessionContext {
        loss_baseline: [0; 5],
        agg_baseline: [0; 22],
        view_valid: true,
        miss_baseline: Vec::new(),
        enrichment: EnrichmentStatus::Available {
            entries: 0,
            truncated: false,
        },
    }
}

#[test]
fn request_storage_reused_1000_times_has_distinct_ids() {
    let mut core = SensorCore::new(2048, 2048, 2048, 8, 8, true);
    let key = 0xabc_u64; // same request storage, reused 1,000 times
    let frontend = 0xFFFF_8880_0000_1000_u64; // one pre-attach transform
    let mut recs = Vec::with_capacity(2000);
    for i in 0..1000u64 {
        let invoc = 0x4000 + i * 2; // nonzero, poison-bit clear, distinct
        let ts = 100 + i * 10;
        recs.push(op_submit(key, ts, invoc, frontend));
        recs.push(op_return(key, ts + 5, invoc, 0));
    }
    assert_eq!(core.ingest_records(&recs), 1000, "all pairs complete");
    let done = core.take_completed();
    assert_eq!(done.len(), 1000);
    let mut ids: Vec<u64> = done.iter().map(|r| r.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 1000, "each admitted invocation owns its id");
    assert_eq!(ids[0], 1, "opaque ids start at 1");
    for r in &done {
        assert_eq!(r.tfm_id, Some(1), "every reuse binds the one generation");
        assert_eq!(r.terminal, Terminal::Sync(0));
        assert_eq!(r.duration_ns, Some(5), "submit→return span, exact");
        assert_eq!(r.meta.family, LifecycleFamily::Skcipher);
        assert_eq!(r.meta.direction, OpDirection::Encrypt);
        assert_eq!(r.meta.cryptlen, Some(16), "API input length at entry");
        assert_eq!(r.meta.req_flags, Some(0), "valid-zero flags stay Some");
        assert_eq!(r.meta.epoch, Some(0), "pre-attach epoch pins 0");
        assert!(r.evidence_valid());
    }
    let gens = core.tfm().generations();
    assert_eq!(gens.len(), 1, "one transform across 1,000 reuses");
    assert!(gens[0].first_seen, "op-only admission is first-seen");
    assert_eq!(core.tfm().stats().unobserved_boundary, 1);
}

#[test]
fn nested_same_storage_returns_pair_to_own_cookie() {
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let key = 0xabc_u64;
    let frontend = 0xFFFF_8880_0000_1000_u64;
    // Outer submit A, inner submit B (same storage, nested), B returns, A returns.
    let recs = vec![
        op_submit(key, 100, 0x4000, frontend),
        op_submit(key, 110, 0x4002, frontend),
        op_return(key, 120, 0x4002, 0),
        op_return(key, 130, 0x4000, 0),
    ];
    assert_eq!(core.ingest_records(&recs), 2);
    let done = core.take_completed();
    assert_eq!(done.len(), 2);
    assert_ne!(done[0].id, done[1].id, "nested calls own distinct ids");
    // Inner (submitted at 110, returned at 120) completes first.
    assert_eq!(done[0].duration_ns, Some(10), "inner pairs to own cookie");
    assert_eq!(done[1].duration_ns, Some(30), "outer pairs to own cookie");
    for r in &done {
        assert_eq!(r.tfm_id, Some(1));
        assert_eq!(r.terminal, Terminal::Sync(0));
        assert_eq!(r.meta.cryptlen, Some(16));
    }
    let ledger = core
        .ledger([0; 5], [0; 2], [0; 22], Vec::new(), ctx())
        .unwrap();
    assert_eq!(ledger.decode.admitted, 2);
    assert_eq!(ledger.decode.unknown_invoc_returns, 0);
}

#[test]
fn migration_preserves_invocation() {
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let key = 0xabc_u64;
    let frontend = 0xFFFF_8880_0000_1000_u64;
    // The exit run reads the per-call cookie, not a CPU-keyed slot: the
    // return carries the SAME invocation even if the thread migrated, so it
    // joins. The entry chase was unreadable here (cryptlen None) — unknown
    // metadata stays explicit and never destroys the identity.
    let submit = edge_v7(
        SUBMIT,
        ENC,
        key,
        100,
        0,
        0x4000,
        frontend,
        None,
        Some(0),
        b"kxcipher-sync",
    );
    assert_eq!(
        core.ingest_records(&[submit, op_return(key, 150, 0x4000, 0)]),
        1,
        "same-invocation return joins across migration"
    );
    let done = core.take_completed();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].tfm_id, Some(1));
    assert_eq!(done[0].meta.cryptlen, None, "unreadable chase stays None");
    assert_eq!(done[0].meta.req_flags, Some(0));
    // Control: a return with a FLIPPED invocation (what CPU-keyed pairing
    // would emit post-migration) never joins by proximity.
    let joined = core.ingest_records(&[
        op_submit(key, 200, 0x5000, frontend),
        op_return(key, 250, 0x5002, 0),
    ]);
    assert_eq!(joined, 0, "flipped invocation never binds");
    let ledger = core
        .ledger([0; 5], [0; 2], [0; 22], Vec::new(), ctx())
        .unwrap();
    assert_eq!(ledger.decode.unknown_invoc_returns, 1);
    assert_eq!(ledger.decode.admitted, 2);
}

#[test]
fn missing_submit_never_binds_return() {
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let key = 0xabc_u64;
    // Return with no submit: counted, never joined, never admitted.
    assert_eq!(core.ingest_records(&[op_return(key, 150, 0x4000, 0)]), 0);
    assert!(core.take_completed().is_empty());
    assert!(core.tfm().generations().is_empty(), "returns never admit");
    assert_eq!(core.tfm().stats().unlinked_ops, 0);
    let ledger = core
        .ledger([0; 5], [0; 2], [0; 22], Vec::new(), ctx())
        .unwrap();
    assert_eq!(ledger.decode.unknown_invoc_returns, 1);
    assert_eq!(ledger.decode.admitted, 0);
    // Submit with no return: binding happens AT SUBMIT, but the missing
    // return fabricates no terminal — finish drains it truthless.
    assert_eq!(
        core.ingest_records(&[op_submit(key, 200, 0x5000, 0xFFFF_8880_0000_1000)]),
        0
    );
    core.finish(300);
    let done = core.take_completed();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].terminal, Terminal::Unknown);
    assert_eq!(done[0].duration_ns, None);
    assert_eq!(
        done[0].tfm_id,
        Some(1),
        "submit-side binding, return or not"
    );
    assert!(!done[0].evidence_valid());
    let ledger = core
        .ledger([0; 5], [0; 2], [0; 22], Vec::new(), ctx())
        .unwrap();
    assert_eq!(ledger.reducer.unfinished, 1);
}

#[test]
fn pre_attach_transform_keeps_creation_unknown() {
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    // No alloc observed: the op names a pre-attach transform.
    let recs = vec![
        op_submit(0xabc, 100, 0x4000, 0xFFFF_8880_0000_1000),
        op_return(0xabc, 150, 0x4000, 0),
    ];
    assert_eq!(core.ingest_records(&recs), 1);
    let done = core.take_completed();
    assert_eq!(done[0].tfm_id, Some(1));
    assert_eq!(done[0].meta.epoch, Some(0));
    let gens = core.tfm().generations();
    assert_eq!(gens.len(), 1);
    let g = &gens[0];
    assert!(g.first_seen, "admitted first-seen from the op edge");
    assert_eq!(g.req_name, "", "creation name unknown, never fabricated");
    assert_eq!(g.alg_type, 0);
    assert_eq!(g.alg_mask, 0);
    assert_eq!(g.drv_name, "kxcipher-sync", "SELECTED driver captured");
    assert_eq!(g.epoch, 0);
    assert_eq!(g.configs, 0);
    assert!(!g.retired);
    assert_eq!(core.tfm().stats().unobserved_boundary, 1);
    assert!(!core.tfm().reuse_exact(), "first-seen voids exact reuse");
}

#[test]
fn early_enokey_does_not_claim_provider_entry() {
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000_u64;
    // Allocated transform, FAILED key setup: the wrapper failed, so the
    // generation records the failure and the epoch does not move.
    let mut recs = alloc_pair(2, 10, f1, b"kxcipher", b"kxcipher-sync");
    recs.extend(setkey_pair(4, 20, f1, 16, -22));
    // The op fails early with ENOKEY: exact immediate errno, bound to the
    // generation, claiming no provider entry and no successful work.
    recs.push(op_submit(0xabc, 100, 0x4000, f1));
    recs.push(op_return(0xabc, 150, 0x4000, -126)); // -ENOKEY
    assert_eq!(core.ingest_records(&recs), 1);
    let done = core.take_completed();
    assert_eq!(
        done[0].terminal,
        Terminal::Sync(-126),
        "exact immediate errno"
    );
    assert_eq!(done[0].tfm_id, Some(1));
    assert_eq!(done[0].meta.epoch, Some(0), "failed wrapper pins epoch 0");
    assert_eq!(done[0].duration_ns, Some(50));
    let gens = core.tfm().generations();
    assert_eq!(gens.len(), 1);
    assert!(!gens[0].first_seen);
    assert_eq!(gens[0].configs, 1, "failed config recorded");
    assert_eq!(gens[0].epoch, 0, "failed rekey bumps nothing");
    assert_eq!(gens[0].last_config_errno, -22);
    assert_eq!(core.tfm().stats().configs_failed, 1);
    // Control: a SUCCESSFUL key setup IS provider entry — epoch 1 pins.
    let f2 = 0xFFFF_8880_0000_2000_u64;
    let mut recs2 = alloc_pair(6, 200, f2, b"kxcipher", b"kxcipher-sync");
    recs2.extend(setkey_pair(8, 210, f2, 16, 0));
    recs2.push(op_submit(0xdef, 300, 0x4002, f2));
    recs2.push(op_return(0xdef, 350, 0x4002, 0));
    assert_eq!(core.ingest_records(&recs2), 1);
    let done2 = core.take_completed();
    assert_eq!(done2[0].tfm_id, Some(2));
    assert_eq!(done2[0].terminal, Terminal::Sync(0));
    assert_eq!(done2[0].meta.epoch, Some(1), "op ran under keying era 1");
    assert_eq!(core.tfm().generations()[1].epoch, 1);
}

#[test]
fn tfm_binding_uses_submit_lifetime_not_later_reuse() {
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let f = 0xFFFF_8880_0000_1000_u64; // frontend; base is f+8
    let base = f + 8;
    // G1 allocated; op submits against G1; G1 destroyed (proved final);
    // G2 allocated at the SAME base (slab reuse); op returns.
    let mut recs = alloc_pair(2, 10, f, b"kxcipher", b"kxcipher-sync");
    recs.push(op_submit(0xabc, 100, 0x4000, f));
    recs.extend(destroy_pair(4, 120, base));
    recs.extend(alloc_pair(6, 140, f, b"kxcipher", b"kxcipher-sync"));
    recs.push(op_return(0xabc, 200, 0x4000, 0));
    assert_eq!(core.ingest_records(&recs), 1);
    let done = core.take_completed();
    assert_eq!(
        done[0].tfm_id,
        Some(1),
        "bound at submit to G1, not the later reuse G2"
    );
    assert_eq!(done[0].terminal, Terminal::Sync(0));
    assert_eq!(done[0].duration_ns, Some(100));
    let gens = core.tfm().generations();
    assert_eq!(gens.len(), 2);
    assert!(gens[0].retired, "G1 retired on proved final-free");
    assert!(!gens[1].retired, "G2 holds the reused base");
    assert_eq!((gens[0].id, gens[1].id), (1, 2));
}
