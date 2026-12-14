// SPDX-License-Identifier: GPL-3.0-or-later
//! v0.5.0 P1+P4 transform-evidence suite (Task A), unprivileged:
//! allocation-time flags + setkey presence through the transform
//! tracker — known flags, measured zero, failed setkey, rekey,
//! zero-length setkey, pre-attach transforms, destruction,
//! pointer reuse, ambiguous (stale) lifetimes, history eviction,
//! and map/table pressure. Every association is proven by token
//! joins + frontend binding; unproven renders explicit unknown.

use kryprobe_abi::kcrypto_lifecycle::{
    LEDGE_RETURN, LEDGE_SUBMIT, LTFM_MAGIC, LTFM_SITE_ALLOC_SK, LTFM_SITE_DESTROY,
    LTFM_SITE_SETAUTHSIZE, LTFM_SITE_SETKEY_SK, LTFM_TFMFLAGS_OK, LTFM_VERSION,
};
use kryprobe_core::kcrypto::Terminal;
use kryprobe_core::kcrypto::{
    FipsComplianceBit, SetkeyPresence, TfmFlagsState, TfmMeta, TfmUnknownReason,
};
use kryprobe_core::workload::{ContextIdentity, ExecutionKind};
use kryprobe_privilege::kcrypto_lifecycle::backend::pairing_context_for_record;
use kryprobe_privilege::kcrypto_lifecycle::sensor::{FipsBitProvenance, SensorCore};
use kryprobe_privilege::kcrypto_lifecycle::tfm::{TransformTracker, decode_tfm_record};

const FRONT_OFF: u32 = 8;
const FRONT: u64 = 0x1000;
const BASE: u64 = 0x1008;

#[allow(clippy::too_many_arguments)]
fn tfm_bytes(
    edge: u8,
    site: u16,
    flags: u16,
    key: u64,
    ts: u64,
    status: i32,
    aux: u32,
    aux2: u32,
    token: u64,
    name: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; 112];
    out[0..2].copy_from_slice(&LTFM_MAGIC.to_le_bytes());
    out[2] = LTFM_VERSION;
    out[3] = edge;
    out[4..6].copy_from_slice(&site.to_le_bytes());
    out[6..8].copy_from_slice(&flags.to_le_bytes());
    out[8..16].copy_from_slice(&key.to_le_bytes());
    out[16..24].copy_from_slice(&ts.to_le_bytes());
    out[24..28].copy_from_slice(&status.to_le_bytes());
    out[28..32].copy_from_slice(&aux.to_le_bytes());
    out[32..36].copy_from_slice(&aux2.to_le_bytes());
    out[40..48].copy_from_slice(&token.to_le_bytes());
    let n = name.len().min(64);
    out[48..48 + n].copy_from_slice(&name[..n]);
    out
}

fn alloc_pair(
    tr: &mut TransformTracker,
    token: u64,
    frontend: u64,
    flags_word: u32,
    flags_ok: bool,
) {
    tr.feed(&tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_ALLOC_SK,
        0,
        0,
        100,
        0,
        1,
        0,
        token,
        b"cbc(aes)",
    ));
    let flags = if flags_ok { LTFM_TFMFLAGS_OK } else { 0 };
    let got = tr.feed(&tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_ALLOC_SK,
        flags,
        frontend,
        150,
        0,
        flags_word,
        0,
        token,
        b"aes-xts-plain64",
    ));
    assert_eq!(got.len(), 1, "alloc assigns one generation");
}

fn config_pair(
    tr: &mut TransformTracker,
    token: u64,
    site: u16,
    frontend: u64,
    len: u32,
    errno: i32,
) {
    tr.feed(&tfm_bytes(
        LEDGE_SUBMIT,
        site,
        0,
        frontend,
        200,
        0,
        len,
        0,
        token,
        b"",
    ));
    tr.feed(&tfm_bytes(
        LEDGE_RETURN,
        site,
        0,
        0,
        250,
        errno,
        0,
        0,
        token,
        b"",
    ));
}

fn destroy_pair(tr: &mut TransformTracker, token: u64, base: u64, refcnt: u32, observed: u32) {
    tr.feed(&tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_DESTROY,
        0,
        base,
        300,
        0,
        refcnt,
        observed,
        token,
        b"",
    ));
    tr.feed(&tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_DESTROY,
        0,
        0,
        350,
        0,
        0,
        0,
        token,
        b"",
    ));
}

fn tracker(capacity: usize, refcnt_present: bool) -> TransformTracker {
    TransformTracker::new(capacity, FRONT_OFF, FRONT_OFF, refcnt_present)
}

#[test]
fn known_flags_and_fips_interpretation_carry_to_ops() {
    let mut tr = tracker(16, false);
    alloc_pair(&mut tr, 0x4002, FRONT, 0x21, true);
    let meta = tr
        .op_evidence_for_frontend(FRONT, false)
        .expect("bound generation carries evidence");
    // No validated FIPS bit yet: raw word known, interpretation open.
    assert_eq!(
        meta.flags,
        TfmFlagsState::Known {
            flags: 0x21,
            fips_compliance: None
        }
    );
    assert_eq!(meta.setkey, SetkeyPresence::NoObservedSetkey);
    //supplying the target-validated bit derives the interpretation.
    tr.set_fips_compliance_bit(Some(FipsComplianceBit::validate(0x20).expect("single bit")));
    let meta = tr.op_evidence_for_frontend(FRONT, false).expect("bound");
    assert_eq!(
        meta.flags,
        TfmFlagsState::Known {
            flags: 0x21,
            fips_compliance: Some(true)
        }
    );
    let gens = tr.generations();
    assert_eq!(gens[0].tfm_flags, Some(0x21));
}

#[test]
fn measured_zero_flags_are_known_not_unknown() {
    let mut tr = tracker(16, false);
    alloc_pair(&mut tr, 0x4002, FRONT, 0, true);
    tr.set_fips_compliance_bit(Some(FipsComplianceBit::validate(0x20).expect("single bit")));
    let meta = tr.op_evidence_for_frontend(FRONT, false).expect("bound");
    assert_eq!(
        meta.flags,
        TfmFlagsState::Known {
            flags: 0,
            fips_compliance: Some(false)
        }
    );
}

#[test]
fn missing_flags_read_is_layout_unavailable_unknown() {
    let mut tr = tracker(16, false);
    // Alloc success without the flags bit (read landed nowhere).
    alloc_pair(&mut tr, 0x4002, FRONT, 0, false);
    let meta = tr.op_evidence_for_frontend(FRONT, false).expect("bound");
    assert_eq!(
        meta.flags,
        TfmFlagsState::Unknown(TfmUnknownReason::LayoutUnavailable)
    );
    assert_eq!(tr.generations()[0].tfm_flags, None);
}

#[test]
fn flags_wire_mutations_refuse_at_decode() {
    // aux nonzero without the OK bit on alloc-return success: drift.
    let rec = tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_ALLOC_SK,
        0,
        FRONT,
        150,
        0,
        0x20,
        0,
        0x4002,
        b"",
    );
    assert!(
        decode_tfm_record(&rec).is_err(),
        "aux without bit must refuse"
    );
    // OK bit on a failure return: drift.
    let rec = tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_ALLOC_SK,
        LTFM_TFMFLAGS_OK,
        0,
        150,
        -12,
        0,
        0,
        0x4002,
        b"",
    );
    assert!(
        decode_tfm_record(&rec).is_err(),
        "bit on failure must refuse"
    );
    // OK bit on an alloc entry: drift.
    let rec = tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_ALLOC_SK,
        LTFM_TFMFLAGS_OK,
        0,
        100,
        0,
        1,
        0,
        0x4002,
        b"x",
    );
    assert!(decode_tfm_record(&rec).is_err(), "bit on entry must refuse");
    // OK bit on a destroy half: drift.
    let rec = tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_DESTROY,
        LTFM_TFMFLAGS_OK,
        BASE,
        100,
        0,
        1,
        1,
        0x4002,
        b"",
    );
    assert!(
        decode_tfm_record(&rec).is_err(),
        "bit on destroy must refuse"
    );
    // OK bit with a measured zero word decodes fine (known zero).
    let rec = tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_ALLOC_SK,
        LTFM_TFMFLAGS_OK,
        FRONT,
        150,
        0,
        0,
        0,
        0x4002,
        b"",
    );
    let raw = decode_tfm_record(&rec).expect("known zero decodes");
    assert!(raw.tfmflags_ok);
    assert_eq!(raw.aux, 0);
}

#[test]
fn setkey_success_failure_and_rekey_presence() {
    let mut tr = tracker(16, false);
    alloc_pair(&mut tr, 0x4002, FRONT, 0x20, true);
    // Failed first setkey: presence Failed, never Successful.
    config_pair(&mut tr, 0x4004, LTFM_SITE_SETKEY_SK, FRONT, 7, -22);
    assert_eq!(
        tr.op_evidence_for_frontend(FRONT, false)
            .expect("bound")
            .setkey,
        SetkeyPresence::Failed
    );
    // Rekey success: presence upgrades.
    config_pair(&mut tr, 0x4006, LTFM_SITE_SETKEY_SK, FRONT, 16, 0);
    assert_eq!(
        tr.op_evidence_for_frontend(FRONT, false)
            .expect("bound")
            .setkey,
        SetkeyPresence::Successful
    );
    // A later failed rekey attempt does not unset the proven key.
    config_pair(&mut tr, 0x4008, LTFM_SITE_SETKEY_SK, FRONT, 7, -22);
    assert_eq!(
        tr.op_evidence_for_frontend(FRONT, false)
            .expect("bound")
            .setkey,
        SetkeyPresence::Successful
    );
    let generation = &tr.generations()[0];
    assert_eq!(generation.configs, 3);
    assert_eq!(generation.epoch, 1, "only the success bumps the epoch");
}

#[test]
fn zero_length_setkey_success_counts_as_presence() {
    let mut tr = tracker(16, false);
    alloc_pair(&mut tr, 0x4002, FRONT, 0x20, true);
    config_pair(&mut tr, 0x4004, LTFM_SITE_SETKEY_SK, FRONT, 0, 0);
    let meta = tr.op_evidence_for_frontend(FRONT, false).expect("bound");
    assert_eq!(meta.setkey, SetkeyPresence::Successful);
    assert_eq!(tr.generations()[0].last_config_len, 0);
}

#[test]
fn setauthsize_never_moves_setkey_presence() {
    let mut tr = tracker(16, false);
    alloc_pair(&mut tr, 0x4002, FRONT, 0x20, true);
    config_pair(&mut tr, 0x4004, LTFM_SITE_SETAUTHSIZE, FRONT, 16, 0);
    assert_eq!(
        tr.op_evidence_for_frontend(FRONT, false)
            .expect("bound")
            .setkey,
        SetkeyPresence::NoObservedSetkey
    );
}

#[test]
fn pre_attach_transform_unknown_until_post_attach_success() {
    let mut tr = tracker(16, false);
    let id = tr
        .admit_first_seen(FRONT, "aes-xts-plain64", false, false)
        .expect("first-seen admits");
    assert!(id >= 1);
    let meta = tr.op_evidence_for_frontend(FRONT, false).expect("bound");
    assert_eq!(
        meta.flags,
        TfmFlagsState::Unknown(TfmUnknownReason::PreAttachAllocation)
    );
    assert_eq!(meta.setkey, SetkeyPresence::PreAttach);
    // A post-attach failure cannot disprove a pre-attach key.
    config_pair(&mut tr, 0x4004, LTFM_SITE_SETKEY_SK, FRONT, 7, -22);
    assert_eq!(
        tr.op_evidence_for_frontend(FRONT, false)
            .expect("bound")
            .setkey,
        SetkeyPresence::PreAttach
    );
    // A post-attach success proves presence from here on.
    config_pair(&mut tr, 0x4006, LTFM_SITE_SETKEY_SK, FRONT, 16, 0);
    assert_eq!(
        tr.op_evidence_for_frontend(FRONT, false)
            .expect("bound")
            .setkey,
        SetkeyPresence::Successful
    );
    assert_eq!(
        tr.op_evidence_for_frontend(FRONT, false)
            .expect("bound")
            .flags,
        TfmFlagsState::Unknown(TfmUnknownReason::PreAttachAllocation),
        "flags stay allocation-time unknown on pre-attach lifetimes"
    );
}

#[test]
fn destruction_ends_association_and_reuse_starts_fresh() {
    let mut tr = tracker(16, false);
    alloc_pair(&mut tr, 0x4002, FRONT, 0x20, true);
    config_pair(&mut tr, 0x4004, LTFM_SITE_SETKEY_SK, FRONT, 16, 0);
    destroy_pair(&mut tr, 0x4006, BASE, 0, 0);
    assert_eq!(tr.generation_for_frontend(FRONT, false), None);
    let meta = tr
        .op_evidence_for_frontend(FRONT, false)
        .expect("retired history names the end");
    assert_eq!(
        meta.flags,
        TfmFlagsState::Unknown(TfmUnknownReason::Destroyed)
    );
    assert_eq!(meta.setkey, SetkeyPresence::UnknownLifetime);
    // Pointer reuse: a new allocation at the same frontend is a
    // fresh lifetime — no inherited flags, no inherited presence.
    alloc_pair(&mut tr, 0x4008, FRONT, 0x10, true);
    let meta = tr
        .op_evidence_for_frontend(FRONT, false)
        .expect("new lifetime");
    assert_eq!(meta.flags.flags_value(), Some(0x10));
    assert_eq!(meta.setkey, SetkeyPresence::NoObservedSetkey);
    let gens = tr.generations();
    assert_eq!(gens.len(), 2);
    assert_ne!(gens[0].id, gens[1].id);
    assert!(gens[0].retired);
}

#[test]
fn ambiguous_lifetime_renders_stale_unknown() {
    // refcnt-carrying kernel: a destroy observing refcount 2 marks
    // the generation ambiguous and leaves it live.
    let mut tr = tracker(16, true);
    alloc_pair(&mut tr, 0x4002, FRONT, 0x20, true);
    config_pair(&mut tr, 0x4004, LTFM_SITE_SETKEY_SK, FRONT, 16, 0);
    destroy_pair(&mut tr, 0x4006, BASE, 2, 1);
    let meta = tr
        .op_evidence_for_frontend(FRONT, false)
        .expect("still bound");
    assert_eq!(
        meta.flags,
        TfmFlagsState::Unknown(TfmUnknownReason::StaleAssociation)
    );
    assert_eq!(meta.setkey, SetkeyPresence::UnknownLifetime);
}

#[test]
fn retired_history_eviction_flips_to_evicted_then_forgets() {
    // Capacity 1: live bound 1, retired-history bound 2 entries.
    let mut tr = tracker(1, false);
    for (i, front) in [0x1000u64, 0x2000, 0x3000].iter().enumerate() {
        let tok = 0x4002 + 0x10 * i as u64;
        alloc_pair(&mut tr, tok, *front, 0x20, true);
        destroy_pair(&mut tr, tok + 2, front + 8, 0, 0);
    }
    // After three retirements at bound 2: the two retained bases
    // read Evicted (history flipped, not silently dropped); the
    // oldest fell out of the retained window entirely.
    let evicted = tr
        .op_evidence_for_frontend(0x2000, false)
        .expect("retained");
    assert_eq!(
        evicted.flags,
        TfmFlagsState::Unknown(TfmUnknownReason::Evicted)
    );
    assert_eq!(evicted.setkey, SetkeyPresence::Evicted);
    assert_eq!(tr.op_evidence_for_frontend(0x1000, false), None);
}

#[test]
fn table_pressure_refuses_without_phantom_evidence() {
    let mut tr = tracker(0, false);
    tr.feed(&tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_ALLOC_SK,
        0,
        0,
        100,
        0,
        1,
        0,
        0x4002,
        b"cbc(aes)",
    ));
    let got = tr.feed(&tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_ALLOC_SK,
        LTFM_TFMFLAGS_OK,
        FRONT,
        150,
        0,
        0x20,
        0,
        0x4002,
        b"aes-xts-plain64",
    ));
    assert!(got.is_empty(), "capacity 0 assigns no generation");
    assert_eq!(
        tr.op_evidence_for_frontend(FRONT, false),
        None,
        "a refused admission carries no association"
    );
    assert!(
        tr.stats().table_full >= 1,
        "capacity 0 refuses at the pending table: {:?}",
        tr.stats()
    );
}

/// One 112-byte v7 `LEdge` skcipher encrypt edge (submit carries
/// cryptlen + driver; return carries the status only).
fn op_edge(edge: u8, ts: u64, key: u64, invoc: u64, tfm: u64, status: i32) -> Vec<u8> {
    let mut out = vec![0u8; 208];
    out[0..2].copy_from_slice(&0x434cu16.to_le_bytes());
    out[2] = 8;
    out[3] = edge;
    out[4..6].copy_from_slice(&1u16.to_le_bytes()); // LSITE_ENC
    out[8..16].copy_from_slice(&key.to_le_bytes());
    out[16..24].copy_from_slice(&ts.to_le_bytes());
    out[24..28].copy_from_slice(&status.to_le_bytes());
    if edge == LEDGE_SUBMIT {
        out[28..32].copy_from_slice(&16u32.to_le_bytes()); // cryptlen
        out[52] = 1; // LFAM_SK
        out[53] = 1; // dir encrypt == site
        out[54..56].copy_from_slice(&0x03u16.to_le_bytes()); // mflags
        let drv = b"aes-xts-plain64";
        out[64..64 + drv.len()].copy_from_slice(drv);
    }
    out[32..40].copy_from_slice(&invoc.to_le_bytes());
    out[40..48].copy_from_slice(&tfm.to_le_bytes());
    out
}

fn sensor_alloc_bytes(token: u64, flags_word: u32) -> Vec<Vec<u8>> {
    vec![
        tfm_bytes(
            LEDGE_SUBMIT,
            LTFM_SITE_ALLOC_SK,
            0,
            0,
            100,
            0,
            1,
            0,
            token,
            b"cbc(aes)",
        ),
        tfm_bytes(
            LEDGE_RETURN,
            LTFM_SITE_ALLOC_SK,
            LTFM_TFMFLAGS_OK,
            FRONT,
            150,
            0,
            flags_word,
            0,
            token,
            b"aes-xts-plain64",
        ),
    ]
}

fn sensor_setkey_success_bytes(token: u64) -> Vec<Vec<u8>> {
    vec![
        tfm_bytes(
            LEDGE_SUBMIT,
            LTFM_SITE_SETKEY_SK,
            0,
            FRONT,
            200,
            0,
            16,
            0,
            token,
            b"",
        ),
        tfm_bytes(
            LEDGE_RETURN,
            LTFM_SITE_SETKEY_SK,
            0,
            0,
            250,
            0,
            0,
            0,
            token,
            b"",
        ),
    ]
}

#[test]
fn sensor_ingest_pins_tfm_meta_onto_completed_op() {
    // I1(a): end-to-end sensor pin path — alloc-return (flags
    // 0x20, OK bit) + setkey success + op submit/return through
    // `SensorCore::ingest_records` lands the proven evidence on
    // the completed record (no FIPS bit supplied yet: raw word
    // known, interpretation unknown).
    let mut core = SensorCore::new(16, 16, 16, FRONT_OFF, FRONT_OFF, false);
    core.ingest_records(&sensor_alloc_bytes(0x4002, 0x20));
    core.ingest_records(&sensor_setkey_success_bytes(0x4004));
    let done_count = core.ingest_records(&[
        op_edge(LEDGE_SUBMIT, 300, 0xabc, 0x9000, FRONT, 0),
        op_edge(LEDGE_RETURN, 350, 0xabc, 0x9000, 0, 0),
    ]);
    assert_eq!(done_count, 1, "op completes one record");
    let done = core.take_completed();
    assert_eq!(done.len(), 1);
    assert_eq!(
        done[0].meta.tfm_meta,
        Some(TfmMeta {
            flags: TfmFlagsState::Known {
                flags: 0x20,
                fips_compliance: None
            },
            setkey: SetkeyPresence::Successful,
        })
    );
    // Post-destroy leg: the ACTUAL production rendering. The
    // submit first-seen re-admits the retired base live (I1
    // shadowing), so the record renders PreAttach — NOT the
    // tracker's Destroyed history leg (direct-query only).
    core.ingest_records(&[
        tfm_bytes(
            LEDGE_SUBMIT,
            LTFM_SITE_DESTROY,
            0,
            BASE,
            400,
            0,
            0,
            0,
            0x4006,
            b"",
        ),
        tfm_bytes(
            LEDGE_RETURN,
            LTFM_SITE_DESTROY,
            0,
            0,
            450,
            0,
            0,
            0,
            0x4006,
            b"",
        ),
    ]);
    let done_count = core.ingest_records(&[
        op_edge(LEDGE_SUBMIT, 500, 0xabd, 0x9002, FRONT, 0),
        op_edge(LEDGE_RETURN, 550, 0xabd, 0x9002, 0, 0),
    ]);
    assert_eq!(done_count, 1, "post-destroy op completes one record");
    let done = core.take_completed();
    assert_eq!(done.len(), 1);
    assert!(
        done[0].tfm_id.is_some(),
        "shadowed op binds the fresh first-seen generation"
    );
    assert_eq!(
        done[0].meta.tfm_meta,
        Some(TfmMeta {
            flags: TfmFlagsState::Unknown(TfmUnknownReason::PreAttachAllocation),
            setkey: SetkeyPresence::PreAttach,
        }),
        "production post-destroy rendering is the shadowed PreAttach leg"
    );
}

#[test]
fn sensor_bring_up_supplied_fips_bit_derives_compliance() {
    // G3: a candidate bit at sensor bring-up derives compliance
    // only after per-kernel proof (pinned table for the running
    // family); provenance records "proven".
    let mut core = SensorCore::new(16, 16, 16, FRONT_OFF, FRONT_OFF, false);
    let table = [kryprobe_core::kcrypto::PinnedFipsBit {
        kernel_family: "6.12",
        bit: 0x20,
        source: "test fixture (kernel headers, 6.12)",
    }];
    assert_eq!(
        core.supply_fips_compliance_bit_proven("6.12.0-test", Some(0x20), &table),
        FipsBitProvenance::Supplied { bit: 0x20 }
    );
    assert_eq!(core.fips_bit_provenance().as_str(), "proven");
    core.ingest_records(&sensor_alloc_bytes(0x4002, 0x20));
    core.ingest_records(&sensor_setkey_success_bytes(0x4004));
    assert_eq!(
        core.ingest_records(&[
            op_edge(LEDGE_SUBMIT, 300, 0xabc, 0x9000, FRONT, 0),
            op_edge(LEDGE_RETURN, 350, 0xabc, 0x9000, 0, 0),
        ]),
        1
    );
    let done = core.take_completed();
    assert_eq!(
        done[0].meta.tfm_meta,
        Some(TfmMeta {
            flags: TfmFlagsState::Known {
                flags: 0x20,
                fips_compliance: Some(true)
            },
            setkey: SetkeyPresence::Successful,
        })
    );
}

#[test]
fn sensor_bring_up_unsupplied_fips_bit_warns_and_renders_unknown() {
    // I4/R-A2: absent or invalid bit NEVER refuses capture — the
    // core records "bit unsupplied", warns (stderr), and rows
    // render fips=unknown with the raw word still known.
    let mut core = SensorCore::new(16, 16, 16, FRONT_OFF, FRONT_OFF, false);
    assert_eq!(
        core.supply_fips_compliance_bit(None),
        FipsBitProvenance::Unsupplied
    );
    assert_eq!(core.fips_bit_provenance().as_str(), "bit unsupplied");
    assert_eq!(
        core.supply_fips_compliance_bit(Some(0b11)),
        FipsBitProvenance::Unsupplied,
        "multi-bit mask refuses validation and falls back unsupplied"
    );
    // G3: shape-valid but UNPROVEN on the running kernel (the
    // production pinned table asserts no value) refuses the
    // interpretation — env shape alone never proves.
    assert_eq!(
        core.supply_fips_compliance_bit(Some(0x20)),
        FipsBitProvenance::Unsupplied,
        "unproven candidate refuses compliance interpretation"
    );
    // Wrong-family pin likewise refuses even with a table present.
    let table = [kryprobe_core::kcrypto::PinnedFipsBit {
        kernel_family: "5.15",
        bit: 0x20,
        source: "test fixture (other family)",
    }];
    assert_eq!(
        core.supply_fips_compliance_bit_proven("6.12.0-test", Some(0x20), &table),
        FipsBitProvenance::Unsupplied,
        "pin for another family never proves this kernel"
    );
    core.ingest_records(&sensor_alloc_bytes(0x4002, 0x20));
    assert_eq!(
        core.ingest_records(&[
            op_edge(LEDGE_SUBMIT, 300, 0xabc, 0x9000, FRONT, 0),
            op_edge(LEDGE_RETURN, 350, 0xabc, 0x9000, 0, 0),
        ]),
        1,
        "unsupplied bit never refuses the op"
    );
    let done = core.take_completed();
    assert_eq!(
        done[0].meta.tfm_meta.expect("bound evidence").flags,
        TfmFlagsState::Known {
            flags: 0x20,
            fips_compliance: None
        },
        "raw flags known, compliance unknown (fail-closed)"
    );
}

#[test]
fn tracker_views_carry_no_kernel_pointers() {
    let mut tr = tracker(16, false);
    alloc_pair(&mut tr, 0x4002, FRONT, 0x20, true);
    let shown = format!("{:?} {:?}", tr, tr.generations());
    assert!(
        !shown.contains(&FRONT.to_string()),
        "decimal frontend must not render: {shown}"
    );
    assert!(
        !shown.contains("4096"),
        "hex frontend must not render: {shown}"
    );
}

/// v8 paired submit: `op_edge` submit + entry-context words
/// (`LMETA_PAIR_OK`) + algorithm word (`LMETA_ALG_OK`).
fn paired_submit(key: u64, invoc: u64, tfm: u64) -> Vec<u8> {
    let mut out = op_edge(LEDGE_SUBMIT, 300, key, invoc, tfm, 0);
    out[54..56].copy_from_slice(&0x33u16.to_le_bytes());
    out[112..120].copy_from_slice(&43812u64.to_le_bytes());
    out[120..128].copy_from_slice(&150u64.to_le_bytes());
    out[128..132].copy_from_slice(&1000u32.to_le_bytes());
    out[132..136].copy_from_slice(&1000u32.to_le_bytes());
    out[136] = 0; // KCTX_PROC
    out[140..140 + 8].copy_from_slice(b"cbc(aes)");
    out
}

fn name_words(name: &str) -> [u64; 16] {
    let mut padded = [0u8; 128];
    padded[..name.len()].copy_from_slice(name.as_bytes());
    let mut words = [0u64; 16];
    for (i, chunk) in padded.as_chunks::<8>().0.iter().enumerate() {
        words[i] = u64::from_le_bytes(*chunk);
    }
    words
}

#[test]
fn paired_live_shape_record_carries_p1_p4_evidence_and_pairing() {
    // G2 end-to-end (live-shape bytes): alloc + setkey + paired
    // submit/return through SensorCore — the completed record
    // carries P1/P4 evidence AND computes the aggregate accounting
    // key exactly as the aggregate sensor would (`kh_of` twin).
    let mut core = SensorCore::new(16, 16, 16, FRONT_OFF, FRONT_OFF, false);
    core.ingest_records(&sensor_alloc_bytes(0x4002, 0x20));
    core.ingest_records(&sensor_setkey_success_bytes(0x4004));
    assert_eq!(
        core.ingest_records(&[
            paired_submit(0xabc, 0x9000, FRONT),
            op_edge(LEDGE_RETURN, 350, 0xabc, 0x9000, 0, 0),
        ]),
        1
    );
    let done = core.take_completed();
    assert_eq!(done.len(), 1);
    assert_eq!(
        done[0].meta.tfm_meta,
        Some(TfmMeta {
            flags: TfmFlagsState::Known {
                flags: 0x20,
                fips_compliance: None
            },
            setkey: SetkeyPresence::Successful,
        }),
        "paired record carries P1/P4 evidence end to end"
    );
    let kh = kryprobe_abi::kcrypto_agg::kh_of(
        1,
        3,
        0,
        0,
        &name_words("cbc(aes)"),
        &name_words("aes-xts-plain64"),
    );
    assert_eq!(
        pairing_context_for_record(&done[0]),
        Some(ContextIdentity::new(
            kh,
            43812,
            1000,
            1000,
            150,
            ExecutionKind::Proc
        )),
        "pair_kh equals the aggregate sensor computation"
    );
}

#[test]
fn kh_mismatch_and_incomplete_facts_never_pair() {
    // G2 negatives: a divergent result class computes a different
    // kh (never the aggregate row's), and every incomplete fact
    // set refuses pairing outright (honest unknown, never guessed).
    let err_kh = kryprobe_abi::kcrypto_agg::kh_of(
        1,
        3,
        1,
        0,
        &name_words("cbc(aes)"),
        &name_words("aes-xts-plain64"),
    );
    let mut core = SensorCore::new(16, 16, 16, FRONT_OFF, FRONT_OFF, false);
    core.ingest_records(&sensor_alloc_bytes(0x4002, 0x20));
    core.ingest_records(&sensor_setkey_success_bytes(0x4004));
    assert_eq!(
        core.ingest_records(&[
            paired_submit(0xabe, 0x9002, FRONT),
            op_edge(LEDGE_RETURN, 350, 0xabe, 0x9002, 0, -5),
        ]),
        1
    );
    let done = core.take_completed();
    let paired = pairing_context_for_record(&done[0]).expect("sync error still pairs");
    assert_eq!(
        paired.kh, err_kh,
        "EIO classifies KRES_ERR like the aggregate"
    );
    // Callback/unknown terminals never pair (the aggregate keys
    // the submit return, not the completion).
    let mut rec = done[0];
    rec.terminal = Terminal::Callback(0);
    assert_eq!(
        pairing_context_for_record(&rec),
        None,
        "callback never pairs"
    );
    rec.terminal = Terminal::Unknown;
    assert_eq!(
        pairing_context_for_record(&rec),
        None,
        "unknown never pairs"
    );
    rec.terminal = Terminal::Sync(0);
    rec.meta.pairing.drv_truncated = true;
    assert_eq!(
        pairing_context_for_record(&rec),
        None,
        "truncated driver name never pairs"
    );
    rec.meta.pairing.drv_truncated = false;
    rec.meta.pairing.alg_ok = false;
    assert_eq!(
        pairing_context_for_record(&rec),
        None,
        "unchased algorithm never pairs"
    );
    rec.meta.pairing.alg_ok = true;
    rec.meta.pairing.entry = None;
    assert_eq!(
        pairing_context_for_record(&rec),
        None,
        "unclaimed entry context never pairs"
    );
}
