// SPDX-License-Identifier: GPL-3.0-or-later
//! T07 transform-lifecycle suite: allocation entry/return capture +
//! generation assignment (T07.2), without privilege.
//!
//! Pins the tracker contract: alloc entry/return pairs join by the
//! BPF attempt token into opaque generations carrying requested/
//! selected provenance; ERR_PTR failures classify without a
//! generation; unknown tokens, resubmits, taint and twin drift
//! refuse loudly with counts; frontend pointers normalize to the
//! canonical base by the configured offset (checked).

use kryprobe_abi::kcrypto_lifecycle::{
    LEDGE_RETURN, LEDGE_SUBMIT, LEDGE_TAINTED, LTFM_MAGIC, LTFM_SITE_ALLOC_SK, LTFM_SITE_DESTROY,
    LTFM_SITE_SETAUTHSIZE, LTFM_SITE_SETKEY_AEAD, LTFM_SITE_SETKEY_SK, LTFM_TRUNCATED,
    LTFM_VERSION,
};
use kryprobe_privilege::kcrypto_lifecycle::tfm::{
    TfmDrop, TransformTracker, decode_tfm_record, normalize_frontend,
};

/// One 112-byte v1 `LTfm` record (little-endian twin of the ABI struct).
#[allow(clippy::too_many_arguments)]
fn tfm_bytes(
    edge: u8,
    site: u16,
    flags: u16,
    key: u64,
    ts_ns: u64,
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
    out[16..24].copy_from_slice(&ts_ns.to_le_bytes());
    out[24..28].copy_from_slice(&status.to_le_bytes());
    out[28..32].copy_from_slice(&aux.to_le_bytes());
    out[32..36].copy_from_slice(&aux2.to_le_bytes());
    out[40..48].copy_from_slice(&token.to_le_bytes());
    let n = name.len().min(64);
    out[48..48 + n].copy_from_slice(&name[..n]);
    out
}

fn alloc_entry(token: u64, name: &[u8], alg_type: u32, alg_mask: u32) -> Vec<u8> {
    tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_ALLOC_SK,
        0,
        0,
        100,
        0,
        alg_type,
        alg_mask,
        token,
        name,
    )
}

fn alloc_return_ok(token: u64, frontend: u64, drv: &[u8]) -> Vec<u8> {
    tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_ALLOC_SK,
        0,
        frontend,
        150,
        0,
        0,
        0,
        token,
        drv,
    )
}

fn alloc_return_err(token: u64, errno: i32) -> Vec<u8> {
    tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_ALLOC_SK,
        0,
        0,
        150,
        errno,
        0,
        0,
        token,
        b"",
    )
}

/// Destroy entry: frontend `mem` + refcount value/observed bit, empty
/// name (T07.3 twin: key admits ANY u64 — null/ERR classifies at the
/// join as a no-op release, never at decode).
fn destroy_entry(token: u64, mem: u64, refcnt: u32, observed: u32) -> Vec<u8> {
    tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_DESTROY,
        0,
        mem,
        100,
        0,
        refcnt,
        observed,
        token,
        b"",
    )
}

/// Destroy return: bare token (the call returns void — every other
/// word must be zero).
fn destroy_return(token: u64) -> Vec<u8> {
    tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_DESTROY,
        0,
        0,
        150,
        0,
        0,
        0,
        token,
        b"",
    )
}

/// Config entry: frontend + length scalar, empty name (T07.4 twin:
/// key admits ANY u64 — null classifies at the join as unlinked,
/// never at decode; aux is the key length / authsize).
fn config_entry(site: u16, token: u64, frontend: u64, len: u32) -> Vec<u8> {
    tfm_bytes(LEDGE_SUBMIT, site, 0, frontend, 100, 0, len, 0, token, b"")
}

/// Config return: errno + token only (every other word zero — the
/// join replays the parked entry).
fn config_return(site: u16, token: u64, errno: i32) -> Vec<u8> {
    tfm_bytes(LEDGE_RETURN, site, 0, 0, 150, errno, 0, 0, token, b"")
}

#[test]
fn alloc_pair_assigns_generation_with_provenance() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    assert!(
        tracker
            .feed(&alloc_entry(2, b"kxcipher", 0x05, 0x8f))
            .is_empty(),
        "entry emits no generation yet"
    );
    tracker.feed(&alloc_return_ok(
        2,
        0xFFFF_8880_0000_1000,
        b"kxcipher-sync-t07a",
    ));
    let generations = tracker.generations();
    assert_eq!(generations.len(), 1, "one generation assigned");
    let generation = &generations[0];
    assert_eq!(generation.id, 1, "first opaque id");
    assert_eq!(generation.req_name, "kxcipher", "requested name preserved");
    assert_eq!(generation.alg_type, 0x05, "type provenance");
    assert_eq!(generation.alg_mask, 0x8f, "mask provenance");
    assert_eq!(
        generation.drv_name, "kxcipher-sync-t07a",
        "selected driver preserved"
    );
    assert!(!generation.name_truncated, "short name intact");
    assert_eq!(tracker.stats().completed, 1, "one paired return");
}

#[test]
fn alloc_failure_records_no_generation() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_entry(2, b"kxcipher-no-such", 0, 0));
    tracker.feed(&alloc_return_err(2, -2));
    assert!(
        tracker.generations().is_empty(),
        "ERR_PTR assigns no generation"
    );
    assert_eq!(tracker.stats().failed_allocs, 1, "failure counted");
    assert_eq!(tracker.stats().completed, 1, "attempt consumed");
    // The attempt is gone: a late second return for it refuses.
    tracker.feed(&alloc_return_err(2, -2));
    assert_eq!(tracker.stats().unknown_returns, 1, "no double completion");
}

#[test]
fn return_without_entry_refuses() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv"));
    assert!(tracker.generations().is_empty(), "no phantom generation");
    assert_eq!(tracker.stats().unknown_returns, 1, "unknown token counted");
}

#[test]
fn resubmit_keeps_first() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_entry(2, b"first", 0, 0));
    tracker.feed(&alloc_entry(2, b"second", 0, 0));
    assert_eq!(tracker.stats().submit_refused, 1, "resubmit refused");
    tracker.feed(&alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv"));
    let generations = tracker.generations();
    assert_eq!(generations.len(), 1);
    assert_eq!(generations[0].req_name, "first", "first entry stands");
}

#[test]
fn tainted_edges_refuse_quietly() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let mut entry = alloc_entry(2, b"kxcipher", 0, 0);
    entry[6] = LEDGE_TAINTED as u8;
    tracker.feed(&entry);
    let mut ret = alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv");
    ret[6] = LEDGE_TAINTED as u8;
    // Tainted edges name no token: zero it like honest BPF.
    ret[40..48].copy_from_slice(&0u64.to_le_bytes());
    tracker.feed(&ret);
    assert!(tracker.generations().is_empty(), "taint disturbs nothing");
    assert_eq!(tracker.stats().tainted_refused, 2, "both taints counted");
}

#[test]
fn a_full_pending_table_gives_up_its_oldest_attempt() {
    let mut tracker = TransformTracker::new(1, 8, 8, true);
    tracker.feed(&alloc_entry(2, b"first", 0, 0));
    tracker.feed(&alloc_entry(4, b"second", 0, 0));
    assert_eq!(tracker.stats().table_full, 1, "overflow counted");
    // The attempt that was given up never pairs.
    tracker.feed(&alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv"));
    assert_eq!(tracker.stats().unknown_returns, 1);
    assert_eq!(tracker.generations().len(), 0, "no phantom");
    tracker.feed(&alloc_return_ok(4, 0xFFFF_8880_0000_2000, b"drv"));
    let generations = tracker.generations();
    assert_eq!(generations.len(), 1);
    assert_eq!(generations[0].req_name, "second");
}

#[test]
fn lost_returns_do_not_end_transform_tracking() {
    // A full ring loses returns. Their entries used to fill the table for
    // good, and every later transform went unobserved.
    let mut tracker = TransformTracker::new(8, 8, 8, true);
    for token in 1..=100 {
        tracker.feed(&alloc_entry(2 * token, b"lost", 0, 0));
    }
    tracker.feed(&alloc_entry(1000, b"seen", 0, 0));
    tracker.feed(&alloc_return_ok(1000, 0xFFFF_8880_0000_1000, b"drv"));
    let generations = tracker.generations();
    assert_eq!(generations.len(), 1);
    assert_eq!(generations[0].req_name, "seen");
    // Every lost attempt is counted once, given up early or at the end.
    tracker.finish();
    let stats = tracker.stats();
    assert_eq!(stats.table_full + stats.unfinished, 100);
}

#[test]
fn overlong_name_truncates_with_flag() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let mut long = vec![b'a'; 63];
    long.extend_from_slice(b"extra-that-does-not-fit");
    let mut entry = alloc_entry(2, &long, 0, 0);
    // Only 63 bytes + NUL fit the 64-byte field; BPF flags truncation.
    entry[48 + 63] = 0;
    entry[6] = LTFM_TRUNCATED as u8;
    tracker.feed(&entry);
    tracker.feed(&alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv"));
    let generations = tracker.generations();
    assert_eq!(generations.len(), 1, "truncated still assigns");
    assert_eq!(generations[0].req_name.len(), 63, "bound kept");
    assert!(generations[0].name_truncated, "truncation flagged");
}

#[test]
fn normalize_frontend_adds_offset_checked() {
    assert_eq!(normalize_frontend(0x1000, 4), Some(0x1004));
    assert_eq!(normalize_frontend(0x1000, 0), Some(0x1000));
    assert_eq!(
        normalize_frontend(u64::MAX, 4),
        None,
        "wrapping offset refuses"
    );
}

#[test]
fn twin_bad_magic_and_version_refuse() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let mut bad_magic = alloc_entry(2, b"kxcipher", 0, 0);
    bad_magic[0] = 0x00;
    tracker.feed(&bad_magic);
    let mut bad_version = alloc_entry(2, b"kxcipher", 0, 0);
    bad_version[2] = 0x7f;
    tracker.feed(&bad_version);
    assert_eq!(tracker.stats().bad_records, 2, "both counted");
    assert!(tracker.generations().is_empty(), "nothing admitted");
}

#[test]
fn twin_bad_site_refuses() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&tfm_bytes(
        LEDGE_SUBMIT,
        99,
        0,
        0,
        100,
        0,
        0,
        0,
        2,
        b"kxcipher",
    ));
    assert_eq!(tracker.stats().bad_records, 1, "garbage site counted");
}

#[test]
fn twin_key_rules_refuse() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    // Entry carries no pointer yet: nonzero is drift.
    let mut entry_key = alloc_entry(2, b"kxcipher", 0, 0);
    entry_key[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
    tracker.feed(&entry_key);
    // Success names a tfm: null is drift.
    tracker.feed(&alloc_return_ok(4, 0, b"drv"));
    // Failure names nothing: a pointer is drift.
    let mut fail_key = alloc_return_err(6, -2);
    fail_key[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
    tracker.feed(&fail_key);
    assert_eq!(tracker.stats().bad_records, 3, "all three counted");
}

#[test]
fn twin_destroy_halves_decode() {
    // T07.3: the destroy site decodes — entry admits any key
    // (frontend, incl. 0/ERR classified later as a no-op release)
    // with the refcount value/observed bit; the bare return carries
    // the token only.
    let raw = decode_tfm_record(&destroy_entry(2, 0xFFFF_8880_0000_1000, 1, 1))
        .expect("destroy entry decodes");
    assert_eq!(raw.key, 0xFFFF_8880_0000_1000);
    assert_eq!((raw.aux, raw.aux2), (1, 1));
    assert_eq!(raw.site, LTFM_SITE_DESTROY);
    let raw = decode_tfm_record(&destroy_entry(4, 0, 0, 0)).expect("null-mem entry decodes");
    assert_eq!(raw.key, 0);
    let raw = decode_tfm_record(&destroy_return(2)).expect("destroy return decodes");
    assert_eq!(raw.key, 0);
    assert_eq!(raw.status, 0);
}

#[test]
fn twin_destroy_drift_refuses() {
    // Entry status is always 0 (the call returns void — there is no
    // status to snapshot at entry either).
    let mut bad = destroy_entry(2, 0x1000, 1, 1);
    bad[24..28].copy_from_slice(&(-2i32).to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadDestroyStatus),
        "entry status refused"
    );
    // Entry aux2 carries ONLY the observed bit.
    let mut bad = destroy_entry(2, 0x1000, 1, 1);
    bad[32..36].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadDestroyAux2),
        "entry aux2 beyond observed refused"
    );
    // Destroy halves carry no name, ever.
    let mut bad = destroy_entry(2, 0x1000, 1, 1);
    bad[48] = b'x';
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadName),
        "entry name refused"
    );
    let mut bad = destroy_return(2);
    bad[48] = b'x';
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadName),
        "return name refused"
    );
    // The bare return: nonzero key/aux/aux2/status are all drift
    // (the void call reports nothing — the token joins the entry).
    let mut bad = destroy_return(2);
    bad[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadDestroyKey),
        "return key refused"
    );
    let mut bad = destroy_return(2);
    bad[28..32].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadDestroyAux),
        "return aux refused"
    );
    let mut bad = destroy_return(2);
    bad[32..36].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadDestroyAux),
        "return aux2 refused"
    );
    let mut bad = destroy_return(2);
    bad[24..28].copy_from_slice(&(-2i32).to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadDestroyStatus),
        "return status refused"
    );
}

#[test]
fn twin_reserved_pad_refuses() {
    // T07-10: bytes 36–39 are the emitter-zeroed alignment pad — a
    // changed reserved word is wire drift on every half.
    let mut bad = alloc_entry(7, b"aes", 0, 0);
    bad[36] = 1;
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadReserved),
        "alloc entry pad refused"
    );
    let mut bad = alloc_return_ok(7, 0x1008, b"aes-generic");
    bad[39] = 0xFF;
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadReserved),
        "alloc return pad refused"
    );
    let mut bad = destroy_entry(2, 0x1000, 1, 1);
    bad[37] = 1;
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadReserved),
        "destroy entry pad refused"
    );
}

#[test]
fn first_seen_admits_unknown_generation() {
    // T07.3: an op-first transform (allocated before attach) admits
    // with EMPTY creation provenance — unknown, never fabricated —
    // flagged first-seen so consumers distinguish it from "saw the
    // alloc, name unreadable". A second sighting of the same base
    // admits nothing (one lifetime, one id). T07-04/F05: the
    // submit's runtime-selected driver rides along (selected
    // metadata captured; allocation/requested name stay unknown).
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    assert_eq!(
        tracker.admit_first_seen(f1, "aes-generic", false, false),
        Some(1)
    );
    assert_eq!(
        tracker.admit_first_seen(f1, "other", true, false),
        None,
        "no duplicate"
    );
    let gens = tracker.generations();
    assert_eq!(gens.len(), 1);
    assert!(gens[0].first_seen);
    assert_eq!(gens[0].req_name, "");
    assert_eq!(gens[0].drv_name, "aes-generic", "selected driver captured");
    assert!(!gens[0].drv_truncated, "unclipped submit reads complete");
    assert_eq!((gens[0].alg_type, gens[0].alg_mask), (0, 0));
    assert!(!gens[0].retired && !gens[0].ambiguous);
}

#[test]
fn first_seen_zero_link_counts_unlinked() {
    // T07.3: a 0 tfm word (unreadable request link) admits nothing
    // and counts `unlinked_ops` — a sensor-truth gap, never silent.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    assert_eq!(tracker.admit_first_seen(0, "", false, false), None);
    assert_eq!(tracker.stats().unlinked_ops, 1);
    assert!(tracker.generations().is_empty());
    // T07-R3-01: the zero-word op is an identity gap (a real
    // operation with no admitted generation) — exactness voids.
    assert!(!tracker.reuse_exact(), "unlinked op voids exact reuse");
}

#[test]
fn destroy_final_free_retires() {
    // T07.3: refcount 1 + observed at destroy entry proves the dec
    // freed under EITHER historical semantic (observer rule) — the
    // generation retires and leaves the live table.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0x05, 0x8f));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 1, 1));
    tracker.feed(&destroy_return(4));
    let gens = tracker.generations();
    assert_eq!(gens.len(), 1);
    assert!(gens[0].retired, "proved final-free retires");
    assert!(!gens[0].ambiguous);
    assert_eq!(tracker.stats().releases, 1);
    assert_eq!(tracker.stats().retired, 1);
    assert!(tracker.reuse_exact(), "no ambiguity anywhere");
}

#[test]
fn destroy_retained_refcount_marks_ambiguous() {
    // T07.3: refcount > 1 proves the destroy did NOT free — but a
    // LATER destroy may still free it, so the generation stays live
    // AND flags ambiguous (its eventual end is no longer exactly
    // knowable from this edge alone... it stays live so the final
    // destroy still joins and retires it).
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 3, 1));
    tracker.feed(&destroy_return(4));
    let gens = tracker.generations();
    assert!(!gens[0].retired, "retained destroy never retires");
    assert!(gens[0].ambiguous, "uncertain end flags ambiguity");
    assert_eq!(tracker.stats().ambiguous_releases, 1);
    assert!(!tracker.reuse_exact(), "ambiguity disables exact reuse");
    // The final destroy still joins (live) and retires it — the
    // ambiguity flag survives (history is history).
    tracker.feed(&destroy_entry(6, f1 + 8, 1, 1));
    tracker.feed(&destroy_return(6));
    let gens = tracker.generations();
    assert!(gens[0].retired && gens[0].ambiguous);
}

#[test]
fn destroy_unobserved_refcount_marks_ambiguous() {
    // T07.3: unreadable refcount (faulted read, null tfm) proves
    // nothing — ambiguity, never a retire, never a no-op.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 0, 0));
    tracker.feed(&destroy_return(4));
    let gens = tracker.generations();
    assert!(!gens[0].retired && gens[0].ambiguous);
    assert_eq!(tracker.stats().ambiguous_releases, 1);
}

#[test]
fn destroy_zero_refcount_is_impossible_input() {
    // T07.3: refcount 0 at destroy entry is impossible on a live
    // transform (use-after-free already) — fail closed into
    // ambiguity, never a retire.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 0, 1));
    tracker.feed(&destroy_return(4));
    let gens = tracker.generations();
    assert!(!gens[0].retired && gens[0].ambiguous);
}

#[test]
fn destroy_null_and_err_mem_are_noop_releases() {
    // T07.3: `crypto_destroy_tfm` returns early on IS_ERR_OR_NULL
    // (no dec-test, no free) — counted, disturb nothing.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, 0, 0, 0));
    tracker.feed(&destroy_return(4));
    tracker.feed(&destroy_entry(6, 0xFFFF_FFFF_FFFF_FFFE, 0, 0));
    tracker.feed(&destroy_return(6));
    assert_eq!(tracker.stats().noop_releases, 2);
    assert_eq!(tracker.stats().releases, 2, "no-ops still complete");
    assert!(!tracker.generations()[0].retired);
}

#[test]
fn destroy_unknown_base_counts() {
    // T07.3: a release for a never-admitted base (missed alloc AND
    // missed ops, or a foreign transform) counts — never a phantom
    // generation, never a retire of thin air.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&destroy_entry(2, 0xFFFF_8880_0000_1000, 1, 1));
    tracker.feed(&destroy_return(2));
    assert_eq!(tracker.stats().unknown_releases, 1);
    assert_eq!(tracker.stats().colliding_releases, 0);
    assert!(tracker.generations().is_empty());
    // T07-R3-02: the no-occupant case stays verdict-neutral
    // inventory (consistent with out-of-boundary digest traffic) —
    // exactness stands.
    assert!(tracker.reuse_exact(), "plain inventory keeps exactness");
}

#[test]
fn destroy_always_final_mode_retires_unconditionally() {
    // T07.3: on kernels without `crypto_tfm.refcnt` (7.2+) every
    // observed destroy retires — the field's absence IS the proof
    // (unconditional destroy), not a gap.
    let mut tracker = TransformTracker::new(16, 8, 8, false);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 0, 0));
    tracker.feed(&destroy_return(4));
    assert!(tracker.generations()[0].retired);
    assert_eq!(tracker.stats().retired, 1);
    assert!(tracker.reuse_exact());
}

#[test]
fn alloc_after_proved_retire_assigns_fresh_id() {
    // Rapid address reuse must NOT merge object lifetimes (plan
    // line 29): same frontend after a proved final-free is a new
    // lifetime with a fresh id — exact, since both ends are proved.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0x05, 0x8f));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 1, 1));
    tracker.feed(&destroy_return(4));
    tracker.feed(&alloc_entry(6, b"kxcipher", 0x05, 0x8f));
    tracker.feed(&alloc_return_ok(6, f1, b"drv"));
    let gens = tracker.generations();
    assert_eq!(gens.len(), 2);
    assert_eq!((gens[0].id, gens[1].id), (1, 2), "fresh id, never merged");
    assert!(gens[0].retired && !gens[1].retired);
    assert!(tracker.reuse_exact(), "proved ends keep reuse exact");
}

#[test]
fn alloc_for_live_base_forces_retire_as_ambiguous() {
    // A new alloc at a LIVE base means the old lifetime ended
    // unobserved (missed free): the old generation forced-retires
    // as ambiguous (never kept live — a stale destroy must not
    // merge lifetimes), the new one takes the base fresh.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"first", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&alloc_entry(4, b"second", 0, 0));
    tracker.feed(&alloc_return_ok(4, f1, b"drv"));
    let gens = tracker.generations();
    assert_eq!(gens.len(), 2);
    assert_eq!(gens[0].req_name, "first");
    assert!(gens[0].retired && gens[0].ambiguous, "forced ambiguous");
    assert_eq!(gens[1].req_name, "second");
    assert!(!gens[1].retired && !gens[1].ambiguous);
    assert_eq!(tracker.stats().forced_retires, 1);
    assert!(!tracker.reuse_exact());
}

#[test]
fn twin_config_halves_decode_per_site() {
    // T07.4: all three config sites decode — entry admits any key
    // (frontend, incl. 0 classified later as unlinked) with the
    // length scalar in aux; the errno return carries status +
    // token only.
    for site in [
        LTFM_SITE_SETKEY_SK,
        LTFM_SITE_SETAUTHSIZE,
        LTFM_SITE_SETKEY_AEAD,
    ] {
        let raw = decode_tfm_record(&config_entry(site, 2, 0xFFFF_8880_0000_1000, 32))
            .expect("config entry decodes");
        assert_eq!(raw.key, 0xFFFF_8880_0000_1000);
        assert_eq!((raw.aux, raw.aux2), (32, 0));
        assert_eq!(raw.site, site);
        let raw = decode_tfm_record(&config_entry(site, 4, 0, 16)).expect("null-key entry decodes");
        assert_eq!(raw.key, 0);
        let raw = decode_tfm_record(&config_return(site, 2, 0)).expect("config return decodes");
        assert_eq!((raw.key, raw.status), (0, 0));
        let raw = decode_tfm_record(&config_return(site, 2, -22)).expect("errno return decodes");
        assert_eq!(raw.status, -22);
    }
}

#[test]
fn twin_config_drift_refuses() {
    // Entry status is always 0 (the errno exists only at return).
    let mut bad = config_entry(LTFM_SITE_SETKEY_SK, 2, 0x1000, 32);
    bad[24..28].copy_from_slice(&(-2i32).to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadConfigStatus),
        "entry status refused"
    );
    // Entry aux2 is always 0 (no second scalar on this path).
    let mut bad = config_entry(LTFM_SITE_SETKEY_SK, 2, 0x1000, 32);
    bad[32..36].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadConfigAux2),
        "entry aux2 refused"
    );
    // Config halves carry no name, ever.
    let mut bad = config_entry(LTFM_SITE_SETKEY_SK, 2, 0x1000, 32);
    bad[48] = b'x';
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadName),
        "entry name refused"
    );
    // The errno return carries the token only: nonzero key refuses.
    let mut bad = config_return(LTFM_SITE_SETKEY_SK, 2, 0);
    bad[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadConfigKey),
        "return key refused"
    );
    // Return aux/aux2 are always 0 (the length lives on the entry).
    let mut bad = config_return(LTFM_SITE_SETKEY_SK, 2, 0);
    bad[28..32].copy_from_slice(&32u32.to_le_bytes());
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadConfigAux),
        "return aux refused"
    );
    let mut bad = config_return(LTFM_SITE_SETKEY_SK, 2, 0);
    bad[48] = b'x';
    assert_eq!(
        decode_tfm_record(&bad),
        Err(TfmDrop::BadName),
        "return name refused"
    );
}

#[test]
fn twin_config_unrecognized_status_is_truth_not_drift() {
    // A positive or out-of-range status still decodes: only 0
    // means success, everything else is a recorded failure — a
    // weird kernel return is truth, never twin drift.
    let raw = decode_tfm_record(&config_return(LTFM_SITE_SETKEY_SK, 2, 1))
        .expect("positive status decodes");
    assert_eq!(raw.status, 1);
    let raw = decode_tfm_record(&config_return(LTFM_SITE_SETKEY_SK, 2, -5000))
        .expect("out-of-range errno decodes");
    assert_eq!(raw.status, -5000);
}

#[test]
fn config_success_bumps_epoch_and_records() {
    // T07.4: a joined success records site/len/errno and bumps the
    // generation's epoch — one keying era per success.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0x05, 0x8f));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 4, 0));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 6, f1, 16));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 6, 0));
    let gens = tracker.generations();
    assert_eq!(gens.len(), 1);
    assert_eq!(gens[0].epoch, 2, "one bump per success");
    assert_eq!(gens[0].configs, 2);
    assert_eq!(gens[0].last_config_site, LTFM_SITE_SETKEY_SK);
    assert_eq!(gens[0].last_config_len, 16);
    assert_eq!(gens[0].last_config_errno, 0);
    assert_eq!(tracker.stats().configs_joined, 2);
    assert_eq!(tracker.stats().configs_failed, 0);
}

#[test]
fn config_failure_records_without_bump() {
    // A failed rekey changes no kernel state: the attempt records
    // (site/len/errno) but the epoch stands — one era, not two.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 4, 0));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 6, f1, 5));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 6, -22));
    let gens = tracker.generations();
    assert_eq!(gens[0].epoch, 1, "failure never bumps");
    assert_eq!(gens[0].configs, 2, "failure still records");
    assert_eq!(gens[0].last_config_len, 5);
    assert_eq!(gens[0].last_config_errno, -22);
    assert_eq!(tracker.stats().configs_joined, 2);
    assert_eq!(tracker.stats().configs_failed, 1);
}

#[test]
fn config_unknown_base_admits_first_seen() {
    // A config edge observes a live transform like an op edge:
    // unknown bases admit first-seen with EMPTY provenance, and
    // the success bumps the fresh generation's epoch.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&config_entry(LTFM_SITE_SETAUTHSIZE, 2, f1, 16));
    tracker.feed(&config_return(LTFM_SITE_SETAUTHSIZE, 2, 0));
    let gens = tracker.generations();
    assert_eq!(gens.len(), 1);
    assert!(gens[0].first_seen);
    assert!(gens[0].req_name.is_empty(), "no fabricated provenance");
    assert_eq!(gens[0].epoch, 1);
    assert_eq!(gens[0].last_config_site, LTFM_SITE_SETAUTHSIZE);
}

#[test]
fn config_null_key_is_unlinked() {
    // A null frontend names no transform: the pair joins (the
    // attempt was real) but attributes nothing — counted, never
    // a phantom generation.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 2, 0, 32));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 2, 0));
    assert!(tracker.generations().is_empty());
    assert_eq!(tracker.stats().configs_joined, 1);
    assert_eq!(tracker.stats().config_unlinked, 1);
}

#[test]
fn config_cross_site_return_refuses_with_entry_kept() {
    // A setauthsize return for a parked setkey-sk token is twin-
    // valid halves with the wrong pairing: refused, entry kept,
    // and the true return still pairs.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32));
    tracker.feed(&config_return(LTFM_SITE_SETAUTHSIZE, 4, 0));
    assert_eq!(tracker.stats().mismatched_returns, 1);
    assert_eq!(tracker.stats().configs_joined, 0);
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 4, 0));
    assert_eq!(tracker.stats().configs_joined, 1);
    assert_eq!(tracker.generations()[0].epoch, 1);
}

#[test]
fn destroy_return_after_realloc_retires_nothing() {
    // R1/T07-01: the kernel frees before `crypto_destroy_tfm`
    // returns, so another CPU can reallocate the address between
    // the entry and the return. The old return must NOT retire the
    // new lifetime: it counts stale, the new id stays live, and
    // the forced retire on the realloc already voided reuse_exact.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 1, 1));
    // Realloc lands before the old destroy returns: forced retire.
    tracker.feed(&alloc_entry(6, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(6, f1, b"drv"));
    assert_eq!(tracker.stats().forced_retires, 1);
    tracker.feed(&destroy_return(4));
    assert_eq!(tracker.stats().stale_releases, 1, "old return goes stale");
    assert_eq!(tracker.stats().retired, 0, "nothing proved final");
    let gens = tracker.generations();
    assert_eq!(gens.len(), 2);
    assert!(gens[0].retired && gens[0].ambiguous, "forced old lifetime");
    assert!(!gens[1].retired, "new lifetime stays live");
    assert!(!tracker.reuse_exact(), "forced retire voids exactness");
}

#[test]
fn destroy_entry_unmapped_then_live_refuses() {
    // The entry observed no live lifetime; a base that became live
    // between the halves leaves the destroy's true target
    // unknowable (ring order is not kernel order) — the return
    // counts COLLIDING (T07-R3-02: indeterminate identity evidence
    // at an in-boundary live base, never digest inventory) and
    // touches nothing.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&destroy_entry(2, f1 + 8, 1, 1));
    tracker.feed(&alloc_entry(4, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(4, f1, b"drv"));
    tracker.feed(&destroy_return(2));
    assert_eq!(tracker.stats().colliding_releases, 1);
    assert_eq!(tracker.stats().unknown_releases, 0);
    assert_eq!(tracker.stats().retired, 0);
    assert!(!tracker.generations()[0].retired, "newcomer untouched");
    assert!(
        !tracker.reuse_exact(),
        "colliding destroy voids exact reuse"
    );
}

#[test]
fn overlapping_destroy_second_return_goes_stale() {
    // Two destroys overlap on one lifetime (double destroy): the
    // first return retires it proved; the second return finds its
    // bound generation gone and counts stale — never unknown (it
    // HAD entry evidence) and never a second retire.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 1, 1));
    tracker.feed(&destroy_entry(6, f1 + 8, 1, 1));
    tracker.feed(&destroy_return(4));
    assert_eq!(tracker.stats().retired, 1);
    tracker.feed(&destroy_return(6));
    assert_eq!(tracker.stats().stale_releases, 1);
    assert_eq!(tracker.stats().unknown_releases, 0);
    assert_eq!(tracker.stats().retired, 1, "retired exactly once");
}

#[test]
fn config_return_after_realloc_unlinks() {
    // Config twin of the destroy interleaving: a setkey straddling
    // a reuse must never bump the new lifetime's epoch.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32));
    tracker.feed(&alloc_entry(6, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(6, f1, b"drv"));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 4, 0));
    assert_eq!(tracker.stats().config_unlinked, 1);
    let gens = tracker.generations();
    assert_eq!(gens[1].epoch, 0, "newcomer epoch untouched");
    assert_eq!(gens[1].configs, 0, "newcomer configs untouched");
}

#[test]
fn config_entry_unmapped_then_live_unlinks() {
    // Unbound config whose base became live between the halves:
    // first-seen admission is refused (the entry observed no live
    // lifetime and the base is taken) — unlinked, never merged.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 2, f1, 32));
    tracker.feed(&alloc_entry(4, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(4, f1, b"drv"));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 2, 0));
    assert_eq!(tracker.stats().config_unlinked, 1);
    assert_eq!(tracker.generations().len(), 1, "no phantom admission");
    assert_eq!(tracker.generations()[0].epoch, 0);
}

#[test]
fn config_after_retire_admits_fresh_never_merges() {
    // The retired lifetime ended proved; a later config on the
    // same base is a NEW lifetime (base→single-live-id holds —
    // the tombstone keeps its epoch, the fresh id starts at 0
    // before its own success bumps it).
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 4, 0));
    tracker.feed(&destroy_entry(6, f1 + 8, 1, 1));
    tracker.feed(&destroy_return(6));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 8, f1, 16));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 8, 0));
    let gens = tracker.generations();
    assert_eq!(gens.len(), 2);
    assert!(gens[0].retired);
    assert_eq!(gens[0].epoch, 1, "tombstone keeps its epoch");
    assert_eq!(gens[1].id, 2, "fresh id, never merged");
    assert!(gens[1].first_seen);
    assert_eq!(gens[1].epoch, 1, "its own success bumps it");
    // T07-02: the fresh lifetime's creation boundary was never
    // observed (config-admitted) — chaining is no longer exactly
    // provable, so exact reuse voids even though both ends here
    // are proved.
    assert_eq!(tracker.stats().unobserved_boundary, 1);
    assert!(
        !tracker.reuse_exact(),
        "unobserved creation voids exact reuse"
    );
}

#[test]
fn config_on_first_seen_flags_uncertain_identity() {
    // T07-02 attack shape: an AEAD lifetime (alloc unhooked — the
    // creation boundary is never observable) admitted first-seen;
    // a missed final-free, an address reuse, and a config for the
    // NEW lifetime all land on the OLD id. The epoch bump is
    // best-effort AND the uncertainty is counted — F06 partial,
    // never a confident old identity.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.admit_first_seen(f1, "", false, false);
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_AEAD, 2, f1, 16));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_AEAD, 2, 0));
    let gens = tracker.generations();
    assert_eq!(gens.len(), 1);
    assert!(gens[0].first_seen);
    assert_eq!(gens[0].epoch, 1, "best-effort attribution bumps");
    assert_eq!(tracker.stats().unobserved_boundary, 1);
    assert!(
        !tracker.reuse_exact(),
        "config on unobserved creation voids exactness"
    );
}

#[test]
fn exactness_voids_at_admission_and_on_identity_refusals() {
    // R2-01/T07-R2-03: exactness is cumulative from the FIRST
    // uncertainty — an op-only first-seen admission voids WITHOUT
    // any later config (the creation boundary is unobserved at
    // the admitting edge), and every identity-affecting refusal
    // voids too (a corrupt/unpaired/unjoinable/crossed record can
    // hide a boundary). Fresh tracker per arm: the counters are
    // session-cumulative by design.
    let f1 = 0xFFFF_8880_0000_1000u64;
    // Arm 1: op-only first-seen — no config, no destroy, just the
    // admitting op. Exactness voids at admission.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    assert!(tracker.reuse_exact(), "clean tracker starts exact");
    tracker.admit_first_seen(f1, "aesni", false, false);
    assert_eq!(tracker.stats().unobserved_boundary, 1);
    assert!(
        !tracker.reuse_exact(),
        "op-only admission voids exactness with no config"
    );
    // Arm 2: malformed destroy half (wire drift) voids.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let mut bad = destroy_entry(2, f1, 1, 1);
    bad[37] = 1;
    tracker.feed(&bad);
    assert_eq!(tracker.stats().bad_records, 1);
    assert!(!tracker.reuse_exact(), "corrupt record voids exactness");
    // Arm 3: unpaired (tainted) edge voids.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let mut entry = alloc_entry(2, b"kxcipher", 0, 0);
    entry[6] = LEDGE_TAINTED as u8;
    tracker.feed(&entry);
    assert_eq!(tracker.stats().tainted_refused, 1);
    assert!(!tracker.reuse_exact(), "unpaired edge voids exactness");
    // Arm 4: return for an unknown token (missed/pre-attach entry)
    // voids — the attempt's start boundary went unobserved.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    assert_eq!(tracker.stats().unknown_returns, 1);
    assert!(!tracker.reuse_exact(), "unjoinable return voids exactness");
    // Arm 5: cross-site return voids even though the true return
    // still pairs — the crossed half is corruption evidence.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32));
    tracker.feed(&config_return(LTFM_SITE_SETAUTHSIZE, 4, 0));
    assert_eq!(tracker.stats().mismatched_returns, 1);
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 4, 0));
    assert_eq!(tracker.stats().configs_joined, 1, "true pair lands");
    assert!(!tracker.reuse_exact(), "cross-site return voids exactness");
}

#[test]
fn finish_dangling_destroy_marks_live_bound_ambiguous() {
    // T07-06: a destroy entry whose return never arrives leaves
    // its end unknown — the still-live bound generation flags
    // ambiguous (stays live, end unproven) and exact reuse voids.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 1, 1));
    assert!(tracker.reuse_exact(), "exact before the close");
    tracker.finish();
    assert_eq!(tracker.stats().unfinished, 1);
    assert_eq!(tracker.stats().ambiguous_releases, 1);
    let gens = tracker.generations();
    assert!(!gens[0].retired, "unproven end never retires");
    assert!(gens[0].ambiguous, "unknown end flags ambiguity");
    assert!(!tracker.reuse_exact(), "dangling destroy voids exactness");
    // The late return finds no attempt — unknown, never joined.
    tracker.feed(&destroy_return(4));
    assert_eq!(tracker.stats().unknown_returns, 1);
    assert!(!tracker.generations()[0].retired);
}

#[test]
fn finish_dangling_destroy_after_proved_end_counts_only() {
    // T07-06 mirror: a second overlapping destroy still pending
    // when the first already retired the generation — the proved
    // end stands (no ambiguity), the dangling attempt counts.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&destroy_entry(4, f1 + 8, 1, 1));
    tracker.feed(&destroy_entry(6, f1 + 8, 1, 1));
    tracker.feed(&destroy_return(4));
    assert!(tracker.generations()[0].retired);
    tracker.finish();
    assert_eq!(tracker.stats().unfinished, 1);
    assert_eq!(tracker.stats().ambiguous_releases, 0);
    assert!(
        !tracker.generations()[0].ambiguous,
        "proved end keeps the generation clean"
    );
    assert!(
        !tracker.reuse_exact(),
        "the unfinished attempt still voids session exactness"
    );
}

#[test]
fn finish_dangling_alloc_and_config_count_without_taint() {
    // T07-06: dangling alloc/config attempts finalize as unknown
    // outcomes — counted, but no generation exists to taint (alloc)
    // and lifetime boundaries are unaffected (config excludes the
    // unknown change from the epoch).
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32));
    tracker.feed(&alloc_entry(6, b"other", 0, 0));
    tracker.finish();
    assert_eq!(tracker.stats().unfinished, 2);
    assert_eq!(tracker.stats().ambiguous_releases, 0);
    let gens = tracker.generations();
    assert_eq!(gens.len(), 1, "dangling alloc assigns nothing");
    assert_eq!(gens[0].configs, 0, "unknown config excluded");
    assert_eq!(gens[0].epoch, 0);
    assert!(!tracker.reuse_exact(), "unfinished close voids exactness");
}

#[test]
fn cross_site_halves_refuse_as_mismatched() {
    // Twin-valid halves from different sites never pair: a destroy
    // return for an alloc token (and vice versa) refuses WITHOUT
    // consuming the parked entry (the true return still pairs).
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_DESTROY,
        0,
        0,
        150,
        0,
        0,
        0,
        2,
        b"",
    ));
    assert_eq!(tracker.stats().mismatched_returns, 1);
    assert_eq!(tracker.stats().completed, 0, "entry unconsumed");
    // The true alloc return still pairs afterwards.
    tracker.feed(&alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv"));
    assert_eq!(tracker.generations().len(), 1);
}

#[test]
fn d4_live_cap_refuses_new_generations() {
    // D4: the live table is bounded — a success completion past the
    // cap consumes the attempt but assigns nothing (failures never
    // needed a slot, so the refusal lands at completion, not entry).
    let mut tracker = TransformTracker::new(2, 8, 8, true);
    for (token, base) in [(2u64, 0x1000u64), (4, 0x2000)] {
        tracker.feed(&alloc_entry(token, b"k", 0, 0));
        tracker.feed(&alloc_return_ok(token, base, b"drv"));
    }
    assert_eq!(tracker.generations().len(), 2);
    tracker.feed(&alloc_entry(6, b"k", 0, 0));
    tracker.feed(&alloc_return_ok(6, 0x3000, b"drv"));
    assert_eq!(tracker.generations().len(), 2, "third live refused");
    assert_eq!(tracker.stats().live_full, 1);
    assert_eq!(tracker.stats().completed, 3, "attempt still consumed");
    // First-seen hits the same bound.
    assert_eq!(tracker.admit_first_seen(0x4000, "", false, false), None);
    assert_eq!(tracker.stats().live_full, 2);
}

#[test]
fn d4_retired_history_is_fifo_bounded() {
    // D4: retired generations become FIFO tombstones capped at the
    // bound — oldest history evicts (counted), live entries never
    // evict, total memory stays O(3 × capacity).
    let mut tracker = TransformTracker::new(2, 8, 8, true);
    for (token, base) in [(2u64, 0x1000u64), (4, 0x2000)] {
        tracker.feed(&alloc_entry(token, b"k", 0, 0));
        tracker.feed(&alloc_return_ok(token, base, b"drv"));
        tracker.feed(&destroy_entry(token + 100, base + 8, 1, 1));
        tracker.feed(&destroy_return(token + 100));
    }
    assert_eq!(tracker.generations().len(), 2);
    for (token, base) in [(6u64, 0x3000u64), (8, 0x4000)] {
        tracker.feed(&alloc_entry(token, b"k", 0, 0));
        tracker.feed(&alloc_return_ok(token, base, b"drv"));
        tracker.feed(&destroy_entry(token + 100, base + 8, 1, 1));
        tracker.feed(&destroy_return(token + 100));
    }
    let gens = tracker.generations();
    assert_eq!(gens.len(), 2, "tombstones FIFO at the bound");
    assert_eq!((gens[0].id, gens[1].id), (3, 4), "oldest evicted");
    assert_eq!(tracker.stats().tombstone_evictions, 2);
}

#[test]
fn twin_bad_token_refuses() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    // Clean edge with a zero token names no attempt.
    tracker.feed(&alloc_entry(0, b"kxcipher", 0, 0));
    // Reserved bit set is no honest-BPF shape.
    tracker.feed(&alloc_entry(3, b"kxcipher", 0, 0));
    assert_eq!(tracker.stats().bad_records, 2, "both counted");
}

#[test]
fn twin_unterminated_name_refuses() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let entry = alloc_entry(2, &[b'z'; 64], 0, 0);
    // All 64 bytes filled, no NUL anywhere: undecodable.
    assert!(!entry[48..112].contains(&0));
    tracker.feed(&entry);
    assert_eq!(tracker.stats().bad_records, 1, "unterminated counted");
}

#[test]
fn sensor_routes_tfm_records_to_tracker() {
    use kryprobe_privilege::kcrypto_lifecycle::sensor::{
        EnrichmentStatus, SensorCore, SessionContext,
    };
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let records = vec![
        alloc_entry(2, b"kxcipher", 0, 0),
        alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"kxcipher-sync-t07a"),
    ];
    core.ingest_records(&records);
    assert_eq!(
        core.tfm().generations().len(),
        1,
        "tfm pair routes to the tracker"
    );
    // An `LC`-magic op record still routes to the op decoder (magic-routed).
    let mut op = vec![0u8; 208];
    op[0..2].copy_from_slice(&0x434cu16.to_le_bytes());
    op[2] = 8;
    op[3] = 1;
    op[4..6].copy_from_slice(&1u16.to_le_bytes());
    op[8..16].copy_from_slice(&0xabcdu64.to_le_bytes());
    op[16..24].copy_from_slice(&100u64.to_le_bytes());
    op[32..40].copy_from_slice(&2u64.to_le_bytes());
    op[40..48].copy_from_slice(&0xf00du64.to_le_bytes());
    op[52] = 1;
    op[53] = 1;
    core.ingest_records(&[op]);
    let ledger = core
        .ledger(
            [0; 5],
            [0; 2],
            [0; 22],
            Vec::new(),
            SessionContext {
                loss_baseline: [0; 5],
                agg_baseline: [0; 22],
                view_valid: true,
                miss_baseline: Vec::new(),
                enrichment: EnrichmentStatus::Available {
                    entries: 0,
                    truncated: false,
                },
            },
        )
        .expect("empty miss join");
    assert_eq!(ledger.decode.admitted, 1, "op record still decodes");
}

#[test]
fn sensor_tallies_destroy_pair_on_lanes_6_7_and_retires() {
    // T07.3f regression: destroy halves route through the sensor
    // like alloc halves — edge_hits lanes 6/7 (LAGG_DESTROY_*) —
    // and the tracker retires the generation. (Before the slot-arm
    // fix, a destroy record hit the alloc-only `debug_assert` and
    // would have corrupted the alloc-lane equation in release.)
    use kryprobe_privilege::kcrypto_lifecycle::sensor::{
        EnrichmentStatus, SensorCore, SessionContext,
    };
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    core.ingest_records(&[
        alloc_entry(2, b"kxcipher", 0x05, 0x8f),
        alloc_return_ok(2, f1, b"drv"),
        destroy_entry(4, f1 + 8, 1, 1),
        destroy_return(4),
    ]);
    assert_eq!(core.tfm().stats().retired, 1, "destroy pair retires");
    assert!(core.tfm().generations()[0].retired);
    let ledger = core
        .ledger(
            [0; 5],
            [0; 2],
            [0; 22],
            Vec::new(),
            SessionContext {
                loss_baseline: [0; 5],
                agg_baseline: [0; 22],
                view_valid: true,
                miss_baseline: Vec::new(),
                enrichment: EnrichmentStatus::Available {
                    entries: 0,
                    truncated: false,
                },
            },
        )
        .expect("empty miss join");
    assert_eq!(ledger.edge_hits[4], 1, "alloc submit on lane 4");
    assert_eq!(ledger.edge_hits[5], 1, "alloc return on lane 5");
    assert_eq!(ledger.edge_hits[6], 1, "destroy submit on lane 6");
    assert_eq!(ledger.edge_hits[7], 1, "destroy return on lane 7");
}

#[test]
fn ledger_carries_generations_and_tfm_stats() {
    // T07.6 seam: the terminal ledger snapshots the tracker's
    // generations + loss counters — one terminal accounting
    // point, no side channel.
    use kryprobe_privilege::kcrypto_lifecycle::sensor::{
        EnrichmentStatus, SensorCore, SessionContext,
    };
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    core.ingest_records(&[
        alloc_entry(2, b"kxcipher", 0x05, 0x8f),
        alloc_return_ok(2, f1, b"drv"),
        config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32),
        config_return(LTFM_SITE_SETKEY_SK, 4, 0),
    ]);
    let ledger = core
        .ledger(
            [0; 5],
            [0; 2],
            [0; 22],
            Vec::new(),
            SessionContext {
                loss_baseline: [0; 5],
                agg_baseline: [0; 22],
                view_valid: true,
                miss_baseline: Vec::new(),
                enrichment: EnrichmentStatus::Available {
                    entries: 0,
                    truncated: false,
                },
            },
        )
        .expect("empty miss join");
    assert_eq!(ledger.generations, core.tfm().generations());
    assert_eq!(ledger.generations.len(), 1);
    assert_eq!(ledger.generations[0].epoch, 1);
    assert_eq!(ledger.tfm_stats, core.tfm().stats());
    assert_eq!(ledger.tfm_stats.configs_joined, 1);
}

#[test]
fn public_views_carry_no_kernel_addresses() {
    // T07.6 leak check: the surfaced views (generations, stats,
    // ledger) render with NO pointer-looking text — ids are small
    // opaques, names are bounded inventory. A future pointer field
    // added to any public view trips this tripwire.
    use kryprobe_privilege::kcrypto_lifecycle::sensor::{
        EnrichmentStatus, SensorCore, SessionContext,
    };
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    core.ingest_records(&[
        alloc_entry(2, b"kxcipher", 0x05, 0x8f),
        alloc_return_ok(2, f1, b"drv"),
        config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32),
        config_return(LTFM_SITE_SETKEY_SK, 4, 0),
        destroy_entry(6, f1 + 8, 1, 1),
        destroy_return(6),
    ]);
    let ledger = core
        .ledger(
            [0; 5],
            [0; 2],
            [0; 22],
            Vec::new(),
            SessionContext {
                loss_baseline: [0; 5],
                agg_baseline: [0; 22],
                view_valid: true,
                miss_baseline: Vec::new(),
                enrichment: EnrichmentStatus::Available {
                    entries: 0,
                    truncated: false,
                },
            },
        )
        .expect("empty miss join");
    let rendered = format!(
        "{:?}\n{:?}\n{:?}\n{:?}",
        ledger.generations,
        ledger.tfm_stats,
        ledger,
        core.tfm().stats(),
    );
    assert!(
        !rendered.contains("ffff") && !rendered.contains("FFFF"),
        "no kernel-address text in public views: {rendered}"
    );
    assert!(
        !rendered.contains("0x"),
        "no hex-pointer text in public views: {rendered}"
    );
    // R6: an accidentally exposed u64 renders DECIMAL under ordinary
    // `Debug` — pin the exact injected frontend AND its canonical
    // base in decimal, lowercase hex, and uppercase hex.
    let base = f1 + 8;
    for ptr in [f1, base] {
        for shape in [ptr.to_string(), format!("{ptr:x}"), format!("{ptr:X}")] {
            assert!(
                !rendered.contains(&shape),
                "injected address {ptr:#x} never renders ({shape}): {rendered}"
            );
        }
    }
    // The validated edge redacts its raw pointer even in Debug
    // (defense in depth — `RawTfm` never crosses the seam, but a
    // debug log of one must not leak either).
    let raw = kryprobe_privilege::kcrypto_lifecycle::tfm::decode_tfm_record(&alloc_return_ok(
        2, f1, b"drv",
    ))
    .expect("fixture decodes");
    let raw_rendered = format!("{raw:?}");
    assert!(
        raw_rendered.contains("redacted"),
        "raw key renders redacted: {raw_rendered}"
    );
    assert!(
        !raw_rendered.contains("ffff"),
        "raw key hex never renders: {raw_rendered}"
    );
    assert!(
        !raw_rendered.contains(&f1.to_string()),
        "raw key decimal never renders: {raw_rendered}"
    );
}

#[test]
fn sensor_tallies_config_pairs_on_lanes_8_11_14_15_and_bumps_epoch() {
    // T07.4: config halves route through the sensor like every
    // other transform edge — setkey-sk on lanes 8/9, setauthsize
    // on 10/11, setkey-aead on 14/15 — and the tracker records +
    // bumps the epoch on the live generation.
    use kryprobe_privilege::kcrypto_lifecycle::sensor::{
        EnrichmentStatus, SensorCore, SessionContext,
    };
    let mut core = SensorCore::new(16, 16, 16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000u64;
    let f2 = 0xFFFF_8880_0000_2000u64;
    core.ingest_records(&[
        alloc_entry(2, b"kxcipher", 0x05, 0x8f),
        alloc_return_ok(2, f1, b"drv"),
        config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 32),
        config_return(LTFM_SITE_SETKEY_SK, 4, 0),
        config_entry(LTFM_SITE_SETAUTHSIZE, 6, f2, 16),
        config_return(LTFM_SITE_SETAUTHSIZE, 6, 0),
        config_entry(LTFM_SITE_SETKEY_AEAD, 8, f2, 24),
        config_return(LTFM_SITE_SETKEY_AEAD, 8, -22),
    ]);
    assert_eq!(core.tfm().stats().configs_joined, 3);
    assert_eq!(core.tfm().stats().configs_failed, 1);
    let gens = core.tfm().generations();
    assert_eq!(gens.len(), 2);
    assert_eq!((gens[0].epoch, gens[0].configs), (1, 1));
    assert!(gens[1].first_seen, "aead base admits first-seen");
    assert_eq!((gens[1].epoch, gens[1].configs), (1, 2));
    assert_eq!(gens[1].last_config_site, LTFM_SITE_SETKEY_AEAD);
    assert_eq!(gens[1].last_config_errno, -22);
    let ledger = core
        .ledger(
            [0; 5],
            [0; 2],
            [0; 22],
            Vec::new(),
            SessionContext {
                loss_baseline: [0; 5],
                agg_baseline: [0; 22],
                view_valid: true,
                miss_baseline: Vec::new(),
                enrichment: EnrichmentStatus::Available {
                    entries: 0,
                    truncated: false,
                },
            },
        )
        .expect("empty miss join");
    assert_eq!(ledger.edge_hits[8], 1, "setkey-sk submit on lane 8");
    assert_eq!(ledger.edge_hits[9], 1, "setkey-sk return on lane 9");
    assert_eq!(ledger.edge_hits[10], 1, "setauthsize submit on lane 10");
    assert_eq!(ledger.edge_hits[11], 1, "setauthsize return on lane 11");
    assert_eq!(ledger.edge_hits[14], 1, "setkey-aead submit on lane 14");
    assert_eq!(ledger.edge_hits[15], 1, "setkey-aead return on lane 15");
    assert_eq!(ledger.edge_hits[12], 0, "aead-alloc lane stays dark");
    assert_eq!(ledger.edge_hits[13], 0, "aead-alloc lane stays dark");
}

#[test]
fn twin_bad_edge_and_flags_refuse() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&tfm_bytes(
        9,
        LTFM_SITE_ALLOC_SK,
        0,
        0,
        100,
        0,
        0,
        0,
        2,
        b"kxcipher",
    ));
    tracker.feed(&tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_ALLOC_SK,
        0x0004,
        0,
        100,
        0,
        0,
        0,
        2,
        b"kxcipher",
    ));
    assert_eq!(tracker.stats().bad_records, 2, "both counted");
}

#[test]
fn twin_entry_status_and_return_aux_refuse() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    // Entry edges carry no status.
    tracker.feed(&tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_ALLOC_SK,
        0,
        0,
        100,
        -2,
        0,
        0,
        2,
        b"kxcipher",
    ));
    // T07.2 return edges carry no aux words.
    tracker.feed(&tfm_bytes(
        LEDGE_RETURN,
        LTFM_SITE_ALLOC_SK,
        0,
        0x1000,
        150,
        0,
        7,
        0,
        2,
        b"drv",
    ));
    assert_eq!(tracker.stats().bad_records, 2, "both counted");
}

#[test]
fn twin_failure_name_and_bad_utf8_refuse() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    // Failure returns name nothing.
    let mut failure = alloc_return_err(2, -2);
    failure[48] = b'x';
    tracker.feed(&failure);
    // Names are kernel C strings; invalid UTF-8 is drift.
    let bad_utf8 = alloc_entry(4, b"\xff\xfe", 0, 0);
    tracker.feed(&bad_utf8);
    assert_eq!(tracker.stats().bad_records, 2, "both counted");
    // Success with an empty driver name is UNKNOWN, not drift.
    tracker.feed(&alloc_entry(6, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(6, 0xFFFF_8880_0000_1000, b""));
    assert_eq!(tracker.generations().len(), 1, "unknown drv assigns");
    assert_eq!(tracker.generations()[0].drv_name, "", "empty is unknown");
}

#[test]
fn wrapping_frontend_refuses_without_generation() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, u64::MAX, b"drv"));
    assert_eq!(tracker.stats().bad_records, 1, "wrap counted");
    assert!(tracker.generations().is_empty(), "no wrapped identity");
}

#[test]
fn stale_return_refuses_with_attempt_kept() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    // Entry stamped ts 100; a return at ts 50 predates it.
    let mut stale = alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv");
    stale[16..24].copy_from_slice(&50u64.to_le_bytes());
    tracker.feed(&stale);
    assert_eq!(tracker.stats().stale_returns, 1, "stale counted");
    assert!(tracker.generations().is_empty(), "nothing assigned");
    // The attempt stands: the true return still pairs.
    tracker.feed(&alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv"));
    assert_eq!(tracker.generations().len(), 1, "true return pairs");
}

#[test]
fn decode_drop_variants_pin() {
    // The drop taxonomy is exact: each twin rule names its variant.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let _ = tracker.feed(&alloc_entry(0, b"kxcipher", 0, 0));
    assert!(matches!(
        kryprobe_privilege::kcrypto_lifecycle::tfm::decode_tfm_record(&alloc_entry(
            0,
            b"kxcipher",
            0,
            0
        )),
        Err(TfmDrop::BadToken)
    ));
}

#[test]
fn twin_positive_failure_status_refuses() {
    // D8: the BPF emits `(ret as i32)` over the ERR_PTR range only —
    // a positive "failure" status is twin drift, never classified.
    assert!(matches!(
        decode_tfm_record(&alloc_return_err(2, 1)),
        Err(TfmDrop::BadFailureStatus)
    ));
}

#[test]
fn twin_out_of_range_failure_status_refuses() {
    // D8: below -4095 is outside any native ERR_PTR encoding.
    for errno in [i32::MIN, -4096] {
        assert!(
            matches!(
                decode_tfm_record(&alloc_return_err(2, errno)),
                Err(TfmDrop::BadFailureStatus)
            ),
            "errno {errno} must refuse"
        );
    }
}

#[test]
fn twin_errno_floor_accepts_and_classifies() {
    // D8 boundary: -4095 is the floor the BPF can emit — a complete
    // attempt with it classifies as a failure (no generation).
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    assert!(decode_tfm_record(&alloc_return_err(2, -4095)).is_ok());
    tracker.feed(&alloc_return_err(2, -4095));
    assert_eq!(tracker.stats().failed_allocs, 1, "floor errno classifies");
    assert!(tracker.generations().is_empty(), "no phantom generation");
}

#[test]
fn twin_errptr_key_on_success_refuses() {
    // D8: the BPF classifies ERR_PTR-range returns as failures
    // before dereference — a success edge carrying one would
    // normalize to a phantom generation.
    for key in [0xFFFF_FFFF_FFFF_F001u64, 0xFFFF_FFFF_FFFF_FFFFu64] {
        assert!(
            matches!(
                decode_tfm_record(&alloc_return_ok(2, key, b"drv")),
                Err(TfmDrop::BadSuccessKey)
            ),
            "success key {key:#x} must refuse"
        );
    }
}

#[test]
fn twin_sub_floor_key_on_success_accepts() {
    // D8 boundary mirror: the twin mirrors the classifier exactly —
    // one below the floor is a success-shaped key (odd pointer, but
    // the contract's line is the classifier's line, no embellishment).
    assert!(decode_tfm_record(&alloc_return_ok(2, 0xFFFF_FFFF_FFFF_F000, b"drv")).is_ok());
}

#[test]
fn return_truncation_flag_survives_in_generation() {
    // D9: the halves carry independent truncation — a short request
    // with a flagged driver selection must not read as complete.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    let mut ret = alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv");
    ret[6] = LTFM_TRUNCATED as u8;
    tracker.feed(&ret);
    let generations = tracker.generations();
    assert_eq!(generations.len(), 1);
    assert!(!generations[0].name_truncated, "short request intact");
    assert!(generations[0].drv_truncated, "driver flag preserved");
}

#[test]
fn entry_truncation_flag_survives_without_return_flag() {
    // D9 independence, other direction: a flagged request with a
    // clean driver selection keeps exactly the request flag.
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let mut long = vec![b'a'; 63];
    long.extend_from_slice(b"extra-that-does-not-fit");
    let mut entry = alloc_entry(2, &long, 0, 0);
    entry[48 + 63] = 0;
    entry[6] = LTFM_TRUNCATED as u8;
    tracker.feed(&entry);
    tracker.feed(&alloc_return_ok(2, 0xFFFF_8880_0000_1000, b"drv"));
    let generations = tracker.generations();
    assert_eq!(generations.len(), 1);
    assert!(generations[0].name_truncated, "request flag preserved");
    assert!(!generations[0].drv_truncated, "clean driver intact");
}

/// Bind one AF_ALG socket of type `typ` and return its fd (each
/// skcipher bind calls `crypto_alloc_skcipher` exactly once —
/// bpftrace-proven on the 7.0 host): the host capture positive
/// control. The caller holds the fd: closing releases the tfm, and
/// the `/proc/crypto` oracle below needs the instance alive.
fn afalg_bind(typ: &str, name: &str) -> i32 {
    // `struct sockaddr_alg` (`linux/if_alg.h`): family u16 @0,
    // type[14] @2, feat u32 @16, mask u32 @20, name[64] @24.
    let fd = unsafe { libc::socket(libc::AF_ALG, libc::SOCK_SEQPACKET, 0) };
    assert!(
        fd >= 0,
        "AF_ALG socket failed: {}",
        std::io::Error::last_os_error()
    );
    let mut addr = [0u8; 88];
    addr[0..2].copy_from_slice(&(libc::AF_ALG as u16).to_le_bytes());
    let t = typ.len().min(14);
    addr[2..2 + t].copy_from_slice(&typ.as_bytes()[..t]);
    let n = name.len().min(64);
    addr[24..24 + n].copy_from_slice(&name.as_bytes()[..n]);
    let rc = unsafe { libc::bind(fd, addr.as_ptr() as *const libc::sockaddr, 88) };
    assert_eq!(
        rc,
        0,
        "AF_ALG bind({typ}/{name}) failed: {}",
        std::io::Error::last_os_error()
    );
    fd
}

fn afalg_bind_skcipher(name: &str) -> i32 {
    afalg_bind("skcipher", name)
}

/// `setsockopt(ALG_SET_KEY)` on an AF_ALG fd (`linux/if_alg.h`:
/// `SOL_ALG` 279, `ALG_SET_KEY` 1): drives one
/// `crypto_skcipher_setkey` / `crypto_aead_setkey` call per
/// tfm layer (outer, plus template-inner when the driver
/// propagates through the API rather than the method pointer).
/// Returns the raw rc (the failing-key positive control needs it).
fn afalg_try_set_key(fd: i32, key: &[u8]) -> i32 {
    const SOL_ALG: libc::c_int = 279;
    const ALG_SET_KEY: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            SOL_ALG,
            ALG_SET_KEY,
            key.as_ptr() as *const libc::c_void,
            key.len() as libc::socklen_t,
        )
    }
}

fn afalg_set_key(fd: i32, key: &[u8]) {
    assert_eq!(
        afalg_try_set_key(fd, key),
        0,
        "AF_ALG setsockopt(KEY) failed: {}",
        std::io::Error::last_os_error()
    );
}

/// `setsockopt(ALG_SET_AEAD_AUTHSIZE)` on an AF_ALG AEAD fd
/// (`linux/if_alg.h`: `ALG_SET_AEAD_AUTHSIZE` 5): drives one
/// `crypto_aead_setauthsize` call. Kernel quirk (same idiom as
/// `alg_fixture::aead_roundtrip`): `optlen` CARRIES the authsize
/// value — `optval` is ignored. Passing a u32 value with
/// `optlen = 4` requests authsize 4 whatever the argument says.
fn afalg_set_authsize(fd: i32, authsize: u32) {
    const SOL_ALG: libc::c_int = 279;
    const ALG_SET_AEAD_AUTHSIZE: libc::c_int = 5;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            SOL_ALG,
            ALG_SET_AEAD_AUTHSIZE,
            std::ptr::null(),
            authsize as libc::socklen_t,
        )
    };
    assert_eq!(
        rc,
        0,
        "AF_ALG setsockopt(AUTHSIZE) failed: {}",
        std::io::Error::last_os_error()
    );
}

/// Independent driver oracle (D5): the winning `cra_driver_name`
/// for `name` from `/proc/crypto` (highest `priority` among
/// same-named entries — the kernel selects the same winner the
/// sensor's chase resolves). Fails loud when the inventory is
/// unreadable or the name is absent (broken positive control —
/// never a silent skip).
/// Suite serialization lock: the lifecycle sensor is system-wide
/// and exclusive (`SessionBusy` on double attach), so the ignored
/// host tests hold this across their whole body (bring-up through
/// detach), making sensor lifetimes disjoint. Poison-tolerant: a
/// failed test must not cascade into lock errors.
static SUITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn suite_guard() -> std::sync::MutexGuard<'static, ()> {
    SUITE_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn proc_crypto_winning_driver(name: &str) -> String {
    let text = std::fs::read_to_string("/proc/crypto").expect("/proc/crypto must read");
    let mut winner: Option<(u32, String)> = None;
    for block in text.split("\n\n") {
        let mut entry_name = None;
        let mut driver = None;
        let mut priority = None;
        for line in block.lines() {
            let (key, value) = line
                .split_once(':')
                .map(|(k, v)| (k.trim(), v.trim()))
                .unwrap_or(("", ""));
            match key {
                "name" => entry_name = Some(value),
                "driver" => driver = Some(value),
                "priority" => priority = Some(value),
                _ => {}
            }
        }
        if entry_name == Some(name) {
            let prio: u32 = priority
                .expect("driver entry carries a priority")
                .parse()
                .expect("priority parses as u32");
            let drv = driver.expect("driver entry carries a driver").to_owned();
            if winner.as_ref().is_none_or(|(best, _)| prio > *best) {
                winner = Some((prio, drv));
            }
        }
    }
    winner
        .unwrap_or_else(|| panic!("no /proc/crypto entry named {name}"))
        .1
}

/// Host alloc-capture qualification (T07.2d): bring up the REAL
/// 3-program sensor on the host, bind 5 AF_ALG skcipher sockets,
/// drain, and assert the capture end to end — alloc-lane edge/agg
/// deltas, zero loss, twin-clean wire bytes, and generations
/// carrying the requested name + a resolved driver.
#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn host_alloc_capture_assigns_generations() {
    let _guard = suite_guard();
    use kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleSensor;
    // Honest skips (same idiom as the bring-up BTF test): without
    // root, host BTF, or the built object there is no sensor.
    if unsafe { libc::geteuid() } != 0 {
        println!("SKIP: host capture needs root (sudo lane)");
        return;
    }
    if std::fs::metadata("/sys/kernel/btf/vmlinux").is_err() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    let object = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("kryprobe-bpf")
        .join("kcrypto-lifecycle.bpf.o");
    if !object.is_file() {
        println!("SKIP: missing BPF lifecycle object — run `cargo xtask build --bpf`");
        return;
    }
    let bytes = std::fs::read(&object).expect("test fixture must be readable");
    let (mut sensor, points) =
        LifecycleSensor::bring_up(&bytes, None).expect("host sensor must attach");
    // P5 manifest: 10 fsession (required) + 2 fentry callbacks
    // (optional, attach-if-present). `points` carries one entry per
    // parsed program INCLUDING unattached optionals; bring-up already
    // refused unless every required fsession point attached.
    use kryprobe_privilege::btf_resolve::AttachOutcome;
    assert_eq!(
        points.len(),
        12,
        "twelve configured points (10 fsession + 2 fentry callbacks)"
    );
    let attached = sensor.attached_points();
    assert!(
        (10..=12).contains(&attached),
        "all 10 required attached, optionals attach-if-present: {attached}"
    );
    for point in &points {
        if !matches!(&point.attach, Some(AttachOutcome::Attached)) {
            assert!(
                ["fentry/cryptd_skcipher_complete", "fentry/kxc_complete"]
                    .contains(&point.name.as_str()),
                "unattached point must be an optional callback: {}",
                point.name
            );
        }
    }
    let pre = sensor.ledger().expect("pre-bind ledger");
    let pre_stats = sensor.tfm().stats();
    let pre_gens = sensor.tfm().generations().len();
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(afalg_bind_skcipher("cbc(aes)"));
    }
    // T07.4: key every skcipher socket (32-byte AES-256 key —
    // valid for `cbc(aes)`, so every setkey succeeds and bumps).
    let key32 = [0x5au8; 32];
    // Failure positive control FIRST (a 7-byte key is invalid for
    // AES — the hooked `crypto_skcipher_setkey` fails loud with
    // EINVAL): the valid rekey below still leaves every generation
    // epoch ≥1 with a succeeding last config.
    let key7 = [0x5au8; 7];
    let bad_rc = afalg_try_set_key(held[0], &key7);
    assert_ne!(bad_rc, 0, "7-byte AES key must fail");
    for fd in &held {
        afalg_set_key(*fd, &key32);
    }
    // One AEAD socket: `crypto_alloc_aead` is a required hooked
    // program (P5 manifest), so its alloc submit + return fire
    // edges 12/13 and its generation is alloc-assigned (never
    // first-seen); its setkey + setauthsize run on hooked sites.
    held.push(afalg_bind("aead", "gcm(aes)"));
    afalg_set_key(*held.last().unwrap(), &key32[..16]);
    afalg_set_authsize(*held.last().unwrap(), 16);
    for _ in 0..4 {
        let drained = sensor.drain_once(8192).expect("drain");
        if drained.records == 0 && !drained.busy {
            break;
        }
    }
    // The oracle reads the live inventory (fds held), then the
    // sockets close — all assertions run after release.
    let expected_drv = proc_crypto_winning_driver("cbc(aes)");
    let expected_aead_drv = proc_crypto_winning_driver("gcm(aes)");
    for fd in held {
        unsafe {
            libc::close(fd);
        }
    }
    let _ = sensor.take_completed();
    sensor.close_input().expect("disarm+detach");
    let quiet = sensor.drain_quiet().expect("quiet drain");
    assert!(quiet.quiet, "close must reach a quiet round");
    assert_eq!(quiet.backlog_bytes, 0, "no close backlog");
    let post = sensor.ledger().expect("post-bind ledger");
    let stats = sensor.tfm().stats();
    // Failure context (host kernels vary — print the whole
    // accounting before asserting so a red run names its lane).
    eprintln!(
        "host-capture: edge={:?} agg={:?} loss={:?} tfm={stats:?} gens={:?}",
        post.edge_hits,
        post.agg_accepted,
        post.kernel_loss,
        sensor.tfm().generations(),
    );
    // Exact alloc-lane deltas: 5 binds → 5 submits + 5 returns (a
    // quiet host brackets the second-scale window; background
    // crypto would show here, worth knowing about).
    assert_eq!(post.edge_hits[4] - pre.edge_hits[4], 5, "alloc submits");
    assert_eq!(post.edge_hits[5] - pre.edge_hits[5], 5, "alloc returns");
    // Per-lane equation on the alloc lanes (accepted == consumed).
    assert_eq!(
        post.agg_accepted[4] - pre.agg_accepted[4],
        post.edge_hits[4] - pre.edge_hits[4],
        "alloc-sub equation"
    );
    assert_eq!(
        post.agg_accepted[5] - pre.agg_accepted[5],
        post.edge_hits[5] - pre.edge_hits[5],
        "alloc-ret equation"
    );
    // Zero loss everywhere (sensor errors, not traffic).
    assert_eq!(post.kernel_loss, [0, 0, 0, 0, 0], "zero kernel loss");
    assert_eq!(
        stats.failed_allocs - pre_stats.failed_allocs,
        0,
        "no failed allocs"
    );
    assert_eq!(
        stats.bad_records - pre_stats.bad_records,
        0,
        "twin-clean wire bytes"
    );
    assert_eq!(
        stats.unknown_returns - pre_stats.unknown_returns,
        0,
        "every return paired"
    );
    assert_eq!(
        stats.tainted_refused - pre_stats.tainted_refused,
        0,
        "no taint"
    );
    assert_eq!(stats.table_full - pre_stats.table_full, 0, "no spill");
    assert_eq!(
        stats.stale_returns - pre_stats.stale_returns,
        0,
        "no replays"
    );
    assert_eq!(
        stats.submit_refused - pre_stats.submit_refused,
        0,
        "no resubmits"
    );
    // T07.3+: `admitted` counts EVERY submit half (alloc +
    // destroy + config attempts, INCLUDING the hooked aead-alloc
    // submit) — the equation, not a fixed 5, is the invariant.
    assert_eq!(
        stats.admitted - pre_stats.admitted,
        (post.edge_hits[4] - pre.edge_hits[4])
            + (post.edge_hits[6] - pre.edge_hits[6])
            + (post.edge_hits[8] - pre.edge_hits[8])
            + (post.edge_hits[10] - pre.edge_hits[10])
            + (post.edge_hits[12] - pre.edge_hits[12])
            + (post.edge_hits[14] - pre.edge_hits[14]),
        "every submit admitted exactly once"
    );
    // One completion per alloc attempt, skcipher AND aead
    // (complete_alloc runs for both frontend families) — tied to
    // the alloc-submit edges both are already pinned exact above.
    assert_eq!(
        stats.completed - pre_stats.completed,
        (post.edge_hits[4] - pre.edge_hits[4]) + (post.edge_hits[12] - pre.edge_hits[12]),
        "every alloc attempt completed exactly once"
    );
    for miss in &post.prog_misses {
        assert_eq!(miss.delta(), 0, "zero miss delta on {}", miss.section);
    }
    // Generations: the 5 cbc socket tfms + the 1 AEAD socket
    // tfm are alloc-assigned (aead-alloc is hooked) and carry the
    // requested name + a resolved driver; any config-admitted
    // first-seen gens (template-inner layers the config path
    // observed) carry EMPTY provenance — unknown, never
    // fabricated. (Op-admitted first-seen gens carry the submit's
    // driver instead — F05, pinned by
    // `host_op_first_seen_carries_selected_driver`; this E2E runs
    // no ops, so every first-seen gen here is config-admitted.)
    let gens = sensor.tfm().generations();
    let new_gens = gens.len() - pre_gens;
    assert!(
        new_gens >= 6,
        "5 socket tfms + the AEAD tfm at least: {new_gens}"
    );
    let mut cbc_socket_gens = 0;
    let mut aead_socket_gens = 0;
    for g in gens.iter().skip(pre_gens) {
        if g.first_seen {
            assert!(
                g.req_name.is_empty() && g.drv_name.is_empty(),
                "config-admitted first-seen carries no provenance: {g:?}"
            );
        } else if g.req_name == "gcm(aes)" {
            aead_socket_gens += 1;
            assert_eq!(
                g.drv_name, expected_aead_drv,
                "aead driver matches /proc/crypto winner: {g:?}"
            );
            assert!(!g.name_truncated, "short name never truncates: {g:?}");
        } else {
            cbc_socket_gens += 1;
            assert_eq!(g.req_name, "cbc(aes)", "requested name verbatim");
            assert_eq!(
                g.drv_name, expected_drv,
                "driver matches /proc/crypto winner: {g:?}"
            );
            assert!(!g.name_truncated, "short name never truncates: {g:?}");
        }
    }
    assert_eq!(cbc_socket_gens, 5, "5 alloc-assigned cbc socket tfms");
    assert_eq!(aead_socket_gens, 1, "1 alloc-assigned aead socket tfm");
    // T07.3 destroy lane: the 5 closes above ran
    // `crypto_destroy_tfm` synchronously (close returns after the
    // put). The destroy COUNT is driver-shaped — cryptd-wrapped
    // `cbc(aes)` destroys the outer tfm plus the template-inner
    // tfm (never seen at alloc: honestly `unknown`), so the
    // portable invariants are pairing + equations, not a fixed 5.
    let d_sub = post.edge_hits[6] - pre.edge_hits[6];
    let d_ret = post.edge_hits[7] - pre.edge_hits[7];
    assert_eq!(d_sub, d_ret, "destroy halves pair");
    assert!(d_ret >= 5, "every close provoked a destroy: {d_ret}");
    assert_eq!(
        post.agg_accepted[6] - pre.agg_accepted[6],
        d_sub,
        "destroy-sub equation"
    );
    assert_eq!(
        post.agg_accepted[7] - pre.agg_accepted[7],
        d_ret,
        "destroy-ret equation"
    );
    let releases = stats.releases - pre_stats.releases;
    assert_eq!(releases, d_ret, "every destroy return joined");
    let retired = stats.retired - pre_stats.retired;
    let ambiguous = stats.ambiguous_releases - pre_stats.ambiguous_releases;
    let unknown = stats.unknown_releases - pre_stats.unknown_releases;
    let noop = stats.noop_releases - pre_stats.noop_releases;
    let stale = stats.stale_releases - pre_stats.stale_releases;
    let colliding = stats.colliding_releases - pre_stats.colliding_releases;
    assert_eq!(
        retired + ambiguous + unknown + noop + stale + colliding,
        releases,
        "every release lands on exactly one verdict"
    );
    // Every new generation got exactly one verdict (retire vs
    // ambiguous is the observer rule's honest call); destroys for
    // never-observed bases (template-inner layers the config path
    // did NOT see — e.g. method-pointer propagation) land
    // unknown/noop.
    assert_eq!(
        retired + ambiguous,
        new_gens as u64,
        "one verdict per new generation (retired={retired} ambiguous={ambiguous})"
    );
    assert_eq!(
        unknown + noop,
        releases - new_gens as u64,
        "unobserved destroys land unknown/noop"
    );
    assert_eq!(
        stats.mismatched_returns - pre_stats.mismatched_returns,
        0,
        "no cross-site joins"
    );
    assert_eq!(
        stats.forced_retires - pre_stats.forced_retires,
        0,
        "no forced retires"
    );
    assert_eq!(
        stats.live_full - pre_stats.live_full,
        0,
        "live table never full"
    );
    assert_eq!(
        stats.tombstone_evictions - pre_stats.tombstone_evictions,
        0,
        "no tombstone evictions"
    );
    for g in gens.iter().skip(pre_gens) {
        assert!(
            g.retired != g.ambiguous,
            "exactly one verdict per generation: {g:?}"
        );
    }
    // T07.5 registry context: bring_up snapshotted `/proc/crypto`
    // (current inventory — the winner join must agree with the
    // independent oracle read above, same file, same moment).
    let registry = sensor.registry().expect("bring_up snapshots the registry");
    assert!(!registry.truncated, "live registry fits the bounds");
    let winner = registry
        .winning_driver("cbc(aes)")
        .expect("cbc(aes) is registered");
    assert_eq!(
        winner.driver.as_deref(),
        Some(expected_drv.as_str()),
        "registry winner agrees with the oracle"
    );
    // T07.4 config lanes: every setkey/setauthsize provoked ≥1
    // hooked call per tfm layer (template-inner propagation is
    // driver-shaped — pairing + equations, not fixed counts).
    for (sub, ret, name) in [
        (8usize, 9usize, "setkey-sk"),
        (10, 11, "setauthsize"),
        (14, 15, "setkey-aead"),
    ] {
        let s = post.edge_hits[sub] - pre.edge_hits[sub];
        let r = post.edge_hits[ret] - pre.edge_hits[ret];
        assert_eq!(s, r, "{name} halves pair");
        assert_eq!(
            post.agg_accepted[sub] - pre.agg_accepted[sub],
            s,
            "{name}-sub equation"
        );
        assert_eq!(
            post.agg_accepted[ret] - pre.agg_accepted[ret],
            r,
            "{name}-ret equation"
        );
    }
    let sk_ret = post.edge_hits[9] - pre.edge_hits[9];
    let sa_ret = post.edge_hits[11] - pre.edge_hits[11];
    let aead_ret = post.edge_hits[15] - pre.edge_hits[15];
    assert!(sk_ret >= 5, "every sk setsockopt keyed ≥1 tfm: {sk_ret}");
    assert!(sa_ret >= 1, "setauthsize ran: {sa_ret}");
    assert!(aead_ret >= 1, "aead setkey ran: {aead_ret}");
    assert_eq!(
        post.edge_hits[12] - pre.edge_hits[12],
        1,
        "one aead bind → one alloc submit (hooked, P5)"
    );
    assert_eq!(
        post.edge_hits[13] - pre.edge_hits[13],
        1,
        "one aead bind → one alloc return (hooked, P5)"
    );
    assert_eq!(
        stats.configs_joined - pre_stats.configs_joined,
        sk_ret + sa_ret + aead_ret,
        "every config return joined"
    );
    // The 7-byte failing key above joined exactly one errno
    // verdict per tfm layer it reached (outer always — inner
    // propagation is driver-shaped, hence ≥1, never exact).
    assert!(
        stats.configs_failed - pre_stats.configs_failed >= 1,
        "failing key joined: {:?}",
        stats
    );
    assert_eq!(
        stats.config_unlinked - pre_stats.config_unlinked,
        0,
        "every config attributed (null keys impossible here)"
    );
    // Every new generation was keyed ≥once successfully (its own
    // setsockopt at least — inner layers keyed through
    // propagation carry their own epochs too).
    for g in gens.iter().skip(pre_gens) {
        assert!(
            g.configs >= 1 && g.epoch >= 1,
            "keyed ≥once with epoch bump: {g:?}"
        );
        assert_eq!(g.last_config_errno, 0, "last config succeeded: {g:?}");
    }
    // R10: the requested authsize (16, carried by `optlen`) is the
    // captured scalar — every generation whose most recent config
    // is the setauthsize carries exactly 16, and at least one does
    // (propagation order is driver-shaped — the scalar is not).
    let mut saw_authsize = false;
    for g in gens.iter().skip(pre_gens) {
        if g.last_config_site == LTFM_SITE_SETAUTHSIZE {
            saw_authsize = true;
            assert_eq!(
                g.last_config_len, 16,
                "captured authsize equals the request: {g:?}"
            );
        }
    }
    assert!(saw_authsize, "setauthsize attributed to a generation");
}

/// Canary needles (R2-04 tripwire): the full 13B marker prefix
/// every `KPROBE-CANARY-*` buffer carries, plus its 12B truncation
/// (the gcm AEAD IV is 12B — a leak clipped to a name field could
/// also truncate, so the short needle guards clipped copies too).
const CANARY_NEEDLES: &[&[u8]] = &[b"KPROBE-CANARY", b"KPROBE-CANAR"];

/// True when `data` carries any canary needle (the R2-04
/// tripwire shared by the raw-transport scan and the
/// rendered-view scan — one scanner, unit-pinned below).
fn transport_carries_marker(data: &[u8]) -> bool {
    CANARY_NEEDLES.iter().any(|needle| {
        data.len() >= needle.len() && data.windows(needle.len()).any(|w| w == *needle)
    })
}

/// Scan tapped raw transport for secret markers (T07-R3-04): index
/// of the first tripping record, or `None` when clean. Shared by
/// the BPF privacy lane (pre-close tapped rounds + tapped close
/// drain) and the close-tail negative control above.
fn scan_raw_transport(raw_all: &[Vec<u8>]) -> Option<usize> {
    raw_all
        .iter()
        .position(|record| transport_carries_marker(record))
}

#[test]
fn canary_scanner_trips_on_marker_bytes() {
    // The tripwire proves itself: a synthetic 112B record with
    // marker bytes in the driver-name field trips, the truncated
    // 12B IV form trips, and clean record bytes pass.
    let mut dirty = vec![0u8; 112];
    dirty[48..48 + 16].copy_from_slice(b"KPROBE-CANARY-K!");
    assert!(
        transport_carries_marker(&dirty),
        "full marker trips the wire"
    );
    let mut clipped = vec![0u8; 112];
    clipped[48..48 + 12].copy_from_slice(b"KPROBE-CANAR");
    assert!(
        transport_carries_marker(&clipped),
        "truncated marker trips the wire"
    );
    let clean = tfm_bytes(
        LEDGE_SUBMIT,
        LTFM_SITE_SETKEY_SK,
        0,
        0x1000,
        100,
        0,
        16,
        0,
        2,
        b"cbc(aes)",
    );
    assert!(!transport_carries_marker(&clean), "clean record bytes pass");
}

#[test]
fn raw_scan_trips_on_close_tail_marker() {
    // T07-R3-04 negative control: a marker record arriving AFTER
    // the eighth tapped round (the close-drain tail — the old
    // untapped `drain_quiet` dropped these bytes) trips the factored
    // scan at its tail index; the same head WITHOUT the tail passes.
    // (The ignored BPF lane below feeds the real tapped close bytes
    // through this same scan.)
    let mut head: Vec<Vec<u8>> = Vec::new();
    for _ in 0..8 {
        head.push(vec![0u8; 112]);
    }
    let mut tail = vec![0u8; 112];
    tail[48..48 + 16].copy_from_slice(b"KPROBE-CANARY-K!");
    let mut raw_all = head.clone();
    raw_all.push(tail);
    assert_eq!(
        scan_raw_transport(&raw_all),
        Some(8),
        "close-tail marker trips at its index"
    );
    assert_eq!(
        scan_raw_transport(&head),
        None,
        "head alone passes (control is the tail)"
    );
}

/// Lifecycle secret-canary lane test (R6/R2-04): marked key, IV,
/// plaintext, and tag bytes traverse every hooked lifecycle path
/// (skcipher setkey + encrypt + decrypt, AEAD alloc + setkey +
/// encrypt + decrypt + marker-tag decrypt) while the sensor
/// captures — then the test scans the RAW pre-decode transport
/// (every walked ring record, including decode-refused bytes the
/// views never render) AND every public view for the markers.
/// Positive controls prove the marked traffic actually ran
/// (per-lane submit/return pairing, completed records, joined
/// config scalars, the EBADMSG marker-tag leg, the decrypt
/// roundtrip) — a silent sensor or an untraversed path fails
/// here, never passes vacuously. (T10: AAD and callback-private
/// markers traverse the guest fixture paths — the guest cells
/// scan those; this host lane pins key/IV/plaintext/tag.)
#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn lifecycle_canary_no_secret_bytes_in_views() {
    let _guard = suite_guard();
    use kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleSensor;
    use kryprobe_testkit::alg_fixture::{
        CANARY_IV, CANARY_KEY, CANARY_PT, aead_canary_roundtrip, aead_decrypt_marker_tag,
        skcipher_decrypt_once_with, skcipher_encrypt_once_with,
    };
    if unsafe { libc::geteuid() } != 0 {
        println!("SKIP: lifecycle canary needs root (sudo lane)");
        return;
    }
    if std::fs::metadata("/sys/kernel/btf/vmlinux").is_err() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    let object = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("kryprobe-bpf")
        .join("kcrypto-lifecycle.bpf.o");
    if !object.is_file() {
        println!("SKIP: missing BPF lifecycle object — run `cargo xtask build --bpf`");
        return;
    }
    let bytes = std::fs::read(&object).expect("test fixture must be readable");
    let (mut sensor, _) = LifecycleSensor::bring_up(&bytes, None).expect("host sensor must attach");
    let pre = sensor.ledger().expect("pre-canary ledger");
    let pre_gens = sensor.tfm().generations().len();
    assert!(
        sensor.take_completed().is_empty(),
        "fresh sensor holds no completions"
    );
    // Skcipher leg: marker key + marker-IV encrypt/decrypt pair.
    let fd = afalg_bind_skcipher("cbc(aes)");
    afalg_set_key(fd, CANARY_KEY);
    let ct =
        skcipher_encrypt_once_with(fd, CANARY_IV, CANARY_PT).expect("marked encrypt must succeed");
    let pt = skcipher_decrypt_once_with(fd, CANARY_IV, &ct).expect("marked decrypt must succeed");
    assert_eq!(pt, *CANARY_PT, "decrypt roundtrips the marked plaintext");
    unsafe { libc::close(fd) };
    // AEAD legs: marker key/IV/plaintext roundtrip, then a decrypt
    // fed the canary tag (EBADMSG proves the marked tag traversed
    // the kernel decrypt path).
    let counts = aead_canary_roundtrip("gcm(aes)", 1).expect("marked AEAD roundtrip must succeed");
    assert_eq!((counts.enc, counts.dec), (1, 1), "AEAD legs ran");
    aead_decrypt_marker_tag("gcm(aes)").expect("marked tag must fail EBADMSG");
    // Drain with the raw tap: every walked record byte is scanned
    // pre-decode (decode-refused records included) — INCLUDING the
    // closing drain (T07-R3-04: the old untapped `drain_quiet` let a
    // record past round eight escape the tripwire under a busy
    // writer; the tapped close covers every consumed record, so no
    // fail-unless-quiet assertion is needed and none is added).
    let mut raw_all: Vec<Vec<u8>> = Vec::new();
    for _ in 0..8 {
        let (drained, raw) = sensor.drain_once_raw(8192).expect("drain");
        raw_all.extend(raw);
        if drained.records == 0 && !drained.busy {
            break;
        }
    }
    let completed = sensor.take_completed();
    sensor.close_input().expect("disarm+detach");
    let (quiet, close_raw) = sensor.drain_quiet_raw().expect("tapped quiet drain");
    raw_all.extend(close_raw);
    assert!(quiet.quiet, "close must reach a quiet round");
    let post = sensor.ledger().expect("post-canary ledger");
    let stats = sensor.tfm().stats();
    // Positive controls: every marked path ran through the hooks
    // (quiet host brackets the window — counts are ≥, pairing is
    // exact, same driver-shaped discipline as the F05 oracle).
    let d = |lane: usize| post.edge_hits[lane] - pre.edge_hits[lane];
    assert!(
        d(0) >= 1 && d(0) == d(1),
        "marked encrypt pair: {:?}",
        post.edge_hits
    );
    assert!(
        d(2) >= 1 && d(2) == d(3),
        "marked decrypt pair: {:?}",
        post.edge_hits
    );
    assert!(
        d(8) >= 1 && d(8) == d(9),
        "marked sk setkey pair: {:?}",
        post.edge_hits
    );
    assert!(
        d(10) >= 2 && d(10) == d(11),
        "marked setauthsize pairs: {:?}",
        post.edge_hits
    );
    assert!(
        d(14) >= 2 && d(14) == d(15),
        "marked aead setkey pairs: {:?}",
        post.edge_hits
    );
    // T10: AEAD alloc is hooked (two binds: roundtrip + marker-tag).
    assert!(
        d(12) >= 2 && d(12) == d(13),
        "marked aead-alloc pairs: {:?}",
        post.edge_hits
    );
    // T10: AEAD op lanes carry the roundtrip pair + the marker-tag
    // pair (two encrypts, two decrypts, submit/return paired).
    assert!(
        d(18) >= 2 && d(18) == d(19),
        "marked aead-encrypt pairs: {:?}",
        post.edge_hits
    );
    assert!(
        d(20) >= 2 && d(20) == d(21),
        "marked aead-decrypt pairs: {:?}",
        post.edge_hits
    );
    assert!(
        completed.len() >= 5,
        "marked ops completed records: {}",
        completed.len()
    );
    let gens = sensor.tfm().generations();
    let fresh: Vec<_> = gens.iter().skip(pre_gens).collect();
    assert!(
        fresh.iter().any(|g| !g.first_seen && g.configs >= 1),
        "marked sk setkey joined its alloc-observed gen: {fresh:?}"
    );
    // T10: AEAD gens are alloc-observed (authsize last — the
    // fixture keys then widths each transform).
    assert!(
        fresh.iter().any(|g| !g.first_seen
            && g.configs >= 2
            && g.last_config_site == LTFM_SITE_SETAUTHSIZE),
        "marked aead configs joined an alloc-observed gen: {fresh:?}"
    );
    assert!(
        fresh.iter().any(|g| g.last_config_len == 16),
        "length scalars captured (sizes, not contents): {fresh:?}"
    );
    // THE TRIPWIRE — raw pre-decode transport first (non-vacuous:
    // records flowed), then every public view.
    assert!(
        !raw_all.is_empty(),
        "raw tap captured records (non-vacuous scan)"
    );
    assert_eq!(
        scan_raw_transport(&raw_all),
        None,
        "marker bytes in tapped raw transport (pre-close + close drain)"
    );
    let rendered = format!(
        "{:?}\n{:?}\n{:?}\n{:?}\n{:?}",
        gens,
        stats,
        post,
        completed,
        sensor
            .registry()
            .map(|r| format!("{r:?}"))
            .unwrap_or_default(),
    );
    assert!(
        !transport_carries_marker(rendered.as_bytes()),
        "no secret bytes in lifecycle views: {rendered}"
    );
    for g in &gens {
        let names = format!("{}\n{}", g.req_name, g.drv_name);
        assert!(
            !transport_carries_marker(names.as_bytes()),
            "no secret bytes in provenance names: {g:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// v0.5.0 Task H2(b), canary gap 4b (lifecycle side): live-traversal
// legs for AAD, digest, signature, and RNG-output markers through
// the request-lifecycle sensor (NOT_RUN here; coordinator runs via
// `scripts/sudo-lane.sh`).
//
// Only the AAD marker traverses hooked lifecycle edges (the AEAD op
// lanes chase assoclen/authsize scalars); the digest, signature, and
// RNG-output paths have no lifecycle hook, so their legs prove
// kernel traversal under a flowing record window (oracle rc 0 +
// flowing completions) and the scans prove lifecycle records/views
// never picked the bytes up (chase confinement).
// ---------------------------------------------------------------------------

/// 32B AAD marker (twin of the aggregate-side `H2_CANARY_AAD` in
/// `kcrypto_canary.rs` — same value, separate test crate).
const LC_CANARY_AAD: &[u8; 32] = b"KPROBE-CANARY-AD-BUFFER-01234567";

/// Exact lane env-gate marker (sudo_lane.py matches the complete line).
fn lc_print_env_gate_skip(test: &str, prereq: &str) {
    println!("{}", lc_env_gate_skip_line(test, prereq));
}

/// The exact marker line (split from the printer so the R2-I1
/// no-over-fix test pins the spelling byte-for-byte; mirrors the
/// canary file's `env_gate_skip_line`).
fn lc_env_gate_skip_line(test: &str, prereq: &str) -> String {
    format!("SKIP (env-gated): {test} requires {prereq}; see docs/lane-environment.md")
}

/// `accept` an op socket (asserts — broken control fails loud).
fn lc_accept(fd: i32) -> i32 {
    let op = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
    assert!(
        op >= 0,
        "AF_ALG accept failed: {}",
        std::io::Error::last_os_error()
    );
    op
}

/// Read exactly `out.len()` bytes (short reads fail loud).
fn lc_read_exact(fd: i32, out: &mut [u8], stage: &str) {
    let mut got = 0;
    while got < out.len() {
        // SAFETY: `out[got..]` is live for the read.
        let n = unsafe {
            libc::read(
                fd,
                out[got..].as_mut_ptr().cast::<libc::c_void>(),
                out.len() - got,
            )
        };
        assert!(n > 0, "{stage} failed: {}", std::io::Error::last_os_error());
        got += n as usize;
    }
}

/// One AEAD op with explicit AAD (`assoc || msg` in, assoc echo
/// first out). Mirrors the `kcrypto_perf.py` AEAD driver.
fn lc_aead_op(op: i32, enc: bool, iv: &[u8], assoc: &[u8], msg: &[u8], out_len: usize) -> Vec<u8> {
    const SOL_ALG: libc::c_int = 279;
    const ALG_SET_OP: libc::c_int = 3;
    const ALG_SET_IV: libc::c_int = 2;
    let mut payload = Vec::with_capacity(assoc.len() + msg.len());
    payload.extend_from_slice(assoc);
    payload.extend_from_slice(msg);
    let iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cbuf = [0u8; 256];
    // SAFETY: null pointers and zero lengths form an empty Linux msghdr;
    // initialize libc-specific padding before supplying the two live buffers.
    let mut msgh: libc::msghdr = unsafe { std::mem::zeroed() };
    msgh.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msgh.msg_iovlen = 1;
    msgh.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
    msgh.msg_controllen = cbuf.len() as _;
    // SAFETY: `cbuf`/`payload` outlive the `sendmsg`; cmsg writes
    // stay in bounds (callers cap iv at 16B, buffer is 256B).
    unsafe {
        let first = libc::CMSG_FIRSTHDR(&msgh);
        assert!(!first.is_null(), "AEAD cmsg space");
        (*first).cmsg_level = SOL_ALG;
        (*first).cmsg_type = ALG_SET_OP;
        (*first).cmsg_len = libc::CMSG_LEN(4) as _;
        (libc::CMSG_DATA(first) as *mut u32).write_unaligned(u32::from(enc));
        let second = libc::CMSG_NXTHDR(&msgh, first);
        assert!(!second.is_null(), "AEAD cmsg-iv space");
        (*second).cmsg_level = SOL_ALG;
        (*second).cmsg_type = ALG_SET_IV;
        (*second).cmsg_len = libc::CMSG_LEN(4 + iv.len() as u32) as _;
        let data = libc::CMSG_DATA(second);
        (data as *mut u32).write_unaligned(iv.len() as u32);
        std::ptr::copy_nonoverlapping(iv.as_ptr(), data.add(4), iv.len());
        msgh.msg_controllen = (libc::CMSG_SPACE(4) + libc::CMSG_SPACE(4 + iv.len() as u32)) as _;
        let sent = libc::sendmsg(op, &msgh, 0);
        assert!(
            sent >= 0,
            "AEAD sendmsg failed: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(sent as usize, payload.len(), "AEAD short sendmsg");
    }
    let mut out = vec![0u8; out_len];
    lc_read_exact(op, &mut out, "AEAD recv");
    out
}

/// One hash op; returns the digest bytes (the scan marker).
fn lc_hash_once(op: i32, msg: &[u8], digest_len: usize) -> Vec<u8> {
    // SAFETY: `msg` outlives the call.
    let sent = unsafe {
        libc::send(
            op,
            msg.as_ptr().cast::<libc::c_void>(),
            msg.len(),
            libc::MSG_MORE,
        )
    };
    assert!(
        sent >= 0,
        "hash send failed: {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(sent as usize, msg.len(), "hash short send");
    // SAFETY: null base with zero length sends nothing (flush idiom).
    let flushed = unsafe { libc::send(op, std::ptr::null(), 0, 0) };
    assert!(
        flushed >= 0,
        "hash flush failed: {}",
        std::io::Error::last_os_error()
    );
    let mut out = vec![0u8; digest_len];
    lc_read_exact(op, &mut out, "hash recv");
    out
}

/// RSA keymat for the signature leg (openssl pkcs8 DER + pdata in an
/// exclusively-created 0700 dir, RAII-removed).
struct LcKeymat {
    dir: std::path::PathBuf,
    priv_der: std::path::PathBuf,
    pdata: std::path::PathBuf,
}

impl Drop for LcKeymat {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn lc_keymat(test: &str, prereq: &str) -> Option<LcKeymat> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut dir = None;
    for attempt in 0..16u32 {
        let cand = std::env::temp_dir().join(format!(
            "kprobe-h2lc-oracle-{test}-{}-{attempt}",
            std::process::id()
        ));
        match std::fs::DirBuilder::new().mode(0o700).create(&cand) {
            Ok(()) => {
                dir = Some(cand);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                println!("SKIP: cannot create {cand:?}: {err}");
                return None;
            }
        }
    }
    let Some(dir) = dir else {
        println!("SKIP: scratch dir namespace exhausted (16 stale dirs?)");
        return None;
    };
    let km = LcKeymat {
        priv_der: dir.join("priv.der"),
        pdata: dir.join("pdata.bin"),
        dir,
    };
    let run = |prog: &str, args: &[&str]| -> Option<()> {
        let out = match std::process::Command::new(prog)
            .args(args)
            .current_dir(&km.dir)
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                println!("h2lc oracle: cannot run {prog} (missing tool)");
                lc_print_env_gate_skip(test, prereq);
                return None;
            }
            Err(err) => {
                println!("SKIP: h2lc oracle cannot run {prog}: {err:?}");
                return None;
            }
        };
        if out.status.success() {
            return Some(());
        }
        // A failing openssl run is breakage, never host-prereq
        // variance (R2-I1 mirror of the canary I-2 closure):
        // openssl touches no keyring, and the lane doc lists no
        // openssl failure among the env-skip shapes. Loud `SKIP:`
        // (lane FAIL), never the env-gate marker.
        println!(
            "SKIP: h2lc oracle: {prog} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
        None
    };
    run(
        "openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            "key.pem",
            "-out",
            "cert.der",
            "-outform",
            "DER",
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=kryprobe-h2lc-oracle",
        ],
    )?;
    run(
        "openssl",
        &[
            "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER", "-out", "priv.der",
        ],
    )?;
    if std::fs::write(&km.pdata, b"0123456789abcde").is_err() {
        println!("SKIP: cannot write pdata");
        return None;
    }
    Some(km)
}

/// Recognized prerequisite-absence exit codes for the H2LC
/// keyctl sign script (tier-1 R2-I1, malfunction-as-skip class —
/// mirror of the canary `h2_keyctl_prereq_reason`). The sign leg
/// stages exactly two typed sentinels (`|| exit 14` padd,
/// `|| exit 17` sign), and docs/lane-environment.md
/// (`keyutils-working-pkey`) env-skips exactly these host shapes. No
/// other code is recognized here: 15/16/18 belong to the canary
/// scripts' encrypt/decrypt/verify stages, never to this leg, so
/// they stay loud. Returns the lane log reason for a recognized
/// code, `None` for anything else (sh errors, keyctl usage
/// failures — all breakage, never a skip).
fn h2lc_keyctl_prereq_reason(code: i32) -> Option<&'static str> {
    match code {
        14 => Some("padd failed (needs pkcs8_key_parser / session keyring)"),
        17 => Some("sign failed (FIPS pkcs1pad refusal?)"),
        _ => None,
    }
}

/// Classified H2LC keyctl session outcome (R2-I1, mirrors
/// `H2KeyctlOutcome`): success passes through, `PrereqAbsent`
/// carries the env-gate reason, and `UnexpectedFailure` carries the
/// raw status text for the loud lane-FAIL line — a crash/signal/
/// unrecognized exit is NEVER a skip (the lane FAILs on the `SKIP:`
/// text, never ENV_GATED_SKIP; see scripts/sudo_lane.py::
/// body_verdict).
enum H2lcKeyctlOutcome {
    Success,
    PrereqAbsent(&'static str),
    UnexpectedFailure(String),
}

fn h2lc_keyctl_outcome(status: &std::process::ExitStatus) -> H2lcKeyctlOutcome {
    if status.success() {
        return H2lcKeyctlOutcome::Success;
    }
    match status.code().and_then(h2lc_keyctl_prereq_reason) {
        Some(reason) => H2lcKeyctlOutcome::PrereqAbsent(reason),
        // Signal death has no code (`code()` is None) and lands
        // here alongside every unrecognized nonzero.
        None => H2lcKeyctlOutcome::UnexpectedFailure(status.to_string()),
    }
}

/// Index of the first tapped record carrying `needle`, or `None`.
fn raw_carries_bytes(raw_all: &[Vec<u8>], needle: &[u8]) -> Option<usize> {
    raw_all.iter().position(|record| {
        record.len() >= needle.len() && record.windows(needle.len()).any(|w| w == needle)
    })
}

#[test]
fn h2lc_aad_marker_pins_needle_prefix_and_width() {
    assert_eq!(LC_CANARY_AAD.len(), 32);
    assert!(LC_CANARY_AAD.starts_with(b"KPROBE-CANARY"));
}

#[test]
fn h2lc_raw_carries_bytes_trips_on_exact_needles() {
    let digest = vec![0x5Du8; 32];
    let clean = vec![vec![0u8; 112], vec![1u8; 112]];
    assert_eq!(raw_carries_bytes(&clean, &digest), None);
    let mut dirty = vec![0u8; 112];
    dirty[48..80].copy_from_slice(&digest);
    assert_eq!(
        raw_carries_bytes(&[vec![0u8; 112], dirty], &digest),
        Some(1)
    );
    // A needle longer than the record never trips (no panic).
    assert_eq!(raw_carries_bytes(&[vec![0u8; 8]], &digest), None);
}

#[test]
fn h2lc_keyctl_outcome_recognized_absent_is_skip_shaped() {
    // R2-I1 no-over-fix control: the sign leg's own stage
    // sentinels (14 padd, 17 sign) still classify prereq-absent
    // (the marker path), through REAL child statuses.
    for code in [14, 17] {
        let out = std::process::Command::new("sh")
            .args(["-c", &format!("exit {code}")])
            .output()
            .expect("sh must run");
        assert!(!out.status.success());
        assert!(
            matches!(
                h2lc_keyctl_outcome(&out.status),
                H2lcKeyctlOutcome::PrereqAbsent(_)
            ),
            "exit {code} must stay a recognized prereq absence"
        );
        assert!(h2lc_keyctl_prereq_reason(code).is_some());
    }
    // The marker the prereq-absent arm prints is lane-exact.
    assert_eq!(
        lc_env_gate_skip_line("lifecycle_canary_extended_markers", "keyutils-working-pkey"),
        "SKIP (env-gated): lifecycle_canary_extended_markers requires keyutils-working-pkey; see docs/lane-environment.md"
    );
}

#[test]
fn h2lc_keyctl_outcome_crash_and_stray_nonzero_stay_loud() {
    // Tier-1 R2-I1 replay: a crashing oracle child (SIGSEGV, the
    // simulated crash) and a nonzero outside the recognized set must
    // NEVER classify prereq-absent — both stay loud (lane FAIL,
    // never skip). 15/16/18 are stray HERE (canary-only stages —
    // this leg stages no encrypt/decrypt/verify), so they stay loud
    // too.
    let segv = std::process::Command::new("sh")
        .args(["-c", "kill -11 $$"])
        .output()
        .expect("sh must run");
    assert!(
        segv.status.code().is_none(),
        "a SIGSEGV death carries no exit code"
    );
    assert!(
        matches!(
            h2lc_keyctl_outcome(&segv.status),
            H2lcKeyctlOutcome::UnexpectedFailure(_)
        ),
        "a crashed child must stay loud"
    );
    for code in [1, 2, 3, 13, 15, 16, 18, 19, 126, 127] {
        let out = std::process::Command::new("sh")
            .args(["-c", &format!("exit {code}")])
            .output()
            .expect("sh must run");
        assert!(
            matches!(
                h2lc_keyctl_outcome(&out.status),
                H2lcKeyctlOutcome::UnexpectedFailure(_)
            ),
            "exit {code} is outside the recognized set — must stay loud"
        );
        assert!(h2lc_keyctl_prereq_reason(code).is_none());
    }
    // Exit 0 is success, never either failure arm.
    let ok = std::process::Command::new("sh")
        .args(["-c", "exit 0"])
        .output()
        .expect("sh must run");
    assert!(matches!(
        h2lc_keyctl_outcome(&ok.status),
        H2lcKeyctlOutcome::Success
    ));
}

#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn lifecycle_canary_extended_markers() {
    const TEST: &str = "lifecycle_canary_extended_markers";
    const AEAD_PREREQ: &str = "afalg-aead-gcm";
    let _guard = suite_guard();
    use kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleSensor;
    use kryprobe_testkit::alg_fixture::{
        CANARY_IV, CANARY_KEY, CANARY_PT, aead_canary_roundtrip, skcipher_decrypt_once_with,
        skcipher_encrypt_once_with,
    };
    assert!(
        LC_CANARY_AAD.starts_with(b"KPROBE-CANARY"),
        "AAD marker must start with the needle"
    );
    if unsafe { libc::geteuid() } != 0 {
        println!("SKIP: lifecycle extended canary needs root (sudo lane)");
        return;
    }
    if std::fs::metadata("/sys/kernel/btf/vmlinux").is_err() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    let object = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("kryprobe-bpf")
        .join("kcrypto-lifecycle.bpf.o");
    if !object.is_file() {
        println!("SKIP: missing BPF lifecycle object — run `cargo xtask build --bpf`");
        return;
    }
    let bytes = std::fs::read(&object).expect("test fixture must be readable");
    let (mut sensor, _) = LifecycleSensor::bring_up(&bytes, None).expect("host sensor must attach");
    let pre = sensor.ledger().expect("pre-canary ledger");
    assert!(
        sensor.take_completed().is_empty(),
        "fresh sensor holds no completions"
    );
    // Base traffic (marked skcipher pair — completions + joins flow).
    let fd = afalg_bind_skcipher("cbc(aes)");
    afalg_set_key(fd, CANARY_KEY);
    let ct = skcipher_encrypt_once_with(fd, CANARY_IV, CANARY_PT).expect("marked encrypt");
    let pt = skcipher_decrypt_once_with(fd, CANARY_IV, &ct).expect("marked decrypt");
    assert_eq!(pt, *CANARY_PT, "decrypt roundtrips the marked plaintext");
    unsafe { libc::close(fd) };
    // AAD leg: gcm(aes) with NEEDLE-prefixed associated data (the
    // AEAD op lanes chase assoclen/authsize — hooked traversal).
    let afd = afalg_bind("aead", "gcm(aes)");
    afalg_set_key(afd, CANARY_KEY);
    afalg_set_authsize(afd, 16);
    let aop = lc_accept(afd);
    let assoclen: u32 = LC_CANARY_AAD.len() as u32;
    let aclen = unsafe {
        libc::setsockopt(
            aop,
            279,
            4,
            (&assoclen as *const u32).cast::<libc::c_void>(),
            4,
        )
    };
    if aclen != 0 {
        // Kernels refusing ASSOCLEN (EOPNOTSUPP on RHEL 6.12 FIPS,
        // both fds) cannot carry nonzero-AAD AF_ALG traffic — the
        // AAD leg is inapplicable, skip loud.
        println!(
            "lifecycle AAD leg: AEAD assoclen failed: {}",
            std::io::Error::last_os_error()
        );
        lc_print_env_gate_skip(TEST, AEAD_PREREQ);
        return;
    }
    let mut iv12 = [0u8; 12];
    iv12.copy_from_slice(&CANARY_IV[..12]);
    for i in 0..3u32 {
        let enc = lc_aead_op(aop, true, &iv12, LC_CANARY_AAD, CANARY_PT, 80);
        assert_eq!(&enc[..32], LC_CANARY_AAD, "AAD traverses (assoc echo {i})");
        let dec = lc_aead_op(aop, false, &iv12, &enc[..32], &enc[32..], 64);
        assert_eq!(&dec[32..], CANARY_PT, "AAD roundtrip {i}");
    }
    unsafe {
        libc::close(aop);
        libc::close(afd);
    }
    // Marker AEAD roundtrip (base coverage: tag-EBADMSG path).
    let counts = aead_canary_roundtrip("gcm(aes)", 1).expect("marked AEAD roundtrip");
    assert_eq!((counts.enc, counts.dec), (1, 1), "AEAD legs ran");
    // Digest leg: sha256 over NEEDLE plaintext (no lifecycle hash
    // hook — oracle rc 0 under a flowing window + scan below).
    let hfd = afalg_bind("hash", "sha256");
    let hop = lc_accept(hfd);
    let digest = lc_hash_once(hop, CANARY_PT, 32);
    assert_eq!(digest.len(), 32, "sha256 digest width");
    unsafe {
        libc::close(hop);
        libc::close(hfd);
    }
    // Signature leg: RSA pkey_sign (unhooked path — scan below).
    let sig = {
        const SIG_PREREQ: &str = "keyutils-working-pkey";
        let Some(km) = lc_keymat(TEST, SIG_PREREQ) else {
            return;
        };
        let out = std::process::Command::new("keyctl")
            .arg("session")
            .arg("-")
            .arg("sh")
            .arg("-c")
            .arg("P=$(keyctl padd asymmetric kp @s < \"$1\") || exit 14; keyctl pkey_sign \"$P\" 0 \"$2\" enc=pkcs1 > \"$3/sig.bin\" || exit 17")
            .arg("sh")
            .arg(&km.priv_der)
            .arg(&km.pdata)
            .arg(&km.dir)
            .output();
        let out = match out {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                println!("h2lc oracle: cannot run keyctl (missing tool)");
                lc_print_env_gate_skip(TEST, SIG_PREREQ);
                return;
            }
            Err(err) => {
                println!("SKIP: h2lc oracle cannot run keyctl: {err:?}");
                return;
            }
        };
        // R2-I1: the exit classifies (canary I-2 mirror) — a
        // RECOGNIZED prerequisite absence (the 14/17 stage
        // sentinels) prints the exact env-gate marker, while a
        // crash, signal death, or unrecognized nonzero prints the
        // loud `SKIP:` lane-FAIL line (fail, never skip).
        println!(
            "keyctl session rc={} stdout={:?} stderr={:?}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        match h2lc_keyctl_outcome(&out.status) {
            H2lcKeyctlOutcome::Success => {}
            H2lcKeyctlOutcome::PrereqAbsent(reason) => {
                println!("h2lc oracle: keyctl session prereq-absent ({reason})");
                lc_print_env_gate_skip(TEST, SIG_PREREQ);
                return;
            }
            H2lcKeyctlOutcome::UnexpectedFailure(status) => {
                println!(
                    "SKIP: h2lc oracle: keyctl session FAILED unexpectedly (status={status} — crash or unrecognized failure, not a recognized prereq absence; lane FAIL, never a skip)"
                );
                return;
            }
        }
        let sig = std::fs::read(km.dir.join("sig.bin")).expect("sig written");
        assert!(
            sig.len() >= 128,
            "RSA signature non-trivial: {}B",
            sig.len()
        );
        sig
    };
    // RNG-output leg: raw generator bytes (unobservable by design).
    let rngout = {
        const RNG_PREREQ: &str = "afalg-rng-std";
        let rfd = unsafe { libc::socket(libc::AF_ALG, libc::SOCK_SEQPACKET, 0) };
        if rfd < 0 {
            println!("h2lc RNG leg: AF_ALG socket failed");
            lc_print_env_gate_skip(TEST, RNG_PREREQ);
            return;
        }
        let mut addr = [0u8; 88];
        addr[0..2].copy_from_slice(&(libc::AF_ALG as u16).to_le_bytes());
        addr[2..5].copy_from_slice(b"rng");
        addr[24..30].copy_from_slice(b"stdrng");
        // SAFETY: `addr` is a live 88-byte `sockaddr_alg`.
        let bound = unsafe { libc::bind(rfd, addr.as_ptr() as *const libc::sockaddr, 88) };
        if bound != 0 {
            unsafe { libc::close(rfd) };
            println!(
                "h2lc RNG leg: rng/stdrng bind failed: {}",
                std::io::Error::last_os_error()
            );
            lc_print_env_gate_skip(TEST, RNG_PREREQ);
            return;
        }
        let rop = lc_accept(rfd);
        let mut rngout = [0u8; 32];
        lc_read_exact(rop, &mut rngout, "rng output");
        unsafe {
            libc::close(rop);
            libc::close(rfd);
        }
        rngout.to_vec()
    };
    // Drain with the raw tap (mirror the base canary: pre-close
    // rounds + tapped close — every consumed record scanned).
    let mut raw_all: Vec<Vec<u8>> = Vec::new();
    for _ in 0..8 {
        let (drained, raw) = sensor.drain_once_raw(8192).expect("drain");
        raw_all.extend(raw);
        if drained.records == 0 && !drained.busy {
            break;
        }
    }
    let completed = sensor.take_completed();
    sensor.close_input().expect("disarm+detach");
    let (quiet, close_raw) = sensor.drain_quiet_raw().expect("tapped quiet drain");
    raw_all.extend(close_raw);
    assert!(quiet.quiet, "close must reach a quiet round");
    let post = sensor.ledger().expect("post-canary ledger");
    // Positive controls: AEAD op lanes paired (roundtrip + 3 AAD
    // roundtrips), sk setkey pair, completions flowed.
    let d = |lane: usize| post.edge_hits[lane] - pre.edge_hits[lane];
    assert!(
        d(18) >= 4 && d(18) == d(19),
        "marked aead-encrypt pairs: {:?}",
        post.edge_hits
    );
    assert!(
        d(20) >= 4 && d(20) == d(21),
        "marked aead-decrypt pairs: {:?}",
        post.edge_hits
    );
    assert!(
        d(8) >= 1 && d(8) == d(9),
        "marked sk setkey pair: {:?}",
        post.edge_hits
    );
    assert!(
        completed.len() >= 5,
        "marked ops completed records: {}",
        completed.len()
    );
    assert!(
        !raw_all.is_empty(),
        "raw tap captured records (non-vacuous scan)"
    );
    println!(
        "ORACLE: sk pair + 4 AEAD roundtrips (3 with AAD) + 1 digest + 1 sign + 1 RNG read, all rc 0"
    );
    // THE TRIPWIRES: NEEDLE needles (inputs + AAD) plus the exact
    // pseudorandom markers, over raw transport first, then views.
    assert_eq!(
        scan_raw_transport(&raw_all),
        None,
        "marker bytes in tapped raw transport"
    );
    assert_eq!(
        raw_carries_bytes(&raw_all, &digest),
        None,
        "digest bytes in tapped raw transport"
    );
    assert_eq!(
        raw_carries_bytes(&raw_all, &sig),
        None,
        "signature bytes in tapped raw transport"
    );
    assert_eq!(
        raw_carries_bytes(&raw_all, &rngout),
        None,
        "RNG-output bytes in tapped raw transport"
    );
    let gens = sensor.tfm().generations();
    let stats = sensor.tfm().stats();
    let rendered = format!(
        "{:?}\n{:?}\n{:?}\n{:?}\n{:?}",
        gens,
        stats,
        post,
        completed,
        sensor
            .registry()
            .map(|r| format!("{r:?}"))
            .unwrap_or_default(),
    );
    assert!(
        !transport_carries_marker(rendered.as_bytes()),
        "no secret bytes in lifecycle views"
    );
    for (what, needle) in [
        ("digest", digest.as_slice()),
        ("signature", sig.as_slice()),
        ("RNG-output", rngout.as_slice()),
    ] {
        assert!(
            rendered.len() < needle.len()
                || !rendered
                    .as_bytes()
                    .windows(needle.len())
                    .any(|w| w == needle),
            "{what} bytes in lifecycle views"
        );
    }
    for g in &gens {
        let names = format!("{}\n{}", g.req_name, g.drv_name);
        assert!(
            !transport_carries_marker(names.as_bytes()),
            "no secret bytes in provenance names: {g:?}"
        );
    }
}

/// Host F05 proof (T07-04): a transform bound + keyed BEFORE the
/// sensor attaches is op-first-seen — its generation carries the
/// runtime-selected driver (checked against the independent
/// /proc/crypto winner oracle) with EMPTY creation provenance
/// (allocation/requested name/previous configuration unknown: the
/// alloc + setkey ran pre-attach, so configs == 0 and epoch == 0).
#[test]
#[ignore = "BPF lane: run with scripts/sudo-lane.sh (needs root + BTF + built BPF object)"]
fn host_op_first_seen_carries_selected_driver() {
    let _guard = suite_guard();
    use kryprobe_privilege::kcrypto_lifecycle::sensor::LifecycleSensor;
    if unsafe { libc::geteuid() } != 0 {
        println!("SKIP: F05 oracle needs root (sudo lane)");
        return;
    }
    if std::fs::metadata("/sys/kernel/btf/vmlinux").is_err() {
        println!("SKIP: no /sys/kernel/btf/vmlinux on this host");
        return;
    }
    let object = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("kryprobe-bpf")
        .join("kcrypto-lifecycle.bpf.o");
    if !object.is_file() {
        println!("SKIP: missing BPF lifecycle object — run `cargo xtask build --bpf`");
        return;
    }
    // Pre-attach: bind + key (the sensor observes NEITHER — its
    // first sighting of this transform is the op submit below).
    let fd = afalg_bind_skcipher("cbc(aes)");
    afalg_set_key(fd, &[0x5au8; 32]);
    let bytes = std::fs::read(&object).expect("test fixture must be readable");
    let (mut sensor, _) = LifecycleSensor::bring_up(&bytes, None).expect("host sensor must attach");
    let pre_gens = sensor.tfm().generations().len();
    // Post-attach: exactly one encrypt on the pre-bound socket.
    kryprobe_testkit::alg_fixture::skcipher_encrypt_once(fd)
        .expect("pre-bound encrypt must succeed");
    for _ in 0..4 {
        let drained = sensor.drain_once(8192).expect("drain");
        if drained.records == 0 && !drained.busy {
            break;
        }
    }
    // The oracle reads the live inventory (fd held), then the
    // socket closes — all assertions run after release.
    let expected_drv = proc_crypto_winning_driver("cbc(aes)");
    unsafe { libc::close(fd) };
    let _ = sensor.take_completed();
    sensor.close_input().expect("disarm+detach");
    let quiet = sensor.drain_quiet().expect("quiet drain");
    assert!(quiet.quiet, "close must reach a quiet round");
    let post = sensor.ledger().expect("post-op ledger");
    eprintln!(
        "f05-oracle: edge={:?} tfm={:?} gens={:?}",
        post.edge_hits,
        sensor.tfm().stats(),
        sensor.tfm().generations(),
    );
    // Op pairs ran post-attach (quiet host brackets the window —
    // the same assumption the alloc E2E already makes): one per
    // encrypt API call. cbc(aes) on aesni hosts resolves through
    // cryptd, whose child call trips the hook too (outer +
    // cryptd-inner = 2 pairs); other hosts see 1 — the count is
    // driver-shaped, the per-generation properties are not.
    let submits = post.edge_hits[0];
    assert!(
        submits >= 1,
        "the encrypt ran through the hooked API: {submits}"
    );
    assert_eq!(post.edge_hits[1], submits, "every submit returns");
    // The op-first-seen generations: selected drivers captured
    // (oracle), creation provenance empty (pre-attach truth).
    let gens = sensor.tfm().generations();
    let fresh: Vec<_> = gens.iter().skip(pre_gens).collect();
    assert_eq!(
        fresh.len() as u64,
        submits,
        "one generation per op pair: {fresh:?}"
    );
    assert!(
        fresh.iter().any(|g| g.drv_name == expected_drv),
        "outer driver matches /proc/crypto winner: {fresh:?}"
    );
    for g in &fresh {
        assert!(g.first_seen, "op-first sighting: {g:?}");
        assert!(!g.drv_name.is_empty(), "selected driver captured: {g:?}");
        assert!(!g.drv_truncated, "short driver never truncates: {g:?}");
        assert!(g.req_name.is_empty(), "requested name unknown: {g:?}");
        assert_eq!(g.configs, 0, "pre-attach setkey unobserved: {g:?}");
        assert_eq!(g.epoch, 0, "no observed configuration: {g:?}");
        assert!(
            g.retired && !g.ambiguous,
            "close destroy retires exactly: {g:?}"
        );
    }
}

#[test]
fn p3_generation_for_frontend_resolves_live_only() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000_u64;
    assert_eq!(
        tracker.generation_for_frontend(f1, false),
        None,
        "unmapped → None"
    );
    assert_eq!(
        tracker.generation_for_frontend(0, false),
        None,
        "zero → None"
    );
    assert_eq!(
        tracker.generation_for_frontend(u64::MAX, false),
        None,
        "wrapping offset → None"
    );
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    assert_eq!(tracker.generation_for_frontend(f1, false), Some(1));
    // First-seen admission resolves the same way.
    let f2 = 0xFFFF_8880_0000_2000_u64;
    assert_eq!(tracker.admit_first_seen(f2, "sel", false, false), Some(2));
    assert_eq!(tracker.generation_for_frontend(f2, false), Some(2));
    // A proved final-free unbinds: the retired id never rebinds.
    tracker.feed(&destroy_entry(4, f1 + 8, 1, 1));
    tracker.feed(&destroy_return(4));
    assert_eq!(
        tracker.generation_for_frontend(f1, false),
        None,
        "retired → None"
    );
    assert_eq!(
        tracker.generation_for_frontend(f2, false),
        Some(2),
        "G2 undisturbed"
    );
    // Realloc at the freed base binds the NEW lifetime only.
    tracker.feed(&alloc_entry(6, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(6, f1, b"drv"));
    assert_eq!(tracker.generation_for_frontend(f1, false), Some(3));
}

#[test]
fn p3_epoch_for_frontend_pins_success_eras() {
    let mut tracker = TransformTracker::new(16, 8, 8, true);
    let f1 = 0xFFFF_8880_0000_1000_u64;
    assert_eq!(
        tracker.epoch_for_frontend(f1, false),
        None,
        "unmapped → None"
    );
    tracker.feed(&alloc_entry(2, b"kxcipher", 0, 0));
    tracker.feed(&alloc_return_ok(2, f1, b"drv"));
    assert_eq!(
        tracker.epoch_for_frontend(f1, false),
        Some(0),
        "unconfigured era"
    );
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 4, f1, 16));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 4, -22));
    assert_eq!(
        tracker.epoch_for_frontend(f1, false),
        Some(0),
        "failed rekey moves nothing"
    );
    tracker.feed(&config_entry(LTFM_SITE_SETKEY_SK, 6, f1, 16));
    tracker.feed(&config_return(LTFM_SITE_SETKEY_SK, 6, 0));
    assert_eq!(
        tracker.epoch_for_frontend(f1, false),
        Some(1),
        "success bumps"
    );
    assert_eq!(tracker.epoch_for_frontend(0, false), None);
}
