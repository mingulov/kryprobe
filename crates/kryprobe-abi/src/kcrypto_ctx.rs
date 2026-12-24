// SPDX-License-Identifier: GPL-3.0-or-later
//! ctx-v1 context-accounting wire layouts (ADR-0008): userspace mirrors
//! of the Task-02 BPF-side structs.
//!
//! Twin direction (same rule as [`crate::kcrypto_agg`]): the BPF sensor
//! owns the originals; this module mirrors field order, sizes, and enum
//! values. Drift backstops: the layout pins in
//! `crates/kryprobe-abi/tests/ctx_layout.rs` fail on any change, and the
//! Task-02 BPF twin + privileged exactness suite join the backstop when
//! the BPF side lands. Until then this module is the frozen reference
//! the BPF twin must match byte-for-byte.
//!
//! `no_std` (`core`-only): integers are native little-endian on the
//! supported x86-64 target.

/// `KCTX` capacity: context rows (`max_entries = 1024`, ADR-0008 §(c)).
pub const KCTX_MAX_ENTRIES: u32 = 1024;

/// `VCtx` value size in bytes (7 × u64 head + the v0.5.0 P3 AEAD
/// tail: 4 × u64 sums/tallies + u32 value + u32 flag + 2 × u64
/// tallies).
pub const VCTX_SIZE: usize = 112;

/// `KCtxKey` size in bytes.
pub const KCTX_KEY_SIZE: usize = 48;

/// Ring kind `KCtl.kind`: `KCTX` insert refused (map full), first per
/// `kh`. The 48-byte ring layout is unchanged; only the kind value is
/// new. Twin to follow in Task 02.
pub const KCTL_CTX_OVERFLOW: u8 = 6;

/// `KCTX_DROPS` value: exact per-CPU refused-insert count (a real u64
/// count, never a saturating flag). `PerCpuArray<u64>` with one slot
/// per program (ADR-0013; was 1 shared slot).
pub const KCTX_DROPS_SLOTS: u32 = super::kcrypto_agg::N_KPROGS;

/// `KCTLCLOSED` value (M1 control ABI v1, ADR-0009): fence closed flag,
/// 0 = open, nonzero = closed. `Array<u8>` with 1 slot, written by
/// userspace close, read by BPF admission.
pub const KCTLCLOSED_OPEN: u8 = 0;
/// Closed flag value written at fence close.
pub const KCTLCLOSED_CLOSED: u8 = 1;

/// `KCTLCOUNT` value (M1 control ABI v1, ADR-0009): per-CPU
/// active-writer count. `PerCpuArray<u64>` with one slot per program
/// (ADR-0013; was 1 shared slot); BPF owns its own lane with plain
/// ops (no BPF atomic RMW exists on this target), userspace folds
/// all lanes × slots at drain-wait.
pub const KCTLCOUNT_SLOTS: u32 = super::kcrypto_agg::N_KPROGS;

/// Key of `KCTX` and `KWHO`: accounting identity (48B, `repr(C)`, align 8, no
/// padding).
///
/// `kh` is [`crate::kcrypto_agg::kh_of`] over the full `KAgg` row;
/// `cgroup`/`start_ns` zero means unreadable (own bucket, never merged).
/// Twin (Task 02): `KCtxKey` in `crates/bpf-kcrypto/src/bin/kcrypto.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct KCtxKey {
    /// Row hash over the full `KAgg` row.
    pub kh: u64,
    /// Event-time cgroup id; 0 = unreadable.
    pub cgroup: u64,
    /// Event-time thread-group id.
    pub tgid: u32,
    /// Event-time uid (low 32).
    pub uid: u32,
    /// Task start time, boot-time ns; 0 = unreadable.
    pub start_ns: u64,
    /// Length of the key in use; 0 = none, or not known.
    pub key_bytes: u32,
    /// The error that the calls returned, negative; 0 = none.
    pub errno: i32,
    /// Where the calls return to; 0 = unknown. One process can use an
    /// algorithm at one place itself, and at another one as a part of a
    /// different algorithm.
    pub caller: u64,
}

impl KCtxKey {
    /// Manually-maintained field list (allowlist tripwire, declaration
    /// order — same deliberate friction as `KConfig::FIELDS`).
    pub const FIELDS: &[&str] = &[
        "kh",
        "cgroup",
        "tgid",
        "uid",
        "start_ns",
        "key_bytes",
        "errno",
        "caller",
    ];
}

/// Context counters (112B): `KCTX` value.
///
/// Same fold semantics as [`crate::kcrypto_agg::VAgg`] minus the
/// always-zero `lat` histogram (C4: no durations from a single edge).
/// Counters saturate (never wrap); `first_ns` stamps the first SEEN
/// exit edge per CPU lane and `last_ns` the last seen one. The v0.5.0
/// P3 AEAD tail folds alongside: byte sums and unknown-tallies sum
/// saturating, the tag width rides the unique agreed value while
/// every contributing lane agrees and none is mixed (any disagreement
/// folds to mixed with a zeroed value — consumers check `mixed`
/// before `value`, and `known` before trusting a zero (an unobserved
/// width folds to 0, while a chased zero is verbatim data)).
/// Non-AEAD rows hold a zero tail (the AEAD legs are the only
/// writers).
/// Twin (Task 02): `VCtx` in `crates/bpf-kcrypto/src/bin/kcrypto.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct VCtx {
    /// Observations attributed to this row.
    pub calls: u64,
    /// Attributed bytes.
    pub bytes: u64,
    /// Ok-classified observations.
    pub ok: u64,
    /// Error-classified observations.
    pub errors: u64,
    /// Queued-classified observations.
    pub queued: u64,
    /// First-observation time per lane (min-folded; 0 when `calls` is 0).
    pub first_ns: u64,
    /// Last-observation time per lane (max-folded).
    pub last_ns: u64,
    /// Summed `assoclen` over assoclen-valid AEAD observations.
    pub assoclen_bytes: u64,
    /// AEAD observations whose `assoclen` chase failed.
    pub assoclen_unknown: u64,
    /// Summed `cryptlen` over cryptlen-valid AEAD observations
    /// (validity-gated, unlike the legacy `bytes` head word).
    pub cryptlen_bytes: u64,
    /// AEAD observations whose `cryptlen` chase failed.
    pub cryptlen_unknown: u64,
    /// Tag width while unmixed (0 when mixed or unobserved).
    pub authsize_value: u32,
    /// Nonzero iff distinct tag widths were observed (folded
    /// normalized to 0/1).
    pub authsize_mixed: u32,
    /// AEAD observations with a valid `authsize` chase.
    pub authsize_known: u64,
    /// AEAD observations whose `authsize` chase failed.
    pub authsize_unknown: u64,
}

impl VCtx {
    /// Manually-maintained field list (allowlist tripwire, declaration
    /// order — same deliberate friction as `KConfig::FIELDS`).
    pub const FIELDS: &[&str] = &[
        "calls",
        "bytes",
        "ok",
        "errors",
        "queued",
        "first_ns",
        "last_ns",
        "assoclen_bytes",
        "assoclen_unknown",
        "cryptlen_bytes",
        "cryptlen_unknown",
        "authsize_value",
        "authsize_mixed",
        "authsize_known",
        "authsize_unknown",
    ];
}

/// Per-entry bytes of a full `KCTX` row at `ncpus` possible CPUs:
/// 48B shared key + 112B per lane (ADR-0008 §(b), lower bound before
/// kernel htab overhead).
#[must_use]
pub const fn kctx_entry_bytes(ncpus: u64) -> u64 {
    KCTX_KEY_SIZE as u64 + VCTX_SIZE as u64 * ncpus
}

/// Full-map bytes at `ncpus` possible CPUs (1024 entries).
#[must_use]
pub const fn kctx_map_bytes(ncpus: u64) -> u64 {
    KCTX_MAX_ENTRIES as u64 * kctx_entry_bytes(ncpus)
}

/// Fold per-CPU `VCtx` lanes into one total (same contract as
/// [`crate::kcrypto_agg::fold_vagg`]: saturating sums, min `first_ns`
/// over stamped busy lanes, max `last_ns`, zero stamps when idle). The AEAD
/// tail folds alongside: sums and unknown-tallies saturate, and the
/// tag width rides the unique value every contributing lane agrees
/// on (a lane contributes exactly when `authsize_known > 0` — its
/// `value` word is meaningless otherwise); any mixed lane or any two
/// distinct contributed values fold to mixed with a zeroed value.
#[must_use]
pub fn fold_vctx(lanes: &[VCtx]) -> VCtx {
    let mut out = VCtx::default();
    let mut first = u64::MAX;
    let mut any = false;
    let mut authsize: Option<u32> = None;
    let mut mixed = false;
    for lane in lanes {
        out.calls = out.calls.saturating_add(lane.calls);
        out.bytes = out.bytes.saturating_add(lane.bytes);
        out.ok = out.ok.saturating_add(lane.ok);
        out.errors = out.errors.saturating_add(lane.errors);
        out.queued = out.queued.saturating_add(lane.queued);
        out.assoclen_bytes = out.assoclen_bytes.saturating_add(lane.assoclen_bytes);
        out.assoclen_unknown = out.assoclen_unknown.saturating_add(lane.assoclen_unknown);
        out.cryptlen_bytes = out.cryptlen_bytes.saturating_add(lane.cryptlen_bytes);
        out.cryptlen_unknown = out.cryptlen_unknown.saturating_add(lane.cryptlen_unknown);
        out.authsize_known = out.authsize_known.saturating_add(lane.authsize_known);
        out.authsize_unknown = out.authsize_unknown.saturating_add(lane.authsize_unknown);
        out.last_ns = out.last_ns.max(lane.last_ns);
        if lane.calls > 0 && lane.first_ns != 0 {
            any = true;
            first = first.min(lane.first_ns);
        }
        if lane.authsize_mixed != 0 {
            mixed = true;
        }
        if lane.authsize_known > 0 {
            match authsize {
                None => authsize = Some(lane.authsize_value),
                Some(held) if held == lane.authsize_value => {}
                Some(_) => mixed = true,
            }
        }
    }
    out.first_ns = if any { first } else { 0 };
    if mixed {
        out.authsize_mixed = 1;
        out.authsize_value = 0;
    } else {
        out.authsize_mixed = 0;
        out.authsize_value = authsize.unwrap_or(0);
    }
    out
}

/// Checked [`fold_vctx`]: `None` when any counter lane-sum overflows
/// or any input counter is already saturated (ADR-0008 §(e):
/// saturation of any input counter refuses the receipt — never a
/// silent wrap). BPF counters saturate at `u64::MAX`, so a MAX input
/// word is saturated/corrupt by construction (N5); stamps are NOT
/// counters (`u64::MAX` is the `first_ns` idle sentinel) and stay
/// exempt, as do the authsize value/mixed words (a value and a flag,
/// never sums — a MAX tag width or a nonzero flag folds through;
/// mixed fails safe to unknown downstream). The receipt path
/// (`snapshot_ctx`) uses this; tick-path grouping keeps the
/// saturating fold (codebase precedent for non-receipt folds).
pub fn try_fold_vctx(lanes: &[VCtx]) -> Option<VCtx> {
    let mut out = VCtx::default();
    let mut first = u64::MAX;
    let mut any = false;
    let mut authsize: Option<u32> = None;
    let mut mixed = false;
    for lane in lanes {
        // N5: already-saturated inputs refuse even when the running
        // sum would not overflow (0 + MAX is exact but saturated).
        for word in [
            lane.calls,
            lane.bytes,
            lane.ok,
            lane.errors,
            lane.queued,
            lane.assoclen_bytes,
            lane.assoclen_unknown,
            lane.cryptlen_bytes,
            lane.cryptlen_unknown,
            lane.authsize_known,
            lane.authsize_unknown,
        ] {
            if word == u64::MAX {
                return None;
            }
        }
        out.calls = out.calls.checked_add(lane.calls)?;
        out.bytes = out.bytes.checked_add(lane.bytes)?;
        out.ok = out.ok.checked_add(lane.ok)?;
        out.errors = out.errors.checked_add(lane.errors)?;
        out.queued = out.queued.checked_add(lane.queued)?;
        out.assoclen_bytes = out.assoclen_bytes.checked_add(lane.assoclen_bytes)?;
        out.assoclen_unknown = out.assoclen_unknown.checked_add(lane.assoclen_unknown)?;
        out.cryptlen_bytes = out.cryptlen_bytes.checked_add(lane.cryptlen_bytes)?;
        out.cryptlen_unknown = out.cryptlen_unknown.checked_add(lane.cryptlen_unknown)?;
        out.authsize_known = out.authsize_known.checked_add(lane.authsize_known)?;
        out.authsize_unknown = out.authsize_unknown.checked_add(lane.authsize_unknown)?;
        out.last_ns = out.last_ns.max(lane.last_ns);
        if lane.calls > 0 && lane.first_ns != 0 {
            any = true;
            first = first.min(lane.first_ns);
        }
        if lane.authsize_mixed != 0 {
            mixed = true;
        }
        if lane.authsize_known > 0 {
            match authsize {
                None => authsize = Some(lane.authsize_value),
                Some(held) if held == lane.authsize_value => {}
                Some(_) => mixed = true,
            }
        }
    }
    out.first_ns = if any { first } else { 0 };
    if mixed {
        out.authsize_mixed = 1;
        out.authsize_value = 0;
    } else {
        out.authsize_mixed = 0;
        out.authsize_value = authsize.unwrap_or(0);
    }
    Some(out)
}

/// Decode one `u64` lane word; `None` on a short buffer.
fn lane_word(bytes: &[u8], at: usize) -> Option<u64> {
    bytes
        .get(at..at + 8)
        .map(|w| u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]))
}

/// Decode one `u32` field; `None` on a short buffer.
fn lane_u32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
}

/// Decode a `KCtxKey` map key from exactly 48 bytes (`None` otherwise).
#[must_use]
pub fn kctx_key_from_bytes(bytes: &[u8]) -> Option<KCtxKey> {
    if bytes.len() != KCTX_KEY_SIZE {
        return None;
    }
    Some(KCtxKey {
        kh: lane_word(bytes, 0)?,
        cgroup: lane_word(bytes, 8)?,
        tgid: lane_u32(bytes, 16)?,
        uid: lane_u32(bytes, 20)?,
        start_ns: lane_word(bytes, 24)?,
        key_bytes: lane_u32(bytes, 32)?,
        errno: lane_u32(bytes, 36)?.cast_signed(),
        caller: lane_word(bytes, 40)?,
    })
}

/// Decode a `VCtx` value from exactly 112 bytes (`None` otherwise).
#[must_use]
pub fn vctx_from_bytes(bytes: &[u8]) -> Option<VCtx> {
    if bytes.len() != VCTX_SIZE {
        return None;
    }
    Some(VCtx {
        calls: lane_word(bytes, 0)?,
        bytes: lane_word(bytes, 8)?,
        ok: lane_word(bytes, 16)?,
        errors: lane_word(bytes, 24)?,
        queued: lane_word(bytes, 32)?,
        first_ns: lane_word(bytes, 40)?,
        last_ns: lane_word(bytes, 48)?,
        assoclen_bytes: lane_word(bytes, 56)?,
        assoclen_unknown: lane_word(bytes, 64)?,
        cryptlen_bytes: lane_word(bytes, 72)?,
        cryptlen_unknown: lane_word(bytes, 80)?,
        authsize_value: lane_u32(bytes, 88)?,
        authsize_mixed: lane_u32(bytes, 92)?,
        authsize_known: lane_word(bytes, 96)?,
        authsize_unknown: lane_word(bytes, 104)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kcrypto_agg::kh_of;

    #[test]
    fn arithmetic_endpoints_match_adr() {
        // A key of 48 bytes and 112 bytes for each CPU.
        assert_eq!(kctx_entry_bytes(1), 160);
        assert_eq!(kctx_map_bytes(1), 163_840);
        assert_eq!(kctx_entry_bytes(12), 1_392);
        assert_eq!(kctx_map_bytes(12), 1_425_408);
        assert_eq!(kctx_entry_bytes(1024), 114_736);
        assert_eq!(kctx_map_bytes(1024), 117_489_664);
        assert_eq!(kctx_entry_bytes(65_536), 7_340_080);
        assert_eq!(kctx_map_bytes(65_536), 7_516_241_920);
    }

    #[test]
    fn key_codec_round_trips() {
        let key = KCtxKey {
            kh: kh_of(1, 3, 0, 0, &[0; 16], &[0; 16]),
            cgroup: 43812,
            tgid: 1000,
            uid: 1000,
            start_ns: 555,
            key_bytes: 32,
            errno: -74,
            caller: 0xffff_ffff_8123_4567,
        };
        let mut bytes = [0u8; 48];
        bytes[0..8].copy_from_slice(&key.kh.to_le_bytes());
        bytes[8..16].copy_from_slice(&key.cgroup.to_le_bytes());
        bytes[16..20].copy_from_slice(&key.tgid.to_le_bytes());
        bytes[20..24].copy_from_slice(&key.uid.to_le_bytes());
        bytes[24..32].copy_from_slice(&key.start_ns.to_le_bytes());
        bytes[32..36].copy_from_slice(&key.key_bytes.to_le_bytes());
        bytes[36..40].copy_from_slice(&key.errno.to_le_bytes());
        bytes[40..].copy_from_slice(&key.caller.to_le_bytes());
        assert_eq!(kctx_key_from_bytes(&bytes), Some(key));
        assert_eq!(kctx_key_from_bytes(&bytes[..47]), None);
        assert_eq!(vctx_from_bytes(&[0u8; 112]).unwrap().calls, 0);
        assert_eq!(vctx_from_bytes(&[0u8; 111]), None);
        // The pre-P3 56B shape no longer decodes (layout pin moved).
        assert_eq!(vctx_from_bytes(&[0u8; 56]), None);
    }

    #[test]
    fn vctx_codec_carries_aead_tail() {
        // v0.5.0 P3: the AEAD tail decodes past the unchanged 56B
        // head (a genuine zero stays a decodable zero — only a
        // short buffer refuses).
        let mut bytes = [0u8; 112];
        bytes[0..8].copy_from_slice(&9u64.to_le_bytes());
        bytes[56..64].copy_from_slice(&100u64.to_le_bytes());
        bytes[64..72].copy_from_slice(&1u64.to_le_bytes());
        bytes[72..80].copy_from_slice(&0u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&0u64.to_le_bytes());
        bytes[88..92].copy_from_slice(&16u32.to_le_bytes());
        bytes[92..96].copy_from_slice(&0u32.to_le_bytes());
        bytes[96..104].copy_from_slice(&8u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&1u64.to_le_bytes());
        let val = vctx_from_bytes(&bytes).expect("112B decodes");
        assert_eq!(val.calls, 9);
        assert_eq!(val.assoclen_bytes, 100);
        assert_eq!(val.assoclen_unknown, 1);
        assert_eq!(val.cryptlen_bytes, 0);
        assert_eq!(val.cryptlen_unknown, 0);
        assert_eq!(val.authsize_value, 16);
        assert_eq!(val.authsize_mixed, 0);
        assert_eq!(val.authsize_known, 8);
        assert_eq!(val.authsize_unknown, 1);
        assert_eq!(vctx_from_bytes(&bytes[..111]), None);
        assert_eq!(vctx_from_bytes(&[0u8; 113]), None);
    }

    /// One `VCtx` lane with AEAD length words: `(assoclen sum,
    /// assoclen unknown, cryptlen sum, cryptlen unknown, authsize
    /// value, mixed, authsize known, authsize unknown)`.
    fn aead_lane(tally: (u64, u64, u64, u64, u32, u32, u64, u64)) -> VCtx {
        VCtx {
            calls: 1,
            first_ns: 100,
            last_ns: 200,
            assoclen_bytes: tally.0,
            assoclen_unknown: tally.1,
            cryptlen_bytes: tally.2,
            cryptlen_unknown: tally.3,
            authsize_value: tally.4,
            authsize_mixed: tally.5,
            authsize_known: tally.6,
            authsize_unknown: tally.7,
            ..VCtx::default()
        }
    }

    #[test]
    fn fold_sums_aead_lengths_saturating() {
        // Sums and unknown-tallies fold exactly like the head
        // counters (saturating); the authsize value rides the
        // unique agreed value while every contributing lane
        // agrees and none is mixed.
        let a = aead_lane((100, 0, 1120, 0, 16, 0, 4, 0));
        let b = aead_lane((50, 1, 560, 2, 16, 0, 3, 1));
        let folded = fold_vctx(&[a, b, VCtx::default()]);
        assert_eq!(folded.assoclen_bytes, 150);
        assert_eq!(folded.assoclen_unknown, 1);
        assert_eq!(folded.cryptlen_bytes, 1680);
        assert_eq!(folded.cryptlen_unknown, 2);
        assert_eq!(folded.authsize_value, 16);
        assert_eq!(folded.authsize_mixed, 0);
        assert_eq!(folded.authsize_known, 7);
        assert_eq!(folded.authsize_unknown, 1);
        // Saturation, never wrap.
        let full = aead_lane((u64::MAX, 0, 0, 0, 0, 0, 0, 0));
        let one = aead_lane((1, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(fold_vctx(&[full, one]).assoclen_bytes, u64::MAX);
    }

    #[test]
    fn fold_marks_authsize_mixed_on_any_disagreement() {
        // Any mixed lane, or any two contributing lanes holding
        // distinct tag widths, folds to mixed with a zeroed value
        // (no single value is valid then — consumers must check
        // `mixed` before `value`). Lanes that observed nothing
        // contribute no value.
        let a = aead_lane((0, 0, 0, 0, 16, 0, 4, 0));
        let b = aead_lane((0, 0, 0, 0, 32, 0, 2, 0));
        let folded = fold_vctx(&[a, b]);
        assert_eq!(folded.authsize_mixed, 1);
        assert_eq!(folded.authsize_value, 0);
        assert_eq!(folded.authsize_known, 6);
        // A mixed lane poisons even a lone value.
        let mixed = aead_lane((0, 0, 0, 0, 16, 1, 4, 0));
        let folded = fold_vctx(&[mixed, VCtx::default()]);
        assert_eq!(folded.authsize_mixed, 1);
        assert_eq!(folded.authsize_value, 0);
        // Non-contributing lanes (known == 0) hold no value: even a
        // nonzero `value` word there is ignored, never folded in.
        let idle = VCtx {
            authsize_value: 99,
            ..VCtx::default()
        };
        let folded = fold_vctx(&[a, idle]);
        assert_eq!(folded.authsize_mixed, 0);
        assert_eq!(folded.authsize_value, 16);
        // No lane contributed: value 0, unmixed, zero known.
        let folded = fold_vctx(&[VCtx::default(), idle]);
        assert_eq!(folded.authsize_mixed, 0);
        assert_eq!(folded.authsize_value, 0);
        assert_eq!(folded.authsize_known, 0);
    }

    #[test]
    fn try_fold_matches_saturating_fold_for_aead_tail() {
        let a = aead_lane((100, 0, 1120, 0, 16, 0, 4, 0));
        let b = aead_lane((50, 1, 560, 2, 16, 0, 3, 1));
        let idle = VCtx::default();
        assert_eq!(
            try_fold_vctx(&[idle, a, b, idle]),
            Some(fold_vctx(&[idle, a, b, idle]))
        );
        let a = aead_lane((0, 0, 0, 0, 16, 0, 4, 0));
        let b = aead_lane((0, 0, 0, 0, 32, 0, 2, 0));
        assert_eq!(
            try_fold_vctx(&[a, b]),
            Some(fold_vctx(&[a, b])),
            "checked fold agrees on mixed authsize too"
        );
    }

    #[test]
    fn try_fold_refuses_saturated_aead_counters() {
        // N5 extends to the AEAD tail counters (sums and unknown
        // tallies refuse saturated, exactly like the head); the
        // authsize value/mixed words are exempt (a value and a flag,
        // never sums — a MAX value word must NOT refuse).
        let full = aead_lane((u64::MAX, 0, 0, 0, 0, 0, 0, 0));
        let one = aead_lane((1, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(try_fold_vctx(&[full, one]), None);
        assert_eq!(try_fold_vctx(&[full]), None);
        let full_unknown = aead_lane((0, 0, 0, u64::MAX, 0, 0, 0, 0));
        assert_eq!(try_fold_vctx(&[VCtx::default(), full_unknown]), None);
        let full_known = aead_lane((0, 0, 0, 0, 0, 0, u64::MAX, 0));
        assert_eq!(try_fold_vctx(&[full_known]), None);
        // The value/mixed words stay exempt (min/max-style, like
        // stamps): a MAX tag width folds through.
        let maxed = aead_lane((0, 0, 0, 0, u32::MAX, 0, 1, 0));
        let folded = try_fold_vctx(&[maxed]).expect("value exempt");
        assert_eq!(folded.authsize_value, u32::MAX);
        assert_eq!(folded.authsize_mixed, 0);
        // A nonzero mixed flag folds through (fail-safe: mixed
        // renders unknown, never a fabricated known).
        let mixed = aead_lane((0, 0, 0, 0, 16, 7, 4, 0));
        let folded = try_fold_vctx(&[mixed]).expect("flag folds");
        assert_eq!(folded.authsize_mixed, 1);
    }

    #[test]
    fn fold_skips_idle_lanes_for_first_ns() {
        let busy = VCtx {
            calls: 5,
            first_ns: 100,
            last_ns: 200,
            ..VCtx::default()
        };
        let idle = VCtx::default();
        let folded = fold_vctx(&[idle, busy, idle]);
        assert_eq!(folded.calls, 5);
        assert_eq!(folded.first_ns, 100);
        assert_eq!(folded.last_ns, 200);
        assert_eq!(fold_vctx(&[idle, idle]).first_ns, 0);
    }

    #[test]
    fn fold_ignores_a_lane_read_before_its_first_stamp() {
        // Same live-read window as `fold_vagg`: the call is counted
        // before `first_ns` is stamped.
        let settled = VCtx {
            calls: 4,
            first_ns: 100,
            last_ns: 200,
            ..VCtx::default()
        };
        let torn = VCtx {
            calls: 1,
            ..VCtx::default()
        };
        let folded = fold_vctx(&[settled, torn]);
        assert_eq!((folded.calls, folded.first_ns), (5, 100));
        assert_eq!(try_fold_vctx(&[settled, torn]), Some(folded));
        assert_eq!(fold_vctx(&[torn]).first_ns, 0);
    }

    #[test]
    fn try_fold_matches_saturating_fold_when_clean() {
        let busy = VCtx {
            calls: 5,
            bytes: 7,
            first_ns: 100,
            last_ns: 200,
            ..VCtx::default()
        };
        let idle = VCtx::default();
        assert_eq!(
            try_fold_vctx(&[idle, busy, idle]),
            Some(fold_vctx(&[idle, busy, idle]))
        );
    }

    #[test]
    fn try_fold_refuses_saturated_counters() {
        // F8a (M1 review): ADR-0008 §(e) — saturation refuses the
        // receipt, never a silent wrap.
        let full = VCtx {
            calls: u64::MAX,
            ..VCtx::default()
        };
        let one = VCtx {
            calls: 1,
            ..VCtx::default()
        };
        assert_eq!(try_fold_vctx(&[full, one]), None);
        let full_bytes = VCtx {
            bytes: u64::MAX,
            ..VCtx::default()
        };
        let some_bytes = VCtx {
            bytes: 3,
            ..VCtx::default()
        };
        assert_eq!(try_fold_vctx(&[full_bytes, some_bytes]), None);
    }

    #[test]
    fn try_fold_refuses_already_saturated_input() {
        // N5 (A3 review): a lone u64::MAX lane is already saturated
        // in-BPF (BPF counters saturate at MAX) — 0+MAX overflowing
        // nothing must still refuse. Stamps are exempt: u64::MAX is
        // the first_ns idle sentinel (fold_vctx init), never a
        // counter value.
        let saturated = VCtx {
            calls: u64::MAX,
            ..VCtx::default()
        };
        assert_eq!(try_fold_vctx(&[saturated]), None);
        assert_eq!(try_fold_vctx(&[VCtx::default(), saturated]), None);
        let saturated_lat = VCtx {
            queued: u64::MAX,
            ..VCtx::default()
        };
        assert_eq!(try_fold_vctx(&[saturated_lat]), None);
    }

    #[test]
    fn try_fold_exempts_stamps_from_saturation_refusal() {
        // N5 PPV (security check): stamps are min/max-folded, never
        // summed — a MAX stamp word must NOT refuse (u64::MAX is the
        // first_ns idle sentinel, not a counter value). Identical
        // behavior on base and patch by construction (no check).
        let stamped = VCtx {
            calls: 3,
            first_ns: u64::MAX,
            last_ns: u64::MAX,
            ..VCtx::default()
        };
        let folded = try_fold_vctx(&[stamped]).expect("stamps exempt");
        assert_eq!(folded.calls, 3);
        assert_eq!(folded.first_ns, u64::MAX);
        assert_eq!(folded.last_ns, u64::MAX);
    }
}
