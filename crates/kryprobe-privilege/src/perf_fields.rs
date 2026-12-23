// SPDX-License-Identifier: GPL-3.0-or-later
//! v0.5.0 perf field configs (Task H1 prototype, additive).
//!
//! The loader half of the per-field receipt decision: each isolated
//! new field configuration and the final combined configuration must
//! meet the frozen budgets, and a field that fails its isolated or
//! combined frozen budget stays out of v0.5.0 (the harness must make
//! that verdict unambiguous).
//!
//! The campaign driver exports [`ENV_VAR`] per observed leg; the
//! loader masks the KCFG/LCFG gate words it resolves
//! ([`mask_kconfig`], [`mask_lcfg_flags_present`]) and prints the
//! input-free [`render_evidence`] line on stderr at bring-up, which
//! the judge binds back to the set's `field_config`. Unset (or
//! empty) means legacy behavior: every resolved gate stays on.
//! Unknown values warn loudly and keep legacy gates — the missing
//! evidence line then fails conformance, never silently passes.
//!
//! Python twin: `scripts/kcrypto_perf/fields.py`.
//! `tests/kcrypto_perf/fields-twin.json` pins the shared contract;
//! both sides' tests fail on drift.

use kryprobe_abi::kcrypto_agg::KConfig;

use crate::kcrypto_lifecycle::profile::LifecycleProfile;

/// The single knob the campaign driver exports per observed leg.
pub const ENV_VAR: &str = "KRYPROBE_PERF_FIELDS";

/// Brief-pinned field configs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldConfig {
    /// P1 transform flags focus (request-lifecycle envelope; P1 has
    /// no aggregate-path capture).
    P1Only,
    /// P2 key length, isolated on the aggregate path.
    P2Only,
    /// P3 AEAD sizes, isolated on the aggregate path.
    P3Only,
    /// P4 setkey presence focus (request-lifecycle envelope; P4 has
    /// no aggregate-path capture).
    P4Only,
    /// All accepted fields together.
    Combined,
    /// H3 P6 timestamp focus (cell definition only — the
    /// `spike_timestamps` prototype is uncalled, so its legs run as
    /// NOT_MEASURABLE envelopes, never budget verdicts).
    P6TimestampFocus,
}

impl FieldConfig {
    /// Canonical spelling (matches the Python twin + manifest sets).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P1Only => "p1-only",
            Self::P2Only => "p2-only",
            Self::P3Only => "p3-only",
            Self::P4Only => "p4-only",
            Self::Combined => "combined",
            Self::P6TimestampFocus => "p6-timestamp-focus",
        }
    }

    /// All configs in canonical order.
    pub const ALL: [Self; 6] = [
        Self::P1Only,
        Self::P2Only,
        Self::P3Only,
        Self::P4Only,
        Self::Combined,
        Self::P6TimestampFocus,
    ];
}

/// Parse a [`ENV_VAR`] value (fail-closed: unknown refuses).
#[must_use]
pub fn parse_config(value: &str) -> Option<FieldConfig> {
    match value {
        "p1-only" => Some(FieldConfig::P1Only),
        "p2-only" => Some(FieldConfig::P2Only),
        "p3-only" => Some(FieldConfig::P3Only),
        "p4-only" => Some(FieldConfig::P4Only),
        "combined" => Some(FieldConfig::Combined),
        "p6-timestamp-focus" => Some(FieldConfig::P6TimestampFocus),
        _ => None,
    }
}

/// One gate word's mask: keep the loader-resolved value, or force 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskWord {
    /// Keep the resolved value (field capture ON where proven).
    Resolved,
    /// Force the word to 0 (capture OFF; offsets retained).
    Off,
}

impl MaskWord {
    /// Canonical spelling (matches the Python twin).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Off => "off",
        }
    }
}

/// Gate mask for a (config, profile) pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateMask {
    /// KCFG P3 gate (`aead_len_ok`).
    pub aead_len_ok: MaskWord,
    /// KCFG P2 gate (`setkey_ok`).
    pub setkey_ok: MaskWord,
    /// LCFG P1 gate (`tfm_flags_present`).
    pub tfm_flags_present: MaskWord,
}

/// Gate mask for a (config, profile) pair (total: every pair masked).
#[must_use]
pub fn mask_for(config: FieldConfig, profile: LifecycleProfile) -> GateMask {
    use FieldConfig::{Combined, P1Only, P2Only, P3Only, P4Only, P6TimestampFocus};
    use LifecycleProfile::{ApiReturns, RequestLifecycle};
    use MaskWord::{Off, Resolved};
    match (config, profile) {
        (P2Only, ApiReturns) => GateMask {
            aead_len_ok: Off,
            setkey_ok: Resolved,
            tfm_flags_present: Off,
        },
        (P3Only, ApiReturns) => GateMask {
            aead_len_ok: Resolved,
            setkey_ok: Off,
            tfm_flags_present: Off,
        },
        (Combined, ApiReturns) => GateMask {
            aead_len_ok: Resolved,
            setkey_ok: Resolved,
            tfm_flags_present: Resolved,
        },
        (P1Only, RequestLifecycle) => GateMask {
            aead_len_ok: Off,
            setkey_ok: Off,
            tfm_flags_present: Resolved,
        },
        (Combined, RequestLifecycle) => GateMask {
            aead_len_ok: Resolved,
            setkey_ok: Resolved,
            tfm_flags_present: Resolved,
        },
        // H3: nothing masked — the timestamp prototype is uncalled.
        (P6TimestampFocus, _) => GateMask {
            aead_len_ok: Resolved,
            setkey_ok: Resolved,
            tfm_flags_present: Resolved,
        },
        // Focus configs off their home profile, and P4-focus on
        // lifecycle (P4 is ungated there): everything resolves off.
        // The isolation prover refuses these pairs loudly.
        (P1Only | P4Only, ApiReturns) | (P2Only | P3Only | P4Only, RequestLifecycle) => GateMask {
            aead_len_ok: Off,
            setkey_ok: Off,
            tfm_flags_present: Off,
        },
    }
}

/// Prove (or refuse) genuine isolation for a (config, profile).
///
/// Returns `(isolated, reason)`. `isolated` is true only when the
/// config's own new-field capture is active AND no other new field's
/// capture is active AND receipt evidence can confirm both. Mirrors
/// the Python twin verbatim (pinned by the twin test).
#[must_use]
pub fn isolation_verdict(config: FieldConfig, profile: LifecycleProfile) -> (bool, &'static str) {
    use FieldConfig::{Combined, P1Only, P2Only, P3Only, P4Only, P6TimestampFocus};
    use LifecycleProfile::{ApiReturns, RequestLifecycle};
    match (config, profile) {
        (Combined, _) => (
            true,
            "combined enables every gateable new-field capture on this profile by definition; nothing to exclude",
        ),
        (P6TimestampFocus, _) => (
            false,
            "p6-timestamp-focus: the spike_timestamps prototype is uncalled — no isolatable timestamp capture exists; envelope reserves the Phase-1-exit P6 SHIP/LIMITATION cell, never a budget verdict",
        ),
        (P2Only, ApiReturns) => (
            true,
            "p2-only aggregate: own gate setkey_ok=resolved, other gate aead_len_ok=0 (masked), p1/p4 structurally absent from the api-returns object",
        ),
        (P3Only, ApiReturns) => (
            true,
            "p3-only aggregate: own gate aead_len_ok=resolved, other gate setkey_ok=0 (masked), p1/p4 structurally absent from the api-returns object",
        ),
        (P1Only, ApiReturns) | (P4Only, ApiReturns) => (
            false,
            if matches!(config, P1Only) {
                "p1-only has no api-returns-path capture in this tree (p1/p4 live on request-lifecycle) — an aggregate leg cannot activate it; use the request-lifecycle focus sets"
            } else {
                "p4-only has no api-returns-path capture in this tree (p1/p4 live on request-lifecycle) — an aggregate leg cannot activate it; use the request-lifecycle focus sets"
            },
        ),
        (P1Only, RequestLifecycle) => (
            false,
            "p1-only lifecycle: tfm_flags_present=resolved but p2/p3/p4 lifecycle co-capture is ungated in this tree (setkey edges, request scalars, KSETKEY/KTOK) — isolation unprovable; envelope only",
        ),
        (P4Only, RequestLifecycle) => (
            false,
            "p4-only lifecycle: p4 KSETKEY/KTOK capture is ungated (always on) and p2/p3 lifecycle co-capture is ungated — isolation unprovable; envelope only",
        ),
        (P2Only | P3Only, RequestLifecycle) => (
            false,
            if matches!(config, P2Only) {
                "p2-only lifecycle: p2/p3 have no focus meaning on the lifecycle path (their isolated configs are aggregate) and lifecycle co-capture is ungated — envelope only"
            } else {
                "p3-only lifecycle: p2/p3 have no focus meaning on the lifecycle path (their isolated configs are aggregate) and lifecycle co-capture is ungated — envelope only"
            },
        ),
    }
}

/// The active config from the environment: `None` when unset/empty
/// (legacy: every resolved gate stays on). Unknown values warn
/// loudly on stderr and keep legacy gates — the missing evidence
/// line then fails judge conformance, never silently passes.
#[must_use]
pub fn active_config() -> Option<FieldConfig> {
    let raw = std::env::var(ENV_VAR).ok()?;
    if raw.is_empty() {
        return None;
    }
    match parse_config(&raw) {
        Some(config) => Some(config),
        None => {
            crate::note!(
                "kryprobe: WARNING: {ENV_VAR}={raw:?} is not a known field config; keeping legacy gates"
            );
            None
        }
    }
}

/// Apply a config's KCFG mask to resolved offsets (pure): masked
/// gates read 0, resolved gates keep the loader's value. Offset
/// words are retained either way (evidence of what was masked).
#[must_use]
pub fn mask_kconfig(cfg: KConfig, config: FieldConfig) -> KConfig {
    let mask = mask_for(config, LifecycleProfile::ApiReturns);
    KConfig {
        aead_len_ok: match mask.aead_len_ok {
            MaskWord::Resolved => cfg.aead_len_ok,
            MaskWord::Off => 0,
        },
        setkey_ok: match mask.setkey_ok {
            MaskWord::Resolved => cfg.setkey_ok,
            MaskWord::Off => 0,
        },
        ..cfg
    }
}

/// Apply a config's LCFG mask to built arm bytes (pure): when the
/// mask says off, the `tfm_flags_present` word (bytes 84..88) reads
/// 0 while the resolved `tfm_flags_off` word (80..84) is retained.
/// Generic over the value width (v7 88B through v8 112B+) so the
/// mask tracks the LCFG layout without a per-width twin.
#[must_use]
pub fn mask_lcfg_flags_present<const N: usize>(mut bytes: [u8; N], config: FieldConfig) -> [u8; N] {
    let mask = mask_for(config, LifecycleProfile::RequestLifecycle);
    if matches!(mask.tfm_flags_present, MaskWord::Off) {
        bytes[84..88].copy_from_slice(&0u32.to_le_bytes());
    }
    bytes
}

/// Render the canonical loader evidence line (input-free: config,
/// profile, and gate words only — no captured bytes, no paths).
/// Gate words are the EFFECTIVE (post-mask) values.
#[must_use]
pub fn render_evidence(
    config: FieldConfig,
    profile: LifecycleProfile,
    aead_len_ok: bool,
    setkey_ok: bool,
    tfm_flags_present: bool,
) -> String {
    format!(
        "kryprobe_perf_fields: config={} profile={} aead_len_ok={} setkey_ok={} tfm_flags_present={}",
        config.as_str(),
        profile.as_str(),
        u8::from(aead_len_ok),
        u8::from(setkey_ok),
        u8::from(tfm_flags_present),
    )
}

/// Render the AF gate-attach mask-skip evidence line: the aggregate
/// programs the config's mask withholds from attach (input-free:
/// config + program names only). `None` when the mask withholds
/// nothing (unmasked configs stay one line). Names derive from the
/// [`crate::btf_resolve`] program tables via the same
/// [`mask_for`] `ApiReturns` rule as the loader entry filter, in
/// canonical order (setkey legs, then AEAD twins). Deliberately NOT
/// the `kryprobe_perf_fields:` prefix, so the judge's evidence
/// regex (which errors on duplicate evidence lines) never matches
/// it — the gate-words line stays the single bound evidence.
#[must_use]
pub fn render_unattached_masked(config: FieldConfig) -> Option<String> {
    let mask = mask_for(config, LifecycleProfile::ApiReturns);
    let mut skipped: Vec<&str> = Vec::new();
    if mask.setkey_ok == MaskWord::Off {
        skipped.extend(crate::btf_resolve::SETKEY_LEG_PROGRAMS.iter().copied());
    }
    if mask.aead_len_ok == MaskWord::Off {
        skipped.extend(crate::btf_resolve::AEADLEN_TWIN_PROGRAMS.iter().copied());
    }
    if skipped.is_empty() {
        return None;
    }
    Some(format!(
        "kryprobe_perf_fields_unattached_masked: config={} programs={}",
        config.as_str(),
        skipped.join(","),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kcrypto_lifecycle::profile::LifecycleProfile::{ApiReturns, RequestLifecycle};

    #[test]
    fn parse_accepts_brief_configs_refuses_rest() {
        for (text, want) in [
            ("p1-only", FieldConfig::P1Only),
            ("p2-only", FieldConfig::P2Only),
            ("p3-only", FieldConfig::P3Only),
            ("p4-only", FieldConfig::P4Only),
            ("combined", FieldConfig::Combined),
            ("p6-timestamp-focus", FieldConfig::P6TimestampFocus),
        ] {
            assert_eq!(parse_config(text), Some(want));
        }
        for bad in ["", "p5-only", "P2-ONLY", "combined-agg", "p2only"] {
            assert_eq!(parse_config(bad), None, "{bad}");
        }
    }

    #[test]
    fn agg_masks_isolate_own_field_only() {
        let p2 = mask_for(FieldConfig::P2Only, ApiReturns);
        assert_eq!(
            (p2.aead_len_ok, p2.setkey_ok),
            (MaskWord::Off, MaskWord::Resolved)
        );
        let p3 = mask_for(FieldConfig::P3Only, ApiReturns);
        assert_eq!(
            (p3.aead_len_ok, p3.setkey_ok),
            (MaskWord::Resolved, MaskWord::Off)
        );
        let both = mask_for(FieldConfig::Combined, ApiReturns);
        assert_eq!(
            (both.aead_len_ok, both.setkey_ok),
            (MaskWord::Resolved, MaskWord::Resolved)
        );
    }

    #[test]
    fn isolation_proof_matches_twin_contract() {
        // Genuine isolation exists exactly for the aggregate
        // configs whose field owns aggregate-path capture (+ the
        // definitional combined rows); every other pair refuses with
        // a typed reason, never a silent pass.
        for config in FieldConfig::ALL {
            for profile in [ApiReturns, RequestLifecycle] {
                let (isolated, reason) = isolation_verdict(config, profile);
                let expect = matches!(
                    (config, profile),
                    (FieldConfig::P2Only, ApiReturns)
                        | (FieldConfig::P3Only, ApiReturns)
                        | (FieldConfig::Combined, _)
                );
                assert_eq!(isolated, expect, "{config:?}/{profile:?}");
                assert!(!reason.is_empty());
            }
        }
    }

    #[test]
    fn mask_kconfig_zeroes_only_masked_gates() {
        let cfg = KConfig {
            aead_len_ok: 1,
            setkey_ok: 1,
            aead_assoclen_off: 11,
            sk_base_off: 8,
            ..KConfig::default()
        };
        let masked = mask_kconfig(cfg, FieldConfig::P2Only);
        assert_eq!((masked.aead_len_ok, masked.setkey_ok), (0, 1));
        // Offsets retained as evidence of what was masked.
        assert_eq!(masked.aead_assoclen_off, 11);
        assert_eq!(masked.sk_base_off, 8);
        let combined = mask_kconfig(cfg, FieldConfig::Combined);
        assert_eq!((combined.aead_len_ok, combined.setkey_ok), (1, 1));
    }

    #[test]
    fn mask_lcfg_zeroes_only_presence_word() {
        let mut bytes = [0u8; 112];
        bytes[80..84].copy_from_slice(&4u32.to_le_bytes());
        bytes[84..88].copy_from_slice(&1u32.to_le_bytes());
        // Tier-2 R4 minor: the v8 tail (88..112) carries live words
        // — seed every byte nonzero so the survival asserts below
        // prove the mask leaves the tail alone (a zero tail would
        // pass even if the mask clobbered it).
        for (i, slot) in bytes[88..112].iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        assert!(bytes[88..112].iter().all(|b| *b != 0));
        let masked = mask_lcfg_flags_present(bytes, FieldConfig::P4Only);
        assert_eq!(&masked[80..84], &4u32.to_le_bytes());
        assert_eq!(&masked[84..88], &0u32.to_le_bytes());
        assert_eq!(&masked[88..112], &bytes[88..112]);
        let kept = mask_lcfg_flags_present(bytes, FieldConfig::P1Only);
        assert_eq!(&kept[84..88], &1u32.to_le_bytes());
        assert_eq!(&kept[88..112], &bytes[88..112]);
    }

    #[test]
    fn evidence_line_matches_twin_spelling() {
        assert_eq!(
            render_evidence(FieldConfig::P2Only, ApiReturns, false, true, false),
            "kryprobe_perf_fields: config=p2-only profile=api-returns aead_len_ok=0 setkey_ok=1 tfm_flags_present=0"
        );
    }

    #[test]
    fn unattached_masked_names_gated_programs_per_config() {
        // AF gate-attach: the mask-skip line names exactly the
        // aggregate programs the config's ApiReturns mask withholds
        // (setkey legs, then AEAD twins); unmasked configs print no
        // second line. The prefix deliberately differs from the
        // bound evidence line (the judge errors on duplicates).
        for config in [FieldConfig::Combined, FieldConfig::P6TimestampFocus] {
            assert_eq!(render_unattached_masked(config), None, "{config:?}");
        }
        assert_eq!(
            render_unattached_masked(FieldConfig::P2Only).as_deref(),
            Some(
                "kryprobe_perf_fields_unattached_masked: config=p2-only programs=kcrypto_aeadenc_len,kcrypto_aeaddec_len"
            )
        );
        assert_eq!(
            render_unattached_masked(FieldConfig::P3Only).as_deref(),
            Some(
                "kryprobe_perf_fields_unattached_masked: config=p3-only programs=kcrypto_setkey_sk,kcrypto_setkey_aead"
            )
        );
        for config in [FieldConfig::P1Only, FieldConfig::P4Only] {
            assert_eq!(
                render_unattached_masked(config),
                Some(format!(
                    "kryprobe_perf_fields_unattached_masked: config={} programs=kcrypto_setkey_sk,kcrypto_setkey_aead,kcrypto_aeadenc_len,kcrypto_aeaddec_len",
                    config.as_str()
                )),
                "{config:?}"
            );
        }
        // Never collides with the bound evidence line the judge binds.
        for config in FieldConfig::ALL {
            if let Some(line) = render_unattached_masked(config) {
                assert!(
                    !line.starts_with("kryprobe_perf_fields: "),
                    "mask-skip line must not match EVIDENCE_RE: {line}"
                );
            }
        }
    }

    #[test]
    fn twin_contract_matches_pinned_json() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/kcrypto_perf/fields-twin.json");
        let pinned: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("twin json must exist"))
                .expect("twin json must parse");
        let mut masks = serde_json::Map::new();
        let mut isolation = serde_json::Map::new();
        for config in FieldConfig::ALL {
            for profile in [ApiReturns, RequestLifecycle] {
                let key = format!("{}/{}", config.as_str(), profile.as_str());
                let mask = mask_for(config, profile);
                masks.insert(
                    key.clone(),
                    serde_json::json!({
                        "aead_len_ok": mask.aead_len_ok.as_str(),
                        "setkey_ok": mask.setkey_ok.as_str(),
                        "tfm_flags_present": mask.tfm_flags_present.as_str(),
                    }),
                );
                let (flag, reason) = isolation_verdict(config, profile);
                isolation.insert(key, serde_json::json!([flag, reason]));
            }
        }
        let contract = serde_json::json!({
            "env_var": ENV_VAR,
            "configs": FieldConfig::ALL.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
            "profiles": ["api-returns", "request-lifecycle"],
            "masks": masks,
            "isolation": isolation,
        });
        assert_eq!(contract, pinned, "Rust/Python field-config drift");
    }
}
