// SPDX-License-Identifier: GPL-3.0-or-later
//! v0.5.0 Issue 5 operation-coverage verdicts: akcipher/KPP/RNG.
//!
//! One table, [`ISSUE5_COVERAGE`], records the per-route outcome of
//! the Issue 5 survey: each candidate operation is either an
//! accepted route (a shipped hook) or documented-infeasible (a
//! typed reason + the BTF/layout evidence that forced it, with no
//! hook code). The hook bar admits a route only on a stable
//! boundary, proven transform association, stable operation name,
//! and stable return class, each independently testable — anything
//! less lands here as infeasible, never as a hook.
//!
//! Backstops (all unprivileged): hooked entries must ride the
//! route tables index-parallel; infeasible entries must name BTF
//! FUNCs absent from live BTF (the canary suite cross-checks on
//! pinned builds) with no hook code anywhere (route tables plus a
//! BPF source scan); every entry's doc anchor must appear in
//! `docs/kcrypto-support.md` (allowlist-style doc sync).

/// Why an operation hook was refused: the mechanism that fails the
/// hook bar, with the evidence inline (BTF/layout facts, never
/// speculation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfeasibleReason {
    /// No out-of-line function exists for the operation: no BTF
    /// FUNC on the surveyed kernels, no provider dispatch table
    /// member, no public declaration. Failed leg: stable boundary.
    NoOutOfLineBoundary {
        /// The BTF/layout evidence (surveyed kernels + header facts).
        detail: &'static str,
    },
    /// The only call path is a static-inline wrapper over
    /// per-provider algorithm function pointers: no core boundary
    /// carries the operation, and provider entry points are
    /// provider-specific by construction. Failed legs: stable
    /// boundary + stable operation name + stable return class.
    ProviderOnlyDispatch {
        /// The wrapper + dispatch-table evidence.
        detail: &'static str,
    },
}

/// An accepted Issue 5 route: the shipped hook identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookedRoute {
    /// Kernel symbol the fexit attaches to (route table entry).
    pub symbol: &'static str,
    /// BPF program name (index-parallel route program entry).
    pub program: &'static str,
    /// Aggregate family the rows carry.
    pub family: &'static str,
    /// Aggregate op the rows carry.
    pub op: &'static str,
    /// Doc anchor (must appear in `docs/kcrypto-support.md`).
    pub doc_anchor: &'static str,
}

/// A documented-infeasible Issue 5 route: no hook exists by design.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfeasibleRoute {
    /// Operation under verdict (human label).
    pub op: &'static str,
    /// Typed refusal + evidence.
    pub reason: InfeasibleReason,
    /// BTF FUNC names that must NOT exist (live-BTF cross-check).
    pub absent_funcs: &'static [&'static str],
    /// Covering hook, when the operation is observed through one
    /// (verify-via-decrypt dispatches through the sync decrypt
    /// boundary); `None` when the operation is fully unobservable.
    pub covered_via: Option<&'static str>,
    /// Doc anchor (must appear in `docs/kcrypto-support.md`).
    pub doc_anchor: &'static str,
}

/// One Issue 5 per-route verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpCoverageVerdict {
    /// Accepted route: the hook ships (reverified or new).
    Hooked(HookedRoute),
    /// Documented-infeasible: typed reason + evidence, no hook.
    Infeasible(InfeasibleRoute),
}

/// The Issue 5 survey outcome, in full: 3 accepted routes (the 2
/// reverified akcipher sync hooks + the RNG reset hook) and 4
/// documented-infeasible routes (akcipher verify, the akcipher
/// async request path, KPP ops, RNG generate).
pub const ISSUE5_COVERAGE: &[OpCoverageVerdict] = &[
    OpCoverageVerdict::Hooked(HookedRoute {
        symbol: "crypto_akcipher_sync_encrypt",
        program: "kcrypto_akcipherenc",
        family: "akcipher",
        op: "encrypt",
        doc_anchor: "issue5-akcipher-sync",
    }),
    OpCoverageVerdict::Hooked(HookedRoute {
        symbol: "crypto_akcipher_sync_decrypt",
        program: "kcrypto_akcipherdec",
        family: "akcipher",
        op: "decrypt",
        doc_anchor: "issue5-akcipher-sync",
    }),
    OpCoverageVerdict::Hooked(HookedRoute {
        symbol: "crypto_rng_reset",
        program: "kcrypto_rngreset",
        family: "rng",
        op: "reset",
        doc_anchor: "issue5-rng-reset",
    }),
    OpCoverageVerdict::Infeasible(InfeasibleRoute {
        op: "akcipher verify (owner pcspkr module case)",
        reason: InfeasibleReason::NoOutOfLineBoundary {
            detail: "no crypto_akcipher_verify/sync_verify/sign/sync_sign FUNC on el10 6.12 \
                     target BTF nor 7.3.8 host BTF; akcipher_alg carries encrypt/decrypt only \
                     (no verify/sign member); include/crypto/akcipher.h declares no verify entry",
        },
        absent_funcs: &[
            "crypto_akcipher_verify",
            "crypto_akcipher_sync_verify",
            "crypto_akcipher_sign",
            "crypto_akcipher_sync_sign",
        ],
        covered_via: Some("crypto_akcipher_sync_decrypt"),
        doc_anchor: "issue5-akcipher-verify",
    }),
    OpCoverageVerdict::Infeasible(InfeasibleRoute {
        op: "akcipher async request path",
        reason: InfeasibleReason::ProviderOnlyDispatch {
            detail: "crypto_akcipher_encrypt/decrypt are static inline in akcipher.h over \
                     akcipher_alg->encrypt/decrypt provider pointers; no core FUNC on el10 6.12 \
                     target BTF nor 7.3.8 host BTF",
        },
        absent_funcs: &["crypto_akcipher_encrypt", "crypto_akcipher_decrypt"],
        covered_via: None,
        doc_anchor: "issue5-akcipher-async",
    }),
    OpCoverageVerdict::Infeasible(InfeasibleRoute {
        op: "KPP ops (set_secret, generate_public_key, compute_shared_secret)",
        reason: InfeasibleReason::ProviderOnlyDispatch {
            detail: "all three are static inline in include/crypto/kpp.h over kpp_alg provider \
                     pointers (set_secret, generate_public_key, compute_shared_secret); no KPP op \
                     FUNC on el10 6.12 target BTF nor 7.3.8 host BTF",
        },
        absent_funcs: &[
            "crypto_kpp_set_secret",
            "crypto_kpp_generate_public_key",
            "crypto_kpp_compute_shared_secret",
        ],
        covered_via: None,
        doc_anchor: "issue5-kpp",
    }),
    OpCoverageVerdict::Infeasible(InfeasibleRoute {
        op: "RNG generate (crypto_rng_generate, crypto_rng_get_bytes)",
        reason: InfeasibleReason::ProviderOnlyDispatch {
            detail: "both are static inline in include/crypto/rng.h over rng_alg->generate \
                     provider pointers; no generate FUNC on el10 6.12 target BTF nor 7.3.8 host \
                     BTF; provider-entry alternatives additionally barred (RNG-output capture \
                     is a v0.5.0 non-goal)",
        },
        absent_funcs: &[
            "crypto_rng_generate",
            "crypto_rng_get_bytes",
            "crypto_rng_seed",
        ],
        covered_via: None,
        doc_anchor: "issue5-rng-generate",
    }),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btf_resolve::{
        KCRYPTO_ROUTE_PROGRAMS, KCRYPTO_ROUTE_SYMBOLS, route_symbol_for_program,
    };

    #[test]
    fn hooked_verdicts_ride_route_tables_index_parallel() {
        // Every accepted route resolves through the shipped
        // tables: symbol present, program index-parallel, and the
        // program→symbol lookup round-trips.
        let mut hooked = 0;
        for verdict in ISSUE5_COVERAGE {
            let OpCoverageVerdict::Hooked(hooked_route) = verdict else {
                continue;
            };
            hooked += 1;
            let pos = KCRYPTO_ROUTE_SYMBOLS
                .iter()
                .position(|n| *n == hooked_route.symbol)
                .unwrap_or_else(|| panic!("{} not in route symbols", hooked_route.symbol));
            assert_eq!(
                KCRYPTO_ROUTE_PROGRAMS[pos], hooked_route.program,
                "program index-parallel with symbol"
            );
            assert_eq!(
                route_symbol_for_program(hooked_route.program),
                Some(hooked_route.symbol),
                "program→symbol round-trip"
            );
        }
        assert_eq!(hooked, 3, "exactly the 2 akcipher + 1 reset routes");
    }

    #[test]
    fn infeasible_verdicts_carry_typed_reason_and_evidence() {
        // Every infeasible route names its mechanism, non-empty
        // evidence, at least one absent FUNC, and a doc anchor —
        // a bare "unsupported" with no evidence fails here.
        let mut infeasible = 0;
        for verdict in ISSUE5_COVERAGE {
            let OpCoverageVerdict::Infeasible(route) = verdict else {
                continue;
            };
            infeasible += 1;
            let detail = match route.reason {
                InfeasibleReason::NoOutOfLineBoundary { detail }
                | InfeasibleReason::ProviderOnlyDispatch { detail } => detail,
            };
            assert!(!detail.is_empty(), "{} carries evidence", route.op);
            assert!(
                !route.absent_funcs.is_empty(),
                "{} names absent FUNCs",
                route.op
            );
            assert!(!route.doc_anchor.is_empty(), "{} anchors docs", route.op);
        }
        assert_eq!(infeasible, 4, "verify + async + KPP + RNG generate");
    }

    #[test]
    fn infeasible_routes_have_no_hook_code() {
        // No hook code exists for infeasible routes: none of the
        // absent FUNCs appears in the route tables, and the BPF
        // sensor source attaches no fexit to any of them.
        let bpf_src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
        for verdict in ISSUE5_COVERAGE {
            let OpCoverageVerdict::Infeasible(route) = verdict else {
                continue;
            };
            for func in route.absent_funcs {
                assert!(
                    !KCRYPTO_ROUTE_SYMBOLS.contains(func),
                    "{func} must not enter the route tables"
                );
                let attach = format!(r#"function = "{func}""#);
                assert!(
                    !bpf_src.contains(&attach),
                    "BPF must attach no fexit to {func}"
                );
                let section = format!("fexit/{func}");
                assert!(
                    !bpf_src.contains(&section),
                    "BPF must carry no {section} section"
                );
            }
        }
    }

    #[test]
    fn verdict_doc_anchors_sync_to_support_doc() {
        // Allowlist-style doc sync: every verdict's anchor appears
        // in the support matrix, so the typed record and the human
        // doc cannot drift apart.
        let doc = include_str!("../../../docs/kcrypto-support.md");
        for verdict in ISSUE5_COVERAGE {
            let anchor = match verdict {
                OpCoverageVerdict::Hooked(hooked) => hooked.doc_anchor,
                OpCoverageVerdict::Infeasible(route) => route.doc_anchor,
            };
            assert!(
                doc.contains(anchor),
                "docs/kcrypto-support.md must carry anchor `{anchor}`"
            );
        }
    }
}
