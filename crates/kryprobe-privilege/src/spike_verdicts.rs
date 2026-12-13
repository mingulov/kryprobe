// SPDX-License-Identifier: GPL-3.0-or-later
//! v0.5.0 Phase 1 round-3 spike verdicts: P5 XFRM + P6 async.
//!
//! One table, [`SPIKE_COVERAGE`], records the per-route outcome of the
//! Task F survey: each candidate route is either accepted (a shipped
//! hook — none here) or documented-infeasible (a typed reason + the
//! BTF/layout evidence that forced it, with no hook code). The spike
//! bar admits a route only on a stable boundary, proven association,
//! stable names, and independent testability — anything less lands
//! here as infeasible, never as a hook.
//!
//! Surveyed kernels (both, for every claim): the el10 target
//! `6.12.0-264.16.1.el10_3.x86_64` (BTF + kallsyms dumped from the
//! qualified guest image; facts pinned in
//! `tests/data/spike-survey-el10.txt`) and the host
//! `7.3.8-300.fc45.x86_64` (live BTF + kallsyms). The integration
//! suite cross-checks every machine-checkable claim against live BTF
//! on exactly these two builds and skips loudly elsewhere.
//!
//! Backstops (all unprivileged): infeasible entries must name BTF
//! FUNCs absent from pinned live BTF plus analyzed-and-rejected
//! present boundaries (freshness — a vanished boundary means the
//! evidence, not just the verdict, went stale), member claims that
//! hold on pinned live BTF, and no hook code anywhere (route tables
//! plus a BPF source scan over both sensor objects); every entry's
//! doc anchor must appear in `docs/kcrypto-support.md`
//! (allowlist-style doc sync).

/// Why a spike route was refused: the mechanism that fails the spike
/// bar, with the evidence inline (BTF/layout facts, never speculation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpikeReason {
    /// No proven association exists between the hook's observation
    /// and the operation it must attribute: the chase has no BTF
    /// linkage, or the only join is an explicitly barred correlation
    /// (timestamp-based, plan non-goal). Failed leg: association
    /// (names/boundary may hold — readable but unjoinable).
    NoProvenAssociation {
        /// The BTF/layout evidence (surveyed kernels + header facts).
        detail: &'static str,
    },
    /// No out-of-line function exists for the operation: no BTF FUNC
    /// and no kallsyms entry on either surveyed kernel. Failed leg:
    /// stable boundary.
    NoOutOfLineBoundary {
        /// The BTF/layout evidence (surveyed kernels + header facts).
        detail: &'static str,
    },
}

impl SpikeReason {
    /// The inline evidence prose (fixture pins match substrings of this).
    #[must_use]
    pub fn detail(self) -> &'static str {
        match self {
            SpikeReason::NoProvenAssociation { detail }
            | SpikeReason::NoOutOfLineBoundary { detail } => detail,
        }
    }
}

/// One machine-checkable struct-member fact: `struct_name.member` is
/// present (names leg) or absent (association leg) on both surveyed
/// BTFs. Anonymous carriers are descended, so an absence claim proves
/// no hidden linkage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberClaim {
    /// BTF struct/union name (must exist on pinned live BTF).
    pub struct_name: &'static str,
    /// Member name whose presence/absence is claimed.
    pub member: &'static str,
    /// True when the member exists, false when it must not.
    pub present: bool,
}

/// One documented-infeasible spike route: no hook exists by design.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpikeRoute {
    /// Spike label (`P5` or `P6-async`).
    pub spike: &'static str,
    /// Route under verdict (human label).
    pub op: &'static str,
    /// Typed refusal + evidence.
    pub reason: SpikeReason,
    /// BTF FUNC names that must NOT exist (pinned live-BTF +
    /// kallsyms cross-check; a present FUNC reopens the verdict).
    pub absent_funcs: &'static [&'static str],
    /// Analyzed-and-rejected present boundaries (pinned live-BTF
    /// freshness: a vanished boundary means re-survey, since the
    /// rejection evidence assumed it).
    pub present_boundaries: &'static [&'static str],
    /// BTF struct names that must NOT exist (absence proofs that are
    /// about layouts, e.g. the opaque `xfrm_state.data` hop).
    pub absent_structs: &'static [&'static str],
    /// Struct-member facts that must hold on pinned live BTF.
    pub member_claims: &'static [MemberClaim],
    /// Full member sets in BTF order: `(struct, members)` pinned
    /// exactly (order-sensitive) on pinned live BTF and in the el10
    /// fixture — the strong form of the no-linkage proof (nothing
    /// beyond the listed members exists to hide a chase in).
    pub exact_member_sets: &'static [(&'static str, &'static [&'static str])],
    /// Already-shipped bounded coverage, when the route's operation
    /// is partly observed through it (P6-async: the P4 qualified
    /// callback sites); `None` when the route is fully unobservable.
    pub bounded_exception: Option<&'static str>,
    /// Doc anchor (must appear in `docs/kcrypto-support.md`).
    pub doc_anchor: &'static str,
}

/// The P5 + P6-async survey outcome, in full: 4 documented-infeasible
/// routes (3 P5 XFRM designs + the general P6 async completion
/// boundary), no accepted hook. The P6 timestamp prototype (the
/// accepted spike) lives in [`crate::spike_timestamps`]: it is a
/// userspace prototype, not a hook, so it takes no entry here.
pub const SPIKE_COVERAGE: &[SpikeRoute] = &[
    SpikeRoute {
        spike: "P5",
        op: "P5 op-side: SPI/reqid/direction on crypto rows via request→SA chase",
        reason: SpikeReason::NoProvenAssociation {
            detail: "op-side route: stamp SPI/reqid/direction onto crypto API rows by \
                     chasing request→SA. No linkage exists on either surveyed BTF (el10 \
                     6.12.0-264.16.1.el10_3.x86_64 target dump + 7.3.8-300.fc45.x86_64 \
                     host BTF): aead_request carries exactly {base, assoclen, cryptlen, \
                     iv, src, dst, __ctx} (80B, 7 members), skcipher_request exactly \
                     {cryptlen, iv, src, dst, base, __ctx} (80B, 6 members), \
                     crypto_async_request exactly {list, complete, data, tfm, flags} \
                     (48B, 5 members) — identical member sets on both kernels, no \
                     xfrm/secpath/sock member anywhere (anonymous carriers descended). \
                     The reverse hop fails too: xfrm_state.aead points at struct \
                     xfrm_algo_aead (algorithm params, 72B — not the live crypto_aead), \
                     and xfrm_state.data is an opaque void pointer with no BTF STRUCT \
                     esp_data on either kernel to validate the mode-specific hop \
                     against. State-lookup boundaries exist and are shape-stable \
                     (xfrm_state_lookup 6-arg (net, mark, daddr, spi, proto, family) \
                     returning xfrm_state*, xfrm_state_lookup_byaddr 6-arg, \
                     xfrm_state_lookup_byspi 3-arg (net, spi, family)) but observe \
                     lookups, not crypto operations. The ESP transform entries \
                     esp_output/esp_input and the canonical xfrm_policy_lookup have no \
                     BTF FUNC and no kallsyms entry on either kernel (only \
                     xfrm_policy_lookup_bytype and xfrm_policy_lookup_inexact_addr \
                     exist). Failed bar leg: proven association (stable names hold at \
                     state hooks: x->id.spi __be32, x->props.reqid u32@0, x->dir u8 — \
                     readable but unjoinable to operations).",
        },
        absent_funcs: &["esp_output", "esp_input", "xfrm_policy_lookup"],
        present_boundaries: &[
            "xfrm_state_lookup",
            "xfrm_state_lookup_byaddr",
            "xfrm_state_lookup_byspi",
        ],
        absent_structs: &["esp_data"],
        member_claims: &[
            MemberClaim {
                struct_name: "aead_request",
                member: "base",
                present: true,
            },
            MemberClaim {
                struct_name: "aead_request",
                member: "assoclen",
                present: true,
            },
            MemberClaim {
                struct_name: "aead_request",
                member: "cryptlen",
                present: true,
            },
            MemberClaim {
                struct_name: "aead_request",
                member: "iv",
                present: true,
            },
            MemberClaim {
                struct_name: "aead_request",
                member: "src",
                present: true,
            },
            MemberClaim {
                struct_name: "aead_request",
                member: "dst",
                present: true,
            },
            MemberClaim {
                struct_name: "aead_request",
                member: "__ctx",
                present: true,
            },
            MemberClaim {
                struct_name: "skcipher_request",
                member: "cryptlen",
                present: true,
            },
            MemberClaim {
                struct_name: "skcipher_request",
                member: "iv",
                present: true,
            },
            MemberClaim {
                struct_name: "skcipher_request",
                member: "src",
                present: true,
            },
            MemberClaim {
                struct_name: "skcipher_request",
                member: "dst",
                present: true,
            },
            MemberClaim {
                struct_name: "skcipher_request",
                member: "base",
                present: true,
            },
            MemberClaim {
                struct_name: "skcipher_request",
                member: "__ctx",
                present: true,
            },
            MemberClaim {
                struct_name: "crypto_async_request",
                member: "list",
                present: true,
            },
            MemberClaim {
                struct_name: "crypto_async_request",
                member: "complete",
                present: true,
            },
            MemberClaim {
                struct_name: "crypto_async_request",
                member: "data",
                present: true,
            },
            MemberClaim {
                struct_name: "crypto_async_request",
                member: "tfm",
                present: true,
            },
            MemberClaim {
                struct_name: "crypto_async_request",
                member: "flags",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_state",
                member: "id",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_state",
                member: "props",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_state",
                member: "aead",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_state",
                member: "data",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_state",
                member: "dir",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_id",
                member: "daddr",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_id",
                member: "spi",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_id",
                member: "proto",
                present: true,
            },
        ],
        exact_member_sets: &[
            (
                "aead_request",
                &["base", "assoclen", "cryptlen", "iv", "src", "dst", "__ctx"],
            ),
            (
                "skcipher_request",
                &["cryptlen", "iv", "src", "dst", "base", "__ctx"],
            ),
            (
                "crypto_async_request",
                &["list", "complete", "data", "tfm", "flags"],
            ),
            ("xfrm_id", &["daddr", "spi", "proto"]),
        ],
        bounded_exception: None,
        doc_anchor: "spike-p5-xfrm-op",
    },
    SpikeRoute {
        spike: "P5",
        op: "P5 packet-side: SPI/reqid/direction at XFRM packet hooks",
        reason: SpikeReason::NoProvenAssociation {
            detail: "packet-side route: read SPI/reqid/direction at XFRM packet hooks \
                     (xfrm_input 4-arg (skb, nexthdr, spi, encap_type) returning int, \
                     xfrm_output 2-arg (sk, skb) returning int, secpath_set 1-arg (skb), \
                     xfrm_parse_spi 4-arg (skb, nexthdr, spi*, seq*) returning int — \
                     identical shapes on el10 6.12.0-264.16.1.el10_3.x86_64 and \
                     7.3.8-300.fc45.x86_64). Two independent failures. First, the \
                     skb→secpath chase has no stable BTF offset on either kernel: \
                     sk_buff (232B both; vlen 28 on el10, 29 on host) carries no `sp` \
                     member — the secpath rides the skb-extension walk (`extensions` + \
                     `active_extensions`, SKB_EXT_SEC_PATH=1 on both), an algorithmic \
                     offset computation, not a provable single-offset chase. Second, \
                     packet events are not crypto operations: joining packet \
                     observations to crypto API invocations is timestamp-based \
                     correlation (explicit v0.5.0 non-goal), and ESP crypto completes \
                     asynchronously (callbacks), so packet-exit timing does not even \
                     bound the crypto op. Layout drift confirms per-kernel resolution \
                     would be needed regardless: xfrm_state is 760B/54 members on el10 \
                     vs 832B/59 on host (id@80 vs @116, props@216 vs @248, aead@352 vs \
                     @392, data@744 vs @800, dir@752 vs @808); sec_path is 88B on el10 \
                     vs 72B on host with different member order (len-first vs \
                     xvec-first); props.reqid stays u32@0 on both. Failed bar legs: \
                     stable names (extension walk) + proven association (packets≠ops).",
        },
        absent_funcs: &["xfrm_policy_lookup"],
        present_boundaries: &[
            "secpath_set",
            "xfrm_input",
            "xfrm_output",
            "xfrm_parse_spi",
            "xfrm_policy_lookup_bytype",
            "xfrm_policy_lookup_inexact_addr",
        ],
        absent_structs: &[],
        member_claims: &[
            MemberClaim {
                struct_name: "sk_buff",
                member: "sp",
                present: false,
            },
            MemberClaim {
                struct_name: "sk_buff",
                member: "extensions",
                present: true,
            },
            MemberClaim {
                struct_name: "sk_buff",
                member: "active_extensions",
                present: true,
            },
            MemberClaim {
                struct_name: "sec_path",
                member: "len",
                present: true,
            },
            MemberClaim {
                struct_name: "sec_path",
                member: "xvec",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_state",
                member: "dir",
                present: true,
            },
        ],
        exact_member_sets: &[],
        bounded_exception: None,
        doc_anchor: "spike-p5-xfrm-pkt",
    },
    SpikeRoute {
        spike: "P5",
        op: "P5 SA-lifecycle: SA→tfm tracking via xfrm_state add/delete",
        reason: SpikeReason::NoProvenAssociation {
            detail: "SA-lifecycle route: track SA→transform bindings by hooking SA \
                     creation/destruction (xfrm_state_add 1-arg (xfrm_state*) returning \
                     int, xfrm_state_delete 1-arg, xfrm_alloc_spi present on both el10 \
                     6.12.0-264.16.1.el10_3.x86_64 and 7.3.8-300.fc45.x86_64) and \
                     matching the SA's transform pointer against observed crypto \
                     request tfms across the two streams. The SA holds no crypto-tfm \
                     pointer in BTF-validated reach: xfrm_state.aead is struct \
                     xfrm_algo_aead params (not the live transform) and xfrm_state.data \
                     is opaque void* with no BTF STRUCT esp_data on either kernel, so \
                     the binding's first hop is unprovable. Even past that hop, \
                     cross-stream pointer matching carries unproven transform lifetime \
                     and pointer-reuse staleness (the P1 hazard class), and ESP's async \
                     dispatch between submit and crypto completion breaks any timing \
                     join. Failed bar leg: proven association (per-row proof impossible \
                     — the join would be a guess, never evidence).",
        },
        absent_funcs: &[],
        present_boundaries: &["xfrm_state_add", "xfrm_state_delete", "xfrm_alloc_spi"],
        absent_structs: &["esp_data"],
        member_claims: &[
            MemberClaim {
                struct_name: "xfrm_state",
                member: "aead",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_state",
                member: "data",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_state",
                member: "id",
                present: true,
            },
            MemberClaim {
                struct_name: "xfrm_state",
                member: "props",
                present: true,
            },
        ],
        exact_member_sets: &[],
        bounded_exception: None,
        doc_anchor: "spike-p5-xfrm-sa",
    },
    SpikeRoute {
        spike: "P6-async",
        op: "P6 async: general submit-to-completion attribution boundary",
        reason: SpikeReason::NoOutOfLineBoundary {
            detail: "general async route: attribute completions to submissions through \
                     a stable core completion boundary. No such boundary exists on \
                     either surveyed BTF: crypto_request_complete, \
                     skcipher_request_complete, aead_request_complete, \
                     ahash_request_complete, crypto_async_request_done, \
                     crypto_finalize_request, crypto_engine_finalize_request, and \
                     af_alg_complete have no BTF FUNC and no kallsyms entry on el10 \
                     6.12.0-264.16.1.el10_3.x86_64 nor 7.3.8-300.fc45.x86_64 \
                     (consistent with the P4 audit: the request_complete family is \
                     static inline with no BTF entry). The request layout forces the \
                     same conclusion: crypto_async_request is exactly {list, complete, \
                     data, tfm, flags} (48B, 5 members) on both kernels — the \
                     completion callback plus its submitter-private void* data are \
                     generic and unqualifiable (P4 contract: generic void* data is \
                     never treated as a request pointer). Completions otherwise exist \
                     only as rejected provider/template entries (cryptd_skcipher_complete, \
                     cryptd_hash_complete, seqiv_aead_encrypt_complete present on both \
                     BTFs, plus the same-class remainder on both BTFs: \
                     seqiv_aead_encrypt_complete2, crypto_authenc_encrypt_done, \
                     crypto_authenc_esn_encrypt_done, crypto_ccm_encrypt_done, \
                     crypto_ccm_decrypt_done, crypto_cts_encrypt_done, \
                     crypto_cts_decrypt_done, authenc_decrypt_tail_done, \
                     authenc_geniv_ahash_done, authenc_geniv_ahash_done2, \
                     authenc_verify_ahash_done, authenc_esn_geniv_ahash_done, \
                     authenc_esn_verify_ahash_done, ahash_def_finup_done1, \
                     ahash_def_finup_done2, gcm_encrypt_done, gcm_decrypt_done, \
                     cts_cbc_crypt_done, pkcs1pad_encrypt_complete, \
                     pkcs1pad_encrypt_complete_cb, pkcs1pad_decrypt_complete, \
                     pkcs1pad_decrypt_complete_cb, xts_encrypt_done, xts_decrypt_done, \
                     xts_cts_done) — provider/template-specific by construction, an \
                     explicit v0.5.0 non-goal as a hook inventory. The one core-named \
                     completion FUNC, crypto_req_done (BTF FUNC on both kernels, proto \
                     (void *data, int err) -> void), is rejected with them: it is the \
                     crypto_wait_req sync-wait callback — it receives the \
                     submitter-private wait adapter through data, never a request \
                     pointer, and async submitters never install it (sync-wait \
                     submitters already complete through the API return), so it names \
                     no submit. Failed bar leg: stable boundary \
                     (association fails with it: no core site names the submit). \
                     Bounded exception already shipped: the two P4 qualified fentry \
                     sites (cryptd_skcipher_complete + kxc_complete, LIFECYCLE_CALLBACKS) \
                     — unqualified paths stay Queued/Unknown by design, never guessed.",
        },
        absent_funcs: &[
            "crypto_request_complete",
            "skcipher_request_complete",
            "aead_request_complete",
            "ahash_request_complete",
            "crypto_async_request_done",
            "crypto_finalize_request",
            "crypto_engine_finalize_request",
            "af_alg_complete",
        ],
        present_boundaries: &[
            "cryptd_skcipher_complete",
            "cryptd_hash_complete",
            "seqiv_aead_encrypt_complete",
            "crypto_req_done",
        ],
        absent_structs: &[],
        member_claims: &[
            MemberClaim {
                struct_name: "crypto_async_request",
                member: "complete",
                present: true,
            },
            MemberClaim {
                struct_name: "crypto_async_request",
                member: "data",
                present: true,
            },
            MemberClaim {
                struct_name: "crypto_async_request",
                member: "tfm",
                present: true,
            },
        ],
        exact_member_sets: &[],
        bounded_exception: Some(
            "P4 qualified fentry sites (cryptd_skcipher_complete + kxc_complete, \
             LIFECYCLE_CALLBACKS) already ship — see the request-lifecycle callback \
             rows; unqualified completions stay Queued/Unknown",
        ),
        doc_anchor: "spike-p6-async",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btf_resolve::{KCRYPTO_ROUTE_SYMBOLS, KCRYPTO_SYMBOLS, route_symbol_for_program};

    #[test]
    fn spike_verdicts_carry_typed_reason_and_evidence() {
        // Every route names its mechanism, non-empty evidence naming
        // both surveyed kernels, at least one machine-checked claim
        // (absent/present/member), and a doc anchor — a bare
        // "unsupported" with no evidence fails here.
        let mut routes = 0;
        for route in SPIKE_COVERAGE {
            routes += 1;
            let detail = route.reason.detail();
            assert!(!detail.is_empty(), "{} carries evidence", route.op);
            assert!(
                detail.contains("6.12.0-264.16.1.el10_3.x86_64"),
                "{} cites the el10 survey",
                route.op
            );
            assert!(
                detail.contains("7.3.8-300.fc45.x86_64"),
                "{} cites the host survey",
                route.op
            );
            assert!(
                !route.absent_funcs.is_empty()
                    || !route.present_boundaries.is_empty()
                    || !route.member_claims.is_empty(),
                "{} carries machine-checked claims",
                route.op
            );
            assert!(!route.doc_anchor.is_empty(), "{} anchors docs", route.op);
            assert!(
                ["P5", "P6-async"].contains(&route.spike),
                "{} carries a known spike label",
                route.op
            );
        }
        assert_eq!(routes, 4, "3 P5 routes + the P6-async boundary");
    }

    #[test]
    fn spike_exact_sets_cover_their_member_claims() {
        // Coherence: every exact-set member is also a present claim
        // (the fixture + live legs check claims and sets through
        // different paths — they must agree).
        for route in SPIKE_COVERAGE {
            for (struct_name, members) in route.exact_member_sets {
                for member in *members {
                    assert!(
                        route
                            .member_claims
                            .iter()
                            .any(|claim| claim.struct_name == *struct_name
                                && claim.member == *member
                                && claim.present),
                        "{}.{} in the exact set needs a present claim",
                        struct_name,
                        member,
                    );
                }
            }
        }
    }

    #[test]
    fn spike_infeasible_routes_have_no_new_hook_code() {
        // No NEW hook code exists for infeasible routes: no absent
        // FUNC and no present boundary is an fexit/fentry/fsession
        // attach in either sensor object or a route/core table entry
        // — EXCEPT the P4 bounded-exception site
        // `cryptd_skcipher_complete`, whose lifecycle fentry already
        // ships (it is referenced, not added, by this spike).
        let agg_src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
        let lc_src = include_str!("../../bpf-kcrypto/src/bin/kcrypto_lifecycle.rs");
        for route in SPIKE_COVERAGE {
            let names: Vec<&&str> = route
                .absent_funcs
                .iter()
                .chain(route.present_boundaries.iter())
                .collect();
            for name in names {
                if *name == "cryptd_skcipher_complete" {
                    // The bounded exception: the P4 fentry ships in
                    // the lifecycle object only (never the aggregate,
                    // never the route tables).
                    assert!(
                        lc_src.contains("fentry/cryptd_skcipher_complete"),
                        "bounded exception must still be the shipped P4 fentry"
                    );
                    assert!(
                        !agg_src.contains(name),
                        "bounded exception must not leak into the aggregate sensor"
                    );
                    continue;
                }
                for src in [agg_src, lc_src] {
                    for prefix in ["fexit/", "fentry/", "fsession/"] {
                        let section = format!("{prefix}{name}");
                        assert!(
                            !src.contains(&section),
                            "spike BPF must carry no {section} section"
                        );
                    }
                    let attach = format!(r#"function = "{name}""#);
                    assert!(
                        !src.contains(&attach),
                        "spike BPF must attach no probe to {name}"
                    );
                }
                assert!(
                    !KCRYPTO_ROUTE_SYMBOLS.contains(name),
                    "{name} must not enter the route tables"
                );
                assert!(
                    !KCRYPTO_SYMBOLS.contains(name),
                    "{name} must not enter the core tables"
                );
                assert!(
                    route_symbol_for_program(name).is_none(),
                    "{name} must not be a route program either"
                );
            }
        }
    }

    #[test]
    fn spike_verdict_doc_anchors_sync_to_support_doc() {
        // Allowlist-style doc sync: every verdict's anchor appears in
        // the support matrix, so the typed record and the human doc
        // cannot drift apart.
        let doc = include_str!("../../../docs/kcrypto-support.md");
        for route in SPIKE_COVERAGE {
            assert!(
                doc.contains(route.doc_anchor),
                "docs/kcrypto-support.md must carry anchor `{}`",
                route.doc_anchor
            );
        }
    }

    /// Pinned-build gate for live-BTF unit legs (same two surveyed
    /// builds as the integration suite; loud skip elsewhere).
    fn pinned_live_btf() -> Option<Vec<u8>> {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .expect("spike pin cannot read kernel release");
        let release = release.trim();
        if release != "7.3.8-300.fc45.x86_64" && release != "6.12.0-264.16.1.el10_3.x86_64" {
            println!("SKIP: spike live legs cover the two surveyed builds, host runs {release}");
            return None;
        }
        // Same path as `btf_resolve::VMLINUX_BTF` (private): sysfs BTF,
        // unprivileged read.
        match std::fs::read("/sys/kernel/btf/vmlinux") {
            Ok(bytes) => Some(bytes),
            Err(err) => panic!("spike pin on {release}: live BTF unreadable: {err}"),
        }
    }

    #[test]
    fn spike_xfrm_aead_pointee_is_params_not_transform() {
        // The P5 reverse-hop killer, live-checked: `xfrm_state.aead`
        // points at `struct xfrm_algo_aead` (algorithm params), NOT at
        // any live crypto transform — so no SA→tfm chase starts here.
        let Some(bytes) = pinned_live_btf() else {
            return;
        };
        let btf = crate::btf::Btf::parse(&bytes).expect("live BTF parses");
        let entry = btf.find_struct("xfrm_state").expect("xfrm_state exists");
        btf.member_ptr_target_in(entry, "xfrm_state", "aead", "xfrm_algo_aead")
            .expect("xfrm_state.aead targets xfrm_algo_aead");
        assert!(
            btf.member_ptr_target_in(entry, "xfrm_state", "aead", "crypto_aead")
                .is_err(),
            "xfrm_state.aead must NOT target crypto_aead"
        );
    }
}
