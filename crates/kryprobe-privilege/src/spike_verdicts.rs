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
//! Sampled configuration (tier-2 V3: every absence claim is scoped
//! to this — never "this symbol exists nowhere"): the vmlinux BTF
//! plus the running kallsyms on each surveyed build, with the module
//! set loaded at survey time. The el10 guest sample surveys 45,534
//! tagged module symbols across 47 loaded modules (first `[isofs]`
//! at `el10-kallsyms.txt:220506`; tier-2 W1 correction — the V3
//! prose wrongly claimed zero), so absences are exact-name absences
//! within that sample (vmlinux BTF + running kallsyms including
//! module tags). The host sample shows neither `esp4` nor
//! `crypto_engine` symbols (both modules unloaded — confirmed again
//! at the V3 recheck via `lsmod` and the absent
//! `/sys/kernel/btf/{esp4,crypto_engine}` files), so their
//! module-local symbols are absent from the sampled kallsyms by load
//! state, not by nonexistence. Same-name symbols provided by
//! installed-but-unloaded modules are recorded per route in
//! [`SpikeRoute::module_routes`] with the bar leg that still rejects
//! them; the el10 module tree itself was not surveyed (the failed
//! legs — association for P5, generality for P6 — hold regardless of
//! module contents).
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
    /// No out-of-line function exists for the operation in the
    /// sampled configuration: no BTF FUNC in either surveyed vmlinux
    /// BTF and no entry in either sampled running kallsyms. Failed
    /// leg: stable boundary. (Same-name symbols in
    /// installed-but-unloaded modules do not reopen this: they are
    /// recorded per route in [`SpikeRoute::module_routes`] with the
    /// leg that still rejects them.)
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

/// One analyzed-and-rejected module route (tier-2 V3): function
/// symbols the sampled vmlinux configuration lacks but an installed
/// module provides. Recording them here — instead of silently
/// narrowing the absence claim — keeps the verdict honest: the route
/// was considered and fails a named bar leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleRoute {
    /// Module short name (`esp4`, `crypto_engine` — the
    /// `/sys/kernel/btf/<module>` name when loaded).
    pub module: &'static str,
    /// Installed module file carrying the symbols (host build
    /// `7.3.8-300.fc45.x86_64`, relative to
    /// `/usr/lib/modules/<release>/`).
    pub module_file: &'static str,
    /// Function symbols confirmed in the module ELF (`nm` symtab:
    /// module-static text vs ksymtab-exported is noted in prose).
    pub funcs: &'static [&'static str],
    /// Why the module route still fails the spike bar (names the
    /// failed leg — association for P5, generality for P6 — so the
    /// infeasible verdict stands with the module facts on record).
    pub why_rejected: &'static str,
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
    /// BTF FUNC names that must NOT exist in the sampled
    /// configuration (pinned live-vmlinux-BTF cross-check on the two
    /// surveyed builds plus the el10 fixture; a present vmlinux FUNC
    /// reopens the verdict). Module-local same-name symbols do NOT
    /// reopen it — they are recorded in `module_routes`, never
    /// silently absorbed here.
    pub absent_funcs: &'static [&'static str],
    /// Analyzed-and-rejected present boundaries (pinned live-BTF
    /// freshness: a vanished boundary means re-survey, since the
    /// rejection evidence assumed it).
    pub present_boundaries: &'static [&'static str],
    /// BTF struct names that must NOT exist in the sampled
    /// configuration (absence proofs that are about layouts, e.g.
    /// the opaque `xfrm_state.data` hop — pinned against the
    /// surveyed vmlinux BTFs, never "no module anywhere defines
    /// this").
    pub absent_structs: &'static [&'static str],
    /// Analyzed-and-rejected module routes: same-name symbols an
    /// installed-but-unloaded module provides (confirmed in the host
    /// build's module ELFs), each with the bar leg that still
    /// rejects it. Empty when the survey found no module route for
    /// this verdict's names.
    pub module_routes: &'static [ModuleRoute],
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
                     chasing request→SA. No linkage exists in either surveyed vmlinux \
                     BTF (el10 6.12.0-264.16.1.el10_3.x86_64 target dump + \
                     7.3.8-300.fc45.x86_64 host BTF): aead_request carries exactly \
                     {base, assoclen, cryptlen, iv, src, dst, __ctx} (80B, 7 members), \
                     skcipher_request exactly {cryptlen, iv, src, dst, base, __ctx} \
                     (80B, 6 members), crypto_async_request exactly {list, complete, \
                     data, tfm, flags} (48B, 5 members) — identical member sets on \
                     both kernels, no xfrm/secpath/sock member anywhere (anonymous \
                     carriers descended). The reverse hop fails too: xfrm_state.aead \
                     points at struct xfrm_algo_aead (algorithm params, 72B — not the \
                     live crypto_aead), and xfrm_state.data is an opaque void pointer \
                     with no BTF STRUCT esp_data in the sampled configuration (sampled \
                     vmlinux BTF + sampled running kallsyms on both builds) to validate \
                     the mode-specific hop against. State-lookup boundaries exist and \
                     are shape-stable (xfrm_state_lookup 6-arg (net, mark, daddr, spi, \
                     proto, family) returning xfrm_state*, xfrm_state_lookup_byaddr \
                     6-arg, xfrm_state_lookup_byspi 3-arg (net, spi, family)) but \
                     observe lookups, not crypto operations. The ESP transform entries \
                     esp_output/esp_input and the canonical xfrm_policy_lookup are \
                     absent from the sampled configuration (sampled vmlinux BTF + \
                     sampled running kallsyms on both builds — exact-name absences \
                     within each sample including module tags: the el10 guest sample \
                     surveys 45,534 tagged module symbols across 47 loaded modules \
                     ([isofs] first), and the host sample was taken with esp4 \
                     unloaded — only \
                     xfrm_policy_lookup_bytype and xfrm_policy_lookup_inexact_addr \
                     exist in either sampled vmlinux BTF). Module route analyzed \
                     and rejected: the host build's installed esp4.ko \
                     (CONFIG_INET_ESP=m; kernel/net/ipv4/esp4.ko.xz) carries \
                     esp_input/esp_output as module-static text symbols (nm `t`), \
                     confirmed in the module ELF — but hooking them observes ESP \
                     packet transforms, not crypto API operations, and no BTF \
                     linkage joins packet processing to crypto rows (the \
                     packet-side route's packets≠ops failure restated: any join \
                     would be barred timestamp correlation, and ESP crypto \
                     completes asynchronously). Load-dependence fails the \
                     stable-boundary leg too: with esp4 unloaded the entries exist \
                     nowhere observable. The installed esp4.ko ELF carries no \
                     `esp_data` string either, so the opaque-`data` absence holds \
                     against the surveyed module as well (the el10 module tree was \
                     not surveyed). El10's vmlinux additionally carries the ESP \
                     registration symbols esp4_protocol/esp4_handlers (sampled \
                     kallsyms, no BTF FUNC) but no esp_input/esp_output entries \
                     anywhere in the sample (vmlinux + all 47 loaded modules' tags) — \
                     registration, not a crypto-op boundary, so the association \
                     leg still fails. Failed bar leg: proven association (stable \
                     names hold at state hooks: x->id.spi __be32, x->props.reqid \
                     u32@0, x->dir u8 — readable but unjoinable to operations).",
        },
        absent_funcs: &["esp_output", "esp_input", "xfrm_policy_lookup"],
        present_boundaries: &[
            "xfrm_state_lookup",
            "xfrm_state_lookup_byaddr",
            "xfrm_state_lookup_byspi",
        ],
        absent_structs: &["esp_data"],
        module_routes: &[ModuleRoute {
            module: "esp4",
            module_file: "kernel/net/ipv4/esp4.ko.xz",
            funcs: &["esp_input", "esp_output"],
            why_rejected: "association still fails (module ESP entries observe packet \
                           transforms, unjoinable to crypto API rows — packets≠ops, and \
                           ESP crypto completes asynchronously) and load-dependence fails \
                           the stable-boundary leg (unloaded in both samples, so the \
                           entries exist nowhere observable)",
        }],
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
                     7.3.8-300.fc45.x86_64). The canonical xfrm_policy_lookup is \
                     absent from the sampled configuration (sampled vmlinux BTF + \
                     sampled running kallsyms on both builds) and from the \
                     decompressed host XFRM-module ELFs surveyed (esp4, \
                     esp4_offload, ah4, xfrm_interface) — only the \
                     _bytype/_inexact_addr variants exist. Two independent \
                     failures. First, the skb→secpath chase has no stable BTF \
                     offset in either surveyed vmlinux BTF: \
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
        module_routes: &[],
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
                     is opaque void* with no BTF STRUCT esp_data in the sampled \
                     configuration (sampled vmlinux BTF + sampled running kallsyms \
                     on both builds; the installed host esp4.ko ELF carries no \
                     `esp_data` string either), so the binding's first hop is \
                     unprovable. Even past that hop, \
                     cross-stream pointer matching carries unproven transform lifetime \
                     and pointer-reuse staleness (the P1 hazard class), and ESP's async \
                     dispatch between submit and crypto completion breaks any timing \
                     join. Failed bar leg: proven association (per-row proof impossible \
                     — the join would be a guess, never evidence).",
        },
        absent_funcs: &[],
        present_boundaries: &["xfrm_state_add", "xfrm_state_delete", "xfrm_alloc_spi"],
        absent_structs: &["esp_data"],
        module_routes: &[],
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
                     a stable core completion boundary. No such boundary exists in \
                     the sampled configuration (sampled vmlinux BTF + sampled running \
                     kallsyms): crypto_request_complete, skcipher_request_complete, \
                     aead_request_complete, ahash_request_complete, \
                     crypto_async_request_done, crypto_finalize_request, \
                     crypto_engine_finalize_request, and af_alg_complete are absent \
                     from both sampled vmlinux BTFs and both sampled running kallsyms \
                     (exact-name absences within each sample including module tags: \
                     el10 6.12.0-264.16.1.el10_3.x86_64 fresh-boot guest sample surveying \
                     45,534 tagged module symbols across 47 loaded modules; host \
                     7.3.8-300.fc45.x86_64 sample with crypto_engine unloaded), \
                     consistent with the P4 audit: the \
                     request_complete family is static inline with no BTF entry. \
                     The request layout forces the \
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
                     explicit v0.5.0 non-goal as a hook inventory. Module route \
                     analyzed and rejected: the host build's installed crypto_engine.ko \
                     (CONFIG_CRYPTO_ENGINE=m, /boot/config-7.3.8-300.fc45.x86_64:11512; \
                     kernel/crypto/crypto_engine.ko.xz) carries crypto_finalize_request \
                     as a module-static helper (nm `t`) plus the exported typed \
                     finalizers crypto_finalize_aead_request, \
                     crypto_finalize_akcipher_request, crypto_finalize_hash_request, \
                     crypto_finalize_kpp_request, and crypto_finalize_skcipher_request \
                     (nm `T`, ksymtab-exported), confirmed in the module ELF — but \
                     these are one provider's completion path (the crypto-engine \
                     queue), provider-specific by construction like the rejected \
                     cryptd/seqiv entries above: hooking them would start a \
                     per-provider inventory (explicit non-goal) and still name no \
                     general submit→completion boundary. The general-completion \
                     limitation stands. (crypto_engine_finalize_request is absent \
                     from both sampled configurations and from the decompressed \
                     host crypto_engine.ko.) The one core-named \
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
        module_routes: &[ModuleRoute {
            module: "crypto_engine",
            module_file: "kernel/crypto/crypto_engine.ko.xz",
            funcs: &[
                "crypto_finalize_request",
                "crypto_finalize_aead_request",
                "crypto_finalize_akcipher_request",
                "crypto_finalize_hash_request",
                "crypto_finalize_kpp_request",
                "crypto_finalize_skcipher_request",
            ],
            why_rejected: "provider-specific completion path (the crypto-engine queue's \
                           finalizers — the same rejected class as the cryptd/seqiv \
                           provider entries); hooking them would start a per-provider \
                           inventory (explicit non-goal) and still name no general \
                           submit→completion boundary, so the general-completion \
                           limitation stands",
        }],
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
        // FUNC, no present boundary, and no recorded module-route
        // FUNC is an fexit/fentry/fsession attach in either sensor
        // object or a route/core table entry — EXCEPT the P4
        // bounded-exception site `cryptd_skcipher_complete`, whose
        // lifecycle fentry already ships (it is referenced, not
        // added, by this spike).
        let agg_src = include_str!("../../bpf-kcrypto/src/bin/kcrypto.rs");
        let lc_src = include_str!("../../bpf-kcrypto/src/bin/kcrypto_lifecycle.rs");
        for route in SPIKE_COVERAGE {
            let names: Vec<&&str> = route
                .absent_funcs
                .iter()
                .chain(route.present_boundaries.iter())
                .chain(
                    route
                        .module_routes
                        .iter()
                        .flat_map(|module| module.funcs.iter()),
                )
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

    /// Canonical scope marker (tier-2 V3): every absence-claiming
    /// verdict detail carries this exact span, so the unscoped
    /// "exists nowhere" phrasing cannot silently return.
    const SAMPLED_CONFIG_MARKER: &str =
        "sampled configuration (sampled vmlinux BTF + sampled running kallsyms";

    #[test]
    fn spike_absence_claims_are_scoped_to_sampled_config() {
        // Tier-2 V3: every route whose verdict rests on absence
        // (absent FUNCs or structs) scopes the claim to the sampled
        // configuration in its detail prose — and the pre-V3
        // unscoped phrasings are gone from every detail.
        for route in SPIKE_COVERAGE {
            if route.absent_funcs.is_empty() && route.absent_structs.is_empty() {
                continue;
            }
            assert!(
                route.reason.detail().contains(SAMPLED_CONFIG_MARKER),
                "{} must scope its absence claim to the sampled configuration",
                route.op,
            );
        }
        for route in SPIKE_COVERAGE {
            let detail = route.reason.detail();
            for banned in [
                "no BTF FUNC and no kallsyms entry on either kernel",
                "have no BTF FUNC and no kallsyms entry on el10",
                "No such boundary exists on either surveyed BTF",
                "with no BTF STRUCT esp_data on either kernel",
                // Tier-2 W1: the V3 zero-module misstatement of the
                // el10 sample must not return in any detail.
                "carries no loaded-module symbols at all",
                "with no loaded-module symbols",
                "no `[module]` entries",
            ] {
                assert!(
                    !detail.contains(banned),
                    "{} carries the unscoped pre-V3 phrasing `{banned}`",
                    route.op,
                );
            }
        }
    }

    /// Corrected el10 module-symbol account (tier-2 W1): the el10
    /// kallsyms sample surveys loaded-module symbols — 45,534 tagged
    /// entries across 47 modules — so the verdict details that
    /// describe the el10 sample state that account, and the V3
    /// zero-module misstatement cannot silently return.
    const EL10_MODULE_ACCOUNT: &str = "45,534 tagged module symbols across 47 loaded modules";

    #[test]
    fn spike_el10_sample_module_account_matches_dump() {
        for anchor in ["spike-p5-xfrm-op", "spike-p6-async"] {
            let route = SPIKE_COVERAGE
                .iter()
                .find(|route| route.doc_anchor == anchor)
                .unwrap_or_else(|| panic!("{anchor} verdict exists"));
            assert!(
                route.reason.detail().contains(EL10_MODULE_ACCOUNT),
                "{} must state the corrected el10 module-symbol account",
                route.op,
            );
        }
    }

    #[test]
    fn spike_module_routes_name_symbols_and_failed_legs() {
        // Tier-2 V3: the surveyed module routes are on record with
        // their rejecting legs, and every recorded symbol is named
        // in its verdict's prose (record and prose cannot drift).
        // Pinned inventory: esp4's two transform entries plus the
        // engine's module-static helper and five typed finalizers.
        let mut module_funcs = 0;
        for route in SPIKE_COVERAGE {
            for module in route.module_routes {
                assert!(!module.module.is_empty(), "{} names its module", route.op);
                assert!(
                    !module.module_file.is_empty(),
                    "{} names its module file",
                    route.op
                );
                assert!(
                    !module.funcs.is_empty(),
                    "{} records module symbols",
                    route.op
                );
                assert!(
                    !module.why_rejected.is_empty(),
                    "{} names its rejecting leg",
                    route.op
                );
                let detail = route.reason.detail();
                assert!(
                    detail.contains(module.module),
                    "{} prose names module `{}`",
                    route.op,
                    module.module,
                );
                for func in module.funcs {
                    module_funcs += 1;
                    assert!(
                        detail.contains(func),
                        "{} prose names module symbol `{func}`",
                        route.op,
                    );
                }
            }
        }
        assert_eq!(module_funcs, 8, "esp4 pair + engine static + 5 typed");
        let op = SPIKE_COVERAGE
            .iter()
            .find(|route| route.doc_anchor == "spike-p5-xfrm-op")
            .expect("P5 op-side verdict exists");
        assert_eq!(op.module_routes.len(), 1, "P5 op-side records esp4");
        assert_eq!(op.module_routes[0].module, "esp4");
        assert!(
            op.module_routes[0].why_rejected.contains("association"),
            "P5 module route still fails association"
        );
        let p6 = SPIKE_COVERAGE
            .iter()
            .find(|route| route.doc_anchor == "spike-p6-async")
            .expect("P6 async verdict exists");
        assert_eq!(p6.module_routes.len(), 1, "P6 records crypto_engine");
        assert_eq!(p6.module_routes[0].module, "crypto_engine");
        assert!(
            p6.module_routes[0]
                .why_rejected
                .contains("provider-specific"),
            "P6 module route is still provider-specific"
        );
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
