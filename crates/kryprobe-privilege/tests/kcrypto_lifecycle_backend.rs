// SPDX-License-Identifier: GPL-3.0-or-later
//! T06 F8c: `request-lifecycle` registry backend (RED-first).
//!
//! The lifecycle sensor behind the frozen 7-method `Backend` trait:
//! detect/plan/configure/decode/finalize plus profile registration
//! (one `BackendId::KCrypto` slot — the second profile is a typed
//! `DuplicateBackend`, never a second capture).

use kryprobe_abi::{ABI_VERSION, BACKEND_KCRYPTO, EVENT_OBSERVATION, RawEventHeader};
use kryprobe_core::backend::{
    Backend, BackendPlan, DecodeContext, DetectContext, FinalizeContext, RawEvent,
};
use kryprobe_core::enums::{BackendId, CallKind, EvidencePhase, OperationClass};
use kryprobe_core::error::BackendError;
use kryprobe_core::evidence::observation::NativeResult;
use kryprobe_core::evidence::{IntegritySummary, payload_keys as K};
use kryprobe_core::ids::{IdIssuer, PlanGeneration, SessionId};
use kryprobe_privilege::kcrypto_backend::{
    ProfileBackend, register_kcrypto, register_kcrypto_profile, register_kcrypto_shared,
};
use kryprobe_privilege::kcrypto_lifecycle::backend::{
    lifecycle_event, lifecycle_event_paired, register_lifecycle, register_lifecycle_shared,
};
use kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile;

fn issuer() -> IdIssuer {
    IdIssuer::default()
}

fn decode_ctx<'a>(integrity: &'a IntegritySummary, issuer: &'a IdIssuer) -> DecodeContext<'a> {
    DecodeContext {
        session: SessionId::new(7),
        generation: PlanGeneration::new(1),
        integrity,
        id_issuer: issuer,
    }
}

fn runtime() -> kryprobe_core::capability::RuntimeCapabilities {
    kryprobe_core::capability::RuntimeCapabilities {
        kernel_release: "test".to_owned(),
        uprobe_multi: true,
        cookies: true,
        ringbuf: true,
        btf_present: true,
        userns: true,
        yama_scope: 0,
        caps: vec!["CAP_BPF".to_owned()],
    }
}

fn header_for(payload_len: usize) -> RawEventHeader {
    RawEventHeader {
        abi_version: ABI_VERSION,
        backend_id: BACKEND_KCRYPTO,
        event_kind: EVENT_OBSERVATION,
        flags: 0,
        total_len: (size_of::<RawEventHeader>() + payload_len) as u32,
        cpu: 0,
        session_cookie: 0,
        monotonic_ns: 0,
        tgid: 0,
        tid: 0,
        process_generation: 0,
        plan_generation: 0,
        reserved: 0,
    }
}

#[test]
fn f8c_capabilities_name_and_require_btf_ringbuf() {
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let caps = backend.capabilities();
    assert_eq!(caps.backend, BackendId::KCrypto);
    assert_eq!(caps.name, "kcrypto-lifecycle");
    assert!(caps.required.btf);
    assert!(caps.required.ringbuf);
}

#[test]
fn f8c_detect_finds_one_system_sensor() {
    // Unprivileged over host BTF (the VM lane proves guest BTF).
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let caps = runtime();
    let ctx = DetectContext {
        session: SessionId::new(7),
        runtime: &caps,
    };
    let instances = backend.detect(&ctx).expect("host BTF resolves");
    assert_eq!(instances.len(), 1);
    assert_eq!(instances[0].backend, BackendId::KCrypto);
}

#[test]
fn f8c_plan_requests_two_hooks_per_required_site() {
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let caps = runtime();
    let detect = DetectContext {
        session: SessionId::new(7),
        runtime: &caps,
    };
    let instance = &backend.detect(&detect).expect("detect")[0];
    let plan_ctx = kryprobe_core::backend::PlanContext {
        session: SessionId::new(7),
        runtime: &caps,
    };
    let plan: BackendPlan = backend
        .plan(
            &plan_ctx,
            instance,
            kryprobe_core::enums::CaptureMode::Trace,
        )
        .expect("plan");
    assert_eq!(plan.backend, BackendId::KCrypto);
    // Entry + return hook per required site, manifest-derived (new
    // sites extend the plan — never a hardcoded count again).
    assert_eq!(plan.probes.len(), 20, "10 sites × entry/return");
    assert_eq!(
        plan.probes.len(),
        kryprobe_privilege::kcrypto_lifecycle::profile::manifest(
            kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::RequestLifecycle
        )
        .required
        .len()
            * 2
    );
    assert!(plan.required.btf && plan.required.ringbuf);
}

#[test]
fn f8c_decode_sync_record_maps_completed() {
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let integrity = IntegritySummary::default();
    let issuer = issuer();
    let ctx = decode_ctx(&integrity, &issuer);
    // Sync completion, status 0, 50ns span.
    let payload =
        br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"50","tfm_id":null}"#
            .to_vec();
    let header = header_for(payload.len());
    let obs = backend
        .decode(
            &ctx,
            RawEvent {
                header,
                payload: &payload,
            },
        )
        .expect("valid envelope");
    assert_eq!(obs.backend, BackendId::KCrypto);
    assert_eq!(obs.phase, EvidencePhase::Completed);
    assert_eq!(obs.call_kind, CallKind::Operation);
    assert_eq!(obs.operation_class, OperationClass::Unknown);
    assert_eq!(obs.native_result, NativeResult::KCrypto { status: 0 });
    assert_eq!(obs.started_ns, None);
    assert_eq!(obs.ended_ns, None);
    let p = &obs.backend_payload;
    assert_eq!(p[K::ROW], serde_json::json!("lifecycle"));
    assert_eq!(
        p[K::CAPTURE_PROFILE],
        serde_json::json!("request-lifecycle")
    );
    assert_eq!(p[K::ID], serde_json::json!("lc:1"));
    assert_eq!(p[K::TERMINAL], serde_json::json!("sync"));
    assert_eq!(p[K::STATUS], serde_json::json!(0));
    assert_eq!(p[K::DURATION_NS], serde_json::json!("50"));
    assert_eq!(p[K::EVIDENCE], serde_json::json!(true));
    // Exact key set (contract support; the payload_contract test pins it).
    let mut keys: Vec<&str> = p
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    let mut want: Vec<&str> = K::LIFECYCLE_KEYS.to_vec();
    want.sort_unstable();
    assert_eq!(keys, want);
}

#[test]
fn f8c_decode_unknown_record_maps_entered_without_status() {
    // Unknown terminal: Entered phase (never Completed), NO status
    // (`KCryptoUnknown` — a zero placeholder would fabricate success
    // beside the payload's explicit `"status": null`).
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let integrity = IntegritySummary::default();
    let issuer = issuer();
    let ctx = decode_ctx(&integrity, &issuer);
    let payload =
        br#"{"request_id":9,"terminal":"unknown","status":null,"duration_ns":null,"tfm_id":null}"#
            .to_vec();
    let header = header_for(payload.len());
    let obs = backend
        .decode(
            &ctx,
            RawEvent {
                header,
                payload: &payload,
            },
        )
        .expect("valid envelope");
    assert_eq!(obs.phase, EvidencePhase::Entered);
    assert_eq!(obs.call_kind, CallKind::Unknown);
    assert_eq!(obs.native_result, NativeResult::KCryptoUnknown);
    let p = &obs.backend_payload;
    assert_eq!(p[K::TERMINAL], serde_json::json!("unknown"));
    assert_eq!(p[K::STATUS], serde_json::json!(null));
    assert_eq!(p[K::EVIDENCE], serde_json::json!(false));
    assert_eq!(
        p[K::COMPLETION_COVERAGE],
        serde_json::json!(K::COVERAGE_UNOBSERVED)
    );
}

#[test]
fn f8c_decode_rejects_malformed_envelopes() {
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let integrity = IntegritySummary::default();
    let issuer = issuer();
    let ctx = decode_ctx(&integrity, &issuer);
    for (name, payload) in [
        ("not-json", b"v1 row bytes".to_vec()),
        (
            "bad-terminal",
            br#"{"request_id":1,"terminal":"maybe","status":0,"duration_ns":"1","tfm_id":null}"#.to_vec(),
        ),
        (
            "status-without-terminal",
            br#"{"request_id":1,"terminal":"unknown","status":0,"duration_ns":null,"tfm_id":null}"#.to_vec(),
        ),
        (
            "terminal-without-status",
            br#"{"request_id":1,"terminal":"sync","status":null,"duration_ns":"1","tfm_id":null}"#.to_vec(),
        ),
        (
            "bad-duration",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1x","tfm_id":null}"#.to_vec(),
        ),
        (
            "extra-key",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1","tfm_id":null,"op":"encrypt"}"#.to_vec(),
        ),
        (
            "unknown-with-duration",
            br#"{"request_id":1,"terminal":"unknown","status":null,"duration_ns":"1","tfm_id":null}"#.to_vec(),
        ),
    ] {
        let header = header_for(payload.len());
        assert!(
            matches!(
                backend.decode(&ctx, RawEvent { header, payload: &payload }),
                Err(BackendError::CorruptInput(_))
            ),
            "{name} must be corrupt_input"
        );
    }
}

#[test]
fn f8c_decode_rejections_are_input_free() {
    // Rejection diagnostics name the rule, never the offered bytes
    // (T05 input-free precedent — rejected bytes could be key
    // material or buffer contents).
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let integrity = IntegritySummary::default();
    let issuer = issuer();
    let ctx = decode_ctx(&integrity, &issuer);
    for (sentinel, payload) in [
        (
            "SECRETKEY",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1","tfm_id":null,"SECRETKEY":1}"#.to_vec(),
        ),
        (
            "not-a-duration-SECRET",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"not-a-duration-SECRET","tfm_id":null}"#.to_vec(),
        ),
        (
            "frobnicate-SECRET",
            br#"{"request_id":1,"terminal":"frobnicate-SECRET","status":0,"duration_ns":"1","tfm_id":null}"#.to_vec(),
        ),
    ] {
        let header = header_for(payload.len());
        let err = backend
            .decode(&ctx, RawEvent { header, payload: &payload })
            .expect_err("must reject");
        let text = format!("{err:?}");
        assert!(
            !text.contains(sentinel),
            "rejection leaks input {sentinel:?}: {text}"
        );
    }
}

#[test]
fn f8c_finalize_pre_configure_pins_zeros() {
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let coverage = kryprobe_core::evidence::CoverageSummary::not_run();
    let baseline = IntegritySummary::default();
    let ctx = FinalizeContext {
        session: SessionId::new(7),
        coverage: &coverage,
        integrity: &baseline,
    };
    let summary = backend.finalize(&ctx).expect("pre-configure finalize");
    assert_eq!(summary.backend, BackendId::KCrypto);
    assert_eq!(summary.observations, 0);
    assert_eq!(summary.integrity, IntegritySummary::default());
}

#[test]
fn w3_finalize_pre_configure_attests_noted_omissions() {
    // Round-3 M3: the live driver reports cap drops before finalize
    // even when the sensor lives outside the backend (scripted/canary
    // sessions) — a reported drop must read back as `budget_omissions`,
    // never as the pre-configure zero.
    use kryprobe_core::backend::Backend as _;
    let (backend, _shared) = register_lifecycle_shared_for_test();
    backend.note_output_omissions(7);
    let coverage = kryprobe_core::evidence::CoverageSummary::not_run();
    let baseline = IntegritySummary::default();
    let ctx = FinalizeContext {
        session: SessionId::new(7),
        coverage: &coverage,
        integrity: &baseline,
    };
    let summary = backend.finalize(&ctx).expect("pre-configure finalize");
    assert_eq!(summary.integrity.budget_omissions, 7);
    let mut rest = summary.integrity;
    rest.budget_omissions = 0;
    assert_eq!(rest, IntegritySummary::default());
}

#[test]
fn f8c_register_profile_selects_one_backend() {
    use kryprobe_core::backend::BackendRegistry;
    let mut registry = BackendRegistry::new();
    let ProfileBackend::RequestLifecycle(_shared) =
        register_kcrypto_profile(&mut registry, LifecycleProfile::RequestLifecycle)
            .expect("first registration")
    else {
        panic!("want lifecycle handle");
    };
    assert_eq!(
        registry
            .get(BackendId::KCrypto)
            .expect("registered")
            .capabilities()
            .name,
        "kcrypto-lifecycle"
    );
    // The second profile is a typed duplicate, never a second capture.
    assert!(register_kcrypto(&mut registry).is_err());
    assert!(register_lifecycle(&mut registry).is_err());
    let mut registry = BackendRegistry::new();
    let ProfileBackend::ApiReturns(_shared) =
        register_kcrypto_profile(&mut registry, LifecycleProfile::ApiReturns).expect("aggregate")
    else {
        panic!("want aggregate handle");
    };
    assert_eq!(
        registry
            .get(BackendId::KCrypto)
            .expect("registered")
            .capabilities()
            .name,
        "kcrypto"
    );
    assert!(register_kcrypto_shared(&mut registry).is_err());
    assert!(register_lifecycle_shared(&mut registry).is_err());
}

#[test]
fn f8c_lifecycle_event_builder_round_trips() {
    // The driver builds RawEvents from completed records through the
    // same constructor decode consumes (no second encoding).
    let record = kryprobe_core::kcrypto::RequestRecord {
        id: 3,
        tfm_id: None,
        terminal: kryprobe_core::kcrypto::Terminal::Callback(-5),
        duration_ns: Some(70),
        meta: kryprobe_core::kcrypto::RequestMeta {
            family: kryprobe_core::kcrypto::LifecycleFamily::Skcipher,
            direction: kryprobe_core::kcrypto::OpDirection::Encrypt,
            cryptlen: Some(16),
            req_flags: Some(0),
            epoch: Some(0),
            tfm_meta: None,
            aead: None,
            pairing: Default::default(),
        },
    };
    let (header, payload) = lifecycle_event(&record);
    assert_eq!(header.backend_id, BACKEND_KCRYPTO);
    assert_eq!(header.event_kind, EVENT_OBSERVATION);
    assert_eq!(header.flags, 0);
    assert_eq!(
        header.total_len as usize,
        size_of::<RawEventHeader>() + payload.len()
    );
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let integrity = IntegritySummary::default();
    let issuer = issuer();
    let ctx = decode_ctx(&integrity, &issuer);
    let obs = backend
        .decode(
            &ctx,
            RawEvent {
                header,
                payload: &payload,
            },
        )
        .expect("built envelope decodes");
    assert_eq!(obs.phase, EvidencePhase::Completed);
    assert_eq!(obs.native_result, NativeResult::KCrypto { status: -5 });
    assert_eq!(
        obs.backend_payload[K::TERMINAL],
        serde_json::json!("callback")
    );
    assert_eq!(obs.backend_payload[K::DURATION_NS], serde_json::json!("70"));
}

/// Test-only shared registration (mirrors the CLI's real path).
fn register_lifecycle_shared_for_test() -> (
    kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend,
    kryprobe_privilege::kcrypto_lifecycle::backend::SharedLifecycleBackend,
) {
    use kryprobe_core::backend::BackendRegistry;
    let mut registry = BackendRegistry::new();
    let shared = register_lifecycle_shared(&mut registry).expect("register");
    let backend = kryprobe_privilege::kcrypto_lifecycle::backend::LifecycleBackend::new();
    (backend, shared)
}

fn n9_record(meta: kryprobe_core::kcrypto::RequestMeta) -> kryprobe_core::kcrypto::RequestRecord {
    kryprobe_core::kcrypto::RequestRecord {
        id: 1,
        tfm_id: None,
        terminal: kryprobe_core::kcrypto::Terminal::Sync(0),
        duration_ns: Some(50u64),
        meta,
    }
}

fn n9_decode(payload: &[u8]) -> serde_json::Value {
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let integrity = IntegritySummary::default();
    let issuer = issuer();
    let ctx = decode_ctx(&integrity, &issuer);
    let header = header_for(payload.len());
    backend
        .decode(&ctx, RawEvent { header, payload })
        .expect("decode")
        .backend_payload
}

#[test]
fn n9_skcipher_lengths_project_to_row() {
    // P6-N9 RED: a skcipher record's cryptlen projects onto the row;
    // AEAD words stay null (populations stay labeled).
    let (_, payload) = lifecycle_event(&n9_record(kryprobe_core::kcrypto::RequestMeta {
        family: kryprobe_core::kcrypto::LifecycleFamily::Skcipher,
        direction: kryprobe_core::kcrypto::OpDirection::Encrypt,
        cryptlen: Some(16),
        req_flags: Some(0),
        epoch: Some(0),
        tfm_meta: None,
        aead: None,
        pairing: Default::default(),
    }));
    let p = n9_decode(&payload);
    assert_eq!(p[K::FAMILY], serde_json::json!("skcipher"));
    assert_eq!(p[K::CRYPTLEN], serde_json::json!(16));
    assert_eq!(p[K::ASSOCLEN], serde_json::json!(null));
    assert_eq!(p[K::AUTHSIZE], serde_json::json!(null));
}

#[test]
fn n9_aead_lengths_project_to_row() {
    // P6-N9 RED: an AEAD record's cryptlen + assoclen + authsize all
    // project (no ambiguous totals — each word rides separately).
    let (_, payload) = lifecycle_event(&n9_record(kryprobe_core::kcrypto::RequestMeta {
        family: kryprobe_core::kcrypto::LifecycleFamily::Aead,
        direction: kryprobe_core::kcrypto::OpDirection::Decrypt,
        cryptlen: Some(1040),
        req_flags: Some(0),
        epoch: Some(2),
        tfm_meta: None,
        aead: Some(kryprobe_core::kcrypto::AeadMeta {
            assoclen: Some(32),
            authsize: Some(16),
        }),
        pairing: Default::default(),
    }));
    let p = n9_decode(&payload);
    assert_eq!(p[K::FAMILY], serde_json::json!("aead"));
    assert_eq!(p[K::CRYPTLEN], serde_json::json!(1040));
    assert_eq!(p[K::ASSOCLEN], serde_json::json!(32));
    assert_eq!(p[K::AUTHSIZE], serde_json::json!(16));
}

#[test]
fn n9_unknown_lengths_stay_null() {
    // Unknown stays unknown: unreadable chases ride null, never 0.
    let (_, payload) = lifecycle_event(&n9_record(kryprobe_core::kcrypto::RequestMeta {
        family: kryprobe_core::kcrypto::LifecycleFamily::Skcipher,
        direction: kryprobe_core::kcrypto::OpDirection::Encrypt,
        cryptlen: None,
        req_flags: None,
        epoch: None,
        tfm_meta: None,
        aead: None,
        pairing: Default::default(),
    }));
    let p = n9_decode(&payload);
    assert_eq!(p[K::FAMILY], serde_json::json!("skcipher"));
    assert_eq!(p[K::CRYPTLEN], serde_json::json!(null));
    assert_eq!(p[K::ASSOCLEN], serde_json::json!(null));
    assert_eq!(p[K::AUTHSIZE], serde_json::json!(null));
}

#[test]
fn p1p4_known_tfm_evidence_projects_to_row() {
    // I3 (P6-N9 precedent): submit-pinned known flags + FIPS
    // interpretation + setkey presence ride the envelope onto the
    // projected row — evidence never dies in the RequestRecord.
    use kryprobe_core::kcrypto::{SetkeyPresence, TfmFlagsState, TfmMeta};
    let (_, payload) = lifecycle_event(&n9_record(kryprobe_core::kcrypto::RequestMeta {
        family: kryprobe_core::kcrypto::LifecycleFamily::Skcipher,
        direction: kryprobe_core::kcrypto::OpDirection::Encrypt,
        cryptlen: Some(16),
        req_flags: Some(0),
        epoch: Some(1),
        tfm_meta: Some(TfmMeta {
            flags: TfmFlagsState::Known {
                flags: 0x20,
                fips_compliance: Some(true),
            },
            setkey: SetkeyPresence::Successful,
        }),
        aead: None,
        pairing: Default::default(),
    }));
    let p = n9_decode(&payload);
    assert_eq!(p[K::TFM_FLAGS], serde_json::json!(0x20));
    assert_eq!(p[K::TFM_FLAGS_STATE], serde_json::json!("known_fips_true"));
    assert_eq!(p[K::SETKEY_PRESENCE], serde_json::json!("successful"));
    // FIPS interpretation unknown: raw word known, state plain known.
    let (_, payload) = lifecycle_event(&n9_record(kryprobe_core::kcrypto::RequestMeta {
        family: kryprobe_core::kcrypto::LifecycleFamily::Skcipher,
        direction: kryprobe_core::kcrypto::OpDirection::Encrypt,
        cryptlen: Some(16),
        req_flags: Some(0),
        epoch: Some(1),
        tfm_meta: Some(TfmMeta {
            flags: TfmFlagsState::Known {
                flags: 0,
                fips_compliance: None,
            },
            setkey: SetkeyPresence::NoObservedSetkey,
        }),
        aead: None,
        pairing: Default::default(),
    }));
    let p = n9_decode(&payload);
    assert_eq!(
        p[K::TFM_FLAGS],
        serde_json::json!(0),
        "measured zero stays known"
    );
    assert_eq!(p[K::TFM_FLAGS_STATE], serde_json::json!("known"));
    assert_eq!(
        p[K::SETKEY_PRESENCE],
        serde_json::json!("no_observed_setkey")
    );
}

#[test]
fn p1p4_unknown_tfm_evidence_projects_reason_to_row() {
    // Unknown flags project the reason word with a null flags word
    // (never a guessed zero); presence rides beside it.
    use kryprobe_core::kcrypto::{SetkeyPresence, TfmFlagsState, TfmMeta, TfmUnknownReason};
    let (_, payload) = lifecycle_event(&n9_record(kryprobe_core::kcrypto::RequestMeta {
        family: kryprobe_core::kcrypto::LifecycleFamily::Skcipher,
        direction: kryprobe_core::kcrypto::OpDirection::Encrypt,
        cryptlen: Some(16),
        req_flags: Some(0),
        epoch: Some(1),
        tfm_meta: Some(TfmMeta {
            flags: TfmFlagsState::Unknown(TfmUnknownReason::Destroyed),
            setkey: SetkeyPresence::UnknownLifetime,
        }),
        aead: None,
        pairing: Default::default(),
    }));
    let p = n9_decode(&payload);
    assert_eq!(p[K::TFM_FLAGS], serde_json::json!(null));
    assert_eq!(p[K::TFM_FLAGS_STATE], serde_json::json!("destroyed"));
    assert_eq!(p[K::SETKEY_PRESENCE], serde_json::json!("unknown_lifetime"));
}

#[test]
fn p1p4_unbound_and_legacy_tfm_evidence_stay_null() {
    // No bound evidence: all three words null. A pre-P1 envelope
    // without the keys decodes the same way (never refused).
    let (_, payload) = lifecycle_event(&n9_record(kryprobe_core::kcrypto::RequestMeta {
        family: kryprobe_core::kcrypto::LifecycleFamily::Skcipher,
        direction: kryprobe_core::kcrypto::OpDirection::Encrypt,
        cryptlen: Some(16),
        req_flags: Some(0),
        epoch: None,
        tfm_meta: None,
        aead: None,
        pairing: Default::default(),
    }));
    let p = n9_decode(&payload);
    assert_eq!(p[K::TFM_FLAGS], serde_json::json!(null));
    assert_eq!(p[K::TFM_FLAGS_STATE], serde_json::json!(null));
    assert_eq!(p[K::SETKEY_PRESENCE], serde_json::json!(null));
    let legacy =
        br#"{"request_id":9,"terminal":"sync","status":0,"duration_ns":"50","tfm_id":null}"#
            .to_vec();
    let p = n9_decode(&legacy);
    assert_eq!(p[K::TFM_FLAGS_STATE], serde_json::json!(null));
    assert_eq!(p[K::SETKEY_PRESENCE], serde_json::json!(null));
}

#[test]
fn p1p4_malformed_tfm_evidence_refuses() {
    // Closed words + coherence fail closed: a smuggled state,
    // presence, or flags-without-known mismatch refuses corrupt.
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let integrity = IntegritySummary::default();
    let issuer = issuer();
    let ctx = decode_ctx(&integrity, &issuer);
    for (name, payload) in [
        (
            "bad-state",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1","tfm_id":null,"tfm_flags":null,"tfm_flags_state":"guessed","setkey_presence":"successful"}"#.to_vec(),
        ),
        (
            "bad-presence",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1","tfm_id":null,"tfm_flags":32,"tfm_flags_state":"known","setkey_presence":"keyed_SECRET"}"#.to_vec(),
        ),
        (
            "flags-without-known",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1","tfm_id":null,"tfm_flags":32,"tfm_flags_state":"destroyed","setkey_presence":"unknown_lifetime"}"#.to_vec(),
        ),
        (
            "known-without-flags",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1","tfm_id":null,"tfm_flags":null,"tfm_flags_state":"known","setkey_presence":"successful"}"#.to_vec(),
        ),
    ] {
        let header = header_for(payload.len());
        let err = backend
            .decode(&ctx, RawEvent { header, payload: &payload })
            .expect_err("must reject");
        assert!(
            matches!(err, BackendError::CorruptInput(_)),
            "{name} must be corrupt_input"
        );
        let text = format!("{err:?}");
        assert!(!text.contains("SECRET"), "{name} rejection leaks input: {text}");
    }
}

#[test]
fn n9_legacy_envelope_decodes_sizes_unknown() {
    // Backward compat: the pre-N9 5-key envelope still decodes —
    // sizes read unknown (null), never refused, never zero-filled.
    let payload =
        br#"{"request_id":9,"terminal":"sync","status":0,"duration_ns":"50","tfm_id":null}"#
            .to_vec();
    let p = n9_decode(&payload);
    assert_eq!(p[K::TERMINAL], serde_json::json!("sync"));
    assert_eq!(p[K::CRYPTLEN], serde_json::json!(null));
    assert_eq!(p[K::ASSOCLEN], serde_json::json!(null));
    assert_eq!(p[K::AUTHSIZE], serde_json::json!(null));
}

#[test]
fn pairing_tuple_projects_to_row_and_absent_stays_null() {
    use kryprobe_core::workload::{ContextIdentity, ExecutionKind};
    let meta = kryprobe_core::kcrypto::RequestMeta {
        family: kryprobe_core::kcrypto::LifecycleFamily::Skcipher,
        direction: kryprobe_core::kcrypto::OpDirection::Encrypt,
        cryptlen: Some(16),
        req_flags: Some(0),
        epoch: None,
        tfm_meta: None,
        aead: None,
        pairing: Default::default(),
    };
    let context = ContextIdentity::new(7, 43812, 1000, 1000, 150, ExecutionKind::Proc);
    let (_, payload) = lifecycle_event_paired(&n9_record(meta), Some(&context));
    let p = n9_decode(&payload);
    assert_eq!(p[K::PAIR_KH], serde_json::json!(7));
    assert_eq!(p[K::PAIR_CGROUP], serde_json::json!(43812));
    assert_eq!(p[K::PAIR_TGID], serde_json::json!(1000));
    assert_eq!(p[K::PAIR_UID], serde_json::json!(1000));
    assert_eq!(p[K::PAIR_START_NS], serde_json::json!(150));
    // Unclaimed capture: all-null words, never fabricated zeros.
    let (_, payload) = lifecycle_event(&n9_record(meta));
    let p = n9_decode(&payload);
    for key in [
        K::PAIR_KH,
        K::PAIR_CGROUP,
        K::PAIR_TGID,
        K::PAIR_UID,
        K::PAIR_START_NS,
    ] {
        assert_eq!(
            p[key],
            serde_json::json!(null),
            "{key} unclaimed stays null"
        );
    }
    // Pre-pairing envelopes (no pair keys) decode the same way.
    let legacy =
        br#"{"request_id":9,"terminal":"sync","status":0,"duration_ns":"50","tfm_id":null}"#
            .to_vec();
    let p = n9_decode(&legacy);
    assert_eq!(p[K::PAIR_KH], serde_json::json!(null));
    assert_eq!(p[K::PAIR_START_NS], serde_json::json!(null));
}

#[test]
fn pairing_partial_or_mistyped_envelope_refuses_input_free() {
    let (backend, _shared) = register_lifecycle_shared_for_test();
    let integrity = IntegritySummary::default();
    let issuer = issuer();
    let ctx = decode_ctx(&integrity, &issuer);
    for (name, payload) in [
        (
            "partial",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1","tfm_id":null,"pair_kh":7}"#.to_vec(),
        ),
        (
            "mistyped",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1","tfm_id":null,"pair_kh":"SECRET","pair_cgroup":43812,"pair_tgid":1000,"pair_uid":1000,"pair_start_ns":150}"#.to_vec(),
        ),
        (
            "overflow",
            br#"{"request_id":1,"terminal":"sync","status":0,"duration_ns":"1","tfm_id":null,"pair_kh":7,"pair_cgroup":43812,"pair_tgid":4294967296,"pair_uid":1000,"pair_start_ns":150}"#.to_vec(),
        ),
    ] {
        let header = header_for(payload.len());
        let err = backend
            .decode(&ctx, RawEvent { header, payload: &payload })
            .expect_err("must reject");
        assert!(
            matches!(err, BackendError::CorruptInput(_)),
            "{name} must be corrupt_input"
        );
        let text = format!("{err:?}");
        assert!(!text.contains("SECRET"), "{name} rejection leaks input: {text}");
    }
}
