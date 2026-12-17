// SPDX-License-Identifier: GPL-3.0-or-later
//! Optional, offline presentation. A matching multiset of API returns does not
//! identify its cause. Never alter source evidence or construct an RNG event.
use kryprobe_abi::kcrypto_agg::{
    KCTX_KTHREAD, KCTX_PROC, KCTX_SOFTIRQ, KFAM_SHASH, KOP_FINAL, KOP_FINUP, KOP_UPDATE, KRES_OK,
};
use kryprobe_core::workload::{ExecutionKind, SnapshotConsistency};
use kryprobe_report::validate::api_return_session_v1::MAX_API_RETURN_SESSION_BYTES;
use kryprobe_report::{ApiReturnSession, ApiTerminalState, RowPhase};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    path::Path,
};

const UNIT: [u128; 3] = [7_688, 9_611, 1];
const PROFILE: &str = "issue-7-rhel10.3-6.12-fips-shash";
type Caller<'a> = (u32, u64, u64, u32, &'static str, u8, Option<&'a str>);

/// For observed y and arbitrary nonnegative background b, y=k*UNIT+b
/// permits precisely the integers from zero through min_i floor(y_i/UNIT_i).
fn fit(y: &[u128; 4]) -> (u128, bool) {
    let k = y[..3]
        .iter()
        .zip(UNIT)
        .map(|(n, u)| n / u)
        .min()
        .unwrap_or(0);
    (
        k,
        k > 0 && y[..3].iter().zip(UNIT).all(|(n, u)| *n == k * u),
    )
}
fn view(session: &ApiReturnSession, digest: &str) -> (Value, i32) {
    let mut out = json!({"schema":"kryprobe.rng-reference/v1","reference":PROFILE,
        "origin":"not_identifiable_from_counts","session_id":session.session_id,
        "input_sha256":digest});
    if session.terminal.state != ApiTerminalState::Complete
        || session.terminal.stop_reason.is_some()
        || session.consistency != SnapshotConsistency::Quiescent
        || session.readiness.live_since_ns.is_none()
        || session.readiness.failure_reason.is_some()
    {
        out["status"] = json!("withheld_incomplete_session");
        return (out, 3);
    }
    let mut groups: BTreeMap<Caller<'_>, [u128; 4]> = BTreeMap::new();
    let mut unknown = 0u128;
    for r in &session.rows {
        if r.phase != RowPhase::Measured || r.family != KFAM_SHASH || r.result != KRES_OK {
            continue;
        }
        let slot = match (r.algorithm.as_str(), r.op) {
            ("sha3-256", KOP_FINUP) => 0,
            ("sha3-256", KOP_UPDATE) => 1,
            ("sha3-256", KOP_FINAL) => 2,
            ("hmac(sha512)", KOP_FINAL) => 3,
            _ => continue,
        };
        let kind = match r.execution_kind {
            ExecutionKind::Proc => "proc",
            ExecutionKind::Kthread => "kthread",
            ExecutionKind::Softirq => "softirq",
            ExecutionKind::Unknown => "unknown",
        };
        let n = u128::from(r.calls);
        if r.start_ns == 0
            || r.cgroup_id == 0
            || r.uid == u32::MAX
            || r.tgid == 0
            || kind == "unknown"
            || !matches!(r.context, KCTX_PROC | KCTX_KTHREAD | KCTX_SOFTIRQ)
        {
            unknown += n;
            continue;
        }
        groups
            .entry((
                r.tgid,
                r.start_ns,
                r.cgroup_id,
                r.uid,
                kind,
                r.context,
                r.driver.as_deref(),
            ))
            .or_default()[slot] += n;
    }
    out["status"] = json!("compared_observed_counts");
    out["unknown_identity_calls"] = json!(unknown.to_string());
    out["groups"]=Value::Array(groups.into_iter().map(|((pid,start,cg,uid,kind,ctx,driver),y)|{
        let (k,exact)=fit(&y);
        json!({"caller":{"tgid":pid,"start_ns":start.to_string(),"cgroup_id":cg.to_string(),"uid":uid,
                 "execution_kind":kind,"context":ctx,"driver":driver},
               "shash_sha3_256":{"finup":y[0].to_string(),"update":y[1].to_string(),"final":y[2].to_string()},
               "hmac_sha512_finals":y[3].to_string(),"exact_positive_multiple":exact,
               "reference_shapes_in_observed_rows":{"min":"0","max":k.to_string()}})
    }).collect());
    (out, 0)
}
pub(crate) fn run(path: &Path, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    // One bounded open/read. Hash the exact bytes parsed, not a second path lookup.
    let mut bytes = Vec::new();
    let cap = MAX_API_RETURN_SESSION_BYTES as u64;
    if File::open(path)
        .and_then(|f| f.take(cap + 1).read_to_end(&mut bytes))
        .is_err()
        || bytes.len() > MAX_API_RETURN_SESSION_BYTES
    {
        let _ = writeln!(
            err,
            "report: missing, unreadable or oversized API-return session"
        );
        return 2;
    }
    let Ok(s) = ApiReturnSession::from_bytes(&bytes) else {
        let _ = writeln!(err, "report: invalid saved API-return session");
        return 2;
    };
    let (v, code) = view(&s, &kryprobe_privilege::sha256_hex(&bytes));
    if serde_json::to_writer(&mut *out, &v).is_err() || writeln!(out).is_err() {
        1
    } else {
        code
    }
}
