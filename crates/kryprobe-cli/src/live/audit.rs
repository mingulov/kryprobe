// SPDX-License-Identifier: GPL-3.0-or-later
//! The audit lines on stderr: what was loaded, what was attached.

use kryprobe_privilege::kcrypto_lifecycle::sensor::EnrichmentStatus;

/// JSON-mode audit line for the privileged object load (4B-M4): the
/// staged object path plus its sha256. Pure over inputs for tests;
/// the shape is documented in `docs/json.md`.
pub(crate) fn audit_object_line(origin: &kryprobe_privilege::ObjectOrigin, sha256: &str) -> String {
    let mut row = crate::object_origin::receipt(origin, sha256);
    row["audit"] = "object-load".into();
    row.to_string()
}

/// JSON-mode audit line for the attach outcome (4B-M4): attached vs
/// expected probe points. Pure over inputs for tests.
pub(crate) fn audit_attach_line(attached: usize, expected: usize) -> String {
    serde_json::json!({"audit": "attach", "attached": attached, "expected": expected}).to_string()
}

/// Attach audit with hook words unavailable (tier-1 MINOR): the
/// counts line plus a `hooks_unavailable` reason — an api-returns
/// session whose point read failed stays distinguishable from the
/// lifecycle shape, which omits `hooks` by design. Gaining a key
/// is contract-legal (audit shapes may gain keys). Pure over
/// inputs for tests.
pub(crate) fn audit_attach_line_unavailable(
    attached: usize,
    expected: usize,
    reason: &str,
) -> String {
    serde_json::json!({
        "audit": "attach",
        "attached": attached,
        "expected": expected,
        "hooks_unavailable": reason,
    })
    .to_string()
}

/// Attach audit with per-hook outcomes (D4.2): the counts line
/// plus the `hooks` word list (retained per-point outcomes, then
/// unvalidated symbols — see `audit_hook_words`). Gaining a key
/// is contract-legal (audit shapes may gain keys, never silently
/// change meaning). Pure over inputs for tests.
pub(crate) fn audit_attach_line_hooks(
    attached: usize,
    expected: usize,
    hooks: &[String],
) -> String {
    serde_json::json!({
        "audit": "attach",
        "attached": attached,
        "expected": expected,
        "hooks": hooks,
    })
    .to_string()
}

/// One human-report trailer line for the enrichment verdict
/// (T07-R2-09: shared by `watch` and `report --system` human —
/// the ledger's available/unavailable verdict is user-visible;
/// profiles that never snapshot say so, never stay silent).
#[must_use]
pub fn render_enrichment_line(enrichment: &Option<EnrichmentStatus>) -> String {
    match enrichment {
        Some(EnrichmentStatus::Available { entries, truncated }) => {
            format!("enrichment: available (entries={entries}, truncated={truncated})\n")
        }
        Some(EnrichmentStatus::Unavailable { reason }) => {
            format!("enrichment: unavailable (reason: {reason})\n")
        }
        None => "enrichment: not attempted (profile snapshots no registry)\n".to_owned(),
    }
}
