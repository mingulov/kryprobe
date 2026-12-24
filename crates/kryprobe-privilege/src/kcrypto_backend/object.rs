// SPDX-License-Identifier: GPL-3.0-or-later
//! BPF object discovery (1A-M10): pin-checked locator tiers.

use kryprobe_core::error::{BackendError, UnsupportedReason};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
// Baked by build.rs from KRYPROBE_PIN_OBJECTS (release) or the legacy
// flat KRYPROBE_PIN_DIGESTS. Both empty in dev builds.
include!(concat!(env!("OUT_DIR"), "/pinned_digests.rs"));

/// kcrypto object file name (tier-1 dir join + tier-2 bundled path).
pub(crate) const OBJECT_FILE_NAME: &str = "kcrypto.bpf.o";
/// Lifecycle sensor object file name (T06 twin).
pub(crate) const LIFECYCLE_OBJECT_FILE_NAME: &str = "kcrypto-lifecycle.bpf.o";

/// Dev-object fallback, CWD-relative (tier 3; the K2 doctor spelling, kept
/// verbatim so dev runs from the workspace root keep working).
/// (Tier-3 paths are built by joining, not from a second const.)
///
/// One tried candidate plus its exact fs error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocateMiss {
    /// Candidate path tried.
    pub candidate: PathBuf,
    /// Exact `fs::read` error text for this candidate.
    pub error: String,
}

/// Total locator miss: every candidate tried in order with exact fs errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectLocateError {
    /// Probed `KRYPROBE_BPF_DIR` value (`None` when unset).
    pub env_dir: Option<String>,
    /// Tried candidates in try order, each with its exact fs error.
    pub misses: Vec<LocateMiss>,
}

impl std::fmt::Display for ObjectLocateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let misses = self
            .misses
            .iter()
            .map(|miss| format!("{}: {}", miss.candidate.display(), miss.error))
            .collect::<Vec<_>>()
            .join("; ");
        write!(
            f,
            "object missing (tried KRYPROBE_BPF_DIR={}, {})",
            self.env_dir.as_deref().unwrap_or("(unset)"),
            misses
        )
    }
}

impl std::error::Error for ObjectLocateError {}

/// Object candidates in D2 try order, pure over the inputs (unit-testable
/// without env mutation): `KRYPROBE_BPF_DIR` (a file tried as-is, else a
/// dir joined with the object file name) → executable-dir
/// `kryprobe-bpf/<object>` (bundled; skipped when the exe dir is
/// unknown, never fabricated) → the CWD-relative dev object.
///
/// When `elevated`, env and CWD tiers are refused (H-SEC-01): only the
/// exe-bundled tier is returned, possibly nothing.
///
/// Generalized over the object file name (T06): the kcrypto and
/// lifecycle locators share this try order and differ only in which
/// object they name.
#[must_use]
pub(crate) fn object_candidates_for(
    env: Option<&str>,
    exe_dir: Option<&Path>,
    elevated: bool,
    file_name: &str,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !elevated && let Some(value) = env {
        let candidate = PathBuf::from(value);
        if candidate.is_file() {
            out.push(candidate);
        } else {
            out.push(candidate.join(file_name));
        }
    }
    if let Some(dir) = exe_dir {
        out.push(dir.join("kryprobe-bpf").join(file_name));
    }
    if !elevated {
        out.push(PathBuf::from("target/kryprobe-bpf").join(file_name));
    }
    out
}

/// Aggregate-sensor candidates (thin wrapper: same tiers, `kcrypto.bpf.o`).
/// Tier-shape seam, same held gate as [`lifecycle_object_candidates`]:
/// unit tests pin the candidate order through this; production walks
/// the same tiers through `locate_object_bytes_for`.
#[must_use]
pub fn kcrypto_object_candidates(
    env: Option<&str>,
    exe_dir: Option<&Path>,
    elevated: bool,
) -> Vec<PathBuf> {
    object_candidates_for(env, exe_dir, elevated, OBJECT_FILE_NAME)
}

/// Lifecycle-sensor candidates (T06 twin: same tiers,
/// `kcrypto-lifecycle.bpf.o`). Tier-shape seam: pins the per-object
/// candidate ORDER for unit tests without filesystem reads or the pin
/// check; production walks these same tiers through
/// `locate_object_bytes_for` (single-read + pin verification).
/// Held gate: no production caller by design.
#[must_use]
pub fn lifecycle_object_candidates(
    env: Option<&str>,
    exe_dir: Option<&Path>,
    elevated: bool,
) -> Vec<PathBuf> {
    object_candidates_for(env, exe_dir, elevated, LIFECYCLE_OBJECT_FILE_NAME)
}

/// Lowercase hex sha256 of bytes (H-SEC-01 pin check; G6 M1
/// versions also hash the spine object through it).
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0xf) as usize] as char);
    }
    hex
}

/// Whether the baked pin set is non-empty, i.e. the object pin
/// check actually enforces (G6 fail-open observability; surfaced by
/// `doctor --versions`).
#[must_use]
pub fn pins_enforced() -> bool {
    !PINNED_DIGESTS.is_empty() || !PINNED_OBJECTS.is_empty()
}

/// Both shipped profiles have a name-bound digest. A legacy flat
/// allowlist does not protect against swapping two trusted profiles.
#[must_use]
pub fn profile_pins_enforced() -> bool {
    [OBJECT_FILE_NAME, LIFECYCLE_OBJECT_FILE_NAME]
        .iter()
        .all(|name| PINNED_OBJECTS.iter().any(|(pinned, _)| pinned == name))
}

/// Warning text for the empty-pin skip (G6): the fail-open state is
/// named at runtime instead of silent. Pure over the flag for tests.
pub(crate) fn pin_skip_warning(pins_empty: bool) -> Option<&'static str> {
    pins_empty.then_some(
        "kryprobe: BPF object pin check SKIPPED (empty pins in dev build); \
         set KRYPROBE_PIN_OBJECTS at compile time or KRYPROBE_REQUIRE_PINS=1 to fail closed",
    )
}

/// Once-per-process guard for the pin-skip warning.
static PIN_SKIP_WARNED: AtomicBool = AtomicBool::new(false);

fn dev_unpinned_opt_in(debug_build: bool, value: Option<&str>) -> bool {
    debug_build && value == Some("1")
}

/// Pin check (H-SEC-01): empty pins (dev build) skip verification;
/// otherwise the object sha256 must be pinned. Pure over inputs for
/// unit tests; production passes [`PINNED_DIGESTS`].
pub(crate) fn verify_object_pinned(bytes: &[u8], pins: &[&str]) -> Result<(), String> {
    if pins.is_empty() {
        return Ok(());
    }
    let digest = sha256_hex(bytes);
    if pins.iter().any(|pin| *pin == digest) {
        Ok(())
    } else {
        Err(format!(
            "untrusted object (sha256 {digest} not in pinned release digests)"
        ))
    }
}

/// When named pins exist, a trusted digest is valid only for its
/// declared object. Never fall back to the legacy allowlist on a
/// missing name or mismatched digest.
fn verify_object_for_profile(
    name: &str,
    bytes: &[u8],
    objects: &[(&str, &str)],
    legacy: &[&str],
) -> Result<(), String> {
    if objects.is_empty() {
        return verify_object_pinned(bytes, legacy);
    }
    let Some((_, expected)) = objects.iter().find(|(pinned, _)| *pinned == name) else {
        return Err(format!("untrusted object (no release pin for {name})"));
    };
    let digest = sha256_hex(bytes);
    if digest == *expected {
        Ok(())
    } else {
        Err(format!(
            "untrusted object (sha256 {digest} does not match release pin for {name})"
        ))
    }
}

fn verify_object_with_policy(
    name: &str,
    bytes: &[u8],
    objects: &[(&str, &str)],
    legacy: &[&str],
    elevated: bool,
    allow_unpinned: bool,
) -> Result<(), String> {
    if elevated && objects.is_empty() && legacy.is_empty() && !allow_unpinned {
        return Err(String::from(
            "unpinned BPF object refused while elevated or delegated; debug builds may opt in with KRYPROBE_ALLOW_UNPINNED=1",
        ));
    }
    verify_object_for_profile(name, bytes, objects, legacy)
}

/// Check the same profile policy at the loader boundary, including
/// delegated loads whose process has no effective BPF capabilities.
pub(crate) fn verify_runtime_object(
    name: &str,
    bytes: &[u8],
    delegated: bool,
) -> Result<(), String> {
    verify_object_with_policy(
        name,
        bytes,
        PINNED_OBJECTS,
        PINNED_DIGESTS,
        delegated || crate::elevate::process_is_elevated(),
        dev_unpinned_opt_in(
            cfg!(debug_assertions),
            std::env::var("KRYPROBE_ALLOW_UNPINNED").ok().as_deref(),
        ),
    )
}

/// D2 consolidated locator, single-read form (replaces the probe/use
/// double-read, L-SEC-06): first readable AND pin-trusted candidate
/// wins; bytes return with the path so callers never re-open.
/// Untrusted (pin mismatch) candidates are misses, not errors.
///
/// Generalized over the object file name (T06): both sensors share
/// this walk and differ only in which object they name.
pub(crate) fn locate_object_bytes_for(
    file_name: &str,
) -> Result<(PathBuf, Vec<u8>), ObjectLocateError> {
    let elevated = crate::elevate::process_is_elevated();
    let env = std::env::var("KRYPROBE_BPF_DIR").ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let env_tier = if elevated { None } else { env.as_deref() };
    let allow_unpinned = dev_unpinned_opt_in(
        cfg!(debug_assertions),
        std::env::var("KRYPROBE_ALLOW_UNPINNED").ok().as_deref(),
    );
    // Warn only when an unpinned dev object is permitted. Elevated
    // callers without the explicit opt-in refuse instead of skipping.
    if let Some(warning) = pin_skip_warning(!pins_enforced() && (!elevated || allow_unpinned))
        && !PIN_SKIP_WARNED.swap(true, Ordering::Relaxed)
    {
        crate::note!("{warning}");
    }
    let mut misses = Vec::new();
    for candidate in object_candidates_for(env_tier, exe_dir.as_deref(), elevated, file_name) {
        let bytes = match std::fs::read(&candidate) {
            Ok(bytes) => bytes,
            Err(err) => {
                misses.push(LocateMiss {
                    candidate,
                    error: err.to_string(),
                });
                continue;
            }
        };
        if let Err(detail) = verify_object_with_policy(
            file_name,
            &bytes,
            PINNED_OBJECTS,
            PINNED_DIGESTS,
            elevated,
            allow_unpinned,
        ) {
            misses.push(LocateMiss {
                candidate,
                error: detail,
            });
            continue;
        }
        return Ok((candidate, bytes));
    }
    if elevated {
        misses.push(LocateMiss {
            candidate: PathBuf::from("(refused: env/CWD tiers disabled when elevated)"),
            error: "refused".to_owned(),
        });
    }
    Err(ObjectLocateError {
        env_dir: env,
        misses,
    })
}

/// Aggregate-sensor locator (thin wrapper: same walk, `kcrypto.bpf.o`).
pub fn locate_kcrypto_object_bytes() -> Result<(PathBuf, Vec<u8>), ObjectLocateError> {
    locate_object_bytes_for(OBJECT_FILE_NAME)
}

/// Lifecycle-sensor locator (T06 twin: same walk,
/// `kcrypto-lifecycle.bpf.o`).
pub fn locate_lifecycle_object_bytes() -> Result<(PathBuf, Vec<u8>), ObjectLocateError> {
    locate_object_bytes_for(LIFECYCLE_OBJECT_FILE_NAME)
}

/// Pin-trusted kcrypto object identity for `doctor --versions`
/// (G6 M1): path plus sha256 of the winning locator candidate.
/// `None` when no trusted object is present (environmental —
/// unprivileged shells without a dev object, or a pinned release
/// refusing every candidate).
#[must_use]
pub fn locate_kcrypto_object_identity() -> Option<(PathBuf, String)> {
    let (path, bytes) = locate_kcrypto_object_bytes().ok()?;
    Some((path, sha256_hex(&bytes)))
}

/// Pin-trusted lifecycle identity, using the same single-read locator
/// as the lifecycle loader. No BPF load or privilege is needed.
#[must_use]
pub fn locate_lifecycle_object_identity() -> Option<(PathBuf, String)> {
    let (path, bytes) = locate_lifecycle_object_bytes().ok()?;
    Some((path, sha256_hex(&bytes)))
}

/// Origin of the exact bytes returned by the runtime resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectOrigin {
    /// Existing installation or development object.
    File(PathBuf),
    /// Sensor object compiled into a portable binary, not a filesystem path.
    Embedded(&'static str),
}

impl std::fmt::Display for ObjectOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => path.display().fmt(f),
            Self::Embedded(name) => write!(f, "embedded:{name}"),
        }
    }
}

/// A standalone portable binary has neither an explicit unprivileged override
/// nor an adjacent installation directory. Errors (including permission denied)
/// and dangling installation symlinks are not evidence of an absent layout.
fn bare_layout(env_is_effective: bool, exe: Option<&Path>) -> bool {
    !env_is_effective
        && exe.is_some_and(|dir| {
            std::fs::symlink_metadata(dir.join("kryprobe-bpf"))
                .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
        })
}

fn resolve_object(file_name: &'static str) -> Result<(ObjectOrigin, Vec<u8>), ObjectLocateError> {
    if let Some((_, bytes)) = EMBEDDED_OBJECTS.iter().find(|(name, _)| *name == file_name) {
        let elevated = crate::elevate::process_is_elevated();
        let exe = std::env::current_exe().ok();
        if bare_layout(
            !elevated && std::env::var_os("KRYPROBE_BPF_DIR").is_some(),
            exe.as_deref().and_then(Path::parent),
        ) {
            // Same name-bound runtime check used by the file-backed loader.
            // Embedding in an unpinned or legacy flat-pin binary is forbidden at build time.
            verify_runtime_object(file_name, bytes, false).map_err(|detail| ObjectLocateError {
                env_dir: None,
                misses: vec![LocateMiss {
                    candidate: PathBuf::from(format!("embedded:{file_name}")),
                    error: detail,
                }],
            })?;
            return Ok((ObjectOrigin::Embedded(file_name), bytes.to_vec()));
        }
    }
    locate_object_bytes_for(file_name).map(|(path, bytes)| (ObjectOrigin::File(path), bytes))
}

/// Resolve and verify the runtime aggregate sensor without attaching it.
pub fn resolve_kcrypto_object() -> Result<(ObjectOrigin, Vec<u8>), ObjectLocateError> {
    resolve_object(OBJECT_FILE_NAME)
}

/// Resolve and verify the runtime lifecycle sensor without attaching it.
pub fn resolve_lifecycle_object() -> Result<(ObjectOrigin, Vec<u8>), ObjectLocateError> {
    resolve_object(LIFECYCLE_OBJECT_FILE_NAME)
}

/// Read the kcrypto BPF object via the consolidated locator.
/// Missing/unreadable is `Unsupported` (environmental — the backend cannot
/// attach, honestly reported, never a defect). The reason name is the K2
/// spelling (stable surface).
pub(crate) fn kcrypto_object_bytes() -> Result<Vec<u8>, BackendError> {
    let (_origin, bytes) = resolve_kcrypto_object().map_err(|err| {
        BackendError::Unsupported(UnsupportedReason::with_detail(
            "kcrypto_object_unreadable",
            &err.to_string(),
        ))
    })?;
    Ok(bytes)
}

/// Read the lifecycle BPF object via the consolidated locator (T06
/// F8c: the backend's first user — same walk, lifecycle filename,
/// same `Unsupported` surface as the aggregate twin).
pub(crate) fn lifecycle_object_bytes() -> Result<Vec<u8>, BackendError> {
    let (_origin, bytes) = resolve_lifecycle_object().map_err(|err| {
        BackendError::Unsupported(UnsupportedReason::with_detail(
            "lifecycle_object_unreadable",
            &err.to_string(),
        ))
    })?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_unpinned_objects_require_explicit_dev_opt_out() {
        let name = OBJECT_FILE_NAME;
        let bytes = b"object";
        assert!(verify_object_with_policy(name, bytes, &[], &[], true, false).is_err());
        assert!(verify_object_with_policy(name, bytes, &[], &[], true, true).is_ok());
        assert!(verify_object_with_policy(name, bytes, &[], &[], false, false).is_ok());
        let digest = sha256_hex(bytes);
        let pinned = [(name, digest.as_str())];
        assert!(verify_object_with_policy(name, bytes, &pinned, &[], true, false).is_ok());
        assert!(verify_object_with_policy(name, b"changed", &pinned, &[], true, true).is_err());
    }

    #[test]
    fn unpinned_override_is_limited_to_explicit_debug_builds() {
        assert!(!dev_unpinned_opt_in(false, Some("1")));
        assert!(!dev_unpinned_opt_in(true, None));
        assert!(!dev_unpinned_opt_in(true, Some("true")));
        assert!(dev_unpinned_opt_in(true, Some("1")));
    }

    #[test]
    fn lifecycle_candidates_carry_lifecycle_filename_in_tier_order() {
        // T06 twin: env tier → exe-bundled tier → CWD dev tier, all
        // naming kcrypto-lifecycle.bpf.o (never the aggregate object).
        let exe = PathBuf::from("/opt/kryprobe/bin");
        let out = lifecycle_object_candidates(Some("/env/dir"), Some(&exe), false);
        assert_eq!(
            out,
            [
                PathBuf::from("/env/dir/kcrypto-lifecycle.bpf.o"),
                PathBuf::from("/opt/kryprobe/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"),
                PathBuf::from("target/kryprobe-bpf/kcrypto-lifecycle.bpf.o"),
            ]
        );
        for candidate in &out {
            assert_eq!(
                candidate.file_name().unwrap().to_str().unwrap(),
                "kcrypto-lifecycle.bpf.o"
            );
        }
    }

    #[test]
    fn lifecycle_candidates_refuse_env_and_cwd_when_elevated() {
        // H-SEC-01 parity: elevated callers get the exe-bundled tier
        // only (possibly nothing).
        let exe = PathBuf::from("/opt/kryprobe/bin");
        let out = lifecycle_object_candidates(Some("/env/dir"), Some(&exe), true);
        assert_eq!(
            out,
            [PathBuf::from(
                "/opt/kryprobe/bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"
            )]
        );
        assert!(lifecycle_object_candidates(Some("/env/dir"), None, true).is_empty());
    }

    #[test]
    fn kcrypto_candidates_keep_aggregate_filename() {
        // Refactor pin: generalizing the locator must not rename the
        // aggregate object's tiers.
        let exe = PathBuf::from("/opt/kryprobe/bin");
        let out = kcrypto_object_candidates(Some("/env/dir"), Some(&exe), false);
        assert_eq!(
            out,
            [
                PathBuf::from("/env/dir/kcrypto.bpf.o"),
                PathBuf::from("/opt/kryprobe/bin/kryprobe-bpf/kcrypto.bpf.o"),
                PathBuf::from("target/kryprobe-bpf/kcrypto.bpf.o"),
            ]
        );
    }
}
