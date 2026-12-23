// SPDX-License-Identifier: GPL-3.0-or-later
//! Token mechanism (1B-M8): discovery, pin probing, xattr codec, receipt.
//!
//! Shared by `live` + `doctor` + the `token` command: token discovery
//! ([`token_candidates`], [`usable_token`]), pin diagnostics
//! ([`probe_pin`]), the exit-4 reason ([`no_mechanism_reason`]), the
//! xattr codec ([`encode_capability_xattr`],
//! [`decode_capability_xattr`]), receipt assembly
//! ([`mint_receipt_json`]) and UTC rendering ([`format_unix_utc`],
//! [`utc_now_string`]). Capability predicates live in
//! [`crate::runtime_facts`]; the `mint`/`status` dispatch in
//! [`crate::cmd_token`].

use kryprobe_privilege::token::{TokenError, obj_get, read_token_axes};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// BPF token pin path consumed by default (last in the
/// `--token` > `KRYPROBE_TOKEN` > default discovery order).
pub const DEFAULT_TOKEN_PIN: &str = "/sys/fs/bpf/kryprobe/token";

/// Env var overriding the default token pin (below explicit `--token`).
pub const TOKEN_ENV_VAR: &str = "KRYPROBE_TOKEN";

/// Capability numbers granted by `token mint` (linux/capability.h).
pub const CAP_PERFMON: u32 = 38;
/// Capability numbers granted by `token mint` (linux/capability.h).
pub const CAP_BPF: u32 = 39;

/// `security.capability` magic for the minted value: revision byte
/// `0x02` with the EFFECTIVE flag (bit 0) set.
///
/// VERIFIED empirically on this host (setcap/getcap roundtrip on
/// scratch copies in /tmp; see the Task 5 report): `setcap
/// cap_bpf,cap_perfmon+ep` yields magic bytes `01 00 00 02`, and
/// writing these exact 20 bytes via `setxattr` reads back as
/// `cap_perfmon,cap_bpf=ep` under `getcap`. The header's
/// `VFS_CAP_REVISION_3` (`0x03`) is NOT what the running
/// kernel/libcap pair emits — nothing on this host does — so the
/// encoder emits the proven form, never the remembered constant.
const XATTR_MAGIC_ETC: u32 = 0x0200_0001;

/// Pure `security.capability` encoder: 20-byte two-pair layout
/// (`magic_etc` LE + 2×{permitted LE, inheritable LE}; caps > 31
/// land in `data[1]`). Inheritable is always zero (the grant is
/// `+ep`, never `+i`); capability numbers ≥ 64 are unrepresentable
/// and ignored (no such Linux capability exists today).
#[must_use]
pub fn encode_capability_xattr(caps: &[u32]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[..4].copy_from_slice(&XATTR_MAGIC_ETC.to_le_bytes());
    let mut permitted = [0u32; 2];
    for cap in caps {
        if *cap < 64 {
            permitted[(*cap / 32) as usize] |= 1 << (*cap % 32);
        }
    }
    out[4..8].copy_from_slice(&permitted[0].to_le_bytes());
    // out[8..12] stays zero (data[0].inheritable).
    out[12..16].copy_from_slice(&permitted[1].to_le_bytes());
    // out[16..20] stays zero (data[1].inheritable).
    out
}

/// Decodes a `security.capability` value into its permitted capability
/// numbers (ascending) plus the EFFECTIVE flag. Accepts the 12-byte
/// one-pair and 20-byte two-pair shapes with a `0x01`–`0x03` revision
/// byte; anything else is `None` (callers report, never crash).
#[must_use]
pub fn decode_capability_xattr(bytes: &[u8]) -> Option<(Vec<u32>, bool)> {
    let words: Vec<u32> = match bytes.len() {
        12 => vec![u32::from_le_bytes(bytes[4..8].try_into().ok()?)],
        20 => vec![
            u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            u32::from_le_bytes(bytes[12..16].try_into().ok()?),
        ],
        _ => return None,
    };
    Some((permitted_list(&words), effective_flag(bytes)?))
}

/// EFFECTIVE flag (bit 0 of `magic_etc`); `None` unless the revision
/// byte is a known `0x01`–`0x03`.
fn effective_flag(bytes: &[u8]) -> Option<bool> {
    let magic = u32::from_le_bytes(bytes[..4].try_into().ok()?);
    if !matches!(magic >> 24, 0x01..=0x03) {
        return None;
    }
    Some(magic & 1 == 1)
}

/// Permitted numbers for one/two LE words, ascending.
fn permitted_list(words: &[u32]) -> Vec<u32> {
    let mut out = Vec::new();
    for (half, word) in words.iter().enumerate() {
        for bit in 0..32 {
            if word & (1 << bit) != 0 {
                out.push(half as u32 * 32 + bit);
            }
        }
    }
    out
}

/// Days since 1970-01-01 → civil (year, month, day): Howard Hinnant's
/// `civil_from_days` (public-domain algorithm, reimplemented against
/// the documented ranges, pinned by the epoch tests).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Unix seconds → `YYYY-MM-DDTHH:MM:SSZ` (UTC, std-only — no time dep).
#[must_use]
pub fn format_unix_utc(secs: u64) -> String {
    let (year, month, day) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Current wall time as RFC3339 UTC (`[…]Z`; a clock before the epoch
/// — unreachable live — renders the epoch, never panics).
#[must_use]
pub fn utc_now_string() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|span| span.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

/// Mint receipt JSON (the exact stdout object, also written to
/// `--receipt` when given).
#[must_use]
pub fn mint_receipt_json(binary: &str, kernel: &str, time: &str) -> String {
    mint_receipt_value(binary, kernel, time).to_string()
}

fn mint_receipt_value(binary: &str, kernel: &str, time: &str) -> serde_json::Value {
    serde_json::json!({
        "mechanism": "setcap",
        "binary": binary,
        "caps": ["cap_bpf", "cap_perfmon"],
        "effective": true,
        "kernel": kernel,
        "time": time,
    })
}

/// In-progress receipt: the grant's final state is not yet known.
pub(crate) fn mint_pending_json(binary: &str, kernel: &str, time: &str) -> String {
    let mut value = mint_receipt_value(binary, kernel, time);
    value["effective"] = serde_json::Value::Null;
    value["status"] = serde_json::Value::String("pending".to_owned());
    value.to_string()
}

/// Token discovery order, pure over its inputs. An explicit `--token`
/// is authoritative. Otherwise try `KRYPROBE_TOKEN` (when nonempty),
/// then the default pin.
#[must_use]
pub fn token_candidates(explicit: Option<&Path>, env: Option<&str>) -> Vec<PathBuf> {
    if let Some(path) = explicit {
        return vec![path.to_owned()];
    }
    let mut out = Vec::with_capacity(2);
    if let Some(value) = env.filter(|value| !value.is_empty()) {
        out.push(PathBuf::from(value));
    }
    out.push(PathBuf::from(DEFAULT_TOKEN_PIN));
    out
}

/// Discovery with the live env value (`KRYPROBE_TOKEN` read here;
/// non-UTF8 reads as unset — never a crash, never a misroute).
#[must_use]
pub fn resolve_token_candidates(explicit: Option<&Path>) -> Vec<PathBuf> {
    let env = std::env::var(TOKEN_ENV_VAR).ok();
    token_candidates(explicit, env.as_deref())
}

/// Pin diagnostics: distinguish missing paths, real kernel refusals,
/// unverified objects and paths whose existence cannot be established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinState {
    /// A qualified token pin; the current path never produces this
    /// state because its transport/profile has not been qualified.
    Usable,
    /// The path exists but retrieval fails (1B-M7: the real errno).
    PresentUnusable {
        /// Kernel refusal reason.
        reason: String,
        /// Real kernel errno (never fabricated).
        errno: i32,
    },
    /// The object was retrieved but its token identity or transport is
    /// not qualified. This is not a fabricated kernel errno.
    PresentUnverified {
        /// Why the retrieved object cannot be used as a token.
        reason: String,
    },
    /// Path existence could not be determined.
    Unknown {
        /// Stat failure detail, without a fabricated kernel errno.
        reason: String,
    },
    /// The path is absent.
    Absent,
}

/// Probes one pin path (retrieval first, existence second).
/// Retrieval runs behind the privilege boundary
/// ([`kryprobe_privilege::token::obj_get`]).
#[must_use]
pub fn probe_pin(path: &Path) -> PinState {
    pin_state_from_get(path, obj_get(path))
}

fn pin_state_from_get(path: &Path, result: Result<std::fs::File, i32>) -> PinState {
    match result {
        Ok(file) => match token_pin_failure(&file) {
            PinFailure::Kernel { stage, errno } => PinState::PresentUnusable {
                reason: format!("{stage}: {}", os_error_text(errno)),
                errno,
            },
            PinFailure::Unverified(reason) => PinState::PresentUnverified { reason },
        },
        Err(errno) => match std::fs::symlink_metadata(path) {
            Ok(_) => PinState::PresentUnusable {
                reason: os_error_text(errno),
                errno,
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => PinState::Absent,
            Err(err) => PinState::Unknown {
                reason: format!("cannot inspect path: {err}"),
            },
        },
    }
}

fn select_pin_with(
    env: Option<&str>,
    mut probe: impl FnMut(&Path) -> PinState,
) -> (PathBuf, PinState) {
    let mut first = None;
    for path in token_candidates(None, env) {
        let state = probe(&path);
        if matches!(state, PinState::Usable) {
            return (path, state);
        }
        if first.is_none() {
            first = Some((path, state));
        }
    }
    first.expect("the default pin is always a candidate")
}

pub(crate) fn probe_selected_pin() -> (PathBuf, PinState) {
    let env = std::env::var(TOKEN_ENV_VAR).ok();
    select_pin_with(env.as_deref(), probe_pin)
}

enum PinFailure {
    Kernel { stage: &'static str, errno: i32 },
    Unverified(String),
}

impl std::fmt::Display for PinFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kernel { stage, errno } => write!(f, "{stage}: {}", os_error_text(*errno)),
            Self::Unverified(reason) => f.write_str(reason),
        }
    }
}

fn token_authority_with(
    explicit: Option<&Path>,
    env: Option<&str>,
    has_caps: bool,
    mut open: impl FnMut(&Path) -> Result<std::fs::File, PinFailure>,
) -> Result<Option<std::fs::File>, String> {
    let mut first_failure = None;
    for path in token_candidates(explicit, env) {
        match open(&path) {
            Ok(file) => return Ok(Some(file)),
            Err(err) if explicit.is_some() => {
                return Err(format!("--token {} unusable ({err})", path.display()));
            }
            Err(err) if first_failure.is_none() => {
                let name = if env
                    .filter(|value| !value.is_empty())
                    .is_some_and(|value| path == Path::new(value))
                {
                    format!("KRYPROBE_TOKEN={}", path.display())
                } else {
                    format!("default pin {}", path.display())
                };
                first_failure = Some(format!("{name}: {err}"));
            }
            Err(_) => {}
        }
    }
    if has_caps {
        return Ok(None);
    }
    Err(format!(
        "no BPF capability: run 'kryprobe token mint' once as root, \
         or run this command as root (no usable token either: {})",
        first_failure.unwrap_or_else(|| "no token candidate".to_owned())
    ))
}

/// Token identity is checked on the retrieved fd itself. Upstream
/// supported kernels do not provide token pins, and no kcrypto token
/// pin/profile combination has been qualified, so even a future
/// identity-valid result is refused rather than claimed usable.
fn token_pin_failure(file: &std::fs::File) -> PinFailure {
    match read_token_axes(file.as_raw_fd()) {
        Ok(_) => PinFailure::Unverified(
            "token identity verified, but pin transport and kcrypto profile are unqualified"
                .to_owned(),
        ),
        Err(TokenError::Denied { stage, errno }) => PinFailure::Kernel { stage, errno },
        Err(err) => {
            PinFailure::Unverified(format!("retrieved object is not a verified token: {err}"))
        }
    }
}

fn open_qualified_pin(path: &Path) -> Result<std::fs::File, PinFailure> {
    let file = obj_get(path).map_err(|errno| PinFailure::Kernel {
        stage: "BPF_OBJ_GET",
        errno,
    })?;
    Err(token_pin_failure(&file))
}

/// First qualified token in discovery order. An explicit selection
/// that fails returns `None` and must not be replaced by other authority.
#[must_use]
pub fn usable_token(explicit: Option<&Path>) -> Option<std::fs::File> {
    resolve_token_authority(explicit, true).ok().flatten()
}

/// Resolves capture authority once, preserving explicit-selection errors.
pub(crate) fn resolve_token_authority(
    explicit: Option<&Path>,
    has_caps: bool,
) -> Result<Option<std::fs::File>, String> {
    let env = std::env::var(TOKEN_ENV_VAR).ok();
    token_authority_with(explicit, env.as_deref(), has_caps, open_qualified_pin)
}

/// Render for a raw errno (`No such file or directory (os error 2)` —
/// the repo's exact-ENOENT idiom).
pub(crate) fn os_error_text(errno: i32) -> String {
    std::io::Error::from_raw_os_error(errno).to_string()
}

/// The honest exit-4 reason: the ruling sentence plus what was tried.
/// Names the highest-priority failed candidate (explicit `--token` /
/// `KRYPROBE_TOKEN` / default-pin state — all failed here, and the
/// user looks at the first one first).
#[must_use]
pub fn no_mechanism_reason(explicit: Option<&Path>) -> String {
    resolve_token_authority(explicit, false)
        .err()
        .unwrap_or_else(|| "token became available; retry".to_owned())
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    #[test]
    fn a_retrieved_non_token_fd_is_never_reported_usable() {
        let file = std::fs::File::open("/dev/null").unwrap();
        let state = pin_state_from_get(Path::new("/dev/null"), Ok(file));
        assert!(
            matches!(state, PinState::PresentUnverified { .. }),
            "{state:?}"
        );
    }

    #[test]
    fn explicit_failure_never_tries_environment_or_capabilities() {
        let mut tried = Vec::new();
        let result = token_authority_with(
            Some(Path::new("explicit")),
            Some("env-token"),
            true,
            |path| {
                tried.push(path.to_owned());
                if path == Path::new("env-token") {
                    Ok(std::fs::File::open("/dev/null").unwrap())
                } else {
                    Err(PinFailure::Unverified("unusable".to_owned()))
                }
            },
        );
        let reason = result.expect_err("explicit failure must not use another mechanism");
        assert!(reason.contains("explicit"), "{reason}");
        assert_eq!(tried, vec![PathBuf::from("explicit")]);
    }

    #[test]
    fn unspecified_token_tries_env_then_default_and_preserves_first_error() {
        let mut tried = Vec::new();
        let result = token_authority_with(None, Some("env-token"), false, |path| {
            tried.push(path.to_owned());
            Err(PinFailure::Kernel {
                stage: "BPF_OBJ_GET",
                errno: 13,
            })
        });
        let reason = result.expect_err("both candidates fail");
        assert!(
            reason.contains("env-token") && reason.contains("os error 13"),
            "{reason}"
        );
        assert_eq!(
            tried,
            vec![PathBuf::from("env-token"), PathBuf::from(DEFAULT_TOKEN_PIN)]
        );

        let mut tried = Vec::new();
        let result = token_authority_with(None, Some("env-token"), true, |path| {
            tried.push(path.to_owned());
            if path == Path::new(DEFAULT_TOKEN_PIN) {
                Ok(std::fs::File::open("/dev/null").unwrap())
            } else {
                Err(PinFailure::Unverified("not qualified".to_owned()))
            }
        });
        assert!(result.unwrap().is_some());
        assert_eq!(
            tried,
            vec![PathBuf::from("env-token"), PathBuf::from(DEFAULT_TOKEN_PIN)]
        );
    }

    #[test]
    fn selected_pin_reports_env_failure_or_qualified_fallback() {
        let (path, state) = select_pin_with(Some("env-token"), |_| PinState::Absent);
        assert_eq!(path, PathBuf::from("env-token"));
        assert_eq!(state, PinState::Absent);
        let (path, state) = select_pin_with(Some("env-token"), |path| {
            if path == Path::new(DEFAULT_TOKEN_PIN) {
                PinState::Usable
            } else {
                PinState::Absent
            }
        });
        assert_eq!(path, PathBuf::from(DEFAULT_TOKEN_PIN));
        assert_eq!(state, PinState::Usable);
    }

    #[test]
    fn an_uninspectable_pin_is_unknown_not_absent() {
        let path = Path::new("bad\0path");
        let state = pin_state_from_get(path, Err(22));
        assert!(matches!(state, PinState::Unknown { .. }), "{state:?}");
    }
}
