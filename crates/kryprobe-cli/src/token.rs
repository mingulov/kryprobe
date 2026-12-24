// SPDX-License-Identifier: GPL-3.0-or-later
//! The capabilities of the program file, for `caps grant` and `token status`:
//! their bytes in the file, the receipt, and the time in it.

/// Capability numbers granted by `caps grant` (linux/capability.h).
pub const CAP_PERFMON: u32 = 38;
/// Capability numbers granted by `caps grant` (linux/capability.h).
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

/// Render for a raw errno (`No such file or directory (os error 2)` —
/// the repo's exact-ENOENT idiom).
pub(crate) fn os_error_text(errno: i32) -> String {
    std::io::Error::from_raw_os_error(errno).to_string()
}
