// SPDX-License-Identifier: GPL-3.0-or-later
//! `token mint|status`: the K5 mint-once delegation surface (dispatch).
//!
//! Branch ruling (Task 1 proved init-ns token mint/consume is
//! kernel-refused): `token mint` implements the spec §3.3 `setcap`
//! fallback — a root one-shot writes a `security.capability` xattr
//! granting `cap_bpf,cap_perfmon+ep` on the kryprobe binary, and later
//! `watch`/`report`/`check` run unprivileged against the file
//! capabilities (the kernel's designed path for exactly this goal).
//! Token-pin diagnostics remain available, but this transport is not
//! qualified for live kcrypto capture. The smoke test's token FD is a
//! separate user-namespace experiment.
//!
//! Thin dispatch (1B-M8): the mechanism lives in [`crate::token`],
//! runtime facts in [`crate::runtime_facts`].

use crate::token::{
    CAP_BPF, CAP_PERFMON, PinState, decode_capability_xattr, encode_capability_xattr,
    mint_pending_json, mint_receipt_json, os_error_text, probe_selected_pin, utc_now_string,
};
use kryprobe_privilege::host as priv_host;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Linux capability number for the legacy BPF authority.
const CAP_SYS_ADMIN: u32 = 21;

/// Mint target: `--bin` or the current exe (`/proc/self/exe` via
/// [`std::env::current_exe`]), always canonicalized (L-SEC-03):
/// symlinks resolve to the real binary (never the link), and
/// nonexistent paths are invalid input.
fn mint_target(bin: Option<&Path>) -> Result<PathBuf, String> {
    match bin {
        Some(path) => std::fs::canonicalize(path)
            .map_err(|err| format!("invalid --bin {}: {err}", path.display())),
        None => std::env::current_exe()
            .ok()
            .and_then(|exe| std::fs::canonicalize(exe).ok())
            .ok_or_else(|| "cannot resolve current exe".to_owned()),
    }
}

/// Mint identity gate (L-SEC-03): granting file caps to anything but
/// the running kryprobe binary needs explicit `--force`. Pure over
/// canonical paths for unit tests; unresolvable self fails closed.
fn check_mint_identity(target: &Path, current: Option<&Path>, force: bool) -> Result<(), String> {
    if force {
        return Ok(());
    }
    match current {
        Some(current) if current == target => Ok(()),
        _ => Err(format!(
            "refusing to grant caps to {} (not the running kryprobe binary; pass --force to override)",
            target.display()
        )),
    }
}

fn checked_receipt_path(
    path: &Path,
    target_identity: (u64, u64),
    lock_identity: (u64, u64),
    force: bool,
) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    let name = path
        .file_name()
        .ok_or_else(|| "receipt needs a file name".to_owned())?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = kryprobe_privilege::filecaps::checked_mint_directory(parent)
        .map_err(|err| format!("unsafe receipt directory {}: {err}", parent.display()))?;
    let resolved = parent.join(name);
    match std::fs::symlink_metadata(&resolved) {
        Ok(metadata) => {
            if (metadata.dev(), metadata.ino()) == target_identity {
                return Err("receipt must not alias the target binary".to_owned());
            }
            if (metadata.dev(), metadata.ino()) == lock_identity {
                return Err("receipt must not alias the mint lock".to_owned());
            }
            if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(format!(
                    "receipt {} must be a root-owned regular file that is not group- or world-writable",
                    resolved.display()
                ));
            }
            if !force {
                return Err(format!(
                    "receipt {} exists (pass --force to overwrite)",
                    resolved.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "cannot inspect receipt {}: {err}",
                resolved.display()
            ));
        }
    }
    Ok(resolved)
}

#[derive(Debug)]
enum MintTransactionError {
    ReceiptPrepare(String),
    Grant(i32),
    ReceiptCommit {
        detail: String,
        pending_restore: Result<(), String>,
        rollback: Result<(), i32>,
    },
}

fn mint_transaction_with(
    receipt: Option<&Path>,
    pending: &str,
    success: &str,
    mut write_receipt: impl FnMut(&Path, &str) -> Result<(), String>,
    grant: impl FnOnce() -> Result<(), i32>,
    rollback: impl FnOnce() -> Result<(), i32>,
) -> Result<(), MintTransactionError> {
    if let Some(path) = receipt {
        write_receipt(path, pending).map_err(MintTransactionError::ReceiptPrepare)?;
    }
    grant().map_err(MintTransactionError::Grant)?;
    if let Some(path) = receipt
        && let Err(detail) = write_receipt(path, success)
    {
        // The failed atomic write may already have renamed the success
        // receipt before a directory-fsync error. Restore a durable
        // pending state before rolling the grant back. Even if the
        // pending rewrite fails, attempt to undo the new grant; in
        // that case the visible receipt may need operator inspection.
        let pending_restore = write_receipt(path, pending);
        let rollback = rollback();
        return Err(MintTransactionError::ReceiptCommit {
            detail,
            pending_restore,
            rollback,
        });
    }
    Ok(())
}

/// Runs `token mint`: root one-shot file-cap grant + receipt.
/// Exit 0 prints the receipt JSON to stdout (one object, nothing
/// else); hints ride stderr. Refusals: exit 4 without root, exit 2 on
/// a bad `--bin` path, a foreign-binary target without `--force`, or
/// receipt-overwrite without `--force`.
pub fn run_mint(
    bin: Option<&Path>,
    receipt: Option<&Path>,
    force: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    // Root gate FIRST (baseline precedence): every unprivileged
    // invocation refuses exit 4 naming root, before any input
    // validation. The target resolves for the message only.
    let target = mint_target(bin);
    // Root gate via the privilege boundary (1B-M7: no `libc::` here).
    if !priv_host::euid_is_root() {
        let what = match &target {
            Ok(target) => target.display().to_string(),
            Err(_) => bin
                .map(|bin| bin.display().to_string())
                .unwrap_or_else(|| String::from("current exe")),
        };
        let _ = writeln!(
            stderr,
            "token mint: needs root (euid != 0); run once as root to grant \
             cap_bpf,cap_perfmon on {what}"
        );
        return 4;
    }
    if let Some(obstacle) = crate::obstacles::of_mint() {
        let _ = writeln!(stderr, "token mint: {obstacle}");
        return 4;
    }
    let target = match target {
        Ok(target) => target,
        Err(reason) => {
            let _ = writeln!(stderr, "token mint: {reason}");
            return 2;
        }
    };
    let current = std::env::current_exe()
        .ok()
        .and_then(|exe| std::fs::canonicalize(exe).ok());
    if let Err(reason) = check_mint_identity(&target, current.as_deref(), force) {
        let _ = writeln!(stderr, "token mint: {reason}");
        return 2;
    }
    let opened = match kryprobe_privilege::filecaps::open_mint_target(&target) {
        Ok(opened) => opened,
        Err(err) => {
            let code = match &err {
                kryprobe_privilege::filecaps::MintTargetError::Unsafe(_) => 2,
                kryprobe_privilege::filecaps::MintTargetError::Io(io) => match io.raw_os_error() {
                    Some(errno) if priv_host::errno_is_missing(errno) => 2,
                    Some(errno) if priv_host::errno_is_refused(errno) => 4,
                    _ => 1,
                },
            };
            let _ = writeln!(
                stderr,
                "token mint: cannot use target {}: {err}",
                target.display()
            );
            return code;
        }
    };
    if !force {
        use std::os::unix::fs::MetadataExt;
        let self_identity = std::fs::metadata("/proc/self/exe")
            .ok()
            .map(|metadata| (metadata.dev(), metadata.ino()));
        if self_identity != Some(opened.identity()) {
            let _ = writeln!(
                stderr,
                "token mint: target changed or is not the running binary; pass --force only for an intended target"
            );
            return 2;
        }
    }
    let _mint_lock = match kryprobe_privilege::filecaps::acquire_mint_lock() {
        Ok(lock) => lock,
        Err(err) => {
            if matches!(
                &err,
                kryprobe_privilege::filecaps::MintTargetError::Io(io)
                    if io.kind() == std::io::ErrorKind::WouldBlock
            ) {
                let _ = writeln!(
                    stderr,
                    "token mint: another mint is active; retry when it finishes"
                );
            } else {
                let _ = writeln!(
                    stderr,
                    "token mint: cannot acquire private mint lock: {err}"
                );
            }
            return 1;
        }
    };
    let receipt = match receipt {
        Some(path) => {
            use std::os::unix::fs::MetadataExt;
            let lock_identity = match _mint_lock.metadata() {
                Ok(metadata) => (metadata.dev(), metadata.ino()),
                Err(err) => {
                    let _ = writeln!(stderr, "token mint: cannot inspect mint lock: {err}");
                    return 1;
                }
            };
            match checked_receipt_path(path, opened.identity(), lock_identity, force) {
                Ok(path) => Some(path),
                Err(reason) => {
                    let _ = writeln!(stderr, "token mint: {reason}");
                    return 2;
                }
            }
        }
        None => None,
    };
    let previous = if receipt.is_some() {
        match opened.previous_caps() {
            Ok(previous) => previous,
            Err(errno) => {
                let _ = writeln!(
                    stderr,
                    "token mint: cannot read existing caps on {}: {}",
                    target.display(),
                    os_error_text(errno)
                );
                return if priv_host::errno_is_refused(errno) {
                    4
                } else {
                    1
                };
            }
        }
    } else {
        None
    };
    let granted = encode_capability_xattr(&[CAP_PERFMON, CAP_BPF]);
    let kernel = crate::runtime_facts::os_release();
    let time = utc_now_string();
    let binary = target.to_string_lossy();
    let text = format!("{}\n", mint_receipt_json(&binary, &kernel, &time));
    let pending = format!("{}\n", mint_pending_json(&binary, &kernel, &time));
    let transaction = mint_transaction_with(
        receipt.as_deref(),
        &pending,
        &text,
        |path, content| {
            kryprobe_report::write_str_atomic(path, content).map_err(|err| format!("{err:#}"))
        },
        || opened.set_caps(&granted),
        || opened.restore_caps(previous.as_deref()),
    );
    match transaction {
        Ok(()) => {}
        Err(MintTransactionError::ReceiptPrepare(detail)) => {
            let _ = writeln!(
                stderr,
                "token mint: cannot prepare receipt: {detail}; no grant attempted"
            );
            return 1;
        }
        Err(MintTransactionError::Grant(errno)) => {
            if receipt.is_some() {
                let _ = writeln!(
                    stderr,
                    "token mint: receipt remains pending; verify the target state"
                );
            }
            return write_caps_exit(&target, errno, stderr);
        }
        Err(MintTransactionError::ReceiptCommit {
            detail,
            pending_restore,
            rollback,
        }) => {
            match (pending_restore, rollback) {
                (Ok(()), Ok(())) => {
                    let _ = writeln!(
                        stderr,
                        "token mint: cannot commit receipt: {detail}; previous caps restored, receipt remains pending"
                    );
                }
                (Ok(()), Err(errno)) => {
                    let _ = writeln!(
                        stderr,
                        "token mint: cannot commit receipt: {detail}; capability rollback failed ({}); inspect target",
                        os_error_text(errno)
                    );
                }
                (Err(err), Ok(())) => {
                    let _ = writeln!(
                        stderr,
                        "token mint: cannot commit receipt: {detail}; previous caps restored, but cannot restore pending receipt: {err}; receipt may show success, inspect it"
                    );
                }
                (Err(err), Err(errno)) => {
                    let _ = writeln!(
                        stderr,
                        "token mint: cannot commit receipt: {detail}; cannot restore pending receipt: {err}; capability rollback failed ({}); inspect target and receipt",
                        os_error_text(errno)
                    );
                }
            }
            return 1;
        }
    }
    if let Err(err) = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        let _ = writeln!(
            stderr,
            "token mint: caps were granted but receipt stdout failed: {err}; inspect target"
        );
        return 1;
    }
    let _ = writeln!(
        stderr,
        "token mint: granted cap_bpf,cap_perfmon+ep on {} (mechanism=setcap)",
        target.display()
    );
    0
}

fn write_caps_exit(target: &Path, errno: i32, stderr: &mut dyn Write) -> i32 {
    // Errno classification lives behind the boundary (1B-M7); the CLI
    // only maps classified outcomes to exit codes.
    if priv_host::errno_is_missing(errno) {
        let _ = writeln!(
            stderr,
            "token mint: no such binary {} ({})",
            target.display(),
            os_error_text(errno)
        );
        return 2;
    }
    if priv_host::errno_is_refused(errno) {
        let _ = writeln!(
            stderr,
            "token mint: setxattr security.capability on {} refused ({})",
            target.display(),
            os_error_text(errno)
        );
        return 4;
    }
    let _ = writeln!(
        stderr,
        "token mint: setxattr security.capability on {} failed ({})",
        target.display(),
        os_error_text(errno)
    );
    1
}

/// Reads one `security.capability` value through the privilege seam
/// ([`kryprobe_privilege::filecaps`] — ADR-0002 Rule B forbids the raw
/// call here).
fn read_caps(target: &Path) -> Result<Vec<u8>, i32> {
    kryprobe_privilege::filecaps::get_capability_xattr(target)
}

/// The `caps:` line and whether its configured effective file-cap set
/// contains a supported BPF authority. This does not prove attachment;
/// missing and unreadable attributes never count as a grant.
fn caps_line(target: &Path) -> (String, bool) {
    let bytes = match read_caps(target) {
        Ok(bytes) => bytes,
        Err(errno) if priv_host::errno_is_absent_xattr(errno) => {
            return (String::from("caps: none not-effective"), false);
        }
        Err(errno) => {
            return (
                format!("caps: unreadable ({})", os_error_text(errno)),
                false,
            );
        }
    };
    caps_from_xattr(&bytes)
}

fn caps_from_xattr(bytes: &[u8]) -> (String, bool) {
    match decode_capability_xattr(bytes) {
        Some((caps, effective)) => {
            let csv = if caps.is_empty() {
                String::from("none")
            } else {
                caps.iter()
                    .map(|cap| crate::runtime_facts::cap_display_name(*cap))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let line = format!(
                "caps: {csv} {}",
                if effective {
                    "effective"
                } else {
                    "not-effective"
                }
            );
            // CAP_SYS_ADMIN remains a supported BPF authority; the
            // narrower file-cap path needs both BPF and PERFMON.
            let usable = effective
                && (caps.contains(&CAP_SYS_ADMIN)
                    || (caps.contains(&CAP_BPF) && caps.contains(&CAP_PERFMON)));
            (line, usable)
        }
        None => (
            format!(
                "caps: unreadable (bad security.capability: {} bytes)",
                bytes.len()
            ),
            false,
        ),
    }
}

/// Runs `token status`: file caps + selected-pin diagnostics. Exit 3 when
/// neither reported mechanism is available or the target is unreadable.
pub fn run_status(bin: Option<&Path>, stdout: &mut dyn Write) -> i32 {
    let (path, state) = probe_selected_pin();
    run_status_with_state(bin, &path, state, stdout)
}

#[cfg(test)]
fn run_status_with_pin(bin: Option<&Path>, pin_path: &Path, stdout: &mut dyn Write) -> i32 {
    run_status_with_state(bin, pin_path, crate::token::probe_pin(pin_path), stdout)
}

fn run_status_with_state(
    bin: Option<&Path>,
    pin_path: &Path,
    pin_state: PinState,
    stdout: &mut dyn Write,
) -> i32 {
    let (caps, caps_usable, target_valid) = match mint_target(bin) {
        Ok(target) => {
            let (line, usable) = caps_line(&target);
            (line, usable, true)
        }
        Err(reason) => (format!("caps: unreadable ({reason})"), false, false),
    };
    let _ = writeln!(stdout, "{caps}");
    let pin_usable = matches!(&pin_state, PinState::Usable);
    let pin = match pin_state {
        PinState::Usable => "present token-verified; load unproven".to_owned(),
        PinState::PresentUnusable { reason, .. } => format!("present unreadable ({reason})"),
        PinState::PresentUnverified { reason } => format!("present unverified ({reason})"),
        PinState::Unknown { reason } => format!("unknown ({reason})"),
        PinState::Absent => "absent unreadable".to_owned(),
    };
    let _ = writeln!(stdout, "pin: {pin} path={}", pin_path.display());
    if target_valid && (caps_usable || pin_usable) {
        0
    } else {
        3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_cannot_alias_the_binary_or_use_an_untrusted_directory() {
        use std::os::unix::fs::MetadataExt;
        let binary_path = std::fs::canonicalize("/bin/true").unwrap();
        let binary = std::fs::metadata(&binary_path).unwrap();
        let identity = (binary.dev(), binary.ino());
        let alias = checked_receipt_path(&binary_path, identity, (0, 0), true);
        assert!(
            alias.unwrap_err().contains("alias"),
            "a receipt must never replace the binary"
        );
        let scratch = scratch_dir("unsafe-receipt-parent");
        let path = scratch.path().join("receipt.json");
        assert!(checked_receipt_path(&path, identity, (0, 0), false).is_err());
    }

    #[test]
    fn receipt_cannot_alias_the_held_mint_lock() {
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::canonicalize("/bin/true").unwrap();
        let metadata = std::fs::metadata(&file).unwrap();
        let lock_identity = (metadata.dev(), metadata.ino());
        let err = checked_receipt_path(&file, (0, 0), lock_identity, true).unwrap_err();
        assert!(err.contains("lock"), "lock alias must be refused: {err}");
    }

    #[test]
    fn mint_receipt_failure_prevents_or_rolls_back_the_grant() {
        use std::cell::Cell;
        let granted = Cell::new(false);
        let result = mint_transaction_with(
            Some(Path::new("receipt")),
            "pending",
            "success",
            |_, _| Err("disk full".to_owned()),
            || {
                granted.set(true);
                Ok(())
            },
            || Ok(()),
        );
        assert!(matches!(
            result,
            Err(MintTransactionError::ReceiptPrepare(_))
        ));
        assert!(
            !granted.get(),
            "failure to prepare the receipt must precede the grant"
        );

        let writes = Cell::new(0);
        let restored = Cell::new(false);
        let result = mint_transaction_with(
            Some(Path::new("receipt")),
            "pending",
            "success",
            |_, _| {
                writes.set(writes.get() + 1);
                if writes.get() == 2 {
                    Err("disk full".to_owned())
                } else {
                    Ok(())
                }
            },
            || Ok(()),
            || {
                restored.set(true);
                Ok(())
            },
        );
        assert!(matches!(
            result,
            Err(MintTransactionError::ReceiptCommit {
                rollback: Ok(()),
                ..
            })
        ));
        assert!(
            restored.get(),
            "failed final receipt must restore the old xattr"
        );

        let writes = Cell::new(0);
        let restored = Cell::new(false);
        let result = mint_transaction_with(
            Some(Path::new("receipt")),
            "pending",
            "success",
            |_, _| {
                writes.set(writes.get() + 1);
                if writes.get() == 1 {
                    Ok(())
                } else {
                    Err("disk full".to_owned())
                }
            },
            || Ok(()),
            || {
                restored.set(true);
                Ok(())
            },
        );
        assert!(matches!(
            result,
            Err(MintTransactionError::ReceiptCommit {
                pending_restore: Err(_),
                rollback: Ok(()),
                ..
            })
        ));
        assert!(
            restored.get(),
            "failure to rewrite a pending receipt must not suppress rollback"
        );
    }

    #[test]
    fn failed_grant_leaves_only_a_pending_receipt() {
        let writes = std::cell::RefCell::new(Vec::new());
        let result = mint_transaction_with(
            Some(Path::new("receipt")),
            "pending",
            "success",
            |_, text| {
                writes.borrow_mut().push(text.to_owned());
                Ok(())
            },
            || Err(1),
            || panic!("grant never succeeded"),
        );
        assert!(matches!(result, Err(MintTransactionError::Grant(1))));
        assert_eq!(*writes.borrow(), vec!["pending"]);
        let pending: serde_json::Value = serde_json::from_str(&mint_pending_json(
            "/bin/kryprobe",
            "test-kernel",
            "2026-01-01T00:00:00Z",
        ))
        .unwrap();
        assert_eq!(pending["status"], "pending");
        assert!(pending["effective"].is_null());
    }

    #[test]
    fn unusable_token_status_is_inconclusive() {
        let scratch = kryprobe_testkit::TempDir::named("missing-token-target").expect("temp dir");
        let missing = scratch.path().join("does-not-exist");
        let mut stdout = Vec::new();
        assert_eq!(run_status(Some(&missing), &mut stdout), 3);
        assert!(String::from_utf8(stdout).unwrap().contains("unreadable"));
    }

    #[test]
    fn missing_binary_does_not_hide_a_present_unusable_pin() {
        let scratch = scratch_dir("missing-bin-present-pin");
        let pin = scratch.path().join("not-a-bpf-object");
        std::fs::write(&pin, b"not a BPF object").unwrap();
        let missing = scratch.path().join("missing-binary");
        let mut stdout = Vec::new();
        assert_eq!(run_status_with_pin(Some(&missing), &pin, &mut stdout), 3);
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.contains("caps: unreadable"), "{text}");
        assert!(text.contains("pin: present unreadable"), "{text}");
    }

    #[test]
    fn file_cap_status_requires_effective_bpf_and_perfmon_or_sys_admin() {
        for (caps, expected) in [
            (vec![CAP_BPF, CAP_PERFMON], true),
            (vec![CAP_SYS_ADMIN], true),
            (vec![CAP_BPF], false),
            (vec![CAP_PERFMON], false),
            (vec![13], false),
            (vec![], false),
        ] {
            let encoded = encode_capability_xattr(&caps);
            assert_eq!(caps_from_xattr(&encoded).1, expected, "caps={caps:?}");
            let mut not_effective = encoded;
            not_effective[0] &= !1;
            assert!(!caps_from_xattr(&not_effective).1, "caps={caps:?}");
        }
        assert!(!caps_from_xattr(&[0; 7]).1);
    }

    fn scratch_dir(tag: &str) -> kryprobe_testkit::TempDir {
        kryprobe_testkit::TempDir::named(&format!("k5-token-{tag}")).expect("scratch dir")
    }

    #[test]
    fn mint_target_canonicalizes_bin() {
        // L-SEC-03: --bin resolves through symlinks (never the link
        // itself); nonexistent paths are invalid input.
        let exe = std::env::current_exe().expect("current exe");
        let canonical = std::fs::canonicalize(&exe).expect("canonical exe");
        assert_eq!(mint_target(None).expect("self resolves"), canonical);
        let scratch = scratch_dir("canon");
        let link = scratch.path().join("link");
        std::os::unix::fs::symlink(&exe, &link).expect("symlink");
        assert_eq!(mint_target(Some(&link)).expect("link resolves"), canonical);
        assert!(
            mint_target(Some(Path::new("/nonexistent-k5-token-zzz"))).is_err(),
            "nonexistent --bin is invalid"
        );
    }

    #[test]
    fn mint_identity_requires_force_for_foreign_binary() {
        // L-SEC-03/H-T1: granting caps to anything but the running
        // kryprobe binary needs explicit --force.
        let this = PathBuf::from("/usr/local/bin/kryprobe");
        let other = PathBuf::from("/tmp/evil-helper");
        assert!(check_mint_identity(&this, Some(&this), false).is_ok());
        let err = check_mint_identity(&other, Some(&this), false)
            .expect_err("foreign binary needs --force");
        assert!(err.contains("--force"), "names the override: {err}");
        assert!(check_mint_identity(&other, Some(&this), true).is_ok());
        assert!(
            check_mint_identity(&other, None, false).is_err(),
            "unresolvable self fails closed without --force"
        );
        assert!(check_mint_identity(&other, None, true).is_ok());
    }
}
