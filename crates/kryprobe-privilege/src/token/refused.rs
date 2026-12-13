// SPDX-License-Identifier: GPL-3.0-or-later
//! Refused-mint oracle (codex ruling R-AC1): a matched live second mint.
//!
//! The Rocky 9.9 lane guest (5.14.0-741.22.1.el9_9, FIPS, SELinux
//! Enforcing) HAS the token-delegation backport — the delegation
//! `fsconfig` half is accepted and an init-ns `BPF_TOKEN_CREATE`
//! answers the upstream-faithful `EOPNOTSUPP` — yet the child-userns
//! `BPF_TOKEN_CREATE` answers `EPERM` for every minter identity.
//! [`confirm_mint_refused`] lets the three token legs (`smoke`, the
//! allowlist leg, `selftest token-smoke`) report that observed refusal
//! as the explicit `token-mint-refused` env-gate skip instead of
//! failing loud, under the ruling's binding conditions:
//!
//! - The PRODUCT must have reached `BPF_TOKEN_CREATE` and received
//!   `EPERM` ([`is_token_create_eperm`]). No other product outcome —
//!   absence-signal `EINVAL`, other errnos, setup failures, post-mint
//!   failures (worker exit, leaks, axes mismatch) — may enter the gate.
//! - The ORACLE is an INDEPENDENT raw mint (see `super::oracle`):
//!   separately-implemented userns setup, bpffs configure + mount,
//!   and `BPF_TOKEN_CREATE` syscall in the SAME process — a fresh
//!   child userns, fresh delegated bpffs instance, fresh raw
//!   syscall. It confirms the gate ONLY when it too fails
//!   `token-create` + `EPERM`. Oracle success, any other errno, or
//!   any inconclusive outcome (setup failure) leaves the product
//!   failure LOUD.
//!
//! WHY an independent path (tier-2 J1): an oracle that merely
//! re-runs the product helper repeats any shared setup defect —
//! e.g. Linux answers `EPERM` when the bpffs owner namespace differs
//! from the minter's namespace, BEFORE checking the delegation
//! masks, so a helper that opened the context in the wrong namespace
//! would draw matching `EPERM`s and confirm a false skip. The oracle
//! therefore shares NO mint code with the product (own transport,
//! own protocol, own fsopen/configure/mount sequence, own raw
//! syscall site — not even the `bpf()` trampoline) while reaching
//! the SAME caller context the ruling requires: the child userns
//! setup (`CLONE_NEWUSER` + `CLONE_NEWNS`), the UID/GID mappings
//! (parent-written `"0 65534 1"` after `setgroups` deny), the
//! setgid/setuid drop to in-ns root (outer nobody), the mint
//! arguments (`flags: 0, bpffs_fd`), the same-process creds/caps,
//! and the SELinux context. Shared ABI VOCABULARY (syscall numbers,
//! mount constants, delegate names, the id map) is spelled out
//! separately in the oracle but MUST be identical — it IS the caller
//! context (pinned by the oracle's cross-check test) — and a wrong
//! ABI constant fails loud (an oracle setup error, never
//! `token-create EPERM`), never a skip. And the oracle's
//! stage-qualified `token-create` error is itself a traversal proof:
//! reaching that stage means the oracle child passed the unshare,
//! the id-map handshake, the drop, the in-ns `fsopen`, and the
//! parent's delegated-bpffs configure + mount (which is the ruling's
//! "confirm delegated bpffs setup" half — a delegation-half failure
//! would surface as `oracle-fsconfig`/`oracle-fsmount`, never
//! `token-create`).
//!
//! The recorded [`MintRefusal`] carries both syscall results plus the
//! guest profile for the log; its rendering is skip-word-free (the
//! lane classifier's residual rule would FAIL any other skip text).

use super::TokenError;
use std::fmt;

/// True when `err` is the refused-mint signal: the mint reached
/// `BPF_TOKEN_CREATE` and the kernel answered `EPERM`
/// ([`TokenError::Denied`] at stage `"token-create"`).
///
/// This is the ONLY product failure the R-AC1 gate considers, and the
/// ONLY oracle outcome that confirms it. It is disjoint from
/// [`denial_proves_no_token_support`](super::denial_proves_no_token_support)
/// by construction (`EPERM` vs `EINVAL`), so the two env-gates can
/// never collide on one error.
#[must_use]
pub fn is_token_create_eperm(err: &TokenError) -> bool {
    matches!(
        err,
        TokenError::Denied { stage, errno }
            if *stage == "token-create" && *errno == libc::EPERM
    )
}

/// Guest profile recorded alongside a confirmed refusal (R-AC1): the
/// kernel release, the FIPS and SELinux posture, and the caller
/// context both mint runs shared. Every field renders `"unknown"`
/// when its source is unreadable — the log stays honest rather than
/// failing a recording step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestProfile {
    /// `/proc/sys/kernel/osrelease`, trimmed.
    pub release: String,
    /// `/proc/sys/crypto/fips_enabled`: `"1"`, `"0"`, or `"unknown"`.
    pub fips: String,
    /// SELinux mode: `"enforcing"`, `"permissive"`, `"disabled"`, or
    /// `"unknown"`.
    pub selinux: String,
    /// Own SELinux context (`/proc/self/attr/current`) or `"unknown"`.
    pub context: String,
    /// Effective uid shared by both mint runs.
    pub euid: u32,
    /// Effective capability mask (`CapEff` from `/proc/self/status`)
    /// or `"unknown"`.
    pub cap_eff: String,
}

/// Trims one proc/sys file; `None` when unreadable or empty.
fn read_trimmed(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let trimmed = text.trim().trim_end_matches('\0').trim().to_owned();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

impl GuestProfile {
    /// The fixed id mapping the parent writes for BOTH mint children
    /// (`"0 65534 1"` uid and gid after `setgroups` deny): in-ns root
    /// is outer nobody in the product and oracle runs alike.
    pub const ID_MAP: &'static str = "0 65534 1";

    /// Collects the profile; never fails (unreadable fields render
    /// `"unknown"`).
    #[must_use]
    pub fn collect() -> Self {
        let selinux = match read_trimmed("/sys/fs/selinux/enforce").as_deref() {
            Some("1") => "enforcing",
            Some("0") => "permissive",
            // No selinuxfs at all: SELinux compiled out / disabled.
            _ if std::fs::metadata("/sys/fs/selinux").is_err() => "disabled",
            _ => "unknown",
        }
        .to_owned();
        let cap_eff = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status.lines().find_map(|line| {
                    line.strip_prefix("CapEff:")
                        .map(|value| value.trim().to_owned())
                        .filter(|value| !value.is_empty())
                })
            })
            .unwrap_or_else(|| "unknown".to_owned());
        Self {
            release: read_trimmed("/proc/sys/kernel/osrelease")
                .unwrap_or_else(|| "unknown".to_owned()),
            fips: read_trimmed("/proc/sys/crypto/fips_enabled")
                .unwrap_or_else(|| "unknown".to_owned()),
            selinux,
            context: read_trimmed("/proc/self/attr/current")
                .unwrap_or_else(|| "unknown".to_owned()),
            // SAFETY: idempotent getter.
            euid: unsafe { libc::geteuid() },
            cap_eff,
        }
    }
}

impl fmt::Display for GuestProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "guest kernel {} fips={} selinux={} euid={} cap_eff={} context={} maps={}",
            self.release,
            self.fips,
            self.selinux,
            self.euid,
            self.cap_eff,
            self.context,
            Self::ID_MAP,
        )
    }
}

/// A confirmed refused mint (R-AC1): both syscall results plus the
/// guest profile, ready for the leg's log. Rendering is two
/// skip-word-free lines — the lane classifier's residual rule FAILs
/// any skip text besides the exact env-gate marker, so this proof
/// must never carry one (pinned by
/// [`refusal_rendering_is_skip_word_free`](tests::refusal_rendering_is_skip_word_free)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintRefusal {
    /// The product's observed denial (`TokenError` display).
    pub product: String,
    /// The oracle's observed denial (`TokenError` display).
    pub oracle: String,
    /// The guest profile both runs shared.
    pub guest: GuestProfile,
}

impl fmt::Display for MintRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "token mint refused: product {}; oracle {}",
            self.product, self.oracle
        )?;
        write!(f, "token mint refused: {}", self.guest)
    }
}

/// Confirms a refused mint (R-AC1): `Some` ONLY when `product` is the
/// refused-mint signal ([`is_token_create_eperm`]) AND the independent
/// raw oracle (`token::oracle::mint_oracle_token`) in this process
/// fails the same way. Oracle success, any other
/// oracle errno, and any inconclusive oracle outcome return `None`:
/// the product failure STAYS LOUD. The oracle runs ONLY on a
/// qualifying product error; every other input returns `None`
/// without a syscall.
#[must_use]
pub fn confirm_mint_refused(product: &TokenError) -> Option<MintRefusal> {
    if !is_token_create_eperm(product) {
        return None;
    }
    let oracle = match super::oracle::mint_oracle_token() {
        // A working mint route stays visible: the product failure is
        // NOT an environmental refusal — stays loud. (The oracle
        // token is closed inside the oracle, never escapes.)
        Ok(()) => return None,
        Err(err) => err,
    };
    if !is_token_create_eperm(&oracle) {
        return None;
    }
    Some(MintRefusal {
        product: product.to_string(),
        oracle: oracle.to_string(),
        guest: GuestProfile::collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The refusal signal is EXACTLY `token-create` + `EPERM`: every
    /// other stage (same errno) and every other errno (same stage) is
    /// not a refusal, and no non-`Denied` error is either. Also pins
    /// disjointness from the absence gate (no error may arm both).
    #[test]
    fn refusal_signal_is_exactly_token_create_eperm() {
        assert!(is_token_create_eperm(&TokenError::Denied {
            stage: "token-create",
            errno: libc::EPERM,
        }));
        // Same errno, other stages: setup halves, post-mint stages,
        // and sibling flows are never the refusal signal.
        for stage in [
            "fsopen",
            "fsconfig",
            "fsconfig-create",
            "fsmount",
            "open-mount-root",
            "userns-unshare",
            "userns-handshake",
            "userns-drop",
            "userns-fsopen",
            "userns-send-fs",
            "userns-recv-dir",
            "userns-ns-read",
            "userns-send-token",
            "userns-child",
            "userns-order",
            // Tier-2 J2 loud stages (ambiguous `EINVAL`, never a refusal).
            "fsconfig-value",
            "fsconfig-unproven",
            "token-create-known",
            "token-create-unproven",
            "axes-mismatch",
            "fdinfo",
            "socketpair",
            "open-worker",
            "open-object",
            "id-scan-map",
            "id-scan-prog",
        ] {
            let err = TokenError::Denied {
                stage,
                errno: libc::EPERM,
            };
            assert!(
                !is_token_create_eperm(&err),
                "{stage} EPERM must NOT qualify"
            );
        }
        // Same stage, other errnos: absence, other refusals, and
        // ambiguous failures are never the refusal signal.
        for errno in [
            libc::EINVAL,
            libc::EACCES,
            libc::EOPNOTSUPP,
            libc::ENOSYS,
            libc::EPROTO,
            libc::ENOENT,
            libc::EBADF,
            libc::EMFILE,
        ] {
            let err = TokenError::Denied {
                stage: "token-create",
                errno,
            };
            assert!(
                !is_token_create_eperm(&err),
                "token-create errno {errno} must NOT qualify"
            );
        }
        for err in [
            TokenError::BadFd,
            TokenError::Parse {
                field: "allowed_cmds",
            },
            TokenError::WorkerExit { code: 5 },
            TokenError::Leaked { kind: "maps" },
            TokenError::ScanAborted {
                stage: "scan",
                reason: "churn",
            },
        ] {
            assert!(!is_token_create_eperm(&err), "{err} must NOT qualify");
        }
        // The two env-gates never collide on one error.
        assert!(!super::super::denial_proves_no_token_support(
            &TokenError::Denied {
                stage: "token-create",
                errno: libc::EPERM,
            }
        ));
    }

    /// Non-qualifying product errors return `None` WITHOUT running the
    /// oracle (no mint side effects: unprivileged-safe, incapable-host
    /// safe — nothing is attempted at all).
    #[test]
    fn confirm_rejects_non_refusals_without_oracle() {
        for err in [
            TokenError::Denied {
                stage: "token-create",
                errno: libc::EINVAL,
            },
            TokenError::Denied {
                stage: "fsconfig",
                errno: libc::EPERM,
            },
            TokenError::Denied {
                stage: "userns-drop",
                errno: libc::EPERM,
            },
            TokenError::BadFd,
            TokenError::WorkerExit { code: 1 },
            TokenError::Leaked { kind: "progs" },
        ] {
            assert!(
                confirm_mint_refused(&err).is_none(),
                "{err} must not consult the oracle"
            );
        }
    }

    /// The proof rendering carries both syscall results + the guest
    /// profile on exactly two lines, and no skip word (the lane
    /// classifier's residual rule would FAIL the leg on one).
    #[test]
    fn refusal_rendering_is_skip_word_free() {
        let refusal = MintRefusal {
            product: "token token-create: errno 1".to_owned(),
            oracle: "token token-create: errno 1".to_owned(),
            guest: GuestProfile {
                release: "5.14.0-741.22.1.el9_9.x86_64".to_owned(),
                fips: "1".to_owned(),
                selinux: "enforcing".to_owned(),
                context: "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023".to_owned(),
                euid: 0,
                cap_eff: "0000000000000000".to_owned(),
            },
        };
        let rendered = refusal.to_string();
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 2, "exactly two proof lines");
        assert!(
            lines[0].contains("token token-create: errno 1"),
            "both syscall results on line 1: {rendered:?}"
        );
        assert!(
            lines[1].contains("5.14.0-741.22.1.el9_9.x86_64")
                && lines[1].contains("fips=1")
                && lines[1].contains("selinux=enforcing"),
            "guest profile on line 2: {rendered:?}"
        );
        // The classifier's skip words (`scripts/sudo_lane.py::skipped`):
        // `skip`/`skipped`/`skipping`/`not_run`, case-insensitive.
        for word in rendered
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|w| !w.is_empty())
        {
            let lower = word.to_ascii_lowercase();
            assert!(
                lower != "skip" && lower != "skipped" && lower != "skipping" && lower != "not_run",
                "proof line must be skip-word-free, found {word:?} in {rendered:?}"
            );
        }
    }

    /// Profile collection never fails; fields are non-empty (real
    /// values or `"unknown"`). Unprivileged-safe.
    #[test]
    fn guest_profile_collects_everywhere_case() {
        let profile = GuestProfile::collect();
        for (name, value) in [
            ("release", profile.release.as_str()),
            ("fips", profile.fips.as_str()),
            ("selinux", profile.selinux.as_str()),
            ("context", profile.context.as_str()),
            ("cap_eff", profile.cap_eff.as_str()),
        ] {
            assert!(!value.is_empty(), "{name} must render");
            assert!(!value.contains('\n'), "{name} must stay one line");
        }
        assert_eq!(GuestProfile::ID_MAP, "0 65534 1");
    }
}
