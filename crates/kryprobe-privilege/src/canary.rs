// SPDX-License-Identifier: GPL-3.0-or-later
//! Production readiness-canary issuer (v0.5.0 P2A).
//!
//! The gate's single in-process AF_ALG traffic site: exactly 32 local SHA-256
//! single-shot digests through the api-returns ahash route (spike `hash_digest`
//! choreography — `socket`/`bind` on `hash`, one `accept`, then per op one
//! 64-byte `send` + one `read`). This is the ONLY production path that issues
//! in-process AF_ALG hash traffic — the judge's B7 issuer constraint rests on
//! that construction fact (see the call-site audit in the P2A report), plus a
//! negative-control leg that fires concurrent in-process digests and expects
//! the R2 overcount refusal.
//!
//! The CLI links this module, never the testkit fixture (same bytes, typed
//! production errors): a `bind` refusal (`ENOENT` — unknown or
//! FIPS/profile-refused algorithm) is [`CanaryError::AlgRefused`] (gate R9);
//! every other syscall failure is [`CanaryError::Syscall`] (gate R8, with the
//! stage + raw errno — nothing here invents one).
//!
//! Bound (P2A-fix2 I4 — R11 stays impossible by construction, now
//! truthfully): the 32-op send/read loop uses `MSG_DONTWAIT` with
//! bounded `EAGAIN` retries under one total [`ISSUE_BUDGET`] (a wedged
//! kernel hash path refuses R8/`ETIMEDOUT`, never hangs the gate).
//! `poll` readiness waits were measured unusable here (an AF_ALG op
//! socket reports neither `POLLOUT` nor `POLLIN` even when a send/recv
//! completes in µs — lane-measured, so readiness-gating would refuse
//! every issuance); `MSG_DONTWAIT` is the kernel's per-call nonblocking
//! contract instead (`EAGAIN` = not yet, retried to the deadline).
//! `socket`/`bind`/`accept` stay blocking: they allocate locally and
//! cannot wait on crypto progress (no wait queues on the AF_ALG
//! transform path).

use std::io;
use std::time::{Duration, Instant};

/// The canary algorithm key (spike §5: counted-set spelling, exact).
pub const CANARY_ALG: &str = "sha256";

/// The canary operation count (spike §5: LIVE iff own-tgid Σwho.calls == 32).
pub const CANARY_OPS: u64 = 32;

/// Single-shot input: 64 bytes of `0xaa` (testkit `hash_digest` parity).
const DIGEST_INPUT_LEN: usize = 64;

/// Digest output buffer (testkit `hash_digest` parity: 128 bytes).
const DIGEST_OUT_LEN: usize = 128;

/// Total issuance budget for the 32-op choreography (I4). Issuance is
/// measured at 0–1 ms on every leg; 10 s is four orders of magnitude of
/// margin while still failing a wedged hash path fast. One budget for
/// all 32 ops (per-op slices would let 32 wedged ops stack to minutes).
pub const ISSUE_BUDGET: Duration = Duration::from_secs(10);

/// Issuer-reported truth (judge §5(f) cross-check, never the verdict).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanaryTruth {
    /// Digest ops completed.
    pub digests: u64,
    /// Digest length of the last op.
    pub digest_len: usize,
}

/// Typed canary issuance failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryError {
    /// `bind` refused with `ENOENT`: the algorithm is not bindable on this
    /// kernel/profile (unknown name, FIPS refusal — `/proc/crypto` presence
    /// does not imply bindability, so only the bind verdict counts).
    AlgRefused {
        /// The refused algorithm name.
        alg: &'static str,
    },
    /// Any other syscall failure, with its stage + raw errno.
    Syscall {
        /// Choreography stage (`socket`, `bind`, `accept`, `hash send`,
        /// `hash read`).
        stage: &'static str,
        /// Raw errno (`ETIMEDOUT` is originated only for the
        /// module's own internal-bound expiry — a refusal, never a
        /// guess about a syscall's failure).
        errno: i32,
    },
}

impl std::fmt::Display for CanaryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlgRefused { alg } => write!(f, "canary alg {alg} refused (bind ENOENT)"),
            Self::Syscall { stage, errno } => {
                write!(f, "canary AF_ALG {stage}: errno {errno}")
            }
        }
    }
}

impl std::error::Error for CanaryError {}

/// RAII `AF_ALG` socket: closes on all paths.
struct AlgFd(i32);

impl Drop for AlgFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: owned fd, closed once.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

fn last_errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// `struct sockaddr_alg` bytes (UAPI: family u16 + type[14] + feat/mask
/// u32 + name[64] = 88 bytes), `strncpy`-style padded.
fn sockaddr_alg(salg_type: &str, name: &str) -> [u8; 88] {
    let mut out = [0u8; 88];
    out[0..2].copy_from_slice(&(libc::AF_ALG as u16).to_ne_bytes());
    let type_bytes = salg_type.as_bytes();
    let type_len = type_bytes.len().min(13);
    out[2..2 + type_len].copy_from_slice(&type_bytes[..type_len]);
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len().min(63);
    out[24..24 + name_len].copy_from_slice(&name_bytes[..name_len]);
    out
}

/// `socket(AF_ALG, SOCK_SEQPACKET)` + `bind` to `type(name)`.
fn alg_bind(salg_type: &'static str, name: &'static str) -> Result<AlgFd, CanaryError> {
    // SAFETY: plain socket creation; no pointers.
    let fd = unsafe { libc::socket(libc::AF_ALG, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(CanaryError::Syscall {
            stage: "socket",
            errno: last_errno(),
        });
    }
    let addr = sockaddr_alg(salg_type, name);
    // SAFETY: `addr` is a live 88-byte `sockaddr_alg`.
    let bound = unsafe {
        libc::bind(
            fd,
            addr.as_ptr().cast::<libc::sockaddr>(),
            addr.len() as libc::socklen_t,
        )
    };
    if bound != 0 {
        let errno = last_errno();
        // SAFETY: freshly created fd, closed once here.
        unsafe {
            libc::close(fd);
        }
        if errno == libc::ENOENT {
            return Err(CanaryError::AlgRefused { alg: name });
        }
        return Err(CanaryError::Syscall {
            stage: "bind",
            errno,
        });
    }
    Ok(AlgFd(fd))
}

/// `accept(tfm)` (one op socket per issuance).
fn op_socket(tfm: &AlgFd) -> Result<AlgFd, CanaryError> {
    // SAFETY: no address capture.
    let op = unsafe {
        libc::accept4(
            tfm.0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    if op < 0 {
        return Err(CanaryError::Syscall {
            stage: "accept",
            errno: last_errno(),
        });
    }
    Ok(AlgFd(op))
}

/// Probe-only `AF_ALG` bind: true when `hash`/`alg` binds on this kernel (no
/// traffic, fd closed). Legs gate on this the way the spike did: a bind
/// failure means this kernel/profile cannot supply canary traffic at all
/// (environmental, not a product defect).
#[must_use]
pub fn hash_alg_available(alg: &'static str) -> bool {
    alg_bind("hash", alg).is_ok()
}

/// Retry cadence for `MSG_DONTWAIT` issuance (I4): the happy path never
/// sleeps (first try succeeds in µs — lane-measured); only a genuinely
/// unready (async/wedging) path paces here, bounded by the deadline.
const ISSUE_RETRY_MS: u64 = 1;

/// Internal-bound expiry (I4): typed R8 refusal, never invented — the
/// only errno this module originates, and only for its own deadline.
fn bound_expired(stage: &'static str) -> CanaryError {
    CanaryError::Syscall {
        stage,
        errno: libc::ETIMEDOUT,
    }
}

/// `ops` single-shot `hash`/`alg` digests of 64 bytes (spike `hash_digest`
/// choreography, byte-identical inputs). General engine behind
/// [`issue_canary_digests`]; legs also use it for concurrent-issuer (B7) and
/// foreign-tgid ambient drivers.
///
/// B7 WARNING: production readiness traffic MUST go through
/// [`issue_canary_digests`] (the single issuance site, called once per
/// session) — never call this directly from a production path. A second
/// in-process issuer breaks the judge's no-concurrent-hash-traffic
/// constraint and trips the R2 overcount refusal; this fn stays `pub` only
/// for legs and tests that deliberately drive extra traffic.
pub fn issue_hash_digests(alg: &'static str, ops: u64) -> Result<CanaryTruth, CanaryError> {
    issue_hash_digests_with_budget(alg, ops, ISSUE_BUDGET)
}

/// Budget-injectable issuance engine (I4): exactly the
/// [`issue_hash_digests`] choreography, but the 32-op send/read loop
/// uses `MSG_DONTWAIT` with bounded `EAGAIN` retries under one total
/// `budget`. Wedged kernel hash progress refuses R8/`ETIMEDOUT`
/// (never hangs); every fd stays RAII-owned, so the timeout path leaks
/// nothing. Tests inject [`Duration::ZERO`] for a deterministic
/// immediate bound proof.
pub fn issue_hash_digests_with_budget(
    alg: &'static str,
    ops: u64,
    budget: Duration,
) -> Result<CanaryTruth, CanaryError> {
    let tfm = alg_bind("hash", alg)?;
    let op = op_socket(&tfm)?;
    let deadline = Instant::now() + budget;
    let retry = || std::thread::sleep(Duration::from_millis(ISSUE_RETRY_MS));
    let data = [0xaau8; DIGEST_INPUT_LEN];
    let mut out = [0u8; DIGEST_OUT_LEN];
    let mut digests = 0u64;
    let mut digest_len = 0usize;
    while digests < ops {
        // Short sends complete against the deadline (a datagram socket
        // takes the message whole or errors — the loop is paranoia with
        // a bound, not a hang).
        let mut off = 0usize;
        while off < data.len() {
            if Instant::now() >= deadline {
                return Err(bound_expired("hash send"));
            }
            // SAFETY: `data[off..]` outlives the call.
            let sent = unsafe {
                libc::send(
                    op.0,
                    data[off..].as_ptr().cast::<libc::c_void>(),
                    data.len() - off,
                    libc::MSG_DONTWAIT,
                )
            };
            if sent < 0 {
                let errno = last_errno();
                if errno == libc::EAGAIN || errno == libc::EINTR {
                    retry();
                    continue;
                }
                return Err(CanaryError::Syscall {
                    stage: "hash send",
                    errno,
                });
            }
            off += sent as usize;
        }
        // `SOCK_SEQPACKET` message semantics: one recv takes the whole
        // digest (the 128-byte buffer dwarfs sha256's 32 bytes).
        loop {
            if Instant::now() >= deadline {
                return Err(bound_expired("hash read"));
            }
            // SAFETY: `out` outlives the call.
            let got = unsafe {
                libc::recv(
                    op.0,
                    out.as_mut_ptr().cast::<libc::c_void>(),
                    out.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if got < 0 {
                let errno = last_errno();
                if errno == libc::EAGAIN || errno == libc::EINTR {
                    retry();
                    continue;
                }
                return Err(CanaryError::Syscall {
                    stage: "hash read",
                    errno,
                });
            }
            if got == 0 {
                // 0-length read sets no errno: originate EPROTO (peer
                // EOF mid-digest is a protocol violation on a
                // self-owned socket pair — unreachable in practice).
                return Err(CanaryError::Syscall {
                    stage: "hash read",
                    errno: libc::EPROTO,
                });
            }
            digest_len = got as usize;
            break;
        }
        digests += 1;
    }
    Ok(CanaryTruth {
        digests,
        digest_len,
    })
}

/// THE canary issuance site (B7): exactly [`CANARY_OPS`] local
/// [`CANARY_ALG`] single-shot digests. The readiness gate calls this once per
/// session; no other production path issues in-process AF_ALG hash traffic.
pub fn issue_canary_digests() -> Result<CanaryTruth, CanaryError> {
    issue_hash_digests(CANARY_ALG, CANARY_OPS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bogus_alg_refuses_on_bind() {
        // Bindability probes, not presence text, gate traffic: a name no
        // kernel supplies refuses (ENOENT → AlgRefused) on any host with
        // AF_ALG at all; a host without AF_ALG fails the socket instead —
        // either way issuance refuses typed, never silently succeeds.
        match issue_hash_digests("kryprobe-no-such-alg", 1) {
            Err(CanaryError::AlgRefused { alg }) => assert_eq!(alg, "kryprobe-no-such-alg"),
            Err(CanaryError::Syscall { stage, .. }) => assert_eq!(stage, "socket"),
            Ok(_) => panic!("a bogus alg must never issue"),
        }
        assert!(!hash_alg_available("kryprobe-no-such-alg"));
    }

    #[test]
    fn sockaddr_alg_layout_matches_uapi() {
        let addr = sockaddr_alg("hash", "sha256");
        assert_eq!(addr.len(), 88);
        assert_eq!(u16::from_ne_bytes([addr[0], addr[1]]), libc::AF_ALG as u16);
        assert_eq!(&addr[2..6], b"hash");
        assert_eq!(&addr[24..30], b"sha256");
        assert_eq!(addr[30], 0);
    }

    #[test]
    fn zero_budget_issuance_refuses_etimedout_without_hanging() {
        // I4: the internal issuance bound, proved deterministically — a
        // zero budget expires before the first send (no hang possible,
        // no fd leak: every fd is RAII-owned). Where `sha256` does not
        // bind for this user (unprivileged on this host) the bind
        // verdict arrives first instead (still typed, still immediate).
        let start = std::time::Instant::now();
        let err = issue_hash_digests_with_budget("sha256", CANARY_OPS, Duration::ZERO)
            .expect_err("zero budget cannot issue");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "bound proof must be immediate"
        );
        match err {
            CanaryError::Syscall { stage, errno } => {
                if stage == "socket" {
                    return;
                }
                assert_eq!(stage, "hash send");
                assert_eq!(errno, libc::ETIMEDOUT);
            }
            CanaryError::AlgRefused { alg } => assert_eq!(alg, "sha256"),
        }
    }
}
