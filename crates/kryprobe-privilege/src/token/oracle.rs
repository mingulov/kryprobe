// SPDX-License-Identifier: GPL-3.0-or-later
//! Independent refused-mint oracle (tier-2 J1): a separately-written
//! raw mint for the R-AC1 gate.
//!
//! WHY independent: an oracle that merely re-runs the product helper
//! ([`mint_smoke_token`](super::mint_smoke_token)) repeats any shared
//! setup defect — e.g. Linux answers `EPERM` when the bpffs owner
//! namespace differs from the minter's namespace, BEFORE checking
//! the delegation masks, so a helper that opened the fs context in
//! the wrong namespace would draw matching `EPERM`s and confirm a
//! false skip. This module therefore shares NO mint logic with
//! `mint.rs`/`userns.rs`/`scm.rs`/`bpf_sys.rs` (no imports from
//! them — only the `TokenError`/`OwnedFd` TYPES): own transport,
//! own wire protocol, own fsopen/configure/mount sequence, own raw
//! `BPF_TOKEN_CREATE` syscall site.
//!
//! SAME caller context (the ruling's condition 3), reached on
//! purpose: the child userns setup (`CLONE_NEWUSER` + `CLONE_NEWNS`),
//! the UID/GID mappings (parent-written `"0 65534 1"` after
//! `setgroups` deny), the setgid/setuid drop to in-ns root (outer
//! nobody), the mint arguments (`flags: 0, bpffs_fd`), the
//! same-process creds/caps, and the SELinux context. Shared ABI
//! VOCABULARY (syscall numbers, mount constants, delegate names, the
//! id map) is spelled out separately here but MUST be identical — it
//! IS the caller context. A wrong ABI constant fails loud (an
//! oracle setup error, never `token-create EPERM`), never a skip.
//!
//! Outcome-only: [`mint_oracle_token`] returns `Ok(())` iff the raw
//! mint SUCCEEDED (the token fd is closed inside — oracle success
//! never escapes as authority). No axes checks, no ns pinning: the
//! caller ([`confirm_mint_refused`](super::refused::confirm_mint_refused))
//! treats every non-`token-create`-`EPERM` outcome as disagreement.
//! The oracle runs NO absence-confirm probes: its errors never feed
//! the absence gate, so every oracle failure mode is just "not EPERM".
//!
//! Transport: a `SOCK_SEQPACKET` unix socketpair (datagram
//! boundaries preserved, `SCM_RIGHTS` fd passing). The socket type
//! MUST be connection-oriented: tier-2 K1 showed a `SOCK_DGRAM`
//! oracle channel hangs on setup failure — peer close delivers no
//! EOF on Linux `SOCK_DGRAM`, so a parent that closed its socket
//! after an id-map write failure waited forever while the child
//! stayed blocked in `recvmsg` (and a child exiting early left the
//! parent blocked likewise). On `SEQPACKET` either side observes
//! peer teardown as EOF and every setup-failure path terminates.
//! Independence from the product lives in the CODE (own wire bytes,
//! own stages, own syscall sites below), not the socket type. Wire
//! kinds are one
//! leading lowercase byte (visibly distinct from the product's
//! uppercase `KIND_*`): `r` ready, `g` go, `f` +fs fd, `d` +dir fd,
//! `t` +token fd, `e` +errno +stage (child errors). Oracle error
//! stages are `oracle-*` (self-identifying in logs, and disjoint
//! from the absence gate's stages by construction) EXCEPT the mint
//! itself, which reports the historic `"token-create"` so the
//! unchanged oracle-matching rule applies.

use super::TokenError;
use crate::fd::OwnedFd;
use core::ffi::{c_long, c_void};
use std::ffi::CString;
use std::os::fd::RawFd;

/// Oracle wire kinds (child<->parent datagrams; lowercase on purpose —
/// visibly distinct from the product's uppercase `KIND_*` bytes).
const W_READY: u8 = b'r';
/// Parent finished the id maps: "proceed to fsopen".
const W_GO: u8 = b'g';
/// Carries the fs-context fd (opened in the mint userns).
const W_FS: u8 = b'f';
/// Carries the mounted bpffs root dir fd.
const W_DIR: u8 = b'd';
/// Carries the minted token fd (oracle success).
const W_TOKEN: u8 = b't';
/// Child failure: `errno` (`i32`, native-endian) + stage byte.
const W_ERROR: u8 = b'e';

/// `W_ERROR` stage ids (ride in byte 5, not the kind slot).
const E_UNSHARE: u8 = b'u';
const E_HANDSHAKE: u8 = b'h';
const E_DROP: u8 = b'p';
const E_FSOPEN: u8 = b'f';
const E_SEND_FS: u8 = b's';
const E_RECV_DIR: u8 = b'd';
const E_TOKEN: u8 = b't';
const E_SEND_TOKEN: u8 = b'k';

/// `W_ERROR` payload length: kind + `i32` errno + stage.
const ERROR_MSG_LEN: usize = 6;
/// Largest payload any message carries (`W_ERROR`).
const MAX_PAYLOAD: usize = 8;

/// Manual `cmsghdr` layout (64-bit Linux only), spelled out for the
/// oracle — same ABI, separate definition.
const CMSG_HDRLEN: usize = 16;
/// `CMSG_LEN(sizeof(int))`: header + one fd.
const CMSG_LEN: usize = 20;
/// `CMSG_SPACE(sizeof(int))`: length rounded up to alignment.
const CMSG_SPACE: usize = 24;

/// Compile-time pin of the oracle's cmsg layout (64-bit Linux only).
const _: () = assert!(size_of::<libc::cmsghdr>() == CMSG_HDRLEN, "cmsghdr layout");

/// Thread-local errno right after a failed syscall. The oracle reads
/// errno itself rather than sharing the `bpf_sys` helper: no shared
/// logic, not even the trampoline.
fn oracle_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// One received datagram. `fd` is an open, solely-owned fd iff
/// `>= 0`; every consumer either wraps it or closes it, so no path
/// leaks.
#[derive(Debug)]
struct OracleDatagram {
    len: usize,
    fd: RawFd,
    bytes: [u8; MAX_PAYLOAD],
}

/// Child stage id (from a `W_ERROR` message) to oracle stage name.
/// The mint itself keeps the historic `"token-create"` stage so the
/// unchanged oracle-matching rule applies; every other stage is
/// `oracle-*` (never the absence gate's vocabulary).
fn oracle_child_stage(id: u8) -> &'static str {
    match id {
        E_UNSHARE => "oracle-unshare",
        E_HANDSHAKE => "oracle-handshake",
        E_DROP => "oracle-drop",
        E_FSOPEN => "oracle-fsopen",
        E_SEND_FS => "oracle-send-fs",
        E_RECV_DIR => "oracle-recv-dir",
        E_TOKEN => "token-create",
        E_SEND_TOKEN => "oracle-send-token",
        _ => "oracle-child",
    }
}

/// Sends one datagram with an optional fd. Stack buffers only, so the
/// post-fork child may call this (async-signal-safe syscalls only).
fn oracle_send(sock: RawFd, payload: &[u8], fd: RawFd) -> Result<(), TokenError> {
    let mut cmsg = [0u8; CMSG_SPACE];
    let mut msg = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: std::ptr::null_mut(),
        msg_iovlen: 1,
        msg_control: std::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    };
    let iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    msg.msg_iov = std::ptr::addr_of!(iov).cast_mut();
    if fd >= 0 {
        cmsg[0..8].copy_from_slice(&CMSG_LEN.to_ne_bytes());
        cmsg[8..12].copy_from_slice(&libc::SOL_SOCKET.to_ne_bytes());
        cmsg[12..16].copy_from_slice(&libc::SCM_RIGHTS.to_ne_bytes());
        cmsg[16..20].copy_from_slice(&fd.to_ne_bytes());
        msg.msg_control = cmsg.as_mut_ptr().cast();
        msg.msg_controllen = CMSG_SPACE;
    }
    // SAFETY: msg borrows live iov/cmsg/payload; copied synchronously.
    let rc = unsafe { libc::sendmsg(sock, &msg, 0) };
    // `SOCK_SEQPACKET` sends whole datagrams or fails: a short count
    // is a protocol violation, never a partial send to resume.
    let ok = usize::try_from(rc).is_ok_and(|n| n == payload.len());
    if !ok {
        return Err(TokenError::Denied {
            stage: "oracle-send",
            errno: oracle_errno(),
        });
    }
    Ok(())
}

/// The cmsg header as `(cmsg_len, level, type)` (64-bit Linux layout).
fn oracle_cmsg_header(cmsg: &[u8; CMSG_SPACE]) -> (usize, i32, i32) {
    (
        usize::from_ne_bytes([
            cmsg[0], cmsg[1], cmsg[2], cmsg[3], cmsg[4], cmsg[5], cmsg[6], cmsg[7],
        ]),
        i32::from_ne_bytes([cmsg[8], cmsg[9], cmsg[10], cmsg[11]]),
        i32::from_ne_bytes([cmsg[12], cmsg[13], cmsg[14], cmsg[15]]),
    )
}

/// Closes an attached fd that a message should not have carried.
/// Async-signal-safe (`close` only): shared by parent and child.
fn close_attached(fd: RawFd) {
    if fd >= 0 {
        // SAFETY: `fd` is open and solely owned by this datagram.
        unsafe {
            libc::close(fd);
        }
    }
}

/// Closes fd slots fully present in a truncated datagram's RECEIVED
/// control bytes (narrowed by the claimed length: padding past it
/// decodes to stdin and must never be closed), and only when the
/// header names `SCM_RIGHTS`. Child-safe (`close` only).
fn close_truncated_fds(cmsg: &[u8; CMSG_SPACE], controllen: usize) {
    if controllen < CMSG_LEN {
        return;
    }
    let (len_field, level, kind) = oracle_cmsg_header(cmsg);
    if level != libc::SOL_SOCKET || kind != libc::SCM_RIGHTS {
        return;
    }
    let avail = controllen.min(CMSG_SPACE).saturating_sub(CMSG_HDRLEN);
    let claimed = len_field.saturating_sub(CMSG_HDRLEN);
    let slots = avail.min(claimed) / 4;
    for i in 0..slots {
        let off = CMSG_HDRLEN + 4 * i;
        let fd = i32::from_ne_bytes([cmsg[off], cmsg[off + 1], cmsg[off + 2], cmsg[off + 3]]);
        close_attached(fd);
    }
}

/// Receives one message. Stack buffers only; child-safe like
/// [`oracle_send`]. Truncation and peer-EOF fail closed (never a
/// short message to accept, never a hang): a vanished peer reports
/// `oracle-eof` — `SOCK_SEQPACKET` delivers EOF on peer close/exit
/// (tier-2 K1: `SOCK_DGRAM` never did, which hung setup failure) —
/// and installed fds on a truncated message are closed via
/// [`close_truncated_fds`], never leaked.
fn oracle_recv(sock: RawFd) -> Result<OracleDatagram, TokenError> {
    let mut cmsg = [0u8; CMSG_SPACE];
    let mut bytes = [0u8; MAX_PAYLOAD];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut msg = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: cmsg.as_mut_ptr().cast(),
        msg_controllen: CMSG_SPACE,
        msg_flags: 0,
    };
    // SAFETY: msg borrows live iov/cmsg; kernel fills them synchronously.
    let rc = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if rc < 0 {
        return Err(TokenError::Denied {
            stage: "oracle-recv",
            errno: oracle_errno(),
        });
    }
    if rc == 0 {
        return Err(TokenError::Denied {
            stage: "oracle-eof",
            errno: libc::EPROTO,
        });
    }
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        close_truncated_fds(&cmsg, msg.msg_controllen);
        return Err(TokenError::Denied {
            stage: "oracle-trunc",
            errno: libc::EPROTO,
        });
    }
    let len = usize::try_from(rc).map_err(|_| TokenError::Denied {
        stage: "oracle-recv",
        errno: libc::EPROTO,
    })?;
    let mut fd = -1;
    if msg.msg_controllen >= CMSG_LEN {
        let (len_field, level, kind) = oracle_cmsg_header(&cmsg);
        if len_field != CMSG_LEN || level != libc::SOL_SOCKET || kind != libc::SCM_RIGHTS {
            return Err(TokenError::Denied {
                stage: "oracle-cmsg",
                errno: libc::EPROTO,
            });
        }
        fd = i32::from_ne_bytes([cmsg[16], cmsg[17], cmsg[18], cmsg[19]]);
        if fd < 0 {
            return Err(TokenError::Denied {
                stage: "oracle-fd",
                errno: libc::EPROTO,
            });
        }
    }
    Ok(OracleDatagram { len, fd, bytes })
}

/// True when `dg` is exactly the 1-byte fd-less `kind`. Child-safe
/// (pure byte comparison; the caller owns any attached fd).
fn oracle_is_plain(dg: &OracleDatagram, kind: u8) -> bool {
    dg.fd < 0 && dg.len == 1 && dg.bytes[0] == kind
}

/// Validates a plain (fd-less, 1-byte) message; a stray fd is closed,
/// never leaked. Child-safe.
fn oracle_expect_plain(
    dg: &OracleDatagram,
    kind: u8,
    stage: &'static str,
) -> Result<(), TokenError> {
    if !oracle_is_plain(dg, kind) {
        close_attached(dg.fd);
        return Err(TokenError::Denied {
            stage,
            errno: libc::EPROTO,
        });
    }
    Ok(())
}

/// Folds a child `W_ERROR` message into its typed error, closing a
/// stray fd. Returns `None` for non-error messages (fd untouched, for
/// the caller's own validation). Child-safe.
fn oracle_child_error(dg: &OracleDatagram) -> Option<TokenError> {
    if dg.len != ERROR_MSG_LEN || dg.bytes[0] != W_ERROR {
        return None;
    }
    close_attached(dg.fd);
    let errno = i32::from_ne_bytes([dg.bytes[1], dg.bytes[2], dg.bytes[3], dg.bytes[4]]);
    Some(TokenError::Denied {
        stage: oracle_child_stage(dg.bytes[5]),
        errno,
    })
}

/// Takes the fd from a 1-byte `kind` + fd message; anything else
/// closes a stray fd and fails. Parent-side (the child inlines its
/// own awaits).
fn oracle_take_fd(dg: &OracleDatagram, kind: u8, stage: &'static str) -> Result<RawFd, TokenError> {
    if dg.len == 1 && dg.bytes[0] == kind && dg.fd >= 0 {
        return Ok(dg.fd);
    }
    close_attached(dg.fd);
    Err(TokenError::Denied {
        stage,
        errno: libc::EPROTO,
    })
}

/// `linux/mount.h`: set a string mount parameter (own spelling of
/// the ABI constant — same value, separate definition).
const FSCONFIG_SET_STRING: c_long = 1;
/// `linux/mount.h`: create (or reuse) the superblock.
const FSCONFIG_CMD_CREATE: c_long = 6;
/// `linux/mount.h`: close-on-exec mount fd.
const FSMOUNT_CLOEXEC: c_long = 1;
/// `linux/mount.h`: close-on-exec fs-context fd (the sole `fsopen`
/// flag; unknown flags are `EINVAL`).
const FSOPEN_CLOEXEC: c_long = 1;
/// `linux/bpf.h`: the `BPF_TOKEN_CREATE` command id.
const BPF_TOKEN_CREATE: u32 = 36;

/// Oracle delegation: the smoke lane's upstream enum-name atoms
/// (same ABI vocabulary as the product — the caller context — but
/// spelled out here, not imported).
const ORACLE_DELEGATES: [(&[u8], &[u8]); 4] = [
    (b"delegate_cmds\0", b"map_create:prog_load\0"),
    (b"delegate_maps\0", b"array:percpu_array:ringbuf\0"),
    (b"delegate_progs\0", b"kprobe\0"),
    (b"delegate_attachs\0", b"trace_uprobe_multi\0"),
];

/// The id mapping the parent writes for the oracle child
/// (`"0 65534 1"` uid and gid after `setgroups` deny): in-ns root is
/// outer nobody — the same caller context as the product.
const ORACLE_ID_MAP: &[u8] = b"0 65534 1";

/// `BPF_TOKEN_CREATE` attr (`linux/bpf.h` UAPI field order),
/// independently spelled for the oracle: same ABI, separate
/// definition.
#[repr(C)]
struct OracleTokenAttr {
    flags: u32,
    bpffs_fd: u32,
}

const _: () = assert!(size_of::<OracleTokenAttr>() == 8);

/// Opens the `bpf` fs context. Child-safe (syscall + fd check only,
/// no allocation): the oracle child calls this inside its new
/// userns, so superblock ownership pins to the mint namespace.
fn oracle_fsopen() -> Result<OwnedFd, TokenError> {
    // SAFETY: fsopen("bpf", FSOPEN_CLOEXEC) takes no out-params.
    let ret = unsafe { libc::syscall(libc::SYS_fsopen, c"bpf".as_ptr(), FSOPEN_CLOEXEC) };
    if ret < 0 {
        return Err(TokenError::Denied {
            stage: "oracle-fsopen",
            errno: oracle_errno(),
        });
    }
    // SAFETY: freshly returned owned fd (`ret >= 0` IS an fd).
    match RawFd::try_from(ret) {
        Ok(fd) => Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
        Err(_) => Err(TokenError::Denied {
            stage: "oracle-fsopen",
            errno: libc::EPROTO,
        }),
    }
}

/// Configures the fs context the oracle child opened, creates and
/// mounts the bpffs instance, and returns its root dir fd. The `fs`
/// context MUST come from the mint userns: `fsopen` pins superblock
/// ownership to the opener's namespace, and an init-ns context would
/// `EPERM` the mint (the defect shape the independence exists to
/// expose, not repeat).
fn oracle_configure(fs: &OwnedFd) -> Result<OwnedFd, TokenError> {
    for (key, value) in ORACLE_DELEGATES {
        // SAFETY: NUL-terminated key/value, copied in synchronously.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                c_long::from(fs.as_raw_fd()),
                FSCONFIG_SET_STRING,
                key.as_ptr(),
                value.as_ptr(),
                0,
            )
        };
        if rc != 0 {
            return Err(TokenError::Denied {
                stage: "oracle-fsconfig",
                errno: oracle_errno(),
            });
        }
    }
    // SAFETY: CREATE takes no key/value pointers.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            c_long::from(fs.as_raw_fd()),
            FSCONFIG_CMD_CREATE,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(TokenError::Denied {
            stage: "oracle-fsconfig-create",
            errno: oracle_errno(),
        });
    }
    // SAFETY: fsmount takes fds/flags only.
    let mnt = unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            c_long::from(fs.as_raw_fd()),
            FSMOUNT_CLOEXEC,
            0,
        )
    };
    if mnt < 0 {
        return Err(TokenError::Denied {
            stage: "oracle-fsmount",
            errno: oracle_errno(),
        });
    }
    // `BPF_TOKEN_CREATE` wants a directory fd on the bpffs instance,
    // not the mount fd itself (which it rejects with `EBADF`).
    // SAFETY: "." is NUL-terminated; O_DIRECTORY pins a directory.
    let root = unsafe {
        libc::openat(
            mnt as RawFd,
            c".".as_ptr(),
            libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    let root_errno = oracle_errno();
    // SAFETY: `mnt` is open and owned here.
    unsafe {
        libc::close(mnt as RawFd);
    }
    if root < 0 {
        return Err(TokenError::Denied {
            stage: "oracle-mount-root",
            errno: root_errno,
        });
    }
    // SAFETY: freshly returned owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(root) })
}

/// The oracle's OWN raw `BPF_TOKEN_CREATE` syscall on `dir` — NOT the
/// shared `bpf_sys::bpf` wrapper. Child-safe (syscall + errno only,
/// no allocation).
fn raw_token_create(dir: RawFd) -> Result<RawFd, i32> {
    let mut attr = OracleTokenAttr {
        flags: 0,
        bpffs_fd: dir as u32,
    };
    // SAFETY: `attr` is a live stack struct; the kernel copies the
    // attr struct in and out (the `bpf()` contract).
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            c_long::from(BPF_TOKEN_CREATE),
            (&raw mut attr).cast::<c_void>(),
            size_of::<OracleTokenAttr>() as c_long,
        )
    };
    if ret < 0 {
        return Err(oracle_errno());
    }
    // A non-negative return IS an fd; anything else fails closed.
    RawFd::try_from(ret).map_err(|_| libc::EPROTO)
}

/// Writes one id-map file for the child pid in exactly ONE `write(2)`
/// (`uid_map`/`gid_map` accept a single write total).
fn oracle_write_map(
    pid: i32,
    file: &'static str,
    content: &[u8],
    stage: &'static str,
) -> Result<(), TokenError> {
    let path = format!("/proc/{pid}/{file}");
    let cstr = CString::new(path).map_err(|_| TokenError::BadFd)?;
    // SAFETY: `O_WRONLY` open; fd owned below and closed on all paths.
    let fd = unsafe { libc::open(cstr.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(TokenError::Denied {
            stage,
            errno: oracle_errno(),
        });
    }
    // SAFETY: `content` is live; single write, then unconditional close.
    let rc = unsafe { libc::write(fd, content.as_ptr().cast::<c_void>(), content.len()) };
    let errno = oracle_errno();
    // SAFETY: `fd` is open and owned here.
    unsafe {
        libc::close(fd);
    }
    if !usize::try_from(rc).is_ok_and(|n| n == content.len()) {
        return Err(TokenError::Denied { stage, errno });
    }
    Ok(())
}

/// `SOCK_SEQPACKET` unix pair: datagram boundaries preserved,
/// `CLOEXEC` so no later exec can inherit these. `SEQPACKET` (not
/// `DGRAM`) is load-bearing: only the connection-oriented type
/// delivers EOF on peer teardown, so both directions terminate on
/// every setup-failure path (tier-2 K1).
fn oracle_socketpair() -> Result<(OwnedFd, OwnedFd), TokenError> {
    let mut pair = [0; 2];
    // SAFETY: valid out-param pair; both fds owned on success.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(TokenError::Denied {
            stage: "oracle-socket",
            errno: oracle_errno(),
        });
    }
    // SAFETY: freshly returned owned fds.
    unsafe { Ok((OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1]))) }
}

/// Reaps the oracle child (EINTR-retried). The exit status itself is
/// ignored: protocol messages are authoritative.
fn reap_child(pid: i32) -> Result<(), TokenError> {
    let mut status = 0;
    loop {
        // SAFETY: waits for the direct child above; retries on EINTR.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            return Ok(());
        }
        let errno = oracle_errno();
        if errno != libc::EINTR {
            return Err(TokenError::Denied {
                stage: "oracle-wait",
                errno,
            });
        }
    }
}

/// Child failure path: report `errno` + `E_*` stage to the parent
/// (best-effort: the parent observes EOF fail-closed anyway), then
/// exit 1. Diverging (`-> !`) so an error site can never emit a
/// report without exiting (or exit without reporting). Child-safe.
fn oracle_fail(sock: RawFd, stage: u8, errno: i32) -> ! {
    let mut msg = [0u8; ERROR_MSG_LEN];
    msg[0] = W_ERROR;
    msg[1..5].copy_from_slice(&errno.to_ne_bytes());
    msg[5] = stage;
    let _ = oracle_send(sock, &msg, -1);
    // SAFETY: terminal child exit; no cleanup runs.
    unsafe { libc::_exit(1) }
}

/// The oracle child: unshares, fsopens, and mints. Runs post-fork
/// with NO exec, so it calls ONLY async-signal-safe functions — raw
/// syscalls, stack buffers, `_exit` — never allocation, stdio, or
/// locks. `sock` is the child's socketpair end; the parent's end is
/// already closed.
fn oracle_child_main(sock: RawFd) -> ! {
    // New userns (the `BPF_TOKEN_CREATE` gate) plus a mountns (the
    // parent's fsmount is detached, never attached anywhere).
    // SAFETY: unshare takes flags only.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
        oracle_fail(sock, E_UNSHARE, oracle_errno());
    }
    // Ready: the parent now writes our id maps, then sends `g`. We
    // must not fsopen before the maps exist (unmapped ids own nothing).
    if oracle_send(sock, &[W_READY], -1).is_err() {
        // SAFETY: terminal child exit; no cleanup runs.
        unsafe { libc::_exit(1) };
    }
    let go_ok = oracle_recv(sock)
        .map(|dg| oracle_is_plain(&dg, W_GO))
        .unwrap_or(false);
    if !go_ok {
        oracle_fail(sock, E_HANDSHAKE, libc::EPROTO);
    }
    // Drop to in-ns root (= outer NOBODY under the parent's
    // "0 65534 1" maps): the minter keeps ns privilege for the mint
    // but owns no outer identity. No `setgroups`: the parent wrote
    // "deny" for us.
    // SAFETY: setgid/setuid take ids only; no syscalls intervene
    // before the errno below is captured.
    if unsafe { libc::setgid(0) } != 0 || unsafe { libc::setuid(0) } != 0 {
        oracle_fail(sock, E_DROP, oracle_errno());
    }
    // `fsopen` HERE, in the new userns: this pins superblock
    // ownership to the mint ns. An init-ns fsopen would `EPERM` the
    // mint below (the shared-defect shape — see the control test).
    let fs = match oracle_fsopen() {
        Ok(fs) => fs,
        Err(TokenError::Denied { errno, .. }) => {
            oracle_fail(sock, E_FSOPEN, errno);
        }
        Err(_) => {
            oracle_fail(sock, E_FSOPEN, libc::EPROTO);
        }
    };
    if oracle_send(sock, &[W_FS], fs.as_raw_fd()).is_err() {
        drop(fs);
        oracle_fail(sock, E_SEND_FS, libc::EPROTO);
    }
    // The parent holds its own copy now; close before minting.
    drop(fs);
    // The configured bpffs root dir fd from the parent.
    let dir = match oracle_recv(sock) {
        Ok(dg) if dg.len == 1 && dg.bytes[0] == W_DIR && dg.fd >= 0 => dg.fd,
        Ok(dg) => {
            close_attached(dg.fd);
            oracle_fail(sock, E_RECV_DIR, libc::EPROTO);
        }
        Err(_) => {
            oracle_fail(sock, E_RECV_DIR, libc::EPROTO);
        }
    };
    let token = match raw_token_create(dir) {
        Ok(token) => token,
        Err(errno) => {
            // SAFETY: `dir` is open and owned here.
            unsafe { libc::close(dir) };
            oracle_fail(sock, E_TOKEN, errno);
        }
    };
    // SAFETY: `dir` is open and owned here.
    unsafe {
        libc::close(dir);
    }
    if oracle_send(sock, &[W_TOKEN], token).is_err() {
        // SAFETY: `token` is open and owned here.
        unsafe { libc::close(token) };
        // SAFETY: terminal child exit; no cleanup runs.
        unsafe { libc::_exit(1) };
    }
    // SAFETY: `token` is open; the parent holds its own copy now.
    unsafe {
        libc::close(token);
    }
    // SAFETY: terminal child exit; no cleanup runs.
    unsafe { libc::_exit(0) };
}

/// Parent side of the oracle flow: handshake, id maps, mount the
/// child's fs context, collect the token outcome. `sock` is the
/// parent's socketpair end; `pid` the oracle child.
fn oracle_parent(sock: RawFd, pid: i32) -> Result<(), TokenError> {
    // `r`: the child unshared (or `e` if the unshare itself failed).
    let dg = oracle_recv(sock)?;
    if let Some(err) = oracle_child_error(&dg) {
        return Err(err);
    }
    oracle_expect_plain(&dg, W_READY, "oracle-ready")?;
    // Id maps: `setgroups` FIRST (`gid_map` requires "deny"), then
    // one single-write mapping each. Minimal "0 65534 1": in-ns root
    // is outer nobody.
    oracle_write_map(pid, "setgroups", b"deny", "oracle-setgroups")?;
    oracle_write_map(pid, "uid_map", ORACLE_ID_MAP, "oracle-uidmap")?;
    oracle_write_map(pid, "gid_map", ORACLE_ID_MAP, "oracle-gidmap")?;
    oracle_send(sock, &[W_GO], -1)?;
    // `f` + fs fd: configure + mount parent-side (delegate strings,
    // CREATE, fsmount, root dir fd).
    let dg = oracle_recv(sock)?;
    if let Some(err) = oracle_child_error(&dg) {
        return Err(err);
    }
    let fs_fd = oracle_take_fd(&dg, W_FS, "oracle-fs")?;
    // SAFETY: kernel-allocated fresh fd from the child, solely owned here.
    let fs = unsafe { OwnedFd::from_raw_fd(fs_fd) };
    let dir = oracle_configure(&fs)?;
    drop(fs);
    oracle_send(sock, &[W_DIR], dir.as_raw_fd())?;
    drop(dir);
    // `t` + token fd (oracle success), or `e` (the oracle's error).
    let dg = oracle_recv(sock)?;
    if let Some(err) = oracle_child_error(&dg) {
        return Err(err);
    }
    let token_fd = oracle_take_fd(&dg, W_TOKEN, "oracle-token")?;
    // The oracle token proves nothing beyond the syscall outcome —
    // close it here; oracle success never escapes as authority.
    close_attached(token_fd);
    Ok(())
}

/// Test hook for the `refused_gate_matches_live_oracle` lane body
/// (tier-2 F1): runs the independent raw oracle mint and reports its
/// outcome UNCOLLAPSED — `Ok(())` iff the raw `BPF_TOKEN_CREATE`
/// SUCCEEDED. [`confirm_mint_refused`](super::refused::confirm_mint_refused)
/// folds oracle success and oracle malfunction (fork/protocol failure
/// before the mint) into the same `None`, so the disagreement arm
/// cannot prove oracle success through it; this hook is that proof.
/// Behavior-neutral: it only exposes the existing oracle outcome to
/// integration tests — no product path calls it, no product behavior
/// changes (`Result` is already must-use: dropping the outcome
/// warns, so the silent PASS cannot creep back unnoticed).
pub fn mint_oracle_token_for_test() -> Result<(), TokenError> {
    mint_oracle_token()
}

/// Runs the independent raw oracle mint (tier-2 J1): `Ok(())` iff a
/// RAW `BPF_TOKEN_CREATE` through the independently-implemented
/// split flow SUCCEEDED (the token fd is closed inside — oracle
/// success never escapes as authority); `Err` carries the oracle's
/// own stage + errno (notably `token-create` + `EPERM` on a
/// mint-refusing kernel). Inconclusive outcomes (setup failures) are
/// ordinary errors — the caller treats every non-`token-create`-
/// `EPERM` outcome as disagreement (loud).
pub(crate) fn mint_oracle_token() -> Result<(), TokenError> {
    let (parent_end, child_end) = oracle_socketpair()?;
    // SAFETY: fork; parent runs the protocol below, child enters
    // `oracle_child_main` (async-signal-safe only) or `_exit`s.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(TokenError::Denied {
            stage: "oracle-fork",
            errno: oracle_errno(),
        });
    }
    if pid == 0 {
        drop(parent_end);
        oracle_child_main(child_end.as_raw_fd());
    }
    drop(child_end);
    let result = oracle_parent(parent_end.as_raw_fd(), pid);
    // Drop the socket BEFORE the wait: a still-blocked child observes
    // EOF and exits, so the reap below cannot hang (`SEQPACKET`
    // delivers it — tier-2 K1; `DGRAM` never did).
    drop(parent_end);
    let reaped = reap_child(pid);
    match (result, reaped) {
        (Ok(()), Ok(())) => Ok(()),
        // The protocol error is authoritative; the reap already ran.
        (Err(err), _) => Err(err),
        // Mint delivered but the child vanished unreaped: fail closed.
        (Ok(()), Err(err)) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_stage_names_cover_wire_ids() {
        for (id, name) in [
            (b'u', "oracle-unshare"),
            (b'h', "oracle-handshake"),
            (b'p', "oracle-drop"),
            (b'f', "oracle-fsopen"),
            (b's', "oracle-send-fs"),
            (b'd', "oracle-recv-dir"),
            (b't', "token-create"),
            (b'k', "oracle-send-token"),
        ] {
            assert_eq!(oracle_child_stage(id), name);
        }
        assert_eq!(oracle_child_stage(b'?'), "oracle-child");
    }

    /// The oracle wire bytes keep their literal values (lowercase by
    /// design — visibly distinct from the product's uppercase wire).
    #[test]
    fn wire_consts_match_documented_bytes() {
        assert_eq!(
            (W_READY, W_GO, W_FS, W_DIR, W_TOKEN, W_ERROR),
            (b'r', b'g', b'f', b'd', b't', b'e'),
        );
        assert_eq!(
            (
                E_UNSHARE,
                E_HANDSHAKE,
                E_DROP,
                E_FSOPEN,
                E_SEND_FS,
                E_RECV_DIR,
                E_TOKEN,
                E_SEND_TOKEN,
            ),
            (b'u', b'h', b'p', b'f', b's', b'd', b't', b'k'),
        );
    }

    /// The ABI vocabulary the oracle spells out MUST equal the
    /// product's (it IS the caller context): delegate strings, id
    /// map, mount constants, token command. Cross-checked against
    /// the product's definitions — a drift here is a context
    /// mismatch, not independence (independence is the CODE, which
    /// this module does not import). Test-only dependency: the
    /// oracle's runtime shares nothing.
    #[test]
    fn abi_vocabulary_matches_product() {
        use super::super::mint;
        assert_eq!(ORACLE_DELEGATES, mint::DELEGATES, "delegate strings");
        assert_eq!(
            ORACLE_ID_MAP,
            super::super::refused::GuestProfile::ID_MAP.as_bytes(),
            "id map"
        );
        assert_eq!(FSCONFIG_SET_STRING, mint::FSCONFIG_SET_STRING);
        assert_eq!(FSCONFIG_CMD_CREATE, mint::FSCONFIG_CMD_CREATE);
        assert_eq!(FSMOUNT_CLOEXEC, mint::FSMOUNT_CLOEXEC);
        assert_eq!(FSOPEN_CLOEXEC, mint::FSOPEN_CLOEXEC);
        assert_eq!(
            BPF_TOKEN_CREATE,
            crate::probe::bpf_sys::BPF_TOKEN_CREATE,
            "token command"
        );
    }

    /// Guards the NUL-termination contract the raw `fsconfig` syscalls
    /// rely on (key/value are passed as bare pointers).
    #[test]
    fn oracle_delegates_nul_terminated_case() {
        for (key, value) in ORACLE_DELEGATES {
            assert_eq!(key.last(), Some(&0), "delegate key NUL");
            assert_eq!(value.last(), Some(&0), "delegate value NUL");
        }
    }

    /// Wire roundtrip over the seqpacket pair (unprivileged): every plain
    /// kind, an fd-carrying message, and the error fold.
    #[test]
    fn wire_roundtrip_unprivileged_case() {
        let (a, b) = oracle_socketpair().expect("socketpair");
        for kind in [W_READY, W_GO, W_FS, W_DIR, W_TOKEN] {
            oracle_send(a.as_raw_fd(), &[kind], -1).expect("send plain");
            let dg = oracle_recv(b.as_raw_fd()).expect("recv plain");
            assert!(oracle_is_plain(&dg, kind), "kind {kind} roundtrip");
            assert_eq!(dg.fd, -1, "plain message carries no fd");
        }
        // Fd-carrying message: open /dev/null, send, receive, verify live.
        // SAFETY: read-only probe fd; both copies closed below.
        let probe = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
        assert!(probe >= 0, "open /dev/null");
        oracle_send(a.as_raw_fd(), &[W_TOKEN], probe).expect("send fd");
        // SAFETY: original owned here, closed immediately.
        unsafe {
            libc::close(probe);
        }
        let dg = oracle_recv(b.as_raw_fd()).expect("recv fd");
        let got = oracle_take_fd(&dg, W_TOKEN, "test").expect("take fd");
        assert!(got >= 0, "received fd");
        // SAFETY: `got` is open; flag query only.
        assert!(
            unsafe { libc::fcntl(got, libc::F_GETFD) } >= 0,
            "received fd is live"
        );
        close_attached(got);
        // Error fold: EPERM at the mint stage.
        let mut msg = [0u8; ERROR_MSG_LEN];
        msg[0] = W_ERROR;
        msg[1..5].copy_from_slice(&libc::EPERM.to_ne_bytes());
        msg[5] = E_TOKEN;
        oracle_send(a.as_raw_fd(), &msg, -1).expect("send error");
        let dg = oracle_recv(b.as_raw_fd()).expect("recv error");
        let err = oracle_child_error(&dg).expect("must fold");
        assert!(
            matches!(err, TokenError::Denied { stage: "token-create", errno } if errno == libc::EPERM),
            "mint EPERM fold, got {err}"
        );
        // And a non-error message folds to None.
        oracle_send(a.as_raw_fd(), &[W_READY], -1).expect("send plain");
        let dg = oracle_recv(b.as_raw_fd()).expect("recv plain");
        assert!(oracle_child_error(&dg).is_none());
    }

    /// Mismatched-ns mint child (mechanism control): unshares, takes
    /// the parent's maps + go, drops, and mints on the INHERITED
    /// init-ns `dir` fd. Reports `W_ERROR` + errno + `b'm'` (mint
    /// outcome; errno 0 = unexpected success) or `b's'` (setup
    /// failure). Post-fork: raw syscalls only.
    fn control_child_main(sock: RawFd, dir: RawFd) -> ! {
        fn report(sock: RawFd, mint: bool, errno: i32) -> ! {
            let mut msg = [0u8; ERROR_MSG_LEN];
            msg[0] = W_ERROR;
            msg[1..5].copy_from_slice(&errno.to_ne_bytes());
            msg[5] = if mint { b'm' } else { b's' };
            let _ = oracle_send(sock, &msg, -1);
            // SAFETY: terminal child exit; no cleanup runs.
            unsafe { libc::_exit(0) }
        }
        // SAFETY: unshare takes flags only.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
            report(sock, false, oracle_errno());
        }
        if oracle_send(sock, &[W_READY], -1).is_err() {
            // SAFETY: terminal child exit; no cleanup runs.
            unsafe { libc::_exit(1) };
        }
        let go_ok = oracle_recv(sock)
            .map(|dg| oracle_is_plain(&dg, W_GO))
            .unwrap_or(false);
        if !go_ok {
            report(sock, false, libc::EPROTO);
        }
        // SAFETY: setgid/setuid take ids only.
        if unsafe { libc::setgid(0) } != 0 || unsafe { libc::setuid(0) } != 0 {
            report(sock, false, oracle_errno());
        }
        match raw_token_create(dir) {
            Ok(fd) => {
                // SAFETY: `fd` is open and owned here.
                unsafe { libc::close(fd) };
                report(sock, true, 0);
            }
            Err(errno) => report(sock, true, errno),
        }
    }

    /// Tier-2 J1 mechanism control (root-only): a bpffs instance whose
    /// owner namespace DIFFERS from the minter's namespace draws
    /// `EPERM` — the exact shared-defect shape the finding cites
    /// (Linux checks the namespaces BEFORE the delegation masks).
    /// Init-ns `fsopen` + full delegation configure (the ORACLE's own
    /// pieces, deliberately mis-namespaced), then a child-userns
    /// minter (same maps/drop as the oracle) issues the raw mint. On
    /// a mint-capable host this is the CONTRAST that proves
    /// independence: the correct-ns mint SUCCEEDS there while this
    /// mis-namespaced mint draws `EPERM` — so an ns-plumbing defect
    /// in EITHER mint path cannot confirm a skip (the other path
    /// disagrees). `EPERM` passes; `EINVAL` (unknown command —
    /// incapable kernel, lenient path) and unprivileged/fsopen
    /// failures SKIP honestly; anything else fails.
    #[test]
    fn ns_mismatch_mint_draws_eperm_control_case() {
        // SAFETY: idempotent getter.
        if unsafe { libc::geteuid() } != 0 {
            println!("SKIP: ns-mismatch control needs euid == 0");
            return;
        }
        let fs = match oracle_fsopen() {
            Ok(fs) => fs,
            Err(err) => {
                println!("SKIP: oracle fsopen unavailable ({err})");
                return;
            }
        };
        let dir = match oracle_configure(&fs) {
            Ok(dir) => dir,
            Err(TokenError::Denied { errno, .. }) if errno == libc::EINVAL => {
                println!("SKIP: kernel lacks delegation (strict fsconfig EINVAL)");
                return;
            }
            Err(err) => panic!("control configure failed dishonestly: {err}"),
        };
        drop(fs);
        let (a, b) = oracle_socketpair().expect("control socketpair");
        // SAFETY: fork; parent runs the control protocol, child
        // enters `control_child_main` or `_exit`s.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "control fork");
        if pid == 0 {
            drop(a);
            control_child_main(b.as_raw_fd(), dir.as_raw_fd());
        }
        drop(b);
        // Ready (or an early child setup error).
        let dg = oracle_recv(a.as_raw_fd()).expect("control ready");
        if let Some(err) = oracle_child_error(&dg) {
            panic!("control child setup failed: {err}");
        }
        oracle_expect_plain(&dg, W_READY, "control-ready").expect("control ready");
        oracle_write_map(pid, "setgroups", b"deny", "control-setgroups").expect("control maps");
        oracle_write_map(pid, "uid_map", ORACLE_ID_MAP, "control-uidmap").expect("control maps");
        oracle_write_map(pid, "gid_map", ORACLE_ID_MAP, "control-gidmap").expect("control maps");
        oracle_send(a.as_raw_fd(), &[W_GO], -1).expect("control go");
        // The mint outcome.
        let dg = oracle_recv(a.as_raw_fd()).expect("control result");
        drop(a);
        reap_child(pid).expect("control reap");
        assert_eq!(dg.len, ERROR_MSG_LEN, "control result shape");
        assert_eq!(dg.bytes[0], W_ERROR, "control result kind");
        close_attached(dg.fd);
        let errno = i32::from_ne_bytes([dg.bytes[1], dg.bytes[2], dg.bytes[3], dg.bytes[4]]);
        match (dg.bytes[5], errno) {
            (b'm', e) if e == libc::EPERM => {
                println!("ns-mismatch control: mis-namespaced mint drew EPERM");
            }
            (b'm', e) if e == libc::EINVAL => {
                println!("SKIP: BPF_TOKEN_CREATE unknown (incapable kernel)");
            }
            (b'm', e) => panic!("mis-namespaced mint drew errno {e}, want EPERM"),
            (b's', e) => panic!("control child setup failed (errno {e})"),
            (s, e) => panic!("control result shape (stage {s}, errno {e})"),
        }
        drop(dir);
    }

    /// Tier-2 J1, live: the independent oracle path reaches the raw
    /// mint syscall (root-only). Capable host: `Ok(())` (the raw mint
    /// SUCCEEDS — the disagreement arm's live half); mint-refusing
    /// kernel: `token-create EPERM`; incapable kernel: SKIP. Any
    /// oracle SETUP failure fails (the oracle must traverse to the
    /// mint, not error on the way).
    #[test]
    fn oracle_reaches_token_create_live_case() {
        // SAFETY: idempotent getter.
        if unsafe { libc::geteuid() } != 0 {
            println!("SKIP: oracle traversal proof needs euid == 0");
            return;
        }
        match mint_oracle_token() {
            Ok(()) => println!("oracle minted (mint-capable host)"),
            Err(TokenError::Denied { stage, errno })
                if stage == "token-create" && errno == libc::EPERM =>
            {
                println!("oracle refused (mint-refusing kernel)");
            }
            Err(TokenError::Denied { stage, errno })
                if errno == libc::EINVAL
                    && (stage == "token-create" || stage == "oracle-fsconfig") =>
            {
                println!("SKIP: kernel lacks token support ({stage} EINVAL)");
            }
            Err(err) => panic!("oracle failed before the mint: {err}"),
        }
    }

    /// Upper bound for a peer-teardown observation: `SEQPACKET` EOF
    /// delivery is immediate (no scheduler dependency beyond wakeup),
    /// so seconds of grace can only expire on a regressed transport.
    const TEARDOWN_DEADLINE_MS: u64 = 10_000;

    /// Reaps `pid`, polling `WNOHANG` until `TEARDOWN_DEADLINE_MS`.
    /// Returns the exit code on a clean exit; `SIGKILL`s + panics on
    /// deadline expiry (the hang tier-2 K1 reported).
    fn reap_bounded(pid: i32, what: &str) -> i32 {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let budget = Duration::from_millis(TEARDOWN_DEADLINE_MS);
        loop {
            let mut status = 0;
            // SAFETY: waits for the direct child above; `WNOHANG`
            // only polls.
            let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if rc == pid {
                if libc::WIFEXITED(status) {
                    println!("{what}: child exited in {}ms", start.elapsed().as_millis());
                    return libc::WEXITSTATUS(status);
                }
                panic!("{what}: child died by signal, want a clean exit");
            }
            if rc < 0 {
                let errno = oracle_errno();
                assert_eq!(errno, libc::EINTR, "{what}: waitpid failed ({errno})");
            }
            if start.elapsed() > budget {
                // SAFETY: `pid` is our live child; `SIGKILL` ends the
                // regressed hang, then the blocking reap below.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                let mut status = 0;
                // SAFETY: reaps the killed child above.
                unsafe {
                    libc::waitpid(pid, &mut status, 0);
                }
                panic!("{what}: child still alive after {TEARDOWN_DEADLINE_MS}ms (K1 hang)");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Tier-2 K1, child direction (unprivileged): the exact
    /// setup-failure interleaving — the REAL oracle child sends
    /// `READY`, the parent closes its socket WITHOUT writing the id
    /// maps or answering `GO` (the id-map-write-failure shape), and
    /// the child must still terminate. On the regressed `DGRAM`
    /// transport the child stays blocked in `recvmsg` forever (no
    /// EOF) and this test fails at the deadline; on `SEQPACKET` the
    /// child observes EOF and `_exit(1)`s via the handshake error
    /// path. The child runs the real `oracle_child_main` (real
    /// `unshare`, which needs no privilege): where the sandbox
    /// denies userns creation the child reports `W_ERROR` instead of
    /// `READY` and still exits — also accepted.
    #[test]
    fn setup_failure_close_terminates_child_case() {
        let (parent_end, child_end) = oracle_socketpair().expect("socketpair");
        // SAFETY: fork; parent runs the close-before-maps protocol,
        // child enters the real `oracle_child_main` or `_exit`s.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            drop(parent_end);
            oracle_child_main(child_end.as_raw_fd());
        }
        drop(child_end);
        let dg = oracle_recv(parent_end.as_raw_fd()).expect("first message arrives");
        let ready = oracle_is_plain(&dg, W_READY);
        let early_error =
            dg.len == ERROR_MSG_LEN && dg.bytes[0] == W_ERROR && dg.bytes[5] == E_UNSHARE;
        close_attached(dg.fd);
        assert!(
            ready || early_error,
            "first message must be READY or an unshare error"
        );
        // The setup failure: close WITHOUT maps, WITHOUT `GO`.
        let start = std::time::Instant::now();
        drop(parent_end);
        let code = reap_bounded(pid, "setup-failure close");
        println!(
            "setup-failure close: parent close to child exit {}ms",
            start.elapsed().as_millis()
        );
        if ready {
            // EOF in the `GO` await → handshake error → `_exit(1)`:
            // the mechanism, not just termination.
            assert_eq!(
                code, 1,
                "READY child must exit 1 via the EOF handshake error"
            );
        }
    }

    /// Tier-2 K1, parent direction (unprivileged): a child that exits
    /// before sending its next message must not leave the parent
    /// blocked. The stub sends `READY` then `_exit(0)`s at once; the
    /// parent's first `oracle_recv` drains `READY`, and the second —
    /// guarded by `poll` so a regressed transport fails at the
    /// deadline instead of hanging the suite — must report
    /// `oracle-eof`, never block. On `DGRAM` the poll expires (no
    /// EOF is ever delivered) and the test fails.
    #[test]
    fn early_child_exit_terminates_parent_case() {
        let (parent_end, child_end) = oracle_socketpair().expect("socketpair");
        // SAFETY: fork; parent runs the two-recv protocol, child
        // sends READY and exits at once.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            drop(parent_end);
            let _ = oracle_send(child_end.as_raw_fd(), &[W_READY], -1);
            // SAFETY: terminal child exit; no cleanup runs.
            unsafe { libc::_exit(0) };
        }
        drop(child_end);
        let dg = oracle_recv(parent_end.as_raw_fd()).expect("READY arrives");
        oracle_expect_plain(&dg, W_READY, "test-ready").expect("READY well-formed");
        // The child already exited; EOF must be observable now. The
        // poll bounds the proof: a transport that never delivers EOF
        // fails here instead of hanging inside `oracle_recv`.
        let mut pfd = libc::pollfd {
            fd: parent_end.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a live single-entry array; the timeout
        // bounds the wait.
        let ready = unsafe { libc::poll(&mut pfd, 1, TEARDOWN_DEADLINE_MS as i32) };
        assert!(
            ready > 0,
            "parent must observe child teardown within {TEARDOWN_DEADLINE_MS}ms (K1 hang)"
        );
        let start = std::time::Instant::now();
        let err = oracle_recv(parent_end.as_raw_fd()).expect_err("post-exit recv must fail");
        println!(
            "early child exit: parent EOF observed in {}ms",
            start.elapsed().as_micros() as f64 / 1000.0
        );
        assert!(
            matches!(
                err,
                TokenError::Denied {
                    stage: "oracle-eof",
                    ..
                }
            ),
            "post-exit recv must be oracle-eof, got {err}"
        );
        reap_child(pid).expect("reap stub");
    }
}
