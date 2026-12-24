// SPDX-License-Identifier: GPL-3.0-or-later
//! Attaches loaded programs to kernel functions.

use crate::fd::OwnedFd;
use crate::probe::bpf_sys::{
    BPF_LINK_CREATE, BPF_RAW_TRACEPOINT_OPEN, BPF_TRACE_FENTRY, BPF_TRACE_FEXIT,
    BPF_TRACE_FSESSION, BPF_TRACE_KPROBE_MULTI, BPF_TRACE_KPROBE_SESSION, LinkKprobeMulti,
    LinkTracing, RawTracepointOpen, bpf, fd_or_errno,
};
use core::ffi::c_void;
use std::ffi::CString;
use std::os::fd::RawFd;

/// Why a program was not attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachError {
    /// The request makes no sense; the kernel was not asked.
    Rejected {
        /// What is wrong with it.
        reason: String,
    },
    /// The kernel refused the link.
    LinkFailed {
        /// Which kind of link.
        stage: String,
        /// Kernel errno.
        errno: i32,
    },
}

impl std::fmt::Display for AttachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected { reason } => write!(f, "attach rejected: {reason}"),
            Self::LinkFailed { stage, errno } => {
                write!(f, "link create failed at {stage}: errno {errno}")
            }
        }
    }
}

impl std::error::Error for AttachError {}

/// An attached program. Dropping it detaches the program.
#[derive(Debug)]
pub struct OwnedLink(pub(crate) OwnedFd);

impl OwnedLink {
    /// Borrows the link fd without transferring ownership.
    pub fn as_raw_fd(&self) -> i32 {
        self.0.as_raw_fd()
    }
}

/// Attaches one tracing program to the function that it was loaded for.
/// `attach_type` is the one of the load: `FENTRY`, `FEXIT` or `FSESSION`.
pub fn attach_tracing(prog_fd: &OwnedFd, attach_type: u32) -> Result<OwnedLink, AttachError> {
    let attr = tracing_link_attr(prog_fd.as_raw_fd(), attach_type)?;
    tracing_link(attr)
        .map(OwnedLink)
        .map_err(|errno| AttachError::LinkFailed {
            stage: "tracing_link".to_owned(),
            errno,
        })
}

/// The kernel takes the function from the loaded program, so there is no BTF
/// id here: an explicit one fails with `EINVAL`.
fn tracing_link_attr(prog_fd: RawFd, attach_type: u32) -> Result<LinkTracing, AttachError> {
    if ![BPF_TRACE_FSESSION, BPF_TRACE_FENTRY, BPF_TRACE_FEXIT].contains(&attach_type) {
        return Err(AttachError::Rejected {
            reason: format!("not an attach type of a tracing program: {attach_type}"),
        });
    }
    Ok(LinkTracing {
        prog_fd: prog_fd as u32,
        target_fd: 0,
        attach_type,
        flags: 0,
        target_btf_id: 0,
        pad: 0,
        cookie: 0,
        tail: [0; 4],
    })
}

/// The attr that links a program of the kprobe kind to functions. The result
/// holds the addresses of `syms` and `cookies`, not their lifetime.
fn kprobe_link_attr(
    prog_fd: RawFd,
    attach_type: u32,
    syms: &[*const libc::c_char],
    cookies: Option<&[u64]>,
) -> LinkKprobeMulti {
    LinkKprobeMulti {
        prog_fd: prog_fd as u32,
        target_fd: 0,
        attach_type,
        link_flags: 0,
        flags: 0,
        cnt: syms.len() as u32,
        syms: syms.as_ptr() as u64,
        addrs: 0,
        cookies: cookies.map_or(0, |cookies| cookies.as_ptr() as u64),
    }
}

/// Attaches one program of the kprobe kind to the kernel function `symbol`,
/// at its start (`BPF_TRACE_KPROBE_MULTI`) or at start and end
/// (`BPF_TRACE_KPROBE_SESSION`). The program must be loaded for the same type.
pub(crate) fn attach_kprobe(
    prog_fd: &OwnedFd,
    attach_type: u32,
    symbol: &str,
) -> Result<OwnedLink, AttachError> {
    kprobe_link(prog_fd, attach_type, &[symbol], None)
}

/// The same for many functions with one link, which is as fast as for one of
/// them. The program gets the number of its function as the attach cookie. The
/// kernel attaches all of them or none.
pub(crate) fn attach_session_to_all(
    prog_fd: &OwnedFd,
    symbols: &[&str],
    cookies: &[u64],
) -> Result<OwnedLink, AttachError> {
    if symbols.is_empty() || symbols.len() != cookies.len() {
        return Err(AttachError::Rejected {
            reason: format!("{} functions, {} cookies", symbols.len(), cookies.len()),
        });
    }
    kprobe_link(prog_fd, BPF_TRACE_KPROBE_SESSION, symbols, Some(cookies))
}

fn kprobe_link(
    prog_fd: &OwnedFd,
    attach_type: u32,
    symbols: &[&str],
    cookies: Option<&[u64]>,
) -> Result<OwnedLink, AttachError> {
    if attach_type != BPF_TRACE_KPROBE_MULTI && attach_type != BPF_TRACE_KPROBE_SESSION {
        return Err(AttachError::Rejected {
            reason: format!("not an attach type of the kprobe kind: {attach_type}"),
        });
    }
    let name = |symbol: &&str| {
        CString::new(*symbol)
            .ok()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| AttachError::Rejected {
                reason: format!("not a function name: {symbol:?}"),
            })
    };
    let names = symbols.iter().map(name).collect::<Result<Vec<_>, _>>()?;
    let syms: Vec<_> = names.iter().map(|name| name.as_ptr()).collect();
    let mut attr = kprobe_link_attr(prog_fd.as_raw_fd(), attach_type, &syms, cookies);
    // SAFETY: attr, the pointer array, the names and the cookies outlive the
    // syscall.
    let ret = unsafe {
        bpf(
            BPF_LINK_CREATE,
            (&raw mut attr).cast::<c_void>(),
            size_of::<LinkKprobeMulti>() as u32,
        )
    };
    match fd_or_errno(ret) {
        Ok(fd) => Ok(OwnedLink(fd)),
        Err(errno) => Err(AttachError::LinkFailed {
            stage: "kprobe_link".to_owned(),
            errno,
        }),
    }
}

/// Links one tracing program, on every kernel that has such programs.
///
/// Linux takes them in `LINK_CREATE` only since 5.19. Older ones have
/// `RAW_TRACEPOINT_OPEN` without a name for it, which ends in the same
/// attach function and gives the same kind of link.
fn tracing_link(mut attr: LinkTracing) -> Result<OwnedFd, i32> {
    let mut raw = RawTracepointOpen {
        name: 0,
        prog_fd: attr.prog_fd,
        pad: 0,
    };
    link_or_raw_open(
        || {
            // SAFETY: attr outlives the syscall; no pointees.
            fd_or_errno(unsafe {
                bpf(
                    BPF_LINK_CREATE,
                    (&raw mut attr).cast::<c_void>(),
                    size_of::<LinkTracing>() as u32,
                )
            })
        },
        || {
            // SAFETY: raw outlives the syscall; a null name is allowed.
            fd_or_errno(unsafe {
                bpf(
                    BPF_RAW_TRACEPOINT_OPEN,
                    (&raw mut raw).cast::<c_void>(),
                    size_of::<RawTracepointOpen>() as u32,
                )
            })
        },
    )
}

/// `link`, or `raw_open` when the kernel answers `EINVAL`. That can have
/// other reasons too; then `raw_open` fails as well, and its error counts.
fn link_or_raw_open(
    link: impl FnOnce() -> Result<OwnedFd, i32>,
    raw_open: impl FnOnce() -> Result<OwnedFd, i32>,
) -> Result<OwnedFd, i32> {
    match link() {
        Err(libc::EINVAL) => raw_open(),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    /// A borrowed-then-owned /dev/null fd: never a real prog fd, but the
    /// rejection paths below return before any syscall reads it.
    fn null_fd() -> super::OwnedFd {
        // SAFETY: read-only probe fd, solely owned from here.
        let raw = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
        assert!(raw >= 0, "open /dev/null");
        // SAFETY: `raw` is open and solely owned from here.
        unsafe { super::OwnedFd::from_raw_fd(raw) }
    }

    #[test]
    fn old_kernels_attach_with_the_older_command() {
        // Linux before 5.19 answers EINVAL to LINK_CREATE for tracing
        // programs. Only that answer leads to the older command, and its
        // own error is the one to report.
        let fd = || Ok(null_fd());
        let never = || -> Result<super::OwnedFd, i32> { panic!("must not be called") };
        assert!(super::link_or_raw_open(fd, never).is_ok());
        assert!(super::link_or_raw_open(|| Err(libc::EINVAL), fd).is_ok());
        assert_eq!(
            super::link_or_raw_open(|| Err(libc::EPERM), never).err(),
            Some(libc::EPERM)
        );
        assert_eq!(
            super::link_or_raw_open(|| Err(libc::EINVAL), || Err(libc::EBUSY)).err(),
            Some(libc::EBUSY)
        );
    }

    #[test]
    fn tracing_link_attr_has_the_layout_of_the_kernel() {
        for kind in [
            super::BPF_TRACE_FENTRY,
            super::BPF_TRACE_FEXIT,
            super::BPF_TRACE_FSESSION,
        ] {
            let attr = super::tracing_link_attr(99, kind).expect("a tracing attach type");
            assert_eq!((attr.prog_fd, attr.target_fd), (99, 0));
            assert_eq!((attr.attach_type, attr.flags), (kind, 0));
            assert_eq!((attr.target_btf_id, attr.cookie), (0, 0));
            assert_eq!(attr.tail, [0; 4]);
        }
        assert_eq!(size_of::<super::LinkTracing>(), 64);
        // 26 is a program type.
        let err = super::attach_tracing(&null_fd(), 26).expect_err("must refuse");
        assert!(matches!(err, super::AttachError::Rejected { .. }), "{err}");
    }

    #[test]
    fn kprobe_link_attr_names_one_function_at_its_start() {
        let name = c"crypto_skcipher_encrypt";
        let syms = [name.as_ptr()];
        let attr = super::kprobe_link_attr(9, super::BPF_TRACE_KPROBE_SESSION, &syms, None);
        // The layout is fixed by `linux/bpf.h`: 16 bytes, then `kprobe_multi`.
        assert_eq!(std::mem::offset_of!(super::LinkKprobeMulti, flags), 16);
        assert_eq!(std::mem::offset_of!(super::LinkKprobeMulti, cnt), 20);
        assert_eq!(std::mem::offset_of!(super::LinkKprobeMulti, syms), 24);
        assert_eq!(std::mem::offset_of!(super::LinkKprobeMulti, addrs), 32);
        assert_eq!(std::mem::offset_of!(super::LinkKprobeMulti, cookies), 40);
        assert_eq!((attr.prog_fd, attr.target_fd, attr.link_flags), (9, 0, 0));
        assert_eq!((attr.attach_type, attr.flags, attr.cnt), (56, 0, 1));
        assert_eq!(attr.syms, syms.as_ptr() as u64);
        assert_eq!((attr.addrs, attr.cookies), (0, 0));
        let cookies = [7];
        let attr = super::kprobe_link_attr(9, 56, &syms, Some(&cookies));
        assert_eq!(attr.cookies, cookies.as_ptr() as u64);
    }

    #[test]
    fn kprobe_attach_refuses_mistakes_before_the_kernel_sees_them() {
        let fd = null_fd();
        for (kind, name) in [
            (super::BPF_TRACE_FEXIT, "crypto_skcipher_encrypt"),
            (super::BPF_TRACE_KPROBE_MULTI, ""),
            (super::BPF_TRACE_KPROBE_MULTI, "a\0b"),
        ] {
            let err = super::attach_kprobe(&fd, kind, name).expect_err("must refuse");
            assert!(matches!(err, super::AttachError::Rejected { .. }), "{err}");
        }
        for (names, cookies) in [(&["md5"][..], &[][..]), (&[], &[])] {
            let err = super::attach_session_to_all(&fd, names, cookies).expect_err("must refuse");
            assert!(matches!(err, super::AttachError::Rejected { .. }), "{err}");
        }
    }
}
