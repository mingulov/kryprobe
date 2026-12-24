// SPDX-License-Identifier: GPL-3.0-or-later
//! File-capability xattr I/O behind the privilege seam (K5 Task 5).
//!
//! The CLI's `token mint|status` verbs need `security.capability`
//! reads/writes, but ADR-0002 Rule B forbids `libc::setxattr`/
//! `getxattr` call sites outside this crate — so the two syscalls live
//! here and the CLI calls these wrappers. Errors are raw errnos (the
//! [`crate::probe::bpf_sys`] idiom); callers render them.

use std::ffi::CString;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// The file-capability xattr name.
const XATTR_NAME: &str = "security.capability";

/// Last thread-local errno, `EIO` when unreadable (the `bpf_sys`
/// fallback precedent).
fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn validate_mint_metadata(metadata: &std::fs::Metadata) -> Result<(), &'static str> {
    if !metadata.is_file() {
        return Err("target must be a regular file");
    }
    if metadata.uid() != 0 {
        return Err("target must be owned by root");
    }
    if metadata.mode() & 0o022 != 0 {
        return Err("target must not be group- or world-writable");
    }
    if metadata.mode() & 0o111 == 0 {
        return Err("target must be executable");
    }
    Ok(())
}

fn try_lock_mint_file(file: &std::fs::File) -> std::io::Result<()> {
    // SAFETY: the descriptor is live for the call.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The held mint lock; dropping it unlocks.
///
/// The unlock is explicit because `flock` belongs to the open file
/// description, not the descriptor: a child that another thread has
/// forked but not yet `exec`ed shares it, and would otherwise keep the
/// lock past the end of the mint.
#[derive(Debug)]
pub struct MintLock(std::fs::File);

impl MintLock {
    /// Metadata of the open lock file, for alias checks.
    pub fn metadata(&self) -> std::io::Result<std::fs::Metadata> {
        self.0.metadata()
    }
}

impl Drop for MintLock {
    fn drop(&mut self) {
        // SAFETY: the descriptor is live until this drop returns.
        // Nothing to do on failure: closing it is the fallback.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn open_private_mint_lock(path: &Path) -> std::io::Result<MintLock> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: `geteuid` has no pointer arguments or side effects.
    let effective_uid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != effective_uid || metadata.mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "mint lock must be an owned private regular file",
        ));
    }
    // A restrictive umask can create mode 000; the owner still needs
    // to open the private lock on the next mint.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    try_lock_mint_file(&file)?;
    Ok(MintLock(file))
}

/// A target opened and checked for a file-capability grant. Its fd is
/// kept alive through the grant, so a later pathname swap cannot change
/// which inode receives the xattr.
#[derive(Debug)]
pub struct MintTarget {
    file: std::fs::File,
    identity: (u64, u64),
}

/// Opening or validating a mint target failed.
#[derive(Debug)]
pub enum MintTargetError {
    /// The target could not be opened or inspected.
    Io(std::io::Error),
    /// Its owner, type or permissions are unsafe.
    Unsafe(&'static str),
}

impl std::fmt::Display for MintTargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::Unsafe(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for MintTargetError {}

/// Resolve a directory whose complete parent chain is root-owned and
/// not group- or world-writable. This prevents unprivileged pathname
/// replacement around a mint or receipt commit.
pub fn checked_mint_directory(path: &Path) -> Result<std::path::PathBuf, MintTargetError> {
    let resolved = std::fs::canonicalize(path).map_err(MintTargetError::Io)?;
    for dir in resolved.ancestors() {
        let metadata = std::fs::metadata(dir).map_err(MintTargetError::Io)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(MintTargetError::Unsafe(
                "directory chain must be root-owned and not group- or world-writable",
            ));
        }
    }
    Ok(resolved)
}

/// Open a root-owned, non-writable regular target without following the
/// final symlink. Nonblocking open prevents a FIFO from hanging the mint.
pub fn open_mint_target(target: &Path) -> Result<MintTarget, MintTargetError> {
    let name = target
        .file_name()
        .ok_or(MintTargetError::Unsafe("target needs a file name"))?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let target = checked_mint_directory(parent)?.join(name);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&target)
        .map_err(MintTargetError::Io)?;
    let metadata = file.metadata().map_err(MintTargetError::Io)?;
    validate_mint_metadata(&metadata).map_err(MintTargetError::Unsafe)?;
    Ok(MintTarget {
        file,
        identity: (metadata.dev(), metadata.ino()),
    })
}

/// Serialize KryProbe mints using a private root-owned lock in `/run`.
/// The returned guard holds the advisory lock until it is dropped.
pub fn acquire_mint_lock() -> Result<MintLock, MintTargetError> {
    let root = checked_mint_directory(Path::new("/run"))?;
    let lock =
        open_private_mint_lock(&root.join("kryprobe-mint.lock")).map_err(MintTargetError::Io)?;
    if lock.metadata().map_err(MintTargetError::Io)?.uid() != 0 {
        return Err(MintTargetError::Unsafe("mint lock must be root-owned"));
    }
    Ok(lock)
}

impl MintTarget {
    /// Device and inode of the checked target, for alias checks.
    pub fn identity(&self) -> (u64, u64) {
        self.identity
    }

    /// Read the previous capability xattr for a possible rollback.
    pub fn previous_caps(&self) -> Result<Option<Vec<u8>>, i32> {
        let name = CString::new(XATTR_NAME).expect("static name has no NUL");
        // SAFETY: the descriptor and static name remain live during the call.
        let size = unsafe {
            libc::fgetxattr(
                self.file.as_raw_fd(),
                name.as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        if size < 0 {
            let errno = last_errno();
            return if errno == libc::ENODATA {
                Ok(None)
            } else {
                Err(errno)
            };
        }
        let mut bytes = vec![0u8; size as usize];
        // SAFETY: `bytes` is writable for its reported length.
        let got = unsafe {
            libc::fgetxattr(
                self.file.as_raw_fd(),
                name.as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        if got < 0 {
            return Err(last_errno());
        }
        bytes.truncate(got as usize);
        Ok(Some(bytes))
    }

    /// Set capability bytes on the same checked fd.
    pub fn set_caps(&self, value: &[u8]) -> Result<(), i32> {
        let name = CString::new(XATTR_NAME).expect("static name has no NUL");
        // SAFETY: fd, name and value remain live during the call.
        let ret = unsafe {
            libc::fsetxattr(
                self.file.as_raw_fd(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if ret == 0 { Ok(()) } else { Err(last_errno()) }
    }

    /// Restore the xattr observed before a failed receipt commit.
    pub fn restore_caps(&self, previous: Option<&[u8]>) -> Result<(), i32> {
        if let Some(value) = previous {
            return self.set_caps(value);
        }
        let name = CString::new(XATTR_NAME).expect("static name has no NUL");
        // SAFETY: fd and name remain live during the call.
        let ret = unsafe { libc::fremovexattr(self.file.as_raw_fd(), name.as_ptr()) };
        if ret == 0 {
            Ok(())
        } else {
            let errno = last_errno();
            if errno == libc::ENODATA {
                Ok(())
            } else {
                Err(errno)
            }
        }
    }
}

/// Writes the `security.capability` xattr (create-or-replace). A `NUL`
/// byte in the path fails with `EINVAL` before any syscall. Opens
/// `O_NOFOLLOW` and writes via the fd (L-SEC-03): a symlink target
/// fails `ELOOP` instead of writing through the link, with no
/// path-swap TOCTOU between open and write.
pub fn set_capability_xattr(target: &Path, value: &[u8]) -> Result<(), i32> {
    let c_path = CString::new(target.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let c_name = CString::new(XATTR_NAME).expect("static name has no NUL");
    // SAFETY: path borrow is live for the call.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: fd is open (checked above); the value borrow is live.
    let ret = unsafe {
        libc::fsetxattr(
            fd,
            c_name.as_ptr(),
            value.as_ptr().cast::<core::ffi::c_void>(),
            value.len(),
            0,
        )
    };
    let errno = last_errno();
    // SAFETY: fd came from the `open` above; single close.
    unsafe {
        libc::close(fd);
    }
    if ret == 0 { Ok(()) } else { Err(errno) }
}

/// Reads one `security.capability` value: size probe, then the read.
/// A `NUL` byte in the path fails with `EINVAL` before any syscall.
pub fn get_capability_xattr(target: &Path) -> Result<Vec<u8>, i32> {
    let c_path = CString::new(target.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let c_name = CString::new(XATTR_NAME).expect("static name has no NUL");
    // SAFETY: null value + 0 size probes the length (documented
    // `getxattr` behavior); the second call borrows a live buffer.
    let size = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            std::ptr::null_mut::<core::ffi::c_void>(),
            0,
        )
    };
    if size < 0 {
        return Err(last_errno());
    }
    let mut buf = vec![0u8; size as usize];
    let got = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            buf.as_mut_ptr().cast::<core::ffi::c_void>(),
            buf.len(),
        )
    };
    if got < 0 {
        return Err(last_errno());
    }
    buf.truncate(got as usize);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_target_must_be_root_owned_regular_and_not_group_or_world_writable() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let scratch = kryprobe_testkit::TempDir::named("mint-target-mode").unwrap();
        let file = scratch.path().join("writable");
        std::fs::write(&file, b"fixture").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(validate_mint_metadata(&std::fs::metadata(&file).unwrap()).is_err());
        assert!(validate_mint_metadata(&std::fs::metadata(scratch.path()).unwrap()).is_err());
        let non_executable = std::fs::metadata("/etc/passwd").unwrap();
        if non_executable.uid() == 0 && non_executable.mode() & 0o111 == 0 {
            assert!(validate_mint_metadata(&non_executable).is_err());
        }
        let trusted = std::fs::metadata("/bin/true").unwrap();
        if trusted.uid() == 0 && trusted.mode() & 0o022 == 0 {
            assert!(validate_mint_metadata(&trusted).is_ok());
            let resolved = std::fs::canonicalize("/bin/true").unwrap();
            let opened = open_mint_target(&resolved).unwrap();
            assert_eq!(opened.identity(), (trusted.dev(), trusted.ino()));
            assert!(opened.previous_caps().is_ok());
        }
        assert!(open_mint_target(&file).is_err());
    }

    #[test]
    fn private_mint_lock_serializes_without_locking_the_binary() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = kryprobe_testkit::TempDir::named("mint-lock").unwrap();
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = scratch.path().join("target");
        std::fs::write(&target, b"fixture").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let lock_path = scratch.path().join("mint.lock");
        let first = open_private_mint_lock(&lock_path).expect("first mint gets the lock");
        assert_eq!(first.metadata().unwrap().permissions().mode() & 0o077, 0);
        let err = open_private_mint_lock(&lock_path).expect_err("second mint must not overlap");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        let public_target = std::fs::File::open(&target).unwrap();
        try_lock_mint_file(&public_target).expect("mint does not lock the readable binary");
        drop(first);
        open_private_mint_lock(&lock_path).expect("lock is released when first mint finishes");
        let link = scratch.path().join("mint-link");
        std::os::unix::fs::symlink(&lock_path, &link).unwrap();
        assert!(
            open_private_mint_lock(&link).is_err(),
            "lock path must not be a symlink"
        );
        let unsafe_lock = scratch.path().join("unsafe-lock");
        std::fs::write(&unsafe_lock, b"").unwrap();
        std::fs::set_permissions(&unsafe_lock, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            open_private_mint_lock(&unsafe_lock).is_err(),
            "shared locks must be refused"
        );
    }

    #[test]
    fn finished_mint_releases_the_lock_even_if_a_forked_child_holds_a_copy() {
        // `flock` belongs to the open file description. A child forked
        // by any other thread shares it until its `exec`, so closing
        // our descriptor alone does not unlock. A duplicate is the same
        // situation without the timing.
        let scratch = kryprobe_testkit::TempDir::named("mint-lock-fork").unwrap();
        let lock_path = scratch.path().join("mint.lock");
        let first = open_private_mint_lock(&lock_path).expect("first mint gets the lock");
        // SAFETY: the descriptor is live; the copy is owned below.
        let copy = unsafe { libc::fcntl(first.0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        assert!(copy >= 0);
        // SAFETY: `copy` is a fresh descriptor nobody else owns.
        let inherited = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(copy) };
        drop(first);
        open_private_mint_lock(&lock_path).expect("a finished mint leaves no lock behind");
        drop(inherited);
    }

    #[test]
    fn nul_path_fails_before_syscall() {
        let bad = Path::new("has\0nul");
        assert_eq!(set_capability_xattr(bad, &[0u8; 20]), Err(libc::EINVAL));
        assert_eq!(get_capability_xattr(bad), Err(libc::EINVAL));
    }

    #[test]
    fn missing_file_reports_enoent() {
        assert_eq!(
            get_capability_xattr(Path::new("/nonexistent-k5-filecaps-zzz")),
            Err(libc::ENOENT)
        );
    }

    #[test]
    fn symlink_target_refused_without_following() {
        // L-SEC-03: setxattr follows symlinks — the seam must open
        // O_NOFOLLOW and fail ELOOP instead of writing through a link.
        let scratch = kryprobe_testkit::TempDir::named("k5-filecaps-link").expect("scratch dir");
        let dir = scratch.path();
        let target = dir.join("real");
        std::fs::write(&target, b"real").expect("write fixture");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert_eq!(set_capability_xattr(&link, &[0u8; 20]), Err(libc::ELOOP));
    }

    #[test]
    fn file_without_xattr_reports_enodata() {
        let scratch = kryprobe_testkit::TempDir::named("k5-filecaps").expect("scratch dir");
        let file = scratch.path().join("plain");
        std::fs::write(&file, b"no xattr here").expect("write fixture");
        assert_eq!(get_capability_xattr(&file), Err(libc::ENODATA));
    }
}
