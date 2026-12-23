// SPDX-License-Identifier: GPL-3.0-or-later
//! Symlink-refusing file opens (v0.5.0 finding 6).
//!
//! The CLI owns no `libc` (ADR-0002 Rule B), so the `O_NOFOLLOW` opens
//! live here behind plain calls. Every open refuses a symlink final
//! component with the kernel's `ELOOP` instead of following it, and
//! the returned handle pins the inode for the caller's policy checks
//! (regular-file, ownership, modes) and handle-based I/O — no
//! pathname re-open can swap the file mid-copy.

use std::fs::File;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Opens an existing file for reading, refusing symlinks (`ELOOP`
/// instead of following) and hard-link aliases (`nlink != 1` — an
/// alias would read bytes outside the caller's tree into a gate
/// decision). `O_NONBLOCK` keeps a FIFO src from wedging the open —
/// the caller refuses non-regular handles after opening.
pub fn open_read_nofollow(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    // Alias check on the held handle: the validated inode IS the read
    // inode (no pathname re-open can swap it between check and read).
    let nlink = file.metadata()?.nlink();
    if nlink != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{} has {nlink} hard links; refusing to read through the alias",
                path.display(),
            ),
        ));
    }
    Ok(file)
}

/// Opens a file for writing (create if absent, mode `0600` at
/// creation), refusing symlinks (`ELOOP` instead of writing through).
/// The handle is read-write so the caller can verify the copy by
/// reading it back through the same handle (no pathname re-open).
///
/// Create-side ordering (all inside this call, on the held handle —
/// no pathname re-open can swap the file between steps): validate
/// (regular file, exactly one hard link — a `nlink > 1` alias would
/// write outside the caller's tree) and enforce `0600` BEFORE any
/// truncate, and only then truncate. A validation or mode failure
/// therefore refuses with the destination's bytes and mode untouched;
/// a perms failure never leaves a truncated dest. The mode argument
/// only applies at creation — the handle chmod covers pre-existing
/// lax files before any byte lands.
pub fn open_write_nofollow(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    // Validate BEFORE any truncate/write, on the held handle: the
    // validated inode IS the written inode.
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file; refusing", path.display()),
        ));
    }
    if meta.nlink() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{} has {} hard links; refusing to truncate through the alias",
                path.display(),
                meta.nlink()
            ),
        ));
    }
    // Modes BEFORE bytes (and before the truncate below): a perms
    // failure fails here with the destination untruncated.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.set_len(0)?;
    Ok(file)
}

/// Opens a file for appending (create if absent, mode `0600` at creation),
/// refusing symlinks, hard-link aliases and anything but a regular file.
/// Existing content and mode are kept. The handle can also read, so that the
/// caller can check what it is about to append to.
pub fn open_append_nofollow(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    let problem = if !meta.is_file() {
        "is not a regular file"
    } else if meta.nlink() != 1 {
        "has other hard links"
    } else {
        return Ok(file);
    };
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("{} {problem}; refusing to append", path.display()),
    ))
}

/// Whether an open failure is the kernel's symlink refusal (`ELOOP`
/// from `O_NOFOLLOW`) rather than a plain I/O error.
#[must_use]
pub fn is_symlink_refusal(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::ELOOP)
}

/// Whether an open failure is this module's hard-link-alias refusal
/// (`nlink != 1`, either side) rather than a plain I/O error. Sound:
/// no other error this module raises carries `InvalidData` with the
/// alias wording (OS errors render as `os error N`).
#[must_use]
pub fn is_hardlink_refusal(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::InvalidData && err.to_string().contains("hard links")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn nofollow_opens_refuse_symlinks() {
        let dir = std::env::temp_dir().join(format!("kryprobe-nofollow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"secret").expect("write");
        let link = dir.join("link.txt");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let read_err = open_read_nofollow(&link).expect_err("read refuses the link");
        assert_eq!(read_err.raw_os_error(), Some(libc::ELOOP));
        let write_err = open_write_nofollow(&link).expect_err("write refuses the link");
        assert_eq!(write_err.raw_os_error(), Some(libc::ELOOP));
        assert_eq!(
            std::fs::read(&target).expect("read"),
            b"secret",
            "no write went through the link"
        );
        // Regular files open normally; fresh files arrive 0600.
        let mut file = open_read_nofollow(&target).expect("read opens");
        let mut text = String::new();
        file.read_to_string(&mut text).expect("read");
        assert_eq!(text, "secret");
        let fresh = dir.join("fresh.txt");
        open_write_nofollow(&fresh)
            .expect("write opens")
            .write_all(b"x")
            .expect("write");
        let mode = std::fs::metadata(&fresh)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn validated_write_refuses_a_hardlink_alias_before_truncate() {
        // Validation and the 0600 precede any truncate: a hard-link
        // alias refuses with the foreign inode's bytes AND mode
        // untouched. Pre-fix the open truncated first, so this
        // returned Ok over destroyed bytes.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kryprobe-nofollow-hl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"precious").expect("write");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let alias = dir.join("alias.txt");
        std::fs::hard_link(&target, &alias).expect("link");
        let err = open_write_nofollow(&alias).expect_err("alias refuses");
        assert!(
            err.to_string().contains("link"),
            "loud about the alias: {err}"
        );
        assert_eq!(
            std::fs::read(&target).expect("read"),
            b"precious",
            "no truncate went through the alias"
        );
        let mode = std::fs::metadata(&target)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "no mode change went through the alias");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn read_refuses_a_hardlink_alias() {
        // Fix 6'': the read side accepted hard-link aliases (a planted
        // alias read foreign bytes into a gate decision). Post-fix the
        // read open enforces `nlink == 1` like the write side, so all
        // read callers inherit the refusal. Pre-fix this open succeeds.
        let dir =
            std::env::temp_dir().join(format!("kryprobe-nofollow-hl-r-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"foreign").expect("write");
        let alias = dir.join("alias.txt");
        std::fs::hard_link(&target, &alias).expect("link");
        let err = open_read_nofollow(&alias).expect_err("a read through an alias refuses");
        assert!(
            is_hardlink_refusal(&err),
            "the refusal names the alias: {err}"
        );
        // A single-link file still reads.
        std::fs::remove_file(&alias).expect("remove");
        let mut text = String::new();
        open_read_nofollow(&target)
            .expect("read opens")
            .read_to_string(&mut text)
            .expect("read");
        assert_eq!(text, "foreign");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn append_keeps_content_and_mode_and_refuses_aliases() {
        let dir = kryprobe_testkit::TempDir::named("nofollow-append").expect("temp dir");
        let path = dir.path().join("log");
        std::fs::write(&path, b"old,").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        let mut file = open_append_nofollow(&path).expect("opens");
        file.write_all(b"new").expect("append");
        assert_eq!(std::fs::read(&path).expect("read"), b"old,new");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o640);

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(is_symlink_refusal(
            &open_append_nofollow(&link).expect_err("symlink")
        ));
        std::fs::hard_link(&path, dir.path().join("alias")).expect("hard link");
        assert!(is_hardlink_refusal(
            &open_append_nofollow(&path).expect_err("alias")
        ));
    }
}
