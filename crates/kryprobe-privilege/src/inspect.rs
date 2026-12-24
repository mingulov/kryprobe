// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded target inspection: the ONLY inspection path (SECURITY §3.3).
//!
//! `inspect_pid` pins the target with pidfd + `/proc/<pid>/stat` starttime,
//! then takes bounded reads of exe link metadata, maps line count + first
//! device, plus Yama scope and CapEff context notes.
//!
//! Micro-borrow note: pidfd+starttime pin + ENOENT-only exit proof follows
//! the p11scope `process.rs` / osslscope `pin.rs` patterns, reimplemented
//! here (no code copied).

use crate::fd::OwnedFd;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Maximum bytes read from any single `/proc` file (bounded reads only).
const READ_CAP: u64 = 64 * 1024;

/// Sentinel for an unreadable Yama scope (context note, never gating).
const YAMA_UNKNOWN: u32 = u32::MAX;

/// Minimal process/object state needed to derive or verify a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSnapshot {
    /// Inspected process ID.
    pub pid: u32,
    /// Field 22 of `/proc/<pid>/stat` (starttime, clock ticks).
    pub starttime: u64,
    /// Device of the `/proc/<pid>/exe` symlink.
    pub exe_dev: u64,
    /// Inode of the `/proc/<pid>/exe` symlink.
    pub exe_ino: u64,
    /// Size of the `/proc/<pid>/exe` symlink.
    pub exe_size: u64,
    /// Lines seen within the bounded maps read.
    pub maps_lines: u64,
    /// Device field (`08:01` shape) of the first maps line, if any.
    pub maps_first_dev: String,
    /// Yama ptrace scope, or `u32::MAX` when unreadable.
    pub yama_scope: u32,
    /// `CapEff` hex value, or `"unknown"` when unreadable.
    pub caps: String,
}

/// Inspection failure: the target is gone, or a stage was denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectError {
    /// pidfd open and `/proc` reads agree the target no longer exists.
    TargetGone,
    /// A named stage was refused by permissions.
    Denied {
        /// Stage that hit EACCES/EPERM (e.g. `"maps"`).
        stage: String,
    },
}

impl std::fmt::Display for InspectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TargetGone => write!(f, "target gone"),
            Self::Denied { stage } => write!(f, "denied at stage: {stage}"),
        }
    }
}

impl std::error::Error for InspectError {}

/// Map an I/O failure: ESRCH/ENOENT → gone, EACCES/EPERM → denied stage.
fn map_io(stage: &'static str, err: std::io::Error) -> InspectError {
    match err.raw_os_error() {
        Some(code) if code == libc::ESRCH || code == libc::ENOENT => InspectError::TargetGone,
        Some(code) if code == libc::EACCES || code == libc::EPERM => InspectError::Denied {
            stage: stage.to_owned(),
        },
        _ => match err.kind() {
            std::io::ErrorKind::NotFound => InspectError::TargetGone,
            _ => InspectError::Denied {
                stage: stage.to_owned(),
            },
        },
    }
}

/// Read one `/proc` file with a hard byte cap. Process names and mapped
/// paths are raw bytes and the cap can split a character, so decoding is
/// lossy: every field used here is ASCII.
fn read_capped(path: &str, stage: &'static str) -> Result<String, InspectError> {
    let file = std::fs::File::open(path).map_err(|err| map_io(stage, err))?;
    let mut bytes = Vec::new();
    file.take(READ_CAP)
        .read_to_end(&mut bytes)
        .map_err(|err| map_io(stage, err))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Parse field 22 (starttime) from `/proc/<pid>/stat` text.
fn parse_starttime(stat: &str) -> Option<u64> {
    let after_comm = stat.rsplit_once(") ")?.1;
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// The executable behind a `/proc/<pid>/exe` link, not the link itself.
/// `None` for a kernel thread: its link exists and leads nowhere.
fn executable(link: &Path) -> std::io::Result<Option<std::fs::Metadata>> {
    match std::fs::metadata(link) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::symlink_metadata(link).map(|_| None)
        }
        Err(err) => Err(err),
    }
}

/// Number of mappings, and the device field of the first one (`""` when
/// there is none). One line at a time: the kernel limits their number, but
/// a large process has megabytes of them.
fn count_maps(maps: impl std::io::BufRead) -> std::io::Result<(u64, String)> {
    let mut count = 0;
    let mut first_dev = String::new();
    for line in maps.split(b'\n') {
        let line = line?;
        if count == 0 {
            first_dev = String::from_utf8_lossy(&line)
                .split_whitespace()
                .nth(3)
                .unwrap_or_default()
                .to_owned();
        }
        count += 1;
    }
    Ok((count, first_dev))
}

/// `CapEff` hex value from `/proc/<pid>/status` text.
fn cap_eff(status: &str) -> String {
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("CapEff:") {
            return value.trim().to_owned();
        }
    }
    "unknown".to_owned()
}

/// Inspect one process with bounded reads (SECURITY §3.3).
///
/// Opens a pidfd to pin the target, then reads starttime, exe link
/// metadata, and a bounded maps prefix. ESRCH/ENOENT (including a
/// pidfd_open miss or an unreadable stat) map to
/// [`InspectError::TargetGone`]; EACCES/EPERM map to
/// [`InspectError::Denied`] naming the stage. Yama/CapEff are context
/// notes only and never fail the snapshot.
///
/// Crate-private: the only external entry is the inspection facet
/// (`TargetInspectionAuthority::inspect` on `LocalPrivilegedAuthority`).
pub(crate) fn inspect_pid(pid: u32) -> Result<TargetSnapshot, InspectError> {
    // No live pid exceeds i32::MAX (Linux pid_max <= 2^22); anything above
    // is gone by construction. Reject before the narrowing cast so the
    // fail-closed verdict never depends on negative-pid errno mapping.
    if pid > i32::MAX as u32 {
        return Err(InspectError::TargetGone);
    }
    // Raw syscall: this libc exposes SYS_pidfd_open but no pidfd_open wrapper.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as i32, 0) } as i32;
    if raw < 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        match code {
            Some(c) if c == libc::ESRCH || c == libc::ENOENT || c == libc::EINVAL => {
                return Err(InspectError::TargetGone);
            }
            _ => {
                return Err(InspectError::Denied {
                    stage: "pidfd_open".to_owned(),
                });
            }
        }
    }
    // SAFETY: pidfd_open returned an open fd; this guard is its sole owner.
    // Held to end of scope so the pid cannot be recycled mid-snapshot.
    let _pin = unsafe { OwnedFd::from_raw_fd(raw) };

    let stat_path = format!("/proc/{pid}/stat");
    let stat = read_capped(&stat_path, "stat")?;
    let starttime = match parse_starttime(&stat) {
        Some(value) => value,
        None => return Err(InspectError::TargetGone),
    };

    let exe_path = format!("/proc/{pid}/exe");
    let exe = executable(Path::new(&exe_path)).map_err(|err| map_io("exe", err))?;

    let maps_path = format!("/proc/{pid}/maps");
    let (maps_lines, maps_first_dev) = std::fs::File::open(maps_path)
        .and_then(|file| count_maps(std::io::BufReader::new(file)))
        .map_err(|err| map_io("maps", err))?;

    let yama_scope = match read_capped("/proc/sys/kernel/yama/ptrace_scope", "yama") {
        Ok(text) => match text.trim().parse::<u32>() {
            Ok(value) => value,
            Err(_) => YAMA_UNKNOWN,
        },
        Err(_) => YAMA_UNKNOWN,
    };
    let status_path = format!("/proc/{pid}/status");
    let caps = match read_capped(&status_path, "status") {
        Ok(text) => cap_eff(&text),
        Err(_) => "unknown".to_owned(),
    };

    Ok(TargetSnapshot {
        pid,
        starttime,
        exe_dev: exe.as_ref().map_or(0, MetadataExt::dev),
        exe_ino: exe.as_ref().map_or(0, MetadataExt::ino),
        exe_size: exe.as_ref().map_or(0, MetadataExt::size),
        maps_lines,
        maps_first_dev,
        yama_scope,
        caps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pids above i32::MAX fail closed without reaching the syscall.
    #[test]
    fn huge_pid_is_target_gone() {
        assert_eq!(
            inspect_pid(i32::MAX as u32 + 1),
            Err(InspectError::TargetGone)
        );
        assert_eq!(inspect_pid(u32::MAX), Err(InspectError::TargetGone));
    }

    /// The link in procfs has its own device and inode and no size: they
    /// say nothing about the program.
    #[test]
    fn inspect_describes_the_executable_not_its_link() {
        let snapshot = inspect_pid(std::process::id()).expect("own process");
        let exe = std::fs::metadata(std::env::current_exe().expect("exe")).expect("stat");
        assert_eq!(
            (snapshot.exe_dev, snapshot.exe_ino, snapshot.exe_size),
            (exe.dev(), exe.ino(), exe.size())
        );
        // A kernel thread's link leads nowhere, which is not "gone".
        let scratch = kryprobe_testkit::TempDir::named("inspect-exe").expect("scratch");
        let link = scratch.path().join("exe");
        std::os::unix::fs::symlink(scratch.path().join("none"), &link).expect("link");
        assert!(executable(&link).expect("no executable").is_none());
        assert!(executable(&scratch.path().join("missing")).is_err());
    }

    #[test]
    fn every_mapping_is_counted_however_many_there_are() {
        let line = "7f0000000000-7f0000001000 r--p 00000000 fd:01 42 /lib/\u{e9}.so\n";
        let maps = line.repeat(5_000);
        assert!(maps.len() as u64 > READ_CAP);
        let counted = count_maps(maps.as_bytes()).expect("reads");
        assert_eq!(counted, (5_000, "fd:01".to_owned()));
        assert_eq!(count_maps(&b""[..]).expect("reads"), (0, String::new()));
    }

    /// A process name is raw bytes (the kernel also cuts it at 15, which
    /// can split a character): a readable target must not be reported as
    /// denied because of its name.
    #[test]
    fn target_with_a_non_utf8_name_is_not_denied() {
        use std::io::BufRead;
        let mut child = std::process::Command::new("sh")
            .args(["-c", r"printf '\377x' > /proc/$$/comm; echo ready; read x"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("sh spawns");
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("child reports");
        let comm = std::fs::read(format!("/proc/{}/comm", child.id())).expect("comm reads");
        let inspected = inspect_pid(child.id());
        let marker = crate::kcrypto_context::read_start_marker(child.id());
        drop(child.stdin.take());
        child.wait().expect("child reaps");
        assert_eq!(comm, b"\xffx\n", "the child really has the raw name");
        let snapshot = inspected.expect("a same-uid target is readable");
        assert_eq!(marker, Some(snapshot.starttime));
    }

    /// The byte cap can end a read inside a multi-byte path character.
    #[test]
    fn capped_read_may_end_inside_a_character() {
        let scratch = kryprobe_testkit::TempDir::named("inspect-cap").expect("scratch");
        let path = scratch.path().join("maps");
        let mut text = "a".repeat(READ_CAP as usize - 1);
        text.push('\u{e9}');
        std::fs::write(&path, &text).expect("write");
        let read = read_capped(path.to_str().expect("utf-8 path"), "maps");
        assert_eq!(read.expect("readable").lines().count(), 1);
    }
}
