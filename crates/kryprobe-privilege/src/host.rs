// SPDX-License-Identifier: GPL-3.0-or-later
//! Host identity and errno classifiers (1B-M7).
//!
//! The CLI renders host facts but must not name errnos or call `libc`
//! itself (ADR-0002 Rule B): euid checks and errno classification live
//! here behind typed/plain-bool APIs, and only real syscall errnos flow
//! back to renderers — nothing here invents one.

/// Running kernel release (`/proc/sys/kernel/osrelease`, trimmed),
/// or `None` when unreadable/empty. Used only as the family input
/// to per-target FIPS-bit proof (Task G3) — never rendered as
/// evidence identity.
#[must_use]
pub fn kernel_release() -> Option<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// True when the process runs as root (euid 0).
#[must_use]
pub fn euid_is_root() -> bool {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() == 0 }
}

/// Effective uid (ownership checks — confined evidence dirs must
/// belong to the caller; the CLI owns no `libc`, so the getter lives
/// here behind this plain call).
#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: idempotent getter.
    unsafe { libc::geteuid() }
}

/// Set when SIGINT arrives after [`install_sigint_flag`] (4B-M5): the
/// live tick loop polls this alongside the session stop flag, so an
/// interrupted capture finalizes and renders partial (exit 3) instead
/// of dying mid-capture with no evidence.
pub static SIGINT_SEEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The signal behind [`SIGINT_SEEN`] (0 when the flag was set without
/// one), so evidence names the stop that really happened.
static STOP_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Records a stop signal in [`SIGINT_SEEN`]: the only async-signal
/// work is two relaxed atomic stores, which are signal-safe.
extern "C" fn sigint_flag(sig: libc::c_int) {
    STOP_SIGNAL.store(sig, std::sync::atomic::Ordering::Relaxed);
    SIGINT_SEEN.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The `stop_reason` word for a signal-cut window: `sigterm` or `sighup`
/// after a signal taken by [`install_sigterm_flag`], else `sigint`.
#[must_use]
pub fn stop_signal_reason() -> &'static str {
    match STOP_SIGNAL.load(std::sync::atomic::Ordering::Relaxed) {
        libc::SIGTERM => "sigterm",
        libc::SIGHUP => "sighup",
        _ => "sigint",
    }
}

/// The same signal as people write it, such as `SIGTERM`.
#[must_use]
pub fn stop_signal_name() -> String {
    stop_signal_reason().to_uppercase()
}

/// Installs the SIGINT recorder ([`SIGINT_SEEN`]) with `SA_RESTART`
/// (in-flight syscalls resume; the tick loop observes the flag at
/// its next poll). Pure setup: it never clears the flag, so a
/// pre-set arrival (tests driving R4 deterministically) survives
/// into the capture. Fresh processes start clear (static init);
/// in-process capture reuse must clear explicitly first (the CLI
/// wipes once in `main`; legs reset via guards).
/// The CLI owns no `libc` (ADR-0002 Rule B) — signal handling lives
/// here behind this plain call.
pub fn install_sigint_flag() -> std::io::Result<()> {
    install_stop_flag(libc::SIGINT)
}

/// Makes SIGTERM end the window like SIGINT does: the capture
/// finalizes and keeps its evidence instead of dying with it. Separate
/// from SIGINT because `boot capture` arms it only once live.
///
/// SIGHUP does the same: it comes when the terminal or the SSH session
/// closes. A program started with `nohup` goes on.
///
/// A write over the file size limit becomes an error like any other, instead
/// of the signal that kills the process.
pub fn install_sigterm_flag() -> std::io::Result<()> {
    if !is_ignored(libc::SIGHUP)? {
        install_stop_flag(libc::SIGHUP)?;
    }
    ignore_file_size_signal()?;
    install_stop_flag(libc::SIGTERM)
}

/// What this process did with SIGXFSZ, and its limit of locked memory, before
/// they were changed for the capture.
static FILE_SIZE_SIGNAL: std::sync::OnceLock<libc::sighandler_t> = std::sync::OnceLock::new();
static LOCKED_MEMORY: std::sync::OnceLock<libc::rlimit> = std::sync::OnceLock::new();

pub(crate) fn ignore_file_size_signal() -> std::io::Result<()> {
    // SAFETY: a valid signal and the constant for "ignore".
    let before = unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    if before == libc::SIG_ERR {
        return Err(std::io::Error::last_os_error());
    }
    let _ = FILE_SIZE_SIGNAL.set(before);
    Ok(())
}

/// Lifts the locked-memory limit of this process. `false` when there is
/// none, or when that is not permitted.
pub(crate) fn raise_memlock_limit() -> bool {
    let mut now = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let none = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: both point to live structs of the right type.
    let raised = unsafe {
        libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut now) == 0
            && now.rlim_cur != libc::RLIM_INFINITY
            && libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const none) == 0
    };
    if raised {
        let _ = LOCKED_MEMORY.set(now);
    }
    raised
}

/// What this process changed about itself and a command must not inherit.
#[derive(Clone, Copy)]
pub(crate) struct OwnSettings {
    file_size_signal: Option<libc::sighandler_t>,
    locked_memory: Option<libc::rlimit>,
}

impl OwnSettings {
    pub(crate) fn changed_so_far() -> Self {
        Self {
            file_size_signal: FILE_SIZE_SIGNAL.get().copied(),
            locked_memory: LOCKED_MEMORY.get().copied(),
        }
    }

    /// Only makes system calls, so that it can run between `fork` and `exec`.
    pub(crate) fn undo(&self) -> std::io::Result<()> {
        // SAFETY: a valid signal with the action that it had before.
        let signal = (self.file_size_signal)
            .is_none_or(|before| unsafe { libc::signal(libc::SIGXFSZ, before) } != libc::SIG_ERR);
        // SAFETY: points to a live struct of the right type.
        let memory = (self.locked_memory)
            .is_none_or(|before| unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &before) } == 0);
        if signal && memory {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

fn is_ignored(signal: libc::c_int) -> std::io::Result<bool> {
    // SAFETY: reads the present action into a zeroed `sigaction`.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(signal, std::ptr::null(), &mut action) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(action.sa_sigaction == libc::SIG_IGN)
    }
}

fn install_stop_flag(signal: libc::c_int) -> std::io::Result<()> {
    // SAFETY: zeroed `sigaction` (empty mask) + a signal-safe handler;
    // `sigaction` with valid args reports failure via its return.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = sigint_flag as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Writes one diagnostic line to stderr. Unlike `eprintln!` it never
/// panics and never blocks for long: a closed or full pipe or a full disk
/// behind stderr must not end or stop a running capture, whose evidence goes
/// somewhere else.
pub fn note_line(line: std::fmt::Arguments<'_>) {
    write_note(&mut messages(), line);
}

/// Standard error for messages, one line at a time.
#[must_use]
pub fn messages() -> std::io::LineWriter<Messages> {
    std::io::LineWriter::new(Messages {
        fd: libc::STDERR_FILENO,
        stalled: &STDERR_STALLED,
    })
}

/// Nobody reads standard error.
static STDERR_STALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How long the first message waits for a reader. The next ones do not wait
/// until there is room again.
const MESSAGE_WAIT_MS: i32 = 1000;

/// A file for messages. What nobody reads is left out: a message must not stop
/// the program.
#[derive(Debug)]
pub struct Messages {
    fd: std::os::fd::RawFd,
    stalled: &'static std::sync::atomic::AtomicBool,
}

impl std::io::Write for Messages {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use std::sync::atomic::Ordering::Relaxed;
        if buf.is_empty() {
            return Ok(0);
        }
        let wait = if self.stalled.load(Relaxed) {
            0
        } else {
            MESSAGE_WAIT_MS
        };
        if !writable_within(self.fd, wait) {
            self.stalled.store(true, Relaxed);
            return Ok(buf.len());
        }
        self.stalled.store(false, Relaxed);
        let len = buf.len().min(WRITE_LEN);
        // SAFETY: the file is open; `buf` is a valid read of `len` bytes.
        let wrote = unsafe { libc::write(self.fd, buf.as_ptr().cast::<libc::c_void>(), len) };
        usize::try_from(wrote).map_err(|_| std::io::Error::last_os_error())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Waits until a write to `fd` will not block, or will fail.
fn writable_within(fd: std::os::fd::RawFd, wait_ms: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: one valid `pollfd`. The timeout bounds the wait also under
    // `SA_RESTART`.
    unsafe { libc::poll(&mut pfd, 1, wait_ms) > 0 }
}

fn write_note(stderr: &mut dyn std::io::Write, line: std::fmt::Arguments<'_>) {
    let _ = writeln!(stderr, "{line}");
}

/// [`host::note_line`](crate::host::note_line) with `format!` arguments.
#[macro_export]
macro_rules! note {
    ($($arg:tt)*) => {
        $crate::host::note_line(::std::format_args!($($arg)*))
    };
}

/// [`note!`] about the inner workings, not wanted after [`host::be_brief`].
///
/// [`host::be_brief`]: crate::host::be_brief
#[macro_export]
macro_rules! detail {
    ($($arg:tt)*) => {
        if !$crate::host::is_brief() {
            $crate::note!($($arg)*);
        }
    };
}

static BRIEF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// From now on, [`detail!`](crate::detail) says nothing.
pub fn be_brief() {
    BRIEF.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Lines and columns of the terminal that standard output is, or `None` when it
/// is none.
#[must_use]
pub fn terminal_size() -> Option<(usize, usize)> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: the kernel writes one `winsize` there.
    let done = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &raw mut size) };
    (done == 0 && size.ws_row > 0 && size.ws_col > 0)
        .then(|| (size.ws_row.into(), size.ws_col.into()))
}

/// Whether [`be_brief`] was called.
#[must_use]
pub fn is_brief() -> bool {
    BRIEF.load(std::sync::atomic::Ordering::Relaxed)
}

/// `CLOCK_MONOTONIC` now in nanoseconds (unprivileged; the ring-clock
/// domain — lifecycle session walls and the `finish` stop stamp).
/// The CLI owns no `libc` (ADR-0002 Rule B), so the syscall lives
/// here behind this plain call; the single unsafe site for both this
/// and the snapshot walls.
pub fn monotonic_ns() -> std::io::Result<u64> {
    clock_ns(libc::CLOCK_MONOTONIC)
}

/// Processor time that this process has used, with all its threads.
pub(crate) fn process_ns() -> std::io::Result<u64> {
    clock_ns(libc::CLOCK_PROCESS_CPUTIME_ID)
}

fn clock_ns(clock: libc::clockid_t) -> std::io::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid out-pointer.
    let ret = unsafe { libc::clock_gettime(clock, &mut ts) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((ts.tv_sec.max(0) as u64) * 1_000_000_000 + (ts.tv_nsec.max(0) as u64))
}

/// Whether no process or thread has this ID any more. `kill` with signal 0
/// answers `EPERM` for a process of another user and works with `hidepid`,
/// so a hidden process is never taken for a dead one. ID 0 is the idle task
/// and always exists. Only meaningful in the initial PID namespace, see
/// [`in_initial_pid_namespace`].
#[must_use]
pub fn process_is_gone(tgid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(tgid) else {
        return false;
    };
    if pid == 0 {
        return false;
    }
    // SAFETY: signal 0 sends nothing; it only checks that the ID exists.
    let ret = unsafe { libc::kill(pid, 0) };
    ret != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// Whether this process sees the process IDs that BPF programs report. The
/// inode number of the initial PID namespace is a kernel constant
/// (`PROC_PID_INIT_INO`).
#[must_use]
pub fn in_initial_pid_namespace() -> bool {
    std::fs::read_link("/proc/self/ns/pid").is_ok_and(|link| link.as_os_str() == "pid:[4026531836]")
}

/// Whether this process is in the initial user namespace, the only one in which
/// a capability allows BPF tracing. The inode number is a kernel constant
/// (`PROC_USER_INIT_INO`).
#[must_use]
pub fn in_initial_user_namespace() -> bool {
    std::fs::read_link("/proc/self/ns/user")
        .is_ok_and(|link| link.as_os_str() == "user:[4026531837]")
}

/// Splits one `st_dev` device number into `(major, minor)` (the
/// `major:minor` identity mountinfo carries per row). The CLI owns no
/// `libc` (ADR-0002 Rule B), so the split lives here behind this plain
/// call — the boot landing note binds the attributed mount by this
/// identity.
#[must_use]
pub fn device_major_minor(dev: u64) -> (u32, u32) {
    (libc::major(dev), libc::minor(dev))
}

/// Parses the `mnt_id` line of one `/proc/thread-self/fdinfo/<fd>`
/// body (the mount ID of the file's mount — `proc_pid_fdinfo(5)`).
/// `None` on any malformed/unparseable input (callers fail closed —
/// an unidentified root proves nothing).
#[must_use]
pub fn parse_fdinfo_mnt_id(text: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("mnt_id:")?;
        rest.trim().parse().ok()
    })
}

/// The mount ID of the process's own root: `O_PATH`-opens `/` and reads
/// the `mnt_id` of the fd from `/proc/thread-self/fdinfo`. `None` when
/// the open, the fdinfo read, or the parse fails (callers fail closed).
///
/// The CLI owns no `libc` (ADR-0002 Rule B), so the `O_PATH` open lives
/// here behind this plain call.
///
/// Why `thread-self`, not `self`: `/proc/self` resolves via the thread-group
/// leader's descriptor table, so after a worker `unshare(CLONE_FILES)` this
/// helper's freshly opened fd number would resolve in the WRONG table
/// (reproduced live: the leader's fd N named the `/proc` mount while the
/// worker's fd N named `/` — both rows present, so the precheck would accept
/// the wrong root). `thread-self` names the calling thread's own table —
/// identical in single-threaded use, correct after a split (exists since Linux
/// 3.17, below our floor, so no fallback).
///
/// Trigger-free within the proven topologies: automounts on `/`,
/// standard proc layout. The `O_PATH` open of `/` names no child (the
/// root dentry is the starting point of path resolution, not a
/// lookup). The thread-self fdinfo read walks procfs components
/// (`thread-self/fdinfo/<fd>`) but meets no automount dentry under
/// the standard layout, so no automount map is consulted and no mount
/// under `/` can activate — the same safety class as the `fstat` it
/// replaces (an automount triggers when resolution reaches one of its
/// dentries, which can be the final component; no component here is
/// one). Out of scope: a mount placed over the fdinfo directory
/// itself would be crossed while resolving the fdinfo pathname,
/// before the mount-table gate runs (procfs offers no
/// traversal-free fdinfo access, and that topology needs a
/// privileged mount inside `/proc` itself).
#[must_use]
pub fn process_root_mnt_id() -> Option<u32> {
    // SAFETY: `open` on a literal path with valid flags reports
    // failure via its return; the fd is closed below on every path.
    let fd = unsafe { libc::open(c"/".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // `thread-self`: the calling thread's own table (see above — `self`
    // would resolve this fd number in the leader's table after a
    // `CLONE_FILES` split).
    let text = std::fs::read_to_string(format!("/proc/thread-self/fdinfo/{fd}")).ok();
    // SAFETY: `fd` is open (just returned by `open` above).
    unsafe {
        libc::close(fd);
    }
    parse_fdinfo_mnt_id(&text?)
}

/// True for missing-path errnos (`ENOENT`/`ENOTDIR`): bad input paths.
#[must_use]
pub fn errno_is_missing(errno: i32) -> bool {
    errno == libc::ENOENT || errno == libc::ENOTDIR
}

/// True for refusal errnos (`EPERM`/`EACCES`/`EOPNOTSUPP`/`ENOTSUP`):
/// the kernel or filesystem refused the operation.
#[must_use]
pub fn errno_is_refused(errno: i32) -> bool {
    [libc::EPERM, libc::EACCES, libc::EOPNOTSUPP, libc::ENOTSUP].contains(&errno)
}

/// True when an xattr read found no value (`ENODATA`): absent attribute.
#[must_use]
pub fn errno_is_absent_xattr(errno: i32) -> bool {
    errno == libc::ENODATA
}

/// Poll slice for interruptible fd writes (P7-N1): a stalled sink
/// re-checks the SIGINT witness this often, so a fresh SIGINT aborts
/// within ~50 ms instead of hanging a blocked `write_all` under
/// `SA_RESTART`.
const INTERRUPT_POLL_MS: i32 = 50;

/// Most bytes for one write. A pipe that polls writable takes this many
/// without blocking.
const WRITE_LEN: usize = 4096;

/// Writes to an open file and still notices Ctrl-C while nobody reads: it waits
/// until the file can take data, in slices of [`INTERRUPT_POLL_MS`]. When a
/// signal arrived during a wait, `write` returns
/// [`ErrorKind::Interrupted`](std::io::ErrorKind::Interrupted). A signal alone
/// never fails a write that is possible.
///
/// It does not set `O_NONBLOCK`. Other programs use the same open file, and in
/// a terminal it is also our standard input.
///
/// The file must stay open for `self`'s lifetime. `flush` does nothing:
/// nothing is buffered.
#[derive(Debug)]
pub struct InterruptibleWriter {
    fd: std::os::fd::RawFd,
}

impl InterruptibleWriter {
    /// Wraps an open `fd`.
    #[must_use]
    pub fn new(fd: std::os::fd::RawFd) -> Self {
        Self { fd }
    }

    /// Wraps process stdout (fd 1) — the CLI's terminal emit sink.
    #[must_use]
    pub fn stdout() -> Self {
        Self::new(libc::STDOUT_FILENO)
    }
}

/// Output that nobody reads for this long is given up once the capture was told
/// to stop.
pub const STALL_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// See [`stop_waiting_for_readers`].
static READERS_MAY_BE_GONE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// From now on a write of [`InterruptibleWriter`] fails when nobody reads for
/// [`STALL_LIMIT`]. For the output of a capture that a signal ended: whoever
/// sent it waits for the end of this process.
pub fn stop_waiting_for_readers() {
    READERS_MAY_BE_GONE.store(true, std::sync::atomic::Ordering::Relaxed);
}

impl std::io::Write for InterruptibleWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(WRITE_LEN);
        let start = std::time::Instant::now();
        loop {
            if writable_within(self.fd, INTERRUPT_POLL_MS) {
                // SAFETY: the fd is open (caller contract); `buf` is a valid
                // read of `len` bytes.
                let wrote =
                    unsafe { libc::write(self.fd, buf.as_ptr().cast::<libc::c_void>(), len) };
                if wrote > 0 {
                    return Ok(wrote as usize);
                }
                let err = std::io::Error::last_os_error();
                // Nothing written is like a full pipe: wait and try again.
                if wrote < 0
                    && !matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    )
                {
                    return Err(err);
                }
            }
            if SIGINT_SEEN.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "stdout emit interrupted by SIGINT",
                ));
            }
            if READERS_MAY_BE_GONE.load(std::sync::atomic::Ordering::Relaxed)
                && start.elapsed() >= STALL_LIMIT
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "nobody reads it, and the capture was told to stop",
                ));
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes every test that installs the real SIGINT handler
    /// (the disposition + witness are process-global — parallel
    /// raisers would deliver SIGINT under another test's restored
    /// default and kill the test binary).
    static SIGINT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn a_note_survives_an_unwritable_stderr() {
        let mut full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("opens");
        super::write_note(&mut full, format_args!("lost"));
        let mut kept = Vec::new();
        super::write_note(&mut kept, format_args!("tick={}", 1));
        assert_eq!(kept, b"tick=1\n");
    }

    #[test]
    fn device_major_minor_splits_known_devices() {
        // The landing-note splitter: known vectors plus the glibc
        // bit formula as an independent oracle (high bits included).
        assert_eq!(device_major_minor(0), (0, 0));
        assert_eq!(device_major_minor(0x0802), (8, 2));
        assert_eq!(device_major_minor(0x0039), (0, 0x39));
        for dev in [0u64, 1, 0x0802, 0xFD00, 0x1234_5678_9ABC, u64::MAX] {
            let major = (((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000)) as u32;
            let minor = ((dev & 0xff) | ((dev >> 12) & 0xffff_ff00)) as u32;
            assert_eq!(device_major_minor(dev), (major, minor), "dev {dev:#x}");
        }
    }

    #[test]
    fn classifiers_partition_common_errnos() {
        // Each classifier fires on its own errnos and stays silent on
        // the others' (a refusal must never read as missing input).
        for errno in [libc::ENOENT, libc::ENOTDIR] {
            assert!(errno_is_missing(errno));
            assert!(!errno_is_refused(errno));
            assert!(!errno_is_absent_xattr(errno));
        }
        for errno in [libc::EPERM, libc::EACCES, libc::EOPNOTSUPP, libc::ENOTSUP] {
            assert!(!errno_is_missing(errno));
            assert!(errno_is_refused(errno));
            assert!(!errno_is_absent_xattr(errno));
        }
        assert!(!errno_is_missing(libc::ENODATA));
        assert!(!errno_is_refused(libc::ENODATA));
        assert!(errno_is_absent_xattr(libc::ENODATA));
        // Unrelated errnos classify nowhere (callers treat them as
        // internal failures, never as input/refusal).
        for errno in [libc::EIO, libc::EINVAL, 0] {
            assert!(!errno_is_missing(errno));
            assert!(!errno_is_refused(errno));
            assert!(!errno_is_absent_xattr(errno));
        }
    }

    #[test]
    fn fdinfo_mnt_id_parses_known_bodies() {
        // Seam: the parser takes the `mnt_id:` line's value and refuses
        // everything else (missing line, garbage value, empty body — callers
        // fail closed on `None`).
        assert_eq!(
            parse_fdinfo_mnt_id("pos:\t0\nflags:\t012000000\nmnt_id:\t45\nino:\t256\n"),
            Some(45)
        );
        assert_eq!(parse_fdinfo_mnt_id("mnt_id: 856\n"), Some(856));
        assert_eq!(parse_fdinfo_mnt_id("pos:\t0\nflags:\t0\n"), None);
        assert_eq!(parse_fdinfo_mnt_id("mnt_id:\tnot-a-number\n"), None);
        assert_eq!(parse_fdinfo_mnt_id(""), None);
    }

    #[test]
    fn process_root_mnt_id_names_a_live_mountinfo_row() {
        // Live seam: the process's own root mount ID parses and names a row of
        // its own `/proc/self/mountinfo` (the held root's mount is always a
        // namespace member — a no-match would fail the boot leg closed, so this
        // pins the seam against that fate on a healthy host).
        let mnt_id = process_root_mnt_id().expect("the root mnt_id reads");
        let table = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo reads");
        assert!(
            table.lines().any(|line| line
                .split_whitespace()
                .next()
                .is_some_and(|field| field.parse::<u32>().ok() == Some(mnt_id))),
            "mnt_id {mnt_id} names a mountinfo row"
        );
    }

    /// Closes owned raw fds at scope end (a panic anywhere below still
    /// runs it — no manual cleanup to skip on an early assert).
    struct CloseAll(Vec<i32>);
    impl Drop for CloseAll {
        fn drop(&mut self) {
            for fd in &self.0 {
                // SAFETY: every held fd is open (owned above).
                unsafe {
                    libc::close(*fd);
                }
            }
        }
    }

    #[test]
    fn process_root_mnt_id_survives_split_fd_table() {
        // Live proof: `/proc/self/fdinfo` resolves via the thread-group
        // leader's descriptor table, so after a worker `unshare(CLONE_FILES)`
        // the helper's freshly opened `/` fd number resolves in the WRONG
        // table. This test arranges a live fd-number collision — the worker's
        // fd Z names `/` while the shared table's fd Z names a `/proc` file (a
        // different mount) — and pins that the helper returns the true root
        // mount ID sampled before the split. `CLONE_FILES` unshare is
        // unprivileged, so this passes live, not merely by construction.
        let expected = process_root_mnt_id().expect("the root mnt_id reads");

        // The collision file must live on a mount OTHER than `/`,
        // else the wrong-table read would agree by coincidence.
        // SAFETY: `open` on a literal path with valid flags reports
        // failure via its return; the fd is closed below on every path.
        let probe = unsafe { libc::open(c"/proc".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        assert!(probe >= 0, "/proc opens");
        let probe_text = std::fs::read_to_string(format!("/proc/thread-self/fdinfo/{probe}"))
            .expect("fdinfo of the /proc fd reads");
        let probe_mnt = parse_fdinfo_mnt_id(&probe_text).expect("the /proc mnt_id parses");
        assert_ne!(
            probe_mnt, expected,
            "/proc (mnt {probe_mnt}) must sit on another mount than / (mnt {expected})"
        );

        // Fill the shared table with `/proc` dups so the worker can
        // pick a collision number Z the leader holds
        // (`F_DUPFD_CLOEXEC` takes the lowest free fd like `dup` —
        // never clobbering a live harness fd — and the CLOEXEC keeps
        // concurrent test children from inheriting the probes).
        let mut held = CloseAll(vec![probe]);
        for _ in 0..64 {
            // SAFETY: `fcntl` dup on an open fd; the new fd is owned here.
            let duped = unsafe { libc::fcntl(probe, libc::F_DUPFD_CLOEXEC, 0) };
            if duped < 0 {
                break; // fd pressure: the dups so far still collide.
            }
            held.0.push(duped);
        }
        for fd in &held.0 {
            // SAFETY: `fcntl(F_GETFD)` on an owned open fd.
            let flags = unsafe { libc::fcntl(*fd, libc::F_GETFD) };
            assert!(flags >= 0, "probe fd {fd} stays open for the CLOEXEC check");
            assert_ne!(
                flags & libc::FD_CLOEXEC,
                0,
                "probe fd {fd} stays CLOEXEC (no exec inheritance)"
            );
        }
        let z = *held.0.iter().max().expect("at least the /proc fd");
        assert!(z > 2, "the collision fd sits above stdio");

        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            // SAFETY: `unshare(CLONE_FILES)` copies only the calling
            // thread's fd table (unprivileged); the return reports
            // failure.
            if unsafe { libc::unshare(libc::CLONE_FILES) } != 0 {
                let _ = tx.send(Err(format!(
                    "unshare(CLONE_FILES): {}",
                    std::io::Error::last_os_error()
                )));
                return;
            }
            // Fill every gap below Z in the PRIVATE table so Z is
            // the lowest free fd after its close (no other thread
            // can disturb the private table, so this terminates).
            loop {
                let mut gap = None;
                for fd in 0..z {
                    // SAFETY: `fcntl(F_GETFL)` on any int reports
                    // gaps via its return.
                    if unsafe { libc::fcntl(fd, libc::F_GETFL) } < 0 {
                        gap = Some(fd);
                        break;
                    }
                }
                if gap.is_none() {
                    break;
                }
                // SAFETY: `open` on a literal path; the fd fills the
                // lowest gap.
                let filler =
                    unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                if filler < 0 {
                    let _ = tx.send(Err(format!(
                        "gap fill: {}",
                        std::io::Error::last_os_error()
                    )));
                    return;
                }
                if filler >= z {
                    // SAFETY: `filler` is open (just returned above).
                    unsafe {
                        libc::close(filler);
                    }
                    break;
                }
            }
            // SAFETY: Z is open in the private table (a `/proc` dup
            // copied at unshare time); the leader keeps its own Z.
            unsafe {
                libc::close(z);
            }
            // The collision is live only if the leader-table path
            // still resolves Z to the `/proc` mount: fail LOUDLY
            // when it does not, never pass vacuously.
            let wrong = std::fs::read_to_string(format!("/proc/self/fdinfo/{z}"))
                .ok()
                .and_then(|text| parse_fdinfo_mnt_id(&text));
            let helper = process_root_mnt_id();
            let _ = tx.send(Ok((wrong, helper)));
            // The private table (fillers, dups) dies with this thread.
        });
        worker.join().expect("the worker is reaped");
        // The asserts below need only reported values: close the probes
        // now (the guard already covers every panic path above).
        drop(held);
        let (wrong, helper) = rx
            .recv()
            .expect("the worker reports")
            .expect("unshare + gap fill succeed");
        assert_eq!(
            wrong,
            Some(probe_mnt),
            "the leader-table read of Z names the /proc mount (the live collision)"
        );
        assert_ne!(
            wrong,
            Some(expected),
            "the wrong-table value differs from the true root"
        );
        assert_eq!(
            helper,
            Some(expected),
            "the helper returns the true root mnt_id across the split table"
        );
    }

    #[test]
    fn euid_matches_libc() {
        // SAFETY: idempotent getter.
        assert_eq!(euid_is_root(), unsafe { libc::geteuid() } == 0);
    }

    /// A SIGTERM ends the window like SIGINT does, and the evidence
    /// names the signal that really arrived.
    #[test]
    fn stop_signals_set_the_flag_and_name_themselves() {
        use std::sync::atomic::Ordering;
        let _guard = SIGINT_TEST_LOCK.lock().expect("sigint serial");
        super::install_sigint_flag().expect("installs");
        super::install_sigterm_flag().expect("installs");
        for (signal, reason) in [
            (libc::SIGTERM, "sigterm"),
            (libc::SIGHUP, "sighup"),
            (libc::SIGINT, "sigint"),
        ] {
            super::SIGINT_SEEN.store(false, Ordering::Relaxed);
            // SAFETY: raises a signal whose handler was just installed.
            assert_eq!(unsafe { libc::raise(signal) }, 0);
            assert!(super::SIGINT_SEEN.load(Ordering::Relaxed));
            assert_eq!(super::stop_signal_reason(), reason);
        }
        super::SIGINT_SEEN.store(false, Ordering::Relaxed);
        // `nohup` starts a program like this.
        // SAFETY: a valid signal and the constant for "ignore".
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        super::install_sigterm_flag().expect("installs");
        // SAFETY: raises an ignored signal.
        assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        assert!(!super::SIGINT_SEEN.load(Ordering::Relaxed));
        // SAFETY: restores the default actions for the test process.
        unsafe {
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
            libc::signal(libc::SIGHUP, libc::SIG_DFL);
            libc::signal(libc::SIGXFSZ, libc::SIG_DFL);
        }
    }

    /// P7-N1 host proof: 256 KiB into a full 64 KiB pipe whose
    /// reader has stopped, then a REAL SIGINT mid-emit — the writer
    /// aborts within the task's 10 s stop budget (mechanism target
    /// ~50 ms; the pre-fix blocking `write_all` hung 11+ s), the
    /// emitter thread is joined (nothing leaked), and the pipe holds
    /// exactly the pre-fill (the abort is real — zero post-fill
    /// bytes moved). No children: one joined thread.
    #[test]
    fn interruptible_writer_aborts_full_pipe_on_fresh_sigint() {
        use std::io::Write as _;
        use std::sync::atomic::Ordering;
        let _guard = SIGINT_TEST_LOCK.lock().expect("sigint serial");
        super::install_sigint_flag().expect("installs");
        // SAFETY: `pipe2` with a valid out-pointer; fds closed below.
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "pipe creates"
        );
        let (read_fd, write_fd) = (fds[0], fds[1]);
        // Fill to EAGAIN under nonblock (the stalled-sink shape: the
        // read end stays open but is never read until after abort).
        // SAFETY: valid fds; flag or-in never clears bits.
        let saved = unsafe { libc::fcntl(write_fd, libc::F_GETFL) };
        assert!(saved >= 0, "fill flags read");
        assert_eq!(
            unsafe { libc::fcntl(write_fd, libc::F_SETFL, saved | libc::O_NONBLOCK) },
            0,
            "fill sets nonblock"
        );
        let chunk = vec![0xABu8; 65_536];
        let mut filled = 0usize;
        loop {
            // SAFETY: write end open; chunk is a valid read.
            let wrote = unsafe {
                libc::write(write_fd, chunk.as_ptr().cast::<libc::c_void>(), chunk.len())
            };
            if wrote > 0 {
                filled += wrote as usize;
                continue;
            }
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            assert!(
                errno == libc::EAGAIN || errno == libc::EWOULDBLOCK,
                "fill ends at EAGAIN, got errno {errno}"
            );
            break;
        }
        assert_eq!(filled, 65_536, "pipe capacity pre-filled");
        // Blocking again, as standard output is: the writer has to notice the
        // full pipe before it writes.
        // SAFETY: valid fd; the flags were read above.
        let restored = unsafe { libc::fcntl(write_fd, libc::F_SETFL, saved) };
        assert_eq!(restored, 0, "the pipe blocks again");
        // Emitter thread: 256 KiB through the interruptible writer
        // (manual loop — `write_all` would retry `Interrupted`,
        // exactly what the emit seam must not do).
        let (tx, rx) = std::sync::mpsc::channel();
        let emitter = std::thread::spawn(move || {
            let mut writer = super::InterruptibleWriter::new(write_fd);
            let payload = vec![0xCDu8; 262_144];
            let mut off = 0usize;
            let outcome = loop {
                if off >= payload.len() {
                    break Ok(off);
                }
                match writer.write(&payload[off..]) {
                    Ok(0) => break Err("write-zero stall".to_owned()),
                    Ok(n) => off += n,
                    Err(err) => break Err(format!("{:?}:{err}", err.kind())),
                }
            };
            let _ = tx.send(outcome);
            // SAFETY: write end owned by this thread now.
            unsafe {
                libc::close(write_fd);
            }
        });
        // Let the emitter reach its stalled poll loop, then send a
        // REAL SIGINT (async arrival during the block — the exact
        // pre-fix hang shape).
        std::thread::sleep(std::time::Duration::from_millis(200));
        let armed = std::time::Instant::now();
        // SAFETY: `raise` to self with the plain-flag handler installed.
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0, "sigint raises");
        let outcome = rx.recv_timeout(std::time::Duration::from_secs(10));
        let latency = armed.elapsed();
        // Restore the disposition + witness BEFORE asserting, so a
        // failure here cannot pollute later tests.
        // SAFETY: restoring the default disposition, no handler state.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
        }
        super::SIGINT_SEEN.store(false, Ordering::Relaxed);
        let outcome = match outcome {
            Ok(outcome) => {
                emitter.join().expect("emitter reaped");
                outcome
            }
            Err(_) => {
                // Hung past the task budget (the pre-fix shape): close
                // the read end so the emitter errors out, then reap it
                // before failing — never leak the thread.
                // SAFETY: read end owned here.
                unsafe {
                    libc::close(read_fd);
                }
                emitter.join().expect("emitter reaped");
                panic!("emitter still blocked {latency:?} after fresh SIGINT (pre-fix hang)");
            }
        };
        assert!(
            latency < std::time::Duration::from_secs(10),
            "abort within the stop budget: {latency:?}"
        );
        match outcome {
            Err(detail) => assert!(
                detail.starts_with("Interrupted:"),
                "fresh SIGINT maps to Interrupted, got {detail}"
            ),
            Ok(off) => {
                panic!("emitter completed {off} bytes into a full pipe (expected the stall abort)")
            }
        }
        // The abort is real: drain holds exactly the pre-fill (zero
        // post-fill bytes moved — the writer was truly stalled).
        let mut drained = 0usize;
        let mut sink = vec![0u8; 65_536];
        loop {
            // SAFETY: read end open; sink is a valid write.
            let got = unsafe {
                libc::read(
                    read_fd,
                    sink.as_mut_ptr().cast::<libc::c_void>(),
                    sink.len(),
                )
            };
            if got <= 0 {
                break;
            }
            drained += got as usize;
        }
        // SAFETY: read end owned here.
        unsafe {
            libc::close(read_fd);
        }
        assert_eq!(drained, 65_536, "exactly the pre-fill drains");
    }

    /// Other programs, and our own standard input in a terminal, use the same
    /// open file. Its flags must stay as they are, also while we write.
    #[test]
    fn the_writer_leaves_the_open_file_as_it_is() {
        use std::io::Write as _;
        use std::os::fd::AsRawFd as _;
        let (_reader, pipe) = std::io::pipe().expect("pipe creates");
        // SAFETY: valid fd; `F_GETFL` reports failure via its return.
        let flags = || unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
        let before = flags();
        assert!(before >= 0, "flags read");
        assert_eq!(before & libc::O_NONBLOCK, 0, "a pipe starts blocking");
        let mut writer = super::InterruptibleWriter::new(pipe.as_raw_fd());
        assert_eq!(flags(), before, "after construction");
        writer.write_all(b"text").expect("writes");
        assert_eq!(flags(), before, "after a write");
    }

    #[test]
    fn sigint_install_raise_sets_flag() {
        // 4B-M5: the installed handler records arrival; the test
        // restores the default disposition + clears the flag so no
        // other test observes either. Serialized (see
        // `SIGINT_TEST_LOCK`): a parallel raiser would kill us.
        let _guard = SIGINT_TEST_LOCK.lock().expect("sigint serial");
        super::install_sigint_flag().expect("installs");
        assert!(!super::SIGINT_SEEN.load(std::sync::atomic::Ordering::Relaxed));
        // SAFETY: `raise` to self with a plain-flag handler installed.
        unsafe {
            assert_eq!(libc::raise(libc::SIGINT), 0);
        }
        assert!(super::SIGINT_SEEN.load(std::sync::atomic::Ordering::Relaxed));
        // SAFETY: restoring the default disposition, no handler state.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
        }
        super::SIGINT_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn only_an_unused_process_id_is_gone() {
        assert!(!process_is_gone(std::process::id()));
        assert!(!process_is_gone(1), "another user's process answers EPERM");
        assert!(!process_is_gone(0), "the idle task always exists");
        assert!(!process_is_gone(u32::MAX), "not a process ID");
        let mut child = std::process::Command::new("true").spawn().expect("spawn");
        let id = child.id();
        // Not reaped yet: even a zombie still has its ID.
        assert!(!process_is_gone(id));
        child.wait().expect("reap");
        assert!(process_is_gone(id));
    }

    /// A pipe that is full, and both of its ends.
    fn full_pipe() -> (std::io::PipeReader, std::io::PipeWriter) {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        while writable_within(writer.as_raw_fd(), 0) {
            writer.write_all(&[0; WRITE_LEN]).expect("fill");
        }
        (reader, writer)
    }

    /// `Popen(..., stderr=PIPE)` and nobody reads until the end.
    #[test]
    fn messages_that_nobody_reads_are_left_out() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        static STALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let (mut reader, writer) = full_pipe();
        let mut messages = std::io::LineWriter::new(Messages {
            fd: writer.as_raw_fd(),
            stalled: &STALLED,
        });
        let start = std::time::Instant::now();
        for line in 0..100 {
            writeln!(messages, "line {line}").expect("left out");
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "only the first line waits"
        );
        reader.read_exact(&mut [0; 2 * WRITE_LEN]).expect("read");
        writeln!(messages, "read again").expect("written");
        drop((messages, writer));
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).expect("read");
        assert!(rest.ends_with(b"\0read again\n"));
    }
}
