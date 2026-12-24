// SPDX-License-Identifier: GPL-3.0-or-later
//! What the tests that need root share: `scripts/root-tests.py` runs them.

use std::path::PathBuf;
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

/// Whether the test runs as root.
#[must_use]
pub fn is_root() -> bool {
    // SAFETY: only reads the user of this process.
    unsafe { libc::geteuid() == 0 }
}

/// Whether the kernel has type data.
#[must_use]
pub fn btf_available() -> bool {
    std::fs::metadata("/sys/kernel/btf/vmlinux").is_ok()
}

/// Whether the test `name` can run here. Says why when it cannot.
#[must_use]
pub fn root_and_btf(name: &str) -> bool {
    if !is_root() {
        println!("SKIP: {name} requires root (euid != 0)");
        return false;
    }
    if !btf_available() {
        println!("SKIP: {name} requires /sys/kernel/btf/vmlinux");
        return false;
    }
    true
}

/// The version of the running kernel.
#[must_use]
pub fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_or_else(|_| "?".to_owned(), |s| s.trim().to_owned())
}

/// `0` or `1`, as the kernel says it.
#[must_use]
pub fn fips_state() -> String {
    std::fs::read_to_string("/proc/sys/crypto/fips_enabled")
        .map_or_else(|_| "unreadable".to_owned(), |s| s.trim().to_owned())
}

/// The sensor that `cargo xtask build --bpf` built.
#[must_use]
pub fn kcrypto_object_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/kryprobe-bpf/kcrypto.bpf.o")
}

/// # Panics
/// When it was not built.
#[must_use]
pub fn kcrypto_bytes() -> Vec<u8> {
    let path = kcrypto_object_path();
    std::fs::read(&path)
        .unwrap_or_else(|err| panic!("{}: {err}; run `cargo xtask build --bpf`", path.display()))
}

/// Makes this process, and the programs it starts, take the sensor of this
/// build, which has no pins.
pub fn use_built_object() {
    let path = kcrypto_object_path();
    if path.is_file() {
        // SAFETY: before the test starts threads.
        unsafe { std::env::set_var("KRYPROBE_BPF_DIR", path) };
    }
    // SAFETY: as above.
    unsafe { std::env::set_var("KRYPROBE_ALLOW_UNPINNED", "1") };
}

/// A killed process ends within milliseconds, unless it hangs in the kernel.
pub const REAP_GRACE: Duration = Duration::from_secs(5);

/// Waits for a killed process, but not longer than `grace`.
///
/// # Errors
/// It still runs, or cannot be waited for.
pub fn reap_after_kill(child: &mut Child, grace: Duration) -> Result<ExitStatus, String> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if start.elapsed() >= grace {
                    return Err(format!("still running {grace:?} after kill"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(format!("unwaitable after kill: {err}")),
        }
    }
}

/// Kills the process when the test ends, also when it fails.
#[derive(Debug)]
pub struct KillOnDrop(pub Option<Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = reap_after_kill(&mut child, REAP_GRACE);
        }
    }
}
