// SPDX-License-Identifier: GPL-3.0-or-later
use kryprobe_privilege::library_counts::CountSeconds;
use kryprobe_privilege::{LocalPrivilegedAuthority, host};
use std::{
    io::Write,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
pub(crate) fn run(seconds: CountSeconds, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    if host::install_sigint_flag()
        .and_then(|()| host::install_sigterm_flag())
        .is_err()
    {
        let _ = writeln!(err, "library-counts: could not install stop handler");
        return 4;
    }
    let window = LocalPrivilegedAuthority.start_library_counts(seconds);
    let attached = window.attached();
    if attached > 0 {
        if writeln!(
            err,
            "library-counts: attached {attached}/2; sample window open"
        )
        .and_then(|()| err.flush())
        .is_err()
        {
            return 1;
        }
        let start = Instant::now();
        let duration = Duration::from_secs(u64::from(seconds.get()));
        while !host::SIGINT_SEEN.load(Ordering::Relaxed) {
            let Some(rem) = duration.checked_sub(start.elapsed()) else {
                break;
            };
            std::thread::sleep(rem.min(Duration::from_millis(50)));
        }
    }
    let (code, value) = window.finish(host::SIGINT_SEEN.load(Ordering::Relaxed));
    if serde_json::to_writer(&mut *out, &value).is_err() || writeln!(out).is_err() {
        1
    } else {
        code
    }
}
