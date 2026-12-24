// SPDX-License-Identifier: GPL-3.0-or-later
//! Raw `BPF_MAP_CREATE`.

use crate::probe::bpf_sys::{BPF_MAP_CREATE, MapAttr, bpf, last_errno};
use core::ffi::{c_long, c_void};

/// Plain 16-byte map attr.
pub(crate) fn plain_map_attr(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> MapAttr {
    MapAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
    }
}

/// Raw `BPF_MAP_CREATE`; returns the fd or -1 (see `last_errno`).
///
/// Crate-private: reached only via the load facet's instantiate path.
pub(crate) fn map_create_raw(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> c_long {
    with_locked_memory(
        || map_create_once(map_type, key_size, value_size, max_entries),
        raise_memlock_limit,
    )
}

/// Runs `create`, and once more after `raise` when the kernel refuses with
/// `EPERM`: before 5.11 it charges maps and programs to the locked-memory
/// limit of the process, which is often only 64 KiB.
fn with_locked_memory(mut create: impl FnMut() -> c_long, raise: impl FnOnce() -> bool) -> c_long {
    let ret = create();
    if ret < 0 && last_errno() == libc::EPERM && raise() {
        create()
    } else {
        ret
    }
}

/// Lifts the locked-memory limit of this process. `false` when there is
/// none, or when that is not permitted (`EPERM` again).
fn raise_memlock_limit() -> bool {
    let mut now = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let none = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: both point to live structs of the right type.
    unsafe {
        libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut now) == 0
            && now.rlim_cur != libc::RLIM_INFINITY
            && libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const none) == 0
    }
}

fn map_create_once(map_type: u32, key_size: u32, value_size: u32, max_entries: u32) -> c_long {
    // SAFETY: `attr` is a live stack struct; size matches its type.
    unsafe {
        let mut attr = plain_map_attr(map_type, key_size, value_size, max_entries);
        bpf(
            BPF_MAP_CREATE,
            (&raw mut attr).cast::<c_void>(),
            size_of::<MapAttr>() as u32,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_locked_memory_refusal_is_tried_again_with_a_higher_limit() {
        let fail = |errno: i32| {
            // SAFETY: this thread's own errno.
            unsafe { *libc::__errno_location() = errno };
            -1
        };
        let mut calls = 0;
        let ret = with_locked_memory(
            || {
                calls += 1;
                if calls == 1 { fail(libc::EPERM) } else { 7 }
            },
            || true,
        );
        assert_eq!((ret, calls), (7, 2));
        // No higher limit to get, or another reason: the answer stands.
        let ret = with_locked_memory(|| fail(libc::EPERM), || false);
        assert_eq!((ret, last_errno()), (-1, libc::EPERM));
        let never = || -> bool { panic!("the limit is not the reason") };
        assert_eq!(with_locked_memory(|| fail(libc::EINVAL), never), -1);
        assert_eq!(with_locked_memory(|| 3, never), 3);
    }

    #[test]
    fn plain_attr_is_todays_16_bytes() {
        let attr = plain_map_attr(2, 4, 76, 1);
        assert_eq!(attr.map_type, 2);
        assert_eq!(attr.key_size, 4);
        assert_eq!(attr.value_size, 76);
        assert_eq!(attr.max_entries, 1);
        assert_eq!(size_of::<MapAttr>(), 16);
    }
}
