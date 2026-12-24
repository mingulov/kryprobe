// SPDX-License-Identifier: GPL-3.0-or-later
//! Safe topology fault injection: real callers, invalid map fds, no kernel writes.

use super::*;
use std::cell::Cell;

type Topology = (Option<&'static str>, u32);

thread_local! {
    static TOPOLOGY: Cell<Option<Topology>> = const { Cell::new(None) };
    static BPF_CALLS: Cell<usize> = const { Cell::new(0) };
    static FORCED_ERRNO: Cell<Option<i32>> = const { Cell::new(None) };
    /// Type, ID, key and value size that the kernel says a map has.
    static MAP_INFO: Cell<Option<[u32; 4]>> = const { Cell::new(None) };
}

pub(super) fn topology() -> Option<Topology> {
    TOPOLOGY.get()
}

// Observe the real syscall boundary; never emulate a successful lookup.
pub(super) unsafe fn bpf(cmd: u32, attr: *mut c_void, size: u32) -> core::ffi::c_long {
    BPF_CALLS.set(BPF_CALLS.get() + 1);
    if let Some(errno) = FORCED_ERRNO.get() {
        // SAFETY: errno is thread-local; this only injects a failure.
        unsafe { *libc::__errno_location() = errno };
        return -1;
    }
    if let Some(info) = MAP_INFO.get()
        && cmd == BPF_OBJ_GET_INFO_BY_FD
    {
        // SAFETY: the caller passes this structure, with room for four words.
        unsafe {
            let attr = &*attr.cast::<ObjInfoAttr>();
            assert_eq!(attr.info_len as usize, size_of_val(&info));
            (attr.info as *mut [u32; 4]).write(info);
        }
        return 0;
    }
    unsafe { crate::probe::bpf_sys::bpf(cmd, attr, size) }
}

/// Run with every map syscall failing with `errno` (never succeeding).
pub(crate) fn with_failing_bpf<T>(errno: i32, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<i32>);
    impl Drop for Restore {
        fn drop(&mut self) {
            FORCED_ERRNO.set(self.0);
        }
    }
    let _restore = Restore(FORCED_ERRNO.replace(Some(errno)));
    run()
}

pub(crate) fn with_topology<T>(text: Option<&'static str>, run: impl FnOnce() -> T) -> (T, usize) {
    struct Restore(Option<Topology>, usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            TOPOLOGY.set(self.0);
            BPF_CALLS.set(self.1);
        }
    }
    let _restore = Restore(TOPOLOGY.replace(Some((text, 4))), BPF_CALLS.replace(0));
    let result = run();
    (result, BPF_CALLS.get())
}

pub(crate) fn bad_fd() -> OwnedFd {
    // SAFETY: -1 never owns a resource; every syscall fails before copying.
    unsafe { OwnedFd::from_raw_fd(-1) }
}

pub(crate) fn sensor() -> crate::btf_resolve::ConfiguredKcrypto {
    use crate::bpfloader::{KcryptoMaps, LoadedKcrypto};
    crate::btf_resolve::ConfiguredKcrypto {
        loaded: LoadedKcrypto {
            maps: KcryptoMaps {
                config: bad_fd(),
                agg: bad_fd(),
                total: bad_fd(),
                ident: bad_fd(),
                ring: bad_fd(),
                who: bad_fd(),
                stack: bad_fd(),
                err: bad_fd(),
                params: bad_fd(),
                keylen: bad_fd(),
                key_at: bad_fd(),
                drops: bad_fd(),
                ctx: bad_fd(),
                ctx_drops: bad_fd(),
                ctl_closed: bad_fd(),
                ctx_ovf: bad_fd(),
                ctl_count: bad_fd(),
                attr_loss: bad_fd(),
                qskip: bad_fd(),
                library: bad_fd(),
                library_who: bad_fd(),
                library_functions: bad_fd(),
            },
            progs: Vec::new(),
            symbols: Vec::new(),
            starts: Vec::new(),
            library: crate::bpfloader::LibraryCode::default(),
            kind: crate::probe_kind::ProbeKind::Trampoline,
            softirqs_known: true,
        },
        links: Vec::new(),
        start_links: Vec::new(),
        points: Vec::new(),
        library: None,
        counting_since_ns: 0,
    }
}

pub(crate) fn spine() -> crate::bpfloader::LoadedSpine {
    use crate::bpfloader::{LoadedSpine, SpineMaps, SpineProgs};
    LoadedSpine {
        maps: SpineMaps {
            config: bad_fd(),
            start: bad_fd(),
            count: bad_fd(),
            events: bad_fd(),
            loss: bad_fd(),
        },
        progs: SpineProgs {
            entry: bad_fd(),
            ret: bad_fd(),
        },
    }
}

pub(crate) fn assert_refused<T: std::fmt::Debug>(
    result: Result<T, MapOpsError>,
    calls: usize,
    errno: i32,
) {
    assert_eq!(
        result.unwrap_err(),
        MapOpsError::LookupFailed {
            stage: "percpu/possible-cpus".to_owned(),
            errno,
        }
    );
    assert_eq!(
        calls, 0,
        "untrusted topology must refuse before any BPF call"
    );
}

/// The kernel does not know the length of a buffer. With a stale size it wrote
/// 48 bytes into one of 16.
#[test]
fn a_buffer_of_another_size_is_refused_before_the_kernel_uses_it() {
    const HASH: u32 = 1;
    const PERCPU_HASH: u32 = 5;
    let errno = |result: Result<(), MapOpsError>| match result {
        Err(MapOpsError::LookupFailed { errno, .. } | MapOpsError::UpdateFailed { errno, .. }) => {
            errno
        }
        other => panic!("{other:?}"),
    };
    let next = |key: Option<&[u8]>, len| {
        // SAFETY: there is no map; only the check can pass.
        errno(unsafe { map_get_next_key(&bad_fd(), key, len, "t") }.map(drop))
    };
    let lookup = |key: &[u8], len| {
        // SAFETY: as above.
        errno(unsafe { map_lookup_bytes(&bad_fd(), key, len, "t") }.map(drop))
    };
    let update = |key: &[u8], value: &[u8]| errno(map_update_bytes(&bad_fd(), key, value, "t"));
    let delete = |key: &[u8]| errno(map_delete(&bad_fd(), key, "t").map(drop));
    // The right sizes reach the map, which is none here.
    let (reaches, refused) = (libc::EBADF, libc::EMSGSIZE);
    let ((), _) = with_topology(Some("0-3"), || {
        MAP_INFO.set(Some([PERCPU_HASH, 7, 48, 12]));
        assert_eq!(map_key_len(&bad_fd(), "t"), Ok(48));
        assert_eq!(
            (next(None, 48), next(Some(&[0; 48]), 48)),
            (reaches, reaches)
        );
        assert_eq!((next(None, 16), next(None, 49)), (refused, refused));
        assert_eq!(
            next(Some(&[0; 16]), 48),
            refused,
            "the kernel reads this one"
        );
        // 12 bytes take 16 for each of four CPUs.
        assert_eq!(lookup(&[0; 48], 64), reaches);
        assert_eq!(
            (lookup(&[0; 48], 12), lookup(&[0; 48], 48)),
            (refused, refused)
        );
        assert_eq!(lookup(&[0; 32], 64), refused);
        assert_eq!(update(&[0; 48], &[0; 64]), reaches);
        assert_eq!(
            (update(&[0; 48], &[0; 12]), update(&[0; 8], &[0; 64])),
            (refused, refused)
        );
        assert_eq!((delete(&[0; 48]), delete(&[0; 40])), (reaches, refused));
        MAP_INFO.set(Some([PERCPU_HASH, 7, 4, 8]));
        assert_eq!(
            errno(map_lookup_percpu_sum(&bad_fd(), 0, "t").map(drop)),
            reaches
        );
        assert_eq!(errno(map_lookup(&bad_fd(), 0, "t").map(drop)), refused);
        MAP_INFO.set(Some([HASH, 7, 4, 8]));
        assert_eq!(
            errno(map_lookup_percpu_sum(&bad_fd(), 0, "t").map(drop)),
            refused
        );
        assert_eq!(errno(map_lookup(&bad_fd(), 0, "t").map(drop)), reaches);
        assert_eq!(errno(map_update(&bad_fd(), 0, 1, "t")), reaches);
        MAP_INFO.set(Some([HASH, 7, 16, 8]));
        assert_eq!(errno(map_update(&bad_fd(), 0, 1, "t")), refused);
        MAP_INFO.set(None);
    });
}

#[test]
fn unavailable_topology_refuses_scalar_lookup_before_bpf() {
    let (result, calls) = with_topology(None, || map_lookup_percpu_sum(&bad_fd(), 0, "unit/count"));
    assert_refused(result, calls, libc::ENODATA);
}

#[test]
fn malformed_topology_refuses_scalar_lookup_before_bpf() {
    for text in [
        "", "garbage", "0-100000", "0-1", "0,0", "0-3,2-4", "+1", "65536",
    ] {
        let (result, calls) = with_topology(Some(text), || {
            map_lookup_percpu_sum(&bad_fd(), 0, "unit/count")
        });
        assert_refused(result, calls, libc::EINVAL);
    }
}

#[test]
fn offline_possible_lanes_are_sized_and_folded() {
    let (result, calls) = with_topology(Some("0-3,8-11"), || {
        assert_eq!(
            percpu_buffer_len(9),
            Ok((8, 128)),
            "each lane rounds up to eight bytes"
        );
        assert_eq!(percpu_buffer_len(80), Ok((8, 640)));
        assert_eq!(percpu_buffer_len(120), Ok((8, 960)));
        let (ncpu, value_len) = percpu_buffer_len(8).unwrap();
        assert_eq!((ncpu, value_len), (8, 64));
        // The final four lanes are offline. Their saved counts still contribute.
        let raw: Vec<u8> = [1u64, 2, 3, 4, 10, 20, 30, 40]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect();
        crate::kcrypto_backend::fold_drop_lanes(&raw, ncpu)
    });
    assert_eq!(result, Some(110));
    assert_eq!(calls, 0);
}

#[test]
fn percpu_allocation_size_refuses_overflow() {
    for value_size in [0, usize::MAX, usize::MAX / 8 + 1] {
        let (result, calls) = with_topology(Some("0-7"), || percpu_buffer_len(value_size));
        assert_eq!(
            result.unwrap_err(),
            MapOpsError::LookupFailed {
                stage: "percpu/value-size".to_owned(),
                errno: libc::EOVERFLOW,
            }
        );
        assert_eq!(calls, 0);
    }
}

#[test]
fn valid_topology_reaches_real_lookup_error() {
    let (result, calls) = with_topology(Some("0-7"), || {
        map_lookup_percpu_sum(&bad_fd(), 0, "unit/count")
    });
    assert_eq!(
        result,
        Err(MapOpsError::LookupFailed {
            stage: "unit/count".to_owned(),
            errno: libc::EBADF,
        })
    );
    assert_eq!(calls, 1, "valid topology must reach the real syscall");
}

#[test]
fn unavailable_topology_refuses_snapshot_callers_before_bpf() {
    let sensor = sensor();
    let (result, calls) = with_topology(None, || crate::kcrypto_snapshot::snapshot_rows(&sensor));
    assert_refused(result, calls, libc::ENODATA);
}

#[test]
fn unavailable_topology_refuses_who_snapshot_before_bpf() {
    use crate::kcrypto_backend::{SnapshotError, snapshot_who};
    let sensor = sensor();
    let (result, calls) = with_topology(None, || snapshot_who(&sensor));
    assert_refused(
        result.map_err(|SnapshotError::Map(err)| err),
        calls,
        libc::ENODATA,
    );
}

#[test]
fn unavailable_topology_refuses_drop_snapshot_before_bpf() {
    use crate::kcrypto_backend::{SnapshotError, snapshot_drops};
    let sensor = sensor();
    let (result, calls) = with_topology(None, || snapshot_drops(&sensor));
    assert_refused(
        result.map_err(|SnapshotError::Map(err)| err),
        calls,
        libc::ENODATA,
    );
}
