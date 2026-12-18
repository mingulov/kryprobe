// SPDX-License-Identifier: GPL-3.0-or-later
//! Fixed system-wide library-entry counts, explicitly invoked and independent
//! of the API-return sensor. No context reads, perf/ring events or stored pins.
mod counter;
use crate::attach::{AttachError, OwnedLink, attach_group_tracing};
use crate::bpfloader::{insns_to_bytes, mapcreate::map_create_raw, progload::prog_load_fentry_raw};
use crate::btf::{Btf, SplitBtf};
use crate::btf_resolve::{BtfError, find_btf_where, system_object};
use crate::fd::OwnedFd;
use crate::local::LocalPrivilegedAuthority;
use crate::mapops::{map_lookup_bytes, percpu_buffer_len};
use crate::probe::bpf_sys::{BPF_TRACE_FENTRY, fd_or_errno, obj_get_info};
use kryprobe_core::ProgramId;
use kryprobe_core::attach::{CookieAllocator, GenerationGuard, LinkGroup};
use kryprobe_core::ids::PlanGeneration;
use kryprobe_core::plan::TargetScope;
use serde_json::{Value, json};
use std::time::Instant;
const NAMES: [&str; 2] = [
    "chacha20poly1305_encrypt_sg_inplace",
    "chacha20poly1305_decrypt_sg_inplace",
];
const MODULE: &str = "libchacha20poly1305";
const MAX_BTF: usize = 32 * 1024 * 1024;

/// Explicit requested duration, validated before attempting a privileged operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountSeconds(u16);
impl CountSeconds {
    /// Admit bounded, nonzero windows only.
    pub fn new(n: u16) -> Option<Self> {
        (1..=300).contains(&n).then_some(Self(n))
    }
    /// Requested seconds.
    pub fn get(self) -> u16 {
        self.0
    }
}
#[derive(Clone, Copy)]
struct Refusal(&'static str, Option<i32>);
type Result<T> = std::result::Result<T, Refusal>;
impl Refusal {
    fn new(s: &'static str) -> Self {
        Self(s, None)
    }
    fn os(s: &'static str, n: i32) -> Self {
        Self(s, Some(n))
    }
}
fn btf_err(e: BtfError) -> Refusal {
    match e {
        BtfError::BadPrototype { .. } => Refusal::new("prototype_mismatch"),
        _ => Refusal::new("btf_malformed"),
    }
}
// The actual kernel owns this name and BTF handle. Userspace BTF, including
// anonymous or same-named objects, never selects a target. No sysfs namespace
// alias can substitute type IDs from another image.
fn named_kernel_btf(name: &str) -> std::result::Result<Option<OwnedFd>, i32> {
    find_btf_where(|fd| {
        let mut bytes = [0u8; 128];
        let mut info = [0u8; 32];
        info[16..24].copy_from_slice(&(bytes.as_mut_ptr() as u64).to_ne_bytes());
        info[24..28].copy_from_slice(&(bytes.len() as u32).to_ne_bytes());
        let got = obj_get_info(fd.as_raw_fd(), &mut info)?;
        matches_kernel_name(got, &info, &bytes, name.as_bytes())
    })
}
fn matches_kernel_name(
    got: u32,
    info: &[u8; 32],
    bytes: &[u8; 128],
    name: &[u8],
) -> std::result::Result<bool, i32> {
    if got < 32 {
        return Err(libc::EOPNOTSUPP);
    }
    match u32::from_ne_bytes(info[28..32].try_into().unwrap()) {
        0 => return Ok(false),
        1 => (),
        _ => return Err(libc::EIO),
    }
    let n = u32::from_ne_bytes(info[24..28].try_into().unwrap()) as usize;
    if n == 0 || n >= bytes.len() || bytes[n] != 0 || bytes[..n].contains(&0) {
        return Err(libc::EIO);
    }
    Ok(&bytes[..n] == name)
}
// Read the exact object we later use for attachment, not a second sysfs lookup
// by mutable module name. Refuse non-kernel BTF, unsupported info, or size drift.
fn kernel_image(fd: &OwnedFd) -> Result<Vec<u8>> {
    let mut info = [0u8; 32];
    let query = |buf: &mut [u8]| -> Result<()> {
        let got = obj_get_info(fd.as_raw_fd(), buf)
            .map_err(|e| Refusal::os("kernel_btf_read_refused", e))?;
        if got < 32 || u32::from_ne_bytes(buf[28..32].try_into().unwrap()) != 1 {
            return Err(Refusal::new("not_kernel_btf"));
        }
        Ok(())
    };
    query(&mut info)?;
    let size = u32::from_ne_bytes(info[8..12].try_into().unwrap()) as usize;
    if size == 0 || size > MAX_BTF {
        return Err(Refusal::new("btf_budget"));
    }
    let mut data = vec![0u8; size];
    info = [0; 32];
    info[..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
    info[8..12].copy_from_slice(&(size as u32).to_ne_bytes());
    query(&mut info)?;
    if u32::from_ne_bytes(info[8..12].try_into().unwrap()) as usize != size {
        return Err(Refusal::new("btf_size_changed"));
    }
    Ok(data)
}
struct Attached {
    map: OwnedFd,
    _link: OwnedLink,
    origin: &'static str,
    attached_from: u64,
    attached_by: u64,
}
/// Opaque live observer. Dropping it closes every unpinned link and map.
pub struct LibraryWindow {
    requested: CountSeconds,
    epoch: Instant,
    rows: [Result<Attached>; 2],
}
fn stamp(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX)
}
fn attach(id: u32, module_fd: Option<&OwnedFd>, epoch: Instant) -> Result<Attached> {
    let map = fd_or_errno(map_create_raw(6, 4, 16, 1, None))
        .map_err(|e| Refusal::os("map_refused", e))?;
    let insns = counter::recipe(map.as_raw_fd());
    let bytes = insns_to_bytes(&insns);
    let mut log = vec![0u8; 65536];
    let prog = fd_or_errno(prog_load_fentry_raw(
        "kp_libentry",
        &bytes,
        insns.len() as u32,
        id,
        module_fd.map_or(0, OwnedFd::as_raw_fd),
        &mut log,
        None,
    ))
    .map_err(|e| Refusal::os("program_refused", e))?;
    let generation = PlanGeneration::new(1);
    let range = CookieAllocator::new(generation)
        .allocate(1)
        .map_err(|_| Refusal::new("scope_refused"))?;
    let group = LinkGroup::from_range(
        system_object(),
        ProgramId::KCryptoLibraryCount,
        TargetScope::System,
        true,
        range,
    );
    let attached_from = stamp(epoch);
    let link = attach_group_tracing(
        &group,
        &GenerationGuard { generation },
        &prog,
        BPF_TRACE_FENTRY,
    )
    .map_err(|e| match e {
        AttachError::LinkFailed { errno, .. } => Refusal::os("attach_refused", errno),
        _ => Refusal::new("scope_refused"),
    })?;
    Ok(Attached {
        map,
        _link: link,
        origin: if module_fd.is_some() {
            MODULE
        } else {
            "vmlinux"
        },
        attached_from,
        attached_by: stamp(epoch),
    })
}
fn resolve_and_attach(epoch: Instant) -> Result<[Result<Attached>; 2]> {
    let base_fd = named_kernel_btf("vmlinux")
        .map_err(|e| Refusal::os("base_btf_discovery_refused", e))?
        .ok_or(Refusal::new("base_btf_unavailable"))?;
    let bytes = kernel_image(&base_fd)?;
    let base = Btf::parse(&bytes).map_err(btf_err)?;
    let base_view = SplitBtf::new(&base, &base);
    let ids = NAMES.map(|n| base_view.sg_library_site(n, false).map_err(btf_err));
    // The optional module is never loaded for the user. Look up only its one
    // canonical kernel BTF owner, and only for anchors absent from base.
    let mut module = None;
    if ids.iter().any(|id| matches!(id, Ok(None))) {
        module = Some((|| {
            let fd = named_kernel_btf(MODULE)
                .map_err(|e| Refusal::os("module_btf_discovery_refused", e))?
                .ok_or(Refusal::new("not_in_base_or_loaded_library_btf"))?;
            let data = kernel_image(&fd)?;
            Ok((fd, data))
        })());
    }
    let view = module.as_ref().map(|m| match m {
        Ok((fd, bytes)) => Btf::parse(bytes).map(|b| (fd, b)).map_err(btf_err),
        Err(e) => Err(*e),
    });
    Ok(std::array::from_fn(|i| match ids[i] {
        Ok(Some(id)) => attach(id, None, epoch),
        Err(e) => Err(e),
        Ok(None) => match view.as_ref() {
            Some(Ok((fd, b))) => match SplitBtf::new(&base, b)
                .sg_library_site(NAMES[i], true)
                .map_err(btf_err)
            {
                Ok(Some(id)) => attach(id, Some(fd), epoch),
                Ok(None) => Err(Refusal::new("not_in_base_or_loaded_library_btf")),
                Err(e) => Err(e),
            },
            Some(Err(e)) => Err(*e),
            None => Err(Refusal::new("not_in_base_or_loaded_library_btf")),
        },
    }))
}
impl LocalPrivilegedAuthority {
    /// Start only the two compiled-in count witnesses. No path, target, token,
    /// program bytes or attach address can be supplied by the caller.
    pub fn start_library_counts(&self, requested: CountSeconds) -> LibraryWindow {
        let epoch = Instant::now();
        let rows = resolve_and_attach(epoch).unwrap_or_else(|e| [Err(e), Err(e)]);
        LibraryWindow {
            requested,
            epoch,
            rows,
        }
    }
}
impl std::fmt::Debug for LibraryWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LibraryWindow")
            .field("attached", &self.attached())
            .finish_non_exhaustive()
    }
}
impl LibraryWindow {
    /// Attached fixed targets; no numerical claims about their traffic yet.
    pub fn attached(&self) -> usize {
        self.rows.iter().filter(|r| r.is_ok()).count()
    }
    /// Bound the actual attachment and map sample per target. This is NOT a
    /// global cut; the maps are sampled sequentially and no counts are added.
    pub fn finish(self, stopped: bool) -> (i32, Value) {
        self.finish_with(stopped, sample_map)
    }

    fn finish_with(
        self,
        stopped: bool,
        mut sample: impl FnMut(&OwnedFd) -> Result<u64>,
    ) -> (i32, Value) {
        let attached_count = self.attached();
        let mut good = 0;
        let mut rows = Vec::with_capacity(NAMES.len());
        for (name, outcome) in NAMES.into_iter().zip(self.rows) {
            let unavailable = |r: Refusal| {
                json!({
                    "symbol":name,"state":r.0,"errno":r.1,"observed_entries":null
                })
            };
            let attached = match outcome {
                Ok(a) => a,
                Err(e) => {
                    rows.push(unavailable(e));
                    continue;
                }
            };
            let before = stamp(self.epoch);
            let result = sample(&attached.map);
            let after = stamp(self.epoch);
            let mut row = match result {
                Ok(n) => {
                    good += 1;
                    json!({"symbol":name,"state":"observed","observed_entries":n})
                }
                Err(e) => unavailable(e),
            };
            row["btf_owner"] = json!(attached.origin);
            row["attach_us"] = json!([attached.attached_from, attached.attached_by]);
            row["sample_us"] = json!([before, after]);
            rows.push(row);
        }
        let code = if attached_count == 0 {
            4
        } else if good != 2 || stopped {
            3
        } else {
            0
        };
        (
            code,
            json!({"schema":"kryprobe/library-entry-counts/v1","population":"system","edge":"entry","clock":"monotonic_us_since_start","sampling":"sequential_per_cpu_map_reads","requested_seconds":self.requested.get(),"interrupted":stopped,"loss_known":false,"points":rows}),
        )
    }
}

fn sample_map(map: &OwnedFd) -> Result<u64> {
    let (_, len) = percpu_buffer_len(16).map_err(|_| Refusal::new("cpu_layout_unknown"))?;
    // SAFETY: this handle only owns our 4-byte-key/16-byte per-CPU array.
    let bytes = unsafe { map_lookup_bytes(map, &0u32.to_ne_bytes(), len, "library-counts") }
        .map_err(|err| match err {
            crate::mapops::MapOpsError::LookupFailed { errno, .. } => {
                Refusal::os("counter_read_refused", errno)
            }
            _ => Refusal::new("counter_read_refused"),
        })?;
    counter::fold(&bytes).map_err(Refusal::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, IntoRawFd};
    fn pipe_fd() -> (std::io::PipeReader, OwnedFd) {
        let (r, w) = std::io::pipe().unwrap();
        // SAFETY: into_raw_fd transferred ownership of the pipe writer.
        (r, unsafe { OwnedFd::from_raw_fd(w.into_raw_fd()) })
    }
    fn closed(r: &std::io::PipeReader) -> bool {
        let mut f = libc::pollfd {
            fd: r.as_raw_fd(),
            events: libc::POLLHUP,
            revents: 0,
        };
        // SAFETY: a live one-element pollfd, bounded 100ms.
        unsafe { libc::poll(&raw mut f, 1, 100) == 1 && f.revents & libc::POLLHUP != 0 }
    }
    #[test]
    fn interrupted_or_partial_remains_separate_from_zero_and_drops_all_handles() {
        for (stopped, n, refuse_read) in [(false, 0, false), (true, 12, false), (false, 0, true)] {
            let (rm, map) = pipe_fd();
            let (rl, link) = pipe_fd();
            let a = Attached {
                map,
                _link: OwnedLink::from_fd(link),
                origin: "vmlinux",
                attached_from: 0,
                attached_by: 0,
            };
            let window = LibraryWindow {
                requested: CountSeconds::new(2).unwrap(),
                epoch: Instant::now(),
                rows: [Ok(a), Err(Refusal::os("attach_refused", libc::EINVAL))],
            };
            assert_eq!(window.attached(), 1);
            let (code, x) = window.finish_with(stopped, |_| {
                if refuse_read {
                    Err(Refusal::new("counter_read_refused"))
                } else {
                    Ok(n)
                }
            });
            assert_eq!(code, 3);
            assert_eq!(x["interrupted"], stopped);
            assert_eq!(x["loss_known"], false);
            assert!(x["points"][1]["observed_entries"].is_null());
            assert_eq!(x["points"][1]["errno"], libc::EINVAL);
            if refuse_read {
                assert!(x["points"][0]["observed_entries"].is_null());
            } else {
                assert_eq!(x["points"][0]["observed_entries"], n);
            }
            assert!(
                closed(&rm) && closed(&rl),
                "lost ownership on partial/signal closure"
            );
        }
    }
    #[test]
    fn kernel_name_evidence_is_bound_to_object_kind_size_and_exact_name() {
        let mut i = [0; 32];
        let mut n = [0; 128];
        n[..7].copy_from_slice(b"vmlinux");
        i[24..28].copy_from_slice(&7u32.to_ne_bytes());
        assert!(!matches_kernel_name(32, &i, &n, b"vmlinux").unwrap());
        i[28..].copy_from_slice(&1u32.to_ne_bytes());
        assert!(matches_kernel_name(32, &i, &n, b"vmlinux").unwrap());
        assert!(!matches_kernel_name(32, &i, &n, b"vmlinuz").unwrap());
        assert!(matches_kernel_name(28, &i, &n, b"vmlinux").is_err());
        i[24..28].copy_from_slice(&8u32.to_ne_bytes());
        assert!(matches_kernel_name(32, &i, &n, b"vmlinux").is_err());
    }
}
