// SPDX-License-Identifier: GPL-3.0-or-later
//! Fixed system-wide library-entry counts, explicitly invoked and independent
//! of the API-return sensor. No context reads, perf/ring events or stored pins.
mod counter;
mod targets;
use crate::attach::{AttachError, OwnedLink, attach_group_tracing, attach_kprobe};
use crate::bpfloader::progload::{prog_load_fentry_raw, prog_load_kprobe_raw};
use crate::bpfloader::{insns_to_bytes, mapcreate::map_create_raw};
use crate::btf::{Btf, SplitBtf};
use crate::btf_resolve::{BtfError, find_btf_where, system_object};
use crate::fd::OwnedFd;
use crate::local::LocalPrivilegedAuthority;
use crate::mapops::{map_lookup_bytes, percpu_buffer_len};
use crate::probe::bpf_sys::{
    BPF_TRACE_FENTRY, BPF_TRACE_KPROBE_MULTI, fd_or_errno, load_prog_fd, obj_get_info,
};
use crate::probe_kind::{self, ProbeKind};
use kryprobe_core::ProgramId;
use kryprobe_core::attach::{CookieAllocator, GenerationGuard, LinkGroup};
use kryprobe_core::ids::PlanGeneration;
use kryprobe_core::plan::TargetScope;
use serde_json::{Value, json};
use std::time::Instant;
use targets::{SCATTERLIST, TARGETS, Target};
/// No definition in the kernel image or in a loaded library module.
const ABSENT: &str = "not_in_base_or_loaded_library_btf";
/// Was absent, but a module that may define it was loaded since.
const LOADED_LATER: &str = "module_loaded_after_start";
/// Not found, but a module that may define it is loaded without BTF.
const WITHOUT_BTF: &str = "module_without_btf";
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
/// Which compiled-in functions to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibrarySet {
    /// The two scatterlist functions of document version 1.
    Scatterlist,
    /// Every listed function (document version 2).
    All,
}
impl LibrarySet {
    fn targets(self) -> &'static [Target] {
        match self {
            Self::Scatterlist => &TARGETS[..SCATTERLIST],
            Self::All => &TARGETS,
        }
    }
    /// Functions in the set.
    pub fn size(self) -> usize {
        self.targets().len()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
/// A loaded counter that is not attached yet.
struct Loaded {
    map: OwnedFd,
    prog: OwnedFd,
    symbol: &'static str,
    kind: ProbeKind,
    origin: &'static str,
    /// Used when the kernel refuses to attach this one.
    spare: Option<Box<Loaded>>,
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
    set: LibrarySet,
    requested: CountSeconds,
    epoch: Instant,
    rows: Vec<Result<Attached>>,
    /// Candidate modules that were not loaded when the window opened.
    unloaded: Vec<&'static str>,
}
fn stamp(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX)
}
fn load(symbol: &'static str, id: u32, module: Option<&Module>, kind: ProbeKind) -> Result<Loaded> {
    let map =
        fd_or_errno(map_create_raw(6, 4, 16, 1)).map_err(|e| Refusal::os("map_refused", e))?;
    let insns = counter::recipe(map.as_raw_fd());
    let bytes = insns_to_bytes(&insns);
    let mut log = vec![0u8; 65536];
    let count = insns.len() as u32;
    // The program ignores its context, so it is the same for both kinds.
    let prog = load_prog_fd(|| match kind {
        ProbeKind::Trampoline => prog_load_fentry_raw(
            "kp_libentry",
            &bytes,
            count,
            id,
            module.map_or(0, |m| m.fd.as_raw_fd()),
            &mut log,
        ),
        ProbeKind::Session | ProbeKind::Entry => prog_load_kprobe_raw(
            "kp_libentry",
            &bytes,
            count,
            BPF_TRACE_KPROBE_MULTI,
            &mut log,
        ),
    })
    .map_err(|e| Refusal::os("program_refused", e))?;
    Ok(Loaded {
        map,
        prog,
        symbol,
        kind,
        origin: module.map_or("vmlinux", |m| m.name),
        spare: None,
    })
}
/// Loads a counter of `kind`. On Linux 6.1 `kprobe.multi` does not find the
/// functions of modules by name, so these get a counter of the other kind too.
/// It is loaded here because all loading comes before the first attachment.
fn load_with_spare(
    symbol: &'static str,
    id: u32,
    module: Option<&Module>,
    kind: ProbeKind,
) -> Result<Loaded> {
    let mut loaded = load(symbol, id, module, kind)?;
    if module.is_some() && kind != ProbeKind::Trampoline {
        let spare = load(symbol, id, module, ProbeKind::Trampoline);
        loaded.spare = spare.ok().map(Box::new);
    }
    Ok(loaded)
}
fn attach(mut loaded: Loaded, epoch: Instant) -> Result<Attached> {
    let spare = loaded.spare.take();
    attach_one(loaded, epoch).or_else(|refusal| {
        // The reason why the first kind was refused is the one to report.
        spare.map_or(Err(refusal), |spare| {
            attach_one(*spare, epoch).map_err(|_| refusal)
        })
    })
}
fn attach_one(loaded: Loaded, epoch: Instant) -> Result<Attached> {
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
    let link = match loaded.kind {
        ProbeKind::Trampoline => attach_group_tracing(
            &group,
            &GenerationGuard { generation },
            &loaded.prog,
            BPF_TRACE_FENTRY,
        ),
        ProbeKind::Session | ProbeKind::Entry => {
            attach_kprobe(&loaded.prog, BPF_TRACE_KPROBE_MULTI, loaded.symbol)
        }
    }
    .map_err(|e| match e {
        AttachError::LinkFailed { errno, .. } => Refusal::os("attach_refused", errno),
        _ => Refusal::new("scope_refused"),
    })?;
    Ok(Attached {
        map: loaded.map,
        _link: link,
        origin: loaded.origin,
        attached_from,
        attached_by: stamp(epoch),
    })
}
/// A loaded library module, read from the kernel object used to attach.
struct Module {
    name: &'static str,
    fd: OwnedFd,
    image: Vec<u8>,
}
fn load_module(name: &'static str) -> Result<Option<Module>> {
    let Some(fd) =
        named_kernel_btf(name).map_err(|e| Refusal::os("module_btf_discovery_refused", e))?
    else {
        return Ok(None);
    };
    let image = kernel_image(&fd)?;
    Ok(Some(Module { name, fd, image }))
}
type Modules = Vec<(&'static str, Result<Option<Module>>)>;
/// The kernel object with the type information of a loaded module, and what is
/// in it; `None` when there is no such object.
pub(crate) fn module_btf(
    name: &'static str,
) -> std::result::Result<Option<(OwnedFd, Vec<u8>)>, String> {
    match load_module(name) {
        Ok(module) => Ok(module.map(|module| (module.fd, module.image))),
        Err(Refusal(reason, Some(errno))) => Err(format!("{reason}: errno {errno}")),
        Err(Refusal(reason, None)) => Err(reason.to_owned()),
    }
}
/// Resolve `target` in the kernel image, else in its loaded modules.
fn locate<'m>(
    target: &Target,
    base: &Btf<'_>,
    modules: &'m mut Modules,
) -> Result<(u32, Option<&'m Module>)> {
    let released = TARGETS[..SCATTERLIST].contains(target);
    let find = |view: &SplitBtf<'_, '_, '_, '_>, module| {
        if released {
            view.sg_library_site(target.symbol, module)
        } else {
            view.library_site(target.symbol, module)
        }
        .map_err(btf_err)
    };
    if let Some(id) = find(&SplitBtf::new(base, base), false)? {
        return Ok((id, None));
    }
    // A module is never loaded for the user, and only the listed owners are
    // searched: the name in any other module is a different function.
    for &name in target.modules {
        if !modules.iter().any(|(known, _)| *known == name) {
            modules.push((name, load_module(name)));
        }
    }
    let modules = &*modules;
    for (_, module) in modules.iter().filter(|(n, _)| target.modules.contains(n)) {
        let Some(module) = module.as_ref().map_err(|e| *e)? else {
            continue;
        };
        let split = Btf::parse(&module.image).map_err(btf_err)?;
        if let Some(id) = find(&SplitBtf::new(base, &split), true)? {
            return Ok((id, Some(module)));
        }
    }
    Err(Refusal::new(ABSENT))
}
fn resolve_and_attach(
    targets: &[Target],
    epoch: Instant,
    modules: &mut Modules,
) -> Result<Vec<Result<Attached>>> {
    let base_fd = named_kernel_btf("vmlinux")
        .map_err(|e| Refusal::os("base_btf_discovery_refused", e))?
        .ok_or(Refusal::new("base_btf_unavailable"))?;
    let bytes = kernel_image(&base_fd)?;
    let base = Btf::parse(&bytes).map_err(btf_err)?;
    // Facts that cannot be read leave the kind that every kernel has.
    let kind = probe_kind::read_facts().map_or(ProbeKind::Trampoline, |f| probe_kind::choose(&f).0);
    // Load everything before attaching anything: the kernel hashes each
    // program it loads with its own SHA library function, and an attached
    // counter would report our later loads as system activity.
    let loaded: Vec<_> = targets
        .iter()
        .map(|target| {
            let (id, module) = locate(target, &base, modules)?;
            load_with_spare(target.symbol, id, module, kind)
        })
        .collect();
    Ok(loaded
        .into_iter()
        .map(|loaded| attach(loaded?, epoch))
        .collect())
}
impl LocalPrivilegedAuthority {
    /// Start only compiled-in count witnesses. No path, target, token,
    /// program bytes or attach address can be supplied by the caller.
    pub fn start_library_counts(&self, set: LibrarySet, requested: CountSeconds) -> LibraryWindow {
        let epoch = Instant::now();
        let mut modules = Modules::new();
        let rows = resolve_and_attach(set.targets(), epoch, &mut modules)
            .unwrap_or_else(|e| set.targets().iter().map(|_| Err(e)).collect());
        let unloaded = modules
            .iter()
            .filter(|(_, module)| matches!(module, Ok(None)))
            .map(|(name, _)| *name)
            .collect();
        LibraryWindow {
            set,
            requested,
            epoch,
            rows,
            unloaded,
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
        self.finish_with(stopped, sample_map, |name| match named_kernel_btf(name) {
            Ok(None) => loaded_module(name).then_some(WITHOUT_BTF),
            // Also when it cannot be looked up now: it may be there.
            _ => Some(LOADED_LATER),
        })
    }

    fn finish_with(
        self,
        stopped: bool,
        mut sample: impl FnMut(&OwnedFd) -> Result<u64>,
        doubt: impl Fn(&str) -> Option<&'static str>,
    ) -> (i32, Value) {
        let attached_count = self.attached();
        let all = self.set == LibrarySet::All;
        let mut partial = stopped;
        let mut rows = Vec::with_capacity(self.rows.len());
        // Sample first: looking up modules only delays the readings.
        for (target, outcome) in self.set.targets().iter().zip(self.rows) {
            let mut row = json!({"symbol": target.symbol});
            if all {
                row["algorithm"] = json!(target.algorithm);
            }
            let result = outcome.and_then(|attached| {
                let before = stamp(self.epoch);
                let result = sample(&attached.map);
                let after = stamp(self.epoch);
                row["btf_owner"] = json!(attached.origin);
                row["attach_us"] = json!([attached.attached_from, attached.attached_by]);
                row["sample_us"] = json!([before, after]);
                result
            });
            rows.push((target, row, result));
        }
        // Modules that may hold a function which was not found, and why.
        let doubts: Vec<_> = self
            .unloaded
            .into_iter()
            .filter_map(|module| doubt(module).map(|why| (module, why)))
            .collect();
        let points: Vec<_> = rows
            .into_iter()
            .map(|(target, mut row, mut result)| {
                let doubt = doubts.iter().find(|(m, _)| target.modules.contains(m));
                if let Some((_, why)) = doubt
                    && all
                    && result == Err(Refusal::new(ABSENT))
                {
                    result = Err(Refusal::new(why));
                }
                // No kernel has every function, so in the full set an absent
                // one is a complete answer. The released pair keeps its rule.
                partial |= match result {
                    Ok(_) => false,
                    Err(refusal) => !(all && refusal == Refusal::new(ABSENT)),
                };
                match result {
                    Ok(n) => {
                        row["state"] = json!("observed");
                        row["observed_entries"] = json!(n);
                    }
                    Err(Refusal(state, errno)) => {
                        row["state"] = json!(state);
                        row["errno"] = json!(errno);
                        row["observed_entries"] = Value::Null;
                    }
                }
                row
            })
            .collect();
        let code = match (attached_count, partial) {
            (0, _) => 4,
            (_, true) => 3,
            (_, false) => 0,
        };
        let version = if all { 2 } else { 1 };
        (
            code,
            json!({"schema":format!("kryprobe/library-entry-counts/v{version}"),"population":"system","edge":"entry","clock":"monotonic_us_since_start","sampling":"sequential_per_cpu_map_reads","requested_seconds":self.requested.get(),"interrupted":stopped,"loss_known":false,"points":points}),
        )
    }
}

/// Whether `name` is loaded as a module. Built-in code has no `initstate`.
pub(crate) fn loaded_module(name: &str) -> bool {
    std::path::Path::new("/sys/module")
        .join(name)
        .join("initstate")
        .exists()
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
                set: LibrarySet::Scatterlist,
                requested: CountSeconds::new(2).unwrap(),
                epoch: Instant::now(),
                rows: vec![Ok(a), Err(Refusal::os("attach_refused", libc::EINVAL))],
                unloaded: vec![],
            };
            assert_eq!(window.attached(), 1);
            let read = |_: &OwnedFd| {
                if refuse_read {
                    Err(Refusal::new("counter_read_refused"))
                } else {
                    Ok(n)
                }
            };
            let (code, x) = window.finish_with(stopped, read, |_| None);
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
    fn finish_all(
        outcome: impl Fn(&Target) -> Result<()>,
        doubt: impl Fn(&str) -> Option<&'static str>,
    ) -> (i32, Value) {
        finish_set(LibrarySet::All, outcome, doubt)
    }
    fn finish_set(
        set: LibrarySet,
        outcome: impl Fn(&Target) -> Result<()>,
        doubt: impl Fn(&str) -> Option<&'static str>,
    ) -> (i32, Value) {
        let rows = set.targets().iter().map(|target| {
            outcome(target).map(|()| Attached {
                map: pipe_fd().1,
                _link: OwnedLink::from_fd(pipe_fd().1),
                origin: "vmlinux",
                attached_from: 0,
                attached_by: 0,
            })
        });
        LibraryWindow {
            set,
            requested: CountSeconds::new(2).unwrap(),
            epoch: Instant::now(),
            rows: rows.collect(),
            unloaded: vec!["libdes", "libarc4", "libchacha20poly1305"],
        }
        .finish_with(false, |_| Ok(3), doubt)
    }
    fn state<'a>(document: &'a Value, symbol: &str) -> &'a Value {
        let points = document["points"].as_array().unwrap();
        assert_eq!(points.len(), TARGETS.len());
        points.iter().find(|p| p["symbol"] == symbol).unwrap()
    }
    #[test]
    fn a_function_this_kernel_lacks_is_an_answer_but_a_refused_one_is_a_gap() {
        let absent = |t: &Target| match t.algorithm {
            "des" | "arc4" => Err(Refusal::new(ABSENT)),
            _ => Ok(()),
        };
        let (code, doc) = finish_all(absent, |_| None);
        assert_eq!(
            (code, &doc["schema"]),
            (0, &json!("kryprobe/library-entry-counts/v2"))
        );
        assert_eq!(state(&doc, "sha1_final")["observed_entries"], 3);
        assert_eq!(state(&doc, "sha1_final")["algorithm"], "sha1");
        assert_eq!(state(&doc, "des_encrypt")["state"], ABSENT);
        assert!(state(&doc, "des_encrypt")["observed_entries"].is_null());

        // A module loaded during the window could be called uncounted.
        // So could one that is loaded but has no type information.
        for doubt in [LOADED_LATER, WITHOUT_BTF] {
            let (code, doc) = finish_all(absent, |module| (module == "libdes").then_some(doubt));
            assert_eq!(code, 3);
            assert_eq!(state(&doc, "des_encrypt")["state"], doubt);
            assert_eq!(state(&doc, "arc4_crypt")["state"], ABSENT);
        }

        // Version 1 was released without these states.
        let one_absent = |t: &Target| match t.symbol {
            "chacha20poly1305_encrypt_sg_inplace" => Err(Refusal::new(ABSENT)),
            _ => Ok(()),
        };
        let (code, doc) = finish_set(LibrarySet::Scatterlist, one_absent, |_| Some(LOADED_LATER));
        assert_eq!(code, 3);
        assert_eq!(doc["points"][0]["state"], ABSENT);

        let refused = |t: &Target| match t.symbol {
            "sha1_transform" => Err(Refusal::os("attach_refused", libc::EINVAL)),
            _ => Ok(()),
        };
        let (code, doc) = finish_all(refused, |_| None);
        assert_eq!(code, 3);
        assert_eq!(state(&doc, "sha1_transform")["errno"], libc::EINVAL);
        assert_eq!(finish_all(|_| Err(Refusal::new(ABSENT)), |_| None).0, 4);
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
