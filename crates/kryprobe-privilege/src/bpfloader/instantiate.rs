// SPDX-License-Identifier: GPL-3.0-or-later
//! Syscall half of the raw loader: maps, fixups, program loads (T7c1).
//!
//! K1 adds [`load_kcrypto`] (fexit objects: [`ParsedKcrypto`](super::parse::ParsedKcrypto),
//! per-prog `attach_btf_id`, per-point outcomes) plus the dot-free pin
//! gate ([`check_pin_name`]) and [`pin_fd`] (R2/R3).

use super::kfunc::rewrite_kfunc_stubs;
use super::mapcreate::map_create_raw;
use super::parse::{
    BpfInsn, insns_to_bytes, parse_kcrypto_object, parse_lifecycle_object, pseudo_map_fd,
};
use super::progload::{
    attach_type_for_section, prog_load_fentry_raw, prog_load_fexit_raw, prog_load_fsession_raw,
    prog_load_raw,
};
use crate::bpfloader::{
    ContextCapacity, KcryptoMaps, LifecycleMaps, LoadedKcrypto, LoadedLifecycle, LoadedSpine,
    LoaderError, ParsedSpine, PointStatus, SpineMaps, SpineProgs,
};
use crate::btf_resolve::resolve_kfunc_ids;
use crate::fd::OwnedFd;
use crate::kcrypto_lifecycle::profile::{missing_required_points, required_gate_error};
use crate::probe::bpf_sys::{BPF_OBJ_PIN, bpf, fd_or_errno, last_errno};
use core::ffi::{c_long, c_void};
use std::ffi::CString;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// 1 MiB verifier-log capture buffer.
const LOG_CAP: usize = 1 << 20;
/// Bytes of verifier-log tail kept on load failure.
const LOG_TAIL: usize = 2048;

/// Create maps, apply map-fd fixups, load both programs. No BTF fd.
///
/// Crate-private: the only external entries are the load facet
/// (`BpfLoadAuthority::load_program*` on `LocalPrivilegedAuthority`).
pub(crate) fn instantiate(parsed: &ParsedSpine) -> Result<LoadedSpine, LoaderError> {
    instantiate_with_token(parsed, None)
}

/// [`instantiate`] with an optional BPF token fd instead of privilege.
/// `None` builds the short attrs; `Some` the token-extended attrs.
///
/// Crate-private: fronted by `BpfLoadAuthority::load_program_with_token`.
pub(crate) fn instantiate_with_token(
    parsed: &ParsedSpine,
    token: Option<RawFd>,
) -> Result<LoadedSpine, LoaderError> {
    let mut fds: Vec<(String, OwnedFd)> = Vec::with_capacity(parsed.maps.len());
    for map in &parsed.maps {
        let ret = map_create_raw(
            map.dims.map_type,
            map.dims.key_size,
            map.dims.value_size,
            map.dims.max_entries,
            token,
        );
        let fd = fd_or_errno(ret).map_err(|errno| LoaderError::MapFailed {
            stage: map.name.clone(),
            errno,
        })?;
        fds.push((map.name.clone(), fd));
    }
    let fd_of = |name: &str| -> Result<i32, LoaderError> {
        fds.iter()
            .find(|(n, _)| n == name)
            .map(|(_, fd)| fd.as_raw_fd())
            .ok_or_else(|| LoaderError::BadObject {
                reason: format!("reloc names unknown map '{name}'"),
            })
    };
    let mut streams: Vec<Vec<BpfInsn>> = parsed.programs.iter().map(|p| p.insns.clone()).collect();
    for reloc in &parsed.map_relocs {
        let fd = fd_of(&reloc.map)?;
        let insns = streams
            .get_mut(reloc.prog)
            .ok_or_else(|| LoaderError::BadObject {
                reason: format!("reloc names unknown program {}", reloc.prog),
            })?;
        let first = insns
            .get_mut(reloc.insn_idx)
            .ok_or_else(|| LoaderError::BadObject {
                reason: "map reloc index out of range".to_owned(),
            })?;
        if first.code != 0x18 {
            return Err(LoaderError::BadObject {
                reason: "map reloc is not an ld_imm64 pair".to_owned(),
            });
        }
        first.dst_src |= pseudo_map_fd() << 4;
        first.imm = fd;
        let second = insns
            .get_mut(reloc.insn_idx + 1)
            .ok_or_else(|| LoaderError::BadObject {
                reason: "map reloc pair truncated".to_owned(),
            })?;
        second.imm = 0;
    }
    if streams.len() != 2 {
        return Err(LoaderError::BadObject {
            reason: format!("want 2 programs, parsed {}", streams.len()),
        });
    }
    let mut progs = Vec::with_capacity(2);
    for (prog, insns) in parsed.programs.iter().zip(streams.iter()) {
        progs.push(load_program(&prog.name, insns, token)?);
    }
    let mut take = |name: &str| -> Result<OwnedFd, LoaderError> {
        let pos =
            fds.iter()
                .position(|(n, _)| n == name)
                .ok_or_else(|| LoaderError::BadObject {
                    reason: format!("missing map '{name}'"),
                })?;
        Ok(fds.remove(pos).1)
    };
    let mut progs = progs.into_iter();
    let entry = progs.next().ok_or_else(|| LoaderError::BadObject {
        reason: "missing entry program".to_owned(),
    })?;
    let ret = progs.next().ok_or_else(|| LoaderError::BadObject {
        reason: "missing return program".to_owned(),
    })?;
    Ok(LoadedSpine {
        maps: SpineMaps {
            config: take("CONFIG")?,
            start: take("START")?,
            count: take("COUNT")?,
            events: take("EVENTS")?,
            loss: take("LOSS")?,
        },
        progs: SpineProgs { entry, ret },
    })
}

/// Load a kcrypto object through the real loader: parse, create the
/// five frozen maps, apply map-fd fixups, load each `fexit/` program
/// with its `attach_btf_id` (R1 — `evidence/k0/P1-attach-matrix.txt`).
///
/// `attach_ids` maps kernel symbol names (the section suffix after
/// `fexit/`, as returned by `btf_resolve::resolve_core_btf_ids` (validated ids)) to vmlinux
/// BTF ids. `token_fd` is an optional borrowed BPF token fd (`None`
/// loads with privilege, like the spine path; `Some` threads the token
/// to map create + prog load — link create carries no token field and
/// authorizes via the token-loaded program).
///
/// Per-point outcomes (attach independence): a program without a
/// supplied id is [`PointStatus::Missing`], a refused load is
/// [`PointStatus::Unsupported`], and the load succeeds iff at least one
/// program loads. Structural failures (bad object, map creation,
/// fixups) fail the whole load; so does a load where nothing loads
/// (the first error is preserved, or `BadObject` when every point is
/// `Missing`).
///
/// Shape-authenticated entry (no `ProgramId` allowlist): the `fexit/`
/// sections + frozen [`KCRYPTO_MAPS`](crate::bpfloader::KCRYPTO_MAPS)
/// dims fully determine the loaded behavior, so there is no trusted-id
/// claim to spoof; the syscalls still need privilege or a token.
pub fn load_kcrypto(
    bytes: &[u8],
    attach_ids: &[(String, u32)],
    token_fd: Option<RawFd>,
) -> Result<(LoadedKcrypto, Vec<PointStatus>), LoaderError> {
    load_kcrypto_sized(bytes, attach_ids, token_fd, ContextCapacity::OBJECT)
}

/// Creates a map with `wanted` entries. When the kernel is short of
/// memory, tries half as many, but never fewer than `floor`.
fn create_shrinking<T>(
    wanted: u32,
    floor: u32,
    mut create: impl FnMut(u32) -> Result<T, i32>,
) -> Result<T, i32> {
    let mut entries = wanted;
    loop {
        match create(entries) {
            Err(libc::ENOMEM) if entries > floor => entries = (entries / 2).max(floor),
            result => return result,
        }
    }
}

/// [`load_kcrypto`] with chosen sizes for the two context tables. The
/// object's own dims are still checked first.
pub fn load_kcrypto_sized(
    bytes: &[u8],
    attach_ids: &[(String, u32)],
    token_fd: Option<RawFd>,
    capacity: ContextCapacity,
) -> Result<(LoadedKcrypto, Vec<PointStatus>), LoaderError> {
    crate::kcrypto_backend::object::verify_runtime_object(
        crate::kcrypto_backend::object::OBJECT_FILE_NAME,
        bytes,
        token_fd.is_some(),
    )
    .map_err(|reason| LoaderError::BadObject { reason })?;
    let parsed = parse_kcrypto_object(bytes)?;
    let mut fds: Vec<(String, OwnedFd)> = Vec::with_capacity(parsed.maps.len());
    for map in &parsed.maps {
        let wanted = capacity.entries(&map.name, map.dims);
        let fd = create_shrinking(wanted, map.dims.max_entries, |entries| {
            fd_or_errno(map_create_raw(
                map.dims.map_type,
                map.dims.key_size,
                map.dims.value_size,
                entries,
                token_fd,
            ))
        })
        .map_err(|errno| LoaderError::MapFailed {
            stage: map.name.clone(),
            errno,
        })?;
        fds.push((map.name.clone(), fd));
    }
    let fd_of = |name: &str| -> Result<i32, LoaderError> {
        fds.iter()
            .find(|(n, _)| n == name)
            .map(|(_, fd)| fd.as_raw_fd())
            .ok_or_else(|| LoaderError::BadObject {
                reason: format!("reloc names unknown map '{name}'"),
            })
    };
    let mut streams: Vec<Vec<BpfInsn>> = parsed.programs.iter().map(|p| p.insns.clone()).collect();
    for reloc in &parsed.map_relocs {
        let fd = fd_of(&reloc.map)?;
        let insns = streams
            .get_mut(reloc.prog)
            .ok_or_else(|| LoaderError::BadObject {
                reason: format!("reloc names unknown program {}", reloc.prog),
            })?;
        let first = insns
            .get_mut(reloc.insn_idx)
            .ok_or_else(|| LoaderError::BadObject {
                reason: "map reloc index out of range".to_owned(),
            })?;
        if first.code != 0x18 {
            return Err(LoaderError::BadObject {
                reason: "map reloc is not an ld_imm64 pair".to_owned(),
            });
        }
        first.dst_src |= pseudo_map_fd() << 4;
        first.imm = fd;
        let second = insns
            .get_mut(reloc.insn_idx + 1)
            .ok_or_else(|| LoaderError::BadObject {
                reason: "map reloc pair truncated".to_owned(),
            })?;
        second.imm = 0;
    }
    let mut progs: Vec<(String, OwnedFd)> = Vec::with_capacity(parsed.programs.len());
    let mut statuses: Vec<PointStatus> = Vec::with_capacity(parsed.programs.len());
    let mut first_err: Option<LoaderError> = None;
    for (prog, insns) in parsed.programs.iter().zip(streams.iter()) {
        let symbol = prog.section.strip_prefix("fexit/").unwrap_or_default();
        let Some((_, id)) = attach_ids.iter().find(|(name, _)| name == symbol) else {
            statuses.push(PointStatus::Missing {
                name: prog.name.clone(),
            });
            continue;
        };
        match load_fexit_program(&prog.name, insns, *id, token_fd) {
            Ok(fd) => {
                statuses.push(PointStatus::Loaded {
                    name: prog.name.clone(),
                });
                progs.push((prog.name.clone(), fd));
            }
            Err(err) => {
                statuses.push(PointStatus::Unsupported {
                    name: prog.name.clone(),
                    detail: short_detail(&err),
                });
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    if progs.is_empty() {
        return Err(first_err.unwrap_or_else(|| LoaderError::BadObject {
            reason: format!(
                "no attach_btf_id supplied for any of {} programs",
                parsed.programs.len()
            ),
        }));
    }
    let mut take = |name: &str| -> Result<OwnedFd, LoaderError> {
        let pos =
            fds.iter()
                .position(|(n, _)| n == name)
                .ok_or_else(|| LoaderError::BadObject {
                    reason: format!("missing map '{name}'"),
                })?;
        Ok(fds.remove(pos).1)
    };
    Ok((
        LoadedKcrypto {
            maps: KcryptoMaps {
                config: take("KCFG")?,
                agg: take("KAGG")?,
                total: take("KTOT")?,
                ident: take("KIDN")?,
                ring: take("KRING")?,
                who: take("KWHO")?,
                stack: take("KSTACK")?,
                err: take("KERR")?,
                params: take("KPARAMS")?,
                keylen: take("KKEYLEN")?,
                drops: take("KDROPS")?,
                ctx: take("KCTX")?,
                ctx_drops: take("KCTX_DROPS")?,
                ctl_closed: take("KCTLCLOSED")?,
                ctx_ovf: take("KCTXOVF")?,
                ctl_count: take("KCTLCOUNT")?,
                attr_loss: take("KATTRLOSS")?,
                qskip: take("KQSKIP")?,
            },
            progs,
        },
        statuses,
    ))
}

/// One optional callback program's load input (P4): the resolve
/// outcome for one `fentry/<symbol>` section. Absent sites are
/// simply not listed (their sections load as `Missing` — quiet,
/// never gating); listed-but-refused sites record `Unsupported`
/// with the resolve detail (loud, never gating); ready sites load
/// with their module BTF id + object fd.
#[derive(Debug, Clone)]
pub enum CallbackLoad {
    /// Attachable: global module-BTF FUNC id + borrowed module BTF
    /// object fd (must outlive the load call only — the loaded
    /// program holds its own BTF reference).
    Ready {
        /// Program section (`fentry/<symbol>`).
        section: String,
        /// Global BTF FUNC id (split-image address).
        func_id: u32,
        /// Module BTF object fd (`attach_btf_obj_fd`).
        obj_fd: RawFd,
    },
    /// Resolve refused this site (drift, unreadable BTF, no BTF
    /// object): recorded, never loaded, never gating.
    Refused {
        /// Program section (`fentry/<symbol>`).
        section: String,
        /// Short refusal reason (resolve-shaped, no BTF bytes).
        detail: String,
    },
}

/// Shape-authenticated lifecycle entry (T06, no `ProgramId`
/// allowlist): the manifest's `fsession/` sections + frozen
/// [`LIFECYCLE_MAPS`](crate::kcrypto_lifecycle::profile::LIFECYCLE_MAPS)
/// dims fully determine the loaded behavior. Unlike
/// [`load_kcrypto`]'s per-point degrade, a missing required site —
/// missing section, missing BTF id, or refused load — fails the whole
/// load (one site alone cannot observe both operations).
///
/// `attach_ids` maps kernel symbol → vmlinux BTF id (profile-scoped:
/// exactly the manifest's symbols). `callbacks` carries the P4
/// optional-site outcomes (ready sites load with module BTF id +
/// obj fd; refused sites record `Unsupported`; unlisted sites
/// record `Missing` — neither gates). Point names are SECTIONS
/// (the attach dispatch routes on the `fsession/`/`fentry/`
/// prefixes). Session-kfunc stubs rewrite against freshly resolved
/// vmlinux FUNC ids (a kernel without the kfuncs refuses here,
/// before any load; the 7.0+ floor itself is enforced by FSESSION
/// attach acceptance at load) — `fentry/` programs skip the rewrite
/// (R4 call-free: no stubs to rewrite).
pub fn load_lifecycle(
    bytes: &[u8],
    attach_ids: &[(String, u32)],
    callbacks: &[CallbackLoad],
    token_fd: Option<RawFd>,
) -> Result<(LoadedLifecycle, Vec<PointStatus>), LoaderError> {
    crate::kcrypto_backend::object::verify_runtime_object(
        crate::kcrypto_backend::object::LIFECYCLE_OBJECT_FILE_NAME,
        bytes,
        token_fd.is_some(),
    )
    .map_err(|reason| LoaderError::BadObject { reason })?;
    let parsed = parse_lifecycle_object(bytes)?;
    let mut fds: Vec<(String, OwnedFd)> = Vec::with_capacity(parsed.maps.len());
    for map in &parsed.maps {
        let ret = map_create_raw(
            map.dims.map_type,
            map.dims.key_size,
            map.dims.value_size,
            map.dims.max_entries,
            token_fd,
        );
        let fd = fd_or_errno(ret).map_err(|errno| LoaderError::MapFailed {
            stage: map.name.clone(),
            errno,
        })?;
        fds.push((map.name.clone(), fd));
    }
    let fd_of = |name: &str| -> Result<i32, LoaderError> {
        fds.iter()
            .find(|(n, _)| n == name)
            .map(|(_, fd)| fd.as_raw_fd())
            .ok_or_else(|| LoaderError::BadObject {
                reason: format!("reloc names unknown map '{name}'"),
            })
    };
    let mut streams: Vec<Vec<BpfInsn>> = parsed.programs.iter().map(|p| p.insns.clone()).collect();
    for reloc in &parsed.map_relocs {
        let fd = fd_of(&reloc.map)?;
        let insns = streams
            .get_mut(reloc.prog)
            .ok_or_else(|| LoaderError::BadObject {
                reason: format!("reloc names unknown program {}", reloc.prog),
            })?;
        let first = insns
            .get_mut(reloc.insn_idx)
            .ok_or_else(|| LoaderError::BadObject {
                reason: "map reloc index out of range".to_owned(),
            })?;
        if first.code != 0x18 {
            return Err(LoaderError::BadObject {
                reason: "map reloc is not an ld_imm64 pair".to_owned(),
            });
        }
        first.dst_src |= pseudo_map_fd() << 4;
        first.imm = fd;
        let second = insns
            .get_mut(reloc.insn_idx + 1)
            .ok_or_else(|| LoaderError::BadObject {
                reason: "map reloc pair truncated".to_owned(),
            })?;
        second.imm = 0;
    }
    // Session kfuncs (W8): resolve the two vmlinux FUNC ids once
    // (unprivileged BTF read; missing kfuncs refuse the whole load
    // fail-closed), then rewrite every sentinel `call imm` to
    // `BPF_PSEUDO_KFUNC_CALL` before any program loads.
    // `fentry/` programs skip the rewrite (P4: R4 call-free, no
    // session calls — rewriting them would refuse the load on
    // "no kfunc stubs").
    let kfunc_ids = resolve_kfunc_ids().map_err(|err| LoaderError::BadObject {
        reason: format!("session kfunc BTF ids: {err}"),
    })?;
    for (prog, insns) in parsed.programs.iter().zip(streams.iter_mut()) {
        if prog.section.starts_with("fsession/") {
            rewrite_kfunc_stubs(insns, &prog.section, &kfunc_ids)?;
        }
    }
    let mut progs: Vec<(String, OwnedFd)> = Vec::with_capacity(parsed.programs.len());
    let mut statuses: Vec<PointStatus> = Vec::with_capacity(parsed.programs.len());
    let mut load_errors: Vec<(String, LoaderError)> = Vec::new();
    for (prog, insns) in parsed.programs.iter().zip(streams.iter()) {
        // P4 callback arm: ready sites load with module BTF id +
        // obj fd; refused sites record `Unsupported` with the
        // resolve detail; unlisted (absent) sites record
        // `Missing` — none of them gates (the required gate
        // below checks required sites only).
        if prog.section.starts_with("fentry/") {
            match callbacks.iter().find(|c| match c {
                CallbackLoad::Ready { section, .. } | CallbackLoad::Refused { section, .. } => {
                    section == &prog.section
                }
            }) {
                Some(CallbackLoad::Ready {
                    func_id, obj_fd, ..
                }) => match load_fentry_program(&prog.name, insns, *func_id, *obj_fd, token_fd) {
                    Ok(fd) => {
                        statuses.push(PointStatus::Loaded {
                            name: prog.section.clone(),
                        });
                        progs.push((prog.section.clone(), fd));
                    }
                    Err(err) => {
                        statuses.push(PointStatus::Unsupported {
                            name: prog.section.clone(),
                            detail: short_detail(&err),
                        });
                        load_errors.push((prog.section.clone(), err));
                    }
                },
                Some(CallbackLoad::Refused { detail, .. }) => {
                    statuses.push(PointStatus::Unsupported {
                        name: prog.section.clone(),
                        detail: detail.clone(),
                    });
                }
                None => statuses.push(PointStatus::Missing {
                    name: prog.section.clone(),
                }),
            }
            continue;
        }
        let symbol = prog.section.strip_prefix("fsession/").unwrap_or_default();
        let id = attach_ids.iter().find(|(name, _)| name == symbol);
        let attach_type = attach_type_for_section(&prog.section);
        match (id, attach_type) {
            (Some((_, id)), Some(attach_type)) => {
                match load_tracing_program(&prog.name, insns, *id, attach_type, token_fd) {
                    Ok(fd) => {
                        statuses.push(PointStatus::Loaded {
                            name: prog.section.clone(),
                        });
                        progs.push((prog.section.clone(), fd));
                    }
                    Err(err) => {
                        statuses.push(PointStatus::Unsupported {
                            name: prog.section.clone(),
                            detail: short_detail(&err),
                        });
                        load_errors.push((prog.section.clone(), err));
                    }
                }
            }
            _ => statuses.push(PointStatus::Missing {
                name: prog.section.clone(),
            }),
        }
    }
    let refs: Vec<(&str, &PointStatus)> = statuses
        .iter()
        .map(|st| match st {
            PointStatus::Loaded { name }
            | PointStatus::Missing { name }
            | PointStatus::Unsupported { name, .. } => (name.as_str(), st),
        })
        .collect();
    let missing = missing_required_points(&refs);
    if !missing.is_empty() {
        return Err(required_gate_error(&missing, &load_errors));
    }
    let mut take = |name: &str| -> Result<OwnedFd, LoaderError> {
        let pos =
            fds.iter()
                .position(|(n, _)| n == name)
                .ok_or_else(|| LoaderError::BadObject {
                    reason: format!("missing map '{name}'"),
                })?;
        Ok(fds.remove(pos).1)
    };
    Ok((
        LoadedLifecycle {
            maps: LifecycleMaps {
                config: take("LCFG")?,
                ring: take("LRING")?,
                loss: take("LLOSS")?,
                agg: take("LAGG")?,
                ctr: take("LCTR")?,
                setkey: take("KSETKEY")?,
                setkey_tok: take("KTOK")?,
                setkey_loss: take("LSETKLOSS")?,
            },
            progs,
        },
        statuses,
    ))
}

/// Load one lifecycle callback program (P4): `fentry/` sections
/// ride [`prog_load_fentry_raw`] with the module BTF id + object fd.
/// A refused load records `Unsupported` at the call site (never
/// gating — the required gate checks required sites only).
fn load_fentry_program(
    name: &str,
    insns: &[BpfInsn],
    attach_btf_id: u32,
    attach_btf_obj_fd: RawFd,
    token_fd: Option<RawFd>,
) -> Result<OwnedFd, LoaderError> {
    if insns.is_empty() {
        return Err(LoaderError::BadObject {
            reason: format!("program '{name}' has no insns"),
        });
    }
    let bytes = insns_to_bytes(insns);
    let mut log = vec![0u8; LOG_CAP];
    let ret = prog_load_fentry_raw(
        name,
        &bytes,
        insns.len() as u32,
        attach_btf_id,
        attach_btf_obj_fd,
        &mut log,
        token_fd,
    );
    match fd_or_errno(ret) {
        Ok(fd) => Ok(fd),
        Err(errno) => Err(LoaderError::LoadFailed {
            stage: name.to_owned(),
            errno,
            log: log_tail(&log),
        }),
    }
}

/// Load one lifecycle session program (T06 W8): `FSESSION` sections
/// ride [`prog_load_fsession_raw`]. Any other attach type refuses —
/// the lifecycle allowlist admits `fsession/` (+ P4 `fentry/`,
/// which routes to [`load_fentry_program`] above, never here), so
/// anything else here is a dispatch bug, never a stale object.
fn load_tracing_program(
    name: &str,
    insns: &[BpfInsn],
    attach_btf_id: u32,
    attach_type: u32,
    token_fd: Option<RawFd>,
) -> Result<OwnedFd, LoaderError> {
    if insns.is_empty() {
        return Err(LoaderError::BadObject {
            reason: format!("program '{name}' has no insns"),
        });
    }
    if attach_type != crate::probe::bpf_sys::BPF_TRACE_FSESSION {
        return Err(LoaderError::BadObject {
            reason: format!("program '{name}' has non-fsession attach type {attach_type}"),
        });
    }
    let bytes = insns_to_bytes(insns);
    let mut log = vec![0u8; LOG_CAP];
    let ret = prog_load_fsession_raw(
        name,
        &bytes,
        insns.len() as u32,
        attach_btf_id,
        &mut log,
        token_fd,
    );
    match fd_or_errno(ret) {
        Ok(fd) => Ok(fd),
        Err(errno) => Err(LoaderError::LoadFailed {
            stage: name.to_owned(),
            errno,
            log: fsession_einval_hint(errno, log_tail(&log)),
        }),
    }
}

/// EINVAL hint for fsession loads (W8 floor story, guest-proven):
/// the session kfuncs exist even on 6.12, so the floor discriminator
/// is FSESSION attach acceptance (type 58) at load — and an unknown
/// attach type surfaces as errno 22 exactly like a verifier
/// rejection. The log disambiguates (an attr refused before
/// verification leaves only the summary line); the hint says so
/// without claiming which case fired.
fn fsession_einval_hint(errno: i32, log: String) -> String {
    if errno != libc::EINVAL {
        return log;
    }
    format!(
        "{log} [hint: EINVAL on an fsession load often means the kernel predates 7.0 (attach type 58 unknown); a rejection detail above means the program itself was refused]"
    )
}

/// Short per-point reason. Known literal kernel diagnostics can be summarized
/// without copying verifier text, addresses or program-specific content.
/// An errno or the normal instruction-limit statistics alone prove no cause.
/// This does not change the driver's return, retry or acceptance behavior.
fn short_detail(err: &LoaderError) -> String {
    match err {
        LoaderError::LoadFailed { errno, log, .. } => {
            let class = [
                ("invalid bpf_context access", "context-layout"),
                ("BPF program is too large", "instruction-limit"),
                ("unknown func ", "helper-unavailable"),
            ];
            let mut matches = class
                .iter()
                .filter(|(signature, _)| log.contains(signature));
            match (matches.next(), matches.next()) {
                (Some((_, label)), None) => {
                    format!("prog load refused: errno {errno}; class={label}")
                }
                _ => format!("prog load refused: errno {errno}"),
            }
        }
        other => other.to_string(),
    }
}

fn load_fexit_program(
    name: &str,
    insns: &[BpfInsn],
    attach_btf_id: u32,
    token_fd: Option<RawFd>,
) -> Result<OwnedFd, LoaderError> {
    if insns.is_empty() {
        return Err(LoaderError::BadObject {
            reason: format!("program '{name}' has no insns"),
        });
    }
    let bytes = insns_to_bytes(insns);
    let mut log = vec![0u8; LOG_CAP];
    let ret = prog_load_fexit_raw(
        name,
        &bytes,
        insns.len() as u32,
        attach_btf_id,
        &mut log,
        token_fd,
    );
    match fd_or_errno(ret) {
        Ok(fd) => Ok(fd),
        Err(errno) => Err(LoaderError::LoadFailed {
            stage: name.to_owned(),
            errno,
            log: log_tail(&log),
        }),
    }
}

/// Pin-name gate (R3 — `evidence/k0/P1-attach-matrix.txt`): bpffs
/// refuses dotted names, so the loader rejects them typed, before any
/// syscall. Empty names, `/`, and NUL fail here too (fail-closed path
/// hygiene, same [`LoaderError::BadPinName`] variant).
pub fn check_pin_name(name: &str) -> Result<(), LoaderError> {
    if name.is_empty() || name.contains('.') || name.contains('/') || name.contains('\0') {
        return Err(LoaderError::BadPinName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// `BPF_OBJ_PIN` attr (20 bytes of UAPI payload, R2): `repr(C)` pads to
/// 24, so the kernel length is explicit ([`PIN_ATTR_LEN`]).
#[repr(C)]
struct PinAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
    path_fd: i32,
}

/// Bytes handed to the kernel for pin: exactly 20 (R2 — 16 → EPERM,
/// 24 → EINVAL on the K0 host).
const PIN_ATTR_LEN: u32 = 20;

const _: () = assert!(size_of::<PinAttr>() == 24);

/// Raw `BPF_OBJ_PIN`; returns 0 or -1 (see `last_errno`).
///
/// Crate-private: reached only via [`pin_fd`].
pub(crate) fn obj_pin_raw(fd: RawFd, path: &CString) -> c_long {
    // SAFETY: `attr` is a live stack struct; `path` outlives the syscall.
    unsafe {
        let mut attr = PinAttr {
            pathname: path.as_ptr() as u64,
            bpf_fd: fd as u32,
            file_flags: 0,
            path_fd: 0,
        };
        bpf(BPF_OBJ_PIN, (&raw mut attr).cast::<c_void>(), PIN_ATTR_LEN)
    }
}

/// Pin `fd` at `dir/name` after the [`check_pin_name`] gate (R2/R3).
/// The caller owns cleanup (unlink); pins are outside RAII by design.
pub fn pin_fd(fd: &OwnedFd, dir: &Path, name: &str) -> Result<(), LoaderError> {
    check_pin_name(name)?;
    let full = dir.join(name);
    let path = CString::new(full.as_os_str().as_bytes()).map_err(|_| LoaderError::Io {
        stage: "obj_pin",
        detail: "pin path is not NUL-safe".to_owned(),
    })?;
    let ret = obj_pin_raw(fd.as_raw_fd(), &path);
    if ret < 0 {
        return Err(LoaderError::Io {
            stage: "obj_pin",
            detail: format!("{}: errno {}", full.display(), last_errno()),
        });
    }
    Ok(())
}

fn load_program(
    name: &str,
    insns: &[BpfInsn],
    token: Option<RawFd>,
) -> Result<OwnedFd, LoaderError> {
    if insns.is_empty() {
        return Err(LoaderError::BadObject {
            reason: format!("program '{name}' has no insns"),
        });
    }
    let bytes = insns_to_bytes(insns);
    let mut log = vec![0u8; LOG_CAP];
    let ret = prog_load_raw(name, &bytes, insns.len() as u32, &mut log, token);
    match fd_or_errno(ret) {
        Ok(fd) => Ok(fd),
        Err(errno) => Err(LoaderError::LoadFailed {
            stage: name.to_owned(),
            errno,
            log: log_tail(&log),
        }),
    }
}

/// Verifier-log tail: bytes first (never panics on char boundaries).
fn log_tail(log: &[u8]) -> String {
    let end = log.iter().position(|b| *b == 0).unwrap_or(log.len());
    let bytes = &log[..end];
    let start = bytes.len().saturating_sub(LOG_TAIL);
    String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::{check_pin_name, fsession_einval_hint, load_kcrypto, load_lifecycle};
    use crate::bpfloader::LoaderError;

    #[test]
    fn point_load_refusal_classifies_only_explicit_causes_without_verifier_text() {
        for (log, expected) in [
            (
                "invalid bpf_context access off=8 size=8; PRIVATE",
                "prog load refused: errno 13; class=context-layout",
            ),
            (
                "BPF program is too large. Processed 1000001 insn; PRIVATE",
                "prog load refused: errno 13; class=instruction-limit",
            ),
            (
                "unknown func PRIVATE#184",
                "prog load refused: errno 13; class=helper-unavailable",
            ),
            (
                "processed 200 insns (limit 1000000) max_states_per_insn 1; PRIVATE",
                "prog load refused: errno 13",
            ),
            ("", "prog load refused: errno 13"),
        ] {
            let error = LoaderError::LoadFailed {
                stage: "private-stage-name".into(),
                errno: libc::EACCES,
                log: log.into(),
            };
            assert_eq!(super::short_detail(&error), expected);
        }
    }

    #[test]
    fn delegated_profile_loads_check_pins_before_parsing_or_syscalls() {
        const CHILD: &str = "KRYPROBE_TEST_PROFILE_PIN_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "bpfloader::instantiate::tests::delegated_profile_loads_check_pins_before_parsing_or_syscalls",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env_remove("KRYPROBE_ALLOW_UNPINNED")
                .output()
                .unwrap();
            assert!(
                child.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr)
            );
            return;
        }
        for err in [
            load_kcrypto(b"not an ELF", &[], Some(-1)).err().unwrap(),
            load_lifecycle(b"not an ELF", &[], &[], Some(-1))
                .err()
                .unwrap(),
        ] {
            match err {
                LoaderError::BadObject { reason } => assert!(
                    reason.contains("unpinned") || reason.contains("untrusted object"),
                    "pin policy must refuse before parsing: {reason}"
                ),
                other => panic!("pin policy must refuse first: {other:?}"),
            }
        }
    }

    #[test]
    fn einval_hint_fires_only_on_einval() {
        // The floor hint appends only to errno-22 fsession refuses
        // (any other errno passes the log through untouched).
        let hinted = fsession_einval_hint(libc::EINVAL, "processed 0 insns".to_owned());
        assert!(hinted.contains("predates 7.0"), "{hinted}");
        assert!(hinted.starts_with("processed 0 insns"), "{hinted}");
        let plain = fsession_einval_hint(libc::EPERM, "log".to_owned());
        assert_eq!(plain, "log");
    }

    #[test]
    fn pin_gate_rejects_dotted_names_typed() {
        // R3: bpffs refuses dotted names (EPERM); the loader rejects
        // them typed before any syscall (unprivileged).
        for name in ["kcrypto.prog", "a.b.c", ".", "KCFG.0"] {
            assert!(
                matches!(check_pin_name(name), Err(LoaderError::BadPinName { .. })),
                "{name} must be BadPinName"
            );
        }
    }

    #[test]
    fn pin_gate_rejects_empty_slash_nul() {
        for name in ["", "a/b", "a\0b", "/abs"] {
            assert!(
                matches!(check_pin_name(name), Err(LoaderError::BadPinName { .. })),
                "{name:?} must be BadPinName"
            );
        }
    }

    #[test]
    fn pin_gate_accepts_kcrypto_names() {
        for name in ["KCFG", "KAGG", "KTOT", "KIDN", "KRING", "kcrypto-link-0"] {
            assert!(check_pin_name(name).is_ok(), "{name} must pass");
        }
    }
}

#[cfg(test)]
mod create_shrinking_tests {
    use super::create_shrinking;

    fn run(wanted: u32, floor: u32, fits: u32, errno: i32) -> (Result<u32, i32>, Vec<u32>) {
        let mut tried = Vec::new();
        let result = create_shrinking(wanted, floor, |entries| {
            tried.push(entries);
            if entries <= fits {
                Ok(entries)
            } else {
                Err(errno)
            }
        });
        (result, tried)
    }

    #[test]
    fn shrinks_only_for_lack_of_memory_and_stops_at_the_floor() {
        assert_eq!(run(16_384, 1024, u32::MAX, 0), (Ok(16_384), vec![16_384]));
        assert_eq!(
            run(16_384, 2048, 4096, libc::ENOMEM),
            (Ok(4096), vec![16_384, 8192, 4096])
        );
        assert_eq!(
            run(4096, 2048, 0, libc::ENOMEM),
            (Err(libc::ENOMEM), vec![4096, 2048])
        );
        assert_eq!(
            run(16_384, 2048, 4096, libc::EPERM),
            (Err(libc::EPERM), vec![16_384])
        );
        assert_eq!(
            run(256, 256, 0, libc::ENOMEM),
            (Err(libc::ENOMEM), vec![256])
        );
    }
}
