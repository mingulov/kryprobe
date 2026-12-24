// SPDX-License-Identifier: GPL-3.0-or-later
//! Hooks on the kernel's crypto library (ADR-0019).
//!
//! More and more kernel code calls `sha256()` or `aes_gcm_encrypt()` and not
//! the crypto API. There is one BPF program for all these functions. It gets
//! the number of its function and looks up in `KLIBFN` where that one has the
//! length of its data and key.
//!
//! With `kprobe.session` one link holds all functions. Other kernels need an
//! fexit program for each of them.
//!
//! Nothing here can stop a capture: a function that cannot be observed is named.

pub(crate) mod functions;

use crate::attach::{AttachError, OwnedLink, attach_group_tracing, attach_session_to_all};
use crate::bpfloader::LoadedKcrypto;
use crate::bpfloader::instantiate::{in_parallel, load_library_fexit, load_library_session};
use crate::btf::{Btf, SplitBtf};
use crate::btf_resolve::{system_object, vmlinux_btf_bytes};
use crate::fd::OwnedFd;
use crate::kallsyms::read_kallsyms;
use crate::kcrypto_backend::{MissError, link_misses, program_misses};
use crate::library_counts::{loaded_module, module_btf};
use crate::mapops::map_update_bytes;
use crate::probe::bpf_sys::BPF_TRACE_FEXIT;
use crate::probe_kind::read_facts;
use functions::{FUNCTIONS, Function};
use kryprobe_abi::kcrypto_library::LibraryFunction;
use kryprobe_core::ProgramId;
use kryprobe_core::attach::{CookieAllocator, GenerationGuard, LinkGroup};
use kryprobe_core::ids::PlanGeneration;
use kryprobe_core::plan::TargetScope;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Runs that the kernel skipped, by function.
pub(crate) type SkippedRuns = BTreeMap<String, u64>;

/// What skipped runs are counted for when one program observes all functions.
const ALL_FUNCTIONS: &str = "crypto library";

/// The function with this number, as the sensor counts them.
pub(crate) fn function(number: u16) -> Option<&'static Function> {
    FUNCTIONS.get(usize::from(number))
}

/// A function that this kernel has: its number, and what a hook needs.
#[derive(Debug, Clone, Copy)]
struct Found {
    number: u16,
    /// Its ID in the type information.
    id: u32,
    shape: LibraryFunction,
}

impl Found {
    fn symbol(&self) -> &'static str {
        FUNCTIONS[usize::from(self.number)].symbol
    }
}

/// The hooks of one capture. They go away with it.
#[derive(Debug, Default)]
pub(crate) struct LibraryHooks {
    /// Programs with the name of their function, or with [`ALL_FUNCTIONS`].
    programs: Vec<(&'static str, OwnedFd)>,
    links: Vec<(&'static str, OwnedLink)>,
    /// Functions of this kernel without a hook, and why.
    refused: BTreeMap<&'static str, String>,
    observed: BTreeSet<u16>,
    /// Modules with functions of the list that were not loaded so far.
    not_loaded: BTreeSet<&'static str>,
    /// Functions whose hooks came after the begin of the capture.
    late: u64,
    /// Skipped runs when the counting began and when it ended.
    skipped_before: Option<SkippedRuns>,
    skipped_until: Option<Option<SkippedRuns>>,
}

impl LibraryHooks {
    /// Attaches a hook to each function of the list that this kernel has.
    pub(crate) fn attach(loaded: &LoadedKcrypto) -> Self {
        let mut hooks = Self::default();
        let session = loaded.library.session.as_ref();
        if let Some(insns) = session.filter(|_| sessions_miss_nothing()) {
            match load_library_session(insns) {
                Ok(program) => hooks.programs.push((ALL_FUNCTIONS, program)),
                Err(err) => crate::detail!("crypto library: {err}: using fexit"),
            }
        }
        let modules: BTreeSet<_> = FUNCTIONS
            .iter()
            .flat_map(|function| function.modules.iter().copied())
            .collect();
        let (present, absent) = modules.into_iter().partition(|name| loaded_module(name));
        hooks.not_loaded = absent;
        hooks.add_from_kernel(loaded);
        hooks.add_from_modules(loaded, &present);
        hooks.forget_inline_functions();
        for (name, reason) in &hooks.refused {
            crate::detail!("crypto library: {name}() is not observed: {reason}");
        }
        hooks
    }

    /// An inline function has type information in some kernels, but no code of
    /// its own to observe. Nothing is missing when its parts are observed.
    fn forget_inline_functions(&mut self) {
        let observed: BTreeSet<_> = self.observed().collect();
        let candidates: Vec<_> = (self.refused.keys().copied())
            .filter_map(|name| Some((name, parts(name, &observed)?)))
            .collect();
        if candidates.is_empty() {
            return;
        }
        let kallsyms = read_kallsyms();
        for (name, parts) in candidates {
            if is_inline(name, &parts, &kallsyms) {
                self.refused.remove(name);
            }
        }
    }

    /// Attaches the functions of modules that were loaded meanwhile.
    pub(crate) fn follow_modules(&mut self, loaded: &LoadedKcrypto) {
        let now: BTreeSet<_> = (self.not_loaded.iter().copied())
            .filter(|name| loaded_module(name))
            .collect();
        if now.is_empty() {
            return;
        }
        self.not_loaded.retain(|name| !now.contains(name));
        let before = self.observed.len();
        self.add_from_modules(loaded, &now);
        self.late += (self.observed.len() - before) as u64;
    }

    /// Names of the observed functions.
    pub(crate) fn observed(&self) -> impl ExactSizeIterator<Item = &'static str> {
        (self.observed.iter()).map(|number| FUNCTIONS[usize::from(*number)].symbol)
    }

    /// Names of the functions that this kernel has and that are not observed.
    pub(crate) fn unavailable(&self) -> Vec<String> {
        self.refused.keys().map(|name| (*name).to_owned()).collect()
    }

    /// Functions that had calls which nobody saw, because their module was
    /// loaded during the capture.
    pub(crate) fn late(&self) -> u64 {
        self.late
    }

    /// What the kernel skips from now on is missing from a count.
    pub(crate) fn begin_counting(&mut self) {
        self.skipped_before = self.skipped().ok();
    }

    /// Nothing is counted any more: detaches all hooks.
    pub(crate) fn end_counting(&mut self) {
        self.skipped_until = Some(self.skipped().ok());
        let links: Vec<_> = (self.links.drain(..))
            .map(|(_, link)| Mutex::new(Some(link)))
            .collect();
        // The kernel takes its time for each of them.
        in_parallel(links.len(), |index| {
            drop(links[index].lock().map(|mut link| link.take()));
        });
    }

    /// Runs that the kernel skipped between these two moments, or until now.
    /// `None` when that is unknown.
    pub(crate) fn skipped_while_counting(&self) -> Option<SkippedRuns> {
        let before = self.skipped_before.as_ref()?;
        let mut until = match &self.skipped_until {
            Some(until) => until.clone()?,
            None => self.skipped().ok()?,
        };
        for (name, runs) in &mut until {
            *runs = runs.checked_sub(before.get(name).copied().unwrap_or(0))?;
        }
        until.retain(|_, runs| *runs > 0);
        Some(until)
    }

    fn skipped(&self) -> Result<SkippedRuns, MissError> {
        let mut skipped = BTreeMap::new();
        let mut add = |name: &str, runs: u64| {
            let sum: &mut u64 = skipped.entry(name.to_owned()).or_default();
            *sum = sum.saturating_add(runs);
        };
        for (name, program) in &self.programs {
            add(name, program_misses(program, name)?);
        }
        for (name, link) in self.links.iter().filter(|(name, _)| *name == ALL_FUNCTIONS) {
            add(name, link_misses(link, name)?);
        }
        Ok(skipped)
    }

    fn uses_session(&self) -> bool {
        self.programs
            .first()
            .is_some_and(|(name, _)| *name == ALL_FUNCTIONS)
    }

    fn add_from_kernel(&mut self, loaded: &LoadedKcrypto) {
        match vmlinux_btf_bytes().and_then(|bytes| self.search(bytes, None)) {
            Ok(found) => self.add(loaded, &found, None),
            Err(err) => crate::note!("report: the crypto library is not observed: {err}"),
        }
    }

    fn add_from_modules(&mut self, loaded: &LoadedKcrypto, names: &BTreeSet<&'static str>) {
        for name in names {
            let module = module_btf(name)
                .and_then(|module| module.ok_or_else(|| "it has no type information".to_owned()));
            let found = module.and_then(|(object, bytes)| {
                Ok((self.search(vmlinux_btf_bytes()?, Some(&bytes))?, object))
            });
            match found {
                Ok((found, object)) => self.add(loaded, &found, Some(&object)),
                Err(reason) => {
                    let of_module = |function: &&Function| function.modules.contains(name);
                    for function in FUNCTIONS.iter().filter(of_module) {
                        let reason = format!("module {name}: {reason}");
                        self.refused.entry(function.symbol).or_insert(reason);
                    }
                }
            }
        }
    }

    /// Looks for functions that have no hook yet, in the kernel image or in one
    /// of its modules.
    fn search(&mut self, kernel: &[u8], module: Option<&[u8]>) -> Result<Vec<Found>, String> {
        let base = Btf::parse(kernel).map_err(|err| err.to_string())?;
        let split = module
            .map(|bytes| Btf::parse(bytes).map_err(|err| err.to_string()))
            .transpose()?;
        let image = SplitBtf::new(&base, split.as_ref().unwrap_or(&base));
        let numbers: BTreeMap<_, _> = (0u16..)
            .zip(FUNCTIONS)
            .filter(|(number, _)| !self.observed.contains(number))
            .map(|(number, function)| (function.symbol, number))
            .collect();
        let wanted: Vec<_> = numbers.keys().copied().collect();
        let functions = image
            .library_functions(&wanted, module.is_some())
            .map_err(|err| err.to_string())?;
        let mut found = Vec::new();
        for (symbol, function) in functions {
            let number = numbers[symbol];
            match function {
                Ok((id, shape)) => {
                    let known = &FUNCTIONS[usize::from(number)];
                    let shape = LibraryFunction {
                        key_bytes: known.key_bytes,
                        tag_bytes: known.tag_bytes,
                        pieces: known.pieces,
                        ..shape
                    };
                    found.push(Found { number, id, shape });
                }
                Err(err) => {
                    self.refused.insert(symbol, err.to_string());
                }
            }
        }
        found.sort_by_key(|one| one.number);
        Ok(found)
    }

    /// Attaches these functions, all from the same image.
    fn add(&mut self, loaded: &LoadedKcrypto, found: &[Found], module: Option<&OwnedFd>) {
        let table = &loaded.maps.library_functions;
        let mut ready = Vec::with_capacity(found.len());
        for one in found {
            let (key, value) = (u32::from(one.number).to_le_bytes(), one.shape.to_bytes());
            match map_update_bytes(table, &key, &value, "library/function") {
                Ok(()) => ready.push(*one),
                Err(err) => {
                    self.refused.insert(one.symbol(), err.to_string());
                }
            }
        }
        if self.uses_session() {
            self.add_to_session(&ready);
        } else {
            self.add_with_fexit(loaded, &ready, module);
        }
        for number in &self.observed {
            self.refused.remove(FUNCTIONS[usize::from(*number)].symbol);
        }
    }

    /// One link for all. When the kernel refuses that, each half is tried for
    /// itself, until the refused function is alone.
    fn add_to_session(&mut self, found: &[Found]) {
        if found.is_empty() {
            return;
        }
        let program = &self.programs[0].1;
        let symbols: Vec<_> = found.iter().map(Found::symbol).collect();
        let numbers: Vec<_> = found.iter().map(|one| u64::from(one.number)).collect();
        match attach_session_to_all(program, &symbols, &numbers) {
            Ok(link) => {
                self.links.push((ALL_FUNCTIONS, link));
                self.observed.extend(found.iter().map(|one| one.number));
            }
            Err(err) if found.len() == 1 => {
                self.refused.insert(symbols[0], err.to_string());
            }
            Err(_) => {
                let (first, second) = found.split_at(found.len() / 2);
                self.add_to_session(first);
                self.add_to_session(second);
            }
        }
    }

    fn add_with_fexit(
        &mut self,
        loaded: &LoadedKcrypto,
        found: &[Found],
        module: Option<&OwnedFd>,
    ) {
        // Waiting for the kernel takes most of the time, both to load and to
        // attach.
        let attached = in_parallel(found.len(), |index| {
            let one = &found[index];
            let program = load_library_fexit(&loaded.library, one.number.into(), one.id, module)
                .map_err(|err| err.to_string())?;
            let link = attach_fexit(&program).map_err(|err| err.to_string())?;
            Ok::<_, String>((program, link))
        });
        for (one, attached) in found.iter().zip(attached) {
            match attached {
                Ok((program, link)) => {
                    self.programs.push((one.symbol(), program));
                    self.links.push((one.symbol(), link));
                    self.observed.insert(one.number);
                }
                Err(reason) => {
                    self.refused.insert(one.symbol(), reason);
                }
            }
        }
    }
}

/// Whether a `kprobe.session` program sees each call on this kernel, however
/// many of them run at once.
fn sessions_miss_nothing() -> bool {
    read_facts().is_ok_and(|facts| facts.session && facts.multi && !facts.shared_return_slots)
}

/// The two functions that do the work of `name()`, if both are observed.
fn parts(name: &str, observed: &BTreeSet<&'static str>) -> Option<[String; 2]> {
    let parts = ["update", "final"].map(|part| format!("{name}_{part}"));
    (parts.iter().all(|part| observed.contains(part.as_str()))).then_some(parts)
}

/// Whether the kernel has code for the parts but none with the name itself.
/// The compiler renames what it makes of an inline function in one file, for
/// example to `blake2s.constprop.0`.
fn is_inline(name: &str, parts: &[String; 2], kallsyms: &str) -> bool {
    let symbols: BTreeSet<_> = (kallsyms.lines())
        .filter_map(|line| line.split_whitespace().nth(2))
        .collect();
    !symbols.contains(name) && parts.iter().all(|part| symbols.contains(part.as_str()))
}

fn attach_fexit(program: &OwnedFd) -> Result<OwnedLink, AttachError> {
    let generation = PlanGeneration::new(1);
    let range = CookieAllocator::new(generation)
        .allocate(1)
        .map_err(|err| AttachError::Rejected {
            reason: err.to_string(),
        })?;
    let group = LinkGroup::from_range(
        system_object(),
        ProgramId::KCryptoFexit,
        TargetScope::System,
        true,
        range,
    );
    attach_group_tracing(
        &group,
        &GenerationGuard { generation },
        program,
        BPF_TRACE_FEXIT,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inline_function_is_seen_by_its_parts() {
        let observed = BTreeSet::from(["blake2s_update", "blake2s_final", "sha256_update"]);
        assert_eq!(parts("chacha_crypt", &observed), None);
        assert_eq!(parts("sha256", &observed), None, "only one part");
        let parts = parts("blake2s", &observed).expect("both parts");
        let of_parts = "ffff1 T blake2s_update\nffff2 T blake2s_final\n";
        let renamed = format!("{of_parts}ffff3 t blake2s.constprop.0\n");
        assert!(is_inline("blake2s", &parts, &renamed));
        // A function with code of its own, and a list that cannot be read.
        let own = format!("{of_parts}ffff3 T blake2s\n");
        assert!(!is_inline("blake2s", &parts, &own));
        assert!(!is_inline("blake2s", &parts, ""));
    }
}
