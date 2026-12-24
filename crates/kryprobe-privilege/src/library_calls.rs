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

use crate::attach::{OwnedLink, attach_session_to_all, attach_tracing};
use crate::bpfloader::LoadedKcrypto;
use crate::bpfloader::instantiate::{in_parallel, load_library_fexit, load_library_session};
use crate::btf::{Btf, SplitBtf};
use crate::btf_resolve::vmlinux_btf_bytes;
use crate::fd::OwnedFd;
use crate::kallsyms::read_kallsyms;
use crate::kcrypto_backend::{MissError, link_misses, program_misses};
use crate::library_counts::{loaded_module, module_btf};
use crate::mapops::map_update_bytes;
use crate::module_loads::ModuleLoads;
use crate::probe::bpf_sys::BPF_TRACE_FEXIT;
use crate::probe_kind::read_facts;
use functions::{FUNCTIONS, Function};
use kryprobe_abi::kcrypto_library::LibraryFunction;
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
    /// Says which of them came and are gone again.
    loads: Option<ModuleLoads>,
    /// Functions of modules that came after the begin of the capture: with a
    /// late hook, or with none.
    late: u64,
    /// Functions with an argument that says how long the data is.
    with_length: BTreeSet<u16>,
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
        // Before the look at the modules that are there.
        hooks.loads = (ModuleLoads::begin())
            .inspect_err(|err| {
                crate::detail!(
                    "crypto library: a module that is loaded and removed again within seconds is \
                     not noticed: {err}"
                );
            })
            .ok();
        let modules: BTreeSet<_> = FUNCTIONS
            .iter()
            .flat_map(|function| function.modules.iter().copied())
            .collect();
        let (present, absent) = modules.into_iter().partition(|name| loaded_module(name));
        hooks.not_loaded = absent;
        hooks.add_from_kernel(loaded);
        hooks.add_from_modules(loaded, &present);
        hooks.name_refused(&BTreeSet::new());
        hooks
    }

    /// Says why these functions have no hook, apart from those that were
    /// `known` before.
    fn name_refused(&mut self, known: &BTreeSet<&'static str>) {
        self.forget_functions_without_code();
        for (name, reason) in self
            .refused
            .iter()
            .filter(|(name, _)| !known.contains(*name))
        {
            crate::detail!("crypto library: {name}() is not observed: {reason}");
        }
    }

    /// What this kernel has no code for cannot be missing.
    fn forget_functions_without_code(&mut self) {
        if self.refused.is_empty() {
            return;
        }
        let kallsyms = read_kallsyms();
        let observed: BTreeSet<_> = self.observed().collect();
        let code = code_of(&kallsyms, |name| self.refused.contains_key(name));
        self.refused
            .retain(|name, _| kallsyms.is_empty() || has_code(name, &code, &observed));
    }

    /// The modules of the list that were loaded since the last look. Those that
    /// are gone again had calls that nobody saw.
    fn new_modules(&mut self) -> BTreeSet<&'static str> {
        let loaded = self.loads.as_mut().map(ModuleLoads::names);
        let (new, absent) = (std::mem::take(&mut self.not_loaded).into_iter())
            .partition(|name| loaded_module(name));
        self.not_loaded = absent;
        if let Some(loaded) = loaded {
            self.late += functions_gone(&self.not_loaded, loaded.ok().as_ref());
        }
        new
    }

    /// Attaches the functions of modules that were loaded meanwhile. Nobody saw
    /// their first calls, and none of those that cannot be observed.
    pub(crate) fn follow_modules(&mut self, loaded: &LoadedKcrypto) {
        let new = self.new_modules();
        if new.is_empty() {
            return;
        }
        let observed = self.observed.len();
        let refused: BTreeSet<_> = self.refused.keys().copied().collect();
        self.add_from_modules(loaded, &new);
        self.name_refused(&refused);
        let hidden = self.refused.keys().filter(|name| !refused.contains(*name));
        self.late += (self.observed.len() - observed + hidden.count()) as u64;
    }

    /// Counts the functions of modules that were loaded after the last look.
    /// There is nothing left to observe.
    fn count_unseen(&mut self, modules: &BTreeSet<&'static str>) {
        let refused: BTreeSet<_> = self.refused.keys().copied().collect();
        let mut unseen = 0;
        for name in modules {
            let functions = (self.search_module(name)).map_or(0, |(found, _)| found.len());
            unseen += functions as u64;
        }
        self.name_refused(&refused);
        let hidden = self.refused.keys().filter(|name| !refused.contains(*name));
        self.late += unseen + hidden.count() as u64;
    }

    /// Names of the observed functions.
    pub(crate) fn observed(&self) -> impl ExactSizeIterator<Item = &'static str> {
        (self.observed.iter()).map(|number| FUNCTIONS[usize::from(*number)].symbol)
    }

    /// Names of the functions that this kernel has and that are not observed.
    pub(crate) fn unavailable(&self) -> Vec<String> {
        self.refused.keys().map(|name| (*name).to_owned()).collect()
    }

    /// Functions that can have had calls which nobody saw, because their module
    /// was loaded during the capture.
    pub(crate) fn late(&self) -> u64 {
        self.late
    }

    /// Whether the function with this number says how long its data is.
    pub(crate) fn has_length(&self, number: u16) -> bool {
        self.with_length.contains(&number)
    }

    /// What the kernel skips from now on is missing from a count.
    pub(crate) fn begin_counting(&mut self) {
        self.skipped_before = self.skipped().ok();
    }

    /// Nothing is counted any more: detaches all hooks.
    pub(crate) fn end_counting(&mut self) {
        let new = self.new_modules();
        self.skipped_until = Some(self.skipped().ok());
        let links: Vec<_> = (self.links.drain(..))
            .map(|(_, link)| Mutex::new(Some(link)))
            .collect();
        // The kernel takes its time for each of them.
        in_parallel(links.len(), |index| {
            drop(links[index].lock().map(|mut link| link.take()));
        });
        self.count_unseen(&new);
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

    pub(crate) fn programs(&self) -> impl Iterator<Item = &OwnedFd> {
        self.programs.iter().map(|(_, program)| program)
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
            if let Some((found, object)) = self.search_module(name) {
                self.add(loaded, &found, Some(&object));
            }
        }
    }

    /// The functions of a module that a hook can be attached to. When nothing
    /// is known about it, all that it can have are refused.
    fn search_module(&mut self, name: &'static str) -> Option<(Vec<Found>, OwnedFd)> {
        let module = module_btf(name)
            .and_then(|module| module.ok_or_else(|| "it has no type information".to_owned()));
        let found = module.and_then(|(object, bytes)| {
            Ok((self.search(vmlinux_btf_bytes()?, Some(&bytes))?, object))
        });
        found
            .map_err(|reason| {
                let of_module = |(number, function): &(u16, &Function)| {
                    function.modules.contains(&name) && !self.observed.contains(number)
                };
                for (_, function) in (0u16..).zip(FUNCTIONS).filter(of_module) {
                    let reason = format!("module {name}: {reason}");
                    self.refused.entry(function.symbol).or_insert(reason);
                }
            })
            .ok()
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
                        known: known.callers,
                        key_bytes: known.key_bytes,
                        // The call can be the one that writes that structure.
                        key_in: if known.key_bytes == 0 {
                            shape.key_in
                        } else {
                            0
                        },
                        keys: known.keys,
                        tag_bytes: known.tag_bytes,
                        pieces: known.pieces,
                        ..shape
                    };
                    if shape.data_len != 0 {
                        self.with_length.insert(number);
                    }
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
            let link = attach_tracing(&program, BPF_TRACE_FEXIT).map_err(|err| err.to_string())?;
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

/// The `wanted` names of the kernel's list, as they are there. The compiler
/// renames what it makes of an inline function in one file, for example to
/// `blake2s.constprop.0`.
fn code_of(kallsyms: &str, wanted: impl Fn(&str) -> bool) -> BTreeSet<&str> {
    (kallsyms.lines())
        .filter_map(|line| line.split_whitespace().nth(2))
        .filter(|name| wanted(name.split('.').next().unwrap_or(name)))
        .collect()
}

/// Whether calls of `name()` can be missing. An inline function has type
/// information in some kernels, but no code: its calls are those of what it
/// calls. Its renamed copies are no loss when both of its parts are observed.
fn has_code(name: &str, code: &BTreeSet<&str>, observed: &BTreeSet<&'static str>) -> bool {
    let parts = ["update", "final"].map(|part| format!("{name}_{part}"));
    let copies = code
        .iter()
        .any(|found| found.split('.').next() == Some(name));
    code.contains(name) || (copies && !parts.iter().all(|part| observed.contains(part.as_str())))
}

/// How many functions of the list the modules had that were loaded and are not
/// there now. `None`: nobody knows which were loaded, so all of them count.
fn functions_gone(absent: &BTreeSet<&str>, loaded: Option<&BTreeSet<String>>) -> u64 {
    let gone = |name: &&str| absent.contains(name) && loaded.is_none_or(|all| all.contains(*name));
    let functions = FUNCTIONS
        .iter()
        .filter(|function| function.modules.iter().any(|name| gone(name)));
    functions.count() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_module_that_came_and_went_is_a_loss() {
        let absent = BTreeSet::from(["libcurve25519", "libchacha20poly1305"]);
        let loaded = |name: &str| BTreeSet::from([name.to_owned()]);
        let one = functions_gone(&absent, Some(&loaded("libcurve25519")));
        assert!(one > 0);
        // One that is there now gets its hooks, and others are not of interest.
        assert_eq!(functions_gone(&absent, Some(&loaded("libsha256"))), 0);
        assert_eq!(functions_gone(&absent, Some(&loaded("nf_tables"))), 0);
        assert_eq!(functions_gone(&absent, Some(&BTreeSet::new())), 0);
        assert!(functions_gone(&absent, None) > one, "names were lost");
    }

    #[test]
    fn an_inline_function_is_seen_by_its_parts() {
        let observed = BTreeSet::from(["blake2s_update", "blake2s_final", "sha256_update"]);
        let names = ["blake2s", "sha256", "curve25519", "chacha_crypt"];
        let kallsyms = "ffff1 T blake2s_update\nffff2 T blake2s_final\n\
                        ffff3 t blake2s.constprop.0\nffff4 t sha256.isra.0\n\
                        ffff5 T curve25519\t[libcurve25519]\n";
        let code = code_of(kallsyms, |name| names.contains(&name));
        assert_eq!(
            Vec::from_iter(&code),
            [&"blake2s.constprop.0", &"curve25519", &"sha256.isra.0"]
        );
        // Both parts of the first one are observed, one of the second, and the
        // last one is nowhere.
        assert_eq!(
            names.map(|name| has_code(name, &code, &observed)),
            [false, true, true, false]
        );
        let own = code_of("ffff3 T blake2s\n", |name| name == "blake2s");
        assert!(has_code("blake2s", &own, &observed), "code of its own");
    }
}
