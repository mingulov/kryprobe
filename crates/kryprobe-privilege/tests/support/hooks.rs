// SPDX-License-Identifier: GPL-3.0-or-later
//! Which probes this kernel allows, for the tests that need root. Tests of
//! `kryprobe-cli` use this file too.

#![allow(dead_code)] // No test uses all of it.

use kryprobe_privilege::btf_resolve::resolve_hook_coverage;

/// Root, type data, and at least one function that can be observed. `report`
/// needs the same.
pub(crate) fn lane_ready(name: &str) -> bool {
    if !kryprobe_testkit::lane::root_and_btf(name) {
        return false;
    }
    let hooks = resolve_hook_coverage()
        .map(|coverage| coverage.core.ids.len() + coverage.route.ids.len())
        .unwrap_or(0);
    if hooks == 0 {
        println!("SKIP: {name} needs ≥1 validated hook (none on this kernel)");
    }
    hooks > 0
}

/// For a test that expects rows from each of these functions.
pub(crate) fn require_core_hooks(test: &str, symbols: &[&str]) -> bool {
    let core = match resolve_hook_coverage() {
        Ok(coverage) => coverage.core,
        Err(err) => {
            println!("SKIP: {test} needs a readable BTF image: {err}");
            return false;
        }
    };
    for symbol in symbols {
        if core.ids.contains_key(*symbol) {
            continue;
        }
        if core.missing.iter().any(|m| m == symbol) {
            println!("SKIP: {test} needs {symbol}, missing on this kernel (no BTF FUNC)");
        } else if let Some(drift) = core.incompatible.iter().find(|d| d.symbol == *symbol) {
            println!(
                "SKIP: {test} needs {symbol}, incompatible on this kernel: {}",
                drift.reason
            );
        } else {
            println!("SKIP: {test} needs {symbol}, in no bucket (resolver gap?)");
        }
        return false;
    }
    true
}

/// For a test that is content with rows from one of these functions.
pub(crate) fn require_any_core_hook(test: &str, symbols: &[&str]) -> bool {
    match resolve_hook_coverage() {
        Ok(coverage) if symbols.iter().any(|s| coverage.core.ids.contains_key(*s)) => return true,
        Ok(_) => println!(
            "SKIP: {test} needs one of {} validated, none is on this kernel",
            symbols.join("/")
        ),
        Err(err) => println!("SKIP: {test} needs a readable BTF image: {err}"),
    }
    false
}

/// The function that the readiness check counts.
pub(crate) fn digest_hook_present(test: &str) -> bool {
    match resolve_hook_coverage() {
        Ok(coverage) if coverage.core.ids.contains_key("crypto_ahash_digest") => return true,
        Ok(coverage) => {
            let missing = coverage
                .core
                .missing
                .iter()
                .any(|m| m == "crypto_ahash_digest");
            let why = if missing { "missing" } else { "incompatible" };
            // The line for `scripts/root-tests.py` has a fixed text.
            eprintln!("{test}: crypto_ahash_digest is {why} on this kernel");
            kryprobe_testkit::skip_needs(test, "validated-digest-hook");
        }
        Err(err) => println!("SKIP: {test} needs readable BTF: {err}"),
    }
    false
}
