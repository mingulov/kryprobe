// SPDX-License-Identifier: GPL-3.0-or-later
//! Differential properties: the hand-rolled `minimal` ELF parser against the
//! `goblin` reference (audit #4). Panics fail as counterexamples, so these
//! also pin the never-panic (#6 class) rule.
//!
//! Contract (verified by sweep, see below): on corrupt inputs the parsers may
//! legitimately differ in ACCEPTANCE (minimal skips per-symbol where goblin
//! rejects per-file, e.g. non-UTF8 names; symbol counts derive from different
//! sources), but minimal never FABRICATES: every pair it returns is in
//! goblin's map of the same bytes, or in that of the undamaged file. The second
//! matters for a file with both hash tables (libc of Debian and Ubuntu): minimal
//! counts the symbols with DT_HASH, goblin with DT_GNU_HASH, and damage in the
//! latter hides the last symbols from goblin only. Exact equality on valid
//! inputs is pinned by `elfread_oracle.rs` fixtures.

use kryprobe_privilege::elfread::{goblin_parser, minimal};
use proptest::prelude::*;
use std::collections::HashSet;

const LIBC_CANDIDATES: [&str; 4] = [
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib/libc.so.6",
    "/usr/lib64/libc.so.6",
    "/lib64/libc.so.6",
];

/// Stable mutation base (the test binary's own bytes shift on every edit).
fn base_elf() -> Vec<u8> {
    let path = LIBC_CANDIDATES
        .iter()
        .find(|p| std::path::Path::new(p).exists())
        .unwrap_or_else(|| panic!("system libc missing for mutation base"));
    std::fs::read(path).unwrap()
}

/// No fabrication: when both accept, each pair of minimal is one of goblin's,
/// or one of the undamaged file (`original`).
fn subset_holds(bytes: &[u8], original: &[(String, u64)]) -> Result<(), TestCaseError> {
    if let (Ok(mine), Ok(theirs)) = (
        minimal::dynamic_symbols(bytes),
        goblin_parser::dynamic_symbols(bytes),
    ) {
        let set: HashSet<_> = theirs.into_iter().collect();
        for pair in &mine {
            prop_assert!(
                set.contains(pair) || original.contains(pair),
                "fabricated pair {pair:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn crafted_elf_with_wrapping_program_header_offset_refuses() {
    let mut bytes = [0u8; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // ELF64
    bytes[5] = 1; // little-endian
    bytes[0x20..0x28].copy_from_slice(&u64::MAX.to_le_bytes());
    bytes[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    bytes[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
    assert!(minimal::dynamic_symbols(&bytes).is_err());
    assert!(goblin_parser::dynamic_symbols(&bytes).is_err());
}

/// One damaged byte in DT_GNU_HASH hides the last symbols from goblin, while
/// minimal still counts with DT_HASH. This failed by chance in CI.
#[test]
fn damage_in_one_of_two_hash_tables_is_not_a_fabrication() {
    let base = base_elf();
    let elf = goblin::elf::Elf::parse(&base).unwrap();
    let section = |name: &str| {
        elf.section_headers
            .iter()
            .find(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(name))
    };
    let (Some(_), Some(gnu)) = (section(".hash"), section(".gnu.hash")) else {
        eprintln!("this libc has only one hash table");
        return;
    };
    let original = goblin_parser::dynamic_symbols(&base).unwrap();
    // The last marks of the chains are at the end of the table. Setting one of
    // them ends the last chain too early.
    let end = (gnu.sh_offset + gnu.sh_size) as usize;
    let mut hidden = 0;
    for back in 2..12 {
        let mut bytes = base.clone();
        bytes[end - 4 * back] |= 1;
        subset_holds(&bytes, &original).unwrap();
        let seen = goblin_parser::dynamic_symbols(&bytes).unwrap();
        hidden += usize::from(seen.len() < original.len());
        assert_eq!(minimal::dynamic_symbols(&bytes).unwrap(), original);
    }
    assert!(hidden > 0, "no damage hid a symbol from goblin");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary bytes: mostly rejections + no-panic (the #6 shape).
    #[test]
    fn arbitrary_bytes_never_panic_and_never_fabricate(
        bytes in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        subset_holds(&bytes, &[])?;
    }

    /// Mutated real ELF: many accepted inputs, genuine oracle exercise.
    #[test]
    fn mutated_elf_never_fabricates(
        seed in any::<u64>(),
        nmuts in 0..6usize,
        trunc in prop::option::of(0usize..4096),
    ) {
        let mut bytes = base_elf();
        let original = goblin_parser::dynamic_symbols(&bytes).unwrap();
        // Deterministic xorshift from the seed: reproducible failures.
        let mut st = seed | 1;
        let mut next = move || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for _ in 0..nmuts {
            let i = (next() % bytes.len() as u64) as usize;
            bytes[i] = (next() & 0xff) as u8;
        }
        if let Some(t) = trunc {
            bytes.truncate(t.min(bytes.len()));
        }
        subset_holds(&bytes, &original)?;
    }
}
