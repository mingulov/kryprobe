// SPDX-License-Identifier: GPL-3.0-or-later
//! Best-effort kernel-stack symbolizer over `/proc/kallsyms` text (K5 Task 4).
//!
//! [`symbolize`] is pure over its inputs (fixture-tested, no filesystem
//! touch); [`read_kallsyms`] is the only reader, and it degrades to an
//! empty string on ANY read error (kptr_restrict, containers, missing
//! proc — symbolization stays best-effort, never a gate, never a decoder
//! failure). Unresolvable frames keep their raw `ip` with `sym: None`.
//!
//! [`SymTable`] is the shared parsed form: parse once per kallsyms read
//! and symbolize many row sets through [`symbolize_with`]. Per-row
//! [`symbolize`] calls re-parse + re-sort the whole map every time.
//!
//! Match rule: nearest-below — each IP resolves to the symbol with the
//! greatest start address `<= ip` (an IP below the first entry has no
//! floor, hence `None`). Zero addresses are SKIPPED at parse: with
//! `kptr_restrict` hiding addresses every line reads `00000000...`, and
//! a zero floor would misattribute every IP — spec §2.2 pins hidden
//! addrs to `sym: null`.
//!
//! The file has no sizes, so the nearest symbol can be far from the IP. A
//! wrong name is worse than none. Hence a floor has a name only when it is
//! code and the next symbol belongs to the same module and is near. BPF
//! code never has one: a detached trampoline has no symbol, and would get
//! the name of another probe.

/// One symbolized frame: the raw IP plus its nearest-below symbol (or
/// `None` when unresolvable — empty/unparseable map, hidden addresses,
/// or no floor below the IP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Raw kernel instruction pointer (always echoed, never dropped).
    pub ip: u64,
    /// Nearest-below symbol name (`None` when unresolvable).
    pub sym: Option<String>,
}

/// Kallsyms text parsed + sorted once, shared across many symbolize calls.
///
/// A terminal sample shares a table between all callers with stack frames.
/// The table borrows the text; the empty default needs no parse or storage.
#[derive(Debug, Clone, Default)]
pub struct SymTable<'a> {
    /// Start address, and the name if an IP from there on can have it.
    entries: Vec<(u64, Option<&'a str>)>,
}

/// A module function is smaller than this. The parts of a module lie in
/// different places, and other code can be between them: some kernels list
/// no BPF programs, and those of KryProbe need more than this.
const MODULE_GAP: u64 = 64 * 1024;

/// Whether the kernel hides the addresses of its functions from this process.
/// Without them, no call stack has names.
#[must_use]
pub fn names_are_hidden() -> bool {
    use std::io::BufRead;
    let first_lines = std::fs::File::open("/proc/kallsyms").map(|file| {
        let lines = std::io::BufReader::new(file).lines().take(1000);
        lines.map_while(Result::ok).collect::<Vec<_>>().join("\n")
    });
    first_lines.is_ok_and(|text| all_hidden(&text))
}

fn all_hidden(kallsyms: &str) -> bool {
    let mut addresses = kallsyms.lines().filter_map(|line| line.split(' ').next());
    addresses.all(|address| address.bytes().all(|digit| digit == b'0'))
}

/// Lifetime count of [`SymTable::parse`] calls in this process.
///
/// Integration tests count these calls to catch unnecessary parses.
static PARSE_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Lifetime [`SymTable::parse`] calls in this process (H-T3(1) hook).
#[must_use]
pub fn parse_calls() -> u64 {
    PARSE_CALLS.load(std::sync::atomic::Ordering::Relaxed)
}

impl<'a> SymTable<'a> {
    /// Parse `kallsyms` text (`addr type name` lines) into a sorted table.
    ///
    /// Same skip rules as [`symbolize`]: unparseable lines (fewer than 3
    /// fields, non-hex address) and zero addresses (kptr_restrict) never
    /// become floors.
    #[must_use]
    pub fn parse(kallsyms: &'a str) -> Self {
        PARSE_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut symbols = Vec::new();
        for line in kallsyms.lines() {
            let mut fields = line.split_whitespace();
            let (Some(addr), Some(kind), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let Ok(start) = u64::from_str_radix(addr, 16) else {
                continue;
            };
            if start == 0 {
                // Hidden by kptr_restrict: never a floor (see module docs).
                continue;
            }
            let is_code = matches!(kind, "t" | "T" | "w" | "W");
            symbols.push((start, is_code.then_some(name), fields.next()));
        }
        symbols.sort_by_key(|symbol| symbol.0);
        let entries = (0..symbols.len())
            .map(|i| {
                let (start, name, module) = symbols[i];
                let reused = i > 0 && symbols[i - 1].0 == start && symbols[i - 1].2 != module;
                let ends = symbols.get(i + 1).is_some_and(|next| {
                    let near = module.is_none() || next.0 - start < MODULE_GAP;
                    next.2 == module && near
                });
                let known = ends && !reused && module != Some("[bpf]");
                (start, name.filter(|_| known))
            })
            .collect();
        Self { entries }
    }

    /// Start addresses in order, with the name if [`Self::floor`] gives it.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (u64, Option<&str>)> {
        self.entries.iter().copied()
    }

    /// Nearest-below floor for `ip`: the symbol with the greatest start
    /// address `<= ip`, or `None` when no floor exists below the IP, or
    /// when the IP need not be code of that symbol (see module docs).
    #[must_use]
    pub fn floor(&self, ip: u64) -> Option<&str> {
        let n = self.entries.partition_point(|entry| entry.0 <= ip);
        self.entries[..n].last().and_then(|entry| entry.1)
    }
}

/// Symbolize `ips` against a pre-parsed [`SymTable`] (parse once per
/// kallsyms read, share across rows).
#[must_use]
pub fn symbolize_with(ips: &[u64], table: &SymTable) -> Vec<Frame> {
    ips.iter()
        .map(|ip| Frame {
            ip: *ip,
            sym: table.floor(*ip).map(str::to_owned),
        })
        .collect()
}

/// Symbolize `ips` against `kallsyms` text (`addr type name` lines).
///
/// Unparseable lines (fewer than 3 fields, non-hex address) and zero
/// addresses are skipped; the survivors sort by address and each IP
/// binary-searches its nearest-below floor. Empty/unparseable input
/// yields all-`None` frames (one per IP, IPs echoed).
///
/// Parses on every call; callers symbolizing many row sets against one
/// read should parse a [`SymTable`] once and use [`symbolize_with`].
#[must_use]
pub fn symbolize(ips: &[u64], kallsyms: &str) -> Vec<Frame> {
    symbolize_with(ips, &SymTable::parse(kallsyms))
}

/// The addresses of these symbols of the kernel itself, not of its modules.
/// `None` for one that is hidden or not listed.
pub(crate) fn addresses<const N: usize>(kallsyms: &str, names: [&str; N]) -> [Option<u64>; N] {
    let mut found = [None; N];
    for line in kallsyms.lines() {
        let mut fields = line.split_whitespace();
        let (Some(address), Some(_), Some(name), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if let Some(at) = names.iter().position(|wanted| *wanted == name) {
            found[at] = u64::from_str_radix(address, 16)
                .ok()
                .filter(|address| *address != 0);
        }
    }
    found
}

/// Read `/proc/kallsyms` to a string; ANY read error yields an empty
/// string (best-effort, never `Err` — callers symbolize against it and
/// get all-`None` frames, raw IPs kept).
#[must_use]
pub fn read_kallsyms() -> String {
    std::fs::read_to_string("/proc/kallsyms").unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_those_of_the_kernel_itself() {
        let text = "000000000001fb80 A __preempt_count\n\
                    0000000000000000 D hidden\n\
                    ffffffffc0001000 d only_a_module\t[some]\n\
                    ffffffff826543c0 D __per_cpu_offset\n";
        assert_eq!(
            addresses(text, ["__per_cpu_offset", "__preempt_count"]),
            [Some(0xffff_ffff_8265_43c0), Some(0x1fb80)]
        );
        assert_eq!(
            addresses(text, ["hidden", "only_a_module", "no_such"]),
            [None; 3]
        );
    }

    #[test]
    fn hidden_addresses_are_all_zero() {
        // The first symbols of a CPU can really have the address 0.
        let start = "0000000000000000 A fixed_percpu_data\n";
        assert!(!all_hidden(&format!("{start}ffffffff81000000 T _text")));
        assert!(all_hidden(&format!("{start}0000000000000000 T _text")));
        assert!(all_hidden(""));
    }
}
