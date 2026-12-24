// SPDX-License-Identifier: GPL-3.0-or-later
//! How much stack the programs of an object use.
//!
//! The kernel refuses a program that needs more than 512 bytes. That shows only
//! when it is loaded, and a program that is close to the limit can pass it with
//! a newer compiler. So the build leaves some room.

use goblin::elf::Elf;
use goblin::elf::sym::STT_FUNC;

/// What the build allows.
pub(crate) const ALLOWED: u32 = 448;

/// Name and stack use in bytes of each function, the largest first.
pub(crate) fn stack_use(obj: &[u8]) -> Result<Vec<(String, u32)>, String> {
    let elf = Elf::parse(obj).map_err(|e| format!("stack: {e}"))?;
    let mut found = Vec::new();
    for sym in elf.syms.iter().filter(|s| s.st_type() == STT_FUNC) {
        let name = elf.strtab.get_at(sym.st_name).unwrap_or("?");
        let code = elf
            .section_headers
            .get(sym.st_shndx)
            .and_then(|section| {
                let start = section.sh_offset.checked_add(sym.st_value)?;
                let end = start.checked_add(sym.st_size)?;
                obj.get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
            })
            .ok_or_else(|| format!("stack: {name} is outside of the object"))?;
        found.push((name.to_owned(), deepest(code)));
    }
    if found.is_empty() {
        return Err("stack: no functions".to_owned());
    }
    found.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(found)
}

/// The deepest byte below the frame pointer (register 10) that `code` uses:
/// directly in a load or store, or through an address that it computes.
fn deepest(code: &[u8]) -> u32 {
    const FRAME: u8 = 10;
    let mut low = 0i32;
    // The register that has just become a copy of the frame pointer.
    let mut copy = None;
    let (slots, _) = code.as_chunks::<8>();
    let mut slots = slots.iter();
    while let Some(&[op, regs, off0, off1, i0, i1, i2, i3]) = slots.next() {
        let (dst, src) = (regs & 15, regs >> 4);
        let offset = i32::from(i16::from_le_bytes([off0, off1]));
        let depth = match op & 7 {
            1 if src == FRAME => offset,
            2 | 3 if dst == FRAME => offset,
            // add dst, constant
            7 if op == 0x07 && copy == Some(dst) => i32::from_le_bytes([i0, i1, i2, i3]),
            _ => 0,
        };
        low = low.min(depth);
        // mov dst, src
        copy = (op == 0xbf && src == FRAME).then_some(dst);
        if op == 0x18 {
            // A 64-bit constant takes two places.
            slots.next();
        }
    }
    low.unsigned_abs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(op: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
        let ([o0, o1], [i0, i1, i2, i3]) = (off.to_le_bytes(), imm.to_le_bytes());
        [op, src << 4 | dst, o0, o1, i0, i1, i2, i3]
    }

    #[test]
    fn loads_stores_and_addresses_count() {
        let exit = insn(0x95, 0, 0, 0, 0);
        let load = insn(0x79, 1, 10, -8, 0);
        let store = insn(0x7b, 10, 1, -16, 0);
        let store_constant = insn(0x72, 10, 0, -24, 0);
        assert_eq!(deepest(&[load, store, exit].concat()), 16);
        assert_eq!(deepest(&[load, store_constant, exit].concat()), 24);
        let address = [insn(0xbf, 2, 10, 0, 0), insn(0x07, 2, 0, 0, -264)];
        assert_eq!(deepest(&address.concat()), 264);
        assert_eq!(deepest(&exit), 0);
    }

    #[test]
    fn other_registers_and_constants_do_not_count() {
        // Offsets in memory that is not the stack.
        let load = insn(0x79, 1, 6, -400, 0);
        let other = [insn(0xbf, 2, 6, 0, 0), insn(0x07, 2, 0, 0, -400)];
        assert_eq!(deepest(&load), 0);
        assert_eq!(deepest(&other.concat()), 0);
        // The second half of a constant looks like a store to the stack.
        let constant = [insn(0x18, 1, 0, 0, 7), insn(0x7b, 10, 1, -400, 0)];
        assert_eq!(deepest(&constant.concat()), 0);
    }

    #[test]
    fn no_object_is_an_error() {
        assert!(stack_use(b"").is_err());
    }
}
