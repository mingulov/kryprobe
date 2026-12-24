// SPDX-License-Identifier: GPL-3.0-or-later
//! Removes the `.text` section of a linked BPF object.
//!
//! rustc exports `memcpy`/`memmove`/`memset` as link roots and bpf-linker
//! has no GC, so they land in `.text` even though nothing calls them. The
//! kernel verifier rejects a program with unreachable instructions. The
//! loader checks this again.

use goblin::elf::Elf;
use goblin::elf::section_header::SHT_REL;

/// `R_BPF_64_32`: 32-bit call-target fixup of a `call` insn.
const R_BPF_64_32: u32 = 10;
/// ELF machine id for eBPF.
const EM_BPF: u16 = 247;

/// One raw `Elf64_Rel` entry plus its section context.
#[derive(Debug, Clone, Copy)]
struct Reloc {
    /// Section the reloc applies to (`sh_info` of the reloc section).
    target_sect: usize,
    /// Byte offset within the target section.
    offset: usize,
    /// Referenced symbol index.
    sym_idx: usize,
    /// Relocation type.
    typ: u32,
}

fn err(reason: impl Into<String>) -> String {
    format!("strip: {}", reason.into())
}

fn section_file_range(elf: &Elf, idx: usize) -> Result<(usize, usize), String> {
    let sh = &elf.section_headers[idx];
    let (off, len) = (sh.sh_offset as usize, sh.sh_size as usize);
    off.checked_add(len)
        .ok_or_else(|| err("section range overflows"))?;
    Ok((off, len))
}

fn find_text(elf: &Elf) -> Option<usize> {
    elf.section_headers
        .iter()
        .position(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".text"))
}

/// Removes `.text` when nothing in the object refers to it, and refuses
/// otherwise: no call relocation (`R_BPF_64_32`) in the whole object, and no
/// relocation of any kind against `.text` itself. The section is retired in
/// place, with its type and name cleared, so that nobody finds it. An object
/// without `.text` stays as it is.
pub(crate) fn drop_unreferenced_text(obj: &[u8]) -> Result<Vec<u8>, String> {
    let elf = Elf::parse(obj).map_err(|e| err(format!("ELF parse: {e}")))?;
    if elf.header.e_machine != EM_BPF {
        return Err(err(format!(
            "e_machine {} is not EM_BPF",
            elf.header.e_machine
        )));
    }
    let Some(text_idx) = find_text(&elf) else {
        return Ok(obj.to_vec());
    };
    let relocs = collect_relocs(&elf, obj)?;
    let calls = relocs.iter().filter(|r| r.typ == R_BPF_64_32).count();
    if calls > 0 {
        return Err(err(format!(
            "R4: object has {calls} call relocs; kcrypto objects must be call-free"
        )));
    }
    let against_text = relocs.iter().filter(|r| r.target_sect == text_idx).count();
    if against_text > 0 {
        return Err(err(format!(
            "R4: {against_text} relocs against .text; refusing to drop a referenced section"
        )));
    }
    let mut out = obj.to_vec();
    let shoff = elf.header.e_shoff as usize;
    // Retire `.text` plus its (proven empty) reloc sections: type and
    // name cleared, bytes left unreferenced. Unlike an
    // llvm-objcopy removal the headers are not renumbered — equivalent
    // for every ELF reader on this path (scans match by name/type).
    let mut retire = vec![text_idx];
    for (idx, sh) in elf.section_headers.iter().enumerate() {
        if sh.sh_type == SHT_REL && sh.sh_info as usize == text_idx {
            retire.push(idx);
        }
    }
    for idx in &retire {
        write_u32(&mut out, shdr_field(shoff, *idx, 0), 0)?;
        write_u32(&mut out, shdr_field(shoff, *idx, 4), 0)?;
    }
    verify_drop(&out)?;
    Ok(out)
}

/// Structural re-check of the dropped object: no `.text` by name, no
/// reloc section against a retired header, every entry in range.
fn verify_drop(out: &[u8]) -> Result<(), String> {
    let elf = Elf::parse(out).map_err(|e| err(format!("verify parse: {e}")))?;
    for sh in elf.section_headers.iter() {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or_default();
        if name == ".text" {
            return Err(err("verify: .text survived the drop"));
        }
        if sh.sh_type != SHT_REL {
            continue;
        }
        let target = sh.sh_info as usize;
        if target >= elf.section_headers.len() {
            return Err(err("verify: reloc section targets nothing"));
        }
        if elf.section_headers[target].sh_type == 0 {
            return Err(err("verify: reloc section targets a retired section"));
        }
    }
    let relocs = collect_relocs(&elf, out)?;
    for reloc in &relocs {
        if reloc.sym_idx >= elf.syms.len() {
            return Err(err("verify: reloc symbol out of range"));
        }
        let (_, len) = section_file_range(&elf, reloc.target_sect)?;
        if reloc.offset >= len {
            return Err(err("verify: reloc offset out of range"));
        }
    }
    Ok(())
}

fn collect_relocs(elf: &Elf, obj: &[u8]) -> Result<Vec<Reloc>, String> {
    let mut out = Vec::new();
    for (rel_sect, sh) in elf.section_headers.iter().enumerate() {
        if sh.sh_type != SHT_REL {
            continue;
        }
        let target_sect = sh.sh_info as usize;
        if target_sect >= elf.section_headers.len() {
            return Err(err(format!(
                "reloc section targets section {target_sect} (nonexistent)"
            )));
        }
        let (off, len) = section_file_range(elf, rel_sect)?;
        let bytes = obj
            .get(off..off + len)
            .ok_or_else(|| err("reloc section outside file"))?;
        if !len.is_multiple_of(16) {
            return Err(err("reloc section length is not a multiple of 16"));
        }
        for entry in bytes.as_chunks::<16>().0 {
            let r_offset = u64::from_le_bytes(entry[0..8].try_into().unwrap()) as usize;
            let r_info = u64::from_le_bytes(entry[8..16].try_into().unwrap());
            out.push(Reloc {
                target_sect,
                offset: r_offset,
                sym_idx: (r_info >> 32) as usize,
                typ: (r_info & 0xffff_ffff) as u32,
            });
        }
    }
    Ok(out)
}

/// Byte offset of a section header field.
fn shdr_field(shoff: usize, idx: usize, field: usize) -> usize {
    shoff + idx * 64 + field
}

fn write_u32(out: &mut [u8], at: usize, val: u32) -> Result<(), String> {
    out.get_mut(at..at + 4)
        .ok_or_else(|| err("section header outside file"))?
        .copy_from_slice(&val.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXIT: [u8; 8] = [0x95, 0, 0, 0, 0, 0, 0, 0];
    const LIVE_EXIT: [u8; 16] = [0x95, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0];

    /// Section bytes plus header fields (type, flags, link, info, align, entsize).
    type Blob<'a> = (&'a [u8], u32, u64, u32, u32, u64, u64);
    /// Section header row (name, type, flags, addr, off, size, link, info, align, entsize).
    type Shdr = (u32, u32, u64, u64, u64, u64, u32, u32, u64, u64);

    /// Minimal relocatable BPF object: `.text` (16-byte live + 8-byte
    /// dead funcs), one entry stub, symtab, and reloc sections.
    fn fixture(
        live_bytes: [u8; 16],
        live_value: u64,
        dead_value: u64,
        main_imm: i32,
        rel_text: &[(u64, u64, u32)],
    ) -> Vec<u8> {
        let mut text = vec![0u8; 24];
        text[live_value as usize..live_value as usize + 16].copy_from_slice(&live_bytes);
        text[dead_value as usize..dead_value as usize + 8].copy_from_slice(&EXIT);
        let mut main = vec![0x85u8, 0x10, 0, 0];
        main.extend_from_slice(&main_imm.to_le_bytes());
        let mut rel_uprobe = Vec::new();
        rel_uprobe.extend_from_slice(&0u64.to_le_bytes());
        rel_uprobe.extend_from_slice(&((2u64 << 32) | u64::from(R_BPF_64_32)).to_le_bytes());
        // symtab: null, dead, .text-section, live, entry.
        let strtab = b"\0dead\0.text\0live\0entry\0";
        let mut symtab = Vec::new();
        let sym = |name: u32, info: u8, shndx: u16, value: u64, size: u64| {
            let mut e = Vec::new();
            e.extend_from_slice(&name.to_le_bytes());
            e.push(info);
            e.push(0);
            e.extend_from_slice(&shndx.to_le_bytes());
            e.extend_from_slice(&value.to_le_bytes());
            e.extend_from_slice(&size.to_le_bytes());
            e
        };
        symtab.extend_from_slice(&sym(0, 0, 0, 0, 0));
        symtab.extend_from_slice(&sym(1, 0x02, 1, dead_value, 8));
        symtab.extend_from_slice(&sym(6, 0x03, 1, 0, 0));
        symtab.extend_from_slice(&sym(12, 0x02, 1, live_value, 16));
        symtab.extend_from_slice(&sym(17, 0x12, 2, 0, 8));
        let mut rel_text_bytes = Vec::new();
        for (off, sym_idx, typ) in rel_text {
            rel_text_bytes.extend_from_slice(&off.to_le_bytes());
            rel_text_bytes.extend_from_slice(&((sym_idx << 32) | u64::from(*typ)).to_le_bytes());
        }
        let shstrtab =
            b"\0.text\0uprobe.multi\0.rel.uprobe.multi\0symtab\0strtab\0shstrtab\0.rel.text\0";
        // Layout: ehdr, then section bytes, then section headers.
        let mut out = vec![0u8; 64];
        let mut blobs: Vec<Blob<'_>> = vec![
            (&text, 1, 6, 0, 0, 8, 0),            // 1 .text
            (&main, 1, 6, 0, 0, 8, 0),            // 2 uprobe.multi
            (&rel_uprobe, 9, 0, 4, 2, 8, 16),     // 3 .rel.uprobe.multi
            (&symtab, 2, 0, 5, 4, 8, 24),         // 4 symtab
            (strtab, 3, 0, 0, 0, 1, 0),           // 5 strtab
            (shstrtab, 3, 0, 0, 0, 1, 0),         // 6 shstrtab
            (&rel_text_bytes, 9, 0, 4, 1, 8, 16), // 7 .rel.text
        ];
        let names = [0u32, 1, 7, 20, 38, 45, 52, 61];
        let mut off = 64usize;
        let mut shdrs: Vec<Shdr> = vec![(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)];
        for (idx, (bytes, typ, flags, link, info, align, entsize)) in blobs.drain(..).enumerate() {
            let pad = (align as usize - off % align as usize) % align as usize;
            out.extend(std::iter::repeat_n(0, pad));
            off += pad;
            out.extend_from_slice(bytes);
            shdrs.push((
                names[idx + 1],
                typ,
                flags,
                0,
                off as u64,
                bytes.len() as u64,
                link,
                info,
                align,
                entsize,
            ));
            off += bytes.len();
        }
        let shoff = out.len();
        for (name, typ, flags, addr, offset, size, link, info, align, entsize) in &shdrs {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&typ.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&addr.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&link.to_le_bytes());
            out.extend_from_slice(&info.to_le_bytes());
            out.extend_from_slice(&align.to_le_bytes());
            out.extend_from_slice(&entsize.to_le_bytes());
        }
        // ELF header.
        out[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        out[16..18].copy_from_slice(&1u16.to_le_bytes());
        out[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        out[52..54].copy_from_slice(&64u16.to_le_bytes());
        out[58..60].copy_from_slice(&64u16.to_le_bytes());
        out[60..62].copy_from_slice(&(shdrs.len() as u16).to_le_bytes());
        out[62..64].copy_from_slice(&6u16.to_le_bytes());
        out
    }

    /// Rewrite reloc entries of type `from` to `to` in one reloc
    /// section; returns the patched count.
    fn rewrite_reloc_types(obj: &mut [u8], sect: &str, from: u32, to: u32) -> usize {
        let sites: Vec<usize> = {
            let elf = Elf::parse(obj).unwrap();
            let mut sites = Vec::new();
            for sh in elf.section_headers.iter() {
                if sh.sh_type != SHT_REL {
                    continue;
                }
                if elf.shdr_strtab.get_at(sh.sh_name).unwrap_or_default() != sect {
                    continue;
                }
                let (off, len) = (sh.sh_offset as usize, sh.sh_size as usize);
                for e in 0..len / 16 {
                    let info_at = off + e * 16 + 8;
                    let info = u64::from_le_bytes(obj[info_at..info_at + 8].try_into().unwrap());
                    if (info & 0xffff_ffff) as u32 == from {
                        sites.push(info_at);
                    }
                }
            }
            sites
        };
        for at in &sites {
            let info = u64::from_le_bytes(obj[*at..*at + 8].try_into().unwrap());
            let patched = (info & !0xffff_ffff) | u64::from(to);
            obj[*at..*at + 8].copy_from_slice(&patched.to_le_bytes());
        }
        sites.len()
    }

    #[test]
    fn drop_retires_text_and_keeps_map_relocs() {
        let mut obj = fixture(LIVE_EXIT, 0, 16, -1, &[]);
        assert_eq!(
            rewrite_reloc_types(&mut obj, ".rel.uprobe.multi", R_BPF_64_32, 1),
            1
        );
        let out = drop_unreferenced_text(&obj).unwrap();
        // No `.text` by name anymore; the map reloc survives untouched.
        let elf = Elf::parse(&out).unwrap();
        assert!(
            elf.section_headers.iter().all(|sh| elf
                .shdr_strtab
                .get_at(sh.sh_name)
                .unwrap_or_default()
                != ".text")
        );
        let relocs = collect_relocs(&elf, &out).unwrap();
        assert_eq!(relocs.len(), 1);
        assert_eq!(relocs[0].typ, 1);
        // Idempotent: a second drop is a no-op.
        assert_eq!(drop_unreferenced_text(&out).unwrap(), out);
    }

    #[test]
    fn drop_refuses_call_relocs() {
        let obj = fixture(LIVE_EXIT, 0, 16, -1, &[]);
        let err = drop_unreferenced_text(&obj).unwrap_err();
        assert!(err.contains("call reloc"), "unexpected: {err}");
    }

    #[test]
    fn drop_refuses_relocs_against_text() {
        let mut obj = fixture(LIVE_EXIT, 0, 16, -1, &[(0, 4, 1)]);
        assert_eq!(
            rewrite_reloc_types(&mut obj, ".rel.uprobe.multi", R_BPF_64_32, 1),
            1
        );
        let err = drop_unreferenced_text(&obj).unwrap_err();
        assert!(err.contains(".text"), "unexpected: {err}");
    }

    /// Overwrite a section header's `sh_offset` (1A-M1/M-T2
    /// hostile-fixture helper): `idx` is the section index.
    fn corrupt_sh_offset(obj: &mut [u8], idx: usize, off: u64) {
        let elf = Elf::parse(obj).unwrap();
        let hdr = (elf.header.e_shoff as usize) + idx * 64;
        obj[hdr + 24..hdr + 32].copy_from_slice(&off.to_le_bytes());
    }

    /// Damaged objects are refused, without a panic.
    #[test]
    fn drop_refuses_damaged_objects() {
        let mut obj = fixture(LIVE_EXIT, 0, 16, -1, &[]);
        let half = drop_unreferenced_text(&obj[..obj.len() / 2]).unwrap_err();
        assert!(half.starts_with("strip: "), "unexpected: {half}");
        corrupt_sh_offset(&mut obj, 3, 0xffff_ffff);
        let outside = drop_unreferenced_text(&obj).unwrap_err();
        assert!(outside.starts_with("strip: "), "unexpected: {outside}");
    }

    #[test]
    fn drop_without_text_is_noop() {
        // Retire `.text` by hand (name + type cleared), then the drop
        // must no-op on the missing section.
        let mut obj = fixture(LIVE_EXIT, 0, 16, -1, &[]);
        let text_hdr: usize = {
            let elf = Elf::parse(&obj).unwrap();
            (elf.header.e_shoff as usize) + 64
        };
        obj[text_hdr..text_hdr + 8].fill(0);
        assert_eq!(drop_unreferenced_text(&obj).unwrap(), obj);
    }
}
