// SPDX-License-Identifier: GPL-3.0-or-later
//! Session-kfunc stub rewrite (T06 W8): the fsession BPF calls two
//! kfuncs through sentinel immediates — plain `call imm` insns with
//! NO relocations (R4-safe by construction; aya-ebpf 0.2.1 has no
//! kfunc support). Before load, this module rewrites each sentinel
//! to `BPF_PSEUDO_KFUNC_CALL` with the vmlinux BTF FUNC id. An
//! unrewritten sentinel is refused by the verifier as a helper id
//! out of range (fail-closed); a missing kfunc FUNC refuses here
//! with the cause named (fail-closed pre-check — the 7.0+ floor
//! itself is enforced by FSESSION attach acceptance at load).

use super::parse::BpfInsn;
use crate::bpfloader::LoaderError;
use std::collections::HashMap;

/// `call` opcode (`JMP | CALL`).
const OP_CALL: u8 = 0x85;
/// `src_reg` nibble marking a kfunc call (`BPF_PSEUDO_KFUNC_CALL` =
/// 2, UAPI `linux/bpf.h` — 1 is `BPF_PSEUDO_CALL`, a pc-relative
/// subprogram call; writing 1 here makes the verifier read the BTF
/// id as a jump offset and refuse "call to invalid destination",
/// as the 7.0.14 guest proved).
const PSEUDO_KFUNC_CALL: u8 = 2;

/// `bpf_session_is_return` stub sentinel (BPF twin:
/// `KFUNC_IS_RETURN_SENTINEL` in `kcrypto_lifecycle.rs`; bit 31
/// clear, so it fits `i32` alongside real helper ids).
pub(crate) const KFUNC_IS_RETURN_SENTINEL: i32 = 0x5F4B_0001;
/// `bpf_session_cookie` stub sentinel (BPF twin:
/// `KFUNC_COOKIE_SENTINEL`).
pub(crate) const KFUNC_COOKIE_SENTINEL: i32 = 0x5F4B_0002;

/// Rewrite every kfunc stub in `insns`: `call <sentinel>` (exact
/// shape: opcode `CALL`, zero regs, zero offset) becomes the kfunc
/// call with `src_reg = PSEUDO_KFUNC_CALL`, `off = 0` (vmlinux BTF),
/// `imm` = the FUNC id from `ids`.
///
/// Refuses typed when a kfunc id is missing, a BTF id exceeds `i32`
/// range, or the program carries no stubs at all (an `fsession/`
/// section without session calls is not a session program — stale
/// or hand-made object). Sentinel immediates on NON-call insns
/// (data, `ld_imm64` halves) are never touched: only exact-shape
/// calls rewrite.
pub(crate) fn rewrite_kfunc_stubs(
    insns: &mut [BpfInsn],
    section: &str,
    ids: &HashMap<String, u32>,
) -> Result<(), LoaderError> {
    let mut rewritten = 0usize;
    for insn in insns.iter_mut() {
        if insn.code != OP_CALL || insn.dst_src != 0 || insn.off != 0 {
            continue;
        }
        let name = if insn.imm == KFUNC_IS_RETURN_SENTINEL {
            "bpf_session_is_return"
        } else if insn.imm == KFUNC_COOKIE_SENTINEL {
            "bpf_session_cookie"
        } else {
            continue;
        };
        let id = ids.get(name).ok_or_else(|| LoaderError::BadObject {
            reason: format!("kfunc ids lack '{name}' (section '{section}')"),
        })?;
        let imm = i32::try_from(*id).map_err(|_| LoaderError::BadObject {
            reason: format!("kfunc '{name}' BTF id {id} exceeds i32 range"),
        })?;
        insn.dst_src = PSEUDO_KFUNC_CALL << 4;
        insn.imm = imm;
        rewritten += 1;
    }
    if rewritten == 0 {
        return Err(LoaderError::BadObject {
            reason: format!("section '{section}' has no kfunc stubs — not an fsession program"),
        });
    }
    Ok(())
}

/// Stands for the per-CPU variable that holds the preempt counter, in both
/// halves of an `ld_imm64` (BPF twin: `PREEMPT_COUNT_SENTINEL`).
const PREEMPT_COUNT_SENTINEL: i32 = 0x5F4B_0003;
/// Stands for the place of the counter in that variable (BPF twin:
/// `PREEMPT_COUNT_AT_SENTINEL`).
const PREEMPT_COUNT_AT_SENTINEL: i32 = 0x5F4B_0004;
/// Stands for the address of the kernel's table with the start of the memory of
/// each CPU, in both halves of an `ld_imm64` (BPF twin: `CPU_OFFSETS_SENTINEL`).
const CPU_OFFSETS_SENTINEL: i32 = 0x5F4B_0005;
/// `ld_imm64`, `r += K`, `r = K` (64 bit).
const OP_LD_IMM64: u8 = 0x18;
const OP_ADD64_K: u8 = 0x07;
const OP_MOV64_K: u8 = 0xb7;
/// `src_reg` of an `ld_imm64` that names a kernel variable by its BTF id.
const PSEUDO_BTF_ID: u8 = 3;
/// `bpf_this_cpu_ptr`.
const HELPER_THIS_CPU_PTR: i32 = 154;

/// Where the running kernel keeps the preempt counter of a CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreemptCount {
    /// In a per-CPU variable with this BTF id, at this place.
    Variable { id: u32, offset: u32 },
    /// At `address`, moved by the entry of the CPU in the table `cpu_offsets`.
    /// For kernels whose BTF has no per-CPU variables: pahole 1.18 to 1.21
    /// leaves them out.
    Symbol { cpu_offsets: u64, address: u64 },
}

/// Stands for the number of a library function, in both halves of an `ld_imm64`
/// (BPF twin: `LIBRARY_FUNCTION_SENTINEL`).
const LIBRARY_FUNCTION_SENTINEL: i32 = 0x5F4B_0006;

/// Fills in which library function a program observes.
pub(crate) fn rewrite_library_function(
    insns: &mut [BpfInsn],
    number: u32,
) -> Result<(), LoaderError> {
    let marked = |insn: &BpfInsn| insn.imm == LIBRARY_FUNCTION_SENTINEL && insn.dst_src >> 4 == 0;
    let mut places = Vec::new();
    for (at, pair) in insns.windows(2).enumerate() {
        if pair[0].code == OP_LD_IMM64 && marked(&pair[0]) && marked(&pair[1]) {
            places.push(at);
        }
    }
    let left = |insns: &[BpfInsn]| (insns.iter()).any(|insn| insn.imm == LIBRARY_FUNCTION_SENTINEL);
    for at in &places {
        insns[*at].imm = number as i32;
        insns[at + 1].imm = 0;
    }
    if places.is_empty() || left(insns) {
        return Err(LoaderError::BadObject {
            reason: "unknown use of the number of a library function".to_owned(),
        });
    }
    Ok(())
}

/// Fills in where the preempt counter is. Without a place the program gets
/// the address 0, whose reading fails, and sees no softirq.
pub(crate) fn rewrite_preempt_count(
    insns: &mut [BpfInsn],
    program: &str,
    place: Option<PreemptCount>,
) -> Result<(), LoaderError> {
    let bad = |what: &str| LoaderError::BadObject {
        reason: format!("{program}: {what} of the preempt counter"),
    };
    let marked = |insn: &BpfInsn| insn.imm == PREEMPT_COUNT_SENTINEL && insn.dst_src >> 4 == 0;
    for at in 0..insns.len() {
        if insns[at].code != OP_LD_IMM64 || !marked(&insns[at]) {
            continue;
        }
        let pair = insns.get(at + 1).is_some_and(marked);
        let call = insns[at..]
            .iter()
            .position(|insn| insn.code == OP_CALL)
            .map(|offset| at + offset)
            .filter(|call| pair && insns[*call].imm == HELPER_THIS_CPU_PTR)
            .ok_or_else(|| bad("unknown use"))?;
        insns[at + 1].imm = 0;
        if let Some(PreemptCount::Variable { id, .. }) = place {
            insns[at].imm = i32::try_from(id).map_err(|_| bad("BTF id"))?;
            insns[at].dst_src |= PSEUDO_BTF_ID << 4;
        } else {
            insns[at].imm = 0;
            insns[call] = BpfInsn {
                code: OP_MOV64_K,
                dst_src: 0,
                off: 0,
                imm: 0,
            };
        }
    }
    let (cpu_offsets, offset) = match place {
        Some(PreemptCount::Variable { offset, .. }) => (0, i64::from(offset)),
        // Newer kernels have addresses at the end of the address space here:
        // as a signed number they are small, too.
        Some(PreemptCount::Symbol {
            cpu_offsets,
            address,
        }) => (cpu_offsets, address as i64),
        None => (0, 0),
    };
    let offset = i32::try_from(offset).map_err(|_| bad("offset"))?;
    let table = |insn: &BpfInsn| insn.imm == CPU_OFFSETS_SENTINEL && insn.dst_src >> 4 == 0;
    for at in 1..insns.len() {
        if insns[at - 1].code == OP_LD_IMM64 && table(&insns[at - 1]) && table(&insns[at]) {
            insns[at - 1].imm = cpu_offsets as u32 as i32;
            insns[at].imm = (cpu_offsets >> 32) as u32 as i32;
        }
    }
    for insn in insns.iter_mut() {
        if insn.code == OP_ADD64_K && insn.imm == PREEMPT_COUNT_AT_SENTINEL {
            insn.imm = offset;
        }
    }
    let sentinels = [
        PREEMPT_COUNT_SENTINEL,
        PREEMPT_COUNT_AT_SENTINEL,
        CPU_OFFSETS_SENTINEL,
    ];
    if insns.iter().any(|insn| sentinels.contains(&insn.imm)) {
        return Err(bad("unknown use"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(code: u8, dst_src: u8, imm: i32) -> BpfInsn {
        BpfInsn {
            code,
            dst_src,
            off: 0,
            imm,
        }
    }

    #[test]
    fn a_program_gets_the_number_of_its_library_function() {
        let mut insns = vec![
            insn(OP_LD_IMM64, 6, LIBRARY_FUNCTION_SENTINEL),
            insn(0, 0, LIBRARY_FUNCTION_SENTINEL),
            insn(OP_MOV64_K, 0, 0),
        ];
        rewrite_library_function(&mut insns, 41).expect("one place");
        assert_eq!((insns[0].imm, insns[1].imm), (41, 0));
        assert!(
            rewrite_library_function(&mut insns, 42).is_err(),
            "no place"
        );
        let mut odd = vec![insn(OP_MOV64_K, 0, LIBRARY_FUNCTION_SENTINEL)];
        assert!(rewrite_library_function(&mut odd, 1).is_err());
    }

    /// What the compiler makes of `bpf_this_cpu_ptr(VARIABLE) + PLACE`, and
    /// of the address of the table.
    fn reads_the_counter() -> Vec<BpfInsn> {
        vec![
            insn(OP_LD_IMM64, 1, PREEMPT_COUNT_SENTINEL),
            insn(0, 0, PREEMPT_COUNT_SENTINEL),
            stub(HELPER_THIS_CPU_PTR),
            insn(OP_ADD64_K, 0, PREEMPT_COUNT_AT_SENTINEL),
            insn(OP_LD_IMM64, 2, CPU_OFFSETS_SENTINEL),
            insn(0, 0, CPU_OFFSETS_SENTINEL),
        ]
    }

    const PLACE: PreemptCount = PreemptCount::Variable { id: 777, offset: 8 };

    #[test]
    fn the_preempt_counter_gets_its_place() {
        let mut insns = reads_the_counter();
        rewrite_preempt_count(&mut insns, "p", Some(PLACE)).expect("rewrite");
        assert_eq!((insns[0].dst_src, insns[0].imm), (0x31, 777));
        assert_eq!(insns[1].imm, 0);
        assert_eq!(
            (insns[2].code, insns[2].imm),
            (OP_CALL, HELPER_THIS_CPU_PTR)
        );
        assert_eq!(insns[3].imm, 8);
        assert_eq!((insns[4].imm, insns[5].imm), (0, 0));
    }

    #[test]
    fn without_a_variable_the_counter_is_found_by_its_address() {
        // Up to 6.14 the symbol is a small number, later an address.
        for (address, offset) in [(0x1fb80, 0x1fb80), (0xffff_ffff_8354_4008, -0x7cab_bff8)] {
            let mut insns = reads_the_counter();
            let place = PreemptCount::Symbol {
                cpu_offsets: 0xffff_ffff_8265_43c0,
                address,
            };
            rewrite_preempt_count(&mut insns, "p", Some(place)).expect("rewrite");
            assert_eq!((insns[0].dst_src, insns[0].imm), (0x01, 0));
            assert_eq!((insns[2].code, insns[2].imm), (OP_MOV64_K, 0));
            assert_eq!(insns[3].imm, offset);
            assert_eq!((insns[4].dst_src, insns[5].imm), (2, -1));
            assert_eq!(insns[4].imm as u32, 0x8265_43c0);
        }
        let far = PreemptCount::Symbol {
            cpu_offsets: 1,
            address: 1 << 40,
        };
        assert!(rewrite_preempt_count(&mut reads_the_counter(), "p", Some(far)).is_err());
    }

    #[test]
    fn without_a_preempt_counter_the_address_is_zero() {
        let mut insns = reads_the_counter();
        rewrite_preempt_count(&mut insns, "p", None).expect("rewrite");
        assert_eq!((insns[0].dst_src, insns[0].imm), (0x01, 0));
        assert_eq!((insns[2].code, insns[2].imm), (OP_MOV64_K, 0));
        assert!(insns[3..].iter().all(|insn| insn.imm == 0));
    }

    #[test]
    fn an_unknown_use_of_the_preempt_counter_is_refused() {
        for (at, other) in [
            (1, insn(0, 0, 5)),
            (2, stub(1)),
            (3, insn(0x1f, 0, PREEMPT_COUNT_AT_SENTINEL)),
            (5, insn(0, 0, 5)),
        ] {
            let mut insns = reads_the_counter();
            insns[at] = other;
            let result = rewrite_preempt_count(&mut insns, "p", Some(PLACE));
            assert!(result.is_err(), "place {at}");
        }
        let mut other = vec![stub(1)];
        rewrite_preempt_count(&mut other, "p", Some(PLACE)).expect("nothing to do");
        assert_eq!(other[0].imm, 1);
    }

    fn stub(imm: i32) -> BpfInsn {
        BpfInsn {
            code: OP_CALL,
            dst_src: 0,
            off: 0,
            imm,
        }
    }

    fn ids() -> HashMap<String, u32> {
        HashMap::from([
            ("bpf_session_is_return".to_owned(), 101u32),
            ("bpf_session_cookie".to_owned(), 102u32),
        ])
    }

    #[test]
    fn rewrites_both_stubs_with_btf_ids() {
        let mut insns = vec![
            stub(KFUNC_IS_RETURN_SENTINEL),
            stub(1), // real helper call: untouched
            stub(KFUNC_COOKIE_SENTINEL),
        ];
        rewrite_kfunc_stubs(&mut insns, "fsession/f", &ids()).expect("rewrite");
        assert_eq!(insns[0].dst_src, 0x20); // src_reg = BPF_PSEUDO_KFUNC_CALL
        assert_eq!(insns[0].imm, 101);
        assert_eq!(insns[0].off, 0);
        assert_eq!(insns[1].dst_src, 0);
        assert_eq!(insns[1].imm, 1);
        assert_eq!(insns[2].dst_src, 0x20); // src_reg = BPF_PSEUDO_KFUNC_CALL
        assert_eq!(insns[2].imm, 102);
    }

    #[test]
    fn refuses_stub_free_program() {
        let mut insns = vec![stub(1)];
        let err = rewrite_kfunc_stubs(&mut insns, "fsession/f", &ids()).expect_err("must refuse");
        assert!(matches!(err, LoaderError::BadObject { .. }), "{err:?}");
    }

    #[test]
    fn ignores_sentinel_valued_data() {
        // `ld_imm64` (0x18) carrying a sentinel immediate is data, not
        // a call: never rewritten.
        let mut insns = vec![
            BpfInsn {
                code: 0x18,
                dst_src: 0,
                off: 0,
                imm: KFUNC_IS_RETURN_SENTINEL,
            },
            stub(KFUNC_COOKIE_SENTINEL),
        ];
        rewrite_kfunc_stubs(&mut insns, "fsession/f", &ids()).expect("rewrite");
        assert_eq!(insns[0].dst_src, 0);
        assert_eq!(insns[0].imm, KFUNC_IS_RETURN_SENTINEL);
        assert_eq!(insns[1].dst_src, 0x20); // src_reg = BPF_PSEUDO_KFUNC_CALL
    }

    #[test]
    fn refuses_missing_kfunc_id() {
        let mut insns = vec![stub(KFUNC_IS_RETURN_SENTINEL)];
        let ids = HashMap::from([("bpf_session_cookie".to_owned(), 102u32)]);
        let err = rewrite_kfunc_stubs(&mut insns, "fsession/f", &ids).expect_err("must refuse");
        assert!(matches!(err, LoaderError::BadObject { .. }), "{err:?}");
    }

    #[test]
    fn refuses_id_out_of_range() {
        let mut insns = vec![stub(KFUNC_COOKIE_SENTINEL)];
        let ids = HashMap::from([
            ("bpf_session_is_return".to_owned(), 101u32),
            ("bpf_session_cookie".to_owned(), u32::MAX),
        ]);
        let err = rewrite_kfunc_stubs(&mut insns, "fsession/f", &ids).expect_err("must refuse");
        assert!(matches!(err, LoaderError::BadObject { .. }), "{err:?}");
    }
}
