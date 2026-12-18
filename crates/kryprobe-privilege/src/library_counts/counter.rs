// SPDX-License-Identifier: GPL-3.0-or-later
//! A closed 19-instruction sensor, NOT an arbitrary bytecode loader. The only
//! relocation is this invocation's map fd. No use whatsoever of incoming r1
//! (the fentry context). One zero-key, 16-byte per-CPU element per target.
//! A compare-exchange cannot wrap: MAX is a refusal sentinel. On a same-lane
//! collision set a sticky quality flag rather than losing an entry silently.
use crate::bpfloader::BpfInsn;

pub(super) fn recipe(map_fd: i32) -> [BpfInsn; 19] {
    const fn i(code: u8, dst_src: u8, off: i16, imm: i32) -> BpfInsn {
        BpfInsn {
            code,
            dst_src,
            off,
            imm,
        }
    }
    [
        i(0x62, 0x0a, -4, 0), // [fp-4] = u32 key 0
        i(0x18, 0x11, 0, map_fd),
        i(0, 0, 0, 0), // r1 = own map (overwrites context)
        i(0xbf, 0xa2, 0, 0),
        i(0x07, 0x02, 0, -4), // r2 = fp-4
        i(0x85, 0, 0, 1),     // only helper: map_lookup_elem
        i(0x15, 0, 10, 0),    // null -> return
        i(0xbf, 0x06, 0, 0),  // r6 = element pointer
        i(0x79, 0x60, 0, 0),  // r0 = old count
        i(0x15, 0, 7, -1),    // MAX is sticky -> return
        i(0xbf, 0x03, 0, 0),  // r3 = expected
        i(0xbf, 0x02, 0, 0),
        i(0x07, 0x02, 0, 1),    // r2 = expected+1
        i(0xdb, 0x26, 0, 0xf1), // r0 = cmpxchg64([r6], expected:r0, new:r2)
        i(0x1d, 0x30, 2, 0),    // r0==r3 -> success; otherwise mark contention
        i(0xb7, 0x02, 0, 1),
        i(0xdb, 0x26, 8, 0x40), // atomic64 OR [r6+8], r2. Set, never clear.
        i(0xb7, 0, 0, 0),
        i(0x95, 0, 0, 0), // neutral return only
    ]
}

pub(super) fn fold(bytes: &[u8]) -> Result<u64, &'static str> {
    let (lanes, tail) = bytes.as_chunks::<16>();
    if lanes.is_empty() || !tail.is_empty() {
        return Err("counter_shape");
    }
    let mut sum = 0u64;
    for lane in lanes {
        let value = u64::from_ne_bytes(lane[..8].try_into().unwrap());
        let flag = u64::from_ne_bytes(lane[8..].try_into().unwrap());
        if flag != 0 {
            return Err("counter_contention");
        }
        if value == u64::MAX {
            return Err("counter_limit");
        }
        sum = sum.checked_add(value).ok_or("counter_limit")?;
    }
    Ok(sum)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lanes(v: &[(u64, u64)]) -> Vec<u8> {
        v.iter()
            .flat_map(|&(n, q)| [n.to_ne_bytes(), q.to_ne_bytes()].concat())
            .collect()
    }
    #[test]
    fn only_authenticated_counts_get_numbers() {
        assert_eq!(fold(&lanes(&[(0, 0), (0, 0)])), Ok(0));
        assert_eq!(fold(&lanes(&[(12, 0), (30, 0)])), Ok(42));
        assert_eq!(fold(&lanes(&[(2, 0), (3, 1)])), Err("counter_contention"));
        assert_eq!(fold(&lanes(&[(u64::MAX, 0)])), Err("counter_limit"));
        assert_eq!(fold(&lanes(&[(u64::MAX - 1, 0), (1, 0)])), Ok(u64::MAX));
        assert_eq!(
            fold(&lanes(&[(u64::MAX - 1, 0), (2, 0)])),
            Err("counter_limit")
        );
        assert_eq!(fold(&[]), Err("counter_shape"));
        assert_eq!(fold(&[0; 17]), Err("counter_shape"));
    }
    #[test]
    fn recipe_has_one_private_relocation_one_helper_and_no_context_access() {
        let a = recipe(812);
        let b = recipe(123);
        let changes = a
            .iter()
            .zip(&b)
            .enumerate()
            .filter(|(_, (x, y))| x != y)
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        assert_eq!(changes, [1]);
        assert_eq!(a[1].dst_src, 0x11);
        assert_eq!(a[1].imm, 812);
        assert_eq!(
            a.iter()
                .filter(|i| i.code == 0x85)
                .map(|i| i.imm)
                .collect::<Vec<_>>(),
            [1]
        );
        // Before context is overwritten only stack key initialization is allowed.
        assert_eq!(
            (a[0].code, a[0].dst_src, a[0].off, a[0].imm),
            (0x62, 0x0a, -4, 0)
        );
        for i in [6, 9, 14] {
            assert_eq!((i as isize) + 1 + (a[i].off as isize), 17);
        }
    }
}
