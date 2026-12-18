// SPDX-License-Identifier: GPL-3.0-or-later
// Identical synthetic packed inputs fed to two separately built real ABI crates.
use kryprobe_abi::kcrypto_agg::{KWHO_IDENTITY_PRESENT, VWho};
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    hint::black_box,
    time::Instant,
};
#[cfg(old)]
fn fold(raw: &[u8], tmp: &mut Vec<VWho>) -> Option<VWho> {
    tmp.clear();
    for b in raw.chunks_exact(88) {
        tmp.push(kryprobe_abi::kcrypto_agg::vwho_from_bytes(b)?)
    }
    kryprobe_abi::kcrypto_agg::try_fold_vwho(tmp)
}
#[cfg(not(old))]
fn fold(raw: &[u8], _: &mut Vec<VWho>) -> Option<VWho> {
    kryprobe_abi::kcrypto_agg::try_fold_vwho_bytes(raw)
}
fn mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}
fn main() {
    let args: Vec<_> = std::env::args()
        .skip(1)
        .map(|x| x.parse::<usize>().unwrap())
        .collect();
    let (nc, pattern) = (args[0], args[1]);
    assert!([1, 8, 32, 128, 512].contains(&nc) && pattern < 3);
    let rows = 128;
    let sz = nc * 88;
    let mut b = vec![0u8; rows * sz];
    for (r, row) in b.chunks_exact_mut(sz).enumerate() {
        let owner = mix(r as u64) as usize % nc;
        for (c, l) in row.chunks_exact_mut(88).enumerate() {
            let v = mix((r * nc + c) as u64);
            l.fill((v % 251) as u8);
            let busy = match pattern {
                0 => c == owner,
                1 => true,
                _ => r % 9 != 0 && c % 7 == owner % 7,
            };
            let n = if busy { v % 11 + 1 } else { 0 };
            let t = if busy { v % 157 } else { 0 };
            l[56..64].copy_from_slice(&(n as u64).to_le_bytes());
            l[64..72].copy_from_slice(&(t as u64).to_le_bytes());
            l[72..80].copy_from_slice(&(t + 1).to_le_bytes());
            let mark = if c == owner { KWHO_IDENTITY_PRESENT } else { 0 };
            l[80..84].copy_from_slice(&mark.to_le_bytes());
        }
    }
    let mut scratch = Vec::with_capacity(nc);
    let mut check = DefaultHasher::new();
    for row in b.chunks_exact(sz) {
        fold(row, &mut scratch).expect("valid row").hash(&mut check);
    }
    let repeats = (300000usize / (rows * nc)).max(2);
    let start = Instant::now();
    for _ in 0..repeats {
        for row in black_box(&b).chunks_exact(sz) {
            black_box(fold(black_box(row), &mut scratch)).unwrap();
        }
    }
    println!(
        "{} {} {}",
        check.finish(),
        start.elapsed().as_nanos(),
        rows * repeats
    );
}
