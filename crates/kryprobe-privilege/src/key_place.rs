// SPDX-License-Identifier: GPL-3.0-or-later
//! Where drivers for AES keep the length of a key.
//!
//! A disk can be unlocked, or a connection made, long before a capture: the
//! sensor did not see that key. For drivers with known structures it can still
//! read the length, and only that, from the memory of the driver. The exact
//! place comes from the types of the running kernel. Without them the size
//! stays unknown; a guess could read a part of the key.

use crate::btf::{Btf, SplitBtf};
use crate::btf_resolve::{MODULE_BTF_DIR, vmlinux_btf_bytes};
use crate::fd::OwnedFd;
use crate::kcrypto_lifecycle::proc_crypto::{ProcCryptoEntry, snapshot_proc_crypto};
use crate::mapops::map_update_bytes;
use kryprobe_abi::kcrypto_agg::{
    KCTX_KTHREAD, KCTX_PROC, KCTX_SOFTIRQ, KCTX_UNKNOWN, KFAM_AEAD, KFAM_SK, KOP_DEC, KOP_ENC,
    KRES_ERR, KRES_OK, KRES_QUEUED, VKeyAt, kh_of, setkey_ident_words,
};
use std::collections::HashMap;
use std::path::Path;

/// The members with the length, in the kernel's structures for an AES key.
const LENGTHS: [(&str, &str); 2] = [("crypto_aes_ctx", "key_length"), ("aes_enckey", "len")];

/// These have types of their own, unless they are a part of the kernel. The
/// driver comes first: the kernel can have another structure with one name.
const MODULES: [&str; 6] = [
    "aesni_intel",
    "crypto_simd",
    "cryptd",
    "geniv",
    "seqiv",
    "echainiv",
];

/// Tells the sensor where to look. Without the needed facts it is told
/// nothing, and the key sizes stay unknown.
pub(crate) fn tell_sensor(key_at: &OwnedFd) {
    let Ok(drivers) = snapshot_proc_crypto(Path::new("/proc/crypto")) else {
        return;
    };
    let Some(Ok(kernel)) = vmlinux_btf_bytes().ok().map(Btf::parse) else {
        return;
    };
    let modules: Vec<Vec<u8>> = MODULES
        .iter()
        .filter_map(|module| std::fs::read(format!("{MODULE_BTF_DIR}/{module}")).ok())
        .collect();
    let modules: Vec<Btf> = modules
        .iter()
        .filter_map(|bytes| Btf::parse(bytes).ok())
        .collect();
    let mut known = HashMap::new();
    let mut offset = |structure: &str, wanted: &[(&str, &str)]| {
        *known.entry(structure.to_owned()).or_insert_with(|| {
            modules
                .iter()
                .chain([&kernel])
                .find_map(|types| SplitBtf::new(&kernel, types).offset_inside(structure, wanted))
        })
    };
    for driver in &drivers.entries {
        let Some(place) = place(&mut offset, &drivers.entries, driver) else {
            continue;
        };
        for row in rows_of(driver) {
            // A full map only leaves the size unknown.
            let _ = map_update_bytes(key_at, &row.to_le_bytes(), &place.to_bytes(), "key-place");
        }
    }
}

/// The hashes of all rows that this driver can have.
fn rows_of(driver: &ProcCryptoEntry) -> impl Iterator<Item = u64> + use<> {
    let algorithm = setkey_ident_words(&driver.name);
    let name = setkey_ident_words(driver.driver.as_deref().unwrap_or_default());
    let family = if is_aead(driver) { KFAM_AEAD } else { KFAM_SK };
    let mut rows = Vec::new();
    for operation in [KOP_ENC, KOP_DEC] {
        for result in [KRES_OK, KRES_ERR, KRES_QUEUED] {
            for context in [KCTX_PROC, KCTX_KTHREAD, KCTX_SOFTIRQ, KCTX_UNKNOWN] {
                rows.push(kh_of(family, operation, result, context, &algorithm, &name));
            }
        }
    }
    rows.into_iter()
}

fn is_aead(driver: &ProcCryptoEntry) -> bool {
    driver.entry_type.as_deref() == Some("aead")
}

/// Distance in a structure to the first of the wanted (structure, member).
type Offsets<'a> = dyn FnMut(&str, &[(&str, &str)]) -> Option<u32> + 'a;

/// The way from a transform of `driver` to the length of its key.
fn place(
    offsets: &mut Offsets,
    drivers: &[ProcCryptoEntry],
    driver: &ProcCryptoEntry,
) -> Option<VKeyAt> {
    let mut name = driver.driver.as_deref()?;
    if !name.contains("aes") {
        return None;
    }
    let (frontend, wrapper, queue) = match is_aead(driver) {
        true => ("crypto_aead", "simd_aead_ctx", "cryptd_aead_ctx"),
        false => (
            "crypto_skcipher",
            "simd_skcipher_ctx",
            "cryptd_skcipher_ctx",
        ),
    };
    let mut member = |of: &str, member| offsets(of, &[(of, member)]);
    let context = member("crypto_tfm", "__crt_ctx")?;
    // The sensor has the transform, all pointers lead to its frontend.
    let next_context = member(frontend, "base")? + context;
    let mut memory = context;
    let mut steps = Vec::new();
    // IPsec: a template that makes the IV.
    let counted = ["seqiv(", "echainiv("]
        .iter()
        .find_map(|template| name.strip_prefix(template)?.strip_suffix(')'));
    if let Some(inner) = counted {
        steps.push(memory + member("aead_geniv_ctx", "child")?);
        memory = next_context;
        name = inner;
    }
    // Before 6.16: a wrapper, a queue behind it, and then the driver.
    let internal = format!("__{name}");
    let is_wrapped = |other: &ProcCryptoEntry| {
        other.internal && other.driver.as_deref() == Some(internal.as_str())
    };
    if drivers.iter().any(is_wrapped) {
        steps.push(memory + member(wrapper, "cryptd_tfm")?);
        steps.push(next_context + member(queue, "child")?);
        memory = next_context;
    }
    let name = name.trim_start_matches("__");
    let mut at = VKeyAt {
        steps: [VKeyAt::NO_STEP; 3],
        memory,
        align: 1,
        length: length_place(offsets, name)?,
        keys: 1 + u32::from(name.starts_with("xts-")),
        salt: 4 * u32::from(name.starts_with("rfc4106-")),
    };
    if !name.ends_with("-aes-lib") {
        let of_gcm = |kind: &str| name.contains("gcm-") && name.contains(kind);
        at.align = match () {
            () if of_gcm("avx512") || of_gcm("avx10") => 64,
            () if of_gcm("vaes") => 32,
            () => 16,
        };
    }
    at.steps[..steps.len()].copy_from_slice(&steps);
    Some(at)
}

/// Distance from the start of the driver's memory to the length of its key.
fn length_place(offsets: &mut Offsets, driver: &str) -> Option<u32> {
    let plain = ["ecb", "cbc", "cts-cbc", "ctr", "xctr"];
    let mut length = |structure| offsets(structure, &LENGTHS);
    if let Some(mode) = driver.strip_suffix("-aes-lib") {
        return length(match mode {
            "rfc4106-gcm" => "aes_rfc4106_key",
            "gcm" => "aes_gcm_key",
            "ccm" => "aes_ccm_key",
            "xts" => "aes_xts_key",
            _ if plain.contains(&mode) => "aes_key",
            _ => return None,
        });
    }
    if driver.starts_with("rfc4106-gcm-aesni") || driver.starts_with("rfc4106-gcm-vaes") {
        return length("aes_gcm_key").or_else(|| length("aesni_rfc4106_gcm_ctx"));
    }
    if driver.starts_with("generic-gcm-aesni") || driver.starts_with("generic-gcm-vaes") {
        return length("aes_gcm_key").or_else(|| length("generic_gcmaes_ctx"));
    }
    let (mode, code) = driver.split_once("-aes-")?;
    if !code.starts_with("aesni") && !code.starts_with("vaes") {
        return None;
    }
    let of_xts = length("aesni_xts_ctx")?;
    match mode {
        "xts" => Some(of_xts),
        // These have no structure of their own. The same source file has the
        // one for XTS, so both change together.
        _ if plain.contains(&mode) => length("crypto_aes_ctx").filter(|of_key| *of_key == of_xts),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn driver(kind: &str, name: &str) -> ProcCryptoEntry {
        ProcCryptoEntry {
            name: "xts(aes)".to_owned(),
            driver: Some(name.to_owned()),
            entry_type: Some(kind.to_owned()),
            priority: None,
            module: None,
            flags: None,
            internal: name.starts_with("__"),
            selftest: None,
            fips: None,
            iv_bytes: None,
            key_bytes: None,
            truncated: false,
            name_truncated: false,
        }
    }

    /// Offsets as in Linux 6.12, and those of `more` before them.
    fn offsets(
        more: &'static [(&'static str, u32)],
    ) -> impl FnMut(&str, &[(&str, &str)]) -> Option<u32> {
        move |structure, _| {
            let known = [
                ("crypto_tfm", 32),
                ("crypto_skcipher", 8),
                ("crypto_aead", 8),
                ("aead_geniv_ctx", 0),
                ("simd_skcipher_ctx", 0),
                ("simd_aead_ctx", 0),
                ("cryptd_skcipher_ctx", 8),
                ("cryptd_aead_ctx", 8),
                ("crypto_aes_ctx", 480),
                ("aesni_xts_ctx", 480),
                ("aes_gcm_key", 480),
            ];
            let all = more.iter().chain(&known);
            all.into_iter()
                .find(|(name, _)| *name == structure)
                .map(|(_, offset)| *offset)
        }
    }

    const NONE: u32 = VKeyAt::NO_STEP;

    #[test]
    fn a_driver_without_layers() {
        let xts = driver("skcipher", "xts-aes-aesni-avx");
        let at = place(&mut offsets(&[]), &[], &xts);
        let wanted = VKeyAt {
            steps: [NONE; 3],
            memory: 32,
            align: 16,
            length: 480,
            keys: 2,
            salt: 0,
        };
        assert_eq!(at, Some(wanted));
    }

    #[test]
    fn a_wrapper_leads_over_the_queue_to_the_driver() {
        let xts = driver("skcipher", "xts-aes-aesni");
        let inner = driver("skcipher", "__xts-aes-aesni");
        let all = [xts.clone(), inner.clone()];
        let at = place(&mut offsets(&[]), &all, &xts).unwrap();
        assert_eq!((at.steps, at.memory), ([32, 48, NONE], 40));
        // The inner driver has the memory itself.
        let at = place(&mut offsets(&[]), &all, &inner).unwrap();
        assert_eq!((at.steps, at.memory), ([NONE; 3], 32));
        assert_eq!((at.length, at.keys), (480, 2));
    }

    #[test]
    fn ipsec_adds_a_template_and_a_salt() {
        let esp = driver("aead", "seqiv(rfc4106-gcm-aesni)");
        let at = place(&mut offsets(&[]), &[], &esp).unwrap();
        assert_eq!((at.steps, at.memory), ([32, NONE, NONE], 40));
        assert_eq!((at.length, at.keys, at.salt), (480, 1, 4));
        // The most layers that there are.
        let inner = driver("aead", "__rfc4106-gcm-aesni");
        let at = place(&mut offsets(&[("aead_geniv_ctx", 8)]), &[inner], &esp).unwrap();
        assert_eq!((at.steps, at.memory), ([40, 40, 48], 40));
    }

    #[test]
    fn drivers_with_the_library_of_the_kernel() {
        let mut types = offsets(&[
            ("aes_key", 0),
            ("aes_xts_key", 0),
            ("aes_rfc4106_key", 0),
            ("aes_gcm_key", 0),
            ("aes_ccm_key", 0),
        ]);
        for (kind, name, keys, salt) in [
            ("skcipher", "xts-aes-lib", 2, 0),
            ("skcipher", "cts-cbc-aes-lib", 1, 0),
            ("aead", "gcm-aes-lib", 1, 0),
            ("aead", "ccm-aes-lib", 1, 0),
            ("aead", "rfc4106-gcm-aes-lib", 1, 4),
        ] {
            let at = place(&mut types, &[], &driver(kind, name)).unwrap();
            assert_eq!(
                (at.length, at.align, at.keys, at.salt),
                (0, 1, keys, salt),
                "{name}"
            );
        }
    }

    #[test]
    fn wide_registers_need_a_wide_alignment() {
        for (name, align) in [
            ("generic-gcm-aesni-avx", 16),
            ("generic-gcm-vaes-avx2", 32),
            ("rfc4106-gcm-vaes-avx512", 64),
            ("generic-gcm-vaes-avx10_256", 64),
        ] {
            let at = place(&mut offsets(&[]), &[], &driver("aead", name)).unwrap();
            assert_eq!(at.align, align, "{name}");
        }
    }

    /// The key itself is next to the length, so nothing is guessed.
    #[test]
    fn no_place_without_proof() {
        // Another structure than XTS has: the driver was changed.
        let changed: &[_] = &[("aesni_xts_ctx", 0)];
        let cbc = driver("skcipher", "cbc-aes-aesni");
        assert!(place(&mut offsets(&[]), &[], &cbc).is_some());
        assert_eq!(place(&mut offsets(changed), &[], &cbc), None);
        for name in [
            "xts(ecb-aes-aesni)",
            "essiv(cbc-aes-aesni,sha256-lib)",
            "cbc-aes-padlock",
            "ecb-aes-something",
            "ghash-aes-lib",
            "authenc(hmac-sha256-lib,cbc-aes-aesni)",
            "gcm-aes-lib",
            "cbc-des3_ede-asm",
        ] {
            let at = place(
                &mut |of: &str, wanted: &[(&str, &str)]| {
                    (of != "aes_gcm_key").then(|| offsets(&[])(of, wanted))?
                },
                &[],
                &driver("skcipher", name),
            );
            assert_eq!(at, None, "{name}");
        }
    }

    #[test]
    fn a_place_for_each_kind_of_row() {
        let mut rows: Vec<u64> = rows_of(&driver("aead", "gcm-aes-lib")).collect();
        rows.sort_unstable();
        rows.dedup();
        assert_eq!(rows.len(), 24);
    }
}
