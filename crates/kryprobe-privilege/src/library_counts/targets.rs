// SPDX-License-Identifier: GPL-3.0-or-later
//! The compiled-in library functions. Nothing outside this list can be counted.
//!
//! Chosen are functions entered once per operation (a one-shot call, a hash
//! update or final, a key setup). Per-block AES and ChaCha primitives are left
//! out: they run for every 16 or 64 bytes of traffic and of `/dev/urandom`,
//! and the calls around them already show the use. DES and `sha1_transform`
//! are per-block but legacy, and some callers use nothing else.
//!
//! Names come and go between kernels, so absence is an ordinary result. The
//! list was checked against RHEL 9 (5.14), RHEL 10 (6.12), Fedora 43 (6.17)
//! and Fedora 45 (7.3) kernels.

/// One function: its algorithm, its name, and the modules that may define it
/// when the kernel image does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Target {
    pub(super) algorithm: &'static str,
    pub(super) symbol: &'static str,
    pub(super) modules: &'static [&'static str],
}

const fn target(
    algorithm: &'static str,
    symbol: &'static str,
    modules: &'static [&'static str],
) -> Target {
    Target {
        algorithm,
        symbol,
        modules,
    }
}

const CHAPOLY: &[&str] = &["libchacha20poly1305"];
const BLAKE2S: &[&str] = &["libblake2s"];
// Before 7.x `curve25519()` is an inline wrapper over the x86 module.
const CURVE: &[&str] = &["libcurve25519", "curve25519_x86_64"];
const MD5: &[&str] = &["libmd5"];
const SHA1: &[&str] = &["libsha1"];
const SHA256: &[&str] = &["libsha256"];
const SHA512: &[&str] = &["libsha512"];
const ARC4: &[&str] = &["libarc4"];
const DES: &[&str] = &["libdes"];
const AES: &[&str] = &["libaes"];
const AESGCM: &[&str] = &["libaesgcm"];

/// How many leading entries form the released two-function set.
pub(super) const SCATTERLIST: usize = 2;

pub(super) const TARGETS: [Target; 49] = [
    target(
        "chacha20poly1305",
        "chacha20poly1305_encrypt_sg_inplace",
        CHAPOLY,
    ),
    target(
        "chacha20poly1305",
        "chacha20poly1305_decrypt_sg_inplace",
        CHAPOLY,
    ),
    target("chacha20poly1305", "chacha20poly1305_encrypt", CHAPOLY),
    target("chacha20poly1305", "chacha20poly1305_decrypt", CHAPOLY),
    target("xchacha20poly1305", "xchacha20poly1305_encrypt", CHAPOLY),
    target("xchacha20poly1305", "xchacha20poly1305_decrypt", CHAPOLY),
    target("curve25519", "curve25519", CURVE),
    target("curve25519", "curve25519_generate_public", CURVE),
    target("curve25519", "curve25519_arch", CURVE),
    target("curve25519", "curve25519_base_arch", CURVE),
    target("blake2s", "blake2s_update", BLAKE2S),
    target("blake2s", "blake2s_final", BLAKE2S),
    target("md5", "md5", MD5),
    target("md5", "md5_update", MD5),
    target("md5", "md5_final", MD5),
    target("hmac-md5", "hmac_md5", MD5),
    target("hmac-md5", "hmac_md5_usingrawkey", MD5),
    target("hmac-md5", "hmac_md5_final", MD5),
    target("sha1", "sha1", SHA1),
    target("sha1", "sha1_init", SHA1),
    target("sha1", "sha1_update", SHA1),
    target("sha1", "sha1_transform", SHA1),
    target("sha1", "sha1_final", SHA1),
    target("hmac-sha1", "hmac_sha1", SHA1),
    target("hmac-sha1", "hmac_sha1_usingrawkey", SHA1),
    target("hmac-sha1", "hmac_sha1_final", SHA1),
    target("sha256", "sha256", SHA256),
    target("sha256", "sha256_final", SHA256),
    target("hmac-sha256", "hmac_sha256", SHA256),
    target("hmac-sha256", "hmac_sha256_usingrawkey", SHA256),
    target("hmac-sha256", "hmac_sha256_final", SHA256),
    target("sha512", "sha512", SHA512),
    target("sha512", "sha512_final", SHA512),
    target("hmac-sha512", "hmac_sha512", SHA512),
    target("hmac-sha512", "hmac_sha512_usingrawkey", SHA512),
    target("hmac-sha512", "hmac_sha512_final", SHA512),
    target("arc4", "arc4_setkey", ARC4),
    target("arc4", "arc4_crypt", ARC4),
    target("des", "des_expand_key", DES),
    target("des", "des_encrypt", DES),
    target("des", "des_decrypt", DES),
    target("des3_ede", "des3_ede_expand_key", DES),
    target("des3_ede", "des3_ede_encrypt", DES),
    target("des3_ede", "des3_ede_decrypt", DES),
    target("aes", "aes_expandkey", AES),
    target("aes", "aes_preparekey", AES),
    target("aes", "aes_prepareenckey", AES),
    target("aesgcm", "aesgcm_encrypt", AESGCM),
    target("aesgcm", "aesgcm_decrypt", AESGCM),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_distinct_and_the_released_pair_comes_first() {
        let mut names = TARGETS.map(|t| t.symbol);
        assert_eq!(
            names[..SCATTERLIST],
            [
                "chacha20poly1305_encrypt_sg_inplace",
                "chacha20poly1305_decrypt_sg_inplace"
            ]
        );
        names.sort_unstable();
        assert!(names.windows(2).all(|pair| pair[0] != pair[1]));
    }

    #[test]
    fn the_published_schema_lists_the_same_functions() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/library-entry-counts-v2.schema.json"
        );
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let point = &schema["$defs"]["point"]["properties"];
        assert_eq!(
            point["symbol"]["enum"],
            serde_json::json!(TARGETS.map(|t| t.symbol).to_vec())
        );
        assert_eq!(schema["properties"]["points"]["minItems"], TARGETS.len());
        for target in TARGETS {
            let algorithms = point["algorithm"]["enum"].as_array().unwrap();
            assert!(algorithms.contains(&target.algorithm.into()));
            let owners = point["btf_owner"]["enum"].as_array().unwrap();
            assert!(target.modules.iter().all(|m| owners.contains(&(*m).into())));
        }
    }
}
