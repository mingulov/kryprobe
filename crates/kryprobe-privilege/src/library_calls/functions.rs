// SPDX-License-Identifier: GPL-3.0-or-later
//! The functions of the kernel's crypto library whose calls are observed, and
//! the public-key functions that no hook of the crypto API sees.
//!
//! Each of them is entered once per operation. Not here, on purpose:
//!
//! - work on single blocks (`aes_encrypt`, `des_encrypt`, `chacha_block`,
//!   `sha1_transform`): one probe for every 8 to 64 bytes would cost more than
//!   the cipher itself;
//! - parts of a mode that are used by nobody else (`poly1305`, `ghash`,
//!   `polyval`), and the checksums and hash tables of `siphash`;
//! - the begin of a hash or a message (`sha256_init`, `aes_gcm_init`). It is
//!   here only where it takes a key.
//!
//! `tests/intervals/surface.py` compares this list with the running kernel.

use kryprobe_abi::kcrypto_library::{OF_CALLER, OF_NOBODY};

/// One function of the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Function {
    pub(crate) family: &'static str,
    /// Named as in the crypto API.
    pub(crate) algorithm: &'static str,
    pub(crate) operation: &'static str,
    pub(crate) symbol: &'static str,
    /// Modules that may define it when the kernel image does not.
    pub(crate) modules: &'static [&'static str],
    /// Length of the key when no other one is possible, else 0.
    pub(crate) key_bytes: u32,
    /// Length of the authentication tag when no other one is possible, else 0.
    pub(crate) tag_bytes: u16,
    /// It works on so many pieces of data of the same length.
    pub(crate) pieces: u8,
    /// A prepared key has so many keys of the same length.
    pub(crate) keys: u8,
    /// Whose calls they are: `OF_CALLER` or `OF_NOBODY`.
    pub(crate) callers: u8,
}

const fn library(
    algorithm: &'static str,
    operation: &'static str,
    symbol: &'static str,
    modules: &'static [&'static str],
) -> Function {
    Function {
        family: "library",
        algorithm,
        operation,
        symbol,
        modules,
        key_bytes: 0,
        tag_bytes: 0,
        pieces: 1,
        keys: 1,
        callers: OF_CALLER,
    }
}

const fn public_key(
    algorithm: &'static str,
    operation: &'static str,
    symbol: &'static str,
    modules: &'static [&'static str],
) -> Function {
    Function {
        family: "public-key",
        ..library(algorithm, operation, symbol, modules)
    }
}

/// With keys of one length.
const fn keyed(key_bytes: u32, function: Function) -> Function {
    Function {
        key_bytes,
        ..function
    }
}

/// XTS: one key for the data and one for the tweak.
const fn two_keys(function: Function) -> Function {
    Function {
        keys: 2,
        ..function
    }
}

/// The kernel calls it for itself, whatever process runs.
const fn of_nobody(function: Function) -> Function {
    Function {
        callers: OF_NOBODY,
        ..function
    }
}

/// ChaCha20-Poly1305: one length of key and one of tag.
const fn chapoly(
    algorithm: &'static str,
    operation: &'static str,
    symbol: &'static str,
) -> Function {
    Function {
        tag_bytes: 16,
        ..keyed(32, library(algorithm, operation, symbol, CHAPOLY))
    }
}

const AES: &[&str] = &["libaes"];
const AESCFB: &[&str] = &["libaescfb"];
const AESGCM: &[&str] = &["libaesgcm"];
const ARC4: &[&str] = &["libarc4"];
const BLAKE2B: &[&str] = &["libblake2b"];
const BLAKE2S: &[&str] = &["libblake2s"];
const CHACHA: &[&str] = &["libchacha"];
const CHAPOLY: &[&str] = &["libchacha20poly1305"];
// Before 6.18 `curve25519()` is no function but calls the x86 module.
const CURVE: &[&str] = &["libcurve25519", "curve25519_x86_64"];
const DES: &[&str] = &["libdes"];
const MD5: &[&str] = &["libmd5"];
const MLDSA: &[&str] = &["libmldsa"];
const NH: &[&str] = &["libnh"];
const RSA: &[&str] = &["rsa_generic"];
const SHA1: &[&str] = &["libsha1"];
const SHA256: &[&str] = &["libsha256"];
const SHA3: &[&str] = &["libsha3"];
const SHA512: &[&str] = &["libsha512"];
const SM3: &[&str] = &["libsm3", "sm3"];

pub(crate) const FUNCTIONS: &[Function] = &[
    // AES. Before 7.3 the library has only GCM and the keys.
    library("ecb(aes)", "encrypt", "aes_ecb_encrypt", AES),
    library("ecb(aes)", "decrypt", "aes_ecb_decrypt", AES),
    library("cbc(aes)", "encrypt", "aes_cbc_encrypt", AES),
    library("cbc(aes)", "decrypt", "aes_cbc_decrypt", AES),
    library("cts(cbc(aes))", "encrypt", "aes_cbc_cts_encrypt", AES),
    library("cts(cbc(aes))", "decrypt", "aes_cbc_cts_decrypt", AES),
    library("ctr(aes)", "crypt", "aes_ctr", AES),
    library("xctr(aes)", "crypt", "aes_xctr", AES),
    library("xts(aes)", "setkey", "aes_xts_preparekey", AES),
    two_keys(library("xts(aes)", "encrypt", "aes_xts_encrypt", AES)),
    two_keys(library("xts(aes)", "decrypt", "aes_xts_decrypt", AES)),
    library("gcm(aes)", "setkey", "aes_gcm_preparekey", AES),
    library("gcm(aes)", "encrypt", "aes_gcm_encrypt", AES),
    library("gcm(aes)", "decrypt", "aes_gcm_decrypt", AES),
    library("gcm(aes)", "encrypt-update", "aes_gcm_encrypt_update", AES),
    library("gcm(aes)", "encrypt-final", "aes_gcm_encrypt_final", AES),
    library("gcm(aes)", "decrypt-update", "aes_gcm_decrypt_update", AES),
    library("gcm(aes)", "decrypt-final", "aes_gcm_decrypt_final", AES),
    library("gcm(aes)", "setkey", "aesgcm_expandkey", AESGCM),
    library("gcm(aes)", "encrypt", "aesgcm_encrypt", AESGCM),
    library("gcm(aes)", "decrypt", "aesgcm_decrypt", AESGCM),
    library("ccm(aes)", "setkey", "aes_ccm_preparekey", AES),
    library("ccm(aes)", "encrypt", "aes_ccm_encrypt", AES),
    library("ccm(aes)", "decrypt", "aes_ccm_decrypt", AES),
    library("ccm(aes)", "encrypt-update", "aes_ccm_encrypt_update", AES),
    library("ccm(aes)", "encrypt-final", "aes_ccm_encrypt_final", AES),
    library("ccm(aes)", "decrypt-update", "aes_ccm_decrypt_update", AES),
    library("ccm(aes)", "decrypt-final", "aes_ccm_decrypt_final", AES),
    library("cmac(aes)", "setkey", "aes_cmac_preparekey", AES),
    library("cmac(aes)", "update", "aes_cmac_update", AES),
    library("cmac(aes)", "final", "aes_cmac_final", AES),
    keyed(
        16,
        library("xcbc(aes)", "setkey", "aes_xcbcmac_preparekey", AES),
    ),
    library("cbcmac(aes)", "update", "aes_cbcmac_update", AES),
    library("cbcmac(aes)", "final", "aes_cbcmac_final", AES),
    library("cfb(aes)", "encrypt", "aescfb_encrypt", AESCFB),
    library("cfb(aes)", "decrypt", "aescfb_decrypt", AESCFB),
    library("aes", "setkey", "aes_expandkey", AES),
    library("aes", "setkey", "aes_preparekey", AES),
    library("aes", "setkey", "aes_prepareenckey", AES),
    // ChaCha.
    chapoly("chacha20poly1305", "encrypt", "chacha20poly1305_encrypt"),
    chapoly("chacha20poly1305", "decrypt", "chacha20poly1305_decrypt"),
    chapoly(
        "chacha20poly1305",
        "encrypt",
        "chacha20poly1305_encrypt_sg_inplace",
    ),
    chapoly(
        "chacha20poly1305",
        "decrypt",
        "chacha20poly1305_decrypt_sg_inplace",
    ),
    chapoly("xchacha20poly1305", "encrypt", "xchacha20poly1305_encrypt"),
    chapoly("xchacha20poly1305", "decrypt", "xchacha20poly1305_decrypt"),
    keyed(32, library("chacha", "crypt", "chacha_crypt", CHACHA)),
    // Old ciphers.
    library("arc4", "setkey", "arc4_setkey", ARC4),
    library("arc4", "crypt", "arc4_crypt", ARC4),
    library("des", "setkey", "des_expand_key", DES),
    library("des3_ede", "setkey", "des3_ede_expand_key", DES),
    // Hashes.
    library("md5", "digest", "md5", MD5),
    library("md5", "update", "md5_update", MD5),
    library("md5", "final", "md5_final", MD5),
    library("sha1", "digest", "sha1", SHA1),
    library("sha1", "init", "sha1_init", SHA1),
    library("sha1", "update", "sha1_update", SHA1),
    library("sha1", "final", "sha1_final", SHA1),
    library("sha224", "digest", "sha224", SHA256),
    library("sha224", "update", "sha224_update", SHA256),
    library("sha224", "final", "sha224_final", SHA256),
    library("sha256", "digest", "sha256", SHA256),
    library("sha256", "update", "sha256_update", SHA256),
    library("sha256", "final", "sha256_final", SHA256),
    // The same function for both, and for their HMAC.
    library("sha224/sha256", "update", "__sha256_update", SHA256),
    Function {
        pieces: 2,
        ..library("sha256", "finup", "sha256_finup_2x", SHA256)
    },
    library("sha384", "digest", "sha384", SHA512),
    library("sha384", "final", "sha384_final", SHA512),
    library("sha512", "digest", "sha512", SHA512),
    library("sha512", "final", "sha512_final", SHA512),
    library("sha384/sha512", "update", "__sha512_update", SHA512),
    library("sha3-224", "digest", "sha3_224", SHA3),
    library("sha3-256", "digest", "sha3_256", SHA3),
    library("sha3-384", "digest", "sha3_384", SHA3),
    library("sha3-512", "digest", "sha3_512", SHA3),
    library("shake128", "digest", "shake128", SHA3),
    library("shake256", "digest", "shake256", SHA3),
    library("sha3/shake", "update", "__sha3_update", SHA3),
    library("sha3", "final", "sha3_final", SHA3),
    library("shake", "final", "shake_squeeze", SHA3),
    library("sm3", "digest", "sm3", SM3),
    library("sm3", "update", "sm3_update", SM3),
    library("sm3", "final", "sm3_final", SM3),
    library("blake2b", "update", "blake2b_update", BLAKE2B),
    library("blake2b", "final", "blake2b_final", BLAKE2B),
    // Before 6.18 a call with all data at once is one function.
    of_nobody(library("blake2s", "digest", "blake2s", BLAKE2S)),
    of_nobody(library("blake2s", "update", "blake2s_update", BLAKE2S)),
    of_nobody(library("blake2s", "final", "blake2s_final", BLAKE2S)),
    of_nobody(library(
        "hmac(blake2s)",
        "digest",
        "blake2s256_hmac",
        BLAKE2S,
    )),
    library("nh", "digest", "nh", NH),
    // Hashes with a key.
    library("hmac(md5)", "setkey", "hmac_md5_preparekey", MD5),
    library("hmac(md5)", "init", "hmac_md5_init_usingrawkey", MD5),
    library("hmac(md5)", "digest", "hmac_md5", MD5),
    library("hmac(md5)", "digest", "hmac_md5_usingrawkey", MD5),
    library("hmac(md5)", "final", "hmac_md5_final", MD5),
    library("hmac(sha1)", "setkey", "hmac_sha1_preparekey", SHA1),
    library("hmac(sha1)", "init", "hmac_sha1_init_usingrawkey", SHA1),
    library("hmac(sha1)", "digest", "hmac_sha1", SHA1),
    library("hmac(sha1)", "digest", "hmac_sha1_usingrawkey", SHA1),
    library("hmac(sha1)", "final", "hmac_sha1_final", SHA1),
    library("hmac(sha224)", "setkey", "hmac_sha224_preparekey", SHA256),
    library(
        "hmac(sha224)",
        "init",
        "hmac_sha224_init_usingrawkey",
        SHA256,
    ),
    library("hmac(sha224)", "digest", "hmac_sha224", SHA256),
    library("hmac(sha224)", "digest", "hmac_sha224_usingrawkey", SHA256),
    library("hmac(sha224)", "final", "hmac_sha224_final", SHA256),
    library("hmac(sha256)", "setkey", "hmac_sha256_preparekey", SHA256),
    library(
        "hmac(sha256)",
        "init",
        "hmac_sha256_init_usingrawkey",
        SHA256,
    ),
    library("hmac(sha256)", "digest", "hmac_sha256", SHA256),
    library("hmac(sha256)", "digest", "hmac_sha256_usingrawkey", SHA256),
    library("hmac(sha256)", "final", "hmac_sha256_final", SHA256),
    library("hmac(sha384)", "setkey", "hmac_sha384_preparekey", SHA512),
    library(
        "hmac(sha384)",
        "init",
        "hmac_sha384_init_usingrawkey",
        SHA512,
    ),
    library("hmac(sha384)", "digest", "hmac_sha384", SHA512),
    library("hmac(sha384)", "digest", "hmac_sha384_usingrawkey", SHA512),
    library("hmac(sha384)", "final", "hmac_sha384_final", SHA512),
    library("hmac(sha512)", "setkey", "hmac_sha512_preparekey", SHA512),
    library(
        "hmac(sha512)",
        "init",
        "hmac_sha512_init_usingrawkey",
        SHA512,
    ),
    library("hmac(sha512)", "digest", "hmac_sha512", SHA512),
    library("hmac(sha512)", "digest", "hmac_sha512_usingrawkey", SHA512),
    library("hmac(sha512)", "final", "hmac_sha512_final", SHA512),
    // Public keys. `derive`: a shared secret; `generate`: the public key.
    keyed(32, public_key("curve25519", "derive", "curve25519", CURVE)),
    keyed(
        32,
        public_key(
            "curve25519",
            "generate",
            "curve25519_generate_public",
            CURVE,
        ),
    ),
    keyed(
        32,
        public_key("curve25519", "derive", "curve25519_arch", CURVE),
    ),
    keyed(
        32,
        public_key("curve25519", "generate", "curve25519_base_arch", CURVE),
    ),
    // With no public key of the other side, it makes its own one.
    public_key("dh", "derive", "dh_compute_value", &["dh_generic"]),
    public_key("ecdh", "derive", "ecdh_compute_value", &["ecdh_generic"]),
    public_key("rsa", "encrypt", "rsa_enc", RSA),
    public_key("rsa", "decrypt", "rsa_dec", RSA),
    public_key("pkcs1pad(rsa)", "encrypt", "pkcs1pad_encrypt", RSA),
    public_key("pkcs1pad(rsa)", "decrypt", "pkcs1pad_decrypt", RSA),
    public_key("pkcs1pad(rsa)", "sign", "pkcs1pad_sign", RSA),
    public_key("pkcs1pad(rsa)", "verify", "pkcs1pad_verify", RSA),
    public_key("pkcs1(rsa)", "sign", "rsassa_pkcs1_sign", RSA),
    public_key("pkcs1(rsa)", "verify", "rsassa_pkcs1_verify", RSA),
    public_key("ecdsa", "verify", "ecdsa_verify", &["ecdsa_generic"]),
    public_key("ecrdsa", "verify", "ecrdsa_verify", &["ecrdsa_generic"]),
    public_key("ml-dsa", "verify", "mldsa_verify", MLDSA),
];

/// Whether this is the name of a function in the list.
pub(crate) fn is_listed(symbol: &str) -> bool {
    FUNCTIONS.iter().any(|function| function.symbol == symbol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_is_there_once_and_the_sensor_has_room() {
        let mut names: Vec<_> = FUNCTIONS.iter().map(|function| function.symbol).collect();
        names.sort_unstable();
        assert!(names.windows(2).all(|pair| pair[0] != pair[1]));
        assert!(FUNCTIONS.len() <= kryprobe_abi::kcrypto_library::KLIBFN_MAX as usize);
        assert!(is_listed("sha256") && !is_listed("sha256_init"));
    }
}
