// SPDX-License-Identifier: GPL-3.0-or-later
//! Where kernel crypto calls come from, as far as a call stack tells.
//!
//! Most calls of a machine need not be made by a program that wants to
//! encrypt something: in a boot of RHEL 10 in FIPS mode 73 % came from the
//! random number generator, and 22 % from the self-tests of the algorithms.

use crate::kallsyms::SymTable;

/// The code that made a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallOrigin {
    /// The kernel tests an algorithm before its first use.
    SelfTest,
    /// The kernel makes random numbers.
    Random,
    /// A program uses `AF_ALG` sockets.
    AfAlg,
    /// Something else.
    Other,
}

/// Function names, without the suffix that a compiler adds to a copy. A `*`
/// stands for the rest of the name.
const FUNCTIONS: [(CallOrigin, &[&str]); 3] = [
    (CallOrigin::SelfTest, &["alg_test", "cryptomgr_test"]),
    (
        CallOrigin::Random,
        &["drbg_*", "jent_*", "crypto_devrandom_*"],
    ),
    (
        CallOrigin::AfAlg,
        &[
            "af_alg_*",
            "alg_bind",
            "alg_setkey",
            "alg_setsockopt",
            "hash_accept",
            "hash_bind",
            "hash_recvmsg",
            "hash_sendmsg",
            "hash_sendpage",
            "skcipher_recvmsg",
            "_skcipher_recvmsg",
            "aead_recvmsg",
            "_aead_recvmsg",
            "rng_recvmsg",
        ],
    ),
];

impl CallOrigin {
    /// The word in JSON and tables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfTest => "self-test",
            Self::Random => "random",
            Self::AfAlg => "af_alg",
            Self::Other => "other",
        }
    }

    /// The origin that a function stands for.
    #[must_use]
    pub fn of_function(name: &str) -> Option<Self> {
        let name = name.split('.').next().unwrap_or(name);
        let is = |pattern: &&str| match pattern.strip_suffix('*') {
            Some(start) => name.starts_with(start),
            None => name == *pattern,
        };
        FUNCTIONS
            .iter()
            .find(|(_, functions)| functions.iter().any(is))
            .map(|(origin, _)| *origin)
    }

    /// The origin of a call with these stack addresses; `None` without a
    /// stack. A self-test of a random number generator is a self-test.
    #[must_use]
    pub fn of_stack(ips: &[u64], symbols: &SymTable) -> Option<Self> {
        let known = ips
            .iter()
            .filter_map(|ip| Self::of_function(symbols.floor(*ip)?));
        (!ips.is_empty()).then(|| known.min().unwrap_or(Self::Other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stacks of a real boot, RHEL 10.3 in FIPS mode.
    #[test]
    fn real_stacks_have_the_right_origin() {
        let symbols = [
            "crypto_shash_digest",
            "test_shash_vec_cfg",
            "alg_test",
            "drbg_kcapi_hash.isra.0",
            "drbg_generate",
            "crypto_devrandom_read_iter",
            "hash_sendmsg",
            "rng_recvmsg",
            "pkcs7_digest",
            "mod_verify_sig",
            "do_syscall_64",
        ];
        let text: String = (1..)
            .zip(symbols)
            .map(|(i, name)| format!("{:x} t {name}\n", i * 0x1000))
            .collect();
        let table = SymTable::parse(&text);
        let origin = |functions: &[&str]| {
            let address = |name: &&str| {
                let index = symbols.iter().position(|known| known == name);
                index.expect("listed") as u64 * 0x1000 + 0x1010
            };
            let ips: Vec<u64> = functions.iter().map(address).collect();
            CallOrigin::of_stack(&ips, &table)
        };
        let random = [
            "drbg_kcapi_hash.isra.0",
            "drbg_generate",
            "crypto_devrandom_read_iter",
            "do_syscall_64",
        ];
        assert_eq!(origin(&random), Some(CallOrigin::Random));
        let test = ["test_shash_vec_cfg", "alg_test", "do_syscall_64"];
        assert_eq!(origin(&test), Some(CallOrigin::SelfTest));
        // The generator is tested, or read by a program.
        let test = ["drbg_generate", "alg_test"];
        assert_eq!(origin(&test), Some(CallOrigin::SelfTest));
        let read = ["drbg_generate", "rng_recvmsg", "do_syscall_64"];
        assert_eq!(origin(&read), Some(CallOrigin::Random));
        let program = ["crypto_shash_digest", "hash_sendmsg", "do_syscall_64"];
        assert_eq!(origin(&program), Some(CallOrigin::AfAlg));
        let signature = ["pkcs7_digest", "mod_verify_sig", "do_syscall_64"];
        assert_eq!(origin(&signature), Some(CallOrigin::Other));
        assert_eq!(origin(&[]), None);
    }

    #[test]
    fn a_similar_name_is_not_enough() {
        for name in ["alg_test_descs", "hash_accept_parent", "drbg", "my_drbg_x"] {
            assert_eq!(CallOrigin::of_function(name), None, "{name}");
        }
    }
}
