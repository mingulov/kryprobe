// SPDX-License-Identifier: GPL-3.0-or-later
//! Where kernel crypto calls come from, as far as a call stack tells.
//!
//! Most calls of a machine need not be made by a program that wants to
//! encrypt something: in a boot of RHEL 10 in FIPS mode 69 % came from the
//! random number generator, and 27 % from the self-tests of the algorithms.

use crate::kallsyms::{Frame, SymTable, read_kallsyms};
use std::collections::HashMap;

/// The code that made a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallOrigin {
    /// The kernel tests an algorithm before its first use.
    SelfTest,
    /// The kernel makes random numbers.
    Random,
    /// The kernel checks a signature, for example that of a module.
    Signature,
    /// Disk encryption.
    DmCrypt,
    /// Network encryption with IPsec.
    Ipsec,
    /// Network encryption with TLS in the kernel.
    Tls,
    /// A program uses `AF_ALG` sockets.
    AfAlg,
    /// Something else.
    Other,
}

/// What a function in a stack stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Function {
    /// Proves an origin.
    Of(CallOrigin),
    /// The crypto API itself.
    Crypto,
    /// The part of the kernel that calls the `sendmsg` of any socket.
    Socket,
    /// Anything else.
    Other,
    /// Without a certain name, such as the probes of KryProbe.
    Nameless,
}

/// Function names, without the suffix that a compiler adds to a copy. A `*`
/// stands for the rest of the name.
const FUNCTIONS: [(Function, &[&str]); 9] = [
    (
        Function::Of(CallOrigin::SelfTest),
        &["alg_test", "cryptomgr_test"],
    ),
    (
        Function::Of(CallOrigin::Random),
        &["drbg_*", "jent_*", "crypto_devrandom_*"],
    ),
    (
        Function::Of(CallOrigin::Signature),
        &[
            "pkcs7_verify",
            "public_key_verify_signature",
            "x509_check_for_self_signed",
            "x509_get_sig_params",
        ],
    ),
    (Function::Of(CallOrigin::DmCrypt), &["crypt_*", "kcryptd_*"]),
    (
        Function::Of(CallOrigin::Ipsec),
        &["esp_*", "esp6_*", "ah_*", "ah6_*"],
    ),
    (Function::Of(CallOrigin::Tls), &["tls_*"]),
    (
        Function::Of(CallOrigin::AfAlg),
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
    (Function::Crypto, &["crypto_*", "shash_*"]),
    (
        Function::Socket,
        &[
            "sock_sendmsg",
            "__sock_sendmsg",
            "____sys_sendmsg",
            "__sys_sendto",
            "sock_write_iter",
            "splice_to_socket",
            "sock_recvmsg",
            "____sys_recvmsg",
            "__sys_recvfrom",
            "sock_read_iter",
        ],
    ),
];

impl Function {
    fn of_name(name: &str) -> Self {
        let name = name.split('.').next().unwrap_or(name);
        let is = |pattern: &&str| match pattern.strip_suffix('*') {
            Some(start) => name.starts_with(start),
            None => name == *pattern,
        };
        FUNCTIONS
            .iter()
            .find(|(_, functions)| functions.iter().any(is))
            .map_or(Self::Other, |(function, _)| *function)
    }
}

impl CallOrigin {
    /// The word in JSON and tables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfTest => "self-test",
            Self::Random => "random",
            Self::Signature => "signature",
            Self::DmCrypt => "dm-crypt",
            Self::Ipsec => "ipsec",
            Self::Tls => "tls",
            Self::AfAlg => "af_alg",
            Self::Other => "other",
        }
    }

    /// The origin of a call with this stack; `None` without a stack.
    #[must_use]
    pub fn of_frames(frames: &[Frame]) -> Option<Self> {
        let function = |frame: &Frame| match &frame.sym {
            Some(name) => Function::of_name(name),
            None => Function::Nameless,
        };
        Self::of_stack(frames.iter().map(function))
    }

    /// The origin of a call with this stack, innermost function first;
    /// `None` without a stack. The first origin in the order of the enum
    /// wins: a self-test of a random number generator is a self-test.
    fn of_stack(stack: impl Iterator<Item = Function>) -> Option<Self> {
        let mut origin = None;
        let mut only_crypto = true;
        for function in stack {
            let found = match function {
                Function::Of(found) => found,
                // `hash_sendmsg` can end with a jump into the crypto API,
                // and is then not in the stack. No other socket does that.
                Function::Socket if only_crypto => Self::AfAlg,
                _ => Self::Other,
            };
            only_crypto &= matches!(function, Function::Crypto | Function::Nameless);
            origin = origin.min(Some(found)).or(Some(found));
        }
        origin
    }
}

/// Finds the origins of call stacks. It can live as long as a capture: it
/// keeps no names, and reads those of the kernel again only when the modules
/// have changed.
#[derive(Debug, Default)]
pub struct Origins {
    /// Where code of another kind begins, in order.
    code: Vec<(u64, Function)>,
    /// The modules whose functions are included.
    modules: Option<String>,
    /// The kernel never puts another stack under the same ID.
    by_id: HashMap<i32, CallOrigin>,
}

impl Origins {
    fn read_table(&mut self, symbols: &SymTable) {
        let mut code: Vec<_> = symbols
            .entries()
            .map(|(start, name)| (start, name.map_or(Function::Nameless, Function::of_name)))
            .collect();
        code.dedup_by_key(|(_, function)| *function);
        code.shrink_to_fit();
        self.code = code;
    }

    fn of_stack(&self, ips: &[u64]) -> Option<CallOrigin> {
        CallOrigin::of_stack(ips.iter().map(|ip| {
            let after = self.code.partition_point(|(start, _)| start <= ip);
            let code = self.code[..after].last();
            code.map_or(Function::Nameless, |(_, function)| *function)
        }))
    }

    /// The origin of the stack with this ID; `None` when there is none.
    ///
    /// # Errors
    ///
    /// Those of `read`, which reads the stack.
    pub fn of_id<E>(
        &mut self,
        id: i32,
        read: impl FnOnce() -> Result<Vec<u64>, E>,
    ) -> Result<Option<CallOrigin>, E> {
        if let Some(origin) = self.by_id.get(&id) {
            return Ok(Some(*origin));
        }
        let ips = read()?;
        if !ips.is_empty() {
            let modules = std::fs::read_to_string("/proc/modules").unwrap_or_default();
            self.update(&modules, read_kallsyms);
        }
        let origin = self.of_stack(&ips);
        self.by_id.extend(origin.map(|origin| (id, origin)));
        Ok(origin)
    }

    fn update(&mut self, modules: &str, symbols: impl FnOnce() -> String) {
        // Name and address. The use counts change all the time.
        let modules: String = modules
            .lines()
            .map(|line| {
                let mut fields = line.split(' ');
                let name = fields.next().unwrap_or_default();
                format!("{name} {}\n", fields.nth(4).unwrap_or_default())
            })
            .collect();
        if self.modules.as_ref() != Some(&modules) {
            self.read_table(&SymTable::parse(&symbols()));
            self.modules = Some(modules);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(stack: &[&str]) -> Option<CallOrigin> {
        // Each function gets 0x1000 bytes. `?` has no name.
        let text: String = (1..)
            .zip(stack)
            .map(|(i, name)| match *name {
                "?" => format!("{:x} t x\t[bpf]\n", i * 0x1000),
                name => format!("{:x} t {name}\n", i * 0x1000),
            })
            .chain([format!("{:x} T _etext\n", (stack.len() + 1) * 0x1000)])
            .collect();
        let ips: Vec<u64> = (1..=stack.len() as u64).map(|i| i * 0x1000 + 9).collect();
        let table = SymTable::parse(&text);
        let mut origins = Origins::default();
        origins.read_table(&table);
        let origin = origins.of_stack(&ips);
        let frames = crate::kallsyms::symbolize_with(&ips, &table);
        assert_eq!(CallOrigin::of_frames(&frames), origin, "reports agree");
        origin
    }

    /// Stacks of real captures, shortened.
    #[test]
    fn real_stacks_have_the_right_origin() {
        let end = ["do_syscall_64", "entry_SYSCALL_64_after_hwframe"];
        for (expected, stack) in [
            (
                CallOrigin::Random,
                &[
                    "?",
                    "?",
                    "drbg_kcapi_hash.isra.0",
                    "drbg_generate",
                    "crypto_devrandom_read_iter",
                ][..],
            ),
            (
                CallOrigin::SelfTest,
                &["?", "?", "test_shash_vec_cfg", "alg_test"],
            ),
            // The generator is tested, or read by a program.
            (CallOrigin::SelfTest, &["?", "drbg_generate", "alg_test"]),
            (CallOrigin::Random, &["?", "drbg_generate", "rng_recvmsg"]),
            (
                CallOrigin::Signature,
                &["?", "pkcs7_digest", "pkcs7_verify", "mod_verify_sig"],
            ),
            (CallOrigin::AfAlg, &["?", "hash_sendmsg", "__sys_sendto"]),
            // 6.18 and 6.12: `hash_sendmsg` jumped.
            (
                CallOrigin::AfAlg,
                &["?", "?", "crypto_ahash_digest", "?", "__sys_sendto"],
            ),
            (
                CallOrigin::AfAlg,
                &["?", "crypto_ahash_final", "__sock_sendmsg", "__sys_sendto"],
            ),
            // Another kind of socket.
            (
                CallOrigin::Other,
                &["?", "crypto_shash_digest", "tcp_sendmsg", "__sys_sendto"],
            ),
            (
                CallOrigin::Tls,
                &[
                    "?",
                    "crypto_aead_encrypt",
                    "tls_push_record",
                    "__sys_sendto",
                ],
            ),
            (
                CallOrigin::Other,
                &["?", "?", "dm_ima_measure_on_table_load"],
            ),
        ] {
            let stack = [stack, &end].concat();
            assert_eq!(origin(&stack), Some(expected), "{stack:?}");
        }
        assert_eq!(origin(&[]), None);
    }

    #[test]
    fn a_similar_name_is_not_enough() {
        for name in ["alg_test_descs", "hash_accept_parent", "drbg", "my_drbg_x"] {
            assert_eq!(Function::of_name(name), Function::Other, "{name}");
        }
    }

    #[test]
    fn the_names_are_read_again_when_a_module_was_loaded() {
        let kernel = "1000 t alg_test\n2000 t kthread\n3000 T _etext\n";
        let mut origins = Origins::default();
        origins.update("af_alg 32768 2 algif_hash, Live 0x4000\n", || {
            kernel.to_owned()
        });
        let of = |origins: &Origins, ip| origins.of_stack(&[ip]);
        assert_eq!(of(&origins, 0x1fff), Some(CallOrigin::SelfTest));
        assert_eq!(of(&origins, 0x2000), Some(CallOrigin::Other));
        assert_eq!(of(&origins, 0x4010), Some(CallOrigin::Other));
        assert_eq!(of(&origins, 0x10), Some(CallOrigin::Other));
        // Only the number of users is different.
        origins.update("af_alg 32768 3 algif_hash, Live 0x4000\n", || {
            panic!("read without need")
        });
        let more = format!("{kernel}4000 t hash_bind\t[algif_hash]\n5000 d x\t[algif_hash]\n");
        origins.update("algif_hash 1 0 - Live 0x4000\n", || more);
        assert_eq!(of(&origins, 0x4010), Some(CallOrigin::AfAlg));
    }

    #[test]
    fn a_stack_is_read_only_once() {
        let mut origins = Origins::default();
        assert_eq!(origins.of_id(-17, || Ok::<_, ()>(Vec::new())), Ok(None));
        assert_eq!(origins.of_id(3, || Err(())), Err(()));
        let other = Ok(Some(CallOrigin::Other));
        assert_eq!(origins.of_id(3, || Ok::<_, ()>(vec![0x10])), other);
        assert_eq!(origins.of_id(3, || Err(())), other);
    }
}
