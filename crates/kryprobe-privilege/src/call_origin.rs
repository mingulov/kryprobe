// SPDX-License-Identifier: GPL-3.0-or-later
//! Where kernel crypto calls come from, as far as a call stack tells.
//!
//! Most calls of a machine need not be made by a program that wants to
//! encrypt something: in a boot of RHEL 10 in FIPS mode 73 % came from the
//! random number generator, and 22 % from the self-tests of the algorithms.

use crate::kallsyms::{SymTable, read_kallsyms};
use std::collections::HashMap;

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
        Self::of_frames(ips, |ip| Self::of_function(symbols.floor(ip)?))
    }

    fn of_frames(ips: &[u64], of_frame: impl Fn(u64) -> Option<Self>) -> Option<Self> {
        let known = ips.iter().filter_map(|ip| of_frame(*ip));
        (!ips.is_empty()).then(|| known.min().unwrap_or(Self::Other))
    }
}

/// The origins of the stacks of one long capture. The names of the kernel
/// are only read again when its modules have changed, and only the few
/// functions that matter are kept.
#[derive(Debug, Default)]
pub struct Origins {
    /// Begin, end and origin of each function that matters, in order.
    functions: Vec<(u64, u64, CallOrigin)>,
    /// The modules whose functions are included.
    modules: Option<String>,
    /// The kernel never puts another stack under the same ID.
    by_stack: HashMap<i32, CallOrigin>,
}

impl Origins {
    /// The origin of the stack with this ID; `None` when there is none.
    ///
    /// # Errors
    ///
    /// Those of `read`, which reads the stack.
    pub fn of_stack<E>(
        &mut self,
        id: i32,
        read: impl FnOnce() -> Result<Vec<u64>, E>,
    ) -> Result<Option<CallOrigin>, E> {
        if let Some(origin) = self.by_stack.get(&id) {
            return Ok(Some(*origin));
        }
        let ips = read()?;
        if !ips.is_empty() {
            let modules = std::fs::read_to_string("/proc/modules").unwrap_or_default();
            self.update(&modules, read_kallsyms);
        }
        let origin = CallOrigin::of_frames(&ips, |ip| self.of_address(ip));
        self.by_stack.extend(origin.map(|origin| (id, origin)));
        Ok(origin)
    }

    fn of_address(&self, ip: u64) -> Option<CallOrigin> {
        let after = self.functions.partition_point(|function| function.0 <= ip);
        let (_, end, origin) = self.functions[..after].last()?;
        (ip < *end).then_some(*origin)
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
        if self.modules.as_ref() == Some(&modules) {
            return;
        }
        self.functions = SymTable::parse(&symbols())
            .functions()
            .filter_map(|(start, end, name)| Some((start, end, CallOrigin::of_function(name)?)))
            .collect();
        self.modules = Some(modules);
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
    fn the_names_are_read_again_when_a_module_was_loaded() {
        let kernel = "1000 t alg_test\n2000 t kthread\n3000 T _etext\n";
        let mut origins = Origins::default();
        origins.update("af_alg 32768 2 algif_hash, Live 0x4000\n", || {
            kernel.to_owned()
        });
        assert_eq!(origins.of_address(0x1fff), Some(CallOrigin::SelfTest));
        assert_eq!(origins.of_address(0x2000), None, "another function");
        assert_eq!(origins.of_address(0x4010), None);
        assert_eq!(origins.of_address(0x10), None);
        // Only the number of users is different.
        origins.update("af_alg 32768 3 algif_hash, Live 0x4000\n", || {
            panic!("read without need")
        });
        let more = format!("{kernel}4000 t hash_bind\t[algif_hash]\n5000 d x\t[algif_hash]\n");
        origins.update("algif_hash 1 0 - Live 0x4000\n", || more);
        assert_eq!(origins.of_address(0x4010), Some(CallOrigin::AfAlg));
    }

    #[test]
    fn a_stack_is_read_only_once() {
        let mut origins = Origins::default();
        let none = |_: ()| -> Result<Vec<u64>, ()> { Ok(Vec::new()) };
        assert_eq!(origins.of_stack(-17, || none(())), Ok(None));
        assert_eq!(origins.of_stack(3, || Err(())), Err(()));
        let origin = origins.of_stack(3, || Ok::<_, ()>(vec![0x10]));
        assert_eq!(origin, Ok(Some(CallOrigin::Other)));
        assert_eq!(origins.of_stack(3, || Err(())), Ok(Some(CallOrigin::Other)));
    }

    #[test]
    fn a_similar_name_is_not_enough() {
        for name in ["alg_test_descs", "hash_accept_parent", "drbg", "my_drbg_x"] {
            assert_eq!(CallOrigin::of_function(name), None, "{name}");
        }
    }
}
