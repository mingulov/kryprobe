// SPDX-License-Identifier: GPL-3.0-or-later
//! Where kernel crypto calls come from, as far as a call stack tells.
//!
//! Most calls of a machine need not be made by a program that wants to
//! encrypt something: in a boot of RHEL 10 in FIPS mode 69 % came from the
//! random number generator, and 27 % from the self-tests of the algorithms.

use crate::kallsyms::{Frame, SymTable, read_kallsyms};
use crate::library_calls::functions::is_listed;
use std::collections::{HashMap, HashSet};

/// The code that made a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// Network encryption with WireGuard.
    WireGuard,
    /// A program uses `AF_ALG` sockets.
    AfAlg,
    /// Something else.
    Other,
}

/// What a call stack tells about a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The code that made the call.
    pub kind: CallOrigin,
    /// The first function outside of the crypto API and library; `None` without
    /// a name.
    pub function: Option<String>,
    /// The crypto API or library made the call itself, as a part of another call
    /// that is counted too: a cipher mode calls the cipher. A layer that only
    /// passes a call on can be missing in the stack.
    pub inner: bool,
}

/// What a function in a stack stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Function {
    /// Proves an origin.
    Of(CallOrigin),
    /// The crypto API itself.
    Crypto,
    /// The crypto library itself.
    Library,
    /// The part of the kernel that calls the `sendmsg` of any socket.
    Socket,
    /// What follows did not make the call: it was interrupted by a device, a
    /// timer or an exception, or it gave a finished packet to a device.
    End,
    /// Anything else.
    Other,
    /// Without a certain name, such as the probes of KryProbe.
    Nameless,
}

/// Function names, without the suffix that a compiler adds to a copy. A `*`
/// stands for the rest of the name.
///
/// A kernel with frame pointers leaves the direct caller of the crypto API out
/// of the stack, so the callers of that function must be here too.
const FUNCTIONS: [(Function, &[&str]); 11] = [
    (
        Function::Of(CallOrigin::SelfTest),
        &["alg_test", "cryptomgr_test"],
    ),
    (
        Function::Of(CallOrigin::Random),
        &[
            "drbg_*",
            "jent_*",
            "crypto_devrandom_*",
            // `drivers/char/random.c`, which uses the crypto library.
            "add_device_randomness",
            "add_timer_randomness",
            "mix_interrupt_randomness",
            "extract_entropy",
            "crng_*",
            "_get_random_bytes",
            "get_random_*",
        ],
    ),
    (Function::Of(CallOrigin::WireGuard), &["wg_*"]),
    (
        Function::Of(CallOrigin::Signature),
        &[
            "pkcs7_*",
            "public_key_verify_signature",
            "verify_signature",
            "x509_*",
        ],
    ),
    (
        Function::Of(CallOrigin::DmCrypt),
        // SMB3 and eCryptfs have other functions that begin with `crypt_`.
        &[
            "crypt_alloc_*",
            "crypt_convert*",
            "crypt_ctr*",
            "crypt_iv_*",
            "crypt_set_key",
            "crypt_setkey",
            "kcryptd_*",
        ],
    ),
    (
        Function::Of(CallOrigin::Ipsec),
        &[
            "esp_*", "esp6_*", "ah_*", "ah6_*", "xfrm_*", "xfrm4_*", "xfrm6_*",
        ],
    ),
    (Function::Of(CallOrigin::Tls), &["tls_*"]),
    (
        Function::Of(CallOrigin::AfAlg),
        &[
            "af_alg_*",
            "alg_bind",
            // Their names look like those of the crypto API.
            "skcipher_bind",
            "aead_bind",
            "rng_bind",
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
    (
        Function::Crypto,
        &[
            "crypto_*",
            "shash_*",
            "ahash_*",
            "skcipher_*",
            "aead_*",
            "simd_*",
            "cryptd_*",
            "pcrypt_*",
            "gcm_*",
            "ccm_*",
            "hmac_*",
            "xts_*",
            "lrw_*",
            "essiv_*",
            "seqiv_*",
            "echainiv_*",
            "rfc4106_*",
            "chachapoly_*",
            "adiantum_*",
            "hctr2_*",
            "pkcs1pad_*",
            "krb5enc_*",
            // chacha20poly1305 with a separate cipher and hash.
            "poly_*",
            "ghash_async_*",
            // Drivers of devices, which call another driver for what the device
            // cannot do.
            "ccp_*",
            "chcr_*",
            "create_aead_ccm_wr",
            "create_authenc_wr",
            "create_gcm_wr",
            "process_cipher",
            "meson_*",
            "padlock_sha*",
            "qat_alg_*",
            "safexcel_*",
        ],
    ),
    (
        Function::Socket,
        &[
            "sock_sendmsg",
            "__sock_sendmsg",
            "____sys_sendmsg",
            "__sys_sendto",
            "sock_write_iter",
            "kernel_sendpage",
            "sock_sendpage",
            "splice_to_socket",
            "sock_recvmsg",
            "____sys_recvmsg",
            "__sys_recvfrom",
            "sock_read_iter",
        ],
    ),
    (
        Function::End,
        &[
            "dev_hard_start_xmit",
            // Another name of `__do_softirq` before 6.6.
            "__softirqentry_text_start",
            "__do_softirq",
            "handle_softirqs",
            "do_softirq",
            "common_interrupt",
            "asm_*",
            "sysvec_*",
        ],
    ),
];

/// How the names of functions inside the crypto library begin, without the
/// underscores before them.
const INSIDE_THE_LIBRARY: [&str; 18] = [
    "aes_",
    "aesgcm_",
    "blake2b",
    "blake2s",
    "chacha20poly1305_",
    "chacha_",
    "curve25519",
    "hmac_md5",
    "hmac_sha",
    "md5_",
    "mldsa_",
    "poly1305_",
    "polyval_",
    "sha1",
    "sha2",
    "sha3",
    "sha5",
    "xchacha20poly1305_",
];

impl Function {
    fn of(name: Option<&str>) -> Self {
        name.map_or(Self::Nameless, Self::of_name)
    }

    fn of_name(name: &str) -> Self {
        let name = name.split('.').next().unwrap_or(name);
        let bare = name.trim_start_matches('_');
        if is_listed(name)
            || INSIDE_THE_LIBRARY
                .iter()
                .any(|start| bare.starts_with(start))
        {
            return Self::Library;
        }
        let is = |pattern: &&str| match pattern.strip_suffix('*') {
            Some(start) => name.starts_with(start),
            None => name == *pattern,
        };
        FUNCTIONS
            .iter()
            .find(|(_, functions)| functions.iter().any(is))
            .map_or(Self::Other, |(function, _)| *function)
    }

    fn is_crypto(self) -> bool {
        matches!(self, Self::Crypto | Self::Library)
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
            Self::WireGuard => "wireguard",
            Self::AfAlg => "af_alg",
            Self::Other => "other",
        }
    }

    /// The origin of a call with this stack; `None` when it is unknown.
    #[must_use]
    pub fn of_frames(frames: &[Frame]) -> Option<Self> {
        Self::of_stack(
            frames
                .iter()
                .map(|frame| Function::of(frame.sym.as_deref())),
        )
    }

    /// The origin of a call with this stack, innermost function first;
    /// `None` when no function has a name. The innermost user of the crypto
    /// API made the call, unless all of it is a self-test.
    fn of_stack(stack: impl Iterator<Item = Function>) -> Option<Self> {
        let mut origin = None;
        let mut only_crypto = true;
        for function in stack {
            let found = match function {
                Function::Nameless => continue,
                Function::End => break,
                Function::Of(Self::SelfTest) => return Some(Self::SelfTest),
                Function::Of(found) => found,
                // The function of the `AF_ALG` socket is missing. No other
                // socket calls the crypto API directly.
                Function::Socket if only_crypto => Self::AfAlg,
                Function::Socket | Function::Crypto | Function::Library | Function::Other => {
                    Self::Other
                }
            };
            only_crypto &= function.is_crypto();
            if matches!(origin, None | Some(Self::Other)) {
                origin = Some(found);
            }
        }
        origin
    }
}

/// Whether a call inside of this function says nothing about a counted call
/// around it: the function belongs to the crypto API, but no hook counts it.
///
/// These are all exported functions of Linux 5.10 to 7.4 that call a hooked one
/// and are not a part of an algorithm. A function that is only known to be in the
/// module of a driver can be called by anybody: `crypto_sig_verify()` calls
/// `ecdsa_x962_verify()`.
fn proves_nothing(function: &str) -> bool {
    const STARTS: [&str; 7] = [
        OF_DRIVER,
        "crypto_alloc_",
        "crypto_clone_",
        "crypto_get_default_",
        "crypto_kdf108_",
        "crypto_krb5_",
        "crypto_put_default_",
    ];
    const NAMES: [&str; 7] = [
        "crypto_del_default_rng",
        "crypto_hash_digest",
        "crypto_shash_tfm_digest",
        "crypto_shash_update_sg",
        // Linux 6.5 to 6.12. The algorithm behind it is counted.
        "crypto_sig_sign",
        "crypto_sig_verify",
        "crypto_stdrng_get_bytes",
    ];
    STARTS.iter().any(|start| function.starts_with(start)) || NAMES.contains(&function)
}

impl Origin {
    /// The origin of a call of `hook`; `stack` holds the function names,
    /// innermost first. Of the crypto library, only `observed` functions are
    /// counted.
    fn of_stack(stack: &[Option<&str>], hook: &str, observed: &Observed) -> Option<Self> {
        let kind = CallOrigin::of_stack(stack.iter().map(|name| Function::of(*name)))?;
        let names = stack.iter().flatten().map(|name| {
            // Without the suffix that a compiler adds to a copy.
            name.split('.').next().unwrap_or(name)
        });
        // With some probes the called function itself is the first one.
        let mut callers = names
            .enumerate()
            .filter(|(i, name)| (*i > 0 || *name != hook) && !proves_nothing(name))
            .map(|(_, name)| (Function::of_name(name), name));
        let inner = (callers.clone())
            .take_while(|(function, _)| function.is_crypto())
            .any(|(function, name)| function == Function::Crypto || observed.contains(name));
        let function = callers
            .find(|(function, _)| !function.is_crypto())
            .filter(|(function, _)| *function != Function::End)
            .map(|(_, name)| name.to_owned());
        Some(Self {
            kind,
            function,
            inner,
        })
    }
}

/// Functions of the crypto library.
type Observed = HashSet<&'static str>;

/// Finds the origins of call stacks. It can live as long as a capture: it
/// reads the names of the kernel again only when the modules have changed.
#[derive(Debug, Default)]
pub struct Origins {
    /// Where each function begins, in order, and the place of its name in
    /// `names`: some megabytes, half of what the kernel's list needs.
    code: Vec<(u64, std::ops::Range<u32>)>,
    names: String,
    /// The modules whose functions are included.
    modules: Option<String>,
    /// The kernel keeps the stack of an ID. Only when two processors store the
    /// first stacks of an ID at the same moment, one of them gets the other's.
    by_id: HashMap<(i32, u64), Option<Origin>>,
    observed: Observed,
}

/// Put before the name of a function in a module of drivers when nothing in that
/// name says that it is crypto. It then matches `crypto_*` in [`FUNCTIONS`].
const OF_DRIVER: &str = "crypto_driver ";

/// The modules that drivers of the crypto API are in, from `/proc/crypto`.
fn driver_modules(proc_crypto: &str) -> HashSet<&str> {
    let lines = proc_crypto.lines().filter_map(|line| line.split_once(':'));
    lines
        .filter(|(field, _)| field.trim_end() == "module")
        .map(|(_, module)| module.trim())
        .collect()
}

/// Where the functions of these modules begin, from the kernel's list.
fn functions_of(modules: &HashSet<&str>, kallsyms: &str) -> HashSet<u64> {
    let functions = kallsyms.lines().filter_map(|line| {
        let (function, module) = line.split_once('\t')?;
        let module = module.strip_prefix('[')?.strip_suffix(']')?;
        let address = function.split(' ').next()?;
        (modules.contains(module)).then_some(u64::from_str_radix(address, 16).ok()?)
    });
    functions.collect()
}

impl Origins {
    /// `of_drivers`: where functions of drivers begin.
    fn read_table(&mut self, symbols: &SymTable, of_drivers: &HashSet<u64>) {
        let mut names = String::new();
        let mut place = |name: &str| {
            let start = names.len() as u32;
            names.push_str(name);
            start..names.len() as u32
        };
        let in_driver =
            |start, name| of_drivers.contains(&start) && Function::of_name(name) == Function::Other;
        let mut code: Vec<_> = symbols
            .entries()
            .map(|(start, name)| match name {
                Some(name) if in_driver(start, name) => {
                    (start, place(&format!("{OF_DRIVER}{name}")))
                }
                name => (start, place(name.unwrap_or_default())),
            })
            .collect();
        // Data between two functions.
        code.dedup_by(|next, kept| next.1.is_empty() && kept.1.is_empty());
        code.shrink_to_fit();
        (self.code, self.names) = (code, names);
    }

    fn name(&self, ip: u64) -> Option<&str> {
        let after = self.code.partition_point(|(start, _)| *start <= ip);
        let (_, place) = self.code[..after].last()?;
        let name = &self.names[place.start as usize..place.end as usize];
        (!name.is_empty()).then_some(name)
    }

    fn of_stack(&self, ips: &[u64], hook: &str, caller: u64) -> Option<Origin> {
        let mut names: Vec<_> = ips.iter().map(|ip| self.name(*ip)).collect();
        // A stack that begins with the hooked function itself can lack the
        // caller of that function, which can be the same function again.
        let called = names.iter().position(Option::is_some);
        if let Some(called) = called.filter(|first| names[*first] == Some(hook))
            && !ips[called..].iter().take(2).any(|ip| *ip == caller)
            && let Some(name) = self.name(caller)
        {
            names.insert(called + 1, Some(name));
        }
        Origin::of_stack(&names, hook, &self.observed)
    }

    /// Calls of these functions of the crypto library are counted: what such a
    /// function calls in turn is a part of its call.
    pub(crate) fn observe(&mut self, functions: impl Iterator<Item = &'static str>) {
        self.observed.extend(functions);
    }

    /// The origin of the stack with this ID, that of a call of the kernel
    /// function `hook`; `None` when there is none. `caller` is where that
    /// function returns to, or 0.
    ///
    /// # Errors
    ///
    /// Those of `read`, which reads the stack.
    pub fn of_id<E>(
        &mut self,
        id: i32,
        caller: u64,
        hook: &str,
        read: impl FnOnce() -> Result<Vec<u64>, E>,
    ) -> Result<Option<Origin>, E> {
        if let Some(origin) = self.by_id.get(&(id, caller)) {
            return Ok(origin.clone());
        }
        let ips = read()?;
        if ips.is_empty() {
            return Ok(None);
        }
        let modules = std::fs::read_to_string("/proc/modules").unwrap_or_default();
        self.update(&modules, read_kallsyms);
        let origin = self.of_stack(&ips, hook, caller);
        self.by_id.insert((id, caller), origin.clone());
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
            let symbols = symbols();
            let drivers = std::fs::read_to_string("/proc/crypto").unwrap_or_default();
            let of_drivers = functions_of(&driver_modules(&drivers), &symbols);
            self.read_table(&SymTable::parse(&symbols), &of_drivers);
            self.modules = Some(modules);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(stack: &[&str]) -> Option<CallOrigin> {
        whole_origin(stack, "crypto_ahash_digest").map(|origin| origin.kind)
    }

    fn whole_origin(stack: &[&str], hook: &str) -> Option<Origin> {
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
        origins.read_table(&table, &HashSet::new());
        let origin = origins.of_stack(&ips, hook, 0);
        let frames = crate::kallsyms::symbolize_with(&ips, &table);
        let kind = origin.as_ref().map(|origin| origin.kind);
        assert_eq!(CallOrigin::of_frames(&frames), kind, "reports agree");
        origin
    }

    #[test]
    fn the_first_function_outside_of_the_crypto_api_is_named() {
        let of = |stack: &[&str], hook| {
            let origin = whole_origin(stack, hook).expect("names");
            (origin.function, origin.inner)
        };
        let named = |name: &str| Some(name.to_owned());
        let user = ["crypt_convert.constprop.0", "kcryptd_crypt"];
        for (stack, hook, expected) in [
            // The called function is in the stack, or it is not.
            (
                &["?", "crypto_skcipher_encrypt"][..],
                "crypto_skcipher_encrypt",
                false,
            ),
            (&["?"], "crypto_skcipher_encrypt", false),
            // One layer inside of another.
            (
                &["?", "crypto_skcipher_encrypt", "crypto_skcipher_encrypt"],
                "crypto_skcipher_encrypt",
                true,
            ),
            (
                &["?", "gcm_hash", "crypto_gcm_encrypt", "crypto_aead_encrypt"],
                "crypto_ahash_finup",
                true,
            ),
            (
                &["cryptd_skcipher_encrypt"],
                "crypto_skcipher_encrypt",
                true,
            ),
            // Modes and drivers whose functions have other names.
            (
                &["krb5enc_dispatch_encrypt", "krb5enc_encrypt"],
                "crypto_skcipher_encrypt",
                true,
            ),
            (&["poly_genkey"], "crypto_skcipher_decrypt", true),
            (
                &["qat_alg_skcipher_xts_encrypt"],
                "crypto_skcipher_encrypt",
                true,
            ),
            // It makes a digest with a descriptor of its own.
            (
                &["?", "crypto_shash_digest", "crypto_shash_tfm_digest"],
                "crypto_shash_digest",
                false,
            ),
            (
                &["?", "crypto_shash_tfm_digest", "essiv_skcipher_setkey"],
                "crypto_shash_digest",
                true,
            ),
            // Functions that only allocate call each other.
            (
                &["crypto_alloc_tfm_node", "crypto_alloc_skcipher"],
                "crypto_alloc_tfm_node",
                false,
            ),
            (
                &["crypto_alloc_aead", "cryptd_alloc_aead", "simd_aead_init"],
                "crypto_alloc_tfm_node",
                true,
            ),
        ] {
            let stack = [stack, &user].concat();
            assert_eq!(
                of(&stack, hook),
                (named("crypt_convert"), expected),
                "{stack:?}"
            );
        }
        // A kernel thread that only runs ciphers, and an interrupted task.
        let hook = "crypto_aead_decrypt";
        assert_eq!(of(&["cryptd_queue_worker"], hook), (None, true));
        let interrupted = ["crypto_aead_decrypt", "handle_softirqs", "crypt_convert"];
        assert_eq!(of(&interrupted, hook), (None, false));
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

    /// Kernels with frame pointers leave out the function that called the
    /// crypto API: `esp_input`, `ah_output`, `x509_get_sig_params` and
    /// `hash_sendpage`.
    #[test]
    fn the_direct_caller_can_be_missing() {
        for (expected, stack) in [
            (
                CallOrigin::Ipsec,
                &["crypto_aead_decrypt", "xfrm_input", "xfrm4_rcv_encap"][..],
            ),
            (
                CallOrigin::Ipsec,
                &["crypto_ahash_digest", "xfrm_output_one", "ip_output"],
            ),
            (
                CallOrigin::Signature,
                &["crypto_shash_digest", "x509_cert_parse", "key_create"],
            ),
            (
                CallOrigin::AfAlg,
                &["crypto_ahash_finup", "kernel_sendpage", "sock_sendpage"],
            ),
        ] {
            let stack = [&["?"], stack].concat();
            assert_eq!(origin(&stack), Some(expected), "{stack:?}");
        }
    }

    #[test]
    fn the_innermost_user_made_the_call() {
        let disk_over_tls = ["crypto_aead_encrypt", "tls_push_record", "crypt_convert"];
        assert_eq!(origin(&disk_over_tls), Some(CallOrigin::Tls));
        let tls_over_ipsec = ["crypto_aead_encrypt", "esp_output", "tls_push_record"];
        assert_eq!(origin(&tls_over_ipsec), Some(CallOrigin::Ipsec));
    }

    #[test]
    fn an_interrupted_task_did_not_make_the_call() {
        for entry in ["handle_softirqs", "__do_softirq", "asm_common_interrupt"] {
            for task in [
                "crypt_convert",
                "drbg_generate",
                "alg_test",
                "tls_push_record",
            ] {
                let packet = ["crypto_aead_decrypt", "esp_input", entry, task];
                assert_eq!(origin(&packet), Some(CallOrigin::Ipsec), "{packet:?}");
                let unknown = ["crypto_aead_decrypt", "macsec_handle_frame", entry, task];
                assert_eq!(origin(&unknown), Some(CallOrigin::Other), "{unknown:?}");
            }
        }
    }

    /// RHEL 8 has no `asm_*`, and its `__do_softirq` has two names.
    #[test]
    fn the_softirq_of_older_kernels_is_recognized() {
        let stack = [
            "crypto_aead_decrypt",
            "macsec_handle_frame",
            "__softirqentry_text_start",
            "irq_exit",
            "apic_timer_interrupt",
            "crypt_convert",
        ];
        assert_eq!(origin(&stack), Some(CallOrigin::Other));
    }

    #[test]
    fn a_device_below_ipsec_or_tls_has_its_own_origin() {
        for user in ["xfrm_output", "tls_push_record"] {
            let stack = [
                "crypto_aead_encrypt",
                "macsec_start_xmit",
                "dev_hard_start_xmit",
                "ip_output",
                user,
            ];
            assert_eq!(origin(&stack), Some(CallOrigin::Other), "{user}");
        }
    }

    /// The generic GCM hashes with the API, and `aead_recvmsg` is missing.
    #[test]
    fn an_algorithm_that_uses_another_keeps_the_origin() {
        let stack = [
            "crypto_ahash_finup",
            "gcm_hash",
            "crypto_gcm_encrypt",
            "crypto_aead_encrypt",
            "?",
            "sock_recvmsg",
        ];
        assert_eq!(origin(&stack), Some(CallOrigin::AfAlg));
    }

    #[test]
    fn without_any_name_the_origin_is_unknown() {
        assert_eq!(origin(&["?", "?"]), None);
        let mut origins = Origins::default();
        assert_eq!(
            origins.of_id(3, 0, "", || Ok::<_, ()>(vec![0x10])),
            Ok(None)
        );
        assert_eq!(origins.of_id(3, 0, "", || Err(())), Ok(None), "read once");
    }

    #[test]
    fn a_similar_name_is_not_enough() {
        for name in [
            "alg_test_descs",
            "hash_accept_parent",
            "drbg",
            "my_drbg_x",
            // SMB3, eCryptfs and dm-integrity.
            "crypt_message",
            "crypt_extent",
            "crypt_scatterlist",
            "crypt_journal",
        ] {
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
        let of = |origins: &Origins, ip| origins.of_stack(&[ip], "", 0).map(|origin| origin.kind);
        assert_eq!(of(&origins, 0x1fff), Some(CallOrigin::SelfTest));
        assert_eq!(of(&origins, 0x2000), Some(CallOrigin::Other));
        assert_eq!(of(&origins, 0x4010), None);
        assert_eq!(of(&origins, 0x10), None);
        // Only the number of users is different.
        origins.update("af_alg 32768 3 algif_hash, Live 0x4000\n", || {
            panic!("read without need")
        });
        let more = format!("{kernel}4000 t hash_bind\t[algif_hash]\n5000 d x\t[algif_hash]\n");
        origins.update("algif_hash 1 0 - Live 0x4000\n", || more);
        assert_eq!(of(&origins, 0x4010), Some(CallOrigin::AfAlg));
    }

    /// Kernels that follow frame pointers leave out who called the hooked
    /// function.
    #[test]
    fn a_missing_caller_is_put_into_its_place() {
        let mut origins = Origins::default();
        origins.read_table(
            &SymTable::parse(
                "1000 t crypto_skcipher_encrypt\n2000 t crypto_ccm_encrypt\n\
             3000 t _aead_recvmsg\n4000 t aead_recvmsg\n5000 t smb3_crypt\n6000 T _etext\n",
            ),
            &HashSet::new(),
        );
        let of = |stack: &[u64], caller| {
            let origin = origins.of_stack(stack, "crypto_skcipher_encrypt", caller);
            let origin = origin.expect("names");
            (origin.function.expect("a function"), origin.inner)
        };
        let user = || "_aead_recvmsg".to_owned();
        let without = [0x9000, 0x1005, 0x3010, 0x4010];
        assert_eq!(of(&without, 0), (user(), false));
        assert_eq!(of(&without, 0x2010), (user(), true));
        assert_eq!(of(&without, 0x5010), ("smb3_crypt".to_owned(), false));
        // This kernel has it.
        let with = [0x9000, 0x1005, 0x2010, 0x3010, 0x4010];
        assert_eq!(of(&with, 0x2010), (user(), true));
        // The last call of `crypto_cts_encrypt` leaves no trace of it.
        assert_eq!(of(&without, 0x1050), (user(), true));
        // Something else is where the address was expected.
        assert_eq!(of(&without, 0x1005), (user(), false));
        assert_eq!(of(&without, 0xffff_0000), (user(), false));
        // Without the hooked function itself, the stack begins with its caller.
        assert_eq!(of(&with[2..], 0x5010), (user(), true));
    }

    #[test]
    fn a_stack_is_read_only_once() {
        let mut origins = Origins::default();
        assert_eq!(
            origins.of_id(-17, 0, "", || Ok::<_, ()>(Vec::new())),
            Ok(None)
        );
        assert_eq!(origins.of_id(3, 0, "", || Err(())), Err(()));
        let tls = Origin {
            kind: CallOrigin::Tls,
            function: Some("tls_push_record".to_owned()),
            inner: false,
        };
        origins.by_id.insert((3, 0), Some(tls.clone()));
        assert_eq!(origins.of_id(3, 0, "", || Err(())), Ok(Some(tls)));
    }

    #[test]
    fn a_call_inside_the_library_is_inner_only_when_the_outer_one_is_counted() {
        let of = |stack: &[&str], hook: &str, observed: &[&'static str]| {
            let stack: Vec<_> = stack.iter().map(|name| Some(*name)).collect();
            let observed = observed.iter().copied().collect();
            let origin = Origin::of_stack(&stack, hook, &observed).expect("names");
            (
                origin.kind,
                origin.function.unwrap_or_default(),
                origin.inner,
            )
        };
        let packet = [
            "chacha_crypt",
            "chacha20poly1305_crypt_sg_inplace",
            "chacha20poly1305_encrypt_sg_inplace",
            "encrypt_packet",
            "wg_packet_encrypt_worker",
        ];
        let expected = |inner| (CallOrigin::WireGuard, "encrypt_packet".to_owned(), inner);
        let outer = "chacha20poly1305_encrypt_sg_inplace";
        assert_eq!(
            of(&packet, "chacha_crypt", &["chacha_crypt", outer]),
            expected(true)
        );
        assert_eq!(
            of(&packet, "chacha_crypt", &["chacha_crypt"]),
            expected(false)
        );
        // Another function with a name of the library, inside the generator.
        let entropy = ["blake2s_final", "blake2s", "extract_entropy", "crng_reseed"];
        let (kind, function, inner) = of(&entropy, "blake2s_final", &["blake2s_final"]);
        assert_eq!(
            (kind, function.as_str(), inner),
            (CallOrigin::Random, "extract_entropy", false)
        );
        // The driver of an algorithm of the crypto API.
        let driver = [
            "sha256",
            "crypto_sha256_digest",
            "crypto_shash_digest",
            "ima_calc",
        ];
        let (_, function, inner) = of(&driver, "sha256", &["sha256"]);
        assert_eq!((function.as_str(), inner), ("ima_calc", true));
        // No hook counts `crypto_sig_verify()`, but one counts the first of the
        // two functions that it calls.
        let signature = [
            "rsa_enc",
            "pkcs1pad_verify",
            "crypto_sig_verify",
            "public_key_verify_signature",
        ];
        let observed = ["rsa_enc", "pkcs1pad_verify"];
        for (stack, inner) in [(&signature[..], true), (&signature[1..], false)] {
            let (kind, function, is_inner) = of(stack, stack[0], &observed);
            assert_eq!(kind, CallOrigin::Signature);
            assert_eq!(function, "public_key_verify_signature");
            assert_eq!(is_inner, inner, "{}", stack[0]);
        }
    }

    #[test]
    fn a_function_that_no_hook_counts_does_not_hide_the_calls_inside() {
        let driver = format!("{OF_DRIVER}ecdsa_x962_verify");
        let of = |stack: &[&str]| {
            let names: Vec<_> = stack.iter().map(|name| Some(*name)).collect();
            let origin = Origin::of_stack(&names, stack[0], &HashSet::from(["ecdsa_verify"]));
            let origin = origin.expect("names");
            (origin.function.unwrap_or_default(), origin.inner)
        };
        let shown = |user: &str| (user.to_owned(), false);
        // Linux 6.13 and newer, where `ecdsa_generic` is a module.
        let signature = [
            "ecdsa_verify",
            driver.as_str(),
            "crypto_sig_verify",
            "public_key_verify_signature",
        ];
        assert_eq!(of(&signature), shown("public_key_verify_signature"));
        // `keyctl dh_compute_kdf`.
        let derived = [
            "crypto_shash_update",
            "crypto_kdf108_ctr_generate",
            "keyctl_dh_compute_kdf",
        ];
        assert_eq!(of(&derived), shown("keyctl_dh_compute_kdf"));
        for wrapper in [
            "crypto_alloc_shash",
            "crypto_clone_ahash",
            "crypto_del_default_rng",
            "crypto_get_default_rng",
            "crypto_hash_digest",
            "crypto_kdf108_setkey",
            "crypto_krb5_calc_PRFplus",
            "crypto_put_default_null_skcipher",
            "crypto_shash_update_sg",
            "crypto_stdrng_get_bytes",
        ] {
            assert_eq!(of(&["hook", wrapper, "user"]), shown("user"), "{wrapper}");
        }
        // These are parts of a call that is counted.
        for part in [
            "crypto_authenc_encrypt",
            "hmac_setkey",
            "cryptd_hash_digest",
        ] {
            let (user, inner) = of(&["hook", part, "user"]);
            assert_eq!((user.as_str(), inner), ("user", true), "{part}");
        }
    }

    #[test]
    fn functions_in_the_module_of_a_driver_are_crypto() {
        let proc_crypto = "name         : cbc(des3_ede)\n\
                           driver       : cbc-des3_ede-asm\n\
                           module       : des3_ede_x86_64\n\n\
                           name         : sha256\n\
                           module       : kernel\n";
        let modules = driver_modules(proc_crypto);
        assert_eq!(modules, HashSet::from(["des3_ede_x86_64", "kernel"]));
        // Two functions with the same name, and only one is in a driver.
        let kallsyms = "1000 T des3_ede_expand_key\t[libdes]\n\
                        1800 d table\t[libdes]\n\
                        2000 t set_the_key.isra.0\t[des3_ede_x86_64]\n\
                        2800 d table\t[des3_ede_x86_64]\n\
                        3000 T crypto_skcipher_setkey\n\
                        3800 T crypto_skcipher_encrypt\n\
                        4000 t set_the_key\t[cifs]\n\
                        4800 d table\t[cifs]\n\
                        5000 T vfs_read\n\
                        6000 T _etext\n";
        let of_drivers = functions_of(&modules, kallsyms);
        assert_eq!(of_drivers, HashSet::from([0x2000, 0x2800]));
        let mut origins = Origins::default();
        origins.read_table(&SymTable::parse(kallsyms), &of_drivers);
        let of = |stack: &[u64]| {
            let origin = origins.of_stack(stack, "des3_ede_expand_key", 0);
            let origin = origin.expect("names");
            (origin.function.unwrap_or_default(), origin.inner)
        };
        let user = || "set_the_key".to_owned();
        assert_eq!(
            of(&[0x1001, 0x2001, 0x3001, 0x4001, 0x5001]),
            (user(), true)
        );
        assert_eq!(of(&[0x1001, 0x4001, 0x5001]), (user(), false));
    }
}
