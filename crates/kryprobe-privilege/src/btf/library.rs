// SPDX-License-Identifier: GPL-3.0-or-later
//! Match a unique library function in kernel BTF. No runtime arguments are
//! read. Split modules use their own concatenated ID/string space.
use super::*;
use kryprobe_abi::kcrypto_library::{LibraryFunction, OF_CALLER, RETURNS_BOOL, RETURNS_ERROR};
use std::collections::HashMap;

/// Names of arguments that say how long the data is.
const DATA_LENGTHS: [&str; 10] = [
    "len",
    "data_len",
    "src_len",
    "crypt_len",
    "inlen",
    "in_len",
    "message_len",
    "msg_len",
    "bytes",
    "nbytes",
];
/// Names of arguments that say how long the key is.
const KEY_LENGTHS: [&str; 5] = ["key_len", "raw_key_len", "keylen", "keysize", "pk_len"];
/// Where a prepared key keeps its length.
const KEY_LENGTH_IN: [(&str, &str); 2] = [("aes_enckey", "len"), ("crypto_aes_ctx", "key_length")];
/// The type of an argument that is one of two kinds of prepared key. Both begin
/// with the structure named here. The type information has a union without
/// members for it, so its name is all there is.
const EITHER_KEY: (&str, &str) = ("aes_encrypt_arg", "aes_enckey");
/// Names of arguments that say how long the tag is.
const TAG_LENGTHS: [&str; 2] = ["authtag_len", "authsize"];
/// Where a prepared key keeps the length of the tag.
const TAG_LENGTH_IN: [(&str, &str); 3] = [
    ("aes_gcm_key", "authtag_len"),
    ("aes_ccm_key", "authtag_len"),
    ("aesgcm_ctx", "authsize"),
];
/// Most arguments that a BPF program can read.
const ARGUMENTS_MAX: u32 = 12;
const INT_SIGNED: u32 = 1;
const INT_BOOL: u32 = 4;

/// Request and context types of the registered Crypto API. A function that
/// takes one of these is an API implementation, even when it shares its
/// name with a library function (`md5_update`, `des_encrypt`, ...).
const API_TYPES: [&str; 11] = [
    "aead_request",
    "ahash_request",
    "blkcipher_desc",
    "crypto_aead",
    "crypto_ahash",
    "crypto_lskcipher",
    "crypto_shash",
    "crypto_skcipher",
    "crypto_tfm",
    "shash_desc",
    "skcipher_request",
];

fn mismatch(name: &str, reason: &str) -> BtfError {
    BtfError::BadPrototype {
        name: name.to_owned(),
        reason: reason.to_owned(),
    }
}

/// The id and arguments of each function, or why it cannot be hooked.
pub(crate) type LibraryFunctions = HashMap<&'static str, Result<(u32, LibraryFunction), BtfError>>;

impl SplitBtf<'_, '_, '_, '_> {
    /// The one definition of `name` in the chosen image, as (function id,
    /// prototype id). Several definitions are refused: which one a probe
    /// would reach is unknown.
    fn unique_function(&self, name: &str, module: bool) -> Result<Option<(u32, u32)>, BtfError> {
        let image = if module { self.module } else { self.base };
        let start = if module { self.start_id } else { 1 };
        let mut found = None;
        for (pos, rec) in image.types.iter().enumerate() {
            if rec.kind != KIND_FUNC {
                continue;
            }
            let id = start + pos as u32;
            if !self.name_is(id, name)? {
                continue;
            }
            // Extern declarations alone are not definitions.
            if found.is_some() || rec.vlen > 1 {
                return Err(mismatch(name, "no unique definition"));
            }
            found = Some((id, rec.size_or_type));
        }
        Ok(found)
    }

    fn record(&self, id: u32) -> Result<&TypeRec, BtfError> {
        match self.rec(id)? {
            Routed::Base(r) | Routed::Module(r) => Ok(r),
        }
    }

    /// The type `id` points to, or `None` when it is not such a pointer.
    fn pointee(&self, id: u32) -> Result<Option<u32>, BtfError> {
        if id == 0 {
            return Ok(None);
        }
        let r = self.record(self.chase(id)?)?;
        if r.kind != KIND_PTR || r.size_or_type == 0 {
            return Ok(None);
        }
        // A pointer to a qualified void has no named target either.
        let mut target = r.size_or_type;
        for _ in 0..=DESCENT_CAP {
            let r = self.record(target)?;
            match r.kind {
                KIND_TYPEDEF | KIND_CONST | KIND_VOLATILE | KIND_RESTRICT => {
                    if r.size_or_type == 0 {
                        return Ok(None);
                    }
                    target = r.size_or_type;
                }
                _ => return Ok(Some(target)),
            }
        }
        Err(bad("wrapper chase exceeds the descent cap".to_owned()))
    }

    /// The library function `name`: unique in its image and not a
    /// Crypto API implementation of the same name.
    pub(crate) fn library_site(&self, name: &str, module: bool) -> Result<Option<u32>, BtfError> {
        let Some((id, proto)) = self.unique_function(name, module)? else {
            return Ok(None);
        };
        if self.is_of_api(name, proto)? {
            return Err(mismatch(name, "Crypto API implementation"));
        }
        Ok(Some(id))
    }

    /// Whether a function with this prototype implements an algorithm for the
    /// crypto API.
    fn is_of_api(&self, name: &str, proto: u32) -> Result<bool, BtfError> {
        let p = self.record(proto)?;
        if p.kind != KIND_FUNC_PROTO {
            return Err(mismatch(name, "function without a prototype"));
        }
        for i in 0..p.vlen as usize {
            let Some(target) = self.pointee(self.aux_u32(proto, i * 2 + 1)?)? else {
                continue;
            };
            for api in API_TYPES {
                if self.name_is(target, api)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Those of the `wanted` functions that the chosen image has: function id
    /// and what a hook has to know, or why it cannot be hooked. Functions of the
    /// crypto API with such a name are left out.
    pub(crate) fn library_functions(
        &self,
        wanted: &[&'static str],
        module: bool,
    ) -> Result<LibraryFunctions, BtfError> {
        let image = if module { self.module } else { self.base };
        let start = if module { self.start_id } else { 1 };
        let wanted: HashMap<&[u8], &'static str> =
            (wanted.iter().map(|name| (name.as_bytes(), *name))).collect();
        let mut found = HashMap::new();
        for (id, rec) in (start..).zip(&image.types) {
            // Declarations of code in another image are not definitions.
            if rec.kind != KIND_FUNC || rec.vlen > 1 {
                continue;
            }
            let name = if module {
                self.module_str(rec.name_off)?
            } else {
                self.base.str_at(rec.name_off)?
            };
            let Some(name) = wanted.get(name).copied() else {
                continue;
            };
            let proto = rec.size_or_type;
            if self.is_of_api(name, proto)? {
                continue;
            }
            let shape = match found.contains_key(name) {
                true => Err(mismatch(name, "several functions have this name")),
                false => (self.library_shape(name, proto)).map(|shape| (id, shape)),
            };
            found.insert(name, shape);
        }
        Ok(found)
    }

    /// Finds the lengths among the arguments by their names. A kernel without
    /// such names still gets its calls counted.
    fn library_shape(&self, name: &str, proto: u32) -> Result<LibraryFunction, BtfError> {
        let p = self.record(proto)?;
        if p.vlen > ARGUMENTS_MAX {
            return Err(mismatch(name, "too many arguments"));
        }
        let mut shape = LibraryFunction {
            arguments: p.vlen as u8,
            known: OF_CALLER,
            pieces: 1,
            keys: 1,
            ..LibraryFunction::default()
        };
        if p.size_or_type != 0 {
            let id = self.chase(p.size_or_type)?;
            let result = self.record(id)?;
            if result.kind == KIND_INT {
                shape.returns = match (self.aux_u32(id, 0)? >> 24 & 0xf, result.size_or_type) {
                    (INT_BOOL, _) => RETURNS_BOOL,
                    (INT_SIGNED, 4) => RETURNS_ERROR,
                    _ => 0,
                };
            }
        }
        for (position, i) in (1u8..).zip(0..p.vlen as usize) {
            let (name_off, kind) = (self.aux_u32(proto, i * 2)?, self.aux_u32(proto, i * 2 + 1)?);
            if kind == 0 {
                return Err(mismatch(name, "variable arguments"));
            }
            let argument = match proto < self.start_id {
                true => self.base.str_at(name_off)?,
                false => self.module_str(name_off)?,
            };
            let is_of = |names: &[&str]| names.iter().any(|name| name.as_bytes() == argument);
            let id = self.chase(kind)?;
            let record = self.record(id)?;
            if record.kind == KIND_INT {
                if shape.data_len == 0 && is_of(&DATA_LENGTHS) {
                    shape.data_len = position;
                } else if shape.key_len == 0 && is_of(&KEY_LENGTHS) {
                    shape.key_len = position;
                } else if shape.tag_len == 0 && is_of(&TAG_LENGTHS) {
                    shape.tag_len = position;
                }
                continue;
            }
            if shape.key_in != 0 {
                continue;
            }
            if self.name_is(kind, EITHER_KEY.0)? {
                if let Some(offset) = self.offset_inside(EITHER_KEY.1, &KEY_LENGTH_IN) {
                    (shape.key_in, shape.key_in_offset) = (position, offset);
                }
                continue;
            }
            let Some(target) = self.pointee(kind)? else {
                continue;
            };
            let length = |target| self.first_inside(target, &KEY_LENGTH_IN, false, 0);
            let (key_via, key) = match length(target) {
                Some(_) => (0, target),
                None => self.key_behind(target)?.unwrap_or((0, target)),
            };
            if let Some(offset) = length(key) {
                shape.key_in = position;
                shape.key_via = key_via;
                shape.key_in_offset = offset;
                shape.tag_in_offset =
                    (self.first_inside(key, &TAG_LENGTH_IN, false, 0)).unwrap_or(0);
            }
        }
        Ok(shape)
    }

    /// The structure that the member `key` of this one points to, and the place
    /// of that member as `LibraryFunction::key_via` has it.
    fn key_behind(&self, id: u32) -> Result<Option<(u8, u32)>, BtfError> {
        let record = self.record(id)?;
        if record.kind != KIND_STRUCT {
            return Ok(None);
        }
        for at in 0..record.vlen as usize {
            let member = |word| self.aux_u32(id, at * 3 + word);
            let name = match id < self.start_id {
                true => self.base.str_at(member(0)?)?,
                false => self.module_str(member(0)?)?,
            };
            let place = u8::try_from(member(2)? / 64 + 1);
            if name == b"key"
                && !record.kind_flag
                && let (Ok(place), Some(key)) = (place, self.pointee(member(1)?)?)
            {
                return Ok(Some((place, key)));
            }
        }
        Ok(None)
    }

    /// The library function `name` with the public scatterlist signature.
    pub(crate) fn sg_library_site(
        &self,
        name: &str,
        module: bool,
    ) -> Result<Option<u32>, BtfError> {
        let mismatch = || mismatch(name, "incompatible scatterlist function");
        let Some((id, proto)) = self.unique_function(name, module)? else {
            return Ok(None);
        };
        let p = self.record(proto)?;
        if p.kind != KIND_FUNC_PROTO || p.vlen != 6 {
            return Err(mismatch());
        }
        let integer = |id, size, encoding| -> Result<bool, BtfError> {
            if id == 0 {
                return Ok(false);
            }
            let id = self.chase(id)?;
            let r = self.record(id)?;
            Ok(r.kind == KIND_INT
                && r.size_or_type == size
                && self.aux_u32(id, 0)? == ((encoding << 24) | (size * 8)))
        };
        let arg = |i: usize| self.aux_u32(proto, i * 2 + 1);
        let Some(sg) = self.pointee(arg(0)?)? else {
            return Err(mismatch());
        };
        if self.record(sg)?.kind != KIND_STRUCT
            || !self.name_is(sg, "scatterlist")?
            || !integer(p.size_or_type, 1, 4u32)?
        {
            return Err(mismatch());
        }
        for i in [2, 5] {
            let Some(byte) = self.pointee(arg(i)?)? else {
                return Err(mismatch());
            };
            if !integer(byte, 1, 0)? && !integer(byte, 1, 2)? {
                return Err(mismatch());
            }
        }
        // The supported live target is x86-64: size_t is 64 bits. A
        // 32-bit pair on this ABI is a different prototype.
        if !(integer(arg(1)?, 8, 0)? && integer(arg(3)?, 8, 0)? && integer(arg(4)?, 8, 0)?) {
            return Err(mismatch());
        }
        Ok(Some(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NAME: &str = "chacha20poly1305_encrypt_sg_inplace";
    fn rec(buf: &mut Vec<u8>, name: u32, kind: u32, value: u32, n: u32, aux: &[u32]) {
        for x in [name, kind << 24 | n, value]
            .into_iter()
            .chain(aux.iter().copied())
        {
            buf.extend_from_slice(&x.to_le_bytes());
        }
    }
    fn image(types: &[u8], strings: &[u8]) -> Vec<u8> {
        let mut out = vec![0x9f, 0xeb, 1, 0];
        for x in [
            24,
            0,
            types.len() as u32,
            types.len() as u32,
            strings.len() as u32,
        ] {
            out.extend_from_slice(&x.to_le_bytes());
        }
        out.extend_from_slice(types);
        out.extend_from_slice(strings);
        out
    }
    fn fixtures(in_module: bool, duplicate: bool, delta: usize) -> (Vec<u8>, Vec<u8>) {
        let strings = b"\0scatterlist\0_Bool\0";
        let mut t = Vec::new();
        rec(&mut t, 1, 4, 16, 0, &[]); // #1 struct scatterlist
        rec(&mut t, 0, 2, 1, 0, &[]); // #2 pointer
        rec(&mut t, 13, 1, 1, 0, &[4 << 24 | 8]); // #3 bool
        rec(&mut t, 0, 1, 8, 0, &[64]); // #4 u64
        rec(&mut t, 0, 1, 1, 0, &[8]); // #5 u8
        rec(&mut t, 0, 2, 5, 0, &[]); // #6 u8*
        let mut args = vec![0, 2, 0, 4, 0, 6, 0, 4, 0, 4, 0, 6];
        // A distinct valid u32 size for both lengths, but a genuine u64
        // nonce. This is NOT the x86-64 size_t prototype.
        let proto_id = if delta == 10 {
            rec(&mut t, 0, 1, 4, 0, &[32]);
            args[3] = 7;
            args[7] = 7;
            8
        } else {
            7
        };
        if delta < 6 {
            args[delta * 2 + 1] = 1;
        }
        if delta == 8 {
            args[11] = 0;
        } // well-formed VARARGS marker, not our six-argument prototype
        let mut defs = Vec::new();
        rec(
            &mut defs,
            0,
            13,
            if delta == 6 {
                4
            } else if delta == 9 {
                0
            } else {
                3
            },
            6,
            &args,
        ); // #7 proto
        let mut strings_base = strings.to_vec();
        let mut extra = vec![0];
        let off = strings_base.len() as u32 + u32::from(in_module);
        let name = if in_module {
            &mut extra
        } else {
            &mut strings_base
        };
        name.extend_from_slice(NAME.as_bytes());
        name.push(0);
        rec(&mut defs, off, 12, proto_id, 0, &[]);
        if duplicate {
            rec(&mut defs, off, 12, proto_id, 1, &[]);
        }
        if in_module {
            (image(&t, &strings_base), image(&defs, &extra))
        } else {
            t.extend(defs);
            (image(&t, &strings_base), image(&[], &[0]))
        }
    }
    #[test]
    fn typed_global_identity_in_base_and_split() {
        for module in [false, true] {
            for delta in 0..=10 {
                for duplicate in [false, true] {
                    let (b, m) = fixtures(module, duplicate, delta);
                    let base = Btf::parse(&b).unwrap();
                    let modb = Btf::parse(&m).unwrap();
                    let v = SplitBtf::new(&base, &modb);
                    let r = v.sg_library_site(NAME, module);
                    if delta == 7 && !duplicate {
                        assert_eq!(r.unwrap(), Some(8));
                    } else {
                        assert!(
                            matches!(r, Err(BtfError::BadPrototype { .. })),
                            "{module} {duplicate} {delta} {r:?}"
                        );
                    }
                    assert_eq!(
                        v.sg_library_site("chacha20poly1305_decrypt_sg_inplace", module)
                            .unwrap(),
                        None
                    );
                }
            }
        }
    }
    /// Strings of a test image, each once.
    #[derive(Default)]
    struct Names(Vec<u8>);

    impl Names {
        fn at(&mut self, name: &str) -> u32 {
            let bytes = [b"\0", name.as_bytes(), b"\0"].concat();
            if name.is_empty() {
                return 0;
            }
            if let Some(at) = self.0.windows(bytes.len()).position(|part| part == bytes) {
                return at as u32 + 1;
            }
            if self.0.is_empty() {
                self.0.push(0);
            }
            let at = self.0.len() as u32;
            self.0.extend_from_slice(&bytes[1..]);
            at
        }
    }

    #[test]
    fn the_names_of_the_arguments_say_where_the_lengths_are() {
        let mut names = Names::default();
        let mut t = Vec::new();
        rec(&mut t, names.at("size_t"), 1, 8, 0, &[64]); // #1
        rec(&mut t, names.at("int"), 1, 4, 0, &[1 << 24 | 32]); // #2
        rec(&mut t, names.at("_Bool"), 1, 1, 0, &[4 << 24 | 8]); // #3
        rec(&mut t, 0, 2, 3, 0, &[]); // #4 a pointer
        let enckey = [names.at("rounds"), 2, 0, names.at("len"), 2, 32];
        rec(&mut t, names.at("aes_enckey"), 4, 8, 2, &enckey); // #5
        let gcm = [names.at("authtag_len"), 1, 64, names.at("aes"), 5, 0];
        rec(&mut t, names.at("aes_gcm_key"), 4, 16, 2, &gcm); // #6
        rec(&mut t, 0, 2, 5, 0, &[]); // #7 aes_enckey *
        rec(&mut t, 0, 2, 6, 0, &[]); // #8 aes_gcm_key *
        rec(&mut t, 0, 5, 8, 0, &[]); // #9 union, without members in all kernels
        rec(&mut t, names.at("aes_encrypt_arg"), 8, 9, 0, &[]); // #10
        rec(&mut t, names.at("shash_desc"), 4, 8, 0, &[]); // #11
        rec(&mut t, 0, 2, 11, 0, &[]); // #12 shash_desc *
        let stream = [names.at("partial"), 1, 0, names.at("key"), 8, 64];
        rec(&mut t, names.at("aes_gcm_ctx"), 4, 16, 2, &stream); // #13
        rec(&mut t, 0, 2, 13, 0, &[]); // #14 aes_gcm_ctx *
        // The state of a cipher, with as many elements as a prepared key has
        // bytes: none of them is a length.
        rec(&mut t, names.at("u32"), 1, 4, 0, &[32]); // #15
        rec(&mut t, 0, 3, 0, 0, &[15, 1, 8]); // #16 u32[8]
        rec(&mut t, names.at("u8"), 1, 1, 0, &[8]); // #17
        rec(&mut t, 0, 3, 0, 0, &[17, 1, 8]); // #18 u8[8]
        let arc4 = [names.at("S"), 16, 0];
        rec(&mut t, names.at("arc4_ctx"), 4, 32, 1, &arc4); // #19
        rec(&mut t, 0, 2, 19, 0, &[]); // #20 arc4_ctx *
        let bytes = [names.at("block"), 18, 0];
        rec(&mut t, names.at("other_ctx"), 4, 8, 1, &bytes); // #21
        rec(&mut t, 0, 2, 21, 0, &[]); // #22 other_ctx *
        let mut id = 22;
        let mut define = |symbol: &str, result: u32, arguments: &[(&str, u32)]| {
            let words: Vec<_> = arguments
                .iter()
                .flat_map(|(name, kind)| [names.at(name), *kind])
                .collect();
            rec(&mut t, 0, 13, result, arguments.len() as u32, &words);
            rec(&mut t, names.at(symbol), 12, id + 1, 1, &[]);
            id += 2;
            id
        };
        let gcm = define(
            "aes_gcm_decrypt",
            2,
            &[("dst", 4), ("data_len", 1), ("ad_len", 1), ("key", 8)],
        );
        let last = define("aes_gcm_encrypt_final", 0, &[("ctx", 14), ("authtag", 4)]);
        let prepare = define(
            "aes_gcm_preparekey",
            2,
            &[("key", 8), ("key_len", 1), ("authtag_len", 1)],
        );
        let ecb = define("aes_ecb_encrypt", 0, &[("dst", 4), ("len", 1), ("key", 10)]);
        let hmac = define(
            "hmac_sha256_usingrawkey",
            3,
            &[
                ("raw_key", 4),
                ("raw_key_len", 1),
                ("data", 4),
                ("data_len", 1),
            ],
        );
        define("arc4_crypt", 0, &[("ctx", 20), ("out", 4), ("len", 1)]);
        define("sm3_update", 0, &[("ctx", 22), ("data", 4), ("len", 1)]);
        define("sha256", 0, &[("desc", 12), ("len", 1)]);
        define("nh", 0, &[("key", 4)]);
        define("nh", 0, &[("key", 4)]);
        define("other", 0, &[("key", 4)]);
        let empty = image(&[], &[0]);
        let bytes = image(&t, &names.0);
        let (base, module) = (Btf::parse(&bytes).unwrap(), Btf::parse(&empty).unwrap());
        let view = SplitBtf::new(&base, &module);
        let wanted = [
            "aes_gcm_decrypt",
            "aes_gcm_encrypt_final",
            "aes_gcm_preparekey",
            "aes_ecb_encrypt",
            "hmac_sha256_usingrawkey",
            "arc4_crypt",
            "sm3_update",
            "sha256",
            "nh",
            "missing",
        ];
        let found = view.library_functions(&wanted, false).unwrap();
        let shape = LibraryFunction {
            known: OF_CALLER,
            pieces: 1,
            keys: 1,
            ..LibraryFunction::default()
        };
        assert_eq!(
            found["aes_gcm_decrypt"].as_ref().unwrap(),
            &(
                gcm,
                LibraryFunction {
                    arguments: 4,
                    data_len: 2,
                    key_in: 4,
                    key_in_offset: 4,
                    tag_in_offset: 8,
                    returns: RETURNS_ERROR,
                    ..shape
                }
            )
        );
        // Its first argument only points to the key.
        assert_eq!(
            found["aes_gcm_encrypt_final"].as_ref().unwrap(),
            &(
                last,
                LibraryFunction {
                    arguments: 2,
                    key_in: 1,
                    key_via: 2,
                    key_in_offset: 4,
                    tag_in_offset: 8,
                    ..shape
                }
            )
        );
        let prepared = &found["aes_gcm_preparekey"].as_ref().unwrap();
        assert_eq!(
            (prepared.0, prepared.1.key_len, prepared.1.tag_len),
            (prepare, 2, 3)
        );
        assert_eq!(
            found["aes_ecb_encrypt"].as_ref().unwrap(),
            &(
                ecb,
                LibraryFunction {
                    arguments: 3,
                    data_len: 2,
                    key_in: 3,
                    key_in_offset: 4,
                    ..shape
                }
            )
        );
        assert_eq!(
            found["hmac_sha256_usingrawkey"].as_ref().unwrap(),
            &(
                hmac,
                LibraryFunction {
                    arguments: 4,
                    data_len: 4,
                    key_len: 2,
                    returns: RETURNS_BOOL,
                    ..shape
                }
            )
        );
        // Secret state is never taken for the length of a key.
        for name in ["arc4_crypt", "sm3_update"] {
            let shape = &found[name].as_ref().unwrap().1;
            assert_eq!((shape.data_len, shape.key_in), (3, 0), "{name}");
        }
        // Bytes can be such a structure where one is known to be: in the
        // context of a driver. Numbers of four bytes never are.
        assert_eq!(view.offset_inside("other_ctx", &KEY_LENGTH_IN), Some(4));
        assert_eq!(view.offset_inside("arc4_ctx", &KEY_LENGTH_IN), None);
        // One belongs to the crypto API, one is there twice.
        assert!(found["nh"].is_err());
        assert_eq!(found.len(), 8);
        assert!(view.library_functions(&wanted, true).unwrap().is_empty());
    }

    /// `md5_update(first *, u8)` defined in the base, optionally twice.
    fn named(first: &[u8], pointer: bool, copies: usize) -> Vec<u8> {
        let mut strings = vec![0];
        strings.extend_from_slice(first);
        strings.push(0);
        let name = strings.len() as u32;
        strings.extend_from_slice(b"md5_update\0");
        let mut t = Vec::new();
        rec(&mut t, 1, 4, 16, 0, &[]); // #1 struct
        rec(&mut t, 0, 10, 1, 0, &[]); // #2 const struct
        rec(&mut t, 0, 2, 2, 0, &[]); // #3 pointer to it
        rec(&mut t, 0, 1, 1, 0, &[8]); // #4 u8
        rec(&mut t, 0, 10, 0, 0, &[]); // #5 const void
        rec(&mut t, 0, 2, 5, 0, &[]); // #6 pointer to it
        let args = [0, 6, 0, if pointer { 3 } else { 1 }, 0, 4];
        rec(&mut t, 0, 13, 0, 3, &args); // #7 prototype
        for _ in 0..copies {
            rec(&mut t, name, 12, 7, 0, &[]);
        }
        image(&t, &strings)
    }
    #[test]
    fn an_api_implementation_is_not_the_library_function_of_that_name() {
        let empty = image(&[], &[0]);
        let find = |bytes: &[u8]| {
            let base = Btf::parse(bytes).unwrap();
            let module = Btf::parse(&empty).unwrap();
            let view = SplitBtf::new(&base, &module);
            assert_eq!(view.library_site("md5_final", false).unwrap(), None);
            assert_eq!(view.library_site("md5_update", true).unwrap(), None);
            view.library_site("md5_update", false)
        };
        assert_eq!(find(&named(b"md5_ctx", true, 1)).unwrap(), Some(8));
        // Library helpers do take `crypto_aes_ctx`; it is not an API type.
        assert_eq!(find(&named(b"crypto_aes_ctx", true, 1)).unwrap(), Some(8));
        for api in API_TYPES {
            let refused = find(&named(api.as_bytes(), true, 1));
            assert!(
                matches!(refused, Err(BtfError::BadPrototype { .. })),
                "{api}: {refused:?}"
            );
        }
        let twice = find(&named(b"md5_ctx", true, 2));
        assert!(matches!(twice, Err(BtfError::BadPrototype { .. })));
    }
}
