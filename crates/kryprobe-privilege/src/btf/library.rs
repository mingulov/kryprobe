// SPDX-License-Identifier: GPL-3.0-or-later
//! Match a unique library function in kernel BTF. No runtime arguments are
//! read. Split modules use their own concatenated ID/string space.
use super::*;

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
                    return Err(mismatch(name, "Crypto API implementation"));
                }
            }
        }
        Ok(Some(id))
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
