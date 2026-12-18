// SPDX-License-Identifier: GPL-3.0-or-later
//! Match a unique function and its public scatterlist signature. No runtime
//! arguments are read. Split modules use their own concatenated ID/string space.
use super::*;

impl SplitBtf<'_, '_, '_, '_> {
    pub(crate) fn sg_library_site(
        &self,
        name: &str,
        module: bool,
    ) -> Result<Option<u32>, BtfError> {
        let image = if module { self.module } else { self.base };
        let start = if module { self.start_id } else { 1 };
        let mismatch = || BtfError::BadPrototype {
            name: name.to_owned(),
            reason: "ambiguous or incompatible scatterlist function".to_owned(),
        };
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
                return Err(mismatch());
            }
            let proto = rec.size_or_type;
            let p = match self.rec(proto)? {
                Routed::Base(r) | Routed::Module(r) => r,
            };
            if p.kind != KIND_FUNC_PROTO || p.vlen != 6 {
                return Err(mismatch());
            }
            let integer = |id, size, encoding| -> Result<bool, BtfError> {
                if id == 0 {
                    return Ok(false);
                }
                let id = self.chase(id)?;
                let r = match self.rec(id)? {
                    Routed::Base(r) | Routed::Module(r) => r,
                };
                Ok(r.kind == KIND_INT
                    && r.size_or_type == size
                    && self.aux_u32(id, 0)? == ((encoding << 24) | (size * 8)))
            };
            let ptr = |id| -> Result<Option<u32>, BtfError> {
                if id == 0 {
                    return Ok(None);
                }
                let r = match self.rec(self.chase(id)?)? {
                    Routed::Base(r) | Routed::Module(r) => r,
                };
                if r.kind != KIND_PTR || r.size_or_type == 0 {
                    return Ok(None);
                }
                Ok(Some(self.chase(r.size_or_type)?))
            };
            let arg = |i: usize| self.aux_u32(proto, i * 2 + 1);
            let Some(sg) = ptr(arg(0)?)? else {
                return Err(mismatch());
            };
            let sg_rec = match self.rec(sg)? {
                Routed::Base(r) | Routed::Module(r) => r,
            };
            if sg_rec.kind != KIND_STRUCT
                || !self.name_is(sg, "scatterlist")?
                || !integer(p.size_or_type, 1, 4u32)?
            {
                return Err(mismatch());
            }
            for i in [2, 5] {
                let Some(byte) = ptr(arg(i)?)? else {
                    return Err(mismatch());
                };
                if !integer(byte, 1, 0)? && !integer(byte, 1, 2)? {
                    return Err(mismatch());
                }
            }
            let size_pair = |n| -> Result<bool, BtfError> {
                Ok(integer(arg(1)?, n, 0)? && integer(arg(3)?, n, 0)?)
            };
            // The supported live target is x86-64: size_t is 64 bits.
            // A 32-bit pair on this ABI is a different prototype.
            let size_ok = size_pair(8)?;
            if !size_ok || !integer(arg(4)?, 8, 0)? {
                return Err(mismatch());
            }
            found = Some(id);
        }
        Ok(found)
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
}
