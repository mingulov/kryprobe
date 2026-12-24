// SPDX-License-Identifier: GPL-3.0-or-later
//! Raw BTF parser (1A-L12): strict sequential walker over a vmlinux
//! BTF image, extracted from `btf_resolve.rs`.
//!
//! Reusable ELF-adjacent component: parses the header, type records,
//! and string table with no kcrypto knowledge. Resolution (func ids,
//! member offsets) and sensor loading stay in [`crate::btf_resolve`],
//! the sole consumer. Every truncation, unknown kind, or misaligned
//! member offset is [`BtfError`](crate::btf_resolve::BtfError), never
//! a guess. Micro-borrow: none — direct decode against the BTF spec
//! (`Documentation/bpf/btf.rst`, UAPI `linux/btf.h`).

use crate::btf_resolve::BtfError;

/// Raw BTF header length minimum (magic + version/flags + 5 u32s).
const BTF_HDR_MIN: usize = 24;
/// BTF magic (`0xEB9F`), little-endian.
pub(crate) const BTF_MAGIC: u16 = 0xEB9F;
/// BTF version the kernel writes.
pub(crate) const BTF_VERSION: u8 = 1;

/// BTF kinds (`linux/btf.h`): only the aux shapes matter here.
pub(crate) const KIND_INT: u8 = 1;
pub(crate) const KIND_PTR: u8 = 2;
pub(crate) const KIND_ARRAY: u8 = 3;
pub(crate) const KIND_STRUCT: u8 = 4;
pub(crate) const KIND_UNION: u8 = 5;
const KIND_ENUM: u8 = 6;
const KIND_FWD: u8 = 7;
const KIND_TYPEDEF: u8 = 8;
const KIND_VOLATILE: u8 = 9;
const KIND_CONST: u8 = 10;
const KIND_RESTRICT: u8 = 11;
pub(crate) const KIND_FUNC: u8 = 12;
pub(crate) const KIND_FUNC_PROTO: u8 = 13;
const KIND_VAR: u8 = 14;
const KIND_DATASEC: u8 = 15;
const KIND_FLOAT: u8 = 16;
const KIND_DECL_TAG: u8 = 17;
const KIND_TYPE_TAG: u8 = 18;
const KIND_ENUM64: u8 = 19;

/// Anonymous-descent + typedef-chain depth cap (vmlinux nesting is ≤3;
/// the cap only bounds hostile images).
const DESCENT_CAP: usize = 8;

fn bad(reason: String) -> BtfError {
    BtfError::BadBtf { reason }
}

/// One decoded type header: ids are 1-based, `types[id - 1]`.
struct TypeRec {
    kind: u8,
    vlen: u32,
    kind_flag: bool,
    name_off: u32,
    size_or_type: u32,
    /// File offset of the aux records (past the 12-byte header).
    aux_at: usize,
}

/// Parsed BTF image: borrowed bytes + decoded type headers + strtab.
pub(crate) struct Btf<'a> {
    bytes: &'a [u8],
    types: Vec<TypeRec>,
    str_at: usize,
    str_len: usize,
}

fn read_u32(bytes: &[u8], at: usize, what: &str) -> Result<u32, BtfError> {
    bytes
        .get(at..at.saturating_add(4))
        .filter(|w| w.len() == 4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
        .ok_or_else(|| bad(format!("{what} at {at:#x} runs past the end")))
}

impl<'a> Btf<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, BtfError> {
        if bytes.len() < BTF_HDR_MIN {
            return Err(bad(format!("header truncated ({} bytes)", bytes.len())));
        }
        let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
        if magic != BTF_MAGIC {
            return Err(bad(format!("magic {magic:#x} is not BTF")));
        }
        if bytes[2] != BTF_VERSION {
            return Err(bad(format!("version {} is not BTF v1", bytes[2])));
        }
        let hdr_len = read_u32(bytes, 4, "hdr_len")? as usize;
        if hdr_len < BTF_HDR_MIN {
            return Err(bad(format!("hdr_len {hdr_len} is below 24")));
        }
        let word = |at: usize, what: &str| read_u32(bytes, at, what).map(|w| w as usize);
        let (type_off, type_len) = (word(8, "type_off")?, word(12, "type_len")?);
        let (str_off, str_len) = (word(16, "str_off")?, word(20, "str_len")?);
        let base = |off: usize, len: usize, what: &str| -> Result<(usize, usize), BtfError> {
            let start = hdr_len
                .checked_add(off)
                .ok_or_else(|| bad(format!("{what} offset overflows")))?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| bad(format!("{what} range overflows")))?;
            if end > bytes.len() {
                return Err(bad(format!("{what} range runs past the end")));
            }
            Ok((start, len))
        };
        let (type_at, type_len) = base(type_off, type_len, "type section")?;
        let (str_at, str_len) = base(str_off, str_len, "string section")?;
        // vmlinux strtab starts with the empty string; an empty table
        // cannot name anything, so refuse it outright.
        if str_len == 0 {
            return Err(bad("string section is empty".to_owned()));
        }
        let mut types = Vec::new();
        let mut pos = type_at;
        let type_end = type_at + type_len;
        while pos < type_end {
            if pos + 12 > type_end {
                return Err(bad(format!("type record at {pos:#x} is truncated")));
            }
            let name_off = read_u32(bytes, pos, "type name_off")?;
            let info = read_u32(bytes, pos + 4, "type info")?;
            let size_or_type = read_u32(bytes, pos + 8, "type size/type")?;
            // `linux/btf.h`: vlen 0-23, kind 24-30, kind_flag 31.
            let (kind, vlen, kind_flag) = (
                ((info >> 24) & 0x7f) as u8,
                info & 0x00ff_ffff,
                info >> 31 == 1,
            );
            let aux_len = aux_len(kind, vlen)?;
            let aux_at = pos + 12;
            if aux_at + aux_len > type_end {
                return Err(bad(format!(
                    "type record at {pos:#x} aux runs past the end"
                )));
            }
            types.push(TypeRec {
                kind,
                vlen,
                kind_flag,
                name_off,
                size_or_type,
                aux_at,
            });
            pos = aux_at + aux_len;
        }
        Ok(Self {
            bytes,
            types,
            str_at,
            str_len,
        })
    }

    /// String-table bytes at `off` (NUL-terminated, bounds-checked).
    fn str_at(&self, off: u32) -> Result<&[u8], BtfError> {
        let start = (off as usize)
            .checked_add(self.str_at)
            .ok_or_else(|| bad(format!("string offset {off} overflows")))?;
        let end = self.str_at + self.str_len;
        if start >= end {
            return Err(bad(format!("string offset {off} is outside the table")));
        }
        let tail = &self.bytes[start..end];
        let len = tail
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| bad(format!("string at {off} is unterminated")))?;
        Ok(&tail[..len])
    }

    fn name_is(&self, rec: &TypeRec, want: &str) -> Result<bool, BtfError> {
        // Corrupt string refs fail closed (a skipped name could hide
        // the record we want and misreport it as missing).
        Ok(self.str_at(rec.name_off)? == want.as_bytes())
    }

    /// Type-record count (P4: the split view's `start_id` is the
    /// base count + 1 — module BTF ids relocate above the base).
    pub(crate) fn type_count(&self) -> u32 {
        self.types.len() as u32
    }

    /// String-table length (P4: the split view's string bias —
    /// module name offsets live in base++module concatenated space).
    pub(crate) fn str_len(&self) -> usize {
        self.str_len
    }

    /// First `FUNC` id with `name` (id order; our 9 are single-definition).
    pub(crate) fn func_id(&self, name: &str) -> Result<Option<u32>, BtfError> {
        for (i, rec) in self.types.iter().enumerate() {
            if rec.kind == KIND_FUNC && self.name_is(rec, name)? {
                return Ok(Some(i as u32 + 1));
            }
        }
        Ok(None)
    }

    /// Chase qualifier wrappers (typedef/const/volatile/restrict) to
    /// the first unwrapped type id (cap-bounded, cycle-guarded).
    /// Dangling ids, void, cycles, and over-long chains are [`bad`]
    /// (corrupt image), never a silent stop.
    fn chase_wrappers(&self, mut id: u32) -> Result<u32, BtfError> {
        let mut seen = [0u32; DESCENT_CAP + 1];
        for depth in 0..=DESCENT_CAP {
            if id == 0 {
                return Err(bad("wrapper chase reached VOID".to_owned()));
            }
            if seen[..depth].contains(&id) {
                return Err(bad("wrapper chase cycles".to_owned()));
            }
            seen[depth] = id;
            let rec = self.rec(id)?;
            match rec.kind {
                KIND_TYPEDEF | KIND_CONST | KIND_VOLATILE | KIND_RESTRICT => {
                    id = rec.size_or_type;
                }
                _ => return Ok(id),
            }
        }
        Err(bad("wrapper chase exceeds the descent cap".to_owned()))
    }

    /// Validate that `name`'s prototype is EXACTLY the qualified
    /// sensor read — `int (struct <expected> *)` — and return its
    /// `FUNC` id plus the chased STRUCT pointee id (round-1
    /// sol-M2/astra-M2, hardened round-2 sol-M4/astra-M7, T07-R4-N2
    /// root binding): exactly one argument, arg0 a pointer (after
    /// qualifier chase) to STRUCT `expected` (`skcipher_request` on
    /// the skcipher op sites, `aead_request` on the P5 AEAD op
    /// sites), return a signed 32-bit INT at offset 0. Any signature
    /// drift refuses startup rather than mis-keying the join or
    /// misreading the status. Corrupt images stay
    /// [`BtfError::BadBtf`]; well-formed but incompatible prototypes
    /// are [`BtfError::BadPrototype`].
    pub(crate) fn lifecycle_proto_id(
        &self,
        name: &str,
        expected: &str,
    ) -> Result<(u32, u32), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: name.to_owned(),
        })?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        if proto.kind != KIND_FUNC_PROTO {
            return Err(bad_proto(format!(
                "FUNC target id {target} is kind {}, not FUNC_PROTO",
                proto.kind
            )));
        }
        if proto.vlen != 1 {
            return Err(bad_proto(format!(
                "prototype takes {} arguments, want exactly 1",
                proto.vlen
            )));
        }
        let arg0 = read_u32(self.bytes, proto.aux_at + 4, "proto arg0 type")?;
        let ptr = self.rec(self.chase_wrappers(arg0)?)?;
        if ptr.kind != KIND_PTR {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        // The pointee IS the qualified request identity: arg0 must
        // point at STRUCT `expected` (a pointer to any other
        // type keys the join on a stranger's address).
        let pointee_id = self.chase_wrappers(ptr.size_or_type)?;
        let pointee = self.rec(pointee_id)?;
        if pointee.kind != KIND_STRUCT {
            return Err(bad_proto(format!(
                "arg0 points at kind {}, not STRUCT {expected}",
                pointee.kind
            )));
        }
        if !self.name_is(pointee, expected)? {
            return Err(bad_proto(format!(
                "arg0 points at the wrong STRUCT, not {expected}"
            )));
        }
        let ret = proto.size_or_type;
        if ret == 0 {
            return Err(bad_proto("return is VOID, not a 32-bit int".to_owned()));
        }
        let rec = self.rec(self.chase_wrappers(ret)?)?;
        if rec.kind != KIND_INT {
            return Err(bad_proto("return is not an INT".to_owned()));
        }
        if rec.size_or_type != 4 {
            return Err(bad_proto(format!(
                "return INT is {} bytes, not 4",
                rec.size_or_type
            )));
        }
        // BTF INT data word (`linux/btf.h`): bits [0:8), offset
        // [16:24), encoding [24:28) with bit 0 = SIGNED, bit 1 =
        // CHAR, bit 2 = BOOL. The encoding is EXACT, not a
        // SIGNED-bit test: SIGNED combined with CHAR or BOOL bits
        // is a different type, and the return gate is exact.
        let data = read_u32(self.bytes, rec.aux_at, "int data")?;
        let (bits, offset, encoding) = (data & 0xff, (data >> 16) & 0xff, (data >> 24) & 0x0f);
        if bits != 32 {
            return Err(bad_proto(format!("return INT is {bits} bits, not 32")));
        }
        if offset != 0 {
            return Err(bad_proto(format!(
                "return INT has bit offset {offset}, not 0"
            )));
        }
        if encoding != 0x01 {
            return Err(bad_proto(format!(
                "return INT encoding is {encoding:#x}, not exactly SIGNED"
            )));
        }
        Ok((id, pointee_id))
    }

    /// Prove the arg0 name leaf both alloc validators read
    /// (tier-2 C4 BLOCKER, name leg tier-2 C5 BLOCKER): the BPF
    /// copies a NUL-terminated name through this pointer, so the
    /// leaf must be a plain `char` — KIND_INT, 1 byte, a full
    /// eight-bit value at bit offset zero, encoding
    /// signed-or-unsigned (the observed set: host BTF emits
    /// encoding none, el9 emits SIGNED), NAMED `char` (all four
    /// BTF images name it so — a same-shape `unsigned char`
    /// leaf is a different declared type and refuses). A
    /// same-width non-string leaf (`_Bool`, bitfield) refuses:
    /// such an object holds no NUL-terminated string, so the
    /// copy would over-read past it. `pointee_id` is the
    /// already-chased arg0 pointee (qualifiers and typedefs
    /// resolved — the name pins the resolved leaf);
    /// `proto_name` names the refused prototype. Corrupt images
    /// stay [`BtfError::BadBtf`]; well-formed but incompatible
    /// leaves are [`BtfError::BadPrototype`].
    fn prove_char_leaf(&self, pointee_id: u32, proto_name: &str) -> Result<(), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: proto_name.to_owned(),
            reason,
        };
        let pointee = self.rec(pointee_id)?;
        if pointee.kind != KIND_INT {
            return Err(bad_proto(format!(
                "arg0 points at kind {}, not INT char",
                pointee.kind
            )));
        }
        if pointee.size_or_type != 1 {
            return Err(bad_proto(format!(
                "arg0 pointee INT is {} bytes, not 1",
                pointee.size_or_type
            )));
        }
        let data = read_u32(self.bytes, pointee.aux_at, "int data")?;
        let (bits, offset, encoding) = (data & 0xff, (data >> 16) & 0xff, (data >> 24) & 0x0f);
        if bits != 8 || offset != 0 {
            return Err(bad_proto(format!(
                "arg0 pointee INT is {bits} bits at offset {offset}, not a full eight-bit value"
            )));
        }
        if encoding != 0 && encoding != 1 {
            return Err(bad_proto(format!(
                "arg0 pointee INT encoding is {encoding:#x}, not plain char (signed/unsigned only)"
            )));
        }
        // Name leg (tier-2 C5 BLOCKER): the resolved leaf must
        // be NAMED `char` — shape alone admits `unsigned char`,
        // a different declared type. Runs last so the
        // value-shape pins keep their reasons.
        if !self.name_is(pointee, "char")? {
            let actual = String::from_utf8_lossy(self.str_at(pointee.name_off)?);
            return Err(bad_proto(format!(
                "arg0 pointee INT is named `{actual}', not `char'"
            )));
        }
        Ok(())
    }

    /// Validate that `name`'s prototype is EXACTLY the qualified
    /// allocation-sensor read — `struct <expected> *(const char *,
    /// u32, u32)` — and return its `FUNC` id plus the chased STRUCT
    /// pointee id (T07.2, same refuse-on-drift discipline as
    /// [`Btf::lifecycle_proto_id`]): exactly three arguments, arg0 a
    /// pointer (after qualifier chase) at a plain-`char` leaf
    /// ([`Btf::prove_char_leaf`] — the bounded name copy reads a
    /// NUL-terminated string, so the leaf shape pins, not just the
    /// width), arg1/arg2 4-byte INTs (the type/mask
    /// words travel as unshifted `u32` copies — the width pins, the
    /// encoding does not), return a pointer to STRUCT `expected`
    /// (`crypto_skcipher` on the skcipher alloc site, `crypto_aead`
    /// on the P5 AEAD alloc site — the success chase reads
    /// `__crt_alg` at the resolved offset, so a pointer to any other
    /// type would mis-chase). Corrupt images stay
    /// [`BtfError::BadBtf`]; well-formed but incompatible prototypes
    /// are [`BtfError::BadPrototype`].
    pub(crate) fn alloc_proto_id(
        &self,
        name: &str,
        expected: &str,
    ) -> Result<(u32, u32), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: name.to_owned(),
        })?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        if proto.kind != KIND_FUNC_PROTO {
            return Err(bad_proto(format!(
                "FUNC target id {target} is kind {}, not FUNC_PROTO",
                proto.kind
            )));
        }
        if proto.vlen != 3 {
            return Err(bad_proto(format!(
                "prototype takes {} arguments, want exactly 3",
                proto.vlen
            )));
        }
        let arg0 = read_u32(self.bytes, proto.aux_at + 4, "proto arg0 type")?;
        let ptr = self.rec(self.chase_wrappers(arg0)?)?;
        if ptr.kind != KIND_PTR {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        // The name copy reads a NUL-terminated string through
        // this pointer: the pointee must be a plain-`char` leaf
        // (tier-2 C4 BLOCKER twin — same proof as the aggregate
        // row validator).
        self.prove_char_leaf(self.chase_wrappers(ptr.size_or_type)?, name)?;
        // Type/mask words: 4-byte INTs (the BPF copies the low 32
        // bits uninterpreted — a wider scalar would truncate, a
        // non-scalar would misread).
        for (n, at) in [(1u32, proto.aux_at + 12), (2u32, proto.aux_at + 20)] {
            let arg = read_u32(self.bytes, at, "proto arg type")?;
            let rec = self.rec(self.chase_wrappers(arg)?)?;
            if rec.kind != KIND_INT {
                return Err(bad_proto(format!("arg{n} is not an INT")));
            }
            if rec.size_or_type != 4 {
                return Err(bad_proto(format!(
                    "arg{n} INT is {} bytes, not 4",
                    rec.size_or_type
                )));
            }
        }
        // The success value is a frontend pointer the exit run
        // chases: it must point at STRUCT `expected`.
        let ret = proto.size_or_type;
        if ret == 0 {
            return Err(bad_proto("return is VOID, not a tfm pointer".to_owned()));
        }
        let rec = self.rec(self.chase_wrappers(ret)?)?;
        if rec.kind != KIND_PTR {
            return Err(bad_proto("return is not a pointer".to_owned()));
        }
        let pointee_id = self.chase_wrappers(rec.size_or_type)?;
        let pointee = self.rec(pointee_id)?;
        if pointee.kind != KIND_STRUCT {
            return Err(bad_proto(format!(
                "return points at kind {}, not STRUCT {expected}",
                pointee.kind
            )));
        }
        if !self.name_is(pointee, expected)? {
            return Err(bad_proto(format!(
                "return points at the wrong STRUCT, not {expected}"
            )));
        }
        Ok((id, pointee_id))
    }

    /// FUNC id of `name` proven to be the destroy shape
    /// `void (void *, struct crypto_tfm *)`, plus the chased STRUCT
    /// pointee id (T07.3): exactly two
    /// args, arg0 a pointer (the frontend `mem` — pointee
    /// unchecked: any pointer-typed arg0 carries the frontend
    /// address, and the tracker classifies null/ERR as a no-op
    /// release), arg1 a pointer at STRUCT `crypto_tfm` (the
    /// refcount read lands in it — a wrong pointee would read a
    /// stranger's word as a refcount), and a VOID return (the
    /// exit run emits no status — reading a return register from
    /// a void call would emit garbage as truth).
    pub(crate) fn destroy_proto_id(&self, name: &str) -> Result<(u32, u32), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: name.to_owned(),
        })?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        if proto.kind != KIND_FUNC_PROTO {
            return Err(bad_proto(format!(
                "FUNC target id {target} is kind {}, not FUNC_PROTO",
                proto.kind
            )));
        }
        if proto.vlen != 2 {
            return Err(bad_proto(format!(
                "prototype takes {} arguments, want exactly 2",
                proto.vlen
            )));
        }
        let arg0 = read_u32(self.bytes, proto.aux_at + 4, "proto arg0 type")?;
        let mem = self.rec(self.chase_wrappers(arg0)?)?;
        if mem.kind != KIND_PTR {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        let arg1 = read_u32(self.bytes, proto.aux_at + 12, "proto arg1 type")?;
        let tfm = self.rec(self.chase_wrappers(arg1)?)?;
        if tfm.kind != KIND_PTR {
            return Err(bad_proto("arg1 is not a pointer".to_owned()));
        }
        let pointee_id = self.chase_wrappers(tfm.size_or_type)?;
        let pointee = self.rec(pointee_id)?;
        if pointee.kind != KIND_STRUCT {
            return Err(bad_proto(format!(
                "arg1 points at kind {}, not STRUCT crypto_tfm",
                pointee.kind
            )));
        }
        if !self.name_is(pointee, "crypto_tfm")? {
            return Err(bad_proto(
                "arg1 points at the wrong STRUCT, not crypto_tfm".to_owned(),
            ));
        }
        if proto.size_or_type != 0 {
            return Err(bad_proto("return is not VOID".to_owned()));
        }
        Ok((id, pointee_id))
    }

    /// FUNC id of `crypto_alloc_tfm_node` proven to carry the
    /// ROW reads the aggregate fexit performs (tier-2 C3
    /// BLOCKER): exactly 5 arguments, arg0 a pointer (after
    /// qualifier chase) at a plain-`char` leaf
    /// ([`Btf::prove_char_leaf`] — the requested-name copy reads
    /// a NUL-terminated string, tier-2 C4 BLOCKER), and a pointer
    /// return of ANY
    /// pointee (the `ERR_PTR` classification is an address-range
    /// check — the pointee only matters to the chase). FUNC-name
    /// presence alone must not admit the point: a drifted arg0
    /// or return would mislabel or misclassify every alloc row.
    /// Fail-closed at bring-up (the caller refuses the session);
    /// the enrichment shape (arg1, `void *` return) stays
    /// fail-soft in [`Btf::alloc_tfm_node_proto_id`].
    pub(crate) fn alloc_row_proto_id(&self) -> Result<u32, BtfError> {
        let name = "crypto_alloc_tfm_node";
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: name.to_owned(),
        })?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        if proto.kind != KIND_FUNC_PROTO {
            return Err(bad_proto(format!(
                "FUNC target id {target} is kind {}, not FUNC_PROTO",
                proto.kind
            )));
        }
        if proto.vlen != 5 {
            return Err(bad_proto(format!(
                "prototype takes {} arguments, want exactly 5",
                proto.vlen
            )));
        }
        // arg0: requested-name pointer (NUL-terminated string
        // copy — plain-`char` leaf, tier-2 C4 BLOCKER).
        let arg0 = read_u32(self.bytes, proto.aux_at + 4, "proto arg0 type")?;
        let ptr = self.rec(self.chase_wrappers(arg0)?)?;
        if ptr.kind != KIND_PTR {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        self.prove_char_leaf(self.chase_wrappers(ptr.size_or_type)?, name)?;
        // Return: any pointer (the row classifies `ERR_PTR` by
        // address range — a `struct crypto_tfm *` return rows
        // fine; only the `+tfmsize` chase needs `void *`).
        let ret = proto.size_or_type;
        if ret == 0 {
            return Err(bad_proto("return is VOID, not a pointer".to_owned()));
        }
        let rec = self.rec(self.chase_wrappers(ret)?)?;
        if rec.kind != KIND_PTR {
            return Err(bad_proto("return is not a pointer".to_owned()));
        }
        Ok(id)
    }

    /// FUNC id of `crypto_alloc_tfm_node` proven to be the exact
    /// allocation shape `void *(const char *, const struct
    /// crypto_type *, u32, u32, int)` (params provenance for the
    /// D3 `frontend->tfmsize` chase): the row shape above, PLUS
    /// arg1 a pointer at STRUCT `crypto_type` bound to the SAME
    /// first definition the `tfmsize` offset resolves from
    /// (R2-M1: a rival same-named STRUCT refuses), and a `void *`
    /// return (BTF void is id 0 — a `struct crypto_tfm *` return
    /// would hand the chase an already-adjusted address). Args
    /// 2-4 (`type`, `mask`, `node`) are unread by the BPF and
    /// unpinned beyond the arity gate. A drifted shape fails the
    /// params group (fail-soft: rows flow, params omitted), never
    /// the bring-up.
    pub(crate) fn alloc_tfm_node_proto_id(&self) -> Result<u32, BtfError> {
        let name = "crypto_alloc_tfm_node";
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        // Row shape first (identical reasons — the enrichment
        // proof implies the row proof).
        let id = self.alloc_row_proto_id()?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        // arg1: frontend pointer at THE `crypto_type` (the same
        // first definition `member_u32_in` binds `tfmsize`
        // from — id equality is the R2-M1 rival check).
        let ctype_entry = self.find_struct("crypto_type")?;
        let arg1 = read_u32(self.bytes, proto.aux_at + 12, "proto arg1 type")?;
        let frontend = self.rec(self.chase_wrappers(arg1)?)?;
        if frontend.kind != KIND_PTR {
            return Err(bad_proto("arg1 is not a pointer".to_owned()));
        }
        let frontend_id = self.chase_wrappers(frontend.size_or_type)?;
        if frontend_id != ctype_entry {
            return Err(bad_proto(
                "arg1 does not point at STRUCT crypto_type".to_owned(),
            ));
        }
        // Return: the `void *` mem base (tier-2 C2: a bare
        // pointer check would accept a `struct crypto_tfm *`
        // return — an already-adjusted address the `+tfmsize`
        // chase would corrupt. BTF void is always id 0, so the
        // kernel-exact shape is one comparison). The row proof
        // above already established POINTER; only the pointee is
        // new here.
        let ret = proto.size_or_type;
        let rec = self.rec(self.chase_wrappers(ret)?)?;
        if rec.size_or_type != 0 {
            return Err(bad_proto("return is not a void pointer".to_owned()));
        }
        Ok(id)
    }

    /// FUNC id of `name` proven to be a shash shape
    /// `int (struct shash_desc *, u8 *, [unsigned int [, u8 *]])`,
    /// plus the chased STRUCT pointee id: exactly `arity`
    /// arguments (2 for `shash_final`, 3 for `shash_update`, 4 for
    /// the core `shash_digest`/`shash_finup`), arg0 a pointer at
    /// STRUCT `shash_desc` (the SAME name [`Btf::member_offset`]
    /// binds the `tfm` read to — a same-named function over
    /// another request type would misread), arg1 any pointer
    /// (data/out buffer — the BPF never chases it), the
    /// arity-3+ length word a full 32-bit UNSIGNED INT value at
    /// bit offset 0 (the BPF adds the low word as an unsigned
    /// byte count — same rule as the akcipher `slen`/`dlen`
    /// words — so a signed word is drift), the arity-4 out
    /// pointer unchecked (no BPF leg reads it), and the return
    /// EXACTLY a signed 32-bit int ([`Btf::int_return_exact`]).
    pub(crate) fn shash_proto_id(&self, name: &str, arity: u32) -> Result<(u32, u32), BtfError> {
        self.shash_root_proto_id(name, arity, "shash_desc")
    }

    /// [`Btf::shash_proto_id`] for a function whose first argument is a
    /// pointer to the STRUCT `root`.
    fn shash_root_proto_id(
        &self,
        name: &str,
        arity: u32,
        root: &str,
    ) -> Result<(u32, u32), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        if arity != 2 && arity != 3 && arity != 4 {
            return Err(bad_proto(format!(
                "shash validator programmed with arity {arity}, want 2, 3 or 4"
            )));
        }
        let id = self.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: name.to_owned(),
        })?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        if proto.kind != KIND_FUNC_PROTO {
            return Err(bad_proto(format!(
                "FUNC target id {target} is kind {}, not FUNC_PROTO",
                proto.kind
            )));
        }
        if proto.vlen != arity {
            return Err(bad_proto(format!(
                "prototype takes {} arguments, want exactly {arity}",
                proto.vlen
            )));
        }
        let arg0 = read_u32(self.bytes, proto.aux_at + 4, "proto arg0 type")?;
        let desc = self.rec(self.chase_wrappers(arg0)?)?;
        if desc.kind != KIND_PTR {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        let pointee_id = self.chase_wrappers(desc.size_or_type)?;
        let pointee = self.rec(pointee_id)?;
        if pointee.kind != KIND_STRUCT {
            return Err(bad_proto(format!(
                "arg0 points at kind {}, not STRUCT {root}",
                pointee.kind
            )));
        }
        if !self.name_is(pointee, root)? {
            return Err(bad_proto(format!(
                "arg0 points at the wrong STRUCT, not {root}"
            )));
        }
        let arg1 = read_u32(self.bytes, proto.aux_at + 12, "proto arg1 type")?;
        let buf = self.rec(self.chase_wrappers(arg1)?)?;
        if buf.kind != KIND_PTR {
            return Err(bad_proto("arg1 is not a pointer".to_owned()));
        }
        if arity == 3 || arity == 4 {
            let arg2 = read_u32(self.bytes, proto.aux_at + 20, "proto arg2 type")?;
            let len = self.rec(self.chase_wrappers(arg2)?)?;
            if len.kind != KIND_INT {
                return Err(bad_proto(format!(
                    "arg2 length is kind {}, not INT",
                    len.kind
                )));
            }
            if len.size_or_type != 4 {
                return Err(bad_proto(format!(
                    "arg2 length INT is {} bytes, not 4",
                    len.size_or_type
                )));
            }
            let data = read_u32(self.bytes, len.aux_at, "int data")?;
            let (bits, offset) = (data & 0xff, (data >> 16) & 0xff);
            if bits != 32 {
                return Err(bad_proto(format!("arg2 length INT is {bits} bits, not 32")));
            }
            if offset != 0 {
                return Err(bad_proto(format!(
                    "arg2 length INT has bit offset {offset}, not 0"
                )));
            }
            // Twin of the akcipher `slen` rule (tier-2 MINOR): the
            // kernel word is `unsigned int` and the BPF adds the low
            // word as an unsigned byte count — a SIGNED word would
            // charge a negative length as ~4G bytes.
            let encoding = (data >> 24) & 0x0f;
            if encoding != 0 {
                return Err(bad_proto(format!(
                    "arg2 length INT encoding is {encoding:#x}, not exactly UNSIGNED"
                )));
            }
        }
        self.int_return_exact(proto.size_or_type, name)?;
        Ok((id, pointee_id))
    }

    /// FUNC id of an akcipher sync route hook proven against the
    /// shape its fexit program reads: exactly 5 arguments —
    /// `(tfm, src, slen, dst, dlen)` — with `arg0` a pointer at
    /// STRUCT `crypto_akcipher` (the chase root; the R2-M1 bound
    /// check in [`Btf::route_proto_id`] compares this pointee
    /// against the entry def), `arg1`/`arg3` pointers (the BPF
    /// never dereferences the buffers, so their targets stay
    /// unpinned), `arg2`/`arg4` exact 32-bit UNSIGNED length words
    /// at bit offset 0 (the BPF adds the low word as an unsigned
    /// byte count — R2-M2 — so a signed word is drift), and a
    /// signed 32-bit int return ([`Btf::int_return_exact`]).
    /// The `crypto_akcipher.base` link offset is NOT proven here:
    /// the route resolver gates these hooks on the link proof
    /// (`akcipher_base_from_btf` in btf_resolve.rs — tier-2 MAJOR#2
    /// moved it out of the fail-closed aggregate into route scope),
    /// so this validator proves the prototype only.
    pub(crate) fn akcipher_sync_proto_id(&self, name: &str) -> Result<(u32, u32), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: name.to_owned(),
        })?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        if proto.kind != KIND_FUNC_PROTO {
            return Err(bad_proto(format!(
                "FUNC target id {target} is kind {}, not FUNC_PROTO",
                proto.kind
            )));
        }
        if proto.vlen != 5 {
            return Err(bad_proto(format!(
                "prototype takes {} arguments, want exactly 5",
                proto.vlen
            )));
        }
        let arg0 = read_u32(self.bytes, proto.aux_at + 4, "proto arg0 type")?;
        let tfm = self.rec(self.chase_wrappers(arg0)?)?;
        if tfm.kind != KIND_PTR {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        let pointee_id = self.chase_wrappers(tfm.size_or_type)?;
        let pointee = self.rec(pointee_id)?;
        if pointee.kind != KIND_STRUCT {
            return Err(bad_proto(format!(
                "arg0 points at kind {}, not STRUCT crypto_akcipher",
                pointee.kind
            )));
        }
        if !self.name_is(pointee, "crypto_akcipher")? {
            return Err(bad_proto(
                "arg0 points at the wrong STRUCT, not crypto_akcipher".to_owned(),
            ));
        }
        for (idx, what) in [(1u32, "arg1 src"), (3u32, "arg3 dst")] {
            let arg = read_u32(
                self.bytes,
                proto.aux_at + (idx as usize) * 8 + 4,
                "proto buffer arg type",
            )?;
            let buf = self.rec(self.chase_wrappers(arg)?)?;
            if buf.kind != KIND_PTR {
                return Err(bad_proto(format!("{what} is not a pointer")));
            }
        }
        for (idx, what) in [(2u32, "arg2 slen"), (4u32, "arg4 dlen")] {
            let arg = read_u32(
                self.bytes,
                proto.aux_at + (idx as usize) * 8 + 4,
                "proto length arg type",
            )?;
            let len = self.rec(self.chase_wrappers(arg)?)?;
            if len.kind != KIND_INT {
                return Err(bad_proto(format!("{what} is kind {}, not INT", len.kind)));
            }
            if len.size_or_type != 4 {
                return Err(bad_proto(format!(
                    "{what} INT is {} bytes, not 4",
                    len.size_or_type
                )));
            }
            let data = read_u32(self.bytes, len.aux_at, "int data")?;
            let (bits, offset) = (data & 0xff, (data >> 16) & 0xff);
            if bits != 32 {
                return Err(bad_proto(format!("{what} INT is {bits} bits, not 32")));
            }
            if offset != 0 {
                return Err(bad_proto(format!(
                    "{what} INT has bit offset {offset}, not 0"
                )));
            }
            // Tier-2 MINOR: the kernel words are `unsigned int`
            // (encoding 0) and the BPF adds the low word as an
            // unsigned byte count — a SIGNED word would charge a
            // negative length as ~4G bytes.
            let encoding = (data >> 24) & 0x0f;
            if encoding != 0 {
                return Err(bad_proto(format!(
                    "{what} INT encoding is {encoding:#x}, not exactly UNSIGNED"
                )));
            }
        }
        self.int_return_exact(proto.size_or_type, name)?;
        Ok((id, pointee_id))
    }

    /// FUNC id of `crypto_rng_reset` proven against the shape its
    /// fexit program reads (v0.5.0 Issue 5): exactly 3 arguments —
    /// `(tfm, seed, slen)` — with `arg0` a pointer at STRUCT
    /// `crypto_rng` (the chase root; the R2-M1 bound check in
    /// [`Btf::route_proto_id`] compares this pointee against the
    /// entry def), `arg1` a pointer (the seed buffer ADDRESS pins
    /// the register shape; its pointee is NEVER READ — the
    /// validator deliberately blesses no pointee, so no future
    /// reader can mistake validation for a dereference license),
    /// `arg2` an exact 32-bit UNSIGNED word at bit offset 0 (the
    /// BPF adds the low word as an unsigned byte count — R2-M2 —
    /// so a signed word is drift), and a signed 32-bit int
    /// return ([`Btf::int_return_exact`]).
    /// The `crypto_rng.base` link offset is NOT proven here:
    /// the route resolver gates this hook on the link proof
    /// (`rng_base_from_btf` in btf_resolve.rs — the akcipher
    /// tier-2 MAJOR#2 discipline at route scope), so this
    /// validator proves the prototype only.
    pub(crate) fn rng_reset_proto_id(&self, name: &str) -> Result<(u32, u32), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: name.to_owned(),
        })?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        if proto.kind != KIND_FUNC_PROTO {
            return Err(bad_proto(format!(
                "FUNC target id {target} is kind {}, not FUNC_PROTO",
                proto.kind
            )));
        }
        if proto.vlen != 3 {
            return Err(bad_proto(format!(
                "prototype takes {} arguments, want exactly 3",
                proto.vlen
            )));
        }
        let arg0 = read_u32(self.bytes, proto.aux_at + 4, "proto arg0 type")?;
        let tfm = self.rec(self.chase_wrappers(arg0)?)?;
        if tfm.kind != KIND_PTR {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        let pointee_id = self.chase_wrappers(tfm.size_or_type)?;
        let pointee = self.rec(pointee_id)?;
        if pointee.kind != KIND_STRUCT {
            return Err(bad_proto(format!(
                "arg0 points at kind {}, not STRUCT crypto_rng",
                pointee.kind
            )));
        }
        if !self.name_is(pointee, "crypto_rng")? {
            return Err(bad_proto(
                "arg0 points at the wrong STRUCT, not crypto_rng".to_owned(),
            ));
        }
        let arg1 = read_u32(self.bytes, proto.aux_at + 12, "proto seed arg type")?;
        let seed = self.rec(self.chase_wrappers(arg1)?)?;
        if seed.kind != KIND_PTR {
            return Err(bad_proto("arg1 seed is not a pointer".to_owned()));
        }
        let arg2 = read_u32(self.bytes, proto.aux_at + 20, "proto length arg type")?;
        let len = self.rec(self.chase_wrappers(arg2)?)?;
        if len.kind != KIND_INT {
            return Err(bad_proto(format!(
                "arg2 slen is kind {}, not INT",
                len.kind
            )));
        }
        if len.size_or_type != 4 {
            return Err(bad_proto(format!(
                "arg2 slen INT is {} bytes, not 4",
                len.size_or_type
            )));
        }
        let data = read_u32(self.bytes, len.aux_at, "int data")?;
        let (bits, offset) = (data & 0xff, (data >> 16) & 0xff);
        if bits != 32 {
            return Err(bad_proto(format!("arg2 slen INT is {bits} bits, not 32")));
        }
        if offset != 0 {
            return Err(bad_proto(format!(
                "arg2 slen INT has bit offset {offset}, not 0"
            )));
        }
        // Akcipher twin (tier-2 MINOR): the kernel word is
        // `unsigned int` (encoding 0) and the BPF adds the low
        // word as an unsigned byte count — a SIGNED word would
        // charge a negative length as ~4G bytes.
        let encoding = (data >> 24) & 0x0f;
        if encoding != 0 {
            return Err(bad_proto(format!(
                "arg2 slen INT encoding is {encoding:#x}, not exactly UNSIGNED"
            )));
        }
        self.int_return_exact(proto.size_or_type, name)?;
        Ok((id, pointee_id))
    }

    /// FUNC id of the route hook `name` proven against the shape its
    /// fexit program reads (M6): each of the eleven route symbols
    /// dispatches to the validator matching its TRUE kernel
    /// prototype — all four ahash hooks are 1-argument (`int (struct
    /// ahash_request *)`, via [`Btf::lifecycle_proto_id`]: `finup`
    /// finalizes from the request's own scatterlist, it never took
    /// `(data, len)` — the host-BTF partition test pins this;
    /// `update` likewise takes only the request),
    /// `shash_update` is 3-argument (`(desc, data, len)`) and
    /// `shash_final` 2-argument (`(desc, out)`) via
    /// [`Btf::shash_proto_id`], the two akcipher sync
    /// hooks are 5-argument (`(tfm, src, slen, dst, dlen)`) via
    /// [`Btf::akcipher_sync_proto_id`], and `crypto_rng_reset`
    /// is 3-argument (`(tfm, seed, slen)`) via
    /// [`Btf::rng_reset_proto_id`]. A name outside the route table
    /// is a programming error ([`BtfError::BadBtf`]); a
    /// present-but-drifted prototype is [`BtfError::BadPrototype`],
    /// which the route resolver surfaces distinctly from missing
    /// (never silently skipped, never attached). The validated
    /// pointee must also be the bound entry def (R2-M1):
    /// [`BtfError::IncompatibleDefinitions`] on a rival root.
    pub(crate) fn route_proto_id(&self, name: &str) -> Result<u32, BtfError> {
        let (id, pointee, request) = match name {
            "crypto_ahash_init"
            | "crypto_ahash_final"
            | "crypto_ahash_finup"
            | "crypto_ahash_update" => {
                let (id, pointee) = self.lifecycle_proto_id(name, "ahash_request")?;
                (id, pointee, "ahash_request")
            }
            "crypto_shash_tfm_digest" => {
                let (id, pointee) = self.shash_root_proto_id(name, 4, "crypto_shash")?;
                (id, pointee, "crypto_shash")
            }
            "crypto_shash_update" => {
                let (id, pointee) = self.shash_proto_id(name, 3)?;
                (id, pointee, "shash_desc")
            }
            "crypto_shash_final" => {
                let (id, pointee) = self.shash_proto_id(name, 2)?;
                (id, pointee, "shash_desc")
            }
            "crypto_akcipher_sync_encrypt" | "crypto_akcipher_sync_decrypt" => {
                let (id, pointee) = self.akcipher_sync_proto_id(name)?;
                (id, pointee, "crypto_akcipher")
            }
            // v0.5.0 P2: setkey shape (T07.4 `setkey_proto_id` —
            // arg0 frontend identity, arg1 POINTER-SHAPED ONLY
            // (the key buffer address pins the register shape; its
            // pointee is never read, never blessed), arg2 the
            // scalar length, signed-int errno return). The R2-M1
            // root check below binds each frontend to THE bound
            // entry (rival same-named defs refuse).
            "crypto_skcipher_setkey" => {
                let (id, pointee) = self.setkey_proto_id(name, "crypto_skcipher")?;
                (id, pointee, "crypto_skcipher")
            }
            "crypto_aead_setkey" => {
                let (id, pointee) = self.setkey_proto_id(name, "crypto_aead")?;
                (id, pointee, "crypto_aead")
            }
            "crypto_shash_setkey" => {
                let (id, pointee) = self.setkey_proto_id(name, "crypto_shash")?;
                (id, pointee, "crypto_shash")
            }
            "crypto_ahash_setkey" => {
                let (id, pointee) = self.setkey_proto_id(name, "crypto_ahash")?;
                (id, pointee, "crypto_ahash")
            }
            // v0.5.0 Issue 5: RNG reseed shape (3-arg
            // `rng_reset_proto_id` — arg0 frontend identity,
            // arg1 POINTER-SHAPED ONLY (the seed buffer address
            // pins the register shape; its pointee is never
            // read, never blessed), arg2 the scalar length,
            // signed-int errno return). The R2-M1 root check
            // below binds the frontend to THE bound entry (rival
            // same-named defs refuse).
            "crypto_rng_reset" => {
                let (id, pointee) = self.rng_reset_proto_id(name)?;
                (id, pointee, "crypto_rng")
            }
            _ => {
                return Err(bad(format!(
                    "route validator programmed with non-route symbol {name}"
                )));
            }
        };
        // R2-M1 (T07-R4-N2 for routes): the pointee id is NOT
        // discarded — the prototype's STRUCT root must be the SAME
        // bound entry id the KCFG offsets resolver binds (a
        // same-named rival def with another layout refuses as
        // `IncompatibleDefinitions`, which the route resolver lands
        // in `incompatible`, never `missing`).
        let entry = self.find_struct(request)?;
        if pointee != entry {
            return Err(BtfError::IncompatibleDefinitions {
                type_name: request.to_owned(),
                entry_id: entry,
                linked_id: pointee,
                via: format!("{name}.arg0"),
            });
        }
        self.single_word_fexit_args(id, name)?;
        Ok(id)
    }

    /// FUNC id of a CORE api-returns hook proven against the shape
    /// its fexit program reads (D4.1: the same per-hook discipline
    /// as [`Btf::route_proto_id`] — presence alone no longer
    /// admits a core point). Dispatch over `KCRYPTO_SYMBOLS`:
    /// op hooks prove one request-pointer arg + the exact signed
    /// 32-bit int return ([`Btf::lifecycle_proto_id`]), shash
    /// hooks prove the desc/data/len/out shape
    /// ([`Btf::shash_proto_id`] arity 4 — arg3 unread by BPF),
    /// alloc proves the row reads
    /// ([`Btf::alloc_row_proto_id`]), destroy proves the
    /// `(mem, tfm)` pointers + void return
    /// ([`Btf::destroy_proto_id`]). The R2-M1 bound-root check
    /// compares each pointee against the entry def the offsets
    /// resolver binds (a same-named rival def refuses as
    /// `IncompatibleDefinitions`, never `missing`). Alloc has no
    /// request pointee (its row proof returns the id only), so
    /// no root check applies there.
    pub(crate) fn core_proto_id(&self, name: &str) -> Result<u32, BtfError> {
        let bad = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        // (prover pointee, request STRUCT bound by the offsets
        // resolver, proven arg index for the `via` reason);
        // `None` for alloc (no pointee to bind). Every prover
        // reads its pointee from arg0 except destroy, whose tfm
        // is arg1 (tier-1 round-13 S-MINOR-2: the old reason
        // misnamed destroy's arg).
        let (id, bound): (u32, Option<(u32, &str, u32)>) = match name {
            "crypto_alloc_tfm_node" => (self.alloc_row_proto_id()?, None),
            "crypto_destroy_tfm" => {
                let (id, pointee) = self.destroy_proto_id(name)?;
                (id, Some((pointee, "crypto_tfm", 1)))
            }
            "crypto_skcipher_encrypt" | "crypto_skcipher_decrypt" => {
                let (id, pointee) = self.lifecycle_proto_id(name, "skcipher_request")?;
                (id, Some((pointee, "skcipher_request", 0)))
            }
            "crypto_aead_encrypt" | "crypto_aead_decrypt" => {
                let (id, pointee) = self.lifecycle_proto_id(name, "aead_request")?;
                (id, Some((pointee, "aead_request", 0)))
            }
            "crypto_ahash_digest" => {
                let (id, pointee) = self.lifecycle_proto_id(name, "ahash_request")?;
                (id, Some((pointee, "ahash_request", 0)))
            }
            "crypto_shash_digest" | "crypto_shash_finup" => {
                let (id, pointee) = self.shash_proto_id(name, 4)?;
                (id, Some((pointee, "shash_desc", 0)))
            }
            _ => {
                return Err(bad(format!(
                    "core validator programmed with non-core symbol {name}"
                )));
            }
        };
        if let Some((pointee, request, arg)) = bound {
            let entry = self.find_struct(request)?;
            if pointee != entry {
                return Err(BtfError::IncompatibleDefinitions {
                    type_name: request.to_owned(),
                    entry_id: entry,
                    linked_id: pointee,
                    via: format!("{name}.arg{arg}"),
                });
            }
        }
        if name != "crypto_destroy_tfm" {
            self.single_word_fexit_args(id, name)?;
        }
        Ok(id)
    }

    /// The aggregate fexit result follows the traced arguments in the kernel
    /// trampoline context. A count of arguments alone is not a count of ABI
    /// slots: a by-value aggregate can occupy multiple words. All selected
    /// production prototypes have only pointers and small integer words. Refuse
    /// an unproved prototype rather than interpreting an argument as a return.
    /// This also checks tail parameters that the sensor otherwise never reads.
    fn single_word_fexit_args(&self, id: u32, name: &str) -> Result<(), BtfError> {
        let proto = self.rec(self.rec(id)?.size_or_type)?;
        for i in 0..proto.vlen as usize {
            let ty = read_u32(self.bytes, proto.aux_at + i * 8 + 4, "fexit argument type")?;
            if ty != 0 {
                let rec = self.rec(self.chase_wrappers(ty)?)?;
                if rec.kind == KIND_PTR
                    || (matches!(rec.kind, KIND_INT | KIND_ENUM | KIND_ENUM64)
                        && matches!(rec.size_or_type, 1 | 2 | 4 | 8))
                {
                    continue;
                }
            }
            return Err(BtfError::BadPrototype {
                name: name.to_owned(),
                reason: format!("argument {i} has no proven single-word fexit slot"),
            });
        }
        Ok(())
    }

    /// Prove the FUNC_PROTO return at `ret` is EXACTLY a SIGNED
    /// 32-bit INT (the T07.4 errno gate): nonzero type id, INT
    /// kind, 4 bytes, 32 bits, zero bit offset, and encoding
    /// exactly SIGNED — same refusal discipline as
    /// [`Btf::lifecycle_proto_id`]'s inline gate (a sign, width,
    /// or encoding change would invert errno reads).
    fn int_return_exact(&self, ret: u32, name: &str) -> Result<(), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        if ret == 0 {
            return Err(bad_proto("return is VOID, not a 32-bit int".to_owned()));
        }
        let rec = self.rec(self.chase_wrappers(ret)?)?;
        if rec.kind != KIND_INT {
            return Err(bad_proto("return is not an INT".to_owned()));
        }
        if rec.size_or_type != 4 {
            return Err(bad_proto(format!(
                "return INT is {} bytes, not 4",
                rec.size_or_type
            )));
        }
        let data = read_u32(self.bytes, rec.aux_at, "int data")?;
        let (bits, offset, encoding) = (data & 0xff, (data >> 16) & 0xff, (data >> 24) & 0x0f);
        if bits != 32 {
            return Err(bad_proto(format!("return INT is {bits} bits, not 32")));
        }
        if offset != 0 {
            return Err(bad_proto(format!(
                "return INT has bit offset {offset}, not 0"
            )));
        }
        if encoding != 0x01 {
            return Err(bad_proto(format!(
                "return INT encoding is {encoding:#x}, not exactly SIGNED"
            )));
        }
        Ok(())
    }

    /// Prove the INT `id` carries a full 32-bit VALUE at bit
    /// offset 0 (T07-R2-01: the BPF reads exactly one u32 there — a
    /// 4-byte container holding a shifted/narrower value would
    /// misread, so the encoding must prove VALUE width, not just
    /// storage width). Encoding (signed/unsigned/char/bool) stays
    /// unpinned: the read compares/copies the raw u32, whose bits
    /// don't depend on it. (Errno returns keep their own SIGNED
    /// pin in [`Btf::int_return_exact`] — a sign change would
    /// invert error reads.)
    fn int_value_exact(&self, id: u32, what: &str) -> Result<(), BtfError> {
        self.int_value_bits(id, 32, what)
    }

    /// Prove the INT `id` carries a full `want`-bit VALUE at bit
    /// offset 0 (T07-R3-06: the byte-array element proof shares
    /// the counter's VALUE-width rule — an 8-bit want pins the
    /// driver-name char the BPF copies byte-wise).
    fn int_value_bits(&self, id: u32, want: u32, what: &str) -> Result<(), BtfError> {
        let rec = self.rec(self.chase_wrappers(id)?)?;
        if rec.kind != KIND_INT {
            return Err(bad(format!("{what} is kind {}, not INT", rec.kind)));
        }
        // T07-R4-02: exact byte-size comparison — the old
        // `size * 8` multiplication wrapped on malformed sizes
        // (fail-open pass in release, panic in debug/test).
        if rec.size_or_type != want / 8 {
            return Err(bad(format!(
                "{what} INT is {} bytes, not {}",
                rec.size_or_type,
                want / 8
            )));
        }
        let data = read_u32(self.bytes, rec.aux_at, "int data")?;
        let (bits, offset) = (data & 0xff, (data >> 16) & 0xff);
        if bits != want {
            return Err(bad(format!("{what} INT is {bits} bits, not {want}")));
        }
        if offset != 0 {
            return Err(bad(format!("{what} INT has bit offset {offset}, not 0")));
        }
        Ok(())
    }

    /// Prove the FUNC_PROTO argument at `at` is a 4-byte INT (the
    /// T07.4 length gate): scalar length words travel as unshifted
    /// `u32` copies — the width pins, the signedness does not (a
    /// wider scalar would truncate, a non-scalar would misread).
    /// (T07-R2-01: same VALUE-width proof as the counter — a
    /// shifted/narrow encoding in 4-byte storage would misread
    /// the length exactly like the counter.)
    fn int_arg_4(&self, at: usize, arg: &str, name: &str) -> Result<(), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = read_u32(self.bytes, at, "proto arg type")?;
        let rec = self.rec(self.chase_wrappers(id)?)?;
        if rec.kind != KIND_INT {
            return Err(bad_proto(format!("{arg} is not an INT")));
        }
        if rec.size_or_type != 4 {
            return Err(bad_proto(format!(
                "{arg} INT is {} bytes, not 4",
                rec.size_or_type
            )));
        }
        let data = read_u32(self.bytes, rec.aux_at, "int data")?;
        let (bits, offset) = (data & 0xff, (data >> 16) & 0xff);
        if bits != 32 {
            return Err(bad_proto(format!("{arg} INT is {bits} bits, not 32")));
        }
        if offset != 0 {
            return Err(bad_proto(format!(
                "{arg} INT has bit offset {offset}, not 0"
            )));
        }
        Ok(())
    }

    /// FUNC id of `name` proven to be the setkey shape
    /// `int (<frontend> *, const u8 *, unsigned int)` (T07.4),
    /// plus the chased STRUCT pointee id:
    /// exactly three arguments, arg0 a pointer (after qualifier
    /// chase) at STRUCT `frontend` (the joined transform identity
    /// — a pointer to any other type keys the epoch on a
    /// stranger's address), arg1 a pointer (the key buffer
    /// ADDRESS pins the register shape; its pointee is NEVER
    /// READ — the validator deliberately blesses no pointee, so
    /// no future reader can mistake validation for a dereference
    /// license), arg2 a 4-byte INT (the key length), and a SIGNED
    /// 32-bit INT return (the errno). Corrupt images stay
    /// [`BtfError::BadBtf`]; well-formed but incompatible
    /// prototypes are [`BtfError::BadPrototype`].
    pub(crate) fn setkey_proto_id(
        &self,
        name: &str,
        frontend: &str,
    ) -> Result<(u32, u32), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: name.to_owned(),
        })?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        if proto.kind != KIND_FUNC_PROTO {
            return Err(bad_proto(format!(
                "FUNC target id {target} is kind {}, not FUNC_PROTO",
                proto.kind
            )));
        }
        if proto.vlen != 3 {
            return Err(bad_proto(format!(
                "prototype takes {} arguments, want exactly 3",
                proto.vlen
            )));
        }
        let arg0 = read_u32(self.bytes, proto.aux_at + 4, "proto arg0 type")?;
        let ptr = self.rec(self.chase_wrappers(arg0)?)?;
        if ptr.kind != KIND_PTR {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        let pointee_id = self.chase_wrappers(ptr.size_or_type)?;
        let pointee = self.rec(pointee_id)?;
        if pointee.kind != KIND_STRUCT {
            return Err(bad_proto(format!(
                "arg0 points at kind {}, not STRUCT {frontend}",
                pointee.kind
            )));
        }
        if !self.name_is(pointee, frontend)? {
            return Err(bad_proto(format!(
                "arg0 points at the wrong STRUCT, not {frontend}"
            )));
        }
        let arg1 = read_u32(self.bytes, proto.aux_at + 12, "proto arg1 type")?;
        let key = self.rec(self.chase_wrappers(arg1)?)?;
        if key.kind != KIND_PTR {
            return Err(bad_proto("arg1 is not a pointer".to_owned()));
        }
        self.int_arg_4(proto.aux_at + 20, "arg2", name)?;
        self.int_return_exact(proto.size_or_type, name)?;
        Ok((id, pointee_id))
    }

    /// FUNC id of `name` proven to be the setauthsize shape
    /// `int (struct crypto_aead *, unsigned int)` (T07.4), plus the
    /// chased STRUCT pointee id: exactly
    /// two arguments, arg0 a pointer at STRUCT `crypto_aead` (the
    /// joined transform identity), arg1 a 4-byte INT (the authsize),
    /// and a SIGNED 32-bit INT return (the errno). Same
    /// refuse-on-drift discipline as [`Btf::setkey_proto_id`].
    pub(crate) fn setauthsize_proto_id(&self, name: &str) -> Result<(u32, u32), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self.func_id(name)?.ok_or_else(|| BtfError::MissingFunc {
            name: name.to_owned(),
        })?;
        let target = self.rec(id)?.size_or_type;
        let proto = self.rec(target)?;
        if proto.kind != KIND_FUNC_PROTO {
            return Err(bad_proto(format!(
                "FUNC target id {target} is kind {}, not FUNC_PROTO",
                proto.kind
            )));
        }
        if proto.vlen != 2 {
            return Err(bad_proto(format!(
                "prototype takes {} arguments, want exactly 2",
                proto.vlen
            )));
        }
        let arg0 = read_u32(self.bytes, proto.aux_at + 4, "proto arg0 type")?;
        let ptr = self.rec(self.chase_wrappers(arg0)?)?;
        if ptr.kind != KIND_PTR {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        let pointee_id = self.chase_wrappers(ptr.size_or_type)?;
        let pointee = self.rec(pointee_id)?;
        if pointee.kind != KIND_STRUCT {
            return Err(bad_proto(format!(
                "arg0 points at kind {}, not STRUCT crypto_aead",
                pointee.kind
            )));
        }
        if !self.name_is(pointee, "crypto_aead")? {
            return Err(bad_proto(
                "arg0 points at the wrong STRUCT, not crypto_aead".to_owned(),
            ));
        }
        self.int_arg_4(proto.aux_at + 12, "arg1", name)?;
        self.int_return_exact(proto.size_or_type, name)?;
        Ok((id, pointee_id))
    }

    /// Byte offset of `member` in struct/union `type_name`, descending
    /// into anonymous members (offsets add). TYPEDEF names resolve to
    /// their struct; anything else is missing, never guessed.
    pub(crate) fn member_offset(&self, type_name: &str, member: &str) -> Result<u32, BtfError> {
        self.member_typed(type_name, member).map(|(off, _)| off)
    }

    /// Every named member of struct/union `type_name` in BTF order,
    /// descending into anonymous members (v0.5.0 Phase 1 spike survey
    /// seam: the P5/P6 verdicts prove linkage ABSENCE — a member hiding
    /// inside an anonymous carrier must still be listed, or the absence
    /// proof is unsound). Same guards as the offset search: TYPEDEF
    /// names resolve, cycles and over-deep descents are
    /// [`BtfError::TraversalIncomplete`](crate::btf_resolve::BtfError)
    /// (never a truncated list), and a genuinely absent name is
    /// `MissingType`. Names are borrowed strtab slices; bitfields are
    /// listed (presence, not readability, is the question here).
    pub(crate) fn member_names(&self, type_name: &str) -> Result<Vec<&str>, BtfError> {
        let id = self.find_struct(type_name)?;
        let mut out = Vec::new();
        let mut path = [0u32; DESCENT_CAP + 1];
        self.member_names_at(id, type_name, 0, &mut path, &mut out)?;
        Ok(out)
    }

    /// Recursive worker for [`Btf::member_names`]: list the named
    /// members of aggregate `id`, recursing into anonymous carriers.
    fn member_names_at<'s>(
        &'s self,
        id: u32,
        sought: &str,
        depth: usize,
        path: &mut [u32; DESCENT_CAP + 1],
        out: &mut Vec<&'s str>,
    ) -> Result<(), BtfError> {
        if path[..depth].contains(&id) {
            return Err(BtfError::TraversalIncomplete {
                sought: sought.to_owned(),
                detail: format!("anonymous member listing cycles at type id {id}"),
            });
        }
        if depth > DESCENT_CAP {
            return Err(BtfError::TraversalIncomplete {
                sought: sought.to_owned(),
                detail: format!("anonymous member listing exceeds {DESCENT_CAP} levels"),
            });
        }
        path[depth] = id;
        let rec = self.rec(id)?;
        if !matches!(rec.kind, KIND_STRUCT | KIND_UNION) {
            return Ok(());
        }
        for m in 0..rec.vlen as usize {
            let at = rec.aux_at + m * 12;
            let name_off = read_u32(self.bytes, at, "member name_off")?;
            let mtype = read_u32(self.bytes, at + 4, "member type")?;
            if name_off != 0 {
                // Corrupt string refs fail closed (a skipped name
                // could hide the member an absence proof must see).
                let name = self.str_at(name_off)?;
                let name = core::str::from_utf8(name)
                    .map_err(|_| bad(format!("member name at {at:#x} is not UTF-8")))?;
                out.push(name);
                continue;
            }
            if mtype != 0
                && let Some(tid) = self.anon_target(mtype, sought)?
            {
                self.member_names_at(tid, sought, depth + 1, path, out)?;
            }
        }
        Ok(())
    }

    /// Byte offset AND leaf type id of `member` in struct/union
    /// `type_name` (D3: offsets alone don't prove the dereference
    /// contract — the shape validators below chase the type id to
    /// prove pointer targets, embedded bases, name-array extents,
    /// and counter widths before any BPF read trusts the offset).
    pub(crate) fn member_typed(
        &self,
        type_name: &str,
        member: &str,
    ) -> Result<(u32, u32), BtfError> {
        let root = self.find_struct(type_name)?;
        self.member_typed_in(root, type_name, member)
    }

    /// Id-rooted member lookup core (T07-R3-09): `root` is an
    /// already-bound STRUCT/UNION id (from [`Btf::find_struct`] or a
    /// verified chase), so repeated consultations of one name cannot
    /// drift across duplicate BTF definitions. `type_name` is the
    /// bound name — carried for error context only, never re-looked-up.
    pub(crate) fn member_typed_in(
        &self,
        root: u32,
        type_name: &str,
        member: &str,
    ) -> Result<(u32, u32), BtfError> {
        let mut path = [0u32; DESCENT_CAP + 1];
        self.member_at(root, member, 0, &mut path)?
            .ok_or_else(|| BtfError::MissingMember {
                type_name: type_name.to_owned(),
                member: member.to_owned(),
            })
    }

    /// Offset AND chased pointee STRUCT id of `member` of the
    /// already-bound STRUCT/UNION `root` (T07-R3-09: the resolver binds
    /// each entry name ONCE via [`Btf::find_struct`] and threads the id
    /// — re-resolving the name per member would mix offsets across
    /// duplicate BTF definitions; `type_name` rides along for error
    /// context only). The member must prove a pointer at STRUCT/UNION
    /// `pointee` (wrappers chased on both sides): the BPF chase may
    /// dereference it and read the pointee at further resolved
    /// offsets. Anything else (non-pointer, wrong pointee, missing)
    /// refuses — a valid offset with a lying type would mis-chase.
    /// The 8-byte pointer read must sit inside the parent (R4
    /// containment — the BPF target is 64-bit, pointers read u64).
    pub(crate) fn member_ptr_target_in(
        &self,
        root: u32,
        type_name: &str,
        member: &str,
        pointee: &str,
    ) -> Result<(u32, u32), BtfError> {
        let (off, mtype) = self.member_typed_in(root, type_name, member)?;
        let ptr = self.rec(self.chase_wrappers(mtype)?)?;
        if ptr.kind != KIND_PTR {
            return Err(bad(format!(
                "{type_name}.{member} is kind {}, not a pointer",
                ptr.kind
            )));
        }
        let target_id = self.chase_wrappers(ptr.size_or_type)?;
        let target = self.rec(target_id)?;
        if !matches!(target.kind, KIND_STRUCT | KIND_UNION) {
            return Err(bad(format!(
                "{type_name}.{member} points at kind {}, not STRUCT {pointee}",
                target.kind
            )));
        }
        if !self.name_is(target, pointee)? {
            return Err(bad(format!(
                "{type_name}.{member} points at the wrong STRUCT, not {pointee}"
            )));
        }
        self.check_contained_in(root, type_name, off, 8)?;
        Ok((off, target_id))
    }

    /// Offset AND chased embedded STRUCT id of `member` of the
    /// already-bound STRUCT/UNION `root` (T07-R3-09: ids thread from a
    /// single [`Btf::find_struct`] bind per entry name — `type_name`
    /// rides along for error context only). The member must prove an
    /// embedded STRUCT/UNION `name` (wrappers chased): the BPF may add
    /// further member offsets to it directly (no dereference). A
    /// pointer, scalar, or wrong-typed aggregate refuses — adding into
    /// a pointer would read the pointer's bytes as a struct. The whole
    /// embedded extent must sit inside the parent (R4 containment —
    /// further offsets add into it) and must be NONEMPTY (T07-R2-02:
    /// adding offsets into a zero-size embedded struct reads past its
    /// proven extent).
    pub(crate) fn member_embedded_target_in(
        &self,
        root: u32,
        type_name: &str,
        member: &str,
        name: &str,
    ) -> Result<(u32, u32), BtfError> {
        let (off, mtype) = self.member_typed_in(root, type_name, member)?;
        let inner_id = self.chase_wrappers(mtype)?;
        let inner = self.rec(inner_id)?;
        if !matches!(inner.kind, KIND_STRUCT | KIND_UNION) {
            return Err(bad(format!(
                "{type_name}.{member} is kind {}, not embedded STRUCT {name}",
                inner.kind
            )));
        }
        if !self.name_is(inner, name)? {
            return Err(bad(format!(
                "{type_name}.{member} embeds the wrong STRUCT, not {name}"
            )));
        }
        if inner.size_or_type == 0 {
            return Err(bad(format!(
                "{type_name}.{member} embeds an empty STRUCT {name} — no extent to add into"
            )));
        }
        self.check_contained_in(root, type_name, off, inner.size_or_type)?;
        Ok((off, inner_id))
    }

    /// Offset AND element count of `member` of the already-bound
    /// STRUCT/UNION `root`, proven to be an ARRAY of 8-bit
    /// zero-offset chars (R3-M1: the aggregate name-window proofs
    /// need the exact array extents — a min-bytes bound alone
    /// cannot prove adjacency or window coverage (measured 128/128
    /// on 5.14/6.12/7.3/7.4; the floor still accepts a 64/64
    /// layout, which covers the window exactly)).
    pub(crate) fn member_array_len_in(
        &self,
        root: u32,
        type_name: &str,
        member: &str,
    ) -> Result<(u32, u32), BtfError> {
        let (off, mtype) = self.member_typed_in(root, type_name, member)?;
        let arr = self.rec(self.chase_wrappers(mtype)?)?;
        if arr.kind != KIND_ARRAY {
            return Err(bad(format!(
                "{type_name}.{member} is kind {}, not a byte ARRAY",
                arr.kind
            )));
        }
        let (elem, nelems) = self.array_shape(arr)?;
        self.int_value_bits(elem, 8, &format!("{type_name}.{member} array element"))?;
        Ok((off, nelems))
    }

    /// Offset of `member` of the already-bound STRUCT/UNION `root`
    /// (T07-R3-09: ids thread from a single [`Btf::find_struct`] bind
    /// per entry name — `type_name` rides along for error context
    /// only), proven to be a byte array of at least `min_len` bytes
    /// (ARRAY of 1-byte INT, `nelems` covering the BPF copy bound):
    /// the bounded string copy may fill `min_len` bytes from it.
    /// Shorter arrays refuse — copying past the member would read the
    /// next field as name bytes. The copied extent must also sit
    /// inside the parent (R4 containment).
    pub(crate) fn member_bytes_in(
        &self,
        root: u32,
        type_name: &str,
        member: &str,
        min_len: u32,
    ) -> Result<u32, BtfError> {
        let (off, mtype) = self.member_typed_in(root, type_name, member)?;
        let arr = self.rec(self.chase_wrappers(mtype)?)?;
        if arr.kind != KIND_ARRAY {
            return Err(bad(format!(
                "{type_name}.{member} is kind {}, not a byte ARRAY",
                arr.kind
            )));
        }
        let (elem, nelems) = self.array_shape(arr)?;
        // T07-R3-06: the element must prove an 8-bit zero-offset
        // VALUE, not just 1-byte storage — a 4-bit value in a
        // 1-byte container would copy a lying char.
        self.int_value_bits(elem, 8, &format!("{type_name}.{member} array element"))?;
        if nelems < min_len {
            return Err(bad(format!(
                "{type_name}.{member} array holds {nelems} bytes, fewer than {min_len}"
            )));
        }
        self.check_contained_in(root, type_name, off, min_len)?;
        Ok(off)
    }

    /// Offset of `member` of the already-bound STRUCT/UNION `root`
    /// (T07-R3-09: ids thread from a single [`Btf::find_struct`] bind
    /// per entry name — `type_name` rides along for error context
    /// only), proven to carry the counter value in its FIRST 4 bytes
    /// (R4: the BPF reads exactly one u32 there and the tracker treats
    /// 1 as final-free proof, so the shape must prove the VALUE, not
    /// just the width). Accepted: an INT of EXACTLY 4 bytes with a full
    /// 32-bit zero-offset encoding (T07-R2-01: storage width alone
    /// proves nothing — a 4-byte container with a shifted/narrow value
    /// misreads), or a 4-byte STRUCT/UNION with a proven 4-byte INT
    /// word at byte 0 (the `refcount_t`/`atomic_t` shape — the whole
    /// wrapper IS the one counter word). Refused: wider INTs (a 64-bit
    /// `0x1_0000_0001` reads a lying low word), narrowed/shifted
    /// encodings, multi-word wrappers (a marker before the counter
    /// reads the marker — size ≠ 4 proves nothing about word 0's
    /// meaning), pointers, and narrower shapes. The 4-byte read
    /// must also sit inside the parent (`off + 4 ≤ parent size` —
    /// containment, same as every lifecycle read).
    pub(crate) fn member_counter_in(
        &self,
        root: u32,
        type_name: &str,
        member: &str,
    ) -> Result<u32, BtfError> {
        let (off, mtype) = self.member_typed_in(root, type_name, member)?;
        let target = self.chase_wrappers(mtype)?;
        let rec = self.rec(target)?;
        let is_counter = match rec.kind {
            KIND_INT => {
                self.int_value_exact(target, &format!("{type_name}.{member}"))?;
                true
            }
            KIND_STRUCT | KIND_UNION => {
                rec.size_or_type == 4 && self.counter_word_at_zero(target, 0)?
            }
            _ => false,
        };
        if !is_counter {
            return Err(bad(format!(
                "{type_name}.{member} is kind {} size {}, not a first-word 4-byte counter",
                rec.kind, rec.size_or_type
            )));
        }
        self.check_contained_in(root, type_name, off, 4)?;
        Ok(off)
    }

    /// Byte offset of an EXACT unsigned 32-bit scalar member
    /// (tier-2 C3): the leaf (after qualifier chase — `typedef` /
    /// `const` stay transparent, like every other validator) must
    /// be KIND_INT, 4 bytes, 32 value bits at bit offset 0, and
    /// encoding exactly UNSIGNED (the shash/akcipher length-word
    /// rule — a SIGNED `-1` would read as a ~4G displacement).
    /// Unlike [`Btf::member_counter_in`], 4-byte STRUCT/UNION
    /// wrappers do NOT qualify: the consumer adds this VALUE, so
    /// only a scalar leaf proves. Contained in the parent, like
    /// the counter.
    pub(crate) fn member_u32_in(
        &self,
        root: u32,
        type_name: &str,
        member: &str,
    ) -> Result<u32, BtfError> {
        let (off, mtype) = self.member_typed_in(root, type_name, member)?;
        let target = self.chase_wrappers(mtype)?;
        let rec = self.rec(target)?;
        if rec.kind != KIND_INT {
            return Err(bad(format!(
                "{type_name}.{member} is kind {}, not INT",
                rec.kind
            )));
        }
        self.int_value_exact(target, &format!("{type_name}.{member}"))?;
        let data = read_u32(self.bytes, rec.aux_at, "int data")?;
        let encoding = (data >> 24) & 0x0f;
        if encoding != 0 {
            return Err(bad(format!(
                "{type_name}.{member} INT encoding is {encoding:#x}, not exactly UNSIGNED"
            )));
        }
        self.check_contained_in(root, type_name, off, 4)?;
        Ok(off)
    }

    /// True when struct/union `id` carries a 4-byte INT word at byte
    /// 0 (R4 counter-leaf proof: some member sits at byte offset 0
    /// with a proven 4-byte INT leaf — a leading marker or a wider
    /// counter leaves no such word; T07-R2-01: the leaf INT must
    /// prove VALUE width too — a shifted/narrow encoding in
    /// 4-byte storage refuses, never qualifies by size alone).
    /// One nesting level descends (the real `refcount_t {
    /// atomic_t refs; }` → `atomic_t { int counter; }` chain —
    /// each wrapper must itself be exactly 4 bytes, so a marker
    /// beside the nested counter still refuses). T07-R4-N1:
    /// EVERY view overlapping word 0 must prove — a bitfield /
    /// misaligned / shifted view starting inside [0,32) fails the
    /// word (union alias or crowded struct: the word is
    /// ambiguous), so a full-width alias can never launder an
    /// unproven overlapping sibling and member order never
    /// decides. T07-R3-08: EVERY byte-aligned word-0 view must
    /// prove — overlapping union views are unanimous.
    /// T07-R5-01: a zero-type (VOID) view overlapping word 0
    /// proves nothing and fails the word (no silent skip).
    fn counter_word_at_zero(&self, id: u32, depth: usize) -> Result<bool, BtfError> {
        if depth > 2 {
            return Ok(false);
        }
        let rec = self.rec(id)?;
        if !matches!(rec.kind, KIND_STRUCT | KIND_UNION) {
            return Ok(false);
        }
        let mut proved_any = false;
        for m in 0..rec.vlen as usize {
            let at = rec.aux_at + m * 12;
            let mtype = read_u32(self.bytes, at + 4, "counter member type")?;
            let raw = read_u32(self.bytes, at + 8, "counter member offset")?;
            let bits = if rec.kind_flag {
                raw & 0x00ff_ffff
            } else {
                raw
            };
            if mtype == 0 {
                // T07-R5-01: a zero-type (VOID) member overlapping
                // word 0 fails the word — the id carries no proof,
                // so an overlapping VOID view is an unproven
                // overlapping sibling exactly like N1 (skipping it
                // would let a full-width alias launder it and dodge
                // the wrapper-chase VOID refusal). Only VOID views
                // fully past [0,32) stay skipped (genuinely
                // different words).
                if bits < 32 {
                    return Ok(false);
                }
                continue;
            }
            let bitfield = rec.kind_flag && raw >> 24 != 0;
            if bitfield || !bits.is_multiple_of(8) || bits / 8 != 0 {
                // T07-R4-N1: a view starting inside word 0 overlaps
                // it — an overlapping view that cannot prove the word
                // (bitfield, sub-byte, or shifted member offset) makes
                // word 0 ambiguous (union alias or crowded struct), so
                // the word does NOT qualify. Only views fully past
                // [0,32) are genuinely different words and stay skipped.
                if bits < 32 {
                    return Ok(false);
                }
                continue;
            }
            let target = self.chase_wrappers(mtype)?;
            let leaf = self.rec(target)?;
            if leaf.kind == KIND_INT {
                // Fail fast (never skip-and-continue): word 0 names
                // an INT, so the wrapper's counter claim stands or
                // falls on THIS leaf's encoding — a malformed leaf
                // must refuse the wrapper, not fall through to a
                // sibling that happens to sit at 0 (union overlap).
                self.int_value_exact(target, "counter leaf")?;
                proved_any = true;
                continue;
            }
            if matches!(leaf.kind, KIND_STRUCT | KIND_UNION)
                && leaf.size_or_type == 4
                && self.counter_word_at_zero(target, depth + 1)?
            {
                proved_any = true;
                continue;
            }
            // An at-0 view that proves nothing makes word 0
            // ambiguous (union overlap with an unproven sibling,
            // or a non-counter aggregate at 0): the word does NOT
            // qualify, regardless of what other views prove.
            return Ok(false);
        }
        Ok(proved_any)
    }

    /// Byte extent of the member TYPE `id` (T07-R2-02: per-level
    /// containment needs each member's storage — fixed sizes
    /// chase through wrappers; arrays multiply out (depth-capped:
    /// corrupt self-nesting refuses); anything else is malformed
    /// BTF, never guessed. Pointers read u64 (the 64-bit BPF
    /// target — same width the pointer proof checks).
    fn type_extent(&self, id: u32) -> Result<u32, BtfError> {
        self.type_extent_at(id, 0)
    }

    /// Depth-capped worker behind [`Btf::type_extent`].
    fn type_extent_at(&self, id: u32, depth: usize) -> Result<u32, BtfError> {
        if depth > DESCENT_CAP {
            return Err(bad("member type nesting exceeds the descent cap".to_owned()));
        }
        let rec = self.rec(self.chase_wrappers(id)?)?;
        match rec.kind {
            KIND_INT | KIND_STRUCT | KIND_UNION | KIND_ENUM | KIND_ENUM64 | KIND_FLOAT => {
                Ok(rec.size_or_type)
            }
            KIND_PTR => Ok(8),
            KIND_ARRAY => {
                let (elem, nelems) = self.array_shape(rec)?;
                let elem_extent = self.type_extent_at(elem, depth + 1)?;
                nelems
                    .checked_mul(elem_extent)
                    .ok_or_else(|| bad(format!("array {nelems} x {elem_extent} bytes overflows")))
            }
            _ => Err(bad(format!(
                "member type id {id} is kind {}, not sized storage",
                rec.kind
            ))),
        }
    }

    /// Containment (R4): the `width`-byte BPF read at root-relative
    /// `off` must sit inside the parent struct/union (a member
    /// offset past the parent's size — corrupt or drifted BTF —
    /// refuses instead of reading the next object as the member).
    /// The parent extent comes from the bound `root` id (T07-R3-09),
    /// never a re-looked-up name.
    /// Prove the `[off, off + width)` read window sits inside the
    /// already-bound STRUCT/UNION `root` (R6-m1: the aggregate
    /// driver-name copy window needs this directly — its bounded
    /// `min(drv_len, 128)` read starts at `cra_driver_name`).
    pub(crate) fn check_contained_in(
        &self,
        root: u32,
        type_name: &str,
        off: u32,
        width: u32,
    ) -> Result<(), BtfError> {
        let size = self.rec(root)?.size_or_type;
        let end = off
            .checked_add(width)
            .ok_or_else(|| bad(format!("{type_name} read offset {off} + {width} overflows")))?;
        if end > size {
            return Err(bad(format!(
                "{type_name} read [{off}..{end}) escapes the {size}-byte parent"
            )));
        }
        Ok(())
    }

    /// ARRAY shape: (element type id, element count). Index-type
    /// ignorance is deliberate (any index addresses the same
    /// elements); malformed aux refuses.
    fn array_shape(&self, arr: &TypeRec) -> Result<(u32, u32), BtfError> {
        let elem = read_u32(self.bytes, arr.aux_at, "array elem_type")?;
        let nelems = read_u32(self.bytes, arr.aux_at + 8, "array nelems")?;
        Ok((elem, nelems))
    }

    /// Id of the kernel variable `name`.
    pub(crate) fn find_variable(&self, name: &str) -> Result<Option<u32>, BtfError> {
        for (i, rec) in self.types.iter().enumerate() {
            if rec.kind == KIND_VAR && self.name_is(rec, name)? {
                return Ok(Some(i as u32 + 1));
            }
        }
        Ok(None)
    }

    /// Struct/union id for `name`, directly or through one TYPEDEF.
    /// TYPEDEF chains resolve iteratively (cap-bounded, cycle-guarded).
    pub(crate) fn find_struct(&self, name: &str) -> Result<u32, BtfError> {
        for (i, rec) in self.types.iter().enumerate() {
            if matches!(rec.kind, KIND_STRUCT | KIND_UNION) && self.name_is(rec, name)? {
                return Ok(i as u32 + 1);
            }
        }
        let mut next = None;
        for rec in &self.types {
            if rec.kind == KIND_TYPEDEF && self.name_is(rec, name)? {
                next = Some(rec.size_or_type);
                break;
            }
        }
        // T07-R3-10: a cycle or an over-long chain is INCOMPLETE
        // (`TraversalIncomplete`), never `MissingType` — the name may
        // well denote a struct past the break. Only a genuinely absent
        // name, a VOID end, or a non-aggregate end (the name denotes
        // something that provably is NOT a struct) is `MissingType`.
        let mut seen = [0u32; DESCENT_CAP + 1];
        let mut capped = true;
        for depth in 0..=DESCENT_CAP {
            let Some(id) = next else {
                capped = false;
                break;
            };
            if seen[..depth].contains(&id) {
                return Err(BtfError::TraversalIncomplete {
                    sought: name.to_owned(),
                    detail: format!("typedef chain cycles at type id {id}"),
                });
            }
            if id == 0 {
                capped = false;
                break;
            }
            seen[depth] = id;
            let rec = self.rec(id)?;
            match rec.kind {
                KIND_STRUCT | KIND_UNION => return Ok(id),
                KIND_TYPEDEF | KIND_CONST | KIND_VOLATILE | KIND_RESTRICT => {
                    next = Some(rec.size_or_type);
                }
                _ => {
                    capped = false;
                    break;
                }
            }
        }
        if capped {
            return Err(BtfError::TraversalIncomplete {
                sought: name.to_owned(),
                detail: format!("typedef chain exceeds {DESCENT_CAP} levels"),
            });
        }
        Err(BtfError::MissingType {
            name: name.to_owned(),
        })
    }

    fn rec(&self, id: u32) -> Result<&TypeRec, BtfError> {
        usize::try_from(id)
            .ok()
            .and_then(|id| id.checked_sub(1))
            .and_then(|i| self.types.get(i))
            .ok_or_else(|| bad(format!("dangling type id {id}")))
    }

    /// Chase typedef/const wrappers to the first struct/union
    /// target (1A-M9: extracted so `member_at` reads at one level).
    /// `Ok(None)` ONLY for a proven dead end (a non-aggregate carrier
    /// has no members to search); a cycle or an over-long chain is an
    /// INCOMPLETE search ([`BtfError::TraversalIncomplete`], T07-R3-10
    /// — never `None`, which would read as proven absence), VOID is
    /// malformed BTF (no valid C anonymous member is void), and
    /// corrupt type ids still fail closed.
    fn anon_target(&self, mtype: u32, member: &str) -> Result<Option<u32>, BtfError> {
        let mut inner = Some(mtype);
        let mut seen = [0u32; DESCENT_CAP + 1];
        for d in 0..=DESCENT_CAP {
            let Some(tid) = inner else { return Ok(None) };
            if seen[..d].contains(&tid) {
                return Err(BtfError::TraversalIncomplete {
                    sought: member.to_owned(),
                    detail: format!("anonymous wrapper chain cycles at type id {tid}"),
                });
            }
            if tid == 0 {
                return Err(bad(format!(
                    "anonymous member for '{member}' chains through VOID"
                )));
            }
            seen[d] = tid;
            let trec = self.rec(tid)?;
            match trec.kind {
                KIND_STRUCT | KIND_UNION => return Ok(Some(tid)),
                KIND_TYPEDEF | KIND_CONST | KIND_VOLATILE | KIND_RESTRICT => {
                    inner = Some(trec.size_or_type);
                }
                _ => return Ok(None),
            }
        }
        Err(BtfError::TraversalIncomplete {
            sought: member.to_owned(),
            detail: format!("anonymous wrapper chain exceeds {DESCENT_CAP} levels"),
        })
    }

    /// Member search under struct/union `id`: `Ok(None)` ONLY for a
    /// proven absence (the full scan found no such member down any
    /// completed path — callers keep looking outward). Returns the byte
    /// offset AND the leaf member's type id (the shape validators chase
    /// the type; plain offset callers ignore it). A cycle or an
    /// over-deep descent is an INCOMPLETE search
    /// ([`BtfError::TraversalIncomplete`], T07-R3-10 — never `None`:
    /// `None` becomes `MissingMember`, and for `refcnt` that would
    /// soft-select always-final mode and retire retained releases).
    /// Alignment/bitfield checks apply ONLY to the sought member and
    /// to anonymous members on the descent path (fail-closed: our
    /// reads are all byte-aligned, and a bitfield has no byte offset
    /// to read): non-sought members — including bitfields elsewhere
    /// in the struct (K5: `task_struct` carries bitfields before
    /// `real_parent`/`tgid`/`comm`) — are skipped, never fatal.
    fn member_at(
        &self,
        id: u32,
        member: &str,
        depth: usize,
        path: &mut [u32; DESCENT_CAP + 1],
    ) -> Result<Option<(u32, u32)>, BtfError> {
        if path[..depth].contains(&id) {
            return Err(BtfError::TraversalIncomplete {
                sought: member.to_owned(),
                detail: format!("anonymous member search cycles at type id {id}"),
            });
        }
        if depth > DESCENT_CAP {
            return Err(BtfError::TraversalIncomplete {
                sought: member.to_owned(),
                detail: format!(
                    "anonymous member search exceeds {DESCENT_CAP} levels at type id {id}"
                ),
            });
        }
        path[depth] = id;
        let rec = self.rec(id)?;
        if !matches!(rec.kind, KIND_STRUCT | KIND_UNION) {
            return Ok(None);
        }
        for m in 0..rec.vlen as usize {
            let at = rec.aux_at + m * 12;
            let name_off = read_u32(self.bytes, at, "member name_off")?;
            let mtype = read_u32(self.bytes, at + 4, "member type")?;
            let raw = read_u32(self.bytes, at + 8, "member offset")?;
            // Corrupt string refs still fail closed (a skipped name
            // could hide the record we want and misreport it as
            // missing) — but a name that simply is not ours skips.
            let wanted = name_off != 0 && self.str_at(name_off)? == member.as_bytes();
            let descend = name_off == 0 && mtype != 0;
            if !wanted && !descend {
                continue;
            }
            // Bit offset: low 24 bits when the kind flag marks
            // bitfield packing, the whole word otherwise (BTF spec).
            // A nonzero high byte under the kind flag marks a BITFIELD
            // (width in bits): it has no byte offset, so a sought (or
            // descended) bitfield fails closed like a misalignment.
            let bits = if rec.kind_flag {
                raw & 0x00ff_ffff
            } else {
                raw
            };
            let bitfield = rec.kind_flag && raw >> 24 != 0;
            if bitfield || !bits.is_multiple_of(8) {
                return Err(bad(format!(
                    "member at {at:#x} is not byte-aligned ({bits} bits)"
                )));
            }
            let base = bits / 8;
            if wanted {
                // T07-R2-02: the sought member's TYPE extent must
                // sit inside its immediate carrier (a nested member
                // that fits the root but escapes its carrier is
                // corrupt/drifted BTF — the read would chase an
                // adjacent word as the member).
                let extent = self.type_extent(mtype)?;
                let end = base
                    .checked_add(extent)
                    .ok_or_else(|| bad("member extent offset overflows".to_owned()))?;
                if end > rec.size_or_type {
                    return Err(bad(format!(
                        "member extent [{base}..{end}) escapes its {}-byte carrier",
                        rec.size_or_type
                    )));
                }
                return Ok(Some((base, mtype)));
            }
            if descend {
                // Anonymous member: descend into struct/union shapes
                // (through const/typedef wrappers), offsets add; the
                // LEAF type id propagates (the shape describes the
                // sought member, not the anonymous carrier).
                // (T07-R2-02: the carrier itself must sit inside its
                // parent — nesting proves at EVERY level, not just
                // the root.)
                if let Some(tid) = self.anon_target(mtype, member)? {
                    let carrier = self.rec(tid)?.size_or_type;
                    let carrier_end = base
                        .checked_add(carrier)
                        .ok_or_else(|| bad("anonymous carrier offset overflows".to_owned()))?;
                    if carrier_end > rec.size_or_type {
                        return Err(bad(format!(
                            "anonymous carrier [{base}..{carrier_end}) escapes its {}-byte parent",
                            rec.size_or_type
                        )));
                    }
                    if let Some((off, leaf)) = self.member_at(tid, member, depth + 1, path)? {
                        return Ok(Some((
                            base.checked_add(off).ok_or_else(|| {
                                bad("anonymous member offset overflows".to_owned())
                            })?,
                            leaf,
                        )));
                    }
                }
            }
        }
        Ok(None)
    }
}

/// Split-BTF view (P4): a module image resolved against its vmlinux
/// base. Module images from `/sys/kernel/btf/<module>` carry GLOBAL
/// (relocated) ids: ids below `start_id` address the base image, ids
/// at/above it address the module image at `id - start_id + 1`.
/// `start_id` is always `base.type_count() + 1`: module BTF is split
/// by kernel construction (a module BTF object cannot exist without
/// its vmlinux base).
///
/// String space is CONCATENATED (proven on live images: every named
/// record in the exposed `cryptd` image carries an offset at/above
/// the base `str_len`): offsets below the base `str_len` resolve in
/// the base strtab (shared names), offsets at/above it resolve in
/// the module strtab at `off - base_str_len`. Every name check
/// below routes through [`SplitBtf::module_str`] — a full-BTF module
/// (local offsets routed at the base) resolves DIFFERENT names and
/// refuses on mismatch, never misvalidates.
pub(crate) struct SplitBtf<'a, 'b, 'c, 'd> {
    base: &'a Btf<'b>,
    module: &'c Btf<'d>,
    start_id: u32,
}

/// One routed type record: the record plus the image that owns its
/// aux bytes and string references.
enum Routed<'x> {
    Base(&'x TypeRec),
    Module(&'x TypeRec),
}

impl SplitBtf<'_, '_, '_, '_> {
    /// New split view over an already-parsed base + module pair.
    pub(crate) fn new<'a, 'b, 'c, 'd>(
        base: &'a Btf<'b>,
        module: &'c Btf<'d>,
    ) -> SplitBtf<'a, 'b, 'c, 'd> {
        SplitBtf {
            base,
            module,
            start_id: base.type_count() + 1,
        }
    }

    /// Route one global id to its owning record (dangling ids —
    /// below 1 in either image, or past either image's end — are
    /// corrupt, never guessed).
    fn rec(&self, id: u32) -> Result<Routed<'_>, BtfError> {
        if id == 0 {
            return Err(bad("routed id 0 (VOID) names no record".to_owned()));
        }
        if id < self.start_id {
            self.base.rec(id).map(Routed::Base)
        } else {
            let local = id - self.start_id + 1;
            self.module.rec(local).map(Routed::Module)
        }
    }

    /// Chase qualifier wrappers to the first unwrapped GLOBAL type id
    /// (routed [`Btf::chase_wrappers`]: each step re-routes, since a
    /// module typedef may wrap a base type and vice versa).
    fn chase(&self, mut id: u32) -> Result<u32, BtfError> {
        let mut seen = [0u32; DESCENT_CAP + 1];
        for depth in 0..=DESCENT_CAP {
            if id == 0 {
                return Err(bad("wrapper chase reached VOID".to_owned()));
            }
            if seen[..depth].contains(&id) {
                return Err(bad("wrapper chase cycles".to_owned()));
            }
            seen[depth] = id;
            let (kind, size_or_type) = match self.rec(id)? {
                Routed::Base(rec) | Routed::Module(rec) => (rec.kind, rec.size_or_type),
            };
            match kind {
                KIND_TYPEDEF | KIND_CONST | KIND_VOLATILE | KIND_RESTRICT => {
                    id = size_or_type;
                }
                _ => return Ok(id),
            }
        }
        Err(bad("wrapper chase exceeds the descent cap".to_owned()))
    }

    /// One module-image string in concatenated space: offsets
    /// below the base `str_len` resolve in the BASE strtab (shared
    /// names — e.g. a module `INT "int"` reuses the base string),
    /// offsets at/above it resolve in the MODULE strtab (proven on
    /// the live `cryptd` image: all 75 named records sit at/above
    /// the base length). Out-of-range either way is corrupt BTF.
    fn module_str(&self, off: u32) -> Result<&[u8], BtfError> {
        let base_len = self.base.str_len();
        let off_usize = off as usize;
        if off_usize < base_len {
            self.base.str_at(off)
        } else {
            let local = off_usize - base_len;
            let local_u32 = u32::try_from(local)
                .map_err(|_| bad(format!("module string offset {off} out of range")))?;
            self.module
                .str_at(local_u32)
                .map_err(|_| bad(format!("module string offset {off} out of range")))
        }
    }

    /// Routed name check: base records resolve in the base strtab,
    /// module records in concatenated space.
    fn name_is(&self, id: u32, want: &str) -> Result<bool, BtfError> {
        match self.rec(id)? {
            Routed::Base(rec) => self.base.name_is(rec, want),
            Routed::Module(rec) => Ok(self.module_str(rec.name_off)? == want.as_bytes()),
        }
    }

    /// One aux word of a routed record, from the owning image.
    fn aux_u32(&self, id: u32, word: usize) -> Result<u32, BtfError> {
        match self.rec(id)? {
            Routed::Base(rec) => read_u32(self.base.bytes, rec.aux_at + word * 4, "routed aux"),
            Routed::Module(rec) => read_u32(self.module.bytes, rec.aux_at + word * 4, "routed aux"),
        }
    }

    /// Prove the routed `id` is a full 32-bit INT value at bit offset
    /// 0 (arg discipline mirrors [`Btf::int_arg_4` — bits + offset,
    /// encoding unpinned: the BPF copies/compares the raw u32).
    fn int_arg_4(&self, id: u32, arg: &str, name: &str) -> Result<(), BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self.chase(id)?;
        let (kind, size, data) = match self.rec(id)? {
            Routed::Base(rec) => (
                rec.kind,
                rec.size_or_type,
                read_u32(self.base.bytes, rec.aux_at, "int data")?,
            ),
            Routed::Module(rec) => (
                rec.kind,
                rec.size_or_type,
                read_u32(self.module.bytes, rec.aux_at, "int data")?,
            ),
        };
        if kind != KIND_INT {
            return Err(bad_proto(format!("{arg} is not an INT")));
        }
        if size != 4 {
            return Err(bad_proto(format!("{arg} INT is {size} bytes, not 4")));
        }
        let (bits, offset) = (data & 0xff, (data >> 16) & 0xff);
        if bits != 32 {
            return Err(bad_proto(format!("{arg} INT is {bits} bits, not 32")));
        }
        if offset != 0 {
            return Err(bad_proto(format!(
                "{arg} INT has bit offset {offset}, not 0"
            )));
        }
        Ok(())
    }

    /// First module-local `FUNC` id with `name`, globalized (module
    /// functions live only in the module image — the base is never
    /// scanned for them; names resolve in concatenated space, so the
    /// base-image [`Btf::func_id`] scan (base strtab only) cannot
    /// serve here).
    pub(crate) fn module_func_id(&self, name: &str) -> Result<Option<u32>, BtfError> {
        for (idx, rec) in self.module.types.iter().enumerate() {
            if rec.kind == KIND_FUNC && self.module_str(rec.name_off)? == name.as_bytes() {
                return Ok(Some(self.start_id + idx as u32));
            }
        }
        Ok(None)
    }

    /// First module-local STRUCT/UNION id with `name`, as a LOCAL id
    /// (module types live only in the module image; typedef-chased
    /// like [`Btf::find_struct`] but WITHOUT cross-image drift — the
    /// module image is scanned alone, names in concatenated space).
    fn module_struct(&self, name: &str) -> Result<u32, BtfError> {
        let mut found = None;
        for (idx, rec) in self.module.types.iter().enumerate() {
            let id = idx as u32 + 1;
            if (rec.kind == KIND_STRUCT || rec.kind == KIND_UNION)
                && self.module_str(rec.name_off)? == name.as_bytes()
            {
                found = Some(id);
                break;
            }
            if rec.kind == KIND_TYPEDEF && self.module_str(rec.name_off)? == name.as_bytes() {
                found = Some(id);
                break;
            }
        }
        match found {
            None => Err(BtfError::MissingType {
                name: name.to_owned(),
            }),
            Some(id) => {
                // Chase module-local typedefs to the STRUCT/UNION
                // (the chase stays module-local: a typedef at a base
                // id would refuse below, never drift across).
                let mut cur = id;
                for _ in 0..=DESCENT_CAP {
                    let rec = self.module.rec(cur)?;
                    match rec.kind {
                        KIND_TYPEDEF => {
                            cur = rec.size_or_type;
                        }
                        KIND_STRUCT | KIND_UNION => return Ok(cur),
                        _ => break,
                    }
                }
                Err(BtfError::MissingType {
                    name: name.to_owned(),
                })
            }
        }
    }

    /// Distance from the start of struct `name` to the first wanted member
    /// inside of it, as (struct, member). `None` also when several structs
    /// have this name and disagree, and when the types are damaged.
    pub(crate) fn offset_inside(&self, name: &str, wanted: &[(&str, &str)]) -> Option<u32> {
        let is_struct = |rec: &&TypeRec| matches!(rec.kind, KIND_STRUCT | KIND_UNION);
        let of_module = self.module.types.iter().zip(self.start_id..);
        let mut ids: Vec<u32> = of_module
            .filter(|(rec, _)| is_struct(rec) && self.module_name_is(rec, name))
            .map(|(_, id)| id)
            .collect();
        if ids.is_empty() {
            let of_kernel = self.base.types.iter().zip(1..);
            ids = of_kernel
                .filter(|(rec, _)| is_struct(rec) && self.base.name_is(rec, name).unwrap_or(false))
                .map(|(_, id)| id)
                .collect();
        }
        let mut found = (ids.into_iter()).map(|id| self.first_inside(id, wanted, true, 0));
        let first = found.next()??;
        found.all(|other| other == Some(first)).then_some(first)
    }

    fn module_name_is(&self, rec: &TypeRec, want: &str) -> bool {
        self.module_str(rec.name_off)
            .is_ok_and(|name| name == want.as_bytes())
    }

    /// `bytes_too`: bytes with the size of a wanted struct are one. Only right
    /// where such a struct is known to be there.
    fn first_inside(
        &self,
        id: u32,
        wanted: &[(&str, &str)],
        bytes_too: bool,
        depth: usize,
    ) -> Option<u32> {
        if depth > DESCENT_CAP {
            return None;
        }
        let id = self.chase(id).ok()?;
        let (Routed::Base(rec) | Routed::Module(rec)) = self.rec(id).ok()?;
        match rec.kind {
            KIND_STRUCT | KIND_UNION => {
                let is_wanted = |name: &str| self.name_is(id, name).unwrap_or(false);
                let member = wanted.iter().find(|(of, _)| is_wanted(of));
                for at in 0..rec.vlen as usize {
                    let word = |word| self.aux_u32(id, at * 3 + word).ok();
                    let (name_off, inner, bits) = (word(0)?, word(1)?, word(2)?);
                    let start = if rec.kind_flag {
                        bits & 0x00ff_ffff
                    } else {
                        bits
                    } / 8;
                    match member {
                        Some((_, member)) => {
                            let name = match self.rec(id).ok()? {
                                Routed::Base(_) => self.base.str_at(name_off),
                                Routed::Module(_) => self.module_str(name_off),
                            };
                            if name.ok()? == member.as_bytes() {
                                return Some(start);
                            }
                        }
                        None => {
                            let inside = self.first_inside(inner, wanted, bytes_too, depth + 1);
                            if let Some(inside) = inside {
                                return start.checked_add(inside);
                            }
                        }
                    }
                }
                None
            }
            // Room for a struct, as bytes: `u8 raw_ctx[sizeof(struct x)]`.
            KIND_ARRAY if bytes_too => {
                let element = self.chase(self.aux_u32(id, 0).ok()?).ok()?;
                let (Routed::Base(rec) | Routed::Module(rec)) = self.rec(element).ok()?;
                if rec.kind != KIND_INT || rec.size_or_type != 1 {
                    return None;
                }
                let bytes = self.aux_u32(id, 2).ok()?;
                wanted.iter().find_map(|(of, member)| {
                    let root = self.base.find_struct(of).ok()?;
                    let size = self.base.rec(root).ok()?.size_or_type;
                    let offset = self.base.member_typed_in(root, of, member).ok()?.0;
                    (size == bytes).then_some(offset)
                })
            }
            _ => None,
        }
    }

    /// Global FUNC id of `name` proven to be the cryptd shape `void
    /// (struct skcipher_request *, int, crypto_completion_t)`: exactly
    /// three arguments, arg0 a pointer at STRUCT `skcipher_request`
    /// whose pointee IS the caller-bound base entry id (T07-R4-N2 —
    /// the join keys on the same def the offsets resolver binds),
    /// arg1 a 32-bit INT (the native status), arg2 a pointer (the
    /// re-arm completion: pointer-ness pins the register shape, the
    /// pointee is NEVER validated — opaque to the adapter, mirroring
    /// setkey's key-buffer discipline), and a VOID return.
    pub(crate) fn cryptd_proto_id(&self, name: &str, sreq_entry: u32) -> Result<u32, BtfError> {
        let id = self
            .module_func_id(name)?
            .ok_or_else(|| BtfError::MissingFunc {
                name: name.to_owned(),
            })?;
        self.cryptd_shape(id, name, sreq_entry)
    }

    /// The prototype proof of [`Self::cryptd_proto_id`] for the FUNC
    /// `id` of either image: a cryptd built into the kernel has its
    /// function in the base.
    pub(crate) fn cryptd_shape(
        &self,
        id: u32,
        name: &str,
        sreq_entry: u32,
    ) -> Result<u32, BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let target = match self.rec(id)? {
            Routed::Base(rec) | Routed::Module(rec) => rec.size_or_type,
        };
        let vlen = match self.rec(target)? {
            Routed::Base(rec) | Routed::Module(rec) => {
                if rec.kind != KIND_FUNC_PROTO {
                    return Err(bad_proto(format!(
                        "FUNC target id {target} is kind {}, not FUNC_PROTO",
                        rec.kind
                    )));
                }
                rec.vlen
            }
        };
        if vlen != 3 {
            return Err(bad_proto(format!(
                "prototype takes {vlen} arguments, want exactly 3"
            )));
        }
        let arg0 = self.aux_u32(target, 1)?;
        let ptr = self.chase(arg0)?;
        if !matches!(self.rec(ptr)?, Routed::Base(rec) | Routed::Module(rec) if rec.kind == KIND_PTR)
        {
            return Err(bad_proto("arg0 is not a pointer".to_owned()));
        }
        let pointee = match self.rec(ptr)? {
            Routed::Base(rec) | Routed::Module(rec) => self.chase(rec.size_or_type)?,
        };
        if !matches!(self.rec(pointee)?, Routed::Base(rec) | Routed::Module(rec) if rec.kind == KIND_STRUCT)
        {
            return Err(bad_proto(
                "arg0 points at a non-STRUCT, not skcipher_request".to_owned(),
            ));
        }
        if !self.name_is(pointee, "skcipher_request")? {
            return Err(bad_proto(
                "arg0 points at the wrong STRUCT, not skcipher_request".to_owned(),
            ));
        }
        if pointee != sreq_entry {
            return Err(BtfError::IncompatibleDefinitions {
                type_name: "skcipher_request".to_owned(),
                entry_id: sreq_entry,
                linked_id: pointee,
                via: format!("{name}.arg0"),
            });
        }
        self.int_arg_4(self.aux_u32(target, 3)?, "arg1", name)?;
        let arg2 = self.aux_u32(target, 5)?;
        let arg2_chased = self.chase(arg2)?;
        if !matches!(self.rec(arg2_chased)?, Routed::Base(rec) | Routed::Module(rec) if rec.kind == KIND_PTR)
        {
            return Err(bad_proto("arg2 is not a pointer".to_owned()));
        }
        let ret = match self.rec(target)? {
            Routed::Base(rec) | Routed::Module(rec) => rec.size_or_type,
        };
        if ret != 0 {
            return Err(bad_proto("return is not VOID".to_owned()));
        }
        Ok(id)
    }

    /// Global FUNC id of `name` proven to be the fixture shape `void
    /// (void *, int)`: exactly two arguments, arg0 EXACTLY `void *`
    /// (a pointer at VOID — the consumer op; any typed pointer is
    /// drift, refused, never chased as data), arg1 a 32-bit INT
    /// (the native status), and a VOID return.
    pub(crate) fn kxc_proto_id(&self, name: &str) -> Result<u32, BtfError> {
        let bad_proto = |reason: String| BtfError::BadPrototype {
            name: name.to_owned(),
            reason,
        };
        let id = self
            .module_func_id(name)?
            .ok_or_else(|| BtfError::MissingFunc {
                name: name.to_owned(),
            })?;
        let target = match self.rec(id)? {
            Routed::Base(rec) | Routed::Module(rec) => rec.size_or_type,
        };
        let vlen = match self.rec(target)? {
            Routed::Base(rec) | Routed::Module(rec) => {
                if rec.kind != KIND_FUNC_PROTO {
                    return Err(bad_proto(format!(
                        "FUNC target id {target} is kind {}, not FUNC_PROTO",
                        rec.kind
                    )));
                }
                rec.vlen
            }
        };
        if vlen != 2 {
            return Err(bad_proto(format!(
                "prototype takes {vlen} arguments, want exactly 2"
            )));
        }
        let arg0 = self.aux_u32(target, 1)?;
        let ptr = self.chase(arg0)?;
        let pointee = match self.rec(ptr)? {
            Routed::Base(rec) | Routed::Module(rec) => {
                if rec.kind != KIND_PTR {
                    return Err(bad_proto("arg0 is not a pointer".to_owned()));
                }
                rec.size_or_type
            }
        };
        if pointee != 0 {
            return Err(bad_proto(
                "arg0 is not void * (typed op pointers are drift)".to_owned(),
            ));
        }
        self.int_arg_4(self.aux_u32(target, 3)?, "arg1", name)?;
        let ret = match self.rec(target)? {
            Routed::Base(rec) | Routed::Module(rec) => rec.size_or_type,
        };
        if ret != 0 {
            return Err(bad_proto("return is not VOID".to_owned()));
        }
        Ok(id)
    }

    /// Byte offset of the module STRUCT `kxc_op`'s DIRECT member `req`
    /// (no anonymous descent — the fixture owns this struct, so any
    /// nesting drift refuses): the member must prove a pointer at
    /// STRUCT `skcipher_request` whose pointee IS the caller-bound
    /// base entry id (T07-R4-N2), and the 8-byte pointer read must
    /// sit inside the struct (R4 containment — the BPF target is
    /// 64-bit, pointers read u64).
    pub(crate) fn kxc_op_req(&self, sk_entry: u32) -> Result<u32, BtfError> {
        let root = self.module_struct("kxc_op")?;
        let root_rec = self.module.rec(root)?;
        if !matches!(root_rec.kind, KIND_STRUCT | KIND_UNION) {
            return Err(BtfError::MissingType {
                name: "kxc_op".to_owned(),
            });
        }
        for m in 0..root_rec.vlen as usize {
            let at = root_rec.aux_at + m * 12;
            let name_off = read_u32(self.module.bytes, at, "member name_off")?;
            if name_off == 0 || self.module_str(name_off)? != b"req" {
                continue;
            }
            let mtype = read_u32(self.module.bytes, at + 4, "member type")?;
            let raw = read_u32(self.module.bytes, at + 8, "member offset")?;
            let bits = if root_rec.kind_flag {
                raw & 0x00ff_ffff
            } else {
                raw
            };
            let bitfield = root_rec.kind_flag && raw >> 24 != 0;
            if bitfield || !bits.is_multiple_of(8) {
                return Err(bad(format!(
                    "kxc_op.req at {at:#x} is not byte-aligned ({bits} bits)"
                )));
            }
            let off = bits / 8;
            let ptr = self.chase(mtype)?;
            let pointee = match self.rec(ptr)? {
                Routed::Base(rec) | Routed::Module(rec) => {
                    if rec.kind != KIND_PTR {
                        return Err(BtfError::BadPrototype {
                            name: "kxc_op.req".to_owned(),
                            reason: "member is not a pointer".to_owned(),
                        });
                    }
                    self.chase(rec.size_or_type)?
                }
            };
            if !matches!(self.rec(pointee)?, Routed::Base(rec) | Routed::Module(rec) if rec.kind == KIND_STRUCT)
            {
                return Err(BtfError::BadPrototype {
                    name: "kxc_op.req".to_owned(),
                    reason: "member points at a non-STRUCT, not skcipher_request".to_owned(),
                });
            }
            if !self.name_is(pointee, "skcipher_request")? {
                return Err(BtfError::BadPrototype {
                    name: "kxc_op.req".to_owned(),
                    reason: "member points at the wrong STRUCT, not skcipher_request".to_owned(),
                });
            }
            if pointee != sk_entry {
                return Err(BtfError::IncompatibleDefinitions {
                    type_name: "skcipher_request".to_owned(),
                    entry_id: sk_entry,
                    linked_id: pointee,
                    via: "kxc_op.req".to_owned(),
                });
            }
            let end = off
                .checked_add(8)
                .ok_or_else(|| bad("kxc_op.req read offset overflows".to_owned()))?;
            if end > root_rec.size_or_type {
                return Err(bad(format!(
                    "kxc_op.req read [{off}..{end}) escapes the {}-byte parent",
                    root_rec.size_or_type
                )));
            }
            return Ok(off);
        }
        Err(BtfError::MissingMember {
            type_name: "kxc_op".to_owned(),
            member: "req".to_owned(),
        })
    }
}

/// Aux byte length for one type record: fixed shapes assert `vlen == 0`
/// (anything else is malformed BTF); `FUNC`/`VAR` carry linkage
/// (0 static, 1 global) in `vlen`, not a count.
fn aux_len(kind: u8, vlen: u32) -> Result<usize, BtfError> {
    let fixed = |want: usize| {
        if vlen == 0 {
            Ok(want)
        } else {
            Err(bad(format!("kind {kind} carries unexpected vlen {vlen}")))
        }
    };
    let linkage = |want: usize| {
        if vlen <= 1 {
            Ok(want)
        } else {
            Err(bad(format!("kind {kind} carries bogus linkage {vlen}")))
        }
    };
    match kind {
        KIND_INT => fixed(4),
        KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT
        | KIND_FLOAT | KIND_TYPE_TAG => fixed(0),
        KIND_FUNC => linkage(0),
        KIND_VAR => linkage(4),
        KIND_ARRAY => fixed(12),
        // `vlen` is 24 bits: `vlen * 12` (under 2^28) cannot
        // overflow `usize` on any supported target.
        KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => Ok(vlen as usize * 12),
        KIND_ENUM | KIND_FUNC_PROTO => Ok(vlen as usize * 8),
        KIND_DECL_TAG => fixed(4),
        other => Err(bad(format!("unknown BTF kind {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal hermetic BTF image builder (R4: counter-leaf and
    /// containment regressions without the object-fixture block).
    struct Img {
        types: Vec<u8>,
        strs: Vec<u8>,
        next_id: u32,
        str_bias: u32,
    }

    impl Img {
        fn new() -> Self {
            Self {
                types: Vec::new(),
                strs: vec![0],
                next_id: 1,
                str_bias: 0,
            }
        }

        /// Split-module image: emitted name offsets bias by the base
        /// `str_len` (concatenated string space — the image's own
        /// strtab section still starts at its local 0).
        fn new_split(str_bias: u32) -> Self {
            Self {
                types: Vec::new(),
                strs: vec![0],
                next_id: 1,
                str_bias,
            }
        }

        /// Anonymous name offset (always literal 0, never biased).
        fn anon(&self) -> u32 {
            0
        }

        fn str(&mut self, s: &str) -> u32 {
            let off = self.strs.len() as u32;
            self.strs.extend_from_slice(s.as_bytes());
            self.strs.push(0);
            self.str_bias + off
        }

        fn rec(
            &mut self,
            name_off: u32,
            kind: u8,
            vlen: u32,
            size_or_type: u32,
            aux: &[u8],
        ) -> u32 {
            let id = self.next_id;
            self.next_id += 1;
            let info = ((kind as u32) << 24) | (vlen & 0x00ff_ffff);
            self.types.extend_from_slice(&name_off.to_le_bytes());
            self.types.extend_from_slice(&info.to_le_bytes());
            self.types.extend_from_slice(&size_or_type.to_le_bytes());
            self.types.extend_from_slice(aux);
            id
        }

        fn int(&mut self, name: &str, size: u32) -> u32 {
            // Realistic kernel encoding: full width, zero offset
            // (signed iff the name says `int` — pahole-shape-exact;
            // the T07-R2-01 adversarial shapes use `int_enc`).
            let encoding = if name == "int" { 1u32 } else { 0u32 };
            self.int_enc(name, size, size * 8, 0, encoding)
        }

        /// INT aux data word: bits[0..8) + offset[16..24) +
        /// encoding[24..28). Shared by the named and anonymous
        /// leaf builders (tier-1 MINOR: one packing site).
        fn int_data_word(bits: u32, offset: u32, encoding: u32) -> u32 {
            (bits & 0xff) | ((offset & 0xff) << 16) | ((encoding & 0x0f) << 24)
        }

        /// INT with explicit encoding: storage `size` bytes, value
        /// `bits` wide at bit `offset` (T07-R2-01 adversarial
        /// shapes: narrowed/shifted values in 4-byte storage).
        fn int_enc(&mut self, name: &str, size: u32, bits: u32, offset: u32, encoding: u32) -> u32 {
            let name_off = self.str(name);
            let data = Self::int_data_word(bits, offset, encoding);
            self.rec(name_off, KIND_INT, 0, size, &data.to_le_bytes())
        }

        /// Anonymous INT leaf (name_off 0, empty string): the
        /// name-leg refusal pin (tier-1 MINOR — anonymous is
        /// not `char`).
        fn int_enc_anon(&mut self, size: u32, bits: u32, offset: u32, encoding: u32) -> u32 {
            let data = Self::int_data_word(bits, offset, encoding);
            self.rec(0, KIND_INT, 0, size, &data.to_le_bytes())
        }

        fn member_aux(name_off: u32, mtype: u32, bit_off: u32) -> [u8; 12] {
            let mut out = [0u8; 12];
            out[0..4].copy_from_slice(&name_off.to_le_bytes());
            out[4..8].copy_from_slice(&mtype.to_le_bytes());
            out[8..12].copy_from_slice(&bit_off.to_le_bytes());
            out
        }

        fn image(&self) -> Vec<u8> {
            let mut out = vec![0u8; 24];
            out[0..2].copy_from_slice(&BTF_MAGIC.to_le_bytes());
            out[2] = BTF_VERSION;
            out[4..8].copy_from_slice(&24u32.to_le_bytes());
            out[8..12].copy_from_slice(&0u32.to_le_bytes());
            out[12..16].copy_from_slice(&(self.types.len() as u32).to_le_bytes());
            out[16..20].copy_from_slice(&(self.types.len() as u32).to_le_bytes());
            out[20..24].copy_from_slice(&(self.strs.len() as u32).to_le_bytes());
            out.extend_from_slice(&self.types);
            out.extend_from_slice(&self.strs);
            out
        }
    }

    #[test]
    fn info_word_uses_the_whole_vlen_and_kind_fields() {
        // `linux/btf.h`: vlen is bits 0-23 and kind bits 24-30. They
        // were 16 and 5 bits before; the bits in between were always
        // zero, so the wide masks read older images the same way.
        let mut img = Img::new();
        let entries = 0x1_0000u32;
        img.rec(0, KIND_ENUM, entries, 4, &vec![0u8; entries as usize * 8]);
        let after = img.int("after", 4);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("a large type does not end the walk");
        assert_eq!(btf.type_count(), after);

        // A kind this build does not know must be refused by its real
        // number, not read as the known kind sharing its low bits.
        let mut img = Img::new();
        let name = img.str("not_a_func");
        img.rec(name, 0x20 | KIND_FUNC, 0, 0, &[]);
        let bytes = img.image();
        let Err(BtfError::BadBtf { reason }) = Btf::parse(&bytes) else {
            panic!("an unknown kind must refuse");
        };
        assert!(reason.contains("unknown BTF kind 44"), "{reason}");
    }

    /// Bind `name` the way the resolver does (T07-R3-09: one
    /// [`Btf::find_struct`] bind per entry name, ids threaded — these
    /// fixtures carry a single def per name, so the bind is trivial).
    fn bind(btf: &Btf, name: &str) -> u32 {
        btf.find_struct(name).expect("fixture binds")
    }

    #[test]
    fn aggregate_return_slot_rejects_unread_multislot_argument() {
        // The fourth shash argument is not otherwise consumed by the sensor;
        // the return slot nevertheless follows its entire ABI footprint.
        fn prototype(wide: bool) -> Vec<u8> {
            let mut img = Img::new();
            let n = img.str("shash_desc");
            let desc = img.rec(n, KIND_STRUCT, 0, 8, b"");
            let descptr = img.rec(0, KIND_PTR, 0, desc, b"");
            let byte = img.int("unsigned char", 1);
            let buf = img.rec(0, KIND_PTR, 0, byte, b"");
            let uint = img.int("unsigned int", 4);
            let ret = img.int("int", 4);
            let n = img.str("two_words");
            let big = img.rec(n, KIND_STRUCT, 0, 16, b"");
            let fourth = if wide { big } else { buf };
            let mut params = Vec::new();
            for t in [descptr, buf, uint, fourth] {
                params.extend_from_slice(&0_u32.to_le_bytes());
                params.extend_from_slice(&t.to_le_bytes());
            }
            let proto = img.rec(0, KIND_FUNC_PROTO, 4, ret, &params);
            let n = img.str("crypto_shash_digest");
            img.rec(n, KIND_FUNC, 1, proto, b"");
            img.image()
        }
        let ordinary = prototype(false);
        assert!(
            Btf::parse(&ordinary)
                .unwrap()
                .core_proto_id("crypto_shash_digest")
                .is_ok()
        );
        let drifted = prototype(true);
        assert!(matches!(
            Btf::parse(&drifted)
                .unwrap()
                .core_proto_id("crypto_shash_digest"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    /// FUNC `name` with the exact shash-route shape
    /// `int (struct shash_desc *, u8 *, [unsigned int])`: `params`
    /// selects the arity (2 = final, 3 = update); `pointee` renames
    /// the arg0 STRUCT, `ret` selects the return (`int`, `void` as
    /// id 0, ...), `len` renames/resizes the arity-3 length word.
    fn shash_route_image(
        name: &str,
        params: u32,
        pointee: &str,
        ret: &str,
        len: (&str, u32),
    ) -> Vec<u8> {
        let mut img = Img::new();
        let pointee_off = img.str(pointee);
        let desc_id = img.rec(pointee_off, KIND_STRUCT, 0, 8, b"");
        let desc_ptr = img.rec(0, KIND_PTR, 0, desc_id, b"");
        let u8_id = img.int("unsigned char", 1);
        let data_ptr = img.rec(0, KIND_PTR, 0, u8_id, b"");
        let len_id = img.int(len.0, len.1);
        let ret_id = if ret == "void" { 0 } else { img.int(ret, 4) };
        let mut aux = Vec::new();
        for ty in [desc_ptr, data_ptr, len_id].iter().take(params as usize) {
            // struct btf_param is { name_off, type }.
            aux.extend_from_slice(&0u32.to_le_bytes());
            aux.extend_from_slice(&ty.to_le_bytes());
        }
        let proto = img.rec(0, KIND_FUNC_PROTO, params, ret_id, &aux);
        let name_off = img.str(name);
        img.rec(name_off, KIND_FUNC, 0, proto, b"");
        img.image()
    }

    #[test]
    fn route_update_exact_shape_accepts() {
        let bytes = shash_route_image(
            "crypto_shash_update",
            3,
            "shash_desc",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let (id, pointee) = btf
            .shash_proto_id("crypto_shash_update", 3)
            .expect("exact update shape validates");
        assert!(id > 0 && pointee > 0);
    }

    #[test]
    fn route_final_exact_shape_accepts() {
        let bytes = shash_route_image(
            "crypto_shash_final",
            2,
            "shash_desc",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.shash_proto_id("crypto_shash_final", 2)
            .expect("exact final shape validates");
    }

    #[test]
    fn route_wrong_arity_refuses() {
        let bytes = shash_route_image(
            "crypto_shash_update",
            2,
            "shash_desc",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.shash_proto_id("crypto_shash_update", 3),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_update_refuses_signed_len() {
        // Twin of the akcipher `slen` rule (tier-2 MINOR): the
        // length word must be UNSIGNED — the BPF adds the low word
        // as an unsigned byte count, so a signed `int` word is
        // drift even at the right width.
        let bytes = shash_route_image("crypto_shash_update", 3, "shash_desc", "int", ("int", 4));
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .shash_proto_id("crypto_shash_update", 3)
            .expect_err("signed length word must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not exactly UNSIGNED")),
            "encoding-specific refusal: {err:?}"
        );
    }

    #[test]
    fn route_wrong_pointee_refuses() {
        let bytes = shash_route_image(
            "crypto_shash_update",
            3,
            "other_desc",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.shash_proto_id("crypto_shash_update", 3),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_void_return_refuses() {
        let bytes = shash_route_image(
            "crypto_shash_update",
            3,
            "shash_desc",
            "void",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.shash_proto_id("crypto_shash_update", 3),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_narrow_len_refuses() {
        let bytes = shash_route_image(
            "crypto_shash_update",
            3,
            "shash_desc",
            "int",
            ("unsigned short", 2),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.shash_proto_id("crypto_shash_update", 3),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_ahash_init_accepts_1arg() {
        let bytes = shash_route_image(
            "crypto_ahash_init",
            1,
            "ahash_request",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.route_proto_id("crypto_ahash_init")
            .expect("1-arg ahash_init dispatches to the 1-arg check");
    }

    #[test]
    fn route_dispatch_ahash_init_refuses_3arg() {
        // Per-symbol dispatch, not blanket acceptance: a 3-arg
        // `ahash_init` is drift (want exactly 1).
        let bytes = shash_route_image(
            "crypto_ahash_init",
            3,
            "ahash_request",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_ahash_init"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_setkey_accepts_exact_shape() {
        // v0.5.0 P2: the 3-param fixture IS the setkey shape
        // `(frontend *, key *, len)` — both setkey symbols dispatch
        // to the T07.4 setkey proof and bind their frontend root
        // (R2-M1: the pointee must be THE bound entry).
        for (symbol, frontend) in [
            ("crypto_skcipher_setkey", "crypto_skcipher"),
            ("crypto_aead_setkey", "crypto_aead"),
        ] {
            let bytes = shash_route_image(symbol, 3, frontend, "int", ("unsigned int", 4));
            let btf = Btf::parse(&bytes).expect("fixture parses");
            let id = btf
                .route_proto_id(symbol)
                .expect("exact setkey shape dispatches");
            assert!(id > 0);
        }
    }

    #[test]
    fn route_dispatch_setkey_refuses_drift() {
        // Wrong frontend STRUCT (each hook binds its own), wrong
        // arity, and a key buffer that is not a pointer all refuse
        // (BadPrototype — loud, never attached, never `missing`).
        let bytes = shash_route_image(
            "crypto_skcipher_setkey",
            3,
            "crypto_aead",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_skcipher_setkey"),
            Err(BtfError::BadPrototype { .. })
        ));
        let bytes = shash_route_image(
            "crypto_aead_setkey",
            2,
            "crypto_aead",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_aead_setkey"),
            Err(BtfError::BadPrototype { .. })
        ));
        let bytes = shash_route_image(
            "crypto_skcipher_setkey",
            3,
            "crypto_skcipher",
            "void",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_skcipher_setkey"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_ahash_finup_accepts_1arg() {
        // `finup(req)` finalizes from the request's own scatterlist
        // (1-arg, like init/final) — the host-BTF partition test
        // caught an earlier 3-arg dispatch here.
        let bytes = shash_route_image(
            "crypto_ahash_finup",
            1,
            "ahash_request",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.route_proto_id("crypto_ahash_finup")
            .expect("1-arg ahash_finup dispatches to the 1-arg check");
    }

    #[test]
    fn route_dispatch_ahash_finup_refuses_3arg() {
        let bytes = shash_route_image(
            "crypto_ahash_finup",
            3,
            "ahash_request",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_ahash_finup"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_ahash_update_accepts_1arg() {
        // `update(req)` takes only the request (D3 6th hook, same
        // 1-arg shape as init/final/finup).
        let bytes = shash_route_image(
            "crypto_ahash_update",
            1,
            "ahash_request",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.route_proto_id("crypto_ahash_update")
            .expect("1-arg ahash_update dispatches to the 1-arg check");
    }

    #[test]
    fn route_dispatch_ahash_update_refuses_3arg() {
        // Per-symbol dispatch, not blanket acceptance: a 3-arg
        // `ahash_update` is drift (want exactly 1).
        let bytes = shash_route_image(
            "crypto_ahash_update",
            3,
            "ahash_request",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_ahash_update"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_shash_pair_accepts() {
        for (name, arity) in [("crypto_shash_update", 3), ("crypto_shash_final", 2)] {
            let bytes = shash_route_image(name, arity, "shash_desc", "int", ("unsigned int", 4));
            let btf = Btf::parse(&bytes).expect("fixture parses");
            btf.route_proto_id(name)
                .expect("shash route hook dispatches to its arity check");
        }
    }

    /// Exact 1-arg core op image: `(STRUCT req *)` + signed int
    /// return (the skcipher/AEAD/ahash dispatch arm).
    fn core_op_image(name: &str, req: &str) -> Vec<u8> {
        let mut img = Img::new();
        let anon = img.anon();
        let req_off = img.str(req);
        let req_id = img.rec(req_off, KIND_STRUCT, 0, 64, b"");
        let req_ptr = img.rec(anon, KIND_PTR, 0, req_id, b"");
        let ret_id = img.int("int", 4);
        let aux = proto_aux(&[(0, req_ptr)]);
        let proto = img.rec(anon, KIND_FUNC_PROTO, 1, ret_id, &aux);
        let name_off = img.str(name);
        img.rec(name_off, KIND_FUNC, 0, proto, b"");
        img.image()
    }

    /// Exact 4-arg core shash image: `(desc, data, len, out)` +
    /// signed int return (digest/finup — arg3 unread by BPF).
    fn core_shash4_image(name: &str) -> Vec<u8> {
        let mut img = Img::new();
        let anon = img.anon();
        let desc_off = img.str("shash_desc");
        let desc_id = img.rec(desc_off, KIND_STRUCT, 0, 8, b"");
        let desc_ptr = img.rec(anon, KIND_PTR, 0, desc_id, b"");
        let u8_id = img.int("unsigned char", 1);
        let data_ptr = img.rec(anon, KIND_PTR, 0, u8_id, b"");
        let len_id = img.int("unsigned int", 4);
        let out_ptr = img.rec(anon, KIND_PTR, 0, u8_id, b"");
        let ret_id = img.int("int", 4);
        let aux = proto_aux(&[(0, desc_ptr), (0, data_ptr), (0, len_id), (0, out_ptr)]);
        let proto = img.rec(anon, KIND_FUNC_PROTO, 4, ret_id, &aux);
        let name_off = img.str(name);
        img.rec(name_off, KIND_FUNC, 0, proto, b"");
        img.image()
    }

    /// Exact destroy image: `(void *, STRUCT crypto_tfm *)` +
    /// void return.
    fn core_destroy_image(name: &str) -> Vec<u8> {
        let mut img = Img::new();
        let anon = img.anon();
        let void_ptr = img.rec(anon, KIND_PTR, 0, 0, b"");
        let tfm_off = img.str("crypto_tfm");
        let tfm_id = img.rec(tfm_off, KIND_STRUCT, 0, 64, b"");
        let tfm_ptr = img.rec(anon, KIND_PTR, 0, tfm_id, b"");
        let aux = proto_aux(&[(0, void_ptr), (0, tfm_ptr)]);
        let proto = img.rec(anon, KIND_FUNC_PROTO, 2, 0, &aux);
        let name_off = img.str(name);
        img.rec(name_off, KIND_FUNC, 0, proto, b"");
        img.image()
    }

    #[test]
    fn core_dispatch_op_arms_accept() {
        // D4.1: one request-pointer arg + exact s32 return per
        // family (alloc's row proof pins separately via the
        // combo + alloc_row fixtures).
        for (name, req) in [
            ("crypto_skcipher_encrypt", "skcipher_request"),
            ("crypto_skcipher_decrypt", "skcipher_request"),
            ("crypto_aead_encrypt", "aead_request"),
            ("crypto_aead_decrypt", "aead_request"),
            ("crypto_ahash_digest", "ahash_request"),
        ] {
            let bytes = core_op_image(name, req);
            let btf = Btf::parse(&bytes).expect("fixture parses");
            btf.core_proto_id(name)
                .expect("core op hook dispatches to its request shape");
        }
    }

    #[test]
    fn core_dispatch_shash4_accepts() {
        // D4.1: digest/finup prove desc/data/len + s32 (arg3
        // present but unchecked — no BPF leg reads it).
        for name in ["crypto_shash_digest", "crypto_shash_finup"] {
            let bytes = core_shash4_image(name);
            let btf = Btf::parse(&bytes).expect("fixture parses");
            btf.core_proto_id(name)
                .expect("core shash hook proves arity 4");
        }
    }

    #[test]
    fn core_dispatch_destroy_accepts() {
        // D4.1: `(mem, tfm)` pointers + void return.
        let bytes = core_destroy_image("crypto_destroy_tfm");
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.core_proto_id("crypto_destroy_tfm")
            .expect("destroy proves its shape");
    }

    #[test]
    fn core_dispatch_wrong_arity_refuses() {
        // D4.1: a 2-arg skcipher is drift, never validated.
        let mut img = Img::new();
        let anon = img.anon();
        let req_off = img.str("skcipher_request");
        let req_id = img.rec(req_off, KIND_STRUCT, 0, 64, b"");
        let req_ptr = img.rec(anon, KIND_PTR, 0, req_id, b"");
        let ret_id = img.int("int", 4);
        let aux = proto_aux(&[(0, req_ptr), (0, req_ptr)]);
        let proto = img.rec(anon, KIND_FUNC_PROTO, 2, ret_id, &aux);
        let name_off = img.str("crypto_skcipher_encrypt");
        img.rec(name_off, KIND_FUNC, 0, proto, b"");
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .core_proto_id("crypto_skcipher_encrypt")
            .expect_err("arity drift refuses");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("exactly 1")),
            "arity-specific refusal: {err:?}"
        );
    }

    #[test]
    fn core_dispatch_wrong_pointee_refuses() {
        // D4.1: skcipher over the aead request keys the join on a
        // stranger's address — drift, never validated.
        let bytes = core_op_image("crypto_skcipher_encrypt", "aead_request");
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .core_proto_id("crypto_skcipher_encrypt")
            .expect_err("pointee drift refuses");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("wrong STRUCT")),
            "pointee-specific refusal: {err:?}"
        );
    }

    #[test]
    fn core_dispatch_non_core_symbol_refuses() {
        // D4.1: the dispatcher only knows core symbols (a route
        // symbol is a programming error, loud by construction).
        let bytes = core_op_image("crypto_ahash_update", "ahash_request");
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .core_proto_id("crypto_ahash_update")
            .expect_err("non-core symbol refuses");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("non-core symbol")),
            "dispatch-guard refusal: {err:?}"
        );
    }

    /// Exact 5-arg akcipher sync image: `(tfm, src, slen, dst,
    /// dlen)` with `arg0` a PTR at STRUCT `crypto_akcipher`,
    /// buffer PTRs, u32 length words, and a signed int return.
    fn akcipher_sync_image(name: &str) -> Vec<u8> {
        akcipher_sync_image_shaped(name, ("unsigned int", 4), true)
    }

    /// Akcipher sync image with a swappable length word (`len`) and
    /// swappable buffer shape (`buffers_ptr`: PTR pair vs bare INTs)
    /// for the refusal fixtures below.
    fn akcipher_sync_image_shaped(name: &str, len: (&str, u32), buffers_ptr: bool) -> Vec<u8> {
        let mut img = Img::new();
        let anon = img.anon();
        let tfm_name = img.str("crypto_akcipher");
        img.rec(tfm_name, KIND_STRUCT, 0, 128, &[]);
        let tfm_ptr = img.rec(anon, KIND_PTR, 0, 1, &[]);
        let u8_id = img.int("unsigned char", 1);
        let src = if buffers_ptr {
            img.rec(anon, KIND_PTR, 0, u8_id, &[])
        } else {
            u8_id
        };
        let len_id = img.int(len.0, len.1);
        let dst = if buffers_ptr {
            img.rec(anon, KIND_PTR, 0, u8_id, &[])
        } else {
            u8_id
        };
        let ret_id = img.int("int", 4);
        let aux = proto_aux(&[(0, tfm_ptr), (0, src), (0, len_id), (0, dst), (0, len_id)]);
        // The FUNC_PROTO/FUNC ids shift with the buffer shape, so
        // capture them instead of assuming positions.
        let proto = img.rec(anon, KIND_FUNC_PROTO, 5, ret_id, &aux);
        let func = img.str(name);
        img.rec(func, KIND_FUNC, 0, proto, &[]);
        img.image()
    }

    #[test]
    fn route_dispatch_akcipher_pair_accepts() {
        for name in [
            "crypto_akcipher_sync_encrypt",
            "crypto_akcipher_sync_decrypt",
        ] {
            let bytes = akcipher_sync_image(name);
            let btf = Btf::parse(&bytes).expect("fixture parses");
            btf.route_proto_id(name)
                .expect("akcipher route hook dispatches to its 5-arg check");
        }
    }

    #[test]
    fn route_dispatch_akcipher_refuses_u64_len() {
        // The BPF reads `slen`/`dlen` as 32-bit words (masked
        // `& 0xffff_ffff`): a 64-bit length word is drift.
        let bytes =
            akcipher_sync_image_shaped("crypto_akcipher_sync_encrypt", ("unsigned long", 8), true);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_akcipher_sync_encrypt"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_akcipher_refuses_signed_len() {
        // Tier-2 MINOR: the length words must be UNSIGNED — the
        // BPF adds the low word as an unsigned byte count, so a
        // signed `int` word (encoding 1) is drift even at the
        // right width (a `-1` would charge ~4G bytes).
        let bytes = akcipher_sync_image_shaped("crypto_akcipher_sync_decrypt", ("int", 4), true);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .route_proto_id("crypto_akcipher_sync_decrypt")
            .expect_err("signed length word must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not exactly UNSIGNED")),
            "encoding-specific refusal: {err:?}"
        );
    }

    #[test]
    fn route_dispatch_akcipher_refuses_nonpointer_buf() {
        // `src`/`dst` must be pointers: bare INT buffers are drift.
        let bytes =
            akcipher_sync_image_shaped("crypto_akcipher_sync_decrypt", ("unsigned int", 4), false);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_akcipher_sync_decrypt"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_akcipher_refuses_4arg() {
        // Per-symbol dispatch, not blanket acceptance: a 4-arg
        // sync prototype is drift (want exactly 5). The FUNC
        // targets the captured proto id (a hardcoded id can
        // self-target and pass at the wrong-kind check instead
        // of the arity gate).
        let mut img = Img::new();
        let anon = img.anon();
        let tfm_name = img.str("crypto_akcipher");
        img.rec(tfm_name, KIND_STRUCT, 0, 128, &[]);
        let tfm_ptr = img.rec(anon, KIND_PTR, 0, 1, &[]);
        let u8_id = img.int("unsigned char", 1);
        let src_ptr = img.rec(anon, KIND_PTR, 0, u8_id, &[]);
        let len_id = img.int("unsigned int", 4);
        let ret_id = img.int("int", 4);
        let aux = proto_aux(&[(0, tfm_ptr), (0, src_ptr), (0, len_id), (0, len_id)]);
        let proto = img.rec(anon, KIND_FUNC_PROTO, 4, ret_id, &aux);
        let func = img.str("crypto_akcipher_sync_encrypt");
        img.rec(func, KIND_FUNC, 0, proto, &[]);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .route_proto_id("crypto_akcipher_sync_encrypt")
            .expect_err("4-arg sync prototype must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("want exactly 5")),
            "arity-specific refusal: {err:?}"
        );
    }

    #[test]
    fn route_dispatch_akcipher_refuses_wrong_pointee() {
        // `arg0` at STRUCT `crypto_tfm` (not `crypto_akcipher`)
        // is drift: the chase root would mis-add `akcipher_base`.
        let mut img = Img::new();
        let anon = img.anon();
        let tfm_name = img.str("crypto_tfm");
        img.rec(tfm_name, KIND_STRUCT, 0, 64, &[]);
        let tfm_ptr = img.rec(anon, KIND_PTR, 0, 1, &[]);
        let u8_id = img.int("unsigned char", 1);
        let src_ptr = img.rec(anon, KIND_PTR, 0, u8_id, &[]);
        let len_id = img.int("unsigned int", 4);
        let dst_ptr = img.rec(anon, KIND_PTR, 0, u8_id, &[]);
        let ret_id = img.int("int", 4);
        let aux = proto_aux(&[
            (0, tfm_ptr),
            (0, src_ptr),
            (0, len_id),
            (0, dst_ptr),
            (0, len_id),
        ]);
        img.rec(anon, KIND_FUNC_PROTO, 5, ret_id, &aux);
        let func = img.str("crypto_akcipher_sync_decrypt");
        img.rec(func, KIND_FUNC, 0, 8, &[]);
        let entry_name = img.str("crypto_akcipher");
        img.rec(entry_name, KIND_STRUCT, 0, 128, &[]);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_akcipher_sync_decrypt"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_rival_akcipher_def_refuses() {
        // R2-M1 mirror of the ahash/shash rival tests: the
        // prototype's `crypto_akcipher` root is the SECOND
        // same-named STRUCT, so the bound first entry refuses.
        let mut img = Img::new();
        let anon = img.anon();
        let entry_name = img.str("crypto_akcipher");
        img.rec(entry_name, KIND_STRUCT, 0, 128, &[]); // [1] entry
        let rival_name = img.str("crypto_akcipher");
        img.rec(rival_name, KIND_STRUCT, 0, 64, &[]); // [2] rival
        let tfm_ptr = img.rec(anon, KIND_PTR, 0, 2, &[]); // [3] PTR -> rival
        let u8_id = img.int("unsigned char", 1); // [4]
        let src_ptr = img.rec(anon, KIND_PTR, 0, u8_id, &[]); // [5]
        let len_id = img.int("unsigned int", 4); // [6]
        let dst_ptr = img.rec(anon, KIND_PTR, 0, u8_id, &[]); // [7]
        let ret_id = img.int("int", 4); // [8]
        let aux = proto_aux(&[
            (0, tfm_ptr),
            (0, src_ptr),
            (0, len_id),
            (0, dst_ptr),
            (0, len_id),
        ]);
        img.rec(anon, KIND_FUNC_PROTO, 5, ret_id, &aux); // [9]
        let func = img.str("crypto_akcipher_sync_encrypt");
        img.rec(func, KIND_FUNC, 0, 9, &[]); // [10]
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .route_proto_id("crypto_akcipher_sync_encrypt")
            .expect_err("rival root must refuse");
        assert!(
            matches!(
                err,
                BtfError::IncompatibleDefinitions {
                    entry_id: 1,
                    linked_id: 2,
                    ..
                }
            ),
            "names entry vs rival: {err:?}"
        );
    }

    /// Exact 3-arg RNG reset image: `(tfm, seed, slen)` with
    /// `arg0` a PTR at STRUCT `crypto_rng`, `arg1` a seed-buffer
    /// PTR (pointer-shaped only — never blessed for reads), `arg2`
    /// an exact 32-bit UNSIGNED word, and a signed int return.
    fn rng_reset_image() -> Vec<u8> {
        rng_reset_image_shaped(("unsigned int", 4), true, 3, "crypto_rng", true)
    }

    /// RNG reset image with shape knobs for the refusal fixtures:
    /// `len` swaps the `slen` word, `seed_ptr` false makes the
    /// seed arg a bare INT, `nargs` sets the arity (3 accepts),
    /// `tfm_struct` names arg0's STRUCT (drift unless
    /// `crypto_rng`), and `ret_int` false makes the return VOID.
    fn rng_reset_image_shaped(
        len: (&str, u32),
        seed_ptr: bool,
        nargs: u32,
        tfm_struct: &str,
        ret_int: bool,
    ) -> Vec<u8> {
        let mut img = Img::new();
        let anon = img.anon();
        let tfm_name = img.str(tfm_struct);
        img.rec(tfm_name, KIND_STRUCT, 0, 64, &[]);
        let tfm_ptr = img.rec(anon, KIND_PTR, 0, 1, &[]);
        let u8_id = img.int("unsigned char", 1);
        let seed = if seed_ptr {
            img.rec(anon, KIND_PTR, 0, u8_id, &[])
        } else {
            u8_id
        };
        let len_id = img.int(len.0, len.1);
        let ret_id = if ret_int { img.int("int", 4) } else { 0 };
        let mut args = vec![(0, tfm_ptr), (0, seed), (0, len_id)];
        args.truncate(nargs as usize);
        while args.len() < nargs as usize {
            args.push((0, len_id));
        }
        let aux = proto_aux(&args);
        // The FUNC_PROTO/FUNC ids shift with the shape, so capture
        // them instead of assuming positions.
        let proto = img.rec(anon, KIND_FUNC_PROTO, nargs, ret_id, &aux);
        let func = img.str("crypto_rng_reset");
        img.rec(func, KIND_FUNC, 0, proto, &[]);
        img.image()
    }

    #[test]
    fn route_dispatch_rng_reset_accepts() {
        // v0.5.0 Issue 5: the reseed entry proves its 3-arg
        // `(tfm, seed, slen)` shape + signed int return.
        let bytes = rng_reset_image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.route_proto_id("crypto_rng_reset")
            .expect("rng reset route hook dispatches to its 3-arg check");
    }

    #[test]
    fn route_dispatch_rng_reset_refuses_arity() {
        // Per-symbol dispatch, not blanket acceptance: anything
        // but exactly 3 args is drift.
        for nargs in [0, 1, 2, 4, 5] {
            let bytes =
                rng_reset_image_shaped(("unsigned int", 4), true, nargs, "crypto_rng", true);
            let btf = Btf::parse(&bytes).expect("fixture parses");
            let err = btf
                .route_proto_id("crypto_rng_reset")
                .expect_err("arity drift must refuse");
            assert!(
                matches!(err, BtfError::BadPrototype { ref reason, .. }
                    if reason.contains("want exactly 3")),
                "arity-specific refusal for {nargs} args: {err:?}"
            );
        }
    }

    #[test]
    fn route_dispatch_rng_reset_refuses_wrong_pointee() {
        // `arg0` at STRUCT `crypto_tfm` (not `crypto_rng`) is
        // drift: the chase root would misread the frontend.
        let bytes = rng_reset_image_shaped(("unsigned int", 4), true, 3, "crypto_tfm", true);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_rng_reset"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_rng_reset_refuses_nonpointer_seed() {
        // The seed arg must be pointer-shaped (a bare INT seed is
        // drift — the register shape pins even though the buffer
        // is never read).
        let bytes = rng_reset_image_shaped(("unsigned int", 4), false, 3, "crypto_rng", true);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_rng_reset"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_rng_reset_refuses_u64_len() {
        // The BPF reads `slen` as a 32-bit word (masked
        // `& 0xffff_ffff`): a 64-bit length word is drift.
        let bytes = rng_reset_image_shaped(("unsigned long", 8), true, 3, "crypto_rng", true);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_rng_reset"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_rng_reset_refuses_signed_len() {
        // Akcipher twin (tier-2 MINOR): the length word must be
        // UNSIGNED — the BPF adds the low word as an unsigned
        // byte count, so a signed `int` word is drift even at
        // the right width (a `-1` would charge ~4G bytes).
        let bytes = rng_reset_image_shaped(("int", 4), true, 3, "crypto_rng", true);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .route_proto_id("crypto_rng_reset")
            .expect_err("signed length word must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not exactly UNSIGNED")),
            "encoding-specific refusal: {err:?}"
        );
    }

    #[test]
    fn route_dispatch_rng_reset_refuses_void_return() {
        // The reseed errno must be observable: a VOID return
        // carries no return class, so it refuses.
        let bytes = rng_reset_image_shaped(("unsigned int", 4), true, 3, "crypto_rng", false);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_rng_reset"),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn route_dispatch_rival_rng_def_refuses() {
        // R2-M1 mirror of the akcipher rival test: the
        // prototype's `crypto_rng` root is the SECOND
        // same-named STRUCT, so the bound first entry refuses.
        let mut img = Img::new();
        let anon = img.anon();
        let entry_name = img.str("crypto_rng");
        img.rec(entry_name, KIND_STRUCT, 0, 64, &[]); // [1] entry
        let rival_name = img.str("crypto_rng");
        img.rec(rival_name, KIND_STRUCT, 0, 32, &[]); // [2] rival
        let tfm_ptr = img.rec(anon, KIND_PTR, 0, 2, &[]); // [3] PTR -> rival
        let u8_id = img.int("unsigned char", 1); // [4]
        let seed_ptr = img.rec(anon, KIND_PTR, 0, u8_id, &[]); // [5]
        let len_id = img.int("unsigned int", 4); // [6]
        let ret_id = img.int("int", 4); // [7]
        let aux = proto_aux(&[(0, tfm_ptr), (0, seed_ptr), (0, len_id)]);
        img.rec(anon, KIND_FUNC_PROTO, 3, ret_id, &aux); // [8]
        let func = img.str("crypto_rng_reset");
        img.rec(func, KIND_FUNC, 0, 8, &[]); // [9]
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .route_proto_id("crypto_rng_reset")
            .expect_err("rival root must refuse");
        assert!(
            matches!(
                err,
                BtfError::IncompatibleDefinitions {
                    entry_id: 1,
                    linked_id: 2,
                    ..
                }
            ),
            "names entry vs rival: {err:?}"
        );
    }

    /// `crypto_alloc_tfm_node` fixture with shape knobs for the
    /// params-provenance validator
    /// ([`Btf::alloc_tfm_node_proto_id`]): `arg0_ptr` false makes
    /// arg0 a bare INT (non-pointer); `arg1` selects the
    /// frontend shape (0 = PTR at the bound `crypto_type`
    /// entry, 1 = bare INT, 2 = PTR at STRUCT `crypto_tfm`,
    /// 3 = PTR at a rival second `crypto_type` STRUCT);
    /// `ret` selects the return (0 = `void *`, 1 = VOID,
    /// 2 = INT, 3 = PTR at STRUCT `crypto_type` — the
    /// already-adjusted drift twin);
    /// `nargs` is the prototype arity (5 accepts; anything
    /// else refuses at the arity gate).
    fn alloc_tfm_node_image_shaped(arg0_ptr: bool, arg1: u32, ret: u32, nargs: u32) -> Vec<u8> {
        let mut img = Img::new();
        let anon = img.anon();
        let ctype_name = img.str("crypto_type");
        let ctype_entry = img.rec(ctype_name, KIND_STRUCT, 0, 64, &[]);
        // Tier-2 C5 BLOCKER: the positive shape names the leaf
        // `char` (all four BTF images do — `unsigned char`
        // refuses, pinned by its own tests).
        let u8_id = img.int("char", 1);
        let u32_id = img.int("unsigned int", 4);
        let int_id = img.int("int", 4);
        let name = if arg0_ptr {
            img.rec(anon, KIND_PTR, 0, u8_id, &[])
        } else {
            u8_id
        };
        let frontend = match arg1 {
            1 => u8_id,
            2 => {
                let tfm_name = img.str("crypto_tfm");
                let tfm_entry = img.rec(tfm_name, KIND_STRUCT, 0, 64, &[]);
                img.rec(anon, KIND_PTR, 0, tfm_entry, &[])
            }
            3 => {
                let rival_name = img.str("crypto_type");
                let rival_entry = img.rec(rival_name, KIND_STRUCT, 0, 64, &[]);
                img.rec(anon, KIND_PTR, 0, rival_entry, &[])
            }
            _ => img.rec(anon, KIND_PTR, 0, ctype_entry, &[]),
        };
        let mut args = vec![
            (0, name),
            (0, frontend),
            (0, u32_id),
            (0, u32_id),
            (0, int_id),
        ];
        args.truncate(nargs as usize);
        while args.len() < nargs as usize {
            args.push((0, u32_id));
        }
        let aux = proto_aux(&args);
        let ret_id = match ret {
            1 => 0,
            2 => int_id,
            3 => img.rec(anon, KIND_PTR, 0, ctype_entry, &[]),
            _ => img.rec(anon, KIND_PTR, 0, 0, &[]),
        };
        // Capture the proto id (never hardcode it — see the
        // `refuses_4arg` fixture note above).
        let proto = img.rec(anon, KIND_FUNC_PROTO, nargs, ret_id, &aux);
        let func = img.str("crypto_alloc_tfm_node");
        img.rec(func, KIND_FUNC, 0, proto, &[]);
        img.image()
    }

    #[test]
    fn alloc_tfm_node_exact_shape_accepts() {
        let bytes = alloc_tfm_node_image_shaped(true, 0, 0, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.alloc_tfm_node_proto_id()
            .expect("exact alloc shape validates");
    }

    #[test]
    fn alloc_tfm_node_wrong_arity_refuses() {
        let bytes = alloc_tfm_node_image_shaped(true, 0, 0, 4);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .alloc_tfm_node_proto_id()
            .expect_err("4-arg alloc prototype must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("want exactly 5")),
            "arity-specific refusal: {err:?}"
        );
    }

    #[test]
    fn alloc_tfm_node_nonpointer_name_refuses() {
        let bytes = alloc_tfm_node_image_shaped(false, 0, 0, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.alloc_tfm_node_proto_id(),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn alloc_tfm_node_nonpointer_frontend_refuses() {
        let bytes = alloc_tfm_node_image_shaped(true, 1, 0, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.alloc_tfm_node_proto_id(),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn alloc_tfm_node_wrong_frontend_struct_refuses() {
        // arg1 at STRUCT `crypto_tfm` (not `crypto_type`): the
        // `tfmsize` read would land in the wrong object.
        let bytes = alloc_tfm_node_image_shaped(true, 2, 0, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.alloc_tfm_node_proto_id(),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn alloc_tfm_node_rival_frontend_refuses() {
        // R2-M1: arg1 at the SECOND same-named STRUCT while the
        // bound entry is the first — refuses by id inequality.
        let bytes = alloc_tfm_node_image_shaped(true, 3, 0, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.alloc_tfm_node_proto_id(),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn alloc_tfm_node_void_return_refuses() {
        let bytes = alloc_tfm_node_image_shaped(true, 0, 1, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.alloc_tfm_node_proto_id(),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn alloc_tfm_node_nonpointer_return_refuses() {
        // The mem base must arrive as a pointer: an INT return
        // would add `tfmsize` to a scalar.
        let bytes = alloc_tfm_node_image_shaped(true, 0, 2, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.alloc_tfm_node_proto_id(),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn alloc_tfm_node_struct_return_refuses() {
        // Tier-2 C2: the return must be `void *` — a STRUCT
        // pointee (e.g. an already-adjusted `crypto_tfm *`) would
        // hand the `+tfmsize` chase a wrong base.
        let bytes = alloc_tfm_node_image_shaped(true, 0, 3, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .alloc_tfm_node_proto_id()
            .expect_err("struct return must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not a void pointer")),
            "pointee-specific refusal: {err:?}"
        );
    }

    #[test]
    fn alloc_row_exact_shape_accepts() {
        // Tier-2 C3 BLOCKER: the row proof accepts the exact
        // shape (it implies nothing about arg1/`void *` — those
        // stay in the enrichment proof).
        let bytes = alloc_tfm_node_image_shaped(true, 0, 0, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.alloc_row_proto_id().expect("exact row shape validates");
    }

    #[test]
    fn alloc_row_struct_return_accepts() {
        // Row/enrichment separation: a STRUCT-pointee return
        // rows fine (`ERR_PTR` is an address-range check) — the
        // row proof accepts what the enrichment proof refuses
        // (see `alloc_tfm_node_struct_return_refuses`).
        let bytes = alloc_tfm_node_image_shaped(true, 0, 3, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.alloc_row_proto_id().expect("any pointer return rows");
    }

    #[test]
    fn alloc_row_ignores_frontend() {
        // arg1 is unread by the row (name copy + return
        // classification only): a non-pointer arg1 still rows —
        // the enrichment proof refuses it (see
        // `alloc_tfm_node_nonpointer_frontend_refuses`).
        let bytes = alloc_tfm_node_image_shaped(true, 1, 0, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        btf.alloc_row_proto_id().expect("arg1 unpinned for the row");
    }

    #[test]
    fn alloc_row_void_return_refuses() {
        let bytes = alloc_tfm_node_image_shaped(true, 0, 1, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .alloc_row_proto_id()
            .expect_err("VOID return must refuse the row");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("return is VOID")),
            "void-specific refusal: {err:?}"
        );
    }

    #[test]
    fn alloc_row_nonpointer_return_refuses() {
        let bytes = alloc_tfm_node_image_shaped(true, 0, 2, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .alloc_row_proto_id()
            .expect_err("INT return must refuse the row");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("return is not a pointer")),
            "pointer-specific refusal: {err:?}"
        );
    }

    #[test]
    fn alloc_row_nonpointer_name_refuses() {
        let bytes = alloc_tfm_node_image_shaped(false, 0, 0, 5);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.alloc_row_proto_id(),
            Err(BtfError::BadPrototype { .. })
        ));
    }

    #[test]
    fn alloc_row_wrong_arity_refuses() {
        let bytes = alloc_tfm_node_image_shaped(true, 0, 0, 4);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .alloc_row_proto_id()
            .expect_err("4-arg alloc prototype must refuse the row");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("want exactly 5")),
            "arity-specific refusal: {err:?}"
        );
    }

    /// Row-proof image with a custom arg0 name leaf (tier-2 C4
    /// BLOCKER): FUNC `crypto_alloc_tfm_node` → exact 5-arg
    /// PROTO (arg0 PTR→leaf, the rest 4-byte INTs, `void *`
    /// return) so each leg of [`Btf::prove_char_leaf`] gets its
    /// own fixture.
    fn row_image_with_name_leaf(
        leaf_name: Option<&str>,
        size: u32,
        bits: u32,
        offset: u32,
        encoding: u32,
    ) -> Vec<u8> {
        let mut img = Img::new();
        let anon = img.anon();
        let leaf = match leaf_name {
            Some(name) => img.int_enc(name, size, bits, offset, encoding),
            None => img.int_enc_anon(size, bits, offset, encoding),
        };
        let name = img.rec(anon, KIND_PTR, 0, leaf, &[]);
        let u32_id = img.int("unsigned int", 4);
        let void_star = img.rec(anon, KIND_PTR, 0, 0, &[]);
        let args = [
            (0, name),
            (0, u32_id),
            (0, u32_id),
            (0, u32_id),
            (0, u32_id),
        ];
        let aux = proto_aux(&args);
        let proto = img.rec(anon, KIND_FUNC_PROTO, 5, void_star, &aux);
        let f = img.str("crypto_alloc_tfm_node");
        img.rec(f, KIND_FUNC, 0, proto, &[]);
        img.image()
    }

    #[test]
    fn alloc_row_bool_name_refuses() {
        // Tier-2 C4 BLOCKER: same storage width (1 byte) and
        // full 8 bits as plain-`char`, but BOOL-encoded — not
        // a string. The reason names the encoding, proving the
        // encoding leg fired (not the width leg).
        let bytes = row_image_with_name_leaf(Some("_Bool"), 1, 8, 0, 4);
        let b = Btf::parse(&bytes).expect("fixture parses");
        let err = b
            .alloc_row_proto_id()
            .expect_err("BOOL-encoded name leaf must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not plain char") && reason.contains("0x4")),
            "encoding-leg refusal: {err:?}"
        );
    }

    #[test]
    fn alloc_row_char_encoding_name_refuses() {
        // Tier-1 MINOR: CHAR-encoded (0x2) full-width leaf —
        // the remaining non-plain encoding bit refuses too.
        let bytes = row_image_with_name_leaf(Some("c"), 1, 8, 0, 2);
        let b = Btf::parse(&bytes).expect("fixture parses");
        let err = b
            .alloc_row_proto_id()
            .expect_err("CHAR-encoded name leaf must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not plain char") && reason.contains("0x2")),
            "encoding-leg refusal: {err:?}"
        );
    }

    #[test]
    fn alloc_row_unsigned_char_name_refuses() {
        // Tier-2 C5 BLOCKER: same shape as plain-`char`
        // (1 byte, full 8 bits, encoding none) but a
        // different declared type — the name leg refuses.
        let bytes = row_image_with_name_leaf(Some("unsigned char"), 1, 8, 0, 0);
        let b = Btf::parse(&bytes).expect("fixture parses");
        let err = b
            .alloc_row_proto_id()
            .expect_err("unsigned-char name leaf must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not `char'")),
            "name-leg refusal: {err:?}"
        );
    }

    #[test]
    fn alloc_row_anonymous_name_refuses() {
        // Tier-1 MINOR: same shape as plain-`char` but
        // anonymous (name_off 0) — anonymous is not `char`,
        // so the name leg refuses.
        let bytes = row_image_with_name_leaf(None, 1, 8, 0, 0);
        let b = Btf::parse(&bytes).expect("fixture parses");
        let err = b
            .alloc_row_proto_id()
            .expect_err("anonymous name leaf must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not `char'")),
            "name-leg refusal: {err:?}"
        );
    }

    #[test]
    fn alloc_row_bitfield_name_refuses() {
        // Tier-2 C4 BLOCKER: 1-bit value in 1-byte storage —
        // the full-value leg fires before encoding matters.
        let bytes = row_image_with_name_leaf(Some("x"), 1, 1, 0, 1);
        let b = Btf::parse(&bytes).expect("fixture parses");
        let err = b
            .alloc_row_proto_id()
            .expect_err("bitfield name leaf must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not a full eight-bit value")),
            "full-value-leg refusal: {err:?}"
        );
    }

    #[test]
    fn alloc_row_bits_before_encoding_order_pins() {
        // Tier-1 MINOR: 1-bit value AND BOOL encoding — the
        // full-value leg fires first, pinning leg order.
        let bytes = row_image_with_name_leaf(Some("x"), 1, 1, 0, 4);
        let b = Btf::parse(&bytes).expect("fixture parses");
        let err = b
            .alloc_row_proto_id()
            .expect_err("doubly-bad name leaf must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not a full eight-bit value")),
            "full-value leg fires before encoding: {err:?}"
        );
    }

    #[test]
    fn alloc_row_signed_char_accepts() {
        // Tier-2 C4 BLOCKER: SIGNED plain-`char` (the el9
        // shape) proves, like the UNSIGNED shape (host shape,
        // pinned by the exact-shape accept test). The byte read
        // is bit-identical either way.
        let bytes = row_image_with_name_leaf(Some("char"), 1, 8, 0, 1);
        let b = Btf::parse(&bytes).expect("fixture parses");
        b.alloc_row_proto_id()
            .expect("SIGNED plain-char must prove");
    }

    /// Lifecycle-alloc image with a custom arg0 name leaf
    /// (tier-2 C4 BLOCKER twin of
    /// [`row_image_with_name_leaf`]): FUNC
    /// `crypto_alloc_skcipher` → exact 3-arg PROTO
    /// (arg0 PTR→leaf, two 4-byte INTs) returning
    /// `struct crypto_skcipher *`.
    fn lifecycle_alloc_image_with_name_leaf(
        leaf_name: &str,
        size: u32,
        bits: u32,
        offset: u32,
        encoding: u32,
    ) -> Vec<u8> {
        let mut img = Img::new();
        let anon = img.anon();
        let leaf = img.int_enc(leaf_name, size, bits, offset, encoding);
        let name = img.rec(anon, KIND_PTR, 0, leaf, &[]);
        let u32_id = img.int("unsigned int", 4);
        let sk = img.str("crypto_skcipher");
        let skcipher = img.rec(sk, KIND_STRUCT, 0, 8, &[]);
        let ret = img.rec(anon, KIND_PTR, 0, skcipher, &[]);
        let args = [(0, name), (0, u32_id), (0, u32_id)];
        let aux = proto_aux(&args);
        let proto = img.rec(anon, KIND_FUNC_PROTO, 3, ret, &aux);
        let f = img.str("crypto_alloc_skcipher");
        img.rec(f, KIND_FUNC, 0, proto, &[]);
        img.image()
    }

    #[test]
    fn lifecycle_alloc_bool_name_refuses() {
        // Tier-2 C4 BLOCKER twin: the lifecycle validator
        // refuses the same BOOL-encoded name leaf the
        // aggregate row validator refuses.
        let bytes = lifecycle_alloc_image_with_name_leaf("_Bool", 1, 8, 0, 4);
        let b = Btf::parse(&bytes).expect("fixture parses");
        let err = b
            .alloc_proto_id("crypto_alloc_skcipher", "crypto_skcipher")
            .expect_err("BOOL-encoded name leaf must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref name, ref reason, .. }
                if name.contains("crypto_alloc_skcipher")
                    && reason.contains("not plain char")),
            "twin encoding-leg refusal: {err:?}"
        );
    }

    #[test]
    fn lifecycle_alloc_unsigned_char_name_refuses() {
        // Tier-2 C5 BLOCKER twin: the lifecycle validator
        // refuses the same `unsigned char` leaf the aggregate
        // row validator refuses.
        let bytes = lifecycle_alloc_image_with_name_leaf("unsigned char", 1, 8, 0, 0);
        let b = Btf::parse(&bytes).expect("fixture parses");
        let err = b
            .alloc_proto_id("crypto_alloc_skcipher", "crypto_skcipher")
            .expect_err("unsigned-char name leaf must refuse");
        assert!(
            matches!(err, BtfError::BadPrototype { ref reason, .. }
                if reason.contains("not `char'")),
            "twin name-leg refusal: {err:?}"
        );
    }

    #[test]
    fn lifecycle_alloc_signed_char_accepts() {
        // Tier-1 MINOR: the SIGNED-accept twin the row side
        // has — same helper, but the twin call site proves
        // end to end.
        let bytes = lifecycle_alloc_image_with_name_leaf("char", 1, 8, 0, 1);
        let b = Btf::parse(&bytes).expect("fixture parses");
        b.alloc_proto_id("crypto_alloc_skcipher", "crypto_skcipher")
            .expect("SIGNED plain-char must prove on the twin");
    }

    #[test]
    fn route_dispatch_rival_request_def_refuses() {
        // R2-M1: the prototype's `ahash_request` root is the SECOND
        // same-named STRUCT (rival layout) — the bound entry is the
        // first, so the hook refuses instead of joining on one def
        // while KCFG reads at another's offsets.
        let mut img = Img::new();
        let anon = img.anon();
        let entry_name = img.str("ahash_request");
        img.rec(entry_name, KIND_STRUCT, 0, 64, &[]); // [1] entry
        let rival_name = img.str("ahash_request");
        img.rec(rival_name, KIND_STRUCT, 0, 128, &[]); // [2] rival
        img.rec(anon, KIND_PTR, 0, 2, &[]); // [3] PTR -> rival
        let ret = img.int("int", 4); // [4]
        let aux = proto_aux(&[(0, 3)]);
        img.rec(anon, KIND_FUNC_PROTO, 1, ret, &aux); // [5]
        let func = img.str("crypto_ahash_init");
        img.rec(func, KIND_FUNC, 0, 5, &[]); // [6]
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .route_proto_id("crypto_ahash_init")
            .expect_err("rival root must refuse");
        assert!(
            matches!(
                err,
                BtfError::IncompatibleDefinitions {
                    entry_id: 1,
                    linked_id: 2,
                    ..
                }
            ),
            "names entry vs rival: {err:?}"
        );
    }

    #[test]
    fn route_dispatch_rival_shash_desc_refuses() {
        // T1E-m3: mirror of the ahash rival test for the shash arm
        // — the prototype's `shash_desc` root is the SECOND
        // same-named STRUCT, so the bound first entry refuses (a
        // request-string swap on this arm would otherwise pass
        // silently).
        let mut img = Img::new();
        let anon = img.anon();
        let entry_name = img.str("shash_desc");
        img.rec(entry_name, KIND_STRUCT, 0, 8, &[]); // [1] entry
        let rival_name = img.str("shash_desc");
        img.rec(rival_name, KIND_STRUCT, 0, 16, &[]); // [2] rival
        let desc_ptr = img.rec(anon, KIND_PTR, 0, 2, &[]); // [3] desc PTR -> rival
        let u8_id = img.int("unsigned char", 1); // [4]
        let data_ptr = img.rec(anon, KIND_PTR, 0, u8_id, &[]); // [5] data PTR
        let len_id = img.int("unsigned int", 4); // [6]
        let ret_id = img.int("int", 4); // [7]
        let aux = proto_aux(&[(0, desc_ptr), (0, data_ptr), (0, len_id)]);
        img.rec(anon, KIND_FUNC_PROTO, 3, ret_id, &aux); // [8]
        let func = img.str("crypto_shash_update");
        img.rec(func, KIND_FUNC, 0, 8, &[]); // [9]
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .route_proto_id("crypto_shash_update")
            .expect_err("rival root must refuse");
        assert!(
            matches!(
                err,
                BtfError::IncompatibleDefinitions {
                    entry_id: 1,
                    linked_id: 2,
                    ..
                }
            ),
            "names entry vs rival: {err:?}"
        );
    }

    #[test]
    fn route_dispatch_unknown_symbol_is_programmer_error() {
        let bytes = shash_route_image(
            "crypto_shash_digest",
            3,
            "shash_desc",
            "int",
            ("unsigned int", 4),
        );
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(matches!(
            btf.route_proto_id("crypto_shash_digest"),
            Err(BtfError::BadBtf { .. })
        ));
    }

    /// `crypto_tfm` (size 8) with a plain-u32 `refcnt` at byte 4
    /// (boundary-contained: 4 + 4 == 8).
    fn tfm_with_u32_refcnt() -> Vec<u8> {
        let mut img = Img::new();
        let u32_id = img.int("unsigned int", 4);
        let tfm_name = img.str("crypto_tfm");
        let refcnt_name = img.str("refcnt");
        let aux = Img::member_aux(refcnt_name, u32_id, 4 * 8);
        img.rec(tfm_name, KIND_STRUCT, 1, 8, &aux);
        img.image()
    }

    #[test]
    fn r4_plain_u32_counter_accepts_at_boundary() {
        let bytes = tfm_with_u32_refcnt();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(
            btf.member_counter_in(bind(&btf, "crypto_tfm"), "crypto_tfm", "refcnt")
                .expect("u32 counter"),
            4
        );
    }

    /// `crypto_type` (size 72) with a `tfmsize` member of INT
    /// `leaf` at byte 68 (live shape, boundary-contained).
    fn ctype_with_tfmsize(leaf: &str) -> Vec<u8> {
        let mut img = Img::new();
        let leaf_id = img.int(leaf, 4);
        let ctype_name = img.str("crypto_type");
        let tfmsize_name = img.str("tfmsize");
        let aux = Img::member_aux(tfmsize_name, leaf_id, 68 * 8);
        img.rec(ctype_name, KIND_STRUCT, 1, 72, &aux);
        img.image()
    }

    #[test]
    fn u32_member_unsigned_accepts() {
        // Tier-2 C3: exact unsigned u32 leaf proves.
        let bytes = ctype_with_tfmsize("unsigned int");
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(
            btf.member_u32_in(bind(&btf, "crypto_type"), "crypto_type", "tfmsize")
                .expect("unsigned leaf"),
            68
        );
    }

    #[test]
    fn u32_member_signed_refuses() {
        // Tier-2 C3: same width/offset, SIGNED encoding — a `-1`
        // would read as a ~4G displacement, so the leaf refuses
        // (and the counter still accepts it: signedness is the
        // only delta this proof adds).
        let bytes = ctype_with_tfmsize("int");
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let root = bind(&btf, "crypto_type");
        let err = btf
            .member_u32_in(root, "crypto_type", "tfmsize")
            .expect_err("signed leaf must refuse");
        assert!(
            matches!(err, BtfError::BadBtf { ref reason }
                if reason.contains("not exactly UNSIGNED")),
            "encoding-specific refusal: {err:?}"
        );
        assert_eq!(
            btf.member_counter_in(root, "crypto_type", "tfmsize")
                .expect("counter tolerates signed"),
            68
        );
    }

    #[test]
    fn u32_member_struct_wrapper_refuses() {
        // Tier-2 C3: a 4-byte STRUCT member is not a scalar leaf
        // (the counter's wrapper branch would qualify it — the
        // value-add consumer must not).
        let mut img = Img::new();
        let u32_id = img.int("unsigned int", 4);
        let wrap_name = img.str("wrap");
        let val_name = img.str("val");
        let inner = Img::member_aux(val_name, u32_id, 0);
        let wrap_id = img.rec(wrap_name, KIND_STRUCT, 1, 4, &inner);
        let ctype_name = img.str("crypto_type");
        let tfmsize_name = img.str("tfmsize");
        let aux = Img::member_aux(tfmsize_name, wrap_id, 68 * 8);
        img.rec(ctype_name, KIND_STRUCT, 1, 72, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let root = bind(&btf, "crypto_type");
        assert!(
            btf.member_u32_in(root, "crypto_type", "tfmsize").is_err(),
            "struct wrapper must refuse the scalar proof"
        );
        assert_eq!(
            btf.member_counter_in(root, "crypto_type", "tfmsize")
                .expect("counter qualifies the wrapper"),
            68
        );
    }

    #[test]
    fn r4_wider_int_counter_refuses() {
        // A 64-bit counter reads a lying low word (0x1_0000_0001).
        let mut img = Img::new();
        let u64_id = img.int("unsigned long", 8);
        let tfm_name = img.str("crypto_tfm");
        let refcnt_name = img.str("refcnt");
        let aux = Img::member_aux(refcnt_name, u64_id, 0);
        img.rec(tfm_name, KIND_STRUCT, 1, 8, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(
            btf.member_counter_in(bind(&btf, "crypto_tfm"), "crypto_tfm", "refcnt")
                .is_err(),
            "u64 counter must refuse"
        );
    }

    #[test]
    fn r4_refcount_nesting_accepts() {
        // The real kernel chain: refcount_t { atomic_t refs; } (4B)
        // → atomic_t { int counter; } (4B) → int (4B).
        let mut img = Img::new();
        let int_id = img.int("int", 4);
        let atomic_name = img.str("atomic_t");
        let counter_name = img.str("counter");
        let aux = Img::member_aux(counter_name, int_id, 0);
        let atomic_id = img.rec(atomic_name, KIND_STRUCT, 1, 4, &aux);
        let refcount_name = img.str("refcount_t");
        let refs_name = img.str("refs");
        let aux = Img::member_aux(refs_name, atomic_id, 0);
        let refcount_id = img.rec(refcount_name, KIND_STRUCT, 1, 4, &aux);
        let tfm_name = img.str("crypto_tfm");
        let refcnt_name = img.str("refcnt");
        let aux = Img::member_aux(refcnt_name, refcount_id, 0);
        img.rec(tfm_name, KIND_STRUCT, 1, 4, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(
            btf.member_counter_in(bind(&btf, "crypto_tfm"), "crypto_tfm", "refcnt")
                .expect("refcount_t chain"),
            0
        );
    }

    #[test]
    fn r4_marker_before_counter_refuses() {
        // A changed wrapper with a marker word before the counter
        // (8 bytes — the first word's meaning is unproven).
        let mut img = Img::new();
        let int_id = img.int("int", 4);
        let wrap_name = img.str("wrapped_refc");
        let marker_name = img.str("marker");
        let refs_name = img.str("refs");
        let mut aux = Vec::new();
        aux.extend_from_slice(&Img::member_aux(marker_name, int_id, 0));
        aux.extend_from_slice(&Img::member_aux(refs_name, int_id, 4 * 8));
        let wrap_id = img.rec(wrap_name, KIND_STRUCT, 2, 8, &aux);
        let tfm_name = img.str("crypto_tfm");
        let refcnt_name = img.str("refcnt");
        let aux = Img::member_aux(refcnt_name, wrap_id, 0);
        img.rec(tfm_name, KIND_STRUCT, 1, 8, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(
            btf.member_counter_in(bind(&btf, "crypto_tfm"), "crypto_tfm", "refcnt")
                .is_err(),
            "marker-first wrapper must refuse"
        );
    }

    #[test]
    fn r4_counter_outside_parent_refuses() {
        // Corrupt/drifted BTF: the 4-byte read escapes the parent.
        let mut img = Img::new();
        let u32_id = img.int("unsigned int", 4);
        let tfm_name = img.str("crypto_tfm");
        let refcnt_name = img.str("refcnt");
        let aux = Img::member_aux(refcnt_name, u32_id, 4 * 8);
        img.rec(tfm_name, KIND_STRUCT, 1, 4, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .member_counter_in(bind(&btf, "crypto_tfm"), "crypto_tfm", "refcnt")
            .expect_err("escaping read must refuse");
        assert!(
            format!("{err:?}").contains("escapes"),
            "names containment: {err:?}"
        );
    }

    #[test]
    fn r4_shifted_or_narrow_int_counter_refuses() {
        // T07-R2-01: 4-byte storage proves nothing alone — a
        // shifted 16-bit value (offset 16) or a narrow 16-bit
        // value (offset 0) in a 4-byte container must refuse:
        // the BPF reads the full u32, not the value.
        for (bits, offset, why) in [(16u32, 16u32, "shifted"), (16, 0, "narrow")] {
            let mut img = Img::new();
            let v16_id = img.int_enc("narrow_t", 4, bits, offset, 0);
            let tfm_name = img.str("crypto_tfm");
            let refcnt_name = img.str("refcnt");
            let aux = Img::member_aux(refcnt_name, v16_id, 0);
            img.rec(tfm_name, KIND_STRUCT, 1, 8, &aux);
            let bytes = img.image();
            let btf = Btf::parse(&bytes).expect("fixture parses");
            let err = btf
                .member_counter_in(bind(&btf, "crypto_tfm"), "crypto_tfm", "refcnt")
                .expect_err("narrow/shifted counter must refuse");
            assert!(
                format!("{err:?}").contains("bits") || format!("{err:?}").contains("offset"),
                "{why} names the encoding: {err:?}"
            );
        }
    }

    #[test]
    fn r4_shifted_leaf_counter_refuses() {
        // T07-R2-01 nested arm: the refcount_t-shaped wrapper
        // with a shifted 16-bit leaf INT refuses — the leaf
        // proof is VALUE width, not storage width.
        let mut img = Img::new();
        let leaf_id = img.int_enc("shifted_counter", 4, 16, 16, 0);
        let atomic_name = img.str("atomic_t");
        let counter_name = img.str("counter");
        let aux = Img::member_aux(counter_name, leaf_id, 0);
        let atomic_id = img.rec(atomic_name, KIND_STRUCT, 1, 4, &aux);
        let tfm_name = img.str("crypto_tfm");
        let refcnt_name = img.str("refcnt");
        let aux = Img::member_aux(refcnt_name, atomic_id, 0);
        img.rec(tfm_name, KIND_STRUCT, 1, 4, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(
            btf.member_counter_in(bind(&btf, "crypto_tfm"), "crypto_tfm", "refcnt")
                .is_err(),
            "shifted leaf must refuse"
        );
    }

    #[test]
    fn r4_nested_carrier_escape_refuses() {
        // T07-R2-02: a purported 8-byte pointer at carrier offset
        // 8 inside a 4-byte anonymous carrier, inside a 64-byte
        // root — fits the root, escapes the carrier: the read
        // would chase an adjacent word as the member.
        let mut img = Img::new();
        let pointee_name = img.str("crypto_alg");
        let pointee_id = img.rec(pointee_name, KIND_STRUCT, 0, 64, &[]);
        let anon_off = img.str("");
        let ptr_id = img.rec(anon_off, KIND_PTR, 0, pointee_id, &[]);
        let carrier_name = img.str("carrier");
        let p_name = img.str("p");
        let aux = Img::member_aux(p_name, ptr_id, 8 * 8);
        let carrier_id = img.rec(carrier_name, KIND_STRUCT, 1, 4, &aux);
        let root_name = img.str("root");
        let aux = Img::member_aux(0, carrier_id, 0);
        img.rec(root_name, KIND_STRUCT, 1, 64, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        let err = btf
            .member_ptr_target_in(bind(&btf, "root"), "root", "p", "crypto_alg")
            .expect_err("carrier escape must refuse");
        assert!(
            format!("{err:?}").contains("escapes its 4-byte carrier"),
            "names the carrier: {err:?}"
        );
        // Contained twin: a 16-byte anonymous carrier with the
        // pointer at carrier offset 8 still resolves (the proof
        // refuses escapes, not nesting).
        let mut img = Img::new();
        let pointee_name = img.str("crypto_alg");
        let pointee_id = img.rec(pointee_name, KIND_STRUCT, 0, 64, &[]);
        let anon_off = img.str("");
        let ptr_id = img.rec(anon_off, KIND_PTR, 0, pointee_id, &[]);
        let carrier_name = img.str("carrier");
        let p_name = img.str("p");
        let aux = Img::member_aux(p_name, ptr_id, 8 * 8);
        let carrier_id = img.rec(carrier_name, KIND_STRUCT, 1, 16, &aux);
        let root_name = img.str("root");
        let aux = Img::member_aux(0, carrier_id, 0);
        img.rec(root_name, KIND_STRUCT, 1, 64, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(
            btf.member_ptr_target_in(bind(&btf, "root"), "root", "p", "crypto_alg")
                .map(|(off, _)| off)
                .expect("contained nesting resolves"),
            8
        );
    }

    #[test]
    fn r4_empty_embedded_refuses() {
        // T07-R2-02: a zero-size embedded struct proves no extent
        // — further offsets would add past it.
        let mut img = Img::new();
        let base_name = img.str("crypto_tfm");
        let base_id = img.rec(base_name, KIND_STRUCT, 0, 0, &[]);
        let sk_name = img.str("crypto_skcipher");
        let member_name = img.str("base");
        let aux = Img::member_aux(member_name, base_id, 0);
        img.rec(sk_name, KIND_STRUCT, 1, 8, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(
            btf.member_embedded_target_in(
                bind(&btf, "crypto_skcipher"),
                "crypto_skcipher",
                "base",
                "crypto_tfm"
            )
            .is_err(),
            "empty embedded must refuse"
        );
    }

    #[test]
    fn r3_narrow_byte_element_name_refuses() {
        // T07-R3-06: a 1-byte container with a 4-bit value is not a
        // byte the BPF can copy as a driver-name char — the
        // element encoding must prove 8-bit zero-offset, like
        // every other lifecycle read.
        let mut img = Img::new();
        let narrow = img.int_enc("narrow_char", 1, 4, 0, 0);
        let u32_id = img.int_enc("unsigned int", 4, 32, 0, 0);
        let mut aux = [0u8; 12];
        aux[0..4].copy_from_slice(&narrow.to_le_bytes());
        aux[4..8].copy_from_slice(&u32_id.to_le_bytes());
        aux[8..12].copy_from_slice(&64u32.to_le_bytes());
        let arr_name = img.str("");
        let arr_id = img.rec(arr_name, KIND_ARRAY, 0, 0, &aux);
        let alg_name = img.str("crypto_alg");
        let drv_name = img.str("cra_driver_name");
        let maux = Img::member_aux(drv_name, arr_id, 188 * 8);
        img.rec(alg_name, KIND_STRUCT, 1, 256, &maux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(
            btf.member_bytes_in(
                bind(&btf, "crypto_alg"),
                "crypto_alg",
                "cra_driver_name",
                64
            )
            .is_err(),
            "4-bit elements are not copyable bytes"
        );
    }

    #[test]
    fn r3_union_counter_views_must_agree() {
        // T07-R3-08: overlapping counter views must ALL prove,
        // regardless of member order — a full-width alias must not
        // launder a shifted sibling (and order must not decide).
        for raw_first in [true, false] {
            let mut img = Img::new();
            let raw = img.int_enc("unsigned int", 4, 32, 0, 0);
            let narrow = img.int_enc("narrow_t", 4, 16, 16, 0);
            let (a, b) = if raw_first {
                (raw, narrow)
            } else {
                (narrow, raw)
            };
            let v0 = img.str("v0");
            let v1 = img.str("v1");
            let mut aux = [0u8; 24];
            let (m0, m1) = (Img::member_aux(v0, a, 0), Img::member_aux(v1, b, 0));
            aux[0..12].copy_from_slice(&m0);
            aux[12..24].copy_from_slice(&m1);
            let u_name = img.str("counter_u");
            let u_id = img.rec(u_name, KIND_UNION, 2, 4, &aux);
            let tfm_name = img.str("crypto_tfm");
            let refcnt_name = img.str("refcnt");
            let maux = Img::member_aux(refcnt_name, u_id, 0);
            img.rec(tfm_name, KIND_STRUCT, 1, 8, &maux);
            let bytes = img.image();
            let btf = Btf::parse(&bytes).expect("fixture parses");
            assert!(
                btf.member_counter_in(bind(&btf, "crypto_tfm"), "crypto_tfm", "refcnt")
                    .is_err(),
                "raw_first={raw_first}: shifted sibling must refuse"
            );
        }
    }

    #[test]
    fn r4_pointer_and_embedded_outside_parent_refuse() {
        // member_ptr_target_in (8-byte read) and
        // member_embedded_target_in (full extent) prove containment.
        let mut img = Img::new();
        let pointee_name = img.str("crypto_alg");
        let pointee_id = img.rec(pointee_name, KIND_STRUCT, 0, 64, &[]);
        let ptr_name = img.str("");
        let ptr_id = img.rec(ptr_name, KIND_PTR, 0, pointee_id, &[]);
        let tfm_name = img.str("crypto_tfm");
        let alg_name = img.str("__crt_alg");
        let aux = Img::member_aux(alg_name, ptr_id, 4 * 8);
        img.rec(tfm_name, KIND_STRUCT, 1, 8, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(
            btf.member_ptr_target_in(
                bind(&btf, "crypto_tfm"),
                "crypto_tfm",
                "__crt_alg",
                "crypto_alg"
            )
            .is_err(),
            "pointer read [4..12) escapes the 8-byte parent"
        );
        // Contained twin (16-byte parent) passes the same proof.
        let mut img = Img::new();
        let pointee_name = img.str("crypto_alg");
        let pointee_id = img.rec(pointee_name, KIND_STRUCT, 0, 64, &[]);
        let ptr_name = img.str("");
        let ptr_id = img.rec(ptr_name, KIND_PTR, 0, pointee_id, &[]);
        let tfm_name = img.str("crypto_tfm");
        let alg_name = img.str("__crt_alg");
        let aux = Img::member_aux(alg_name, ptr_id, 4 * 8);
        img.rec(tfm_name, KIND_STRUCT, 1, 16, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(
            btf.member_ptr_target_in(
                bind(&btf, "crypto_tfm"),
                "crypto_tfm",
                "__crt_alg",
                "crypto_alg"
            )
            .map(|(off, _)| off)
            .expect("contained pointer"),
            4
        );
        // Embedded extent escaping the parent refuses too (a 16-byte
        // `base` at 8 inside a 16-byte parent).
        let mut img = Img::new();
        let base_name = img.str("crypto_tfm");
        let base_id = img.rec(base_name, KIND_STRUCT, 0, 16, &[]);
        let sk_name = img.str("crypto_skcipher");
        let member_name = img.str("base");
        let aux = Img::member_aux(member_name, base_id, 8 * 8);
        img.rec(sk_name, KIND_STRUCT, 1, 16, &aux);
        let bytes = img.image();
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(
            btf.member_embedded_target_in(
                bind(&btf, "crypto_skcipher"),
                "crypto_skcipher",
                "base",
                "crypto_tfm"
            )
            .is_err(),
            "embedded extent [8..24) escapes the 16-byte parent"
        );
    }

    /// Split-BTF base: `skcipher_request` (id 1) + signed `int` (id
    /// 2) — every module ref below `start_id` (= 3) routes here.
    fn split_base() -> Vec<u8> {
        let mut img = Img::new();
        let sreq = img.str("skcipher_request");
        img.rec(sreq, KIND_STRUCT, 0, 64, &[]);
        img.int("int", 4);
        img.image()
    }

    fn proto_aux(args: &[(u32, u32)]) -> Vec<u8> {
        let mut aux = Vec::new();
        for (name_off, ty) in args {
            aux.extend_from_slice(&name_off.to_le_bytes());
            aux.extend_from_slice(&ty.to_le_bytes());
        }
        aux
    }

    /// Module side of the cryptd shape: PTR→base-skcipher_request,
    /// `crypto_completion_t` typedef→that PTR, the 3-arg proto, the
    /// FUNC. Global ids assume the 2-record base above.
    fn split_module_cryptd(bias: u32) -> Vec<u8> {
        let mut img = Img::new_split(bias);
        let anon = img.anon();
        let ptr = img.rec(anon, KIND_PTR, 0, 1, &[]);
        assert_eq!(ptr, 1);
        let compl = img.str("crypto_completion_t");
        img.rec(compl, KIND_TYPEDEF, 0, 3, &[]);
        let proto = img.str("");
        let aux = proto_aux(&[(0, 3), (0, 2), (0, 4)]);
        img.rec(proto, KIND_FUNC_PROTO, 3, 0, &aux);
        let func = img.str("cryptd_skcipher_complete");
        img.rec(func, KIND_FUNC, 0, 5, &[]);
        img.image()
    }

    /// Module side of the fixture shape: `void *`, the 2-arg proto,
    /// the FUNC, PTR→base-skcipher_request, and `kxc_op` with
    /// `(run, tfm, req)` at (0, 8, 16).
    fn split_module_kxc(bias: u32) -> Vec<u8> {
        let mut img = Img::new_split(bias);
        let anon = img.anon();
        let voidptr = img.rec(anon, KIND_PTR, 0, 0, &[]);
        assert_eq!(voidptr, 1);
        let aux = proto_aux(&[(0, 3), (0, 2)]);
        img.rec(anon, KIND_FUNC_PROTO, 2, 0, &aux);
        let func = img.str("kxc_complete");
        img.rec(func, KIND_FUNC, 0, 4, &[]);
        img.rec(anon, KIND_PTR, 0, 1, &[]);
        let op = img.str("kxc_op");
        let run = img.str("run");
        let tfm = img.str("tfm");
        let req = img.str("req");
        let mut aux = Vec::new();
        aux.extend_from_slice(&Img::member_aux(run, 6, 0));
        aux.extend_from_slice(&Img::member_aux(tfm, 6, 8 * 8));
        aux.extend_from_slice(&Img::member_aux(req, 6, 16 * 8));
        img.rec(op, KIND_STRUCT, 3, 24, &aux);
        img.image()
    }

    const AES: [(&str, &str); 2] = [("crypto_aes_ctx", "key_length"), ("aes_enckey", "len")];

    /// Kernel types: `crypto_aes_ctx` with its length at 480, `aes_enckey`
    /// with its length at 4.
    fn aes_kernel(img: &mut Img) {
        img.int("unsigned int", 4);
        img.int("unsigned char", 1);
        for (name, member, at, size) in [
            ("crypto_aes_ctx", "key_length", 480, 484),
            ("aes_enckey", "len", 4, 256),
        ] {
            let (name, first, member) = (img.str(name), img.str("k"), img.str(member));
            let mut aux = Img::member_aux(first, 1, 0).to_vec();
            aux.extend_from_slice(&Img::member_aux(member, 1, at * 8));
            img.rec(name, KIND_STRUCT, 2, size, &aux);
        }
    }

    /// Struct `name` with members of these types at these offsets.
    fn holder(img: &mut Img, name: &str, members: &[(u32, u32)]) -> u32 {
        let name = img.str(name);
        let mut aux = Vec::new();
        for (kind, at) in members {
            let member = img.str("member");
            aux.extend_from_slice(&Img::member_aux(member, *kind, at * 8));
        }
        img.rec(name, KIND_STRUCT, members.len() as u32, 1024, &aux)
    }

    #[test]
    fn offset_inside_of_nested_structs_and_reserved_room() {
        let mut img = Img::new();
        aes_kernel(&mut img);
        // The first key counts, not the first member.
        holder(&mut img, "gcm", &[(2, 0), (3, 16), (4, 512)]);
        let inner = holder(&mut img, "inner", &[(4, 8)]);
        holder(&mut img, "outer", &[(inner, 32)]);
        let anon = img.anon();
        let mut room = |bytes: u32| {
            let aux = [2, 1, bytes].map(u32::to_le_bytes).concat();
            img.rec(anon, KIND_ARRAY, 0, 0, &aux)
        };
        let (fits, too_small) = (room(484), room(16));
        holder(&mut img, "raw", &[(too_small, 0), (fits, 64)]);
        holder(&mut img, "other", &[(1, 0), (too_small, 8)]);
        let bytes = img.image();
        let kernel = Btf::parse(&bytes).expect("parses");
        let types = SplitBtf::new(&kernel, &kernel);
        for (name, want) in [
            ("crypto_aes_ctx", Some(480)),
            ("gcm", Some(16 + 480)),
            ("outer", Some(32 + 8 + 4)),
            ("raw", Some(64 + 480)),
            ("other", None),
            ("missing", None),
        ] {
            assert_eq!(types.offset_inside(name, &AES), want, "{name}");
        }
    }

    /// The types of a module win, and two structs with one name must agree.
    #[test]
    fn offset_inside_of_structs_with_the_same_name() {
        let mut img = Img::new();
        aes_kernel(&mut img);
        holder(&mut img, "gcm", &[(4, 0)]);
        holder(&mut img, "same", &[(3, 0)]);
        holder(&mut img, "same", &[(3, 0), (4, 512)]);
        holder(&mut img, "differs", &[(3, 0)]);
        holder(&mut img, "differs", &[(4, 0)]);
        let bytes = img.image();
        let kernel = Btf::parse(&bytes).expect("parses");
        let mut img = Img::new_split(kernel.str_len() as u32);
        holder(&mut img, "gcm", &[(3, 16)]);
        let bytes = img.image();
        let module = Btf::parse(&bytes).expect("parses");
        let of_kernel = SplitBtf::new(&kernel, &kernel);
        let of_module = SplitBtf::new(&kernel, &module);
        assert_eq!(of_kernel.offset_inside("gcm", &AES), Some(4));
        assert_eq!(of_module.offset_inside("gcm", &AES), Some(16 + 480));
        for types in [&of_kernel, &of_module] {
            assert_eq!(types.offset_inside("same", &AES), Some(480));
            assert_eq!(types.offset_inside("differs", &AES), None);
        }
    }

    #[test]
    fn split_cryptd_shape_validates_across_images() {
        let base_bytes = split_base();
        let base = Btf::parse(&base_bytes).expect("base parses");
        let module = split_module_cryptd(base.str_len() as u32);
        let module = Btf::parse(&module).expect("module parses");
        let split = SplitBtf::new(&base, &module);
        // Module FUNC is local id 4 → global 3 + 4 - 1 = 6.
        assert_eq!(
            split
                .cryptd_proto_id("cryptd_skcipher_complete", 1)
                .expect("cryptd shape"),
            6
        );
    }

    /// Kernel image with a built-in cryptd whose arg0 has type `arg0`:
    /// the split fixture's records, all in one image.
    fn built_in_cryptd(arg0: u32) -> Vec<u8> {
        let mut img = Img::new();
        let sreq = img.str("skcipher_request");
        img.rec(sreq, KIND_STRUCT, 0, 64, &[]);
        img.int("int", 4);
        let anon = img.anon();
        let ptr = img.rec(anon, KIND_PTR, 0, 1, &[]);
        assert_eq!(ptr, 3);
        let aux = proto_aux(&[(0, arg0), (0, 2), (0, 3)]);
        img.rec(anon, KIND_FUNC_PROTO, 3, 0, &aux);
        let func = img.str("cryptd_skcipher_complete");
        img.rec(func, KIND_FUNC, 0, 4, &[]);
        let func = img.str("kxc_complete");
        img.rec(func, KIND_FUNC, 0, 4, &[]);
        img.image()
    }

    #[test]
    fn a_built_in_cryptd_resolves_in_the_kernel_image() {
        use crate::btf_resolve::built_in_callback;
        use crate::kcrypto_lifecycle::profile::{LifecycleProfile, manifest};
        let sites = manifest(LifecycleProfile::RequestLifecycle).callbacks;
        let [cryptd, fixture] = sites else {
            panic!("two callback sites: {sites:?}");
        };
        let image = built_in_cryptd(3);
        let kernel = Btf::parse(&image).expect("kernel parses");
        assert_eq!(built_in_callback(&kernel, cryptd, 1), Ok(Some(5)));
        // The fixture is never part of a kernel, whatever carries its name.
        assert_eq!(built_in_callback(&kernel, fixture, 1), Ok(None));
        // Another prototype is refused, not attached and not "absent".
        let image = built_in_cryptd(2);
        let kernel = Btf::parse(&image).expect("kernel parses");
        assert!(matches!(
            built_in_callback(&kernel, cryptd, 1),
            Err(BtfError::BadPrototype { .. })
        ));
        // cryptd is a module that is not loaded.
        let image = split_base();
        let kernel = Btf::parse(&image).expect("kernel parses");
        assert_eq!(built_in_callback(&kernel, cryptd, 1), Ok(None));
    }

    #[test]
    fn split_kxc_shape_and_op_req_validate() {
        let base_bytes = split_base();
        let base = Btf::parse(&base_bytes).expect("base parses");
        let module = split_module_kxc(base.str_len() as u32);
        let module = Btf::parse(&module).expect("module parses");
        let split = SplitBtf::new(&base, &module);
        assert_eq!(split.kxc_proto_id("kxc_complete").expect("kxc shape"), 5);
        assert_eq!(split.kxc_op_req(1).expect("op->req"), 16);
    }

    #[test]
    fn split_rival_skcipher_request_refuses_r4n2() {
        // A module-local STRUCT `skcipher_request` (dedup drift):
        // arg0 resolving at the module def instead of the bound
        // base entry refuses — the join must key on one def.
        let base_bytes = split_base();
        let base = Btf::parse(&base_bytes).expect("base parses");
        let mut img = Img::new_split(base.str_len() as u32);
        let anon = img.anon();
        let rival = img.str("skcipher_request");
        img.rec(rival, KIND_STRUCT, 0, 64, &[]);
        img.rec(anon, KIND_PTR, 0, 3, &[]);
        let compl = img.str("crypto_completion_t");
        img.rec(compl, KIND_TYPEDEF, 0, 4, &[]);
        let aux = proto_aux(&[(0, 4), (0, 2), (0, 5)]);
        img.rec(anon, KIND_FUNC_PROTO, 3, 0, &aux);
        let func = img.str("cryptd_skcipher_complete");
        img.rec(func, KIND_FUNC, 0, 6, &[]);
        let mbytes = img.image();
        let module = Btf::parse(&mbytes).expect("module parses");
        let split = SplitBtf::new(&base, &module);
        let err = split
            .cryptd_proto_id("cryptd_skcipher_complete", 1)
            .expect_err("rival def must refuse");
        assert!(
            matches!(err, BtfError::IncompatibleDefinitions { .. }),
            "names the rival def: {err:?}"
        );
    }

    #[test]
    fn split_op_req_drift_refuses() {
        let base_bytes = split_base();
        let base = Btf::parse(&base_bytes).expect("base parses");
        // Missing `req` member.
        let mut img = Img::new_split(base.str_len() as u32);
        let anon = img.anon();
        let op = img.str("kxc_op");
        let run = img.str("run");
        img.rec(anon, KIND_PTR, 0, 1, &[]);
        let aux = Img::member_aux(run, 3, 0);
        img.rec(op, KIND_STRUCT, 1, 8, &aux);
        let mbytes = img.image();
        let module = Btf::parse(&mbytes).expect("module parses");
        let split = SplitBtf::new(&base, &module);
        assert!(
            matches!(split.kxc_op_req(1), Err(BtfError::MissingMember { .. })),
            "missing req refuses"
        );
        // `req` at the wrong pointee (base INT, not a STRUCT).
        let mut img = Img::new_split(base.str_len() as u32);
        let anon = img.anon();
        let op = img.str("kxc_op");
        let req = img.str("req");
        img.rec(anon, KIND_PTR, 0, 2, &[]);
        let aux = Img::member_aux(req, 3, 0);
        img.rec(op, KIND_STRUCT, 1, 8, &aux);
        let mbytes = img.image();
        let module = Btf::parse(&mbytes).expect("module parses");
        let split = SplitBtf::new(&base, &module);
        assert!(
            matches!(split.kxc_op_req(1), Err(BtfError::BadPrototype { .. })),
            "wrong pointee refuses"
        );
    }

    #[test]
    fn split_strings_route_concatenated_space() {
        // Offsets below the base length resolve in the BASE
        // strtab (shared names); at/above it, in the MODULE
        // strtab (live cryptd image: all 75 named records).
        let base_bytes = split_base();
        let base = Btf::parse(&base_bytes).expect("base parses");
        let mbytes = split_module_kxc(base.str_len() as u32);
        let module = Btf::parse(&mbytes).expect("module parses");
        let split = SplitBtf::new(&base, &module);
        assert_eq!(
            split.module_str(1).expect("base string"),
            b"skcipher_request"
        );
        let bias = base.str_len() as u32;
        assert_eq!(split.module_str(bias).expect("module empty"), b"");
        assert!(split.module_str(u32::MAX).is_err(), "wild offset refuses");
    }

    #[test]
    fn split_proto_drift_refuses() {
        let base_bytes = split_base();
        let base = Btf::parse(&base_bytes).expect("base parses");
        // kxc arg0 retyped (PTR at base STRUCT, not void *).
        let mut img = Img::new_split(base.str_len() as u32);
        let anon = img.anon();
        img.rec(anon, KIND_PTR, 0, 1, &[]);
        let aux = proto_aux(&[(0, 3), (0, 2)]);
        img.rec(anon, KIND_FUNC_PROTO, 2, 0, &aux);
        let func = img.str("kxc_complete");
        img.rec(func, KIND_FUNC, 0, 4, &[]);
        let mbytes = img.image();
        let module = Btf::parse(&mbytes).expect("module parses");
        let split = SplitBtf::new(&base, &module);
        assert!(
            matches!(
                split.kxc_proto_id("kxc_complete"),
                Err(BtfError::BadPrototype { .. })
            ),
            "typed arg0 refuses"
        );
        // Missing function.
        let mbytes = split_module_kxc(base.str_len() as u32);
        let module = Btf::parse(&mbytes).expect("module parses");
        let split = SplitBtf::new(&base, &module);
        assert!(
            matches!(
                split.kxc_proto_id("kxc_nope"),
                Err(BtfError::MissingFunc { .. })
            ),
            "missing func refuses"
        );
    }

    /// Hermetic struct image for the `member_names` spike seam: a
    /// struct with plain members plus (when `with_anon`) one anonymous
    /// carrier hiding a member (the absence-proof edge: a listing that
    /// skips anonymous carriers would misreport the hidden member as
    /// missing).
    fn member_names_image(with_anon: bool) -> Vec<u8> {
        let mut img = Img::new();
        let word = img.int("unsigned int", 4);
        let mut aux = Vec::new();
        aux.extend_from_slice(&Img::member_aux(img.str("alpha"), word, 0));
        if with_anon {
            let mut carrier_aux = Vec::new();
            carrier_aux.extend_from_slice(&Img::member_aux(img.str("hidden"), word, 0));
            carrier_aux.extend_from_slice(&Img::member_aux(img.str("beta"), word, 32));
            let carrier = img.rec(img.anon(), KIND_STRUCT, 2, 8, &carrier_aux);
            aux.extend_from_slice(&Img::member_aux(img.anon(), carrier, 32));
        }
        aux.extend_from_slice(&Img::member_aux(
            img.str("omega"),
            word,
            if with_anon { 96 } else { 32 },
        ));
        let vlen = if with_anon { 3 } else { 2 };
        let size = if with_anon { 16 } else { 8 };
        let name_off = img.str("spike_struct");
        img.rec(name_off, KIND_STRUCT, vlen, size, &aux);
        img.image()
    }

    #[test]
    fn member_names_lists_named_members_in_order() {
        let bytes = member_names_image(false);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(
            btf.member_names("spike_struct").expect("lists members"),
            vec!["alpha", "omega"]
        );
    }

    #[test]
    fn member_names_descends_anonymous_carriers() {
        // The spike-critical edge: `hidden` lives inside an anonymous
        // carrier — the listing must surface it (absence proofs that
        // miss hidden members are unsound).
        let bytes = member_names_image(true);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert_eq!(
            btf.member_names("spike_struct").expect("lists members"),
            vec!["alpha", "hidden", "beta", "omega"]
        );
    }

    #[test]
    fn member_names_missing_struct_is_missing_type() {
        let bytes = member_names_image(false);
        let btf = Btf::parse(&bytes).expect("fixture parses");
        assert!(
            matches!(
                btf.member_names("no_such_struct"),
                Err(BtfError::MissingType { .. })
            ),
            "unknown struct refuses MissingType"
        );
    }
}

mod library;
