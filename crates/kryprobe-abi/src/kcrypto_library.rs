// SPDX-License-Identifier: GPL-3.0-or-later
//! The crypto library: what the sensor has to know about each function, and what
//! it says about a call.

/// Functions that `KLIBFN` has room for.
pub const KLIBFN_MAX: u32 = 192;

/// `KLIBFN` value: where the hook of a library function finds its facts.
/// Positions count from 1; 0 means that there is none.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LibraryFunction {
    /// Number of arguments.
    pub arguments: u8,
    /// Position of the length of the data.
    pub data_len: u8,
    /// Position of the length of the key.
    pub key_len: u8,
    /// Position of a pointer to a structure with the length of the key.
    pub key_in: u8,
    /// [`RETURNS_ERROR`], [`RETURNS_BOOL`] or 0 for nothing.
    pub returns: u8,
    /// [`OF_CALLER`], [`OF_NOBODY`], or 0 when nothing was filled in.
    pub known: u8,
    /// So many pieces of data with this length.
    pub pieces: u8,
    /// The structure at `key_in` only has a pointer to the one with the length:
    /// 1 + the position of that pointer in 8-byte words, or 0.
    pub key_via: u8,
    /// Where that structure keeps the length of the key.
    pub key_in_offset: u32,
    /// Length of the key when all keys of this function have the same, or 0.
    pub key_bytes: u32,
    /// Where the same structure keeps the length of the tag, or 0: the key
    /// comes first.
    pub tag_in_offset: u32,
    /// Length of the tag when it is always the same, or 0.
    pub tag_bytes: u16,
    /// Position of the length of the tag.
    pub tag_len: u8,
    /// The structure at `key_in` has so many keys, with the length of one.
    pub keys: u8,
}

/// Each caller of this function has rows of its own.
pub const OF_CALLER: u8 = 1;
/// The kernel calls this function for itself, whatever process runs: the rows
/// have no process. BLAKE2s, which the random number generator uses whenever a
/// process ends.
pub const OF_NOBODY: u8 = 2;

/// The function returns 0, or a negative error.
pub const RETURNS_ERROR: u8 = 1;
/// The function returns true, or false when it failed.
pub const RETURNS_BOOL: u8 = 2;

impl LibraryFunction {
    /// The value in map byte order.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 24] {
        let mut bytes = [0u8; 24];
        bytes[..8].copy_from_slice(&[
            self.arguments,
            self.data_len,
            self.key_len,
            self.key_in,
            self.returns,
            self.known,
            self.pieces,
            self.key_via,
        ]);
        bytes[8..12].copy_from_slice(&self.key_in_offset.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.key_bytes.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.tag_in_offset.to_le_bytes());
        bytes[20..22].copy_from_slice(&self.tag_bytes.to_le_bytes());
        bytes[22] = self.tag_len;
        bytes[23] = self.keys;
        bytes
    }
}

/// What the row hash of a library call says. It is no hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LibraryCall {
    /// Number of the function.
    pub function: u16,
    /// `KRES_…`.
    pub result: u8,
    /// `KCTX_…`.
    pub context: u8,
}

impl LibraryCall {
    /// Reads a row hash.
    #[must_use]
    pub fn of_hash(kh: u64) -> Self {
        Self {
            function: kh as u16,
            result: (kh >> 16) as u8,
            context: (kh >> 24) as u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_hash_says_everything_about_the_call() {
        let call = LibraryCall::of_hash(0x0201_000b);
        assert_eq!((call.function, call.result, call.context), (11, 1, 2));
    }

    #[test]
    fn the_bytes_are_those_of_the_structure() {
        let function = LibraryFunction {
            arguments: 7,
            data_len: 3,
            key_len: 0,
            key_in: 5,
            returns: RETURNS_BOOL,
            known: 1,
            pieces: 1,
            key_via: 9,
            key_in_offset: 0x0102_0304,
            key_bytes: 32,
            tag_in_offset: 0x0506_0708,
            tag_bytes: 16,
            tag_len: 4,
            keys: 2,
        };
        assert_eq!(size_of::<LibraryFunction>(), 24);
        assert_eq!(
            function.to_bytes(),
            [
                7, 3, 0, 5, 2, 1, 1, 9, 4, 3, 2, 1, 32, 0, 0, 0, 8, 7, 6, 5, 16, 0, 4, 2
            ]
        );
    }
}
