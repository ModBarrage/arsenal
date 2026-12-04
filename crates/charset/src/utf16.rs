//! Encoding Standard shared UTF-16 replacement decoding over a complete slice.
//! BOM detection, encoding precedence and newline normalization are separate.

use std::iter::FusedIterator;

/// Byte order of the input's UTF-16 code units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endian {
    /// Most significant byte first.
    Big,
    /// Least significant byte first.
    Little,
}

/// One decoded code point and the number of input bytes consumed for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scalar {
    /// A Unicode scalar value, or U+FFFD for an ill-formed input sequence.
    pub ch: char,
    /// Two for a code unit, four for a pair, one for an odd byte; a pending
    /// leading surrogate at EOF consumes its two bytes plus any odd byte.
    pub len: usize,
}

/// Lazily decode a complete slice, retaining every byte in the scalar lengths.
///
/// A leading surrogate followed by a non-trailing code unit emits U+FFFD with
/// length two; that next unit is decoded on the next iteration. At EOF, a
/// pending leading surrogate and any odd byte together produce one replacement.
/// No BOM is stripped and no newline is normalized. Scalar lengths sum to the
/// input length; the iterator stays exhausted after returning `None`.
pub fn decode(bytes: &[u8], endian: Endian) -> impl FusedIterator<Item = Scalar> {
    let mut remaining = bytes;
    let unit = move |bytes: &[u8]| match endian {
        Endian::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
        Endian::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
    };
    std::iter::from_fn(move || {
        if remaining.is_empty() {
            return None;
        }
        let (ch, len) = if remaining.len() == 1 {
            (char::REPLACEMENT_CHARACTER, 1)
        } else {
            let first = unit(remaining);
            if (0xd800..=0xdbff).contains(&first) {
                if remaining.len() < 4 {
                    // EOF clears both a pending surrogate and a pending byte
                    // in one error (shared UTF-16 decoder step 1).
                    (char::REPLACEMENT_CHARACTER, remaining.len())
                } else {
                    let second = unit(&remaining[2..]);
                    if (0xdc00..=0xdfff).contains(&second) {
                        let point =
                            0x10000 + ((u32::from(first) - 0xd800) << 10) + u32::from(second)
                                - 0xdc00;
                        (
                            char::from_u32(point).unwrap_or(char::REPLACEMENT_CHARACTER),
                            4,
                        )
                    } else {
                        // Leave the non-trailing unit for the next outcome.
                        (char::REPLACEMENT_CHARACTER, 2)
                    }
                }
            } else {
                (
                    char::from_u32(u32::from(first)).unwrap_or(char::REPLACEMENT_CHARACTER),
                    2,
                )
            }
        };
        remaining = &remaining[len..];
        Some(Scalar { ch, len })
    })
    .fuse()
}
