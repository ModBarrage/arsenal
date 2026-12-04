//! The Encoding Standard's `Shift_JIS` decoder and encoder (Windows code page
//! 932, also labeled `windows-31j`), table-driven from the held
//! `index-jis0208.txt`.
//!
//! The index carries JIS X 0208 with NEC row 13, the NEC-selected IBM rows and
//! the IBM extensions; on every two-byte cell CP932.TXT assigns it equals
//! Microsoft's CP932.TXT (the tests check all 7,724). The two differ in two places, and this
//! module follows the Standard in both: byte 0x80 decodes to U+0080 (CP932.TXT
//! leaves it undefined), and the user-defined leads 0xF0–0xF9, which no held
//! CP932 table maps, decode into the Private Use Area U+E000–U+E757 (the
//! Standard's "interoperable legacy from Windows known as EUDC").
//!
//! ```
//! use charset::shift_jis;
//! assert_eq!(shift_jis::decode(b"\x82\xb1\x82\xf1 ok"), "こん ok");
//! assert_eq!(shift_jis::decode(b"\x82\x22"), "\u{fffd}\"");
//! assert_eq!(shift_jis::decode_strict(b"\x82\x22"), Err(shift_jis::DecodeError { offset: 0 }));
//! assert_eq!(shift_jis::encode("こん ok").unwrap(), b"\x82\xb1\x82\xf1 ok");
//! ```

use std::fmt;
use std::sync::OnceLock;

mod index;

use index::JIS0208;

/// The first byte of a malformed sequence, or of a lead byte cut off by the
/// end of input, at `offset` in the decoded slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecodeError {
    /// Byte offset of the sequence's first byte.
    pub offset: usize,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid Shift_JIS byte sequence at offset {}",
            self.offset
        )
    }
}

impl std::error::Error for DecodeError {}

/// A character `Shift_JIS` cannot represent, at byte `offset` in the encoded
/// string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncodeError {
    /// The character with no encoding.
    pub ch: char,
    /// Its byte offset in the UTF-8 input.
    pub offset: usize,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "U+{:04X} at offset {} has no Shift_JIS encoding",
            u32::from(self.ch),
            self.offset
        )
    }
}

impl std::error::Error for EncodeError {}

/// One handler outcome: a code point, or an error, with the bytes it consumed.
enum Step {
    Char(char, usize),
    Error(usize),
}

/// The Standard's handler applied at the start of `bytes` (never empty).
fn step(bytes: &[u8]) -> Step {
    let byte = bytes[0];
    match byte {
        0x00..=0x80 => Step::Char(char::from(byte), 1),
        0xa1..=0xdf => Step::Char(scalar(0xff61 - 0xa1 + u32::from(byte)), 1),
        0x81..=0x9f | 0xe0..=0xfc => match bytes.get(1) {
            None => Step::Error(1),
            Some(&trail) => match pair(byte, trail) {
                Some(ch) => Step::Char(ch, 2),
                // An ASCII trailing byte is restored and decoded on its own.
                None if trail.is_ascii() => Step::Error(1),
                None => Step::Error(2),
            },
        },
        _ => Step::Error(1),
    }
}

/// The code point for a lead and trailing byte, or `None` (an error).
fn pair(leading: u8, trail: u8) -> Option<char> {
    let offset = if trail < 0x7f { 0x40 } else { 0x41 };
    let leading_offset = if leading < 0xa0 { 0x81 } else { 0xc1 };
    if !matches!(trail, 0x40..=0x7e | 0x80..=0xfc) {
        return None;
    }
    let pointer = (u32::from(leading) - leading_offset) * 188 + u32::from(trail) - offset;
    if (8836..=10715).contains(&pointer) {
        // 0xE000 - 8836 + pointer stays within U+E000..=U+E757.
        return Some(scalar(0xe000 + pointer - 8836));
    }
    match usize::try_from(pointer).ok().and_then(|p| JIS0208.get(p)) {
        Some(&code) if code != 0 => Some(scalar(u32::from(code))),
        _ => None,
    }
}

fn scalar(code: u32) -> char {
    // Every value reaching here is a BMP scalar outside the surrogates: the
    // generator asserts it for the index, and the ranges above are fixed.
    char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// Decode with replacement, as the Standard's decode does for `Shift_JIS`.
///
/// Each error yields one U+FFFD: an invalid byte, a lead byte at the end of
/// input, or a lead byte whose trailing byte forms no assigned pair. When that
/// trailing byte is ASCII it is not consumed and decodes on its own, so an
/// ASCII delimiter is never masked. Empty input returns `""`.
#[must_use]
pub fn decode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match step(&bytes[at..]) {
            Step::Char(ch, len) => {
                text.push(ch);
                at += len;
            }
            Step::Error(len) => {
                text.push(char::REPLACEMENT_CHARACTER);
                at += len;
            }
        }
    }
    text
}

/// Decode, failing at the first error [`decode`] would replace.
///
/// # Errors
///
/// [`DecodeError`] gives the offset of the byte that starts the first
/// malformed sequence.
pub fn decode_strict(bytes: &[u8]) -> Result<String, DecodeError> {
    let mut text = String::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match step(&bytes[at..]) {
            Step::Char(ch, len) => {
                text.push(ch);
                at += len;
            }
            Step::Error(_) => return Err(DecodeError { offset: at }),
        }
    }
    Ok(text)
}

/// Code points to their index `Shift_JIS` pointer, sorted by code point: the
/// first pointer for each code point in the index without pointers 8272–8835.
fn encode_index() -> &'static [(u16, u16)] {
    static TABLE: OnceLock<Vec<(u16, u16)>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table: Vec<(u16, u16)> = Vec::with_capacity(JIS0208.len());
        for (pointer, &code) in (0u16..).zip(JIS0208.iter()) {
            if code != 0 && !(8272..=8835).contains(&pointer) {
                table.push((code, pointer));
            }
        }
        // A stable sort keeps the first pointer first among equal code points.
        table.sort_by_key(|&(code, _)| code);
        table.dedup_by_key(|&mut (code, _)| code);
        table
    })
}

/// Encode with the Standard's `Shift_JIS` encoder, failing on the first
/// character it cannot represent (its fatal mode).
///
/// ASCII and U+0080 are one byte, as are U+00A5 (to 0x5C), U+203E (to 0x7E)
/// and the halfwidth katakana U+FF61–U+FF9F. U+2212 encodes as U+FF0D. Other
/// characters take the first matching pointer of the index outside pointers
/// 8272–8835, so a character with two encodings gets the JIS X 0208 or IBM one.
/// Private Use Area characters, the decoded user-defined area included, are
/// not encodable.
///
/// # Errors
///
/// [`EncodeError`] names the first unencodable character and its byte offset
/// in `text`.
pub fn encode(text: &str) -> Result<Vec<u8>, EncodeError> {
    let mut bytes = Vec::with_capacity(text.len());
    for (offset, ch) in text.char_indices() {
        match encode_char(ch).ok_or(EncodeError { ch, offset })? {
            Encoded::One(byte) => bytes.push(byte),
            Encoded::Two(pair) => bytes.extend_from_slice(&pair),
        }
    }
    Ok(bytes)
}

enum Encoded {
    One(u8),
    Two([u8; 2]),
}

/// The Standard's encoder handler for one code point, or `None` (an error).
fn encode_char(ch: char) -> Option<Encoded> {
    let code = match u32::from(ch) {
        code @ 0x00..=0x80 => return u8::try_from(code).ok().map(Encoded::One),
        0xa5 => return Some(Encoded::One(0x5c)),
        0x203e => return Some(Encoded::One(0x7e)),
        code @ 0xff61..=0xff9f => return u8::try_from(code - 0xff61 + 0xa1).ok().map(Encoded::One),
        0x2212 => 0xff0d,
        code => u16::try_from(code).ok()?,
    };
    let table = encode_index();
    let pointer = table[table.binary_search_by_key(&code, |&(c, _)| c).ok()?].1;
    let leading = pointer / 188;
    let leading_offset = if leading < 0x1f { 0x81 } else { 0xc1 };
    let trailing = pointer % 188;
    let offset = if trailing < 0x3f { 0x40 } else { 0x41 };
    // pointer <= 11103, so both bytes fit; try_from only satisfies the types.
    Some(Encoded::Two([
        u8::try_from(leading + leading_offset).ok()?,
        u8::try_from(trailing + offset).ok()?,
    ]))
}
