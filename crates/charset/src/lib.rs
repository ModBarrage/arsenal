//! The WHATWG Encoding Standard's label table, Windows-1252 conversion, BOM
//! signature detection, UTF-16 replacement decoding and `Shift_JIS` decoding
//! and encoding, without HTML policy.
//!
//! [`get_encoding`] resolves all held Standard labels, including recognized
//! encodings for which this crate provides no decoder. [`windows1252::decode`]
//! converts bytes without sniffing or newline policy. [`bom_sniff`] reports a
//! leading signature and its length; which encoding wins stays with the
//! caller, as the Standard's decode hook does. [`utf16::decode`] yields
//! replacement-decoded scalars with the count of input bytes each consumed.
//! [`shift_jis`] decodes and encodes Windows code page 932 text.
//! Binary-to-text codecs (base64, hex, percent, form) live in `encodings`.
//!
//! ```
//! assert_eq!(charset::get_encoding(" LATIN1 "), Some("windows-1252"));
//! assert_eq!(charset::windows1252::decode(b"price: \x80"), "price: €");
//! assert_eq!(charset::bom_sniff(b"\xEF\xBB\xBFA"), Some(("utf-8", 3)));
//! let text: String = charset::utf16::decode(b"\xE9\x00", charset::utf16::Endian::Little)
//!     .map(|scalar| scalar.ch)
//!     .collect();
//! assert_eq!(text, "é");
//! ```
#![forbid(unsafe_code)]

pub mod shift_jis;
pub mod utf16;
pub mod windows1252;

mod labels;

pub use labels::get_encoding;

/// Identify a leading Encoding Standard byte order mark and its byte length.
///
/// Returns the canonical encoding name, or `None` for absent or partial marks.
/// This detects the signature only; stripping it and encoding precedence are
/// the caller's policy.
#[must_use]
pub fn bom_sniff(bytes: &[u8]) -> Option<(&'static str, usize)> {
    match bytes {
        [0xef, 0xbb, 0xbf, ..] => Some(("utf-8", 3)),
        [0xfe, 0xff, ..] => Some(("utf-16be", 2)),
        [0xff, 0xfe, ..] => Some(("utf-16le", 2)),
        _ => None,
    }
}
