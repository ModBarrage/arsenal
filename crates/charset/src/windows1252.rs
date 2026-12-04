//! Windows-1252 byte-to-Unicode conversion without HTML input policy.

// Encoding Standard index-windows-1252.txt.raw, pointers 0–31.
// SHA-256: 2c5fa192d566f92b8b9e6e116255b1f94016b4ece5b9dacb3b98be70b8c60795
// Pointers 32–127 map identically to bytes 0xa0–0xff.
const C1: [char; 32] = [
    '\u{20ac}', '\u{0081}', '\u{201a}', '\u{0192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02c6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008d}', '\u{017d}', '\u{008f}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02dc}', '\u{2122}', '\u{0161}', '\u{203a}', '\u{0153}', '\u{009d}', '\u{017e}', '\u{0178}',
];

/// Decode every byte using the Encoding Standard's Windows-1252 index.
///
/// This conversion is total, including bytes 0x81, 0x8d, 0x8f, 0x90 and 0x9d,
/// which map to their C1 control scalars. ASCII bytes, NUL, BOM-looking bytes
/// and line endings receive no special treatment. Empty input returns `""`.
///
/// ```
/// assert_eq!(charset::windows1252::decode(b"price: \x80"), "price: €");
/// ```
#[must_use]
pub fn decode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&byte| match byte {
            0x80..=0x9f => C1[usize::from(byte - 0x80)],
            _ => char::from(byte),
        })
        .collect()
}
