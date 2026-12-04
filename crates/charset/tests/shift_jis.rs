//! SPEC B10–B13: `Shift_JIS` decode and encode checked against Microsoft's
//! `CP932.TXT` (`tests/support/cp932_table.rs`, generated from the held capture
//! independently of the product's WHATWG index) for every single byte and
//! every lead/trail pair, and against the Encoding Standard's decoder steps
//! (encoding-spec-whatwg-org/index.md §12.3) where the two tables differ:
//! byte 0x80 and the user-defined leads 0xF0–0xF9.
#![forbid(unsafe_code)]

#[path = "support/cp932_table.rs"]
mod cp932_table;

use charset::shift_jis::{DecodeError, EncodeError, decode, decode_strict, encode};
use cp932_table::{MAPPED, UNDEFINED};
use std::collections::{BTreeMap, BTreeSet};

fn table() -> BTreeMap<u16, char> {
    pairs()
        .map(|(code, unicode)| (code, char::from_u32(u32::from(unicode)).unwrap()))
        .collect()
}

/// `(cp932 code, Unicode value)` in `CP932.TXT` order.
fn pairs() -> impl Iterator<Item = (u16, u16)> {
    MAPPED
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[code, unicode]| (code, unicode))
}

fn is_lead(byte: u8) -> bool {
    matches!(byte, 0x81..=0x9f | 0xe0..=0xfc)
}

#[test]
fn b10_every_single_byte_matches_cp932_txt_except_0x80() {
    let table = table();
    let undefined: BTreeSet<u16> = UNDEFINED.iter().copied().collect();
    for byte in 0..=255u8 {
        let code = u16::from(byte);
        if is_lead(byte) {
            assert!(
                undefined.contains(&code),
                "lead {byte:#04x} listed as undefined"
            );
            assert_eq!(decode_strict(&[byte]), Err(DecodeError { offset: 0 }));
            assert_eq!(
                decode(&[byte]),
                "\u{fffd}",
                "lead {byte:#04x} at end of input"
            );
        } else if let Some(&ch) = table.get(&code) {
            assert_eq!(
                decode_strict(&[byte]).unwrap(),
                ch.to_string(),
                "{byte:#04x}"
            );
            assert_eq!(decode(&[byte]), ch.to_string(), "{byte:#04x}");
        } else if byte == 0x80 {
            // CP932.TXT leaves it undefined; the Standard returns the byte.
            assert!(undefined.contains(&code));
            assert_eq!(decode_strict(&[0x80]).unwrap(), "\u{80}");
            assert_eq!(decode(&[0x80]), "\u{80}");
        } else {
            assert!(undefined.contains(&code), "{byte:#04x}");
            assert_eq!(decode_strict(&[byte]), Err(DecodeError { offset: 0 }));
            assert_eq!(decode(&[byte]), "\u{fffd}");
        }
    }
    // 0xA0 and 0xFD–0xFF are the non-lead bytes no table defines.
    let errors: Vec<u8> = (0..=255u8)
        .filter(|&b| !is_lead(b) && decode_strict(&[b]).is_err())
        .collect();
    assert_eq!(errors, [0xa0, 0xfd, 0xfe, 0xff]);
}

#[test]
fn b10_every_pair_matches_cp932_txt_or_the_standard_eudc_rule() {
    let table = table();
    let (mut mapped, mut eudc) = (0, 0);
    for lead in (0..=255u8).filter(|&b| is_lead(b)) {
        for trail in 0..=255u8 {
            let bytes = [lead, trail];
            let valid_trail = matches!(trail, 0x40..=0x7e | 0x80..=0xfc);
            if let Some(&ch) = table.get(&u16::from_be_bytes(bytes)) {
                mapped += 1;
                assert_eq!(
                    decode_strict(&bytes).unwrap(),
                    ch.to_string(),
                    "{bytes:02x?}"
                );
                assert_eq!(decode(&bytes), ch.to_string(), "{bytes:02x?}");
            } else if (0xf0..=0xf9).contains(&lead) && valid_trail {
                // Standard step 3.7: pointer 8836–10715 to U+E000 - 8836 + pointer.
                let offset = if trail < 0x7f { 0x40 } else { 0x41 };
                let pointer = (u32::from(lead) - 0xc1) * 188 + u32::from(trail) - offset;
                let ch = char::from_u32(0xe000 - 8836 + pointer).unwrap();
                eudc += 1;
                assert_eq!(
                    decode_strict(&bytes).unwrap(),
                    ch.to_string(),
                    "{bytes:02x?}"
                );
                assert_eq!(decode(&bytes), ch.to_string(), "{bytes:02x?}");
            } else {
                assert_eq!(
                    decode_strict(&bytes),
                    Err(DecodeError { offset: 0 }),
                    "{bytes:02x?}"
                );
                let expected = if trail.is_ascii() {
                    format!("\u{fffd}{}", char::from(trail))
                } else {
                    "\u{fffd}".to_owned()
                };
                assert_eq!(decode(&bytes), expected, "{bytes:02x?}");
            }
        }
    }
    assert_eq!((mapped, eudc), (7724, 1880));
    assert_eq!(decode(&[0xf0, 0x40]), "\u{e000}");
    assert_eq!(decode(&[0xf9, 0xfc]), "\u{e757}");
}

#[test]
fn b11_errors_replace_once_and_never_mask_ascii() {
    // Standard §1 security note: lead 0x82 must not mask the 0x22 delimiter.
    assert_eq!(decode(b"\x82\x22"), "\u{fffd}\"");
    assert_eq!(decode(b"\x81\x7f"), "\u{fffd}\u{7f}");
    assert_eq!(decode(b"\x85\x40"), "\u{fffd}@");
    assert_eq!(decode(b"\x85\x80"), "\u{fffd}");
    assert_eq!(decode(b"\x81\xfd"), "\u{fffd}");
    assert_eq!(decode(b"ab\x82"), "ab\u{fffd}");
    assert_eq!(
        decode(b"\xa0\xfd\xfe\xffz"),
        "\u{fffd}\u{fffd}\u{fffd}\u{fffd}z"
    );
    assert_eq!(decode(b""), "");
    assert_eq!(decode_strict(b""), Ok(String::new()));
    assert_eq!(decode_strict(b"ab\x82"), Err(DecodeError { offset: 2 }));
    assert_eq!(
        decode_strict(b"\x82\xa0\x82\x22"),
        Err(DecodeError { offset: 2 })
    );
    assert_eq!(
        DecodeError { offset: 2 }.to_string(),
        "invalid Shift_JIS byte sequence at offset 2"
    );
}

#[test]
fn b12_encode_gives_each_character_its_lowest_cp932_code_outside_0xed_0xef() {
    // Expected bytes from CP932.TXT alone: the index Shift_JIS pointer skips
    // pointers 8272-8835 (leads 0xED-0xEF) and takes the first remaining one,
    // and pointer order is code order, so the lowest other code wins.
    let mut expected: BTreeMap<char, u16> = BTreeMap::new();
    for (code, unicode) in pairs() {
        let ch = char::from_u32(u32::from(unicode)).unwrap();
        if !(0xed00..=0xefff).contains(&code) {
            let best = expected.entry(ch).or_insert(code);
            *best = (*best).min(code);
        }
    }
    assert_eq!(expected.len(), 7517);
    for (&ch, &code) in &expected {
        let bytes = if code <= 0xff {
            vec![u8::try_from(code).unwrap()]
        } else {
            code.to_be_bytes().to_vec()
        };
        assert_eq!(
            encode(&ch.to_string()).unwrap(),
            bytes,
            "{ch} U+{:04X}",
            u32::from(ch)
        );
    }
    // 7,915 codes for 7,517 characters: 398 two-byte duplicates (NEC row 13,
    // leads 0xED and 0xEE, and 15 IBM cells) encode to their other code.
    let not_self = pairs()
        .filter(|&(code, _)| code > 0xff)
        .filter(|&(code, _)| {
            let bytes = code.to_be_bytes();
            encode(&decode_strict(&bytes).unwrap()).unwrap() != bytes
        })
        .count();
    assert_eq!(not_self, 398);
}

#[test]
fn b12_encoder_special_cases_follow_the_standard() {
    assert_eq!(encode("\u{a5}\u{203e}").unwrap(), b"\x5c\x7e");
    assert_eq!(encode("\u{80}").unwrap(), b"\x80");
    assert_eq!(encode("\u{ff61}\u{ff9f}").unwrap(), b"\xa1\xdf");
    assert_eq!(encode("\u{2212}").unwrap(), encode("\u{ff0d}").unwrap());
    assert_eq!(encode("\u{2212}").unwrap(), b"\x81\x7c");
    // Pointer 8634 (0xEE, NEC-selected IBM) is skipped for 10716 (0xFA40).
    assert_eq!(encode("\u{2170}").unwrap(), b"\xfa\x40");
    assert_eq!(encode("\u{ffe2}").unwrap(), b"\x81\xca");
    assert_eq!(encode("\u{2460}").unwrap(), b"\x87\x40");
    assert_eq!(encode("").unwrap(), b"");
    assert_eq!(
        encode("a\u{e000}"),
        Err(EncodeError {
            ch: '\u{e000}',
            offset: 1
        })
    );
    assert_eq!(
        encode("é"),
        Err(EncodeError {
            ch: 'é', offset: 0
        })
    );
    assert_eq!(
        encode("こ😀"),
        Err(EncodeError {
            ch: '😀',
            offset: 3
        })
    );
    assert_eq!(
        EncodeError {
            ch: '\u{e000}',
            offset: 1
        }
        .to_string(),
        "U+E000 at offset 1 has no Shift_JIS encoding"
    );
}

#[test]
fn b13_operator_vectors() {
    // Byte strings and their expected text from another project's Shift_JIS
    // codec tests.
    assert_eq!(
        decode_strict(b"\x82\xb1\x82\xf1\x82\xc9\x82\xbf\x82\xcd").unwrap(),
        "こんにちは"
    );
    assert_eq!(
        decode_strict(b"\x82\x4f\x82\x50\x82\x51").unwrap(),
        "０１２"
    );
    assert_eq!(decode_strict(b"\x87\x40").unwrap(), "①");
    assert_eq!(decode_strict(b"\xed\x40").unwrap(), "纊");
    assert_eq!(decode_strict(b"\xfa\x40").unwrap(), "ⅰ");
    assert_eq!(decode_strict(b"\x81\x5c").unwrap(), "\u{2015}");
    assert_eq!(decode_strict(b"\xb1\xb2").unwrap(), "ｱｲ");
    assert_eq!(decode(b"\xb1\xb2\x82\xb1A\xfa\x40"), "ｱｲこAⅰ");
    assert_eq!(decode_strict(b"\x81\x7f"), Err(DecodeError { offset: 0 }));
    assert_eq!(decode_strict(b"\xfc\x4c"), Err(DecodeError { offset: 0 }));
    assert_eq!(decode_strict(b"\x85\x40"), Err(DecodeError { offset: 0 }));
}
