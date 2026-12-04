//! SPEC B06–B08: literal vectors and consumed-byte custody.
#![forbid(unsafe_code)]

use charset::{
    bom_sniff, get_encoding,
    utf16::{self, Endian, Scalar},
};
use std::iter::FusedIterator;

type BomCase = (&'static [u8], Option<(&'static str, usize)>);
type Utf16Case = (&'static [u8], &'static [(char, usize)]);

#[test]
fn b06_bom_signatures_partial_prefixes_and_canonical_names() {
    let cases: &[BomCase] = &[
        (b"\xEF\xBB\xBFA", Some(("utf-8", 3))),
        (b"\xFE\xFF", Some(("utf-16be", 2))),
        (b"\xFF\xFEA\x00", Some(("utf-16le", 2))),
        (b"\xEF\xBB", None),
        (b"\xFE", None),
        (b"A", None),
        (b"", None),
        (b"\xEF", None),
        (b"\xFF", None),
        (b"A\xEF\xBB\xBF", None),
        (b"\xEF\xBB\xBF\xFE\xFF", Some(("utf-8", 3))),
    ];
    for &(bytes, expected) in cases {
        assert_eq!(bom_sniff(bytes), expected, "{bytes:?}");
        if let Some((name, _)) = expected {
            assert_eq!(get_encoding(&name.to_ascii_uppercase()), Some(name));
        }
    }
    assert_eq!(get_encoding("UTF-16BE"), Some("utf-16be"));
}

fn check(bytes: &[u8], endian: Endian, expected: &[(char, usize)]) {
    let actual: Vec<Scalar> = utf16::decode(bytes, endian).collect();
    let expected: Vec<Scalar> = expected
        .iter()
        .map(|&(ch, len)| Scalar { ch, len })
        .collect();
    assert_eq!(actual, expected, "{bytes:?}, {endian:?}");
    assert_eq!(actual.iter().map(|s| s.len).sum::<usize>(), bytes.len());
}

#[test]
fn b07_well_formed_scalars_and_text_in_both_orders() {
    check(b"\x41\x00", Endian::Little, &[('A', 2)]);
    check(b"\x00\x41", Endian::Big, &[('A', 2)]);
    check(b"\x3D\xD8\x00\xDE", Endian::Little, &[('\u{1F600}', 4)]);
    check(b"\xD8\x3D\xDE\x00", Endian::Big, &[('\u{1F600}', 4)]);
    check(
        b"\x3D\xD8\x00\xDE\x41\x00",
        Endian::Little,
        &[('\u{1F600}', 4), ('A', 2)],
    );
    check(
        b"\xD8\x3D\xDE\x00\x00\x41",
        Endian::Big,
        &[('\u{1F600}', 4), ('A', 2)],
    );
    check(b"", Endian::Little, &[]);
    assert_eq!(
        utf16::decode(b"\xE9\x00", Endian::Little)
            .map(|s| s.ch)
            .collect::<String>(),
        "é"
    );
    // BOM handling and preprocessing belong to consumers, not this iterator.
    check(
        b"\xFF\xFE\x00\x00\x0D\x00",
        Endian::Little,
        &[('\u{FEFF}', 2), ('\0', 2), ('\r', 2)],
    );
}

#[test]
fn b07_iterator_is_fused() {
    fn assert_fused(_: &impl FusedIterator<Item = Scalar>) {}
    let mut input = utf16::decode(b"\x41\x00", Endian::Little);
    assert_fused(&input);
    assert_eq!(input.next(), Some(Scalar { ch: 'A', len: 2 }));
    for _ in 0..3 {
        assert_eq!(input.next(), None);
    }
    let mut empty = utf16::decode(b"", Endian::Little);
    assert_fused(&empty);
    assert_eq!(empty.next(), None);
    assert_eq!(empty.next(), None);
}

#[test]
fn b08_replacement_and_restored_units_keep_every_byte() {
    let cases: &[Utf16Case] = &[
        (b"\x00\xD8\x41\x00", &[('\u{FFFD}', 2), ('A', 2)]),
        (b"\x00\xD8\x41", &[('\u{FFFD}', 3)]),
        (b"\x00\xD8", &[('\u{FFFD}', 2)]),
        (b"\x00\xDC\x41", &[('\u{FFFD}', 2), ('\u{FFFD}', 1)]),
        (b"\x41", &[('\u{FFFD}', 1)]),
        (
            b"\x00\xD8\x3D\xD8\x00\xDE",
            &[('\u{FFFD}', 2), ('\u{1F600}', 4)],
        ),
    ];
    for &(bytes, expected) in cases {
        check(bytes, Endian::Little, expected);
        let mut big = bytes.to_vec();
        for pair in big.as_chunks_mut::<2>().0 {
            pair.swap(0, 1);
        }
        check(&big, Endian::Big, expected);
    }
    check(
        b"\xD8\x00\x00\x41",
        Endian::Big,
        &[('\u{FFFD}', 2), ('A', 2)],
    );
}

#[test]
fn b08_each_single_unit_and_odd_suffix_preserves_length() {
    for unit in 0..=u16::MAX {
        let expected = char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}');
        for (bytes, endian) in [
            (unit.to_le_bytes(), Endian::Little),
            (unit.to_be_bytes(), Endian::Big),
        ] {
            check(&bytes, endian, &[(expected, 2)]);
            let odd = [bytes[0], bytes[1], 0x41];
            if (0xD800..=0xDBFF).contains(&unit) {
                check(&odd, endian, &[('\u{FFFD}', 3)]);
            } else {
                check(&odd, endian, &[(expected, 2), ('\u{FFFD}', 1)]);
            }
        }
    }
}
