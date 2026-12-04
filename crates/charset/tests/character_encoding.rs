//! SPEC B04–B05: expected mappings come from the held Standard, not host codecs.
//! Infra capture infra-spec-whatwg-org/index.md:636 defines the trim set:
//! "ASCII whitespace is U+0009 TAB, U+000A LF, U+000C FF, U+000D CR, or U+0020 SPACE."
//! Vertical tab and Unicode spaces are deliberately rejected at the label edges.
#![forbid(unsafe_code)]

#[path = "support/character_tables.rs"]
mod character_tables;

use character_tables::{HIGH_CODE_POINTS, LABELS};
use charset::{get_encoding, windows1252};
use std::collections::BTreeSet;

#[test]
fn b04_all_256_bytes_match_the_pinned_index() {
    let input: Vec<u8> = (0..=255).collect();
    let expected: Vec<u32> = (0..128).chain(HIGH_CODE_POINTS).collect();
    let actual: Vec<u32> = windows1252::decode(&input).chars().map(u32::from).collect();
    assert_eq!(actual, expected);
    for byte in input {
        let actual: Vec<u32> = windows1252::decode(&[byte])
            .chars()
            .map(u32::from)
            .collect();
        assert_eq!(actual, [expected[usize::from(byte)]], "byte {byte:#04x}");
    }
}

#[test]
fn b04_empty_nul_bom_bytes_and_newlines_are_conversion_only() {
    assert_eq!(windows1252::decode(&[]), "");
    assert_eq!(windows1252::decode(b"a\0b\r\nc\rd"), "a\0b\r\nc\rd");
    assert_eq!(windows1252::decode(&[0xef, 0xbb, 0xbf]), "ï»¿");
    assert_eq!(
        windows1252::decode(&[0x81, 0x8d, 0x8f, 0x90, 0x9d]),
        "\u{81}\u{8d}\u{8f}\u{90}\u{9d}"
    );
}

#[test]
fn b05_every_captured_label_resolves_with_ascii_case_and_whitespace() {
    assert_eq!(LABELS.len(), 228);
    assert_eq!(
        LABELS
            .iter()
            .map(|&(label, _)| label)
            .collect::<BTreeSet<_>>()
            .len(),
        228
    );
    assert_eq!(
        LABELS
            .iter()
            .map(|&(_, name)| name)
            .collect::<BTreeSet<_>>()
            .len(),
        40
    );
    for (label, canonical) in LABELS {
        assert_eq!(get_encoding(label), Some(canonical), "{label:?}");
        assert_eq!(
            get_encoding(&label.to_ascii_uppercase()),
            Some(canonical),
            "{label:?}"
        );
        assert_eq!(
            get_encoding(&format!(
                " \t\n\x0c\r{}\r\x0c\n\t ",
                label.to_ascii_uppercase()
            )),
            Some(canonical),
            "{label:?}"
        );
        assert_eq!(
            get_encoding(canonical),
            Some(canonical),
            "canonical {canonical:?}"
        );
    }
}

#[test]
fn b05_unknown_labels_and_non_ascii_or_internal_whitespace_fail() {
    for label in [
        "",
        " \t\n\x0c\r",
        "latin-1",
        "utf_8",
        "utf -8",
        "utf\t8",
        "utf\n8",
        "utf-8\0",
        "\0utf-8",
        "\x0butf-8",
        "utf-8\x0b",
        "\u{a0}utf-8",
        "utf-8\u{a0}",
        "\u{2003}utf-8",
        "utf-8\u{2003}",
        "utＦ-8",
        "ſhift_jis",
    ] {
        assert_eq!(get_encoding(label), None, "{label:?}");
    }
    for whitespace in ['\t', '\n', '\x0c', '\r', ' '] {
        assert_eq!(
            get_encoding(&format!("{whitespace}UtF-8{whitespace}")),
            Some("utf-8")
        );
    }
    assert_eq!(get_encoding("ASCII"), Some("windows-1252"));
    assert_eq!(get_encoding("latin1"), Some("windows-1252"));
    assert_eq!(get_encoding("iso-2022-kr"), Some("replacement"));
    assert_eq!(get_encoding("sjis"), Some("shift_jis"));
}
