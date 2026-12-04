//! Literal vectors from held NIST publications and RFC 4231, never generated
//! by the implementation under test. Source paths name the held captures,
//! relative to their capture root.
#![forbid(unsafe_code)]
use sha256::{hmac_sha256, sha256};

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

#[test]
fn nist_one_and_two_block_messages() {
    // documents/specs/nist-sha256-example-values/nist-sha256-example-values.md:8,112–114.
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // Same source:117–118,312–314.
    assert_eq!(
        hex(&sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn incremental_updates_match_literal_nist_vectors_across_boundaries() {
    for (message, expected) in [
        (
            b"abc".as_slice(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ] {
        for split in 0..=message.len() {
            let mut hash = sha256::Sha256::default();
            hash.update(&message[..split]);
            hash.update(&[]);
            hash.update(&message[split..]);
            assert_eq!(hex(&hash.finish()), expected);
        }
    }
    for chunk in [1, 55, 56, 63, 64, 65, 65536] {
        let mut hash = sha256::Sha256::new();
        for bytes in vec![0; 1_000_000].chunks(chunk) {
            hash.update(bytes);
        }
        // Same additional NIST example as below, streamed with varying update sizes.
        assert_eq!(
            hex(&hash.finish()),
            "d29751f2649b32ff572b5e0a9f541ea660a50f94ff0beedfb0b692b924cc8025"
        );
    }
}

#[test]
fn nist_additional_byte_padding_and_multiblock_examples() {
    // documents/specs/nist-sha2-additional-example-values/nist-sha2-additional-example-values.md:38–39.
    assert_eq!(
        hex(&sha256(&[0xbd])),
        "68325720aabd7c82f30f554b313d0570c95accbb7dc4b5aae11204c08ffe732b"
    );
    // Same source:41–42.
    assert_eq!(
        hex(&sha256(&[0xc9, 0x8c, 0x8e, 0x55])),
        "7abc22c0ae5af26ce93dbb94433a0e0b2e119d014f8e7f65bd56c61ccccd9504"
    );
    for (byte, count, expected) in [
        // Same source:44–45, 47–48, 50–51, 53–54: both sides of padding/block boundaries.
        (
            0,
            55,
            "02779466cdec163811d078815c633f21901413081449002f24aa3e80f0b88ef7",
        ),
        (
            0,
            56,
            "d4817aa5497628e7c77e6b606107042bbba3130888c5f47a375e6179be789fbb",
        ),
        (
            0,
            57,
            "65a16cb7861335d5ace3c60718b5052e44660726da4cd13bb745381b235a1785",
        ),
        (
            0,
            64,
            "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
        ),
        // Same source:56–57,59–60,62–63,65–66.
        (
            0,
            1000,
            "541b3e9daa09b20bf85fa273e5cbd3e80185aa4ec298e765db87742b70138a53",
        ),
        (
            0x41,
            1000,
            "c2e686823489ced2017f6059b8b239318b6364f6dcd835d0a519105a1eadd6e4",
        ),
        (
            0x55,
            1005,
            "f4d62ddec0f3dd90ea1380fa16a5ff8dc4c54b21740650f24afc4120903552b0",
        ),
        (
            0,
            1_000_000,
            "d29751f2649b32ff572b5e0a9f541ea660a50f94ff0beedfb0b692b924cc8025",
        ),
    ] {
        assert_eq!(
            hex(&sha256(&vec![byte; count])),
            expected,
            "{count} bytes of {byte:02x}"
        );
    }
}

#[test]
fn rfc4231_cases_1_through_7() {
    // websites/www-rfc-editor-org/info/rfc4231.md:242–251 (case 1).
    assert_eq!(
        hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    // Same source:260–271 (case 2).
    assert_eq!(
        hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // Same source:301–316 (case 3).
    assert_eq!(
        hex(&hmac_sha256(&[0xaa; 20], &[0xdd; 50])),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );
    // Same source:325–340 (case 4).
    assert_eq!(
        hex(&hmac_sha256(&(1..=25).collect::<Vec<u8>>(), &[0xcd; 50])),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
    );
    // Same source:360–370 (case 5 specifies only the first 128 bits).
    assert_eq!(
        hex(&hmac_sha256(&[0x0c; 20], b"Test With Truncation")[..16]),
        "a3b6167473100ee06e0c796c2955552b"
    );
    // Same source:374–396 (case 6: key exceeds the block length).
    assert_eq!(
        hex(&hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    // Same source:419–447 (case 7: key and data both exceed the block length).
    assert_eq!(hex(&hmac_sha256(&[0xaa;131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.")), "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
}
