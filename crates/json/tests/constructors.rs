//! Public constructor and string encoding contracts.
#![forbid(unsafe_code)]

use json::{Error, Value, number, object, object_owned, parse, signed, string};

#[test]
fn b01_object_clones_sorts_and_keeps_the_last_repeated_key() {
    let fields = [("b", number(2)), ("a", string("x")), ("b", number(3))];
    assert_eq!(object(&fields).encode(), r#"{"a":"x","b":3}"#);
    assert_eq!(fields[0].1, number(2));
    assert_eq!(fields[1].1, string("x"));
    assert_eq!(fields[2].1, number(3));
}

#[test]
fn b02_object_owned_moves_pairs_and_equals_object() {
    let fields = [
        ("b", number(1)),
        ("a", object(&[("inner", number(2))])),
        ("b", number(3)),
    ];
    let expected = object(&fields);
    assert_eq!(object_owned(fields.clone()), expected);
    assert_eq!(object_owned(fields.to_vec()), expected);
    let mapped = [("b", 1), ("a", 2), ("b", 3)]
        .into_iter()
        .map(|(key, value)| {
            let value = if value == 2 {
                object(&[("inner", number(value))])
            } else {
                number(value)
            };
            (key, value)
        });
    assert_eq!(object_owned(mapped), expected);
    let text = String::from("moved, not cloned");
    let buffer = text.as_ptr();
    let Value::Object(map) = object_owned([("s", Value::String(text))]) else {
        panic!("expected object");
    };
    let Some(Value::String(moved)) = map.get("s") else {
        panic!("expected string");
    };
    assert_eq!(
        moved.as_ptr(),
        buffer,
        "the value's buffer moved, not a clone"
    );
    let empty = object_owned(Vec::<(&str, Value)>::new());
    assert_eq!(empty, object(&[]));
    assert_eq!(empty.encode(), "{}");
}

#[test]
fn b03_signed_literal_is_decimal_text() {
    for value in [0, 1, -1, 42, -1000, i64::MAX, i64::MIN] {
        let Value::Number(number) = signed(value) else {
            panic!("expected number");
        };
        let text = number.as_str();
        assert_eq!(text, value.to_string());
        assert_eq!(text.starts_with('-'), value < 0);
        let digits = text.strip_prefix('-').unwrap_or(text);
        assert!(digits == "0" || !digits.starts_with('0'));
    }
}

#[test]
fn b04_signed_encodes_like_a_parsed_literal() {
    for value in [0_i64, 1, -1, 42, -1000, i64::MAX, i64::MIN] {
        assert_eq!(
            signed(value).encode(),
            parse(value.to_string().as_bytes()).unwrap().encode()
        );
    }
}

#[test]
fn b05_negative_signed_refuses_as_u64() {
    for value in [-1_i64, i64::MIN, 42] {
        let built = signed(value);
        let parsed = parse(value.to_string().as_bytes()).unwrap();
        for candidate in [&built, &parsed] {
            let Value::Number(number) = candidate else {
                panic!("expected number");
            };
            let expected = if value < 0 {
                Err(Error::UnsignedInteger)
            } else {
                Ok(42)
            };
            assert_eq!(number.as_u64(), expected);
            assert_eq!(candidate.as_u64(), expected);
        }
    }
}

#[test]
fn b06_string_encoding_escapes_quote_backslash_and_controls_only() {
    assert_eq!(
        string("\"\\\u{0}\u{1f}\u{7f}é😀").encode(),
        "\"\\\"\\\\\\u0000\\u001f\u{7f}é😀\""
    );
    for code in 0_u32..0x20 {
        let c = char::from_u32(code).unwrap();
        assert_eq!(
            string(c.to_string()).encode(),
            format!("\"\\u{code:04x}\""),
            "U+{code:04X}"
        );
    }
}
