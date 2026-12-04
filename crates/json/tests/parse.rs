//! Parser grammar, number-literal and lenient-mode contracts over the public API.
#![forbid(unsafe_code)]

use json::{Error, Number, Value, number, parse, parse_lenient, string};

#[test]
fn number_literal_and_unsigned_errors_are_pinned() {
    for literal in ["-0", "-12.3e+2", "1.2300E-04"] {
        let value = parse(literal.as_bytes()).unwrap();
        let Value::Number(number) = &value else {
            panic!("number")
        };
        assert_eq!(number.as_str(), literal);
        assert_eq!(number.as_u64(), Err(Error::UnsignedInteger));
        assert_eq!(value.encode(), literal);
    }
    assert_eq!(
        parse(b"18446744073709551615").unwrap().as_u64(),
        Ok(u64::MAX)
    );
    for literal in ["18446744073709551616", "-0", "-1", "1.5", "1e0"] {
        assert_eq!(
            parse(literal.as_bytes()).unwrap().as_u64(),
            Err(Error::UnsignedInteger)
        );
    }
    assert_eq!(Number::from(u64::MAX).as_str(), "18446744073709551615");
    assert_eq!(Number::from(u64::MAX).as_u64(), Ok(u64::MAX));
    assert_eq!(Value::Null.as_u64(), Err(Error::ExpectedInteger));
    assert_eq!(
        Value::String("1".into()).as_u64(),
        Err(Error::ExpectedInteger)
    );
}

#[test]
fn union_rejections_surrogates_and_round_trip() {
    for bad in [
        "01",
        "1.",
        "[1,]",
        "{\"a\":1,\"a\":2}",
        "\"\\uDC00\"",
        "true false",
        "\"\n\"",
        "{\"a\":}",
        "\"\\uD800\\u0041\"",
    ] {
        assert!(parse(bad.as_bytes()).is_err(), "{bad}");
    }
    let value = parse(br#"{"a":[null,true,false,-12.3e+2],"b":"\uD834\uDD1E\n"}"#).unwrap();
    assert_eq!(value.field("b").unwrap().as_str().unwrap(), "𝄞\n");
    assert_eq!(parse(value.encode().as_bytes()).unwrap(), value);
    for literal in ["-12.3e+2", "1.2300E-04", "18446744073709551615"] {
        assert_eq!(parse(literal.as_bytes()).unwrap().encode(), literal);
    }
    assert_eq!(number(u64::MAX).as_u64().unwrap(), u64::MAX);
    assert_eq!(
        parse(b"18446744073709551616").unwrap().as_u64(),
        Err(Error::UnsignedInteger)
    );
}

#[test]
fn lenient_keeps_the_last_duplicate_key() {
    let input = br#"{"b":1,"a":[true,null],"b":"two"}"#;
    assert_eq!(parse(input), Err(Error::DuplicateField));
    let value = parse_lenient(input).unwrap();
    assert_eq!(value.get("b"), Some(&string("two")));
    assert_eq!(
        value.get("a"),
        Some(&Value::Array(vec![Value::Bool(true), Value::Null]))
    );
    assert_eq!(
        parse_lenient(br#"{"o":{"k":1,"k":{"k":2}}}"#)
            .unwrap()
            .encode(),
        r#"{"o":{"k":{"k":2}}}"#
    );
}

#[test]
fn lenient_replaces_unpaired_surrogates() {
    for (input, expected) in [
        (r#""\ud83d""#, "\u{fffd}"),
        (r#""\ude00""#, "\u{fffd}"),
        (r#""\ud83dx""#, "\u{fffd}x"),
        (r#""\ud83d\n""#, "\u{fffd}\n"),
        (r#""\ud83d\u0041""#, "\u{fffd}A"),
        (r#""\ud83d\ud83d\ude00""#, "\u{fffd}\u{1F600}"),
        (r#""\ude00\ud83d\ude00""#, "\u{fffd}\u{1F600}"),
        (r#""\uD83D\uDE00""#, "\u{1F600}"),
    ] {
        assert_eq!(
            parse_lenient(input.as_bytes()),
            Ok(string(expected)),
            "{input}"
        );
    }
    assert_eq!(parse(br#""\ud83d""#), Err(Error::Syntax));
    assert_eq!(parse(br#""\ude00""#), Err(Error::UnicodeScalar));
    assert_eq!(parse(br#""\ud83d\u0041""#), Err(Error::Surrogate));
}

#[test]
fn lenient_keeps_every_other_refusal() {
    for bad in [
        r#""\ud83d\ude0""#,
        r#""\ud83d\u""#,
        "{\"a\":1,}",
        "[1] 2",
        "\"\n\"",
        "01",
        "\"\\x\"",
    ] {
        assert!(parse_lenient(bad.as_bytes()).is_err(), "{bad}");
    }
    assert_eq!(parse_lenient(b"{\"a\":\"\xff\"}"), Err(Error::Utf8));
    let deep = format!("{}0{}", "[".repeat(66), "]".repeat(66));
    assert_eq!(parse_lenient(deep.as_bytes()), Err(Error::Depth));
}

#[test]
fn every_truncated_prefix_of_a_complete_object_is_rejected() {
    let input = br#"{"first":[true,false,null,-1.25e+3],"second":"\uD834\uDD1E"}"#;
    for n in 0..input.len() {
        assert!(parse(&input[..n]).is_err(), "cut {n}");
    }
    assert!(parse(input).is_ok());
    assert!(parse(format!("{}0{}", "[".repeat(66), "]".repeat(66)).as_bytes()).is_err());
}
