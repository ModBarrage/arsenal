//! Public grammar contracts not already pinned exactly by consumer tests.
#![forbid(unsafe_code)]

use json::{Error, Value, parse};

#[test]
fn depth_boundary_counts_the_root_as_zero() {
    // Crate docs: an empty container at depth MAX_DEPTH (64) is valid (65 arrays total).
    assert_eq!(json::MAX_DEPTH, 64);
    let accepted = format!("{}{}", "[".repeat(65), "]".repeat(65));
    let mut value = parse(accepted.as_bytes()).expect("empty array at depth 64");
    for depth in 0..64 {
        let Value::Array(mut items) = value else {
            panic!("expected array at depth {depth}");
        };
        assert_eq!(items.len(), 1, "array at depth {depth}");
        value = items.remove(0);
    }
    assert_eq!(value, Value::Array(vec![]));

    let refused = format!("{}{}", "[".repeat(66), "]".repeat(66));
    let error = parse(refused.as_bytes()).unwrap_err();
    assert_eq!(error, Error::Depth);
    assert_eq!(error.to_string(), "JSON nesting exceeds 64");

    // The same limit applies when objects contain the next value.
    let accepted = format!("{}{{}}{}", "{\"a\":".repeat(64), "}".repeat(64));
    let mut value = parse(accepted.as_bytes()).expect("empty object at depth 64");
    for depth in 0..64 {
        let Value::Object(mut fields) = value else {
            panic!("expected object at depth {depth}");
        };
        assert_eq!(fields.len(), 1, "object at depth {depth}");
        value = fields.remove("a").expect("contained field a");
    }
    assert_eq!(value, Value::Object(std::collections::BTreeMap::new()));

    let refused = format!("{}{{}}{}", "{\"a\":".repeat(65), "}".repeat(65));
    assert_eq!(
        parse(refused.as_bytes()),
        Err(Error::Depth),
        "empty object at depth 65"
    );
}

#[test]
fn refusal_classes_and_messages_are_exact() {
    // Each refusal class with its exact Display text.
    for (input, expected, message) in [
        (
            b"1.".as_slice(),
            Error::InvalidNumber,
            "invalid JSON number",
        ),
        (b"true false", Error::Trailing, "trailing JSON data"),
        (
            br#""\uD800\u0041""#,
            Error::Surrogate,
            "invalid JSON surrogate pair",
        ),
        (
            br#""\uDC00""#,
            Error::UnicodeScalar,
            "invalid JSON Unicode scalar",
        ),
        (br#""\q""#, Error::Escape, "invalid JSON escape"),
        (br#"{"a" 1}"#, Error::Syntax, "invalid JSON syntax"),
        (b"tru", Error::InvalidLiteral, "invalid JSON literal"),
        // JSON whitespace excludes form feed.
        (b"\x0c1", Error::InvalidValue, "invalid JSON value"),
    ] {
        let error = parse(input).unwrap_err();
        assert_eq!(error, expected, "input {input:?}");
        assert_eq!(error.to_string(), message, "input {input:?}");
    }
}

#[test]
fn escaped_controls_decode_to_their_literal_values() {
    for (input, expected) in [
        (br#""\b""#.as_slice(), "\u{8}"),
        (br#""\f""#, "\u{c}"),
        (br#""\/""#, "/"),
        (br#""\r""#, "\r"),
        (br#""\t""#, "\t"),
    ] {
        assert_eq!(
            parse(input).unwrap(),
            Value::String(expected.into()),
            "input {input:?}"
        );
    }
}

#[test]
fn surrogate_pair_accepts_the_last_low_surrogate() {
    assert_eq!(
        parse(br#""\uD800\uDFFF""#).unwrap(),
        Value::String("𐏿".into())
    );
}

#[test]
fn display_is_the_compact_encoding_and_from_str_is_strict_parse() {
    let input = br#"{"b":[null,true,-12.3e+2,"\u0001\"\\"],"a\"\\\u0001":{}}"#;
    let value = parse(input).unwrap();
    assert_eq!(
        format!("{value}"),
        r#"{"a\"\\\u0001":{},"b":[null,true,-12.3e+2,"\u0001\"\\"]}"#
    );
    assert_eq!(value.encode().parse::<Value>(), Ok(value));
    let Value::Number(number) = parse(b"1.2300E-04").unwrap() else {
        panic!("number");
    };
    assert_eq!(number.to_string(), "1.2300E-04");
    assert_eq!(AsRef::<str>::as_ref(&number), "1.2300E-04");
    assert_eq!(
        r#"{"a":1,"a":2}"#.parse::<Value>(),
        Err(Error::DuplicateField)
    );
    assert_eq!("[1] 2".parse::<Value>(), Err(Error::Trailing));
}

#[test]
fn obvious_conversions_build_the_matching_variant() {
    assert_eq!(Value::from(true), Value::Bool(true));
    assert_eq!(Value::from("text"), Value::String("text".into()));
    assert_eq!(
        Value::from(String::from("owned")),
        Value::String("owned".into())
    );
    let Value::Number(number) = json::number(7) else {
        panic!("number");
    };
    assert_eq!(Value::from(number.clone()), Value::Number(number));
    assert_eq!(
        Value::from(vec![Value::Null]),
        Value::Array(vec![Value::Null])
    );
    let fields = std::collections::BTreeMap::from([("k".to_owned(), Value::Null)]);
    assert_eq!(Value::from(fields.clone()), Value::Object(fields));
}

#[test]
fn values_and_errors_are_comparable_hashable_and_cloneable() {
    fn traits<T: Clone + Eq + std::hash::Hash + Send + Sync + 'static>() {}
    fn error<T: std::error::Error>() {}
    traits::<Value>();
    traits::<json::Number>();
    traits::<Error>();
    error::<Error>();
    let set: std::collections::HashSet<Value> = [json::number(1), json::number(1), Value::Null]
        .into_iter()
        .collect();
    assert_eq!(set.len(), 2);
    let error = Error::MissingField("k".into());
    assert_eq!(error.clone(), error);
}

/// A writer whose `fail`-th write fails and every other write succeeds, so a
/// dropped error shows as `Ok` instead of passing through.
struct FailOnce {
    fail: usize,
    calls: usize,
}

impl std::fmt::Write for FailOnce {
    fn write_str(&mut self, _: &str) -> std::fmt::Result {
        self.calls += 1;
        if self.calls == self.fail {
            Err(std::fmt::Error)
        } else {
            Ok(())
        }
    }
}

#[test]
fn display_returns_every_writer_error() {
    use std::fmt::Write;

    let value = parse(br#"{"k\"\u0001":[null,true,"s\\",-1.5e3,{}],"n":"x"}"#).unwrap();
    let Value::Object(fields) = &value else {
        panic!("object");
    };
    let number = fields["k\"\u{1}"].as_array().unwrap()[3].clone();
    let Value::Number(number) = number else {
        panic!("number");
    };
    for shown in [&value as &dyn std::fmt::Display, &number] {
        let mut count = FailOnce { fail: 0, calls: 0 };
        write!(count, "{shown}").unwrap();
        assert!(count.calls > 0);
        for fail in 1..=count.calls {
            let mut out = FailOnce { fail, calls: 0 };
            assert!(
                write!(out, "{shown}").is_err(),
                "write {fail} of {}",
                count.calls
            );
        }
    }
}

#[test]
fn b11_as_object_reads_fields_and_refuses_a_non_object() {
    let value = parse(br#"{"b":null,"a":[1]}"#).unwrap();
    let fields = value.as_object().unwrap();
    assert_eq!(fields.keys().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(fields["b"], Value::Null);
    assert!(parse(b"{}").unwrap().as_object().unwrap().is_empty());
    for other in ["null", "true", "1", "\"s\"", "[]"] {
        assert_eq!(
            parse(other.as_bytes()).unwrap().as_object(),
            Err(Error::ExpectedObject),
            "{other}"
        );
    }
}

#[test]
fn b12_number_from_i64_is_decimal_text() {
    for value in [-1_i64, -1000, i64::MIN, 0, i64::MAX] {
        let number = json::Number::from(value);
        assert_eq!(number.as_str(), value.to_string());
        assert_eq!(Value::from(number), json::signed(value));
    }
    assert_eq!(
        json::Number::from(i64::MIN).as_str(),
        "-9223372036854775808"
    );
}
