//! B13-B14: `parse_fields` accepts and refuses exactly what `parse` does and
//! returns `parse`'s top-level fields for the listed keys.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use json::{Error, Value, parse, parse_fields};

mod corpus;

use corpus::KEY_SETS;

type Fields = Result<Option<BTreeMap<String, Value>>, Error>;

/// The oracle: `parse`'s result cut down to the listed top-level keys.
fn projected(bytes: &[u8], keys: &[&str]) -> Fields {
    Ok(match parse(bytes)? {
        Value::Object(fields) => Some(
            fields
                .into_iter()
                .filter(|(key, _)| keys.contains(&key.as_str()))
                .collect(),
        ),
        _ => None,
    })
}

fn assert_equivalent(bytes: &[u8]) {
    for keys in KEY_SETS {
        assert_eq!(
            parse_fields(bytes, keys),
            projected(bytes, keys),
            "input {:?} keys {keys:?}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn b13_b14_every_wrapped_value_and_prefix_matches_parse() {
    let documents = corpus::wrapped();
    for bytes in &documents {
        assert_equivalent(bytes);
    }
    assert!(documents.len() > 10_000, "{} documents", documents.len());
}

#[test]
fn b13_invalid_utf8_and_depth_match_parse_wherever_they_sit() {
    for bytes in [
        b"\xff".as_slice(),
        b"{\"s\":\"\xff\"}",
        b"{\"a\":\"\xc3\"}",
        b"\"\xed\xa0\x80\"",
        b"{\"s\":1} \xff",
        b"{\"s\":tru} \xff",
    ] {
        assert_eq!(parse_fields(bytes, &["a"]), Err(Error::Utf8));
        assert_equivalent(bytes);
    }
    for depth in [63, 64, 65, 66] {
        for (open, close) in [("[", "]"), ("{\"s\":", "}"), ("{\"a\":", "}")] {
            let skipped = format!("{{\"s\":{}0{}}}", open.repeat(depth), close.repeat(depth));
            let wanted = format!("{{\"a\":{}0{}}}", open.repeat(depth), close.repeat(depth));
            let root = format!("{}0{}", open.repeat(depth), close.repeat(depth));
            for document in [skipped, wanted, root] {
                assert_equivalent(document.as_bytes());
            }
        }
    }
    // The root object is depth 0, so its member's 64th nested array is the
    // empty container at depth 64 and a 65th is one too deep.
    for (arrays, expected) in [(64, Ok(Some(BTreeMap::new()))), (65, Err(Error::Depth))] {
        let deep = format!("{{\"s\":{}{}}}", "[".repeat(arrays), "]".repeat(arrays));
        assert_eq!(parse_fields(deep.as_bytes(), &[]), expected, "{arrays}");
    }
}

#[test]
fn b14_returns_the_listed_fields_decoded_and_none_for_a_non_object() {
    let row = br#"{"stem":"x\u0079","title":null,"n":-1.50e+3,"pad":"\u0001unread","o":{"k":[true]},"\u0061":"esc"}"#;
    let fields = parse_fields(row, &["stem", "title", "n", "o", "a", "absent"])
        .unwrap()
        .unwrap();
    assert_eq!(
        fields,
        BTreeMap::from([
            ("a".to_owned(), json::string("esc")),
            ("n".to_owned(), parse(b"-1.50e+3").unwrap()),
            ("o".to_owned(), parse(br#"{"k":[true]}"#).unwrap()),
            ("stem".to_owned(), json::string("xy")),
            ("title".to_owned(), Value::Null),
        ])
    );
    assert_eq!(parse_fields(row, &[]), Ok(Some(BTreeMap::new())));
    assert_eq!(parse_fields(b" {} ", &["a"]), Ok(Some(BTreeMap::new())));
    for other in ["null", "true", "-1", "\"s\"", "[{\"a\":1}]"] {
        assert_eq!(parse_fields(other.as_bytes(), &["a"]), Ok(None), "{other}");
    }
}

#[test]
fn b13_duplicates_are_refused_where_parse_refuses_them() {
    for (document, expected) in [
        (r#"{"s":1,"s":2}"#, Error::DuplicateField),
        (r#"{"a":1,"a":2}"#, Error::DuplicateField),
        (r#"{"\u0073":1,"s":2}"#, Error::DuplicateField),
        (r#"{"s":{"k":1,"\u006b":2}}"#, Error::DuplicateField),
        (r#"{"s":[{"k":1,"k":2}]}"#, Error::DuplicateField),
        // The repeated key's value is read before the repeat is refused.
        (r#"{"s":1,"s":tru}"#, Error::InvalidLiteral),
        (r#"{"s":1,"s":2,"#, Error::DuplicateField),
    ] {
        for keys in KEY_SETS {
            assert_eq!(
                parse_fields(document.as_bytes(), keys),
                Err(expected.clone()),
                "{document} {keys:?}"
            );
        }
        assert_eq!(parse(document.as_bytes()), Err(expected), "{document}");
    }
}

#[test]
fn b13_b14_byte_mutations_of_object_documents_match_parse() {
    for bytes in corpus::mutations() {
        assert_equivalent(&bytes);
    }
}
