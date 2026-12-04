//! Insertion-order JSON, for consumers whose wire format retains object order.
use crate::{Error, MAX_DEPTH, Mode, Number, Parser, Value};
use std::collections::BTreeSet;

/// JSON data retaining object member order and number literals.
/// Object fields are unique when constructed by [`parse_ordered`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderedValue {
    /// JSON null.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Validated JSON number literal.
    Number(Number),
    /// Unicode string.
    String(String),
    /// Ordered elements.
    Array(Vec<Self>),
    /// Members in insertion order.
    Object(Vec<(String, Self)>),
}

impl From<Value> for OrderedValue {
    fn from(value: Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(v) => Self::Bool(v),
            Value::Number(v) => Self::Number(v),
            Value::String(v) => Self::String(v),
            Value::Array(v) => Self::Array(v.into_iter().map(Self::from).collect()),
            Value::Object(v) => {
                Self::Object(v.into_iter().map(|(k, v)| (k, Self::from(v))).collect())
            }
        }
    }
}

impl OrderedValue {
    /// Look up a field; a non-object or absent member yields None.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        if let Self::Object(fields) = self {
            fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }
    /// Read a required field.
    /// # Errors
    /// Refuses non-objects or missing fields, as [`Value::field`] does.
    pub fn field(&self, key: &str) -> Result<&Self, Error> {
        if !matches!(self, Self::Object(_)) {
            return Err(Error::ExpectedObject);
        }
        self.get(key).ok_or_else(|| Error::MissingField(key.into()))
    }
    /// Read a string.
    /// # Errors
    /// Refuses a non-string.
    pub fn as_str(&self) -> Result<&str, Error> {
        if let Self::String(v) = self {
            Ok(v)
        } else {
            Err(Error::ExpectedString)
        }
    }
    /// Read an array.
    /// # Errors
    /// Refuses a non-array.
    pub fn as_array(&self) -> Result<&[Self], Error> {
        if let Self::Array(v) = self {
            Ok(v)
        } else {
            Err(Error::ExpectedArray)
        }
    }
    /// Read members in insertion order.
    /// # Errors
    /// Refuses a non-object.
    pub fn as_object(&self) -> Result<&[(String, Self)], Error> {
        if let Self::Object(v) = self {
            Ok(v)
        } else {
            Err(Error::ExpectedObject)
        }
    }
    /// Read a boolean.
    /// # Errors
    /// Refuses a non-boolean.
    pub fn as_bool(&self) -> Result<bool, Error> {
        if let Self::Bool(v) = self {
            Ok(*v)
        } else {
            Err(Error::ExpectedBoolean)
        }
    }
    /// Compact JSON, preserving member order and number literals.
    #[must_use]
    pub fn encode(&self) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Bool(v) => v.to_string(),
            Self::Number(v) => v.to_string(),
            Self::String(v) => Value::String(v.clone()).encode(),
            Self::Array(v) => format!(
                "[{}]",
                v.iter().map(Self::encode).collect::<Vec<_>>().join(",")
            ),
            Self::Object(v) => format!(
                "{{{}}}",
                v.iter()
                    .map(|(k, v)| format!("{}:{}", Value::String(k.clone()).encode(), v.encode()))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        }
    }
}

/// Parse strict JSON retaining insertion order rather than sorting object keys.
/// # Errors
/// Refuses the same malformed input as [`crate::parse`].
pub fn parse_ordered(bytes: &[u8]) -> Result<OrderedValue, Error> {
    parse_ordered_with_depth(bytes, MAX_DEPTH).map_err(|error| match error {
        Error::DepthLimit(_) => Error::Depth,
        error => error,
    })
}

/// Parse strict insertion-order JSON under a caller-selected nesting bound.
/// The root has depth zero, including an empty container, as in [`parse_ordered`].
/// Parsing and destruction recurse; the caller must provide sufficient stack
/// for its selected bound. This does not change [`MAX_DEPTH`] or other parsers.
///
/// # Errors
/// Returns [`Error::DepthLimit`] with the selected bound when it is exceeded;
/// all other refusals are the same as [`parse_ordered`].
///
/// # Stack use
/// An excessively large bound may exhaust the calling thread's stack during
/// parsing or destruction; stack overflow aborts the process, not a JSON refusal.
/// The archive-reader bound of 1,024 is tested on a default-stack worker.
pub fn parse_ordered_with_depth(bytes: &[u8], max_depth: usize) -> Result<OrderedValue, Error> {
    let mut parser = Parser::new(bytes, Mode::Strict)?;
    let value = ordered(&mut parser, 0, max_depth)?;
    parser.finish()?;
    Ok(value)
}

fn ordered(parser: &mut Parser<'_>, depth: usize, max_depth: usize) -> Result<OrderedValue, Error> {
    if depth > max_depth {
        return Err(Error::DepthLimit(max_depth));
    }
    parser.space();
    match parser.peek() {
        Some(b'{') => {
            parser.pos += 1;
            parser.space();
            let mut fields = Vec::new();
            let mut seen = BTreeSet::new();
            if parser.eat(b'}') {
                return Ok(OrderedValue::Object(fields));
            }
            loop {
                parser.space();
                let key = parser.key()?.into_owned();
                parser.space();
                parser.expect(b':')?;
                let value = ordered(parser, depth + 1, max_depth)?;
                if !seen.insert(key.clone()) {
                    return Err(Error::DuplicateField);
                }
                fields.push((key, value));
                parser.space();
                if parser.eat(b'}') {
                    break;
                }
                parser.expect(b',')?;
            }
            Ok(OrderedValue::Object(fields))
        }
        Some(b'[') => {
            let mut items = Vec::new();
            parser.elements(|p| {
                items.push(ordered(p, depth + 1, max_depth)?);
                Ok(())
            })?;
            Ok(OrderedValue::Array(items))
        }
        // Scalars reuse the strict parser's string, literal and number logic.
        _ => parser.value(0).map(OrderedValue::from),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn caller_depth_1024_on_explicit_worker_stack() {
        std::thread::Builder::new()
            .stack_size(1_859_584 + 512 * 1024)
            .spawn(|| {
                for (open, close) in [("[", "]"), ("{\"z\":", "}")] {
                    let raw = format!("{}0{}", open.repeat(1024), close.repeat(1024));
                    let value = parse_ordered_with_depth(raw.as_bytes(), 1024)
                        .expect("caller bound admits 1024 levels");
                    // Exercise recursive destruction on the very same explicitly sized stack.
                    drop(value);
                    let deep = format!("{open}{raw}{close}");
                    assert_eq!(
                        parse_ordered_with_depth(deep.as_bytes(), 1024),
                        Err(Error::DepthLimit(1024))
                    );
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn caller_bound_changes_only_depth_and_reports_its_limit() {
        for bound in [0, 1, MAX_DEPTH, 205] {
            for (open, close) in [("[", "]"), ("{\"z\":", "}")] {
                let raw = format!("{}0{}", open.repeat(bound), close.repeat(bound));
                let value = parse_ordered_with_depth(raw.as_bytes(), bound).unwrap();
                drop(value);
                let deep = format!("{open}{raw}{close}");
                assert_eq!(
                    parse_ordered_with_depth(deep.as_bytes(), bound),
                    Err(Error::DepthLimit(bound))
                );
            }
        }
        assert_eq!(
            parse_ordered_with_depth(b"[]", 0).unwrap(),
            OrderedValue::Array(Vec::new())
        );
        assert_eq!(
            parse_ordered_with_depth(b"[[]]", 0),
            Err(Error::DepthLimit(0))
        );
        assert_eq!(
            Error::DepthLimit(205).to_string(),
            "JSON nesting exceeds 205"
        );
        for raw in [
            br#"{"z":1,"a":2,"z":3}"#.as_slice(),
            br#"["\ud800"]"#,
            b"[01]",
            b"[true,]",
            b"null false",
            b"\xff",
        ] {
            assert_eq!(parse_ordered_with_depth(raw, 1024), parse_ordered(raw));
        }
    }

    #[test]
    fn preserves_nested_object_order_and_number_literals() {
        let raw = br#"{"z":1,"a":{"y":2.0,"x":1e-7},"b":[{"d":4,"c":3}]}"#;
        assert_eq!(parse_ordered(raw).unwrap().encode().as_bytes(), raw);
    }
    #[test]
    fn strict_grammar_and_depth_match_existing_parser() {
        for raw in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"["\ud800"]"#,
            br#""\ud800""#,
            b"[01]",
            b"[true,]",
            b"null false",
            b"\xff",
        ] {
            assert_eq!(
                parse_ordered(raw).unwrap_err(),
                crate::parse(raw).unwrap_err()
            );
        }
        let mut raw = "[".repeat(MAX_DEPTH);
        raw.push('0');
        raw.push_str(&"]".repeat(MAX_DEPTH));
        assert_eq!(
            crate::parse(parse_ordered(raw.as_bytes()).unwrap().encode().as_bytes()).unwrap(),
            crate::parse(raw.as_bytes()).unwrap()
        );
        let deep = format!("[{raw}]");
        assert_eq!(parse_ordered(deep.as_bytes()), Err(Error::Depth));
        for raw in [
            b"null".as_slice(),
            b"true",
            b"false",
            r#"{"z":[],"a":[18446744073709551616,-0.0,1e+99,"😀"]}"#.as_bytes(),
        ] {
            assert_eq!(
                crate::parse(parse_ordered(raw).unwrap().encode().as_bytes()).unwrap(),
                crate::parse(raw).unwrap()
            );
        }
    }
}
