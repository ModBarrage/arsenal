//! Strict UTF-8 JSON with validated, byte-preserved number literals (RFC 8259).
//!
//! Rejects duplicate keys, invalid numbers, unpaired surrogates, trailing data,
//! and nesting deeper than [`MAX_DEPTH`]. The root value has depth zero; each
//! contained value increments depth, so an empty container at depth
//! [`MAX_DEPTH`] is valid. Numbers retain their validated literal text;
//! encoding preserves that text and orders object keys. No floating-point conversion.
//! [`parse_lenient`] accepts the two inputs RFC 8259 leaves to the receiver: a
//! repeated object key keeps its last value, and an unpaired surrogate escape
//! decodes to U+FFFD.
//! [`parse_ordered`] uses the same strict rules, retaining object insertion order
//! in [`OrderedValue`] instead of sorting keys.
//! [`parse_fields`] validates exactly as [`parse`] does but materializes only
//! the named fields of a top-level object; every other value is checked
//! without being copied.
//! [`preflight`] and [`preflight_read`] validate as [`parse`] does without
//! allocating, over a slice or a reader, and bound the heap [`parse`] or
//! [`parse_fields`] will request, so a caller can admit it first.
//! [`preflight_workspace`] and [`preflight_read_workspace`] give the fixed
//! working state each form holds, so the caller can admit that too.
//! [`preflight_indexed`] and [`preflight_read_indexed`] take a caller's table
//! that keeps repeated-key checks on objects of more than 512 members linear.
//!
//! [`Value`]'s [`Display`](std::fmt::Display) is the compact encoding
//! ([`Value::encode`]) and stays so; its [`FromStr`](std::str::FromStr) is the
//! strict [`parse`].
//!
//! # Examples
//!
//! ```
//! let value = json::parse(br#"{"name":"ferris","count":18446744073709551615}"#)?;
//! assert_eq!(value.field("name")?.as_str()?, "ferris");
//! assert_eq!(value.field("count")?.as_u64()?, u64::MAX);
//! assert_eq!(value.encode(), r#"{"count":18446744073709551615,"name":"ferris"}"#);
//! assert_eq!(value.to_string().parse::<json::Value>()?, value);
//! # Ok::<(), json::Error>(())
//! ```
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::RangeInclusive;

mod ordered;
mod preflight;

pub use ordered::{OrderedValue, parse_ordered, parse_ordered_with_depth};

pub use preflight::{
    Field, Plan, preflight, preflight_indexed, preflight_read, preflight_read_indexed,
    preflight_read_workspace, preflight_workspace,
};

/// Deepest nesting [`parse`], [`parse_ordered`], [`parse_lenient`], [`parse_fields`], [`preflight`] and [`preflight_read`] accept.
/// The root value has depth zero, so an empty container at this depth is
/// still valid.
pub const MAX_DEPTH: usize = 64;

/// A validated JSON number literal, constructed by [`parse`], [`parse_ordered`], [`parse_fields`],
/// [`number`] or [`signed`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Number(String);

impl Number {
    /// Borrow the original validated JSON number literal.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Read a plain unsigned integer that fits u64.
    ///
    /// # Errors
    /// Refuses a fraction, exponent, negative number or overflow with
    /// [`Error::UnsignedInteger`].
    pub fn as_u64(&self) -> Result<u64, Error> {
        self.0.parse().map_err(|_| Error::UnsignedInteger)
    }
}

/// The decimal digits of `value`.
impl From<u64> for Number {
    fn from(value: u64) -> Self {
        Self(value.to_string())
    }
}

/// The decimal digits of `value`, after a `-` when it is negative.
impl From<i64> for Number {
    fn from(value: i64) -> Self {
        Self(value.to_string())
    }
}

/// The literal text, as [`Number::as_str`].
impl AsRef<str> for Number {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// The literal text, as [`Number::as_str`].
impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// JSON data with sorted object keys and byte-preserved number literals.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Value {
    /// JSON null.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Validated number literal.
    Number(Number),
    /// Unicode string.
    String(String),
    /// Ordered array.
    Array(Vec<Self>),
    /// Object with unique keys.
    Object(BTreeMap<String, Self>),
}

/// A JSON grammar or value-access error.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Error {
    // Input and string errors.
    /// The input is not valid UTF-8.
    Utf8,
    /// A string contains an unescaped control character (below U+0020).
    Control,
    /// The input ends inside a string or a `\u` escape.
    Truncated,

    // Grammar errors.
    /// An expected structural character is absent: a key's opening quote,
    /// `:`, `,`, a closing `]` or `}`, or the `\u` escape a high surrogate
    /// requires.
    Syntax,
    /// Nesting is deeper than [`MAX_DEPTH`].
    Depth,
    /// Nesting exceeds the caller-selected bound; holds that bound.
    DepthLimit(usize),
    /// An object repeats a key; [`parse_lenient`] keeps the last value instead.
    DuplicateField,
    /// No value starts where one is required, including at the end of input.
    InvalidValue,
    /// A number lacks the digits the grammar requires after `-`, after `.`
    /// or in an exponent.
    InvalidNumber,
    /// A value starting with `t`, `f` or `n` is not exactly `true`, `false`
    /// or `null`.
    InvalidLiteral,
    /// A `\u` escape has a non-hexadecimal character among its four digits.
    UnicodeEscape,
    /// A high-surrogate escape is followed by an escape that is not a low
    /// surrogate.
    Surrogate,
    /// A `\u` escape is a low surrogate with no high surrogate before it.
    UnicodeScalar,
    /// A backslash is followed by a character JSON does not define as an escape.
    Escape,
    /// Data other than whitespace follows the complete value.
    Trailing,

    // Value-access errors.
    /// The value read is not an object.
    ExpectedObject,
    /// The value read is not a string.
    ExpectedString,
    /// The value read is not an array.
    ExpectedArray,
    /// The value read is not a boolean.
    ExpectedBoolean,
    /// The value read as an integer is not a number.
    ExpectedInteger,
    /// A number is not a plain unsigned integer that fits u64.
    UnsignedInteger,
    /// A required object field is absent; holds the key.
    MissingField(String),
}

/// Stable message templates; `MissingField` includes its key and `DepthLimit` its bound.
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Utf8 => f.write_str("invalid JSON UTF-8"),
            Self::Control => f.write_str("unescaped JSON control"),
            Self::Truncated => f.write_str("truncated JSON"),

            Self::Syntax => f.write_str("invalid JSON syntax"),
            Self::Depth => write!(f, "JSON nesting exceeds {MAX_DEPTH}"),
            Self::DepthLimit(limit) => write!(f, "JSON nesting exceeds {limit}"),
            Self::DuplicateField => f.write_str("duplicate JSON field"),
            Self::InvalidValue => f.write_str("invalid JSON value"),
            Self::InvalidNumber => f.write_str("invalid JSON number"),
            Self::InvalidLiteral => f.write_str("invalid JSON literal"),
            Self::UnicodeEscape => f.write_str("invalid JSON Unicode escape"),
            Self::Surrogate => f.write_str("invalid JSON surrogate pair"),
            Self::UnicodeScalar => f.write_str("invalid JSON Unicode scalar"),
            Self::Escape => f.write_str("invalid JSON escape"),
            Self::Trailing => f.write_str("trailing JSON data"),

            Self::ExpectedObject => f.write_str("expected JSON object"),
            Self::ExpectedString => f.write_str("expected JSON string"),
            Self::ExpectedArray => f.write_str("expected JSON array"),
            Self::ExpectedBoolean => f.write_str("expected JSON boolean"),
            Self::ExpectedInteger => f.write_str("expected JSON integer"),
            Self::UnsignedInteger => f.write_str("expected unsigned JSON integer"),
            Self::MissingField(key) => write!(f, "missing JSON field {key}"),
        }
    }
}

/// No source: every variant is a leaf error.
impl std::error::Error for Error {}

/// Build a Unicode string.
#[must_use]
pub fn string(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

/// Build an unsigned integer written as decimal digits.
#[must_use]
pub fn number(value: u64) -> Value {
    Value::Number(Number::from(value))
}

/// Build a signed integer written as decimal digits.
#[must_use]
pub fn signed(value: i64) -> Value {
    Value::Number(Number::from(value))
}

/// Build an object, cloning its fields; later repeated keys replace earlier ones.
#[must_use]
pub fn object(fields: &[(&str, Value)]) -> Value {
    Value::Object(
        fields
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect(),
    )
}

/// Build an object, moving its fields; later repeated keys replace earlier ones.
#[must_use]
pub fn object_owned<'a>(fields: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

/// [`Value::Bool`].
impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

/// [`Value::String`], copying the text.
impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

/// [`Value::String`].
impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

/// [`Value::Number`].
impl From<Number> for Value {
    fn from(value: Number) -> Self {
        Self::Number(value)
    }
}

/// [`Value::Array`].
impl From<Vec<Self>> for Value {
    fn from(values: Vec<Self>) -> Self {
        Self::Array(values)
    }
}

/// [`Value::Object`].
impl From<BTreeMap<String, Self>> for Value {
    fn from(fields: BTreeMap<String, Self>) -> Self {
        Self::Object(fields)
    }
}

impl Value {
    /// Look up an object field, or return None for a missing field/non-object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        if let Self::Object(fields) = self {
            fields.get(key)
        } else {
            None
        }
    }

    /// Read a required object field.
    ///
    /// # Errors
    /// Refuses a non-object with [`Error::ExpectedObject`] and a missing field
    /// with [`Error::MissingField`].
    pub fn field(&self, key: &str) -> Result<&Self, Error> {
        if let Self::Object(fields) = self {
            fields
                .get(key)
                .ok_or_else(|| Error::MissingField(key.to_owned()))
        } else {
            Err(Error::ExpectedObject)
        }
    }

    /// Read an object's fields.
    ///
    /// # Errors
    /// Refuses a non-object with [`Error::ExpectedObject`].
    pub fn as_object(&self) -> Result<&BTreeMap<String, Self>, Error> {
        if let Self::Object(fields) = self {
            Ok(fields)
        } else {
            Err(Error::ExpectedObject)
        }
    }

    /// Read a string.
    ///
    /// # Errors
    /// Refuses a non-string with [`Error::ExpectedString`].
    pub fn as_str(&self) -> Result<&str, Error> {
        if let Self::String(text) = self {
            Ok(text)
        } else {
            Err(Error::ExpectedString)
        }
    }

    /// Read an array.
    ///
    /// # Errors
    /// Refuses a non-array with [`Error::ExpectedArray`].
    pub fn as_array(&self) -> Result<&[Self], Error> {
        if let Self::Array(values) = self {
            Ok(values)
        } else {
            Err(Error::ExpectedArray)
        }
    }

    /// Read a boolean.
    ///
    /// # Errors
    /// Refuses a non-boolean with [`Error::ExpectedBoolean`].
    pub fn as_bool(&self) -> Result<bool, Error> {
        if let Self::Bool(value) = self {
            Ok(*value)
        } else {
            Err(Error::ExpectedBoolean)
        }
    }

    /// Read a plain unsigned integer that fits u64.
    ///
    /// # Errors
    /// Refuses a non-number with [`Error::ExpectedInteger`], and a fraction,
    /// exponent, negative number or overflow with [`Error::UnsignedInteger`].
    pub fn as_u64(&self) -> Result<u64, Error> {
        if let Self::Number(number) = self {
            number.as_u64()
        } else {
            Err(Error::ExpectedInteger)
        }
    }

    /// Encode compact JSON, retaining number literals and sorting object keys;
    /// the same text as this value's `Display`.
    #[must_use]
    pub fn encode(&self) -> String {
        self.to_string()
    }
}

/// Compact JSON: number literals as parsed, object keys in sorted order, no
/// whitespace; in strings and keys `"` and `\` are escaped, controls written as
/// `\u00xx`, everything else verbatim.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(value) => f.write_str(if *value { "true" } else { "false" }),
            Self::Number(number) => f.write_str(number.as_str()),
            Self::String(text) => quote(f, text),
            Self::Array(values) => {
                f.write_str("[")?;
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{value}")?;
                }
                f.write_str("]")
            }
            Self::Object(fields) => {
                f.write_str("{")?;
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        f.write_str(",")?;
                    }
                    quote(f, key)?;
                    write!(f, ":{value}")?;
                }
                f.write_str("}")
            }
        }
    }
}

/// The strict [`parse`]; use [`parse_lenient`] for the two receiver relaxations.
impl std::str::FromStr for Value {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        parse(text.as_bytes())
    }
}

/// Write `value` as a JSON string: `"` and `\` escaped, controls as `\u00xx`,
/// everything else verbatim.
fn quote(out: &mut impl fmt::Write, value: &str) -> fmt::Result {
    out.write_char('"')?;
    for c in value.chars() {
        match c {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            c if c < ' ' => write!(out, "\\u{:04x}", u32::from(c))?,
            c => out.write_char(c)?,
        }
    }
    out.write_char('"')
}

/// Parse one complete JSON value.
///
/// # Errors
/// Refuses invalid UTF-8 with [`Error::Utf8`], a repeated key with
/// [`Error::DuplicateField`], nesting deeper than [`MAX_DEPTH`] with
/// [`Error::Depth`], and any other grammar error with the variant that names it.
pub fn parse(bytes: &[u8]) -> Result<Value, Error> {
    parse_with(bytes, Mode::Strict)
}

/// Parse one complete JSON value, accepting what RFC 8259 leaves to the
/// receiver: a repeated object key keeps its last value (section 4), and an
/// escape of an unpaired surrogate decodes to U+FFFD (section 8.2). A high
/// surrogate escape followed by an escape that is not a low surrogate leaves
/// that escape to decode on its own.
///
/// # Errors
/// Refuses what [`parse`] refuses, with the same variants, except a repeated
/// key or an unpaired surrogate escape.
pub fn parse_lenient(bytes: &[u8]) -> Result<Value, Error> {
    parse_with(bytes, Mode::Lenient)
}

/// Parse one complete JSON value as [`parse`] does, materializing only the
/// fields of a top-level object whose decoded keys are listed in `keys`.
///
/// The whole input is validated as [`parse`] validates it, repeated keys at
/// every level included. A top-level object yields `Some` with each listed
/// field it has, equal to that field of [`parse`]'s result; a valid
/// non-object document yields `None`. Every value not returned is validated
/// without being copied, so an unread string or number allocates nothing for
/// its length; each object read past holds its keys (borrowed from the input
/// unless escaped) until it ends, to find a repeat.
///
/// ```
/// let row = br#"{"stem":"a\u0062","pad":"unread","n":[1,{"k":null}]}"#;
/// let fields = json::parse_fields(row, &["stem", "missing"])?.unwrap();
/// assert_eq!(fields.len(), 1);
/// assert_eq!(fields["stem"].as_str()?, "ab");
/// assert_eq!(json::parse_fields(b"[1]", &["stem"])?, None);
/// assert_eq!(json::parse_fields(br#"{"a":1,"a":2}"#, &[]), Err(json::Error::DuplicateField));
/// # Ok::<(), json::Error>(())
/// ```
///
/// # Errors
/// Exactly the error [`parse`] returns for the same input.
pub fn parse_fields(bytes: &[u8], keys: &[&str]) -> Result<Option<BTreeMap<String, Value>>, Error> {
    let mut parser = Parser::new(bytes, Mode::Strict)?;
    // `parse` reads the root at depth zero, where the depth check cannot fire.
    parser.space();
    let fields = if parser.peek() == Some(b'{') {
        Some(parser.members(0, Keep::Only(keys))?)
    } else {
        parser.skip(0)?;
        None
    };
    parser.finish()?;
    Ok(fields)
}

/// Whether the parser applies the two receiver relaxations [`parse_lenient`] documents.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Strict,
    Lenient,
}

/// UTF-16 high (leading) surrogate code units.
const HIGH_SURROGATES: RangeInclusive<u32> = 0xd800..=0xdbff;

/// UTF-16 low (trailing) surrogate code units.
const LOW_SURROGATES: RangeInclusive<u32> = 0xdc00..=0xdfff;

/// Validate UTF-8, parse one value, then refuse anything but whitespace after it.
fn parse_with(bytes: &[u8], mode: Mode) -> Result<Value, Error> {
    let mut parser = Parser::new(bytes, mode)?;
    let value = parser.value(0)?;
    parser.finish()?;
    Ok(value)
}

/// Which members of an object [`Parser::members`] materializes.
#[derive(Clone, Copy)]
enum Keep<'k> {
    /// Every member, as [`parse`] and [`parse_lenient`] build them.
    All,
    /// Only the members whose decoded key is listed; the others are skipped.
    Only(&'k [&'k str]),
}

impl Keep<'_> {
    /// Whether the member with decoded key `key` is materialized.
    fn wants(self, key: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(keys) => keys.contains(&key),
        }
    }
}

/// Where [`Parser::scan`] writes a string's decoded text.
trait Sink {
    /// Append an unescaped run of the input.
    fn run(&mut self, run: &str);
    /// Append one decoded escape.
    fn char(&mut self, c: char);
}

/// Decoding into a string builds the [`Value::String`] or key.
impl Sink for String {
    fn run(&mut self, run: &str) {
        self.push_str(run);
    }

    fn char(&mut self, c: char) {
        self.push(c);
    }
}

/// A sink that keeps nothing: a skipped string is validated, never copied.
struct Discard;

impl Sink for Discard {
    fn run(&mut self, _: &str) {}

    fn char(&mut self, _: char) {}
}

/// A recursive-descent cursor over one input.
struct Parser<'a> {
    /// The whole input, validated as UTF-8 by `Parser::new`.
    text: &'a str,
    /// Byte index of the next unread byte.
    pos: usize,
    /// Strict or lenient.
    mode: Mode,
}

impl<'a> Parser<'a> {
    /// A cursor at the start of `bytes`, which must be UTF-8.
    fn new(bytes: &'a [u8], mode: Mode) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Utf8)?;
        Ok(Self { text, pos: 0, mode })
    }

    /// Refuse anything but whitespace after the complete value.
    fn finish(&mut self) -> Result<(), Error> {
        self.space();
        if self.pos == self.text.len() {
            Ok(())
        } else {
            Err(Error::Trailing)
        }
    }

    /// Whether the receiver relaxations apply.
    fn lenient(&self) -> bool {
        self.mode == Mode::Lenient
    }

    /// The next byte, without consuming it.
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    /// Consume the next byte; the input must not end here.
    fn take(&mut self) -> Result<u8, Error> {
        let byte = self.peek().ok_or(Error::Truncated)?;
        self.pos += 1;
        Ok(byte)
    }

    /// Consume `byte` if it is next, reporting whether it was.
    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// Consume `byte`, which the grammar requires next.
    fn expect(&mut self, byte: u8) -> Result<(), Error> {
        if self.eat(byte) {
            Ok(())
        } else {
            Err(Error::Syntax)
        }
    }

    /// Skip JSON whitespace: space, tab, line feed and carriage return.
    fn space(&mut self) {
        while self
            .peek()
            .is_some_and(|b| matches!(b, b' ' | b'\r' | b'\n' | b'\t'))
        {
            self.pos += 1;
        }
    }

    /// Parse one value at nesting `depth`, after optional whitespace.
    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Depth);
        }
        self.space();
        match self.peek() {
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b'{') => Ok(Value::Object(self.members(depth, Keep::All)?)),
            Some(b'[') => self.array(depth),
            Some(b't') => self.literal(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.literal(b"false").map(|()| Value::Bool(false)),
            Some(b'n') => self.literal(b"null").map(|()| Value::Null),
            Some(b'-' | b'0'..=b'9') => Ok(Value::Number(Number(self.number()?.to_owned()))),
            _ => Err(Error::InvalidValue),
        }
    }

    /// Validate one value at nesting `depth`, after optional whitespace, as
    /// [`Parser::value`] would parse it, keeping nothing: no string or number
    /// is copied, and an object holds only its keys while it is read.
    fn skip(&mut self, depth: usize) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Depth);
        }
        self.space();
        match self.peek() {
            Some(b'"') => self.scan(&mut Discard),
            Some(b'{') => self.members(depth, Keep::Only(&[])).map(|_| ()),
            Some(b'[') => self.elements(|parser| parser.skip(depth + 1)),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.number().map(|_| ()),
            _ => Err(Error::InvalidValue),
        }
    }

    /// Read an object whose `{` is next; its members sit at `depth + 1`.
    /// Returns the members `keep` wants, parsed; the others are skipped, but
    /// their keys are held until the object ends so a repeat is still found.
    fn members(&mut self, depth: usize, keep: Keep<'_>) -> Result<BTreeMap<String, Value>, Error> {
        self.pos += 1;
        let mut kept = BTreeMap::new();
        let mut skipped = BTreeSet::new();
        self.space();
        if self.eat(b'}') {
            return Ok(kept);
        }
        loop {
            self.space();
            let key = self.key()?;
            self.space();
            self.expect(b':')?;
            // A key is wanted or not by its decoded text, so a repeat always
            // lands in the same set as the first occurrence.
            let fresh = if keep.wants(&key) {
                let value = self.value(depth + 1)?;
                kept.insert(key.into_owned(), value).is_none()
            } else {
                self.skip(depth + 1)?;
                skipped.insert(key)
            };
            if !fresh && !self.lenient() {
                return Err(Error::DuplicateField);
            }

            self.space();
            if self.eat(b'}') {
                return Ok(kept);
            }
            self.expect(b',')?;
        }
    }

    /// Parse an array whose `[` is next; its elements sit at `depth + 1`.
    fn array(&mut self, depth: usize) -> Result<Value, Error> {
        let mut items = Vec::new();
        self.elements(|parser| {
            items.push(parser.value(depth + 1)?);
            Ok(())
        })?;
        Ok(Value::Array(items))
    }

    /// Read an array whose `[` is next, calling `element` to read each element.
    fn elements(
        &mut self,
        mut element: impl FnMut(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.pos += 1;
        self.space();
        if self.eat(b']') {
            return Ok(());
        }
        loop {
            element(self)?;

            self.space();
            if self.eat(b']') {
                return Ok(());
            }
            self.expect(b',')?;
        }
    }

    /// Consume a number and return its literal text: an optional `-`, then
    /// `0` or digits, then an optional fraction and an optional signed exponent.
    fn number(&mut self) -> Result<&'a str, Error> {
        let text = self.text;
        let start = self.pos;

        self.eat(b'-');
        if !self.eat(b'0') {
            self.digits()?;
        }

        if self.eat(b'.') {
            self.digits()?;
        }

        if self.eat(b'e') || self.eat(b'E') {
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            self.digits()?;
        }

        // The scan above consumes ASCII bytes only, so both ends are char boundaries.
        Ok(&text[start..self.pos])
    }

    /// Consume one or more ASCII digits.
    fn digits(&mut self) -> Result<(), Error> {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        if start == self.pos {
            Err(Error::InvalidNumber)
        } else {
            Ok(())
        }
    }

    /// Consume the exact keyword `bytes`.
    fn literal(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.text.as_bytes().get(self.pos..self.pos + bytes.len()) != Some(bytes) {
            return Err(Error::InvalidLiteral);
        }
        self.pos += bytes.len();
        Ok(())
    }

    /// Consume the four hexadecimal digits of a `\u` escape.
    fn hex(&mut self) -> Result<u32, Error> {
        let mut value = 0;
        for _ in 0..4 {
            value = value * 16
                + char::from(self.take()?)
                    .to_digit(16)
                    .ok_or(Error::UnicodeEscape)?;
        }
        Ok(value)
    }

    /// Decode the `\u` escape whose digits gave `code`, pairing a high
    /// surrogate with the low-surrogate escape that must follow it.
    fn unicode(&mut self, code: u32) -> Result<char, Error> {
        if HIGH_SURROGATES.contains(&code) {
            let resume = self.pos;
            let escape_follows = self
                .text
                .as_bytes()
                .get(self.pos..)
                .is_some_and(|rest| rest.starts_with(b"\\u"));
            if self.lenient() && !escape_follows {
                return Ok(char::REPLACEMENT_CHARACTER);
            }

            self.expect(b'\\')?;
            self.expect(b'u')?;
            let low = self.hex()?;
            if LOW_SURROGATES.contains(&low) {
                // UTF-16 pair to scalar: ten bits from each half, above the BMP.
                return char::from_u32(
                    0x10000
                        + ((code - HIGH_SURROGATES.start()) << 10)
                        + (low - LOW_SURROGATES.start()),
                )
                .ok_or(Error::UnicodeScalar);
            }

            if self.lenient() {
                // Rewind so the escape that failed to pair decodes on its own.
                self.pos = resume;
                return Ok(char::REPLACEMENT_CHARACTER);
            }
            return Err(Error::Surrogate);
        }

        match char::from_u32(code) {
            Some(c) => Ok(c),
            None if self.lenient() => Ok(char::REPLACEMENT_CHARACTER),
            None => Err(Error::UnicodeScalar),
        }
    }

    /// Parse a quoted string into an owned string.
    fn string(&mut self) -> Result<String, Error> {
        let mut out = String::new();
        self.scan(&mut out)?;
        Ok(out)
    }

    /// Read an object key: borrowed from the input when it holds no escape,
    /// decoded otherwise.
    fn key(&mut self) -> Result<Cow<'a, str>, Error> {
        let text = self.text;
        let start = self.pos;
        self.scan(&mut Discard)?;
        // A scan that succeeds starts at the opening `"` and ends after the
        // closing one, both ASCII, so the bytes between are the raw key.
        let raw = &text[start + 1..self.pos - 1];
        if raw.contains('\\') {
            self.pos = start;
            self.string().map(Cow::Owned)
        } else {
            Ok(Cow::Borrowed(raw))
        }
    }

    /// Validate a quoted string, writing each unescaped run whole and each
    /// decoded escape to `out`.
    fn scan(&mut self, out: &mut impl Sink) -> Result<(), Error> {
        self.expect(b'"')?;
        // A run starts after `"` or an escape and ends at `"` or `\`, all
        // ASCII, so `run..end` falls on char boundaries.
        let mut run = self.pos;
        loop {
            let end = self.pos;
            match self.take()? {
                b'"' => {
                    out.run(&self.text[run..end]);
                    return Ok(());
                }
                b'\\' => {
                    out.run(&self.text[run..end]);
                    let c = match self.take()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\x08',
                        b'f' => '\x0c',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let code = self.hex()?;
                            self.unicode(code)?
                        }
                        _ => return Err(Error::Escape),
                    };
                    out.char(c);
                    run = self.pos;
                }
                b if b < b' ' => return Err(Error::Control),
                _ => {}
            }
        }
    }
}
