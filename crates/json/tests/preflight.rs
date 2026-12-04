//! B16-B18: `preflight` and `preflight_read` accept and refuse exactly what
//! `parse` does, report the fields `parse_fields` returns, agree with each
//! other wherever a reader splits its input, and bound the heap the parse
//! requests from the parser's own allocation sequence.
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Seek, SeekFrom};

use json::{Error, Field, Plan, Value, parse, parse_fields, preflight, preflight_read};

mod corpus;

use corpus::KEY_SETS;

/// The fields a preflight reported, as the map `parse_fields` returns,
/// checking each span and encoded length against the value it holds.
fn reported(bytes: &[u8], keys: &[&str], fields: &[Field]) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    for field in fields {
        let span =
            usize::try_from(field.span.start).unwrap()..usize::try_from(field.span.end).unwrap();
        let value = parse(&bytes[span]).unwrap();
        assert_eq!(field.encoded, value.encode().len() as u64);
        assert!(map.insert(keys[field.key].to_owned(), value).is_none());
    }
    map
}

/// Bytes a parsed value retains that its public API shows: string and key
/// capacities, number literals (copied exactly) and array buffers. Map nodes
/// are not visible, so the bound must at least cover the rest.
fn census(value: &Value) -> u64 {
    match value {
        Value::Null | Value::Bool(_) => 0,
        Value::Number(number) => number.as_str().len() as u64,
        Value::String(text) => text.capacity() as u64,
        Value::Array(items) => {
            (items.capacity() * size_of::<Value>()) as u64 + items.iter().map(census).sum::<u64>()
        }
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| key.capacity() as u64 + census(value))
            .sum(),
    }
}

/// Check one input against `parse` and `parse_fields` under every plan.
fn assert_agrees(bytes: &[u8]) {
    let shown = String::from_utf8_lossy(bytes);
    let whole = preflight(bytes, Plan::Parse, |_| panic!("Parse reports no fields"));
    match parse(bytes) {
        Ok(value) => {
            let bound = whole.unwrap_or_else(|error| panic!("{shown:?}: {error}"));
            assert!(bound >= census(&value), "{shown:?}");
        }
        Err(error) => assert_eq!(whole, Err(error), "{shown:?}"),
    }
    for keys in KEY_SETS {
        let mut fields = Vec::new();
        let bound = preflight(bytes, Plan::Fields(keys), |field| fields.push(field));
        match parse_fields(bytes, keys) {
            Ok(projection) => {
                let bound = bound.unwrap_or_else(|error| panic!("{shown:?} {keys:?}: {error}"));
                let found = reported(bytes, keys, &fields);
                assert_eq!(
                    projection.as_ref().unwrap_or(&BTreeMap::new()),
                    &found,
                    "{shown:?}"
                );
                assert!(projection.is_some() || fields.is_empty(), "{shown:?}");
                assert!(bound >= census(&Value::Object(found)), "{shown:?} {keys:?}");
            }
            Err(error) => assert_eq!(bound, Err(error), "{shown:?} {keys:?}"),
        }
    }
}

/// Large and many-keyed documents: past one reader window, and past the 512
/// keys the repeat check holds before it rescans an object.
fn large() -> Vec<Vec<u8>> {
    let keys = |count: usize| -> Vec<String> {
        (0..count)
            .map(|index| match index % 4 {
                0 => format!("\"k{index}\":{index}"),
                1 => format!("\"k{index}\":\"v\\n{index}\""),
                2 => format!("\"k{index}\" : {{\"k{index}\":[1,{{\"x\":\"}}\"}}]}}"),
                _ => format!("\"k\\u0030{index}\":[\"]\",-1.5e3, true ]"),
            })
            .collect()
    };
    let object = |members: &[String]| format!("{{{}}}", members.join(",")).into_bytes();
    let mut documents = Vec::new();
    for count in [10, 600] {
        let members = keys(count);
        documents.push(object(&members));
        for repeat in [
            "\"k3\":0".to_owned(),
            "\"k\\u00303\":0".to_owned(),
            format!("\"k{}\":0", count - 2),
            format!("\"k\\u0030{}\":0", count - 1),
            "\"k5\":0".to_owned(),
        ] {
            let mut repeated = members.clone();
            repeated.push(repeat);
            documents.push(object(&repeated));
        }
        // A repeat inside a nested object of the many-keyed one.
        let mut nested = members.clone();
        nested.push(format!(
            "\"n\":{}",
            String::from_utf8(object(&keys(count))).unwrap()
        ));
        documents.push(object(&nested));
        let mut inner = keys(count);
        inner.push("\"k7\":null".to_owned());
        nested.push(format!(
            "\"m\":{}",
            String::from_utf8(object(&inner)).unwrap()
        ));
        documents.push(object(&nested));
    }
    let long = "x".repeat(10_000);
    documents.push(
        format!("{{\"a\":\"{long}\",\"s\":[\"{long}\"],\"{long}\":1,\"\\u0061\":2}}").into_bytes(),
    );
    documents.push(format!("{{\"{long}\":1,\"s\":\"\\n{long}\",\"{long}\":2}}").into_bytes());
    documents
}

#[test]
fn b16_every_corpus_input_matches_parse_and_parse_fields() {
    let documents = corpus::wrapped();
    assert!(documents.len() > 10_000);
    for bytes in documents.iter().chain(&corpus::mutations()).chain(&large()) {
        assert_agrees(bytes);
    }
}

/// Invalid UTF-8 of every kind `from_utf8` refuses, before, inside and after
/// a grammar error.
const INVALID_UTF8: &[&[u8]] = &[
    b"\xff",
    b"\xc1\xbf",
    b"{\"s\":\"\xff\"}",
    b"{\"a\":\"\xc3\"}",
    b"\"\xed\xa0\x80\"",
    b"\"\xf4\x90\x80\x80\"",
    b"\"\xc0\xaf\"",
    b"\"\xe0\x9f\xbf\"",
    b"\"\xf0\x8f\xbf\xbf\"",
    b"{\"s\":1} \xff",
    b"{\"s\":tru} \xff",
    b"[1,2 \xe2\x82",
    b"\"\xf5\x80\x80\x80\"",
    b"\"\xe1\x80\"",
    b"\"\x80\"",
];

#[test]
fn b16_invalid_utf8_depth_and_repeats_match_parse() {
    for &bytes in INVALID_UTF8 {
        assert_eq!(preflight(bytes, Plan::Parse, |_| {}), Err(Error::Utf8));
        assert_agrees(bytes);
    }
    for depth in [63, 64, 65, 66] {
        for (open, close) in [("[", "]"), ("{\"s\":", "}"), ("{\"a\":", "}")] {
            for document in [
                format!("{{\"s\":{}0{}}}", open.repeat(depth), close.repeat(depth)),
                format!("{{\"a\":{}0{}}}", open.repeat(depth), close.repeat(depth)),
                format!("{}0{}", open.repeat(depth), close.repeat(depth)),
            ] {
                assert_agrees(document.as_bytes());
            }
        }
    }
    for document in [
        r#"{"s":1,"s":2}"#,
        r#"{"\u0073":1,"s":2}"#,
        r#"{"s":{"k":1,"\u006b":2}}"#,
        r#"{"s":[{"k":1,"k":2}]}"#,
        r#"{"s":1,"s":tru}"#,
        r#"{"s":1,"s":2,"#,
        r#"{"a":{"b":1},"a":{"b":1,"b":2}}"#,
        "{\"\\uD83D\\uDE00\":1,\"\u{1F600}\":2}",
        "{\"x\\u00e9\\n\":1,\"x\u{e9}\\u000a\":2}",
    ] {
        assert!(parse(document.as_bytes()).is_err(), "{document}");
        assert_agrees(document.as_bytes());
    }
}

/// A reader over `bytes` that never returns a read crossing `cut`.
struct Split<'b> {
    bytes: &'b [u8],
    pos: usize,
    cut: usize,
}

impl Read for Split<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let end = if self.pos < self.cut {
            self.cut.min(self.bytes.len())
        } else {
            self.bytes.len()
        };
        let rest = self.bytes.get(self.pos..end).unwrap_or_default();
        let len = rest.len().min(out.len());
        out[..len].copy_from_slice(&rest[..len]);
        self.pos += len;
        Ok(len)
    }
}

impl Seek for Split<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(pos) => i64::try_from(pos).unwrap(),
            SeekFrom::Current(delta) => i64::try_from(self.pos).unwrap() + delta,
            SeekFrom::End(delta) => i64::try_from(self.bytes.len()).unwrap() + delta,
        };
        self.pos = usize::try_from(pos).unwrap();
        Ok(u64::try_from(pos).unwrap())
    }
}

type Run = (Result<u64, Error>, Vec<Field>);

fn from_slice(bytes: &[u8], plan: Plan<'_>) -> Run {
    let mut fields = Vec::new();
    (preflight(bytes, plan, |field| fields.push(field)), fields)
}

/// `preflight_read` from offset `origin` of a reader cut at `cut`.
fn from_reader(prefix: &[u8], bytes: &[u8], cut: usize, plan: Plan<'_>) -> Run {
    let joined;
    let all = if prefix.is_empty() {
        bytes
    } else {
        joined = [prefix, bytes].concat();
        &joined
    };
    let mut reader = Split {
        bytes: all,
        pos: 0,
        cut: prefix.len() + cut,
    };
    reader.seek(SeekFrom::Start(prefix.len() as u64)).unwrap();
    let mut fields = Vec::new();
    let result = preflight_read(&mut reader, plan, |field| fields.push(field)).unwrap();
    (result, fields)
}

#[test]
fn b17_a_reader_split_at_every_byte_agrees_with_the_slice() {
    // The whole shared corpus, each distinct document once.
    let mut documents: BTreeSet<Vec<u8>> = corpus::wrapped().into_iter().collect();
    documents.extend(corpus::mutations());
    documents.extend(INVALID_UTF8.iter().map(|bytes| bytes.to_vec()));
    documents.insert(b"[\"\xe2\x82\xac\" \xe2\x82".to_vec());
    documents.insert("{\"\\uD83D\\uDE00\":1,\"s\":2,\"\u{1F600}\":3}".into());
    let mut runs = 0;
    for bytes in &documents {
        for plan in [Plan::Parse, Plan::Fields(&["a", "s"])] {
            let expected = from_slice(bytes, plan);
            for cut in 0..=bytes.len() {
                assert_eq!(
                    from_reader(b"", bytes, cut, plan),
                    expected,
                    "{:?} cut {cut}",
                    String::from_utf8_lossy(bytes)
                );
                runs += 1;
            }
            assert_eq!(from_reader(b"[\xff}", bytes, 1, plan), expected);
        }
    }
    assert!(runs > 100_000, "{runs} runs");
    // Past one window and the held keys: cuts near every window boundary.
    for bytes in large() {
        for plan in [Plan::Parse, Plan::Fields(&["k3", "s", "a"])] {
            let expected = from_slice(&bytes, plan);
            for cut in (0..bytes.len()).step_by(4093).chain([1, 4095, 4096, 4097]) {
                assert_eq!(from_reader(b"xy", &bytes, cut, plan), expected, "cut {cut}");
            }
        }
    }
}

/// A reader that fails once it has handed out `ok` bytes.
struct Failing<'b> {
    inner: Split<'b>,
    ok: usize,
}

impl Read for Failing<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.inner.pos >= self.ok {
            return Err(io::Error::other("disk gone"));
        }
        let room = self.ok - self.inner.pos;
        let len = out.len().min(room);
        self.inner.read(&mut out[..len])
    }
}

impl Seek for Failing<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.inner.seek(to)
    }
}

#[test]
fn b17_reader_errors_surface_as_the_outer_error() {
    let bytes = br#"{"a":1,"b":[2,3],"a":4}"#.to_vec();
    for ok in 0..bytes.len() {
        let mut reader = Failing {
            inner: Split {
                bytes: &bytes,
                pos: 0,
                cut: 0,
            },
            ok,
        };
        let error = preflight_read(&mut reader, Plan::Parse, |_| {}).unwrap_err();
        assert_eq!(error.to_string(), "disk gone", "{ok}");
    }
}

/// std's B-tree node sizes for a key and value type, re-derived here from
/// `alloc/src/collections/btree/node.rs`: a parent pointer, two u16s and 11
/// keys and values; an internal node adds 12 child pointers.
fn nodes<K, V>(value_size: usize) -> (u64, u64) {
    let word = size_of::<usize>();
    let leaf = (word + 4).next_multiple_of(align_of::<K>()) + 11 * size_of::<K>();
    let leaf = leaf.next_multiple_of(align_of::<V>().max(1)) + 11 * value_size;
    let leaf = leaf.next_multiple_of(word.max(align_of::<K>()).max(align_of::<V>()));
    (leaf as u64, (leaf + 12 * word) as u64)
}

fn parse_bound(document: &str) -> u64 {
    preflight(document.as_bytes(), Plan::Parse, |_| {}).unwrap()
}

fn fields_bound(document: &str, keys: &[&str]) -> u64 {
    preflight(document.as_bytes(), Plan::Fields(keys), |_| {}).unwrap()
}

#[test]
fn b18_the_bound_replays_the_parsers_allocations() {
    let element = size_of::<Value>() as u64;
    let (leaf, internal) = nodes::<String, Value>(size_of::<Value>());
    let (set_leaf, _) = nodes::<Cow<'static, str>, ()>(0);

    // A string's first allocation is at least 8 bytes, and a single run is
    // pushed whole; an escape pushes again, growing 9 to 18 with both held.
    assert_eq!(parse_bound(r#""ab""#), 8);
    assert_eq!(parse_bound(&format!("\"{}\"", "a".repeat(20))), 20);
    assert_eq!(parse_bound(r#""a\nb""#), 8);
    assert_eq!(parse_bound(r#""aaaaaaaaa\n""#), 9 + 18);
    assert_eq!(parse_bound(r#""""#), 0);
    // Numbers copy their literal exactly; arrays grow 4, 8 elements, the
    // fifth push holding both buffers.
    assert_eq!(parse_bound("-1.5e3"), 6);
    assert_eq!(parse_bound("[]"), 0);
    assert_eq!(parse_bound("[1]"), 1 + 4 * element);
    assert_eq!(parse_bound("[1,2,3,4,5]"), 5 + 12 * element);
    assert_eq!(parse_bound("[[],[]]"), 4 * element);
    // An object: its key copied exactly, or decoded into a fresh string;
    // one leaf up to 11 entries, then at most 1 + (m - 1) / 5 internal-sized nodes.
    assert_eq!(parse_bound(r#"{"a":1}"#), 2 + leaf);
    assert_eq!(parse_bound(r#"{"":null}"#), leaf);
    assert_eq!(parse_bound(r#"{"\u0061":1}"#), 8 + 1 + leaf);
    let members = |count: usize| {
        let members: Vec<String> = (0..count)
            .map(|index| format!("\"k{index:02}\":0"))
            .collect();
        format!("{{{}}}", members.join(","))
    };
    assert_eq!(parse_bound(&members(11)), 11 * 4 + leaf);
    assert_eq!(parse_bound(&members(12)), 12 * 4 + 3 * internal);
    assert_eq!(parse_bound(&members(17)), 17 * 4 + 4 * internal);

    // The projection: a skipped key costs its set's nodes until the object
    // ends, an escaped one its decoded copy too; a skipped value costs nothing.
    assert_eq!(
        fields_bound(r#"{"a":1,"b":"xyz"}"#, &["b"]),
        set_leaf + 8 + 1 + leaf
    );
    assert_eq!(fields_bound(r#"{"a":1}"#, &[]), set_leaf);
    assert_eq!(fields_bound(r#"{"\u0061":1}"#, &[]), set_leaf + 8);
    assert_eq!(
        fields_bound(r#"{"o":{"\u0062":1},"t":2}"#, &["t"]),
        set_leaf + 2 + leaf
    );
    assert_eq!(
        fields_bound(r#"[{"\u0062":1},{"c":"\n"}]"#, &["t"]),
        set_leaf + 8
    );
    // The array's fifth push holds both buffers; the map leaf comes after.
    assert_eq!(
        fields_bound(r#"{"t":[1,2,3,4,5]}"#, &["t"]),
        (5 + 12 * element).max(5 + 8 * element + 1 + leaf)
    );
    assert_eq!(fields_bound("[1,2,3,4,5]", &["t"]), 0);
}

#[test]
fn b18_an_unread_string_never_raises_the_projection_bound() {
    let pad = "x".repeat(1 << 20);
    for (with, without) in [
        (
            format!(r#"{{"pad":"{pad}","title":"t"}}"#),
            r#"{"pad":"","title":"t"}"#.to_owned(),
        ),
        (
            format!(r#"{{"o":{{"p":["{pad}"]}},"title":"t"}}"#),
            r#"{"o":{"p":[""]},"title":"t"}"#.to_owned(),
        ),
        (format!(r#""{pad}""#), r#""""#.to_owned()),
    ] {
        assert_eq!(
            fields_bound(&with, &["title"]),
            fields_bound(&without, &["title"])
        );
        assert!(parse_bound(&with) >= parse_bound(&without) + (1 << 20));
    }
    // A selected string costs exactly its decoded length past the first 8 bytes.
    let title = |text: &str| fields_bound(&format!(r#"{{"pad":"","title":"{text}"}}"#), &["title"]);
    assert_eq!(title(&pad) - title(""), 1 << 20);
}

#[test]
fn b17_fields_report_spans_encodings_and_the_first_listed_name() {
    let row = br#"{"stem":"x\u0079", "n" : -1.50e+3 ,"o":{"k":["\n",true]},"pad":"unread","\u0061":"\""}"#;
    let (bound, fields) = from_slice(row, Plan::Fields(&["a", "o", "stem", "n", "a"]));
    assert!(bound.is_ok());
    let text = |field: &Field| {
        let span =
            usize::try_from(field.span.start).unwrap()..usize::try_from(field.span.end).unwrap();
        std::str::from_utf8(&row[span]).unwrap()
    };
    let shown: Vec<(usize, &str, u64)> = fields
        .iter()
        .map(|field| (field.key, text(field), field.encoded))
        .collect();
    assert_eq!(
        shown,
        [
            (2, r#""x\u0079""#, 4),
            (3, "-1.50e+3", 8),
            (1, r#"{"k":["\n",true]}"#, 21),
            (0, r#""\"""#, 4),
        ]
    );
}
