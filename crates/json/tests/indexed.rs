//! B21: `preflight_indexed` and `preflight_read_indexed` agree with
//! `preflight` and `preflight_read` for every index, and a large enough index
//! keeps the reader form from seeking back over an object's earlier members.
#![forbid(unsafe_code)]

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use json::{
    Error, Field, Plan, parse, preflight, preflight_indexed, preflight_read, preflight_read_indexed,
};

type Run = (Result<u64, Error>, Vec<Field>);

/// An object of `n` members `"k<i>":<value>`, with the key at each index in
/// `repeat` replaced by the given earlier one.
fn object(n: usize, repeat: &[(usize, &str)], value: &str) -> String {
    let members: Vec<String> = (0..n)
        .map(|i| {
            let key = repeat
                .iter()
                .find(|(at, _)| *at == i)
                .map_or_else(|| format!("k{i}"), |(_, key)| (*key).to_owned());
            format!("\"{key}\":{value}")
        })
        .collect();
    format!("{{{}}}", members.join(","))
}

fn documents() -> Vec<String> {
    let mut documents = vec![
        object(600, &[], "1"),
        object(1000, &[], "[1,{\"a\":2}]"),
        // A repeat among the 512 held keys, past them of a held key, of an
        // indexed key, and late, after a small index fills.
        object(600, &[(10, "k3")], "1"),
        object(1000, &[(800, "k3")], "1"),
        object(1000, &[(900, "k700")], "1"),
        object(1000, &[(950, "k900")], "1"),
        object(1000, &[(999, "k513")], "1"),
        // The same key spelled with an escape.
        object(1000, &[(800, "\\u006b600")], "1"),
        object(1000, &[(800, "k\\u0036\\u0030\\u0030")], "1"),
    ];
    // A large object inside a large object, before and after its own keys
    // pass 512, and two large siblings, each repeating only within itself.
    let inner = object(700, &[], "0");
    let inner_repeat = object(700, &[(650, "k600")], "0");
    let outer: Vec<String> = (0..600).map(|i| format!("\"o{i}\":{i}")).collect();
    documents.push(format!("{{\"a\":{inner},{}}}", outer.join(",")));
    documents.push(format!("{{{},\"z\":{inner}}}", outer.join(",")));
    documents.push(format!("{{{},\"z\":{inner_repeat}}}", outer.join(",")));
    documents.push(format!("[{inner},{inner}]"));
    documents.push(format!("[{inner},{inner_repeat}]"));
    documents.push(format!("{{\"a\":{inner},\"b\":{inner},\"a\":1}}"));
    documents
}

fn indexes() -> Vec<Vec<u64>> {
    let mut indexes = vec![
        Vec::new(),
        vec![0; 1],
        vec![0; 3],
        vec![0; 6],
        vec![0; 3 * 16],
        vec![0; 3 * 300],
        vec![0; 3 * 2048 + 2],
    ];
    // Stale contents: every generation the call could use, and arbitrary words.
    indexes.push(vec![1; 3 * 2048]);
    indexes.push(
        (0..3 * 2048_u64)
            .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15))
            .collect(),
    );
    indexes
}

fn plans() -> [Plan<'static>; 3] {
    [
        Plan::Parse,
        Plan::Fields(&["k5", "k900", "z", "a"]),
        Plan::Fields(&[]),
    ]
}

fn slice(bytes: &[u8], plan: Plan<'_>, index: Option<&mut [u64]>) -> Run {
    let mut fields = Vec::new();
    let result = match index {
        Some(index) => preflight_indexed(bytes, plan, |field| fields.push(field), index),
        None => preflight(bytes, plan, |field| fields.push(field)),
    };
    (result, fields)
}

fn reader(bytes: &[u8], plan: Plan<'_>, index: Option<&mut [u64]>) -> Run {
    let mut cursor = Cursor::new(bytes);
    let mut fields = Vec::new();
    let result = match index {
        Some(index) => preflight_read_indexed(&mut cursor, plan, |field| fields.push(field), index),
        None => preflight_read(&mut cursor, plan, |field| fields.push(field)),
    };
    (result.unwrap(), fields)
}

#[test]
fn b21_every_index_agrees_with_the_unindexed_preflight() {
    for document in documents() {
        let bytes = document.as_bytes();
        for plan in plans() {
            let expected = slice(bytes, plan, None);
            assert_eq!(expected.0.is_err(), parse(bytes).is_err(), "{plan:?}");
            assert_eq!(reader(bytes, plan, None), expected);
            for index in indexes() {
                let len = index.len();
                let mut copy = index.clone();
                assert_eq!(
                    slice(bytes, plan, Some(&mut copy)),
                    expected,
                    "slice, {len} words"
                );
                let mut copy = index;
                assert_eq!(
                    reader(bytes, plan, Some(&mut copy)),
                    expected,
                    "reader, {len} words"
                );
            }
        }
    }
}

#[test]
fn b21_one_index_serves_successive_calls() {
    let mut index = vec![0; 3 * 2048];
    for document in documents().iter().chain(documents().iter().rev()) {
        let bytes = document.as_bytes();
        assert_eq!(
            slice(bytes, Plan::Parse, Some(&mut index)),
            slice(bytes, Plan::Parse, None)
        );
    }
}

/// A reader that counts the bytes it returns.
struct Counting<'b> {
    inner: Cursor<&'b [u8]>,
    read: u64,
}

impl Read for Counting<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let len = self.inner.read(out)?;
        self.read += len as u64;
        Ok(len)
    }
}

impl Seek for Counting<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.inner.seek(to)
    }
}

#[test]
fn b21_an_indexed_reader_does_not_reread_earlier_members() {
    // 3000 members of about 200 bytes: 2488 keys past the 512 held ones.
    let value = format!("\"{}\"", "v".repeat(200));
    let document = object(3000, &[], &value);
    let bytes = document.as_bytes();
    let mut index = vec![0; 3 * 4096];
    let mut counting = Counting {
        inner: Cursor::new(bytes),
        read: 0,
    };
    let result = preflight_read_indexed(&mut counting, Plan::Parse, |_| {}, &mut index).unwrap();
    // Agreement with the unindexed bound is the test above's; this input is valid.
    assert!(result.is_ok());
    let length = bytes.len() as u64;
    assert!(
        counting.read <= 4 * length,
        "read {} bytes of a {length}-byte input",
        counting.read
    );
}
