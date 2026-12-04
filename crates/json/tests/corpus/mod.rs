//! The inputs the projection and preflight suites check: every parse input
//! of the crate's suites under wrappers that place it where a projection
//! keeps, skips or repeats it, every prefix of those, and seeded byte
//! mutations of object documents.
/// Key lists covering none, one, every and an absent key, and a key that
/// needs escapes to be written.
pub(crate) const KEY_SETS: &[&[&str]] = &[
    &[],
    &["a"],
    &["s"],
    &["a", "s"],
    &["a", "missing"],
    &["a\"\\\u{1}", "s"],
];

/// Every input of the crate's parse, contracts and constructors suites, plus
/// escapes, nesting, numbers and refusals added for the projection.
const VALUES: &[&str] = &[
    // tests/parse.rs
    "-0",
    "-12.3e+2",
    "1.2300E-04",
    "18446744073709551615",
    "18446744073709551616",
    "-1",
    "1.5",
    "1e0",
    "01",
    "1.",
    "[1,]",
    "{\"a\":1,\"a\":2}",
    "\"\\uDC00\"",
    "true false",
    "\"\n\"",
    "{\"a\":}",
    "\"\\uD800\\u0041\"",
    r#"{"a":[null,true,false,-12.3e+2],"b":"\uD834\uDD1E\n"}"#,
    r#"{"b":1,"a":[true,null],"b":"two"}"#,
    r#"{"o":{"k":1,"k":{"k":2}}}"#,
    r#""\ud83d""#,
    r#""\ude00""#,
    r#""\ud83dx""#,
    r#""\ud83d\n""#,
    r#""\ud83d\u0041""#,
    r#""\ud83d\ud83d\ude00""#,
    r#""\ude00\ud83d\ude00""#,
    r#""\uD83D\uDE00""#,
    r#""\ud83d\ude0""#,
    r#""\ud83d\u""#,
    "{\"a\":1,}",
    "[1] 2",
    "\"\\x\"",
    r#"{"first":[true,false,null,-1.25e+3],"second":"\uD834\uDD1E"}"#,
    // tests/constructors.rs (B04 parses the decimal text of these i64 values)
    "0",
    "42",
    "-1000",
    "9223372036854775807",
    "-9223372036854775808",
    // tests/contracts.rs
    "tru",
    "\x0c1",
    r#"{"a" 1}"#,
    r#""\q""#,
    r#""\b""#,
    r#""\f""#,
    r#""\/""#,
    r#""\r""#,
    r#""\t""#,
    r#""\uD800\uDFFF""#,
    r#"{"b":[null,true,-12.3e+2,"\u0001\"\\"],"a\"\\\u0001":{}}"#,
    r#"{"k\"\u0001":[null,true,"s\\",-1.5e3,{}],"n":"x"}"#,
    r#"{"b":null,"a":[1]}"#,
    "{}",
    "null",
    "true",
    "1",
    "\"s\"",
    "[]",
    // Added: escapes, numbers, literals, structure and duplicates.
    r#""plain""#,
    r#""\u0061\u00e9\u4e2d\"\\\/""#,
    "\"caf\u{e9} \u{1F600}\"",
    r#""\u00""#,
    r#""\u00G0""#,
    r#""\uDBFF\uDFFF""#,
    r#""\uD800\uD800""#,
    r#""unterminated"#,
    "\"tab\there\"",
    "0",
    "-",
    "-01",
    "0.0e-0",
    "1E+",
    "2e",
    "-0.5E7",
    "1.e3",
    ".5",
    "+1",
    "false",
    "nul",
    "nulls",
    "fals",
    "[ 1 , [ ] , { } ]",
    "[,]",
    "[1 2]",
    "{\"a\" : 1 , \"b\" : [ ] }",
    "{,}",
    "{\"a\":1 \"b\":2}",
    "{1:2}",
    "{\"a\"}",
    "{\"\\u0061\":1,\"a\":2}",
    "{\"a\":{\"k\":1,\"\\u006b\":2}}",
    "{\"a\":1,\"a\":tru}",
    "{\"a\":[1,2],\"b\":{\"c\":[{\"d\":\"\\n\"}]}}",
    "",
    " ",
    "\t\r\n null \n",
    "}",
    "]",
    ":",
    "[\"a\",\"b\",]",
];

/// Wrappers placing a value where `parse_fields` materializes it, skips it,
/// nests it in a skipped container, or repeats a key around it.
const WRAPPERS: &[(&str, &str)] = &[
    ("", ""),
    (" ", " "),
    ("{\"a\":", "}"),
    ("{\"s\":", "}"),
    ("{\"a\":1,\"s\":", "}"),
    ("{\"s\":", ",\"a\":1}"),
    ("{\"s\":{\"n\":", "}}"),
    ("{\"s\":[0,", "]}"),
    ("[", "]"),
    ("{\"a\":1,\"a\":", "}"),
    ("{\"s\":1,\"s\":", "}"),
    ("{\"\\u0073\":0,\"s\":", "}"),
    ("{\"a\\\"\\\\\\u0001\":", "}"),
    ("{\"s\":{\"k\":0,\"k\":", "}}"),
];

/// Every value under every wrapper, each with every prefix, then each value
/// repeated under two keys.
pub(crate) fn wrapped() -> Vec<Vec<u8>> {
    let mut documents = Vec::new();
    for value in VALUES {
        for (open, close) in WRAPPERS {
            let document = format!("{open}{value}{close}");
            for end in 0..=document.len() {
                documents.push(document.as_bytes()[..end].to_vec());
            }
            documents.push(format!("{{\"a\":{value},\"s\":{value}}}").into_bytes());
        }
    }
    documents
}

/// A fixed xorshift sequence, so every run checks the same mutations.
struct Xorshift(u64);

impl Xorshift {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(bound).unwrap()).unwrap()
    }
}

/// 12,000 documents: one to four seeded byte replacements, insertions or
/// removals in each of three object documents.
pub(crate) fn mutations() -> Vec<Vec<u8>> {
    const SEEDS: &[&str] = &[
        r#"{"a":"x\u0079\n","s":[1,-2.5e+3,{"k":"\uD834\uDD1E"}],"t":null}"#,
        r#"{"s":{"a":[true,false]},"a":{"s":"\""},"\u0061\"\\\u0001":0}"#,
        r#"[{"a":1},"s",{"s":{}}]"#,
    ];
    const BYTES: &[u8] = b"{}[]\",:\\u0aAdD8eE+-.19 \ttfnlrsx\xff\xc3\x80";
    let mut random = Xorshift(0x9e37_79b9_7f4a_7c15);
    let mut documents = Vec::new();
    for seed in SEEDS {
        for _ in 0..4000 {
            let mut bytes = seed.as_bytes().to_vec();
            for _ in 0..=random.below(3) {
                let at = random.below(bytes.len());
                match random.below(3) {
                    0 => bytes[at] = BYTES[random.below(BYTES.len())],
                    1 => bytes.insert(at, BYTES[random.below(BYTES.len())]),
                    _ => {
                        bytes.remove(at);
                    }
                }
                if bytes.is_empty() {
                    break;
                }
            }
            documents.push(bytes);
        }
    }
    documents
}
