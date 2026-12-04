//! An allocation-free admission preflight: validate an input exactly as
//! [`parse`](crate::parse) does and bound the heap the parse will request,
//! before it runs.
//!
//! The bound replays the parser's own allocation sequence over the input.
//! String and array growth follow std's amortized rule (`RawVec::grow_amortized`
//! in the toolchain's `alloc/src/raw_vec/mod.rs`: the larger of twice the
//! capacity, the required length and a minimum of 8 bytes, or 4 elements up
//! to 1 KiB), and a growing buffer counts its old and new allocation at once.
//! A B-tree's nodes cannot be replayed without holding its keys, so each map
//! or set is charged an upper bound on its node storage: one leaf up to 11
//! entries (std's node capacity, `alloc/src/collections/btree/node.rs`),
//! then at most `1 + (m - 1) / 5` nodes of internal size, since every node but
//! the root keeps at least 5 entries after a split.

use std::borrow::Cow;
use std::convert::Infallible;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::ops::Range;

use crate::{Error, HIGH_SURROGATES, LOW_SURROGATES, MAX_DEPTH, Value};

/// The parse a [`preflight`] bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan<'k> {
    /// [`parse`](crate::parse) of the whole input.
    Parse,
    /// [`parse_fields`](crate::parse_fields) with these keys.
    Fields(&'k [&'k str]),
}

/// A top-level field that [`parse_fields`](crate::parse_fields) returns,
/// reported by a [`Plan::Fields`] preflight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Index in the plan's keys of the first name equal to the decoded key.
    pub key: usize,
    /// Byte offsets of the field's value text in the input: its first byte
    /// to just past its last, whitespace excluded.
    pub span: Range<u64>,
    /// Length in bytes of the value's compact encoding, [`Value::encode`].
    pub encoded: u64,
}

/// Validate `bytes` exactly as [`parse`](crate::parse) does, without
/// allocating, and return an upper bound in bytes on the heap the parse that
/// `plan` names requests at its peak: the result it returns plus every
/// temporary it holds, counting a growing buffer's old and new allocation
/// together. A [`Plan::Fields`] bound counts the decoded keys and key sets the
/// projection holds for fields it skips, never a skipped value's text, and
/// `field` is called once per returned field, in input order. The bound
/// saturates at `u64::MAX`.
///
/// Repeated-key checks hold 512 keys; an object with more members rescans
/// its earlier members for each further one, so its cost grows with the
/// square of its size. [`preflight_indexed`] takes a caller's table that
/// removes those rescans.
///
/// ```
/// use json::{Plan, preflight};
///
/// let pad = format!(r#"{{"pad":"{}","title":"t"}}"#, "x".repeat(1 << 20));
/// let mut found = Vec::new();
/// let bound = preflight(pad.as_bytes(), Plan::Fields(&["title"]), |field| found.push(field))?;
/// let small = preflight(br#"{"pad":"","title":"t"}"#, Plan::Fields(&["title"]), |_| {})?;
/// assert_eq!(bound, small);
/// assert_eq!(found[0].key, 0);
/// assert!(preflight(pad.as_bytes(), Plan::Parse, |_| {})? > 1 << 20);
/// # Ok::<(), json::Error>(())
/// ```
///
/// # Errors
/// Exactly the error [`parse`](crate::parse) returns for the same input (and
/// [`parse_fields`](crate::parse_fields), which returns the same). Fields
/// already reported belong to a refused input and should be discarded.
pub fn preflight(bytes: &[u8], plan: Plan<'_>, field: impl FnMut(Field)) -> Result<u64, Error> {
    preflight_indexed(bytes, plan, field, &mut [])
}

/// [`preflight`] with `index` as scratch for repeated-key checks: the same
/// bound, fields and errors for every input and every `index`. While one
/// object of more than 512 members is open, its further keys go into `index`
/// as a hash table of three words per key instead of being found by
/// rescanning, as long as the table stays at most seven eighths full; keys past
/// that rescan from the first key the table refused. A table of `3 * n` words
/// checks an object of up to `512 + 7 * n / 8` members in time proportional to
/// its size. Objects nested in its members while the 512 held keys are full
/// rescan their own earlier members, a cost bounded by each nested object's
/// size. At most one object holds the table at a time, the outermost
/// that needs it; the call clears the table once, when an object first takes
/// it, and leaves its contents unspecified. An empty `index` is [`preflight`].
///
/// ```
/// use json::{Plan, preflight, preflight_indexed};
///
/// let members: Vec<String> = (0..2000).map(|i| format!(r#""{i}":{i}"#)).collect();
/// let text = format!("{{{}}}", members.join(","));
/// let mut index = vec![0; 3 * 4096];
/// let indexed = preflight_indexed(text.as_bytes(), Plan::Parse, |_| {}, &mut index)?;
/// assert_eq!(indexed, preflight(text.as_bytes(), Plan::Parse, |_| {})?);
/// let repeated = format!(r#"{{{},"7":0}}"#, members.join(","));
/// assert!(preflight_indexed(repeated.as_bytes(), Plan::Parse, |_| {}, &mut index).is_err());
/// # Ok::<(), json::Error>(())
/// ```
///
/// # Errors
/// [`preflight`]'s.
pub fn preflight_indexed(
    bytes: &[u8],
    plan: Plan<'_>,
    field: impl FnMut(Field),
    index: &mut [u64],
) -> Result<u64, Error> {
    let engine: SliceEngine<'_, '_, _> = Engine::new(Slice(bytes), plan, field, index);
    let result = engine.run().map_err(|stop| match stop {
        Stop::Json(error) => error,
        Stop::Fault(never) => match never {},
    });
    // Checked after the grammar, as `preflight_read` must, so both report the
    // same fields; `parse` refuses invalid UTF-8 before any grammar error.
    if std::str::from_utf8(bytes).is_err() {
        return Err(Error::Utf8);
    }
    result
}

/// [`preflight`] over the bytes `reader` yields from its current position to
/// its end, read in fixed-size windows: the same bound, fields and errors as
/// [`preflight`] over those bytes as one slice. The state it holds is fixed
/// in size, nesting bounded by [`MAX_DEPTH`]; it seeks back over bytes
/// already read to compare an object's keys (an object of more than 512
/// members re-reads its earlier members for each further one, unless
/// [`preflight_read_indexed`] gives it a table), and leaves the reader at an
/// unspecified position.
///
/// # Errors
/// The outer error is the reader's: a failed read or seek, or
/// [`ErrorKind::UnexpectedEof`] when bytes read once are gone on a second
/// read. The inner error is [`preflight`]'s.
pub fn preflight_read<R: Read + Seek>(
    reader: &mut R,
    plan: Plan<'_>,
    field: impl FnMut(Field),
) -> io::Result<Result<u64, Error>> {
    preflight_read_indexed(reader, plan, field, &mut [])
}

/// [`preflight_read`] with `index` as [`preflight_indexed`]'s repeated-key
/// table: the same results as [`preflight_read`] for every input and every
/// `index`, with an indexed key found without seeking back over the members
/// before it. An empty `index` is [`preflight_read`].
///
/// # Errors
/// [`preflight_read`]'s.
pub fn preflight_read_indexed<R: Read + Seek>(
    reader: &mut R,
    plan: Plan<'_>,
    field: impl FnMut(Field),
    index: &mut [u64],
) -> io::Result<Result<u64, Error>> {
    let origin = reader.stream_position()?;
    let mut stream = Stream::new(reader, origin);
    let engine: ReadEngine<'_, '_, '_, R, _> = Engine::new(&mut stream, plan, field, index);
    let result = match engine.run() {
        Ok(peak) => Ok(peak),
        Err(Stop::Json(error)) => Err(error),
        Err(Stop::Fault(error)) => return Err(error),
    };
    // `parse` refuses invalid UTF-8 anywhere before any grammar error.
    stream.drain()?;
    if stream.utf8.valid() {
        Ok(result)
    } else {
        Ok(Err(Error::Utf8))
    }
}

/// The bytes of fixed working state a [`preflight`] call holds for its whole
/// duration when given this `field` callback: the slice reference, the
/// validator's position and counters, the plan, the callback itself, the
/// 512 key positions kept for repeated-key checks and the reference to a
/// [`preflight_indexed`] table with its counters, never the table itself. The input does not change
/// it; `field` is read only for its type and never called, and a closure that
/// captures nothing adds no bytes.
///
/// It does not count the stack frames of the functions the call runs, which
/// recurse once per level of nesting up to [`MAX_DEPTH`], nor anything `field`
/// refers to.
///
/// ```
/// use json::{Plan, preflight, preflight_workspace};
///
/// const IGNORE_FIELDS: u64 = preflight_workspace(&|_| {});
/// let mut found = Vec::new();
/// let collect = |field| found.push(field);
/// assert!(preflight_workspace(&collect) > IGNORE_FIELDS);
/// preflight(br#"{"a":1}"#, Plan::Fields(&["a"]), collect)?;
/// # Ok::<(), json::Error>(())
/// ```
#[must_use]
pub const fn preflight_workspace<F: FnMut(Field)>(_field: &F) -> u64 {
    size_of::<SliceEngine<'static, 'static, F>>() as u64
}

/// The bytes of fixed working state a [`preflight_read`] call holds for its
/// whole duration when given this `field` callback, for any reader type:
/// three 4 KiB windows (one forward, two that seek back to compare keys), the
/// incremental UTF-8 validator and the reader's offsets, plus the state
/// [`preflight_workspace`] counts, which here refers to the reader input
/// instead of a slice. The input does not change it; `field` is read only for
/// its type and never called.
///
/// It does not count the reader itself, the stack frames of the functions the
/// call runs, which recurse once per level of nesting up to [`MAX_DEPTH`], nor
/// anything `field` refers to.
///
/// ```
/// use json::{preflight_read_workspace, preflight_workspace};
///
/// const IGNORE_FIELDS: u64 = preflight_read_workspace(&|_| {});
/// assert!(IGNORE_FIELDS >= preflight_workspace(&|_| {}) + 3 * 4096);
/// ```
#[must_use]
pub const fn preflight_read_workspace<F: FnMut(Field)>(_field: &F) -> u64 {
    (size_of::<Stream<'static, io::Empty>>()
        + size_of::<ReadEngine<'static, 'static, 'static, io::Empty, F>>()) as u64
}

/// The engine [`preflight`] builds; [`preflight_workspace`] is its size.
type SliceEngine<'b, 'k, F> = Engine<'k, Slice<'b>, F>;

/// The engine [`preflight_read`] builds over its stream;
/// [`preflight_read_workspace`] adds its size to the stream's. The stream holds
/// the reader by reference, so neither size depends on `R`.
type ReadEngine<'s, 'r, 'k, R, F> = Engine<'k, &'s mut Stream<'r, R>, F>;

/// std's B-tree node capacity, `CAPACITY = 2 * B - 1` with `B = 6`.
const CAPACITY: usize = 11;

/// The fewest entries a non-root node keeps after a split, `B - 1`.
const MIN_AFTER_SPLIT: u64 = 5;

/// The smallest multiple of `align` at or above `size`.
const fn align_up(size: usize, align: usize) -> usize {
    size.div_ceil(align) * align
}

/// An upper bound on the size of std's `LeafNode<K, V>` for keys and values
/// of the given size and alignment: a parent pointer, two `u16`s, then 11 keys
/// and 11 values, laid out in declaration order.
const fn leaf(key: (usize, usize), value: (usize, usize)) -> usize {
    let mut end = size_of::<usize>() + 2 + 2;
    end = align_up(end, key.1) + CAPACITY * key.0;
    end = align_up(end, value.1) + CAPACITY * value.0;
    let mut align = align_of::<usize>();
    if key.1 > align {
        align = key.1;
    }
    if value.1 > align {
        align = value.1;
    }
    align_up(end, align)
}

/// The size of the `#[repr(C)]` `InternalNode<K, V>` around a leaf: the leaf,
/// then 12 child pointers.
const fn internal(leaf: usize) -> usize {
    align_up(leaf, align_of::<usize>()) + (CAPACITY + 1) * size_of::<usize>()
}

/// Node sizes of one B-tree type.
#[derive(Clone, Copy)]
struct Tree {
    leaf: u64,
    internal: u64,
}

impl Tree {
    const fn of(key: (usize, usize), value: (usize, usize)) -> Self {
        let leaf = leaf(key, value);
        Self {
            leaf: leaf as u64,
            internal: internal(leaf) as u64,
        }
    }

    /// An upper bound on the node storage of a tree holding `entries`.
    fn bytes(self, entries: u64) -> u64 {
        match entries {
            0 => 0,
            1..=11 => self.leaf,
            m => (1 + (m - 1) / MIN_AFTER_SPLIT).saturating_mul(self.internal),
        }
    }
}

/// A parsed object's `BTreeMap<String, Value>`.
const MAP: Tree = Tree::of(
    (size_of::<String>(), align_of::<String>()),
    (size_of::<Value>(), align_of::<Value>()),
);

/// The projection's set of skipped keys, `BTreeSet<Cow<str>>`, whose values
/// are std's zero-sized `SetValZST`.
const SET: Tree = Tree::of(
    (
        size_of::<Cow<'static, str>>(),
        align_of::<Cow<'static, str>>(),
    ),
    (0, 1),
);

/// std's `min_non_zero_cap`: the first capacity a growing buffer allocates.
const fn first_capacity(element: usize) -> u64 {
    if element == 1 {
        8
    } else if element <= 1024 {
        4
    } else {
        1
    }
}

/// One growing buffer, in elements.
#[derive(Clone, Copy, Default)]
struct Growth {
    len: u64,
    capacity: u64,
    /// The most bytes the buffer held at once, old and new allocation
    /// together while it grew.
    peak: u64,
}

impl Growth {
    /// Append `additional` elements of `element` bytes, growing as std does.
    fn push(&mut self, additional: u64, element: u64) {
        let required = self.len.saturating_add(additional);
        if required > self.capacity {
            let grown = (self.capacity.saturating_mul(2))
                .max(required)
                .max(first_capacity(
                    usize::try_from(element).unwrap_or(usize::MAX),
                ));
            self.peak = self
                .peak
                .max((self.capacity.saturating_add(grown)).saturating_mul(element));
            self.capacity = grown;
        }
        self.len = required;
    }
}

/// Where a key starts and what it decodes to, for repeat checks.
#[derive(Clone, Copy, Default)]
struct Key {
    /// Offset of the opening `"`.
    at: u64,
    /// Decoded length in bytes.
    len: u64,
    /// Hash of the decoded bytes; equal keys hash equally, and every match is
    /// confirmed byte by byte, so any hash is correct.
    hash: u64,
}

/// A string read by [`Engine::scan`].
struct Text {
    key: Key,
    /// Whether it holds an escape, so `parse` decodes it into a new string.
    escaped: bool,
    /// Length of its compact encoding.
    encoded: u64,
    /// The `String` `parse` builds from it.
    growth: Growth,
}

/// FNV-1a over `bytes`, continuing from `hash`.
fn fnv(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// FNV-1a's starting value.
const FNV_START: u64 = 0xcbf2_9ce4_8422_2325;

/// Key positions an engine holds for repeat checks before it rescans.
const MEMO: usize = 512;

/// Which members of an object the parse materializes.
#[derive(Clone, Copy)]
enum Keep<'k> {
    /// Every member: `parse`, and a member `parse_fields` returns.
    All,
    /// The listed top-level members of `parse_fields`, reported as fields.
    Select(&'k [&'k str]),
    /// None: an object `parse_fields` reads past.
    Skip,
}

/// Why an engine stopped: a JSON error or its input's fault.
enum Stop<F> {
    Json(Error),
    Fault(F),
}

impl<F> From<Error> for Stop<F> {
    fn from(error: Error) -> Self {
        Self::Json(error)
    }
}

/// Bytes an engine reads: forward on the main lane, and back over bytes
/// already read on two comparison lanes.
trait Input {
    type Fault;
    /// The byte at `pos`, or None past the end. Positions only grow.
    fn main(&mut self, pos: u64) -> Result<Option<u8>, Self::Fault>;
    /// The byte at `pos`, which the main lane has read.
    fn back(&mut self, lane: usize, pos: u64) -> Result<u8, Self::Fault>;
}

impl<I: Input> Input for &mut I {
    type Fault = I::Fault;
    fn main(&mut self, pos: u64) -> Result<Option<u8>, Self::Fault> {
        (**self).main(pos)
    }
    fn back(&mut self, lane: usize, pos: u64) -> Result<u8, Self::Fault> {
        (**self).back(lane, pos)
    }
}

/// A slice of input.
struct Slice<'b>(&'b [u8]);

impl Input for Slice<'_> {
    type Fault = Infallible;
    fn main(&mut self, pos: u64) -> Result<Option<u8>, Infallible> {
        Ok(usize::try_from(pos)
            .ok()
            .and_then(|pos| self.0.get(pos))
            .copied())
    }
    fn back(&mut self, _: usize, pos: u64) -> Result<u8, Infallible> {
        // The main lane read `pos`, so it is in the slice.
        Ok(self.main(pos)?.unwrap_or(b'"'))
    }
}

/// Bytes per reader window.
const WINDOW: usize = 4096;

/// A window of reader bytes starting at `base`.
struct Window {
    base: u64,
    len: usize,
    bytes: [u8; WINDOW],
}

impl Window {
    const fn new() -> Self {
        Self {
            base: 0,
            len: 0,
            bytes: [0; WINDOW],
        }
    }

    fn get(&self, pos: u64) -> Option<u8> {
        let index = usize::try_from(pos.checked_sub(self.base)?).ok()?;
        self.bytes[..self.len].get(index).copied()
    }

    fn end(&self) -> u64 {
        self.base + self.len as u64
    }
}

/// A reader read through three windows; the main one validates UTF-8 as it
/// advances.
struct Stream<'r, R> {
    reader: &'r mut R,
    /// The reader's position where the input starts.
    origin: u64,
    /// Where the reader is, relative to `origin`.
    cursor: u64,
    main: Window,
    back: [Window; 2],
    utf8: Utf8,
    /// Where the reader ended, once it has.
    end: Option<u64>,
}

impl<'r, R> Stream<'r, R> {
    /// A stream over `reader`, whose input starts at `origin`, with no window
    /// read yet.
    fn new(reader: &'r mut R, origin: u64) -> Self {
        Self {
            reader,
            origin,
            cursor: 0,
            main: Window::new(),
            back: [Window::new(), Window::new()],
            utf8: Utf8::default(),
            end: None,
        }
    }
}

impl<R: Read + Seek> Stream<'_, R> {
    /// Fill `window` from `at`, returning the bytes read; zero at the end.
    fn fill(&mut self, at: u64, which: Option<usize>) -> io::Result<usize> {
        if self.cursor != at {
            self.reader
                .seek(SeekFrom::Start(self.origin.saturating_add(at)))?;
            self.cursor = at;
        }
        let window = match which {
            None => &mut self.main,
            Some(lane) => &mut self.back[lane],
        };
        let read = loop {
            match self.reader.read(&mut window.bytes) {
                Ok(read) => break read,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        };
        window.base = at;
        window.len = read;
        self.cursor = at + read as u64;
        Ok(read)
    }

    /// Read the main window's next bytes, validating them.
    fn advance(&mut self) -> io::Result<()> {
        let at = self.main.end();
        if self.fill(at, None)? == 0 {
            self.end = Some(at);
        } else {
            self.utf8.feed(&self.main.bytes[..self.main.len]);
        }
        Ok(())
    }

    /// Read and validate the rest of the input.
    fn drain(&mut self) -> io::Result<()> {
        while self.end.is_none() {
            self.advance()?;
        }
        Ok(())
    }
}

impl<R: Read + Seek> Input for Stream<'_, R> {
    type Fault = io::Error;
    fn main(&mut self, pos: u64) -> io::Result<Option<u8>> {
        loop {
            if let Some(byte) = self.main.get(pos) {
                return Ok(Some(byte));
            }
            if self.end.is_some() {
                return Ok(None);
            }
            self.advance()?;
        }
    }
    fn back(&mut self, lane: usize, pos: u64) -> io::Result<u8> {
        if let Some(byte) = self.back[lane].get(pos) {
            return Ok(byte);
        }
        if self.fill(pos, Some(lane))? == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "JSON input shrank while it was read",
            ));
        }
        Ok(self.back[lane].bytes[0])
    }
}

/// An incremental UTF-8 validator with the ranges `std::str::from_utf8`
/// accepts (`core/src/str/validations.rs`): no overlong forms, surrogates or
/// scalars above U+10FFFF.
#[derive(Clone, Copy)]
struct Utf8 {
    /// Continuation bytes still due.
    need: u8,
    /// The range the next continuation byte must fall in.
    low: u8,
    high: u8,
    bad: bool,
}

impl Default for Utf8 {
    fn default() -> Self {
        Self {
            need: 0,
            low: 0x80,
            high: 0xbf,
            bad: false,
        }
    }
}

impl Utf8 {
    fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.bad {
                return;
            }
            self.byte(byte);
        }
    }

    fn byte(&mut self, byte: u8) {
        if self.need > 0 {
            if byte < self.low || byte > self.high {
                self.bad = true;
            } else {
                self.need -= 1;
                (self.low, self.high) = (0x80, 0xbf);
            }
            return;
        }
        (self.need, self.low, self.high) = match byte {
            0x00..=0x7f => return,
            0xc2..=0xdf => (1, 0x80, 0xbf),
            0xe0 => (2, 0xa0, 0xbf),
            0xe1..=0xec | 0xee..=0xef => (2, 0x80, 0xbf),
            0xed => (2, 0x80, 0x9f),
            0xf0 => (3, 0x90, 0xbf),
            0xf1..=0xf3 => (3, 0x80, 0xbf),
            0xf4 => (3, 0x80, 0x8f),
            _ => {
                self.bad = true;
                return;
            }
        };
    }

    fn valid(self) -> bool {
        !self.bad && self.need == 0
    }
}

/// Decodes a validated string at an offset, one byte at a time, on one lane.
struct Decode {
    lane: usize,
    pos: u64,
    utf8: [u8; 4],
    next: usize,
    len: usize,
    done: bool,
}

impl Decode {
    /// A decoder of the string whose opening `"` is at `at`.
    fn new(lane: usize, at: u64) -> Self {
        Self {
            lane,
            pos: at + 1,
            utf8: [0; 4],
            next: 0,
            len: 0,
            done: false,
        }
    }

    fn hex<I: Input>(&mut self, input: &mut I) -> Result<u32, I::Fault> {
        let mut code = 0;
        for _ in 0..4 {
            let digit = input.back(self.lane, self.pos)?;
            self.pos += 1;
            code = code * 16 + char::from(digit).to_digit(16).unwrap_or(0);
        }
        Ok(code)
    }

    /// The next decoded byte, or None after the closing `"`.
    fn next<I: Input>(&mut self, input: &mut I) -> Result<Option<u8>, I::Fault> {
        if self.next < self.len {
            self.next += 1;
            return Ok(Some(self.utf8[self.next - 1]));
        }
        if self.done {
            return Ok(None);
        }
        let byte = input.back(self.lane, self.pos)?;
        self.pos += 1;
        match byte {
            b'"' => {
                self.done = true;
                Ok(None)
            }
            b'\\' => {
                let escape = input.back(self.lane, self.pos)?;
                self.pos += 1;
                let c = match escape {
                    b'b' => '\x08',
                    b'f' => '\x0c',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let mut code = self.hex(input)?;
                        if HIGH_SURROGATES.contains(&code) {
                            // Validated: a `\u` low surrogate follows.
                            self.pos += 2;
                            let low = self.hex(input)?;
                            code = 0x10000
                                + ((code - HIGH_SURROGATES.start()) << 10)
                                + (low - LOW_SURROGATES.start());
                        }
                        char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
                    }
                    other => char::from(other),
                };
                self.len = c.encode_utf8(&mut self.utf8).len();
                self.next = 1;
                Ok(Some(self.utf8[0]))
            }
            byte => Ok(Some(byte)),
        }
    }
}

/// The recursive validator and allocation replay behind [`preflight`].
struct Engine<'k, I, F> {
    input: I,
    pos: u64,
    plan: Plan<'k>,
    field: F,
    /// Bytes the parse holds at this point of the replay.
    live: u64,
    /// The most it has held.
    peak: u64,
    /// Keys of the open objects, innermost last, up to `top`.
    memo: [Key; MEMO],
    top: usize,
    /// The caller's repeated-key table: `[generation, hash, at]` per slot.
    index: &'k mut [u64],
    /// Whether an open object holds `index`.
    indexed: bool,
    /// The holder's tag; a slot with another is empty.
    generation: u64,
    /// Slots the holder filled.
    filled: usize,
    /// Whether `index` was cleared in this call.
    cleared: bool,
}

impl<'k, I: Input, F: FnMut(Field)> Engine<'k, I, F> {
    fn new(input: I, plan: Plan<'k>, field: F, index: &'k mut [u64]) -> Self {
        Self {
            input,
            pos: 0,
            plan,
            field,
            live: 0,
            peak: 0,
            memo: [Key::default(); MEMO],
            top: 0,
            index,
            indexed: false,
            generation: 0,
            filled: 0,
            cleared: false,
        }
    }

    /// Slots in `index`.
    fn slots(&self) -> usize {
        self.index.len() / 3
    }

    /// The slot a probe for `hash` starts at; `slots()` is nonzero.
    fn home(&self, hash: u64) -> usize {
        // `slots()` fits in a usize, so the remainder does.
        usize::try_from((hash ^ (hash >> 32)) % self.slots() as u64).unwrap_or(0)
    }

    /// Take `index` for an object, when no other holds it and it has room.
    fn claim(&mut self) -> bool {
        if self.indexed || self.slots() < 2 {
            return false;
        }
        if !self.cleared {
            self.index.fill(0);
            self.cleared = true;
        }
        self.generation += 1;
        self.filled = 0;
        self.indexed = true;
        true
    }

    /// Put `key` in the held table, unless that would fill more than seven
    /// eighths of it.
    fn record(&mut self, key: Key) -> bool {
        let slots = self.slots();
        if (self.filled + 1) * 8 > slots * 7 {
            return false;
        }
        let mut slot = self.home(key.hash);
        while self.index[3 * slot] == self.generation {
            slot = (slot + 1) % slots;
        }
        self.index[3 * slot] = self.generation;
        self.index[3 * slot + 1] = key.hash;
        self.index[3 * slot + 2] = key.at;
        self.filled += 1;
        true
    }

    /// Whether a key in the held table equals `key`.
    fn listed(&mut self, key: Key) -> Result<bool, Stop<I::Fault>> {
        let slots = self.slots();
        let mut slot = self.home(key.hash);
        while self.index[3 * slot] == self.generation {
            let (hash, at) = (self.index[3 * slot + 1], self.index[3 * slot + 2]);
            if hash == key.hash && self.same(at, key.at)? {
                return Ok(true);
            }
            slot = (slot + 1) % slots;
        }
        Ok(false)
    }

    /// Validate the input as the plan's parse does, returning its peak.
    fn run(mut self) -> Result<u64, Stop<I::Fault>> {
        match self.plan {
            Plan::Parse => {
                self.value(0, true)?;
            }
            Plan::Fields(keys) => {
                // `parse_fields` reads the root at depth zero, like `parse`.
                self.space()?;
                if self.peek()? == Some(b'{') {
                    self.members(0, Keep::Select(keys))?;
                } else {
                    self.value(0, false)?;
                }
            }
        }
        self.space()?;
        if self.peek()?.is_some() {
            return Err(Error::Trailing.into());
        }
        Ok(self.peak)
    }

    /// Allocate `bytes`.
    fn alloc(&mut self, bytes: u64) {
        self.live = self.live.saturating_add(bytes);
        self.peak = self.peak.max(self.live);
    }

    /// Free `bytes`.
    fn free(&mut self, bytes: u64) {
        self.live = self.live.saturating_sub(bytes);
    }

    /// Build a buffer whose growth was replayed: its transient peak on top of
    /// what is live, then its final capacity held.
    fn hold(&mut self, growth: Growth, element: u64) {
        self.peak = self.peak.max(self.live.saturating_add(growth.peak));
        self.live = self
            .live
            .saturating_add(growth.capacity.saturating_mul(element));
    }

    /// Insert into a tree holding `entries`, allocating its new nodes.
    fn insert(&mut self, entries: &mut u64, tree: Tree) {
        let before = tree.bytes(*entries);
        *entries += 1;
        self.alloc(tree.bytes(*entries) - before);
    }

    fn peek(&mut self) -> Result<Option<u8>, Stop<I::Fault>> {
        self.input.main(self.pos).map_err(Stop::Fault)
    }

    fn take(&mut self) -> Result<u8, Stop<I::Fault>> {
        let byte = self.peek()?.ok_or(Error::Truncated)?;
        self.pos += 1;
        Ok(byte)
    }

    fn eat(&mut self, byte: u8) -> Result<bool, Stop<I::Fault>> {
        if self.peek()? == Some(byte) {
            self.pos += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), Stop<I::Fault>> {
        if self.eat(byte)? {
            Ok(())
        } else {
            Err(Error::Syntax.into())
        }
    }

    fn space(&mut self) -> Result<(), Stop<I::Fault>> {
        while matches!(self.peek()?, Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.pos += 1;
        }
        Ok(())
    }

    /// Validate one value at `depth`, replaying `parse`'s allocations when
    /// `build` and the projection's skip otherwise; returns its encoded length.
    fn value(&mut self, depth: usize, build: bool) -> Result<u64, Stop<I::Fault>> {
        if depth > MAX_DEPTH {
            return Err(Error::Depth.into());
        }
        self.space()?;
        match self.peek()? {
            Some(b'"') => {
                let text = self.scan(false)?;
                if build {
                    self.hold(text.growth, 1);
                }
                Ok(text.encoded)
            }
            Some(b'{') => self.members(depth, if build { Keep::All } else { Keep::Skip }),
            Some(b'[') => self.elements(depth, build),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-' | b'0'..=b'9') => {
                let len = self.number()?;
                if build {
                    // `Number(text.to_owned())`: exactly the literal.
                    self.alloc(len);
                }
                Ok(len)
            }
            _ => Err(Error::InvalidValue.into()),
        }
    }

    /// Read an object whose `{` is next, as `Parser::members` does with `keep`.
    fn members(&mut self, depth: usize, keep: Keep<'k>) -> Result<u64, Stop<I::Fault>> {
        self.pos += 1;
        let start = self.top;
        // The first key held neither in `memo` nor in the index, once both
        // are full or the index is another object's.
        let mut overflow = None;
        // Whether this object holds the index.
        let mut owns = false;
        let (mut kept, mut skipped, mut decoded) = (0, 0, 0);
        let mut encoded: u64 = 2;
        let mut first = true;
        self.space()?;
        if !self.eat(b'}')? {
            loop {
                self.space()?;
                let key = self.scan(true)?;
                if key.escaped {
                    // `Parser::key` decodes an escaped key before its value.
                    self.hold(key.growth, 1);
                }
                self.space()?;
                self.expect(b':')?;
                let wanted = match keep {
                    Keep::All => Some(None),
                    Keep::Select(names) => self.select(names, key.key)?.map(Some),
                    Keep::Skip => None,
                };
                self.space()?;
                let from = self.pos;
                if let Some(report) = wanted {
                    let value = self.value(depth + 1, true)?;
                    if !key.escaped && key.key.len > 0 {
                        // `key.into_owned()` copies a borrowed key exactly.
                        self.alloc(key.key.len);
                    }
                    self.insert(&mut kept, MAP);
                    if self.repeated(start, overflow, owns, key.key)? {
                        return Err(Error::DuplicateField.into());
                    }
                    let separator = u64::from(!first);
                    encoded = encoded
                        .saturating_add(key.encoded + 1 + separator)
                        .saturating_add(value);
                    if let Some(index) = report {
                        (self.field)(Field {
                            key: index,
                            span: from..self.pos,
                            encoded: value,
                        });
                    }
                } else {
                    self.value(depth + 1, false)?;
                    self.insert(&mut skipped, SET);
                    if key.escaped {
                        decoded += key.growth.capacity;
                    }
                    if self.repeated(start, overflow, owns, key.key)? {
                        return Err(Error::DuplicateField.into());
                    }
                }
                first = false;
                if overflow.is_none() {
                    if self.top < MEMO {
                        self.memo[self.top] = key.key;
                        self.top += 1;
                    } else {
                        owns = owns || self.claim();
                        if !owns || !self.record(key.key) {
                            overflow = Some(key.key.at);
                        }
                    }
                }

                self.space()?;
                if self.eat(b'}')? {
                    break;
                }
                self.expect(b',')?;
            }
        }
        // The skipped-key set and the keys it decoded drop with the object.
        self.free(SET.bytes(skipped).saturating_add(decoded));
        self.top = start;
        if owns {
            self.indexed = false;
        }
        Ok(encoded)
    }

    /// The index of the first of `names` equal to the decoded `key`.
    fn select(&mut self, names: &[&str], key: Key) -> Result<Option<usize>, Stop<I::Fault>> {
        for (index, name) in names.iter().enumerate() {
            let name = name.as_bytes();
            if name.len() as u64 == key.len
                && fnv(FNV_START, name) == key.hash
                && self.equals(key.at, name)?
            {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    /// Whether the key at `at` decodes to `name`.
    fn equals(&mut self, at: u64, name: &[u8]) -> Result<bool, Stop<I::Fault>> {
        let mut decode = Decode::new(0, at);
        for &byte in name {
            if decode.next(&mut self.input).map_err(Stop::Fault)? != Some(byte) {
                return Ok(false);
            }
        }
        Ok(decode.next(&mut self.input).map_err(Stop::Fault)?.is_none())
    }

    /// Whether the keys at `a` and `b` decode to the same bytes.
    fn same(&mut self, a: u64, b: u64) -> Result<bool, Stop<I::Fault>> {
        let (mut left, mut right) = (Decode::new(0, a), Decode::new(1, b));
        loop {
            let byte = left.next(&mut self.input).map_err(Stop::Fault)?;
            if byte != right.next(&mut self.input).map_err(Stop::Fault)? {
                return Ok(false);
            }
            if byte.is_none() {
                return Ok(true);
            }
        }
    }

    /// Whether an earlier key of the object whose keys start at `memo[start]`
    /// equals `key`: those held, those in the index when the object `owns`
    /// it, then those from `overflow` up to `key`.
    fn repeated(
        &mut self,
        start: usize,
        overflow: Option<u64>,
        owns: bool,
        key: Key,
    ) -> Result<bool, Stop<I::Fault>> {
        for index in start..self.top {
            let old = self.memo[index];
            if old.len == key.len && old.hash == key.hash && self.same(old.at, key.at)? {
                return Ok(true);
            }
        }
        if owns && self.listed(key)? {
            return Ok(true);
        }
        let Some(mut pos) = overflow else {
            return Ok(false);
        };
        while pos < key.at {
            let mut decode = Decode::new(0, pos);
            let (mut len, mut hash) = (0, FNV_START);
            while let Some(byte) = decode.next(&mut self.input).map_err(Stop::Fault)? {
                len += 1;
                hash = fnv(hash, &[byte]);
            }
            if len == key.len && hash == key.hash && self.same(pos, key.at)? {
                return Ok(true);
            }
            pos = self.blank(decode.pos)? + 1;
            pos = self.blank(pos)?;
            pos = self.pass(pos)?;
            pos = self.blank(pos)? + 1;
            pos = self.blank(pos)?;
        }
        Ok(false)
    }

    /// The first non-whitespace offset at or after `pos`, among bytes read.
    fn blank(&mut self, mut pos: u64) -> Result<u64, Stop<I::Fault>> {
        while matches!(
            self.input.back(0, pos).map_err(Stop::Fault)?,
            b' ' | b'\r' | b'\n' | b'\t'
        ) {
            pos += 1;
        }
        Ok(pos)
    }

    /// The offset just past the validated object member value at `pos`.
    fn pass(&mut self, mut pos: u64) -> Result<u64, Stop<I::Fault>> {
        if !matches!(
            self.input.back(0, pos).map_err(Stop::Fault)?,
            b'"' | b'{' | b'['
        ) {
            // A number or literal, which a `,`, `}` or whitespace ends.
            while !matches!(
                self.input.back(0, pos).map_err(Stop::Fault)?,
                b',' | b'}' | b' ' | b'\r' | b'\n' | b'\t'
            ) {
                pos += 1;
            }
            return Ok(pos);
        }
        let mut depth = 0_u32;
        loop {
            match self.input.back(0, pos).map_err(Stop::Fault)? {
                b'"' => {
                    pos += 1;
                    loop {
                        match self.input.back(0, pos).map_err(Stop::Fault)? {
                            b'"' => break,
                            b'\\' => pos += 2,
                            _ => pos += 1,
                        }
                    }
                }
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                _ => {}
            }
            pos += 1;
            if depth == 0 {
                return Ok(pos);
            }
        }
    }

    /// Read an array whose `[` is next, as `Parser::array` does when `build`.
    fn elements(&mut self, depth: usize, build: bool) -> Result<u64, Stop<I::Fault>> {
        const ELEMENT: u64 = size_of::<Value>() as u64;
        self.pos += 1;
        let mut items = Growth::default();
        let mut encoded: u64 = 2;
        let mut first = true;
        self.space()?;
        if self.eat(b']')? {
            return Ok(encoded);
        }
        loop {
            let value = self.value(depth + 1, build)?;
            if build {
                // `items.push(value)` grows after the element is built.
                let before = items;
                items.push(1, ELEMENT);
                if items.capacity != before.capacity {
                    self.alloc(items.capacity * ELEMENT);
                    self.free(before.capacity * ELEMENT);
                }
            }
            encoded = encoded
                .saturating_add(value)
                .saturating_add(u64::from(!first));
            first = false;

            self.space()?;
            if self.eat(b']')? {
                return Ok(encoded);
            }
            self.expect(b',')?;
        }
    }

    /// Consume a number, as `Parser::number` does; returns its length.
    fn number(&mut self) -> Result<u64, Stop<I::Fault>> {
        let start = self.pos;
        self.eat(b'-')?;
        if !self.eat(b'0')? {
            self.digits()?;
        }
        if self.eat(b'.')? {
            self.digits()?;
        }
        if self.eat(b'e')? || self.eat(b'E')? {
            if !self.eat(b'+')? {
                self.eat(b'-')?;
            }
            self.digits()?;
        }
        Ok(self.pos - start)
    }

    fn digits(&mut self) -> Result<(), Stop<I::Fault>> {
        let start = self.pos;
        while self.peek()?.is_some_and(|byte| byte.is_ascii_digit()) {
            self.pos += 1;
        }
        if start == self.pos {
            Err(Error::InvalidNumber.into())
        } else {
            Ok(())
        }
    }

    /// Consume the exact keyword `bytes`; returns its length.
    fn literal(&mut self, bytes: &[u8]) -> Result<u64, Stop<I::Fault>> {
        for (offset, &byte) in (0..).zip(bytes) {
            if self.input.main(self.pos + offset).map_err(Stop::Fault)? != Some(byte) {
                return Err(Error::InvalidLiteral.into());
            }
        }
        self.pos += bytes.len() as u64;
        Ok(bytes.len() as u64)
    }

    fn hex(&mut self) -> Result<u32, Stop<I::Fault>> {
        let mut value = 0;
        for _ in 0..4 {
            value = value * 16
                + char::from(self.take()?)
                    .to_digit(16)
                    .ok_or(Error::UnicodeEscape)?;
        }
        Ok(value)
    }

    /// Decode a `\u` escape as `Parser::unicode` does in strict mode.
    fn unicode(&mut self, code: u32) -> Result<char, Stop<I::Fault>> {
        if HIGH_SURROGATES.contains(&code) {
            self.expect(b'\\')?;
            self.expect(b'u')?;
            let low = self.hex()?;
            if LOW_SURROGATES.contains(&low) {
                return Ok(char::from_u32(
                    0x10000
                        + ((code - HIGH_SURROGATES.start()) << 10)
                        + (low - LOW_SURROGATES.start()),
                )
                .ok_or(Error::UnicodeScalar)?);
            }
            return Err(Error::Surrogate.into());
        }
        Ok(char::from_u32(code).ok_or(Error::UnicodeScalar)?)
    }

    /// Validate a string as `Parser::scan` does, replaying the pushes that
    /// build it; a `key` also gets its decoded length and hash.
    fn scan(&mut self, key: bool) -> Result<Text, Stop<I::Fault>> {
        let at = self.pos;
        self.expect(b'"')?;
        let mut text = Text {
            key: Key {
                at,
                len: 0,
                hash: FNV_START,
            },
            escaped: false,
            encoded: 2,
            growth: Growth::default(),
        };
        let mut run = 0;
        loop {
            match self.take()? {
                b'"' => {
                    text.run(run);
                    return Ok(text);
                }
                b'\\' => {
                    text.run(run);
                    run = 0;
                    text.escaped = true;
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
                        _ => return Err(Error::Escape.into()),
                    };
                    text.char(c, key);
                }
                byte if byte < b' ' => return Err(Error::Control.into()),
                byte => {
                    run += 1;
                    if key {
                        text.key.hash = fnv(text.key.hash, &[byte]);
                    }
                }
            }
        }
    }
}

impl Text {
    /// `push_str` of an unescaped run of `len` bytes.
    fn run(&mut self, len: u64) {
        self.key.len += len;
        self.encoded = self.encoded.saturating_add(len);
        self.growth.push(len, 1);
    }

    /// `push` of one decoded escape.
    fn char(&mut self, c: char, key: bool) {
        let mut utf8 = [0; 4];
        let bytes = c.encode_utf8(&mut utf8).as_bytes();
        if key {
            self.key.hash = fnv(self.key.hash, bytes);
        }
        let len = bytes.len() as u64;
        self.key.len += len;
        self.encoded += match c {
            '"' | '\\' => 2,
            c if c < ' ' => 6,
            _ => len,
        };
        self.growth.push(len, 1);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use super::{
        Engine, Field, Key, MEMO, Plan, ReadEngine, Slice, SliceEngine, Stream, WINDOW,
        preflight_read_workspace, preflight_workspace,
    };

    /// The state `preflight` holds with `field`, measured on the engine it
    /// builds.
    fn slice_state(field: impl FnMut(Field)) -> u64 {
        let workspace = preflight_workspace(&field);
        let engine: SliceEngine<'_, '_, _> = Engine::new(Slice(b"[]"), Plan::Parse, field, &mut []);
        assert_eq!(workspace, size_of_val(&engine) as u64);
        workspace
    }

    /// The state `preflight_read` holds over `reader` with `field`, measured
    /// on the stream and engine it builds.
    fn reader_state<R: io::Read + io::Seek>(reader: &mut R, field: impl FnMut(Field)) -> u64 {
        let workspace = preflight_read_workspace(&field);
        let mut stream = Stream::new(reader, 0);
        let held = size_of_val(&stream);
        let engine: ReadEngine<'_, '_, '_, R, _> =
            Engine::new(&mut stream, Plan::Parse, field, &mut []);
        assert_eq!(workspace, (held + size_of_val(&engine)) as u64);
        workspace
    }

    #[test]
    fn b19_each_workspace_is_the_state_its_form_holds() {
        let mut found = Vec::new();
        let quiet = slice_state(|_| {});
        let collecting = slice_state(|field| found.push(field));
        let padding = [0_u64; 5];
        let carrying = slice_state(move |field| found.push((field, padding).0));
        assert!(quiet < collecting && collecting < carrying);

        let quiet = reader_state(&mut io::empty(), |_| {});
        assert_eq!(reader_state(&mut Cursor::new(vec![1_u8; 3]), |_| {}), quiet);
        let mut found = Vec::new();
        assert!(reader_state(&mut io::empty(), |field| found.push(field)) > quiet);
    }

    #[test]
    fn b19_the_reader_workspace_adds_three_windows_to_the_slice_workspace() {
        let quiet = preflight_workspace(&|_| {});
        assert!(quiet >= size_of::<[Key; MEMO]>() as u64);
        assert!(preflight_read_workspace(&|_| {}) >= quiet + 3 * WINDOW as u64);
        let mut found = Vec::new();
        let collect = |field| found.push(field);
        assert!(
            preflight_read_workspace(&collect) >= preflight_workspace(&collect) + 3 * WINDOW as u64
        );
    }
}
