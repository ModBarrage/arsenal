# arsenal

Three Rust libraries that
[Disgaea PC Mods](https://github.com/ModBarrage/disgaea-pc-mods) is built
on. Each uses only the Rust standard library, and each forbids `unsafe`
code.

- **`charset`**: text encodings. It decodes and encodes Shift_JIS (Windows
  code page 932), decodes Windows-1252 and UTF-16, and detects a byte order
  mark. It also turns any WHATWG Encoding Standard label, such as `latin1`
  or `sjis`, into its encoding's name, including encodings it cannot decode.
- **`json`**: a strict JSON parser and writer (RFC 8259, UTF-8 only).
  Numbers keep their exact text and are never converted to floating point.
  It can also keep an object's key order, build only the top-level fields
  you name, or check a document without allocating.
- **`sha256`**: SHA-256, in one call or fed in pieces, and HMAC-SHA256.

## Use

Add a crate to your `Cargo.toml` as a git dependency, pinned to a commit:

```toml
[dependencies]
json = { git = "https://github.com/ModBarrage/arsenal", rev = "<commit>" }
```

## Test

```
cargo test --locked --workspace
```

`rust-toolchain.toml` pins Rust 1.99.0.

## Licence

MIT; see [LICENSE](LICENSE).
