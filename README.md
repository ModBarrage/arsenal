# arsenal

General Rust libraries used by ModBarrage's mods and tools, among them
[Disgaea PC Mods](https://github.com/ModBarrage/disgaea-pc-mods). Each crate
uses the Rust standard library alone: no crate here depends on anything
outside this repository, and none has `unsafe` code (each forbids it).

| Crate | What it is |
| --- | --- |
| `charset` | Text encodings: WHATWG Encoding Standard label lookup, Windows-1252, byte-order-mark detection, UTF-16 decoding, and Shift_JIS (CP932) decoding and encoding |
| `json` | Strict UTF-8 JSON (RFC 8259) that keeps each number's literal text |
| `sha256` | SHA-256 and HMAC-SHA256 |

`rust-toolchain.toml` pins the Rust release they are built and tested with.
To run their tests: `cargo test --locked --workspace`.

MIT; see [LICENSE](LICENSE).
