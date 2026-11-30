# Contributing to `wirelint`

Contributions—especially new RFC canonicalization rules, differential test vectors, and fuzzing corpora for ASN.1 DER, JWS/JWT, and COSE CBOR—are welcome.

## Development Rules
1. Keep `[dependencies]` strictly empty in `Cargo.toml` (Rust `std` only).
2. All parsers must be bounds-checked, recursion-capped, and panic-free on arbitrary untrusted byte slices. Add inputs that reproduce a bug to `tests/mutation.rs` or `tests/limits.rs`.
3. Before opening a PR, run:
   - `cargo fmt --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `cargo test --all-targets` and `cargo test --release`
   - `cargo bench --bench throughput` if you change a parser's hot path
