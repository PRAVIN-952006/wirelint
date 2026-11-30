# Changelog

All notable changes to `wirelint` are documented in this file.

## [1.0.0] - 2026-11-30

First stable release.

### Fixed
- **DER:** a child element could extend past the end of its parent. For example,
  `30 06 30 02 04 02 05 00` was reported clean; it now fails with `DER004`.
- **DER:** universal tag 0 (end-of-contents) was accepted. It is never valid in DER and now
  fails with `DER009`.
- **DER:** strict X.690 §10.2 form checks: primitive SEQUENCE/SET/EXTERNAL/EMBEDDED PDV/
  CHARACTER STRING and constructed forms of every other universal type fail with `DER009`.
- **DER:** the first OID subidentifier is now validated as a canonical base-128 value (`DER014`).
- **JWS:** `\u` escapes with a sign (for example `"\u+061lg"`, which decoded to `"alg"`) are
  rejected with `JWS004`. Malformed escapes and lone surrogates fail closed.
- **JWS:** header JSON decoding was quadratic in the number of non-ASCII characters (a 213 kB
  token took 3.7 s). It is now linear.
- **JWS:** splitting the token no longer allocates per `.` separator.
- **JWS:** strict JSON numbers, and UTF-8 keys compared after unescaping for duplicate detection.
- **CBOR:** lengths and counts that overflow `usize` fail closed with `CBOR004`.
- **CBOR:** RFC 8949 §4.2.1 float determinism: shortest float encoding and canonical NaN
  (`0xf97e00`) are required (`CBOR006`).
- **CLI:** non-UTF-8 arguments and a closed or failing stdout caused a panic (abort in release
  builds). Both now exit with status 2 and a message on stderr.
- **SARIF:** `artifactLocation.uri` is percent-encoded, so paths containing spaces, `%`, `#`,
  `?`, or non-ASCII characters produce valid URI references. `driver.version` reports the
  crate version instead of `0.1.0`.

### Security
- Finding messages escape and truncate attacker-controlled text (JSON keys, `crit` entries),
  and text output escapes control characters. A JWS header key containing a newline followed
  by `::warning::` could previously inject GitHub Actions workflow commands into the log of
  any workflow that ran the action on untrusted tokens.
- The GitHub Action passes its inputs to the shell through environment variables instead of
  `${{ }}` expressions, and pins third-party actions by commit SHA.

### Changed
- Offsets of findings inside the JWS protected header now point at the Base64URL character in
  the token that encodes the offending JSON token, instead of an offset into the decoded JSON.
- `audit` accepts exactly one input file. Previously, extra paths were silently ignored and
  only the last one was audited.
- `--format` and `--crit` without a value, and `self-test` with extra arguments, are usage
  errors (exit status 2).
- JWS input that is not UTF-8 produces a normal report with a `JWS002` finding at the first
  invalid byte, so `--json` and `--sarif` still emit output.
- The GitHub Action builds from the action directory with a pinned target directory, so the
  caller's `rust-toolchain.toml`, `.cargo/config.toml`, and `CARGO_TARGET_DIR` do not affect it.

### Added
- `DER016`: elements of a DER SET OF must be in ascending order of their encodings (X.690 §11.6).
- `--crit` accepts a comma-separated list of supported extensions.
- `wirelint --version` and `wirelint --help`.
- Test suites: deterministic mutation corpus (187,648 inputs checked against independent
  oracles and a SARIF 2.1.0 validator), exact limit and encoding-boundary tests, heap-usage
  bounds measured with a counting allocator, and CLI end-to-end tests.
- `cargo bench --bench throughput` benchmark (results in the README).

## [0.1.0] - 2026-11-23
### Added
- Zero-dependency, panic-free Rust structural auditor (`[dependencies]` empty).
- **ASN.1 DER (`DER001`–`DER015`):** ITU-T X.690 / RFC 5280 strict canonicalization checks.
- **RFC 7515 JWS/JWT (`JWS001`–`JWS010`):** Unpadded Base64URL, duplicate JSON key rejection, `alg: none` guard, and RFC 7515 §4.1.11 `crit` allowlist enforcement.
- **RFC 8949/8152 COSE CBOR (`CBOR001`–`CBOR009`):** Core Deterministic CBOR canonical integer, UTF-8, duplicate map key, and bytewise key-order enforcement.
- Built-in `self-test` baseline & throughput benchmark, plus Text, JSON, and **SARIF 2.1.0** outputs.
- Reusable GitHub Marketplace Action (`action.yml`) and terminal demo SVG (`assets/demo.svg`).

[1.0.0]: https://github.com/PRAVIN-952006/wirelint/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/PRAVIN-952006/wirelint/releases/tag/v0.1.0
