# wirelint

A zero-dependency Rust library and CLI that audits cryptographic wire formats for malformed and
non-canonical encodings: **ASN.1 DER** (ITU-T X.690), **JWS compact serialization**
(RFC 7515), and **deterministic CBOR / COSE** (RFC 8949 §4.2, RFC 8152). Findings are printed
as text, JSON, or **SARIF 2.1.0** for GitHub code scanning.

![wirelint terminal session](assets/demo.svg)

When two parsers disagree about the same bytes, for example when one accepts a non-minimal
length, a duplicate JSON key, or trailing data that the other rejects, signature checks can be
bypassed. wirelint applies the strict encoding rules so these inputs are caught before a
verifier sees them. It checks structure only. It does not verify signatures or validate
certificate, JWT, or COSE semantics.

## Rules

Every finding has a stable rule ID and a byte offset into the input. `JWS009` is a warning;
all other rules are errors and make the audit fail.

| Rule | ASN.1 DER (X.690) |
| :--- | :--- |
| `DER001` | Empty input |
| `DER002` | Trailing bytes after the top-level element |
| `DER003` | Nesting deeper than 32 levels |
| `DER004` | Truncated tag, length, or content, including a child that extends past its parent |
| `DER005` | Non-minimal or oversized (more than 35 bits) high tag number |
| `DER006` | Indefinite length (`0x80`) |
| `DER007` | Long-form length with more than 4 length octets (including the reserved `0xFF`) |
| `DER008` | Non-minimal length (leading zero octet, or long form below 128) |
| `DER009` | Constructed encoding of a universal type other than SEQUENCE, SET, EXTERNAL, EMBEDDED PDV, and CHARACTER STRING; primitive encoding of those five; universal tag 0 (end-of-contents) |
| `DER010` | BOOLEAN that is not one octet of `0x00` or `0xFF` |
| `DER011` | Empty INTEGER or redundant leading sign octet |
| `DER012` | BIT STRING with a missing or invalid unused-bits octet, or non-zero padding bits |
| `DER013` | NULL with content |
| `DER014` | Empty OBJECT IDENTIFIER, or a subidentifier with a leading `0x80` or no terminating octet |
| `DER015` | UTF8String that is not valid UTF-8 |
| `DER016` | SET OF elements not in ascending order of their encodings (§11.6) |

| Rule | JWS compact serialization (RFC 7515) |
| :--- | :--- |
| `JWS001` | Not exactly three `.`-separated segments |
| `JWS002` | Base64URL segment with padding, an illegal character, or a length of 1 mod 4 |
| `JWS003` | Empty signature segment |
| `JWS004` | Protected header that is not valid UTF-8 or not a strictly valid JSON object (bad escapes, nesting deeper than 32, trailing data) |
| `JWS005` | Non-zero trailing bits in the last Base64URL character |
| `JWS006` | `alg` missing, not a string, empty, or `none` in any letter case |
| `JWS007` | Malformed `crit` (§4.1.11): not an array, empty, non-string or duplicate entries, a standard header name, or a name missing from the header |
| `JWS008` | `crit` names an extension that is not in the caller's allowlist (`--crit`) |
| `JWS009` | Warning: embedded or remote key parameter (`jwk`, `jku`, `x5u`) |
| `JWS010` | Duplicate key in the protected header, compared after unescaping |

| Rule | Deterministic CBOR (RFC 8949 §4.2.1) |
| :--- | :--- |
| `CBOR001` | Empty input |
| `CBOR002` | Trailing bytes after the top-level item |
| `CBOR003` | Nesting deeper than 32 levels (arrays, maps, and tags) |
| `CBOR004` | Truncated item, reserved additional information (28–30), or a length or count larger than the input |
| `CBOR005` | Indefinite-length item or break code (additional information 31) |
| `CBOR006` | Non-shortest integer, length, or tag argument; non-shortest float; NaN other than `0xf97e00`; two-byte simple value below 32 |
| `CBOR007` | Text string that is not valid UTF-8 |
| `CBOR008` | Duplicate map key |
| `CBOR009` | Map keys not in bytewise order of their encodings |

## Command line

Install from crates.io with `cargo install wirelint`, or build from a checkout with
`cargo build --release`.

```bash
wirelint audit --format der  certs/leaf.der
wirelint audit --format jws  --crit x-tenant,x-region token.jws --sarif > wirelint.sarif
wirelint audit --format cbor cose_sign1.cbor --json
wirelint self-test      # checks three built-in samples and prints ns/op timings
wirelint --version
```

`audit` takes exactly one file. `--crit` lists the RFC 7515 critical header extensions your
verifier supports. JWS input may end with a newline.

| Exit status | Meaning |
| :--- | :--- |
| `0` | No error findings (warnings allowed) |
| `1` | At least one error finding |
| `2` | Usage error, unreadable input file, or failure to write output |

Text output escapes control characters, and finding messages escape and truncate any quoted
input text, so a crafted token cannot inject lines into terminals or CI logs.

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write # only needed for the SARIF upload

steps:
  - uses: actions/checkout@v7

  - name: Audit a JWS token
    uses: PRAVIN-952006/wirelint@v1.0.0
    with:
      format: jws
      path: path/to/token.jws
      crit: x-tenant # optional, comma-separated
      sarif-file: wirelint.sarif # optional

  - name: Upload SARIF to code scanning
    if: always()
    uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: wirelint.sarif
```

The step fails when the exit status is non-zero. The action builds wirelint from source
with the stable Rust toolchain, from its own directory, so your repository's
`rust-toolchain.toml` and `.cargo/config.toml` do not affect the build.

## Library

```rust
use wirelint::{cbor, der, jws};

fn main() -> std::io::Result<()> {
    let report = der::audit_der(&std::fs::read("leaf.der")?);
    for f in &report.findings {
        eprintln!("{} {} @{}: {}", f.severity.as_str(), f.rule_id, f.offset, f.message);
    }
    // The artifact URI must already be percent-encoded.
    std::fs::write("wirelint.sarif", report.to_sarif("certs/leaf.der"))?;

    let token = std::fs::read_to_string("token.jws")?;
    let jws_report = jws::audit_jws(&token, &["x-tenant"]);
    let cose_report = cbor::audit_cbor(&std::fs::read("sign1.cbor")?);
    println!("{} {}", jws_report.to_json(), cose_report.is_clean());
    Ok(())
}
```

The crate has no dependencies and no `unsafe` code (`#![forbid(unsafe_code)]`).

## Testing

`cargo test` runs 55 tests: 54 unit and integration tests and one doc test.
`cargo test --all-targets` runs the same 54 without the doc test, and runs the benchmark once
as a smoke test. All corpora are generated from fixed seeds, so every run sees the same
inputs.

- **Mutation corpus** (`tests/mutation.rs`): 187,648 inputs (DER 59,871, JWS 76,092, CBOR
  51,685) built from a real OpenSSL certificate, a CRL, COSE_Sign1 and COSE_Key structures,
  and JWTs. The corpus includes every proper prefix and every single-byte overwrite of each
  seed, random multi-edit mutants, and random structure generators. Each input must audit
  without panicking, with documented rule IDs, offsets within the input, printable messages,
  and JSON and SARIF output that round-trips through a strict validator of the SARIF 2.1.0
  schema constraints. Each clean verdict is cross-checked against an independent oracle.
- **Limits** (`tests/limits.rs`): the exact 32-level depth limit for every container type,
  inputs nested up to 1,000,000 levels deep on a 256 KiB stack, oversized lengths and counts
  at every length width, DER lengths up to 2^24, CBOR argument boundaries for every major
  type, all 65,536 half-precision floats, and Base64URL final-character bits.
- **Memory** (`tests/memory_bounds.rs`): measured with a counting allocator. Inputs that
  declare lengths up to 2^64−1 peak below 400 bytes of heap. For inputs of about 256 KiB, the
  clean DER and CBOR samples peak below 100 bytes in total, a clean JWS with a large payload
  at 0.8 bytes per input byte, a clean JWS header holding a large JSON array at 28, and the
  worst adversarial input (a finding every two bytes) at 82. The test fails above 160 bytes
  per input byte plus 64 KiB.
- **CLI** (`tests/cli.rs`): exit codes, SARIF and JSON validity, artifact URI encoding,
  log-injection attempts, non-UTF-8 arguments, and a closed stdout.

## Performance

`cargo bench --bench throughput` audits deterministic, clean inputs and reports the median of
11 samples. MB means 10^6 bytes. The figures below are the median of three runs on an Apple
M1 (8 GB RAM, macOS 15.3.1) with rustc 1.100.0, rounded to three significant figures. The
three runs differed by less than 2%.

| Workload | Avg. file size | Files/s | MB/s |
| :--- | ---: | ---: | ---: |
| DER: X.509 certificate (P-256, self-signed) | 534 B | 2.44 M | 1,300 |
| DER: CRL with 20,000 revoked entries | 980 kB | 1,460 | 1,430 |
| JWS: ES256 JWT | 331 B | 1.09 M | 362 |
| JWS: token with a 750 kB payload | 1.00 MB | 208 | 208 |
| CBOR: COSE_Sign1 with CWT claims | 163 B | 14.9 M | 2,430 |
| CBOR: array of 17,000 maps | 986 kB | 550 | 542 |

JWS is slower because all three segments are Base64URL-decoded and the header is parsed as
JSON. CBOR byte strings are skipped rather than decoded, which is why COSE_Sign1 is fast. One
CLI invocation (process start, file read, audit, SARIF output) takes a median of 1.74 ms on
the same machine.

## Limitations

- **DER:** the auditor has no ASN.1 schema. `DER016` applies the SET OF ordering rule, so a
  SET ordered by tag (X.690 §10.3) can be reported as unsorted. Character sets of string
  types other than UTF8String, time formats, and ENUMERATED minimality are not checked.
- **CBOR:** byte strings are opaque. COSE protected headers and payloads are wrapped in byte
  strings and are not audited unless you audit those bytes separately. Map ordering follows
  RFC 8949 §4.2.1 (bytewise), so maps sorted with the RFC 7049 / CTAP2 length-first rule can
  be reported as `CBOR009`.
- **JWS:** only compact serialization is supported. The payload is not parsed, so JWT claims
  are not checked, and RFC 7797 unencoded payloads (`"b64": false`) are reported as invalid
  Base64URL.
- **Resources:** the number of findings is not capped. Inputs crafted to produce a finding
  every two bytes peaked at 82 heap bytes per input byte in the memory test. The CLI reads
  the whole file into memory.
- **SARIF:** results use binary regions (`byteOffset`), because SARIF 2.1.0 §3.30.1 does not
  allow text regions for binary artifacts. Results therefore carry no line number.

## License

MIT, see [LICENSE](LICENSE). To report a vulnerability, see [SECURITY.md](SECURITY.md).
