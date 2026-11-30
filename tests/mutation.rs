//! Deterministic adversarial / mutation suite for the DER, JWS, and CBOR auditors.
//!
//! Inputs are derived from fixed seeds (`common::corpus`): every proper prefix of each seed,
//! exhaustive single-byte overwrites, random multi-edit mutants, and structure-aware random
//! generators. For every input the suite checks that the audit does not panic, that rule IDs,
//! offsets, and messages are well formed, and that the JSON and SARIF 2.1.0 renderings are
//! valid and round-trip. Audits run on a 256 KiB stack, so unbounded recursion would crash.

mod common;

use common::corpus::*;
use common::sarif::{parse_json, validate_report_json, validate_sarif, Json};
use std::panic::{catch_unwind, AssertUnwindSafe};
use wirelint::{cbor, der, jws, AuditReport};

pub const AUDIT_STACK_BYTES: usize = 256 * 1024;
const SARIF_URI: &str = "corpus/sample%20input.bin";

#[derive(Clone, Copy)]
enum Format {
    Der,
    Jws,
    Cbor,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Format::Der => "der",
            Format::Jws => "jws",
            Format::Cbor => "cbor",
        }
    }

    /// Rule ID prefix and highest documented rule number.
    fn rules(self) -> (&'static str, u32) {
        match self {
            Format::Der => ("DER", 16),
            Format::Jws => ("JWS", 10),
            Format::Cbor => ("CBOR", 9),
        }
    }

    fn audit(self, input: &[u8]) -> AuditReport {
        match self {
            Format::Der => der::audit_der(input),
            Format::Cbor => cbor::audit_cbor(input),
            Format::Jws => {
                let text = std::str::from_utf8(input).expect("JWS corpus entries are UTF-8");
                jws::audit_jws(text, JWS_SUPPORTED_CRIT)
            }
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().take(48).map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------------------
// Independent oracles. They are written separately from `src/` and check properties every
// clean report must satisfy, so a fail-open bug (a malformed input reported clean) fails.

/// DER framing: definite minimal lengths, every element inside its parent, SET OF sorted,
/// and exactly one top-level element.
fn der_oracle_ok(buf: &[u8]) -> bool {
    fn elements(buf: &[u8], mut pos: usize, end: usize, depth: usize, sorted: bool) -> bool {
        let mut prev: Option<&[u8]> = None;
        while pos < end {
            let start = pos;
            let id = buf[pos];
            pos += 1;
            if id & 0x1F == 0x1F {
                loop {
                    let Some(&b) = buf[..end].get(pos) else {
                        return false;
                    };
                    pos += 1;
                    if b & 0x80 == 0 {
                        break;
                    }
                }
            }
            let Some(&first) = buf[..end].get(pos) else {
                return false;
            };
            pos += 1;
            let len = match first {
                0x00..=0x7F => usize::from(first),
                0x81..=0x84 => {
                    let n = usize::from(first & 0x7F);
                    let Some(octets) = buf[..end].get(pos..pos + n) else {
                        return false;
                    };
                    pos += n;
                    let len = octets
                        .iter()
                        .fold(0usize, |l, &b| (l << 8) | usize::from(b));
                    // Minimal: no leading zero octet, and long form only for >= 128.
                    if octets[0] == 0 || len < 0x80 {
                        return false;
                    }
                    len
                }
                _ => return false,
            };
            let Some(content_end) = pos.checked_add(len).filter(|&e| e <= end) else {
                return false;
            };
            if id & 0x20 != 0 && !elements(buf, pos, content_end, depth + 1, id == 0x31) {
                return false;
            }
            let encoding = &buf[start..content_end];
            if sorted && prev.is_some_and(|p| p > encoding) {
                return false;
            }
            prev = Some(encoding);
            pos = content_end;
            if depth == 0 {
                return pos == buf.len();
            }
        }
        true
    }
    !buf.is_empty() && elements(buf, 0, buf.len(), 0, false)
}

/// Core deterministic CBOR: well-formed single item, definite lengths, shortest arguments,
/// UTF-8 text, and map keys strictly ascending by encoding (RFC 8949 §4.2.1).
fn cbor_oracle_ok(buf: &[u8]) -> bool {
    fn item(buf: &[u8], pos: usize) -> Option<usize> {
        let ib = *buf.get(pos)?;
        let (major, ai) = (ib >> 5, ib & 0x1F);
        let mut p = pos + 1;
        let arg = match ai {
            0..=23 => u64::from(ai),
            24..=27 => {
                let n = 1usize << (ai - 24);
                let v = buf
                    .get(p..p + n)?
                    .iter()
                    .fold(0u64, |v, &b| (v << 8) | u64::from(b));
                p += n;
                let shortest = match v {
                    0..=23 => 0,
                    24..=0xFF => 1,
                    0x100..=0xFFFF => 2,
                    0x1_0000..=0xFFFF_FFFF => 4,
                    _ => 8,
                };
                if major != 7 && n != shortest {
                    return None;
                }
                v
            }
            _ => return None,
        };
        let remaining = (buf.len() - p) as u64;
        match major {
            0 | 1 | 7 => Some(p),
            2 | 3 => {
                let end = p + usize::try_from(arg).ok().filter(|&l| l <= buf.len() - p)?;
                (major == 2 || std::str::from_utf8(&buf[p..end]).is_ok()).then_some(end)
            }
            4 => (0..arg.min(remaining + 1)).try_fold(p, |p, _| item(buf, p)),
            5 => {
                let mut prev: Option<&[u8]> = None;
                for _ in 0..arg.min(remaining + 1) {
                    let key_end = item(buf, p)?;
                    let key = &buf[p..key_end];
                    if prev.is_some_and(|k| k >= key) {
                        return None;
                    }
                    prev = Some(key);
                    p = item(buf, key_end)?;
                }
                Some(p)
            }
            _ => item(buf, p),
        }
    }
    item(buf, 0) == Some(buf.len())
}

/// Strict unpadded Base64URL with zero trailing bits (RFC 4648 §5, §3.5).
fn oracle_b64url(s: &str) -> Option<Vec<u8>> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let vals: Vec<u32> = s
        .bytes()
        .map(|c| T.iter().position(|&t| t == c).map(|v| v as u32))
        .collect::<Option<_>>()?;
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let n = chunk.iter().fold(0u32, |n, &v| (n << 6) | v) << (6 * (4 - chunk.len()));
        let bytes = match chunk.len() {
            1 => return None,
            k => k - 1,
        };
        if n & ((1 << (8 * (3 - bytes))) - 1) != 0 {
            return None;
        }
        out.extend(&n.to_be_bytes()[1..1 + bytes]);
    }
    Some(out)
}

/// JWS: three strict Base64URL segments, non-empty signature, and a protected header that
/// an independent strict JSON parser accepts as an object without duplicate keys, whose
/// `alg` is a non-empty string other than "none".
fn jws_oracle_ok(token: &[u8]) -> bool {
    let Ok(token) = std::str::from_utf8(token) else {
        return false;
    };
    let parts: Vec<&str> = token.trim_end_matches(['\r', '\n']).split('.').collect();
    let [h, p, s] = parts[..] else { return false };
    let (Some(header), Some(_), Some(sig)) = (oracle_b64url(h), oracle_b64url(p), oracle_b64url(s))
    else {
        return false;
    };
    let Some(Ok(Json::Obj(members))) = std::str::from_utf8(&header).ok().map(parse_json) else {
        return false;
    };
    !sig.is_empty()
        && members.iter().any(|(k, v)| {
            k == "alg"
                && matches!(v, Json::Str(a) if !a.is_empty() && !a.eq_ignore_ascii_case("none"))
        })
}

/// Audit one input and verify every report invariant.
fn check(format: Format, input: &[u8]) -> Result<AuditReport, String> {
    let report = catch_unwind(AssertUnwindSafe(|| format.audit(input)))
        .map_err(|_| "audit panicked".to_string())?;
    if report.format != format.name() || report.byte_len != input.len() {
        return Err("report format/byte_len mismatch".into());
    }
    let (prefix, max_rule) = format.rules();
    for f in &report.findings {
        let rule = f.rule_id.strip_prefix(prefix).filter(|d| d.len() == 3);
        if !rule
            .and_then(|d| d.parse::<u32>().ok())
            .is_some_and(|n| (1..=max_rule).contains(&n))
        {
            return Err(format!("undocumented rule id {}", f.rule_id));
        }
        if f.offset > input.len() {
            return Err(format!("{} offset {} past end", f.rule_id, f.offset));
        }
        if f.message.is_empty() || f.message.chars().any(char::is_control) {
            return Err(format!(
                "{} message not printable: {:?}",
                f.rule_id, f.message
            ));
        }
    }
    validate_report_json(&report.to_json(), &report)?;
    validate_sarif(&report.to_sarif(SARIF_URI), &report, SARIF_URI)?;
    Ok(report)
}

#[derive(Default)]
struct Tally {
    inputs: usize,
    clean: usize,
    findings: usize,
    failures: Vec<String>,
}

fn run(format: Format, inputs: &[Vec<u8>]) -> Tally {
    let mut t = Tally::default();
    for (i, input) in inputs.iter().enumerate() {
        t.inputs += 1;
        let mut fail = |msg: String| t.failures.push(format!("{msg} [input {}]", hex(input)));
        let report = match check(format, input) {
            Ok(r) => r,
            Err(e) => {
                fail(e);
                continue;
            }
        };
        t.findings += report.findings.len();
        if i % 61 == 0 && format.audit(input) != report {
            fail("audit is not deterministic".into());
        }
        if report.is_clean() {
            t.clean += 1;
            let oracle = match format {
                Format::Der => der_oracle_ok(input),
                Format::Cbor => cbor_oracle_ok(input),
                Format::Jws => jws_oracle_ok(input),
            };
            if !oracle {
                fail("reported clean but the independent oracle rejects it".into());
            }
            // A complete DER/CBOR item followed by one byte must be flagged as trailing data.
            let trailing_rule = match format {
                Format::Der => "DER002",
                Format::Cbor => "CBOR002",
                Format::Jws => continue,
            };
            let mut extended = input.clone();
            extended.push(0x00);
            if !format
                .audit(&extended)
                .findings
                .iter()
                .any(|f| f.rule_id == trailing_rule)
            {
                fail(format!(
                    "clean input plus one byte did not raise {trailing_rule}"
                ));
            }
        }
    }
    t
}

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(AUDIT_STACK_BYTES)
        .spawn(f)
        .expect("spawn audit thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e))
}

fn assert_tally(format: Format, t: &Tally, min_inputs: usize) {
    println!(
        "{}: {} inputs, {} clean, {} findings, {} failures",
        format.name(),
        t.inputs,
        t.clean,
        t.findings,
        t.failures.len()
    );
    assert!(
        t.failures.is_empty(),
        "{} {} failures, first: {:#?}",
        t.failures.len(),
        format.name(),
        &t.failures[..t.failures.len().min(5)]
    );
    assert!(t.inputs >= min_inputs, "corpus too small: {}", t.inputs);
    assert!(
        t.clean > 0 && t.findings > 0,
        "corpus must mix clean and failing inputs"
    );
}

/// Every proper prefix, plus each byte overwritten with boundary values and bit flips.
fn exhaustive_edits(seed: &[u8], values: &[u8], out: &mut Vec<Vec<u8>>) {
    for cut in 0..seed.len() {
        out.push(seed[..cut].to_vec());
    }
    for i in 0..seed.len() {
        let original = seed[i];
        for v in values
            .iter()
            .copied()
            .chain([original ^ 0x01, original ^ 0x80])
        {
            if v != original {
                let mut m = seed.to_vec();
                m[i] = v;
                out.push(m);
            }
        }
    }
}

const BINARY_EDIT_VALUES: &[u8] = &[0x00, 0x01, 0x1F, 0x20, 0x30, 0x7F, 0x80, 0x81, 0x84, 0xFF];

/// Subsequent identifier octets: minimal, valid two-octet, leading 0x80, and below 31.
const HIGH_TAG_TAILS: &[&[u8]] = &[&[0x1F], &[0x81, 0x00], &[0x80, 0x01], &[0x05]];

/// Random DER TLV tree: mostly well-formed, with wrong or non-minimal lengths and odd tags.
fn random_der(rng: &mut Rng, depth: usize) -> Vec<u8> {
    let constructed = depth < 5 && rng.below(3) == 0;
    let tag: u8 = if constructed {
        *rng.pick(&[0x30, 0x31, 0xA0, 0xA3, 0x61, 0x24, 0x2C, 0x3F])
    } else {
        *rng.pick(&[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0C, 0x13, 0x17, 0x00, 0x10, 0x80, 0x9F, 0x1F,
        ])
    };
    let content = if constructed {
        let n = rng.below(5);
        (0..n)
            .map(|_| random_der(rng, depth + 1))
            .collect::<Vec<_>>()
            .concat()
    } else {
        match tag {
            0x01 => vec![*rng.pick(&[0x00, 0xFF, 0x01])],
            0x02 => {
                let n = 1 + rng.below(9);
                der_uint(&rng.bytes(n))[2..].to_vec()
            }
            0x06 => der_oid(&[1, 3, 6, 1, 4, 1, rng.next_u64() >> 40])[2..].to_vec(),
            _ => {
                let n = rng.below(6);
                rng.bytes(n)
            }
        }
    };
    let mut out = vec![tag];
    if tag & 0x1F == 0x1F {
        out.extend_from_slice(rng.pick(HIGH_TAG_TAILS));
    }
    match rng.below(10) {
        0 => out.extend([0x81, content.len() as u8]),
        1 => out.push((content.len() as u8).wrapping_add(1)),
        2 => out.extend([0x82, 0x00, content.len() as u8]),
        _ => out.extend(der_len(content.len())),
    }
    out.extend(content);
    out
}

/// Random CBOR item covering every major type, minimal and non-minimal heads, and floats.
fn random_cbor(rng: &mut Rng, depth: usize) -> Vec<u8> {
    let head = |rng: &mut Rng, major: u8, v: u64| -> Vec<u8> {
        if rng.below(8) == 0 {
            let mut h = vec![(major << 5) | 27];
            h.extend(v.to_be_bytes());
            h
        } else {
            cbor_head(major, v)
        }
    };
    let pick = if depth >= 5 {
        rng.below(5)
    } else {
        rng.below(9)
    };
    match pick {
        0 | 1 => {
            let shift = rng.below(64);
            let v = rng.next_u64() >> shift;
            head(rng, pick as u8, v)
        }
        2 => {
            let n = rng.below(10);
            let b = rng.bytes(n);
            [head(rng, 2, b.len() as u64), b].concat()
        }
        3 => {
            let s = rng
                .pick(&["", "a", "kid", "caf\u{e9}", "\u{1F600}"])
                .as_bytes();
            [head(rng, 3, s.len() as u64), s.to_vec()].concat()
        }
        4 => [vec![0xF9], rng.bytes(2)].concat(),
        5 => {
            let n = rng.below(4);
            let items: Vec<u8> = (0..n).flat_map(|_| random_cbor(rng, depth + 1)).collect();
            [head(rng, 4, n as u64), items].concat()
        }
        6 => {
            let n = rng.below(4);
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..n)
                .map(|_| (random_cbor(rng, 5), random_cbor(rng, depth + 1)))
                .collect();
            if rng.below(2) == 0 {
                cbor_map(&pairs)
            } else {
                [
                    head(rng, 5, n as u64),
                    pairs
                        .into_iter()
                        .flat_map(|(k, v)| [k, v].concat())
                        .collect(),
                ]
                .concat()
            }
        }
        7 => {
            let tag = rng.below(300) as u64;
            [head(rng, 6, tag), random_cbor(rng, depth + 1)].concat()
        }
        _ => match rng.below(3) {
            0 => [vec![0xFA], rng.bytes(4)].concat(),
            1 => [vec![0xFB], rng.bytes(8)].concat(),
            _ => vec![*rng.pick(&[0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xFF, 0x1C, 0x5F])],
        },
    }
}

/// Random protected-header JSON with duplicate keys, escapes, and malformed tokens.
fn random_json(rng: &mut Rng, depth: usize) -> String {
    const KEYS: &[&str] = &[
        "alg",
        "crit",
        "jwk",
        "kid",
        "x-tenant",
        "typ",
        "\\u0061lg",
        "b64",
    ];
    const ATOMS: &[&str] = &[
        "\"ES256\"",
        "\"none\"",
        "\"\"",
        "0",
        "-0",
        "1e9",
        "01",
        "1.",
        "true",
        "nul",
        "null",
        "\"\\ud83d\\ude00\"",
        "\"\\ud83d\"",
        "\"\\uZZZZ\"",
        "\"x\\n::error::y\"",
        "[\"x-tenant\"]",
        "[]",
        "\"\\u+041\"",
        "\"\u{e9}\"",
    ];
    if depth > 3 || rng.below(3) == 0 {
        return rng.pick(ATOMS).to_string();
    }
    if rng.below(4) == 0 {
        let items: Vec<String> = (0..rng.below(4))
            .map(|_| random_json(rng, depth + 1))
            .collect();
        return format!("[{}]", items.join(","));
    }
    let members: Vec<String> = (0..rng.below(5))
        .map(|_| format!("\"{}\":{}", rng.pick(KEYS), random_json(rng, depth + 1)))
        .collect();
    format!(
        "{{{}}}",
        members.join(if rng.below(10) == 0 { ",," } else { "," })
    )
}

fn utf8(bytes: Vec<u8>) -> Vec<u8> {
    String::from_utf8_lossy(&bytes).into_owned().into_bytes()
}

#[test]
fn der_mutation_corpus() {
    let t = on_small_stack(|| {
        let seeds = der_seeds();
        let mut inputs = Vec::new();
        for seed in &seeds {
            exhaustive_edits(seed, BINARY_EDIT_VALUES, &mut inputs);
        }
        let mut rng = Rng::new(0xDE40_0002);
        for _ in 0..30_000 {
            let seed = rng.pick(&seeds).clone();
            inputs.push(mutate(&mut rng, &seed, &seeds));
        }
        for _ in 0..10_000 {
            inputs.push(random_der(&mut rng, 0));
        }
        run(Format::Der, &inputs)
    });
    assert_tally(Format::Der, &t, 50_000);
}

#[test]
fn cbor_mutation_corpus() {
    let t = on_small_stack(|| {
        let seeds = cbor_seeds();
        let mut inputs = Vec::new();
        for seed in &seeds {
            exhaustive_edits(seed, BINARY_EDIT_VALUES, &mut inputs);
        }
        let mut rng = Rng::new(0xCB04_0002);
        for _ in 0..30_000 {
            let seed = rng.pick(&seeds).clone();
            inputs.push(mutate(&mut rng, &seed, &seeds));
        }
        for _ in 0..10_000 {
            inputs.push(random_cbor(&mut rng, 0));
        }
        run(Format::Cbor, &inputs)
    });
    assert_tally(Format::Cbor, &t, 50_000);
}

#[test]
fn jws_mutation_corpus() {
    let t = on_small_stack(|| {
        let tokens: Vec<Vec<u8>> = jws_seeds().into_iter().map(String::into_bytes).collect();
        let mut inputs = Vec::new();
        // Token level: prefixes and every character replaced by a separator, padding,
        // whitespace, a non-alphabet character, or a multi-byte character.
        for token in &tokens {
            let mut edits = Vec::new();
            exhaustive_edits(token, b".=+/ \n_-A", &mut edits);
            inputs.extend(edits.into_iter().map(utf8));
            inputs.push(token.iter().copied().chain("\u{e9}".bytes()).collect());
        }
        // Header level: edit the protected-header JSON, then re-encode it, so the strict
        // JSON parser sees the damage instead of the Base64URL decoder.
        let mut rng = Rng::new(0x1A55_0002);
        for header in CLEAN_HEADERS {
            let mut edits = Vec::new();
            exhaustive_edits(header.as_bytes(), b"\"\\{}[]:,0-e. u", &mut edits);
            for json in edits {
                inputs.push(jws(&String::from_utf8_lossy(&json), b"{}", &[7; 64]).into_bytes());
            }
        }
        for _ in 0..20_000 {
            let token = rng.pick(&tokens).clone();
            inputs.push(utf8(mutate(&mut rng, &token, &tokens)));
        }
        let headers: Vec<Vec<u8>> = CLEAN_HEADERS
            .iter()
            .map(|h| h.as_bytes().to_vec())
            .collect();
        for _ in 0..10_000 {
            let header = rng.pick(&headers).clone();
            let json = utf8(mutate(&mut rng, &header, &headers));
            inputs.push(jws(&String::from_utf8_lossy(&json), b"{}", &[1; 64]).into_bytes());
        }
        for _ in 0..10_000 {
            let json = random_json(&mut rng, 0);
            inputs.push(jws(&json, JWT_CLAIMS.as_bytes(), &[2; 64]).into_bytes());
        }
        run(Format::Jws, &inputs)
    });
    assert_tally(Format::Jws, &t, 50_000);
}

#[test]
fn every_proper_prefix_of_a_clean_seed_is_rejected() {
    for (format, seeds) in [(Format::Der, der_seeds()), (Format::Cbor, cbor_seeds())] {
        for seed in seeds {
            assert!(
                format.audit(&seed).is_clean(),
                "seed must be clean: {}",
                hex(&seed)
            );
            for cut in 0..seed.len() {
                assert!(
                    !format.audit(&seed[..cut]).is_clean(),
                    "{} prefix of length {cut} accepted: {}",
                    format.name(),
                    hex(&seed)
                );
            }
        }
    }
    for token in jws_seeds() {
        assert!(Format::Jws.audit(token.as_bytes()).is_clean(), "{token}");
    }
}
