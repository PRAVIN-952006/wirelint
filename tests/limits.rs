//! Nesting-depth, oversized-length, encoding-boundary, and linear-time checks.
//! Unlike the mutation suite, every case here asserts an exact verdict.

mod common;

use common::corpus::*;
use std::time::{Duration, Instant};
use wirelint::{cbor, der, jws, AuditReport, MAX_NESTING_DEPTH};

fn rules(r: &AuditReport) -> Vec<&'static str> {
    r.findings.iter().map(|f| f.rule_id).collect()
}

/// Non-empty report whose findings all carry `rule`.
fn assert_only(r: &AuditReport, rule: &str, what: &str) {
    assert!(
        !r.findings.is_empty() && r.findings.iter().all(|f| f.rule_id == rule),
        "{what}: expected only {rule}, got {:?}",
        r.findings
    );
}

fn on_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(f)
        .expect("spawn")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn header_token(json: &str) -> String {
    jws(json, b"{}", &[9; 64])
}

#[test]
fn nesting_limit_is_exact_for_every_container() {
    on_small_stack(|| {
        let limit = MAX_NESTING_DEPTH;
        for n in 0..=limit + 3 {
            let deep = n > limit;
            for tag in [0x30, 0x31, 0xA0, 0x61] {
                let r = der::audit_der(&der_nested(n, tag, &[0x05, 0x00]));
                if deep {
                    assert_eq!(rules(&r), ["DER003"], "DER {tag:#04x} depth {n}");
                } else {
                    assert!(r.is_clean(), "DER {tag:#04x} depth {n}: {:?}", r.findings);
                }
            }
            for (name, open) in [
                ("array", &[0x81][..]),
                ("map", &[0xA1, 0x00]),
                ("tag", &[0xC6]),
            ] {
                let mut input = open.repeat(n);
                input.push(0x00);
                let r = cbor::audit_cbor(&input);
                if deep {
                    assert_eq!(rules(&r), ["CBOR003"], "CBOR {name} depth {n}");
                } else {
                    assert!(r.is_clean(), "CBOR {name} depth {n}: {:?}", r.findings);
                }
            }
            // `n` nested JSON containers (counting the header object) around a leaf, so the
            // leaf sits at depth `n` exactly as in the DER and CBOR cases above.
            if n == 0 {
                continue;
            }
            let inner = n - 1;
            let arrays = format!(
                r#"{{"alg":"EdDSA","a":{}0{}}}"#,
                "[".repeat(inner),
                "]".repeat(inner)
            );
            let objects = format!(
                r#"{{"alg":"EdDSA","a":{}0{}}}"#,
                r#"{"a":"#.repeat(inner),
                "}".repeat(inner)
            );
            for (name, json) in [("array", arrays), ("object", objects)] {
                let r = jws::audit_jws(&header_token(&json), &[]);
                if deep {
                    assert_eq!(rules(&r), ["JWS004"], "JSON {name} depth {n}");
                } else {
                    assert!(r.is_clean(), "JSON {name} depth {n}: {:?}", r.findings);
                }
            }
        }
    });
}

#[test]
fn million_level_nesting_is_rejected_on_a_small_stack() {
    on_small_stack(|| {
        let r = der::audit_der(&der_nested(200_000, 0x30, &[0x05, 0x00]));
        assert_eq!(rules(&r), ["DER003"]);
        let r = der::audit_der(&[0x30, 0x80].repeat(500_000));
        assert_eq!(rules(&r), ["DER006"]);

        for open in [&[0x81][..], &[0xA1, 0x00], &[0xC6], &[0xD8, 0x18]] {
            let mut input = open.repeat(1_000_000 / open.len());
            input.push(0x00);
            assert_eq!(rules(&cbor::audit_cbor(&input)), ["CBOR003"]);
        }

        for json in ["[".repeat(1_000_000), r#"{"a":"#.repeat(200_000)] {
            assert_eq!(
                rules(&jws::audit_jws(&header_token(&json), &[])),
                ["JWS004"]
            );
        }
    });
}

#[test]
fn oversized_declared_lengths_fail_closed() {
    // DER long-form lengths beyond the input, at every permitted octet count.
    let lengths: [&[u8]; 5] = [
        &[0x81, 0x80],
        &[0x82, 0xFF, 0xFF],
        &[0x83, 0x01, 0x00, 0x00],
        &[0x84, 0x7F, 0xFF, 0xFF, 0xFF],
        &[0x84, 0xFF, 0xFF, 0xFF, 0xFF],
    ];
    for len in lengths {
        for tag in [0x02, 0x03, 0x04, 0x0C, 0x30, 0x31, 0xA0] {
            let input = [&[tag][..], len, b"abc"].concat();
            assert_eq!(rules(&der::audit_der(&input)), ["DER004"], "{input:02x?}");
        }
    }
    // More than four length octets, and the reserved initial octet 0xFF (X.690 §8.1.3.5).
    for first in 0x85..=0xFF_u8 {
        let input = [0x04, first, 0, 0, 0, 0, 0, 1, 0x41];
        assert_eq!(rules(&der::audit_der(&input)), ["DER007"], "{first:#04x}");
    }
    // A child that declares more content than its parent holds.
    let input = [0x30, 0x04, 0x04, 0x82, 0x10, 0x00, 0x00, 0x00];
    assert_eq!(rules(&der::audit_der(&input)), ["DER004"]);

    // CBOR strings, arrays, and maps declaring more data than the input holds.
    let heads: [&[u8]; 6] = [
        &[24, 0xFF],
        &[25, 0xFF, 0xFF],
        &[26, 0xFF, 0xFF, 0xFF, 0xFF],
        &[27, 0, 0, 0, 1, 0, 0, 0, 0],
        &[27, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        &[27, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
    ];
    for major in [2u8, 3, 4, 5] {
        for head in heads {
            let input = [&[(major << 5) | head[0]][..], &head[1..], b"abc"].concat();
            assert_eq!(
                rules(&cbor::audit_cbor(&input)),
                ["CBOR004"],
                "{input:02x?}"
            );
        }
    }
    // Every truncated argument width.
    for ai in 24u8..=27 {
        for major in 0u8..=7 {
            let width = 1usize << (ai - 24);
            for have in 0..width {
                let mut input = vec![(major << 5) | ai];
                input.extend(std::iter::repeat_n(0xFF, have));
                assert_eq!(
                    rules(&cbor::audit_cbor(&input)),
                    ["CBOR004"],
                    "{input:02x?}"
                );
            }
        }
    }

    // JWS segments far larger than any real token.
    let big = "A".repeat(1 << 20);
    let r = jws::audit_jws(&format!("{big}.e30.AAAA"), &[]);
    assert_eq!(rules(&r), ["JWS004"]);
    let r = jws::audit_jws(
        &format!("{}.e30.{big}A", b64url(JWT_HEADER.as_bytes())),
        &[],
    );
    assert_eq!(rules(&r), ["JWS002"]);
    let r = jws::audit_jws(&".".repeat(1 << 20), &[]);
    assert_eq!(rules(&r), ["JWS001"]);
}

#[test]
fn der_length_encoding_boundaries() {
    for len in [
        0, 1, 127, 128, 255, 256, 65_535, 65_536, 16_777_215, 16_777_216,
    ] {
        let content = vec![0x41; len];
        let minimal = tlv(0x04, &content);
        assert!(der::audit_der(&minimal).is_clean(), "minimal length {len}");

        // The same length with one more length octet than necessary.
        let enc = der_len(len);
        let padded = if len < 0x80 {
            vec![0x81, len as u8]
        } else {
            [&[enc[0] + 1, 0x00][..], &enc[1..]].concat()
        };
        let input = [&[0x04][..], &padded, &content].concat();
        let expected = if padded[0] <= 0x84 {
            "DER008"
        } else {
            "DER007"
        };
        assert_only(
            &der::audit_der(&input),
            expected,
            &format!("padded length {len}"),
        );
    }
}

/// `v` encoded with additional-information value `ai` (24..=27), regardless of minimality.
fn head_with(major: u8, ai: u8, v: u64) -> Vec<u8> {
    let width = 1 << (ai - 24);
    [&[(major << 5) | ai][..], &v.to_be_bytes()[8 - width..]].concat()
}

#[test]
fn cbor_argument_encoding_boundaries() {
    let values = [
        0,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        0xFFFF_FFFF,
        0x1_0000_0000,
        u64::MAX,
    ];
    for v in values {
        let minimal_ai = match v {
            0..=23 => 0,
            24..=0xFF => 24,
            0x100..=0xFFFF => 25,
            0x1_0000..=0xFFFF_FFFF => 26,
            _ => 27,
        };
        // Integers and tags: the minimal head is clean, every wider head is CBOR006.
        for (major, suffix) in [(0u8, &[][..]), (1, &[]), (6, &[0x00])] {
            let minimal = [cbor_head(major, v), suffix.to_vec()].concat();
            assert!(cbor::audit_cbor(&minimal).is_clean(), "{minimal:02x?}");
            for ai in (24..=27).filter(|&ai| ai > minimal_ai) {
                let wide = [head_with(major, ai, v), suffix.to_vec()].concat();
                assert_eq!(rules(&cbor::audit_cbor(&wide)), ["CBOR006"], "{wide:02x?}");
            }
        }
        // Strings, arrays, and maps with real content up to 64 KiB.
        if v > 65_536 {
            continue;
        }
        let n = v as usize;
        let bodies = [
            (2u8, vec![0x42; n]),
            (3, vec![b'x'; n]),
            (4, vec![0x00; n]),
            (
                5,
                cbor_map(
                    &(0..n as i64)
                        .map(|k| (cbor_int(k), vec![0xF6]))
                        .collect::<Vec<_>>(),
                )[cbor_head(5, v).len()..]
                    .to_vec(),
            ),
        ];
        for (major, body) in bodies {
            let minimal = [cbor_head(major, v), body.clone()].concat();
            assert!(
                cbor::audit_cbor(&minimal).is_clean(),
                "major {major} size {v}"
            );
            for ai in (24..=27).filter(|&ai| ai > minimal_ai) {
                let wide = [head_with(major, ai, v), body.clone()].concat();
                assert_eq!(
                    rules(&cbor::audit_cbor(&wide)),
                    ["CBOR006"],
                    "major {major} size {v} ai {ai}"
                );
            }
        }
    }
}

/// Exact IEEE-754 binary16 to binary32 conversion, used as the reference.
fn f16_to_f32(h: u16) -> f32 {
    let sign = if h & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = i32::from((h >> 10) & 0x1F);
    let frac = f32::from(h & 0x3FF);
    sign * match exp {
        0 => frac * 2f32.powi(-24),
        0x1F if frac == 0.0 => f32::INFINITY,
        0x1F => f32::NAN,
        e => (1.0 + frac / 1024.0) * 2f32.powi(e - 15),
    }
}

#[test]
fn cbor_simple_value_and_float_boundaries() {
    for v in 0u8..=23 {
        assert!(cbor::audit_cbor(&[0xE0 | v]).is_clean());
    }
    for v in 0u8..=255 {
        let r = cbor::audit_cbor(&[0xF8, v]);
        assert_eq!(r.is_clean(), v >= 32, "simple({v}) in two bytes");
    }
    for h in 0u16..=0xFFFF {
        let nan = (h >> 10) & 0x1F == 0x1F && h & 0x3FF != 0;
        let [a, b] = h.to_be_bytes();
        let r = cbor::audit_cbor(&[0xF9, a, b]);
        assert_eq!(r.is_clean(), !nan || h == 0x7E00, "f16 {h:#06x}");
        if nan {
            continue;
        }
        // Every binary16 value is non-minimal when widened to binary32 or binary64.
        let f = f16_to_f32(h);
        for wide in [
            [&[0xFA][..], &f.to_be_bytes()].concat(),
            [&[0xFB][..], &f64::from(f).to_be_bytes()].concat(),
        ] {
            assert_eq!(rules(&cbor::audit_cbor(&wide)), ["CBOR006"], "{wide:02x?}");
        }
        // The next representable binary32/binary64 value is not a binary16 value.
        let next32 = f32::from_bits(f.to_bits() + 1);
        let next64 = f64::from_bits(f64::from(f).to_bits() + 1);
        let r32 = cbor::audit_cbor(&[&[0xFA][..], &next32.to_be_bytes()].concat());
        let r64 = cbor::audit_cbor(&[&[0xFB][..], &next64.to_be_bytes()].concat());
        assert_eq!(r32.is_clean(), !next32.is_nan(), "f32 after f16 {h:#06x}");
        assert_eq!(r64.is_clean(), !next64.is_nan(), "f64 after f16 {h:#06x}");
    }
}

#[test]
fn base64url_final_quantum_boundaries() {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let prefix = format!("{}.{}.", b64url(JWT_HEADER.as_bytes()), b64url(b"{}"));
    for (value, &c) in alphabet.iter().enumerate() {
        let c = char::from(c);
        // A 2-character quantum carries 8 bits; the low 4 bits of the second must be zero.
        let r = jws::audit_jws(&format!("{prefix}AAAAA{c}"), &[]);
        assert_eq!(r.is_clean(), value & 0x0F == 0, "2-char quantum ending {c}");
        if value & 0x0F != 0 {
            assert_eq!(rules(&r), ["JWS005"]);
        }
        // A 3-character quantum carries 16 bits; the low 2 bits of the third must be zero.
        let r = jws::audit_jws(&format!("{prefix}AA{c}"), &[]);
        assert_eq!(r.is_clean(), value & 0x03 == 0, "3-char quantum ending {c}");
        // A 1-character quantum is never valid.
        let r = jws::audit_jws(&format!("{prefix}AAAA{c}"), &[]);
        assert_eq!(rules(&r), ["JWS002"]);
    }
    for bad in ['=', '+', '/', ' ', '\t', '.', '\u{e9}'] {
        let r = jws::audit_jws(&format!("{prefix}AA{bad}A"), &[]);
        assert!(!r.is_clean(), "{bad:?} accepted in signature");
    }
    for token in ["", "a", "a.b", "a.b.c.d", "....", "e30.e30"] {
        assert_eq!(rules(&jws::audit_jws(token, &[])), ["JWS001"], "{token:?}");
    }
}

type AuditFn = dyn Fn() -> AuditReport;

#[test]
fn large_adversarial_inputs_finish_in_linear_time() {
    // About 1 MB each. Before 1.0, the JSON string decoder re-validated the remaining input
    // for each non-ASCII character, so the first case took minutes. The budget is far above
    // the linear cost (milliseconds) and far below the quadratic cost.
    let budget = Duration::from_secs(10);
    let mut rng = Rng::new(0x71AE_0001);
    let utf8_string = format!(r#"{{"alg":"EdDSA","k":"{}"}}"#, "\u{e9}".repeat(500_000));
    let dup_keys = format!(r#"{{"alg":"EdDSA",{}"a":0}}"#, r#""a":0,"#.repeat(150_000));
    let wide_array = format!(r#"{{"alg":"EdDSA","a":[{}0]}}"#, "0,".repeat(500_000));
    let crit = format!(
        r#"{{"alg":"EdDSA","crit":[{}"x"]}}"#,
        (0..100_000)
            .map(|i| format!("\"x{i}\","))
            .collect::<String>()
    );
    let crl = crl_like(20_000, &mut rng);
    let unsorted_set = tlv(0x31, &[0x81, 0x00, 0x80, 0x00].repeat(250_000));
    let many_keys = cbor_map(
        &(0..150_000)
            .map(|k| (cbor_int(k), vec![0xF6]))
            .collect::<Vec<_>>(),
    );
    let non_minimal = cbor_array(&vec![vec![0x18, 0x00]; 500_000]);

    let cases: Vec<(&str, Box<AuditFn>, bool)> = vec![
        (
            "jws non-ASCII string",
            Box::new(move || jws::audit_jws(&header_token(&utf8_string), &[])),
            true,
        ),
        (
            "jws duplicate keys",
            Box::new(move || jws::audit_jws(&header_token(&dup_keys), &[])),
            false,
        ),
        (
            "jws wide array",
            Box::new(move || jws::audit_jws(&header_token(&wide_array), &[])),
            true,
        ),
        (
            "jws crit entries",
            Box::new(move || jws::audit_jws(&header_token(&crit), &[])),
            false,
        ),
        ("der crl", Box::new(move || der::audit_der(&crl)), true),
        (
            "der unsorted set",
            Box::new(move || der::audit_der(&unsorted_set)),
            false,
        ),
        (
            "cbor sorted map",
            Box::new(move || cbor::audit_cbor(&many_keys)),
            true,
        ),
        (
            "cbor non-minimal ints",
            Box::new(move || cbor::audit_cbor(&non_minimal)),
            false,
        ),
    ];
    for (name, audit, clean) in cases {
        let start = Instant::now();
        let report = audit();
        let elapsed = start.elapsed();
        println!("{name}: {elapsed:?}, {} findings", report.findings.len());
        assert_eq!(report.is_clean(), clean, "{name}");
        assert!(elapsed < budget, "{name} took {elapsed:?}");
    }
}
