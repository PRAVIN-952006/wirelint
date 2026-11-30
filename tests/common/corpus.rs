//! Deterministic input builders shared by the integration tests and `benches/throughput.rs`.
//! Every corpus is derived from fixed seeds, so runs are reproducible.
#![allow(dead_code)]

/// SplitMix64 PRNG (std only, deterministic).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Value in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    pub fn byte(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

pub fn b64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

// ------------------------------------------------------------------ DER

pub fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let be = len.to_be_bytes();
    let skip = be.iter().take_while(|&&b| b == 0).count();
    let mut out = vec![0x80 | (be.len() - skip) as u8];
    out.extend_from_slice(&be[skip..]);
    out
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// DER SET OF: elements sorted by encoding (X.690 §11.6).
pub fn set_of(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted = parts.to_vec();
    sorted.sort();
    tlv(0x31, &sorted.concat())
}

/// Minimal non-negative DER INTEGER from big-endian magnitude bytes.
pub fn der_uint(mut mag: &[u8]) -> Vec<u8> {
    while mag.len() > 1 && mag[0] == 0 {
        mag = &mag[1..];
    }
    let mut content = Vec::with_capacity(mag.len() + 1);
    if mag.first().is_none_or(|&b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(mag);
    tlv(0x02, &content)
}

fn base128(mut v: u64, out: &mut Vec<u8>) {
    let mut tmp = vec![(v & 0x7F) as u8];
    v >>= 7;
    while v > 0 {
        tmp.push(0x80 | (v & 0x7F) as u8);
        v >>= 7;
    }
    out.extend(tmp.iter().rev());
}

pub fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut content = Vec::new();
    base128(arcs[0] * 40 + arcs[1], &mut content);
    for &arc in &arcs[2..] {
        base128(arc, &mut content);
    }
    tlv(0x06, &content)
}

/// `depth` nested constructed TLVs around `leaf`, built in O(size).
pub fn der_nested(depth: usize, tag: u8, leaf: &[u8]) -> Vec<u8> {
    let mut headers = Vec::with_capacity(depth);
    let mut inner = leaf.len();
    for _ in 0..depth {
        let mut h = vec![tag];
        h.extend(der_len(inner));
        inner += h.len();
        headers.push(h);
    }
    let mut out = Vec::with_capacity(inner);
    for h in headers.iter().rev() {
        out.extend_from_slice(h);
    }
    out.extend_from_slice(leaf);
    out
}

/// Real self-signed P-256 X.509 certificate generated with OpenSSL 3.6 (public test vector).
pub fn x509_cert() -> Vec<u8> {
    include_bytes!("../data/selfsigned-p256.der").to_vec()
}

fn name(cn: &str) -> Vec<u8> {
    seq(&[set_of(&[seq(&[
        der_oid(&[2, 5, 4, 3]),
        tlv(0x0C, cn.as_bytes()),
    ])])])
}

/// RFC 5280 CRL with `entries` revoked certificates (49 bytes each).
pub fn crl_like(entries: usize, rng: &mut Rng) -> Vec<u8> {
    let ecdsa_sha256 = seq(&[der_oid(&[1, 2, 840, 10045, 4, 3, 2])]);
    let reason = seq(&[seq(&[
        der_oid(&[2, 5, 29, 21]),
        tlv(0x04, &tlv(0x0A, &[1])),
    ])]);
    let revoked: Vec<Vec<u8>> = (0..entries)
        .map(|_| {
            let mut serial = rng.bytes(16);
            serial[0] = 0x01 | (serial[0] & 0x3F);
            seq(&[
                der_uint(&serial),
                tlv(0x17, b"261130120000Z"),
                reason.clone(),
            ])
        })
        .collect();
    let tbs = seq(&[
        der_uint(&[1]),
        ecdsa_sha256.clone(),
        name("wirelint test CA"),
        tlv(0x17, b"261130000000Z"),
        tlv(0x17, b"261230000000Z"),
        seq(&revoked),
    ]);
    let mut sig = vec![0u8];
    sig.extend(rng.bytes(72));
    seq(&[tbs, ecdsa_sha256, tlv(0x03, &sig)])
}

/// One SEQUENCE exercising every universal type the auditor checks, plus tagged forms.
pub fn der_all_types() -> Vec<u8> {
    seq(&[
        tlv(0x01, &[0xFF]),
        tlv(0x01, &[0x00]),
        tlv(0x02, &[0x00]),
        tlv(0x02, &[0xFF]),
        tlv(0x02, &[0x00, 0x80]),
        tlv(0x02, &[0xFF, 0x7F]),
        tlv(0x03, &[0x00]),
        tlv(0x03, &[0x03, 0xA8]),
        tlv(0x04, b"octets"),
        tlv(0x05, &[]),
        der_oid(&[1, 2, 840, 113549, 1, 1, 11]),
        tlv(0x06, &[0x81, 0x80, 0x50]),
        tlv(0x0C, "h\u{e9}llo \u{1F600}".as_bytes()),
        tlv(0x13, b"Printable"),
        tlv(0x16, b"ia5@example"),
        tlv(0x17, b"261130000000Z"),
        tlv(0x18, b"20261130000000Z"),
        tlv(0x0A, &[0x01]),
        tlv(0xA0, &der_uint(&[2])),
        tlv(0x81, &[0x01, 0x02]),
        tlv(0x65, &tlv(0x05, &[])),
        tlv(0xC0, &[0xAA]),
        vec![0x9F, 0x1F, 0x01, 0x00],
        vec![0x9F, 0x81, 0x00, 0x01, 0x00],
        set_of(&[
            der_uint(&[3]),
            der_uint(&[1]),
            tlv(0x05, &[]),
            der_uint(&[2]),
        ]),
        tlv(0x04, &[0x5A; 300]),
    ])
}

pub fn der_seeds() -> Vec<Vec<u8>> {
    let mut rng = Rng::new(0xD3E5_0001);
    vec![
        x509_cert(),
        crl_like(6, &mut rng),
        der_all_types(),
        der_nested(32, 0x30, &[0x05, 0x00]),
        vec![0x30, 0x06, 0x02, 0x01, 0x2A, 0x01, 0x01, 0xFF],
        vec![0x05, 0x00],
    ]
}

// ------------------------------------------------------------------ CBOR

/// Minimal-length CBOR head (RFC 8949 §4.2.1).
pub fn cbor_head(major: u8, val: u64) -> Vec<u8> {
    let m = major << 5;
    match val {
        0..=23 => vec![m | val as u8],
        24..=0xFF => vec![m | 24, val as u8],
        0x100..=0xFFFF => [&[m | 25][..], &(val as u16).to_be_bytes()].concat(),
        0x1_0000..=0xFFFF_FFFF => [&[m | 26][..], &(val as u32).to_be_bytes()].concat(),
        _ => [&[m | 27][..], &val.to_be_bytes()].concat(),
    }
}

pub fn cbor_int(v: i64) -> Vec<u8> {
    if v >= 0 {
        cbor_head(0, v as u64)
    } else {
        cbor_head(1, !(v as u64))
    }
}

pub fn cbor_bstr(b: &[u8]) -> Vec<u8> {
    [cbor_head(2, b.len() as u64), b.to_vec()].concat()
}

pub fn cbor_tstr(s: &str) -> Vec<u8> {
    [cbor_head(3, s.len() as u64), s.as_bytes().to_vec()].concat()
}

pub fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    [cbor_head(4, items.len() as u64), items.concat()].concat()
}

/// Map with keys in bytewise order of their encodings (RFC 8949 §4.2.1).
pub fn cbor_map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut sorted = pairs.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = cbor_head(5, sorted.len() as u64);
    for (k, v) in sorted {
        out.extend(k);
        out.extend(v);
    }
    out
}

pub fn cbor_tag(tag: u64, item: &[u8]) -> Vec<u8> {
    [cbor_head(6, tag), item.to_vec()].concat()
}

/// RFC 9052 COSE_Sign1 (tag 18) carrying an RFC 8392 CWT claims set, signed with ES256.
pub fn cose_sign1(rng: &mut Rng) -> Vec<u8> {
    let protected = cbor_map(&[(cbor_int(1), cbor_int(-7))]);
    let unprotected = cbor_map(&[(cbor_int(4), cbor_bstr(&rng.bytes(16)))]);
    let claims = cbor_map(&[
        (cbor_int(1), cbor_tstr("https://issuer.example")),
        (cbor_int(2), cbor_tstr("device-4711")),
        (cbor_int(3), cbor_tstr("wirelint")),
        (cbor_int(4), cbor_int(1_795_000_000)),
        (cbor_int(6), cbor_int(1_794_990_000)),
        (cbor_int(7), cbor_bstr(&rng.bytes(8))),
    ]);
    let body = cbor_array(&[
        cbor_bstr(&protected),
        unprotected,
        cbor_bstr(&claims),
        cbor_bstr(&rng.bytes(64)),
    ]);
    cbor_tag(18, &body)
}

/// RFC 9053 EC2 P-256 COSE_Key.
pub fn cose_key(rng: &mut Rng) -> Vec<u8> {
    cbor_map(&[
        (cbor_int(1), cbor_int(2)),
        (cbor_int(3), cbor_int(-7)),
        (cbor_int(-1), cbor_int(1)),
        (cbor_int(-2), cbor_bstr(&rng.bytes(32))),
        (cbor_int(-3), cbor_bstr(&rng.bytes(32))),
    ])
}

pub fn cbor_scalars() -> Vec<u8> {
    let ints = [
        0,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        0xFFFF_FFFF,
        0x1_0000_0000,
        i64::MAX,
        -1,
        -24,
        -25,
        -256,
        -257,
        i64::MIN,
    ];
    let mut items: Vec<Vec<u8>> = ints.iter().map(|&v| cbor_int(v)).collect();
    items.extend([
        vec![0xF9, 0x3E, 0x00],
        vec![0xF9, 0x7E, 0x00],
        vec![0xF9, 0x7C, 0x00],
        vec![0xF9, 0x80, 0x00],
        vec![0xFA, 0x47, 0xC3, 0x50, 0x00],
        [&[0xFB][..], &1.1f64.to_be_bytes()].concat(),
        vec![0xF4],
        vec![0xF5],
        vec![0xF6],
        vec![0xF7],
        vec![0xF8, 0x20],
        cbor_tag(1, &cbor_int(1_700_000_000)),
        cbor_tag(2, &cbor_bstr(&[1, 0, 0, 0, 0, 0, 0, 0, 0])),
        cbor_map(&[
            (cbor_tstr("a"), cbor_int(1)),
            (cbor_tstr("b"), cbor_int(2)),
            (cbor_tstr("aa"), cbor_int(3)),
        ]),
        cbor_bstr(&[0x77; 300]),
        cbor_tstr("caf\u{e9} \u{1F600}"),
    ]);
    cbor_array(&items)
}

/// Array of `entries` small maps (about 60 bytes each), used as a large clean input.
pub fn cbor_large(entries: usize, rng: &mut Rng) -> Vec<u8> {
    let items: Vec<Vec<u8>> = (0..entries)
        .map(|i| {
            cbor_map(&[
                (cbor_int(1), cbor_int(i as i64)),
                (cbor_int(2), cbor_tstr("sensor-reading-x")),
                (cbor_int(3), cbor_bstr(&rng.bytes(32))),
            ])
        })
        .collect();
    cbor_array(&items)
}

pub fn cbor_seeds() -> Vec<Vec<u8>> {
    let mut rng = Rng::new(0xCB04_0001);
    vec![
        cose_sign1(&mut rng),
        cose_key(&mut rng),
        cbor_scalars(),
        cbor_large(4, &mut rng),
        vec![0xA2, 0x01, 0x26, 0x03, 0x62, b'o', b'k'],
    ]
}

// ------------------------------------------------------------------ JWS

pub fn jws(header_json: &str, payload: &[u8], sig: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        b64url(header_json.as_bytes()),
        b64url(payload),
        b64url(sig)
    )
}

pub const JWT_HEADER: &str = r#"{"alg":"ES256","typ":"JWT","kid":"2026-11-signing-key-1"}"#;
pub const JWT_CLAIMS: &str = r#"{"iss":"https://issuer.example","sub":"user-123","aud":"wirelint","exp":1795000000,"iat":1794990000,"jti":"0f0e0d0c0b0a0908"}"#;

pub fn jwt_es256(rng: &mut Rng) -> String {
    jws(JWT_HEADER, JWT_CLAIMS.as_bytes(), &rng.bytes(64))
}

/// Header JSON documents that audit clean (with `x-tenant` as a supported crit extension).
pub const CLEAN_HEADERS: &[&str] = &[
    JWT_HEADER,
    r#"{"alg":"EdDSA","crit":["x-tenant"],"x-tenant":"acme"}"#,
    r#"{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}"#,
    "{ \"alg\" : \"EdDSA\",\n\t\"kid\":\"k\\u00e9y-\\ud83d\\ude00\\\"\\\\\\/\\b\\f\\n\\r\\t\",\"n\":-1.5e+10,\"m\":0.25E-3,\"t\":true,\"f\":false,\"z\":null,\"a\":[1,2,{\"b\":[]}],\"o\":{} }",
    r#"{"alg":"RS256","x5c":["MIIB","MIIC"],"x5t#S256":"abc","cty":"JWT"}"#,
];

pub fn jws_seeds() -> Vec<String> {
    let mut rng = Rng::new(0x1A55_0001);
    let mut seeds = vec![jwt_es256(&mut rng)];
    for (i, header) in CLEAN_HEADERS.iter().enumerate() {
        seeds.push(jws(header, JWT_CLAIMS.as_bytes(), &rng.bytes(32 + i)));
    }
    seeds.push(format!("{}\r\n", seeds[0]));
    seeds
}

pub const JWS_SUPPORTED_CRIT: &[&str] = &["x-tenant"];

// ------------------------------------------------------------------ mutation

/// Bytes with structural meaning in DER, CBOR, Base64URL, or JSON.
pub const INTERESTING: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x0C, 0x10, 0x11, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1F,
    0x20, 0x22, 0x24, 0x2B, 0x2E, 0x2F, 0x30, 0x31, 0x3A, 0x3D, 0x3F, 0x40, 0x41, 0x5B, 0x5C, 0x5D,
    0x5F, 0x7B, 0x7D, 0x7F, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x9B, 0x9F, 0xA0, 0xBB, 0xBF, 0xC0,
    0xD8, 0xF5, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFE, 0xFF,
];

/// Apply 1-4 random edits: bit flips, byte overwrites, inserts, deletes, range
/// duplication, truncation, and splices from `donors`.
pub fn mutate(rng: &mut Rng, input: &[u8], donors: &[Vec<u8>]) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..1 + rng.below(4) {
        let len = out.len();
        let at = if len == 0 { 0 } else { rng.below(len) };
        match rng.below(8) {
            0 if len > 0 => out[at] ^= 1 << rng.below(8),
            1 if len > 0 => out[at] = rng.byte(),
            2 if len > 0 => out[at] = *rng.pick(INTERESTING),
            3 => out.insert(at.min(len), *rng.pick(INTERESTING)),
            4 if len > 0 => {
                let end = (at + 1 + rng.below(8)).min(len);
                out.drain(at..end);
            }
            5 if len > 0 => {
                let end = (at + 1 + rng.below(16)).min(len);
                let chunk = out[at..end].to_vec();
                let dst = rng.below(len + 1);
                out.splice(dst..dst, chunk);
            }
            6 if len > 0 => out.truncate(at),
            _ => {
                let donor = rng.pick(donors);
                if !donor.is_empty() {
                    let start = rng.below(donor.len());
                    let end = (start + 1 + rng.below(32)).min(donor.len());
                    let dst = at.min(out.len());
                    let cut = (dst + rng.below(8)).min(out.len());
                    out.splice(dst..cut, donor[start..end].iter().copied());
                }
            }
        }
    }
    out
}
