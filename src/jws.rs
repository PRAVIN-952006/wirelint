//! Strict RFC 7515 JWS / JWT Compact Serialization structural auditor.
//!
//! Enforces:
//! - Exact 3-part compact serialization (`header.payload.signature`)
//! - Strict canonical unpadded Base64URL (rejects `=`, whitespace, and non-zero trailing bits)
//! - Duplicate-key rejection in JSON Protected Header (prevents parser-differential attacks)
//! - `alg: none` rejection & missing `alg` rejection
//! - RFC 7515 §4.1.11 `crit` header enforcement against caller's supported extension allowlist
//! - Embedded key-injection warnings (`jwk`, `jku`, `x5u`)

use crate::{quote_untrusted, AuditReport, Finding, MAX_NESTING_DEPTH};
use std::collections::HashSet;

const STANDARD_JWS_HEADERS: &[&str] = &[
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
];

/// Audit an RFC 7515 JWS Compact Serialization string.
pub fn audit_jws(input: &str, supported_crit: &[&str]) -> AuditReport {
    let mut findings = Vec::new();
    let trimmed = input.trim_end_matches(&['\r', '\n'][..]);

    // Split without collecting every segment, so a token made of dots costs O(1) memory.
    let mut parts = trimmed.splitn(4, '.');
    let segments = (parts.next(), parts.next(), parts.next(), parts.next());
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) = segments else {
        let found = trimmed.bytes().filter(|&b| b == b'.').count() + 1;
        findings.push(Finding::error(
            "JWS001",
            0,
            format!(
                "JWS compact serialization must have exactly 3 dot-separated segments (found {})",
                found
            ),
        ));
        return AuditReport {
            format: "jws",
            byte_len: input.len(),
            findings,
        };
    };
    let header_bytes = decode_strict_b64url(header_b64, 0, "JWS002", &mut findings);
    let _payload_bytes =
        decode_strict_b64url(payload_b64, header_b64.len() + 1, "JWS002", &mut findings);

    if sig_b64.is_empty() {
        findings.push(Finding::error(
            "JWS003",
            header_b64.len() + payload_b64.len() + 2,
            "empty JWS signature segment (unsecured JWS rejected)",
        ));
    } else {
        let _sig_bytes = decode_strict_b64url(
            sig_b64,
            header_b64.len() + payload_b64.len() + 2,
            "JWS002",
            &mut findings,
        );
    }

    if let Some(hb) = header_bytes {
        match std::str::from_utf8(&hb) {
            Err(e) => findings.push(Finding::error(
                "JWS004",
                header_char_offset(e.valid_up_to()),
                "JWS protected header is not valid UTF-8",
            )),
            Ok(json_str) => {
                // The JSON parser reports offsets into the decoded header; map them back to
                // the token so every finding offset refers to the audited input.
                let mut header_findings = Vec::new();
                audit_jws_header_json(json_str, supported_crit, &mut header_findings);
                findings.extend(header_findings.into_iter().map(|mut f| {
                    f.offset = header_char_offset(f.offset);
                    f
                }));
            }
        }
    }

    AuditReport {
        format: "jws",
        byte_len: input.len(),
        findings,
    }
}

/// Map an offset in the decoded protected header to the offset of the Base64URL character
/// that encodes its first bit. The header is the first segment, so this is also the offset
/// in the token: each 3-byte group becomes 4 characters, and byte `k` of a group starts in
/// character `k` of that group.
fn header_char_offset(decoded: usize) -> usize {
    decoded / 3 * 4 + decoded % 3
}

/// Strict RFC 4648 §5 Base64URL decoder with no padding and canonical trailing-bit verification.
pub fn decode_strict_b64url(
    s: &str,
    offset: usize,
    rule_id: &'static str,
    findings: &mut Vec<Finding>,
) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        findings.push(Finding::error(
            rule_id,
            offset,
            "invalid Base64URL length (len % 4 == 1)",
        ));
        return None;
    }

    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        let v0 = b64_val(bytes[i]);
        let v1 = if rem >= 2 {
            b64_val(bytes[i + 1])
        } else {
            None
        };
        let v2 = if rem >= 3 {
            b64_val(bytes[i + 2])
        } else {
            None
        };
        let v3 = if rem >= 4 {
            b64_val(bytes[i + 3])
        } else {
            None
        };

        match rem {
            2 => {
                let (Some(a), Some(b)) = (v0, v1) else {
                    findings.push(Finding::error(
                        rule_id,
                        offset + i,
                        "illegal character or padding in Base64URL",
                    ));
                    return None;
                };
                if (b & 0x0F) != 0 {
                    findings.push(Finding::error(
                        "JWS005",
                        offset + i + 1,
                        "non-canonical Base64URL (non-zero trailing bits in 2-char quantum)",
                    ));
                }
                out.push((a << 2) | (b >> 4));
                i += 2;
            }
            3 => {
                let (Some(a), Some(b), Some(c)) = (v0, v1, v2) else {
                    findings.push(Finding::error(
                        rule_id,
                        offset + i,
                        "illegal character or padding in Base64URL",
                    ));
                    return None;
                };
                if (c & 0x03) != 0 {
                    findings.push(Finding::error(
                        "JWS005",
                        offset + i + 2,
                        "non-canonical Base64URL (non-zero trailing bits in 3-char quantum)",
                    ));
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                i += 3;
            }
            _ => {
                let (Some(a), Some(b), Some(c), Some(d)) = (v0, v1, v2, v3) else {
                    findings.push(Finding::error(
                        rule_id,
                        offset + i,
                        "illegal character or padding in Base64URL",
                    ));
                    return None;
                };
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
                i += 4;
            }
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

#[derive(Debug)]
enum JsonVal {
    Object(Vec<(String, JsonVal)>),
    Array(Vec<JsonVal>),
    Str(String),
    Other,
}

fn audit_jws_header_json(json: &str, supported_crit: &[&str], findings: &mut Vec<Finding>) {
    let mut parser = StrictJsonParser::new(json);
    let val = match parser.parse_value(0, findings) {
        Some(v) => v,
        None => return,
    };
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        findings.push(Finding::error(
            "JWS004",
            parser.pos,
            "trailing bytes after JWS protected header JSON",
        ));
    }

    let entries = match val {
        JsonVal::Object(entries) => entries,
        _ => {
            findings.push(Finding::error(
                "JWS004",
                0,
                "JWS protected header must be a JSON object",
            ));
            return;
        }
    };

    let mut keys = HashSet::new();
    let mut alg_val: Option<&str> = None;
    let mut crit_val: Option<&JsonVal> = None;

    for (k, v) in &entries {
        keys.insert(k.as_str());
        match k.as_str() {
            "alg" => {
                if let JsonVal::Str(s) = v {
                    alg_val = Some(s.as_str());
                } else {
                    findings.push(Finding::error(
                        "JWS006",
                        0,
                        "JWS 'alg' header must be a string",
                    ));
                }
            }
            "crit" => crit_val = Some(v),
            "jwk" | "jku" | "x5u" => {
                findings.push(Finding::warning(
                    "JWS009",
                    0,
                    format!("header contains embedded/remote key parameter '{}' (verify strict pinning)", k),
                ));
            }
            _ => {}
        }
    }

    match alg_val {
        None => findings.push(Finding::error(
            "JWS006",
            0,
            "missing mandatory 'alg' JWS header",
        )),
        Some(a) if a.eq_ignore_ascii_case("none") || a.is_empty() => {
            findings.push(Finding::error(
                "JWS006",
                0,
                format!("insecure JWS algorithm {} rejected", quote_untrusted(a)),
            ));
        }
        Some(_) => {}
    }

    // RFC 7515 §4.1.11 `crit` header enforcement
    if let Some(cv) = crit_val {
        match cv {
            JsonVal::Array(items) => {
                if items.is_empty() {
                    findings.push(Finding::error(
                        "JWS007",
                        0,
                        "RFC 7515 §4.1.11 violation: 'crit' header array must not be empty",
                    ));
                }
                let mut seen_crit = HashSet::new();
                for item in items {
                    match item {
                        JsonVal::Str(ext) => {
                            if ext.is_empty() || !seen_crit.insert(ext.as_str()) {
                                findings.push(Finding::error(
                                    "JWS007",
                                    0,
                                    format!("RFC 7515 §4.1.11 violation: invalid or duplicate 'crit' entry {}", quote_untrusted(ext)),
                                ));
                            }
                            if STANDARD_JWS_HEADERS.contains(&ext.as_str()) {
                                findings.push(Finding::error(
                                    "JWS007",
                                    0,
                                    format!("RFC 7515 §4.1.11 violation: standard header {} must not appear in 'crit'", quote_untrusted(ext)),
                                ));
                            }
                            if !keys.contains(ext.as_str()) {
                                findings.push(Finding::error(
                                    "JWS007",
                                    0,
                                    format!("RFC 7515 §4.1.11 violation: 'crit' extension {} missing from header", quote_untrusted(ext)),
                                ));
                            }
                            if !supported_crit.contains(&ext.as_str()) {
                                findings.push(Finding::error(
                                    "JWS008",
                                    0,
                                    format!("RFC 7515 §4.1.11 violation: unsupported critical extension {}", quote_untrusted(ext)),
                                ));
                            }
                        }
                        _ => findings.push(Finding::error(
                            "JWS007",
                            0,
                            "RFC 7515 §4.1.11 violation: 'crit' entries must be strings",
                        )),
                    }
                }
            }
            _ => findings.push(Finding::error(
                "JWS007",
                0,
                "RFC 7515 §4.1.11 violation: 'crit' header must be a JSON array",
            )),
        }
    }
}

struct StrictJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            src: s,
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize, findings: &mut Vec<Finding>) -> Option<JsonVal> {
        if depth > MAX_NESTING_DEPTH {
            findings.push(Finding::error(
                "JWS004",
                self.pos,
                "JSON nesting depth exceeded",
            ));
            return None;
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            findings.push(Finding::error("JWS004", self.pos, "unexpected EOF in JSON"));
            return None;
        }
        match self.bytes[self.pos] {
            b'{' => self.parse_object(depth + 1, findings),
            b'[' => self.parse_array(depth + 1, findings),
            b'"' => self.parse_string(findings).map(JsonVal::Str),
            b't' => self.expect_lit(b"true", findings).then_some(JsonVal::Other),
            b'f' => self
                .expect_lit(b"false", findings)
                .then_some(JsonVal::Other),
            b'n' => self.expect_lit(b"null", findings).then_some(JsonVal::Other),
            b'-' | b'0'..=b'9' => self.parse_number(findings).then_some(JsonVal::Other),
            _ => {
                findings.push(Finding::error(
                    "JWS004",
                    self.pos,
                    "unexpected token in JWS JSON",
                ));
                None
            }
        }
    }

    fn parse_object(&mut self, depth: usize, findings: &mut Vec<Finding>) -> Option<JsonVal> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return Some(JsonVal::Object(entries));
        }
        loop {
            self.skip_ws();
            let key_pos = self.pos;
            let key = self.parse_string(findings)?;
            if !seen.insert(key.clone()) {
                findings.push(Finding::error(
                    "JWS010",
                    key_pos,
                    format!(
                        "duplicate JSON key {} in JWS header (parser-differential hazard)",
                        quote_untrusted(&key)
                    ),
                ));
            }
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                findings.push(Finding::error(
                    "JWS004",
                    self.pos,
                    "expected ':' in JSON object",
                ));
                return None;
            }
            self.pos += 1;
            let val = self.parse_value(depth, findings)?;
            entries.push((key, val));
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                findings.push(Finding::error(
                    "JWS004",
                    self.pos,
                    "unterminated JSON object",
                ));
                return None;
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(JsonVal::Object(entries));
                }
                _ => {
                    findings.push(Finding::error(
                        "JWS004",
                        self.pos,
                        "expected ',' or '}' in JSON object",
                    ));
                    return None;
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize, findings: &mut Vec<Finding>) -> Option<JsonVal> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Some(JsonVal::Array(items));
        }
        loop {
            let val = self.parse_value(depth, findings)?;
            items.push(val);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                findings.push(Finding::error(
                    "JWS004",
                    self.pos,
                    "unterminated JSON array",
                ));
                return None;
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(JsonVal::Array(items));
                }
                _ => {
                    findings.push(Finding::error(
                        "JWS004",
                        self.pos,
                        "expected ',' or ']' in JSON array",
                    ));
                    return None;
                }
            }
        }
    }

    fn parse_string(&mut self, findings: &mut Vec<Finding>) -> Option<String> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            findings.push(Finding::error("JWS004", self.pos, "expected JSON string"));
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        findings.push(Finding::error("JWS004", self.pos, "truncated JSON escape"));
                        return None;
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4(findings)?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.pos + 2 > self.bytes.len()
                                    || self.bytes[self.pos] != b'\\'
                                    || self.bytes[self.pos + 1] != b'u'
                                {
                                    findings.push(Finding::error(
                                        "JWS004",
                                        self.pos,
                                        "unpaired UTF-16 high surrogate in JSON escape",
                                    ));
                                    return None;
                                }
                                self.pos += 2;
                                let low = self.parse_hex4(findings)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    findings.push(Finding::error(
                                        "JWS004",
                                        self.pos,
                                        "invalid UTF-16 low surrogate in JSON escape",
                                    ));
                                    return None;
                                }
                                let scalar = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                                if let Some(ch) = char::from_u32(scalar) {
                                    out.push(ch);
                                } else {
                                    findings.push(Finding::error(
                                        "JWS004",
                                        self.pos,
                                        "invalid Unicode scalar in JSON surrogate pair",
                                    ));
                                    return None;
                                }
                            } else if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            } else {
                                findings.push(Finding::error(
                                    "JWS004",
                                    self.pos,
                                    "invalid Unicode scalar in JSON escape",
                                ));
                                return None;
                            }
                        }
                        _ => {
                            findings.push(Finding::error(
                                "JWS004",
                                self.pos - 1,
                                "invalid JSON escape sequence",
                            ));
                            return None;
                        }
                    }
                }
                c if c < 0x20 => {
                    findings.push(Finding::error(
                        "JWS004",
                        self.pos,
                        "unescaped control character in JSON string",
                    ));
                    return None;
                }
                c if c < 0x80 => {
                    self.pos += 1;
                    out.push(c as char);
                }
                _ => {
                    // `src` is valid UTF-8 and `pos` only advances by whole characters, so this
                    // decodes one character in O(1) instead of re-validating the rest of the input.
                    let Some(ch) = self
                        .src
                        .get(self.pos..)
                        .and_then(|rest| rest.chars().next())
                    else {
                        findings.push(Finding::error(
                            "JWS004",
                            self.pos,
                            "invalid UTF-8 in JSON string",
                        ));
                        return None;
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        findings.push(Finding::error(
            "JWS004",
            self.pos,
            "unterminated JSON string",
        ));
        None
    }

    fn parse_hex4(&mut self, findings: &mut Vec<Finding>) -> Option<u32> {
        let Some(hex) = self.bytes.get(self.pos..self.pos + 4) else {
            findings.push(Finding::error("JWS004", self.pos, "truncated \\u escape"));
            return None;
        };
        // Exactly four hex digits (RFC 8259 §7). `u32::from_str_radix` is not used because it
        // also accepts a leading '+', which would let "\u+061" decode as 'a'.
        let mut code = 0u32;
        for &b in hex {
            let Some(digit) = char::from(b).to_digit(16) else {
                findings.push(Finding::error(
                    "JWS004",
                    self.pos,
                    "invalid hex digits in \\u escape",
                ));
                return None;
            };
            code = (code << 4) | digit;
        }
        self.pos += 4;
        Some(code)
    }

    fn expect_lit(&mut self, lit: &[u8], findings: &mut Vec<Finding>) -> bool {
        if self.pos + lit.len() <= self.bytes.len()
            && &self.bytes[self.pos..self.pos + lit.len()] == lit
        {
            self.pos += lit.len();
            true
        } else {
            findings.push(Finding::error("JWS004", self.pos, "invalid JSON literal"));
            false
        }
    }

    fn parse_number(&mut self, findings: &mut Vec<Finding>) -> bool {
        let start = self.pos;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            findings.push(Finding::error("JWS004", start, "invalid JSON number"));
            return false;
        }
        match self.bytes[self.pos] {
            b'0' => {
                self.pos += 1;
                if self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    findings.push(Finding::error(
                        "JWS004",
                        start,
                        "leading zero in JSON number",
                    ));
                    return false;
                }
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => {
                findings.push(Finding::error("JWS004", start, "invalid JSON number"));
                return false;
            }
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                findings.push(Finding::error(
                    "JWS004",
                    start,
                    "invalid fractional JSON number",
                ));
                return false;
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                findings.push(Finding::error(
                    "JWS004",
                    start,
                    "invalid exponent in JSON number",
                ));
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64url_encode(data: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i < data.len() {
            let b0 = data[i];
            let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
            let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < data.len() {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            }
            if i + 2 < data.len() {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            }
            i += 3;
        }
        out
    }

    #[test]
    fn rejects_malformed_unicode_escape_fail_closed() {
        let jws = format!("{}.e30.AAAA", b64url_encode(br#"{"\uZZZZ":1}"#));
        let report = audit_jws(&jws, &[]);
        assert!(!report.is_clean(), "malformed \\u escape must never pass");
        assert!(report.findings.iter().any(|f| f.rule_id == "JWS004"));
    }

    #[test]
    fn detects_duplicate_utf8_and_escaped_keys() {
        let header = "{\"alg\":\"EdDSA\",\"\u{00e9}\":1,\"\\u00e9\":2}";
        let jws = format!("{}.e30.AAAA", b64url_encode(header.as_bytes()));
        let report = audit_jws(&jws, &[]);
        assert!(!report.is_clean());
        assert!(report.findings.iter().any(|f| f.rule_id == "JWS010"));
    }

    #[test]
    fn accepts_valid_utf16_surrogate_pair_and_rejects_malformed_numbers() {
        let ok_hdr = r#"{"alg":"EdDSA","emoji":"\uD83D\uDE00"}"#;
        let ok_jws = format!("{}.e30.AAAA", b64url_encode(ok_hdr.as_bytes()));
        assert!(audit_jws(&ok_jws, &[]).is_clean());

        let bad_num_hdr = r#"{"alg":"EdDSA","n":1..2}"#;
        let bad_jws = format!("{}.e30.AAAA", b64url_encode(bad_num_hdr.as_bytes()));
        let report = audit_jws(&bad_jws, &[]);
        assert!(!report.is_clean());
        assert!(report.findings.iter().any(|f| f.rule_id == "JWS004"));
    }

    #[test]
    fn rejects_signed_hex_in_unicode_escape() {
        // "\u+061lg" would decode to "alg" with u32::from_str_radix.
        for hdr in [r#"{"\u+061lg":"EdDSA"}"#, r#"{"alg":"EdDSA","k":"\u-041"}"#] {
            let jws = format!("{}.e30.AAAA", b64url_encode(hdr.as_bytes()));
            let report = audit_jws(&jws, &[]);
            assert!(!report.is_clean(), "{hdr} must be rejected");
            assert!(report.findings.iter().any(|f| f.rule_id == "JWS004"));
        }
    }

    #[test]
    fn header_json_offsets_point_into_the_token() {
        assert_eq!(header_char_offset(0), 0);
        assert_eq!(header_char_offset(1), 1);
        assert_eq!(header_char_offset(2), 2);
        assert_eq!(header_char_offset(3), 4);
        assert_eq!(header_char_offset(5), 6);

        // The duplicate key starts at decoded offset 15, which is encoded at character 20.
        let hdr = br#"{"alg":"EdDSA","alg":"EdDSA"}"#;
        assert_eq!(hdr[15], b'"');
        let jws = format!("{}.e30.AAAA", b64url_encode(hdr));
        let report = audit_jws(&jws, &[]);
        let dup = report
            .findings
            .iter()
            .find(|f| f.rule_id == "JWS010")
            .unwrap();
        assert_eq!(dup.offset, 20);
        // Re-decoding the token from that character yields the duplicate key.
        let tail = decode_strict_b64url(&jws[20..24], 0, "T", &mut Vec::new()).unwrap();
        assert_eq!(&tail[..], &hdr[15..18]);
    }

    #[test]
    fn untrusted_text_in_messages_is_escaped() {
        let hdr = r#"{"alg":"EdDSA","a\n::error::x":1,"a\n::error::x":2,"crit":["\u001b[2J"]}"#;
        let jws = format!("{}.e30.AAAA", b64url_encode(hdr.as_bytes()));
        let report = audit_jws(&jws, &[]);
        assert!(report.findings.iter().any(|f| f.rule_id == "JWS010"));
        assert!(report.findings.iter().any(|f| f.rule_id == "JWS008"));
        for f in &report.findings {
            assert!(
                f.message
                    .chars()
                    .all(|c| (' '..='~').contains(&c) || c == '§'),
                "unescaped character in {:?}",
                f.message
            );
        }
    }

    #[test]
    fn counts_segments_without_collecting_them() {
        let report = audit_jws(&".".repeat(100_000), &[]);
        assert_eq!(report.findings.len(), 1);
        assert!(report.findings[0].message.contains("found 100001"));
        assert!(audit_jws("abc", &[]).findings[0]
            .message
            .contains("found 1"));
    }
}
