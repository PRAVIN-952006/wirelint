//! `wirelint` — Zero-dependency, fail-closed structural auditor for cryptographic wire formats.
//!
//! Enforces strict canonicalization and RFC security invariants across:
//! - **ASN.1 DER** (ITU-T X.690 / RFC 5280)
//! - **JWS Compact Serialization** (RFC 7515)
//! - **Deterministic CBOR / COSE** (RFC 8949 §4.2 / RFC 8152)
//!
//! Every audit function accepts arbitrary untrusted input and returns an [`AuditReport`].
//! The parsers never recurse deeper than [`MAX_NESTING_DEPTH`] and never allocate based on
//! a length or count declared inside the input.
//!
//! ```
//! use wirelint::{cbor, der, jws, Severity};
//!
//! // A SEQUENCE whose INTEGER has a redundant leading zero octet.
//! let report = der::audit_der(&[0x30, 0x04, 0x02, 0x02, 0x00, 0x05]);
//! assert!(!report.is_clean());
//! assert_eq!(report.findings[0].rule_id, "DER011");
//! assert_eq!(report.findings[0].severity, Severity::Error);
//!
//! // SARIF 2.1.0 for GitHub code scanning; the artifact URI must already be URI-encoded.
//! let sarif = report.to_sarif("certs/leaf.der");
//! assert!(sarif.contains("\"ruleId\":\"DER011\""));
//!
//! // JWS takes the list of `crit` extensions the caller understands.
//! let token = "eyJhbGciOiJub25lIn0.e30.AAAA"; // {"alg":"none"}
//! assert!(!jws::audit_jws(token, &["x-tenant"]).is_clean());
//!
//! // Canonical COSE header map {1: -7}.
//! assert!(cbor::audit_cbor(&[0xA1, 0x01, 0x26]).is_clean());
//! ```

#![forbid(unsafe_code)]

pub mod cbor;
pub mod der;
pub mod jws;

/// Maximum permitted structural nesting depth across all parsers (stack-DoS guard).
pub const MAX_NESTING_DEPTH: usize = 32;

/// Maximum number of characters of attacker-controlled text quoted in a finding message.
const MAX_QUOTED_CHARS: usize = 64;

/// Severity level for an audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

/// A single structured audit finding with stable rule ID and byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Stable rule identifier, for example `DER008`.
    pub rule_id: &'static str,
    pub severity: Severity,
    /// Zero-based byte offset into the audited input where the problem was detected.
    ///
    /// Always `<=` the input length. For findings inside the JWS protected header JSON, this
    /// is the offset of the Base64URL character that encodes the first byte of the offending
    /// JSON token.
    pub offset: usize,
    /// Human-readable description. Any attacker-controlled text quoted in the message is
    /// escaped to printable ASCII and truncated, so messages are safe to print to terminals
    /// and CI logs.
    pub message: String,
}

impl Finding {
    pub fn error(rule_id: &'static str, offset: usize, message: impl Into<String>) -> Self {
        Self {
            rule_id,
            severity: Severity::Error,
            offset,
            message: message.into(),
        }
    }

    pub fn warning(rule_id: &'static str, offset: usize, message: impl Into<String>) -> Self {
        Self {
            rule_id,
            severity: Severity::Warning,
            offset,
            message: message.into(),
        }
    }
}

/// Aggregate result of auditing a wire artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub format: &'static str,
    pub byte_len: usize,
    pub findings: Vec<Finding>,
}

impl AuditReport {
    pub fn is_clean(&self) -> bool {
        self.findings.iter().all(|f| f.severity != Severity::Error)
    }

    /// Render the report as a minimal valid SARIF 2.1.0 log (zero external crates).
    ///
    /// `artifact_uri` is emitted as `artifactLocation.uri` after JSON escaping only, so it
    /// must already be a valid RFC 3986 URI reference (the CLI percent-encodes file paths).
    /// Each result location is a binary region (`byteOffset`), which SARIF 2.1.0 §3.30.1
    /// requires for binary artifacts and permits for text artifacts.
    pub fn to_sarif(&self, artifact_uri: &str) -> String {
        let mut results = String::new();
        for (idx, f) in self.findings.iter().enumerate() {
            if idx > 0 {
                results.push(',');
            }
            results.push_str(&format!(
                "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"byteOffset\":{}}}}}}}]}}",
                escape_json(f.rule_id),
                f.severity.as_str(),
                escape_json(&f.message),
                escape_json(artifact_uri),
                f.offset
            ));
        }
        format!(
            "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"wirelint\",\"version\":\"{}\"}}}},\"results\":[{}]}}]}}",
            env!("CARGO_PKG_VERSION"),
            results
        )
    }

    /// Render the report as compact JSON.
    pub fn to_json(&self) -> String {
        let mut items = String::new();
        for (idx, f) in self.findings.iter().enumerate() {
            if idx > 0 {
                items.push(',');
            }
            items.push_str(&format!(
                "{{\"rule_id\":\"{}\",\"severity\":\"{}\",\"offset\":{},\"message\":\"{}\"}}",
                escape_json(f.rule_id),
                f.severity.as_str(),
                f.offset,
                escape_json(&f.message)
            ));
        }
        format!(
            "{{\"format\":\"{}\",\"byte_len\":{},\"verdict\":\"{}\",\"findings\":[{}]}}",
            self.format,
            self.byte_len,
            if self.is_clean() { "PASS" } else { "FAIL" },
            items
        )
    }
}

pub(crate) fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Quote attacker-controlled text for inclusion in a finding message.
///
/// Characters are escaped with [`char::escape_default`], so the result is printable ASCII:
/// newlines, terminal escapes, bidirectional overrides, and look-alike letters show up as
/// visible escapes and cannot inject lines into terminals or CI logs. At most
/// [`MAX_QUOTED_CHARS`] characters are quoted.
pub(crate) fn quote_untrusted(s: &str) -> String {
    let mut out = String::from("'");
    let mut chars = s.chars();
    for ch in chars.by_ref().take(MAX_QUOTED_CHARS) {
        out.extend(ch.escape_default());
    }
    out.push('\'');
    if chars.next().is_some() {
        out.push_str(" (truncated)");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_untrusted_escapes_to_printable_ascii_and_truncates() {
        assert_eq!(quote_untrusted("alg"), "'alg'");
        assert_eq!(
            quote_untrusted("x\n::warning::y\u{1b}[2J\u{202e}\u{e9}'"),
            "'x\\n::warning::y\\u{1b}[2J\\u{202e}\\u{e9}\\''"
        );
        let exact = "a".repeat(MAX_QUOTED_CHARS);
        assert_eq!(quote_untrusted(&exact), format!("'{exact}'"));
        let long = format!("{exact}b");
        assert_eq!(quote_untrusted(&long), format!("'{exact}' (truncated)"));
    }
}
