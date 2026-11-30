//! Strict RFC 8259 JSON parser and SARIF 2.1.0 validator (std only).
//!
//! Property names below come from the OASIS schema `sarif-schema-2.1.0.json` (errata01).
//! Every object type wirelint emits is declared there with `"additionalProperties": false`.
#![allow(dead_code)]

use wirelint::AuditReport;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }
}

pub fn parse_json(text: &str) -> Result<Json, String> {
    let mut p = Parser {
        src: text,
        s: text.as_bytes(),
        pos: 0,
    };
    let v = p.value(0)?;
    p.ws();
    if p.pos != p.s.len() {
        return p.err("trailing data");
    }
    Ok(v)
}

struct Parser<'a> {
    src: &'a str,
    s: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("{what} at byte {}", self.pos))
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 64 {
            return self.err("nesting too deep");
        }
        self.ws();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => self.err("unexpected token"),
        }
    }

    fn literal(&mut self, word: &str, v: Json) -> Result<Json, String> {
        if self.s[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(v)
        } else {
            self.err("invalid literal")
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, String> {
        self.pos += 1;
        let mut members: Vec<(String, Json)> = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(members));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return self.err("expected object key");
            }
            let key = self.string()?;
            if members.iter().any(|(k, _)| *k == key) {
                return self.err("duplicate object key");
            }
            self.ws();
            if self.peek() != Some(b':') {
                return self.err("expected ':'");
            }
            self.pos += 1;
            let v = self.value(depth + 1)?;
            members.push((key, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(members));
                }
                _ => return self.err("expected ',' or '}'"),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return self.err("expected ',' or ']'"),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let Some(hex) = self.s.get(self.pos..self.pos + 4) else {
            return self.err("truncated \\u escape");
        };
        let mut code = 0;
        for &b in hex {
            let Some(d) = char::from(b).to_digit(16) else {
                return self.err("invalid \\u escape");
            };
            code = (code << 4) | d;
        }
        self.pos += 4;
        Ok(code)
    }

    fn string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return self.err("unterminated string"),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let esc = self.peek();
                    self.pos += 1;
                    match esc {
                        Some(b'"') => out.push('"'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'/') => out.push('/'),
                        Some(b'b') => out.push('\u{8}'),
                        Some(b'f') => out.push('\u{c}'),
                        Some(b'n') => out.push('\n'),
                        Some(b'r') => out.push('\r'),
                        Some(b't') => out.push('\t'),
                        Some(b'u') => {
                            let hi = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                if !self.s[self.pos..].starts_with(b"\\u") {
                                    return self.err("unpaired surrogate");
                                }
                                self.pos += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return self.err("invalid low surrogate");
                                }
                                0x10000 + (((hi - 0xD800) << 10) | (lo - 0xDC00))
                            } else {
                                hi
                            };
                            match char::from_u32(code) {
                                Some(c) => out.push(c),
                                None => return self.err("invalid code point"),
                            }
                        }
                        _ => return self.err("invalid escape"),
                    }
                }
                Some(c) if c < 0x20 => return self.err("unescaped control character"),
                Some(_) => {
                    let c = self.src[self.pos..].chars().next().unwrap();
                    out.push(c);
                    self.pos += c.len_utf8();
                }
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return self.err("invalid number"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return self.err("invalid fraction");
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return self.err("invalid exponent");
            }
        }
        Ok(Json::Num(self.src[start..self.pos].to_string()))
    }
}

/// RFC 3986 URI-reference check (the schema's `"format": "uri-reference"`).
pub fn is_uri_reference(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = |j: usize| b.get(j).is_some_and(u8::is_ascii_hexdigit);
                if !(hex(i + 1) && hex(i + 2)) {
                    return false;
                }
                i += 3;
                continue;
            }
            c if c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?#".contains(&c) => {}
            _ => return false,
        }
        i += 1;
    }
    if s.matches('#').count() > 1 {
        return false;
    }
    // A ':' before any '/', '?', or '#' makes the prefix a scheme, which must be valid.
    match s.find([':', '/', '?', '#']) {
        Some(end) if b[end] == b':' => {
            let scheme = &b[..end];
            scheme.first().is_some_and(u8::is_ascii_alphabetic)
                && scheme
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(c))
        }
        _ => true,
    }
}

const ROOT: &[&str] = &[
    "$schema",
    "inlineExternalProperties",
    "properties",
    "runs",
    "version",
];
const RUN: &[&str] = &[
    "addresses",
    "artifacts",
    "automationDetails",
    "baselineGuid",
    "columnKind",
    "conversion",
    "defaultEncoding",
    "defaultSourceLanguage",
    "externalPropertyFileReferences",
    "graphs",
    "invocations",
    "language",
    "logicalLocations",
    "newlineSequences",
    "originalUriBaseIds",
    "policies",
    "properties",
    "redactionTokens",
    "results",
    "runAggregates",
    "specialLocations",
    "taxonomies",
    "threadFlowLocations",
    "tool",
    "translations",
    "versionControlProvenance",
    "webRequests",
    "webResponses",
];
const TOOL: &[&str] = &["driver", "extensions", "properties"];
const TOOL_COMPONENT: &[&str] = &[
    "associatedComponent",
    "contents",
    "dottedQuadFileVersion",
    "downloadUri",
    "fullDescription",
    "fullName",
    "globalMessageStrings",
    "guid",
    "informationUri",
    "isComprehensive",
    "language",
    "localizedDataSemanticVersion",
    "locations",
    "minimumRequiredLocalizedDataSemanticVersion",
    "name",
    "notifications",
    "organization",
    "product",
    "productSuite",
    "properties",
    "releaseDateUtc",
    "rules",
    "semanticVersion",
    "shortDescription",
    "supportedTaxonomies",
    "taxa",
    "translationMetadata",
    "version",
];
const RESULT: &[&str] = &[
    "analysisTarget",
    "attachments",
    "baselineState",
    "codeFlows",
    "correlationGuid",
    "fingerprints",
    "fixes",
    "graphTraversals",
    "graphs",
    "guid",
    "hostedViewerUri",
    "kind",
    "level",
    "locations",
    "message",
    "occurrenceCount",
    "partialFingerprints",
    "properties",
    "provenance",
    "rank",
    "relatedLocations",
    "rule",
    "ruleId",
    "ruleIndex",
    "stacks",
    "suppressions",
    "taxa",
    "webRequest",
    "webResponse",
    "workItemUris",
];
const MESSAGE: &[&str] = &["arguments", "id", "markdown", "properties", "text"];
const LOCATION: &[&str] = &[
    "annotations",
    "id",
    "logicalLocations",
    "message",
    "physicalLocation",
    "properties",
    "relationships",
];
const PHYSICAL_LOCATION: &[&str] = &[
    "address",
    "artifactLocation",
    "contextRegion",
    "properties",
    "region",
];
const ARTIFACT_LOCATION: &[&str] = &["description", "index", "properties", "uri", "uriBaseId"];
const REGION: &[&str] = &[
    "byteLength",
    "byteOffset",
    "charLength",
    "charOffset",
    "endColumn",
    "endLine",
    "message",
    "properties",
    "snippet",
    "sourceLanguage",
    "startColumn",
    "startLine",
];

fn object<'a>(v: &'a Json, what: &str, allowed: &[&str]) -> Result<&'a [(String, Json)], String> {
    let Json::Obj(members) = v else {
        return Err(format!("{what} must be an object"));
    };
    for (k, _) in members {
        if !allowed.contains(&k.as_str()) {
            return Err(format!(
                "{what} has property '{k}' not allowed by the schema"
            ));
        }
    }
    Ok(members)
}

fn field<'a>(v: &'a Json, what: &str, key: &str) -> Result<&'a Json, String> {
    v.get(key)
        .ok_or_else(|| format!("{what} is missing '{key}'"))
}

fn string<'a>(v: &'a Json, what: &str, key: &str) -> Result<&'a str, String> {
    field(v, what, key)?
        .as_str()
        .ok_or_else(|| format!("{what}.{key} must be a string"))
}

/// Validate `text` against the SARIF 2.1.0 schema constraints that apply to what wirelint
/// emits, and check that it encodes exactly `report` for artifact `uri`.
pub fn validate_sarif(text: &str, report: &AuditReport, uri: &str) -> Result<(), String> {
    let root = parse_json(text)?;
    object(&root, "sarifLog", ROOT)?;
    if string(&root, "sarifLog", "version")? != "2.1.0" {
        return Err("version must be \"2.1.0\"".into());
    }
    let schema = string(&root, "sarifLog", "$schema")?;
    if !(is_uri_reference(schema) && schema.starts_with("https://")) {
        return Err(format!("$schema is not an absolute URI: {schema}"));
    }
    let runs = field(&root, "sarifLog", "runs")?
        .as_arr()
        .ok_or("runs must be an array")?;
    let [run] = runs else {
        return Err(format!("expected exactly one run, found {}", runs.len()));
    };
    object(run, "run", RUN)?;
    let tool = field(run, "run", "tool")?;
    object(tool, "tool", TOOL)?;
    let driver = field(tool, "tool", "driver")?;
    object(driver, "toolComponent", TOOL_COMPONENT)?;
    if string(driver, "driver", "name")? != "wirelint" {
        return Err("driver.name must be wirelint".into());
    }
    if string(driver, "driver", "version")? != env!("CARGO_PKG_VERSION") {
        return Err("driver.version must equal the crate version".into());
    }

    let results = field(run, "run", "results")?
        .as_arr()
        .ok_or("results must be an array")?;
    if results.len() != report.findings.len() {
        return Err(format!(
            "{} results for {} findings",
            results.len(),
            report.findings.len()
        ));
    }
    for (result, finding) in results.iter().zip(&report.findings) {
        object(result, "result", RESULT)?;
        let message = field(result, "result", "message")?;
        object(message, "message", MESSAGE)?;
        if string(message, "message", "text")? != finding.message {
            return Err("message.text does not round-trip".into());
        }
        if string(result, "result", "ruleId")? != finding.rule_id {
            return Err("ruleId does not round-trip".into());
        }
        let level = string(result, "result", "level")?;
        if !["none", "note", "warning", "error"].contains(&level)
            || level != finding.severity.as_str()
        {
            return Err(format!("invalid level {level}"));
        }
        let locations = field(result, "result", "locations")?
            .as_arr()
            .ok_or("locations must be an array")?;
        let [location] = locations else {
            return Err("expected exactly one location".into());
        };
        object(location, "location", LOCATION)?;
        let physical = field(location, "location", "physicalLocation")?;
        object(physical, "physicalLocation", PHYSICAL_LOCATION)?;
        let artifact = field(physical, "physicalLocation", "artifactLocation")?;
        object(artifact, "artifactLocation", ARTIFACT_LOCATION)?;
        let got_uri = string(artifact, "artifactLocation", "uri")?;
        if !is_uri_reference(got_uri) || got_uri != uri {
            return Err(format!("invalid artifactLocation.uri {got_uri:?}"));
        }
        let region = field(physical, "physicalLocation", "region")?;
        object(region, "region", REGION)?;
        // §3.30.1: binary artifacts get a binary region only (no startLine / charOffset).
        if region.get("startLine").is_some() || region.get("charOffset").is_some() {
            return Err("text region emitted for a binary region".into());
        }
        let Some(Json::Num(n)) = region.get("byteOffset") else {
            return Err("region.byteOffset must be present and numeric".into());
        };
        let offset: usize = n
            .parse()
            .map_err(|_| format!("byteOffset {n} is not a non-negative integer"))?;
        // §3.30.12: byteOffset + byteLength (default 0) must not exceed the artifact length.
        if offset != finding.offset || offset > report.byte_len {
            return Err(format!(
                "byteOffset {offset} invalid for {} byte artifact",
                report.byte_len
            ));
        }
    }
    Ok(())
}

/// Parse `to_json()` output and check it encodes exactly `report`.
pub fn validate_report_json(text: &str, report: &AuditReport) -> Result<(), String> {
    let root = parse_json(text)?;
    let verdict = if report.is_clean() { "PASS" } else { "FAIL" };
    if string(&root, "report", "format")? != report.format
        || string(&root, "report", "verdict")? != verdict
        || field(&root, "report", "byte_len")? != &Json::Num(report.byte_len.to_string())
    {
        return Err("report header does not round-trip".into());
    }
    let findings = field(&root, "report", "findings")?
        .as_arr()
        .ok_or("findings must be an array")?;
    if findings.len() != report.findings.len() {
        return Err("finding count mismatch".into());
    }
    for (json, f) in findings.iter().zip(&report.findings) {
        if string(json, "finding", "rule_id")? != f.rule_id
            || string(json, "finding", "severity")? != f.severity.as_str()
            || string(json, "finding", "message")? != f.message
            || field(json, "finding", "offset")? != &Json::Num(f.offset.to_string())
        {
            return Err("finding does not round-trip".into());
        }
    }
    Ok(())
}
