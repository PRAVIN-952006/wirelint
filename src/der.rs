//! Strict ASN.1 DER structural auditor (ITU-T X.690 / RFC 5280).
//!
//! Catches canonicalization differentials, malleable encodings, truncation,
//! trailing garbage, and excessive nesting depth without heap-bomb allocations.

use crate::{AuditReport, Finding, MAX_NESTING_DEPTH};

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0C;

/// Audit a raw byte slice as a single canonical ASN.1 DER TLV element.
pub fn audit_der(input: &[u8]) -> AuditReport {
    let mut findings = Vec::new();
    if input.is_empty() {
        findings.push(Finding::error("DER001", 0, "empty ASN.1 DER input"));
        return AuditReport {
            format: "der",
            byte_len: 0,
            findings,
        };
    }

    let consumed = parse_tlv(input, 0, 0, &mut findings);
    if let Some(end) = consumed {
        if end < input.len() {
            findings.push(Finding::error(
                "DER002",
                end,
                format!(
                    "{} trailing byte(s) after top-level DER element",
                    input.len() - end
                ),
            ));
        }
    }

    AuditReport {
        format: "der",
        byte_len: input.len(),
        findings,
    }
}

fn parse_tlv(
    buf: &[u8],
    offset: usize,
    depth: usize,
    findings: &mut Vec<Finding>,
) -> Option<usize> {
    if depth > MAX_NESTING_DEPTH {
        findings.push(Finding::error(
            "DER003",
            offset,
            format!(
                "ASN.1 nesting depth exceeds maximum ({})",
                MAX_NESTING_DEPTH
            ),
        ));
        return None;
    }
    if offset >= buf.len() {
        findings.push(Finding::error(
            "DER004",
            offset,
            "unexpected EOF reading DER tag",
        ));
        return None;
    }

    let first_tag = buf[offset];
    let is_constructed = (first_tag & 0x20) != 0;
    let tag_num = first_tag & 0x1F;
    let mut pos = offset + 1;

    // High-tag-number form (X.690 §8.1.2.4)
    if tag_num == 0x1F {
        if pos >= buf.len() {
            findings.push(Finding::error(
                "DER004",
                pos,
                "truncated high-tag-number encoding",
            ));
            return None;
        }
        if buf[pos] == 0x80 {
            findings.push(Finding::error(
                "DER005",
                pos,
                "non-minimal high-tag-number encoding (leading 0x80 octet)",
            ));
        }
        let mut decoded_tag: u64 = 0;
        let mut tag_octets = 0usize;
        loop {
            if pos >= buf.len() {
                findings.push(Finding::error(
                    "DER004",
                    pos,
                    "unterminated high-tag-number",
                ));
                return None;
            }
            let b = buf[pos];
            pos += 1;
            tag_octets += 1;
            if tag_octets > 5 {
                findings.push(Finding::error(
                    "DER005",
                    offset,
                    "high-tag-number exceeds 35 bits",
                ));
                return None;
            }
            decoded_tag = (decoded_tag << 7) | u64::from(b & 0x7F);
            if (b & 0x80) == 0 {
                break;
            }
        }
        if decoded_tag < 31 {
            findings.push(Finding::error(
                "DER005",
                offset,
                format!("non-minimal high-tag-number for tag {} (< 31)", decoded_tag),
            ));
        }
    }

    // Length octets (X.690 §8.1.3 & §10.1)
    if pos >= buf.len() {
        findings.push(Finding::error(
            "DER004",
            pos,
            "unexpected EOF reading DER length",
        ));
        return None;
    }
    let len_byte = buf[pos];
    pos += 1;

    let length: usize = if len_byte == 0x80 {
        findings.push(Finding::error(
            "DER006",
            pos - 1,
            "indefinite-length encoding (0x80) is forbidden in DER",
        ));
        return None;
    } else if (len_byte & 0x80) == 0 {
        usize::from(len_byte)
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets == 0 || num_octets > 4 {
            findings.push(Finding::error(
                "DER007",
                pos - 1,
                format!(
                    "invalid or excessive DER length octet count ({})",
                    num_octets
                ),
            ));
            return None;
        }
        if pos + num_octets > buf.len() {
            findings.push(Finding::error(
                "DER004",
                pos,
                "truncated long-form DER length",
            ));
            return None;
        }
        if buf[pos] == 0x00 {
            findings.push(Finding::error(
                "DER008",
                pos,
                "non-minimal DER length (leading zero octet in long form)",
            ));
        }
        let mut val: usize = 0;
        for &b in &buf[pos..pos + num_octets] {
            val = (val << 8) | usize::from(b);
        }
        if val < 128 {
            findings.push(Finding::error(
                "DER008",
                pos - 1,
                format!("non-minimal long-form DER length for value {} (< 128)", val),
            ));
        }
        pos += num_octets;
        val
    };

    let content_end = match pos.checked_add(length) {
        Some(end) if end <= buf.len() => end,
        _ => {
            findings.push(Finding::error(
                "DER004",
                pos,
                format!(
                    "DER content length {} exceeds the {} byte(s) remaining in the enclosing element",
                    length,
                    buf.len().saturating_sub(pos)
                ),
            ));
            return None;
        }
    };

    let content = &buf[pos..content_end];

    if is_constructed {
        // Per ITU-T X.690 §10.2, only EXTERNAL (0x08), EMBEDDED PDV (0x0B), SEQUENCE (0x10),
        // SET (0x11), and CHARACTER STRING (0x1D) may be constructed in DER universal class.
        if (first_tag & 0xC0) == 0
            && tag_num != 0x1F
            && !matches!(tag_num, 0x08 | 0x0B | 0x10 | 0x11 | 0x1D)
        {
            findings.push(Finding::error(
                "DER009",
                offset,
                format!(
                    "constructed encoding forbidden in DER for universal tag 0x{:02x}",
                    tag_num
                ),
            ));
        }
        let is_set = first_tag == 0x31;
        // Children are parsed against this element's content only. A child whose declared
        // length runs past the end of its parent is a truncation error, not a valid encoding.
        let parent = &buf[..content_end];
        let mut prev_child: Option<&[u8]> = None;
        let mut child_pos = pos;
        while child_pos < content_end {
            match parse_tlv(parent, child_pos, depth + 1, findings) {
                Some(next) if next > child_pos => {
                    if is_set {
                        let curr = &parent[child_pos..next];
                        if let Some(prev) = prev_child {
                            if prev > curr {
                                findings.push(Finding::error(
                                    "DER016",
                                    child_pos,
                                    "DER SET OF elements are not in canonical ascending lexicographical order (X.690 §11.6)",
                                ));
                            }
                        }
                        prev_child = Some(curr);
                    }
                    child_pos = next;
                }
                _ => return None,
            }
        }
    } else if (first_tag & 0xC0) == 0 {
        check_universal_primitive(first_tag, pos, content, findings);
    }

    Some(content_end)
}

fn check_universal_primitive(tag: u8, offset: usize, content: &[u8], findings: &mut Vec<Finding>) {
    match tag {
        0x00 => {
            // X.690 §8.1.5: end-of-contents octets only terminate indefinite-length encodings,
            // which DER forbids, so universal tag 0 can never appear in DER.
            findings.push(Finding::error(
                "DER009",
                offset,
                "universal tag 0 (end-of-contents) is forbidden in DER",
            ));
        }
        0x08 | 0x0B | 0x10 | 0x11 | 0x1D => {
            findings.push(Finding::error(
                "DER009",
                offset,
                format!(
                    "primitive encoding forbidden in DER for universal tag 0x{:02x}",
                    tag
                ),
            ));
        }
        TAG_BOOLEAN => {
            if content.len() != 1 || (content[0] != 0x00 && content[0] != 0xFF) {
                findings.push(Finding::error(
                    "DER010",
                    offset,
                    "non-canonical DER BOOLEAN (must be 1 byte: 0x00 or 0xFF)",
                ));
            }
        }
        TAG_INTEGER => {
            if content.is_empty() {
                findings.push(Finding::error("DER011", offset, "zero-length DER INTEGER"));
            } else if content.len() >= 2 {
                let redundant_pos = content[0] == 0x00 && (content[1] & 0x80) == 0;
                let redundant_neg = content[0] == 0xFF && (content[1] & 0x80) != 0;
                if redundant_pos || redundant_neg {
                    findings.push(Finding::error(
                        "DER011",
                        offset,
                        "non-minimal DER INTEGER (redundant leading sign octet)",
                    ));
                }
            }
        }
        TAG_BIT_STRING => {
            if content.is_empty() {
                findings.push(Finding::error(
                    "DER012",
                    offset,
                    "empty DER BIT STRING (missing unused-bits octet)",
                ));
            } else {
                let unused = content[0];
                if unused > 7 {
                    findings.push(Finding::error(
                        "DER012",
                        offset,
                        format!("invalid DER BIT STRING unused-bits count ({} > 7)", unused),
                    ));
                } else if content.len() == 1 && unused != 0 {
                    findings.push(Finding::error(
                        "DER012",
                        offset,
                        "empty DER BIT STRING must have 0 unused bits",
                    ));
                } else if content.len() > 1 && unused > 0 {
                    let mask = (1u8 << unused) - 1;
                    if (content[content.len() - 1] & mask) != 0 {
                        findings.push(Finding::error(
                            "DER012",
                            offset + content.len() - 1,
                            "non-zero unused padding bits in DER BIT STRING",
                        ));
                    }
                }
            }
        }
        TAG_NULL => {
            if !content.is_empty() {
                findings.push(Finding::error(
                    "DER013",
                    offset,
                    "DER NULL must have length 0",
                ));
            }
        }
        TAG_OID => {
            if content.is_empty() {
                findings.push(Finding::error(
                    "DER014",
                    offset,
                    "empty DER OBJECT IDENTIFIER",
                ));
            } else {
                let mut i = 0;
                while i < content.len() {
                    if content[i] == 0x80 {
                        findings.push(Finding::error(
                            "DER014",
                            offset + i,
                            "non-minimal DER OID subidentifier (leading 0x80)",
                        ));
                        break;
                    }
                    while i < content.len() && (content[i] & 0x80) != 0 {
                        i += 1;
                    }
                    if i >= content.len() {
                        findings.push(Finding::error(
                            "DER014",
                            offset + content.len() - 1,
                            "unterminated DER OID subidentifier",
                        ));
                        break;
                    }
                    i += 1;
                }
            }
        }
        TAG_UTF8_STRING if std::str::from_utf8(content).is_err() => {
            findings.push(Finding::error(
                "DER015",
                offset,
                "invalid UTF-8 inside DER UTF8String",
            ));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_first_oid_subidentifier_vlq_canonically() {
        let unterminated = audit_der(&[0x06, 0x01, 0x81]);
        assert!(!unterminated.is_clean());
        assert!(unterminated.findings.iter().any(|f| f.rule_id == "DER014"));

        let non_minimal = audit_der(&[0x06, 0x02, 0x80, 0x01]);
        assert!(!non_minimal.is_clean());
        assert!(non_minimal.findings.iter().any(|f| f.rule_id == "DER014"));

        let valid_multibyte = audit_der(&[0x06, 0x03, 0x81, 0x80, 0x50]);
        assert!(
            valid_multibyte.is_clean(),
            "valid OID 2.16384 must not trigger DER014"
        );
    }

    #[test]
    fn enforces_x690_constructed_primitives_and_set_of_ordering() {
        // Constructed PrintableString (0x33 = 0x20 | 0x13) is forbidden in DER
        let bad_str = audit_der(&[0x33, 0x03, 0x13, 0x01, b'A']);
        assert!(bad_str.findings.iter().any(|f| f.rule_id == "DER009"));

        // Primitive-encoded constructed-only universal tags are forbidden in DER (X.690 §8.9.1/§8.11.1)
        for tag in [0x08u8, 0x0B, 0x10, 0x11, 0x1D] {
            let bad_prim = audit_der(&[tag, 0x00]);
            assert!(
                bad_prim.findings.iter().any(|f| f.rule_id == "DER009"),
                "primitive tag 0x{:02x} must trigger DER009",
                tag
            );
        }

        // Unsorted SET OF: INTEGER 2 (02 01 02) before INTEGER 1 (02 01 01)
        let unsorted_set = audit_der(&[0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]);
        assert!(unsorted_set.findings.iter().any(|f| f.rule_id == "DER016"));

        // Sorted SET OF: INTEGER 1 before INTEGER 2
        let sorted_set = audit_der(&[0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
        assert!(sorted_set.is_clean());
    }

    #[test]
    fn rejects_child_extending_past_parent_content() {
        // Outer SEQUENCE (6 bytes) holds an inner SEQUENCE of length 2 whose OCTET STRING
        // child declares 2 content bytes. Those bytes lie outside the inner SEQUENCE.
        let overflow = audit_der(&[0x30, 0x06, 0x30, 0x02, 0x04, 0x02, 0x05, 0x00]);
        assert!(!overflow.is_clean());
        assert!(overflow
            .findings
            .iter()
            .any(|f| f.rule_id == "DER004" && f.offset == 6));

        // The correctly nested encoding of the same values stays clean.
        let nested = audit_der(&[0x30, 0x06, 0x30, 0x04, 0x04, 0x02, 0x05, 0x00]);
        assert!(nested.is_clean(), "{:?}", nested.findings);
    }

    #[test]
    fn rejects_end_of_contents_tag() {
        for input in [&[0x00, 0x00][..], &[0x30, 0x04, 0x00, 0x00, 0x05, 0x00]] {
            let report = audit_der(input);
            assert!(report.findings.iter().any(|f| f.rule_id == "DER009"));
        }
    }
}
