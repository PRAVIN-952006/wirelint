#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::hint::black_box;
use std::io::{self, Write};
use std::process;
use std::time::Instant;
use wirelint::{cbor, der, jws, AuditReport, Finding};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage_text() -> String {
    format!(
        "wirelint {VERSION} — Zero-dependency cryptographic wire-format auditor\n\n\
         USAGE:\n\
         \x20 wirelint audit --format <der|jws|cbor> [--crit <ext>[,<ext>...]] [--json|--sarif] <file>\n\
         \x20 wirelint self-test\n\
         \x20 wirelint --version\n\n\
         EXIT STATUS:\n\
         \x20 0  no error findings\n\
         \x20 1  at least one error finding (or self-test failure)\n\
         \x20 2  usage or I/O error\n"
    )
}

/// Best-effort write to stderr; never panics if stderr is closed.
fn warn(msg: &str) {
    let _ = writeln!(io::stderr(), "wirelint: {msg}");
}

fn fail(msg: &str) -> ! {
    warn(msg);
    process::exit(2);
}

fn usage_error() -> ! {
    let _ = io::stderr().write_all(usage_text().as_bytes());
    process::exit(2);
}

/// Write to stdout. A closed pipe or full disk exits with status 2 instead of panicking.
fn emit(text: &str) {
    let mut out = io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        fail(&format!("failed to write output: {e}"));
    }
}

fn main() {
    // `env::args()` panics on arguments that are not valid UTF-8; report them instead.
    let mut args = Vec::new();
    for arg in env::args_os() {
        match arg.into_string() {
            Ok(s) => args.push(s),
            Err(bad) => fail(&format!("argument is not valid UTF-8: {bad:?}")),
        }
    }

    match args.get(1).map(String::as_str) {
        Some("audit") => run_audit(&args[2..]),
        Some("self-test") if args.len() == 2 => run_self_test(),
        Some("--version" | "-V") if args.len() == 2 => emit(&format!("wirelint {VERSION}\n")),
        Some("--help" | "-h") if args.len() == 2 => emit(&usage_text()),
        _ => usage_error(),
    }
}

#[derive(Clone, Copy)]
enum OutMode {
    Text,
    Json,
    Sarif,
}

fn run_audit(args: &[String]) {
    let mut format: Option<&str> = None;
    let mut crit_exts: Vec<&str> = Vec::new();
    let mut out_mode = OutMode::Text;
    let mut file_path: Option<&str> = None;

    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        match arg {
            "--format" | "-f" => format = Some(iter.next().unwrap_or_else(|| usage_error())),
            "--crit" => {
                let list = iter.next().unwrap_or_else(|| usage_error());
                crit_exts.extend(list.split(',').map(str::trim).filter(|s| !s.is_empty()));
            }
            "--json" => out_mode = OutMode::Json,
            "--sarif" => out_mode = OutMode::Sarif,
            path if !path.starts_with('-') => {
                // Auditing only the last of several paths would silently skip the others.
                if file_path.replace(path).is_some() {
                    fail("audit takes exactly one input file");
                }
            }
            _ => usage_error(),
        }
    }

    let (Some(fmt), Some(path)) = (format, file_path) else {
        usage_error();
    };
    if !matches!(fmt, "der" | "jws" | "cbor") {
        usage_error();
    }

    let raw = fs::read(path)
        .unwrap_or_else(|e| fail(&format!("failed to read '{}': {}", printable(path), e)));

    let report = match fmt {
        "der" => der::audit_der(&raw),
        "cbor" => cbor::audit_cbor(&raw),
        _ => audit_jws_bytes(&raw, &crit_exts),
    };

    let output = match out_mode {
        OutMode::Json => report.to_json() + "\n",
        OutMode::Sarif => report.to_sarif(&path_to_uri_reference(path)) + "\n",
        OutMode::Text => render_text(&report, path),
    };
    emit(&output);

    if !report.is_clean() {
        process::exit(1);
    }
}

/// JWS compact serialization is ASCII. Input that is not UTF-8 is reported as a JWS002
/// finding at the first invalid byte, so `--json` and `--sarif` still produce a report.
fn audit_jws_bytes(raw: &[u8], crit: &[&str]) -> AuditReport {
    match std::str::from_utf8(raw) {
        Ok(text) => jws::audit_jws(text, crit),
        Err(e) => AuditReport {
            format: "jws",
            byte_len: raw.len(),
            findings: vec![Finding::error(
                "JWS002",
                e.valid_up_to(),
                "JWS input is not valid UTF-8 (illegal byte in compact serialization)",
            )],
        },
    }
}

fn render_text(report: &AuditReport, path: &str) -> String {
    let mut out = format!(
        "wirelint [{}] {} ({} bytes): {}\n",
        report.format,
        printable(path),
        report.byte_len,
        if report.is_clean() { "PASS" } else { "FAIL" }
    );
    for f in &report.findings {
        out.push_str(&format!(
            "  [{}:{}] @{} {}\n",
            f.severity.as_str(),
            f.rule_id,
            f.offset,
            printable(&f.message)
        ));
    }
    out
}

/// Escape control characters so a path or message cannot start a new log line. In GitHub
/// Actions, a line beginning with `::` is parsed as a workflow command.
fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Percent-encode a file path as an RFC 3986 relative reference for SARIF
/// `artifactLocation.uri`. Unreserved characters and `/` are kept and every other byte is
/// percent-encoded, so spaces, `%`, `#`, `?`, and `:` cannot change how the URI parses.
fn path_to_uri_reference(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(char::from(b));
            }
            b'\\' if cfg!(windows) => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn run_self_test() {
    let valid_der: &[u8] = &[0x30, 0x06, 0x02, 0x01, 0x2A, 0x01, 0x01, 0xFF];
    let valid_jws = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyJ9.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let valid_cbor: &[u8] = &[0xA2, 0x01, 0x26, 0x03, 0x62, b'o', b'k'];

    let baselines = [
        ("DER", der::audit_der(valid_der).is_clean()),
        ("JWS", jws::audit_jws(valid_jws, &[]).is_clean()),
        ("CBOR", cbor::audit_cbor(valid_cbor).is_clean()),
    ];
    if let Some((name, _)) = baselines.iter().find(|(_, clean)| !clean) {
        warn(&format!(
            "self-test FAILED: valid {name} baseline reported errors"
        ));
        process::exit(1);
    }

    let iters: u32 = 50_000;

    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(der::audit_der(black_box(valid_der)));
    }
    let der_ns = t0.elapsed().as_nanos() / u128::from(iters);

    let t1 = Instant::now();
    for _ in 0..iters {
        black_box(jws::audit_jws(black_box(valid_jws), &[]));
    }
    let jws_ns = t1.elapsed().as_nanos() / u128::from(iters);

    let t2 = Instant::now();
    for _ in 0..iters {
        black_box(cbor::audit_cbor(black_box(valid_cbor)));
    }
    let cbor_ns = t2.elapsed().as_nanos() / u128::from(iters);

    emit(&format!(
        "wirelint self-test: PASS (3/3 baselines clean)\n\
         \x20 DER  audit: {der_ns} ns/op ({iters} iters)\n\
         \x20 JWS  audit: {jws_ns} ns/op ({iters} iters)\n\
         \x20 CBOR audit: {cbor_ns} ns/op ({iters} iters)\n"
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_reference_encoding_keeps_paths_unambiguous() {
        assert_eq!(path_to_uri_reference("certs/leaf.der"), "certs/leaf.der");
        assert_eq!(
            path_to_uri_reference("./a b%#?:.jws"),
            "./a%20b%25%23%3F%3A.jws"
        );
        assert_eq!(path_to_uri_reference("é"), "%C3%A9");
    }

    #[test]
    fn printable_escapes_control_characters_only() {
        assert_eq!(printable("a\n::error::b\u{1b}"), "a\\n::error::b\\u{1b}");
        assert_eq!(printable("RFC 7515 §4.1.11 'é'"), "RFC 7515 §4.1.11 'é'");
    }
}
