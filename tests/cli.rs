//! End-to-end tests of the `wirelint` binary: exit codes, SARIF/JSON validity, artifact
//! URI encoding, log-injection safety, and failure modes that used to panic.

mod common;

use common::corpus::*;
use common::sarif::{validate_report_json, validate_sarif};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use wirelint::{cbor, der, jws, AuditReport};

const BIN: &str = env!("CARGO_BIN_EXE_wirelint");

/// Per-test scratch directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wirelint-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wirelint(cwd: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> &str {
    std::str::from_utf8(&o.stdout).unwrap()
}

fn stderr(o: &Output) -> &str {
    std::str::from_utf8(&o.stderr).unwrap()
}

fn assert_no_panic(o: &Output) {
    assert!(!stderr(o).contains("panicked"), "{}", stderr(o));
}

#[test]
fn sarif_and_json_outputs_are_valid_for_every_format() {
    let dir = Scratch::new("formats");
    let mut rng = Rng::new(0xC11_0001);
    let token = jwt_es256(&mut rng);
    let dup = jws(r#"{"alg":"EdDSA","alg":"none"}"#, b"{}", &[0; 64]);
    let cases: Vec<(&str, &str, Vec<u8>, &str)> = vec![
        (
            "der",
            "cert dir/leaf cert #1.der",
            x509_cert(),
            "cert%20dir/leaf%20cert%20%231.der",
        ),
        (
            "der",
            "bad?.der",
            vec![0x30, 0x80, 0x00, 0x00],
            "bad%3F.der",
        ),
        (
            "jws",
            "tokens/jwt%41.jws",
            format!("{token}\n").into_bytes(),
            "tokens/jwt%2541.jws",
        ),
        (
            "jws",
            "tokens/dup:alg.jws",
            dup.into_bytes(),
            "tokens/dup%3Aalg.jws",
        ),
        (
            "cbor",
            "cose/\u{e9}.cbor",
            cose_sign1(&mut rng),
            "cose/%C3%A9.cbor",
        ),
        (
            "cbor",
            "cose/indefinite.cbor",
            vec![0xBF, 0xFF],
            "cose/indefinite.cbor",
        ),
    ];
    for (format, path, data, uri) in cases {
        // ':' and '?' are not valid in Windows file names.
        if cfg!(windows) && path.contains([':', '?']) {
            continue;
        }
        dir.write(path, &data);
        let report: AuditReport = match format {
            "der" => der::audit_der(&data),
            "cbor" => cbor::audit_cbor(&data),
            _ => jws::audit_jws(std::str::from_utf8(&data).unwrap(), &[]),
        };
        let expected_code = if report.is_clean() { 0 } else { 1 };

        let out = wirelint(&dir.0, &["audit", "--format", format, "--sarif", path]);
        assert_no_panic(&out);
        assert_eq!(out.status.code(), Some(expected_code), "{path}");
        validate_sarif(stdout(&out).trim_end(), &report, uri)
            .unwrap_or_else(|e| panic!("{path}: invalid SARIF: {e}\n{}", stdout(&out)));

        let out = wirelint(&dir.0, &["audit", "--json", "-f", format, path]);
        assert_eq!(out.status.code(), Some(expected_code), "{path}");
        validate_report_json(stdout(&out).trim_end(), &report)
            .unwrap_or_else(|e| panic!("{path}: invalid JSON: {e}"));
    }
}

#[test]
fn non_utf8_jws_still_produces_a_sarif_report() {
    let dir = Scratch::new("nonutf8");
    dir.write("t.jws", b"eyJ\xff.e30.AAAA");
    let out = wirelint(&dir.0, &["audit", "--format", "jws", "--sarif", "t.jws"]);
    assert_no_panic(&out);
    assert_eq!(out.status.code(), Some(1));
    let expected = AuditReport {
        format: "jws",
        byte_len: 13,
        findings: vec![wirelint::Finding::error(
            "JWS002",
            3,
            "JWS input is not valid UTF-8 (illegal byte in compact serialization)",
        )],
    };
    validate_sarif(stdout(&out).trim_end(), &expected, "t.jws").unwrap();
}

#[test]
fn text_output_cannot_inject_ci_log_lines() {
    let dir = Scratch::new("inject");
    let header = r#"{"alg":"EdDSA","a\n::error title=x::spoofed\u001b[2J":1,"a\n::error title=x::spoofed\u001b[2J":2,"crit":["\r\n::add-mask::secret"]}"#;
    dir.write("t.jws", jws(header, b"{}", &[0; 64]).as_bytes());
    let out = wirelint(&dir.0, &["audit", "--format", "jws", "t.jws"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(text.contains("JWS010") && text.contains("JWS008"), "{text}");
    for line in text.lines() {
        assert!(
            !line.trim_start().starts_with("::"),
            "injected line: {line:?}"
        );
        assert!(
            !line.chars().any(char::is_control),
            "control character in {line:?}"
        );
    }
}

#[test]
fn usage_and_io_errors_exit_2_without_panicking() {
    let dir = Scratch::new("usage");
    dir.write("a.der", &[0x05, 0x00]);
    dir.write("b.der", &[0x01, 0x01, 0x01]);
    let cases: &[(&[&str], &str)] = &[
        (
            &["audit", "--format", "der", "a.der", "b.der"],
            "exactly one input file",
        ),
        (&["audit", "--format", "xml", "a.der"], "USAGE"),
        (&["audit", "--format", "der"], "USAGE"),
        (&["audit", "a.der"], "USAGE"),
        (&["audit", "--format"], "USAGE"),
        (&["audit", "--format", "jws", "--crit"], "USAGE"),
        (&["audit", "--format", "der", "--bogus", "a.der"], "USAGE"),
        (
            &["audit", "--format", "der", "missing.der"],
            "failed to read",
        ),
        (&["frobnicate"], "USAGE"),
        (&["self-test", "extra"], "USAGE"),
        (&[], "USAGE"),
    ];
    for (args, needle) in cases {
        let out = wirelint(&dir.0, args);
        assert_no_panic(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(stderr(&out).contains(needle), "{args:?}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{args:?} wrote to stdout");
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_exits_2() {
    use std::os::unix::ffi::OsStrExt;
    let dir = Scratch::new("argv");
    let out = Command::new(BIN)
        .args(["audit", "--format", "der"])
        .arg(std::ffi::OsStr::from_bytes(b"\xff.der"))
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert_no_panic(&out);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("not valid UTF-8"), "{}", stderr(&out));
}

#[test]
fn closed_stdout_exits_2_without_panicking() {
    let dir = Scratch::new("pipe");
    dir.write("t.jws", jwt_es256(&mut Rng::new(1)).as_bytes());
    // Close the read end before the child starts, so its first write fails with EPIPE.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = Command::new(BIN)
        .args(["audit", "--format", "jws", "--sarif", "t.jws"])
        .current_dir(&dir.0)
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_no_panic(&out);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("failed to write output"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn version_help_and_self_test() {
    let dir = Scratch::new("meta");
    let out = wirelint(&dir.0, &["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stdout(&out),
        format!("wirelint {}\n", env!("CARGO_PKG_VERSION"))
    );

    let out = wirelint(&dir.0, &["--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("EXIT STATUS"));

    let out = wirelint(&dir.0, &["self-test"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).starts_with("wirelint self-test: PASS"));
}
