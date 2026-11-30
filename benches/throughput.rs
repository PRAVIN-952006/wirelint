//! Throughput benchmark for the DER, JWS, and CBOR auditors.
//!
//! Run with `cargo bench --bench throughput`. Without the `--bench` flag (for example under
//! `cargo test --all-targets`), each workload is audited once as a smoke test.
//!
//! Inputs are deterministic (fixed seeds, see `tests/common/corpus.rs`) and all audit clean,
//! so every byte is parsed. Each workload is a set of files audited round-robin; the result
//! is the median of `SAMPLES` timed samples. MB means 10^6 bytes.

#[path = "../tests/common/corpus.rs"]
mod corpus;

use corpus::*;
use std::hint::black_box;
use std::time::{Duration, Instant};
use wirelint::{cbor, der, jws, AuditReport};

const SAMPLES: usize = 11;
const SAMPLE_TIME: Duration = Duration::from_millis(250);

struct Workload {
    name: &'static str,
    files: Vec<Vec<u8>>,
    audit: fn(&[u8]) -> AuditReport,
}

fn audit_jws_bytes(b: &[u8]) -> AuditReport {
    jws::audit_jws(std::str::from_utf8(b).unwrap(), &[])
}

fn workloads() -> Vec<Workload> {
    let mut rng = Rng::new(0xBE7C_0001);
    let jwts = (0..64).map(|_| jwt_es256(&mut rng).into_bytes()).collect();
    let big_jws = jws(JWT_HEADER, &rng.bytes(750_000), &rng.bytes(64)).into_bytes();
    let cose = (0..64).map(|_| cose_sign1(&mut rng)).collect();
    vec![
        Workload {
            name: "der  X.509 certificate (P-256)",
            files: vec![x509_cert()],
            audit: der::audit_der,
        },
        Workload {
            name: "der  CRL, 20k revoked entries",
            files: vec![crl_like(20_000, &mut rng)],
            audit: der::audit_der,
        },
        Workload {
            name: "jws  ES256 JWT",
            files: jwts,
            audit: audit_jws_bytes,
        },
        Workload {
            name: "jws  750 kB payload",
            files: vec![big_jws],
            audit: audit_jws_bytes,
        },
        Workload {
            name: "cbor COSE_Sign1 (CWT claims)",
            files: cose,
            audit: cbor::audit_cbor,
        },
        Workload {
            name: "cbor 17k-entry array of maps",
            files: vec![cbor_large(17_000, &mut rng)],
            audit: cbor::audit_cbor,
        },
    ]
}

/// Seconds taken to audit every file in `w` `rounds` times.
fn time_rounds(w: &Workload, rounds: usize) -> f64 {
    let start = Instant::now();
    for _ in 0..rounds {
        for f in &w.files {
            black_box((w.audit)(black_box(f)));
        }
    }
    start.elapsed().as_secs_f64()
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

fn human_size(bytes: f64) -> String {
    if bytes >= 1e6 {
        format!("{:.2} MB", bytes / 1e6)
    } else if bytes >= 1e3 {
        format!("{:.1} kB", bytes / 1e3)
    } else {
        format!("{bytes:.0} B")
    }
}

fn main() {
    let bench = std::env::args().any(|a| a == "--bench");
    let workloads = workloads();
    for w in &workloads {
        for f in &w.files {
            let report = (w.audit)(f);
            assert!(report.is_clean(), "{}: {:?}", w.name, report.findings);
        }
    }
    if !bench {
        println!(
            "throughput: {} workloads audit clean (pass --bench to time them)",
            workloads.len()
        );
        return;
    }

    println!(
        "wirelint {} throughput: median of {SAMPLES} samples x {} ms",
        env!("CARGO_PKG_VERSION"),
        SAMPLE_TIME.as_millis()
    );
    println!(
        "{:<32} {:>10} {:>12} {:>9} {:>17}",
        "workload", "avg file", "files/s", "MB/s", "MB/s min..max"
    );
    for w in &workloads {
        let bytes: usize = w.files.iter().map(Vec::len).sum();
        // Calibrate rounds per sample, then warm up once.
        let mut rounds = 1;
        while time_rounds(w, rounds) < SAMPLE_TIME.as_secs_f64() / 8.0 {
            rounds *= 2;
        }
        rounds *= 8;
        time_rounds(w, rounds);

        let mut files_per_s = Vec::with_capacity(SAMPLES);
        let mut mb_per_s = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let secs = time_rounds(w, rounds);
            files_per_s.push((rounds * w.files.len()) as f64 / secs);
            mb_per_s.push((rounds * bytes) as f64 / secs / 1e6);
        }
        let (lo, hi) = mb_per_s
            .iter()
            .fold((f64::MAX, 0.0f64), |(lo, hi), &x| (lo.min(x), hi.max(x)));
        println!(
            "{:<32} {:>10} {:>12.0} {:>9.1} {:>17}",
            w.name,
            human_size(bytes as f64 / w.files.len() as f64),
            median(&mut files_per_s),
            median(&mut mb_per_s),
            format!("{lo:.1}..{hi:.1}")
        );
    }
}
