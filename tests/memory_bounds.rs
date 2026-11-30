//! Heap-usage bounds, measured with a counting global allocator.
//!
//! This file holds a single test so no other test thread allocates while it measures.
//! Checked properties:
//! - Declared lengths and counts never drive allocation: tiny inputs that claim gigabytes
//!   peak below 4 KiB.
//! - Peak heap grows linearly with input size, below `PER_BYTE * len + 64 KiB` even for
//!   inputs built to maximize findings.

mod common;

use common::corpus::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use wirelint::{cbor, der, jws, AuditReport};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grow(by: usize) {
    let now = CURRENT.fetch_add(by, Relaxed) + by;
    PEAK.fetch_max(now, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            // Count the old and new blocks as coexisting, as they do when realloc copies.
            grow(new_size);
            CURRENT.fetch_sub(layout.size(), Relaxed);
        }
        p
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Peak heap bytes allocated while running `f` (including the returned report).
fn peak_of(f: impl FnOnce() -> AuditReport) -> (usize, AuditReport) {
    let base = CURRENT.load(Relaxed);
    PEAK.store(base, Relaxed);
    let report = f();
    (PEAK.load(Relaxed) - base, report)
}

const HEAP_BOMB_LIMIT: usize = 4 * 1024;
const PER_BYTE: usize = 160;
const FIXED: usize = 64 * 1024;

fn token(header_json: &str) -> String {
    jws(header_json, b"{}", &[3; 64])
}

#[test]
fn heap_usage_is_bounded_by_input_size() {
    // ---- Tiny inputs that declare huge lengths or counts.
    let bombs: Vec<(&str, Vec<u8>)> = vec![
        (
            "der 4 GiB octet string",
            vec![0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00],
        ),
        (
            "der 2 GiB sequence",
            vec![0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF, 0x05, 0x00],
        ),
        ("cbor u64::MAX bstr", [&[0x5B][..], &[0xFF; 8]].concat()),
        ("cbor u64::MAX tstr", [&[0x7B][..], &[0xFF; 8]].concat()),
        (
            "cbor u64::MAX array",
            [&[0x9B][..], &[0xFF; 8], &[0x00]].concat(),
        ),
        (
            "cbor u64::MAX map",
            [&[0xBB][..], &[0xFF; 8], &[0x00, 0x00]].concat(),
        ),
        (
            "cbor u32::MAX array",
            vec![0x9A, 0xFF, 0xFF, 0xFF, 0xFF, 0x00],
        ),
    ];
    for (name, input) in &bombs {
        let (peak, report) = if name.starts_with("der") {
            peak_of(|| der::audit_der(input))
        } else {
            peak_of(|| cbor::audit_cbor(input))
        };
        println!("{name}: peak {peak} B");
        assert!(!report.is_clean(), "{name}");
        assert!(peak <= HEAP_BOMB_LIMIT, "{name} peaked at {peak} bytes");
    }

    // ---- Large inputs, mostly crafted to produce a finding every few bytes.
    let n = 256 * 1024;
    let mut rng = Rng::new(0x3E30_0001);
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("der crl (clean)", crl_like(n / 49, &mut rng)),
        ("der empty integers", tlv(0x30, &[0x02, 0x00].repeat(n / 2))),
        (
            "der unsorted set",
            tlv(0x31, &[0x81, 0x00, 0x80, 0x00].repeat(n / 4)),
        ),
        (
            "der bad booleans",
            tlv(0x30, &[0x01, 0x01, 0x01].repeat(n / 3)),
        ),
        ("der deep nesting", der_nested(n / 4, 0x30, &[0x05, 0x00])),
        ("cbor large (clean)", cbor_large(n / 60, &mut rng)),
        (
            "cbor non-minimal ints",
            cbor_array(&vec![vec![0x18, 0x00]; n / 2]),
        ),
        (
            "cbor duplicate keys",
            [cbor_head(5, (n / 2) as u64), vec![0x00; n]].concat(),
        ),
        ("cbor unsorted keys", {
            let pairs = (0..n / 4).flat_map(|i| [cbor_int((n - i) as i64), vec![0xF6]]);
            [
                cbor_head(5, (n / 4) as u64),
                pairs.collect::<Vec<_>>().concat(),
            ]
            .concat()
        }),
        ("cbor deep nesting", [vec![0x81; n], vec![0x00]].concat()),
    ];
    let jws_cases: Vec<(&str, String)> = vec![
        (
            "jws big payload (clean)",
            jws(JWT_HEADER, &vec![b'x'; n], &[1; 64]),
        ),
        (
            "jws duplicate keys",
            token(&format!(
                r#"{{"alg":"EdDSA",{}"a":0}}"#,
                r#""a":0,"#.repeat(n / 8)
            )),
        ),
        (
            "jws wide array (clean)",
            token(&format!(
                r#"{{"alg":"EdDSA","a":[{}0]}}"#,
                "0,".repeat(n / 3)
            )),
        ),
        (
            "jws crit entries",
            token(&format!(
                r#"{{"alg":"EdDSA","crit":[{}"x"]}}"#,
                (0..n / 12)
                    .map(|i| format!("\"x{i}\","))
                    .collect::<String>()
            )),
        ),
        ("jws long duplicate key", {
            let key = "k".repeat(n / 8);
            token(&format!(
                r#"{{"alg":"EdDSA","{key}":0,"{key}":0,"{key}":0}}"#
            ))
        }),
        ("jws dot flood", ".".repeat(n)),
    ];
    cases.extend(
        jws_cases
            .into_iter()
            .map(|(name, t)| (name, t.into_bytes())),
    );

    let mut worst = (0.0f64, "");
    for (name, input) in &cases {
        let (peak, report) = match &name[..3] {
            "der" => peak_of(|| der::audit_der(input)),
            "cbo" => peak_of(|| cbor::audit_cbor(input)),
            _ => {
                let text = std::str::from_utf8(input).unwrap();
                peak_of(|| jws::audit_jws(text, &[]))
            }
        };
        let ratio = peak as f64 / input.len() as f64;
        println!(
            "{name}: {} B input, peak {peak} B ({ratio:.1} B/B), {} findings",
            input.len(),
            report.findings.len()
        );
        assert_eq!(report.is_clean(), name.ends_with("(clean)"), "{name}");
        assert!(
            peak <= PER_BYTE * input.len() + FIXED,
            "{name}: peak {peak} B exceeds bound for {} B input",
            input.len()
        );
        if ratio > worst.0 {
            worst = (ratio, name);
        }
    }
    println!(
        "worst ratio: {:.1} heap bytes per input byte ({})",
        worst.0, worst.1
    );
}
