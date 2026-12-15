//! bench_s6.rs — S6 bench-statistics harness for JAIC-SkewMLWR V2-1.
//! Carbon-S6-Bench-Harness commission, 2026-12-15, Claude Code builder seat.
//! Research-artifact bench. Not for production; not for the wallet. The harness
//! prints measurements only — no comparison, no server-class language, no
//! extrapolated claims. Phone numbers are quoted as Galaxy S26 / Termux numbers.
//!
//! Build (standalone, no cargo, no external crates):
//!   rustc --edition 2021 -O bench_s6.rs -o bench_s6
//!
//! The custody source `skew_mlwr_v2_1.rs` is pulled in as a module via #[path]
//! and is NOT edited. Only its public API is called:
//!   kem::keygen_derand, kem::encaps_derand, kem::decaps.
//!
//! Per-iteration Instant overhead is included in every sample (that is the
//! price of per-sample timing; mean and percentiles are reported with that
//! overhead in them).

#[path = "skew_mlwr_v2_1.rs"]
mod kem;

use std::hint::black_box;
use std::time::Instant;

// --- Counts (printed in the output header). ---
const WARMUP_ITERS: usize = 200;
const TIMED_ITERS: usize = 1000;

// --- Fixed deterministic inputs (described in the output header). ---
// 96-byte keygen entropy: label bytes padded with 0x00. Printed in header.
const KG_ENTROPY_LABEL: &[u8] =
    b"JAIC-SkewMLWR-1024-V2-1-S6-BENCH-FIXED-KG-ENTROPY-2026-12-15";
// 32-byte encaps message seed: label bytes padded with 0x00.
const ENC_M_LABEL: &[u8] =
    b"S6-BENCH-FIXED-ENC-M-2026-12-15";

fn hex_of(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0x0F) as usize] as char);
    }
    s
}

fn fixed_entropy_96() -> [u8; 96] {
    let mut out = [0u8; 96];
    let n = KG_ENTROPY_LABEL.len().min(96);
    out[..n].copy_from_slice(&KG_ENTROPY_LABEL[..n]);
    out
}

fn fixed_m_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    let n = ENC_M_LABEL.len().min(32);
    out[..n].copy_from_slice(&ENC_M_LABEL[..n]);
    out
}

// --- Statistics. ---
// All definitions FIXED here so the receipt is unambiguous:
//   * samples are sorted ascending once;
//   * percentiles by NEAREST-RANK on the sorted samples:
//       index_1based = ceil(p/100 * n), clamped to [1, n];
//       returned value is samples_sorted[index_1based - 1];
//   * median is p50 by the same rule (for n = 1000, that is samples_sorted[499]);
//   * stdev is the POPULATION standard deviation:
//       sqrt( (1/n) * sum_i (x_i - mean)^2 );
//   * mean is the arithmetic mean of all n timed samples;
//   * min and max are reported for context.
// Units throughout: microseconds, printed with at least one decimal.

fn percentile_ns(sorted_ns: &[u64], p: f64) -> u64 {
    let n = sorted_ns.len();
    if n == 0 {
        return 0;
    }
    // ceil(p/100 * n), 1-based
    let raw = (p / 100.0) * (n as f64);
    let mut idx_1b = raw.ceil() as isize;
    if idx_1b < 1 {
        idx_1b = 1;
    }
    if idx_1b > n as isize {
        idx_1b = n as isize;
    }
    sorted_ns[(idx_1b - 1) as usize]
}

fn mean_ns(samples_ns: &[u64]) -> f64 {
    let n = samples_ns.len() as f64;
    let mut sum: f64 = 0.0;
    for &x in samples_ns {
        sum += x as f64;
    }
    sum / n
}

fn pop_stdev_ns(samples_ns: &[u64], mean: f64) -> f64 {
    let n = samples_ns.len() as f64;
    let mut acc: f64 = 0.0;
    for &x in samples_ns {
        let d = x as f64 - mean;
        acc += d * d;
    }
    (acc / n).sqrt()
}

fn ns_to_us(ns: f64) -> f64 {
    ns / 1000.0
}

struct Summary {
    label: &'static str,
    n_timed: usize,
    n_warmup: usize,
    min_ns: u64,
    max_ns: u64,
    median_ns: u64,
    mean_ns: f64,
    p05_ns: u64,
    p95_ns: u64,
    stdev_ns: f64,
}

fn summarize(label: &'static str, mut samples_ns: Vec<u64>, n_warmup: usize) -> Summary {
    let n_timed = samples_ns.len();
    samples_ns.sort_unstable();
    let min_ns = *samples_ns.first().unwrap();
    let max_ns = *samples_ns.last().unwrap();
    let median_ns = percentile_ns(&samples_ns, 50.0);
    let p05_ns = percentile_ns(&samples_ns, 5.0);
    let p95_ns = percentile_ns(&samples_ns, 95.0);
    let mean = mean_ns(&samples_ns);
    let stdev = pop_stdev_ns(&samples_ns, mean);
    Summary {
        label,
        n_timed,
        n_warmup,
        min_ns,
        max_ns,
        median_ns,
        mean_ns: mean,
        p05_ns,
        p95_ns,
        stdev_ns: stdev,
    }
}

fn print_summary(s: &Summary) {
    println!("--- {} ---", s.label);
    println!(
        "  warmup iterations (discarded) : {}",
        s.n_warmup
    );
    println!("  timed iterations              : {}", s.n_timed);
    println!(
        "  min       us : {:>10.1}",
        ns_to_us(s.min_ns as f64)
    );
    println!(
        "  p05       us : {:>10.1}",
        ns_to_us(s.p05_ns as f64)
    );
    println!(
        "  median    us : {:>10.1}",
        ns_to_us(s.median_ns as f64)
    );
    println!(
        "  mean      us : {:>10.1}",
        ns_to_us(s.mean_ns)
    );
    println!(
        "  p95       us : {:>10.1}",
        ns_to_us(s.p95_ns as f64)
    );
    println!(
        "  max       us : {:>10.1}",
        ns_to_us(s.max_ns as f64)
    );
    println!(
        "  stdev     us : {:>10.1}   (population)",
        ns_to_us(s.stdev_ns)
    );
}

// --- Per-operation benches. Each takes its already-prepared inputs by
//     reference, black_box'es inputs AND outputs every iteration (warmup and
//     timed), and times each iteration individually with std::time::Instant.
//     Warmup results are discarded; timed samples are returned in nanoseconds.

fn bench_keygen(entropy: &[u8; 96]) -> Vec<u64> {
    for _ in 0..WARMUP_ITERS {
        let out = kem::keygen_derand(black_box(entropy));
        black_box(out);
    }
    let mut samples_ns: Vec<u64> = Vec::with_capacity(TIMED_ITERS);
    for _ in 0..TIMED_ITERS {
        let t = Instant::now();
        let out = kem::keygen_derand(black_box(entropy));
        let dt = t.elapsed().as_nanos() as u64;
        black_box(out);
        samples_ns.push(dt);
    }
    samples_ns
}

fn bench_encaps(pk: &kem::PublicKey, m: &[u8; 32]) -> Vec<u64> {
    for _ in 0..WARMUP_ITERS {
        let out = kem::encaps_derand(black_box(pk), black_box(m));
        black_box(out);
    }
    let mut samples_ns: Vec<u64> = Vec::with_capacity(TIMED_ITERS);
    for _ in 0..TIMED_ITERS {
        let t = Instant::now();
        let out = kem::encaps_derand(black_box(pk), black_box(m));
        let dt = t.elapsed().as_nanos() as u64;
        black_box(out);
        samples_ns.push(dt);
    }
    samples_ns
}

fn bench_decaps(sk: &kem::SecretKey, ct: &kem::Ciphertext) -> Vec<u64> {
    for _ in 0..WARMUP_ITERS {
        let out = kem::decaps(black_box(sk), black_box(ct));
        black_box(out);
    }
    let mut samples_ns: Vec<u64> = Vec::with_capacity(TIMED_ITERS);
    for _ in 0..TIMED_ITERS {
        let t = Instant::now();
        let out = kem::decaps(black_box(sk), black_box(ct));
        let dt = t.elapsed().as_nanos() as u64;
        black_box(out);
        samples_ns.push(dt);
    }
    samples_ns
}

fn main() {
    // --- Header ---------------------------------------------------------------
    println!("=== JAIC-SkewMLWR V2-1 — S6 BENCH HARNESS (bench_s6) ===");
    println!("RESEARCH ARTIFACT ONLY. Measurements only; no comparison claim.");
    println!("Custody source: skew_mlwr_v2_1.rs (included via #[path], untouched).");
    println!(
        "ARCH = {} | OS = {}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    println!(
        "warmup iterations per op : {}  (discarded)",
        WARMUP_ITERS
    );
    println!("timed iterations per op  : {}", TIMED_ITERS);
    println!();
    println!("FIXED DETERMINISTIC INPUTS (derived once, outside the timed loops):");
    println!("  KG_ENTROPY (96 B) = label bytes || 0x00-pad");
    println!(
        "    label (ASCII) : {:?}",
        std::str::from_utf8(KG_ENTROPY_LABEL).unwrap()
    );
    println!("    label len     : {}", KG_ENTROPY_LABEL.len());
    let entropy = fixed_entropy_96();
    println!("    sha-of-entropy-is-not-used; raw hex below");
    println!("    hex           : {}", hex_of(&entropy));
    println!("  ENC_M (32 B)       = label bytes || 0x00-pad");
    println!(
        "    label (ASCII) : {:?}",
        std::str::from_utf8(ENC_M_LABEL).unwrap()
    );
    println!("    label len     : {}", ENC_M_LABEL.len());
    let m = fixed_m_32();
    println!("    hex           : {}", hex_of(&m));
    println!("  DECAPS input: the Ciphertext produced by encaps_derand(pk, ENC_M)");
    println!("                under the SecretKey produced by keygen_derand(KG_ENTROPY).");
    println!("                I.e. a valid ciphertext under its matching secret key.");
    println!();
    println!("STATISTIC DEFINITIONS (fixed):");
    println!("  samples              : one nanosecond measurement per iteration,");
    println!("                         taken with std::time::Instant; per-iteration");
    println!("                         Instant overhead is INCLUDED in every sample.");
    println!("  black-boxing         : inputs and outputs go through std::hint::black_box");
    println!("                         on every iteration (warmup and timed).");
    println!("  percentile (p)       : nearest-rank on sorted samples,");
    println!("                         index_1based = ceil(p/100 * n), clamped to [1,n],");
    println!("                         value = samples_sorted[index_1based - 1].");
    println!("  median               : p50 by the same rule.");
    println!("  mean                 : arithmetic mean of all n timed samples.");
    println!("  stdev                : population stdev,");
    println!("                         sqrt( (1/n) * sum_i (x_i - mean)^2 ).");
    println!("  min, max             : extrema of the timed samples (context only).");
    println!("  units                : microseconds, one decimal place.");
    println!();

    // --- Prepare fixed inputs once, outside the timed loops. ------------------
    let (pk, sk) = kem::keygen_derand(&entropy);
    let (ct, _ss_bob) = kem::encaps_derand(&pk, &m);

    // --- Bench each operation separately. ------------------------------------
    let keygen_samples = bench_keygen(&entropy);
    let encaps_samples = bench_encaps(&pk, &m);
    let decaps_samples = bench_decaps(&sk, &ct);

    let keygen_sum = summarize("keygen_derand", keygen_samples, WARMUP_ITERS);
    let encaps_sum = summarize("encaps_derand", encaps_samples, WARMUP_ITERS);
    let decaps_sum = summarize("decaps",        decaps_samples, WARMUP_ITERS);

    println!("RESULTS (microseconds):");
    print_summary(&keygen_sum);
    print_summary(&encaps_sum);
    print_summary(&decaps_sum);

    println!();
    println!("=== end bench_s6 ===");
}
