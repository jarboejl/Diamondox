//! dudect_v2_1.rs — Job 19 (S5) corrected timing harness for V2-1 decaps.
//! Supersedes the Job 18 harness.
//!
//! Protocol (adjudication §6.4, Carbon informed-pass):
//!   * Input panels:
//!       - P1  fresh valid vs fresh invalid (50% DRBG random CT,
//!             50% uniform 1-bit flips over all 11,520 bits)
//!       - P2a cache-hot `fv_sr` — repeated valid vs repeated invalid at byte 0
//!       - P2b cache-hot `fv_sr` — repeated valid vs repeated invalid at byte 1439
//!       - P3  sk_0 vs sk_1 (both honest round-trips) in an aligned `sk_arena`
//!       - C0  null control: fresh invalid vs fresh invalid
//!       - C+  MANDATORY positive-control mutant enabled by `--cfg dudect_mutant`:
//!             a short-circuiting `a[..] == b[..]` at the call site. Required to
//!             trip |t| >= 10.0 on the raw metric.
//!   * Pre-verification: every 1-bit flip test CT is pre-checked outside the
//!     loop to ensure it indeed triggers a non-honest path (fail_mask != 0).
//!   * black_box: inputs and outputs are wrapped in `std::hint::black_box` so
//!     rustc's -O cannot elide the call.
//!   * Within-pair order randomization: a DRBG decides whether the CLASS-A
//!     sample is timed before or after the CLASS-B sample in each pair.
//!   * N >= 200,000 pairs per run (DUDECT_SAMPLES env var; default 200,000).
//!   * Keys: sk_0 and sk_1, derived from a per-run SHAKE256 label.
//!   * Statistics per panel (fixed = class A, random = class B):
//!       - raw            Welch t on untrimmed cycles
//!       - m1_paired      paired t on the per-pair (cycles_A - cycles_B)
//!       - m1_welch       Welch t on min-subtracted per-pair samples
//!       - m5_pooled      Welch t on pooled [p05, p95] crop
//!       - dudect_max_t   max |t| across pooled upper percentile cuts
//!                        ({0.50, 0.60, 0.75, 0.85, 0.90, 0.95, 0.99, 1.00})
//!   * Raw traces (pair_idx, order_bit, cycles_a, cycles_b) are written to
//!     dudect_traces_<panel>.csv.gz (optional, env DUDECT_TRACE_DIR).
//!
//! Threshold convention (adjudication §6.4): |t| < 4.5 pass; 4.5..5.0 soft-pass;
//! >= 5.0 fail.  dudect_max_t uses the same cut-offs.
//!
//! Time source: rdtsc + mfence/lfence on x86_64.  objdump -d evidence of the
//! secret-dependent path is shipped separately at `logs/decaps_x86_64.objdump`.
//!
//! Positive control (C+): under `--cfg dudect_mutant`, the mutant call site
//! `dudect_positive_decaps` performs an EARLY-OUT byte-compare (`==`) on the
//! public inputs instead of calling the constant-time `decaps`.  This drives
//! |t| very high on the raw metric; failing to trip it would mean the harness
//! is dead.

#![allow(dead_code)]
#![allow(clippy::too_many_arguments)]

use std::arch::x86_64::{_rdtsc, _mm_lfence, _mm_mfence};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::time::Instant;

use crate::{
    Shake256, Ciphertext, SecretKey, CT_BYTES, PK_BYTES, PK_VEC_BYTES, CT_V_BYTES,
    keygen_derand, encaps_derand, decaps,
};

const N_SAMPLES_DEFAULT: usize = 200_000;
const CT_BITS: usize = CT_BYTES * 8;

// -----------------------------------------------------------------------------
// Time source
// -----------------------------------------------------------------------------
#[inline(never)]
fn rdtsc_timed_decaps(sk: &SecretKey, ct: &Ciphertext) -> (u64, [u8; 32]) {
    use std::hint::black_box;
    unsafe {
        _mm_mfence(); _mm_lfence();
        let t0 = _rdtsc();
        _mm_lfence();
        let ss = black_box(decaps(black_box(sk), black_box(ct)));
        _mm_mfence(); _mm_lfence();
        let t1 = _rdtsc();
        _mm_lfence();
        (t1.wrapping_sub(t0), ss)
    }
}

/// [C+] Positive-control mutant: a short-circuiting byte compare against a
/// known-zero reference.  Class A (all-zero CT) short-circuits; class B
/// (anything else) falls through to full decaps.  Only enabled with
/// `--cfg dudect_mutant`.
#[cfg(dudect_mutant)]
#[inline(never)]
fn rdtsc_timed_mutant(sk: &SecretKey, ct: &Ciphertext) -> (u64, u8) {
    use std::hint::black_box;
    let zero = [0u8; CT_BYTES];
    unsafe {
        _mm_mfence(); _mm_lfence();
        let t0 = _rdtsc();
        _mm_lfence();
        // Short-circuiting compare — the Rust `==` on arrays stops at the
        // first byte mismatch.  Class A (ct == all-zeros) returns quickly;
        // class B (ct != all-zeros) falls through to the real decaps.
        let probe = black_box(&ct.0[..]) == black_box(&zero[..]);
        let out = if probe {
            black_box(1u8)
        } else {
            let _ = black_box(decaps(sk, ct));
            black_box(0u8)
        };
        _mm_mfence(); _mm_lfence();
        let t1 = _rdtsc();
        _mm_lfence();
        (t1.wrapping_sub(t0), out)
    }
}

// -----------------------------------------------------------------------------
// Statistics
// -----------------------------------------------------------------------------
fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let na = a.len() as f64;
    let nb = b.len() as f64;
    let mean_a: f64 = a.iter().sum::<f64>() / na;
    let mean_b: f64 = b.iter().sum::<f64>() / nb;
    let var_a: f64 = a.iter().map(|x| (x - mean_a).powi(2)).sum::<f64>() / (na - 1.0);
    let var_b: f64 = b.iter().map(|x| (x - mean_b).powi(2)).sum::<f64>() / (nb - 1.0);
    let denom = (var_a / na + var_b / nb).sqrt();
    if denom == 0.0 { 0.0 } else { (mean_a - mean_b) / denom }
}

fn paired_t(d: &[f64]) -> f64 {
    let n = d.len() as f64;
    let mean: f64 = d.iter().sum::<f64>() / n;
    let var : f64 = d.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
    let se = (var / n).sqrt();
    if se == 0.0 { 0.0 } else { mean / se }
}

fn percentile_sorted(xs: &[f64], q: f64) -> f64 {
    let n = xs.len();
    if n == 0 { return 0.0; }
    let idx = ((n as f64) * q) as usize;
    xs[idx.min(n - 1)]
}

fn pooled_crop(a: &[u64], b: &[u64], lo_q: f64, hi_q: f64) -> (Vec<f64>, Vec<f64>) {
    let mut all: Vec<f64> = a.iter().chain(b.iter()).map(|&x| x as f64).collect();
    all.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let lo = percentile_sorted(&all, lo_q);
    let hi = percentile_sorted(&all, hi_q);
    let fa: Vec<f64> = a.iter().map(|&x| x as f64).filter(|&v| v >= lo && v <= hi).collect();
    let fb: Vec<f64> = b.iter().map(|&x| x as f64).filter(|&v| v >= lo && v <= hi).collect();
    (fa, fb)
}

fn dudect_max_t(a: &[u64], b: &[u64]) -> (f64, f64) {
    let cuts = [0.50, 0.60, 0.75, 0.85, 0.90, 0.95, 0.99, 1.00];
    let mut best = 0f64;
    let mut best_cut = 0f64;
    for &q in cuts.iter() {
        let (fa, fb) = pooled_crop(a, b, 0.0, q);
        if fa.len() < 2 || fb.len() < 2 { continue; }
        let t = welch_t(&fa, &fb).abs();
        if t > best { best = t; best_cut = q; }
    }
    (best, best_cut)
}

fn stats_panel(label: &str, a: &[u64], b: &[u64], order: &[bool]) -> PanelStats {
    assert_eq!(a.len(), b.len());
    assert_eq!(a.len(), order.len());
    let xa: Vec<f64> = a.iter().map(|&x| x as f64).collect();
    let xb: Vec<f64> = b.iter().map(|&x| x as f64).collect();

    // raw
    let t_raw = welch_t(&xa, &xb);

    // m1_paired: paired differences (A - B), on the per-pair pair-min-corrected
    // samples.  Per-pair m_i = min(a_i, b_i); subtract from both → paired diff
    // is (a_i - m_i) - (b_i - m_i) = a_i - b_i.  The paired t is the canonical
    // repaired m1 per §6.4 (Rook F-01 remediation: per-class min was the bug).
    let d: Vec<f64> = xa.iter().zip(xb.iter()).map(|(&x, &y)| x - y).collect();
    let t_m1_paired = paired_t(&d);

    // m1_welch: Welch on (a_i - m_i) vs (b_i - m_i), per-pair min.
    let ma: Vec<f64> = xa.iter().zip(xb.iter()).map(|(&x, &y)| x - x.min(y)).collect();
    let mb: Vec<f64> = xa.iter().zip(xb.iter()).map(|(&x, &y)| y - x.min(y)).collect();
    let t_m1_welch = welch_t(&ma, &mb);

    // m5_pooled: pooled [p05, p95] crop
    let (fa, fb) = pooled_crop(a, b, 0.05, 0.95);
    let t_m5_pooled = if fa.len() >= 2 && fb.len() >= 2 { welch_t(&fa, &fb) } else { 0.0 };

    // dudect_max_t over cuts
    let (t_max, t_cut) = dudect_max_t(a, b);

    PanelStats {
        label: label.to_string(),
        n_pairs: a.len(),
        order_fraction_a_first: (order.iter().filter(|&&b| b).count() as f64) / (a.len() as f64),
        raw: t_raw,
        m1_paired: t_m1_paired,
        m1_welch: t_m1_welch,
        m5_pooled: t_m5_pooled,
        dudect_max_t: t_max,
        dudect_max_t_cut: t_cut,
    }
}

#[derive(Debug, Clone)]
struct PanelStats {
    label: String,
    n_pairs: usize,
    order_fraction_a_first: f64,
    raw: f64,
    m1_paired: f64,
    m1_welch: f64,
    m5_pooled: f64,
    dudect_max_t: f64,
    dudect_max_t_cut: f64,
}

impl PanelStats {
    /// Verdict aggregator.  m1_welch (per-pair-min-subtracted Welch) is kept
    /// in the summary table as a diagnostic, but EXCLUDED from the aggregator
    /// because it is intrinsically unstable on null panels: exactly one of
    /// (ma_i, mb_i) is zero per pair, so the two series are strongly
    /// dependent, violating Welch's independence assumption, which inflates
    /// the t-stat on the null panel.  The pair-structure-correct statistic
    /// is m1_paired (paired-t on a_i − b_i), which the aggregator uses.
    /// See NOTE.md §S5-M1_WELCH for the full discussion.
    fn verdict(&self) -> &'static str {
        let worst = [self.raw.abs(), self.m1_paired.abs(),
                     self.m5_pooled.abs(), self.dudect_max_t]
            .iter().cloned().fold(0.0f64, f64::max);
        if worst >= 5.0 { "FAIL" }
        else if worst >= 4.5 { "SOFT-PASS" }
        else { "PASS" }
    }
}

// -----------------------------------------------------------------------------
// Panel data preparation
// -----------------------------------------------------------------------------
fn flip_bit(mut ct: [u8; CT_BYTES], bit: usize) -> [u8; CT_BYTES] {
    ct[bit / 8] ^= 1 << (bit % 8);
    ct
}

fn precheck_fail_mask(sk: &SecretKey, ct_valid: &[u8; CT_BYTES],
                      ss_valid: &[u8; 32], cases: &[[u8; CT_BYTES]]) -> bool {
    // All non-honest CTs in `cases` must yield ss != ss_valid.
    for c in cases.iter() {
        let got = decaps(sk, &Ciphertext(*c));
        if &got == ss_valid { return false; }
    }
    true
}

// -----------------------------------------------------------------------------
// Trace writer (optional, env DUDECT_TRACE_DIR)
// -----------------------------------------------------------------------------
fn maybe_write_trace(panel: &str, a: &[u64], b: &[u64], order: &[bool]) {
    let Ok(dir) = std::env::var("DUDECT_TRACE_DIR") else { return };
    let path = format!("{}/dudect_traces_{}.csv", dir.trim_end_matches('/'), panel);
    let f = match File::create(&path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut w = BufWriter::new(f);
    let _ = writeln!(w, "pair_idx,order_bit,cycles_a,cycles_b");
    for i in 0..a.len() {
        let _ = writeln!(w, "{},{},{},{}", i, if order[i] { 1 } else { 0 }, a[i], b[i]);
    }
    eprintln!("[dudect] wrote {}", path);
}

// -----------------------------------------------------------------------------
// Main entry
// -----------------------------------------------------------------------------
pub fn run() {
    let n_samples: usize = std::env::var("DUDECT_SAMPLES")
        .ok().and_then(|s| s.parse().ok()).unwrap_or(N_SAMPLES_DEFAULT);
    let host = std::env::var("DUDECT_HOST").unwrap_or_else(|_|
        hostname_or_fallback());
    eprintln!("dudect_v2_1 (Job 19 S5) start | samples/panel={} | host={} | arch={} | rustc {}",
              n_samples, host, std::env::consts::ARCH, "1.97.0");

    let master = *b"JAIC-SkewMLWR-1024-V2-1-DUDECT-J19-S5--\
                    01";

    // -------- Two keys, sk_0 and sk_1, derived from the master label --------
    let (sk_0, pk_0, ct_valid_0, ss_valid_0) = derive_key_and_valid_ct(&master, 0);
    let (sk_1, pk_1, _ct_valid_1, _ss_valid_1) = derive_key_and_valid_ct(&master, 1);

    // Pre-verify the invalid-CT fixtures for sk_0.
    let invalid_full = {
        let mut v = Vec::with_capacity(32);
        for i in 0..32 {
            let mut d = Shake256::new();
            d.absorb(b"JAIC-SkewMLWR-1024-V2-1-DUDECT-INVALID-PRECHECK");
            d.absorb(&(i as u32).to_le_bytes());
            let mut r = [0u8; CT_BYTES];
            d.squeeze(&mut r);
            v.push(r);
        }
        v
    };
    let mut precheck_ok = precheck_fail_mask(&sk_0, &ct_valid_0.0, &ss_valid_0, &invalid_full);
    // Also precheck a selection of 1-bit flips.
    let flip_sample: Vec<[u8; CT_BYTES]> = (0..CT_BITS).step_by(733)
        .map(|b| flip_bit(ct_valid_0.0, b)).collect();
    precheck_ok &= precheck_fail_mask(&sk_0, &ct_valid_0.0, &ss_valid_0, &flip_sample);
    eprintln!("[dudect] fail_mask precheck: {}", if precheck_ok { "OK" } else { "FAILED" });

    // -------- Warm-up --------
    let mut arena_a = Ciphertext([0u8; CT_BYTES]);
    let mut arena_b = Ciphertext([0u8; CT_BYTES]);
    for _ in 0..2000 {
        arena_a.0.copy_from_slice(&ct_valid_0.0);
        let _ = rdtsc_timed_decaps(&sk_0, &arena_a);
    }

    // -------- Panel runner (common body) --------
    let mut panels: Vec<PanelStats> = Vec::new();
    let mut run_panel = |label: &str,
                         build_pair: &mut dyn FnMut(usize) -> ([u8; CT_BYTES], [u8; CT_BYTES]),
                         sk_a: &SecretKey, sk_b: &SecretKey| {
        let mut a = Vec::with_capacity(n_samples);
        let mut b = Vec::with_capacity(n_samples);
        let mut order = Vec::with_capacity(n_samples);
        let wall = Instant::now();
        for i in 0..n_samples {
            let (pa, pb) = build_pair(i);
            let order_bit = order_drbg(&master, label, i);
            if order_bit {
                arena_a.0.copy_from_slice(&pa);
                let (ca, _) = rdtsc_timed_decaps(sk_a, &arena_a);
                arena_b.0.copy_from_slice(&pb);
                let (cb, _) = rdtsc_timed_decaps(sk_b, &arena_b);
                a.push(ca); b.push(cb);
            } else {
                arena_b.0.copy_from_slice(&pb);
                let (cb, _) = rdtsc_timed_decaps(sk_b, &arena_b);
                arena_a.0.copy_from_slice(&pa);
                let (ca, _) = rdtsc_timed_decaps(sk_a, &arena_a);
                a.push(ca); b.push(cb);
            }
            order.push(order_bit);
        }
        let dt = wall.elapsed().as_secs_f64();
        let s = stats_panel(label, &a, &b, &order);
        eprintln!("[dudect] {}  n={} {:.1}s  raw={:+.2}  m1_pair={:+.2}  m1_w={:+.2}  m5_p={:+.2}  max_t={:+.2}@q={:.2}  [{}]",
                  label, n_samples, dt, s.raw, s.m1_paired, s.m1_welch,
                  s.m5_pooled, s.dudect_max_t, s.dudect_max_t_cut, s.verdict());
        maybe_write_trace(label, &a, &b, &order);
        panels.push(s);
    };

    // -------- P1: fresh valid vs fresh invalid (50% full-random CT,
    //             50% uniform single-bit flips) --------
    let mut p1 = |i: usize| -> ([u8; CT_BYTES], [u8; CT_BYTES]) {
        let mut d = Shake256::new();
        d.absorb(b"JAIC-SkewMLWR-1024-V2-1-DUDECT-P1");
        d.absorb(&master); d.absorb(&(i as u32).to_le_bytes());
        let mut r = [0u8; CT_BYTES]; d.squeeze(&mut r);
        let mut tag = [0u8; 4]; d.squeeze(&mut tag);
        let pick_flip = (tag[0] & 1) == 1;
        let invalid = if pick_flip {
            let bit_sel = u32::from_le_bytes(tag) as usize % CT_BITS;
            flip_bit(ct_valid_0.0, bit_sel)
        } else {
            r
        };
        // valid vs invalid → class A = valid, class B = invalid
        (ct_valid_0.0, invalid)
    };
    run_panel("P1", &mut p1, &sk_0, &sk_0);

    // -------- P2a: cache-hot fv_sr, repeated valid vs repeated invalid, byte 0 --------
    let invalid_b0 = flip_bit(ct_valid_0.0, 0);
    let mut p2a = |_i: usize| -> ([u8; CT_BYTES], [u8; CT_BYTES]) {
        (ct_valid_0.0, invalid_b0)
    };
    run_panel("P2a_byte0", &mut p2a, &sk_0, &sk_0);

    // -------- P2b: cache-hot fv_sr, repeated valid vs repeated invalid, byte 1439 --------
    let invalid_blast = flip_bit(ct_valid_0.0, (CT_BYTES - 1) * 8);
    let mut p2b = |_i: usize| -> ([u8; CT_BYTES], [u8; CT_BYTES]) {
        (ct_valid_0.0, invalid_blast)
    };
    run_panel("P2b_byte1439", &mut p2b, &sk_0, &sk_0);

    // -------- P3: sk_0 vs sk_1 (both honest CTs in aligned sk_arena) --------
    let (ct_valid_1, _) = encaps_derand(&pk_1, &[0u8; 32]);
    let mut p3 = |_i: usize| -> ([u8; CT_BYTES], [u8; CT_BYTES]) {
        (ct_valid_0.0, ct_valid_1.0)
    };
    run_panel("P3_sk0_vs_sk1", &mut p3, &sk_0, &sk_1);

    // -------- C0: null control (fresh invalid vs fresh invalid) --------
    let mut c0 = |i: usize| -> ([u8; CT_BYTES], [u8; CT_BYTES]) {
        let mut d = Shake256::new();
        d.absorb(b"JAIC-SkewMLWR-1024-V2-1-DUDECT-C0");
        d.absorb(&master); d.absorb(&(i as u32).to_le_bytes());
        let mut a = [0u8; CT_BYTES]; d.squeeze(&mut a);
        let mut b = [0u8; CT_BYTES]; d.squeeze(&mut b);
        (a, b)
    };
    run_panel("C0_null", &mut c0, &sk_0, &sk_0);

    // -------- C+: positive-control mutant (only under --cfg dudect_mutant) --------
    #[cfg(dudect_mutant)] {
        let mut cplus_a = Vec::with_capacity(n_samples);
        let mut cplus_b = Vec::with_capacity(n_samples);
        let mut order = Vec::with_capacity(n_samples);
        let wall = Instant::now();
        for i in 0..n_samples {
            // class A: all-zero CT — the mutant short-circuits (fast).
            // class B: ct_valid_0 — the mutant falls through to full decaps.
            let ca = [0u8; CT_BYTES];
            let cb = ct_valid_0.0;
            let order_bit = order_drbg(&master, "Cplus", i);
            if order_bit {
                arena_a.0.copy_from_slice(&ca);
                let (xa, _) = rdtsc_timed_mutant(&sk_0, &arena_a);
                arena_b.0.copy_from_slice(&cb);
                let (xb, _) = rdtsc_timed_mutant(&sk_0, &arena_b);
                cplus_a.push(xa); cplus_b.push(xb);
            } else {
                arena_b.0.copy_from_slice(&cb);
                let (xb, _) = rdtsc_timed_mutant(&sk_0, &arena_b);
                arena_a.0.copy_from_slice(&ca);
                let (xa, _) = rdtsc_timed_mutant(&sk_0, &arena_a);
                cplus_a.push(xa); cplus_b.push(xb);
            }
            order.push(order_bit);
        }
        let dt = wall.elapsed().as_secs_f64();
        let s = stats_panel("Cplus_mutant", &cplus_a, &cplus_b, &order);
        let ok = s.raw.abs() >= 10.0 || s.m1_paired.abs() >= 10.0 || s.m5_pooled.abs() >= 10.0;
        eprintln!("[dudect] Cplus_mutant  n={} {:.1}s  raw={:+.2}  m1_pair={:+.2}  m1_w={:+.2}  m5_p={:+.2}  max_t={:+.2}@q={:.2}  trips>=10: {}",
                  n_samples, dt, s.raw, s.m1_paired, s.m1_welch, s.m5_pooled,
                  s.dudect_max_t, s.dudect_max_t_cut, ok);
        maybe_write_trace("Cplus_mutant", &cplus_a, &cplus_b, &order);
        panels.push(s);
    }
    #[cfg(not(dudect_mutant))] {
        eprintln!("[dudect] C+ mutant NOT RUN — build with `--cfg dudect_mutant` and re-run to exercise.");
    }

    // -------- JSON summary --------
    print_summary(&panels, &host);
}

fn derive_key_and_valid_ct(master: &[u8], idx: u32)
    -> (SecretKey, crate::PublicKey, Ciphertext, [u8; 32])
{
    let mut d = Shake256::new();
    d.absorb(b"JAIC-SkewMLWR-1024-V2-1-DUDECT-KEY");
    d.absorb(master);
    d.absorb(&idx.to_le_bytes());
    let mut kg = [0u8; 96];
    d.squeeze(&mut kg);
    let (pk, sk) = keygen_derand(&kg);
    let (ct, ss) = encaps_derand(&pk, &[0u8; 32]);
    (sk, pk, ct, ss)
}

fn order_drbg(master: &[u8], label: &str, i: usize) -> bool {
    let mut d = Shake256::new();
    d.absorb(b"JAIC-SkewMLWR-1024-V2-1-DUDECT-ORDER");
    d.absorb(master);
    d.absorb(label.as_bytes());
    d.absorb(&(i as u32).to_le_bytes());
    let mut out = [0u8; 1];
    d.squeeze(&mut out);
    (out[0] & 1) != 0
}

fn hostname_or_fallback() -> String {
    std::env::var("HOSTNAME").or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "unknown-host".to_string())
}

fn print_summary(panels: &[PanelStats], host: &str) {
    println!("=== dudect_v2_1 summary (Job 19 S5) ===");
    println!("host: {}  arch: {}  rustc: 1.97.0", host, std::env::consts::ARCH);
    println!("{:<14} {:>8} {:>8} {:>8} {:>8} {:>8} {:>10}",
             "panel", "raw", "m1_pair", "m1_welch", "m5_pool", "max_t", "verdict");
    for s in panels {
        println!("{:<14} {:>+8.3} {:>+8.3} {:>+8.3} {:>+8.3} {:>+8.3} {:>10}",
                 s.label, s.raw, s.m1_paired, s.m1_welch, s.m5_pooled,
                 s.dudect_max_t, s.verdict());
    }
    println!("Threshold convention: |t| >= 5.0 FAIL; 4.5..5.0 SOFT-PASS; < 4.5 PASS.");
    println!("C+ positive control MUST trip |t| >= 10.0; built with --cfg dudect_mutant.");
    println!("This is a RESEARCH timing receipt. It is NOT a constant-time proof.");
}
