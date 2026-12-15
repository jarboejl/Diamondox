//! JAIC-SkewMLWR-768 V1 — Job 08 first pass (Carbon line, Grok coding seat, 2026-12-12).
//! Research baseline only. Not for the wallet. Not for the MILZ/PQ record.
//! Supersedes nothing: skew_mlwr_v1_honest_j07.rs stays byte-identical.
//!
//! JOB 08 (this file), instruments only:
//!   Golden transcript v3 (Ledger R4-01). The v2 recipe is unchanged and still checked.
//!   v3 adds single-bit negatives confined to one ciphertext byte: byte 544 on every
//!   round (bit 1), plus each of the 1,088 ciphertext bytes exactly once (bit 0,
//!   round r covers bytes r, r+200, ...). A compare that skips any one byte takes the
//!   accept path on the vector that differs only in that byte, so the transcript
//!   changes. Scheme domain strings are not modified. The only new sponge label is
//!   the transcript tag JAIC-SkewMLWR-768-V1-TRANSCRIPT-J08.
//!   Mutant cfgs (self-test builds only, never combined): mutant_m1, mutant_m2,
//!   mutant_m4, mutant_m7, mutant_m8, mutant_skip544.
//!
//! Job 07 header follows.
//! ========================================================================================
//! RESEARCH BASELINE ONLY. No deployment. Not for the wallet. Not for the MILZ/PQ record.
//! A STANDS verdict anywhere upstream means "worth continued cryptanalysis," never "deployable."
//! Supersedes nothing: the round-1 file skew_mlwr_v1_honest.rs (SHA-256 aacd61b7...0835) and the
//! Job 06 file skew_mlwr_v1_honest_j06.rs (SHA-256 39f464b6...c39b) stay in the record untouched.
//! This file is a new version of the Job 06 file.
//!
//! LABEL (Rook R2-R08 prescribed form)
//! -----------------------------------
//! Experimental structured-LWR KEM; parameter target ML-KEM-768 comparison; modeled generic
//! costs from Commission A; no category established; FO-style, proof pending.
//!
//! Governing security phrase (Ledger Q2): "ML-KEM-768 parity within model tolerance (-1.7 bits)."
//!
//!   * Parameters: n=768 (K=3 x 256), q=2^13, p=2^10, t=2^4, CBD eta=2 secrets. The arithmetic
//!     is written over a "skew" ring z=a+b*tau (tau^2=-1, tau*c=sigma(c)*tau); the skew multiply
//!     is an exact 2x2 block embedding over the commutative ring C=(Z/qZ)[x]/(x^128+1) (Rook
//!     B-R01). Non-commutativity is a representation, not a proven hardness firewall and not a
//!     dimension halving. No structural security credit is claimed. Structured attacks on this
//!     algebra are unpriced (Rook R2-R01, OPEN).
//!   * Modeled generic costs (Commission A, d4701a2c...; reported model outputs, NOT a security
//!     category, NOT certified): V1 primal beta 618 = 180.5 classical / 163.8 quantum-NIST Core-SVP
//!     exponents, against the ML-KEM-768 control beta 624 = 182.2 / 165.4. A's DFR figure for V1
//!     (2^-268.9) is a model output under an independence approximation. The rounding residual
//!     E = 8*round(y/8) - y is a deterministic function of (A, s), so "independent rounding noise"
//!     is a modeling approximation, not an exact property (Rook R2-R02).
//!   * Transform: FO-style implicit rejection, Kyber-style K = KDF(K', H(c)) with a rejection key
//!     R(z||c). In HHK 2017 notation this is the implicit-rejection variant (FO with a crossed-out
//!     bottom), not FO^bot, which is explicit rejection (Ledger N8). Proof pending: the mapping of
//!     this exact construction (pk hash, rejection hash then KDF, CT prehash, seeded coins) onto
//!     a theorem and its hypotheses is NOT established (Rook R2-R07). IND-CCA2 is not claimed.
//!
//! WIRE FORMAT AND TRANSCRIPT (corrects round-1 lines 38-39, Rook R2-R07)
//! ----------------------------------------------------------------------
//! Sizes and byte layout carry over from the author base skew_mlwr.rs (SHA-256 1b36ed02...):
//! PK 992 B = rho(32) || 3x2 polys x 128 coeffs x 10 bits; CT 1088 B = u (960 B) || v (128 B,
//! 2x128 coeffs x 4 bits). The ring algebra carries over. Transcript bytes do NOT carry over:
//! round 1 re-tagged every SHAKE domain to JAIC-SkewMLWR-768-V1-* and dropped the MSG-HEDGE hash,
//! so the base's KATs are not V1's KATs and no old-KAT equivalence is claimed. There is no
//! in-band version tag (Ledger N8). Base and V1 are not interoperable; sampled positive
//! transcript reproduced; no suite negotiation or authenticated failure established (Rook
//! R3-R04 wording; it replaces the Job 06 sentences on what a base/V1 mix-up does).
//! A suite/version tag is PROPOSED only (Job 06 return); not implemented (out of scope).
//! Neither Job 06 nor Job 07 changed a domain byte or the wire format. The round-1 positive
//! transcript DB47D55C...5011BD57 is reproduced below under its round-1 recipe; that is
//! sampled evidence for these vectors, not a proof that every output is unchanged.
//!
//! ZEROIZATION — WHAT THIS CODE WIPES AND WHAT IT DOES NOT (Rook R2-R04 / Ledger N5)
//! ---------------------------------------------------------------------------------
//! Wiped with write_volatile + compiler_fence (zero dependencies):
//!   - Every Shake256 instance, on Drop (RAII, added in Job 06). This covers the seeded SHAKE in
//!     sample_secret_vec (seed_s / r_coins absorbed; never wiped in round 1), every hash_domain
//!     sponge, and the KAT/transcript sponges. Shake256::wipe() is still called explicitly where
//!     round 1 called it.
//!   - keccak_f1600 working locals bc, row, t, tmp, d, at the end of every permutation call.
//!   - Multiplication intermediates: mul_64 wipes z0, z2, z1_raw, asum, bsum; poly_mul wipes
//!     z0, z2, z1_raw, asum, bsum, full, and its result temporary after copying it out.
//!     (mul_base_32's accumulator is its by-value return value; the caller wipes it as z0/z2/
//!     z1_raw. Its loop scalar ai is register-resident, see below.)
//!   - skew_mul: both poly_sigma outputs (sa2, sb2) and all four products.
//!   - Per-product temporaries `prod` in cpa_encrypt (both loops), keygen_derand and decaps.
//!   - cpa_encrypt: s_b, y_b, w_b, cv_a, cv_b.  keygen_derand: seed_s, s_a (local copy), z (local
//!     copy), y_a.  encaps_derand: m, g_out, kr, r_coins.  decaps: w_a, m_prime, g_out, kr_prime,
//!     r_coins, kr_reject, kr_final, and ct_expected (the m'-derived re-encryption; unwiped in
//!     round 1).  SecretKey: s_a and z on Drop.  RNG-failure paths wipe partial buffers.
//! NOT wiped, stated plainly:
//!   - Compiler-made copies. Poly and SkewElem derive Copy, and arrays/structs are returned by
//!     value (sample_secret_vec, skew_mul, poly_mul, poly_add/sub/sigma, round_q_to_p, the
//!     (PublicKey, SecretKey) tuple, keygen_rand's Result). Moves and by-value returns are
//!     memcpys whose source slots safe Rust cannot name, so they cannot be wiped from source.
//!     Removing Copy from secret types is a refactor of the algebra API, proposed, not done here.
//!   - Register contents and spills (Keccak lanes, the mul_base_32 accumulator, decoding scalars
//!     d_*, bit_*, fail_mask). Volatile stores reach memory slots, not registers.
//!   - The caller's own buffers (entropy passed to keygen_derand, m_in passed to encaps_derand,
//!     the returned shared secret). Wiping those is the caller's contract.
//!   - Unwind paths: a panic between allocation and the wipe skips the explicit wipes (the
//!     Drop-based ones still run on unwind). OS-level copies (swap, core dumps) are out of scope.
//! Evidence level: source-level only, plus the Drop-wipe self-tests in main. Assembly-level
//! survival was spot-checked on round-1 bytes by Grok/Idris/Ledger for the helpers only; it has
//! NOT been re-checked for this file's call paths.
//!
//! CHANGES vs round-1 skew_mlwr_v1_honest.rs (aacd61b7...), by finding:
//!   [R2-R04/N5] Zeroization scope as listed above; claims rewritten to match the code.
//!   [R2-R08/N3/Q5] Header and runtime labels replaced; lines 38-39 wire-format claim corrected.
//!   [N8] FO notation corrected (implicit rejection).
//!   [N1/REPAIRS 1] Self-test replaced: formula-based implicit-rejection oracle over all 8,704
//!           ciphertext bits on 3 keys, negative KAT vectors folded into a NEW golden transcript,
//!           Drop-wipe assertions for SecretKey and Shake256, SHAKE256 known-answer vectors from an
//!           independent implementation. The round-1 transcript is still printed for comparison.
//!   [R2-R03] `#[cfg(dudect)]` hook: building with --cfg dudect swaps main for the timing harness
//!           in dudect_v1_j06.rs, so the harness times THIS file's decaps. (Job 07 note: Ledger
//!           R3-01 showed the Job 06 harness had no demonstrated sensitivity at the compare call
//!           site; the Job 06 claim that it timed "the comparison call site" is withdrawn.)
//!
//! CHANGES vs skew_mlwr_v1_honest_j06.rs (39f464b6...), Job 07, by finding:
//!   [Rook R3-R04] Wire-format paragraph above: "fails safe ... changed no output" replaced by
//!           "not interoperable; sampled positive transcript reproduced; no suite negotiation or
//!           authenticated failure established". No domain byte, no wire-format change.
//!   [Ledger R3-01 / Rook R3-R01] Compare site made inspectable and instrumentable:
//!           ct_neq_mask is #[inline(never)] over fixed &[u8; CT_BYTES] arrays, so decaps makes
//!           exactly one call to it and the asm gate can read both bodies. Same arithmetic, same
//!           outputs (all three transcripts below are checked). Under --cfg dudect only, decaps
//!           times that one call in place through dudect::timed_site (the harness's call-site
//!           test) and reports the mismatch positions between ct and ct_expected to the harness
//!           (test-only instrumentation; replaces the duplicated decoder as the fixture proof).
//!           Under --cfg dudect --cfg dudect_mutant, the call site instead runs Ledger's M12
//!           early-exit compare (ct == ct_expected): the decaps-level positive control. Neither
//!           cfg is set in the self-test or FFI builds.
//!   [Ledger R3-02] Golden transcript v2: P7-class negative vectors (same-XOR byte pairs incl.
//!           bytes 0 and 1087, v-region low-bit pairs incl. a byte-1087-only pair, random 2-16-bit
//!           flips; 1,000 vectors) folded into a NEW transcript under its own tag. The Job 06
//!           golden 16197348...34BE is still computed under its own recipe and still checked.
//!   [Ledger N7] `#[cfg(ffi)]`: the V1 extern "C" shims (jaic_ffi_v1_j07.rs) per
//!           JAIC-FFI-ABI-CONTRACT_j07.md and jaic_skew_mlwr_v1_j07.h. Test-only
//!           `--cfg ffi_rng_fail` forces the OS CSPRNG read to fail, to exercise the -2 path.
//! History (round-1 changes vs the author base, unchanged): [B-R06] OS-CSPRNG message, fail
//! closed; derandomized entrypoints are KAT/CI-only under the ENTROPY CONTRACT. [B-R07] first
//! zeroization pass. [B-R01/B-R05] labeling.
//!
//! KAT DISCIPLINE: `main` runs deterministic vectors from a fixed master seed and prints (1) the
//! round-1 positive transcript, which must still read DB47D55C...5011BD57, (2) the Job 06 golden
//! transcript (600 negatives), which must still read 16197348...34BE, and (3) the Job 07 golden
//! transcript v2 (the same plus 1,000 P7-class negatives). Exit status is non-zero if any check
//! fails.
//!
//! Build: rustc -O skew_mlwr_v1_honest_j07.rs && ./skew_mlwr_v1_honest_j07   (tested: rustc 1.97.0)
//! Timing harness: see dudect_v1_j07.rs and DUDECT-SETTLING-PROTOCOL_j07.md.
//! C ABI: rustc -O --crate-type=staticlib --cfg ffi skew_mlwr_v1_honest_j07.rs -o libjaic_v1_j07.a

#![cfg_attr(ffi, allow(dead_code))]
use std::ptr::write_volatile;
use std::sync::atomic::{compiler_fence, Ordering};

// --- Parameter Set (768 total dimensions; parameter target: ML-KEM-768 comparison) ---
const N: usize = 128; // Subring degree; each SkewElem has 2*N = 256 coeffs
const K: usize = 3;   // Module rank (3 * 256 = 768 unfolded Z_q dimensions)

const Q_MASK: u16 = 0x1FFF; // q = 2^13 = 8192
const P_MASK: u16 = 0x03FF; // p = 2^10 = 1024
const T_MASK: u16 = 0x000F; // t = 2^4  = 16

pub const PK_VEC_BYTES: usize = (K * 2 * N * 10) / 8; // 960 bytes
pub const PK_BYTES: usize = 32 + PK_VEC_BYTES;        // 992 bytes
pub const CT_V_BYTES: usize = (2 * N * 4) / 8;        // 128 bytes
pub const CT_BYTES: usize = PK_VEC_BYTES + CT_V_BYTES;// 1088 bytes

// ============================================================================
// 0. Zeroization (B-R07, scope widened in Job 06) — volatile stores plus a compiler fence,
//    so the stores are not removed as dead. Source-level guarantee only; see header for what
//    is NOT wiped. No external crate (constraint: zero dependencies).
// ============================================================================
#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { write_volatile(b as *mut u8, 0u8); }
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u16(buf: &mut [u16]) {
    for w in buf.iter_mut() {
        unsafe { write_volatile(w as *mut u16, 0u16); }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_skew_vec(v: &mut [SkewElem; K]) {
    for k in 0..K {
        zeroize_u16(&mut v[k].a.0);
        zeroize_u16(&mut v[k].b.0);
    }
}

fn zeroize_skew(e: &mut SkewElem) {
    zeroize_u16(&mut e.a.0);
    zeroize_u16(&mut e.b.0);
}

#[inline(never)]
fn zeroize_u64(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        unsafe { write_volatile(w as *mut u64, 0u64); }
    }
    compiler_fence(Ordering::SeqCst);
}

// ============================================================================
// 1. FIPS-202 SHAKE-256 Sponge (bit-exact, zero external crates).
//    Sponge state is zeroized after secret absorbs (B-R07).
// ============================================================================
/// Keccak-f[1600]. Job 06 (R2-R04): the working locals (bc, row, d, t, tmp) are hoisted out
/// of the round loop and volatile-wiped before return, because the state is secret-bearing
/// whenever a secret has been absorbed. Output is bit-identical to round 1.
fn keccak_f1600(st: &mut [u64; 25]) {
    let mut lfsr: u8 = 0x01;
    let mut bc = [0u64; 5];
    let mut row = [0u64; 5];
    let mut scal = [0u64; 3]; // [d, t, tmp]
    for _ in 0..24 {
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            scal[0] = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= scal[0];
            }
        }
        scal[1] = st[1];
        let (mut x, mut y) = (1usize, 0usize);
        for i in 0..24 {
            let (nx, ny) = (y, (2 * x + 3 * y) % 5);
            let idx = nx + 5 * ny;
            let rot = (((i + 1) * (i + 2)) / 2) as u32 % 64;
            scal[2] = st[idx];
            st[idx] = scal[1].rotate_left(rot);
            scal[1] = scal[2];
            x = nx;
            y = ny;
        }
        for j in (0..25).step_by(5) {
            row = [st[j], st[j + 1], st[j + 2], st[j + 3], st[j + 4]];
            for i in 0..5 {
                st[j + i] = row[i] ^ ((!row[(i + 1) % 5]) & row[(i + 2) % 5]);
            }
        }
        let mut rc = 0u64;
        for bit_pos in 0..7 {
            let b = (lfsr & 1) as u64;
            lfsr = if (lfsr & 0x80) != 0 {
                lfsr.wrapping_shl(1) ^ 0x71
            } else {
                lfsr.wrapping_shl(1)
            };
            rc ^= b << ((1 << bit_pos) - 1);
        }
        st[0] ^= rc;
    }
    zeroize_u64(&mut bc);
    zeroize_u64(&mut row);
    zeroize_u64(&mut scal);
}

struct Shake256 {
    st: [u64; 25],
    pos: usize,
    squeezing: bool,
}

impl Shake256 {
    fn new() -> Self {
        Self { st: [0u64; 25], pos: 0, squeezing: false }
    }
    fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            self.st[self.pos / 8] ^= (b as u64) << ((self.pos % 8) * 8);
            self.pos += 1;
            if self.pos == 136 {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
        }
    }
    fn finalize(&mut self) {
        self.st[self.pos / 8] ^= 0x1Fu64 << ((self.pos % 8) * 8);
        self.st[135 / 8] ^= 0x80u64 << ((135 % 8) * 8);
        keccak_f1600(&mut self.st);
        self.pos = 0;
        self.squeezing = true;
    }
    fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.finalize();
        }
        for byte in out.iter_mut() {
            if self.pos == 136 {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            *byte = ((self.st[self.pos / 8] >> ((self.pos % 8) * 8)) & 0xFF) as u8;
            self.pos += 1;
        }
    }
    /// Wipe sponge state (B-R07: SHAKE state is secret-bearing after secret absorbs).
    fn wipe(&mut self) {
        for w in self.st.iter_mut() {
            unsafe { write_volatile(w as *mut u64, 0u64); }
        }
        compiler_fence(Ordering::SeqCst);
        self.pos = 0;
        self.squeezing = false;
    }
}

/// Job 06 (R2-R04 / N5): RAII wipe. Every sponge is wiped when it leaves scope, including the
/// seeded SHAKE in sample_secret_vec that round 1 never wiped, and on unwind.
impl Drop for Shake256 {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Domain-separated hash. `secret` = true wipes the sponge right after squeeze; since Job 06
/// the sponge is also wiped on Drop either way, so `secret` is belt-and-braces only.
fn hash_domain(tag: &[u8], parts: &[&[u8]], out: &mut [u8], secret: bool) {
    let mut xof = Shake256::new();
    xof.absorb(tag);
    for p in parts {
        xof.absorb(p);
    }
    xof.squeeze(out);
    if secret {
        xof.wipe();
    }
}

// ============================================================================
// 2. Ring algebra (byte-identical to validated base). The skew multiply is an
//    exact 2x2 embedding over the commutative ring C (Rook B-R01).
// ============================================================================
#[derive(Clone, Copy)]
struct Poly([u16; N]);

#[derive(Clone, Copy)]
struct SkewElem {
    a: Poly,
    b: Poly,
}

impl Poly {
    const fn zero() -> Self { Self([0u16; N]) }
}
impl SkewElem {
    const fn zero() -> Self { Self { a: Poly::zero(), b: Poly::zero() } }
}

#[inline(always)]
fn poly_add(x: &Poly, y: &Poly) -> Poly {
    let mut r = [0u16; N];
    for i in 0..N { r[i] = x.0[i].wrapping_add(y.0[i]) & Q_MASK; }
    Poly(r)
}
#[inline(always)]
fn poly_sub(x: &Poly, y: &Poly) -> Poly {
    let mut r = [0u16; N];
    for i in 0..N { r[i] = x.0[i].wrapping_sub(y.0[i]) & Q_MASK; }
    Poly(r)
}
/// sigma(f)(X) = f(-X^{N-1}) mod (X^N+1).
#[inline(always)]
fn poly_sigma(f: &Poly) -> Poly {
    let mut r = [0u16; N];
    r[0] = f.0[0] & Q_MASK;
    for i in 1..N { r[i] = f.0[N - i].wrapping_neg() & Q_MASK; }
    Poly(r)
}
#[inline(always)]
fn mul_base_32(a: &[u16], b: &[u16]) -> [u16; 64] {
    let mut c = [0u16; 64];
    for i in 0..32 {
        let ai = a[i];
        for j in 0..32 { c[i + j] = c[i + j].wrapping_add(ai.wrapping_mul(b[j])); }
    }
    c
}
fn mul_64(a: &[u16], b: &[u16]) -> [u16; 128] {
    let (a0, a1) = (&a[0..32], &a[32..64]);
    let (b0, b1) = (&b[0..32], &b[32..64]);
    let mut z0 = mul_base_32(a0, b0);
    let mut z2 = mul_base_32(a1, b1);
    let mut asum = [0u16; 32];
    let mut bsum = [0u16; 32];
    for i in 0..32 { asum[i] = a0[i].wrapping_add(a1[i]); bsum[i] = b0[i].wrapping_add(b1[i]); }
    let mut z1_raw = mul_base_32(&asum, &bsum);
    let mut out = [0u16; 128];
    for i in 0..64 {
        let z1 = z1_raw[i].wrapping_sub(z0[i]).wrapping_sub(z2[i]);
        out[i] = out[i].wrapping_add(z0[i]);
        out[i + 32] = out[i + 32].wrapping_add(z1);
        out[i + 64] = out[i + 64].wrapping_add(z2[i]);
    }
    // Job 06 (R2-R04): wipe multiplication intermediates (secret-bearing when an operand is).
    zeroize_u16(&mut z0);
    zeroize_u16(&mut z2);
    zeroize_u16(&mut z1_raw);
    zeroize_u16(&mut asum);
    zeroize_u16(&mut bsum);
    out
}
fn poly_mul(a: &Poly, b: &Poly) -> Poly {
    let (a0, a1) = (&a.0[0..64], &a.0[64..128]);
    let (b0, b1) = (&b.0[0..64], &b.0[64..128]);
    let mut z0 = mul_64(a0, b0);
    let mut z2 = mul_64(a1, b1);
    let mut asum = [0u16; 64];
    let mut bsum = [0u16; 64];
    for i in 0..64 { asum[i] = a0[i].wrapping_add(a1[i]); bsum[i] = b0[i].wrapping_add(b1[i]); }
    let mut z1_raw = mul_64(&asum, &bsum);
    let mut full = [0u16; 256];
    for i in 0..128 {
        let z1 = z1_raw[i].wrapping_sub(z0[i]).wrapping_sub(z2[i]);
        full[i] = full[i].wrapping_add(z0[i]);
        full[i + 64] = full[i + 64].wrapping_add(z1);
        full[i + 128] = full[i + 128].wrapping_add(z2[i]);
    }
    let mut res = [0u16; N];
    for i in 0..N { res[i] = full[i].wrapping_sub(full[i + N]) & Q_MASK; }
    let out = Poly(res);
    // Job 06 (R2-R04): wipe multiplication intermediates and the result temporary.
    zeroize_u16(&mut z0);
    zeroize_u16(&mut z2);
    zeroize_u16(&mut z1_raw);
    zeroize_u16(&mut asum);
    zeroize_u16(&mut bsum);
    zeroize_u16(&mut full);
    zeroize_u16(&mut res);
    out
}
#[inline(always)]
fn skew_add(x: &SkewElem, y: &SkewElem) -> SkewElem {
    SkewElem { a: poly_add(&x.a, &y.a), b: poly_add(&x.b, &y.b) }
}
/// (a1+b1 tau)(a2+b2 tau) = (a1 a2 - b1 sigma(b2)) + (a1 b2 + b1 sigma(a2)) tau
/// Job 06 (R2-R04): the sigma images and the four products are wiped before return.
fn skew_mul(x: &SkewElem, y: &SkewElem) -> SkewElem {
    let mut sb2 = poly_sigma(&y.b);
    let mut sa2 = poly_sigma(&y.a);
    let mut a1_a2 = poly_mul(&x.a, &y.a);
    let mut b1_sb2 = poly_mul(&x.b, &sb2);
    let mut a1_b2 = poly_mul(&x.a, &y.b);
    let mut b1_sa2 = poly_mul(&x.b, &sa2);
    let out = SkewElem { a: poly_sub(&a1_a2, &b1_sb2), b: poly_add(&a1_b2, &b1_sa2) };
    zeroize_u16(&mut sb2.0);
    zeroize_u16(&mut sa2.0);
    zeroize_u16(&mut a1_a2.0);
    zeroize_u16(&mut b1_sb2.0);
    zeroize_u16(&mut a1_b2.0);
    zeroize_u16(&mut b1_sa2.0);
    out
}

// ============================================================================
// 3. Sampling & bit-packing (byte-identical to validated base).
// ============================================================================
fn expand_matrix_a(rho: &[u8; 32]) -> [[SkewElem; K]; K] {
    let mut mat = [[SkewElem::zero(); K]; K];
    let mut buf = [0u8; 2 * N * 2];
    for i in 0..K {
        for j in 0..K {
            let mut xof = Shake256::new();
            xof.absorb(b"JAIC-SkewMLWR-768-V1-MAT");
            xof.absorb(rho);
            xof.absorb(&[i as u8, j as u8]);
            xof.squeeze(&mut buf);
            for c in 0..N {
                let w_a = u16::from_le_bytes([buf[2 * c], buf[2 * c + 1]]);
                let w_b = u16::from_le_bytes([buf[256 + 2 * c], buf[256 + 2 * c + 1]]);
                mat[i][j].a.0[c] = w_a & Q_MASK;
                mat[i][j].b.0[c] = w_b & Q_MASK;
            }
        }
    }
    mat // public: rho is public, no secret material here
}

/// Constant-time CBD_2 secret in {-2..2} mod q. SECRET — caller zeroizes the returned vector.
fn sample_secret_vec(seed: &[u8; 32], domain: u8) -> [SkewElem; K] {
    let mut s = [SkewElem::zero(); K];
    let mut buf = [0u8; 128];
    for i in 0..K {
        let mut xof = Shake256::new();
        xof.absorb(b"JAIC-SkewMLWR-768-V1-CBD2");
        xof.absorb(seed);
        xof.absorb(&[domain, i as u8]);
        xof.squeeze(&mut buf);
        // Job 06 (R2-R04 / N5): the sponge absorbed the secret seed. Wipe it now (Drop also
        // wipes it at the end of this iteration).
        xof.wipe();
        for c in 0..(N / 2) {
            let byte_a = buf[c];
            let a0 = ((byte_a & 1) + ((byte_a >> 1) & 1)) as u16;
            let b0 = (((byte_a >> 2) & 1) + ((byte_a >> 3) & 1)) as u16;
            let a1 = (((byte_a >> 4) & 1) + ((byte_a >> 5) & 1)) as u16;
            let b1 = (((byte_a >> 6) & 1) + ((byte_a >> 7) & 1)) as u16;
            s[i].a.0[2 * c] = a0.wrapping_sub(b0) & Q_MASK;
            s[i].a.0[2 * c + 1] = a1.wrapping_sub(b1) & Q_MASK;
            let byte_b = buf[64 + c];
            let a2 = ((byte_b & 1) + ((byte_b >> 1) & 1)) as u16;
            let b2 = (((byte_b >> 2) & 1) + ((byte_b >> 3) & 1)) as u16;
            let a3 = (((byte_b >> 4) & 1) + ((byte_b >> 5) & 1)) as u16;
            let b3 = (((byte_b >> 6) & 1) + ((byte_b >> 7) & 1)) as u16;
            s[i].b.0[2 * c] = a2.wrapping_sub(b2) & Q_MASK;
            s[i].b.0[2 * c + 1] = a3.wrapping_sub(b3) & Q_MASK;
        }
    }
    zeroize_bytes(&mut buf);
    s
}

fn round_q_to_p(v: &[SkewElem; K]) -> [SkewElem; K] {
    let mut out = [SkewElem::zero(); K];
    for k in 0..K {
        for i in 0..N {
            out[k].a.0[i] = (v[k].a.0[i].wrapping_add(4) >> 3) & P_MASK;
            out[k].b.0[i] = (v[k].b.0[i].wrapping_add(4) >> 3) & P_MASK;
        }
    }
    out
}
fn lift_p_to_q(v: &[SkewElem; K]) -> [SkewElem; K] {
    let mut out = [SkewElem::zero(); K];
    for k in 0..K {
        for i in 0..N {
            out[k].a.0[i] = (v[k].a.0[i] << 3) & Q_MASK;
            out[k].b.0[i] = (v[k].b.0[i] << 3) & Q_MASK;
        }
    }
    out
}
fn pack_poly10(p: &Poly, out: &mut [u8]) {
    for i in 0..(N / 4) {
        let w = ((p.0[4 * i] & P_MASK) as u64)
            | (((p.0[4 * i + 1] & P_MASK) as u64) << 10)
            | (((p.0[4 * i + 2] & P_MASK) as u64) << 20)
            | (((p.0[4 * i + 3] & P_MASK) as u64) << 30);
        for b in 0..5 { out[5 * i + b] = ((w >> (8 * b)) & 0xFF) as u8; }
    }
}
fn unpack_poly10(inp: &[u8]) -> Poly {
    let mut p = [0u16; N];
    for i in 0..(N / 4) {
        let w = (inp[5 * i] as u64)
            | ((inp[5 * i + 1] as u64) << 8)
            | ((inp[5 * i + 2] as u64) << 16)
            | ((inp[5 * i + 3] as u64) << 24)
            | ((inp[5 * i + 4] as u64) << 32);
        p[4 * i] = (w & 0x3FF) as u16;
        p[4 * i + 1] = ((w >> 10) & 0x3FF) as u16;
        p[4 * i + 2] = ((w >> 20) & 0x3FF) as u16;
        p[4 * i + 3] = ((w >> 30) & 0x3FF) as u16;
    }
    Poly(p)
}
fn pack_vec10(v: &[SkewElem; K], out: &mut [u8]) {
    for k in 0..K {
        pack_poly10(&v[k].a, &mut out[k * 320..k * 320 + 160]);
        pack_poly10(&v[k].b, &mut out[k * 320 + 160..(k + 1) * 320]);
    }
}
fn unpack_vec10(inp: &[u8]) -> [SkewElem; K] {
    let mut v = [SkewElem::zero(); K];
    for k in 0..K {
        v[k].a = unpack_poly10(&inp[k * 320..k * 320 + 160]);
        v[k].b = unpack_poly10(&inp[k * 320 + 160..(k + 1) * 320]);
    }
    v
}

// ============================================================================
// 4. FO-style KEM, implicit rejection (HHK implicit-rejection variant; NOT FO^bot, Ledger N8).
//    Proof pending; IND-CCA2 is not claimed.
// ============================================================================
pub struct PublicKey(pub [u8; PK_BYTES]);
pub struct Ciphertext(pub [u8; CT_BYTES]);

pub struct SecretKey {
    s_a: [SkewElem; K],
    pk: [u8; PK_BYTES],
    pk_hash: [u8; 32],
    z: [u8; 32],
}

/// B-R07: secret key material wiped when the SecretKey leaves scope.
impl Drop for SecretKey {
    fn drop(&mut self) {
        // mutant_m4: Drop wipes nothing. Self-test must fail the wipe check.
        // Clean builds wipe, same as j07.
        if !cfg!(mutant_m4) {
            zeroize_skew_vec(&mut self.s_a);
            zeroize_bytes(&mut self.z);
        }
    }
}

/// Branch-free ciphertext compare: 0x00 if equal, 0xFF otherwise. Same arithmetic as Job 07
/// unless a self-test mutant cfg is set (Job 08 mutant table; not a production change).
#[inline(never)]
fn ct_neq_mask(a: &[u8; CT_BYTES], b: &[u8; CT_BYTES]) -> u8 {
    // M7: XOR accumulator. Two equal byte-XORs cancel, so a same-XOR pair compares equal.
    if cfg!(mutant_m7) {
        let mut x: u8 = 0;
        for i in 0..CT_BYTES {
            x ^= a[i] ^ b[i];
        }
        return if x == 0 { 0x00 } else { 0xFF };
    }
    let mut diff: u16 = 0;
    // M1: u-region only. M8: skip the last byte. R4M5: skip byte 544.
    let limit = if cfg!(mutant_m1) {
        PK_VEC_BYTES
    } else if cfg!(mutant_m8) {
        CT_BYTES - 1
    } else {
        CT_BYTES
    };
    for i in 0..limit {
        if cfg!(mutant_skip544) && i == 544 {
            continue;
        }
        diff |= (a[i] ^ b[i]) as u16;
    }
    !(((diff.wrapping_sub(1)) >> 8) as u8)
}

/// Deterministic CPA encryption. `msg` and `coins` are SECRET; caller zeroizes.
fn cpa_encrypt(rho_a: &[u8; 32], b_a: &[SkewElem; K], msg: &[u8; 32], coins: &[u8; 32]) -> [u8; CT_BYTES] {
    let mat_a = expand_matrix_a(rho_a);
    let mut s_b = sample_secret_vec(coins, 0xB0);

    let mut y_b = [SkewElem::zero(); K];
    for j in 0..K {
        for i in 0..K {
            let mut prod = skew_mul(&s_b[i], &mat_a[i][j]);
            y_b[j] = skew_add(&y_b[j], &prod);
            zeroize_skew(&mut prod);
        }
    }
    let u = round_q_to_p(&y_b);

    let b_a_hat = lift_p_to_q(b_a);
    let mut w_b = SkewElem::zero();
    for i in 0..K {
        let mut prod = skew_mul(&s_b[i], &b_a_hat[i]);
        w_b = skew_add(&w_b, &prod);
        zeroize_skew(&mut prod);
    }

    let mut ct = [0u8; CT_BYTES];
    pack_vec10(&u, &mut ct[0..PK_VEC_BYTES]);

    let mut cv_a = [0u16; N];
    let mut cv_b = [0u16; N];
    for i in 0..N {
        let bit_a = ((msg[i / 8] >> (i % 8)) & 1) as u16;
        cv_a[i] = (w_b.a.0[i].wrapping_add(bit_a << 12).wrapping_add(256) >> 9) & T_MASK;
        let bit_b = ((msg[16 + i / 8] >> (i % 8)) & 1) as u16;
        cv_b[i] = (w_b.b.0[i].wrapping_add(bit_b << 12).wrapping_add(256) >> 9) & T_MASK;
    }
    for i in 0..(N / 2) {
        ct[PK_VEC_BYTES + i] = (cv_a[2 * i] as u8) | ((cv_a[2 * i + 1] as u8) << 4);
        ct[PK_VEC_BYTES + 64 + i] = (cv_b[2 * i] as u8) | ((cv_b[2 * i + 1] as u8) << 4);
    }
    // B-R07: wipe secret intermediates (ephemeral secret, shared element, decoded bits).
    zeroize_skew_vec(&mut s_b);
    zeroize_skew(&mut w_b);
    for j in 0..K { zeroize_skew(&mut y_b[j]); }
    zeroize_u16(&mut cv_a);
    zeroize_u16(&mut cv_b);
    ct
}

/// Derandomized keygen (KAT/CI). `entropy` = rho(32) || seed_s(32) || z(32).
/// ENTROPY CONTRACT: in any non-test use, `entropy` MUST be 96 bytes of fresh,
/// unpredictable, single-use CSPRNG output. seed_s and z are long-term secrets.
pub fn keygen_derand(entropy: &[u8; 96]) -> (PublicKey, SecretKey) {
    let mut rho_a = [0u8; 32];
    let mut seed_s = [0u8; 32];
    let mut z = [0u8; 32];
    rho_a.copy_from_slice(&entropy[0..32]);
    seed_s.copy_from_slice(&entropy[32..64]);
    z.copy_from_slice(&entropy[64..96]);

    let mat_a = expand_matrix_a(&rho_a);
    let mut s_a = sample_secret_vec(&seed_s, 0xA0);

    let mut y_a = [SkewElem::zero(); K];
    for i in 0..K {
        for j in 0..K {
            let mut prod = skew_mul(&mat_a[i][j], &s_a[j]);
            y_a[i] = skew_add(&y_a[i], &prod);
            zeroize_skew(&mut prod);
        }
    }
    let b_a = round_q_to_p(&y_a);

    let mut pk_bytes = [0u8; PK_BYTES];
    pk_bytes[0..32].copy_from_slice(&rho_a);
    pack_vec10(&b_a, &mut pk_bytes[32..PK_BYTES]);

    let mut pk_hash = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-PK-HASH", &[&pk_bytes], &mut pk_hash, false);

    // s_a and z are COPIED into SecretKey (wiped on Drop); then the local copies are wiped.
    // Job 06: round 1 made an extra named copy (s_a_moved) that was never wiped; removed.
    let sk = SecretKey { s_a, pk: pk_bytes, pk_hash, z };
    zeroize_skew_vec(&mut s_a);
    zeroize_bytes(&mut seed_s);
    for i in 0..K { zeroize_skew(&mut y_a[i]); }
    zeroize_bytes(&mut z);
    (PublicKey(pk_bytes), sk)
}

/// Randomized keygen — reads the OS CSPRNG, FAILS CLOSED (B-R06).
pub fn keygen_rand() -> Result<(PublicKey, SecretKey), ()> {
    let mut entropy = [0u8; 96];
    if !os_random(&mut entropy) {
        zeroize_bytes(&mut entropy);
        return Err(());
    }
    let kp = keygen_derand(&entropy);
    zeroize_bytes(&mut entropy);
    Ok(kp)
}

/// Derandomized encaps (KAT/CI). `m` is the 32-byte message randomness used directly
/// as the FO seed. ENTROPY CONTRACT: in any non-test use `m` MUST be fresh, unpredictable,
/// single-use. Reusing `m` under one pk REPRODUCES ct/ss (FO determinism, by design) — this
/// is NOT a weakness of the scheme but a contract on the caller.
pub fn encaps_derand(pk: &PublicKey, m_in: &[u8; 32]) -> (Ciphertext, [u8; 32]) {
    let mut rho_a = [0u8; 32];
    rho_a.copy_from_slice(&pk.0[0..32]);
    let b_a = unpack_vec10(&pk.0[32..PK_BYTES]);

    let mut pk_hash = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-PK-HASH", &[&pk.0], &mut pk_hash, false);

    let mut m = [0u8; 32];
    m.copy_from_slice(m_in);

    let mut g_out = [0u8; 64];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-G", &[&m, &pk_hash], &mut g_out, true);
    let mut kr = [0u8; 32];
    let mut r_coins = [0u8; 32];
    kr.copy_from_slice(&g_out[0..32]);
    r_coins.copy_from_slice(&g_out[32..64]);

    let ct_bytes = cpa_encrypt(&rho_a, &b_a, &m, &r_coins);

    let mut ct_hash = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-CT-HASH", &[&ct_bytes], &mut ct_hash, false);

    let mut ss = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-KDF", &[&kr, &ct_hash], &mut ss, true);

    // B-R07: wipe FO secrets.
    zeroize_bytes(&mut m);
    zeroize_bytes(&mut g_out);
    zeroize_bytes(&mut kr);
    zeroize_bytes(&mut r_coins);
    (Ciphertext(ct_bytes), ss)
}

/// Randomized encaps — samples the message m from the OS CSPRNG, FAILS CLOSED (B-R06).
pub fn encaps(pk: &PublicKey) -> Result<(Ciphertext, [u8; 32]), ()> {
    let mut m = [0u8; 32];
    if !os_random(&mut m) {
        zeroize_bytes(&mut m);
        return Err(());
    }
    let out = encaps_derand(pk, &m);
    zeroize_bytes(&mut m);
    Ok(out)
}

pub fn decaps(sk: &SecretKey, ct: &Ciphertext) -> [u8; 32] {
    let u = unpack_vec10(&ct.0[0..PK_VEC_BYTES]);
    let u_hat = lift_p_to_q(&u);

    let mut w_a = SkewElem::zero();
    for j in 0..K {
        let mut prod = skew_mul(&u_hat[j], &sk.s_a[j]);
        w_a = skew_add(&w_a, &prod);
        zeroize_skew(&mut prod);
    }

    let mut m_prime = [0u8; 32];
    for i in 0..(N / 2) {
        let byte_a = ct.0[PK_VEC_BYTES + i];
        let c_a0 = ((byte_a & 0x0F) as u16) << 9;
        let c_a1 = (((byte_a >> 4) & 0x0F) as u16) << 9;
        let d_a0 = c_a0.wrapping_sub(w_a.a.0[2 * i]) & Q_MASK;
        let d_a1 = c_a1.wrapping_sub(w_a.a.0[2 * i + 1]) & Q_MASK;
        let bit_a0 = ((d_a0.wrapping_add(2048)) >> 12) & 1;
        let bit_a1 = ((d_a1.wrapping_add(2048)) >> 12) & 1;
        m_prime[(2 * i) / 8] |= (bit_a0 as u8) << ((2 * i) % 8);
        m_prime[(2 * i + 1) / 8] |= (bit_a1 as u8) << ((2 * i + 1) % 8);

        let byte_b = ct.0[PK_VEC_BYTES + 64 + i];
        let c_b0 = ((byte_b & 0x0F) as u16) << 9;
        let c_b1 = (((byte_b >> 4) & 0x0F) as u16) << 9;
        let d_b0 = c_b0.wrapping_sub(w_a.b.0[2 * i]) & Q_MASK;
        let d_b1 = c_b1.wrapping_sub(w_a.b.0[2 * i + 1]) & Q_MASK;
        let bit_b0 = ((d_b0.wrapping_add(2048)) >> 12) & 1;
        let bit_b1 = ((d_b1.wrapping_add(2048)) >> 12) & 1;
        m_prime[16 + (2 * i) / 8] |= (bit_b0 as u8) << ((2 * i) % 8);
        m_prime[16 + (2 * i + 1) / 8] |= (bit_b1 as u8) << ((2 * i + 1) % 8);
    }

    let mut g_out = [0u8; 64];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-G", &[&m_prime, &sk.pk_hash], &mut g_out, true);
    let mut kr_prime = [0u8; 32];
    let mut r_coins = [0u8; 32];
    kr_prime.copy_from_slice(&g_out[0..32]);
    r_coins.copy_from_slice(&g_out[32..64]);

    let mut rho_a = [0u8; 32];
    rho_a.copy_from_slice(&sk.pk[0..32]);
    let b_a = unpack_vec10(&sk.pk[32..PK_BYTES]);
    let mut ct_expected = cpa_encrypt(&rho_a, &b_a, &m_prime, &r_coins);

    // Compare site. Production, self-test and FFI builds: one branch-free call.
    #[cfg(not(dudect))]
    let fail_mask = {
        let m = ct_neq_mask(&ct.0, &ct_expected);
        // M2: implicit rejection removed. The re-encrypted key is always returned.
        if cfg!(mutant_m2) { 0x00 } else { m }
    };
    // Job 07, --cfg dudect only: test-only instrumentation. observe_site reports WHERE ct and
    // ct_expected differ (positions only, outside any timed region); timed_site times this one
    // call in place, with the real operands, for the harness's call-site test (T5).
    #[cfg(all(dudect, not(dudect_mutant)))]
    let fail_mask = {
        dudect::observe_site(&ct.0, &ct_expected);
        dudect::timed_site(|| ct_neq_mask(&ct.0, &ct_expected))
    };
    // --cfg dudect --cfg dudect_mutant: Ledger's M12 early-exit compare AT THIS CALL SITE. This is
    // the decaps-level positive control; the harness must flag it, or a run is void.
    #[cfg(all(dudect, dudect_mutant))]
    let fail_mask = {
        dudect::observe_site(&ct.0, &ct_expected);
        dudect::timed_site(|| if ct.0[..] == ct_expected[..] { 0x00u8 } else { 0xFFu8 })
    };
    let mut kr_reject = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-REJECT", &[&sk.z, &ct.0], &mut kr_reject, true);

    let mut kr_final = [0u8; 32];
    for i in 0..32 {
        kr_final[i] = (kr_prime[i] & !fail_mask) | (kr_reject[i] & fail_mask);
    }

    let mut ct_hash = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-CT-HASH", &[&ct.0], &mut ct_hash, false);

    let mut ss = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-KDF", &[&kr_final, &ct_hash], &mut ss, true);

    // B-R07 + Job 06: wipe the secret-bearing locals named in the header (ct_expected added).
    zeroize_skew(&mut w_a);
    zeroize_bytes(&mut ct_expected);
    zeroize_bytes(&mut m_prime);
    zeroize_bytes(&mut g_out);
    zeroize_bytes(&mut kr_prime);
    zeroize_bytes(&mut r_coins);
    zeroize_bytes(&mut kr_reject);
    zeroize_bytes(&mut kr_final);
    ss
}

/// Job 12 (W1): decaps with a skip-one-byte omission mutant injected at the compare
/// site. Test-only; production decaps above is untouched. Used by the per-byte witness
/// verification: a witness for byte i must make THIS function return the honest ss
/// while production decaps returns the formula rejection value.
#[cfg(not(any(dudect, ffi)))]
fn decaps_fi(sk: &SecretKey, ct: &Ciphertext, skip: usize) -> [u8; 32] {
    let u = unpack_vec10(&ct.0[0..PK_VEC_BYTES]);
    let u_hat = lift_p_to_q(&u);

    let mut w_a = SkewElem::zero();
    for j in 0..K {
        let mut prod = skew_mul(&u_hat[j], &sk.s_a[j]);
        w_a = skew_add(&w_a, &prod);
        zeroize_skew(&mut prod);
    }

    let mut m_prime = [0u8; 32];
    for i in 0..(N / 2) {
        let byte_a = ct.0[PK_VEC_BYTES + i];
        let c_a0 = ((byte_a & 0x0F) as u16) << 9;
        let c_a1 = (((byte_a >> 4) & 0x0F) as u16) << 9;
        let d_a0 = c_a0.wrapping_sub(w_a.a.0[2 * i]) & Q_MASK;
        let d_a1 = c_a1.wrapping_sub(w_a.a.0[2 * i + 1]) & Q_MASK;
        let bit_a0 = ((d_a0.wrapping_add(2048)) >> 12) & 1;
        let bit_a1 = ((d_a1.wrapping_add(2048)) >> 12) & 1;
        m_prime[(2 * i) / 8] |= (bit_a0 as u8) << ((2 * i) % 8);
        m_prime[(2 * i + 1) / 8] |= (bit_a1 as u8) << ((2 * i + 1) % 8);

        let byte_b = ct.0[PK_VEC_BYTES + 64 + i];
        let c_b0 = ((byte_b & 0x0F) as u16) << 9;
        let c_b1 = (((byte_b >> 4) & 0x0F) as u16) << 9;
        let d_b0 = c_b0.wrapping_sub(w_a.b.0[2 * i]) & Q_MASK;
        let d_b1 = c_b1.wrapping_sub(w_a.b.0[2 * i + 1]) & Q_MASK;
        let bit_b0 = ((d_b0.wrapping_add(2048)) >> 12) & 1;
        let bit_b1 = ((d_b1.wrapping_add(2048)) >> 12) & 1;
        m_prime[16 + (2 * i) / 8] |= (bit_b0 as u8) << ((2 * i) % 8);
        m_prime[16 + (2 * i + 1) / 8] |= (bit_b1 as u8) << ((2 * i + 1) % 8);
    }

    let mut g_out = [0u8; 64];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-G", &[&m_prime, &sk.pk_hash], &mut g_out, true);
    let mut kr_prime = [0u8; 32];
    let mut r_coins = [0u8; 32];
    kr_prime.copy_from_slice(&g_out[0..32]);
    r_coins.copy_from_slice(&g_out[32..64]);

    let mut rho_a = [0u8; 32];
    rho_a.copy_from_slice(&sk.pk[0..32]);
    let b_a = unpack_vec10(&sk.pk[32..PK_BYTES]);
    let mut ct_expected = cpa_encrypt(&rho_a, &b_a, &m_prime, &r_coins);

    // Job 12 (W1) fault injection: branch-free compare that OMITS byte `skip`
    // (a skip-one-byte omission mutant of ct_neq_mask, runtime-injected equivalent;
    // cross-validated against compiled mutants — see the W1 block in main).
    let fail_mask = {
        let mut diff: u16 = 0;
        for i in 0..CT_BYTES {
            if i != skip { diff |= (ct.0[i] ^ ct_expected[i]) as u16; }
        }
        !(((diff.wrapping_sub(1)) >> 8) as u8)
    };
    let mut kr_reject = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-REJECT", &[&sk.z, &ct.0], &mut kr_reject, true);

    let mut kr_final = [0u8; 32];
    for i in 0..32 {
        kr_final[i] = (kr_prime[i] & !fail_mask) | (kr_reject[i] & fail_mask);
    }

    let mut ct_hash = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-CT-HASH", &[&ct.0], &mut ct_hash, false);

    let mut ss = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-KDF", &[&kr_final, &ct_hash], &mut ss, true);

    // B-R07 + Job 06: wipe the secret-bearing locals named in the header (ct_expected added).
    zeroize_skew(&mut w_a);
    zeroize_bytes(&mut ct_expected);
    zeroize_bytes(&mut m_prime);
    zeroize_bytes(&mut g_out);
    zeroize_bytes(&mut kr_prime);
    zeroize_bytes(&mut r_coins);
    zeroize_bytes(&mut kr_reject);
    zeroize_bytes(&mut kr_final);
    ss
}
// ============================================================================
// 5. OS CSPRNG (fail-closed). Non-/dev/urandom platforms return false (B-R06).
// ============================================================================
fn os_random(buf: &mut [u8]) -> bool {
    // Job 07: test-only cfg to exercise the FFI -2 (fail-closed) path. Never set in a release.
    if cfg!(ffi_rng_fail) {
        return false;
    }
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        return f.read_exact(buf).is_ok();
    }
    false
}

// ============================================================================
// 6. KAT transcripts + self-tests (Job 06: Ledger N1 / REPAIRS 1). Deterministic.
//    Exit status is non-zero if any check fails, so a mutant cannot print green.
// ============================================================================
#[cfg(not(any(dudect, ffi)))]
const KAT_ROUNDS: usize = 200;
#[cfg(not(any(dudect, ffi)))]
const SWEEP_KEYS: usize = 3; // exhaustive single-bit sweep on rounds 0..3 (3 x 8,704 flips)
#[cfg(not(any(dudect, ffi)))]
const CT_BITS: usize = CT_BYTES * 8; // 8,704
/// Round-1 positive transcript (round-1 recipe). Job 06 must still reproduce it exactly.
#[cfg(not(any(dudect, ffi)))]
const LEGACY_TRANSCRIPT: &str = "DB47D55C26EA4608ABE1E74DE92DEB04E9A8FAE82D3DE24584016A8A5011BD57";
/// Job 06 golden transcript (positives + negative vectors), embedded from the first clean run
/// (rustc 1.97.0, x86_64). The binary now self-checks against it.
#[cfg(not(any(dudect, ffi)))]
const GOLDEN_J06_TRANSCRIPT: &str = "16197348820715DE0B0F660D116DADFE6E237C58F05CD064B2D0E4304FC234BE";
/// Job 07 golden transcript v2 (positives + 600 Job 06 negatives + 1,000 P7-class negatives),
/// embedded from the first clean run (rustc 1.97.0, x86_64). Recipe: see p7_negatives and main.
#[cfg(not(any(dudect, ffi)))]
const GOLDEN_J07_TRANSCRIPT: &str = "70D6C3B81B249C2D4F5D38DC0967B66A880FCAB4DFCBB3D5345E3B4A1ACC3006";
/// Job 08 golden transcript v3. Placeholder until the first clean run embeds it.
/// Recipe: everything in v2, plus S544 (byte 544 bit 1, every round) and SALL
/// (bit 0 at each ciphertext byte exactly once). See the S-class block in main.
#[cfg(not(any(dudect, ffi)))]
const GOLDEN_J08_TRANSCRIPT: &str = "D72F9E0D30438A0B198F44E194BEB106E20B529AB7D8396F8534D1FA13CF7FCA";
/// Job 12 (W1): golden transcript v4 = the v3 recipe plus SALL' (SALL coverage with the
/// prescribed bit corrected: bit 2 for u-region bytes == 1 (mod 5), bit 0 elsewhere),
/// under its own tag. Placeholder until the first clean run embeds it.
#[cfg(not(any(dudect, ffi)))]
const GOLDEN_J12_TRANSCRIPT_V4: &str = "F2DF91E81FD9F9D709E978AD61359E4F8F65587FCE3E80A6C6FF271D63B53D50";
/// Ledger R4-01: the skip-compare mutant at this byte matched DB47, the j06 golden and v2.
#[cfg(not(any(dudect, ffi)))]
const EXPLICIT_SKIP_BYTE: usize = 544;
/// P7 bytes squeezed per round after rand_ct (Job 07). Continues the round DRBG stream, so the
/// first 1,216 bytes per round (kg_entropy || enc_m || rand_ct) are exactly Job 06's.
#[cfg(not(any(dudect, ffi)))]
const P7_BYTES: usize = 96;

/// Job 07 (Ledger R3-02): P7-class negative vectors for round r, derived from the honest ct and
/// the round's 96 P7 bytes. Five per round, in this order (the C99 FFI KAT reimplements this):
///   D0  same-XOR pair at bytes 0 and 1087, mask [0x01, 0x02, 0x10, 0x11][r % 4]
///   D1  same-XOR random pair: i = le16(p7[0..2]) % 1088, j = (i + 1 + le16(p7[2..4]) % 1087) % 1088,
///       mask = p7[4] (0 -> 0x01)
///   E1  v-region low-bit pair: nibbles a = p7[5], b = (a + 1 + p7[6] % 255) % 256; nibble k is
///       byte 960 + k/2, bit 4*(k%2)
///   E2  v-region low-bit pair inside byte 1087 only (bits 0 and 4): a byte-1087-only difference
///   F   random k-bit flip, k = 2 + p7[7] % 15 (2..16 bits): positions le16(p7[8+2t..]) % 8704,
///       duplicates skipped, t = 0..43
/// v-region low bits usually leave m' unchanged, so the internal re-encryption equals the honest
/// ct and the compare sees exactly the planted difference: that is what catches XOR-accumulating
/// (M7) and skip-last-byte (M8) compares through the transcript itself.
#[cfg(not(any(dudect, ffi)))]
fn p7_negatives(ct: &[u8; CT_BYTES], p7: &[u8; P7_BYTES], r: usize) -> [[u8; CT_BYTES]; 5] {
    let le16 = |i: usize| (p7[i] as usize) | ((p7[i + 1] as usize) << 8);
    let mut out = [*ct; 5];
    // D0
    let m0 = [0x01u8, 0x02, 0x10, 0x11][r % 4];
    out[0][0] ^= m0;
    out[0][CT_BYTES - 1] ^= m0;
    // D1
    let i = le16(0) % CT_BYTES;
    let j = (i + 1 + le16(2) % (CT_BYTES - 1)) % CT_BYTES;
    let m1 = if p7[4] == 0 { 0x01 } else { p7[4] };
    out[1][i] ^= m1;
    out[1][j] ^= m1;
    // E1
    let nib = |k: usize| (PK_VEC_BYTES + k / 2, 1u8 << (4 * (k % 2)));
    let a = p7[5] as usize;
    let b = (a + 1 + (p7[6] as usize) % 255) % 256;
    for k in [a, b] { let (byte, bit) = nib(k); out[2][byte] ^= bit; }
    // E2
    out[3][CT_BYTES - 1] ^= 0x11;
    // F
    let nbits = 2 + (p7[7] as usize) % 15;
    let mut chosen: Vec<usize> = Vec::with_capacity(16);
    let mut t = 0;
    while chosen.len() < nbits && 8 + 2 * t + 1 < P7_BYTES {
        let pos = le16(8 + 2 * t) % CT_BITS;
        t += 1;
        if !chosen.contains(&pos) { chosen.push(pos); }
    }
    assert!(chosen.len() == nbits, "P7 F: not enough distinct positions");
    for pos in chosen { out[4][pos / 8] ^= 1 << (pos % 8); }
    out
}

/// One ciphertext bit flipped. The all-bit sweep already requires every such vector to
/// hit the rejection formula; v3 absorbs a subset so a single-byte skip cannot hide.
#[cfg(not(any(dudect, ffi)))]
fn flip_bit_at(ct: &[u8; CT_BYTES], byte: usize, bit: u8) -> [u8; CT_BYTES] {
    let mut t = *ct;
    t[byte] ^= 1u8 << bit;
    t
}

/// Expected implicit-rejection shared secret, computed from the FORMULA, not from decaps:
///   ss_reject = KDF( R(z || c'), H_CT(c') )
/// `z` is taken from the KAT entropy, not from the SecretKey, so this path shares no state
/// with decaps. It does share the in-house SHAKE256, which is checked against an independent
/// implementation by shake_kat_check().
#[cfg(not(any(dudect, ffi)))]
fn expected_reject_ss(z: &[u8], ct: &[u8; CT_BYTES]) -> [u8; 32] {
    let mut kbad = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-REJECT", &[z, ct], &mut kbad, true);
    let mut h = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-CT-HASH", &[ct], &mut h, false);
    let mut ss = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-768-V1-FO-KDF", &[&kbad, &h], &mut ss, true);
    zeroize_bytes(&mut kbad);
    ss
}

#[cfg(not(any(dudect, ffi)))]
fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 * b.len());
    for x in b { s.push_str(&format!("{:02X}", x)); }
    s
}

/// SHAKE256 known-answer vectors from an independent implementation (Python 3.13 hashlib,
/// OpenSSL backend), first 32 output bytes. Inputs: "", "abc", bytes 0..199 (crosses the
/// 136-byte rate boundary).
#[cfg(not(any(dudect, ffi)))]
fn shake_kat_check() -> (usize, usize) {
    let long: Vec<u8> = (0u8..200).collect();
    let vectors: [(&[u8], &str); 3] = [
        (b"", "46B9DD2B0BA88D13233B3FEB743EEB243FCD52EA62B81B82B50C27646ED5762F"),
        (b"abc", "483366601360A8771C6863080CC4114D8DB44530F8F1E1EE4F94EA37E78B5739"),
        (&long, "4EE1CA03272B05D3BFB1E1C79A967F823B9FC5E4BB3987B1BA9E9CB5AFB07A5E"),
    ];
    let mut ok = 0;
    for (inp, want) in vectors.iter() {
        let mut x = Shake256::new();
        x.absorb(inp);
        let mut out = [0u8; 32];
        x.squeeze(&mut out);
        if hex(&out) == *want { ok += 1; }
    }
    (ok, vectors.len())
}

/// Drop-wipe assertions (Ledger REPAIRS 1 / mutant M4). Builds the object inside ManuallyDrop,
/// checks the secret fields are nonzero, runs drop_in_place, then reads the same memory back
/// with volatile reads. Test-only use of raw pointers on still-owned storage.
#[cfg(not(any(dudect, ffi)))]
fn drop_wipe_checks(kg_entropy: &[u8; 96]) -> (bool, bool) {
    use std::mem::ManuallyDrop;
    use std::ptr::{addr_of, drop_in_place, read_volatile};

    // SecretKey: s_a (K x 2 x N u16) and z (32 bytes).
    let (_pk, sk) = keygen_derand(kg_entropy);
    let mut md = ManuallyDrop::new(sk);
    let p: *mut SecretKey = &mut *md;
    let words = K * 2 * N;
    let scan = |p: *mut SecretKey| -> (bool, bool) {
        let mut sa_nz = false;
        let mut z_nz = false;
        unsafe {
            let sa = addr_of!((*p).s_a) as *const u16;
            for i in 0..words { if read_volatile(sa.add(i)) != 0 { sa_nz = true; } }
            let z = addr_of!((*p).z) as *const u8;
            for i in 0..32 { if read_volatile(z.add(i)) != 0 { z_nz = true; } }
        }
        (sa_nz, z_nz)
    };
    let (sa_before, z_before) = scan(p);
    unsafe { drop_in_place(p); }
    let (sa_after, z_after) = scan(p);
    let sk_ok = sa_before && z_before && !sa_after && !z_after;

    // Shake256: absorb secret-like bytes, squeeze, drop, state must read back all zero.
    let mut mx = ManuallyDrop::new(Shake256::new());
    mx.absorb(&kg_entropy[32..64]);
    let mut tmp = [0u8; 32];
    mx.squeeze(&mut tmp);
    let px: *mut Shake256 = &mut *mx;
    let st_scan = |px: *mut Shake256| -> bool {
        let mut nz = false;
        unsafe {
            let st = addr_of!((*px).st) as *const u64;
            for i in 0..25 { if read_volatile(st.add(i)) != 0 { nz = true; } }
        }
        nz
    };
    let st_before = st_scan(px);
    unsafe { drop_in_place(px); }
    let st_after = st_scan(px);
    let sh_ok = st_before && !st_after;
    zeroize_bytes(&mut tmp);
    (sk_ok, sh_ok)
}

#[cfg(dudect)]
#[path = "dudect_v1_j08.rs"]
mod dudect;

/// Job 07 (Ledger N7): V1 extern "C" shims, compiled only with --cfg ffi (staticlib build).
#[cfg(ffi)]
#[path = "jaic_ffi_v1_j07.rs"]
pub mod ffi;

/// Built with --cfg dudect: the timing harness replaces the self-test and calls this file's
/// real decaps (R2-R03).
#[cfg(dudect)]
fn main() {
    dudect::run();
}


/// Job 12 (W1): SALL' prescribed flip bit for byte `pos`: bit 2 for u-region bytes
/// with index == 1 (mod 5), bit 0 elsewhere. (Bit 0 of a == 1 (mod 5) u-byte is
/// coefficient bit 8 of a packed 10-bit value — a +/-256 step that perturbs the
/// decrypted message, so the compare difference is never confined to that byte;
/// bit 2 of the same byte is the next coefficient's bit 0, a +/-1 step.)
#[cfg(not(any(dudect, ffi)))]
fn sall_prime_bit(pos: usize) -> u8 {
    if pos < PK_VEC_BYTES && pos % 5 == 1 { 2 } else { 0 }
}

/// Job 12 (W1): singleton-diff witness test at (pos, mask) under one key. True iff the
/// flipped ciphertext is cleanly rejected by production decaps (formula value) AND
/// the skip-`pos` omission mutant returns a DIFFERENT value on the same vector —
/// i.e. the actual compare difference is confined to exactly byte `pos`, so this
/// vector kills the skip-`pos` mutant. (The mutant's value on a kill is
/// KDF(kr', H(w)) for the submitted w — it cannot equal the honest ss of the
/// unflipped ct, whose KDF input carries H(ct); runs 1-3 of this job used that
/// unsatisfiable equality and are preserved in the receipts as failed runs.)
#[cfg(not(any(dudect, ffi)))]
fn witness_at(sk: &SecretKey, ct: &[u8; CT_BYTES], z: &[u8], _ss_honest: &[u8; 32], pos: usize, mask: u8) -> bool {
    let mut w = *ct;
    w[pos] ^= mask;
    let ss_ok = decaps(sk, &Ciphertext(w));
    if ss_ok != expected_reject_ss(z, &w) { return false; }
    let ss_mut = decaps_fi(sk, &Ciphertext(w), pos);
    ss_mut != ss_ok
}

/// Job 12 (W1): per-byte witness verification over all 1088 ciphertext positions.
/// Tiers, in order: V4 (the SALL' vector as it appears in transcript v4: round
/// pos % 200, prescribed bit), SWEEP (the all-bit sweep keys, rounds 0..SWEEP_KEYS,
/// every bit), WITNESS (deterministic search: rounds 0..200, prescribed mask first,
/// then single-bit masks, then all remaining masks in increasing order). No position
/// is silently skipped: a position with no witness in any tier is UNKILLED and counts
/// as a failure. Returns (v4_kills, sweep_kills, witness_only, unkilled, manifest_csv).
#[cfg(not(any(dudect, ffi)))]
fn witness_verification(master: &[u8]) -> (usize, usize, usize, usize, String) {
    struct Round { sk: SecretKey, ct: [u8; CT_BYTES], z: [u8; 32], ss: [u8; 32] }
    let mut rounds: Vec<Round> = Vec::new();
    for r in 0..KAT_ROUNDS {
        let mut drbg = Shake256::new();
        drbg.absorb(b"JAIC-SkewMLWR-768-V1-KAT-DRBG");
        drbg.absorb(master);
        drbg.absorb(&(r as u32).to_le_bytes());
        let mut kg_entropy = [0u8; 96];
        let mut enc_m = [0u8; 32];
        drbg.squeeze(&mut kg_entropy);
        drbg.squeeze(&mut enc_m);
        let mut z = [0u8; 32];
        z.copy_from_slice(&kg_entropy[64..96]);
        let (pk, sk) = keygen_derand(&kg_entropy);
        let (ct, ss) = encaps_derand(&pk, &enc_m);
        rounds.push(Round { sk, ct: ct.0, z, ss });
        zeroize_bytes(&mut kg_entropy);
        zeroize_bytes(&mut enc_m);
    }
    let mut manifest = String::from("pos,region,mod5,tier,round,mask\n");
    let (mut v4k, mut swk, mut wio, mut unk) = (0usize, 0usize, 0usize, 0usize);
    for pos in 0..CT_BYTES {
        let region = if pos < PK_VEC_BYTES { "u" } else { "v" };
        let pmask = 1u16 << sall_prime_bit(pos);
        let mut hit: Option<(&str, usize, u16)> = None;
        // Tier V4: the SALL' vector of transcript v4 itself.
        {
            let rd = &rounds[pos % KAT_ROUNDS];
            if witness_at(&rd.sk, &rd.ct, &rd.z, &rd.ss, pos, pmask as u8) {
                hit = Some(("V4", pos % KAT_ROUNDS, pmask));
            }
        }
        // Tier SWEEP: all-bit sweep keys (rounds 0..SWEEP_KEYS), every bit.
        if hit.is_none() {
            'sw: for r in 0..SWEEP_KEYS {
                let rd = &rounds[r];
                for b in 0..8u16 {
                    if witness_at(&rd.sk, &rd.ct, &rd.z, &rd.ss, pos, (1u16 << b) as u8) {
                        hit = Some(("SWEEP", r, 1u16 << b));
                        break 'sw;
                    }
                }
            }
        }
        // Tier WITNESS: deterministic search over all rounds and masks. Job 12 run-3
        // search order (semantics unchanged — the same (round, mask) set is tested and
        // a position is UNKILLED only after the full set is exhausted): mask-major,
        // masks in the original priority order (prescribed mask, single bits, then all
        // remaining masks), rounds 0..200 inside each mask. Run 2's round-major order
        // spent ~51k decaps pairs per hard position before reaching a prescribed-bit
        // witness in a late round; mask-major reaches it in <= 200 pairs.
        if hit.is_none() {
            let mut masks: Vec<u16> = vec![pmask];
            for b in 0..8u16 { let m = 1u16 << b; if m != pmask { masks.push(m); } }
            for m in 1..=255u16 { if !masks.contains(&m) { masks.push(m); } }
            'wi: for m in masks {
                for r in 0..KAT_ROUNDS {
                    let rd = &rounds[r];
                    if witness_at(&rd.sk, &rd.ct, &rd.z, &rd.ss, pos, m as u8) {
                        hit = Some(("WITNESS", r, m));
                        break 'wi;
                    }
                }
            }
        }
        if (pos + 1) % 100 == 0 {
            eprintln!("witness progress: {}/{} positions (v4={} sweep={} witness={} unkilled={})", pos + 1, CT_BYTES, v4k, swk, wio, unk);
        }
        match hit {
            Some(("V4", r, m)) => { v4k += 1; manifest.push_str(&format!("{},{},{},V4,{},0x{:02X}\n", pos, region, pos % 5, r, m)); }
            Some(("SWEEP", r, m)) => { swk += 1; manifest.push_str(&format!("{},{},{},SWEEP,{},0x{:02X}\n", pos, region, pos % 5, r, m)); }
            Some(("WITNESS", r, m)) => { wio += 1; manifest.push_str(&format!("{},{},{},WITNESS,{},0x{:02X}\n", pos, region, pos % 5, r, m)); }
            _ => { unk += 1; manifest.push_str(&format!("{},{},{},UNKILLED,-,-\n", pos, region, pos % 5)); }
        }
    }
    (v4k, swk, wio, unk, manifest)
}

#[cfg(not(any(dudect, ffi)))]
fn main() {
    use std::time::Instant;
    let mut failures: u64 = 0;

    // Deterministic master seed -> per-trial entropy (KAT discipline). Unchanged from round 1.
    let master = *b"JAIC-SkewMLWR-768-V1-KAT-MASTER-\
                    0001"; // 36 bytes label, fixed

    // (1) Round-1 recipe, positives only: must still read LEGACY_TRANSCRIPT.
    let mut legacy = Shake256::new();
    legacy.absorb(b"JAIC-SkewMLWR-768-V1-TRANSCRIPT");
    // (2) Job 06 golden: positives + negative vectors, under its own label.
    let mut golden = Shake256::new();
    golden.absorb(b"JAIC-SkewMLWR-768-V1-TRANSCRIPT-J06");
    // (3) Job 07 golden v2: everything in (2), plus the P7-class negatives, under its own label.
    let mut golden2 = Shake256::new();
    golden2.absorb(b"JAIC-SkewMLWR-768-V1-TRANSCRIPT-J07");
    // (4) Job 08 golden v3: everything in (3), plus single-byte skip negatives.
    //     Transcript tag only. No scheme domain string is changed.
    let mut golden3 = Shake256::new();
    golden3.absorb(b"JAIC-SkewMLWR-768-V1-TRANSCRIPT-J08");
    // (5) Job 12 golden v4: everything in v3, plus SALL' (see the S-class block).
    let mut golden4 = Shake256::new();
    golden4.absorb(b"JAIC-SkewMLWR-768-V1-TRANSCRIPT-J12-V4");
    let mut sallp_total = 0usize;
    let mut sallp_formula = 0usize;
    let mut sallp_differs = 0usize;
    let mut p7_total = 0usize;
    let mut p7_formula = 0usize;
    let mut p7_differs = 0usize;
    let mut p7_class_formula = [0usize; 5];
    let mut s544_total = 0usize;
    let mut s544_formula = 0usize;
    let mut s544_differs = 0usize;
    let mut sall_total = 0usize;
    let mut sall_formula = 0usize;
    let mut sall_differs = 0usize;

    let mut roundtrip_ok = 0usize;
    let mut neg_total = 0usize;
    let mut neg_formula = 0usize;
    let mut neg_differs = 0usize;
    let mut sweep_formula = [0usize; SWEEP_KEYS];
    let mut sweep_differs = [0usize; SWEEP_KEYS];
    let mut kg0_saved = [0u8; 96];

    for r in 0..KAT_ROUNDS {
        // kg_entropy(96) || enc_m(32) || neg_rand_ct(1088) = SHAKE256("KAT-DRBG" || master || ctr)
        // The first 128 bytes are exactly round 1's; the extra 1088 bytes feed negative vector C.
        let mut drbg = Shake256::new();
        drbg.absorb(b"JAIC-SkewMLWR-768-V1-KAT-DRBG");
        drbg.absorb(&master);
        drbg.absorb(&(r as u32).to_le_bytes());
        let mut kg_entropy = [0u8; 96];
        let mut enc_m = [0u8; 32];
        let mut rand_ct = [0u8; CT_BYTES];
        let mut p7 = [0u8; P7_BYTES];
        drbg.squeeze(&mut kg_entropy);
        drbg.squeeze(&mut enc_m);
        drbg.squeeze(&mut rand_ct);
        drbg.squeeze(&mut p7); // Job 07: continues the stream; earlier bytes unchanged
        if r == 0 { kg0_saved = kg_entropy; }
        let z = &kg_entropy[64..96];

        let (pk, sk) = keygen_derand(&kg_entropy);
        let (ct, ss_bob) = encaps_derand(&pk, &enc_m);
        let ss_alice = decaps(&sk, &ct);
        if ss_bob == ss_alice { roundtrip_ok += 1; } else { failures += 1; }

        legacy.absorb(&pk.0);
        legacy.absorb(&ct.0);
        legacy.absorb(&ss_bob);
        golden.absorb(&pk.0);
        golden.absorb(&ct.0);
        golden.absorb(&ss_bob);
        golden2.absorb(&pk.0);
        golden2.absorb(&ct.0);
        golden2.absorb(&ss_bob);
        golden3.absorb(&pk.0);
        golden4.absorb(&pk.0);
        golden3.absorb(&ct.0);
        golden4.absorb(&ct.0);
        golden3.absorb(&ss_bob);
        golden4.absorb(&ss_bob);

        // Negative KAT vectors: A = u- or v-region flip at round 1's position, B = v-region flip,
        // C = DRBG-random ciphertext. Each must return the exact formula rejection value.
        let pos_a = (r * 7) % CT_BITS;
        let pos_b = PK_VEC_BYTES * 8 + ((r * 131) % (CT_V_BYTES * 8));
        let mut negs: [[u8; CT_BYTES]; 3] = [ct.0, ct.0, rand_ct];
        negs[0][pos_a / 8] ^= 1 << (pos_a % 8);
        negs[1][pos_b / 8] ^= 1 << (pos_b % 8);
        for neg in negs.iter() {
            let ss_t = decaps(&sk, &Ciphertext(*neg));
            let want = expected_reject_ss(z, neg);
            neg_total += 1;
            if ss_t == want { neg_formula += 1; } else { failures += 1; }
            if ss_t != ss_bob { neg_differs += 1; }
            golden.absorb(neg);
            golden.absorb(&ss_t);
            golden2.absorb(neg);
            golden2.absorb(&ss_t);
            golden3.absorb(neg);
            golden4.absorb(neg);
            golden3.absorb(&ss_t);
            golden4.absorb(&ss_t);
        }

        // Job 07 P7-class negatives (Ledger R3-02): golden v2 and v3.
        for (cls, neg) in p7_negatives(&ct.0, &p7, r).iter().enumerate() {
            let ss_t = decaps(&sk, &Ciphertext(*neg));
            let want = expected_reject_ss(z, neg);
            p7_total += 1;
            if ss_t == want { p7_formula += 1; p7_class_formula[cls] += 1; } else { failures += 1; }
            if ss_t != ss_bob { p7_differs += 1; }
            golden2.absorb(neg);
            golden2.absorb(&ss_t);
            golden3.absorb(neg);
            golden4.absorb(neg);
            golden3.absorb(&ss_t);
            golden4.absorb(&ss_t);
        }

        // Job 08 (Ledger R4-01): single-bit negatives confined to one byte. Golden v3 only.
        // S544 — byte 544, bit 1, every round. Explicit skip-544 killer.
        // SALL — bit 0 at byte r, r+200, ... The 200 rounds cover all 1,088 bytes once.
        {
            let neg = flip_bit_at(&ct.0, EXPLICIT_SKIP_BYTE, 1);
            let ss_t = decaps(&sk, &Ciphertext(neg));
            let want = expected_reject_ss(z, &neg);
            s544_total += 1;
            if ss_t == want { s544_formula += 1; } else { failures += 1; }
            if ss_t != ss_bob { s544_differs += 1; }
            golden3.absorb(&neg);
            golden4.absorb(&neg);
            golden3.absorb(&ss_t);
            golden4.absorb(&ss_t);
            let mut pos = r;
            while pos < CT_BYTES {
                let neg = flip_bit_at(&ct.0, pos, 0);
                let ss_t = decaps(&sk, &Ciphertext(neg));
                let want = expected_reject_ss(z, &neg);
                sall_total += 1;
                if ss_t == want { sall_formula += 1; } else { failures += 1; }
                if ss_t != ss_bob { sall_differs += 1; }
                golden3.absorb(&neg);
                golden4.absorb(&neg);
                golden3.absorb(&ss_t);
                golden4.absorb(&ss_t);
                pos += KAT_ROUNDS;
            }
        }

        // Job 12 (W1): SALL' — SALL coverage with the prescribed bit corrected
        // (sall_prime_bit). Golden v4 only. Same rounds/positions as SALL.
        {
            let mut pos = r;
            while pos < CT_BYTES {
                let neg = flip_bit_at(&ct.0, pos, sall_prime_bit(pos));
                let ss_t = decaps(&sk, &Ciphertext(neg));
                let want = expected_reject_ss(z, &neg);
                sallp_total += 1;
                if ss_t == want { sallp_formula += 1; } else { failures += 1; }
                if ss_t != ss_bob { sallp_differs += 1; }
                golden4.absorb(&neg);
                golden4.absorb(&ss_t);
                pos += KAT_ROUNDS;
            }
        }

        // Exhaustive single-bit sweep, all 8,704 ciphertext bits, on the first SWEEP_KEYS keys.
        if r < SWEEP_KEYS {
            for bit in 0..CT_BITS {
                let mut t = ct.0;
                t[bit / 8] ^= 1 << (bit % 8);
                let ss_t = decaps(&sk, &Ciphertext(t));
                if ss_t == expected_reject_ss(z, &t) { sweep_formula[r] += 1; } else { failures += 1; }
                if ss_t != ss_bob { sweep_differs[r] += 1; }
            }
        }
        zeroize_bytes(&mut kg_entropy);
        zeroize_bytes(&mut enc_m);
    }

    let mut ldig = [0u8; 32];
    legacy.squeeze(&mut ldig);
    let mut gdig = [0u8; 32];
    golden.squeeze(&mut gdig);
    let mut g2dig = [0u8; 32];
    golden2.squeeze(&mut g2dig);
    let mut g3dig = [0u8; 32];
    golden3.squeeze(&mut g3dig);
    let golden2_hex = hex(&g2dig);
    let golden3_hex = hex(&g3dig);
    let golden2_match = golden2_hex == GOLDEN_J07_TRANSCRIPT;
    let golden3_match = golden3_hex == GOLDEN_J08_TRANSCRIPT;
    if GOLDEN_J07_TRANSCRIPT != "__GOLDEN__" && !golden2_match { failures += 1; }
    if GOLDEN_J08_TRANSCRIPT != "__GOLDEN__" && !golden3_match { failures += 1; }
    let mut g4dig = [0u8; 32];
    golden4.squeeze(&mut g4dig);
    let golden4_hex = hex(&g4dig);
    let golden4_match = golden4_hex == GOLDEN_J12_TRANSCRIPT_V4;
    if GOLDEN_J12_TRANSCRIPT_V4 != "__V4__" && !golden4_match { failures += 1; }
    let legacy_hex = hex(&ldig);
    let golden_hex = hex(&gdig);
    let legacy_match = legacy_hex == LEGACY_TRANSCRIPT;
    let golden_match = golden_hex == GOLDEN_J06_TRANSCRIPT;
    if !legacy_match { failures += 1; }
    if GOLDEN_J06_TRANSCRIPT != "__GOLDEN__" && !golden_match { failures += 1; }

    let (kat_ok, kat_n) = shake_kat_check();
    if kat_ok != kat_n { failures += 1; }
    let (sk_wipe_ok, sh_wipe_ok) = drop_wipe_checks(&kg0_saved);
    if !sk_wipe_ok { failures += 1; }
    if !sh_wipe_ok { failures += 1; }

    // Benchmark (KAT path, round-0 vectors). Timing figures are informational only.
    let mut drbg = Shake256::new();
    drbg.absorb(b"JAIC-SkewMLWR-768-V1-KAT-DRBG");
    drbg.absorb(&master);
    drbg.absorb(&0u32.to_le_bytes());
    let mut kg0 = [0u8; 96];
    let mut m0 = [0u8; 32];
    drbg.squeeze(&mut kg0);
    drbg.squeeze(&mut m0);
    let (pk, sk) = keygen_derand(&kg0);
    let (ct, _) = encaps_derand(&pk, &m0);
    let t0 = Instant::now();
    for _ in 0..KAT_ROUNDS { let _ = keygen_derand(&kg0); }
    let kg_us = t0.elapsed().as_micros() as f64 / KAT_ROUNDS as f64;
    let t1 = Instant::now();
    for _ in 0..KAT_ROUNDS { let _ = encaps_derand(&pk, &m0); }
    let enc_us = t1.elapsed().as_micros() as f64 / KAT_ROUNDS as f64;
    let t2 = Instant::now();
    for _ in 0..KAT_ROUNDS { let _ = decaps(&sk, &ct); }
    let dec_us = t2.elapsed().as_micros() as f64 / KAT_ROUNDS as f64;

    let sweep_total: usize = sweep_formula.iter().sum();
    println!("=== JAIC-SkewMLWR-768 V1 (Job 12 W1 pass: transcript v4 / SALL-prime) ===");
    println!("Experimental structured-LWR KEM; parameter target ML-KEM-768 comparison; modeled generic");
    println!("costs from Commission A; no category established; FO-style, proof pending. NOT deployable.");
    println!("Commission A model outputs (not a category): beta 618 = 180.5 classical / 163.8 quantum-NIST.");
    println!("ML-KEM-768 parity within model tolerance (-1.7 bits).");
    println!("PK {} B | CT {} B | SS 32 B", PK_BYTES, CT_BYTES);
    println!("Round-trips (KAT path): {}/{}", roundtrip_ok, KAT_ROUNDS);
    println!("SHAKE256 known-answer vectors vs independent implementation: {}/{}", kat_ok, kat_n);
    println!("Implicit rejection, negative KAT vectors: {}/{} equal KDF(R(z||c'), H(c')); {}/{} differ from honest ss",
             neg_formula, neg_total, neg_differs, neg_total);
    for k in 0..SWEEP_KEYS {
        println!("Implicit rejection, all-bit sweep key {}: {}/{} flips equal the formula value; {}/{} differ from honest ss",
                 k, sweep_formula[k], CT_BITS, sweep_differs[k], CT_BITS);
    }
    println!("Implicit rejection, all-bit sweep total: {}/{}", sweep_total, SWEEP_KEYS * CT_BITS);
    println!("Implicit rejection, P7-class negatives (Job 07): {}/{} equal the formula value; {}/{} differ from honest ss",
             p7_formula, p7_total, p7_differs, p7_total);
    println!("   by class (of {} each): D0 pair(0,1087) {} | D1 random same-XOR pair {} | E1 v low-bit pair {} | E2 byte-1087 pair {} | F 2-16-bit flip {}",
             KAT_ROUNDS, p7_class_formula[0], p7_class_formula[1], p7_class_formula[2], p7_class_formula[3], p7_class_formula[4]);
    println!("Implicit rejection, S544 (byte 544 bit 1, every round): {}/{} formula; {}/{} differ from honest ss",
             s544_formula, s544_total, s544_differs, s544_total);
    println!("Implicit rejection, SALL (bit 0, each CT byte once): {}/{} formula; {}/{} differ from honest ss",
             sall_formula, sall_total, sall_differs, sall_total);
    println!("Drop wipe, SecretKey (s_a, z nonzero before, zero after): {}", if sk_wipe_ok { "OK" } else { "FAILED" });
    println!("Drop wipe, Shake256 state (nonzero before, zero after): {}", if sh_wipe_ok { "OK" } else { "FAILED" });
    println!("Round-1 positive transcript (round-1 recipe, SHAKE256-32) = {}  [{}]", legacy_hex,
             if legacy_match { "MATCHES DB47...BD57" } else { "DIFFERS from DB47...BD57" });
    println!("Job 06 golden transcript (positives + 600 negatives, SHAKE256-32) = {}  [{}]", golden_hex,
             if GOLDEN_J06_TRANSCRIPT == "__GOLDEN__" { "no expected value embedded yet" }
             else if golden_match { "MATCHES embedded golden" } else { "DIFFERS from embedded golden" });
    println!("Job 07 golden transcript v2 (positives + 600 + 1,000 P7 negatives, SHAKE256-32) = {}  [{}]", golden2_hex,
             if GOLDEN_J07_TRANSCRIPT == "__GOLDEN__" { "no expected value embedded yet" }
             else if golden2_match { "MATCHES embedded golden v2" } else { "DIFFERS from embedded golden v2" });
    println!("Implicit rejection, SALL' (prescribed bit: bit 2 at u-bytes == 1 mod 5, bit 0 else): {}/{} formula; {}/{} differ from honest ss",
             sallp_formula, sallp_total, sallp_differs, sallp_total);
    println!("Job 08 golden transcript v3 (v2 + S544 + SALL, SHAKE256-32) = {}  [{}]", golden3_hex,
             if GOLDEN_J08_TRANSCRIPT == "__GOLDEN__" { "no expected value embedded yet" }
             else if golden3_match { "MATCHES embedded golden v3" } else { "DIFFERS from embedded golden v3" });
    println!("Job 12 golden transcript v4 (v3 + SALL', SHAKE256-32) = {}  [{}]", golden4_hex,
             if GOLDEN_J12_TRANSCRIPT_V4 == "__V4__" { "no expected value embedded yet" }
             else if golden4_match { "MATCHES embedded golden v4" } else { "DIFFERS from embedded golden v4" });
    // Job 12 (W1): per-byte witness verification (all 1088 positions; manifest archived).
    let (v4k, swk, wio, unk, manifest) = witness_verification(&master);
    let mpath = std::env::var("W1_MANIFEST").unwrap_or_else(|_| "witness_manifest_v4.csv".to_string());
    if std::fs::write(&mpath, &manifest).is_ok() {
        println!("W1 witness manifest written to {}", mpath);
    } else {
        println!("W1 witness manifest WRITE FAILED ({})", mpath);
        failures += 1;
    }
    println!("W1 omission-mutant kills by tier: v4 (SALL' vector itself) {}/1088; sweep (all-bit, keys 0..{}) {}/1088; witness search {}/1088; UNKILLED {}",
             v4k, SWEEP_KEYS, swk, wio, unk);
    if unk > 0 { failures += 1; }
    println!("Latency (informational): KeyGen {:.1} us | Encaps {:.1} us | Decaps {:.1} us", kg_us, enc_us, dec_us);
    if failures == 0 {
        println!("SELF-TEST: ALL CHECKS PASSED");
    } else {
        println!("SELF-TEST: FAILED ({} failing checks)", failures);
        std::process::exit(1);
    }
}
