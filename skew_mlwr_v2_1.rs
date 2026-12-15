//! JAIC-SkewMLWR V2-1 — Job 18 implementation (Carbon line, Claude Code builder seat,
//! 2026-12-14). Research artifact only. Not for production; not for the wallet;
//! not for the MILZ/PQ record. A STANDS verdict anywhere upstream means "worth
//! continued cryptanalysis," never "deployable."
//!
//! This file is a module-lift of skew_mlwr_v1_honest.rs (SHA-256
//! f962b8bb...09a2), implementing the V2-1 design point as ratified
//! 2026-12-13 (`BOSS-RATIFICATION-V2-1-2026-12-13.md`). The frozen V1 file
//! is NEVER edited by this lift and is shipped back byte-identical.
//!
//! V2-1 vs V1 — exactly the changes in V2-SPEC-v3.md §1.1 (unchanged from
//! V2-SPEC-v2.md §1.1):
//!   * K bumped from 3 to 4 (module rank; n_dim = K * 2 * N = 1024).
//!   * d_v bumped from 4 to 5 (t = 32); v-leg packing switches from 4-bit
//!     symbols to 5-bit symbols (160 B v-leg, vs V1's 128 B).
//!   * PK / CT wire sizes: 1312 B / 1440 B (vs V1's 992 B / 1088 B).
//!   * Domain tags carry the new parameter label "JAIC-SkewMLWR-1024-V2-1-*".
//!     V2-1 is NOT interoperable with V1; the two schemes share no KAT and no
//!     wire. This is a deliberate choice (no in-band version tag; no suite
//!     negotiation) matching V1's "fails safe by dissimilar output" posture.
//!
//! Everything else — the skew-ring algebra (Z_q[x]/(x^N+1) with tau^2 = -1),
//! the CBD_2 sampler, the FO-style implicit-rejection transform, the
//! zeroization scope, the SHAKE256 sponge, the fail-closed OS RNG — is lifted
//! unchanged from V1. All comments retained from V1 (adjusted for the new
//! param set) are explicitly marked [V1-LIFT].
//!
//! LABEL (Rook R2-R08 prescribed form, carried forward)
//! -----------------------------------------------------
//! Experimental structured-LWR KEM; research artifact; modeled generic costs
//! reported against ML-KEM-1024 on the Albrecht lattice-estimator ruler
//! of record (V2-SPEC-v3 §1.4; receipts/albrecht_check.json); no category
//! established; FO-style, proof pending.
//!
//! Governing security phrasing (Boss label ruling 2026-12-13, verbatim):
//!   "Historical generic attack-cost model delta vs ML-KEM-768: -1.7 modelled
//!    bits; not an equivalence claim; no security category established."
//! No parity language is used; no NIST security-category claim is made.
//!
//! WIRE FORMAT AND TRANSCRIPT
//! --------------------------
//! PK = 1312 B = rho(32) || K * 2 * N * d_b / 8 = 32 + 4*256*10/8 = 32 + 1280.
//! CT = 1440 B = u (1280 B) || v (160 B); v uses 5-bit symbols (2*N = 256
//! symbols * 5 bits = 1280 bits = 160 B). SS = 32 B (SHAKE256 absorb of the
//! KEM key material; same shape as V1). SHAKE256 is the sole PRG and the only
//! compressor; no AES/SHA pre-mix. No in-band version tag. V1 and V2-1 are not
//! interoperable; mixing the two reads as a tamper (the tags differ, so the
//! decapsulator in either scheme sees an unrelated PK hash and the implicit
//! rejection path fires on every CT the other would have accepted).
//!
//! ZEROIZATION — WHAT THIS CODE WIPES AND WHAT IT DOES NOT
//! -------------------------------------------------------
//! Same scope as V1 (header of skew_mlwr_v1_honest.rs). All volatile writes
//! and compiler_fence barriers are preserved; the Drop implementations for
//! SecretKey and Shake256 are reproduced. The list of things that this code
//! does NOT wipe (compiler-made copies, register spills, caller buffers,
//! unwind paths, OS swap/core dumps) is identical in kind — see the V1 header
//! for the itemized list.
//!
//! CONSTANT-TIME DISCIPLINE
//! ------------------------
//! No secret-dependent branches or table lookups in decaps. In particular:
//!   * The one call-site compare in decaps is branch-free (ct_neq_mask,
//!     identical in shape to V1).
//!   * The implicit-rejection mix of kr_prime and kr_reject is a branch-free
//!     per-byte mask, as in V1.
//!   * Message-bit decoding uses only arithmetic (no table).
//!   * CBD_2 sampling uses only adds and bit extracts; no table.
//!   * ct_neq_mask iterates every byte unconditionally (only the compile-time
//!     mutant cfgs change this; none are set in the self-test or FFI builds).
//! Source-level only; no assembly audit has been done on this file, and none
//! is claimed. Call-site evidence comes from the dudect harness receipt (see
//! the Job 18 return NOTE and dudect_v2_1.rs).
//!
//! Build: rustc -O skew_mlwr_v2_1.rs && ./skew_mlwr_v2_1   (tested: rustc 1.97.0)
//! Timing harness: see dudect_v2_1.rs.
//! C ABI: out of scope for Job 18 (no ffi shim is shipped with the V2-1 lift).

#![allow(dead_code)]
use std::ptr::write_volatile;
use std::sync::atomic::{compiler_fence, Ordering};

// --- Parameter Set (V2-1: n_dim = K * 2 * N = 1024; target: ML-KEM-1024 comparison) ---
const N: usize = 128; // Subring degree; each SkewElem has 2*N = 256 coeffs. SAME AS V1.
const K: usize = 4;   // Module rank. V2-1: K = 4 (V1 was 3).

const Q_MASK: u16 = 0x1FFF; // q = 2^13 = 8192.  SAME AS V1.
const P_MASK: u16 = 0x03FF; // p = 2^10 = 1024.  SAME AS V1 (d_b = d_u = 10).
const T_MASK: u16 = 0x001F; // t = 2^5 = 32.     V2-1: d_v = 5 (V1 was 4, mask 0x0F).

pub const PK_VEC_BYTES: usize = (K * 2 * N * 10) / 8; // 1280 bytes (V1: 960)
pub const PK_BYTES: usize = 32 + PK_VEC_BYTES;        // 1312 bytes (V1: 992)
pub const CT_V_BYTES: usize = (2 * N * 5) / 8;        // 160 bytes  (V1: 128; d_v: 4->5)
pub const CT_BYTES: usize = PK_VEC_BYTES + CT_V_BYTES; // 1440 bytes (V1: 1088)

// Wire-size assertions (fail at compile time if the parameters drift).
const _: () = assert!(PK_BYTES == 1312, "V2-1 PK must be 1312 bytes");
const _: () = assert!(CT_BYTES == 1440, "V2-1 CT must be 1440 bytes");
const _: () = assert!(PK_VEC_BYTES == 1280, "V2-1 PK vector must be 1280 bytes");
const _: () = assert!(CT_V_BYTES == 160, "V2-1 CT v-leg must be 160 bytes");

// ============================================================================
// 0. Zeroization [V1-LIFT, Section 0 verbatim shape]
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
// 1. FIPS-202 SHAKE-256 Sponge [V1-LIFT, bit-identical]
// ============================================================================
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

pub(crate) struct Shake256 {
    st: [u64; 25],
    pos: usize,
    squeezing: bool,
}

impl Shake256 {
    pub(crate) fn new() -> Self {
        Self { st: [0u64; 25], pos: 0, squeezing: false }
    }
    pub(crate) fn absorb(&mut self, data: &[u8]) {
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
    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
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
    fn wipe(&mut self) {
        for w in self.st.iter_mut() {
            unsafe { write_volatile(w as *mut u64, 0u64); }
        }
        compiler_fence(Ordering::SeqCst);
        self.pos = 0;
        self.squeezing = false;
    }
}

impl Drop for Shake256 {
    fn drop(&mut self) {
        self.wipe();
    }
}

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
// 2. Ring algebra [V1-LIFT, byte-identical]. Only K-dependent shapes change.
//    The skew multiply is an exact 2x2 embedding over C = Z_q[x]/(x^N+1).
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
// 3. Sampling, compression, bit-packing.
//    V1-LIFT except pack_poly5/unpack_poly5 and the v-leg compress/decompress,
//    which replace V1's 4-bit versions for d_v = 5.
// ============================================================================
fn expand_matrix_a(rho: &[u8; 32]) -> [[SkewElem; K]; K] {
    let mut mat = [[SkewElem::zero(); K]; K];
    let mut buf = [0u8; 2 * N * 2]; // 512 bytes; same stride as V1
    for i in 0..K {
        for j in 0..K {
            let mut xof = Shake256::new();
            xof.absorb(b"JAIC-SkewMLWR-1024-V2-1-MAT");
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
    mat
}

/// Constant-time CBD_2 secret in {-2..2} mod q [V1-LIFT, only the tag changes].
/// SECRET — caller zeroizes the returned vector.
fn sample_secret_vec(seed: &[u8; 32], domain: u8) -> [SkewElem; K] {
    let mut s = [SkewElem::zero(); K];
    let mut buf = [0u8; 128];
    for i in 0..K {
        let mut xof = Shake256::new();
        xof.absorb(b"JAIC-SkewMLWR-1024-V2-1-CBD2");
        xof.absorb(seed);
        xof.absorb(&[domain, i as u8]);
        xof.squeeze(&mut buf);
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

/// pk / u-leg rounding q -> p (d_b = d_u = 10). [V1-LIFT, byte-identical except K.]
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
/// Lift p -> q by shift-only (multiply by q/p = 8). [V1-LIFT.]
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

/// Pack a Poly as 10-bit little-endian symbols (4 symbols per 5 bytes).
/// [V1-LIFT, byte-identical.]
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

/// Pack 2*N = 256 symbols of width 5 into 160 bytes, 8 symbols per 5 bytes.
/// Little-endian bit stream: symbol i occupies bits [5i, 5i+5) of the stream.
/// This is the V1-shape generalization to d_v = 5 (V1 packed 2 4-bit nibbles
/// per byte; V2-1 packs 8 5-bit symbols per 5 bytes).
fn pack_v5(sym_a: &[u16; N], sym_b: &[u16; N], out: &mut [u8]) {
    // Interleave a-side then b-side, each N = 128 symbols, so the v-leg has
    // 2N = 256 symbols in total, packed contiguously into 160 bytes.
    debug_assert!(out.len() == CT_V_BYTES);
    let mut all = [0u16; 2 * N];
    for i in 0..N { all[i] = sym_a[i] & T_MASK; }
    for i in 0..N { all[N + i] = sym_b[i] & T_MASK; }
    for i in 0..(2 * N / 8) {
        let s: [u64; 8] = [
            all[8 * i] as u64,
            all[8 * i + 1] as u64,
            all[8 * i + 2] as u64,
            all[8 * i + 3] as u64,
            all[8 * i + 4] as u64,
            all[8 * i + 5] as u64,
            all[8 * i + 6] as u64,
            all[8 * i + 7] as u64,
        ];
        let w: u64 =
            s[0] | (s[1] << 5) | (s[2] << 10) | (s[3] << 15)
            | (s[4] << 20) | (s[5] << 25) | (s[6] << 30) | (s[7] << 35);
        for b in 0..5 { out[5 * i + b] = ((w >> (8 * b)) & 0xFF) as u8; }
    }
    // [Job 19 S4b / Rook F-07] Zero the scratch holding the live symbols
    // directly, not a copy.  The Job 18 build made a copy `all_mut` and
    // wiped that, leaving the original `all` alive on the stack.
    zeroize_u16(&mut all);
}

/// Inverse of pack_v5: unpack 160 bytes into 2*N = 256 5-bit symbols,
/// then split into a-side (first N) and b-side (next N).
fn unpack_v5(inp: &[u8]) -> ([u16; N], [u16; N]) {
    debug_assert!(inp.len() == CT_V_BYTES);
    let mut all = [0u16; 2 * N];
    for i in 0..(2 * N / 8) {
        let w: u64 =
            (inp[5 * i] as u64)
            | ((inp[5 * i + 1] as u64) << 8)
            | ((inp[5 * i + 2] as u64) << 16)
            | ((inp[5 * i + 3] as u64) << 24)
            | ((inp[5 * i + 4] as u64) << 32);
        all[8 * i]     = ( w        & 0x1F) as u16;
        all[8 * i + 1] = ((w >> 5)  & 0x1F) as u16;
        all[8 * i + 2] = ((w >> 10) & 0x1F) as u16;
        all[8 * i + 3] = ((w >> 15) & 0x1F) as u16;
        all[8 * i + 4] = ((w >> 20) & 0x1F) as u16;
        all[8 * i + 5] = ((w >> 25) & 0x1F) as u16;
        all[8 * i + 6] = ((w >> 30) & 0x1F) as u16;
        all[8 * i + 7] = ((w >> 35) & 0x1F) as u16;
    }
    let mut sym_a = [0u16; N];
    let mut sym_b = [0u16; N];
    sym_a.copy_from_slice(&all[0..N]);
    sym_b.copy_from_slice(&all[N..2 * N]);
    (sym_a, sym_b)
}

// ============================================================================
// 4. FO-style KEM, implicit rejection [V1-LIFT, FO transform byte-identical].
//    Proof pending; IND-CCA2 not claimed.
// ============================================================================
pub struct PublicKey(pub [u8; PK_BYTES]);
pub struct Ciphertext(pub [u8; CT_BYTES]);

pub struct SecretKey {
    s_a: [SkewElem; K],
    pk: [u8; PK_BYTES],
    pk_hash: [u8; 32],
    z: [u8; 32],
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        zeroize_skew_vec(&mut self.s_a);
        zeroize_bytes(&mut self.z);
    }
}

/// Branch-free ciphertext compare: 0x00 if equal, 0xFF otherwise.
/// [V1-LIFT, no mutant cfgs in the V2-1 lift.]
#[inline(never)]
fn ct_neq_mask(a: &[u8; CT_BYTES], b: &[u8; CT_BYTES]) -> u8 {
    let mut diff: u16 = 0;
    for i in 0..CT_BYTES {
        diff |= (a[i] ^ b[i]) as u16;
    }
    !(((diff.wrapping_sub(1)) >> 8) as u8)
}

/// Deterministic CPA encryption. `msg` (32 B) and `coins` (32 B) are SECRET.
/// `w` (the pre-compression v-leg) is compressed with d_v = 5:
///   cv = floor( (w + bit * q/2 + q/(2t)) * t / q ) mod t
///       = floor( (w + bit * 4096 + 128) / 256 ) mod 32
/// equivalent to the V1 formula with (d_v = 4; shift = 9; offset = 256)
/// updated to (d_v = 5; shift = 8; offset = 128). The message-bit position
/// q/2 = 4096 is unchanged.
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
        // V2-1 v-leg compression at d_v = 5:
        cv_a[i] = (w_b.a.0[i].wrapping_add(bit_a << 12).wrapping_add(128) >> 8) & T_MASK;
        let bit_b = ((msg[16 + i / 8] >> (i % 8)) & 1) as u16;
        cv_b[i] = (w_b.b.0[i].wrapping_add(bit_b << 12).wrapping_add(128) >> 8) & T_MASK;
    }
    pack_v5(&cv_a, &cv_b, &mut ct[PK_VEC_BYTES..CT_BYTES]);

    zeroize_skew_vec(&mut s_b);
    zeroize_skew(&mut w_b);
    for j in 0..K { zeroize_skew(&mut y_b[j]); }
    zeroize_u16(&mut cv_a);
    zeroize_u16(&mut cv_b);
    ct
}

/// Derandomized keygen (KAT/CI). `entropy` = rho(32) || seed_s(32) || z(32).
/// [V1-LIFT shape, with K=4; entropy contract unchanged.]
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
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-PK-HASH", &[&pk_bytes], &mut pk_hash, false);

    let sk = SecretKey { s_a, pk: pk_bytes, pk_hash, z };
    zeroize_skew_vec(&mut s_a);
    zeroize_bytes(&mut seed_s);
    for i in 0..K { zeroize_skew(&mut y_a[i]); }
    zeroize_bytes(&mut z);
    (PublicKey(pk_bytes), sk)
}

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

/// Derandomized encaps (KAT/CI). `m` is the 32-byte FO message seed. [V1-LIFT.]
pub fn encaps_derand(pk: &PublicKey, m_in: &[u8; 32]) -> (Ciphertext, [u8; 32]) {
    let mut rho_a = [0u8; 32];
    rho_a.copy_from_slice(&pk.0[0..32]);
    let b_a = unpack_vec10(&pk.0[32..PK_BYTES]);

    let mut pk_hash = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-PK-HASH", &[&pk.0], &mut pk_hash, false);

    let mut m = [0u8; 32];
    m.copy_from_slice(m_in);

    let mut g_out = [0u8; 64];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-G", &[&m, &pk_hash], &mut g_out, true);
    let mut kr = [0u8; 32];
    let mut r_coins = [0u8; 32];
    kr.copy_from_slice(&g_out[0..32]);
    r_coins.copy_from_slice(&g_out[32..64]);

    let ct_bytes = cpa_encrypt(&rho_a, &b_a, &m, &r_coins);

    let mut ct_hash = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-CT-HASH", &[&ct_bytes], &mut ct_hash, false);

    let mut ss = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-KDF", &[&kr, &ct_hash], &mut ss, true);

    zeroize_bytes(&mut m);
    zeroize_bytes(&mut g_out);
    zeroize_bytes(&mut kr);
    zeroize_bytes(&mut r_coins);
    (Ciphertext(ct_bytes), ss)
}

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

/// [Job 19 FIX F-R1-01] Decode-bit helper — pure refactor of the `d.wrapping_add(2048) >> 12 & 1`
/// arithmetic that was inline at two sites in `decaps` (a-side and b-side). Same operations,
/// same order, same constants, same `u16` type. Called from BOTH `decaps` and
/// `decode_boundary_check` so the boundary test exercises the shipped code by construction
/// (kills M07: `wrapping_add(2048) → wrapping_add(2047)`).
#[inline(always)]
fn decaps_decode_bit(d: u16) -> u16 {
    (d.wrapping_add(2048) >> 12) & 1
}

/// Decaps with implicit rejection. [V1-LIFT, FO transform byte-identical.]
/// Secret-dependent paths are branch-free; the single call to ct_neq_mask is
/// #[inline(never)] and iterates every ciphertext byte unconditionally.
/// v-leg decompression: c = cv * (q/t) = cv * 256 = cv << 8 (V2-1 d_v=5).
pub fn decaps(sk: &SecretKey, ct: &Ciphertext) -> [u8; 32] {
    let u = unpack_vec10(&ct.0[0..PK_VEC_BYTES]);
    let u_hat = lift_p_to_q(&u);

    let mut w_a = SkewElem::zero();
    for j in 0..K {
        let mut prod = skew_mul(&u_hat[j], &sk.s_a[j]);
        w_a = skew_add(&w_a, &prod);
        zeroize_skew(&mut prod);
    }

    let (cv_a, cv_b) = unpack_v5(&ct.0[PK_VEC_BYTES..CT_BYTES]);
    let mut m_prime = [0u8; 32];
    for i in 0..N {
        // a-side
        let c_a = ((cv_a[i] & T_MASK) as u16) << 8; // decompress: * (q/t) = * 256
        let d_a = c_a.wrapping_sub(w_a.a.0[i]) & Q_MASK;
        let bit_a = decaps_decode_bit(d_a);
        m_prime[i / 8] |= (bit_a as u8) << (i % 8);
        // b-side
        let c_b = ((cv_b[i] & T_MASK) as u16) << 8;
        let d_b = c_b.wrapping_sub(w_a.b.0[i]) & Q_MASK;
        let bit_b = decaps_decode_bit(d_b);
        m_prime[16 + i / 8] |= (bit_b as u8) << (i % 8);
    }

    let mut g_out = [0u8; 64];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-G", &[&m_prime, &sk.pk_hash], &mut g_out, true);
    let mut kr_prime = [0u8; 32];
    let mut r_coins = [0u8; 32];
    kr_prime.copy_from_slice(&g_out[0..32]);
    r_coins.copy_from_slice(&g_out[32..64]);

    let mut rho_a = [0u8; 32];
    rho_a.copy_from_slice(&sk.pk[0..32]);
    let b_a = unpack_vec10(&sk.pk[32..PK_BYTES]);
    let mut ct_expected = cpa_encrypt(&rho_a, &b_a, &m_prime, &r_coins);

    let fail_mask = ct_neq_mask(&ct.0, &ct_expected);

    let mut kr_reject = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-REJECT", &[&sk.z, &ct.0], &mut kr_reject, true);

    let mut kr_final = [0u8; 32];
    for i in 0..32 {
        kr_final[i] = (kr_prime[i] & !fail_mask) | (kr_reject[i] & fail_mask);
    }

    let mut ct_hash = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-CT-HASH", &[&ct.0], &mut ct_hash, false);

    let mut ss = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-KDF", &[&kr_final, &ct_hash], &mut ss, true);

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
// 5. OS CSPRNG (fail-closed). Non-/dev/urandom platforms return false. [V1-LIFT.]
// ============================================================================
fn os_random(buf: &mut [u8]) -> bool {
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        return f.read_exact(buf).is_ok();
    }
    false
}

// ============================================================================
// 6. KAT transcripts + self-tests. Deterministic.
//    Exit status is non-zero if any check fails.
// ============================================================================
#[cfg(not(dudect))]
const KAT_ROUNDS: usize = 200;
#[cfg(not(dudect))]
const CT_BITS: usize = CT_BYTES * 8;

/// Computed from the first clean run (rustc 1.97.0, x86_64, 2026-12-14).
/// RETAINED EXACTLY from Job 18 — Job 19 MUST reproduce this byte-for-byte.
/// The binary self-checks against the embedded value; if the value reads
/// `__GOLDEN__`, no embedded check is applied on this run (bootstrap mode).
#[cfg(not(dudect))]
const GOLDEN_J18_TRANSCRIPT: &str = "2DC3862E03C5CE10BCC308BC5FCEBD3D465C01B2132E821B55327752C4B6A359";

/// [Job 19 S4a] NEW transcript that additionally absorbs `ss_alice` each
/// round.  Kills M05 / M13 (Ledger F-02/F-03): the Job 18 transcript did
/// not witness the decaps output, so a mutant that broke round-trip while
/// leaving `ss_bob` unchanged matched the J18 golden.  Set to `__GOLDEN__`
/// to re-bootstrap after a parameter-neutral refactor.
#[cfg(not(dudect))]
const GOLDEN_J19_TRANSCRIPT_V2: &str = "C52B89128C8C050846BF09901A13393C8BB8D2528C94827C094DBE6F316E4ED4";

#[cfg(not(dudect))]
fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 * b.len());
    for x in b { s.push_str(&format!("{:02X}", x)); }
    s
}

#[cfg(not(dudect))]
fn shake_kat_check() -> (usize, usize) {
    // SHAKE256 vectors from an independent implementation (Python 3.13 hashlib,
    // OpenSSL backend), first 32 output bytes. Inputs: "", "abc", bytes 0..199.
    // [V1-LIFT: this check validates the sponge layer, same as V1 does.]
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

/// Expected implicit-rejection shared secret, computed from the FORMULA,
/// not from decaps. [V1-LIFT, tag updated.]
#[cfg(not(dudect))]
fn expected_reject_ss(z: &[u8], ct: &[u8; CT_BYTES]) -> [u8; 32] {
    let mut kbad = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-REJECT", &[z, ct], &mut kbad, true);
    let mut h = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-CT-HASH", &[ct], &mut h, false);
    let mut ss = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-KDF", &[&kbad, &h], &mut ss, true);
    zeroize_bytes(&mut kbad);
    ss
}

/// [Job 19 S1 / §2.4] Slice-length rejection adapter.  Returns a shared
/// secret equal to `SHAKE256(FO-REJECT || sk.z || "LEN-REJECT")[0..32]` when
/// `bytes.len() != CT_BYTES`; otherwise dispatches to the fixed-size decaps.
/// The length check is constant-time on the length value (early-out).
#[cfg(not(dudect))]
fn decaps_slice(sk: &SecretKey, bytes: &[u8]) -> [u8; 32] {
    if bytes.len() == CT_BYTES {
        let mut arr = [0u8; CT_BYTES];
        arr.copy_from_slice(bytes);
        return decaps(sk, &Ciphertext(arr));
    }
    // LEN-REJECT arm: domain-separated from the fixed-length reject.  Absorb
    // only the secret `z` and the fixed label — never the input bytes (which
    // could be too long and take variable time to hash).
    let mut kbad = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-REJECT",
                &[&sk.z, b"LEN-REJECT"], &mut kbad, true);
    let mut h = [0u8; 32];
    // ct_hash is zero-bytes under LEN-REJECT (no CT to hash); separates
    // domain explicitly.
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-CT-HASH",
                &[b"LEN-REJECT"], &mut h, false);
    let mut ss = [0u8; 32];
    hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-KDF",
                &[&kbad, &h], &mut ss, true);
    zeroize_bytes(&mut kbad);
    ss
}

/// [Job 19 S4a / §3.3] Decode-boundary check — kills M07 (`+2048 → +2047`).
/// Enumerates the six boundary values d ∈ {2040, 2048, 2056, 6136, 6144, 6152}
/// against the pure-arithmetic decoder and asserts the expected bit.
#[cfg(not(dudect))]
fn decode_boundary_check() -> (usize, usize) {
    // [Job 19 FIX F-R1-01] This test now exercises `decaps_decode_bit` — the
    // shared helper that `decaps` itself calls — rather than a reimplementation.
    // A mutation of the `wrapping_add(2048)` constant in the helper is observed
    // here on both sides of each boundary.
    //
    // Expected under honest code: 2040 → 0; 2048 → 1; 2056 → 1;
    // 6136 → 1; 6144 → 0 (wraps); 6152 → 0.
    let cases: [(u16, u16); 6] = [
        (2040, 0), (2048, 1), (2056, 1),
        (6136, 1), (6144, 0), (6152, 0),
    ];
    let mut ok = 0usize;
    for (d, want) in cases.iter() {
        if decaps_decode_bit(*d) == *want { ok += 1; }
    }
    (ok, cases.len())
}

/// [Job 19 S4a / §3.4] CV-01 + CV-02 slice length-rejection vectors.
/// Returns (ok_count, total, len_reject_separates_from_valid_reject).
#[cfg(not(dudect))]
fn cross_version_slice_check(kg_entropy: &[u8; 96]) -> (usize, usize, bool) {
    let (pk, sk) = keygen_derand(kg_entropy);
    let z = &kg_entropy[64..96];

    // A valid-length rejection, for comparison.
    let (ct_ok, _) = encaps_derand(&pk, &[0u8; 32]);
    let mut tampered = ct_ok.0;
    tampered[0] ^= 1; // flip one bit → valid-length reject
    let valid_len_reject = decaps_slice(&sk, &tampered);
    let valid_len_formula = expected_reject_ss(z, &tampered);

    // CV-01: length 1088 B (V1 CT). CV-02: length 1408 B (V2-0 CT).
    let cv01 = vec![0u8; 1088];
    let cv02 = vec![0u8; 1408];

    let ss_cv01 = decaps_slice(&sk, &cv01);
    let ss_cv02 = decaps_slice(&sk, &cv02);

    // Expected LEN-REJECT formula.
    let mut want_len_reject = [0u8; 32];
    {
        let mut kbad = [0u8; 32];
        hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-REJECT",
                    &[z, b"LEN-REJECT"], &mut kbad, true);
        let mut h = [0u8; 32];
        hash_domain(b"JAIC-SkewMLWR-1024-V2-1-CT-HASH",
                    &[b"LEN-REJECT"], &mut h, false);
        hash_domain(b"JAIC-SkewMLWR-1024-V2-1-FO-KDF",
                    &[&kbad, &h], &mut want_len_reject, true);
    }

    let mut ok = 0usize;
    if ss_cv01 == want_len_reject { ok += 1; }
    if ss_cv02 == want_len_reject { ok += 1; }

    // The LEN-REJECT must differ from the valid-length formula reject.
    // And from the valid-length reject output.  (Domain separation.)
    let separates = ss_cv01 != valid_len_reject
                 && ss_cv02 != valid_len_reject
                 && ss_cv01 != valid_len_formula
                 && ss_cv02 != valid_len_formula;

    (ok, 2, separates)
}

/// [Job 19 S4a / §3.4] RNG smoke tests on keygen_rand and randomized encaps.
/// Returns (ok, total, skipped).  Gates on /dev/urandom; SKIPS gracefully if
/// the device is absent.
#[cfg(not(dudect))]
fn rng_smoke_check() -> (usize, usize, bool) {
    use std::fs::File;
    if File::open("/dev/urandom").is_err() {
        return (0, 0, true);
    }
    let mut ok = 0usize;
    let total = 4usize;

    // (1) Two keygen_rand calls return different PKs.
    let (pk1, _sk1) = match keygen_rand() { Ok(v) => v, Err(_) => return (ok, total, true) };
    let (pk2, _sk2) = match keygen_rand() { Ok(v) => v, Err(_) => return (ok, total, true) };
    if pk1.0 != pk2.0 { ok += 1; }
    if pk1.0.len() == PK_BYTES { ok += 1; }

    // (2) randomized encaps round-trip: fix a key, randomize encaps, assert
    //     decaps recovers; two consecutive encaps calls produce different CTs.
    let fixed_kg = [0x5A; 96];
    let (pk, sk) = keygen_derand(&fixed_kg);
    let (ct_a, ss_a) = match encaps(&pk) { Ok(v) => v, Err(_) => return (ok, total, true) };
    let (ct_b, ss_b) = match encaps(&pk) { Ok(v) => v, Err(_) => return (ok, total, true) };
    let ss_a_dec = decaps(&sk, &ct_a);
    let ss_b_dec = decaps(&sk, &ct_b);
    if ss_a_dec == ss_a && ss_b_dec == ss_b { ok += 1; }
    if ct_a.0 != ct_b.0 { ok += 1; }

    (ok, total, false)
}

/// [Job 19 S4a] Dump first `n` deterministic rounds as a KAT vector JSON file.
/// Uses the same SHAKE256("KAT-SEED-J19"||i) feed as the self-test's master
/// loop so vectors are reproducible from master alone.  Non-sensitive: no
/// secret bytes or entropy survive after decaps completes.
#[cfg(not(dudect))]
fn kat_vectors_dump(path: &str, master: &[u8], n: usize) {
    use std::io::Write;
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"spec\": \"V2-SPEC-v3 §3.1 KAT\",\n");
    out.push_str("  \"params\": {\"K\":4,\"N\":128,\"q\":8192,\"p\":1024,\"t\":32},\n");
    out.push_str("  \"golden_j18\": \"");
    out.push_str(GOLDEN_J18_TRANSCRIPT);
    out.push_str("\",\n  \"golden_j19\": \"");
    out.push_str(GOLDEN_J19_TRANSCRIPT_V2);
    out.push_str("\",\n  \"vectors\": [\n");
    for i in 0..n {
        let mut kg = [0u8; 96];
        let mut sh = Shake256::new();
        sh.absorb(master);
        sh.absorb(b"KAT-SEED-J19");
        sh.absorb(&(i as u64).to_le_bytes());
        sh.squeeze(&mut kg);
        let (pk, sk) = keygen_derand(&kg);
        let mut ee = [0u8; 32];
        let mut sh2 = Shake256::new();
        sh2.absorb(master);
        sh2.absorb(b"KAT-ENCAPS-J19");
        sh2.absorb(&(i as u64).to_le_bytes());
        sh2.squeeze(&mut ee);
        let (ct, ss_bob) = encaps_derand(&pk, &ee);
        let ss_alice = decaps(&sk, &ct);
        let pk_hash = {
            let mut s = Shake256::new();
            s.absorb(&pk.0);
            let mut h = [0u8; 32];
            s.squeeze(&mut h);
            hex(&h)
        };
        let ct_hash = {
            let mut s = Shake256::new();
            s.absorb(&ct.0);
            let mut h = [0u8; 32];
            s.squeeze(&mut h);
            hex(&h)
        };
        out.push_str("    {\n      \"round\": ");
        out.push_str(&i.to_string());
        out.push_str(",\n      \"kg_entropy_hash\": \"");
        let mut s = Shake256::new();
        s.absorb(&kg);
        let mut h = [0u8; 32];
        s.squeeze(&mut h);
        out.push_str(&hex(&h));
        out.push_str("\",\n      \"encaps_entropy_hash\": \"");
        let mut s2 = Shake256::new();
        s2.absorb(&ee);
        let mut h2 = [0u8; 32];
        s2.squeeze(&mut h2);
        out.push_str(&hex(&h2));
        out.push_str("\",\n      \"pk_bytes\": ");
        out.push_str(&pk.0.len().to_string());
        out.push_str(",\n      \"pk_sha_shake\": \"");
        out.push_str(&pk_hash);
        out.push_str("\",\n      \"ct_bytes\": ");
        out.push_str(&ct.0.len().to_string());
        out.push_str(",\n      \"ct_sha_shake\": \"");
        out.push_str(&ct_hash);
        out.push_str("\",\n      \"ss_bob\": \"");
        out.push_str(&hex(&ss_bob));
        out.push_str("\",\n      \"ss_alice\": \"");
        out.push_str(&hex(&ss_alice));
        out.push_str("\",\n      \"matches\": ");
        out.push_str(if ss_bob == ss_alice { "true" } else { "false" });
        out.push_str("\n    }");
        if i + 1 < n { out.push_str(","); }
        out.push_str("\n");
        let _ = sk; // sk dropped (wipes)
    }
    out.push_str("  ]\n}\n");
    if let Ok(mut f) = std::fs::File::create(path) {
        let _ = f.write_all(out.as_bytes());
    }
}

/// Drop-wipe assertions [V1-LIFT, SecretKey shape adjusted for K=4].
#[cfg(not(dudect))]
fn drop_wipe_checks(kg_entropy: &[u8; 96]) -> (bool, bool) {
    use std::mem::ManuallyDrop;
    use std::ptr::{addr_of, drop_in_place, read_volatile};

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
#[path = "dudect_v2_1.rs"]
mod dudect;

#[cfg(dudect)]
fn main() {
    dudect::run();
}

#[cfg(not(dudect))]
fn main() {
    use std::time::Instant;
    let mut failures: u64 = 0;

    // Deterministic master seed -> per-trial entropy (KAT discipline).
    let master = *b"JAIC-SkewMLWR-1024-V2-1-KAT-MASTER--\
                    0001"; // 40 bytes label, fixed
    let _ = master; // consumed below

    // Primary KAT transcript: label distinct from V1's, so V1 and V2-1 KATs
    // cannot be confused.
    let mut transcript = Shake256::new();
    transcript.absorb(b"JAIC-SkewMLWR-1024-V2-1-TRANSCRIPT-J18");

    // [Job 19 S4a] Parallel J19 transcript — tagged distinctly from J18, and
    // absorbs `ss_alice` each round, so a mutation that leaves `ss_bob`
    // intact while breaking round-trip (M05, M13) drives J19 off golden.
    // Kept strictly parallel to the J18 absorb order so J18 stays byte-stable.
    let mut transcript_j19 = Shake256::new();
    transcript_j19.absorb(b"JAIC-SkewMLWR-1024-V2-1-TRANSCRIPT-J19");

    let mut roundtrip_ok = 0usize;
    let mut neg_total = 0usize;
    let mut neg_formula = 0usize;
    let mut neg_differs = 0usize;
    let mut sweep_bits_scanned = 0usize;
    let mut sweep_formula = 0usize;
    let mut sweep_differs = 0usize;
    let mut wrong_key_total = 0usize;
    let mut wrong_key_diff = 0usize;
    let mut wrong_key_formula = 0usize;
    let mut kg0_saved = [0u8; 96];

    // Per-round Wrong-Key test: decap under a DIFFERENT key, expect the formula
    // implicit-rejection output under that key.
    // Per-round Malformed CT: random bytes, then three single-bit flips at
    // pseudorandom positions.
    // Light sweep: 256 flips on the first two keys (sampled at every bit of a
    // small window).  The exhaustive sweep is expensive — for Job 18 we sample.
    let empirical_dfr_trials: usize = 2000;
    let mut empirical_dfr_failures: usize = 0;

    for r in 0..KAT_ROUNDS {
        // kg_entropy(96) || enc_m(32) || other_kg(96) || rand_ct(1440) || neg_positions(32)
        let mut drbg = Shake256::new();
        drbg.absorb(b"JAIC-SkewMLWR-1024-V2-1-KAT-DRBG");
        drbg.absorb(&master);
        drbg.absorb(&(r as u32).to_le_bytes());
        let mut kg_entropy = [0u8; 96];
        let mut enc_m = [0u8; 32];
        let mut other_kg = [0u8; 96];
        let mut rand_ct = [0u8; CT_BYTES];
        let mut neg_pos = [0u8; 32];
        drbg.squeeze(&mut kg_entropy);
        drbg.squeeze(&mut enc_m);
        drbg.squeeze(&mut other_kg);
        drbg.squeeze(&mut rand_ct);
        drbg.squeeze(&mut neg_pos);
        if r == 0 { kg0_saved = kg_entropy; }
        let z = &kg_entropy[64..96];

        let (pk, sk) = keygen_derand(&kg_entropy);
        let (ct, ss_bob) = encaps_derand(&pk, &enc_m);
        let ss_alice = decaps(&sk, &ct);
        if ss_bob == ss_alice { roundtrip_ok += 1; } else { failures += 1; }

        transcript.absorb(&pk.0);
        transcript.absorb(&ct.0);
        transcript.absorb(&ss_bob);

        // [Job 19 S4a] Same order into J19 transcript, PLUS ss_alice.
        transcript_j19.absorb(&pk.0);
        transcript_j19.absorb(&ct.0);
        transcript_j19.absorb(&ss_bob);
        transcript_j19.absorb(&ss_alice);

        // Negative KAT vectors: A = u-region flip, B = v-region flip,
        // C = pseudo-random DRBG ciphertext (full malformed CT). Each must
        // return the formula rejection value.
        let pos_a = ((r * 7) % CT_BITS) as usize;
        let pos_b = PK_VEC_BYTES * 8 + ((r * 131) % (CT_V_BYTES * 8));
        let mut negs: [[u8; CT_BYTES]; 3] = [ct.0, ct.0, rand_ct];
        negs[0][pos_a / 8] ^= 1 << (pos_a % 8);
        negs[1][pos_b / 8] ^= 1 << (pos_b % 8);
        for neg in negs.iter() {
            let ss_t = decaps(&sk, &Ciphertext(*neg));
            let want = expected_reject_ss(z, neg);
            neg_total += 1;
            if ss_t == want { neg_formula += 1; } else { failures += 1; }
            if ss_t != ss_bob { neg_differs += 1; } else { failures += 1; }   // [S4a] enforce
            transcript.absorb(neg);
            transcript.absorb(&ss_t);
            transcript_j19.absorb(neg);
            transcript_j19.absorb(&ss_t);
        }

        // [Job 19 S4a] FULL 3-key × 11520-bit sweep = 34,560 flips, replacing
        // the Job 18 sampled sweep (Rook F-04 blocker; Ledger F-04 MEDIUM).
        // Sweep results are NOT absorbed into either transcript (so J18 stays
        // byte-identical); the counters are enforced instead.
        let _ = neg_pos; // Job 19: positions are enumerated, not sampled.
        if r < 3 {
            for bit in 0..CT_BITS {
                let mut t = ct.0;
                t[bit / 8] ^= 1 << (bit % 8);
                let ss_t = decaps(&sk, &Ciphertext(t));
                let want = expected_reject_ss(z, &t);
                sweep_bits_scanned += 1;
                if ss_t == want   { sweep_formula += 1; } else { failures += 1; }
                if ss_t != ss_bob { sweep_differs += 1; } else { failures += 1; } // [S4a] enforce
            }
        }

        // Wrong-key test: decap ct under a different, independent key.
        {
            let (_pk2, sk2) = keygen_derand(&other_kg);
            let z2 = &other_kg[64..96];
            let ss_wrong = decaps(&sk2, &ct);
            let want_wrong = expected_reject_ss(z2, &ct.0);
            wrong_key_total += 1;
            if ss_wrong == want_wrong { wrong_key_formula += 1; } else { failures += 1; }
            if ss_wrong != ss_bob { wrong_key_diff += 1; } else { failures += 1; } // [S4a] enforce
        }
    }

    // Empirical decapsulation-failure check: `empirical_dfr_trials` fresh
    // (kg, m) draws, round-trip each, count mismatches. Each iteration uses a
    // fresh sponge, indexed by `t`, so the V1-shape sponge (which does not
    // support absorb-after-squeeze on the same instance) is used correctly.
    // The modelled baseline log2 DFR is -232.966041 (V2-SPEC-v3 §1.4;
    // receipts/dfr_pin.json), so zero failures are expected at any feasible
    // sample size; a non-zero count would be a code bug.  The report must not
    // claim more than the run shows: the 95% Clopper-Pearson upper bound for
    // 0/2000 failures is 2^-9.384 (Ledger F-08).
    // [Job 19 FIX F-R1-02] Track observed iterations and fence against const-folding;
    // the reported denominator becomes the observed count, and a loop that runs the
    // wrong number of times (Ledger M21: "DFR loop disabled, runs 0 times") trips
    // the `dfr_iters_observed != empirical_dfr_trials` check below.
    let mut dfr_iters: usize = 0;
    for t in 0..empirical_dfr_trials {
        dfr_iters += 1;
        std::hint::black_box(&dfr_iters);
        let mut drbg = Shake256::new();
        drbg.absorb(b"JAIC-SkewMLWR-1024-V2-1-EMPIRICAL-DFR");
        drbg.absorb(&master);
        drbg.absorb(&(t as u32).to_le_bytes());
        let mut kg = [0u8; 96];
        let mut m = [0u8; 32];
        drbg.squeeze(&mut kg);
        drbg.squeeze(&mut m);
        let (pk, sk) = keygen_derand(&kg);
        let (ct, ss_bob) = encaps_derand(&pk, &m);
        let ss_alice = decaps(&sk, &ct);
        if ss_bob != ss_alice { empirical_dfr_failures += 1; }
    }
    let dfr_iters_observed = std::hint::black_box(dfr_iters);
    if dfr_iters_observed != empirical_dfr_trials { failures += 1; }

    let mut tdig = [0u8; 32];
    transcript.squeeze(&mut tdig);
    let transcript_hex = hex(&tdig);
    let transcript_match = transcript_hex == GOLDEN_J18_TRANSCRIPT;
    if GOLDEN_J18_TRANSCRIPT != "__GOLDEN__" && !transcript_match { failures += 1; }

    // [Job 19 S4a] J19 transcript check.
    let mut tdig_j19 = [0u8; 32];
    transcript_j19.squeeze(&mut tdig_j19);
    let transcript_j19_hex = hex(&tdig_j19);
    let transcript_j19_match = transcript_j19_hex == GOLDEN_J19_TRANSCRIPT_V2;
    if GOLDEN_J19_TRANSCRIPT_V2 != "__GOLDEN__" && !transcript_j19_match { failures += 1; }

    // [Job 19 S4a] KAT_VECTORS_FILE env var → dump first ten rounds as JSON.
    if let Ok(path) = std::env::var("KAT_VECTORS_FILE") {
        kat_vectors_dump(&path, &master, 10);
    }

    // [Job 19 S4a] §3.3 — decode-boundary vector (kills M07).
    let (dec_bd_ok, dec_bd_n) = decode_boundary_check();
    if dec_bd_ok != dec_bd_n { failures += 1; }

    // [Job 19 S4a] §3.4 — CV-01 (V1 CT of 1088 B) and CV-02 (V2-0 CT of 1408 B)
    // slice-length rejection; both must take the LEN-REJECT arm of
    // decaps_slice and MUST NOT equal a valid-length reject.
    let (cv_ok, cv_n, cv_separates) = cross_version_slice_check(&kg0_saved);
    if cv_ok != cv_n { failures += 1; }
    if !cv_separates { failures += 1; }

    // [Job 19 S4a] §3.4 — RNG smoke tests on keygen_rand and encaps randomized.
    let (rng_ok, rng_n, rng_skipped) = rng_smoke_check();
    if rng_ok != rng_n { failures += 1; }

    let (kat_ok, kat_n) = shake_kat_check();
    if kat_ok != kat_n { failures += 1; }
    let (sk_wipe_ok, sh_wipe_ok) = drop_wipe_checks(&kg0_saved);
    if !sk_wipe_ok { failures += 1; }
    if !sh_wipe_ok { failures += 1; }

    // Benchmark (round-0 vectors). Informational only.
    // [Job 19 S4b] Benchmark outputs black_box'd so rustc's -O cannot elide the
    // loop bodies. The inputs are also black_box'd each iteration (Rook F-01).
    use std::hint::black_box;
    let mut drbg = Shake256::new();
    drbg.absorb(b"JAIC-SkewMLWR-1024-V2-1-KAT-DRBG");
    drbg.absorb(&master);
    drbg.absorb(&0u32.to_le_bytes());
    let mut kg0 = [0u8; 96];
    let mut m0 = [0u8; 32];
    drbg.squeeze(&mut kg0);
    drbg.squeeze(&mut m0);
    let (pk, sk) = keygen_derand(&kg0);
    let (ct, _) = encaps_derand(&pk, &m0);
    let t0 = Instant::now();
    for _ in 0..KAT_ROUNDS { black_box(keygen_derand(black_box(&kg0))); }
    let kg_us = t0.elapsed().as_micros() as f64 / KAT_ROUNDS as f64;
    let t1 = Instant::now();
    for _ in 0..KAT_ROUNDS { black_box(encaps_derand(black_box(&pk), black_box(&m0))); }
    let enc_us = t1.elapsed().as_micros() as f64 / KAT_ROUNDS as f64;
    let t2 = Instant::now();
    for _ in 0..KAT_ROUNDS { black_box(decaps(black_box(&sk), black_box(&ct))); }
    let dec_us = t2.elapsed().as_micros() as f64 / KAT_ROUNDS as f64;

    println!("=== JAIC-SkewMLWR V2-1 (Job 18 implementation, Carbon) ===");
    println!("RESEARCH ARTIFACT ONLY. Not for production; not for the wallet.");
    println!("Historical generic attack-cost model delta vs ML-KEM-768: -1.7 modelled bits;");
    println!("not an equivalence claim; no security category established.");
    println!("PK {} B | CT {} B | SS 32 B (V1: 992 / 1088 / 32)", PK_BYTES, CT_BYTES);
    println!("Round-trips (KAT path): {}/{}", roundtrip_ok, KAT_ROUNDS);
    println!("SHAKE256 known-answer vectors vs independent implementation: {}/{}", kat_ok, kat_n);
    println!("Implicit rejection, negative KAT vectors: {}/{} equal KDF(R(z||c'), H(c')); {}/{} differ from honest ss",
             neg_formula, neg_total, neg_differs, neg_total);
    println!("Full single-bit sweep ({} bits across first 3 keys): {}/{} formula; {}/{} differ from honest ss",
             sweep_bits_scanned, sweep_formula, sweep_bits_scanned, sweep_differs, sweep_bits_scanned);
    println!("Wrong-key test ({} rounds): {}/{} equal the formula under the OTHER key; {}/{} differ from honest ss",
             wrong_key_total, wrong_key_formula, wrong_key_total, wrong_key_diff, wrong_key_total);
    // [Job 19 S4a / S4b] Print the actual counter (M21 kill: Ledger F-03 showed
    // M21's disabling of the DFR loop passed under the Job 18 hardcoded print).
    println!("Empirical decapsulation-failure sample: {} observed failures in {} round-trips",
             empirical_dfr_failures, dfr_iters_observed);
    println!("  NOTE: Modelled baseline log2 DFR is -232.966041 under the grain-8 MLWR-only law");
    println!("        (V2-SPEC-v3 §1.4; verifier: tools/verify_dfr_pin.py).  At that rate, zero");
    println!("        failures are expected in any feasible sample.  This run's absence of");
    println!("        failures is a code sanity check and NOT evidence that the modelled rate");
    println!("        is correct.  The exact 95% Clopper-Pearson upper bound for 0 failures in");
    println!("        {} trials is 2^-9.384 (Ledger F-08).", empirical_dfr_trials);
    if empirical_dfr_failures != 0 {
        println!("  WARNING: {} empirical decapsulation failures observed — this contradicts the model", empirical_dfr_failures);
        failures += 1;
    }
    println!("Drop wipe, SecretKey (s_a, z nonzero before, zero after): {}", if sk_wipe_ok { "OK" } else { "FAILED" });
    println!("Drop wipe, Shake256 state (nonzero before, zero after): {}", if sh_wipe_ok { "OK" } else { "FAILED" });
    println!("Job 18 primary transcript (SHAKE256-32) = {}  [{}]", transcript_hex,
             if GOLDEN_J18_TRANSCRIPT == "__GOLDEN__" { "no embedded expected value — bootstrap run" }
             else if transcript_match { "MATCHES embedded golden" } else { "DIFFERS from embedded golden" });
    println!("Job 19 transcript V2 (SHAKE256-32, absorbs ss_alice) = {}  [{}]",
             transcript_j19_hex,
             if GOLDEN_J19_TRANSCRIPT_V2 == "__GOLDEN__" { "no embedded expected value — bootstrap run" }
             else if transcript_j19_match { "MATCHES embedded golden" } else { "DIFFERS from embedded golden" });
    println!("Decode-boundary check (§3.3): {}/{}",  dec_bd_ok, dec_bd_n);
    println!("Cross-version slice rejection (CV-01/CV-02): {}/{} LEN-REJECT; separates from valid reject: {}",
             cv_ok, cv_n, cv_separates);
    println!("RNG smoke tests: {}/{}{}", rng_ok, rng_n,
             if rng_skipped { "  (SKIPPED — /dev/urandom unavailable)" } else { "" });
    // [Job 19 S4b] Report actual compile-time ARCH, not a hardcoded string.
    println!("Latency (informational, {}, release): KeyGen {:.1} us | Encaps {:.1} us | Decaps {:.1} us",
             std::env::consts::ARCH, kg_us, enc_us, dec_us);
    if failures == 0 {
        println!("SELF-TEST: ALL CHECKS PASSED");
    } else {
        println!("SELF-TEST: FAILED ({} failing checks)", failures);
        std::process::exit(1);
    }
}
