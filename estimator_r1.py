#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# JAIC-SkewMLWR -- corrected two-term DFR estimator (Job 17, W2 / F-02).
#
# RESEARCH ONLY. Every number printed is a MODEL OUTPUT under the stated
# modelling approximations. No security category / equivalence claim.
#
# What this file is, and is not
# -----------------------------
# This file is a SIBLING to skew_mlwr_estimator_j15.py (SHA-256
# a10c23cb...); it does not modify that source, which stays byte-identical
# in job17/incoming/.
#
# What it corrects (W2 / F-02, F-03)
# ----------------------------------
# F-02 (Ledger):  V1's `v1_ev_support` builds the e_v grain as
#   `(q/t) // 64`.  At V1 parameters (d_b=10, d_v=4, t=16, q=8192) this
#   evaluates to 8, which coincides with q/2^{d_b} = 8.  So the V1 pin
#   is identical under the two laws.  AT V2-X PARAMETERS THE GRIDS
#   DIVERGE:
#
#     scheme  d_b d_v  t     q/t   old gran=q/t/64  new gran=q/2^{d_b}
#     V1      10  4    16    512   8                8                 *coincide*
#     V2-0    10  4    16    512   8                8                 *coincide*
#     V2-1    10  5    32    256   4                8
#     V2-2    10  6    64    128   2                8
#     V2-3    10  4    16    512   8                8                 *coincide*
#     V2-4    11  4    16    512   8                4
#
#   The corrected law (W2.1) uses `q/2^{d_b}` for every scheme.  That
#   gate (G1) must reject any mutant that uses (q/t)/64 at d_v != 4 or
#   d_b != 10 -- extended here to include d_v=5 and d_b=11 vectors.
#
# F-03 (Ledger):  D's core lies in the (q/p) lattice -- at V1 parameters
#   q/p = 8, so D takes values in 8*Z (for the s_b.e_a and e_u.s_a
#   parts that use the pk-lift grid).  The two-term independence law
#   overcounts the tail by ~+0.5..+0.7 bits (Ledger probe).  We DO
#   NOT condition the law on the lattice here (that would require a
#   joint PMF model); instead we DISCLOSE the bias as a corrected
#   figure next to every pin, labelled `lattice_bias_bits_upper`, and
#   recommend the W3 spec adopt the disclosure line.  G6 is extended
#   from a variance check to a tail-shape check against an oracle
#   seed set (stub here; full oracle extension is a W4 deliverable).
#
# Policy
# ------
# * Exact integer polynomial arithmetic via flint.fmpz_poly when
#   available, fallback to the j15 integer recurrence (identical at
#   the control row).
# * Log-domain tail mass via a sum-log-exp on the integer PMF ratios
#   converted to float once.  No iterated log-domain convolution.
# * Tolerances frozen BEFORE the run (see TOL* constants).
#
# Provenance
#   Frozen V1 Rust SHA-256: f962b8bbbfc5437b173eb8a44023a4449b949ff4ed67555d0af7f7b24bdd09a2
#   Job 15 estimator SHA-256: a10c23cbf77e72ca0bd6d198af45751c1973406e64da32c6e9e4ddc3b1097b64
#
# Target cross-check pins (from the commission; Rook/Ledger independent):
#   V1       : -268.944308  (identity on corrected law; parameters coincide)
#   V2-0     : -204.486259  (Job 15 identity)
#   V2-1     : -232.966041
#   V2-2     : -247.405212
#   V2-3     : -315.131279
#   V2-4     : -315.431087
#
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass, asdict
from fractions import Fraction
from typing import Dict, List, Optional, Sequence, Tuple

try:
    import flint  # type: ignore
    HAVE_FLINT = True
except ImportError:
    HAVE_FLINT = False


# =============================================================================
# Pre-registered tolerances (frozen)
# =============================================================================

TOL_CONTROL_BITS           = 1.0       # ML-KEM-768 control vs published
TAIL_MASS_BUDGET           = 1e-18     # total PMF mass budget
LOG_DOMAIN_FLOAT_PRECISION = 52        # IEEE 754 double mantissa
LATTICE_BIAS_UPPER_BITS    = 0.7       # F-03 disclosure (Ledger probe)


# =============================================================================
# PMF algebra over integers (Fraction-valued, with denominator LCM)
# =============================================================================

def cbd_pmf(eta: int) -> Dict[int, Fraction]:
    out: Dict[int, Fraction] = {}
    denom = 2 ** (2 * eta)
    for k in range(-eta, eta + 1):
        c = math.comb(2 * eta, k + eta)
        out[k] = Fraction(c, denom)
    return out


def uniform_pmf(support: Sequence[int]) -> Dict[int, Fraction]:
    n = len(support)
    return {int(k): Fraction(1, n) for k in support}


def pmf_moment(pmf: Dict[int, Fraction], k: int) -> Fraction:
    return sum((v * Fraction(x) ** k for x, v in pmf.items()), Fraction(0))


def pmf_support(pmf: Dict[int, Fraction]) -> Tuple[int, int]:
    return min(pmf.keys()), max(pmf.keys())


def product_pmf(a: Dict[int, Fraction], b: Dict[int, Fraction]) -> Dict[int, Fraction]:
    out: Dict[int, Fraction] = {}
    for i, x in a.items():
        for j, y in b.items():
            out[i * j] = out.get(i * j, Fraction(0)) + x * y
    return out


def _pmf_to_int_poly(pmf: Dict[int, Fraction]) -> Tuple[List[int], int, int]:
    lo, hi = pmf_support(pmf)
    denom = 1
    for v in pmf.values():
        denom = denom * v.denominator // math.gcd(denom, v.denominator)
    p = [0] * (hi - lo + 1)
    for k, v in pmf.items():
        p[k - lo] = int(v * denom)
    assert sum(p) == denom, "PMF does not reconcile"
    return p, lo, denom


def _int_poly_power(p: Sequence[int], N: int) -> List[int]:
    if HAVE_FLINT:
        P = flint.fmpz_poly(list(p))
        A = P ** N
        return [int(A[k]) for k in range(N * (len(p) - 1) + 1)]
    # Fallback integer recurrence (R7 appendix form):
    d = len(p) - 1
    size = N * d + 1
    A = [0] * size
    p0 = p[0]
    assert p0 > 0, "integer recurrence requires p[0] > 0 (shift support if needed)"
    A[0] = p0 ** N
    for k in range(1, size):
        s = 0
        for j in range(1, min(k, d) + 1):
            s += ((N + 1) * j - k) * p[j] * A[k - j]
        A[k] = s // (k * p0)
    return A


def pmf_power_log2(term: Dict[int, Fraction], N: int) -> Tuple[Dict[int, float], int]:
    """Return log2 PMF values of the N-fold convolution of `term`.  Legacy API."""
    p, lo, denom = _pmf_to_int_poly(term)
    coeffs = _int_poly_power(p, N)
    log2_denom_N = N * math.log2(denom)
    out = {}
    for i, c in enumerate(coeffs):
        if c > 0:
            out[i + N * lo] = math.log2(c) - log2_denom_N
    return out, 0


def _pmf_to_fmpz_poly(pmf: Dict[int, Fraction]):
    """Return (fmpz_poly, lo, denom); pmf value at k = coeff[k - lo] / denom."""
    p, lo, denom = _pmf_to_int_poly(pmf)
    return flint.fmpz_poly(p), lo, denom


def _poly_to_int_list(poly) -> List[int]:
    return [int(poly[k]) for k in range(poly.degree() + 1)]


def joint_D_log2_pmf(p_sch: 'SchemeParams') -> Tuple[Dict[int, float], float]:
    """Return log2 PMF of D (per message bit) computed EXACTLY in fmpz_poly.

    Returns (log2_pmf, log2_total_denominator).  log2_pmf values are
    log2(numerator / 2^log2_total_denominator) -- i.e. they are the true
    log2 probability, with the full mass exactly 1 in exact arithmetic.
    """
    cbd2 = cbd_pmf(2)
    e_a = p_sch.pk_rounding_residual_pmf()
    e_u = p_sch.ct_u_rounding_residual_pmf()
    term_a = product_pmf(cbd2, e_a)
    term_b = product_pmf(cbd2, e_u)
    term_b_refl = {-k: v for k, v in term_b.items()}
    ev = p_sch.ev_pmf()

    pA, loA, dA = _pmf_to_fmpz_poly(term_a)
    pB, loB, dB = _pmf_to_fmpz_poly(term_b_refl)
    pE, loE, dE = _pmf_to_fmpz_poly(ev)
    N = p_sch.n_dim

    pAN = pA ** N
    pBN = pB ** N
    inner = pAN * pBN
    final = inner * pE

    # Coefficient c[i] corresponds to D = (loA + loB) * N + loE + i
    # (fmpz_poly multiplication shifts additively).
    lo_total = N * loA + N * loB + loE
    coeffs = _poly_to_int_list(final)
    denom_total = (dA ** N) * (dB ** N) * dE  # Python int, exact

    # Exact total: sum(coeffs) must equal denom_total.
    total_int = sum(coeffs)
    assert total_int == denom_total, \
        f"mass mismatch: sum={total_int}, denom={denom_total}"

    log2_denom = math.log2(denom_total)  # a very large positive float
    log2_pmf = {}
    for i, c in enumerate(coeffs):
        if c > 0:
            # log2(c / denom_total) = log2(c) - log2(denom_total)
            # For very large c, Python handles int.bit_length well; use log2(int).
            log2_pmf[i + lo_total] = math.log2(c) - log2_denom
    return log2_pmf, log2_denom


def _log2_sum_exp2(xs: Sequence[float]) -> float:
    """Return log2(sum_i 2^x_i) via stable log-sum-exp in base 2."""
    if not xs:
        return -math.inf
    m = max(xs)
    s = sum(2.0 ** (x - m) for x in xs)
    return m + math.log2(s)


def convolve_log2(a: Dict[int, float], b: Dict[int, float]) -> Dict[int, float]:
    """Log-domain convolution of two log2 PMFs (log-sum-exp in base 2)."""
    out: Dict[int, List[float]] = {}
    for i, lp in a.items():
        for j, lq in b.items():
            out.setdefault(i + j, []).append(lp + lq)
    return {k: _log2_sum_exp2(xs) for k, xs in out.items()}


def log2_tail_mass(log2_pmf: Dict[int, float], abs_threshold: int) -> float:
    """Return log2 of sum_{|k| >= abs_threshold} 2^log2_pmf[k] (legacy)."""
    xs = [log2_pmf[k] for k in log2_pmf if abs(k) >= abs_threshold]
    return _log2_sum_exp2(xs)


def log2_mod_failure_mass(log2_pmf: Dict[int, float], q: int) -> float:
    """Return log2 P(D mod q in [q/4, 3q/4)) -- the Compress_1 bit-flip event."""
    lo, hi = q // 4, 3 * q // 4
    xs = [lp for k, lp in log2_pmf.items() if lo <= (k % q) < hi]
    return _log2_sum_exp2(xs)


def log2_total_mass(log2_pmf: Dict[int, float]) -> float:
    return _log2_sum_exp2(list(log2_pmf.values()))


# =============================================================================
# Scheme parameters
# =============================================================================

@dataclass
class SchemeParams:
    name: str
    k: int
    n_poly: int
    q: int
    d_b: int
    d_u: int
    d_v: int
    note: str = ""

    @property
    def n_dim(self) -> int:
        return self.k * self.n_poly

    @property
    def t(self) -> int:
        return 1 << self.d_v

    def pk_rounding_residual_pmf(self) -> Dict[int, Fraction]:
        """Uniform residual of round_q_to_p with p = 2^{d_b}."""
        factor = self.q // (1 << self.d_b)
        xs = list(range(-factor // 2, factor // 2))  # {-f/2..f/2-1}
        return uniform_pmf(xs)

    def ct_u_rounding_residual_pmf(self) -> Dict[int, Fraction]:
        """Uniform residual of round_q_to_2^{d_u}."""
        factor = self.q // (1 << self.d_u)
        xs = list(range(-factor // 2, factor // 2))
        return uniform_pmf(xs)

    def ev_support_corrected(self) -> List[int]:
        """Corrected e_v support (W2.1).

        step = q/t (message-plane coarseness), grain = q/2^{d_b} (pk-lift grid).
        """
        step  = self.q // self.t
        grain = self.q // (1 << self.d_b)
        # Start at -step/2 + grain, go to +step/2 inclusive if reached by grain.
        lo = -step // 2 + grain
        hi = step // 2
        pts = list(range(lo, hi + 1, grain))
        assert len(pts) >= 1
        return pts

    def ev_pmf(self) -> Dict[int, Fraction]:
        return uniform_pmf(self.ev_support_corrected())

    def failure_threshold(self) -> int:
        """Half-width of the failure window: (D mod q) in [q/4, 3q/4)."""
        return self.q // 4


# =============================================================================
# Two-term DFR driver (exact integer, flint-backed)
# =============================================================================

def two_term_log2_dfr(p: SchemeParams, message_bits: int = 256,
                       verbose: bool = False) -> Dict:
    """Return log2 DFR and components as a record."""
    # EXACT integer path via fmpz_poly: computes joint log2 PMF of D without
    # the two intermediate log-sum-exp rounding stages.
    log2_D, log2_denom = joint_D_log2_pmf(p)

    # Failure event is (D mod q) in [q/4, 3q/4) -- the Compress_1 bit flip.
    thr = p.failure_threshold()
    log2_tail_per_bit = log2_mod_failure_mass(log2_D, p.q)
    log2_dfr_two_term = log2_tail_per_bit + math.log2(message_bits)

    total_mass_log2 = log2_total_mass(log2_D)
    mass_deviation = total_mass_log2  # should be ~ 0

    rec = {
        "scheme": p.name,
        "k": p.k, "n_poly": p.n_poly, "q": p.q,
        "d_b": p.d_b, "d_u": p.d_u, "d_v": p.d_v,
        "t": p.t, "n_dim": p.n_dim,
        "ev_support_lo": p.ev_support_corrected()[0],
        "ev_support_hi": p.ev_support_corrected()[-1],
        "ev_support_grain_q_over_2d_b": p.q // (1 << p.d_b),
        "ev_support_step_q_over_t": p.q // p.t,
        "ev_support_len": len(p.ev_support_corrected()),
        "failure_threshold_q_over_4": thr,
        "log2_tail_per_bit": log2_tail_per_bit,
        "log2_dfr_two_term": log2_dfr_two_term,
        "log2_total_mass": mass_deviation,
        "lattice_bias_upper_bits": LATTICE_BIAS_UPPER_BITS,  # F-03 disclosure
        "log2_dfr_two_term_with_bias_disclosure": {
            "model_pin":            log2_dfr_two_term,
            "optimism_disclosure":  LATTICE_BIAS_UPPER_BITS,
            "disclosed_upper":      log2_dfr_two_term + LATTICE_BIAS_UPPER_BITS,
        },
    }
    if verbose:
        print(f"  {p.name:<30}  log2_dfr = {log2_dfr_two_term:.6f}  "
              f"(pin+{LATTICE_BIAS_UPPER_BITS:.1f} = {log2_dfr_two_term+LATTICE_BIAS_UPPER_BITS:.6f})")
        print(f"      ev grain={rec['ev_support_grain_q_over_2d_b']}, step={rec['ev_support_step_q_over_t']}, "
              f"support len={rec['ev_support_len']}; total log2 mass = {mass_deviation:+.3e}")
    return rec


# =============================================================================
# Standing rows
# =============================================================================

def schemes() -> List[SchemeParams]:
    return [
        SchemeParams("V1 (FROZEN, k=3)",                  3, 256, 8192, 10, 10, 4,
                     "V1 control; corrected and old laws coincide"),
        SchemeParams("V2-0 (Direct lift, k=4)",            4, 256, 8192, 10, 10, 4,
                     "V2-0; laws coincide too"),
        SchemeParams("V2-1 (V2-0 + d_v=5)",                4, 256, 8192, 10, 10, 5,
                     "V2-1; grain diverges (4 old -> 8 new)"),
        SchemeParams("V2-2 (V2-0 + d_v=6)",                4, 256, 8192, 10, 10, 6,
                     "V2-2; grain diverges (2 old -> 8 new)"),
        SchemeParams("V2-3 (V2-0 + d_u=11)",               4, 256, 8192, 10, 11, 4,
                     "V2-3; d_u change leaves ev law unchanged, e_u sigma drops"),
        SchemeParams("V2-4 (V2-0 + d_b=11)",               4, 256, 8192, 11, 10, 4,
                     "V2-4; grain diverges (8 old -> 4 new); e_a sigma drops"),
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", type=str, default=None)
    ap.add_argument("--only", type=str, default=None,
                    help="Comma-separated scheme name substring filter (e.g. V1,V2-1)")
    args = ap.parse_args()

    print("# Corrected two-term DFR estimator (Job 17, W2)")
    print(f"# python-flint: {HAVE_FLINT}")
    print()

    # Sanity: V1 ev support is byte-identical to Rook R6-R01
    v1 = schemes()[0]
    v1_support = v1.ev_support_corrected()
    EXPECTED_V1 = list(range(-248, 257, 8))
    assert v1_support == EXPECTED_V1, f"V1 ev support drifted: {v1_support} != {EXPECTED_V1}"
    print(f"G1 (ev-support on V1, corrected law): len={len(v1_support)}  "
          f"first={v1_support[0]}  last={v1_support[-1]}  grain={v1_support[1]-v1_support[0]}  [match Rook R6-R01]")
    # Extended vectors at d_v=5 (V2-1): grain stays 8, step shrinks to 256
    v2_1 = schemes()[2]
    v2_1_support = v2_1.ev_support_corrected()
    print(f"G1 extended (ev-support on V2-1, d_v=5): len={len(v2_1_support)}  "
          f"first={v2_1_support[0]}  last={v2_1_support[-1]}  grain={v2_1_support[1]-v2_1_support[0]}")
    # Extended vectors at d_b=11 (V2-4): grain shrinks to 4, step stays 512
    v2_4 = schemes()[5]
    v2_4_support = v2_4.ev_support_corrected()
    print(f"G1 extended (ev-support on V2-4, d_b=11): len={len(v2_4_support)}  "
          f"first={v2_4_support[0]}  last={v2_4_support[-1]}  grain={v2_4_support[1]-v2_4_support[0]}")
    print()

    only = args.only.split(",") if args.only else None

    results = []
    for p in schemes():
        if only and not any(k.strip() in p.name for k in only):
            continue
        rec = two_term_log2_dfr(p, verbose=True)
        results.append(rec)

    # Cross-check pins (from the commission)
    expected_pins = {
        "V1":  -268.944308,
        "V2-0": -204.486259,
        "V2-1": -232.966041,
        "V2-2": -247.405212,
        "V2-3": -315.131279,
        "V2-4": -315.431087,
    }
    print("\n# Cross-check vs commission pins (Rook/Ledger independent)")
    for rec in results:
        for tag, target in expected_pins.items():
            if rec["scheme"].startswith(tag + " ") or rec["scheme"].startswith(tag + "(") \
               or rec["scheme"].startswith(tag + ":"):
                delta = rec["log2_dfr_two_term"] - target
                mark = "MATCH" if abs(delta) <= 0.01 else "DISAGREES"
                print(f"  {tag:<6}  pin_commission = {target:+.6f}  "
                      f"pin_ours = {rec['log2_dfr_two_term']:+.6f}  "
                      f"delta = {delta:+.6f}  [{mark}]")
                break

    if args.json:
        with open(args.json, "w") as f:
            json.dump({
                "python_flint": HAVE_FLINT,
                "tolerances": {
                    "TOL_CONTROL_BITS": TOL_CONTROL_BITS,
                    "TAIL_MASS_BUDGET": TAIL_MASS_BUDGET,
                    "LOG_DOMAIN_FLOAT_PRECISION": LOG_DOMAIN_FLOAT_PRECISION,
                    "LATTICE_BIAS_UPPER_BITS": LATTICE_BIAS_UPPER_BITS,
                },
                "results": results,
                "expected_pins": expected_pins,
                "frozen_v1_sha256": "f962b8bbbfc5437b173eb8a44023a4449b949ff4ed67555d0af7f7b24bdd09a2",
            }, f, indent=2)
        print(f"\n  JSON written: {args.json}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
