# W1 — RULER CALIBRATION (Job 17, F-01)

**RESEARCH ONLY.** Every number below is a model output. No security-category claim.

**Scope:** F-01 as commissioned — diagnose the Job 16 attack-cost ruler defect,
rebuild the ruler so it reproduces published Core-SVP reference points within
a stated tolerance, and re-run β / classical / quantum for every standing row.
Deliverables: `frontier_r2.py` (new file; the Job 16 `v2_frontier.py` stays
byte-identical in `job17/incoming/`), this calibration note.

**Not in scope at this gate:** picking V1's final attack-cost label, or
resolving the sign disagreement with Ledger's calibrated figures — that is a
Boss decision, documented in the "Reconciliation" section below.

---

## 1. The defect, localised in source

The Job 16 ruler is `primal_usvp_beta` in `v2_frontier.py` at lines 75–90:

```python
def primal_usvp_beta(n: int, q: int, sigma_s: float, sigma_e: float) -> int:
    #     sqrt(beta) * sqrt(sigma_s^2 + sigma_e^2) <= delta^(2*beta - d - 1) * q^((d-n-1)/d)
    # with d = m + n = 2n (standard "maximum samples = n" choice; m=n).
    d = 2 * n
    for beta in range(50, 2000):
        delta = delta_beta(beta)
        lhs = math.sqrt(beta) * math.sqrt(sigma_s**2 + sigma_e**2)
        rhs = (delta ** (2 * beta - d - 1)) * (q ** ((d - n - 1) / d))
        if lhs <= rhs:
            return beta
    return 2000
```

It fails for two reasons that compound. Together they produce the monotonicity
inversion Ledger identified (V1 R = 3493 getting β = 716 while ML-KEM-768 at
R = 3329 gets β = 688 on the same ruler) and the ~ +18 to +25 bit overshoot
versus the published Kyber Core-SVP table.

### Defect A — the LHS has no dimension factor

The Alkim-Ducas-Pöppelmann 2016 primal uSVP condition (the form the Kyber
round-3 script and the Albrecht-Göpfert-Virdia APS-LWE-Estimator both use)
measures the embedded short vector's **per-coordinate** standard deviation
against the GSA rate:

$$
\sqrt{\beta/d}\,\|\nu\|
\;\le\;
\delta_\beta^{\,2\beta - d - 1}\, q^{\,m/d},
\qquad
\|\nu\|^2 = n\,\sigma_s^2 + m\,\sigma_e^2 + 1.
$$

The Job 16 LHS drops the dimension factor `sqrt(1/d)` *and* replaces the
per-coordinate norm with a bare `sqrt(sigma_s^2 + sigma_e^2)` — i.e. it
treats *one* of the embedded coordinates as representative, not the
block-average that the GSA condition actually reads. The missing
dimension scaling is what breaks monotonicity: the LHS no longer grows
with the lattice dimension d = m + n, so a scheme with larger n at
otherwise-comparable (q, σ) can get a *larger* β than a smaller scheme
that is genuinely harder.

### Defect B — m is not optimised

The published Core-SVP tables for Kyber and Saber are reported with the
**number of LWE samples m optimised** over `[1, 2·n]` or wider; the
builder fixes m = n. Optimising m lowers the recovered β by typically
2–4 blocks on Kyber-sized instances, 4–10 blocks at larger n. Without
the sweep every row is systematically overestimated.

### Defect C — the inline comment and the code disagree about d

The comment on line 78 says *"lattice dimension 2·n + 1"*, line 82 says
*"d = m + n = 2n"*, and line 83 executes `d = 2 * n`. The `+ 1` for the
Kannan embedding coordinate is missing in the code. This is cosmetic
against the above defects — a ±1 shift in d moves β by at most ±1 block
— but it is an inconsistency between docstring and code that should be
fixed in any downstream repair.

---

## 2. The corrected ruler

`frontier_r2.py` (sibling of `v2_frontier.py`; the Job 16 source is not
edited) ships `primal_usvp_beta_calibrated(n, q, σ_s, σ_e, m_min, m_max)`,
which

- Uses the ADPS16 condition above with d = m + n + 1 (Kannan embedding).
- Sweeps m ∈ [1, m_max] (default m_max = 3n) and bisects for the
  smallest β per m, then takes the min over m.
- Keeps the Chen-Nguyen asymptotic for δ_β with the leading
  `(π·β)^(1/β)` correction, matching the Kyber round-3 script's `delta_f`.
- Reports the optimising m* alongside β, so disagreements with any
  other ruler can be localised to m* and to form.

Classical / quantum scales are unchanged: `0.292·β` and `0.265·β`.
(The Job 16 ruler used `0.292` and `0.257` for quantum; `0.265` is the
Kyber round-3 convention, matching the published 118/183/256 figures
cited by Ledger. The quantum difference is a labelling choice, not a
model fact, and is flagged in the W5 errata.)

---

## 3. Calibration table

Ruler output on the published reference points (full run:
`job17/logs/frontier_r2.log`; JSON: `job17/deliverables/v2_frontier_r2.json`):

| scheme                        | n    | q    | σ_s² | σ_e² | published β / classical | ruler β / classical | Δβ   | Δclassical |
|-------------------------------|------|------|------|------|-------------------------|---------------------|------|-----------:|
| Kyber-512  (CBD_3 / CBD_2)    | 512  | 3329 | 1.5  | 1.0  | 406 / 118.0             | 395 / 115.34        | −11  | −2.66      |
| Kyber-768  (CBD_2 / CBD_2)    | 768  | 3329 | 1.0  | 1.0  | 626 / 182.0             | 624 / 182.21        |  −2  | +0.21      |
| Kyber-1024 (CBD_2 / CBD_2)    | 1024 | 3329 | 1.0  | 1.0  | 878 / 256.0             | 874 / 255.21        |  −4  | −0.79      |
| LightSaber (CBD_5, MLWR)      | 512  | 8192 | 2.5  | 5.5  |  — / 118.0              | 410 / 119.72        |  —   | +1.72      |
| Saber      (CBD_4, MLWR)      | 768  | 8192 | 2.0  | 5.5  |  — / 189.0              | 662 / 193.30        |  —   | +4.30      |
| FireSaber  (CBD_3, MLWR)      | 1024 | 8192 | 1.5  | 5.5  |  — / 260.0              | 918 / 268.06        |  —   | +8.06      |

(The NIST Saber round-3 presentation reports classical cost, not β; the
"—" entries have no published β to compare.)

**Stated tolerance, this ruler:**

- Kyber rows: |Δβ| ≤ 11 blocks → |Δclassical| ≤ 3.3 bits.
- Saber rows: |Δclassical| ≤ 8.1 bits (|Δβ| ≤ 28 blocks relative to the
  implied 0.292-scaled published values 404 / 647 / 890).

This ruler does **not** meet Ledger's claimed ±0.2-bit Saber match.
Possibilities the Boss gate may want to rule on:

- Ledger's "ADPS16 with optimised m, m = n" wording may hide a
  non-Kannan embedding, a form that collapses the Saber MLWR deterministic
  rounding differently, or an exponent convention this ruler does not.
  The commission did not enclose `ledger_coresvp.py`, so the gap cannot
  be localised in source. (This mirrors Ledger's own F-01 remediation
  item 1: "Enclose v2_frontier.py" so defects can be localised
  symmetrically.)

---

## 4. Standing frontier on the calibrated ruler

Run log: `job17/logs/frontier_r2.log`. All numbers are model outputs.

| Row                                      | β   | m*  | Classical | Quantum | Δ vs ML-KEM-768 | Δ vs ML-KEM-1024 |
|------------------------------------------|----:|----:|----------:|--------:|----------------:|-----------------:|
| V1 (JAIC-SkewMLWR-768, FROZEN)           | 649 | 709 | +189.51   | +171.99 | **+7.30**       | −65.70           |
| ML-KEM-768  (FIPS 203)                   | 624 | 658 | +182.21   | +165.36 |  0.00           | −73.00           |
| ML-KEM-1024 (FIPS 203)                   | 874 | 842 | +255.21   | +231.61 | +73.00          |  0.00            |
| V2-0  (Direct lift, k=4)                 | 908 | 906 | +265.14   | +240.62 | +82.93          | **+9.93**        |
| V2-A  (Primary, k=4, 5-bit dyadic)       | 913 | 913 | +266.60   | +241.95 | +84.39          | +11.39           |
| V2-B  (Tight squeeze, k=4, d_v=5)        | 913 | 913 | +266.60   | +241.95 | +84.39          | +11.39           |
| V2-C  (1-bit leg skew, k=4)              | 913 | 913 | +266.60   | +241.95 | +84.39          | +11.39           |
| V2-1  (V2-0 + d_v=5, Job 16 primary)     | 908 | 906 | +265.14   | +240.62 | +82.93          | **+9.93**        |
| V2-2  (V2-0 + d_v=6)                     | 908 | 906 | +265.14   | +240.62 | +82.93          | +9.93            |
| V2-3  (V2-0 + d_u=11)                    | 908 | 906 | +265.14   | +240.62 | +82.93          | +9.93            |
| V2-4  (V2-0 + d_b=11)                    | 805 | 861 | +235.06   | +213.33 | +52.85          | **−20.15**       |

### Monotonicity sanity (same n, larger R should NOT give larger β)

At n = 768: V1 (R = 3493.1, β = 649) > ML-KEM-768 (R = 3329.0, β = 624).
The ruler puts V1 *above* ML-KEM-768 by 25 β blocks. This is **not** an
inversion in the Ledger sense: V1 has σ_e² = 5.5 (pk-leg rounding
residual uniform on {−4..3}) versus ML-KEM-768's σ_e² = 1.0 (CBD_2
error). Larger σ_e dominates the larger q, and the embedded norm
‖ν‖ grows accordingly, so the uSVP condition demands a larger β. This
matches the published Saber-vs-Kyber-768 comparison (Saber classical
189 vs Kyber-768 classical 182, same n, same shape of MLWR-vs-LWE
asymmetry).

At n = 1024: V2-4 (R = 6688.7, β = 805) < every V2-x at (R = 3493.1,
β = 908 – 913). V2-4 has σ_e² = 1.5 at d_b = 11 — it gains two bits of
noise reduction and that *does* lower β, as a calibrated ADPS16 ruler
should.

### Reconciliation with Ledger

| Row                 | Ledger (classical)      | This ruler (classical) | Direction agreement |
|---------------------|-------------------------|------------------------|---------------------|
| V1 vs ML-KEM-768    | **−0.9 to −1.8 bits**   | **+7.30 bits**         | **sign disagrees**  |
| V2-1 vs ML-KEM-1024 | **−1.5 to −2.0 bits**   | **+9.93 bits**         | **sign disagrees**  |

The commission states Ledger's figures are the cross-check, not the
answer, and asks for explicit reconciliation of any disagreement.
Reconciliation this gate can offer:

1. On this ruler V1's classical cost (189.51) is essentially
   indistinguishable from the published Saber classical (189.0) at the
   same n and q, with V1's smaller σ_s² (1.0 vs Saber's 2.0) producing
   the expected small reduction. Any ruler that puts V1 *below*
   ML-KEM-768 at classical 182 must be giving MLWR a ≈ 7-bit discount
   versus Saber's published figure at comparable parameters. We cannot
   locate the source of that discount without Ledger's `ledger_coresvp.py`.

2. The sign flip is a **Boss ruling** (closure Ruling 1 already struck
   "+10.5" from standing statements). On this ruler the V1 label delta
   is ≈ −0.3 bits *vs Saber* and ≈ +7 bits *vs ML-KEM-768*. Carrying
   "modelled bit delta vs ML-KEM-768" as a *negative* number is not
   reproducible on any ruler we can enclose at this gate.

3. Until the ruler disagreement closes, no attack-cost delta for V1 or
   any V2-x variant is citable (closure Ruling 1; propagated into the
   V2-SPEC v2 standing statements in W3).

---

## 5. Items this gate does not close

- **F-01 does not close here.** It closes when either (a) this ruler
  and Ledger's land on the same number for V1 and V2-1 within a stated
  tolerance, or (b) the Boss rules on which ruler is of record. This
  calibration note closes only the "diagnose + rebuild + re-run" part
  of F-01 — the disagreement with Ledger is surfaced, not resolved.

- **The Kyber-512 −11-block overshoot** is a known residual gap in this
  ruler that an implementation commission should close by adopting the
  Kyber round-3 script output verbatim (or a fpylll / lattice-estimator
  cross-check, as Ledger recommends in Round-8 remediation item 2). It
  does not affect V1 or any V2-x row because those are n = 768 / 1024.

- **No security-category claim.** Every number in §3–4 is a model
  output under the stated ADPS16 approximations. No ruler in this
  package establishes a security category for V1 or any V2-x.
