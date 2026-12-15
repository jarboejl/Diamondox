# W1-VARIANT-TABLE v2 — JOB 17 RE-ISSUE

**RESEARCH ONLY. MODEL OUTPUTS ONLY.** No equivalence, parity, or security-category claim.
Floor rule binding: **sqrt-boost**, Q_dec = 2^64 → +32 bits boost, baseline bar = −207.0,
boosted bar = −175.0 (Boss failure-boost ruling, 2026-12-13).
Label-law wording: every figure a **model output**; the attack-cost pin is citable in its
amended "model output" form after W1 restates the delta (closure Ruling 1).

Base: this re-issue supersedes `incoming/W1-VARIANT-TABLE.md`
(SHA-256 7efe26d897…). It carries forward the Job 16 variant list and
numbers that are still correct (bytes, ops ratio, V2-0 baseline), and
substitutes the DFR pins (W2 corrected grain law) and the attack-cost
deltas (W1 calibrated ruler, with its stated tolerance and the
reconciliation flag against Ledger's opposing sign).

---

## Variants (unchanged from Job 16; set frozen at Round 8 closure)

| name   | d_b | d_u | d_v | pk (B) | ct (B) | total (B) | role                                  |
|--------|----:|----:|----:|-------:|-------:|----------:|---------------------------------------|
| V2-0   | 10  | 10  | 4   | 1312   | 1408   | 2720      | V1 direct lift, k=4 (reference)      |
| V2-1   | 10  | 10  | 5   | 1312   | 1440   | 2752      | V2-0 + d_v=5 (Job 16 primary)        |
| V2-2   | 10  | 10  | 6   | 1312   | 1472   | 2784      | V2-0 + d_v=6                         |
| V2-3   | 10  | 11  | 4   | 1312   | 1536   | 2848      | V2-0 + d_u=11                        |
| V2-4   | 11  | 10  | 4   | 1440   | 1408   | 2880      | V2-0 + d_b=11                        |

(Byte counts straight from `v2_frontier.py` byte formulas on k=4, n_poly=256,
q=8192; recomputed in `frontier_r2.py` and byte-identical.)

---

## DFR pins (W2 corrected grain law; model outputs)

| name   | log2 DFR (model pin) | lattice-bias disclosure (+0.7) | boosted (+32)   | clearance vs bar −175 (boosted) |
|--------|---------------------:|-------------------------------:|-----------------:|--------------------------------:|
| V1     |   **−268.944308**    |   −268.244308                  |   −236.244308    |   +61.24 bits (deepest)         |
| V2-0   |   **−204.486259**    |   −203.786259                  |   −171.786259    |   **−3.21 bits — FAILS**        |
| V2-1   |   **−232.966041**    |   −232.266041                  |   −200.266041    |   +25.27 bits                    |
| V2-2   |   **−247.405212**    |   −246.705212                  |   −214.705212    |   +39.71 bits                    |
| V2-3   |   **−315.131279**    |   −314.431279                  |   −282.431279    |   +107.43 bits                   |
| V2-4   |   **−315.431087**    |   −314.731087                  |   −282.731087    |   +107.73 bits                   |

**Clearance rule**: a variant clears only if the **boosted** pin
(model pin + 32 bits at Q_dec = 2^64; sqrt-boost model binding) is
≤ −175.0. V2-0 does **not** clear and is retained only as the
reference row (not a candidate). V2-1 clears by 25.27 bits, which
is the Job 16 primary standing.

**Lattice-bias disclosure**: the +0.7 figure next to each pin is
the F-03 upper-bound optimism carried for every pin until the
implementation commission closes the conditioning work (W2.3).
It is applied conservatively: adding +0.7 bits to the pin before the
+32 boost gives `boosted_upper`, and V2-1's boosted_upper is still
**−199.57**, clearing −175 by 24.57 bits.

---

## Attack-cost deltas (W1 calibrated ruler, stated tolerance)

Ruler: `frontier_r2.py` ADPS16 primal uSVP, Kannan embedding, m-optimised.
Calibration: Kyber Core-SVP reproduced to ±11 blocks (classical ±3.3 bits);
Saber MLWR classical reproduced to +1.7 .. +8.1 bits (Saber figures are
the implied comparison, no published β to pin against).
**Tolerance of these deltas**: ±8 classical bits in the MLWR regime.

| name       | β   | m*  | classical | quantum | Δ vs ML-KEM-768 | Δ vs ML-KEM-1024 | note                    |
|------------|----:|----:|----------:|--------:|----------------:|-----------------:|-------------------------|
| V1         | 649 | 709 | +189.51   | +171.99 | **+7.30**       | −65.70           | sign vs Ledger's −0.9..−1.8 is a Boss ruling (closure Ruling 1); see RULER-CALIBRATION.md §4 |
| ML-KEM-768 | 624 | 658 | +182.21   | +165.36 |  0              |                  | reference                |
| ML-KEM-1024| 874 | 842 | +255.21   | +231.61 |                 |  0               | reference                |
| V2-0       | 908 | 906 | +265.14   | +240.62 | +82.93          | +9.93            | not a candidate (DFR fail) |
| V2-1       | 908 | 906 | +265.14   | +240.62 | +82.93          | **+9.93**        | Job 16 primary — delta is positive on this ruler; Ledger's negative delta is not reproducible here; **no attack-cost delta is citable until F-01 closes** |
| V2-2       | 908 | 906 | +265.14   | +240.62 | +82.93          | +9.93            |                           |
| V2-3       | 908 | 906 | +265.14   | +240.62 | +82.93          | +9.93            |                           |
| V2-4       | 805 | 861 | +235.06   | +213.33 | +52.85          | **−20.15**       | d_b=11 reduces σ_e; large negative delta is expected and is **not** a rounding artifact |

(Core-SVP scales: classical 0.292·β, quantum 0.265·β. The quantum scale
was labelled 0.257 in `v2_frontier.py`; see W5 errata for the labelling
correction.)

---

## Ops ratio (Job 16; carried forward pending W4 reconciliation)

The printed "ops vs V1" figure of **1.721519** does not reconcile to the
printed formula (which yields 1.6431). Until the SHAKE-call accounting is
documented or the figure corrected (closure Ruling 3; W4 task), **the ops
figure is not citable**. V2-x candidates carry the raw operation count,
not the ratio, in standing statements.

---

## Cross-references

- Pins and the grain-law fix: `W2-RE-PIN.md`, `estimator_r1.py`.
- Attack-cost ruler and calibration: `RULER-CALIBRATION.md`,
  `frontier_r2.py`.
- Closure rulings: `incoming/BOSS-RULINGS-ROUND8-CLOSURE-2026-12-13.md`,
  `incoming/BOSS-RULING-CARBON-LABEL-2026-12-13.md`,
  `incoming/BOSS-RULING-CARBON-FAILURE-BOOST-FLOOR-2026-12-13.md`.
- Errata on labels and strikes: `W5-ERRATA-ADDENDUM.md`.
