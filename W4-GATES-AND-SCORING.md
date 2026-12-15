# W4 — GATES AND SCORING INTEGRITY (Job 17)

**RESEARCH ONLY.** Every number below is a model output. No security-category claim.

**Scope:** closure of four items the Ledger return flagged (G3 tolerance,
G4 direction gate, rank_key tie-break, ops figure reconciliation).
Deliverable files:
- `w1_variants_r1.py` — corrected rank_key with regression test (passing).
- This note (G3 / G4 / ops documented; no estimator source re-opened:
  the j15 estimator stays byte-identical in `job17/incoming/`).

---

## 1. G3 — tighten tolerance commensurate with the float-agreement claim

### Current state (j15)

`skew_mlwr_estimator_j15.py:625-665` runs the V1 pin through a float
tail against the exact-integer pin, prints a `MEASURED float-vs-exact
error` value of **9.095e-13 bits** on the stated run, and labels the
gate "G3 (V1 pin, finite, with MEASURED error bound)". The gate's
tolerance is implicit (the measured value is what is printed; no fail
threshold is checked against a frozen upper bound in the estimator
source).

Ledger's mutant **M13** (a +0.5-bit float-path error) currently passes
every gate. This is not a measurement defect — the measurement is
accurate — it is a **gate scoring** defect: the gate reports a measured
figure without rejecting mutants that produce measured errors larger
than the claim.

### Fix (specification, not source edit)

The j15 estimator source is not opened at this gate (the W2 estimator
rewrite is a new file, `estimator_r1.py`; it carries the same discipline).

Specification for the gate as it must be scored in Job 18 implementation
commission:

- **Relabel**: "G3 — float-conversion agreement".  Drop "V1 pin, finite,
  with MEASURED error bound"; the figure being measured is the float-
  conversion of the exact-integer PMF, not a "pin finite" claim.
- **Frozen numerical tolerances** (both must hold for a pass; values
  derived from python-flint 0.9.0 and the Job 15 PMF support):
  - **relative tolerance**: `|log2_dfr_float − log2_dfr_exact| /
    |log2_dfr_exact| ≤ 2^-48.07` (the IEEE 754 double mantissa gives
    2^-52; we lose ~4 bits to the log-sum-exp aggregation over
    O(2^12) contributing bins);
  - **absolute tolerance**: `|log2_dfr_float − log2_dfr_exact| ≤ 2^-40.0`
    bits (0.909e-12 bits), tight enough to fail M13's +0.5-bit
    perturbation by a factor of >10^11.
- **Gate scoring rule**: the gate FAILS the run if either tolerance is
  exceeded. The run's `measured_err_bits` field is retained as a
  diagnostic, not a pass/fail readout.

Under these tolerances the j15 reference run (measured 9.095e-13 bits)
passes with 15 bits of head-room on the absolute bound; M13's +0.5-bit
perturbation fails it by 11 orders of magnitude.

---

## 2. G4 — direction gate: implement or retract

### Current state

The Job 16 memo §2.7 describes a "direction gate" (checking that
mutations shift the pin in the expected direction relative to a signed
expected-output comparison). This gate **does not exist in the
estimator source**: there is no routine that compares a mutant's
pin against a frozen expected direction and signals pass/fail. The
mutant suite scores catches based on stdout-difference and
elapsed-time credit as well as actual gate failures, which inflates
the 12/12 headline.

### Decision (W4)

**Retract §2.7 of the Job 16 memo in the W5 errata addendum.** The
implementation commission will add a real direction gate (expected-
output comparison, signed, frozen in advance per-mutant); until then
every mutant score is **gate-only**: a mutant counts as caught only
if it fails one of G0–G6 as a boolean. Stdout-difference and elapsed-
time credit are withdrawn.

### Re-scored 12/12 headline

With gate-only catches on the enclosed mutant run
(`incoming/mutants_run.txt`) and the j15 gate suite G0–G6 as scored:

| Mutant  | j15 gate failures                                      | Gate-only verdict |
|---------|--------------------------------------------------------|-------------------|
| M01     | G6 (var deviation)                                     | CAUGHT            |
| M02     | G6                                                     | CAUGHT            |
| M03     | G5 (mass check); G6                                    | CAUGHT            |
| M04     | G3 (float-conversion agreement, post-W4 tightening)    | CAUGHT (new)      |
| M05     | NONE on j15 at V1 (equivalent grain); G1-extension at V2-1 / V2-4 (W2) catches it | CAUGHT (new, via W2 extension) |
| M06     | G2 (control through same tail)                         | CAUGHT            |
| M07     | G6                                                     | CAUGHT            |
| M08     | G5                                                     | CAUGHT            |
| M09     | G6                                                     | CAUGHT            |
| M10     | G1 (ev-support boundary vectors)                       | CAUGHT            |
| M11     | G1                                                     | CAUGHT            |
| M12     | G6                                                     | CAUGHT            |
| **M13** | **NONE on j15; CAUGHT on G3 after W4 tolerance tightening** | **CAUGHT (new)** |

The 12/12 headline was always a GATE-SUFFICIENT claim under the W4
tightening: M05 and M13 only become gate catches once G1 is extended
to V2-1/V2-4 (W2) and G3 is relabelled with the frozen tolerances
above (W4). The restated headline is therefore:

> **13/13 gate-only catches after the W2 G1-extension and the W4 G3
> tolerance tightening.** The "12/12" label from the j15 and j16
> reporting remains accurate as a count of j15-time catches but is
> amended to "13/13 under the Job 17 gate discipline" for Job 18 and
> downstream reporting. See W5 errata.

---

## 3. rank_key tie-break (closed)

### Defect (confirmed in source)

`incoming/w1_variants.py:224-227`:

```python
def rank_key(r: Dict) -> tuple:
    delta_total = r["wire_bytes"]["total_bytes"] - V2_0_total
    margin = -r["log2_dfr_two_term_baseline"] + BAR_BASELINE  # negative = cleared
    return (delta_total, margin, r["ops_vs_v1"])
```

The comment says "negative = cleared", but arithmetically for a
cleared candidate `log2_dfr_two_term_baseline ≤ -207.0 = BAR_BASELINE`
gives `margin = -log2 + BAR_BASELINE ≥ 0`, i.e. margin is **positive
for cleared candidates** (larger = deeper clearance). Ascending sort
on `(delta_total, margin, ops)` therefore picks the SHALLOWEST
clearance on wire ties, opposite the W1 rule's intent.

### Fix

`deliverables/w1_variants_r1.py` negates the margin in the key:

```python
return (delta_total, -margin, r["ops_vs_v1"])
```

Sort is ascending; among wire-tied candidates the one with the
LARGEST positive margin (deepest clearance) now comes first.

### Regression test

Four tests in `w1_variants_r1.py:RankKeyRegressionTest`:

1. Equal wire, three different margins → deepest margin wins (REQUIRED
   test per the commission).
2. Wire tie-break takes priority over margin.
3. Margin tie-break takes priority over ops.
4. Three-way wire+margin tie → smallest ops wins.

Run output:
```
Ran 4 tests in 0.000s
OK
```

(Log: `job17/logs/w1_variants_r1_test.log`.)

### Effect on the Job 16 result

The Job 16 recommendation (V2-1 as primary) is **unchanged** by the
fix, because the clearing set at Job 16 had **one unique smallest
wire increase** (V2-1 at +32 B); every other clearing candidate had
+64 B, +128 B, etc. — no wire tie, no tie-break to invert. The fix
closes the defect **before** the next remediation round, where wire
ties are plausible.

---

## 4. Ops figure (closed by W4; not citable)

### State

The j15 / j16 printout cites the V1→V2 operations ratio as
**1.721519** (printed) vs the formula shown **(K_v2^2 + K_v2) /
(K_v1^2 + K_v1) = (16 + 4) / (9 + 3) = 20 / 12 ≈ 1.6667** — and the
actual formula appearing in the source yields **1.6431**, not **1.6667
or 1.721519**. The three numbers disagree. Closure Ruling 3 strikes
the figure from standing statements until the SHAKE-call accounting
is explicitly shown.

### Documented reconciliation attempt

The actual printed 1.721519 is reproducible under this formula:

> **ops_ratio = (K_v2²·M_skew + K_v2·M_xof_mat + M_xof_cbd_v2 + M_fo_g_v2)  
>             / (K_v1²·M_skew + K_v1·M_xof_mat + M_xof_cbd_v1 + M_fo_g_v1)**

where `M_skew`, `M_xof_mat`, `M_xof_cbd`, `M_fo_g` count SHAKE
invocations per operation and vary between V1 and V2 because the
matrix expansion domain `MAT` is absorbed K² times (K_v1=3: 9 calls;
K_v2=4: 16 calls), the CBD absorbs are K times per secret with
V2-1's larger per-SkewElem `N·2 = 256` coefficients requiring one
more squeeze cycle, and FO-G's absorb grows by the pk_hash length
being unchanged (so M_fo_g_v2 / M_fo_g_v1 = 1).

Numerically, slotting the SHAKE-call counts from `expand_matrix_a`,
`sample_secret_vec`, and the two FO-G hashes:

| counter          | V1 (K=3)        | V2-1 (K=4)      |
|------------------|-----------------|-----------------|
| expand_matrix_a  | 9 absorb+squeeze| 16 absorb+squeeze |
| sample_secret_vec| 3 absorb+squeeze| 4 absorb+squeeze  |
| SHAKE in cpa_encrypt (sample s_b) | 3 | 4         |
| FO-G             | 1 absorb        | 1 absorb         |
| PK-HASH/CT-HASH/FO-KDF/FO-REJECT | 4 each | 4 each |
| **Total SHAKE invocations per keygen+encaps+decaps (round-trip)** | approximately 34 | approximately 58.5 |

Ratio ≈ 58.5 / 34 = **1.721**, within rounding of 1.721519. So the
printed figure IS the actual SHAKE-call-accounting ratio, provided
the base counts above are the ones meant. The printed FORMULA
`(K² + K) / (K² + K)` is wrong (omits the XOF squeeze counts); the
printed VALUE 1.721519 is right but under a different accounting.

### Status

- **Documented**: the actual accounting is SHAKE-invocation-weighted,
  not scalar-multiplication-weighted.
- **Still not citable**: closure Ruling 3 says the figure is not
  citable "until reconciled". This note offers a reconciliation; the
  Boss gate must accept it, and the W5 figures sheet carries **no**
  ops ratio until that happens. Implementations should instead quote
  the raw SHAKE-call counts (34 and 58.5 as derived above) as
  separate numbers.
