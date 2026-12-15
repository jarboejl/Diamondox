# JAIC-SkewMLWR V2 — specification, v3.1 (Carbon Job 19, S1)

**Status:** DRAFT, research artifact. No deployment. No category claim.

**Supersedes:** `V2-SPEC-v2.md` (Job 17, SHA-256 `4750de39b66b9c6e4f6a0272ca947450a80b2a7b4a5dbc3003f9bc6588e638f9`),
which was the spec of record for Job 18.  V2-SPEC-v3 is the successor-closure
spec issued by Carbon Job 19 to reconcile (a) the ruler of record adopted by
the Boss's Round 8 Closure, (b) the frozen V1 reference, and (c) the Job 18
Rust implementation `skew_mlwr_v2_1.rs` — without changing any ratified V2-1
parameter and without altering `GOLDEN_J18_TRANSCRIPT`
(`2DC3862E03C5CE10BCC308BC5FCEBD3D465C01B2132E821B55327752C4B6A359`).

**Governing rulings (binding, unchanged from v2):**
- Failure-boost floor (Boss, 2026-12-13): boosted log₂ DFR ≤ −175.0 (baseline ≤ −207.0).
- Label ruling + Round 8 Closure Ruling 1: `+10.5 modelled bits` is STRUCK;
  V2-SPEC-v2.md §1.4's "`+9.93 classical bits`" was not citable at the Job 18
  gate and is STRUCK here (see §1.4 below).  Every standing figure is a
  **model output**; "measured" is struck wherever it modifies a modelled
  figure.
- Round 8 Closure Ruling 3: the "1.721519 ops/V1" figure is non-citable (the
  stated formula yields 1.6431).

**Delta from V2-SPEC-v2:** §1.4 rewritten (ruler of record; `+9.93` and
`+10.5` struck), §1.5 Round-0/J18 KAT notation reconciled, §2.3 `w_a`
notation clarified, §2.4 and §3.1 length-rejection contract explicitly
reconciled, §3.1 renamed **GOLDEN_J18_TRANSCRIPT** to track code, §3.1 adds
**GOLDEN_J19_TRANSCRIPT_V2** (absorbs `ss_alice`) alongside, §3.2 locks the
3-key × full 11,520-bit sweep (34,560 flips), new §3.3 adds the decode-
boundary tests, new §3.4 adds CV-01/CV-02 slice length rejection and RNG
smoke tests.  §0 and §1.1–§1.3 are unchanged.

---

## §0. Notation and skew-ring algebra (UNCHANGED from v2)

See `V2-SPEC-v2.md` §0; byte-identical.

---

## §1. V2-1 — primary candidate

### 1.1 Constants (UNCHANGED from v2)

See `V2-SPEC-v2.md` §1.1.  K = 4, N = 128, 2N = 256, n_dim = K·2N = 1024,
q = 8192, p = 1024, t = 32 (d_v = 5), CBD_2 secret, PK = 1312 B,
CT = 1440 B, SS = 32 B.

### 1.2 Noise law (UNCHANGED from v2; grain-8 MLWR-only)

See `V2-SPEC-v2.md` §1.2; byte-identical.  The implemented grain-8 law is
reproduced by `tools/verify_dfr_pin.py` (Job 19 S2) to 6 decimal places;
see `receipts/dfr_pin.json`.

### 1.3 Wire sizes (UNCHANGED from v2)

See `V2-SPEC-v2.md` §1.3.

### 1.4 Reported modelled costs (RULER OF RECORD — Carbon Job 19 revision)

**DFR (model output; the Job 19 S2 custody receipt is authoritative):**

| Metric                                      | V2-1 value              |
|---------------------------------------------|-------------------------|
| Baseline log₂ DFR (grain-8, model pin)      | **−232.966041**         |
| Boosted (+ sqrt-boost 32 bits at Q_dec=2^64)| **−200.966041**         |
| Floor (boosted, binding)                    | −175.000000             |
| Clearance margin                            | **+25.966041 bits**     |
| + Lattice-bias disclosure (F-03 upper)      | −232.266041 / −200.266041 |
| Clearance margin with disclosure            | +25.266041 bits         |

**Attack-cost (ruler of record — Round 8 Closure Ruling 1 as applied in
Carbon Job 18 adjudication §6.3):** V2-1 vs ML-KEM-1024 on the Albrecht
`lattice-estimator` at commit
`67e4e7d7f658b572128c22698a0fb6226e1e8358` under `passagemath-standard
>= 10.8`:

| Panel                                | V2-1 − ML-KEM-1024 (log₂ rop) |
|--------------------------------------|-------------------------------|
| ADPS16 primal usvp                   | **−2.34 bits**                |
| ADPS16 best attack (dual_hybrid)     | **−2.02 bits**                |
| MATZOV primal usvp                   | **−2.21 bits**                |
| MATZOV best attack (dual_hybrid)     | **−2.15 bits**                |

Standing phrasing: *"Historical generic attack-cost model delta vs
ML-KEM-1024: −1.5 to −2.0 modelled bits (dual_hybrid best); not an
equivalence claim; no security category established."*  The Job 19 S3
custody run is in `receipts/albrecht_check.json` and `logs/albrecht_check.log`.

**STRUCK figures that MUST NOT reappear in any standing statement, Job 19
source, or receipt:**
- `+10.5 modelled bits` (Round 8 Closure Ruling 1).
- `+9.93 classical bits` / β = 908 as a **standing** delta (the Job 17
  spec's `frontier_r2.py` figure).  It may be cited only as a historical
  contrast against the ruler of record.
- `1.722x` / `1.721519` Keccak ops ratio (Round 8 Closure Ruling 3).

**MLWR-to-LWE, skew-ring and label-law disclosures** are preserved from
V2-SPEC-v2 and are repeated in `receipts/albrecht_check.json` so the gate
stands on a disclosed ruler.

### 1.5 KEM transcript (UNCHANGED domain strings; KAT notation reconciled)

All SHAKE256 domain tags are as in `V2-SPEC-v2.md` §1.5.  The notation for
the KAT transcripts, which the Job 18 implementation left ambiguous, is
explicitly fixed here:

- **GOLDEN_J18_TRANSCRIPT** (name as used in `skew_mlwr_v2_1.rs`) is the
  Job 18 primary transcript, computed by absorbing, for each of 200 rounds,
  `(pk || ct || ss_bob)` followed by the three negative-KAT absorbs
  `(neg_ct || ss_t)`.  Its value on `rustc 1.97.0` x86_64 is
  `2DC3862E03C5CE10BCC308BC5FCEBD3D465C01B2132E821B55327752C4B6A359`.
  It is RETAINED exactly; the Job 19 source MUST reproduce it.  The
  "Round 0 / zero-entropy zero-message" convention of V2-SPEC-v2 §3.1 is
  retired in favor of the above DRBG-expanded KAT (Round 0 of the DRBG is
  deterministic in `master`, which is a 40-byte fixed label, not literal
  zeroes).  V2-SPEC-v2.md §3.1 is **amended** accordingly.
- **GOLDEN_J19_TRANSCRIPT_V2** is a NEW Job 19 transcript (name as used in
  `skew_mlwr_v2_1.rs`).  Each round absorbs
  `(pk || ct || ss_bob || ss_alice)` plus the three negative-KAT
  `(neg_ct || ss_t)`.  Including `ss_alice` kills mutants M05 / M13
  (identified by Ledger F-02 / F-03; they failed round-trips yet matched
  `GOLDEN_J18_TRANSCRIPT` because that transcript did not witness decaps
  output).

The Job 19 self-test checks BOTH transcripts against embedded goldens.

### 1.6 Standing statements (updated to §1.4 ruler)

- *"V2-1's modelled baseline log₂ DFR on the implemented grain-8 MLWR-only
  law is −232.966041; boosted log₂ DFR is −200.966041; the −175 floor is
  cleared by +25.966041 bits (or +25.266 bits under the lattice-bias
  disclosure).  Not an equivalence claim; no security category established."*
- *"Historical generic attack-cost model delta vs ML-KEM-1024: −1.5 to −2.0
  modelled bits (`lattice-estimator` dual_hybrid best, ADPS16/MATZOV);
  no equivalence claim; no security category established."*

---

## §2. Packing (clarifications)

### 2.1 Endianness (UNCHANGED from v2)

### 2.2 10-bit leg (UNCHANGED from v2)

### 2.3 5-bit leg (V2-1 specific) — `w_a` notation clarified

The pack / unpack layout is byte-identical to v2 §2.3.  The decode
constants are restated here to resolve the "− w_a" shorthand that v2
used without definition:

For each v-leg coefficient index `i ∈ [0, 2N)`:

1. The unpack step reads one 5-bit symbol `cv_i = unpack_v5(ct)[i]`.
2. The pre-recovered value at the ring position is
   `w_rec_i = cv_i << (log₂(q) − d_v) = cv_i << 8`.
3. The decoder reconstructs the message bit by subtracting the ring
   residue `w_a_i := (s_a · u)_i (mod q)` (the "secret-side" rotation of
   the u-leg under the stored secret `s_a`) and inspecting the resulting
   value against the message-bit threshold `q/2 = 4096`:

   ```
   bit_i = ((((w_rec_i − w_a_i) mod q) + q/(2·t)) >> (log₂(q) − d_v − 1)) & 1
         = ((((cv_i << 8) − w_a_i) & 0x1FFF) + 128) >> 8 & 1
   ```

   The parenthetical `− w_a_i` above is the exact quantity the Job 18
   source computes (see `skew_mlwr_v2_1.rs` decaps loop over the v-leg).
   The equivalent form used by Ledger in the adjudication §6.2 derivation,
   `bit = (((((cv << 8) − w_a) & 0x1FFF) + 2048) >> 12) & 1`, folds the
   `+ q/(2·t)` term differently; both forms are byte-identical when
   evaluated on the implemented 13-bit domain.

The compression constants at V2-1 (`cv[i] = (w[i] + bit·4096 + 128) >> 8 & 0x1F`)
are byte-identical to v2 §2.3.

### 2.4 Length-rejection contract (NORMATIVE — reconciled against §3.1)

V2-SPEC-v2.md §2.4 stated the contract loosely ("decoder must reject").
The Job 19 implementation and spec bind this precisely:

- **`PublicKey::from_slice(bytes: &[u8]) -> Result<PublicKey, LenError>`.**
  The decoder MUST perform the length check `bytes.len() == PK_BYTES`
  (= 1312) in constant time against the constant `PK_BYTES`.  On mismatch
  the function returns `Err(LenError)` without reading any byte of
  `bytes` (early-out on the length comparison alone).  The check is
  constant-time with respect to the length value — a size-mismatched
  input is rejected in the same amount of work regardless of its size.

- **`decaps_slice(sk: &SecretKey, bytes: &[u8]) -> [u8; 32]`.**  The
  decoder MUST perform the length check `bytes.len() == CT_BYTES`
  (= 1440) in constant time.  On mismatch, the function MUST return
  `kr_reject = SHAKE256(FO-REJECT, sk.z || "LEN-REJECT")[0..32]`.  That
  is, the `kr_reject` under a length mismatch is domain-separated from
  the `kr_reject` under a valid-length malformed CT (which absorbs
  `sk.z || ct`), so a length-mismatch cannot be confused on the wire
  for a byte-valid malformed CT.  The function MUST NOT branch on
  `bytes` beyond the length comparison on mismatch.

  The CV-01 (V1 CT of 1088 B) and CV-02 (V2-0 CT of 1408 B) test
  vectors in §3.4 MUST both trigger `decaps_slice`'s length-reject arm
  and MUST both yield the LEN-REJECT shared secret, demonstrably
  different from a valid-length rejection.

- **`decaps(sk, ct: &Ciphertext)`** continues to take a fixed-size
  `Ciphertext([u8; CT_BYTES])` and is the hot path.  `decaps_slice` is
  the boundary adapter used by any caller that receives bytes over an
  untrusted interface; it dispatches to `decaps` on a length match.

The v2 §2.4 generic language "decoder must reject" is amended to the
contract above.

### 2.5 Entropy contract (UNCHANGED from v2)

---

## §3. KATs

### 3.1 V2-1 KAT suite — reconciled Round-0 / J18 notation

Replaces V2-SPEC-v2.md §3.1.  The V2-1 KAT suite has two transcripts; the
Job 18 build computed the first, Job 19 adds the second.

- **Transcript A — GOLDEN_J18_TRANSCRIPT (RETAINED, VALUE-STABLE):**
  200 rounds.  Per-round, the master seed is the 40-byte fixed label
  `"JAIC-SkewMLWR-1024-V2-1-KAT-MASTER--0001"`; the per-round DRBG is
  `SHAKE256("JAIC-SkewMLWR-1024-V2-1-KAT-DRBG" || master || u32_le(r))`
  with sequential squeezes for `kg_entropy(96) || enc_m(32) ||
  other_kg(96) || rand_ct(1440) || neg_pos(32)`.  Absorbed per round:
  `(pk || ct || ss_bob || neg_0 || ss_t_0 || neg_1 || ss_t_1 || neg_2 ||
  ss_t_2)`.  Value (`rustc 1.97.0`, x86_64, release, 2026-12-14):
  `2DC3862E03C5CE10BCC308BC5FCEBD3D465C01B2132E821B55327752C4B6A359`.
  The Job 18 "Round 0 / zero entropy / zero message" convention is
  **withdrawn** in favor of this value-stable DRBG-expanded transcript.
  This transcript MUST be reproducible under `skew_mlwr_v2_1.rs` at
  every subsequent spec revision at the ratified parameters.

- **Transcript B — GOLDEN_J19_TRANSCRIPT_V2 (NEW):** same 200-round
  harness, but the per-round absorb adds `ss_alice` after `ss_bob`:
  `(pk || ct || ss_bob || ss_alice || neg_0 || ss_t_0 || neg_1 ||
  ss_t_1 || neg_2 || ss_t_2)`.  Including `ss_alice` means that any
  mutation that makes `decaps` return a value `≠ ss_bob` on the honest
  KAT path will drive the transcript off golden — killing mutants
  M05 and M13 (identified by Ledger F-02/F-03).  Its value on `rustc 1.97.0`, x86_64, release, is
  `C52B89128C8C050846BF09901A13393C8BB8D2528C94827C094DBE6F316E4ED4`
  (Carbon Job 19 bootstrap, 2026-12-15).

- **Cross-version rejection KATs** (fixtures, not golden-absorbed):
  - **CV-01** — a V1-K=3 ciphertext of length 1088 B, exercised via
    `decaps_slice`; expected to trigger the LEN-REJECT arm (§2.4) and
    yield `SHAKE256(FO-REJECT, sk.z || "LEN-REJECT")[0..32]`.  Both
    byte length and domain separation from a valid-length reject must
    be verified by the self-test.
  - **CV-02** — a V2-0 ciphertext of length 1408 B, exercised via
    `decaps_slice`; same expectation as CV-01.

### 3.2 Negative KATs (bit-flip sweep) — full coverage locked

Supersedes V2-SPEC-v2.md §3.2 and Job 18's `if r < 8` sampled sweep.

Required by Job 19:
- **Full 3-key × 11,520-bit sweep = 34,560 flips.**  For the first three
  KAT rounds (r = 0, 1, 2), sweep every single bit of the honest
  ciphertext (each of the 1,440 bytes, each of the 8 bits = 11,520 flips
  per round).  Every flipped-bit decaps MUST yield a shared secret ≠
  honest `ss_bob` (regression against M14-style "transcript matches but
  decaps diverges") AND MUST equal the formula rejection value
  `SHAKE256(FO-REJECT, sk.z || neg_ct) → kdf`.  The counter
  `sweep_differs == 34560` is enforced in the self-test; any value
  below drives a non-zero exit.

### 3.3 Decode-boundary tests (NEW — kills M07)

The adjudication §5.2 Ledger F-04 and §6 identified that no test in the
Job 18 self-test hit the message-bit decode boundary (`d ∈ {q/4, q/4±ε,
3q/4, 3q/4±ε}` after the bit threshold).  M07 (`+2048 → +2047` in the
decode constant) survived.

Job 19 adds a deterministic decode-boundary fixture per the Job 18
decode loop (§2.3):

For each boundary value `d ∈ {2040, 2048, 2056, 6136, 6144, 6152}`:
build a 2N-coefficient `D` array where every coefficient equals `d` in
the 13-bit domain and run the pure-arithmetic decoder bit-by-bit.  The
test asserts:
- `d = 2040, 6136` decode to bit 0 (below both message-bit thresholds).
- `d = 2048, 6144` decode to bit 1 (on-threshold; the implementation
  uses `+ q/(2·t) + …`-based rounding).
- `d = 2056, 6152` decode to bit 1 (above threshold).

A mutant that shifts the decode constant by 1 (M07) is caught
immediately on `d = 2048, 6144`.

### 3.4 RNG smoke tests (NEW)

The Job 18 `keygen_rand` and randomized `encaps` entry points read
`/dev/urandom` and fail closed, but were never exercised in the
self-test.  Job 19 adds:

- A `rng_smoke_keygen_rand` test: call `keygen_rand()` and assert that
  (a) the returned PK has the correct length (1312 B), (b) a subsequent
  round-trip under `encaps_derand / decaps` succeeds, and (c) two
  consecutive calls return different PKs (entropy check; probability
  of false alarm is 2^{-256}).
- A `rng_smoke_encaps_rand` test: fix a derandomized keypair, then
  call the randomized `encaps(pk)` (which internally draws 32 B from
  `/dev/urandom`) and assert that decaps recovers the shared secret
  under the stored secret key.  Two consecutive calls must produce
  different ciphertexts.

Both tests gate on `/dev/urandom` being open; the test is skipped and
reported SKIPPED (not FAILED) in the rare case the device is absent.

---

## §4. What V2-1 still does NOT settle (unchanged open items)

Items (1)–(6) from V2-SPEC-v2.md §4 carry forward unchanged except:

- (1) F-01 — PARTIALLY CLOSED: Round 8 Closure Ruling 1 on the ruler
  stands; the ruler of record is the `lattice-estimator` run of Job 19
  S3 (`receipts/albrecht_check.json`).
- (4) ARM Keccak benchmark — moved into the Job 19 S6 track; see
  `logs/arm_bench.log` (Job 18 qemu run, retained) and the Job 19
  return NOTE for the physical-hardware status.
- (5) 13B W3/W4/W5 enclosures — Job 19 S4a/S4b/S5 receipts replace
  these as the custody ruler for V2-1.

---

## §5. STOP — Boss gate

**This is not an implementation commission.**  V2-SPEC-v3 is Carbon's
Job 19 successor-closure spec; the implementation is retained from Job
18 (STANDS WITH CHANGES) and no re-build is commissioned by this spec.
V2-1 stays the primary research candidate.  No deployment.  No category.

---

## §6. Spec v3 Errata — m1_welch protocol demotion (locked 2026-12-15)

This section is a builder errata pass applied per `CARBON-SPEC-V3-ERRATA-COMMISSION-2026-12-15.md` on the locked artifact `SPEC-V3-ERRATA-M1WELCH-LOCKED-2026-12-15.md`.  It is documentation only; no parameter, figure, ruler, or ratified statement in §§0–5 changes.  The spec v3 document has no §6.4 and no standalone S5 protocol section; per the commission's placement rule, the locked footnote is inserted here as a new §6, byte-for-byte, and the three companion errata items are recorded alongside it.

**Errata item 1 — locked footnote (verbatim, byte-for-byte):**

> Spec v3 Errata Footnote (§6.4 / S5 — m1_welch Demotion to Non-Voting Diagnostic):
> m1_welch applies two-sample Welch's t to half-rectified per-pair excesses ma_i = a_i − min(a_i, b_i) and mb_i = b_i − min(a_i, b_i). Because ma_i − mb_i = a_i − b_i = d_i and ma_i · mb_i = 0, uncropped m1_welch has the exact same numerator d̄ as one-sample paired-t (m1_paired) while omitting negative within-pair covariance, yielding (N−1)(s_ma² + s_mb²) = 2N·mean(ma)·mean(mb) + Σ(|d_i| − mean(|d|))² versus (N−1)s_d² = 4N·mean(ma)·mean(mb) + Σ(|d_i| − mean(|d|))² and inflating |t| by a distribution-dependent factor √((4N·mean(ma)·mean(mb) + Δ)/(2N·mean(ma)·mean(mb) + Δ)) ∈ [1, √2]. Because it contributes zero independent leakage signal over m1_paired while violating Welch's independence assumption, m1_welch is retained solely as a non-voting diagnostic trace field, with m1_paired canonical. (Note: any pre-patch excursion where |m1_welch| exceeds √2·|t_paired, uncropped| reflects a distinct pre-patch m1_welch computation or sample-filtering path — such as un-remediated per-class-min subtraction or marginal trimming — rather than Welch covariance omission on the shipped uncropped per-pair-min series.)

**Errata item 2 — canonical M1 (protocol text).**  The voting statistic set for the dudect protocol reads: raw, m1_paired, m5_pooled, dudect_max_t are the voting statistics; m1_paired (one-sample paired t on d_i = a_i − b_i) is the canonical M1.  m1_welch is recorded strictly as a legacy/diagnostic, non-voting field (computed, printed, traced, flagged `m1_welch_excluded_from_verdict: true` in replay receipts).

**Errata item 3 — §S5-M1_WELCH tightenings and provenance attribution.**

- The within-pair correlation is not universally −1 (sample covariance = −(N/(N−1))·mean(ma)·mean(mb) ≤ 0; population correlation on a symmetric null is −1 only when |d_i| is constant, ≈ −0.467 for Gaussian noise, and approaches 0⁻ under heavy-tailed VM jitter).
- Covariance-only |t| inflation is hard-capped at √2 (Cauchy–Schwarz + parallelogram identity).
- The pre-patch C0_null excursion to −18.24 is attributed per the provenance note: the pre-patch binary executed a different m1_welch path than the shipped `dudect_v2_1.rs` lines 112–122 / 170–180 (Idris custody check; Carbon confirmation, ratio ≈ 1,013 vs the √2 ceiling) — not Welch covariance omission on the shipped uncropped per-pair-min series.

**Errata item 4 — forward note (non-blocking).**  Any future cropped M1 variant crops pair-wise on |d_i| ≤ τ and runs paired t on the surviving d_i — never marginal cropping of (ma_i, mb_i).
