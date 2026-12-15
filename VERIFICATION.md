# Verification record — Diamondox V2-1

Every claim below traces to a hash-verified custody record. SHA-256 is
the integrity standard throughout; a file's hash is its identity.

## Chain

1. **Design point ratified** (2026-12-13): V2-1, a k=4 skew-ring module
   lift of the frozen V1, CBD η=2 both legs, compression (10,10,5),
   wire-true sizes PK 1312 B / CT 1440 B.
2. **Implementation** (Job 18, verified 2026-12-14): 16/16 custody
   files MATCH. Two independent blind reviews returned STANDS WITH
   CHANGES; all findings adjudicated; the design's security pin
   (−232.966041) was retained unchanged after review.
3. **Hardening** (Job 19, fully discharged 2026-12-14/15):
   - Real lattice-estimator run (passagemath-standard 10.8.16,
     estimator pinned by hash): V2-1 primal cost 252.87 bits,
     best attack 239.73 (dual_hybrid).
   - Parameter sweep: 34,560 / 34,560 cases.
   - Mutation testing: 21/21 mutants killed (final run).
   - dudect constant-time panels on two independent hosts: all PASS.
   - Golden vectors GOLDEN_J18 and GOLDEN_J19_TRANSCRIPT_V2 green at
     every stage.
4. **Native ARM leg** (2026-12-15): the implementation of record
   (SHA-256 d5373d3cf3cb4ed993c84454b4674fff0552db1ef2c4ae3bb1fae68484769b55)
   was compiled and run on a retail aarch64 Android device. Both golden
   vectors matched the embedded values; ALL CHECKS PASSED. Benchmark
   (1,000 timed iterations per operation after 200 warmup, walt
   governor): keygen median 333.4 µs, encaps median 402.3 µs,
   decaps median 445.5 µs.
5. **Acceptance** (2026-12-15): the author accepted Job 18 and the
   V2-1 design point as a research artifact, and accepted the
   SHAKE-call-invocation accounting behind the 1.721519× operations
   figure (documented in W4-GATES-AND-SCORING.md §4).

## Standing caveats (part of the record, not fine print)

- All security figures are estimator model outputs.
- On the independent ruler of record, V2-1 measures −1.5 to −2.0 bits
  against ML-KEM-1024. No advantage over ML-KEM is claimed.
- The 1.721519× figure is a cost ratio under SHAKE-call accounting.
- This is a research artifact. Not production. Not a product.
