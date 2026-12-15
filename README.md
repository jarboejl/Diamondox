# Diamondox — a skew-ring module-lattice KEM (research artifact)

**Status: RESEARCH ONLY.** This is a research construction published for
scrutiny. It is not production cryptography, it is not a product, and it
must not be used to protect real data.

**Naming:** Diamondox was developed and verified under the working
name "Carbon." The specification of record, the source files, and the
analysis documents retain their original titles and contents — their
hashes are part of the verification record — and are published
unchanged under the Diamondox name.

## What this is

Diamondox V2-1 is a key encapsulation mechanism built as a k=4 skew-ring
module lift of a frozen V1 design, with CBD η=2 noise on both legs and
(10,10,5) ciphertext compression. Wire format: public key 1312 B,
ciphertext 1440 B, 2752 B total.

## What the record says, plainly

- Security figures in this repository are **model outputs** from the
  lattice estimator, not proofs. The faithful V2-1 pin is
  log2 DFR −232.966041, which clears the project's binding −175 floor.
- On the independent ruler of record, V2-1 sits **−1.5 to −2.0 bits
  below ML-KEM-1024** (calibrated comparison). No parity or advantage
  over ML-KEM is claimed.
- The operations ratio vs V1 (1.721519×) is a **SHAKE-call-invocation**
  accounting — a cost figure, not an efficiency claim. The full
  accounting is in `W4-GATES-AND-SCORING.md` §4.
- Estimator calibration work in this repo found the standard estimator
  over-reads the Saber/MLWR family by +1.72 to +8.06 bits (growing with
  n) while calibrating Kyber tightly. See `RULER-CALIBRATION.md`.

## Contents

- `SPEC-v3.1.md` — the specification of record (v3.1, errata applied).
- `skew_mlwr_v2_1.rs` — the V2-1 implementation of record
  (SHA-256 d5373d3cf3cb4ed993c84454b4674fff0552db1ef2c4ae3bb1fae68484769b55).
- `skew_mlwr_v1_honest.rs` — the frozen V1 source. Never edited.
  (SHA-256 f962b8bbbfc5437b173eb8a44023a4449b949ff4ed67555d0af7f7b24bdd09a2)
- `dudect_v2_1.rs` — constant-time test harness (dudect methodology).
- `bench_s6.rs` — the native ARM benchmark harness used for the
  on-device measurements.
- `estimator_r1.py` / `estimator_r1.json` — the estimator re-pin.
- `W1-VARIANT-TABLE-v2.md`, `RULER-CALIBRATION.md`,
  `W4-GATES-AND-SCORING.md` — analysis documents.
- `VERIFICATION.md` — how this artifact was verified, and by whom.

## Verification summary

The implementation passed: two independent blind reviews; a 34,560-case
parameter sweep; a 21/21 mutation-testing run; dudect constant-time
panels on two hosts (all PASS); and a native ARM (aarch64) run of the
full self-test on a retail Android device, both golden vectors matching.
Details and hashes in `VERIFICATION.md`.

## Build and run

No cargo, no external crates — plain `rustc` (tested: 1.96.0 / 1.97.0).

Self-test (golden vectors, round-trips, parameter sweep):

```
rustc -O skew_mlwr_v2_1.rs -o skew_mlwr_v2_1
./skew_mlwr_v2_1
```

Native benchmark harness (200 warmup + 1,000 timed iterations per
operation; prints median / mean / p05 / p95 / stdev):

```
rustc --edition 2021 -O bench_s6.rs -o bench_s6
./bench_s6
```

Constant-time panels (dudect methodology; x86_64 only — the harness
reads the timestamp counter directly):

```
rustc -O --cfg dudect skew_mlwr_v2_1.rs -o dudect_v2_1
./dudect_v2_1
```

## License

Copyright (c) 2026 Johnathan Jarboe. All rights reserved.
Published for reading, study, verification, and citation. No reuse of
the code or documents without prior written permission. See `LICENSE`.
