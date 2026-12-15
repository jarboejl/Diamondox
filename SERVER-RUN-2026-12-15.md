# Server verification run — Diamondox V2-1 (abero-brain, x86_64)

**Run by:** Idris, 2026-12-15 ~13:51 UTC, on the author's server
(abero-brain, Linux 6.8.0-147-generic, x86_64). Purpose: build and test
the **published** bytes in a third independent environment.

## Method

1. Cloned this public repository fresh on the server
   (`git clone https://github.com/jarboejl/Diamondox.git`),
   HEAD `7d4f643972f8dc874031aa6b90d08e2229132143`.
2. Verified the cloned files before building:
   - `skew_mlwr_v2_1.rs` — d5373d3cf3cb4ed993c84454b4674fff0552db1ef2c4ae3bb1fae68484769b55 (MATCH)
   - `skew_mlwr_v1_honest.rs` — f962b8bbbfc5437b173eb8a44023a4449b949ff4ed67555d0af7f7b24bdd09a2 (MATCH)
   - `SPEC-v3.1.md` — 58d2a802e71bb0de60dd37af2c97cadad518b99d07c7059f261bb9c04f99b146 (MATCH)
3. Built with rustc 1.100.1, target x86_64-unknown-linux-musl,
   linker rust-lld, `-O`. (The server has no system C toolchain;
   the musl + rust-lld route needs none. Toolchain installed
   user-scoped via rustup for this run.)
   Binary: 4,970,240 B, SHA-256
   5efdd1a15d1dcf73c4981ccbff1a470c09d6c689837573c02d873c6349fa005c.
4. Ran the binary's full self-test. Exit code 0.

## Result — ALL CHECKS PASSED

- Round-trips (KAT path): 200/200
- SHAKE256 known-answer vectors: 3/3
- Implicit rejection: 600/600 equal, 600/600 differ
- Full single-bit sweep: 34560/34560 (formula), 34560/34560 (differ)
- Wrong-key: 200/200 equal under the other key, 200/200 differ
- Empirical DFR sample: 0 failures in 2000 round-trips (sanity check
  only — see the note printed in the log itself)
- Drop wipes: SecretKey OK, Shake256 state OK
- Golden J18: 2DC3862E…C4B6A359 — MATCHES embedded golden
- Golden J19 V2: C52B8912…6E4ED4 — MATCHES embedded golden
- Decode-boundary (§3.3): 6/6; cross-version rejection: 2/2; RNG: 4/4
- Informational latency (x86_64, this run): KeyGen 296.7 µs,
  Encaps 342.1 µs, Decaps 381.8 µs

Full raw output: `abero-brain-run.log` (SHA-256
0a2f8dce3c9263f8015aa52b7ddf6a28e2f33484669782476827201f69e1595e).

This run corroborates portability and reproducibility of the published
artifact. It is not new security evidence; the security record stands
as documented in VERIFICATION.md.
