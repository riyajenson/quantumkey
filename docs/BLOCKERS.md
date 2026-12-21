# QuantumKey Blockers and Open Limitations

**Status:** 2026-12-21. Items leave this file only when the evidence is committed.

| ID | Item | Blocks | Next step |
|---|---|---|---|
| B-01 | No hardware token; the virtual token is a process boundary only | Any hardware-isolation claim | Phase 8 MCU port (E-06) |
| B-02 | **Resolved 2026-11-10.** First registration requires an operator-issued, single-use invite (FR-15, R-02). Account-takeover resistance still depends on delivering the invite over a trusted channel | — | — |
| B-03 | **Resolved 2026-12-21.** Tamarin 1.12.0 verifies that the model proves login agreement and single use, enrollment authorization and proof of possession, quorum-2 revocation, veto authorization, and that recovery credentials never log in (`docs/formal/`, 11 lemmas; output in `docs/formal/tamarin-prove-2026-12-21.txt`), and all three mutants of the negative control are falsified (`docs/formal/mutants-2026-12-21.txt`). Not proved: timing, counting, the byte encoding, the log head | Claims beyond the modelled properties | Extend the model (quorum k, delays, the log head) if those claims are needed |
| B-04 | **Resolved 2026-11-10.** CI (run 42782171367) built liboqs in Release mode on Linux, passed the suite on SQLite and PostgreSQL 17, and produced `docs/evaluation/bench-2026-11-10-linux.json`. The local Docker build failed because Norton Web Shield re-signs HTTPS; the `Dockerfile` now accepts the inspecting root certificate as an optional build secret (`extra_ca`), used only by the download steps and not stored in the image. The image then also needed `libssl-dev`. Locally in Docker at the time: 68 tests passed, and the 16 server tests passed on PostgreSQL 17 (the suite has grown since; current counts are in `docs/TEST_STRATEGY.md`) | — | Keep certificate checks on. CI builds the image and runs the suite in it |
| B-05 | Prior-art search incomplete | Calling any contribution novel | Literature pass on structured-request signing and key-export-free migration |
| B-06 | **Partly resolved 2026-11-12.** liboqs verification matches NIST's ACVP vectors (`tests/protocol/test_acvp.py`). Key generation and signing are not yet cross-checked against a second implementation | Interoperability claims beyond verification | E-03 remaining half |
