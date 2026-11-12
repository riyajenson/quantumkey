# QuantumKey Risk Register

**Status:** 2026-11-06. Likelihood and impact are L/M/H judgements for a research prototype, not measurements. Review this file at every phase gate.

| ID | Risk | L | I | Mitigation | Status |
|---|---|---|---|---|---|
| R-01 | Software signer gives no protection against a compromised host | H | H | Virtual token enforces policy in a separate process; real hardware token (Phase 8) | Open, documented |
| R-02 | First registration is unauthenticated, so anyone can claim an unused username | H | H | Single-use, 24 h invite bound to the username, issued by the operator; only its hash is stored (`tests/server/test_enrollment.py`). Residual: the invite is a bearer token, so it must reach the user over a trusted channel | Mitigated |
| R-03 | Windows MSVC Debug build triggers a liboqs timing-safety warning | M | M | Linux GCC Release build in CI shows no warning (2026-11-10); report numbers from that build. The warning's absence is not a constant-time verification, and local development still uses the Debug build | Mitigated |
| R-04 | No formal analysis of the signed-message and migration protocol | M | H | Tamarin model of the signed operations (`docs/formal/`); claims limited to its lemmas, plus tests for timing and counting | Mitigated |
| R-05 | Novelty claims are unproven; prior-art search was brief | M | H | Structured literature pass before any "novel" claim in the report | Open |
| R-06 | liboqs or liboqs-python API/version drift breaks the build | M | M | Versions pinned in `phase2/requirements.lock.txt`, `Dockerfile` and CI | Mitigated |
| R-07 | Challenge replay or race lets one challenge succeed twice | L | H | Atomic conditional UPDATE; 8-thread test on SQLite and PostgreSQL | Mitigated |
| R-08 | Schema changes corrupt or fork deployed databases | M | M | Alembic migration plus a test that it matches the models | Mitigated |
| R-09 | Argon2id unlock dominates login latency (~127 ms of ~138 ms on the CI runner; ~256 ms of ~325 ms on the Windows dev machine) | H | L | Opt-in unlocked sessions cut login to ~7 ms (E-04); per-credential parameters can be recalibrated with `calibrate` and applied with `change-pin` | Mitigated |
| R-10 | Server has no rate limiting, so challenge flooding fills the table | M | M | 60 POSTs/min per IP, 64 KB body cap, and automatic purging of expired rows (`tests/server/test_limits.py`). No per-user limit, because it would let an attacker lock a victim out. Residual: counts are per server process and reset on restart; the client IP is the socket peer (X-Forwarded-For is not trusted), so many IPs or workers raise the effective limit | Mitigated |
| R-11 | Hostile inputs crash the parser or token | L | M | Strict parsers, size limits, type-confusion tests, and seeded fuzzing (E-09), which found and fixed a deep-nesting crash in the policy parser and token | Mitigated |
| R-12 | Team capacity: one person does all workstreams | H | M | Keep scope to the prototype; phases gated by tests and docs, not headcount | Accepted |
| R-13 | PostgreSQL and TLS behaviour in a real deployment untested | M | M | PostgreSQL covered in tests; TLS excluded from scope and documented | Partly mitigated |
| R-14 | Lost PIN or vault means lost credential with no recovery | M | M | Re-enroll through the relying party; recovery flow not designed | Open |
