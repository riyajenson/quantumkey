# QuantumKey Experiment Plan

**Status:** Updated 2026-11-06 with what has run. Each experiment records machine, OS, versions, build, commit and iteration count with its results.

## 1. Experiments

| ID | Question | Status | Where |
|---|---|---|---|
| E-01 | ML-DSA keygen/sign/verify feasibility on desktop | **Done** (3 x 100 iterations) | `phase-1/.../experiments/results.md` |
| E-02 | Does the registration/login state machine meet the contract? | **Done** (automated) | `tests/server`, `tests/e2e` |
| E-03 | Do independent ML-DSA implementations agree? | **Done** (2026-12-21): liboqs verification matches all 45 NIST ACVP sigVer vectors; liboqs keygen and signing reproduce all 75 keyGen and 90 sigGen vectors (pure, with context; seeded through liboqs's replaceable RNG, since liboqs-python has no seeded keygen); OpenSSL 3.5.10 and liboqs verify each other's signatures over QuantumKey messages for all three parameter sets | `tests/protocol/test_acvp.py`, `tests/protocol/test_acvp_seeded.py`, `scripts/crosscheck_openssl.py`, `docs/evaluation/crosscheck-openssl-2026-12-21.json` |
| E-04 | Vault usability: unlock latency, overhead, corruption | **Done** (2026-11-11, CI): unlock is ~92% of a cold login; a session cuts login from ~138 ms to ~7 ms; Argon2id grid measured | `docs/evaluation/kdf-calibration-2026-11-11-linux.json`, `docs/RESEARCH_NOTES.md` |
| E-05 | Payload sizes and transport overhead | **Done** for JSON/HTTP | `docs/evaluation/bench-2026-11-06.json` |
| E-06 | MCU feasibility (RAM, flash, latency) | Open (analysis only) | `hardware-constraints.md` |
| E-07 | Can a token enforce allowed signing requests? | **Done** for the virtual token | `tests/e2e/test_migration.py` |
| E-08 | FPGA benefit | Deferred until E-06 shows a bottleneck | — |
| E-09 | Robustness against hostile inputs | **Done** (2026-11-11): seeded fuzzing of the message decoder, policy parser, token frames and commands, HTTP API and client responses. Found that deeply nested JSON escaped as `RecursionError` from the policy parser and the token frame reader (a 500 at registration; a crashed token), and that the client crashed on non-JSON responses; all fixed | `tests/protocol/test_fuzz.py`, `tests/authenticator/test_client_responses.py` |
| E-10 | Migration correctness (software to token, cross-variant) | **Done** | `tests/e2e/test_migration.py` |
| E-11 | End-to-end protocol cost per variant | **Done** on Windows Debug and Linux Release (20 iterations each), and on PostgreSQL 17 (2026-12-21): logical row bytes per account 7,544 / 10,216 / 13,472 (ML-DSA-44/65/87), most of it the account-log entry; relation size 13 / 16 / 21 KB. The PostgreSQL run's timings are unreliable (machine under memory pressure) | `python -m quantumkey.bench [--database-url]`, `docs/evaluation/` |
| E-12 | Relying-party throughput, latency percentiles and error rate under concurrent logins | **Done** (2026-12-21, Windows dev machine, one uvicorn worker, 8 workers, 30 s): PostgreSQL 32.4 logins/s, p50/p95/p99 230/330/439 ms; SQLite 15.9 logins/s, p50/p95/p99 288/1,812/3,011 ms; 0 errors on both. Database commits dominate; SQLite serializes writers | `python -m quantumkey.loadtest`, `docs/evaluation/loadtest-2026-12-21-*.json` |

## 2. Method

- Record platform, Python, CPU, liboqs version and build type with every result (the benchmark prints these).
- Report median, mean and p95. Keep run-to-run ranges rather than a single number.
- Measure end to end as well as primitives. Never claim security from performance numbers.
- Keep raw JSON under `docs/evaluation/` named by date.

## 3. Next experiments, in order

1. ~~Re-run E-11 on Linux with an optimized build~~ (done 2026-11-10 in CI). The standalone E-01 smoke script has not been re-run on Linux; E-11 covers the same primitives.
2. ~~E-04~~ (done 2026-11-11 in CI). Open decision: whether to raise the default Argon2id parameters (128 MiB x 2 fits a 250 ms budget on the CI runner).
3. ~~Run E-11 against PostgreSQL~~ (done 2026-12-21). Rerun its timings on an unloaded machine.
4. ~~E-03, remaining half~~ (done 2026-12-21: seeded ACVP keyGen/sigGen and an OpenSSL 3.5 cross-check).
5. ~~E-09~~ (done 2026-11-11). Coverage-guided fuzzing (for example Atheris) would need a new dependency.
6. E-06: port the token to an MCU board and measure. The C core and its host simulation exist (`firmware/token`); the steps are in `docs/hardware/MCU_PORT_PLAN.md`.
7. E-12 on Linux in CI and with several uvicorn workers (the rate limiter is per process, R-10).
