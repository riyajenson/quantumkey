# QuantumKey Test Strategy

**Status:** 2026-12-21. 395+ tests on `account-log` (`python -m pytest -q`; the exact count of each run is in the commit history and the final report).

## Levels

| Level | What it proves | Where |
|---|---|---|
| Unit | Message encoding, policy checks, vault crypto, parsers | `tests/protocol`, `phase2/tests` |
| Hardening | Type confusion, oversized fields, duplicate and malformed input | `tests/protocol/test_hardening.py` |
| Server lifecycle | Expiry, replay, mismatch, tampering, concurrency | `tests/server/test_challenge_lifecycle.py` |
| Schema | Alembic migration matches the models; downgrade is clean | `tests/server/test_migrations.py` |
| End to end | Register, login, migrate for all three ML-DSA variants, software and token | `tests/e2e` |
| Cross-database | The server suite runs on SQLite and PostgreSQL 17 | `scripts/run_server_tests_postgres.sh`, CI |
| Cross-platform | Windows (Debug) and Linux (Release) | `Dockerfile`, CI |
| Performance | Latency, sizes, storage per variant; login throughput and percentiles | `python -m quantumkey.bench`, `python -m quantumkey.loadtest`, `docs/evaluation/` |
| Interoperability | NIST ACVP sigVer, keyGen and sigGen vectors; OpenSSL 3.5 cross-verification | `tests/protocol/test_acvp*.py`, `scripts/crosscheck_openssl.py` |
| Token contract | The same contract for the Python token and the C firmware core (C half runs in the Docker image) | `tests/firmware/test_token_contract.py` |
| GUI | Offscreen PySide6 window against a real uvicorn relying party, in its own process | `tests/gui/` |
| Audit events | No secret in any event; refusals and guard hits recorded | `tests/server/test_audit_events.py` |

## Rules

- Every security property in `THREAT_MODEL.md` marked "mitigated" must point to a test.
- A failed attempt must fail closed: the challenge is burned and the response gives no detail beyond the error code.
- Fixtures use a fake clock; nothing sleeps for expiry.
- Tests never touch a real database: PostgreSQL is accepted only on loopback with a database named `qk_test_*`.
- Secrets never appear in logs or test output; PINs are test constants only.

## Test infrastructure

- `tests/helpers.py` provides the minimal protocol client, the fake clock and `database_url()`.
- CI (`.github/workflows/ci.yml`) builds liboqs 0.16.0 in Release mode, then runs the whole suite on SQLite and on PostgreSQL, both directly and in the Docker image.

## Not yet covered

Coverage-guided fuzzing (seeded random and mutation fuzzing is in `tests/protocol/test_fuzz.py`); coverage of the ACVP internal and pre-hash interfaces (QuantumKey uses only the external, pure one). Load tests (`quantumkey.loadtest`) and the OpenSSL cross-check (`scripts/crosscheck_openssl.py`) need a running server or Docker and are not in the pytest suite. Formal analysis of the signature binding is in `docs/formal/` (Tamarin; output committed), not in the pytest suite.

**PostgreSQL runs (2026-11-12).** `tests/conftest.py` closes every relying-party database engine after each test, so the server suite no longer exhausts PostgreSQL's connections (it did once it passed about 75 tests), and the Phase 2 end-to-end test empties the database before each of its runs. At that time (on `main`) the whole suite (303 tests) passed against PostgreSQL 17 three times in a row on one database, leaving no connections open. That run predates the account-log work (Alembic 0007 and 0008). CI still runs only `tests/server` against PostgreSQL.
