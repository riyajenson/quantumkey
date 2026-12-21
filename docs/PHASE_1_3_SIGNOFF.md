# Phases 1-3 Sign-off Checklist

**Status:** prepared for review 2026-12-21 on branch `account-log`. Every output named in [`PHASES.md`](../PHASES.md) for Phases 1-3, with its evidence. "Checked" means the evidence exists and was reconciled with the code on that date; it is not a sign-off. "Sign-off" lines are for the reviewer to initial and date.

## Phase 1: Research, requirements, threat model

| Output | Evidence | Checked |
|---|---|---|
| Agreed terminology and system boundaries | `docs/TERMINOLOGY_AND_BOUNDARIES.md` | 2026-12-21 |
| Requirements and non-goals | `docs/REQUIREMENTS.md` | 2026-12-21 |
| Preliminary protocol and API contracts | `docs/API_CONTRACTS.md`, ADRs 0004-0006 | 2026-12-21 |
| ML-DSA/liboqs feasibility results | `docs/CRYPTO_FEASIBILITY.md`, `phase-1/02-crypto-hardware-riya/` | 2026-12-21 |
| Vault and credential-lifecycle specification | `docs/VAULT_SPECIFICATION.md` | 2026-12-21 |
| Threat model and risk register | `docs/THREAT_MODEL.md`, `docs/RISK_REGISTER.md` | 2026-12-21 |
| Research metrics and experiment plan | `docs/EXPERIMENT_PLAN.md`, `docs/TEST_STRATEGY.md` | 2026-12-21 |
| Acceptance criteria for the first milestone | `docs/MILESTONE_ACCEPTANCE.md` | 2026-12-21 |

Gate: the claims and non-claims are stated in `TERMINOLOGY_AND_BOUNDARIES.md` and `THREAT_MODEL.md`; assumptions still needing proof are in `docs/BLOCKERS.md`.

Pre-review notes (2026-12-21):
- What it protects and does not: `TERMINOLOGY_AND_BOUNDARIES.md` sections 3-5 and `THREAT_MODEL.md` section 4 (exclusions).
- How registration and login behave: `API_CONTRACTS.md` sections 2-4 (protocol v2, ADR 0013).
- Assumptions still needing proof: `BLOCKERS.md` B-01 (no hardware) and B-05 (prior art); `RISK_REGISTER.md` R-01, R-05, R-13 to R-17.
- Known gaps the reviewer should accept or reject: FR-14 (no protocol-level user presence/verification, R-17); user enumeration (R-15).

Sign-off: ______________  Date: ________

## Phase 2: Architecture and technical validation

| Output | Evidence | Checked |
|---|---|---|
| Standalone ML-DSA validation results | `phase2/VALIDATION_RESULTS.md`, `phase-1/.../experiments/results.md` | 2026-12-21 |
| Database and API technology validation | `phase2/VALIDATION_RESULTS.md` (SQLite and PostgreSQL 17) | 2026-12-21 |
| Vault encryption proof of concept | `phase2/vault.py`, superseded by `quantumkey/authenticator/vault.py` | 2026-12-21 |
| Draft `SigningBackend` interface | `phase2/signing_backend.py`, superseded by the `Signer` protocol (ADR 0005) | 2026-12-21 |
| Architecture decision records | `phase2/decisions/`, `docs/decisions/` | 2026-12-21 |
| Development-environment instructions | `phase2/DEVELOPMENT.md`, `Dockerfile`, `.github/workflows/ci.yml` | 2026-12-21 |

Gate: libraries work reproducibly on Windows and Linux (see the Linux result in `docs/evaluation/`), or limitations are documented in `docs/BLOCKERS.md`.

Pre-review notes (2026-12-21): the lockfile now covers every dependency, including Alembic, and CI and the Docker image install exactly the lockfile and run `pip check`. The Windows development environment used liboqs-python's Debug build of liboqs (constant-time warning, R-03).

Sign-off: ______________  Date: ________

## Phase 3: Protocol and backend foundation

| Output | Evidence | Checked |
|---|---|---|
| User, Credential, Challenge models | `quantumkey/server/models.py` | 2026-12-21 |
| Registration start/complete APIs | `quantumkey/server/app.py`, `tests/e2e` | 2026-12-21 |
| Login start/complete APIs | `quantumkey/server/app.py`, `tests/e2e` | 2026-12-21 |
| Expiring, single-use challenges | `RelyingParty._consume`, `tests/server/test_challenge_lifecycle.py` | 2026-12-21 |
| Versioned canonical message specification | `docs/decisions/0004-canonical-message.md`, `quantumkey/protocol/message.py` | 2026-12-21 |
| Migration and test infrastructure | `migrations/`, `tests/server/test_migrations.py`, `tests/helpers.py`, `.github/workflows/ci.yml` | 2026-12-21 |

Gate: expiry, replay, mismatch and concurrency tests pass on SQLite and PostgreSQL 17 (`scripts/run_server_tests_postgres.sh`).

Pre-review notes (2026-12-21): the whole suite, not only the server tests, passed on SQLite and on PostgreSQL 17.11 locally, and CI now runs the whole suite on both. Counts and run ids are in the final report of 2026-12-21 and in CI.

Sign-off: ______________  Date: ________
