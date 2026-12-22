# QuantumKey Milestone Acceptance

**Status:** 2026-12-21, branch `account-log`. Phase numbering follows [`PHASES.md`](../PHASES.md) (8 phases). This file replaces the earlier `PHASE1_STATUS.md` tracker.

## Phase 1: Research, requirements, threat model. **Met with gaps**

Gate: *the team can explain what QuantumKey protects, what it does not, how registration and login behave, and which assumptions need experimental proof.*

- [x] Terminology and boundaries: `docs/TERMINOLOGY_AND_BOUNDARIES.md`
- [x] Requirements and non-goals: `docs/REQUIREMENTS.md`
- [x] Protocol and API contracts: `docs/API_CONTRACTS.md`
- [x] ML-DSA/liboqs feasibility: `docs/CRYPTO_FEASIBILITY.md`, `phase-1/02-crypto-hardware-riya/`
- [x] Vault and credential lifecycle: `docs/VAULT_SPECIFICATION.md`
- [x] Threat model and risk register: `docs/THREAT_MODEL.md`
- [x] Experiment plan: `docs/EXPERIMENT_PLAN.md`
- [x] Acceptance criteria: this file
- [x] Workstream folders 01, 03, 04 and 05 under `phase-1/` index the consolidated docs; risk register, test strategy and blockers added
- [ ] Formal guide sign-off (checklist ready: `docs/PHASE_1_3_SIGNOFF.md`)

## Phase 2: Architecture and technical validation. **Met with limitations**

- [x] Reproducible ML-DSA validation on Windows (`phase2/VALIDATION_RESULTS.md`)
- [x] FastAPI/SQLAlchemy/SQLite/PostgreSQL validation
- [x] Vault proof of concept
- [x] Draft signing-backend contract (superseded by the structured `Signer`, ADR 0005)
- [x] Architecture decision records (`phase2/decisions/`, `docs/decisions/`)
- [x] Non-Windows reproducibility and an optimized build: CI on Linux with liboqs in Release mode passes the suite and produced `docs/evaluation/bench-2026-11-10-linux.json` (2026-11-10)
- [x] Local Docker reproduction: the image builds behind Norton's TLS inspection and passes the suite on SQLite and PostgreSQL 17 (2026-11-10, `docs/BLOCKERS.md` B-04)

## Phase 3: Protocol and backend foundation. **Met**

Gate: challenge generation and consumption pass expiry, replay, mismatch and concurrency tests. All pass in `tests/server/test_challenge_lifecycle.py` on SQLite and PostgreSQL 17 (13 tests, including 8 concurrent completions with exactly one success). Alembic migration, its model-match test and the CI workflow are in place, and CI passed on PR #4 (run 42782171367, 2026-11-10).

## Phase 4: End-to-end authentication. **Met**

Gate: valid registration and login succeed repeatedly, and altered signatures, altered messages, expired or reused challenges and mismatched credentials consistently fail. Covered for all three variants by `tests/e2e/test_software_flow.py` and the server tests, and demonstrated live with the CLI.

## Phase 5: Secure authenticator vault. **Met**

Gate: no plaintext PIN or private key on disk, wrong PINs fail safely, modified ciphertext is detected. Met (vault tests). Also done: multiple credentials, PIN-checked deletion that overwrites the row (`cli delete`), PIN change and KDF-parameter upgrade (`cli change-pin`), opt-in unlocked sessions with a fixed lifetime and `lock()`, and vault format v3 with in-place migration from v2 (`tests/authenticator/`). Device identity: each vault and virtual token has a random id, sent at registration and migration and stored with the credential (self-reported, not attested; `tests/authenticator/test_device_identity.py`).

## Phase 6: Hardening, observability, reproducibility. **Met with limitations** (2026-12-21)

Done: benchmark harness, Windows Debug and Linux Release results, and a CI workflow that runs the tests on SQLite and PostgreSQL and the benchmark on every PR and on pushes to `main` and `account-log`. The Docker image builds and passes the suite locally (BLOCKERS B-04). Rate limiting, a request-size cap and purging of expired rows are in (R-10). Account *changes* are recorded in a hash-chained account log that devices verify (ADR 0011). That log is not operational audit logging.

Done on 2026-12-21:
- **Operational audit events.** Logins, registrations, account changes, every refusal, and rate-limit and size-cap hits, as JSON lines on the `quantumkey.audit` logger (ADR 0014, `tests/server/test_audit_events.py`).
- **Load tests.** `python -m quantumkey.loadtest`; E-12 results in `docs/evaluation/`.
- **E-11 on PostgreSQL.** Storage per account.
- **Lockfile-only installs.** The lockfile is complete (it was missing Alembic), and Docker and CI install exactly the lockfile with `pip check`. The base and PostgreSQL images are pinned by digest.
- **Whole suite on PostgreSQL in CI.**
- **Clean reproduction.** A `--no-cache` image build following only the README passed the whole suite on SQLite and on PostgreSQL 17 (405 tests at that commit). The benchmark ran in that container and reproduced the login wire bytes and key and signature sizes exactly.

Limitations:
- The clean reproduction ran in a fresh container on the development machine, not on a second physical machine.
- Benchmark timings are machine- and load-dependent and were not reproduced.
- Load tests ran only on the Windows development machine with one worker.

## Phase 7: Desktop GUI. **Met for a first version** (2026-12-21)

Gate: the GUI uses the same tested application services as the CLI and contains no duplicate vault or cryptographic implementation.

- `quantumkey/gui/` (PySide6 6.12.1, `python -m quantumkey.gui`): unlock and lock, register, log in, list the account's devices, audit the account log. It calls `AuthClient`, `SoftwareSigner` and `quantumkey/authenticator/services.py`, which the CLI now also uses for audit-and-pin and the device listing.
- No silent authorization: every signature goes through `ApprovingSigner`, which shows the operation, relying party and credential and signs only on approval; a declined registration leaves no credential (`tests/authenticator/test_services.py`).
- No duplicate implementation: a test parses the GUI's source and fails if it imports liboqs, Argon2, `cryptography`, `sqlite3`, `hashlib`, `hmac` or `secrets` (`tests/gui/window_cases.py`). The PIN check at unlock is `Vault.check_pin`, so the GUI never receives a key.
- Tested offscreen against a real uvicorn relying party, in its own process (`tests/gui/test_window.py`).
- Not done: enroll, revoke, veto and change-PIN screens (the CLI has them); usability and accessibility testing with users (widgets have accessible names and keyboard mnemonics, but nobody has evaluated them); packaging; background threads for network calls.

## Phase 8: Hardware migration. **Partially met in simulation**

Gate: software and hardware backends pass the same signing-contract tests, and the server authenticates without knowing which produced the signature. Met for the software signer, the Python **virtual token** (`tests/e2e/test_migration.py`), and, in host simulation, a **C firmware core** of the token (`firmware/token`). The C core passes the same 17 contract tests as the Python token in the Docker image: login, migration and account changes through the relying party for all three variants, every operation's reference message, policy enforcement, and identical refusals (`tests/firmware/test_token_contract.py`). Not met for real hardware (B-01): the MCU port is planned in `docs/hardware/MCU_PORT_PLAN.md`.

## Merge checklist (per `PHASES.md`)

Before merging into `main`: review the docs against the code (last reconciled 2026-12-21 on `account-log`), confirm no secrets are committed (`git log -p` contains no key bytes; `.gitignore` covers `*.sqlite3`), run `python -m pytest -q`, and get team approval.

### Merge checklist run (2026-12-22, `account-log` into `main`)

| Item | Result |
|---|---|
| Docs reviewed against the code | Done 2026-12-21/22: stale branch references, the audit-events overclaim, formal-model wording, the KDF default, the removed status route and the trackers reconciled |
| Requirements and assumptions current | Yes; open items are FR-14 (R-17), R-15, R-16, B-01 |
| Deliverables present | Phases 1-5 met; 6 met with limitations; 7 met for a first version; 8 met in simulation only |
| Security-sensitive behaviour reviewed | Reviewed by the author and covered by tests and the Tamarin model; **no independent review** |
| Tests pass | Local Windows: SQLite 597 passed / 17 skipped, PostgreSQL 17.11 597 passed / 17 skipped (the skips are the C-token half, which needs the Linux build). Docker image: 614 passed, none skipped. CI: see the final report |
| Failures and limitations documented | `docs/BLOCKERS.md`, `docs/RISK_REGISTER.md`, the "Not done" and limitation notes per phase |
| No secrets committed | No vault, `.env`, key or PEM files tracked or ever added on the branch; no private-key markers or invite tokens in `git log -p main..account-log`; `.gitignore` covers `*.sqlite3` and `.env`. The only committed secret keys are NIST's published ACVP test keys in `tests/data/acvp/` |
| Small, reviewable commits | Yes |
| Working tree clean | Yes |
| Merge shape | `main` is an ancestor of `account-log`: a fast-forward |
| Team approval of the phase gates | **Pending** (the owner's decision) |
