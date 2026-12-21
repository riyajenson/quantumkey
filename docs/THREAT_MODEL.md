# QuantumKey Threat Model

**Status:** Phase 1 baseline, reconciled with the prototype on 2026-12-21. This is not a security audit.

## 1. Assets

ML-DSA private keys; the vault PIN and derived keys; public keys and credential-to-account bindings; challenges and transaction state; signing policies; session tokens; RP identity; token firmware (future).

## 2. Adversaries

Remote attacker without an account; network attacker; attacker with a copy of the vault or server database; malware running as the local user; a malicious host driving the token; an attacker attempting replay, race, downgrade or credential substitution; a physical attacker with a token (future); a supply-chain attacker (future).

## 3. Threats and status

| ID | Threat | Mitigation in the prototype | Evidence | Residual |
|---|---|---|---|---|
| T-01 | Challenge replay | Random 32-byte challenge, 60 s expiry, single use | `test_replayed_login_is_rejected`, `test_expired_challenge_is_rejected` | — |
| T-02 | Challenge race | Atomic conditional UPDATE before verification | `test_concurrent_completion_allows_exactly_one_success` | — (SQLite and PostgreSQL 17 in CI) |
| T-03 | RP confusion | `rp_id` in every signed message and in the policy; signer refuses other RPs | `test_signature_for_another_relying_party_is_rejected` | No origin binding to a browser |
| T-04 | Message ambiguity | Length-prefixed canonical encoding, domain tag, strict parser; account changes carry their own `QuantumKey/v2` tag (ADR 0013); operation, relying party, transaction and binding agreement modelled in Tamarin (verification pending) | protocol tests, fuzzing, `tests/protocol/test_domain_versions.py`, `docs/formal/` | The model treats the encoding as a tuple; the encoding itself is tested, not proved |
| T-05 | Credential substitution | Registration only for new accounts and only with an operator-issued, single-use invite bound to the username; additions only through migration or enrollment that an existing credential signs and its policy allows | migration and account-change tests, `tests/server/test_enrollment.py` | The invite is a bearer token: whoever holds it can enroll that name, so its delivery channel must be trusted |
| T-06 | Theft of a vault copy | Argon2id + AES-256-GCM per credential | vault tests | Offline PIN guessing; short PINs are weak |
| T-07 | Host compromise while unlocked | Token keeps keys out of the host process | token tests | Software signer offers no protection; token is only a process |
| T-08 | Signing-oracle abuse | **Structured-request signing**: the signer builds the message itself; the token rejects extra fields and has no raw-sign or export command | `test_token_has_no_export_or_raw_sign_command`, `test_token_enforces_policy_for_a_malicious_host` | A malicious host can still request a valid login for the policy's own RP |
| T-09 | Token parser exploit | Bounded frames (64 KiB), JSON object only, deep nesting rejected, unknown fields rejected, type checks | `test_token_survives_garbage_frames`, `tests/protocol/test_fuzz.py` | Random and mutation fuzzing only, not coverage-guided |
| T-10 | Malicious firmware | Out of scope (no hardware) | — | Open |
| T-11 | Side-channel leakage | liboqs implementation; Windows build warns that constant time is not guaranteed | `phase2/DEVELOPMENT.md` | Open |
| T-12 | Policy swap | Policy hash bound into signatures and vault AAD | `test_registration_rejects_swapped_policy`, `test_tampered_vault_policy_is_detected` | — |
| T-13 | Cross-operation replay | Operation byte in the message; migration needs a `migrate` signature | `test_signature_for_one_operation_is_useless_for_another` | — |
| T-14 | Algorithm downgrade | Algorithm in the signed message; the server fixes it at start | message tests | — |
| T-15 | Session token theft | Server-side sessions: only the token's SHA-256 is stored, one-hour expiry, logout, and migration ends the old credential's sessions | `tests/server/test_account_sessions.py` | A stolen token works until it expires or is logged out; no binding to the client (TLS assumed) |
| T-16 | User enumeration | Not addressed (`/auth/login/start` returns 404 for unknown users); the unauthenticated credential-status route was removed (R-18) | `test_credential_status_is_not_served_without_a_session` | Open (R-15) |
| T-17 | Resource exhaustion through challenge flooding | Per-IP rate limit, body-size cap, purge of expired rows | `tests/server/test_limits.py` | Per process; a distributed source is not limited |
| T-18 | Device impersonation | Device id recorded per credential for the user's and operator's information only; no decision depends on it | `test_device_identity.py` | Self-reported: any client can claim any id. Attestation would need a device key, as on a hardware token |
| T-19 | One enrolled device removes the others | Enroll and revoke are signed, policy-checked operations; `quorum` policies require several distinct devices (ADR 0010); modelled for quorum 2 (`revoke_needs_both_signers`, verification pending) | `tests/server/test_quorum.py`, `docs/formal/` | Only devices with `quorum >= 2` are constrained: any quorum-1 device can still act alone |
| T-20 | Stolen recovery vault | The recovery credential cannot log in or migrate (tested; modelled as `recovery_never_logs_in`, verification pending); its changes wait 72 hours by default, during which any device can veto them (ADR 0010) | `tests/server/test_delayed_changes.py`, `test_the_owner_vetoes_a_stolen_backup` | If no device checks the account during the delay, the thief's changes apply |
| T-21 | Dishonest or compromised relying party adds a device or rewrites the account's history | Hash-chained account log with the device signatures the server verified; devices replay and verify it, require their own credential and key to be active in it (so a history the server built from the first entry is rejected), pin the verified head, audit before every change, and sign the head they act on, so hiding or reordering an entry breaks later signatures (ADR 0011, ADR 0012) | `tests/authenticator/test_audit.py` (incl. `test_a_log_fabricated_from_the_first_entry_is_rejected`), `test_audit_refuses_a_log_the_server_fabricated`, `test_account_changes_audit_first_and_pin_the_head` | Two devices' views can still differ if neither ever signs after the other's change; a recovery credential cannot audit before it signs |

## 4. Explicit exclusions

Physical, fault-injection and side-channel attacks; compromised liboqs or Python runtime; denial of service beyond the per-IP limits of T-17; TLS configuration.

## 5. Risk register (top items)

1. **The software signer gives no host-compromise protection.** Mitigation: a real token (Phase 8).
2. **First registration.** Mitigated: registration requires a single-use invite bound to the username (R-02). Residual: the invite is a bearer token. Invite guesses count toward the per-IP limit on `/auth/` POSTs, but there is no limit across IPs (guessing is impractical against 256 random bits).
3. **Timing-safety warning in the Windows build.** Mitigation: the Linux GCC Release build in CI shows no warning; that build is not verified constant time.
4. **Formal analysis covers signature binding only, and is pending verification.** The Tamarin model (`docs/formal/`) states agreement for login, enroll, revoke (quorum 2) and veto; its prover output is not yet committed. Time, counting and the real byte encoding are covered by tests.
