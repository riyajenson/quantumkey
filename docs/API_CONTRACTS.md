# QuantumKey API and Protocol Contract (v2)

**Status:** Implemented in `quantumkey/server/app.py` and `quantumkey/server/service.py`, and tested. Protocol version 2 (ADR 0013): register and login messages are unchanged from v1; account changes carry a v2 domain tag. This is a custom protocol, not WebAuthn.

## 1. Encoding rules

- JSON over HTTP(S). Unknown fields are rejected (HTTP 422).
- Binary values are base64url **without padding**. Padded or otherwise non-canonical encodings are rejected (`invalid_encoding`, 422).
- Identifiers (username, credential id) are printable and at most 64 characters.
- Errors are `{"error": "<code>"}` with the HTTP status listed in section 5.

## 2. Canonical signed message

```
DOMAIN     = "QuantumKey/v1" 0x00 for register and login,
             "QuantumKey/v2" 0x00 for migrate, enroll, revoke and veto (ADR 0013)
operation  = 1 byte: 1 register | 2 login | 3 migrate | 4 enroll | 5 revoke | 6 veto
then 7 fields, each a 4-byte big-endian length + bytes, in this order:
  rp_id, transaction_id, challenge, credential_id, algorithm, policy_hash, extra
```

- `policy_hash` = SHA-256 of the credential's canonical policy JSON (sorted keys, no whitespace).
- `extra` depends on the operation:
  - **register:** SHA-256(public key). This is proof of possession bound to that key.
  - **login:** empty.
  - **migrate** and **enroll:** `migration_binding(new_credential_id, new_algorithm, new_public_key, new_policy_hash)`, a length-prefixed SHA-256 (`quantumkey/protocol/migration.py`). The operation byte keeps the two apart.
  - **revoke:** `revocation_binding(target_credential_id)`, a length-prefixed SHA-256 of the credential to revoke.
  - **veto:** `veto_binding(change_id)`, a SHA-256 over the tag `"veto" 0x00` and the length-prefixed id of the pending change to cancel.
  - For **migrate**, **enroll**, **revoke** and **veto**, `extra` is `history_binding(base, log_head) = SHA-256("history" 0x00 || log_head || base)`, where `base` is the binding above and `log_head` the account-log head returned by `*/start` (ADR 0012).
- Fields are capped at 8192 bytes. The parser rejects a wrong domain, a domain that does not match the operation (a v1-tagged account change is refused: ADR 0013), unknown operation, truncation and trailing bytes.
- The server **always rebuilds** this message from its own records and never accepts one from the client.
- ML-DSA's FIPS 204 context string is not used. Domain separation is inside the message (see `docs/decisions/0004-canonical-message.md`).

## 3. Endpoints

| Method | Route | Request | Response |
|---|---|---|---|
| GET | `/health` | — | `{status, protocol_version}` |
| POST | `/auth/register/start` | `{username, invite, algorithm?}` | started object (below) |
| POST | `/auth/register/complete` | `{transaction_id, credential_id, public_key, policy, signature, device_id?}` | 201 `{credential_id, status}` |
| POST | `/auth/login/start` | `{username, credential_id?}` | started object incl. `credential_id` |
| POST | `/auth/login/complete` | `{transaction_id, credential_id, signature}` | `{authenticated, session_token}` |
| GET | `/auth/session` | header `Authorization: Bearer <session_token>` | `{username, credential_id, expires_at}` |
| GET | `/auth/credentials` | bearer header | `{credentials: [{credential_id, status, algorithm, device_id, allowed_ops, created_at, replaced_by}], pending_changes: [{change_id, operation, authorizer_id, target_id, effective_at}]}` for the session's account |
| GET | `/auth/log` | bearer header | `{entries: [{entry, hash}], head: {seq, hash}}`: the account's hash-chained change log (ADR 0011) |
| POST | `/auth/logout` | `{}` and the bearer header | `{status: "logged_out"}` |
| POST | `/auth/migrate/start` | `{username, credential_id, algorithm?}` | started object incl. old `credential_id` |
| POST | `/auth/migrate/complete` | `{transaction_id, new_credential_id, new_public_key, new_policy, old_signature, new_signature, new_device_id?}` | `{credential_id, status}` |
| POST | `/auth/enroll/start` | `{username, credential_id, algorithm?}` (`credential_id` authorizes) | started object incl. the authorizer's `credential_id` |
| POST | `/auth/enroll/complete` | `{transaction_id, new_credential_id, new_public_key, new_policy, authorizer_signature, new_signature, new_device_id?, cosignatures?}` | `{credential_id, status: "active"}`, or `{credential_id, status: "pending", change_id, effective_at}` |
| POST | `/auth/revoke/start` | `{username, credential_id}` (`credential_id` authorizes) | started object incl. the authorizer's `credential_id` |
| POST | `/auth/revoke/complete` | `{transaction_id, target_credential_id, signature, cosignatures?}` | `{credential_id, status: "revoked"}`, or `{credential_id, status: "pending", change_id, effective_at}` |
| POST | `/auth/veto/start` | `{username, credential_id}` (`credential_id` vetoes) | started object incl. the vetoer's `credential_id` |
| POST | `/auth/veto/complete` | `{transaction_id, change_id, signature}` | `{change_id, status: "vetoed"}` |

There is no unauthenticated credential-status route (removed 2026-12-21, R-18): a session lists its own account's credentials with `GET /auth/credentials`, and the operator reads any credential with `python -m quantumkey.server.admin status <credential-id>`.

The started object is `{protocol_version, operation, rp_id, transaction_id, challenge, expires_at, algorithm[, credential_id]}`. Starts of `migrate`, `enroll`, `revoke` and `veto` also return `log_head`: the account-log head the change must be signed over.

## 4. Lifecycle rules

- A challenge is 32 random bytes with a 60 s TTL. It is bound to purpose, account, credential (login/migrate) and algorithm.
- A challenge is consumed by one conditional `UPDATE ... WHERE used_at IS NULL AND expires_at > now`, **before** signature checks. A failed attempt therefore burns it.
- Registration requires a single-use invite bound to the username, issued by the operator (`python -m quantumkey.server.admin invite <username>`, default lifetime 24 h). Invites are `qki-` followed by 32 random bytes in base64url (47 characters), so they never start with `-`; invites issued before this format stay valid until they expire, and the CLI accepts any invite as `--invite=<token>`. Only the token's SHA-256 is stored. `register/start` checks the invite before the username, so without a valid invite a taken name is indistinguishable from any other refusal. `register/complete` spends the invite in the same transaction that creates the account, after the signature verifies: a failed signature leaves the invite usable, and concurrent completions on one invite allow exactly one.
- `device_id` / `new_device_id` (optional, at most 64 characters) name the device that holds the new credential: the vault's or virtual token's random id. The server stores and reports it but cannot verify it: it is self-reported, not signed and not an attestation.
- A successful login opens a session for one hour. Only the token's SHA-256 is stored. A missing, malformed, unknown, expired or logged-out token is `invalid_session` (401). Migration ends the old credential's sessions; expired sessions are purged with the other expired rows.
- `login/start` without a `credential_id` picks the account's oldest active credential whose policy allows `login` and has not expired, so a recovery credential (policy `register`, `enroll`, `revoke`) is never chosen; with none, `unknown_credential`.
- A session can list the account's credentials (`GET /auth/credentials`) but cannot change the account.
- **Account log (ADR 0011).** Every account change appends an entry, in the same transaction, to the account's log: canonical JSON with `seq`, `prev`, `time`, `rp_id`, `kind` (`register`, `enroll`, `migrate`, `revoke`, `veto`, `apply`, `fail`), the change's fields (`new` credential with key and policy, `authorizer_id`, `target_id`, `status`, `change_id`, `effective_at`) and `signatures`: `{credential_id, message, signature}` for every signer, where `message` is the canonical signed message the server verified. `hash = SHA-256(prev_hash || entry bytes)`, starting from 64 zeros; `entry` is returned as the exact JSON text the hash covers.
- Registration only creates new accounts. An existing credential changes the account by signing: `migrate` replaces it, `enroll` adds another credential and keeps it (both verify the new key's `register` proof over the same transaction), and `revoke` revokes any active credential of the account, itself included. The authorizer's stored policy must allow the operation. Revocation locks the account row, rechecks that the authorizer is still active, refuses the account's last active credential, and ends the target's sessions (ADR 0009).
- **Quorum (ADR 0010).** `cosignatures` is a list of at most 7 `{credential_id, signature}`: other active credentials of the account, each signing the same operation, transaction, challenge and binding under its own credential. Signers must be distinct, belong to the account, and have the operation in their policy. The change needs `min(largest quorum among the signers, active credentials)` signers, else `quorum_not_met`.
- **Delay (ADR 0010).** If any signer's policy has `delay_seconds`, the change is pending until now plus the longest delay: an enrolled credential is `pending` until then, a revocation leaves its target active. Due changes are applied before every account read or change, rechecking that the authorizer is still active and that a revocation leaves an active credential; otherwise the change `failed` (an enrolled credential becomes `cancelled`).
- **Veto (ADR 0010).** Any active credential whose policy allows `veto` cancels a pending change of its account with one signature and no delay. A change that is unknown, of another account, already applied or already vetoed is `unknown_change`.
- A credential that would need a delay or co-signers cannot `migrate` (`policy_violation`); it uses `enroll` and `revoke`.
- Policies may carry `delay_seconds` (0 to 30 days) and `quorum` (1 to 8). They appear in the canonical JSON only when set, so policies without them keep their bytes and hash; an explicit default (`0`, `1`) is non-canonical and rejected.
- Migration verifies two signatures: the old credential over the `migrate` message, and the new key over a `register` proof with the same transaction. It then revokes the old credential and inserts the new one in one transaction.
- The server re-checks the stored policy's RP, allowed operations and expiry on login and migrate.
- Every POST under `/auth/` counts toward a limit of 60 per client IP per minute (the window starts at that IP's first request) and must send a `Content-Length` of at most 64 KB. Both checks run before the body is read. The counts are per server process and reset on restart; the client IP is the socket peer (X-Forwarded-For is not trusted).
- Expired challenges and expired or used invites are deleted at most once a minute when a challenge is issued, and by `python -m quantumkey.server.admin purge`.

## 5. Error codes

| Code | HTTP | Meaning |
|---|---|---|
| `invalid_challenge` | 400 | Unknown, expired, reused or wrong-purpose transaction |
| `credential_mismatch` | 400 | Credential differs from the one the challenge was issued for |
| `invalid_signature` | 401 | Verification failed |
| `invalid_session` | 401 | No live session for the bearer token |
| `policy_violation` | 403 | Stored policy forbids the operation or has expired, or a credential needing a delay or co-signers tried to migrate |
| `quorum_not_met` | 403 | Fewer distinct signers than the quorum requires |
| `unknown_change` | 404 | No pending change with that id in the vetoer's account |
| `invalid_invite` | 403 | Unknown, expired, used, or other-username invite (all identical) |
| `unknown_credential` | 404 | No active credential (also returned for an unknown user at login) |
| `user_exists` / `already_registered` | 409 | Account or credential id already exists |
| `last_credential` | 409 | The revocation would leave the account with no active credential |
| `stale_history` | 409 | The account log moved after the challenge was issued; start again |
| `length_required` | 411 | POST under `/auth/` without a `Content-Length` |
| `request_too_large` | 413 | Body larger than 64 KB |
| `invalid_encoding`, `invalid_identifier`, `invalid_public_key`, `invalid_policy`, `unsupported_algorithm` | 422 | Malformed input |
| `invalid_cosignature` | 422 | A co-signer repeats the authorizer or another co-signer |
| `rate_limited` | 429 | Over 60 POSTs under `/auth/` from this IP in the current minute; `Retry-After` gives the seconds to wait |

## 6. Open items

Rate limits shared across server processes; account recovery once every device and every recovery credential is lost; user-enumeration resistance at `/auth/login/start` (R-15); a protocol-level user-presence/verification flag (FR-14, R-17).

## 7. Operational audit events (ADR 0014)

The relying party writes one JSON object per security-relevant request to the Python logger `quantumkey.audit` (INFO): `register`, `login`, `logout`, `migrate`, `enroll`, `revoke`, `veto`, `refused` (with `route`, `status`, `code`), and the guard's `rate_limited`, `request_too_large` and `length_required`. Each carries `time` and `client` (socket peer IP) and never a token, invite, signature, key or challenge. To see them, configure a handler, for example `python -c "import logging; logging.basicConfig(level=logging.INFO)"` style setup in the process that runs `create_app`, or a uvicorn `--log-config` that attaches a handler to `quantumkey.audit`.
