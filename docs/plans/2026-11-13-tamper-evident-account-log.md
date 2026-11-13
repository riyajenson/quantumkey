# Plan: tamper-evident account log

**Date:** 2026-11-13. **Branch:** `account-log` (on `account-safety`). **Status:** Done: every step is implemented and its acceptance check passes. **Addresses:** the server is trusted to say which devices an account has; Phase 6 "audit events".

## Goal

Every account change is appended to a per-account, hash-chained log that carries the signed evidence the server verified. A device can download the log and verify it independently, so a dishonest or compromised server cannot add a device it has no device signature for, and cannot rewrite history without a device noticing at its next audit.

## Entry format

Each entry is canonical JSON (sorted keys, no whitespace) with:
- `seq` (0, 1, ...), `prev` (hex hash of entry `seq - 1`, 64 zeros for the first), `time`, `rp_id`, `kind`;
- `kind`-specific fields: `new` (`credential_id`, `algorithm`, `public_key`, `policy`) for `register`, `enroll`, `migrate`; `authorizer_id`, `target_id`, `change_id`, `status`;
- `signatures`: for every signer, `{credential_id, message, signature}`, where `message` is the canonical signed message the server verified.

`hash = SHA-256(prev_hash_bytes || entry_bytes)`. The API returns each entry's exact JSON text and hash, so clients hash the bytes they received.

Kinds: `register`, `enroll` (active or pending), `migrate`, `revoke` (immediate or pending), `veto`, and the unsigned `apply` / `fail` of a pending change.

## Client verification (`audit`)

Replay the log from the start, keeping each credential's key, policy and status:
1. **Chain:** every `prev` and `hash` matches; `seq` has no gaps.
2. **Signatures:** every signature verifies under the key the log introduced for that credential; every message decodes, and its operation, relying party, credential, policy hash and binding (new credential, revocation target or veto change) match the entry; all signatures of an entry share one transaction and challenge. New credentials carry their `register` proof of possession.
3. **Rules:** signers are active, distinct, and meet `min(largest quorum, active credentials)`; `apply` / `fail` refer to a pending change and are not early.
4. **Agreement:** the server's current credential list equals the replayed state.
5. **Consistency:** the device stores the last verified `(seq, hash)` per account in its vault; a later log must contain that same entry, or the audit reports that history was rewritten.

## Steps

| Step | Work | Accepted when |
|---|---|---|
| L1 | `account_log` table (Alembic 0007), append helper with hash chain | Entries chain; concurrent appends to one account stay gap-free |
| L2 | Log `register`, `enroll`, `migrate`, `revoke`, `veto`, `apply`, `fail` with evidence | Every change in the existing tests leaves the matching entry |
| L3 | `GET /auth/log` for a session | Returns the account's entries and head |
| L4 | `verify_log` in the client | Honest logs verify; tampered, reordered, truncated, forged-device and wrong-binding logs are rejected |
| L5 | `cli audit` with the pinned head | Detects a rewritten history between audits |
| L6 | Docs: ADR 0011, API contract, threat model, research notes | Docs match the code |

## Limits

The log detects tampering and forks a device has seen; it does not stop a server from showing different devices different histories that never meet (a gossip or transparency-log witness would). Binding the log head into every signature, so devices refuse to sign on a history they have not verified, is a follow-up.
