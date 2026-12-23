# ADR 0011: A tamper-evident account log that devices verify

**Status:** Accepted
**Date:** 2026-11-13

## Context

Every earlier mechanism trusts the relying party's database to say which credentials an account has. A dishonest or compromised server could add a device of its own, hide a revocation, or present a history the owner never made, and no device would notice.

## Decision

The server appends every account change to a per-account, hash-chained log (`account_log`, Alembic 0007) in the same transaction as the change:

- Each entry is canonical JSON with `seq`, `prev`, `time`, `rp_id`, `kind` (`register`, `enroll`, `migrate`, `revoke`, `veto`, `apply`, `fail`), the change's fields, and `signatures`: for every signer the canonical message the server verified and the signature. New credentials carry their key, policy and `register` proof of possession.
- `hash = SHA-256(previous hash || entry bytes)`, starting from 64 zeros. `GET /auth/log` returns each entry's exact JSON text and hash.
- The device verifies the log itself (`quantumkey/authenticator/audit.py`, `cli audit`): the chain; every signature under the key an earlier verified entry introduced; that every signed message's operation, relying party, credential, policy hash and binding match the entry; the account rules (policies, quorum, delays, veto timing, the last-credential rule); and that the server's current credential list equals the replayed state.
- After a successful audit the device pins `(seq, hash)` in its vault. A later log must still contain that exact entry, or the audit reports a rewritten or rolled-back history.

## Rationale

Device signatures are the only evidence a server cannot produce, so the log is built around them: a forged enrollment would need an authorizer's `enroll` signature over the forged key, and reusing any genuine signature fails because the signed message pins its operation and binding. The server's own entries (`apply`, `fail`) carry no signature but are checked against time and the rules.

## Consequences

The log detects forgeries and any rewrite of history a device has already verified. It does not stop a server from showing different devices different histories that never meet: that needs devices to compare heads (a witness or gossip), or the log head bound into every signature so devices refuse to sign on a history they have not seen; both are follow-ups. Audits replay the whole log; checkpoints are future work.
