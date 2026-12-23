# Plan: bind the account-log head into every account-change signature

**Date:** 2026-11-13. **Branch:** `account-log`. **Status:** Done: every step is implemented and its acceptance check passes (ADR 0012). **Follows:** ADR 0011's open limit: a server can show different devices different histories that never meet.

## Idea

A device that signs `enroll`, `revoke`, `veto` or `migrate` also signs the hash of the account-log head it is acting on. The signature then pins the device's view of history. A server that forks the log must put each device's signed changes into a branch whose previous entry is exactly the head that device signed; when a device audits a log containing another device's signed change, a mismatch is a cryptographic proof of a fork.

## Protocol

- `history_binding(base, head) = SHA-256("history" 0x00 || head bytes (32) || base)`, where `base` is the existing binding (`migration_binding`, `revocation_binding`, `veto_binding`) and `head` the log head the server sent. The canonical message format is unchanged; `extra` becomes the history binding for these four operations.
- `*/start` for those operations returns `log_head` (hex). The server stores it with the challenge (Alembic 0008).
- `*/complete` verifies signatures over the stored head, then, under the account lock, requires the log head to still be that head; otherwise `stale_history` (409) and the client retries with a fresh challenge.
- The log entry's `prev` is that head, so the verifier checks each signed change against its own `prev`.

## Devices

- The signer (core and virtual token) takes `history_head` in the structured request: required for, and only for, the four operations.
- The CLI audits the log before a change and refuses to sign if `log_head` is not the head it just verified (`unverified history`). A credential that cannot log in (a recovery credential) cannot audit; it signs on the head the server sends, which other devices can still check later.

## Steps

| Step | Work | Accepted when |
|---|---|---|
| H1 | `history_binding` | Binding depends on head and base; distinct from the bare base |
| H2 | Signer and token accept `history_head` | Required for exactly the four operations |
| H3 | Server: `log_head` in start, stored with the challenge, checked under lock | A change after another change on a stale head gets 409; existing flows pass with the head |
| H4 | Verifier: signed changes must commit to their entry's `prev` | A rechained log that moves a signed change to another position fails |
| H5 | Client and CLI: pass the head; audit before changes; refuse unverified heads | CLI changes still work; a head that differs from the verified one is refused |
| H6 | Docs: ADR 0012, API contract, threat model, research notes | Docs match the code |
