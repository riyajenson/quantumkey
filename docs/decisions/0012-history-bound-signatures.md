# ADR 0012: Bind every account-change signature to the account-log head

**Status:** Accepted
**Date:** 2026-11-13

## Context

ADR 0011's log is tamper-evident to the devices that audit it, but a server could show different devices different histories that never meet.

## Decision

`enroll`, `revoke`, `veto` and `migrate` signatures cover the account-log head the change acts on: their binding is `history_binding(base, head) = SHA-256("history" 0x00 || head || base)`, where `base` is the earlier binding. `*/start` returns `log_head` and stores it with the challenge (Alembic 0008); `*/complete` verifies the signatures over that head and, under the account lock, refuses with `stale_history` (409) if the log has moved. The signer requires the head for exactly these four operations. The verifier checks every signed change against its entry's `prev`. The CLI audits the log before a change and refuses to sign if the server's head is not the one it just verified; a credential that cannot sign in (a recovery credential) signs on the server's head.

## Rationale

A signature that commits to its predecessor pins the signer's view of history. A server that hides or reorders an entry must still present later signed changes, and their bindings then fail: the omission is provable from signatures alone, even by a device that never audited before. A device that audits before signing never extends a history it has not verified.

## Consequences

Account changes race on the head: a change started before another one completes gets `stale_history` and is retried. Pending `apply` and `fail` entries move the head too. The binding does not make two devices' views meet if neither ever signs after the other's change; a witness that compares heads would. The formal model (`docs/formal/`) does not yet include the head.
