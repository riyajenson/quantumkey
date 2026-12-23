# Plan: delayed changes with veto, quorum policies, and a formal model

**Date:** 2026-11-13. **Branch:** `account-safety`. **Status:** Done: every step below is implemented and its acceptance check passes. **Closes:** T-19 (one device removes the others), T-20 (stolen recovery vault), B-03 (no formal analysis).

## Goal

Make account changes safe against a single compromised device and against a stolen recovery vault, then prove the signature-binding properties of all operations in a formal model.

## Part A — Delayed changes with veto (closes T-20)

**Policy field `delay_seconds`** (integer, default 0). Present in the canonical JSON only when non-zero, so every existing policy keeps its exact bytes and hash. A present zero is non-canonical and rejected.

**Semantics.** When the signers of an `enroll` or `revoke` include a credential with `delay_seconds > 0`, the change does not take effect at once. The server records a *pending change* that takes effect at `now + max(delay of all signers)`. Until then:
- a pending enrollment adds the new credential with status `pending` (it cannot log in or sign changes);
- a pending revocation leaves the target active.

**Veto (operation 6).** Any active credential of the account whose policy allows `veto` cancels a pending change by signing a `veto` message with `extra = veto_binding(change_id)`. A veto needs one signature and no delay: cancelling is always safe. A vetoed enrollment's credential becomes `vetoed`.

**Applying.** Before every account read or change, the server applies changes whose time has come, under the account lock. A revocation that would leave no active credential at that moment fails (`failed`) instead of applying.

**Defaults.** The default policy allows `veto`. `cli enroll --recovery` gives the recovery credential a 72-hour delay (`--delay-hours`). The recovery story becomes: a thief with the backup and its PIN can only start changes, and any of the owner's devices vetoes them within 72 hours.

**Visibility.** `GET /auth/credentials` also returns pending changes; `cli devices` shows them; `cli veto <username> <change-id>` cancels one.

## Part B — Quorum policies (closes T-19)

**Policy field `quorum`** (integer, default 1; in the canonical JSON only when greater than 1).

**Semantics.** `enroll` and `revoke` accept co-signatures: other active credentials of the account sign the same operation over the same transaction, challenge and binding, each under its own credential id and policy. The server verifies every signature and every signer's policy. The change needs `min(max quorum over the signers, active credentials in the account)` distinct signers, the authorizer included. The cap keeps an account with fewer devices than its quorum usable; it can only shrink through changes that themselves met the quorum.

**Consequence.** If every login device has `quorum >= 2`, no single device can change the account. A lost device among two is replaced through the recovery credential, which acts alone but only after its delay, under veto.

**Protocol.** The canonical message is unchanged. Co-signers use the existing structured `enroll` and `revoke` requests, so the signer and the virtual token enforce their policies as before. Completion bodies gain an optional `cosignatures: [{credential_id, signature}]` (at most 7, distinct: with the authorizer that is 8 signers, and with ML-DSA-87 a full body stays under the 64 KiB request cap).

## Part C — Formal model (closes B-03)

Model the canonical message, the six operations and the bindings in Tamarin (fallback: ProVerif), with a Dolev-Yao network, honest and compromised devices, and server-side checks as rules. Lemmas:
1. **Operation separation:** a signature produced for one operation, relying party, transaction or target is never accepted for another.
2. **Login authentication:** injective agreement between the server's acceptance and the device's signature.
3. **Change authorization:** every accepted `enroll`/`revoke` was signed by its authorizer and by quorum many distinct account credentials, unless at least that many were compromised.
4. **Veto soundness:** an accepted veto was signed by an account credential for that exact change.
5. Sanity lemmas showing each honest flow is executable.

The model, how to run it and its results go in `docs/formal/`. Counting invariants (never zero active credentials) stay covered by the database tests, since Tamarin is weak at counting.

## Order of work and acceptance

Each step is test-first, runs the full suite before its commit, and runs the server tests on PostgreSQL when server or database code changes.

| Step | Work | Accepted when |
|---|---|---|
| A1 | Policy fields `delay_seconds`, `quorum`; canonical omission | Old policies hash identically; new fields round-trip; invalid values rejected |
| A2 | `veto` operation and `veto_binding`; signer and token support | Signer builds and policy-checks veto messages |
| A3 | `pending_changes` table (Alembic 0006), delayed enroll and revoke, applying due changes | Delayed changes wait, then apply; last-credential rule holds at apply time |
| A4 | Veto endpoints | A veto cancels; a late or foreign veto fails |
| A5 | Client and CLI (`veto`, pending in `devices`, `--recovery` delay) | Recovery story with veto works through the CLI |
| B1 | Co-signatures and quorum on enroll and revoke | A quorum-2 device alone is refused; with a co-signer it succeeds; duplicate or foreign co-signers fail |
| B2 | Client and CLI co-signing (`--cosign-vault`) | Two-device quorum revoke works through the CLI |
| C1 | Tamarin model and lemmas | All lemmas proved; sanity lemmas show the flows run |
| D | Docs: ADR 0010, API contract, threat model (T-19, T-20), research notes, README | Docs match the code |
