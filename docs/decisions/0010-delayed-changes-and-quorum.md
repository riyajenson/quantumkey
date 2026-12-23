# ADR 0010: Delayed changes with veto, and quorum policies

**Status:** Accepted
**Date:** 2026-11-13

## Context

ADR 0009 left two weaknesses. Enrolled devices are peers, so any one allowed to revoke can remove the others (T-19). A stolen recovery vault with its PIN can enroll the thief's device and revoke the owner's at once (T-20).

## Decision

Two new policy fields, written into the canonical policy only when set (so every existing policy keeps its exact bytes and hash):

- **`delay_seconds`** (0 to 30 days). An enroll or revoke whose signers include a credential with a delay becomes a *pending change* that takes effect after the longest signer delay. A pending enrollment's credential is `pending`; a pending revocation leaves its target active. Before every account read or change the server applies due changes under the account lock and checks every rule again: the authorizer must still be active, and a revocation that would leave no active credential fails.
- **`quorum`** (1 to 8). Enroll and revoke accept up to 7 co-signatures from other active credentials of the account, each over the same operation, transaction, challenge and binding under its own credential. The change needs `min(largest quorum among the signers, active credentials)` distinct signers.

A new signed operation, **`veto`** (operation 6, `veto_binding(change_id)`, domain-tagged), lets any active credential whose policy allows it cancel a pending change: one signature, no delay. A credential that would need a delay or co-signers cannot `migrate`, since migration takes effect at once and takes no co-signatures; it uses enroll and revoke instead. `cli enroll --recovery` gives recovery credentials a 72-hour delay by default.

## Rationale

A recovery credential is only useful when every other device is lost, which is exactly when nobody objects, so a delay costs the honest owner little and gives every remaining device time to veto a thief. Quorum turns "the weakest device bounds the account" into "k devices together bound it" without threshold cryptography, which ML-DSA lacks: the server simply counts independent ML-DSA signatures over the same canonical message. Capping the quorum at the number of active credentials keeps small accounts usable; the count only shrinks through changes that themselves met the quorum.

## Consequences

Delays and quorums are enforced by the relying party, not by signers, which cannot see the account. A quorum only helps if every login-capable credential has it: any quorum-1 device can still act alone. A veto needs no quorum, so a compromised device can cancel the owner's delayed changes, but it cannot make any change itself. The signature-binding properties are proved in `docs/formal/` (ADR addendum: plan C1); timing and counting are covered by tests.
