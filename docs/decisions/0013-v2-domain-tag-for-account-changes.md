# ADR 0013: A v2 domain tag for account-change messages

**Status:** Accepted
**Date:** 2026-12-21

## Context

ADR 0004 fixes the canonical message and says a change to it needs a new domain tag. ADR 0012 changed what account-change signatures cover: `migrate`, `enroll`, `revoke` and `veto` bind `history_binding(base, log_head)` in `extra` instead of `base` alone. The layout stayed the same and the tag stayed `QuantumKey/v1`, so a v1 `migrate` message (whose `extra` is a migration binding) and an ADR 0012 one (whose `extra` is a history binding) share a tag while meaning different things. Nothing currently confuses the two, because both are SHA-256 outputs over differently tagged inputs. But that is the kind of reliance on one field ADR 0004 meant to rule out.

## Decision

- `migrate`, `enroll`, `revoke` and `veto` messages start with `QuantumKey/v2` 0x00. The rest of the layout is unchanged from ADR 0004. `register` and `login` keep `QuantumKey/v1` 0x00 and are byte-identical to protocol v1, because their meaning did not change.
- The tag is a function of the operation (`domain_for` in `quantumkey/protocol/message.py`). The parser rejects any other pairing. A v1-tagged account change raises "v1 account-change messages are no longer accepted", and a v2-tagged register or login is a wrong domain tag.
- **v1 account-change messages are refused everywhere.** The relying party rebuilds every message itself, so a signature over v1 bytes fails verification (`invalid_signature`, 401). The signer never produces them. The log verifier rejects them as evidence.
- `protocol_version` (in `/health` and every started object) becomes 2.

## Rationale

Tagging only the operations whose meaning changed follows ADR 0004 without breaking login. Every login signature and every stored registration proof keeps its bytes. Refusing v1 account changes is safe because each signature covers a single-use challenge: nothing signed under v1 is ever needed again.

## Consequences

- A client built before this ADR can still register and log in, but its account changes fail with `invalid_signature`. It must be upgraded.
- An account log written by a build of `account-log` before this ADR holds v1 account-change evidence and no longer verifies. No such log exists outside test databases, which are recreated on every run.
- The Tamarin model (`docs/formal/`) abstracts the message as a tuple whose first element names the operation, so the tag change does not alter what it proves.
