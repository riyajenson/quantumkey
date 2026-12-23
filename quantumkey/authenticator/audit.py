"""Device-side verification of an account's hash-chained log (ADR 0011).

`verify_log` replays the log from its first entry and trusts nothing the server
says beyond the bytes it can check: the hash chain, every signature under the
key an earlier verified entry introduced, every signed message's fields, and
the account rules (policies, quorum, delays, the last-credential rule). It
raises AuditError on the first problem.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from quantumkey import crypto
from quantumkey.protocol.account_log import GENESIS, entry_hash
from quantumkey.protocol.message import MessageError, Operation, SignedMessage
from quantumkey.protocol.migration import (
    history_binding,
    migration_binding,
    revocation_binding,
    veto_binding,
)
from quantumkey.protocol.policy import Policy, PolicyError


class AuditError(Exception):
    """The log is not a valid history of the account."""


@dataclass
class _Credential:
    algorithm: str
    public_key: bytes
    policy: Policy
    status: str  # active | pending | revoked | cancelled


@dataclass
class AuditResult:
    head_seq: int
    head_hash: str
    statuses: dict[str, str] = field(default_factory=dict)
    pending_changes: list[str] = field(default_factory=list)


class _Replay:
    def __init__(self, rp_id: str) -> None:
        self.rp_id = rp_id
        self.credentials: dict[str, _Credential] = {}
        self.changes: dict[str, dict] = {}  # change_id -> pending-change record

    # -- checks ------------------------------------------------------------------

    def _active(self) -> int:
        return sum(c.status == "active" for c in self.credentials.values())

    def _decode(self, evidence: dict) -> tuple[SignedMessage, bytes, bytes]:
        try:
            raw = crypto.b64d(evidence["message"])
            return SignedMessage.decode(raw), raw, crypto.b64d(evidence["signature"])
        except (KeyError, TypeError, MessageError, crypto.CryptoError) as exc:
            raise AuditError("malformed evidence") from exc

    def _check_message(self, message: SignedMessage, operation: Operation, credential_id: str,
                       algorithm: str, policy: Policy, binding: bytes) -> None:
        if message.operation is not operation:
            raise AuditError(f"signature is for operation {message.operation.name.lower()}, not {operation.name.lower()}")
        if message.rp_id != self.rp_id.encode():
            raise AuditError("signature is for another relying party")
        if message.credential_id != credential_id.encode() or message.algorithm != algorithm.encode():
            raise AuditError("signature is for another credential")
        if message.policy_hash != policy.digest():
            raise AuditError("signature is for another policy")
        if message.extra != binding:
            raise AuditError("signature binding does not match the entry")

    def _signers(self, entry: dict, signatures: list, operation: Operation, binding: bytes,
                 needs_quorum: bool = True) -> tuple[int, bytes, bytes]:
        """Verify the account signers of an entry; return (largest delay,
        transaction, challenge)."""
        if not signatures:
            raise AuditError(f"{entry['kind']} without a signature")
        seen, quorum, delay, transaction = set(), 1, 0, None
        for evidence in signatures:
            credential_id = evidence.get("credential_id")
            credential = self.credentials.get(credential_id)
            if credential is None or credential.status != "active" or credential_id in seen:
                raise AuditError(f"signer {credential_id} is not a distinct active credential")
            seen.add(credential_id)
            message, raw, signature = self._decode(evidence)
            self._check_message(message, operation, credential_id, credential.algorithm,
                                credential.policy, binding)
            if not crypto.verify(credential.algorithm, credential.public_key, raw, signature):
                raise AuditError(f"signature of {credential_id} does not verify")
            try:
                credential.policy.check(operation, self.rp_id, entry["time"], 0)
            except PolicyError as exc:
                raise AuditError(f"{credential_id} may not {operation.name.lower()}: {exc}") from exc
            if transaction is None:
                transaction = (message.transaction_id, message.challenge)
            elif transaction != (message.transaction_id, message.challenge):
                raise AuditError("signers of one entry used different challenges")
            quorum = max(quorum, credential.policy.quorum)
            delay = max(delay, credential.policy.delay_seconds)
        if needs_quorum and len(seen) < min(quorum, self._active()):
            raise AuditError(f"{entry['kind']} has fewer signers than its quorum")
        return delay, *transaction

    def _new_credential(self, entry: dict, proof: dict, transaction: bytes | None,
                        challenge: bytes | None) -> tuple[str, _Credential]:
        try:
            new = entry["new"]
            credential_id, algorithm = new["credential_id"], new["algorithm"]
            public_key, policy_bytes = crypto.b64d(new["public_key"]), crypto.b64d(new["policy"])
            policy = Policy.from_bytes(policy_bytes)
        except (KeyError, TypeError, crypto.CryptoError, PolicyError) as exc:
            raise AuditError("malformed new credential") from exc
        if credential_id in self.credentials:
            raise AuditError(f"credential {credential_id} introduced twice")
        if proof.get("credential_id") != credential_id:
            raise AuditError("missing proof of possession")
        message, raw, signature = self._decode(proof)
        self._check_message(message, Operation.REGISTER, credential_id, algorithm, policy,
                            hashlib.sha256(public_key).digest())
        if transaction is not None and (message.transaction_id, message.challenge) != (transaction, challenge):
            raise AuditError("proof of possession is for another transaction")
        if not crypto.verify(algorithm, public_key, raw, signature):
            raise AuditError("proof of possession does not verify")
        return credential_id, _Credential(algorithm, public_key, policy, "active")

    def _binding_for_new(self, entry: dict) -> bytes:
        new = entry.get("new") or {}
        try:
            policy = Policy.from_bytes(crypto.b64d(new["policy"]))
            return history_binding(
                migration_binding(
                    new["credential_id"], new["algorithm"], crypto.b64d(new["public_key"]),
                    policy.digest(),
                ),
                entry["prev"],
            )
        except (KeyError, TypeError, crypto.CryptoError, PolicyError) as exc:
            raise AuditError("malformed new credential") from exc

    def _status(self, entry: dict, delay: int) -> None:
        expected = "pending" if delay else ("revoked" if entry["kind"] == "revoke" else "active")
        if entry.get("status") != expected:
            raise AuditError(f"{entry['kind']} status should be {expected}")
        if delay and entry.get("effective_at") != entry["time"] + delay:
            raise AuditError("pending change has the wrong effective time")
        if delay and (not entry.get("change_id") or entry["change_id"] in self.changes):
            raise AuditError("pending change needs a new change id")

    # -- entries -------------------------------------------------------------------

    def apply(self, seq: int, entry: dict) -> None:
        kind, signatures = entry.get("kind"), entry.get("signatures", [])
        if kind == "register":
            if seq != 0 or len(signatures) != 1:
                raise AuditError("registration must be the first entry, with one proof")
            credential_id, credential = self._new_credential(entry, signatures[0], None, None)
            self.credentials[credential_id] = credential
        elif kind in ("enroll", "migrate"):
            operation = Operation.ENROLL if kind == "enroll" else Operation.MIGRATE
            delay, transaction, challenge = self._signers(
                entry, signatures[:-1], operation, self._binding_for_new(entry)
            )
            if entry.get("authorizer_id") != signatures[0].get("credential_id"):
                raise AuditError("authorizer is not the first signer")
            if kind == "migrate" and (delay or len(signatures) != 2):
                raise AuditError("migration must be immediate and signed by one credential")
            self._status(entry, delay)
            credential_id, credential = self._new_credential(entry, signatures[-1], transaction, challenge)
            if kind == "migrate":
                self.credentials[entry["authorizer_id"]].status = "revoked"
            if delay:
                credential.status = "pending"
                self.changes[entry["change_id"]] = {
                    "operation": "enroll", "authorizer": entry["authorizer_id"],
                    "target": credential_id, "effective_at": entry["effective_at"],
                }
            self.credentials[credential_id] = credential
        elif kind == "revoke":
            target = entry.get("target_id")
            delay, _, _ = self._signers(
                entry, signatures, Operation.REVOKE,
                history_binding(revocation_binding(str(target)), entry["prev"]),
            )
            if entry.get("authorizer_id") != signatures[0].get("credential_id"):
                raise AuditError("authorizer is not the first signer")
            if self.credentials.get(target) is None or self.credentials[target].status != "active":
                raise AuditError(f"revocation target {target} is not active")
            if self._active() <= 1:
                raise AuditError("revocation would leave no active credential")
            self._status(entry, delay)
            if delay:
                self.changes[entry["change_id"]] = {
                    "operation": "revoke", "authorizer": entry["authorizer_id"],
                    "target": target, "effective_at": entry["effective_at"],
                }
            else:
                self.credentials[target].status = "revoked"
        elif kind == "veto":
            change = self.changes.get(entry.get("change_id"))
            if change is None:
                raise AuditError("veto of an unknown or finished change")
            self._signers(
                entry, signatures, Operation.VETO,
                history_binding(veto_binding(entry["change_id"]), entry["prev"]), needs_quorum=False,
            )
            if len(signatures) != 1:
                raise AuditError("a veto has exactly one signer")
            if entry["time"] >= change["effective_at"]:
                raise AuditError("veto after the change took effect")
            self._finish(entry["change_id"], applied=False)
        elif kind in ("apply", "fail"):
            change = self.changes.get(entry.get("change_id"))
            if change is None or signatures:
                raise AuditError(f"{kind} of an unknown or finished change")
            if entry["time"] < change["effective_at"]:
                raise AuditError(f"{kind} is early")
            if self._applicable(change) != (kind == "apply"):
                raise AuditError(f"{kind} contradicts the account rules")
            self._finish(entry["change_id"], applied=kind == "apply")
        else:
            raise AuditError(f"unknown entry kind {kind!r}")

    def _applicable(self, change: dict) -> bool:
        authorizer = self.credentials.get(change["authorizer"])
        target = self.credentials.get(change["target"])
        if authorizer is None or authorizer.status != "active" or target is None:
            return False
        if change["operation"] == "enroll":
            return target.status == "pending"
        return target.status == "active" and self._active() > 1

    def _finish(self, change_id: str, applied: bool) -> None:
        change = self.changes.pop(change_id)
        target = self.credentials[change["target"]]
        if change["operation"] == "enroll":
            target.status = "active" if applied else "cancelled"
        elif applied:
            target.status = "revoked"


def verify_log(
    entries: list[dict],
    rp_id: str,
    server_credentials: list[dict] | None = None,
    pinned: tuple[int, str] | None = None,
    anchor: tuple[str, bytes] | None = None,
) -> AuditResult:
    """Verify `entries` (each `{"entry": json text, "hash": hex}`) for `rp_id`.

    `server_credentials` (the server's current listing) must match the replayed
    statuses. `pinned` is a `(seq, hash)` this device verified before; the log
    must still contain exactly that entry. `anchor` is `(credential_id,
    public_key)` of the credential this device holds: it must be active in the
    replayed log with exactly that key. Without it, a server could present a
    history it built from the first entry with keys of its own.
    """
    if not entries:
        raise AuditError("empty log")
    replay, previous = _Replay(rp_id), GENESIS
    for seq, item in enumerate(entries):
        try:
            data = item["entry"].encode("utf-8")
            claimed = item["hash"]
            entry = json.loads(data)
        except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as exc:
            raise AuditError(f"malformed entry {seq}") from exc
        if entry_hash(previous, data) != claimed:
            raise AuditError(f"hash of entry {seq} does not match")
        if not isinstance(entry, dict) or entry.get("seq") != seq or entry.get("prev") != previous:
            raise AuditError(f"entry {seq} is out of order")
        if entry.get("rp_id") != rp_id:
            raise AuditError(f"entry {seq} is for another relying party")
        if not isinstance(entry.get("time"), (int, float)):
            raise AuditError(f"entry {seq} has no time")
        replay.apply(seq, entry)
        previous = claimed
    if pinned is not None:
        seq, digest = pinned
        if seq >= len(entries):
            raise AuditError("history was rolled back past the pinned entry")
        if entries[seq]["hash"] != digest:
            raise AuditError("history was rewritten since the pinned entry")
    if anchor is not None:
        own = replay.credentials.get(anchor[0])
        if own is None or own.public_key != anchor[1] or own.status != "active":
            raise AuditError("the log does not contain this device's credential as active")
    statuses = {cid: c.status for cid, c in replay.credentials.items()}
    if server_credentials is not None:
        listed = {c["credential_id"]: c["status"] for c in server_credentials}
        if listed != statuses:
            raise AuditError("the server's credential list disagrees with the log")
    return AuditResult(len(entries) - 1, previous, statuses, sorted(replay.changes))
