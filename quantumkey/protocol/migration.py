"""Bindings an existing credential signs to authorize an account change: a new
credential (migrate, enroll) or a revocation."""

from __future__ import annotations

import hashlib
import struct


def migration_binding(
    credential_id: str, algorithm: str, public_key: bytes, policy_hash: bytes
) -> bytes:
    """Length-prefixed SHA-256 over the new credential's identity and key."""
    digest = hashlib.sha256()
    for part in (credential_id.encode(), algorithm.encode(), public_key, policy_hash):
        digest.update(struct.pack(">I", len(part)))
        digest.update(part)
    return digest.digest()


def revocation_binding(target_credential_id: str) -> bytes:
    """Length-prefixed SHA-256 of the credential to revoke."""
    target = target_credential_id.encode()
    return hashlib.sha256(struct.pack(">I", len(target)) + target).digest()


def veto_binding(change_id: str) -> bytes:
    """Domain-tagged, length-prefixed SHA-256 of the pending change to cancel.
    The tag keeps it distinct from revocation_binding of an equal string."""
    change = change_id.encode()
    return hashlib.sha256(b"veto\x00" + struct.pack(">I", len(change)) + change).digest()


def history_binding(base: bytes, head: str) -> bytes:
    """Bind an account-change binding to the account-log head it acts on
    (plan H1): SHA-256 over a tag, the 32-byte head and the base binding."""
    head_bytes = bytes.fromhex(head)
    if len(head_bytes) != 32:
        raise ValueError("a log head is 32 bytes")
    return hashlib.sha256(b"history\x00" + head_bytes + base).digest()
