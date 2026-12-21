"""Canonical signed-message encoding (QuantumKey protocol v2, ADR 0013).

Layout: domain tag | operation (1 byte) | 7 fields, each a 4-byte big-endian
length followed by the bytes. Register and login keep the v1 tag and are
byte-identical to protocol v1. Account changes (migrate, enroll, revoke, veto)
bind the account-log head since ADR 0012, so they carry the v2 tag (ADR 0004:
a changed message gets a new tag). Parsing is strict: a wrong or mismatched
tag, unknown operation, truncated or trailing bytes, and oversized fields are
rejected.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, fields
from enum import IntEnum

DOMAIN_V1 = b"QuantumKey/v1\x00"
DOMAIN_V2 = b"QuantumKey/v2\x00"  # same length as DOMAIN_V1
DOMAIN = DOMAIN_V1  # the tag of register and login
MAX_FIELD_BYTES = 8192


class Operation(IntEnum):
    REGISTER = 1
    LOGIN = 2
    MIGRATE = 3
    ENROLL = 4  # an existing credential authorizes an additional one (ADR 0009)
    REVOKE = 5  # an existing credential revokes one of the account's credentials
    VETO = 6  # an existing credential cancels a pending (delayed) change


_V2_OPERATIONS = frozenset({Operation.MIGRATE, Operation.ENROLL, Operation.REVOKE, Operation.VETO})


def domain_for(operation: "Operation") -> bytes:
    """The domain tag a message for `operation` carries."""
    return DOMAIN_V2 if operation in _V2_OPERATIONS else DOMAIN_V1


class MessageError(ValueError):
    """Raised when a signed message cannot be encoded or parsed."""


@dataclass(frozen=True)
class SignedMessage:
    operation: Operation
    rp_id: bytes
    transaction_id: bytes
    challenge: bytes
    credential_id: bytes
    algorithm: bytes
    policy_hash: bytes
    extra: bytes = b""

    def encode(self) -> bytes:
        parts = [domain_for(self.operation), bytes([int(self.operation)])]
        for name in _FIELD_NAMES:
            value = getattr(self, name)
            if not isinstance(value, bytes):
                raise MessageError(f"{name} must be bytes")
            if len(value) > MAX_FIELD_BYTES:
                raise MessageError(f"{name} is too long")
            parts.append(struct.pack(">I", len(value)))
            parts.append(value)
        return b"".join(parts)

    @classmethod
    def decode(cls, data: bytes) -> "SignedMessage":
        tag = data[: len(DOMAIN_V1)]
        if tag not in (DOMAIN_V1, DOMAIN_V2):
            raise MessageError("wrong domain tag")
        pos = len(tag)
        if len(data) <= pos:
            raise MessageError("truncated message")
        try:
            operation = Operation(data[pos])
        except ValueError as exc:
            raise MessageError("unknown operation") from exc
        if tag != domain_for(operation):
            if tag == DOMAIN_V1:
                raise MessageError("v1 account-change messages are no longer accepted")
            raise MessageError("wrong domain tag for this operation")
        pos += 1
        values: dict[str, bytes] = {}
        for name in _FIELD_NAMES:
            if pos + 4 > len(data):
                raise MessageError("truncated message")
            (length,) = struct.unpack(">I", data[pos : pos + 4])
            pos += 4
            if length > MAX_FIELD_BYTES:
                raise MessageError(f"{name} is too long")
            if pos + length > len(data):
                raise MessageError("truncated message")
            values[name] = data[pos : pos + length]
            pos += length
        if pos != len(data):
            raise MessageError("trailing bytes")
        return cls(operation=operation, **values)


_FIELD_NAMES = tuple(f.name for f in fields(SignedMessage) if f.name != "operation")
