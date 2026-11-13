"""Encoding and hash chain of the tamper-evident account log (ADR 0011).

The server and the verifying client share these functions. An entry is
canonical JSON; its hash chains it to the previous entry:

    hash = SHA-256(previous_hash_bytes || entry_bytes)

with 64 zeros as the previous hash of the first entry.
"""

from __future__ import annotations

import hashlib
import json

GENESIS = "0" * 64


def encode_entry(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")


def entry_hash(previous: str, data: bytes) -> str:
    return hashlib.sha256(bytes.fromhex(previous) + data).hexdigest()
