"""ADR 0013: account-change messages carry the QuantumKey/v2 domain tag; register
and login keep their v1 bytes; a v1-tagged account change is refused."""

import hashlib

import pytest

from quantumkey import crypto
from quantumkey.protocol.message import (
    DOMAIN_V1,
    DOMAIN_V2,
    MessageError,
    Operation,
    SignedMessage,
    domain_for,
)
from tests.helpers import message, new_cred, register, start_registration

FIELDS = (b"rp", b"tx", b"c" * 32, b"cred", b"ML-DSA-65", b"h" * 32, b"x")
ACCOUNT_CHANGES = (Operation.MIGRATE, Operation.ENROLL, Operation.REVOKE, Operation.VETO)


def test_register_and_login_keep_the_v1_tag():
    for operation in (Operation.REGISTER, Operation.LOGIN):
        assert domain_for(operation) == DOMAIN_V1 == b"QuantumKey/v1\x00"
        assert SignedMessage(operation, *FIELDS).encode().startswith(DOMAIN_V1)


def test_account_changes_use_the_v2_tag():
    for operation in ACCOUNT_CHANGES:
        assert domain_for(operation) == DOMAIN_V2 == b"QuantumKey/v2\x00"
        encoded = SignedMessage(operation, *FIELDS).encode()
        assert encoded.startswith(DOMAIN_V2)
        assert SignedMessage.decode(encoded).operation is operation


@pytest.mark.parametrize("operation", ACCOUNT_CHANGES)
def test_a_v1_tagged_account_change_is_refused(operation):
    v1 = DOMAIN_V1 + SignedMessage(operation, *FIELDS).encode()[len(DOMAIN_V2):]
    with pytest.raises(MessageError, match="v1"):
        SignedMessage.decode(v1)


def test_a_v2_tagged_login_is_refused():
    v2 = DOMAIN_V2 + SignedMessage(Operation.LOGIN, *FIELDS).encode()[len(DOMAIN_V1):]
    with pytest.raises(MessageError, match="domain"):
        SignedMessage.decode(v2)


def test_the_server_refuses_a_migration_signed_over_v1_bytes(tmp_path):
    from fastapi.testclient import TestClient

    from quantumkey.protocol.migration import history_binding, migration_binding
    from quantumkey.server.app import create_app
    from tests.helpers import RP_ID, database_url, migrate_body

    client = TestClient(create_app(database_url(tmp_path), rp_id=RP_ID))
    old = register(client, "alice")
    new = new_cred()
    started = client.post(
        "/auth/migrate/start", json={"username": "alice", "credential_id": old.credential_id}
    ).json()
    binding = history_binding(
        migration_binding(new.credential_id, new.algorithm, new.public_key, new.policy.digest()),
        started["log_head"],
    )
    v2 = message(Operation.MIGRATE, started, old, extra=binding)
    v1 = DOMAIN_V1 + v2[len(DOMAIN_V2):]  # what a pre-ADR-0013 signer produced
    old_sig = crypto.sign(old.algorithm, old.private_key, v1)
    new_sig = crypto.sign(
        new.algorithm, new.private_key,
        message(Operation.REGISTER, started, new, extra=hashlib.sha256(new.public_key).digest()),
    )
    response = client.post("/auth/migrate/complete", json=migrate_body(started, new, old_sig, new_sig))
    assert (response.status_code, response.json()) == (401, {"error": "invalid_signature"})
