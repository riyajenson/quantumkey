"""Plan B1: quorum policies. Enroll and revoke need min(max quorum of the signers,
active credentials) distinct signers from the account; co-signers sign the same
operation under their own credential."""

import pytest
from fastapi.testclient import TestClient

from quantumkey import crypto
from quantumkey.protocol.message import Operation
from quantumkey.protocol.migration import history_binding, migration_binding, revocation_binding
from quantumkey.protocol.policy import RECOVERY_OPS, Policy
from quantumkey.server.app import create_app
from tests.helpers import (
    RP_ID, FakeClock, database_url, message, migrate_body, migration_signatures, new_cred, register,
)
from tests.server.test_account_changes import enroll_body, status

DAY = 24 * 3600


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def client(tmp_path, clock):
    return TestClient(create_app(database_url(tmp_path), rp_id=RP_ID, clock=clock))


def quorum_cred(quorum=2, **kwargs):
    return new_cred(policy=Policy(rp_id=RP_ID, quorum=quorum, **kwargs))


def sign(cred, operation, started, extra):
    return crypto.b64e(crypto.sign(cred.algorithm, cred.private_key, message(operation, started, cred, extra=extra)))


def enroll_with(client, username, authorizer, cosigners=(), new=None):
    new = new or quorum_cred()
    started = client.post(
        "/auth/enroll/start", json={"username": username, "credential_id": authorizer.credential_id}
    ).json()
    binding = history_binding(
        migration_binding(new.credential_id, new.algorithm, new.public_key, new.policy.digest()),
        started["log_head"],
    )
    _, new_sig = migration_signatures(started, authorizer, new, Operation.ENROLL)
    body = enroll_body(started, new, crypto.b64d(sign(authorizer, Operation.ENROLL, started, binding)), new_sig)
    body["cosignatures"] = [
        {"credential_id": c.credential_id, "signature": sign(c, Operation.ENROLL, started, binding)}
        for c in cosigners
    ]
    return new, client.post("/auth/enroll/complete", json=body)


def revoke_with(client, username, authorizer, target_id, cosigners=(), cosigned_target=None):
    started = client.post(
        "/auth/revoke/start", json={"username": username, "credential_id": authorizer.credential_id}
    ).json()
    binding = history_binding(revocation_binding(target_id), started["log_head"])
    cobinding = history_binding(revocation_binding(cosigned_target or target_id), started["log_head"])
    return client.post(
        "/auth/revoke/complete",
        json={
            "transaction_id": started["transaction_id"],
            "target_credential_id": target_id,
            "signature": sign(authorizer, Operation.REVOKE, started, binding),
            "cosignatures": [
                {"credential_id": c.credential_id, "signature": sign(c, Operation.REVOKE, started, cobinding)}
                for c in cosigners
            ],
        },
    )


def three_devices(client, username="alice"):
    """Three quorum-2 devices. The second is enrolled alone (one active
    credential caps the quorum at 1); the third needs a co-signer."""
    first = register(client, username, quorum_cred())
    second, response = enroll_with(client, username, first)
    assert response.status_code == 200, response.text
    third, response = enroll_with(client, username, first, cosigners=[second])
    assert response.status_code == 200, response.text
    return first, second, third


def test_a_lone_quorum_two_device_is_refused(client):
    first, second, third = three_devices(client)
    response = revoke_with(client, "alice", first, third.credential_id)
    assert (response.status_code, response.json()) == (403, {"error": "quorum_not_met"})
    _, response = enroll_with(client, "alice", first)
    assert response.status_code == 403
    assert status(client, third) == "active"


def test_two_devices_together_meet_the_quorum(client):
    first, second, third = three_devices(client)
    response = revoke_with(client, "alice", first, third.credential_id, cosigners=[second])
    assert (response.status_code, response.json()["status"]) == (200, "revoked")
    assert status(client, third) == "revoked"


def test_the_quorum_is_capped_at_the_active_credentials(client):
    first = register(client, "alice", quorum_cred(quorum=3))
    second, response = enroll_with(client, "alice", first, new=quorum_cred(quorum=3))
    assert response.status_code == 200  # one active credential: one signer is enough
    third, response = enroll_with(client, "alice", first, cosigners=[second], new=quorum_cred(quorum=3))
    assert response.status_code == 200  # two active: both are enough
    response = revoke_with(client, "alice", first, third.credential_id, cosigners=[second])
    assert response.status_code == 403  # three active now: three are needed


def test_the_strictest_signer_sets_the_quorum(client):
    first = register(client, "alice")  # quorum 1
    second, _ = enroll_with(client, "alice", first, new=quorum_cred(quorum=2))
    third, _ = enroll_with(client, "alice", first, new=new_cred())
    response = revoke_with(client, "alice", first, third.credential_id, cosigners=[])
    assert response.status_code == 200  # first alone: quorum 1
    response = revoke_with(client, "alice", second, first.credential_id)
    assert (response.status_code, response.json()) == (403, {"error": "quorum_not_met"})


def test_a_co_signer_cannot_be_counted_twice(client):
    first, second, third = three_devices(client)
    response = revoke_with(client, "alice", first, third.credential_id, cosigners=[first])
    assert (response.status_code, response.json()) == (422, {"error": "invalid_cosignature"})
    response = revoke_with(client, "alice", first, third.credential_id, cosigners=[second, second])
    assert (response.status_code, response.json()) == (422, {"error": "invalid_cosignature"})


def test_another_accounts_co_signer_does_not_count(client):
    first, second, third = three_devices(client, "alice")
    bob = register(client, "bob")
    response = revoke_with(client, "alice", first, third.credential_id, cosigners=[bob])
    assert response.status_code == 404
    assert status(client, third) == "active"


def test_a_co_signature_must_cover_the_same_target(client):
    first, second, third = three_devices(client)
    response = revoke_with(
        client, "alice", first, third.credential_id, cosigners=[second], cosigned_target=first.credential_id
    )
    assert (response.status_code, response.json()) == (401, {"error": "invalid_signature"})


def test_a_co_signer_needs_the_operation_in_its_policy(client):
    first = register(client, "alice", quorum_cred())
    limited, _ = enroll_with(
        client, "alice", first, new=new_cred(policy=Policy(rp_id=RP_ID, allowed_ops=("register", "login")))
    )
    _, response = enroll_with(client, "alice", first, cosigners=[limited])
    assert (response.status_code, response.json()) == (403, {"error": "policy_violation"})
    response = revoke_with(client, "alice", first, limited.credential_id, cosigners=[limited])
    assert response.status_code == 403


def test_a_delayed_co_signer_delays_the_change(client, clock):
    first = register(client, "alice", quorum_cred())
    backup, _ = enroll_with(
        client, "alice", first,
        new=new_cred(policy=Policy(rp_id=RP_ID, allowed_ops=RECOVERY_OPS, delay_seconds=DAY)),
    )
    phone, response = enroll_with(client, "alice", first, cosigners=[backup])
    assert (response.json()["status"], response.json()["effective_at"]) == ("pending", clock.now + DAY)


def test_a_credential_that_needs_co_signers_cannot_migrate(client):
    first, second, third = three_devices(client)
    new = new_cred()
    started = client.post(
        "/auth/migrate/start", json={"username": "alice", "credential_id": first.credential_id}
    ).json()
    response = client.post(
        "/auth/migrate/complete", json=migrate_body(started, new, *migration_signatures(started, first, new))
    )
    assert (response.status_code, response.json()) == (403, {"error": "policy_violation"})


def test_at_most_seven_co_signatures(client):
    first, second, third = three_devices(client)
    started = client.post(
        "/auth/revoke/start", json={"username": "alice", "credential_id": first.credential_id}
    ).json()
    body = {
        "transaction_id": started["transaction_id"],
        "target_credential_id": third.credential_id,
        "signature": "AA",
        "cosignatures": [{"credential_id": f"c{i}", "signature": "AA"} for i in range(8)],
    }
    assert client.post("/auth/revoke/complete", json=body).status_code == 422
