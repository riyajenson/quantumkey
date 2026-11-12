"""Plan A3: account changes signed by a credential with a delay wait before they
take effect; the server applies them when due, rechecking every rule."""

import pytest
from fastapi.testclient import TestClient

from quantumkey.protocol.policy import RECOVERY_OPS, Policy
from quantumkey.server.app import create_app
from tests.helpers import RP_ID, FakeClock, database_url, migrate_body, migration_signatures, new_cred, register
from tests.server.test_account_changes import can_login, enroll, revoke, session_for, status

DAY = 24 * 3600


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def client(tmp_path, clock):
    return TestClient(create_app(database_url(tmp_path), rp_id=RP_ID, clock=clock))


def account_with_backup(client, username="alice"):
    """A daily device (no delay) and a recovery credential with a one-day delay,
    enrolled immediately because the daily device signed it."""
    daily = register(client, username)
    backup_policy = Policy(rp_id=RP_ID, allowed_ops=RECOVERY_OPS, delay_seconds=DAY)
    backup, response = enroll(client, username, daily, new=new_cred(policy=backup_policy))
    assert response.json()["status"] == "active"
    return daily, backup


def test_delayed_enrollment_waits_then_applies(client, clock):
    _, backup = account_with_backup(client)
    phone, response = enroll(client, "alice", backup)
    body = response.json()
    assert (body["credential_id"], body["status"], body["effective_at"]) == (
        phone.credential_id, "pending", clock.now + DAY
    )
    assert body["change_id"]
    assert status(client, phone) == "pending" and not can_login(client, "alice", phone)
    clock.now += DAY - 1
    assert status(client, phone) == "pending"
    clock.now += 1
    assert status(client, phone) == "active" and can_login(client, "alice", phone)


def test_delayed_revocation_waits_then_applies_and_ends_sessions(client, clock):
    daily, backup = account_with_backup(client)
    response = revoke(client, "alice", backup, daily.credential_id)
    assert response.json()["status"] == "pending"
    headers = session_for(client, "alice", daily)
    assert status(client, daily) == "active"
    clock.now += DAY
    assert status(client, daily) == "revoked"
    assert client.get("/auth/session", headers=headers).status_code == 401


def test_pending_change_fails_if_its_authorizer_is_revoked_first(client, clock):
    daily, backup = account_with_backup(client)
    phone, _ = enroll(client, "alice", daily)  # immediate: daily has no delay
    assert revoke(client, "alice", backup, daily.credential_id).json()["status"] == "pending"
    assert revoke(client, "alice", daily, backup.credential_id).json()["status"] == "revoked"
    clock.now += DAY
    assert status(client, daily) == "active" and status(client, phone) == "active"


def test_due_revocations_never_leave_the_account_empty(client, clock):
    daily, backup = account_with_backup(client)
    assert revoke(client, "alice", backup, daily.credential_id).json()["status"] == "pending"
    clock.now += 1
    assert revoke(client, "alice", backup, backup.credential_id).json()["status"] == "pending"
    clock.now += DAY
    assert [status(client, c) for c in (daily, backup)] == ["revoked", "active"]


def test_a_delayed_credential_cannot_migrate(client):
    delayed = register(client, "alice", new_cred(policy=Policy(rp_id=RP_ID, delay_seconds=DAY)))
    new = new_cred()
    started = client.post(
        "/auth/migrate/start", json={"username": "alice", "credential_id": delayed.credential_id}
    ).json()
    response = client.post(
        "/auth/migrate/complete", json=migrate_body(started, new, *migration_signatures(started, delayed, new))
    )
    assert (response.status_code, response.json()) == (403, {"error": "policy_violation"})
    assert status(client, delayed) == "active"


def test_a_session_sees_pending_changes(client, clock):
    daily, backup = account_with_backup(client)
    phone, response = enroll(client, "alice", backup)
    change_id = response.json()["change_id"]
    listed = client.get("/auth/credentials", headers=session_for(client, "alice", daily)).json()
    assert listed["pending_changes"] == [
        {
            "change_id": change_id,
            "operation": "enroll",
            "authorizer_id": backup.credential_id,
            "target_id": phone.credential_id,
            "effective_at": clock.now + DAY,
        }
    ]
    assert {c["credential_id"]: c["status"] for c in listed["credentials"]}[phone.credential_id] == "pending"
