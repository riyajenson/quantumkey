"""ADR 0014: operational audit events. The relying party writes one JSON object
per security-relevant request to the `quantumkey.audit` logger: logins,
registrations, account changes, every refusal, and rate-limit and size-cap hits.
No event carries an invite, session token, signature, key or challenge."""

import json
import logging

import pytest
from fastapi.testclient import TestClient

from quantumkey import crypto
from quantumkey.server.app import create_app
from tests.helpers import (
    RP_ID,
    FakeClock,
    database_url,
    login_body,
    login_signature,
    new_cred,
    register,
)

CLIENT_IP = "203.0.113.7"


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def client(tmp_path, clock):
    app = create_app(database_url(tmp_path), rp_id=RP_ID, clock=clock)
    return TestClient(app, client=(CLIENT_IP, 50000))


@pytest.fixture
def events(caplog):
    caplog.set_level(logging.INFO, logger="quantumkey.audit")

    def read():
        return [json.loads(r.getMessage()) for r in caplog.records if r.name == "quantumkey.audit"]

    return read


def login(client, cred, signature=None):
    started = client.post("/auth/login/start", json={"username": "alice"}).json()
    signature = signature or login_signature(started, cred)
    return client.post("/auth/login/complete", json=login_body(started, cred, signature))


def test_a_login_is_recorded_with_its_account_and_client(client, events, clock):
    cred = register(client, "alice")
    assert login(client, cred).status_code == 200
    (event,) = [e for e in events() if e["event"] == "login"]
    assert event == {
        "event": "login", "time": clock.now, "client": CLIENT_IP,
        "username": "alice", "credential_id": cred.credential_id,
    }


def test_registration_is_recorded(client, events):
    cred = register(client, "alice")
    assert {"event": "register", "username": "alice", "credential_id": cred.credential_id}.items() <= [
        e for e in events() if e["event"] == "register"
    ][0].items()


def test_a_failed_login_is_recorded_with_its_route_and_code(client, events):
    cred = register(client, "alice")
    assert login(client, cred, signature=b"\0" * 3309).status_code == 401
    refused = [e for e in events() if e["event"] == "refused"]
    assert refused[-1] == {
        "event": "refused", "time": refused[-1]["time"], "client": CLIENT_IP,
        "route": "/auth/login/complete", "status": 401, "code": "invalid_signature",
    }


def test_an_unknown_user_and_a_malformed_body_are_recorded(client, events):
    client.post("/auth/login/start", json={"username": "nobody"})
    client.post("/auth/login/start", json={"username": "alice", "extra": 1})
    codes = [(e["route"], e["code"]) for e in events() if e["event"] == "refused"]
    assert codes == [
        ("/auth/login/start", "unknown_credential"),
        ("/auth/login/start", "invalid_request"),
    ]


def test_rate_limit_and_size_cap_hits_are_recorded(tmp_path, clock, events):
    app = create_app(database_url(tmp_path), rp_id=RP_ID, clock=clock, rate_limit=1)
    client = TestClient(app, client=(CLIENT_IP, 50000))
    client.post("/auth/login/start", json={"username": "nobody"})
    client.post("/auth/login/start", json={"username": "nobody"})
    assert [e for e in events() if e["event"] == "rate_limited"] == [
        {"event": "rate_limited", "time": clock.now, "client": CLIENT_IP, "route": "/auth/login/start"}
    ]
    clock.now += 61
    client.post("/auth/login/start", content=b"x" * (65 * 1024), headers={"content-type": "application/json"})
    assert [e["event"] for e in events()][-1] == "request_too_large"


def test_no_event_carries_a_secret(client, events):
    invite = client.app.state.rp.issue_invite("bob")
    cred = new_cred()
    from tests.helpers import message
    import hashlib
    from quantumkey.protocol.message import Operation

    started = client.post("/auth/register/start", json={"username": "bob", "invite": invite}).json()
    signature = crypto.sign(cred.algorithm, cred.private_key, message(
        Operation.REGISTER, started, cred, extra=hashlib.sha256(cred.public_key).digest()))
    client.post("/auth/register/complete", json={
        "transaction_id": started["transaction_id"], "credential_id": cred.credential_id,
        "public_key": crypto.b64e(cred.public_key), "policy": crypto.b64e(cred.policy.canonical_bytes()),
        "signature": crypto.b64e(signature),
    })
    started = client.post("/auth/login/start", json={"username": "bob"}).json()
    sig = login_signature(started, cred)
    token = client.post("/auth/login/complete", json=login_body(started, cred, sig)).json()["session_token"]
    client.post("/auth/logout", json={}, headers={"Authorization": f"Bearer {token}"})
    text = json.dumps(events())
    for secret in (invite, token, crypto.b64e(sig), crypto.b64e(signature), started["challenge"],
                   crypto.b64e(cred.public_key)):
        assert secret not in text
    assert [e["event"] for e in events()] == ["register", "login", "logout"]
