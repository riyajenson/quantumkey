"""Plan L1/L2: the hash-chained account log."""

from tests.helpers import credential_status

import hashlib
import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from quantumkey.protocol.account_log import GENESIS, encode_entry, entry_hash
from quantumkey.server.app import create_app
from quantumkey.server.models import AccountLogEntry
from tests.helpers import RP_ID, FakeClock, database_url, register


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def client(tmp_path, clock):
    return TestClient(create_app(database_url(tmp_path), rp_id=RP_ID, clock=clock))


def entries(client, username="alice"):
    with Session(client.app.state.rp.engine) as session:
        return session.scalars(
            select(AccountLogEntry).where(AccountLogEntry.username == username).order_by(AccountLogEntry.seq)
        ).all()


def test_encoding_is_canonical_and_the_hash_chains():
    data = encode_entry({"b": 1, "a": [2, "x"]})
    assert data == b'{"a":[2,"x"],"b":1}'
    assert GENESIS == "0" * 64
    assert entry_hash(GENESIS, data) == hashlib.sha256(bytes(32) + data).hexdigest()
    assert entry_hash("1" * 64, data) != entry_hash(GENESIS, data)


def test_appended_entries_link_to_their_predecessor(client):
    register(client, "alice")
    rp = client.app.state.rp
    for kind in ("first", "second"):
        with Session(rp.engine) as session, session.begin():
            rp._lock_account(session, "alice")
            rp._append_log(session, "alice", kind, {"note": kind})
    rows = entries(client)
    assert [r.seq for r in rows] == list(range(len(rows)))
    previous = GENESIS
    for row in rows:
        assert row.entry_hash == entry_hash(previous, row.entry.encode())
        previous = row.entry_hash


def test_concurrent_appends_to_one_account_stay_gap_free(client):
    register(client, "alice")
    rp = client.app.state.rp
    barrier = threading.Barrier(8)

    def append(i):
        barrier.wait()
        with Session(rp.engine) as session, session.begin():
            rp._lock_account(session, "alice")
            rp._append_log(session, "alice", "test", {"i": i})

    threads = [threading.Thread(target=append, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    rows = entries(client)
    assert [r.seq for r in rows] == list(range(len(rows)))
    assert len(rows) >= 8


# -- L2: every account change is logged with its evidence ------------------------------

import json  # noqa: E402

from quantumkey import crypto  # noqa: E402
from quantumkey.protocol.policy import RECOVERY_OPS, Policy  # noqa: E402
from tests.helpers import new_cred  # noqa: E402
from tests.server.test_account_changes import enroll, revoke  # noqa: E402
from tests.server.test_delayed_changes import veto  # noqa: E402

DAY = 24 * 3600


def log(client, username="alice"):
    return [json.loads(r.entry) for r in entries(client, username)]


def assert_evidence_verifies(entries_):
    """Every signature verifies under the key the log introduced for its signer."""
    keys = {}
    for entry in entries_:
        if "new" in entry:
            new = entry["new"]
            keys[new["credential_id"]] = (new["algorithm"], crypto.b64d(new["public_key"]))
        for evidence in entry.get("signatures", []):
            algorithm, public_key = keys[evidence["credential_id"]]
            assert crypto.verify(
                algorithm, public_key, crypto.b64d(evidence["message"]), crypto.b64d(evidence["signature"])
            ), (entry["kind"], evidence["credential_id"])


def test_registration_is_the_first_entry(client):
    cred = register(client, "alice")
    (entry,) = log(client)
    assert (entry["seq"], entry["prev"], entry["kind"], entry["rp_id"]) == (0, GENESIS, "register", RP_ID)
    assert entry["new"]["credential_id"] == cred.credential_id
    assert crypto.b64d(entry["new"]["public_key"]) == cred.public_key
    assert crypto.b64d(entry["new"]["policy"]) == cred.policy.canonical_bytes()
    assert [s["credential_id"] for s in entry["signatures"]] == [cred.credential_id]
    assert_evidence_verifies([entry])


def test_enrollment_logs_the_authorizer_and_the_new_keys_proof(client):
    first = register(client, "alice")
    second, _ = enroll(client, "alice", first)
    entry = log(client)[1]
    assert (entry["kind"], entry["status"], entry["authorizer_id"]) == ("enroll", "active", first.credential_id)
    assert [s["credential_id"] for s in entry["signatures"]] == [first.credential_id, second.credential_id]
    assert_evidence_verifies(log(client))


def test_revocation_veto_and_pending_changes_are_logged(client, clock):
    daily = register(client, "alice")
    backup, _ = enroll(
        client, "alice", daily,
        new=new_cred(policy=Policy(rp_id=RP_ID, allowed_ops=RECOVERY_OPS, delay_seconds=DAY)),
    )
    phone, _ = enroll(client, "alice", daily)
    pending_change = revoke(client, "alice", backup, phone.credential_id).json()["change_id"]
    thief, response = enroll(client, "alice", backup)
    veto(client, "alice", daily, response.json()["change_id"])
    clock.now += DAY
    credential_status(client, phone.credential_id)  # applies the due revocation
    kinds = [(e["kind"], e.get("status"), e.get("change_id")) for e in log(client)]
    assert kinds[:3] == [("register", None, None), ("enroll", "active", None), ("enroll", "active", None)]
    assert kinds[3] == ("revoke", "pending", pending_change)
    assert kinds[4][:2] == ("enroll", "pending")
    assert kinds[5] == ("veto", None, response.json()["change_id"])
    assert kinds[6] == ("apply", None, pending_change)
    assert len(kinds) == 7
    assert_evidence_verifies(log(client))


def test_immediate_revocation_and_failed_changes_are_logged(client, clock):
    daily = register(client, "alice")
    backup, _ = enroll(
        client, "alice", daily,
        new=new_cred(policy=Policy(rp_id=RP_ID, allowed_ops=RECOVERY_OPS, delay_seconds=DAY)),
    )
    change = revoke(client, "alice", backup, daily.credential_id).json()["change_id"]
    revoke(client, "alice", daily, backup.credential_id)  # the backup is gone first
    clock.now += DAY
    credential_status(client, daily.credential_id)
    kinds = [(e["kind"], e.get("status"), e.get("target_id"), e.get("change_id")) for e in log(client)]
    assert kinds[3] == ("revoke", "revoked", backup.credential_id, None)
    assert kinds[4] == ("fail", None, None, change)


def test_migration_is_logged(client):
    from quantumkey.protocol.message import Operation
    from tests.helpers import migrate_body, migration_signatures

    old = register(client, "alice")
    new = new_cred()
    started = client.post(
        "/auth/migrate/start", json={"username": "alice", "credential_id": old.credential_id}
    ).json()
    client.post("/auth/migrate/complete", json=migrate_body(started, new, *migration_signatures(started, old, new)))
    entry = log(client)[1]
    assert (entry["kind"], entry["authorizer_id"], entry["new"]["credential_id"]) == (
        "migrate", old.credential_id, new.credential_id,
    )
    assert_evidence_verifies(log(client))


def test_each_account_has_its_own_chain(client):
    register(client, "alice")
    register(client, "bob")
    assert [e["seq"] for e in log(client, "alice")] == [0]
    assert [e["seq"] for e in log(client, "bob")] == [0]


# -- L3: a session reads its account's log -------------------------------------------


def test_a_session_reads_its_accounts_log(client):
    from tests.server.test_account_changes import session_for

    first = register(client, "alice")
    second, _ = enroll(client, "alice", first)
    register(client, "bob")
    response = client.get("/auth/log", headers=session_for(client, "alice", first))
    assert response.status_code == 200
    body = response.json()
    stored = entries(client)
    assert body["entries"] == [{"entry": r.entry, "hash": r.entry_hash} for r in stored]
    assert body["head"] == {"seq": stored[-1].seq, "hash": stored[-1].entry_hash}


def test_reading_the_log_needs_a_session(client):
    register(client, "alice")
    response = client.get("/auth/log")
    assert (response.status_code, response.json()) == (401, {"error": "invalid_session"})
