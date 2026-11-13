"""Plan L1/L2: the hash-chained account log."""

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
