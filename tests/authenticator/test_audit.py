"""Plan L4: a device verifies the account log on its own. The adversary is the
server: it may rewrite entries and recompute the whole hash chain, so only the
signatures and the rules can expose a forgery."""

import copy
import json

import pytest
from fastapi.testclient import TestClient

from quantumkey import crypto
from quantumkey.authenticator.audit import AuditError, verify_log
from quantumkey.protocol.account_log import GENESIS, encode_entry, entry_hash
from quantumkey.protocol.policy import RECOVERY_OPS, Policy
from quantumkey.server.app import create_app
from tests.helpers import RP_ID, FakeClock, database_url, new_cred, register
from tests.server.test_account_changes import enroll, revoke, session_for
from tests.server.test_delayed_changes import veto

DAY = 24 * 3600


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def client(tmp_path, clock):
    return TestClient(create_app(database_url(tmp_path), rp_id=RP_ID, clock=clock))


def history(client, clock):
    """A history with every kind: register, enroll, pending enroll + veto,
    pending revoke + apply, and an immediate revoke."""
    daily = register(client, "alice")
    backup, _ = enroll(
        client, "alice", daily,
        new=new_cred(policy=Policy(rp_id=RP_ID, allowed_ops=RECOVERY_OPS, delay_seconds=DAY)),
    )
    phone, _ = enroll(client, "alice", daily)
    tablet, _ = enroll(client, "alice", daily)
    _, response = enroll(client, "alice", backup)
    veto(client, "alice", daily, response.json()["change_id"])
    revoke(client, "alice", backup, phone.credential_id)
    revoke(client, "alice", daily, tablet.credential_id)
    clock.now += DAY
    headers = session_for(client, "alice", daily)
    log = client.get("/auth/log", headers=headers).json()
    listing = client.get("/auth/credentials", headers=headers).json()["credentials"]
    return log, listing, daily


def rechain(entries):
    """What a dishonest server would do: re-encode and re-hash every entry."""
    out, previous = [], GENESIS
    for seq, entry in enumerate(entries):
        entry = dict(entry, seq=seq, prev=previous)
        data = encode_entry(entry)
        previous = entry_hash(previous, data)
        out.append({"entry": data.decode(), "hash": previous})
    return out


def parsed(log):
    return [json.loads(item["entry"]) for item in log["entries"]]


def test_an_honest_history_verifies_and_matches_the_server(client, clock):
    log, listing, _ = history(client, clock)
    result = verify_log(log["entries"], RP_ID, server_credentials=listing)
    assert (result.head_seq, result.head_hash) == (log["head"]["seq"], log["head"]["hash"])
    assert {c["credential_id"]: c["status"] for c in listing} == result.statuses
    assert sorted(set(result.statuses.values())) == ["active", "cancelled", "revoked"]


def test_a_changed_byte_breaks_the_chain(client, clock):
    log, _, _ = history(client, clock)
    entries = copy.deepcopy(log["entries"])
    entries[2]["entry"] = entries[2]["entry"].replace('"status":"active"', '"status":"activ"', 1)
    with pytest.raises(AuditError, match="hash"):
        verify_log(entries, RP_ID)


def test_a_dropped_entry_is_detected_even_when_rechained(client, clock):
    log, _, _ = history(client, clock)
    entries = parsed(log)
    del entries[4]  # the veto disappears
    with pytest.raises(AuditError):
        verify_log(rechain(entries), RP_ID)


def test_a_device_the_server_invented_is_rejected(client, clock):
    log, _, daily = history(client, clock)
    entries = parsed(log)
    fake = new_cred()
    forged = copy.deepcopy(entries[2])  # an honest enroll, repurposed for the fake key
    forged["new"] = {
        "credential_id": fake.credential_id, "algorithm": fake.algorithm,
        "public_key": crypto.b64e(fake.public_key), "policy": crypto.b64e(fake.policy.canonical_bytes()),
    }
    entries.append(forged)
    with pytest.raises(AuditError, match="binding|signature"):
        verify_log(rechain(entries), RP_ID)


def test_a_signature_from_another_operation_is_rejected(client, clock):
    log, _, _ = history(client, clock)
    entries = parsed(log)
    enrolled = entries[2]
    # Reuse the daily device's genuine enroll signature as evidence for a revoke.
    forged = {
        "kind": "revoke", "time": enrolled["time"], "rp_id": RP_ID,
        "authorizer_id": enrolled["authorizer_id"], "target_id": enrolled["new"]["credential_id"],
        "status": "revoked", "signatures": enrolled["signatures"][:1],
    }
    entries.insert(3, forged)
    with pytest.raises(AuditError, match="operation"):
        verify_log(rechain(entries), RP_ID)


def test_an_early_apply_is_rejected(client, clock):
    log, _, _ = history(client, clock)
    entries = parsed(log)
    apply = next(e for e in entries if e["kind"] == "apply")
    apply["time"] = apply["time"] - 2 * DAY
    with pytest.raises(AuditError, match="early"):
        verify_log(rechain(entries), RP_ID)


def test_a_server_listing_that_disagrees_is_reported(client, clock):
    log, listing, _ = history(client, clock)
    listing = copy.deepcopy(listing) + [{"credential_id": "qk-hidden", "status": "active"}]
    with pytest.raises(AuditError, match="disagrees"):
        verify_log(log["entries"], RP_ID, server_credentials=listing)


def test_a_pinned_head_detects_rewritten_or_rolled_back_history(client, clock):
    log, _, _ = history(client, clock)
    pinned = (3, log["entries"][3]["hash"])
    assert verify_log(log["entries"], RP_ID, pinned=pinned).head_seq == log["head"]["seq"]
    rewritten = parsed(log)
    rewritten[3]["time"] += 1  # a different history, rechained by the server
    # Later signed changes committed to the original entry 3, so the rewrite
    # breaks their bindings; the pinned head would catch it otherwise.
    with pytest.raises(AuditError, match="rewritten|binding"):
        verify_log(rechain(rewritten), RP_ID, pinned=pinned)
    with pytest.raises(AuditError, match="rolled back"):
        verify_log(log["entries"][:3], RP_ID, pinned=pinned)


def test_a_log_for_another_relying_party_is_rejected(client, clock):
    log, _, _ = history(client, clock)
    with pytest.raises(AuditError, match="relying party"):
        verify_log(log["entries"], "evil.example")


# -- H4: signed changes commit to the history they were made on ------------------------


def test_a_signed_change_moved_elsewhere_in_the_log_is_detected(client, clock):
    log, _, _ = history(client, clock)
    entries = parsed(log)
    revoke_index = max(i for i, e in enumerate(entries) if e["kind"] == "revoke")
    moved = entries.pop(revoke_index)
    entries.insert(3, moved)  # rechained: hashes are consistent, positions are not
    with pytest.raises(AuditError, match="binding"):
        verify_log(rechain(entries), RP_ID)


def test_a_fork_that_hides_an_entry_is_provable_without_a_pinned_head(client, clock):
    from tests.helpers import register as register_device

    first = register_device(client, "carol")
    second, _ = enroll(client, "carol", first)
    third, _ = enroll(client, "carol", first)
    headers = session_for(client, "carol", first)
    honest = parsed(client.get("/auth/log", headers=headers).json())
    # The server shows another device a branch without the second enrollment
    # but keeps the third, which was signed on top of it.
    fork = [honest[0], honest[2]]
    with pytest.raises(AuditError, match="binding"):
        verify_log(rechain(fork), RP_ID)
    # The honest log verifies.
    assert verify_log(client.get("/auth/log", headers=headers).json()["entries"], RP_ID).head_seq == 2


def fabricated_account(tmp_path, clock):
    """What a dishonest server can build without any device: a fresh, fully
    valid history for "alice" whose only credential is a key it made itself."""
    # Its own SQLite file even when the suite runs on PostgreSQL: the shared test
    # database would otherwise be emptied under the honest server.
    url = "sqlite:///" + (tmp_path / "fabricated-rp.sqlite3").as_posix()
    other = TestClient(create_app(url, rp_id=RP_ID, clock=clock))
    fake = register(other, "alice")
    headers = session_for(other, "alice", fake)
    log = other.get("/auth/log", headers=headers).json()
    listing = other.get("/auth/credentials", headers=headers).json()["credentials"]
    return log, listing


def test_a_log_fabricated_from_the_first_entry_is_rejected(client, clock, tmp_path):
    daily = register(client, "alice")
    log, listing = fabricated_account(tmp_path, clock)
    with pytest.raises(AuditError, match="this device's credential"):
        verify_log(
            log["entries"], RP_ID, server_credentials=listing,
            anchor=(daily.credential_id, daily.public_key),
        )


def test_the_anchor_must_carry_the_devices_own_key(client, clock):
    daily = register(client, "alice")
    headers = session_for(client, "alice", daily)
    log = client.get("/auth/log", headers=headers).json()
    verify_log(log["entries"], RP_ID, anchor=(daily.credential_id, daily.public_key))
    with pytest.raises(AuditError, match="this device's credential"):
        verify_log(log["entries"], RP_ID, anchor=(daily.credential_id, new_cred().public_key))
