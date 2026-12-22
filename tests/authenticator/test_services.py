"""Phase 7: the application services the CLI and the GUI share."""

import pytest
from fastapi.testclient import TestClient

from quantumkey.authenticator import services
from quantumkey.authenticator.client import AuthClient
from quantumkey.authenticator.software import SoftwareSigner
from quantumkey.authenticator.vault import KdfParams
from quantumkey.protocol.message import Operation
from quantumkey.server.app import create_app
from tests.helpers import RP_ID, database_url

FAST = KdfParams(time_cost=1, memory_kib=8192, parallelism=1)


@pytest.fixture
def http(tmp_path):
    return TestClient(create_app(database_url(tmp_path), rp_id=RP_ID))


def registered(http, tmp_path, approve=lambda *_: True):
    signer = services.ApprovingSigner(SoftwareSigner(tmp_path / "v.sqlite3", "1111", kdf=FAST), approve)
    client = AuthClient(http, RP_ID)
    client.register("alice", signer, invite=http.app.state.rp.issue_invite("alice"))
    return client, signer


def test_every_signature_is_shown_to_the_approver_first(http, tmp_path):
    seen = []
    client, signer = registered(http, tmp_path, approve=lambda cid, req: seen.append(req.operation) or True)
    client.login("alice", signer)
    assert seen == [Operation.REGISTER, Operation.LOGIN]


def test_a_declined_signature_is_not_made(http, tmp_path):
    client, signer = registered(http, tmp_path)
    signer._approve = lambda *_: False
    with pytest.raises(services.SigningDeclined):
        client.login("alice", signer)


def test_a_declined_registration_leaves_no_credential(http, tmp_path):
    signer = services.ApprovingSigner(
        SoftwareSigner(tmp_path / "v.sqlite3", "1111", kdf=FAST), lambda *_: False
    )
    with pytest.raises(services.SigningDeclined):
        AuthClient(http, RP_ID).register("alice", signer, invite=http.app.state.rp.issue_invite("alice"))
    assert signer.vault.list_credentials() == []


def test_verify_account_pins_the_head_and_list_devices_reads_the_account(http, tmp_path):
    client, signer = registered(http, tmp_path)
    result = services.verify_account(client, signer, RP_ID, "alice")
    assert signer.vault.get_meta(f"log-head:{RP_ID}:alice") == f"{result.head_seq}:{result.head_hash}"
    devices = services.list_devices(client, signer, "alice")
    assert [c["status"] for c in devices.credentials] == ["active"] and devices.pending_changes == []
