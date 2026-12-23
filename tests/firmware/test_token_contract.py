"""Phase 8: one signing contract for every token implementation.

Each test runs against the Python virtual token and, when QK_C_TOKEN names a
built binary, the C firmware core compiled for the host (firmware/token, built
in the Docker image). The server never learns which token signed: it verifies
every signature against the canonical message it rebuilds itself, so a passing
login, migration or account change shows the C encoder produces exactly the
bytes the protocol specifies. Error strings are compared with the Python
token's for the same frames.
"""

import json
import os
import re
import struct
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from quantumkey import crypto
from quantumkey.authenticator.client import AuthClient
from quantumkey.authenticator.core import MigrationTarget, SignRequest, SigningCore, SigningRefused
from quantumkey.authenticator.software import SoftwareSigner
from quantumkey.authenticator.token import VirtualToken, handle, read_frame, write_frame
from quantumkey.authenticator.vault import KdfParams
from quantumkey.protocol.message import Operation, SignedMessage
from quantumkey.protocol.policy import Policy
from quantumkey.server.app import create_app
from tests.helpers import RP_ID, database_url, invite

C_TOKEN = os.environ.get("QK_C_TOKEN")
FAST = KdfParams(time_cost=1, memory_kib=8192, parallelism=1)
HEAD = "ab" * 32


def _command(kind):
    if kind == "python":
        return None
    if not C_TOKEN or not Path(C_TOKEN).is_file():
        pytest.skip("QK_C_TOKEN is not set to a built firmware/token binary (built in the Docker image)")
    return [C_TOKEN]


@pytest.fixture(params=["python", "c"])
def kind(request):
    return request.param


@pytest.fixture
def token(kind):
    with VirtualToken(_command(kind)) as device:
        yield device


@pytest.fixture
def http(tmp_path):
    return TestClient(create_app(database_url(tmp_path), rp_id=RP_ID))


def expected_message(public, request: SignRequest) -> bytes:
    """What SigningCore would sign for this request (the protocol reference)."""
    return SignedMessage(
        operation=request.operation, rp_id=request.rp_id.encode(),
        transaction_id=request.transaction_id.encode(), challenge=request.challenge,
        credential_id=public.credential_id.encode(), algorithm=public.algorithm.encode(),
        policy_hash=public.policy.digest(), extra=SigningCore._extra(public, request),
    ).encode()


def test_info_reports_a_random_stable_device_id(kind):
    with VirtualToken(_command(kind)) as first, VirtualToken(_command(kind)) as second:
        assert re.fullmatch(r"qkd-[0-9a-f]{32}", first.device_id)
        assert first.device_id == first.device_id != second.device_id


@pytest.mark.parametrize("algorithm", crypto.ALGORITHMS)
def test_register_and_log_in_through_the_relying_party(http, token, algorithm):
    client = AuthClient(http, RP_ID)
    credential_id = client.register("alice", token, algorithm, invite=invite(http, "alice"))
    assert token.public_credential(credential_id).algorithm == algorithm
    assert client.login("alice", token)


@pytest.mark.parametrize("algorithm", crypto.ALGORITHMS)
def test_migrate_from_software_and_log_in(http, token, tmp_path, algorithm):
    client = AuthClient(http, RP_ID)
    software = SoftwareSigner(tmp_path / "v.sqlite3", "1234", kdf=FAST)
    old = client.register("alice", software, invite=invite(http, "alice"))
    new = client.migrate("alice", old, software, token, algorithm=algorithm)
    assert client.login("alice", token, new)


def test_enroll_and_revoke_signed_by_the_token(http, token, tmp_path):
    client = AuthClient(http, RP_ID)
    software = SoftwareSigner(tmp_path / "v.sqlite3", "1234", kdf=FAST)
    first = client.register("alice", software, invite=invite(http, "alice"))
    on_token = client.enroll("alice", first, software, token)  # token: register proof
    client.revoke("alice", on_token, token, first)  # token: v2 revoke with history binding
    assert client.login("alice", token, on_token)


def test_every_operation_signs_the_reference_message(token):
    public = token.create_credential("ML-DSA-65", Policy(rp_id=RP_ID), "c1")
    target = MigrationTarget("c2", "ML-DSA-44", b"\x07" * 1312, b"\x08" * 32)
    requests = [
        SignRequest(Operation.REGISTER, RP_ID, "tx", b"\x01" * 32),
        SignRequest(Operation.LOGIN, RP_ID, "tx", b"\x02" * 32),
        SignRequest(Operation.MIGRATE, RP_ID, "tx", b"\x03" * 32, target=target, history_head=HEAD),
        SignRequest(Operation.ENROLL, RP_ID, "tx", b"\x04" * 32, target=target, history_head=HEAD),
        SignRequest(Operation.REVOKE, RP_ID, "tx", b"\x05" * 32, revoke_target="c9", history_head=HEAD),
        SignRequest(Operation.VETO, RP_ID, "tx", b"\x06" * 32, veto_change="chg-1", history_head=HEAD),
    ]
    for request in requests:
        signature = token.sign("c1", request)
        assert crypto.verify("ML-DSA-65", public.public_key, expected_message(public, request), signature), request.operation


def test_the_policy_is_enforced_inside_the_token(token):
    token.create_credential("ML-DSA-44", Policy(rp_id=RP_ID, allowed_ops=("login",), max_signs_per_minute=2), "c1")
    login = SignRequest(Operation.LOGIN, RP_ID, "tx", b"\x01" * 32)
    with pytest.raises(SigningRefused, match="^policy: relying party does not match policy$"):
        token.sign("c1", SignRequest(Operation.LOGIN, "evil.example", "tx", b"\x01" * 32))
    with pytest.raises(SigningRefused, match="^policy: operation register not allowed$"):
        token.sign("c1", SignRequest(Operation.REGISTER, RP_ID, "tx", b"\x01" * 32))
    token.sign("c1", login)
    token.sign("c1", login)
    with pytest.raises(SigningRefused, match="^policy: rate limit exceeded$"):
        token.sign("c1", login)
    token.create_credential("ML-DSA-44", Policy(rp_id=RP_ID, not_after=int(time.time()) - 60), "old")
    with pytest.raises(SigningRefused, match="^policy: policy has expired$"):
        token.sign("old", login)


def _sign_frame(**fields):
    frame = {"cmd": "sign", "credential_id": "c1", "operation": 2, "rp_id": RP_ID,
             "transaction_id": "tx", "challenge": crypto.b64e(b"\x01" * 32), "target": None}
    frame.update(fields)
    return {k: v for k, v in frame.items() if v is not ...}


POLICY = crypto.b64e(Policy(rp_id=RP_ID).canonical_bytes())
FRAMES = [
    {"cmd": "export", "credential_id": "c1"},
    {"cmd": 7},
    {"credential_id": "c1"},
    {"cmd": "public", "credential_id": "c1", "extra": 1},
    _sign_frame(message=crypto.b64e(b"attacker chosen bytes")),
    {"cmd": "public", "credential_id": "nope"},
    {"cmd": "create", "algorithm": "ML-DSA-65", "policy": POLICY, "credential_id": "c1"},
    {"cmd": "create", "algorithm": "RSA-2048", "policy": POLICY, "credential_id": "c3"},
    {"cmd": "create", "algorithm": "ML-DSA-65", "policy": POLICY + "=", "credential_id": "c4"},
    {"cmd": "create", "algorithm": "ML-DSA-65", "credential_id": "c4",
     "policy": crypto.b64e(b'{"allowed_ops":["login"],"max_signs_per_minute":30,"not_after":null,"rp_id":"x" }')},
    _sign_frame(operation=True),
    _sign_frame(operation=7),
    _sign_frame(operation=2.0),
    _sign_frame(challenge=crypto.b64e(b"\x01" * 31)),
    _sign_frame(challenge="not base64!"),
    _sign_frame(transaction_id=""),
    _sign_frame(credential_id="unknown"),
    _sign_frame(credential_id=...),
    _sign_frame(target={"credential_id": "x", "algorithm": "ML-DSA-44", "public_key": "", "policy_hash": ""}),
    _sign_frame(target={"credential_id": "x"}),
    _sign_frame(operation=5, history_head=HEAD),
    _sign_frame(operation=5, revoke_target="", history_head=HEAD),
    _sign_frame(operation=5, revoke_target="c9"),
    _sign_frame(operation=5, revoke_target="c9", history_head="zz" * 32),
    _sign_frame(operation=5, revoke_target=5, history_head=HEAD),
    _sign_frame(operation=6, veto_change="", history_head=HEAD),
    _sign_frame(history_head=HEAD),
]


def _raw(process, frame):
    write_frame(process.stdin, frame)
    return read_frame(process.stdout)


def _start(kind):
    command = _command(kind) or [os.sys.executable, "-m", "quantumkey.authenticator.token_entry"]
    return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def test_refusals_match_the_python_token_frame_by_frame(kind):
    reference = SigningCore()
    reference.create("ML-DSA-65", Policy(rp_id=RP_ID), "c1")
    process = _start(kind)
    try:
        assert _raw(process, {"cmd": "create", "algorithm": "ML-DSA-65", "policy": POLICY, "credential_id": "c1"})["ok"]
        for frame in FRAMES:
            expected = handle(reference, dict(frame))
            assert expected["ok"] is False, frame
            assert _raw(process, frame) == expected, frame
    finally:
        process.stdin.close()
        process.wait(timeout=10)


@pytest.mark.parametrize("raw, error", [
    (struct.pack(">I", 10) + b"not json!!", "invalid json"),
    (struct.pack(">I", 2) + b"[]", "frame must be an object"),
    (struct.pack(">I", 10 ** 9), "frame too large"),
    (struct.pack(">I", 100) + b"{}", "truncated frame"),
    (b"\x00\x00", "truncated header"),
])
def test_a_broken_frame_is_answered_and_ends_the_session(kind, raw, error):
    process = _start(kind)
    out, _ = process.communicate(raw, timeout=30)
    (length,) = struct.unpack(">I", out[:4])
    assert json.loads(out[4:4 + length]) == {"ok": False, "error": error}
    assert process.returncode == 0


def test_deep_nesting_is_refused(kind):
    """Both tokens refuse; the reason differs. The C reader stops at depth 32
    ("invalid json", bounded stack); Python parses 1000 levels, then refuses the
    non-object frame."""
    process = _start(kind)
    body = b"[" * 1000 + b"]" * 1000
    out, _ = process.communicate(struct.pack(">I", len(body)) + body, timeout=30)
    (length,) = struct.unpack(">I", out[:4])
    assert json.loads(out[4:4 + length])["ok"] is False
