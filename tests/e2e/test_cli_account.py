"""ADR 0009 through the CLI: enroll a second vault, then revoke the first."""

from tests.helpers import credential_status

import time

import pytest
from fastapi.testclient import TestClient

from quantumkey.authenticator import cli
from quantumkey.authenticator.vault import Vault
from quantumkey.server.app import create_app
from tests.helpers import RP_ID, FakeClock, database_url


HOUR = 3600


@pytest.fixture
def clock():
    return FakeClock(time.time())


@pytest.fixture
def app(tmp_path, monkeypatch, clock):
    app = create_app(database_url(tmp_path), rp_id=RP_ID, clock=clock)
    # The CLI opens httpx.Client(base_url=...); hand it the in-process app instead.
    monkeypatch.setattr(cli.httpx, "Client", lambda **_: TestClient(app))
    return app


def run(monkeypatch, capsys, args, pin="1111", new_pin=None):
    monkeypatch.setenv("QK_PIN", pin)
    if new_pin:
        monkeypatch.setenv("QK_NEW_PIN", new_pin)
    else:
        monkeypatch.delenv("QK_NEW_PIN", raising=False)
    code = cli.main(["--rp-id", RP_ID, *args])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_enroll_a_second_vault_then_revoke_the_first(app, tmp_path, monkeypatch, capsys):
    laptop, phone = str(tmp_path / "laptop.sqlite3"), str(tmp_path / "phone.sqlite3")
    token = app.state.rp.issue_invite("alice")
    code, out, _ = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])
    assert code == 0
    laptop_id = out.split()[-1]

    code, out, err = run(
        monkeypatch, capsys,
        ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", phone], new_pin="2222",
    )
    assert code == 0, err
    assert out.startswith("enrolled ")
    phone_id = out.split()[1]
    assert [c.credential_id for c in Vault(phone).list_credentials()] == [phone_id]

    code, out, err = run(
        monkeypatch, capsys,
        ["--vault", phone, "revoke", "alice", laptop_id, "--with", phone_id], pin="2222",
    )
    assert code == 0, err
    assert f"revoked {laptop_id}" in out
    assert credential_status(TestClient(app), laptop_id)["status"] == "revoked"

    code, _, err = run(monkeypatch, capsys, ["--vault", laptop, "login", "alice"])
    assert code == 1


def test_revoking_the_last_credential_is_reported(app, tmp_path, monkeypatch, capsys):
    laptop = str(tmp_path / "laptop.sqlite3")
    token = app.state.rp.issue_invite("alice")
    _, out, _ = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])
    laptop_id = out.split()[-1]
    code, _, err = run(
        monkeypatch, capsys, ["--vault", laptop, "revoke", "alice", laptop_id, "--with", laptop_id]
    )
    assert code == 1 and "last_credential" in err


def test_login_from_an_enrolled_device_uses_its_own_credential(app, tmp_path, monkeypatch, capsys):
    laptop, phone = str(tmp_path / "laptop.sqlite3"), str(tmp_path / "phone.sqlite3")
    token = app.state.rp.issue_invite("alice")
    _, out, _ = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])
    laptop_id = out.split()[-1]
    run(monkeypatch, capsys, ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", phone],
        new_pin="2222")
    # No --credential-id: the phone vault's only credential is used, not the
    # account's oldest (the laptop's, which this vault does not hold).
    code, out, err = run(monkeypatch, capsys, ["--vault", phone, "login", "alice"], pin="2222")
    assert (code, out.strip()) == (0, "login ok"), err


def test_devices_lists_the_accounts_credentials(app, tmp_path, monkeypatch, capsys):
    laptop, phone = str(tmp_path / "laptop.sqlite3"), str(tmp_path / "phone.sqlite3")
    token = app.state.rp.issue_invite("alice")
    _, out, _ = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])
    laptop_id = out.split()[-1]
    _, out, _ = run(
        monkeypatch, capsys,
        ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", phone], new_pin="2222",
    )
    phone_id = out.split()[1]
    run(monkeypatch, capsys, ["--vault", phone, "revoke", "alice", laptop_id, "--with", phone_id],
        pin="2222")
    code, out, err = run(monkeypatch, capsys, ["--vault", phone, "devices", "alice"], pin="2222")
    assert code == 0, err
    rows = {line.split()[0]: line.split()[1] for line in out.strip().splitlines()[1:]}
    assert rows == {laptop_id: "revoked", phone_id: "active"}
    assert "this vault" in next(line for line in out.splitlines() if line.startswith(phone_id))
    # The session used for listing was logged out afterwards.
    with app.state.rp.engine.connect() as connection:
        from sqlalchemy import text

        assert connection.execute(text("SELECT count(*) FROM sessions")).scalar() == 0


def setup_with_backup(app, tmp_path, monkeypatch, capsys):
    laptop, backup = str(tmp_path / "laptop.sqlite3"), str(tmp_path / "backup.sqlite3")
    token = app.state.rp.issue_invite("alice")
    _, out, _ = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])
    laptop_id = out.split()[-1]
    code, out, err = run(
        monkeypatch, capsys,
        ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", backup, "--recovery"],
        new_pin="backup-pin",
    )
    assert code == 0, err
    return laptop, laptop_id, backup, out.split()[1]


def test_recovery_credential_replaces_every_lost_device_after_its_delay(
    app, clock, tmp_path, monkeypatch, capsys
):
    laptop, laptop_id, backup, backup_id = setup_with_backup(app, tmp_path, monkeypatch, capsys)
    policy = Vault(backup).get_public(backup_id).policy
    assert set(policy.allowed_ops) == {"register", "enroll", "revoke"}
    assert policy.delay_seconds == 72 * HOUR

    # The recovery credential cannot be used to sign in.
    code, _, err = run(monkeypatch, capsys, ["--vault", backup, "login", "alice"], pin="backup-pin")
    assert code == 1 and "not allowed" in err

    # The laptop is lost: the backup enrolls a new phone and revokes the laptop,
    # both pending for 72 hours.
    phone = str(tmp_path / "phone.sqlite3")
    code, out, err = run(
        monkeypatch, capsys,
        ["--vault", backup, "enroll", "alice", backup_id, "--new-vault", phone],
        pin="backup-pin", new_pin="phone-pin",
    )
    assert code == 0 and "pending until" in out, err
    code, out, err = run(
        monkeypatch, capsys,
        ["--vault", backup, "revoke", "alice", laptop_id, "--with", backup_id], pin="backup-pin",
    )
    assert code == 0 and "pending until" in out, err
    code, _, _ = run(monkeypatch, capsys, ["--vault", phone, "login", "alice"], pin="phone-pin")
    assert code == 1  # not yet

    clock.now += 72 * HOUR
    code, out, err = run(monkeypatch, capsys, ["--vault", phone, "login", "alice"], pin="phone-pin")
    assert (code, out.strip()) == (0, "login ok"), err
    code, _, _ = run(monkeypatch, capsys, ["--vault", laptop, "login", "alice"])
    assert code == 1


def test_the_owner_vetoes_a_stolen_backup(app, clock, tmp_path, monkeypatch, capsys):
    laptop, laptop_id, backup, backup_id = setup_with_backup(app, tmp_path, monkeypatch, capsys)
    thief_phone = str(tmp_path / "thief.sqlite3")
    code, out, err = run(
        monkeypatch, capsys,
        ["--vault", backup, "enroll", "alice", backup_id, "--new-vault", thief_phone],
        pin="backup-pin", new_pin="thief-pin",
    )
    assert code == 0, err
    change_id = out.split("change ")[-1].strip()

    # The owner sees the pending change from the laptop and vetoes it.
    code, out, err = run(monkeypatch, capsys, ["--vault", laptop, "devices", "alice"])
    assert code == 0 and change_id in out and "enroll" in out, err
    code, out, err = run(monkeypatch, capsys, ["--vault", laptop, "veto", "alice", change_id])
    assert (code, out.strip()) == (0, f"vetoed {change_id}"), err

    clock.now += 72 * HOUR
    code, _, _ = run(monkeypatch, capsys, ["--vault", thief_phone, "login", "alice"], pin="thief-pin")
    assert code == 1
    code, out, _ = run(monkeypatch, capsys, ["--vault", laptop, "login", "alice"])
    assert (code, out.strip()) == (0, "login ok")



def test_quorum_two_devices_act_together(app, tmp_path, monkeypatch, capsys):
    laptop, phone, tablet = (str(tmp_path / f"{n}.sqlite3") for n in ("laptop", "phone", "tablet"))
    monkeypatch.setenv("QK_COSIGN_PIN", "2222")
    token = app.state.rp.issue_invite("alice")
    _, out, _ = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token, "--quorum", "2"])
    laptop_id = out.split()[-1]
    code, out, err = run(
        monkeypatch, capsys,
        ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", phone, "--quorum", "2"], new_pin="2222",
    )
    assert code == 0, err  # one active credential: the laptop alone is enough
    code, _, err = run(
        monkeypatch, capsys,
        ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", tablet], new_pin="3333",
    )
    assert code == 1 and "quorum_not_met" in err
    code, out, err = run(
        monkeypatch, capsys,
        ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", tablet, "--cosign-vault", phone],
        new_pin="3333",
    )
    assert code == 0, err
    tablet_id = out.split()[1]
    code, _, err = run(monkeypatch, capsys, ["--vault", laptop, "revoke", "alice", tablet_id, "--with", laptop_id])
    assert code == 1 and "quorum_not_met" in err
    code, out, err = run(
        monkeypatch, capsys,
        ["--vault", laptop, "revoke", "alice", tablet_id, "--with", laptop_id, "--cosign-vault", phone],
    )
    assert (code, out.strip()) == (0, f"revoked {tablet_id}"), err


def rewrite_history(app, username, seq):
    """A dishonest server edits entry `seq` and recomputes the whole chain."""
    import json as _json

    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from quantumkey.protocol.account_log import GENESIS, encode_entry, entry_hash
    from quantumkey.server.models import AccountLogEntry

    with Session(app.state.rp.engine) as session, session.begin():
        rows = session.scalars(
            select(AccountLogEntry).where(AccountLogEntry.username == username).order_by(AccountLogEntry.seq)
        ).all()
        previous = GENESIS
        for row in rows:
            entry = _json.loads(row.entry)
            entry["prev"] = previous
            if row.seq == seq:
                entry["time"] += 1
            data = encode_entry(entry)
            row.entry, row.entry_hash = data.decode(), entry_hash(previous, data)
            previous = row.entry_hash


def test_audit_verifies_the_log_and_pins_its_head(app, tmp_path, monkeypatch, capsys):
    laptop, phone = str(tmp_path / "laptop.sqlite3"), str(tmp_path / "phone.sqlite3")
    token = app.state.rp.issue_invite("alice")
    _, out, _ = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])
    laptop_id = out.split()[-1]
    code, out, err = run(monkeypatch, capsys, ["--vault", laptop, "audit", "alice"])
    assert code == 0 and "log verified: 1 entries" in out, err
    run(monkeypatch, capsys, ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", phone], new_pin="2222")
    code, out, err = run(monkeypatch, capsys, ["--vault", laptop, "audit", "alice"])
    assert code == 0 and "log verified: 2 entries" in out and "2 active" in out, err
    from quantumkey.authenticator.vault import Vault

    assert Vault(laptop).get_meta(f"log-head:{RP_ID}:alice").startswith("1:")

    rewrite_history(app, "alice", 0)
    code, out, err = run(monkeypatch, capsys, ["--vault", laptop, "audit", "alice"])
    # The enroll entry signed after entry 0 committed to its hash, so the rewrite
    # breaks that signature's binding (the pinned head would catch it otherwise).
    assert code == 1 and "AUDIT FAILED" in err and ("rewritten" in err or "binding" in err)


def test_account_changes_audit_first_and_pin_the_head(app, tmp_path, monkeypatch, capsys):
    from quantumkey.authenticator.vault import Vault

    laptop, phone = str(tmp_path / "laptop.sqlite3"), str(tmp_path / "phone.sqlite3")
    token = app.state.rp.issue_invite("alice")
    _, out, _ = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])
    laptop_id = out.split()[-1]
    assert Vault(laptop).get_meta(f"log-head:{RP_ID}:alice") is None
    code, out, err = run(
        monkeypatch, capsys, ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", phone], new_pin="2222"
    )
    assert code == 0, err
    # The enroll audited the one-entry log first and pinned its head.
    assert Vault(laptop).get_meta(f"log-head:{RP_ID}:alice").startswith("0:")
    rewrite_history(app, "alice", 0)
    code, _, err = run(monkeypatch, capsys, ["--vault", laptop, "revoke", "alice", out.split()[1], "--with", laptop_id])
    assert code == 1 and "AUDIT FAILED" in err  # no change is attempted on a rewritten history


def _seed_invite(app, username, token):
    """Store an invite with a chosen token, as an older server might have issued it."""
    import hashlib

    from sqlalchemy.orm import Session

    from quantumkey.server.models import EnrollmentInvite

    rp = app.state.rp
    with Session(rp.engine) as session, session.begin():
        session.add(EnrollmentInvite(
            invite_id="seeded", username=username,
            token_hash=hashlib.sha256(token.encode()).digest(),
            expires_at=rp.clock() + HOUR, created_at=rp.clock(),
        ))


def test_a_dash_leading_invite_registers_with_the_equals_form(app, tmp_path, monkeypatch, capsys):
    laptop = str(tmp_path / "laptop.sqlite3")
    token = "-dash-leading-invite-token"
    _seed_invite(app, "alice", token)
    code, out, err = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", f"--invite={token}"])
    assert code == 0, err
    assert out.startswith("registered qk-")


def test_audit_refuses_a_log_the_server_fabricated(app, tmp_path, monkeypatch, capsys, clock):
    from quantumkey.authenticator.client import AuthClient
    from tests.authenticator.test_audit import fabricated_account

    laptop = str(tmp_path / "laptop.sqlite3")
    token = app.state.rp.issue_invite("alice")
    assert run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])[0] == 0
    fake_log, fake_listing = fabricated_account(tmp_path, clock)
    monkeypatch.setattr(AuthClient, "account_log", lambda self, token: fake_log)
    monkeypatch.setattr(AuthClient, "credentials", lambda self, token: fake_listing)
    code, _, err = run(monkeypatch, capsys, ["--vault", laptop, "audit", "alice"])
    assert code == 1
    assert "this device's credential" in err


def test_a_refused_registration_leaves_no_credential_in_the_vault(app, tmp_path, monkeypatch, capsys):
    from quantumkey.server.service import ProtocolError

    laptop = str(tmp_path / "laptop.sqlite3")
    token = app.state.rp.issue_invite("alice")
    # The signer refuses: the policy names another relying party than the server's.
    code, _, _ = run(
        monkeypatch, capsys,
        ["--rp-id", "elsewhere.example", "--vault", laptop, "register", "alice", "--invite", token],
    )
    assert code == 1
    assert Vault(laptop).list_credentials() == []

    # The server refuses register/complete.
    def refuse(*_args, **_kwargs):
        raise ProtocolError("invalid_invite", 403)

    real = app.state.rp.register_complete
    monkeypatch.setattr(app.state.rp, "register_complete", refuse)
    code, _, err = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])
    assert code == 1 and "invalid_invite" in err
    assert Vault(laptop).list_credentials() == []

    # The invite was not spent, so a retry against the honest server succeeds.
    monkeypatch.setattr(app.state.rp, "register_complete", real)
    code, _, _ = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])
    assert code == 0 and len(Vault(laptop).list_credentials()) == 1


def test_a_refused_enrollment_leaves_no_credential_in_the_new_vault(app, tmp_path, monkeypatch, capsys):
    from quantumkey.server.service import ProtocolError

    laptop, phone = str(tmp_path / "laptop.sqlite3"), str(tmp_path / "phone.sqlite3")
    token = app.state.rp.issue_invite("alice")
    laptop_id = run(monkeypatch, capsys, ["--vault", laptop, "register", "alice", "--invite", token])[1].split()[-1]

    def refuse(*_args, **_kwargs):
        raise ProtocolError("quorum_not_met", 403)

    monkeypatch.setattr(app.state.rp, "enroll_complete", refuse)
    code, _, err = run(
        monkeypatch, capsys,
        ["--vault", laptop, "enroll", "alice", laptop_id, "--new-vault", phone], new_pin="2222",
    )
    assert code == 1 and "quorum_not_met" in err
    assert Vault(phone).list_credentials() == []
