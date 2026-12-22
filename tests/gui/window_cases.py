"""Phase 7: the desktop GUI drives the same services as the CLI, asks before
every signature, and contains no vault or cryptographic code of its own.

The relying party runs as a real uvicorn process on loopback, as it does for
the GUI in use. (Starlette's TestClient runs an asyncio loop in a background
thread; with Qt in the same process that aborted the interpreter on Windows
when earlier tests had run, so these tests keep that loop out of the process.)
"""

import ast
import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
QtWidgets = pytest.importorskip("PySide6.QtWidgets")

import itertools  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

import httpx  # noqa: E402

from quantumkey.authenticator.software import SoftwareSigner  # noqa: E402
from quantumkey.authenticator.vault import KdfParams  # noqa: E402
from quantumkey.loadtest import _free_port  # noqa: E402
from quantumkey.protocol.message import Operation  # noqa: E402
from quantumkey.server.service import RelyingParty  # noqa: E402
from tests.helpers import RP_ID  # noqa: E402

_USERS = itertools.count()

GUI = Path(__file__).resolve().parents[2] / "quantumkey" / "gui"
FAST = KdfParams(time_cost=1, memory_kib=8192, parallelism=1)


@pytest.fixture(scope="module")
def qapp():
    return QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    """A relying party in its own process; `operator` issues invites on its database."""
    url = "sqlite:///" + (tmp_path_factory.mktemp("gui-rp") / "rp.sqlite3").as_posix()
    operator = RelyingParty(url, rp_id=RP_ID)  # creates the schema before the server starts
    port = _free_port()
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "quantumkey.loadtest:server_app", "--factory",
         "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        env=dict(os.environ, QK_LOADTEST_DATABASE_URL=url),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(300):
        try:
            httpx.get(base + "/health", timeout=1)
            break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        process.kill()
        pytest.fail("relying party did not start")
    yield base, operator
    process.terminate()
    process.wait(timeout=30)
    operator.engine.dispose()


@pytest.fixture
def app(server):
    return server[1]  # the operator: tests call app.issue_invite


@pytest.fixture
def window(qapp, server, tmp_path):
    from quantumkey.gui.window import AuthenticatorWindow

    approvals = []

    def approve(credential_id, request):
        approvals.append(request.operation)
        return window.allow

    window = AuthenticatorWindow(
        http_factory=lambda base: httpx.Client(base_url=base, timeout=30),
        approver=approve,
        signer_factory=lambda path, pin: SoftwareSigner(path, pin, kdf=FAST),
    )
    window.allow = True
    window.approvals = approvals
    window.vault_path.setText(str(tmp_path / "gui-vault.sqlite3"))
    window.server.setText(server[0])
    window.rp_id.setText(RP_ID)
    window.username.setText(f"gui-user-{next(_USERS)}")
    return window


def unlock(window, pin="2468"):
    window.pin.setText(pin)
    window.unlock_button.click()


def register(window, app):
    window.invite.setText(app.issue_invite(window.username.text()))
    window.register_button.click()


def test_actions_need_an_unlocked_vault(window):
    assert not window.login_button.isEnabled() and not window.register_button.isEnabled()
    unlock(window)
    assert window.login_button.isEnabled() and not window.unlock_button.isEnabled()
    assert window.pin.text() == ""  # the PIN is not kept in the field
    window.lock_button.click()
    assert window.signer is None and not window.login_button.isEnabled()


def test_register_login_devices_and_audit(window, app):
    unlock(window)
    register(window, app)
    assert window.status.text().startswith("Registered qk-"), window.log.toPlainText()
    assert window.local.count() == 1 and window.invite.text() == ""
    window.login_button.click()
    assert window.status.text() == "Login OK"
    window.devices_button.click()
    assert window.devices.rowCount() == 1 and window.devices.item(0, 1).text() == "active"
    window.audit_button.click()
    assert window.status.text().startswith("Log verified: 1 entries")
    assert window.approvals == [Operation.REGISTER, Operation.LOGIN, Operation.LOGIN, Operation.LOGIN]


def test_a_declined_approval_signs_nothing(window, app):
    unlock(window)
    window.allow = False
    register(window, app)
    assert "declined" in window.status.text()
    assert window.local.count() == 0  # the refused credential was discarded


def test_a_wrong_pin_does_not_unlock(window, app):
    unlock(window)
    register(window, app)
    window.lock_button.click()
    unlock(window, pin="0000")
    assert window.signer is None and "Could not unlock" in window.status.text()


FORBIDDEN = {"oqs", "argon2", "cryptography", "sqlite3", "hashlib", "hmac", "secrets",
             "quantumkey.authenticator.vault._derive"}


def test_the_gui_has_no_vault_or_crypto_code_of_its_own():
    for source in GUI.glob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [f"{node.module}.{a.name}" for a in node.names]
            else:
                continue
            for name in names:
                assert name.split(".")[0] not in FORBIDDEN and name not in FORBIDDEN, (source.name, name)
