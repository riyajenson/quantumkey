"""PySide6 desktop authenticator (Phase 7).

The window is a front end only. It holds no key material and does no
cryptography or vault I/O of its own: unlocking opens a `SoftwareSigner`, and
every action goes through `AuthClient` and `quantumkey.authenticator.services`,
the same code the CLI runs. Every signature is shown to the user first
(`ApprovingSigner`), so nothing is signed silently. Network calls run on the UI
thread, so the window waits while one is in flight (acceptable for a prototype
talking to a local relying party).
"""

from __future__ import annotations

from typing import Callable

import httpx
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from quantumkey import crypto
from quantumkey.authenticator import services
from quantumkey.authenticator.audit import AuditError
from quantumkey.authenticator.client import AuthClient, ServerRejected
from quantumkey.authenticator.core import SignRequest, SigningRefused
from quantumkey.authenticator.software import SoftwareSigner
from quantumkey.authenticator.vault import VaultError, VaultUnlockError
from quantumkey.protocol.policy import Policy

Approver = Callable[[str, SignRequest], bool]
HttpFactory = Callable[[str], object]

DEVICE_COLUMNS = ("credential_id", "status", "algorithm", "device_id", "allowed_ops")


def _default_http(server: str):
    return httpx.Client(base_url=server, timeout=10)


class AuthenticatorWindow(QMainWindow):
    def __init__(
        self,
        http_factory: HttpFactory = _default_http,
        approver: Approver | None = None,
        signer_factory: Callable[[str, str], SoftwareSigner] = SoftwareSigner,
    ) -> None:
        super().__init__()
        self.setWindowTitle("QuantumKey authenticator (research prototype)")
        self._http_factory = http_factory
        self._approver = approver or self._ask
        self._signer_factory = signer_factory
        self.signer: services.ApprovingSigner | None = None

        # -- unlock -------------------------------------------------------------
        self.vault_path = QLineEdit("quantumkey-vault.sqlite3")
        self.pin = QLineEdit()
        self.pin.setEchoMode(QLineEdit.EchoMode.Password)
        self.unlock_button = QPushButton("&Unlock")
        self.lock_button = QPushButton("&Lock")
        unlock = QGroupBox("Vault")
        form = QFormLayout(unlock)
        form.addRow(self._label("Vault &file", self.vault_path), self.vault_path)
        form.addRow(self._label("&PIN", self.pin), self.pin)
        row = QHBoxLayout()
        row.addWidget(self.unlock_button)
        row.addWidget(self.lock_button)
        form.addRow(row)

        # -- account ------------------------------------------------------------
        self.server = QLineEdit("http://127.0.0.1:8000")
        self.rp_id = QLineEdit("quantumkey.local")
        self.username = QLineEdit()
        self.invite = QLineEdit()
        self.algorithm = QComboBox()
        self.algorithm.addItems(crypto.ALGORITHMS)
        self.algorithm.setCurrentText(crypto.DEFAULT_ALGORITHM)
        self.register_button = QPushButton("&Register")
        self.login_button = QPushButton("Log &in")
        self.devices_button = QPushButton("&Devices")
        self.audit_button = QPushButton("&Audit log")
        account = QGroupBox("Account")
        aform = QFormLayout(account)
        aform.addRow(self._label("&Server", self.server), self.server)
        aform.addRow(self._label("Relying &party id", self.rp_id), self.rp_id)
        aform.addRow(self._label("User&name", self.username), self.username)
        aform.addRow(self._label("In&vite (registration only)", self.invite), self.invite)
        aform.addRow(self._label("Al&gorithm", self.algorithm), self.algorithm)
        actions = QHBoxLayout()
        for button in (self.register_button, self.login_button, self.devices_button, self.audit_button):
            actions.addWidget(button)
        aform.addRow(actions)

        # -- results ------------------------------------------------------------
        self.local = QListWidget()
        self.local.setAccessibleName("Credentials in this vault")
        self.devices = QTableWidget(0, len(DEVICE_COLUMNS))
        self.devices.setHorizontalHeaderLabels([c.replace("_", " ") for c in DEVICE_COLUMNS])
        self.devices.setAccessibleName("Account credentials on the server")
        self.status = QLabel("Locked")
        self.status.setAccessibleName("Status")
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setAccessibleName("Activity")

        layout = QVBoxLayout()
        for widget in (unlock, account, QLabel("Credentials in this vault"), self.local,
                       QLabel("Account credentials (from the server)"), self.devices,
                       self.status, self.log):
            layout.addWidget(widget)
        body = QWidget()
        body.setLayout(layout)
        self.setCentralWidget(body)

        self.unlock_button.clicked.connect(self.unlock)
        self.lock_button.clicked.connect(self.lock)
        self.register_button.clicked.connect(self.register)
        self.login_button.clicked.connect(self.login)
        self.devices_button.clicked.connect(self.show_devices)
        self.audit_button.clicked.connect(self.audit)
        self.pin.returnPressed.connect(self.unlock)
        self._set_unlocked(False)

    # -- helpers ------------------------------------------------------------------

    @staticmethod
    def _label(text: str, buddy: QWidget) -> QLabel:
        label = QLabel(text)
        label.setBuddy(buddy)  # the &-mnemonic moves focus to the field
        buddy.setAccessibleName(text.replace("&", ""))
        return label

    def _set_unlocked(self, unlocked: bool) -> None:
        for widget in (self.register_button, self.login_button, self.devices_button,
                       self.audit_button, self.lock_button):
            widget.setEnabled(unlocked)
        self.unlock_button.setEnabled(not unlocked)
        self.vault_path.setEnabled(not unlocked)
        self.pin.setEnabled(not unlocked)

    def _say(self, text: str, error: bool = False) -> None:
        self.status.setText(text)
        self.log.appendPlainText(("error: " if error else "") + text)

    def _ask(self, credential_id: str, request: SignRequest) -> bool:
        operation = request.operation.name.lower()
        answer = QMessageBox.question(
            self, "Approve signature",
            f"Sign a {operation} request for {request.rp_id} with credential {credential_id}?",
        )
        return answer == QMessageBox.StandardButton.Yes

    def _run(self, action: Callable[[AuthClient], str]) -> None:
        """Run one account action against the server and report its outcome."""
        try:
            with self._http_factory(self.server.text()) as http:
                self._say(action(AuthClient(http, self.rp_id.text())))
        except services.SigningDeclined:
            self._say("You declined the signature; nothing was sent.", error=True)
        except AuditError as exc:
            self._say(f"AUDIT FAILED: {exc}", error=True)
        except (ServerRejected, SigningRefused, VaultError, httpx.HTTPError) as exc:
            self._say(str(exc) or type(exc).__name__, error=True)
        self._refresh_local()

    def _own_credential(self) -> str | None:
        held = self.signer.vault.list_credentials()
        return held[0].credential_id if len(held) == 1 else None

    def _refresh_local(self) -> None:
        self.local.clear()
        if self.signer is not None:
            for item in self.signer.vault.list_credentials():
                self.local.addItem(f"{item.credential_id}  {item.algorithm}  ({item.policy.rp_id})")

    # -- actions ------------------------------------------------------------------

    def unlock(self) -> None:
        """Open the vault. With credentials in it, the PIN must open the first one."""
        try:
            software = self._signer_factory(self.vault_path.text(), self.pin.text())
            software.vault.check_pin(self.pin.text())
            held = software.vault.list_credentials()
        except (VaultUnlockError, VaultError) as exc:
            self._say(f"Could not unlock the vault: {exc}", error=True)
            return
        self.pin.clear()
        self.signer = services.ApprovingSigner(software, self._approver)
        self._set_unlocked(True)
        self._refresh_local()
        self._say(f"Unlocked {self.vault_path.text()} ({len(held)} credential(s))")

    def lock(self) -> None:
        self.signer = None
        self.devices.setRowCount(0)
        self.local.clear()
        self._set_unlocked(False)
        self._say("Locked")

    def register(self) -> None:
        def action(client: AuthClient) -> str:
            credential_id = client.register(
                self.username.text(), self.signer, self.algorithm.currentText(),
                Policy(rp_id=self.rp_id.text()), invite=self.invite.text(),
            )
            self.invite.clear()
            return f"Registered {credential_id}"

        self._run(action)

    def login(self) -> None:
        def action(client: AuthClient) -> str:
            token = client.login(self.username.text(), self.signer, self._own_credential())
            client.logout(token)
            return "Login OK"

        self._run(action)

    def show_devices(self) -> None:
        def action(client: AuthClient) -> str:
            found = services.list_devices(client, self.signer, self.username.text(), self._own_credential())
            self.devices.setRowCount(len(found.credentials))
            for row, credential in enumerate(found.credentials):
                for column, key in enumerate(DEVICE_COLUMNS):
                    value = credential[key]
                    text = ",".join(value) if isinstance(value, list) else str(value or "-")
                    item = QTableWidgetItem(text)
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                    self.devices.setItem(row, column, item)
            return f"{len(found.credentials)} credential(s), {len(found.pending_changes)} pending change(s)"

        self._run(action)

    def audit(self) -> None:
        def action(client: AuthClient) -> str:
            result = services.verify_account(
                client, self.signer, self.rp_id.text(), self.username.text(), self._own_credential()
            )
            return f"Log verified: {result.head_seq + 1} entries, head {result.head_hash[:16]}"

        self._run(action)
