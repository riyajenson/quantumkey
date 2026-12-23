"""Application services shared by the CLI and the desktop GUI (Phase 7).

Neither front end touches keys, the vault's cryptography or the protocol
encoding directly: they call these functions, the `AuthClient`, and a `Signer`.
Keeping the account-audit flow here means the CLI's tested behavior is exactly
what the GUI runs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from quantumkey.authenticator.audit import AuditResult, verify_log
from quantumkey.authenticator.client import AuthClient
from quantumkey.authenticator.core import PublicCredential, SignRequest, Signer, SigningRefused
from quantumkey.authenticator.software import SoftwareSigner


def verify_account(
    client: AuthClient, signer: SoftwareSigner, rp_id: str, username: str,
    credential_id: str | None = None,
) -> AuditResult:
    """Sign in, verify the account log against the server's credential list,
    anchored on this device's own credential and key, then pin the verified head
    in the vault so a later rewrite is detected (ADR 0011). Raises AuditError on
    a bad log, SigningRefused if this credential cannot sign in."""
    key = f"log-head:{rp_id}:{username}"
    pinned = signer.vault.get_meta(key)
    token = client.login(username, signer, credential_id)
    own = signer.public_credential(client.last_login_credential)
    try:
        log = client.account_log(token)
        listing = client.credentials(token)
    finally:
        client.logout(token)
    seq, _, digest = pinned.partition(":") if pinned else ("", "", "")
    result = verify_log(
        log["entries"], rp_id, server_credentials=listing,
        pinned=(int(seq), digest) if pinned else None,
        anchor=(own.credential_id, own.public_key),
    )
    signer.vault.set_meta(key, f"{result.head_seq}:{result.head_hash}")
    return result


def verified_head(
    client: AuthClient, signer: SoftwareSigner, rp_id: str, username: str,
    credential_id: str | None, note: Callable[[str], None] = lambda _: None,
) -> str | None:
    """The log head to sign an account change on: the one just verified, or
    None when this credential cannot sign in to audit (a recovery credential),
    in which case the change is signed on the server's head (plan H5)."""
    try:
        return verify_account(client, signer, rp_id, username, credential_id).head_hash
    except SigningRefused:
        note("this credential cannot sign in to audit the log; signing on the server's log head")
        return None


@dataclass(frozen=True)
class Devices:
    credentials: list[dict]
    pending_changes: list[dict]


def list_devices(
    client: AuthClient, signer: Signer, username: str, credential_id: str | None = None
) -> Devices:
    """The account's credentials and pending changes, read through a session."""
    token = client.login(username, signer, credential_id)
    try:
        return Devices(client.credentials(token), client.pending_changes(token))
    finally:
        client.logout(token)


class SigningDeclined(SigningRefused):
    """The user declined a signature at the approval prompt."""


class ApprovingSigner:
    """A Signer that asks before every signature (Phase 7: no silent
    authorization). `approve(credential_id, request)` returns True to sign; the
    request names the operation and relying party, so a prompt can show them.
    Creation and public-key reads need no approval: they sign nothing."""

    def __init__(self, inner: Signer, approve: Callable[[str, SignRequest], bool]) -> None:
        self._inner = inner
        self._approve = approve

    @property
    def device_id(self) -> str:
        return self._inner.device_id

    def create_credential(self, algorithm, policy, credential_id) -> PublicCredential:
        return self._inner.create_credential(algorithm, policy, credential_id)

    def public_credential(self, credential_id: str) -> PublicCredential:
        return self._inner.public_credential(credential_id)

    def sign(self, credential_id: str, request: SignRequest) -> bytes:
        if not self._approve(credential_id, request):
            raise SigningDeclined("the user declined the signature")
        return self._inner.sign(credential_id, request)

    def delete_credential(self, credential_id: str) -> None:
        delete = getattr(self._inner, "delete_credential", None)
        if delete is not None:
            delete(credential_id)

    @property
    def vault(self):
        return self._inner.vault  # the software signer's vault, for audit pinning
