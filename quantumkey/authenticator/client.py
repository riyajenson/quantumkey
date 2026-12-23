"""Protocol client: drives register / login / migrate against the server using
any Signer. `http` is anything with httpx-style .post(path, json=...), so
tests can inject a Starlette TestClient and the CLI can inject httpx.Client."""

from __future__ import annotations

import secrets
from typing import Any, Sequence

from quantumkey import crypto
from quantumkey.authenticator.core import (
    ACCOUNT_CHANGES,
    MigrationTarget,
    SignRequest,
    Signer,
    SigningRefused,
)
from quantumkey.protocol.message import Operation
from quantumkey.protocol.policy import Policy


class ServerRejected(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(f"{status}: {code}")
        self.status = status
        self.code = code


def new_credential_id() -> str:
    return "qk-" + secrets.token_hex(8)


# (credential id, signer) pairs that co-sign an account change (plan B1).
CoSigners = Sequence[tuple[str, "Signer"]]


def _cosign(cosigners: CoSigners, request: SignRequest) -> list[dict]:
    """Each co-signer signs the same structured request with its own credential."""
    return [
        {"credential_id": credential_id, "signature": crypto.b64e(signer.sign(credential_id, request))}
        for credential_id, signer in cosigners
    ]


def _discard(signer: Signer, credential_id: str) -> None:
    """Remove a credential the server refused, if the signer stores it (the
    software vault does; the virtual token forgets its keys when it exits)."""
    delete = getattr(signer, "delete_credential", None)
    if delete is not None:
        delete(credential_id)


def _check_head(started: dict, expected_head: str | None) -> None:
    """Refuse to sign on a log head other than the one this device verified."""
    if expected_head is not None and started.get("log_head") != expected_head:
        raise ServerRejected(409, "unverified_history")


class AuthClient:
    def __init__(self, http: Any, rp_id: str) -> None:
        self.http = http
        self.rp_id = rp_id
        # The server's answer to the last enroll or revoke: whether it applied
        # now or is pending (with change_id and effective_at).
        self.last_change: dict | None = None
        self.last_login_credential: str | None = None

    def _post(self, path: str, body: dict, token: str | None = None) -> dict:
        if token is None:
            return self._parse(self.http.post(path, json=body))
        return self._parse(
            self.http.post(path, json=body, headers={"Authorization": f"Bearer {token}"})
        )

    def _get(self, path: str, token: str) -> dict:
        return self._parse(self.http.get(path, headers={"Authorization": f"Bearer {token}"}))

    @staticmethod
    def _parse(response: Any) -> dict:
        try:
            data = response.json()
        except (ValueError, RecursionError):  # not JSON, or deeply nested
            data = None
        if not isinstance(data, dict):
            raise ServerRejected(response.status_code, "invalid_response")
        if response.status_code >= 400:
            raise ServerRejected(response.status_code, data.get("error", "unknown"))
        return data

    def _request(self, operation: Operation, started: dict, target=None) -> SignRequest:
        return SignRequest(
            operation=operation,
            rp_id=started["rp_id"],
            transaction_id=started["transaction_id"],
            challenge=crypto.b64d(started["challenge"]),
            target=target,
            history_head=started["log_head"] if operation in ACCOUNT_CHANGES else None,
        )

    def register(
        self,
        username: str,
        signer: Signer,
        algorithm: str = crypto.DEFAULT_ALGORITHM,
        policy: Policy | None = None,
        *,
        invite: str,
    ) -> str:
        policy = policy or Policy(rp_id=self.rp_id)
        started = self._post(
            "/auth/register/start",
            {"username": username, "invite": invite, "algorithm": algorithm},
        )
        credential_id = new_credential_id()
        public = signer.create_credential(started["algorithm"], policy, credential_id)
        try:
            signature = signer.sign(credential_id, self._request(Operation.REGISTER, started))
            self._post(
                "/auth/register/complete",
                {
                    "transaction_id": started["transaction_id"],
                    "credential_id": credential_id,
                    "public_key": crypto.b64e(public.public_key),
                    "policy": crypto.b64e(policy.canonical_bytes()),
                    "signature": crypto.b64e(signature),
                    "device_id": signer.device_id,
                },
            )
        except (SigningRefused, ServerRejected):
            # A definite refusal: the server holds no such credential, so keep
            # none locally. On a transport error the outcome is unknown (the
            # server may have stored it), so the credential is kept.
            _discard(signer, credential_id)
            raise
        return credential_id

    def login(self, username: str, signer: Signer, credential_id: str | None = None) -> str:
        started = self._post(
            "/auth/login/start",
            {"username": username, **({"credential_id": credential_id} if credential_id else {})},
        )
        credential_id = started["credential_id"]
        signature = signer.sign(credential_id, self._request(Operation.LOGIN, started))
        # The credential this device signed with: an audit anchors the log on it.
        self.last_login_credential = credential_id
        result = self._post(
            "/auth/login/complete",
            {
                "transaction_id": started["transaction_id"],
                "credential_id": credential_id,
                "signature": crypto.b64e(signature),
            },
        )
        return result["session_token"]

    def credentials(self, token: str) -> list[dict]:
        """The session's account credentials (read-only)."""
        return self._get("/auth/credentials", token)["credentials"]

    def account_log(self, token: str) -> dict:
        """The account's hash-chained log, as the server serves it (ADR 0011)."""
        return self._get("/auth/log", token)

    def pending_changes(self, token: str) -> list[dict]:
        """The session's account changes waiting for their delay (read-only)."""
        return self._get("/auth/credentials", token)["pending_changes"]

    def veto(
        self, username: str, authorizer_id: str, signer: Signer, change_id: str,
        expected_head: str | None = None,
    ) -> str:
        """Cancel a pending change of the account (plan A4). With `expected_head`,
        refuse unless the server's log head is that verified head."""
        started = self._post(
            "/auth/veto/start", {"username": username, "credential_id": authorizer_id}
        )
        _check_head(started, expected_head)
        request = SignRequest(
            operation=Operation.VETO,
            rp_id=started["rp_id"],
            transaction_id=started["transaction_id"],
            challenge=crypto.b64d(started["challenge"]),
            veto_change=change_id,
            history_head=started["log_head"],
        )
        result = self._post(
            "/auth/veto/complete",
            {
                "transaction_id": started["transaction_id"],
                "change_id": change_id,
                "signature": crypto.b64e(signer.sign(authorizer_id, request)),
            },
        )
        return result["change_id"]

    def logout(self, token: str) -> None:
        self._post("/auth/logout", {}, token)

    def migrate(
        self,
        username: str,
        old_credential_id: str,
        old_signer: Signer,
        new_signer: Signer,
        algorithm: str = crypto.DEFAULT_ALGORITHM,
        policy: Policy | None = None,
        expected_head: str | None = None,
    ) -> str:
        """Create a fresh credential in `new_signer`, authorized by the old one,
        which the server then revokes. No private key is exported from either signer."""
        return self._add_credential(
            "migrate", Operation.MIGRATE, "old_signature",
            username, old_credential_id, old_signer, new_signer, algorithm, policy,
            expected_head=expected_head,
        )

    def enroll(
        self,
        username: str,
        authorizer_id: str,
        authorizer_signer: Signer,
        new_signer: Signer,
        algorithm: str = crypto.DEFAULT_ALGORITHM,
        policy: Policy | None = None,
        cosigners: CoSigners = (),
        expected_head: str | None = None,
    ) -> str:
        """Add a credential in `new_signer` to the account, authorized by an
        existing one, which stays active (ADR 0009), and by `cosigners` when the
        quorum needs them."""
        return self._add_credential(
            "enroll", Operation.ENROLL, "authorizer_signature",
            username, authorizer_id, authorizer_signer, new_signer, algorithm, policy, cosigners,
            expected_head=expected_head,
        )

    def revoke(
        self,
        username: str,
        authorizer_id: str,
        authorizer_signer: Signer,
        target_id: str,
        cosigners: CoSigners = (),
        expected_head: str | None = None,
    ) -> str:
        """Revoke `target_id`, authorized by another (or the same) credential of
        the account (ADR 0009)."""
        started = self._post(
            "/auth/revoke/start", {"username": username, "credential_id": authorizer_id}
        )
        _check_head(started, expected_head)
        request = SignRequest(
            operation=Operation.REVOKE,
            rp_id=started["rp_id"],
            transaction_id=started["transaction_id"],
            challenge=crypto.b64d(started["challenge"]),
            revoke_target=target_id,
            history_head=started["log_head"],
        )
        signature = authorizer_signer.sign(authorizer_id, request)
        result = self._post(
            "/auth/revoke/complete",
            {
                "transaction_id": started["transaction_id"],
                "target_credential_id": target_id,
                "signature": crypto.b64e(signature),
                "cosignatures": _cosign(cosigners, request),
            },
        )
        self.last_change = result
        return result["credential_id"]

    def _add_credential(
        self,
        route: str,
        operation: Operation,
        signature_field: str,
        username: str,
        authorizer_id: str,
        authorizer_signer: Signer,
        new_signer: Signer,
        algorithm: str,
        policy: Policy | None,
        cosigners: CoSigners = (),
        expected_head: str | None = None,
    ) -> str:
        policy = policy or Policy(rp_id=self.rp_id)
        started = self._post(
            f"/auth/{route}/start",
            {"username": username, "credential_id": authorizer_id, "algorithm": algorithm},
        )
        _check_head(started, expected_head)
        new_id = new_credential_id()
        new_public = new_signer.create_credential(started["algorithm"], policy, new_id)
        try:
            target = MigrationTarget(
                new_id, new_public.algorithm, new_public.public_key, policy.digest()
            )
            request = self._request(operation, started, target)
            authorizer_signature = authorizer_signer.sign(authorizer_id, request)
            new_signature = new_signer.sign(new_id, self._request(Operation.REGISTER, started))
            self.last_change = self._post(
                f"/auth/{route}/complete",
                {
                    "transaction_id": started["transaction_id"],
                    "new_credential_id": new_id,
                    "new_public_key": crypto.b64e(new_public.public_key),
                    "new_policy": crypto.b64e(policy.canonical_bytes()),
                    signature_field: crypto.b64e(authorizer_signature),
                    "new_signature": crypto.b64e(new_signature),
                    "new_device_id": new_signer.device_id,
                    **({"cosignatures": _cosign(cosigners, request)} if cosigners else {}),
                },
            )
        except (SigningRefused, ServerRejected):
            _discard(new_signer, new_id)  # refused: the new vault keeps no orphan
            raise
        return new_id
