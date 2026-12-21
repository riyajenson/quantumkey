"""Relying-party logic: challenge lifecycle, registration, login, migration.

The server reconstructs the canonical signed message from its own records and
never accepts a client-supplied message. A challenge is consumed by one atomic
conditional UPDATE before any signature is checked, so each challenge allows
exactly one attempt even under concurrent requests.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Callable

from sqlalchemy import create_engine, delete, func, or_, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from quantumkey import crypto
from quantumkey.protocol.message import Operation, SignedMessage
from quantumkey.protocol.migration import (
    history_binding,
    migration_binding,
    revocation_binding,
    veto_binding,
)
from quantumkey.protocol.policy import Policy, PolicyError
from quantumkey.protocol.account_log import GENESIS, encode_entry, entry_hash
from quantumkey.server.models import (
    AccountLogEntry,
    AuthSession,
    Base,
    Challenge,
    Credential,
    EnrollmentInvite,
    PendingChange,
    User,
)

PROTOCOL_VERSION = 2  # ADR 0013: account changes carry the v2 domain tag
MAX_ID_LENGTH = 64
INVITE_TTL = 24 * 60 * 60  # seconds
INVITE_PREFIX = "qki-"
PURGE_INTERVAL = 60.0  # seconds between automatic purges
SESSION_TTL = 60 * 60  # seconds


class ProtocolError(Exception):
    """A protocol failure with a stable code and HTTP status."""

    def __init__(self, code: str, status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass(frozen=True)
class ChangeResult:
    """Outcome of an enroll or revoke: applied now, or pending until `effective_at`."""

    credential_id: str
    status: str  # active | revoked | pending
    change_id: str | None = None
    effective_at: float | None = None


@dataclass(frozen=True)
class Started:
    transaction_id: str
    challenge: bytes
    expires_at: float
    algorithm: str
    credential_id: str | None = None
    log_head: str | None = None


class RelyingParty:
    def __init__(
        self,
        database_url: str,
        rp_id: str,
        clock: Callable[[], float] = time.time,
        challenge_ttl: float = 60.0,
        create_schema: bool = True,
    ) -> None:
        self.rp_id = rp_id
        self.clock = clock
        self.challenge_ttl = challenge_ttl
        self._last_purge = float("-inf")
        kwargs = {"connect_args": {"check_same_thread": False}} if database_url.startswith("sqlite") else {}
        self.engine: Engine = create_engine(database_url, **kwargs)
        if create_schema:  # production deployments run `alembic upgrade head` instead
            Base.metadata.create_all(self.engine)

    # -- challenge lifecycle -------------------------------------------------

    def _issue(
        self,
        purpose: str,
        username: str,
        algorithm: str,
        credential_id: str | None = None,
        invite_id: str | None = None,
        log_head: str | None = None,
    ) -> Started:
        now = self.clock()
        if now - self._last_purge >= PURGE_INTERVAL:
            self.purge_expired()
        started = Started(
            transaction_id=secrets.token_urlsafe(24),
            challenge=secrets.token_bytes(32),
            expires_at=now + self.challenge_ttl,
            algorithm=algorithm,
            credential_id=credential_id,
            log_head=log_head,
        )
        with Session(self.engine) as session, session.begin():
            session.add(
                Challenge(
                    transaction_id=started.transaction_id,
                    purpose=purpose,
                    username=username,
                    credential_id=credential_id,
                    algorithm=algorithm,
                    challenge=started.challenge,
                    expires_at=started.expires_at,
                    created_at=now,
                    invite_id=invite_id,
                    log_head=log_head,
                )
            )
        return started

    def purge_expired(self) -> tuple[int, int, int]:
        """Delete expired challenges, expired or spent invites, and expired
        sessions; return how many of each. Such rows can never be used again,
        so this changes no behavior.
        Runs automatically from _issue at most once per PURGE_INTERVAL."""
        now = self.clock()
        self._last_purge = now
        with Session(self.engine) as session, session.begin():
            challenges = session.execute(
                delete(Challenge).where(Challenge.expires_at <= now)
            ).rowcount
            invites = session.execute(
                delete(EnrollmentInvite).where(
                    or_(EnrollmentInvite.expires_at <= now, EnrollmentInvite.used_at.is_not(None))
                )
            ).rowcount
            sessions = session.execute(
                delete(AuthSession).where(AuthSession.expires_at <= now)
            ).rowcount
        return challenges, invites, sessions

    def _consume(self, transaction_id: str, purpose: str) -> Challenge:
        """Atomically mark the challenge used. Unknown, expired, reused, or
        wrong-purpose challenges all fail identically."""
        now = self.clock()
        with Session(self.engine) as session, session.begin():
            result = session.execute(
                update(Challenge)
                .where(
                    Challenge.transaction_id == transaction_id,
                    Challenge.purpose == purpose,
                    Challenge.used_at.is_(None),
                    Challenge.expires_at > now,
                )
                .values(used_at=now)
            )
            if result.rowcount != 1:
                raise ProtocolError("invalid_challenge", 400)
            row = session.get(Challenge, transaction_id)
            session.expunge(row)
            return row

    def _message(
        self,
        operation: Operation,
        challenge: Challenge,
        credential_id: str,
        algorithm: str,
        policy_hash: bytes,
        extra: bytes = b"",
    ) -> bytes:
        return SignedMessage(
            operation=operation,
            rp_id=self.rp_id.encode(),
            transaction_id=challenge.transaction_id.encode(),
            challenge=challenge.challenge,
            credential_id=credential_id.encode(),
            algorithm=algorithm.encode(),
            policy_hash=policy_hash,
            extra=extra,
        ).encode()

    def _parse_policy(self, policy_bytes: bytes) -> Policy:
        try:
            policy = Policy.from_bytes(policy_bytes)
        except PolicyError as exc:
            raise ProtocolError("invalid_policy", 422) from exc
        if policy.rp_id != self.rp_id:
            raise ProtocolError("invalid_policy", 422)
        return policy

    @staticmethod
    def _check_ids(*values: str) -> None:
        for value in values:
            if not value or len(value) > MAX_ID_LENGTH or not value.isprintable():
                raise ProtocolError("invalid_identifier", 422)

    @staticmethod
    def _check_key(algorithm: str, public_key: bytes) -> None:
        try:
            crypto.require_algorithm(algorithm)
        except crypto.CryptoError as exc:
            raise ProtocolError("unsupported_algorithm", 422) from exc
        if len(public_key) != crypto.SIZES[algorithm][0]:
            raise ProtocolError("invalid_public_key", 422)

    # -- enrollment invites ----------------------------------------------------

    def issue_invite(self, username: str, ttl: float = INVITE_TTL) -> str:
        """Create a single-use invite for `username` and return its token.
        The token is not stored and cannot be shown again."""
        self._check_ids(username)
        # The fixed prefix keeps a token from starting with "-", which a command
        # line would read as an option. 32 random bytes follow it.
        token = INVITE_PREFIX + secrets.token_urlsafe(32)
        now = self.clock()
        with Session(self.engine) as session, session.begin():
            if session.get(User, username) is not None:
                raise ProtocolError("user_exists", 409)
            session.add(
                EnrollmentInvite(
                    invite_id=secrets.token_hex(8),
                    username=username,
                    token_hash=hashlib.sha256(token.encode()).digest(),
                    expires_at=now + ttl,
                    created_at=now,
                )
            )
        return token

    # -- registration ----------------------------------------------------------

    def register_start(
        self, username: str, invite: str, algorithm: str = crypto.DEFAULT_ALGORITHM
    ) -> Started:
        self._check_ids(username)
        if algorithm not in crypto.ALGORITHMS:
            raise ProtocolError("unsupported_algorithm", 422)
        with Session(self.engine) as session:
            # The invite is checked before the username, so only an invite holder
            # can learn whether a name is taken.
            row = session.scalars(
                select(EnrollmentInvite).where(
                    EnrollmentInvite.token_hash == hashlib.sha256(invite.encode()).digest(),
                    EnrollmentInvite.username == username,
                    EnrollmentInvite.used_at.is_(None),
                    EnrollmentInvite.expires_at > self.clock(),
                )
            ).first()
            if row is None:
                raise ProtocolError("invalid_invite", 403)
            if session.get(User, username) is not None:
                raise ProtocolError("user_exists", 409)
            invite_id = row.invite_id
        return self._issue("register", username, algorithm, invite_id=invite_id)

    def register_complete(
        self,
        transaction_id: str,
        credential_id: str,
        public_key: bytes,
        policy_bytes: bytes,
        signature: bytes,
        device_id: str | None = None,
    ) -> str:
        """Create the account and its first credential; return the username."""
        self._check_ids(credential_id)
        if device_id is not None:
            self._check_ids(device_id)
        challenge = self._consume(transaction_id, "register")
        self._check_key(challenge.algorithm, public_key)
        policy = self._parse_policy(policy_bytes)
        message = self._message(
            Operation.REGISTER,
            challenge,
            credential_id,
            challenge.algorithm,
            policy.digest(),
            extra=hashlib.sha256(public_key).digest(),
        )
        if not crypto.verify(challenge.algorithm, public_key, message, signature):
            raise ProtocolError("invalid_signature", 401)
        now = self.clock()
        try:
            with Session(self.engine) as session, session.begin():
                # Spend the invite in the same transaction that creates the user:
                # concurrent completions on one invite cannot both succeed.
                spent = session.execute(
                    update(EnrollmentInvite)
                    .where(
                        EnrollmentInvite.invite_id == challenge.invite_id,
                        EnrollmentInvite.used_at.is_(None),
                        EnrollmentInvite.expires_at > now,
                    )
                    .values(used_at=now)
                )
                if spent.rowcount != 1:
                    raise ProtocolError("invalid_invite", 403)
                session.add(User(username=challenge.username, created_at=now))
                session.add(
                    Credential(
                        credential_id=credential_id,
                        username=challenge.username,
                        algorithm=challenge.algorithm,
                        public_key=public_key,
                        policy=policy_bytes,
                        policy_hash=policy.digest(),
                        status="active",
                        device_id=device_id,
                        created_at=now,
                    )
                )
                self._append_log(session, challenge.username, "register", {
                    "new": self._new_credential(
                        credential_id, challenge.algorithm, public_key, policy_bytes
                    ),
                    "signatures": [self._evidence(credential_id, message, signature)],
                })
        except IntegrityError as exc:
            raise ProtocolError("already_registered", 409) from exc
        return challenge.username

    # -- login -------------------------------------------------------------------

    def _active_credential(self, session: Session, credential_id: str) -> Credential:
        credential = session.get(Credential, credential_id)
        if credential is None or credential.status != "active":
            raise ProtocolError("unknown_credential", 404)
        return credential

    def login_start(self, username: str, credential_id: str | None = None) -> Started:
        self._apply_due()
        with Session(self.engine) as session:
            query = select(Credential).where(
                Credential.username == username, Credential.status == "active"
            )
            if credential_id is not None:
                query = query.where(Credential.credential_id == credential_id)
                credential = session.scalars(query).first()
            else:
                # Without a named credential, use the oldest one whose policy may
                # log in now; a recovery credential is never chosen by default.
                now = self.clock()
                credential = next(
                    (
                        c
                        for c in session.scalars(query.order_by(Credential.created_at))
                        if self._may_log_in(c, now)
                    ),
                    None,
                )
            if credential is None:
                raise ProtocolError("unknown_credential", 404)
            return self._issue(
                "login", username, credential.algorithm, credential.credential_id
            )

    @staticmethod
    def _may_log_in(credential: Credential, now: float) -> bool:
        policy = Policy.from_bytes(credential.policy)
        return "login" in policy.allowed_ops and (
            policy.not_after is None or now <= policy.not_after
        )

    def login_complete(self, transaction_id: str, credential_id: str, signature: bytes) -> str:
        self._apply_due()
        challenge = self._consume(transaction_id, "login")
        if credential_id != challenge.credential_id:
            raise ProtocolError("credential_mismatch", 400)
        with Session(self.engine) as session:
            credential = self._active_credential(session, credential_id)
            self._enforce_server_policy(credential, Operation.LOGIN)
            message = self._message(
                Operation.LOGIN,
                challenge,
                credential.credential_id,
                credential.algorithm,
                credential.policy_hash,
            )
            valid = crypto.verify(
                credential.algorithm, credential.public_key, message, signature
            )
        if not valid:
            raise ProtocolError("invalid_signature", 401)
        return self._open_session(challenge.username, credential_id)

    # -- sessions ------------------------------------------------------------------

    def _open_session(self, username: str, credential_id: str) -> str:
        token = secrets.token_urlsafe(32)
        now = self.clock()
        with Session(self.engine) as session, session.begin():
            session.add(
                AuthSession(
                    token_hash=hashlib.sha256(token.encode()).digest(),
                    username=username,
                    credential_id=credential_id,
                    expires_at=now + SESSION_TTL,
                    created_at=now,
                )
            )
        return token

    def session_info(self, token: str) -> tuple[str, str, float]:
        """Return (username, credential_id, expires_at) for a live session.
        Unknown and expired tokens fail identically."""
        with Session(self.engine) as session:
            row = session.get(AuthSession, hashlib.sha256(token.encode()).digest())
            if row is None or row.expires_at <= self.clock():
                raise ProtocolError("invalid_session", 401)
            return row.username, row.credential_id, row.expires_at

    def account_credentials(self, token: str) -> list[dict]:
        """Every credential of the session's account, oldest first. Read-only: a
        session can see the account but not change it (ADR 0009)."""
        self._apply_due()
        username, _, _ = self.session_info(token)
        with Session(self.engine) as session:
            rows = session.scalars(
                select(Credential)
                .where(Credential.username == username)
                .order_by(Credential.created_at, Credential.credential_id)
            ).all()
            return [
                {
                    "credential_id": c.credential_id,
                    "status": c.status,
                    "algorithm": c.algorithm,
                    "device_id": c.device_id,
                    "allowed_ops": sorted(Policy.from_bytes(c.policy).allowed_ops),
                    "created_at": c.created_at,
                    "replaced_by": c.replaced_by,
                }
                for c in rows
            ]

    def logout(self, token: str) -> None:
        self.session_info(token)
        with Session(self.engine) as session, session.begin():
            session.execute(
                delete(AuthSession).where(
                    AuthSession.token_hash == hashlib.sha256(token.encode()).digest()
                )
            )

    def _enforce_server_policy(self, credential: Credential, operation: Operation) -> None:
        try:
            Policy.from_bytes(credential.policy).check(
                operation, self.rp_id, self.clock(), 0
            )
        except PolicyError as exc:
            raise ProtocolError("policy_violation", 403) from exc

    # -- migration and enrollment (ADR 0006, ADR 0009) ------------------------------

    def _verify_signers(
        self,
        session: Session,
        challenge: Challenge,
        operation: Operation,
        extra: bytes,
        authorizer_signature: bytes,
        cosignatures: list[tuple[str, bytes]],
    ) -> tuple[str, str, int, list[dict]]:
        """Check the authorizer and co-signers of an account change; return
        (username, authorizer id, delay, evidence for the log). Every signer must be a distinct active
        credential of the account whose policy allows `operation` and whose
        signature over the operation's message verifies. Together they must
        number min(largest quorum among them, active credentials) (plan B1);
        the change waits for the longest delay among them (plan A3)."""
        authorizer = self._active_credential(session, challenge.credential_id)
        signers = [(authorizer, authorizer_signature)]
        for credential_id, signature in cosignatures:
            if credential_id in {c.credential_id for c, _ in signers}:
                raise ProtocolError("invalid_cosignature", 422)
            cosigner = self._active_credential(session, credential_id)
            if cosigner.username != authorizer.username:
                raise ProtocolError("unknown_credential", 404)
            signers.append((cosigner, signature))
        quorum, delay, valid, evidence = 1, 0, True, []
        for credential, signature in signers:
            self._enforce_server_policy(credential, operation)
            policy = Policy.from_bytes(credential.policy)
            quorum, delay = max(quorum, policy.quorum), max(delay, policy.delay_seconds)
            signed = self._message(
                operation, challenge, credential.credential_id, credential.algorithm,
                credential.policy_hash, extra=extra,
            )
            valid = crypto.verify(credential.algorithm, credential.public_key, signed, signature) and valid
            evidence.append(self._evidence(credential.credential_id, signed, signature))
        if not valid:
            raise ProtocolError("invalid_signature", 401)
        active = session.scalar(
            select(func.count())
            .select_from(Credential)
            .where(Credential.username == authorizer.username, Credential.status == "active")
        )
        if len(signers) < min(quorum, active):
            # Migration takes no co-signatures, so it is simply not allowed here.
            code = "policy_violation" if operation is Operation.MIGRATE else "quorum_not_met"
            raise ProtocolError(code, 403)
        return authorizer.username, authorizer.credential_id, delay, evidence

    def _start_account_change(
        self, purpose: str, username: str, credential_id: str, algorithm: str
    ) -> Started:
        """Issue a challenge for an account change that `credential_id` will authorize."""
        self._apply_due()
        if algorithm not in crypto.ALGORITHMS:
            raise ProtocolError("unsupported_algorithm", 422)
        with Session(self.engine) as session:
            credential = self._active_credential(session, credential_id)
            if credential.username != username:
                raise ProtocolError("unknown_credential", 404)
            head = self._log_head(session, username)
        return self._issue(purpose, username, algorithm, credential_id, log_head=head)

    def migrate_start(
        self, username: str, old_credential_id: str, new_algorithm: str = crypto.DEFAULT_ALGORITHM
    ) -> Started:
        return self._start_account_change("migrate", username, old_credential_id, new_algorithm)

    def enroll_start(
        self, username: str, authorizer_id: str, new_algorithm: str = crypto.DEFAULT_ALGORITHM
    ) -> Started:
        return self._start_account_change("enroll", username, authorizer_id, new_algorithm)

    def migrate_complete(
        self,
        transaction_id: str,
        new_credential_id: str,
        new_public_key: bytes,
        new_policy_bytes: bytes,
        old_signature: bytes,
        new_signature: bytes,
        new_device_id: str | None = None,
    ) -> str:
        """Activate a new credential authorized by the old one; revoke the old."""
        return self._add_authorized_credential(
            Operation.MIGRATE, transaction_id, new_credential_id, new_public_key,
            new_policy_bytes, old_signature, new_signature, new_device_id,
        ).credential_id

    def enroll_complete(
        self,
        transaction_id: str,
        new_credential_id: str,
        new_public_key: bytes,
        new_policy_bytes: bytes,
        authorizer_signature: bytes,
        new_signature: bytes,
        new_device_id: str | None = None,
        cosignatures: list[tuple[str, bytes]] = (),
    ) -> ChangeResult:
        """Add a credential to the account, authorized by an existing one (and
        co-signers if the quorum needs them), which stays active. Pending if a
        signer's policy has a delay."""
        return self._add_authorized_credential(
            Operation.ENROLL, transaction_id, new_credential_id, new_public_key,
            new_policy_bytes, authorizer_signature, new_signature, new_device_id,
            list(cosignatures),
        )

    def _add_authorized_credential(
        self,
        operation: Operation,
        transaction_id: str,
        new_credential_id: str,
        new_public_key: bytes,
        new_policy_bytes: bytes,
        authorizer_signature: bytes,
        new_signature: bytes,
        new_device_id: str | None,
        cosignatures: list[tuple[str, bytes]] | None = None,
    ) -> ChangeResult:
        """Verify the authorizer's signature over the new credential's binding and
        the new key's proof of possession, then add the new credential. Migration
        also revokes the authorizer, in the same transaction."""
        self._apply_due()
        self._check_ids(new_credential_id)
        if new_device_id is not None:
            self._check_ids(new_device_id)
        challenge = self._consume(transaction_id, operation.name.lower())
        self._check_key(challenge.algorithm, new_public_key)
        new_policy = self._parse_policy(new_policy_bytes)
        with Session(self.engine) as session:
            username, authorizer_id, delay, evidence = self._verify_signers(
                session, challenge, operation,
                history_binding(
                    migration_binding(
                        new_credential_id, challenge.algorithm, new_public_key, new_policy.digest()
                    ),
                    challenge.log_head or GENESIS,
                ),
                authorizer_signature, cosignatures or [],
            )
        if delay and operation is Operation.MIGRATE:
            # Migration is immediate, so a delayed credential would skip its delay.
            raise ProtocolError("policy_violation", 403)
        # The new key proves possession by signing a registration message that
        # carries the same transaction and challenge.
        proof = self._message(
            Operation.REGISTER,
            challenge,
            new_credential_id,
            challenge.algorithm,
            new_policy.digest(),
            extra=hashlib.sha256(new_public_key).digest(),
        )
        if not crypto.verify(challenge.algorithm, new_public_key, proof, new_signature):
            raise ProtocolError("invalid_signature", 401)
        evidence.append(self._evidence(new_credential_id, proof, new_signature))
        now = self.clock()
        change = None
        try:
            with Session(self.engine) as session, session.begin():
                self._lock_account(session, username)
                self._require_head(session, username, challenge)
                if operation is Operation.MIGRATE:
                    result = session.execute(
                        update(Credential)
                        .where(
                            Credential.credential_id == authorizer_id,
                            Credential.status == "active",
                        )
                        .values(status="revoked", replaced_by=new_credential_id)
                    )
                    if result.rowcount != 1:
                        raise ProtocolError("unknown_credential", 404)
                    # A revoked credential's sessions end with it.
                    session.execute(
                        delete(AuthSession).where(AuthSession.credential_id == authorizer_id)
                    )
                session.add(
                    Credential(
                        credential_id=new_credential_id,
                        username=username,
                        algorithm=challenge.algorithm,
                        public_key=new_public_key,
                        policy=new_policy_bytes,
                        policy_hash=new_policy.digest(),
                        status="pending" if delay else "active",
                        device_id=new_device_id,
                        created_at=now,
                    )
                )
                if delay:
                    change = self._record_change(
                        session, username, "enroll", authorizer_id, new_credential_id, now, delay
                    )
                self._append_log(session, username, operation.name.lower(), {
                    "authorizer_id": authorizer_id,
                    "new": self._new_credential(
                        new_credential_id, challenge.algorithm, new_public_key, new_policy_bytes
                    ),
                    "status": "pending" if delay else "active",
                    **({"change_id": change, "effective_at": now + delay} if delay else {}),
                    "signatures": evidence,
                })
        except IntegrityError as exc:
            raise ProtocolError("already_registered", 409) from exc
        if delay:
            return ChangeResult(new_credential_id, "pending", change, now + delay)
        return ChangeResult(new_credential_id, "active")

    # -- revocation (ADR 0009) --------------------------------------------------------

    def revoke_start(self, username: str, authorizer_id: str) -> Started:
        return self._start_account_change(
            "revoke", username, authorizer_id, crypto.DEFAULT_ALGORITHM
        )

    def revoke_complete(
        self,
        transaction_id: str,
        target_id: str,
        signature: bytes,
        cosignatures: list[tuple[str, bytes]] = (),
    ) -> ChangeResult:
        """Revoke `target_id`, authorized by the credential the challenge was
        issued to. The target must be an active credential of the same account
        and must not be its last one. Pending if the authorizer has a delay."""
        self._apply_due()
        self._check_ids(target_id)
        challenge = self._consume(transaction_id, "revoke")
        with Session(self.engine) as session:
            username, authorizer_id, delay, evidence = self._verify_signers(
                session, challenge, Operation.REVOKE,
                history_binding(revocation_binding(target_id), challenge.log_head or GENESIS),
                signature, list(cosignatures),
            )
        now = self.clock()
        with Session(self.engine) as session, session.begin():
            # Lock the account first, so concurrent revocations are serialized
            # and cannot together remove every active credential.
            self._lock_account(session, username)
            self._require_head(session, username, challenge)

            def active(credential_id: str) -> bool:
                credential = session.get(Credential, credential_id)
                return (
                    credential is not None
                    and credential.username == username
                    and credential.status == "active"
                )

            # The authorizer may have been revoked while this request waited.
            if not active(authorizer_id) or not active(target_id):
                raise ProtocolError("unknown_credential", 404)
            remaining = session.scalar(
                select(func.count())
                .select_from(Credential)
                .where(Credential.username == username, Credential.status == "active")
            )
            if remaining <= 1:
                raise ProtocolError("last_credential", 409)
            change = None
            if delay:
                change = self._record_change(
                    session, username, "revoke", authorizer_id, target_id, now, delay
                )
            else:
                self._revoke(session, target_id)
            self._append_log(session, username, "revoke", {
                "authorizer_id": authorizer_id,
                "target_id": target_id,
                "status": "pending" if delay else "revoked",
                **({"change_id": change, "effective_at": now + delay} if delay else {}),
                "signatures": evidence,
            })
        if delay:
            return ChangeResult(target_id, "pending", change, now + delay)
        return ChangeResult(target_id, "revoked")

    # -- pending changes (plan A3) ------------------------------------------------------

    @staticmethod
    def _lock_account(session: Session, username: str) -> None:
        """Serialize account changes: concurrent requests wait for this row."""
        session.execute(
            update(User).where(User.username == username).values(username=User.username)
        )

    @staticmethod
    def _evidence(credential_id: str, message: bytes, signature: bytes) -> dict:
        return {
            "credential_id": credential_id,
            "message": crypto.b64e(message),
            "signature": crypto.b64e(signature),
        }

    @staticmethod
    def _new_credential(credential_id: str, algorithm: str, public_key: bytes, policy: bytes) -> dict:
        return {
            "credential_id": credential_id,
            "algorithm": algorithm,
            "public_key": crypto.b64e(public_key),
            "policy": crypto.b64e(policy),
        }

    @staticmethod
    def _log_head(session: Session, username: str) -> str:
        """Hash of the account's newest log entry (64 zeros before the first)."""
        head = session.scalar(
            select(AccountLogEntry.entry_hash)
            .where(AccountLogEntry.username == username)
            .order_by(AccountLogEntry.seq.desc())
            .limit(1)
        )
        return head or GENESIS

    @classmethod
    def _require_head(cls, session: Session, username: str, challenge: Challenge) -> None:
        """Under the account lock: the log must not have moved since the challenge
        was issued, because the signatures commit to that head (plan H3)."""
        if challenge.log_head is None or cls._log_head(session, username) != challenge.log_head:
            raise ProtocolError("stale_history", 409)

    def _append_log(self, session: Session, username: str, kind: str, fields: dict) -> str:
        """Append an entry to the account's hash-chained log and return its hash.
        The caller holds the account lock (or created the account in this
        transaction), so sequence numbers have no gaps."""
        last = session.scalars(
            select(AccountLogEntry)
            .where(AccountLogEntry.username == username)
            .order_by(AccountLogEntry.seq.desc())
            .limit(1)
        ).first()
        seq, previous = (0, GENESIS) if last is None else (last.seq + 1, last.entry_hash)
        now = self.clock()
        data = encode_entry(
            {"seq": seq, "prev": previous, "time": now, "rp_id": self.rp_id, "kind": kind, **fields}
        )
        digest = entry_hash(previous, data)
        session.add(
            AccountLogEntry(
                username=username, seq=seq, entry=data.decode("utf-8"), entry_hash=digest,
                created_at=now,
            )
        )
        return digest

    @staticmethod
    def _revoke(session: Session, credential_id: str) -> None:
        session.execute(
            update(Credential)
            .where(Credential.credential_id == credential_id)
            .values(status="revoked")
        )
        session.execute(delete(AuthSession).where(AuthSession.credential_id == credential_id))

    @staticmethod
    def _record_change(
        session: Session, username: str, operation: str, authorizer_id: str, target_id: str,
        now: float, delay: int,
    ) -> str:
        change_id = "chg-" + secrets.token_hex(8)
        session.add(
            PendingChange(
                change_id=change_id,
                username=username,
                operation=operation,
                authorizer_id=authorizer_id,
                target_id=target_id,
                status="pending",
                effective_at=now + delay,
                created_at=now,
            )
        )
        return change_id

    def _apply_due(self) -> None:
        """Apply every pending change whose time has come, oldest first."""
        now = self.clock()
        with Session(self.engine) as session:
            due = session.scalars(
                select(PendingChange.change_id)
                .where(PendingChange.status == "pending", PendingChange.effective_at <= now)
                .order_by(PendingChange.effective_at, PendingChange.created_at)
            ).all()
        for change_id in due:
            self._apply_change(change_id, now)

    def _apply_change(self, change_id: str, now: float) -> None:
        with Session(self.engine) as session, session.begin():
            change = session.get(PendingChange, change_id)
            self._lock_account(session, change.username)
            session.refresh(change)
            if change.status != "pending":
                return  # applied or vetoed while we waited for the lock

            def active(credential_id: str) -> bool:
                credential = session.get(Credential, credential_id)
                return (
                    credential is not None
                    and credential.username == change.username
                    and credential.status == "active"
                )

            outcome = "failed"
            if active(change.authorizer_id):
                if change.operation == "enroll":
                    new = session.get(Credential, change.target_id)
                    if new is not None and new.status == "pending":
                        new.status = "active"
                        outcome = "applied"
                elif active(change.target_id):
                    remaining = session.scalar(
                        select(func.count())
                        .select_from(Credential)
                        .where(
                            Credential.username == change.username, Credential.status == "active"
                        )
                    )
                    if remaining > 1:
                        self._revoke(session, change.target_id)
                        outcome = "applied"
            if outcome == "failed" and change.operation == "enroll":
                new = session.get(Credential, change.target_id)
                if new is not None and new.status == "pending":
                    new.status = "cancelled"
            change.status = outcome
            change.resolved_at = now
            self._append_log(
                session, change.username, "apply" if outcome == "applied" else "fail",
                {"change_id": change.change_id},
            )

    def veto_start(self, username: str, authorizer_id: str) -> Started:
        return self._start_account_change("veto", username, authorizer_id, crypto.DEFAULT_ALGORITHM)

    def veto_complete(self, transaction_id: str, change_id: str, signature: bytes) -> str:
        """Cancel a pending change of the authorizer's account. One signature and
        no delay: cancelling is always safe. Unknown, other-account, applied and
        already-vetoed changes all fail identically."""
        self._apply_due()  # a change whose time has come is applied, not vetoed
        self._check_ids(change_id)
        challenge = self._consume(transaction_id, "veto")
        with Session(self.engine) as session:
            authorizer = self._active_credential(session, challenge.credential_id)
            self._enforce_server_policy(authorizer, Operation.VETO)
            message = self._message(
                Operation.VETO,
                challenge,
                authorizer.credential_id,
                authorizer.algorithm,
                authorizer.policy_hash,
                extra=history_binding(veto_binding(change_id), challenge.log_head or GENESIS),
            )
            valid = crypto.verify(authorizer.algorithm, authorizer.public_key, message, signature)
            username, vetoer_id = authorizer.username, authorizer.credential_id
        if not valid:
            raise ProtocolError("invalid_signature", 401)
        now = self.clock()
        with Session(self.engine) as session, session.begin():
            self._lock_account(session, username)
            self._require_head(session, username, challenge)
            change = session.get(PendingChange, change_id)
            if change is None or change.username != username or change.status != "pending":
                raise ProtocolError("unknown_change", 404)
            change.status = "vetoed"
            change.resolved_at = now
            if change.operation == "enroll":
                new = session.get(Credential, change.target_id)
                if new is not None and new.status == "pending":
                    new.status = "cancelled"
            self._append_log(session, username, "veto", {
                "change_id": change_id,
                "signatures": [self._evidence(vetoer_id, message, signature)],
            })
        return change_id

    def account_log(self, token: str) -> dict:
        """The session's account's hash-chained log: each entry's exact JSON
        text and hash, and the head (ADR 0011)."""
        self._apply_due()
        username, _, _ = self.session_info(token)
        with Session(self.engine) as session:
            rows = session.scalars(
                select(AccountLogEntry)
                .where(AccountLogEntry.username == username)
                .order_by(AccountLogEntry.seq)
            ).all()
            return {
                "entries": [{"entry": r.entry, "hash": r.entry_hash} for r in rows],
                "head": {"seq": rows[-1].seq, "hash": rows[-1].entry_hash} if rows else None,
            }

    def account_pending_changes(self, token: str) -> list[dict]:
        """The session's account's pending changes, soonest first."""
        self._apply_due()
        username, _, _ = self.session_info(token)
        with Session(self.engine) as session:
            rows = session.scalars(
                select(PendingChange)
                .where(PendingChange.username == username, PendingChange.status == "pending")
                .order_by(PendingChange.effective_at, PendingChange.created_at)
            ).all()
            return [
                {
                    "change_id": c.change_id,
                    "operation": c.operation,
                    "authorizer_id": c.authorizer_id,
                    "target_id": c.target_id,
                    "effective_at": c.effective_at,
                }
                for c in rows
            ]

    # -- inspection ----------------------------------------------------------------

    def credential_status(self, credential_id: str) -> tuple[str, str | None, str | None]:
        self._apply_due()
        with Session(self.engine) as session:
            credential = session.get(Credential, credential_id)
            if credential is None:
                raise ProtocolError("unknown_credential", 404)
            return credential.status, credential.replaced_by, credential.device_id
