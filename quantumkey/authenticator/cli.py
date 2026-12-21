"""Command-line authenticator.

    python -m quantumkey.authenticator.cli --vault vault.sqlite3 register alice --invite <token>
    python -m quantumkey.authenticator.cli --vault vault.sqlite3 login alice
    python -m quantumkey.authenticator.cli --vault vault.sqlite3 list
    python -m quantumkey.authenticator.cli --vault vault.sqlite3 migrate alice <old-credential-id>
    python -m quantumkey.authenticator.cli --vault vault.sqlite3 delete <credential-id>
    python -m quantumkey.authenticator.cli --vault vault.sqlite3 enroll alice <credential-id> --new-vault phone.sqlite3
    python -m quantumkey.authenticator.cli --vault phone.sqlite3 revoke alice <lost-id> --with <credential-id>
    python -m quantumkey.authenticator.cli --vault phone.sqlite3 devices alice
    python -m quantumkey.authenticator.cli --vault phone.sqlite3 veto alice <change-id>
    python -m quantumkey.authenticator.cli --vault phone.sqlite3 audit alice
    python -m quantumkey.authenticator.cli --vault vault.sqlite3 change-pin [--time-cost 2 --memory-kib 131072]

The invite comes from the server operator (`python -m quantumkey.server.admin invite alice`).
The PIN comes from the QK_PIN environment variable or an interactive prompt,
and for change-pin and the vault created by enroll the new PIN from
QK_NEW_PIN or a prompt (asked twice). `enroll` adds a credential in another
vault, authorized by one in this vault; `revoke` revokes any credential of the
account, authorized by one in this vault (ADR 0009).
`migrate` creates the new credential inside a virtual token process, so it
only demonstrates the flow within a single command (the token does not persist).
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from datetime import datetime, timezone

import httpx

from quantumkey import crypto
from quantumkey.authenticator.audit import AuditError, verify_log
from quantumkey.authenticator.client import AuthClient, ServerRejected
from quantumkey.authenticator.core import SigningRefused
from quantumkey.authenticator.software import SoftwareSigner
from quantumkey.authenticator.token import VirtualToken
from quantumkey.authenticator.vault import DEFAULT_KDF, KdfParams, VaultError
from quantumkey.protocol.policy import RECOVERY_OPS, Policy


def _pin() -> str:
    return os.environ.get("QK_PIN") or getpass.getpass("Vault PIN: ")


def _new_pin() -> str:
    if os.environ.get("QK_NEW_PIN"):
        return os.environ["QK_NEW_PIN"]
    first = getpass.getpass("New PIN: ")
    if first != getpass.getpass("Repeat new PIN: "):
        raise VaultError("the new PINs do not match")
    return first


def _when(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _pending(change: dict | None) -> str:
    """'; pending until <time>, change <id>' for a delayed change, else ''."""
    if not change or change.get("status") != "pending":
        return ""
    return f"; pending until {_when(change['effective_at'])}, change {change['change_id']}"


def _cosigners(paths: list[str] | None) -> list[tuple[str, SoftwareSigner]]:
    """One co-signer per --cosign-vault: the vault's only credential, unlocked
    with QK_COSIGN_PIN or a prompt."""
    cosigners = []
    for path in paths or []:
        pin = os.environ.get("QK_COSIGN_PIN") or getpass.getpass(f"PIN for {path}: ")
        signer = SoftwareSigner(path, pin)
        held = signer.vault.list_credentials()
        if len(held) != 1:
            raise VaultError(f"{path} must hold exactly one credential to co-sign")
        cosigners.append((held[0].credential_id, signer))
    return cosigners


def _own_credential(args: argparse.Namespace, signer: SoftwareSigner) -> str | None:
    """The credential to sign in with: the one named, else this vault's only
    credential (on an enrolled device the account's oldest credential may live
    elsewhere), else none and the server chooses."""
    if args.credential_id:
        return args.credential_id
    held = signer.vault.list_credentials()
    return held[0].credential_id if len(held) == 1 else None


def _verify(
    args: argparse.Namespace, client: AuthClient, signer: SoftwareSigner, credential_id: str | None
):
    """Verify the account log (and the server's credential list against it),
    then pin the verified head so a later rewrite is detected (ADR 0011).
    Raises AuditError on a bad log."""
    key = f"log-head:{args.rp_id}:{args.username}"
    pinned = signer.vault.get_meta(key)
    token = client.login(args.username, signer, credential_id)
    own = signer.public_credential(client.last_login_credential)
    try:
        log = client.account_log(token)
        listing = client.credentials(token)
    finally:
        client.logout(token)
    seq, _, digest = pinned.partition(":") if pinned else ("", "", "")
    result = verify_log(
        log["entries"], args.rp_id, server_credentials=listing,
        pinned=(int(seq), digest) if pinned else None,
        anchor=(own.credential_id, own.public_key),
    )
    signer.vault.set_meta(key, f"{result.head_seq}:{result.head_hash}")
    return result


def _verified_head(
    args: argparse.Namespace, client: AuthClient, signer: SoftwareSigner, credential_id: str | None
) -> str | None:
    """The log head to sign an account change on: the one just verified, or
    None when this credential cannot sign in to audit (a recovery credential),
    in which case the change is signed on the server's head (plan H5)."""
    try:
        return _verify(args, client, signer, credential_id).head_hash
    except SigningRefused:
        print(
            "note: this credential cannot sign in to audit the log; signing on the server's log head",
            file=sys.stderr,
        )
        return None


def _audit(args: argparse.Namespace, client: AuthClient, signer: SoftwareSigner) -> int:
    try:
        result = _verify(args, client, signer, _own_credential(args, signer))
    except AuditError as exc:
        print(f"AUDIT FAILED: {exc}", file=sys.stderr)
        return 1
    counts: dict[str, int] = {}
    for status in result.statuses.values():
        counts[status] = counts.get(status, 0) + 1
    summary = ", ".join(f"{n} {status}" for status, n in sorted(counts.items()))
    print(f"log verified: {result.head_seq + 1} entries, head {result.head_hash[:16]}")
    print(f"credentials: {summary}; pending changes: {len(result.pending_changes)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="quantumkey")
    parser.add_argument("--server", default="http://127.0.0.1:8000")
    parser.add_argument("--rp-id", default="quantumkey.local")
    parser.add_argument("--vault", default="quantumkey-vault.sqlite3")
    commands = parser.add_subparsers(dest="command", required=True)

    register = commands.add_parser("register")
    register.add_argument("username")
    register.add_argument(
        "--invite", required=True,
        help="one-time invite from the server operator (use --invite=<token> if it starts with '-')",
    )
    register.add_argument("--algorithm", choices=crypto.ALGORITHMS, default=crypto.DEFAULT_ALGORITHM)
    register.add_argument(
        "--quorum", type=int, default=1,
        help="account changes this credential signs need this many devices (default 1)",
    )
    login = commands.add_parser("login")
    login.add_argument("username")
    login.add_argument("--credential-id")
    commands.add_parser("list")
    migrate = commands.add_parser("migrate")
    migrate.add_argument("username")
    migrate.add_argument("credential_id")
    enroll = commands.add_parser(
        "enroll", help="add a credential in another vault, authorized by one in this vault"
    )
    enroll.add_argument("username")
    enroll.add_argument("credential_id", help="the authorizing credential in this vault")
    enroll.add_argument("--new-vault", required=True, help="vault for the new credential")
    enroll.add_argument("--algorithm", choices=crypto.ALGORITHMS, default=crypto.DEFAULT_ALGORITHM)
    enroll.add_argument(
        "--quorum", type=int, default=1,
        help="account changes the new credential signs need this many devices (default 1)",
    )
    enroll.add_argument(
        "--cosign-vault", action="append",
        help="vault of another device that co-signs (repeatable; PIN from QK_COSIGN_PIN)",
    )
    enroll.add_argument(
        "--recovery", action="store_true",
        help="a recovery credential: may enroll and revoke, never log in; keep it offline",
    )
    enroll.add_argument(
        "--delay-hours", type=float, default=72.0,
        help="with --recovery: how long its changes wait, open to veto (default 72)",
    )
    revoke = commands.add_parser(
        "revoke", help="revoke a credential of the account, authorized by one in this vault"
    )
    revoke.add_argument("username")
    revoke.add_argument("target_id", help="the credential to revoke")
    revoke.add_argument("--with", dest="authorizer_id", required=True,
                        help="the authorizing credential in this vault")
    revoke.add_argument(
        "--cosign-vault", action="append",
        help="vault of another device that co-signs (repeatable; PIN from QK_COSIGN_PIN)",
    )
    veto = commands.add_parser("veto", help="cancel a pending change of the account")
    veto.add_argument("username")
    veto.add_argument("change_id")
    veto.add_argument("--with", dest="credential_id", help="vetoing credential in this vault")
    audit = commands.add_parser(
        "audit", help="verify the account's change log and pin its head in this vault"
    )
    audit.add_argument("username")
    audit.add_argument("--credential-id", help="credential in this vault to sign in with")
    devices = commands.add_parser("devices", help="list the account's credentials")
    devices.add_argument("username")
    devices.add_argument("--credential-id", help="credential in this vault to sign in with")
    delete = commands.add_parser("delete", help="delete a credential from this vault")
    delete.add_argument("credential_id")
    change_pin = commands.add_parser(
        "change-pin",
        help="re-encrypt every credential under a new PIN and Argon2id parameters "
        "(see python -m quantumkey.authenticator.calibrate)",
    )
    change_pin.add_argument("--time-cost", type=int, default=DEFAULT_KDF.time_cost)
    change_pin.add_argument("--memory-kib", type=int, default=DEFAULT_KDF.memory_kib)
    change_pin.add_argument("--parallelism", type=int, default=DEFAULT_KDF.parallelism)

    args = parser.parse_args(argv)
    try:
        pin = _pin()
        signer = SoftwareSigner(args.vault, pin)
        if args.command == "list":
            for item in signer.vault.list_credentials():
                print(f"{item.credential_id}\t{item.algorithm}")
            return 0
        if args.command == "delete":
            try:
                signer.delete_credential(args.credential_id)
            except KeyError:
                print(f"error: unknown credential: {args.credential_id}", file=sys.stderr)
                return 1
            print(f"deleted {args.credential_id} from the vault")
            print("note: it is still active on the server; revoke it there with `revoke`")
            return 0
        if args.command == "change-pin":
            kdf = KdfParams(args.time_cost, args.memory_kib, args.parallelism)
            kdf.check()
            count = signer.vault.change_pin(pin, _new_pin(), kdf=kdf)
            print(f"PIN changed for {count} credential(s)")
            return 0
        with httpx.Client(base_url=args.server, timeout=10) as http:
            client = AuthClient(http, args.rp_id)
            if args.command == "register":
                policy = Policy(rp_id=args.rp_id, quorum=args.quorum)
                print(
                    "registered",
                    client.register(
                        args.username, signer, args.algorithm, policy, invite=args.invite
                    ),
                )
            elif args.command == "login":
                client.login(args.username, signer, _own_credential(args, signer))
                print("login ok")
            elif args.command == "audit":
                return _audit(args, client, signer)
            elif args.command == "devices":
                token = client.login(args.username, signer, _own_credential(args, signer))
                try:
                    held = {c.credential_id for c in signer.vault.list_credentials()}
                    print("credential_id\tstatus\talgorithm\tdevice_id\tallowed_ops")
                    for c in client.credentials(token):
                        mark = "\t(this vault)" if c["credential_id"] in held else ""
                        print(
                            f"{c['credential_id']}\t{c['status']}\t{c['algorithm']}\t"
                            f"{c['device_id'] or '-'}\t{','.join(c['allowed_ops'])}{mark}"
                        )
                    pending = client.pending_changes(token)
                    if pending:
                        print("pending changes (veto with: veto <username> <change-id>):")
                    for p in pending:
                        print(
                            f"{p['change_id']}\t{p['operation']}\t{p['target_id']}\t"
                            f"by {p['authorizer_id']}\tat {_when(p['effective_at'])}"
                        )
                finally:
                    client.logout(token)
            elif args.command == "enroll":
                head = _verified_head(args, client, signer, args.credential_id)
                new_signer = SoftwareSigner(args.new_vault, _new_pin())
                policy = (
                    Policy(
                        rp_id=args.rp_id,
                        allowed_ops=RECOVERY_OPS,
                        delay_seconds=round(args.delay_hours * 3600),
                    )
                    if args.recovery
                    else Policy(rp_id=args.rp_id, quorum=args.quorum)
                )
                new_id = client.enroll(
                    args.username, args.credential_id, signer, new_signer, args.algorithm, policy,
                    _cosigners(args.cosign_vault), expected_head=head,
                )
                kind = " (recovery credential: keep this vault offline)" if args.recovery else ""
                print(f"enrolled {new_id} in {args.new_vault}{kind}{_pending(client.last_change)}")
            elif args.command == "revoke":
                head = _verified_head(args, client, signer, args.authorizer_id)
                client.revoke(
                    args.username, args.authorizer_id, signer, args.target_id,
                    _cosigners(args.cosign_vault), expected_head=head,
                )
                pending = _pending(client.last_change)
                print(f"revoke of {args.target_id}{pending}" if pending else f"revoked {args.target_id}")
            elif args.command == "veto":
                authorizer = _own_credential(args, signer)
                if authorizer is None:
                    print("error: this vault holds several credentials; pass --with", file=sys.stderr)
                    return 1
                head = _verified_head(args, client, signer, authorizer)
                vetoed = client.veto(args.username, authorizer, signer, args.change_id, expected_head=head)
                print(f"vetoed {vetoed}")
            elif args.command == "migrate":
                head = _verified_head(args, client, signer, args.credential_id)
                with VirtualToken() as token:
                    new_id = client.migrate(
                        args.username, args.credential_id, signer, token, expected_head=head
                    )
                    print("migrated to virtual-token credential", new_id)
                    client.login(args.username, token)
                    print("login with migrated credential ok")
    except AuditError as exc:
        print(f"AUDIT FAILED: {exc}; no change was made", file=sys.stderr)
        return 1
    except (ServerRejected, SigningRefused, VaultError, httpx.HTTPError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
