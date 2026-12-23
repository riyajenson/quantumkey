"""Load test of the relying party (Phase 6): login throughput, latency
percentiles and error rate.

The server runs in its own uvicorn process (one worker) on loopback, so the
client's signing does not compete with it for the interpreter. Users sign with
in-memory ML-DSA keys: the vault's Argon2id unlock is a client-side cost that
`quantumkey.bench` measures separately and would only hide the server here.
Rate limiting is off in the server under test, because every worker shares one
client IP; the limiter itself is tested in tests/server/test_limits.py.

    python -m quantumkey.loadtest --users 20 --workers 8 --duration 30
    python -m quantumkey.loadtest --database-url postgresql+psycopg://...   # a qk_* test database

A login is `/auth/login/start` plus `/auth/login/complete`; its latency is
measured from the first request to the second response. Prints JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx

from quantumkey import crypto
from quantumkey.protocol.message import Operation, SignedMessage
from quantumkey.protocol.policy import Policy
from quantumkey.server.service import RelyingParty

RP_ID = "quantumkey.local"


def server_app():
    """uvicorn factory for the server under test (rate limiting off)."""
    from quantumkey.server.app import create_app

    return create_app(os.environ["QK_LOADTEST_DATABASE_URL"], rp_id=RP_ID, rate_limit=None)


def percentile(samples: list[float], p: float) -> float:
    """Nearest-rank percentile (p in 0..100) of a non-empty list."""
    ordered = sorted(samples)
    rank = max(1, -(-len(ordered) * p // 100))  # ceil(n * p / 100), at least 1
    return ordered[int(rank) - 1]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _message(operation: Operation, started: dict, cred_id: str, algorithm: str,
             policy: Policy, extra: bytes = b"") -> bytes:
    return SignedMessage(
        operation=operation, rp_id=started["rp_id"].encode(),
        transaction_id=started["transaction_id"].encode(),
        challenge=crypto.b64d(started["challenge"]), credential_id=cred_id.encode(),
        algorithm=algorithm.encode(), policy_hash=policy.digest(), extra=extra,
    ).encode()


class _User:
    def __init__(self, name: str, algorithm: str) -> None:
        self.name = name
        self.algorithm = algorithm
        self.credential_id = "lt-" + hashlib.sha256(name.encode()).hexdigest()[:16]
        self.public_key, self._private_key = crypto.generate_keypair(algorithm)
        self.policy = Policy(rp_id=RP_ID, max_signs_per_minute=1_000_000)

    def sign(self, operation: Operation, started: dict, extra: bytes = b"") -> str:
        message = _message(operation, started, self.credential_id, self.algorithm, self.policy, extra)
        return crypto.b64e(crypto.sign(self.algorithm, self._private_key, message))

    def register(self, http: httpx.Client, invite: str) -> None:
        started = _ok(http.post("/auth/register/start", json={
            "username": self.name, "invite": invite, "algorithm": self.algorithm}))
        _ok(http.post("/auth/register/complete", json={
            "transaction_id": started["transaction_id"], "credential_id": self.credential_id,
            "public_key": crypto.b64e(self.public_key),
            "policy": crypto.b64e(self.policy.canonical_bytes()),
            "signature": self.sign(Operation.REGISTER, started,
                                   hashlib.sha256(self.public_key).digest()),
        }))

    def login(self, http: httpx.Client) -> None:
        started = _ok(http.post("/auth/login/start", json={"username": self.name}))
        _ok(http.post("/auth/login/complete", json={
            "transaction_id": started["transaction_id"], "credential_id": self.credential_id,
            "signature": self.sign(Operation.LOGIN, started),
        }))


class _Refused(Exception):
    pass


def _ok(response: httpx.Response) -> dict:
    if response.status_code >= 400:
        raise _Refused(f"{response.status_code}")
    return response.json()


def run(database_url: str, users: int, workers: int, duration: float, algorithm: str,
        warmup: float = 2.0) -> dict:
    port = _free_port()
    env = dict(os.environ, QK_LOADTEST_DATABASE_URL=database_url)
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "quantumkey.loadtest:server_app", "--factory",
         "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(300):  # wait up to 30 s for the server to accept connections
            try:
                httpx.get(base + "/health", timeout=1)
                break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError("server under test did not start")
        operator = RelyingParty(database_url, rp_id=RP_ID)  # issues invites, as `admin invite` does
        people = [_User(f"lt{i}", algorithm) for i in range(users)]
        with httpx.Client(base_url=base, timeout=30) as http:
            for person in people:
                person.register(http, operator.issue_invite(person.name))
        operator.engine.dispose()

        latencies: list[float] = []
        errors = {"count": 0, "codes": {}}
        lock = threading.Lock()
        start_at = time.perf_counter() + warmup
        stop_at = start_at + duration

        def worker(index: int) -> None:
            with httpx.Client(base_url=base, timeout=30) as http:
                i = index
                while (now := time.perf_counter()) < stop_at:
                    person = people[i % len(people)]
                    i += workers
                    began = time.perf_counter()
                    try:
                        person.login(http)
                        failed = None
                    except (_Refused, httpx.HTTPError) as exc:
                        failed = str(exc) or type(exc).__name__
                    elapsed = (time.perf_counter() - began) * 1000
                    if began < start_at:  # warm-up: not counted
                        continue
                    with lock:
                        if failed is None:
                            latencies.append(elapsed)
                        else:
                            errors["count"] += 1
                            errors["codes"][failed] = errors["codes"].get(failed, 0) + 1

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        server.terminate()
        server.wait(timeout=30)

    total = len(latencies) + errors["count"]
    return {
        "scenario": "login (start + complete) over loopback HTTP, one uvicorn worker, rate limit off",
        "database": database_url.split(":", 1)[0],
        "algorithm": algorithm,
        "users": users,
        "workers": workers,
        "duration_s": duration,
        "logins": total,
        "throughput_logins_per_s": round(len(latencies) / duration, 2),
        "latency_ms": {
            "p50": round(percentile(latencies, 50), 2) if latencies else None,
            "p95": round(percentile(latencies, 95), 2) if latencies else None,
            "p99": round(percentile(latencies, 99), 2) if latencies else None,
            "mean": round(statistics.fmean(latencies), 2) if latencies else None,
        },
        "error_rate": round(errors["count"] / total, 4) if total else None,
        "errors": errors["codes"],
        "platform": platform.platform(),
        "python": platform.python_version(),
        "liboqs": _liboqs_version(),
    }


def _liboqs_version() -> str:
    import contextlib

    with contextlib.redirect_stdout(sys.stderr):
        import oqs
    return oqs.oqs_version()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="quantumkey-loadtest")
    parser.add_argument("--database-url", help="default: a fresh SQLite file")
    parser.add_argument("--users", type=int, default=20)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--duration", type=float, default=30.0, help="seconds measured")
    parser.add_argument("--warmup", type=float, default=2.0)
    parser.add_argument("--algorithm", choices=crypto.ALGORITHMS, default=crypto.DEFAULT_ALGORITHM)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory() as tmp:
        url = args.database_url or "sqlite:///" + (Path(tmp) / "loadtest.sqlite3").as_posix()
        report = run(url, args.users, args.workers, args.duration, args.algorithm, args.warmup)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
