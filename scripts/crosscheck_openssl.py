"""Experiment E-03 (second half, B-06): a second ML-DSA implementation, OpenSSL
3.5, verifies QuantumKey signatures made by liboqs, and liboqs verifies
signatures OpenSSL made over QuantumKey messages.

    docker build -t quantumkey-openssl scripts/openssl-mldsa
    python scripts/crosscheck_openssl.py --json docs/evaluation/crosscheck-openssl-<date>.json

For each parameter set and each operation's canonical message (register, login,
and a v2-tagged revoke), liboqs signs and OpenSSL verifies; then OpenSSL
generates a key and signs, and QuantumKey's `crypto.verify` checks it. A
tampered message must fail both ways. Keys are throwaway and never written to
the repository. Exits non-zero on any disagreement.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from quantumkey import crypto
from quantumkey.protocol.message import Operation, SignedMessage
from quantumkey.protocol.migration import history_binding, revocation_binding

OIDS = {"ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
        "ML-DSA-87": "2.16.840.1.101.3.4.3.19"}
IMAGE = "quantumkey-openssl"


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        while p > 0x7F:
            p >>= 7
            chunk.insert(0, 0x80 | (p & 0x7F))
        body += bytes(chunk)
    return b"\x06" + _der_len(len(body)) + body


def spki(algorithm: str, public_key: bytes) -> bytes:
    """SubjectPublicKeyInfo for a raw ML-DSA public key (RFC 9881 / FIPS 204 OIDs, no parameters)."""
    alg = _oid(OIDS[algorithm])
    alg_seq = b"\x30" + _der_len(len(alg)) + alg
    bits = b"\x03" + _der_len(len(public_key) + 1) + b"\x00" + public_key
    return b"\x30" + _der_len(len(alg_seq) + len(bits)) + alg_seq + bits


def messages(algorithm: str) -> dict[str, bytes]:
    common = dict(rp_id=b"quantumkey.local", transaction_id=b"tx-crosscheck",
                  challenge=bytes(range(32)), credential_id=b"qk-crosscheck",
                  algorithm=algorithm.encode(), policy_hash=b"\x11" * 32)
    return {
        "register": SignedMessage(Operation.REGISTER, extra=b"\x22" * 32, **common).encode(),
        "login": SignedMessage(Operation.LOGIN, **common).encode(),
        "revoke_v2": SignedMessage(
            Operation.REVOKE, extra=history_binding(revocation_binding("qk-other"), "ab" * 32), **common
        ).encode(),
    }


def openssl(work: Path, *args: str) -> subprocess.CompletedProcess:
    mount = str(work).replace("\\", "/")
    return subprocess.run(
        ["docker", "run", "--rm", "-v", f"{mount}:/work", IMAGE, *args],
        capture_output=True, text=True, env=dict(os.environ, MSYS_NO_PATHCONV="1"),
    )


def check(algorithm: str, work: Path) -> list[dict]:
    rows = []
    public_key, private_key = crypto.generate_keypair(algorithm)
    (work / "lib.pub.der").write_bytes(spki(algorithm, public_key))
    tag = algorithm.lower().replace("-", "")
    run = openssl(work, "genpkey", "-algorithm", algorithm, "-out", f"{tag}.key.pem")
    assert run.returncode == 0, run.stderr
    run = openssl(work, "pkey", "-in", f"{tag}.key.pem", "-pubout", "-outform", "DER", "-out", f"{tag}.pub.der")
    assert run.returncode == 0, run.stderr
    ossl_spki = (work / f"{tag}.pub.der").read_bytes()
    ossl_public = ossl_spki[-crypto.SIZES[algorithm][0]:]
    assert spki(algorithm, ossl_public) == ossl_spki, "OpenSSL SPKI layout differs from ours"
    for name, message in messages(algorithm).items():
        (work / "msg").write_bytes(message)
        (work / "bad").write_bytes(message[:-1] + bytes([message[-1] ^ 1]))
        # liboqs signs, OpenSSL verifies.
        (work / "lib.sig").write_bytes(crypto.sign(algorithm, private_key, message))
        good = openssl(work, "pkeyutl", "-verify", "-pubin", "-inkey", "lib.pub.der", "-keyform", "DER",
                       "-rawin", "-in", "msg", "-sigfile", "lib.sig")
        bad = openssl(work, "pkeyutl", "-verify", "-pubin", "-inkey", "lib.pub.der", "-keyform", "DER",
                      "-rawin", "-in", "bad", "-sigfile", "lib.sig")
        # OpenSSL signs, liboqs verifies.
        signed = openssl(work, "pkeyutl", "-sign", "-inkey", f"{tag}.key.pem", "-rawin", "-in", "msg",
                         "-out", "ossl.sig")
        ossl_sig = (work / "ossl.sig").read_bytes() if signed.returncode == 0 else b""
        rows.append({
            "algorithm": algorithm, "message": name, "message_bytes": len(message),
            "openssl_verifies_liboqs": good.returncode == 0,
            "openssl_rejects_tampered": bad.returncode != 0,
            "liboqs_verifies_openssl": crypto.verify(algorithm, ossl_public, message, ossl_sig),
            "liboqs_rejects_tampered": not crypto.verify(algorithm, ossl_public, (work / "bad").read_bytes(), ossl_sig),
        })
    for f in work.iterdir():
        f.unlink()  # throwaway keys and signatures
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", help="write the results here")
    args = parser.parse_args(argv)
    version = subprocess.run(["docker", "run", "--rm", IMAGE, "version"], capture_output=True, text=True).stdout.strip()
    with tempfile.TemporaryDirectory() as tmp:
        rows = [row for algorithm in crypto.ALGORITHMS for row in check(algorithm, Path(tmp))]
    ok = all(all(v for k, v in row.items() if isinstance(v, bool)) for row in rows)
    import oqs  # noqa: E402 - after quantumkey.crypto has redirected its banner
    report = {"openssl": version, "liboqs": oqs.oqs_version(), "all_agree": ok, "checks": rows}
    text = json.dumps(report, indent=2)
    if args.json:
        Path(args.json).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
