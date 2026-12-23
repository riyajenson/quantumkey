"""E-03, second half (B-06): liboqs key generation and signing reproduce NIST's
ACVP vectors when given the vectors' randomness.

liboqs-python has no seeded key generation, but liboqs lets a caller replace
its random-byte source (OQS_randombytes_custom_algorithm). ML-DSA key
generation draws exactly its 32-byte seed xi, and hedged signing exactly its
32-byte rnd (all zeros for the deterministic variant), so feeding those values
in makes liboqs compute ML-DSA.KeyGen_internal and ML-DSA.Sign on NIST's inputs.
The expected outputs come from NIST's own implementation (tests/data/acvp/).
The system RNG is restored after every test.
"""

import contextlib
import ctypes
import gzip
import json
from pathlib import Path

import oqs
import oqs.oqs as native
import pytest

DATA = Path(__file__).resolve().parents[1] / "data" / "acvp"
KEYGEN = json.loads(gzip.decompress((DATA / "ml-dsa-keygen.json.gz").read_bytes()))["vectors"]
SIGGEN = json.loads(gzip.decompress((DATA / "ml-dsa-siggen-pure.json.gz").read_bytes()))["vectors"]
_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)


@contextlib.contextmanager
def randomness(value: bytes):
    """Make liboqs draw exactly `value`, then go back to the system RNG."""
    pending, draws = [value], []

    def source(buffer, length):
        data = pending.pop() if pending else b""
        draws.append(length)
        if len(data) != length:  # the scheme asked for something other than its seed
            data = b"\xff" * length  # wrong on purpose: the comparison then fails
        ctypes.memmove(buffer, data, length)

    callback = _CALLBACK(source)  # keep a reference while liboqs may call it
    lib = native.native()
    lib.OQS_randombytes_custom_algorithm(callback)
    try:
        yield draws
    finally:
        assert lib.OQS_randombytes_switch_algorithm(b"system") == 0


def test_vector_sets_are_complete():
    for vectors, per_set in ((KEYGEN, 25), (SIGGEN, 30)):
        counts = {}
        for v in vectors:
            counts[v["parameterSet"]] = counts.get(v["parameterSet"], 0) + 1
        assert counts == {"ML-DSA-44": per_set, "ML-DSA-65": per_set, "ML-DSA-87": per_set}
    assert {v["deterministic"] for v in SIGGEN} == {True, False}


@pytest.mark.parametrize("vector", KEYGEN, ids=lambda v: f"{v['parameterSet']}-tc{v['tcId']}")
def test_keygen_matches_nist(vector):
    with randomness(bytes.fromhex(vector["seed"])) as draws:
        with oqs.Signature(vector["parameterSet"]) as signer:
            public_key = signer.generate_keypair()
            secret_key = signer.export_secret_key()
    assert draws == [32]
    assert public_key.hex() == vector["pk"].lower()
    assert secret_key.hex() == vector["sk"].lower()


@pytest.mark.parametrize(
    "vector", SIGGEN,
    ids=lambda v: f"{v['parameterSet']}-tc{v['tcId']}-{'det' if v['deterministic'] else 'hedged'}",
)
def test_signing_matches_nist(vector):
    with randomness(bytes.fromhex(vector["rnd"])) as draws:
        with oqs.Signature(vector["parameterSet"], secret_key=bytes.fromhex(vector["sk"])) as signer:
            signature = signer.sign_with_ctx_str(
                bytes.fromhex(vector["message"]), bytes.fromhex(vector["context"])
            )
    assert draws == [32]
    assert signature.hex() == vector["signature"].lower()


def test_the_system_rng_is_back_after_a_seeded_run():
    with randomness(bytes(32)):
        pass
    with oqs.Signature("ML-DSA-44") as a, oqs.Signature("ML-DSA-44") as b:
        assert a.generate_keypair() != b.generate_keypair()
