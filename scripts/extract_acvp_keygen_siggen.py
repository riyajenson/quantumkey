"""Regenerate tests/data/acvp/ml-dsa-keygen.json.gz and ml-dsa-siggen-pure.json.gz.

    python scripts/extract_acvp_keygen_siggen.py <keyGen internalProjection.json> \
        <sigGen internalProjection.json> <ACVP-Server commit> <output directory>

Inputs are gen-val/json-files/ML-DSA-keyGen-FIPS204/ and ML-DSA-sigGen-FIPS204/
internalProjection.json from https://github.com/usnistgov/ACVP-Server at the
given commit, read as data only. keyGen keeps every vector (seed, pk, sk).
sigGen keeps the groups for FIPS 204 ML-DSA.Sign with a context string
(external interface, pure, no external mu), deterministic and hedged, with the
rnd each hedged vector used. The secret keys are NIST test values.
"""

import gzip
import json
import pathlib
import sys

BASE = "https://github.com/usnistgov/ACVP-Server/blob/{sha}/gen-val/json-files/{name}/internalProjection.json"


def write(path: pathlib.Path, document: dict) -> None:
    raw = json.dumps(document, separators=(",", ":"), sort_keys=True).encode()
    path.write_bytes(gzip.compress(raw, 9, mtime=0))  # mtime=0: byte-identical on rerun
    print(f"{len(document['vectors'])} vectors -> {path}")


def main(keygen_src: str, siggen_src: str, sha: str, out: str) -> None:
    out_dir = pathlib.Path(out)
    keygen = json.loads(pathlib.Path(keygen_src).read_text(encoding="utf-8"))
    write(out_dir / "ml-dsa-keygen.json.gz", {
        "source": BASE.format(sha=sha, name="ML-DSA-keyGen-FIPS204"),
        "selection": "every test group",
        "vectors": [
            {"tcId": t["tcId"], "parameterSet": g["parameterSet"],
             "seed": t["seed"], "pk": t["pk"], "sk": t["sk"]}
            for g in keygen["testGroups"] for t in g["tests"]
        ],
    })
    siggen = json.loads(pathlib.Path(siggen_src).read_text(encoding="utf-8"))
    write(out_dir / "ml-dsa-siggen-pure.json.gz", {
        "source": BASE.format(sha=sha, name="ML-DSA-sigGen-FIPS204"),
        "selection": "testGroups with signatureInterface=external, preHash=pure, externalMu=false "
        "(deterministic and hedged)",
        "vectors": [
            {"tcId": t["tcId"], "parameterSet": g["parameterSet"],
             "deterministic": g["deterministic"],
             "rnd": "00" * 32 if g["deterministic"] else t["rnd"],  # deterministic: rnd = 0
             "sk": t["sk"], "message": t["message"], "context": t["context"],
             "signature": t["signature"]}
            for g in siggen["testGroups"]
            if g["signatureInterface"] == "external" and g["preHash"] == "pure" and not g["externalMu"]
            for t in g["tests"]
        ],
    })


if __name__ == "__main__":
    main(*sys.argv[1:5])
