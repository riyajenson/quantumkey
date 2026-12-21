# NIST ACVP test vectors for ML-DSA

`ml-dsa-sigver-pure.json.gz` holds the 45 FIPS 204 signature-verification vectors (ML-DSA-44, -65 and -87, 15 each) for `ML-DSA.Verify` with a context string: the ACVP test groups with `signatureInterface: external`, `preHash: pure` and `externalMu: false`. Each vector gives a public key, message, context, signature, the expected result and, for invalid ones, the reason (modified message, or modified signature in the commitment, hint or z).

- **Source:** `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` in [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit `975de31eb83d87039ec88934fdc47d8c312b892d`. NIST publishes these as a US government work.
- **Changes:** other test groups dropped; secret keys removed (verification does not use them).
- **Regenerate:** `python scripts/extract_acvp_sigver.py <internalProjection.json> 975de31eb83d87039ec88934fdc47d8c312b892d tests/data/acvp/ml-dsa-sigver-pure.json.gz`. The output is byte-identical for the same input.
- **Used by:** `tests/protocol/test_acvp.py` (experiment E-03).

## Key generation and signing (added 2026-12-21)

- `ml-dsa-keygen.json.gz`: all 75 FIPS 204 `ML-DSA.KeyGen` vectors (25 per parameter set): seed ξ, public key and secret key.
- `ml-dsa-siggen-pure.json.gz`: the 90 `ML-DSA.Sign` vectors with a context string from the test groups with `signatureInterface: external`, `preHash: pure` and `externalMu: false`: 15 deterministic (rnd = 0) and 15 hedged per parameter set, with the secret key, message, context, rnd and expected signature. The secret keys are NIST test values, not credentials.
- **Source:** `gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json` and `ML-DSA-sigGen-FIPS204/internalProjection.json` at the same commit `975de31eb83d87039ec88934fdc47d8c312b892d`.
- **Regenerate:** `python scripts/extract_acvp_keygen_siggen.py <keyGen json> <sigGen json> 975de31eb83d87039ec88934fdc47d8c312b892d tests/data/acvp`. The output is byte-identical for the same input.
- **Used by:** `tests/protocol/test_acvp_seeded.py` (E-03 second half, B-06), which feeds each vector's seed or rnd to liboqs through its replaceable random-byte source.
