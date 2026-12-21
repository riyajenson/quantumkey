# ADR 0015: Raise the Argon2id default to 2 passes over 128 MiB

**Status:** Accepted. Supersedes [ADR 0008](0008-argon2id-default.md).
**Date:** 2026-12-21

## Context

ADR 0008 kept time cost 3, 64 MiB and parallelism 1, and left open whether to use the 250 ms interactive budget in full. The project owner has since asked for the default that fits a 250 ms unlock on the CI runner.

## Measurement

`python -m quantumkey.authenticator.calibrate --target-ms 250 500 1000 --repeats 5` in CI run 50847013392 (GitHub Actions `ubuntu-26.04`, Linux 7.0 azure x86-64, 2026-12-21). Median ms for one derivation, parallelism 1:

| Passes | 19 MiB | 46 MiB | 64 MiB | 128 MiB |
|---|---|---|---|---|
| 1 | 9.0 | 44.6 | 60.3 | 124.7 |
| 2 | 18.2 | 68.7 | 94.3 | **198.9** |
| 3 | 26.4 | 89.9 | 130.4 (ADR 0008) | 287.6 |
| 4 | 36.7 | 117.0 | 173.2 | 381.3 |

The calibration recommends 128 MiB with 2 passes for 250 ms, as it did in E-04 on 2026-11-11 (191 ms then).

## Decision

New credentials use Argon2id with time cost 2, 128 MiB (131,072 KiB) and parallelism 1 (`DEFAULT_KDF` in `quantumkey/authenticator/vault.py`). It is the largest passes-times-memory product in the grid whose median fits 250 ms, at about 80% of the budget.

## Rationale

For a memory-hard KDF, memory is the cost that hurts a GPU or ASIC attacker most. 128 MiB doubles it, and the total work (256 MiB-passes) is a third higher than ADR 0008's 192. The setting is above OWASP's minimums and between RFC 9106's two recommended options (2 GiB with 1 pass; 64 MiB with 3 passes).

## Consequences

- **Existing vaults open unchanged.** Vault format v3 stores each credential's parameters, so credentials sealed under ADR 0008 keep them (`test_credentials_sealed_under_the_previous_default_still_open`). `cli change-pin` re-seals them under the new default if wanted.
- **Unlock time:** about 199 ms on the CI runner. The Windows development machine was measured only under memory pressure (E-04 discarded that run), so its figure is not known. Machines with little free memory may be much slower. They should run `calibrate` and apply a smaller setting with `change-pin --time-cost T --memory-kib M`.
- **Offline guessing:** each PIN guess against a stolen vault now costs one 128 MiB, 2-pass derivation. A short PIN remains weak (T-06).
- The per-process unlock session (`unlock_ttl`) still removes the cost from repeated signatures.
