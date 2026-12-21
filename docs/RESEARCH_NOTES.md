# QuantumKey Research Notes

**Status:** Prototype results as of 2026-12-21. Claims below are *candidate*, not established novelty (see "Prior art"). Formal-model results are pending verification until the prover output is committed (`docs/formal/`).

## What the prototype demonstrates

A working relying party (FastAPI/SQLAlchemy), a PIN-protected multi-credential vault, a software signer, a virtual token process, and a CLI, covering register, login and migrate for ML-DSA-44/65/87. The automated suite (`python -m pytest -q`) covers the protocol, challenge lifecycle, hardening, end to end, migration and the token.

### Contribution 1 — structured-request signing

The signer's API has no "sign these bytes" call. A caller describes the operation (type, relying party, transaction, challenge, and for migration the target credential); the signer enforces the credential's policy and builds the canonical message itself (`quantumkey/authenticator/core.py`). The virtual token's wire protocol has no export command and rejects any extra field, so a host cannot request a signature over bytes it chose (tests: `test_token_has_no_export_or_raw_sign_command`, `test_token_enforces_policy_for_a_malicious_host`).

**Boundary of the claim.** This protects against a host that can only talk to a separate signer (the token). The *software* signer shares a process with the host, so malware there can bypass it. The value is a signing contract that stays identical when signing moves to real hardware.

### Contribution 2 — credential-bound policy

A canonical policy (relying party, allowed operations, expiry, rate limit) is hashed into the registration message and into every later signed message and into the vault's authenticated data. Swapping the policy at registration fails verification (401); editing it in the vault file makes unlocking fail. The server enforces relying party, operations and expiry; the signer additionally enforces the rate limit (it is per-process memory in the software signer and resets on restart).

### Contribution 3 — migration without key export

The old credential signs a binding over the new credential's id, algorithm, public key and policy hash, and the new key signs a proof of possession over the same transaction. The server then atomically revokes the old and activates the new credential in one database transaction. Tests cover software to token for all three variants, denial by policy, and failure leaving the old credential active. Because the algorithm is a parameter of the new credential, the same mechanism rotates a credential to a different ML-DSA parameter set (algorithm agility through migration).

### Contribution 4 — account changes as policy-checked signatures

Adding and revoking credentials are signed operations of an existing credential (`enroll`, `revoke`), built by the signer from a structured request and checked against that credential's policy on the signer and the server (ADR 0009). No bearer session can change the account. This closes the gap a session-authorized "add device" would open: with sessions, add-then-revoke would migrate a credential whose policy forbids `migrate`. Tests cover the lost-device flow (a virtual token revokes the lost software credential), a token refusing `revoke` when its policy omits it, the last-credential rule, and 25 concurrent mutual revocations on PostgreSQL leaving exactly one active credential each time.

**Recovery credentials.** The same mechanism gives policy-scoped recovery: a credential enrolled with the policy `register`, `enroll`, `revoke` (`cli enroll --recovery`) can never log in or migrate, but kept offline it can enroll a new device and revoke every lost one. The server never picks it as a default login (`test_recovery_credential_replaces_every_lost_device`).

**Quorum and delayed recovery (ADR 0010).** Two policy fields close the gaps this contribution first left open. `quorum` makes enroll and revoke need several distinct devices: independent ML-DSA signatures over the same canonical message, counted by the server, which gives k-of-n account authorization without threshold ML-DSA (a research problem in its own right). `delay_seconds` turns a recovery credential's changes into pending changes that any remaining device can `veto` within the delay (72 hours by default), so a stolen backup no longer means a lost account. Both fields are omitted from the canonical policy when unset, so every earlier credential keeps its policy hash.

**Formal analysis (verification pending).** A Tamarin model (`docs/formal/`) is stated to prove, under an ideal-signature assumption and a Dolev-Yao adversary who may compromise devices: login agreement and single use; enrollment authorization and proof of possession; that a quorum-2 revocation needs two distinct devices' signatures over the same target; veto authorization; and that a recovery credential never logs in. A mutant negative control is meant to show the proofs are not vacuous: dropping any one server check should let Tamarin find an attack. Neither result is evidence until its output is committed.

**Boundary of the claim.** Quorum constrains only devices whose policy sets it: a quorum-1 device can still act alone. Delays and quorum are enforced by the relying party, not the signers. The proofs cover signature binding, not timing, counting or the byte encoding, which the tests cover.

### Contribution 5 — a device-verifiable account history

Every account change is appended to a per-account hash chain together with the exact signed messages the relying party verified (ADR 0011). A device replays the log on its own: the chain, every signature under the key an earlier entry introduced, every message's operation, relying party, credential, policy and binding, and the account rules (quorum, delays, veto timing, the last-credential rule); it then checks the server's credential list against the result and pins the verified head. Tests play a dishonest server that rewrites entries and recomputes the whole chain: an invented device, a signature reused from another operation, a dropped veto, an early `apply`, a hidden credential and a rewritten past are all rejected.

**History-bound signatures (ADR 0012).** Every account-change signature also covers the log head it acts on, so a device's signature pins its view of history: a server that hides or reorders an entry must still show later signed changes, and their bindings fail. The test `test_a_fork_that_hides_an_entry_is_provable_without_a_pinned_head` shows a fork that verifies under ADR 0011 alone and is rejected with the binding.

**Boundary of the claim.** Views that never meet (no device signs after another device's change) can still differ; a witness that compares heads would close that. The formal model does not yet include the head.

### Evaluation (first numbers)

`docs/evaluation/bench-2026-11-06.json` (20 iterations per variant, in-process HTTP, Windows, unoptimized liboqs build):

| Variant | keygen / sign / verify (median ms) | login end to end (median ms) | login request+response JSON (bytes) |
|---|---|---|---|
| ML-DSA-44 | 0.53 / 2.52 / 0.62 | 328 | 3,706 |
| ML-DSA-65 | 0.96 / 3.35 / 1.08 | 325 | 4,890 |
| ML-DSA-87 | 1.53 / 4.43 / 1.74 | 322 | 6,649 |

Findings: (1) the ML-DSA operations are a small fraction of login time; about 256 ms of each login is the Argon2id vault unlock, so vault KDF parameters, not signature size, dominate user-visible latency on this machine. (2) Base64 JSON inflates the signature payload by about a third, which matters more for the wire size than the algorithm choice. (3) Database growth per credential (2.5 to 4.5 KB) is quantized by 4 KB SQLite pages and should be re-measured with PostgreSQL.

**Linux Release build (2026-11-10).** `docs/evaluation/bench-2026-11-10-linux.json`: same harness and 20 iterations, run in CI on a GitHub Actions `ubuntu-latest` VM (the run log shows image `ubuntu-26.04`; CI is now pinned to it) with liboqs 0.16.0 built by GCC in Release mode.

| Variant | keygen / sign / verify (median ms) | login end to end (median ms) | signer incl. vault unlock (median ms) |
|---|---|---|---|
| ML-DSA-44 | 0.046 / 0.084 / 0.045 | 163 | 150 |
| ML-DSA-65 | 0.069 / 0.168 / 0.065 | 163 | 150 |
| ML-DSA-87 | 0.104 / 0.186 / 0.098 | 164 | 151 |

Signing is 20 to 30 times faster than the Windows Debug numbers, and login is about half. The machines differ, so this mixes build type with hardware and is not a controlled comparison. Finding (1) holds and is stronger: ML-DSA is under 0.2 ms of a 163 ms login, so the vault KDF is about 92% of it. Wire sizes and database bytes match the Windows run.

**Vault unlock and sessions (E-04, 2026-11-11).** `docs/evaluation/bench-2026-11-11-linux.json` and `docs/evaluation/kdf-calibration-2026-11-11-linux.json`, both from CI run 43012709769 on a GitHub Actions `ubuntu-26.04` VM, 20 benchmark iterations and 5 calibration repeats.

| Variant | login, cold (median ms) | login inside an unlocked session (median ms) | signer call incl. unlock (median ms) |
|---|---|---|---|
| ML-DSA-44 | 140 | 7.2 | 127 |
| ML-DSA-65 | 137 | 7.1 | 127 |
| ML-DSA-87 | 139 | 7.2 | 130 |

Argon2id, one derivation, parallelism 1 (median ms):

| Passes | 19 MiB | 46 MiB | 64 MiB | 128 MiB |
|---|---|---|---|---|
| 1 | 7.8 | 40 | 62 | 122 |
| 2 | 15 | 64 | 95 | 191 |
| 3 | 24 | 91 | **129** (default) | 281 |
| 4 | 31 | 119 | 166 | 348 |

Findings: (1) An unlocked session cuts login about 19-fold, to 7 ms, because the Argon2id unlock is about 92% of a cold login; the cost is that the key stays in memory for the session. (2) On this runner the default parameters take 129 ms, half of the 250 ms target; the calibration recommends 128 MiB with 2 passes (191 ms) for 250 ms and 128 MiB with 4 passes (348 ms) for 500 ms. (3) A local Windows run with 0.8 GiB of free memory gave erratic numbers (64 MiB went from 60 ms at one pass to 410 ms at two) and was discarded: memory-hard KDF timings are only meaningful on an unloaded machine. Whether to raise the default is a decision, not a measurement; the calibration only shows what fits a time budget on one machine.

## Prior art (searched 2026-11-06; limited, not a literature review)

- Mitra and Sethuraman, *The Qey: Implementation and performance study of post quantum cryptography in FIDO2*, arXiv:2510.21353 (2025).
- Mitra et al., *ML-DSA for Web Authentication*, IETF Internet-Draft draft-vitap-ml-dsa-webauthn-04.
- Software HSM "policy enforcement point" ideas exist in IETF drafts (for example draft-xzinn-softhsm-enforcement-rules); a full comparison is outstanding.

ML-DSA in FIDO2/WebAuthn is therefore **not** a novelty claim. The three contributions above were not found in these sources, but absence from a short search is not evidence of novelty. Before using the word "novel", search CTAP/FIDO credential-migration and authenticator-policy literature, read the papers above in full, and compare against Apple/Google passkey sync and FIDO's credential exchange work.

## Known limitations

- The virtual token is a process boundary, not tamper-resistant hardware, and keeps keys only in memory. `cli migrate` therefore migrates into a token that disappears when the command ends; use it to demonstrate the flow, not to keep an account.
- No TLS and no account recovery once every enrolled device is lost. Server rate limits are per process. First registration needs an operator-issued invite, which is a bearer token.
- Server-side policy checks cover relying party, operations and expiry only.
- Developed on Windows x64 with a Debug-configured liboqs 0.16.0 build that prints a constant-time warning. CI runs the suite on Linux with a Release build and PostgreSQL 17, and that log contains no such warning; absence of the warning is not a constant-time verification. macOS is untested; benchmarks are small (20 iterations on a shared CI VM) and not release numbers.
- The protocol is a custom, WebAuthn-inspired design, not WebAuthn/CTAP compatible. Its signature binding is modelled in Tamarin (`docs/formal/`, verification pending); the byte encoding, timing and counting are tested, not proved, and there has been no independent review.

## Ideas to explore next (your choice)

1. ~~**Formal model.**~~ Built (`docs/formal/`, 11 lemmas). Next: model quorum k and the delay/veto race explicitly.
2. **Real token.** Port the framed protocol to a Raspberry Pi Pico or STM32 using a vetted embedded ML-DSA implementation (PQClean or pqm4); measure peak RAM and signing latency (experiment E-06).
3. ~~**Recovery credential.**~~ Built (Contribution 4): an enrolled credential limited to `register`, `enroll` and `revoke`.
4. **Server-required minimum policy.** The relying party refuses credentials whose policy is weaker than its own (for example a rate cap above N), making policy a verifiable enrollment attribute.
5. ~~**Split authorization.**~~ Built as quorum policies (ADR 0010): for example a software and a token credential, each with `quorum: 2`.
6. **Hybrid signatures.** Add an Ed25519 signature next to ML-DSA in the canonical message and measure the cost.
7. ~~**Credential transparency log.**~~ Built as a per-account log devices verify (Contribution 5), with the head bound into every account-change signature (ADR 0012). Next: a witness that compares heads across devices.
8. **WebAuthn bridge.** Map credentials to the COSE identifiers requested by the IETF draft and test against a WebAuthn test harness.
9. ~~**Vault KDF tuning.**~~ Measured (E-04): `calibrate`, unlocked sessions with a fixed lifetime, and the default decision in ADR 0008.
10. **Controlled benchmark.** The Linux Release run (2026-11-10) used different hardware from the Windows run; benchmark both build types on one machine to separate the build effect from the hardware effect.
