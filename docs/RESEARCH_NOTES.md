# QuantumKey Research Notes

**Status:** Prototype results as of 2026-12-21. Claims below are *candidate* contributions. The prior-art search (below) found close prior art for each, so they are engineering combinations, not novel mechanisms. Formal-model results are backed by committed prover output (`docs/formal/tamarin-prove-2026-12-21.txt`).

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

**Formal analysis.** A Tamarin model (`docs/formal/`) proves (Tamarin 1.12.0, 2026-12-21, output committed), under an ideal-signature assumption and a Dolev-Yao adversary who may compromise devices: login agreement and single use; enrollment authorization and proof of possession; that a quorum-2 revocation needs two distinct devices' signatures over the same target; veto authorization; and that a recovery credential never logs in. A mutant negative control shows the proofs are not vacuous: dropping any one of three server checks lets Tamarin find an attack (`docs/formal/mutants-2026-12-21.txt`).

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

## Prior art (structured search 2026-12-21, B-05)

**Method.** One structured pass per contribution over papers (IACR ePrint, arXiv, USENIX, CCS, S&P, NDSS), standards and drafts (W3C WebAuthn, FIDO CTAP and Credential Exchange, IETF COSE/JOSE, KEYTRANS, RFC 9162), and deployed systems (passkey sync, key transparency, Keybase, hardware wallets, HSM and TPM policy). Sources are cited only if the page was opened. Four sources that the conclusions lean on most were checked again directly. RFC 9964 and SUNDR are confirmed as cited. Qey is confirmed only as far as its abstract page goes. The vitap draft *requests* the COSE identifiers -48/-49/-50 by reference rather than defining them. This is a search, not a systematic literature review.

**Conclusion.** Every contribution has close prior art. None of them is a new cryptographic primitive or protocol idea. The defensible claim is an *engineering combination*: these known mechanisms applied together to a post-quantum, WebAuthn-style relying party and authenticator, implemented, tested and partly proved. The word "novel" should not be used for any single contribution.

| # | Contribution | Closest prior art | What QuantumKey adds | Judgement |
|---|---|---|---|---|
| 1 | Structured-request signing | Trezor's host-streamed structured transactions; EIP-712 typed data with domain separator; Android Protected Confirmation and the FIDO UAF APC format; WebAuthn L1 `txAuthSimple`/`txAuthGeneric`; Secure Payment Confirmation; Büttner and Gruschka (NISK 2021) on structured FIDO transaction data | No raw-bytes path at all in a login and account token, policy checked before the message is built, ML-DSA | Known pattern; new combination (engineering). Without a trusted display it limits a malicious host to policy-allowed requests, not "what you see is what you sign" |
| 2 | Credential-bound policy | TPM 2.0 `authPolicy` and `PolicyCommandCode`; Android key attestation (purpose, usage limits, expiry signed into the attestation); PKCS#11 key attributes; CTAP `credProtect`; TUF expiry and thresholds | Policy hash in every later signature as well as at registration, checked by both signer and relying party, and in the vault's AEAD data | Known components, new combination |
| 3 | Migration without key export | Keybase sibkey links with reverse signatures; TUF root rotation signed by old and new keys; Yubico's WebAuthn recovery-extension draft (signature chain, private key never leaves the backup authenticator); in contrast FIDO CXP/CXF export keys | Binding also covers algorithm and policy hash, so one mechanism also rotates ML-DSA parameter sets | Already known; engineering application |
| 4 | Account changes as signatures, delayed recovery with veto, quorum | Keybase device add/revoke signed by devices; Google Key Transparency authorized-key updates; social-recovery wallets with delayed guardian changes and owner cancellation (Argent 36 h, Candide 14 d); TUF k-of-n by counting signatures | Applied to relying-party login accounts in place of bearer sessions, with any device able to veto | Known components, new combination |
| 5 | Device-verifiable account history with history-bound signatures | SUNDR (OSDI 2004): fork consistency, clients sign the history they have seen; Keybase sigchains (hash-chained, replayed by clients, rollback detected); CONIKS, WhatsApp key transparency, IETF KEYTRANS; RFC 9162 | A per-account log on an ordinary relying party holding the exact verified ML-DSA messages, without a global Merkle tree. Like SUNDR, it detects forks only between devices that see each other's changes | Already known (SUNDR, Keybase); engineering adaptation |

**ML-DSA in FIDO2/WebAuthn** is itself prior art: Qey (arXiv:2510.21353) and draft-vitap-ml-dsa-webauthn-05. RFC 9964 (May 2026) standardises ML-DSA for COSE/JOSE with an empty context string ("The ctx parameter MUST be the empty string"), consistent with ADR 0004's choice to separate domains inside the message.

**Not searched:** Signal key transparency and Apple Contact Key Verification; Apple and Google passkey-sync documentation beyond Apple's escrow page; SEEMless, Parakeet, ELEKTRA and Optiks; Bitcoin vault and covenant papers; academic trusted-display (WYSIWYS) work; PKCS#11 API-attack literature; OpenPGP key transition and X.509 CA rollover; patents. ARKG (ePrint 2020/1004) could not be opened. CTAP 2.2 and WebAuthn Level 3 were read only in part.

**References (opened):**
1. A. Mitra, S. C. Sethuraman, "The Qey: Implementation and performance study of post quantum cryptography in FIDO2", arXiv:2510.21353 (2025).
2. A. Mitra et al., "ML-DSA for Web Authentication", draft-vitap-ml-dsa-webauthn-05 (individual Internet-Draft, Sept 2026).
3. M. Prorock, O. Steele, "ML-DSA for JOSE and COSE", RFC 9964 (May 2026).
4. W3C, Web Authentication Level 1 (2019) and Level 3 (2026, partly read); W3C, Secure Payment Confirmation (CRD, Nov 2026).
5. FIDO Alliance, CTAP 2.2 (PS, Jul 2025, partly read); FIDO UAF Android Protected Confirmation Assertion Format (2020); Credential Exchange Format and Protocol drafts.
6. A. Büttner, N. Gruschka, "Enhancing FIDO Transaction Confirmation with Structured Data Formats", NISK 2021.
7. EIP-712 (2017); Ledger Clear Signing / ERC-7730 docs; Trezor firmware "Bitcoin signing flow" docs.
8. OASIS PKCS #11 3.1 (2023); tpm2-tools `tpm2_policycommandcode(1)` (the TCG TPM 2.0 specification itself was not verified); AOSP "Key and ID attestation".
9. N. Bindel, C. Cremers, M. Zhao, "FIDO2, CTAP 2.1, and WebAuthn 2: Provable Security and Post-Quantum Instantiation", IEEE S&P 2023, ePrint 2022/1029 (abstract only).
10. E. Lundberg, D. Nilsson, Yubico "WebAuthn recovery extension" draft (GitHub).
11. The Update Framework specification v1.0.37 (2026).
12. Keybase Book, "Server" and "Signature Chain V2".
13. J. Li, M. Krohn, D. Mazières, D. Shasha, "Secure Untrusted Data Repository (SUNDR)", OSDI 2004.
14. M. Melara et al., "CONIKS: Bringing Key Transparency to End Users", USENIX Security 2015.
15. B. McMillion, "Key Transparency Architecture", draft-ietf-keytrans-architecture-13 (Dec 2026).
16. B. Laurie, E. Messeri, R. Stradling, "Certificate Transparency Version 2.0", RFC 9162 (2021).
17. Google Key Transparency (archived 2024); Meta, "Deploying key transparency at WhatsApp" (2023).
18. Apple Platform Security, "Escrow security for iCloud Keychain" and "Account recovery contact security".
19. V. Buterin, "Why we need wide adoption of social recovery wallets" (2021; attribution from the site, not the page); EthSystems "Social Recovery" pattern (2026).

## Known limitations

- The virtual token is a process boundary, not tamper-resistant hardware, and keeps keys only in memory. `cli migrate` therefore migrates into a token that disappears when the command ends; use it to demonstrate the flow, not to keep an account.
- No TLS and no account recovery once every enrolled device is lost. Server rate limits are per process. First registration needs an operator-issued invite, which is a bearer token.
- Server-side policy checks cover relying party, operations and expiry only.
- Developed on Windows x64 with a Debug-configured liboqs 0.16.0 build that prints a constant-time warning. CI runs the suite on Linux with a Release build and PostgreSQL 17, and that log contains no such warning; absence of the warning is not a constant-time verification. macOS is untested; benchmarks are small (20 iterations on a shared CI VM) and not release numbers.
- The protocol is a custom, WebAuthn-inspired design, not WebAuthn/CTAP compatible. Its signature binding is proved in Tamarin (`docs/formal/`); the byte encoding, timing and counting are tested, not proved, and there has been no independent review.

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
