# Formal model (plan C1, blocker B-03)

`quantumkey.spthy` models QuantumKey's signed operations in the [Tamarin prover](https://tamarin-prover.com): the canonical message, structured-request signing, login, enroll with proof of possession, revoke with a quorum of two distinct credentials, and veto. The server rebuilds every message from its own records and consumes each challenge once; the adversary controls the network, can compromise any device and can enroll keys of its own wherever it can produce the needed signatures.

## Run it

```bash
docker build -t quantumkey-tamarin docs/formal          # Tamarin 1.12.0 + Maude 3.5.1, both pinned by SHA-256
docker run --rm -v "$PWD/docs/formal:/model" quantumkey-tamarin --prove quantumkey.spthy
python docs/formal/check_mutants.py                      # negative control (below)
```

Behind a TLS-inspecting proxy add `--secret id=extra_ca,src=<root-ca.pem>` to the build, as for the main image.

## Results (claimed 2026-11-13; verification pending)

**Verification pending.** The table below records what a run on 2026-11-13 reported, but no prover output was committed with it, so it is not yet evidence. A rerun whose full output is committed in this directory replaces this note.

| Lemma | Property | Claimed result |
|---|---|---|
| `login_executable`, `enroll_executable`, `revoke_executable`, `veto_executable` | Each honest flow can complete with nothing compromised (the model is not vacuous) | verified |
| `login_agreement` | An accepted login was signed by that device, for this relying party, transaction and challenge, unless the device was compromised | verified |
| `login_injective` | Each challenge is accepted at most once (no replay) | verified |
| `recovery_never_logs_in` | A recovery credential never logs in unless its key is compromised | verified |
| `enroll_authorized` | An enrollment carries the authorizer's enroll signature over exactly this new credential id and key | verified |
| `enroll_proof_of_possession` | Nobody can enroll another device's public key under a different credential id unless that device is compromised | verified |
| `revoke_needs_both_signers` | A quorum-2 revocation needs revoke signatures over this target from two distinct credentials; one compromised device is not enough | verified |
| `veto_authorized` | A veto was signed by an account credential for exactly this change | verified |

**Operation separation** (plan lemma 1) follows from the four agreement lemmas: each acceptance requires a signature over its own operation, relying party, transaction, challenge and binding.

## Negative control

`check_mutants.py` removes one server check at a time; Tamarin must then find an attack:

| Mutant | Lemma | Claimed result |
|---|---|---|
| Revoke no longer requires two *distinct* signers | `revoke_needs_both_signers` | falsified (12 steps) |
| Login no longer checks the operation it was signed for | `login_agreement` | falsified (10 steps) |
| Revoke no longer checks the target the signatures name | `revoke_needs_both_signers` | falsified (13 steps) |

## Abstractions and limits

- The canonical message is a tuple. The real encoding is domain-tagged and length-prefixed (ADR 0004) and fuzzed (E-09), so distinct fields give distinct bytes.
- ML-DSA is an ideal unforgeable signature and SHA-256 an ideal hash; implementation and side-channel attacks are out of scope.
- Policies are fixed facts per credential (a daily and a recovery profile); the policy hash in the message is not modelled.
- Time and counting are not modelled: delays, the quorum cap at the number of active credentials, and the last-credential rule are covered by the database tests (`tests/server/test_delayed_changes.py`, `test_quorum.py`, `test_account_changes.py`).
- Only quorum 2 is modelled for revocation; enroll is modelled with one signer. Registration itself (invite-gated) is assumed honest.
- The account-log head that account changes also sign (ADR 0012) is not modelled; its fork-detection property is covered by `tests/authenticator/test_audit.py`.
