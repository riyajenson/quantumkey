"""Negative control for the formal model: each mutant drops one server check,
and Tamarin must then find an attack on the named lemma.

    docker build -t quantumkey-tamarin docs/formal
    python docs/formal/check_mutants.py

Exits non-zero if any mutant's lemma is not falsified.
"""

import pathlib
import subprocess
import sys
import tempfile

MODEL = pathlib.Path(__file__).with_name("quantumkey.spthy")

# name: (lemma that must break, text to replace, replacement)
MUTANTS = {
    "same_signer_twice": (
        "revoke_needs_both_signers",
        "  --[ Neq(c1, c2)\n    , Eq(verify(s1",
        "  --[ Eq(verify(s1",
    ),
    "login_ignores_operation": (
        "login_agreement",
        "In(s) ]\n  --[ Eq(verify(s, <'QK1', 'login', rp, tx, chal, cid, 'none'>, pk), true)",
        "In(<op, e, s>) ]\n  --[ Eq(verify(s, <'QK1', op, rp, tx, chal, cid, e>, pk), true)",
    ),
    "revoke_ignores_target": (
        "revoke_needs_both_signers",
        "In(<target, s1, s2>) ]\n  --[ Neq(c1, c2)\n"
        "    , Eq(verify(s1, <'QK1', 'revoke', rp, tx, chal, c1, h(target)>, pk1), true)\n"
        "    , Eq(verify(s2, <'QK1', 'revoke', rp, tx, chal, c2, h(target)>, pk2), true)",
        "In(<target, signed, s1, s2>) ]\n  --[ Neq(c1, c2)\n"
        "    , Eq(verify(s1, <'QK1', 'revoke', rp, tx, chal, c1, h(signed)>, pk1), true)\n"
        "    , Eq(verify(s2, <'QK1', 'revoke', rp, tx, chal, c2, h(signed)>, pk2), true)",
    ),
}


def main() -> int:
    source = MODEL.read_text(encoding="utf-8")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name, (lemma, old, new) in MUTANTS.items():
            if source.count(old) != 1:
                print(f"{name}: mutation point not found exactly once")
                failures += 1
                continue
            pathlib.Path(tmp, f"{name}.spthy").write_text(source.replace(old, new), encoding="utf-8")
            run = subprocess.run(
                ["docker", "run", "--rm", "-v", f"{tmp}:/model", "quantumkey-tamarin",
                 f"--prove={lemma}", f"{name}.spthy"],
                capture_output=True, text=True, encoding="utf-8",
            )
            line = next((l.strip() for l in run.stdout.splitlines() if l.strip().startswith(lemma + " ")), "")
            ok = "falsified" in line
            failures += not ok
            print(f"{name}: {line or 'no result'}{'' if ok else '   <-- expected an attack'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
