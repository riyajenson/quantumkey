"""Plan A1/B: `delay_seconds` and `quorum` policy fields, which existing policies
must not notice."""

import pytest

from quantumkey.protocol.policy import MAX_DELAY_SECONDS, MAX_QUORUM, Policy, PolicyError

OLD_STYLE = b'{"allowed_ops":["login"],"max_signs_per_minute":30,"not_after":null,"rp_id":"rp"}'


def test_existing_policies_keep_their_exact_bytes():
    policy = Policy(rp_id="rp", allowed_ops=("login",))
    assert policy.canonical_bytes() == OLD_STYLE
    assert Policy.from_bytes(OLD_STYLE) == policy
    assert (policy.delay_seconds, policy.quorum) == (0, 1)


def test_fields_appear_only_when_set_and_round_trip():
    policy = Policy(rp_id="rp", allowed_ops=("login",), delay_seconds=3600, quorum=2)
    assert policy.canonical_bytes() == (
        b'{"allowed_ops":["login"],"delay_seconds":3600,"max_signs_per_minute":30,'
        b'"not_after":null,"quorum":2,"rp_id":"rp"}'
    )
    assert Policy.from_bytes(policy.canonical_bytes()) == policy
    assert policy.digest() != Policy(rp_id="rp", allowed_ops=("login",)).digest()


@pytest.mark.parametrize(
    "document",
    [
        b'{"allowed_ops":["login"],"delay_seconds":0,"max_signs_per_minute":30,"not_after":null,"rp_id":"rp"}',
        b'{"allowed_ops":["login"],"max_signs_per_minute":30,"not_after":null,"quorum":1,"rp_id":"rp"}',
    ],
    ids=["explicit-zero-delay", "explicit-quorum-one"],
)
def test_explicit_defaults_are_not_canonical(document):
    with pytest.raises(PolicyError):
        Policy.from_bytes(document)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"delay_seconds": -1}, {"delay_seconds": MAX_DELAY_SECONDS + 1}, {"delay_seconds": True},
        {"delay_seconds": 1.5}, {"quorum": 0}, {"quorum": MAX_QUORUM + 1}, {"quorum": True},
        {"quorum": "2"},
    ],
    ids=lambda k: "-".join(f"{a}={b!r}" for a, b in k.items()),
)
def test_invalid_values_are_rejected(kwargs):
    with pytest.raises(PolicyError):
        Policy(rp_id="rp", **kwargs)


def test_limits():
    assert MAX_DELAY_SECONDS == 30 * 24 * 3600
    assert MAX_QUORUM == 8
    assert Policy(rp_id="rp", delay_seconds=MAX_DELAY_SECONDS, quorum=MAX_QUORUM)
