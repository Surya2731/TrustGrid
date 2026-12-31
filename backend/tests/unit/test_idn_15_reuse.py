"""IDN-15: the same credential fingerprint in production and elsewhere (pure rules and parser)."""

import pytest

from trustgrid.identity.reuse import Held, environment_of, find_reuse
from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.permissions import parse_credential

FP_A = "a" * 64
FP_B = "b" * 64


def held(
    identity: str,
    *,
    fingerprint: str | None = FP_A,
    environment: str | None = None,
    source: str = "aws",
    credential_id: str = "key-1",
    privileged: bool = False,
    active: bool = True,
    organization: str = "org",
) -> Held:
    return Held(
        organization_id=organization,
        identity_id=identity,
        name=identity.title(),
        external_id=identity,
        source=source,
        credential_id=credential_id,
        type="access_key",
        fingerprint=fingerprint,
        environment=environment,
        privileged=privileged,
        active=active,
    )


# Detection --------------------------------------------------------------------------------------
def test_idn_15_t01_the_same_fingerprint_in_prod_and_non_prod_is_flagged() -> None:
    groups = find_reuse(
        [held("ci", environment="production"), held("ci-staging", environment="staging")]
    )
    assert len(groups) == 1
    group = groups[0]
    assert group.rule == "credential.reused_across_environments"
    assert group.severity == "high"
    assert group.environments == ["production", "staging"]
    assert "production and staging" in group.reason
    assert {h.identity_id for h in group.holders} == {"ci", "ci-staging"}
    assert group.fingerprint == "a" * 12  # only the start of the hash is ever shown


def test_idn_15_t01_it_is_critical_when_a_holder_is_privileged() -> None:
    groups = find_reuse(
        [held("a", environment="prod", privileged=True), held("b", environment="dev")]
    )
    assert groups[0].severity == "critical"


@pytest.mark.parametrize("word", ["prod", "Production", " PRD ", "live"])
def test_idn_15_environment_words_for_production_are_one_thing(word: str) -> None:
    assert environment_of(word) == "production"


def test_idn_15_other_environments_are_kept_and_blank_is_unknown() -> None:
    assert environment_of("Staging") == "staging"
    assert environment_of("") is None
    assert environment_of(None) is None


def test_idn_15_t02_distinct_fingerprints_give_no_finding() -> None:
    assert find_reuse([held("a", fingerprint=FP_A), held("b", fingerprint=FP_B)]) == []


def test_idn_15_one_credential_alone_is_not_reuse() -> None:
    assert find_reuse([held("a")]) == []


def test_idn_15_credentials_with_no_fingerprint_are_not_compared() -> None:
    assert find_reuse([held("a", fingerprint=None), held("b", fingerprint=None)]) == []


def test_idn_15_the_same_fingerprint_on_two_systems_is_flagged_as_reuse() -> None:
    groups = find_reuse([held("a", source="aws"), held("a", source="gcp", credential_id="k2")])
    assert [g.rule for g in groups] == ["credential.reused_across_systems"]
    assert groups[0].severity == "medium"
    assert "2 systems" in groups[0].reason


def test_idn_15_two_identities_sharing_one_secret_in_a_system_is_flagged() -> None:
    groups = find_reuse([held("a"), held("b", credential_id="k2")])
    assert [g.rule for g in groups] == ["credential.reused_across_systems"]
    assert "2 accounts" in groups[0].reason


def test_idn_15_an_unknown_environment_does_not_make_it_cross_environment() -> None:
    groups = find_reuse([held("a", environment="production"), held("b", environment=None)])
    assert [g.rule for g in groups] == ["credential.reused_across_systems"]


def test_idn_15_two_production_credentials_are_not_cross_environment() -> None:
    groups = find_reuse([held("a", environment="production"), held("b", environment="prod")])
    assert [g.rule for g in groups] == ["credential.reused_across_systems"]


def test_idn_15_a_deactivated_credential_is_not_reuse() -> None:
    assert find_reuse([held("a"), held("b", active=False, credential_id="k2")]) == []


def test_idn_15_organizations_are_never_compared_with_each_other() -> None:
    assert find_reuse([held("a", organization="one"), held("b", organization="two")]) == []


def test_idn_15_groups_come_worst_first_and_the_same_every_time() -> None:
    items = [
        held("m1", fingerprint=FP_B, source="aws"),
        held("m2", fingerprint=FP_B, source="gcp"),
        held("p1", environment="prod"),
        held("d1", environment="dev"),
    ]
    first = find_reuse(items)
    assert [g.severity for g in first] == ["high", "medium"]
    assert find_reuse(list(reversed(items))) == first


# Import: fingerprints only ----------------------------------------------------------------------
LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=1000)


def row(**extra: object) -> dict[str, object]:
    return {"source": "aws", "external_id": "ci", "credential_id": "k1", **extra}


def parsed(**extra: object):  # type: ignore[no-untyped-def]
    return parse_credential(1, row(**extra), LIMITS)


@pytest.mark.parametrize(
    "value",
    [
        "A" * 64,  # upper case is lower-cased
        "sha256:" + "a" * 64,
        "SHA256:" + "a" * 64,
        "a" * 40,
        "sha1:" + "a" * 40,
        "a" * 32,
        "a" * 128,
    ],
)
def test_idn_15_a_hash_is_accepted_and_stored_as_lower_case_hex(value: str) -> None:
    result = parsed(fingerprint=value)
    assert result.parsed is not None
    stored = result.parsed.fields["fingerprint"]
    assert stored == stored.lower()
    assert ":" not in stored
    assert set(stored) <= set("0123456789abcdef")


@pytest.mark.parametrize(
    "value",
    [
        "hunter2",  # a password
        "ghp_" + "x" * 36,  # a token
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",  # an AWS secret key
        "g" * 64,  # right length, not hex
        "a" * 63,  # not a hash length
        "sha256:" + "a" * 40,  # algorithm and length disagree
        "md5:" + "a" * 32 + "z",
        "has space " + "a" * 54,
    ],
)
def test_idn_15_t03_anything_that_is_not_a_hash_is_refused_and_never_stored(value: str) -> None:
    result = parsed(fingerprint=value)
    assert result.parsed is None
    assert [(e.field, e.code) for e in result.errors] == [("fingerprint", "not_a_fingerprint")]
    assert value not in " ".join(e.message for e in result.errors)  # not echoed back either


def test_idn_15_a_blank_fingerprint_means_none() -> None:
    result = parsed(fingerprint="")
    assert result.parsed is not None
    assert result.parsed.fields["fingerprint"] is None


def test_idn_15_environment_is_normalised_and_checked() -> None:
    ok = parsed(environment=" Prod ")
    assert ok.parsed is not None
    assert ok.parsed.fields["environment"] == "production"
    assert parsed(environment="").parsed is not None
    bad = parsed(environment="x" * 40)
    assert [(e.field, e.code) for e in bad.errors] == [("environment", "too_long")]
