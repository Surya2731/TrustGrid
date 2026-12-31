"""IDN-09: the same person across directories (pure rules)."""

import pytest

from trustgrid.identity.correlation import Account, Decision, correlate, name_tokens


def acct(
    ident: str,
    source: str,
    name: str,
    external_id: str | None = None,
    *,
    emails: tuple[str, ...] = (),
    department: str | None = None,
    org: str = "org",
    enabled: bool = True,
) -> Account:
    return Account(
        identity_id=ident,
        organization_id=org,
        source=source,
        external_id=external_id or ident,
        name=name,
        emails=frozenset(e.lower() for e in emails),
        department=department,
        enabled=enabled,
    )


def linked(result) -> list[set[str]]:  # type: ignore[no-untyped-def]
    return sorted(
        ({a.identity_id for a in p.accounts} for p in result.people if len(p.accounts) > 1),
        key=sorted,
    )


# Exact email ------------------------------------------------------------------------------------
def test_idn_09_t01_the_same_email_in_ad_and_the_idp_is_one_person() -> None:
    result = correlate(
        [
            acct("ad1", "ad", "Ana Diaz", emails=("ana.diaz@x.test",)),
            acct("idp1", "idp", "Ana M. Diaz", "ana.diaz@x.test", emails=("ana.diaz@x.test",)),
        ]
    )
    assert linked(result) == [{"ad1", "idp1"}]
    person = next(p for p in result.people if len(p.accounts) == 2)
    assert person.sources == ["ad", "idp"]
    assert [(link.method, link.confidence) for link in person.links] == [("exact_email", 1.0)]
    assert result.candidates == []


def test_idn_09_email_matching_ignores_case() -> None:
    result = correlate(
        [
            acct("a", "ad", "Ana", emails=("Ana@X.test",)),
            acct("b", "idp", "A", emails=("ana@x.test",)),
        ]
    )
    assert linked(result) == [{"a", "b"}]


def test_idn_09_two_accounts_in_one_source_with_one_email_are_not_cross_directory() -> None:
    result = correlate(
        [
            acct("a", "ad", "Ana", emails=("ana@x.test",)),
            acct("b", "ad", "Ana Two", emails=("ana@x.test",)),
        ]
    )
    assert linked(result) == []


def test_idn_09_a_person_in_three_directories_is_one_person() -> None:
    result = correlate(
        [
            acct("a", "ad", "Ana", emails=("ana@x.test",)),
            acct("b", "idp", "Ana", emails=("ana@x.test", "ana.d@x.test")),
            acct("c", "saas", "Ana", emails=("ana.d@x.test",)),
        ]
    )
    assert linked(result) == [{"a", "b", "c"}]
    assert next(p for p in result.people if len(p.accounts) == 3).sources == ["ad", "idp", "saas"]


def test_idn_09_organizations_are_never_correlated_with_each_other() -> None:
    result = correlate(
        [
            acct("a", "ad", "Ana", emails=("ana@x.test",), org="one"),
            acct("b", "idp", "Ana", emails=("ana@x.test",), org="two"),
        ]
    )
    assert linked(result) == []
    assert len(result.people) == 2


# Fuzzy ------------------------------------------------------------------------------------------
def test_idn_09_t02_j_smith_and_john_smith_are_a_candidate_with_a_confidence() -> None:
    result = correlate(
        [
            acct("a", "ad", "j.smith", "j.smith"),
            acct("b", "idp", "John Smith", "john.smith@x.test", emails=("john.smith@x.test",)),
        ]
    )
    assert linked(result) == []  # proposed, not merged
    assert len(result.candidates) == 1
    link = result.candidates[0]
    assert {link.a, link.b} == {"a", "b"}
    assert link.method == "name_match"
    assert 0.6 <= link.confidence < 0.95
    assert "initial" in link.reason


def test_idn_09_the_same_name_in_two_sources_is_a_candidate_not_a_merge() -> None:
    result = correlate(
        [
            acct("a", "ad", "Priya Raman", emails=("p.raman@x.test",)),
            acct("b", "saas", "Priya Raman", emails=("priya@y.test",)),
        ]
    )
    assert linked(result) == []
    assert [c.method for c in result.candidates] == ["name_match"]
    assert result.candidates[0].confidence == 0.85


def test_idn_09_a_near_spelling_of_the_name_is_a_weaker_candidate() -> None:
    result = correlate(
        [acct("a", "ad", "Jon Smith"), acct("b", "idp", "John Smith")],
    )
    assert len(result.candidates) == 1
    assert 0.6 <= result.candidates[0].confidence < 0.85


def test_idn_09_t03_different_people_with_similar_names_are_not_merged() -> None:
    result = correlate(
        [
            acct("a", "ad", "John Smith"),
            acct("b", "idp", "Joan Smythe"),
            acct("c", "saas", "Jane Smith"),
            acct("d", "saas", "Mark Smith"),
        ]
    )
    assert linked(result) == []
    pairs = {frozenset({c.a, c.b}) for c in result.candidates}
    assert frozenset({"a", "d"}) not in pairs  # J versus M
    assert frozenset({"a", "c"}) not in pairs  # John and Jane are not Jon and John
    assert all(c.confidence < 0.95 for c in result.candidates)


def test_idn_09_two_people_who_share_a_name_in_one_directory_are_not_proposed() -> None:
    result = correlate(
        [
            acct("a1", "ad", "Sam Lee", "sam.lee1"),
            acct("a2", "ad", "Sam Lee", "sam.lee2"),
            acct("b", "idp", "Sam Lee", "sam.lee@x.test"),
        ]
    )
    assert linked(result) == []
    assert result.candidates == []  # the name alone cannot say which Sam Lee it is


def test_idn_09_a_different_department_lowers_the_confidence() -> None:
    same = correlate(
        [
            acct("a", "ad", "Ana Diaz", department="eng"),
            acct("b", "idp", "Ana Diaz", department="eng"),
        ]
    )
    different = correlate(
        [
            acct("a", "ad", "Ana Diaz", department="eng"),
            acct("b", "idp", "Ana Diaz", department="finance"),
        ]
    )
    assert same.candidates[0].confidence > different.candidates[0].confidence
    assert "different departments" in different.candidates[0].reason


def test_idn_09_a_candidate_between_accounts_already_one_person_is_not_repeated() -> None:
    result = correlate(
        [
            acct("a", "ad", "Ana Diaz", emails=("ana@x.test",)),
            acct("b", "idp", "Ana Diaz", emails=("ana@x.test",)),
        ]
    )
    assert result.candidates == []


def test_idn_09_the_threshold_decides_what_is_shown() -> None:
    accounts = [acct("a", "ad", "Jon Smith"), acct("b", "idp", "John Smith")]
    assert correlate(accounts, candidate_threshold=0.95).candidates == []
    assert len(correlate(accounts, candidate_threshold=0.5).candidates) == 1


# Decisions --------------------------------------------------------------------------------------
def test_idn_09_t04_a_manual_unlink_persists_when_the_correlation_is_run_again() -> None:
    accounts = [
        acct("a", "ad", "Ana", emails=("ana@x.test",)),
        acct("b", "idp", "Ana", emails=("ana@x.test",)),
    ]
    decisions = [Decision("a", "b", "unlinked")]
    first = correlate(accounts, decisions)
    again = correlate(accounts, decisions)
    assert linked(first) == [] == linked(again)
    assert first.candidates == [] == again.candidates  # not proposed again either
    assert len(first.people) == 2


def test_idn_09_the_order_of_the_pair_in_a_decision_does_not_matter() -> None:
    accounts = [
        acct("a", "ad", "Ana", emails=("ana@x.test",)),
        acct("b", "idp", "Ana", emails=("ana@x.test",)),
    ]
    assert linked(correlate(accounts, [Decision("b", "a", "unlinked")])) == []


def test_idn_09_a_confirmed_candidate_becomes_a_link_with_the_analysts_word() -> None:
    accounts = [acct("a", "ad", "j.smith", "j.smith"), acct("b", "idp", "John Smith")]
    result = correlate(accounts, [Decision("a", "b", "linked")])
    assert linked(result) == [{"a", "b"}]
    assert result.people[0].links[0].method == "confirmed"
    assert result.candidates == []


def test_idn_09_an_unlink_keeps_two_accounts_apart_even_through_a_third() -> None:
    accounts = [
        acct("a", "ad", "Ana", emails=("ana@x.test",)),
        acct("b", "idp", "Ana", emails=("ana@x.test", "ana2@x.test")),
        acct("c", "saas", "Ana", emails=("ana2@x.test",)),
    ]
    result = correlate(accounts, [Decision("a", "c", "unlinked")])
    people = linked(result)
    assert all(not {"a", "c"} <= group for group in people)


# Order and names --------------------------------------------------------------------------------
def test_idn_09_the_answer_does_not_depend_on_the_order_of_the_input() -> None:
    accounts = [
        acct("a", "ad", "Ana Diaz", emails=("ana@x.test",)),
        acct("b", "idp", "Ana Diaz", emails=("ana@x.test",)),
        acct("c", "saas", "j.smith"),
        acct("d", "idp", "John Smith"),
    ]
    assert correlate(accounts) == correlate(list(reversed(accounts)))


@pytest.mark.parametrize(
    ("name", "external", "expected"),
    [
        ("John Smith", "jsmith1", ["john", "smith"]),
        ("j.smith", "j.smith", ["j", "smith"]),
        ("J. Smith", "x", ["j", "smith"]),
        ("María  Pérez", "m", ["maria", "perez"]),
        ("john.smith@x.test", "john.smith@x.test", ["john", "smith"]),
        ("ci-deployer", "ci-deployer", ["ci", "deployer"]),
        ("", "ana_lopez2", ["ana", "lopez"]),
    ],
)
def test_idn_09_names_are_reduced_to_comparable_words(
    name: str, external: str, expected: list[str]
) -> None:
    assert name_tokens(name, external) == expected


def test_idn_09_every_account_is_in_exactly_one_person() -> None:
    accounts = [
        acct("a", "ad", "Ana", emails=("ana@x.test",)),
        acct("b", "idp", "Ana", emails=("ana@x.test",)),
        acct("c", "idp", "Zed Quinn"),
    ]
    result = correlate(accounts)
    members = [a.identity_id for p in result.people for a in p.accounts]
    assert sorted(members) == ["a", "b", "c"]


def test_idn_09_mixed_status_marks_a_person_enabled_in_one_place_and_off_in_another() -> None:
    result = correlate(
        [
            acct("a", "ad", "Ana", emails=("ana@x.test",), enabled=False),
            acct("b", "idp", "Ana", emails=("ana@x.test",), enabled=True),
        ]
    )
    assert result.people[0].mixed_status is True
