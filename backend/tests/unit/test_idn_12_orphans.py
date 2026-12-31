"""IDN-12: accounts of people who left, and accounts no HR record knows (pure rules)."""

from datetime import UTC, datetime, timedelta

import pytest

from trustgrid.identity.orphans import (
    Person,
    account_keys,
    analyze_orphan,
    has_left,
    person_keys,
)

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)


def person(
    *,
    left_days_ago: int | None = None,
    status: str = "active",
    email: str | None = "ana@example.test",
    login: str | None = None,
) -> Person:
    end = None if left_days_ago is None else NOW - timedelta(days=left_days_ago)
    return Person("E1", status, end, email=email, login=login, department="Finance")


def judge(
    people: list[Person],
    *,
    cls: str | None = "human",
    enabled: bool = True,
    last_login: datetime | None = None,
    basis: str | None = None,
    break_glass: bool = False,
    roster: bool = True,
):  # type: ignore[no-untyped-def]
    return analyze_orphan(
        identity_class=cls,
        enabled=enabled,
        last_login=last_login,
        privileged_basis=basis,
        break_glass=break_glass,
        people=people,
        roster_loaded=roster,
        now=NOW,
    )


def test_idn_12_t01_a_person_who_left_with_an_enabled_account_is_critical() -> None:
    result = judge([person(left_days_ago=10)])

    assert result.matched
    [finding] = result.findings
    assert finding.rule == "orphan.departed_active"
    assert finding.severity == "critical"
    assert finding.evidence["days_since_departure"] == 10
    assert "10 days ago" in finding.reason
    assert finding.recommendation  # what to do about it


def test_idn_12_t01_a_sign_in_after_leaving_is_said_so() -> None:
    result = judge([person(left_days_ago=10)], last_login=NOW - timedelta(days=3))

    [finding] = result.findings
    assert finding.evidence["signed_in_after_departure"] is True
    assert finding.evidence["days_after_departure"] == 7
    assert "signed in" in finding.reason


def test_idn_12_t01_no_sign_in_after_leaving_is_not_claimed() -> None:
    result = judge([person(left_days_ago=10)], last_login=NOW - timedelta(days=30))

    assert result.findings[0].evidence["signed_in_after_departure"] is False
    assert "signed in" not in result.findings[0].reason


def test_idn_12_t02_a_person_who_left_with_a_disabled_account_is_fine() -> None:
    result = judge([person(left_days_ago=10)], enabled=False)

    assert result.matched
    assert result.findings == []


def test_idn_12_t03_an_account_no_hr_record_knows_is_flagged_as_unmatched() -> None:
    result = judge([])

    assert not result.matched
    [finding] = result.findings
    assert finding.rule == "orphan.no_hr_match"
    assert finding.severity == "medium"


def test_idn_12_t03_unmatched_and_privileged_is_high() -> None:
    result = judge([], basis="holds an administrator role")

    assert result.findings[0].severity == "high"


def test_idn_12_without_a_roster_nothing_is_called_unmatched() -> None:
    result = judge([], roster=False)

    assert result.findings == []  # unknown is never read as bad
    assert not result.roster_loaded


def test_idn_12_a_disabled_account_with_no_hr_record_is_left_alone() -> None:
    assert judge([], enabled=False).findings == []


@pytest.mark.parametrize("cls", ["machine", "ai_agent"])
def test_idn_12_machines_and_ai_agents_are_not_people_and_are_never_judged(cls: str) -> None:
    for people in ([], [person(left_days_ago=10)]):
        result = judge(people, cls=cls)
        assert not result.applicable
        assert result.findings == []


@pytest.mark.parametrize("cls", ["human", "shadow", None])
def test_idn_12_every_other_class_is_judged(cls: str | None) -> None:
    assert judge([], cls=cls).applicable


def test_idn_12_a_break_glass_account_is_expected_to_have_no_hr_record() -> None:
    assert judge([], break_glass=True).findings == []


def test_idn_12_a_break_glass_account_of_someone_who_left_is_still_flagged() -> None:
    result = judge([person(left_days_ago=2)], break_glass=True)

    assert [f.rule for f in result.findings] == ["orphan.departed_active"]


def test_idn_12_a_future_leaving_date_is_not_a_departure_yet() -> None:
    p = Person("E1", "active", NOW + timedelta(days=5), email="a@x.test")

    assert not has_left(p, NOW)
    assert judge([p]).findings == []


def test_idn_12_the_moment_of_leaving_counts_as_left() -> None:
    assert has_left(Person("E1", "terminated", NOW, email="a@x.test"), NOW)
    assert has_left(Person("E1", "active", NOW, email="a@x.test"), NOW)


def test_idn_12_terminated_with_no_date_counts_as_left_and_says_the_date_is_unknown() -> None:
    result = judge([person(status="terminated")])

    [finding] = result.findings
    assert finding.rule == "orphan.departed_active"
    assert finding.evidence["days_since_departure"] is None
    assert "date" in finding.reason


def test_idn_12_a_past_end_date_wins_over_a_status_that_says_active() -> None:
    assert has_left(person(left_days_ago=4, status="active"), NOW)


def test_idn_12_a_person_on_leave_has_not_left() -> None:
    assert judge([person(status="on_leave")]).findings == []


def test_idn_12_two_records_that_disagree_are_not_judged_rather_than_guessed() -> None:
    result = judge([person(left_days_ago=10), person()])

    assert result.ambiguous
    assert result.findings == []


def test_idn_12_two_records_that_agree_on_leaving_are_judged() -> None:
    result = judge([person(left_days_ago=10), person(left_days_ago=12)])

    assert not result.ambiguous
    assert result.findings[0].rule == "orphan.departed_active"
    assert result.findings[0].evidence["days_since_departure"] == 10  # the most recent date


def test_idn_12_account_keys_come_from_the_login_and_the_usual_attributes() -> None:
    keys = account_keys(
        "Ana.Schmidt@Example.test",
        {
            "mail": " ANA@example.test ",
            "userPrincipalName": "ana.s@example.test",
            "sAMAccountName": "aschmidt",
            "department": "Finance",  # not a key
            "email": 5,  # not text
        },
    )

    assert keys == {
        "ana.schmidt@example.test",
        "ana@example.test",
        "ana.s@example.test",
        "aschmidt",
    }


def test_idn_12_person_keys_are_the_email_and_the_login_in_lower_case() -> None:
    assert person_keys(person(email="Ana@Example.test", login=" ASchmidt ")) == {
        "ana@example.test",
        "aschmidt",
    }
    assert person_keys(person(email=None, login=None)) == frozenset()


def test_idn_12_names_are_never_a_key() -> None:
    assert "ana schmidt" not in account_keys("x", {"displayName": "Ana Schmidt", "name": "Ana"})
