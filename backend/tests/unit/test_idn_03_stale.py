"""IDN-03: stale and dormant account detection."""

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

from trustgrid.identity.hygiene import evaluate, privilege_basis
from trustgrid.schemas.identity import Identity

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def account(
    external_id: str = "jdoe",
    *,
    name: str | None = None,
    last_login: timedelta | None = None,
    created: timedelta | None = None,
    enabled: bool = True,
    **attributes: Any,
) -> Identity:
    """An account whose last sign-in / creation was this long before NOW."""
    return Identity(
        source="ad",
        external_id=external_id,
        name=name or external_id,
        enabled=enabled,
        last_login=None if last_login is None else NOW - last_login,
        account_created=None if created is None else NOW - created,
        raw_attributes=attributes,
        synthetic=False,
    )


def days(n: int, **kw: int) -> timedelta:
    return timedelta(days=n, **kw)


# The four acceptance tests ---------------------------------------------------------------------
def test_idn_03_t01_exactly_at_the_threshold_is_flagged() -> None:
    result = evaluate(account(last_login=days(60)), NOW, 60)
    assert result.flagged is True
    assert result.status == "stale"
    assert result.days_inactive == 60


def test_idn_03_t02_an_active_account_is_not_flagged() -> None:
    result = evaluate(account(last_login=days(5)), NOW, 60)
    assert (result.flagged, result.status, result.severity) == (False, "active", None)
    assert result.days_inactive == 5


def test_idn_03_t03_a_privileged_account_never_used_is_flagged_high() -> None:
    result = evaluate(account("admin", created=days(90)), NOW, 60)
    assert (result.flagged, result.status, result.severity) == (True, "never_used", "high")
    assert result.days_inactive == 90
    assert result.privileged_basis is not None


def test_idn_03_t04_the_threshold_is_configurable() -> None:
    old = account(last_login=days(45))
    assert evaluate(old, NOW, 30).flagged is True
    assert evaluate(old, NOW, 60).flagged is False


# Boundaries ------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("age", "flagged"),
    [
        (days(59, hours=23, minutes=59, seconds=59), False),
        (days(60), True),
        (days(60, seconds=1), True),
        (days(59), False),
        (days(61), True),
    ],
)
def test_idn_03_the_boundary_is_exact_to_the_second(age: timedelta, flagged: bool) -> None:
    assert evaluate(account(last_login=age), NOW, 60).flagged is flagged


def test_idn_03_days_inactive_rounds_down() -> None:
    result = evaluate(account(last_login=days(60, hours=23)), NOW, 60)
    assert result.days_inactive == 60


def test_idn_03_the_same_boundary_applies_to_a_never_used_account() -> None:
    assert evaluate(account(created=days(60)), NOW, 60).status == "never_used"
    assert evaluate(account(created=days(59, hours=23)), NOW, 60).status == "new"


def test_idn_03_a_sign_in_in_the_future_counts_as_active() -> None:
    result = evaluate(account(last_login=-days(2)), NOW, 60)
    assert (result.flagged, result.status, result.days_inactive) == (False, "active", 0)


def test_idn_03_times_in_other_zones_compare_as_the_same_moment() -> None:
    last = datetime(
        2026, 4, 2, 14, 0, tzinfo=timezone(timedelta(hours=2))
    )  # = 2026-04-02 12:00 UTC: 60 days
    identity = Identity(source="ad", external_id="x", name="x", last_login=last, synthetic=False)
    assert evaluate(identity, NOW, 60).flagged is True


# What is and is not flagged ----------------------------------------------------------------------
def test_idn_03_a_disabled_account_is_not_flagged() -> None:
    result = evaluate(account(last_login=days(400), enabled=False), NOW, 60)
    assert (result.flagged, result.status, result.severity) == (False, "disabled", None)
    assert "disabled" in result.reason.lower()


def test_idn_03_never_used_and_no_creation_date_means_unknown_age() -> None:
    result = evaluate(account(), NOW, 60)
    assert (result.flagged, result.status, result.days_inactive) == (False, "unknown", None)
    assert "unknown" in result.reason.lower()


def test_idn_03_a_new_account_that_has_not_signed_in_yet_is_not_flagged() -> None:
    result = evaluate(account(created=days(3)), NOW, 60)
    assert (result.flagged, result.status) == (False, "new")


def test_idn_03_a_last_sign_in_wins_over_the_creation_date() -> None:
    result = evaluate(account(last_login=days(2), created=days(900)), NOW, 60)
    assert (result.flagged, result.status) == (False, "active")


def test_idn_03_severity_is_medium_when_not_privileged() -> None:
    result = evaluate(account(last_login=days(200)), NOW, 60)
    assert (result.flagged, result.severity, result.privileged_basis) == (True, "medium", None)


def test_idn_03_reasons_give_the_numbers_not_the_account() -> None:
    stale = evaluate(account("jsmith", last_login=days(75)), NOW, 60)
    assert "75" in stale.reason
    assert "60" in stale.reason
    assert "jsmith" not in stale.reason
    never = evaluate(account("jsmith", created=days(90)), NOW, 60)
    assert "90" in never.reason
    assert "60" in never.reason
    assert "jsmith" not in never.reason


def test_idn_03_the_threshold_must_be_positive_and_now_must_have_a_zone() -> None:
    with pytest.raises(ValueError, match="stale_days"):
        evaluate(account(), NOW, 0)
    with pytest.raises(ValueError, match="time zone"):
        evaluate(account(), datetime(2026, 6, 1), 60)  # noqa: DTZ001


# Privilege ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "attributes",
    [
        {"adminCount": 1},
        {"AdminCount": "1"},
        {"admin_count": True},
        {"privileged": True},
        {"MemberOf": "CN=Domain Admins,CN=Users,DC=corp,DC=local"},
        {"memberOf": ["CN=Sales,OU=G,DC=c", "CN=Enterprise Admins,CN=Users,DC=c"]},
        {"MemberOf": "CN=Sales,OU=G,DC=c;CN=Administrators,CN=Builtin,DC=c"},
        {"MemberOf": "CN=Sales,OU=G,DC=c|cn=schema admins,CN=Users,DC=c"},
        {"roles": ["Global Administrator"]},
        {"directoryRoles": "Privileged Role Administrator"},
    ],
)
def test_idn_03_privilege_comes_from_the_source_attributes(attributes: dict[str, Any]) -> None:
    assert privilege_basis(account("jdoe", **attributes)) is not None, attributes


@pytest.mark.parametrize(
    "login", ["admin", "administrator", "root", "svc-admin", "admin.jsmith", "<root_account>"]
)
def test_idn_03_privilege_comes_from_an_admin_style_login(login: str) -> None:
    assert privilege_basis(account(login)) is not None, login


@pytest.mark.parametrize(
    "attributes",
    [
        {"adminCount": 0},
        {"adminCount": "0"},
        {"privileged": False},
        {"MemberOf": "CN=Administrators-Helpdesk,OU=G,DC=c"},  # a different group
        {"MemberOf": "CN=Sales,OU=Domain Admins,DC=c"},  # a folder, not the group
        {"roles": ["Reader"]},
        {"roles": 5},
        {},
    ],
)
def test_idn_03_ordinary_attributes_are_not_privilege(attributes: dict[str, Any]) -> None:
    assert privilege_basis(account("jdoe", **attributes)) is None, attributes


@pytest.mark.parametrize("login", ["jdoe", "administrative-assistant", "admiral", "rooted"])
def test_idn_03_login_words_must_match_whole_words(login: str) -> None:
    assert privilege_basis(account(login)) is None, login


def test_idn_03_an_admin_word_in_a_display_name_with_spaces_is_not_privilege() -> None:
    assert privilege_basis(account("u1", name="Admin Assistant")) is None


def test_idn_03_the_privilege_reason_names_the_basis_not_the_account() -> None:
    result = evaluate(account("admin.jsmith", last_login=days(100)), NOW, 60)
    assert result.severity == "high"
    assert result.privileged_basis is not None
    assert "jsmith" not in result.privileged_basis


def test_idn_03_privilege_is_not_assessed_for_an_unflagged_account() -> None:
    assert evaluate(account("admin", last_login=days(1)), NOW, 60).privileged_basis is None


def test_idn_03_odd_attribute_values_do_not_crash() -> None:
    weird = {
        "memberOf": {"a": 1},
        "roles": [None, 3, {"x": 1}],
        "adminCount": [1],
        "privileged": "x",
    }
    assert privilege_basis(account("jdoe", **weird)) is None
