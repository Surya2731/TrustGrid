"""IDN-05: permanent administrator roles, and what is not one."""

from datetime import UTC, datetime, timedelta

import pytest

from trustgrid.identity.standing_admin import analyze_roles, is_admin_role, is_break_glass
from trustgrid.schemas.role import RoleGrant

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def role(
    name: str = "Global Administrator",
    *,
    expires_in: timedelta | None = None,
    granted_days_ago: float | None = 400,
    used_days_ago: float | None = None,
    usage_known: bool = False,
    scope: str = "",
) -> RoleGrant:
    return RoleGrant(
        identity_id="i-1",
        role=name,
        scope=scope,
        granted_at=None if granted_days_ago is None else NOW - timedelta(days=granted_days_ago),
        expires_at=None if expires_in is None else NOW + expires_in,
        last_used=None if used_days_ago is None else NOW - timedelta(days=used_days_ago),
        usage_known=usage_known,
        synthetic=False,
    )


def run(*grants: RoleGrant, **kw: object):  # noqa: ANN201
    options = {"enabled": True, "break_glass": False, "timebound_max_days": 7}
    return analyze_roles(list(grants), NOW, **{**options, **kw})  # type: ignore[arg-type]


# The three acceptance tests ---------------------------------------------------------------------
def test_idn_05_t01_a_permanent_admin_role_is_flagged() -> None:
    result = run(role())
    assert [(f.severity, f.role) for f in result.findings] == [("high", "Global Administrator")]
    assert result.standing == 1
    assert "no expiry" in result.findings[0].reason
    assert "just-in-time" in result.findings[0].recommendation


def test_idn_05_t02_a_time_bound_admin_role_is_not_flagged() -> None:
    result = run(role(expires_in=timedelta(hours=2)))
    assert result.findings == []
    assert (result.standing, result.time_bound) == (0, 1)
    assert [s.state for s in result.roles] == ["time_bound"]


def test_idn_05_t03_a_break_glass_account_is_informational_only() -> None:
    result = run(role(), break_glass=True)
    assert [f.severity for f in result.findings] == ["info"]
    assert result.break_glass is True
    assert "break-glass" in result.findings[0].reason.lower()


# What is an administrator role ------------------------------------------------------------------
@pytest.mark.parametrize(
    "name",
    [
        "Global Administrator", "Domain Admins", "AdministratorAccess", "Enterprise Admins",
        "Privileged Role Administrator", "root", "Owner", "SuperUser", "db_admin", "sys-admin",
        "cn=Domain Admins", "  global administrator  ",
    ],
)  # fmt: skip
def test_idn_05_these_role_names_are_administrator_roles(name: str) -> None:
    assert is_admin_role(name) is True, name


@pytest.mark.parametrize(
    "name",
    ["Reader", "Contributor", "Help Desk", "Administrative Assistant", "Application Owner",
     "Storage Blob Data Owner", "rooted", "Billing Reader", "admiral", ""],
)  # fmt: skip
def test_idn_05_these_role_names_are_not(name: str) -> None:
    assert is_admin_role(name) is False, name


def test_idn_05_extra_admin_roles_can_be_configured_and_match_the_whole_name() -> None:
    extra = frozenset({"contributor", "app registration manager"})
    assert is_admin_role("Contributor", extra) is True
    assert is_admin_role("APP Registration Manager", extra) is True
    assert is_admin_role("Contributor Plus", extra) is False


def test_idn_05_a_configured_admin_role_is_flagged() -> None:
    result = run(role("Contributor"), admin_roles=frozenset({"contributor"}))
    assert len(result.findings) == 1


def test_idn_05_ordinary_roles_make_no_finding() -> None:
    result = run(role("Reader"), role("Help Desk"))
    assert result.findings == []
    assert [s.state for s in result.roles] == ["not_admin", "not_admin"]
    assert result.admin_roles == 0


# Time-bound, expired and long-dated -------------------------------------------------------------
def test_idn_05_an_expired_admin_role_is_not_in_force_and_not_flagged() -> None:
    result = run(role(expires_in=-timedelta(minutes=1)))
    assert result.findings == []
    assert [s.state for s in result.roles] == ["expired"]


def test_idn_05_the_expiry_moment_itself_counts_as_expired() -> None:
    assert [s.state for s in run(role(expires_in=timedelta(0))).roles] == ["expired"]


@pytest.mark.parametrize(
    ("remaining", "state"),
    [
        (timedelta(days=7), "time_bound"),  # exactly the limit is allowed
        (timedelta(days=7, seconds=1), "standing"),
        (timedelta(days=400), "standing"),
        (timedelta(hours=8), "time_bound"),
    ],
)
def test_idn_05_an_expiry_further_away_than_the_limit_is_still_standing(
    remaining: timedelta, state: str
) -> None:
    assert [s.state for s in run(role(expires_in=remaining)).roles] == [state]


def test_idn_05_a_long_dated_role_says_why_it_is_standing() -> None:
    reason = run(role(expires_in=timedelta(days=365))).findings[0].reason
    assert "365" in reason
    assert "7-day" in reason


def test_idn_05_the_limit_is_configurable() -> None:
    soon = role(expires_in=timedelta(days=3))
    assert run(soon, timebound_max_days=1).findings
    assert not run(soon, timebound_max_days=7).findings


# Severity ---------------------------------------------------------------------------------------
def test_idn_05_a_disabled_account_with_a_standing_admin_role_is_low() -> None:
    result = run(role(), enabled=False)
    assert [f.severity for f in result.findings] == ["low"]
    assert "disabled" in result.findings[0].reason


def test_idn_05_break_glass_wins_over_disabled() -> None:
    assert [f.severity for f in run(role(), enabled=False, break_glass=True).findings] == ["info"]


def test_idn_05_one_finding_per_standing_role_with_the_worst_first() -> None:
    result = run(
        role("Domain Admins"), role("Global Administrator", scope="tenant"), role("Reader")
    )
    assert len(result.findings) == 2
    assert {f.role for f in result.findings} == {"Domain Admins", "Global Administrator"}
    assert result.admin_roles == 2


# Usage and age in the reason ----------------------------------------------------------------------
def test_idn_05_the_reason_mentions_age_and_last_use_when_known() -> None:
    reason = run(role(granted_days_ago=400, used_days_ago=3, usage_known=True)).findings[0].reason
    assert "400 days" in reason
    assert "3 days ago" in reason


def test_idn_05_a_standing_role_unused_for_the_window_gets_a_stronger_recommendation() -> None:
    idle = run(role(used_days_ago=200, usage_known=True), idle_days=90).findings[0]
    assert "200" in idle.reason
    assert "remove" in idle.recommendation.lower()
    never = run(role(used_days_ago=None, usage_known=True), idle_days=90).findings[0]
    assert "never used" in never.reason.lower()
    assert "remove" in never.recommendation.lower()


def test_idn_05_unknown_usage_says_nothing_about_use() -> None:
    finding = run(role(usage_known=False)).findings[0]
    assert "used" not in finding.reason.lower()
    assert "remove" not in finding.recommendation.lower()


def test_idn_05_a_recently_used_role_keeps_the_ordinary_recommendation() -> None:
    finding = run(role(used_days_ago=3, usage_known=True), idle_days=90).findings[0]
    assert "just-in-time" in finding.recommendation


# Break-glass matching -----------------------------------------------------------------------------
class Who:
    def __init__(self, external_id: str, name: str, **attrs: object) -> None:
        self.source = "ad"
        self.external_id = external_id
        self.name = name
        self.raw_attributes = dict(attrs)


@pytest.mark.parametrize(
    "who",
    [
        Who("breakglass1", "Break Glass One"),
        Who("x", "BREAKGLASS1"),
        Who("guid-1", "Emergency", userPrincipalName="bg1@corp.example"),
        Who("guid-2", "Emergency", mail="BG1@corp.example"),
    ],
)
def test_idn_05_break_glass_matches_on_login_name_or_email(who: Who) -> None:
    accounts = frozenset({"breakglass1", "bg1@corp.example"})
    assert is_break_glass(who, accounts) is True


def test_idn_05_break_glass_needs_a_whole_match_and_an_allowlist() -> None:
    accounts = frozenset({"breakglass1"})
    assert is_break_glass(Who("breakglass10", "x"), accounts) is False
    assert is_break_glass(Who("xbreakglass1", "x"), accounts) is False
    assert is_break_glass(Who("breakglass1", "x"), frozenset()) is False


# Odds and ends ------------------------------------------------------------------------------------
def test_idn_05_no_roles_means_nothing_to_report() -> None:
    result = run()
    assert (result.findings, result.admin_roles, result.standing) == ([], 0, 0)


def test_idn_05_the_limit_must_be_positive_and_now_must_have_a_zone() -> None:
    with pytest.raises(ValueError, match="timebound_max_days"):
        run(timebound_max_days=0)
    naive = datetime(2026, 6, 1)  # noqa: DTZ001
    with pytest.raises(ValueError, match="time zone"):
        analyze_roles([], naive, enabled=True, break_glass=False, timebound_max_days=7)


def test_idn_05_the_account_name_is_never_in_the_text() -> None:
    finding = run(role()).findings[0]
    assert "i-1" not in finding.reason + finding.recommendation
