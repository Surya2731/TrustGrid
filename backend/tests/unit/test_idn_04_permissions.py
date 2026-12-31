"""IDN-04: granted against used permissions, and over-broad grants."""

from datetime import UTC, datetime, timedelta

import pytest

from trustgrid.identity.permissions import analyze, grant_status
from trustgrid.schemas.permission import PermissionGrant

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
WINDOW = 90


def grant(
    permission: str = "s3:GetObject",
    *,
    used_days_ago: float | None = None,
    usage_known: bool = True,
    granted_days_ago: float | None = 400,
    scope: str = "",
) -> PermissionGrant:
    return PermissionGrant(
        identity_id="i-1",
        permission=permission,
        scope=scope,
        granted_at=None if granted_days_ago is None else NOW - timedelta(days=granted_days_ago),
        last_used=None if used_days_ago is None else NOW - timedelta(days=used_days_ago),
        usage_known=usage_known,
        synthetic=False,
    )


def many(total: int, used: int) -> list[PermissionGrant]:
    return [grant(f"svc{n}:Do", used_days_ago=1 if n < used else None) for n in range(total)]


def rules(grants: list[PermissionGrant]) -> dict[str, str]:
    return {f.rule: f.severity for f in analyze(grants, NOW, WINDOW).findings}


# The four acceptance tests ----------------------------------------------------------------------
def test_idn_04_t01_unused_permissions_are_identified() -> None:
    result = analyze(many(20, used=3), NOW, WINDOW)
    assert (result.granted, result.used, result.unused) == (20, 3, 17)
    assert len(result.unused_grants) == 17
    assert {g.permission for g in result.unused_grants} == {f"svc{n}:Do" for n in range(3, 20)}
    finding = next(f for f in result.findings if f.rule == "permissions.unused")
    assert finding.count == 17
    assert "17 of 20" in finding.reason


def test_idn_04_t02_a_wildcard_permission_is_critical() -> None:
    result = analyze([grant("*:*", used_days_ago=1)], NOW, WINDOW)
    assert [(f.rule, f.severity) for f in result.findings] == [
        ("permissions.wildcard_all", "critical")
    ]
    assert result.severity == "critical"
    assert result.excessive is True


def test_idn_04_t03_granted_equal_to_used_is_clean() -> None:
    result = analyze(many(6, used=6), NOW, WINDOW)
    assert result.findings == []
    assert (result.excessive, result.severity) == (False, None)
    assert (result.granted, result.used, result.unused) == (6, 6, 0)


# Used or unused: the window ----------------------------------------------------------------------
@pytest.mark.parametrize(
    ("days", "status"),
    [(0, "used"), (89.9, "used"), (90, "unused"), (91, "unused"), (400, "unused")],
)
def test_idn_04_a_permission_idle_for_the_whole_window_is_unused(days: float, status: str) -> None:
    assert grant_status(grant(used_days_ago=days), NOW, WINDOW) == status


def test_idn_04_the_window_is_configurable() -> None:
    assert grant_status(grant(used_days_ago=45), NOW, 30) == "unused"
    assert grant_status(grant(used_days_ago=45), NOW, 90) == "used"


def test_idn_04_a_use_in_the_future_counts_as_used() -> None:
    assert grant_status(grant(used_days_ago=-3), NOW, WINDOW) == "used"


def test_idn_04_never_used_and_known_is_unused() -> None:
    assert grant_status(grant(used_days_ago=None), NOW, WINDOW) == "unused"
    assert grant_status(grant(used_days_ago=None, granted_days_ago=None), NOW, WINDOW) == "unused"


def test_idn_04_a_recent_grant_not_used_yet_is_new_not_unused() -> None:
    assert grant_status(grant(granted_days_ago=10), NOW, WINDOW) == "new"
    assert grant_status(grant(granted_days_ago=89.9), NOW, WINDOW) == "new"
    assert grant_status(grant(granted_days_ago=90), NOW, WINDOW) == "unused"


def test_idn_04_no_usage_data_means_unknown_never_unused() -> None:
    assert grant_status(grant(usage_known=False), NOW, WINDOW) == "unknown"
    result = analyze([grant(usage_known=False) for _ in range(5)], NOW, WINDOW)
    assert (result.unknown, result.unused) == (5, 0)
    assert result.findings == []
    assert result.usage_assessed is False


def test_idn_04_mixed_known_and_unknown_usage_only_judges_the_known() -> None:
    result = analyze([grant("a:b", usage_known=False), grant("c:d", used_days_ago=1)], NOW, WINDOW)
    assert (result.used, result.unused, result.unknown) == (1, 0, 1)
    assert result.usage_assessed is True
    assert result.findings == []


# Unused severity ----------------------------------------------------------------------------------
def test_idn_04_unused_is_medium_when_half_or_more_is_unused() -> None:
    assert rules(many(10, used=5))["permissions.unused"] == "medium"
    assert rules(many(10, used=9))["permissions.unused"] == "low"


def test_idn_04_the_unused_share_ignores_unknown_and_new_grants() -> None:
    grants = [
        grant("a:1", used_days_ago=1),
        grant("a:2"),  # unused
        grant("a:3", usage_known=False),
        grant("a:4", granted_days_ago=3),  # new
    ]
    result = analyze(grants, NOW, WINDOW)
    assert (result.used, result.unused, result.new, result.unknown) == (1, 1, 1, 1)
    finding = result.findings[0]
    assert "1 of 3" in finding.reason  # 3 grants whose use is known: used, unused and new
    assert finding.severity == "low"  # a third unused is under the half that makes it medium


# Wildcards ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("permission", ["*", "*:*", " *:* ", "*.*"])
def test_idn_04_every_spelling_of_all_actions_is_critical(permission: str) -> None:
    assert rules([grant(permission, used_days_ago=1)]) == {"permissions.wildcard_all": "critical"}


@pytest.mark.parametrize("permission", ["iam:*", "IAM:*", "sts:*", "organizations:*", "kms:*"])
def test_idn_04_a_wildcard_over_a_sensitive_service_is_high(permission: str) -> None:
    assert rules([grant(permission, used_days_ago=1)]) == {"permissions.wildcard_service": "high"}


@pytest.mark.parametrize("permission", ["s3:*", "ec2:*", "dynamodb:*"])
def test_idn_04_a_wildcard_over_another_service_is_medium(permission: str) -> None:
    assert rules([grant(permission, used_days_ago=1)]) == {"permissions.wildcard_service": "medium"}


@pytest.mark.parametrize(
    "permission", ["s3:Get*", "s3:GetObject", "Directory.Read.All", "iam:PassRole"]
)
def test_idn_04_a_partial_wildcard_or_ordinary_permission_is_not_flagged(permission: str) -> None:
    assert rules([grant(permission, used_days_ago=1)]) == {}


def test_idn_04_the_worst_wildcard_decides_and_each_rule_appears_once() -> None:
    result = analyze(
        [
            grant("*:*", used_days_ago=1),
            grant("iam:*", used_days_ago=1),
            grant("s3:*", used_days_ago=1),
        ],
        NOW,
        WINDOW,
    )
    assert sorted(f.rule for f in result.findings) == [
        "permissions.wildcard_all",
        "permissions.wildcard_service",
    ]
    service = next(f for f in result.findings if f.rule == "permissions.wildcard_service")
    assert (service.severity, service.count) == ("high", 2)
    assert result.severity == "critical"


def test_idn_04_an_unused_wildcard_is_both_unused_and_a_wildcard() -> None:
    assert set(rules([grant("*:*")])) == {"permissions.wildcard_all", "permissions.unused"}


# Scope -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("scope", ["*", "/", "/*", "All", "all resources", "arn:aws:*", " * "])
def test_idn_04_a_scope_that_covers_everything_is_flagged(scope: str) -> None:
    assert rules([grant("s3:GetObject", used_days_ago=1, scope=scope)]) == {
        "permissions.unbounded_scope": "medium"
    }


@pytest.mark.parametrize(
    "scope", ["", "arn:aws:s3:::reports/*", "/subscriptions/abc/resourceGroups/rg1", "project-1"]
)
def test_idn_04_a_bounded_or_missing_scope_is_not_flagged(scope: str) -> None:
    assert rules([grant("s3:GetObject", used_days_ago=1, scope=scope)]) == {}


# Odds and ends ------------------------------------------------------------------------------------
def test_idn_04_no_grants_means_nothing_to_judge() -> None:
    result = analyze([], NOW, WINDOW)
    assert (result.granted, result.findings, result.excessive, result.usage_assessed) == (
        0,
        [],
        False,
        False,
    )


def test_idn_04_the_window_must_be_positive_and_now_must_have_a_zone() -> None:
    with pytest.raises(ValueError, match="window_days"):
        analyze([], NOW, 0)
    with pytest.raises(ValueError, match="time zone"):
        analyze([], datetime(2026, 6, 1), WINDOW)  # noqa: DTZ001


def test_idn_04_statuses_line_up_with_the_grants() -> None:
    grants = many(4, used=2)
    result = analyze(grants, NOW, WINDOW)
    assert [s.status for s in result.statuses] == ["used", "used", "unused", "unused"]
    assert [s.grant for s in result.statuses] == grants


def test_idn_04_reasons_name_numbers_and_kinds_not_identities() -> None:
    result = analyze([grant("*:*")], NOW, WINDOW)
    for finding in result.findings:
        assert "i-1" not in finding.reason


def test_idn_04_the_window_setting_defaults_to_90_and_must_be_positive() -> None:
    from pydantic import ValidationError

    from helpers import make_settings

    assert make_settings().unused_permission_days == 90
    assert make_settings(unused_permission_days=30).unused_permission_days == 30
    with pytest.raises(ValidationError):
        make_settings(unused_permission_days=0)
