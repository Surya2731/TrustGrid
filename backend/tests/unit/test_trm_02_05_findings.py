"""TRM-02, TRM-03 and TRM-04: ownership, dormancy and over-scoped permissions (pure rules)."""

from datetime import UTC, datetime, timedelta

import pytest

from trustgrid.identity.orphans import Person
from trustgrid.trustmap.findings import analyze_integration
from trustgrid.trustmap.scopes import normalize_scopes

NOW = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
OWNER = "ana@example.test"


def judge(  # noqa: ANN201
    *,
    owner: str | None = OWNER,
    people: list[Person] | None = None,
    roster: bool = True,
    enabled: bool = True,
    used_days_ago: int | None = 5,
    usage_known: bool = True,
    granted_days_ago: int | None = 400,
    scopes: list[str] | None = None,
    observed: list[str] | None = None,
    dormant_days: int = 90,
):
    scopes = ["openid"] if scopes is None else scopes
    return analyze_integration(
        owner=owner,
        enabled=enabled,
        usage_known=usage_known,
        last_used=None if used_days_ago is None else NOW - timedelta(days=used_days_ago),
        granted_at=None if granted_days_ago is None else NOW - timedelta(days=granted_days_ago),
        scopes=normalize_scopes(scopes),
        used=None if observed is None else normalize_scopes(observed),
        people=people if people is not None else [staff(left_days_ago=None)],
        roster_loaded=roster,
        now=NOW,
        dormant_days=dormant_days,
    )


def staff(*, left_days_ago: int | None, status: str = "active") -> Person:
    end = None if left_days_ago is None else NOW - timedelta(days=left_days_ago)
    return Person("E1", status, end, email=OWNER)


def one(result, rule: str):  # type: ignore[no-untyped-def]
    return next(f for f in result.findings if f.rule == rule)


def rules(result) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.rule for f in result.findings]


# TRM-02 -----------------------------------------------------------------------------------------
def test_trm_02_t01_an_integration_with_no_owner_is_flagged() -> None:
    result = judge(owner=None, people=[])
    assert rules(result) == ["integration.no_owner"]
    assert result.ownership == "none"
    assert result.findings[0].severity == "medium"
    assert "no owner" in result.findings[0].reason.lower()


def test_trm_02_t01_a_blank_owner_is_no_owner() -> None:
    assert rules(judge(owner="   ", people=[])) == ["integration.no_owner"]


def test_trm_02_t01_no_owner_is_high_when_the_scopes_are_high_risk() -> None:
    result = judge(owner=None, people=[], scopes=["Mail.ReadWrite"])
    assert one(result, "integration.no_owner").severity == "high"


def test_trm_02_t02_an_owner_who_left_is_flagged_as_orphaned() -> None:
    result = judge(people=[staff(left_days_ago=21, status="terminated")])
    assert rules(result) == ["integration.owner_departed"]
    assert result.ownership == "departed"
    finding = result.findings[0]
    assert finding.severity == "high"
    assert "left 21 days ago" in finding.reason
    assert finding.evidence["days_since_departure"] == 21


def test_trm_02_t02_an_owner_who_left_is_critical_when_the_scopes_are_high_risk() -> None:
    result = judge(people=[staff(left_days_ago=3, status="terminated")], scopes=["Mail.ReadWrite"])
    assert one(result, "integration.owner_departed").severity == "critical"


def test_trm_02_t03_an_active_owner_is_fine() -> None:
    result = judge()
    assert result.findings == []
    assert result.ownership == "ok"


@pytest.mark.parametrize(
    ("people", "roster"),
    [
        ([], False),  # no roster at all
        ([], True),  # a roster that does not name the owner: a team alias, perhaps
        (
            [staff(left_days_ago=10, status="terminated"), staff(left_days_ago=None)],
            True,
        ),  # two records that disagree
    ],
)
def test_trm_02_an_owner_we_cannot_check_is_unverified_never_flagged(
    people: list[Person], roster: bool
) -> None:
    result = judge(people=people, roster=roster)
    assert result.findings == []
    assert result.ownership == "unverified"


def test_trm_02_a_future_leaving_date_is_not_a_departure() -> None:
    future = Person("E1", "active", NOW + timedelta(days=10), email=OWNER)
    assert judge(people=[future]).ownership == "ok"


# TRM-03 -----------------------------------------------------------------------------------------
def test_trm_03_t01_unused_for_longer_than_the_threshold_is_dormant() -> None:
    result = judge(used_days_ago=120)
    assert rules(result) == ["integration.dormant"]
    assert result.activity == "dormant"
    finding = result.findings[0]
    assert finding.severity == "medium"
    assert finding.evidence == {"days_since_use": 120, "threshold_days": 90, "never_used": False}
    assert "120 days" in finding.reason


def test_trm_03_the_threshold_is_configurable() -> None:
    assert judge(used_days_ago=40).findings == []
    assert rules(judge(used_days_ago=40, dormant_days=30)) == ["integration.dormant"]


def test_trm_03_t02_never_used_is_dormant_and_high_with_a_high_risk_scope() -> None:
    low = judge(used_days_ago=None, scopes=["openid"])
    high = judge(used_days_ago=None, scopes=["Mail.ReadWrite"])
    assert rules(low) == ["integration.dormant"]
    assert low.findings[0].severity == "medium"
    assert low.findings[0].evidence["never_used"] is True
    assert high.findings[0].severity == "high"


def test_trm_03_a_stale_integration_with_a_high_risk_scope_is_high() -> None:
    assert judge(used_days_ago=200, scopes=["Mail.ReadWrite"]).findings[0].severity == "high"


def test_trm_03_t03_a_recently_used_integration_is_fine() -> None:
    result = judge(used_days_ago=5)
    assert result.findings == []
    assert result.activity == "active"


def test_trm_03_when_use_is_not_reported_nothing_is_judged() -> None:
    result = judge(used_days_ago=None, usage_known=False)
    assert result.findings == []
    assert result.activity == "not_reported"


def test_trm_03_a_grant_newer_than_the_threshold_has_not_had_time_to_be_used() -> None:
    result = judge(used_days_ago=None, granted_days_ago=10)
    assert result.findings == []
    assert result.activity == "not_yet_used"


def test_trm_03_never_used_with_no_grant_date_is_still_dormant() -> None:
    assert rules(judge(used_days_ago=None, granted_days_ago=None)) == ["integration.dormant"]


def test_trm_03_a_switched_off_integration_is_not_judged_at_all() -> None:
    result = judge(
        enabled=False, owner=None, people=[], used_days_ago=300, scopes=["Mail.ReadWrite"]
    )
    assert result.findings == []
    assert (result.ownership, result.activity) == ("not_judged", "not_judged")


# TRM-04 -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("scope", ["manage_users", "full_access"])
def test_trm_04_t01_a_high_risk_scope_is_flagged(scope: str) -> None:
    result = judge(scopes=["openid", scope])
    assert rules(result) == ["integration.high_risk_scope"]
    finding = result.findings[0]
    assert finding.severity == "critical"
    assert finding.evidence["scopes"] == [scope]


def test_trm_04_a_high_scope_is_high_and_lists_every_scope_that_is_high_or_worse() -> None:
    result = judge(scopes=["Mail.ReadWrite", "Files.ReadWrite.All", "openid"])
    assert result.findings[0].severity == "high"
    assert result.findings[0].evidence["scopes"] == ["Mail.ReadWrite", "Files.ReadWrite.All"]


def test_trm_04_t02_a_read_only_scope_is_low_risk_and_not_flagged() -> None:
    assert judge(scopes=["read:profile"]).findings == []
    assert judge(scopes=["Mail.Read", "Files.Read.All"]).findings == []  # medium: not flagged


def test_trm_04_an_unrecognised_scope_is_never_flagged_and_never_called_fine() -> None:
    assert judge(scopes=["banana"]).findings == []


def test_trm_04_t03_a_scope_that_exceeds_observed_use_is_over_scoped() -> None:
    result = judge(scopes=["Mail.ReadWrite", "openid"], observed=["Mail.Read", "openid"])
    over = [f for f in result.findings if f.rule == "integration.over_scoped"]
    assert len(over) == 1
    assert over[0].severity == "high"
    assert "only read" in over[0].reason
    assert over[0].evidence["scopes"] == [
        {"scope": "Mail.ReadWrite", "granted": "write", "observed": "read"}
    ]


def test_trm_04_a_granted_scope_with_no_observed_use_at_all_is_over_scoped() -> None:
    result = judge(scopes=["Files.ReadWrite.All"], observed=["Mail.Read"])
    finding = next(f for f in result.findings if f.rule == "integration.over_scoped")
    assert finding.evidence["scopes"][0]["observed"] is None
    assert "no use" in finding.reason


def test_trm_04_use_that_covers_the_grant_is_not_over_scoped() -> None:
    assert judge(scopes=["Mail.ReadWrite"], observed=["Mail.Send"]).findings[0].rule == (
        "integration.high_risk_scope"
    )
    result = judge(scopes=["Mail.ReadWrite"], observed=["Mail.Send"])
    assert "integration.over_scoped" not in rules(result)


def test_trm_04_nothing_is_judged_over_scoped_when_use_is_not_reported() -> None:
    result = judge(scopes=["Mail.ReadWrite"], observed=None)
    assert "integration.over_scoped" not in rules(result)


def test_trm_04_observed_use_of_nothing_means_every_write_scope_is_unused() -> None:
    result = judge(scopes=["Mail.ReadWrite"], observed=[])
    assert "integration.over_scoped" in rules(result)


def test_trm_04_read_scopes_and_sign_in_scopes_are_not_over_scoped() -> None:
    result = judge(scopes=["Mail.Read", "openid", "offline_access"], observed=[])
    assert result.findings == []


def test_trm_04_medium_over_scoping_is_medium() -> None:
    result = judge(scopes=["calendar"], observed=["calendar.readonly"])
    over = next(f for f in result.findings if f.rule == "integration.over_scoped")
    assert over.severity == "medium"


# All together -----------------------------------------------------------------------------------
def test_a_bad_integration_has_every_kind_of_finding_worst_first() -> None:
    result = judge(
        owner=None,
        people=[],
        used_days_ago=250,
        scopes=["Mail.ReadWrite"],
        observed=["Mail.Read"],
    )
    assert sorted(rules(result)) == [
        "integration.dormant",
        "integration.high_risk_scope",
        "integration.no_owner",
        "integration.over_scoped",
    ]
    order = {"critical": 0, "high": 1, "medium": 2}
    severities = [order[f.severity] for f in result.findings]
    assert severities == sorted(severities)
