"""IDN-06: credential age against the rotation limit."""

from datetime import UTC, datetime, timedelta

import pytest

from trustgrid.identity.credentials import analyze_credentials
from trustgrid.schemas.credential import Credential

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def cred(
    key: str = "access_key_1",
    *,
    age: timedelta | None = timedelta(days=10),
    kind: str = "access_key",
    active: bool = True,
    used_days_ago: float | None = None,
    usage_known: bool = False,
) -> Credential:
    return Credential(
        identity_id="i-1",
        credential_id=key,
        type=kind,  # type: ignore[arg-type]
        issued_at=None if age is None else NOW - age,
        last_used=None if used_days_ago is None else NOW - timedelta(days=used_days_ago),
        usage_known=usage_known,
        active=active,
        synthetic=False,
    )


def run(*creds: Credential, privileged: str | None = None, priv: int = 90, std: int = 180):  # noqa: ANN201
    return analyze_credentials(
        list(creds),
        NOW,
        privileged_basis=privileged,
        privileged_limit_days=priv,
        standard_limit_days=std,
    )


def days(n: float) -> timedelta:
    return timedelta(days=n)


# The three acceptance tests ----------------------------------------------------------
def test_idn_06_t01_a_privileged_key_at_91_days_is_flagged() -> None:
    result = run(cred(age=days(91)), privileged="holds an administrator role")
    assert [(f.severity, f.credential_id) for f in result.findings] == [("high", "access_key_1")]
    assert [s.state for s in result.statuses] == ["overdue"]
    assert (result.statuses[0].age_days, result.statuses[0].limit_days) == (91, 90)
    assert "91" in result.findings[0].reason
    assert "90" in result.findings[0].reason


def test_idn_06_t02_a_privileged_key_at_89_days_is_not_flagged() -> None:
    result = run(cred(age=days(89)), privileged="holds an administrator role")
    assert result.findings == []
    assert [s.state for s in result.statuses] == ["ok"]


def test_idn_06_t03_the_limit_for_a_non_privileged_identity_differs() -> None:
    key = cred(age=days(120))
    assert run(key, priv=90, std=180).findings == []
    assert [f.severity for f in run(key, privileged="x", priv=90, std=180).findings] == ["high"]
    over = run(cred(age=days(181)), priv=90, std=180)
    assert [f.severity for f in over.findings] == ["medium"]


# Boundary ----------------------------------------------------------
@pytest.mark.parametrize(
    ("age", "state"),
    [
        (days(89), "ok"),
        (days(89) + timedelta(hours=23, minutes=59, seconds=59), "ok"),
        (days(90), "ok"),  # "older than" the limit: exactly the limit is not yet overdue
        (days(90) + timedelta(seconds=1), "overdue"),
        (days(91), "overdue"),
        (days(365), "overdue"),
    ],
)
def test_idn_06_a_key_is_overdue_only_when_older_than_the_limit(age: timedelta, state: str) -> None:
    assert run(cred(age=age), privileged="x").statuses[0].state == state


def test_idn_06_age_in_days_rounds_down() -> None:
    result = run(cred(age=days(91) + timedelta(hours=23)), privileged="x")
    assert result.statuses[0].age_days == 91


# States ----------------------------------------------------------
def test_idn_06_a_deactivated_credential_is_not_flagged() -> None:
    result = run(cred(age=days(900), active=False), privileged="x")
    assert (result.findings, [s.state for s in result.statuses]) == ([], ["inactive"])


def test_idn_06_no_creation_date_is_unknown_never_ok() -> None:
    result = run(cred(age=None), privileged="x")
    assert result.findings == []
    assert [s.state for s in result.statuses] == ["unknown"]
    assert result.statuses[0].age_days is None


def test_idn_06_a_creation_date_in_the_future_is_unknown_not_ok() -> None:
    result = run(cred(age=-days(3)))
    assert [s.state for s in result.statuses] == ["unknown"]
    assert result.statuses[0].age_days is None


def test_idn_06_passwords_are_not_judged_by_the_key_limit() -> None:
    result = run(cred("password", kind="password", age=days(900)), privileged="x")
    assert (result.findings, [s.state for s in result.statuses]) == ([], ["not_checked"])


@pytest.mark.parametrize(
    "kind", ["access_key", "api_key", "token", "certificate", "ssh_key", "other"]
)
def test_idn_06_every_other_type_is_judged(kind: str) -> None:
    assert run(cred(kind=kind, age=days(400))).statuses[0].state == "overdue"


# Reasons and recommendations ----------------------------------------------------------
def test_idn_06_the_reason_says_which_limit_applied() -> None:
    privileged = run(cred(age=days(100)), privileged="holds an administrator role").findings[0]
    assert "privileged" in privileged.reason
    standard = run(cred(age=days(200))).findings[0]
    assert "privileged" not in standard.reason
    assert "180" in standard.reason


def test_idn_06_a_never_used_overdue_credential_is_better_deleted() -> None:
    finding = run(cred(age=days(300), usage_known=True, used_days_ago=None)).findings[0]
    assert "never used" in finding.reason.lower()
    assert "delete" in finding.recommendation.lower()


def test_idn_06_a_used_overdue_credential_is_to_be_rotated() -> None:
    finding = run(cred(age=days(300), usage_known=True, used_days_ago=2)).findings[0]
    assert "2 days ago" in finding.reason
    assert "rotate" in finding.recommendation.lower()


def test_idn_06_unknown_usage_says_nothing_about_use() -> None:
    finding = run(cred(age=days(300), usage_known=False)).findings[0]
    assert "used" not in finding.reason.lower()
    assert "delete" not in finding.recommendation.lower()


def test_idn_06_a_disabled_identity_lowers_the_severity() -> None:
    result = analyze_credentials(
        [cred(age=days(300))],
        NOW,
        privileged_basis="x",
        privileged_limit_days=90,
        standard_limit_days=180,
        enabled=False,
    )
    assert [f.severity for f in result.findings] == ["low"]
    assert "disabled" in result.findings[0].reason


def test_idn_06_one_finding_per_overdue_credential_worst_first_and_never_the_account() -> None:
    result = run(
        cred("access_key_1", age=days(200)),
        cred("access_key_2", age=days(400)),
        cred("access_key_3", age=days(5)),
    )
    assert [f.credential_id for f in result.findings] == ["access_key_2", "access_key_1"]
    assert all("i-1" not in f.reason for f in result.findings)


def test_idn_06_the_privileged_basis_is_carried_through() -> None:
    assert (
        run(cred(), privileged="holds an administrator role").privileged_basis
        == "holds an administrator role"
    )
    assert run(cred()).privileged_basis is None
    assert run(cred(), privileged="x").limit_days == 90
    assert run(cred()).limit_days == 180


def test_idn_06_no_credentials_means_nothing_to_report() -> None:
    result = run()
    assert (result.findings, result.statuses) == ([], [])


def test_idn_06_the_limits_must_be_positive_and_now_must_have_a_zone() -> None:
    with pytest.raises(ValueError, match="limit"):
        run(priv=0)
    with pytest.raises(ValueError, match="limit"):
        run(std=0)
    naive = datetime(2026, 6, 1)  # noqa: DTZ001
    with pytest.raises(ValueError, match="time zone"):
        analyze_credentials(
            [], naive, privileged_basis=None, privileged_limit_days=90, standard_limit_days=180
        )
