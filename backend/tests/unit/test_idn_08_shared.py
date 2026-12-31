"""IDN-08: generic names and interactive use from many hosts."""

from datetime import UTC, datetime, timedelta

import pytest

from trustgrid.identity.shared import (
    HostPeak,
    analyze_shared,
    generic_match,
    peak_hosts,
)

T0 = datetime(2026, 11, 1, 9, 0, tzinfo=UTC)
WINDOW = timedelta(hours=24)


def logins(*hosts: str, spacing: timedelta = timedelta(minutes=10)) -> list[tuple[datetime, str]]:
    return [(T0 + i * spacing, host) for i, host in enumerate(hosts)]


def analyze(**overrides: object):  # type: ignore[no-untyped-def]
    values: dict[str, object] = {
        "name": "Alice Smith",
        "external_id": "alice",
        "identity_class": "human",
        "enabled": True,
        "privileged_basis": None,
        "break_glass": False,
        "logins": [],
        "extra_generic": frozenset(),
        "threshold": 5,
        "window_hours": 24,
        "lookback_days": 30,
    }
    values.update(overrides)
    return analyze_shared(**values)  # type: ignore[arg-type]


# T01 -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "name",
    ["admin", "Admin", "shared-ops", "Administrator", "root", "guest", "test-user", "admin01",
     "ops-team", "Shared Mailbox", "finance_shared", "TeamAccounting", "Support Team"],
)  # fmt: skip
def test_idn_08_t01_generic_and_shared_names_are_flagged(name: str) -> None:
    assert generic_match(name, "x-1", frozenset()) is not None


@pytest.mark.parametrize(
    "name",
    ["Alice Smith", "john.admin", "admin-john", "svc-backup", "Maria Rossi-Team Lead Jr",
     "teamwork", "administrators-of-nothing-in-particular-here", "bob", "Root Beer Co"],
)  # fmt: skip
def test_idn_08_a_personal_or_service_name_is_not_generic(name: str) -> None:
    assert generic_match(name, "plain-login", frozenset()) is None


def test_idn_08_the_login_is_checked_too_and_only_before_the_at_sign() -> None:
    assert generic_match("Anna Lee", "admin@corp.example", frozenset()) == "admin"
    assert generic_match("Anna Lee", "anna@admin.example", frozenset()) is None
    assert generic_match("Anna Lee", "shared-ops", frozenset()) == "shared"


def test_idn_08_extra_generic_names_come_from_settings() -> None:
    assert generic_match("Lobby PC", "lobby", frozenset({"lobby"})) == "lobby"
    assert generic_match("Alice", "alice", frozenset({"lobby"})) is None


def test_idn_08_t01_a_generic_name_gives_a_finding_with_the_right_severity() -> None:
    plain = analyze(name="shared-ops", external_id="shared-ops")
    assert [(f.rule, f.severity) for f in plain.findings] == [("shared.generic_name", "medium")]
    assert plain.findings[0].evidence == {"matched": "shared"}
    privileged = analyze(
        name="admin", external_id="admin", privileged_basis="holds an administrator role"
    )
    assert privileged.findings[0].severity == "high"
    assert "privileged" in privileged.findings[0].reason
    disabled = analyze(name="admin", external_id="admin", enabled=False)
    assert disabled.findings[0].severity == "low"


def test_idn_08_a_break_glass_account_is_expected_to_be_generic() -> None:
    assert analyze(name="admin", external_id="bg-1", break_glass=True).findings == []


# T02 -------------------------------------------------------------------------------------------
def test_idn_08_t02_one_human_on_six_hosts_in_a_day_is_flagged() -> None:
    result = analyze(logins=logins("h1", "h2", "h3", "h4", "h5", "h6"))

    assert [(f.rule, f.severity) for f in result.findings] == [("shared.many_hosts", "medium")]
    evidence = result.findings[0].evidence
    assert (evidence["hosts"], evidence["window_hours"], evidence["threshold"]) == (6, 24, 5)
    assert evidence["window_start"] == T0
    assert result.host_data is True
    assert result.peak_hosts == 6


def test_idn_08_the_threshold_is_inclusive_and_four_hosts_are_fine() -> None:
    assert analyze(logins=logins("h1", "h2", "h3", "h4", "h5")).findings
    assert analyze(logins=logins("h1", "h2", "h3", "h4")).findings == []


def test_idn_08_hosts_spread_over_several_days_do_not_count_together() -> None:
    spread = logins(*[f"h{i}" for i in range(6)], spacing=timedelta(hours=25))
    result = analyze(logins=spread)
    assert result.findings == []
    assert result.peak_hosts == 1


def test_idn_08_the_window_is_a_rolling_day_not_a_calendar_day() -> None:
    late = [(T0 + timedelta(hours=18) + timedelta(hours=2 * i), f"h{i}") for i in range(3)]
    early_next = [(T0 + timedelta(hours=30) + timedelta(hours=i), f"h{i + 3}") for i in range(3)]
    assert analyze(logins=late + early_next).findings  # six hosts within 24 hours, across midnight


def test_idn_08_exactly_one_day_apart_is_still_the_same_window() -> None:
    edge = [(T0, "h1"), (T0 + WINDOW, "h2")]
    assert peak_hosts(edge, WINDOW) == HostPeak(2, T0)
    assert peak_hosts([(T0, "h1"), (T0 + WINDOW + timedelta(seconds=1), "h2")], WINDOW) == HostPeak(
        1, T0
    )


def test_idn_08_the_same_host_many_times_counts_once() -> None:
    assert analyze(logins=logins(*(["h1"] * 20))).findings == []
    assert peak_hosts(logins(*(["h1"] * 20)), WINDOW) == HostPeak(1, T0)


def test_idn_08_a_privileged_account_on_many_hosts_is_high() -> None:
    result = analyze(
        logins=logins(*[f"h{i}" for i in range(8)]),
        privileged_basis="holds an all-actions permission",
    )
    assert result.findings[0].severity == "high"
    assert (
        analyze(logins=logins(*[f"h{i}" for i in range(8)]), enabled=False).findings[0].severity
        == "low"
    )


def test_idn_08_both_findings_can_apply_to_one_account() -> None:
    result = analyze(
        name="shared-ops", external_id="ops", logins=logins(*[f"h{i}" for i in range(6)])
    )
    assert [f.rule for f in result.findings] == ["shared.generic_name", "shared.many_hosts"]


def test_idn_08_no_host_data_is_unknown_and_never_a_finding() -> None:
    result = analyze(logins=[])
    assert result.findings == []
    assert result.host_data is False
    assert result.peak_hosts is None


# T03 -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("cls", ["machine", "ai_agent"])
def test_idn_08_t03_machine_fan_out_is_not_flagged(cls: str) -> None:
    many = logins(*[f"h{i}" for i in range(40)])
    result = analyze(
        identity_class=cls, logins=many, name="shared-build", external_id="shared-build"
    )
    assert result.applicable is False
    assert result.findings == []


def test_idn_08_an_unclassified_or_shadow_account_is_still_judged() -> None:
    many = logins(*[f"h{i}" for i in range(6)])
    for cls in (None, "shadow", "human"):
        assert analyze(identity_class=cls, logins=many).findings, cls
