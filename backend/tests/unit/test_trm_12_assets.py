"""TRM-12: what is wrong with a hypervisor, VPN or edge device. Pure code."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from trustgrid.exposure.infrastructure import SILENT_AFTER, Asset, findings_of
from trustgrid.exposure.words import says_nothing

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)
GOOD = Asset(
    name="esx-01", kind="hypervisor", owner="infra@example.test", internet_facing=False,
    log_source_id="vcenter", last_event_at=NOW - timedelta(hours=1), source_last_event_at=NOW,
    known_exploited=(), controls=(),
)  # fmt: skip


def codes(asset: Asset) -> list[str]:
    return [f.code for f in findings_of(asset, NOW)]


def test_trm_12_a_well_kept_asset_has_no_findings() -> None:
    assert findings_of(GOOD, NOW) == []


@pytest.mark.parametrize("owner", [None, "", "  "])
def test_trm_12_t01_an_asset_without_an_owner_is_flagged(owner: str | None) -> None:
    (found,) = findings_of(replace(GOOD, owner=owner), NOW)
    assert (found.code, found.severity) == ("no_owner", "medium")


def test_trm_12_t02_an_asset_with_no_log_source_is_a_coverage_gap() -> None:
    (found,) = findings_of(replace(GOOD, log_source_id=None, last_event_at=None), NOW)
    assert found.code == "no_logs"
    assert "would not be seen" in found.text


def test_trm_12_logs_that_stopped_are_told_from_logs_that_never_came() -> None:
    edge = NOW - SILENT_AFTER
    assert codes(replace(GOOD, last_event_at=edge)) == []
    (stopped,) = findings_of(replace(GOOD, last_event_at=edge - timedelta(minutes=1)), NOW)
    assert (stopped.code, stopped.severity) == ("logs_stopped", "high")
    assert "2 days" in stopped.text
    assert "other devices" in stopped.text  # the source itself still sends
    never = replace(GOOD, last_event_at=None, source_last_event_at=None)
    (never_came,) = findings_of(never, NOW)
    assert never_came.code == "logs_stopped"
    assert "nothing has ever arrived" in never_came.text


def test_trm_12_a_management_plane_on_the_internet_is_worse_than_a_vpn() -> None:
    (vpn,) = findings_of(replace(GOOD, kind="vpn", internet_facing=True), NOW)
    (host,) = findings_of(replace(GOOD, internet_facing=True), NOW)
    assert (vpn.code, vpn.severity) == ("internet_facing", "info")
    assert (host.code, host.severity) == ("internet_facing", "high")


def test_trm_12_known_exploited_is_worst_when_it_can_be_reached() -> None:
    inside = replace(GOOD, known_exploited=("CVE-2024-0001",))
    outside = replace(inside, kind="vpn", internet_facing=True)
    (found,) = findings_of(inside, NOW)
    assert (found.code, found.severity) == ("known_exploited", "high")
    assert "The imported file says" in found.text  # nobody looked it up
    worst = findings_of(outside, NOW)
    assert [(f.code, f.severity) for f in worst] == [
        ("known_exploited", "critical"),
        ("internet_facing", "info"),
    ]
    guarded = findings_of(replace(outside, controls=("virtual_patch",)), NOW)[0]
    assert guarded.severity == "critical"  # ranking by controls is RSP-07; nothing is hidden here
    assert "virtual patch" in guarded.text


def test_trm_12_everything_at_once_is_listed_worst_first() -> None:
    bad = replace(
        GOOD, kind="edge", owner=None, internet_facing=True, log_source_id=None,
        last_event_at=None, known_exploited=("CVE-2024-0001", "CVE-2024-0002"),
    )  # fmt: skip
    found = findings_of(bad, NOW)
    assert [f.code for f in found] == ["known_exploited", "no_logs", "no_owner", "internet_facing"]
    assert [f.severity for f in found] == ["critical", "high", "medium", "info"]


@pytest.mark.parametrize(
    "owner",
    ["no owner", "None assigned", "Unowned", "TBC", "vacant", "Unknown owner", "N/A", "- none -"],
)
def test_trm_12_a_phrase_for_nobody_is_not_an_owner(owner: str) -> None:
    assert says_nothing(owner)


@pytest.mark.parametrize("owner", ["Noah", "Platform", "TB Clinic", "Vacant Lots Ltd", "network"])
def test_trm_12_a_name_that_looks_like_one_is_an_owner(owner: str) -> None:
    assert not says_nothing(owner)
