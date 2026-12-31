"""PLT-04 and UI-14: a replay says who its alerts are about, not which id a log has for them."""

import re

import pytest

from trustgrid.incidents.privacy import without_people
from trustgrid.scenarios.__main__ import shipped_rules
from trustgrid.scenarios.replay import Replay, replay

RAW = re.compile(r"00u[a-z0-9]{10,}|\bidx-|\b[0-9a-f]{32}\b")
NAMED = {
    "SC-01": {("DR-004", "paula.quist@corp.example")},
    "SC-02": {("DR-002", "owen.marsh@corp.example"), ("DR-006", "owen.marsh")},
    "SC-03": {("DR-003", "lena.fox@corp.example"), ("DR-008", "lena.fox@corp.example")},
    "SC-04": {("DR-003", "marcus.hale@corp.example"), ("DR-028", "marcus.hale@corp.example"),
              ("DR-010", "backup.operator2"), ("DR-014B", "SRV-FILE-01")},
    "SC-06": {("DR-018", "WS-COLE")},
    "SC-09": {("DR-028", "dana.voss@corp.example"), ("DR-029", "dana.voss")},
    "SC-12": {("DR-003B", "omar.farid@corp.example")},
}  # fmt: skip


@pytest.fixture(scope="module")
def results() -> dict[str, Replay]:
    rules = shipped_rules()
    return {name: replay(name, rules) for name in NAMED}


@pytest.mark.parametrize("name", NAMED)
def test_plt_04_a_replayed_alert_is_about_a_name_and_not_an_id(
    results: dict[str, Replay], name: str
) -> None:
    alerts = [a.alert for a in results[name].alerts]
    assert {(a.rule_id, a.entity) for a in alerts} >= NAMED[name]
    for a in alerts:
        assert not RAW.search(a.entity), (a.rule_id, a.entity)
        assert not RAW.search(a.message), (a.rule_id, a.message)


def test_people_who_share_something_are_named_by_their_references(
    results: dict[str, Replay],
) -> None:
    shared = [a.alert for a in results["SC-06"].alerts if a.alert.rule_id.startswith("DR-027")]
    assert len(shared) == 4
    for one in shared:
        assert re.fullmatch(r"applicant-118 and (contractor-42|applicant-124)", one.entity), (
            one.entity
        )


def test_and_not_to_a_role_that_may_not_know_them(results: dict[str, Replay]) -> None:
    alerts = [a.alert for a in results["SC-06"].alerts if a.alert.rule_id.startswith("DR-027")]
    events = {i: "applicant-118" if n % 2 else "contractor-42"
              for a in alerts for n, i in enumerate(a.all_event_ids)}  # fmt: skip
    for one in without_people(alerts, events):
        assert one.entity == "Registered people"
        assert one.message.startswith("Two registered people share something")
        assert "applicant" not in one.message
