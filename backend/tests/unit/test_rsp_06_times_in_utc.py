"""RSP-06: the page shows times in the reader's zone, so our own words say UTC at every time."""

import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from trustgrid.incidents.cases import reopen_if_it_goes_on
from trustgrid.incidents.describe import story

T = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
TIME = re.compile(r"\d{2} [A-Z][a-z]{2} \d{2}:\d{2}( UTC)?")


def alert(n: int) -> Any:
    return SimpleNamespace(
        rule_id=f"DR-00{n}", rule_name=f"Rule {n}", severity="high", entity="ann",
        message="ann: login", evidence={}, first_seen=T + timedelta(minutes=n),
        last_seen=T + timedelta(minutes=n), fired_at=T, surfaces=["identity"],
        correlation_keys=["user:ann"],
    )  # fmt: skip


@pytest.mark.parametrize(("minutes", "times"), [(0, 3), (5, 4)])
def test_every_time_in_the_summary_says_utc(minutes: int, times: int) -> None:
    case = SimpleNamespace(severity="high", base_severity="high", surfaces=["identity"],
                           first_seen=T, last_seen=T + timedelta(minutes=minutes))  # fmt: skip
    text = story(case, [alert(1), alert(2)], 2)
    found = [m.group(1) for m in TIME.finditer(text)]
    assert found == [" UTC"] * times
    assert "UTC UTC" not in text


def test_every_time_in_the_note_about_a_reopened_incident_says_utc() -> None:
    notes: list[str] = []
    repository: Any = SimpleNamespace(
        change=lambda *_: None, log=lambda _i, _kind, text, _at, _who: notes.append(text)
    )
    incident: Any = SimpleNamespace(id="i", status="contained", contained_at=T)
    reopen_if_it_goes_on(repository, incident, T + timedelta(hours=1), T + timedelta(hours=2))
    assert notes == [
        "Activity at 25 Dec 10:00 UTC, after it was contained at 25 Dec 09:00 UTC"
    ]  # fmt: skip
