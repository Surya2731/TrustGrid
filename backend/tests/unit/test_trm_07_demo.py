"""TRM-07: the demo applications hold one of each case, read by the real parsers."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session, sessionmaker

from helpers import make_settings
from trustgrid.datagen.demo_supply import load_demo_supply
from trustgrid.supply.service import SupplyService

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)


@pytest.fixture
def service(session_factory: sessionmaker[Session], tmp_path: Path) -> SupplyService:
    return SupplyService(session_factory(), make_settings(advisories_dir=tmp_path))


def test_trm_07_the_main_demo_estate_shows_every_case(service: SupplyService) -> None:
    load_demo_supply(service._session, NOW, big=True)

    listed = service.projects()
    by_name = {p.name: p for p in listed.items}
    assert len(by_name) == 7
    assert all(p.synthetic for p in listed.items)
    assert by_name["Ledger service"].findings == 0  # the clean one
    assert by_name["Ledger service"].packages == 6
    assert by_name["Campaign site"].owner is None
    assert by_name["Nightly reports"].unpinned == 4

    findings, _ = service.findings(severity=None, q=None)
    malicious = [f for f in findings if f.kind == "malicious"]
    assert [(f.project, f.package.name) for f in malicious] == [("Store kiosk", "ua-parser-js")]
    deep = [f for f in findings if f.package.name == "qs"]
    assert [f.package.path for f in deep] == [("express", "body-parser", "qs")]
    assert {f.certain for f in findings} == {True, False}


@pytest.mark.parametrize("both", [False, True])  # one organization, or everything at once
@pytest.mark.parametrize(
    ("asked", "verdict"),
    [
        ({"package": "ua-parser-js"}, "affected"),
        ({"package": "pillow"}, "maybe"),
        ({"package": "react"}, "in_use"),
        ({"advisory": "MAL-2025-46969"}, "clear"),  # the chalk takeover: npm only, all lockfiles
        ({"package": "left-pad", "ecosystem": "npm"}, "clear"),
        ({"package": "numpy"}, "unknown"),  # pandas pulls it in, and nobody listed that
    ],
)
def test_trm_06_the_demo_gives_one_search_for_every_verdict(
    service: SupplyService, asked: dict[str, Any], verdict: str, both: bool
) -> None:
    load_demo_supply(service._session, NOW, big=True)
    if both:
        load_demo_supply(service._session, NOW, big=False)
    question = {"package": None, "version": None, "ecosystem": None, "advisory": None, **asked}
    answer = service.affected(**question)
    assert answer.verdict == verdict, answer.message


def test_trm_07_the_demo_has_a_complete_clean_project_and_incomplete_ones(
    service: SupplyService,
) -> None:
    load_demo_supply(service._session, NOW, big=True)
    listed = {p.name: p for p in service.projects().items}
    ledger, reports = listed["Ledger service"], listed["Nightly reports"]
    assert (ledger.complete, ledger.findings, ledger.incomplete_reason) == (True, 0, None)
    assert (reports.complete, reports.problem_count) == (False, 1)
    assert "direct dependencies only" in (reports.incomplete_reason or "")


def test_trm_07_the_small_demo_estate_and_a_second_load(service: SupplyService) -> None:
    load_demo_supply(service._session, NOW, big=False)
    first = service.findings(severity=None, q=None)[0]
    load_demo_supply(service._session, NOW, big=False)  # replaces, never doubles

    assert len(service.projects().items) == 3
    assert service.findings(severity=None, q=None)[0] == first
    assert {f.package.name for f in first} == {"braces", "gunicorn"}
