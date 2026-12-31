"""TEL-05 and RSP-01: an alert of DR-001 says whose Ann it is about (`ann@corp`), and a playbook
acts on her and on nobody else with that name."""

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import make_app
from incident_helpers import event, sign_in
from response_helpers import T, act, ask, incident, state, statuses, targets, world_with
from response_helpers import playbook as written
from trustgrid.db.models import AlertRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.event import Geo
from trustgrid.schemas.user import Role

DISABLE = """
  - action: disable_account
    target: ${incident.actors}
"""
CORP, PARTNER = "ann@corp.example", "ann@partner.example"


def travels(who: str, countries: tuple[str, str], first: int, ip: str) -> list[Any]:
    return [
        event(
            T + timedelta(minutes=first + 6 * n), who, "login", geo=Geo(country=country), src_ip=ip
        )
        for n, country in enumerate(countries)
    ]


def alerts_of(app: FastAPI) -> dict[str, AlertRecord]:
    with session_scope(app.state.session_factory) as session:
        found = session.scalars(select(AlertRecord).where(AlertRecord.rule_id == "DR-001")).all()
        session.expunge_all()
        return {a.entity: a for a in found}


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    return tmp_path / "playbooks"


def test_tel_05_two_people_of_one_name_are_two_stored_alerts() -> None:
    app = make_app()
    incident(app, [
        *travels(CORP, ("US", "RU"), 0, "203.0.113.9"),
        *travels(PARTNER, ("FR", "CN"), 1, "203.0.113.44"),
    ])  # fmt: skip

    found = alerts_of(app)

    assert sorted(found) == [CORP, PARTNER]
    assert [len(a.event_ids) for a in found.values()] == [2, 2]


@pytest.mark.parametrize("before", [False, True])  # as it was stored before: only `ann`
@pytest.mark.parametrize("login", [CORP, "CORP\\ann"])
def test_rsp_01_a_playbook_acts_on_the_ann_of_the_alert(
    folder: Path, before: bool, login: str
) -> None:
    app = world_with(folder, written(DISABLE))
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", CORP), ("account", PARTNER))
        case = incident(app, travels(login, ("US", "RU"), 0, "203.0.113.9"))
        with session_scope(app.state.session_factory) as session:
            for alert in session.scalars(select(AlertRecord)):
                assert alert.entity == ("ann@corp" if login == "CORP\\ann" else CORP)
                if before:
                    alert.entity = "ann"

        done = act(client, admin, ask(client, admin, case)["id"], "approve")

        assert [(a["target"], a["status"]) for a in done["actions"]] == [(CORP, "done")]
        assert state(app, "account", CORP)["enabled"] is False
        assert state(app, "account", PARTNER)["enabled"] is True


def test_rsp_01_not_even_when_the_other_ann_is_in_its_events(folder: Path) -> None:
    app = world_with(folder, written(DISABLE))
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", CORP), ("account", PARTNER))
        other = event(T + timedelta(minutes=2), PARTNER, "login", src_ip="203.0.113.9")
        case = incident(app, [*travels(CORP, ("US", "RU"), 0, "203.0.113.9"), other])
        with session_scope(app.state.session_factory) as session:
            for alert in session.scalars(select(AlertRecord)):
                alert.event_ids = [*alert.event_ids, other.id]

        done = act(client, admin, ask(client, admin, case)["id"], "approve")

        assert [a["target"] for a in done["actions"]] == [CORP]
        assert state(app, "account", PARTNER)["enabled"] is True


@pytest.mark.parametrize("listed", ["ann@corp", "CORP\\ann", CORP, "ann"])
@pytest.mark.parametrize("login", [CORP, "CORP\\ann"])
@pytest.mark.parametrize("deleted", [False, True])  # its events, when a log source was purged
def test_rsp_03_a_protected_ann_stays_protected(
    folder: Path, listed: str, login: str, deleted: bool
) -> None:
    app = world_with(folder, written(DISABLE), protected_accounts=listed)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", CORP))
        case = incident(app, travels(login, ("US", "RU"), 0, "203.0.113.9"))
        if deleted:
            with session_scope(app.state.session_factory) as session:
                for alert in session.scalars(select(AlertRecord)):
                    alert.event_ids = []

        done = act(client, admin, ask(client, admin, case)["id"], "approve")

        assert statuses(done) == ["skipped"]
        assert "a protected account" in done["actions"][0]["reason"]
        assert state(app, "account", CORP)["enabled"] is True
