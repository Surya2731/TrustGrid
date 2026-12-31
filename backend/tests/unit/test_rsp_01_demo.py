"""RSP-01 to RSP-04: the demo has a run in every state, in every organization."""

from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from helpers import make_app
from incident_helpers import API, machine_login
from response_helpers import T, act, ask, incident, state
from trustgrid.audit.recorder import SYSTEM
from trustgrid.auth.users import create_user
from trustgrid.datagen.demo import DEMO_PASSWORD, build_demo, load_demo
from trustgrid.datagen.demo_incidents import ADMIN, ANALYST
from trustgrid.datagen.demo_response import load_demo_response, seed_simulated_targets
from trustgrid.db.models import (
    AlertRecord,
    AuditRecord,
    IncidentRecord,
    PlaybookRunRecord,
    RunActionRecord,
    SimulatedTargetRecord,
)
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.incidents.detection import rules_in_force
from trustgrid.response.worker import runtime_of
from trustgrid.scenarios.play import play
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
BOSS = "admin@northwind.demo"


@pytest.fixture(scope="module")
def demo(tmp_path_factory: pytest.TempPathFactory) -> tuple[FastAPI, str]:
    # As `make demo-api` serves it, with nothing but the mode set.
    app = make_app(action_mode="approval", playbooks_dir=tmp_path_factory.mktemp("none"))
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        load_demo(session, build_demo(42, NOW, profile="small"))
        scope_session(session, None)
        other = OrganizationRepository(session).add(Organization(name="Northwind Traders")).id
        scope_session(session, other)
        load_demo(session, build_demo(43, NOW, profile="small", scenario=None))
        scope_session(session, None)
        create_user(session, ADMIN, DEMO_PASSWORD, Role.ADMIN)
        create_user(session, ANALYST, DEMO_PASSWORD, Role.ANALYST)
        create_user(session, BOSS, DEMO_PASSWORD, Role.ENTERPRISE, other)
        audited = session.scalar(select(func.count()).select_from(AuditRecord))
        load_demo_response(session, NOW)
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == audited
        assert "response_made_up" not in session.info
    return app, other


def runs_of(app: FastAPI, organization: str) -> list[PlaybookRunRecord]:
    with session_scope(app.state.session_factory) as session:
        return list(
            session.scalars(
                select(PlaybookRunRecord)
                .where(PlaybookRunRecord.organization_id == organization)
                .order_by(PlaybookRunRecord.number)
            )
        )


def test_rsp_01_every_organization_has_a_run_in_every_state(demo: tuple[FastAPI, str]) -> None:
    app, other = demo
    for organization, boss in ((DEFAULT, ADMIN), (other, BOSS)):
        runs = runs_of(app, organization)
        found = {"dry run" if r.dry_run else r.status: r for r in runs}
        assert set(found) == {
            "done", "dry run", "rejected", "blocked", "rolled_back", "waiting_approval",
        }  # fmt: skip
        assert all(r.synthetic and r.created_at <= NOW for r in runs)
        assert {r.decided_by for r in runs} == {boss, None}  # whose accounts, their decision
        assert "liam.brooks@example.test is protected" in found["blocked"].blocked_reasons[0]
        assert found["waiting_approval"].started_by_rule
        assert found["dry run"].affected > 1
        assert found["done"].started_at is not None
        assert found["done"].finished_at is not None
        assert found["done"].started_at < found["done"].finished_at
        with session_scope(app.state.session_factory) as session:
            for run in runs:
                actions = list(
                    session.scalars(select(RunActionRecord).where(RunActionRecord.run_id == run.id))
                )
                assert any(a.target is not None for a in actions)
            kinds = set(
                session.scalars(
                    select(SimulatedTargetRecord.kind).where(
                        SimulatedTargetRecord.organization_id == organization
                    )
                )
            )
        assert kinds == {"account", "grant", "key", "host", "address"}


def test_rsp_01_seeding_again_changes_nothing(demo: tuple[FastAPI, str]) -> None:
    app, other = demo
    with session_scope(app.state.session_factory) as session:
        assert seed_simulated_targets(session, other, NOW) == 0


def test_rsp_03_the_waiting_run_can_be_approved_by_the_server(demo: tuple[FastAPI, str]) -> None:
    app, other = demo
    client = TestClient(app, raise_server_exceptions=False)  # no `with`: that ends the database
    body = {"email": BOSS, "password": DEMO_PASSWORD}
    token = client.post(f"{API}/auth/login", json=body).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    found: Any = client.get(
        f"{API}/runs", params={"status": "waiting_approval"}, headers=headers
    ).json()
    assert found["total"] == 1
    run = found["items"][0]
    done = act(client, headers, run["id"], "approve")
    assert (done["status"], done["decided_by"]) == ("done", BOSS)
    assert state(app, "account", "ana.reyes", other)["sessions"] == 0
    # What was blocked can be asked for by hand, on the same incident.
    blocked = client.get(f"{API}/runs", params={"status": "blocked"}, headers=headers).json()
    case = blocked["items"][0]["incident_id"]
    assert ask(client, headers, case, "PB-006")["affected"] == 1


def test_rsp_01_the_demo_says_nothing_about_real_incidents() -> None:
    app = make_app()
    real = incident(app, machine_login(T, "real.person@corp.example"))
    with session_scope(app.state.session_factory) as session:
        for alert in session.scalars(select(AlertRecord)):
            alert.rule_id = "DR-002"  # one that the demo has a story for
        create_user(session, ADMIN, DEMO_PASSWORD, Role.ADMIN)
        create_user(session, ANALYST, DEMO_PASSWORD, Role.ANALYST)
        load_demo_response(session, NOW)
        assert list(session.scalars(select(PlaybookRunRecord))) == []
        refs = set(session.scalars(select(SimulatedTargetRecord.ref)))
        assert refs
        assert "real.person@corp.example" not in refs
        assert session.scalars(select(IncidentRecord.id)).all() == [real]


@pytest.mark.parametrize("scenario", ["SC-02", "SC-09"])
def test_rsp_03_a_scenario_that_is_played_is_contained(scenario: str) -> None:
    app = make_app(action_mode="auto")
    with session_scope(app.state.session_factory) as session:
        seed_simulated_targets(session, DEFAULT, NOW)
        rules = rules_in_force(session, app.state.rule_store)
    play(
        app.state.session_factory, app.state.settings, DEFAULT, scenario,
        rules, now=datetime.now(UTC), actor=SYSTEM,
    )  # fmt: skip
    assert runtime_of(app).run_pending() >= 1
    done = [r for r in runs_of(app, DEFAULT) if r.status == "done"]
    assert done
    assert all(r.started_by_rule and r.affected and r.synthetic for r in done)


def test_rsp_04_the_purge_takes_all_of_it(demo: tuple[FastAPI, str]) -> None:
    app, _ = demo  # the last test of this file: nothing is left after it
    with session_scope(app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("synthetic", None)
    with session_scope(app.state.session_factory) as session:
        for model in (PlaybookRunRecord, RunActionRecord, SimulatedTargetRecord):
            assert session.scalar(select(func.count()).select_from(model)) == 0
