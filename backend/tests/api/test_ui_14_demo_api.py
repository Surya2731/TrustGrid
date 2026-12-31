"""UI-14: the guided demo plays scenarios in an organization of its own, and cleans up."""

import json
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import add_user, make_app
from incident_helpers import API, incidents, machine_login, sign_in, store
from response_helpers import playbook, targets, write
from trustgrid.audit.recorder import SYSTEM
from trustgrid.datagen.scenarios import CATALOG
from trustgrid.db.base import Base
from trustgrid.db.models import (
    AuditRecord,
    EventRecord,
    LiveConnectionRecord,
    OrganizationRecord,
    ReferenceEntryRecord,
    RunActionRecord,
    SimulatedTargetRecord,
)
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.session import session_scope
from trustgrid.guided import service as guided
from trustgrid.incidents.detection import rules_in_force
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role

URL = f"{API}/demo"
DEMO = guided.ORGANIZATION_ID
ALL = "SELECT * FROM "  # as it is stored, without the types of the models
Headers = dict[str, str]


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


def start(client: TestClient, headers: Headers, scenario: str = "SC-01", status: int = 200) -> Any:
    answer = client.post(f"{URL}/start", headers=headers, json={"scenario_id": scenario})
    assert answer.status_code == status, answer.text
    return answer.json()


def reset(client: TestClient, headers: Headers, status: int = 200) -> Any:
    answer = client.post(f"{URL}/reset", headers=headers)
    assert answer.status_code == status, answer.text
    return answer.json()


def state(client: TestClient, headers: Headers) -> Any:
    answer = client.get(URL, headers=headers)
    assert answer.status_code == 200, answer.text
    return answer.json()


def everything(app: FastAPI) -> dict[str, list[str]]:
    """Every row of every table as text, except the audit log, which only grows."""
    with app.state.engine.connect() as connection:
        return {
            t.name: sorted(repr(tuple(row)) for row in connection.exec_driver_sql(ALL + t.name))
            for t in Base.metadata.sorted_tables
            if t.name not in ("audit_log", "auth_sessions", "refresh_tokens")
        }


def of_the_demo(app: FastAPI) -> list[str]:
    return [t for t, rows in everything(app).items() if any(DEMO in row for row in rows)]


def another_estate(app: FastAPI, client: TestClient, headers: Headers) -> str:
    """Another organization that played the same scenarios, with real and generated data."""
    with session_scope(app.state.session_factory) as session:
        other = OrganizationRepository(session).add(Organization(name="Fabrikam")).id
    for scenario in ("SC-01", "SC-05"):
        answer = client.post(
            f"{API}/scenarios/{scenario}/play", headers={**headers, "X-Organization": other}
        )
        assert answer.status_code == 200, answer.text
    store(app, machine_login(datetime.now(UTC) - timedelta(hours=1)), DEFAULT)
    targets(app, ("account", "svc-sync"), organization=DEFAULT)
    targets(app, ("account", "svc-sync"), organization=other)
    return other


# T01: start ---------------------------------------------------------------------------------------
def test_ui_14_t01_sc_01_plays_with_alerts_at_the_expected_minutes_and_an_incident(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    before = state(client, analyst)
    assert before == {"available": True, "reason": None, "organization_id": None, "played": []}
    body = start(client, analyst)
    assert body["organization_id"] == DEMO
    assert body["state"] == {
        "available": True, "reason": None, "organization_id": DEMO, "played": ["SC-01"],
    }  # fmt: skip
    # The walkthrough: the same answer as the replay of the detection page, minute for minute.
    replay = client.post(f"{API}/scenarios/SC-01/replay", headers=analyst).json()
    assert body["replay"] == replay
    assert replay["passed"] is True
    minutes = {}
    for alert in replay["alerts"]:
        if alert["expected"]:
            minutes.setdefault(alert["rule_id"], alert["minutes"])
    rows_of_the_plan = {rule.rstrip("B") for rule in minutes}  # DR-013B stands for DR-013
    assert rows_of_the_plan >= set(replay["expected_rules"])
    assert replay["expected_rules"] == ["DR-004", "DR-005", "DR-013", "DR-030"]
    assert all(0 <= m <= 24 * 60 for m in minutes.values())
    # What is stored in the demo's own organization came at the same distances.
    mine = {**analyst, "X-Organization": DEMO}
    rows = client.get(f"{API}/alerts", headers=mine, params={"page_size": 100}).json()["items"]
    fired = {}
    for row in sorted(rows, key=lambda r: r["fired_at"]):
        fired.setdefault(row["rule_id"], datetime.fromisoformat(row["fired_at"]))
    assert set(fired) >= set(minutes)
    first = min(minutes, key=lambda r: minutes[r])
    for rule, minute in minutes.items():
        apart = (fired[rule] - fired[first]).total_seconds() / 60
        assert apart == pytest.approx(minute - minutes[first], abs=0.2), rule
    # The incident.
    shown = {i["id"]: i for i in incidents(client, mine)}
    assert body["incident_ids"]
    assert set(body["incident_ids"]) <= set(shown)
    assert all(i["organization_id"] == DEMO for i in shown.values())
    assert shown[body["incident_ids"][0]]["severity"] in ("high", "critical")


def test_ui_14_every_scenario_works_one_after_another_and_again(tmp_path: Path) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db", data_dir=tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = sign_in(client, app)
        mine = {**headers, "X-Organization": DEMO}
        first = {}
        for n, scenario in enumerate(CATALOG, 1):
            body = first[scenario] = start(client, headers, scenario)
            assert body["replay"]["scenario_id"] == scenario
            assert body["replay"]["passed"] is True, scenario
            assert body["state"]["played"] == list(CATALOG)[:n]
            assert bool(body["incident_ids"]) is not CATALOG[scenario].benign, scenario
        rules = {
            a["rule_id"]
            for page in (1, 2, 3)
            for a in client.get(
                f"{API}/alerts", headers=mine, params={"page_size": 200, "page": page}
            ).json()["items"]
        }
        wanted = {r for b in first.values() for r in b["replay"]["fired_rules"]}
        composite = {"DR-029"}
        assert not {w for w in wanted - composite if not any(r.startswith(w) for r in rules)}
        events = len(everything(app)["events"])
        for scenario in CATALOG:  # without the walkthrough, which stores nothing
            with session_scope(app.state.session_factory) as session:
                rules_now = rules_in_force(session, app.state.rule_store)
            again = guided.start(
                app.state.session_factory, app.state.settings, scenario, rules_now,
                now=datetime.now(UTC), actor=SYSTEM,
            )  # fmt: skip
            assert (again.events, again.new_alerts) == (0, 0), scenario
            assert again.incident_ids == first[scenario]["incident_ids"], scenario
        assert len(everything(app)["events"]) == events
        assert reset(client, headers)["played"] == []
        assert of_the_demo(app) == []
        # Clean means clean: the last one behaves as the first time.
        assert len(start(client, headers, "SC-11")["incident_ids"]) >= 1


# T02: reset ---------------------------------------------------------------------------------------
def test_ui_14_t02_a_reset_leaves_a_clean_state_and_every_other_organization_as_it_was(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    another_estate(app, client, analyst)
    before = everything(app)
    for scenario in ("SC-01", "SC-05", "SC-12"):
        start(client, analyst, scenario)
    during = everything(app)
    for table, rows in before.items():  # starting it changes nobody else either
        assert [r for r in during[table] if DEMO not in r and r in set(rows)] == rows, table
    assert len(during["events"]) > len(before["events"])
    answer = reset(client, analyst)
    assert answer == {"available": True, "reason": None, "organization_id": None, "played": []}
    assert everything(app) == before  # byte for byte
    assert state(client, analyst) == answer
    assert reset(client, analyst) == answer  # once more does no harm
    assert start(client, analyst)["incident_ids"]


def test_ui_14_it_is_audited(client: TestClient, app: FastAPI, analyst: Headers) -> None:
    start(client, analyst)
    reset(client, analyst)
    reset(client, analyst)  # nothing to do, so nothing to say
    with session_scope(app.state.session_factory) as session:
        rows = list(
            session.scalars(
                select(AuditRecord)
                .where(AuditRecord.organization_id == DEMO)
                .order_by(AuditRecord.seq)
            )
        )
    assert [r.action for r in rows] == [
        "organization.created", "scenario.played", "demo.started", "demo.reset",
    ]  # fmt: skip
    assert {r.actor_email for r in rows} == {"analyst@example.com"}
    assert rows[2].target_id == "SC-01"
    assert rows[2].after["incidents"] >= 1
    assert rows[3].before == {"played": ["SC-01"]}
    assert rows[3].after["events_deleted"] == rows[1].after["events"]


def test_ui_14_an_account_in_the_organization_keeps_it(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    start(client, analyst, "SC-05")
    boss = sign_in(client, app, Role.ENTERPRISE, organization=DEMO)
    after = reset(client, analyst)
    assert (after["organization_id"], after["played"]) == (DEMO, [])
    assert of_the_demo(app) == ["organizations", "users"]
    assert incidents(client, boss) == []
    assert start(client, analyst, "SC-05")["state"]["played"] == ["SC-05"]


def _checked(client: TestClient, headers: Headers, organization: str, subject: str) -> None:
    body = {"request_type": "password_reset", "subject": subject, "requested_via": "chat"}
    named = {**headers, "X-Organization": organization}
    answer = client.post(f"{API}/verifications", headers=named, json=body)
    assert answer.status_code == 201, answer.text


def test_ui_14_a_check_somebody_recorded_does_not_block_it_and_goes_with_a_reset(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    """The demo shows names that are only in its events, such as owen.marsh, and invites to check
    them: that is not real data."""
    _checked(client, analyst, DEFAULT, "owen.marsh")
    _checked(client, analyst, DEFAULT, "Jane from finance")
    before = everything(app)
    assert len(before["verifications"]) == 2
    start(client, analyst, "SC-02")
    _checked(client, analyst, DEMO, "owen.marsh")
    _checked(client, analyst, DEMO, "Jane from finance")
    assert state(client, analyst)["available"] is True
    start(client, analyst, "SC-05")
    assert reset(client, analyst)["organization_id"] is None
    assert everything(app) == before  # with the checks of the other organization
    start(client, analyst, "SC-02")


# Changes that do not name an organization ---------------------------------------------------------
def _entry(client: TestClient, headers: Headers, value: str, status: int) -> None:
    url = f"{API}/reference-lists/approved_remote_tools/entries"
    answer = client.post(url, headers=headers, json={"value": value})
    assert answer.status_code == status, answer.text


def _where(app: FastAPI, value: str) -> list[str]:
    with session_scope(app.state.session_factory) as session:
        return list(
            session.scalars(
                select(ReferenceEntryRecord.organization_id).where(
                    ReferenceEntryRecord.value == value
                )
            )
        )


def test_ui_14_the_demo_does_not_count_as_a_second_organization(
    client: TestClient, app: FastAPI
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    _entry(client, admin, "before", 201)
    start(client, admin, "SC-05")
    _entry(client, admin, "during", 201)
    assert _where(app, "before") == _where(app, "during") == [DEFAULT]
    _entry(client, {**admin, "X-Organization": DEMO}, "named", 201)
    assert _where(app, "named") == [DEMO]


def test_ui_14_with_two_others_a_change_must_still_name_one(
    client: TestClient, app: FastAPI
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    with session_scope(app.state.session_factory) as session:
        OrganizationRepository(session).add(Organization(name="Fabrikam"))
    _entry(client, admin, "one", 422)
    start(client, admin, "SC-05")
    _entry(client, admin, "one", 422)
    assert _where(app, "one") == []


def test_ui_14_nothing_lands_in_the_demo_by_itself(client: TestClient, app: FastAPI) -> None:
    """Also when it is the only organization there is."""
    admin = sign_in(client, app, Role.ADMIN)
    start(client, admin, "SC-05")
    with session_scope(app.state.session_factory) as session:
        session.delete(session.get(OrganizationRecord, DEFAULT))
    before = everything(app)
    _entry(client, admin, "one", 422)
    assert everything(app) == before


# What is refused ----------------------------------------------------------------------------------
def _real_event(app: FastAPI) -> None:
    store(app, machine_login(datetime.now(UTC)), DEMO)


def _connection(app: FastAPI) -> None:
    with session_scope(app.state.session_factory) as session:
        session.add(
            LiveConnectionRecord(
                id="c1", organization_id=DEMO, kind="okta", name="Okta", enabled=False,
                settings={}, credential_sealed="x", created_by="a", created_at=datetime.now(UTC),
            )
        )  # fmt: skip


@pytest.mark.parametrize(
    ("add", "word"), [(_real_event, "events"), (_connection, "live connections")]
)
def test_ui_14_nothing_is_deleted_when_something_is_not_generated(
    client: TestClient, app: FastAPI, analyst: Headers, add: Callable[[FastAPI], None], word: str
) -> None:
    start(client, analyst, "SC-05")
    add(app)
    before = everything(app)
    assert word in reset(client, analyst, 409)["message"]
    assert word in start(client, analyst, "SC-01", 409)["message"]
    assert everything(app) == before
    now = state(client, analyst)
    assert (now["available"], now["organization_id"], now["played"]) == (False, DEMO, ["SC-05"])
    assert word in now["reason"]


def _real_data_mode(app: FastAPI) -> None:
    app.state.settings = app.state.settings.model_copy(update={"real_data_mode": True})


def test_ui_14_in_real_data_mode_it_is_not_started_but_can_be_removed(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    store(app, machine_login(datetime.now(UTC)), DEFAULT)
    clean = everything(app)
    start(client, analyst, "SC-05")
    _real_data_mode(app)
    before = everything(app)
    now = state(client, analyst)
    assert (now["available"], now["organization_id"]) == (False, DEMO)
    assert "Real-data mode" in now["reason"]
    start(client, analyst, "SC-01", 409)
    assert everything(app) == before
    after = reset(client, analyst)
    assert (after["available"], after["organization_id"], after["played"]) == (False, None, [])
    assert everything(app) == clean
    start(client, analyst, "SC-01", 409)
    assert everything(app) == clean


def test_ui_14_in_real_data_mode_a_reset_still_keeps_what_is_not_generated(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    start(client, analyst, "SC-05")
    _real_event(app)
    _real_data_mode(app)
    before = everything(app)
    assert "events" in reset(client, analyst, 409)["message"]
    assert everything(app) == before


def test_ui_14_an_organization_that_has_the_name_is_never_touched(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    with session_scope(app.state.session_factory) as session:
        other = OrganizationRepository(session).add(Organization(name="guided DEMO")).id
    store(app, machine_login(datetime.now(UTC), synthetic=True), other)
    before = everything(app)
    assert "Another organization" in state(client, analyst)["reason"]
    start(client, analyst, "SC-01", 409)
    reset(client, analyst, 409)
    assert everything(app) == before


def test_ui_14_switched_off_or_renamed(client: TestClient, app: FastAPI, analyst: Headers) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    start(client, analyst, "SC-05")
    one = f"{API}/organizations/{DEMO}"
    assert client.patch(one, headers=admin, json={"active": False}).status_code == 200
    assert "switched off" in start(client, analyst, "SC-05", 409)["message"]
    changed = {"active": True, "name": "Our tour"}
    assert client.patch(one, headers=admin, json=changed).status_code == 200
    start(client, analyst, "SC-01")
    assert reset(client, analyst)["organization_id"] is None
    assert of_the_demo(app) == []


@pytest.mark.parametrize("name", ["SC-99", "SC-1", "sc-01", "", "SC-01\n", "' OR 1=1 --", None, 1])
def test_ui_14_an_unknown_scenario_makes_nothing(
    client: TestClient, app: FastAPI, analyst: Headers, name: Any
) -> None:
    answer = client.post(f"{URL}/start", headers=analyst, json={"scenario_id": name})
    assert answer.status_code == (404 if name == "SC-99" else 422)
    assert of_the_demo(app) == []


@pytest.mark.parametrize("role", list(Role))
def test_ui_14_who_may_run_it(client: TestClient, app: FastAPI, role: Role) -> None:
    own = DEFAULT if role in (Role.ENTERPRISE, Role.CUSTOMER) else None
    headers = sign_in(client, app, role, organization=own)
    status = 200 if role in (Role.ADMIN, Role.ANALYST) else 403
    assert client.get(URL, headers=headers).status_code == status
    start(client, headers, "SC-05", status)
    reset(client, headers, status)


def test_ui_14_nobody_without_signing_in(client: TestClient) -> None:
    assert client.get(URL).status_code == 401
    assert client.post(f"{URL}/start", json={"scenario_id": "SC-01"}).status_code == 401
    assert client.post(f"{URL}/reset").status_code == 401


def test_ui_14_the_chosen_organization_does_not_matter(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    before = everything(app)
    chosen = {**analyst, "X-Organization": DEFAULT}
    assert start(client, chosen, "SC-05")["organization_id"] == DEMO
    assert state(client, chosen)["played"] == ["SC-05"]
    reset(client, chosen)
    assert everything(app) == before


def test_ui_14_a_failure_on_the_way_deletes_nothing(
    client: TestClient, app: FastAPI, analyst: Headers, monkeypatch: pytest.MonkeyPatch
) -> None:
    start(client, analyst, "SC-05")
    before = everything(app)
    monkeypatch.setattr(guided, "KEEPS_IT", set())
    add_user(app, email="x@example.com", role=Role.ENTERPRISE, organization_id=DEMO)
    with_user = everything(app)
    assert with_user != before
    reset(client, analyst, 500)
    assert everything(app) == with_user


# Playbooks ----------------------------------------------------------------------------------------
DISABLE = "\n  - {action: disable_account, target: '${incident.actors}'}"


def _accounts(app: FastAPI) -> dict[tuple[str, str], bool]:
    with session_scope(app.state.session_factory) as session:
        return {
            (r.organization_id, r.ref): r.state["enabled"]
            for r in session.scalars(
                select(SimulatedTargetRecord).where(SimulatedTargetRecord.kind == "account")
            )
        }


@pytest.mark.parametrize("mode", ["dry_run", "approval", "auto"])
def test_ui_14_what_playbooks_do_in_each_mode(tmp_path: Path, mode: str) -> None:
    """dry_run: nothing starts. approval: they wait. auto: they act, on the demo's own simulated
    accounts and on nobody else's. A reset takes the runs away."""
    write(tmp_path / "playbooks", playbook(DISABLE, mode="auto"))
    app = make_app(
        db_url=f"sqlite:///{tmp_path}/t.db", data_dir=tmp_path, action_mode=mode,
        playbooks_dir=tmp_path / "playbooks",
    )  # fmt: skip
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = sign_in(client, app)
        mine = {**headers, "X-Organization": DEMO}
        case = start(client, headers)["incident_ids"][0]
        actors = client.get(f"{API}/incidents/{case}", headers=mine).json()["entities"]
        assert actors
        runs = [
            r
            for r in client.get(f"{API}/runs", headers=mine).json()["items"]
            if r["playbook_id"] == "T-1"
        ]
        states = {r["status"] for r in runs}
        if mode == "dry_run":
            assert client.get(f"{API}/runs", headers=mine).json()["total"] == 0
        elif mode == "approval":
            assert states == {"waiting_approval"}
        else:
            for _ in range(50):  # the app's own workers do it
                if not all(_accounts(app).values()):
                    break
                threading.Event().wait(0.1)
            assert not all(_accounts(app).values())
        assert client.get(f"{API}/runs", headers=headers).json()["total"] == len(
            client.get(f"{API}/runs", headers=mine).json()["items"]
        )
        assert all(r["live"] is False for r in runs)
        assert {org for org, _ in _accounts(app)} == {DEMO}
        if mode != "auto":
            assert all(_accounts(app).values())
        reset(client, headers)
        assert of_the_demo(app) == []
        with session_scope(app.state.session_factory) as session:
            assert list(session.scalars(select(RunActionRecord))) == []


def test_ui_14_a_reset_while_a_playbook_runs(tmp_path: Path) -> None:
    write(tmp_path / "playbooks", playbook(DISABLE, mode="auto"))
    app = make_app(
        db_url=f"sqlite:///{tmp_path}/t.db", data_dir=tmp_path, action_mode="auto",
        playbooks_dir=tmp_path / "playbooks",
    )  # fmt: skip
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = sign_in(client, app)
        for scenario in ("SC-01", "SC-02", "SC-03"):
            start(client, headers, scenario)
            reset(client, headers)
        threading.Event().wait(1.5)  # whatever was still running would write now
        assert of_the_demo(app) == []


def _together(work: list[Callable[[], Any]]) -> list[Any]:
    answers: list[Any] = []
    threads = [threading.Thread(target=lambda do=do: answers.append(do())) for do in work]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return answers


def test_ui_14_two_at_once(tmp_path: Path) -> None:
    """One is done, the others are told so at once, and nothing is left half made."""
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db", data_dir=tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = sign_in(client, app)

        def one(scenario: str | None) -> Any:
            if scenario is None:
                return client.post(f"{URL}/reset", headers=headers)
            return client.post(f"{URL}/start", headers=headers, json={"scenario_id": scenario})

        for work in (["SC-05", "SC-05", "SC-02"], ["SC-05", None, "SC-02", None]):
            answers = _together([lambda w=w: one(w) for w in work])  # type: ignore[misc]
            found = {a.status_code for a in answers}
            assert 200 in found
            assert found <= {200, 409}, [a.text[:200] for a in answers]
        reset(client, headers)
        assert of_the_demo(app) == []
        with session_scope(app.state.session_factory) as session:
            assert session.get(OrganizationRecord, DEMO) is None
            assert session.scalars(select(EventRecord)).first() is None


def test_ui_14_who_comes_second_is_told_at_once_and_nobody_waits_for_a_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """More starts than the pool has connections (15), while the first one takes its time."""
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db", data_dir=tmp_path)
    inside, go_on, held = threading.Event(), threading.Event(), []
    really = guided.play

    def slowly(*args: Any, **more: Any) -> Any:
        inside.set()
        assert go_on.wait(60)
        return really(*args, **more)

    with TestClient(app, raise_server_exceptions=False) as client:
        headers = sign_in(client, app)
        viewer = sign_in(client, app, Role.VIEWER)
        monkeypatch.setattr(guided, "play", slowly)
        first: list[Any] = []
        thread = threading.Thread(target=lambda: first.append(start(client, headers, "SC-05")))
        thread.start()
        try:
            assert inside.wait(30)
            held.append(app.state.engine.pool.checkedout())  # the first one keeps none
            body = {"scenario_id": "SC-02"}
            answers = _together(
                [lambda: client.post(f"{URL}/start", headers=headers, json=body)] * 20
                + [lambda: client.post(f"{URL}/reset", headers=headers)] * 5
            )
            assert {a.status_code for a in answers} == {409}, [a.text[:200] for a in answers]
            assert "busy" in answers[0].json()["message"]
            assert client.get(f"{API}/incidents", headers=viewer).status_code == 200
            assert app.state.engine.pool.checkedout() == 0
        finally:
            go_on.set()
            thread.join()
        assert held == [0]
        assert first[0]["state"]["played"] == ["SC-05"]
        assert first[0]["replay"]["scenario_id"] == "SC-05"
    with session_scope(app.state.session_factory) as session:
        rows = session.scalars(select(AuditRecord).where(AuditRecord.organization_id == DEMO))
        assert {(r.actor_email, r.actor_role) for r in rows} == {("analyst@example.com", "analyst")}


def test_ui_14_the_walkthrough_is_plain_json(client: TestClient, analyst: Headers) -> None:
    body = start(client, analyst, "SC-02")
    assert json.loads(json.dumps(body)) == body
