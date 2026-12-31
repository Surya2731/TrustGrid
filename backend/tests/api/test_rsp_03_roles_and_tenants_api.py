"""RSP-01 to RSP-04: every role on every route, and one organization never reaches another."""

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from helpers import make_app
from incident_helpers import API, sign_in
from response_helpers import act, ask, incident, playbook, run, state, targets, write
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role

READ = {Role.ADMIN, Role.ANALYST, Role.VIEWER, Role.AUDITOR, Role.ENTERPRISE}
RUN = {Role.ADMIN, Role.ANALYST, Role.ENTERPRISE}
APPROVE = {Role.ADMIN, Role.ENTERPRISE}
ROUTES = (
    ("GET", "/playbooks", READ, 200),
    ("GET", "/runs", READ, 200),
    ("GET", "/runs/none", READ, 404),
    ("GET", "/simulated-targets", READ, 200),
    ("POST", "/playbooks/T-1/run", RUN, 404),
    ("POST", "/runs/none/approve", APPROVE, 404),
    ("POST", "/runs/none/reject", APPROVE, 404),
    ("POST", "/runs/none/rollback", APPROVE, 404),
)
BODIES = {
    "run": {"incident_id": "none", "dry_run": True}, "reject": {"reason": "x"},
    "rollback": {"reason": "x"},
}  # fmt: skip


@pytest.fixture
def world(tmp_path: Path) -> Any:
    folder = tmp_path / "playbooks"
    write(folder, playbook())
    app = make_app(action_mode="approval", playbooks_dir=folder)
    with TestClient(app, raise_server_exceptions=False) as client:
        with session_scope(app.state.session_factory) as session:
            other = OrganizationRepository(session).add(Organization(name="Other")).id
        yield app, client, other


def test_rsp_03_every_role_on_every_route(world: Any) -> None:
    app, client, _ = world
    for role in Role:
        mine = DEFAULT if role in (Role.ENTERPRISE, Role.CUSTOMER) else None
        # Staff say which organization they mean when they act; to read they need not.
        headers = {**sign_in(client, app, role, mine), "X-Organization": DEFAULT}
        for method, path, allowed, status in ROUTES:
            answer = client.request(
                method, API + path, json=BODIES.get(path.rsplit("/", 1)[-1]), headers=headers
            )
            wanted = status if role in allowed else 403
            assert answer.status_code == wanted, (role, method, path, answer.text)
    for method, path, _allowed, _status in ROUTES:
        assert client.request(method, API + path).status_code == 401


def test_rsp_03_one_organization_never_reaches_another(world: Any) -> None:
    app, client, other = world
    ours = sign_in(client, app, Role.ENTERPRISE, DEFAULT, "ours@example.com")
    theirs = sign_in(client, app, Role.ENTERPRISE, other, "theirs@example.com")
    admin = sign_in(client, app, Role.ADMIN)
    for organization in (DEFAULT, other):  # the same names in both
        targets(app, ("account", "svc-sync"), organization=organization)
    case = incident(app)
    waiting = ask(client, ours, case)

    ask(client, theirs, case, dry_run=True, status=404)
    assert client.get(f"{API}/runs/{waiting['id']}", headers=theirs).status_code == 404
    for what in ("approve", "reject", "rollback"):
        act(client, theirs, waiting["id"], what, status=404)
    assert client.get(f"{API}/runs", headers=theirs).json()["total"] == 0
    query = {"incident_id": case}
    assert client.get(f"{API}/runs", params=query, headers=theirs).json()["by_status"] == {}
    smuggled = {**theirs, "X-Organization": DEFAULT}
    assert client.get(f"{API}/runs/{waiting['id']}", headers=smuggled).status_code == 404

    act(client, ours, waiting["id"], "approve")
    assert state(app, "account", "svc-sync")["enabled"] is False
    assert state(app, "account", "svc-sync", other)["enabled"] is True
    # Staff act in the organization they name, and nowhere else.
    here, there = ({**admin, "X-Organization": i} for i in (DEFAULT, other))
    their_case = incident(app, organization=other)
    ask(client, admin, their_case, status=422)
    ask(client, here, their_case, status=404)
    theirs_run = ask(client, there, their_case)
    assert (theirs_run["organization_id"], theirs_run["reference"]) == (other, "RUN-0001")
    for what in ("approve", "reject", "rollback"):
        act(client, here, theirs_run["id"], what, status=404)
    act(client, there, theirs_run["id"], "approve")
    assert state(app, "account", "svc-sync", other)["enabled"] is False
    act(client, there, theirs_run["id"], "rollback")
    assert state(app, "account", "svc-sync", other)["enabled"] is True
    assert state(app, "account", "svc-sync")["enabled"] is False

    everything = client.get(f"{API}/simulated-targets", headers=admin).json()
    assert {t["organization_id"] for t in everything["items"]} == {DEFAULT, other}
    mine = client.get(f"{API}/simulated-targets", headers=theirs).json()
    assert [t["organization_id"] for t in mine["items"]] == [other]


def test_rsp_03_a_customer_organization_sees_no_staff_by_name(world: Any) -> None:
    app, client, _ = world
    ours = sign_in(client, app, Role.ENTERPRISE, DEFAULT, "ours@example.com")
    admin = {**sign_in(client, app, Role.ADMIN), "X-Organization": DEFAULT}
    targets(app, ("account", "svc-sync"))
    case = incident(app)
    first, second = ask(client, admin, case), ask(client, ours, case)
    act(client, admin, second["id"], "approve")
    assert run(client, ours, first["id"])["requested_by"] == "Platform team"
    seen = run(client, ours, second["id"])
    assert (seen["requested_by"], seen["decided_by"]) == ("ours@example.com", "Platform team")
    assert run(client, admin, second["id"])["decided_by"] == "admin@example.com"
