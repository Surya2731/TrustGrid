"""Simulated targets, small playbooks and shortcuts for the playbook tests (RSP-01 to RSP-04)."""

import time
from collections.abc import Iterable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import make_app
from incident_helpers import API, NOW, detect, machine_login, store
from trustgrid.db.models import IncidentRecord, SimulatedTargetRecord
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.db.session import session_scope
from trustgrid.detect.store import RuleStore
from trustgrid.incidents.auto import builtin_rules
from trustgrid.response.adapters import State, Target, load_adapters
from trustgrid.response.automatic import on_incident
from trustgrid.response.simulated import SimulatedAdapter
from trustgrid.response.store import PlaybookStore
from trustgrid.response.worker import ResponseRuntime, runtime_of
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT

T = NOW - timedelta(hours=2)
_RULES = RuleStore(builtin_rules())
ACCOUNT: State = {
    "enabled": True, "sessions": 3, "must_change_password": False, "mfa_enrolled": True,
}  # fmt: skip
GRANT: State = {"active": True, "app": "Sync", "account": "svc-sync"}
KEY: State = {"version": 1, "rotated_at": None, "account": "svc-sync"}
HOST: State = {"isolated": False, "role": "workstation"}
ADDRESS: State = {"blocked": False}
STATES = {"account": ACCOUNT, "grant": GRANT, "key": KEY, "host": HOST, "address": ADDRESS}
SIMPLE = """
  - action: revoke_sessions
    target: ${incident.actor}
  - action: disable_account
    target: ${incident.actor}
  - action: notify
    channel: analyst-queue
"""


def playbook(
    steps: str = SIMPLE, id: str = "T-1", mode: str = "manual", more: str = "", name: str = "Test"
) -> str:
    return (
        f"id: {id}\nname: {name}\nmode: {mode}\n"
        f"trigger: {{incident_severity: [high, critical]}}\n{more}\nsteps:{steps}"
    )


def write(folder: Path, text: str, name: str = "t.yaml") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def targets(
    app: FastAPI, *wanted: tuple[str, str] | tuple[str, str, State], organization: str = DEFAULT
) -> None:
    rows = [(w[0], w[1], {**STATES[w[0]], **(w[2] if len(w) > 2 else {})}) for w in wanted]
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).add_targets(organization, rows, NOW)


def state(app: FastAPI, kind: str, ref: str, organization: str = DEFAULT) -> State:
    with session_scope(app.state.session_factory) as session:
        found = ResponseRepository(session).target(organization, kind, ref)
        assert found is not None
        return {k: v for k, v in found.state.items() if k != "_by"}


def set_state(app: FastAPI, kind: str, ref: str, changes: State) -> None:
    """As something outside any playbook would change it."""
    with session_scope(app.state.session_factory) as session:
        found = session.scalars(
            select(SimulatedTargetRecord).where(
                SimulatedTargetRecord.kind == kind, SimulatedTargetRecord.ref == ref
            )
        ).one()
        found.state = {**found.state, **changes}


def incident(app: FastAPI, events: Iterable[Any] | None = None, organization: str = DEFAULT) -> str:
    """Store the events, detect, and return the id of the newest incident."""
    app.state.rule_store = _RULES  # read once, not for every test
    store(app, machine_login(T, src_ip="203.0.113.9") if events is None else events, organization)
    detect(app, organization)
    with session_scope(app.state.session_factory) as session:
        return (
            session.scalars(
                select(IncidentRecord.id)
                .where(IncidentRecord.organization_id == organization)
                .order_by(IncidentRecord.number.desc())
            ).first()
            or ""
        )


def ask(
    client: TestClient,
    headers: dict[str, str],
    incident_id: str,
    playbook_id: str = "T-1",
    *,
    dry_run: bool = False,
    live: bool = False,
    status: int = 202,
) -> dict[str, Any]:
    answer = client.post(
        f"{API}/playbooks/{playbook_id}/run",
        json={"incident_id": incident_id, "dry_run": dry_run, **({"live": True} if live else {})},
        headers=headers,
    )
    assert answer.status_code == status, answer.text
    body: dict[str, Any] = answer.json()
    return body


def act(
    client: TestClient, headers: dict[str, str], run_id: str, what: str, status: int = 200
) -> dict[str, Any]:
    body = None if what == "approve" else {"reason": "a reason"}
    answer = client.post(f"{API}/runs/{run_id}/{what}", json=body, headers=headers)
    assert answer.status_code == status, answer.text
    found: dict[str, Any] = answer.json()
    return found


def run(client: TestClient, headers: dict[str, str], run_id: str) -> dict[str, Any]:
    answer = client.get(f"{API}/runs/{run_id}", headers=headers)
    assert answer.status_code == 200, answer.text
    body: dict[str, Any] = answer.json()
    return body


def statuses(found: dict[str, Any]) -> list[str]:
    return [a["status"] for a in found["actions"]]


def wait_until_over(
    client: TestClient, headers: dict[str, str], run_id: str, seconds: float = 10
) -> dict[str, Any]:
    end = time.monotonic() + seconds
    while (found := run(client, headers, run_id))["status"] == "running":
        assert time.monotonic() < end, "the run did not end"
        time.sleep(0.02)
    return found


class Odd(SimulatedAdapter):
    """Stands in for one of the simulated adapters and misbehaves."""

    def __init__(self, like: str, work: Any) -> None:
        self._real = load_adapters()[like]
        for name in ("action", "title", "noun", "target_kind", "cannot_undo"):
            setattr(self, name, getattr(self._real, name))
        self._holds = getattr(self._real, "holds", ())
        self._work = work
        self.calls = 0

    @property
    def holds(self) -> tuple[str, ...]:
        return self._holds

    def preview(self, target: Target, now: datetime) -> State:
        return self._real.preview(target, now)

    def apply(self, target: Target, now: datetime) -> State:
        self.calls += 1
        found: State = self._work(target, lambda: self._real.apply(target, now))
        return found


def use(app: FastAPI, *odd: SimulatedAdapter) -> ResponseRuntime:
    """Give the app a runtime with these adapters in the place of the usual ones."""
    adapters = {**load_adapters(), **{a.action: a for a in odd}}
    app.state.response = ResponseRuntime(
        app.state.settings, app.state.session_factory, adapters=adapters
    )
    found: ResponseRuntime = app.state.response
    return found


def world_with(folder: Path, text: str, **settings: Any) -> FastAPI:
    write(folder, text)
    values = {"action_mode": "auto", "playbooks_dir": folder, **settings}
    app = make_app(**values)
    # Only the playbooks of the test: the built-in automatic ones would start as well.
    runtime_of(app).store = runtime_of(app).engine._store = PlaybookStore(folder, folder / "none")
    return app


def opened(app: FastAPI, incident_id: str, now: Any = NOW) -> list[str]:
    """What detection does when an incident opens or gets worse, and the worker after it."""
    with session_scope(app.state.session_factory) as session:
        found = on_incident(
            session, incident_id, settings=app.state.settings,
            playbooks=runtime_of(app).store, now=now,
        )  # fmt: skip
    runtime_of(app).run_pending()
    return found


def activity(client: TestClient, headers: dict[str, str], incident_id: str) -> list[str]:
    body = client.get(f"{API}/incidents/{incident_id}", headers=headers).json()
    return [a["text"] for a in body["activity"]]
