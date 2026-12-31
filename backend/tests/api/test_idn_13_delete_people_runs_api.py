"""IDN-13: what playbook runs and alerts keep after DELETE /people-risk."""

import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from exposure_helpers import ok, upload
from helpers import make_app
from incident_helpers import API, detect, event, machine_login, sign_in, store
from response_helpers import Odd, act, ask, playbook, run, statuses, targets, use, write
from trustgrid.db.models import AuditRecord, PlaybookRunRecord, RunActionRecord
from trustgrid.db.session import session_scope
from trustgrid.response.store import PlaybookStore
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.event import SourceType, Surface, Target
from trustgrid.schemas.user import Role

PEOPLE = f"{API}/people-risk"
SECRETS = ("CAND-7431", "CAND-8852", "Zed Quill", "Mara Finch")
RULE = """
id: MINE-ONE
name: Somebody was registered
severity: high
type: threshold
match: {action: person_registered}
group_by: target.id
threshold: 1
window: 1h
"""
STEPS = """
  - {action: revoke_sessions, target: '${incident.actor}'}
  - {action: disable_account, target: '${incident.actor}'}
"""


class World:
    def __init__(self, app: FastAPI, client: TestClient) -> None:
        self.app, self.client = app, client
        self.admin = sign_in(client, app, Role.ADMIN)
        self.viewer = sign_in(client, app, Role.VIEWER)
        rows = [
            {"reference": r, "name": n, "device_id": "laptop-77aa"}
            for r, n in (SECRETS[0::2], SECRETS[1::2])
        ]
        ok(upload(client, self.admin, "people", rows), 202)
        now = datetime.now(UTC)
        store(app, machine_login(now - timedelta(minutes=5), "svc-sync"))
        detect(app, now=now)
        alerts = self.alerts()
        self.machine = next(a for a in alerts if a["entity"] == "svc-sync" and a["incident_id"])
        self.plain = self.machine["incident_id"]
        self.about = next(a["incident_id"] for a in alerts
                          if a["entity"] in SECRETS and a["incident_id"])  # fmt: skip

    def alerts(self, **query: Any) -> list[dict[str, Any]]:
        answer = self.client.get(
            f"{API}/alerts", headers=self.admin, params={"page_size": 200, **query}
        )
        return list(ok(answer)["items"])

    def delete(self) -> None:
        ok(self.client.delete(PEOPLE, headers=self.admin))

    def stored(self, run_id: str) -> str:
        """Everything the database holds about a run."""
        with session_scope(self.app.state.session_factory) as session:
            rows: list[Any] = [session.get(PlaybookRunRecord, run_id)]
            rows += session.scalars(select(RunActionRecord).where(RunActionRecord.run_id == run_id))
            return str([{c.name: getattr(r, c.name) for c in r.__table__.columns} for r in rows])


@pytest.fixture
def world(tmp_path: Path) -> Any:
    rules, books = tmp_path / "rules", tmp_path / "books"
    rules.mkdir()
    (rules / "mine.yaml").write_text(RULE)
    write(books, playbook(STEPS))
    app = make_app(rules_dir=rules, action_mode="approval", playbooks_dir=books)
    runtime_of(app).store = runtime_of(app).engine._store = PlaybookStore(books, books / "none")
    with TestClient(app, raise_server_exceptions=False) as client:
        yield World(app, client)


def test_idn_13_runs_do_not_keep_who_was_deleted(world: World) -> None:
    """A dry run on somebody without an account says so with the reference."""
    about = ask(world.client, world.admin, world.about, dry_run=True)
    plain = ask(world.client, world.admin, world.plain, dry_run=True)
    assert any(s in world.stored(about["id"]) for s in SECRETS)
    before = world.stored(plain["id"])
    world.delete()
    assert not [s for s in SECRETS if s in world.stored(about["id"])]
    for who in (world.viewer, world.admin):
        shown = world.client.get(f"{API}/runs/{about['id']}", headers=who)
        assert shown.status_code == 200
        assert not [s for s in SECRETS if s in shown.text]
    assert world.stored(plain["id"]) == before  # a run about something else is left alone


def test_idn_13_a_run_that_waits_for_approval_ends_with_the_people(world: World) -> None:
    targets(world.app, ("account", SECRETS[0]), ("account", SECRETS[1]), ("account", "svc-sync"))
    about = ask(world.client, world.admin, world.about)
    plain = ask(world.client, world.admin, world.plain)
    assert (about["status"], plain["status"]) == ("waiting_approval", "waiting_approval")
    world.delete()
    ended = run(world.client, world.admin, about["id"])
    assert (ended["status"], ended["decided_by"]) == ("rejected", None)
    assert "deleted" in ended["decision_reason"]
    assert ended["finished_at"]
    assert set(statuses(ended)) == {"skipped"}
    assert not [s for s in SECRETS if s in world.stored(about["id"])]
    act(world.client, world.admin, about["id"], "approve", 409)
    assert run(world.client, world.admin, plain["id"])["status"] == "waiting_approval"
    act(world.client, world.admin, plain["id"], "approve")
    with session_scope(world.app.state.session_factory) as session:
        entry = session.scalars(
            select(AuditRecord).where(AuditRecord.action == "people.deleted")
        ).one()
        assert (entry.after or {})["runs_ended"] == 1


def test_idn_13_a_run_in_progress_stops_and_writes_no_name_back(tmp_path: Path) -> None:
    """The people are deleted while its first step is being done."""
    rules, books = tmp_path / "rules", tmp_path / "books"
    rules.mkdir()
    (rules / "mine.yaml").write_text(RULE)
    write(books, playbook(STEPS))
    app = make_app(
        rules_dir=rules, action_mode="approval", playbooks_dir=books,
        db_url=f"sqlite:///{tmp_path / 'runs.db'}",
    )  # fmt: skip
    begun, go_on = threading.Event(), threading.Event()

    def slow(target: Any, real: Any) -> Any:
        begun.set()
        go_on.wait(10)
        return real()

    with TestClient(app, raise_server_exceptions=False) as client:
        app.state.response.stop()  # its workers know nothing of the slow step
        w = World(app, client)
        runtime = use(app, Odd("revoke_sessions", slow))
        runtime.store = runtime.engine._store = PlaybookStore(books, books / "none")
        targets(app, ("account", SECRETS[0]), ("account", SECRETS[1]))
        asked = ask(client, w.admin, w.about)
        worker = threading.Thread(
            target=lambda: act(client, w.admin, asked["id"], "approve"), daemon=True
        )
        worker.start()
        assert begun.wait(10)
        w.delete()
        go_on.set()
        worker.join(10)
        ended = run(client, w.admin, asked["id"])
        assert ended["status"] == "failed"
        assert ended["finished_at"]
        assert statuses(ended) == ["failed", "skipped"]
        assert not [s for s in SECRETS if s in w.stored(asked["id"])]
        assert runtime.run_pending() == 0  # nothing is left to do
        assert run(client, w.admin, asked["id"]) == ended
    app.state.engine.dispose()


def test_idn_13_an_alert_about_people_of_another_source_stays_as_it_was_judged(
    world: World,
) -> None:
    """The HR system registered them, not our import, and those events are not deleted."""
    now = datetime.now(UTC)
    device = {"device_fingerprint": "feedbeef" * 4}
    store(world.app, [
        event(now - timedelta(minutes=30 + n), "hr-bot", "person_registered", source_id="workday",
              source_type=SourceType.HR, surface=Surface.HUMAN,
              target=Target(type="person", id=f"WD-{n}"), attributes=device)
        for n in (1, 2)
    ])  # fmt: skip
    detect(world.app, now=now)

    def theirs() -> list[tuple[str, str]]:
        return [(a["id"], a["status"]) for a in world.alerts(entity="feedbeef")]

    (one,) = theirs()
    body = {"status": "dismissed", "reason": "Same laptop pool"}
    ok(world.client.patch(f"{API}/alerts/{one[0]}", headers=world.admin, json=body))
    world.delete()
    assert theirs() == [(one[0], "dismissed")]
    detect(world.app, now=now)
    assert theirs() == [(one[0], "dismissed")]
    assert not [a for a in world.alerts() if a["entity"] in SECRETS]


def test_idn_13_a_cut_off_step_on_a_real_system_does_not_claim_that_nothing_happened(
    world: World,
) -> None:
    asked = ask(world.client, world.admin, world.about, dry_run=True)
    with session_scope(world.app.state.session_factory) as session:  # as if it were under way
        row = session.get(PlaybookRunRecord, asked["id"])
        assert row is not None
        row.live, row.dry_run, row.status, row.finished_at = True, False, "running", None
        first, second = session.scalars(
            select(RunActionRecord)
            .where(RunActionRecord.run_id == asked["id"])
            .order_by(RunActionRecord.position)
        )
        first.status, second.status = "running", "waiting"
    world.delete()
    ended = run(world.client, world.admin, asked["id"])
    assert ended["status"] == "failed"
    assert statuses(ended) == ["timed_out", "skipped"]
    assert "nobody here knows whether it was changed" in ended["actions"][0]["reason"]
