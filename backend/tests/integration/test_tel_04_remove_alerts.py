"""TEL-04: alerts go when the data they were made from is deleted, and their incidents are put in
order, as with a purge."""

import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import event as listen
from sqlalchemy import insert, select, text

from helpers import make_app
from incident_helpers import (
    API,
    DEFAULT,
    NOW,
    alerts,
    detect,
    failed_logins,
    incidents,
    logging_off,
    machine_login,
    sign_in,
    store,
)
from trustgrid.db.incident_repository import EventTime, IncidentRepository
from trustgrid.db.models import AlertRecord, EventRecord
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import Organization


def at(minutes: float) -> datetime:
    return NOW - timedelta(hours=8) + timedelta(minutes=minutes)


def remove(
    app: FastAPI, organization: str = DEFAULT, *, rules: tuple[str, ...] = (),
    events: tuple[str, ...] = (),
) -> int:  # fmt: skip
    with session_scope(app.state.session_factory) as session:
        repository = IncidentRepository(session)
        repository.hold(organization)
        return repository.remove_alerts(organization, rule_ids=rules, event_ids=events)


def test_tel_04_alerts_of_a_rule_go_and_their_incident_is_worked_out_again() -> None:
    app = make_app()
    with TestClient(app) as client:
        staff = sign_in(client, app)
        store(app, [*machine_login(at(0)), *logging_off(at(10)), *machine_login(at(0), "svc-b")])
        detect(app)
        [mine] = [i for i in incidents(client, staff) if i["alert_count"] == 2]
        url = f"{API}/incidents/{mine['id']}"
        note = client.post(f"{url}/notes", headers=staff, json={"text": "Asked Ann Example"})
        assert note.status_code == 201

        assert remove(app, rules=("DR-011",)) == 2

        assert [a["rule_id"] for a in alerts(client, staff)] == ["DR-016"]
        [left] = incidents(client, staff)  # svc-b's had nothing else in it
        assert (left["id"], left["surfaces"], left["alert_count"]) == (mine["id"], ["cloud"], 1)
        assert "Ann Example" not in client.get(url, headers=staff).text
        assert remove(app, rules=("DR-011",)) == 0


def test_tel_04_alerts_of_an_event_go_also_when_they_do_not_name_it() -> None:
    app = make_app()
    with TestClient(app) as client:
        staff = sign_in(client, app)
        long = failed_logins(at(0), "ann", 40)
        other = failed_logins(at(0), "bob", 12)
        store(app, [*long, *other])
        detect(app)
        [ann] = alerts(client, staff, entity="ann")
        assert long[39].id not in ann["event_ids"]
        assert remove(app, events=(long[39].id,)) == 1
        assert [a["entity"] for a in alerts(client, staff)] == ["bob"]


def test_tel_04_removing_alerts_leaves_other_organizations_alone() -> None:
    app = make_app()
    with TestClient(app) as client:
        staff = sign_in(client, app)
        with session_scope(app.state.session_factory) as session:
            other = OrganizationRepository(session).add(Organization(name="Fabrikam")).id
        theirs = machine_login(at(0))
        store(app, theirs, other)
        detect(app, other)
        assert remove(app, rules=("DR-011",), events=(theirs[0].id,)) == 0
        assert len(alerts(client, staff)) == 1


def another_organization(app: FastAPI, name: str = "Fabrikam") -> str:
    with session_scope(app.state.session_factory) as session:
        return OrganizationRepository(session).add(Organization(name=name)).id


def everything_of(app: FastAPI, organization: str) -> dict[str, list[Any]]:
    tables = ("events", "alerts", "incidents", "incident_activity", "incident_evidence")
    with session_scope(app.state.session_factory) as session:
        return {
            t: [
                tuple(r)
                for r in session.execute(
                    text(f"SELECT * FROM {t} WHERE organization_id = :o ORDER BY id"),  # noqa: S608
                    {"o": organization},
                )
            ]
            for t in tables
        }


@pytest.mark.parametrize("scoped", [False, True])
def test_tel_04_no_row_of_another_organization_is_ever_touched(scoped: bool) -> None:
    app = make_app()
    with TestClient(app) as client:
        staff = sign_in(client, app)
        theirs = another_organization(app)
        ours_events, their_events = (
            [*machine_login(at(0)), *logging_off(at(10)), *failed_logins(at(20), "ann", 40)]
            for _ in range(2)
        )
        store(app, ours_events)
        store(app, their_events, theirs)
        detect(app)
        detect(app, theirs)
        inside = {**staff, "X-Organization": theirs}
        case = incidents(client, inside)[0]
        kept = client.post(
            f"{API}/incidents/{case['id']}/evidence",
            headers=inside,
            json={"event_ids": [e.id for e in their_events[:2]], "note": "Asked Ann Example"},
        )
        assert kept.status_code == 201, kept.text
        before = everything_of(app, theirs)
        assert all(before.values())
        their_ids = [e.id for e in their_events]
        their_alerts = [a["id"] for a in alerts(client, inside)]
        with session_scope(app.state.session_factory) as session:
            if scoped:
                scope_session(session, DEFAULT)
            repository = IncidentRepository(session)
            repository.hold(DEFAULT)
            assert repository.event_times(DEFAULT, their_ids) == {}
            assert repository.events(their_ids, DEFAULT) == []
            if scoped:  # these work for whatever the session is limited to
                assert repository.stored_events(their_ids) == 0
                assert repository.arrival_numbers(their_ids) == {}
                repository.delete_alerts(their_alerts)
                repository.change_alerts(their_alerts, {"status": "dismissed"})
            gone = repository.remove_alerts(
                DEFAULT, rule_ids=("DR-011",), event_ids=[*their_ids, *(e.id for e in ours_events)]
            )
            assert gone == 3
        assert everything_of(app, theirs) == before
        ours = everything_of(app, DEFAULT)
        assert (ours["alerts"], ours["incidents"]) == ([], [])


def test_tel_04_what_was_read_before_the_lock_is_checked_again_under_it(tmp_path: Path) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    with TestClient(app) as client:
        staff = sign_in(client, app)
        ann, bob = failed_logins(at(0), "ann", 40), failed_logins(at(60), "bob", 40)
        store(app, ann)
        with session_scope(app.state.session_factory) as session:
            repository = IncidentRepository(session)
            seen = repository.event_times(DEFAULT, [e.id for e in ann])
            assert len(seen) == 40
            # Somebody else commits in between: what was read holds no lock and no old picture.
            store(app, bob)
            detect(app)
            repository.hold(DEFAULT)
            # Only the last events are asked for: no alert names them. Bob's came later.
            wanted = [bob[39].id]
            assert repository.remove_alerts(DEFAULT, event_ids=wanted, seen=seen) == 1
        assert [a["entity"] for a in alerts(client, staff)] == ["ann"]  # read, not asked for
        with session_scope(app.state.session_factory) as session:
            repository = IncidentRepository(session)
            repository.hold(DEFAULT)
            assert repository.remove_alerts(DEFAULT, event_ids=[ann[39].id], seen=seen) == 1


def test_tel_04_an_event_counts_only_for_its_source_and_time() -> None:
    app = make_app()
    with TestClient(app) as client:
        staff = sign_in(client, app)
        long = failed_logins(at(0), "ann", 40)
        early, late = machine_login(at(-1), "x"), machine_login(at(30), "x")
        elsewhere = machine_login(at(3), "x", source_id="entra")
        store(app, [*long, *early, *late, *elsewhere])
        detect(app)
        near = tuple(e.id for e in (*early, *late, *elsewhere))
        remove(app, events=near)
        assert "ann" in [a["entity"] for a in alerts(client, staff)]
        assert remove(app, events=(*near, long[30].id)) == 1


@contextmanager
def plans(app: FastAPI) -> Iterator[list[tuple[str, str]]]:
    """How SQLite finds the rows of each statement that names them by a list."""
    found: list[tuple[str, str]] = []

    def look(_c: Any, cursor: Any, statement: str, given: Any, _x: Any, many: bool) -> None:
        if " IN (" in statement and not many:
            asked = cursor.connection.cursor().execute(f"EXPLAIN QUERY PLAN {statement}", given)
            found.append((statement, asked.fetchall()[0][3]))

    engine = app.state.session_factory.kw["bind"]
    listen.listen(engine, "before_cursor_execute", look)
    try:
        yield found
    finally:
        listen.remove(engine, "before_cursor_execute", look)


@pytest.mark.parametrize("scoped", [False, True])
def test_tel_04_rows_named_by_id_are_found_by_id(scoped: bool) -> None:
    """Not by the index on the organization, which reads all it has for every 500 ids."""
    app = make_app()
    with TestClient(app):
        sent = [*machine_login(at(0)), *failed_logins(at(0), "ann", 700)]
        store(app, sent)
        detect(app)
        with session_scope(app.state.session_factory) as session, plans(app) as found:
            if scoped:
                scope_session(session, DEFAULT)
            repository, ids = IncidentRepository(session), [e.id for e in sent]
            assert len(repository.event_times(DEFAULT, ids)) == 701
            assert repository.stored_events(ids) == 701
            assert len(repository.arrival_numbers(ids)) == 701
            assert len(repository.events(ids[:100], DEFAULT)) == 100
            repository.hold(DEFAULT)
            repository.change_alerts(["none"], {"status": "open"})
            assert repository.remove_alerts(DEFAULT, event_ids=ids) == 2
    by_id = [
        (statement, plan)
        for statement, plan in found
        if ".id IN (" in statement.partition("WHERE")[2] and "SELECT alerts" not in statement
    ]
    assert {s.split(" WHERE")[0].split()[0] for s, _ in by_id} == {"SELECT", "UPDATE", "DELETE"}
    for statement, plan in by_id:
        assert "sqlite_autoindex" in plan, (statement, plan)
        assert "(id=?)" in plan, (statement, plan)


@pytest.mark.performance  # run by `make perf`
def test_tel_04_removing_alerts_of_fifty_thousand_events_is_quick(tmp_path: Path) -> None:
    """It took 17 seconds with the lock held, when each 500 ids read every event."""
    n = 50_000
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    with TestClient(app):
        ids = [str(uuid4()) for _ in range(n)]
        with session_scope(app.state.session_factory) as session:
            session.execute(
                insert(EventRecord),
                [
                    {
                        "id": i, "organization_id": DEFAULT, "ts": NOW - timedelta(seconds=k),
                        "source_type": "hr", "source_id": "people-import", "surface": "human",
                        "actor_id": "people-import", "actor_type": "machine",
                        "actor_name": "People import", "action": "person_registered",
                        "outcome": "success", "attributes": {}, "synthetic": False,
                    }
                    for k, i in enumerate(ids)
                ],
            )  # fmt: skip
            session.execute(
                insert(AlertRecord),
                [
                    {
                        "id": f"a{k}", "organization_id": DEFAULT, "fingerprint": str(k),
                        "rule_id": "DR-027", "rule_name": "x", "rule_version": "1",
                        "severity": "medium", "technique": "T1656", "entity": f"f{k}",
                        "entity_key": f"f{k}", "correlation_keys": [], "surfaces": ["human"],
                        "sources": ["people-import"], "first_seen": NOW - timedelta(days=9),
                        "last_seen": NOW + timedelta(seconds=1) - timedelta(days=8),
                        "fired_at": NOW, "detected_at": NOW, "event_count": 60, "occurrences": 1,
                        "event_ids": [ids[k]] if k % 2 else [], "message": "m", "evidence": {},
                        "priority": 1, "priority_reasons": [], "status": "open",
                        "synthetic": False, "updated_at": NOW,
                    }
                    for k in range(5000)
                ],
            )  # fmt: skip
        with session_scope(app.state.session_factory) as session:
            repository = IncidentRepository(session)
            start = time.monotonic()
            seen = repository.event_times(DEFAULT, ids)
            before = time.monotonic() - start
            assert len(seen) == n
            assert isinstance(seen[ids[0]], EventTime)
            repository.hold(DEFAULT)
            start = time.monotonic()
            assert repository.remove_alerts(DEFAULT, event_ids=ids, seen=seen) == 2500
            held = time.monotonic() - start
            assert len(list(session.scalars(select(AlertRecord.id)))) == 2500
        assert before < 10, before
        assert held < 5, held
