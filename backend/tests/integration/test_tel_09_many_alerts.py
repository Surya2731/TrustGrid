"""TEL-09: lists stay fast with 10,000 alerts, and the number of queries does not grow."""

import time
from datetime import timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event as sql_event
from sqlalchemy import insert, select

from helpers import make_app
from incident_helpers import API, NOW, detect, logging_off, machine_login, sign_in, store
from trustgrid.db.models import AlertRecord, IncidentRecord
from trustgrid.db.session import session_scope

MANY = 10_000
T = NOW - timedelta(hours=8)


def test_tel_09_a_page_of_10_000_alerts_is_a_few_queries_and_quick() -> None:
    app = make_app()
    store(app, machine_login(NOW))
    detect(app)
    with session_scope(app.state.session_factory) as session:
        for model in (IncidentRecord, AlertRecord):
            row = session.scalars(select(model)).one()
            base = {c.name: getattr(row, c.name) for c in model.__table__.columns}
            copies = []
            for n in range(1, MANY if model is AlertRecord else MANY // 5):
                when = NOW - timedelta(minutes=n)
                changed = {"id": str(uuid4()), "priority": n % 100, "last_seen": when,
                           "fingerprint": f"f{n}", "number": n + 1,
                           "severity": ("high", "low")[n % 2]}  # fmt: skip
                copies.append({**base, **{k: v for k, v in changed.items() if k in base}})
            session.execute(insert(model.__table__), copies)  # type: ignore[arg-type]
    with TestClient(app) as client:
        who = sign_in(client, app)
        seen: list[str] = []
        sql_event.listen(app.state.engine, "before_cursor_execute", lambda *a: seen.append(a[2]))
        for path, total in (("alerts", MANY), ("incidents", MANY // 5)):
            counts = set()
            for query in ({}, {"page_size": 200}, {"page": 9, "sort": "newest"},
                          {"severity": "high"}):  # fmt: skip
                seen.clear()
                started = time.perf_counter()
                page = client.get(f"{API}/{path}", params=query, headers=who).json()
                assert time.perf_counter() - started < 2  # about 0.05 s on an idle machine
                assert page["total"] == (total // 2 if "severity" in query else total)
                counts.add(len(seen))
            assert len(counts) == 1  # the same however many rows a page has
            assert counts.pop() <= 10


@pytest.mark.parametrize("what", ["new", "grown", "joined"])
def test_tel_09_the_lock_is_not_held_longer_for_every_single_alert(what: str) -> None:
    """Statements while storing: about as many for 200 alerts as for 20. One at a time, 2,000
    growing incidents held the lock for a minute and a half."""

    def statements(n: int) -> int:
        app = make_app()
        names = [f"svc-{i}" for i in range(n)]
        store(app, [e for name in names for e in machine_login(T, name)])
        if what != "new":
            detect(app)
            later = {"grown": machine_login, "joined": logging_off}[what]
            store(app, [e for name in names for e in later(T + timedelta(minutes=5), name)])
        seen: list[str] = []
        sql_event.listen(app.state.engine, "before_cursor_execute", lambda *a: seen.append(a[2]))
        counts = detect(app)
        changed = counts.new_incidents if what == "new" else counts.updated_incidents
        assert changed == n
        return len(seen)

    assert statements(200) - statements(20) < 20
