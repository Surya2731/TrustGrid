"""PLT-06: 100,000 events are taken in within the target, and the usual screens stay quick on them.

T01. The target is 75 CPU seconds for 100,000 events, sent to the API as four log files and stored
in a database file: 1,300 a second. Measured on the development machine, with other programs using
every core: 42 to 48 s. The target leaves half as much again for a slower computer, and is still
far from what matters in use: a company with 100,000 events an hour needs 28 a second.

T02 asks what the screens ask, on the database that T01 leaves (100,000 log events, and the large
demo estate with its roles, keys, second factors, roster, alerts and incidents). 95 of
100 answers must take less than half a second, for each address on its own.

Both are timed in CPU seconds of this process, as in the other speed tests, so that a busy computer
does not fail quick code so easily (it still makes a CPU second worth less). The database is in the
same process, so its work counts too; waiting for the disk does not."""

import json
import math
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from helpers import make_app
from incident_helpers import API, sign_in
from trustgrid.datagen.demo import build_demo, load_demo
from trustgrid.db.models import EventRecord
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

EVENTS, FILES, USERS = 100_000, 4, 600
INGEST_TARGET = 75.0  # seconds for all of them
QUERY_TARGET = 0.5  # seconds, for 95 of 100 answers
TIMES = 20  # each address is asked
Headers = dict[str, str]


def _lines(first: int, count: int, start: datetime) -> bytes:
    """Okta's own format, over 30 days."""
    step = timedelta(days=30) / EVENTS
    return "\n".join(
        json.dumps(
            {
                "uuid": f"e-{n}",
                "published": (start + n * step).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "eventType": "user.session.start" if n % 7 else "user.account.lock",
                "actor": {
                    "id": f"00u{n % USERS}",
                    "type": "User",
                    "alternateId": f"user{n % USERS}@example.test",
                },
                "client": {
                    "ipAddress": f"203.0.113.{n % 250 + 1}",
                    "geographicalContext": {"country": "United States", "city": "Austin"},
                },
                "outcome": {"result": "SUCCESS" if n % 5 else "FAILURE"},
                "authenticationContext": {"externalSessionId": f"s{n}"},
                "target": [{"id": f"app{n % 40}", "type": "AppInstance", "alternateId": "App"}],
            }
        )
        for n in range(first, first + count)
    ).encode()


class World:
    def __init__(self, app: FastAPI, client: TestClient) -> None:
        self.app, self.client = app, client
        self.headers: Headers = {
            **sign_in(client, app, Role.ADMIN),
            "X-Organization": DEFAULT,
        }
        with session_scope(app.state.session_factory) as session:
            scope_session(session, DEFAULT)
            load_demo(session, build_demo(42, datetime.now(UTC), profile="large"))
        self.ingest_seconds = 0.0
        self.accepted = 0
        self._take_in()

    def _take_in(self) -> None:
        start = datetime.now(UTC) - timedelta(days=30, minutes=5)
        each = EVENTS // FILES
        for n in range(FILES):
            data = _lines(n * each, each, start)
            began = time.process_time()
            answer = self.client.post(
                f"{API}/events/ingest",
                params={"parser": "okta", "source_id": "okta-load"},
                content=data,
                headers={**self.headers, "Content-Type": "application/x-ndjson"},
            )
            self.ingest_seconds += time.process_time() - began
            assert answer.status_code == 202, answer.text
            self.accepted += answer.json()["accepted"]

    def get(self, path: str, **query: Any) -> Any:
        answer = self.client.get(f"{API}/{path}", headers=self.headers, params=query)
        assert answer.status_code == 200, f"{path}: {answer.text}"
        return answer.json()


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    folder: Path = tmp_path_factory.mktemp("plt06")
    app = make_app(db_url=f"sqlite:///{folder}/t.db", data_dir=folder)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield World(app, client)


def test_plt_06_t01_one_hundred_thousand_events_within_the_target(world: World) -> None:
    assert world.accepted == EVENTS
    with session_scope(world.app.state.session_factory) as session:
        stored = select(func.count()).where(EventRecord.source_id == "okta-load")
        assert session.scalar(stored) == EVENTS
    print(f"PLT-06-T01 {world.ingest_seconds:.1f} s")  # noqa: T201 - shown with -s
    assert world.ingest_seconds < INGEST_TARGET, f"{world.ingest_seconds:.1f} s"


def _queries(world: World) -> list[tuple[str, dict[str, Any]]]:
    """What the start page asks, then the lists, then the details."""
    incident = world.get("incidents")["items"][0]["id"]
    identity = world.get("identities", stale=True)["items"][0]["id"]
    week = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    login = {"entity": "user42@example.test"}
    return [
        *((path, {}) for path in (
            "users/me", "organizations", "identities/risk-summary", "identities/mfa-summary",
            "identities/permission-summary", "identities/shared-summary",
            "identities/orphan-summary", "identities/reuse-summary",
            "identities/escalation-summary", "identities/correlation-summary",
            "integrations/summary", "incidents/metrics", "coverage/surfaces", "coverage/attack",
        )),
        ("identities", {"page_size": 50}),
        ("identities", {"search": "ana", "page_size": 50}),
        ("identities", {"stale": True}),
        ("identities/risk", {}),
        ("identities/standing-admins", {}),
        ("identities/overdue-credentials", {}),
        ("identities/shared-accounts", {}),
        ("identities/mfa-gaps", {}),
        ("identities/escalation-paths", {}),
        ("integrations", {}),
        ("integrations/findings", {}),
        ("trust/map", {}),
        ("incidents", {}),
        ("alerts", {"page_size": 100}),
        ("audit", {}),
        ("timeline", login),
        ("timeline", {**login, "from": week, "order": "desc"}),
        ("timeline", {"entity": "203.0.113.7"}),
        (f"identities/{identity}", {}),
        (f"identities/{identity}/risk", {}),
        (f"incidents/{incident}", {}),
    ]  # fmt: skip


def p95(times: list[float]) -> float:
    return sorted(times)[math.ceil(0.95 * len(times)) - 1]


def test_plt_06_t02_the_usual_questions_are_answered_in_half_a_second(world: World) -> None:
    slow, shown = {}, {}
    for path, query in _queries(world):
        name = f"{path} {query or ''}"
        times = []
        for _ in range(TIMES):
            began = time.process_time()
            world.get(path, **query)
            times.append(time.process_time() - began)
            if len(times) >= 4 and sum(times) > len(times) * 2 * QUERY_TARGET:
                break  # it has failed by far; do not take minutes to say so
        shown[name] = p95(times)
        if shown[name] >= QUERY_TARGET:
            slow[name] = round(shown[name], 3)
    for name, seconds in sorted(shown.items(), key=lambda one: -one[1]):
        print(f"PLT-06-T02 {seconds * 1000:6.0f} ms {name}")  # noqa: T201 - shown with -s
    assert slow == {}
