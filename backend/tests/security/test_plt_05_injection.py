"""PLT-05-T01: SQL in every query and path parameter of the API. They are taken from its own
description, so one that is added later is tried too."""

import re
from datetime import UTC, datetime
from functools import cache
from typing import Any
from urllib.parse import quote

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from helpers import make_app
from incident_helpers import API, sign_in
from trustgrid.db.base import Base
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role

TRUE = "' OR '1'='1"
PAYLOADS = (
    TRUE,
    "x' OR 1=1 --",
    '") OR ("1"="1',
    "'; DROP TABLE identities; --",
    "x' UNION SELECT id, name, 1, 1 FROM organizations --",
    "%' ESCAPE '\\",
    "1) OR 1=1",
)
WORDS = re.compile(
    r"sqlite|sqlalchemy|syntax error|OperationalError|no such (?:table|column)|Traceback", re.I
)
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SESSIONS = {"auth_sessions", "refresh_tokens", "audit_log", "users", "user_mfa"}
Headers = dict[str, str]


class World:
    """Two organizations that played the same story, an admin, and the boss of the first one."""

    def __init__(self, client: TestClient, app: FastAPI) -> None:
        self.client, self.app = client, app
        self.admin = sign_in(client, app, Role.ADMIN)
        with session_scope(app.state.session_factory) as session:
            self.other = OrganizationRepository(session).add(Organization(name="Fabrikam")).id
        for organization in (DEFAULT, self.other):
            answer = client.post(
                f"{API}/scenarios/SC-01/play",
                headers={**self.admin, "X-Organization": organization},
            )
            assert answer.status_code == 200, answer.text
        self.boss = sign_in(client, app, Role.ENTERPRISE, organization=DEFAULT)
        self.before = self.rows()
        theirs = [r for t in self.before for r in self.before[t] if self.other in str(r)]
        mine = [r for t in self.before for r in self.before[t] if self.other not in str(r)]
        self.theirs = set(UUID.findall(str(theirs))) - set(UUID.findall(str(mine)))
        assert len(self.theirs) > 100

    def rows(self) -> dict[str, set[str]]:
        with self.app.state.engine.connect() as connection:
            return {
                t.name: {repr(tuple(r)) for r in connection.exec_driver_sql(ALL + t.name)}
                for t in Base.metadata.sorted_tables
                if t.name not in SESSIONS
            }

    @cache  # noqa: B019 - there is one world, for as long as this file runs
    def an_id(self, name: str) -> str:
        """An id that is there, so that the parameter next to it is really looked at."""
        table = {
            "identity_id": "identities", "event_id": "events", "alert_id": "alerts",
            "incident_id": "incidents", "integration_id": "integrations",
            "organization_id": "organizations", "user_id": "users",
        }.get(name)  # fmt: skip
        if table is None:
            return {"rule_id": "DR-011", "scenario_id": "SC-01"}.get(name, "x")
        with self.app.state.engine.connect() as connection:
            column = "id" if table in ("organizations", "users") else "organization_id"
            found = connection.exec_driver_sql(f"SELECT id, {column} FROM {table}")  # noqa: S608
            return next((str(r[0]) for r in found if table == "users" or r[1] == DEFAULT), "x")


ALL = "SELECT * FROM "


@pytest.fixture(scope="module")
def world() -> Any:
    app = make_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        yield World(client, app)


def kinds(schema: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = schema.get("anyOf", [schema])
    return found


def is_free(schema: dict[str, Any]) -> bool:
    return any(
        k.get("type") == "string" and "enum" not in k and "format" not in k for k in kinds(schema)
    )


def usual(world: World, parameter: dict[str, Any]) -> Any:
    kind = kinds(parameter["schema"])[0]
    if "enum" in kind:
        return kind["enum"][0]
    if "const" in kind:
        return kind["const"]
    if kind.get("format") == "date-time":
        return datetime.now(UTC).isoformat()
    if kind.get("type") in ("integer", "number"):
        return kind.get("minimum", 1)
    if kind.get("type") == "boolean":
        return "false"
    return world.an_id(parameter["name"])


def attempts(
    world: World, payloads: tuple[str, ...], methods: tuple[str, ...]
) -> list[tuple[str, str, dict[str, Any], str]]:
    """(method, address, query, what was tried) with one parameter after another replaced."""
    found = []
    for path, operations in world.app.openapi()["paths"].items():
        for method, operation in operations.items():
            if method not in methods:
                continue
            parameters = [
                p for p in operation.get("parameters", []) if p["in"] in ("query", "path")
            ]
            for tried in parameters:
                for payload in payloads if is_free(tried["schema"]) else payloads[:1]:
                    values = {
                        p["name"]: payload if p is tried else usual(world, p)
                        for p in parameters
                        if p is tried or p.get("required")
                    }
                    address, query = path, {}
                    for p in parameters:
                        if p["name"] not in values:
                            continue
                        if p["in"] == "path":
                            text = quote(str(values[p["name"]]), safe="")
                            address = address.replace("{" + p["name"] + "}", text)
                        else:
                            query[p["name"]] = values[p["name"]]
                    found.append((method, address, query, f"{method} {path} {tried['name']}"))
    return found


def check(
    world: World, headers: Headers, payloads: tuple[str, ...], methods: tuple[str, ...]
) -> int:
    problems = []
    everything = attempts(world, payloads, methods)
    for method, address, query, name in everything:
        answer = world.client.request(method, address, params=query, headers=headers)
        text = answer.text
        if answer.status_code >= 500:
            problems.append(f"{name}: {answer.status_code}")
        if WORDS.search(text):
            problems.append(f"{name}: speaks of the database")
        if headers is world.boss and world.theirs.intersection(UUID.findall(text)):
            problems.append(f"{name}: shows another organization")
    assert problems == [], sorted(set(problems))
    return len(everything)


def intact(world: World) -> None:
    """Every table is there with its columns, and holds every row it held."""
    inspector = inspect(world.app.state.engine)
    for table in Base.metadata.sorted_tables:
        assert {c["name"] for c in inspector.get_columns(table.name)} == set(table.c.keys())
    after = world.rows()
    assert [t for t, rows in world.before.items() if not rows <= after[t]] == []


def test_plt_05_t01_sql_in_every_parameter_that_reads(world: World) -> None:
    assert check(world, world.admin, PAYLOADS, ("get",)) > 500
    assert world.rows() == world.before  # reading changed nothing at all


def test_plt_05_t01_an_organization_never_sees_another_one(world: World) -> None:
    assert check(world, world.boss, PAYLOADS[:3], ("get",)) > 300


def test_plt_05_t01_sql_in_every_parameter_of_a_change(world: World) -> None:
    for headers in ({**world.admin, "X-Organization": DEFAULT}, world.boss):
        assert check(world, headers, PAYLOADS, ("post", "put", "patch", "delete")) > 100
    intact(world)


def test_plt_05_t01_a_condition_that_is_always_true_finds_nothing(world: World) -> None:
    """Where a filter takes any text, SQL in it is a text that nothing is called."""
    looked = 0
    for method, address, query, name in attempts(world, (TRUE,), ("get",)):
        tried = name.split()[-1]
        if query.get(tried) != TRUE:
            continue
        answer = world.client.request(method, address, params=query, headers=world.admin)
        is_json = answer.headers.get("content-type", "").startswith("application/json")
        body = answer.json() if is_json else None  # a report and an export are files
        if answer.status_code == 200 and isinstance(body, dict) and "total" in body:
            assert body["total"] == 0, name
            looked += 1
    assert looked > 10


@pytest.mark.parametrize("payload", PAYLOADS)
def test_plt_05_t01_sql_in_the_headers_and_the_sign_in(world: World, payload: str) -> None:
    named = {**world.admin, "X-Organization": payload, "X-Request-ID": payload}
    assert world.client.get(f"{API}/identities", headers=named).status_code == 404
    for body in (
        {"email": payload, "password": payload},
        {"email": "admin@example.com", "password": payload},
        {"email": f"admin@example.com{payload}", "password": "x"},
    ):
        answer = world.client.post(f"{API}/auth/login", json=body)
        assert answer.status_code in (401, 422, 429), answer.text
    bearer = {"Authorization": f"Bearer {payload}"}
    assert world.client.get(f"{API}/identities", headers=bearer).status_code == 401
    intact(world)
