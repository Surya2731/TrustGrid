"""Events that fire the built-in rules, and shortcuts, for the alert and incident tests."""

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.db.repositories import EventRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.incidents.detection import RunCounts, detect_and_store, rules_in_force
from trustgrid.schemas.event import Actor, ActorType, Event, Outcome, SourceType, Surface
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

API = "/api/v1"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)


def event(when: datetime, who: str, action: str, **more: Any) -> Event:
    kind = more.pop("kind", ActorType.HUMAN)
    return Event(
        id=str(uuid4()),
        ts=when,
        source_type=more.pop("source_type", SourceType.IDP),
        source_id=more.pop("source_id", "okta"),
        surface=more.pop("surface", Surface.IDENTITY),
        actor=Actor(id=who, type=kind, name=more.pop("name", who)),
        action=action,
        outcome=more.pop("outcome", Outcome.SUCCESS),
        synthetic=more.pop("synthetic", False),
        **more,
    )


def machine_login(when: datetime, who: str = "svc-sync", **more: Any) -> list[Event]:
    """DR-011, high, identity surface: one event."""
    return [event(when, who, "login", kind=ActorType.MACHINE, **more)]


def logging_off(when: datetime, who: str = "svc-sync", **more: Any) -> list[Event]:
    """DR-016, high, cloud surface: one event."""
    more = {"source_id": "aws", "surface": Surface.CLOUD, **more}
    return [event(when, who, "stop_logging", source_type=SourceType.CLOUD_AUDIT, **more)]


def escalation(when: datetime, who: str = "svc-sync", **more: Any) -> list[Event]:
    """DR-009, critical, cloud surface: one event."""
    more = {"source_id": "aws", "surface": Surface.CLOUD, **more}
    return [event(when, who, "put_user_policy", source_type=SourceType.CLOUD_AUDIT, **more)]


def failed_logins(when: datetime, who: str = "ann", n: int = 10, **more: Any) -> list[Event]:
    """DR-007, medium, identity surface: ten failures, ten seconds apart."""
    step = timedelta(seconds=10)
    return [event(when + step * i, who, "login", outcome=Outcome.FAILURE, **more) for i in range(n)]


def store(app: FastAPI, events: Iterable[Event], organization: str = DEFAULT) -> None:
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        EventRepository(session).insert_new(list(events))


def detect(
    app: FastAPI, organization: str = DEFAULT, *, now: datetime = NOW, days: float = 7
) -> RunCounts:
    """One run as the scheduler and the route do it."""
    with session_scope(app.state.session_factory) as session:
        rules = rules_in_force(session, app.state.rule_store)
    return detect_and_store(
        app.state.session_factory,
        app.state.settings,
        organization,
        now,
        rules,
        now - timedelta(days=days),
    )


def sign_in(
    client: TestClient,
    app: FastAPI,
    role: Role = Role.ANALYST,
    organization: str | None = None,
    email: str | None = None,
) -> dict[str, str]:
    email = email or f"{role.value}@example.com"
    add_user(app, email=email, role=role, organization_id=organization)
    answer = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {answer.json()['access_token']}"}


def alerts(client: TestClient, headers: dict[str, str], **query: Any) -> list[dict[str, Any]]:
    answer = client.get(f"{API}/alerts", headers=headers, params=query)
    assert answer.status_code == 200, answer.text
    items: list[dict[str, Any]] = answer.json()["items"]
    return items


def kept(client: TestClient, headers: dict[str, str], incident_id: str) -> dict[str, Any]:
    """Everything stored about an incident. Which surfaces had logs is not: it is looked up in the
    events there are now, so it changes when logs come late."""
    answer = client.get(f"{API}/incidents/{incident_id}", headers=headers)
    assert answer.status_code == 200, answer.text
    found: dict[str, Any] = answer.json()
    for surface in found["surface_coverage"]:
        del surface["logs"]
    return found


def incidents(client: TestClient, headers: dict[str, str], **query: Any) -> list[dict[str, Any]]:
    answer = client.get(f"{API}/incidents", headers=headers, params=query)
    assert answer.status_code == 200, answer.text
    items: list[dict[str, Any]] = answer.json()["items"]
    return items
