"""Shortcuts for the elevation and verification tests (IDN-14, RSP-08)."""

import threading
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from exposure_helpers import Headers, ok
from incident_helpers import API
from trustgrid.db.models import (
    AuditRecord,
    ElevationRecord,
    RoleGrantRecord,
    SimulatedTargetRecord,
    VerificationRecord,
)
from trustgrid.db.repositories import IdentityRepository, RoleRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.identity import Identity
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.role import RoleGrant

ELEVATIONS, VERIFICATIONS = f"{API}/elevations", f"{API}/verifications"
ROLE = "Global Administrator"
SOON = timedelta(minutes=61)


def account(
    app: FastAPI,
    login: str = "ann@corp.example",
    organization: str = DEFAULT,
    *,
    enabled: bool = True,
    synthetic: bool = False,
    roles: Iterable[tuple[str, str, datetime | None]] = (),
) -> str:
    """An identity, with roles as (role, scope, end). Returns its id."""
    made = Identity(
        source="entra", external_id=login, name="Ann Lee", enabled=enabled, synthetic=synthetic
    )
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        IdentityRepository(session).add(made)
        RoleRepository(session).add_many(
            [
                RoleGrant(identity_id=made.id, role=role, scope=scope, expires_at=end)
                for role, scope, end in roles
            ]
        )
    return made.id


def ask(client: TestClient, headers: Headers, identity: str, **more: Any) -> Any:
    body = {"identity_id": identity, "role": ROLE, "reason": "Fix the tenant sync"}
    return client.post(ELEVATIONS, headers=headers, json={**body, "duration_minutes": 60, **more})


def asked(client: TestClient, headers: Headers, identity: str, **more: Any) -> dict[str, Any]:
    return ok(ask(client, headers, identity, **more), 201)


def granted(
    client: TestClient, staff: Headers, admin: Headers, identity: str, **more: Any
) -> dict[str, Any]:
    made = asked(client, staff, identity, **more)
    return ok(client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=admin))


def grants(app: FastAPI, identity: str | None = None) -> list[RoleGrantRecord]:
    with app.state.session_factory() as session:
        rows = session.scalars(select(RoleGrantRecord).order_by(RoleGrantRecord.role))
        return [r for r in rows if identity in (None, r.identity_id)]


def elevation(app: FastAPI, elevation_id: str) -> ElevationRecord:
    with app.state.session_factory() as session:
        found = session.get(ElevationRecord, elevation_id)
        assert found is not None
        return found


def change(app: FastAPI, model: Any, record_id: str, **values: Any) -> None:
    with session_scope(app.state.session_factory) as session:
        record = session.get(model, record_id)
        for name, value in values.items():
            setattr(record, name, value)


def audited(app: FastAPI, action: str) -> list[AuditRecord]:
    with app.state.session_factory() as session:
        return list(session.scalars(select(AuditRecord).where(AuditRecord.action == action)))


def simulated(app: FastAPI, login: str = "ann@corp.example", organization: str = DEFAULT) -> str:
    """The account in the simulated systems that a reset acts on."""
    state = {"enabled": True, "sessions": 2, "must_change_password": False, "mfa_enrolled": True}
    target_id = str(uuid4())
    with session_scope(app.state.session_factory) as session:
        session.add(
            SimulatedTargetRecord(
                id=target_id, organization_id=organization, kind="account", ref=login,
                state=state, updated_at=datetime.now(UTC),
            )
        )  # fmt: skip
    return target_id


def state_of(app: FastAPI, target_id: str) -> dict[str, Any]:
    with app.state.session_factory() as session:
        found = session.get(SimulatedTargetRecord, target_id)
        assert found is not None
        return dict(found.state)


def start(client: TestClient, headers: Headers, **more: Any) -> Any:
    body = {"request_type": "password_reset", "subject": "ann@corp.example"}
    return client.post(
        VERIFICATIONS, headers=headers, json={**body, "requested_via": "email", **more}
    )


def complete(client: TestClient, headers: Headers, verification_id: str, **more: Any) -> Any:
    body = {"channel": "phone_on_file", "passed": True, "evidence": "Called back, knew the manager"}
    return client.post(
        f"{VERIFICATIONS}/{verification_id}/complete", headers=headers, json={**body, **more}
    )


def verified(client: TestClient, headers: Headers, **more: Any) -> str:
    made = ok(start(client, headers, **more), 201)["id"]
    ok(complete(client, headers, made))
    return str(made)


def perform(client: TestClient, headers: Headers, verification_id: str) -> Any:
    return client.post(f"{VERIFICATIONS}/{verification_id}/perform", headers=headers)


def verification(app: FastAPI, verification_id: str) -> VerificationRecord:
    with app.state.session_factory() as session:
        found = session.get(VerificationRecord, verification_id)
        assert found is not None
        return found


def together(work: list[Callable[[], Any]]) -> list[Any]:
    """Run them all at the same moment and return what each gave. An error in one is an error."""
    ready = threading.Barrier(len(work))
    results: list[Any] = [None] * len(work)
    errors: list[BaseException] = []

    def run(n: int) -> None:
        try:
            ready.wait()
            results[n] = work[n]()
        except BaseException as error:  # a thread would only print it
            errors.append(error)

    threads = [threading.Thread(target=run, args=(n,)) for n in range(len(work))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    if errors:
        raise errors[0]
    assert not any(thread.is_alive() for thread in threads)
    return results
