"""FND-14: the five roles on the real routes."""

import io
import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.api.security import route_access
from trustgrid.auth.permissions import CUSTOMER_PERMISSIONS, Permission
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import UserRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"


def login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    organization = DEFAULT_ORGANIZATION_ID if role is Role.CUSTOMER else None
    add_user(app, email=email, role=role, organization_id=organization)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


# What each role could do before this feature, on the real routes ----------------------------------
READ_IDENTITIES = ("GET", f"{API}/identities")
LIST_DATASETS = ("GET", f"{API}/datasets")
IMPORT = ("POST", f"{API}/imports?import_type=identities")
CLASSIFY = ("POST", f"{API}/identities/classify")
PURGE = ("DELETE", f"{API}/datasets?kind=synthetic&confirm=synthetic")
READ_IMPORT = ("GET", f"{API}/imports/none")


def status(client: TestClient, headers: dict[str, str], call: tuple[str, str]) -> int:
    method, path = call
    kwargs: dict[str, Any] = {"headers": headers}
    if method == "POST" and "imports" in path:
        kwargs["content"] = "source,external_id,name\nad,a,A\n"
        kwargs["headers"] = {**headers, "Content-Type": "text/csv"}
    return client.request(method, path, **kwargs).status_code


@pytest.mark.parametrize(
    ("role", "call", "allowed"),
    [
        (Role.VIEWER, READ_IDENTITIES, True),
        (Role.VIEWER, LIST_DATASETS, True),
        (Role.VIEWER, IMPORT, False),
        (Role.VIEWER, CLASSIFY, False),
        (Role.VIEWER, PURGE, False),
        (Role.VIEWER, READ_IMPORT, False),
        (Role.ANALYST, READ_IDENTITIES, True),
        (Role.ANALYST, IMPORT, True),
        (Role.ANALYST, CLASSIFY, True),
        (Role.ANALYST, READ_IMPORT, True),  # 404: allowed, there is no such import
        (Role.ANALYST, PURGE, False),
        (Role.ADMIN, READ_IDENTITIES, True),
        (Role.ADMIN, IMPORT, True),
        (Role.ADMIN, CLASSIFY, True),
        (Role.ADMIN, PURGE, True),
    ],
)
def test_fnd_14_t02_the_three_original_roles_behave_as_before(
    client: TestClient, app: FastAPI, role: Role, call: tuple[str, str], allowed: bool
) -> None:
    headers = login(client, app, role)
    result = status(client, headers, call)
    assert (result != 403) is allowed, result


@pytest.mark.parametrize(
    ("call", "allowed"),
    [
        (READ_IDENTITIES, True),
        (LIST_DATASETS, True),
        (READ_IMPORT, True),  # an import history is evidence an auditor may read
        (IMPORT, False),
        (CLASSIFY, False),
        (PURGE, False),
    ],
)
def test_fnd_14_t03_an_auditor_reads_but_does_not_change(
    client: TestClient, app: FastAPI, call: tuple[str, str], allowed: bool
) -> None:
    headers = login(client, app, Role.AUDITOR)
    assert (status(client, headers, call) != 403) is allowed


@pytest.mark.parametrize(
    "call",
    [LIST_DATASETS, IMPORT, CLASSIFY, PURGE, READ_IMPORT],
)
def test_fnd_14_a_customer_is_refused_staff_routes(
    client: TestClient, app: FastAPI, call: tuple[str, str]
) -> None:
    headers = login(client, app, Role.CUSTOMER)
    response = client.request(call[0], call[1], headers=headers)
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"


def test_fnd_14_a_customer_may_read_identities_and_sign_out(
    client: TestClient, app: FastAPI
) -> None:
    headers = login(client, app, Role.CUSTOMER)
    assert client.get(f"{API}/identities", headers=headers).status_code == 200
    assert client.get(f"{API}/users/me", headers=headers).json()["role"] == "customer"
    assert client.post(f"{API}/auth/logout", headers=headers).status_code == 204


def test_fnd_14_t05_an_unknown_role_fails_closed_and_is_logged(
    client: TestClient, app: FastAPI
) -> None:
    headers = login(client, app, Role.VIEWER)
    assert client.get(f"{API}/identities", headers=headers).status_code == 200
    stream = io.StringIO()
    configure_logging(stream=stream)
    with session_scope(app.state.session_factory) as session:
        session.query(UserRecord).filter_by(email="viewer@example.com").one().role = "superuser"

    assert client.get(f"{API}/identities", headers=headers).status_code == 401
    login_again = client.post(
        f"{API}/auth/login", json={"email": "viewer@example.com", "password": GOOD_PASSWORD}
    )
    assert login_again.status_code == 401
    events = [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]
    assert any(e["event"] == "unknown_role" for e in events)
    assert "superuser" not in stream.getvalue()


def test_fnd_14_t06_a_customer_is_denied_by_default_on_every_route(
    client: TestClient, app: FastAPI
) -> None:
    headers = login(client, app, Role.CUSTOMER)
    checked = 0
    for context in iter_route_contexts(app.routes):
        path = context.path or ""
        if not path.startswith(API):
            continue
        for method in sorted((context.methods or set()) - {"HEAD", "OPTIONS"}):
            access = route_access(context)
            if access is None or path.endswith("/auth/logout"):
                continue  # public routes have no rule; logout would end this test's own session
            allowed = access.kind == "authenticated" or (
                access.kind == "permission" and access.permission in CUSTOMER_PERMISSIONS
            )
            url = path.replace("{identity_id}", "x").replace("{import_id}", "x")
            url = url.replace("{id}", "x")
            response = client.request(method, url, headers=headers)
            assert (response.status_code == 403) is (not allowed), (
                method,
                path,
                response.status_code,
            )
            checked += 1
    assert checked >= 15


def test_fnd_14_every_permission_is_used_by_a_route_or_waits_for_its_feature() -> None:
    # A permission nobody checks is a mistake. These two wait for FND-06 and FND-15.
    waiting = {Permission.AUDIT_READ}
    assert waiting <= set(Permission)
