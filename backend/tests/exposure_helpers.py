"""Shortcuts for the exposure tests (TRM-09, TRM-11, TRM-12, IDN-13)."""

import json
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from incident_helpers import API, sign_in
from trustgrid.schemas.user import Role

Headers = dict[str, str]


def ok(answer: Any, status: int = 200) -> dict[str, Any]:
    assert answer.status_code == status, answer.text
    body: dict[str, Any] = answer.json()
    return body


def two_organizations(client: TestClient, app: FastAPI) -> tuple[Headers, Headers, Headers]:
    """An administrator, and the same one working in organization A and in B."""
    admin = sign_in(client, app, Role.ADMIN)
    a, b = (
        client.post(f"{API}/organizations", json={"name": n}, headers=admin).json()["id"]
        for n in ("Org A", "Org B")
    )
    return admin, {**admin, "X-Organization": a}, {**admin, "X-Organization": b}


def upload(
    client: TestClient, headers: Headers, import_type: str, body: str | list[Any], **query: Any
) -> Any:
    is_json = not isinstance(body, str)
    return client.post(
        f"{API}/imports",
        params={"import_type": import_type, **query},
        content=json.dumps(body) if is_json else body.encode(),
        headers={**headers, "Content-Type": "application/json" if is_json else "text/csv"},
    )


def refused_for(
    client: TestClient,
    app: FastAPI,
    organization: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
) -> set[str]:
    """The roles that may not use a route, and `nobody` when it needs a sign-in."""
    refused = set()
    for role in Role:
        inside = organization if role in (Role.ENTERPRISE, Role.CUSTOMER) else None
        who = sign_in(client, app, role, inside, email=f"{role.value}-{method.lower()}@role.test")
        if inside is None:
            who["X-Organization"] = organization
        if client.request(method, path, headers=who, json=body).status_code == 403:
            refused.add(role.value)
    if client.request(method, path, json=body).status_code == 401:
        refused.add("nobody")
    return refused
