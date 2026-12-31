"""UI-09-T01 (server half): the problem coverage board through the API."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from incident_helpers import API, sign_in
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role


def test_ui_09_t01_board_has_17_rows_with_counts(client: TestClient, app: FastAPI) -> None:
    answer = client.get(f"{API}/coverage/problems", headers=sign_in(client, app))
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert [p["id"] for p in body["items"]] == [f"P{n}" for n in range(1, 18)]
    assert all(p["feature_count"] > 0 and p["tests"] > 0 for p in body["items"])
    assert body["note"]
    assert body["as_of"]


@pytest.mark.parametrize("role", list(Role))
def test_who_may_see_the_board(client: TestClient, app: FastAPI, role: Role) -> None:
    who = sign_in(
        client, app, role, DEFAULT_ORGANIZATION_ID if role in ORGANIZATION_ROLES else None
    )
    may = Permission.COVERAGE_READ in permissions_of(role)
    answer = client.get(f"{API}/coverage/problems", headers=who)
    assert answer.status_code == (200 if may else 403)


def test_the_board_needs_a_sign_in(client: TestClient) -> None:
    assert client.get(f"{API}/coverage/problems").status_code == 401
