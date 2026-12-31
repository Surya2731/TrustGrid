"""FND-06: every state change is recorded with who, what and the values before and after; the log
can be read by an admin or auditor and cannot be changed through the API or the database."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from helpers import GOOD_PASSWORD, add_user
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"
AUDIT = f"{API}/audit"
USERS = f"{API}/users"
ORGS = f"{API}/organizations"


def login(client: TestClient, app: FastAPI, role: Role, name: str | None = None) -> dict[str, str]:
    email = f"{name or role.value}@example.com"
    organization = DEFAULT_ORGANIZATION_ID if role is Role.CUSTOMER else None
    add_user(app, email=email, role=role, organization_id=organization)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ADMIN)


@pytest.fixture
def auditor(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.AUDITOR)


def rows(client: TestClient, headers: dict[str, str], **params: Any) -> list[dict[str, Any]]:
    response = client.get(AUDIT, headers=headers, params={"page_size": 200, **params})
    assert response.status_code == 200, response.text
    items: list[dict[str, Any]] = response.json()["items"]
    return items


def make_user(client: TestClient, admin: dict[str, str], email: str, role: str = "analyst") -> str:
    response = client.post(
        USERS, json={"email": email, "password": GOOD_PASSWORD, "role": role}, headers=admin
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


# FND-06-T01 ------------------------------------------------------------------------------------
def test_fnd_06_t01_a_state_change_is_audited_with_actor_before_after_and_time(
    client: TestClient, admin: dict[str, str]
) -> None:
    """The plan names a rule; there are no rules yet, so a user stands in for it."""
    target = make_user(client, admin, "target@example.com", "analyst")
    before = datetime.now(UTC)

    changed = client.patch(
        f"{USERS}/{target}",
        json={"role": "viewer", "active": False},
        headers={**admin, "X-Request-ID": "trace-123"},
    )
    assert changed.status_code == 200

    (row,) = rows(client, admin, action="user.updated", target_id=target)
    assert row["actor"] == {"id": row["actor"]["id"], "email": "admin@example.com", "role": "admin"}
    assert row["target_type"] == "user"
    assert row["before"] == {"role": "analyst", "is_active": True}
    assert row["after"] == {"role": "viewer", "is_active": False}
    assert row["request_id"] == "trace-123"
    when = datetime.fromisoformat(row["occurred_at"])
    assert before - timedelta(seconds=2) <= when <= datetime.now(UTC) + timedelta(seconds=2)


def test_fnd_06_the_newest_entry_comes_first_and_each_has_a_sequence_number(
    client: TestClient, admin: dict[str, str]
) -> None:
    make_user(client, admin, "a@example.com")
    make_user(client, admin, "b@example.com")

    found = rows(client, admin, action="user.created", actor="admin@example.com")

    assert [r["after"]["email"] for r in found] == ["b@example.com", "a@example.com"]
    assert found[0]["seq"] > found[1]["seq"]


def test_fnd_06_a_failed_change_leaves_no_entry(client: TestClient, admin: dict[str, str]) -> None:
    make_user(client, admin, "dup@example.com")
    count = len(rows(client, admin))

    again = client.post(
        USERS,
        json={"email": "dup@example.com", "password": GOOD_PASSWORD, "role": "viewer"},
        headers=admin,
    )
    missing = client.patch(f"{USERS}/nobody", json={"role": "viewer"}, headers=admin)

    assert (again.status_code, missing.status_code) == (409, 404)
    assert len(rows(client, admin)) == count


def test_fnd_06_no_password_or_secret_is_ever_written_to_the_log(
    client: TestClient, admin: dict[str, str]
) -> None:
    target = make_user(client, admin, "t@example.com")
    temporary = client.post(f"{USERS}/{target}/reset-password", headers=admin).json()[
        "temporary_password"
    ]

    everything = str(client.get(AUDIT, headers=admin, params={"page_size": 200}).json()).lower()

    assert temporary.lower() not in everything
    assert GOOD_PASSWORD not in everything
    assert "password_hash" not in everything
    assert "$argon2" not in everything
    assert "bearer" not in everything


def test_fnd_06_the_log_survives_deleting_nothing_but_names_the_actor_as_text(
    client: TestClient, admin: dict[str, str]
) -> None:
    actor = make_user(client, admin, "worker@example.com", "analyst")
    # the actor is stored as text, so what happened stays readable whatever happens to the user
    entry = rows(client, admin, action="user.created", target_id=actor)[0]
    assert entry["actor"]["email"] == "admin@example.com"


# FND-06-T02 ------------------------------------------------------------------------------------
def test_fnd_06_t02_the_api_has_no_way_to_change_or_delete_an_entry(
    client: TestClient, app: FastAPI, admin: dict[str, str]
) -> None:
    make_user(client, admin, "x@example.com")
    first = rows(client, admin)[0]

    for method in ("PUT", "PATCH", "DELETE", "POST"):
        for path in (AUDIT, f"{AUDIT}/{first['id']}", f"{AUDIT}/{first['seq']}"):
            response = client.request(method, path, headers=admin, json={"action": "x"})
            assert response.status_code in (404, 405), (method, path)

    methods = {
        method
        for route in app.routes
        if getattr(route, "path", "").startswith(AUDIT)
        for method in getattr(route, "methods", set())
    }
    assert methods <= {"GET", "HEAD"}
    assert rows(client, admin)[0] == first


def test_fnd_06_t02_the_database_refuses_to_change_or_delete_an_entry(
    client: TestClient, app: FastAPI, admin: dict[str, str]
) -> None:
    make_user(client, admin, "x@example.com")

    with (
        pytest.raises(DBAPIError, match="append-only"),
        session_scope(app.state.session_factory) as s,
    ):
        s.execute(text("UPDATE audit_log SET action = 'nothing happened'"))
    with (
        pytest.raises(DBAPIError, match="append-only"),
        session_scope(app.state.session_factory) as s,
    ):
        s.execute(text("DELETE FROM audit_log"))

    assert client.get(f"{AUDIT}/verify", headers=admin).json()["ok"] is True


# who may read ----------------------------------------------------------------------------------
def test_fnd_06_an_admin_and_an_auditor_may_read_nobody_else(
    client: TestClient, app: FastAPI, admin: dict[str, str], auditor: dict[str, str]
) -> None:
    analyst = login(client, app, Role.ANALYST)
    viewer = login(client, app, Role.VIEWER)
    customer = login(client, app, Role.CUSTOMER)

    for allowed in (admin, auditor):
        assert client.get(AUDIT, headers=allowed).status_code == 200
        assert client.get(f"{AUDIT}/verify", headers=allowed).status_code == 200
    for denied in (analyst, viewer, customer):
        assert client.get(AUDIT, headers=denied).status_code == 403
        assert client.get(f"{AUDIT}/verify", headers=denied).status_code == 403
    assert client.get(AUDIT).status_code == 401


# filters and paging ----------------------------------------------------------------------------
def test_fnd_06_filters_narrow_the_log(client: TestClient, admin: dict[str, str]) -> None:
    one = make_user(client, admin, "one@example.com")
    make_user(client, admin, "two@example.com")
    client.patch(f"{USERS}/{one}", json={"role": "viewer"}, headers=admin)

    assert {r["action"] for r in rows(client, admin, action="user.")} == {
        "user.created",
        "user.updated",
    }
    assert [r["action"] for r in rows(client, admin, action="user.updated")] == ["user.updated"]
    assert len(rows(client, admin, target_id=one)) == 2
    assert rows(client, admin, target_type="organization") == []
    assert len(rows(client, admin, actor="ADMIN@example.com", action="user.")) == 3
    assert rows(client, admin, actor="nobody@example.com") == []
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    past = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    assert rows(client, admin, since=future) == []
    assert rows(client, admin, until=past) == []
    assert len(rows(client, admin, since=past, until=future, action="user.created")) == 3  # +admin


def test_fnd_06_the_log_is_paged_and_the_limits_are_checked(
    client: TestClient, admin: dict[str, str]
) -> None:
    for n in range(5):
        make_user(client, admin, f"p{n}@example.com")

    mine = {"action": "user.created", "actor": "admin@example.com"}
    first = client.get(AUDIT, headers=admin, params={"page_size": 2, **mine})
    second = client.get(AUDIT, headers=admin, params={"page_size": 2, "page": 2, **mine})

    assert first.json()["total"] == 5
    assert len(first.json()["items"]) == 2
    assert first.json()["items"][0]["seq"] > second.json()["items"][0]["seq"]
    for bad in ({"page_size": 0}, {"page_size": 201}, {"page": 0}, {"since": "yesterday"}):
        assert client.get(AUDIT, headers=admin, params=bad).status_code == 422


def test_fnd_06_a_request_for_one_organization_sees_that_organizations_entries_only(
    client: TestClient, admin: dict[str, str]
) -> None:
    a = client.post(ORGS, json={"name": "Acme"}, headers=admin).json()["id"]
    b = client.post(ORGS, json={"name": "Bravo"}, headers=admin).json()["id"]

    seen_a = client.get(AUDIT, headers={**admin, "X-Organization": a}, params={"page_size": 200})
    seen_b = client.get(AUDIT, headers={**admin, "X-Organization": b}, params={"page_size": 200})

    assert {r["target_id"] for r in seen_a.json()["items"]} == {a}
    assert {r["target_id"] for r in seen_b.json()["items"]} == {b}
    assert client.get(AUDIT, headers={**admin, "X-Organization": "nope"}).status_code == 404


# checking the log ------------------------------------------------------------------------------
def test_fnd_06_a_clean_log_verifies_and_gives_a_head_to_keep(
    client: TestClient, admin: dict[str, str]
) -> None:
    make_user(client, admin, "x@example.com")

    first = client.get(f"{AUDIT}/verify", headers=admin).json()
    again = client.get(f"{AUDIT}/verify", headers=admin).json()
    make_user(client, admin, "y@example.com")
    later = client.get(f"{AUDIT}/verify", headers=admin).json()

    assert first["ok"] is True
    assert first["problems"] == []
    assert first["checked"] >= 2
    assert first["head"] == again["head"]
    assert later["head"] != first["head"]
    assert later["checked"] > first["checked"]


def test_fnd_06_an_edit_made_behind_the_applications_back_is_found(
    client: TestClient, app: FastAPI, admin: dict[str, str]
) -> None:
    make_user(client, admin, "x@example.com")
    with session_scope(app.state.session_factory) as s:  # someone removes the trigger first
        s.execute(text("DROP TRIGGER audit_log_no_update"))
        s.execute(text("UPDATE audit_log SET actor_email = 'someone@else.test' WHERE seq = 2"))

    result = client.get(f"{AUDIT}/verify", headers=admin).json()

    assert result["ok"] is False
    assert result["problems"] == [{"seq": 2, "kind": "changed"}]


def test_fnd_06_a_row_removed_behind_the_applications_back_is_found(
    client: TestClient, app: FastAPI, admin: dict[str, str]
) -> None:
    make_user(client, admin, "x@example.com")
    make_user(client, admin, "y@example.com")
    with session_scope(app.state.session_factory) as s:
        s.execute(text("DROP TRIGGER audit_log_no_delete"))
        s.execute(text("DELETE FROM audit_log WHERE seq = 2"))

    result = client.get(f"{AUDIT}/verify", headers=admin).json()

    assert result["ok"] is False
    assert {"seq": 3, "kind": "missing_before"} in result["problems"]
