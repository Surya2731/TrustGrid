"""DR-029 looks at whole incidents, so it is not a rule file. It is still a rule people can see and
switch off like any other (TEL-08)."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.schemas.user import Role

RULES = "/api/v1/rules"


def _login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    body = client.post("/api/v1/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {body.json()['access_token']}"}


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return _login(client, app, Role.ADMIN)


@pytest.fixture
def viewer(client: TestClient, app: FastAPI) -> dict[str, str]:
    return _login(client, app, Role.VIEWER)


def _row(client: TestClient, headers: dict[str, str]) -> dict[str, object]:
    items = client.get(RULES, headers=headers).json()["items"]
    found = [r for r in items if r["id"] == "DR-029"]
    assert len(found) == 1
    return found[0]


def test_tel_08_the_composite_rule_is_in_the_list(client: TestClient, viewer: dict[str, str]):
    row = _row(client, viewer)
    assert (row["type"], row["severity"], row["enabled"]) == ("composite", "critical", True)
    assert (row["params"], row["tuned"], row["problem"]) == ({}, False, None)


def test_tel_08_it_can_be_switched_off_and_reset(client: TestClient, admin: dict[str, str]):
    off = client.patch(f"{RULES}/DR-029", headers=admin, json={"enabled": False})
    assert (off.status_code, off.json()["enabled"]) == (200, False)
    row = _row(client, admin)
    assert (row["enabled"], row["tuned"]) == (False, True)
    entry = client.get("/api/v1/audit", headers=admin, params={"action": "rule.updated"}).json()
    assert entry["items"][0]["target_id"] == "DR-029"
    assert entry["items"][0]["after"]["enabled"] is False
    reset = client.patch(f"{RULES}/DR-029", headers=admin, json={"reset": True})
    assert (reset.json()["enabled"], reset.json()["tuned"]) == (True, False)


def test_tel_08_it_has_nothing_to_tune_and_reads_no_events(
    client: TestClient,
    admin: dict[str, str],
):
    tuned = client.patch(f"{RULES}/DR-029", headers=admin, json={"params": {"window": "3h"}})
    assert tuned.status_code == 422
    alerts = client.get(f"{RULES}/DR-029/alerts", headers=admin)
    assert alerts.status_code == 422
    assert "incident" in alerts.json()["message"].lower()


@pytest.mark.parametrize("body", [{"enabled": False}, {"reset": True}])
def test_tel_08_only_an_administrator_may_switch_it(
    client: TestClient,
    viewer: dict[str, str],
    body: dict[str, bool],
):
    assert client.patch(f"{RULES}/DR-029", headers=viewer, json=body).status_code == 403
