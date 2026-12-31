"""The lists that the rules compare against: who may change them, what is refused, and that one
organization's approvals never count for another."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from incident_helpers import API, event, sign_in, store
from trustgrid.db.reference_repository import ReferenceRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.detect.lists import LISTS
from trustgrid.schemas.event import SourceType, Surface, Target
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

URL = f"{API}/reference-lists"


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return sign_in(client, app, Role.ADMIN)


def add(client: TestClient, headers: dict[str, str], name: str, value: str, **more: Any) -> Any:
    return client.post(f"{URL}/{name}/entries", headers=headers, json={"value": value, **more})


def entries(client: TestClient, headers: dict[str, str], name: str) -> list[dict[str, Any]]:
    items = client.get(URL, headers=headers).json()["items"]
    return next(i["entries"] for i in items if i["name"] == name)


def test_tel_10_the_lists_say_what_they_are_for(client: TestClient, admin: dict[str, str]) -> None:
    items = client.get(URL, headers=admin).json()["items"]

    assert [i["name"] for i in items] == list(LISTS)
    assert all(i["label"] and "DR-" in i["description"] and i["entries"] == [] for i in items)
    built_in = {i["name"]: i["built_in"] for i in items}
    assert "registry.npmjs.org" in built_in["approved_registries"]
    assert "download.microsoft.com" in built_in["trusted_domains"]
    assert built_in["breached_accounts"] == []


def test_tel_10_an_entry_is_added_shown_and_removed_with_an_audit_trail(
    client: TestClient, admin: dict[str, str]
) -> None:
    added = add(
        client, admin, "maintenance_windows", "  CORP\\Svc-Backup ", scope="BK-01",
        starts_at="2026-12-01T22:00:00+01:00", ends_at="2026-12-02T02:00:00Z", note="Rotation\n1",
    )  # fmt: skip
    assert added.status_code == 201, added.text
    entry = added.json()
    assert (entry["value"], entry["scope"]) == ("corp\\svc-backup", "bk-01")
    assert entry["starts_at"].startswith("2026-12-01T21:00:00")
    assert (entry["note"], entry["created_by"]) == ("Rotation 1", "admin@example.com")
    assert (entry["organization_id"], entry["synthetic"]) == (DEFAULT, False)
    assert entries(client, admin, "maintenance_windows") == [entry]

    url = f"{URL}/maintenance_windows/entries/{entry['id']}"
    wrong_list = f"{URL}/approved_changes/entries/{entry['id']}"
    assert client.delete(wrong_list, headers=admin).status_code == 404
    assert client.delete(url, headers=admin).status_code == 204
    assert client.delete(url, headers=admin).status_code == 404
    assert entries(client, admin, "maintenance_windows") == []

    rows = client.get(f"{API}/audit", headers=admin).json()["items"]
    log = {r["action"]: r for r in rows if r["action"].startswith("reference_list.")}
    assert set(log) == {"reference_list.entry_added", "reference_list.entry_removed"}
    after = log["reference_list.entry_added"]["after"]
    assert after == log["reference_list.entry_removed"]["before"]
    assert (after["list"], after["value"]) == ("maintenance_windows", "corp\\svc-backup")


def test_tel_10_the_same_entry_twice_is_a_conflict(
    client: TestClient, admin: dict[str, str]
) -> None:
    assert add(client, admin, "approved_remote_tools", "TeamViewer").json()["value"] == "teamviewer"
    assert add(client, admin, "approved_remote_tools", "TEAMVIEWER 15").status_code == 409
    # The same tool on one device, or for a while, says something else.
    assert add(client, admin, "approved_remote_tools", "teamviewer", scope="a").status_code == 201
    assert add(client, admin, "approved_remote_tools", "teamviewer", scope="A").status_code == 409
    until = {"ends_at": "2027-01-01T00:00:00Z"}
    assert add(client, admin, "approved_remote_tools", "teamviewer", **until).status_code == 201
    assert add(client, admin, "approved_remote_tools", "teamviewer", **until).status_code == 409
    assert add(client, admin, "approved_registries", "PyPI.org").status_code == 409  # built in


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("approved_changes", {"value": ""}),
        ("approved_changes", {"value": "   "}),
        ("approved_changes", {"value": "a" * 256}),
        ("approved_changes", {"value": "a\u202eb"}),
        ("approved_changes", {"value": "a*b"}),
        ("approved_changes", {"value": "*"}),
        ("approved_changes", {"value": "ann", "scope": " "}),
        ("approved_changes", {"value": "ann", "starts_at": "soon"}),
        ("approved_changes", {"value": "ann", "ends_at": "0001-01-01T00:00:00+14:00"}),
        ("approved_changes",
         {"value": "ann", "starts_at": "2026-12-02T00:00:00Z", "ends_at": "2026-12-01T00:00:00Z"}),
        ("approved_changes",
         {"value": "ann", "starts_at": "2026-12-01T00:00:00Z", "ends_at": "2026-12-01T00:00:00Z"}),
        ("trusted_domains", {"value": "vendor.*"}),  # would let vendor.attacker.example in
        ("trusted_domains", {"value": "two words"}),
        ("approved_registries", {"value": "https://"}),
        ("no_such_list", {"value": "ann"}),
        ("admin_accounts", {"value": "ann"}),  # worked out from the inventory, not kept by people
    ],
)  # fmt: skip
def test_tel_10_a_value_that_cannot_work_is_refused(
    client: TestClient, admin: dict[str, str], name: str, body: dict[str, Any]
) -> None:
    answer = client.post(f"{URL}/{name}/entries", headers=admin, json=body)

    assert answer.status_code == 422, answer.text
    assert all(i["entries"] == [] for i in client.get(URL, headers=admin).json()["items"])


def test_tel_10_a_domain_is_stored_without_its_address(
    client: TestClient, admin: dict[str, str]
) -> None:
    added = add(client, admin, "trusted_domains", "https://Files.Corp.example:8443/up?x=1")

    assert added.json()["value"] == "files.corp.example"


@pytest.mark.parametrize(
    ("role", "read", "write"),
    [
        (Role.ADMIN, 200, 201), (Role.ANALYST, 200, 201), (Role.VIEWER, 200, 403),
        (Role.AUDITOR, 200, 403), (Role.CUSTOMER, 403, 403),
    ],
)  # fmt: skip
def test_tel_10_who_may_read_and_change_the_lists(
    client: TestClient, app: FastAPI, role: Role, read: int, write: int
) -> None:
    headers = sign_in(client, app, role, DEFAULT if role is Role.CUSTOMER else None)

    assert client.get(URL, headers=headers).status_code == read
    assert add(client, headers, "approved_changes", "ann").status_code == write
    if write == 403:
        gone = client.delete(f"{URL}/approved_changes/entries/x", headers=headers)
        assert gone.status_code == 403


def test_tel_10_nobody_reads_or_changes_them_without_signing_in(client: TestClient) -> None:
    assert client.get(URL).status_code == 401
    assert add(client, {}, "approved_changes", "ann").status_code == 401
    assert client.delete(f"{URL}/approved_changes/entries/x").status_code == 401


def test_tel_10_an_organization_sees_and_removes_only_its_own_entries(
    client: TestClient, app: FastAPI, admin: dict[str, str]
) -> None:
    made = client.post(f"{API}/organizations", headers=admin, json={"name": "Other"})
    other = made.json()["id"]
    mine, theirs = {**admin, "X-Organization": DEFAULT}, {**admin, "X-Organization": other}

    assert add(client, admin, "approved_changes", "ann").status_code == 422  # whose?
    first = add(client, mine, "approved_changes", "ann").json()
    assert add(client, theirs, "approved_changes", "ann").status_code == 201  # no duplicate there

    assert [e["organization_id"] for e in entries(client, theirs, "approved_changes")] == [other]
    url = f"{URL}/approved_changes/entries/{first['id']}"
    assert client.delete(url, headers=theirs).status_code == 404
    assert entries(client, mine, "approved_changes") == [first]
    with session_scope(app.state.session_factory) as session:
        scope_session(session, other)
        (row,) = ReferenceRepository(session).entries("approved_changes")
        assert row.organization_id == other
        assert row.created_at <= datetime.now(UTC)


def test_tel_10_an_approval_silences_only_the_alerts_of_its_own_organization(
    client: TestClient, app: FastAPI, admin: dict[str, str]
) -> None:
    made = client.post(f"{API}/organizations", headers=admin, json={"name": "Other"})
    other = made.json()["id"]
    now = datetime.now(UTC) - timedelta(hours=1)
    for organization, device in ((DEFAULT, "ws-1"), (other, "ws-2")):
        installed = event(
            now, "corp\\ann", "software_installed", source_type=SourceType.ENDPOINT,
            surface=Surface.ENDPOINT, device_id=device,
            target=Target(type="software", id="AnyDesk 8"),
        )  # fmt: skip
        store(app, [installed], organization)

    def alerted(headers: dict[str, str]) -> list[tuple[str, str]]:
        answer = client.get(f"{API}/rules/DR-018/alerts", headers=headers)
        assert answer.status_code == 200, answer.text
        return sorted((a["organization_id"], a["entity"]) for a in answer.json()["alerts"])

    everybody = sorted([(DEFAULT, "ws-1"), (other, "ws-2")])
    assert alerted(admin) == everybody

    mine, theirs = {**admin, "X-Organization": DEFAULT}, {**admin, "X-Organization": other}
    assert add(client, theirs, "approved_remote_tools", "AnyDesk").status_code == 201

    assert alerted(admin) == [(DEFAULT, "ws-1")]  # staff looking at all organizations at once
    assert alerted(mine) == [(DEFAULT, "ws-1")]
    assert alerted(theirs) == []
