"""TEL-05: the lists that are worked out from what an organization imported."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from incident_helpers import API, sign_in
from trustgrid.db.reference_repository import ReferenceRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import current_organization, scope_session
from trustgrid.detect.lists import INVENTORY_LISTS
from trustgrid.detect.reference import reference_lists
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

IDENTITIES = """source,external_id,name,enabled
aws,root-admin,Root Admin,true
aws,deploy-admin,Deploy Admin,true
aws,bob,Bob Jones,true
"""


def ago(days: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def credentials() -> str:
    rows = [
        ("root-admin", "AKIAOLD1", "access_key", 200), ("root-admin", "AKIANEW1", "access_key", 5),
        ("deploy-admin", "AKIAOLD2", "access_key", 120), ("bob", "AKIAOLD3", "access_key", 200),
    ]  # fmt: skip
    head = "source,external_id,credential_id,type,issued_at,last_used,active\n"
    return head + "".join(
        f"aws,{who},{key},{kind},{ago(days)},{ago(1)},true\n" for who, key, kind, days in rows
    )


def integrations() -> str:
    head = "source,external_id,vendor,name,kind,owner,granted_by,last_used,scopes\n"
    return (
        head
        + f"crm,old-mailer,Mailer,Old Mailer,oauth_app,,,{ago(200)},openid\n"
        + f"crm,crm-sync,Sync,CRM Sync,oauth_app,,,{ago(1)},openid\n"
    )


def upload(client: TestClient, headers: dict[str, str], kind: str, body: str) -> None:
    answer = client.post(
        f"{API}/imports",
        params={"import_type": kind},
        content=body,
        headers={**headers, "Content-Type": "text/csv"},
    )
    assert answer.status_code < 300, answer.text


def lists_of(app: FastAPI, organization: str) -> dict[str, Any]:
    with session_scope(app.state.session_factory) as session:
        lists = reference_lists(session, app.state.settings, organization, datetime.now(UTC))
        found = {name: lists.entries(name) for name in INVENTORY_LISTS}
        assert current_organization(session) is None  # as it was before
    return {n: None if v is None else {e.value for e in v} for n, v in found.items()}


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return sign_in(client, app, Role.ADMIN)


def test_tel_05_nothing_imported_means_not_known(app: FastAPI, client: TestClient) -> None:
    assert lists_of(app, DEFAULT) == dict.fromkeys(INVENTORY_LISTS)


def test_tel_05_the_lists_come_from_the_imports(
    app: FastAPI, client: TestClient, admin: dict[str, str]
) -> None:
    upload(client, admin, "identities", IDENTITIES)
    upload(client, admin, "credentials", credentials())
    upload(client, admin, "integrations", integrations())

    found = lists_of(app, DEFAULT)

    assert found["admin_accounts"] == {"root-admin", "deploy-admin"}
    assert found["old_privileged_keys"] == {"AKIAOLD1", "AKIAOLD2"}  # bob is no administrator
    assert found["old_key_accounts"] == {"deploy-admin"}  # root-admin also has a new key
    assert found["dormant_integrations"] == {"old-mailer", "Old Mailer"}
    assert found["known_integrations"] == {"old-mailer", "Old Mailer", "crm-sync", "CRM Sync"}
    assert found["infrastructure_assets"] is None


def test_tel_05_one_organizations_inventory_and_entries_stay_its_own(
    app: FastAPI, client: TestClient, admin: dict[str, str]
) -> None:
    made = client.post(f"{API}/organizations", headers=admin, json={"name": "Other"})
    other = made.json()["id"]
    upload(client, {**admin, "X-Organization": DEFAULT}, "identities", IDENTITIES)
    with session_scope(app.state.session_factory) as session:
        scope_session(session, other)
        ReferenceRepository(session).add("breached_accounts", "ann")
        session.commit()

    assert lists_of(app, DEFAULT)["admin_accounts"] == {"root-admin", "deploy-admin"}
    assert lists_of(app, other)["admin_accounts"] is None
    with session_scope(app.state.session_factory) as session:
        now = datetime.now(UTC)
        kept = {
            organization: reference_lists(session, app.state.settings, organization, now)
            for organization in (DEFAULT, other)
        }
        assert kept[DEFAULT].entries("breached_accounts") == []
        assert [e.value for e in kept[other].entries("breached_accounts") or []] == ["ann"]
