"""IDN-08: shared and generic accounts through the API."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.db.repositories import EventRepository, IdentityRepository, RoleRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.event import (
    Actor,
    ActorType,
    Event,
    Outcome,
    SourceType,
    Surface,
)
from trustgrid.schemas.identity import Identity, IdentityClass
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.role import RoleGrant
from trustgrid.schemas.user import Role

API = "/api/v1"
IDENTITIES = f"{API}/identities"
SHARED = f"{IDENTITIES}/shared-accounts"
SUMMARY = f"{IDENTITIES}/shared-summary"
NOW = datetime.now(UTC)


def login(client: TestClient, app: FastAPI, role: Role, org: str | None = None) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


def make_identity(
    app: FastAPI,
    external_id: str,
    name: str | None = None,
    *,
    source: str = "okta",
    cls: IdentityClass | None = IdentityClass.HUMAN,
    enabled: bool = True,
    organization: str | None = None,
) -> str:
    identity = Identity(
        source=source,
        external_id=external_id,
        name=name or external_id,
        identity_class=cls,
        enabled=enabled,
        synthetic=False,
    )
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        IdentityRepository(session).add(identity)
    return identity.id


def add_logins(
    app: FastAPI,
    actor: str,
    hosts: int,
    *,
    actor_type: ActorType = ActorType.HUMAN,
    action: str = "login",
    outcome: Outcome = Outcome.SUCCESS,
    start: datetime | None = None,
    spacing: timedelta = timedelta(minutes=20),
    organization: str | None = None,
    device_prefix: str = "dev",
) -> None:
    first = start or NOW - timedelta(days=2)
    events = [
        Event(
            ts=first + i * spacing,
            source_type=SourceType.IDP,
            source_id="idp-01",
            surface=Surface.IDENTITY,
            actor=Actor(id=actor, type=actor_type, name=actor),
            action=action,
            outcome=outcome,
            device_id=f"{device_prefix}-{i}" if hosts else None,
            synthetic=False,
        )
        for i in range(max(hosts, 1))
    ]
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        EventRepository(session).add_many(events)


def items(client: TestClient, headers: dict[str, str], **params: Any) -> list[dict[str, Any]]:
    response = client.get(SHARED, params=params, headers=headers)
    assert response.status_code == 200, response.text
    return list(response.json()["items"])


def rules(rows: list[dict[str, Any]]) -> set[tuple[str, str]]:
    return {(r["external_id"], r["rule"]) for r in rows}


# T01 / T02 / T03 -------------------------------------------------------------------------------
def test_idn_08_the_list_holds_generic_names_and_many_host_accounts(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    for name in ("admin", "shared-ops", "alice", "bob"):
        make_identity(app, name)
    make_identity(app, "build-bot", cls=IdentityClass.MACHINE)
    make_identity(app, "shared-ci", cls=IdentityClass.MACHINE)
    add_logins(app, "bob", 6)
    add_logins(app, "alice", 3)
    add_logins(app, "build-bot", 30, actor_type=ActorType.MACHINE)
    add_logins(app, "shared-ci", 30, actor_type=ActorType.MACHINE)

    found = items(client, analyst)

    assert rules(found) == {
        ("admin", "shared.generic_name"),
        ("shared-ops", "shared.generic_name"),
        ("bob", "shared.many_hosts"),
    }
    bob = next(r for r in found if r["external_id"] == "bob")
    assert (bob["severity"], bob["evidence"]["hosts"], bob["privileged"]) == ("medium", 6, False)
    assert "6 different devices" in bob["reason"]


def test_idn_08_only_successful_interactive_events_with_a_device_count(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    for who in ("failed", "api", "nodevice", "old", "ok"):
        make_identity(app, who)
    add_logins(app, "failed", 8, outcome=Outcome.FAILURE)
    add_logins(app, "api", 8, action="api_call")
    add_logins(app, "nodevice", 0)
    add_logins(app, "old", 8, start=NOW - timedelta(days=60))
    add_logins(app, "ok", 8)

    assert rules(items(client, analyst)) == {("ok", "shared.many_hosts")}


def test_idn_08_hosts_in_different_days_are_not_one_account_on_many_hosts(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    make_identity(app, "traveller")
    add_logins(app, "traveller", 8, spacing=timedelta(hours=30))
    assert items(client, analyst) == []


# severity and privilege --------------------------------------------------------------------------
def test_idn_08_a_privileged_shared_account_is_high_and_a_disabled_one_low(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    root = make_identity(app, "root")
    make_identity(app, "guest", enabled=False)
    with session_scope(app.state.session_factory) as session:
        RoleRepository(session).add_many(
            [RoleGrant(identity_id=root, role="Global Administrator", synthetic=False)]
        )
    found = {r["external_id"]: r for r in items(client, analyst)}
    assert (found["root"]["severity"], found["root"]["privileged"]) == ("high", True)
    assert found["guest"]["severity"] == "low"
    assert [r["external_id"] for r in items(client, analyst, severity="high")] == ["root"]
    assert [r["external_id"] for r in items(client, analyst, privileged=True)] == ["root"]


def test_idn_08_break_glass_accounts_are_expected_to_be_generic() -> None:
    app = make_app(break_glass_accounts="break-glass")
    with TestClient(app, raise_server_exceptions=False) as client:
        who = login(client, app, Role.ANALYST)
        make_identity(app, "break-glass", "admin")
        make_identity(app, "admin2", "admin")
        assert {r["external_id"] for r in items(client, who)} == {"admin2"}


def test_idn_08_settings_change_what_counts() -> None:
    app = make_app(generic_names="lobby", shared_hosts_threshold=3)
    with TestClient(app, raise_server_exceptions=False) as client:
        who = login(client, app, Role.ANALYST)
        make_identity(app, "lobby")
        make_identity(app, "three")
        add_logins(app, "three", 3)
        assert rules(items(client, who)) == {
            ("lobby", "shared.generic_name"),
            ("three", "shared.many_hosts"),
        }


# listing mechanics -------------------------------------------------------------------------------
def test_idn_08_the_list_is_filtered_sorted_and_paged(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    for i in range(7):
        make_identity(app, f"shared-{i}", source="okta" if i % 2 else "ad")
    page = client.get(SHARED, params={"page_size": 3, "page": 2}, headers=analyst).json()
    assert (page["total"], page["page"], page["page_size"], len(page["items"])) == (7, 2, 3, 3)
    names = [
        r["name"]
        for r in client.get(SHARED, params={"page_size": 50}, headers=analyst).json()["items"]
    ]
    assert names == sorted(names, key=str.lower)
    assert {r["source"] for r in items(client, analyst, source="ad")} == {"ad"}
    assert items(client, analyst, rule="shared.many_hosts") == []
    assert client.get(SHARED, params={"rule": "nope"}, headers=analyst).status_code == 422
    assert client.get(SHARED, params={"page_size": 500}, headers=analyst).status_code == 422


# one identity ------------------------------------------------------------------------------------
def test_idn_08_one_identity_reports_its_findings_and_whether_host_data_exists(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    both = make_identity(app, "shared-ops")
    quiet = make_identity(app, "alice")
    add_logins(app, "shared-ops", 6)

    report = client.get(f"{IDENTITIES}/{both}/shared", headers=analyst).json()
    assert report["applicable"] is True
    assert report["flagged"] is True
    assert report["host_data"] is True
    assert [f["rule"] for f in report["findings"]] == ["shared.generic_name", "shared.many_hosts"]

    clear = client.get(f"{IDENTITIES}/{quiet}/shared", headers=analyst).json()
    assert (clear["flagged"], clear["host_data"], clear["findings"]) == (
        False,
        False,
        [],
    )  # unknown


def test_idn_08_a_machine_is_not_applicable(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    machine = make_identity(app, "shared-build", cls=IdentityClass.MACHINE)
    add_logins(app, "shared-build", 30, actor_type=ActorType.MACHINE)
    report = client.get(f"{IDENTITIES}/{machine}/shared", headers=analyst).json()
    assert (report["applicable"], report["flagged"], report["findings"]) == (False, False, [])
    assert client.get(f"{IDENTITIES}/nope/shared", headers=analyst).status_code == 404


def test_idn_08_the_same_login_in_two_sources_is_not_guessed_at(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    first = make_identity(app, "jsmith", source="okta")
    make_identity(app, "jsmith", source="ad")
    add_logins(app, "jsmith", 9)
    assert items(client, analyst) == []  # whose events are they? Not judged.
    report = client.get(f"{IDENTITIES}/{first}/shared", headers=analyst).json()
    assert (report["flagged"], report["host_data"], report["host_data_ambiguous"]) == (
        False,
        False,
        True,
    )


# summary -----------------------------------------------------------------------------------------
def test_idn_08_the_summary_counts_findings_and_says_how_much_host_data_there_is(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    for who in ("admin", "bob", "carol", "dave"):
        make_identity(app, who)
    make_identity(app, "bot", cls=IdentityClass.MACHINE)
    add_logins(app, "bob", 6)
    add_logins(app, "carol", 2)

    body = client.get(SUMMARY, headers=analyst).json()

    assert body["applicable"] == 4
    assert body["flagged"] == 2
    assert body["by_rule"] == {"shared.generic_name": 1, "shared.many_hosts": 1}
    assert body["by_severity"] == {"high": 1, "medium": 1, "low": 0}  # "admin" is privileged
    assert (body["with_host_data"], body["host_data_percent"]) == (2, 50.0)
    assert (body["hosts_threshold"], body["window_hours"], body["lookback_days"]) == (5, 24, 30)
    assert client.get(SUMMARY, params={"source": "nope"}, headers=analyst).json()["applicable"] == 0


def test_idn_08_an_empty_estate_gives_a_zero_summary(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = client.get(SUMMARY, headers=analyst).json()
    assert (body["applicable"], body["flagged"], body["with_host_data"]) == (0, 0, 0)
    assert body["host_data_percent"] is None


# organizations and roles -------------------------------------------------------------------------
def test_idn_08_a_customer_sees_only_their_own_organizations_findings(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    other = "org-b"
    from trustgrid.db.models import OrganizationRecord

    with session_scope(app.state.session_factory) as session:
        session.add(
            OrganizationRecord(id=other, name="B", active=True, created_at=NOW, updated_at=NOW)
        )
    make_identity(app, "admin", organization=DEFAULT_ORGANIZATION_ID)
    make_identity(app, "guest", organization=other)
    make_identity(app, "mine")
    make_identity(app, "theirs", organization=other)
    add_logins(app, "mine", 6, organization=DEFAULT_ORGANIZATION_ID)
    add_logins(app, "theirs", 9, organization=other)
    customer = login(client, app, Role.CUSTOMER, DEFAULT_ORGANIZATION_ID)

    assert {r["external_id"] for r in items(client, customer)} == {"admin", "mine"}
    assert {r["external_id"] for r in items(client, analyst)} == {
        "admin",
        "guest",
        "mine",
        "theirs",
    }
    summary = client.get(SUMMARY, headers=customer).json()
    assert summary["applicable"] == 2
    theirs = client.get(IDENTITIES, params={"search": "theirs"}, headers=analyst).json()["items"][
        0
    ]["id"]
    assert client.get(f"{IDENTITIES}/{theirs}/shared", headers=customer).status_code == 404


def test_idn_08_every_staff_role_reads_and_nobody_signed_out_does(
    client: TestClient, app: FastAPI
) -> None:
    for path in (SHARED, SUMMARY, f"{IDENTITIES}/x/shared"):
        assert client.get(path).status_code == 401
    for role in (Role.VIEWER, Role.ANALYST, Role.AUDITOR, Role.ADMIN):
        headers = login(client, app, role)
        assert client.get(SHARED, headers=headers).status_code == 200


def test_idn_08_the_same_login_in_two_organizations_is_two_accounts(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    from trustgrid.db.models import OrganizationRecord

    other = "org-c"
    with session_scope(app.state.session_factory) as session:
        session.add(
            OrganizationRecord(id=other, name="C", active=True, created_at=NOW, updated_at=NOW)
        )
    for org in (DEFAULT_ORGANIZATION_ID, other):
        make_identity(app, "maya", "Maya Patel", organization=org)
        add_logins(app, "maya", 6, organization=org)
    found = [r for r in items(client, analyst) if r["rule"] == "shared.many_hosts"]
    assert len(found) == 2  # staff see both, and neither is held back as ambiguous
    assert {r["evidence"]["hosts"] for r in found} == {6}
