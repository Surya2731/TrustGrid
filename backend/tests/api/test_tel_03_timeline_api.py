"""TEL-03: the entity timeline, through the API."""

import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.db.repositories import EventRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.event import Actor, ActorType, Event, Outcome, SourceType, Surface
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"
TIMELINE = f"{API}/timeline"
BASE = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)

CSV = (
    "source,external_id,name,email,identity_class,enabled\n"
    "ad,adiaz,Ana Diaz,ana.diaz@x.test,human,true\n"
    "idp,ana.diaz@x.test,Ana M. Diaz,ana.diaz@x.test,human,true\n"
    "ad,bkhan,Bilal Khan,bilal.khan@x.test,human,true\n"
    "idp,b.khan-okta,Bilal Khan,bilal.khan@x.test,human,true\n"
    "ad,ops,Operations Desk,,human,true\n"
    "cloud,ops,Cloud Ops Rota,,human,true\n"
    "ad,zed,Zed Park,zed@x.test,human,true\n"
)


def login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    organization = DEFAULT_ORGANIZATION_ID if role is Role.CUSTOMER else None
    add_user(app, email=email, role=role, organization_id=organization)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    headers = login(client, app, Role.ANALYST)
    response = client.post(
        f"{API}/imports",
        params={"import_type": "identities"},
        content=CSV,
        headers={**headers, "Content-Type": "text/csv"},
    )
    assert response.status_code < 300, response.text
    return headers


def event(
    actor: str,
    minutes: float = 0,
    *,
    source: SourceType = SourceType.IDP,
    source_id: str = "okta-1",
    action: str = "login",
    event_id: str | None = None,
    ip: str | None = None,
    device: str | None = None,
    name: str | None = None,
) -> Event:
    fields: dict[str, Any] = {"id": event_id} if event_id else {}
    return Event(
        ts=BASE + timedelta(minutes=minutes),
        source_type=source,
        source_id=source_id,
        surface=Surface.IDENTITY,
        actor=Actor(id=actor, type=ActorType.HUMAN, name=name or actor),
        action=action,
        outcome=Outcome.SUCCESS,
        src_ip=ip,
        device_id=device,
        synthetic=False,
        **fields,
    )


def store(app: FastAPI, events: list[Event], organization: str | None = None) -> None:
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        EventRepository(session).add_many(events)


def identity_id(client: TestClient, headers: dict[str, str], external_id: str, source: str) -> str:
    items = client.get(f"{API}/identities", headers=headers, params={"page_size": 100}).json()
    return next(
        i["id"] for i in items["items"] if i["external_id"] == external_id and i["source"] == source
    )


def get(client: TestClient, headers: dict[str, str], **params: Any) -> dict[str, Any]:
    response = client.get(TIMELINE, headers=headers, params=params)
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


# T01 -----------------------------------------------------------------------------------------
def test_tel_03_t01_events_stored_out_of_order_come_back_oldest_first(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    store(app, [event("adiaz", m, event_id=f"e{m}") for m in (50, 10, 40, 0, 30, 20)])

    body = get(client, analyst, entity="adiaz", entity_type="user")

    assert [e["id"] for e in body["items"]] == ["e0", "e10", "e20", "e30", "e40", "e50"]
    newest = get(client, analyst, entity="adiaz", entity_type="user", order="desc")
    assert [e["id"] for e in newest["items"]] == ["e50", "e40", "e30", "e20", "e10", "e0"]


def test_tel_03_events_at_the_same_second_keep_a_stable_order_across_pages(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    store(app, [event("adiaz", 0, event_id=f"same-{n:02d}") for n in range(25)])

    seen: list[str] = []
    for page in (1, 2, 3):
        seen += [
            e["id"] for e in get(client, analyst, entity="adiaz", page=page, page_size=10)["items"]
        ]

    assert seen == [f"same-{n:02d}" for n in range(25)]  # none repeated, none skipped


# T02 -----------------------------------------------------------------------------------------
def test_tel_03_t02_idp_and_cloud_events_for_one_user_are_one_timeline_with_source_tags(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    store(
        app,
        [
            event("ana.diaz@x.test", 0, source_id="okta-1"),
            event(
                "ana.diaz@x.test",
                5,
                source=SourceType.CLOUD_AUDIT,
                source_id="aws",
                action="get_object",
            ),
            event(
                "ana.diaz@x.test",
                9,
                source=SourceType.SAAS_AUDIT,
                source_id="github",
                action="clone",
            ),
            event("someone.else@x.test", 3),
        ],
    )

    body = get(client, analyst, entity="ana.diaz@x.test")

    assert [(e["source_type"], e["source_id"], e["action"]) for e in body["items"]] == [
        ("idp", "okta-1", "login"),
        ("cloud_audit", "aws", "get_object"),
        ("saas_audit", "github", "clone"),
    ]
    assert body["total"] == 3
    assert body["by_source"] == {"idp": 1, "cloud_audit": 1, "saas_audit": 1}
    only_cloud = get(client, analyst, entity="ana.diaz@x.test", sources="cloud_audit")
    assert [e["action"] for e in only_cloud["items"]] == ["get_object"]
    assert only_cloud["total"] == 1
    assert only_cloud["by_source"]["idp"] == 1


# T03 -----------------------------------------------------------------------------------------
def test_tel_03_t03_one_person_under_different_usernames_is_one_timeline(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    store(
        app,
        [
            event(
                "bkhan", 0, source=SourceType.ENDPOINT, source_id="sysmon", action="process_create"
            ),
            event("b.khan-okta", 10, source_id="okta-1"),
            event(
                "B.Khan-Okta", 20, source_id="okta-1", action="logout"
            ),  # the same login, other case
            event("bilal.khan@x.test", 30, source=SourceType.CLOUD_AUDIT, source_id="aws"),
            event("adiaz", 15),
        ],
    )
    ad = identity_id(client, analyst, "bkhan", "ad")

    both = get(client, analyst, entity=ad)

    assert both["entity_type"] == "identity"
    assert both["identity_id"] == ad
    assert [e["source_id"] for e in both["items"]] == ["sysmon", "okta-1", "okta-1", "aws"]
    assert {(a["source"], a["login"], a["via"]) for a in both["aliases"]} == {
        ("ad", "bkhan", "self"),
        ("idp", "b.khan-okta", "link"),
    }
    assert both["excluded_logins"] == []
    alone = get(client, analyst, entity=ad, aliases="false")
    # Alone, only bkhan is his: the email is on both accounts, so it cannot be told apart.
    assert [e["source_id"] for e in alone["items"]] == ["sysmon"]
    assert alone["excluded_logins"] == ["bilal.khan@x.test"]
    other_end = get(client, analyst, entity=identity_id(client, analyst, "b.khan-okta", "idp"))
    assert other_end["total"] == both["total"]  # the same person from either account


def test_tel_03_a_login_someone_else_also_holds_is_left_out_and_reported(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    client.post(
        f"{API}/identities/correlation-decisions",
        json={
            "identity_id": identity_id(client, analyst, "ops", "ad"),
            "others": [identity_id(client, analyst, "ops", "cloud")],
            "decision": "unlinked",
        },
        headers=analyst,
    )
    store(app, [event("ops", 0), event("ops", 5), event("zed", 7)])

    body = get(client, analyst, entity=identity_id(client, analyst, "ops", "ad"))

    assert body["excluded_logins"] == ["ops"]
    assert body["items"] == []
    assert body["total"] == 0


# entity kinds --------------------------------------------------------------------------------
def test_tel_03_a_device_an_address_and_a_login_can_be_looked_up_without_saying_which(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    store(
        app,
        [
            event("adiaz", 0, ip="203.0.113.7", device="WS-ANA"),
            event("bkhan", 5, ip="203.0.113.7", device="WS-BILAL"),
            event(
                "zed", 9, ip="198.51.100.2", device="ws-ana"
            ),  # device ids are not case-sensitive
        ],
    )

    by_ip = get(client, analyst, entity="203.0.113.7")
    by_device = get(client, analyst, entity="WS-ANA")
    by_login = get(client, analyst, entity="zed")  # one identity holds it: resolved to it
    by_unknown_login = get(client, analyst, entity="ADIAZ")

    assert by_ip["entity_type"] == "ip"
    assert [e["actor_id"] for e in by_ip["items"]] == [
        "adiaz",
        "bkhan",
    ]
    assert by_device["entity_type"] == "device"
    assert by_device["total"] == 2
    assert by_login["entity_type"] == "identity"
    assert by_login["label"] == "Zed Park"
    assert by_unknown_login["entity_type"] == "identity"  # adiaz is Ana's AD login


def test_tel_03_a_login_no_identity_holds_is_a_user_timeline(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    store(app, [event("contractor-77", 0), event("contractor-77", 3)])

    body = get(client, analyst, entity="Contractor-77")

    assert body["entity_type"] == "user"
    assert body["total"] == 2
    assert body["aliases"] == []


def test_tel_03_nothing_known_is_not_found_and_bad_input_is_refused(
    client: TestClient, analyst: dict[str, str]
) -> None:
    assert client.get(TIMELINE, headers=analyst, params={"entity": "ghost"}).status_code == 404
    unknown = client.get(
        TIMELINE, headers=analyst, params={"entity": "nope", "entity_type": "identity"}
    )
    assert unknown.status_code == 404
    refused = [
        {"entity": "x", "entity_type": "banana"},
        {"entity": ""},
        {"entity": "x", "page": 0},
        {"entity": "x", "page_size": 501},
        {"entity": "x", "order": "sideways"},
        {
            "entity": "x",
            "entity_type": "user",
            "from": "2026-12-02T00:00:00Z",
            "to": "2026-12-01T00:00:00Z",
        },
    ]
    assert [client.get(TIMELINE, headers=analyst, params=p).status_code for p in refused] == [
        422
    ] * 6
    assert get(client, analyst, entity="203.0.113.99")["items"] == []  # an unseen address: empty


def test_tel_03_an_entity_with_no_events_in_the_period_is_an_empty_page_not_an_error(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    store(app, [event("adiaz", 0)])

    body = get(client, analyst, entity="adiaz", to="2026-11-01T00:00:00Z")

    assert body["items"] == []
    assert body["total"] == 0
    assert body["by_source"] == {}


# T04 -----------------------------------------------------------------------------------------
def test_tel_03_t04_ten_thousand_events_are_paged_and_filtered(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    kinds = (SourceType.IDP, SourceType.CLOUD_AUDIT, SourceType.ENDPOINT, SourceType.SAAS_AUDIT)
    store(
        app,
        [
            event(
                "adiaz", n / 4, source=kinds[n % 4], event_id=f"ev-{n:05d}", source_id=f"s{n % 4}"
            )
            for n in range(10_000)
        ]
        + [event("bkhan", n, event_id=f"other-{n}") for n in range(500)],
    )
    identity = identity_id(client, analyst, "adiaz", "ad")

    started = time.perf_counter()
    first = get(client, analyst, entity=identity, page_size=500)
    elapsed = time.perf_counter() - started
    assert first["total"] == 10_000
    assert len(first["items"]) == 500
    assert elapsed < 5
    ids: list[str] = []
    for page in range(1, 21):
        ids += [
            e["id"]
            for e in get(client, analyst, entity=identity, page=page, page_size=500)["items"]
        ]
    assert ids == [f"ev-{n:05d}" for n in range(10_000)]  # every event once, in order
    assert get(client, analyst, entity=identity, page=21, page_size=500)["items"] == []

    cloud = get(client, analyst, entity=identity, sources="cloud_audit", page_size=500)
    assert cloud["total"] == 2_500
    assert {e["source_type"] for e in cloud["items"]} == {"cloud_audit"}
    both = get(client, analyst, entity=identity, sources=["idp", "endpoint"])
    assert both["total"] == 5_000
    assert both["by_source"]["saas_audit"] == 2_500
    window = get(
        client,
        analyst,
        entity=identity,
        **{"from": "2026-12-01T09:00:00Z", "to": "2026-12-01T09:59:59Z"},
    )
    assert window["total"] == 240
    assert window["items"][0]["id"] == "ev-00240"


# roles and organizations -----------------------------------------------------------------------
@pytest.mark.parametrize("role", [Role.ADMIN, Role.ANALYST, Role.VIEWER, Role.AUDITOR])
def test_tel_03_staff_roles_can_read_a_timeline(
    client: TestClient, app: FastAPI, role: Role
) -> None:
    headers = login(client, app, role)

    assert (
        client.get(TIMELINE, headers=headers, params={"entity": "203.0.113.1"}).status_code == 200
    )


def test_tel_03_a_customer_and_an_anonymous_caller_cannot_read_one(
    client: TestClient, app: FastAPI
) -> None:
    assert client.get(TIMELINE, params={"entity": "x"}).status_code == 401
    customer = login(client, app, Role.CUSTOMER)
    assert client.get(TIMELINE, headers=customer, params={"entity": "x"}).status_code == 403


def test_tel_03_another_organizations_events_are_never_in_the_timeline(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    from trustgrid.db.models import OrganizationRecord

    with session_scope(app.state.session_factory) as session:
        session.add(
            OrganizationRecord(
                id="org-b", name="Org B", active=True,
                created_at=datetime.now(UTC), updated_at=datetime.now(UTC),
            )
        )  # fmt: skip
    store(app, [event("adiaz", 0, event_id="mine")], DEFAULT_ORGANIZATION_ID)
    store(app, [event("adiaz", 1, event_id="theirs")], "org-b")

    mine = client.get(
        TIMELINE,
        headers={**analyst, "X-Organization": DEFAULT_ORGANIZATION_ID},
        params={"entity": "adiaz", "entity_type": "user"},
    ).json()
    theirs = client.get(
        TIMELINE,
        headers={**analyst, "X-Organization": "org-b"},
        params={"entity": "adiaz", "entity_type": "user"},
    ).json()

    assert [e["id"] for e in mine["items"]] == ["mine"]
    assert [e["id"] for e in theirs["items"]] == ["theirs"]
