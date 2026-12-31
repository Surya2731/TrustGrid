"""IDN-03: stale and dormant accounts in the inventory API."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.db.repositories import IdentityRepository
from trustgrid.db.session import session_scope
from trustgrid.identity.hygiene import evaluate
from trustgrid.schemas.identity import Identity
from trustgrid.schemas.user import Role

IDENTITIES = "/api/v1/identities"


def ago(n: int) -> datetime:
    return datetime.now(UTC) - timedelta(days=n, minutes=5)


def store(app: FastAPI, *accounts: dict[str, Any]) -> list[str]:
    ids = []
    with session_scope(app.state.session_factory) as session:
        for number, fields in enumerate(accounts):
            identity = Identity(
                source=fields.pop("source", "ad"),
                external_id=fields.pop("external_id", f"user{number}"),
                name=fields.pop("name", f"User {number}"),
                synthetic=False,
                **fields,
            )
            IdentityRepository(session).add(identity)
            ids.append(identity.id)
    return ids


@pytest.fixture
def headers(client: TestClient, app: FastAPI) -> dict[str, str]:
    add_user(app, email="viewer@example.com", role=Role.VIEWER)
    token = client.post(
        "/api/v1/auth/login", json={"email": "viewer@example.com", "password": GOOD_PASSWORD}
    )
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


def get(client: TestClient, headers: dict[str, str], **params: Any) -> Any:
    return client.get(IDENTITIES, params=params, headers=headers)


def test_idn_03_every_identity_carries_its_hygiene(
    client: TestClient, app: FastAPI, headers: dict[str, str]
) -> None:
    store(app, {"name": "Old Hand", "last_login": ago(75)}, {"name": "Fresh", "last_login": ago(2)})
    items = {i["name"]: i for i in get(client, headers).json()["items"]}
    old = items["Old Hand"]["hygiene"]
    assert (old["status"], old["flagged"], old["severity"]) == ("stale", True, "medium")
    assert old["days_inactive"] == 75
    assert "75" in old["reason"]
    assert old["privileged_basis"] is None
    fresh = items["Fresh"]["hygiene"]
    assert (fresh["status"], fresh["flagged"], fresh["severity"]) == ("active", False, None)


def test_idn_03_the_stale_filter_returns_only_flagged_accounts_privileged_first(
    client: TestClient, app: FastAPI, headers: dict[str, str]
) -> None:
    store(
        app,
        {"name": "Zed Medium Old", "external_id": "zed", "last_login": ago(300)},
        {"name": "Amy Medium", "external_id": "amy", "last_login": ago(70)},
        {"name": "Admin Newer", "external_id": "admin", "last_login": ago(65)},
        {"name": "Box Never", "external_id": "box", "account_created": ago(200)},
        {"name": "Active", "external_id": "act", "last_login": ago(1)},
        {"name": "Disabled", "external_id": "dis", "last_login": ago(500), "enabled": False},
        {"name": "Unknown Age", "external_id": "unk"},
        {"name": "Brand New", "external_id": "new", "account_created": ago(3)},
        {"name": "Domain Admin Old", "external_id": "da", "last_login": ago(400),
         "raw_attributes": {"adminCount": 1}},
    )  # fmt: skip
    body = get(client, headers, stale="true").json()
    assert body["total"] == 5
    order = [(i["name"], i["hygiene"]["severity"]) for i in body["items"]]
    assert order == [
        ("Domain Admin Old", "high"),  # privileged first, longest idle first
        ("Admin Newer", "high"),
        ("Zed Medium Old", "medium"),
        ("Box Never", "medium"),
        ("Amy Medium", "medium"),
    ]


def test_idn_03_stale_false_returns_everything_else(
    client: TestClient, app: FastAPI, headers: dict[str, str]
) -> None:
    store(
        app,
        {"name": "Old", "external_id": "o", "last_login": ago(100)},
        {"name": "Active", "external_id": "a", "last_login": ago(1)},
        {"name": "Disabled", "external_id": "d", "last_login": ago(500), "enabled": False},
        {"name": "Unknown", "external_id": "u"},
    )
    body = get(client, headers, stale="false").json()
    assert sorted(i["name"] for i in body["items"]) == ["Active", "Disabled", "Unknown"]
    assert body["total"] == 3
    assert get(client, headers).json()["total"] == 4


def test_idn_03_pages_of_the_stale_list_do_not_repeat_or_skip(
    client: TestClient, app: FastAPI, headers: dict[str, str]
) -> None:
    store(
        app,
        *(
            {"name": f"N{n:02d}", "external_id": f"n{n}", "last_login": ago(70 + n)}
            for n in range(7)
        ),
    )
    seen: list[str] = []
    for page in (1, 2, 3, 4):
        body = get(client, headers, stale="true", page=page, page_size=3).json()
        assert body["total"] == 7
        seen += [i["name"] for i in body["items"]]
    assert seen == [f"N{n:02d}" for n in range(6, -1, -1)]  # longest idle first


def test_idn_03_stale_combines_with_the_other_filters(
    client: TestClient, app: FastAPI, headers: dict[str, str]
) -> None:
    store(
        app,
        {"name": "AD Old", "source": "ad", "external_id": "a1", "identity_class": "human",
         "last_login": ago(90)},
        {"name": "Cloud Old", "source": "aws", "external_id": "c1", "identity_class": "machine",
         "last_login": ago(90)},
    )  # fmt: skip
    assert get(client, headers, stale="true", source="aws").json()["total"] == 1
    assert get(client, headers, stale="true", **{"class": "human"}).json()["total"] == 1
    assert get(client, headers, stale="true", search="nothing").json()["total"] == 0


def test_idn_03_the_detail_view_has_hygiene(
    client: TestClient, app: FastAPI, headers: dict[str, str]
) -> None:
    (identity_id,) = store(app, {"external_id": "root", "account_created": ago(120)})
    detail = client.get(f"{IDENTITIES}/{identity_id}", headers=headers).json()
    assert detail["hygiene"]["status"] == "never_used"
    assert detail["hygiene"]["severity"] == "high"
    assert detail["account_created"] is not None


def test_idn_03_the_limit_comes_from_the_stale_days_setting() -> None:
    app = make_app(stale_days=30)
    store(app, {"name": "Mid", "external_id": "m", "last_login": ago(45)})
    with TestClient(app) as client:
        add_user(app, email="v@example.com", role=Role.VIEWER)
        token = client.post(
            "/api/v1/auth/login", json={"email": "v@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        auth = {"Authorization": f"Bearer {token}"}
        body = get(client, auth, stale="true").json()
        assert body["total"] == 1
        assert "limit 30" in body["items"][0]["hygiene"]["reason"]


def test_idn_03_the_filter_and_the_evaluator_always_agree(
    client: TestClient, app: FastAPI, headers: dict[str, str]
) -> None:
    now = datetime.now(UTC)
    accounts = []
    for n in range(40):
        accounts.append(
            {
                "external_id": f"u{n}",
                "name": f"User {n}",
                "enabled": n % 7 != 0,
                "last_login": None if n % 3 == 0 else now - timedelta(days=n * 3, minutes=n),
                "account_created": None if n % 5 == 0 else now - timedelta(days=n * 4 - 1),
            }
        )
    store(app, *(dict(a) for a in accounts))
    expected = {
        a["external_id"]
        for a in accounts
        if evaluate(
            Identity(source="ad", synthetic=False, **{**a, "external_id": a["external_id"]}),
            now,
            60,
        ).flagged
    }
    body = get(client, headers, stale="true", page_size=200).json()
    assert {i["external_id"] for i in body["items"]} == expected
    assert body["total"] == len(expected)


def test_idn_03_a_bad_stale_value_is_a_validation_error(
    client: TestClient, headers: dict[str, str]
) -> None:
    response = get(client, headers, stale="maybe")
    assert response.status_code == 422
    assert set(response.json()) >= {"code", "message", "request_id"}


def test_idn_03_the_list_needs_a_login(client: TestClient) -> None:
    assert client.get(IDENTITIES, params={"stale": "true"}).status_code == 401


AD_CSV = (
    "SamAccountName,DisplayName,Enabled,LastLogonDate,WhenCreated\n"
    "jdoe,John Doe,True,,20200101000000.0Z\n"
    "newbie,New Person,True,,{recent}\n"
    "busy,Busy Bee,True,{recent_iso},20200101000000.0Z\n"
)


def test_idn_03_an_ad_import_with_creation_dates_finds_never_used_accounts(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app, email="a@example.com", role=Role.ANALYST)
    token = client.post(
        "/api/v1/auth/login", json={"email": "a@example.com", "password": GOOD_PASSWORD}
    ).json()["access_token"]
    auth = {"Authorization": f"Bearer {token}"}
    recent = (datetime.now(UTC) - timedelta(days=3)).strftime("%Y%m%d%H%M%S.0Z")
    recent_iso = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = AD_CSV.format(recent=recent, recent_iso=recent_iso)
    response = client.post(
        "/api/v1/imports",
        params={"import_type": "identities", "source_format": "active_directory"},
        content=body,
        headers={**auth, "Content-Type": "text/csv"},
    )
    assert response.json()["created"] == 3
    items = {i["external_id"]: i for i in get(client, auth).json()["items"]}
    assert items["jdoe"]["hygiene"]["status"] == "never_used"
    assert items["newbie"]["hygiene"]["status"] == "new"
    assert items["busy"]["hygiene"]["status"] == "active"
    assert items["jdoe"]["account_created"].startswith("2020-01-01T00:00:00")
    # importing the same file again changes nothing
    again = client.post(
        "/api/v1/imports",
        params={"import_type": "identities", "source_format": "active_directory"},
        content=body,
        headers={**auth, "Content-Type": "text/csv"},
    ).json()
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 3)
