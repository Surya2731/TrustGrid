"""TEL-12, TEL-15, TEL-16, TEL-17 over HTTP: packs, collectors, runs, files and source health."""

import io
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.collect.http import HttpRequest, HttpResponse
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import CollectorRecord
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role

API = "/api/v1"
COLLECTORS = f"{API}/collectors"
PACKS = f"{API}/collector-packs"
HEALTH = f"{API}/sources/health"
SECRET = "00abc-very-secret-token"  # noqa: S105
LIVE = {
    "pack_id": "okta",
    "name": "Okta live",
    "source_id": "okta-live",
    "transport": "api",
    "settings": {"domain": "acme.okta.com"},
    "credential": SECRET,
}
FILES = {"pack_id": "okta", "name": "Okta files", "source_id": "okta-files"}
EVENT = {
    "uuid": "u1",
    "published": "2026-12-20T10:00:00Z",
    "eventType": "user.session.start",
    "actor": {"id": "00u1", "alternateId": "ann@example.test", "type": "User"},
    "outcome": {"result": "SUCCESS"},
}


@pytest.fixture
def app(tmp_path: Path) -> FastAPI:
    return make_app(data_dir=tmp_path, allow_external_calls=True)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as running:
        yield running


def login(client: TestClient, app: FastAPI, role: Role, org: str | None = None) -> dict[str, str]:
    email = f"{role.value}-{org or 'staff'}@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    got = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {got.json()['access_token']}"}


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ADMIN)


@pytest.fixture
def orgs(client: TestClient, admin: dict[str, str]) -> dict[str, str]:
    return {
        n: client.post(f"{API}/organizations", json={"name": n}, headers=admin).json()["id"]
        for n in ("A", "B")
    }


@pytest.fixture
def boss(client: TestClient, app: FastAPI, orgs: dict[str, str]) -> dict[str, str]:
    return login(client, app, Role.ENTERPRISE, orgs["A"])


def create(client: TestClient, headers: dict[str, str], body: dict[str, Any], **more: Any) -> Any:
    return client.post(COLLECTORS, json={**body, **more}, headers=headers)


def upload(client: TestClient, headers: dict[str, str], collector: str, *events: object) -> Any:
    return client.post(
        f"{COLLECTORS}/{collector}/files",
        params={"filename": "log.json"},
        content=json.dumps(events),
        headers=headers,
    )


def test_tel_16_the_packs_say_what_they_need(client: TestClient, boss: dict[str, str]) -> None:
    body = client.get(PACKS, headers=boss).json()
    assert body["outbound_calls"] is True
    assert len(body["items"]) == 10
    okta = next(p for p in body["items"] if p["id"] == "okta")
    assert okta["transports"] == ["folder", "api"]
    assert okta["api"]["scopes"] == ["okta.logs.read"]
    assert [s["name"] for s in okta["api"]["settings"]] == ["domain"]
    detail = client.get(f"{PACKS}/okta", headers=boss).json()
    assert detail["sample_events"][0]["actor"]
    assert client.get(f"{PACKS}/nope", headers=boss).status_code == 404


def test_tel_17_an_enterprise_admin_connects_a_collector_and_hands_it_a_file(
    client: TestClient, boss: dict[str, str]
) -> None:
    made = create(client, boss, FILES)
    assert made.status_code == 201, made.text
    body = made.json()
    assert (body["health"]["status"], body["interval_minutes"]) == ("waiting", 15)
    run = upload(client, boss, body["id"], EVENT, {"no": "time"})
    assert run.status_code == 200, run.text
    assert (run.json()["status"], run.json()["accepted"], run.json()["quarantined"]) == ("ok", 1, 1)
    after = client.get(f"{COLLECTORS}/{body['id']}", headers=boss).json()
    assert [r["trigger"] for r in after["runs"]] == ["upload"]
    assert (after["files_waiting"], after["files_failed"]) == (0, 0)
    assert after["last_event_at"].startswith("2026-12-20T10:00:00")
    timeline = client.get(
        f"{API}/timeline", params={"entity": "ann@example.test"}, headers=boss
    ).json()
    assert timeline["total"] == 1
    again = client.post(f"{COLLECTORS}/{body['id']}/run", headers=boss).json()
    assert (again["status"], again["trigger"]) == ("empty", "manual")


def test_tel_15_t03_a_credential_goes_in_and_never_comes_out(
    client: TestClient, app: FastAPI, boss: dict[str, str], admin: dict[str, str]
) -> None:
    out = io.StringIO()
    configure_logging("DEBUG", stream=out)
    app.state.collectors.fetch = lambda _r: HttpResponse(401, {}, b"bad token " + SECRET.encode())
    made = create(client, boss, LIVE)
    assert made.status_code == 201, made.text
    one = made.json()["id"]
    ran = client.post(f"{COLLECTORS}/{one}/run", headers=boss)
    changed = client.patch(f"{COLLECTORS}/{one}", json={"credential": SECRET + "2"}, headers=boss)
    bad = create(client, boss, LIVE, source_id="x", settings={"domain": "evil.test"})
    everything = [made, ran, changed, bad, client.get(COLLECTORS, headers=boss)]
    everything.append(client.get(f"{COLLECTORS}/{one}", headers=boss))
    everything.append(client.get(f"{API}/audit", headers=admin, params={"page_size": 200}))
    assert ran.json()["error_code"] == "credential_refused"
    assert made.json()["has_credential"] is True
    for response in everything:
        assert SECRET not in response.text
    assert SECRET not in out.getvalue()
    with app.state.session_factory() as session:
        sealed = session.scalar(select(CollectorRecord.credential_sealed))
    assert sealed
    assert SECRET not in sealed


def test_tel_15_a_live_collector_reads_the_vendor(
    client: TestClient, app: FastAPI, boss: dict[str, str]
) -> None:
    asked: list[HttpRequest] = []

    def vendor(request: HttpRequest) -> HttpResponse:
        asked.append(request)
        return HttpResponse(200, {}, json.dumps([EVENT]).encode())

    app.state.collectors.fetch = vendor
    one = create(client, boss, LIVE).json()["id"]
    run = client.post(f"{COLLECTORS}/{one}/run", headers=boss).json()
    assert (run["status"], run["accepted"], run["duplicates"]) == ("ok", 1, 6)  # seven days
    assert asked[0].url.startswith("https://acme.okta.com/api/v1/logs?since=")
    refused = client.post(
        f"{COLLECTORS}/{one}/files", params={"filename": "x"}, content=b"[]", headers=boss
    )
    assert refused.status_code == 422


@pytest.mark.parametrize(
    ("body", "words"),
    [
        ({**LIVE, "scopes": ["okta.users.manage"]}, "read-only"),  # TEL-15-T01
        ({**LIVE, "settings": {"domain": "acme.okta.com.evil.test"}}, "must look like"),
        ({**LIVE, "settings": {"domain": "169.254.169.254"}}, "must look like"),
        ({**LIVE, "settings": {}}, "must look like"),
        ({**LIVE, "settings": {"domain": "acme.okta.com", "url": "x"}}, "Unknown setting"),
        ({**LIVE, "credential": None}, "needs a credential"),
        ({**FILES, "credential": "x"}, "no credential"),
        ({**FILES, "settings": {"domain": "x"}}, "no settings"),
        ({**LIVE, "pack_id": "squid-proxy"}, "from files only"),
        ({**FILES, "pack_id": "nope"}, "Unknown collector pack"),
        ({**FILES, "time_zone": "Mars/Base"}, "time zone"),
    ],
)
def test_tel_17_a_collector_that_makes_no_sense_is_refused_with_a_reason(
    client: TestClient, boss: dict[str, str], body: dict[str, Any], words: str
) -> None:
    response = create(client, boss, body)
    assert response.status_code == 422
    assert words in response.json()["message"]
    assert client.get(COLLECTORS, headers=boss).json()["total"] == 0


def test_tel_17_one_collector_per_source_name_in_an_organization(
    client: TestClient, admin: dict[str, str], orgs: dict[str, str], boss: dict[str, str]
) -> None:
    assert create(client, boss, FILES).status_code == 201
    assert create(client, boss, FILES).status_code == 409
    assert create(client, {**admin, "X-Organization": orgs["B"]}, FILES).status_code == 201


def test_tel_17_pause_change_and_remove(
    client: TestClient, app: FastAPI, boss: dict[str, str]
) -> None:
    one = create(client, boss, FILES).json()["id"]
    url = f"{COLLECTORS}/{one}"
    paused = client.patch(url, json={"enabled": False, "interval_minutes": 60}, headers=boss)
    assert (paused.json()["health"]["status"], paused.json()["interval_minutes"]) == ("paused", 60)
    assert client.patch(url, json={}, headers=boss).status_code == 422
    assert client.patch(url, json={"credential": "x"}, headers=boss).status_code == 422
    assert client.patch(url, json={"interval_minutes": 1}, headers=boss).status_code == 422
    upload(client, boss, one, EVENT)
    files = app.state.collectors.folder_of(one).root
    assert files.exists()
    assert client.delete(url, headers=boss).status_code == 204
    assert not files.exists()
    assert client.get(url, headers=boss).status_code == 404
    left = client.get(HEALTH, headers=boss).json()["items"]
    assert [(s["source_id"], s["events"], s["collector_id"]) for s in left] == [
        ("okta-files", 1, None)
    ]


def test_tel_17_a_new_credential_clears_earlier_failures(
    client: TestClient, app: FastAPI, boss: dict[str, str]
) -> None:
    app.state.collectors.fetch = lambda _r: HttpResponse(401, {}, b"")
    one = create(client, boss, LIVE).json()["id"]
    client.post(f"{COLLECTORS}/{one}/run", headers=boss)
    failing = client.get(f"{COLLECTORS}/{one}", headers=boss).json()
    assert (failing["health"]["status"], failing["failures"]) == ("failing", 1)
    fixed = client.patch(f"{COLLECTORS}/{one}", json={"credential": "new"}, headers=boss).json()
    assert (fixed["health"]["status"], fixed["failures"]) == ("waiting", 0)


def test_tel_17_another_organizations_collector_does_not_exist(
    client: TestClient, admin: dict[str, str], orgs: dict[str, str], boss: dict[str, str]
) -> None:
    theirs = create(client, {**admin, "X-Organization": orgs["B"]}, FILES).json()["id"]
    url = f"{COLLECTORS}/{theirs}"
    sneaky = {**boss, "X-Organization": orgs["B"]}
    for headers in (boss, sneaky):
        assert client.get(url, headers=headers).status_code == 404
        assert client.patch(url, json={"enabled": False}, headers=headers).status_code == 404
        assert client.delete(url, headers=headers).status_code == 404
        assert client.post(f"{url}/run", headers=headers).status_code == 404
        assert upload(client, headers, theirs, EVENT).status_code == 404
        assert client.get(COLLECTORS, headers=headers).json()["total"] == 0
        assert client.get(HEALTH, headers=headers).json()["items"] == []
    assert client.get(url, headers={**admin, "X-Organization": orgs["B"]}).status_code == 200


@pytest.mark.parametrize(
    ("role", "read", "run", "manage"),
    [
        (Role.ADMIN, True, True, True),
        (Role.ENTERPRISE, True, True, True),
        (Role.ANALYST, True, True, False),
        (Role.VIEWER, True, False, False),
        (Role.AUDITOR, True, False, False),
        (Role.CUSTOMER, False, False, False),
    ],
)
def test_tel_17_who_may_do_what(
    client: TestClient,
    app: FastAPI,
    orgs: dict[str, str],
    boss: dict[str, str],
    role: Role,
    read: bool,
    run: bool,
    manage: bool,
) -> None:
    one = create(client, boss, FILES).json()["id"]
    if role is Role.ENTERPRISE:
        who = boss
    elif role is Role.ADMIN:
        add_user(app, "second-admin@example.com", role=role)
        got = client.post(
            f"{API}/auth/login",
            json={"email": "second-admin@example.com", "password": GOOD_PASSWORD},
        )
        who = {"Authorization": f"Bearer {got.json()['access_token']}"}
    else:
        who = login(client, app, role, orgs["A"] if role in ORGANIZATION_ROLES else None)
    who = {**who, "X-Organization": orgs["A"]}
    for path in (COLLECTORS, PACKS, HEALTH, f"{COLLECTORS}/{one}"):
        assert (client.get(path, headers=who).status_code == 200) is read, path
    ran = client.post(f"{COLLECTORS}/{one}/run", headers=who).status_code
    assert ran == (200 if run else 403)
    assert upload(client, who, one, EVENT).status_code == (200 if run else 403)
    changed = client.patch(f"{COLLECTORS}/{one}", json={"name": "x"}, headers=who).status_code
    assert changed == (200 if manage else 403)


def test_tel_17_purging_a_source_removes_the_raw_files_its_collector_kept(
    client: TestClient, app: FastAPI, admin: dict[str, str], orgs: dict[str, str]
) -> None:
    scoped = {**admin, "X-Organization": orgs["A"]}
    one = create(client, scoped, FILES).json()["id"]
    other = create(client, scoped, FILES, source_id="other").json()["id"]
    for collector in (one, other):
        upload(client, scoped, collector, EVENT)
    folder = app.state.collectors.folder_of
    assert len(list(folder(one).processed.iterdir())) == 1
    gone = client.delete(
        f"{API}/datasets",
        params={"kind": "real", "source": "okta-files", "confirm": "okta-files"},
        headers=scoped,
    )
    assert gone.status_code == 200, gone.text
    assert not folder(one).root.exists()
    assert len(list(folder(other).processed.iterdir())) == 1
    assert upload(client, scoped, one, EVENT).json()["accepted"] == 1  # it still works


def test_tel_12_source_health_names_the_gaps(client: TestClient, boss: dict[str, str]) -> None:
    one = create(client, boss, FILES).json()["id"]
    upload(client, boss, one, EVENT)
    body = client.get(HEALTH, headers=boss).json()
    assert body["items"][0]["collector_name"] == "Okta files"
    covered = {c["source_type"]: c for c in body["coverage"]}
    assert covered["proxy"]["covered"] is False
    assert covered["proxy"]["packs"] == ["squid-proxy"]
    assert len(covered) == 6


def test_fnd_19_the_console_counts_collectors_and_failures(
    client: TestClient, app: FastAPI, admin: dict[str, str], boss: dict[str, str]
) -> None:
    app.state.collectors.fetch = lambda _r: HttpResponse(401, {}, b"")
    create(client, boss, FILES)
    one = create(client, boss, LIVE).json()["id"]
    client.post(f"{COLLECTORS}/{one}/run", headers=boss)
    rows = client.get(f"{API}/organizations/overview", headers=admin).json()["items"]
    row = next(r for r in rows if r["name"] == "A")
    assert (row["collectors"], row["collectors_failing"]) == (2, 1)


def test_tel_17_the_scheduler_starts_and_stops_with_the_app(tmp_path: Path) -> None:
    import threading

    app = make_app(data_dir=tmp_path)
    app.state.settings.collect_scheduler = True
    with TestClient(app):
        assert "collectors" in {t.name for t in threading.enumerate()}
    assert "collectors" not in {t.name for t in threading.enumerate()}
