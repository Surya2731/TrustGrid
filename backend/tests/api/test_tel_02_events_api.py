"""TEL-02: the ingest, parsers and quarantine endpoints."""

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.api.locks import bulk_write_lock
from trustgrid.db.models import EventRecord
from trustgrid.db.session import session_scope
from trustgrid.ingest import event_service
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"
INGEST = f"{API}/events/ingest"
DATA = Path(__file__).parent.parent / "data" / "logs"


def login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    organization = DEFAULT_ORGANIZATION_ID if role is Role.CUSTOMER else None
    add_user(app, email=email, role=role, organization_id=organization)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


def send(
    client: TestClient,
    headers: dict[str, str],
    body: bytes | str,
    parser: str = "okta",
    source_id: str = "okta-prod",
    content_type: str = "application/json",
    **params: str,
) -> Any:
    return client.post(
        INGEST,
        params={"parser": parser, "source_id": source_id, **params},
        content=body,
        headers={**headers, "Content-Type": content_type},
    )


def sample(name: str, file: str = "sample.json") -> bytes:
    return (DATA / name / file).read_bytes()


def test_tel_02_a_log_file_is_ingested_and_the_report_says_what_happened(
    client: TestClient, analyst: dict[str, str]
) -> None:
    response = send(client, analyst, sample("okta"))

    assert response.status_code == 202
    report = response.json()
    assert report.pop("newest_event_at").startswith("2026-")
    assert report == {
        "parser": "okta",
        "source_id": "okta-prod",
        "received": 4,
        "accepted": 4,
        "duplicates": 0,
        "quarantined": 0,
        "quarantine_stored": 0,
        "truncated": False,
        "reasons": {},
        "errors": [],
    }
    again = send(client, analyst, sample("okta")).json()
    assert (again["accepted"], again["duplicates"]) == (0, 4)


def test_tel_02_t03_bad_records_come_back_in_the_report_and_in_the_quarantine(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = "\n".join(
        [
            '{"published": "2026-12-01T00:00:00Z", "eventType": "a.b", "actor": {"id": "u1"}}',
            "{not json",
            '{"published": "yesterday", "eventType": "a.b", "actor": {"id": "u2"}}',
        ]
    )

    report = send(client, analyst, body, content_type="text/plain").json()

    assert (report["accepted"], report["quarantined"]) == (1, 2)
    assert report["reasons"] == {"bad_timestamp": 1, "not_json": 1}
    assert report["errors"] == [
        {"line": 2, "reason": "not_json", "field": None},
        {"line": 3, "reason": "bad_timestamp", "field": "timestamp"},
    ]
    page = client.get(f"{API}/events/quarantine", headers=analyst).json()
    assert page["total"] == 2
    assert page["reasons"] == {"bad_timestamp": 1, "not_json": 1}
    by_reason = {i["reason"]: i for i in page["items"]}
    assert by_reason["bad_timestamp"]["record"]["eventType"] == "a.b"
    assert by_reason["not_json"]["record"] is None
    only = client.get(
        f"{API}/events/quarantine", params={"reason": "not_json"}, headers=analyst
    ).json()
    assert [i["line"] for i in only["items"]] == [2]
    other = client.get(
        f"{API}/events/quarantine", params={"source_id": "nope"}, headers=analyst
    ).json()
    assert other["total"] == 0


def test_tel_02_the_quarantine_is_paged(client: TestClient, analyst: dict[str, str]) -> None:
    body = "\n".join(f'{{"n": {n}' for n in range(25))

    send(client, analyst, body)
    first = client.get(
        f"{API}/events/quarantine", params={"page_size": 10, "page": 1}, headers=analyst
    ).json()
    last = client.get(
        f"{API}/events/quarantine", params={"page_size": 10, "page": 3}, headers=analyst
    ).json()

    assert (first["total"], len(first["items"]), len(last["items"])) == (25, 10, 5)
    assert (
        client.get(
            f"{API}/events/quarantine", params={"page_size": 500}, headers=analyst
        ).status_code
        == 422
    )


def test_tel_02_the_parser_list_names_every_parser(
    client: TestClient, analyst: dict[str, str]
) -> None:
    parsers = client.get(f"{API}/events/parsers", headers=analyst).json()

    assert sorted(p["name"] for p in parsers) == [
        "cloudtrail",
        "entra_audit",
        "entra_signin",
        "github_audit",
        "google_workspace",
        "okta",
        "squid",
        "sysmon",
        "trustgrid_json",
        "vcenter",
    ]
    okta = next(p for p in parsers if p["name"] == "okta")
    assert okta["source_type"] == "idp"
    assert okta["description"]


@pytest.mark.parametrize(
    ("params", "message"),
    [
        ({"parser": "nope", "source_id": "x"}, "Unknown parser"),
        ({"parser": "okta", "source_id": "Bad Name!"}, None),
        ({"parser": "okta", "source_id": ""}, None),
        ({"parser": "okta", "source_id": "x", "time_zone": "Mars/Base"}, "Unknown time zone"),
    ],
)
def test_tel_02_bad_options_are_refused_before_anything_is_read(
    client: TestClient, analyst: dict[str, str], params: dict[str, str], message: str | None
) -> None:
    response = client.post(
        INGEST, params=params, content=b"{}", headers={**analyst, "Content-Type": "text/plain"}
    )

    assert response.status_code == 422
    if message:
        assert message in response.text


def test_tel_02_only_a_log_content_type_is_accepted(
    client: TestClient, analyst: dict[str, str]
) -> None:
    assert send(client, analyst, b"a,b", content_type="text/csv").status_code == 415
    assert send(client, analyst, b"{}", content_type="application/x-ndjson").status_code == 202


def test_tel_02_a_file_over_the_limit_is_refused(client: TestClient, app: FastAPI) -> None:
    app.state.settings = app.state.settings.model_copy(update={"import_max_bytes": 100})
    headers = login(client, app, Role.ANALYST)

    assert send(client, headers, b"x" * 500).status_code == 413


def test_tel_02_a_time_zone_is_applied_to_times_without_one(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    line = json.dumps(
        {"EventID": 1, "UtcTime": "2026-12-01 10:00:00", "User": "CORP\\a", "Image": "x"}
    )

    send(client, analyst, line, parser="sysmon", source_id="s1", time_zone="Asia/Kolkata")

    with session_scope(app.state.session_factory) as session:
        stored = session.query(EventRecord).one()
    assert stored.ts.isoformat().startswith("2026-12-01T04:30:00")


@pytest.mark.parametrize(
    ("role", "can_send", "can_read"),
    [
        (Role.ADMIN, True, True),
        (Role.ANALYST, True, True),
        (Role.AUDITOR, False, True),
        (Role.VIEWER, False, False),
        (Role.CUSTOMER, False, False),
    ],
)
def test_tel_02_who_may_send_and_who_may_read(
    client: TestClient, app: FastAPI, role: Role, can_send: bool, can_read: bool
) -> None:
    headers = login(client, app, role)

    sent = send(client, headers, sample("okta")).status_code
    read = client.get(f"{API}/events/quarantine", headers=headers).status_code
    listed = client.get(f"{API}/events/parsers", headers=headers).status_code

    assert sent == (202 if can_send else 403)
    assert (read, listed) == ((200, 200) if can_read else (403, 403))


def test_tel_02_signing_in_is_required(client: TestClient) -> None:
    assert (
        client.post(INGEST, params={"parser": "okta", "source_id": "x"}, content=b"").status_code
        == 401
    )
    assert client.get(f"{API}/events/quarantine").status_code == 401
    assert client.get(f"{API}/events/parsers").status_code == 401


def test_tel_02_an_ingest_is_audited_without_log_content(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    admin = login(client, app, Role.ADMIN)
    secret = "SuperSecretValue-ABC123"

    send(client, analyst, f'{{"published": "x", "note": "{secret}"}}')

    entries = client.get(f"{API}/audit", params={"action": "events.ingested"}, headers=admin).json()
    (entry,) = entries["items"]
    assert entry["actor"]["email"] == "analyst@example.com"
    assert (entry["target_type"], entry["target_id"]) == ("event_source", "okta-prod")
    assert entry["after"] == {
        "parser": "okta",
        "received": 1,
        "accepted": 0,
        "duplicates": 0,
        "quarantined": 1,
    }
    assert secret not in json.dumps(entries)


def test_tel_02_with_two_organizations_the_ingest_must_name_one_and_stays_in_it(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    admin = login(client, app, Role.ADMIN)
    org = client.post(f"{API}/organizations", json={"name": "Acme"}, headers=admin).json()["id"]

    unnamed = send(client, analyst, sample("okta"))
    named = send(client, {**analyst, "X-Organization": org}, sample("okta"))
    mine = client.get(f"{API}/events/quarantine", headers={**analyst, "X-Organization": org}).json()
    default = client.get(
        f"{API}/events/quarantine",
        headers={**analyst, "X-Organization": DEFAULT_ORGANIZATION_ID},
    ).json()

    assert unnamed.status_code == 422
    assert "X-Organization" in unnamed.text
    assert named.status_code == 202
    assert named.json()["accepted"] == 4
    assert (mine["total"], default["total"]) == (0, 0)
    with session_scope(app.state.session_factory) as session:
        assert {e.organization_id for e in session.query(EventRecord)} == {org}


def test_tel_02_the_same_file_in_two_organizations_is_two_sets_of_events(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    admin = login(client, app, Role.ADMIN)
    org = client.post(f"{API}/organizations", json={"name": "Acme"}, headers=admin).json()["id"]

    first = send(client, {**analyst, "X-Organization": org}, sample("okta"))
    second = send(client, {**analyst, "X-Organization": DEFAULT_ORGANIZATION_ID}, sample("okta"))

    assert (first.json()["accepted"], second.json()["accepted"]) == (4, 4)


def test_tel_02_the_quarantine_does_not_show_another_organizations_records(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    admin = login(client, app, Role.ADMIN)
    org = client.post(f"{API}/organizations", json={"name": "Acme"}, headers=admin).json()["id"]
    send(client, {**analyst, "X-Organization": org}, "{broken")

    seen_by_default = client.get(
        f"{API}/events/quarantine",
        headers={**analyst, "X-Organization": DEFAULT_ORGANIZATION_ID},
    ).json()
    seen_by_acme = client.get(
        f"{API}/events/quarantine", headers={**analyst, "X-Organization": org}
    ).json()

    assert (seen_by_default["total"], seen_by_acme["total"]) == (0, 1)


def test_tel_02_reading_a_log_does_not_make_the_other_organizations_wait(
    client: TestClient, analyst: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Parsing and redaction can take long; only the writing may hold the one write lock."""
    held: dict[str, bool] = {}

    def watched(name: str, real: Any) -> Any:
        def call(*args: Any, **more: Any) -> Any:
            held[name] = held.get(name, False) or bulk_write_lock.locked()
            return real(*args, **more)

        return call

    for name in ("parse_logs", "normalize"):
        monkeypatch.setattr(event_service, name, watched(name, getattr(event_service, name)))
    insert = event_service.EventRepository.insert_new
    monkeypatch.setattr(event_service.EventRepository, "insert_new", watched("insert", insert))

    assert send(client, analyst, sample("okta")).status_code == 202
    assert held == {"parse_logs": False, "normalize": False, "insert": True}
