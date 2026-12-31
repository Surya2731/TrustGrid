"""IDN-13 through the API. The most important test here is the one that reads the database file:
what somebody typed about a person must be nowhere in it."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from exposure_helpers import Headers, ok, refused_for, two_organizations, upload
from helpers import make_app
from incident_helpers import API, alerts, detect, failed_logins, sign_in, store
from trustgrid.db.models import AuditRecord, EventRecord, PersonRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

URL = f"{API}/people-risk"
RESUME = "Zanzibar quartz engineer " + " ".join(f"skill{n}" for n in range(30))
SECRETS = {
    "device_id": "SECRETDEVICE-77A1",
    "phone": "+1 202 555 0142",
    "payment_account": "GB29NWBK60161331926819",
    "resume_text": RESUME,
}


def row(reference: str = "C-1", **more: Any) -> dict[str, Any]:
    return {
        "reference": reference, "name": f"Person {reference}", "claimed_country": "US",
        "seen_country": "US", "timezone": "America/New_York", "uses_vpn": False, **more,
    }  # fmt: skip


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ADMIN)


def people(client: TestClient, headers: Headers, **query: Any) -> dict[str, Any]:
    return ok(client.get(URL, headers=headers, params=query))


def test_idn_13_t01_to_t05_from_one_file(client: TestClient, admin: Headers) -> None:
    file = [
        row("C-1", device_id="Laptop-1"),
        row("C-2", device_id="laptop-1"),
        row("C-3", seen_country="BR", timezone="America/Sao_Paulo"),
        row("W-1", kind="contractor", payment_account="ACCT 0001-2233"),
        row("W-2", kind="contractor", payment_account="acct00012233"),
        row("C-9", device_id="laptop-9"),
    ]
    report = ok(upload(client, admin, "people", file), 202)
    assert (report["created"], report["failed"]) == (6, 0)
    page = people(client, admin)
    found = {p["reference"]: p for p in page["items"]}
    assert (found["C-1"]["level"], found["C-1"]["signals"][0]["shared_with"]) == ("high", ["C-2"])
    assert found["C-3"]["level"] == "medium"
    assert found["W-2"]["signals"][0]["code"] == "shared_payment"
    assert (found["C-9"]["level"], found["C-9"]["score"]) == ("low", 0)
    assert page["by_level"] == {"high": 4, "medium": 1, "low": 1}
    for person in page["items"]:
        assert person["review"] == "none"  # nobody is judged by a machine
        assert (person["score"] > 0) == bool(person["signals"])
    assert [p["reference"] for p in people(client, admin, level="medium")["items"]] == ["C-3"]
    second = people(client, admin, page=2, page_size=4)
    assert (second["total"], len(second["items"])) == (6, 2)
    assert client.get(URL, headers=admin, params={"level": "evil"}).status_code == 422


def test_idn_13_what_was_typed_is_nowhere(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path / 'people.db'}")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        good = row("C-1", **SECRETS, nationality="SECRETNATIONALITY", ssn="078-05-1120")
        bad = row("C-2", **{k: v * 3000 for k, v in SECRETS.items()}, kind="SECRETDEVICE-77A1")
        worse = row("C-3", device_id=[SECRETS["device_id"]], phone={"x": SECRETS["phone"]})
        answers = [upload(client, admin, "people", [good, bad, worse]).text]
        header = ",".join(good)
        cells = ",".join(f'"{v}"' for v in good.values())
        answers.append(upload(client, admin, "people", f"{header}\n{cells}\n").text)
        answers.append(upload(client, admin, "people", f"{header}\n{cells},extra\n").text)
        answers.append(upload(client, admin, "people", '[{"phone": "+1 202 555 0142"').text)
        answers.append(client.get(URL, headers=admin).text)
        report = json.loads(answers[0])["id"]
        for path in ("audit", "audit?page_size=200", "events/quarantine", "alerts",
                     "timeline?entity=people-import", "datasets",
                     f"imports/{report}"):  # fmt: skip
            answer = client.get(f"{API}/{path}", headers=admin)
            assert answer.status_code == 200, (path, answer.text)  # or it would prove nothing
            answers.append(answer.text)
        with session_scope(app.state.session_factory) as session:
            stored = session.scalars(select(PersonRecord)).one()
            assert re.fullmatch("[0-9a-f]{64}", stored.device_fingerprint or "")
            fingerprints = {stored.device_fingerprint, stored.phone_fingerprint,
                            stored.payment_fingerprint, stored.resume_fingerprint}  # fmt: skip
            assert len(fingerprints) == 4

        files = list(tmp_path.iterdir())
        assert files
        everything = b"\n".join(f.read_bytes() for f in files)  # with the write-ahead log
        assert b"Person C-1" in everything  # the search does find what is there
        out = capsys.readouterr()
        said = ("\n".join(answers) + out.out + out.err + caplog.text).encode()
        for secret in ("SECRETDEVICE", "secretdevice", "202 555 0142", "2025550142",
                       "NWBK60161331926819", "nwbk60161331926819", "anzibar", "skill17",
                       "SECRETNATIONALITY", "078-05-1120"):  # fmt: skip
            assert secret.encode() not in everything, secret
            assert secret.encode() not in said, secret
        assert not any(str(f).encode() in answers[4].encode() for f in fingerprints)
    app.state.engine.dispose()


def test_idn_13_only_a_person_decides_and_an_import_never_undoes_it(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    ok(
        upload(client, admin, "people", [row(device_id="aaaa-1"), row("C-2", device_id="aaaa-1")]),
        202,
    )
    person = people(client, admin)["items"][0]
    url = f"{URL}/{person['id']}"
    note = {"review": "cleared", "note": "  They share a flat, seen on video "}
    done = ok(client.patch(url, json=note, headers=admin))
    assert (done["review"], done["review_note"]) == ("cleared", "They share a flat, seen on video")
    assert (done["reviewed_by"], done["level"]) == ("admin@example.com", "high")
    assert done["reviewed_at"] is not None

    changed = row(person["reference"], device_id="bbbb-2", name="New Name", review="confirmed")
    assert ok(upload(client, admin, "people", [changed]), 202)["updated"] == 1
    after = next(p for p in people(client, admin)["items"] if p["id"] == person["id"])
    assert (after["name"], after["level"]) == ("New Name", "low")
    assert (after["review"], after["review_note"]) == ("cleared", done["review_note"])
    with session_scope(app.state.session_factory) as session:
        entry = session.scalars(
            select(AuditRecord).where(AuditRecord.action == "person.reviewed")
        ).one()
        assert (entry.before, entry.after) == ({"review": "none"}, {"review": "cleared"})
        assert entry.target_id == person["id"]
        assert entry.organization_id == person["organization_id"]


@pytest.mark.parametrize(
    "body",
    [
        {"review": "rejected", "note": "x"},
        {"review": "none", "note": "x"},
        {"review": "cleared"},
        {"review": "cleared", "note": "   "},
        {"review": "cleared", "note": "a\u202eb"},
        {"review": "cleared", "note": "x" * 501},
    ],
)
def test_idn_13_a_decision_needs_a_reason(
    client: TestClient, admin: Headers, body: dict[str, str]
) -> None:
    ok(upload(client, admin, "people", [row()]), 202)
    person = people(client, admin)["items"][0]["id"]
    assert client.patch(f"{URL}/{person}", json=body, headers=admin).status_code == 422
    assert people(client, admin)["items"][0]["review"] == "none"


def test_idn_13_registrations_are_told_to_the_rules_with_fingerprints_only(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    ok(upload(client, admin, "people", [row(**SECRETS), row("C-2")]), 202)
    ok(upload(client, admin, "people", [row(**SECRETS), row("C-2")]), 202)  # nothing new
    ok(upload(client, admin, "people", [row(name="Other"), row("C-2", phone="2025550199")]), 202)
    with session_scope(app.state.session_factory) as session:
        events = session.scalars(
            select(EventRecord).where(EventRecord.action == "person_registered")
        ).all()
        assert sorted(str(e.target_id) for e in events) == ["C-1", "C-2", "C-2"]
        assert {e.source_type for e in events} == {"hr"}
        first = next(e for e in events if e.target_id == "C-1")
        assert set(first.attributes or {}) == {
            "device_fingerprint", "phone_fingerprint", "payment_fingerprint", "resume_fingerprint",
        }  # fmt: skip
        assert "Person" not in json.dumps([e.attributes for e in events])


def test_idn_13_leaving_a_column_out_keeps_it_and_an_empty_cell_clears_it(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    ok(upload(client, admin, "people", [row(phone=2025550142, uses_vpn=True)]), 202)
    ok(upload(client, admin, "people", "reference,name,uses_vpn\nC-1,Person C-1,\n"), 202)
    with session_scope(app.state.session_factory) as session:
        stored = session.scalars(select(PersonRecord)).one()
        assert stored.phone_fingerprint is not None
        assert stored.uses_vpn is None
    ok(upload(client, admin, "people", "reference,name,phone\nC-1,Person C-1,\n"), 202)
    with session_scope(app.state.session_factory) as session:
        assert session.scalars(select(PersonRecord)).one().phone_fingerprint is None


@pytest.mark.parametrize(
    ("change", "field"),
    [
        ({"reference": None}, "reference"), ({"name": " "}, "name"), ({"name": 5}, "name"),
        ({"kind": "boss"}, "kind"), ({"claimed_country": "USA"}, "claimed_country"),
        ({"seen_country": "ZZ"}, "seen_country"), ({"timezone": "../../etc/passwd"}, "timezone"),
        ({"timezone": "Mars/Base"}, "timezone"), ({"uses_vpn": "perhaps"}, "uses_vpn"),
        ({"phone": True}, "phone"), ({"device_id": "x" * 256}, "device_id"),
        ({"resume_text": "x" * 100_001}, "resume_text"),
    ],
)  # fmt: skip
def test_idn_13_a_bad_row_is_reported(
    client: TestClient, admin: Headers, change: dict[str, Any], field: str
) -> None:
    report = ok(upload(client, admin, "people", [row(**change), row("C-5")]), 202)
    assert (report["created"], report["failed"]) == (1, 1)
    assert report["errors"][0]["field"] == field


def test_idn_13_organizations_are_apart(client: TestClient, app: FastAPI) -> None:
    admin, a, b = two_organizations(client, app)
    for headers in (a, b):
        ok(upload(client, headers, "people", [row(device_id="same-1")]), 202)
    (mine,), (other,) = (people(client, h)["items"] for h in (a, b))
    assert (mine["score"], other["score"]) == (0, 0)  # the same device, but two organizations
    assert all(p["score"] == 0 for p in people(client, admin)["items"])
    with session_scope(app.state.session_factory) as session:
        prints = session.scalars(select(PersonRecord.device_fingerprint)).all()
        assert len(set(prints)) == 2  # and nobody could match them up in the database either
    body = {"review": "cleared", "note": "ok"}
    assert client.patch(f"{URL}/{other['id']}", json=body, headers=a).status_code == 404
    assert client.patch(f"{URL}/nope", json=body, headers=a).status_code == 404
    assert client.delete(URL, headers=admin).status_code == 422  # which one?
    assert ok(client.delete(URL, headers=a)) == {"deleted": 1}
    assert (people(client, a)["total"], people(client, b)["total"]) == (0, 1)
    with session_scope(app.state.session_factory) as session:  # their events went with them
        left = session.scalars(select(EventRecord.organization_id)).all()
    assert left == [b["X-Organization"]]


def test_idn_13_who_may_read_review_and_delete(client: TestClient, app: FastAPI) -> None:
    _, a, _ = two_organizations(client, app)
    org = a["X-Organization"]
    ok(upload(client, a, "people", [row()]), 202)
    person = f"{URL}/{people(client, a)['items'][0]['id']}"
    body = {"review": "checking", "note": "Asked for a call"}
    assert refused_for(client, app, org, "GET", URL) == {"viewer", "customer", "nobody"}
    assert refused_for(client, app, org, "PATCH", person, body) == {
        "viewer", "auditor", "customer", "nobody",
    }  # fmt: skip
    assert refused_for(client, app, org, "DELETE", URL) == {
        "analyst", "viewer", "auditor", "enterprise", "customer", "nobody",
    }  # fmt: skip


def test_idn_13_purging_the_dataset_of_the_import_removes_the_people(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    ok(upload(client, admin, "people", [row(device_id="same-1")]), 202)
    source = {"kind": "real", "source": "people-import", "confirm": "people-import"}
    assert client.delete(f"{API}/datasets", params=source, headers=admin).status_code == 200
    with session_scope(app.state.session_factory) as session:
        assert session.scalar(select(func.count()).select_from(PersonRecord)) == 0
        assert session.scalar(select(func.count()).select_from(EventRecord)) == 0


def test_idn_13_deleting_people_deletes_the_alerts_about_them(
    client: TestClient, app: FastAPI
) -> None:
    """An alert about a shared device quotes the references and the fingerprint."""
    _, a, b = two_organizations(client, app)
    now = datetime.now(UTC)
    for headers in (a, b):
        shared = [row("C-1", device_id="same-1"), row("C-2", device_id="same-1")]
        ok(upload(client, headers, "people", shared), 202)
        store(app, failed_logins(now, "ann"), headers["X-Organization"])
        detect(app, headers["X-Organization"], now=datetime.now(UTC) + timedelta(minutes=1))
        assert "DR-027" in {x["rule_id"] for x in alerts(client, headers)}

    assert ok(client.delete(URL, headers=a)) == {"deleted": 2}

    mine = {x["rule_id"] for x in alerts(client, a)}
    assert mine  # the others stay
    assert not any(rule.startswith("DR-027") for rule in mine)
    detect(app, a["X-Organization"], now=datetime.now(UTC) + timedelta(minutes=2))
    assert {x["rule_id"] for x in alerts(client, a)} == mine  # and they do not come back
    assert "DR-027" in {x["rule_id"] for x in alerts(client, b)}  # nor is anybody else touched
