"""Faults a reviewer proved in the people, infrastructure and dependency pages (TRM-09, TRM-12,
IDN-13), each as it showed."""

import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import event as sql_event
from sqlalchemy import func, select

from exposure_helpers import Headers, ok, two_organizations, upload
from helpers import make_app
from incident_helpers import API, event, sign_in, store
from trustgrid.api.locks import bulk_write_lock
from trustgrid.db import scrub
from trustgrid.db.exposure_repository import PeopleRepository
from trustgrid.db.models import (
    AuditRecord,
    EventRecord,
    InfraAssetRecord,
    PersonRecord,
    VerificationRecord,
)
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import create_db_engine, session_scope
from trustgrid.db.supply_repository import SupplyRepository
from trustgrid.db.tenancy import scope_session
from trustgrid.exposure import import_service
from trustgrid.exposure.import_service import save_assets, save_people
from trustgrid.schemas.event import SourceType, Surface
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role
from trustgrid.supply.model import Package

PEOPLE, ASSETS = f"{API}/people-risk", f"{API}/infrastructure"
NOW = datetime.now(UTC)


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ADMIN)


@contextmanager
def recorded(app: FastAPI) -> Iterator[list[str]]:
    """The SQL that runs meanwhile. Many rows sent with one statement count once."""
    seen: list[str] = []

    def note(_c: object, _cur: object, statement: str, *_rest: object) -> None:
        seen.append(" ".join(statement.split()))

    sql_event.listen(app.state.engine, "before_cursor_execute", note)
    try:
        yield seen
    finally:
        sql_event.remove(app.state.engine, "before_cursor_execute", note)


def person(reference: str = "C-1", **more: Any) -> dict[str, Any]:
    return {"reference": reference, "name": f"Person {reference}", **more}


def asset(name: str = "a", **more: Any) -> dict[str, Any]:
    return {"name": name, "kind": "hypervisor", "internet_facing": False, "owner": "x", **more}


def people(client: TestClient, headers: Headers) -> dict[str, dict[str, Any]]:
    return {p["reference"]: p for p in ok(client.get(PEOPLE, headers=headers))["items"]}


def check(client: TestClient, headers: Headers, subject: str) -> str:
    body = {"request_type": "remote_hire", "subject": subject, "requested_via": "email",
            "note": "The agency sent the papers"}  # fmt: skip
    return str(ok(client.post(f"{API}/verifications", json=body, headers=headers), 201)["id"])


def subjects(app: FastAPI) -> list[str]:
    with session_scope(app.state.session_factory) as session:
        return sorted(session.scalars(select(VerificationRecord.subject)))


# A large import ---------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("kind", "rows"),
    [
        ("people", [person(f"C-{n}") for n in range(600)]),
        ("infrastructure", [asset(f"a{n}") for n in range(600)]),
    ],
)
def test_idn_13_many_changed_rows_are_written_with_a_few_statements(
    client: TestClient, app: FastAPI, admin: Headers, kind: str, rows: list[dict[str, Any]]
) -> None:
    ok(upload(client, admin, kind, rows), 202)
    first, second = ("name", "kind") if kind == "people" else ("owner", "address")
    values = {"name": "N", "kind": "employee", "owner": "o", "address": "x"}
    changed = [
        {**r, first: values[first], **({second: values[second]} if n % 2 else {})}
        for n, r in enumerate(rows)
    ]
    with recorded(app) as statements:
        assert ok(upload(client, admin, kind, changed), 202)["updated"] == 600
    table = "people" if kind == "people" else "infra_assets"
    assert sum(s.startswith(f"UPDATE {table}") for s in statements) == 2  # one for each set
    assert len(statements) < 40


def test_idn_13_a_file_is_read_before_anybody_has_to_wait(
    client: TestClient, admin: Headers, monkeypatch: pytest.MonkeyPatch
) -> None:
    waiting: list[bool] = []
    for name in ("parse_person", "parse_asset"):
        real = getattr(import_service, name)

        def spy(*args: Any, _real: Any = real) -> Any:
            waiting.append(bulk_write_lock.locked())
            return _real(*args)

        monkeypatch.setattr(import_service, name, spy)
    ok(upload(client, admin, "people", [person()]), 202)
    ok(upload(client, admin, "infrastructure", [asset()]), 202)
    assert waiting == [False, False]


def test_idn_13_everything_is_worked_out_before_the_first_write(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    """SQLite has one writer: from the first write until the commit nobody can even sign in."""
    ok(upload(client, admin, "people", [person("C-1", phone="+12025550111")]), 202)
    with recorded(app) as statements:
        rows = [person("C-1", phone="+12025550112"), person("C-2")]
        ok(upload(client, admin, "people", rows), 202)
    writes = [n for n, s in enumerate(statements) if s.startswith(("INSERT", "UPDATE"))]
    after = [s for s in statements[writes[0] :] if s.startswith("SELECT")]
    assert not [s for s in after if "FROM people" in s or "FROM events" in s]


def test_idn_13_a_decision_is_written_after_the_slow_part(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    ok(
        upload(
            client, admin, "people", [person(f"C-{n}", device_id=f"dev-{n // 2}") for n in range(9)]
        ),
        202,
    )
    one = people(client, admin)["C-3"]
    with recorded(app) as statements:
        done = ok(client.patch(f"{PEOPLE}/{one['id']}", headers=admin,
                               json={"review": "cleared", "note": "ok"}))  # fmt: skip
    assert (done["level"], done["signals"][0]["shared_with"]) == ("high", ["C-2"])
    write = next(n for n, s in enumerate(statements) if s.startswith("UPDATE people"))
    assert not [s for s in statements[write:] if s.startswith("SELECT") and "FROM people" in s]


def in_parts(monkeypatch: pytest.MonkeyPatch, rows: int) -> None:
    monkeypatch.setattr(import_service, "PART", rows)
    monkeypatch.setattr(import_service, "PAUSE_SECONDS", 0.15)


@pytest.mark.parametrize("kind", ["people", "infrastructure"])
def test_idn_13_a_large_import_lets_others_write_in_between(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    in_parts(monkeypatch, 10)
    app = make_app(db_url=f"sqlite:///{tmp_path / 'parts.db'}")
    make = person if kind == "people" else asset
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        commits: list[int] = []
        sql_event.listen(app.state.engine, "commit", lambda _c: commits.append(1))
        report = ok(upload(client, admin, kind, [make(f"R{n}") for n in range(35)]), 202)
        assert (report["created"], report["status"]) == (35, "completed")
        assert len(commits) >= 4
        with session_scope(app.state.session_factory) as session:
            found = session.scalars(
                select(AuditRecord)
                .where(AuditRecord.action == "import.created")
                .order_by(AuditRecord.seq)
            ).all()
            assert [(e.target_id, (e.after or {})["status"]) for e in found] == [
                (report["id"], "started"),
                (report["id"], "completed"),
            ]
            assert "created" not in (found[0].after or {})  # nobody knows yet
            assert (found[1].after or {})["created"] == 35
        assert client.get(f"{API}/imports/{report['id']}", headers=admin).status_code == 200
    app.state.engine.dispose()


def test_idn_13_an_import_that_breaks_off_is_on_record_and_can_be_sent_again(
    client: TestClient, app: FastAPI, admin: Headers, monkeypatch: pytest.MonkeyPatch
) -> None:
    in_parts(monkeypatch, 10)
    real, calls = PeopleRepository.add_many, [0]

    def breaks(self: PeopleRepository, *args: Any, **kwargs: Any) -> None:
        calls[0] += 1
        if calls[0] == 3:
            raise RuntimeError("the disk is full")
        real(self, *args, **kwargs)

    monkeypatch.setattr(PeopleRepository, "add_many", breaks)
    rows = [person(f"C-{n}", device_id=f"device-{n}") for n in range(35)]
    assert upload(client, admin, "people", rows).status_code == 500
    with session_scope(app.state.session_factory) as session:
        assert session.scalar(select(func.count()).select_from(PersonRecord)) == 20
        # a person and the event about them are stored together
        assert session.scalar(select(func.count()).select_from(EventRecord)) == 20
        first, last = session.scalars(
            select(AuditRecord)
            .where(AuditRecord.action == "import.created")
            .order_by(AuditRecord.seq)
        ).all()
        assert first.target_id == last.target_id
        assert (first.after or {})["status"] == "started"
        # what is really there, and nothing says that it was completed
        outcome = last.after or {}
        assert (outcome["status"], outcome["created"], outcome["updated"]) == ("broken_off", 20, 0)
        assert client.get(f"{API}/imports/{first.target_id}", headers=admin).status_code == 404
    again = ok(upload(client, admin, "people", rows), 202)
    assert (again["created"], again["unchanged"]) == (15, 20)


def test_idn_13_a_strict_import_still_stores_all_or_nothing_of_a_bad_file(
    client: TestClient, admin: Headers, monkeypatch: pytest.MonkeyPatch
) -> None:
    in_parts(monkeypatch, 2)
    rows = [*(person(f"C-{n}") for n in range(9)), person("C-9", kind="boss")]
    assert ok(upload(client, admin, "people", rows, strict=True), 202)["status"] == "rejected"
    assert people(client, admin) == {}


# Generated and real -----------------------------------------------------------------------------
def test_idn_13_a_real_person_over_a_generated_one_is_a_real_person(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        demo = {"reference": "C-1", "name": "Demo", "device_fingerprint": "d" * 64,
                "review": "cleared", "review_note": "invented"}  # fmt: skip
        save_people(session, [demo], NOW, synthetic=True)
        save_assets(session, [{"name": "a", "kind": "vpn", "internet_facing": True,
                               "owner": "demo"}], NOW, synthetic=True)  # fmt: skip
    ok(upload(client, admin, "people", [person("C-1")]), 202)
    ok(
        upload(
            client, admin, "infrastructure", [{"name": "a", "kind": "vpn", "internet_facing": True}]
        ),
        202,
    )
    real = people(client, admin)["C-1"]
    assert (real["name"], real["synthetic"]) == ("Person C-1", False)
    # nothing that was invented is said about somebody real
    assert (real["review"], real["review_note"]) == ("none", None)
    (device,) = ok(client.get(ASSETS, headers=admin))["items"]
    assert (device["synthetic"], device["owner"]) == (False, None)

    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        PurgeRepository(session).delete_dataset("synthetic", None)
        assert session.scalar(select(func.count()).select_from(PersonRecord)) == 1
        assert session.scalar(select(func.count()).select_from(InfraAssetRecord)) == 1
    purge = {"kind": "real", "source": "people-import", "confirm": "people-import"}
    assert client.delete(f"{API}/datasets", params=purge, headers=admin).status_code == 200
    assert people(client, admin) == {}


def test_idn_13_loading_the_demo_leaves_real_rows_alone(app: FastAPI, client: TestClient) -> None:
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        save_people(session, [{"reference": "C-1", "name": "Real"}], NOW)
        save_people(session, [{"reference": "C-1", "name": "Demo"}], NOW, synthetic=True)
        stored = session.scalars(select(PersonRecord)).one()
        assert (stored.name, stored.synthetic) == ("Real", False)


def test_idn_13_a_review_of_a_generated_person_never_moves_to_a_real_one(
    client: TestClient, app: FastAPI, admin: Headers, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Somebody reviews the demo person while a real one is taking that place."""
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        save_people(session, [{"reference": "C-1", "name": "Demo"}], NOW, synthetic=True)
    demo = people(client, admin)["C-1"]
    real = import_service.plan_people

    def review_in_between(*args: Any, **kwargs: Any) -> Any:
        plan = real(*args, **kwargs)
        body = {"review": "cleared", "note": "about the demo person"}
        ok(client.patch(f"{PEOPLE}/{demo['id']}", headers=admin, json=body))
        return plan

    monkeypatch.setattr(import_service, "plan_people", review_in_between)
    ok(upload(client, admin, "people", [person("C-1")]), 202)
    now = people(client, admin)["C-1"]
    assert (now["name"], now["synthetic"]) == ("Person C-1", False)
    assert [now[f] for f in ("review", "review_note", "reviewed_by", "reviewed_at")] == [
        "none", None, None, None,
    ]  # fmt: skip


@pytest.mark.parametrize("what", ["deleted", "replaced"])
@pytest.mark.parametrize("when", ["like", "decide"])
def test_idn_13_a_review_of_somebody_who_is_gone_is_a_404(
    client: TestClient,
    app: FastAPI,
    admin: Headers,
    monkeypatch: pytest.MonkeyPatch,
    what: str,
    when: str,
) -> None:
    """Between reading the person and writing the decision, everybody is deleted, or a real
    person takes the place of the generated one."""
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        save_people(session, [{"reference": "C-1", "name": "Demo"}], NOW, synthetic=True)
    one = people(client, admin)["C-1"]
    real = getattr(PeopleRepository, when)

    def late(self: PeopleRepository, *args: Any, **kwargs: Any) -> Any:
        monkeypatch.setattr(PeopleRepository, when, real)
        if what == "deleted":
            ok(client.delete(PEOPLE, headers=admin))
        else:
            ok(upload(client, admin, "people", [person("C-1")]), 202)
        return real(self, *args, **kwargs)

    monkeypatch.setattr(PeopleRepository, when, late)
    body = {"review": "cleared", "note": "ok"}
    answer = client.patch(f"{PEOPLE}/{one['id']}", headers=admin, json=body)
    assert answer.status_code == 404, answer.text
    left = people(client, admin)
    assert [p["review"] for p in left.values()] == ([] if what == "deleted" else ["none"])


# What is left after deleting --------------------------------------------------------------------
def test_idn_13_the_checks_about_deleted_people_go_with_them(
    client: TestClient, app: FastAPI
) -> None:
    _, a, b = two_organizations(client, app)
    for headers in (a, b):
        ok(upload(client, headers, "people", [person("C-1", name="Zoë Quux")]), 202)
        for subject in ("zoË quux", " c-1 ", "Somebody else"):
            check(client, headers, subject)
    assert len(subjects(app)) == 6
    ok(client.delete(PEOPLE, headers=a))
    assert len(subjects(app)) == 4  # B's are not A's to delete
    purge = {"kind": "real", "source": "people-import", "confirm": "people-import"}
    assert client.delete(f"{API}/datasets", params=purge, headers=b).status_code == 200
    assert subjects(app) == ["Somebody else", "Somebody else"]
    text = client.get("/openapi.json").json()
    described = text["paths"][PEOPLE]["delete"]["description"]
    assert "may remain" in described


def test_idn_13_a_check_about_somebody_else_of_that_name_stays(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    """An employee may have the name of a candidate. Only hiring checks are about candidates by
    name; every other kind must name the reference."""
    ok(upload(client, admin, "people", [person("CAND-1", name="Zoe Quux")]), 202)
    for kind in ("password_reset", "mfa_reset", "payment_change", "access_request", "remote_hire"):
        for subject in ("Zoe Quux", "cand-1"):
            body = {"request_type": kind, "subject": subject, "requested_via": "email"}
            ok(client.post(f"{API}/verifications", json=body, headers=admin), 201)
    ok(client.delete(PEOPLE, headers=admin))
    assert subjects(app) == ["Zoe Quux"] * 4
    with session_scope(app.state.session_factory) as session:
        entry = session.scalars(
            select(AuditRecord).where(AuditRecord.action == "people.deleted")
        ).one()
        assert (entry.after or {})["checks"] == 6
        assert not session.scalar(
            select(func.count())
            .select_from(VerificationRecord)
            .where(VerificationRecord.request_type == "remote_hire")
        )


def test_fnd_11_an_open_reader_only_puts_off_the_scrub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SQLite cannot empty the write-ahead log while somebody still reads what was there."""
    monkeypatch.setattr(scrub, "PATIENCE_SECONDS", 0.5)
    path = tmp_path / "people.db"
    app = make_app(db_url=f"sqlite:///{path}")
    engine = app.state.engine

    def left() -> bool:
        return any(b"Zelda" in f.read_bytes() for f in tmp_path.iterdir())

    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        rows = [person(f"C-{n}", name="Zelda Quux") for n in range(300)]
        ok(upload(client, admin, "people", rows), 202)
        reader = sqlite3.connect(path, isolation_level=None)
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM people").fetchall()
        started = time.monotonic()
        assert ok(client.delete(PEOPLE, headers=admin))["deleted"] == 300
        assert time.monotonic() - started < 5
        assert left()
        assert scrub.is_waiting(engine)
        assert scrub.scrub_again(engine) == 0  # still open
        assert scrub.is_waiting(engine)
        sign_in(client, app, Role.ANALYST)  # and nobody has to wait for the reader

        reader.execute("ROLLBACK")
        reader.close()
        assert scrub.scrub_again(engine) == 1
        assert not left()
        assert not scrub.is_waiting(engine)
        assert scrub.scrub_again(engine) == 0  # nothing to do
        with engine.connect() as connection:  # what it changed for itself is put back
            assert connection.exec_driver_sql("PRAGMA busy_timeout").scalar() == 5000
    engine.dispose()


def test_fnd_11_a_reader_who_soon_ends_is_waited_for(tmp_path: Path) -> None:
    path = tmp_path / "people.db"
    app = make_app(db_url=f"sqlite:///{path}")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        ok(upload(client, admin, "people", [person("C-1", name="Zelda Quux")]), 202)
        reader = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM people").fetchall()
        timer = threading.Timer(0.8, reader.close)
        timer.start()
        ok(client.delete(PEOPLE, headers=admin))
        timer.join()
        assert not any(b"Zelda" in f.read_bytes() for f in tmp_path.iterdir())
        assert not scrub.is_waiting(app.state.engine)
    app.state.engine.dispose()


def test_fnd_11_the_first_scrub_after_a_start_is_always_done(tmp_path: Path) -> None:
    """A server that was stopped while a scrub was waiting does not know that it was."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'x.db'}")
    assert scrub.scrub_again(engine) == 1
    assert scrub.scrub_again(engine) == 0
    engine.dispose()
    memory = create_db_engine("sqlite://")
    assert scrub.scrub_again(memory) == 0


def test_idn_13_deleted_people_are_not_left_in_the_database_files(tmp_path: Path) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path / 'people.db'}")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        rows = [person(f"CAND-{n:03}", name="Zelda Quux", device_id="same-1") for n in range(300)]
        ok(upload(client, admin, "people", rows), 202)

        def left() -> bool:
            return any(b"Zelda" in f.read_bytes() or b"CAND-1" in f.read_bytes()
                       for f in tmp_path.iterdir())  # fmt: skip

        assert left()
        ok(client.delete(PEOPLE, headers=admin))
        assert not left()  # not in the write-ahead log either
    app.state.engine.dispose()


# Hostile text -----------------------------------------------------------------------------------
BROKEN = "a\ud800b"  # half of a character: JSON can carry it, a database cannot
ROWS: dict[str, dict[str, Any]] = {
    "identities": {"source": "aws", "external_id": "a", "name": "A", "owner": "o"},
    "permissions": {"source": "aws", "external_id": "a", "permission": "s3:*", "scope": "x"},
    "roles": {"source": "aws", "external_id": "a", "role": "Admin", "scope": "x"},
    "credentials": {"source": "aws", "external_id": "a", "credential_id": "k", "type": "api_key"},
    "mfa": {"source": "aws", "external_id": "a", "method": "sms"},
    "access_links": {"kind": "member_of", "from_type": "identity", "source": "aws", "from": "a",
                     "to": "ops"},
    "integrations": {"source": "google", "external_id": "x", "vendor": "Zoom", "name": "Zoom",
                     "scopes": "openid", "owner": "o"},
    "hr": {"employee_id": "E", "name": "A", "email": "a@x.test", "department": "d",
           "manager": "m"},
    "infrastructure": {**asset(), "vendor": "v", "address": "x", "log_source_id": "s",
                       "known_exploited": "CVE-2024-0001", "controls": "waf"},
    "people": {**person(), "kind": "candidate", "claimed_country": "US", "seen_country": "US",
               "timezone": "UTC", "uses_vpn": "no", "device_id": "abcd-1", "phone": "+12025550111",
               "payment_account": "abcd-2", "resume_text": "x"},
}  # fmt: skip


@pytest.mark.parametrize("kind", ROWS)
def test_fnd_09_half_a_character_in_any_cell_never_loses_the_file(
    client: TestClient, admin: Headers, kind: str
) -> None:
    if kind in ("permissions", "roles", "credentials", "mfa", "access_links"):
        ok(upload(client, admin, "identities", [ROWS["identities"]]), 202)
    good = ROWS[kind]
    rows = [{**good, column: BROKEN} for column in good] + [
        {**good, "extra": BROKEN}, {**good, BROKEN: "x"}, {**good, "extra": {"deep": [BROKEN]}},
        {**good, "extra": {BROKEN: 1}},
    ]  # fmt: skip
    for row in rows:
        answer = upload(client, admin, kind, [row])
        assert answer.status_code < 500, (row, answer.text)
        assert "\\ud800" not in answer.text
    assert upload(client, admin, kind, [good]).status_code == 202


# Phones, references, clocks, blanks -------------------------------------------------------------
def test_idn_13_two_different_phone_numbers_are_never_the_same(
    client: TestClient, admin: Headers
) -> None:
    rows = [
        person("A", phone="+1 202 555 0111"), person("B", phone="+1 302 555 0111"),
        person("D", phone="+44 20 2555 0111"), person("E", phone="+1 202 555 0111"),
    ]  # fmt: skip
    ok(upload(client, admin, "people", rows), 202)
    found = {k: [s["shared_with"] for s in p["signals"]] for k, p in people(client, admin).items()}
    assert found == {"A": [["E"]], "E": [["A"]], "B": [], "D": []}


def test_idn_13_a_national_number_is_completed_with_the_country_that_is_on_record(
    client: TestClient, admin: Headers
) -> None:
    ok(upload(client, admin, "people", [person("A", claimed_country="US", phone="(202) 555-0111"),
                                        person("B", phone="+1 202 555 0111")]), 202)  # fmt: skip
    assert people(client, admin)["A"]["signals"][0]["shared_with"] == ["B"]
    # the country is not in this file, but it is known
    again = ok(
        upload(client, admin, "people", [person("a", phone="202-555-0111", name="Person A")]), 202
    )
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 1)


def test_idn_13_a_reference_is_the_same_in_capitals(client: TestClient, admin: Headers) -> None:
    ok(upload(client, admin, "people", [person("CAND-9", device_id="abcd1234")]), 202)
    again = ok(upload(client, admin, "people", [person("cand-9", device_id="abcd1234")]), 202)
    assert again["created"] == 0
    (one,) = people(client, admin).values()
    assert (one["reference"], one["signals"]) == ("CAND-9", [])
    twice = ok(upload(client, admin, "people", [person("X-1"), person("x-1")]), 202)
    assert (twice["created"], twice["errors"][0]["code"]) == (1, "duplicate_in_file")
    devices = ok(upload(client, admin, "infrastructure", [asset("ESX-1"), asset("esx-1")]), 202)
    assert (devices["created"], devices["failed"]) == (1, 1)


@pytest.mark.parametrize("word", ["N/A", "-", "unknown", "None", "tbd", "n.a.", "?", " "])
def test_trm_12_a_filler_is_neither_an_owner_nor_a_log_source(
    client: TestClient, admin: Headers, word: str
) -> None:
    ok(upload(client, admin, "infrastructure", [asset(owner=word, log_source_id=word)]), 202)
    page = ok(client.get(ASSETS, headers=admin))
    assert (page["without_owner"], page["without_logs"]) == (1, 1)
    assert (page["items"][0]["owner"], page["items"][0]["log_source_id"]) == (None, None)


def test_trm_12_a_device_that_never_sent_is_not_covered_by_its_neighbour(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    def log(source: str, device: str | None) -> Any:
        return event(NOW - timedelta(hours=1), "root", "login", source_id=source,
                     source_type=SourceType.HYPERVISOR, surface=Surface.HYPERVISOR,
                     device_id=device)  # fmt: skip

    store(app, [log("vc", "esx-1"), log("vc", None), log("plain", None)])
    rows = [asset("esx-1", log_source_id="vc"), asset("esx-2", log_source_id="vc"),
            asset("fw", log_source_id="plain")]  # fmt: skip
    ok(upload(client, admin, "infrastructure", rows), 202)
    found = {i["name"]: i for i in ok(client.get(ASSETS, headers=admin))["items"]}
    assert found["esx-1"]["findings"] == []
    assert found["fw"]["findings"] == []  # this source never says which device it was
    silent = found["esx-2"]
    assert silent["last_event_at"] is None
    assert [f["code"] for f in silent["findings"]] == ["logs_stopped"]
    assert "other devices" in silent["findings"][0]["text"]


# Who decided ------------------------------------------------------------------------------------
def test_idn_13_an_organization_sees_the_platform_team_and_its_own_people(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    boss = sign_in(client, app, Role.ENTERPRISE, DEFAULT, email="boss@tenant.test")
    ok(upload(client, admin, "people", [person("A"), person("B")]), 202)
    ids = {k: p["id"] for k, p in people(client, admin).items()}
    body = {"review": "cleared", "note": "n"}
    ok(client.patch(f"{PEOPLE}/{ids['A']}", json=body, headers=admin))
    own = ok(client.patch(f"{PEOPLE}/{ids['B']}", json=body, headers=boss))
    assert own["reviewed_by"] == "boss@tenant.test"
    assert {k: p["reviewed_by"] for k, p in people(client, boss).items()} == {
        "A": "Platform team", "B": "boss@tenant.test",
    }  # fmt: skip
    assert people(client, admin)["A"]["reviewed_by"] == "admin@example.com"


# Dependency review ------------------------------------------------------------------------------
def test_trm_09_a_page_reads_whole_packages_only_for_itself(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    def send(names: int) -> None:
        lock = {"lockfileVersion": 3, "packages": {
            "": {"dependencies": {f"pkg-{n}-x": "*" for n in range(names)}},
            **{f"node_modules/pkg-{n}-x": {"version": "1.0.0"} for n in range(names)},
        }}  # fmt: skip
        answer = client.post(f"{API}/supply/projects", content=json.dumps(lock),
                             params={"name": "A", "filename": "package-lock.json"},
                             headers={**admin, "Content-Type": "application/json"})  # fmt: skip
        assert answer.status_code == 201, answer.text

    send(1)
    send(1500)
    with recorded(app) as statements:
        page = ok(client.get(f"{API}/supply/review", headers=admin, params={"page": 3}))
    assert (page["total"], len(page["items"])) == (1499, 50)
    assert page["by_code"] == {"new": 1499}
    assert all(i["path"] == [i["package"]] for i in page["items"])
    assert sum("supply_packages" in s for s in statements) <= 5
    everything = [ok(client.get(f"{API}/supply/review", headers=admin,
                                params={"page": n, "page_size": 200}))["items"]
                  for n in range(1, 9)]  # fmt: skip
    names = [i["package"] for part in everything for i in part]
    assert len(names) == len(set(names)) == 1499
    with session_scope(app.state.session_factory) as session:
        assert session.scalar(select(func.count()).select_from(EventRecord)) == 1499


def test_trm_09_many_names_are_looked_up_in_one_pass(app: FastAPI, client: TestClient) -> None:
    """A statement limited to an organization may read all its packages, so there cannot be one
    for every 500 names."""
    many = {("npm", f"n{i}") for i in range(4000)} | {("pypi", "n1")}
    packages = [
        Package(ecosystem, name, "1.0", "1.0", True, True, False, 1, (name,), False, None)  # type: ignore[arg-type]
        for ecosystem, name in [*sorted(many), ("npm", "other"), ("pypi", "n2")]
    ]
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        repository = SupplyRepository(session)
        repository.replace(
            name="many", manifest="m", kind="npm_lock", owner=None, keep_owner=False,
            packages=packages, problems=[], problem_count=0, synthetic=False, now=NOW,
        )  # fmt: skip
        with recorded(app) as asked:
            named = {(p.ecosystem, p.name) for _, p in repository.named(many)}
        with recorded(app) as reviewed:
            rows = {(r[2], r[3]) for r in repository.to_review(many, set(), set(), None)}
    assert named == rows == many
    assert len(asked) <= 2
    assert len(reviewed) <= 3


def test_idn_13_deleting_people_reads_their_events_before_the_lock(
    app: FastAPI, client: TestClient, admin: Headers
) -> None:
    """Fifty thousand events take seconds to look up, and sign-in waits while the lock is held."""
    ok(upload(client, admin, "people", [{"reference": "C-1", "name": "Ana Example"}]), 202)
    with recorded(app) as statements:
        assert ok(client.delete(PEOPLE, headers=admin))["deleted"] == 1
    lock = next(n for n, s in enumerate(statements) if s.startswith("UPDATE organizations"))
    looked_up = [n for n, s in enumerate(statements) if "events.ts" in s and "events.id IN" in s]
    assert looked_up
    assert max(looked_up) < lock
