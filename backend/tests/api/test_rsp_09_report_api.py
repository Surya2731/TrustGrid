"""RSP-09 and UI-11-T02 (server half): downloading the report of an incident."""

import asyncio
import re
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import insert, select

from exposure_helpers import ok, upload
from helpers import make_app
from incident_helpers import API, NOW, detect, escalation, event, machine_login, sign_in, store
from report_helpers import lint_markdown, pdf_pages, raw_get
from response_helpers import act, ask, incident, targets, wait_until_over
from trustgrid.api.downloads import PDFS
from trustgrid.api.routes import reports
from trustgrid.api.routes.reports import gather
from trustgrid.audit.recorder import AuditActor, bind_actor
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.models import AlertRecord, AuditRecord, UserRecord
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.reporting.incident import build_report
from trustgrid.reporting.markdown import to_markdown
from trustgrid.schemas.event import Target
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role

Headers = dict[str, str]


@pytest.fixture
def app() -> FastAPI:
    return make_app(action_mode="approval")


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as running:
        yield running


def report(client: TestClient, who: Headers, incident_id: str, kind: str = "md") -> Any:
    return client.get(f"{API}/incidents/{incident_id}/report", headers=who, params={"format": kind})


def entries(app: FastAPI) -> list[AuditRecord]:
    with session_scope(app.state.session_factory) as session:
        return list(
            session.scalars(select(AuditRecord).where(AuditRecord.action == "report.exported"))
        )


@pytest.fixture
def closed(app: FastAPI, client: TestClient) -> tuple[str, Headers]:
    """An incident that was worked: a run, a note and an end."""
    admin = sign_in(client, app, Role.ADMIN)
    targets(app, ("account", "svc-sync"))
    found = incident(app)
    asked = ask(client, admin, found, "PB-001")
    act(client, admin, asked["id"], "approve")
    wait_until_over(client, admin, asked["id"])
    url = f"{API}/incidents/{found}"
    ok(client.post(f"{url}/notes", headers=admin, json={"text": "Called the owner"}), 201)
    ok(client.patch(url, headers=admin, json={"status": "closed", "resolution": "Key replaced"}))
    return found, admin


def test_rsp_09_t01_report_of_a_closed_incident(
    client: TestClient, closed: tuple[str, Headers], app: FastAPI
) -> None:
    answer = report(client, closed[1], closed[0])
    assert answer.status_code == 200, answer.text
    text = answer.text
    for section in ("Timeline", "Impact", "Actions taken", "Recommendations"):
        assert f"\n## {section}\n" in text
    for expected in (
        "Key replaced", "Called the owner", "RUN-0001", "svc-sync", "203.0.113.9", "DR-011",
        "no real system was changed", "Replace the keys and secrets of the machine account",
    ):  # fmt: skip
        assert expected in text, expected
    assert "Not final" not in text
    [entry] = entries(app)
    assert entry.target_id == closed[0]
    assert entry.after == {"reference": "INC-0001", "format": "md"}
    assert entry.organization_id == DEFAULT


def test_rsp_09_t02_markdown_lint_passes(client: TestClient, closed: tuple[str, Headers]) -> None:
    assert lint_markdown(report(client, closed[1], closed[0]).text) == []


def test_rsp_09_t03_pdf_opens_with_at_least_one_page(
    client: TestClient, closed: tuple[str, Headers]
) -> None:
    answer = report(client, closed[1], closed[0], "pdf")
    assert answer.status_code == 200
    assert pdf_pages(answer.content) >= 1


@pytest.mark.parametrize(("kind", "media"), [("md", "text/markdown"), ("pdf", "application/pdf")])
def test_ui_11_t02_report_downloads(
    client: TestClient, closed: tuple[str, Headers], kind: str, media: str
) -> None:
    answer = report(client, closed[1], closed[0], kind)
    assert answer.headers["content-type"].split(";")[0] == media
    assert (
        answer.headers["content-disposition"]
        == f'attachment; filename="incident-INC-0001-default.{kind}"'
    )
    assert answer.headers["x-content-type-options"] == "nosniff"
    assert answer.headers["cache-control"] == "no-store"
    assert int(answer.headers["content-length"]) == len(answer.content)


def test_an_open_incident_is_marked_not_final(client: TestClient, app: FastAPI) -> None:
    found = incident(app)
    assert "**Not final.**" in report(client, sign_in(client, app), found).text


@pytest.mark.parametrize("role", list(Role))
def test_who_may_take_a_report(client: TestClient, app: FastAPI, role: Role) -> None:
    found = incident(app)
    who = sign_in(client, app, role, DEFAULT if role in ORGANIZATION_ROLES else None)
    may = Permission.REPORTS_EXPORT in permissions_of(role)
    for kind in ("md", "pdf"):
        assert report(client, who, found, kind).status_code == (200 if may else 403)
    assert len(entries(app)) == (2 if may else 0)


def test_wrong_questions(client: TestClient, app: FastAPI) -> None:
    found = incident(app)
    who = sign_in(client, app)
    assert report(client, {}, found).status_code == 401
    assert report(client, who, "no-such-incident").status_code == 404
    assert report(client, who, found, "docx").status_code == 422
    assert entries(app) == []


def test_another_organization_gets_nothing(client: TestClient, app: FastAPI) -> None:
    found = incident(app)
    admin = sign_in(client, app, Role.ADMIN)
    other = ok(client.post(f"{API}/organizations", headers=admin, json={"name": "Other"}), 201)
    outsider = sign_in(client, app, Role.ENTERPRISE, other["id"], email="boss@other.test")
    assert report(client, outsider, found).status_code == 404
    assert report(client, {**admin, "X-Organization": other["id"]}, found).status_code == 404
    assert entries(app) == []


def test_an_organization_is_not_told_who_works_at_the_platform(
    client: TestClient, closed: tuple[str, Headers], app: FastAPI
) -> None:
    boss = sign_in(client, app, Role.ENTERPRISE, DEFAULT, email="boss@corp.test")
    text = report(client, boss, closed[0]).text
    assert "admin@example.com" not in text
    assert "Platform team" in text
    assert "boss@corp.test" in text  # who made the report


def test_text_from_a_log_stays_text(client: TestClient, app: FastAPI) -> None:
    name = "<img src=x>[a](https://evil.example)`\n# svc"
    found = incident(app, machine_login(NOW - timedelta(hours=2), name))
    who = sign_in(client, app)
    text = report(client, who, found).text
    assert lint_markdown(text) == []
    assert "svc" in text
    assert pdf_pages(report(client, who, found, "pdf").content) >= 1


def test_registered_people_are_named_only_to_roles_that_may_see_them(
    client: TestClient, app: FastAPI
) -> None:
    """Every role that may export may also see people today. The report does not count on it."""
    admin = sign_in(client, app, Role.ADMIN)
    rows = [
        {"reference": r, "name": n, "device_id": "laptop-77aa"}
        for r, n in (("CAND-7431", "Zed Quill"), ("CAND-8852", "Mara Finch"))
    ]
    ok(upload(client, admin, "people", rows), 202)
    detect(app, now=datetime.now(UTC))
    alerts = ok(client.get(f"{API}/alerts", headers=admin))["items"]
    mine = [a["id"] for a in alerts if a["rule_id"].startswith("DR-027")]
    assert mine
    made = next((a["incident_id"] for a in alerts if a["incident_id"]), None)
    if made is None:
        body = {"alert_ids": mine, "title": "Is Zed Quill also CAND-8852?"}
        made = ok(client.post(f"{API}/incidents", headers=admin, json=body), 201)["id"]
    ok(client.post(f"{API}/incidents/{made}/notes", headers=admin,
                   json={"text": "Mara Finch is CAND-8852"}), 201)  # fmt: skip
    ask(client, admin, made, "PB-001", dry_run=True)
    assert "CAND-8852" in report(client, admin, made).text

    sign_in(client, app, Role.VIEWER)
    with app.state.session_factory() as session:
        user = session.scalars(select(UserRecord).where(UserRecord.role == Role.VIEWER.value)).one()
        bind_actor(session, AuditActor(user.id, user.email, user.role))

        class Asked:
            """What the report reads of a request and of who asks."""

            def __init__(self) -> None:
                self.app, self.user = app, user

        case = gather(Asked(), session, Asked(), made, NOW)  # type: ignore[arg-type]
        text = to_markdown(build_report(case))
    for secret in ("CAND-", "Zed Quill", "Mara Finch"):
        assert secret not in text
    assert "Registered people" in text


def test_older_runs_are_left_out_and_counted(
    client: TestClient, app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    found, who = incident(app), sign_in(client, app)
    for _ in range(3):
        ask(client, who, found, "PB-001", dry_run=True)
    monkeypatch.setattr("trustgrid.reporting.gather.MOST_RUNS", 2)
    text = report(client, who, found).text
    assert "1 older runs are left out here" in text
    assert "**RUN-0001" not in text
    assert text.index("**RUN-0002") < text.index("**RUN-0003")


def part(text: str, name: str) -> str:
    return text.split(f"\n## {name}\n")[1].split("\n## ")[0]


def test_a_theft_among_hundreds_of_more_urgent_alerts_is_not_missed(
    client: TestClient, app: FastAPI
) -> None:
    who = sign_in(client, app)
    found = incident(app, escalation(NOW - timedelta(hours=2), src_ip="203.0.113.9"))
    with session_scope(app.state.session_factory) as session:
        one = session.scalars(select(AlertRecord)).one()
        base = {c.key: getattr(one, c.key) for c in AlertRecord.__table__.columns}

        def another(**more: Any) -> dict[str, Any]:
            return {**base, "id": str(uuid.uuid4()), "fingerprint": uuid.uuid4().hex, **more}

        rows = [another() for _ in range(205)]
        rows.append(
            another(rule_id="DR-013B", rule_name="Mass export", tactic="exfiltration",
                    severity="medium", priority=1, message="bob: 9 GB copied",
                    event_ids=[], event_count=0,
                    evidence={"who": "bob", "devices": ["ws-far"], "addresses": ["198.51.100.7"],
                              "targets": ["payroll"]})
        )  # fmt: skip
        session.execute(insert(AlertRecord), rows)
        scope_session(session, DEFAULT)
        IncidentRepository(session).recount([found], [], noticed=lambda at: at)
    text = report(client, who, found).text
    impact = part(text, "Impact")
    assert "No alert says that data left" not in text
    for expected in ("9 GB copied", "payroll", "ws-far", "198.51.100.7"):
        assert expected in impact, expected
    assert "DR-013B" in part(text, "Recommendations")
    assert "Only the 200 most urgent of 207 alerts" in part(text, "Timeline")


def test_logs_of_long_ago_do_not_make_the_alert_old(client: TestClient, app: FastAPI) -> None:
    store(app, machine_login(NOW - timedelta(days=20), src_ip="203.0.113.9"))
    detect(app, days=30)
    who = sign_in(client, app)
    one = ok(client.get(f"{API}/alerts", headers=who))["items"][0]
    raised = datetime.fromisoformat(one["detected_at"])
    assert raised - datetime.fromisoformat(one["fired_at"]) > timedelta(days=1)
    text = report(client, who, one["incident_id"]).text
    assert f"**{raised:%Y-%m-%d %H:%M}** TRUSTGRID raised the first alert" in text
    assert "The condition of a rule was met for the first time" in text


def test_nobody_is_named_under_impact_once_every_alert_is_dismissed(
    client: TestClient, app: FastAPI
) -> None:
    who = sign_in(client, app)
    found = incident(app, machine_login(NOW - timedelta(hours=2), "jane.doe", src_ip="203.0.113.9"))
    assert "jane.doe" in part(report(client, who, found).text, "Impact")
    for one in ok(client.get(f"{API}/alerts", headers=who))["items"]:
        ok(client.patch(f"{API}/alerts/{one['id']}", headers=who,
                        json={"status": "dismissed", "reason": "expected"}))  # fmt: skip
    impact = part(report(client, who, found).text, "Impact")
    assert "jane.doe" not in impact
    assert "203.0.113.9" not in impact


def test_a_pdf_holds_no_connection_and_only_a_few_wait(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On a file, as the product runs: in memory there is only one connection."""
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    going, go_on = threading.Semaphore(0), threading.Event()

    def slow(_: Any) -> bytes:
        going.release()
        assert go_on.wait(30)
        return b"%PDF-"

    monkeypatch.setattr(reports, "to_pdf", slow)
    with TestClient(app, raise_server_exceptions=False) as client:
        found = incident(app)
        people = [sign_in(client, app, email=f"{n}@few.test") for n in range(3)]
        done: list[int] = []
        threads = [
            threading.Thread(
                target=lambda w=w: done.append(report(client, w, found, "pdf").status_code)
            )
            for w in (people[0], people[0], people[1], people[1])
        ]
        try:
            for t in threads:
                t.start()
            assert all(going.acquire(timeout=20) for _ in threads)
            assert app.state.engine.pool.checkedout() == 0
            for who in (people[0], people[2]):  # has two already; every place is taken
                refused = report(client, who, found, "pdf")
                assert refused.status_code == 503
                assert refused.json()["code"] == "too_busy"
                assert int(refused.headers["retry-after"]) > 0
            assert report(client, people[0], found).status_code == 200  # Markdown is quick
        finally:
            go_on.set()
            for t in threads:
                t.join(30)
        assert done == [200] * 4
        assert PDFS.in_use == 0
        assert report(client, people[2], found, "pdf").status_code == 200


def test_a_pdf_that_fails_keeps_no_place(
    client: TestClient, app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    def breaks(_: Any) -> bytes:
        raise RuntimeError

    who, found = sign_in(client, app), incident(app)
    monkeypatch.setattr(reports, "to_pdf", breaks)
    for _ in range(3):
        assert report(client, who, found, "pdf").status_code == 500
        assert report(client, who, "no-such-incident", "pdf").status_code == 404
    assert PDFS.in_use == 0


def test_a_pdf_that_nobody_reads_holds_no_place(tmp_path: Any) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    with TestClient(app, raise_server_exceptions=False) as client:
        found, who = incident(app), sign_in(client, app)

        async def run() -> None:
            stalled = []
            for _ in range(5):  # more than there are places
                reached = asyncio.Event()

                async def send(message: Any, reached: Any = reached) -> None:
                    if message["type"] == "http.response.start":
                        assert message["status"] == 200
                    else:
                        reached.set()
                        await asyncio.Event().wait()

                path = f"{API}/incidents/{found}/report"
                stalled.append(asyncio.create_task(raw_get(app, who, path, send, "format=pdf")))
                await asyncio.wait_for(reached.wait(), 20)
                assert PDFS.in_use == 0
                assert app.state.engine.pool.checkedout() == 0
            for task in stalled:
                assert not task.done()
                task.cancel()
            await asyncio.gather(*stalled, return_exceptions=True)

        asyncio.run(run())


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Northwind Traders", "incident-INC-0001-northwind-traders.md"),
        ('A"; filename="x.exe', "incident-INC-0001-a-filename-x-exe.md"),
        ("../../etc/passwd", "incident-INC-0001-etc-passwd.md"),
        ("北风贸易", "incident-INC-0001.md"),  # the report itself has the name
        ("Zürich & Söhne", "incident-INC-0001-zurich-sohne.md"),
        ("x" * 100, f"incident-INC-0001-{'x' * 60}.md"),
    ],
)
def test_the_file_and_its_head_say_whose_incident_it_is(
    client: TestClient, app: FastAPI, name: str, expected: str
) -> None:
    """INC-0001 is in every organization."""
    admin = sign_in(client, app, Role.ADMIN)
    other = ok(client.post(f"{API}/organizations", headers=admin, json={"name": name}), 201)
    store(app, machine_login(NOW - timedelta(hours=2)), other["id"])
    detect(app, other["id"])
    who = {**admin, "X-Organization": other["id"]}
    [one] = ok(client.get(f"{API}/incidents", headers=who))["items"]
    answer = report(client, who, one["id"])
    assert answer.headers["content-disposition"] == f'attachment; filename="{expected}"'
    assert "**Organization:**" in answer.text.split("## Summary")[0]


def test_an_account_the_attacker_made_is_under_impact(client: TestClient, app: FastAPI) -> None:
    when, new = NOW - timedelta(hours=2), Target(type="User", id="backup.op@corp.example")
    who = {"who": "00uann00000000000000", "name": "ann@corp.example", "target": new}
    steps = [
        event(when, action="user_lifecycle_create", **who),
        event(when + timedelta(minutes=1), action="user_account_privilege_grant", **who),
    ]
    found = incident(app, steps)
    impact = part(report(client, sign_in(client, app), found).text, "Impact")
    impact = re.sub(r"[`\\]", "", impact)
    [line] = [x for x in impact.splitlines() if "**Accounts:**" in x]
    assert line.endswith(
        "backup.op@corp.example (was created or changed), ann@corp.example (acted)"
    )
    assert line.count("backup.op") == 1


def test_a_false_positive_is_not_told_to_end_sessions(
    client: TestClient, closed: tuple[str, Headers]
) -> None:
    url, admin = f"{API}/incidents/{closed[0]}", closed[1]
    advice = "Replace the keys and secrets of the machine account"
    assert advice in report(client, admin, closed[0]).text
    ok(client.patch(url, headers=admin, json={"status": "investigating"}))
    assert "The incident is still being investigated." in report(client, admin, closed[0]).text
    ok(
        client.patch(
            url,
            headers=admin,
            json={"status": "closed", "resolution": "False positive: a planned job."},
        )
    )
    text = report(client, admin, closed[0]).text
    assert advice not in text
    assert "closed as a false positive" in part(text, "Recommendations")
