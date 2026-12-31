"""UI-11 (server half): lists as CSV files."""

import asyncio
import csv
import io
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, get_args

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from exposure_helpers import ok, two_organizations, upload
from helpers import make_app
from incident_helpers import API, NOW, detect, logging_off, machine_login, sign_in, store
from report_helpers import raw_get
from response_helpers import ask
from trustgrid.api import exports
from trustgrid.api.downloads import EXPORTS
from trustgrid.api.routes import platform
from trustgrid.api.schemas_platform import ExportKind
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.db.models import AuditRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role

Headers = dict[str, str]
KINDS: tuple[str, ...] = get_args(ExportKind)
NOBODY = {  # filters that rightly find nothing here
    ("incidents", "closed"), ("incidents", "nobody"), ("runs", "failed"),
    ("alerts", "low"), ("packages", "high"),
}  # fmt: skip
FORMULA = "=cmd|' /C calc'!A0"
LISTS = {  # where the same rows are shown, and the filters of the export in that route's words
    "identities": ("/identities", {"sort": "risk"}),
    "findings": ("/identities/risk", {}),
    "integrations": ("/integrations", {}),
    "incidents": ("/incidents", {}),
    "alerts": ("/alerts", {}),
    "packages": ("/supply/findings", {}),
    "infrastructure": ("/infrastructure", {}),
    "runs": ("/runs", {}),
    "audit": ("/audit", {}),
}
COLUMNS = {
    "identities": "name external_id source class enabled owner last_login account_created "
    "risk_level risk_score stale synthetic organization id",
    "findings": "name external_id source class enabled level score top_category top_reason "
    "organization identity_id",
    "integrations": "name vendor source kind external_id enabled risk scope_count "
    "unrecognised_scopes finding_count worst_severity owner granted_by granted_at last_used "
    "usage_known organization id",
    "incidents": "reference title status severity priority entities surfaces labels alert_count "
    "first_seen last_seen opened_at contained_at closed_at time_to_exfil_minutes assignee_email "
    "synthetic organization organization_id id",
    "alerts": "rule_id rule_name severity priority status status_reason entity message technique "
    "tactic surfaces sources first_seen last_seen detected_at event_count occurrences "
    "incident_reference synthetic organization organization_id id",
    "packages": "project owner ecosystem package version requirement direct path severity kind "
    "advisory_id aliases title fixed_in certain organization organization_id project_id",
    "infrastructure": "name kind vendor product version address owner environment "
    "internet_facing log_source_id last_event_at known_exploited controls findings synthetic "
    "organization organization_id id",
    "runs": "reference playbook_id playbook_name playbook_version incident_reference status "
    "dry_run live started_by_rule affected blocked_reasons requested_by decided_by "
    "decision_reason created_at finished_at organization organization_id id",
    "audit": "seq occurred_at action actor_email actor_role target_type target_id before after "
    "organization organization_id request_id id",
}


def text_of(answer: Any) -> str:
    """The rows without the byte order mark, which every file begins with."""
    text: str = answer.content.decode("utf-8")
    assert text.startswith("\ufeff")
    return text[1:]


@dataclass
class World:
    app: FastAPI
    client: TestClient
    admin: Headers  # every organization
    a: Headers
    b: Headers

    def get(self, who: Headers, kind: str, **query: Any) -> Any:
        return self.client.get(f"{API}/exports/{kind}", headers=who, params=query)

    def rows(self, who: Headers, kind: str, **query: Any) -> list[dict[str, str]]:
        answer = self.get(who, kind, **query)
        assert answer.status_code == 200, answer.text
        return list(csv.DictReader(io.StringIO(text_of(answer), newline="")))

    def shown(self, who: Headers, of: str, /, **query: Any) -> list[str]:
        path, always = LISTS[of]
        most = {} if of == "infrastructure" else {"page_size": 200}
        body = ok(self.client.get(f"{API}{path}", headers=who, params={**always, **most, **query}))
        return [str(i[key_of(of)]) for i in body["items"]]


def key_of(kind: str) -> str:
    return {"findings": "identity_id", "packages": "advisory_id"}.get(kind, "id")


def identity(login: str, **more: Any) -> dict[str, Any]:
    return {"source": "idp", "external_id": login, "name": login, "identity_class": "human",
            "enabled": True, "last_login": "2024-01-01T00:00:00Z", **more}  # fmt: skip


def integration(name: str, **more: Any) -> dict[str, Any]:
    return {"source": "slack", "external_id": name, "name": name, "vendor": "Acme",
            "kind": "oauth_app", "scopes": ["admin"], "enabled": True, **more}  # fmt: skip


def loaded(answer: Any) -> None:
    """An import with refused rows is still a 202, and a list without them proves nothing."""
    assert ok(answer, 202)["failed"] == 0, answer.text


@pytest.fixture(scope="module")
def world() -> Iterator[World]:
    app = make_app(action_mode="approval")
    with TestClient(app, raise_server_exceptions=False) as client:
        w = World(app, client, *two_organizations(client, app))
        for who, mark in ((w.a, "a"), (w.b, "b")):
            org = who["X-Organization"]
            people = [
                identity(f"ann-{mark}"),
                identity(f"bot-{mark}", identity_class="machine", source="aws"),
                identity(f"off-{mark}", enabled=False),
                identity(f"formula-{mark}", name=FORMULA, owner="@SUM(A1)"),
            ]
            for source in ("idp", "aws"):
                mine = [p for p in people if p["source"] == source]
                loaded(upload(client, who, "identities", mine))
            apps = [
                integration(f"app-{mark}"),
                integration(f"key-{mark}", kind="api_key"),
                integration(
                    f"calm-{mark}", scopes=["users:read"], owner="ann", granted_by="ann",
                    granted_at="2026-12-01T00:00:00Z", last_used="2026-12-20T00:00:00Z",
                ),
            ]  # fmt: skip
            loaded(upload(client, who, "integrations", apps))
            devices = [
                {"name": f"{name}-{mark}", "kind": kind, "internet_facing": True}
                for name, kind in (("esx", "hypervisor"), ("vpn", "vpn"))
            ]
            loaded(upload(client, who, "infrastructure", devices))
            ok(
                client.post(f"{API}/supply/projects", content="requests==2.28.1\njinja2==2.10\n",
                            params={"name": f"shop-{mark}", "filename": "requirements.txt"},
                            headers={**who, "Content-Type": "text/plain"}), 201,
            )  # fmt: skip
            when = NOW - timedelta(hours=2)
            store(app, machine_login(when, f"svc-{mark}", source_id="o"), org)
            store(app, logging_off(when - timedelta(days=2), f"root-{mark}"), org)
            detect(app, org)
            found = ok(client.get(f"{API}/incidents", headers=who))["items"]
            for one in found:
                ask(client, who, one["id"], "PB-001", dry_run=True)
        yield w


def test_every_kind_is_tested() -> None:
    assert set(KINDS) == set(LISTS) == set(COLUMNS) == set(exports.EXPORTS)


@pytest.mark.parametrize("kind", KINDS)
def test_ui_11_t01_csv_has_the_expected_columns_and_every_row(world: World, kind: str) -> None:
    shown = world.shown(world.a, kind)
    answer = world.get(world.a, kind)
    assert answer.status_code == 200, answer.text
    assert answer.headers["content-type"] == "text/csv; charset=utf-8"
    assert answer.headers["content-disposition"].startswith(
        f'attachment; filename="trustgrid-{kind}-20'
    )
    assert answer.headers["cache-control"] == "no-store"
    assert int(answer.headers["content-length"]) == len(answer.content)
    lines = list(csv.reader(io.StringIO(text_of(answer), newline="")))
    assert lines[0] == COLUMNS[kind].split()
    assert shown
    rows = [dict(zip(lines[0], line, strict=True)) for line in lines[1:]]
    assert [r[key_of(kind)] for r in rows] == shown


@pytest.mark.parametrize(
    ("kind", "given", "same_as"),
    [
        ("identities", {"q": "ANN"}, {"search": "ANN"}),
        ("identities", {"source": "aws"}, {"source": "aws"}),
        ("identities", {"status": "disabled"}, {"enabled": False}),
        ("identities", {"status": "enabled"}, {"enabled": True}),
        ("identities", {"status": "stale"}, {"stale": True}),
        ("identities", {"identity_class": "machine"}, {"class": "machine"}),
        ("findings", {"severity": "low"}, {"level": "low"}),
        ("findings", {"source": "aws"}, {"source": "aws"}),
        ("findings", {"identity_class": "human"}, {"class": "human"}),
        ("integrations", {"q": "app"}, {"search": "app"}),
        ("integrations", {"type": "api_key"}, {"kind": "api_key"}),
        ("integrations", {"severity": "critical"}, {"risk": "critical"}),
        ("integrations", {"status": "flagged"}, {"flagged": True}),
        ("integrations", {"status": "not_flagged"}, {"flagged": False}),
        ("integrations", {"source": "slack"}, {"source": "slack"}),
        ("incidents", {"q": "svc"}, {"q": "svc"}),
        ("incidents", {"status": "closed"}, {"status": "closed"}),
        ("incidents", {"status": "active"}, {"active": True}),
        ("incidents", {"severity": "high"}, {"severity": "high"}),
        ("incidents", {"assignee": "none"}, {"assignee": "none"}),
        ("incidents", {"assignee": "nobody"}, {"assignee": "nobody"}),
        ("alerts", {"q": "root"}, {"entity": "root"}),
        ("alerts", {"status": "open"}, {"status": "open"}),
        ("alerts", {"severity": "high"}, {"severity": "high"}),
        ("alerts", {"severity": "low"}, {"severity": "low"}),
        ("alerts", {"rule_id": "DR-011"}, {"rule_id": "DR-011"}),
        ("packages", {"q": "jinja"}, {"q": "jinja"}),
        ("packages", {"severity": "medium"}, {"severity": "medium"}),
        ("packages", {"severity": "high"}, {"severity": "high"}),
        ("infrastructure", {"type": "vpn"}, {"kind": "vpn"}),
        ("runs", {"status": "done"}, {"status": "done"}),
        ("runs", {"status": "failed"}, {"status": "failed"}),
    ],
)
def test_filters_mean_what_they_mean_in_the_list(
    world: World, kind: str, given: dict[str, Any], same_as: dict[str, Any]
) -> None:
    rows = world.rows(world.a, kind, **given)
    assert [r[key_of(kind)] for r in rows] == world.shown(world.a, kind, **same_as)
    if (kind, *given.values()) not in NOBODY:
        assert rows, "nothing was found, so nothing was compared"


def test_runs_and_alerts_of_one_incident(world: World) -> None:
    one = world.shown(world.a, "incidents")[0]
    for kind in ("runs", "alerts"):
        found = [r["id"] for r in world.rows(world.a, kind, incident_id=one)]
        assert len(found) == 1
        assert found == world.shown(world.a, kind, incident_id=one)


def test_the_audit_log_by_the_start_of_an_action(world: World) -> None:
    rows = world.rows(world.a, "audit", q="import.")
    assert rows
    assert {r["action"] for r in rows} == {"import.created"}


@pytest.mark.parametrize(
    ("kind", "query"),
    [
        ("identities", {"severity": "high"}),
        ("infrastructure", {"q": "esx"}),
        ("runs", {"assignee": "none"}),
        ("incidents", {"status": "gone"}),
        ("alerts", {"status": "active"}),
        ("audit", {"status": "done"}),
        ("infrastructure", {"type": "fridge"}),
        ("identities", {"q": "a\x00b"}),
        ("alerts", {"q": "x" * 201}),
        ("incidents", {"rule_id": "DR-001"}),
        ("everything", {}),
    ],
)
def test_a_filter_the_list_does_not_have_is_refused(
    world: World, kind: str, query: dict[str, Any]
) -> None:
    answer = world.get(world.a, kind, **query)
    assert answer.status_code == 422, answer.text
    assert set(answer.json()) == {"code", "message", "details", "request_id"}


def test_a_filter_left_empty_is_no_filter(world: World) -> None:
    assert len(world.rows(world.a, "incidents", q="", rule_id="")) == 2


@pytest.mark.parametrize("role", list(Role))
def test_who_may_export_what(world: World, role: Role) -> None:
    """Both are needed: leave to export, and leave to see the list."""
    org = world.a["X-Organization"]
    who = sign_in(
        world.client, world.app, role, org if role in ORGANIZATION_ROLES else None,
        email=f"{role.value}@export.test",
    )  # fmt: skip
    if role not in ORGANIZATION_ROLES:
        who["X-Organization"] = org
    allowed = permissions_of(role)
    for kind in KINDS:
        may = {Permission.REPORTS_EXPORT, exports.EXPORTS[kind].needs} <= allowed  # type: ignore[index]
        assert world.get(who, kind).status_code == (200 if may else 403), (role, kind)
    assert world.get({}, "alerts").status_code == 401


def test_the_audit_log_is_not_for_everybody_who_may_export() -> None:
    needed = exports.EXPORTS["audit"].needs
    may = {r for r in Role if {Permission.REPORTS_EXPORT, needed} <= permissions_of(r)}
    assert may == {Role.ADMIN, Role.AUDITOR}


@pytest.mark.parametrize("kind", KINDS)
def test_organizations_stay_apart(world: World, kind: str) -> None:
    a, b = world.get(world.a, kind).text, world.get(world.b, kind).text
    for name in ("ann", "bot", "svc", "root", "app", "key", "esx", "vpn", "shop"):
        assert f"{name}-b" not in a
        assert f"{name}-a" not in b
    ids = [{r[key_of(kind)] for r in world.rows(w, kind)} for w in (world.a, world.b)]
    if kind != "packages":  # the same advisory can be in both
        assert ids[0].isdisjoint(ids[1])
    boss = sign_in(world.client, world.app, Role.ENTERPRISE, world.b["X-Organization"],
                   email=f"boss-{kind}@b.test")  # fmt: skip
    answer = world.get({**boss, "X-Organization": world.a["X-Organization"]}, kind)
    assert answer.status_code == (403 if kind == "audit" else 200)
    if answer.status_code == 200:
        rows = csv.DictReader(io.StringIO(text_of(answer)))
        assert "-a" not in "".join(r.get("name", "") for r in rows)


def test_names_that_look_like_formulas_are_only_text(world: World) -> None:
    [row] = [r for r in world.rows(world.a, "identities") if r["external_id"] == "formula-a"]
    assert row["name"] == f"'{FORMULA}"
    assert row["owner"] == "'@SUM(A1)"


def test_an_organization_is_not_told_who_works_at_the_platform(world: World) -> None:
    boss = sign_in(world.client, world.app, Role.ENTERPRISE, world.a["X-Organization"],
                   email="names@a.test")  # fmt: skip
    assert {r["requested_by"] for r in world.rows(boss, "runs")} == {"Platform team"}
    assert {r["requested_by"] for r in world.rows(world.a, "runs")} == {"admin@example.com"}


def test_every_export_is_audited_without_what_was_searched_for(world: World) -> None:
    def written() -> list[AuditRecord]:
        with session_scope(world.app.state.session_factory) as session:
            query = select(AuditRecord).where(AuditRecord.action == "list.exported")
            return list(session.scalars(query.order_by(AuditRecord.seq)))

    before = len(written())
    assert len(world.rows(world.a, "identities", q="ann-a", status="enabled")) == 1
    world.get(world.a, "identities", severity="high")  # refused, so nothing left
    [entry] = written()[before:]
    assert (entry.target_type, entry.target_id) == ("export", "identities")
    assert entry.after == {"rows": 1, "filters": ["q", "status"]}
    assert entry.actor_email == "admin@example.com"
    assert entry.organization_id == world.a["X-Organization"]


def test_a_long_list_comes_whole_and_in_order(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    whole = {k: [r["id"] for r in world.rows(world.admin, k)] for k in ("alerts", "incidents")}
    monkeypatch.setattr(exports, "AT_ONCE", 1)
    for kind, ids in whole.items():
        assert len(ids) == 4
        assert [r["id"] for r in world.rows(world.admin, kind)] == ids
    assert len(world.rows(world.admin, "runs")) == 4


def test_the_log_does_not_list_its_own_export(world: World) -> None:
    before = world.rows(world.a, "audit")
    after = world.rows(world.a, "audit")
    assert [r["seq"] for r in after[1:]] == [r["seq"] for r in before]
    assert (after[0]["action"], after[0]["target_id"]) == ("list.exported", "audit")
    assert after[0]["after"] == f"rows={len(before)}; filters="


def test_a_problem_half_way_is_an_error_and_not_a_short_file(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    real, calls = exports.list_alerts, 0

    def breaks(*args: Any, **more: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls > 1:
            raise RuntimeError("the disk is gone")
        return real(*args, **more)

    monkeypatch.setattr(exports, "AT_ONCE", 1)
    monkeypatch.setattr(exports, "list_alerts", breaks)
    answer = world.get(world.a, "alerts")
    assert answer.status_code == 500
    assert "disk" not in answer.text
    monkeypatch.undo()
    assert len(world.rows(world.a, "alerts")) == 2  # and the next one works


def test_a_list_does_not_move_while_it_is_read(tmp_path: Any) -> None:
    """Somebody else changes the order between two pages. On a file, as the product runs."""
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    with TestClient(app, raise_server_exceptions=False) as client:
        who = sign_in(client, app)
        for n in range(3):
            store(app, machine_login(NOW - timedelta(days=n), f"svc-{n}"))
        detect(app)
        real, calls = exports.list_alerts, 0

        def meanwhile(*args: Any, **more: Any) -> Any:
            nonlocal calls
            calls += 1
            page = real(*args, **more)
            if calls == 1:
                with session_scope(app.state.session_factory) as session:
                    session.execute(text("UPDATE alerts SET priority = 0 WHERE id = :i"),
                                    {"i": page.items[0].id})  # fmt: skip
            return page

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(exports, "AT_ONCE", 1)
            patch.setattr(exports, "list_alerts", meanwhile)
            answer = client.get(f"{API}/exports/alerts", headers=who)
        assert answer.status_code == 200, answer.text
        ids = [r["id"] for r in csv.DictReader(io.StringIO(text_of(answer)))]
        assert calls == 3
        assert len(set(ids)) == len(ids) == 3


@pytest.mark.parametrize("name", ["entity", "since", "severety", "page", "Q", "format"])
def test_a_filter_that_does_not_exist_is_refused(world: World, name: str) -> None:
    for kind in KINDS:
        answer = world.get(world.a, kind, **{name: "high"})
        assert answer.status_code == 422, (kind, name)
        assert name in answer.json()["message"]


def test_a_filter_given_twice_is_refused(world: World) -> None:
    url = f"{API}/exports/alerts?severity=high&severity=low"
    assert world.client.get(url, headers=world.a).status_code == 422


@pytest.mark.parametrize("kind", ["identities", "integrations", "incidents", "alerts", "packages"])
@pytest.mark.parametrize("q", ["a\u00a0b", "\u202ea", "a\u200bb", "a\x07b", "a\x7fb", "\u00a0"])
def test_a_search_is_refused_only_where_the_list_refuses_it(
    world: World, kind: str, q: str
) -> None:
    word = {"identities": "search", "integrations": "search", "alerts": "entity"}.get(kind, "q")
    shown = world.client.get(f"{API}{LISTS[kind][0]}", headers=world.a, params={word: q})
    answer = world.get(world.a, kind, q=q)
    assert answer.status_code == shown.status_code
    if shown.status_code == 200:
        assert len(world.rows(world.a, kind, q=q)) == shown.json()["total"]


def test_only_a_few_exports_at_once_and_not_all_for_one(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On a file, as the product runs: in memory all requests share one connection."""
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    going, go_on = threading.Semaphore(0), threading.Event()
    real = platform.write_csv

    def slow(*args: Any) -> Any:
        going.release()
        assert go_on.wait(30)
        return real(*args)

    monkeypatch.setattr(platform, "write_csv", slow)
    with TestClient(app, raise_server_exceptions=False) as client:

        def export(who: Headers) -> Any:
            return client.get(f"{API}/exports/alerts", headers=who)

        _, a, b = two_organizations(client, app)
        organizations = [w["X-Organization"] for w in (a, a, b, b)]
        bosses = [
            sign_in(client, app, Role.ENTERPRISE, org, email=f"{n}@few.test")
            for n, org in enumerate(organizations)
        ]
        done: list[int] = []
        # Staff count alone, so these are three owners with two each: all six places.
        threads = [
            threading.Thread(target=lambda w=w: done.append(export(w).status_code))
            for w in (*bosses, a, a)
        ]
        try:
            for t in threads[:2]:
                t.start()
            assert all(going.acquire(timeout=20) for _ in range(2))
            refused = export(bosses[0])
            assert refused.status_code == 503
            assert refused.json()["code"] == "too_busy"
            assert int(refused.headers["retry-after"]) > 0
            for t in threads[2:]:
                t.start()
            assert all(going.acquire(timeout=20) for _ in range(4))
            analyst = sign_in(client, app, email="late@few.test")
            assert export(analyst).status_code == 503
            assert client.get(f"{API}/alerts", headers=analyst).status_code == 200
        finally:
            go_on.set()
            for t in threads:
                if t.ident is not None:
                    t.join(30)
        assert done == [200] * 6
        assert EXPORTS.in_use == 0


def test_an_export_that_is_refused_or_fails_keeps_no_place(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    def breaks(*_: Any) -> Any:
        raise RuntimeError

    viewer = sign_in(world.client, world.app, Role.VIEWER, email="v@few.test")
    analyst = sign_in(world.client, world.app, Role.ANALYST, email="a@few.test")
    for _ in range(3):
        assert world.get(viewer, "alerts").status_code == 403
        assert world.get(analyst, "audit").status_code == 403
        assert world.get(analyst, "alerts", status="gone").status_code == 422
    monkeypatch.setattr(platform, "write_csv", breaks)
    for _ in range(3):
        assert world.get(analyst, "alerts").status_code == 500
    assert EXPORTS.in_use == 0


def test_a_client_that_goes_away_keeps_nothing(tmp_path: Any) -> None:
    """Through the whole app, on a file, as the product runs. The place and the database
    connection are back before the first byte is sent."""
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    with TestClient(app, raise_server_exceptions=False) as client:
        who = sign_in(client, app)
        seen: list[tuple[int, int]] = []

        async def send(message: Any) -> None:
            if message["type"] == "http.response.body":
                seen.append((app.state.engine.pool.checkedout(), EXPORTS.in_use))
                raise OSError

        for _ in range(3):
            asyncio.run(raw_get(app, who, f"{API}/exports/alerts", send))
        assert seen == [(0, 0)] * 3
        assert client.get(f"{API}/exports/alerts", headers=who).status_code == 200


def test_downloads_that_nobody_reads_do_not_stop_the_others(tmp_path: Any) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    with TestClient(app, raise_server_exceptions=False) as client:
        who = sign_in(client, app)

        async def run() -> None:
            stalled = []
            for _ in range(8):  # more than there are places, and all of one person
                status: list[int] = []
                reached = asyncio.Event()

                async def send(message: Any, status: Any = status, reached: Any = reached) -> None:
                    if message["type"] == "http.response.start":
                        status.append(message["status"])
                    else:
                        reached.set()
                        await asyncio.Event().wait()  # its client never reads

                path = f"{API}/exports/alerts"
                stalled.append(asyncio.create_task(raw_get(app, who, path, send)))
                await asyncio.wait_for(reached.wait(), 20)
                assert status == [200]
                assert EXPORTS.in_use == 0
                assert app.state.engine.pool.checkedout() == 0
            for task in stalled:
                assert not task.done()
                task.cancel()
            await asyncio.gather(*stalled, return_exceptions=True)

        asyncio.run(run())


def test_a_client_that_leaves_while_the_file_is_made_keeps_no_place(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    going, go_on = threading.Event(), threading.Event()
    real, made = platform.write_csv, []

    def slow(*args: Any) -> Any:
        going.set()
        assert go_on.wait(30)
        made.append(1)
        return real(*args)

    monkeypatch.setattr(platform, "write_csv", slow)
    with TestClient(app, raise_server_exceptions=False) as client:
        who = sign_in(client, app)

        async def run() -> None:
            async def send(_: Any) -> None:
                raise OSError

            asked = asyncio.create_task(raw_get(app, who, f"{API}/exports/alerts", send))
            assert await asyncio.to_thread(going.wait, 20)
            assert EXPORTS.in_use == 1
            asked.cancel()
            go_on.set()
            await asyncio.gather(asked, return_exceptions=True)

        asyncio.run(run())
        until = time.monotonic() + 20  # the request is over before the work it began is
        while EXPORTS.in_use and time.monotonic() < until:
            time.sleep(0.02)
        assert made == [1]
        assert EXPORTS.in_use == 0
        assert client.get(f"{API}/exports/alerts", headers=who).status_code == 200


@pytest.mark.parametrize("kind", KINDS)
def test_every_row_says_whose_it_is(world: World, kind: str) -> None:
    """INC-0001 is there twice: once in each organization."""
    names = {o["id"]: o["name"] for o in ok(
        world.client.get(f"{API}/organizations", headers=world.admin))["items"]}  # fmt: skip
    mine = {k: names[w["X-Organization"]] for k, w in (("a", world.a), ("b", world.b))}
    for mark, who in (("a", world.a), ("b", world.b)):
        assert {r["organization"] for r in world.rows(who, kind)} == {mine[mark]}
    key = "project_id" if kind == "packages" else key_of(kind)
    whose = {r[key]: mine[mark] for mark, who in (("a", world.a), ("b", world.b))
             for r in world.rows(who, kind)}  # fmt: skip
    seen = {r[key]: r["organization"] for r in world.rows(world.admin, kind)}
    assert set(mine.values()) <= set(seen.values())
    assert {k: v for k, v in seen.items() if k in whose} == {
        k: whose[k] for k in seen if k in whose
    }
    if kind in ("incidents", "runs"):
        both = [r["reference"] for r in world.rows(world.admin, kind)]
        assert len(set(both)) < len(both)


def test_what_belongs_to_no_organization_says_none(world: World) -> None:
    rows = [r for r in world.rows(world.admin, "audit") if not r["organization_id"]]
    assert rows
    assert {r["organization"] for r in rows} == {""}


def test_the_name_of_an_organization_is_only_text(tmp_path: Any) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        made = ok(client.post(f"{API}/organizations", headers=admin, json={"name": FORMULA}), 201)
        who = {**admin, "X-Organization": made["id"]}
        loaded(upload(client, who, "identities", [identity("ann")]))
        answer = client.get(f"{API}/exports/identities", headers=who)
        [row] = csv.DictReader(io.StringIO(text_of(answer), newline=""))
        assert row["organization"] == f"'{FORMULA}"
