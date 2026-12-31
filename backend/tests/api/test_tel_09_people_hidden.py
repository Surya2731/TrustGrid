"""TEL-09 and IDN-13: who may not see registered people learns nothing about them from alerts."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, get_args

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from exposure_helpers import ok, upload
from helpers import make_app
from incident_helpers import API, detect, machine_login, sign_in, store
from trustgrid.api.schemas_platform import ExportKind
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.datagen.generator import run_script
from trustgrid.db.models import EventRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role

OWN_RULES = {
    "MINE-ONE": """
id: MINE-ONE
name: Somebody was registered
severity: high
type: threshold
match: {action: person_registered}
group_by: target.id
threshold: 1
window: 1h
""",
    "MINE-ALL": """
id: MINE-ALL
name: Busy importer
severity: low
type: threshold
match: {action: {in: [person_registered, login]}}
group_by: actor.id
threshold: 2
window: 1h
""",
}
CHECKS = (
    ("remote_hire", "Zed Quill", "about CAND-7431"),
    ("remote_hire", "Ida Unheard", None),  # nobody has registered this one
    ("password_reset", "CAND-7431", "Mara Finch asked"),
    ("password_reset", "Oda Unheard", "Mara Finch asked"),
    ("remote_hire", "ann@corp.example", None),
    ("mfa_reset", "Ann@Corp.example", "Mara Finch asked"),  # an account a viewer can look up
)
PEOPLE_RULES = ("DR-027", "DR-027B", "MINE-ONE", "MINE-ALL")
READERS = [r for r in Role if Permission.INCIDENTS_READ in permissions_of(r)]
BLIND = [r for r in READERS if Permission.PEOPLE_READ not in permissions_of(r)]
SEEING = [r for r in READERS if r not in BLIND]
SHARED = "Two registered people share something; the details need access to contractor risk"
ONE = "This is about registered people; the details need access to contractor risk"


@dataclass
class World:
    app: FastAPI
    client: TestClient
    analyst: dict[str, str]
    incident: str = ""  # holds alerts about people and one about a machine
    plain: str = ""  # holds nothing about people
    events: list[str] = field(default_factory=list)
    fingerprints: list[str] = field(default_factory=list)
    signed_in: dict[Role, dict[str, str]] = field(default_factory=dict)
    words: tuple[str, ...] = ("CAND-7431", "CAND-8852", "Zed Quill", "Mara Finch")

    @property
    def secrets(self) -> list[str]:
        return [*self.words, *self.fingerprints, *self.events]

    def as_role(self, role: Role) -> dict[str, str]:
        if role not in self.signed_in:
            inside = DEFAULT if role in ORGANIZATION_ROLES else None
            email = f"{role.value}-reads@role.test"
            self.signed_in[role] = sign_in(self.client, self.app, role, inside, email=email)
        return self.signed_in[role]

    def get(self, who: dict[str, str], path: str, **query: Any) -> dict[str, Any]:
        return ok(self.client.get(f"{API}{path}", headers=who, params=query))

    def leaks(self, answer: Any) -> list[str]:
        shown = answer.text.casefold()
        return [s for s in self.secrets if s.casefold() in shown]


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    folder: Path = tmp_path_factory.mktemp("rules")
    for name, rule in OWN_RULES.items():
        (folder / f"{name}.yaml").write_text(rule)
    app = make_app(rules_dir=folder)
    with TestClient(app, raise_server_exceptions=False) as client:
        w = World(app, client, sign_in(client, app))
        rows = [
            {"reference": r, "name": n, "device_id": "laptop-77aa", "phone": "+1 202 555 0111"}
            for r, n in zip(w.words[:2], w.words[2:], strict=True)
        ]
        ok(upload(client, w.analyst, "people", rows), 202)
        now = datetime.now(UTC)
        store(app, machine_login(now + timedelta(seconds=30), "svc-sync"))
        store(app, machine_login(now - timedelta(days=3), "svc-other"))
        detect(app, now=now)
        with session_scope(app.state.session_factory) as session:
            for row in session.scalars(
                select(EventRecord).where(EventRecord.action == "person_registered")
            ):
                w.events.append(row.id)
                w.fingerprints += [v for v in row.attributes.values() if isinstance(v, str)]
        assert len(w.events) == 2
        assert len(set(w.fingerprints)) == 2
        _work_the_case(w)
        yield w


def _work_the_case(w: World) -> None:
    """One incident with everything people can write into it, and names in all of it."""
    found = w.get(w.analyst, "/alerts", page_size=200)["items"]
    cases = {i["id"]: i for i in w.get(w.analyst, "/incidents", page_size=200)["items"]}
    w.plain = next(i for i, c in cases.items() if c["entities"] == ["svc-other"])
    about = [a for a in found if a["rule_id"] in PEOPLE_RULES]
    assert {a["rule_id"] for a in about} == set(PEOPLE_RULES)
    w.incident = next(a["incident_id"] for a in about if a["incident_id"])
    for loose in [a for a in about if a["incident_id"] is None]:
        # An alert that waits for company is put where the others are, as correlation would.
        _join(w, loose["id"])
    machine = next(a for a in found if a["entity"] == "svc-sync" and a["rule_id"] == "DR-011")
    _join(w, machine["id"])
    url = f"{API}/incidents/{w.incident}"

    def do(method: str, path: str, body: dict[str, Any], status: int = 200) -> None:
        ok(w.client.request(method, path, headers=w.analyst, json=body), status)

    for alert in (about[0], machine):
        do(
            "PATCH",
            f"{API}/alerts/{alert['id']}",
            {"status": "acknowledged", "reason": "Zed Quill called"},
        )
    do("PATCH", url, {"title": "Is Zed Quill also CAND-8852?"})
    do("POST", f"{url}/notes", {"text": "Mara Finch is CAND-8852"}, 201)
    do("POST", f"{url}/evidence", {"event_ids": w.events, "note": "CAND-7431 again"}, 201)
    do("PATCH", url, {"status": "closed", "resolution": "Zed Quill explained it"})
    row = {"external_id": "ann@corp.example", "name": "Ann Ode", "source": "ad", "type": "user"}
    assert ok(upload(w.client, w.analyst, "identities", [row]), 202)["created"] == 1
    for kind, subject, note in CHECKS:
        body = {"request_type": kind, "subject": subject, "requested_via": "email", "note": note}
        made = w.client.post(f"{API}/verifications", headers=w.analyst, json=body)
        path = f"{API}/verifications/{ok(made, 201)['id']}/complete"
        do("POST", path, {"channel": "video_call", "passed": True, "evidence": "CAND-8852 too"})


def _join(w: World, alert_id: str) -> None:
    with session_scope(w.app.state.session_factory) as session:
        session.execute(
            text("UPDATE alerts SET incident_id = :i WHERE id = :a"),
            {"i": w.incident, "a": alert_id},
        )


def about_people(w: World, who: dict[str, str]) -> list[dict[str, Any]]:
    items = w.get(who, "/alerts", page_size=200)["items"]
    return [a for a in items if a["rule_id"] in PEOPLE_RULES]


def test_only_the_viewer_reads_incidents_without_people() -> None:
    assert BLIND == [Role.VIEWER]  # a new role joins these tests by itself


@pytest.mark.parametrize("role", list(Role))
def test_no_route_tells_a_role_without_the_permission(world: World, role: Role) -> None:
    who = world.as_role(role)
    may = Permission.PEOPLE_READ in permissions_of(role)
    ids = [a["id"] for a in about_people(world, world.analyst)]
    paths: list[tuple[str, str, dict[str, Any]]] = [
        ("GET", "/alerts", {"page_size": 200}),
        ("GET", "/alerts", {"incident_id": world.incident, "sort": "newest"}),
        *(("GET", f"/alerts/{i}", {}) for i in ids),
        ("GET", "/incidents", {"page_size": 200}),
        ("GET", f"/incidents/{world.incident}", {}),
        ("GET", "/verifications", {}),
        ("GET", f"/incidents/{world.incident}/report", {}),
        ("GET", "/exports/alerts", {}),
        ("GET", "/exports/incidents", {}),
        ("GET", "/timeline", {"entity": "people-import"}),
        ("GET", "/timeline", {"entity": "People import", "entity_type": "user"}),
        *(("GET", f"/rules/{r}/alerts", {}) for r in PEOPLE_RULES),
    ]
    told = set()
    for method, path, query in paths:
        answer = world.client.request(method, f"{API}{path}", headers=who, params=query)
        assert answer.status_code in (200, 403, 404), answer.text
        if world.leaks(answer):
            told.add(path)
    assert may or not told, told
    if may:
        assert told == {path for _, path, _ in paths}


@pytest.mark.parametrize("role", BLIND)
def test_no_other_list_tells_either(world: World, role: Role) -> None:
    """Every route that needs no more than a sign-in to be asked."""
    who = world.as_role(role)
    asked = 0
    for path, methods in world.app.openapi()["paths"].items():
        if "get" not in methods or "{" in path:
            continue
        answer = world.client.get(path, headers=who)
        asked += answer.status_code == 200
        assert not world.leaks(answer), path
    assert asked > 15


@pytest.mark.parametrize("role", BLIND)
def test_the_alert_is_there_with_everything_but_who(world: World, role: Role) -> None:
    full = {a["id"]: a for a in about_people(world, world.analyst)}
    less = {a["id"]: a for a in about_people(world, world.as_role(role))}
    assert less.keys() == full.keys()
    same = (
        "rule_id", "rule_name", "severity", "status", "priority", "first_seen", "last_seen",
        "fired_at", "event_count", "surfaces", "sources", "incident_id", "incident_reference",
    )  # fmt: skip
    for alert_id, alert in less.items():
        assert {k: alert[k] for k in same} == {k: full[alert_id][k] for k in same}
        assert alert["entity"] == "Registered people"
        assert (alert["event_ids"], alert["evidence"], alert["identity_id"]) == ([], {}, None)
        assert alert["message"] == (SHARED if alert["rule_id"].startswith("DR-") else ONE)


@pytest.mark.parametrize("role", BLIND)
def test_the_numbers_agree(world: World, role: Role) -> None:
    who = world.as_role(role)
    for path in ("/alerts", "/incidents"):
        full, less = world.get(world.analyst, path), world.get(who, path)
        for name in ("total", "by_status", "by_severity"):
            assert less[name] == full[name]
        assert [i["id"] for i in less["items"]] == [i["id"] for i in full["items"]]
    assert world.get(who, "/incidents/metrics") == world.get(world.analyst, "/incidents/metrics")
    for rule in PEOPLE_RULES:
        full = world.get(world.analyst, f"/rules/{rule}/alerts")["alerts"]
        less = world.get(who, f"/rules/{rule}/alerts")["alerts"]
        assert [(a["count"], a["severity"]) for a in less] == [
            (a["count"], a["severity"]) for a in full
        ]
        assert full
        assert {a["entity"] for a in less} == {"Registered people"}


@pytest.mark.parametrize("role", BLIND)
def test_a_search_does_not_confirm_that_somebody_exists(world: World, role: Role) -> None:
    who = world.as_role(role)
    parts = [*world.secrets, "cand-74", "CAND", "zed", *(f[:12] for f in world.fingerprints)]
    for part in parts:
        for path, name in (("/alerts", "entity"), ("/incidents", "q")):
            found = world.get(who, path, **{name: part})
            nobody = world.get(who, path, **{name: "nobody-by-that-name"})
            assert found == nobody, (path, part)
            assert found["total"] == 0
    assert world.get(world.analyst, "/alerts", entity="CAND-7431")["total"] == 1
    assert world.get(world.analyst, "/incidents", q="CAND-8852")["total"] == 1
    assert world.get(world.analyst, "/alerts", entity=world.fingerprints[0])["total"] == 1


@pytest.mark.parametrize("role", BLIND)
def test_a_search_still_finds_what_is_shown(world: World, role: Role) -> None:
    who = world.as_role(role)
    case = world.get(who, f"/incidents/{world.incident}")
    for q in ("svc-sync", "SOMEBODY was", case["reference"], "registered people"):
        assert world.incident in [i["id"] for i in world.get(who, "/incidents", q=q)["items"]], q
    assert [i["id"] for i in world.get(who, "/incidents", q="svc-other")["items"]] == [world.plain]
    assert world.get(who, "/alerts", entity="svc-sync")["total"] == 1
    n = world.get(who, "/alerts", entity="Registered people")["total"]
    assert n == len(about_people(world, who))


@pytest.mark.parametrize("role", BLIND)
def test_the_incident_says_what_happened_without_who(world: World, role: Role) -> None:
    case = world.get(world.as_role(role), f"/incidents/{world.incident}")
    assert case["title"].startswith("Somebody was registered: Registered people and ")
    assert set(case["entities"]) == {"Registered people", "svc-sync"}
    assert SHARED in case["summary"]
    assert "svc-sync" in case["summary"]
    assert "Not every alert shares" not in case["summary"]  # nobody can say, so it is not said
    hidden = "What was written here needs access to contractor risk"
    assert case["resolution"] == hidden
    said = [a["text"] for a in case["activity"]]
    for expected in ("Renamed to", "2 events kept as evidence", "Closed", hidden):
        assert expected in said
    assert any("MINE-ONE Somebody was registered" in s for s in said)  # a rule is no person
    assert len(case["evidence"]) == 2
    for copy in case["evidence"]:
        assert copy["action"] == "person_registered"
        assert (copy["event_id"], copy["target"], copy["note"]) == ("", None, None)
    machine = next(a for a in case["alerts"] if a["entity"] == "svc-sync")
    assert machine["status_reason"] == hidden  # its reason may be about the others
    assert machine["event_ids"]
    assert machine["evidence"]


@pytest.mark.parametrize("role", BLIND)
def test_an_incident_about_something_else_is_shown_whole(world: World, role: Role) -> None:
    path = f"/incidents/{world.plain}"
    assert world.get(world.as_role(role), path) == world.get(world.analyst, path)


@pytest.mark.parametrize("role", BLIND)
@pytest.mark.parametrize("kind", [None, "identity", "user", "device", "ip"])
def test_a_timeline_answers_as_for_nobody(world: World, role: Role, kind: str | None) -> None:
    who = world.as_role(role)
    more = {} if kind is None else {"entity_type": kind}

    def ask(entity: str) -> tuple[int, Any]:
        answer = world.client.get(f"{API}/timeline", headers=who, params={"entity": entity, **more})
        body = answer.json()
        said = {k: v for k, v in body.items() if k != "request_id"}
        return answer.status_code, str(said).replace(entity.lower(), "X").replace(entity, "X")

    nobody = ask("nobody-by-that-name")
    for entity in [*world.secrets, "people-import"]:
        assert ask(entity) == nobody, entity


@pytest.mark.parametrize("role", SEEING)
def test_who_may_see_people_sees_all_of_it(world: World, role: Role) -> None:
    who = world.as_role(role)
    case = world.get(who, f"/incidents/{world.incident}")
    assert case["title"] == "Is Zed Quill also CAND-8852?"
    assert case["resolution"] == "Zed Quill explained it"
    assert {e["target"] for e in case["evidence"]} == {"CAND-7431", "CAND-8852"}
    assert world.get(who, "/timeline", entity="people-import")["total"] == 2
    [alert] = world.get(who, "/rules/DR-027/alerts")["alerts"]
    assert alert["entity"] in world.fingerprints
    assert set(alert["event_ids"]) == set(world.events)


def test_reading_less_changes_nothing_that_is_stored(world: World) -> None:
    before = world.get(world.analyst, f"/incidents/{world.incident}")
    world.get(world.as_role(Role.VIEWER), f"/incidents/{world.incident}")
    assert world.get(world.analyst, f"/incidents/{world.incident}") == before


def test_an_alert_stored_before_it_was_marked_is_hidden_too(world: World) -> None:
    who = world.as_role(Role.VIEWER)
    with session_scope(world.app.state.session_factory) as session:
        n = session.execute(
            text(
                "UPDATE alerts SET evidence = json_remove(evidence, '$._people') "
                "WHERE json_extract(evidence, '$._people') = 1"
            )
        )
        assert n.rowcount == len(about_people(world, who))
    assert {a["entity"] for a in about_people(world, who)} == {"Registered people"}
    assert not world.leaks(world.client.get(f"{API}/alerts", headers=who))


@pytest.mark.parametrize("role", READERS)
@pytest.mark.parametrize("scenario", ["SC-06", "SC-12"])
def test_a_replay_names_nobody_either(world: World, role: Role, scenario: str) -> None:
    script = run_script(scenario)
    people = [
        e for e in [*script.attack_events, *script.benign_events] if e.action == "person_registered"
    ]
    assert people
    names = {e.target.id for e in people if e.target}
    names |= {str(v) for e in people for k, v in e.attributes.items() if "fingerprint" in k}
    answer = world.client.post(f"{API}/scenarios/{scenario}/replay", headers=world.as_role(role))
    alerts = [a for a in ok(answer)["alerts"] if a["rule_id"].startswith("DR-027")]
    assert bool(alerts) == (scenario == "SC-06")
    told = [n for n in names if n in answer.text]
    if role in BLIND:
        assert not told
        assert {a["entity"] for a in alerts} <= {"Registered people"}
    elif alerts:
        assert told


@pytest.mark.parametrize("role", BLIND)
def test_a_check_says_who_only_when_the_reader_can_look_the_account_up(
    world: World, role: Role
) -> None:
    """The register of people is never asked, so that what is hidden says nothing about it."""
    who = world.as_role(role)
    full, less = (world.get(h, "/verifications") for h in (world.analyst, who))
    assert (less["total"], less["by_status"]) == (full["total"], full["by_status"])
    shown = {i["id"]: i for i in less["items"]}
    hidden = "What was written here needs access to contractor risk"
    for check in full["items"]:
        seen = shown[check["id"]]
        changed = {k for k in check if seen[k] != check[k]}
        assert seen["evidence"] == hidden
        assert seen["note"] == (hidden if check["note"] else None)
        if check["subject"] == "Ann@Corp.example":
            assert changed == {"note", "evidence"}
        else:
            assert changed <= {"note", "evidence", "subject", "action"}
            assert seen["subject"] == "Somebody: who it is needs access to contractor risk"
            assert check["subject"] not in str(seen)


def test_who_may_start_a_check_may_see_people() -> None:
    """The answers to those routes hide nothing."""
    for role in Role:
        may = permissions_of(role)
        assert Permission.RESPONSE_RUN not in may or Permission.PEOPLE_READ in may


@pytest.mark.parametrize("role", BLIND)
def test_nothing_changes_for_the_reader_when_somebody_is_registered(role: Role) -> None:
    """Not how many there are, nor when they came: compared over every list there is."""
    app = make_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        staff, who = sign_in(client, app), sign_in(client, app, role)
        store(app, machine_login(datetime.now(UTC) - timedelta(hours=2)))
        lists = [
            p for p, m in app.openapi()["paths"].items()
            if "get" in m and "{" not in p and p != f"{API}/health" and "/auth/" not in p
        ]  # fmt: skip

        def look(reader: dict[str, str]) -> dict[str, Any]:
            found = {}
            for path in lists:
                answer = client.get(path, headers=reader)
                if answer.status_code == 200 and "json" in answer.headers["content-type"]:
                    found[path] = answer.json()
            return found

        before = look(who), look(staff)
        rows = [{"reference": f"CAND-{n}", "name": "Zed", "device_id": f"d{n}"} for n in range(3)]
        ok(upload(client, staff, "people", rows), 202)
        after = look(who), look(staff)
    changed = [{p for p in b if b[p] != a.get(p)} for b, a in zip(before, after, strict=True)]
    assert {f"{API}/datasets", f"{API}/coverage/surfaces"} <= changed[1]  # staff are told
    assert changed[0] == set()
    # Everything that lists sources or counts events is among what was compared.
    for path in (
        "/collectors", "/collector-packs", "/sources/health", "/datasets", "/organizations",
        "/coverage/surfaces", "/coverage/attack", "/coverage/problems", "/incidents/metrics",
    ):  # fmt: skip
        assert f"{API}{path}" in before[0], path


@pytest.mark.parametrize("role", BLIND)
def test_no_list_can_be_taken_out_as_a_file(world: World, role: Role) -> None:
    """If such a role is ever allowed to, the files have to be compared as the lists are."""
    kinds = get_args(ExportKind)
    assert len(kinds) >= 9
    for kind in kinds:
        answer = world.client.get(f"{API}/exports/{kind}", headers=world.as_role(role))
        assert answer.status_code == 403, kind
