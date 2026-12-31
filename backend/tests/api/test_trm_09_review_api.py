"""TRM-09 through the API: which dependencies deserve a look."""

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from exposure_helpers import Headers, ok, refused_for, two_organizations
from incident_helpers import API, sign_in
from trustgrid.db.models import EventRecord, SupplyChangeRecord, SupplyPackageRecord
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role
from trustgrid.supply.parsers import parse_manifest
from trustgrid.supply.service import store_manifest

URL = f"{API}/supply/review"
PROJECTS = f"{API}/supply/projects"


def lock(own_script: bool = False, **packages: str | dict[str, Any]) -> str:
    top: dict[str, Any] = {"name": "shop-app", "dependencies": dict.fromkeys(packages, "*")}
    if own_script:
        top["hasInstallScript"] = True
    entries: dict[str, Any] = {"": top}
    for name, entry in packages.items():
        more = entry if isinstance(entry, dict) else {"version": entry}
        entries[f"node_modules/{name}"] = {
            "resolved": f"https://registry.npmjs.org/{name}/-/{name}.tgz",
            **more,
        }
    return json.dumps({"lockfileVersion": 3, "packages": entries})


def send(
    client: TestClient, headers: Headers, body: str, name: str = "Shop",
    filename: str = "package-lock.json",
) -> str:  # fmt: skip
    answer = client.post(
        PROJECTS,
        params={"name": name, "filename": filename},
        content=body,
        headers={**headers, "Content-Type": "text/plain"},
    )
    return str(ok(answer, 201)["project"]["id"])


def review(client: TestClient, headers: Headers, **query: Any) -> dict[str, Any]:
    return ok(client.get(URL, headers=headers, params=query))


def flags(page: dict[str, Any]) -> dict[str, list[str]]:
    return {i["package"]: [f["code"] for f in i["flags"]] for i in page["items"]}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


def test_trm_09_t01_a_postinstall_script_in_package_json_is_flagged(
    client: TestClient, analyst: Headers
) -> None:
    body = {"name": "web", "scripts": {"postinstall": "node x.js"}, "dependencies": {"a": "1.0.0"}}
    project = send(client, analyst, json.dumps(body), filename="package.json")
    page = review(client, analyst)
    assert flags(page) == {"web": ["install_script"]}
    assert page["items"][0]["flags"][0]["severity"] == "low"
    # the application is not one of its own packages
    detail = ok(client.get(f"{PROJECTS}/{project}", headers=analyst))
    assert (detail["packages"], [i["name"] for i in detail["items"]]) == (1, ["a"])


def test_trm_09_t02_a_lookalike_is_the_most_serious_flag(
    client: TestClient, analyst: Headers
) -> None:
    send(client, analyst, "reqeusts==2.31.0\nrequests==2.31.0\nflask>=3\n",
         filename="requirements.txt")  # fmt: skip
    page = review(client, analyst)
    assert flags(page) == {"reqeusts": ["lookalike"], "flask": ["unpinned"]}
    assert [i["package"] for i in page["items"]] == ["reqeusts", "flask"]
    first = page["items"][0]["flags"][0]
    assert first["severity"] == "high"
    assert "requests" in first["text"]
    assert page["by_code"] == {"lookalike": 1, "unpinned": 1}


def test_trm_09_t03_the_second_lockfile_lists_what_is_new(
    client: TestClient, analyst: Headers
) -> None:
    send(client, analyst, lock(a="1.0.0", b="1.0.0"))
    assert review(client, analyst)["items"] == []  # a first list is a starting point
    fresh = {"version": "0.1.0", "hasInstallScript": True}
    send(client, analyst, lock(a="1.0.0", b="1.1.0", fresh=fresh))
    page = review(client, analyst)
    assert flags(page) == {"fresh": ["install_script", "new"], "b": ["version_changed"]}
    changed = next(i for i in page["items"] if i["package"] == "b")
    assert (changed["previous_version"], changed["version"]) == ("1.0.0", "1.1.0")
    new = next(i for i in page["items"] if i["package"] == "fresh")
    assert new["flags"][0]["severity"] == "medium"
    assert new["first_seen"] > changed["first_seen"]

    send(client, analyst, lock(a="1.0.0", b="1.1.0", fresh=fresh))  # the same file again
    assert flags(review(client, analyst)) == flags(page)

    send(client, analyst, lock(a="2.0.0", b="1.1.0", fresh=fresh))  # what was new is not any more
    later = review(client, analyst)
    assert flags(later) == {"fresh": ["install_script"], "a": ["version_changed"]}
    still = next(i for i in later["items"] if i["package"] == "fresh")
    assert still["first_seen"] == new["first_seen"]


def test_trm_09_a_list_of_another_kind_is_a_new_starting_point(
    client: TestClient, analyst: Headers
) -> None:
    send(client, analyst, '{"dependencies": {"a": "1.0.0"}}', filename="package.json")
    send(client, analyst, lock(a="1.0.0", b="1.0.0", c="1.0.0"))
    assert review(client, analyst)["items"] == []


def test_trm_09_an_unknown_registry_until_it_is_approved(client: TestClient, app: FastAPI) -> None:
    _, a, b = two_organizations(client, app)
    inner = {"version": "1.0.0", "resolved": "https://bob:hunter2@npm.corp.test/a.tgz"}
    for headers in (a, b):
        send(client, headers, lock(inner=inner, normal="1.0.0"))
    page = review(client, a)
    assert flags(page) == {"inner": ["unknown_registry"]}
    assert "npm.corp.test" in page["items"][0]["flags"][0]["text"]
    assert "hunter2" not in json.dumps(page)
    added = client.post(
        f"{API}/reference-lists/approved_registries/entries",
        json={"value": "corp.test"},
        headers=a,
    )
    assert added.status_code == 201, added.text
    assert review(client, a)["items"] == []
    assert flags(review(client, b)) == {"inner": ["unknown_registry"]}  # A does not speak for B


def test_trm_09_new_packages_are_told_to_the_rules(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    send(client, analyst, lock(a="1.0.0"))
    fresh = {"version": "1.0.0", "resolved": "https://evil.test/x.tgz", "hasInstallScript": True}
    send(client, analyst, lock(a="1.1.0", loadash=fresh, plain="1.0.0"))
    with session_scope(app.state.session_factory) as session:
        rows = session.execute(
            select(EventRecord.target_id, EventRecord.actor_name, EventRecord.attributes)
            .where(EventRecord.action == "dependency_added")
            .order_by(EventRecord.target_id)
        ).all()
    assert [(r.target_id, r.actor_name) for r in rows] == [("loadash", "Shop"), ("plain", "Shop")]
    assert rows[0].attributes == {
        "ecosystem": "npm", "version": "1.0.0", "registry": "evil.test",
        "lookalike_of": "lodash", "install_script": True,
    }  # fmt: skip
    assert "lookalike_of" not in rows[1].attributes


def test_trm_09_paging_the_filter_and_wrong_input(client: TestClient, analyst: Headers) -> None:
    send(client, analyst, "a>=1\nb>=1\nc>=1\nreqeusts==1\n", filename="requirements.txt")
    page = review(client, analyst, code="unpinned", page=2, page_size=2)
    assert (page["total"], [i["package"] for i in page["items"]]) == (3, ["c"])
    assert page["by_code"] == {"lookalike": 1, "unpinned": 3}  # of everything, for the filter
    assert client.get(URL, headers=analyst, params={"code": "nonsense"}).status_code == 422
    assert client.get(URL, headers=analyst, params={"project_id": "nope"}).status_code == 404


def test_trm_09_organizations_are_apart(client: TestClient, app: FastAPI) -> None:
    _, a, b = two_organizations(client, app)
    mine = send(client, a, "a>=1\n", filename="requirements.txt")
    assert review(client, b)["items"] == []
    assert client.get(URL, headers=b, params={"project_id": mine}).status_code == 404
    assert review(client, a, project_id=mine)["total"] == 1


def test_trm_09_who_may_read_it(client: TestClient, app: FastAPI) -> None:
    _, a, _ = two_organizations(client, app)
    assert refused_for(client, app, a["X-Organization"], "GET", URL) == {"customer", "nobody"}


def test_trm_09_deleting_and_purging_leave_no_changes_behind(
    client: TestClient, app: FastAPI
) -> None:
    admin = sign_in(client, app, email="boss@example.com", role=Role.ADMIN)
    send(client, admin, lock(a="1.0.0"))
    project = send(client, admin, lock(a="1.0.0", b="1.0.0"))
    assert client.delete(f"{PROJECTS}/{project}", headers=admin).status_code == 204
    with session_scope(app.state.session_factory) as session:
        for body in (lock(a="1.0.0"), lock(a="1.0.0", b="1.0.0")):
            store_manifest(
                session, parse_manifest(body.encode(), "package-lock.json"), name="Demo",
                filename="package-lock.json", owner=None, now=datetime.now(UTC), synthetic=True,
            )  # fmt: skip
        assert session.scalar(select(func.count()).select_from(SupplyChangeRecord)) == 1
        PurgeRepository(session).delete_dataset("synthetic", None)
        for table in (SupplyChangeRecord, SupplyPackageRecord):
            assert session.scalar(select(func.count()).select_from(table)) == 0
