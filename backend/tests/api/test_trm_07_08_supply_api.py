"""TRM-06, TRM-07 and TRM-08 through the API: projects, findings and "do we use this package?"."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.db.models import SupplyPackageRecord
from trustgrid.db.supply_repository import SupplyRepository
from trustgrid.schemas.user import Role

API = "/api/v1"
PROJECTS = f"{API}/supply/projects"
FINDINGS = f"{API}/supply/findings"
AFFECTED = f"{API}/supply/affected"
PINNED = "requests==2.28.1\njinja2==3.1.4\n"
LOCK = json.dumps(
    {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"express": "^4.17.0"}},
            "node_modules/express": {
                "version": "4.17.1",
                "dependencies": {"body-parser": "1.19.0"},
            },
            "node_modules/body-parser": {"version": "1.19.0", "dependencies": {"qs": "6.7.0"}},
            "node_modules/qs": {"version": "6.7.0"},
        },
    }
)  # fmt: skip

Headers = dict[str, str]


def sign_in(client: TestClient, app: FastAPI, role: Role, org: str | None = None) -> Headers:
    email = f"{role.value}-{org or 'staff'}@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def app(tmp_path: Path) -> FastAPI:
    return make_app(advisories_dir=tmp_path / "advisories")


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as running:
        yield running


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ANALYST)


def send(
    client: TestClient,
    headers: Headers,
    name: str = "Shop",
    body: str | bytes = PINNED,
    filename: str = "requirements.txt",
    content_type: str = "text/plain",
    **query: Any,
) -> Any:
    return client.post(
        PROJECTS,
        params={"name": name, "filename": filename, **query},
        content=body,
        headers={**headers, "Content-Type": content_type},
    )


def ok(response: Any, status: int = 200) -> dict[str, Any]:
    assert response.status_code == status, response.text
    body: dict[str, Any] = response.json()
    return body


def orgs(client: TestClient, app: FastAPI) -> tuple[Headers, str, str]:
    admin = sign_in(client, app, Role.ADMIN)
    made = [
        client.post(f"{API}/organizations", json={"name": n}, headers=admin).json()["id"]
        for n in ("Org A", "Org B")
    ]
    return admin, made[0], made[1]


# Projects (TRM-07) ------------------------------------------------------------------------------
def test_trm_07_a_sent_in_list_is_stored_and_can_be_read_back(
    client: TestClient, analyst: Headers
) -> None:
    body = PINNED + "urllib3>=1\n-r base.txt\n"
    report = ok(send(client, analyst, body=body, owner=" web@x.test "), 201)

    assert report["replaced"] is False
    assert report["problems"] == [{"line": 4, "message": report["problems"][0]["message"]}]
    project = report["project"]
    assert (project["kind"], project["ecosystem"], project["owner"]) == (
        "requirements",
        "pypi",
        "web@x.test",
    )
    assert (project["packages"], project["direct"], project["unpinned"]) == (3, 3, 1)
    assert (project["findings"], project["worst_severity"], project["synthetic"]) == (
        2,
        "medium",
        False,
    )

    listed = ok(client.get(PROJECTS, headers=analyst))
    assert listed == {
        "items": [project],
        "packages": 3,
        "affected_projects": 1,
        "advisory_problems": 0,
    }
    detail = ok(client.get(f"{PROJECTS}/{project['id']}", headers=analyst))
    assert [i["name"] for i in detail["items"]] == ["jinja2", "requests", "urllib3"]
    assert [(f["package"]["name"], f["certain"]) for f in detail["project_findings"]] == [
        ("requests", True),
        ("urllib3", False),
    ]
    assert {k: detail[k] for k in project} == project


def test_trm_07_sending_a_project_again_replaces_its_list(
    client: TestClient, analyst: Headers, app: FastAPI
) -> None:
    first = ok(send(client, analyst, owner="web@x.test"), 201)["project"]
    again = ok(send(client, analyst, body=LOCK, filename="package-lock.json"), 201)

    assert again["replaced"] is True
    assert again["project"]["id"] == first["id"]
    assert again["project"]["owner"] == "web@x.test"  # not given, so it is kept
    assert (again["project"]["kind"], again["project"]["packages"]) == ("package_lock", 3)
    with app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(SupplyPackageRecord)) == 3
    assert ok(send(client, analyst, owner=""), 201)["project"]["owner"] is None  # cleared


def test_trm_07_a_file_that_cannot_be_used_leaves_the_earlier_list_alone(
    client: TestClient, analyst: Headers, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = ok(send(client, analyst), 201)["project"]

    bad = ok(send(client, analyst, body="{", filename="package.json"), 422)
    assert bad["code"] == "invalid_file"
    assert "not valid JSON" in bad["message"]

    def broken(*_: object, **__: object) -> None:  # fails after the old list was removed
        raise RuntimeError

    monkeypatch.setattr("trustgrid.api.routes.supply.record", broken)
    assert send(client, analyst, body="flask==1.0").status_code == 500
    monkeypatch.undo()
    detail = ok(client.get(f"{PROJECTS}/{project['id']}", headers=analyst))
    assert [i["name"] for i in detail["items"]] == ["jinja2", "requests"]


def test_trm_07_uploads_are_limited_in_size_and_type(tmp_path: Path) -> None:
    app = make_app(import_max_bytes=100, advisories_dir=tmp_path)
    with TestClient(app) as client:
        headers = sign_in(client, app, Role.ANALYST)
        assert send(client, headers, body="a" * 101).status_code == 413
        assert send(client, headers, content_type="text/html").status_code == 415
        assert send(client, headers, content_type="text/plain; charset=utf-8").status_code == 201


@pytest.mark.parametrize(
    ("query", "status"),
    [
        ({"name": " "}, 422),
        ({"name": "a\u202eb"}, 422),
        ({"name": "x" * 121}, 422),
        ({"filename": "a\nb.txt"}, 422),
        ({"kind": "yarn"}, 422),
        ({"owner": "a\x00"}, 422),
        ({"name": "<b>Shop</b>"}, 201),  # text; the screen shows it as text
        ({"filename": "C:\\fakepath\\requirements.txt"}, 201),
    ],
)
def test_trm_07_names_are_checked(
    client: TestClient, analyst: Headers, query: dict[str, str], status: int
) -> None:
    body = ok(send(client, analyst, **query), status)
    if status == 201:
        assert body["project"]["manifest"] == "requirements.txt"


def test_trm_07_who_may_do_what(client: TestClient, app: FastAPI) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    project = ok(send(client, admin), 201)["project"]
    reads = [PROJECTS, f"{PROJECTS}/{project['id']}", FINDINGS, f"{AFFECTED}?package=x"]
    org = project["organization_id"]
    expected = {  # role: (read, send in, delete)
        Role.ANALYST: (200, 201, 403),
        Role.VIEWER: (200, 403, 403),
        Role.AUDITOR: (200, 403, 403),
        Role.ENTERPRISE: (200, 201, 403),
        Role.CUSTOMER: (403, 403, 403),
    }
    for role, (read, write, delete) in expected.items():
        headers = sign_in(
            client, app, role, org if role in (Role.ENTERPRISE, Role.CUSTOMER) else None
        )
        assert {client.get(url, headers=headers).status_code for url in reads} == {read}, role
        assert send(client, headers).status_code == write, role
        assert client.delete(reads[1], headers=headers).status_code == delete, role
    assert {client.get(url).status_code for url in reads} == {401}
    assert client.delete(reads[1], headers=admin).status_code == 204


def test_trm_07_organizations_do_not_see_each_other(client: TestClient, app: FastAPI) -> None:
    admin, a, b = orgs(client, app)
    in_a, in_b = {**admin, "X-Organization": a}, {**admin, "X-Organization": b}
    assert send(client, admin).status_code == 422  # say which organization
    first = ok(send(client, in_a), 201)
    second = ok(send(client, in_b, body=LOCK, filename="package-lock.json"), 201)
    assert second["replaced"] is False  # the same name in another organization is another project
    mine, other = first["project"]["id"], second["project"]["id"]

    customer = sign_in(client, app, Role.ENTERPRISE, a)
    for headers in (customer, {**customer, "X-Organization": b}):  # the header does not help
        assert [p["id"] for p in ok(client.get(PROJECTS, headers=headers))["items"]] == [mine]
        found = ok(client.get(FINDINGS, headers=headers))["items"]
        assert {f["project_id"] for f in found} == {mine}
        answer = ok(client.get(AFFECTED, headers=headers, params={"package": "qs"}))
        assert (answer["affected"], answer["projects_checked"]) == (False, 1)
        assert client.get(f"{PROJECTS}/{other}", headers=headers).status_code == 404
    assert client.delete(f"{PROJECTS}/{other}", headers=in_a).status_code == 404
    assert len(ok(client.get(PROJECTS, headers=admin))["items"]) == 2  # staff see all
    assert client.delete(f"{PROJECTS}/{other}", headers=in_b).status_code == 204
    assert client.get(f"{PROJECTS}/{other}", headers=admin).status_code == 404


def test_trm_07_purging_generated_data_leaves_real_projects(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    ok(send(client, analyst, name="aws"), 201)
    ok(send(client, analyst, name="Demo"), 201)
    with app.state.session_factory() as session:
        for project in SupplyRepository(session).projects():
            project.synthetic = project.name == "Demo"
        session.commit()
        # a real source called like a project is not that project
        SupplyRepository(session).purge(synthetic=False, source="aws")
        assert len(SupplyRepository(session).projects()) == 2
        SupplyRepository(session).purge(synthetic=True, source=None)
        session.commit()
        assert [p.name for p in SupplyRepository(session).projects()] == ["aws"]
        assert session.scalar(select(func.count()).select_from(SupplyPackageRecord)) == 2


# Findings (TRM-08) ------------------------------------------------------------------------------
def test_trm_08_findings_are_sorted_filtered_counted_and_paged(
    client: TestClient, analyst: Headers
) -> None:
    ok(send(client, analyst, name="Web", body=LOCK, filename="package-lock.json"), 201)
    ok(send(client, analyst, name="Jobs", body="pyyaml==5.3.1\nrequests>=2\nurllib3==2.0.0\n"), 201)

    page = ok(client.get(FINDINGS, headers=analyst))
    assert [(f["package"]["name"], f["severity"], f["certain"]) for f in page["items"]] == [
        ("pyyaml", "critical", True),
        ("qs", "high", True),
        ("urllib3", "medium", True),
        ("requests", "medium", False),
    ]
    assert page["by_severity"] == {"critical": 1, "high": 1, "medium": 2, "low": 0}
    qs = page["items"][1]
    assert qs["package"]["path"] == ["express", "body-parser", "qs"]
    assert (qs["package"]["depth"], qs["fixed_in"], qs["project"]) == (3, "6.7.3", "Web")

    def names(**params: Any) -> list[str]:
        body = ok(client.get(FINDINGS, headers=analyst, params=params))
        return [f["package"]["name"] for f in body["items"]]

    assert names(severity="high") == ["pyyaml", "qs"]  # this or worse
    assert names(q="WEB") == names(q="cve-2022-24999") == names(q="qs") == ["qs"]
    assert names(q="nothing like this") == []
    assert names(page=2, page_size=3) == ["requests"]
    assert names(page=9) == []


def test_trm_08_a_new_advisory_applies_to_lists_already_stored(
    client: TestClient, analyst: Headers, app: FastAPI
) -> None:
    ok(send(client, analyst, body="quiet-lib==1.0\n"), 201)
    assert ok(client.get(FINDINGS, headers=analyst))["total"] == 0

    folder = app.state.settings.advisories_dir
    folder.mkdir()
    entry = {
        "package": {"ecosystem": "PyPI", "name": "quiet-lib"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
    }
    record = {"id": "MAL-2099-7", "summary": "Bad", "affected": [entry]}
    (folder / "new.json").write_text(json.dumps(record))

    (found,) = ok(client.get(FINDINGS, headers=analyst))["items"]
    assert (found["kind"], found["severity"]) == ("malicious", "critical")


# Are we affected? (TRM-06) ----------------------------------------------------------------------
def ask(client: TestClient, headers: Headers, **params: str) -> dict[str, Any]:
    return ok(client.get(AFFECTED, headers=headers, params=params))


def test_trm_06_t02_a_package_is_found_in_every_application_also_transitively(
    client: TestClient, analyst: Headers
) -> None:
    ok(send(client, analyst, name="Web", body=LOCK, filename="package-lock.json", owner="w"), 201)
    pkg = json.dumps({"dependencies": {"qs": "^6.5.0"}})
    ok(send(client, analyst, name="Api", body=pkg, filename="package.json"), 201)
    ok(send(client, analyst, name="Jobs"), 201)

    answer = ask(client, analyst, package="qs", version="6.7.0", ecosystem="npm")

    assert answer["affected"] is True
    assert [(i["project"], i["certain"], i["package"]["path"]) for i in answer["items"]] == [
        ("Web", True, ["express", "body-parser", "qs"]),
        ("Api", False, ["qs"]),
    ]
    assert answer["items"][0]["owner"] == "w"
    assert answer["items"][0]["organization"]
    assert answer["message"] == (
        "Yes: 1 application uses qs 6.7.0, a version with a known problem. 1 more may: the version "
        "is not pinned. 1 application could not be checked in full: Api (lists direct dependencies "
        "only)."
    )
    assert (answer["verdict"], answer["projects_incomplete"]) == ("affected", 1)
    assert answer["projects_checked"] == 2  # a pip list cannot hold an npm package
    assert [a["aliases"] for a in answer["advisories"]] == [["CVE-2022-24999"]]

    by_name = ask(client, analyst, package="qs", ecosystem="npm")
    assert by_name["message"].startswith(
        "Yes: 2 applications use qs, 1 of them in a version with a known problem. 1 more may end "
        "up on one: the version is not pinned."
    )
    other = ask(client, analyst, package="qs", version="7.0.0")
    assert (other["affected"], other["items"], other["advisories"]) == (False, [], [])
    assert other["verdict"] == "in_use"
    assert other["message"].startswith(
        "Not in this version: qs 7.0.0 was not found, but 2 applications use another version"
    )
    assert ask(client, analyst, package="Requests", version="2.28.1.0")["affected"] is True


def test_trm_06_an_advisory_is_found_by_its_id_or_its_cve(
    client: TestClient, analyst: Headers
) -> None:
    ok(send(client, analyst, name="Web", body=LOCK, filename="package-lock.json"), 201)
    for name in ("CVE-2022-24999", "ghsa-hrpp-h998-j3pp"):
        answer = ask(client, analyst, advisory=name)
        assert [i["package"]["name"] for i in answer["items"]] == ["qs"]
        assert answer["message"] == (f"Yes: 1 application uses qs in a version affected by {name}.")
        (advisory,) = answer["advisories"]
        assert "6.7.0 to below 6.7.3" in advisory["affected"]
        assert "6.7.3" in advisory["fixed_in"]


def test_trm_06_not_found_is_told_apart_from_nothing_to_check(
    client: TestClient, analyst: Headers, app: FastAPI
) -> None:
    empty = ask(client, analyst, package="qs")
    assert (empty["affected"], empty["projects_checked"]) == (False, 0)
    assert empty["message"] == (
        "This could not be checked: no dependency list has been sent in yet."
    )
    ok(send(client, analyst), 201)
    wrong_kind = ask(client, analyst, package="qs", ecosystem="npm")
    assert wrong_kind["projects_checked"] == 0
    assert "no dependency list of this kind" in wrong_kind["message"]
    unsure = ask(client, analyst, package="left-pad")  # requirements.txt: direct ones only
    assert (unsure["verdict"], unsure["projects_checked"]) == ("unknown", 1)
    assert unsure["message"] == (
        "Unknown: left-pad was not found in the 1 application checked, but that is not certain. "
        "1 application could not be checked in full: Shop (lists direct dependencies only)."
    )
    ok(send(client, analyst, body=LOCK, filename="package-lock.json"), 201)
    clean = ask(client, analyst, package="left-pad")
    assert (clean["verdict"], clean["projects_checked"]) == ("clear", 1)
    assert clean["message"] == "No: left-pad was not found in the 1 application checked."
    safe = ask(client, analyst, advisory="CVE-2021-23337")
    assert (safe["affected"], safe["projects_checked"], len(safe["advisories"])) == (False, 1, 4)
    assert safe["message"] == (
        "No: none of the 4 packages in CVE-2021-23337 was found in the 1 application checked."
    )

    folder = app.state.settings.advisories_dir
    folder.mkdir()
    (folder / "broken.json").write_text("{")
    unknown = ask(client, analyst, advisory="CVE-1999-0001")
    assert (unknown["affected"], unknown["projects_checked"]) == (False, 0)
    assert "nothing was checked against it" in unknown["message"]
    assert "1 advisory record could not be read" in unknown["message"]


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"package": "a", "advisory": "b"},
        {"advisory": "b", "version": "1"},
        {"package": "  "},
        {"package": "a\u202e"},
        {"package": "a", "ecosystem": "go"},
    ],
)
def test_trm_06_ask_for_one_package_or_one_advisory(
    client: TestClient, analyst: Headers, params: dict[str, str]
) -> None:
    ok(client.get(AFFECTED, headers=analyst, params=params), 422)
