"""TRM-06: the verdict. Only `clear` is good news, so everything that could hide a use, a flaw or
a vendor must give another answer, and the message must say what it was."""

import json
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app

API = "/api/v1"
Headers = dict[str, str]
Answer = dict[str, Any]


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    path = tmp_path / "advisories"
    path.mkdir()
    return path


@pytest.fixture
def app(folder: Path) -> FastAPI:
    return make_app(advisories_dir=folder)


class World:
    def __init__(self, client: TestClient, headers: Headers) -> None:
        self.client, self.headers = client, headers

    def send(self, name: str, body: object, filename: str = "package-lock.json") -> Answer:
        text = body if isinstance(body, str) else json.dumps(body)
        response = self.client.post(
            f"{API}/supply/projects",
            params={"name": name, "filename": filename},
            content=text,
            headers={**self.headers, "Content-Type": "text/plain"},
        )
        assert response.status_code == 201, response.text
        report: Answer = response.json()
        return report

    def get(self, path: str, status: int = 200, **params: str) -> Answer:
        response = self.client.get(f"{API}{path}", headers=self.headers, params=params)
        assert response.status_code == status, response.text
        body: Answer = response.json()
        return body

    def ask(self, status: int = 200, **params: str) -> Answer:
        return self.get("/supply/affected", status, **params)

    def vendor(self, name: str) -> Answer:
        return self.get("/trust/affected", vendor=name)

    def integrations(self, *rows: str) -> None:
        body = "source,external_id,vendor,name,kind,enabled,scopes,can_create\n" + "\n".join(rows)
        response = self.client.post(
            f"{API}/imports",
            params={"import_type": "integrations"},
            content=body.encode(),
            headers={**self.headers, "Content-Type": "text/csv"},
        )
        assert response.status_code < 300, response.text
        assert not response.json()["errors"], response.text


@pytest.fixture
def world(app: FastAPI) -> Iterator[World]:
    with TestClient(app, raise_server_exceptions=False) as client:
        add_user(app)
        login = {"email": "analyst@example.com", "password": GOOD_PASSWORD}
        token = client.post(f"{API}/auth/login", json=login).json()["access_token"]
        yield World(client, {"Authorization": f"Bearer {token}"})


def lock(**versions: str) -> Answer:
    """A complete lockfile with these packages, all direct."""
    entries: Answer = {"": {"dependencies": dict.fromkeys(versions, "*")}}
    entries |= {f"node_modules/{name}": {"version": v} for name, v in versions.items()}
    return {"lockfileVersion": 3, "packages": entries}


def advisory(id: str, package: str, *versions: str, ecosystem: str = "npm", **more: Any) -> Answer:
    entry = {"package": {"ecosystem": ecosystem, "name": package}, "versions": list(versions)}
    return {"id": id, "summary": "x", "affected": [entry], **more}


# H1: what was left out is remembered ------------------------------------------------------------
@pytest.mark.parametrize(
    ("line", "package"),
    [
        ("requests @ https://bob:hunter2@files.test/requests-2.28.1.tar.gz", "requests"),
        ("https://bob:hunter2@files.test/requests-2.28.1.tar.gz?token=hunter2", "requests"),
        ("./wheels/Flask_Cors-4.0.0-py3-none-any.whl", "flask-cors"),
        ("-e git+https://bob:hunter2@git.test/x.git#egg=requests", "requests"),
        ("requests=2.0", "requests"),
    ],
)
def test_trm_06_a_skipped_line_that_names_the_package_is_mentioned(
    world: World, line: str, package: str
) -> None:
    world.send("Web", f"click==8.1.7\n{line}\n", "requirements.txt")

    answer = world.ask(package=package)

    assert answer["verdict"] == "unknown"
    assert answer["affected"] is False
    assert answer["projects_incomplete"] == 1
    assert "Web" in answer["message"]
    assert f"line 2, which is about {package}" in answer["message"]
    assert "hunter2" not in json.dumps(world.get("/supply/projects")) + answer["message"]


def test_trm_07_problems_are_stored_and_shown_with_the_project(world: World) -> None:
    lines = "\n".join(f"-r f{n}.txt" for n in range(150))
    report = world.send("Web", f"click==8.1.7\n--no-binary :all:\n{lines}\n", "requirements.txt")

    project = report["project"]
    assert (project["complete"], project["problem_count"]) == (False, 150)  # an option is no gap
    assert "150 lines were left out" in project["incomplete_reason"]
    detail = world.get(f"/supply/projects/{project['id']}")
    assert len(detail["problems"]) == 100
    assert detail["problems"][0]["line"] == 3
    assert "-r points to f0.txt" in detail["problems"][0]["message"]
    assert world.get("/supply/projects")["items"] == [project]

    again = world.send("Web", lock(a="1.0.0"))["project"]  # replaced with the list
    assert (again["complete"], again["incomplete_reason"], again["problem_count"]) == (
        True,
        None,
        0,
    )


@pytest.mark.parametrize(
    ("body", "filename"),
    [
        (  # a component nobody can identify
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {"bom-ref": "a", "name": "a", "purl": "pkg:npm/a@1.0.0"},
                    {"bom-ref": "q", "name": "qs", "version": "6.7.0", "type": "library"},
                ],
                "dependencies": [{"ref": "a", "dependsOn": ["q"]}],
            },
            "bom.json",
        ),
        (  # from git, so not in the lockfile
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"ok": "1", "qs": "github:x/y"}},
                    "node_modules/ok": {"version": "1.0.0"},
                },
            },
            "package-lock.json",
        ),
        ({"dependencies": {"ok": "1.0.0", "qs": "github:x/y"}}, "package.json"),
    ],
)
def test_trm_06_an_incomplete_npm_list_is_never_clear(
    world: World, body: Answer, filename: str
) -> None:
    world.send("Web", body, filename)
    named = world.ask(package="qs")
    assert (named["verdict"], named["projects_incomplete"]) == ("unknown", 1)
    assert "about qs" in named["message"]
    other = world.ask(package="left-pad")
    assert other["verdict"] == "unknown"
    assert "about left-pad" not in other["message"]
    assert world.ask(advisory="CVE-2022-24999")["verdict"] == "unknown"


def test_trm_06_a_component_of_another_kind_is_not_a_gap(world: World) -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "components": [
            {"bom-ref": "a", "name": "a", "purl": "pkg:npm/a@1.0.0"},
            {"bom-ref": "b", "name": "b", "purl": "pkg:npm/b@1.0.0"},
            {"bom-ref": "d", "name": "libc6", "purl": "pkg:deb/debian/libc6@2.36"},
            {"bom-ref": "f", "name": "x.js", "type": "file"},
        ],
        "dependencies": [{"ref": "a", "dependsOn": ["b", "d"]}],
    }
    report = world.send("Web", bom, "bom.json")
    assert report["project"]["complete"] is True
    assert any("libc6" in p["message"] for p in report["problems"])
    assert world.ask(package="left-pad")["verdict"] == "clear"
    bom["compositions"] = [{"aggregate": "incomplete"}]
    assert world.send("Web", bom, "bom.json")["project"]["complete"] is False


# H2: requirements.txt and package.json name direct dependencies only ----------------------------
@pytest.mark.parametrize(
    ("body", "filename"),
    [("click==8.1.7\n", "requirements.txt"), ('{"dependencies": {"a": "1.0.0"}}', "package.json")],
)
def test_trm_06_a_list_of_direct_dependencies_is_never_clear(
    world: World, body: str, filename: str
) -> None:
    project = world.send("Nightly reports", body, filename)["project"]
    assert project["complete"] is False
    assert "direct dependencies only" in project["incomplete_reason"]

    answer = world.ask(package="numpy")

    assert answer["verdict"] == "unknown"
    assert not answer["message"].startswith("No")
    assert "Nightly reports" in answer["message"]
    assert "direct dependencies only" in answer["message"]


def test_trm_06_clear_needs_a_complete_list(world: World) -> None:
    assert world.ask(package="left-pad")["verdict"] == "unknown"  # nothing loaded
    world.send("Web", lock(lodash="4.17.21"))
    answer = world.ask(package="left-pad")
    assert (answer["verdict"], answer["projects_checked"], answer["projects_incomplete"]) == (
        "clear",
        1,
        0,
    )
    assert answer["message"].startswith("No: left-pad ")
    assert world.ask(package="left-pad", ecosystem="pypi")["verdict"] == "unknown"
    assert world.ask(advisory="MAL-2025-46969")["verdict"] == "clear"
    assert world.ask(advisory="CVE-1999-0001")["verdict"] == "unknown"  # not one we hold
    world.send("Jobs", "click==8.1.7\n", "requirements.txt")
    assert world.ask(package="left-pad")["verdict"] == "unknown"  # could be a pip package
    assert world.ask(package="left-pad", ecosystem="npm")["verdict"] == "clear"


def test_trm_06_many_incomplete_lists_do_not_flood_the_message(world: World) -> None:
    for n in range(8):
        world.send(f"App {n}", "click==8.1.7\n", "requirements.txt")
    answer = world.ask(package="numpy")
    assert answer["projects_incomplete"] == 8
    assert "and 5 more" in answer["message"]
    assert len(answer["message"]) < 600


# H4: vendor names -------------------------------------------------------------------------------
ESTATE = (
    "entra,a,Salesloft Inc.,Drift chat,oauth_app,true,Files.Read,",
    "entra,b,Crédit  Labs,Ledger,oauth_app,true,Files.Read,",
    "entra,c,Old Co,Old,oauth_app,false,Files.Read,",
    "entra,d,Globex,Globe,oauth_app,true,Files.Read,",
)


@pytest.mark.parametrize(
    "asked",
    [
        "Crédit Labs",
        unicodedata.normalize("NFD", "crédit labs"),
        " CRÉDIT \u00a0 LABS ",
        "Ｃrédit Labs",  # full-width letter
    ],
)
def test_trm_06_one_vendor_written_in_different_ways_is_found(world: World, asked: str) -> None:
    world.integrations(*ESTATE)
    answer = world.vendor(asked)
    assert (answer["verdict"], len(answer["items"])) == ("affected", 1)
    assert world.get("/trust/revocation-plan", vendor=asked)["integrations"] == 1


@pytest.mark.parametrize(
    "asked", ["Salesloft", "Salesloft, LLC", "Drift chat", "drift", "Sales-loft", "Saleslofft"]
)
def test_trm_06_a_near_match_is_unknown_with_suggestions(world: World, asked: str) -> None:
    world.integrations(*ESTATE)
    answer = world.vendor(asked)
    assert answer["verdict"] == "unknown"
    assert answer["items"] == []
    assert answer["suggestions"] == ["Salesloft Inc."]
    assert "Salesloft Inc." in answer["message"]
    assert not answer["message"].startswith("No")
    plan = world.get("/trust/revocation-plan", vendor=asked)
    assert plan["steps"] == []
    assert "Salesloft Inc." in plan["note"]


def test_trm_06_the_vendor_verdicts(world: World) -> None:
    assert world.vendor("Acme")["verdict"] == "unknown"  # nothing loaded
    world.integrations(*ESTATE)
    clear = world.vendor("Hooli")
    assert (clear["verdict"], clear["suggestions"]) == ("clear", [])
    assert world.vendor("globex")["verdict"] == "affected"
    off = world.vendor("old co")
    assert (off["verdict"], off["affected"]) == ("off", True)
    assert world.vendor("  ")["verdict"] == "unknown"


def test_trm_06_a_found_vendor_also_names_similar_ones(world: World) -> None:
    world.integrations(*ESTATE, "slack,z,Globex Ltd,Bot,oauth_app,true,Files.Read,")
    answer = world.vendor("Globex")
    assert (answer["verdict"], answer["suggestions"]) == ("affected", ["Globex Ltd"])
    assert "Globex Ltd" in answer["message"]


# M6 and grammar ---------------------------------------------------------------------------------
def test_trm_06_switched_off_does_not_claim_that_nothing_is_reachable(world: World) -> None:
    world.integrations(*ESTATE)
    message = world.vendor("old co")["message"]
    assert "reachable" not in message
    assert "may still work" in message


def test_trm_06_one_integration_on_record_reads_well(world: World) -> None:
    world.integrations(ESTATE[3])
    message = world.vendor("Hooli")["message"]
    assert message == "No: the only integration on record is not from Hooli."


# H5: a version that cannot be compared ----------------------------------------------------------
@pytest.mark.parametrize("version", ["4.17.x", "^4.17.0", "<4.17.21", "4.17", "*", "latest"])
def test_trm_06_a_version_that_cannot_be_compared_is_refused(world: World, version: str) -> None:
    world.send("Web", lock(lodash="4.17.20"))
    for more in ({}, {"ecosystem": "npm"}):
        body = world.ask(422, package="lodash", version=version, **more)
        assert "one exact version" in body["message"]


def test_trm_06_a_version_only_needs_to_fit_where_the_package_is(world: World) -> None:
    world.send("Jobs", "Django==4.2\npytz==2004d\n", "requirements.txt")
    assert world.ask(package="django", version="4.2")["items"]  # two numbers are fine for pip
    assert world.ask(package="pytz", version="2004D")["verdict"] == "in_use"  # the same text
    world.ask(422, package="pytz", version="2005e")


@pytest.mark.parametrize("package", ["lodash@4.17.20", "flask==3.0.0", "flask[async]", "a b"])
def test_trm_06_a_name_that_is_not_only_a_name_is_refused(world: World, package: str) -> None:
    assert "only the name" in world.ask(422, package=package)["message"]


# H6: advisories that cannot be read -------------------------------------------------------------
def test_trm_08_one_bad_record_does_not_take_the_others_with_it(world: World, folder: Path) -> None:
    good, bad = advisory("X-1", "left-pad", "1.0.0"), advisory("X-2", "qs", "")
    (folder / "feed.json").write_text(json.dumps([bad, good]))
    world.send("Web", lock(**{"left-pad": "1.0.0", "lodash": "4.17.21"}))

    assert world.ask(package="left-pad")["verdict"] == "affected"
    for path in ("/supply/projects", "/supply/findings"):
        assert world.get(path)["advisory_problems"] == 1
    fine = world.ask(package="lodash")
    assert (fine["verdict"], fine["advisory_problems"]) == ("in_use", 1)
    assert "could not be read" not in fine["message"]  # it is about another package

    unknown = world.ask(advisory="X-2")
    assert unknown["verdict"] == "unknown"
    assert "X-2" in unknown["message"]
    assert "could not be read" in unknown["message"]


def test_trm_08_a_broken_record_that_could_change_the_answer_takes_clear_away(
    world: World, folder: Path
) -> None:
    world.send("Web", lock(lodash="4.17.21"))
    chalk = "MAL-2025-46969"
    assert world.ask(advisory=chalk)["verdict"] == "clear"
    (folder / "a.json").write_text(json.dumps(advisory("Y-1", "other", "")))
    assert world.ask(advisory=chalk)["verdict"] == "clear"  # another advisory
    (folder / "b.json").write_text(json.dumps(advisory("Y-2", "other", "", aliases=[chalk])))
    answer = world.ask(advisory=chalk)
    assert (answer["verdict"], answer["advisory_problems"]) == ("unknown", 2)
    (folder / "b.json").write_text("{ not json")  # nobody can say what it was about
    assert world.ask(advisory=chalk)["verdict"] == "unknown"
    in_use = world.ask(package="lodash")
    assert in_use["verdict"] == "in_use"
    assert "1 advisory record could not be read" in in_use["message"]


# M3, M4, M5 -------------------------------------------------------------------------------------
def test_trm_06_the_lookup_of_an_npm_name_ignores_case(world: World, folder: Path) -> None:
    (folder / "a.json").write_text(json.dumps(advisory("X-1", "JSONStream", "1.3.5")))
    world.send("Web", lock(JSONStream="1.3.5"))
    for name in ("jsonstream", "JSONStream", "JSONSTREAM"):
        answer = world.ask(package=name, version="1.3.5")
        assert (answer["verdict"], [a["id"] for a in answer["advisories"]]) == (
            "affected",
            ["X-1"],
        ), name


def test_trm_06_using_a_fixed_version_is_in_use_not_affected(world: World) -> None:
    world.send("Good", lock(lodash="4.17.21"))
    answer = world.ask(package="lodash")
    assert (answer["verdict"], answer["affected"]) == ("in_use", True)
    assert [i["advisory_ids"] for i in answer["items"]] == [[]]
    assert [a["aliases"] for a in answer["advisories"]] == [["CVE-2021-23337"]]  # still listed
    assert "no known problem" in answer["message"]
    fixed = world.ask(advisory="CVE-2021-23337")
    assert fixed["verdict"] == "in_use"
    assert fixed["message"] == (
        "In use: 1 application uses lodash, not in a version affected by CVE-2021-23337."
    )

    world.send("Bad", lock(lodash="4.17.20"))
    both = world.ask(package="lodash")
    assert both["verdict"] == "affected"
    assert [(i["project"], i["advisory_ids"]) for i in both["items"]] == [
        ("Bad", ["GHSA-35jh-r3h4-6jhm"]),
        ("Good", []),
    ]
    assert both["message"] == (
        "Yes: 2 applications use lodash, 1 of them in a version with a known problem."
    )


def test_trm_06_an_unpinned_package_with_a_known_problem_is_maybe(world: World) -> None:
    world.send("Jobs", "requests>=2\nurllib3>=1.0.*\n", "requirements.txt")
    for name in ("requests", "urllib3"):  # the range that cannot be read is kept, as any version
        answer = world.ask(package=name)
        assert answer["verdict"] == "maybe", name
        assert answer["items"][0]["certain"] is False
        assert answer["items"][0]["advisory_ids"]
    assert world.ask(advisory="CVE-2023-32681")["verdict"] == "maybe"


def test_trm_06_another_version_in_use_is_not_clear(world: World) -> None:
    world.send("Web", lock(lodash="4.17.20"))
    answer = world.ask(package="lodash", version="4.17.21")
    assert (answer["verdict"], answer["items"]) == ("in_use", [])
    assert answer["message"] == (
        "Not in this version: lodash 4.17.21 was not found, but 1 application uses another "
        "version, with a known problem."
    )


def test_trm_08_two_records_of_yours_with_one_id_are_merged(world: World, folder: Path) -> None:
    (folder / "a.json").write_text(
        json.dumps([advisory("X-1", "aa", "1.0.0"), advisory("X-1", "bb", "1.0.0")])
    )
    more = advisory("X-1", "aa", "2.0.0", aliases=["CVE-9"])
    (folder / "b.json").write_text(json.dumps(more))
    world.send("One", lock(aa="1.0.0", bb="1.0.0"))
    world.send("Two", lock(aa="2.0.0"))
    found = world.get("/supply/findings")["items"]
    assert [(f["project"], f["package"]["name"]) for f in found] == [
        ("One", "aa"),
        ("One", "bb"),
        ("Two", "aa"),
    ]
    assert {f["advisory_id"] for f in found} == {"X-1"}
    assert len(world.ask(advisory="cve-9")["items"]) == 3  # one id, so one set of names
    assert world.get("/supply/projects")["advisory_problems"] == 0
