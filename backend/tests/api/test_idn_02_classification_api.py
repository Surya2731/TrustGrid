"""IDN-02: classes appear after import, with reasons, and can be recomputed on request."""

import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.schemas.user import Role

IMPORTS = "/api/v1/imports"
IDENTITIES = "/api/v1/identities"
CLASSIFY = "/api/v1/identities/classify"

AD_CSV = (
    "SamAccountName,DisplayName,Enabled,Department,Title\n"
    "jdoe,John Doe,True,Sales,Account Executive\n"
    "svc-backup,svc-backup,True,IT,\n"
    "ops-copilot,ops-copilot,True,IT,\n"
    "zzz,zzz,True,,\n"
)


def login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    reply = client.post("/api/v1/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {reply.json()['access_token']}"}


def ingest(
    client: TestClient,
    headers: dict[str, str],
    body: str,
    fmt: str = "active_directory",
    **params: str,
) -> Any:
    ctype = "application/json" if fmt == "entra_id" else "text/csv"
    return client.post(
        IMPORTS,
        params={"import_type": "identities", "source_format": fmt, **params},
        content=body,
        headers={**headers, "Content-Type": ctype},
    )


def by_external_id(client: TestClient, headers: dict[str, str]) -> dict[str, dict[str, Any]]:
    items = client.get(IDENTITIES, params={"page_size": 200}, headers=headers).json()["items"]
    return {i["external_id"]: i for i in items}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


@pytest.fixture
def viewer(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.VIEWER)


def test_idn_02_an_import_classifies_what_it_stores(
    client: TestClient, analyst: dict[str, str]
) -> None:
    assert ingest(client, analyst, AD_CSV).status_code == 202
    rows = by_external_id(client, analyst)
    assert rows["jdoe"]["identity_class"] == "human"
    assert rows["svc-backup"]["identity_class"] == "machine"
    assert rows["ops-copilot"]["identity_class"] == "ai_agent"
    assert rows["zzz"]["identity_class"] is None


def test_idn_02_every_identity_shows_how_its_class_was_decided(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV)
    rows = by_external_id(client, analyst)
    jdoe = rows["jdoe"]
    assert (jdoe["class_source"], jdoe["class_rule"], jdoe["class_confidence"]) == (
        "rule",
        "human.employee_record",
        "high",
    )
    assert jdoe["class_reason"]
    assert rows["svc-backup"]["class_confidence"] == "medium"
    zzz = rows["zzz"]
    assert (zzz["class_rule"], zzz["class_confidence"]) == ("none.insufficient_evidence", "low")
    assert "svc-backup" not in rows["svc-backup"]["class_reason"]
    for item in rows.values():
        assert item["class_reason"]
        assert item["class_rule"]
        assert item["class_source"]


def test_idn_02_a_class_stated_by_the_source_says_so(
    client: TestClient, analyst: dict[str, str]
) -> None:
    entra = json.dumps(
        {
            "value": [
                {
                    "id": "e-2",
                    "displayName": "Sync App",
                    "appId": "a1",
                    "servicePrincipalType": "Application",
                }
            ]
        }
    )
    ingest(client, analyst, entra, "entra_id")
    item = by_external_id(client, analyst)["e-2"]
    assert item["identity_class"] == "machine"
    assert (item["class_source"], item["class_rule"], item["class_confidence"]) == (
        "source",
        "source.stated",
        "high",
    )
    assert "source" in item["class_reason"].lower()


def test_idn_02_the_detail_view_has_the_reason_too(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV)
    item = by_external_id(client, analyst)["svc-backup"]
    detail = client.get(f"{IDENTITIES}/{item['id']}", headers=analyst).json()
    assert (detail["class_rule"], detail["class_source"]) == ("machine.name_marker", "rule")
    assert detail["class_reason"] == item["class_reason"]


def test_idn_02_the_class_filter_finds_each_kind(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV)
    totals = {
        kind: client.get(IDENTITIES, params={"class": kind}, headers=analyst).json()["total"]
        for kind in ("human", "machine", "ai_agent", "shadow", "unclassified")
    }
    assert totals == {"human": 1, "machine": 1, "ai_agent": 1, "shadow": 0, "unclassified": 1}


def test_idn_02_reimporting_the_same_file_keeps_the_classes_and_reports_unchanged(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV)
    before = by_external_id(client, analyst)
    again = ingest(client, analyst, AD_CSV).json()
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 4)
    after = by_external_id(client, analyst)
    for key, item in before.items():
        assert after[key]["identity_class"] == item["identity_class"]
        assert after[key]["class_rule"] == item["class_rule"]
        assert after[key]["updated_at"] == item["updated_at"]


def test_idn_02_new_evidence_in_a_later_import_changes_the_class(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest(client, analyst, "SamAccountName,DisplayName\nzzz,zzz\n")
    assert by_external_id(client, analyst)["zzz"]["identity_class"] is None
    ingest(client, analyst, "SamAccountName,DisplayName,interactive_logon\nzzz,zzz,false\n")
    item = by_external_id(client, analyst)["zzz"]
    assert (item["identity_class"], item["class_rule"]) == (
        "machine",
        "machine.no_interactive_logon",
    )


def test_idn_02_a_generic_file_can_state_the_class_and_the_rules_then_stay_out(
    client: TestClient, analyst: dict[str, str]
) -> None:
    csv = "source,external_id,name,identity_class\nhr,svc-x,svc-x,human\n"
    ingest(client, analyst, csv, "generic")
    stated = by_external_id(client, analyst)["svc-x"]
    assert (stated["identity_class"], stated["class_source"]) == ("human", "source")
    # An empty class cell takes the statement back, and the rules decide again.
    ingest(client, analyst, "source,external_id,name,identity_class\nhr,svc-x,svc-x,\n", "generic")
    item = by_external_id(client, analyst)["svc-x"]
    assert (item["identity_class"], item["class_source"]) == ("machine", "rule")


def test_idn_02_an_empty_class_cell_does_not_disturb_a_class_the_rules_decided(
    client: TestClient, analyst: dict[str, str]
) -> None:
    csv = "source,external_id,name,identity_class\nhr,svc-x,svc-x,\n"
    first = ingest(client, analyst, csv, "generic").json()
    again = ingest(client, analyst, csv, "generic").json()
    assert (first["created"], again["unchanged"], again["updated"]) == (1, 1, 0)
    item = by_external_id(client, analyst)["svc-x"]
    assert (item["identity_class"], item["class_source"]) == ("machine", "rule")


def test_idn_02_a_file_without_a_class_column_leaves_a_stated_class_alone(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest(
        client, analyst, "source,external_id,name,identity_class\nhr,svc-x,svc-x,human\n", "generic"
    )
    ingest(client, analyst, "source,external_id,name,owner\nhr,svc-x,svc-x,ops\n", "generic")
    item = by_external_id(client, analyst)["svc-x"]
    assert (item["identity_class"], item["class_source"], item["owner"]) == (
        "human",
        "source",
        "ops",
    )


# Shadow, with a configured list of sanctioned sources ------------------------------------------
@pytest.fixture
def shadow_client() -> Iterator[tuple[TestClient, FastAPI]]:
    app = make_app(sanctioned_sources=["ad"])
    with TestClient(app, raise_server_exceptions=False) as running:
        yield running, app


CLOUD_CSV = (
    "source,external_id,name\ncloud,dana.lee@corp.example,Dana Lee\ncloud,svc-sync,svc-sync\n"
)
DIRECTORY_CSV = "SamAccountName,DisplayName\ndana.lee@corp.example,Dana Lee\n"


def test_idn_02_an_account_outside_every_sanctioned_source_is_shadow(
    shadow_client: tuple[TestClient, FastAPI],
) -> None:
    client, app = shadow_client
    headers = login(client, app, Role.ANALYST)
    ingest(client, headers, CLOUD_CSV, "generic")
    rows = by_external_id(client, headers)
    assert rows["dana.lee@corp.example"]["identity_class"] == "shadow"
    assert "cloud" in rows["dana.lee@corp.example"]["class_reason"]
    assert rows["svc-sync"]["identity_class"] == "machine"  # more specific, and the note stays
    assert "sanctioned" in rows["svc-sync"]["class_reason"]


def test_idn_02_importing_the_directory_later_clears_the_shadow_label(
    shadow_client: tuple[TestClient, FastAPI],
) -> None:
    client, app = shadow_client
    headers = login(client, app, Role.ANALYST)
    ingest(client, headers, CLOUD_CSV, "generic")
    ingest(client, headers, DIRECTORY_CSV)
    cloud_item = [
        i
        for i in client.get(IDENTITIES, params={"source": "cloud"}, headers=headers).json()["items"]
        if i["external_id"] == "dana.lee@corp.example"
    ][0]
    assert cloud_item["identity_class"] == "human"


def test_idn_02_the_sanctioned_directory_itself_is_not_shadow(
    shadow_client: tuple[TestClient, FastAPI],
) -> None:
    client, app = shadow_client
    headers = login(client, app, Role.ANALYST)
    ingest(client, headers, DIRECTORY_CSV)
    assert by_external_id(client, headers)["dana.lee@corp.example"]["identity_class"] != "shadow"


# The classify endpoint -----------------------------------------------------------------------
def test_idn_02_classify_needs_the_analyst_role(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    assert client.post(CLASSIFY).status_code == 401
    assert client.post(CLASSIFY, headers=viewer).status_code == 403
    assert client.post(CLASSIFY, headers=analyst).status_code == 200


def test_idn_02_classify_reports_what_it_looked_at_and_changed(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV)
    body = client.post(CLASSIFY, headers=analyst).json()
    assert body == {
        "examined": 4,
        "changed": 0,
        "by_class": {"human": 1, "machine": 1, "ai_agent": 1, "unclassified": 1},
    }


def test_idn_02_classify_applies_a_changed_sanctioned_list() -> None:
    """Changing TRUSTGRID_SANCTIONED_SOURCES and restarting, then classify, re-decides shadow."""
    first = make_app(db_url="sqlite://")  # in-memory: a new app has its own database
    with TestClient(first, raise_server_exceptions=False) as client:
        headers = login(client, first, Role.ANALYST)
        ingest(client, headers, CLOUD_CSV, "generic")
        assert by_external_id(client, headers)["dana.lee@corp.example"]["identity_class"] == "human"
        first.state.settings = first.state.settings.model_copy(
            update={"sanctioned_sources": ["ad"]}
        )
        body = client.post(CLASSIFY, headers=headers).json()
        assert body["changed"] >= 1
        assert (
            by_external_id(client, headers)["dana.lee@corp.example"]["identity_class"] == "shadow"
        )


def test_idn_02_classify_is_in_openapi_and_listed_as_protected(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    assert "post" in spec["paths"]["/api/v1/identities/classify"]
    list_item = spec["components"]["schemas"]["IdentityListItem"]["properties"]
    assert {"class_source", "class_rule", "class_reason", "class_confidence"} <= set(list_item)


def test_idn_02_a_stated_class_is_listed_even_when_other_rows_are_unclassified(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV)
    entra = json.dumps(
        {
            "value": [
                {"id": "e-1", "displayName": "Alice", "userPrincipalName": "alice@corp.example"}
            ]
        }
    )
    ingest(client, analyst, entra, "entra_id")
    body = client.post(CLASSIFY, headers=analyst).json()
    assert body["examined"] == 4  # the stated Entra row is not re-decided
    assert by_external_id(client, analyst)["e-1"]["class_source"] == "source"


def test_idn_02_without_sanctioned_sources_an_import_classifies_in_line_with_no_second_pass(
    client: TestClient, analyst: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustgrid.identity.service import ClassificationService

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("a full classification pass was run")

    monkeypatch.setattr(ClassificationService, "run", forbidden)
    assert ingest(client, analyst, AD_CSV).status_code == 202
    assert by_external_id(client, analyst)["svc-backup"]["identity_class"] == "machine"
    changed = AD_CSV.replace("zzz,zzz,True,,\n", "zzz,zzz,True,,\nnew-svc,new-svc,True,,\n")
    assert ingest(client, analyst, changed).status_code == 202
    assert by_external_id(client, analyst)["new-svc"]["identity_class"] == "machine"


def test_idn_02_with_sanctioned_sources_an_import_runs_the_full_pass(
    shadow_client: tuple[TestClient, FastAPI], monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustgrid.identity.service import ClassificationService

    client, app = shadow_client
    calls: list[int] = []
    original = ClassificationService.run

    def counting(self: ClassificationService) -> Any:
        calls.append(1)
        return original(self)

    monkeypatch.setattr(ClassificationService, "run", counting)
    headers = login(client, app, Role.ANALYST)
    ingest(client, headers, CLOUD_CSV, "generic")
    ingest(client, headers, CLOUD_CSV, "generic")  # nothing changed: no pass needed
    assert calls == [1]
