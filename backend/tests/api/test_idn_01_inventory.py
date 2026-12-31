"""IDN-01: one inventory from several directories, and the API to read it."""

import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.schemas.user import Role

IMPORTS = "/api/v1/imports"
IDENTITIES = "/api/v1/identities"

AD_CSV = (
    "SamAccountName,DisplayName,Enabled,LastLogonDate,ManagedBy,Department,ObjectGUID\n"
    "jdoe,John Doe,True,2026-03-01T08:00:00Z,,Sales,guid-1\n"
    'svc-backup,svc-backup,True,2026-02-01T00:00:00Z,"CN=Ops,DC=corp",IT,guid-2\n'
    "old.user,Old User,False,,,,guid-3\n"
)
ENTRA_JSON = json.dumps(
    {
        "value": [
            {
                "id": "e-1",
                "displayName": "Alice Smith",
                "userPrincipalName": "alice@corp.example",
                "accountEnabled": True,
                "department": "Eng",
                "signInActivity": {"lastSignInDateTime": "2026-03-01T08:00:00Z"},
            },
            {
                "id": "e-2",
                "displayName": "Sync App",
                "appId": "app-1",
                "servicePrincipalType": "Application",
            },
        ]
    }
)
AWS_CSV = (
    "user,arn,user_creation_time,password_enabled,password_last_used,mfa_active,"
    "access_key_1_active,access_key_1_last_used_date\n"
    "<root_account>,arn:aws:iam::1:root,2020-01-01T00:00:00+00:00,not_supported,2026-01-01T00:00:00+00:00,false,false,N/A\n"
    "alice,arn:aws:iam::1:user/alice,2021-05-01T00:00:00+00:00,true,2026-03-01T08:00:00+00:00,true,true,2026-02-20T00:00:00+00:00\n"
    "ci-bot,arn:aws:iam::1:user/ci-bot,2022-01-01T00:00:00+00:00,false,N/A,false,true,2026-03-02T09:30:00+00:00\n"
)


def login_as(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    token = client.post("/api/v1/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login_as(client, app, Role.ANALYST)


@pytest.fixture
def viewer(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login_as(client, app, Role.VIEWER)


def ingest(
    client: TestClient,
    headers: dict[str, str],
    body: str,
    source_format: str,
    *,
    content_type: str = "text/csv",
    **params: Any,
) -> Any:
    return client.post(
        IMPORTS,
        params={"import_type": "identities", "source_format": source_format, **params},
        content=body,
        headers={**headers, "Content-Type": content_type},
    )


def ingest_all(client: TestClient, analyst: dict[str, str]) -> None:
    assert ingest(client, analyst, AD_CSV, "active_directory").status_code == 202
    assert (
        ingest(client, analyst, ENTRA_JSON, "entra_id", content_type="application/json").status_code
        == 202
    )
    assert ingest(client, analyst, AWS_CSV, "aws_iam").status_code == 202


def listing(client: TestClient, headers: dict[str, str], **params: Any) -> Any:
    return client.get(IDENTITIES, params=params, headers=headers)


# IDN-01-T01 -----------------------------------------------------------------------------------
def test_idn_01_t01_ad_and_cloud_exports_merge_into_one_inventory_with_source_tags(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    ad = ingest(client, analyst, AD_CSV, "active_directory").json()
    cloud = ingest(client, analyst, ENTRA_JSON, "entra_id", content_type="application/json").json()
    assert (ad["created"], ad["source"], ad["source_format"]) == (3, "ad", "active_directory")
    assert (cloud["created"], cloud["source"], cloud["source_format"]) == (2, "entra", "entra_id")

    everything = listing(client, viewer).json()
    assert everything["total"] == 5
    assert {i["source"] for i in everything["items"]} == {"ad", "entra"}
    assert listing(client, viewer, source="ad").json()["total"] == 3
    assert listing(client, viewer, source="entra").json()["total"] == 2


def test_idn_01_t01_three_sources_one_inventory(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    ingest_all(client, analyst)
    body = listing(client, viewer, page_size=200).json()
    assert body["total"] == 8
    by_source = {s: [i for i in body["items"] if i["source"] == s] for s in ("ad", "entra", "aws")}
    assert [len(v) for v in by_source.values()] == [3, 2, 3]


def test_idn_01_a_custom_source_tag_keeps_two_domains_apart(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory", source="ad-corp")
    ingest(client, analyst, AD_CSV, "active_directory", source="ad-emea")
    body = listing(client, viewer).json()
    assert body["total"] == 6
    assert {i["source"] for i in body["items"]} == {"ad-corp", "ad-emea"}


def test_idn_01_active_directory_also_accepts_json(
    client: TestClient, analyst: dict[str, str]
) -> None:
    data = json.dumps(
        [{"SamAccountName": "j1", "DisplayName": "J One", "Enabled": True, "Department": "X"}]
    )
    body = ingest(client, analyst, data, "active_directory", content_type="application/json").json()
    assert (body["created"], body["failed"]) == (1, 0)


def test_idn_01_mapped_values_are_stored_correctly(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    ingest_all(client, analyst)
    items = {i["external_id"]: i for i in listing(client, viewer, page_size=200).json()["items"]}
    jdoe = items["jdoe"]
    assert (jdoe["name"], jdoe["enabled"], jdoe["last_login"]) == (
        "John Doe",
        True,
        "2026-03-01T08:00:00Z",
    )
    assert items["old.user"]["enabled"] is False
    assert items["svc-backup"]["owner"] == "CN=Ops,DC=corp"
    assert items["e-1"]["identity_class"] == "human"
    assert items["e-2"]["identity_class"] == "machine"
    assert items["e-1"]["last_login"] == "2026-03-01T08:00:00Z"
    assert (
        items["arn:aws:iam::1:user/ci-bot"]["last_login"] == "2026-03-02T09:30:00Z"
    )  # from the key
    assert items["arn:aws:iam::1:user/alice"]["last_login"] == "2026-03-01T08:00:00Z"
    assert items["arn:aws:iam::1:root"]["name"] == "<root_account>"
    assert all(i["synthetic"] is False for i in items.values())


# IDN-01-T02 -----------------------------------------------------------------------------------
def test_idn_01_t02_the_same_account_in_two_exports_is_one_record_updated(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    later = AD_CSV.replace("John Doe", "John Q. Doe").replace(
        "jdoe,John Q. Doe,True,2026-03-01T08:00:00Z", "jdoe,John Q. Doe,False,2026-04-01T08:00:00Z"
    )
    second = ingest(client, analyst, later, "active_directory").json()
    assert (second["created"], second["updated"], second["unchanged"]) == (0, 1, 2)
    body = listing(client, viewer, search="doe").json()
    assert body["total"] == 1
    item = body["items"][0]
    assert (item["name"], item["enabled"], item["last_login"]) == (
        "John Q. Doe",
        False,
        "2026-04-01T08:00:00Z",
    )
    assert listing(client, viewer).json()["total"] == 3


def test_idn_01_t02_the_same_name_in_two_sources_stays_two_records(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    ingest_all(client, analyst)
    assert listing(client, viewer, search="alice").json()["total"] == 2  # one in Entra, one in AWS


# IDN-01-T03 -----------------------------------------------------------------------------------
def test_idn_01_t03_unknown_fields_are_kept_for_every_source(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    ingest_all(client, analyst)

    def detail(external_id: str) -> dict[str, Any]:
        items = listing(client, viewer, search=external_id, page_size=200).json()["items"]
        return client.get(f"{IDENTITIES}/{items[0]['id']}", headers=viewer).json()

    assert detail("jdoe")["raw_attributes"] == {"Department": "Sales", "ObjectGUID": "guid-1"}
    entra = detail("e-1")["raw_attributes"]
    assert entra["userPrincipalName"] == "alice@corp.example"
    assert entra["department"] == "Eng"
    assert entra["signInActivity"] == {"lastSignInDateTime": "2026-03-01T08:00:00Z"}
    aws = detail("arn:aws:iam::1:user/alice")["raw_attributes"]
    assert aws["mfa_active"] == "true"
    assert aws["access_key_1_active"] == "true"
    assert aws["password_enabled"] == "true"


# Source options and validation ----------------------------------------------------------------
def test_idn_01_reimporting_an_export_is_idempotent(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest(client, analyst, AWS_CSV, "aws_iam")
    again = ingest(client, analyst, AWS_CSV, "aws_iam").json()
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 3)


@pytest.mark.parametrize(
    ("body", "fmt", "ctype", "params", "status"),
    [
        (ENTRA_JSON, "entra_id", "text/csv", {}, 422),  # Entra exports are JSON
        (AWS_CSV, "aws_iam", "application/json", {}, 422),  # the credential report is CSV
        (AD_CSV, "ldap", "text/csv", {}, 422),  # unknown format
        (AD_CSV, "active_directory", "text/csv", {"source": "Bad Tag!"}, 422),
        (AD_CSV, "active_directory", "text/csv", {"source": ""}, 422),
        (AD_CSV, "active_directory", "text/csv", {"source": "x" * 65}, 422),
        ("source,external_id,name\nidp,1,A\n", "generic", "text/csv", {"source": "other"}, 422),
    ],
)
def test_idn_01_bad_format_or_source_options_are_refused(
    client: TestClient,
    analyst: dict[str, str],
    body: str,
    fmt: str,
    ctype: str,
    params: dict[str, str],
    status: int,
) -> None:
    response = ingest(client, analyst, body, fmt, content_type=ctype, **params)
    assert response.status_code == status
    assert response.json()["code"] in {"validation_error", "invalid_request"}
    assert listing(client, analyst).json()["total"] == 0


def test_idn_01_wrong_columns_for_the_chosen_format_name_the_missing_ones(
    client: TestClient, analyst: dict[str, str]
) -> None:
    response = ingest(client, analyst, "user,name\nalice,Alice\n", "aws_iam")
    assert response.status_code == 422
    assert response.json()["details"] == {"reason": "missing_columns", "columns": ["arn"]}
    response = ingest(client, analyst, "Name,Department\nx,y\n", "active_directory")
    assert response.json()["details"]["columns"] == ["SamAccountName"]


def test_idn_01_row_problems_use_the_formats_own_rules(
    client: TestClient, analyst: dict[str, str]
) -> None:
    csv = (
        "SamAccountName,LastLogonDate\n"
        "ok1,2026-03-01T08:00:00Z\n"
        ",2026-03-01T08:00:00Z\n"  # no account name
        "bad1,3/1/2026 8:00:00 AM\n"  # a locale date we cannot read safely
    )
    body = ingest(client, analyst, csv, "active_directory").json()
    assert body["status"] == "completed_with_errors"
    assert [(e["row"], e["field"], e["code"]) for e in body["errors"]] == [
        (3, "external_id", "missing_field"),
        (3, "name", "missing_field"),  # the name falls back to the account name, which is empty
        (4, "last_login", "invalid_date"),
    ]


def test_idn_01_formula_cells_in_directory_exports_are_defused(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    csv = 'SamAccountName,DisplayName,Description\nx1,"=HYPERLINK(""http://evil"")","@cmd"\n'
    body = ingest(client, analyst, csv, "active_directory").json()
    assert body["neutralized_cells"] == 2
    item = listing(client, viewer).json()["items"][0]
    assert item["name"].startswith("'=")


def test_idn_01_entra_object_without_an_id_is_a_row_error(
    client: TestClient, analyst: dict[str, str]
) -> None:
    data = json.dumps({"value": [{"displayName": "No Id"}, {"id": "ok", "displayName": "Fine"}]})
    body = ingest(client, analyst, data, "entra_id", content_type="application/json").json()
    assert (body["created"], body["failed"]) == (1, 1)
    assert body["errors"][0]["field"] == "external_id"


def test_idn_01_entra_accepts_a_bare_array_too(client: TestClient, analyst: dict[str, str]) -> None:
    data = json.dumps([{"id": "a", "displayName": "A"}])
    assert (
        ingest(client, analyst, data, "entra_id", content_type="application/json").json()["created"]
        == 1
    )


def test_idn_01_entra_wrapper_without_a_list_is_refused(
    client: TestClient, analyst: dict[str, str]
) -> None:
    response = ingest(
        client, analyst, '{"value": "nope"}', "entra_id", content_type="application/json"
    )
    assert response.status_code == 422
    assert response.json()["details"]["reason"] == "invalid_structure"


def test_idn_01_import_report_stores_the_source_format(
    client: TestClient, analyst: dict[str, str]
) -> None:
    created = ingest(client, analyst, AWS_CSV, "aws_iam").json()
    assert (
        client.get(f"{IMPORTS}/{created['id']}", headers=analyst).json()["source_format"]
        == "aws_iam"
    )
    generic = client.post(
        IMPORTS,
        params={"import_type": "identities"},
        content="source,external_id,name\nidp,1,A\n",
        headers={**analyst, "Content-Type": "text/csv"},
    ).json()
    assert (generic["source_format"], generic["source"]) == ("generic", None)


# The inventory API ----------------------------------------------------------------------------
def test_idn_01_inventory_needs_a_signed_in_user_but_any_role(
    client: TestClient, app: FastAPI, viewer: dict[str, str]
) -> None:
    assert client.get(IDENTITIES).status_code == 401
    assert client.get(f"{IDENTITIES}/x").status_code == 401
    assert client.get(IDENTITIES, headers=viewer).status_code == 200
    assert client.get(IDENTITIES, headers={"Authorization": "Bearer nonsense"}).status_code == 401


def test_idn_01_list_shape_and_paging(client: TestClient, analyst: dict[str, str]) -> None:
    ingest_all(client, analyst)
    first = listing(client, analyst, page_size=3).json()
    assert set(first) == {"items", "total", "page", "page_size"}
    assert (first["total"], first["page"], first["page_size"], len(first["items"])) == (8, 1, 3, 3)
    assert "raw_attributes" not in first["items"][0]  # kept out of lists; see the detail view
    seen = [i["id"] for i in first["items"]]
    for page in (2, 3):
        body = listing(client, analyst, page_size=3, page=page).json()
        seen += [i["id"] for i in body["items"]]
    assert len(seen) == 8
    assert len(set(seen)) == 8  # no repeats, nothing missed
    assert listing(client, analyst, page_size=3, page=4).json()["items"] == []
    assert listing(client, analyst, page_size=3, page=4).json()["total"] == 8


def test_idn_01_list_order_is_stable(client: TestClient, analyst: dict[str, str]) -> None:
    ingest_all(client, analyst)
    one = [i["id"] for i in listing(client, analyst, page_size=200).json()["items"]]
    two = [i["id"] for i in listing(client, analyst, page_size=200).json()["items"]]
    assert one == two
    names = [i["name"].lower() for i in listing(client, analyst, page_size=200).json()["items"]]
    assert names == sorted(names)


def test_idn_01_filters_by_class_enabled_and_search(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest_all(client, analyst)
    # Classes come from the source (Entra) or from the rules (IDN-02); only the AWS root account
    # has too little evidence to classify.
    assert listing(client, analyst, **{"class": "machine"}).json()["total"] == 3
    assert listing(client, analyst, **{"class": "human"}).json()["total"] == 4
    assert listing(client, analyst, **{"class": "unclassified"}).json()["total"] == 1
    assert listing(client, analyst, enabled="false").json()["total"] == 1
    assert listing(client, analyst, enabled="true").json()["total"] == 7
    assert listing(client, analyst, source="aws", search="bot").json()["total"] == 1
    assert listing(client, analyst, search="ALICE").json()["total"] == 2  # case-insensitive
    assert listing(client, analyst, search="corp").json()["total"] == 1  # matches the owner text
    assert listing(client, analyst, search="nothing-like-this").json()["total"] == 0


@pytest.mark.parametrize("term", ["%", "\\", "a%b", "' OR 1=1 --", "'; DROP TABLE identities;--"])
def test_idn_01_search_treats_special_characters_as_plain_text(
    client: TestClient, analyst: dict[str, str], term: str
) -> None:
    ingest_all(client, analyst)
    response = listing(client, analyst, search=term)
    assert response.status_code == 200
    assert response.json()["total"] == 0
    assert listing(client, analyst).json()["total"] == 8  # still all there


def test_idn_01_search_underscore_matches_only_a_real_underscore(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ingest_all(client, analyst)
    # Only "<root_account>" contains one. If _ were a wildcard, all 8 would match.
    assert listing(client, analyst, search="_").json()["total"] == 1


@pytest.mark.parametrize(
    "params",
    [
        {"search": "a\x00b"},
        {"search": "line\nbreak"},
        {"page": 0},
        {"page": -1},
        {"page": "x"},
        {"page_size": 0},
        {"page_size": 201},
        {"class": "robot"},
        {"enabled": "maybe"},
        {"search": "x" * 101},
        {"source": "x" * 65},
        {"page": 10**12},
    ],
)
def test_idn_01_bad_query_values_are_validation_errors(
    client: TestClient, analyst: dict[str, str], params: dict[str, Any]
) -> None:
    response = listing(client, analyst, **params)
    assert response.status_code == 422
    assert response.json()["code"] == "validation_error"


def test_idn_01_detail_view(client: TestClient, analyst: dict[str, str]) -> None:
    ingest_all(client, analyst)
    item = listing(client, analyst, search="old.user").json()["items"][0]
    detail = client.get(f"{IDENTITIES}/{item['id']}", headers=analyst)
    assert detail.status_code == 200
    body = detail.json()
    assert body["id"] == item["id"]
    assert body["raw_attributes"] == {"Department": "", "ObjectGUID": "guid-3"}
    assert {"created_at", "updated_at", "synthetic", "source", "external_id"} <= set(body)
    assert client.get(f"{IDENTITIES}/no-such-id", headers=analyst).status_code == 404
    assert client.get(f"{IDENTITIES}/..%2f..%2fetc", headers=analyst).status_code in {404, 405}


def test_idn_01_generated_demo_data_shows_up_flagged_synthetic(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    from trustgrid.datagen import generate, load_into_database
    from trustgrid.db.session import session_scope

    with session_scope(app.state.session_factory) as session:
        load_into_database(session, generate(seed=1, profile="small"))
    body = listing(client, analyst, page_size=200).json()
    assert body["total"] >= 30
    assert all(i["synthetic"] is True for i in body["items"])
    classes = {i["identity_class"] for i in body["items"]}
    assert {"human", "machine"} <= classes


def test_idn_01_endpoints_are_in_openapi(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    assert "get" in spec["paths"]["/api/v1/identities"]
    assert "get" in spec["paths"]["/api/v1/identities/{identity_id}"]
    params = {p["name"] for p in spec["paths"]["/api/v1/identities"]["get"]["parameters"]}
    assert {"class", "source", "enabled", "search", "page", "page_size"} <= params
