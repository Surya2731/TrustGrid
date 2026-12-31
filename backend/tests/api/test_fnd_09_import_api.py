"""FND-09: uploading identity files over HTTP (acceptance tests T01 to T04 and the edge cases)."""

import io
import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import IdentityRecord, ImportRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

URL = "/api/v1/imports"
CSV = {"Content-Type": "text/csv"}
HEADER = "source,external_id,name,identity_class,enabled,last_login,owner,department\n"


def login_as(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    token = client.post("/api/v1/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login_as(client, app, Role.ANALYST)


def rows(count: int, start: int = 0) -> str:
    return "".join(
        f"idp,user-{i:04d},User {i},human,true,2026-03-01T08:00:00Z,it-ops,Sales\n"
        for i in range(start, start + count)
    )


def upload(
    client: TestClient,
    headers: dict[str, str],
    body: str | bytes,
    *,
    content_type: str = "text/csv",
    **params: Any,
) -> Any:
    query = {"import_type": "identities", **params}
    return client.post(
        URL, params=query, content=body, headers={**headers, "Content-Type": content_type}
    )


def stored(app: FastAPI) -> list[IdentityRecord]:
    from sqlalchemy import select

    with session_scope(app.state.session_factory) as session:
        return list(session.scalars(select(IdentityRecord).order_by(IdentityRecord.external_id)))


# FND-09-T01 -------------------------------------------------------------------------------------
def test_fnd_09_t01_valid_csv_creates_every_row(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    response = upload(client, analyst, HEADER + rows(100), filename="people.csv")
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "completed"
    assert (body["rows_total"], body["created"], body["updated"], body["unchanged"]) == (
        100,
        100,
        0,
        0,
    )
    assert body["failed"] == 0
    assert body["errors"] == []
    assert len(stored(app)) == 100


def test_fnd_09_t01_imported_data_is_flagged_not_synthetic(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    upload(client, analyst, HEADER + rows(3))
    assert all(record.synthetic is False for record in stored(app))
    assert upload(client, analyst, HEADER + rows(1)).json()["synthetic"] is False


def test_fnd_09_t01_fields_are_stored_correctly(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    upload(
        client,
        analyst,
        HEADER + 'ad,jdoe,"Doe, Jane",machine,no,2026-03-01T08:00:00+02:00,ops,Eng\n',
    )
    record = stored(app)[0]
    assert (record.source, record.external_id, record.name) == ("ad", "jdoe", "Doe, Jane")
    assert record.identity_class == "machine"
    assert record.enabled is False
    assert record.last_login is not None
    assert record.last_login.hour == 6  # stored as UTC
    assert record.owner == "ops"
    assert record.raw_attributes == {"department": "Eng"}


def test_fnd_09_json_upload_works_like_csv(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    data = [
        {"source": "idp", "external_id": f"j-{i}", "name": f"J {i}", "tier": {"level": i}}
        for i in range(5)
    ]
    body = upload(client, analyst, json.dumps(data), content_type="application/json").json()
    assert (body["format"], body["created"]) == ("json", 5)
    assert stored(app)[0].raw_attributes == {"tier": {"level": 0}}


def test_fnd_09_excel_csv_content_type_is_accepted(
    client: TestClient, analyst: dict[str, str]
) -> None:
    response = upload(client, analyst, HEADER + rows(1), content_type="application/vnd.ms-excel")
    assert response.json()["format"] == "csv"


def test_fnd_09_content_type_charset_parameter_is_accepted(
    client: TestClient, analyst: dict[str, str]
) -> None:
    response = upload(client, analyst, HEADER + rows(1), content_type="text/csv; charset=utf-8")
    assert response.status_code == 202


# FND-09-T02 -------------------------------------------------------------------------------------
def test_fnd_09_t02_bad_rows_are_listed_with_row_numbers(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    csv = (
        HEADER
        + rows(2)  # rows 2 and 3 are fine
        + "idp,,Missing Id,human,true,,,\n"  # row 4
        + rows(1, start=10)  # row 5
        + "idp,bad-class,Bad,robot,true,,,\n"  # row 6
        + "idp,bad-date,Bad,human,true,yesterday,,\n"  # row 7
    )
    body = upload(client, analyst, csv).json()
    assert body["status"] == "completed_with_errors"
    assert (body["rows_total"], body["created"], body["failed"]) == (6, 3, 3)
    assert [(e["row"], e["field"], e["code"]) for e in body["errors"]] == [
        (4, "external_id", "missing_field"),
        (6, "identity_class", "invalid_value"),
        (7, "last_login", "invalid_date"),
    ]
    assert len(stored(app)) == 3  # the good rows were kept


def test_fnd_09_error_report_never_repeats_cell_values(
    client: TestClient, analyst: dict[str, str]
) -> None:
    marker = "PRIVATE-PERSON-xyz"
    body = upload(client, analyst, HEADER + f"idp,1,{marker},robot,true,,,\n").json()
    assert body["errors"]
    assert marker not in json.dumps(body)


def test_fnd_09_duplicate_rows_inside_the_file_are_reported(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    csv = HEADER + "idp,u1,First,human,true,,,\nidp,u1,Second,human,true,,,\n"
    body = upload(client, analyst, csv).json()
    assert [(e["row"], e["code"]) for e in body["errors"]] == [(3, "duplicate_in_file")]
    assert [r.name for r in stored(app)] == ["First"]


def test_fnd_09_wrong_cell_count_is_a_row_error(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = upload(client, analyst, "source,external_id,name\nidp,1\nidp,2,B\n").json()
    assert [(e["row"], e["code"]) for e in body["errors"]] == [(2, "wrong_cell_count")]
    assert body["created"] == 1


def test_fnd_09_json_row_errors_use_array_positions(
    client: TestClient, analyst: dict[str, str]
) -> None:
    data = [{"source": "idp", "external_id": "a", "name": "A"}, 5, {"source": "idp", "name": "B"}]
    body = upload(client, analyst, json.dumps(data), content_type="application/json").json()
    assert [(e["row"], e["code"]) for e in body["errors"]] == [
        (2, "not_an_object"),
        (3, "missing_field"),
    ]


def test_fnd_09_strict_mode_saves_nothing_when_any_row_is_bad(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    csv = HEADER + rows(5) + "idp,,Bad,,,,,\n"
    body = upload(client, analyst, csv, strict="true").json()
    assert body["status"] == "rejected"
    assert (body["created"], body["failed"]) == (0, 1)
    assert stored(app) == []


def test_fnd_09_error_list_is_capped_but_counts_are_exact() -> None:
    app = make_app(import_max_errors_kept=5)
    with TestClient(app) as client:
        headers = login_as(client, app, Role.ANALYST)
        body = upload(client, headers, HEADER + "idp,,x,,,,,\n" * 20).json()
    assert body["failed"] == 20
    assert len(body["errors"]) == 5
    assert body["errors_truncated"] is True


# FND-09-T03 -------------------------------------------------------------------------------------
def test_fnd_09_t03_reimporting_the_same_file_changes_nothing(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    csv = HEADER + rows(40)
    first = upload(client, analyst, csv).json()
    before = [(r.id, r.updated_at) for r in stored(app)]
    second = upload(client, analyst, csv).json()
    assert (first["created"], first["unchanged"]) == (40, 0)
    assert (second["created"], second["updated"], second["unchanged"]) == (0, 0, 40)
    assert [(r.id, r.updated_at) for r in stored(app)] == before
    assert first["id"] != second["id"]
    assert first["file_sha256"] == second["file_sha256"]


def test_fnd_09_t03_changed_rows_are_updated_in_place(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    upload(client, analyst, HEADER + rows(3))
    ids = {r.external_id: r.id for r in stored(app)}
    changed = HEADER + rows(3).replace("User 1,", "Renamed,")
    body = upload(client, analyst, changed).json()
    assert (body["created"], body["updated"], body["unchanged"]) == (0, 1, 2)
    after = {r.external_id: (r.id, r.name) for r in stored(app)}
    assert after["user-0001"] == (ids["user-0001"], "Renamed")


def test_fnd_09_t03_a_column_missing_from_the_file_leaves_stored_values(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    upload(client, analyst, HEADER + "idp,u1,Alice,human,true,,ops,Sales\n")
    body = upload(client, analyst, "source,external_id,name\nidp,u1,Alice\n").json()
    assert body["unchanged"] == 1
    record = stored(app)[0]
    assert (record.owner, record.identity_class) == ("ops", "human")


def test_fnd_09_t03_an_empty_cell_clears_the_stored_value(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    upload(client, analyst, HEADER + "idp,u1,Alice,human,true,,ops,Sales\n")
    upload(client, analyst, HEADER + "idp,u1,Alice,human,true,,,Sales\n")
    assert stored(app)[0].owner is None


def test_fnd_09_t03_the_same_id_in_two_sources_is_two_identities(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    upload(client, analyst, "source,external_id,name\nidp,u1,A\nad,u1,A\n")
    assert len(stored(app)) == 2


# FND-09-T04 -------------------------------------------------------------------------------------
def test_fnd_09_t04_oversize_file_is_rejected_and_nothing_is_saved() -> None:
    app = make_app(import_max_bytes=2_000)
    with TestClient(app) as client:
        headers = login_as(client, app, Role.ANALYST)
        response = upload(client, headers, HEADER + rows(100))
        assert response.status_code == 413
        assert response.json()["code"] == "payload_too_large"
        assert stored(app) == []  # read while the app (and its in-memory database) is still up


def test_fnd_09_t04_oversize_is_caught_without_a_content_length_header() -> None:
    app = make_app(import_max_bytes=2_000)

    def chunks() -> Iterator[bytes]:
        for _ in range(100):
            yield b"x" * 100

    with TestClient(app) as client:
        headers = login_as(client, app, Role.ANALYST)
        response = client.post(
            URL,
            params={"import_type": "identities"},
            content=chunks(),
            headers={**headers, "Content-Type": "text/csv"},
        )
    assert response.status_code == 413


def test_fnd_09_t04_a_file_exactly_at_the_limit_is_accepted() -> None:
    body = "source,external_id,name\nidp,1,A\n"
    app = make_app(import_max_bytes=len(body.encode()))
    with TestClient(app) as client:
        headers = login_as(client, app, Role.ANALYST)
        assert upload(client, headers, body).status_code == 202
        assert upload(client, headers, body + " ").status_code == 413


def test_fnd_09_t04_formula_cells_are_stored_neutralized(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    csv = HEADER + 'idp,u1,=HYPERLINK("http://x"),human,true,,@boss,+1 555\n'
    body = upload(client, analyst, csv).json()
    assert body["neutralized_cells"] == 3
    record = stored(app)[0]
    assert record.name == '\'=HYPERLINK("http://x")'
    assert record.owner == "'@boss"
    assert record.raw_attributes == {"department": "'+1 555"}


def test_fnd_09_t04_reimporting_neutralized_data_is_still_idempotent(
    client: TestClient, analyst: dict[str, str]
) -> None:
    csv = HEADER + "idp,u1,=1+1,,,,,\n"
    upload(client, analyst, csv)
    assert upload(client, analyst, csv).json()["unchanged"] == 1


@pytest.mark.parametrize(
    ("data", "content_type", "status", "reason"),
    [
        (b"\x1f\x8b\x08\x00" + b"x" * 50, "text/csv", 415, None),
        (b"PK\x03\x04" + b"x" * 50, "text/csv", 415, None),
        (b"", "text/csv", 422, "empty_file"),
        (b"source,external_id,name\n", "text/csv", 422, "no_data_rows"),
        (b"a,b\n\xff\xfe\xfa,c\n", "text/csv", 422, "unsupported_encoding"),
        (b"source,external_id,name\nidp,1,A\x00B\n", "text/csv", 422, "null_byte"),
        (b"external_id,name\n1,A\n", "text/csv", 422, "missing_columns"),
        (b"source,source,external_id,name\n", "text/csv", 422, "duplicate_columns"),
        (b"[" * 5000 + b"]" * 5000, "application/json", 422, "too_deeply_nested"),
        (b"[" * 100_000 + b"]" * 100_000, "application/json", 422, "malformed_json"),
        (b'{"identities": []}', "application/json", 422, "invalid_structure"),
        (b"MZ\x90\x00", "application/octet-stream", 415, None),
        (b"source,external_id,name\nidp,1,A\n", "text/html", 415, None),
        (b"source,external_id,name\nidp,1,A\n", "", 415, None),
    ],
)
def test_fnd_09_t04_hostile_or_unusable_files_are_refused_cleanly(
    client: TestClient,
    app: FastAPI,
    analyst: dict[str, str],
    data: bytes,
    content_type: str,
    status: int,
    reason: str | None,
) -> None:
    response = client.post(
        URL,
        params={"import_type": "identities"},
        content=data,
        headers={**analyst, **({"Content-Type": content_type} if content_type else {})},
    )
    assert response.status_code == status
    body = response.json()
    assert set(body) == {"code", "message", "details", "request_id"}
    if reason:
        assert body["code"] == "invalid_file"
        assert body["details"]["reason"] == reason
    assert stored(app) == []


def test_fnd_09_t04_too_many_rows_is_refused() -> None:
    app = make_app(import_max_rows=10)
    with TestClient(app) as client:
        headers = login_as(client, app, Role.ANALYST)
        response = upload(client, headers, HEADER + rows(11))
        assert response.status_code == 422
        assert response.json()["details"]["reason"] == "too_many_rows"
        assert stored(app) == []


def test_fnd_09_t04_sql_and_script_text_is_stored_as_plain_text(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    payloads = [
        "x'); DROP TABLE identities;--",
        "<script>alert(1)</script>",
        "{{7*7}}",
        "${7*7}",
        "../../etc/passwd",
    ]
    csv = "source,external_id,name\n" + "".join(f'idp,p{i},"{p}"\n' for i, p in enumerate(payloads))
    assert upload(client, analyst, csv).json()["created"] == len(payloads)
    assert sorted(r.name for r in stored(app)) == sorted(payloads)


def test_fnd_09_t04_utf16_and_bom_files_import(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    text = "source,external_id,name\nidp,u1,Zoë\n"
    assert upload(client, analyst, b"\xef\xbb\xbf" + text.encode()).json()["created"] == 1
    assert (
        upload(client, analyst, b"\xff\xfe" + text.replace("u1", "u2").encode("utf-16-le")).json()[
            "created"
        ]
        == 1
    )
    assert {r.name for r in stored(app)} == {"Zoë"}


def test_fnd_09_t04_filename_is_reduced_to_a_safe_display_name(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = upload(client, analyst, HEADER + rows(1), filename="../../etc/pass\x00wd.csv").json()
    assert body["filename"] == "passwd.csv"
    body = upload(client, analyst, HEADER + rows(1), filename="C:\\Users\\x\\ids.csv").json()
    assert body["filename"] == "ids.csv"
    assert upload(client, analyst, HEADER + rows(1)).json()["filename"] is None


# Access control, status and logs ----------------------------------------------------------------
def test_fnd_09_upload_needs_a_signed_in_analyst(client: TestClient, app: FastAPI) -> None:
    assert upload(client, {}, HEADER + rows(1)).status_code == 401
    viewer = login_as(client, app, Role.VIEWER)
    assert upload(client, viewer, HEADER + rows(1)).status_code == 403
    assert stored(app) == []
    admin = login_as(client, app, Role.ADMIN)
    assert upload(client, admin, HEADER + rows(1)).status_code == 202


def test_fnd_09_unauthenticated_callers_cannot_make_the_server_read_a_big_body() -> None:
    app = make_app(import_max_bytes=100)
    with TestClient(app) as client:
        response = upload(client, {}, "x" * 10_000)
    assert response.status_code == 401  # not 413: the body was never read


def test_fnd_09_unknown_import_type_is_a_validation_error(
    client: TestClient, analyst: dict[str, str]
) -> None:
    response = client.post(
        URL, params={"import_type": "passwords"}, content=b"a", headers={**analyst, **CSV}
    )
    assert response.status_code == 422
    assert response.json()["code"] == "validation_error"


def test_fnd_09_import_status_can_be_read_back(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    created = upload(client, analyst, HEADER + rows(2) + "idp,,Bad,,,,,\n", filename="a.csv").json()
    fetched = client.get(f"{URL}/{created['id']}", headers=analyst)
    assert fetched.status_code == 200
    assert fetched.json() == created
    with session_scope(app.state.session_factory) as session:
        record = session.get(ImportRecord, created["id"])
        assert record is not None
        assert (record.created, record.failed, record.import_type) == (2, 1, "identities")
        assert record.created_by is not None
        assert record.finished_at is not None


def test_fnd_09_import_status_errors(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    assert client.get(f"{URL}/does-not-exist", headers=analyst).status_code == 404
    assert client.get(f"{URL}/x").status_code == 401
    viewer = login_as(client, app, Role.VIEWER)
    assert client.get(f"{URL}/x", headers=viewer).status_code == 403


def test_fnd_09_logs_hold_counts_but_no_cell_values(
    client: TestClient, analyst: dict[str, str]
) -> None:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    marker = "PRIVATE-NAME-qwerty"
    upload(client, analyst, HEADER + f"idp,PRIVATE-ID-asdf,{marker},human,true,,,\n")
    output = stream.getvalue()
    assert "import_completed" in output
    assert marker not in output
    assert "PRIVATE-ID-asdf" not in output


def test_fnd_09_endpoints_are_documented_in_openapi(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    assert "post" in spec["paths"]["/api/v1/imports"]
    assert "get" in spec["paths"]["/api/v1/imports/{import_id}"]
    post = spec["paths"]["/api/v1/imports"]["post"]
    assert "202" in post["responses"]
    assert {"text/csv", "application/json"} <= set(post["requestBody"]["content"])
