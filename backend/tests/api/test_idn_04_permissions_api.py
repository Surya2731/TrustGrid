"""IDN-04: importing permissions and reading the analysis."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.db.models import PermissionGrantRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

IMPORTS = "/api/v1/imports"
IDENTITIES = "/api/v1/identities"
IDENTITY_CSV = (
    "source,external_id,name\naws,alice,Alice Smith\naws,bob,Bob Jones\naws,ci-bot,ci-bot\n"
)


def days_ago(n: int) -> str:
    return (datetime.now(UTC) - timedelta(days=n, minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")


def login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    token = client.post("/api/v1/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


@pytest.fixture
def viewer(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.VIEWER)


def send(
    client: TestClient,
    headers: dict[str, str],
    body: str,
    import_type: str,
    content_type: str = "text/csv",
    **params: Any,
) -> Any:
    return client.post(
        IMPORTS,
        params={"import_type": import_type, **params},
        content=body,
        headers={**headers, "Content-Type": content_type},
    )


def identity_id(client: TestClient, headers: dict[str, str], external_id: str) -> str:
    items = client.get(IDENTITIES, params={"search": external_id}, headers=headers).json()["items"]
    return str(next(i["id"] for i in items if i["external_id"] == external_id))


def permissions_csv(rows: list[tuple[str, ...]], header: str) -> str:
    return header + "\n" + "\n".join(",".join(r) for r in rows) + "\n"


@pytest.fixture
def seeded(client: TestClient, analyst: dict[str, str]) -> dict[str, str]:
    assert send(client, analyst, IDENTITY_CSV, "identities").status_code == 202
    return analyst


HEADER = "source,external_id,permission,scope,granted_at,last_used"


# Importing ----------------------------------------------------------------------------------------
def test_idn_04_permissions_import_and_are_analysed(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [
        ("aws", "alice", f"svc{n}:Do", "", days_ago(400), days_ago(1) if n < 3 else "")
        for n in range(20)
    ]
    report = send(client, seeded, permissions_csv(rows, HEADER), "permissions").json()
    assert (report["import_type"], report["status"], report["created"], report["failed"]) == (
        "permissions",
        "completed",
        20,
        0,
    )
    analysis = client.get(
        f"{IDENTITIES}/{identity_id(client, seeded, 'alice')}/permissions", headers=seeded
    ).json()
    assert (analysis["granted"], analysis["used"], analysis["unused"]) == (20, 3, 17)
    assert analysis["usage_reported"] is True
    assert [(f["rule"], f["severity"], f["count"]) for f in analysis["findings"]] == [
        ("permissions.unused", "medium", 17)
    ]
    assert analysis["excessive"] is True
    assert analysis["window_days"] == 90


def test_idn_04_a_row_for_an_identity_that_is_not_imported_is_reported_and_skipped(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [
        ("aws", "alice", "s3:Get", "", "", days_ago(1)),
        ("aws", "ghost", "s3:Get", "", "", days_ago(1)),
    ]
    report = send(client, seeded, permissions_csv(rows, HEADER), "permissions").json()
    assert (report["status"], report["created"], report["failed"]) == (
        "completed_with_errors",
        1,
        1,
    )
    error = report["errors"][0]
    assert (error["row"], error["code"], error["field"]) == (3, "unknown_identity", None)
    assert "ghost" not in error["message"]


def test_idn_04_the_same_identity_in_another_source_is_a_different_identity(
    client: TestClient, seeded: dict[str, str]
) -> None:
    report = send(
        client, seeded, permissions_csv([("ad", "alice", "x:y", "", "", "")], HEADER), "permissions"
    ).json()
    assert report["errors"][0]["code"] == "unknown_identity"


def test_idn_04_importing_the_same_file_again_changes_nothing(
    client: TestClient, seeded: dict[str, str]
) -> None:
    body = permissions_csv([("aws", "alice", "s3:Get", "", days_ago(300), days_ago(2))], HEADER)
    assert send(client, seeded, body, "permissions").json()["created"] == 1
    again = send(client, seeded, body, "permissions").json()
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 1)


def test_idn_04_a_changed_last_used_updates_the_grant(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(
        client,
        seeded,
        permissions_csv([("aws", "alice", "s3:Get", "", "", "")], HEADER),
        "permissions",
    )
    later = send(
        client,
        seeded,
        permissions_csv([("aws", "alice", "s3:Get", "", "", days_ago(3))], HEADER),
        "permissions",
    ).json()
    assert (later["created"], later["updated"]) == (0, 1)
    analysis = client.get(
        f"{IDENTITIES}/{identity_id(client, seeded, 'alice')}/permissions", headers=seeded
    ).json()
    assert (analysis["used"], analysis["unused"]) == (1, 0)


def test_idn_04_a_file_without_the_usage_column_keeps_the_stored_usage(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(
        client,
        seeded,
        permissions_csv([("aws", "alice", "s3:Get", "", "", days_ago(3))], HEADER),
        "permissions",
    )
    send(client, seeded, "source,external_id,permission\naws,alice,s3:Get\n", "permissions")
    analysis = client.get(
        f"{IDENTITIES}/{identity_id(client, seeded, 'alice')}/permissions", headers=seeded
    ).json()
    assert analysis["used"] == 1


def test_idn_04_a_file_that_never_reported_usage_leaves_use_unknown(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(
        client,
        seeded,
        "source,external_id,permission\naws,alice,s3:Get\naws,alice,iam:Pass\n",
        "permissions",
    )
    analysis = client.get(
        f"{IDENTITIES}/{identity_id(client, seeded, 'alice')}/permissions", headers=seeded
    ).json()
    assert (analysis["granted"], analysis["unknown"], analysis["unused"]) == (2, 2, 0)
    assert analysis["usage_reported"] is False
    assert analysis["findings"] == []


def test_idn_04_the_same_permission_in_two_scopes_is_two_grants(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [
        ("aws", "alice", "s3:Get", "bucket-a", "", ""),
        ("aws", "alice", "s3:Get", "bucket-b", "", ""),
    ]
    assert send(client, seeded, permissions_csv(rows, HEADER), "permissions").json()["created"] == 2


def test_idn_04_a_repeated_grant_in_one_file_is_reported(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [("aws", "alice", "s3:Get", "", "", ""), ("aws", "alice", "s3:Get", "", "", "")]
    report = send(client, seeded, permissions_csv(rows, HEADER), "permissions").json()
    assert (report["created"], report["failed"]) == (1, 1)
    assert report["errors"][0]["code"] == "duplicate_in_file"


def test_idn_04_strict_mode_rejects_the_whole_file_on_one_bad_row(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [("aws", "alice", "s3:Get", "", "", ""), ("aws", "ghost", "s3:Get", "", "", "")]
    report = send(
        client, seeded, permissions_csv(rows, HEADER), "permissions", strict="true"
    ).json()
    assert (report["status"], report["created"]) == ("rejected", 0)
    analysis = client.get(
        f"{IDENTITIES}/{identity_id(client, seeded, 'alice')}/permissions", headers=seeded
    ).json()
    assert analysis["granted"] == 0


def test_idn_04_a_json_file_works(client: TestClient, seeded: dict[str, str]) -> None:
    body = '[{"source":"aws","external_id":"bob","permission":"*:*","scope":"*","last_used":null}]'
    report = send(client, seeded, body, "permissions", content_type="application/json").json()
    assert report["created"] == 1
    analysis = client.get(
        f"{IDENTITIES}/{identity_id(client, seeded, 'bob')}/permissions", headers=seeded
    ).json()
    assert {f["rule"] for f in analysis["findings"]} == {
        "permissions.wildcard_all",
        "permissions.unbounded_scope",
        "permissions.unused",
    }
    assert analysis["severity"] == "critical"


def test_idn_04_directory_formats_do_not_apply_to_permissions(
    client: TestClient, seeded: dict[str, str]
) -> None:
    response = send(client, seeded, "x\n1\n", "permissions", source_format="active_directory")
    assert response.status_code == 422
    assert response.json()["code"] == "invalid_request"
    assert send(client, seeded, HEADER + "\n", "permissions", source="aws").status_code == 422


def test_idn_04_a_file_missing_a_required_column_is_rejected(
    client: TestClient, seeded: dict[str, str]
) -> None:
    response = send(client, seeded, "source,external_id\naws,alice\n", "permissions")
    assert response.status_code == 422
    assert "permission" in response.text


def test_idn_04_only_an_analyst_can_import_permissions(
    client: TestClient, viewer: dict[str, str]
) -> None:
    assert send(client, viewer, "x", "permissions").status_code == 403
    assert (
        client.post(IMPORTS, params={"import_type": "permissions"}, content="x").status_code == 401
    )


# Reading ---------------------------------------------------------------------------------
def load_mixed(client: TestClient, analyst: dict[str, str]) -> str:
    rows = [
        ("aws", "alice", f"p{n}:Do", "", days_ago(300), days_ago(2) if n < 2 else "")
        for n in range(4)
    ] + [("aws", "alice", "x:y", "", "", ""), ("aws", "alice", "new:z", "", days_ago(5), "")]
    send(client, analyst, permissions_csv(rows, HEADER), "permissions")
    return identity_id(client, analyst, "alice")


def test_idn_04_the_grant_list_pages_and_filters_by_status(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    alice = load_mixed(client, seeded)
    url = f"{IDENTITIES}/{alice}/permissions"
    body = client.get(url, headers=viewer).json()
    assert (body["granted"], body["used"], body["unused"], body["new"]) == (6, 2, 3, 1)
    assert body["grants_total"] == 6
    assert [g["status"] for g in body["grants"]] == ["unused"] * 3 + ["new"] + ["used"] * 2
    only_unused = client.get(url, params={"status": "unused"}, headers=viewer).json()
    assert only_unused["grants_total"] == 3
    assert {g["status"] for g in only_unused["grants"]} == {"unused"}
    assert only_unused["granted"] == 6  # the counts cover every grant, not the filter
    page2 = client.get(url, params={"page": 2, "page_size": 4}, headers=viewer).json()
    assert len(page2["grants"]) == 2
    assert client.get(url, params={"status": "bogus"}, headers=viewer).status_code == 422
    assert client.get(url, params={"page_size": 501}, headers=viewer).status_code == 422


def test_idn_04_the_permissions_of_an_unknown_identity_are_a_404(
    client: TestClient, viewer: dict[str, str]
) -> None:
    response = client.get(f"{IDENTITIES}/nope/permissions", headers=viewer)
    assert response.status_code == 404
    assert client.get(f"{IDENTITIES}/nope/permissions").status_code == 401


def test_idn_04_an_identity_with_no_grants_is_clean_and_empty(
    client: TestClient, seeded: dict[str, str]
) -> None:
    body = client.get(
        f"{IDENTITIES}/{identity_id(client, seeded, 'bob')}/permissions", headers=seeded
    ).json()
    assert (body["granted"], body["findings"], body["excessive"], body["severity"]) == (
        0,
        [],
        False,
        None,
    )
    assert body["grants"] == []


def test_idn_04_the_summary_counts_identities_and_the_percent_with_excess(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    rows = (
        [
            ("aws", "alice", f"a{n}:Do", "", days_ago(300), days_ago(1)) for n in range(3)
        ]  # least privilege
        + [("aws", "bob", "*:*", "", days_ago(300), days_ago(1))]  # critical
        + [("aws", "bob", "a:b", "", days_ago(300), "")]
    )
    send(client, seeded, permissions_csv(rows, HEADER), "permissions")
    body = client.get(f"{IDENTITIES}/permission-summary", headers=viewer).json()
    assert body["identities"] == 3
    assert body["with_grants"] == 2
    assert body["excessive"] == 1
    assert body["percent_excessive"] == 50.0
    assert body["by_severity"] == {"critical": 1, "high": 0, "medium": 0, "low": 0}
    assert body["grants"] == {"total": 5, "used": 4, "unused": 1, "new": 0, "unknown": 0}
    assert body["by_class"]["human"] == {"with_grants": 2, "excessive": 1}
    assert body["by_class"]["machine"] == {"with_grants": 0, "excessive": 0}
    assert set(body["by_class"]) == {"human", "machine", "ai_agent", "shadow", "unclassified"}
    assert body["window_days"] == 90


def test_idn_04_the_summary_of_nothing_has_no_percent(
    client: TestClient, viewer: dict[str, str]
) -> None:
    body = client.get(f"{IDENTITIES}/permission-summary", headers=viewer).json()
    assert (body["with_grants"], body["excessive"], body["percent_excessive"]) == (0, 0, None)
    assert client.get(f"{IDENTITIES}/permission-summary").status_code == 401


def test_idn_04_the_window_comes_from_the_setting() -> None:
    app = make_app(unused_permission_days=30)
    with TestClient(app) as client:
        analyst = login(client, app, Role.ANALYST)
        send(client, analyst, IDENTITY_CSV, "identities")
        send(
            client,
            analyst,
            permissions_csv([("aws", "alice", "s3:Get", "", "", days_ago(45))], HEADER),
            "permissions",
        )
        body = client.get(
            f"{IDENTITIES}/{identity_id(client, analyst, 'alice')}/permissions", headers=analyst
        ).json()
        assert (body["window_days"], body["unused"]) == (30, 1)


# Removing ---------------------------------------------------------------------------------
def count_grants(app: FastAPI) -> int:
    with session_scope(app.state.session_factory) as session:
        return session.scalar(select(func.count()).select_from(PermissionGrantRecord)) or 0


def test_idn_04_purging_a_dataset_removes_its_permissions(
    client: TestClient, app: FastAPI, seeded: dict[str, str]
) -> None:
    send(
        client,
        seeded,
        permissions_csv([("aws", "alice", "s3:Get", "", "", "")], HEADER),
        "permissions",
    )
    assert count_grants(app) == 1
    admin = login(client, app, Role.ADMIN)
    purged = client.delete(
        "/api/v1/datasets",
        params={"kind": "real", "source": "aws", "confirm": "aws"},
        headers=admin,
    )
    assert purged.status_code == 200
    assert count_grants(app) == 0


# Odd files ----------------------------------------------------------------------------------------
def test_idn_04_a_short_csv_row_and_a_json_item_that_is_not_an_object_are_row_errors(
    client: TestClient, seeded: dict[str, str]
) -> None:
    short = "source,external_id,permission\naws,alice,s3:Get\naws,alice\n"
    report = send(client, seeded, short, "permissions").json()
    assert (report["created"], [(e["row"], e["code"]) for e in report["errors"]]) == (
        1,
        [(3, "wrong_cell_count")],
    )
    body = '[{"source":"aws","external_id":"bob","permission":"a:b"}, 5]'
    report = send(client, seeded, body, "permissions", content_type="application/json").json()
    assert (report["created"], [(e["row"], e["code"]) for e in report["errors"]]) == (
        1,
        [(2, "not_an_object")],
    )


@pytest.mark.parametrize("body", ["", "source,external_id,permission\n", "\x00\x01"])
def test_idn_04_unusable_files_are_refused_and_store_nothing(
    client: TestClient, app: FastAPI, seeded: dict[str, str], body: str
) -> None:
    response = send(client, seeded, body, "permissions")
    assert response.status_code in (400, 415, 422)
    assert count_grants(app) == 0
