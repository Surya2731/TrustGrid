"""IDN-06: importing credentials and reading overdue ones."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import func, select

from helpers import GOOD_PASSWORD, add_user, make_app, make_settings
from trustgrid.db.models import CredentialRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

IMPORTS = "/api/v1/imports"
IDENTITIES = "/api/v1/identities"
HEADER = "source,external_id,credential_id,type,issued_at,last_used,active"
IDENTITY_CSV = (
    "source,external_id,name,enabled\n"
    "aws,alice,Alice Smith,true\n"
    "aws,root-admin,Root Admin,true\n"
    "aws,bob,Bob Jones,true\n"
    "aws,carol,Carol Diaz,false\n"
)


def ago(days: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days, minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    import_type: str = "credentials",
    content_type: str = "text/csv",
    **params: Any,
) -> Any:
    return client.post(
        IMPORTS,
        params={"import_type": import_type, **params},
        content=body,
        headers={**headers, "Content-Type": content_type},
    )


def csv(*rows: tuple[str, ...], header: str = HEADER) -> str:
    return header + "\n" + "\n".join(",".join(r) for r in rows) + "\n"


def ident(client: TestClient, headers: dict[str, str], external_id: str) -> str:
    items = client.get(IDENTITIES, params={"search": external_id}, headers=headers).json()["items"]
    return str(next(i["id"] for i in items if i["external_id"] == external_id))


def report(client: TestClient, headers: dict[str, str], external_id: str, **params: Any) -> Any:
    url = f"{IDENTITIES}/{ident(client, headers, external_id)}/credentials"
    return client.get(url, params=params, headers=headers).json()


@pytest.fixture
def seeded(client: TestClient, analyst: dict[str, str]) -> dict[str, str]:
    assert send(client, analyst, IDENTITY_CSV, "identities").status_code == 202
    return analyst


def key(who: str, key_id: str, days: float, **more: str) -> tuple[str, ...]:
    return (
        "aws",
        who,
        key_id,
        more.get("type", "access_key"),
        ago(days),
        more.get("used", ""),
        more.get("active", "true"),
    )


# Importing ----------------------------------------------------------
def test_idn_06_credentials_import_and_an_old_key_is_found(
    client: TestClient, seeded: dict[str, str]
) -> None:
    done = send(
        client, seeded, csv(key("alice", "AKIAEXAMPLE1", 200), key("alice", "AKIAEXAMPLE2", 20))
    ).json()
    assert (done["import_type"], done["status"], done["created"], done["failed"]) == (
        "credentials",
        "completed",
        2,
        0,
    )
    body = report(client, seeded, "alice")
    assert body["limit_days"] == 180
    assert body["privileged"] is False
    assert [(f["credential_id"], f["severity"]) for f in body["findings"]] == [
        ("AKIAEXAMPLE1", "medium")
    ]
    states = {c["credential_id"]: c["state"] for c in body["credentials"]}
    assert states == {"AKIAEXAMPLE1": "overdue", "AKIAEXAMPLE2": "ok"}
    assert body["credentials"][0]["age_days"] == 200


def test_idn_06_a_secret_in_the_file_is_refused_and_not_stored(
    client: TestClient, app: FastAPI, seeded: dict[str, str]
) -> None:
    secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    done = send(
        client, seeded, csv(("aws", "alice", secret, "access_key", ago(5), "", "true"))
    ).json()
    assert (done["created"], done["failed"]) == (0, 1)
    assert done["errors"][0]["code"] == "looks_like_secret"
    assert secret not in str(done)
    with session_scope(app.state.session_factory) as session:
        assert session.scalar(select(func.count()).select_from(CredentialRecord)) == 0


def test_idn_06_unknown_identities_duplicates_and_repeats(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [key("alice", "k1", 5), key("alice", "k1", 5), key("ghost", "k1", 5)]
    first = send(client, seeded, csv(*rows)).json()
    assert (first["status"], first["created"], first["failed"]) == ("completed_with_errors", 1, 2)
    assert sorted(e["code"] for e in first["errors"]) == ["duplicate_in_file", "unknown_identity"]
    again = send(client, seeded, csv(rows[0])).json()
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 1)


def test_idn_06_rotating_a_key_updates_its_date_and_a_missing_column_changes_nothing(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(client, seeded, csv(key("alice", "k1", 400)))
    assert len(report(client, seeded, "alice")["findings"]) == 1
    assert send(client, seeded, csv(key("alice", "k1", 3))).json()["updated"] == 1
    assert report(client, seeded, "alice")["findings"] == []
    send(client, seeded, "source,external_id,credential_id\naws,alice,k1\n")
    assert report(client, seeded, "alice")["credentials"][0]["age_days"] == 3


def test_idn_06_a_deactivated_key_is_not_flagged_and_a_missing_date_is_unknown(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [
        key("alice", "old-but-off", 900, active="false"),
        ("aws", "alice", "no-date", "api_key", "", "", "true"),
    ]
    send(client, seeded, csv(*rows))
    body = report(client, seeded, "alice")
    assert body["findings"] == []
    assert {c["credential_id"]: c["state"] for c in body["credentials"]} == {
        "old-but-off": "inactive",
        "no-date": "unknown",
    }


def test_idn_06_a_password_is_recorded_but_not_judged(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(client, seeded, csv(key("alice", "password", 900, type="password")))
    body = report(client, seeded, "alice")
    assert body["findings"] == []
    assert body["credentials"][0]["state"] == "not_checked"


def test_idn_06_usage_changes_the_recommendation(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [key("alice", "never", 300, used=""), key("alice", "used", 300, used=ago(2))]
    send(client, seeded, csv(*rows))
    found = {f["credential_id"]: f for f in report(client, seeded, "alice")["findings"]}
    assert "delete" in found["never"]["recommendation"].lower()
    assert "rotate" in found["used"]["recommendation"].lower()


def test_idn_06_the_layout_options_are_checked(client: TestClient, seeded: dict[str, str]) -> None:
    assert send(client, seeded, "x", source_format="active_directory").status_code == 422
    assert send(client, seeded, HEADER + "\n", source="aws").status_code == 422  # generic + source
    missing = send(client, seeded, "source,external_id\naws,alice\n")
    assert missing.status_code == 422
    assert "credential_id" in missing.text


def test_idn_06_only_an_analyst_can_import(client: TestClient, viewer: dict[str, str]) -> None:
    assert send(client, viewer, "x").status_code == 403
    assert (
        client.post(IMPORTS, params={"import_type": "credentials"}, content="x").status_code == 401
    )


# The AWS credential report ----------------------------------------------------------
AWS_REPORT = (
    "user,arn,password_enabled,password_last_used,password_last_changed,"
    "access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date\n"
    "alice,arn:aws:iam::1:user/alice,true,{d5},{d500},true,{d400},{d3},false,N/A,N/A\n"
    "bob,arn:aws:iam::1:user/bob,false,N/A,N/A,true,{d30},N/A,true,{d700},{d1}\n"
    "<root_account>,arn:aws:iam::1:root,not_supported,{d5},not_supported,false,N/A,N/A,false,N/A,N/A\n"
)


def aws_report() -> str:
    return AWS_REPORT.format(
        d3=ago(3), d5=ago(5), d30=ago(30), d400=ago(400), d500=ago(500), d700=ago(700), d1=ago(1)
    )


def test_idn_06_the_aws_credential_report_is_expanded_into_credentials(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ids = (
        "user,arn,password_enabled\nalice,arn:aws:iam::1:user/alice,true\n"
        "bob,arn:aws:iam::1:user/bob,false\n<root_account>,arn:aws:iam::1:root,not_supported\n"
    )
    assert send(client, analyst, ids, "identities", source_format="aws_iam").json()["created"] == 3
    csv = aws_report()  # built once: the dates carry seconds, so a second build could differ
    done = send(client, analyst, csv, source_format="aws_iam").json()
    assert (done["source_format"], done["source"], done["status"]) == (
        "aws_iam",
        "aws",
        "completed",
    )
    assert (done["rows_total"], done["created"], done["failed"]) == (
        3,
        4,
        0,
    )  # alice 2, bob 2, root 0

    alice = report(client, analyst, "arn:aws:iam::1:user/alice")
    assert {c["credential_id"]: c["state"] for c in alice["credentials"]} == {
        "access_key_1": "overdue",
        "password": "not_checked",
    }
    bob = report(client, analyst, "arn:aws:iam::1:user/bob")
    assert {c["credential_id"]: c["state"] for c in bob["credentials"]} == {
        "access_key_1": "ok",
        "access_key_2": "overdue",
    }
    key2 = next(f for f in bob["findings"])
    assert key2["credential_id"] == "access_key_2"
    assert report(client, analyst, "arn:aws:iam::1:root")["credentials"] == []
    again = send(client, analyst, csv, source_format="aws_iam").json()
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 4)


def test_idn_06_the_aws_report_needs_a_csv_with_user_and_arn(
    client: TestClient, analyst: dict[str, str]
) -> None:
    assert (
        send(
            client, analyst, "[]", content_type="application/json", source_format="aws_iam"
        ).status_code
        == 422
    )
    assert send(client, analyst, "user\nx\n", source_format="aws_iam").status_code == 422


# Who is privileged ----------------------------------------------------------
def test_idn_06_privilege_comes_from_roles_permissions_or_attributes(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(
        client,
        seeded,
        csv(
            key("alice", "k", 120),
            key("bob", "k", 120),
            key("carol", "k", 120),
            key("root-admin", "k", 120),
        ),
    )
    # nothing marks alice, bob or carol; the login word marks root-admin
    assert report(client, seeded, "alice")["privileged"] is False
    assert report(client, seeded, "alice")["findings"] == []  # 120 days is inside the standard 180
    body = report(client, seeded, "root-admin")
    assert body["privileged"] is True
    assert "admin" in body["privileged_basis"]
    assert body["limit_days"] == 90
    assert [f["severity"] for f in body["findings"]] == ["high"]

    send(client, seeded, "source,external_id,role,expires_at\naws,alice,Domain Admins,\n", "roles")
    alice = report(client, seeded, "alice")
    assert (alice["privileged"], alice["privileged_basis"]) == (True, "holds an administrator role")
    assert [f["severity"] for f in alice["findings"]] == ["high"]

    far = (datetime.now(UTC) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    gone = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    send(
        client,
        seeded,
        "source,external_id,role,expires_at\n"
        f"aws,bob,Domain Admins,{far}\n"
        f"aws,carol,Domain Admins,{gone}\n",
        "roles",
    )
    assert report(client, seeded, "bob")["privileged"] is True  # in force for two more hours
    assert report(client, seeded, "carol")["privileged"] is False  # expired: not in force

    send(client, seeded, "source,external_id,permission\naws,carol,*:*\n", "permissions")
    assert report(client, seeded, "carol")["privileged_basis"] == "holds an all-actions permission"


def test_idn_06_a_disabled_identity_is_low(client: TestClient, seeded: dict[str, str]) -> None:
    send(client, seeded, csv(key("carol", "k", 400)))
    assert [f["severity"] for f in report(client, seeded, "carol")["findings"]] == ["low"]


# The list of overdue credentials ----------------------------------------------------------
def load_mixed(client: TestClient, analyst: dict[str, str]) -> None:
    rows = [
        key("alice", "a-old", 200),  # medium (standard limit 180)
        key("alice", "a-ok", 100),
        key("root-admin", "r-old", 100),  # high (admin login, limit 90)
        key("root-admin", "r-older", 400, type="api_key"),  # high, older
        key("carol", "c-old", 500),  # low (disabled)
        key("bob", "b-fine", 5),
    ]
    send(client, analyst, csv(*rows))


def test_idn_06_the_list_is_worst_first_then_oldest(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    load_mixed(client, seeded)
    body = client.get(f"{IDENTITIES}/overdue-credentials", headers=viewer).json()
    assert body["total"] == 4
    assert [(i["credential_id"], i["severity"]) for i in body["items"]] == [
        ("r-older", "high"),
        ("r-old", "high"),
        ("a-old", "medium"),
        ("c-old", "low"),
    ]
    first = body["items"][0]
    assert {
        "identity_id",
        "name",
        "external_id",
        "source",
        "type",
        "age_days",
        "limit_days",
        "reason",
    } <= set(first)
    assert (first["age_days"], first["limit_days"], first["privileged"]) == (400, 90, True)


def test_idn_06_the_list_pages_and_filters(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    load_mixed(client, seeded)
    url = f"{IDENTITIES}/overdue-credentials"
    assert client.get(url, params={"severity": "medium"}, headers=viewer).json()["total"] == 1
    assert client.get(url, params={"type": "api_key"}, headers=viewer).json()["total"] == 1
    assert client.get(url, params={"source": "nope"}, headers=viewer).json()["total"] == 0
    assert client.get(url, params={"privileged": "true"}, headers=viewer).json()["total"] == 2
    page2 = client.get(url, params={"page": 2, "page_size": 3}, headers=viewer).json()
    assert (page2["total"], len(page2["items"])) == (4, 1)
    assert client.get(url, params={"severity": "bogus"}, headers=viewer).status_code == 422
    assert client.get(url, params={"type": "bogus"}, headers=viewer).status_code == 422
    assert client.get(url).status_code == 401


def test_idn_06_the_limits_come_from_the_settings() -> None:
    app = make_app(key_max_age_days=30, key_max_age_standard_days=60)
    with TestClient(app) as client:
        analyst = login(client, app, Role.ANALYST)
        send(client, analyst, IDENTITY_CSV, "identities")
        send(client, analyst, csv(key("alice", "k", 45), key("root-admin", "k", 45)))
        body = client.get(f"{IDENTITIES}/overdue-credentials", headers=analyst).json()
        assert [(i["external_id"], i["limit_days"]) for i in body["items"]] == [("root-admin", 30)]


# Reading one identity ----------------------------------------------------------
def test_idn_06_an_unknown_identity_is_a_404_and_one_without_credentials_is_clean(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    assert client.get(f"{IDENTITIES}/nope/credentials", headers=viewer).status_code == 404
    assert client.get(f"{IDENTITIES}/nope/credentials").status_code == 401
    body = report(client, seeded, "bob")
    assert (body["credentials"], body["findings"], body["severity"]) == ([], [], None)


def test_idn_06_the_credential_list_filters_by_state_and_pages(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(client, seeded, csv(*(key("alice", f"k{n}", 300 if n < 3 else 5) for n in range(6))))
    assert report(client, seeded, "alice", state="overdue")["credentials_total"] == 3
    page = report(client, seeded, "alice", page=2, page_size=4)
    assert (page["credentials_total"], len(page["credentials"])) == (6, 2)
    url = f"{IDENTITIES}/{ident(client, seeded, 'alice')}/credentials"
    assert client.get(url, params={"state": "bogus"}, headers=seeded).status_code == 422


# Settings, removal ----------------------------------------------------------
def test_idn_06_the_settings_have_defaults_and_must_be_positive() -> None:
    assert (make_settings().key_max_age_days, make_settings().key_max_age_standard_days) == (
        90,
        180,
    )
    with pytest.raises(ValidationError):
        make_settings(key_max_age_standard_days=0)


def test_idn_06_purging_a_dataset_removes_its_credentials(
    client: TestClient, app: FastAPI, seeded: dict[str, str]
) -> None:
    send(client, seeded, csv(key("alice", "k", 5)))

    def count() -> int:
        with session_scope(app.state.session_factory) as session:
            return session.scalar(select(func.count()).select_from(CredentialRecord)) or 0

    assert count() == 1
    admin = login(client, app, Role.ADMIN)
    params = {"kind": "real", "source": "aws", "confirm": "aws"}
    assert client.delete("/api/v1/datasets", params=params, headers=admin).status_code == 200
    assert count() == 0
