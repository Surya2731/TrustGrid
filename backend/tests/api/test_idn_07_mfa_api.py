"""IDN-07: importing MFA methods, the gap list, one identity's MFA and the coverage summary."""

import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from helpers import GOOD_PASSWORD, add_user
from trustgrid.db.models import MfaRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

IMPORTS = "/api/v1/imports"
IDENTITIES = "/api/v1/identities"
HEADER = "source,external_id,method,active"
IDENTITY_CSV = (
    "source,external_id,name,enabled,identity_class\n"
    "aws,alice,Alice Smith,true,human\n"
    "aws,root-admin,Root Admin,true,human\n"
    "aws,bob,Bob Jones,true,human\n"
    "aws,carol,Carol Diaz,false,human\n"
    "aws,dave,Dave Lee,true,human\n"
    "aws,erin,Erin Fox,true,human\n"
    "aws,svc-backup,Backup Service,true,machine\n"
)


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
    import_type: str = "mfa",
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


def m(who: str, method: str, active: str = "true") -> tuple[str, ...]:
    return ("aws", who, method, active)


def ident(client: TestClient, headers: dict[str, str], external_id: str) -> str:
    items = client.get(IDENTITIES, params={"search": external_id}, headers=headers).json()["items"]
    return str(next(i["id"] for i in items if i["external_id"] == external_id))


def report(client: TestClient, headers: dict[str, str], external_id: str, **params: Any) -> Any:
    url = f"{IDENTITIES}/{ident(client, headers, external_id)}/mfa"
    return client.get(url, params=params, headers=headers).json()


@pytest.fixture
def seeded(client: TestClient, analyst: dict[str, str]) -> dict[str, str]:
    assert send(client, analyst, IDENTITY_CSV, "identities").status_code == 202
    return analyst


def load_mixed(client: TestClient, analyst: dict[str, str]) -> None:
    rows = [
        m("alice", "totp"),
        m("root-admin", "totp"),  # privileged by its login: a gap
        m("bob", "sms"),
        m("carol", "none"),  # disabled
        m("erin", "none"),
        m("svc-backup", "none"),  # a machine: MFA does not apply
    ]
    assert send(client, analyst, csv(*rows)).json()["created"] == 6


# Importing ----------------------------------------------------------
def test_idn_07_mfa_imports_and_a_weak_method_is_found(
    client: TestClient, seeded: dict[str, str]
) -> None:
    done = send(client, seeded, csv(m("bob", "sms"), m("bob", "push"))).json()
    assert (done["import_type"], done["status"], done["created"], done["failed"]) == (
        "mfa",
        "completed",
        2,
        0,
    )
    body = report(client, seeded, "bob")
    assert (body["applicable"], body["state"], body["best_method"]) == (True, "weak", "push")
    assert [(f["rule"], f["severity"]) for f in body["findings"]] == [("mfa.weak", "low")]
    assert [x["method"] for x in body["methods"]] == ["push", "sms"]
    assert {x["strength"] for x in body["methods"]} == {"weak"}


def test_idn_07_unknown_identities_duplicates_and_repeats(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [m("bob", "sms"), m("bob", "sms"), m("ghost", "sms")]
    first = send(client, seeded, csv(*rows)).json()
    assert (first["status"], first["created"], first["failed"]) == ("completed_with_errors", 1, 2)
    assert sorted(e["code"] for e in first["errors"]) == ["duplicate_in_file", "unknown_identity"]
    again = send(client, seeded, csv(rows[0])).json()
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 1)


def test_idn_07_a_later_file_can_replace_none_with_a_method(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(client, seeded, csv(m("erin", "none")))
    assert report(client, seeded, "erin")["state"] == "none"
    send(client, seeded, csv(m("erin", "fido2")))
    body = report(client, seeded, "erin")
    assert (body["state"], body["findings"]) == ("phishing_resistant", [])


def test_idn_07_a_method_can_be_turned_off_by_a_later_file(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(client, seeded, csv(m("bob", "fido2"), m("bob", "sms")))
    assert report(client, seeded, "bob")["state"] == "phishing_resistant"
    assert send(client, seeded, csv(m("bob", "fido2", "false"))).json()["updated"] == 1
    body = report(client, seeded, "bob")
    assert (body["state"], body["best_method"]) == ("weak", "sms")
    assert {x["method"]: x["active"] for x in body["methods"]} == {"fido2": False, "sms": True}


def test_idn_07_a_bad_method_is_a_row_error_and_a_missing_column_is_a_file_error(
    client: TestClient, seeded: dict[str, str]
) -> None:
    done = send(client, seeded, csv(m("bob", "telepathy"), m("alice", "totp"))).json()
    assert (done["created"], done["failed"]) == (1, 1)
    assert (done["errors"][0]["field"], done["errors"][0]["code"]) == ("method", "invalid_value")
    assert "telepathy" not in str(done)
    missing = send(client, seeded, "source,external_id\naws,alice\n")
    assert missing.status_code == 422
    assert "method" in missing.text


def test_idn_07_the_layout_options_are_checked(client: TestClient, seeded: dict[str, str]) -> None:
    assert send(client, seeded, "x", source_format="active_directory").status_code == 422
    assert send(client, seeded, HEADER + "\n", source="aws").status_code == 422
    assert send(client, seeded, "[]", content_type="application/json").status_code == 422
    assert (
        send(
            client, seeded, "[]", content_type="application/json", source_format="aws_iam"
        ).status_code
        == 422
    )


def test_idn_07_only_an_analyst_can_import(client: TestClient, viewer: dict[str, str]) -> None:
    assert send(client, viewer, "x").status_code == 403
    assert client.post(IMPORTS, params={"import_type": "mfa"}, content="x").status_code == 401


# One identity ----------------------------------------------------------
def test_idn_07_privilege_decides_the_finding(client: TestClient, seeded: dict[str, str]) -> None:
    load_mixed(client, seeded)
    admin = report(client, seeded, "root-admin")
    assert (admin["privileged"], admin["state"]) == (True, "standard")
    assert "admin" in admin["privileged_basis"]
    assert [(f["rule"], f["severity"]) for f in admin["findings"]] == [
        ("mfa.admin_not_phishing_resistant", "medium")
    ]
    assert report(client, seeded, "alice")["findings"] == []
    assert [f["severity"] for f in report(client, seeded, "carol")["findings"]] == ["low"]
    assert [f["severity"] for f in report(client, seeded, "erin")["findings"]] == ["medium"]


def test_idn_07_an_administrator_role_makes_an_identity_privileged(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(client, seeded, csv(m("alice", "none")))
    assert [f["severity"] for f in report(client, seeded, "alice")["findings"]] == ["medium"]
    send(client, seeded, "source,external_id,role\naws,alice,Domain Admins\n", "roles")
    body = report(client, seeded, "alice")
    assert (body["privileged"], [f["severity"] for f in body["findings"]]) == (True, ["high"])


def test_idn_07_no_data_is_unknown_and_a_machine_is_not_applicable(
    client: TestClient, seeded: dict[str, str]
) -> None:
    load_mixed(client, seeded)
    dave = report(client, seeded, "dave")
    assert (dave["applicable"], dave["state"], dave["findings"], dave["methods"]) == (
        True,
        "unknown",
        [],
        [],
    )
    svc = report(client, seeded, "svc-backup")
    assert (svc["applicable"], svc["state"], svc["findings"]) == (False, "not_applicable", [])


def test_idn_07_an_unknown_identity_is_a_404(client: TestClient, viewer: dict[str, str]) -> None:
    assert client.get(f"{IDENTITIES}/nope/mfa", headers=viewer).status_code == 404
    assert client.get(f"{IDENTITIES}/nope/mfa").status_code == 401


# The gap list ----------------------------------------------------------
def test_idn_07_the_gap_list_is_worst_first_and_leaves_out_what_is_fine(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    load_mixed(client, seeded)
    send(client, seeded, csv(m("dave", "fido2")))
    body = client.get(f"{IDENTITIES}/mfa-gaps", headers=viewer).json()
    assert [(i["external_id"], i["severity"], i["rule"]) for i in body["items"]] == [
        ("erin", "medium", "mfa.none"),
        ("root-admin", "medium", "mfa.admin_not_phishing_resistant"),
        ("bob", "low", "mfa.weak"),
        ("carol", "low", "mfa.none"),
    ]
    assert body["total"] == 4
    first = body["items"][0]
    assert {
        "identity_id",
        "name",
        "source",
        "enabled",
        "privileged",
        "reason",
        "recommendation",
    } <= set(first)
    assert first["best_method"] is None


def test_idn_07_the_list_has_high_for_a_privileged_identity_without_mfa(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    send(client, seeded, csv(m("root-admin", "none"), m("erin", "none")))
    items = client.get(f"{IDENTITIES}/mfa-gaps", headers=viewer).json()["items"]
    assert [(i["external_id"], i["severity"], i["privileged"]) for i in items] == [
        ("root-admin", "high", True),
        ("erin", "medium", False),
    ]


def test_idn_07_the_list_pages_and_filters(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    load_mixed(client, seeded)
    url = f"{IDENTITIES}/mfa-gaps"
    get = lambda **p: client.get(url, params=p, headers=viewer).json()  # noqa: E731
    assert get(severity="low")["total"] == 2
    assert get(rule="mfa.none")["total"] == 2
    assert get(privileged="true")["total"] == 1
    assert get(source="nope")["total"] == 0
    page2 = get(page=2, page_size=3)
    assert (page2["total"], len(page2["items"])) == (4, 1)
    assert client.get(url, params={"severity": "bogus"}, headers=viewer).status_code == 422
    assert client.get(url, params={"rule": "bogus"}, headers=viewer).status_code == 422
    assert client.get(url).status_code == 401


# Coverage ----------------------------------------------------------
def test_idn_07_the_summary_counts_coverage_and_methods(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    load_mixed(client, seeded)
    body = client.get(f"{IDENTITIES}/mfa-summary", headers=viewer).json()
    # applicable: alice, root-admin, bob, dave, erin (carol is disabled, the service is a machine)
    assert (body["applicable"], body["known"], body["unknown"]) == (5, 4, 1)
    assert (body["with_mfa"], body["without_mfa"]) == (3, 1)
    assert (body["coverage_percent"], body["reported_percent"]) == (75.0, 80.0)
    assert body["by_method"] == {"totp": 2, "sms": 1, "none": 1}
    assert body["by_strength"] == {"phishing_resistant": 0, "standard": 2, "weak": 1, "none": 1}
    assert client.get(f"{IDENTITIES}/mfa-summary").status_code == 401


def test_idn_07_the_summary_filters_by_source_and_handles_no_data(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    load_mixed(client, seeded)
    nope = client.get(f"{IDENTITIES}/mfa-summary", params={"source": "nope"}, headers=viewer).json()
    assert (nope["applicable"], nope["coverage_percent"], nope["reported_percent"]) == (
        0,
        None,
        None,
    )
    aws = client.get(f"{IDENTITIES}/mfa-summary", params={"source": "aws"}, headers=viewer).json()
    assert aws["known"] == 4


def test_idn_07_the_summary_with_no_mfa_data_says_so(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    body = client.get(f"{IDENTITIES}/mfa-summary", headers=viewer).json()
    assert (body["known"], body["unknown"], body["coverage_percent"]) == (0, 5, None)
    assert body["reported_percent"] == 0.0


# Source reports ----------------------------------------------------------
AWS_REPORT = (
    "user,arn,mfa_active\n"
    "alice,arn:aws:iam::1:user/alice,true\n"
    "bob,arn:aws:iam::1:user/bob,false\n"
    "<root_account>,arn:aws:iam::1:root,false\n"
    "carol,arn:aws:iam::1:user/carol,N/A\n"
)


def test_idn_07_the_aws_credential_report_gives_mfa_and_no_mfa(
    client: TestClient, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    send(client, analyst, AWS_REPORT, "identities", source_format="aws_iam")
    done = send(client, analyst, AWS_REPORT, source_format="aws_iam").json()
    assert (done["source_format"], done["source"]) == ("aws_iam", "aws")
    assert (done["rows_total"], done["created"], done["failed"]) == (4, 3, 1)
    assert done["errors"][0]["code"] == "missing_field"
    alice = report(client, analyst, "arn:aws:iam::1:user/alice")
    assert (alice["state"], alice["best_method"], alice["findings"]) == ("standard", "other", [])
    root = report(client, analyst, "arn:aws:iam::1:root")
    assert [(f["rule"], f["severity"]) for f in root["findings"]] == [("mfa.none", "high")]
    again = send(client, analyst, AWS_REPORT, source_format="aws_iam").json()
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 3)


def test_idn_07_the_aws_report_needs_the_mfa_column(
    client: TestClient, analyst: dict[str, str]
) -> None:
    response = send(
        client, analyst, "user,arn\nalice,arn:aws:iam::1:user/alice\n", source_format="aws_iam"
    )
    assert response.status_code == 422
    assert "mfa_active" in response.text


def test_idn_07_the_entra_registration_report_is_translated(
    client: TestClient, analyst: dict[str, str]
) -> None:
    users = {
        "value": [
            {
                "id": "u-1",
                "userPrincipalName": "one@corp.example",
                "displayName": "One",
                "accountEnabled": True,
            },
            {
                "id": "u-2",
                "userPrincipalName": "two@corp.example",
                "displayName": "Two",
                "accountEnabled": True,
            },
            {
                "id": "u-3",
                "userPrincipalName": "three@corp.example",
                "displayName": "Three",
                "accountEnabled": True,
            },
        ]
    }
    send(
        client,
        analyst,
        json.dumps(users),
        "identities",
        "application/json",
        source_format="entra_id",
    )
    registrations = {
        "value": [
            {
                "id": "u-1",
                "methodsRegistered": ["mobilePhone", "microsoftAuthenticatorPush", "fido2"],
            },
            {"id": "u-2", "methodsRegistered": ["temporaryAccessPass"]},
            {"id": "u-3", "methodsRegistered": ["mobilePhone"]},
        ]
    }
    done = send(
        client,
        analyst,
        json.dumps(registrations),
        "mfa",
        "application/json",
        source_format="entra_id",
    ).json()
    assert (done["source"], done["rows_total"], done["created"], done["failed"]) == (
        "entra",
        3,
        5,
        0,
    )
    one = report(client, analyst, "u-1")
    assert (one["state"], one["best_method"]) == ("phishing_resistant", "fido2")
    assert {x["method"] for x in one["methods"]} == {"fido2", "push", "sms"}
    two = report(client, analyst, "u-2")
    assert (two["state"], [f["rule"] for f in two["findings"]]) == ("none", ["mfa.none"])
    three = report(client, analyst, "u-3")
    assert [f["rule"] for f in three["findings"]] == ["mfa.weak"]


# Removal ----------------------------------------------------------
def test_idn_07_purging_a_dataset_removes_its_mfa_methods(
    client: TestClient, app: FastAPI, seeded: dict[str, str]
) -> None:
    send(client, seeded, csv(m("bob", "sms")))

    def count() -> int:
        with session_scope(app.state.session_factory) as session:
            return session.scalar(select(func.count()).select_from(MfaRecord)) or 0

    assert count() == 1
    admin = login(client, app, Role.ADMIN)
    params = {"kind": "real", "source": "aws", "confirm": "aws"}
    assert client.delete("/api/v1/datasets", params=params, headers=admin).status_code == 200
    assert count() == 0
