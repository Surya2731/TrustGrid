"""IDN-15 through the API: fingerprints in, reused credentials out, no secret anywhere."""

from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

from helpers import GOOD_PASSWORD, add_user
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

API = "/api/v1"
LIST = f"{API}/identities/reused-credentials"
SUMMARY = f"{API}/identities/reuse-summary"
IMPORTS = f"{API}/imports"
FP = "ab12cd34ef56" + "0" * 52  # a sha256 as hex
FP2 = "ff00ee11dd22" + "1" * 52

IDENTITIES = (
    "source,external_id,name,identity_class\n"
    "aws,ci-prod,CI Production,machine\n"
    "aws,ci-staging,CI Staging,machine\n"
    "gcp,ci-dev,CI Dev,machine\n"
    "aws,solo,Solo Service,machine\n"
)


def login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


def send(client: TestClient, headers: dict[str, str], kind: str, body: str) -> dict[str, Any]:
    response = client.post(
        IMPORTS,
        params={"import_type": kind},
        content=body,
        headers={**headers, "Content-Type": "text/csv"},
    )
    assert response.status_code < 300, response.text
    result: dict[str, Any] = response.json()
    return result


def load(client: TestClient, headers: dict[str, str], rows: str) -> dict[str, Any]:
    send(client, headers, "identities", IDENTITIES)
    return send(
        client,
        headers,
        "credentials",
        "source,external_id,credential_id,type,fingerprint,environment\n" + rows,
    )


def items(client: TestClient, headers: dict[str, str], **q: Any) -> list[dict[str, Any]]:
    response = client.get(LIST, headers=headers, params={"page_size": 200, **q})
    assert response.status_code == 200, response.text
    found: list[dict[str, Any]] = response.json()["items"]
    return found


def test_idn_15_t01_prod_and_staging_sharing_a_fingerprint_are_flagged(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(
        client,
        analyst,
        f"aws,ci-prod,key-1,access_key,{FP},prod\n"
        f"aws,ci-staging,key-2,access_key,{FP},staging\n"
        f"aws,solo,key-3,access_key,{FP2},prod\n",
    )
    found = items(client, analyst)

    assert {f["external_id"] for f in found} == {"ci-prod", "ci-staging"}
    first = found[0]
    assert first["rule"] == "credential.reused_across_environments"
    assert first["severity"] == "high"
    assert first["fingerprint"] == FP[:12]
    assert "production and staging" in first["reason"]
    others = {o["external_id"] for o in first["shared_with"]}
    assert others == {"ci-prod", "ci-staging"} - {first["external_id"]}
    assert first["recommendation"]


def test_idn_15_t02_distinct_fingerprints_give_no_finding(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(
        client,
        analyst,
        f"aws,ci-prod,key-1,access_key,{FP},prod\naws,ci-staging,key-2,access_key,{FP2},staging\n",
    )

    assert items(client, analyst) == []
    summary = client.get(SUMMARY, headers=analyst).json()
    assert summary["fingerprinted"] == 2
    assert summary["groups"] == 0


def test_idn_15_t03_a_secret_is_refused_and_never_reaches_the_database(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    secret = "correct-horse-battery-staple"
    report = load(
        client,
        analyst,
        f"aws,ci-prod,key-1,access_key,{FP},prod\naws,ci-staging,key-2,access_key,{secret},staging\n",
    )

    assert report["failed"] == 1
    assert [(e["field"], e["code"]) for e in report["errors"]] == [
        ("fingerprint", "not_a_fingerprint")
    ]
    assert secret not in str(report)  # not echoed back
    with session_scope(app.state.session_factory) as session:
        stored = session.execute(text("SELECT fingerprint FROM credentials")).scalars().all()
        everything = " ".join(
            str(v)
            for statement in ("SELECT * FROM credentials", "SELECT * FROM imports")
            for row in session.execute(text(statement))
            for v in row
        )
    assert stored == [FP]  # only the hash
    assert secret not in everything


def test_idn_15_the_api_never_sends_a_whole_fingerprint(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(
        client,
        analyst,
        f"aws,ci-prod,key-1,access_key,{FP},prod\naws,ci-staging,key-2,access_key,{FP},dev\n",
    )
    raw = client.get(LIST, headers=analyst).text

    assert FP not in raw
    assert FP[:12] in raw


def test_idn_15_systems_and_filters(client: TestClient, analyst: dict[str, str]) -> None:
    load(
        client,
        analyst,
        f"aws,ci-prod,key-1,access_key,{FP},prod\n"
        f"aws,ci-staging,key-2,access_key,{FP},staging\n"
        f"aws,solo,key-3,api_key,{FP2},\n"
        f"gcp,ci-dev,key-4,api_key,{FP2},\n",
    )
    by_rule = {f["rule"] for f in items(client, analyst)}

    assert by_rule == {
        "credential.reused_across_environments",
        "credential.reused_across_systems",
    }
    medium = items(client, analyst, severity="medium")
    assert {f["external_id"] for f in medium} == {"solo", "ci-dev"}
    assert {f["source"] for f in items(client, analyst, source="gcp")} == {"gcp"}
    assert items(client, analyst, rule="credential.reused_across_systems") == medium
    assert client.get(LIST, headers=analyst, params={"rule": "x"}).status_code == 422
    assert [f["severity"] for f in items(client, analyst)] == ["high", "high", "medium", "medium"]


def test_idn_15_with_no_fingerprints_the_summary_says_unknown_not_clean(
    client: TestClient, analyst: dict[str, str]
) -> None:
    send(client, analyst, "identities", IDENTITIES)
    summary = client.get(SUMMARY, headers=analyst).json()

    assert summary["fingerprints_loaded"] is False
    assert summary["groups"] == 0


def test_idn_15_re_importing_changes_a_fingerprint_and_keeps_an_unreported_one(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst, f"aws,ci-prod,key-1,access_key,{FP},prod\n")
    again = send(
        client,
        analyst,
        "credentials",
        "source,external_id,credential_id,type\naws,ci-prod,key-1,access_key\n",
    )
    assert again["unchanged"] == 1  # no fingerprint column: nothing is said about it
    assert client.get(SUMMARY, headers=analyst).json()["fingerprinted"] == 1


def test_idn_15_roles_and_signed_out(client: TestClient, app: FastAPI) -> None:
    assert client.get(LIST).status_code == 401
    for role in (Role.VIEWER, Role.AUDITOR, Role.ANALYST, Role.ADMIN):
        assert client.get(LIST, headers=login(client, app, role)).status_code == 200
