"""IDN-11: the risk score through the API."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.db.models import OrganizationRecord
from trustgrid.db.repositories import (
    CredentialRepository,
    IdentityRepository,
    MfaRepository,
    RoleRepository,
)
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.credential import Credential
from trustgrid.schemas.identity import Identity, IdentityClass
from trustgrid.schemas.mfa import MfaMethod
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.role import RoleGrant
from trustgrid.schemas.user import Role

API = "/api/v1"
IDENTITIES = f"{API}/identities"
RANKING = f"{IDENTITIES}/risk"
SUMMARY = f"{IDENTITIES}/risk-summary"
NOW = datetime.now(UTC)


def login(client: TestClient, app: FastAPI, role: Role, org: str | None = None) -> dict[str, str]:
    email = f"{role.value}-{org or 'staff'}@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


def make_identity(
    app: FastAPI,
    external_id: str,
    name: str | None = None,
    *,
    cls: IdentityClass | None = IdentityClass.HUMAN,
    enabled: bool = True,
    last_login: datetime | None = None,
    organization: str | None = None,
) -> str:
    identity = Identity(
        source="okta",
        external_id=external_id,
        name=name or external_id,
        identity_class=cls,
        enabled=enabled,
        last_login=last_login,
        synthetic=False,
    )
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        IdentityRepository(session).add(identity)
    return identity.id


def give_mfa(
    app: FastAPI, identity_id: str, *methods: str, organization: str | None = None
) -> None:
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        MfaRepository(session).add_many(
            [MfaMethod(identity_id=identity_id, method=m) for m in methods]  # type: ignore[arg-type]
        )


def give_role(
    app: FastAPI, identity_id: str, role: str, *, organization: str | None = None
) -> None:
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        RoleRepository(session).add_many(
            [
                RoleGrant(
                    identity_id=identity_id,
                    role=role,
                    granted_at=NOW - timedelta(days=300),
                    usage_known=True,
                )
            ]
        )


def give_key(
    app: FastAPI, identity_id: str, age_days: int, *, organization: str | None = None
) -> None:
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        CredentialRepository(session).add_many(
            [
                Credential(
                    identity_id=identity_id,
                    credential_id=f"key-{age_days}",
                    type="access_key",
                    issued_at=NOW - timedelta(days=age_days),
                    usage_known=True,
                    last_used=NOW - timedelta(days=1),
                )
            ]
        )


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


@pytest.fixture
def estate(app: FastAPI) -> dict[str, str]:
    """alice is clean; bob is an administrator with no MFA and an old key; carol has no MFA;
    erin has not signed in for ten months; the service account has a very old key; frank has no
    data at all."""
    ids = {}
    ids["alice"] = make_identity(app, "alice", "Alice Smith", last_login=NOW - timedelta(days=2))
    give_mfa(app, ids["alice"], "fido2")
    ids["bob"] = make_identity(app, "bob", "Bob Jones", last_login=NOW - timedelta(days=1))
    give_mfa(app, ids["bob"], "none")
    give_role(app, ids["bob"], "Global Administrator")
    give_key(app, ids["bob"], 400)
    ids["carol"] = make_identity(app, "carol", "Carol Diaz", last_login=NOW - timedelta(days=3))
    give_mfa(app, ids["carol"], "none")
    ids["erin"] = make_identity(app, "erin", "Erin Fox", last_login=NOW - timedelta(days=300))
    ids["svc"] = make_identity(app, "svc-backup", "Backup Service", cls=IdentityClass.MACHINE)
    give_key(app, ids["svc"], 500)
    ids["frank"] = make_identity(app, "frank", "Frank Lee")
    return ids


def report(client: TestClient, headers: dict[str, str], identity_id: str) -> dict[str, Any]:
    response = client.get(f"{IDENTITIES}/{identity_id}/risk", headers=headers)
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def test_idn_11_the_worst_identity_comes_first_and_clean_ones_are_not_listed(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    response = client.get(RANKING, headers=analyst)

    assert response.status_code == 200
    names = [item["name"] for item in response.json()["items"]]
    assert names[0] == "Bob Jones"
    assert "Alice Smith" not in names
    assert "Frank Lee" not in names
    assert {"Bob Jones", "Carol Diaz", "Erin Fox", "Backup Service"} <= set(names)
    scores = [item["score"] for item in response.json()["items"]]
    assert scores == sorted(scores, reverse=True)
    assert response.json()["total"] == len(names)


def test_idn_11_the_report_for_one_identity_explains_the_score(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    body = report(client, analyst, estate["bob"])

    assert 50 <= body["score"] <= 100
    assert body["level"] in ("high", "critical")
    by_category = {c["category"]: c for c in body["contributions"]}
    assert set(by_category) == {"mfa", "roles", "credentials"}
    assert by_category["mfa"]["rule"] == "mfa.none"
    assert by_category["mfa"]["severity"] == "high"  # privileged, so the worse reading
    assert by_category["roles"]["severity"] == "high"
    assert all(c["reason"] and c["weight"] > 0 for c in body["contributions"])
    assert body["weights"]["mfa"] == 30


def test_idn_11_the_reasons_agree_with_the_individual_checks(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    bob = estate["bob"]
    mfa = client.get(f"{IDENTITIES}/{bob}/mfa", headers=analyst).json()
    roles = client.get(f"{IDENTITIES}/{bob}/roles", headers=analyst).json()
    keys = client.get(f"{IDENTITIES}/{bob}/credentials", headers=analyst).json()
    by_category = {c["category"]: c for c in report(client, analyst, bob)["contributions"]}

    assert by_category["mfa"]["reason"] == mfa["findings"][0]["reason"]
    assert by_category["roles"]["reason"] == roles["findings"][0]["reason"]
    assert by_category["credentials"]["reason"] == keys["findings"][0]["reason"]


def test_idn_11_the_list_page_the_ranking_and_the_report_give_the_same_score(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    listed = {
        item["id"]: item["risk_score"]
        for item in client.get(IDENTITIES, headers=analyst, params={"page_size": 200}).json()[
            "items"
        ]
    }
    ranked = {
        i["identity_id"]: i["score"] for i in client.get(RANKING, headers=analyst).json()["items"]
    }

    assert set(listed) == set(estate.values())
    for identity_id in estate.values():
        assert listed[identity_id] == report(client, analyst, identity_id)["score"]
        assert ranked.get(identity_id, 0) == listed[identity_id]


def test_idn_11_no_data_is_not_a_finding_and_the_report_says_what_was_not_known(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    body = report(client, analyst, estate["frank"])

    assert body["score"] == 0
    assert body["level"] == "none"
    assert body["contributions"] == []
    assert {"mfa", "roles", "credentials", "permissions"} <= set(body["no_data"])


def test_idn_11_a_machine_is_not_judged_on_mfa_or_sharing(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    body = report(client, analyst, estate["svc"])

    assert {c["category"] for c in body["contributions"]} == {"credentials"}
    assert "mfa" not in body["no_data"]  # not applicable is not the same as unknown


def test_idn_11_a_stale_account_scores_on_its_staleness(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    body = report(client, analyst, estate["erin"])

    assert [c["category"] for c in body["contributions"]] == ["stale"]
    assert 0 < body["score"] < 25


def test_idn_11_the_explorer_can_be_sorted_by_risk_on_the_server(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    first = client.get(IDENTITIES, headers=analyst, params={"sort": "risk", "page_size": 2}).json()
    second = client.get(
        IDENTITIES, headers=analyst, params={"sort": "risk", "page_size": 2, "page": 2}
    ).json()

    assert first["items"][0]["name"] == "Bob Jones"
    ordered = [i["risk_score"] for i in first["items"] + second["items"]]
    assert ordered == sorted(ordered, reverse=True)
    assert first["total"] == second["total"] == len(estate)
    assert client.get(IDENTITIES, headers=analyst, params={"sort": "nonsense"}).status_code == 422


def test_idn_11_filters_on_the_ranking(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    high = client.get(RANKING, headers=analyst, params={"level": "high"}).json()["items"]
    machines = client.get(RANKING, headers=analyst, params={"class": "machine"}).json()["items"]
    floor = client.get(RANKING, headers=analyst, params={"min_score": 40}).json()["items"]

    assert {i["name"] for i in high} == {"Bob Jones"} or all(i["level"] == "high" for i in high)
    assert [i["name"] for i in machines] == ["Backup Service"]
    assert all(i["score"] >= 40 for i in floor)
    assert client.get(RANKING, headers=analyst, params={"level": "scary"}).status_code == 422


def test_idn_11_the_summary_gives_the_organization_a_score(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    body = client.get(SUMMARY, headers=analyst).json()
    scores = [client.get(RANKING, headers=analyst).json()["items"]]  # the listed, non-zero ones
    listed_total = sum(i["score"] for i in scores[0])

    assert body["identities"] == len(estate)
    assert body["score"] == round(listed_total / len(estate))
    assert sum(body["by_level"].values()) == len(estate)
    assert body["by_level"]["none"] == len(estate) - len(scores[0])
    assert (
        body["at_risk"]
        == body["by_level"]["medium"] + body["by_level"]["high"] + body["by_level"]["critical"]
    )
    assert body["by_category"]["mfa"] >= 2  # bob and carol
    assert body["weights"]["roles"] == 30


def test_idn_11_an_empty_estate_has_no_score_not_a_perfect_one(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = client.get(SUMMARY, headers=analyst).json()

    assert body["identities"] == 0
    assert body["score"] is None
    assert body["at_risk_percent"] is None


def test_idn_11_t04_a_weight_in_the_settings_changes_the_scores() -> None:
    heavy_app = make_app(risk_weights="mfa=60")
    with TestClient(heavy_app) as heavy:
        headers = login(heavy, heavy_app, Role.ANALYST)
        bob = make_identity(heavy_app, "bob", "Bob Jones")
        give_mfa(heavy_app, bob, "none")
        give_role(heavy_app, bob, "Global Administrator")

        body = report(heavy, headers, bob)

    assert body["weights"]["mfa"] == 60
    # mfa 60% together with roles 30%: 1 - 0.4 * 0.7 = 72
    assert body["score"] == 72


@pytest.mark.parametrize("role", [Role.ADMIN, Role.ANALYST, Role.VIEWER, Role.AUDITOR])
def test_idn_11_every_staff_role_can_read(
    client: TestClient, app: FastAPI, estate: dict[str, str], role: Role
) -> None:
    headers = login(client, app, role)

    for path in (RANKING, SUMMARY, f"{IDENTITIES}/{estate['bob']}/risk"):
        assert client.get(path, headers=headers).status_code == 200


def test_idn_11_signed_out_is_refused_and_an_unknown_id_is_a_404(
    client: TestClient, analyst: dict[str, str]
) -> None:
    for path in (RANKING, SUMMARY, f"{IDENTITIES}/x/risk"):
        assert client.get(path).status_code == 401
    assert client.get(f"{IDENTITIES}/no-such-id/risk", headers=analyst).status_code == 404


def test_idn_11_a_customer_sees_only_their_own_organizations_scores(
    client: TestClient, app: FastAPI
) -> None:
    with session_scope(app.state.session_factory) as session:
        session.add(
            OrganizationRecord(
                id="org-b", name="Other Co", active=True, created_at=NOW, updated_at=NOW
            )
        )
    mine = make_identity(app, "mine", "My Admin", organization=DEFAULT_ORGANIZATION_ID)
    give_mfa(app, mine, "none", organization=DEFAULT_ORGANIZATION_ID)
    theirs = make_identity(app, "theirs", "Their Admin", organization="org-b")
    give_mfa(app, theirs, "none", organization="org-b")
    headers = login(client, app, Role.CUSTOMER, DEFAULT_ORGANIZATION_ID)

    names = [i["name"] for i in client.get(RANKING, headers=headers).json()["items"]]
    summary = client.get(SUMMARY, headers=headers).json()

    assert names == ["My Admin"]
    assert summary["identities"] == 1
    assert client.get(f"{IDENTITIES}/{theirs}/risk", headers=headers).status_code == 404
