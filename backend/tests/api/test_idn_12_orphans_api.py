"""IDN-12: HR roster import and orphaned-account findings through the API."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.db.repositories import IdentityRepository, RoleRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.identity import Identity, IdentityClass
from trustgrid.schemas.role import RoleGrant
from trustgrid.schemas.user import Role

API = "/api/v1"
IDENTITIES = f"{API}/identities"
LIST = f"{IDENTITIES}/orphaned-accounts"
SUMMARY = f"{IDENTITIES}/orphan-summary"
IMPORTS = f"{API}/imports"
ROSTER = f"{API}/hr-roster"
NOW = datetime.now(UTC)
HEADER = "employee_id,name,email,login,status,end_date,department\n"


def day(days_ago: int) -> str:
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%d")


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
    attributes: dict[str, Any] | None = None,
    organization: str | None = None,
) -> str:
    identity = Identity(
        source="okta",
        external_id=external_id,
        name=name or external_id,
        identity_class=cls,
        enabled=enabled,
        last_login=last_login,
        raw_attributes=attributes or {},
        synthetic=False,
    )
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        IdentityRepository(session).add(identity)
    return identity.id


def import_roster(
    client: TestClient, headers: dict[str, str], rows: str, **params: Any
) -> dict[str, Any]:
    response = client.post(
        IMPORTS,
        params={"import_type": "hr", **params},
        content=HEADER + rows,
        headers={**headers, "Content-Type": "text/csv"},
    )
    assert response.status_code < 300, response.text
    body: dict[str, Any] = response.json()
    return body


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


@pytest.fixture
def estate(app: FastAPI) -> dict[str, str]:
    """leaver: left 10 days ago, enabled.  gone: left, disabled.  stay: works here.
    ghost: no HR record.  svc: a machine.  mailed: matched through its mail attribute."""
    ids = {}
    ids["leaver"] = make_identity(
        app, "leaver@example.test", "Lena Leaver", last_login=NOW - timedelta(days=30)
    )
    ids["gone"] = make_identity(app, "gone@example.test", "Gabe Gone", enabled=False)
    ids["stay"] = make_identity(app, "stay@example.test", "Sam Stay")
    ids["ghost"] = make_identity(app, "ghost@example.test", "Gus Ghost")
    ids["svc"] = make_identity(app, "svc-backup", "Backup Service", cls=IdentityClass.MACHINE)
    ids["mailed"] = make_identity(
        app, "u-4411", "Mia Mailed", attributes={"mail": "Mia.Mailed@Example.test"}
    )
    return ids


ROWS = (
    f"E1,Lena Leaver,leaver@example.test,,terminated,{day(10)},Finance\n"
    f"E2,Gabe Gone,gone@example.test,,terminated,{day(40)},Sales\n"
    "E3,Sam Stay,stay@example.test,,active,,Engineering\n"
    "E4,Mia Mailed,mia.mailed@example.test,,active,,Support\n"
)


@pytest.fixture
def roster(client: TestClient, analyst: dict[str, str], estate: dict[str, str]) -> None:
    import_roster(client, analyst, ROWS)


def by_name(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {item["name"]: item for item in items}


# Import -------------------------------------------------------------------------------------
def test_idn_12_a_roster_imports_with_a_report(client: TestClient, analyst: dict[str, str]) -> None:
    report = import_roster(client, analyst, ROWS)

    assert report["import_type"] == "hr"
    assert (report["rows_total"], report["created"], report["updated"]) == (4, 4, 0)
    assert report["status"] == "completed"


def test_idn_12_importing_the_same_roster_again_changes_nothing(
    client: TestClient, analyst: dict[str, str]
) -> None:
    import_roster(client, analyst, ROWS)
    again = import_roster(client, analyst, ROWS)

    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 4)


def test_idn_12_a_changed_row_updates_the_person(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    import_roster(client, analyst, "E3,Sam Stay,stay@example.test,,active,,Engineering\n")
    changed = import_roster(
        client, analyst, f"E3,Sam Stay,stay@example.test,,terminated,{day(1)},Engineering\n"
    )

    assert changed["updated"] == 1
    assert by_name(client.get(LIST, headers=analyst).json()["items"])["Sam Stay"]["severity"] == (
        "critical"
    )


def test_idn_12_a_bad_row_is_reported_and_the_rest_are_kept(
    client: TestClient, analyst: dict[str, str]
) -> None:
    report = import_roster(
        client,
        analyst,
        "E1,Ana,ana@example.test,,vanished,,\nE2,Bo,bo@example.test,,active,,\n"
        "E2,Bo again,bo@example.test,,active,,\nE3,No Key,,,active,,\n",
    )

    assert report["status"] == "completed_with_errors"
    assert report["created"] == 1
    assert {e["code"] for e in report["errors"]} == {
        "invalid_value",
        "duplicate_in_file",
        "no_match_key",
    }


def test_idn_12_strict_mode_rejects_the_whole_file(
    client: TestClient, analyst: dict[str, str]
) -> None:
    report = import_roster(client, analyst, "E1,Ana,ana@example.test,,vanished,,\n", strict="true")

    assert report["status"] == "rejected"
    assert client.get(SUMMARY, headers=analyst).json()["roster_records"] == 0


def test_idn_12_other_columns_are_ignored_and_never_stored(
    client: TestClient, analyst: dict[str, str], app: FastAPI
) -> None:
    response = client.post(
        IMPORTS,
        params={"import_type": "hr"},
        content=(
            "employee_id,name,email,salary,home_address\nE1,Ana,ana@example.test,99999,1 Main St\n"
        ),
        headers={**analyst, "Content-Type": "text/csv"},
    )
    assert response.status_code < 300, response.text

    from sqlalchemy import text

    with session_scope(app.state.session_factory) as session:
        stored = str(session.execute(text("SELECT * FROM hr_records")).all())
    assert "99999" not in stored
    assert "Main St" not in stored


def test_idn_12_a_roster_has_only_our_layout(client: TestClient, analyst: dict[str, str]) -> None:
    response = client.post(
        IMPORTS,
        params={"import_type": "hr", "source_format": "active_directory"},
        content=HEADER + ROWS,
        headers={**analyst, "Content-Type": "text/csv"},
    )

    assert response.status_code == 422


def test_idn_12_a_viewer_cannot_import_a_roster(client: TestClient, app: FastAPI) -> None:
    viewer = login(client, app, Role.VIEWER)
    response = client.post(
        IMPORTS,
        params={"import_type": "hr"},
        content=HEADER + ROWS,
        headers={**viewer, "Content-Type": "text/csv"},
    )

    assert response.status_code == 403


# Findings -----------------------------------------------------------------------------------
def test_idn_12_t01_a_leaver_with_an_enabled_account_is_critical(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    items = by_name(client.get(LIST, headers=analyst).json()["items"])

    leaver = items["Lena Leaver"]
    assert leaver["rule"] == "orphan.departed_active"
    assert leaver["severity"] == "critical"
    assert leaver["evidence"]["days_since_departure"] == 10
    assert leaver["evidence"]["signed_in_after_departure"] is False  # last sign-in was before
    assert leaver["reason"]
    assert leaver["recommendation"]
    assert leaver["department"] == "Finance"


def test_idn_12_t02_a_leaver_with_a_disabled_account_is_not_listed(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    items = by_name(client.get(LIST, headers=analyst).json()["items"])

    assert "Gabe Gone" not in items


def test_idn_12_t03_an_account_no_hr_record_names_is_unmatched(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    items = by_name(client.get(LIST, headers=analyst).json()["items"])

    assert items["Gus Ghost"]["rule"] == "orphan.no_hr_match"
    assert items["Gus Ghost"]["severity"] == "medium"
    assert items["Gus Ghost"]["department"] is None


def test_idn_12_employees_and_machines_that_are_fine_are_not_listed(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    names = set(by_name(client.get(LIST, headers=analyst).json()["items"]))

    assert names == {"Lena Leaver", "Gus Ghost"}  # Sam, Mia, Gabe and the machine are fine


def test_idn_12_an_account_is_matched_through_its_mail_attribute(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    report = client.get(f"{IDENTITIES}/{estate['mailed']}/orphan", headers=analyst).json()

    assert report["matched"] is True
    assert report["person"]["department"] == "Support"
    assert report["findings"] == []


def test_idn_12_the_worst_come_first(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    items = client.get(LIST, headers=analyst).json()["items"]

    assert [i["severity"] for i in items] == ["critical", "medium"]


def test_idn_12_the_list_can_be_filtered(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    only = client.get(LIST, headers=analyst, params={"rule": "orphan.no_hr_match"}).json()
    assert [i["name"] for i in only["items"]] == ["Gus Ghost"]
    assert only["total"] == 1
    none = client.get(LIST, headers=analyst, params={"severity": "high"}).json()
    assert none["items"] == []


def test_idn_12_a_privileged_unmatched_account_is_high(
    client: TestClient, analyst: dict[str, str], app: FastAPI, estate: dict[str, str], roster: None
) -> None:
    with session_scope(app.state.session_factory) as session:
        RoleRepository(session).add_many(
            [
                RoleGrant(
                    identity_id=estate["ghost"],
                    role="Global Administrator",
                    granted_at=NOW - timedelta(days=30),
                    usage_known=True,
                )
            ]
        )

    items = by_name(client.get(LIST, headers=analyst).json()["items"])

    assert items["Gus Ghost"]["severity"] == "high"
    assert items["Gus Ghost"]["privileged"] is True


def test_idn_12_a_sign_in_after_leaving_is_said_so(
    client: TestClient, analyst: dict[str, str], app: FastAPI, estate: dict[str, str]
) -> None:
    with session_scope(app.state.session_factory) as session:
        from trustgrid.db.models import IdentityRecord

        session.get(IdentityRecord, estate["leaver"]).last_login = NOW - timedelta(days=2)  # type: ignore[union-attr]
    import_roster(client, analyst, ROWS)

    leaver = by_name(client.get(LIST, headers=analyst).json()["items"])["Lena Leaver"]

    assert leaver["evidence"]["signed_in_after_departure"] is True
    assert "signed in" in leaver["reason"]


def test_idn_12_without_a_roster_nothing_is_flagged_and_the_summary_says_so(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    assert client.get(LIST, headers=analyst).json()["items"] == []
    summary = client.get(SUMMARY, headers=analyst).json()

    assert summary["roster_loaded"] is False
    assert summary["flagged"] == 0
    assert summary["roster_records"] == 0


def test_idn_12_the_summary_counts(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    summary = client.get(SUMMARY, headers=analyst).json()

    assert summary["roster_loaded"] is True
    assert summary["roster_records"] == 4
    assert summary["applicable"] == 5  # everyone but the machine
    assert summary["flagged"] == 2
    assert summary["by_rule"] == {"orphan.departed_active": 1, "orphan.no_hr_match": 1}
    assert summary["by_severity"] == {"critical": 1, "high": 0, "medium": 1}
    assert summary["matched"] == 4  # Lena, Gabe, Sam, Mia
    assert summary["departed_enabled"] == 1


def test_idn_12_the_report_for_one_identity(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    body = client.get(f"{IDENTITIES}/{estate['leaver']}/orphan", headers=analyst).json()

    assert body["applicable"] is True
    assert body["flagged"] is True
    assert body["person"]["status"] == "terminated"
    assert body["person"]["department"] == "Finance"
    assert body["findings"][0]["rule"] == "orphan.departed_active"
    ghost = client.get(f"{IDENTITIES}/{estate['ghost']}/orphan", headers=analyst).json()
    assert ghost["matched"] is False
    assert ghost["person"] is None
    machine = client.get(f"{IDENTITIES}/{estate['svc']}/orphan", headers=analyst).json()
    assert machine["applicable"] is False
    assert machine["flagged"] is False


def test_idn_12_the_list_and_the_report_agree(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    for item in client.get(LIST, headers=analyst).json()["items"]:
        one = client.get(f"{IDENTITIES}/{item['identity_id']}/orphan", headers=analyst).json()
        assert one["findings"][0]["reason"] == item["reason"]
        assert one["findings"][0]["severity"] == item["severity"]


def test_idn_12_an_unknown_identity_is_404(client: TestClient, analyst: dict[str, str]) -> None:
    assert client.get(f"{IDENTITIES}/nope/orphan", headers=analyst).status_code == 404


def test_idn_12_signed_out_is_401_and_every_reading_role_can_read(
    client: TestClient, app: FastAPI, estate: dict[str, str]
) -> None:
    assert client.get(LIST).status_code == 401
    assert client.get(SUMMARY).status_code == 401
    for role in (Role.VIEWER, Role.ANALYST, Role.AUDITOR, Role.ADMIN):
        headers = login(client, app, role)
        assert client.get(LIST, headers=headers).status_code == 200, role
        assert client.get(SUMMARY, headers=headers).status_code == 200, role


def test_idn_12_an_ambiguous_match_is_not_judged(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    import_roster(
        client,
        analyst,
        f"E1,Lena Leaver,leaver@example.test,,terminated,{day(10)},Finance\n"
        "E9,Lena L,leaver@example.test,,active,,Finance\n",
    )

    names = set(by_name(client.get(LIST, headers=analyst).json()["items"]))
    summary = client.get(SUMMARY, headers=analyst).json()

    assert "Lena Leaver" not in names
    assert summary["ambiguous"] == 1


# Risk score ---------------------------------------------------------------------------------
def test_idn_12_a_leaver_scores_in_the_risk_score_and_its_reason_is_the_finding(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    risk = client.get(f"{IDENTITIES}/{estate['leaver']}/risk", headers=analyst).json()
    finding = client.get(f"{IDENTITIES}/{estate['leaver']}/orphan", headers=analyst).json()

    contribution = {c["category"]: c for c in risk["contributions"]}["orphaned"]
    assert contribution["severity"] == "high"
    assert contribution["reason"] == finding["findings"][0]["reason"]
    assert risk["score"] >= 25
    assert risk["weights"]["orphaned"] == 40


def test_idn_12_without_a_roster_the_score_has_no_orphan_part(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str]
) -> None:
    risk = client.get(f"{IDENTITIES}/{estate['ghost']}/risk", headers=analyst).json()

    assert "orphaned" not in {c["category"] for c in risk["contributions"]}


def test_idn_12_the_list_the_ranking_and_the_report_agree_on_the_score(
    client: TestClient, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    ranked = {
        i["identity_id"]: i["score"]
        for i in client.get(f"{IDENTITIES}/risk", headers=analyst).json()["items"]
    }
    listed = {
        i["id"]: i["risk_score"]
        for i in client.get(IDENTITIES, headers=analyst, params={"page_size": 200}).json()["items"]
    }
    for identity_id, score in ranked.items():
        assert listed[identity_id] == score
        one = client.get(f"{IDENTITIES}/{identity_id}/risk", headers=analyst).json()
        assert one["score"] == score


# Tenancy ------------------------------------------------------------------------------------
def test_idn_12_a_roster_belongs_to_one_organization(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    admin = login(client, app, Role.ADMIN)
    orgs = {
        n: client.post(f"{API}/organizations", json={"name": n}, headers=admin).json()["id"]
        for n in ("A", "B")
    }
    a_leaver = make_identity(app, "x@example.test", "A Leaver", organization=orgs["A"])
    b_same = make_identity(app, "x@example.test", "B Same", organization=orgs["B"])
    client.post(
        IMPORTS,
        params={"import_type": "hr"},
        content=HEADER + f"E1,X,x@example.test,,terminated,{day(5)},Ops\n",
        headers={**admin, "X-Organization": orgs["A"], "Content-Type": "text/csv"},
    )

    a_items = client.get(LIST, headers={**admin, "X-Organization": orgs["A"]}).json()["items"]
    b_items = client.get(LIST, headers={**admin, "X-Organization": orgs["B"]}).json()["items"]
    everything = client.get(LIST, headers=admin).json()["items"]

    assert [i["identity_id"] for i in a_items] == [a_leaver]
    assert b_items == []  # B has no roster: not judged, and A's roster does not apply to it
    assert [i["identity_id"] for i in everything] == [a_leaver]
    assert b_same not in {i["identity_id"] for i in everything}
    customer = login(client, app, Role.CUSTOMER, orgs["B"])
    assert client.get(LIST, headers=customer).json()["items"] == []
    assert client.get(SUMMARY, headers=customer).json()["roster_records"] == 0


# Removing the roster --------------------------------------------------------------------------
def test_idn_12_an_admin_can_delete_the_roster_and_the_accounts_stay(
    client: TestClient, app: FastAPI, analyst: dict[str, str], estate: dict[str, str], roster: None
) -> None:
    admin = login(client, app, Role.ADMIN)

    response = client.delete(ROSTER, headers=admin, params={"confirm": "hr-roster"})

    assert response.status_code == 200
    assert response.json()["deleted"] == 4
    assert client.get(SUMMARY, headers=analyst).json()["roster_loaded"] is False
    assert client.get(f"{IDENTITIES}/{estate['leaver']}", headers=analyst).status_code == 200


def test_idn_12_deleting_needs_the_confirmation_and_an_admin(
    client: TestClient, app: FastAPI, analyst: dict[str, str], roster: None
) -> None:
    admin = login(client, app, Role.ADMIN)

    assert client.delete(ROSTER, headers=admin).status_code == 422
    assert client.delete(ROSTER, headers=admin, params={"confirm": "no"}).status_code == 422
    assert (
        client.delete(ROSTER, headers=analyst, params={"confirm": "hr-roster"}).status_code == 403
    )
    assert client.delete(ROSTER, params={"confirm": "hr-roster"}).status_code == 401
    assert client.get(SUMMARY, headers=analyst).json()["roster_records"] == 4


def test_idn_12_deleting_an_empty_roster_is_404(client: TestClient, app: FastAPI) -> None:
    admin = login(client, app, Role.ADMIN)

    assert client.delete(ROSTER, headers=admin, params={"confirm": "hr-roster"}).status_code == 404


def test_idn_12_the_roster_is_in_the_migrations(tmp_path: Path) -> None:
    from sqlalchemy import create_engine, inspect

    from trustgrid.db.migrate import upgrade

    url = f"sqlite:///{tmp_path / 'm.db'}"
    upgrade(url)

    assert "hr_records" in inspect(create_engine(url)).get_table_names()
