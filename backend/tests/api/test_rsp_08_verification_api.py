"""RSP-08: second-channel checks over the API."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from access_helpers import (
    VERIFICATIONS,
    account,
    audited,
    change,
    complete,
    perform,
    simulated,
    start,
    state_of,
    verification,
    verified,
)
from exposure_helpers import Headers, ok, refused_for, two_organizations
from helpers import make_app
from incident_helpers import API, sign_in
from trustgrid.db.models import VerificationRecord
from trustgrid.db.session import session_scope
from trustgrid.db.verification_repository import VerificationRepository
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role


@pytest.fixture
def app() -> FastAPI:
    return make_app(
        action_mode="approval", verification_minutes=30, protected_accounts="root@corp.example"
    )


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


def listed(client: TestClient, headers: Headers, **query: Any) -> dict[str, Any]:
    return ok(client.get(VERIFICATIONS, headers=headers, params=query))


def test_rsp_08_t01_create_a_verification_request(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    made = ok(start(client, staff, note="Says the phone was lost"), 201)
    assert (made["status"], made["requested_via"]) == ("pending", "email")
    assert made["action"] == "Reset the password of ann@corp.example"
    assert (made["created_by"], made["channel"], made["evidence"]) == (
        "analyst@example.com", None, None,
    )  # fmt: skip
    length = datetime.fromisoformat(made["expires_at"]) - datetime.fromisoformat(made["created_at"])
    assert length == timedelta(minutes=30)
    (entry,) = audited(app, "verification.created")
    assert "ann" not in str(entry.after)
    assert "phone was lost" not in str(entry.after)


@pytest.mark.parametrize(
    ("request_type", "action"),
    [
        ("password_reset", "Reset the password of ann"), ("mfa_reset", "Reset the MFA of ann"),
        ("remote_hire", None), ("payment_change", None), ("access_request", None),
    ],
)  # fmt: skip
def test_rsp_08_what_each_kind_allows(
    client: TestClient, app: FastAPI, staff: Headers, request_type: str, action: str | None
) -> None:
    simulated(app, "ann")
    made = verified(client, staff, request_type=request_type, subject="ann")
    assert listed(client, staff)["items"][0]["action"] == action
    answer = perform(client, staff, made)
    if action is None:
        assert answer.status_code == 409
        assert "only a record" in answer.json()["message"]
        assert verification(app, made).status == "verified"
    else:
        assert ok(answer)["status"] == "used"


def test_rsp_08_the_whole_way(client: TestClient, app: FastAPI, staff: Headers) -> None:
    target = simulated(app, "Ann@Corp.example")
    made = verified(client, staff, request_type="mfa_reset")
    assert state_of(app, target)["mfa_enrolled"] is True  # a check changes nothing by itself
    done = ok(perform(client, staff, made))
    assert (done["status"], done["channel"]) == ("used", "phone_on_file")
    assert state_of(app, target)["mfa_enrolled"] is False
    (used,) = audited(app, "verification.used")
    assert (used.before, used.target_id) == ({"status": "verified"}, made)
    assert len(audited(app, "account.verified_reset")) == 1
    (completed,) = audited(app, "verification.completed")
    assert "Called back" not in str(completed.after)
    assert perform(client, staff, made).status_code == 409
    assert len(audited(app, "account.verified_reset")) == 1


def test_rsp_08_the_channel_it_came_through_is_refused(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    made = ok(start(client, staff), 201)["id"]
    answer = complete(client, staff, made, channel="email")
    assert (answer.status_code, answer.json()["code"]) == (422, "invalid_request")
    assert verification(app, made).status == "pending"
    ok(complete(client, staff, made, channel="in_person"))


def test_rsp_08_what_ran_out_is_shown_so_and_cannot_be_used(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    simulated(app)
    waiting, checked = ok(start(client, staff), 201)["id"], verified(client, staff)
    hire = verified(client, staff, request_type="remote_hire", subject="Ann Lee")
    for one in (waiting, checked, hire):
        change(app, VerificationRecord, one, expires_at=datetime.now(UTC))
    page = listed(client, staff)
    assert page["by_status"] == {"verified": 1, "expired": 2}
    assert {i["id"]: i["status"] for i in page["items"]} == {
        waiting: "expired", checked: "expired", hire: "verified",
    }  # fmt: skip
    assert listed(client, staff, status="expired")["total"] == 2
    assert listed(client, staff, status="pending")["items"] == []
    assert complete(client, staff, waiting).status_code == 409
    assert perform(client, staff, checked).status_code == 409
    assert audited(app, "account.verified_reset") == []


def test_rsp_08_dry_run_changes_nothing_and_uses_nothing_up(client: TestClient) -> None:
    app = make_app()  # the default mode
    with TestClient(app) as dry:
        staff = sign_in(dry, app)
        target = simulated(app)
        made = verified(dry, staff)
        before = state_of(app, target)
        answer = perform(dry, staff, made)
        assert answer.status_code == 409
        assert "dry-run" in answer.json()["message"]
        assert "administrator can change" in answer.json()["message"]
        assert state_of(app, target) == before
        assert verification(app, made).status == "verified"
        app.state.settings = app.state.settings.model_copy(update={"action_mode": "approval"})
        assert ok(perform(dry, staff, made))["status"] == "used"


@pytest.mark.parametrize("who", ["root@corp.example", "ROOT@CORP.EXAMPLE", "boss@example.com"])
def test_rsp_08_a_protected_account_is_refused_and_the_attempt_is_audited(
    client: TestClient, app: FastAPI, staff: Headers, who: str
) -> None:
    sign_in(client, app, Role.ADMIN, email="boss@example.com")  # an administrator of TRUSTGRID
    target = simulated(app, who.lower())
    made = verified(client, staff, subject=who)
    before = state_of(app, target)
    answer = perform(client, staff, made)
    assert (answer.status_code, answer.json()["code"]) == (409, "protected_account")
    assert "a protected account" in answer.json()["message"] or (
        "an administrator of TRUSTGRID" in answer.json()["message"]
    )
    assert state_of(app, target) == before
    assert verification(app, made).status == "verified"
    (entry,) = audited(app, "verification.refused")
    assert (entry.actor_email, entry.target_id) == ("analyst@example.com", made)
    assert audited(app, "verification.used") == []


def test_rsp_08_an_unknown_account_does_not_use_it_up(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    made = verified(client, staff)
    answer = perform(client, staff, made)
    assert answer.status_code == 409
    assert "No such account" in answer.json()["message"]
    simulated(app)
    ok(perform(client, staff, made))


@pytest.mark.parametrize("field", ["evidence", "note"])
def test_rsp_08_a_secret_is_refused_and_never_repeated(
    client: TestClient, app: FastAPI, staff: Headers, field: str, capsys: Any
) -> None:
    text = "The new password is Zebra-Quartz-77"
    if field == "note":
        answer = start(client, staff, note=text)
    else:
        made = ok(start(client, staff), 201)["id"]
        answer = complete(client, staff, made, evidence=text)
        assert verification(app, made).evidence is None
    assert answer.status_code == 422
    assert "looks like it holds a password" in answer.json()["message"]
    assert "Zebra" not in answer.text
    assert "Zebra" not in capsys.readouterr().out
    too_long = complete(client, staff, "x", evidence="Zebra" * 200)
    assert too_long.status_code == 422
    assert "Zebra" not in too_long.text


@pytest.mark.parametrize(
    "wrong",
    [
        {"subject": " "}, {"subject": "a\u202eb"}, {"requested_via": "carrier_pigeon"},
        {"request_type": "wire"}, {"note": "\x07"}, {"subject": "x" * 256},
    ],
)  # fmt: skip
def test_rsp_08_nonsense_is_refused(
    client: TestClient, staff: Headers, wrong: dict[str, Any]
) -> None:
    assert start(client, staff, **wrong).status_code == 422


def test_rsp_08_pages_and_filters(client: TestClient, staff: Headers) -> None:
    ids = [ok(start(client, staff, subject=f"u{n}"), 201)["id"] for n in range(5)]
    pages = [listed(client, staff, page=p, page_size=2)["items"] for p in (1, 2, 3)]
    assert [i["id"] for page in pages for i in page] == ids[::-1]
    assert listed(client, staff, page=10**15)["items"] == []
    assert client.get(VERIFICATIONS, headers=staff, params={"status": "x"}).status_code == 422


def test_rsp_08_another_organization_sees_and_changes_nothing(
    client: TestClient, app: FastAPI
) -> None:
    admin, a, b = two_organizations(client, app)
    target = simulated(app, organization=a["X-Organization"])
    assert start(client, admin).status_code == 422  # for which organization?
    made = verified(client, a)
    boss_b = sign_in(client, app, Role.ENTERPRISE, b["X-Organization"], email="boss@b.test")
    forged = {**boss_b, "X-Organization": a["X-Organization"]}
    for headers in (b, boss_b, forged):
        assert listed(client, headers)["total"] == 0
        assert listed(client, headers)["by_status"] == {}
        assert complete(client, headers, made).status_code == 404
        assert perform(client, headers, made).status_code == 404
    mine = verified(client, b)  # the same login, but this organization has no such account
    assert perform(client, b, mine).status_code == 409
    assert state_of(app, target)["must_change_password"] is False
    boss_a = sign_in(client, app, Role.ENTERPRISE, a["X-Organization"], email="boss@a.test")
    assert listed(client, boss_a)["items"][0]["created_by"] == "Platform team"
    assert ok(perform(client, boss_a, made))["completed_by"] == "Platform team"
    assert audited(app, "verification.used")[0].organization_id == a["X-Organization"]


@pytest.mark.parametrize(
    ("method", "path", "refused"),
    [
        ("GET", "", {"customer"}),
        ("POST", "", {"viewer", "auditor", "customer"}),
        ("POST", "/x/complete", {"viewer", "auditor", "customer"}),
        ("POST", "/x/perform", {"viewer", "auditor", "customer"}),
    ],
)
def test_rsp_08_who_may_do_what(
    client: TestClient, app: FastAPI, method: str, path: str, refused: set[str]
) -> None:
    body = {
        "request_type": "mfa_reset", "subject": "a", "requested_via": "email",
        "channel": "chat", "passed": True, "evidence": "x",
    }  # fmt: skip
    if not path:
        body = {k: body[k] for k in ("request_type", "subject", "requested_via")}
    found = refused_for(client, app, DEFAULT, method, f"{VERIFICATIONS}{path}", body)
    assert found == {*refused, "nobody"}


@pytest.mark.parametrize("synthetic", [True, False])
def test_rsp_08_a_purge_takes_the_checks_about_its_people(
    client: TestClient, app: FastAPI, staff: Headers, synthetic: bool
) -> None:
    account(app, "ann@corp.example", synthetic=synthetic)
    account(app, "ben@corp.example", synthetic=not synthetic)
    ok(start(client, staff, subject="ANN@corp.example"), 201)
    ben = ok(start(client, staff, subject="ben@corp.example"), 201)["id"]
    with session_scope(app.state.session_factory) as session:
        VerificationRepository(session).purge(
            synthetic=synthetic, source=None if synthetic else "entra"
        )
    assert [i["id"] for i in listed(client, staff)["items"]] == [ben]


def test_rsp_08_nothing_there(client: TestClient, staff: Headers) -> None:
    assert complete(client, staff, "nope").status_code == 404
    assert client.post(f"{API}/verifications/nope/perform", headers=staff).status_code == 404
