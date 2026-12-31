"""IDN-14: asking for a privileged role for a limited time, over the API."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete

from access_helpers import (
    ELEVATIONS,
    ROLE,
    account,
    ask,
    asked,
    audited,
    change,
    elevation,
    granted,
    grants,
)
from exposure_helpers import ok, refused_for, two_organizations, upload
from incident_helpers import API, sign_in
from trustgrid.db.models import ElevationRecord, IdentityRecord, UserRecord
from trustgrid.db.repositories import CorrelationDecisionRepository
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

Headers = dict[str, str]


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ADMIN)


def listed(client: TestClient, headers: Headers, **query: Any) -> dict[str, Any]:
    return ok(client.get(ELEVATIONS, headers=headers, params=query))


def test_idn_14_t01_request_elevation(client: TestClient, app: FastAPI, staff: Headers) -> None:
    ann = account(app)
    made = asked(client, staff, ann)

    assert made["status"] == "pending"
    assert (made["identity_id"], made["identity_name"], made["role"]) == (ann, "Ann Lee", ROLE)
    assert (made["scope"], made["duration_minutes"]) == ("*", 60)
    assert made["requested_by"] == "analyst@example.com"
    assert made["expires_at"] is made["decided_by"] is made["ended_at"] is None
    assert grants(app) == []  # nothing is given before somebody approves
    (entry,) = audited(app, "elevation.requested")
    assert entry.after is not None
    assert (entry.after["role"], entry.after["reason"]) == (ROLE, "Fix the tenant sync")
    assert "Ann" not in str(entry.after)


def test_idn_14_t02_approval_grants_time_bound_role(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    ann = account(app)
    made = asked(client, staff, ann)
    earlier = datetime.now(UTC) - timedelta(hours=5)  # it waited: that time does not count
    change(app, ElevationRecord, made["id"], requested_at=earlier)
    before = datetime.now(UTC)
    done = ok(client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=admin))

    assert (done["status"], done["decided_by"]) == ("active", "admin@example.com")
    ends = datetime.fromisoformat(done["expires_at"])
    assert timedelta(0) <= ends - before - timedelta(hours=1) < timedelta(seconds=20)
    (grant,) = grants(app, ann)
    assert (grant.role, grant.scope, grant.expires_at) == (ROLE, "*", ends)
    assert elevation(app, made["id"]).grant_id == grant.id
    roles = ok(client.get(f"{API}/identities/{ann}/roles", headers=staff))
    assert '"time_bound"' in str(roles).replace("'", '"')  # what the rest of the product sees
    (entry,) = audited(app, "elevation.approved")
    assert (entry.actor_email, entry.before) == ("admin@example.com", {"status": "pending"})


def test_idn_14_t04_self_approval_is_blocked(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    ann = account(app)
    made = asked(client, admin, ann)
    assert made["can_decide"] is False
    answer = client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=admin)

    assert answer.status_code == 403
    assert answer.json()["code"] == "own_request"
    assert grants(app) == []
    assert elevation(app, made["id"]).status == "pending"
    other = sign_in(client, app, Role.ADMIN, email="other@example.com")
    assert listed(client, other)["items"][0]["can_decide"] is True
    ok(client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=other))


def test_idn_14_a_changed_address_does_not_help_to_approve_oneself(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    made = asked(client, admin, account(app))
    change(app, ElevationRecord, made["id"], requested_by="someone@example.com")
    assert client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=admin).status_code == 403


def test_idn_14_the_request_of_a_deleted_user_can_be_decided_by_others_only(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    gone = sign_in(client, app, Role.ADMIN, email="gone@example.com")
    made = asked(client, gone, account(app))
    with session_scope(app.state.session_factory) as session:
        session.execute(delete(UserRecord).where(UserRecord.email == "gone@example.com"))
    assert elevation(app, made["id"]).requester_id is None
    back = sign_in(client, app, Role.ADMIN, email="gone@example.com")  # the same person, again
    assert client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=back).status_code == 403

    done = ok(client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=admin))
    assert (done["status"], done["requested_by"]) == ("active", "gone@example.com")


def test_idn_14_somebody_can_take_back_their_own_request(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    made = asked(client, admin, account(app))
    done = ok(
        client.post(f"{ELEVATIONS}/{made['id']}/reject", headers=admin, json={"reason": "Not now"})
    )
    assert (done["status"], done["decision_reason"]) == ("rejected", "Not now")


def test_idn_14_a_role_it_holds_is_refused_and_never_touched(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    ann = account(app, roles=[(ROLE, "", None), ("Owner", "prod", None)])
    before = [(g.id, g.expires_at, g.updated_at) for g in grants(app, ann)]
    for role, scope in ((ROLE, "*"), (ROLE.lower(), "*"), ("Owner", "prod"), ("owner", "PROD")):
        answer = ask(client, staff, ann, role=role, scope=scope)
        assert answer.status_code == 409, (role, scope)
        assert "holds this role already" in answer.json()["message"]
    assert [(g.id, g.expires_at, g.updated_at) for g in grants(app, ann)] == before

    other = granted(client, staff, admin, ann, role="Owner", scope="dev")  # another scope is new
    revoked = client.post(
        f"{ELEVATIONS}/{other['id']}/revoke", headers=admin, json={"reason": "Done"}
    )
    assert ok(revoked)["status"] == "revoked"
    assert [(g.id, g.expires_at, g.updated_at) for g in grants(app, ann)] == before


def test_idn_14_a_role_that_came_in_after_the_request_stops_the_approval(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    ann = account(app)
    made = asked(client, staff, ann)
    ok(
        client.post(
            f"{API}/imports",
            params={"import_type": "roles"},
            content=f"source,external_id,role,scope\nentra,ann@corp.example,{ROLE},*\n",
            headers={**staff, "Content-Type": "text/csv"},
        ),
        202,
    )
    answer = client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=admin)
    assert answer.status_code == 409
    assert elevation(app, made["id"]).status == "pending"
    (grant,) = grants(app, ann)
    assert grant.expires_at is None


def test_idn_14_a_grant_that_ran_out_at_its_source_is_left_alone(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    long_ago = datetime(2026, 1, 1, tzinfo=UTC)
    ann = account(app, roles=[(ROLE, "*", long_ago)])
    answer = ask(client, staff, ann)
    assert answer.status_code == 409
    assert "still on record" in answer.json()["message"]
    assert grants(app, ann)[0].expires_at == long_ago


def test_idn_14_the_same_request_twice_is_refused(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    ann = account(app)
    asked(client, staff, ann)
    assert ask(client, staff, ann, role=ROLE.upper()).status_code == 409
    asked(client, staff, ann, scope="prod")


def test_idn_14_a_disabled_account_gets_nothing(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    assert ask(client, staff, account(app, "off@corp.example", enabled=False)).status_code == 409
    ann = account(app)
    made = asked(client, staff, ann)
    change(app, IdentityRecord, ann, enabled=False)
    assert client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=admin).status_code == 409
    assert grants(app) == []


@pytest.mark.parametrize("verb", ["approve", "reject"])
@pytest.mark.parametrize("status", ["active", "rejected", "revoked", "expired"])
def test_idn_14_only_a_waiting_request_can_be_decided(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers, verb: str, status: str
) -> None:
    made = asked(client, staff, account(app))
    ends = datetime.now(UTC) + timedelta(hours=1)
    change(app, ElevationRecord, made["id"], status=status, expires_at=ends)
    answer = client.post(f"{ELEVATIONS}/{made['id']}/{verb}", headers=admin, json={"reason": "No"})
    assert answer.status_code == 409
    assert status in answer.json()["message"]
    assert grants(app) == []


def test_idn_14_ending_early_takes_the_role_away(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    ann = account(app, roles=[("Reader", "", None)])
    made = granted(client, staff, admin, ann)
    url = f"{ELEVATIONS}/{made['id']}/revoke"
    done = ok(client.post(url, headers=admin, json={"reason": "Finished early"}))

    assert (done["status"], done["decision_reason"]) == ("revoked", "Finished early")
    assert done["ended_at"] is not None
    assert [g.role for g in grants(app, ann)] == ["Reader"]
    (entry,) = audited(app, "elevation.revoked")
    assert entry.after is not None
    assert (entry.after["reason"], entry.after["role_removed"]) == ("Finished early", True)
    assert client.post(url, headers=admin, json={"reason": "Again"}).status_code == 409


def test_idn_14_what_is_past_its_end_is_never_shown_as_active(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    ann = account(app)
    made = granted(client, staff, admin, ann)
    change(app, ElevationRecord, made["id"], expires_at=datetime.now(UTC))
    page = listed(client, staff)  # the expirer has not run
    assert page["items"][0]["status"] == "expired"
    assert page["by_status"] == {"expired": 1}
    assert listed(client, staff, status="active")["items"] == []
    assert listed(client, staff, status="active")["total"] == 0
    assert listed(client, staff, status="expired")["total"] == 1
    revoke = client.post(
        f"{ELEVATIONS}/{made['id']}/revoke", headers=admin, json={"reason": "Late"}
    )
    assert revoke.status_code == 409

    asked(client, staff, ann)  # and it does not stand in the way of the next one
    assert grants(app) == []
    (entry,) = audited(app, "elevation.expired")
    assert (entry.actor_id, entry.actor_role) == (None, "system")  # not whoever asked just now


def test_idn_14_pages_and_numbers(client: TestClient, app: FastAPI, staff: Headers) -> None:
    ann = account(app)
    ids = [asked(client, staff, ann, scope=f"s{n}")["id"] for n in range(5)]
    first, last = (listed(client, staff, page=p, page_size=3) for p in (1, 2))
    assert [i["id"] for i in (*first["items"], *last["items"])] == ids[::-1]
    assert (first["total"], first["by_status"]) == (5, {"pending": 5})
    assert listed(client, staff, page=10**15)["items"] == []
    assert client.get(ELEVATIONS, headers=staff, params={"status": "x"}).status_code == 422


@pytest.mark.parametrize(
    "wrong",
    [
        {"duration_minutes": 14}, {"duration_minutes": 1441}, {"role": "  "}, {"role": "a\u202eb"},
        {"scope": "\x00"}, {"reason": " \n "}, {"reason": "x" * 501}, {"role": "r" * 256},
    ],
)  # fmt: skip
def test_idn_14_nonsense_is_refused(
    client: TestClient, app: FastAPI, staff: Headers, wrong: dict[str, Any]
) -> None:
    assert ask(client, staff, account(app), **wrong).status_code == 422


def test_idn_14_text_is_stored_as_it_is(client: TestClient, app: FastAPI, staff: Headers) -> None:
    nasty = "'; DROP TABLE elevations;-- <script>alert(1)</script>"
    made = asked(client, staff, account(app), reason=nasty, role="=cmd|' /C calc'!A0")
    assert made["reason"] == nasty
    assert listed(client, staff)["total"] == 1


def test_idn_14_nothing_there(client: TestClient, app: FastAPI, admin: Headers) -> None:
    assert ask(client, admin, "nobody").status_code == 404
    for verb in ("approve", "reject", "revoke"):
        answer = client.post(f"{ELEVATIONS}/nope/{verb}", headers=admin, json={"reason": "x"})
        assert answer.status_code == 404


def test_idn_14_another_organization_sees_and_changes_nothing(
    client: TestClient, app: FastAPI
) -> None:
    admin, a, b = two_organizations(client, app)
    ann = account(app, organization=a["X-Organization"])
    assert ask(client, b, ann).status_code == 404
    made = asked(client, a, ann)
    boss_b = sign_in(client, app, Role.ENTERPRISE, b["X-Organization"], email="boss@b.test")
    for headers in (b, boss_b):
        assert listed(client, headers)["total"] == 0
        assert listed(client, headers)["by_status"] == {}
        for verb in ("approve", "reject", "revoke"):
            url = f"{ELEVATIONS}/{made['id']}/{verb}"
            assert client.post(url, headers=headers, json={"reason": "x"}).status_code == 404
    forged = {**boss_b, "X-Organization": a["X-Organization"]}
    assert client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=forged).status_code == 404
    assert elevation(app, made["id"]).status == "pending"
    boss_a = sign_in(client, app, Role.ENTERPRISE, a["X-Organization"], email="boss@a.test")
    done = ok(client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=boss_a))
    assert done["decided_by"] == "boss@a.test"
    assert done["requested_by"] == "Platform team"  # who works for the platform is not told
    assert audited(app, "elevation.approved")[0].organization_id == a["X-Organization"]


def test_idn_14_staff_must_name_the_organization_to_ask(client: TestClient, app: FastAPI) -> None:
    admin, a, _ = two_organizations(client, app)
    ann = account(app, organization=a["X-Organization"])
    assert ask(client, admin, ann).status_code == 422
    made = asked(client, a, ann)
    other = sign_in(client, app, Role.ADMIN, email="other@example.com")
    ok(client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=other))  # the request says which


@pytest.mark.parametrize(
    ("method", "path", "refused"),
    [
        ("GET", "", {"customer"}),
        ("POST", "", {"viewer", "auditor", "customer"}),
        ("POST", "/x/approve", {"analyst", "viewer", "auditor", "customer"}),
        ("POST", "/x/reject", {"analyst", "viewer", "auditor", "customer"}),
        ("POST", "/x/revoke", {"analyst", "viewer", "auditor", "customer"}),
    ],
)
def test_idn_14_who_may_do_what(
    client: TestClient, app: FastAPI, method: str, path: str, refused: set[str]
) -> None:
    body = {
        "identity_id": "x", "role": "r", "reason": "y", "duration_minutes": 60,
    } if not path else {"reason": "y"}  # fmt: skip
    found = refused_for(client, app, DEFAULT, method, f"{ELEVATIONS}{path}", body)
    assert found == {*refused, "nobody"}


def test_idn_14_can_decide_is_only_for_those_who_may(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    made = asked(client, staff, account(app))
    viewer = sign_in(client, app, Role.VIEWER)
    other_analyst = sign_in(client, app, email="second@example.com")
    for headers, may in ((admin, True), (staff, False), (viewer, False), (other_analyst, False)):
        assert listed(client, headers)["items"][0]["can_decide"] is may
    ok(client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=admin))
    assert listed(client, admin)["items"][0]["can_decide"] is False


@pytest.mark.parametrize(
    ("role", "scope"), [(ROLE, ""), (ROLE.lower(), "*"), (ROLE.upper(), ""), (ROLE, "*")]
)
def test_idn_14_the_same_role_written_another_way_stops_the_approval_too(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers, role: str, scope: str
) -> None:
    """Only the exact same words would run into the table's own rule."""
    ann = account(app)
    made = asked(client, staff, ann)
    content = f"source,external_id,role,scope\nentra,ann@corp.example,{role},{scope}\n"
    ok(upload(client, staff, "roles", content), 202)
    before = [(g.id, g.expires_at, g.updated_at) for g in grants(app, ann)]

    answer = client.post(f"{ELEVATIONS}/{made['id']}/approve", headers=admin)
    assert answer.status_code == 409
    assert "holds this role already" in answer.json()["message"]
    assert [(g.id, g.expires_at, g.updated_at) for g in grants(app, ann)] == before
    assert elevation(app, made["id"]).status == "pending"


def _refused_for_oneself(client: TestClient, app: FastAPI, admin: Headers, made: str) -> None:
    """The button and the route agree, and somebody else can still approve it."""
    shown = {i["id"]: i for i in listed(client, admin)["items"]}
    assert shown[made]["can_decide"] is False
    answer = client.post(f"{ELEVATIONS}/{made}/approve", headers=admin)
    assert (answer.status_code, answer.json()["code"]) == (403, "own_access")
    assert "somebody else has to approve it" in answer.json()["message"]
    assert elevation(app, made).status == "pending"
    other = sign_in(client, app, Role.ADMIN, email="other@elsewhere.test")
    assert {i["id"]: i for i in listed(client, other)["items"]}[made]["can_decide"] is True
    ok(client.post(f"{ELEVATIONS}/{made}/approve", headers=other))


@pytest.mark.parametrize(
    ("login", "attributes"),
    [
        ("Admin@Example.com", {}),
        ("EXAMPLE\\admin", {}),
        ("a.boss", {"mail": "ADMIN@example.com"}),
        ("a.boss", {"userPrincipalName": "admin@example.com"}),
        ("a.boss", {"sAMAccountName": "admin"}),
    ],
)
def test_idn_14_nobody_approves_access_for_their_own_account(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers, login: str,
    attributes: dict[str, Any],
) -> None:  # fmt: skip
    mine = account(app, login)
    change(app, IdentityRecord, mine, raw_attributes=attributes)
    _refused_for_oneself(client, app, admin, asked(client, staff, mine)["id"])


def _link(app: FastAPI, one: str, other: str, decision: str) -> None:
    with session_scope(app.state.session_factory) as session:
        CorrelationDecisionRepository(session).save(
            [(one, other)], decision, organization_id=DEFAULT, user_id=None
        )


def test_idn_14_nobody_approves_access_for_an_account_linked_to_theirs(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    """admin@example.com, the same person in another directory by a shared address, and an account
    an analyst linked to that one: three steps away, and still their own."""
    mine = account(app, "admin@example.com")
    shared = account(app, "aboss")
    change(app, IdentityRecord, mine, raw_attributes={"mail": "a.boss@example.com"})
    change(app, IdentityRecord, shared, source="ad", raw_attributes={"mail": "A.Boss@example.com"})
    far = account(app, "x-7731")
    change(app, IdentityRecord, far, source="aws")
    _link(app, shared, far, "linked")
    _refused_for_oneself(client, app, admin, asked(client, staff, far)["id"])


def test_idn_14_an_account_said_to_be_somebody_elses_does_not_count(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    mine, other = account(app, "admin@example.com"), account(app, "x-7731")
    stranger = account(app, "admin@partner.example")  # another domain is another person
    change(app, IdentityRecord, mine, raw_attributes={"mail": "team@example.com"})
    change(app, IdentityRecord, other, source="aws", raw_attributes={"mail": "team@example.com"})
    _link(app, mine, other, "unlinked")
    for identity in (other, stranger):
        made = asked(client, staff, identity)["id"]
        assert listed(client, admin)["items"][0]["can_decide"] is True
        ok(client.post(f"{ELEVATIONS}/{made}/approve", headers=admin))


def test_idn_14_a_request_nobody_decided_for_a_week_has_to_be_made_again(
    client: TestClient, app: FastAPI, staff: Headers, admin: Headers
) -> None:
    ann = account(app)
    made = asked(client, staff, ann)["id"]
    week = datetime.now(UTC) - timedelta(days=7)
    change(app, ElevationRecord, made, requested_at=week + timedelta(minutes=2))
    assert listed(client, admin)["items"][0]["can_decide"] is True

    change(app, ElevationRecord, made, requested_at=week)
    (shown,) = listed(client, admin)["items"]
    assert (shown["status"], shown["can_decide"]) == ("pending", False)
    assert "7 days" in shown["decision_reason"]
    assert "ask again" in shown["decision_reason"].lower()
    answer = client.post(f"{ELEVATIONS}/{made}/approve", headers=admin)
    assert answer.status_code == 409
    assert "ask again" in answer.json()["message"].lower()
    assert grants(app) == []

    again = asked(client, staff, ann)["id"]  # the old one does not stand in the way
    ok(client.post(f"{ELEVATIONS}/{again}/approve", headers=admin))
    done = client.post(f"{ELEVATIONS}/{made}/reject", headers=admin, json={"reason": "Too old"})
    assert ok(done)["decision_reason"] == "Too old"  # it can still be cleared away
