"""IDN-14 and RSP-08: people and the expirer at the same moment, on a real file with threads."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from access_helpers import (
    ELEVATIONS,
    ROLE,
    SOON,
    account,
    asked,
    audited,
    complete,
    elevation,
    granted,
    grants,
    perform,
    simulated,
    start,
    together,
    verification,
    verified,
)
from exposure_helpers import Headers, ok, upload
from helpers import make_app
from incident_helpers import sign_in
from trustgrid.elevation.expirer import expire_elevations
from trustgrid.schemas.user import Role

AT_ONCE = 6
World = tuple[FastAPI, TestClient, Headers, Headers]


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    app = make_app(db_url=f"sqlite:///{tmp_path}/race.db", action_mode="approval")
    with TestClient(app, raise_server_exceptions=False) as client:
        yield app, client, sign_in(client, app), sign_in(client, app, Role.ADMIN)
    app.state.engine.dispose()


def test_idn_14_an_error_in_one_of_the_threads_fails_the_test() -> None:
    def fail() -> None:
        raise RuntimeError("no")

    with pytest.raises(RuntimeError, match="no"):
        together([fail, lambda: None])


def test_idn_14_two_approvals_at_once_give_the_role_once(world: World) -> None:
    app, client, staff, admin = world
    ann = account(app)
    for n in range(5):
        made = asked(client, staff, ann, scope=f"s{n}")
        url = f"{ELEVATIONS}/{made['id']}/approve"
        answers = together([lambda url=url: client.post(url, headers=admin)] * AT_ONCE)
        assert sorted(a.status_code for a in answers) == [200] + [409] * (AT_ONCE - 1)
        assert len(grants(app, ann)) == n + 1
    assert len(audited(app, "elevation.approved")) == 5


def test_idn_14_approve_against_reject_has_one_winner(world: World) -> None:
    app, client, staff, admin = world
    ann = account(app)
    for n in range(8):
        made = asked(client, staff, ann, scope=f"s{n}")
        url = f"{ELEVATIONS}/{made['id']}"
        yes, no = together(
            [
                lambda url=url: client.post(f"{url}/approve", headers=admin),
                lambda url=url: client.post(f"{url}/reject", headers=admin, json={"reason": "No"}),
            ]
        )
        assert sorted((yes.status_code, no.status_code)) == [200, 409]
        given = [g for g in grants(app, ann) if g.scope == f"s{n}"]
        end = elevation(app, made["id"])
        assert end.status == ("active" if yes.status_code == 200 else "rejected")
        assert len(given) == (1 if yes.status_code == 200 else 0)
        assert (end.grant_id is not None) == bool(given)


def test_idn_14_two_expirers_and_somebody_ending_it_at_once(world: World) -> None:
    app, client, staff, admin = world
    ann = account(app)
    ids = [granted(client, staff, admin, ann, scope=f"s{n}")["id"] for n in range(4)]

    def expire() -> int:
        with app.state.session_factory() as session:
            return expire_elevations(session, datetime.now(UTC) + SOON)

    def end() -> Any:
        url = f"{ELEVATIONS}/{ids[0]}/revoke"
        return client.post(url, headers=admin, json={"reason": "Done"}).status_code

    *ended, status = together([expire, expire, expire, end])
    assert status in (200, 409)
    assert sum(ended) + (status == 200) == 4  # each one ended once, by somebody
    assert grants(app) == []
    entries = audited(app, "elevation.expired") + audited(app, "elevation.revoked")
    assert sorted(str(e.target_id) for e in entries) == sorted(ids)


def test_idn_14_two_identical_requests_at_once_make_one(world: World) -> None:
    app, client, staff, _ = world
    ann = account(app)
    body = {"identity_id": ann, "role": ROLE, "reason": "x", "duration_minutes": 60}
    answers = together([lambda: client.post(ELEVATIONS, headers=staff, json=body)] * AT_ONCE)
    assert sorted(a.status_code for a in answers) == [201] + [409] * (AT_ONCE - 1)


def test_idn_14_a_role_import_at_the_same_moment_as_the_approval(world: World) -> None:
    app, client, staff, admin = world
    ann = account(app)
    for n in range(5):
        made = asked(client, staff, ann, scope=f"s{n}")
        content = f"source,external_id,role,scope\nentra,ann@corp.example,{ROLE},s{n}\n"
        yes, imported = together(
            [
                lambda i=made["id"]: client.post(f"{ELEVATIONS}/{i}/approve", headers=admin),
                lambda c=content: upload(client, staff, "roles", c),
            ]
        )
        assert imported.status_code == 202, imported.text
        assert yes.status_code in (200, 409)
        assert len([g for g in grants(app, ann) if g.scope == f"s{n}"]) == 1


def test_rsp_08_a_verified_reset_is_done_once_however_many_ask(world: World) -> None:
    app, client, staff, _ = world
    simulated(app)
    made = verified(client, staff)
    answers = together([lambda: perform(client, staff, made)] * AT_ONCE)
    assert sorted(a.status_code for a in answers) == [200] + [409] * (AT_ONCE - 1)
    assert len(audited(app, "verification.used")) == 1
    assert len(audited(app, "account.verified_reset")) == 1


def test_rsp_08_passed_and_failed_at_once_leave_one_result(world: World) -> None:
    app, client, staff, _ = world
    for _n in range(5):
        made = ok(start(client, staff), 201)["id"]
        answers = together(
            [
                lambda i=made: complete(client, staff, i, passed=True),
                lambda i=made: complete(client, staff, i, passed=False),
            ]
        )
        assert sorted(a.status_code for a in answers) == [200, 409]
        won = "verified" if answers[0].status_code == 200 else "failed"
        assert verification(app, made).status == won
