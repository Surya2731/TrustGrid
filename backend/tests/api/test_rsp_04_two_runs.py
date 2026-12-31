"""RSP-04: several runs count on the same state; whoever is undone last puts it back."""

from collections.abc import Iterator
from itertools import permutations
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from helpers import make_app
from incident_helpers import API, sign_in
from live_helpers import World as RealWorld
from live_helpers import ada_events, starter, to_the_end
from response_helpers import (
    Odd,
    act,
    activity,
    ask,
    incident,
    playbook,
    run,
    set_state,
    state,
    statuses,
    targets,
    use,
    write,
)
from trustgrid.response.adapters import ActionError
from trustgrid.schemas.user import Role

DISABLE = "\n  - {action: disable_account, target: '${incident.actor}'}"
BLOCK = "\n  - {action: block_address, target: '${incident.addresses}'}"
World = tuple[Any, TestClient, dict[str, str]]


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    write(tmp_path / "playbooks", playbook(DISABLE))
    write(tmp_path / "playbooks", playbook(DISABLE + BLOCK, id="T-2"), "second.yaml")
    app = make_app(action_mode="approval", playbooks_dir=tmp_path / "playbooks")
    with TestClient(app, raise_server_exceptions=False) as client:
        targets(app, ("account", "svc-sync"), ("address", "203.0.113.9"))
        yield app, client, sign_in(client, app, Role.ADMIN)


def done(world: World, case: str, playbook_id: str = "T-1") -> dict[str, Any]:
    _app, client, admin = world
    return act(client, admin, ask(client, admin, case, playbook_id)["id"], "approve")


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_rsp_04_whoever_is_undone_last_puts_it_back(world: World, order: tuple[int, ...]) -> None:
    app, client, admin = world
    case = incident(app)
    runs = [done(world, case) for _ in range(3)]
    assert [statuses(r) for r in runs] == [["done"], ["no_change"], ["no_change"]]
    assert all(r["can_roll_back"] for r in runs)
    for n, which in enumerate(order):
        assert state(app, "account", "svc-sync")["enabled"] is False
        act(client, admin, runs[which]["id"], "rollback")
        if n < 2:
            assert state(app, "account", "svc-sync")["enabled"] is False
    assert state(app, "account", "svc-sync")["enabled"] is True
    ended = [run(client, admin, r["id"]) for r in runs]
    assert [r["status"] for r in ended] == ["rolled_back"] * 3
    assert [r["can_roll_back"] for r in ended] == [False] * 3
    assert [r["actions"][0]["rollback"] for r in ended] == ["done"] * 3


def test_rsp_04_it_says_what_became_of_a_state_that_two_count_on(world: World) -> None:
    app, client, admin = world
    case = incident(app)
    first, second = done(world, case), done(world, case)
    left = act(client, admin, first["id"], "rollback")
    assert (left["status"], left["can_roll_back"]) == ("done", True)
    assert left["actions"][0]["rollback_reason"] == (
        "RUN-0002 relies on it as well, so it was left as it is. It is put back when that run is "
        "undone too"
    )
    assert not [name for name in left["actions"][0]["after"] if name.startswith("_")]
    given_up = act(client, admin, second["id"], "rollback")["actions"][0]
    assert "RUN-0001 changed it" in given_up["rollback_reason"]
    story = activity(client, admin, case)
    assert any(text.startswith("RUN-0001 Test undone: 1 step") for text in story)
    found = client.get(f"{API}/audit", params={"action": "playbook.run_rolled_back"},
                       headers=admin).json()["items"]  # fmt: skip
    assert len(found) == 3  # asked for, asked for, and put back


def test_rsp_04_giving_it_up_first_leaves_it_to_the_run_that_did_it(world: World) -> None:
    app, client, admin = world
    case = incident(app)
    first, second = done(world, case), done(world, case)
    given_up = act(client, admin, second["id"], "rollback")
    assert given_up["status"] == "rolled_back"
    assert state(app, "account", "svc-sync")["enabled"] is False
    assert run(client, admin, first["id"])["status"] == "done"  # nobody asked for that
    act(client, admin, second["id"], "rollback", 409)


def test_rsp_04_a_run_undone_in_part_no_longer_counts_on_it(world: World) -> None:
    app, client, admin = world
    case = incident(app)
    first, second = done(world, case), done(world, case, "T-2")
    assert statuses(second) == ["no_change", "done"]

    class Busy(Odd):
        def undo(self, target: Any, before: Any, after: Any) -> Any:
            raise ActionError("The firewall is busy")

    use(app, Busy("block_address", None))
    half = act(client, admin, second["id"], "rollback")
    assert [a["rollback"] for a in half["actions"]] == ["done", "failed"]
    assert (half["status"], half["can_roll_back"]) == ("done", True)
    assert act(client, admin, first["id"], "rollback")["status"] == "rolled_back"
    assert state(app, "account", "svc-sync")["enabled"] is True
    use(app)
    assert act(client, admin, second["id"], "rollback")["status"] == "rolled_back"


def test_rsp_04_what_a_person_did_is_still_not_undone(world: World) -> None:
    """Nobody's run disabled it: there is nothing to give up and nothing to put back."""
    app, client, admin = world
    set_state(app, "account", "svc-sync", {"enabled": False})
    found = done(world, incident(app))
    assert (statuses(found), found["can_roll_back"]) == (["no_change"], False)


def test_rsp_04_what_changed_meanwhile_is_not_put_back_later(world: World) -> None:
    app, client, admin = world
    case = incident(app)
    first, second = done(world, case), done(world, case)
    act(client, admin, first["id"], "rollback")
    set_state(app, "account", "svc-sync", {"enabled": True, "sessions": 9})  # by hand
    assert act(client, admin, second["id"], "rollback")["status"] == "rolled_back"
    kept = run(client, admin, first["id"])
    assert "Something else has changed it" in kept["actions"][0]["rollback_reason"]
    assert state(app, "account", "svc-sync")["sessions"] == 9


# Real systems -----------------------------------------------------------------------------------
@pytest.fixture
def real() -> RealWorld:
    return RealWorld()


@pytest.fixture
def make(tmp_path: Path, real: RealWorld) -> Iterator[Any]:
    yield from starter(tmp_path, real)


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_rsp_04_the_same_on_a_real_system(
    make: Any, real: RealWorld, order: tuple[int, ...]
) -> None:
    user = real.user()
    app, client, admin = make("entra")
    case = incident(app, ada_events())
    runs = [to_the_end(client, admin, case) for _ in range(3)]
    assert [statuses(r) for r in runs] == [["done"], ["no_change"], ["no_change"]]
    assert all(r["can_roll_back"] for r in runs)
    for which in order:
        assert user["accountEnabled"] is False
        act(client, admin, runs[which]["id"], "rollback")
    assert user["accountEnabled"] is True
    ended = [run(client, admin, r["id"]) for r in runs]
    assert [r["status"] for r in ended] == ["rolled_back"] * 3
    assert len(real.changes) == 2  # one off, one on


def test_rsp_04_an_account_that_an_administrator_disabled_is_not_ours(
    make: Any, real: RealWorld
) -> None:
    real.user(accountEnabled=False)
    app, client, admin = make("entra")
    found = to_the_end(client, admin, incident(app, ada_events()))
    assert (statuses(found), found["can_roll_back"]) == (["no_change"], False)
