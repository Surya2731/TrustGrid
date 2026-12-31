"""RSP-02: the containment actions, all through one contract."""

from copy import deepcopy
from datetime import timedelta
from typing import Any

import pytest

from incident_helpers import NOW
from response_helpers import ACCOUNT, ADDRESS, GRANT, HOST, KEY, STATES
from trustgrid.core.errors import ConfigError
from trustgrid.response.adapters import (
    Adapter,
    Registry,
    Target,
    changed_fields,
    load_adapters,
)
from trustgrid.response.simulated import ADAPTERS, SimulatedAdapter

ADAPTER = load_adapters()
REFS = {
    "account": "ann@corp.example", "grant": "sync-1", "key": "AKIAEXAMPLE1", "host": "ws-1",
    "address": "203.0.113.9", "none": "analyst-queue",
}  # fmt: skip
WANTED = {
    "disable_account": ({}, {"enabled": False}),
    "enable_account": ({"enabled": False}, {"enabled": True}),
    "revoke_sessions": ({}, {"sessions": 0}),
    "reset_password": ({}, {"must_change_password": True}),
    "reset_mfa": ({}, {"mfa_enrolled": False}),
    "revoke_oauth_grants": ({}, {"active": False}),
    "rotate_key": ({}, {"version": 2, "rotated_at": "2026-12-25T12:00:00+00:00"}),
    "isolate_host": ({}, {"isolated": True}),
    "release_host": ({"isolated": True}, {"isolated": False}),
    "block_address": ({}, {"blocked": True}),
    "unblock_address": ({"blocked": True}, {"blocked": False}),
    "notify": ({}, {"sent_to": "analyst-queue"}),
}


def target(adapter: Adapter, **changes: Any) -> Target:
    kind = adapter.target_kind
    return Target(kind, REFS[kind], {**STATES.get(kind, {}), **changes})


def test_rsp_02_t01_disable_account() -> None:
    after = ADAPTER["disable_account"].apply(Target("account", "ann", dict(ACCOUNT)), NOW)
    assert after == {**ACCOUNT, "enabled": False}


def test_rsp_02_t02_revoke_oauth_grant() -> None:
    after = ADAPTER["revoke_oauth_grants"].apply(Target("grant", "sync-1", dict(GRANT)), NOW)
    assert after == {**GRANT, "active": False}


def test_rsp_02_t03_isolate_host() -> None:
    after = ADAPTER["isolate_host"].apply(Target("host", "ws-1", dict(HOST)), NOW)
    assert after == {**HOST, "isolated": True}


def test_rsp_02_t04_idempotent() -> None:
    adapter, disabled = ADAPTER["disable_account"], {**ACCOUNT, "enabled": False}
    there = Target("account", "ann", dict(disabled))
    assert adapter.apply(there, NOW) == disabled
    assert adapter.unchanged(there) == "The account was disabled already"


@pytest.mark.parametrize("action", sorted(WANTED))
def test_rsp_02_t05_adapter_contract(action: str) -> None:
    adapter = ADAPTER[action]
    changes, wanted = WANTED[action]
    before = target(adapter, **changes)
    kept = deepcopy(before.state)

    assert adapter.action == action
    assert adapter.live is False
    assert adapter.title
    assert adapter.noun
    assert adapter.refuses(before) is None
    planned = adapter.preview(before, NOW)
    assert before.state == kept  # a preview changes nothing
    after = adapter.apply(before, NOW)
    assert before.state == kept  # and an action says what is, it does not touch what it was given
    assert after == planned == {**kept, **wanted}

    again = Target(before.kind, before.ref, deepcopy(after))
    assert adapter.apply(again, NOW + timedelta(minutes=1)) == after  # twice is once
    assert adapter.unchanged(again)

    # What can be undone is, without touching what else changed; what cannot says why.
    assert adapter.reversible is (adapter.cannot_undo is None)
    if adapter.reversible:
        now = Target(before.kind, before.ref, {**after, "something_else": 1})
        assert adapter.undo(now, kept, after) == {**kept, "something_else": 1}
    else:
        assert adapter.cannot_undo


def test_rsp_02_t05_the_contract_covers_every_adapter() -> None:
    assert set(WANTED) == set(ADAPTER) == {a.action for a in ADAPTERS}


def test_rsp_02_a_key_is_rotated_again_after_an_hour() -> None:
    adapter = ADAPTER["rotate_key"]
    first = adapter.apply(Target("key", "k", dict(KEY)), NOW)
    later = adapter.apply(Target("key", "k", first), NOW + timedelta(hours=1))
    assert (first["version"], later["version"]) == (2, 3)
    odd = adapter.apply(Target("key", "k", {"version": "?", "rotated_at": "never"}), NOW)
    assert odd["version"] == 2


def test_rsp_02_what_must_not_be_done_is_refused() -> None:
    isolate, block = ADAPTER["isolate_host"], ADAPTER["block_address"]
    assert "hypervisor" in (isolate.refuses(Target("host", "h", {"role": "hypervisor"})) or "")
    assert "internal" in (block.refuses(Target("address", "10.0.0.5", dict(ADDRESS))) or "")
    assert "internal" in (block.refuses(Target("address", "::ffff:10.0.0.5", {})) or "")
    assert "not an IP" in (block.refuses(Target("address", "corp.example", {})) or "")


def test_rsp_02_t06_real_adapters_not_loaded_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGRID_ENABLE_LIVE_ACTIONS", "true")  # not even then, in this version
    found: Registry = load_adapters()
    assert found
    assert all(isinstance(a, SimulatedAdapter) and a.live is False for a in found.values())


def test_rsp_02_t06_a_real_adapter_is_refused() -> None:
    class Real:
        action, title, noun, target_kind = "disable_account", "Disable", "accounts", "account"
        live, reversible, cannot_undo = True, True, None

    class SaysItIsSimulated(Real):
        live = False

    class Live(SimulatedAdapter):
        action, title, noun, target_kind = "disable_account", "Disable", "accounts", "account"
        live = True

    for adapter in (Real(), SaysItIsSimulated(), Live()):
        with pytest.raises(ConfigError, match="not a simulated one"):
            load_adapters([adapter])  # type: ignore[list-item]
    with pytest.raises(ConfigError, match="Two adapters"):
        load_adapters([ADAPTERS[0], ADAPTERS[0]])
    assert changed_fields({"a": 1}, {"a": 1, "b": None}) == []
