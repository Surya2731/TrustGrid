"""TEL-05: every rule that ships loads, and fires on the pattern it is written for and not on
ordinary activity."""

from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path

import pytest

from trustgrid.detect.engine import DetectEvent, evaluate
from trustgrid.detect.store import RuleStore

BUILTIN = Path(__file__).parent.parent.parent / "src" / "trustgrid" / "detect" / "builtin"
T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


@cache
def rules() -> dict:  # type: ignore[type-arg]
    entries, problems = RuleStore(BUILTIN).current()
    assert problems == []
    return {e.rule.id: e.rule for e in entries}


def ev(n: int, s: float = 0, **fields: object) -> DetectEvent:
    base: dict[str, object] = {
        "id": f"e{n:05d}",
        "ts": T0 + timedelta(seconds=s),
        "source_type": "idp",
        "source_id": "x",
        "surface": "identity",
        "actor_id": "u1",
        "actor_name": "ana@example.test",
        "actor_type": "human",
        "action": "login",
        "outcome": "success",
    }
    return DetectEvent(**{**base, **fields})  # type: ignore[arg-type]


def fires(rule_id: str, events: list[DetectEvent]) -> int:
    return len(evaluate(rules()[rule_id], events))


def test_tel_05_the_shipped_rules_all_load_and_are_named_in_the_detection_list() -> None:
    found = rules()

    assert sorted(found) == [
        "DR-001", "DR-002", "DR-003", "DR-003B", "DR-004", "DR-005", "DR-005B",
        "DR-006", "DR-007", "DR-007B", "DR-008", "DR-009", "DR-010", "DR-010B",
        "DR-011", "DR-012", "DR-013", "DR-013B", "DR-014", "DR-014B", "DR-015", "DR-015B",
        "DR-016", "DR-016B", "DR-017", "DR-018", "DR-019", "DR-020", "DR-021",
        "DR-022", "DR-022B", "DR-023", "DR-024", "DR-025", "DR-026", "DR-026B", "DR-027",
        "DR-027B", "DR-027C", "DR-027D", "DR-028", "DR-030", "DR-031", "DR-031B", "DR-031C",
    ]  # fmt: skip
    for rule in found.values():
        assert rule.detection_id.startswith("DR-")
        assert rule.technique
        assert rule.tactic
        assert rule.sources
        assert rule.description
        assert rule.enabled


def test_tel_05_impossible_travel() -> None:
    home = ev(1, 0, country="US")
    away = ev(2, 1500, country="NG")
    later = ev(3, 3 * 3600, country="NG")

    assert fires("DR-001", [home, away]) == 1
    assert fires("DR-001", [home, later]) == 0  # three hours is enough time
    assert fires("DR-001", [home, ev(4, 600, country="US")]) == 0
    assert fires("DR-001", [home, ev(5, 600, country="NG", outcome="failure")]) == 0


def test_tel_05_mfa_fatigue() -> None:
    pushes = [
        ev(n, n * 20, action="user_mfa_okta_verify_deny_push", outcome="failure") for n in range(4)
    ]

    assert fires("DR-002", [*pushes, ev(9, 200)]) == 1
    assert fires("DR-002", [*pushes[:2], ev(9, 200)]) == 0
    assert fires("DR-002", [ev(9, 0), *pushes]) == 0  # the approval has to come after


def test_tel_05_a_session_seen_from_two_addresses() -> None:
    a = ev(1, 0, session_id="s1", src_ip="203.0.113.1")
    b = ev(2, 3600, session_id="s1", src_ip="198.51.100.9")

    assert fires("DR-003B", [a, b]) == 1
    assert fires("DR-003B", [a, ev(3, 60, session_id="s1", src_ip="203.0.113.1")]) == 0
    assert fires("DR-003B", [a, ev(4, 60, session_id="s2", src_ip="198.51.100.9")]) == 0
    assert fires("DR-003", [a, b]) == 0  # a laptop taken home: high needs a device or a country


def test_tel_05_brute_force_and_spraying() -> None:
    one = [ev(n, n * 10, outcome="failure") for n in range(10)]
    spray = [
        ev(n, n * 20, outcome="failure", actor_id=f"u{n}", src_ip="203.0.113.7") for n in range(8)
    ]

    assert fires("DR-007", one) == 1
    assert fires("DR-007", one[:9]) == 0
    assert fires("DR-007B", spray) == 1
    assert fires("DR-007B", spray[:7]) == 0
    assert fires("DR-007B", one) == 0  # ten failures, but one account


@pytest.mark.parametrize(
    "action",
    ["attach_role_policy", "put_user_policy", "create_policy_version", "add_user_to_group"],
)
def test_tel_05_privilege_escalation(action: str) -> None:
    assert fires("DR-009", [ev(1, action=action, source_type="cloud_audit")]) == 1
    assert fires("DR-009", [ev(2, action=action, outcome="failure")]) == 0  # it was refused
    assert fires("DR-009", [ev(3, action="get_object")]) == 0


def test_tel_05_machine_identity_signing_in() -> None:
    assert fires("DR-011", [ev(1, actor_type="machine")]) == 1
    assert fires("DR-011", [ev(2, actor_type="human")]) == 0
    assert fires("DR-011", [ev(3, actor_type="unknown")]) == 0  # not known to be a machine


def test_tel_05_defenses_and_logs() -> None:
    assert fires("DR-016", [ev(1, action="stop_logging")]) == 1
    assert fires("DR-016", [ev(2, action="delete_trail", outcome="failure")]) == 0
    assert fires("DR-017", [ev(3, action="delete_log_group")]) == 1
    assert fires("DR-017", [ev(4, action="create_log_group")]) == 0


def test_tel_05_many_devices_in_an_hour() -> None:
    many = [ev(n, n * 300, device_id=f"d{n}") for n in range(5)]

    assert fires("DR-028", many) == 1
    assert fires("DR-028", many[:4]) == 0
    assert fires("DR-028", [ev(n, n * 300, device_id="d1") for n in range(9)]) == 0
    assert fires("DR-028", [ev(n, n * 300, device_id=None) for n in range(9)]) == 0  # no device


def test_tel_05_bulk_download_against_the_identitys_own_history() -> None:
    history = [
        ev(h * 10 + i, -(h + 1) * 3600 + i * 900, action="get_object", source_type="cloud_audit")
        for h in range(72)
        for i in range(3)
    ]
    spike = [ev(9000 + i, i * 20, action="get_object") for i in range(150)]

    assert fires("DR-013", history + spike) == 1
    assert fires("DR-013", history) == 0
    assert fires("DR-013", spike) == 0  # no history to compare with
