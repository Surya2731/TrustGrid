"""TEL-05: rules that need days of history still have it when other events fill the limit."""

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from helpers import make_app
from incident_helpers import NOW, detect, event, store
from trustgrid.db.models import AlertRecord, OrganizationRecord
from trustgrid.db.session import session_scope
from trustgrid.detect.service import run_rules
from trustgrid.incidents.detection import rules_in_force
from trustgrid.schemas.event import ActorType, Event, Outcome, SourceType, Surface

LIMIT = 1000
ESXI = {"source_type": SourceType.HYPERVISOR, "surface": Surface.HYPERVISOR, "source_id": "vc"}


def hypervisor(days: float, ip: str, action: str = "login", **more: Any) -> Event:
    when = NOW - timedelta(days=days)
    return event(when, "root", action, **{**ESXI, "device_id": "esx-1", "src_ip": ip, **more})


def usual_and_new() -> list[Event]:
    """Ten days from one address, then another one five minutes ago: DR-019."""
    return [
        *(hypervisor(d, "10.0.0.5") for d in range(10, 0, -1)),
        hypervisor(0.003, "203.0.113.9"),
    ]


def noise(n: int, action: str = "get", days: float = 10, **more: Any) -> list[Event]:
    kind = {"source_type": SourceType.PROXY, "surface": Surface.NETWORK, "source_id": "px", **more}
    step = timedelta(days=days) / n
    return [event(NOW - step * (i + 1), f"u{i % 50}", action, **kind) for i in range(n)]


def found(app: Any, days: float = 0.01) -> tuple[list[tuple[str, int]], bool]:
    counts = detect(app, days=days)
    with session_scope(app.state.session_factory) as session:
        rows = session.scalars(select(AlertRecord).order_by(AlertRecord.rule_id))
        return [(a.rule_id, a.event_count) for a in rows], counts.truncated


def test_tel_05_noise_that_no_rule_needs_does_not_silence_a_rule() -> None:
    quiet, busy = make_app(detect_max_events=LIMIT), make_app(detect_max_events=LIMIT)
    store(quiet, usual_and_new())
    store(busy, [*usual_and_new(), *noise(4000)])

    assert found(quiet) == ([("DR-019", 1)], False)
    assert found(busy) == ([("DR-019", 1)], False)  # and nothing a rule needed was left out


def test_tel_05_a_frequent_action_does_not_take_the_room_of_a_rare_one() -> None:
    """Sign-ins to the identity provider are read for 14 days as well, and there are too many."""
    app = make_app(detect_max_events=LIMIT)
    store(app, [*usual_and_new(), *noise(4000, "login", source_type=SourceType.IDP,
                                          surface=Surface.IDENTITY, source_id="okta")])  # fmt: skip

    alerts, truncated = found(app)

    assert ("DR-019", 1) in alerts
    assert truncated  # some of them were left out, and DR-006 needs them


def test_tel_05_how_long_a_host_was_watched_is_known_without_reading_all_of_it() -> None:
    """DR-020 asks when the host was seen first, in events that no rule reads."""
    out = {"destination_ip": "203.0.113.50"}
    app = make_app(detect_max_events=LIMIT)
    seen = noise(4000, "heartbeat", **{**ESXI, "device_id": "esx-1"})
    store(app, [*seen, hypervisor(0.003, "10.0.0.5", "network_connection", attributes=out)])

    assert found(app) == ([("DR-020", 1)], False)


def test_tel_05_a_host_that_is_new_itself_is_still_not_judged() -> None:
    out = {"destination_ip": "203.0.113.50"}
    app = make_app(detect_max_events=LIMIT)
    seen = noise(4000, "heartbeat", 1, **{**ESXI, "device_id": "esx-1"})
    store(app, [*seen, hypervisor(0.003, "10.0.0.5", "network_connection", attributes=out)])

    assert found(app)[0] == []


def test_tel_05_history_that_was_cut_makes_nothing_look_new() -> None:
    """The usual address was last used eight days ago, behind what was left out."""
    app = make_app(detect_max_events=LIMIT)
    old = [hypervisor(d, "203.0.113.9") for d in (13, 12, 11, 8)]
    many = noise(5000, "login", 7, **{**ESXI, "device_id": "esx-1", "src_ip": "10.0.0.5"})
    store(app, [*old, *many, hypervisor(0.003, "203.0.113.9")])

    alerts, truncated = found(app)

    assert truncated
    assert ("DR-019", 1) not in alerts


def test_tel_05_an_alert_is_the_same_whether_the_estate_is_busy_or_not() -> None:
    fails = [
        event(NOW - timedelta(minutes=9, seconds=-9 * n), "ann", "login", outcome=Outcome.FAILURE)
        for n in range(40)
    ]
    reads = [
        event(
            NOW - timedelta(hours=h, minutes=5), "crm-sync", "crm_records_read",
            kind=ActorType.MACHINE, source_type=SourceType.SAAS_AUDIT, surface=Surface.SAAS,
            source_id="crm", attributes={"records": 90_000 if h == 0 else 2000},
        )
        for h in range(60)
    ]  # fmt: skip
    quiet, busy = make_app(detect_max_events=LIMIT), make_app(detect_max_events=LIMIT)
    store(quiet, [*fails, *reads])
    store(busy, [*fails, *reads, *noise(4000)])

    first, again = found(quiet), found(busy)

    assert {rule for rule, _ in first[0]} >= {"DR-005", "DR-007"}
    assert first == again
    assert found(busy) == again  # a second look changes nothing


@pytest.mark.parametrize("rule_id", ["DR-019", "DR-005B", "DR-030"])
def test_tel_05_the_look_at_one_rule_reads_what_that_rule_needs(rule_id: str) -> None:
    app = make_app(detect_max_events=LIMIT)
    store(app, [*usual_and_new(), *noise(4000)])
    with session_scope(app.state.session_factory) as session:
        rules = [r for r in rules_in_force(session, app.state.rule_store) if r[0].id == rule_id]
        result = run_rules(session, rules, NOW - timedelta(days=1), NOW, LIMIT)

    assert len(result.alerts) == (rule_id == "DR-019")
    assert not result.truncated


def test_tel_05_two_organizations_do_not_share_what_they_have_seen() -> None:
    app = make_app(detect_max_events=LIMIT)
    out = {"destination_ip": "203.0.113.50"}
    with session_scope(app.state.session_factory) as session:
        session.add(
            OrganizationRecord(id="org-b", name="B", active=True, created_at=NOW, updated_at=NOW)
        )
    store(app, noise(4000, "heartbeat", **{**ESXI, "device_id": "esx-1"}))
    store(app, [hypervisor(0.003, "10.0.0.5", "network_connection", attributes=out)], "org-b")
    with session_scope(app.state.session_factory) as session:
        rules = [r for r in rules_in_force(session, app.state.rule_store) if r[0].id == "DR-020"]
        assert run_rules(session, rules, NOW - timedelta(days=1), NOW, LIMIT).alerts == []


def test_tel_05_no_more_than_the_limit_is_ever_read() -> None:
    app = make_app(detect_max_events=LIMIT)
    store(app, [*noise(3000, "login", source_type=SourceType.IDP), *noise(3000, "download")])
    with session_scope(app.state.session_factory) as session:
        rules = rules_in_force(session, app.state.rule_store)
        result = run_rules(session, rules, NOW - timedelta(days=2), NOW, LIMIT)

    assert result.truncated
    assert LIMIT * 0.9 <= result.scanned <= LIMIT
