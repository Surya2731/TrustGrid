"""TEL-13: hypervisors and network devices: new sources, changes at night, rare connections."""

from datetime import datetime

import pytest
from rule_helpers import T0, at, ev, fire

from trustgrid.detect.engine import DetectEvent
from trustgrid.detect.lists import ListEntry


def hv(when: datetime, action: str, who: str = "root", host: str = "esx-01", **more: object):  # type: ignore[no-untyped-def]
    return ev(when, action, who, source_type="hypervisor", device_id=host, **more)


def signed_in(when: datetime, ip: str = "10.0.0.5", who: str = "root", **more: object):  # type: ignore[no-untyped-def]
    return hv(when, "login", who, src_ip=ip, **more)


LEARNED = [signed_in(at(days=-n)) for n in range(5, 0, -1)]


# T01 -------------------------------------------------------------------------------------------
def test_tel_13_t01_a_hypervisor_sign_in_from_a_never_seen_address_fires() -> None:
    strange = signed_in(T0, "203.0.113.9")

    (alert,) = fire("DR-019", [*LEARNED, strange])

    assert (alert.entity, alert.severity, alert.tactic) == ("esx-01", "high", "initial_access")
    assert alert.all_event_ids == (strange.id,)


def test_tel_13_t01_a_new_account_from_a_known_address_fires() -> None:
    assert fire("DR-019", [*LEARNED, signed_in(T0, who="mallory")])


@pytest.mark.parametrize(
    "events",
    [
        [*LEARNED, signed_in(T0)],  # the usual address
        [*LEARNED, signed_in(T0, "203.0.113.9", outcome="failure")],
        [signed_in(T0, "203.0.113.9")],  # nothing learned yet
        [*LEARNED[-2:], signed_in(T0, "203.0.113.9")],  # two days are too few
        [LEARNED[0], signed_in(T0, "203.0.113.9")],  # one sign-in is too few
    ],
)
def test_tel_13_t01_near_misses(events: list[DetectEvent]) -> None:
    assert fire("DR-019", events) == []


def test_tel_13_t01_what_one_host_knows_says_nothing_about_another() -> None:
    other = [hv(at(days=-n), "login", host="esx-02", src_ip="203.0.113.9") for n in range(5, 0, -1)]

    assert [a.entity for a in fire("DR-019", [*LEARNED, *other, signed_in(T0, "203.0.113.9")])] == [
        "esx-01"
    ]


def test_tel_13_t01_a_planned_new_source_is_learned_quietly() -> None:
    events = [*LEARNED, signed_in(T0, "10.0.0.77"), signed_in(at(hours=30), "10.0.0.77")]
    planned = ListEntry("root", starts_at=at(hours=-1), ends_at=at(hours=1))

    assert fire("DR-019", events, approved_changes=[planned]) == []
    late = ListEntry("root", starts_at=at(hours=20), ends_at=at(hours=21))
    assert fire("DR-019", events, approved_changes=[late])


# T02 -------------------------------------------------------------------------------------------
def change(when: datetime, who: str = "root", **more: object) -> DetectEvent:
    return hv(when, "host_config_changed", who, target_id="NTP.Servers", **more)


@pytest.mark.parametrize("when", [at(hours=13), at(hours=-7), at(days=4), at(hours=9)])
def test_tel_13_t02_a_change_outside_working_hours_fires(when: datetime) -> None:
    (alert,) = fire("DR-016B", [change(when)])  # 23:00, 03:00, Saturday, 19:00 sharp

    assert (alert.severity, alert.tactic) == ("high", "defense_evasion")


@pytest.mark.parametrize("when", [T0, at(hours=-3), at(hours=8.99)])
def test_tel_13_t02_a_change_in_working_hours_is_quiet(when: datetime) -> None:
    assert fire("DR-016B", [change(when)]) == []


def test_tel_13_t02_a_planned_change_at_night_is_quiet() -> None:
    night = change(at(hours=13))

    assert fire("DR-016B", [night], approved_changes=["root"]) == []
    assert fire("DR-016B", [night], maintenance_windows=["esx-01"]) == []
    assert fire("DR-016B", [night], maintenance_windows=["esx-02"], approved_changes=["ann"])
    over = ListEntry("root", ends_at=at(hours=12))
    assert fire("DR-016B", [night], approved_changes=[over])


def test_tel_13_t02_other_events_at_night_are_not_changes() -> None:
    assert fire("DR-016B", [signed_in(at(hours=13))]) == []
    assert fire("DR-016B", [change(at(hours=13), outcome="failure")]) == []


# T03 -------------------------------------------------------------------------------------------
def outbound(when: datetime, ip: object, source: str = "hypervisor", host: str = "esx-01"):  # type: ignore[no-untyped-def]
    return ev(
        when, "network_connection", "root", source_type=source, device_id=host,
        outcome="unknown", attributes={"destination_ip": ip, "destination_port": 443},
    )  # fmt: skip


UPDATES = [outbound(at(days=-n), "198.51.100.10") for n in range(5, 0, -1)]


def test_tel_13_t03_a_hypervisor_connecting_to_a_rare_outside_address_fires() -> None:
    strange = outbound(T0, "203.0.113.50")

    (alert,) = fire("DR-020", [*UPDATES, strange])

    assert (alert.entity, alert.severity) == ("esx-01", "high")
    assert alert.tactic == "command_and_control"
    assert alert.all_event_ids == (strange.id,)


def test_tel_13_t03_the_first_outside_connection_of_a_known_host_fires() -> None:
    """A host that never went out is the one where going out matters most."""
    assert fire("DR-020", [*LEARNED, outbound(T0, "203.0.113.50")])


@pytest.mark.parametrize(
    "events",
    [
        [*UPDATES, outbound(T0, "198.51.100.10")],
        [*UPDATES, outbound(T0, "10.0.0.9")],
        [*UPDATES, outbound(T0, "not an address")],
        [*UPDATES, outbound(T0, None)],
        [outbound(T0, "203.0.113.50")],  # the first event of this host
        [outbound(at(days=-1), "198.51.100.10"), outbound(T0, "203.0.113.50")],
    ],
)
def test_tel_13_t03_near_misses(events: list[DetectEvent]) -> None:
    assert fire("DR-020", events) == []


def test_tel_13_t03_other_devices_count_when_the_inventory_names_them() -> None:
    events = [outbound(at(days=-n), "198.51.100.10", "endpoint", "fw-01") for n in range(5, 0, -1)]
    events.append(outbound(T0, "203.0.113.50", "endpoint", "fw-01"))

    assert fire("DR-020", events) == []  # nothing imported: not known to be infrastructure
    assert fire("DR-020", events, infrastructure_assets=["ws-ann"]) == []
    assert fire("DR-020", events, infrastructure_assets=["FW-01.corp.example"])


def test_tel_13_t03_patching_in_a_maintenance_window_is_quiet() -> None:
    events = [*UPDATES, outbound(T0, "203.0.113.50")]

    assert fire("DR-020", events, maintenance_windows=["esx-01"]) == []
