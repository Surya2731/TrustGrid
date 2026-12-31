"""TEL-04: which alerts are one incident. Pure logic."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from trustgrid.detect.engine import DetectEvent
from trustgrid.incidents.correlate import (
    Group,
    Item,
    correlate,
    incident_severity,
    opens_incident,
)
from trustgrid.incidents.describe import links
from trustgrid.incidents.people import MAX_PEOPLE, Directory, Keys

T0 = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)
WINDOW = timedelta(minutes=120)


def item(name: str, start: float, *keys: str, end: float | None = None, **more: Any) -> Item:
    return Item(
        id=name,
        keys=frozenset(keys),
        first_seen=T0 + timedelta(minutes=start),
        last_seen=T0 + timedelta(minutes=start if end is None else end),
        severity=more.pop("severity", "medium"),
        **more,
    )


def names(groups: list[Group]) -> list[list[str]]:
    return [[i.id for i in g.items] for g in groups]


# the acceptance tests -------------------------------------------------------------------------
def test_tel_04_t01_grouped_by_shared_entity() -> None:
    alerts = [
        item("a", 0, "user:ann", surfaces=("identity",)),
        item("b", 15, "user:ann", surfaces=("cloud",)),
        item("c", 30, "user:ann", surfaces=("saas",)),
    ]
    [group] = correlate(alerts, WINDOW)
    assert [i.id for i in group.items] == ["a", "b", "c"]
    assert {s for i in group.items for s in i.surfaces} == {"identity", "cloud", "saas"}
    assert opens_incident(group.items)


def test_tel_04_t02_outside_the_window() -> None:
    assert names(correlate([item("a", 0, "user:ann"), item("b", 180, "user:ann")], WINDOW)) == [
        ["a"],
        ["b"],
    ]


def test_tel_04_t03_different_entities() -> None:
    assert names(correlate([item("a", 0, "user:ann"), item("b", 5, "user:bob")], WINDOW)) == [
        ["a"],
        ["b"],
    ]


def test_tel_04_t04_severity_escalation() -> None:
    assert incident_severity(["low", "medium"], ["identity", "cloud"]) == ("high", "medium")
    assert incident_severity(["low", "medium"], ["identity", "identity"]) == ("medium", "medium")
    assert incident_severity(["critical"], ["a", "b", "c"]) == ("critical", "critical")


# grouping -------------------------------------------------------------------------------------
def test_tel_04_the_window_is_from_the_end_of_one_to_the_start_of_the_next() -> None:
    long = item("a", 0, "user:ann", end=300)
    edge, past = item("b", 420, "user:ann"), item("b", 421, "user:ann")
    assert names(correlate([long, edge], WINDOW)) == [["a", "b"]]
    assert names(correlate([long, past], WINDOW)) == [["a"], ["b"]]


def test_tel_04_a_short_alert_inside_a_long_one_does_not_hide_it() -> None:
    alerts = [item("a", 0, "k", end=300), item("b", 10, "k", end=11), item("c", 350, "k")]
    assert names(correlate(alerts, WINDOW)) == [["a", "b", "c"]]


def test_tel_04_alerts_chain_through_different_keys() -> None:
    alerts = [
        item("a", 0, "user:ann", "ip:192.0.2.1"),
        item("b", 60, "ip:192.0.2.1", "session:s1"),
        item("c", 120, "session:s1", "user:bob"),
        item("d", 130, "user:cat"),
    ]
    assert names(correlate(alerts, WINDOW)) == [["a", "b", "c"], ["d"]]
    assert names(correlate(reversed(alerts), WINDOW)) == [["a", "b", "c"], ["d"]]


def test_tel_04_an_alert_with_no_keys_is_alone() -> None:
    assert names(correlate([item("a", 0), item("b", 0)], WINDOW)) == [["a"], ["b"]]


def test_tel_04_generated_and_real_alerts_never_share_an_incident() -> None:
    alerts = [item("a", 0, "k", synthetic=True), item("b", 0, "k")]
    assert names(correlate(alerts, WINDOW)) == [["a"], ["b"]]


def test_tel_04_new_alerts_join_an_open_incident_that_is_near_enough() -> None:
    held = item("x", 0, "user:ann", incident_id="i1", incident_number=1)
    [joined, own] = correlate([held, item("a", 60, "user:ann"), item("b", 500, "user:ann")], WINDOW)
    assert (joined.incident_id, own.incident_id) == ("i1", None)
    before = item("c", -60, "user:ann")
    assert correlate([held, before], WINDOW)[0].incident_id == "i1"


def test_tel_04_a_group_that_touches_two_incidents_joins_the_first_opened_and_merges_none() -> None:
    held = [
        item("x", 0, "user:ann", incident_id="i7", incident_number=7),
        item("y", 0, "user:bob", incident_id="i2", incident_number=2),
    ]
    [group] = correlate([*held, item("a", 10, "user:ann", "user:bob")], WINDOW)
    assert group.incident_id == "i2"
    assert [i.id for i in group.items] == ["a"]


@pytest.mark.parametrize(
    ("severities", "opens"),
    [(["low"], False), (["medium"], False), (["high"], True), (["critical"], True),
     (["low", "low"], True)],
)  # fmt: skip
def test_tel_04_what_opens_an_incident(severities: list[str], opens: bool) -> None:
    assert opens_incident([item(str(n), 0, severity=s) for n, s in enumerate(severities)]) is opens


# keys: who and what may join alerts -----------------------------------------------------------
def event(actor: str, name: str | None = None, *, ok: bool = True, **more: Any) -> DetectEvent:
    return DetectEvent(
        id="e", ts=T0, source_type="idp", source_id="s", surface="identity", actor_id=actor,
        actor_name=name or actor, actor_type="human", action="login",
        outcome="success" if ok else "failure", **more,
    )  # fmt: skip


def identity(id_: str, login: str, **attributes: str) -> Any:
    return SimpleNamespace(id=id_, external_id=login, name=login, raw_attributes=attributes)


def test_tel_04_a_login_its_email_and_its_linked_identity_are_one_person() -> None:
    directory = Directory(
        [identity("1", "ann@x.test"), identity("2", "alee", email="ann@x.test")],
        {"1": "p1", "2": "p1"},
    )
    keys = Keys(directory, [])
    by_id = keys.of([event("00u1", "ann@x.test")])
    by_login = keys.of([event("arn:aws:iam::1:user/alee", "ALEE")])
    assert "person:p1" in by_id & by_login
    assert directory.who("00u1", "ann@x.test").identity_id == "1"
    assert directory.who("alee", "alee").identity_id == "2"


def test_tel_04_the_same_login_in_two_logs_is_one_person_without_an_identity() -> None:
    keys = Keys(Directory(), [])
    assert "user:dev.rao" in keys.of([event("arn:x/dev.rao", "dev.rao")]) & keys.of(
        [event("dev.rao")]
    )


def test_tel_04_a_display_name_joins_nobody() -> None:
    assert Keys(Directory(), []).of([event("u1", "Sam Lee")]) == {"user:u1"}


def test_tel_04_a_login_that_two_people_hold_joins_nobody() -> None:
    directory = Directory([identity("1", "slee"), identity("2", "slee")], {"1": "p1", "2": "p2"})
    who = directory.who("slee", "slee")
    assert (who.keys, who.identity_id) == (frozenset(), None)


@pytest.mark.parametrize("login", ["admin", "shared-ops", "root", "frontdesk-custom"])
def test_tel_04_a_shared_account_joins_nobody(login: str) -> None:
    directory = Directory(generic_names=["frontdesk-custom"])
    assert Keys(directory, []).of([event(login)]) == set()


@pytest.mark.parametrize("kind", ["src_ip", "device_id", "session_id"])
def test_tel_04_a_value_many_people_use_is_not_a_reason_to_join(kind: str) -> None:
    value = "203.0.113.9"

    def used_by(people: int, *, ok: bool = True) -> set[str]:
        world = [event(f"u{n}", ok=ok, **{kind: value}) for n in range(people)]
        found = Keys(Directory(), world).of([event("u0", **{kind: value})])
        return {k for k in found if k.endswith(value)}

    assert used_by(MAX_PEOPLE)
    assert not used_by(MAX_PEOPLE + 1)  # an office, a kiosk
    assert used_by(40, ok=False)  # forty failed attempts are a spray, not an office


def test_tel_04_one_person_with_many_logins_does_not_make_an_address_shared() -> None:
    rows = [identity(str(n), f"login{n}") for n in range(8)]
    directory = Directory(rows, {str(n): "p1" for n in range(8)})
    world = [event(f"login{n}", src_ip="192.0.2.7") for n in range(8)]
    assert "ip:192.0.2.7" in Keys(directory, world).of(world[:1])


def test_tel_04_an_alert_over_many_people_joins_by_its_address_only() -> None:
    spray = [event(f"u{n}", ok=False, src_ip="192.0.2.99") for n in range(9)]
    assert Keys(Directory(), spray).of(spray) == {"ip:192.0.2.99"}


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "0.0.0.0", "not an address"])  # noqa: S104
def test_tel_04_an_address_that_says_nothing_is_not_a_key(address: str) -> None:
    assert Keys(Directory(), []).of([event("ann", src_ip=address)]) == {"user:ann"}


# saying why ------------------------------------------------------------------------------------
def told(who: str, *keys: str) -> Any:
    return SimpleNamespace(entity=who, evidence={"who": who}, correlation_keys=list(keys))


def test_tel_04_the_summary_names_the_fewest_links_that_hold_it_together() -> None:
    alerts = [
        told("ann", "user:ann", "user:00u1", "person:p1", "ip:192.0.2.1"),
        told("ann", "user:ann", "user:00u1", "person:p1"),
        told("ann", "user:ann", "user:00u1", "person:p1"),
        told("bob", "user:bob", "ip:192.0.2.1", "device:d1"),
    ]
    assert links(alerts) == [
        "Linked by the login ann in 3 alerts.",
        "Linked by the address 192.0.2.1 in 2 alerts: ann and bob.",
    ]


def test_tel_04_two_logins_of_one_person_are_named_and_our_id_is_not() -> None:
    [text] = links([told("ann@x.test", "person:p1"), told("alee", "person:p1")])
    assert text == "Linked by the same person in 2 alerts: ann@x.test and alee."


def test_tel_04_one_alert_has_no_link_and_unrelated_ones_say_so() -> None:
    assert links([told("ann", "user:ann")]) == []
    [text] = links([told("ann", "user:ann"), told("bob", "user:bob")])
    assert text.startswith("Not every alert shares")


@pytest.mark.parametrize(
    ("login", "keys"),
    [
        ("CORP\\ann", {"user:corp\\ann", "user:ann", "person:1"}),
        ("ann", {"user:ann", "person:1"}),
        ("arn:aws:iam::1:user/ann", {"user:arn:aws:iam::1:user/ann", "user:ann", "person:1"}),
        ("eve@partner.example", {"user:eve@partner.example", "user:eve"}),
        ("CORP\\bob", {"user:corp\\bob"}),  # two people have this name: which one is unknown
        ("WS1\\administrator", {"user:ws1\\administrator"}),  # every host has one
        ("CORP\\new.joiner", {"user:corp\\new.joiner", "user:new.joiner"}),
    ],
)
def test_tel_04_a_login_with_another_domain_is_the_same_person_if_only_one_has_the_name(
    login: str, keys: set[str]
) -> None:
    directory = Directory(
        [
            identity("1", "ann@corp.example"),
            identity("2", "bob@corp.example"),
            identity("3", "bob@partner.example"),
        ]
    )
    who = directory.who(login, login)
    assert who.keys == keys
    assert who.identity_id is None  # which of their accounts it was, nothing says


def test_tel_04_one_name_with_two_domains_stays_apart() -> None:
    def keys(known: list[str], *logins: str) -> list[set[str]]:
        found = Keys(Directory([identity(n, n) for n in known]), [event(x) for x in logins])
        return [found.of([event(x)]) for x in logins]

    # In the events: nobody can say which of the two `ann` is.
    assert keys([], "ann@corp.example", "ann@partner.example", "CORP\\ann", "ann") == [
        {"user:ann@corp.example"}, {"user:ann@partner.example"}, {"user:corp\\ann"}, {"user:ann"},
    ]  # fmt: skip
    assert keys([], "CORP\\ann", "LAB\\ann") == [{"user:corp\\ann"}, {"user:lab\\ann"}]
    # In the directory and the events.
    corp, partner = keys(["ann@corp.example"], "CORP\\ann", "ann@partner.example")
    assert not corp & partner
    # CORP and corp.example may well be the same: one person.
    windows, proxy, email = keys([], "CORP\\ann", "ann", "ann@corp.example")
    assert "user:ann" in windows & proxy & email
