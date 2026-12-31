"""TEL-05: what the Sprint 4 rules needed of the engine: sums, first-seen values, more kinds of
condition, reference lists, and one name for one account."""

import random
from datetime import datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from rule_helpers import T0, at, ev, rules

from trustgrid.detect.engine import DetectEvent, Timeline, compile_match, evaluate, value_of
from trustgrid.detect.lists import ListEntry, ReferenceLists, clean_value, is_listed
from trustgrid.detect.loader import load_rule_text
from trustgrid.detect.names import account_of, address_kind, same_account
from trustgrid.detect.rule import AnyRule


def load(text: str, head: str = "id: T-1\nname: T\nseverity: low\n") -> AnyRule:
    result = load_rule_text(head + text)
    assert result.loaded, result.errors
    return result.loaded.rule


def errors(text: str) -> str:
    result = load_rule_text("id: T-1\nname: T\nseverity: low\n" + text)
    assert result.loaded is None
    return " | ".join(e.message for e in result.errors)


def threshold(match: str, more: str = "") -> str:
    return f"type: threshold\nmatch: {match}\ngroup_by: actor.id\nthreshold: 1\nwindow: 1h\n{more}"


def meets(condition: str, event: DetectEvent, field: str = "attributes.x", **lists: list[str]):  # type: ignore[no-untyped-def]
    rule = load(threshold(f"{{{field}: {condition}}}"))
    known = ReferenceLists({n: [ListEntry(v) for v in values] for n, values in lists.items()})
    return compile_match(rule.match, known)(event)  # type: ignore[union-attr]


def has(value: object) -> DetectEvent:
    return ev(T0, "a", attributes={"x": value})


# Conditions ------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("condition", "value", "expected"),
    [
        ("{contains: [bar, qux]}", "foo bar", True),
        ("{contains: [bar, qux]}", "foo", False),
        ("{contains: BAR}", "foo bar", False),
        ("{contains: BAR, ignore_case: true}", "foo bar", True),
        ("{suffix: [.exe, .msi], ignore_case: true}", "A.MSI", True),
        ("{suffix: .exe}", "a.exe.txt", False),
        ("{prefix: AKIA}", "AKIA1", True),
        ("{contains_all: [a, b]}", "b a", True),
        ("{contains_all: [a, b]}", "a", False),
        ("{contains_all: [[a, b], [c, d]]}", "d c", True),
        ("{contains_all: [[a, b], [c, d]]}", "a c", False),
        ("{any_word: [mail.read]}", "openid mail.read", True),
        ("{any_word: [mail.read]}", "mail.readwrite", False),
        ("{file_name: cmd.exe}", "C:\\Windows\\CMD.EXE", True),
        ("{file_name: cmd.exe}", "C:\\cmd.exe\\a.txt", False),
        ("{at_least: 5}", 5, True),
        ("{at_least: 5}", "5.5", True),
        ("{at_least: 5}", 4.9, False),
        ("{at_least: 5}", "nan", False),
        ("{at_least: 5}", "five", False),
        ("{address: external}", "203.0.113.1", True),
        ("{address: external}", "::ffff:10.0.0.1", False),
        ("{address: internal}", "fe80::1", True),
        ("{address: external}", "example.net", False),
        ("{exists: true}", "a", True),
        ("{exists: true}", None, False),
        ("{exists: false}", None, True),
        ("{contains: a, or_missing: true}", None, True),
        ("{contains: a, or_missing: true}", "b", False),
    ],
)
def test_tel_05_the_new_conditions(condition: str, value: object, expected: bool) -> None:
    assert meets(condition, has(value)) is expected


def test_tel_05_one_of_several_sets_of_conditions_is_enough() -> None:
    rule = load(threshold("[{action: a, outcome: failure}, {action: b}, {actor.id: root}]"))
    test = compile_match(rule.match)  # type: ignore[union-attr]

    assert test(ev(T0, "b"))
    assert test(ev(T0, "a", outcome="failure"))
    assert not test(ev(T0, "a"))
    assert test(ev(T0, "c", "root"))  # a set that names no action
    assert test(ev(T0, "a", "root"))


@pytest.mark.parametrize(
    ("text", "says"),
    [
        (threshold("[]"), "1 to 12"),
        (threshold("{attributes.x: {}}"), "a condition needs"),
        (threshold("{attributes.x: {contains: []}}"), "between 1 and 50"),
        (threshold("{attributes.x: {in_list: nope}}"), "not a reference list"),
        (threshold("{time: {equals: 1}}"), "outside_hours"),
        (threshold("{action: {outside_hours: '07:00-19:00'}}"), "outside_hours"),
        (threshold("{time: outside_hours}", "hours: 7-19\n"), "hours"),
        (threshold("{time: outside_hours}", "hours: '07:00-19:00'\ntime_zone: Mars/X\n"), "zone"),
        (threshold("{action: a}", "hours: '07:00-19:00'\n"), "only used by"),
        (threshold("{action: a}", "sum: actor.id\n"), "attribute"),
        (threshold("{action: a}", "sum: attributes.n\ndistinct: src_ip\n"), "not two"),
        (threshold("{action: a}", "distinct_any: [src_ip, nope]\n"), "not a field"),
        (threshold("{action: a}", "technique: Some words\n"), "T1078"),
        (threshold("{action: a}", "tactic: mischief\n"), "tactic|Input"),
    ],
)
def test_tel_05_a_rule_that_cannot_work_is_refused(text: str, says: str) -> None:
    message = errors(text)

    assert any(part in message for part in says.split("|")), message


def test_tel_05_an_empty_set_of_words_is_refused_and_does_not_match_everything() -> None:
    assert errors(threshold("{attributes.x: {contains_all: [[]]}}"))
    assert errors(threshold("{attributes.x: {contains_all: [[a], []]}}"))
    for name in ("contains", "suffix", "any_word", "file_name", "contains_all"):
        assert errors(threshold(f"{{attributes.x: {{{name}: ['a', '']}}}}"))


@pytest.mark.parametrize(
    ("when", "zone", "outside"),
    [
        (datetime.fromisoformat("2026-12-01T06:30:00+00:00"), "UTC", True),
        (datetime.fromisoformat("2026-12-01T06:30:00+00:00"), "Europe/Berlin", False),  # 07:30
        (datetime.fromisoformat("2026-07-01T17:30:00+00:00"), "Europe/Berlin", True),  # summer
        (datetime.fromisoformat("2026-12-01T17:30:00+00:00"), "Europe/Berlin", False),  # winter
        (datetime.fromisoformat("2026-12-05T12:00:00+00:00"), "UTC", True),  # Saturday
        (datetime.fromisoformat("2026-12-06T23:30:00+00:00"), "Asia/Tokyo", False),  # Monday there
    ],
)
def test_tel_05_working_hours_follow_the_time_zone(
    when: datetime, zone: str, outside: bool
) -> None:
    hours = f"hours: '07:00-19:00'\ndays: mon-fri\ntime_zone: {zone}\n"
    rule = load(threshold("{time: outside_hours}", hours))

    assert bool(evaluate(rule, [ev(when, "a")])) is outside


# Sums ------------------------------------------------------------------------------------------
SUM = threshold("{action: a}", "sum: attributes.n\n").replace("threshold: 1", "threshold: 100")


def amounts(*values: object, apart: float = 10) -> list[DetectEvent]:
    return [
        ev(at(minutes=apart * n), "a", attributes={"n": value}) for n, value in enumerate(values)
    ]


def test_tel_05_a_threshold_on_a_sum() -> None:
    (alert,) = evaluate(load(SUM), amounts(40, "40", 20.0, 5))

    assert (alert.count, alert.evidence["measured"], alert.evidence["unit"]) == (4, 105, "n")
    assert alert.fired_at == at(minutes=20)
    assert evaluate(load(SUM), amounts(40, 40, 19)) == []
    assert evaluate(load(SUM), amounts(40, 40, 40, apart=40)) == []  # never three in an hour


def test_tel_05_what_is_not_a_number_adds_nothing() -> None:
    odd = [None, "x", "nan", "inf", -500, True, [100], {"a": 1}, float("inf")]

    assert evaluate(load(SUM), amounts(*odd, 99, apart=1)) == []


# First seen ------------------------------------------------------------------------------------
NEW = """
type: first_seen
match: {action: a}
group_by: actor.id
fields: [src_ip]
history: 7d
window: 1h
"""


def days(*pairs: tuple[float, str | None]) -> list[DetectEvent]:
    return [ev(at(days=day), "a", src_ip=ip) for day, ip in pairs]


def test_tel_05_a_value_is_new_again_after_the_history() -> None:
    known = days((-6, "1"), (-5, "1"), (-4, "1"), (0, "2"))

    assert len(evaluate(load(NEW), known)) == 1
    assert evaluate(load(NEW), [*known, *days((1, "2"))]) == evaluate(load(NEW), known)
    later = evaluate(load(NEW), [*known, *days((1, "3"), (2, "3"), (5, "3"), (9, "1"))])
    assert [a.fired_at for a in later] == [T0, at(days=1), at(days=9)]


def test_tel_05_new_values_close_together_are_one_alert() -> None:
    known = days((-6, "1"), (-5, "1"), (-4, "1"))
    burst = [ev(at(minutes=n), "a", src_ip=f"9{n}") for n in range(30)]

    (alert,) = evaluate(load(NEW), [*known, *burst])

    assert (alert.count, len(alert.event_ids), len(alert.all_event_ids)) == (30, 25, 30)
    assert alert.first_seen == T0


# Lists -----------------------------------------------------------------------------------------
def test_tel_05_an_unknown_list_meets_neither_condition() -> None:
    event = ev(T0, "a", "root")

    assert not meets("{in_list: admin_accounts}", event, "actor.id")
    assert not meets("{not_in_list: admin_accounts}", event, "actor.id")
    assert meets("{not_in_list: admin_accounts}", event, "actor.id", admin_accounts=[])
    assert meets("{in_list: admin_accounts}", event, "actor.id", admin_accounts=["ROOT"])


def test_tel_05_a_list_is_only_read_when_an_event_needs_it() -> None:
    asked: list[str] = []

    def admins() -> list[ListEntry]:
        asked.append("admins")
        return [ListEntry("root")]

    rule = load(threshold("{action: a, actor.id: {in_list: admin_accounts}}"))
    lists = ReferenceLists({"admin_accounts": admins})

    assert evaluate(rule, [ev(T0, "b", "root")], lists=lists) == []
    assert asked == []
    assert evaluate(rule, [ev(T0, "a", "root"), ev(T0, "a", "ann")], lists=lists)
    assert asked == ["admins"]
    with pytest.raises(ValueError, match="nope"):
        ReferenceLists({"nope": []})


@pytest.mark.parametrize(
    ("kind", "entry", "value", "same"),
    [
        ("account", "corp\\ann", "ann@corp.example", True),
        ("account", "ann", "arn:aws:iam::123456789012:user/ann", True),
        ("account", "ann@a.example", "ann@b.example", False),
        ("account", "svc-*", "svc-backup", True),
        ("account", "system", "NT AUTHORITY\\SYSTEM", False),
        ("domain", "vendor.example", "dl.vendor.example:443", True),
        ("domain", "vendor.example", "https://VENDOR.example./x", True),
        ("domain", "vendor.example", "vendor.example.net", False),
        ("domain", "vendor.example", "evilvendor.example", False),
        ("domain", "vendor.example", "https://vendor.example@bad.example/", False),
        ("device", "esx-01", "ESX-01.corp.example", True),
        ("device", "esx-01.a.example", "esx-01.b.example", False),
        ("text", "any*", "AnyDesk", True),
        ("text", "", "", False),
        ("text", "a", " ", False),
    ],
)
def test_tel_05_how_an_entry_is_compared(kind, entry: str, value: str, same: bool) -> None:  # type: ignore[no-untyped-def]
    assert is_listed([ListEntry(entry)], value, scope=None, at=T0, kind=kind) is same


def test_tel_05_both_ends_of_an_entrys_time_count() -> None:
    entry = ListEntry("ann", starts_at=T0, ends_at=at(hours=1))

    found = [is_listed([entry], "ann", scope=None, at=at(minutes=m)) for m in (-1, 0, 60, 61)]

    assert found == [False, True, True, False]


@settings(max_examples=200, deadline=None)
@given(
    entries=st.lists(st.sampled_from(["ann", "corp\\ann", "ann@a.example", "an*", "bob", "esx-1"])),
    value=st.sampled_from(["ann", "ANN@b.example", "ann@a.example", "bob", "esx-1.x.example", ""]),
    kind=st.sampled_from(["text", "account", "device"]),
)
def test_tel_05_the_filed_lists_agree_with_the_plain_comparison(
    entries: list[str], value: str, kind: str
) -> None:
    """The rules use an index over the entries; it must say what is_listed says."""
    listed = [ListEntry(e) for e in entries]
    lists = ReferenceLists({"maintenance_windows": listed})

    plain = is_listed(listed, value, scope=None, at=T0, kind=kind)  # type: ignore[arg-type]
    for _ in range(2):  # the second answer comes from memory
        filed = lists.has("maintenance_windows", [value], scope=None, at=T0, kind=kind)  # type: ignore[arg-type]
        assert filed is plain


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=300), st.sampled_from(["trusted_domains", "approved_remote_tools"]))
def test_tel_05_a_value_is_cleaned_or_refused_and_stays_the_same_after(
    text: str, name: str
) -> None:
    try:
        cleaned = clean_value(name, text)
    except ValueError:
        return
    assert clean_value(name, cleaned) == cleaned


# One name for one account ----------------------------------------------------------------------
def test_tel_05_three_logs_write_one_account_three_ways() -> None:
    ways = [("ann", "ann"), ("CORP\\Ann", "CORP\\Ann"), ("00u1", "ann@corp.example")]
    role = "arn:aws:sts::123456789012:assumed-role/Admin/ann@corp.example"

    assert {account_of(i, n) for i, n in ways} == {"ann"}
    assert account_of(role, "Admin") == "ann"  # not the role that many people assume
    assert value_of(ev(T0, "a", "CORP\\Ann"), "account") == "ann"


@pytest.mark.parametrize(
    "name", ["NT AUTHORITY\\SYSTEM", "SYSTEM", "10.0.0.7", "-", "", "S-1-5-18"]
)
def test_tel_05_what_every_host_has_is_nobodys_account(name: str) -> None:
    assert account_of(name, name) is None
    assert not same_account(name, name)


def test_tel_05_documentation_addresses_count_as_outside() -> None:
    assert address_kind("203.0.113.1") == address_kind("2001:db8::1") == "external"
    assert address_kind("10.1.2.3") == address_kind("::1") == "internal"
    assert address_kind("host") is None


# The whole set together ------------------------------------------------------------------------
_ODD = st.one_of(
    st.none(), st.text(max_size=20), st.integers(), st.floats(), st.booleans(),
    st.lists(st.text(max_size=3), max_size=2),
)  # fmt: skip
_NAMES = [
    "command_line", "image", "scopes", "records", "tokens", "bytes_sent", "domain", "registry",
    "destination_ip", "spawned_process", "prompt_topics", "role", "device_fingerprint",
]  # fmt: skip
_ACTIONS = [
    "login", "process_create", "file_create", "put", "get", "bulk_export", "ai_prompt", "mfa_reset",
    "network_connection", "host_config_changed", "dependency_added", "package_install_script",
    "person_registered", "app_oauth2_as_consent_grant", "delete_snapshot", "software_installed",
]  # fmt: skip
_SOURCES = [
    "idp", "endpoint", "proxy", "saas_audit", "hypervisor", "ai_platform", "build", "hr",
    "helpdesk", "cloud_audit",
]  # fmt: skip


@settings(max_examples=60, deadline=None)
@given(st.data())
def test_tel_05_no_shipped_rule_fails_on_hostile_events(data: st.DataObject) -> None:
    """Anything can be in a log. Every rule answers, names real events, and gives the same answer
    for a plain list in any order as for a prepared Timeline."""
    text = st.text(max_size=30)
    events = [
        ev(
            T0 + timedelta(minutes=data.draw(st.integers(0, 30_000))),
            data.draw(st.sampled_from(_ACTIONS)), data.draw(text),
            source_type=data.draw(st.sampled_from(_SOURCES)),
            target_id=data.draw(st.none() | text), device_id=data.draw(st.none() | text),
            src_ip=data.draw(st.none() | text), session_id=data.draw(st.none() | text),
            attributes=data.draw(st.dictionaries(st.sampled_from(_NAMES), _ODD, max_size=5)),
        )
        for _ in range(data.draw(st.integers(0, 12)))
    ]  # fmt: skip
    ids = {e.id for e in events}
    shuffled = random.Random(1).sample(events, len(events))  # noqa: S311
    prepared = Timeline(events)
    names = (
        "admin_accounts", "known_integrations", "infrastructure_assets", "dormant_integrations",
        "old_key_accounts", "old_privileged_keys",
    )  # fmt: skip
    lists = ReferenceLists({name: [ListEntry("a*")] for name in names})
    for rule in rules().values():
        found = evaluate(rule, prepared, lists=lists)
        assert found == evaluate(rule, shuffled, lists=lists)
        for alert in found:
            assert set(alert.all_event_ids) <= ids
            assert len(set(alert.all_event_ids)) == alert.count
