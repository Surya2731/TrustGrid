"""TEL-02: parsed log records become common events, with UTC times and reasons for rejects."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from hypothesis import given
from hypothesis import strategies as st

from trustgrid.ingest.logs import PARSERS, ParsedRecord, parse_logs
from trustgrid.ingest.normalize import (
    MAX_RAW_BYTES,
    Rejected,
    action_name,
    actor_type,
    canonical_action,
    normalize,
    to_utc_time,
    zone_named,
)
from trustgrid.schemas.event import ActorType, Event, Outcome, SourceType, Surface

DATA = Path(__file__).parent.parent / "data" / "logs"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
ORG = "org-1"
SAMPLES = {
    "okta": "sample.json",
    "entra_signin": "sample.json",
    "entra_audit": "sample.json",
    "google_workspace": "sample.json",
    "cloudtrail": "sample.json",
    "github_audit": "sample.ndjson",
    "sysmon": "sample.ndjson",
    "squid": "sample.log",
    "vcenter": "sample.json",
    "trustgrid_json": "sample.ndjson",
}


# The one sample record that cannot become an event: Sysmon event 255 (an error) names no user.
EXPECTED_REJECTS = {"sysmon": [Rejected("missing_actor", "actor")]}


def events_of(parser: str) -> list[Event]:
    records = parse_logs(parser, (DATA / parser / SAMPLES[parser]).read_bytes()).records
    out = [
        normalize(r, parser=parser, source_id=f"{parser}-test", organization_id=ORG, now=NOW)
        for r in records
    ]
    assert [e for e in out if isinstance(e, Rejected)] == EXPECTED_REJECTS.get(parser, [])
    return [e for e in out if isinstance(e, Event)]


def record(**changes: object) -> ParsedRecord:
    base: dict[str, object] = {
        "line": 1,
        "source_type": "idp",
        "timestamp": "2026-12-01T08:00:00Z",
        "action": "user.session.start",
        "actor_id": "u1",
        "actor_name": "ana@example.test",
        "raw": {"k": 1},
    }
    return ParsedRecord(**{**base, **changes})  # type: ignore[arg-type]


def norm(rec: ParsedRecord, **kw: object) -> Event | Rejected:
    args: dict[str, object] = {
        "parser": "okta",
        "source_id": "okta-prod",
        "organization_id": ORG,
        "now": NOW,
    }
    return normalize(rec, **{**args, **kw})  # type: ignore[arg-type]


# T01: the common schema ----------------------------------------------------------------------
@pytest.mark.parametrize("parser", sorted(SAMPLES))
def test_tel_02_t01_every_sample_record_becomes_a_schema_valid_event(parser: str) -> None:
    events = events_of(parser)

    assert events
    expected_type = PARSERS[parser].source_type
    for event in events:
        assert event.source_type is expected_type
        assert event.source_id == f"{parser}-test"
        assert not event.synthetic
        assert event.ts.tzinfo is UTC
        assert event.attributes["source_action"]
        assert Event.model_validate(event.model_dump(mode="json")) == event  # a schema round trip


def test_tel_02_t01_an_idp_event_has_who_what_to_what_and_where() -> None:
    login, failed, password, policy = events_of("okta")

    assert (login.action, login.attributes["source_action"]) == ("login", "user.session.start")
    assert (login.actor.id, login.actor.name, login.actor.type) == (
        "00u1abcd2efGhIjK3l4m",
        "ana.diaz@example.test",
        ActorType.HUMAN,
    )
    assert (login.target.type, login.target.id) == ("AppInstance", "Okta Dashboard")  # type: ignore[union-attr]
    assert (login.surface, login.outcome, login.src_ip) == (
        Surface.IDENTITY,
        Outcome.SUCCESS,
        "203.0.113.10",
    )
    assert (login.geo.country, login.geo.city) == ("United States", "Austin")  # type: ignore[union-attr]
    assert (failed.outcome, policy.outcome) == (Outcome.FAILURE, Outcome.UNKNOWN)
    assert password.action == "user_account_update_password"
    assert policy.actor.type is ActorType.MACHINE
    assert policy.target is None
    assert policy.geo is None


def test_tel_02_sign_ins_from_every_source_share_one_action_name() -> None:
    names = {
        "okta": "login",
        "entra_signin": "login",
        "cloudtrail": "get_object",
    }
    for parser, first in names.items():
        assert events_of(parser)[0].action == first
    assert [e.action for e in events_of("google_workspace")][:2] == ["login", "login"]
    assert events_of("vcenter")[0].action == "login"
    console = events_of("cloudtrail")[-1]  # ConsoleLogin
    assert (console.action, console.outcome) == ("login", Outcome.FAILURE)
    assert console.attributes["source_action"] == "ConsoleLogin"


def test_tel_02_each_surface_matches_its_source() -> None:
    surfaces = {p: events_of(p)[0].surface for p in SAMPLES}
    assert surfaces == {
        "okta": Surface.IDENTITY,
        "entra_signin": Surface.IDENTITY,
        "entra_audit": Surface.IDENTITY,
        "google_workspace": Surface.IDENTITY,
        "cloudtrail": Surface.CLOUD,
        "github_audit": Surface.SAAS,
        "sysmon": Surface.ENDPOINT,
        "squid": Surface.NETWORK,
        "vcenter": Surface.HYPERVISOR,
        "trustgrid_json": Surface.HUMAN,
    }


def test_tel_02_action_names_are_lower_snake_case() -> None:
    assert action_name("user.session.start") == "user_session_start"
    assert action_name("GetObject") == "get_object"
    assert action_name("AttachRolePolicy") == "attach_role_policy"
    assert action_name("vim.event.UserLoginSessionEvent") == "vim_event_user_login_session_event"
    assert action_name("Add member to role") == "add_member_to_role"
    assert action_name("CHANGE_PASSWORD") == "change_password"
    assert action_name("HTTPServerError") == "http_server_error"
    assert action_name("7zip") == "event_7zip"
    assert action_name("...") is None
    assert action_name("   ") is None
    long = action_name("a" * 200)
    assert long is not None
    assert len(long) == 64
    assert canonical_action("UserLoginSessionEvent") == "user_login_session_event"  # not vCenter's


def test_tel_02_actor_types_are_only_as_sure_as_the_source() -> None:
    assert actor_type("User", "ana") is ActorType.HUMAN
    assert actor_type("IAMUser", "dev.rao") is ActorType.HUMAN
    assert actor_type("Root", "root") is ActorType.HUMAN
    assert actor_type("AWSService", "x") is ActorType.MACHINE
    assert actor_type("Application", "Bot") is ActorType.MACHINE
    assert actor_type("AssumedRole", "Deploy") is ActorType.UNKNOWN  # a person or a pipeline
    assert actor_type(None, "10.0.0.5") is ActorType.UNKNOWN
    assert actor_type(None, "dependabot[bot]") is ActorType.MACHINE
    assert actor_type(None, "NT AUTHORITY\\SYSTEM") is ActorType.MACHINE
    assert actor_type(None, "WS-07$") is ActorType.MACHINE
    assert actor_type("User", "svc$") is ActorType.MACHINE
    assert actor_type("weird", None) is ActorType.UNKNOWN


# T02: clock and time zone --------------------------------------------------------------------
@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("2026-12-01T10:00:00Z", "2026-12-01T10:00:00"),
        ("2026-12-01T10:00:00+05:30", "2026-12-01T04:30:00"),
        ("2026-12-01T10:00:00-08:00", "2026-12-01T18:00:00"),
        ("2026-12-01T10:00:00.1234567Z", "2026-12-01T10:00:00.123456"),  # Entra: 7 digits
        ("2026-12-01 14:00:01.123", "2026-12-01T14:00:01.123000"),  # Sysmon: UTC, no zone
        ("2026-12-01", "2026-12-01T00:00:00"),
        (1764590400, "2025-12-01T12:00:00"),  # seconds
        (1764590400.5, "2025-12-01T12:00:00.500000"),
        (1764590400000, "2025-12-01T12:00:00"),  # milliseconds
        (1764590400000000, "2025-12-01T12:00:00"),  # microseconds
        ("1764590400", "2025-12-01T12:00:00"),  # a number as text
    ],
)
def test_tel_02_t02_times_in_any_form_come_out_as_utc(
    given: str | int | float, expected: str
) -> None:
    result = to_utc_time(given)

    assert not isinstance(result, Rejected)
    moment, _ = result
    assert moment.tzinfo is UTC
    assert moment.replace(tzinfo=None).isoformat() == expected


def test_tel_02_t02_mixed_zones_for_the_same_instant_agree() -> None:
    forms = [
        "2026-12-01T10:00:00Z",
        "2026-12-01T15:30:00+05:30",
        "2026-12-01T02:00:00-08:00",
        "2026-12-01T11:00:00+01:00",
        1796119200,
    ]
    moments = {to_utc_time(f)[0] for f in forms}  # type: ignore[index]

    assert len(moments) == 1


def test_tel_02_t02_a_time_without_a_zone_is_read_in_the_named_zone_and_says_so() -> None:
    paris = ZoneInfo("Europe/Paris")
    event = norm(record(timestamp="2026-12-01 10:00:00"), zone=paris)

    assert isinstance(event, Event)
    assert event.ts == datetime(2026, 12, 1, 9, 0, tzinfo=UTC)  # Paris is UTC+1 in winter
    assert event.attributes["time_zone_assumed"] == "Europe/Paris"
    summer = norm(record(timestamp="2026-07-01 10:00:00"), zone=paris)
    assert isinstance(summer, Event)
    assert summer.ts == datetime(2026, 7, 1, 8, 0, tzinfo=UTC)
    default = norm(record(timestamp="2026-12-01 10:00:00"))
    assert isinstance(default, Event)
    assert default.attributes["time_zone_assumed"] == "UTC"
    zoned = norm(record(timestamp="2026-12-01T10:00:00+00:00"))
    assert isinstance(zoned, Event)
    assert "time_zone_assumed" not in zoned.attributes


def test_tel_02_zone_names() -> None:
    assert zone_named("UTC") is UTC
    assert zone_named("z") is UTC
    assert zone_named("Asia/Kolkata") == ZoneInfo("Asia/Kolkata")
    assert zone_named("Mars/Olympus") is None
    assert zone_named("../../etc/passwd") is None


@pytest.mark.parametrize(
    "given", ["", "yesterday", "2026-13-45T00:00:00Z", "26/12/2026", "nan", "inf", 1e300, -1e300]
)
def test_tel_02_t02_an_unreadable_time_is_rejected(given: str | float) -> None:
    result = norm(record(timestamp=given))

    assert result == Rejected("bad_timestamp", "timestamp")


def test_tel_02_a_time_in_the_future_or_long_ago_is_rejected() -> None:
    soon = (NOW + timedelta(hours=23)).isoformat()
    later = (NOW + timedelta(days=2)).isoformat()

    assert isinstance(norm(record(timestamp=soon)), Event)  # clocks drift a little
    assert norm(record(timestamp=later)) == Rejected("timestamp_in_future", "timestamp")
    assert norm(record(timestamp="1999-12-31T23:59:59Z")) == Rejected(
        "timestamp_too_old", "timestamp"
    )
    assert norm(record(timestamp=0)) == Rejected("timestamp_too_old", "timestamp")


@given(
    st.datetimes(
        min_value=datetime(2001, 1, 1),
        max_value=datetime(2026, 12, 1),
        timezones=st.timezones(),
    )
)
def test_tel_02_t02_any_zoned_time_is_the_same_instant_in_utc(moment: datetime) -> None:
    result = to_utc_time(moment.isoformat())

    assert not isinstance(result, Rejected)
    # astimezone, not ==: a time inside a DST gap does not exist, and == across zones is unreliable
    assert result[0] == moment.astimezone(UTC)
    assert result[0].utcoffset() == timedelta(0)


# rejects, ids and limits ---------------------------------------------------------------------
def test_tel_02_a_record_without_an_actor_is_rejected() -> None:
    assert norm(record(actor_id=None, actor_name=None)) == Rejected("missing_actor", "actor")
    assert norm(record(actor_id="  ", actor_name="")) == Rejected("missing_actor", "actor")
    named = norm(record(actor_id=None, actor_name="ana"))
    assert isinstance(named, Event)
    assert named.actor.id == "ana"


def test_tel_02_unusable_values_are_rejected_with_a_field_name_not_the_value() -> None:
    assert norm(record(action="...")) == Rejected("bad_action", "action")
    assert norm(record(source_type="telepathy")) == Rejected("unknown_source_type", "source_type")
    bad_ip = norm(record(src_ip="999.1.1.1"))
    assert bad_ip == Rejected("invalid_event", "src_ip")
    secret = norm(record(src_ip="TopSecret-123"))
    assert isinstance(secret, Rejected)
    assert "TopSecret" not in repr(secret)


def test_tel_02_the_same_record_always_gets_the_same_id() -> None:
    variants = [
        norm(record()),
        norm(record()),
        norm(record(), organization_id="org-2"),
        norm(record(), source_id="okta-dev"),
        norm(record(action="user.session.end")),
    ]
    assert all(isinstance(v, Event) for v in variants)
    ids = [v.id for v in variants if isinstance(v, Event)]

    assert ids[0] == ids[1]  # same content, same id: sending a file again adds nothing
    assert len(set(ids)) == 4  # another organization, source or action is another event


def test_tel_02_events_of_one_google_activity_get_different_ids() -> None:
    events = events_of("google_workspace")

    assert len({e.id for e in events}) == len(events)


def test_tel_02_an_oversize_original_is_not_stored_with_the_event() -> None:
    big = {"blob": "x" * (MAX_RAW_BYTES + 10)}
    event = norm(record(raw=big))

    assert isinstance(event, Event)
    assert event.raw is None
    assert event.attributes["raw_dropped"] == "too_large"
    small = norm(record(raw={"a": 1}))
    assert isinstance(small, Event)
    assert small.raw == {"a": 1}
    assert "raw_dropped" not in small.attributes


def test_tel_02_the_vendor_name_and_attributes_are_kept() -> None:
    event = norm(record(attributes={"reason": "INVALID_CREDENTIALS"}, outcome="failure"))

    assert isinstance(event, Event)
    assert event.attributes == {
        "reason": "INVALID_CREDENTIALS",
        "source_action": "user.session.start",
    }
    assert event.outcome is Outcome.FAILURE


@given(
    st.builds(
        ParsedRecord,
        line=st.integers(),
        source_type=st.sampled_from([s.value for s in SourceType] + ["x"]),
        timestamp=st.one_of(st.text(), st.integers(), st.floats()),
        action=st.text(),
        actor_id=st.one_of(st.none(), st.text()),
        actor_name=st.one_of(st.none(), st.text()),
        actor_kind=st.one_of(st.none(), st.text()),
        target_type=st.one_of(st.none(), st.text()),
        target_id=st.one_of(st.none(), st.text()),
        outcome=st.sampled_from([None, "success", "failure"]),
        src_ip=st.one_of(st.none(), st.text()),
        country=st.one_of(st.none(), st.text()),
        raw=st.one_of(st.none(), st.text(), st.dictionaries(st.text(), st.integers())),
    )
)
def test_tel_02_normalizing_never_raises(rec: ParsedRecord) -> None:
    result = norm(rec)

    assert isinstance(result, Event | Rejected)
    if isinstance(result, Event):
        json.dumps(result.model_dump(mode="json"))
