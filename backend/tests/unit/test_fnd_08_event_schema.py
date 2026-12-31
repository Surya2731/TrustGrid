"""FND-08: the common event schema every log source is normalized into."""

from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from trustgrid.schemas.event import ActorType, Event, Outcome, Surface


def make_event(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "ts": "2026-03-04T10:02:11Z",
        "source_type": "idp",
        "source_id": "idp-main",
        "surface": "identity",
        "actor": {"id": "u-1042", "type": "human", "name": "a.rao"},
        "action": "mfa_reset",
        "outcome": "success",
        "synthetic": True,
    }
    data.update(overrides)
    return data


def failing_fields(error: ValidationError) -> set[str]:
    return {str(item["loc"][0]) for item in error.errors()}


def test_fnd_08_valid_event_is_accepted() -> None:
    event = Event.model_validate(
        make_event(
            target={"type": "user", "id": "u-1042"},
            src_ip="203.0.113.45",
            device_id="dev-new-77",
            attributes={"factor": "sms"},
        )
    )

    assert event.surface is Surface.IDENTITY
    assert event.actor.type is ActorType.HUMAN
    assert event.outcome is Outcome.SUCCESS
    assert event.src_ip == "203.0.113.45"
    assert len(event.id) == 36


def test_fnd_08_missing_timestamp_is_rejected() -> None:
    data = make_event()
    del data["ts"]

    with pytest.raises(ValidationError) as error:
        Event.model_validate(data)

    assert "ts" in failing_fields(error.value)


def test_fnd_08_timestamps_are_normalized_to_utc() -> None:
    event = Event.model_validate(make_event(ts="2026-03-04T10:02:11+05:30"))

    assert event.ts == datetime(2026, 3, 4, 4, 32, 11, tzinfo=UTC)
    assert event.ts.utcoffset() == timedelta(0)
    assert '"ts":"2026-03-04T04:32:11Z"' in event.model_dump_json()


def test_fnd_08_surface_must_be_a_known_value() -> None:
    with pytest.raises(ValidationError) as error:
        Event.model_validate(make_event(surface="banana"))

    assert "surface" in failing_fields(error.value)
    for surface in Surface:
        assert Event.model_validate(make_event(surface=surface.value)).surface is surface


def test_fnd_08_timestamp_without_timezone_is_rejected() -> None:
    with pytest.raises(ValidationError) as error:
        Event.model_validate(make_event(ts="2026-03-04T10:02:11"))

    assert "ts" in failing_fields(error.value)


def test_fnd_08_invalid_source_ip_is_rejected() -> None:
    with pytest.raises(ValidationError) as error:
        Event.model_validate(make_event(src_ip="999.1.1.1"))

    assert "src_ip" in failing_fields(error.value)


def test_fnd_08_unknown_top_level_field_is_rejected() -> None:
    with pytest.raises(ValidationError) as error:
        Event.model_validate(make_event(mystery="value"))

    assert "mystery" in failing_fields(error.value)


def test_fnd_08_action_must_be_lower_snake_case() -> None:
    with pytest.raises(ValidationError) as error:
        Event.model_validate(make_event(action="Mfa Reset"))

    assert "action" in failing_fields(error.value)


def test_fnd_08_ids_are_assigned_and_unique() -> None:
    first = Event.model_validate(make_event())
    second = Event.model_validate(make_event())

    assert first.id != second.id


def test_fnd_08_event_survives_a_json_round_trip() -> None:
    event = Event.model_validate(
        make_event(
            target={"type": "user", "id": "u-1042"},
            geo={"country": "IN", "city": "Pune", "lat": 18.52, "lon": 73.86},
            raw={"original": "record"},
        )
    )

    assert Event.model_validate_json(event.model_dump_json()) == event


@settings(max_examples=300)
@given(
    st.datetimes(
        min_value=datetime(2000, 1, 1),
        max_value=datetime(2100, 1, 1),
        timezones=st.timezones(),
    )
)
def test_fnd_08_any_timezone_keeps_the_same_instant(moment: datetime) -> None:
    event = Event.model_validate(make_event(ts=moment))

    # Compare by timestamp: Python never treats an ambiguous local time (the repeated hour when
    # daylight saving ends) as equal to the same instant in another zone, so == would be wrong.
    assert event.ts.timestamp() == moment.timestamp()
    assert event.ts.utcoffset() == timedelta(0)


def test_fnd_08_ambiguous_local_time_keeps_its_instant() -> None:
    # 01:30 on 2024-11-03 happens twice in New York. fold=1 is the second one (EST, 06:30 UTC).
    moment = datetime(2024, 11, 3, 1, 30, tzinfo=ZoneInfo("America/New_York"), fold=1)

    event = Event.model_validate(make_event(ts=moment))

    assert event.ts == datetime(2024, 11, 3, 6, 30, tzinfo=UTC)
