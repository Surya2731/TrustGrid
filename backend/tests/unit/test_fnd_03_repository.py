"""FND-03: database sessions and repositories (identities and events)."""

from datetime import UTC, datetime
from typing import Any

import pytest
from freezegun import freeze_time
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from trustgrid.core.errors import ConflictError, NotFoundError
from trustgrid.db.repositories import EventRepository, IdentityRepository
from trustgrid.db.session import redact_db_url, session_scope
from trustgrid.db.types import UTCDateTime
from trustgrid.schemas.event import Event
from trustgrid.schemas.identity import Identity, IdentityClass


def make_identity(**overrides: Any) -> Identity:
    data: dict[str, Any] = {
        "source": "okta",
        "external_id": "u-1042",
        "name": "Asha Rao",
        "identity_class": IdentityClass.HUMAN,
        "owner": "it-ops",
        "raw_attributes": {"department": "finance"},
        "synthetic": True,
    }
    data.update(overrides)
    return Identity.model_validate(data)


def make_event(**overrides: Any) -> Event:
    data: dict[str, Any] = {
        "ts": "2026-03-04T10:02:11Z",
        "source_type": "idp",
        "source_id": "idp-main",
        "surface": "identity",
        "actor": {"id": "u-1042", "type": "human", "name": "a.rao"},
        "action": "login",
        "outcome": "success",
        "synthetic": True,
    }
    data.update(overrides)
    return Event.model_validate(data)


def test_fnd_03_identity_repository_create_read_update_delete(
    session_factory: sessionmaker[Session],
) -> None:
    with freeze_time("2026-03-04T10:00:00Z"), session_scope(session_factory) as session:
        created = IdentityRepository(session).add(make_identity())
    assert created.created_at == datetime(2026, 3, 4, 10, 0, tzinfo=UTC)

    with session_scope(session_factory) as session:  # a new session proves it was persisted
        fetched = IdentityRepository(session).get(created.id)
    assert fetched == created

    with freeze_time("2026-03-05T09:00:00Z"), session_scope(session_factory) as session:
        updated = IdentityRepository(session).update(
            created.model_copy(update={"name": "Asha R", "enabled": False})
        )
    assert updated.name == "Asha R"
    assert updated.enabled is False
    assert updated.created_at == created.created_at
    assert updated.updated_at == datetime(2026, 3, 5, 9, 0, tzinfo=UTC)

    with session_scope(session_factory) as session:
        repo = IdentityRepository(session)
        assert repo.get(created.id) == updated
        repo.delete(created.id)
    with session_scope(session_factory) as session:
        repo = IdentityRepository(session)
        assert repo.get(created.id) is None
        assert repo.count() == 0


def test_fnd_03_duplicate_source_and_external_id_is_a_conflict(
    session_factory: sessionmaker[Session],
) -> None:
    with session_scope(session_factory) as session:
        IdentityRepository(session).add(make_identity())

    with pytest.raises(ConflictError) as error, session_scope(session_factory) as session:
        IdentityRepository(session).add(make_identity())  # new id, same source and external id

    assert error.value.status_code == 409
    with session_scope(session_factory) as session:
        assert IdentityRepository(session).count() == 1


def test_fnd_03_missing_identity_behaviour(session_factory: sessionmaker[Session]) -> None:
    with session_scope(session_factory) as session:
        repo = IdentityRepository(session)
        assert repo.get("does-not-exist") is None
        with pytest.raises(NotFoundError):
            repo.update(make_identity(id="does-not-exist"))
        with pytest.raises(NotFoundError):
            repo.delete("does-not-exist")


def test_fnd_03_identities_can_be_found_by_source_and_external_id(
    session_factory: sessionmaker[Session],
) -> None:
    with session_scope(session_factory) as session:
        repo = IdentityRepository(session)
        added = repo.add(make_identity())
        repo.add(make_identity(external_id="u-2000", name="Other"))
        assert repo.get_by_external_id("okta", "u-1042") == added
        assert repo.get_by_external_id("okta", "nobody") is None
        assert [i.external_id for i in repo.list(limit=1)] == ["u-1042"]
        assert len(repo.list(limit=10, offset=1)) == 1


def test_fnd_03_session_scope_rolls_back_on_error(
    session_factory: sessionmaker[Session],
) -> None:
    def fail_after_adding() -> None:
        with session_scope(session_factory) as session:
            IdentityRepository(session).add(make_identity())
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        fail_after_adding()

    with session_scope(session_factory) as session:
        assert IdentityRepository(session).count() == 0


def test_fnd_03_event_round_trips_with_utc_timestamp(
    session_factory: sessionmaker[Session],
) -> None:
    event = make_event(
        ts="2026-03-04T10:02:11+05:30",
        target={"type": "user", "id": "u-1042"},
        src_ip="203.0.113.45",
        device_id="dev-77",
        geo={"country": "IN", "city": "Pune", "lat": 18.52, "lon": 73.86},
        attributes={"factor": "sms"},
        raw={"original": "record"},
    )
    text_event = make_event(raw="plain text log line")
    bare_event = make_event()

    with session_scope(session_factory) as session:
        EventRepository(session).add_many([event, text_event, bare_event])
    with session_scope(session_factory) as session:
        repo = EventRepository(session)
        assert repo.get(event.id) == event
        assert repo.get(text_event.id) == text_event
        assert repo.get(bare_event.id) == bare_event
        assert repo.get("nope") is None
        assert repo.count() == 3

    stored = EventRepository(session_factory()).get(event.id)
    assert stored is not None
    assert stored.ts == datetime(2026, 3, 4, 4, 32, 11, tzinfo=UTC)
    assert stored.ts.utcoffset() is not None


def test_fnd_03_events_for_an_actor_come_back_oldest_first(
    session_factory: sessionmaker[Session],
) -> None:
    newest = make_event(ts="2026-03-04T12:00:00Z")
    oldest = make_event(ts="2026-03-04T08:00:00Z")
    middle = make_event(ts="2026-03-04T10:00:00Z")
    other = make_event(ts="2026-03-04T09:00:00Z", actor={"id": "u-9", "type": "human", "name": "x"})

    with session_scope(session_factory) as session:
        EventRepository(session).add_many([newest, oldest, middle, other])
    with session_scope(session_factory) as session:
        found = EventRepository(session).list_for_actor("u-1042")

    assert [e.id for e in found] == [oldest.id, middle.id, newest.id]


def test_fnd_03_duplicate_event_id_is_a_conflict(session_factory: sessionmaker[Session]) -> None:
    event = make_event()
    with session_scope(session_factory) as session:
        EventRepository(session).add(event)

    with pytest.raises(ConflictError), session_scope(session_factory) as session:
        EventRepository(session).add(event)


def test_fnd_03_naive_datetimes_are_refused_by_the_column_type(engine: Engine) -> None:
    column_type = UTCDateTime()

    with pytest.raises(ValueError, match="timezone"):
        column_type.process_bind_param(datetime(2026, 3, 4, 10, 0), engine.dialect)  # noqa: DTZ001


def test_fnd_03_sqlite_connections_enforce_foreign_keys(engine: Engine) -> None:
    with engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1


def test_fnd_03_database_password_is_hidden_in_logged_urls() -> None:
    url = "postgresql://trust:s3cr3t@db.local:5432/trustgrid"

    shown = redact_db_url(url)

    assert "s3cr3t" not in shown
    assert "db.local" in shown
    assert redact_db_url("sqlite:///./data/trustgrid.db") == "sqlite:///./data/trustgrid.db"
