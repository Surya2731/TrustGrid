"""TEL-02: the ingest pipeline end to end against the database."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import func, select

from helpers import make_app
from trustgrid.db.models import EventRecord, QuarantineRecord
from trustgrid.db.repositories import EventRepository, QuarantineRepository
from trustgrid.db.session import session_scope
from trustgrid.ingest.event_service import EventIngestService
from trustgrid.schemas.ingest import REPORTED_ERRORS

DATA = Path(__file__).parent.parent / "data" / "logs"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)


def okta_line(n: int, **changes: object) -> str:
    event: dict[str, object] = {
        "uuid": f"e-{n}",
        "published": "2026-12-01T08:00:00.000Z",
        "eventType": "user.session.start",
        "actor": {
            "id": f"u{n % 500}",
            "type": "User",
            "alternateId": f"user{n % 500}@example.test",
        },
        "client": {"ipAddress": "203.0.113.10"},
        "outcome": {"result": "SUCCESS"},
    }
    event.update(changes)
    return json.dumps(event)


def run(app, parser: str, data: bytes, **kw):  # type: ignore[no-untyped-def]
    with session_scope(app.state.session_factory) as session:
        report = EventIngestService(session, app.state.settings).run(
            parser=parser, source_id=kw.pop("source_id", "okta-prod"), data=data, now=NOW, **kw
        )
        session.commit()
    return report


def counts(app) -> tuple[int, int]:  # type: ignore[no-untyped-def]
    with session_scope(app.state.session_factory) as session:
        return (
            session.scalar(select(func.count()).select_from(EventRecord)) or 0,
            session.scalar(select(func.count()).select_from(QuarantineRecord)) or 0,
        )


def test_tel_02_a_good_file_is_saved_in_full() -> None:
    app = make_app()

    report = run(app, "okta", (DATA / "okta" / "sample.json").read_bytes())

    assert (report.received, report.accepted, report.duplicates, report.quarantined) == (4, 4, 0, 0)
    assert report.errors == []
    assert report.truncated is False
    assert counts(app) == (4, 0)
    with session_scope(app.state.session_factory) as session:
        events = EventRepository(session).list_for_actor("00u1abcd2efGhIjK3l4m")
    assert [e.action for e in events] == ["login", "login"]
    assert events[0].ts == datetime(2026, 12, 1, 8, 15, 30, 123000, tzinfo=UTC)


def test_tel_02_t03_invalid_records_are_quarantined_with_a_reason_and_the_rest_is_saved() -> None:
    app = make_app()
    lines = [
        okta_line(1),
        "{broken json",
        okta_line(2, published="not a time"),
        okta_line(3, published="2030-01-01T00:00:00Z"),
        okta_line(4, actor={}),
        okta_line(5, eventType=""),
        okta_line(6, client={"ipAddress": "1.2.3.4"}),
        '["a list, not an object"]',
        okta_line(7),
    ]

    report = run(app, "okta", "\n".join(lines).encode())

    assert report.received == 9
    assert report.accepted == 3
    assert report.quarantined == 6
    assert report.quarantine_stored == 6
    assert report.reasons == {
        "bad_timestamp": 1,
        "missing_field": 1,  # eventType: ""
        "missing_actor": 1,
        "not_an_object": 1,
        "not_json": 1,
        "timestamp_in_future": 1,
    }
    assert [(e.line, e.reason) for e in report.errors] == [
        (2, "not_json"),
        (3, "bad_timestamp"),
        (4, "timestamp_in_future"),
        (5, "missing_actor"),
        (6, "missing_field"),
        (8, "not_an_object"),
    ]
    assert counts(app) == (3, 6)
    with session_scope(app.state.session_factory) as session:
        items, total = QuarantineRepository(session).search(reason="missing_actor")
    assert total == 1
    assert items[0].line == 5
    assert items[0].source_id == "okta-prod"
    assert items[0].record
    assert items[0].quarantined_at == NOW


def test_tel_02_sending_the_same_file_again_adds_nothing() -> None:
    app = make_app()
    data = "\n".join(okta_line(n) for n in range(30)).encode()

    first = run(app, "okta", data)
    again = run(app, "okta", data)

    assert (first.accepted, first.duplicates) == (30, 0)
    assert (again.accepted, again.duplicates, again.received) == (0, 30, 30)
    assert counts(app) == (30, 0)


def test_tel_02_the_same_line_twice_in_one_file_is_one_event() -> None:
    app = make_app()

    report = run(app, "okta", f"{okta_line(1)}\n{okta_line(1)}\n{okta_line(2)}\n".encode())

    assert (report.accepted, report.duplicates) == (2, 1)


def test_tel_02_the_same_content_from_another_source_is_a_separate_event() -> None:
    app = make_app()
    data = okta_line(1).encode()

    run(app, "okta", data, source_id="okta-prod")
    other = run(app, "okta", data, source_id="okta-dev")

    assert other.accepted == 1
    assert counts(app) == (2, 0)


def test_tel_02_a_time_without_a_zone_follows_the_zone_given() -> None:
    from zoneinfo import ZoneInfo

    app = make_app()
    line = json.dumps(
        {"EventID": 1, "UtcTime": "2026-12-01 10:00:00", "User": "CORP\\ana", "Image": "a.exe"}
    )

    run(app, "sysmon", line.encode(), source_id="sysmon-fin", zone=ZoneInfo("Asia/Kolkata"))

    with session_scope(app.state.session_factory) as session:
        stored = session.scalars(select(EventRecord)).one()
    assert stored.ts == datetime(2026, 12, 1, 4, 30, tzinfo=UTC)
    assert stored.attributes["time_zone_assumed"] == "Asia/Kolkata"


def test_tel_02_a_parse_error_keeps_no_content_and_a_rejected_record_keeps_its_original() -> None:
    app = make_app()
    secret = "SuperSecretValue-ABC123"
    lines = [f"{{not json {secret}", okta_line(1, published="nope", note=secret)]

    report = run(app, "okta", "\n".join(lines).encode())

    assert secret not in repr(report)
    with session_scope(app.state.session_factory) as session:
        items, _ = QuarantineRepository(session).search()
    by_line = {i.line: i for i in items}
    assert by_line[1].record is None
    assert secret not in repr(by_line[1])
    assert isinstance(by_line[2].record, dict)
    assert by_line[2].record["note"] == secret


def test_tel_02_the_report_lists_the_first_hundred_problems_but_counts_all() -> None:
    app = make_app()
    data = "\n".join(okta_line(n, published="bad") for n in range(REPORTED_ERRORS + 40)).encode()

    report = run(app, "okta", data)

    assert report.quarantined == REPORTED_ERRORS + 40
    assert len(report.errors) == REPORTED_ERRORS
    assert report.reasons == {"bad_timestamp": REPORTED_ERRORS + 40}


def test_tel_02_the_quarantine_has_a_cap_and_the_overflow_is_counted_not_stored() -> None:
    app = make_app(quarantine_max_rows=25)
    data = "\n".join(okta_line(n, published="bad") for n in range(40)).encode()

    first = run(app, "okta", data)
    second = run(app, "okta", data)

    assert (first.quarantined, first.quarantine_stored) == (40, 25)
    assert (second.quarantined, second.quarantine_stored) == (40, 0)
    assert counts(app) == (0, 25)


def test_tel_02_the_record_limit_is_reported() -> None:
    app = make_app(ingest_max_records=10)

    report = run(app, "okta", "\n".join(okta_line(n) for n in range(25)).encode())

    assert (report.truncated, report.received, report.accepted) == (True, 10, 10)


def test_tel_02_every_parser_sample_goes_through_the_pipeline() -> None:
    app = make_app()
    files = {
        "okta": "sample.json",
        "entra_signin": "sample.json",
        "entra_audit": "sample.json",
        "google_workspace": "sample.json",
        "cloudtrail": "sample.json",
        "github_audit": "sample.ndjson",
        "sysmon": "sample.ndjson",
        "squid": "sample.log",
        "vcenter": "sample.json",
    }
    reports = {
        name: run(app, name, (DATA / name / file).read_bytes(), source_id=f"{name}-1")
        for name, file in files.items()
    }

    assert {n: r.quarantined for n, r in reports.items()} == {
        n: (1 if n == "sysmon" else 0) for n in files
    }
    assert reports["google_workspace"].accepted == 4  # one event each, three activities
    assert sum(r.accepted for r in reports.values()) == counts(app)[0]


@pytest.mark.parametrize("kind", ["real", "synthetic"])
def test_tel_02_a_purge_removes_ingested_events_and_their_quarantine(kind: str) -> None:
    from trustgrid.db.repositories import PurgeRepository

    app = make_app()
    synthetic = kind == "synthetic"
    data = f"{okta_line(1)}\n{okta_line(2, published='bad')}\n".encode()
    with session_scope(app.state.session_factory) as session:
        report = EventIngestService(session, app.state.settings).run(
            parser="okta", source_id="okta-prod", data=data, now=NOW, synthetic=synthetic
        )
        session.commit()
    assert (report.accepted, report.quarantine_stored) == (1, 1)

    with session_scope(app.state.session_factory) as session:
        dataset = PurgeRepository(session)
        assert [d.events for d in dataset.datasets()] == [1]
        _, _, events = dataset.delete_dataset(
            "synthetic" if synthetic else "real", None if synthetic else "okta-prod"
        )
        session.commit()

    assert events == 1
    assert counts(app) == (0, 0)


def test_tel_02_a_real_purge_of_another_source_leaves_the_events_alone() -> None:
    from trustgrid.db.repositories import PurgeRepository

    app = make_app()
    run(app, "okta", okta_line(1).encode(), source_id="okta-prod")

    with session_scope(app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("real", "entra-prod")
        session.commit()

    assert counts(app) == (1, 0)
