"""TEL-02: the demo estate carries logs from every parser and a quarantine to look at."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from helpers import make_app
from trustgrid.datagen.demo import build_demo, load_demo, load_everything
from trustgrid.datagen.demo_logs import ATTACK_SOURCES, SOURCES, build_demo_logs
from trustgrid.db.models import EventRecord, QuarantineRecord
from trustgrid.db.repositories import PurgeRepository, QuarantineRepository
from trustgrid.db.session import session_scope
from trustgrid.detect.reference import lists_by_organization
from trustgrid.detect.service import run_rules
from trustgrid.detect.store import RuleStore
from trustgrid.incidents.auto import builtin_rules
from trustgrid.ingest.logs import PARSERS

NOW = datetime(2026, 11, 18, 12, 0, tzinfo=UTC)


def loaded():  # type: ignore[no-untyped-def]
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, NOW, profile="small"))
        session.commit()
    return app


def test_tel_02_every_parser_has_a_demo_file_and_the_files_do_not_change() -> None:
    first, second = build_demo_logs(NOW), build_demo_logs(NOW)

    base = [f for f in first if f.source_id in SOURCES.values()]
    assert [f.parser for f in base] == list(PARSERS)
    assert {f.parser: f.source_id for f in base} == SOURCES
    assert {f.source_id for f in first} == set(SOURCES.values()) | set(ATTACK_SOURCES.values())
    assert [f.data for f in first] == [f.data for f in second]


def test_tel_02_the_demo_has_events_from_every_log_source() -> None:
    app = loaded()

    with session_scope(app.state.session_factory) as session:
        sources = dict(
            session.execute(
                select(EventRecord.source_id, func.count())
                .where(EventRecord.source_id.in_(list(SOURCES.values())))
                .group_by(EventRecord.source_id)
            ).all()
        )
        real = session.scalar(
            select(func.count()).select_from(EventRecord).where(EventRecord.synthetic.is_(False))
        )

    assert set(sources) == set(SOURCES.values())
    assert all(count >= 2 for count in sources.values())
    assert real == 0  # all of it is marked as demo data


def test_tel_02_the_demo_quarantine_shows_several_different_reasons() -> None:
    app = loaded()

    with session_scope(app.state.session_factory) as session:
        repository = QuarantineRepository(session)
        reasons = repository.reason_counts()
        items, total = repository.search(page_size=200)

    assert total >= 10
    assert {"not_json", "bad_timestamp", "missing_actor", "timestamp_in_future"} <= set(reasons)
    assert all(item.synthetic for item in items)
    assert {item.parser for item in items} >= {"okta", "squid", "cloudtrail"}


def test_tel_02_purging_the_demo_removes_its_events_and_quarantine() -> None:
    app = loaded()

    with session_scope(app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("synthetic", None)
        session.commit()
    with session_scope(app.state.session_factory) as session:
        left = (
            session.scalar(select(func.count()).select_from(EventRecord)),
            session.scalar(select(func.count()).select_from(QuarantineRecord)),
        )

    assert left == (0, 0)


def alerts_by_rule(app) -> dict[str, set[str]]:  # type: ignore[no-untyped-def]
    """Who each built-in rule names, over the last week of every organization in the demo."""
    entries, problems = RuleStore(builtin_rules()).current()
    assert problems == []
    with session_scope(app.state.session_factory) as session:
        result = run_rules(
            session,
            [(entry.rule, entry.version) for entry in entries],
            NOW - timedelta(days=7),
            NOW,
            1_000_000,
            lists=lists_by_organization(session, app.state.settings, NOW),
        )
    assert not result.truncated
    found: dict[str, set[str]] = {entry.rule.id: set() for entry in entries}
    for item in result.alerts:
        found[item.alert.rule_id].add(item.alert.entity)
    return found


def test_tel_05_every_shipped_rule_has_something_to_find_in_the_demo() -> None:
    """Each built-in rule fires at least once on the demo as `make demo` loads it: three
    organizations, with the attack stories of the last days in them."""
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_everything(session, NOW, seed=42, profile="small", scenario="SC-01")

    assert {rule_id for rule_id, who in alerts_by_rule(app).items() if not who} == set()


def test_tel_05_the_demo_logs_show_what_each_of_their_attacks_was_written_for() -> None:
    entities = alerts_by_rule(loaded())
    aws = "arn:aws:iam::123456789012:user/"
    assert entities["DR-001"] == {"viktor.hale@example.test"}  # Austin, then Lagos
    assert entities["DR-002"] == {"00unoah000000000004"}  # four denied prompts, then in
    assert entities["DR-003"] == {"sess-hijack-1"}
    assert entities["DR-007"] == {"maya.patel"}  # the brute-forced account
    assert entities["DR-007B"] == {"192.0.2.99"}  # the address that sprayed
    assert entities["DR-009"] == {f"{aws}dev.rao"}
    assert entities["DR-011"] == {"00usvcbackup0000001", "build-farm"}
    assert entities["DR-013"] == {f"{aws}ana.reyes"}  # 160 reads against about 3 an hour
    assert entities["DR-016"] == entities["DR-017"] == {f"{aws}dev.rao"}
    assert entities["DR-028"] == {"00uliam000000000003"}  # five devices in forty minutes
