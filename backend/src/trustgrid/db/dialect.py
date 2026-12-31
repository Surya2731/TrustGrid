"""Dialect-specific SQL helpers so repositories stay portable across SQLite and PostgreSQL (FND-28).

SQLite and PostgreSQL differ in four places used by TRUSTGRID:
1. Event arrival order: SQLite exposes `events.rowid` for free; PostgreSQL uses `events.seq`
   populated by a sequence and BEFORE INSERT trigger.
2. Unicode case-folded substring search: SQLite's `lower()` handles ASCII only, so we register
   `trustgrid_fold`; PostgreSQL's `lower()` is full UTF-8 Unicode aware.
3. JSON array / field inspection on `incidents.entities` and `alerts.evidence`.
4. Append-only triggers on `audit_log`.
"""

from typing import Any

from sqlalchemy import ColumnElement, Engine, case, cast, func, literal_column, or_, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session

PG_APPEND_ONLY_STATEMENTS = (
    """
    CREATE OR REPLACE FUNCTION trustgrid_audit_log_append_only()
    RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'the audit log is append-only';
    END;
    $$ LANGUAGE plpgsql
    """.strip(),
    "DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log",
    (
        "CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION trustgrid_audit_log_append_only()"
    ),
    "DROP TRIGGER IF EXISTS audit_log_no_delete ON audit_log",
    (
        "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION trustgrid_audit_log_append_only()"
    ),
)

PG_DROP_APPEND_ONLY_STATEMENTS = (
    "DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log",
    "DROP TRIGGER IF EXISTS audit_log_no_delete ON audit_log",
    "DROP FUNCTION IF EXISTS trustgrid_audit_log_append_only()",
)

PG_EVENTS_SEQ_STATEMENTS = (
    "CREATE SEQUENCE IF NOT EXISTS events_seq_seq",
    """
    CREATE OR REPLACE FUNCTION trustgrid_events_assign_seq()
    RETURNS trigger AS $$
    BEGIN
        IF NEW.seq IS NULL THEN
            NEW.seq := nextval('events_seq_seq');
        END IF;
        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql
    """.strip(),
    "DROP TRIGGER IF EXISTS events_assign_seq ON events",
    (
        "CREATE TRIGGER events_assign_seq BEFORE INSERT ON events "
        "FOR EACH ROW EXECUTE FUNCTION trustgrid_events_assign_seq()"
    ),
)

PG_DROP_EVENTS_SEQ_STATEMENTS = (
    "DROP TRIGGER IF EXISTS events_assign_seq ON events",
    "DROP FUNCTION IF EXISTS trustgrid_events_assign_seq()",
    "DROP SEQUENCE IF EXISTS events_seq_seq",
)


def dialect_name(target: Session | Connection | Engine) -> str:
    if isinstance(target, Session):
        return target.get_bind().dialect.name
    return target.dialect.name


def is_postgresql(target: Session | Connection | Engine) -> bool:
    return dialect_name(target) == "postgresql"


def event_arrival_column(session: Session, event_seq_column: Any) -> ColumnElement[int]:
    """Monotonic insertion-order column for `events`."""
    if is_postgresql(session):
        col: ColumnElement[int] = event_seq_column
        return col
    return literal_column("events.rowid")


def contains_folded(session: Session, column: Any, needle: str) -> ColumnElement[bool]:
    """Case-insensitive substring match across Unicode alphabets."""
    folded = needle.casefold()
    if is_postgresql(session):
        found: ColumnElement[bool] = func.strpos(func.lower(column), folded) > 0
        return found
    found = func.instr(func.trustgrid_fold(column), folded) > 0
    return found


def json_array_contains_folded(session: Session, column: Any, needle: str) -> ColumnElement[bool]:
    """Whether any string element of a JSON array column contains `needle` (case-folded)."""
    if is_postgresql(session):
        arr = case(
            (func.jsonb_typeof(cast(column, JSONB)) == "array", cast(column, JSONB)),
            else_=literal_column("'[]'::jsonb"),
        )
        one = func.jsonb_array_elements_text(arr).table_valued("value")
        return select(one.c.value).where(contains_folded(session, one.c.value, needle)).exists()
    one = func.json_each(column).table_valued("value")
    return select(one.c.value).where(contains_folded(session, one.c.value, needle)).exists()


def evidence_has_people(
    session: Session, evidence_column: Any, people_key: str, person_action: str
) -> ColumnElement[bool]:
    """Whether an alert's `evidence` JSON marks registered-people data or holds that action."""
    if is_postgresql(session):
        ev = cast(evidence_column, JSONB)
        actions = case(
            (func.jsonb_typeof(ev.op("->")("actions")) == "array", ev.op("->")("actions")),
            else_=literal_column("'[]'::jsonb"),
        )
        action = func.jsonb_array_elements_text(actions).table_valued("value")
        return or_(
            func.coalesce(ev.op("->>")(people_key), "false").in_(("true", "1")),
            select(action.c.value).where(action.c.value == person_action).exists(),
        )
    action = func.json_each(evidence_column, "$.actions").table_valued("value")
    return or_(
        func.coalesce(func.json_extract(evidence_column, f"$.{people_key}"), 0) == 1,
        select(action.c.value).where(action.c.value == person_action).exists(),
    )
