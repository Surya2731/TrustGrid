"""Copy every table from one TRUSTGRID database to another, e.g. SQLite to PostgreSQL (FND-28).

    python -m trustgrid.db.copy --from sqlite:///./data/trustgrid.db --to postgresql://...

Upgrades the target database to the latest migration, copies every table in foreign-key order,
preserves `audit_log.seq` and `events.seq` (reading SQLite's `events.rowid` when `events.seq` is
empty), advances PostgreSQL sequences so later inserts never collide, and verifies every table's
row count.
"""

import argparse
import sys
from typing import Any

from sqlalchemy import Engine, Table, func, insert, literal_column, select, text

import trustgrid.db.models  # noqa: F401 - register every table on Base.metadata
from trustgrid.core.logging import configure_logging, get_logger
from trustgrid.db.base import Base
from trustgrid.db.migrate import upgrade
from trustgrid.db.session import create_db_engine, normalize_db_url, redact_db_url
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID

log = get_logger("trustgrid.db.copy")
_CHUNK = 1000


class CopyError(RuntimeError):
    """Raised when copying a database cannot proceed safely."""


def _table_count(engine: Engine, table: Table) -> int:
    with engine.connect() as conn:
        return int(conn.scalar(select(func.count()).select_from(table)) or 0)


def _target_has_data(engine: Engine) -> list[str]:
    """Tables in target that already hold rows (ignoring only the single seeded Default org)."""
    non_empty: list[str] = []
    with engine.connect() as conn:
        for table in Base.metadata.sorted_tables:
            count = int(conn.scalar(select(func.count()).select_from(table)) or 0)
            if count == 0:
                continue
            if table.name == "organizations" and count == 1:
                only = conn.scalar(select(table.c.id))
                if only == DEFAULT_ORGANIZATION_ID:
                    continue
            non_empty.append(f"{table.name} ({count})")
    return non_empty


def _read_rows(engine: Engine, table: Table) -> list[dict[str, Any]]:
    with engine.connect() as conn:
        if table.name == "events" and engine.dialect.name == "sqlite":
            cols = list(table.columns)
            rowid: Any = literal_column("rowid").label("_sqlite_rowid")
            stmt = select(*cols, rowid).order_by(literal_column("rowid"))
            rows: list[dict[str, Any]] = []
            for mapping in conn.execute(stmt).mappings():
                row = {c.name: mapping[c.name] for c in cols}
                if row.get("seq") is None:
                    row["seq"] = int(mapping["_sqlite_rowid"])
                rows.append(row)
            return rows
        order = list(table.primary_key.columns)
        stmt = select(table).order_by(*order) if order else select(table)
        return [dict(m) for m in conn.execute(stmt).mappings()]


def _advance_pg_sequences(target: Engine) -> None:
    if target.dialect.name != "postgresql":
        return
    with target.begin() as conn:
        audit_max = conn.scalar(text("SELECT MAX(seq) FROM audit_log"))
        if audit_max is not None:
            conn.execute(
                text("SELECT setval(pg_get_serial_sequence('audit_log', 'seq'), :val, true)"),
                {"val": int(audit_max)},
            )
        events_max = conn.scalar(text("SELECT MAX(seq) FROM events"))
        if events_max is not None:
            conn.execute(
                text("SELECT setval('events_seq_seq', :val, true)"),
                {"val": int(events_max)},
            )


def copy_database(source_url: str, target_url: str) -> dict[str, int]:
    """Copy all rows from `source_url` into an empty (or freshly migrated) `target_url`."""
    if normalize_db_url(source_url) == normalize_db_url(target_url):
        raise CopyError("Source and target databases must be different")

    upgrade(target_url)
    source = create_db_engine(source_url)
    target = create_db_engine(target_url)
    try:
        occupied = _target_has_data(target)
        if occupied:
            raise CopyError(
                "Target database is not empty; refusing to overwrite: " + ", ".join(occupied)
            )
        counts: dict[str, int] = {}
        with target.begin() as conn:
            # Remove the Default org seeded by migration 0013 so source organizations copy cleanly.
            orgs = Base.metadata.tables["organizations"]
            conn.execute(orgs.delete())
            for table in Base.metadata.sorted_tables:
                rows = _read_rows(source, table)
                for start in range(0, len(rows), _CHUNK):
                    conn.execute(insert(table), rows[start : start + _CHUNK])
                counts[table.name] = len(rows)

        _advance_pg_sequences(target)

        # Verify every table's row count matches the source.
        mismatches = []
        for table in Base.metadata.sorted_tables:
            got = _table_count(target, table)
            if got != counts[table.name]:
                mismatches.append(f"{table.name}: expected {counts[table.name]}, got {got}")
        if mismatches:
            raise CopyError("Row count verification failed: " + "; ".join(mismatches))

        log.info(
            "database_copied",
            source=redact_db_url(source_url),
            target=redact_db_url(target_url),
            tables=len(counts),
            rows=sum(counts.values()),
        )
        return counts
    finally:
        source.dispose()
        target.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trustgrid.db.copy", description=__doc__)
    parser.add_argument("--from", dest="source", required=True, help="Source database URL")
    parser.add_argument("--to", dest="target", required=True, help="Target database URL")
    args = parser.parse_args(argv)
    configure_logging(stream=sys.stderr)
    try:
        counts = copy_database(args.source, args.target)
    except CopyError as error:
        print(f"error: {error}", file=sys.stderr)  # noqa: T201
        return 1
    non_zero = sum(1 for c in counts.values() if c > 0)
    print(f"copied {sum(counts.values()):,} rows across {non_zero} tables")  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
