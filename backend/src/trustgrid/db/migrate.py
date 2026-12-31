"""Run schema migrations programmatically or from the command line.

python -m trustgrid.db.migrate upgrade [--db-url URL]
python -m trustgrid.db.migrate downgrade [--to REVISION] [--yes]   (default: one step back)
python -m trustgrid.db.migrate current

A downgrade removes tables and columns with everything in them. It says which, and goes on only
after `yes` is typed in a terminal, or with --yes.
"""

import argparse
import os
import sys
import tempfile
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from sqlalchemy import Engine, column, func, inspect, select, table

from trustgrid.core.config import DEFAULT_DB_URL
from trustgrid.core.logging import configure_logging, get_logger
from trustgrid.db.session import create_db_engine, redact_db_url

log = get_logger("trustgrid.db.migrate")


def _config(db_url: str) -> Config:
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    config.set_main_option("sqlalchemy.url", db_url.replace("%", "%%"))
    return config


def head_revision() -> str:
    head = ScriptDirectory.from_config(_config(DEFAULT_DB_URL)).get_current_head()
    if head is None:
        raise RuntimeError("No migrations found")
    return head


def current_revision(db_url: str) -> str | None:
    engine = create_db_engine(db_url)
    try:
        with engine.connect() as connection:
            return MigrationContext.configure(connection).get_current_revision()
    finally:
        engine.dispose()


def upgrade(db_url: str, revision: str = "head") -> None:
    log.info("migration_upgrade", database=redact_db_url(db_url), revision=revision)
    command.upgrade(_config(db_url), revision)


def downgrade(db_url: str, revision: str = "-1") -> None:
    log.info("migration_downgrade", database=redact_db_url(db_url), revision=revision)
    command.downgrade(_config(db_url), revision)


def _columns(engine: Engine) -> dict[str, set[str]]:
    look = inspect(engine)
    names = (name for name in look.get_table_names() if name != "alembic_version")
    return {name: {str(c["name"]) for c in look.get_columns(name)} for name in names}


def what_a_downgrade_removes(db_url: str, revision: str = "-1") -> list[str]:
    """One line for each table and column that goes, with how much is in it. The steps are tried on
    an empty database first, so this says what they really do. Changes nothing."""
    current = current_revision(db_url)
    if current is None:
        return []
    with tempfile.TemporaryDirectory(prefix="trustgrid-") as folder:
        trial = f"sqlite:///{Path(folder).as_posix()}/trial.db"
        command.upgrade(_config(trial), current)
        engine = create_db_engine(trial)
        try:
            before = _columns(engine)
            command.downgrade(_config(trial), revision)
            after = _columns(engine)
        finally:
            engine.dispose()
    lines = []
    engine = create_db_engine(db_url)
    try:
        there = _columns(engine)
        with engine.connect() as connection:
            for name in sorted(before.keys() & there.keys()):
                if name not in after:
                    rows = connection.scalar(select(func.count()).select_from(table(name))) or 0
                    lines.append(f"table {name} ({_count(rows, 'row')})")
                    continue
                for gone in sorted((before[name] - after[name]) & there[name]):
                    held = select(func.count(column(gone))).select_from(table(name))
                    values = _count(connection.scalar(held) or 0, "value")
                    lines.append(f"column {gone} of table {name} ({values})")
    finally:
        engine.dispose()
    return lines


def _count(number: int, what: str) -> str:
    return f"{number:,} {what}{'' if number == 1 else 's'}"


def _agreed(db_url: str, revision: str) -> bool:
    """Say what a downgrade removes and ask. False: leave everything as it is."""
    lost = what_a_downgrade_removes(db_url, revision)
    say = [f"This takes the database {redact_db_url(db_url)} back to an older version."]
    say += ["It removes, with everything in them:", *(f"  {line}" for line in lost)] if lost else []
    say += ["This cannot be undone. Make a copy of the database first."]
    print("\n".join(say), file=sys.stderr)  # noqa: T201
    if not sys.stdin.isatty():
        print("error: nothing was changed. To go on, add --yes", file=sys.stderr)  # noqa: T201
        return False
    print("Type yes to go on: ", end="", file=sys.stderr, flush=True)  # noqa: T201
    if sys.stdin.readline().strip().lower() != "yes":
        print("Nothing was changed.", file=sys.stderr)  # noqa: T201
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trustgrid.db.migrate", description=__doc__)
    parser.add_argument("action", choices=["upgrade", "downgrade", "current"])
    parser.add_argument("--db-url", default=os.environ.get("TRUSTGRID_DB_URL", DEFAULT_DB_URL))
    parser.add_argument("--to", default=None, help="target revision (downgrade default: -1)")
    parser.add_argument("--yes", action="store_true", help="downgrade without asking")
    args = parser.parse_args(argv)

    configure_logging(stream=sys.stderr)
    if args.action == "upgrade":
        upgrade(args.db_url, args.to or "head")
    elif args.action == "downgrade":
        revision = args.to or "-1"
        try:
            if not args.yes and not _agreed(args.db_url, revision):
                return 1
            downgrade(args.db_url, revision)
        except CommandError as error:  # e.g. there is no such version
            print(f"error: {error}", file=sys.stderr)  # noqa: T201
            return 1
    print(f"database revision: {current_revision(args.db_url) or 'none'}")  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
