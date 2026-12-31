"""Command line for the generator: print a summary, write a fixture file, or load the database."""

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.exc import OperationalError

from trustgrid.core.config import (
    DEFAULT_DB_URL,
    Settings,
    get_settings,
    real_data_mode_requested,
)
from trustgrid.core.errors import AppError, ConfigError
from trustgrid.datagen.demo import (
    DEMO_CUSTOMERS,
    DEMO_ENTERPRISES,
    DEMO_PASSWORD,
    DEMO_STAFF,
    load_everything,
)
from trustgrid.datagen.generator import PROFILES, SCENARIOS, Dataset, generate
from trustgrid.datagen.loader import load_into_database
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope


def _summary(dataset: Dataset) -> str:
    attack = sum(1 for v in dataset.labels.values() if v == "attack")
    benign = len(dataset.labels) - attack
    sources = sorted({e.source_type.value for e in dataset.events})
    lines = [
        f"seed {dataset.seed}, profile {dataset.profile}, scenario {dataset.scenario or 'none'}",
        f"identities: {len(dataset.identities)}",
        f"permission grants: {len(dataset.grants)}",
        f"events: {len(dataset.events)} ({benign} benign, {attack} attack)",
        f"sources: {', '.join(sources)}",
        f"first event: {dataset.events[0].ts.isoformat()}",
        f"last event:  {dataset.events[-1].ts.isoformat()}",
    ]
    if dataset.expected.get("rules"):
        lines.append(f"expected rules: {', '.join(dataset.expected['rules'])}")
    return "\n".join(lines)


def _settings() -> Settings | None:
    """The app's settings when they are complete: the demo can be loaded without them."""
    try:
        return get_settings()
    except ConfigError:
        return None


def _demo(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="trustgrid.datagen demo",
        description="Load the demo estate: three organizations and one login for every role.",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--profile", default="medium", help=f"one of: {', '.join(PROFILES)}")
    parser.add_argument("--scenario", default="SC-01", help=f"one of: {', '.join(SCENARIOS)}")
    parser.add_argument("--db-url", default=os.environ.get("TRUSTGRID_DB_URL", DEFAULT_DB_URL))
    args = parser.parse_args(argv)
    if os.environ.get("TRUSTGRID_ENV", "dev").strip().lower() == "prod":
        print(
            "error: the demo logins are published, so the demo is not loaded in production",
            file=sys.stderr,
        )  # noqa: T201
        return 1
    if real_data_mode_requested():
        print(
            "error: real-data mode is on, so demo data is not loaded into this database",
            file=sys.stderr,
        )  # noqa: T201
        return 1
    if args.profile not in PROFILES or args.scenario not in SCENARIOS:
        print("error: unknown profile or scenario", file=sys.stderr)  # noqa: T201
        return 2
    engine = create_db_engine(args.db_url)
    try:
        with session_scope(make_session_factory(engine)) as session:
            lines = load_everything(
                session,
                datetime.now(UTC),
                seed=args.seed,
                profile=args.profile,
                scenario=args.scenario,
                settings=_settings(),
            )
    except OperationalError:
        print("error: the database is not ready. Run: make migrate", file=sys.stderr)  # noqa: T201
        return 1
    except (AppError, ValueError) as error:
        message = getattr(error, "message", str(error))
        print(f"error: {message}. The demo is probably already loaded.", file=sys.stderr)  # noqa: T201
        return 1
    finally:
        engine.dispose()
    print("Demo loaded:")  # noqa: T201
    for line in lines:
        print(f"  {line}")  # noqa: T201
    print(f"Logins (password {DEMO_PASSWORD}):")  # noqa: T201
    for email, role in DEMO_STAFF:
        print(f"  {email:<28} {role.value}")  # noqa: T201
    for _name, email in DEMO_ENTERPRISES:
        print(f"  {email:<28} enterprise")  # noqa: T201
    for _name, email, _offset in DEMO_CUSTOMERS:
        print(f"  {email:<28} customer")  # noqa: T201
    return 0


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if arguments[:1] == ["demo"]:
        return _demo(arguments[1:])
    parser = argparse.ArgumentParser(prog="trustgrid.datagen", description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--profile", default="medium", help=f"one of: {', '.join(PROFILES)}")
    parser.add_argument("--scenario", default=None, help=f"one of: {', '.join(SCENARIOS)}")
    parser.add_argument("--out", type=Path, help="write the fixture file (JSON) here")
    parser.add_argument("--load", action="store_true", help="store the data in the database")
    parser.add_argument("--db-url", default=os.environ.get("TRUSTGRID_DB_URL", DEFAULT_DB_URL))
    args = parser.parse_args(arguments)

    try:
        dataset = generate(seed=args.seed, profile=args.profile, scenario=args.scenario)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)  # noqa: T201
        return 2

    print(_summary(dataset))  # noqa: T201
    if args.out:
        args.out.write_text(json.dumps(dataset.to_fixture(), indent=2) + "\n")
        print(f"wrote {args.out}")  # noqa: T201
    if args.load and real_data_mode_requested():
        print(  # noqa: T201
            "error: real-data mode is on, so demo data is not loaded into this database",
            file=sys.stderr,
        )
        return 1
    if args.load:
        engine = create_db_engine(args.db_url)
        try:
            with session_scope(make_session_factory(engine)) as session:
                load_into_database(session, dataset)
        except OperationalError:
            print(  # noqa: T201
                "error: the database is not ready. Run: make migrate", file=sys.stderr
            )
            return 1
        except AppError as error:
            print(  # noqa: T201
                f"error: {error.message}. Data for this seed is probably already loaded.",
                file=sys.stderr,
            )
            return 1
        finally:
            engine.dispose()
        print("loaded into the database")  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
