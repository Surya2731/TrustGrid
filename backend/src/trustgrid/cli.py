"""Command-line administration.

    python -m trustgrid.cli create-user --email you@example.com --role admin
    python -m trustgrid.cli unlock-user --email you@example.com
    python -m trustgrid.cli set-password --email you@example.com

There is no default account and no default password: the first user is created here, with a
password typed at a prompt (or piped in with --password-stdin).
"""

import argparse
import getpass
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime

from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from trustgrid.auth.user_admin import set_password, unlock
from trustgrid.auth.users import create_user
from trustgrid.core.config import DEFAULT_DB_URL
from trustgrid.core.errors import ConflictError, NotFoundError
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope
from trustgrid.schemas.user import Role


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Password: ")
    if getpass.getpass("Repeat password: ") != first:
        raise ValueError("The passwords do not match")
    return first


def _new_password(args: argparse.Namespace) -> str:
    password = _read_password(args.password_stdin)
    if not password:
        raise ValueError("A password is required")
    return password


@contextmanager
def _database(url: str) -> Iterator[Session]:
    engine = create_db_engine(url)
    try:
        with session_scope(make_session_factory(engine)) as session:
            yield session
    except OperationalError:
        raise RuntimeError(
            "The database is not ready. Run: python -m trustgrid.db.migrate upgrade"
        ) from None
    finally:
        engine.dispose()


def _create_user(args: argparse.Namespace) -> None:
    password = _new_password(args)
    with _database(args.db_url) as session:
        user = create_user(session, args.email, password, Role(args.role), args.organization)
    print(f"created user {user.email} (role {user.role.value})")  # noqa: T201


def _unlock_user(args: argparse.Namespace) -> None:
    with _database(args.db_url) as session:
        was = unlock(session, args.email)
    if was.locked_until is not None and was.locked_until > datetime.now(UTC):
        text = f"unlocked {was.email}: they can sign in again now"
    elif was.failed_attempts:
        text = f"{was.email} was not locked; the count of failed sign-ins starts again"
    else:
        text = f"{was.email} was not locked; nothing was changed"
    if not was.is_active:
        text += ". The account is switched off, so they still cannot sign in"
    print(text)  # noqa: T201


def _set_password(args: argparse.Namespace) -> None:
    password = _new_password(args)
    with _database(args.db_url) as session:
        user = set_password(session, args.email, password)
    print(f"{user.email} has a new password, and is signed out everywhere")  # noqa: T201


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trustgrid.cli", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-user", help="create a user account")
    create.add_argument("--email", required=True)
    create.add_argument("--role", choices=[r.value for r in Role], default=Role.VIEWER.value)
    create.add_argument(
        "--organization",
        default=None,
        help="organization id (required for the enterprise and customer roles)",
    )
    create.set_defaults(action=_create_user)
    unlocking = commands.add_parser(
        "unlock-user", help="let somebody sign in again after too many wrong passwords"
    )
    unlocking.add_argument("--email", required=True)
    unlocking.set_defaults(action=_unlock_user)
    setting = commands.add_parser("set-password", help="give an account a new password")
    setting.add_argument("--email", required=True)
    setting.set_defaults(action=_set_password)
    for one in (create, setting):
        one.add_argument(
            "--password-stdin", action="store_true", help="read the password from stdin"
        )
    for one in (create, unlocking, setting):
        one.add_argument("--db-url", default=os.environ.get("TRUSTGRID_DB_URL", DEFAULT_DB_URL))
    args = parser.parse_args(argv)
    try:
        args.action(args)
        return 0
    except ConflictError:
        print("error: a user with this email already exists", file=sys.stderr)  # noqa: T201
    except (ValueError, RuntimeError, NotFoundError) as error:
        print(f"error: {error}", file=sys.stderr)  # noqa: T201
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
