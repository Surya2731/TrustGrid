"""The password of the demo logins is in the README, so in production no account may have it."""

import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import inspect
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from trustgrid.auth.passwords import verify_password
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConfigError
from trustgrid.datagen.demo import DEMO_PASSWORD
from trustgrid.db.auth_repository import UserRepository

SHOWN = 20  # addresses in the message


def refuse_published_password(sessions: Callable[[], Session], settings: Settings) -> None:
    """In production: raise ConfigError while an active account still has the published password.

    Every password is tried, because each hash has a salt of its own. That takes a moment for each
    account, and only at the start."""
    if settings.env != "prod":
        return
    try:
        with sessions() as session:
            if not inspect(session.connection()).has_table("users"):
                return  # no tables yet, so nobody who could sign in
            accounts = UserRepository(session).active_passwords()
    except SQLAlchemyError as error:
        raise ConfigError(
            "Not started: the accounts could not be read to make sure that none has the published "
            f"demo password ({type(error).__name__}). Check TRUSTGRID_DB_URL and the database."
        ) from None
    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        published = pool.map(lambda one: verify_password(one[1], DEMO_PASSWORD), accounts)
        found = [email for (email, _), bad in zip(accounts, published, strict=True) if bad]
    if not found:
        return
    more = f" and {len(found) - SHOWN} more" if len(found) > SHOWN else ""
    raise ConfigError(
        "Not started: TRUSTGRID_ENV is prod, and these accounts still have the password of the "
        f"published demo: {', '.join(found[:SHOWN])}{more}. If this is a demo database, set "
        "TRUSTGRID_DB_URL to a new one. Otherwise give each account a password of its own: "
        "`make set-password EMAIL=address`, or without make "
        "`python -m trustgrid.cli set-password --email address`."
    )
