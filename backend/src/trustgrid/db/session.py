"""Engines and sessions.

SQLite connections get safe pragmas: foreign keys on, a busy timeout and (for files) WAL mode and
secure_delete, so deleted personal data is overwritten rather than left in the file.
A file database creates its folder on first use. Passwords in database URLs are never logged.
"""

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from trustgrid.db.tenancy import install_tenancy


def normalize_db_url(url: str) -> URL:
    """Parse a database URL, selecting the psycopg v3 driver for bare postgresql:// URLs."""
    parsed = make_url(url)
    if parsed.drivername in ("postgresql", "postgres"):
        return parsed.set(drivername="postgresql+psycopg")
    return parsed


def redact_db_url(url: str) -> str:
    return make_url(url).render_as_string(hide_password=True)


def _secure_database_files(path: Path) -> None:
    """Keep a database file private to its owner (mode 0600), whatever the umask is.

    A folder we create is made 0700. An existing folder is left alone: it may be shared (such as
    /tmp), and the file mode already protects the contents. SQLite gives its -wal and -shm files
    the mode of the main file, so those follow; any that already exist are tightened too.
    """
    if not path.parent.exists():
        path.parent.mkdir(parents=True, mode=0o700)
        path.parent.chmod(0o700)  # mkdir's mode is trimmed by the umask; be explicit
    if not path.exists():
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    for candidate in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
        if candidate.exists() and stat.S_IMODE(candidate.stat().st_mode) & 0o077:
            candidate.chmod(0o600)


def create_db_engine(url: str) -> Engine:
    parsed = normalize_db_url(url)
    if parsed.get_backend_name() != "sqlite":
        return create_engine(parsed, pool_pre_ping=True)

    in_memory = parsed.database in (None, "", ":memory:")
    if in_memory:
        engine = create_engine(
            parsed, connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
    else:
        _secure_database_files(Path(str(parsed.database)))
        engine = create_engine(parsed, connect_args={"check_same_thread": False})

    def _set_pragmas(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=5000")
        if not in_memory:
            cursor.execute("PRAGMA journal_mode=WAL")
            # Overwrite deleted data with zeros instead of leaving it in free pages (FND-11).
            cursor.execute("PRAGMA secure_delete=ON")
        cursor.close()

    event.listen(engine, "connect", _set_pragmas)
    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    install_tenancy(factory)  # a session scoped to an organization sees only its rows
    return factory


@contextmanager
def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Commit if the block succeeds, roll back if it raises."""
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
