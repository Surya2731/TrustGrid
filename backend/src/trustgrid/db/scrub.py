"""Empty SQLite's write-ahead log, so that deleted values do not stay behind in it (FND-11).

Deleted pages are zeroed in the database file (secure_delete, see db/session.py), but the log keeps
what was written earlier until it is folded into that file. SQLite cannot do that while anybody
still reads an older state, an export for example. It then answers "busy" and leaves everything
where it was. So the answer is checked, it is tried again for a moment, and if that does not help
either the database is marked and `scrub_again` does it later: call that every few seconds.
"""

import threading
import time
from weakref import WeakSet

from sqlalchemy import Engine

from trustgrid.core.logging import get_logger

log = get_logger("trustgrid.scrub")
PATIENCE_SECONDS = 2.0  # what a deletion waits for readers
_WAIT_MS = 100  # for one try: SQLite keeps everybody else from writing while it waits
_BETWEEN_SECONDS = 0.1

_lock = threading.Lock()
_waiting: WeakSet[Engine] = WeakSet()
# A server that was stopped while a scrub was waiting has forgotten it, so the first call of
# `scrub_again` for a database always does it. It takes no time when there is nothing to do.
_seen: WeakSet[Engine] = WeakSet()


def _is_file(engine: Engine) -> bool:
    return engine.dialect.name == "sqlite" and engine.url.database not in (None, "", ":memory:")


def _emptied(engine: Engine) -> bool:
    with engine.connect() as connection:
        before = connection.exec_driver_sql("PRAGMA busy_timeout").scalar_one()
        connection.exec_driver_sql(f"PRAGMA busy_timeout={_WAIT_MS}")
        try:
            busy = connection.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)").one()[0]
        finally:  # the connection goes back to the pool
            connection.exec_driver_sql(f"PRAGMA busy_timeout={int(before)}")
    return not busy


def scrub(engine: Engine) -> bool:
    """Call after the deletion is committed. False: somebody is still reading, and it is marked to
    be done later. True for a database that is not a file: it has no log."""
    if not _is_file(engine):
        return True
    with _lock:  # marked first: if this is interrupted, it is still done later
        _waiting.add(engine)
    until = time.monotonic() + PATIENCE_SECONDS
    while not _emptied(engine):
        if time.monotonic() >= until:
            log.warning("database_scrub_put_off")
            return False
        time.sleep(_BETWEEN_SECONDS)
    with _lock:
        _waiting.discard(engine)
    return True


def is_waiting(engine: Engine) -> bool:
    with _lock:
        return engine in _waiting


def scrub_again(engine: Engine) -> int:
    """Do what was put off, with a single try. Returns 1 when the log was emptied and 0 when there
    was nothing to do or somebody is still reading."""
    if not _is_file(engine):
        return 0
    with _lock:
        if engine in _seen and engine not in _waiting:
            return 0
        _seen.add(engine)
        _waiting.add(engine)
    if not _emptied(engine):
        return 0
    with _lock:
        _waiting.discard(engine)
    log.info("database_scrubbed")
    return 1
