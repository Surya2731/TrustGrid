"""Locks shared by the routes that write in bulk.

SQLite allows a single writer. Imports and purges take this lock so a second large write queues
instead of hitting the database busy timeout and failing. PostgreSQL handles concurrent writers
natively (FND-28), so `write_lock` becomes a no-op on PostgreSQL while keeping SQLite serialized.
"""

import threading
from contextlib import AbstractContextManager, nullcontext

from sqlalchemy import Engine
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.orm import Session

bulk_write_lock = threading.Lock()


def write_lock(
    target: Session | Connection | Engine | str | None = None,
) -> AbstractContextManager[object]:
    """Serialize bulk writes on SQLite only; PostgreSQL runs writers concurrently."""
    if target is None:
        return bulk_write_lock
    if isinstance(target, str):
        backend = make_url(target).get_backend_name()
    elif isinstance(target, Session):
        backend = target.get_bind().dialect.name
    else:
        backend = target.dialect.name
    return bulk_write_lock if backend == "sqlite" else nullcontext()
