"""Which organizations detection must look at again because a purge took alerts from them (FND-11).

What is left of an alert's events may still be worth an alert, but nothing new arrives that would
make detection look. In memory, like everything the detector remembers: after a restart it looks
again anyway.
"""

import threading
from datetime import datetime
from weakref import WeakKeyDictionary

from sqlalchemy import Engine

_guard = threading.Lock()
_wanted: WeakKeyDictionary[Engine, dict[str, datetime]] = WeakKeyDictionary()


def ask(engine: Engine, organization_id: str, since: datetime) -> None:
    with _guard:
        mine = _wanted.setdefault(engine, {})
        mine[organization_id] = min(since, mine.get(organization_id, since))


def asked(engine: Engine, organization_id: str) -> bool:
    with _guard:
        return organization_id in _wanted.get(engine, {})


def take(engine: Engine, organization_id: str) -> datetime | None:
    with _guard:
        return _wanted.get(engine, {}).pop(organization_id, None)
