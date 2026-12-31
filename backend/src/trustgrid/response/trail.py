"""What playbooks do goes into the audit log, unless it is the demo making up a past (RSP-04).

An audit entry can never be deleted and always has the time it was written. Made-up runs of
yesterday would stay in the log for good, after the demo data was purged, and say `today`.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.audit import recorder

_MADE_UP = "response_made_up"


@contextmanager
def made_up(session: Session) -> Iterator[None]:
    """For datagen/demo_response.py only; a test holds it to that."""
    session.info[_MADE_UP] = True
    try:
        yield
    finally:
        del session.info[_MADE_UP]


def record(session: Session, action: str, **values: Any) -> None:
    if not session.info.get(_MADE_UP):
        recorder.record(session, action, **values)
