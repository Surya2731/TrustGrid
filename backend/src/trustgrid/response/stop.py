"""The emergency stop (RSP-03): while it is on, no playbook acts on anything.

It is stored with the settings, so it outlives a restart. It is looked at before every step and
before every request to a real system. Undoing goes on: it is how one gets out of what went wrong.
When it cannot be read, nobody knows whether it is on, so it counts as on.
"""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import actor_of, record
from trustgrid.core.errors import ConflictError
from trustgrid.core.logging import get_logger
from trustgrid.db.platform_setting_repository import PlatformSettingRepository

logger = get_logger("trustgrid.response")
KEY = "response.stop"
ON = "The emergency stop is on"
NOT_READ = "The emergency stop could not be read, so nothing may act"


class StoppedError(ConflictError):
    code = "response_stopped"

    def __init__(self, why: str) -> None:
        super().__init__(f"{why}. An administrator can lift it", details={"stopped": True})


@dataclass(frozen=True)
class Stop:
    stopped: bool = False
    since: datetime | None = None
    by: str | None = None
    reason: str | None = None


def current(session: Session) -> Stop:
    row = PlatformSettingRepository(session).get(KEY)
    if row is None:
        return Stop()
    reason: Any = row.value.get("reason") if isinstance(row.value, dict) else None
    return Stop(True, row.updated_at, row.updated_by, reason if isinstance(reason, str) else None)


def change(session: Session, stopped: bool, reason: str, now: datetime) -> Stop:
    """Switch it on or lift it. The caller commits. What it is already changes nothing."""
    before = current(session)
    if before.stopped == stopped:
        return before
    repository, who = PlatformSettingRepository(session), actor_of(session)
    if stopped:
        repository.save(KEY, {"reason": reason}, by=who.email or who.role, at=now)
    else:
        repository.remove(KEY)
    session.flush()
    record(
        session,
        "response.stopped" if stopped else "response.resumed",
        target_type="response",
        before={"stopped": before.stopped},
        after={"stopped": stopped, "reason_given": True},
    )
    return current(session)


class Brake:
    """What everything that acts asks first."""

    def __init__(self, sessions: Callable[[], AbstractContextManager[Session]]) -> None:
        self._sessions = sessions
        self._pulling = 0

    @contextmanager
    def pulling(self) -> Iterator[None]:
        """While somebody is switching it on. That has to wait for whatever is being written, and
        no further step may begin meanwhile."""
        self._pulling += 1
        try:
            yield
        finally:
            self._pulling -= 1

    def why(self, session: Session | None = None) -> str | None:
        """Why nothing may act now. None: it may. Never raises."""
        if self._pulling:
            return ON
        try:
            if session is not None:
                return ON if current(session).stopped else None
            with self._sessions() as own:
                return ON if current(own).stopped else None
        except Exception as error:  # noqa: BLE001 - see above
            logger.error("emergency_stop_not_read", kind=type(error).__name__)
            return NOT_READ
