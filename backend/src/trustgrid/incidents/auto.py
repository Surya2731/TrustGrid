"""Detection on its own, after the collectors have run (TEL-09).

Every few seconds it asks each organization's events for their newest row, one index look-up. Only
when that has moved does it run the rules, from the time of the oldest event that is new (logs can
arrive days late). What it has seen is kept in memory: after a restart it looks once at the last
FIRST_LOOK, which changes nothing that was found already. After a purge it does the same, further
back if the purge took older alerts. An organization that turns up later has nothing seen, so all
of its events are new.
"""

from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy.orm import Session

from trustgrid import detect
from trustgrid.api.locks import bulk_write_lock
from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.detect.store import RuleStore
from trustgrid.incidents.again import asked, take
from trustgrid.incidents.detection import RunCounts, detect_and_store, rules_in_force

log = get_logger("trustgrid.detect")
FIRST_LOOK = timedelta(days=7)
_NONE = (0, "")  # it had no events


def builtin_rules() -> Path:
    return Path(str(detect.__file__)).parent / "builtin"


class AutoDetector:
    def __init__(self, settings: Settings, sessions: Callable[[], Session]) -> None:
        self._settings = settings
        self._sessions = sessions
        self._store = RuleStore(builtin_rules(), settings.rules_dir or settings.data_dir / "rules")
        # The newest event looked at, per organization: its row number and id.
        self._seen: dict[str, tuple[int, str]] = {}
        self._again: dict[str, datetime] = {}  # to look at from then on, after a purge
        self._first = True

    def run(self, now: datetime) -> int:
        """Detect for every active organization with new events. Returns how many were looked at.
        One that fails is tried again next time and never stops the others."""
        with self._sessions() as session:
            organizations = IncidentRepository(session).active_organizations()
        looked = 0
        for organization_id in organizations:
            try:
                looked += self._one(organization_id, now)
            except Exception as error:  # noqa: BLE001 - see above; the kind only, never the text
                log.error(
                    "detection_failed", organization_id=organization_id, kind=type(error).__name__
                )
        self._first = False
        return looked

    def _one(self, organization_id: str, now: datetime) -> bool:
        with self._sessions() as session:
            engine = session.get_bind().engine
            if asked(engine, organization_id):
                with bulk_write_lock:  # a purge holds it until it has committed
                    if (since := take(engine, organization_id)) is not None:
                        self._again[organization_id] = since
            # Read before the events are: what arrives meanwhile is seen next time.
            newest = IncidentRepository(session).newest_event(organization_id)
            if newest is None:
                self._seen[organization_id] = _NONE
                self._again.pop(organization_id, None)
                return False
            before = self._seen.get(organization_id, None if self._first else _NONE)
            again = self._again.get(organization_id)
            if before == newest and again is None:
                return False
            since = self._since(session, organization_id, before, again, now)
            rules = rules_in_force(session, self._store)
        counts = detect_and_store(
            self._sessions, self._settings, organization_id, now, rules, since
        )
        self._seen[organization_id] = newest
        self._again.pop(organization_id, None)
        if counts != RunCounts(counts.scanned, counts.truncated):
            log.info(
                "detection_ran",
                organization_id=organization_id,
                scanned=counts.scanned,
                new_alerts=counts.new_alerts,
                updated_alerts=counts.updated_alerts,
                new_incidents=counts.new_incidents,
                updated_incidents=counts.updated_incidents,
            )
        return True

    @staticmethod
    def _since(
        session: Session,
        organization_id: str,
        before: tuple[int, str] | None,
        again: datetime | None,
        now: datetime,
    ) -> datetime:
        repository = IncidentRepository(session)
        back = [] if again is None else [again, now - FIRST_LOOK]
        # When the event we remember is gone, numbers no longer say what is new.
        if before is None or (before != _NONE and not repository.stored_events([before[1]])):
            back.append(now - FIRST_LOOK)
        else:
            back.append(repository.oldest_time_after(organization_id, before[0]) or now)
        return min(back)
