"""Takes temporary access away when its time is over (IDN-14).

The scheduler calls this every few seconds. It works out from the clock alone what is over, so it
does not matter how long the server was off, and doing it twice, even at the same moment, ends each
access once.
"""

from datetime import datetime

from sqlalchemy.orm import Session

from trustgrid.api.locks import bulk_write_lock
from trustgrid.core.logging import get_logger
from trustgrid.db.elevation_repository import ElevationRepository
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.elevation.service import ElevationService

log = get_logger("trustgrid.elevation")


def expire_elevations(session: Session, now: datetime) -> int:
    """End everything that is over, in every organization the session sees. Commits after each
    organization. Returns how many it ended; when there are none it only reads. What goes wrong in
    one organization is logged and tried again next time, and the others go on."""
    ended = 0
    for organization_id in ElevationRepository(session).organizations_with_ended(now):
        # An import that is running may be about to update the very grants that go.
        with bulk_write_lock:
            try:
                IncidentRepository(session).hold(organization_id)
                here = ElevationService(session).end_what_is_over(organization_id, now)
                session.commit()
                ended += here
            except Exception as error:  # noqa: BLE001 - access elsewhere must still end
                session.rollback()
                # The kind only: an exception's text can hold what it was working on.
                log.error(
                    "elevation_expiry_failed",
                    organization_id=organization_id,
                    kind=type(error).__name__,
                )
    return ended
