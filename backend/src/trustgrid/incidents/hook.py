"""Where automatic response is told about an incident (RSP-03).

Called once for each incident that was opened or made worse (more severe, a new label, DR-029),
when all of that is stored and before the commit: so a playbook sees the final state, and what it
writes is kept or lost together with the incident. That holds for the scheduler, the button, the
demo, a scenario that is played, and what a person does with alerts and incidents.
"""

from datetime import datetime

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.response.automatic import on_incident


def tell_response(session: Session, incident_id: str, settings: Settings, now: datetime) -> None:
    on_incident(session, incident_id, settings=settings, now=now)
