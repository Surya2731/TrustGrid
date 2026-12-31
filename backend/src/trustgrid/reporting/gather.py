"""Collects what the report of an incident is made of (RSP-09).

It asks the same code as the incident and the run pages, so a report never says more than its
reader sees there: names of the platform's staff and of registered people included.
"""

from collections.abc import Iterable
from datetime import datetime

from fastapi import Request
from sqlalchemy.orm import Session

from trustgrid.api.routes.incidents import get_incident
from trustgrid.api.routes.response import get_run, list_runs
from trustgrid.api.schemas_response import RunDetail
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import ForbiddenError, NotFoundError
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.report_repository import names_in
from trustgrid.incidents.describe import links
from trustgrid.incidents.exfil import COMPOSITE
from trustgrid.incidents.privacy import HIDDEN, WORDS, hidden_action
from trustgrid.reporting.accounts import accounts_of
from trustgrid.reporting.incident import Case, standing_of

MOST_RUNS = 200


def gather(
    request: Request, session: Session, auth: AuthContext, incident_id: str, now: datetime
) -> Case:
    allowed = permissions_of(auth.user.role)
    if Permission.INCIDENTS_READ not in allowed:
        raise ForbiddenError
    detail = get_incident(request, auth, session, incident_id)
    repository = IncidentRepository(session)
    row = repository.get(incident_id)
    if row is None:  # deleted a moment ago
        raise NotFoundError("Incident not found")
    organization = OrganizationRepository(session).get(detail.organization_id)

    # All of them. The page, and so `detail`, has only the most urgent ones.
    alerts = [a.alert for a in repository.alerts_of(incident_id)]
    listed = {a.id for a in detail.alerts}
    known = [a for a in alerts if a.id in listed and HIDDEN not in a.evidence]
    joined = [a for a in known if a.rule_id != COMPOSITE.id]
    # A dismissed alert was not part of the attack, so nobody it names is part of the impact.
    standing = [a for a in alerts if a.status != "dismissed"]
    names = names_in(session, {i for a in standing for i in a.event_ids}, detail.organization_id)
    lists = [a.evidence for a in standing]
    runs, older = (
        _runs(session, auth, incident_id) if Permission.RESPONSE_READ in allowed else (None, 0)
    )
    return Case(
        incident=detail,
        organization="" if organization is None else organization.name,
        detected_at=row.incident.detected_at,
        raised_at=min((a.detected_at for a in alerts), default=row.incident.detected_at),
        standing=[standing_of(a) for a in standing],
        links=links(joined, every=len(known) == detail.alert_count),
        accounts=accounts_of(names, standing),
        devices=_once([*names.devices, *(v for one in lists for v in one.get("devices", ()))]),
        addresses=_once(
            [*names.addresses, *(v for one in lists for v in one.get("addresses", ()))]
        ),
        more_names=any(
            a.event_count > len(a.event_ids) for a in standing if HIDDEN not in a.evidence
        ),
        runs=runs,
        older_runs=older,
        made_at=now,
        made_by=auth.user.email,
    )


def _once(values: Iterable[str | None]) -> list[str]:
    """Each one once, whatever its letter case, in order."""
    found: dict[str, str] = {}
    for value in values:
        if value:
            found.setdefault(value.casefold(), value)
    return sorted(found.values(), key=str.casefold)


def _runs(session: Session, auth: AuthContext, incident_id: str) -> tuple[list[RunDetail], int]:
    """The newest ones, oldest first, and how many older ones are left out."""
    page = list_runs(auth, session, incident_id=incident_id, page_size=MOST_RUNS)
    runs = [get_run(auth, session, r.id) for r in reversed(page.items)]
    if IncidentRepository(session).told_less([incident_id]):
        runs = [_hidden(run) for run in runs]
    return runs, page.total - len(runs)


def _hidden(run: RunDetail) -> RunDetail:
    """Steps and reasons may name the people an incident is about."""
    return run.model_copy(
        update={
            "decision_reason": None if run.decision_reason is None else WORDS,
            "blocked_reasons": [WORDS] if run.blocked_reasons else [],
            "actions": [
                a.model_copy(update=hidden_action(a.target_kind, a.target, a.reason))
                for a in run.actions
            ],
        }
    )
