"""Stored alerts: rank them, look at one, triage it, and run detection now (TEL-09)."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.schemas_incidents import (
    AlertPage,
    AlertPatch,
    AlertStatus,
    AlertsTriage,
    AlertsTriaged,
    AlertUnchanged,
    DetectionRun,
    IncidentSeverity,
    PriorityReason,
    StoredAlert,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError
from trustgrid.db.incident_repository import AlertRow, IncidentRepository
from trustgrid.db.tenancy import current_organization
from trustgrid.incidents.cases import CaseService, Change
from trustgrid.incidents.detection import RunCounts, detect_and_store, rules_in_force
from trustgrid.incidents.hook import tell_response

router = APIRouter(prefix="/alerts", tags=["alerts"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.INCIDENTS_READ))]
Manager = Annotated[AuthContext, Depends(require_permission(Permission.INCIDENTS_MANAGE))]
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "No such alert"}}
MAX_OFFSET = 2**62  # a page further on than the database can count is an empty one


def alert_out(row: AlertRow) -> StoredAlert:
    a = row.alert
    names = set(StoredAlert.model_fields) - {"priority_reasons", "incident_reference", "evidence"}
    return StoredAlert(
        **{name: getattr(a, name) for name in names},
        evidence={k: v for k, v in a.evidence.items() if not k.startswith("_")},
        priority_reasons=[
            PriorityReason(text=r["text"], points=r["points"]) for r in a.priority_reasons
        ],
        incident_reference=row.incident_reference,
    )


def utc(value: datetime | None) -> datetime | None:
    """A time with no zone is UTC."""
    if value is None:
        return None
    try:
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC)
    except OverflowError:  # the first or last day there is, in a zone that falls off the end
        raise InvalidRequestError("This time is out of range") from None


@router.get(
    "",
    summary="Alerts, most urgent first",
    operation_id="list_alerts",
    response_model=AlertPage,
    responses=_ERRORS,
)
def list_alerts(
    _: Reader,
    session: DbSession,
    status: Annotated[AlertStatus | None, Query()] = None,
    severity: Annotated[IncidentSeverity | None, Query()] = None,
    rule_id: Annotated[str | None, Query(max_length=40)] = None,
    entity: Annotated[str | None, Query(max_length=255, description="Part of it, any case")] = None,
    incident_id: Annotated[str | None, Query(max_length=36)] = None,
    since: Annotated[datetime | None, Query(description="Last seen at or after")] = None,
    until: Annotated[datetime | None, Query(description="First seen at or before")] = None,
    sort: Annotated[Literal["priority", "newest"], Query()] = "priority",
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 25,
) -> AlertPage:
    found = IncidentRepository(session).search_alerts(
        status=status,
        severity=severity,
        rule_id=rule_id,
        entity=entity,
        incident_id=incident_id,
        since=utc(since),
        until=utc(until),
        newest_first=sort == "newest",
        offset=min((page - 1) * page_size, MAX_OFFSET),
        limit=page_size,
    )
    return AlertPage(
        items=[alert_out(row) for row in found.items],
        total=found.total,
        page=page,
        page_size=page_size,
        by_severity=found.by_severity,
        by_status=found.by_status,
    )


@router.post(
    "/detect",
    summary="Run detection now",
    operation_id="run_detection",
    response_model=DetectionRun,
    responses=_ERRORS,
)
def run_detection(
    request: Request,
    _: Manager,
    session: DbSession,
    days: Annotated[int, Query(ge=1, le=90, description="How far back to look")] = 7,
) -> DetectionRun:
    """One organization after the other: the one the session is limited to, or all of them. Each
    is committed on its own; the request's own session only writes the audit entry, at the end."""
    now = datetime.now(UTC)
    since = now - timedelta(days=days)
    mine = current_organization(session)
    state = request.app.state
    rules = rules_in_force(session, state.rule_store)
    counts = RunCounts()
    for organization_id in [mine] if mine else IncidentRepository(session).active_organizations():
        counts += detect_and_store(
            state.session_factory, state.settings, organization_id, now, rules, since
        )
    out = DetectionRun(
        since=since,
        until=now,
        scanned_events=counts.scanned,
        truncated=counts.truncated,
        new_alerts=counts.new_alerts,
        updated_alerts=counts.updated_alerts,
        new_incidents=counts.new_incidents,
        updated_incidents=counts.updated_incidents,
    )
    record(session, "detection.run", target_type="detection", after=out.model_dump())
    session.commit()
    return out


def _save(
    request: Request, session: DbSession, changes: dict[str, Change], worse: set[str], now: datetime
) -> None:
    """Record each alert's change with it, and commit them all together."""
    for alert_id, change in changes.items():
        record(
            session,
            "alert.updated",
            target_type="alert",
            target_id=alert_id,
            before=change.before,
            after=change.after,
            organization_id=change.organization_id,
        )
    for incident_id in sorted(worse):
        tell_response(session, incident_id, request.app.state.settings, now)
    session.commit()


@router.post(
    "/bulk",
    summary="Acknowledge or dismiss many alerts",
    operation_id="triage_alerts",
    response_model=AlertsTriaged,
    responses=_ERRORS,
)
def triage_alerts(
    request: Request, auth: Manager, session: DbSession, body: AlertsTriage
) -> AlertsTriaged:
    """Each as if it were done alone, but together: all that can be changed are, or none. An
    incident that holds several of them gets one line in its activity."""
    now = datetime.now(UTC)
    done = CaseService(session, auth.user.email).triage_many(
        body.ids, body.status, body.reason, now
    )
    _save(request, session, done.changed, done.worse, now)
    return AlertsTriaged(
        changed=list(done.changed),
        unchanged=[AlertUnchanged(id=i, reason=why) for i, why in done.unchanged.items()],
    )


@router.get(
    "/{alert_id}",
    summary="One alert",
    operation_id="get_alert",
    response_model=StoredAlert,
    responses=_ONE,
)
def get_alert(_: Reader, session: DbSession, alert_id: str) -> StoredAlert:
    return alert_out(CaseService(session, None).alert(alert_id))


@router.patch(
    "/{alert_id}",
    summary="Acknowledge, dismiss or reopen an alert",
    operation_id="update_alert",
    response_model=StoredAlert,
    responses=_ONE,
)
def update_alert(
    request: Request, auth: Manager, session: DbSession, alert_id: str, body: AlertPatch
) -> StoredAlert:
    service = CaseService(session, auth.user.email)
    now = datetime.now(UTC)
    change = service.triage(alert_id, body.status, body.reason, now)
    _save(request, session, {alert_id: change} if change.after else {}, change.worse, now)
    return alert_out(service.alert(alert_id))
