"""Incidents: correlated alerts worked as one case, and how fast we are (TEL-04, RSP-05, RSP-06)."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, cast

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.routes.alerts import MAX_OFFSET, alert_out, utc
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.schemas_incidents import (
    Assignee,
    IncidentActivity,
    IncidentCreate,
    IncidentDetail,
    IncidentEvidence,
    IncidentEvidenceCreate,
    IncidentMetrics,
    IncidentNoteCreate,
    IncidentPage,
    IncidentPatch,
    IncidentSeverity,
    IncidentStatus,
    IncidentSummary,
    IncidentSurface,
    MetricsWeek,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.db.incident_repository import IncidentRepository, IncidentRow, reference
from trustgrid.db.models import IncidentActivityRecord
from trustgrid.incidents.cases import (
    GIVEN_TO,
    NOBODY,
    CaseService,
    Change,
    IncidentChangedError,
)
from trustgrid.incidents.describe import story
from trustgrid.incidents.exfil import Speed
from trustgrid.incidents.hook import tell_response
from trustgrid.incidents.metrics import Times, first_week, speed, weekly
from trustgrid.incidents.surfaces import of_incident
from trustgrid.incidents.workflow import MOVES
from trustgrid.schemas.user import ORGANIZATION_ROLES

router = APIRouter(prefix="/incidents", tags=["incidents"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.INCIDENTS_READ))]
Manager = Annotated[AuthContext, Depends(require_permission(Permission.INCIDENTS_MANAGE))]
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "No such incident"}}
_CHANGE = {**_ONE, 409: {"model": ErrorResponse, "description": "Not possible in this state"}}
_EDIT = {
    **_ONE,
    409: {
        "model": ErrorResponse,
        "description": "Not possible in this state, or `incident_changed`: a field that was sent "
        "has changed since `seen_updated_at`. `details` then has the present `updated_at` and "
        "`changes`, oldest first, each with `field`, `at`, `text` and `author_email` (null: "
        "TRUSTGRID itself)",
    },
}


MOST_ALERTS = 200  # in the detail; GET /alerts?incident_id= pages through them all
PLATFORM_TEAM = "Platform team"


class _Names:
    """How people are named to the reader. An organization's own users see each other's emails;
    everybody else, whoever they are or were, is the platform team."""

    def __init__(self, session: DbSession, auth: AuthContext) -> None:
        mine = auth.user.organization_id if auth.user.role in ORGANIZATION_ROLES else None
        self._own = None if mine is None else IncidentRepository(session).people_of(mine)

    def __call__(self, email: str | None) -> str | None:
        if email is None or self._own is None or email in self._own:
            return email
        return PLATFORM_TEAM

    def in_text(self, entry: IncidentActivityRecord) -> str:
        """An assignment names the person in its text."""
        who = entry.text.removeprefix(GIVEN_TO)
        if entry.kind != "assigned" or who in (entry.text, NOBODY):
            return entry.text
        return f"{GIVEN_TO}{self(who)}"


def _service(session: DbSession, auth: AuthContext) -> CaseService:
    return CaseService(
        session, auth.user.email, own_people_only=auth.user.role in ORGANIZATION_ROLES
    )


def _told(error: IncidentChangedError, name: _Names) -> dict[str, Any]:
    """What was changed meanwhile and by whom, as this reader sees it in the activity."""
    changes = [
        {
            "field": field,
            "at": entry.at.isoformat().replace("+00:00", "Z"),
            "text": name.in_text(entry),
            "author_email": name(entry.author_email),
        }
        for field, entry in error.changes
    ]
    return {
        "updated_at": error.updated_at.isoformat().replace("+00:00", "Z"),
        "changes": changes,
    }


def _summary(row: IncidentRow, name: _Names) -> dict[str, Any]:
    worked_out = {
        "reference", "alert_count", "assignee_email", "time_to_exfil_minutes",
        "faster_than_benchmark",
    }  # fmt: skip
    names = set(IncidentSummary.model_fields) - worked_out
    taken = Speed(row.incident.compromised_at, row.incident.exfiltrated_at)
    return {
        **{field: getattr(row.incident, field) for field in names},
        "reference": reference(row.incident.number),
        "alert_count": row.alert_count,
        "assignee_email": name(row.assignee_email),
        "time_to_exfil_minutes": taken.minutes,
        "faster_than_benchmark": taken.faster_than_benchmark,
    }


def _detail(
    request: Request, session: DbSession, auth: AuthContext, incident_id: str
) -> IncidentDetail:
    row = CaseService(session, None).get(incident_id)
    incident, name = row.incident, _Names(session, auth)
    repository = IncidentRepository(session)
    alerts = repository.alerts_of(incident_id, MOST_ALERTS)
    # A quiet surface logs little, so the hours around the incident count too.
    around = timedelta(minutes=request.app.state.settings.incident_window_minutes)
    logs = repository.surfaces_with_logs(
        incident.organization_id, incident.first_seen - around, incident.last_seen + around
    )
    return IncidentDetail(
        **_summary(row, name),
        summary=story(incident, [a.alert for a in alerts], row.alert_count),
        compromised_at=incident.compromised_at,
        exfiltrated_at=incident.exfiltrated_at,
        surface_coverage=[
            IncidentSurface.model_validate(s, from_attributes=True)
            for s in of_incident(incident.surfaces, logs)
        ],
        resolution=incident.resolution,
        created_by=name(incident.created_by),
        next_statuses=cast(list[IncidentStatus], list(MOVES[incident.status])),
        alerts=[alert_out(a) for a in alerts],
        activity=[
            IncidentActivity(
                id=a.id,
                at=a.at,
                kind=cast(Any, a.kind),
                text=name.in_text(a),
                author_email=name(a.author_email),
            )
            for a in repository.activity(incident_id)
        ],
        evidence=[
            IncidentEvidence.model_validate(e, from_attributes=True).model_copy(
                update={"added_by": name(e.added_by)}
            )
            for e in repository.evidence(incident_id)
        ],
    )


def _saved(
    request: Request,
    session: DbSession,
    auth: AuthContext,
    incident_id: str,
    action: str,
    change: Change,
) -> IncidentDetail:
    """Record the change with it, if there was one, and show the incident as it is now."""
    if change.after:
        record(
            session,
            action,
            target_type="incident",
            target_id=incident_id,
            before=change.before or None,
            after=change.after,
            organization_id=change.organization_id,
        )
    session.commit()
    return _detail(request, session, auth, incident_id)


@router.get(
    "",
    summary="Incidents, most urgent first",
    operation_id="list_incidents",
    response_model=IncidentPage,
    responses=_ERRORS,
)
def list_incidents(
    auth: Reader,
    session: DbSession,
    status: Annotated[IncidentStatus | None, Query()] = None,
    active: Annotated[bool | None, Query(description="True: every status but closed")] = None,
    severity: Annotated[IncidentSeverity | None, Query()] = None,
    assignee: Annotated[str | None, Query(max_length=36, description="A user id, or none")] = None,
    q: Annotated[str | None, Query(max_length=255, description="Title, reference, entity")] = None,
    sort: Annotated[Literal["priority", "newest"], Query()] = "priority",
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 25,
) -> IncidentPage:
    found = IncidentRepository(session).search(
        status=status,
        active=active,
        severity=severity,
        assignee=assignee,
        q=q,
        newest_first=sort == "newest",
        offset=min((page - 1) * page_size, MAX_OFFSET),
        limit=page_size,
    )
    name = _Names(session, auth)
    return IncidentPage(
        items=[IncidentSummary(**_summary(row, name)) for row in found.items],
        total=found.total,
        page=page,
        page_size=page_size,
        by_status=found.by_status,
        by_severity=found.by_severity,
    )


@router.post(
    "",
    status_code=201,
    summary="Open an incident from alerts",
    operation_id="create_incident",
    response_model=IncidentDetail,
    responses=_CHANGE,
)
def create_incident(
    request: Request, auth: Manager, session: DbSession, body: IncidentCreate
) -> IncidentDetail:
    now = datetime.now(UTC)
    incident = _service(session, auth).create(body.alert_ids, body.title, now)
    change = Change(
        incident.organization_id,
        after={"reference": reference(incident.number), "alert_ids": sorted(set(body.alert_ids))},
    )
    tell_response(session, incident.id, request.app.state.settings, now)
    return _saved(request, session, auth, incident.id, "incident.created", change)


@router.get(
    "/metrics",
    summary="Open work, time to detect and time to contain",
    operation_id="incident_metrics",
    response_model=IncidentMetrics,
    responses=_ERRORS,
)
def incident_metrics(
    _: Reader, session: DbSession, weeks: Annotated[int, Query(ge=1, le=26)] = 8
) -> IncidentMetrics:
    repository = IncidentRepository(session)
    now = datetime.now(UTC)
    incidents = [Times(*row) for row in repository.times(first_week(now, weeks))]
    whole = speed(incidents)
    open_incidents, open_critical, unassigned, open_alerts = repository.open_work()
    return IncidentMetrics(
        open_incidents=open_incidents,
        open_critical=open_critical,
        unassigned=unassigned,
        open_alerts=open_alerts,
        mttd_minutes=whole.mttd_minutes,
        mttr_minutes=whole.mttr_minutes,
        detected=whole.incidents,
        contained=whole.contained,
        weeks=[
            MetricsWeek(
                week_start=week.start,
                incidents=week.speed.incidents,
                mttd_minutes=week.speed.mttd_minutes,
                mttr_minutes=week.speed.mttr_minutes,
            )
            for week in weekly(incidents, now, weeks)
        ],
    )


@router.get(
    "/{incident_id}",
    summary="One incident: its alerts, activity and evidence",
    operation_id="get_incident",
    response_model=IncidentDetail,
    responses=_ONE,
)
def get_incident(
    request: Request, auth: Reader, session: DbSession, incident_id: str
) -> IncidentDetail:
    return _detail(request, session, auth, incident_id)


@router.get(
    "/{incident_id}/assignees",
    summary="Who the incident can be given to",
    operation_id="incident_assignees",
    response_model=list[Assignee],
    responses=_ONE,
)
def incident_assignees(auth: Manager, session: DbSession, incident_id: str) -> list[Assignee]:
    service = _service(session, auth)
    organization_id = service.get(incident_id).incident.organization_id
    return [Assignee(id=i, email=email) for i, email in service.assignees(organization_id)]


@router.patch(
    "/{incident_id}",
    summary="Move, assign, rename or close an incident",
    operation_id="update_incident",
    response_model=IncidentDetail,
    responses=_EDIT,
)
def update_incident(
    request: Request, auth: Manager, session: DbSession, incident_id: str, body: IncidentPatch
) -> IncidentDetail:
    try:
        change = _service(session, auth).update(
            incident_id,
            datetime.now(UTC),
            status=body.status,
            resolution=body.resolution,
            assignee_id=body.assignee_id,
            title=body.title,
            seen=utc(body.seen_updated_at),
        )
    except IncidentChangedError as error:
        error.details = _told(error, _Names(session, auth))
        raise
    return _saved(request, session, auth, incident_id, "incident.updated", change)


@router.post(
    "/{incident_id}/notes",
    status_code=201,
    summary="Add a note",
    operation_id="add_incident_note",
    response_model=IncidentDetail,
    responses=_ONE,
)
def add_incident_note(
    request: Request, auth: Manager, session: DbSession, incident_id: str, body: IncidentNoteCreate
) -> IncidentDetail:
    change = _service(session, auth).note(incident_id, body.text, datetime.now(UTC))
    return _saved(request, session, auth, incident_id, "incident.note_added", change)


@router.post(
    "/{incident_id}/evidence",
    status_code=201,
    summary="Keep events as evidence",
    operation_id="add_incident_evidence",
    response_model=IncidentDetail,
    responses=_ONE,
)
def add_incident_evidence(
    request: Request,
    auth: Manager,
    session: DbSession,
    incident_id: str,
    body: IncidentEvidenceCreate,
) -> IncidentDetail:
    change = _service(session, auth).keep_evidence(
        incident_id, body.event_ids, body.note, datetime.now(UTC)
    )
    return _saved(request, session, auth, incident_id, "incident.evidence_added", change)
