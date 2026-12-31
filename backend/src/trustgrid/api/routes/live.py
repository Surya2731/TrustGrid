"""Real systems that approved actions may reach (RSP-10). Off unless it is switched on twice.

The rules are in response/live/connections.py. A credential goes in and never comes back out.
"""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.schemas_platform import (
    LiveConnection,
    LiveConnectionCreate,
    LiveConnectionList,
    LiveConnectionPatch,
)
from trustgrid.auth.permissions import Permission
from trustgrid.auth.secret_box import box_for_session
from trustgrid.auth.service import AuthContext
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.live_repository import LiveRepository
from trustgrid.db.models import LiveConnectionRecord
from trustgrid.response.live.connections import ConnectionService, probe
from trustgrid.response.live.side import how_to_enable
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "Not found"}}
_CHANGE = {**_ONE, 409: {"model": ErrorResponse, "description": "Not possible now"}}

PLATFORM_TEAM = "Platform team"
router = APIRouter(prefix="/live-connections", tags=["response"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.RESPONSE_READ))]
Manager = Annotated[AuthContext, Depends(require_permission(Permission.LIVE_MANAGE))]


def _service(request: Request, session: DbSession) -> ConnectionService:
    settings = request.app.state.settings
    return ConnectionService(session, settings, box_for_session(session, settings))


def _out(row: LiveConnectionRecord, auth: AuthContext, session: DbSession) -> LiveConnection:
    """Field by field from the answer's own list, which has no credential. Which tenant and which
    app it is helps whoever wants to get in there, so a viewer is not told."""
    values = {name: getattr(row, name) for name in LiveConnection.model_fields}
    user = auth.user
    if user.role == Role.VIEWER:
        values["settings"] = {}
    if user.role in ORGANIZATION_ROLES and user.organization_id is not None:  # as for runs
        own = IncidentRepository(session).people_of(user.organization_id)
        if row.created_by not in own:
            values["created_by"] = PLATFORM_TEAM
    return LiveConnection(**values)


@router.get(
    "",
    summary="The real systems that are connected",
    operation_id="list_live_connections",
    response_model=LiveConnectionList,
    responses=_ERRORS,
)
def list_live_connections(request: Request, auth: Reader, session: DbSession) -> LiveConnectionList:
    missing = how_to_enable(request.app.state.settings)
    return LiveConnectionList(
        items=[_out(row, auth, session) for row in LiveRepository(session).all()],
        allowed=missing is None,
        how_to_enable=missing,
    )


@router.post(
    "",
    status_code=201,
    summary="Connect a real system",
    description="Refused while live actions or outside calls are switched off. Starts disabled.",
    operation_id="create_live_connection",
    response_model=LiveConnection,
    responses=_CHANGE,
)
def create_live_connection(
    request: Request, auth: Manager, session: DbSession, body: LiveConnectionCreate
) -> LiveConnection:
    with bulk_write_lock:
        row = _service(request, session).create(
            body.kind, body.name, body.settings, body.credential, datetime.now(UTC)
        )
        session.commit()
        return _out(row, auth, session)


@router.patch(
    "/{connection_id}",
    summary="Switch a connection on or off",
    operation_id="update_live_connection",
    response_model=LiveConnection,
    responses=_CHANGE,
)
def update_live_connection(
    request: Request,
    auth: Manager,
    session: DbSession,
    connection_id: str,
    body: LiveConnectionPatch,
) -> LiveConnection:
    with bulk_write_lock:
        row = _service(request, session).switch(connection_id, body.enabled)
        session.commit()
        return _out(row, auth, session)


@router.post(
    "/{connection_id}/check",
    summary="Check a connection with one read-only call",
    operation_id="check_live_connection",
    response_model=LiveConnection,
    responses=_CHANGE,
)
def check_live_connection(
    request: Request, auth: Manager, session: DbSession, connection_id: str
) -> LiveConnection:
    service = _service(request, session)
    asked = service.to_check(connection_id)
    session.rollback()  # nothing was changed: hold no transaction while the system is asked
    problem = probe(runtime_of(request.app).live, asked)
    with bulk_write_lock:
        row = service.checked(asked, problem, datetime.now(UTC))
        session.commit()
        return _out(row, auth, session)


@router.delete(
    "/{connection_id}",
    status_code=204,
    summary="Remove a connection and its credential",
    operation_id="delete_live_connection",
    responses=_ONE,
)
def delete_live_connection(
    request: Request, auth: Manager, session: DbSession, connection_id: str
) -> None:
    with bulk_write_lock:
        _service(request, session).delete(connection_id)
        session.commit()
