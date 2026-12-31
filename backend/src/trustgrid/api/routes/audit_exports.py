"""Customer SIEM audit log export endpoints: push targets & pull stream (FND-25)."""

from datetime import UTC, datetime
from typing import Annotated, Any, Literal, cast
from uuid import uuid4

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    AuditExportRunResponse,
    AuditExportTargetCreate,
    AuditExportTargetList,
    AuditExportTargetOut,
    AuditExportTargetUpdate,
    ErrorResponse,
)
from trustgrid.audit.export import (
    ExportFormat,
    ExportKind,
    deliver_audit_export,
    stream_audit_entries,
    validate_export_destination,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.secret_box import box_for_session
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import (
    ConflictError,
    ExternalCallsDisabledError,
    ForbiddenError,
    InvalidRequestError,
    NotFoundError,
)
from trustgrid.db.models import AuditExportTargetRecord
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.tenancy import current_organization, scope_session
from trustgrid.guided import ORGANIZATION_ID as GUIDED_DEMO
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID

router = APIRouter(prefix="/audit/exports", tags=["audit"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.AUDIT_READ))]
Manager = Annotated[AuthContext, Depends(require_permission(Permission.SETTINGS_MANAGE))]

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Insufficient permission"},
}


def _resolve_target_org(session: Session) -> str:
    scoped = current_organization(session)
    if scoped is not None:
        return scoped
    orgs = [oid for oid in OrganizationRepository(session).ids(limit=3) if oid != GUIDED_DEMO]
    if len(orgs) == 1:
        scope_session(session, orgs[0])
        return orgs[0]
    if not orgs:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        return DEFAULT_ORGANIZATION_ID
    raise InvalidRequestError(
        "There is more than one organization: name the one to use with the X-Organization header"
    )


def _out(row: AuditExportTargetRecord) -> AuditExportTargetOut:
    return AuditExportTargetOut(
        id=row.id,
        organization_id=row.organization_id,
        name=row.name,
        kind=cast("Literal['webhook', 'jsonl_file']", row.kind),
        url=row.url,
        has_signing_key=row.secret_sealed is not None,
        format=cast("Literal['json', 'cef']", row.format),
        enabled=row.enabled,
        last_seq=row.last_seq,
        last_exported_at=row.last_exported_at,
        last_error=row.last_error,
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


@router.get(
    "/stream",
    summary="Pull incremental audit entries as NDJSON or CEF for SIEM polling",
    operation_id="stream_audit_export",
    responses=_ERRORS,
)
def stream_audit(
    _auth: Reader,
    session: DbSession,
    since_seq: Annotated[int, Query(ge=0)] = 0,
    fmt: Annotated[ExportFormat, Query(alias="format")] = "json",
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
) -> Response:
    body, count, last_seq = stream_audit_entries(
        session,
        current_organization(session),
        since_seq=since_seq,
        fmt=fmt,
        limit=limit,
    )
    media = "text/plain; charset=utf-8" if fmt == "cef" else "application/x-ndjson"
    return Response(
        content=body,
        media_type=media,
        headers={
            "X-TrustGrid-Last-Seq": str(last_seq),
            "X-TrustGrid-Exported-Count": str(count),
            "Cache-Control": "no-store",
        },
    )


@router.get(
    "",
    summary="List SIEM audit export targets",
    operation_id="list_audit_exports",
    response_model=AuditExportTargetList,
    responses=_ERRORS,
)
def list_audit_exports(_auth: Reader, session: DbSession) -> AuditExportTargetList:
    rows = session.scalars(
        select(AuditExportTargetRecord).order_by(AuditExportTargetRecord.created_at.desc())
    ).all()
    return AuditExportTargetList(items=[_out(r) for r in rows])


@router.post(
    "",
    status_code=201,
    summary="Create a SIEM audit export target",
    operation_id="create_audit_export",
    response_model=AuditExportTargetOut,
    responses={**_ERRORS, 409: {"model": ErrorResponse, "description": "Name already used"}},
)
def create_audit_export(
    body: AuditExportTargetCreate,
    request: Request,
    auth: Manager,
    session: DbSession,
) -> AuditExportTargetOut:
    org_id = _resolve_target_org(session)
    settings = request.app.state.settings
    dest = validate_export_destination(body.kind, body.url, settings)
    sealed = (
        box_for_session(session, settings).seal(body.signing_secret)
        if body.signing_secret is not None
        else None
    )
    now = datetime.now(UTC)
    row = AuditExportTargetRecord(
        id=str(uuid4()),
        organization_id=org_id,
        name=body.name.strip(),
        kind=body.kind,
        url=dest,
        secret_sealed=sealed,
        format=body.format,
        enabled=body.enabled,
        last_seq=0,
        last_exported_at=None,
        last_error=None,
        created_by=auth.user.email,
        created_at=now,
        updated_at=now,
    )
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise ConflictError("An audit export target with that name already exists") from None
    record(
        session,
        "audit_export.created",
        target_type="audit_export",
        target_id=row.id,
        after={
            "name": row.name,
            "kind": row.kind,
            "format": row.format,
            "enabled": row.enabled,
            "has_signing_key": row.secret_sealed is not None,
        },
        organization_id=org_id,
    )
    session.commit()
    return _out(row)


@router.patch(
    "/{target_id}",
    summary="Update a SIEM audit export target",
    operation_id="update_audit_export",
    response_model=AuditExportTargetOut,
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "Target not found"}},
)
def update_audit_export(
    target_id: str,
    body: AuditExportTargetUpdate,
    request: Request,
    _auth: Manager,
    session: DbSession,
) -> AuditExportTargetOut:
    row = session.scalar(
        select(AuditExportTargetRecord).where(AuditExportTargetRecord.id == target_id)
    )
    if row is None:
        raise NotFoundError("Audit export target not found")
    settings = request.app.state.settings
    before = {
        "name": row.name,
        "format": row.format,
        "enabled": row.enabled,
        "has_signing_key": row.secret_sealed is not None,
    }
    if body.name is not None:
        row.name = body.name.strip()
    if body.url is not None:
        row.url = validate_export_destination(cast("ExportKind", row.kind), body.url, settings)
    if body.signing_secret is not None:
        row.secret_sealed = box_for_session(session, settings).seal(body.signing_secret)
    if body.format is not None:
        row.format = body.format
    if body.enabled is not None:
        row.enabled = body.enabled
    row.updated_at = datetime.now(UTC)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise ConflictError("An audit export target with that name already exists") from None
    after = {
        "name": row.name,
        "format": row.format,
        "enabled": row.enabled,
        "has_signing_key": row.secret_sealed is not None,
    }
    record(
        session,
        "audit_export.updated",
        target_type="audit_export",
        target_id=row.id,
        before=before,
        after=after,
        organization_id=row.organization_id,
    )
    session.commit()
    return _out(row)


@router.delete(
    "/{target_id}",
    status_code=204,
    summary="Delete a SIEM audit export target",
    operation_id="delete_audit_export",
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "Target not found"}},
)
def delete_audit_export(
    target_id: str,
    _auth: Manager,
    session: DbSession,
) -> Response:
    row = session.scalar(
        select(AuditExportTargetRecord).where(AuditExportTargetRecord.id == target_id)
    )
    if row is None:
        raise NotFoundError("Audit export target not found")
    org_id = row.organization_id
    name = row.name
    session.delete(row)
    record(
        session,
        "audit_export.deleted",
        target_type="audit_export",
        target_id=target_id,
        before={"name": name},
        organization_id=org_id,
    )
    session.commit()
    return Response(status_code=204)


@router.post(
    "/{target_id}/run",
    summary="Deliver pending audit log entries to a SIEM target now",
    operation_id="run_audit_export",
    response_model=AuditExportRunResponse,
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "Target not found"}},
)
def run_audit_export(
    target_id: str,
    request: Request,
    _auth: Manager,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=5000)] = 500,
) -> AuditExportRunResponse:
    row = session.scalar(
        select(AuditExportTargetRecord).where(AuditExportTargetRecord.id == target_id)
    )
    if row is None:
        raise NotFoundError("Audit export target not found")
    org_id = row.organization_id
    http_post = getattr(request.app.state, "audit_export_http_post", None)
    try:
        result = deliver_audit_export(
            session, request.app.state.settings, target_id, limit=limit, http_post=http_post
        )
    except ExternalCallsDisabledError:
        raise ForbiddenError from None
    record(
        session,
        "audit_export.ran",
        target_type="audit_export",
        target_id=target_id,
        after={
            "status": result.status,
            "exported": result.exported,
            "last_seq": result.last_seq,
        },
        organization_id=org_id,
    )
    session.commit()
    return AuditExportRunResponse(
        target_id=result.target_id,
        status=result.status,
        exported=result.exported,
        last_seq=result.last_seq,
        error=result.error,
    )
