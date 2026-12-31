"""Reading and checking the audit log (FND-06). Read-only: there is no route that adds, changes or
deletes an entry (entries are written by the changes themselves, in audit.recorder)."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    AuditActorOut,
    AuditEntryOut,
    AuditPage,
    AuditProblemOut,
    AuditVerifyResponse,
    ErrorResponse,
)
from trustgrid.audit.entry import verify_log
from trustgrid.audit.repository import AuditReader
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.db.models import AuditRecord
from trustgrid.db.tenancy import current_organization

router = APIRouter(prefix="/audit", tags=["audit"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.AUDIT_READ))]
_ERRORS = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "An admin or auditor is required"},
}


def _aware(value: datetime | None) -> datetime | None:
    """A time given without a zone is read as UTC."""
    return value if value is None or value.tzinfo else value.replace(tzinfo=UTC)


def _out(row: AuditRecord) -> AuditEntryOut:
    return AuditEntryOut(
        seq=row.seq,
        id=row.id,
        occurred_at=row.occurred_at,
        organization_id=row.organization_id,
        actor=AuditActorOut(id=row.actor_id, email=row.actor_email, role=row.actor_role),
        action=row.action,
        target_type=row.target_type,
        target_id=row.target_id,
        before=row.before,
        after=row.after,
        request_id=row.request_id,
    )


@router.get(
    "",
    summary="Read the audit log",
    description=(
        "Every state change: who did it, what, to what, the values before and after, and when. "
        "Newest first. `action` matches the start (`user.` for every user change). With an "
        "`X-Organization` header only that organization's entries are shown."
    ),
    operation_id="list_audit",
    response_model=AuditPage,
    responses=_ERRORS,  # type: ignore[arg-type]
)
def list_audit(
    _auth: Reader,
    session: DbSession,
    actor: Annotated[str | None, Query(max_length=254, description="Email or user id")] = None,
    action: Annotated[str | None, Query(max_length=64, description="Start of the action")] = None,
    target_type: Annotated[str | None, Query(max_length=32)] = None,
    target_id: Annotated[str | None, Query(max_length=64)] = None,
    since: Annotated[datetime | None, Query(description="At or after")] = None,
    until: Annotated[datetime | None, Query(description="At or before")] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> AuditPage:
    rows, total = AuditReader(session).search(
        organization_id=current_organization(session),
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=target_id,
        since=_aware(since),
        until=_aware(until),
        limit=page_size,
        offset=(page - 1) * page_size,
    )
    return AuditPage(items=[_out(r) for r in rows], total=total, page=page, page_size=page_size)


@router.get(
    "/verify",
    summary="Check the audit log for edits and gaps",
    description=(
        "Recomputes every entry's hash and checks that the sequence has no gap. Also returns "
        "`head`, one digest over the whole log: note it with the count, and a later check that "
        "shows a different head for the same count (or a lower count) means the end was cut off."
    ),
    operation_id="verify_audit",
    response_model=AuditVerifyResponse,
    responses=_ERRORS,  # type: ignore[arg-type]
)
def verify_audit(_auth: Reader, session: DbSession) -> AuditVerifyResponse:
    result = verify_log(AuditReader(session).in_order())
    return AuditVerifyResponse(
        ok=result.ok,
        checked=result.checked,
        head=result.head,
        problems=[AuditProblemOut(seq=p.seq, kind=p.kind) for p in result.problems],
    )
