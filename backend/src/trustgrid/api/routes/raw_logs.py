"""Raw log object storage inspection, verified download, and deletion endpoints (PLT-15)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import ErrorResponse, RawLogObjectList, RawLogObjectOut
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.storage.raw_logs import RawLogMeta

router = APIRouter(prefix="/raw-logs", tags=["events"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.EVENTS_READ))]
Purger = Annotated[AuthContext, Depends(require_permission(Permission.DATASETS_PURGE))]

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Insufficient permission"},
}


def _out(meta: RawLogMeta) -> RawLogObjectOut:
    return RawLogObjectOut(
        id=meta.id,
        organization_id=meta.organization_id,
        source_id=meta.source_id,
        parser=meta.parser,
        object_key=meta.object_key,
        backend=meta.backend,
        bucket=meta.bucket,
        encrypted=meta.encrypted,
        key_version=meta.key_version,
        raw_bytes=meta.raw_bytes,
        stored_bytes=meta.stored_bytes,
        sha256=meta.sha256,
        created_by=meta.created_by,
        created_at=meta.created_at,
    )


@router.get(
    "",
    summary="List archived raw log objects in S3/local object storage",
    operation_id="list_raw_logs",
    response_model=RawLogObjectList,
    responses=_ERRORS,
)
def list_raw_logs(
    request: Request,
    _auth: Reader,
    session: DbSession,
    source_id: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> RawLogObjectList:
    items = request.app.state.raw_log_store.list_batches(session, source_id=source_id, limit=limit)
    return RawLogObjectList(items=[_out(item) for item in items])


@router.get(
    "/{object_id}/download",
    summary="Download and verify an archived raw log batch",
    operation_id="download_raw_log",
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "Object not found"}},
)
def download_raw_log(
    object_id: str,
    request: Request,
    _auth: Reader,
    session: DbSession,
) -> Response:
    meta, raw = request.app.state.raw_log_store.get_batch(session, object_id)
    filename = f"{meta.source_id}-{meta.id[:8]}.log"
    return Response(
        content=raw,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-SHA256": meta.sha256,
            "Cache-Control": "no-store",
        },
    )


@router.delete(
    "/{object_id}",
    status_code=204,
    summary="Delete an archived raw log batch from object storage",
    operation_id="delete_raw_log",
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "Object not found"}},
)
def delete_raw_log(
    object_id: str,
    request: Request,
    _auth: Purger,
    session: DbSession,
) -> Response:
    meta = request.app.state.raw_log_store.delete_batch(session, object_id)
    record(
        session,
        "raw_log.deleted",
        target_type="raw_log",
        target_id=meta.id,
        after={"source_id": meta.source_id, "raw_bytes": meta.raw_bytes},
        organization_id=meta.organization_id,
    )
    session.commit()
    return Response(status_code=204)
