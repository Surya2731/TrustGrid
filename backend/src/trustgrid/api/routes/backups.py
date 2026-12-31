"""Managed encrypted backup and automated restore-check endpoints (PLT-08)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    BackupListResponse,
    BackupRunOut,
    BackupRunRequest,
    ErrorResponse,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError
from trustgrid.db.backup import BackupError
from trustgrid.db.backup_service import (
    BackupRunSummary,
    list_backup_runs,
    run_managed_backup,
    verify_and_test_backup_run,
)

router = APIRouter(prefix="/backups", tags=["backups"])
Manager = Annotated[AuthContext, Depends(require_permission(Permission.SETTINGS_MANAGE))]

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Administrator role required"},
}


def _out(item: BackupRunSummary) -> BackupRunOut:
    return BackupRunOut(
        id=item.id,
        archive_name=item.archive_name,
        encrypted=item.encrypted,
        key_version=item.key_version,
        size_bytes=item.size_bytes,
        sha256=item.sha256,
        dialect=item.dialect,
        alembic_revision=item.alembic_revision,
        total_rows=item.total_rows,
        status=item.status,
        error=item.error,
        restore_tested=item.restore_tested,
        restore_tested_at=item.restore_tested_at,
        restore_status=item.restore_status,
        restore_error=item.restore_error,
        created_by=item.created_by,
        created_at=item.created_at,
    )


@router.get(
    "",
    response_model=BackupListResponse,
    operation_id="list_backups",
    summary="List managed backups and restore test status",
    responses=_ERRORS,
)
def list_backups(
    request: Request,
    _: Manager,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> BackupListResponse:
    settings = request.app.state.settings
    items = list_backup_runs(session, limit=limit)
    return BackupListResponse(
        schedule_hours=settings.backup_schedule_hours,
        keep_count=settings.backup_keep_count,
        encrypt_default=settings.backup_encrypt,
        items=[_out(item) for item in items],
    )


@router.post(
    "/run",
    response_model=BackupRunOut,
    operation_id="run_backup",
    summary="Create an encrypted database backup and optionally run a restore test",
    responses={
        **_ERRORS,
        400: {"model": ErrorResponse, "description": "Backup could not be created"},
    },
)
def create_managed_backup(
    request: Request,
    auth: Manager,
    session: DbSession,
    body: BackupRunRequest | None = None,
) -> BackupRunOut:
    req = body or BackupRunRequest()
    try:
        summary = run_managed_backup(
            request.app.state.session_factory,
            request.app.state.settings,
            actor_email=auth.user.email,
            encrypt=req.encrypt,
            run_restore_test=req.test_restore,
        )
    except BackupError as err:
        raise InvalidRequestError(str(err)) from None

    record(
        session,
        "backup.created",
        target_type="backup",
        target_id=summary.id,
        after={
            "archive_name": summary.archive_name,
            "encrypted": summary.encrypted,
            "key_version": summary.key_version,
            "dialect": summary.dialect,
            "total_rows": summary.total_rows,
            "restore_status": summary.restore_status,
        },
    )
    if summary.restore_tested:
        record(
            session,
            "backup.restore_tested",
            target_type="backup",
            target_id=summary.id,
            after={
                "archive_name": summary.archive_name,
                "restore_status": summary.restore_status,
                "restore_error": summary.restore_error,
            },
        )
    session.commit()
    return _out(summary)


@router.post(
    "/{backup_id}/test-restore",
    response_model=BackupRunOut,
    operation_id="test_backup_restore",
    summary="Verify and test-restore a backup into a throwaway database",
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "Backup not found"}},
)
def verify_backup_restore(
    backup_id: str,
    request: Request,
    _: Manager,
    session: DbSession,
) -> BackupRunOut:
    summary = verify_and_test_backup_run(
        request.app.state.session_factory,
        request.app.state.settings,
        backup_id,
    )
    record(
        session,
        "backup.restore_tested",
        target_type="backup",
        target_id=summary.id,
        after={
            "archive_name": summary.archive_name,
            "restore_status": summary.restore_status,
            "restore_error": summary.restore_error,
        },
    )
    session.commit()
    return _out(summary)
