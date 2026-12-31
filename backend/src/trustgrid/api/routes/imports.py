"""Upload identity data (FND-09).

The file is the request body (Content-Type text/csv or application/json), with the kind of data
in the `import_type` query parameter. Sign-in and the analyst role are checked before a single
byte of the body is read, and the body is read in pieces so an oversize upload is stopped early.
"""

from functools import partial
from typing import Annotated, cast

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.uploads import read_limited
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import (
    InvalidRequestError,
    NotFoundError,
    UnsupportedMediaTypeError,
)
from trustgrid.db.repositories import ImportRepository
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.exposure.import_service import ExposureImportService, Saved
from trustgrid.identity.snapshot_service import invalidate_organization_risk
from trustgrid.ingest.formats import validate_options
from trustgrid.ingest.hr_service import HrImportService
from trustgrid.ingest.integration_service import IntegrationImportService
from trustgrid.ingest.link_service import LinkImportService
from trustgrid.ingest.permission_service import (
    GrantImportService,
    GrantType,
    allowed_source_formats,
)
from trustgrid.ingest.service import ImportService
from trustgrid.schemas.imports import ImportFormat, ImportReport, ImportType, SourceFormatName

router = APIRouter(prefix="/imports", tags=["imports"])
# Imports run one at a time (see api/locks.py): a second large import queues instead of failing.
Analyst = Annotated[AuthContext, Depends(require_permission(Permission.IMPORTS_WRITE))]
ImportReader = Annotated[AuthContext, Depends(require_permission(Permission.IMPORTS_READ))]

_CSV_TYPES = {"text/csv", "application/csv", "application/vnd.ms-excel"}
_OWN_LAYOUT = ("hr", "access_links", "integrations", "infrastructure", "people")
_JSON_TYPES = {"application/json"}

_BODY_DOC = {
    "requestBody": {
        "required": True,
        "description": "The file itself, as the raw request body.",
        "content": {
            "text/csv": {"schema": {"type": "string", "format": "binary"}},
            "application/json": {"schema": {"type": "string", "format": "binary"}},
        },
    }
}


def _format_of(request: Request) -> ImportFormat:
    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type in _CSV_TYPES:
        return "csv"
    if media_type in _JSON_TYPES:
        return "json"
    raise UnsupportedMediaTypeError("Send the file as text/csv or application/json")


def _saved(session: Session, report: ImportReport) -> ImportReport:
    """Record the import in the audit log, mark stored risk stale, and commit (FND-06, PLT-10)."""
    _audit(session, report, report.status, report)
    invalidate_organization_risk(session, organization_for_insert(session))
    session.commit()
    return report


def _audit(
    session: Session, report: ImportReport, status: str, stored: ImportReport | Saved | None
) -> None:
    """`stored`: what was written; None while that is not known. A large import is committed in
    parts and has two entries: that it started, and how it ended."""
    counts = (
        {}
        if stored is None
        else {
            "created": stored.created,
            "updated": stored.updated,
            "unchanged": stored.unchanged,
            "failed": report.failed,
        }
    )
    record(
        session,
        "import.created",
        target_type="import",
        target_id=report.id,
        after={
            "import_type": report.import_type,
            "filename": report.filename,
            "status": status,
            "rows_total": report.rows_total,
            **counts,
            "strict": report.strict,
        },
    )


@router.post(
    "",
    status_code=202,
    summary="Upload and validate a data file",
    description=(
        "Valid rows are saved and bad rows are skipped and listed. Processing is finished when "
        "the response arrives, so the body already holds the final counts. With `strict=true`, "
        "any bad row rejects the whole file and nothing is saved."
    ),
    operation_id="create_import",
    response_model=ImportReport,
    openapi_extra=_BODY_DOC,
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required"},
        403: {"model": ErrorResponse, "description": "Analyst role required"},
        413: {"model": ErrorResponse, "description": "File too large"},
        415: {"model": ErrorResponse, "description": "Not CSV or JSON, or compressed"},
        422: {
            "model": ErrorResponse,
            "description": "The file cannot be read (details.reason) or the options do not fit",
        },
    },
)
async def create_import(
    request: Request,
    auth: Analyst,
    session: DbSession,
    import_type: Annotated[ImportType, Query()],
    filename: Annotated[
        str | None, Query(max_length=255, description="Shown in the report")
    ] = None,
    strict: Annotated[bool, Query(description="Reject the whole file if any row is bad")] = False,
    source_format: Annotated[
        SourceFormatName,
        Query(description="What the file is: our own layout, or a directory export"),
    ] = "generic",
    source: Annotated[
        str | None,
        Query(
            pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$",
            description="Source tag for every row (directory formats only); default ad, entra, aws",
        ),
    ] = None,
) -> ImportReport:
    settings = request.app.state.settings
    file_format = _format_of(request)
    grant_type = (
        None if import_type in ("identities", *_OWN_LAYOUT) else cast(GrantType, import_type)
    )
    allowed = allowed_source_formats(grant_type) if grant_type else None
    if import_type in _OWN_LAYOUT and (source_format != "generic" or source is not None):
        raise InvalidRequestError(
            "HR roster, access-link, integration, infrastructure and people files use our own "
            "layout: leave source_format and source out"
        )
    if allowed is not None and len(allowed) > 1:
        if source_format not in allowed:
            raise InvalidRequestError(
                f"{import_type.capitalize()} files are in our own layout or an export we read: "
                "use source_format " + " or ".join(sorted(allowed))
            )
    elif allowed is not None and (source_format != "generic" or source is not None):
        raise InvalidRequestError(
            f"{import_type.capitalize()} files use our own layout: leave source_format and "
            "source out"
        )
    validate_options(source_format, file_format, source)  # before any of the body is read
    data = await read_limited(request, settings.import_max_bytes)

    def work() -> ImportReport:
        if import_type == "infrastructure" or import_type == "people":
            service = ExposureImportService(session, settings, import_type)
            read = service.read(user_id=auth.user.id, file_format=file_format, data=data)
            with bulk_write_lock:
                return service.store(
                    read,
                    user_id=auth.user.id,
                    filename=filename,
                    strict=strict,
                    audit=partial(_audit, session),
                )
        with bulk_write_lock:
            if import_type == "integrations":
                report = IntegrationImportService(session, settings).run(
                    user_id=auth.user.id,
                    file_format=file_format,
                    data=data,
                    filename=filename,
                    strict=strict,
                )
                return _saved(session, report)
            if import_type == "access_links":
                report = LinkImportService(session, settings).run(
                    user_id=auth.user.id,
                    file_format=file_format,
                    data=data,
                    filename=filename,
                    strict=strict,
                )
                return _saved(session, report)
            if import_type == "hr":
                report = HrImportService(session, settings).run(
                    user_id=auth.user.id,
                    file_format=file_format,
                    data=data,
                    filename=filename,
                    strict=strict,
                )
                return _saved(session, report)
            report = (
                GrantImportService(session, settings, import_type).run(
                    user_id=auth.user.id,
                    file_format=file_format,
                    data=data,
                    filename=filename,
                    strict=strict,
                    source_format=source_format,
                    source=source,
                )
                if import_type != "identities"
                else ImportService(session, settings).run(
                    user_id=auth.user.id,
                    import_type=import_type,
                    file_format=file_format,
                    data=data,
                    filename=filename,
                    strict=strict,
                    source_format=source_format,
                    source=source,
                )
            )
            return _saved(session, report)

    try:
        return await run_in_threadpool(work)
    except BaseException:
        session.rollback()
        raise


@router.get(
    "/{import_id}",
    summary="Import status and errors",
    operation_id="get_import",
    response_model=ImportReport,
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required"},
        403: {"model": ErrorResponse, "description": "Analyst role required"},
        404: {"model": ErrorResponse, "description": "No such import"},
    },
)
def get_import(import_id: str, _auth: ImportReader, session: DbSession) -> ImportReport:
    report = ImportRepository(session).get(import_id)
    if report is None:
        raise NotFoundError("Import not found")
    return report
