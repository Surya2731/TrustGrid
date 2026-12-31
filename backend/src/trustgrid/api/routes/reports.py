"""Incident reports as Markdown or PDF (RSP-09)."""

from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.downloads import PDFS, FileResponseOnce
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.schemas_platform import ReportFormat
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.reporting.files import as_download, file_of, in_a_filename
from trustgrid.reporting.gather import gather
from trustgrid.reporting.incident import build_report
from trustgrid.reporting.markdown import to_markdown
from trustgrid.reporting.pdf import to_pdf

router = APIRouter(prefix="/incidents", tags=["incidents"])
Exporter = Annotated[AuthContext, Depends(require_permission(Permission.REPORTS_EXPORT))]


_RESPONSES: dict[int | str, dict[str, Any]] = {
    200: {
        "content": {"text/markdown": {}, "application/pdf": {}},
        "description": "The report, as a file to download",
    },
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
    404: {"model": ErrorResponse, "description": "Not found"},
    503: {"model": ErrorResponse, "description": "Too many PDF reports at once; see Retry-After"},
}


@router.get(
    "/{incident_id}/report",
    summary="Download the report of an incident",
    description="Timeline, impact, actions taken and what to do next. Audited.",
    operation_id="incident_report",
    response_class=Response,
    responses=_RESPONSES,
)
def incident_report(
    request: Request,
    auth: Exporter,
    session: DbSession,
    incident_id: str,
    report_format: Annotated[ReportFormat, Query(alias="format")] = "md",
) -> Response:
    pdf = report_format == "pdf"
    with PDFS.take(auth) if pdf else nullcontext():
        case = gather(request, session, auth, incident_id, datetime.now(UTC))
        incident = case.incident
        # Reading is over. This gives the database connection back, which others need while the
        # PDF waits for its turn, and starts afresh, or a write in between would refuse ours.
        session.rollback()
        report = build_report(case)
        file = file_of(to_pdf(report) if pdf else to_markdown(report).encode())
        try:
            with bulk_write_lock:  # an import may be writing: wait for it instead of failing
                record(
                    session,
                    "report.exported",
                    target_type="incident",
                    target_id=incident.id,
                    after={"reference": incident.reference, "format": report_format},
                    organization_id=incident.organization_id,
                )
                session.commit()
        except BaseException:
            file.close()
            raise
    # Every organization has an INC-0001. A name in another script leaves nothing; the head has it.
    whose = in_a_filename(case.organization)
    name = f"incident-{incident.reference}{whose and '-'}{whose}.{report_format}"
    return FileResponseOnce(
        file,
        media_type="application/pdf" if pdf else "text/markdown",
        headers=as_download(name),
    )
