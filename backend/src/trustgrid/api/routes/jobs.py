"""Out-of-process background jobs: enqueue heavy work and check its status (PLT-09)."""

from typing import Annotated, Any
from uuid import uuid4

from fastapi import APIRouter, Depends, Query, Request
from starlette.concurrency import run_in_threadpool

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import ErrorResponse, JobOut, JobPage, QueueStatusResponse
from trustgrid.api.uploads import read_limited
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError, NotFoundError, UnsupportedMediaTypeError
from trustgrid.db.job_repository import BackgroundJob, JobRepository, JobStatus
from trustgrid.identity.snapshot_service import RECOMPUTE_JOB_KIND
from trustgrid.ingest.logs import PARSERS
from trustgrid.ingest.normalize import zone_named
from trustgrid.worker.handlers import stage_job_file

router = APIRouter(prefix="/jobs", tags=["jobs"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.EVENTS_READ))]
Writer = Annotated[AuthContext, Depends(require_permission(Permission.EVENTS_WRITE))]
Importer = Annotated[AuthContext, Depends(require_permission(Permission.IMPORTS_WRITE))]
Detector = Annotated[AuthContext, Depends(require_permission(Permission.INCIDENTS_MANAGE))]

_LOG_TYPES = {
    "application/json",
    "application/x-ndjson",
    "application/jsonl",
    "text/plain",
    "application/octet-stream",
}
_BODY_DOC = {
    "requestBody": {
        "required": True,
        "description": "The log file itself, as the raw request body.",
        "content": {
            kind: {"schema": {"type": "string", "format": "binary"}} for kind in sorted(_LOG_TYPES)
        },
    }
}
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "No such job"}}


def _job_out(job: BackgroundJob) -> JobOut:
    return JobOut(
        id=job.id,
        kind=job.kind,
        status=job.status,
        idempotency_key=job.idempotency_key,
        result=job.result,
        error=job.error,
        attempts=job.attempts,
        max_attempts=job.max_attempts,
        created_at=job.created_at,
        started_at=job.started_at,
        finished_at=job.finished_at,
        updated_at=job.updated_at,
    )


@router.get(
    "/queue-status",
    summary="Inspect the active background job queue backend (DB or Redpanda/Kafka)",
    operation_id="job_queue_status",
    response_model=QueueStatusResponse,
    responses=_ERRORS,
)
def job_queue_status(request: Request, _: Reader) -> QueueStatusResponse:
    settings = request.app.state.settings
    q = getattr(request.app.state, "stream_queue", None)
    if settings.queue_backend == "kafka" and q is not None:
        return QueueStatusResponse(
            backend="kafka",
            topic_prefix=q.topic_prefix,
            consumer_group=q.consumer_group,
            healthy=bool(q.health()),
        )
    return QueueStatusResponse(
        backend="db",
        topic_prefix=None,
        consumer_group=None,
        healthy=True,
    )


@router.get(
    "",
    summary="List background jobs",
    operation_id="list_jobs",
    response_model=JobPage,
    responses=_ERRORS,
)
def list_jobs(
    _: Reader,
    session: DbSession,
    status: Annotated[JobStatus | None, Query()] = None,
    kind: Annotated[str | None, Query(max_length=64)] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> JobPage:
    items, total = JobRepository(session).list_jobs(
        status=status, kind=kind, page=page, page_size=page_size
    )
    return JobPage(
        items=[_job_out(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{job_id}",
    summary="Status and result of one background job",
    operation_id="get_job",
    response_model=JobOut,
    responses=_ONE,
)
def get_job(_: Reader, session: DbSession, job_id: str) -> JobOut:
    job = JobRepository(session).get(job_id)
    if job is None:
        raise NotFoundError("Job not found")
    return _job_out(job)


@router.post(
    "/events-ingest",
    status_code=202,
    summary="Queue a log file for background ingestion",
    description=(
        "Stages the log file on disk and returns immediately with a queued job id so large "
        "uploads do not stall API requests. A background worker parses and inserts the events "
        "idempotently in batches."
    ),
    operation_id="enqueue_event_ingest",
    response_model=JobOut,
    openapi_extra=_BODY_DOC,
    responses={
        **_ERRORS,
        413: {"model": ErrorResponse, "description": "File too large"},
        415: {"model": ErrorResponse, "description": "Not a text or JSON log"},
        422: {"model": ErrorResponse, "description": "Unknown parser, source name or time zone"},
    },
)
async def enqueue_event_ingest(
    request: Request,
    _: Writer,
    session: DbSession,
    parser: Annotated[str, Query(description="Which kind of log: see GET /events/parsers")],
    source_id: Annotated[
        str,
        Query(
            pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$",
            description="Name this source, e.g. okta-prod",
        ),
    ],
    time_zone: Annotated[
        str, Query(max_length=64, description="Zone for times that have none")
    ] = "UTC",
    idempotency_key: Annotated[
        str | None, Query(min_length=1, max_length=128, description="Optional deduplication key")
    ] = None,
) -> JobOut:
    if parser not in PARSERS:
        raise InvalidRequestError("Unknown parser: see GET /events/parsers for the names")
    if zone_named(time_zone) is None:
        raise InvalidRequestError("Unknown time zone: use an IANA name such as Europe/Paris")
    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type not in _LOG_TYPES:
        raise UnsupportedMediaTypeError("Send the log as application/json, NDJSON or text/plain")
    settings = request.app.state.settings
    max_bytes = max(settings.import_max_bytes, settings.collect_max_file_bytes)
    data = await read_limited(request, max_bytes)

    def _enqueue() -> JobOut:
        job_id = str(uuid4())
        staged = stage_job_file(settings, job_id, data)
        job, created = JobRepository(session).enqueue(
            "event_ingest",
            {
                "file_path": str(staged),
                "parser": parser,
                "source_id": source_id,
                "time_zone": time_zone,
                "cleanup_file": True,
            },
            job_id=job_id,
            idempotency_key=idempotency_key,
        )
        if not created:
            staged.unlink(missing_ok=True)
        record(
            session,
            "job.enqueued",
            target_type="background_job",
            target_id=job.id,
            after={"kind": job.kind, "source_id": source_id, "parser": parser, "created": created},
        )
        session.commit()
        return _job_out(job)

    return await run_in_threadpool(_enqueue)


@router.post(
    "/detect",
    status_code=202,
    summary="Queue detection rules to run in the background",
    operation_id="enqueue_detection",
    response_model=JobOut,
    responses=_ERRORS,
)
def enqueue_detection(
    _: Detector,
    session: DbSession,
    days: Annotated[int, Query(ge=1, le=90, description="How far back to look")] = 7,
    idempotency_key: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
) -> JobOut:
    job, created = JobRepository(session).enqueue(
        "detect",
        {"days": days},
        idempotency_key=idempotency_key,
    )
    record(
        session,
        "job.enqueued",
        target_type="background_job",
        target_id=job.id,
        after={"kind": job.kind, "days": days, "created": created},
    )
    session.commit()
    return _job_out(job)


@router.post(
    "/recompute-risk",
    status_code=202,
    summary="Queue stored findings and risk score recalculation in the background",
    operation_id="enqueue_recompute_risk",
    response_model=JobOut,
    responses=_ERRORS,
)
def enqueue_recompute_risk(
    _: Importer,
    session: DbSession,
    idempotency_key: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
) -> JobOut:
    job, created = JobRepository(session).enqueue(
        RECOMPUTE_JOB_KIND,
        {},
        idempotency_key=idempotency_key,
    )
    record(
        session,
        "job.enqueued",
        target_type="background_job",
        target_id=job.id,
        after={"kind": job.kind, "created": created},
    )
    session.commit()
    return _job_out(job)
