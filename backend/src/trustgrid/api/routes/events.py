"""Send logs in, and see what could not be used (TEL-02).

`POST /events/ingest` takes a log file as the request body, with the parser (the kind of log) and
the name of the source it came from in the query. Every record read is saved as an event, skipped
as one already saved, or quarantined with a reason, and the response says how many of each.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from starlette.concurrency import run_in_threadpool

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import write_lock
from trustgrid.api.schemas import (
    ErrorResponse,
    EventStoreStatusResponse,
    ParserOut,
    QuarantineOut,
    QuarantinePage,
)
from trustgrid.api.uploads import read_limited
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError, UnsupportedMediaTypeError
from trustgrid.db.repositories import QuarantineRepository
from trustgrid.ingest.event_service import EventIngestService
from trustgrid.ingest.logs import PARSERS
from trustgrid.ingest.normalize import zone_named
from trustgrid.schemas.ingest import IngestReport

router = APIRouter(prefix="/events", tags=["events"])
Writer = Annotated[AuthContext, Depends(require_permission(Permission.EVENTS_WRITE))]
Reader = Annotated[AuthContext, Depends(require_permission(Permission.EVENTS_READ))]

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


@router.get(
    "/parsers",
    summary="The kinds of log that can be sent in",
    operation_id="list_log_parsers",
    response_model=list[ParserOut],
    responses=_ERRORS,
)
def list_parsers(_: Reader) -> list[ParserOut]:
    return [
        ParserOut(name=p.name, source_type=p.source_type.value, description=p.description)
        for p in PARSERS.values()
    ]


@router.get(
    "/store-status",
    summary="Inspect the active event store backend and DB-level tenant isolation",
    operation_id="event_store_status",
    response_model=EventStoreStatusResponse,
    responses=_ERRORS,
)
def event_store_status(request: Request, _: Reader) -> EventStoreStatusResponse:
    settings = request.app.state.settings
    ch_store = getattr(request.app.state, "clickhouse_store", None)
    if settings.event_store == "clickhouse" and ch_store is not None:
        return EventStoreStatusResponse(
            backend="clickhouse",
            dialect="clickhouse",
            database=ch_store.database,
            tenant_isolation="clickhouse_row_policy",
            healthy=bool(ch_store.ping()),
        )
    dialect = request.app.state.engine.dialect.name
    isolation = "postgresql_rls" if dialect == "postgresql" else "session_scope"
    return EventStoreStatusResponse(
        backend="sql",
        dialect=dialect,
        database=None,
        tenant_isolation=isolation,
        healthy=True,
    )


@router.post(
    "/ingest",
    status_code=202,
    summary="Send a log file in",
    description=(
        "Valid records become events. A record that cannot (bad time, no actor, not JSON, ...) is "
        "quarantined with a reason and the rest are still saved. Sending the same file again adds "
        "nothing: events already saved are counted as duplicates. A time with no zone is read in "
        "`time_zone` (an IANA name such as `Europe/Paris`; UTC if left out). Processing is "
        "finished when the response arrives."
    ),
    operation_id="ingest_events",
    response_model=IngestReport,
    openapi_extra=_BODY_DOC,
    responses={
        **_ERRORS,
        413: {"model": ErrorResponse, "description": "File too large"},
        415: {"model": ErrorResponse, "description": "Not a text or JSON log"},
        422: {"model": ErrorResponse, "description": "Unknown parser, source name or time zone"},
    },
)
async def ingest_events(
    request: Request,
    auth: Writer,
    session: DbSession,
    parser: Annotated[str, Query(description="Which kind of log: see GET /events/parsers")],
    source_id: Annotated[
        str,
        Query(
            pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$",
            description="Name this source, e.g. okta-prod. Purging the source removes its events",
        ),
    ],
    time_zone: Annotated[
        str, Query(max_length=64, description="Zone for times that have none")
    ] = "UTC",
) -> IngestReport:
    if parser not in PARSERS:
        raise InvalidRequestError("Unknown parser: see GET /events/parsers for the names")
    zone = zone_named(time_zone)
    if zone is None:
        raise InvalidRequestError("Unknown time zone: use an IANA name such as Europe/Paris")
    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type not in _LOG_TYPES:
        raise UnsupportedMediaTypeError("Send the log as application/json, NDJSON or text/plain")
    settings = request.app.state.settings
    data = await read_limited(request, settings.import_max_bytes)

    def work() -> IngestReport:
        service = EventIngestService(session, settings)
        # Before the lock: other organizations must not wait while this one's file is read.
        prepared = service.prepare(parser=parser, source_id=source_id, data=data, zone=zone)
        with write_lock(session):
            report = service.store(prepared)
            record(
                session,
                "events.ingested",
                target_type="event_source",
                target_id=source_id,
                after={
                    "parser": parser,
                    "received": report.received,
                    "accepted": report.accepted,
                    "duplicates": report.duplicates,
                    "quarantined": report.quarantined,
                },
            )
            session.commit()
            return report

    return await run_in_threadpool(work)


@router.get(
    "/quarantine",
    summary="Records that could not be turned into events",
    description="Newest first. Each says why; a record that would not parse has no original.",
    operation_id="list_quarantine",
    response_model=QuarantinePage,
    responses=_ERRORS,
)
def list_quarantine(
    _: Reader,
    session: DbSession,
    source_id: Annotated[str | None, Query(max_length=128)] = None,
    reason: Annotated[str | None, Query(max_length=64)] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> QuarantinePage:
    repository = QuarantineRepository(session)
    items, total = repository.search(
        source_id=source_id, reason=reason, page=page, page_size=page_size
    )
    return QuarantinePage(
        items=[QuarantineOut(**entry.model_dump()) for entry in items],
        total=total,
        page=page,
        page_size=page_size,
        reasons=repository.reason_counts(),
    )
