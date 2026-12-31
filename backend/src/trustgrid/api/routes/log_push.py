"""HTTPS log push endpoint for external log shippers (Vector, Fluent Bit, Filebeat) (TEL-19).

Authenticates callers with a scoped, expiring API key (FND-27) carrying ``logs:push`` (and
optionally restricted to specific ``allowed_sources`` and CIDRs). Supports ``Content-Encoding:
gzip`` with bounded streaming decompression to defeat zip bombs, synchronous ingest or async
background worker queueing (PLT-09) with ``Idempotency-Key`` deduplication, and production HTTPS
enforcement.
"""

import zlib
from typing import Annotated, Any, Literal
from uuid import uuid4

from fastapi import APIRouter, Header, Query, Request
from starlette.concurrency import run_in_threadpool

from trustgrid.api.deps import DbSession
from trustgrid.api.locks import write_lock
from trustgrid.api.schemas import ErrorResponse, LogPushResponse
from trustgrid.api.uploads import read_limited
from trustgrid.audit.recorder import record
from trustgrid.auth.api_keys import authenticate_api_key, extract_api_key_from_request
from trustgrid.auth.policy import extract_client_ip
from trustgrid.core.errors import (
    ForbiddenError,
    InvalidRequestError,
    PayloadTooLargeError,
    UnsupportedMediaTypeError,
)
from trustgrid.db.job_repository import JobRepository
from trustgrid.ingest.event_service import EventIngestService
from trustgrid.ingest.logs import PARSERS
from trustgrid.ingest.normalize import zone_named
from trustgrid.worker.handlers import stage_job_file
from trustgrid.worker.queue import QueueMessage

router = APIRouter(prefix="/ingest", tags=["events"])

_PUSH_TYPES = {
    "application/json",
    "application/x-ndjson",
    "application/jsonl",
    "text/plain",
    "application/octet-stream",
    "application/gzip",
}
_BODY_DOC = {
    "requestBody": {
        "required": True,
        "description": "Raw or gzip-compressed JSON / NDJSON log batch.",
        "content": {
            kind: {"schema": {"type": "string", "format": "binary"}} for kind in sorted(_PUSH_TYPES)
        },
    }
}


def _decompress_gzip_bounded(raw: bytes, max_bytes: int) -> bytes:
    """Decompress gzip with a hard output ceiling so zip bombs fail 413 without OOM."""
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = decomp.decompress(raw, max_bytes + 1)
        if len(out) > max_bytes or decomp.unconsumed_tail:
            raise PayloadTooLargeError(max_bytes)
        tail = decomp.flush(max_bytes - len(out) + 1)
        if len(out) + len(tail) > max_bytes:
            raise PayloadTooLargeError(max_bytes)
        if not decomp.eof:
            raise InvalidRequestError("Truncated gzip payload")
        return out + tail
    except zlib.error:
        raise InvalidRequestError("Malformed gzip payload") from None


def _require_https_in_prod(request: Request) -> None:
    if request.app.state.settings.env != "prod":
        return
    scheme = request.url.scheme.lower()
    forwarded = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if scheme != "https" and forwarded != "https":
        raise ForbiddenError


@router.post(
    "/push",
    status_code=202,
    summary="Push a log batch over HTTPS using a scoped API key",
    description=(
        "For log shippers (Vector, Fluent Bit, Filebeat). Authenticates with an API key that holds "
        "the `logs:push` scope via `X-API-Key` or `Authorization: Bearer tgk_live_...`. Supports "
        "`Content-Encoding: gzip` with bounded decompression and optional `mode=async` background "
        "queueing with `Idempotency-Key`."
    ),
    operation_id="push_logs",
    response_model=LogPushResponse,
    openapi_extra=_BODY_DOC,
    responses={
        401: {"model": ErrorResponse, "description": "Missing, expired, or revoked API key"},
        403: {
            "model": ErrorResponse,
            "description": "Missing logs:push scope, disallowed source/IP, or non-HTTPS in prod",
        },
        413: {"model": ErrorResponse, "description": "Compressed or decompressed batch too large"},
        415: {"model": ErrorResponse, "description": "Unsupported content type or encoding"},
        422: {"model": ErrorResponse, "description": "Unknown parser, source name, or gzip error"},
    },
)
async def push_logs(
    request: Request,
    session: DbSession,
    parser: Annotated[str, Query(description="Log parser name (see GET /events/parsers)")],
    source_id: Annotated[
        str,
        Query(
            pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$",
            description="Source identifier, e.g. okta-prod",
        ),
    ],
    time_zone: Annotated[str, Query(max_length=64)] = "UTC",
    mode: Annotated[Literal["sync", "async"], Query()] = "sync",
    idempotency_key: Annotated[
        str | None, Header(alias="Idempotency-Key", min_length=1, max_length=128)
    ] = None,
) -> LogPushResponse:
    _require_https_in_prod(request)
    if parser not in PARSERS:
        raise InvalidRequestError("Unknown parser: see GET /events/parsers for the names")
    zone = zone_named(time_zone)
    if zone is None:
        raise InvalidRequestError("Unknown time zone: use an IANA name such as Europe/Paris")

    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type and media_type not in _PUSH_TYPES:
        raise UnsupportedMediaTypeError(
            "Send log batches as application/json, application/x-ndjson, or text/plain"
        )

    encoding = request.headers.get("content-encoding", "").strip().lower()
    if encoding not in ("", "identity", "gzip"):
        raise UnsupportedMediaTypeError("Only identity and gzip Content-Encoding are supported")

    ctx = authenticate_api_key(
        session,
        extract_api_key_from_request(request),
        required_scope="logs:push",
        client_ip=extract_client_ip(request),
        source_id=source_id,
    )

    settings = request.app.state.settings
    raw_bytes = await read_limited(request, settings.import_max_bytes)
    compressed = encoding == "gzip" or media_type == "application/gzip"
    data = (
        _decompress_gzip_bounded(raw_bytes, settings.import_max_bytes) if compressed else raw_bytes
    )

    # Hook for optional raw-log archival into object storage (PLT-15) when configured.
    raw_object_key: str | None = None
    archiver: Any = getattr(request.app.state, "raw_log_store", None)
    if archiver is not None and settings.raw_log_archive_enabled:
        archived = archiver.put_batch(
            session,
            organization_id=ctx.organization_id,
            source_id=source_id,
            parser=parser,
            data=data,
            created_by=f"apikey:{ctx.prefix}",
        )
        raw_object_key = archived.object_key

    if mode == "async":
        job_id = str(uuid4())
        staged = stage_job_file(settings, job_id, data, suffix=".log")
        job_payload = {
            "file_path": str(staged),
            "parser": parser,
            "source_id": source_id,
            "time_zone": time_zone,
            "synthetic": False,
            "cleanup_file": True,
        }
        stream_queue: Any = getattr(request.app.state, "stream_queue", None)
        if settings.queue_backend == "kafka" and stream_queue is not None:
            stream_queue.publish(
                "jobs",
                QueueMessage(
                    id=job_id,
                    organization_id=ctx.organization_id,
                    kind="event_ingest",
                    payload=job_payload,
                    idempotency_key=idempotency_key,
                    traceparent=request.headers.get("traceparent"),
                ),
            )
            queued_job_id = job_id
        else:
            job, created = JobRepository(session).enqueue(
                "event_ingest",
                job_payload,
                idempotency_key=idempotency_key,
                job_id=job_id,
            )
            if not created:
                staged.unlink(missing_ok=True)
            queued_job_id = job.id
        record(
            session,
            "logs.pushed",
            target_type="event_source",
            target_id=source_id,
            after={
                "parser": parser,
                "mode": "async",
                "compressed": compressed,
                "job_id": queued_job_id,
                "bytes": len(data),
            },
            organization_id=ctx.organization_id,
            actor=ctx.as_actor(),
        )
        session.commit()
        return LogPushResponse(
            status="queued",
            mode="async",
            organization_id=ctx.organization_id,
            parser=parser,
            source_id=source_id,
            received=0,
            accepted=0,
            duplicates=0,
            quarantined=0,
            job_id=queued_job_id,
            raw_object_key=raw_object_key,
        )

    def _ingest_sync() -> LogPushResponse:
        service = EventIngestService(session, settings)
        prepared = service.prepare(parser=parser, source_id=source_id, data=data, zone=zone)
        ch_store: Any = getattr(request.app.state, "clickhouse_store", None)
        if ch_store is not None and prepared.events:
            ch_store.insert_events(ctx.organization_id, prepared.events)
        with write_lock(session):
            report = service.store(prepared)
            record(
                session,
                "logs.pushed",
                target_type="event_source",
                target_id=source_id,
                after={
                    "parser": parser,
                    "mode": "sync",
                    "compressed": compressed,
                    "received": report.received,
                    "accepted": report.accepted,
                    "duplicates": report.duplicates,
                    "quarantined": report.quarantined,
                },
                organization_id=ctx.organization_id,
                actor=ctx.as_actor(),
            )
            session.commit()
        return LogPushResponse(
            status="accepted",
            mode="sync",
            organization_id=ctx.organization_id,
            parser=parser,
            source_id=source_id,
            received=report.received,
            accepted=report.accepted,
            duplicates=report.duplicates,
            quarantined=report.quarantined,
            job_id=None,
            raw_object_key=raw_object_key,
        )

    return await run_in_threadpool(_ingest_sync)
