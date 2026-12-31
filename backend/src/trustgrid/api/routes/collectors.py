"""Collector packs, the collectors made from them, and the health of every log source.

An enterprise administrator connects collectors for their own organization; a platform
administrator for any. Analysts can run one or hand it a file. A credential goes in and never comes
back out.
"""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from trustgrid.api.collector_schemas import (
    CollectorCreate,
    CollectorDetail,
    CollectorList,
    CollectorOut,
    CollectorUpdate,
    CoverageOut,
    HealthOut,
    PackApiOut,
    PackDetail,
    PackList,
    PackOut,
    PackSettingOut,
    SampleEvent,
    SourceHealthResponse,
    SourceOut,
)
from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.uploads import read_limited
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.secret_box import box_for_session
from trustgrid.auth.service import AuthContext
from trustgrid.collect.engine import CollectorEngine
from trustgrid.collect.health import SourceHealth
from trustgrid.collect.pack import Pack, packs, preview
from trustgrid.collect.service import CollectorService, health_of, pack_named, source_health
from trustgrid.core.errors import InvalidRequestError
from trustgrid.db.collector_repository import CollectorRepository
from trustgrid.incidents.privacy import leave_out_registrations
from trustgrid.schemas.collector import Collector, CollectorRun, Transport, Trigger

router = APIRouter(prefix="/collectors", tags=["collectors"])
pack_router = APIRouter(prefix="/collector-packs", tags=["collectors"])
source_router = APIRouter(prefix="/sources", tags=["collectors"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.COLLECTORS_READ))]
Manager = Annotated[AuthContext, Depends(require_permission(Permission.COLLECTORS_MANAGE))]
Runner = Annotated[AuthContext, Depends(require_permission(Permission.EVENTS_WRITE))]

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "No such collector"}}
_BUSY = {**_ONE, 409: {"model": ErrorResponse, "description": "It is running already"}}
RUNS_SHOWN = 25


def _service(request: Request, session: Session) -> CollectorService:
    return CollectorService(session, box_for_session(session, request.app.state.settings))


def _engine(request: Request) -> CollectorEngine:
    engine: CollectorEngine = request.app.state.collectors
    return engine


def _health(found: SourceHealth) -> HealthOut:
    return HealthOut(
        status=found.status, reason=found.reason, needs_attention=found.needs_attention
    )


def _out(collector: Collector, health: SourceHealth) -> CollectorOut:
    pack = packs().get(collector.pack_id)
    shown = collector.model_dump(include=set(CollectorOut.model_fields))
    return CollectorOut(
        **shown, pack_name=pack.name if pack else collector.pack_id, health=_health(health)
    )


def _detail(request: Request, session: Session, collector_id: str) -> CollectorDetail:
    collector = _service(request, session).get(collector_id)
    waiting, failed = (
        _engine(request).folder_of(collector_id).counts()
        if collector.transport is Transport.FOLDER
        else (0, 0)
    )
    health = health_of(session, datetime.now(UTC))[collector_id]
    return CollectorDetail(
        **_out(collector, health).model_dump(),
        files_waiting=waiting,
        files_failed=failed,
        runs=CollectorRepository(session).runs(collector_id, RUNS_SHOWN),
    )


# Packs ------------------------------------------------------------------------------------------
def _pack(pack: Pack, used: int) -> PackOut:
    api = pack.api
    shown = pack.model_dump(include=set(PackOut.model_fields) - {"api"})
    return PackOut(
        **shown,
        source_type=pack.source_type.value,
        transports=pack.transports,
        api=None
        if api is None
        else PackApiOut(
            settings=[
                PackSettingOut(name=s.name, label=s.label, example=s.example, help=s.help)
                for s in api.settings
            ],
            credential_label=api.credential_label,
            credential_help=api.credential_help,
            scopes=api.scopes,
            hosts=api.hosts,
            first_days=api.first_days,
        ),
        collectors=used,
    )


def _used(session: Session) -> dict[str, int]:
    counts: dict[str, int] = {}
    for collector in CollectorRepository(session).list_all():
        counts[collector.pack_id] = counts.get(collector.pack_id, 0) + 1
    return counts


@pack_router.get(
    "",
    summary="The collector packs that can be connected",
    operation_id="list_collector_packs",
    response_model=PackList,
    responses=_ERRORS,
)
def list_packs(request: Request, _auth: Reader, session: DbSession) -> PackList:
    used = _used(session)
    return PackList(
        items=[_pack(p, used.get(p.id, 0)) for p in sorted(packs().values(), key=lambda p: p.name)],
        outbound_calls=request.app.state.settings.allow_external_calls,
    )


@pack_router.get(
    "/{pack_id}",
    summary="One pack, with its sample log turned into events",
    description="The sample goes through the same parser and normalizer as real logs. Nothing is "
    "stored.",
    operation_id="get_collector_pack",
    response_model=PackDetail,
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "No such pack"}},
)
def get_pack(pack_id: str, _auth: Reader, session: DbSession) -> PackDetail:
    pack = pack_named(pack_id)
    events, refused = preview(pack)
    return PackDetail(
        **_pack(pack, _used(session).get(pack_id, 0)).model_dump(),
        sample_events=[
            SampleEvent(
                ts=e.ts,
                action=e.action,
                actor=e.actor.name,
                outcome=e.outcome.value,
                src_ip=e.src_ip,
                target=e.target.id if e.target else None,
            )
            for e in events
        ],
        sample_refused=refused,
    )


# Collectors -------------------------------------------------------------------------------------
@router.get(
    "",
    summary="The connected collectors and how each one is doing",
    operation_id="list_collectors",
    response_model=CollectorList,
    responses=_ERRORS,
)
def list_collectors(_auth: Reader, session: DbSession) -> CollectorList:
    health = health_of(session, datetime.now(UTC))
    items = [_out(c, health[c.id]) for c in CollectorRepository(session).list_all()]
    return CollectorList(items=items, total=len(items))


@router.post(
    "",
    summary="Connect a collector",
    description=(
        "`folder` reads files dropped in the collector's inbox or uploaded to it. `api` reads the "
        "vendor's own log API with a read-only credential, only from the hosts the pack names, "
        "and only if this installation allows outbound calls."
    ),
    operation_id="create_collector",
    status_code=201,
    response_model=CollectorDetail,
    responses={
        **_ERRORS,
        409: {"model": ErrorResponse, "description": "The source name is taken"},
        422: {"model": ErrorResponse, "description": "A setting is wrong, or asks for write"},
    },
)
def create_collector(
    body: CollectorCreate, request: Request, _auth: Manager, session: DbSession
) -> CollectorDetail:
    created = _service(request, session).create(
        pack_id=body.pack_id,
        name=body.name.strip(),
        source_id=body.source_id,
        transport=body.transport,
        settings=body.settings,
        credential=body.credential,
        scopes=body.scopes,
        interval_minutes=body.interval_minutes,
        time_zone=body.time_zone,
        now=datetime.now(UTC),
    )
    session.commit()
    if created.transport is Transport.FOLDER:
        _engine(request).folder_of(created.id).prepare()
    return _detail(request, session, created.id)


@router.get(
    "/{collector_id}",
    summary="One collector with its latest runs",
    operation_id="get_collector",
    response_model=CollectorDetail,
    responses=_ONE,
)
def get_collector(
    collector_id: str, request: Request, _auth: Reader, session: DbSession
) -> CollectorDetail:
    return _detail(request, session, collector_id)


@router.patch(
    "/{collector_id}",
    summary="Pause, resume or change a collector",
    description="A new credential, new settings or resuming also clears earlier failures.",
    operation_id="update_collector",
    response_model=CollectorDetail,
    responses={**_ONE, 422: {"model": ErrorResponse, "description": "A setting is wrong"}},
)
def update_collector(
    collector_id: str,
    body: CollectorUpdate,
    request: Request,
    _auth: Manager,
    session: DbSession,
) -> CollectorDetail:
    _service(request, session).change(collector_id, body.given(), datetime.now(UTC))
    session.commit()
    return _detail(request, session, collector_id)


@router.delete(
    "/{collector_id}",
    summary="Remove a collector",
    description=(
        "Its run history, credential and any raw files it holds are deleted. The events it "
        "collected stay: purge the source to remove those."
    ),
    operation_id="delete_collector",
    status_code=204,
    responses=_ONE,
)
def delete_collector(
    collector_id: str, request: Request, _auth: Manager, session: DbSession
) -> Response:
    _service(request, session).delete(collector_id)
    session.commit()
    _engine(request).forget_files(collector_id)
    return Response(status_code=204)


@router.post(
    "/{collector_id}/run",
    summary="Run a collector now",
    description="Works for a paused collector too. The answer says how the run went.",
    operation_id="run_collector",
    response_model=CollectorRun,
    responses=_BUSY,
)
def run_collector(
    collector_id: str, request: Request, _auth: Runner, session: DbSession
) -> CollectorRun:
    _service(request, session).get(collector_id)  # 404 for another organization's
    record(session, "collector.run", target_type="collector", target_id=collector_id)
    session.commit()
    # The engine works in its own sessions; this one was committed, so it holds nothing.
    return _engine(request).run(collector_id, Trigger.MANUAL)


@router.post(
    "/{collector_id}/files",
    summary="Hand a collector a log file",
    description="The file is the raw request body. It joins the inbox and is read at once.",
    operation_id="upload_collector_file",
    response_model=CollectorRun,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
            },
        }
    },
    responses={
        **_BUSY,
        413: {"model": ErrorResponse, "description": "File too large"},
        422: {"model": ErrorResponse, "description": "This collector does not read files"},
    },
)
async def upload_file(
    collector_id: str,
    request: Request,
    _auth: Runner,
    session: DbSession,
    filename: Annotated[str, Query(min_length=1, max_length=200)],
) -> CollectorRun:
    collector = _service(request, session).get(collector_id)
    if collector.transport is not Transport.FOLDER:
        raise InvalidRequestError("This collector reads from the vendor's API, not from files")
    data = await read_limited(request, request.app.state.settings.import_max_bytes)

    def work() -> CollectorRun:
        name = _engine(request).folder_of(collector_id).put(filename, data)
        record(
            session,
            "collector.file_uploaded",
            target_type="collector",
            target_id=collector_id,
            after={"file": name, "bytes": len(data)},
        )
        session.commit()
        return _engine(request).run(collector_id, Trigger.UPLOAD)

    return await run_in_threadpool(work)


# Sources ----------------------------------------------------------------------------------------
@source_router.get(
    "/health",
    summary="Is each log source still sending, and what is missing",
    description=(
        "Every source that has events or a collector. A source that normally sends events every "
        "day and stopped is `silent`; one with too little history is `unknown`, never `ok`."
    ),
    operation_id="source_health",
    response_model=SourceHealthResponse,
    responses=_ERRORS,
)
def get_source_health(_auth: Reader, session: DbSession) -> SourceHealthResponse:
    leave_out_registrations(session)
    reports, coverage = source_health(session, datetime.now(UTC))
    return SourceHealthResponse(
        items=[
            SourceOut(
                organization_id=r.organization_id,
                source_id=r.source_id,
                source_type=r.source_type.value,
                events=r.events,
                last_event_at=r.last_event_at,
                lag_minutes=r.lag_minutes,
                collector_id=r.collector.id if r.collector else None,
                collector_name=r.collector.name if r.collector else None,
                health=_health(r.health),
            )
            for r in reports
        ],
        needs_attention=sum(1 for r in reports if r.health.needs_attention),
        coverage=[
            CoverageOut(
                source_type=c.source_type.value,
                label=c.label,
                covered=c.covered,
                sources=c.sources,
                packs=c.packs,
            )
            for c in coverage
        ],
    )
