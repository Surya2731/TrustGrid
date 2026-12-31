"""Datasets: see what data is held, and purge one (FND-11).

A dataset is either real data from one source (the tag given at import, such as ad) or all the
generated demo data. Purging deletes its identities and import records (and, for generated data,
its events) in one transaction, writes a permanent purge record with counts only, and then
scrubs the database file so the deleted values are not left behind.

Events cannot be attributed to a real source yet, so a real purge does not touch them; the
telemetry importer (TEL-01) must tag its datasets before it can be purged this way.
"""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from starlette.concurrency import run_in_threadpool

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import DatasetList, ErrorResponse
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.db.collector_repository import CollectorRepository
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.identity.snapshot_service import invalidate_organization_risk
from trustgrid.incidents.privacy import leave_out_registrations
from trustgrid.schemas.dataset import PurgeResult

router = APIRouter(prefix="/datasets", tags=["datasets"])
log = get_logger("trustgrid.datasets")
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.DATASETS_READ))]
Admin = Annotated[AuthContext, Depends(require_permission(Permission.DATASETS_PURGE))]

_AUTH_ERRORS = {401: {"model": ErrorResponse, "description": "Authentication required"}}


@router.get(
    "",
    summary="List the datasets held",
    operation_id="list_datasets",
    response_model=DatasetList,
    responses=_AUTH_ERRORS,  # type: ignore[arg-type]
)
def list_datasets(_auth: Viewer, session: DbSession) -> DatasetList:
    leave_out_registrations(session)
    return DatasetList(items=PurgeRepository(session).datasets())


@router.delete(
    "",
    summary="Purge a dataset",
    description=(
        "Deletes every identity and import record of one dataset and records the purge. "
        "`confirm` must repeat the source (or `synthetic`). This cannot be undone; backups made "
        "earlier still hold the data."
    ),
    operation_id="purge_dataset",
    response_model=PurgeResult,
    responses={
        **_AUTH_ERRORS,  # type: ignore[dict-item]
        403: {"model": ErrorResponse, "description": "Admin role required"},
        404: {"model": ErrorResponse, "description": "No such dataset"},
        422: {"model": ErrorResponse, "description": "Missing, wrong or unconfirmed options"},
    },
)
async def purge_dataset(
    auth: Admin,
    session: DbSession,
    request: Request,
    kind: Annotated[Literal["real", "synthetic"], Query(description="Which kind of data")],
    confirm: Annotated[
        str, Query(min_length=1, max_length=64, description="Repeat the source, or `synthetic`")
    ],
    source: Annotated[
        str | None, Query(min_length=1, max_length=64, description="Source tag (real data only)")
    ] = None,
) -> PurgeResult:
    if kind == "real":
        if source is None:
            raise InvalidRequestError("Real data is purged by source: give the source option")
        expected = source
    else:
        if source is not None:
            raise InvalidRequestError("Generated data has no source: leave the source option out")
        expected = "synthetic"
    if confirm != expected:
        raise InvalidRequestError(f"To confirm, repeat the dataset name: {expected}")

    def work() -> PurgeResult:
        with bulk_write_lock:
            repository = PurgeRepository(session)
            holders = [  # collectors that may still keep the raw files of this data
                c.id
                for c in CollectorRepository(session).list_all()
                if (c.synthetic if kind == "synthetic" else c.source_id == source)
            ]
            counts = repository.delete_dataset(kind, source)
            if not any(counts):
                raise NotFoundError("No such dataset")
            result = repository.record(
                kind=kind, source=source, counts=counts, purged_by=auth.user.id
            )
            record(
                session,
                "dataset.purged",
                target_type="dataset",
                target_id=result.purge_id,
                after={
                    "kind": kind,
                    "source": source,
                    "identities_deleted": result.identities_deleted,
                    "imports_deleted": result.imports_deleted,
                    "events_deleted": result.events_deleted,
                    "live_changes_left": [c.model_dump() for c in result.live_changes_left],
                },
            )
            invalidate_organization_risk(session, organization_for_insert(session))
            session.commit()
            repository.scrub()
            for collector_id in holders:
                request.app.state.collectors.forget_files(collector_id)
            return result

    try:
        result = await run_in_threadpool(work)
    except BaseException:
        session.rollback()
        raise
    log.info(
        "dataset_purged",
        purge_id=result.purge_id,
        kind=kind,
        source=source,
        user_id=auth.user.id,
        identities=result.identities_deleted,
        imports=result.imports_deleted,
        events=result.events_deleted,
    )
    return result
