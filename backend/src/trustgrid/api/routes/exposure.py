"""Remote tools, infrastructure and people risk (TRM-11, TRM-12, IDN-13)."""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.schemas_exposure import (
    AssetFinding,
    AssetKind,
    DeletedCount,
    DependencyReviewPage,
    InfraAsset,
    InfraAssetList,
    PersonReview,
    PersonRisk,
    PersonRiskList,
    PersonSignal,
    RemoteToolList,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.db.exposure_repository import (
    PEOPLE_SOURCE,
    InfrastructureRepository,
    PeopleRepository,
)
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.exposure import service
from trustgrid.schemas.user import ORGANIZATION_ROLES
from trustgrid.supply.review_service import review

router = APIRouter(tags=["exposure"])
SupplyReader = Annotated[AuthContext, Depends(require_permission(Permission.SUPPLY_READ))]
PeopleReader = Annotated[AuthContext, Depends(require_permission(Permission.PEOPLE_READ))]
PeopleReviewer = Annotated[AuthContext, Depends(require_permission(Permission.PEOPLE_REVIEW))]
Purger = Annotated[AuthContext, Depends(require_permission(Permission.DATASETS_PURGE))]
Page = Annotated[int, Query(ge=1)]
PageSize = Annotated[int, Query(ge=1, le=200)]
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_DELETED = "The people this was about were deleted"  # said of playbook runs
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "Not found"}}
_ASSET_FIELDS = (
    "id", "organization_id", "name", "kind", "vendor", "product", "version", "address", "owner",
    "environment", "internet_facing", "log_source_id", "known_exploited", "controls", "synthetic",
    "updated_at",
)  # fmt: skip
_PERSON_FIELDS = (
    "id", "organization_id", "reference", "name", "kind", "review", "review_note",
    "reviewed_at", "synthetic", "updated_at",
)  # fmt: skip


PLATFORM_TEAM = "Platform team"


class _Names:
    """Who decided, as on the incident and access pages: an organization's own users see each
    other, and everybody else is the platform team."""

    def __init__(self, session: DbSession, auth: AuthContext) -> None:
        mine = auth.user.organization_id if auth.user.role in ORGANIZATION_ROLES else None
        self._own = None if mine is None else IncidentRepository(session).people_of(mine)

    def __call__(self, email: str | None) -> str | None:
        return email if email is None or self._own is None or email in self._own else PLATFORM_TEAM


def _person(view: service.PersonView, name: _Names) -> PersonRisk:
    """Field by field, so the fingerprints and what somebody claimed never slip in."""
    return PersonRisk(
        **{field: getattr(view.record, field) for field in _PERSON_FIELDS},
        reviewed_by=name(view.record.reviewed_by),
        level=view.judgement.level,
        score=view.judgement.score,
        signals=[
            PersonSignal.model_validate(s, from_attributes=True) for s in view.judgement.signals
        ],
    )


@router.get(
    "/supply/review",
    summary="New, lookalike, scripted and unpinned dependencies",
    operation_id="dependency_review",
    response_model=DependencyReviewPage,
    responses=_ERRORS,
)
def dependency_review(
    request: Request,
    _: SupplyReader,
    session: DbSession,
    code: Annotated[str | None, Query(max_length=32)] = None,
    project_id: Annotated[str | None, Query(max_length=36)] = None,
    page: Page = 1,
    page_size: PageSize = 50,
) -> DependencyReviewPage:
    items, total, by_code = review(
        session,
        code=code,
        project_id=project_id,
        now=datetime.now(UTC),
        offset=(page - 1) * page_size,
        limit=page_size,
    )
    return DependencyReviewPage.model_validate(
        {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "by_code": by_code,
        },
        from_attributes=True,
    )


@router.get(
    "/remote-tools",
    summary="Remote-access tools seen on hosts",
    operation_id="list_remote_tools",
    response_model=RemoteToolList,
    responses=_ERRORS,
)
def list_remote_tools(
    request: Request,
    _: SupplyReader,
    session: DbSession,
    days: Annotated[int, Query(ge=1, le=90)] = 30,
) -> RemoteToolList:
    found = service.remote_tools(
        session,
        days=days,
        limit=request.app.state.settings.detect_max_events,
        now=datetime.now(UTC),
    )
    return RemoteToolList.model_validate(found, from_attributes=True)


@router.get(
    "/infrastructure",
    summary="Hypervisors, VPNs and edge devices",
    operation_id="list_infrastructure",
    response_model=InfraAssetList,
    responses=_ERRORS,
)
def list_infrastructure(
    request: Request,
    _: SupplyReader,
    session: DbSession,
    kind: Annotated[AssetKind | None, Query()] = None,
) -> InfraAssetList:
    found = service.infrastructure(session, kind=kind, now=datetime.now(UTC))
    return InfraAssetList(
        items=[
            InfraAsset(
                **{name: getattr(a.record, name) for name in _ASSET_FIELDS},
                last_event_at=a.last_event_at,
                findings=[AssetFinding.model_validate(f, from_attributes=True) for f in a.findings],
            )
            for a in found.items
        ],
        by_kind=found.by_kind,
        without_owner=found.without_owner,
        without_logs=found.without_logs,
    )


@router.delete(
    "/infrastructure",
    summary="Delete the infrastructure list",
    operation_id="delete_infrastructure",
    response_model=DeletedCount,
    responses=_ERRORS,
)
def delete_infrastructure(_: Purger, session: DbSession) -> DeletedCount:
    with bulk_write_lock:
        deleted = InfrastructureRepository(session).delete_all()
        record(
            session,
            "infrastructure.deleted",
            target_type="infrastructure",
            target_id=None,
            after={"deleted": deleted},
        )
        session.commit()
    return DeletedCount(deleted=deleted)


@router.get(
    "/people-risk",
    summary="Candidates and contractors to look at",
    operation_id="list_people_risk",
    response_model=PersonRiskList,
    responses=_ERRORS,
)
def list_people_risk(
    auth: PeopleReader,
    session: DbSession,
    level: Annotated[str | None, Query(max_length=16)] = None,
    page: Page = 1,
    page_size: PageSize = 50,
) -> PersonRiskList:
    found = service.people_risk(
        session, level=level, page=page, page_size=page_size, now=datetime.now(UTC)
    )
    name = _Names(session, auth)
    return PersonRiskList(
        items=[_person(p, name) for p in found.items],
        total=found.total,
        page=page,
        page_size=page_size,
        by_level=found.by_level,
    )


@router.patch(
    "/people-risk/{person_id}",
    summary="Record what a person decided",
    operation_id="review_person",
    response_model=PersonRisk,
    responses=_ONE,
)
def review_person(
    auth: PeopleReviewer, session: DbSession, person_id: str, body: PersonReview
) -> PersonRisk:
    now = datetime.now(UTC)
    view, before = service.review_person(
        session, person_id, review=body.review, note=body.note, by=auth.user.email, now=now
    )
    record(  # the note can say something about the person, so it stays with the person
        session,
        "person.reviewed",
        target_type="person",
        target_id=person_id,
        before={"review": before},
        after={"review": body.review},
        organization_id=view.record.organization_id,
    )
    answer = _person(view, _Names(session, auth))
    session.commit()
    return answer


@router.delete(
    "/people-risk",
    summary="Delete every candidate and contractor record",
    description="Also deletes what was recorded about them: the events, and the alerts that rest "
    "on them. An incident with no alert left goes too; in the others, people's notes are erased. "
    "Playbook runs on these incidents no longer say whom they were about, and end if they were "
    "still open. "
    "Second-channel checks whose subject is the reference of one of them go as well, and checks "
    "of a remote hire also by name. "
    "What somebody wrote about them in free text elsewhere may remain.",
    operation_id="delete_people",
    response_model=DeletedCount,
    responses=_ERRORS,
)
def delete_people(_: Purger, session: DbSession) -> DeletedCount:
    organization_id = organization_for_insert(session)
    people, incidents = PeopleRepository(session), IncidentRepository(session)
    with bulk_write_lock:
        # The alerts about them quote their references and fingerprints, so those go too. First,
        # while the events they rest on are still there. Looking those up takes the longest, so
        # it is done before the database is locked for everybody.
        seen = incidents.event_times(organization_id, people.event_ids())
        incidents.hold(organization_id)
        # Before the alerts: they tell which runs were about these people.
        runs = ResponseRepository(session).forget(PEOPLE_SOURCE, _DELETED, datetime.now(UTC))
        # By their events and not by rule: an alert about people that the HR system registered
        # rests on events that stay, and would only be raised again as if nobody had judged it.
        alerts = incidents.remove_alerts(organization_id, event_ids=people.event_ids(), seen=seen)
        deleted, checks = people.delete_everybody()
        record(
            session,
            "people.deleted",
            target_type="people",
            target_id=None,
            after={"deleted": deleted, "alerts": alerts, "checks": checks, "runs_ended": runs},
        )
        session.commit()
        PurgeRepository(session).scrub()  # nothing stays behind in the write-ahead log
    return DeletedCount(deleted=deleted)
